package plan

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/tejaspratap/patchctl/internal/detect"
	"github.com/tejaspratap/patchctl/internal/osinfo"
	"github.com/tejaspratap/patchctl/internal/pkgmgr"
	"github.com/tejaspratap/patchctl/internal/sys"
	"github.com/tejaspratap/patchctl/internal/tools"
	"github.com/tejaspratap/patchctl/internal/upstream"
)

var ctx = context.Background()

func tool(t *testing.T, name string) tools.Tool {
	t.Helper()
	tl, ok := tools.ByName(name)
	if !ok {
		t.Fatalf("no tool %s", name)
	}
	return tl
}

const ondrej = "https://ppa.launchpadcontent.net/ondrej/php/ubuntu noble/main amd64 Packages"

func aptPolicy(installed, candidate string) sys.FakeResult {
	out := "pkg:\n  Installed: " + installed + "\n  Candidate: " + candidate + "\n  Version table:\n"
	if candidate != "(none)" {
		out += "     " + candidate + " 500\n        500 " + ondrej + "\n"
	}
	return sys.FakeResult{Out: out}
}

const (
	v14 = "8.3.14-1+ubuntu24.04.1+deb.sury.org+1"
	v37 = "8.3.37-1+ubuntu24.04.1+deb.sury.org+1"
	v85 = "8.5.13-2+ubuntu24.04.1+deb.sury.org+1"
)

// An Ubuntu server with ondrej PHP 8.3 (FPM, redis, opcache), nginx using the
// default socket, and a supervisor worker calling php8.3.
func ubuntuPHP() *sys.Fake {
	return &sys.Fake{
		Paths: map[string]string{"nginx": "/usr/sbin/nginx", "update-alternatives": "/usr/bin/update-alternatives", "supervisorctl": "/usr/bin/supervisorctl"},
		Cmds: map[string]sys.FakeResult{
			"dpkg-query -W " + pkgmgr.DpkgFormat + " php8.3*":                              {Out: "ii  php8.3-cli " + v14 + "\nii  php8.3-fpm " + v14 + "\nii  php8.3-redis 6.3.0-2\nii  php8.3-opcache " + v14 + "\nrc  php8.3-old 8.3.1-1\n"},
			"apt-cache policy php8.3-cli":                                                  aptPolicy(v14, v37),
			"apt-cache policy php8.3-fpm":                                                  aptPolicy(v14, v37),
			"apt-cache policy php8.3-redis":                                                aptPolicy("6.3.0-2", "6.3.0-2"),
			"apt-cache policy php8.3-opcache":                                              aptPolicy(v14, v37),
			"apt-cache policy php8.5-cli":                                                  aptPolicy("(none)", v85),
			"apt-cache policy php8.5-fpm":                                                  aptPolicy("(none)", v85),
			"apt-cache policy php8.5-redis":                                                aptPolicy("(none)", "6.3.0-2"),
			"grep -rlF -- php8.3-fpm.sock /etc/nginx":                                      {Out: "/etc/nginx/sites-enabled/webapp\n"},
			"grep -rlF -- /usr/bin/php8.3 /etc/cron.d /etc/supervisor /etc/systemd/system": {Out: "/etc/supervisor/conf.d/webapp-queue.conf\n"},
			"dpkg-query -S /etc/php/8.3/fpm/conf.d/99-webapp.ini":                          {Out: "dpkg-query: no path found matching pattern /etc/php/8.3/fpm/conf.d/99-webapp.ini\n", Err: errors.New("exit status 1")},
		},
		Files: map[string]string{
			"/etc/php/8.3/fpm/pool.d/www.conf":      "[www]\nlisten = /run/php/php8.3-fpm.sock\n",
			"/etc/php/8.3/fpm/pool.d/webapp.conf":   "[webapp]\nlisten = /run/php/webapp.sock\n",
			"/etc/php/8.3/fpm/conf.d/99-webapp.ini": "max_execution_time = 120\n",
		},
		Dirs:     map[string]bool{"/etc/nginx": true, "/etc/cron.d": true, "/etc/supervisor": true, "/etc/systemd/system": true},
		Symlinks: map[string]string{"/etc/php/8.3/fpm/conf.d/20-redis.ini": "/etc/php/8.3/mods-available/redis.ini"},
	}
}

func phpRequest(t *testing.T, target string) Request {
	return Request{
		Tool: tool(t, "php"),
		Inst: detect.Installation{Tool: "php", Path: "/usr/bin/php8.3", Version: "8.3.14", Line: "8.3",
			Source: detect.SourceOndrej, Package: "php8.3-cli", PkgInstalled: v14, PkgCandidate: v37},
		Current:      upstream.Line{Name: "8.3", Latest: "8.3.37", LatestSecurity: "8.3.37", SecurityFeed: true},
		Target:       upstream.Line{Name: target, Latest: "8.5.13", LatestSecurity: "8.5.13", SecurityFeed: true},
		TargetFound:  true,
		TargetReason: "baseline target",
	}
}

func apt(f *sys.Fake) Planner {
	return Planner{Sys: f, Mgr: &pkgmgr.Apt{Sys: f}, Init: osinfo.Systemd, OS: osinfo.Parse("ID=ubuntu\nVERSION_CODENAME=noble")}
}

func option(t *testing.T, pl Plan, kind string) Option {
	t.Helper()
	o, ok := pl.Option(kind)
	if !ok {
		t.Fatalf("no %s option; notes: %v", kind, pl.Notes)
	}
	return o
}

func kinds(o Option) string {
	var k []string
	for _, s := range o.Steps {
		k = append(k, string(s.Kind))
	}
	return strings.Join(k, " ")
}

func descs(o Option) string {
	var d []string
	for _, s := range o.Steps {
		d = append(d, s.Desc)
	}
	return strings.Join(d, "\n")
}

func TestPHPPatch(t *testing.T) {
	o := option(t, apt(ubuntuPHP()).Build(ctx, phpRequest(t, "8.5")), "patch")
	if !o.Ready() || !o.Security || o.To != "8.3.37" || o.Command != "sudo patchctl apply php@8.3 --patch" {
		t.Fatalf("%+v", o)
	}
	if got := kinds(o); got != "check save packages service verify hook" {
		t.Fatalf("steps %q", got)
	}
	save, up := o.Steps[1], o.Steps[2]
	if len(save.Pkgs) != 3 || save.Pkgs[0].Version != v14 { // redis doesn't move; "rc" packages are ignored
		t.Fatalf("save %+v", save.Pkgs)
	}
	if strings.Contains(strings.Join(up.Cmd, " "), "redis") || !strings.Contains(strings.Join(up.Cmd, " "), "php8.3-cli="+v37) {
		t.Fatalf("upgrade %v", up.Cmd)
	}
	if o.Steps[3].Service != "php8.3-fpm" || o.Steps[3].Action != "reload" {
		t.Fatalf("service %+v", o.Steps[3])
	}
	if v := o.Steps[4]; v.Expect != "8.3.37" || len(v.Services) != 1 {
		t.Fatalf("verify %+v", v)
	}
}

func TestPatchBlockedWhenRepoLagsSecurityFix(t *testing.T) {
	r := phpRequest(t, "8.5")
	r.Inst.PkgCandidate = "8.3.20-1"
	o := option(t, apt(ubuntuPHP()).Build(ctx, r), "patch")
	if o.Ready() || len(o.Blockers) != 1 || !strings.Contains(o.Blockers[0], "8.3.37 is not published") {
		t.Fatalf("%+v", o.Blockers)
	}
}

func TestPHPJumpSideBySide(t *testing.T) {
	o := option(t, apt(ubuntuPHP()).Build(ctx, phpRequest(t, "8.5")), "jump")
	if !o.Ready() {
		t.Fatalf("blocked: %v", o.Blockers)
	}
	d := descs(o)
	for _, want := range []string{
		"apt-get install -y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold php8.5-cli php8.5-fpm php8.5-redis",
		"Port FPM pool www.conf: /etc/php/8.5/fpm/pool.d/www.conf",
		"Port FPM pool webapp.conf",
		"Copy custom setting 99-webapp.ini",
		"stop php8.3-fpm", "enable php8.5-fpm", "restart php8.5-fpm",
		`replace "php8.3-fpm.sock" with "php8.5-fpm.sock" in /etc/nginx/sites-enabled/webapp`,
		"update-alternatives --set php /usr/bin/php8.5",
		`replace "/usr/bin/php8.3" with "/usr/bin/php8.5" in /etc/supervisor/conf.d/webapp-queue.conf`,
		"supervisorctl update",
	} {
		if !strings.Contains(d, want) {
			t.Errorf("missing %q in:\n%s", want, d)
		}
	}
	if strings.Contains(d, "20-redis.ini") || strings.Contains(d, "php8.5-opcache") {
		t.Errorf("symlinked ini and built-in opcache must be skipped:\n%s", d)
	}
	for _, s := range o.Steps {
		if s.Path == "/etc/php/8.5/fpm/pool.d/www.conf" && !strings.Contains(s.Content, "php8.5-fpm.sock") {
			t.Errorf("pool socket not renamed: %q", s.Content)
		}
	}
	if v := o.Steps[len(o.Steps)-2]; v.Kind != KindVerify || !v.Mandatory || v.ExpectLn != "8.5" {
		t.Fatalf("verify %+v", v)
	}
	if !strings.Contains(strings.Join(o.Manual, "\n"), "opcache has no package for PHP 8.5") {
		t.Errorf("manual %v", o.Manual)
	}
}

func TestPHPJumpBlockers(t *testing.T) {
	f := ubuntuPHP()
	f.Cmds["apt-cache policy php8.5-redis"] = aptPolicy("(none)", "(none)")
	o := option(t, apt(f).Build(ctx, phpRequest(t, "8.5")), "jump")
	if len(o.Blockers) != 1 || !strings.Contains(o.Blockers[0], "php8.5-redis is not available") {
		t.Fatalf("%v", o.Blockers)
	}
	f.Cmds["apt-cache policy php8.5-fpm"] = aptPolicy("(none)", "(none)")
	o = option(t, apt(f).Build(ctx, phpRequest(t, "8.5")), "jump")
	if len(o.Blockers) != 1 || !strings.Contains(o.Blockers[0], "PHP 8.5 is not packaged for") {
		t.Fatalf("one clear blocker when the line isn't packaged: %v", o.Blockers)
	}
}

func TestDistroPHPJumpAddsPPAFirst(t *testing.T) {
	f := ubuntuPHP()
	r := phpRequest(t, "8.5")
	r.Inst.Source = detect.SourceDistro
	o := option(t, apt(f).Build(ctx, r), "jump")
	var firstChange Step
	for _, s := range o.Steps {
		if s.Kind != KindCheck {
			firstChange = s
			break
		}
	}
	if strings.Join(firstChange.Cmd, " ") != "apt-get install -y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold software-properties-common" {
		t.Fatalf("first change %+v", firstChange)
	}
	if !strings.Contains(descs(o), "add-apt-repository -y ppa:ondrej/php") {
		t.Fatal(descs(o))
	}
	f.Paths["add-apt-repository"] = "/usr/bin/add-apt-repository"
	debian := Planner{Sys: f, Mgr: &pkgmgr.Apt{Sys: f}, OS: osinfo.Parse("ID=debian\nVERSION_CODENAME=trixie")}
	o = option(t, debian.Build(ctx, r), "jump")
	if !strings.Contains(descs(o), "/etc/apt/sources.list.d/php.list") || !strings.Contains(o.Steps[3].Content, "packages.sury.org/php/ trixie main") {
		t.Fatalf("%s\n%q", descs(o), o.Steps[3].Content)
	}
}

func TestDnfModuleJump(t *testing.T) {
	f := &sys.Fake{Cmds: map[string]sys.FakeResult{
		"rpm -qa --qf %{NAME} %{EPOCHNUM}:%{VERSION}-%{RELEASE}\n php php-*": {Out: "php-cli 0:8.4.27-1.el9.remi\nphp-fpm 0:8.4.27-1.el9.remi\n"},
		"dnf -q module list --enabled php":                                   {Out: "Remi's Modular repository\nName Stream Profiles\nphp  remi-8.4 [e] common [d] PHP\n"},
		"dnf -q module list php":                                             {Out: "php  remi-8.4 [e] common\nphp  remi-8.5 common\n"},
	}}
	p := Planner{Sys: f, Mgr: &pkgmgr.Dnf{Sys: f}, Init: osinfo.Systemd}
	r := phpRequest(t, "8.5")
	r.Inst = detect.Installation{Tool: "php", Path: "/usr/bin/php", Version: "8.4.27", Line: "8.4", Source: detect.SourceRemi, Package: "php-cli", PkgInstalled: "8.4.27-1.el9.remi"}
	o := option(t, p.Build(ctx, r), "jump")
	if !o.Ready() || kinds(o) != "check save packages service verify hook" {
		t.Fatalf("%s %v", kinds(o), o.Blockers)
	}
	sw := o.Steps[2]
	if strings.Join(sw.Cmd, " ") != "dnf -y module switch-to php:remi-8.5" || strings.Join(sw.Undo, " ") != "dnf -y module switch-to php:remi-8.4" {
		t.Fatalf("%+v", sw)
	}
	f.Cmds["dnf -q module list php"] = sys.FakeResult{Out: "php  remi-8.4 [e] common\n"}
	if o := option(t, p.Build(ctx, r), "jump"); len(o.Blockers) != 1 {
		t.Fatalf("missing stream must block: %v", o.Blockers)
	}
}

func TestApkPatchRestartsFPMOnce(t *testing.T) {
	f := &sys.Fake{Cmds: map[string]sys.FakeResult{
		"apk list --installed php84 php84-*": {Out: "php84-8.4.27-r0 aarch64 {php84} (PHP) [installed]\nphp84-fpm-8.4.27-r0 aarch64 {php84} (PHP) [installed]\n"},
		"apk policy php84":                   {Out: "php84 policy:\n  8.4.27-r0:\n    lib/apk/db/installed\n  8.4.28-r0:\n    https://dl-cdn.alpinelinux.org/alpine/v3.24/community\n"},
		"apk policy php84-fpm":               {Out: "php84-fpm policy:\n  8.4.27-r0:\n    lib/apk/db/installed\n  8.4.28-r0:\n    https://dl-cdn.alpinelinux.org/alpine/v3.24/community\n"},
	}}
	p := Planner{Sys: f, Mgr: &pkgmgr.Apk{Sys: f}, Init: osinfo.OpenRC}
	r := phpRequest(t, "8.4")
	r.Inst = detect.Installation{Tool: "php", Path: "/usr/bin/php84", Version: "8.4.27", Line: "8.4", Source: detect.SourceDistro, Package: "php84", PkgInstalled: "8.4.27-r0", PkgCandidate: "8.4.28-r0"}
	r.Current = upstream.Line{Name: "8.4", Latest: "8.4.28", LatestSecurity: "8.4.28", SecurityFeed: true}
	o := option(t, p.Build(ctx, r), "patch")
	if kinds(o) != "check save packages service verify hook" || o.Steps[3].Service != "php-fpm84" || o.To != "8.4.28" || !o.Security {
		t.Fatalf("%s %+v", kinds(o), o)
	}
}

func TestNvmPatchRunsAsTheUser(t *testing.T) {
	r := Request{
		Tool: tool(t, "node"),
		Inst: detect.Installation{Tool: "node", User: "webapp", Path: "/home/webapp/.nvm/versions/node/v20.11.0/bin/node",
			Version: "20.11.0", Line: "20", Source: detect.SourceNvm},
		Current: upstream.Line{Name: "20", Latest: "20.20.2", LatestSecurity: "20.20.2", SecurityFeed: true},
	}
	o := option(t, Planner{Sys: &sys.Fake{}}.Build(ctx, r), "patch")
	run := o.Steps[0]
	if !o.Ready() || run.Cmd[0] != "su" || run.Cmd[2] != "webapp" || !strings.Contains(run.Cmd[len(run.Cmd)-1], "nvm install 20.20.2 --reinstall-packages-from=20.11.0") ||
		!strings.Contains(strings.Join(run.Undo, " "), "nvm alias default 20.11.0") {
		t.Fatalf("%+v", run)
	}
	if v := o.Steps[1]; v.Path != "/home/webapp/.nvm/versions/node/v20.20.2/bin/node" || v.Expect != "20.20.2" {
		t.Fatalf("verify %+v", v)
	}
}

func TestDockerWithoutLiveRestoreNeedsDowntimeConsent(t *testing.T) {
	f := &sys.Fake{Cmds: map[string]sys.FakeResult{
		"dpkg-query -W " + pkgmgr.DpkgFormat + " docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin docker-ce-rootless-extras docker.io containerd runc": {Out: "ii  docker-ce 5:29.6.1-1\n"},
		"apt-cache policy docker-ce": {Out: "docker-ce:\n  Installed: 5:29.6.1-1\n  Candidate: 5:29.10.0-1\n  Version table:\n     5:29.10.0-1 500\n        500 https://download.docker.com/linux/ubuntu noble/stable amd64 Packages\n"},
	}}
	r := Request{
		Tool: tool(t, "docker"),
		Inst: detect.Installation{Tool: "docker", Path: "/usr/bin/dockerd", Version: "29.6.1", Line: "29", Source: detect.SourceDocker,
			Package: "docker-ce", PkgInstalled: "5:29.6.1-1", PkgCandidate: "5:29.10.0-1"},
		Current: upstream.Line{Name: "29", Latest: "29.10.0"},
	}
	o := option(t, apt(f).Build(ctx, r), "patch")
	if !o.Ready() || o.Downtime == "" || o.Risk != "high" {
		t.Fatalf("%+v", o)
	}
	f.Files = map[string]string{"/etc/docker/daemon.json": `{"live-restore": true}`}
	if o := option(t, apt(f).Build(ctx, r), "patch"); o.Downtime != "" {
		t.Fatal("live-restore on: no downtime")
	}
}

func TestNodeSourceJumpSwitchesTheRepo(t *testing.T) {
	f := &sys.Fake{
		Cmds: map[string]sys.FakeResult{
			"dpkg-query -W " + pkgmgr.DpkgFormat + " nodejs": {Out: "ii  nodejs 24.22.3-1nodesource1\n"},
			"grep -rlF -- node_24.x /etc/apt/sources.list.d": {Out: "/etc/apt/sources.list.d/nodesource.sources\n"},
		},
		Dirs: map[string]bool{"/etc/apt/sources.list.d": true},
	}
	r := Request{
		Tool:    tool(t, "node"),
		Inst:    detect.Installation{Tool: "node", Path: "/usr/bin/node", Version: "24.22.3", Line: "24", Source: detect.SourceNodeSource, Package: "nodejs", PkgInstalled: "24.22.3-1nodesource1"},
		Current: upstream.Line{Name: "24", Latest: "24.22.3"}, Target: upstream.Line{Name: "26", Latest: "26.13.1"}, TargetFound: true,
	}
	o := option(t, apt(f).Build(ctx, r), "jump")
	if kinds(o) != "save edit run packages verify hook" || o.Steps[1].Old != "node_24.x" || o.Steps[1].New != "node_26.x" || !o.Steps[2].UndoLast {
		t.Fatalf("%s %+v", kinds(o), o.Steps)
	}
}

func TestManualInstallIsNotAutomated(t *testing.T) {
	r := Request{
		Tool:    tool(t, "node"),
		Inst:    detect.Installation{Tool: "node", Path: "/usr/local/bin/node", Version: "22.1.0", Line: "22", Source: detect.SourceManual},
		Current: upstream.Line{Name: "22", Latest: "22.12.0"},
	}
	o := option(t, Planner{Sys: &sys.Fake{}}.Build(ctx, r), "patch")
	if o.Automated || o.Ready() || o.Command != "" || len(o.Manual) == 0 {
		t.Fatalf("%+v", o)
	}
	var buf bytes.Buffer
	WriteText(&buf, []Plan{{Installation: r.Inst, Options: []Option{o}}})
	if !strings.Contains(buf.String(), "by hand") {
		t.Fatal(buf.String())
	}
}

func TestNoOptionsExplainWhy(t *testing.T) {
	r := phpRequest(t, "8.3")
	r.Inst.Version, r.Inst.PkgInstalled = "8.3.37", v37
	pl := apt(ubuntuPHP()).Build(ctx, r)
	if len(pl.Options) != 0 || len(pl.Notes) != 2 || !strings.Contains(pl.Notes[0], "already at the newest") || !strings.Contains(pl.Notes[1], "already on the target line") {
		t.Fatalf("%+v", pl)
	}
}
