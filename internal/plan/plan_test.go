package plan

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/tejaspratap/patchctl/internal/detect"
	"github.com/tejaspratap/patchctl/internal/sys"
	"github.com/tejaspratap/patchctl/internal/tools"
	"github.com/tejaspratap/patchctl/internal/upstream"
)

func tool(t *testing.T, name string) tools.Tool {
	t.Helper()
	tl, ok := tools.ByName(name)
	if !ok {
		t.Fatalf("no tool %s", name)
	}
	return tl
}

func policy(installed, candidate, origin string) string {
	return "pkg:\n  Installed: " + installed + "\n  Candidate: " + candidate + "\n  Version table:\n     " +
		candidate + " 500\n        500 " + origin + "\n"
}

const ondrej = "https://ppa.launchpadcontent.net/ondrej/php/ubuntu noble/main amd64 Packages"

func phpHost() *sys.Fake {
	return &sys.Fake{Cmds: map[string]sys.FakeResult{
		"dpkg-query -W " + DpkgFormat + " php8.3*": {Out: "ii  php8.3-cli 8.3.14-1+ubuntu24.04.1+deb.sury.org+1\n" +
			"ii  php8.3-fpm 8.3.14-1+ubuntu24.04.1+deb.sury.org+1\nii  php8.3-imagick 3.7.0-4+ubuntu24.04.1+deb.sury.org+1\n" +
			"rc  php8.3-old 8.3.1-1\n"},
		"apt-cache policy php8.3-cli":          {Out: policy("8.3.14-1+ubuntu24.04.1+deb.sury.org+1", "8.3.37-1+ubuntu24.04.1+deb.sury.org+1", ondrej)},
		"apt-cache policy php8.3-fpm":          {Out: policy("8.3.14-1+ubuntu24.04.1+deb.sury.org+1", "8.3.37-1+ubuntu24.04.1+deb.sury.org+1", ondrej)},
		"apt-cache policy php8.3-imagick":      {Out: policy("3.7.0-4", "3.7.0-5", ondrej)},
		"apt-cache policy php8.4-cli":          {Out: policy("(none)", "8.4.28-1+ubuntu24.04.1+deb.sury.org+1", ondrej)},
		"apt-cache policy php8.4-fpm":          {Out: policy("(none)", "8.4.28-1+ubuntu24.04.1+deb.sury.org+1", ondrej)},
		"apt-cache policy php8.4-imagick":      {Out: "php8.4-imagick:\n  Installed: (none)\n  Candidate: (none)\n"},
		"grep -rlF php8.3-fpm.sock /etc/nginx": {Out: "/etc/nginx/sites-enabled/webapp.conf\n"},
		"grep -rlF php8.3 /etc/supervisor /etc/cron.d /etc/systemd/system": {
			Out: "/etc/supervisor/conf.d/webapp-queue.conf\n", Err: errors.New("exit status 2")},
	}}
}

func phpRequest(t *testing.T) Request {
	return Request{
		Tool: tool(t, "php"),
		Inst: detect.Installation{Tool: "php", Path: "/usr/bin/php8.3", Version: "8.3.14", Line: "8.3",
			Source: detect.SourceOndrej, Package: "php8.3-cli",
			PkgInstalled: "8.3.14-1+ubuntu24.04.1+deb.sury.org+1", PkgCandidate: "8.3.37-1+ubuntu24.04.1+deb.sury.org+1"},
		Current:      upstream.Line{Name: "8.3", Latest: "8.3.37", LatestSecurity: "8.3.37", SecurityFeed: true, EOLFrom: "2027-12-31"},
		Target:       upstream.Line{Name: "8.4", Latest: "8.4.28", LatestSecurity: "8.4.28", SecurityFeed: true},
		TargetFound:  true,
		TargetReason: "baseline target",
		BaselineMin:  "8.3.37",
	}
}

func option(t *testing.T, pl Plan, kind string) Option {
	t.Helper()
	for _, o := range pl.Options {
		if o.Kind == kind {
			return o
		}
	}
	t.Fatalf("no %s option; notes: %v", kind, pl.Notes)
	return Option{}
}

func joined(o Option) string {
	return strings.Join(append(append(append([]string{o.Why, o.Rollback}, o.Steps...), o.Manual...), o.Blockers...), "\n")
}

func TestPHPPatch(t *testing.T) {
	pl := Planner{Sys: phpHost()}.Build(context.Background(), phpRequest(t))
	o := option(t, pl, "patch")
	if o.To != "8.3.37" || o.Risk != "low" || o.Available != "v0.2" || len(o.Blockers) != 0 {
		t.Fatalf("patch = %+v", o)
	}
	if len(o.Packages) != 3 || o.Packages[0].To != "8.3.37-1+ubuntu24.04.1+deb.sury.org+1" {
		t.Fatalf("packages = %+v (removed 'rc' packages must be ignored)", o.Packages)
	}
	s := joined(o)
	for _, want := range []string{"fixes known vulnerabilities", "php-fpm8.3 -t", "--only-upgrade", "php8.3-cli=8.3.37-1", "systemctl reload php8.3-fpm", "--allow-downgrades"} {
		if !strings.Contains(s, want) {
			t.Errorf("patch missing %q in:\n%s", want, s)
		}
	}
}

// The ondrej PPA keeps only its newest version, so the rollback snapshot must
// fall back to dpkg-repack, and extensions whose version doesn't move
// (php8.3-imagick here) are left out of the save and upgrade commands.
func TestPHPPatchRollbackSnapshot(t *testing.T) {
	host := phpHost()
	same := "3.7.0-4+ubuntu24.04.1+deb.sury.org+1"
	host.Cmds["apt-cache policy php8.3-imagick"] = sys.FakeResult{Out: policy(same, same, ondrej)}
	o := option(t, Planner{Sys: host}.Build(context.Background(), phpRequest(t)), "patch")

	const dir = "/var/lib/patchctl/rollback/php-8.3.14"
	save, upgrade := o.Steps[1], o.Steps[2]
	for _, want := range []string{"mkdir -p " + dir, "cd " + dir, "apt-get download php8.3-cli=8.3.14-1", "|| { apt-get install -y dpkg-repack && dpkg-repack php8.3-cli php8.3-fpm; }"} {
		if !strings.Contains(save, want) {
			t.Errorf("save step missing %q:\n%s", want, save)
		}
	}
	if strings.Contains(save, "imagick") || strings.Contains(upgrade, "imagick") {
		t.Errorf("unchanged package in commands:\n%s\n%s", save, upgrade)
	}
	if !strings.Contains(o.Rollback, dir+"/*.deb") || strings.Contains(o.Rollback, "<run-id>") {
		t.Errorf("rollback = %q", o.Rollback)
	}
}

func TestPHPPatchBlockedWhenRepoLagsSecurityFix(t *testing.T) {
	r := phpRequest(t)
	r.Inst.PkgCandidate = "8.3.36-1+ubuntu24.04.1+deb.sury.org+1"
	o := option(t, Planner{Sys: phpHost()}.Build(context.Background(), r), "patch")
	if len(o.Blockers) != 1 || !strings.Contains(o.Blockers[0], "security fix 8.3.37 is not in your repo") {
		t.Fatalf("blockers = %v", o.Blockers)
	}
}

func TestPHPJump(t *testing.T) {
	pl := Planner{Sys: phpHost()}.Build(context.Background(), phpRequest(t))
	o := option(t, pl, "jump")
	if o.ToLine != "8.4" || o.To != "8.4.28" || o.Risk != "high" || o.Command != "sudo patchctl apply php --jump --line 8.4" {
		t.Fatalf("jump = %+v", o)
	}
	if len(o.Packages) != 3 || !o.Packages[2].Missing || o.Packages[0].Name != "php8.4-cli" {
		t.Fatalf("packages = %+v", o.Packages)
	}
	s := joined(o)
	for _, want := range []string{
		"apt-get install -y php8.4-cli php8.4-fpm", // missing imagick not installed
		"/etc/nginx/sites-enabled/webapp.conf",
		"/etc/supervisor/conf.d/webapp-queue.conf",
		"update-alternatives --set php /usr/bin/php8.4",
		"php8.4-imagick is not available",
		"point nginx back to php8.3-fpm.sock",
		"composer.json",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("jump missing %q in:\n%s", want, s)
		}
	}
}

func TestWantFilters(t *testing.T) {
	r := phpRequest(t)
	r.Want = PatchOnly
	if pl := (Planner{Sys: phpHost()}).Build(context.Background(), r); len(pl.Options) != 1 || pl.Options[0].Kind != "patch" {
		t.Fatalf("PatchOnly: %+v", pl.Options)
	}
	r.Want = JumpOnly
	if pl := (Planner{Sys: phpHost()}).Build(context.Background(), r); len(pl.Options) != 1 || pl.Options[0].Kind != "jump" {
		t.Fatalf("JumpOnly: %+v", pl.Options)
	}
}

func TestNoOptionsExplainWhy(t *testing.T) {
	r := phpRequest(t)
	r.Inst.Version = "8.3.37"
	r.Target = upstream.Line{Name: "8.3"}
	pl := Planner{Sys: phpHost()}.Build(context.Background(), r)
	if len(pl.Options) != 0 {
		t.Fatalf("want no options, got %+v", pl.Options)
	}
	n := strings.Join(pl.Notes, "\n")
	if !strings.Contains(n, "already at the newest release in line 8.3") || !strings.Contains(n, "already on the target line 8.3") {
		t.Fatalf("notes = %v", pl.Notes)
	}
	r.Target = upstream.Line{Name: "8.1"}
	r.TargetFound = true
	if pl := (Planner{Sys: phpHost()}).Build(context.Background(), r); !strings.Contains(strings.Join(pl.Notes, " "), "older than the installed line") {
		t.Fatalf("downgrade must be refused: %v", pl.Notes)
	}
}

func TestDistroNginxPatchAndJump(t *testing.T) {
	f := &sys.Fake{Cmds: map[string]sys.FakeResult{
		"dpkg-query -W " + DpkgFormat + " nginx* libnginx-mod-*": {Out: "ii  nginx 1.24.0-2ubuntu7.1\nii  nginx-common 1.24.0-2ubuntu7.1\n",
			Err: errors.New("no packages found matching libnginx-mod-*")},
		"apt-cache policy nginx":        {Out: policy("1.24.0-2ubuntu7.1", "1.24.0-2ubuntu7.5", "http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages")},
		"apt-cache policy nginx-common": {Out: policy("1.24.0-2ubuntu7.1", "1.24.0-2ubuntu7.5", "http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages")},
	}}
	r := Request{
		Tool: tool(t, "nginx"),
		Inst: detect.Installation{Tool: "nginx", Version: "1.24.0", Line: "1.24", Source: detect.SourceDistro, Package: "nginx",
			PkgInstalled: "1.24.0-2ubuntu7.1", PkgCandidate: "1.24.0-2ubuntu7.5", CandidateSecurity: true},
		Current: upstream.Line{Name: "1.24", EOL: true}, Target: upstream.Line{Name: "1.30", Latest: "1.30.7"},
		TargetFound: true, TargetReason: "baseline target",
	}
	pl := Planner{Sys: f}.Build(context.Background(), r)
	p := option(t, pl, "patch")
	if p.To != "1.24.0-2ubuntu7.5" || !strings.Contains(p.Why, "security") || len(p.Packages) != 2 {
		t.Fatalf("patch = %+v", p)
	}
	j := option(t, pl, "jump")
	if j.Command != "" || !strings.Contains(joined(j), "nginx.org") {
		t.Fatalf("distro nginx jump must be a manual repo switch: %+v", j)
	}
}

func TestNvmNodeIsManual(t *testing.T) {
	r := Request{
		Tool: tool(t, "node"),
		Inst: detect.Installation{Tool: "node", User: "webapp", Path: "/home/webapp/.nvm/versions/node/v20.11.0/bin/node",
			Version: "20.11.0", Line: "20", Source: detect.SourceNvm},
		Current: upstream.Line{Name: "20", EOL: true, EOLFrom: "2026-04-30", Latest: "20.20.2", LatestSecurity: "20.20.2", SecurityFeed: true},
		Target:  upstream.Line{Name: "24", Latest: "24.22.3"}, TargetFound: true, TargetReason: "baseline target",
	}
	pl := Planner{Sys: &sys.Fake{}}.Build(context.Background(), r)
	p := option(t, pl, "patch")
	if p.Command != "" || p.Available != "manual" || !strings.Contains(joined(p), "sudo -iu webapp bash -lc 'nvm install 20.20.2") ||
		!strings.Contains(p.Why, "end-of-life") {
		t.Fatalf("patch = %+v", p)
	}
	j := option(t, pl, "jump")
	if !strings.Contains(joined(j), "nvm install 24 --reinstall-packages-from=20.11.0 && nvm alias default 24") {
		t.Fatalf("jump = %s", joined(j))
	}
}

func TestDockerWithoutLiveRestoreIsBlocked(t *testing.T) {
	f := &sys.Fake{
		Files: map[string]string{"/etc/docker/daemon.json": `{"log-driver":"json-file"}`},
		Cmds: map[string]sys.FakeResult{
			"dpkg-query -W " + DpkgFormat + " docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin docker-ce-rootless-extras": {
				Out: "ii  docker-ce 5:29.1.0-1~ubuntu.24.04~noble\n"},
			"apt-cache policy docker-ce": {Out: policy("5:29.1.0-1~ubuntu.24.04~noble", "5:29.10.0-1~ubuntu.24.04~noble", "https://download.docker.com/linux/ubuntu noble/stable amd64 Packages")},
		},
	}
	r := Request{
		Tool: tool(t, "docker"),
		Inst: detect.Installation{Tool: "docker", Version: "29.1.0", Line: "29", Source: detect.SourceDocker, Package: "docker-ce",
			PkgInstalled: "5:29.1.0-1~ubuntu.24.04~noble", PkgCandidate: "5:29.10.0-1~ubuntu.24.04~noble"},
		Current: upstream.Line{Name: "29", Latest: "29.10.0"}, Want: PatchOnly,
	}
	o := option(t, Planner{Sys: f}.Build(context.Background(), r), "patch")
	if o.Risk != "high" || len(o.Blockers) != 1 || !strings.Contains(o.Blockers[0], "live-restore is off") {
		t.Fatalf("docker patch = %+v", o)
	}
	f.Files["/etc/docker/daemon.json"] = `{"live-restore": true}`
	if o := option(t, Planner{Sys: f}.Build(context.Background(), r), "patch"); len(o.Blockers) != 0 || o.Risk != "medium" {
		t.Fatalf("with live-restore: %+v", o)
	}
}

func TestDebUpstream(t *testing.T) {
	cases := map[string]string{
		"1.24.0-2ubuntu7.5":                     "1.24.0",
		"8.3.37-1+ubuntu24.04.1+deb.sury.org+1": "8.3.37",
		"5:29.10.0-1~ubuntu.24.04~noble":        "29.10.0",
		"24.22.3-1nodesource1":                  "24.22.3",
		"(none)":                                "",
		"":                                      "",
	}
	for in, want := range cases {
		if got := debUpstream(in); got != want {
			t.Errorf("debUpstream(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWriteText(t *testing.T) {
	pl := Planner{Sys: phpHost()}.Build(context.Background(), phpRequest(t))
	var b bytes.Buffer
	WriteText(&b, []Plan{pl})
	out := b.String()
	for _, want := range []string{"php 8.3.14 · source ondrej", "line 8.3: latest security 8.3.37", "[1] PATCH", "[2] JUMP",
		"risk: high", "NOT AVAILABLE in apt", "rollback:", "automated in v0.3"} {
		if !strings.Contains(out, want) {
			t.Errorf("text missing %q:\n%s", want, out)
		}
	}
}

func TestDistroPHPJumpAddsPPAFirst(t *testing.T) {
	f := &sys.Fake{Cmds: map[string]sys.FakeResult{
		"dpkg-query -W " + DpkgFormat + " php8.3*": {Out: "ii  php8.3-cli 8.3.6-0ubuntu0.24.04.5\n"},
	}}
	r := Request{
		Tool: tool(t, "php"),
		Inst: detect.Installation{Tool: "php", Version: "8.3.6", Line: "8.3", Source: detect.SourceDistro, Package: "php8.3-cli",
			PkgInstalled: "8.3.6-0ubuntu0.24.04.5", PkgCandidate: "8.3.6-0ubuntu0.24.04.5"},
		Target: upstream.Line{Name: "8.4", Latest: "8.4.28"}, TargetFound: true, TargetReason: "baseline target", Want: JumpOnly,
	}
	o := option(t, Planner{Sys: f}.Build(context.Background(), r), "jump")
	if !strings.HasPrefix(o.Steps[0], "Add the ondrej/php PPA") || !strings.Contains(o.Steps[1], "apt-get install -y php8.4-cli") {
		t.Fatalf("steps = %v", o.Steps)
	}
	var b bytes.Buffer
	WriteText(&b, []Plan{{Installation: r.Inst, Options: []Option{o}}})
	if !strings.Contains(b.String(), "availability known once the repo is added") {
		t.Fatalf("render:\n%s", b.String())
	}
}
