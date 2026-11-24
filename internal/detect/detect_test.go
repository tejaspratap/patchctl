package detect

import (
	"context"
	"errors"
	"testing"

	"github.com/tejaspratap/patchctl/internal/pkgmgr"
	"github.com/tejaspratap/patchctl/internal/sys"
	"github.com/tejaspratap/patchctl/internal/tools"
)

func tool(t *testing.T, name string) tools.Tool {
	t.Helper()
	tl, ok := tools.ByName(name)
	if !ok {
		t.Fatalf("no tool %s", name)
	}
	return tl
}

func apt(f *sys.Fake) Detector { return Detector{Sys: f, Mgr: &pkgmgr.Apt{Sys: f}} }

func one(t *testing.T, got []Installation) Installation {
	t.Helper()
	if len(got) != 1 {
		t.Fatalf("want 1 install, got %+v", got)
	}
	return got[0]
}

func TestDetectOndrejPHPSideBySide(t *testing.T) {
	f := &sys.Fake{
		Paths: map[string]string{"php": "/usr/bin/php"},
		Links: map[string]string{"/usr/bin/php": "/usr/bin/php8.3"},
		Globs: map[string][]string{"/usr/bin/php[0-9]*": {"/usr/bin/php8.5", "/usr/bin/php8.3"}},
		Cmds: map[string]sys.FakeResult{
			"/usr/bin/php8.3 -v":            {Out: "PHP 8.3.14 (cli) (built: Nov 25 2024 18:07:16) (NTS)\n"},
			"dpkg-query -S /usr/bin/php8.3": {Out: "php8.3-cli: /usr/bin/php8.3\n"},
			"apt-cache policy php8.3-cli":   {Out: ondrejPHPPolicy},
			"/usr/bin/php8.5 -v":            {Out: "PHP 8.5.12 (cli)\n"},
			"dpkg-query -S /usr/bin/php8.5": {Out: "php8.5-cli: /usr/bin/php8.5\n"},
			"apt-cache policy php8.5-cli":   {Out: "php8.5-cli:\n  Installed: 8.5.12-1\n  Candidate: 8.5.13-2\n  Version table:\n     8.5.13-2 500\n        500 https://ppa.launchpadcontent.net/ondrej/php/ubuntu noble/main amd64 Packages\n *** 8.5.12-1 100\n        100 /var/lib/dpkg/status\n"},
		},
	}
	got := apt(f).Detect(context.Background(), tool(t, "php"))
	if len(got) != 2 {
		t.Fatalf("want php8.3 and php8.5, got %+v", got)
	}
	want := Installation{
		Tool: "php", Path: "/usr/bin/php8.3", Version: "8.3.14", Line: "8.3",
		Source: SourceOndrej, Package: "php8.3-cli",
		PkgInstalled: "8.3.14-1+ubuntu24.04.1+deb.sury.org+1",
		PkgCandidate: "8.3.37-1+ubuntu24.04.1+deb.sury.org+1",
	}
	if got[0] != want {
		t.Fatalf("got  %+v\nwant %+v", got[0], want)
	}
	if got[1].Line != "8.5" || got[1].Source != SourceOndrej || got[0].ID() != "php@8.3" {
		t.Fatalf("second = %+v", got[1])
	}
}

func TestDetectDistroNginxWithSecurityCandidate(t *testing.T) {
	f := &sys.Fake{
		Paths: map[string]string{"nginx": "/usr/sbin/nginx"},
		Cmds: map[string]sys.FakeResult{
			"/usr/sbin/nginx -v":            {Out: "nginx version: nginx/1.24.0 (Ubuntu)\n"},
			"dpkg-query -S /usr/sbin/nginx": {Out: "nginx: /usr/sbin/nginx\n"},
			"apt-cache policy nginx":        {Out: ubuntuNginxPolicy},
		},
	}
	inst := one(t, apt(f).Detect(context.Background(), tool(t, "nginx")))
	if inst.Source != SourceDistro || !inst.CandidateSecurity {
		t.Fatalf("want distro source with security candidate, got %+v", inst)
	}
}

func TestDetectRemiAndAlpine(t *testing.T) {
	f := &sys.Fake{
		Paths: map[string]string{"php": "/usr/bin/php"},
		Cmds: map[string]sys.FakeResult{
			"/usr/bin/php -v":                                          {Out: "PHP 8.4.27 (cli)\n"},
			"rpm -qf --qf %{NAME}\n /usr/bin/php":                      {Out: "php-cli\n"},
			"rpm -q --qf %{EPOCHNUM}:%{VERSION}-%{RELEASE}\n php-cli":  {Out: "0:8.4.27-1.el9.remi\n"},
			"dnf -q repoquery --installed --qf %{from_repo}\n php-cli": {Out: "remi-modular\n"},
			"dnf -q repoquery --qf %{evr} %{repoid}\n php-cli":         {Out: "8.4.28-1.el9.remi remi-modular\n"},
			"dnf -q updateinfo list --security --updates":              {},
		},
	}
	inst := one(t, Detector{Sys: f, Mgr: &pkgmgr.Dnf{Sys: f}}.Detect(context.Background(), tool(t, "php")))
	if inst.Source != SourceRemi || inst.PkgCandidate != "8.4.28-1.el9.remi" {
		t.Fatalf("remi: %+v", inst)
	}

	f = &sys.Fake{
		Globs: map[string][]string{"/usr/bin/php[0-9]*": {"/usr/bin/php83"}},
		Cmds: map[string]sys.FakeResult{
			"/usr/bin/php83 -v":                  {Out: "PHP 8.3.36 (cli)\n"},
			"apk info --who-owns /usr/bin/php83": {Out: "/usr/bin/php83 is owned by php83-8.3.36-r0\n"},
			"apk policy php83":                   {Out: "php83 policy:\n  8.3.36-r0:\n    lib/apk/db/installed\n  8.3.37-r0:\n    https://dl-cdn.alpinelinux.org/alpine/v3.22/community\n"},
		},
	}
	inst = one(t, Detector{Sys: f, Mgr: &pkgmgr.Apk{Sys: f}}.Detect(context.Background(), tool(t, "php")))
	if inst.Source != SourceDistro || inst.PkgCandidate != "8.3.37-r0" || inst.Package != "php83" {
		t.Fatalf("alpine: %+v", inst)
	}
}

func TestDetectNotInstalled(t *testing.T) {
	if got := apt(&sys.Fake{}).Detect(context.Background(), tool(t, "java")); len(got) != 0 {
		t.Fatalf("java is not installed, got %+v", got)
	}
}

func TestDetectUnparseableOutputIsReportedNotFatal(t *testing.T) {
	f := &sys.Fake{
		Paths: map[string]string{"php": "/usr/bin/php"},
		Cmds:  map[string]sys.FakeResult{"/usr/bin/php -v": {Out: "Segmentation fault", Err: errors.New("exit status 139")}},
	}
	inst := one(t, apt(f).Detect(context.Background(), tool(t, "php")))
	if inst.Err == "" || inst.Version != "" {
		t.Fatalf("want Err set, got %+v", inst)
	}
}

func TestDetectNvmNodeSkipsPackageManager(t *testing.T) {
	p := "/home/app/.nvm/versions/node/v20.11.0/bin/node"
	f := &sys.Fake{
		Paths: map[string]string{"node": p},
		Cmds:  map[string]sys.FakeResult{p + " --version": {Out: "v20.11.0\n"}},
	}
	inst := one(t, apt(f).Detect(context.Background(), tool(t, "node")))
	if inst.Source != SourceNvm || inst.Line != "20" || inst.Package != "" || inst.User != "app" {
		t.Fatalf("got %+v", inst)
	}
}

func TestDetectManualInstall(t *testing.T) {
	f := &sys.Fake{
		Paths: map[string]string{"node": "/usr/local/bin/node"},
		Cmds: map[string]sys.FakeResult{
			"/usr/local/bin/node --version":     {Out: "v22.1.0\n"},
			"dpkg-query -S /usr/local/bin/node": {Err: errors.New("no path found matching pattern")},
		},
	}
	if inst := one(t, apt(f).Detect(context.Background(), tool(t, "node"))); inst.Source != SourceManual {
		t.Fatalf("want manual, got %+v", inst)
	}
}

func TestScanUserNodeKeepsNewestPerLine(t *testing.T) {
	f := &sys.Fake{Globs: map[string][]string{
		"/home/*/.nvm/versions/node/v*/bin/node": {
			"/home/webapp/.nvm/versions/node/v20.11.0/bin/node",
			"/home/webapp/.nvm/versions/node/v20.19.0/bin/node",
			"/home/webapp/.nvm/versions/node/v22.12.0/bin/node",
		},
		"/root/.local/share/fnm/node-versions/v*/installation/bin/node": {
			"/root/.local/share/fnm/node-versions/v18.20.4/installation/bin/node",
		},
	}}
	got := Detector{Sys: f}.ScanUserNode(tool(t, "node"))
	if len(got) != 3 {
		t.Fatalf("want 3 installs, got %d: %+v", len(got), got)
	}
	if got[0].User != "webapp" || got[0].Version != "20.19.0" || got[0].Source != SourceNvm || got[0].ID() != "node@webapp" {
		t.Errorf("first = %+v", got[0])
	}
	if got[2].User != "root" || got[2].Line != "18" || got[2].Source != SourceFnm {
		t.Errorf("fnm = %+v", got[2])
	}
}
