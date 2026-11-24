package detect

import (
	"context"
	"errors"
	"testing"
	"time"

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

func TestDetectOndrejPHP(t *testing.T) {
	f := &sys.Fake{
		Paths: map[string]string{"php": "/usr/bin/php"},
		Links: map[string]string{"/usr/bin/php": "/usr/bin/php8.3"},
		Cmds: map[string]sys.FakeResult{
			"/usr/bin/php8.3 -v":            {Out: "PHP 8.3.14 (cli) (built: Nov 25 2024 18:07:16) (NTS)\n"},
			"dpkg-query -S /usr/bin/php8.3": {Out: "php8.3-cli: /usr/bin/php8.3\n"},
			"apt-cache policy php8.3-cli":   {Out: ondrejPHPPolicy},
		},
	}
	inst, found := Detector{Sys: f}.Detect(context.Background(), tool(t, "php"))
	if !found {
		t.Fatal("php should be found")
	}
	want := Installation{
		Tool: "php", Path: "/usr/bin/php8.3", Version: "8.3.14", Line: "8.3",
		Source: SourceOndrej, Package: "php8.3-cli",
		PkgInstalled: "8.3.14-1+ubuntu24.04.1+deb.sury.org+1",
		PkgCandidate: "8.3.37-1+ubuntu24.04.1+deb.sury.org+1",
	}
	if inst != want {
		t.Fatalf("got  %+v\nwant %+v", inst, want)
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
	inst, _ := Detector{Sys: f}.Detect(context.Background(), tool(t, "nginx"))
	if inst.Source != SourceDistro || !inst.CandidateSecurity {
		t.Fatalf("want distro source with security candidate, got %+v", inst)
	}
}

func TestDetectNotInstalled(t *testing.T) {
	if _, found := (Detector{Sys: &sys.Fake{}}).Detect(context.Background(), tool(t, "java")); found {
		t.Fatal("java is not on PATH; found must be false")
	}
}

func TestDetectUnparseableOutputIsReportedNotFatal(t *testing.T) {
	f := &sys.Fake{
		Paths: map[string]string{"php": "/usr/bin/php"},
		Cmds:  map[string]sys.FakeResult{"/usr/bin/php -v": {Out: "Segmentation fault", Err: errors.New("exit status 139")}},
	}
	inst, found := Detector{Sys: f}.Detect(context.Background(), tool(t, "php"))
	if !found || inst.Err == "" || inst.Version != "" {
		t.Fatalf("want found with Err set, got found=%v %+v", found, inst)
	}
}

func TestDetectNvmNodeSkipsDpkg(t *testing.T) {
	p := "/home/app/.nvm/versions/node/v20.11.0/bin/node"
	f := &sys.Fake{
		Paths: map[string]string{"node": p},
		Cmds:  map[string]sys.FakeResult{p + " --version": {Out: "v20.11.0\n"}},
	}
	inst, _ := Detector{Sys: f}.Detect(context.Background(), tool(t, "node"))
	if inst.Source != SourceNvm || inst.Line != "20" || inst.Package != "" {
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
	inst, _ := Detector{Sys: f}.Detect(context.Background(), tool(t, "node"))
	if inst.Source != SourceManual {
		t.Fatalf("want manual, got %+v", inst)
	}
}

func TestScanUserNode(t *testing.T) {
	f := &sys.Fake{Globs: map[string][]string{
		"/home/*/.nvm/versions/node/v*/bin/node": {
			"/home/webapp/.nvm/versions/node/v20.11.0/bin/node",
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
	if got[0].User != "webapp" || got[0].Version != "20.11.0" || got[0].Source != SourceNvm {
		t.Errorf("first = %+v", got[0])
	}
	if got[2].User != "root" || got[2].Line != "18" || got[2].Source != SourceFnm {
		t.Errorf("fnm = %+v", got[2])
	}
}

func TestAptListsAge(t *testing.T) {
	now := time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)
	f := &sys.Fake{Mtimes: map[string]time.Time{aptListsDir: now.Add(-50 * time.Hour)}}
	age, ok := Detector{Sys: f}.AptListsAge(now)
	if !ok || age != 50*time.Hour {
		t.Fatalf("age = %v, %v", age, ok)
	}
	if _, ok := (Detector{Sys: &sys.Fake{}}).AptListsAge(now); ok {
		t.Fatal("missing lists dir must report ok=false")
	}
}
