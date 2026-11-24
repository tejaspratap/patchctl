package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/tejaspratap/patchctl/internal/pkgmgr"
	"github.com/tejaspratap/patchctl/internal/sys"
	"github.com/tejaspratap/patchctl/internal/tools"
	"github.com/tejaspratap/patchctl/internal/upstream"
)

type fakeUpstream struct {
	lines   map[string][]upstream.Line // by tool name
	details map[string]upstream.Line   // by "tool/line"
	raw     map[string]string          // FetchRaw by URL
}

func (f *fakeUpstream) Lines(_ context.Context, t tools.Tool) ([]upstream.Line, error) {
	l, ok := f.lines[t.Name]
	if !ok {
		return nil, fmt.Errorf("no data for %s", t.Name)
	}
	return l, nil
}

func (f *fakeUpstream) Detail(_ context.Context, t tools.Tool, l upstream.Line) (upstream.Line, error) {
	if d, ok := f.details[t.Name+"/"+l.Name]; ok {
		return d, nil
	}
	return l, nil
}

func (f *fakeUpstream) FetchRaw(_ context.Context, u string) ([]byte, error) {
	if b, ok := f.raw[u]; ok {
		return []byte(b), nil
	}
	return nil, errors.New("404")
}

const testBaseline = `{"schema_version":1,"updated":"2026-11-01","tools":{
 "php":{"target_line":"8.4","allowed":{"8.3":"8.3.35","8.4":"8.4.20"},"allow_distro":true}}}`

const (
	old = "8.3.14-1+ubuntu24.04.1+deb.sury.org+1"
	new = "8.3.37-1+ubuntu24.04.1+deb.sury.org+1"
)

func policy(installed, candidate string) sys.FakeResult {
	return sys.FakeResult{Out: "x:\n  Installed: " + installed + "\n  Candidate: " + candidate + "\n  Version table:\n     " + candidate +
		" 500\n        500 https://ppa.launchpadcontent.net/ondrej/php/ubuntu noble/main amd64 Packages\n"}
}

// phpHost is an Ubuntu box with ondrej PHP 8.3.14 (CLI only). Running the
// upgrade, or restoring the saved .deb, changes what php -v reports.
func phpHost() *sys.Fake {
	f := &sys.Fake{
		Paths: map[string]string{"php": "/usr/bin/php8.3"},
		Cmds: map[string]sys.FakeResult{
			"/usr/bin/php8.3 -v":                                 {Out: "PHP 8.3.14 (cli)\n"},
			"dpkg-query -S /usr/bin/php8.3":                      {Out: "php8.3-cli: /usr/bin/php8.3\n"},
			"apt-cache policy php8.3-cli":                        policy(old, new),
			"apt-cache policy php8.4-cli":                        policy("(none)", "8.4.28-1"),
			"dpkg-query -W " + pkgmgr.DpkgFormat + " php8.3*":    {Out: "ii  php8.3-cli " + old + "\n"},
			"dpkg-query -W " + pkgmgr.DpkgFormat + " php8.3-cli": {Out: "ii  php8.3-cli " + old + "\n"},
		},
		Files: map[string]string{"/etc/os-release": "ID=ubuntu\nPRETTY_NAME=\"Ubuntu 24.04.5 LTS\"\n"},
	}
	f.OnRun = func(k string) {
		switch {
		case strings.Contains(k, "apt-get download"):
			dir := strings.TrimPrefix(strings.Fields(k)[3], "")
			f.Files[dir+"/php8.3-cli_"+old+"_amd64.deb"] = "deb"
		case strings.HasPrefix(k, "apt-get install --only-upgrade"):
			f.Cmds["/usr/bin/php8.3 -v"] = sys.FakeResult{Out: "PHP 8.3.37 (cli)\n"}
			f.Cmds["dpkg-query -W "+pkgmgr.DpkgFormat+" php8.3-cli"] = sys.FakeResult{Out: "ii  php8.3-cli " + new + "\n"}
		case strings.HasPrefix(k, "apt-get install --allow-downgrades"):
			f.Cmds["/usr/bin/php8.3 -v"] = sys.FakeResult{Out: "PHP 8.3.14 (cli)\n"}
		}
	}
	return f
}

func newUpstream() *fakeUpstream {
	return &fakeUpstream{
		lines: map[string][]upstream.Line{"php": {
			{Name: "8.4", Latest: "8.4.27", EOLFrom: "2028-12-31"},
			{Name: "8.3", Latest: "8.3.36", EOLFrom: "2027-12-31"},
		}},
		details: map[string]upstream.Line{
			"php/8.3": {Name: "8.3", Latest: "8.3.37", LatestSecurity: "8.3.37", SecurityFeed: true, EOLFrom: "2027-12-31"},
			"php/8.4": {Name: "8.4", Latest: "8.4.28", LatestSecurity: "8.4.28", SecurityFeed: true, EOLFrom: "2028-12-31"},
		},
		raw: map[string]string{},
	}
}

func deps(s sys.System, up *fakeUpstream) Deps {
	return Deps{
		Sys: s, Upstream: up,
		Hostname:         func() (string, error) { return "web-1", nil },
		Now:              func() time.Time { return time.Date(2026, 11, 23, 9, 0, 0, 0, time.UTC) },
		Getenv:           func(string) string { return "" },
		Stdin:            strings.NewReader(""),
		IsTerminal:       func() bool { return false },
		Lock:             func() (func(), error) { return func() {}, nil },
		Sleep:            func(time.Duration) {},
		StateDir:         "/state",
		Version:          "v0.1.0-test",
		EmbeddedBaseline: []byte(testBaseline),
	}
}

func run(d Deps, args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := Run(context.Background(), args, &out, &errb, d)
	return code, out.String(), errb.String()
}

func TestStatusUsesOfficialDetailAndBaseline(t *testing.T) {
	code, out, _ := run(deps(phpHost(), newUpstream()), "status")
	if code != 3 {
		t.Fatalf("exit = %d, want 3\n%s", code, out)
	}
	for _, want := range []string{"host: web-1 · Ubuntu 24.04.5 LTS · apt", "built into patchctl v0.1.0-test (updated 2026-11-01)", "php@8.3", "8.3.14", "8.3.37", "8.3.35", "SECURITY", "sudo patchctl upgrade"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestStatusJSON(t *testing.T) {
	code, out, _ := run(deps(phpHost(), newUpstream()), "status", "--json")
	var rep struct {
		Host, OS       string
		PackageManager string `json:"package_manager"`
		Rows           []map[string]any
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	r := rep.Rows[0]
	if code != 3 || rep.Host != "web-1" || rep.PackageManager != "apt" || r["latest_security"] != "8.3.37" || r["baseline_min"] != "8.3.35" || r["target_line"] != "8.4" {
		t.Fatalf("code=%d %+v", code, rep)
	}
}

func TestBaselineSourcesInOrder(t *testing.T) {
	up := newUpstream()
	host := phpHost()
	d := deps(host, up)
	const url = "https://raw.githubusercontent.com/example/patchctl/main/baseline.json"

	// The baked-in URL wins over the embedded copy.
	up.raw[url] = strings.Replace(testBaseline, "2026-11-01", "2026-11-20", 1)
	d.BaselineURL = url
	if _, out, _ := run(d, "status"); !strings.Contains(out, url+" (updated 2026-11-20)") {
		t.Fatalf("want URL baseline:\n%s", out)
	}
	// /etc/patchctl/baseline.json wins over the URL.
	host.Files[etcBaseline] = strings.Replace(testBaseline, "2026-11-01", "2026-11-21", 1)
	if _, out, _ := run(d, "status"); !strings.Contains(out, etcBaseline+" (updated 2026-11-21)") {
		t.Fatalf("want /etc baseline:\n%s", out)
	}
	// An automatic URL that fails falls back to the embedded copy with a warning.
	delete(host.Files, etcBaseline)
	delete(up.raw, url)
	if _, out, _ := run(d, "status"); !strings.Contains(out, "built into patchctl") || !strings.Contains(out, "warning: baseline") {
		t.Fatalf("want embedded fallback with warning:\n%s", out)
	}
	// An explicit --baseline that fails is an error.
	if code, _, errOut := run(d, "status", "--baseline", "/nope.json"); code != 1 || !strings.Contains(errOut, "/nope.json") {
		t.Fatalf("code=%d err=%q", code, errOut)
	}
	if code, _, errOut := run(d, "status", "--baseline", "http://insecure/b.json"); code != 1 || !strings.Contains(errOut, "plain-http") {
		t.Fatalf("code=%d err=%q", code, errOut)
	}
}

func TestPlanShowsPatchAndJump(t *testing.T) {
	code, out, errOut := run(deps(phpHost(), newUpstream()), "plan", "php")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	for _, want := range []string{"[1] PATCH", "8.3.14 → 8.3.37", "sudo patchctl apply php@8.3 --patch", "[2] JUMP", "line 8.3 → 8.4", "baseline target",
		"sudo patchctl apply php@8.3 --jump --line 8.4"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestPlanFlags(t *testing.T) {
	d := deps(phpHost(), newUpstream())
	if _, out, _ := run(d, "plan", "php@8.3", "--patch"); strings.Contains(out, "JUMP") || !strings.Contains(out, "PATCH") {
		t.Fatalf("--patch:\n%s", out)
	}
	_, out, _ := run(d, "plan", "php", "--jump", "--line", "8.4", "--json")
	var plans []struct {
		TargetReason string `json:"target_reason"`
		Options      []struct {
			Kind      string
			ToLine    string `json:"to_line"`
			Automated bool
			Steps     []struct{ Kind string }
		} `json:"options"`
	}
	if err := json.Unmarshal([]byte(out), &plans); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if len(plans) != 1 || plans[0].TargetReason != "--line" || len(plans[0].Options) != 1 || plans[0].Options[0].Kind != "jump" || !plans[0].Options[0].Automated {
		t.Fatalf("plans = %+v", plans)
	}
	if code, _, _ := run(d, "plan", "php", "--patch", "--jump"); code != 1 {
		t.Fatal("--patch with --jump must fail")
	}
	if code, _, errOut := run(d, "plan"); code != 1 || !strings.Contains(errOut, "plan needs a tool") {
		t.Fatalf("no tool: %d %q", code, errOut)
	}
	if code, _, errOut := run(d, "plan", "java"); code != 1 || !strings.Contains(errOut, "not installed") {
		t.Fatalf("missing tool: %d %q", code, errOut)
	}
	if code, _, errOut := run(d, "plan", "php@7.4"); code != 1 || !strings.Contains(errOut, "not installed") {
		t.Fatalf("selector: %d %q", code, errOut)
	}
}

// apply runs the patch, journals it, and rollback puts the saved .deb back.
func TestApplyHistoryRollback(t *testing.T) {
	host := phpHost()
	d := deps(host, newUpstream())
	code, out, errOut := run(d, "apply", "php", "--patch", "--yes")
	if code != 0 || !strings.Contains(out, "✓ php@8.3 8.3.14 → 8.3.37") {
		t.Fatalf("apply: %d\n%s\n%s", code, out, errOut)
	}
	ran := strings.Join(host.Ran, "\n")
	for _, want := range []string{"apt-get update", "apt-get download php8.3-cli=" + old, "apt-get install --only-upgrade -y -q", "php8.3-cli=" + new} {
		if !strings.Contains(ran, want) {
			t.Errorf("missing %q in:\n%s", want, ran)
		}
	}
	if _, out, _ := run(d, "history"); !strings.Contains(out, "php@8.3  patch  8.3.14 → 8.3.37  succeeded") {
		t.Fatalf("history:\n%s", out)
	}
	code, out, errOut = run(d, "rollback", "--yes")
	if code != 0 || !strings.Contains(out, "✓ php@8.3 is back on 8.3.14") || !strings.Contains(host.Ran[len(host.Ran)-1], "apt-get install --allow-downgrades") {
		t.Fatalf("rollback: %d\n%s\n%s", code, out, errOut)
	}
	if _, out, _ := run(d, "history"); !strings.Contains(out, "rolled-back") {
		t.Fatalf("history:\n%s", out)
	}
	if code, _, errOut := run(d, "rollback", "--yes"); code != 1 || !strings.Contains(errOut, "no successful run") {
		t.Fatalf("%d %q", code, errOut)
	}
}

func TestApplyGuards(t *testing.T) {
	host := phpHost()
	d := deps(host, newUpstream())
	if code, _, errOut := run(d, "apply", "php"); code != 1 || !strings.Contains(errOut, "--patch") {
		t.Fatalf("no kind: %d %q", code, errOut)
	}
	if code, _, errOut := run(d, "apply", "php", "--patch"); code != 1 || !strings.Contains(errOut, "pass --yes") {
		t.Fatalf("non-terminal without --yes: %d %q", code, errOut)
	}
	host.Euid = 1000
	if code, _, errOut := run(d, "apply", "php", "--patch", "--yes"); code != 1 || !strings.Contains(errOut, "as root") {
		t.Fatalf("non-root: %d %q", code, errOut)
	}
	host.Euid = 0
	d.Lock = func() (func(), error) { return nil, errors.New("another patchctl run is changing this host") }
	if code, _, errOut := run(d, "apply", "php", "--patch", "--yes"); code != 1 || !strings.Contains(errOut, "another patchctl run") {
		t.Fatalf("lock: %d %q", code, errOut)
	}
	if len(host.Ran) != 0 {
		t.Fatalf("nothing may run: %v", host.Ran)
	}
}

func TestUpgradeInteractive(t *testing.T) {
	host := phpHost()
	d := deps(host, newUpstream())
	d.IsTerminal = func() bool { return true }
	d.Stdin = strings.NewReader("9\n1\ny\n")
	code, out, errOut := run(d, "upgrade", "--no-refresh")
	if code != 0 {
		t.Fatalf("%d\n%s\n%s", code, out, errOut)
	}
	for _, want := range []string{"INSTALL  VERSION  SOURCE  STATUS", "php@8.3  8.3.14   ondrej  SECURITY", "Available upgrades:", "1  php@8.3  patch  8.3.14 → 8.3.37",
		"2  php@8.3  jump   8.3.14 → 8.4.28", `not a choice: "9"`, "Apply patch 8.3.14 → 8.3.37 on php@8.3? [y/N]", "✓ php@8.3", "Summary:", "done"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(strings.Join(host.Ran, "\n"), "apt-get update") {
		t.Error("--no-refresh must not refresh")
	}
}

func TestUpgradeNonInteractive(t *testing.T) {
	d := deps(phpHost(), newUpstream())
	if code, _, errOut := run(d, "upgrade"); code != 1 || !strings.Contains(errOut, "not a terminal") {
		t.Fatalf("%d %q", code, errOut)
	}
	code, out, errOut := run(d, "upgrade", "--security", "--yes")
	if code != 0 || !strings.Contains(out, "✓ php@8.3 8.3.14 → 8.3.37") || strings.Contains(out, "jump 8.3.14 → 8.4.28  done") {
		t.Fatalf("%d\n%s\n%s", code, out, errOut)
	}
}

func TestBaselineCheckAndSuggest(t *testing.T) {
	host := phpHost()
	host.Files["baseline.json"] = testBaseline
	host.Files["bad.json"] = `{"schema_version":1,"tools":{"php":{"target_line":"9.9","allowed":{"8.3":"8.3.1"}}}}`
	d := deps(host, newUpstream())

	if code, out, _ := run(d, "baseline", "check", "baseline.json"); code != 0 || !strings.Contains(out, "valid (1 tools") {
		t.Fatalf("check: %d %q", code, out)
	}
	if code, _, errOut := run(d, "baseline", "check", "bad.json"); code != 1 || !strings.Contains(errOut, "target_line") {
		t.Fatalf("check bad: %d %q", code, errOut)
	}
	var written []byte
	d.WriteFile = func(_ string, b []byte) error { written = b; return nil }
	code, _, errOut := run(d, "baseline", "suggest", "--baseline", "baseline.json", "--write", "baseline.json", "--exit-code")
	if code != 2 {
		t.Fatalf("suggest exit = %d (want 2: changes)\n%s", code, errOut)
	}
	for _, want := range []string{"php 8.3: 8.3.35 → 8.3.37", "php 8.4: 8.4.20 → 8.4.28", "wrote baseline.json"} {
		if !strings.Contains(errOut, want) {
			t.Errorf("missing %q in:\n%s", want, errOut)
		}
	}
	if !strings.Contains(string(written), `"8.3": "8.3.37"`) || !strings.Contains(string(written), `"updated": "2026-11-23"`) {
		t.Fatalf("written:\n%s", written)
	}
}

func TestMisc(t *testing.T) {
	d := deps(&sys.Fake{}, newUpstream())
	if code, out, _ := run(d, "status"); code != 0 || !strings.Contains(out, "No supported tools found") || !strings.Contains(out, "no supported package manager") {
		t.Fatalf("empty host: %d %q", code, out)
	}
	if code, _, errOut := run(d, "status", "--tool", "ruby"); code != 1 || !strings.Contains(errOut, "unknown tool") {
		t.Fatalf("unknown tool: %d %q", code, errOut)
	}
	if code, out, _ := run(d, "version"); code != 0 || strings.TrimSpace(out) != "v0.1.0-test" {
		t.Fatalf("version: %d %q", code, out)
	}
	if code, out, _ := run(d, "history"); code != 0 || !strings.Contains(out, "No runs yet") {
		t.Fatalf("history: %d %q", code, out)
	}
	if code, _, _ := run(d, "explode"); code != 1 {
		t.Fatal("unknown command must exit 1")
	}
	if got, err := pick([]entry{{n: 1}, {n: 2}, {n: 3}}, "1-2,3"); err != nil || len(got) != 3 {
		t.Fatalf("pick %v %v", got, err)
	}
}
