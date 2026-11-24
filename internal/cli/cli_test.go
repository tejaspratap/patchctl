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

func phpHost() *sys.Fake {
	return &sys.Fake{
		Paths: map[string]string{"php": "/usr/bin/php8.3"},
		Cmds: map[string]sys.FakeResult{
			"/usr/bin/php8.3 -v":            {Out: "PHP 8.3.14 (cli)\n"},
			"dpkg-query -S /usr/bin/php8.3": {Err: errors.New("not owned")},
		},
	}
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
	for _, want := range []string{"built into patchctl v0.1.0-test (updated 2026-11-01)", "8.3.14", "8.3.37", "8.3.35", "8.4", "SECURITY", "patchctl plan"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestStatusJSON(t *testing.T) {
	code, out, _ := run(deps(phpHost(), newUpstream()), "status", "--json")
	var rep struct {
		Host string `json:"host"`
		Rows []struct {
			Status, LatestSecurity, BaselineMin, TargetLine string
		} `json:"rows"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	var raw struct {
		Rows []map[string]any `json:"rows"`
	}
	_ = json.Unmarshal([]byte(out), &raw)
	r := raw.Rows[0]
	if code != 3 || rep.Host != "web-1" || r["latest_security"] != "8.3.37" || r["baseline_min"] != "8.3.35" || r["target_line"] != "8.4" {
		t.Fatalf("code=%d row=%v", code, r)
	}
}

func TestStatusNoBaseline(t *testing.T) {
	_, out, _ := run(deps(phpHost(), newUpstream()), "status", "--no-baseline")
	if strings.Contains(out, "baseline:") || !strings.Contains(out, "8.4") { // target falls back to upstream newest
		t.Fatalf("out:\n%s", out)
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
	host.Files = map[string]string{etcBaseline: strings.Replace(testBaseline, "2026-11-01", "2026-11-21", 1)}
	if _, out, _ := run(d, "status"); !strings.Contains(out, etcBaseline+" (updated 2026-11-21)") {
		t.Fatalf("want /etc baseline:\n%s", out)
	}

	// An automatic URL that fails falls back to the embedded copy with a warning.
	host.Files = nil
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
	for _, want := range []string{"[1] PATCH", "8.3.14 → 8.3.37", "[2] JUMP", "line 8.3 → 8.4", "baseline target", "by hand"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestPlanFlags(t *testing.T) {
	d := deps(phpHost(), newUpstream())
	if _, out, _ := run(d, "plan", "php", "--patch"); strings.Contains(out, "JUMP") || !strings.Contains(out, "PATCH") {
		t.Fatalf("--patch:\n%s", out)
	}
	_, out, _ := run(d, "plan", "php", "--jump", "--line", "8.4", "--json")
	var plans []struct {
		TargetReason string                          `json:"target_reason"`
		Options      []struct{ Kind, ToLine string } `json:"options"`
	}
	if err := json.Unmarshal([]byte(out), &plans); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if len(plans) != 1 || plans[0].TargetReason != "--line" || len(plans[0].Options) != 1 || plans[0].Options[0].Kind != "jump" {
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
}

func TestBaselineCheckAndSuggest(t *testing.T) {
	host := phpHost()
	host.Files = map[string]string{"baseline.json": testBaseline, "bad.json": `{"schema_version":1,"tools":{"php":{"target_line":"9.9","allowed":{"8.3":"8.3.1"}}}}`}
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

func TestApplyNotYet(t *testing.T) {
	code, _, errOut := run(deps(phpHost(), newUpstream()), "apply", "php", "--patch")
	if code != 1 || !strings.Contains(errOut, "patchctl plan <tool>") {
		t.Fatalf("%d %q", code, errOut)
	}
}

func TestMisc(t *testing.T) {
	d := deps(&sys.Fake{}, newUpstream())
	if code, out, _ := run(d, "status"); code != 0 || !strings.Contains(out, "No supported tools found") {
		t.Fatalf("empty host: %d %q", code, out)
	}
	if code, _, errOut := run(d, "status", "--tool", "ruby"); code != 1 || !strings.Contains(errOut, "unknown tool") {
		t.Fatalf("unknown tool: %d %q", code, errOut)
	}
	if code, out, _ := run(d, "version"); code != 0 || strings.TrimSpace(out) != "v0.1.0-test" {
		t.Fatalf("version: %d %q", code, out)
	}
	if code, _, _ := run(d, "explode"); code != 1 {
		t.Fatal("unknown command must exit 1")
	}
}
