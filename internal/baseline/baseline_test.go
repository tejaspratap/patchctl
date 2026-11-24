package baseline

import (
	"strings"
	"testing"

	"github.com/tejaspratap/patchctl/internal/detect"
	"github.com/tejaspratap/patchctl/internal/upstream"
)

const sample = `{
  "schema_version": 1,
  "updated": "2026-11-01",
  "tools": {
    "php":  {"target_line": "8.4", "allowed": {"8.3": "8.3.35", "8.4": "8.4.20"}, "allow_distro": true},
    "node": {"target_line": "24", "allowed": {"24": "24.22.2"}, "allow_distro": false}
  }
}`

func mustParse(t *testing.T, s string) File {
	t.Helper()
	f, err := Parse([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestParseValid(t *testing.T) {
	f := mustParse(t, sample)
	if f.Tools["php"].TargetLine != "8.4" || f.Tools["php"].Allowed["8.3"] != "8.3.35" {
		t.Fatalf("got %+v", f)
	}
}

func TestParseRejects(t *testing.T) {
	cases := map[string]string{
		"unknown field":           `{"schema_version":1,"tools":{},"extra":1}`,
		"wrong schema":            `{"schema_version":2,"tools":{}}`,
		"unknown tool":            `{"schema_version":1,"tools":{"ruby":{"target_line":"3.3","allowed":{"3.3":"3.3.0"}}}}`,
		"target not allowed":      `{"schema_version":1,"tools":{"php":{"target_line":"8.4","allowed":{"8.3":"8.3.1"}}}}`,
		"minimum in wrong line":   `{"schema_version":1,"tools":{"php":{"target_line":"8.3","allowed":{"8.3":"8.4.1"}}}}`,
		"minimum not a version":   `{"schema_version":1,"tools":{"node":{"target_line":"24","allowed":{"24":"latest"}}}}`,
		"no allowed lines at all": `{"schema_version":1,"tools":{"node":{"target_line":"24","allowed":{}}}}`,
	}
	for name, in := range cases {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestCheck(t *testing.T) {
	f := mustParse(t, sample)
	php := func(v, line string, src detect.Source) detect.Installation {
		return detect.Installation{Tool: "php", Version: v, Line: line, Source: src}
	}
	cases := []struct {
		name string
		inst detect.Installation
		want Kind
	}{
		{"compliant", php("8.3.37", "8.3", detect.SourceOndrej), Compliant},
		{"below minimum", php("8.3.14", "8.3", detect.SourceOndrej), BelowMinimum},
		{"unapproved line", php("8.1.34", "8.1", detect.SourceOndrej), UnapprovedLine},
		{"distro allowed", php("8.3.6", "8.3", detect.SourceDistro), DistroAllowed},
		{"distro not allowed", detect.Installation{Tool: "node", Version: "18.19.1", Line: "18", Source: detect.SourceDistro}, DistroNotAllowed},
		{"no policy", detect.Installation{Tool: "nginx", Version: "1.30.7", Line: "1.30", Source: detect.SourceNginxOrg}, NoPolicy},
		{"probe failed", detect.Installation{Tool: "php", Err: "boom"}, NoPolicy},
	}
	for _, c := range cases {
		v := f.Check(c.inst)
		if v.Kind != c.want {
			t.Errorf("%s: kind = %v, want %v (%+v)", c.name, v.Kind, c.want, v)
		}
	}
	if v := f.Check(php("8.3.14", "8.3", detect.SourceOndrej)); v.Minimum != "8.3.35" || v.TargetLine != "8.4" {
		t.Errorf("verdict fields: %+v", v)
	}
}

func TestSuggestRaisesMinimumsOnly(t *testing.T) {
	f := mustParse(t, sample)
	cat := map[string]ToolCatalog{
		"php": {Recommended: "8.6", Lines: []upstream.Line{
			{Name: "8.4", Latest: "8.4.28", LatestSecurity: "8.4.27", SecurityFeed: true},
			{Name: "8.3", Latest: "8.3.37", LatestSecurity: "8.3.37", SecurityFeed: true, EOL: true, EOLFrom: "2027-12-31"},
		}},
		"node": {Recommended: "24", Lines: []upstream.Line{
			{Name: "24", Latest: "24.22.3", LatestSecurity: "24.22.1", SecurityFeed: true}, // older than current minimum
		}},
	}
	out, changes, advice := Suggest(f, cat, false, "2026-11-23")

	if out.Tools["php"].Allowed["8.4"] != "8.4.27" || out.Tools["php"].Allowed["8.3"] != "8.3.37" {
		t.Errorf("php minimums = %v", out.Tools["php"].Allowed)
	}
	if out.Tools["node"].Allowed["24"] != "24.22.2" {
		t.Errorf("node minimum must never be lowered, got %v", out.Tools["node"].Allowed)
	}
	if out.Tools["php"].TargetLine != "8.4" {
		t.Error("Suggest must not change target lines")
	}
	if len(changes) != 2 || out.Updated != "2026-11-23" {
		t.Errorf("changes=%+v updated=%s", changes, out.Updated)
	}
	joined := strings.Join(advice, "\n")
	if !strings.Contains(joined, "8.3: line is end-of-life") || !strings.Contains(joined, "recommends line 8.6") {
		t.Errorf("advice = %v", advice)
	}
	if f.Tools["php"].Allowed["8.3"] != "8.3.35" {
		t.Error("Suggest must not mutate its input")
	}

	latest, _, _ := Suggest(f, cat, true, "2026-11-23")
	if latest.Tools["php"].Allowed["8.4"] != "8.4.28" {
		t.Errorf("useLatest: got %v", latest.Tools["php"].Allowed)
	}
}

func TestMarshalRoundTrip(t *testing.T) {
	f := mustParse(t, sample)
	b, err := f.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(b); err != nil {
		t.Fatalf("marshalled baseline does not parse: %v\n%s", err, b)
	}
}
