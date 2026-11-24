package report

import (
	"strings"
	"testing"

	"github.com/tejaspratap/patchctl/internal/baseline"
	"github.com/tejaspratap/patchctl/internal/detect"
	"github.com/tejaspratap/patchctl/internal/upstream"
)

var php83 = upstream.Line{Name: "8.3", EOLFrom: "2027-12-31", Latest: "8.3.37", LatestSecurity: "8.3.35", SecurityFeed: true}

func ondrej(v string) detect.Installation {
	return detect.Installation{Tool: "php", Version: v, Line: "8.3", Source: detect.SourceOndrej}
}

func TestEvaluateUpstream(t *testing.T) {
	in := Input{Line: php83, LineFound: true, HaveData: true, Recommended: "8.6"}
	cases := []struct {
		name string
		inst detect.Installation
		in   Input
		want Status
	}{
		{"below latest security", ondrej("8.3.14"), in, StatusSecurity},
		{"at security, below latest", ondrej("8.3.35"), in, StatusUpdate},
		{"up to date", ondrej("8.3.37"), in, StatusOK},
		{"eol line", ondrej("8.3.37"), Input{Line: upstream.Line{Name: "8.3", EOL: true, EOLFrom: "2025-12-31"}, LineFound: true, HaveData: true}, StatusEOL},
		{"line missing", ondrej("7.4.33"), Input{HaveData: true}, StatusUnknown},
		{"no data", ondrej("8.3.14"), Input{}, StatusUnknown},
		{"probe error", detect.Installation{Tool: "php", Err: "exit status 139"}, in, StatusUnknown},
	}
	for _, c := range cases {
		if got := Evaluate(c.inst, c.in).Status; got != c.want {
			t.Errorf("%s: status = %s, want %s", c.name, got, c.want)
		}
	}
	row := Evaluate(ondrej("8.3.14"), in)
	if row.LatestSecurity != "8.3.35" || row.LatestInLine != "8.3.37" || row.TargetLine != "8.6" || row.LineEOL != "2027-12-31" {
		t.Errorf("row = %+v", row)
	}
}

func TestEvaluateNoSecurityFeedSaysSo(t *testing.T) {
	l := upstream.Line{Name: "29", Latest: "29.10.0"}
	row := Evaluate(detect.Installation{Tool: "docker", Version: "29.1.0", Line: "29", Source: detect.SourceDocker},
		Input{Line: l, LineFound: true, HaveData: true})
	if row.Status != StatusUpdate || !strings.Contains(strings.Join(row.Notes, " "), "no machine-readable security data") {
		t.Fatalf("got %s %v", row.Status, row.Notes)
	}
}

func TestEvaluateDistroUsesAptAndHidesUpstreamColumns(t *testing.T) {
	base := detect.Installation{Tool: "php", Version: "8.3.6", Line: "8.3", Source: detect.SourceDistro,
		Package: "php8.3-cli", PkgInstalled: "8.3.6-0ubuntu0.24.04.5"}
	in := Input{Line: php83, LineFound: true, HaveData: true}

	sec := base
	sec.PkgCandidate, sec.CandidateSecurity = "8.3.6-0ubuntu0.24.04.6", true
	if got := Evaluate(sec, in).Status; got != StatusSecurity {
		t.Errorf("apt security candidate: got %s", got)
	}
	cur := base
	cur.PkgCandidate = base.PkgInstalled
	row := Evaluate(cur, in)
	if row.Status != StatusOK || row.LatestInLine != "" || row.LatestSecurity != "" {
		t.Errorf("distro at candidate: status %s, latest %q/%q (must be blank)", row.Status, row.LatestInLine, row.LatestSecurity)
	}
}

// Alpine ships new upstream releases, so upstream security data applies to
// a distro candidate whose upstream version moved past the fix.
func TestEvaluateDistroShippingUpstreamFix(t *testing.T) {
	inst := detect.Installation{Tool: "php", Version: "8.3.14", Line: "8.3", Source: detect.SourceDistro,
		Package: "php83", PkgInstalled: "8.3.14-r0", PkgCandidate: "8.3.37-r0"}
	row := Evaluate(inst, Input{Line: php83, LineFound: true, HaveData: true, Manager: "apk"})
	if row.Status != StatusSecurity || row.LatestSecurity != php83.LatestSecurity {
		t.Fatalf("%+v", row)
	}
	inst.PkgCandidate = "8.3.15-r0" // newer, but not yet the fix
	if got := Evaluate(inst, Input{Line: php83, LineFound: true, HaveData: true}).Status; got != StatusUpdate {
		t.Fatalf("got %s", got)
	}
}

func TestEvaluateBaseline(t *testing.T) {
	in := Input{Line: php83, LineFound: true, HaveData: true, Recommended: "8.6"}
	cases := []struct {
		name    string
		inst    detect.Installation
		verdict baseline.Verdict
		want    Status
		min     string
	}{
		{"compliant keeps upstream status", ondrej("8.3.37"), baseline.Verdict{Kind: baseline.Compliant, Minimum: "8.3.37", TargetLine: "8.4"}, StatusOK, "8.3.37"},
		{"below minimum outranks update", ondrej("8.3.35"), baseline.Verdict{Kind: baseline.BelowMinimum, Minimum: "8.3.37", TargetLine: "8.4", Note: "below"}, StatusBelowBaseline, "8.3.37"},
		{"security outranks below minimum", ondrej("8.3.14"), baseline.Verdict{Kind: baseline.BelowMinimum, Minimum: "8.3.37", TargetLine: "8.4"}, StatusSecurity, "8.3.37"},
		{"unapproved line", ondrej("8.3.37"), baseline.Verdict{Kind: baseline.UnapprovedLine, TargetLine: "8.4", Note: "nope"}, StatusUnapproved, "not approved"},
	}
	for _, c := range cases {
		v := c.verdict
		in.Baseline = &v
		row := Evaluate(c.inst, in)
		if row.Status != c.want || row.BaselineMin != c.min || row.TargetLine != "8.4" {
			t.Errorf("%s: status=%s min=%q target=%q", c.name, row.Status, row.BaselineMin, row.TargetLine)
		}
	}
}
