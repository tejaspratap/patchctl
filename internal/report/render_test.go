package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/tejaspratap/patchctl/internal/detect"
)

func sampleReport() Report {
	return Report{
		SchemaVersion: 1, Host: "web-1", PatchctlVersion: "v0.1.0", Baseline: "baseline.json (updated 2026-11-23)",
		GeneratedAt: time.Date(2026, 11, 23, 9, 0, 0, 0, time.UTC),
		Rows: []Row{
			{Installation: detect.Installation{Tool: "php", Version: "8.3.14", Line: "8.3", Source: detect.SourceOndrej},
				LatestSecurity: "8.3.37", LatestInLine: "8.3.37", SecurityFeed: true, BaselineMin: "8.3.37",
				TargetLine: "8.4", LineEOL: "2027-12-31", Status: StatusSecurity},
			{Installation: detect.Installation{Tool: "node", User: "webapp", Version: "20.11.0", Line: "20", Source: detect.SourceNvm},
				LatestInLine: "20.20.2", SecurityFeed: true, TargetLine: "24", Status: StatusEOL, Notes: []string{"line 20 reached end of life"}},
			{Installation: detect.Installation{Tool: "docker", Version: "29.1.0", Line: "29", Source: detect.SourceDocker},
				LatestInLine: "29.10.0", Status: StatusUpdate},
		},
		Warnings: []string{"apt package lists are 3 days old"},
	}
}

func TestWriteTable(t *testing.T) {
	var b bytes.Buffer
	if err := WriteTable(&b, sampleReport()); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		"baseline: baseline.json", "LATEST SECURITY", "BASELINE MIN", "TARGET LINE",
		"php", "8.3.37", "SECURITY", "node (webapp)", "EOL", "no feed",
		"line 20 reached end of life", "warning: apt package lists", "patchctl plan <tool>",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("table missing %q:\n%s", want, out)
		}
	}
}

func TestWriteJSONRoundTrip(t *testing.T) {
	var b bytes.Buffer
	if err := WriteJSON(&b, sampleReport()); err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(b.Bytes(), &got); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, b.String())
	}
	first := got["rows"].([]any)[0].(map[string]any)
	if first["tool"] != "php" || first["status"] != "security" || first["latest_security"] != "8.3.37" || first["baseline_min"] != "8.3.37" {
		t.Fatalf("row fields not flattened as expected: %v", first)
	}
}

func TestWorstAndExitCode(t *testing.T) {
	r := sampleReport()
	if r.Worst() != StatusEOL || ExitCode(r.Worst()) != 3 {
		t.Fatalf("worst = %s", r.Worst())
	}
	want := map[Status]int{
		StatusOK: 0, StatusUnknown: 2, StatusUpdate: 2,
		StatusUnapproved: 3, StatusBelowBaseline: 3, StatusSecurity: 3, StatusEOL: 3,
	}
	for s, code := range want {
		if ExitCode(s) != code {
			t.Errorf("ExitCode(%s) = %d, want %d", s, ExitCode(s), code)
		}
	}
	if (Report{}).Worst() != StatusOK {
		t.Fatal("empty report must be OK")
	}
}
