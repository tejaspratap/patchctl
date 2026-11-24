package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"
)

// Report is the whole `patchctl status` result. SchemaVersion changes only
// on breaking changes to the JSON shape.
type Report struct {
	SchemaVersion   int       `json:"schema_version"`
	Host            string    `json:"host"`
	GeneratedAt     time.Time `json:"generated_at"`
	PatchctlVersion string    `json:"patchctl_version"`
	OS              string    `json:"os,omitempty"`
	PackageManager  string    `json:"package_manager,omitempty"`
	Baseline        string    `json:"baseline,omitempty"` // where the baseline came from
	Rows            []Row     `json:"rows"`
	Warnings        []string  `json:"warnings,omitempty"`
}

// Worst returns the most severe status in the report (OK when empty).
func (r Report) Worst() Status {
	w := StatusOK
	for _, row := range r.Rows {
		if row.Status.Severity() > w.Severity() {
			w = row.Status
		}
	}
	return w
}

// ExitCode maps the worst status to the documented exit code:
// 0 ok, 2 optional update or unknown, 3 action required.
func ExitCode(s Status) int {
	switch s {
	case StatusOK:
		return 0
	case StatusUpdate, StatusUnknown:
		return 2
	default:
		return 3
	}
}

func WriteJSON(w io.Writer, r Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

func WriteTable(w io.Writer, r Report) error {
	if r.OS != "" {
		fmt.Fprintf(w, "host: %s · %s · %s\n", dash(r.Host), r.OS, dash(r.PackageManager))
	}
	if r.Baseline != "" {
		fmt.Fprintf(w, "baseline: %s\n", r.Baseline)
	}
	if r.OS != "" || r.Baseline != "" {
		fmt.Fprintln(w)
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "TOOL\tINSTALLED\tSOURCE\tLATEST SECURITY\tLATEST IN LINE\tBASELINE MIN\tTARGET LINE\tLINE EOL\tSTATUS")
	for _, row := range r.Rows {
		sec := row.LatestSecurity
		if sec == "" && row.LatestInLine != "" && !row.SecurityFeed {
			sec = "no feed"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			RowName(row), dash(row.Version), dash(string(row.Source)), dash(sec), dash(row.LatestInLine),
			dash(row.BaselineMin), dash(row.TargetLine), dash(row.LineEOL), label(row.Status))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	first := true
	for _, row := range r.Rows {
		for _, n := range row.Notes {
			if first {
				fmt.Fprintln(w)
				first = false
			}
			fmt.Fprintf(w, "  %s: %s\n", RowName(row), n)
		}
	}
	if len(r.Warnings) > 0 {
		fmt.Fprintln(w)
	}
	for _, warn := range r.Warnings {
		fmt.Fprintf(w, "warning: %s\n", warn)
	}
	if r.Worst().Severity() >= StatusUpdate.Severity() {
		fmt.Fprintln(w, "\nNext: `sudo patchctl upgrade` lists the upgrades and applies the ones you pick; `patchctl plan <tool>` shows the details.")
	}
	return nil
}

// RowName is how commands address the install: "php@8.5", "node@deploy".
func RowName(r Row) string { return r.ID() }

func label(s Status) string {
	if s == StatusOK || s == StatusUnknown {
		return string(s)
	}
	return strings.ToUpper(string(s)) // UPDATE / SECURITY / EOL ... stand out
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
