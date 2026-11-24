// Package report turns detected installations, upstream line data and the
// team baseline into a status per installation, and renders the result.
package report

import (
	"fmt"

	"github.com/tejaspratap/patchctl/internal/baseline"
	"github.com/tejaspratap/patchctl/internal/detect"
	"github.com/tejaspratap/patchctl/internal/upstream"
	"github.com/tejaspratap/patchctl/internal/version"
)

type Status string

const (
	StatusOK            Status = "ok"
	StatusUnknown       Status = "unknown"
	StatusUpdate        Status = "update"
	StatusUnapproved    Status = "unapproved"
	StatusBelowBaseline Status = "below-baseline"
	StatusSecurity      Status = "security"
	StatusEOL           Status = "eol"
)

// Severity orders statuses for picking the worst one.
func (s Status) Severity() int {
	switch s {
	case StatusOK:
		return 0
	case StatusUnknown:
		return 1
	case StatusUpdate:
		return 2
	case StatusUnapproved:
		return 3
	case StatusBelowBaseline:
		return 4
	case StatusSecurity:
		return 5
	case StatusEOL:
		return 6
	}
	return 1
}

// Row is one installation with its verdict.
type Row struct {
	detect.Installation
	LatestSecurity string   `json:"latest_security,omitempty"`
	LatestInLine   string   `json:"latest_in_line,omitempty"`
	SecurityFeed   bool     `json:"security_feed"`
	LineEOL        string   `json:"line_eol,omitempty"`
	BaselineMin    string   `json:"baseline_min,omitempty"`
	TargetLine     string   `json:"target_line,omitempty"`
	Status         Status   `json:"status"`
	Notes          []string `json:"notes,omitempty"`
}

// Input is everything Evaluate needs besides the installation.
type Input struct {
	Line        upstream.Line // detailed data for the installed line
	LineFound   bool
	HaveData    bool   // upstream returned any lines for this tool
	Recommended string // upstream-recommended line
	Baseline    *baseline.Verdict
}

// Evaluate decides the status of one installation.
func Evaluate(inst detect.Installation, in Input) Row {
	row := Row{Installation: inst, Status: StatusUnknown, TargetLine: in.Recommended}
	if in.Baseline != nil && in.Baseline.TargetLine != "" {
		row.TargetLine = in.Baseline.TargetLine
	}
	if inst.Err != "" {
		row.Notes = append(row.Notes, inst.Err)
		return row
	}
	if in.LineFound {
		row.LineEOL = in.Line.EOLFrom
	}
	if inst.Source.UsesAptVersions() {
		evaluateApt(&row, in)
	} else {
		evaluateUpstream(&row, in)
	}
	applyBaseline(&row, in.Baseline)
	return row
}

func evaluateUpstream(row *Row, in Input) {
	if !in.HaveData {
		row.Notes = append(row.Notes, "no upstream release data")
		return
	}
	if !in.LineFound {
		row.Notes = append(row.Notes, fmt.Sprintf("release line %s not found upstream (very old or unofficial build?)", row.Line))
		return
	}
	l := in.Line
	row.LatestInLine, row.LatestSecurity, row.SecurityFeed = l.Latest, l.LatestSecurity, l.SecurityFeed
	if row.PkgCandidate != "" && row.PkgCandidate != row.PkgInstalled {
		row.Notes = append(row.Notes, "apt can install "+row.PkgCandidate)
	}
	if l.EOL {
		row.Status = StatusEOL
		row.Notes = append(row.Notes, fmt.Sprintf("line %s reached end of life on %s; no more security fixes. Jump to line %s", row.Line, l.EOLFrom, row.TargetLine))
		return
	}
	cur, err := version.Parse(row.Version)
	if err != nil {
		row.Notes = append(row.Notes, "cannot parse installed version "+row.Version)
		return
	}
	switch {
	case less(cur, l.LatestSecurity):
		row.Status = StatusSecurity
		row.Notes = append(row.Notes, fmt.Sprintf("%s fixes known vulnerabilities in line %s", l.LatestSecurity, row.Line))
	case less(cur, l.Latest):
		row.Status = StatusUpdate
		if !l.SecurityFeed {
			row.Notes = append(row.Notes, row.Tool+" publishes no machine-readable security data; read the release notes for "+l.Latest)
		}
	default:
		row.Status = StatusOK
	}
}

// evaluateApt judges distro packages by apt alone: Ubuntu/Debian backport
// fixes without changing the upstream version, so upstream numbers would lie.
// The upstream columns stay empty to avoid a misleading comparison.
func evaluateApt(row *Row, in Input) {
	row.Notes = append(row.Notes, "distro package: judged by apt (fixes are backported without changing the upstream version)")
	if in.LineFound && in.Line.EOL {
		row.Notes = append(row.Notes, fmt.Sprintf("upstream line %s ended on %s; the distro only patches it until the OS release itself goes EOL", row.Line, in.Line.EOLFrom))
	}
	switch c := row.PkgCandidate; {
	case c == "" || c == "(none)":
		row.Notes = append(row.Notes, "apt has no candidate version")
	case c == row.PkgInstalled:
		row.Status = StatusOK
	case row.CandidateSecurity:
		row.Status = StatusSecurity
		row.Notes = append(row.Notes, "apt security update available: "+c)
	default:
		row.Status = StatusUpdate
		row.Notes = append(row.Notes, "apt update available: "+c)
	}
}

func applyBaseline(row *Row, v *baseline.Verdict) {
	if v == nil {
		return
	}
	switch v.Kind {
	case baseline.Compliant:
		row.BaselineMin = v.Minimum
	case baseline.BelowMinimum:
		row.BaselineMin = v.Minimum
		raise(row, StatusBelowBaseline, v.Note)
	case baseline.UnapprovedLine:
		row.BaselineMin = "not approved"
		raise(row, StatusUnapproved, v.Note)
	case baseline.DistroNotAllowed:
		row.BaselineMin = "not approved"
		raise(row, StatusUnapproved, v.Note)
	case baseline.DistroAllowed:
		row.BaselineMin = "apt"
	}
}

func raise(row *Row, s Status, note string) {
	if s.Severity() > row.Status.Severity() {
		row.Status = s
	}
	if note != "" {
		row.Notes = append(row.Notes, note)
	}
}

// less reports cur < s; false when s is empty or unparseable.
func less(cur version.V, s string) bool {
	if s == "" {
		return false
	}
	v, err := version.Parse(s)
	return err == nil && version.Compare(cur, v) < 0
}
