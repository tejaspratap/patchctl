// Package baseline is the team's recommended versions, kept in the repo as
// baseline.json. For each tool it names the line to move to (target_line),
// the approved lines with their minimum versions (allowed), and whether
// distro packages are acceptable (allow_distro).
package baseline

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/tejaspratap/patchctl/internal/detect"
	"github.com/tejaspratap/patchctl/internal/tools"
	"github.com/tejaspratap/patchctl/internal/upstream"
	"github.com/tejaspratap/patchctl/internal/version"
)

const SchemaVersion = 1

// Policy is the baseline for one tool.
type Policy struct {
	// TargetLine is where version jumps go by default. Must be in Allowed.
	TargetLine string `json:"target_line"`
	// Allowed maps each approved release line to its minimum version.
	Allowed map[string]string `json:"allowed"`
	// AllowDistro accepts Ubuntu/Debian archive packages, which are judged by
	// the package manager (backported fixes) instead of by the minimums above.
	AllowDistro bool   `json:"allow_distro"`
	Note        string `json:"note,omitempty"`
}

// File is the whole baseline.json.
type File struct {
	SchemaVersion int               `json:"schema_version"`
	Updated       string            `json:"updated"`
	Tools         map[string]Policy `json:"tools"`
}

// Parse decodes and validates a baseline. Unknown fields are rejected so a
// typo can't silently disable a rule.
func Parse(b []byte) (File, error) {
	var f File
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return File{}, fmt.Errorf("baseline: %w", err)
	}
	if err := f.Validate(); err != nil {
		return File{}, err
	}
	return f, nil
}

// Validate checks the schema version, tool names, and that every minimum
// version belongs to the line it is listed under.
func (f File) Validate() error {
	var errs []error
	if f.SchemaVersion != SchemaVersion {
		errs = append(errs, fmt.Errorf("schema_version is %d, want %d", f.SchemaVersion, SchemaVersion))
	}
	for _, name := range sortedKeys(f.Tools) {
		p := f.Tools[name]
		t, ok := tools.ByName(name)
		if !ok {
			errs = append(errs, fmt.Errorf("%s: unknown tool", name))
			continue
		}
		if len(p.Allowed) == 0 {
			errs = append(errs, fmt.Errorf("%s: allowed must list at least one line", name))
		}
		if _, ok := p.Allowed[p.TargetLine]; !ok {
			errs = append(errs, fmt.Errorf("%s: target_line %q must be one of the allowed lines", name, p.TargetLine))
		}
		for _, line := range sortedKeys(p.Allowed) {
			v, err := version.Parse(p.Allowed[line])
			if err != nil {
				errs = append(errs, fmt.Errorf("%s %s: %w", name, line, err))
				continue
			}
			if t.Line(v) != line {
				errs = append(errs, fmt.Errorf("%s: minimum %s is not in line %s", name, p.Allowed[line], line))
			}
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("baseline invalid:\n%w", errors.Join(errs...))
	}
	return nil
}

// Kind is the outcome of checking one installation against the baseline.
type Kind int

const (
	NoPolicy         Kind = iota // the baseline says nothing about this tool
	Compliant                    // approved line, at or above the minimum
	BelowMinimum                 // approved line, below the minimum
	UnapprovedLine               // line not in allowed
	DistroAllowed                // distro package and allow_distro is true
	DistroNotAllowed             // distro package and allow_distro is false
)

// Verdict is the result of Check.
type Verdict struct {
	Kind       Kind
	Minimum    string // minimum for the installed line, if approved
	TargetLine string
	Note       string
}

// Check judges one installation against the baseline.
func (f File) Check(inst detect.Installation) Verdict {
	p, ok := f.Tools[inst.Tool]
	if !ok || inst.Version == "" {
		return Verdict{Kind: NoPolicy}
	}
	v := Verdict{TargetLine: p.TargetLine}
	if inst.Source.UsesPkgVersions() {
		if p.AllowDistro {
			v.Kind = DistroAllowed
			return v
		}
		v.Kind = DistroNotAllowed
		v.Note = fmt.Sprintf("baseline does not allow distro packages for %s (allow_distro: false); move to the upstream repo, target line %s", inst.Tool, p.TargetLine)
		return v
	}
	minimum, ok := p.Allowed[inst.Line]
	if !ok {
		v.Kind = UnapprovedLine
		v.Note = fmt.Sprintf("line %s is not approved in the baseline (approved: %s); target line is %s",
			inst.Line, joinKeys(p.Allowed), p.TargetLine)
		return v
	}
	v.Minimum = minimum
	cur, err1 := version.Parse(inst.Version)
	floor, err2 := version.Parse(minimum)
	if err1 != nil || err2 != nil {
		return Verdict{Kind: NoPolicy}
	}
	if version.Compare(cur, floor) < 0 {
		v.Kind = BelowMinimum
		v.Note = fmt.Sprintf("below the baseline minimum %s for line %s", minimum, inst.Line)
		return v
	}
	v.Kind = Compliant
	return v
}

// ToolCatalog is the upstream data Suggest needs for one tool.
type ToolCatalog struct {
	Lines       []upstream.Line // detailed (see upstream.Client.Detail) for every allowed line
	Recommended string          // upstream-recommended line
}

// Change is one minimum that Suggest raised.
type Change struct {
	Tool, Line, From, To, Reason string
}

// Suggest raises every allowed line's minimum to the newest known security
// fix (or the newest release when useLatest is true). It never lowers a
// minimum, changes a target line or removes a line: those are team decisions,
// reported as advice instead.
func Suggest(f File, cat map[string]ToolCatalog, useLatest bool, today string) (File, []Change, []string) {
	out := File{SchemaVersion: f.SchemaVersion, Updated: f.Updated, Tools: map[string]Policy{}}
	var changes []Change
	var advice []string
	for _, name := range sortedKeys(f.Tools) {
		p := f.Tools[name]
		np := p
		np.Allowed = map[string]string{}
		c, haveCat := cat[name]
		for _, line := range sortedKeys(p.Allowed) {
			cur := p.Allowed[line]
			np.Allowed[line] = cur
			if !haveCat {
				continue
			}
			l, ok := upstream.FindLine(c.Lines, line)
			if !ok {
				advice = append(advice, fmt.Sprintf("%s %s: line not found upstream", name, line))
				continue
			}
			if l.EOL {
				advice = append(advice, fmt.Sprintf("%s %s: line is end-of-life since %s; consider removing it from allowed", name, line, l.EOLFrom))
			}
			want, reason := l.LatestSecurity, "newest security fix"
			if useLatest || want == "" {
				want, reason = l.Latest, "newest release"
				if !l.SecurityFeed && !useLatest {
					reason = "newest release (no security feed for " + name + ")"
				}
			}
			if want == "" {
				continue
			}
			if greater(want, cur) {
				np.Allowed[line] = want
				changes = append(changes, Change{Tool: name, Line: line, From: cur, To: want, Reason: reason})
			}
		}
		if haveCat && c.Recommended != "" && c.Recommended != p.TargetLine {
			if _, approved := p.Allowed[c.Recommended]; !approved {
				advice = append(advice, fmt.Sprintf("%s: upstream now recommends line %s (target is %s); add it to allowed after testing", name, c.Recommended, p.TargetLine))
			}
		}
		out.Tools[name] = np
	}
	if len(changes) > 0 {
		out.Updated = today
	}
	return out, changes, advice
}

// Marshal renders the baseline as stable, indented JSON (map keys sorted).
func (f File) Marshal() ([]byte, error) {
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

func greater(a, b string) bool {
	va, err1 := version.Parse(a)
	vb, err2 := version.Parse(b)
	return err1 == nil && err2 == nil && version.Compare(va, vb) > 0
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b string) int {
		va, err1 := version.Parse(a)
		vb, err2 := version.Parse(b)
		if err1 == nil && err2 == nil {
			return version.Compare(va, vb)
		}
		if a < b {
			return -1
		}
		if a > b {
			return 1
		}
		return 0
	})
	return keys
}

func joinKeys(m map[string]string) string {
	var b bytes.Buffer
	for i, k := range sortedKeys(m) {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(k)
	}
	return b.String()
}
