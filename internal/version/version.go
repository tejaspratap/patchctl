// Package version parses and compares dotted numeric versions such as
// "8.3.14", "v20.11.0" or "25.0.5.1+2".
package version

import (
	"fmt"
	"strconv"
	"strings"
)

// V is a parsed version. Parts holds the numeric components in order.
type V struct {
	Raw   string
	Parts []int
}

// Parse accepts an optional leading "v", drops build metadata after "+" and
// pre-release labels after "-", and requires every remaining part to be numeric.
func Parse(s string) (V, error) {
	raw := strings.TrimSpace(s)
	t := strings.TrimPrefix(raw, "v")
	if i := strings.IndexAny(t, "+-"); i >= 0 {
		t = t[:i]
	}
	if t == "" {
		return V{}, fmt.Errorf("version: empty version in %q", s)
	}
	fields := strings.Split(t, ".")
	parts := make([]int, 0, len(fields))
	for _, f := range fields {
		n, err := strconv.Atoi(f)
		if err != nil || n < 0 {
			return V{}, fmt.Errorf("version: non-numeric part %q in %q", f, s)
		}
		parts = append(parts, n)
	}
	return V{Raw: raw, Parts: parts}, nil
}

// MustParse is Parse for tests and constants. It panics on error.
func MustParse(s string) V {
	v, err := Parse(s)
	if err != nil {
		panic(err)
	}
	return v
}

// Compare returns -1, 0 or +1. Missing parts count as zero, so 8.3 == 8.3.0.
func Compare(a, b V) int {
	n := max(len(a.Parts), len(b.Parts))
	for i := range n {
		x, y := at(a.Parts, i), at(b.Parts, i)
		switch {
		case x < y:
			return -1
		case x > y:
			return 1
		}
	}
	return 0
}

func at(p []int, i int) int {
	if i < len(p) {
		return p[i]
	}
	return 0
}

// Prefix joins the first n parts, e.g. Prefix(8.3.14, 2) == "8.3".
func (v V) Prefix(n int) string {
	n = min(n, len(v.Parts))
	s := make([]string, n)
	for i := range n {
		s[i] = strconv.Itoa(v.Parts[i])
	}
	return strings.Join(s, ".")
}

// String returns the normalised version without "v", "+build" or "-pre".
func (v V) String() string { return v.Prefix(len(v.Parts)) }
