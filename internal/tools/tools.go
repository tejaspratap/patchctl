// Package tools is the registry of runtimes patchctl knows how to inspect.
package tools

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/tejaspratap/patchctl/internal/version"
)

// Policy decides which upstream release line patchctl recommends.
type Policy int

const (
	// NewestMaintained recommends the newest line that is not end-of-life.
	NewestMaintained Policy = iota
	// PreferLTS recommends the newest LTS line (node, java).
	PreferLTS
	// EvenMinor recommends the newest even-minor line: nginx "stable".
	EvenMinor
)

// Tool describes how to probe one runtime and look it up upstream.
type Tool struct {
	Name       string   // CLI name, e.g. "php"
	Binary     string   // executable to probe on PATH
	Globs      []string // side-by-side installs that may not be on PATH (php8.3 next to php8.5)
	Args       []string // arguments that print the version
	EOLProduct string   // endoflife.date product slug
	LineParts  int      // version parts forming a release line: 8.3 -> 2, node 20 -> 1
	Policy     Policy
	Parse      func(out string) (version.V, error)
}

// Line returns the release line of v, e.g. "8.3" for PHP 8.3.14.
func (t Tool) Line(v version.V) string { return v.Prefix(t.LineParts) }

// All lists the supported tools in display order.
var All = []Tool{
	{Name: "php", Binary: "php", Globs: []string{"/usr/bin/php[0-9]*", "/opt/remi/php*/root/usr/bin/php"}, Args: []string{"-v"}, EOLProduct: "php", LineParts: 2,
		Policy: NewestMaintained, Parse: regexParser(`PHP (\d+\.\d+\.\d+)`)},
	{Name: "nginx", Binary: "nginx", Args: []string{"-v"}, EOLProduct: "nginx", LineParts: 2,
		Policy: EvenMinor, Parse: regexParser(`nginx/(\d+\.\d+\.\d+)`)},
	{Name: "node", Binary: "node", Args: []string{"--version"}, EOLProduct: "nodejs", LineParts: 1,
		Policy: PreferLTS, Parse: regexParser(`v(\d+\.\d+\.\d+)`)},
	{Name: "java", Binary: "java", Globs: []string{"/usr/lib/jvm/*/bin/java"}, Args: []string{"-version"}, EOLProduct: "eclipse-temurin", LineParts: 1,
		Policy: PreferLTS, Parse: parseJava},
	{Name: "docker", Binary: "dockerd", Args: []string{"--version"}, EOLProduct: "docker-engine", LineParts: 1,
		Policy: NewestMaintained, Parse: regexParser(`Docker version (\d+\.\d+\.\d+)`)},
	{Name: "pnpm", Binary: "pnpm", Args: []string{"--version"}, EOLProduct: "pnpm", LineParts: 1,
		Policy: NewestMaintained, Parse: regexParser(`(?m)^(\d+\.\d+\.\d+)\s*$`)},
}

// ByName finds a registered tool.
func ByName(name string) (Tool, bool) {
	for _, t := range All {
		if t.Name == name {
			return t, true
		}
	}
	return Tool{}, false
}

// Names lists registered tool names.
func Names() []string {
	out := make([]string, len(All))
	for i, t := range All {
		out[i] = t.Name
	}
	return out
}

// Select parses a comma-separated list. An empty list selects every tool.
func Select(csv string) ([]Tool, error) {
	if strings.TrimSpace(csv) == "" {
		return All, nil
	}
	var out []Tool
	for _, name := range strings.Split(csv, ",") {
		name = strings.TrimSpace(name)
		t, ok := ByName(name)
		if !ok {
			return nil, fmt.Errorf("unknown tool %q (known: %s)", name, strings.Join(Names(), ", "))
		}
		out = append(out, t)
	}
	return out, nil
}

func regexParser(pattern string) func(string) (version.V, error) {
	re := regexp.MustCompile(pattern)
	return func(out string) (version.V, error) {
		m := re.FindStringSubmatch(out)
		if m == nil {
			return version.V{}, fmt.Errorf("no version found in %q", firstLine(out))
		}
		return version.Parse(m[1])
	}
}

var javaRe = regexp.MustCompile(`version "([^"]+)"`)

// parseJava handles both `openjdk version "21.0.5"` and the Java 8 style
// `"1.8.0_392"`, which it normalises to 8.0.392 so the line is "8".
func parseJava(out string) (version.V, error) {
	m := javaRe.FindStringSubmatch(out)
	if m == nil {
		return version.V{}, fmt.Errorf("no version found in %q", firstLine(out))
	}
	s := m[1]
	if strings.HasPrefix(s, "1.") {
		s = strings.Replace(strings.TrimPrefix(s, "1."), "_", ".", 1)
	}
	return version.Parse(s)
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(s), "\n")
	return line
}
