package upstream

import (
	"context"
	"strings"

	"github.com/tejaspratap/patchctl/internal/tools"
	"github.com/tejaspratap/patchctl/internal/version"
)

// Line is everything patchctl knows about one release line.
type Line struct {
	Name    string `json:"line"`
	LTS     bool   `json:"lts"`
	EOL     bool   `json:"eol"`
	EOLFrom string `json:"eol_from,omitempty"`
	// Latest is the newest release in the line.
	Latest string `json:"latest,omitempty"`
	// LatestSecurity is the newest release in the line that fixes a known
	// vulnerability: the minimum safe version. Empty when none is known.
	LatestSecurity string `json:"latest_security,omitempty"`
	// SecurityFeed is true when the tool publishes machine-readable security
	// data, so an empty LatestSecurity really means "no known fix needed".
	SecurityFeed bool `json:"security_feed"`
}

// Lines returns a tool's release lines from endoflife.date, newest first.
// Latest comes from endoflife.date; call Detail to refine it from the
// official source and to fill LatestSecurity.
func (c *Client) Lines(ctx context.Context, t tools.Tool) ([]Line, error) {
	rels, err := c.Releases(ctx, t.EOLProduct)
	if err != nil {
		return nil, err
	}
	out := make([]Line, 0, len(rels))
	for _, r := range rels {
		out = append(out, Line{
			Name: r.Line, LTS: r.IsLTS, EOL: r.IsEOL, EOLFrom: r.EOLFrom,
			Latest: normalise(r.Latest.Version),
		})
	}
	return out, nil
}

// Detail refines one line from the tool's official source. On error it
// returns l unchanged (endoflife.date data only) together with the error.
//
//	node   nodejs.org/dist/index.json     latest + "security": true flag
//	php    php.net/releases JSON           latest + "security" tag
//	nginx  nginx.org security advisories   "Not vulnerable: X+" per line
//	pnpm   npm dist-tag latest-<major>     + GitHub Advisory DB first_patched_version
//	java   quarterly updates are Critical Patch Updates, so latest == latest security
//	docker no machine-readable security feed; endoflife.date latest only
func (c *Client) Detail(ctx context.Context, t tools.Tool, l Line) (Line, error) {
	switch t.Name {
	case "node":
		return c.nodeDetail(ctx, l)
	case "php":
		return c.phpDetail(ctx, l)
	case "nginx":
		return c.nginxDetail(ctx, l)
	case "pnpm":
		return c.pnpmDetail(ctx, l)
	case "java":
		l.SecurityFeed = true
		l.LatestSecurity = l.Latest
		return l, nil
	}
	return l, nil
}

func (c *Client) nodeDetail(ctx context.Context, l Line) (Line, error) {
	rels, err := c.nodeIndex(ctx)
	if err != nil {
		return l, err
	}
	var all, sec []string
	prefix := "v" + l.Name + "."
	for _, r := range rels {
		if !strings.HasPrefix(r.Version, prefix) || strings.Contains(r.Version, "-") { // skip pre-releases
			continue
		}
		all = append(all, r.Version)
		if r.Security {
			sec = append(sec, r.Version)
		}
	}
	out := l
	out.SecurityFeed = true
	out.Latest = maxOf(append(all, l.Latest))
	out.LatestSecurity = maxOf(sec)
	return out, nil
}

func (c *Client) phpDetail(ctx context.Context, l Line) (Line, error) {
	rels, err := c.phpReleases(ctx, l.Name)
	if err != nil {
		return l, err
	}
	all := []string{l.Latest}
	var sec []string
	for v, tags := range rels {
		all = append(all, v)
		for _, t := range tags {
			if t == "security" {
				sec = append(sec, v)
			}
		}
	}
	out := l
	out.SecurityFeed = true
	out.Latest = maxOf(all)
	out.LatestSecurity = maxOf(sec)
	return out, nil
}

func (c *Client) nginxDetail(ctx context.Context, l Line) (Line, error) {
	fixed, err := c.nginxFixedVersions(ctx)
	if err != nil {
		return l, err
	}
	out := l
	out.SecurityFeed = true
	out.LatestSecurity = maxOf(inLine(fixed, l.Name, 2))
	return out, nil
}

func (c *Client) pnpmDetail(ctx context.Context, l Line) (Line, error) {
	out := l
	tags, err := c.npmDistTags(ctx, "pnpm")
	if err != nil {
		return l, err
	}
	out.Latest = maxOf([]string{l.Latest, tags["latest-"+l.Name]})
	patched, err := c.ghPatchedVersions(ctx, "npm", "pnpm")
	if err != nil {
		return out, err
	}
	out.SecurityFeed = true
	out.LatestSecurity = maxOf(inLine(patched, l.Name, 1))
	return out, nil
}

// FindLine returns the line with the given name.
func FindLine(lines []Line, name string) (Line, bool) {
	for _, l := range lines {
		if l.Name == name {
			return l, true
		}
	}
	return Line{}, false
}

// Recommended picks a line from lines (newest first) per the tool's policy:
// newest LTS (node, java), newest even-minor "stable" (nginx), else newest
// maintained line.
func Recommended(p tools.Policy, lines []Line) string {
	for _, l := range lines {
		if l.EOL {
			continue
		}
		switch p {
		case tools.PreferLTS:
			if l.LTS {
				return l.Name
			}
		case tools.EvenMinor:
			if isEvenMinor(l.Name) {
				return l.Name
			}
		default:
			return l.Name
		}
	}
	return ""
}

func isEvenMinor(line string) bool {
	_, minor, ok := strings.Cut(line, ".")
	if !ok {
		return false
	}
	v, err := version.Parse(minor)
	return err == nil && v.Parts[0]%2 == 0
}

// inLine keeps versions whose first `parts` components equal line.
func inLine(versions []string, line string, parts int) []string {
	var out []string
	for _, s := range versions {
		if v, err := version.Parse(s); err == nil && v.Prefix(parts) == line {
			out = append(out, s)
		}
	}
	return out
}

// maxOf returns the highest parseable version, normalised; "" if none.
func maxOf(versions []string) string {
	var best version.V
	found := false
	for _, s := range versions {
		v, err := version.Parse(s)
		if err != nil {
			continue
		}
		if !found || version.Compare(v, best) > 0 {
			best, found = v, true
		}
	}
	if !found {
		return ""
	}
	return best.String()
}

func normalise(s string) string {
	if v, err := version.Parse(s); err == nil {
		return v.String()
	}
	return s
}
