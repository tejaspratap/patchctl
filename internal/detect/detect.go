// Package detect finds installed runtimes and works out where they came from.
package detect

import (
	"context"
	"regexp"
	"sort"
	"strings"

	"github.com/tejaspratap/patchctl/internal/pkgmgr"
	"github.com/tejaspratap/patchctl/internal/sys"
	"github.com/tejaspratap/patchctl/internal/tools"
	"github.com/tejaspratap/patchctl/internal/version"
)

// Installation is one installed copy of a tool.
type Installation struct {
	Tool              string `json:"tool"`
	Path              string `json:"path"`
	User              string `json:"user,omitempty"` // owner of a per-user install (nvm/fnm)
	Version           string `json:"version,omitempty"`
	Line              string `json:"line,omitempty"`
	Source            Source `json:"source,omitempty"`
	Package           string `json:"package,omitempty"`
	PkgInstalled      string `json:"package_installed,omitempty"`
	PkgCandidate      string `json:"package_candidate,omitempty"`
	CandidateSecurity bool   `json:"candidate_security,omitempty"`
	Err               string `json:"error,omitempty"`
}

// ID names the installation on the command line: "php@8.3", "node@deploy"
// (a per-user install).
func (i Installation) ID() string {
	switch {
	case i.User != "":
		return i.Tool + "@" + i.User
	case i.Line != "":
		return i.Tool + "@" + i.Line
	}
	return i.Tool
}

// Detector probes the host through sys.System. Mgr is nil on hosts without a
// supported package manager; installs are then reported as manual.
type Detector struct {
	Sys sys.System
	Mgr pkgmgr.Manager
}

// Detect finds every installed copy of the tool: the one on PATH plus
// side-by-side installs (php8.3 next to php8.5, several JDKs). Problems
// after a binary is found are recorded in Installation.Err so one broken
// copy never hides the others.
func (d Detector) Detect(ctx context.Context, t tools.Tool) []Installation {
	var paths []string
	if p, err := d.Sys.LookPath(t.Binary); err == nil {
		paths = append(paths, p)
	}
	for _, g := range t.Globs {
		m, _ := d.Sys.Glob(g)
		sort.Strings(m)
		paths = append(paths, m...)
	}
	var out []Installation
	seenPath, seenPkg := map[string]bool{}, map[string]bool{}
	for _, p := range paths {
		real := p
		if r, err := d.Sys.RealPath(p); err == nil {
			real = r
		}
		if seenPath[real] {
			continue
		}
		seenPath[real] = true
		inst := d.probe(ctx, t, real)
		if inst.Package != "" {
			if seenPkg[inst.Package] {
				continue
			}
			seenPkg[inst.Package] = true
		}
		out = append(out, inst)
	}
	return out
}

func (d Detector) probe(ctx context.Context, t tools.Tool, path string) Installation {
	inst := Installation{Tool: t.Name, Path: path}
	out, runErr := d.Sys.Output(ctx, path, t.Args...)
	v, parseErr := t.Parse(out) // parse first: some probes exit non-zero yet print a version
	if parseErr != nil {
		if runErr != nil {
			inst.Err = runErr.Error()
		} else {
			inst.Err = parseErr.Error()
		}
		return inst
	}
	inst.Version = v.String()
	inst.Line = t.Line(v)
	d.fillSource(ctx, &inst)
	return inst
}

func (d Detector) fillSource(ctx context.Context, inst *Installation) {
	if s, ok := sourceFromPath(inst.Path); ok {
		inst.Source = s
		inst.User = OwnerFromPath(inst.Path)
		return
	}
	if d.Mgr == nil {
		inst.Source = SourceManual
		return
	}
	pkg, err := d.Mgr.Owner(ctx, inst.Path)
	if err != nil || pkg == "" {
		inst.Source = SourceManual
		return
	}
	inst.Package = pkg
	p, err := d.Mgr.Policy(ctx, pkg)
	if err != nil {
		inst.Source = SourceOtherRepo
		inst.Err = d.Mgr.Name() + ": " + err.Error()
		return
	}
	inst.PkgInstalled, inst.PkgCandidate = p.Installed, p.Candidate
	inst.Source = Classify(d.Mgr.Name(), d.Mgr.LocalOrigin(), p)
	inst.CandidateSecurity = p.HasUpgrade() && p.Security
}

var userNodeGlobs = []struct {
	pattern string
	src     Source
}{
	{"/home/*/.nvm/versions/node/v*/bin/node", SourceNvm},
	{"/root/.nvm/versions/node/v*/bin/node", SourceNvm},
	{"/home/*/.local/share/fnm/node-versions/v*/installation/bin/node", SourceFnm},
	{"/root/.local/share/fnm/node-versions/v*/installation/bin/node", SourceFnm},
}

var nodeDirVersion = regexp.MustCompile(`/v(\d+\.\d+\.\d+)/`)

// ScanUserNode lists Node versions installed per user with nvm or fnm (the
// per-app-user layout on shared servers). It reads the version from the
// directory name instead of executing binaries owned by other users, and
// reports only the newest version per user and line: older copies are kept
// by nvm for rollback, not used.
func (d Detector) ScanUserNode(t tools.Tool) []Installation {
	best := map[string]Installation{}
	var order []string
	for _, g := range userNodeGlobs {
		paths, err := d.Sys.Glob(g.pattern)
		if err != nil {
			continue
		}
		for _, p := range paths {
			inst := Installation{Tool: t.Name, Path: p, User: OwnerFromPath(p), Source: g.src}
			m := nodeDirVersion.FindStringSubmatch(p)
			if m == nil {
				continue
			}
			v, err := version.Parse(m[1])
			if err != nil {
				continue
			}
			inst.Version, inst.Line = v.String(), t.Line(v)
			k := inst.User + "/" + string(inst.Source) + "/" + inst.Line
			cur, ok := best[k]
			if !ok {
				order = append(order, k)
			}
			if !ok || version.Compare(v, version.MustParse(cur.Version)) > 0 {
				best[k] = inst
			}
		}
	}
	out := make([]Installation, 0, len(order))
	for _, k := range order {
		out = append(out, best[k])
	}
	return out
}

// OwnerFromPath returns the user that owns a per-user install path
// (/home/<user>/... or /root/...), or "".
func OwnerFromPath(p string) string {
	if strings.HasPrefix(p, "/root/") {
		return "root"
	}
	rest, ok := strings.CutPrefix(p, "/home/")
	if !ok {
		return ""
	}
	user, _, _ := strings.Cut(rest, "/")
	return user
}
