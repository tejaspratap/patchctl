// Package detect finds installed runtimes and works out where they came from.
package detect

import (
	"context"
	"regexp"
	"strings"
	"time"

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

// Detector probes the host through sys.System.
type Detector struct {
	Sys sys.System
}

// Detect probes the tool found on PATH. found is false when it isn't installed.
// Problems after the binary is found are recorded in Installation.Err so one
// broken tool never hides the others.
func (d Detector) Detect(ctx context.Context, t tools.Tool) (inst Installation, found bool) {
	path, err := d.Sys.LookPath(t.Binary)
	if err != nil {
		return Installation{}, false
	}
	inst = Installation{Tool: t.Name, Path: path}
	if real, err := d.Sys.RealPath(path); err == nil {
		inst.Path = real
	}

	out, runErr := d.Sys.Output(ctx, inst.Path, t.Args...)
	v, parseErr := t.Parse(out) // parse first: some probes exit non-zero yet print a version
	if parseErr != nil {
		if runErr != nil {
			inst.Err = runErr.Error()
		} else {
			inst.Err = parseErr.Error()
		}
		return inst, true
	}
	inst.Version = v.String()
	inst.Line = t.Line(v)
	d.fillSource(ctx, &inst)
	return inst, true
}

func (d Detector) fillSource(ctx context.Context, inst *Installation) {
	if s, ok := sourceFromPath(inst.Path); ok {
		inst.Source = s
		return
	}
	out, err := d.Sys.Output(ctx, "dpkg-query", "-S", inst.Path)
	if err != nil {
		inst.Source = SourceManual
		return
	}
	pkg := parseDpkgOwner(out)
	if pkg == "" {
		inst.Source = SourceManual
		return
	}
	inst.Package = pkg
	out, err = d.Sys.Output(ctx, "apt-cache", "policy", pkg)
	if err != nil {
		inst.Source = SourceOtherRepo
		inst.Err = "apt-cache policy failed: " + err.Error()
		return
	}
	p := ParsePolicy(out)
	inst.PkgInstalled, inst.PkgCandidate = p.Installed, p.Candidate
	inst.Source = Classify(p)
	inst.CandidateSecurity = p.Candidate != p.Installed && p.CandidateIsSecurity()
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
// directory name instead of executing binaries owned by other users.
func (d Detector) ScanUserNode(t tools.Tool) []Installation {
	var out []Installation
	for _, g := range userNodeGlobs {
		paths, err := d.Sys.Glob(g.pattern)
		if err != nil {
			continue
		}
		for _, p := range paths {
			inst := Installation{Tool: t.Name, Path: p, User: OwnerFromPath(p), Source: g.src}
			m := nodeDirVersion.FindStringSubmatch(p)
			if m == nil {
				inst.Err = "cannot read version from path"
				out = append(out, inst)
				continue
			}
			v, err := version.Parse(m[1])
			if err != nil {
				inst.Err = err.Error()
			} else {
				inst.Version, inst.Line = v.String(), t.Line(v)
			}
			out = append(out, inst)
		}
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

const aptListsDir = "/var/lib/apt/lists"

// AptListsAge reports how long ago `apt-get update` last refreshed the
// package lists. Stale lists make apt-based results wrong.
func (d Detector) AptListsAge(now time.Time) (time.Duration, bool) {
	t, err := d.Sys.ModTime(aptListsDir)
	if err != nil {
		return 0, false
	}
	return now.Sub(t), true
}
