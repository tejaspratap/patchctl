// Package pkgmgr wraps the system package manager (apt, dnf, apk): what is
// installed, what an upgrade would install and from where, the commands that
// change packages, and saving/restoring the installed versions for rollback.
package pkgmgr

import (
	"context"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/tejaspratap/patchctl/internal/osinfo"
	"github.com/tejaspratap/patchctl/internal/sys"
	"github.com/tejaspratap/patchctl/internal/version"
)

// Pkg is a package and a version (the full package version: epoch and
// release included, e.g. "8.5.13-2+ubuntu24.04.1+deb.sury.org+1").
type Pkg struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

// Policy describes one package: the installed version, the version an
// upgrade would install, and where each version comes from.
type Policy struct {
	Installed string
	Candidate string
	// Origins lists, per version, where it can be installed from: apt
	// source lines, dnf repo ids, apk repository URLs. The installed copy
	// is listed under the manager's local marker (see Manager.LocalOrigin).
	Origins  map[string][]string
	Security bool // the candidate is published as a security update
}

// Snapshot is what Save stored, so Restore can put it back.
type Snapshot struct {
	Dir    string `json:"dir"`
	Method string `json:"method"` // "deb", "rpm", "apk-files"
	Pkgs   []Pkg  `json:"packages"`
}

// Manager is one package manager.
type Manager interface {
	Name() string // "apt", "dnf", "apk"
	// LocalOrigin is the origin under which Policy lists a version that only
	// exists locally (no repository offers it).
	LocalOrigin() string
	// Owner returns the package that owns path.
	Owner(ctx context.Context, path string) (string, error)
	// Installed lists installed packages matching shell-style patterns.
	Installed(ctx context.Context, patterns ...string) []Pkg
	Policy(ctx context.Context, name string) (Policy, error)
	// MetadataAge is how long ago the package lists were refreshed.
	MetadataAge(now time.Time) (time.Duration, bool)
	// Upstream extracts the upstream version from a package version.
	Upstream(pkgVersion string) string

	Env() []string     // environment for every mutating command
	Refresh() []string // refresh the package lists
	// Upgrade upgrades installed packages to the given versions ("" = newest).
	Upgrade(pkgs []Pkg) []string
	Install(names []string) []string
	Remove(names []string) []string

	// Save stores the installed versions of pkgs in dir.
	Save(ctx context.Context, w io.Writer, dir string, pkgs []Pkg) (Snapshot, error)
	// Restore reinstalls a snapshot, downgrading what the change upgraded.
	Restore(ctx context.Context, w io.Writer, snap Snapshot) error
	// SaveHow describes Save for plans.
	SaveHow() string
}

// ForOS returns the manager for the distribution, or an error explaining
// why the host isn't supported.
func ForOS(s sys.System, o osinfo.OS) (Manager, error) {
	switch o.Family() {
	case osinfo.Debian:
		return &Apt{Sys: s}, nil
	case osinfo.RHEL:
		if _, err := s.LookPath("dnf"); err != nil {
			return nil, fmt.Errorf("%s has no dnf (yum-only releases such as CentOS 7 and Amazon Linux 2 are end-of-life and not supported)", o)
		}
		return &Dnf{Sys: s}, nil
	case osinfo.Alpine:
		return &Apk{Sys: s}, nil
	}
	// Unknown ID: go by the tools present.
	for _, c := range []struct {
		bin string
		m   Manager
	}{{"apt-get", &Apt{Sys: s}}, {"dnf", &Dnf{Sys: s}}, {"apk", &Apk{Sys: s}}} {
		if _, err := s.LookPath(c.bin); err == nil {
			return c.m, nil
		}
	}
	return nil, fmt.Errorf("%s: no supported package manager (apt, dnf or apk)", o)
}

// CandidateOrigins lists where the candidate comes from.
func (p Policy) CandidateOrigins() []string { return p.Origins[p.Candidate] }

// HasUpgrade reports whether the candidate differs from the installed version.
func (p Policy) HasUpgrade() bool {
	return p.Candidate != "" && p.Installed != "" && p.Candidate != p.Installed
}

// upstreamOf strips the epoch ("2:") and packaging suffixes ("-1+ubuntu…",
// "-r0", "-1.el9") from a package version.
func upstreamOf(pkgVersion string) string {
	v := pkgVersion
	if i := strings.Index(v, ":"); i >= 0 && isDigits(v[:i]) {
		v = v[i+1:]
	}
	parsed, err := version.Parse(v)
	if err != nil {
		return ""
	}
	return parsed.String()
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// Package names and versions end up in shell-free argv, but a few save
// commands go through `sh -c` (to run in a directory), so they are
// validated against what package managers actually allow.
var (
	safeName    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._-]*$`)
	safeVersion = regexp.MustCompile(`^[A-Za-z0-9.+:~_-]+$`)
)

func checkPkgs(pkgs []Pkg) error {
	for _, p := range pkgs {
		if !safeName.MatchString(p.Name) || (p.Version != "" && !safeVersion.MatchString(p.Version)) {
			return fmt.Errorf("refusing unusual package spec %q %q", p.Name, p.Version)
		}
	}
	return nil
}

func names(pkgs []Pkg) []string {
	out := make([]string, len(pkgs))
	for i, p := range pkgs {
		out[i] = p.Name
	}
	return out
}

// newest returns the latest mtime among paths matching the globs.
func newest(s sys.System, now time.Time, globs ...string) (time.Duration, bool) {
	var best time.Time
	for _, g := range globs {
		paths, _ := s.Glob(g)
		for _, p := range paths {
			if t, err := s.ModTime(p); err == nil && t.After(best) {
				best = t
			}
		}
	}
	if best.IsZero() {
		return 0, false
	}
	return now.Sub(best), true
}
