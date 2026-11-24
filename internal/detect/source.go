package detect

import (
	"slices"
	"strconv"
	"strings"
)

// Source says where an installation came from. It decides how patch status
// is judged (see Source.UsesAptVersions).
type Source string

const (
	SourceDistro     Source = "distro"     // Ubuntu/Debian archive
	SourceOtherRepo  Source = "other-repo" // apt repo we don't recognise (e.g. a cloud mirror)
	SourceDpkgOnly   Source = "dpkg-local" // .deb installed by hand; no repo offers it
	SourceOndrej     Source = "ondrej"
	SourceNginxOrg   Source = "nginx.org"
	SourceNodeSource Source = "nodesource"
	SourceAdoptium   Source = "adoptium"
	SourceDocker     Source = "docker.com"
	SourceNvm        Source = "nvm"
	SourceFnm        Source = "fnm"
	SourceCorepack   Source = "corepack"
	SourceNpmGlobal  Source = "npm-global"
	SourceManual     Source = "manual" // not owned by any package (tarball, make install)
)

// UsesAptVersions reports whether patch status must be judged by apt
// (installed vs candidate) rather than by upstream version numbers. True for
// distro packages, whose security fixes are backported without a version bump,
// and for unrecognised repos, where apt is the only trustworthy signal.
func (s Source) UsesAptVersions() bool {
	return s == SourceDistro || s == SourceOtherRepo
}

// repoPatterns maps apt origin URLs to sources. Order matters: the ondrej PPA
// lives on launchpad, so it must match before the generic Ubuntu patterns.
var repoPatterns = []struct {
	substr string
	src    Source
}{
	{"ppa.launchpadcontent.net/ondrej/", SourceOndrej},
	{"ppa.launchpad.net/ondrej/", SourceOndrej},
	{"packages.sury.org/", SourceOndrej},
	{"nginx.org/packages/", SourceNginxOrg},
	{"deb.nodesource.com/", SourceNodeSource},
	{"packages.adoptium.net/", SourceAdoptium},
	{"download.docker.com/", SourceDocker},
	{"archive.ubuntu.com/", SourceDistro},
	{"security.ubuntu.com/", SourceDistro},
	{"ports.ubuntu.com/", SourceDistro},
	{"deb.debian.org/", SourceDistro},
	{"security.debian.org/", SourceDistro},
}

const dpkgStatus = "/var/lib/dpkg/status"

// Policy is the parsed output of `apt-cache policy <pkg>`.
type Policy struct {
	Installed string
	Candidate string
	Versions  map[string][]string // version -> origin lines, in apt's order
}

// ParsePolicy parses `LC_ALL=C apt-cache policy <pkg>` output.
func ParsePolicy(out string) Policy {
	p := Policy{Versions: map[string][]string{}}
	var cur string
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(trimmed, "Installed:"); ok {
			p.Installed = strings.TrimSpace(v)
			continue
		}
		if v, ok := strings.CutPrefix(trimmed, "Candidate:"); ok {
			p.Candidate = strings.TrimSpace(v)
			continue
		}
		f := strings.Fields(trimmed)
		switch {
		case len(f) >= 3 && f[0] == "***": // " *** 1.24.0-2ubuntu7.1 100"
			cur = f[1]
		case len(f) >= 2 && isInt(f[0]) && cur != "": // "500 http://... noble/main amd64 Packages"
			p.Versions[cur] = append(p.Versions[cur], strings.Join(f[1:], " "))
		case len(f) == 2 && isInt(f[1]): // "1.24.0-2ubuntu7.5 500"
			cur = f[0]
		}
	}
	return p
}

// CandidateIsSecurity reports whether apt's candidate comes from a -security pocket.
func (p Policy) CandidateIsSecurity() bool {
	for _, u := range p.Versions[p.Candidate] {
		if strings.Contains(u, "-security") {
			return true
		}
	}
	return false
}

// Classify decides the Source from where apt would fetch updates (the
// candidate's origins first, then any other version's origins).
func Classify(p Policy) Source {
	if s, ok := classifyOrigins(p.Versions[p.Candidate]); ok {
		return s
	}
	keys := make([]string, 0, len(p.Versions))
	for k := range p.Versions {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		if s, ok := classifyOrigins(p.Versions[k]); ok {
			return s
		}
	}
	for _, k := range keys {
		for _, o := range p.Versions[k] {
			if o != dpkgStatus {
				return SourceOtherRepo
			}
		}
	}
	return SourceDpkgOnly
}

func classifyOrigins(origins []string) (Source, bool) {
	for _, o := range origins {
		for _, rp := range repoPatterns {
			if strings.Contains(o, rp.substr) {
				return rp.src, true
			}
		}
	}
	return "", false
}

// sourceFromPath recognises installs that no package manager owns, from the
// resolved binary path alone. Corepack is checked first because it also
// lives inside nvm-managed node trees.
func sourceFromPath(real string) (Source, bool) {
	switch {
	case strings.Contains(real, "/corepack/"):
		return SourceCorepack, true
	case strings.Contains(real, "/node_modules/pnpm/"):
		return SourceNpmGlobal, true
	case strings.Contains(real, "/.nvm/"):
		return SourceNvm, true
	case strings.Contains(real, "/fnm/"):
		return SourceFnm, true
	}
	return "", false
}

// parseDpkgOwner extracts the package name from `dpkg-query -S <path>`.
func parseDpkgOwner(out string) string {
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "diversion ") || strings.TrimSpace(line) == "" {
			continue
		}
		pkgs, _, ok := strings.Cut(line, ": ")
		if !ok {
			continue
		}
		pkg := strings.TrimSpace(strings.Split(pkgs, ",")[0])
		pkg, _, _ = strings.Cut(pkg, ":") // "libc6:amd64" -> "libc6"
		return pkg
	}
	return ""
}

func isInt(s string) bool {
	_, err := strconv.Atoi(s)
	return err == nil
}
