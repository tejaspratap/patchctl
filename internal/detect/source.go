package detect

import (
	"regexp"
	"sort"
	"strings"

	"github.com/tejaspratap/patchctl/internal/pkgmgr"
)

// Source says where an installation came from. It decides how patch status
// is judged (see Source.UsesPkgVersions) and how it can be upgraded.
type Source string

const (
	SourceDistro     Source = "distro"        // the OS's own repos (Ubuntu/Debian archive, BaseOS/AppStream, Alpine main/community)
	SourceOtherRepo  Source = "other-repo"    // a repo we don't recognise (mirror, EPEL, ...)
	SourceLocalPkg   Source = "local-package" // installed from a file; no repo offers it
	SourceOndrej     Source = "ondrej"        // ondrej/php PPA, packages.sury.org
	SourceRemi       Source = "remi"          // rpms.remirepo.net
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

// UsesPkgVersions reports whether patch status must be judged by the
// package manager (installed vs candidate) rather than by upstream version
// numbers. True for distro packages, whose security fixes are backported
// without a version bump, and for unrecognised repos, where the package
// manager is the only trustworthy signal.
func (s Source) UsesPkgVersions() bool {
	return s == SourceDistro || s == SourceOtherRepo
}

// Packaged reports whether a package manager installed it.
func (s Source) Packaged() bool {
	switch s {
	case SourceNvm, SourceFnm, SourceCorepack, SourceNpmGlobal, SourceManual, "":
		return false
	}
	return true
}

// aptPatterns maps apt origin URLs to sources. Order matters: the ondrej
// PPA lives on launchpad, so it must match before the generic Ubuntu ones.
var aptPatterns = []struct {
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

// dnfDistroRepos are the repo ids distributions use for their own packages.
var dnfDistroRepos = regexp.MustCompile(`^(baseos|appstream|extras|extras-common|crb|powertools|highavailability|ha|resilientstorage|rt|nfv|devel|updates|fedora|amazonlinux|kernel-livepatch)$|^(rhel|ubi|almalinux|rocky|centos)-|^ol[0-9]+_`)

// Classify decides the Source from where the package manager would fetch
// updates: the candidate's origins first, then any other version's.
func Classify(manager, local string, p pkgmgr.Policy) Source {
	if s, ok := classifyOrigins(manager, local, p.Origins[p.Candidate]); ok {
		return s
	}
	keys := make([]string, 0, len(p.Origins))
	for k := range p.Origins {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if s, ok := classifyOrigins(manager, local, p.Origins[k]); ok {
			return s
		}
	}
	for _, k := range keys {
		for _, o := range p.Origins[k] {
			if o != local {
				return SourceOtherRepo
			}
		}
	}
	return SourceLocalPkg
}

func classifyOrigins(manager, local string, origins []string) (Source, bool) {
	for _, o := range origins {
		if o == local {
			continue
		}
		switch manager {
		case "apt":
			for _, rp := range aptPatterns {
				if strings.Contains(o, rp.substr) {
					return rp.src, true
				}
			}
		case "dnf":
			id := strings.ToLower(o)
			switch {
			case strings.HasPrefix(id, "remi"):
				return SourceRemi, true
			case strings.HasPrefix(id, "nodesource"):
				return SourceNodeSource, true
			case strings.HasPrefix(id, "docker-ce"):
				return SourceDocker, true
			case id == "nginx-stable" || id == "nginx-mainline":
				return SourceNginxOrg, true
			case strings.HasPrefix(id, "adoptium"):
				return SourceAdoptium, true
			case dnfDistroRepos.MatchString(id):
				return SourceDistro, true
			}
		case "apk":
			if strings.Contains(o, "alpinelinux.org/") || strings.Contains(o, "/alpine/v") || strings.Contains(o, "/alpine/edge/") {
				return SourceDistro, true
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
	case strings.Contains(real, "/fnm/"), strings.Contains(real, "/.fnm/"):
		return SourceFnm, true
	}
	return "", false
}
