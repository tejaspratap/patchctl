package pkgmgr

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/tejaspratap/patchctl/internal/sys"
)

// Apt is Debian/Ubuntu.
type Apt struct{ Sys sys.System }

const dpkgStatus = "/var/lib/dpkg/status"

// DpkgFormat is the dpkg-query format used to list installed packages.
const DpkgFormat = "-f=${db:Status-Abbrev} ${Package} ${Version}\n"

// Keep the existing config files on upgrade and never ask.
var aptOpts = []string{"-y", "-q", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"}

func (*Apt) Name() string        { return "apt" }
func (*Apt) LocalOrigin() string { return dpkgStatus }

func (a *Apt) Owner(ctx context.Context, path string) (string, error) {
	out, err := a.Sys.Output(ctx, "dpkg-query", "-S", path)
	if err != nil {
		return "", err
	}
	if pkg := ParseDpkgOwner(out); pkg != "" {
		return pkg, nil
	}
	return "", errors.New("no owner")
}

func (a *Apt) Installed(ctx context.Context, patterns ...string) []Pkg {
	// dpkg-query exits non-zero when a pattern matches nothing but still
	// prints the matches, so parse the output regardless of the error.
	res, _ := a.Sys.Output(ctx, "dpkg-query", append([]string{"-W", DpkgFormat}, patterns...)...)
	var out []Pkg
	for _, line := range strings.Split(res, "\n") {
		f := strings.Fields(line)
		if len(f) == 3 && (f[0] == "ii" || f[0] == "hi") {
			out = append(out, Pkg{Name: f[1], Version: f[2]})
		}
	}
	return out
}

func (a *Apt) Policy(ctx context.Context, name string) (Policy, error) {
	out, err := a.Sys.Output(ctx, "apt-cache", "policy", name)
	if err != nil {
		return Policy{}, err
	}
	p := ParseAptPolicy(out)
	if p.Candidate == "(none)" {
		p.Candidate = ""
	}
	if p.Installed == "(none)" {
		p.Installed = ""
	}
	if p.Candidate == "" && p.Installed == "" {
		return p, fmt.Errorf("apt knows no package %s", name)
	}
	return p, nil
}

func (a *Apt) MetadataAge(now time.Time) (time.Duration, bool) {
	return newest(a.Sys, now, "/var/lib/apt/lists")
}

func (*Apt) Upstream(v string) string { return upstreamOf(v) }

// needrestart (Ubuntu) would otherwise stop and ask which services to restart.
func (*Apt) Env() []string {
	return []string{"DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=l", "APT_LISTCHANGES_FRONTEND=none"}
}

func (*Apt) Refresh() []string { return []string{"apt-get", "update"} }

func (*Apt) Upgrade(pkgs []Pkg) []string {
	args := append([]string{"apt-get", "install", "--only-upgrade"}, aptOpts...)
	for _, p := range pkgs {
		if p.Version != "" {
			args = append(args, p.Name+"="+p.Version)
		} else {
			args = append(args, p.Name)
		}
	}
	return args
}

func (*Apt) Install(names []string) []string {
	return append(append([]string{"apt-get", "install"}, aptOpts...), names...)
}

func (*Apt) Remove(names []string) []string {
	return append([]string{"apt-get", "remove", "-y"}, names...)
}

func (*Apt) SaveHow() string {
	return "apt-get download of the installed versions, or dpkg-repack when the repo no longer has them"
}

// Save downloads the installed .debs. Vendor repos such as the ondrej PPA
// keep only their newest version, so when apt can't download one,
// dpkg-repack rebuilds it from the installed files.
func (a *Apt) Save(ctx context.Context, w io.Writer, dir string, pkgs []Pkg) (Snapshot, error) {
	snap := Snapshot{Dir: dir, Method: "deb", Pkgs: pkgs}
	if err := checkPkgs(pkgs); err != nil {
		return snap, err
	}
	if err := a.Sys.MkdirAll(dir, 0o700); err != nil {
		return snap, err
	}
	specs := make([]string, len(pkgs))
	for i, p := range pkgs {
		specs[i] = p.Name + "=" + p.Version
	}
	if err := a.Sys.Run(ctx, w, nil, "sh", "-c", "cd "+dir+" && apt-get download "+strings.Join(specs, " ")); err == nil {
		if missing := a.missingDebs(dir, pkgs); len(missing) == 0 {
			return snap, nil
		}
	}
	fmt.Fprintln(w, "apt can't download the installed versions (the repo dropped them); rebuilding them with dpkg-repack")
	if _, err := a.Sys.LookPath("dpkg-repack"); err != nil {
		if err := a.Sys.Run(ctx, w, a.Env(), "apt-get", append(append([]string{"install"}, aptOpts...), "dpkg-repack")...); err != nil {
			return snap, fmt.Errorf("install dpkg-repack: %w", err)
		}
	}
	if err := a.Sys.Run(ctx, w, nil, "sh", "-c", "cd "+dir+" && dpkg-repack "+strings.Join(names(pkgs), " ")); err != nil {
		return snap, err
	}
	if missing := a.missingDebs(dir, pkgs); len(missing) > 0 {
		return snap, fmt.Errorf("no saved .deb for %s", strings.Join(missing, ", "))
	}
	return snap, nil
}

func (a *Apt) missingDebs(dir string, pkgs []Pkg) []string {
	var missing []string
	for _, p := range pkgs {
		if m, _ := a.Sys.Glob(filepath.Join(dir, p.Name+"_*.deb")); len(m) == 0 {
			missing = append(missing, p.Name)
		}
	}
	return missing
}

func (a *Apt) Restore(ctx context.Context, w io.Writer, snap Snapshot) error {
	debs, _ := a.Sys.Glob(filepath.Join(snap.Dir, "*.deb"))
	if len(debs) == 0 {
		return fmt.Errorf("no .deb files in %s", snap.Dir)
	}
	args := append(append([]string{"install", "--allow-downgrades"}, aptOpts...), debs...)
	return a.Sys.Run(ctx, w, a.Env(), "apt-get", args...)
}

// ParseAptPolicy parses `LC_ALL=C apt-cache policy <pkg>` output.
func ParseAptPolicy(out string) Policy {
	p := Policy{Origins: map[string][]string{}}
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
			p.Origins[cur] = append(p.Origins[cur], strings.Join(f[1:], " "))
		case len(f) == 2 && isInt(f[1]): // "1.24.0-2ubuntu7.5 500"
			cur = f[0]
		}
	}
	for _, u := range p.Origins[p.Candidate] {
		if p.Candidate != p.Installed && strings.Contains(u, "-security") {
			p.Security = true
		}
	}
	return p
}

// ParseDpkgOwner extracts the package name from `dpkg-query -S <path>`.
func ParseDpkgOwner(out string) string {
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "diversion ") || strings.HasPrefix(line, "dpkg-query:") || strings.TrimSpace(line) == "" {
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
