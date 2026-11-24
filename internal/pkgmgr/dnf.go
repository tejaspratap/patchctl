package pkgmgr

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/tejaspratap/patchctl/internal/sys"
)

// Dnf is RHEL, CentOS Stream, AlmaLinux, Rocky, Oracle Linux, Amazon Linux 2023, Fedora.
type Dnf struct {
	Sys      sys.System
	security map[string]bool // packages with a pending security update (lazy)
}

const rpmInstalled = "@System"

func (*Dnf) Name() string        { return "dnf" }
func (*Dnf) LocalOrigin() string { return rpmInstalled }

func (d *Dnf) Owner(ctx context.Context, path string) (string, error) {
	out, err := d.Sys.Output(ctx, "rpm", "-qf", "--qf", "%{NAME}\n", path)
	if err != nil {
		return "", err
	}
	name := strings.TrimSpace(strings.Split(strings.TrimSpace(out), "\n")[0])
	if name == "" || strings.Contains(name, " ") {
		return "", errors.New("no owner")
	}
	return name, nil
}

const rpmFormat = "%{NAME} %{EPOCHNUM}:%{VERSION}-%{RELEASE}\n"

func (d *Dnf) Installed(ctx context.Context, patterns ...string) []Pkg {
	res, _ := d.Sys.Output(ctx, "rpm", append([]string{"-qa", "--qf", rpmFormat}, patterns...)...)
	var out []Pkg
	seen := map[string]bool{}
	for _, line := range strings.Split(res, "\n") {
		f := strings.Fields(line)
		if len(f) != 2 || seen[f[0]] {
			continue
		}
		seen[f[0]] = true
		out = append(out, Pkg{Name: f[0], Version: trimZeroEpoch(f[1])})
	}
	return out
}

func (d *Dnf) Policy(ctx context.Context, name string) (Policy, error) {
	p := Policy{Origins: map[string][]string{}}
	if out, err := d.Sys.Output(ctx, "rpm", "-q", "--qf", "%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n", name); err == nil {
		lines := strings.Fields(out)
		if len(lines) > 0 {
			p.Installed = trimZeroEpoch(lines[len(lines)-1])
		}
	}
	if p.Installed != "" {
		from := rpmInstalled
		if out, err := d.Sys.Output(ctx, "dnf", "-q", "repoquery", "--installed", "--qf", "%{from_repo}\n", name); err == nil {
			if f := strings.Fields(out); len(f) > 0 && f[0] != "" && f[0] != "(none)" {
				from = f[0]
			}
		}
		p.Origins[p.Installed] = append(p.Origins[p.Installed], rpmInstalled)
		if from != rpmInstalled {
			p.Origins[p.Installed] = append(p.Origins[p.Installed], from)
		}
	}
	out, err := d.Sys.Output(ctx, "dnf", "-q", "repoquery", "--qf", "%{evr} %{repoid}\n", name)
	if err != nil && p.Installed == "" {
		return p, fmt.Errorf("dnf repoquery %s: %w", name, err)
	}
	p.Candidate = p.Installed
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		v := trimZeroEpoch(f[0])
		p.Origins[v] = appendOnce(p.Origins[v], f[1])
		if p.Candidate == "" || RPMVerCmp(v, p.Candidate) > 0 {
			p.Candidate = v
		}
	}
	if p.Installed == "" && p.Candidate == "" {
		return p, fmt.Errorf("dnf knows no package %s", name)
	}
	if p.HasUpgrade() {
		p.Security = d.securityUpdates(ctx)[name]
	}
	return p, nil
}

// securityUpdates lists packages whose pending update is a security
// advisory (updateinfo). Repos without updateinfo (Remi, NodeSource) never
// show up here; their tools are judged by upstream security data instead.
func (d *Dnf) securityUpdates(ctx context.Context) map[string]bool {
	if d.security != nil {
		return d.security
	}
	d.security = map[string]bool{}
	out, _ := d.Sys.Output(ctx, "dnf", "-q", "updateinfo", "list", "--security", "--updates")
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) >= 3 {
			if n := nameFromNEVRA(f[len(f)-1]); n != "" {
				d.security[n] = true
			}
		}
	}
	return d.security
}

func (d *Dnf) MetadataAge(now time.Time) (time.Duration, bool) {
	return newest(d.Sys, now, "/var/cache/dnf/*/repodata/repomd.xml", "/var/cache/libdnf5/*/repodata/repomd.xml")
}

func (*Dnf) Upstream(v string) string { return upstreamOf(v) }
func (*Dnf) Env() []string            { return nil }
func (*Dnf) Refresh() []string        { return []string{"dnf", "-y", "makecache", "--refresh"} }

func (*Dnf) Upgrade(pkgs []Pkg) []string {
	args := []string{"dnf", "-y", "upgrade"}
	for _, p := range pkgs {
		args = append(args, nevr(p))
	}
	return args
}

func (*Dnf) Install(names []string) []string {
	return append([]string{"dnf", "-y", "install"}, names...)
}

func (*Dnf) Remove(names []string) []string {
	return append([]string{"dnf", "-y", "remove", "--noautoremove"}, names...)
}

func (*Dnf) SaveHow() string {
	return "dnf download of the installed versions, or rpmrebuild when the repo no longer has them"
}

func (d *Dnf) Save(ctx context.Context, w io.Writer, dir string, pkgs []Pkg) (Snapshot, error) {
	snap := Snapshot{Dir: dir, Method: "rpm", Pkgs: pkgs}
	if err := checkPkgs(pkgs); err != nil {
		return snap, err
	}
	if err := d.Sys.MkdirAll(dir, 0o700); err != nil {
		return snap, err
	}
	specs := make([]string, len(pkgs))
	for i, p := range pkgs {
		specs[i] = nevr(p)
	}
	_ = d.Sys.Run(ctx, w, nil, "dnf", append([]string{"-q", "download", "--destdir", dir}, specs...)...)
	missing := d.missingRPMs(dir, pkgs)
	if len(missing) == 0 {
		return snap, nil
	}
	fmt.Fprintf(w, "the repo no longer has %s; rebuilding with rpmrebuild\n", strings.Join(names(missing), ", "))
	if _, err := d.Sys.LookPath("rpmrebuild"); err != nil {
		if err := d.Sys.Run(ctx, w, nil, "dnf", "-y", "install", "rpmrebuild"); err != nil {
			return snap, fmt.Errorf("cannot save %s for rollback: not in the repo any more, and rpmrebuild is not installable (enable EPEL)", strings.Join(names(missing), ", "))
		}
	}
	for _, p := range missing {
		if err := d.Sys.Run(ctx, w, nil, "rpmrebuild", "--batch", "--directory="+dir, p.Name); err != nil {
			return snap, err
		}
	}
	// rpmrebuild writes into <dir>/<arch>/; Restore globs both levels.
	if still := d.missingRPMs(dir, pkgs); len(still) > 0 {
		return snap, fmt.Errorf("no saved .rpm for %s", strings.Join(names(still), ", "))
	}
	return snap, nil
}

func (d *Dnf) rpms(dir string) []string {
	a, _ := d.Sys.Glob(filepath.Join(dir, "*.rpm"))
	b, _ := d.Sys.Glob(filepath.Join(dir, "*", "*.rpm"))
	return append(a, b...)
}

func (d *Dnf) missingRPMs(dir string, pkgs []Pkg) []Pkg {
	have := d.rpms(dir)
	var missing []Pkg
	for _, p := range pkgs {
		found := false
		for _, f := range have {
			if nameFromNEVRA(strings.TrimSuffix(filepath.Base(f), ".rpm")) == p.Name {
				found = true
				break
			}
		}
		if !found {
			missing = append(missing, p)
		}
	}
	return missing
}

func (d *Dnf) Restore(ctx context.Context, w io.Writer, snap Snapshot) error {
	files := d.rpms(snap.Dir)
	if len(files) == 0 {
		return fmt.Errorf("no .rpm files in %s", snap.Dir)
	}
	return d.Sys.Run(ctx, w, nil, "rpm", append([]string{"-Uvh", "--oldpackage", "--replacepkgs"}, files...)...)
}

// nevr is the dnf spec for an exact version: name-[epoch:]version-release.
func nevr(p Pkg) string {
	if p.Version == "" {
		return p.Name
	}
	return p.Name + "-" + p.Version
}

func trimZeroEpoch(v string) string { return strings.TrimPrefix(v, "0:") }

// nameFromNEVRA turns "curl-minimal-7.76.1-44.el9_9.1.aarch64" into "curl-minimal".
func nameFromNEVRA(s string) string {
	if i := strings.LastIndex(s, "."); i > 0 && !strings.ContainsAny(s[i+1:], "-") {
		switch s[i+1:] {
		case "x86_64", "aarch64", "noarch", "i686", "ppc64le", "s390x", "armv7hl":
			s = s[:i]
		}
	}
	for range 2 { // drop -release, then -version
		i := strings.LastIndex(s, "-")
		if i <= 0 {
			return ""
		}
		s = s[:i]
	}
	return s
}

func appendOnce(list []string, s string) []string {
	for _, x := range list {
		if x == s {
			return list
		}
	}
	return append(list, s)
}

// RPMVerCmp compares two [epoch:]version-release strings like rpm does.
func RPMVerCmp(a, b string) int {
	ea, va, ra := splitEVR(a)
	eb, vb, rb := splitEVR(b)
	if c := segCmp(ea, eb); c != 0 {
		return c
	}
	if c := segCmp(va, vb); c != 0 {
		return c
	}
	return segCmp(ra, rb)
}

func splitEVR(s string) (e, v, r string) {
	e = "0"
	if i := strings.Index(s, ":"); i >= 0 {
		e, s = s[:i], s[i+1:]
	}
	v, r, _ = strings.Cut(s, "-")
	return e, v, r
}

// segCmp is rpmvercmp: alternating runs of digits and letters, digits win,
// "~" sorts before everything, separators are ignored.
func segCmp(a, b string) int {
	for {
		a = strings.TrimLeftFunc(a, func(r rune) bool { return !isAlnum(r) && r != '~' })
		b = strings.TrimLeftFunc(b, func(r rune) bool { return !isAlnum(r) && r != '~' })
		if strings.HasPrefix(a, "~") || strings.HasPrefix(b, "~") {
			switch {
			case !strings.HasPrefix(a, "~"):
				return 1
			case !strings.HasPrefix(b, "~"):
				return -1
			}
			a, b = a[1:], b[1:]
			continue
		}
		if a == "" || b == "" {
			switch {
			case a == "" && b == "":
				return 0
			case a == "":
				return -1
			}
			return 1
		}
		digits := a[0] >= '0' && a[0] <= '9'
		ra, restA := run(a, digits)
		rb, restB := run(b, digits)
		if rb == "" { // different kinds: numeric beats alpha
			if digits {
				return 1
			}
			return -1
		}
		if digits {
			ra, rb = strings.TrimLeft(ra, "0"), strings.TrimLeft(rb, "0")
			if len(ra) != len(rb) {
				if len(ra) > len(rb) {
					return 1
				}
				return -1
			}
		}
		if c := strings.Compare(ra, rb); c != 0 {
			return c
		}
		a, b = restA, restB
	}
}

func run(s string, digits bool) (string, string) {
	i := 0
	for i < len(s) && ((digits && s[i] >= '0' && s[i] <= '9') || (!digits && isAlpha(rune(s[i])))) {
		i++
	}
	return s[:i], s[i:]
}

func isAlpha(r rune) bool { return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') }
func isAlnum(r rune) bool { return isAlpha(r) || (r >= '0' && r <= '9') }
