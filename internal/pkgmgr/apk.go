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

// Apk is Alpine Linux (apk-tools 2 and 3 print the same for what we read).
type Apk struct{ Sys sys.System }

const (
	apkInstalledDB = "/lib/apk/db/installed"
	apkLocal       = "lib/apk/db/installed"
)

func (*Apk) Name() string        { return "apk" }
func (*Apk) LocalOrigin() string { return apkLocal }

// Owner parses "/usr/bin/php83 is owned by php83-8.3.37-r0".
func (a *Apk) Owner(ctx context.Context, path string) (string, error) {
	out, err := a.Sys.Output(ctx, "apk", "info", "--who-owns", path)
	if err != nil {
		return "", err
	}
	_, nv, ok := strings.Cut(strings.TrimSpace(out), " is owned by ")
	if !ok {
		return "", errors.New("no owner")
	}
	name, _ := splitApkNameVersion(strings.TrimSpace(nv))
	if name == "" {
		return "", errors.New("no owner")
	}
	return name, nil
}

// Installed parses `apk list --installed` lines:
// "php83-fpm-8.3.36-r0 aarch64 {php83} (PHP-3.01 ...) [installed]".
func (a *Apk) Installed(ctx context.Context, patterns ...string) []Pkg {
	res, _ := a.Sys.Output(ctx, "apk", append([]string{"list", "--installed"}, patterns...)...)
	var out []Pkg
	for _, line := range strings.Split(res, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || !strings.Contains(line, "[installed]") {
			continue
		}
		if n, v := splitApkNameVersion(f[0]); n != "" {
			out = append(out, Pkg{Name: n, Version: v})
		}
	}
	return out
}

// Policy parses `apk policy <pkg>`; versions are listed oldest first:
//
//	libcrypto3 policy:
//	  3.5.9-r0:
//	    lib/apk/db/installed
//	  3.5.9-r1:
//	    https://dl-cdn.alpinelinux.org/alpine/v3.24/main
func (a *Apk) Policy(ctx context.Context, name string) (Policy, error) {
	out, err := a.Sys.Output(ctx, "apk", "policy", name)
	if err != nil {
		return Policy{}, err
	}
	p := ParseApkPolicy(out)
	if p.Installed == "" && p.Candidate == "" {
		return p, fmt.Errorf("apk knows no package %s", name)
	}
	return p, nil
}

// ParseApkPolicy parses `apk policy` output.
func ParseApkPolicy(out string) Policy {
	p := Policy{Origins: map[string][]string{}}
	var order []string
	var cur string
	for _, line := range strings.Split(out, "\n") {
		t := strings.TrimSpace(line)
		switch {
		case t == "" || strings.HasSuffix(t, " policy:"):
		case strings.HasSuffix(t, ":") && !strings.Contains(t, "/"):
			cur = strings.TrimSuffix(t, ":")
			order = append(order, cur)
		case cur != "":
			p.Origins[cur] = append(p.Origins[cur], t)
		}
	}
	for _, v := range order {
		for _, o := range p.Origins[v] {
			if o == apkLocal {
				p.Installed = v
			} else {
				p.Candidate = v // ascending order: the last repo version wins
			}
		}
	}
	if p.Installed != "" && (p.Candidate == "" || indexOf(order, p.Installed) > indexOf(order, p.Candidate)) {
		p.Candidate = p.Installed
	}
	return p
}

func indexOf(list []string, s string) int {
	for i, x := range list {
		if x == s {
			return i
		}
	}
	return -1
}

func (a *Apk) MetadataAge(now time.Time) (time.Duration, bool) {
	return newest(a.Sys, now, "/var/cache/apk/APKINDEX.*.tar.gz", "/etc/apk/cache/APKINDEX.*.tar.gz")
}

func (*Apk) Upstream(v string) string { return upstreamOf(v) }
func (*Apk) Env() []string            { return nil }
func (*Apk) Refresh() []string        { return []string{"apk", "update"} }

// Upgrade pins exact versions when given (apk add name=version).
func (*Apk) Upgrade(pkgs []Pkg) []string {
	args := []string{"apk", "add", "--upgrade"}
	for _, p := range pkgs {
		if p.Version != "" {
			args = append(args, p.Name+"="+p.Version)
		} else {
			args = append(args, p.Name)
		}
	}
	return args
}

func (*Apk) Install(names []string) []string { return append([]string{"apk", "add"}, names...) }
func (*Apk) Remove(names []string) []string  { return append([]string{"apk", "del"}, names...) }

func (*Apk) SaveHow() string {
	return "a copy of the installed files and their apk database entries (Alpine repos keep only the newest version)"
}

// Save copies every file the packages own plus their entries in the apk
// database. Alpine repositories keep only the newest build, so the old
// package can't be downloaded again later.
func (a *Apk) Save(ctx context.Context, w io.Writer, dir string, pkgs []Pkg) (Snapshot, error) {
	snap := Snapshot{Dir: dir, Method: "apk-files", Pkgs: pkgs}
	if err := checkPkgs(pkgs); err != nil {
		return snap, err
	}
	if err := a.Sys.MkdirAll(dir, 0o700); err != nil {
		return snap, err
	}
	var all []string
	for _, p := range pkgs {
		files, err := a.files(ctx, p.Name)
		if err != nil {
			return snap, err
		}
		if err := a.Sys.WriteFile(filepath.Join(dir, p.Name+".files"), []byte(strings.Join(files, "\n")+"\n"), 0o600); err != nil {
			return snap, err
		}
		for _, f := range files {
			if sys.Exists(a.Sys, "/"+f) {
				all = append(all, f)
			}
		}
	}
	list := filepath.Join(dir, "files.list")
	if err := a.Sys.WriteFile(list, []byte(strings.Join(all, "\n")+"\n"), 0o600); err != nil {
		return snap, err
	}
	if err := a.Sys.Run(ctx, w, nil, "tar", "-cpf", filepath.Join(dir, "files.tar"), "-C", "/", "-T", list); err != nil {
		return snap, err
	}
	db, err := a.Sys.ReadFile(apkInstalledDB)
	if err != nil {
		return snap, err
	}
	var saved []string
	for _, p := range pkgs {
		st, ok := apkStanza(string(db), p.Name)
		if !ok {
			return snap, fmt.Errorf("%s is not in %s", p.Name, apkInstalledDB)
		}
		saved = append(saved, st)
	}
	return snap, a.Sys.WriteFile(filepath.Join(dir, "installed.part"), []byte(strings.Join(saved, "\n\n")+"\n"), 0o600)
}

// Restore removes files the new versions added, puts the saved files back
// and swaps the packages' database entries back to the saved ones.
func (a *Apk) Restore(ctx context.Context, w io.Writer, snap Snapshot) error {
	for _, p := range snap.Pkgs {
		oldList, err := a.Sys.ReadFile(filepath.Join(snap.Dir, p.Name+".files"))
		if err != nil {
			return err
		}
		old := map[string]bool{}
		for _, f := range strings.Fields(string(oldList)) {
			old[f] = true
		}
		cur, _ := a.files(ctx, p.Name)
		for _, f := range cur {
			if !old[f] {
				if err := a.Sys.Remove("/" + f); err == nil {
					fmt.Fprintln(w, "removed /"+f)
				}
			}
		}
	}
	if err := a.Sys.Run(ctx, w, nil, "tar", "-xpf", filepath.Join(snap.Dir, "files.tar"), "-C", "/"); err != nil {
		return err
	}
	part, err := a.Sys.ReadFile(filepath.Join(snap.Dir, "installed.part"))
	if err != nil {
		return err
	}
	db, err := a.Sys.ReadFile(apkInstalledDB)
	if err != nil {
		return err
	}
	newDB := string(db)
	for _, st := range strings.Split(strings.TrimSpace(string(part)), "\n\n") {
		newDB = replaceApkStanza(newDB, stanzaName(st), st)
	}
	return a.Sys.WriteFile(apkInstalledDB, []byte(newDB), 0o644)
}

// files lists what a package installed, relative to /.
func (a *Apk) files(ctx context.Context, name string) ([]string, error) {
	out, err := a.Sys.Output(ctx, "apk", "info", "-L", name)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasSuffix(l, " contains:") {
			continue
		}
		files = append(files, l)
	}
	return files, nil
}

// splitApkNameVersion splits "php83-fpm-8.3.36-r0" into ("php83-fpm", "8.3.36-r0").
func splitApkNameVersion(s string) (string, string) {
	i := strings.LastIndex(s, "-r")
	if i <= 0 {
		return "", ""
	}
	j := strings.LastIndex(s[:i], "-")
	if j <= 0 {
		return "", ""
	}
	return s[:j], s[j+1:]
}

func apkStanzas(db string) []string {
	return strings.Split(strings.Trim(db, "\n"), "\n\n")
}

func stanzaName(st string) string {
	for _, l := range strings.Split(st, "\n") {
		if n, ok := strings.CutPrefix(l, "P:"); ok {
			return n
		}
	}
	return ""
}

func apkStanza(db, name string) (string, bool) {
	for _, st := range apkStanzas(db) {
		if stanzaName(st) == name {
			return st, true
		}
	}
	return "", false
}

func replaceApkStanza(db, name, with string) string {
	sts := apkStanzas(db)
	for i, st := range sts {
		if stanzaName(st) == name {
			sts[i] = with
			return strings.Join(sts, "\n\n") + "\n\n"
		}
	}
	return strings.Join(append(sts, with), "\n\n") + "\n\n"
}
