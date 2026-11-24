package plan

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/tejaspratap/patchctl/internal/detect"
	"github.com/tejaspratap/patchctl/internal/pkgmgr"
	"github.com/tejaspratap/patchctl/internal/tools"
)

// nodot turns "8.3" into "83" (Alpine and Remi SCL package names).
func nodot(line string) string { return strings.ReplaceAll(line, ".", "") }

// patterns lists the packages that move together with the tool, per
// package manager (every php8.3-* package, nginx and its modules, ...).
func (p Planner) patterns(t tools.Tool, inst detect.Installation) []string {
	line := inst.Line
	switch p.Mgr.Name() {
	case "apt":
		switch t.Name {
		case "php":
			return []string{"php" + line + "*"}
		case "nginx":
			return []string{"nginx*", "libnginx-mod-*"}
		case "node":
			return []string{"nodejs"}
		case "java":
			return []string{"temurin-" + line + "-*", "openjdk-" + line + "-*"}
		case "docker":
			return []string{"docker-ce", "docker-ce-cli", "containerd.io", "docker-buildx-plugin", "docker-compose-plugin", "docker-ce-rootless-extras", "docker.io", "containerd", "runc"}
		}
	case "dnf":
		switch t.Name {
		case "php":
			if strings.HasPrefix(inst.Path, "/opt/remi/") {
				return []string{"php" + nodot(line) + "-*"}
			}
			return []string{"php", "php-*"}
		case "nginx":
			return []string{"nginx", "nginx-*"}
		case "node":
			return []string{"nodejs", "nodejs-*", "npm"}
		case "java":
			return []string{"temurin-" + line + "-*", "java-" + line + "-openjdk*"}
		case "docker":
			return []string{"docker-ce", "docker-ce-cli", "containerd.io", "docker-buildx-plugin", "docker-compose-plugin", "docker-ce-rootless-extras"}
		}
	case "apk":
		switch t.Name {
		case "php":
			return []string{"php" + nodot(line), "php" + nodot(line) + "-*"}
		case "nginx":
			return []string{"nginx", "nginx-mod-*"}
		case "node":
			return []string{inst.Package, "npm"}
		case "java":
			return []string{"openjdk" + line, "openjdk" + line + "-*"}
		case "docker":
			return []string{"docker", "docker-*", "containerd", "runc"}
		case "pnpm":
			return []string{"pnpm"}
		}
	}
	return nil
}

// installedPackages lists the installed packages that move together for
// this installation. Falls back to the binary's own package.
func (p Planner) installedPackages(ctx context.Context, t tools.Tool, inst detect.Installation) []pkgmgr.Pkg {
	if inst.Package == "" || p.Mgr == nil {
		return nil
	}
	var out []pkgmgr.Pkg
	if pats := p.patterns(t, inst); len(pats) > 0 {
		out = p.Mgr.Installed(ctx, pats...)
	}
	for _, pk := range out {
		if pk.Name == inst.Package {
			return out
		}
	}
	return append(out, pkgmgr.Pkg{Name: inst.Package, Version: inst.PkgInstalled})
}

// candidates fills To (the candidate) for installed packages.
func (p Planner) candidates(ctx context.Context, pkgs []pkgmgr.Pkg) []PkgChange {
	out := make([]PkgChange, 0, len(pkgs))
	for _, pk := range pkgs {
		c := PkgChange{Name: pk.Name, From: pk.Version}
		if pol, err := p.Mgr.Policy(ctx, pk.Name); err == nil && pol.Candidate != "" {
			c.To = pol.Candidate
		} else {
			c.To = pk.Version
		}
		out = append(out, c)
	}
	return out
}

// newPackages checks that packages a jump would add exist in the repos.
func (p Planner) newPackages(ctx context.Context, names []string) []PkgChange {
	out := make([]PkgChange, 0, len(names))
	for _, n := range names {
		c := PkgChange{Name: n}
		if pol, err := p.Mgr.Policy(ctx, n); err == nil && pol.Candidate != "" {
			c.To = pol.Candidate
		} else {
			c.Missing = true
		}
		out = append(out, c)
	}
	return out
}

// changed drops packages whose version stays the same.
func changed(pkgs []PkgChange) []PkgChange {
	out := make([]PkgChange, 0, len(pkgs))
	for _, pk := range pkgs {
		if pk.From != "" && pk.From == pk.To {
			continue
		}
		out = append(out, pk)
	}
	return out
}

// toPkgs converts changes to package specs at the target (to=true) or the
// installed version.
func toPkgs(c []PkgChange, to bool) []pkgmgr.Pkg {
	out := make([]pkgmgr.Pkg, 0, len(c))
	for _, pk := range c {
		v := pk.From
		if to {
			v = pk.To
		}
		out = append(out, pkgmgr.Pkg{Name: pk.Name, Version: v})
	}
	return out
}

func available(c []PkgChange) []string {
	var out []string
	for _, pk := range c {
		if !pk.Missing {
			out = append(out, pk.Name)
		}
	}
	return out
}

func hasPkg(pkgs []pkgmgr.Pkg, name string) bool {
	for _, pk := range pkgs {
		if pk.Name == name {
			return true
		}
	}
	return false
}

// svc is a service the tool runs and how to make it pick up a new binary.
type svc struct{ name, restart string }

func svcNames(s []svc) []string {
	out := make([]string, len(s))
	for i, x := range s {
		out[i] = x.name
	}
	return out
}

// fpmService names the PHP-FPM service for a line, or "" when FPM isn't installed.
func (p Planner) fpmService(line string, pkgs []pkgmgr.Pkg, scl bool) string {
	switch p.Mgr.Name() {
	case "apt":
		if hasPkg(pkgs, "php"+line+"-fpm") {
			return "php" + line + "-fpm"
		}
	case "dnf":
		if scl && hasPkg(pkgs, "php"+nodot(line)+"-php-fpm") {
			return "php" + nodot(line) + "-php-fpm"
		}
		if !scl && hasPkg(pkgs, "php-fpm") {
			return "php-fpm"
		}
	case "apk":
		if hasPkg(pkgs, "php"+nodot(line)+"-fpm") {
			return "php-fpm" + nodot(line)
		}
	}
	return ""
}

// fpmBinary is the FPM binary for a config test.
func (p Planner) fpmBinary(line string, scl bool) string {
	switch p.Mgr.Name() {
	case "apt":
		return "php-fpm" + line
	case "apk":
		return "php-fpm" + nodot(line)
	}
	if scl {
		return "/opt/remi/php" + nodot(line) + "/root/usr/sbin/php-fpm"
	}
	return "php-fpm"
}

// services lists what must be restarted for the tool to run the new
// version. apt and dnf package scripts restart Docker themselves; apk
// restarts nothing. PHP-FPM's reload re-executes the binary gracefully.
func (p Planner) services(ctx context.Context, t tools.Tool, line string, pkgs []pkgmgr.Pkg) []svc {
	var out []svc
	switch t.Name {
	case "php":
		if s := p.fpmService(line, pkgs, false); s != "" {
			out = append(out, svc{s, "reload"})
		}
		if s := p.fpmService(line, pkgs, true); s != "" && p.Mgr.Name() == "dnf" { // Remi's parallel php83-php-fpm
			out = append(out, svc{s, "reload"})
		}
	case "nginx":
		action := "restart" // a reload keeps running the old binary
		if p.Mgr.Name() == "apt" {
			action = "reload" // Debian's package already hot-swapped the binary
		}
		out = append(out, svc{"nginx", action})
	case "docker":
		if p.Mgr.Name() == "apk" {
			out = append(out, svc{"docker", "restart"})
		}
	}
	return out
}

func (p Planner) preflight(ctx context.Context, t tools.Tool, line string, pkgs []pkgmgr.Pkg) []Step {
	var out []Step
	switch t.Name {
	case "php":
		scl := hasPkg(pkgs, "php"+nodot(line)+"-php-fpm")
		if p.fpmService(line, pkgs, scl) != "" {
			out = append(out, checkStep("Pre-flight: PHP-FPM config test", p.fpmBinary(line, scl), "-t"))
		}
	case "nginx":
		out = append(out, checkStep("Pre-flight: nginx config test", "nginx", "-t"))
	}
	return out
}

// nginxInstalled reports whether nginx is on PATH.
func (p Planner) nginxInstalled() bool {
	_, err := p.Sys.LookPath("nginx")
	return err == nil
}

func (p Planner) checkLiveRestore(o *Option) {
	b, err := p.Sys.ReadFile("/etc/docker/daemon.json")
	var cfg struct {
		LiveRestore bool `json:"live-restore"`
	}
	if err == nil && json.Unmarshal(b, &cfg) == nil && cfg.LiveRestore {
		return
	}
	o.Risk = "high"
	o.Downtime = `live-restore is off, so restarting dockerd stops and restarts every container. To avoid that, set "live-restore": true in /etc/docker/daemon.json and reload docker first`
}

// refFiles lists files under dirs that mention needle.
func (p Planner) refFiles(ctx context.Context, needle string, dirs ...string) []string {
	var existing []string
	for _, d := range dirs {
		if _, err := p.Sys.Stat(d); err == nil {
			existing = append(existing, d)
		}
	}
	if len(existing) == 0 {
		return nil
	}
	res, _ := p.Sys.Output(ctx, "grep", append([]string{"-rlF", "--", needle}, existing...)...)
	var files []string
	for _, l := range strings.Split(res, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "/") {
			files = append(files, l)
		}
	}
	return files
}

// ------------------------------------------------- per-user (no package manager)

// asUser runs a bash script as the install's owner, with a login
// environment (HOME, nvm).
func asUser(user, script string) []string {
	if user == "" || user == "root" {
		return []string{"bash", "-c", script}
	}
	return []string{"su", "-", user, "-s", "/bin/bash", "-c", script}
}

const nvmInit = `. "${NVM_DIR:-$HOME/.nvm}/nvm.sh" >/dev/null 2>&1; `

// userSteps upgrades installs owned by a version manager or npm.
func (p Planner) userSteps(r Request, to string, o *Option) {
	inst, t := r.Inst, r.Tool
	from := inst.Version
	user := inst.User
	var do, undo, verifyPath string
	switch inst.Source {
	case detect.SourceNvm:
		do = nvmInit + fmt.Sprintf("nvm install %s --reinstall-packages-from=%s && nvm alias default %s", to, from, to)
		undo = nvmInit + "nvm alias default " + from
		verifyPath = strings.Replace(inst.Path, "/v"+from+"/", "/v"+to+"/", 1)
	case detect.SourceFnm:
		fnm := `export PATH="$HOME/.local/share/fnm:$HOME/.fnm:$PATH"; `
		do = fnm + fmt.Sprintf("fnm install %s && fnm default %s", to, to)
		undo = fnm + "fnm default " + from
		verifyPath = strings.Replace(inst.Path, "/v"+from+"/", "/v"+to+"/", 1)
	case detect.SourceCorepack:
		do = nvmInit + "COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack install -g pnpm@" + to
		undo = nvmInit + "COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack install -g pnpm@" + from
		verifyPath = inst.Path
		o.Manual = append(o.Manual, `Apps that pin "packageManager": "pnpm@…" in package.json keep their pinned version: bump it in each app repo`)
	case detect.SourceNpmGlobal:
		do = nvmInit + "npm install -g pnpm@" + to
		undo = nvmInit + "npm install -g pnpm@" + from
		verifyPath = inst.Path
	default:
		return
	}
	who := "as " + map[bool]string{true: "root", false: user}[user == "" || user == "root"]
	keeps := " (" + from + " stays installed)"
	if inst.Source == detect.SourceNpmGlobal {
		keeps = " (rollback reinstalls " + from + ")"
	}
	o.Steps = append(o.Steps,
		Step{Kind: KindRun, Desc: "Install " + t.Name + " " + to + " " + who + keeps + ": " + do, Cmd: asUser(user, do), Undo: asUser(user, undo)},
		verifyStep(t, verifyPath, to, "", nil, nil),
		hookStep(t.Name),
	)
	p.restartNote(t, o)
}
