package plan

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/tejaspratap/patchctl/internal/detect"
	"github.com/tejaspratap/patchctl/internal/pkgmgr"
	"github.com/tejaspratap/patchctl/internal/version"
)

func (p Planner) jump(ctx context.Context, r Request, pkgs []pkgmgr.Pkg) (Option, string) {
	inst, t, to := r.Inst, r.Tool, r.Target.Name
	switch {
	case to == "":
		return Option{}, "jump: no target line. Set target_line in baseline.json or pass --line"
	case to == inst.Line:
		return Option{}, fmt.Sprintf("jump: already on the target line %s (%s)", to, r.TargetReason)
	case !r.TargetFound:
		return Option{}, fmt.Sprintf("jump: target line %s not found upstream", to)
	case lineLess(to, inst.Line):
		return Option{}, fmt.Sprintf("jump: target line %s is older than the installed line %s", to, inst.Line)
	}
	o := Option{
		Kind: "jump", From: inst.Version, To: r.Target.Latest, FromLine: inst.Line, ToLine: to, Risk: "high",
		Why: fmt.Sprintf("move to line %s (%s)", to, r.TargetReason),
	}
	if r.Current.EOL {
		o.Why += fmt.Sprintf("; line %s is end-of-life", inst.Line)
		o.Security = true
	}
	if r.Target.EOL {
		o.Blockers = append(o.Blockers, fmt.Sprintf("target line %s is itself end-of-life", to))
	}
	manual := func(msg ...string) (Option, string) {
		o.Steps = nil
		o.Manual = append(o.Manual, msg...)
		return o, ""
	}
	if !inst.Source.Packaged() {
		switch inst.Source {
		case detect.SourceNvm, detect.SourceFnm, detect.SourceCorepack, detect.SourceNpmGlobal:
			if t.Name == "pnpm" {
				o.Risk = "medium"
			}
			p.userSteps(r, r.Target.Latest, &o)
			o.Manual = append(o.Manual, "Test the apps on "+t.Name+" "+to+" first (CI/staging)")
			return o, ""
		}
		return manual(fmt.Sprintf("%s at %s is not managed by a package manager: install %s %s from the official release", t.Name, inst.Path, t.Name, to))
	}
	if p.Mgr == nil {
		return manual("no supported package manager on this host")
	}
	if inst.Source == detect.SourceLocalPkg {
		return manual("installed from a local package file: add the vendor's repository first")
	}

	switch t.Name {
	case "php":
		return p.jumpPHP(ctx, r, pkgs, o)
	case "node":
		switch {
		case inst.Source == detect.SourceNodeSource:
			return p.jumpNodeSource(ctx, r, pkgs, o)
		case p.Mgr.Name() == "dnf":
			return p.jumpModule(ctx, r, pkgs, o, "nodejs")
		}
		return manual(fmt.Sprintf("the %s nodejs package ships one Node line per OS release: install Node %s from NodeSource or nvm instead", p.Mgr.Name(), to))
	case "java":
		if p.Mgr.Name() == "apk" {
			return manual(fmt.Sprintf("apk add openjdk%s, then point JAVA_HOME and /usr/lib/jvm/default-jvm at it", to))
		}
		return p.jumpJava(ctx, r, pkgs, o)
	case "nginx", "docker":
		if inst.Source.UsesPkgVersions() {
			vendor := map[string]string{"nginx": "the nginx.org repository (stable)", "docker": "download.docker.com"}[t.Name]
			return manual(fmt.Sprintf("the distribution ships one %s line per OS release: switch to %s to get line %s (a reinstall, done by hand)", t.Name, vendor, to))
		}
		return p.jumpSamePackages(ctx, r, pkgs, o)
	case "pnpm":
		return manual("pnpm from " + p.Mgr.Name() + " follows the OS release: install pnpm " + to + " with corepack or npm instead")
	}
	return manual("no automated jump for " + t.Name)
}

// ------------------------------------------------------------------ PHP

func (p Planner) jumpPHP(ctx context.Context, r Request, pkgs []pkgmgr.Pkg, o Option) (Option, string) {
	switch p.Mgr.Name() {
	case "apt":
		return p.jumpPHPSideBySide(ctx, r, pkgs, o, phpLayoutApt(r.Inst.Line, r.Target.Name))
	case "apk":
		return p.jumpPHPSideBySide(ctx, r, pkgs, o, phpLayoutApk(r.Inst.Line, r.Target.Name))
	}
	if strings.HasPrefix(r.Inst.Path, "/opt/remi/") {
		o.Manual = append(o.Manual, fmt.Sprintf("Remi's parallel packages (php%s-php-*) are not automated yet: dnf install php%s-php-fpm …, port /etc/opt/remi/php%s/ and switch the web server", nodot(r.Inst.Line), nodot(r.Target.Name), nodot(r.Inst.Line)))
		return o, ""
	}
	return p.jumpModule(ctx, r, pkgs, o, "php")
}

// builtIn lists extensions that became part of PHP core, so the new line
// has no package for them.
var builtIn = map[string]string{"json": "8.0", "opcache": "8.5"}

// phpLayout is where one PHP line lives on a distribution family.
type phpLayout struct {
	from, to              string // package prefixes: php8.3 / php83
	fpmFrom, fpmTo        string // services
	poolFrom, poolTo      string // FPM pool directories
	binFrom, binTo        string
	sockFrom, sockTo      string // default socket names, referenced by nginx
	iniFrom, iniTo        func(sapi string) string
	iniDefault            func(sapi string) string
	confdFrom, confdTo    func(sapi string) string
	sapis                 []string
	alternative           bool
	cronDirs, nginxDirs   []string
	supervisorDirs        []string
	systemdDir            string
	fpmPkgFrom, fpmBinOld string
}

func phpLayoutApt(f, t string) phpLayout {
	return phpLayout{
		from: "php" + f, to: "php" + t,
		fpmFrom: "php" + f + "-fpm", fpmTo: "php" + t + "-fpm",
		poolFrom: "/etc/php/" + f + "/fpm/pool.d", poolTo: "/etc/php/" + t + "/fpm/pool.d",
		binFrom: "/usr/bin/php" + f, binTo: "/usr/bin/php" + t,
		sockFrom: "php" + f + "-fpm.sock", sockTo: "php" + t + "-fpm.sock",
		iniFrom: func(s string) string { return "/etc/php/" + f + "/" + s + "/php.ini" },
		iniTo:   func(s string) string { return "/etc/php/" + t + "/" + s + "/php.ini" },
		iniDefault: func(s string) string {
			if s == "cli" {
				return "/usr/lib/php/" + f + "/php.ini-production.cli"
			}
			return "/usr/lib/php/" + f + "/php.ini-production"
		},
		confdFrom:      func(s string) string { return "/etc/php/" + f + "/" + s + "/conf.d" },
		confdTo:        func(s string) string { return "/etc/php/" + t + "/" + s + "/conf.d" },
		sapis:          []string{"fpm", "cli"},
		alternative:    true,
		cronDirs:       []string{"/etc/cron.d", "/etc/crontab", "/var/spool/cron/crontabs"},
		nginxDirs:      []string{"/etc/nginx"},
		supervisorDirs: []string{"/etc/supervisor"},
		systemdDir:     "/etc/systemd/system",
		fpmPkgFrom:     "php" + f + "-fpm",
		fpmBinOld:      "php-fpm" + f,
	}
}

func phpLayoutApk(f, t string) phpLayout {
	a, b := nodot(f), nodot(t)
	return phpLayout{
		from: "php" + a, to: "php" + b,
		fpmFrom: "php-fpm" + a, fpmTo: "php-fpm" + b,
		poolFrom: "/etc/php" + a + "/php-fpm.d", poolTo: "/etc/php" + b + "/php-fpm.d",
		binFrom: "/usr/bin/php" + a, binTo: "/usr/bin/php" + b,
		sockFrom: "php" + a, sockTo: "php" + b,
		confdFrom:      func(string) string { return "/etc/php" + a + "/conf.d" },
		confdTo:        func(string) string { return "/etc/php" + b + "/conf.d" },
		sapis:          []string{"all"},
		cronDirs:       []string{"/etc/crontabs", "/etc/periodic"},
		nginxDirs:      []string{"/etc/nginx"},
		supervisorDirs: []string{"/etc/supervisor.d", "/etc/supervisord.conf"},
		fpmPkgFrom:     "php" + a + "-fpm",
		fpmBinOld:      "php-fpm" + a,
	}
}

// jumpPHPSideBySide installs the new line next to the old one, ports the
// FPM pools and custom settings, moves the web server and the CLI over, and
// leaves the old line installed so the switch can be undone.
func (p Planner) jumpPHPSideBySide(ctx context.Context, r Request, pkgs []pkgmgr.Pkg, o Option, L phpLayout) (Option, string) {
	inst, to := r.Inst, r.Target.Name
	from := inst.Line
	var newNames []string
	for _, pk := range pkgs {
		if !strings.HasPrefix(pk.Name, L.from) {
			continue
		}
		suffix := strings.TrimPrefix(pk.Name, L.from)
		if since, ok := builtIn[strings.TrimPrefix(suffix, "-")]; ok && !lineLess(to, since) {
			o.Manual = append(o.Manual, fmt.Sprintf("%s has no package for PHP %s: it is built into PHP since %s", strings.TrimPrefix(suffix, "-"), to, since))
			continue
		}
		newNames = append(newNames, L.to+suffix)
	}
	hasFPM := hasPkg(pkgs, L.fpmPkgFrom)

	if inst.Source.UsesPkgVersions() && p.Mgr.Name() == "apt" {
		// The distro archive ships one PHP line per release: add ondrej first.
		o.Packages = make([]PkgChange, len(newNames))
		for i, n := range newNames {
			o.Packages[i] = PkgChange{Name: n}
		}
		o.Steps = append(o.Steps, p.ondrejRepoSteps()...)
		o.Manual = append(o.Manual, "Extension packages are checked when they are installed: if one doesn't exist for PHP "+to+", the install fails and everything is rolled back")
	} else {
		o.Packages = p.newPackages(ctx, newNames)
		base := map[string]bool{L.to: true, L.to + "-cli": true, L.to + "-common": true, L.to + "-fpm": true}
		for _, pk := range o.Packages {
			if pk.Missing && base[pk.Name] {
				o.Blockers = []string{fmt.Sprintf("PHP %s is not packaged for %s yet (%s is not available)", to, p.OS, pk.Name)}
				break
			}
			if pk.Missing {
				o.Blockers = append(o.Blockers, pk.Name+" is not available: the app may need that extension. Find a replacement or remove the old one first")
			}
		}
		newNames = available(o.Packages)
	}

	var pre []Step
	if hasFPM {
		pre = append(pre, checkStep("Pre-flight: PHP-FPM "+from+" config test", L.fpmBinOld, "-t"))
	}
	if p.nginxInstalled() {
		pre = append(pre, checkStep("Pre-flight: nginx config test", "nginx", "-t"))
	}
	o.Steps = append(pre, o.Steps...)
	o.Steps = append(o.Steps, Step{Kind: KindPackages, Install: true, Desc: "Install PHP " + to + " next to " + from + ": " + strings.Join(p.Mgr.Install(newNames), " "),
		Cmd: p.Mgr.Install(newNames), Env: p.Mgr.Env(), Pkgs: namesOnly(newNames)})

	verifySvcs := []string{}
	if hasFPM {
		pools, _ := p.Sys.Glob(filepath.Join(L.poolFrom, "*.conf"))
		hasWWW := false
		for _, f := range pools {
			b, err := p.Sys.ReadFile(f)
			if err != nil {
				continue
			}
			if filepath.Base(f) == "www.conf" {
				hasWWW = true
			}
			o.Steps = append(o.Steps, writeStep("Port FPM pool "+filepath.Base(f), filepath.Join(L.poolTo, filepath.Base(f)), strings.ReplaceAll(string(b), L.sockFrom, L.sockTo)))
		}
		if !hasWWW {
			o.Steps = append(o.Steps, writeStep("Disable the package's default pool (your "+from+" setup has none)", filepath.Join(L.poolTo, "www.conf"), "; disabled by patchctl: the pools were ported from PHP "+from+"\n"))
		}
		for _, sapi := range L.sapis {
			if L.iniFrom != nil && sapi != "all" {
				o.Steps = append(o.Steps, Step{Kind: KindPortIni, Desc: "Carry over php.ini settings you changed (" + sapi + "): " + L.iniFrom(sapi) + " → " + L.iniTo(sapi),
					Src: L.iniFrom(sapi), Default: L.iniDefault(sapi), Path: L.iniTo(sapi)})
			}
			files, _ := p.Sys.Glob(filepath.Join(L.confdFrom(sapi), "*.ini"))
			for _, f := range files {
				fi, err := p.Sys.Stat(f)
				if err != nil || !fi.Mode().IsRegular() || p.ownedByPackage(ctx, f) {
					continue // symlinks into mods-available and package files come with the new packages
				}
				if b, err := p.Sys.ReadFile(f); err == nil {
					o.Steps = append(o.Steps, writeStep("Copy custom setting "+filepath.Base(f), filepath.Join(L.confdTo(sapi), filepath.Base(f)), string(b)))
				}
			}
		}
		o.Steps = append(o.Steps,
			p.serviceStep("stop", L.fpmFrom), p.serviceStep("disable", L.fpmFrom),
			p.serviceStep("enable", L.fpmTo), p.serviceStep("restart", L.fpmTo))
		verifySvcs = append(verifySvcs, L.fpmTo)
		if p.nginxInstalled() {
			if files := p.refFiles(ctx, L.sockFrom, L.nginxDirs...); len(files) > 0 {
				o.Steps = append(o.Steps, editStep("Point nginx at the PHP "+to+" socket", files, L.sockFrom, L.sockTo))
			}
			o.Steps = append(o.Steps, runStep("nginx config test", []string{"nginx", "-t"}, nil), p.serviceStep("reload", "nginx"))
			verifySvcs = append(verifySvcs, "nginx")
		}
	}
	if L.alternative {
		if _, err := p.Sys.LookPath("update-alternatives"); err == nil {
			o.Steps = append(o.Steps, Step{Kind: KindAlternative, Desc: "Make PHP " + to + " the default `php`: update-alternatives --set php " + L.binTo, Name: "php", Path: L.binTo})
		}
	}
	dirs := append(append(append([]string{}, L.cronDirs...), L.supervisorDirs...), L.systemdDir)
	if files := p.refFiles(ctx, L.binFrom, dirs...); len(files) > 0 {
		o.Steps = append(o.Steps, editStep("Point cron jobs, workers and units at PHP "+to, files, L.binFrom, L.binTo))
		o.Steps = append(o.Steps, p.reloadConsumers(files, L.systemdDir)...)
	}
	o.Steps = append(o.Steps, verifyStep(r.Tool, L.binTo, "", to, nil, verifySvcs), hookStep("php"))
	o.Steps[len(o.Steps)-2].Mandatory = true // the new FPM must run even though it wasn't running before
	if !L.alternative {
		o.Manual = append(o.Manual, "Scripts that call plain `php` keep using PHP "+from+" (Alpine has no alternatives): call "+L.binTo+" explicitly")
	}
	if L.iniFrom == nil {
		o.Manual = append(o.Manual, "Compare /etc/php"+nodot(from)+"/php.ini with /etc/php"+nodot(to)+"/php.ini and carry over your changes")
	}
	o.Manual = append(o.Manual,
		"Test the application on PHP "+to+" first (CI/staging): composer.json \"require.php\" and \"config.platform.php\", deprecations",
		"PHP "+from+" stays installed so `sudo patchctl rollback` can switch back. Remove it when you're confident: "+strings.Join(p.Mgr.Remove([]string{L.from + "*"}), " "))
	return o, ""
}

// ownedByPackage reports whether a package installed the file.
func (p Planner) ownedByPackage(ctx context.Context, path string) bool {
	_, err := p.Mgr.Owner(ctx, path)
	return err == nil
}

// reloadConsumers makes supervisor and systemd pick up edited files.
func (p Planner) reloadConsumers(files []string, systemdDir string) []Step {
	var out []Step
	sup, units := false, []string{}
	for _, f := range files {
		switch {
		case strings.Contains(f, "supervisor"):
			sup = true
		case systemdDir != "" && strings.HasPrefix(f, systemdDir+"/") && strings.HasSuffix(f, ".service"):
			units = append(units, strings.TrimSuffix(filepath.Base(f), ".service"))
		}
	}
	if sup {
		if _, err := p.Sys.LookPath("supervisorctl"); err == nil {
			out = append(out, Step{Kind: KindRun, Desc: "Restart changed supervisor programs: supervisorctl update", Cmd: []string{"supervisorctl", "update"}, Undo: []string{"supervisorctl", "update"}, UndoLast: true})
		}
	}
	if len(units) > 0 {
		out = append(out, Step{Kind: KindRun, Desc: "systemctl daemon-reload", Cmd: []string{"systemctl", "daemon-reload"}, Undo: []string{"systemctl", "daemon-reload"}, UndoLast: true})
		for _, u := range units {
			out = append(out, p.serviceStep("restart", u))
		}
	}
	return out
}

func (p Planner) ondrejRepoSteps() []Step {
	if p.OS.ID == "ubuntu" || contains(p.OS.Like, "ubuntu") {
		var out []Step
		if _, err := p.Sys.LookPath("add-apt-repository"); err != nil {
			out = append(out, Step{Kind: KindPackages, Install: true, Desc: "Install add-apt-repository: apt-get install -y software-properties-common",
				Cmd: p.Mgr.Install([]string{"software-properties-common"}), Env: p.Mgr.Env(), Pkgs: namesOnly([]string{"software-properties-common"})})
		}
		return append(out, Step{Kind: KindRun, Desc: "Add the ondrej/php PPA (the Ubuntu archive ships one PHP line per release): add-apt-repository -y ppa:ondrej/php",
			Cmd: []string{"add-apt-repository", "-y", "ppa:ondrej/php"}, Undo: []string{"add-apt-repository", "-y", "--remove", "ppa:ondrej/php"}})
	}
	codename := p.OS.Codename
	return []Step{
		{Kind: KindRun, Desc: "Fetch the packages.sury.org signing key",
			Cmd:  []string{"curl", "-fsSLo", "/usr/share/keyrings/deb.sury.org-php.gpg", "https://packages.sury.org/php/apt.gpg"},
			Undo: []string{"rm", "-f", "/usr/share/keyrings/deb.sury.org-php.gpg"}},
		writeStep("Add the packages.sury.org PHP repository (Debian ships one PHP line per release)", "/etc/apt/sources.list.d/php.list",
			"deb [signed-by=/usr/share/keyrings/deb.sury.org-php.gpg] https://packages.sury.org/php/ "+codename+" main\n"),
		{Kind: KindRun, Desc: "apt-get update", Cmd: []string{"apt-get", "update"}, Undo: []string{"apt-get", "update"}, UndoLast: true},
	}
}

// ----------------------------------------------------------- dnf modules

// jumpModule switches a dnf module stream (php:remi-8.3 → php:remi-8.4,
// nodejs:20 → nodejs:22). The packages are replaced in place; rollback
// switches the stream back and reinstalls the saved packages.
func (p Planner) jumpModule(ctx context.Context, r Request, pkgs []pkgmgr.Pkg, o Option, module string) (Option, string) {
	to := r.Target.Name
	enabled, _ := p.Sys.Output(ctx, "dnf", "-q", "module", "list", "--enabled", module)
	cur := moduleStream(enabled, module)
	if cur == "" {
		o.Manual = append(o.Manual, fmt.Sprintf("%s here doesn't come from a dnf module stream (Enterprise Linux 10 dropped modules): install %s %s from its vendor repository", module, module, to))
		return o, ""
	}
	prefix := strings.TrimSuffix(cur, r.Inst.Line)
	target := prefix + to
	all, _ := p.Sys.Output(ctx, "dnf", "-q", "module", "list", module)
	if !hasStream(all, module, target) {
		o.Blockers = append(o.Blockers, fmt.Sprintf("module stream %s:%s is not available (enabled: %s:%s)", module, target, module, cur))
	}
	if module == "php" {
		o.Steps = append(o.Steps, p.preflight(ctx, r.Tool, r.Inst.Line, pkgs)...)
	}
	o.Steps = append(o.Steps,
		saveStep(p.Mgr, pkgs),
		Step{Kind: KindPackages, Desc: fmt.Sprintf("Switch the module stream: dnf -y module switch-to %s:%s (back: %s:%s)", module, target, module, cur),
			Cmd: []string{"dnf", "-y", "module", "switch-to", module + ":" + target}, Undo: []string{"dnf", "-y", "module", "switch-to", module + ":" + cur}, Pkgs: pkgs})
	var svcs []string
	if module == "php" && hasPkg(pkgs, "php-fpm") {
		o.Steps = append(o.Steps, p.serviceStep("restart", "php-fpm"))
		svcs = append(svcs, "php-fpm")
		if p.nginxInstalled() {
			o.Steps = append(o.Steps, runStep("nginx config test", []string{"nginx", "-t"}, nil))
		}
	}
	o.Steps = append(o.Steps, verifyStep(r.Tool, r.Inst.Path, "", to, nil, svcs), hookStep(r.Tool.Name))
	o.Manual = append(o.Manual, "Test the application on "+module+" "+to+" first (CI/staging)")
	p.restartNote(r.Tool, &o)
	return o, ""
}

// moduleStream finds the stream in `dnf module list` output:
// "php  remi-8.4 [e] common [d], devel, minimal PHP scripting language".
func moduleStream(out, module string) string {
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == module {
			return f[1]
		}
	}
	return ""
}

func hasStream(out, module, stream string) bool {
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == module && f[1] == stream {
			return true
		}
	}
	return false
}

// -------------------------------------------------------------- NodeSource

func (p Planner) jumpNodeSource(ctx context.Context, r Request, pkgs []pkgmgr.Pkg, o Option) (Option, string) {
	from, to := r.Inst.Line, r.Target.Name
	var files []string
	var old, new string
	var refresh []string
	switch p.Mgr.Name() {
	case "apt":
		old, new = "node_"+from+".x", "node_"+to+".x"
		files = p.refFiles(ctx, old, "/etc/apt/sources.list.d")
		refresh = []string{"apt-get", "update"}
	case "dnf":
		old, new = "pub_"+from+".x", "pub_"+to+".x"
		files = p.refFiles(ctx, old, "/etc/yum.repos.d")
		if len(files) == 0 {
			old, new = "node_"+from+".x", "node_"+to+".x"
			files = p.refFiles(ctx, old, "/etc/yum.repos.d")
		}
		refresh = []string{"dnf", "-y", "makecache", "--refresh"}
	}
	if len(files) == 0 {
		o.Blockers = append(o.Blockers, "can't find the NodeSource repository file that selects line "+from)
		return o, ""
	}
	node := []pkgmgr.Pkg{{Name: "nodejs", Version: r.Inst.PkgInstalled}}
	for _, pk := range pkgs {
		if pk.Name == "nodejs" {
			node = []pkgmgr.Pkg{pk}
		}
	}
	o.Steps = append(o.Steps,
		saveStep(p.Mgr, node),
		editStep("Point NodeSource at line "+to, files, old, new),
		Step{Kind: KindRun, Desc: "Refresh the package lists: " + strings.Join(refresh, " "), Cmd: refresh, Undo: refresh, UndoLast: true},
		Step{Kind: KindPackages, Desc: "Upgrade: " + strings.Join(p.Mgr.Upgrade(namesOnly([]string{"nodejs"})), " "), Cmd: p.Mgr.Upgrade(namesOnly([]string{"nodejs"})), Env: p.Mgr.Env(), Pkgs: node},
		verifyStep(r.Tool, r.Inst.Path, "", to, nil, nil),
		hookStep("node"),
	)
	o.Manual = append(o.Manual, "Test the apps on Node "+to+" first (CI/staging); check package.json \"engines\" and .nvmrc", "Native modules must be rebuilt (npm rebuild) before the apps restart: do it in "+HookPath("node"))
	p.restartNote(r.Tool, &o)
	return o, ""
}

// ------------------------------------------------------------------- Java

func (p Planner) jumpJava(ctx context.Context, r Request, pkgs []pkgmgr.Pkg, o Option) (Option, string) {
	from, to := r.Inst.Line, r.Target.Name
	var newNames []string
	for _, pk := range pkgs {
		switch {
		case strings.Contains(pk.Name, "-"+from+"-"):
			newNames = append(newNames, strings.Replace(pk.Name, "-"+from+"-", "-"+to+"-", 1))
		case strings.HasPrefix(pk.Name, "java-"+from+"-openjdk"):
			newNames = append(newNames, strings.Replace(pk.Name, "java-"+from+"-", "java-"+to+"-", 1))
		}
	}
	if len(newNames) == 0 {
		o.Manual = append(o.Manual, fmt.Sprintf("Java %s here isn't a package patchctl can rename (%s): install JDK %s and switch JAVA_HOME", from, r.Inst.Package, to))
		return o, ""
	}
	o.Packages = p.newPackages(ctx, newNames)
	for _, pk := range o.Packages {
		if pk.Missing {
			o.Blockers = append(o.Blockers, pk.Name+" is not available (add the Adoptium repository, or check the package name)")
		}
	}
	names := available(o.Packages)
	alt := "update-alternatives"
	if p.Mgr.Name() == "dnf" {
		alt = "alternatives"
	}
	o.Steps = append(o.Steps,
		Step{Kind: KindPackages, Install: true, Desc: "Install JDK " + to + " next to " + from + ": " + strings.Join(p.Mgr.Install(names), " "), Cmd: p.Mgr.Install(names), Env: p.Mgr.Env(), Pkgs: namesOnly(names)},
		Step{Kind: KindAlternative, Desc: "Make Java " + to + " the default `java`: " + alt + " --set java /usr/lib/jvm/<jdk " + to + ">/bin/java", Name: "java", Glob: "/usr/lib/jvm/*" + to + "*/bin/java", ExpectLn: to},
	)
	if _, err := p.Sys.Stat("/usr/bin/javac"); err == nil {
		o.Steps = append(o.Steps, Step{Kind: KindAlternative, Desc: "Make javac " + to + " the default", Name: "javac", Glob: "/usr/lib/jvm/*" + to + "*/bin/javac"})
	}
	o.Steps = append(o.Steps, verifyStep(r.Tool, "/usr/bin/java", "", to, nil, nil), hookStep("java"))
	jdkHome := filepath.Dir(filepath.Dir(r.Inst.Path))
	if files := p.refFiles(ctx, jdkHome, "/etc/environment", "/etc/default", "/etc/systemd/system", "/etc/profile.d"); len(files) > 0 {
		o.Manual = append(o.Manual, "Update JAVA_HOME ("+jdkHome+") in "+strings.Join(files, ", ")+", then restart those services")
	}
	o.Manual = append(o.Manual, "Test the applications on Java "+to+" first (CI/staging)", "JDK "+from+" stays installed so `sudo patchctl rollback` can switch back")
	p.restartNote(r.Tool, &o)
	return o, ""
}

// ----------------------------------------------------- nginx.org, docker.com

// jumpSamePackages covers vendor repos where the next line ships under the
// same package names: the jump is an upgrade to the candidate.
func (p Planner) jumpSamePackages(ctx context.Context, r Request, pkgs []pkgmgr.Pkg, o Option) (Option, string) {
	t, to := r.Tool, r.Target.Name
	if t.Name == "nginx" {
		o.Risk = "medium"
	}
	if cand := p.upstream(r.Inst.PkgCandidate); cand != "" {
		if v, err := version.Parse(cand); err == nil && t.Line(v) != to {
			hint := "refresh the package lists"
			if t.Name == "nginx" {
				hint = "nginx.org serves stable lines from /packages/ and mainline from /packages/mainline/: point the repo at the one carrying " + to
			}
			o.Blockers = append(o.Blockers, fmt.Sprintf("the repository offers %s (line %s), not line %s: %s", cand, t.Line(v), to, hint))
			return o, ""
		}
	}
	p.packagesPatch(ctx, r, pkgs, &o)
	if t.Name == "docker" {
		o.Manual = append(o.Manual, "Read the Docker Engine "+to+" release notes for breaking changes (API version, removed storage drivers/flags)")
	}
	return o, ""
}

func namesOnly(names []string) []pkgmgr.Pkg {
	out := make([]pkgmgr.Pkg, len(names))
	for i, n := range names {
		out[i] = pkgmgr.Pkg{Name: n}
	}
	return out
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
