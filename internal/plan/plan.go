// Package plan builds the upgrade options for one installation:
//
//   - patch: newest release in the installed line (security fixes, low risk)
//   - jump:  move to another release line (baseline target, --line, or the
//     upstream recommendation), with the side-by-side and rollback steps
//
// Planning is read-only. It inspects apt, dpkg and config files to make the
// steps concrete (exact packages, candidate versions, files that reference
// the old version), but never changes anything.
package plan

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/tejaspratap/patchctl/internal/detect"
	"github.com/tejaspratap/patchctl/internal/sys"
	"github.com/tejaspratap/patchctl/internal/tools"
	"github.com/tejaspratap/patchctl/internal/upstream"
	"github.com/tejaspratap/patchctl/internal/version"
)

// Want selects which options to build.
type Want int

const (
	Both Want = iota
	PatchOnly
	JumpOnly
)

// PkgChange is one apt package an option would install or upgrade.
type PkgChange struct {
	Name    string `json:"name"`
	From    string `json:"from,omitempty"` // installed package version ("" for new packages)
	To      string `json:"to,omitempty"`   // apt candidate
	Missing bool   `json:"missing,omitempty"`
}

// Option is one way to move the installation forward.
type Option struct {
	Kind      string      `json:"kind"` // "patch" | "jump"
	From      string      `json:"from"`
	To        string      `json:"to,omitempty"`
	FromLine  string      `json:"from_line"`
	ToLine    string      `json:"to_line"`
	Why       string      `json:"why"`
	Risk      string      `json:"risk"`
	Command   string      `json:"command,omitempty"` // patchctl apply invocation, "" when manual
	Available string      `json:"available_in"`      // patchctl version that automates it, or "manual"
	Packages  []PkgChange `json:"packages,omitempty"`
	Steps     []string    `json:"steps,omitempty"`
	Rollback  string      `json:"rollback,omitempty"`
	Manual    []string    `json:"manual,omitempty"`
	Blockers  []string    `json:"blockers,omitempty"`
}

// Plan is every option for one installation.
type Plan struct {
	Installation detect.Installation `json:"installation"`
	Current      upstream.Line       `json:"current_line"`
	BaselineMin  string              `json:"baseline_min,omitempty"`
	TargetLine   string              `json:"target_line,omitempty"`
	TargetReason string              `json:"target_reason,omitempty"`
	Options      []Option            `json:"options"`
	Notes        []string            `json:"notes,omitempty"`
}

// Request is the input for one installation.
type Request struct {
	Tool         tools.Tool
	Inst         detect.Installation
	Current      upstream.Line // detailed data for the installed line
	Target       upstream.Line // detailed data for the target line ("" Name if none)
	TargetFound  bool
	TargetReason string // "--line", "baseline target" or "upstream recommendation"
	BaselineMin  string
	Want         Want
}

// Planner inspects the host read-only.
type Planner struct {
	Sys sys.System
}

// DpkgFormat is the dpkg-query format used to list installed packages.
const DpkgFormat = "-f=${db:Status-Abbrev} ${Package} ${Version}\n"

// rollbackDir is where the installed packages are saved before a change.
func rollbackDir(tool, version string) string {
	return "/var/lib/patchctl/rollback/" + tool + "-" + version
}

// saveStep saves the installed .debs. Vendor repos such as the ondrej PPA
// keep only their newest version, so when apt can't download the installed
// one, dpkg-repack rebuilds it from the files on disk.
func saveStep(dir string, pkgs []PkgChange) string {
	return "Save current packages for rollback: mkdir -p " + dir + " && cd " + dir +
		" && (apt-get download " + pinList(pkgs, false) +
		" || { apt-get install -y dpkg-repack && dpkg-repack " + names(pkgs) + "; }) && ls *.deb"
}

// changed drops packages whose version stays the same, so the save and
// upgrade commands only touch what moves.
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

// Build returns the plan for one installation.
func (p Planner) Build(ctx context.Context, r Request) Plan {
	pl := Plan{
		Installation: r.Inst, Current: r.Current, BaselineMin: r.BaselineMin,
		TargetLine: r.Target.Name, TargetReason: r.TargetReason, Options: []Option{},
	}
	if r.Inst.Err != "" {
		pl.Notes = append(pl.Notes, "cannot plan: "+r.Inst.Err)
		return pl
	}
	pkgs := p.installedPackages(ctx, r.Tool, r.Inst)
	if r.Want != JumpOnly {
		if o, note := p.patch(ctx, r, pkgs); note != "" {
			pl.Notes = append(pl.Notes, note)
		} else {
			pl.Options = append(pl.Options, o)
		}
	}
	if r.Want != PatchOnly {
		if o, note := p.jump(ctx, r, pkgs); note != "" {
			pl.Notes = append(pl.Notes, note)
		} else {
			pl.Options = append(pl.Options, o)
		}
	}
	return pl
}

// ---------------------------------------------------------------- patch

func (p Planner) patch(ctx context.Context, r Request, pkgs []PkgChange) (Option, string) {
	inst, t := r.Inst, r.Tool
	o := Option{
		Kind: "patch", From: inst.Version, FromLine: inst.Line, ToLine: inst.Line, Risk: "low",
		Command: "sudo patchctl apply " + t.Name + " --patch", Available: "v0.2",
	}
	if t.Name == "docker" {
		o.Risk = "medium"
	}

	switch {
	case inst.Source.UsesAptVersions(): // distro: apt decides, upstream numbers don't apply
		if inst.PkgCandidate == "" || inst.PkgCandidate == inst.PkgInstalled {
			return o, fmt.Sprintf("patch: apt has nothing newer for %s; the distro package is current", inst.Package)
		}
		o.To = inst.PkgCandidate
		o.Why = "apt update available"
		if inst.CandidateSecurity {
			o.Why = "apt security update (from the -security pocket)"
		}
		o.Packages = p.candidates(ctx, pkgs)
		o.Steps = p.aptPatchSteps(t, inst.Line, o.Packages, &o, true)
		o.Rollback = rollbackText(t, inst.Line, o.From, o.Packages)
		return o, ""

	case inst.Package != "": // upstream apt repo (ondrej, nginx.org, ...) or a local .deb
		target := r.Current.Latest
		if !greater(target, inst.Version) {
			return o, fmt.Sprintf("patch: already at the newest release in line %s (%s)", inst.Line, inst.Version)
		}
		o.To, o.Why = target, why(r.Current, inst.Version)
		o.Packages = p.candidates(ctx, pkgs)
		if inst.Source == detect.SourceDpkgOnly {
			o.Blockers = append(o.Blockers, "installed from a local .deb: no apt repository offers updates. Add the vendor's apt repo first")
		} else if cand := debUpstream(inst.PkgCandidate); cand != "" {
			switch {
			case less(cand, r.Current.LatestSecurity):
				o.Blockers = append(o.Blockers, fmt.Sprintf("apt only offers %s; the security fix %s is not in your repo yet. Run `sudo apt-get update`, or wait for the repo to publish it", cand, r.Current.LatestSecurity))
			case less(cand, target):
				o.To = cand
				o.Why += fmt.Sprintf(" (apt offers %s; upstream already has %s)", cand, target)
			}
		}
		o.Steps = p.aptPatchSteps(t, inst.Line, o.Packages, &o, true)
		o.Rollback = rollbackText(t, inst.Line, o.From, o.Packages)

	default: // nvm, fnm, corepack, npm-global, manual
		target := r.Current.Latest
		if !greater(target, inst.Version) {
			return o, fmt.Sprintf("patch: already at the newest release in line %s (%s)", inst.Line, inst.Version)
		}
		o.To, o.Why = target, why(r.Current, inst.Version)
		o.Command, o.Available = "", "manual"
		o.Manual = manualInstall(inst, target, inst.Version)
	}
	if r.Current.EOL {
		o.Why += fmt.Sprintf("; line %s is end-of-life, so this is its last release: plan a jump", inst.Line)
	}
	return o, ""
}

func (p Planner) aptPatchSteps(t tools.Tool, line string, pkgs []PkgChange, o *Option, onlyUpgrade bool) []string {
	var steps []string
	if pre := preflight(t, line, pkgs); pre != "" {
		steps = append(steps, "Pre-flight: "+pre)
	}
	if t.Name == "docker" {
		p.checkLiveRestore(o)
	}
	install := "apt-get install -y "
	if onlyUpgrade {
		install = "apt-get install --only-upgrade -y "
	}
	moving := changed(pkgs)
	steps = append(steps,
		saveStep(rollbackDir(t.Name, o.From), moving),
		"Upgrade: "+install+pinList(moving, true),
		reload(t, line, pkgs),
		"Verify: "+verify(t, line, pkgs),
	)
	return steps
}

// ----------------------------------------------------------------- jump

func (p Planner) jump(ctx context.Context, r Request, pkgs []PkgChange) (Option, string) {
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
	from := inst.Line
	o := Option{
		Kind: "jump", From: inst.Version, To: r.Target.Latest, FromLine: from, ToLine: to, Risk: "high",
		Command:   fmt.Sprintf("sudo patchctl apply %s --jump --line %s", t.Name, to),
		Available: "v0.3",
		Why:       fmt.Sprintf("move to line %s (%s)", to, r.TargetReason),
	}
	if r.Current.EOL {
		o.Why += fmt.Sprintf("; line %s is end-of-life", from)
	}
	if r.Target.EOL {
		o.Blockers = append(o.Blockers, fmt.Sprintf("target line %s is itself end-of-life", to))
	}
	manualOnly := func(msg ...string) (Option, string) {
		o.Command, o.Available = "", "manual"
		o.Manual = append(o.Manual, msg...)
		return o, ""
	}

	switch t.Name {
	case "php":
		return p.jumpPHP(ctx, r, pkgs, o)
	case "node":
		switch inst.Source {
		case detect.SourceNodeSource:
			return p.jumpNodeSource(r, o)
		case detect.SourceNvm, detect.SourceFnm:
			o.Rollback = fmt.Sprintf("switch the default back to %s (the old version stays installed)", inst.Version)
			return manualOnly(append(manualInstall(inst, to, inst.Version),
				"Update pm2/systemd configs that hard-code ~/.nvm/versions/node/v"+inst.Version+" paths, then restart the apps",
				"Test the apps on Node "+to+" first (CI/staging); check package.json \"engines\" and .nvmrc")...)
		default:
			return manualOnly(fmt.Sprintf("%s installs ship one Node line; install Node %s from NodeSource (node_%s.x) or nvm instead", inst.Source, to, to))
		}
	case "java":
		return p.jumpJava(ctx, r, pkgs, o)
	case "nginx", "docker":
		if inst.Source.UsesAptVersions() {
			vendor := map[string]string{"nginx": "nginx.org (stable)", "docker": "download.docker.com"}[t.Name]
			return manualOnly(fmt.Sprintf("the distro ships one %s line per OS release; switch to the %s apt repo to get line %s", t.Name, vendor, to))
		}
		return p.jumpSamePackages(ctx, r, pkgs, o)
	case "pnpm":
		o.Risk = "medium"
		return manualOnly(append(manualInstall(inst, r.Target.Latest, inst.Version),
			"Update \"packageManager\": \"pnpm@"+r.Target.Latest+"\" in each app repo; pnpm may rewrite the lockfile, so commit it through your usual review")...)
	}
	return manualOnly("no automated jump for " + t.Name)
}

func (p Planner) jumpPHP(ctx context.Context, r Request, pkgs []PkgChange, o Option) (Option, string) {
	from, to := r.Inst.Line, r.Target.Name
	var renamed []PkgChange
	for _, pk := range pkgs {
		if strings.HasPrefix(pk.Name, "php"+from) {
			renamed = append(renamed, PkgChange{Name: "php" + to + strings.TrimPrefix(pk.Name, "php"+from)})
		}
	}
	addRepo := ""
	if r.Inst.Source.UsesAptVersions() {
		addRepo = "Add the ondrej/php PPA (Ubuntu's archive ships one PHP line per OS release): add-apt-repository ppa:ondrej/php && apt-get update"
		o.Packages = renamed // availability is unknown until the PPA is added
	} else {
		o.Packages = p.candidates(ctx, renamed)
		for _, pk := range o.Packages {
			if pk.Missing {
				o.Manual = append(o.Manual, pk.Name+" is not available in apt: find a replacement or drop that extension (PECL builds must be rebuilt for "+to+")")
			}
		}
	}
	hasFPM := hasPkg(pkgs, "php"+from+"-fpm")
	if addRepo != "" {
		o.Steps = append(o.Steps, addRepo)
	}
	o.Steps = append(o.Steps, "Install side by side (PHP "+from+" stays installed for rollback): apt-get install -y "+names(o.Packages))
	if hasFPM {
		o.Steps = append(o.Steps,
			fmt.Sprintf("Port config: compare /etc/php/%s/fpm/pool.d/ and custom .ini files in /etc/php/%s/*/conf.d/ with /etc/php/%s/", from, from, to),
			fmt.Sprintf("Start the new FPM: php-fpm%s -t && systemctl enable --now php%s-fpm", to, to),
			p.refStep(ctx, "Switch nginx to the new socket", "php"+from+"-fpm.sock", "php"+to+"-fpm.sock", "/etc/nginx")+
				"; then nginx -t && systemctl reload nginx",
		)
	}
	o.Steps = append(o.Steps,
		fmt.Sprintf("Make it the CLI default: update-alternatives --set php /usr/bin/php%s", to),
		p.refStep(ctx, "Update workers/cron/units that call the old binary", "php"+from, "php"+to, "/etc/supervisor", "/etc/cron.d", "/etc/systemd/system"),
		fmt.Sprintf("Verify the app; once confident: systemctl disable --now php%s-fpm (keep the packages a while)", from),
	)
	if hasFPM {
		o.Rollback = fmt.Sprintf("point nginx back to php%s-fpm.sock, nginx -t && systemctl reload nginx, update-alternatives --set php /usr/bin/php%s", from, from)
	} else {
		o.Rollback = fmt.Sprintf("update-alternatives --set php /usr/bin/php%s", from)
	}
	o.Manual = append(o.Manual, "Test the application on PHP "+to+" first (CI/staging): composer.json \"require.php\" and \"config.platform.php\", deprecations")
	return o, ""
}

func (p Planner) jumpNodeSource(r Request, o Option) (Option, string) {
	from, to := r.Inst.Line, r.Target.Name
	repo := "/etc/apt/sources.list.d/nodesource.*"
	if files, _ := p.Sys.Glob("/etc/apt/sources.list.d/nodesource*"); len(files) > 0 {
		repo = strings.Join(files, " ")
	}
	o.Packages = []PkgChange{{Name: "nodejs", From: r.Inst.PkgInstalled}}
	dir := rollbackDir("node", r.Inst.Version)
	o.Steps = []string{
		saveStep(dir, o.Packages),
		fmt.Sprintf("Point NodeSource at the new line: in %s change node_%s.x to node_%s.x, then apt-get update", repo, from, to),
		"Install: apt-get install -y nodejs",
		"Rebuild native modules in each app (npm rebuild / pnpm rebuild), then reload the apps (pm2 reload all, as each app user)",
		fmt.Sprintf("Verify: node --version shows v%s.x; check the apps' health", to),
	}
	o.Rollback = fmt.Sprintf("restore node_%s.x in %s, apt-get update, apt-get install --allow-downgrades -y %s/nodejs_*.deb, reload the apps", from, repo, dir)
	o.Manual = []string{"Test the apps on Node " + to + " first (CI/staging); check package.json \"engines\" and .nvmrc"}
	return o, ""
}

func (p Planner) jumpJava(ctx context.Context, r Request, pkgs []PkgChange, o Option) (Option, string) {
	from, to := r.Inst.Line, r.Target.Name
	var renamed []PkgChange
	for _, pk := range pkgs {
		if strings.Contains(pk.Name, "-"+from+"-") {
			renamed = append(renamed, PkgChange{Name: strings.Replace(pk.Name, "-"+from+"-", "-"+to+"-", 1)})
		}
	}
	if len(renamed) == 0 {
		o.Command, o.Available = "", "manual"
		o.Manual = append(o.Manual, fmt.Sprintf("Java %s is not apt-managed here (%s); install JDK %s from Adoptium and switch JAVA_HOME", from, r.Inst.Source, to))
		return o, ""
	}
	o.Packages = p.candidates(ctx, renamed)
	for _, pk := range o.Packages {
		if pk.Missing {
			o.Blockers = append(o.Blockers, pk.Name+" is not available in apt (add the Adoptium repo, or check the package name)")
		}
	}
	o.Steps = []string{
		"Install side by side (Java " + from + " stays installed for rollback): apt-get install -y " + names(o.Packages),
		"Switch the default: update-alternatives --config java (and javac), choosing the " + to + " JDK",
		p.refStep(ctx, "Update JAVA_HOME and paths that point at the old JDK", "-"+from+"-", "-"+to+"-", "/etc/environment", "/etc/default", "/etc/systemd/system"),
		"Restart the Java services and verify: java -version shows " + to,
	}
	o.Rollback = "update-alternatives back to the " + from + " JDK, restore JAVA_HOME, restart the services"
	o.Manual = []string{"Test the applications on Java " + to + " first (CI/staging)"}
	return o, ""
}

// jumpSamePackages covers vendor repos where the next line ships under the
// same package names (nginx.org, download.docker.com).
func (p Planner) jumpSamePackages(ctx context.Context, r Request, pkgs []PkgChange, o Option) (Option, string) {
	t, to := r.Tool, r.Target.Name
	if t.Name == "nginx" {
		o.Risk = "medium"
	}
	o.Packages = p.candidates(ctx, pkgs)
	if cand := debUpstream(r.Inst.PkgCandidate); cand != "" {
		if v, err := version.Parse(cand); err == nil && t.Line(v) != to {
			hint := "run `sudo apt-get update`"
			if t.Name == "nginx" {
				hint = "nginx.org serves stable lines from /packages/ and mainline from /packages/mainline/: point the repo at the one carrying " + to
			}
			o.Blockers = append(o.Blockers, fmt.Sprintf("apt offers %s (line %s), not line %s: %s", cand, t.Line(v), to, hint))
		}
	}
	if t.Name == "docker" {
		p.checkLiveRestore(&o)
		o.Manual = append(o.Manual, "Read the Docker Engine "+to+" release notes for breaking changes (API version, removed storage drivers/flags)")
	}
	o.Steps = p.aptPatchSteps(t, r.Inst.Line, o.Packages, &o, false)
	o.Rollback = rollbackText(t, r.Inst.Line, o.From, o.Packages)
	return o, ""
}

// --------------------------------------------------------------- helpers

func patterns(t tools.Tool, line string) []string {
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
		return []string{"docker-ce", "docker-ce-cli", "containerd.io", "docker-buildx-plugin", "docker-compose-plugin", "docker-ce-rootless-extras"}
	}
	return nil
}

// installedPackages lists the installed packages that move together for this
// tool (e.g. every php8.3-* package). Falls back to the binary's own package.
func (p Planner) installedPackages(ctx context.Context, t tools.Tool, inst detect.Installation) []PkgChange {
	if inst.Package == "" {
		return nil
	}
	pats := patterns(t, inst.Line)
	var out []PkgChange
	if len(pats) > 0 {
		// dpkg-query exits non-zero when a pattern matches nothing but still
		// prints the matches, so parse the output regardless of the error.
		res, _ := p.Sys.Output(ctx, "dpkg-query", append([]string{"-W", DpkgFormat}, pats...)...)
		for _, line := range strings.Split(res, "\n") {
			f := strings.Fields(line)
			if len(f) == 3 && (f[0] == "ii" || f[0] == "hi") {
				out = append(out, PkgChange{Name: f[1], From: f[2]})
			}
		}
	}
	if len(out) == 0 {
		out = []PkgChange{{Name: inst.Package, From: inst.PkgInstalled}}
	}
	return out
}

// candidates fills To (apt candidate) for each package; Missing when apt has none.
func (p Planner) candidates(ctx context.Context, pkgs []PkgChange) []PkgChange {
	out := make([]PkgChange, 0, len(pkgs))
	for _, pk := range pkgs {
		res, err := p.Sys.Output(ctx, "apt-cache", "policy", pk.Name)
		pol := detect.ParsePolicy(res)
		if err != nil || pol.Candidate == "" || pol.Candidate == "(none)" {
			pk.Missing = true
		} else {
			pk.To = pol.Candidate
		}
		out = append(out, pk)
	}
	return out
}

// refStep lists files under dirs that mention needle, so the step names the
// exact files to edit.
func (p Planner) refStep(ctx context.Context, title, needle, replacement string, dirs ...string) string {
	res, _ := p.Sys.Output(ctx, "grep", append([]string{"-rlF", needle}, dirs...)...)
	var files []string
	for _, l := range strings.Split(res, "\n") {
		if strings.HasPrefix(l, "/") {
			files = append(files, strings.TrimSpace(l))
		}
	}
	if len(files) == 0 {
		return fmt.Sprintf("%s: no references to %q found in %s", title, needle, strings.Join(dirs, " "))
	}
	return fmt.Sprintf("%s: replace %q with %q in %s", title, needle, replacement, strings.Join(files, ", "))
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
	o.Blockers = append(o.Blockers, `live-restore is off: restarting dockerd stops every container. Set "live-restore": true in /etc/docker/daemon.json and run systemctl reload docker first, or schedule downtime`)
}

func manualInstall(inst detect.Installation, to, from string) []string {
	user := inst.User
	if user == "" {
		user = detect.OwnerFromPath(inst.Path)
	}
	asUser := func(cmd string) string {
		if user == "" {
			return cmd
		}
		return fmt.Sprintf("sudo -iu %s bash -lc '%s'", user, cmd)
	}
	switch inst.Source {
	case detect.SourceNvm:
		return []string{
			asUser(fmt.Sprintf("nvm install %s --reinstall-packages-from=%s && nvm alias default %s", to, from, to)),
			"Restart that user's Node processes so they pick it up (e.g. " + asUser("pm2 update") + ")",
		}
	case detect.SourceFnm:
		return []string{asUser(fmt.Sprintf("fnm install %s && fnm default %s", to, to)), "Restart that user's Node processes"}
	case detect.SourceCorepack:
		return []string{asUser("corepack install -g pnpm@" + to)}
	case detect.SourceNpmGlobal:
		return []string{"npm install -g pnpm@" + to}
	}
	return []string{fmt.Sprintf("%s at %s is not managed by a package manager: replace it with %s from the official release", inst.Tool, inst.Path, to)}
}

func preflight(t tools.Tool, line string, pkgs []PkgChange) string {
	switch t.Name {
	case "php":
		if hasPkg(pkgs, "php"+line+"-fpm") {
			return "php-fpm" + line + " -t"
		}
	case "nginx":
		return "nginx -t"
	}
	return ""
}

func reload(t tools.Tool, line string, pkgs []PkgChange) string {
	switch t.Name {
	case "php":
		if hasPkg(pkgs, "php"+line+"-fpm") {
			return "Reload: systemctl reload php" + line + "-fpm"
		}
		return "Reload: nothing to reload (PHP CLI only); restart long-running PHP workers (supervisor)"
	case "nginx":
		return "Reload: nginx -t && systemctl reload nginx"
	case "node":
		return "Reload: restart Node apps (e.g. pm2 reload all, as each app user)"
	case "java":
		return "Reload: restart the services that run on Java"
	case "docker":
		return "Reload: systemctl restart docker (containers keep running only with live-restore)"
	}
	return "Reload: restart services using " + t.Name
}

func verify(t tools.Tool, line string, pkgs []PkgChange) string {
	probe := t.Binary + " " + strings.Join(t.Args, " ")
	switch t.Name {
	case "php":
		if hasPkg(pkgs, "php"+line+"-fpm") {
			return probe + "; systemctl is-active php" + line + "-fpm"
		}
	case "nginx":
		return probe + "; systemctl is-active nginx; curl the site health URL"
	case "docker":
		return probe + "; docker info; docker ps shows the expected containers"
	}
	return probe
}

func rollbackText(t tools.Tool, line, from string, pkgs []PkgChange) string {
	return "apt-get install --allow-downgrades -y " + rollbackDir(t.Name, from) + "/*.deb, then " +
		strings.TrimPrefix(reload(t, line, pkgs), "Reload: ")
}

func why(l upstream.Line, cur string) string {
	switch {
	case less(cur, l.LatestSecurity):
		return l.LatestSecurity + " fixes known vulnerabilities"
	case !l.SecurityFeed:
		return "newer release (no machine-readable security data: read the release notes)"
	default:
		return "bug-fix release; no security fixes since " + cur
	}
}

func pinList(pkgs []PkgChange, useTo bool) string {
	parts := make([]string, 0, len(pkgs))
	for _, pk := range pkgs {
		v := pk.From
		if useTo {
			v = pk.To
		}
		if v == "" || pk.Missing {
			parts = append(parts, pk.Name)
			continue
		}
		parts = append(parts, pk.Name+"="+v)
	}
	return strings.Join(parts, " ")
}

func names(pkgs []PkgChange) string {
	var n []string
	for _, pk := range pkgs {
		if !pk.Missing {
			n = append(n, pk.Name)
		}
	}
	return strings.Join(n, " ")
}

func hasPkg(pkgs []PkgChange, name string) bool {
	for _, pk := range pkgs {
		if pk.Name == name {
			return true
		}
	}
	return false
}

// debUpstream extracts the upstream version from a Debian version string:
// "1:8.3.37-1+ubuntu24.04.1+deb.sury.org+1" -> "8.3.37".
func debUpstream(deb string) string {
	if deb == "" || deb == "(none)" {
		return ""
	}
	if _, rest, ok := strings.Cut(deb, ":"); ok {
		deb = rest
	}
	v, err := version.Parse(deb)
	if err != nil {
		return ""
	}
	return v.String()
}

func greater(a, b string) bool {
	va, err1 := version.Parse(a)
	vb, err2 := version.Parse(b)
	return err1 == nil && err2 == nil && version.Compare(va, vb) > 0
}

func less(a, b string) bool { return b != "" && greater(b, a) }

func lineLess(a, b string) bool { return greater(b, a) }
