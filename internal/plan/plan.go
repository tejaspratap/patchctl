// Package plan builds the upgrade options for one installation:
//
//   - patch: newest release in the installed line (security fixes, low risk)
//   - jump:  move to another release line (baseline target, --line, or the
//     upstream recommendation)
//
// Each option is a list of typed Steps that `patchctl apply` executes as
// shown. Planning itself is read-only: it inspects the package manager and
// config files to make the steps concrete, but changes nothing.
package plan

import (
	"context"
	"fmt"
	"strings"

	"github.com/tejaspratap/patchctl/internal/detect"
	"github.com/tejaspratap/patchctl/internal/osinfo"
	"github.com/tejaspratap/patchctl/internal/pkgmgr"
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

// PkgChange is one package an option would install or upgrade (for display).
type PkgChange struct {
	Name    string `json:"name"`
	From    string `json:"from,omitempty"` // installed version ("" for new packages)
	To      string `json:"to,omitempty"`   // candidate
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
	Security  bool        `json:"security,omitempty"` // fixes a known vulnerability
	Automated bool        `json:"automated"`          // patchctl apply can run it
	Command   string      `json:"command,omitempty"`
	Packages  []PkgChange `json:"packages,omitempty"`
	Steps     []Step      `json:"steps,omitempty"`
	Rollback  string      `json:"rollback,omitempty"`
	Downtime  string      `json:"downtime,omitempty"` // applying interrupts service: needs explicit consent
	Manual    []string    `json:"manual,omitempty"`   // what patchctl can't do for you
	Blockers  []string    `json:"blockers,omitempty"`
}

// Ready reports whether apply may run the option.
func (o Option) Ready() bool { return o.Automated && len(o.Blockers) == 0 }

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

// Option returns the option of the given kind.
func (p Plan) Option(kind string) (Option, bool) {
	for _, o := range p.Options {
		if o.Kind == kind {
			return o, true
		}
	}
	return Option{}, false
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
	Sys  sys.System
	Mgr  pkgmgr.Manager // nil when the host has no supported package manager
	Init osinfo.Init
	OS   osinfo.OS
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
	add := func(o Option, note string) {
		if note != "" {
			pl.Notes = append(pl.Notes, note)
			return
		}
		o.Automated = len(o.Steps) > 0
		if o.Automated {
			o.Command = fmt.Sprintf("sudo patchctl apply %s --%s", r.Inst.ID(), o.Kind)
			if o.Kind == "jump" {
				o.Command += " --line " + o.ToLine
			}
			if o.Rollback == "" {
				o.Rollback = "automatic: if any step fails, patchctl undoes every step it ran (saved packages and files are put back). Afterwards, `sudo patchctl rollback` undoes the whole change"
			}
		}
		pl.Options = append(pl.Options, o)
	}
	if r.Want != JumpOnly {
		add(p.patch(ctx, r, pkgs))
	}
	if r.Want != PatchOnly {
		add(p.jump(ctx, r, pkgs))
	}
	return pl
}

// ---------------------------------------------------------------- patch

func (p Planner) patch(ctx context.Context, r Request, pkgs []pkgmgr.Pkg) (Option, string) {
	inst, t := r.Inst, r.Tool
	o := Option{Kind: "patch", From: inst.Version, FromLine: inst.Line, ToLine: inst.Line, Risk: "low"}
	if t.Name == "docker" {
		o.Risk = "medium"
	}
	upstreamTarget := func() bool {
		target := r.Current.Latest
		if !greater(target, inst.Version) {
			return false
		}
		o.To, o.Why, o.Security = target, why(r.Current, inst.Version), less(inst.Version, r.Current.LatestSecurity)
		return true
	}
	newest := func() string {
		return fmt.Sprintf("patch: already at the newest release in line %s (%s)", inst.Line, inst.Version)
	}

	switch {
	case inst.Source.UsesPkgVersions(): // distro: the package manager decides, upstream numbers don't apply
		if inst.PkgCandidate == "" || inst.PkgCandidate == inst.PkgInstalled {
			return o, fmt.Sprintf("patch: %s has nothing newer for %s; the distro package is current", p.mgrName(), inst.Package)
		}
		o.To = inst.PkgCandidate
		o.Why = p.mgrName() + " update available"
		cand := p.upstream(inst.PkgCandidate)
		if greater(cand, inst.Version) {
			o.To = cand // the distro ships the new upstream release (Alpine, Fedora): upstream data applies
			if less(inst.Version, r.Current.LatestSecurity) && !less(cand, r.Current.LatestSecurity) {
				o.Why, o.Security = r.Current.LatestSecurity+" fixes known vulnerabilities", true
			}
		}
		if inst.CandidateSecurity {
			o.Why, o.Security = p.mgrName()+" security update", true
		}
		p.packagesPatch(ctx, r, pkgs, &o)

	case inst.Source == detect.SourceLocalPkg:
		if !upstreamTarget() {
			return o, newest()
		}
		o.Blockers = append(o.Blockers, "installed from a local package file: no repository offers updates. Add the vendor's repository first")

	case inst.Package != "": // vendor repo (ondrej, remi, nginx.org, nodesource, docker.com, adoptium)
		if !upstreamTarget() {
			return o, newest()
		}
		cand := p.upstream(inst.PkgCandidate)
		switch {
		case cand == "" || !greater(cand, inst.Version):
			o.Blockers = append(o.Blockers, fmt.Sprintf("the %s repository doesn't offer %s yet (newest there: %s). Refresh the package lists, or wait for the repo to publish it", inst.Source, o.To, dash(cand)))
		case less(cand, r.Current.LatestSecurity):
			o.Blockers = append(o.Blockers, fmt.Sprintf("the repo only offers %s; the security fix %s is not published there yet", cand, r.Current.LatestSecurity))
		case less(cand, o.To):
			o.Why += fmt.Sprintf(" (the repo offers %s; upstream already has %s)", cand, o.To)
			o.To = cand
		}
		if len(o.Blockers) == 0 {
			p.packagesPatch(ctx, r, pkgs, &o)
		}

	case inst.Source == detect.SourceManual:
		if !upstreamTarget() {
			return o, newest()
		}
		o.Manual = append(o.Manual, fmt.Sprintf("%s at %s is not managed by a package manager, so patchctl can't upgrade it: replace it with %s from the official release, or reinstall it from a package repository", inst.Tool, inst.Path, o.To))

	default: // nvm, fnm, corepack, npm-global
		if !upstreamTarget() {
			return o, newest()
		}
		p.userSteps(r, o.To, &o)
	}
	if r.Current.EOL {
		o.Why += fmt.Sprintf("; line %s is end-of-life, so this is its last release: plan a jump", inst.Line)
	}
	return o, ""
}

// packagesPatch upgrades the tool's packages in place: pre-flight, save the
// installed versions, upgrade, restart, verify, post-hook.
func (p Planner) packagesPatch(ctx context.Context, r Request, pkgs []pkgmgr.Pkg, o *Option) {
	if p.Mgr == nil {
		o.Blockers = append(o.Blockers, "no supported package manager on this host")
		return
	}
	t, inst := r.Tool, r.Inst
	o.Packages = p.candidates(ctx, pkgs)
	moving := changed(o.Packages)
	if len(moving) == 0 {
		o.Blockers = append(o.Blockers, "no package has a newer version available")
		return
	}
	targets := toPkgs(moving, true)
	o.Steps = append(o.Steps, p.preflight(ctx, t, inst.Line, pkgs)...)
	o.Steps = append(o.Steps, saveStep(p.Mgr, toPkgs(moving, false)))
	o.Steps = append(o.Steps, Step{
		Kind: KindPackages, Desc: "Upgrade: " + strings.Join(p.Mgr.Upgrade(targets), " "),
		Cmd: p.Mgr.Upgrade(targets), Env: p.Mgr.Env(), Pkgs: targets,
	})
	svcs := p.services(ctx, t, inst.Line, pkgs)
	for _, s := range svcs {
		o.Steps = append(o.Steps, p.serviceStep(s.restart, s.name))
	}
	if t.Name == "docker" {
		p.checkLiveRestore(o)
	}
	o.Steps = append(o.Steps,
		verifyStep(t, inst.Path, p.upstream(binaryTarget(inst, moving)), "", targets, svcNames(svcs)),
		hookStep(t.Name))
	p.restartNote(t, o)
}

// binaryTarget is the package version the probed binary comes from afterwards.
func binaryTarget(inst detect.Installation, moving []PkgChange) string {
	for _, pk := range moving {
		if pk.Name == inst.Package {
			return pk.To
		}
	}
	return inst.PkgInstalled
}

func (p Planner) restartNote(t tools.Tool, o *Option) {
	switch t.Name {
	case "node", "pnpm", "java":
		if !sys.Exists(p.Sys, HookPath(t.Name)) {
			o.Manual = append(o.Manual, fmt.Sprintf("Running %s processes keep the old version until they restart: restart them afterwards, or put the restart in %s (patchctl runs it after the upgrade and rolls back if it fails)", t.Name, HookPath(t.Name)))
		}
	}
}

func (p Planner) mgrName() string {
	if p.Mgr == nil {
		return "the package manager"
	}
	return p.Mgr.Name()
}

func (p Planner) upstream(pkgVersion string) string {
	if p.Mgr == nil || pkgVersion == "" {
		return ""
	}
	return p.Mgr.Upstream(pkgVersion)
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

func greater(a, b string) bool {
	va, err1 := version.Parse(a)
	vb, err2 := version.Parse(b)
	return err1 == nil && err2 == nil && version.Compare(va, vb) > 0
}

func less(a, b string) bool { return b != "" && greater(b, a) }

func lineLess(a, b string) bool { return greater(b, a) }

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
