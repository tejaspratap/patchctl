package plan

import (
	"strings"

	"github.com/tejaspratap/patchctl/internal/pkgmgr"
	"github.com/tejaspratap/patchctl/internal/tools"
)

// StepKind says how apply executes a step and how it undoes it.
type StepKind string

const (
	// KindCheck runs Cmd before anything changes; failure aborts the apply.
	KindCheck StepKind = "check"
	// KindSave saves the installed versions of Pkgs for rollback.
	KindSave StepKind = "save"
	// KindPackages runs a package-manager change (Cmd). With Install set it
	// adds new packages (undo: remove them); otherwise it changes installed
	// ones (undo: run Undo if set, then restore the saved packages).
	KindPackages StepKind = "packages"
	// KindRun runs Cmd; Undo (if any) reverses it.
	KindRun StepKind = "run"
	// KindService performs Action (start, stop, restart, reload, enable,
	// disable) on Service. Undo: the opposite action.
	KindService StepKind = "service"
	// KindEdit replaces Old with New in Files. Undo: restore the files.
	KindEdit StepKind = "edit"
	// KindWrite writes Content to Path. Undo: restore or delete the file.
	KindWrite StepKind = "write"
	// KindPortIni copies settings changed from the defaults (Src vs Default)
	// into Path, a php.ini that only exists once the new packages are in.
	KindPortIni StepKind = "port-ini"
	// KindAlternative points the Name alternative at Path (or the first
	// match of Glob). Undo: point it back.
	KindAlternative StepKind = "alternative"
	// KindVerify probes Path and checks the version, the packages and that
	// Services that were running before still run.
	KindVerify StepKind = "verify"
	// KindHook runs /etc/patchctl/hooks.d/<tool>.post when it exists.
	KindHook StepKind = "hook"
)

// Step is one action of an option.
type Step struct {
	Kind      StepKind     `json:"kind"`
	Desc      string       `json:"desc"`
	Cmd       []string     `json:"cmd,omitempty"`
	Env       []string     `json:"env,omitempty"`
	Undo      []string     `json:"undo,omitempty"`
	UndoLast  bool         `json:"undo_last,omitempty"` // run Undo after every other undo (refresh, reload)
	Install   bool         `json:"install,omitempty"`
	Pkgs      []pkgmgr.Pkg `json:"packages,omitempty"`
	Service   string       `json:"service,omitempty"`
	Action    string       `json:"action,omitempty"`
	Files     []string     `json:"files,omitempty"`
	Old       string       `json:"old,omitempty"`
	New       string       `json:"new,omitempty"`
	Path      string       `json:"path,omitempty"`
	Src       string       `json:"src,omitempty"`
	Default   string       `json:"default,omitempty"`
	Content   string       `json:"content,omitempty"`
	Name      string       `json:"name,omitempty"`
	Glob      string       `json:"glob,omitempty"`
	Args      []string     `json:"args,omitempty"`
	Tool      string       `json:"tool,omitempty"`
	Expect    string       `json:"expect,omitempty"`      // verify: exact version
	ExpectLn  string       `json:"expect_line,omitempty"` // verify: release line
	Services  []string     `json:"services,omitempty"`
	Mandatory bool         `json:"mandatory,omitempty"` // verify: services must run even if they didn't before
}

// HookPath is where the operator's post-upgrade hook for a tool lives.
func HookPath(tool string) string { return "/etc/patchctl/hooks.d/" + tool + ".post" }

func saveStep(m pkgmgr.Manager, installed []pkgmgr.Pkg) Step {
	return Step{Kind: KindSave, Desc: "Save the installed packages for rollback (" + m.SaveHow() + "): " + pkgList(installed), Pkgs: installed}
}

func checkStep(desc string, cmd ...string) Step {
	return Step{Kind: KindCheck, Desc: desc + ": " + strings.Join(cmd, " "), Cmd: cmd}
}

func runStep(desc string, cmd, undo []string) Step {
	return Step{Kind: KindRun, Desc: desc + ": " + strings.Join(cmd, " "), Cmd: cmd, Undo: undo}
}

func (p Planner) serviceStep(action, name string) Step {
	return Step{Kind: KindService, Desc: action + " " + name, Service: name, Action: action}
}

func editStep(desc string, files []string, old, new string) Step {
	return Step{Kind: KindEdit, Desc: desc + ": replace " + quote(old) + " with " + quote(new) + " in " + strings.Join(files, ", "), Files: files, Old: old, New: new}
}

func writeStep(desc, path, content string) Step {
	return Step{Kind: KindWrite, Desc: desc + ": " + path, Path: path, Content: content}
}

func verifyStep(t tools.Tool, path, expect, line string, pkgs []pkgmgr.Pkg, services []string) Step {
	d := "Verify: " + path + " " + strings.Join(t.Args, " ")
	switch {
	case expect != "":
		d += " reports " + expect
	case line != "":
		d += " reports line " + line
	}
	if len(services) > 0 {
		d += "; " + strings.Join(services, ", ") + " still running"
	}
	return Step{Kind: KindVerify, Desc: d, Path: path, Args: t.Args, Tool: t.Name, Expect: expect, ExpectLn: line, Pkgs: pkgs, Services: services}
}

func hookStep(tool string) Step {
	return Step{Kind: KindHook, Desc: "Run " + HookPath(tool) + " if it exists (e.g. reload your apps); a failing hook rolls everything back", Tool: tool, Path: HookPath(tool)}
}

func pkgList(pkgs []pkgmgr.Pkg) string {
	parts := make([]string, len(pkgs))
	for i, p := range pkgs {
		parts[i] = p.Name
		if p.Version != "" {
			parts[i] += " " + p.Version
		}
	}
	return strings.Join(parts, ", ")
}

func quote(s string) string { return `"` + s + `"` }
