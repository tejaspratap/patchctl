package apply

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"strings"
	"time"

	"github.com/tejaspratap/patchctl/internal/detect"
	"github.com/tejaspratap/patchctl/internal/osinfo"
	"github.com/tejaspratap/patchctl/internal/pkgmgr"
	"github.com/tejaspratap/patchctl/internal/plan"
	"github.com/tejaspratap/patchctl/internal/sys"
	"github.com/tejaspratap/patchctl/internal/tools"
)

// Executor applies options on the host.
type Executor struct {
	Sys   sys.System
	Mgr   pkgmgr.Manager
	Init  osinfo.Init
	Out   io.Writer
	Now   func() time.Time
	Sleep func(time.Duration)
	Dir   string // state directory (DefaultDir)
	Host  string
}

func (e *Executor) defaults() {
	if e.Now == nil {
		e.Now = time.Now
	}
	if e.Sleep == nil {
		e.Sleep = time.Sleep
	}
	if e.Dir == "" {
		e.Dir = DefaultDir
	}
	if e.Out == nil {
		e.Out = io.Discard
	}
}

// Apply runs the option. The returned journal says what happened; it is
// also saved under Dir/runs/<id>/state.json.
func (e *Executor) Apply(ctx context.Context, inst detect.Installation, o plan.Option) *Journal {
	e.defaults()
	j := &Journal{
		ID: newID(e.Now(), inst.ID()), Host: e.Host, Install: inst.ID(), Tool: inst.Tool, Kind: o.Kind,
		From: inst.Version, To: o.To, Started: e.Now(), Status: Running,
		ProbePath: inst.Path, Steps: o.Steps, ServicesBefore: map[string]bool{},
	}
	if t, ok := tools.ByName(inst.Tool); ok {
		j.ProbeArgs = t.Args
	}
	var log bytes.Buffer
	w := io.MultiWriter(e.Out, &log)
	finish := func(st Status) *Journal {
		j.Status, j.Finished = st, e.Now()
		_ = save(e.Sys, e.Dir, j)
		_ = e.Sys.WriteFile(filepath.Join(runDir(e.Dir, j.ID), "output.log"), log.Bytes(), 0o600)
		return j
	}
	if !o.Ready() {
		j.Error = "option is not ready to apply: " + strings.Join(o.Blockers, "; ")
		return finish(Failed)
	}
	if err := e.Sys.MkdirAll(runDir(e.Dir, j.ID), 0o700); err != nil {
		j.Error = err.Error()
		return finish(Failed)
	}
	if err := save(e.Sys, e.Dir, j); err != nil {
		j.Error = "cannot write the journal: " + err.Error()
		return finish(Failed)
	}

	// Pre-flight: nothing changes until every check passes.
	for _, s := range o.Steps {
		if s.Kind != plan.KindCheck {
			continue
		}
		fmt.Fprintf(w, "==> %s\n", s.Desc)
		if err := e.Sys.Run(ctx, w, nil, s.Cmd[0], s.Cmd[1:]...); err != nil {
			j.Error = "pre-flight failed, nothing was changed: " + err.Error()
			return finish(Failed)
		}
	}
	// Record what later steps compare against before anything changes:
	// installing a new PHP or JDK can already flip an alternative in auto mode.
	j.AltBefore = map[string]string{}
	for _, s := range o.Steps {
		switch s.Kind {
		case plan.KindVerify:
			e.recordServices(ctx, j, s)
		case plan.KindAlternative:
			if _, cur := e.currentAlternative(ctx, s.Name); cur != "" {
				j.AltBefore[s.Name] = cur
			}
		}
	}

	steps := 0
	for _, s := range o.Steps {
		if s.Kind != plan.KindCheck {
			steps++
		}
	}
	n := 0
	for _, s := range o.Steps {
		if s.Kind == plan.KindCheck {
			continue
		}
		n++
		fmt.Fprintf(w, "==> [%d/%d] %s\n", n, steps, s.Desc)
		err := e.step(ctx, j, s, w)
		_ = save(e.Sys, e.Dir, j)
		if err != nil {
			j.Error = fmt.Sprintf("step %d (%s) failed: %v", n, s.Kind, err)
			fmt.Fprintf(w, "!!! %s\n!!! rolling back\n", j.Error)
			if e.undo(ctx, j, w) {
				return finish(RolledBack)
			}
			return finish(RollbackFailed)
		}
	}
	if j.Snapshot != nil {
		j.After = e.Mgr.Installed(ctx, pkgNames(j.Snapshot.Pkgs)...)
	}
	fmt.Fprintf(w, "==> done: %s %s → %s (run %s)\n", j.Install, j.From, j.To, j.ID)
	return finish(Succeeded)
}

// Rollback undoes a run that succeeded. Unless force is set, it refuses
// when the packages changed again since (another upgrade ran on top).
func (e *Executor) Rollback(ctx context.Context, j *Journal, force bool) error {
	e.defaults()
	if j.Status != Succeeded {
		return fmt.Errorf("run %s is %s; only a succeeded run can be rolled back", j.ID, j.Status)
	}
	if !force && len(j.After) > 0 {
		now := map[string]string{}
		for _, p := range e.Mgr.Installed(ctx, pkgNames(j.After)...) {
			now[p.Name] = p.Version
		}
		for _, p := range j.After {
			if now[p.Name] != p.Version {
				return fmt.Errorf("%s changed since run %s (%s → %s); rolling back would downgrade over that change. Re-run with --force to do it anyway", p.Name, j.ID, p.Version, dash(now[p.Name]))
			}
		}
	}
	var log bytes.Buffer
	w := io.MultiWriter(e.Out, &log)
	fmt.Fprintf(w, "==> rolling back run %s (%s %s → %s)\n", j.ID, j.Install, j.To, j.From)
	ok := e.undo(ctx, j, w)
	j.Finished = e.Now()
	j.Status = RolledBack
	if !ok {
		j.Status = RollbackFailed
	}
	_ = save(e.Sys, e.Dir, j)
	_ = e.Sys.WriteFile(filepath.Join(runDir(e.Dir, j.ID), "rollback.log"), log.Bytes(), 0o600)
	if !ok {
		return errors.New(j.RollbackError)
	}
	return nil
}

func (e *Executor) recordServices(ctx context.Context, j *Journal, s plan.Step) {
	for _, name := range s.Services {
		if _, seen := j.ServicesBefore[name]; !seen {
			active, _ := e.Init.Active(ctx, e.Sys, name)
			j.ServicesBefore[name] = active
		}
	}
}

func (e *Executor) step(ctx context.Context, j *Journal, s plan.Step, w io.Writer) error {
	switch s.Kind {
	case plan.KindSave:
		snap, err := e.Mgr.Save(ctx, w, filepath.Join(runDir(e.Dir, j.ID), "packages"), s.Pkgs)
		if err != nil {
			return err
		}
		j.Snapshot = &snap
		return nil

	case plan.KindPackages:
		if s.Install {
			j.Undo = append(j.Undo, UndoOp{Kind: "remove", Desc: "remove " + strings.Join(pkgNames(s.Pkgs), " "), Pkgs: pkgNames(s.Pkgs), Env: s.Env})
		} else {
			if j.Snapshot == nil {
				return errors.New("no saved packages to roll back to; refusing to change packages")
			}
			j.Undo = append(j.Undo, UndoOp{Kind: "restore", Desc: "reinstall the saved packages"})
			if len(s.Undo) > 0 {
				j.Undo = append(j.Undo, UndoOp{Kind: "cmd", Desc: strings.Join(s.Undo, " "), Cmd: s.Undo, Env: s.Env})
			}
		}
		return e.Sys.Run(ctx, w, s.Env, s.Cmd[0], s.Cmd[1:]...)

	case plan.KindRun:
		if len(s.Undo) > 0 {
			j.Undo = append(j.Undo, UndoOp{Kind: "cmd", Desc: strings.Join(s.Undo, " "), Cmd: s.Undo, Env: s.Env, Last: s.UndoLast})
		}
		return e.Sys.Run(ctx, w, s.Env, s.Cmd[0], s.Cmd[1:]...)

	case plan.KindService:
		cmd := e.Init.ServiceCmd(s.Action, s.Service)
		if cmd == nil {
			fmt.Fprintf(w, "    skipped: no init system to %s %s (container?)\n", s.Action, s.Service)
			return nil
		}
		if op, ok := e.serviceUndo(ctx, s); ok {
			j.Undo = append(j.Undo, op)
		}
		return e.Sys.Run(ctx, w, nil, cmd[0], cmd[1:]...)

	case plan.KindEdit:
		for _, f := range s.Files {
			b, err := e.Sys.ReadFile(f)
			if err != nil {
				return err
			}
			if !strings.Contains(string(b), s.Old) {
				continue
			}
			if err := e.backup(j, f, b, w); err != nil {
				return err
			}
			if err := e.Sys.WriteFile(f, []byte(strings.ReplaceAll(string(b), s.Old, s.New)), e.mode(f)); err != nil {
				return err
			}
			fmt.Fprintf(w, "    edited %s\n", f)
		}
		return nil

	case plan.KindWrite:
		if b, err := e.Sys.ReadFile(s.Path); err == nil {
			if err := e.backup(j, s.Path, b, w); err != nil {
				return err
			}
		} else {
			j.Undo = append(j.Undo, UndoOp{Kind: "file", Desc: "delete " + s.Path, Path: s.Path})
			if err := e.Sys.MkdirAll(filepath.Dir(s.Path), 0o755); err != nil {
				return err
			}
		}
		return e.Sys.WriteFile(s.Path, []byte(s.Content), 0o644)

	case plan.KindPortIni:
		src, err1 := e.Sys.ReadFile(s.Src)
		def, err2 := e.Sys.ReadFile(s.Default)
		dst, err3 := e.Sys.ReadFile(s.Path)
		if err1 != nil || err2 != nil || err3 != nil {
			fmt.Fprintf(w, "    skipped: %v\n", errors.Join(err1, err2, err3))
			return nil
		}
		out, keys := portIni(string(src), string(def), string(dst))
		if len(keys) == 0 {
			fmt.Fprintln(w, "    no changed settings")
			return nil
		}
		if err := e.backup(j, s.Path, dst, w); err != nil {
			return err
		}
		fmt.Fprintf(w, "    carried over: %s\n", strings.Join(keys, ", "))
		return e.Sys.WriteFile(s.Path, []byte(out), e.mode(s.Path))

	case plan.KindAlternative:
		return e.alternative(ctx, j, s, w)

	case plan.KindVerify:
		return e.verify(ctx, j, s, w)

	case plan.KindHook:
		if _, err := e.Sys.Stat(s.Path); err != nil {
			fmt.Fprintf(w, "    no hook at %s\n", s.Path)
			return nil
		}
		env := []string{"PATCHCTL_TOOL=" + j.Tool, "PATCHCTL_INSTALL=" + j.Install, "PATCHCTL_KIND=" + j.Kind, "PATCHCTL_FROM=" + j.From, "PATCHCTL_TO=" + j.To, "PATCHCTL_RUN=" + j.ID}
		return e.Sys.Run(ctx, w, env, s.Path)
	}
	return fmt.Errorf("unknown step kind %q", s.Kind)
}

// serviceUndo reverses a service action given the state before it: a
// service this run started must be stopped again (in order, so it frees its
// sockets before the old one starts), while one that was already running
// is restarted at the very end to pick up the restored files.
func (e *Executor) serviceUndo(ctx context.Context, s plan.Step) (UndoOp, bool) {
	op := UndoOp{Kind: "service", Service: s.Service}
	switch s.Action {
	case "enable":
		op.Action = "disable"
	case "disable":
		op.Action = "enable"
	case "stop":
		if active, _ := e.Init.Active(ctx, e.Sys, s.Service); !active {
			return op, false // it wasn't running: nothing to bring back
		}
		op.Action = "start"
	default: // start, restart, reload
		if active, known := e.Init.Active(ctx, e.Sys, s.Service); known && active && s.Action != "start" {
			op.Action, op.Last = s.Action, true
		} else {
			op.Action = "stop"
		}
	}
	op.Desc = op.Action + " " + s.Service
	return op, true
}

func (e *Executor) mode(path string) fs.FileMode {
	if fi, err := e.Sys.Stat(path); err == nil {
		return fi.Mode().Perm()
	}
	return 0o644
}

func (e *Executor) backup(j *Journal, path string, content []byte, w io.Writer) error {
	dst := filepath.Join(runDir(e.Dir, j.ID), "files", strings.ReplaceAll(strings.TrimPrefix(path, "/"), "/", "%"))
	if err := e.Sys.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	if err := e.Sys.WriteFile(dst, content, 0o600); err != nil {
		return err
	}
	j.Undo = append(j.Undo, UndoOp{Kind: "file", Desc: "restore " + path, Path: path, Backup: dst, Existed: true, Mode: uint32(e.mode(path))})
	return nil
}

// alternative points an update-alternatives group at a new path.
func (e *Executor) alternative(ctx context.Context, j *Journal, s plan.Step, w io.Writer) error {
	target := s.Path
	if target == "" {
		// Only paths registered with the alternatives system are accepted
		// (Debian also ships java-1.21.0-openjdk-* compatibility symlinks).
		matches := e.registeredAlternatives(ctx, s.Name)
		if len(matches) == 0 {
			matches, _ = e.Sys.Glob(s.Glob)
		}
		t, _ := tools.ByName(s.Name)
		for _, m := range matches {
			if ok, _ := filepath.Match(s.Glob, m); !ok {
				continue
			}
			if s.ExpectLn == "" || t.Parse == nil {
				target = m
				break
			}
			out, _ := e.Sys.Output(ctx, m, t.Args...)
			if v, err := t.Parse(out); err == nil && t.Line(v) == s.ExpectLn {
				target = m
				break
			}
		}
		if target == "" {
			return fmt.Errorf("no installed %s matches %s", s.Name, s.Glob)
		}
	}
	tool, current := e.currentAlternative(ctx, s.Name)
	if tool == "" {
		return fmt.Errorf("no alternatives system manages %q", s.Name)
	}
	if before, ok := j.AltBefore[s.Name]; ok {
		current = before
	}
	j.Undo = append(j.Undo, UndoOp{Kind: "alternative", Desc: tool + " --set " + s.Name + " " + dash(current), Cmd: []string{tool}, Name: s.Name, Value: current})
	fmt.Fprintf(w, "    %s: %s → %s\n", s.Name, dash(current), target)
	return e.Sys.Run(ctx, w, nil, tool, "--set", s.Name, target)
}

// registeredAlternatives lists the paths registered for a group.
func (e *Executor) registeredAlternatives(ctx context.Context, name string) []string {
	var out []string
	if res, err := e.Sys.Output(ctx, "update-alternatives", "--list", name); err == nil {
		for _, l := range strings.Fields(res) {
			if strings.HasPrefix(l, "/") {
				out = append(out, l)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	if res, err := e.Sys.Output(ctx, "alternatives", "--display", name); err == nil {
		for _, l := range strings.Split(res, "\n") {
			if f := strings.Fields(l); len(f) > 0 && strings.HasPrefix(f[0], "/") && strings.Contains(l, "priority") {
				out = append(out, f[0])
			}
		}
	}
	return out
}

// currentAlternative finds the alternatives tool and the group's current value.
func (e *Executor) currentAlternative(ctx context.Context, name string) (tool, value string) {
	if out, err := e.Sys.Output(ctx, "update-alternatives", "--query", name); err == nil {
		for _, l := range strings.Split(out, "\n") {
			if v, ok := strings.CutPrefix(l, "Value:"); ok {
				return "update-alternatives", strings.TrimSpace(v)
			}
		}
		return "update-alternatives", ""
	}
	if out, err := e.Sys.Output(ctx, "alternatives", "--display", name); err == nil {
		for _, l := range strings.Split(out, "\n") {
			if _, v, ok := strings.Cut(l, "link currently points to "); ok {
				return "alternatives", strings.TrimSpace(v)
			}
		}
		return "alternatives", ""
	}
	return "", ""
}

func (e *Executor) verify(ctx context.Context, j *Journal, s plan.Step, w io.Writer) error {
	t, ok := tools.ByName(s.Tool)
	if !ok {
		return fmt.Errorf("unknown tool %q", s.Tool)
	}
	out, _ := e.Sys.Output(ctx, s.Path, s.Args...)
	v, err := t.Parse(out)
	if err != nil {
		return fmt.Errorf("%s does not run: %w", s.Path, err)
	}
	got := v.String()
	switch {
	case s.Expect != "" && got != s.Expect:
		return fmt.Errorf("%s reports %s, expected %s", s.Path, got, s.Expect)
	case s.ExpectLn != "" && t.Line(v) != s.ExpectLn:
		return fmt.Errorf("%s reports %s, expected line %s", s.Path, got, s.ExpectLn)
	}
	fmt.Fprintf(w, "    %s reports %s\n", s.Path, got)
	if len(s.Pkgs) > 0 {
		now := map[string]string{}
		for _, p := range e.Mgr.Installed(ctx, pkgNames(s.Pkgs)...) {
			now[p.Name] = p.Version
		}
		for _, p := range s.Pkgs {
			if p.Version != "" && now[p.Name] != p.Version {
				return fmt.Errorf("package %s is %s, expected %s", p.Name, dash(now[p.Name]), p.Version)
			}
		}
	}
	for _, name := range s.Services {
		if e.Init == osinfo.NoInit {
			fmt.Fprintf(w, "    %s: no init system to ask (container?)\n", name)
			continue
		}
		if !j.ServicesBefore[name] && !s.Mandatory {
			fmt.Fprintf(w, "    %s: was not running before; not required\n", name)
			continue
		}
		active := false
		for range 10 {
			if a, _ := e.Init.Active(ctx, e.Sys, name); a {
				active = true
				break
			}
			e.Sleep(time.Second)
		}
		if !active {
			return fmt.Errorf("service %s is not running", name)
		}
		fmt.Fprintf(w, "    %s is running\n", name)
	}
	return nil
}

// undo reverses every recorded change. It keeps going after a failure and
// reports whether everything was undone and the old version runs again.
func (e *Executor) undo(ctx context.Context, j *Journal, w io.Writer) bool {
	var normal, last []UndoOp
	for i := len(j.Undo) - 1; i >= 0; i-- {
		if j.Undo[i].Last {
			last = append(last, j.Undo[i])
		} else {
			normal = append(normal, j.Undo[i])
		}
	}
	var errs []string
	for _, op := range append(normal, last...) {
		fmt.Fprintf(w, "<== undo: %s\n", op.Desc)
		if err := e.undoOp(ctx, j, op, w); err != nil {
			fmt.Fprintf(w, "!!! undo failed: %v\n", err)
			errs = append(errs, op.Desc+": "+err.Error())
		}
	}
	if j.ProbePath != "" {
		if t, ok := tools.ByName(j.Tool); ok {
			out, _ := e.Sys.Output(ctx, j.ProbePath, j.ProbeArgs...)
			if v, err := t.Parse(out); err != nil || v.String() != j.From {
				errs = append(errs, fmt.Sprintf("%s does not report %s after the rollback (%q)", j.ProbePath, j.From, strings.TrimSpace(out)))
			} else {
				fmt.Fprintf(w, "<== %s reports %s again\n", j.ProbePath, j.From)
			}
		}
	}
	if len(errs) > 0 {
		j.RollbackError = strings.Join(errs, "; ")
		fmt.Fprintf(w, "!!! ROLLBACK INCOMPLETE: %s\n!!! the journal is %s\n", j.RollbackError, journalPath(e.Dir, j.ID))
		return false
	}
	return true
}

func (e *Executor) undoOp(ctx context.Context, j *Journal, op UndoOp, w io.Writer) error {
	switch op.Kind {
	case "restore":
		if j.Snapshot == nil {
			return errors.New("no snapshot")
		}
		return e.Mgr.Restore(ctx, w, *j.Snapshot)
	case "cmd":
		return e.Sys.Run(ctx, w, op.Env, op.Cmd[0], op.Cmd[1:]...)
	case "remove":
		cmd := e.Mgr.Remove(op.Pkgs)
		return e.Sys.Run(ctx, w, op.Env, cmd[0], cmd[1:]...)
	case "file":
		if !op.Existed {
			if err := e.Sys.Remove(op.Path); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			return nil
		}
		b, err := e.Sys.ReadFile(op.Backup)
		if err != nil {
			return err
		}
		mode := fs.FileMode(op.Mode)
		if mode == 0 {
			mode = 0o644
		}
		return e.Sys.WriteFile(op.Path, b, mode)
	case "service":
		cmd := e.Init.ServiceCmd(op.Action, op.Service)
		if cmd == nil {
			return nil
		}
		return e.Sys.Run(ctx, w, nil, cmd[0], cmd[1:]...)
	case "alternative":
		if op.Value == "" {
			return e.Sys.Run(ctx, w, nil, op.Cmd[0], "--auto", op.Name)
		}
		return e.Sys.Run(ctx, w, nil, op.Cmd[0], "--set", op.Name, op.Value)
	}
	return fmt.Errorf("unknown undo kind %q", op.Kind)
}

func pkgNames(p []pkgmgr.Pkg) []string {
	out := make([]string, len(p))
	for i, x := range p {
		out[i] = x.Name
	}
	return out
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
