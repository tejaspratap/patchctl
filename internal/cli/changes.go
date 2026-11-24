package cli

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/tejaspratap/patchctl/internal/apply"
	"github.com/tejaspratap/patchctl/internal/plan"
	"github.com/tejaspratap/patchctl/internal/report"
	"github.com/tejaspratap/patchctl/internal/tools"
)

// Exit codes for commands that change the host.
const (
	exitOK             = 0
	exitRefused        = 1
	skipped            = -1 // the operator said no; counts as exit 0
	exitRolledBack     = 4
	exitRollbackFailed = 5
)

// ------------------------------------------------------------------ plan

func cmdPlan(ctx context.Context, args []string, stdout, stderr io.Writer, d Deps) int {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return fail(stderr, errors.New("plan needs a tool: patchctl plan <php|nginx|node|java|docker|pnpm>[@line|@user] [--patch|--jump] [--line X]"))
	}
	t, filter, err := selector(args[0])
	if err != nil {
		return fail(stderr, err)
	}
	fs := newFlagSet("plan", stderr)
	var c common
	c.register(fs)
	patchOnly := fs.Bool("patch", false, "only the patch option (newest release in the installed line)")
	jumpOnly := fs.Bool("jump", false, "only the version-jump option")
	line := fs.String("line", "", "target line for the jump (default: baseline target_line, else upstream recommendation)")
	if code, done := parse(fs, args[1:]); done {
		return code
	}
	want, err := wantOf(*patchOnly, *jumpOnly, true)
	if err != nil {
		return fail(stderr, err)
	}
	s, err := newSession(ctx, d, c)
	if err != nil {
		return fail(stderr, err)
	}
	bl, _, err := s.loadBaseline(c.baselineSrc, c.noBaseline)
	if err != nil {
		return fail(stderr, err)
	}
	items := s.survey([]tools.Tool{t}, c.allUsers, bl, surveyOpts{plans: true, want: want, line: *line, filter: filter})
	if len(items) == 0 {
		return fail(stderr, fmt.Errorf("%s is not installed on this host", args[0]))
	}
	for _, w := range s.allWarnings() {
		fmt.Fprintln(stderr, "warning:", w)
	}
	plans := make([]plan.Plan, len(items))
	for i, it := range items {
		plans[i] = it.plan
	}
	if c.asJSON {
		if err := plan.WriteJSON(stdout, plans); err != nil {
			return fail(stderr, err)
		}
		return 0
	}
	plan.WriteText(stdout, plans)
	return 0
}

func wantOf(patch, jump, bothOK bool) (plan.Want, error) {
	switch {
	case patch && jump:
		return 0, errors.New("--patch and --jump are exclusive")
	case patch:
		return plan.PatchOnly, nil
	case jump:
		return plan.JumpOnly, nil
	case bothOK:
		return plan.Both, nil
	}
	return 0, errors.New("say what to apply: --patch (newest release in the installed line) or --jump (move to another line)")
}

// ----------------------------------------------------------------- apply

type applyFlags struct {
	yes, allowDowntime, noRefresh bool
}

func (f *applyFlags) register(fs interface {
	BoolVar(*bool, string, bool, string)
}) {
	fs.BoolVar(&f.yes, "yes", false, "don't ask for confirmation")
	fs.BoolVar(&f.allowDowntime, "allow-downtime", false, "accept options that interrupt service (e.g. Docker without live-restore)")
	fs.BoolVar(&f.noRefresh, "no-refresh", false, "don't refresh the package lists first")
}

func cmdApply(ctx context.Context, args []string, stdout, stderr io.Writer, d Deps) int {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return fail(stderr, errors.New("apply needs a tool: patchctl apply <tool>[@line|@user] --patch | --jump [--line X]"))
	}
	t, filter, err := selector(args[0])
	if err != nil {
		return fail(stderr, err)
	}
	fs := newFlagSet("apply", stderr)
	var c common
	var af applyFlags
	c.register(fs)
	af.register(fs)
	patch := fs.Bool("patch", false, "apply the patch (newest release in the installed line)")
	jump := fs.Bool("jump", false, "apply the version jump")
	line := fs.String("line", "", "target line for --jump (default: baseline target_line, else upstream recommendation)")
	if code, done := parse(fs, args[1:]); done {
		return code
	}
	want, err := wantOf(*patch, *jump, false)
	if err != nil {
		return fail(stderr, err)
	}
	if !af.yes && !d.IsTerminal() {
		return fail(stderr, errors.New("not a terminal; pass --yes to apply without asking"))
	}
	s, unlock, err := s0(ctx, d, c, stderr)
	if err != nil {
		return fail(stderr, err)
	}
	defer unlock()
	if !af.noRefresh {
		s.refresh(stderr)
	}
	bl, _, err := s.loadBaseline(c.baselineSrc, c.noBaseline)
	if err != nil {
		return fail(stderr, err)
	}
	items := s.survey([]tools.Tool{t}, c.allUsers, bl, surveyOpts{plans: true, want: want, line: *line, filter: filter})
	if len(items) == 0 {
		return fail(stderr, fmt.Errorf("%s is not installed on this host", args[0]))
	}
	kind := map[plan.Want]string{plan.PatchOnly: "patch", plan.JumpOnly: "jump"}[want]
	code := exitOK
	for _, it := range items {
		o, ok := it.plan.Option(kind)
		if !ok {
			fmt.Fprintf(stdout, "%s %s: nothing to %s (%s)\n", it.inst.ID(), it.inst.Version, kind, strings.Join(it.plan.Notes, "; "))
			continue
		}
		code = max(code, s.applyOne(it, o, af, stdout, stderr))
	}
	return max(code, exitOK)
}

// s0 opens a session for a command that changes the host: root, lock.
func s0(ctx context.Context, d Deps, c common, stderr io.Writer) (*session, func(), error) {
	if d.Sys.Geteuid() != 0 {
		return nil, nil, errors.New("this changes the system: run it as root (sudo)")
	}
	unlock, err := d.Lock()
	if err != nil {
		return nil, nil, err
	}
	s, err := newSession(ctx, d, c)
	if err != nil {
		unlock()
		return nil, nil, err
	}
	return s, unlock, nil
}

// refresh updates the package lists so candidates are current.
func (s *session) refresh(stderr io.Writer) {
	if s.mgr == nil {
		return
	}
	cmd := s.mgr.Refresh()
	fmt.Fprintf(stderr, "==> refreshing package lists (%s)\n", strings.Join(cmd, " "))
	var out bytes.Buffer
	if err := s.d.Sys.Run(s.ctx, &out, s.mgr.Env(), cmd[0], cmd[1:]...); err != nil {
		s.warn("refreshing the package lists failed, results may be stale: %v\n%s", err, lastLines(out.String(), 5))
	}
}

func (s *session) executor(w io.Writer) *apply.Executor {
	host := ""
	if s.d.Hostname != nil {
		host, _ = s.d.Hostname()
	}
	return &apply.Executor{Sys: s.d.Sys, Mgr: s.mgr, Init: s.init, Out: w, Now: s.d.Now, Sleep: s.d.Sleep, Dir: s.d.StateDir, Host: host}
}

// applyOne shows one option, asks for consent and runs it.
func (s *session) applyOne(it item, o plan.Option, af applyFlags, stdout, stderr io.Writer) int {
	fmt.Fprintf(stdout, "\n%s %s · source %s · %s\n", it.inst.ID(), it.inst.Version, it.inst.Source, it.inst.Path)
	plan.WriteOption(stdout, 1, o)
	fmt.Fprintln(stdout)
	switch {
	case !o.Automated:
		fmt.Fprintf(stderr, "patchctl: %s %s can't be automated; do it by hand as listed above\n", it.inst.ID(), o.Kind)
		return exitRefused
	case len(o.Blockers) > 0:
		fmt.Fprintf(stderr, "patchctl: %s %s is blocked: %s\n", it.inst.ID(), o.Kind, strings.Join(o.Blockers, "; "))
		return exitRefused
	}
	interactive := s.d.IsTerminal()
	if o.Downtime != "" && !af.allowDowntime {
		if !interactive || af.yes {
			fmt.Fprintf(stderr, "patchctl: %s %s interrupts service (%s); pass --allow-downtime to accept that\n", it.inst.ID(), o.Kind, o.Downtime)
			return exitRefused
		}
		if s.ask(stdout, "This interrupts service. Type 'yes' to accept the downtime: ") != "yes" {
			fmt.Fprintln(stdout, "skipped")
			return skipped
		}
	}
	if !af.yes {
		if !interactive {
			fmt.Fprintln(stderr, "patchctl: not a terminal; pass --yes to apply without asking")
			return exitRefused
		}
		if a := strings.ToLower(s.ask(stdout, fmt.Sprintf("Apply %s %s → %s on %s? [y/N] ", o.Kind, o.From, o.To, it.inst.ID()))); a != "y" && a != "yes" {
			fmt.Fprintln(stdout, "skipped")
			return skipped
		}
	}
	j := s.executor(stdout).Apply(s.ctx, it.inst, o)
	return reportRun(j, s.stateDir(), stdout, stderr)
}

func (s *session) stateDir() string {
	if s.d.StateDir != "" {
		return s.d.StateDir
	}
	return apply.DefaultDir
}

func reportRun(j *apply.Journal, dir string, stdout, stderr io.Writer) int {
	switch j.Status {
	case apply.Succeeded:
		fmt.Fprintf(stdout, "✓ %s %s → %s. Undo with: sudo patchctl rollback %s\n", j.Install, j.From, j.To, j.ID)
		return exitOK
	case apply.Failed:
		fmt.Fprintf(stderr, "✗ %s: %s\n", j.Install, j.Error)
		return exitRefused
	case apply.RolledBack:
		fmt.Fprintf(stderr, "✗ %s failed and was rolled back to %s: %s\n  log: %s/runs/%s/output.log\n", j.Install, j.From, j.Error, dir, j.ID)
		return exitRolledBack
	}
	fmt.Fprintf(stderr, "✗✗ %s failed AND the rollback did not complete: %s\n   rollback: %s\n   journal: %s/runs/%s/state.json — fix this by hand\n", j.Install, j.Error, j.RollbackError, dir, j.ID)
	return exitRollbackFailed
}

func (s *session) ask(w io.Writer, q string) string {
	if s.in == nil {
		s.in = bufio.NewReader(s.d.Stdin)
	}
	fmt.Fprint(w, q)
	line, _ := s.in.ReadString('\n')
	return strings.TrimSpace(line)
}

// --------------------------------------------------------------- upgrade

type entry struct {
	n   int
	it  item
	opt plan.Option
}

func cmdUpgrade(ctx context.Context, args []string, stdout, stderr io.Writer, d Deps) int {
	fs := newFlagSet("upgrade", stderr)
	var c common
	var af applyFlags
	c.register(fs)
	af.register(fs)
	security := fs.Bool("security", false, "select every patch that fixes a vulnerability or a baseline minimum")
	patches := fs.Bool("patches", false, "select every available patch")
	only := fs.String("tool", "", "comma-separated tools (default: all)")
	if code, done := parse(fs, args); done {
		return code
	}
	selected, err := tools.Select(*only)
	if err != nil {
		return fail(stderr, err)
	}
	if !d.IsTerminal() && (!af.yes || (!*security && !*patches)) {
		return fail(stderr, errors.New("not a terminal: pick with --security or --patches, and pass --yes (or use patchctl apply)"))
	}
	s, unlock, err := s0(ctx, d, c, stderr)
	if err != nil {
		return fail(stderr, err)
	}
	defer unlock()
	if !af.noRefresh {
		s.refresh(stderr)
	}
	bl, label, err := s.loadBaseline(c.baselineSrc, c.noBaseline)
	if err != nil {
		return fail(stderr, err)
	}
	items := s.survey(selected, c.allUsers, bl, surveyOpts{plans: true, want: plan.Both})
	rep := s.report(items, label)
	if len(rep.Rows) == 0 {
		fmt.Fprintln(stdout, "No supported tools found (php, nginx, node, java, docker, pnpm).")
		return exitOK
	}
	writeCompactStatus(stdout, rep)

	var entries []entry
	for _, it := range items {
		for _, o := range it.plan.Options {
			entries = append(entries, entry{n: len(entries) + 1, it: it, opt: o})
		}
	}
	if len(entries) == 0 {
		fmt.Fprintln(stdout, "\nEverything is current: no patches or jumps available.")
		return exitOK
	}
	writeMenu(stdout, entries)

	var chosen []entry
	switch {
	case *security || *patches:
		for _, e := range entries {
			if e.opt.Kind == "patch" && e.opt.Ready() && (*patches || e.opt.Security || e.it.row.Status == report.StatusSecurity || e.it.row.Status == report.StatusBelowBaseline) {
				chosen = append(chosen, e)
			}
		}
	default:
		for {
			in := strings.ToLower(s.ask(stdout, "\nPick upgrades: numbers (1,3), \"security\", \"patches\", or q to quit: "))
			if in == "" || in == "q" || in == "quit" {
				return exitOK
			}
			var bad error
			chosen, bad = pick(entries, in)
			if bad == nil {
				break
			}
			fmt.Fprintln(stdout, bad)
		}
	}
	if len(chosen) == 0 {
		fmt.Fprintln(stdout, "\nNothing selected.")
		return exitOK
	}
	code := exitOK
	var results []string
	done := map[string]bool{}
	for _, e := range chosen {
		id := e.it.inst.Path
		if done[id] {
			fmt.Fprintf(stdout, "\nskipping %s %s: another option for the same install was already picked\n", e.it.inst.ID(), e.opt.Kind)
			continue
		}
		done[id] = true
		rc := s.applyOne(e.it, e.opt, af, stdout, stderr)
		code = max(code, rc)
		results = append(results, fmt.Sprintf("%s\t%s\t%s → %s\t%s", e.it.inst.ID(), e.opt.Kind, e.opt.From, e.opt.To, resultLabel(rc)))
	}
	fmt.Fprintln(stdout, "\nSummary:")
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	for _, r := range results {
		fmt.Fprintln(tw, "  "+r)
	}
	_ = tw.Flush()
	return max(code, exitOK)
}

func resultLabel(rc int) string {
	switch rc {
	case skipped:
		return "skipped"
	case exitOK:
		return "done"
	case exitRolledBack:
		return "FAILED, rolled back"
	case exitRollbackFailed:
		return "FAILED, ROLLBACK INCOMPLETE"
	}
	return "not applied"
}

// pick parses "1,3,5", "2-4", "security" or "patches".
func pick(entries []entry, in string) ([]entry, error) {
	switch in {
	case "security", "patches", "all":
		var out []entry
		for _, e := range entries {
			if e.opt.Kind == "patch" && e.opt.Ready() && (in != "security" || e.opt.Security || e.it.row.Status == report.StatusSecurity || e.it.row.Status == report.StatusBelowBaseline) {
				out = append(out, e)
			}
		}
		return out, nil
	}
	var out []entry
	for _, part := range strings.FieldsFunc(in, func(r rune) bool { return r == ',' || r == ' ' }) {
		lo, hi, isRange := strings.Cut(part, "-")
		a, err1 := strconv.Atoi(lo)
		b := a
		var err2 error
		if isRange {
			b, err2 = strconv.Atoi(hi)
		}
		if err1 != nil || err2 != nil || a < 1 || b > len(entries) || a > b {
			return nil, fmt.Errorf("not a choice: %q (pick 1-%d)", part, len(entries))
		}
		for i := a; i <= b; i++ {
			out = append(out, entries[i-1])
		}
	}
	return out, nil
}

func writeCompactStatus(w io.Writer, rep report.Report) {
	fmt.Fprintf(w, "host: %s · %s · %s\n", dash(rep.Host), rep.OS, dash(rep.PackageManager))
	if rep.Baseline != "" {
		fmt.Fprintf(w, "baseline: %s\n", rep.Baseline)
	}
	for _, warn := range rep.Warnings {
		fmt.Fprintln(w, "warning:", warn)
	}
	fmt.Fprintln(w)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "INSTALL\tVERSION\tSOURCE\tSTATUS")
	for _, r := range rep.Rows {
		st := string(r.Status)
		if r.Status != report.StatusOK && r.Status != report.StatusUnknown {
			st = strings.ToUpper(st)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", r.ID(), dash(r.Version), dash(string(r.Source)), st)
	}
	_ = tw.Flush()
}

func writeMenu(w io.Writer, entries []entry) {
	fmt.Fprintln(w, "\nAvailable upgrades:")
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "  #\tINSTALL\tKIND\tFROM → TO\tRISK\tWHY\tNOTE")
	for _, e := range entries {
		note := ""
		switch {
		case !e.opt.Automated:
			note = "by hand only (patchctl plan " + e.it.inst.ID() + ")"
		case len(e.opt.Blockers) > 0:
			note = "BLOCKED: " + e.opt.Blockers[0]
		case e.opt.Downtime != "":
			note = "DOWNTIME: needs --allow-downtime or confirmation"
		}
		fmt.Fprintf(tw, "  %d\t%s\t%s\t%s → %s\t%s\t%s\t%s\n", e.n, e.it.inst.ID(), e.opt.Kind, e.opt.From, dash(e.opt.To), e.opt.Risk, truncate(e.opt.Why, 60), truncate(note, 70))
	}
	_ = tw.Flush()
}

// ------------------------------------------------------- rollback, history

func cmdRollback(ctx context.Context, args []string, stdout, stderr io.Writer, d Deps) int {
	var id string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		id, args = args[0], args[1:]
	}
	fs := newFlagSet("rollback", stderr)
	yes := fs.Bool("yes", false, "don't ask for confirmation")
	force := fs.Bool("force", false, "roll back even if the packages changed again since the run")
	if code, done := parse(fs, args); done {
		return code
	}
	s, unlock, err := s0(ctx, d, common{allUsers: true}, stderr)
	if err != nil {
		return fail(stderr, err)
	}
	defer unlock()
	ex := s.executor(stdout)
	dir := d.StateDir
	if dir == "" {
		dir = apply.DefaultDir
	}
	var j *apply.Journal
	if id != "" {
		if j, err = apply.Load(d.Sys, dir, id); err != nil {
			return fail(stderr, err)
		}
	} else {
		for _, h := range apply.History(d.Sys, dir) {
			if h.Status == apply.Succeeded {
				j = h
				break
			}
		}
		if j == nil {
			return fail(stderr, errors.New("no successful run to roll back (see patchctl history)"))
		}
	}
	fmt.Fprintf(stdout, "Run %s: %s %s %s → %s, %s on %s\n", j.ID, j.Install, j.Kind, j.From, j.To, j.Status, j.Started.Local().Format("2006-01-02 15:04"))
	fmt.Fprintln(stdout, "Undo steps:")
	for i := len(j.Undo) - 1; i >= 0; i-- {
		fmt.Fprintf(stdout, "  - %s\n", j.Undo[i].Desc)
	}
	if !*yes {
		if !d.IsTerminal() {
			return fail(stderr, errors.New("not a terminal; pass --yes"))
		}
		if a := strings.ToLower(s.ask(stdout, fmt.Sprintf("Roll %s back to %s? [y/N] ", j.Install, j.From))); a != "y" && a != "yes" {
			return exitOK
		}
	}
	if err := ex.Rollback(ctx, j, *force); err != nil {
		if j.Status == apply.RollbackFailed {
			fmt.Fprintf(stderr, "✗✗ rollback incomplete: %v\n", err)
			return exitRollbackFailed
		}
		return fail(stderr, err)
	}
	fmt.Fprintf(stdout, "✓ %s is back on %s\n", j.Install, j.From)
	return exitOK
}

func cmdHistory(args []string, stdout, stderr io.Writer, d Deps) int {
	fs := newFlagSet("history", stderr)
	if code, done := parse(fs, args); done {
		return code
	}
	dir := d.StateDir
	if dir == "" {
		dir = apply.DefaultDir
	}
	runs := apply.History(d.Sys, dir)
	if len(runs) == 0 {
		fmt.Fprintln(stdout, "No runs yet.")
		return 0
	}
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "RUN\tINSTALL\tKIND\tFROM → TO\tSTATUS\tSTARTED")
	for _, j := range runs {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s → %s\t%s\t%s\n", j.ID, j.Install, j.Kind, j.From, j.To, j.Status, j.Started.Local().Format("2006-01-02 15:04"))
	}
	_ = tw.Flush()
	return 0
}

// ---------------------------------------------------------------- helpers

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func truncate(s string, n int) string {
	if len([]rune(s)) <= n {
		return s
	}
	return string([]rune(s)[:n-1]) + "…"
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
