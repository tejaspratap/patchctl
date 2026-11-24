// Package cli implements the patchctl command line.
package cli

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/tejaspratap/patchctl/internal/baseline"
	"github.com/tejaspratap/patchctl/internal/detect"
	"github.com/tejaspratap/patchctl/internal/osinfo"
	"github.com/tejaspratap/patchctl/internal/pkgmgr"
	"github.com/tejaspratap/patchctl/internal/plan"
	"github.com/tejaspratap/patchctl/internal/report"
	"github.com/tejaspratap/patchctl/internal/sys"
	"github.com/tejaspratap/patchctl/internal/tools"
	"github.com/tejaspratap/patchctl/internal/upstream"
)

// Upstream is the release-data source; *upstream.Client implements it.
type Upstream interface {
	Lines(ctx context.Context, t tools.Tool) ([]upstream.Line, error)
	Detail(ctx context.Context, t tools.Tool, l upstream.Line) (upstream.Line, error)
	FetchRaw(ctx context.Context, u string) ([]byte, error)
}

// Deps are injected so the CLI runs against fakes in tests.
type Deps struct {
	Sys              sys.System
	Upstream         Upstream // nil: build a real client from flags
	Hostname         func() (string, error)
	Now              func() time.Time
	Getenv           func(string) string
	WriteFile        func(path string, b []byte) error
	Stdin            io.Reader
	IsTerminal       func() bool            // stdin is interactive
	Lock             func() (func(), error) // exclusive lock for changes
	Sleep            func(time.Duration)    // waits while verifying services
	StateDir         string                 // runs, saved packages, backups
	Version          string
	BaselineURL      string // baked in at build time (-X main.baselineURL=...)
	EmbeddedBaseline []byte // baseline.json as it was when the binary was built
}

const etcBaseline = "/etc/patchctl/baseline.json"

const usage = `patchctl: find outdated runtimes and patch or upgrade them, with automatic rollback

Usage:
  patchctl status   [--json] [--tool php,node] [common flags]
  patchctl upgrade  [--security | --patches] [--yes] [--allow-downtime] [--no-refresh] [--tool php,node]
  patchctl plan     <tool>[@line|@user] [--patch | --jump] [--line X] [--json] [common flags]
  patchctl apply    <tool>[@line|@user] --patch | --jump [--line X] [--yes] [--allow-downtime] [--no-refresh]
  patchctl rollback [run-id] [--yes] [--force]
  patchctl history
  patchctl baseline show | check <file> | suggest [--latest] [--write <file>] [--exit-code]
  patchctl version

Tools: php, nginx, node, java, docker, pnpm. An install is addressed as tool@line (php@8.3) or,
for per-user Node installs, tool@user (node@deploy).

  upgrade   lists every available patch and version jump and applies the ones you pick.
            Non-interactive: --yes with --security (security and below-baseline patches) or --patches.
  apply     applies one option. Every change is journaled; if a step fails, everything already
            done is undone automatically.
  rollback  undoes a successful run (default: the latest one).

Common flags:
  --baseline <path|https-url>  team baseline (default: $PATCHCTL_BASELINE, /etc/patchctl/baseline.json,
                               the URL baked in at build, then the copy embedded in the binary)
  --no-baseline                ignore the baseline
  --no-cache                   ignore cached upstream data
  --offline                    use cached data only; never call the network
  --all-users=false            skip per-user nvm/fnm Node installs

Exit codes:
  status:          0 fine · 2 optional update or unknown · 3 action required (security, EOL, below baseline, unapproved)
  apply/upgrade:   0 done or nothing to do · 1 refused or failed before changing anything
                   4 failed and rolled back · 5 failed and the rollback did not complete (see the journal)
  any:             1 patchctl itself failed
`

// Run executes patchctl and returns the process exit code.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer, d Deps) int {
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Getenv == nil {
		d.Getenv = os.Getenv
	}
	if d.WriteFile == nil {
		d.WriteFile = func(p string, b []byte) error {
			return os.WriteFile(p, b, 0o644) // #nosec G306 -- baseline.json is a repo file, world-readable by design
		}
	}
	if d.Stdin == nil {
		d.Stdin = os.Stdin
	}
	if d.IsTerminal == nil {
		d.IsTerminal = stdinIsTerminal
	}
	if d.Lock == nil {
		d.Lock = lockHost
	}
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 1
	}
	switch args[0] {
	case "status":
		return cmdStatus(ctx, args[1:], stdout, stderr, d)
	case "plan":
		return cmdPlan(ctx, args[1:], stdout, stderr, d)
	case "apply":
		return cmdApply(ctx, args[1:], stdout, stderr, d)
	case "upgrade":
		return cmdUpgrade(ctx, args[1:], stdout, stderr, d)
	case "rollback":
		return cmdRollback(ctx, args[1:], stdout, stderr, d)
	case "history":
		return cmdHistory(args[1:], stdout, stderr, d)
	case "baseline":
		return cmdBaseline(ctx, args[1:], stdout, stderr, d)
	case "version", "--version":
		fmt.Fprintln(stdout, d.Version)
		return 0
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprintf(stderr, "patchctl: unknown command %q\n\n%s", args[0], usage)
		return 1
	}
}

func stdinIsTerminal() bool {
	fi, err := os.Stdin.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// ---------------------------------------------------------------- status

func cmdStatus(ctx context.Context, args []string, stdout, stderr io.Writer, d Deps) int {
	fs := newFlagSet("status", stderr)
	var c common
	c.register(fs)
	only := fs.String("tool", "", "comma-separated tools to check (default: all)")
	if code, done := parse(fs, args); done {
		return code
	}
	selected, err := tools.Select(*only)
	if err != nil {
		return fail(stderr, err)
	}
	s, err := newSession(ctx, d, c)
	if err != nil {
		return fail(stderr, err)
	}
	bl, blLabel, err := s.loadBaseline(c.baselineSrc, c.noBaseline)
	if err != nil {
		return fail(stderr, err)
	}
	items := s.survey(selected, c.allUsers, bl, surveyOpts{})
	rep := s.report(items, blLabel)

	if len(rep.Rows) == 0 && !c.asJSON {
		fmt.Fprintln(stdout, "No supported tools found (php, nginx, node, java, docker, pnpm).")
		for _, w := range rep.Warnings {
			fmt.Fprintln(stdout, "warning:", w)
		}
		return 0
	}
	if c.asJSON {
		err = report.WriteJSON(stdout, rep)
	} else {
		err = report.WriteTable(stdout, rep)
	}
	if err != nil {
		return fail(stderr, err)
	}
	return report.ExitCode(rep.Worst())
}

func (s *session) report(items []item, blLabel string) report.Report {
	rep := report.Report{SchemaVersion: 1, GeneratedAt: s.d.Now().UTC(), PatchctlVersion: s.d.Version, Baseline: blLabel, OS: s.os.String()}
	if s.mgr != nil {
		rep.PackageManager = s.mgr.Name()
	}
	if s.d.Hostname != nil {
		rep.Host, _ = s.d.Hostname()
	}
	packaged := false
	for _, it := range items {
		rep.Rows = append(rep.Rows, it.row)
		if it.inst.Package != "" {
			packaged = true
		}
	}
	if packaged && s.mgr != nil {
		if age, ok := s.mgr.MetadataAge(s.d.Now()); ok && age > 24*time.Hour {
			s.warn("%s package lists are %d days old; run `%s` (or `sudo patchctl upgrade`, which refreshes them) for accurate results",
				s.mgr.Name(), int(age.Hours()/24), strings.Join(s.mgr.Refresh(), " "))
		}
	}
	rep.Warnings = s.allWarnings()
	return rep
}

// ---------------------------------------------------------------- survey

// item is one installation with its status and, when asked for, its plan.
type item struct {
	tool tools.Tool
	inst detect.Installation
	row  report.Row
	plan plan.Plan
}

type surveyOpts struct {
	plans  bool
	want   plan.Want
	line   string                         // --line: jump target
	filter func(detect.Installation) bool // tool@selector
}

// survey detects every install of the selected tools, judges it and,
// with opts.plans, builds its upgrade options.
func (s *session) survey(selected []tools.Tool, allUsers bool, bl *baseline.File, opts surveyOpts) []item {
	planner := plan.Planner{Sys: s.d.Sys, Mgr: s.mgr, Init: s.init, OS: s.os}
	var out []item
	for _, t := range selected {
		insts := s.collect(t, allUsers)
		if opts.filter != nil {
			var keep []detect.Installation
			for _, in := range insts {
				if opts.filter(in) {
					keep = append(keep, in)
				}
			}
			insts = keep
		}
		if len(insts) == 0 {
			continue
		}
		td := s.data(t)
		rec := upstream.Recommended(t.Policy, td.lines)
		for _, inst := range insts {
			l, found := td.line(inst.Line)
			var v *baseline.Verdict
			if bl != nil {
				x := bl.Check(inst)
				v = &x
			}
			it := item{tool: t, inst: inst, row: report.Evaluate(inst, report.Input{
				Line: l, LineFound: found, HaveData: len(td.lines) > 0, Recommended: rec, Baseline: v, Manager: s.mgrName(),
			})}
			if opts.plans {
				target, reason := opts.line, "--line"
				if target == "" && bl != nil {
					if p, ok := bl.Tools[t.Name]; ok {
						target, reason = p.TargetLine, "baseline target"
					}
				}
				if target == "" {
					target, reason = rec, "upstream recommendation"
				}
				tgt, tfound := td.line(target)
				if !tfound {
					tgt = upstream.Line{Name: target}
				}
				var minimum string
				if v != nil {
					minimum = v.Minimum
				}
				it.plan = planner.Build(s.ctx, plan.Request{
					Tool: t, Inst: inst, Current: l, Target: tgt, TargetFound: tfound,
					TargetReason: reason, BaselineMin: minimum, Want: opts.want,
				})
			}
			out = append(out, it)
		}
	}
	return out
}

// selector parses "php", "php@8.3" or "node@deploy".
func selector(arg string) (tools.Tool, func(detect.Installation) bool, error) {
	name, sel, _ := strings.Cut(arg, "@")
	t, ok := tools.ByName(name)
	if !ok {
		return t, nil, fmt.Errorf("unknown tool %q (known: %s)", name, strings.Join(tools.Names(), ", "))
	}
	if sel == "" {
		return t, nil, nil
	}
	return t, func(in detect.Installation) bool { return in.Line == sel || in.User == sel || in.Version == sel }, nil
}

// -------------------------------------------------------------- baseline

func cmdBaseline(ctx context.Context, args []string, stdout, stderr io.Writer, d Deps) int {
	if len(args) == 0 {
		return fail(stderr, errors.New("baseline needs a subcommand: show | check <file> | suggest"))
	}
	switch args[0] {
	case "check":
		if len(args) != 2 {
			return fail(stderr, errors.New("usage: patchctl baseline check <file>"))
		}
		b, err := d.Sys.ReadFile(args[1])
		if err != nil {
			return fail(stderr, err)
		}
		f, err := baseline.Parse(b)
		if err != nil {
			return fail(stderr, err)
		}
		fmt.Fprintf(stdout, "%s: valid (%d tools, updated %s)\n", args[1], len(f.Tools), f.Updated)
		return 0

	case "show":
		fs := newFlagSet("baseline show", stderr)
		var c common
		c.register(fs)
		if code, done := parse(fs, args[1:]); done {
			return code
		}
		s, err := newSession(ctx, d, c)
		if err != nil {
			return fail(stderr, err)
		}
		bl, label, err := s.loadBaseline(c.baselineSrc, false)
		if err != nil {
			return fail(stderr, err)
		}
		if bl == nil {
			return fail(stderr, errors.New("no baseline available"))
		}
		for _, w := range s.allWarnings() {
			fmt.Fprintln(stderr, "warning:", w)
		}
		fmt.Fprintln(stderr, "source:", label)
		b, _ := bl.Marshal()
		_, _ = stdout.Write(b)
		return 0

	case "suggest":
		fs := newFlagSet("baseline suggest", stderr)
		var c common
		c.register(fs)
		useLatest := fs.Bool("latest", false, "raise minimums to the newest release instead of the newest security fix")
		write := fs.String("write", "", "write the result to this file instead of stdout")
		exitCode := fs.Bool("exit-code", false, "exit 2 when minimums changed (for scheduled CI jobs)")
		if code, done := parse(fs, args[1:]); done {
			return code
		}
		s, err := newSession(ctx, d, c)
		if err != nil {
			return fail(stderr, err)
		}
		bl, label, err := s.loadBaseline(c.baselineSrc, false)
		if err != nil {
			return fail(stderr, err)
		}
		if bl == nil {
			return fail(stderr, errors.New("no baseline to start from; pass --baseline baseline.json"))
		}
		cat := map[string]baseline.ToolCatalog{}
		for name, p := range bl.Tools {
			t, _ := tools.ByName(name)
			td := s.data(t)
			var lines []upstream.Line
			for line := range p.Allowed {
				if l, ok := td.line(line); ok {
					lines = append(lines, l)
				}
			}
			cat[name] = baseline.ToolCatalog{Lines: lines, Recommended: upstream.Recommended(t.Policy, td.lines)}
		}
		out, changes, advice := baseline.Suggest(*bl, cat, *useLatest, d.Now().Format("2006-01-02"))
		for _, w := range s.allWarnings() {
			fmt.Fprintln(stderr, "warning:", w)
		}
		fmt.Fprintln(stderr, "from:", label)
		if len(changes) == 0 {
			fmt.Fprintln(stderr, "no minimum needs raising")
		}
		for _, ch := range changes {
			fmt.Fprintf(stderr, "  %s %s: %s → %s (%s)\n", ch.Tool, ch.Line, ch.From, ch.To, ch.Reason)
		}
		for _, a := range advice {
			fmt.Fprintln(stderr, "  advice:", a)
		}
		b, err := out.Marshal()
		if err != nil {
			return fail(stderr, err)
		}
		if *write != "" {
			if err := d.WriteFile(*write, b); err != nil {
				return fail(stderr, err)
			}
			fmt.Fprintln(stderr, "wrote", *write)
		} else {
			_, _ = stdout.Write(b)
		}
		if *exitCode && len(changes) > 0 {
			return 2
		}
		return 0
	}
	return fail(stderr, fmt.Errorf("unknown baseline subcommand %q (show | check | suggest)", args[0]))
}

// --------------------------------------------------------------- session

type common struct {
	asJSON, allUsers, noCache, offline, noBaseline bool
	baselineSrc                                    string
}

func (c *common) register(fs *flag.FlagSet) {
	fs.BoolVar(&c.asJSON, "json", false, "machine-readable JSON output")
	fs.BoolVar(&c.allUsers, "all-users", true, "include Node installed per user with nvm/fnm (root needed to read /home)")
	fs.BoolVar(&c.noCache, "no-cache", false, "ignore cached upstream data")
	fs.BoolVar(&c.offline, "offline", false, "use cached data only; never call the network")
	fs.StringVar(&c.baselineSrc, "baseline", "", "team baseline: file path or https URL")
	fs.BoolVar(&c.noBaseline, "no-baseline", false, "ignore the team baseline")
}

type session struct {
	ctx      context.Context
	d        Deps
	up       Upstream
	client   *upstream.Client // nil when Upstream was injected
	det      detect.Detector
	os       osinfo.OS
	init     osinfo.Init
	mgr      pkgmgr.Manager
	byTool   map[string]*toolData
	warnings []string
	in       *bufio.Reader
}

func newSession(ctx context.Context, d Deps, c common) (*session, error) {
	s := &session{ctx: ctx, d: d, up: d.Upstream, byTool: map[string]*toolData{}}
	s.os = osinfo.Read(d.Sys)
	s.init = osinfo.DetectInit(d.Sys)
	mgr, err := pkgmgr.ForOS(d.Sys, s.os)
	if err != nil {
		s.warn("%v; packaged installs can't be inspected or upgraded", err)
	}
	s.mgr = mgr
	s.det = detect.Detector{Sys: d.Sys, Mgr: mgr}
	if s.up == nil {
		cl := upstream.New("patchctl/" + d.Version)
		cl.Offline = c.offline
		cl.GitHubToken = d.Getenv("GITHUB_TOKEN")
		if !c.noCache {
			if dir, err := upstream.DefaultCacheDir(); err == nil {
				cl.Cache = upstream.NewCache(dir, 6*time.Hour)
			}
		}
		if c.offline && cl.Cache == nil {
			return nil, errors.New("--offline needs the cache; drop --no-cache")
		}
		s.up, s.client = cl, cl
	}
	return s, nil
}

func (s *session) mgrName() string {
	if s.mgr == nil {
		return ""
	}
	return s.mgr.Name()
}

func (s *session) warn(format string, a ...any) {
	s.warnings = append(s.warnings, fmt.Sprintf(format, a...))
}

func (s *session) allWarnings() []string {
	out := append([]string(nil), s.warnings...)
	if s.client != nil {
		for _, u := range s.client.StaleURLs {
			out = append(out, "network unavailable; used cached data for "+u)
		}
	}
	return out
}

// collect returns every install of the tool plus, for node with allUsers,
// every per-user nvm/fnm install (deduplicated by path).
func (s *session) collect(t tools.Tool, allUsers bool) []detect.Installation {
	out := s.det.Detect(s.ctx, t)
	seen := map[string]bool{}
	for _, inst := range out {
		seen[inst.Path] = true
	}
	if allUsers && t.Name == "node" {
		for _, inst := range s.det.ScanUserNode(t) {
			if !seen[inst.Path] {
				out = append(out, inst)
				seen[inst.Path] = true
			}
		}
	}
	return out
}

// toolData caches one tool's release lines and the lines already detailed.
type toolData struct {
	s      *session
	t      tools.Tool
	lines  []upstream.Line
	detail map[string]upstream.Line
}

func (s *session) data(t tools.Tool) *toolData {
	if td, ok := s.byTool[t.Name]; ok {
		return td
	}
	td := &toolData{s: s, t: t, detail: map[string]upstream.Line{}}
	lines, err := s.up.Lines(s.ctx, t)
	if err != nil {
		s.warn("%s: no upstream release data: %v", t.Name, err)
	}
	td.lines = lines
	s.byTool[t.Name] = td
	return td
}

// line returns the named line refined from the official source (memoised).
func (td *toolData) line(name string) (upstream.Line, bool) {
	if name == "" {
		return upstream.Line{}, false
	}
	if l, ok := td.detail[name]; ok {
		return l, true
	}
	l, ok := upstream.FindLine(td.lines, name)
	if !ok {
		return upstream.Line{}, false
	}
	d, err := td.s.up.Detail(td.s.ctx, td.t, l)
	if err != nil {
		td.s.warn("%s %s: official release data unavailable, using endoflife.date only: %v", td.t.Name, name, err)
	}
	td.detail[name] = d
	return d, true
}

// loadBaseline resolves the baseline: --baseline, $PATCHCTL_BASELINE,
// /etc/patchctl/baseline.json, the URL baked in at build, then the embedded
// copy. An explicitly requested source that fails is an error; an automatic
// one falls back to the embedded copy with a warning.
func (s *session) loadBaseline(src string, disabled bool) (*baseline.File, string, error) {
	if disabled {
		return nil, "", nil
	}
	explicit := src != ""
	if src == "" {
		src = s.d.Getenv("PATCHCTL_BASELINE")
		explicit = src != ""
	}
	if src == "" {
		if b, err := s.d.Sys.ReadFile(etcBaseline); err == nil {
			return parseBaseline(b, etcBaseline)
		}
		src = s.d.BaselineURL
	}
	if src == "" {
		return s.embedded()
	}
	b, err := s.readSource(src)
	if err != nil {
		if explicit {
			return nil, "", fmt.Errorf("baseline %s: %w", src, err)
		}
		s.warn("baseline %s unavailable (%v); using the copy built into this binary", src, err)
		return s.embedded()
	}
	return parseBaseline(b, src)
}

func (s *session) embedded() (*baseline.File, string, error) {
	if len(s.d.EmbeddedBaseline) == 0 {
		return nil, "", nil
	}
	return parseBaseline(s.d.EmbeddedBaseline, "built into patchctl "+s.d.Version)
}

func (s *session) readSource(src string) ([]byte, error) {
	switch {
	case strings.HasPrefix(src, "https://"):
		return s.up.FetchRaw(s.ctx, src)
	case strings.HasPrefix(src, "http://"):
		return nil, errors.New("refusing a plain-http baseline URL; use https")
	}
	return s.d.Sys.ReadFile(src)
}

func parseBaseline(b []byte, source string) (*baseline.File, string, error) {
	f, err := baseline.Parse(b)
	if err != nil {
		return nil, "", fmt.Errorf("%s: %w", source, err)
	}
	return &f, fmt.Sprintf("%s (updated %s)", source, f.Updated), nil
}

// ---------------------------------------------------------------- helpers

func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

// parse returns (exit code, true) when the command should stop.
func parse(fs *flag.FlagSet, args []string) (int, bool) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0, true
		}
		return 1, true
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(fs.Output(), "patchctl %s: unexpected argument %q\n", fs.Name(), fs.Arg(0))
		return 1, true
	}
	return 0, false
}

func fail(stderr io.Writer, err error) int {
	fmt.Fprintln(stderr, "patchctl:", err)
	return 1
}
