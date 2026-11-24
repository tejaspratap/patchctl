// Package cli implements the patchctl command line.
package cli

import (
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
	Version          string
	BaselineURL      string // baked in at build time (-X main.baselineURL=...)
	EmbeddedBaseline []byte // baseline.json as it was when the binary was built
}

const etcBaseline = "/etc/patchctl/baseline.json"

const usage = `patchctl: compare installed runtimes with upstream security releases and the team baseline

Usage:
  patchctl status   [--json] [--all-users] [--tool php,node] [common flags]
  patchctl plan     <tool> [--patch | --jump] [--line X] [--json] [--all-users] [common flags]
  patchctl apply    <tool> --patch | --jump [--line X]        (not yet: v0.2 patch, v0.3 jump)
  patchctl baseline show    [common flags]
  patchctl baseline check   <file>
  patchctl baseline suggest [--latest] [--write <file>] [--exit-code] [common flags]
  patchctl version

Tools: php, nginx, node, java, docker, pnpm

Common flags:
  --baseline <path|https-url>  team baseline (default: $PATCHCTL_BASELINE, /etc/patchctl/baseline.json,
                               the URL baked in at build, then the copy embedded in the binary)
  --no-baseline                ignore the baseline
  --no-cache                   ignore cached upstream data
  --offline                    use cached data only; never call the network

Exit codes (status):
  0  everything is fine
  1  patchctl itself failed
  2  optional update available, or a tool could not be evaluated
  3  action required: security fix, end-of-life line, below baseline, or unapproved line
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
		fmt.Fprintln(stderr, "patchctl: apply is not implemented yet (v0.2 adds --patch, v0.3 adds --jump).\n"+
			"Run `patchctl plan <tool>` for the exact packages, steps and rollback, and run them by hand meanwhile.")
		return 1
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

	rep := report.Report{SchemaVersion: 1, GeneratedAt: d.Now().UTC(), PatchctlVersion: d.Version, Baseline: blLabel}
	if d.Hostname != nil {
		rep.Host, _ = d.Hostname()
	}
	usesApt := false
	for _, t := range selected {
		insts := s.collect(t, c.allUsers)
		if len(insts) == 0 {
			continue
		}
		td := s.data(t)
		rec := upstream.Recommended(t.Policy, td.lines)
		for _, inst := range insts {
			if inst.Package != "" {
				usesApt = true
			}
			l, found := td.line(inst.Line)
			var v *baseline.Verdict
			if bl != nil {
				x := bl.Check(inst)
				v = &x
			}
			rep.Rows = append(rep.Rows, report.Evaluate(inst, report.Input{
				Line: l, LineFound: found, HaveData: len(td.lines) > 0, Recommended: rec, Baseline: v,
			}))
		}
	}
	if usesApt {
		if age, ok := s.det.AptListsAge(d.Now()); ok && age > 24*time.Hour {
			s.warn("apt package lists are %d days old; run `sudo apt-get update` for accurate apt results", int(age.Hours()/24))
		}
	}
	rep.Warnings = s.allWarnings()

	if len(rep.Rows) == 0 && !c.asJSON {
		fmt.Fprintln(stdout, "No supported tools found on PATH (php, nginx, node, java, docker, pnpm). Try --all-users for nvm/fnm installs.")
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

// ------------------------------------------------------------------ plan

func cmdPlan(ctx context.Context, args []string, stdout, stderr io.Writer, d Deps) int {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return fail(stderr, errors.New("plan needs a tool: patchctl plan <php|nginx|node|java|docker|pnpm> [--patch|--jump] [--line X]"))
	}
	t, ok := tools.ByName(args[0])
	if !ok {
		return fail(stderr, fmt.Errorf("unknown tool %q (known: %s)", args[0], strings.Join(tools.Names(), ", ")))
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
	want := plan.Both
	switch {
	case *patchOnly && *jumpOnly:
		return fail(stderr, errors.New("--patch and --jump are exclusive; omit both to see both options"))
	case *patchOnly:
		want = plan.PatchOnly
	case *jumpOnly:
		want = plan.JumpOnly
	}

	s, err := newSession(ctx, d, c)
	if err != nil {
		return fail(stderr, err)
	}
	bl, _, err := s.loadBaseline(c.baselineSrc, c.noBaseline)
	if err != nil {
		return fail(stderr, err)
	}
	insts := s.collect(t, c.allUsers)
	if len(insts) == 0 {
		return fail(stderr, fmt.Errorf("%s is not installed on this host (nothing on PATH%s)", t.Name, map[bool]string{true: " or in per-user nvm/fnm dirs", false: ""}[c.allUsers]))
	}
	td := s.data(t)
	target, reason := *line, "--line"
	if target == "" && bl != nil {
		if p, ok := bl.Tools[t.Name]; ok {
			target, reason = p.TargetLine, "baseline target"
		}
	}
	if target == "" {
		target, reason = upstream.Recommended(t.Policy, td.lines), "upstream recommendation"
	}

	planner := plan.Planner{Sys: d.Sys}
	var plans []plan.Plan
	for _, inst := range insts {
		cur, _ := td.line(inst.Line)
		tgt, found := td.line(target)
		if !found {
			tgt = upstream.Line{Name: target}
		}
		var minimum string
		if bl != nil {
			minimum = bl.Check(inst).Minimum
		}
		plans = append(plans, planner.Build(ctx, plan.Request{
			Tool: t, Inst: inst, Current: cur, Target: tgt, TargetFound: found,
			TargetReason: reason, BaselineMin: minimum, Want: want,
		}))
	}
	for _, w := range s.allWarnings() {
		fmt.Fprintln(stderr, "warning:", w)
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
	fs.BoolVar(&c.allUsers, "all-users", false, "include Node installed per user with nvm/fnm (root needed to read /home)")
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
	byTool   map[string]*toolData
	warnings []string
}

func newSession(ctx context.Context, d Deps, c common) (*session, error) {
	s := &session{ctx: ctx, d: d, up: d.Upstream, det: detect.Detector{Sys: d.Sys}, byTool: map[string]*toolData{}}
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

// collect returns the PATH install plus, for node with allUsers, every
// per-user nvm/fnm install (deduplicated by path).
func (s *session) collect(t tools.Tool, allUsers bool) []detect.Installation {
	var out []detect.Installation
	seen := map[string]bool{}
	if inst, found := s.det.Detect(s.ctx, t); found {
		out = append(out, inst)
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
