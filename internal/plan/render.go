package plan

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// WriteJSON renders plans as JSON.
func WriteJSON(w io.Writer, plans []Plan) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(plans)
}

// WriteText renders plans for a terminal.
func WriteText(w io.Writer, plans []Plan) {
	for i, pl := range plans {
		if i > 0 {
			fmt.Fprintln(w, strings.Repeat("─", 72))
		}
		writeOne(w, pl)
	}
}

func writeOne(w io.Writer, pl Plan) {
	in := pl.Installation
	fmt.Fprintf(w, "%s %s · source %s · %s\n", in.ID(), dash(in.Version), dash(string(in.Source)), in.Path)
	c := pl.Current
	if c.Name != "" {
		sec := c.LatestSecurity
		if sec == "" && !c.SecurityFeed {
			sec = "no feed"
		}
		eol := c.EOLFrom
		if c.EOL {
			eol += " (ENDED)"
		}
		fmt.Fprintf(w, "  line %s: latest security %s · latest %s · EOL %s\n", c.Name, dash(sec), dash(c.Latest), dash(eol))
	}
	if pl.BaselineMin != "" || pl.TargetLine != "" {
		fmt.Fprintf(w, "  baseline minimum %s · target line %s (%s)\n", dash(pl.BaselineMin), dash(pl.TargetLine), dash(pl.TargetReason))
	}
	for _, n := range pl.Notes {
		fmt.Fprintf(w, "  · %s\n", n)
	}
	for i, o := range pl.Options {
		fmt.Fprintln(w)
		WriteOption(w, i+1, o)
	}
	fmt.Fprintln(w)
}

// WriteOption renders one option with its steps.
func WriteOption(w io.Writer, n int, o Option) {
	lines := "stays on line " + o.FromLine
	if o.Kind == "jump" {
		lines = "line " + o.FromLine + " → " + o.ToLine
	}
	fmt.Fprintf(w, "[%d] %-5s %s → %s  (%s)  risk: %s\n", n, strings.ToUpper(o.Kind), o.From, dash(o.To), lines, o.Risk)
	fmt.Fprintf(w, "    why:      %s\n", o.Why)
	switch {
	case o.Ready():
		fmt.Fprintf(w, "    apply:    %s\n", o.Command)
	case o.Automated:
		fmt.Fprintf(w, "    apply:    blocked (see below)\n")
	default:
		fmt.Fprintln(w, "    apply:    by hand (patchctl can't automate this one)")
	}
	if o.Downtime != "" {
		fmt.Fprintf(w, "    DOWNTIME: %s\n", o.Downtime)
	}
	if len(o.Packages) > 0 {
		fmt.Fprintln(w, "    packages:")
		for _, pk := range o.Packages {
			switch {
			case pk.Missing:
				fmt.Fprintf(w, "      %-28s NOT AVAILABLE\n", pk.Name)
			case pk.From == "" && pk.To == "":
				fmt.Fprintf(w, "      %-28s new (checked once the repository is added)\n", pk.Name)
			case pk.From == "":
				fmt.Fprintf(w, "      %-28s new → %s\n", pk.Name, pk.To)
			case pk.From == pk.To:
				fmt.Fprintf(w, "      %-28s %s (unchanged)\n", pk.Name, pk.From)
			default:
				fmt.Fprintf(w, "      %-28s %s → %s\n", pk.Name, pk.From, dash(pk.To))
			}
		}
	}
	if len(o.Steps) > 0 {
		fmt.Fprintln(w, "    steps:")
		for i, s := range o.Steps {
			fmt.Fprintf(w, "      %d. %s\n", i+1, s.Desc)
		}
	}
	if o.Rollback != "" {
		fmt.Fprintf(w, "    rollback: %s\n", o.Rollback)
	}
	list(w, "you still need to", o.Manual)
	list(w, "BLOCKED", o.Blockers)
}

func list(w io.Writer, title string, items []string) {
	if len(items) == 0 {
		return
	}
	fmt.Fprintf(w, "    %s:\n", title)
	for _, s := range items {
		fmt.Fprintf(w, "      - %s\n", s)
	}
}
