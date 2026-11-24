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
	who := in.Tool
	if in.User != "" {
		who += " (" + in.User + ")"
	}
	fmt.Fprintf(w, "%s %s · source %s · %s\n", who, dash(in.Version), dash(string(in.Source)), in.Path)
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
		lines := "stays on line " + o.FromLine
		if o.Kind == "jump" {
			lines = "line " + o.FromLine + " → " + o.ToLine
		}
		fmt.Fprintf(w, "[%d] %-5s %s → %s  (%s)  risk: %s\n", i+1, strings.ToUpper(o.Kind), o.From, dash(o.To), lines, o.Risk)
		fmt.Fprintf(w, "    why:      %s\n", o.Why)
		if o.Command != "" {
			fmt.Fprintf(w, "    command:  %s   (automated in %s; until then run the steps below by hand)\n", o.Command, o.Available)
		} else {
			fmt.Fprintln(w, "    command:  none: this install is upgraded by hand")
		}
		if len(o.Packages) > 0 {
			fmt.Fprintln(w, "    packages:")
			for _, pk := range o.Packages {
				switch {
				case pk.Missing:
					fmt.Fprintf(w, "      %-28s NOT AVAILABLE in apt\n", pk.Name)
				case pk.From == "" && pk.To == "":
					fmt.Fprintf(w, "      %-28s new (availability known once the repo is added)\n", pk.Name)
				case pk.From == "":
					fmt.Fprintf(w, "      %-28s new → %s\n", pk.Name, pk.To)
				default:
					fmt.Fprintf(w, "      %-28s %s → %s\n", pk.Name, pk.From, dash(pk.To))
				}
			}
		}
		list(w, "steps", o.Steps, true)
		list(w, "by hand", o.Manual, len(o.Steps) == 0)
		if o.Rollback != "" {
			fmt.Fprintf(w, "    rollback: %s\n", o.Rollback)
		}
		list(w, "BLOCKED", o.Blockers, false)
	}
	fmt.Fprintln(w)
}

func list(w io.Writer, title string, items []string, numbered bool) {
	if len(items) == 0 {
		return
	}
	fmt.Fprintf(w, "    %s:\n", title)
	for i, s := range items {
		if numbered {
			fmt.Fprintf(w, "      %d. %s\n", i+1, s)
		} else {
			fmt.Fprintf(w, "      - %s\n", s)
		}
	}
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
