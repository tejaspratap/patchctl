// Package apply executes a plan option on the host, with a journal of every
// step and automatic rollback: if a step fails, every step already run is
// undone in reverse order. The journal also lets `patchctl rollback` undo a
// change that succeeded but turned out to be bad.
package apply

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/tejaspratap/patchctl/internal/pkgmgr"
	"github.com/tejaspratap/patchctl/internal/plan"
	"github.com/tejaspratap/patchctl/internal/sys"
)

// Status of a run.
type Status string

const (
	Running        Status = "running"
	Succeeded      Status = "succeeded"
	Failed         Status = "failed"          // failed before changing anything
	RolledBack     Status = "rolled-back"     // failed (or was rolled back on request) and everything was undone
	RollbackFailed Status = "rollback-failed" // undo did not complete: needs a human
)

// UndoOp reverses one change. Ops run in reverse order; Last ops run after
// all others (package-list refreshes, service reloads).
type UndoOp struct {
	Kind    string   `json:"kind"` // restore | cmd | file | service | alternative | remove
	Desc    string   `json:"desc"`
	Cmd     []string `json:"cmd,omitempty"`
	Env     []string `json:"env,omitempty"`
	Path    string   `json:"path,omitempty"`
	Backup  string   `json:"backup,omitempty"`
	Existed bool     `json:"existed,omitempty"`
	Mode    uint32   `json:"mode,omitempty"`
	Service string   `json:"service,omitempty"`
	Action  string   `json:"action,omitempty"`
	Name    string   `json:"name,omitempty"`
	Value   string   `json:"value,omitempty"`
	Pkgs    []string `json:"packages,omitempty"`
	Last    bool     `json:"last,omitempty"`
}

// Journal records one apply run.
type Journal struct {
	ID             string            `json:"id"`
	Host           string            `json:"host,omitempty"`
	Install        string            `json:"install"` // php@8.5
	Tool           string            `json:"tool"`
	Kind           string            `json:"kind"`
	From           string            `json:"from"`
	To             string            `json:"to"`
	Started        time.Time         `json:"started"`
	Finished       time.Time         `json:"finished,omitzero"`
	Status         Status            `json:"status"`
	Error          string            `json:"error,omitempty"`
	RollbackError  string            `json:"rollback_error,omitempty"`
	ProbePath      string            `json:"probe_path"`
	ProbeArgs      []string          `json:"probe_args,omitempty"`
	Steps          []plan.Step       `json:"steps"`
	Snapshot       *pkgmgr.Snapshot  `json:"snapshot,omitempty"`
	Undo           []UndoOp          `json:"undo,omitempty"`
	After          []pkgmgr.Pkg      `json:"after,omitempty"` // package versions the run left installed
	ServicesBefore map[string]bool   `json:"services_before,omitempty"`
	AltBefore      map[string]string `json:"alternatives_before,omitempty"` // value before anything changed
}

// DefaultDir holds runs, saved packages and file backups.
const DefaultDir = "/var/lib/patchctl"

func runsDir(base string) string         { return filepath.Join(base, "runs") }
func runDir(base, id string) string      { return filepath.Join(runsDir(base), id) }
func journalPath(base, id string) string { return filepath.Join(runDir(base, id), "state.json") }

func newID(now time.Time, install string) string {
	return now.UTC().Format("20060102-150405") + "-" + strings.NewReplacer("@", "-", "/", "-", ".", "").Replace(install)
}

func save(s sys.System, base string, j *Journal) error {
	b, err := json.MarshalIndent(j, "", "  ")
	if err != nil {
		return err
	}
	return s.WriteFile(journalPath(base, j.ID), append(b, '\n'), 0o600)
}

// Load reads one run's journal.
func Load(s sys.System, base, id string) (*Journal, error) {
	b, err := s.ReadFile(journalPath(base, id))
	if err != nil {
		return nil, fmt.Errorf("no run %q: %w", id, err)
	}
	var j Journal
	if err := json.Unmarshal(b, &j); err != nil {
		return nil, fmt.Errorf("run %s: %w", id, err)
	}
	return &j, nil
}

// History lists runs, newest first.
func History(s sys.System, base string) []*Journal {
	paths, _ := s.Glob(filepath.Join(runsDir(base), "*", "state.json"))
	var out []*Journal
	for _, p := range paths {
		if j, err := Load(s, base, filepath.Base(filepath.Dir(p))); err == nil {
			out = append(out, j)
		}
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Started.After(out[b].Started) })
	return out
}
