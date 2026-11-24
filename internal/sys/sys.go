// Package sys is the boundary between patchctl and the host. Everything that
// touches the OS goes through System so detection logic can be unit-tested.
package sys

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// System is everything patchctl needs from the machine it runs on.
type System interface {
	// Output runs a command and returns combined stdout and stderr
	// (nginx and java print their versions to stderr).
	Output(ctx context.Context, name string, args ...string) (string, error)
	LookPath(name string) (string, error)
	RealPath(path string) (string, error)
	Glob(pattern string) ([]string, error)
	ModTime(path string) (time.Time, error)
	ReadFile(path string) ([]byte, error)
}

// Host is the real System.
type Host struct {
	// Timeout bounds every command. Zero means 10 seconds.
	Timeout time.Duration
}

func (h Host) Output(ctx context.Context, name string, args ...string) (string, error) {
	timeout := h.Timeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- binaries come from the fixed tool registry
	// A version probe must never download anything (corepack fetches pnpm on
	// first use) or prompt. LC_ALL=C keeps apt output in parseable English.
	cmd.Env = append(os.Environ(),
		"COREPACK_ENABLE_NETWORK=0",
		"COREPACK_ENABLE_DOWNLOAD_PROMPT=0",
		"LC_ALL=C",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return string(out), nil
}

func (Host) LookPath(name string) (string, error)  { return exec.LookPath(name) }
func (Host) RealPath(path string) (string, error)  { return filepath.EvalSymlinks(path) }
func (Host) Glob(pattern string) ([]string, error) { return filepath.Glob(pattern) }

func (Host) ReadFile(path string) ([]byte, error) {
	return os.ReadFile(path) // #nosec G304 -- reads well-known config paths or a path the operator passed
}

func (Host) ModTime(path string) (time.Time, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return time.Time{}, err
	}
	return fi.ModTime(), nil
}
