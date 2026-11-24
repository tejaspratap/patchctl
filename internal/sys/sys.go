// Package sys is the boundary between patchctl and the host. Everything that
// touches the OS goes through System so detection, planning and applying can
// be unit-tested against Fake.
package sys

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// System is everything patchctl needs from the machine it runs on.
type System interface {
	// Output runs a short read-only probe and returns combined stdout and
	// stderr (nginx and java print their versions to stderr).
	Output(ctx context.Context, name string, args ...string) (string, error)
	// Run runs a command that may change the host, streaming its output to
	// w. env entries are added to patchctl's own environment.
	Run(ctx context.Context, w io.Writer, env []string, name string, args ...string) error
	LookPath(name string) (string, error)
	RealPath(path string) (string, error)
	Glob(pattern string) ([]string, error)
	ModTime(path string) (time.Time, error)
	ReadFile(path string) ([]byte, error)
	// Stat returns fs.ErrNotExist when path is missing. It does not follow
	// a final symlink.
	Stat(path string) (fs.FileInfo, error)
	ReadLink(path string) (string, error)
	WriteFile(path string, data []byte, perm fs.FileMode) error
	Symlink(target, path string) error
	MkdirAll(path string, perm fs.FileMode) error
	Remove(path string) error
	Geteuid() int
}

// Host is the real System.
type Host struct {
	// Timeout bounds every Output probe. Zero means 2 minutes (package
	// managers may refresh metadata on a slow mirror).
	Timeout time.Duration
}

// probeEnv keeps probes side-effect free: a version probe must never
// download anything (corepack fetches pnpm on first use) or prompt, and
// LC_ALL=C keeps package-manager output in parseable English.
var probeEnv = []string{"COREPACK_ENABLE_NETWORK=0", "COREPACK_ENABLE_DOWNLOAD_PROMPT=0", "LC_ALL=C"}

func (h Host) Output(ctx context.Context, name string, args ...string) (string, error) {
	timeout := h.Timeout
	if timeout == 0 {
		timeout = 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- commands are built by patchctl, never from user text
	cmd.Env = append(os.Environ(), probeEnv...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return string(out), nil
}

func (Host) Run(ctx context.Context, w io.Writer, env []string, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- commands are built by patchctl, never from user text
	cmd.Env = append(append(os.Environ(), "LC_ALL=C", "COREPACK_ENABLE_DOWNLOAD_PROMPT=0"), env...)
	cmd.Stdout, cmd.Stderr, cmd.Stdin = w, w, nil
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return nil
}

func (Host) LookPath(name string) (string, error)  { return exec.LookPath(name) }
func (Host) RealPath(path string) (string, error)  { return filepath.EvalSymlinks(path) }
func (Host) Glob(pattern string) ([]string, error) { return filepath.Glob(pattern) }
func (Host) ReadLink(path string) (string, error)  { return os.Readlink(path) }
func (Host) Symlink(target, path string) error     { return os.Symlink(target, path) }
func (Host) Remove(path string) error              { return os.Remove(path) }
func (Host) Geteuid() int                          { return os.Geteuid() }
func (Host) Stat(path string) (fs.FileInfo, error) { return os.Lstat(path) }

func (Host) MkdirAll(path string, perm fs.FileMode) error { return os.MkdirAll(path, perm) }

func (Host) ReadFile(path string) ([]byte, error) {
	return os.ReadFile(path) // #nosec G304 -- reads well-known config paths or a path the operator passed
}

// WriteFile replaces path atomically (temp file + rename in the same dir).
func (Host) WriteFile(path string, data []byte, perm fs.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".patchctl-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func (Host) ModTime(path string) (time.Time, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return time.Time{}, err
	}
	return fi.ModTime(), nil
}

// Exists reports whether path exists (without following a final symlink).
func Exists(s System, path string) bool {
	_, err := s.Stat(path)
	return err == nil
}
