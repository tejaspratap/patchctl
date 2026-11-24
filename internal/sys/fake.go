package sys

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// FakeResult is the canned output of one command.
type FakeResult struct {
	Out string
	Err error
}

// Fake is an in-memory System for tests. Unknown commands fail loudly.
type Fake struct {
	Cmds   map[string]FakeResult // key: "name arg1 arg2"
	Paths  map[string]string     // LookPath: binary name -> path
	Links  map[string]string     // RealPath: path -> resolved path
	Globs  map[string][]string   // Glob: pattern -> matches
	Mtimes map[string]time.Time  // ModTime: path -> time
	Files  map[string]string     // ReadFile: path -> contents
}

func (f *Fake) Output(_ context.Context, name string, args ...string) (string, error) {
	key := strings.TrimSpace(name + " " + strings.Join(args, " "))
	r, ok := f.Cmds[key]
	if !ok {
		return "", fmt.Errorf("fake: unexpected command %q", key)
	}
	return r.Out, r.Err
}

func (f *Fake) LookPath(name string) (string, error) {
	if p, ok := f.Paths[name]; ok {
		return p, nil
	}
	return "", exec.ErrNotFound
}

func (f *Fake) RealPath(path string) (string, error) {
	if t, ok := f.Links[path]; ok {
		return t, nil
	}
	return path, nil
}

func (f *Fake) Glob(pattern string) ([]string, error) { return f.Globs[pattern], nil }

func (f *Fake) ModTime(path string) (time.Time, error) {
	if t, ok := f.Mtimes[path]; ok {
		return t, nil
	}
	return time.Time{}, os.ErrNotExist
}

func (f *Fake) ReadFile(path string) ([]byte, error) {
	if c, ok := f.Files[path]; ok {
		return []byte(c), nil
	}
	return nil, os.ErrNotExist
}
