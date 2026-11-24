package sys

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// FakeResult is the canned output of one command.
type FakeResult struct {
	Out string
	Err error
}

// Fake is an in-memory System for tests. Unknown probes (Output) fail
// loudly; Run succeeds unless RunResults says otherwise, and every Run is
// recorded in Ran so tests can assert what would have been executed.
type Fake struct {
	Cmds       map[string]FakeResult // Output: "name arg1 arg2" -> result
	RunResults map[string]FakeResult // Run: "name arg1 arg2" -> result (default: success)
	OnRun      func(key string)      // called after each Run, to simulate side effects
	Ran        []string              // Run calls, in order
	Paths      map[string]string     // LookPath: binary name -> path
	Links      map[string]string     // RealPath: path -> resolved path
	Symlinks   map[string]string     // ReadLink/Stat: symlink path -> target
	Globs      map[string][]string   // Glob: pattern -> matches (else matched against Files, Symlinks, Dirs)
	Mtimes     map[string]time.Time  // ModTime: path -> time
	Files      map[string]string     // ReadFile/WriteFile: path -> contents
	Dirs       map[string]bool       // MkdirAll/Stat
	Euid       int
}

func key(name string, args []string) string {
	return strings.TrimSpace(name + " " + strings.Join(args, " "))
}

func (f *Fake) Output(_ context.Context, name string, args ...string) (string, error) {
	k := key(name, args)
	r, ok := f.Cmds[k]
	if !ok {
		return "", fmt.Errorf("fake: unexpected command %q", k)
	}
	return r.Out, r.Err
}

func (f *Fake) Run(_ context.Context, w io.Writer, _ []string, name string, args ...string) error {
	k := key(name, args)
	f.Ran = append(f.Ran, k)
	r := f.RunResults[k]
	if r.Out != "" {
		_, _ = io.WriteString(w, r.Out)
	}
	if f.OnRun != nil {
		f.OnRun(k)
	}
	return r.Err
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

func (f *Fake) Glob(pattern string) ([]string, error) {
	if m, ok := f.Globs[pattern]; ok {
		return m, nil
	}
	var out []string
	for _, set := range []map[string]string{f.Files, f.Symlinks} {
		for p := range set {
			if ok, _ := filepath.Match(pattern, p); ok {
				out = append(out, p)
			}
		}
	}
	for p := range f.Dirs {
		if ok, _ := filepath.Match(pattern, p); ok {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out, nil
}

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

func (f *Fake) ReadLink(path string) (string, error) {
	if t, ok := f.Symlinks[path]; ok {
		return t, nil
	}
	return "", os.ErrNotExist
}

func (f *Fake) Stat(path string) (fs.FileInfo, error) {
	switch {
	case hasKey(f.Files, path):
		return fakeInfo{name: filepath.Base(path), mode: 0o644, size: int64(len(f.Files[path]))}, nil
	case hasKey(f.Symlinks, path):
		return fakeInfo{name: filepath.Base(path), mode: fs.ModeSymlink | 0o777}, nil
	case f.Dirs[path]:
		return fakeInfo{name: filepath.Base(path), mode: fs.ModeDir | 0o755}, nil
	}
	return nil, os.ErrNotExist
}

func (f *Fake) WriteFile(path string, data []byte, _ fs.FileMode) error {
	if f.Files == nil {
		f.Files = map[string]string{}
	}
	f.Files[path] = string(data)
	return nil
}

func (f *Fake) Symlink(target, path string) error {
	if f.Symlinks == nil {
		f.Symlinks = map[string]string{}
	}
	if _, ok := f.Symlinks[path]; ok {
		return os.ErrExist
	}
	f.Symlinks[path] = target
	return nil
}

func (f *Fake) MkdirAll(path string, _ fs.FileMode) error {
	if f.Dirs == nil {
		f.Dirs = map[string]bool{}
	}
	f.Dirs[path] = true
	return nil
}

func (f *Fake) Remove(path string) error {
	switch {
	case hasKey(f.Files, path):
		delete(f.Files, path)
	case hasKey(f.Symlinks, path):
		delete(f.Symlinks, path)
	case f.Dirs[path]:
		delete(f.Dirs, path)
	default:
		return os.ErrNotExist
	}
	return nil
}

func (f *Fake) Geteuid() int { return f.Euid }

func hasKey(m map[string]string, k string) bool {
	_, ok := m[k]
	return ok
}

type fakeInfo struct {
	name string
	mode fs.FileMode
	size int64
}

func (i fakeInfo) Name() string       { return i.name }
func (i fakeInfo) Size() int64        { return i.size }
func (i fakeInfo) Mode() fs.FileMode  { return i.mode }
func (i fakeInfo) ModTime() time.Time { return time.Time{} }
func (i fakeInfo) IsDir() bool        { return i.mode.IsDir() }
func (i fakeInfo) Sys() any           { return nil }
