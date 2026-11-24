package cli

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// lockHost takes an exclusive, non-blocking lock so two patchctl runs (or
// a cron job and a person) never change packages at the same time.
func lockHost() (func(), error) {
	path := "/run/patchctl.lock"
	if _, err := os.Stat("/run"); err != nil {
		path = filepath.Join(os.TempDir(), "patchctl.lock")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600) // #nosec G304 -- fixed path
	if err != nil {
		return nil, err
	}
	fd := int(f.Fd()) // #nosec G115 -- file descriptors fit in an int
	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, errors.New("another patchctl run is changing this host (" + path + " is locked)")
	}
	return func() {
		_ = syscall.Flock(fd, syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}
