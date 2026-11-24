package upstream

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"time"
)

// Cache stores raw HTTP response bodies on disk, keyed by URL.
type Cache struct {
	Dir string
	TTL time.Duration
}

func NewCache(dir string, ttl time.Duration) *Cache { return &Cache{Dir: dir, TTL: ttl} }

// DefaultCacheDir is /var/cache/patchctl for root, else the user cache dir.
func DefaultCacheDir() (string, error) {
	if os.Geteuid() == 0 {
		return "/var/cache/patchctl", nil
	}
	d, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, "patchctl"), nil
}

func (c *Cache) path(u string) string {
	h := sha256.Sum256([]byte(u))
	return filepath.Join(c.Dir, hex.EncodeToString(h[:])+".json")
}

// Get returns the cached body. Entries older than TTL miss unless allowStale.
func (c *Cache) Get(u string, allowStale bool) ([]byte, bool) {
	p := c.path(u)
	fi, err := os.Stat(p)
	if err != nil {
		return nil, false
	}
	if !allowStale && time.Since(fi.ModTime()) > c.TTL {
		return nil, false
	}
	b, err := os.ReadFile(p) // #nosec G304 -- name is a sha256 hex digest inside the cache dir
	if err != nil {
		return nil, false
	}
	return b, true
}

// Put writes atomically (temp file + rename) so a crash never leaves a torn entry.
func (c *Cache) Put(u string, body []byte) error {
	if err := os.MkdirAll(c.Dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(c.Dir, ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	if _, err := tmp.Write(body); err != nil {
		_ = tmp.Close() // the write error is the one worth reporting
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), c.path(u))
}
