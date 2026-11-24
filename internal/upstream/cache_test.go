package upstream

import (
	"os"
	"testing"
	"time"
)

func TestCacheRoundTripAndTTL(t *testing.T) {
	c := NewCache(t.TempDir(), time.Hour)
	const u = "https://example.test/a"
	if _, ok := c.Get(u, false); ok {
		t.Fatal("empty cache must miss")
	}
	if err := c.Put(u, []byte(`{"x":1}`)); err != nil {
		t.Fatal(err)
	}
	if b, ok := c.Get(u, false); !ok || string(b) != `{"x":1}` {
		t.Fatalf("fresh get = %q, %v", b, ok)
	}

	old := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(c.path(u), old, old); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.Get(u, false); ok {
		t.Fatal("expired entry must miss when stale is not allowed")
	}
	if _, ok := c.Get(u, true); !ok {
		t.Fatal("expired entry must hit when stale is allowed")
	}
}
