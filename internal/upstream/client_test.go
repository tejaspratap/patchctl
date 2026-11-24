package upstream

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

const eolPHP = `{"schema_version":"1.2.0","result":{"name":"php","releases":[
 {"name":"8.4","isLts":false,"isEol":false,"eolFrom":"2028-12-31","isMaintained":true,"latest":{"name":"8.4.28","date":"2026-11-19"}},
 {"name":"8.3","isLts":false,"isEol":false,"eolFrom":"2027-12-31","isMaintained":true,"latest":{"name":"8.3.36","date":"2026-10-20"}},
 {"name":"8.1","isLts":false,"isEol":true,"eolFrom":"2025-12-31","isMaintained":false,"latest":{"name":"8.1.34","date":"2025-12-18"}}]}}`

const eolNode = `{"result":{"releases":[
 {"name":"26","isLts":true,"isEol":false,"eolFrom":"2029-04-30","latest":{"name":"26.13.0"}},
 {"name":"25","isLts":false,"isEol":true,"eolFrom":"2026-06-01","latest":{"name":"25.9.0"}},
 {"name":"24","isLts":true,"isEol":false,"eolFrom":"2028-04-30","latest":{"name":"24.22.3"}}]}}`

const eolNginx = `{"result":{"releases":[
 {"name":"1.31","isLts":false,"isEol":false,"latest":{"name":"1.31.9"}},
 {"name":"1.30","isLts":false,"isEol":false,"latest":{"name":"1.30.7"}},
 {"name":"1.24","isLts":false,"isEol":true,"eolFrom":"2024-04-23","latest":{"name":"1.24.0"}}]}}`

const eolPnpm = `{"result":{"releases":[
 {"name":"11","isEol":false,"eolFrom":"2027-04-30","latest":{"name":"11.29.0"}},
 {"name":"10","isEol":false,"eolFrom":"2027-04-30","latest":{"name":"10.34.8"}}]}}`

const eolTemurin = `{"result":{"releases":[
 {"name":"25","isLts":true,"isEol":false,"eolFrom":"2031-09-30","latest":{"name":"25.0.5.1+2"}}]}}`

const nodeIndex = `[
 {"version":"v27.0.0-alpha.0.1.1","lts":false,"security":false},
 {"version":"v26.13.1","lts":"Lithium","security":true},
 {"version":"v26.13.0","lts":"Lithium","security":false},
 {"version":"v24.22.3","lts":"Krypton","security":false},
 {"version":"v24.22.2","lts":"Krypton","security":true},
 {"version":"v2.0.0","lts":false,"security":true}]`

const phpReleases83 = `{"8.3.37":{"tags":["security"]},"8.3.36":{"tags":[]},"8.3.35":{"tags":["security"]}}`

const nginxAdvisories = `<ul>
<li><p>Memory corruption in HTTP/2 flow control<br>Severity: <b>major</b><br>Not vulnerable: 1.31.9+, 1.30.7+<br>Vulnerable: 1.9.5-1.31.8</p></li>
<li><p>Older issue<br>Not vulnerable: 1.31.2+, 1.30.1+, 1.28.4+<br>Vulnerable: 1.1.0-1.31.1</p></li>
</ul>`

const npmPnpmTags = `{"latest":"11.29.0","latest-10":"10.34.9","latest-11":"11.29.0","next-11":"11.30.0-beta.1"}`

const ghPnpm = `[
 {"ghsa_id":"GHSA-1","withdrawn_at":null,"vulnerabilities":[
   {"package":{"ecosystem":"npm","name":"pnpm"},"first_patched_version":"10.34.5"},
   {"package":{"ecosystem":"npm","name":"pnpm"},"first_patched_version":"11.11.0"}]},
 {"ghsa_id":"GHSA-2","withdrawn_at":"2026-01-01T00:00:00Z","vulnerabilities":[
   {"package":{"ecosystem":"npm","name":"pnpm"},"first_patched_version":"10.99.0"}]},
 {"ghsa_id":"GHSA-3","withdrawn_at":null,"vulnerabilities":[
   {"package":{"ecosystem":"npm","name":"pnpm"},"first_patched_version":null}]}]`

func newTestServer(t *testing.T, hits *atomic.Int32) *httptest.Server {
	t.Helper()
	serve := func(body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			_, _ = w.Write([]byte(body))
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/products/php/", serve(eolPHP))
	mux.HandleFunc("/api/v1/products/nodejs/", serve(eolNode))
	mux.HandleFunc("/api/v1/products/nginx/", serve(eolNginx))
	mux.HandleFunc("/api/v1/products/pnpm/", serve(eolPnpm))
	mux.HandleFunc("/api/v1/products/eclipse-temurin/", serve(eolTemurin))
	mux.HandleFunc("/dist/index.json", serve(nodeIndex))
	mux.HandleFunc("/en/security_advisories.html", serve(nginxAdvisories))
	mux.HandleFunc("/-/package/pnpm/dist-tags", serve(npmPnpmTags))
	mux.HandleFunc("/advisories", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("affects") != "pnpm" || r.URL.Query().Get("ecosystem") != "npm" {
			http.Error(w, "bad query", http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(ghPnpm))
	})
	mux.HandleFunc("/releases/index.php", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("version") != "8.3" {
			_, _ = w.Write([]byte(`{"error":"Unknown version"}`))
			return
		}
		_, _ = w.Write([]byte(phpReleases83))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func testClient(srv *httptest.Server) *Client {
	c := New("patchctl-test")
	c.EOLBase = srv.URL
	c.NodeIndexURL = srv.URL + "/dist/index.json"
	c.PHPReleasesURL = srv.URL + "/releases/index.php"
	c.NginxAdvisoriesURL = srv.URL + "/en/security_advisories.html"
	c.NPMRegistry = srv.URL
	c.GitHubAPI = srv.URL
	return c
}

func TestReleases(t *testing.T) {
	var hits atomic.Int32
	c := testClient(newTestServer(t, &hits))
	rels, err := c.Releases(context.Background(), "php")
	if err != nil {
		t.Fatal(err)
	}
	if len(rels) != 3 || rels[0].Line != "8.4" || rels[0].Latest.Version != "8.4.28" || !rels[2].IsEOL || rels[2].EOLFrom != "2025-12-31" {
		t.Fatalf("got %+v", rels)
	}
	if _, err := c.Releases(context.Background(), "nope"); err == nil {
		t.Fatal("want error for 404 product")
	}
}

func TestClientCachesAndFallsBackToStale(t *testing.T) {
	var hits atomic.Int32
	srv := newTestServer(t, &hits)
	c := testClient(srv)
	c.Cache = NewCache(t.TempDir(), time.Hour)
	ctx := context.Background()

	for range 3 {
		if _, err := c.Releases(ctx, "php"); err != nil {
			t.Fatal(err)
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("want 1 network hit with cache, got %d", hits.Load())
	}

	c.Cache.TTL = 0 // everything is now stale
	srv.Close()     // and the network is gone
	if _, err := c.Releases(ctx, "php"); err != nil {
		t.Fatalf("want stale fallback, got %v", err)
	}
	if len(c.StaleURLs) != 1 {
		t.Fatalf("stale use must be recorded, got %v", c.StaleURLs)
	}
}

func TestOfflineNeverCallsNetwork(t *testing.T) {
	var hits atomic.Int32
	c := testClient(newTestServer(t, &hits))
	c.Cache = NewCache(t.TempDir(), time.Hour)
	c.Offline = true
	if _, err := c.Releases(context.Background(), "php"); err == nil {
		t.Fatal("offline with empty cache must fail")
	}
	if hits.Load() != 0 {
		t.Fatal("offline mode called the network")
	}
}
