// Package upstream fetches release data: release lines, EOL dates and LTS
// flags from endoflife.date, and the latest and latest-security release of a
// line from each tool's official source (see catalog.go).
package upstream

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

const (
	DefaultEOLBase           = "https://endoflife.date"
	DefaultNodeIndex         = "https://nodejs.org/dist/index.json"
	DefaultPHPReleases       = "https://www.php.net/releases/index.php"
	DefaultNginxAdvisories   = "https://nginx.org/en/security_advisories.html"
	DefaultNPMRegistry       = "https://registry.npmjs.org"
	DefaultGitHubAPI         = "https://api.github.com"
	maxBody                  = 32 << 20
	defaultHTTPClientTimeout = 15 * time.Second
)

// Latest is the newest patch release of a line, as endoflife.date reports it.
type Latest struct {
	Version string `json:"name"`
	Date    string `json:"date"`
}

// Release is one endoflife.date release line (e.g. PHP "8.3", Node "26").
type Release struct {
	Line       string `json:"name"`
	IsLTS      bool   `json:"isLts"`
	IsEOL      bool   `json:"isEol"`
	EOLFrom    string `json:"eolFrom"`
	Maintained bool   `json:"isMaintained"`
	Latest     Latest `json:"latest"`
}

// Client talks to the upstream APIs. Safe for sequential use only.
type Client struct {
	HTTP               *http.Client
	UserAgent          string
	EOLBase            string
	NodeIndexURL       string
	PHPReleasesURL     string
	NginxAdvisoriesURL string
	NPMRegistry        string
	GitHubAPI          string
	GitHubToken        string // optional; raises the GitHub API rate limit
	Cache              *Cache // nil disables caching
	Offline            bool   // serve from cache only, never touch the network
	StaleURLs          []string
}

func New(userAgent string) *Client {
	return &Client{
		HTTP:               &http.Client{Timeout: defaultHTTPClientTimeout},
		UserAgent:          userAgent,
		EOLBase:            DefaultEOLBase,
		NodeIndexURL:       DefaultNodeIndex,
		PHPReleasesURL:     DefaultPHPReleases,
		NginxAdvisoriesURL: DefaultNginxAdvisories,
		NPMRegistry:        DefaultNPMRegistry,
		GitHubAPI:          DefaultGitHubAPI,
	}
}

// Releases returns a product's release lines from endoflife.date, newest first.
func (c *Client) Releases(ctx context.Context, product string) ([]Release, error) {
	var resp struct {
		Result struct {
			Releases []Release `json:"releases"`
		} `json:"result"`
	}
	u := c.EOLBase + "/api/v1/products/" + url.PathEscape(product) + "/"
	if err := c.getJSON(ctx, u, nil, &resp); err != nil {
		return nil, err
	}
	if len(resp.Result.Releases) == 0 {
		return nil, fmt.Errorf("endoflife.date returned no releases for %s", product)
	}
	return resp.Result.Releases, nil
}

// FetchRaw downloads u through the cache. Used for the team baseline file.
func (c *Client) FetchRaw(ctx context.Context, u string) ([]byte, error) {
	return c.fetch(ctx, u, nil)
}

func (c *Client) getJSON(ctx context.Context, u string, hdr http.Header, v any) error {
	body, err := c.fetch(ctx, u, hdr)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(body, v); err != nil {
		return fmt.Errorf("decode %s: %w", u, err)
	}
	return nil
}

func (c *Client) fetch(ctx context.Context, u string, hdr http.Header) ([]byte, error) {
	if c.Cache != nil {
		if b, ok := c.Cache.Get(u, c.Offline); ok {
			return b, nil
		}
	}
	if c.Offline {
		return nil, fmt.Errorf("offline and no cached copy of %s", u)
	}
	b, err := c.download(ctx, u, hdr)
	if err != nil {
		if c.Cache != nil {
			if b, ok := c.Cache.Get(u, true); ok {
				c.StaleURLs = append(c.StaleURLs, u)
				return b, nil
			}
		}
		return nil, err
	}
	if c.Cache != nil {
		_ = c.Cache.Put(u, b) // a cache write failure must not fail the report
	}
	return b, nil
}

func (c *Client) download(ctx context.Context, u string, hdr http.Header) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", c.UserAgent)
	req.Header.Set("Accept", "application/json")
	for k, vs := range hdr {
		for _, v := range vs {
			req.Header.Set(k, v)
		}
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", u, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: HTTP %d", u, resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxBody))
}
