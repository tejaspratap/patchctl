package upstream

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// nodeRelease is one entry of https://nodejs.org/dist/index.json.
type nodeRelease struct {
	Version  string `json:"version"`
	Security bool   `json:"security"`
}

func (c *Client) nodeIndex(ctx context.Context) ([]nodeRelease, error) {
	var rels []nodeRelease
	err := c.getJSON(ctx, c.NodeIndexURL, nil, &rels)
	return rels, err
}

// phpReleases returns version -> tags for one PHP line from php.net. An
// unknown line yields an empty map, not an error.
func (c *Client) phpReleases(ctx context.Context, line string) (map[string][]string, error) {
	u := c.PHPReleasesURL + "?json&version=" + url.QueryEscape(line) + "&max=100"
	var raw map[string]json.RawMessage
	if err := c.getJSON(ctx, u, nil, &raw); err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for v, msg := range raw {
		var rel struct {
			Tags []string `json:"tags"`
		}
		if json.Unmarshal(msg, &rel) != nil { // e.g. {"error":"Unknown version"}
			continue
		}
		out[v] = rel.Tags
	}
	return out, nil
}

var (
	nginxNotVulnerable = regexp.MustCompile(`Not vulnerable:\s*([^<]+)`)
	nginxFixedVersion  = regexp.MustCompile(`(\d+\.\d+\.\d+)\+`)
)

// nginxFixedVersions returns every "X+" version listed under "Not vulnerable"
// on nginx.org's security advisories page: each is the first release of its
// line that fixes an advisory.
func (c *Client) nginxFixedVersions(ctx context.Context) ([]string, error) {
	body, err := c.fetch(ctx, c.NginxAdvisoriesURL, nil)
	if err != nil {
		return nil, err
	}
	return parseNginxAdvisories(string(body)), nil
}

func parseNginxAdvisories(html string) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range nginxNotVulnerable.FindAllStringSubmatch(html, -1) {
		for _, v := range nginxFixedVersion.FindAllStringSubmatch(m[1], -1) {
			if !seen[v[1]] {
				seen[v[1]] = true
				out = append(out, v[1])
			}
		}
	}
	slices.Sort(out)
	return out
}

// npmDistTags returns an npm package's dist-tags (pnpm publishes latest-<major>).
func (c *Client) npmDistTags(ctx context.Context, pkg string) (map[string]string, error) {
	var tags map[string]string
	err := c.getJSON(ctx, c.NPMRegistry+"/-/package/"+url.PathEscape(pkg)+"/dist-tags", nil, &tags)
	return tags, err
}

// ghPatchedVersions returns first_patched_version of every reviewed, not
// withdrawn GitHub advisory affecting pkg in the given ecosystem.
func (c *Client) ghPatchedVersions(ctx context.Context, ecosystem, pkg string) ([]string, error) {
	u := c.GitHubAPI + "/advisories?type=reviewed&per_page=100&ecosystem=" + url.QueryEscape(ecosystem) +
		"&affects=" + url.QueryEscape(pkg)
	hdr := http.Header{"Accept": {"application/vnd.github+json"}}
	if c.GitHubToken != "" {
		hdr.Set("Authorization", "Bearer "+c.GitHubToken)
	}
	var advs []struct {
		WithdrawnAt     *string `json:"withdrawn_at"`
		Vulnerabilities []struct {
			Package struct {
				Ecosystem string `json:"ecosystem"`
				Name      string `json:"name"`
			} `json:"package"`
			FirstPatched *string `json:"first_patched_version"`
		} `json:"vulnerabilities"`
	}
	if err := c.getJSON(ctx, u, hdr, &advs); err != nil {
		return nil, err
	}
	var out []string
	for _, a := range advs {
		if a.WithdrawnAt != nil {
			continue
		}
		for _, v := range a.Vulnerabilities {
			if strings.EqualFold(v.Package.Name, pkg) && v.FirstPatched != nil && *v.FirstPatched != "" {
				out = append(out, *v.FirstPatched)
			}
		}
	}
	return out, nil
}
