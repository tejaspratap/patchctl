package upstream

import (
	"context"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/tejaspratap/patchctl/internal/tools"
)

func mustTool(t *testing.T, name string) tools.Tool {
	t.Helper()
	tl, ok := tools.ByName(name)
	if !ok {
		t.Fatalf("no tool %s", name)
	}
	return tl
}

// detail fetches the lines for a tool and details one of them.
func detail(t *testing.T, c *Client, tool, line string) Line {
	t.Helper()
	tl := mustTool(t, tool)
	lines, err := c.Lines(context.Background(), tl)
	if err != nil {
		t.Fatal(err)
	}
	l, ok := FindLine(lines, line)
	if !ok {
		t.Fatalf("%s line %s not found in %+v", tool, line, lines)
	}
	d, err := c.Detail(context.Background(), tl, l)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestDetailPerTool(t *testing.T) {
	var hits atomic.Int32
	c := testClient(newTestServer(t, &hits))
	cases := []struct {
		tool, line             string
		latest, latestSecurity string
		feed                   bool
	}{
		// php.net knows 8.3.37 although endoflife.date still says 8.3.36.
		{"php", "8.3", "8.3.37", "8.3.37", true},
		// Node 24: newest is 24.22.3 but the newest *security* release is 24.22.2.
		{"node", "24", "24.22.3", "24.22.2", true},
		// nodejs.org knows 26.13.1 (security) ahead of endoflife.date; pre-releases ignored.
		{"node", "26", "26.13.1", "26.13.1", true},
		{"nginx", "1.30", "1.30.7", "1.30.7", true},
		{"nginx", "1.24", "1.24.0", "", true},
		// npm dist-tag latest-10 is ahead of endoflife.date; withdrawn advisory ignored.
		{"pnpm", "10", "10.34.9", "10.34.5", true},
		{"pnpm", "11", "11.29.0", "11.11.0", true},
		{"java", "25", "25.0.5.1", "25.0.5.1", true},
	}
	for _, tc := range cases {
		d := detail(t, c, tc.tool, tc.line)
		if d.Latest != tc.latest || d.LatestSecurity != tc.latestSecurity || d.SecurityFeed != tc.feed {
			t.Errorf("%s %s: got latest=%q security=%q feed=%v, want %q %q %v",
				tc.tool, tc.line, d.Latest, d.LatestSecurity, d.SecurityFeed, tc.latest, tc.latestSecurity, tc.feed)
		}
	}
}

func TestDetailDockerHasNoFeed(t *testing.T) {
	l := Line{Name: "29", Latest: "29.10.0"}
	d, err := New("t").Detail(context.Background(), mustTool(t, "docker"), l)
	if err != nil || d.SecurityFeed || d.LatestSecurity != "" || d.Latest != "29.10.0" {
		t.Fatalf("got %+v, %v", d, err)
	}
}

func TestDetailErrorKeepsEndoflifeData(t *testing.T) {
	var hits atomic.Int32
	srv := newTestServer(t, &hits)
	c := testClient(srv)
	c.PHPReleasesURL = srv.URL + "/missing"
	l := Line{Name: "8.3", Latest: "8.3.36"}
	d, err := c.Detail(context.Background(), mustTool(t, "php"), l)
	if err == nil || d != l {
		t.Fatalf("want error and unchanged line, got %+v, %v", d, err)
	}
}

func TestParseNginxAdvisories(t *testing.T) {
	got := parseNginxAdvisories(nginxAdvisories)
	want := []string{"1.28.4", "1.30.1", "1.30.7", "1.31.2", "1.31.9"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestRecommended(t *testing.T) {
	lines := []Line{
		{Name: "27", EOL: false},
		{Name: "26", LTS: true},
		{Name: "25", EOL: true},
	}
	if got := Recommended(tools.PreferLTS, lines); got != "26" {
		t.Errorf("PreferLTS = %q", got)
	}
	if got := Recommended(tools.NewestMaintained, lines); got != "27" {
		t.Errorf("NewestMaintained = %q", got)
	}
	ng := []Line{{Name: "1.31"}, {Name: "1.30"}}
	if got := Recommended(tools.EvenMinor, ng); got != "1.30" {
		t.Errorf("EvenMinor = %q", got)
	}
}
