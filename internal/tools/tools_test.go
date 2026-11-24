package tools

import "testing"

func TestParsers(t *testing.T) {
	cases := []struct {
		tool, out, wantVersion, wantLine string
	}{
		{"php", "PHP 8.3.14 (cli) (built: Nov 25 2024 18:07:16) (NTS)\nCopyright (c) The PHP Group\nZend Engine v4.3.14\n", "8.3.14", "8.3"},
		{"nginx", "nginx version: nginx/1.24.0 (Ubuntu)\n", "1.24.0", "1.24"},
		{"node", "v20.11.0\n", "20.11.0", "20"},
		{"java", "openjdk version \"21.0.5\" 2024-10-15 LTS\nOpenJDK Runtime Environment Temurin-21.0.5+11 (build 21.0.5+11-LTS)\n", "21.0.5", "21"},
		{"java", "openjdk version \"25.0.5.1\" 2026-11-18 LTS\n", "25.0.5.1", "25"},
		{"java", "openjdk version \"1.8.0_392\"\nOpenJDK Runtime Environment (build 1.8.0_392-b08)\n", "8.0.392", "8"},
		{"docker", "Docker version 29.10.0, build 1a2b3c4\n", "29.10.0", "29"},
		{"pnpm", "9.15.9\n", "9.15.9", "9"},
	}
	for _, c := range cases {
		tool, ok := ByName(c.tool)
		if !ok {
			t.Fatalf("tool %q not registered", c.tool)
		}
		v, err := tool.Parse(c.out)
		if err != nil {
			t.Errorf("%s: parse error: %v", c.tool, err)
			continue
		}
		if v.String() != c.wantVersion {
			t.Errorf("%s: version = %s, want %s", c.tool, v, c.wantVersion)
		}
		if got := tool.Line(v); got != c.wantLine {
			t.Errorf("%s: line = %s, want %s", c.tool, got, c.wantLine)
		}
	}
}

func TestParserRejectsGarbage(t *testing.T) {
	php, _ := ByName("php")
	if _, err := php.Parse("bash: php: command not found"); err == nil {
		t.Fatal("want error for output without a version")
	}
}

func TestSelect(t *testing.T) {
	all, err := Select("")
	if err != nil || len(all) != len(All) {
		t.Fatalf("Select(\"\") = %d tools, %v", len(all), err)
	}
	two, err := Select("php, node")
	if err != nil || len(two) != 2 || two[0].Name != "php" || two[1].Name != "node" {
		t.Fatalf("Select(php, node) = %v, %v", two, err)
	}
	if _, err := Select("php,ruby"); err == nil {
		t.Fatal("want error for unknown tool")
	}
}
