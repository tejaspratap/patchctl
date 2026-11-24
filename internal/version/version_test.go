package version

import (
	"slices"
	"testing"
)

func TestParse(t *testing.T) {
	cases := []struct {
		in      string
		want    []int
		wantErr bool
	}{
		{"8.3.14", []int{8, 3, 14}, false},
		{"v20.11.0", []int{20, 11, 0}, false},
		{"25.0.5.1+2", []int{25, 0, 5, 1}, false},
		{"27.0.0-alpha.0", []int{27, 0, 0}, false},
		{" 1.30.7\n", []int{1, 30, 7}, false},
		{"17", []int{17}, false},
		{"", nil, true},
		{"abc", nil, true},
		{"8.x.1", nil, true},
	}
	for _, c := range cases {
		got, err := Parse(c.in)
		if c.wantErr {
			if err == nil {
				t.Errorf("Parse(%q) = %v, want error", c.in, got.Parts)
			}
			continue
		}
		if err != nil {
			t.Errorf("Parse(%q) unexpected error: %v", c.in, err)
			continue
		}
		if !slices.Equal(got.Parts, c.want) {
			t.Errorf("Parse(%q) = %v, want %v", c.in, got.Parts, c.want)
		}
	}
}

func TestCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"8.3.14", "8.3.9", 1},
		{"8.3", "8.3.0", 0},
		{"20.11.0", "20.18.1", -1},
		{"25.0.5", "25.0.5.1", -1},
		{"1.30.7", "1.30.7", 0},
	}
	for _, c := range cases {
		if got := Compare(MustParse(c.a), MustParse(c.b)); got != c.want {
			t.Errorf("Compare(%s, %s) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestPrefixAndString(t *testing.T) {
	v := MustParse("v8.3.14")
	if got := v.Prefix(2); got != "8.3" {
		t.Errorf("Prefix(2) = %q, want 8.3", got)
	}
	if got := v.Prefix(1); got != "8" {
		t.Errorf("Prefix(1) = %q, want 8", got)
	}
	if got := v.Prefix(9); got != "8.3.14" {
		t.Errorf("Prefix(9) = %q, want 8.3.14", got)
	}
	if got := v.String(); got != "8.3.14" {
		t.Errorf("String() = %q, want 8.3.14", got)
	}
}
