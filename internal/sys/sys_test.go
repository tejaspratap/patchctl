package sys

import (
	"context"
	"strings"
	"testing"
)

func TestHostOutputCombinesStreams(t *testing.T) {
	out, err := Host{}.Output(context.Background(), "sh", "-c", "echo out; echo err >&2")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "out") || !strings.Contains(out, "err") {
		t.Fatalf("want stdout and stderr, got %q", out)
	}
}

func TestHostOutputReportsFailure(t *testing.T) {
	if _, err := (Host{}).Output(context.Background(), "sh", "-c", "exit 3"); err == nil {
		t.Fatal("want error for non-zero exit")
	}
}

func TestFakeRejectsUnexpectedCommands(t *testing.T) {
	f := &Fake{Cmds: map[string]FakeResult{"php -v": {Out: "PHP 8.3.14"}}}
	if out, err := f.Output(context.Background(), "php", "-v"); err != nil || out != "PHP 8.3.14" {
		t.Fatalf("got %q, %v", out, err)
	}
	if _, err := f.Output(context.Background(), "rm", "-rf", "/"); err == nil {
		t.Fatal("fake must reject commands it was not told about")
	}
}

func TestFakeLookPathAndRealPath(t *testing.T) {
	f := &Fake{
		Paths: map[string]string{"php": "/usr/bin/php"},
		Links: map[string]string{"/usr/bin/php": "/usr/bin/php8.3"},
	}
	if _, err := f.LookPath("nginx"); err == nil {
		t.Fatal("want not-found for unknown binary")
	}
	p, _ := f.LookPath("php")
	if real, _ := f.RealPath(p); real != "/usr/bin/php8.3" {
		t.Fatalf("RealPath = %q", real)
	}
}
