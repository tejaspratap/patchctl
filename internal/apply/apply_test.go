package apply

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/tejaspratap/patchctl/internal/detect"
	"github.com/tejaspratap/patchctl/internal/osinfo"
	"github.com/tejaspratap/patchctl/internal/pkgmgr"
	"github.com/tejaspratap/patchctl/internal/plan"
	"github.com/tejaspratap/patchctl/internal/sys"
)

var ctx = context.Background()

// fakeMgr records snapshot calls; package commands go through the Fake host.
type fakeMgr struct {
	pkgmgr.Apt
	saved, restored bool
	installed       []pkgmgr.Pkg
}

func (m *fakeMgr) Save(_ context.Context, _ io.Writer, dir string, pkgs []pkgmgr.Pkg) (pkgmgr.Snapshot, error) {
	m.saved = true
	return pkgmgr.Snapshot{Dir: dir, Method: "deb", Pkgs: pkgs}, nil
}

func (m *fakeMgr) Restore(context.Context, io.Writer, pkgmgr.Snapshot) error {
	m.restored = true
	return nil
}

func (m *fakeMgr) Installed(context.Context, ...string) []pkgmgr.Pkg { return m.installed }

// host: php 8.3.14 until the upgrade runs, then 8.3.37; php8.3-fpm running.
func host() (*sys.Fake, *fakeMgr) {
	f := &sys.Fake{
		Cmds: map[string]sys.FakeResult{
			"/usr/bin/php8.3 -v":              {Out: "PHP 8.3.14 (cli)\n"},
			"systemctl is-active php8.3-fpm":  {Out: "active\n"},
			"systemctl is-active php8.5-fpm":  {Out: "inactive\n"},
			"update-alternatives --query php": {Out: "Name: php\nStatus: auto\nValue: /usr/bin/php8.3\n"},
		},
		Files: map[string]string{"/etc/nginx/sites-enabled/app": "fastcgi_pass unix:/run/php/php8.3-fpm.sock;\n"},
	}
	f.OnRun = func(k string) {
		if strings.HasPrefix(k, "apt-get install --only-upgrade") {
			f.Cmds["/usr/bin/php8.3 -v"] = sys.FakeResult{Out: "PHP 8.3.37 (cli)\n"}
		}
	}
	m := &fakeMgr{Apt: pkgmgr.Apt{Sys: f}, installed: []pkgmgr.Pkg{{Name: "php8.3-cli", Version: "8.3.37-1"}}}
	return f, m
}

var inst = detect.Installation{Tool: "php", Path: "/usr/bin/php8.3", Version: "8.3.14", Line: "8.3", Source: detect.SourceOndrej, Package: "php8.3-cli"}

func patch() plan.Option {
	up := []string{"apt-get", "install", "--only-upgrade", "-y", "php8.3-cli=8.3.37-1"}
	return plan.Option{Kind: "patch", From: "8.3.14", To: "8.3.37", Automated: true, Steps: []plan.Step{
		{Kind: plan.KindCheck, Desc: "fpm -t", Cmd: []string{"php-fpm8.3", "-t"}},
		{Kind: plan.KindSave, Desc: "save", Pkgs: []pkgmgr.Pkg{{Name: "php8.3-cli", Version: "8.3.14-1"}}},
		{Kind: plan.KindPackages, Desc: "upgrade", Cmd: up, Pkgs: []pkgmgr.Pkg{{Name: "php8.3-cli", Version: "8.3.37-1"}}},
		{Kind: plan.KindService, Desc: "reload", Service: "php8.3-fpm", Action: "reload"},
		{Kind: plan.KindEdit, Desc: "edit", Files: []string{"/etc/nginx/sites-enabled/app"}, Old: "php8.3-fpm.sock", New: "php8.3-fpm.sock.x"},
		{Kind: plan.KindVerify, Desc: "verify", Tool: "php", Path: "/usr/bin/php8.3", Args: []string{"-v"}, Expect: "8.3.37", Services: []string{"php8.3-fpm"}},
		{Kind: plan.KindHook, Desc: "hook", Tool: "php", Path: "/etc/patchctl/hooks.d/php.post"},
	}}
}

func executor(f *sys.Fake, m pkgmgr.Manager) *Executor {
	return &Executor{Sys: f, Mgr: m, Init: osinfo.Systemd, Out: &bytes.Buffer{}, Dir: "/state", Sleep: func(time.Duration) {},
		Now: func() time.Time { return time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC) }}
}

func TestApplySucceeds(t *testing.T) {
	f, m := host()
	j := executor(f, m).Apply(ctx, inst, patch())
	if j.Status != Succeeded || !m.saved || m.restored {
		t.Fatalf("%s %s", j.Status, j.Error)
	}
	if got := strings.Join(f.Ran, "\n"); !strings.Contains(got, "php-fpm8.3 -t\napt-get install --only-upgrade") || !strings.Contains(got, "systemctl reload php8.3-fpm") {
		t.Fatalf("ran:\n%s", got)
	}
	if f.Files["/etc/nginx/sites-enabled/app"] != "fastcgi_pass unix:/run/php/php8.3-fpm.sock.x;\n" {
		t.Fatal("edit not applied")
	}
	saved, err := Load(f, "/state", j.ID)
	if err != nil || saved.Status != Succeeded || len(saved.After) != 1 || !saved.ServicesBefore["php8.3-fpm"] {
		t.Fatalf("%v %+v", err, saved)
	}
	if h := History(f, "/state"); len(h) != 1 || h[0].ID != j.ID {
		t.Fatalf("history %+v", h)
	}
}

func TestPreflightFailureChangesNothing(t *testing.T) {
	f, m := host()
	f.RunResults = map[string]sys.FakeResult{"php-fpm8.3 -t": {Err: errors.New("exit status 78")}}
	j := executor(f, m).Apply(ctx, inst, patch())
	if j.Status != Failed || len(f.Ran) != 1 || m.saved {
		t.Fatalf("%s ran %v", j.Status, f.Ran)
	}
}

// A failing hook undoes everything in reverse: the edit, then the packages,
// and reloads the service last so it runs the restored version.
func TestFailureRollsBackInReverse(t *testing.T) {
	f, m := host()
	f.Files["/etc/patchctl/hooks.d/php.post"] = "#!/bin/sh\nexit 1\n"
	f.RunResults = map[string]sys.FakeResult{"/etc/patchctl/hooks.d/php.post": {Err: errors.New("exit status 1")}}
	restoredBefore := false
	f.OnRun = func(k string) {
		if strings.HasPrefix(k, "apt-get install --only-upgrade") {
			f.Cmds["/usr/bin/php8.3 -v"] = sys.FakeResult{Out: "PHP 8.3.37 (cli)\n"}
		}
		if k == "systemctl reload php8.3-fpm" && m.restored {
			restoredBefore = true
			f.Cmds["/usr/bin/php8.3 -v"] = sys.FakeResult{Out: "PHP 8.3.14 (cli)\n"}
		}
	}
	j := executor(f, m).Apply(ctx, inst, patch())
	if j.Status != RolledBack || !m.restored || !restoredBefore {
		t.Fatalf("%s %q restored=%v reloadAfterRestore=%v", j.Status, j.RollbackError, m.restored, restoredBefore)
	}
	if f.Files["/etc/nginx/sites-enabled/app"] != "fastcgi_pass unix:/run/php/php8.3-fpm.sock;\n" {
		t.Fatal("edit not undone")
	}
	if !strings.Contains(j.Error, "step 6 (hook)") {
		t.Fatal(j.Error)
	}
}

func TestRollbackIncompleteIsReported(t *testing.T) {
	f, m := host()
	f.RunResults = map[string]sys.FakeResult{"/etc/patchctl/hooks.d/php.post": {Err: errors.New("exit status 1")}}
	f.Files["/etc/patchctl/hooks.d/php.post"] = "x"
	j := executor(f, m).Apply(ctx, inst, patch()) // the binary keeps reporting 8.3.37: the restore "didn't work"
	if j.Status != RollbackFailed || !strings.Contains(j.RollbackError, "does not report 8.3.14") {
		t.Fatalf("%s %q", j.Status, j.RollbackError)
	}
}

// A service this run started must be stopped on undo (freeing its sockets
// before the old one starts); one that was running gets restarted last.
func TestServiceUndo(t *testing.T) {
	f, m := host()
	e := executor(f, m)
	op, _ := e.serviceUndo(ctx, plan.Step{Service: "php8.5-fpm", Action: "restart"})
	if op.Action != "stop" || op.Last {
		t.Fatalf("%+v", op)
	}
	op, _ = e.serviceUndo(ctx, plan.Step{Service: "php8.3-fpm", Action: "reload"})
	if op.Action != "reload" || !op.Last {
		t.Fatalf("%+v", op)
	}
	if _, ok := e.serviceUndo(ctx, plan.Step{Service: "php8.5-fpm", Action: "stop"}); ok {
		t.Fatal("stopping a stopped service needs no undo")
	}
}

// Installing php8.5-cli flips the alternative in auto mode before the
// alternative step runs; undo must go back to the value from before the run.
func TestAlternativeUndoUsesValueFromBeforeTheRun(t *testing.T) {
	f, m := host()
	f.OnRun = func(k string) {
		if strings.HasPrefix(k, "apt-get install -y") {
			f.Cmds["update-alternatives --query php"] = sys.FakeResult{Out: "Value: /usr/bin/php8.5\n"}
		}
	}
	o := plan.Option{Kind: "jump", From: "8.3.14", To: "8.5.13", Automated: true, Steps: []plan.Step{
		{Kind: plan.KindPackages, Install: true, Cmd: []string{"apt-get", "install", "-y", "php8.5-cli"}, Pkgs: []pkgmgr.Pkg{{Name: "php8.5-cli"}}},
		{Kind: plan.KindAlternative, Name: "php", Path: "/usr/bin/php8.5"},
		{Kind: plan.KindHook, Path: "/nope"},
	}}
	j := executor(f, m).Apply(ctx, inst, o)
	if j.Status != Succeeded {
		t.Fatal(j.Error)
	}
	if len(j.Undo) != 2 || j.Undo[1].Value != "/usr/bin/php8.3" || j.Undo[0].Kind != "remove" {
		t.Fatalf("%+v", j.Undo)
	}
}

func TestRollbackRefusesWhenPackagesMovedOn(t *testing.T) {
	f, m := host()
	e := executor(f, m)
	j := e.Apply(ctx, inst, patch())
	m.installed = []pkgmgr.Pkg{{Name: "php8.3-cli", Version: "8.3.40-1"}} // upgraded again since
	if err := e.Rollback(ctx, j, false); err == nil || !strings.Contains(err.Error(), "changed since") {
		t.Fatalf("want refusal, got %v", err)
	}
	f.Cmds["/usr/bin/php8.3 -v"] = sys.FakeResult{Out: "PHP 8.3.14 (cli)\n"}
	if err := e.Rollback(ctx, j, true); err != nil || j.Status != RolledBack || !m.restored {
		t.Fatalf("%v %s", err, j.Status)
	}
	if err := e.Rollback(ctx, j, true); err == nil {
		t.Fatal("a rolled-back run can't be rolled back again")
	}
}

func TestPortIni(t *testing.T) {
	def := "[PHP]\n;memory_limit = 128M\nmemory_limit = 128M\nupload_max_filesize = 2M\n;date.timezone =\nextension=foo\n"
	src := "[PHP]\nmemory_limit = 512M\nupload_max_filesize = 2M\ndate.timezone = UTC\nextension=bar\nmy.custom = 1\n"
	target := "[PHP]\nmemory_limit = 128M\nupload_max_filesize = 2M\n;date.timezone =\n"
	out, keys := portIni(src, def, target)
	if strings.Join(keys, ",") != "date.timezone,memory_limit,my.custom" {
		t.Fatalf("keys %v", keys)
	}
	want := "[PHP]\nmemory_limit = 512M\nupload_max_filesize = 2M\n;date.timezone =\ndate.timezone = UTC\nmy.custom = 1\n"
	if out != want {
		t.Fatalf("got\n%q\nwant\n%q", out, want)
	}
}
