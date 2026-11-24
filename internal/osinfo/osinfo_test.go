package osinfo

import (
	"context"
	"testing"

	"github.com/tejaspratap/patchctl/internal/sys"
)

func TestFamily(t *testing.T) {
	cases := map[string]Family{
		"ID=ubuntu\nVERSION_ID=\"24.04\"\nID_LIKE=debian":            Debian,
		"ID=debian\nVERSION_ID=\"13\"":                               Debian,
		"ID=\"almalinux\"\nID_LIKE=\"rhel centos fedora\"":           RHEL,
		"ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"":               RHEL,
		"ID=\"centos\"\nID_LIKE=\"rhel fedora\"":                     RHEL,
		"ID=\"amzn\"\nID_LIKE=\"fedora\"":                            RHEL,
		"ID=alpine\nVERSION_ID=3.24.4\nPRETTY_NAME=\"Alpine Linux\"": Alpine,
		"ID=arch": Unknown,
	}
	for in, want := range cases {
		if got := Parse(in).Family(); got != want {
			t.Errorf("%q: family %q, want %q", in, got, want)
		}
	}
	if o := Parse("ID=\"almalinux\"\nVERSION_ID=\"9.9\""); o.ID != "almalinux" || o.VersionID != "9.9" || o.String() != "almalinux 9.9" {
		t.Fatalf("%+v", o)
	}
}

func TestInit(t *testing.T) {
	f := &sys.Fake{Dirs: map[string]bool{"/run/systemd/system": true}}
	if DetectInit(f) != Systemd {
		t.Fatal("want systemd")
	}
	f = &sys.Fake{Dirs: map[string]bool{"/run/openrc": true}, Paths: map[string]string{"rc-service": "/sbin/rc-service"}}
	if DetectInit(f) != OpenRC {
		t.Fatal("want openrc")
	}
	if DetectInit(&sys.Fake{}) != NoInit || NoInit.ServiceCmd("reload", "nginx") != nil {
		t.Fatal("containers have no init")
	}
	if got := OpenRC.ServiceCmd("enable", "php-fpm84"); len(got) != 4 || got[0] != "rc-update" {
		t.Fatalf("%v", got)
	}
	f = &sys.Fake{Cmds: map[string]sys.FakeResult{"systemctl is-active nginx": {Out: "active\n"}}}
	if a, ok := Systemd.Active(context.Background(), f, "nginx"); !a || !ok {
		t.Fatal("want active")
	}
}
