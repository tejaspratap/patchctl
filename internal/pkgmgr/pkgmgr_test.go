package pkgmgr

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/tejaspratap/patchctl/internal/osinfo"
	"github.com/tejaspratap/patchctl/internal/sys"
)

var ctx = context.Background()

const ubuntuNginxPolicy = `nginx:
  Installed: 1.24.0-2ubuntu7.1
  Candidate: 1.24.0-2ubuntu7.5
  Version table:
     1.24.0-2ubuntu7.5 500
        500 http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages
        500 http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages
 *** 1.24.0-2ubuntu7.1 100
        100 /var/lib/dpkg/status
     1.24.0-2ubuntu7 500
        500 http://archive.ubuntu.com/ubuntu noble/main amd64 Packages
`

func TestAptPolicy(t *testing.T) {
	p := ParseAptPolicy(ubuntuNginxPolicy)
	if p.Installed != "1.24.0-2ubuntu7.1" || p.Candidate != "1.24.0-2ubuntu7.5" || !p.Security || !p.HasUpgrade() {
		t.Fatalf("%+v", p)
	}
	if got := p.CandidateOrigins(); len(got) != 2 {
		t.Fatalf("origins %v", got)
	}
	if got := p.Origins["1.24.0-2ubuntu7.1"]; len(got) != 1 || got[0] != dpkgStatus {
		t.Fatalf("installed origins %v", got)
	}
	if ParseDpkgOwner("diversion by x\nphp8.3-cli:amd64: /usr/bin/php8.3\n") != "php8.3-cli" {
		t.Fatal("owner")
	}
}

func TestUpstream(t *testing.T) {
	for in, want := range map[string]string{
		"8.5.13-2+ubuntu24.04.1+deb.sury.org+1": "8.5.13",
		"5:29.10.0-1~ubuntu.24.04~noble":        "29.10.0",
		"2:1.20.1-32.el9_9.2.alma.2":            "1.20.1",
		"8.4.28-1.module_php.8.4.el9.remi":      "8.4.28",
		"8.3.37-r0":                             "8.3.37",
		"24.22.3-1nodesource1":                  "24.22.3",
	} {
		if got := upstreamOf(in); got != want {
			t.Errorf("upstreamOf(%q) = %q, want %q", in, got, want)
		}
	}
}

// ondrej keeps only the newest build: apt-get download fails, dpkg-repack saves.
func TestAptSaveFallsBackToDpkgRepack(t *testing.T) {
	dir := "/var/lib/patchctl/runs/r1/packages"
	f := &sys.Fake{
		Paths:      map[string]string{"dpkg-repack": "/usr/bin/dpkg-repack"},
		RunResults: map[string]sys.FakeResult{"sh -c cd " + dir + " && apt-get download php8.5-cli=8.5.12-1": {Err: errors.New("E: Version not found")}},
	}
	f.OnRun = func(k string) {
		if strings.Contains(k, "dpkg-repack") {
			f.Files = map[string]string{dir + "/php8.5-cli_8.5.12-1_amd64.deb": "x"}
		}
	}
	a := &Apt{Sys: f}
	var out bytes.Buffer
	snap, err := a.Save(ctx, &out, dir, []Pkg{{Name: "php8.5-cli", Version: "8.5.12-1"}})
	if err != nil || snap.Method != "deb" {
		t.Fatalf("%v %+v\n%s", err, snap, out.String())
	}
	if f.Ran[len(f.Ran)-1] != "sh -c cd "+dir+" && dpkg-repack php8.5-cli" {
		t.Fatalf("ran %v", f.Ran)
	}
	if err := a.Restore(ctx, &out, snap); err != nil {
		t.Fatal(err)
	}
	if last := f.Ran[len(f.Ran)-1]; !strings.HasPrefix(last, "apt-get install --allow-downgrades -y") || !strings.HasSuffix(last, "php8.5-cli_8.5.12-1_amd64.deb") {
		t.Fatalf("restore ran %q", last)
	}
	if _, err := a.Save(ctx, &out, dir, []Pkg{{Name: "x; rm -rf /", Version: "1"}}); err == nil {
		t.Fatal("must refuse shell metacharacters")
	}
}

func TestRPMVerCmp(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"8.4.28-1.module_php.8.4.el9.remi", "8.4.27-1.module_php.8.4.el9.remi", 1},
		{"2:1.20.1-32.el9_9.2.alma.2", "2:1.20.1-32.el9_9.1.alma.4", 1},
		{"1:1.0-1", "2.0-1", 1},
		{"1.0~rc1-1", "1.0-1", -1},
		{"1.10-1", "1.9-1", 1},
		{"1.0a-1", "1.0-1", 1},
		{"1.0-1", "1.0-1", 0},
		{"5.0-1", "5.a-1", 1},
	}
	for _, c := range cases {
		if got := RPMVerCmp(c.a, c.b); got != c.want {
			t.Errorf("RPMVerCmp(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
	if n := nameFromNEVRA("curl-minimal-7.76.1-44.el9_9.1.aarch64"); n != "curl-minimal" {
		t.Fatal(n)
	}
}

func TestDnfPolicy(t *testing.T) {
	f := &sys.Fake{Cmds: map[string]sys.FakeResult{
		"rpm -q --qf %{EPOCHNUM}:%{VERSION}-%{RELEASE}\n php-cli":            {Out: "0:8.4.27-1.module_php.8.4.el9.remi\n"},
		"dnf -q repoquery --installed --qf %{from_repo}\n php-cli":           {Out: "remi-modular\n"},
		"dnf -q repoquery --qf %{evr} %{repoid}\n php-cli":                   {Out: "8.4.27-1.module_php.8.4.el9.remi remi-modular\n\n8.4.28-1.module_php.8.4.el9.remi remi-modular\n"},
		"dnf -q updateinfo list --security --updates":                        {Out: "ALSA-2026:1 Important/Sec. nginx-core-2:1.20.1-33.el9.aarch64\n"},
		"rpm -qa --qf %{NAME} %{EPOCHNUM}:%{VERSION}-%{RELEASE}\n php php-*": {Out: "php-cli 0:8.4.27-1.el9.remi\nphp-fpm 0:8.4.27-1.el9.remi\n"},
	}}
	d := &Dnf{Sys: f}
	p, err := d.Policy(ctx, "php-cli")
	if err != nil || p.Installed != "8.4.27-1.module_php.8.4.el9.remi" || p.Candidate != "8.4.28-1.module_php.8.4.el9.remi" || p.Security {
		t.Fatalf("%v %+v", err, p)
	}
	if o := p.Origins[p.Installed]; len(o) != 2 || o[1] != "remi-modular" {
		t.Fatalf("installed origins %v", o)
	}
	if got := d.Installed(ctx, "php", "php-*"); len(got) != 2 || got[0].Version != "8.4.27-1.el9.remi" {
		t.Fatalf("%+v", got)
	}
	if got := strings.Join(d.Upgrade([]Pkg{{Name: "php-cli", Version: "8.4.28-1.el9.remi"}}), " "); got != "dnf -y upgrade php-cli-8.4.28-1.el9.remi" {
		t.Fatal(got)
	}
	if !d.securityUpdates(ctx)["nginx-core"] {
		t.Fatal("security")
	}
}

const apkPolicy = `libcrypto3 policy:
  3.5.9-r0:
    lib/apk/db/installed
  3.5.9-r1:
    https://dl-cdn.alpinelinux.org/alpine/v3.24/main
`

func TestApkPolicyAndOwner(t *testing.T) {
	p := ParseApkPolicy(apkPolicy)
	if p.Installed != "3.5.9-r0" || p.Candidate != "3.5.9-r1" {
		t.Fatalf("%+v", p)
	}
	same := ParseApkPolicy("php83 policy:\n  8.3.37-r0:\n    lib/apk/db/installed\n    https://dl-cdn.alpinelinux.org/alpine/v3.24/community\n")
	if same.Installed != "8.3.37-r0" || same.Candidate != "8.3.37-r0" || same.HasUpgrade() {
		t.Fatalf("%+v", same)
	}
	f := &sys.Fake{Cmds: map[string]sys.FakeResult{
		"apk info --who-owns /usr/bin/php83": {Out: "/usr/bin/php83 is owned by php83-8.3.37-r0\n"},
		"apk list --installed php83*":        {Out: "php83-8.3.37-r0 aarch64 {php83} (PHP-3.01) [installed]\nphp83-fpm-8.3.37-r0 aarch64 {php83} (PHP-3.01) [installed]\n"},
	}}
	a := &Apk{Sys: f}
	if o, err := a.Owner(ctx, "/usr/bin/php83"); err != nil || o != "php83" {
		t.Fatalf("%q %v", o, err)
	}
	if got := a.Installed(ctx, "php83*"); len(got) != 2 || got[1].Name != "php83-fpm" || got[1].Version != "8.3.37-r0" {
		t.Fatalf("%+v", got)
	}
}

// Alpine keeps only the newest build, so rollback restores files and the
// package's database entry.
func TestApkSaveRestore(t *testing.T) {
	db := "P:musl\nV:1.2.5-r0\n\nP:nginx\nV:1.30.6-r0\nF:usr/sbin\nR:nginx\n\n"
	f := &sys.Fake{
		Cmds: map[string]sys.FakeResult{"apk info -L nginx": {Out: "nginx-1.30.6-r0 contains:\nusr/sbin/nginx\netc/nginx/nginx.conf\n\n"}},
		Files: map[string]string{
			apkInstalledDB:          db,
			"/usr/sbin/nginx":       "old-binary",
			"/etc/nginx/nginx.conf": "conf",
		},
	}
	a := &Apk{Sys: f}
	var out bytes.Buffer
	dir := "/var/lib/patchctl/runs/r1/packages"
	snap, err := a.Save(ctx, &out, dir, []Pkg{{Name: "nginx", Version: "1.30.6-r0"}})
	if err != nil {
		t.Fatal(err)
	}
	if f.Ran[0] != "tar -cpf "+dir+"/files.tar -C / -T "+dir+"/files.list" || f.Files[dir+"/files.list"] != "usr/sbin/nginx\netc/nginx/nginx.conf\n" {
		t.Fatalf("ran %v list %q", f.Ran, f.Files[dir+"/files.list"])
	}
	// The upgrade added a file and changed the db entry.
	f.Cmds["apk info -L nginx"] = sys.FakeResult{Out: "nginx-1.30.7-r0 contains:\nusr/sbin/nginx\netc/nginx/nginx.conf\nusr/lib/nginx/new.so\n"}
	f.Files["/usr/lib/nginx/new.so"] = "x"
	f.Files[apkInstalledDB] = "P:musl\nV:1.2.5-r0\n\nP:nginx\nV:1.30.7-r0\nR:nginx\n\n"
	if err := a.Restore(ctx, &out, snap); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.Files["/usr/lib/nginx/new.so"]; ok {
		t.Fatal("file added by the upgrade must be removed")
	}
	if f.Files[apkInstalledDB] != db {
		t.Fatalf("db not restored:\n%s", f.Files[apkInstalledDB])
	}
	if f.Ran[len(f.Ran)-1] != "tar -xpf "+dir+"/files.tar -C /" {
		t.Fatalf("ran %v", f.Ran)
	}
}

func TestForOS(t *testing.T) {
	f := &sys.Fake{Paths: map[string]string{"dnf": "/usr/bin/dnf"}}
	for in, want := range map[string]string{"ID=ubuntu": "apt", "ID=rocky\nID_LIKE=\"rhel centos fedora\"": "dnf", "ID=alpine": "apk"} {
		m, err := ForOS(f, osinfo.Parse(in))
		if err != nil || m.Name() != want {
			t.Errorf("%q: %v %v", in, m, err)
		}
	}
	if _, err := ForOS(&sys.Fake{}, osinfo.Parse("ID=centos\nVERSION_ID=7")); err == nil {
		t.Fatal("yum-only hosts are not supported")
	}
}
