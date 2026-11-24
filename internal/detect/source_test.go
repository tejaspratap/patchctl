package detect

import (
	"testing"

	"github.com/tejaspratap/patchctl/internal/pkgmgr"
)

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

const ondrejPHPPolicy = `php8.3-cli:
  Installed: 8.3.14-1+ubuntu24.04.1+deb.sury.org+1
  Candidate: 8.3.37-1+ubuntu24.04.1+deb.sury.org+1
  Version table:
     8.3.37-1+ubuntu24.04.1+deb.sury.org+1 500
        500 https://ppa.launchpadcontent.net/ondrej/php/ubuntu noble/main amd64 Packages
 *** 8.3.14-1+ubuntu24.04.1+deb.sury.org+1 100
        100 /var/lib/dpkg/status
     8.3.6-0ubuntu0.24.04.5 500
        500 http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages
`

const localDebPolicy = `docker-ce:
  Installed: 5:29.1.0-1~ubuntu.24.04~noble
  Candidate: 5:29.1.0-1~ubuntu.24.04~noble
  Version table:
 *** 5:29.1.0-1~ubuntu.24.04~noble 100
        100 /var/lib/dpkg/status
`

const mirrorPolicy = `nginx:
  Installed: 1.24.0-2ubuntu7.5
  Candidate: 1.24.0-2ubuntu7.5
  Version table:
 *** 1.24.0-2ubuntu7.5 500
        500 http://mirrors.digitalocean.com/ubuntu noble-updates/main amd64 Packages
        100 /var/lib/dpkg/status
`

func TestClassify(t *testing.T) {
	cases := map[string]Source{
		ubuntuNginxPolicy: SourceDistro,
		ondrejPHPPolicy:   SourceOndrej,
		localDebPolicy:    SourceLocalPkg,
		mirrorPolicy:      SourceOtherRepo,
	}
	for in, want := range cases {
		if got := Classify("apt", "/var/lib/dpkg/status", pkgmgr.ParseAptPolicy(in)); got != want {
			t.Errorf("Classify(%q...) = %s, want %s", in[:20], got, want)
		}
	}
	if pkgmgr.ParseAptPolicy(ondrejPHPPolicy).Security {
		t.Error("ondrej candidate is not from a -security pocket")
	}
	dnf := map[string]Source{"remi-modular": SourceRemi, "appstream": SourceDistro, "baseos": SourceDistro, "epel": SourceOtherRepo,
		"nodesource-nodejs": SourceNodeSource, "docker-ce-stable": SourceDocker, "nginx-stable": SourceNginxOrg, "ol9_appstream": SourceDistro}
	for repo, want := range dnf {
		p := pkgmgr.Policy{Installed: "1-1", Candidate: "1-1", Origins: map[string][]string{"1-1": {"@System", repo}}}
		if got := Classify("dnf", "@System", p); got != want {
			t.Errorf("dnf %s = %s, want %s", repo, got, want)
		}
	}
	apk := pkgmgr.ParseApkPolicy("php83 policy:\n  8.3.37-r0:\n    lib/apk/db/installed\n    https://dl-cdn.alpinelinux.org/alpine/v3.24/community\n")
	if got := Classify("apk", "lib/apk/db/installed", apk); got != SourceDistro {
		t.Errorf("apk = %s", got)
	}
}

func TestUsesPkgVersions(t *testing.T) {
	for s, want := range map[Source]bool{
		SourceDistro: true, SourceOtherRepo: true,
		SourceOndrej: false, SourceLocalPkg: false, SourceNvm: false,
	} {
		if got := s.UsesPkgVersions(); got != want {
			t.Errorf("%s.UsesPkgVersions() = %v, want %v", s, got, want)
		}
	}
}

func TestSourceFromPath(t *testing.T) {
	cases := map[string]Source{
		"/home/app/.nvm/versions/node/v20.11.0/bin/node":                               SourceNvm,
		"/home/app/.local/share/fnm/node-versions/v20.11.0/installation/bin/node":      SourceFnm,
		"/usr/lib/node_modules/corepack/dist/pnpm.js":                                  SourceCorepack,
		"/home/app/.nvm/versions/node/v20.11.0/lib/node_modules/corepack/dist/pnpm.js": SourceCorepack,
		"/usr/lib/node_modules/pnpm/bin/pnpm.cjs":                                      SourceNpmGlobal,
	}
	for in, want := range cases {
		if got, ok := sourceFromPath(in); !ok || got != want {
			t.Errorf("sourceFromPath(%q) = %s,%v want %s", in, got, ok, want)
		}
	}
	if _, ok := sourceFromPath("/usr/bin/php8.3"); ok {
		t.Error("/usr/bin/php8.3 must fall through to the package manager")
	}
}
