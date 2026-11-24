package detect

import "testing"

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

func TestParsePolicy(t *testing.T) {
	p := ParsePolicy(ubuntuNginxPolicy)
	if p.Installed != "1.24.0-2ubuntu7.1" || p.Candidate != "1.24.0-2ubuntu7.5" {
		t.Fatalf("installed/candidate = %q/%q", p.Installed, p.Candidate)
	}
	if got := len(p.Versions["1.24.0-2ubuntu7.5"]); got != 2 {
		t.Fatalf("candidate has %d origins, want 2", got)
	}
	if got := p.Versions["1.24.0-2ubuntu7.1"]; len(got) != 1 || got[0] != "/var/lib/dpkg/status" {
		t.Fatalf("installed origins = %v", got)
	}
	if !p.CandidateIsSecurity() {
		t.Fatal("candidate is in noble-security, want CandidateIsSecurity")
	}
}

func TestClassify(t *testing.T) {
	cases := map[string]Source{
		ubuntuNginxPolicy: SourceDistro,
		ondrejPHPPolicy:   SourceOndrej,
		localDebPolicy:    SourceDpkgOnly,
		mirrorPolicy:      SourceOtherRepo,
	}
	for in, want := range cases {
		if got := Classify(ParsePolicy(in)); got != want {
			t.Errorf("Classify(%q...) = %s, want %s", in[:20], got, want)
		}
	}
	if ParsePolicy(ondrejPHPPolicy).CandidateIsSecurity() {
		t.Error("ondrej candidate is not from a -security pocket")
	}
}

func TestUsesAptVersions(t *testing.T) {
	for s, want := range map[Source]bool{
		SourceDistro: true, SourceOtherRepo: true,
		SourceOndrej: false, SourceDpkgOnly: false, SourceNvm: false,
	} {
		if got := s.UsesAptVersions(); got != want {
			t.Errorf("%s.UsesAptVersions() = %v, want %v", s, got, want)
		}
	}
}

func TestParseDpkgOwner(t *testing.T) {
	cases := map[string]string{
		"php8.3-cli: /usr/bin/php8.3\n":                                    "php8.3-cli",
		"libc6:amd64: /lib/x86_64-linux-gnu/libc.so.6\n":                   "libc6",
		"diversion by foo from: /usr/bin/x\nnginx-core: /usr/sbin/nginx\n": "nginx-core",
		"": "",
	}
	for in, want := range cases {
		if got := parseDpkgOwner(in); got != want {
			t.Errorf("parseDpkgOwner(%q) = %q, want %q", in, got, want)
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
		t.Error("/usr/bin/php8.3 must fall through to dpkg")
	}
}
