# patchctl

Find outdated runtimes on a server and patch or upgrade them, with automatic rollback.

```
$ sudo patchctl upgrade
host: web-1 · Ubuntu 24.04.5 LTS · apt
baseline: https://raw.githubusercontent.com/tejaspratap/patchctl/main/baseline.json (updated 2026-11-23)

INSTALL     VERSION  SOURCE      STATUS
php@8.5     8.5.12   ondrej      SECURITY
nginx@1.24  1.24.0   distro      ok
node@24     24.22.1  nodesource  SECURITY
pnpm@12     12.10.1  corepack    BELOW-BASELINE

Available upgrades:
  #  INSTALL  KIND   FROM → TO          RISK  WHY                                  NOTE
  1  php@8.5  patch  8.5.12 → 8.5.13    low   8.5.13 fixes known vulnerabilities
  2  php@8.5  jump   8.5.12 → 8.6.0     high  move to line 8.6 (baseline target)   BLOCKED: php8.6-redis is not available
  3  node@24  patch  24.22.1 → 24.22.3  low   24.22.3 fixes known vulnerabilities
  4  node@24  jump   24.22.1 → 26.13.1  high  move to line 26 (baseline target)
  5  pnpm@12  patch  12.10.1 → 12.23.0  low   newer release

Pick upgrades: numbers (1,3), "security", "patches", or q to quit: security
```

Each picked upgrade shows its exact steps and asks for confirmation. patchctl then saves what is installed, makes the change, verifies it, and **undoes everything automatically if any step fails**. A change that worked but turns out to be bad is one command away from being undone: `sudo patchctl rollback`.

**Tools:** php, nginx, node, java, docker, pnpm.
**Systems:** Ubuntu and Debian (apt) · RHEL, CentOS Stream, AlmaLinux, Rocky, Oracle Linux, Amazon Linux 2023 and Fedora (dnf) · Alpine (apk). systemd or OpenRC. amd64 and arm64.

## Install

Every [release](https://github.com/tejaspratap/patchctl/releases) has static Linux binaries, a `checksums.txt` and a POSIX `install.sh` that works on all the systems above.

```sh
curl -fsSLO https://github.com/tejaspratap/patchctl/releases/latest/download/install.sh
less install.sh       # read it before running it as root
sudo sh install.sh    # or a specific release: sudo sh install.sh v0.2.0
```

On Alpine, run `apk add curl` first, and use `doas` or a root shell instead of `sudo`.

**To upgrade later:** `sudo patchctl-install` (or `sudo patchctl-install v0.3.0`).

What `install.sh` does:
1. Detects amd64 or arm64.
2. Resolves `latest` to a release tag, so the binary and the checksums always come from the same release.
3. Downloads the binary and `checksums.txt` over HTTPS only, and refuses to install on a checksum mismatch.
4. Installs `/usr/local/bin/patchctl`, and itself as `/usr/local/sbin/patchctl-install`.

**Verifying the build (optional):** release binaries carry a signed [build provenance attestation](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations), which proves a binary was built by this repository's release workflow from the tagged commit:

```sh
gh attestation verify /usr/local/bin/patchctl --repo tejaspratap/patchctl
```

The server needs outbound HTTPS to GitHub, to its package repositories and to the data sources listed below.

## Commands

| Command | What it does |
|---|---|
| `patchctl status [--json] [--tool php,node]` | Every installed tool against upstream security data and the team baseline. Read-only, and works without root. |
| `sudo patchctl upgrade` | Lists every available patch and jump, and applies the ones you pick. |
| `sudo patchctl upgrade --security --yes` | Applies every patch that fixes a vulnerability or a baseline minimum, without asking (for cron or Ansible). `--patches` takes every patch. |
| `patchctl plan <tool>[@line] [--patch \| --jump] [--line X] [--json]` | Shows the options for one tool with their exact packages and steps. Read-only. |
| `sudo patchctl apply <tool>[@line] --patch \| --jump [--line X]` | Applies one option. |
| `sudo patchctl rollback [run-id]` | Undoes a successful run (default: the latest one). |
| `patchctl history` | Lists the runs and how they ended. |
| `patchctl baseline show \| check <file> \| suggest` | Works with the team baseline (see below). |

An install is addressed as `tool@line`, for example `php@8.3` when PHP 8.3 and 8.5 are installed side by side, or `tool@user` for per-user Node, for example `node@deploy`.

Flags for the commands that make changes: `--yes` (don't ask), `--allow-downtime` (accept an option that interrupts service, such as Docker without live-restore), `--no-refresh` (skip refreshing the package lists). Common flags: `--baseline <path|url>`, `--no-baseline`, `--no-cache`, `--offline`, `--all-users=false`.

### Exit codes

| Code | `status` | `apply` / `upgrade` / `rollback` |
|---|---|---|
| 0 | everything is fine | done, or nothing to do |
| 1 | patchctl itself failed | refused, or failed before changing anything |
| 2 | optional update, or a tool could not be evaluated | |
| 3 | **action required:** security fix, end-of-life line, below baseline minimum, or unapproved line | |
| 4 | | **failed and rolled back:** the host is back where it was |
| 5 | | **failed and the rollback did not complete:** see the journal and fix by hand |

## How a change is applied

```
pre-flight ──► save ──► change ──► restart ──► verify ──► hook ──► done
                 │         │          │           │         │
                 └─────────┴──────────┴───────────┴─────────┴──► any failure: undo every step already run, in reverse
```

1. **Pre-flight:** config tests (`php-fpm -t`, `nginx -t`). If one fails, nothing has changed.
2. **Save:** stores the installed packages so they can be put back exactly (see the table below).
3. **Change:** upgrades the packages, or for a jump installs the new line, ports the config and moves services over.
4. **Verify:** the binary reports the expected version, the packages are at the expected versions, and every service that was running still runs.
5. **Hook:** runs `/etc/patchctl/hooks.d/<tool>.post` if it exists (see below).

Every step is written to a journal in `/var/lib/patchctl/runs/<run-id>/` together with its undo, the saved packages, backups of every edited file and the full output. If a step fails, patchctl undoes the steps already run in reverse order. Then it checks that the old version runs again, and only then reports `rolled back`. `patchctl rollback` replays the same undo later. It refuses if the packages changed again in the meantime, unless you pass `--force`.

Only one run at a time: patchctl takes an exclusive lock on `/run/patchctl.lock`.

### How the installed version is saved

| Package manager | Saved as |
|---|---|
| apt | `apt-get download` of the installed versions. Vendor repos such as the ondrej PPA keep only their newest build, so when the download fails, `dpkg-repack` rebuilds the `.deb` from the installed files. |
| dnf | `dnf download` of the installed versions, else `rpmrebuild` (from EPEL). If neither works, the change is refused rather than made without a way back. |
| apk | Alpine repos keep only the newest build, so patchctl copies the files the packages own plus their entries in the apk database. Restoring puts both back, so apk sees exactly the old packages again. |

### What patchctl automates

| | Patch (same line) | Jump (new line) |
|---|---|---|
| **php** | upgrade the line's packages, reload FPM | **apt** (ondrej/sury) and **apk**: install the new line next to the old one, port the FPM pools, `php.ini` changes and custom `conf.d` files, switch FPM, the nginx socket, the `php` alternative, and the cron/supervisor/systemd references; the old line stays installed. **dnf** (Remi/AppStream): switch the module stream. Ubuntu/Debian distro PHP gets the ondrej/sury repo first. |
| **nginx** | upgrade, then reload (Debian) or restart | vendor repo (nginx.org): upgrade when the repo carries the target line |
| **node** | upgrade the package, or `nvm install` / `fnm install` as the user | NodeSource: switch the repo line; dnf AppStream: switch the module stream; nvm/fnm: install and set the default |
| **java** | upgrade the JDK packages | install the new JDK next to the old one and switch the `java` (and `javac`) alternative |
| **docker** | upgrade the engine packages (needs `--allow-downtime` unless `live-restore` is on) | vendor repo (download.docker.com): upgrade to the target line |
| **pnpm** | `corepack install -g` or `npm install -g` | same, to the new major |

What can't be done safely is printed as "by hand" with exact instructions instead. That covers tarball installs, moving from distro nginx/docker to the vendor repo, Remi's parallel `php83-php-*` packages, and Java or Node line changes on Alpine.

A jump is never chosen automatically (`--security` and `--patches` select patches only). Test your application on the new line first.

### Hooks

Running Node apps, Java services and queue workers keep the old version until they restart, and only you know how to restart them. Put that in an executable hook:

```sh
# /etc/patchctl/hooks.d/node.post
#!/bin/sh
set -eu
sudo -iu deploy pm2 reload all
curl -fsS --retry 5 --retry-delay 2 http://127.0.0.1:3000/health
```

patchctl runs `/etc/patchctl/hooks.d/<tool>.post` after verifying, with `PATCHCTL_TOOL`, `PATCHCTL_INSTALL`, `PATCHCTL_KIND`, `PATCHCTL_FROM`, `PATCHCTL_TO` and `PATCHCTL_RUN` set. **If the hook fails, the whole change is rolled back**, so a health check in the hook guards the upgrade.

### Automating it

```sh
# /etc/cron.d/patchctl: security patches every night at 03:30, logged to syslog
30 3 * * * root /usr/local/bin/patchctl upgrade --security --yes 2>&1 | logger -t patchctl
```

Roll it out to a staging server first, add hooks with health checks, and watch `patchctl history` for exit code 4 (rolled back) or 5 (needs a human).

## The columns

- **LATEST SECURITY**: the newest release in the installed line that fixes a known vulnerability, i.e. the minimum safe version. It comes from each tool's own source (table below). `no feed` means the tool publishes no machine-readable security data.
- **LATEST IN LINE**: the newest release in the installed line.
- **BASELINE MIN**: the team's minimum for that line, from `baseline.json`. It shows `not approved` when the line isn't allowed, and `distro` when distro packages are accepted.
- **TARGET LINE**: where a version jump goes. This is the baseline's `target_line`, or the upstream recommendation if there's no baseline.

### Where the data comes from

| Tool | Latest in line | Latest security fix |
|---|---|---|
| node | nodejs.org `dist/index.json` | `"security": true` flag on each release |
| php | php.net releases JSON | `"security"` tag on each release |
| nginx | endoflife.date | nginx.org security advisories ("Not vulnerable: 1.30.7+") |
| pnpm | npm dist-tag `latest-<major>` | GitHub Advisory Database `first_patched_version` |
| java | endoflife.date | every quarterly update is a Critical Patch Update |
| docker | endoflife.date | none published, so shown as `no feed` |

endoflife.date provides the release lines, EOL dates and LTS flags. Responses are cached for 6 hours (in `/var/cache/patchctl` for root, otherwise `~/.cache/patchctl`). When the network is down, patchctl uses stale cache data and prints a warning. Set `GITHUB_TOKEN` to raise the GitHub API rate limit.

### Distro packages are judged by their package manager

Ubuntu, Debian and RHEL backport security fixes without changing the upstream version. For example, `nginx 1.24.0-2ubuntu7.21` is patched even though it reports 1.24.0. So for distro packages, patchctl compares the installed package with the package manager's candidate and uses its security metadata: Ubuntu/Debian `-security` pockets, and dnf `updateinfo`. When a distro ships the new upstream release instead, as Alpine does, the upstream security data applies too. `upgrade` and `apply` refresh the package lists first; `status` warns when they are more than a day old.

## The team baseline (`baseline.json`)

This file holds your team's recommended versions. You edit it in the repo through pull requests:

```json
"php": {
  "target_line": "8.4",
  "allowed": { "8.3": "8.3.37", "8.4": "8.4.28" },
  "allow_distro": true,
  "note": "8.3 is security-only until 2027-12-31; new and migrated apps go to 8.4"
}
```

| Field | Meaning |
|---|---|
| `target_line` | The default destination for a version jump. It must be one of the `allowed` lines. |
| `allowed` | The approved lines, each with its minimum version. An installed line that isn't listed shows as `UNAPPROVED`. A version below the minimum shows as `BELOW-BASELINE`. |
| `allow_distro` | Whether the distribution's own packages are acceptable for this tool. Those packages are judged by the package manager instead of by the minimums. |

**Updating it:**

1. Run `make baseline-suggest`. It raises each minimum to the newest upstream security fix and prints what changed. It also gives advice, for example when a line has reached end-of-life or upstream now recommends a newer line.
2. Review `git diff baseline.json` and open a PR. Target lines and allowed lines are only ever changed by people; `suggest` only raises minimums.
3. The `baseline-suggest` workflow runs the same check daily. When the baseline is behind, the run fails, its summary lists the raised minimums, and the proposed file is attached as an artifact.
4. Once the PR merges to `main`, servers pick up the new baseline on their next run.

**How servers find the baseline:** patchctl uses the first of these that exists:
1. `--baseline <path|https-url>`
2. `$PATCHCTL_BASELINE`
3. `/etc/patchctl/baseline.json`
4. The URL baked in at build time. Release builds point it at `baseline.json` on this repository's default branch.
5. The copy embedded in the binary.

This means a merged baseline change reaches every server on its next run, without a new release.

**Using your own baseline:** the baseline in this repository reflects its maintainers' choices. To follow your own team's policy, either put your file at `/etc/patchctl/baseline.json` (for example with Ansible), set `PATCHCTL_BASELINE` to a path or https URL, or fork the repository: releases built from a fork point at the fork's baseline.

## Development

```sh
make test              # go test -race ./...
make lint              # gofmt, go vet, golangci-lint
make dist VERSION=v0.2.0 BASELINE_URL=https://...   # linux amd64+arm64 + checksums.txt
make baseline-check
```

The project needs Go 1.27.4 and uses the standard library only. All access to the host goes through `internal/sys`, and package managers sit behind `internal/pkgmgr`, so detection, planning and applying are unit-tested against a fake host. The design and the remaining work are in [docs/DESIGN.md](docs/DESIGN.md).

Before a release, apply and roll back on real systems. Containers work if they run an init system: Ubuntu and Alma with systemd (`docker run --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw <image> /sbin/init`), and Alpine with OpenRC.

**Releasing:** `git tag v0.2.0 && git push origin v0.2.0`. The `release` workflow runs the tests, builds the binaries, signs their build provenance, and publishes a GitHub Release with the binaries, `checksums.txt` and `install.sh`.

## Contributing

Issues and pull requests are welcome. CI runs gofmt, `go vet`, golangci-lint, shellcheck and the tests on every pull request; `make lint test` runs the same checks locally. Please report security issues privately, as described in [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
