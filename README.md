# patchctl

Run it on a server to see which runtimes need patching, and how to move them forward.

```
$ patchctl status
baseline: https://raw.githubusercontent.com/tejaspratap/patchctl/main/baseline.json (updated 2026-11-23)

TOOL            INSTALLED  SOURCE      LATEST SECURITY  LATEST IN LINE  BASELINE MIN  TARGET LINE  LINE EOL    STATUS
php             8.3.14     ondrej      8.3.37           8.3.37          8.3.37        8.4          2027-12-31  SECURITY
nginx           1.24.0     distro      -                -               apt           1.30         2024-04-23  ok
node (webapp)   20.11.0    nvm         20.20.2          20.20.2         not approved  24           2026-04-30  EOL
pnpm            10.30.0    npm-global  10.34.5          10.34.9         10.34.5       10           2027-04-30  SECURITY

$ patchctl plan php          # both options: [1] PATCH within 8.3, [2] JUMP to 8.4
$ patchctl plan php --patch  # only the patch
$ patchctl plan php --jump --line 8.4
```

Supported tools: **php, nginx, node, java, docker, pnpm**. patchctl is a single static Go binary with no runtime dependencies.

> **Status:** `status`, `plan` and `baseline` work today and are read-only. `apply` is not implemented yet: `--patch` arrives in v0.2 and `--jump` in v0.3 (see [docs/DESIGN.md](docs/DESIGN.md)). Until then, `plan` prints the exact packages, steps and rollback to run by hand.

## Install

Every [release](https://github.com/tejaspratap/patchctl/releases) has Linux binaries for amd64 and arm64, a `checksums.txt` and an install script.

```bash
curl -fsSLO https://github.com/tejaspratap/patchctl/releases/latest/download/install.sh
less install.sh          # read it before running it as root
sudo bash install.sh     # or a specific release: sudo bash install.sh v0.1.0
```

**To upgrade later:** `sudo patchctl-install` (or `sudo patchctl-install v0.2.0`).

What `install.sh` does:
1. Detects amd64 or arm64.
2. Resolves `latest` to a release tag, so the binary and the checksums always come from the same release.
3. Downloads the binary and `checksums.txt` over HTTPS only, and refuses to install on a checksum mismatch.
4. Installs `/usr/local/bin/patchctl`.
5. Installs itself as `/usr/local/sbin/patchctl-install`.

**Verifying the build (optional):** release binaries carry a signed [build provenance attestation](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations). It proves a binary was built by this repository's release workflow from the tagged commit:

```bash
gh attestation verify /usr/local/bin/patchctl --repo tejaspratap/patchctl
```

The servers need outbound HTTPS to GitHub and to the data sources listed below, plus the `ca-certificates` package. If they have no network access, fill the cache once and then run with `--offline`, or copy `baseline.json` to `/etc/patchctl/baseline.json`.

## Commands

| Command | What it does |
|---|---|
| `patchctl status [--json] [--all-users] [--tool php,node]` | Shows every installed tool against upstream data and the team baseline. `--all-users` adds per-user nvm/fnm Node installs (needs root to read `/home`). |
| `patchctl plan <tool> [--patch \| --jump] [--line X] [--json]` | Shows the upgrade options: the exact apt packages, steps, rollback and blockers. |
| `patchctl baseline show` | Prints the baseline in effect and where it was loaded from. |
| `patchctl baseline check <file>` | Validates a baseline file (CI runs this). |
| `patchctl baseline suggest [--latest] [--write f] [--exit-code]` | Proposes raised minimums from upstream security data. |
| `patchctl version` | Prints the version. |

Common flags: `--baseline <path|https-url>`, `--no-baseline`, `--no-cache`, `--offline`.

### Exit codes (`status`)

| Code | Meaning |
|---|---|
| 0 | Everything is fine. |
| 1 | patchctl itself failed. |
| 2 | An optional update is available, or a tool could not be evaluated. |
| 3 | **Action required:** a security fix, an end-of-life line, a version below the baseline minimum, or an unapproved line. |

## The columns

- **LATEST SECURITY**: the newest release in the installed line that fixes a known vulnerability, i.e. the minimum safe version. It comes from each tool's own source (table below). `no feed` means the tool publishes no machine-readable security data.
- **LATEST IN LINE**: the newest release in the installed line.
- **BASELINE MIN**: the team's minimum for that line, from `baseline.json`. It shows `not approved` when the line isn't allowed, and `apt` when distro packages are accepted.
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

### Distro packages are judged by apt

Ubuntu and Debian backport security fixes without changing the upstream version. For example, `nginx 1.24.0-2ubuntu7.21` is patched even though it reports 1.24.0. So for distro packages (`SOURCE` = `distro`), patchctl compares apt's installed version with apt's candidate, and leaves the upstream columns blank. Run `sudo apt-get update` first; patchctl warns when the apt lists are more than a day old.

## The team baseline (`baseline.json`)

This file holds your team's recommended versions. You edit it in the repo through pull requests whenever you want:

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
| `allow_distro` | Whether Ubuntu/Debian archive packages are acceptable for this tool. Those packages are judged by apt instead of by the minimums. |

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

```bash
make test              # go test -race ./...
make lint              # gofmt, go vet, golangci-lint
make dist VERSION=v0.1.0 BASELINE_URL=https://...   # linux amd64+arm64 + checksums.txt
make baseline-check
```

The project needs Go 1.27.4 and uses the standard library only. All access to the host goes through `internal/sys`, so detection and planning are unit-tested against a fake host.

**Releasing:** `git tag v0.1.0 && git push origin v0.1.0`. The `release` workflow runs the tests, builds the binaries, signs their build provenance, and publishes a GitHub Release with the binaries, `checksums.txt` and `install.sh`.

## Contributing

Issues and pull requests are welcome. CI runs gofmt, `go vet`, golangci-lint, shellcheck and the tests on every pull request; `make lint test` runs the same checks locally. Please report security issues privately, as described in [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
