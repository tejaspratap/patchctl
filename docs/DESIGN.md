# patchctl design and roadmap

## Layers

```
cmd/patchctl        main: wires the real host, version, baseline URL and embedded baseline
internal/cli        commands: status, plan, baseline, apply (stub)
internal/detect     what is installed and where it came from (PATH, dpkg-query, apt-cache policy, nvm/fnm dirs)
internal/upstream   release lines (endoflife.date) + official latest/security data per tool, disk cache
internal/baseline   team baseline.json: parse, validate, check an install, suggest raised minimums
internal/report     status per install (upstream or apt judgement + baseline), table/JSON, exit codes
internal/plan       patch and jump options: packages, steps, rollback, blockers (read-only)
internal/sys        the only package that touches the OS; Fake for tests
```

## Status precedence

`eol` > `security` > `below-baseline` > `unapproved` > `update` > `unknown` > `ok`. The worst status sets the exit code.

## Upgrade options

| | Patch | Jump |
|---|---|---|
| Moves to | the newest release in the installed line | the newest release of the target line |
| Target line | the same line | `--line`, else the baseline `target_line`, else the upstream recommendation |
| Risk | low (medium for Docker) | high: applications must be tested first |
| Rollback | reinstall the `.deb` files saved before the change | the old line stays installed side by side; switch back |

Per-tool jump mechanics already encoded in `plan`:
- **php:** install the new line's packages next to the old ones (`php8.3-x` → `php8.4-x`). patchctl flags extensions apt doesn't offer, lists the FPM pool and conf.d files to port, names the nginx files that reference the old socket and any supervisor/cron/systemd files that call the old binary, then switches with `update-alternatives`. For distro PHP, the first step adds the ondrej PPA.
- **node:** for NodeSource installs, switch `node_N.x` in the repo file, install, rebuild native modules and reload pm2. For nvm/fnm, per-user commands that keep the old version installed for rollback. Distro Node is a manual move to NodeSource or nvm.
- **java:** install `temurin-N-jdk` (or `openjdk-N-*`) side by side, switch with `update-alternatives`, and update `JAVA_HOME` references.
- **nginx / docker:** vendor repos ship the next line under the same package names. patchctl blocks the jump if the apt candidate isn't in the target line (for nginx.org, that means switching between stable and mainline). Docker is blocked unless `live-restore` is on.
- **pnpm:** `corepack install -g` or `npm install -g`, plus updating `packageManager` in each app repo.

## Roadmap

### v0.2: `apply --patch`
- Root only, with `flock /run/lock/patchctl.lock`, and an interactive confirmation unless `--yes` is passed.
- **Pre-flight:** config test (`nginx -t`, `php-fpmX.Y -t`), free disk space, and apt lists no more than 1 hour old. Re-check the blockers from `plan`.
- **Snapshot:** save the installed versions into `/var/lib/patchctl/rollback/<tool>-<version>/` and write a `state.json`. Use `apt-get download` when the repo still has them, else `dpkg-repack`: the ondrej PPA keeps only its newest version, so a rollback can't come from that repo.
- **Upgrade:** `apt-get install --only-upgrade pkg=ver…`, run non-interactively, keeping existing config files.
- **Verify:** version probe, config test, `systemctl is-active`, an optional health URL (`/etc/patchctl/health.d/<tool>`), and post-hooks (`/etc/patchctl/hooks.d/<tool>.post`, for example `pm2 reload` as each app user).
- **On failure:** reinstall the saved `.deb` files, verify again, exit non-zero, and log to `/var/log/patchctl.log` and journald.
- Tested on disposable VMs (Multipass or Lima) running Ubuntu 22.04 and 24.04, since Docker containers have no systemd. Then on staging, then prod.

### v0.3: `apply --jump`
- Automate the jump steps above, starting with **php** (the most common case, and it can run side by side) and then java.
- Rollback is a switch back to the old line, which stays installed until someone confirms the new one with `patchctl apply php --jump --confirm`.

### Later
- An Ansible role that installs a pinned patchctl and collects `status --json` from the whole fleet into one report.
- Have the `baseline-suggest` workflow open the pull request itself instead of failing with an artifact.
