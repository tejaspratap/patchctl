# patchctl design

## Layers

```
cmd/patchctl        main: wires the real host, version, baseline URL and embedded baseline
internal/cli        commands: status, upgrade, plan, apply, rollback, history, baseline
internal/osinfo     /etc/os-release → family (debian, rhel, alpine); init system (systemd, OpenRC, none)
internal/pkgmgr     apt, dnf, apk behind one interface: owner, installed, candidate + origins,
                    upgrade/install/remove commands, save and restore the installed versions
internal/detect     every installed copy of a tool and where it came from (distro, ondrej, remi, nodesource, nvm, …)
internal/upstream   release lines (endoflife.date) + official latest/security data per tool, disk cache
internal/baseline   team baseline.json: parse, validate, check an install, suggest raised minimums
internal/report     status per install (upstream or package-manager judgement + baseline), table/JSON, exit codes
internal/plan       patch and jump options as typed, executable steps (read-only planning)
internal/apply      runs an option: pre-flight, journal, undo stack, automatic rollback, later rollback
internal/sys        the only package that touches the OS; Fake for tests
```

## Status precedence

`eol` > `security` > `below-baseline` > `unapproved` > `update` > `unknown` > `ok`. The worst status sets the exit code.

## Options are executable

`plan` builds each option as a list of typed steps (`check`, `save`, `packages`, `run`, `service`, `edit`, `write`, `port-ini`, `alternative`, `verify`, `hook`). `plan` prints them and `apply` executes the same list, so what you review is what runs.

The executor derives each undo from the step it has just run, and records it in the journal before running the step:

| Step | Undo |
|---|---|
| `packages` (upgrade) | the step's own undo command, if any (for example switching a module stream back), then reinstall the saved packages |
| `packages` (install) | remove the packages |
| `run` | its `Undo` command; `UndoLast` ones (package-list refreshes) run after everything else |
| `service` | depends on the state before: a service the run started is stopped (in order, so it frees its sockets before the old one starts); one that was already running is reloaded or restarted at the very end |
| `edit`, `write`, `port-ini` | put the backed-up file back, or delete a file the run created |
| `alternative` | point it back at the value it had before the run (recorded first, because installing a new PHP or JDK can flip an alternative in auto mode) |

After undoing, the executor probes the original binary. It reports `rolled-back` only if the old version runs again, and `rollback-failed` (exit 5) otherwise.

## Lessons from testing on real hosts

Running every path on Ubuntu 24.04 and AlmaLinux 9 with systemd, and on Alpine 3.24 with OpenRC, found bugs the unit tests could not:

- The ondrej PPA and Alpine keep only their newest build, so the installed version can't be re-downloaded. apt falls back to `dpkg-repack`; apk saves files and database entries.
- Undoing a restart of a service the run had started must stop it. Restarting it again kept the ported pool's socket busy, so the old FPM couldn't start.
- Installing `php8.5-cli` switches the `php` alternative in auto mode before patchctl's own step runs.
- Debian ships `java-1.21.0-openjdk-*` compatibility symlinks. Only the registered alternative paths are accepted.
- PHP 8.5 has no `php8.5-opcache` package (OPcache is built in), and PHP 8.0 merged JSON.
- Alpine has no `/usr/local/sbin`, no bash, and a busybox `sha256sum`: `install.sh` is POSIX sh.

## Remaining work

- Remi's parallel `php83-php-*` packages: a side-by-side jump like the apt one.
- Java and Node line changes on Alpine; distro nginx/docker → vendor repository.
- `patchctl cleanup` to remove an old line once a jump is confirmed.
- Fleet view: an Ansible role that installs a pinned patchctl and collects `status --json` and `history` from every server into one report.
- Have the `baseline-suggest` workflow open the pull request itself instead of failing with an artifact.
