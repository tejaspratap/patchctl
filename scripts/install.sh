#!/bin/sh
# Install or upgrade patchctl from GitHub Releases. POSIX sh, so it runs on
# Ubuntu/Debian, RHEL/CentOS/Alma/Rocky and Alpine (busybox) alike.
#
#   First install:   sudo sh install.sh [version]
#   Upgrade later:   sudo patchctl-install [version]
#
# version defaults to the newest release. The binary is checked against the
# release's checksums.txt before it is installed.
#
# The release workflow fills in @REPO@ when it publishes this script; an
# unrendered copy needs PATCHCTL_REPO=owner/name. PATCHCTL_GITHUB_URL points
# at a GitHub Enterprise server or a mirror (default https://github.com).
set -eu
# pipefail is not POSIX, but every shell we target has it.
# shellcheck disable=SC3040
(set -o pipefail) 2>/dev/null && set -o pipefail

REPO="${PATCHCTL_REPO:-@REPO@}"
GITHUB="${PATCHCTL_GITHUB_URL:-https://github.com}"
VER="${1:-latest}"
DEST=/usr/local/bin/patchctl
SELF=/usr/local/sbin/patchctl-install

die() {
  echo "patchctl-install: $*" >&2
  exit 1
}
fetch() { curl -fsSL --proto '=https' --tlsv1.2 --retry 3 "$@"; }

[ "$(id -u)" -eq 0 ] || die "run as root (sudo or doas)"
echo "$REPO" | grep -Eq '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$' || die "set PATCHCTL_REPO=owner/name (this copy was not published by a release)"
case "$GITHUB" in https://*) ;; *) die "PATCHCTL_GITHUB_URL must be https" ;; esac
echo "$VER" | grep -Eq '^(latest|v[0-9]+\.[0-9]+\.[0-9]+)$' || die "version must be 'latest' or vX.Y.Z, got '$VER'"
command -v curl >/dev/null || die "curl is required (apt-get install -y curl | dnf install -y curl | apk add curl)"
command -v sha256sum >/dev/null || die "sha256sum is required (coreutils or busybox)"

case "$(uname -m)" in
  x86_64) ARCH=amd64 ;;
  aarch64 | arm64) ARCH=arm64 ;;
  *) die "unsupported architecture: $(uname -m)" ;;
esac
BIN="patchctl_linux_${ARCH}"

# Resolve "latest" to a tag once, so the binary and checksums.txt are
# guaranteed to come from the same release.
if [ "$VER" = latest ]; then
  url="$(fetch -I -o /dev/null -w '%{url_effective}' "$GITHUB/$REPO/releases/latest")" ||
    die "cannot reach $GITHUB/$REPO/releases/latest"
  VER="${url##*/}"
  echo "$VER" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$' || die "no release found at $GITHUB/$REPO/releases"
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

BASE="$GITHUB/$REPO/releases/download/$VER"
for f in "$BIN" checksums.txt; do
  fetch -o "$WORK/$f" "$BASE/$f" || die "download failed: $BASE/$f"
done
want="$(awk -v f="$BIN" '$2 == f { print $1 }' "$WORK/checksums.txt")"
got="$(sha256sum "$WORK/$BIN" | awk '{ print $1 }')"
[ -n "$want" ] || die "checksums.txt has no entry for $BIN"
[ "$want" = "$got" ] || die "checksum mismatch: refusing to install"

install -d -m 0755 "${DEST%/*}" "${SELF%/*}" # Alpine has no /usr/local/sbin
install -m 0755 "$WORK/$BIN" "$DEST"
# Keep a copy of this script so upgrades are one command.
if [ "$(readlink -f "$0")" != "$SELF" ] && [ -f "$0" ]; then
  sed -e "s|@REPO@|${REPO}|" "$0" >"$WORK/self"
  install -m 0755 "$WORK/self" "$SELF"
fi
echo "installed patchctl $("$DEST" version) ($VER) to $DEST (upgrade later with: patchctl-install)"
