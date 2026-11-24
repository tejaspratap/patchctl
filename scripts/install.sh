#!/usr/bin/env bash
# Install or upgrade patchctl from GitHub Releases.
#
#   First install:   sudo bash install.sh [version]
#   Upgrade later:   sudo patchctl-install [version]
#
# version defaults to the newest release. The binary is checked against the
# release's checksums.txt before it is installed.
#
# The release workflow fills in @REPO@ when it publishes this script; an
# unrendered copy needs PATCHCTL_REPO=owner/name. PATCHCTL_GITHUB_URL points
# at a GitHub Enterprise server or a mirror (default https://github.com).
set -euo pipefail

REPO="${PATCHCTL_REPO:-@REPO@}"
GITHUB="${PATCHCTL_GITHUB_URL:-https://github.com}"
VER="${1:-latest}"
DEST=/usr/local/bin/patchctl
SELF=/usr/local/sbin/patchctl-install

die() { echo "patchctl-install: $*" >&2; exit 1; }
fetch() { curl -fsSL --proto '=https' --tlsv1.2 --retry 3 "$@"; }

[[ $EUID -eq 0 ]] || die "run as root (sudo)"
[[ $REPO =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || die "set PATCHCTL_REPO=owner/name (this copy was not published by a release)"
[[ $GITHUB == https://* ]] || die "PATCHCTL_GITHUB_URL must be https"
[[ $VER =~ ^(latest|v[0-9]+\.[0-9]+\.[0-9]+)$ ]] || die "version must be 'latest' or vX.Y.Z, got '$VER'"
command -v curl >/dev/null || die "curl is required (apt-get install -y curl ca-certificates)"
command -v sha256sum >/dev/null || die "sha256sum is required (coreutils)"

case "$(uname -m)" in
  x86_64) ARCH=amd64 ;;
  aarch64 | arm64) ARCH=arm64 ;;
  *) die "unsupported architecture: $(uname -m)" ;;
esac
BIN="patchctl_linux_${ARCH}"

# Resolve "latest" to a tag once, so the binary and checksums.txt are
# guaranteed to come from the same release.
if [[ $VER == latest ]]; then
  url="$(fetch -I -o /dev/null -w '%{url_effective}' "$GITHUB/$REPO/releases/latest")" ||
    die "cannot reach $GITHUB/$REPO/releases/latest"
  VER="${url##*/}"
  [[ $VER =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "no release found at $GITHUB/$REPO/releases"
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

BASE="$GITHUB/$REPO/releases/download/$VER"
for f in "$BIN" checksums.txt; do
  fetch -o "$WORK/$f" "$BASE/$f" || die "download failed: $BASE/$f"
done
(cd "$WORK" && sha256sum --check --ignore-missing --strict --quiet checksums.txt) || die "checksum mismatch: refusing to install"

install -m 0755 "$WORK/$BIN" "$DEST"
# Keep a copy of this script so upgrades are one command.
if [[ "$(readlink -f "$0")" != "$SELF" && -f $0 ]]; then
  sed -e "s|@REPO@|${REPO}|" "$0" >"$WORK/self"
  install -m 0755 "$WORK/self" "$SELF"
fi
echo "installed patchctl $("$DEST" version) to $DEST (upgrade later with: sudo patchctl-install)"
