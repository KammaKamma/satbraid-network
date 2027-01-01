#!/bin/sh
# Installs the SatBraid programs for Linux or macOS from a GitHub release.
#
#   curl -fsSL https://github.com/KammaKamma/satbraid-network/releases/download/v0.3.0/install.sh | sh
#
# What it does: downloads one archive and SHA256SUMS, refuses a mismatch, and copies the programs to
# ~/.local/bin. It needs no root, edits no shell profile and starts nothing.
#
#   SATBRAID_VERSION   release tag to install          (default v0.3.0)
#   SATBRAID_BIN_DIR   where the programs go           (default ~/.local/bin)
set -eu

repo="KammaKamma/satbraid-network"
version="${SATBRAID_VERSION:-v0.3.0}"
bin_dir="${SATBRAID_BIN_DIR:-$HOME/.local/bin}"
base="${SATBRAID_DOWNLOAD_BASE:-https://github.com/$repo/releases/download/$version}"

fail() { echo "install: $1" >&2; exit 1; }

case "$(uname -s)" in
Linux) system=unknown-linux-musl ;;
Darwin) system=apple-darwin ;;
*) fail "unsupported system $(uname -s); on Windows use install.ps1" ;;
esac
case "$(uname -m)" in
x86_64 | amd64) machine=x86_64 ;;
arm64 | aarch64) machine=aarch64 ;;
*) fail "no prebuilt programs for $(uname -m); build from source instead" ;;
esac
name="satbraid-$machine-$system"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cd "$work"
echo "Downloading $name ($version)"
curl -fsSLO "$base/$name.tar.gz" || fail "download failed: $base/$name.tar.gz"
curl -fsSLO "$base/SHA256SUMS" || fail "download failed: $base/SHA256SUMS"

expected="$(awk -v f="$name.tar.gz" '$2 == f || $2 == "*" f {print $1}' SHA256SUMS)"
[ -n "$expected" ] || fail "SHA256SUMS does not list $name.tar.gz"
if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$name.tar.gz" | cut -d' ' -f1)"
else
    actual="$(shasum -a 256 "$name.tar.gz" | cut -d' ' -f1)"
fi
[ "$expected" = "$actual" ] || fail "checksum mismatch: expected $expected, got $actual"
echo "Checksum verified"

tar -xzf "$name.tar.gz"
mkdir -p "$bin_dir"
for program in "$name"/satbraid*; do
    case "$program" in *.conf.example | *.service) continue ;; esac
    # Replace by rename: overwriting a running program in place fails or corrupts it.
    cp "$program" "$bin_dir/.$(basename "$program").new"
    chmod 755 "$bin_dir/.$(basename "$program").new"
    mv "$bin_dir/.$(basename "$program").new" "$bin_dir/$(basename "$program")"
    echo "  $bin_dir/$(basename "$program")"
done

case ":$PATH:" in
*":$bin_dir:"*) ;;
*) echo "Add this to your shell profile:  export PATH=\"$bin_dir:\$PATH\"" ;;
esac
echo "Done. Next: https://github.com/$repo/blob/main/AGENT_SETUP.md"
