#!/usr/bin/env bash
#
# Builds the release programs for one target and packs them into one archive.
#
# Usage: scripts/package.sh <target-triple>      e.g. x86_64-unknown-linux-musl
# Output: dist-release/satbraid-<target>.tar.gz  (.zip for Windows)
#
# The release workflow runs exactly this script, so a local run reproduces what it publishes.
set -euo pipefail

target="${1:?usage: scripts/package.sh <target-triple>}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out="$root/dist-release"
name="satbraid-$target"
stage="$out/$name"

# Compilers record source paths in panic messages and debug information. Remap them, so a build
# never carries the home directory or user name of whoever ran it.
cargo_home="${CARGO_HOME:-$HOME/.cargo}"
rustup_home="${RUSTUP_HOME:-$HOME/.rustup}"
native() { if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else printf '%s' "$1"; fi; }
sep=$'\x1f'
flags="--remap-path-prefix=$(native "$HOME")=/home"
flags+="${sep}--remap-path-prefix=$(native "$cargo_home")=/cargo"
flags+="${sep}--remap-path-prefix=$(native "$rustup_home")=/rustup"
flags+="${sep}--remap-path-prefix=$(native "$root")=/satbraid"
# A static C runtime, so Windows needs no separately installed redistributable.
case "$target" in *windows-msvc) flags+="${sep}-Ctarget-feature=+crt-static" ;; esac
export CARGO_ENCODED_RUSTFLAGS="$flags"
export CARGO_PROFILE_RELEASE_STRIP=symbols
export CARGO_PROFILE_RELEASE_LTO=thin

exe=""
case "$target" in *windows*) exe=".exe" ;; esac

rm -rf "$stage"
mkdir -p "$stage"

build() { # <adapter> <binary>...
    local adapter="$1" binary
    shift
    local args=()
    for binary in "$@"; do args+=(--bin "$binary"); done
    cargo build --release --locked --target "$target" \
        --manifest-path "$root/adapters/$adapter/Cargo.toml" \
        --target-dir "$root/adapters/$adapter/target" "${args[@]}"
    for binary in "$@"; do
        cp "$root/adapters/$adapter/target/$target/release/$binary$exe" "$stage/"
    done
}

build relay satbraid-relay
build nostr satbraid-nostr
build mcp satbraid-mcp
build dashboard satbraid-dashboard
build desktop satbraid-desktop satbraid-desktop-mcp
case "$target" in
*linux*) # The payment host is Linux only (ADR-0046).
    build kernel-host satbraidd satbraidctl
    cp "$root/adapters/kernel-host/deploy/satbraidd.conf.example" "$stage/"
    cp "$root/adapters/kernel-host/deploy/satbraidd.service" "$stage/"
    ;;
esac
cp "$root/LICENSE" "$root/NOTICE" "$root/THIRD_PARTY_NOTICES.md" "$root/README.md" \
    "$root/AGENT_SETUP.md" "$stage/"

# Fail rather than ship a file that names the person who built it.
if [ -n "${HOME:-}" ] && [ "$HOME" != / ] && grep -rlaF -- "$HOME/" "$stage"; then
    echo "error: the files above contain this machine's home directory" >&2
    exit 1
fi

cd "$out"
case "$target" in
*windows*)
    rm -f "$name.zip"
    if command -v 7z >/dev/null 2>&1; then 7z a -bso0 "$name.zip" "$name"; else zip -qr "$name.zip" "$name"; fi
    ;;
*) tar --version 2>/dev/null | grep -q GNU && owner=(--owner=0 --group=0 --numeric-owner) || owner=(--uid 0 --gid 0 --uname "" --gname "")
    tar -czf "$name.tar.gz" "${owner[@]}" "$name" ;;
esac
rm -rf "$stage"
ls -l "$out"
