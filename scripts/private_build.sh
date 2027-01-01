# shellcheck shell=bash
# Source this before building files for other people. Compilers record source paths in panic messages
# and debug information; this replaces them, so a build never carries the home directory or user name
# of whoever ran it. Needs $root, the checkout.
: "${root:?}"
native() { if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else printf '%s' "$1"; fi; }
sep=$'\x1f'
flags="--remap-path-prefix=$(native "$HOME")=/home"
flags+="${sep}--remap-path-prefix=$(native "${CARGO_HOME:-$HOME/.cargo}")=/cargo"
flags+="${sep}--remap-path-prefix=$(native "${RUSTUP_HOME:-$HOME/.rustup}")=/rustup"
flags+="${sep}--remap-path-prefix=$(native "$root")=/satbraid"
export CARGO_ENCODED_RUSTFLAGS="$flags"
export CARGO_PROFILE_RELEASE_STRIP=symbols
if [ -z "${GITHUB_ACTIONS:-}" ]; then
    echo "note: publish only files built by the release workflow. Cargo mixes the checkout path into" >&2
    echo "      hashes that no check can find, so a file built on your own computer stays yours." >&2
fi
