#!/usr/bin/env bash
#
# Runs the checks `.github/workflows/ci.yml` runs, in a Linux container, on this machine.
#
# Use it before opening a pull request when you want more than `scripts/bootstrap.sh`: it adds the
# declared MSRV (1.75), cargo-deny and, on request, the fuzz targets. It runs on one machine and one
# architecture, so it does not replace the CI matrix.
#
# Usage:
#   scripts/ci-local.sh              # everything except fuzz (fast path, ~10 min cold)
#   scripts/ci-local.sh --fuzz       # everything, including a 60s run of each fuzz target
#   scripts/ci-local.sh --only-fuzz  # just the fuzz job
#   scripts/ci-local.sh --native     # run on this machine instead of in a container
#
# Docker gives a clean machine and is the default. `--native` runs the same checks directly on a
# Linux host without a Docker daemon.
#
# `--native` installs nothing with apt: it checks for protoc and clang and says which job will
# fail without them, rather than assuming root.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="rust:1.98"
CACHE_VOLUME="satbraid-ci-local-cargo"

WITH_FUZZ=0
ONLY_FUZZ=0
case "${1:-}" in
  --fuzz) WITH_FUZZ=1 ;;
  --only-fuzz) ONLY_FUZZ=1; WITH_FUZZ=1 ;;
  --native) NATIVE=1 ;;
  --native-fuzz) NATIVE=1; WITH_FUZZ=1 ;;
  "") ;;
  *) echo "usage: $0 [--fuzz|--only-fuzz|--native|--native-fuzz]" >&2; exit 2 ;;
esac

NATIVE="${NATIVE:-0}"

if [ "$NATIVE" -eq 0 ]; then
  command -v docker >/dev/null || {
    echo "docker is required, or use --native to run the same checks on this machine" >&2
    exit 1
  }
  # The binary existing is not the daemon running, and the difference is a confusing failure
  # several minutes later rather than immediately.
  docker info >/dev/null 2>&1 || {
    echo "the docker daemon is not usable; re-run with --native to check this machine instead" >&2
    exit 1
  }
fi

# On Git Bash, Docker's path translation mangles container-side paths. Disable it.
export MSYS_NO_PATHCONV=1

INNER="$(mktemp "$REPO_ROOT/.ci-local-inner.XXXXXX.sh")"
trap 'rm -f "$INNER"' EXIT

cat >"$INNER" <<INNER_EOF
set -euo pipefail
WITH_FUZZ=$WITH_FUZZ
ONLY_FUZZ=$ONLY_FUZZ
NATIVE=$NATIVE
REPO=$( [ "$NATIVE" -eq 1 ] && echo "$REPO_ROOT" || echo /repo )
INNER_EOF

cat >>"$INNER" <<'INNER_EOF'

FAILED=()
step() { printf '\n\033[1m=== %s ===\033[0m\n' "$*"; }
record() { FAILED+=("$1"); printf '\033[31mFAILED: %s\033[0m\n' "$1"; }
try() { local label="$1"; shift; if "$@"; then echo "  ok: $label"; else record "$label"; fi; }

export CARGO_TERM_COLOR=always
export DEBIAN_FRONTEND=noninteractive

if [ "$NATIVE" -eq 1 ]; then
  step "Running natively on this machine (no container)"
  # Nothing is installed here: assuming root on someone's workstation is not this script's place.
  for tool in protoc clang; do
    command -v "$tool" >/dev/null || echo "  note: $tool not found — the jobs needing it will fail"
  done
else
  step "Preparing the container"
  apt-get update -qq
  # protobuf-compiler: adapters/ark and adapters/breez. clang: the fuzz targets' sanitizer runtime.
  apt-get install -y -qq protobuf-compiler clang >/dev/null
fi
rustup component add rustfmt clippy >/dev/null 2>&1
rustc --version

# --- the three gate commands, per workspace ---------------------------------------------------

gate() {
  local dir="$1" label="$2" scope="$3"
  step "$label"
  pushd "$dir" >/dev/null
  try "$label: fmt"    cargo fmt --all -- --check
  if [ "$scope" = "workspace" ]; then
    try "$label: clippy" cargo clippy --workspace --all-targets -- -D warnings
    try "$label: test"   cargo test --workspace
  else
    try "$label: clippy" cargo clippy --all-targets -- -D warnings
    try "$label: test"   cargo test
  fi
  popd >/dev/null
}

if [ "$ONLY_FUZZ" -eq 0 ]; then
  # 1. Root workspace on stable, on Linux.
  gate "$REPO" "root workspace (stable, linux)" workspace

  # 2. Root workspace on the declared MSRV. This is the check nothing local does: 1.98 accepts
  #    strictly more than 1.75, so an MSRV break compiles fine on a developer's machine.
  step "root workspace (MSRV 1.75)"
  if rustup toolchain install 1.75 --profile minimal -c rustfmt,clippy >/dev/null 2>&1; then
    pushd "$REPO" >/dev/null
    try "MSRV 1.75: clippy" cargo +1.75 clippy --workspace --all-targets -- -D warnings
    try "MSRV 1.75: test"   cargo +1.75 test --workspace
    popd >/dev/null
  else
    record "MSRV 1.75: toolchain could not be installed"
  fi

  # 3. Every adapter workspace. Each is its own Cargo workspace root on purpose — the kernel
  #    workspace must never gain a dependency edge on an adapter — so --workspace never reaches
  #    them and each needs its own gate.
  for dir in "$REPO"/adapters/*/; do
    [ -f "$dir/Cargo.toml" ] || continue
    gate "$dir" "$(basename "$dir")" crate
  done

  # 4. Licences, advisories, bans. Nothing else in the repository checks these.
  step "cargo-deny (licenses, advisories, bans)"
  if cargo install cargo-deny --locked >/dev/null 2>&1; then
    pushd "$REPO" >/dev/null
    try "cargo-deny" cargo deny check
    popd >/dev/null
  else
    record "cargo-deny: could not be installed"
  fi
fi

# 5. Fuzz targets. Detached workspaces; no gate command compiles them.
if [ "$WITH_FUZZ" -eq 1 ]; then
  step "fuzz targets (build + 60s smoke run each)"
  rustup toolchain install nightly --profile minimal >/dev/null 2>&1
  if cargo +nightly install cargo-fuzz --locked >/dev/null 2>&1; then
    pushd "$REPO" >/dev/null
    try "fuzz" ./scripts/fuzz.sh 60
    popd >/dev/null
  else
    record "cargo-fuzz: could not be installed"
  fi
fi

# --- verdict ------------------------------------------------------------------------------------

printf '\n\033[1m=== Result ===\033[0m\n'
if [ ${#FAILED[@]} -eq 0 ]; then
  echo "All checks passed."
  echo
  echo "Not covered here, and still unchecked: the Windows Tauri desktop job, every non-x86_64"
  echo "architecture, and anything that only shows up on a clean machine. This is one container"
  echo "on one developer's machine, not CI."
  exit 0
fi
printf '\033[31m%d check(s) failed:\033[0m\n' "${#FAILED[@]}"
printf '  - %s\n' "${FAILED[@]}"
exit 1
INNER_EOF

if [ "$NATIVE" -eq 1 ]; then
  echo "Running the CI-equivalent checks natively. Weaker than the container: this machine is not"
  echo "a clean one, and whatever is installed here is part of the result."
  exec bash "$INNER"
fi

echo "Running the CI-equivalent checks in $IMAGE. This is slow on a cold cache."
docker run --rm \
  -v "$(cygpath -w "$REPO_ROOT" 2>/dev/null || echo "$REPO_ROOT"):/repo" \
  -v "$CACHE_VOLUME:/usr/local/cargo/registry" \
  -w /repo \
  "$IMAGE" bash "/repo/$(basename "$INNER")"
