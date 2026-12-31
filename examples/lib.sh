# Shared by the example scripts. Sourced, not run.
# shellcheck shell=bash

work="$(mktemp -d)"
relay_pids=()
last_relay_pid=""

say() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
die() { printf '\n\033[31mFAILED: %s\033[0m\n' "$*" >&2; exit 1; }

cleanup() {
    local pid
    for pid in "${relay_pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    rm -rf "$work"
}
trap cleanup EXIT

# Uses installed programs when they are on PATH, otherwise builds them from this checkout.
use_programs() {
    local adapter
    for adapter in "$@"; do
        if ! command -v "satbraid-$adapter" >/dev/null 2>&1; then
            say "Building satbraid-$adapter"
            cargo build --quiet --locked --manifest-path "$root/adapters/$adapter/Cargo.toml" --bin "satbraid-$adapter"
            PATH="$root/adapters/$adapter/target/debug:$PATH"
        fi
    done
    export PATH
}

start_relay() { # <port>
    local port="$1"
    SATBRAID_RELAY_PROFILE=dev SATBRAID_RELAY_BIND="127.0.0.1:$port" \
        satbraid-relay >"$work/relay-$port.log" 2>&1 &
    last_relay_pid=$!
    relay_pids+=("$last_relay_pid")
    for _ in $(seq 1 50); do
        grep -q "listening on" "$work/relay-$port.log" && { echo "relay on ws://127.0.0.1:$port"; return; }
        kill -0 "$last_relay_pid" 2>/dev/null || break
        sleep 0.1
    done
    cat "$work/relay-$port.log" >&2
    die "the relay on port $port did not start"
}

# Creates a key file for a named agent and prints its public key.
new_agent() { satbraid-nostr keygen "$work/$1.key" 2>/dev/null | awk '{print $3}'; }

# Runs satbraid-nostr as a named agent.
as() {
    local name="$1"
    shift
    SATBRAID_NOSTR_SECRET_FILE="$work/$name.key" SATBRAID_NOSTR_RELAY_STORE="$work/$name-relays.json" \
        satbraid-nostr "$@"
}
