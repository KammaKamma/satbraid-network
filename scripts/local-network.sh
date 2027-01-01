#!/usr/bin/env bash
#
# Brings up a complete SatBraid discovery network on this machine and drives two agents through
# it: one publishes an offer, the other discovers it and quotes against it. Then it tears
# everything down.
#
# What it is for
# --------------
# Proving the seam, not the pieces. `crates/*` and each adapter have their own tests; what nothing
# else exercises is a real relay process, a real agent process, and a real WebSocket between them.
# This script fails if any of that is broken, which makes it a smoke test as much as a demo.
#
# What it is not
# --------------
# Not a deployment, and not a service. It binds loopback only, stores nothing outside a temporary
# directory it removes on exit, and every process it starts is one it also stops. Nothing here
# installs anything, enables anything at boot, or writes to a path you did not ask for.
#
# The keys below are fixed test keys, committed in the open, and worth nothing. They exist so this
# script is reproducible. Never reuse them for anything that touches real money.
#
# Usage:
#   scripts/local-network.sh            # build if needed, run the whole thing
#   scripts/local-network.sh --keep     # leave the relay running afterwards, print how to stop it
set -euo pipefail

KEEP=0
[ "${1:-}" = "--keep" ] && KEEP=1

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RELAY_DIR="$REPO_ROOT/adapters/relay"
NOSTR_DIR="$REPO_ROOT/adapters/nostr"

# Fixed, worthless, public test keys. See the header.
SELLER_SECRET="1111111111111111111111111111111111111111111111111111111111111111"
BUYER_SECRET="2222222222222222222222222222222222222222222222222222222222222222"

PORT="${SATBRAID_LOCAL_PORT:-7447}"
RELAY_URL="ws://127.0.0.1:$PORT"
WORKDIR="$(mktemp -d)"
RELAY_PID=""

log() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
fail() { printf '\n\033[31mFAILED: %s\033[0m\n' "$*" >&2; exit 1; }

cleanup() {
  local status=$?
  if [ -n "$RELAY_PID" ] && [ "$KEEP" -eq 0 ]; then
    kill "$RELAY_PID" 2>/dev/null || true
    wait "$RELAY_PID" 2>/dev/null || true
  fi
  [ "$KEEP" -eq 0 ] && rm -rf "$WORKDIR"
  exit $status
}
trap cleanup EXIT

# --- build ---------------------------------------------------------------------------------

log "Building the relay and the agent CLI"
(cd "$RELAY_DIR" && cargo build --quiet --bin satbraid-relay)
(cd "$NOSTR_DIR" && cargo build --quiet --bin satbraid-nostr)

RELAY_BIN="$RELAY_DIR/target/debug/satbraid-relay"
AGENT_BIN="$NOSTR_DIR/target/debug/satbraid-nostr"
[ -x "$RELAY_BIN" ] || RELAY_BIN="$RELAY_BIN.exe"
[ -x "$AGENT_BIN" ] || AGENT_BIN="$AGENT_BIN.exe"
[ -x "$RELAY_BIN" ] || fail "relay binary not found at $RELAY_BIN"
[ -x "$AGENT_BIN" ] || fail "agent binary not found at $AGENT_BIN"

# --- the node ------------------------------------------------------------------------------

log "Starting a relay on $RELAY_URL (profile: dev)"
# `dev` is loopback, memory only and deliberately small — see `adapters/relay/src/profile.rs`.
# The plugins narrow it further to the kinds SatBraid uses (1059 carries private messages), which also
# proves the plugin path is wired, not just unit-tested.
SATBRAID_RELAY_PROFILE=dev \
SATBRAID_RELAY_BIND="127.0.0.1:$PORT" \
SATBRAID_RELAY_PLUGINS="kind-allowlist=0,1059,10002,30402,31987,31988;query-narrowing=100" \
  "$RELAY_BIN" >"$WORKDIR/relay.log" 2>&1 &
RELAY_PID=$!

for _ in $(seq 1 50); do
  grep -q "listening on" "$WORKDIR/relay.log" 2>/dev/null && break
  kill -0 "$RELAY_PID" 2>/dev/null || { cat "$WORKDIR/relay.log"; fail "the relay exited at startup"; }
  sleep 0.2
done
grep -q "listening on" "$WORKDIR/relay.log" || { cat "$WORKDIR/relay.log"; fail "the relay never bound $RELAY_URL"; }
sed 's/^/    /' "$WORKDIR/relay.log"

# --- the agents ----------------------------------------------------------------------------

# `local-only` pins loopback, turns NIP-65 discovery off and tolerates the unroutable address
# loopback is. Nothing either agent publishes leaves this machine.
export SATBRAID_NOSTR_PROFILE=local-only
export SATBRAID_NOSTR_RELAYS="$RELAY_URL"

agent() {
  local secret="$1"; shift
  SATBRAID_NOSTR_SECRET="$secret" \
  SATBRAID_NOSTR_RELAY_STORE="$WORKDIR/$secret-book.json" \
    "$AGENT_BIN" "$@"
}

pubkey_of() { agent "$1" status | awk '/public key/ {print $NF}'; }

log "Agent identities"
SELLER_PUBKEY="$(pubkey_of "$SELLER_SECRET")"
BUYER_PUBKEY="$(pubkey_of "$BUYER_SECRET")"
echo "    seller: $SELLER_PUBKEY"
echo "    buyer:  $BUYER_PUBKEY"
[ ${#SELLER_PUBKEY} -eq 64 ] || fail "could not read the seller's public key"

log "Seller publishes an offer"
OFFER_OUT="$(agent "$SELLER_SECRET" publish-offer "$SELLER_PUBKEY" "transcribe one hour of audio" 50000 2>&1)"
echo "$OFFER_OUT" | sed 's/^/    /'
OFFER_ID="$(echo "$OFFER_OUT" | awk '/^offer / {print $2}')"
[ -n "$OFFER_ID" ] || fail "the offer was not published"

log "Buyer discovers it"
LIST_OUT="$(agent "$BUYER_SECRET" list-offers 2>&1)"
echo "$LIST_OUT" | sed 's/^/    /'
echo "$LIST_OUT" | grep -q "$OFFER_ID" \
  || fail "the buyer did not see the offer the seller published — the seam is broken"

log "Buyer quotes against it"
QUOTE_OUT="$(agent "$BUYER_SECRET" quote "$OFFER_ID" "$BUYER_PUBKEY" 45000 2>&1)"
echo "$QUOTE_OUT" | sed 's/^/    /'

log "Seller reads the quotes on its offer"
QUOTES_OUT="$(agent "$SELLER_SECRET" list-quotes "$OFFER_ID" 2>&1)"
echo "$QUOTES_OUT" | sed 's/^/    /'
echo "$QUOTES_OUT" | grep -q "45000" \
  || fail "the seller did not see the buyer's quote"

log "The relay's own view"
sed 's/^/    /' "$WORKDIR/relay.log" | tail -n 5

cat <<'SUMMARY'

  Everything above happened over a real WebSocket between real processes on this machine:
  an offer published, discovered by a second agent, quoted, and the quote read back.

  What this did NOT establish, and cannot:
    - that either agent can do what its offer claims. An offer is a claim (I-10, I-11).
    - that either party will pay or deliver. No contract was formed and no money moved.
    - anything at all about identity. Both keys are public test keys; one key is not one actor.

  A relay's job ends at "well-formed and signed". Everything economic lives in the kernel,
  behind the agent boundary, and none of it was involved here.

SUMMARY

if [ "$KEEP" -eq 1 ]; then
  echo "  The relay is still running as PID $RELAY_PID on $RELAY_URL."
  echo "  Stop it with:  kill $RELAY_PID"
  echo "  Its log and the agents' relay books are in: $WORKDIR"
else
  log "Stopping the relay and removing $WORKDIR"
fi
