#!/usr/bin/env bash
#
# Three relays, two agents, and one relay that dies halfway through. Shows what several relays buy:
# an offer stays discoverable when one relay is gone. It is an availability property, not trust.
#
# Usage: examples/02-three-relays/run.sh
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=examples/lib.sh
. "$root/examples/lib.sh"
use_programs relay nostr

start_relay 7551
start_relay 7552
start_relay 7553
# shellcheck disable=SC2154 # set by examples/lib.sh
victim="$last_relay_pid"

export SATBRAID_NOSTR_PROFILE=local-only
export SATBRAID_NOSTR_RELAYS="ws://127.0.0.1:7551,ws://127.0.0.1:7552,ws://127.0.0.1:7553"
export SATBRAID_NOSTR_MIN_PUBLISH_SUCCESS=2

say "Two agents create their own transport keys"
seller="$(new_agent seller)"
buyer="$(new_agent buyer)"
echo "seller $seller"
echo "buyer  $buyer"

say "The seller publishes; at least two of three relays must accept"
offer="$(as seller publish-offer "$seller" "translate 1000 words, German to English" 80000 | awk '/^offer /{print $2}')"
echo "offer $offer"

say "One relay goes down"
kill "$victim"
wait "$victim" 2>/dev/null || true

say "The buyer still finds the offer through the other two"
# shellcheck disable=SC2154 # set by examples/lib.sh
as buyer list-offers | tee "$work/offers.txt"
grep -q "$offer" "$work/offers.txt" || die "the offer disappeared with one relay"

say "Publishing still meets the threshold of two"
as buyer quote "$offer" "$buyer" 75000

say "Requiring all three now fails loudly instead of pretending"
if SATBRAID_NOSTR_MIN_PUBLISH_SUCCESS=3 as buyer quote "$offer" "$buyer" 76000; then
    die "a publish that met only two of three relays reported success"
fi
say "OK"
