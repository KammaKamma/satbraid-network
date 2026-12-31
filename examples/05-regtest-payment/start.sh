#!/usr/bin/env bash
#
# Starts satbraidd on regtest with small limits and no payment rail: every request is validated and
# nothing can be paid. Linux only.
#
# Usage: examples/05-regtest-payment/start.sh [folder]
#        CHECK_ONLY=1 validates the configuration and exits.
set -euo pipefail

[ "$(uname -s)" = Linux ] || { echo "satbraidd runs on Linux only; use WSL2 on Windows" >&2; exit 1; }
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
dir="${1:-$(mktemp -d)}"

if ! command -v satbraidd >/dev/null 2>&1; then
    cargo build --quiet --locked --manifest-path "$root/adapters/kernel-host/Cargo.toml" --bins
    PATH="$root/adapters/kernel-host/target/debug:$PATH"
fi

umask 077
mkdir -p "$dir/state" "$dir/anchors"
if [ ! -f "$dir/capability" ]; then
    od -An -tx1 -N32 /dev/urandom | tr -d ' \n' >"$dir/capability"
fi
cat >"$dir/satbraidd.conf" <<CONF
state_dir = $dir/state
anchor_dir = $dir/anchors
capability_file = $dir/capability
allowed_peer_uid = $(id -u)
network = regtest
invoice_description = SatBraid milestone settlement
rail = none
max_fee_msat = 5000
max_single_payment_msat = 100000
h_contract_msat = 200000
h_counterparty_msat = 300000
h_global_msat = 400000
h_daily_msat = 500000
human_approval_threshold_msat = 90000
authorization_lifetime_secs = 60
CONF

satbraidd --config "$dir/satbraidd.conf" --check
[ "${CHECK_ONLY:-0}" = 1 ] && exit 0

echo
echo "To connect an agent, set these for satbraid-mcp:"
echo "  SATBRAID_KERNEL_CAPABILITY_FILE=$dir/capability"
echo "  SATBRAID_KERNEL_SOCKET=<the socket printed below>"
echo
exec satbraidd --config "$dir/satbraidd.conf" --remove-stale-socket
