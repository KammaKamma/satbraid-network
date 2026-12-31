# Regtest Core Lightning: the first real SatBraid payment

**2026-09-20. 50,000 msat moved between two Core Lightning nodes, driven by `satbraidd`.** Before
this run, every rail in this repository had been compiled and unit-tested and none had ever moved
a satoshi. This is [COMPLETION_PLAN](../COMPLETION_PLAN.md) § P3-1 for the CLN rail.

The test is `adapters/kernel-host/tests/live_cln_regtest.rs`, `#[ignore]`d and environment-gated.
This file is what makes it reproducible.

## What the run proved

Independently verified at the nodes afterwards, not merely reported by the code under test:

| Check | Result |
| --- | --- |
| Payee channel balance | `0` → `50000` msat |
| Payee `listinvoices` | `status: paid`, `amount_received_msat: 50000` |
| Payer `listpays` | `status: complete`, `amount_sent_msat: 50000`, preimage present |
| Daemon | `PaymentStatus::Succeeded`, and still `Succeeded` after a restart |
| Replay | refused, before the rail was touched, both before and after the restart |

The full chain ran: a published offer folded into a contract (ADR-0044) → opened in a real
`satbraidd` over its real socket → milestone delivered with its artifact digest (ADR-0047) →
accepted by the buyer → seller-signed payment binding → **a real payment over a real channel** →
receipt re-derived → daemon killed and restarted → settlement still recorded.

## The failure path, which matters more

A rail that works when everything works has not been tested. The second run stopped the payee and
tried to pay it:

| Check | Result |
| --- | --- |
| `pay_invoice` | refused — no success reported |
| `payment_status` | **`Uncertain`** — not `NotAdmitted`, not `Succeeded` |
| Retry, same milestone | refused |
| After a daemon restart | still `Uncertain`, still refused |
| Payee's invoice afterwards | `unpaid`; payee balance unchanged |

That is the invariant the whole payment design exists for. The kernel cannot know whether an HTLC
is still in flight somewhere, so it refuses to treat "the dispatch failed" as "nothing happened":
the attempt stays spent and the exposure stays reserved. Treating a failure as a fresh start is
precisely how a double payment gets made. It had never been checked against a real node.

Reproduce it by stopping the payee before running
`a_payment_to_an_unreachable_payee_is_never_silently_retryable`:

```bash
$LN2 stop
SATBRAID_LIVE_CLN_RPC=/tmp/lab/ln1/regtest/lightning-rpc \
SATBRAID_LIVE_BOLT11="$INV_TO_STOPPED_PAYEE" \
  cargo test --test live_cln_regtest a_payment_to_an_unreachable -- --ignored --nocapture
```

## Multi-payer MPP (ADR-0043 option A's mechanism)

The same lab, extended to three funder nodes each with a channel to one payee, settles ADR-0043's
second UNRESOLVED. Each funder sends its own part of one invoice with the shared `payment_secret`
and the set's `total_msat`:

```bash
# Three funders: nodes 1, 3, 4. Payee: node 2. One invoice, three parts.
INV=$($LN2 invoice 60000 "mpp-$(date +%s)" "multi payer mpp trial")
HASH=$(echo "$INV" | jq -r .payment_hash); SECRET=$(echo "$INV" | jq -r .payment_secret)
# For each funder i (partid 1..3), with SCID its channel to the payee:
lightning-cli -k sendpay route="[{\"id\":\"$PAYEE\",\"channel\":\"$SCID\",\"direction\":0,\
  \"amount_msat\":20000,\"delay\":18,\"style\":\"tlv\"}]" \
  payment_hash=$HASH amount_msat=60000 payment_secret=$SECRET partid=$i groupid=1
```

| Case | Result |
| --- | --- |
| All 3 parts | Invoice `paid`, 60,000 msat received |
| 2 of 3 parts | Parts held, then `failed` between t+60s and t+90s. Invoice `unpaid`, payee balance unchanged, no funder out of pocket |

So an incomplete set costs liquidity for under ninety seconds, not money. The numbers and what they
do and do not license are in ADR-0043's 2026-09-20 addendum.

## What it does not prove

- **Nothing about mainnet.** Regtest is a network where blocks are free and the payee is you.
  Every row of [MAINNET_GATE.md](../security/MAINNET_GATE.md) is still the operator's to satisfy,
  including anchor independence and time-source authenticity, which this run did not touch.
- **Nothing about routing or liquidity.** One hop, one channel, no competition for it.
- **Nothing about the other rails.** Breez/Spark needs credentials; Ark needs a signet server.
  Both remain unrun.

## Reproducing it

Neither node is packaged for this environment, and the prebuilt downloads are blocked, so both are
built from source. That took about fifteen minutes on four cores.

```bash
# Build dependencies
apt-get install -y build-essential cmake pkg-config autoconf automake libtool \
  libevent-dev libboost-dev libboost-system-dev libboost-filesystem-dev \
  libsqlite3-dev libsodium-dev zlib1g-dev gettext python3 python3-pip python3-mako
pip install grpcio-tools          # Core Lightning's build needs grpc_tools.protoc

# Bitcoin Core (v28.1 is autotools; 29+ moved to CMake)
git clone --depth 1 --branch v28.1 https://github.com/bitcoin/bitcoin.git /tmp/bitcoin
cd /tmp/bitcoin && ./autogen.sh
./configure --disable-tests --disable-bench --disable-fuzz-binary --without-gui \
  --with-sqlite=yes --without-bdb
make -j"$(nproc)"

# Core Lightning
git clone --depth 1 --branch v24.11.1 https://github.com/ElementsProject/lightning.git /tmp/lightning
cd /tmp/lightning && ./configure --disable-rust --disable-valgrind && make -j"$(nproc)"
```

```bash
# bitcoind, regtest, with a funded wallet
mkdir -p /tmp/lab/bitcoin
printf 'regtest=1\nserver=1\ntxindex=1\nfallbackfee=0.0002\n[regtest]\nrpcuser=lab\nrpcpassword=labpass\nrpcport=18443\n' \
  > /tmp/lab/bitcoin/bitcoin.conf
/tmp/bitcoin/src/bitcoind -datadir=/tmp/lab/bitcoin -daemon
BCLI="/tmp/bitcoin/src/bitcoin-cli -datadir=/tmp/lab/bitcoin"
$BCLI createwallet lab
$BCLI generatetoaddress 101 "$($BCLI getnewaddress)"

# Two lightningd nodes. --bitcoin-cli is required: bcli looks for `bitcoin-cli` on PATH and
# reports only "exec failed: Bad file descriptor" when it is not there.
for n in 1 2; do
  mkdir -p /tmp/lab/ln$n
  /tmp/lightning/lightningd/lightningd --network=regtest --lightning-dir=/tmp/lab/ln$n \
    --bitcoin-cli=/tmp/bitcoin/src/bitcoin-cli --bitcoin-datadir=/tmp/lab/bitcoin \
    --bitcoin-rpcuser=lab --bitcoin-rpcpassword=labpass --bitcoin-rpcport=18443 \
    --addr=127.0.0.1:$((9735+n)) --alias=node$n --log-file=/tmp/lab/ln$n/log --daemon
done

# Fund node1 and open a channel to node2
LN1="/tmp/lightning/cli/lightning-cli --network=regtest --lightning-dir=/tmp/lab/ln1"
LN2="/tmp/lightning/cli/lightning-cli --network=regtest --lightning-dir=/tmp/lab/ln2"
$BCLI sendtoaddress "$($LN1 newaddr | jq -r .bech32)" 1
$BCLI generatetoaddress 6 "$($BCLI getnewaddress)"
$LN1 connect "$($LN2 getinfo | jq -r .id)" 127.0.0.1 9737
$LN1 fundchannel "$($LN2 getinfo | jq -r .id)" 500000
$BCLI generatetoaddress 6 "$($BCLI getnewaddress)"   # wait for CHANNELD_NORMAL
```

```bash
# The invoice. Its description must be PLAINTEXT and must equal the test's DESCRIPTION constant,
# because the daemon pins that string's hash and `xpay` has no parameter to carry the plaintext a
# hashed description would need.
INV=$($LN2 invoice 50000 "satbraid-live-$(date +%s)" "SatBraid live regtest milestone" | jq -r .bolt11)

cd adapters/kernel-host
SATBRAID_LIVE_CLN_RPC=/tmp/lab/ln1/regtest/lightning-rpc \
SATBRAID_LIVE_BOLT11="$INV" \
  cargo test --test live_cln_regtest -- --ignored --nocapture
```

## Things this run taught, which cost time to find

- **`--bitcoin-cli` is not optional** when `bitcoin-cli` is not on `PATH`, and the failure message
  (`exec failed: Bad file descriptor`) does not suggest the cause.
- **`xpay` refuses hashed-description invoices.** `ClnRpcExecutor` refuses them before any RPC for
  that reason, so the invoice must carry the description as plaintext.
- **`max_fee_msat` is a fee allowance added on top of the amount**, not a ceiling on the payment —
  the kernel reserves `amount + max_fee`.
- The daemon logs `connection refused: kernel host authentication failed` once per start during
  this test. That is the test's own readiness probe, which connects and disconnects without
  authenticating; the daemon is correctly refusing it.
