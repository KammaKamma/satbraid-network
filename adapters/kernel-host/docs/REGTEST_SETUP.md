# Bitcoin Core & Core Lightning Regtest Environment Setup

This document provides exact, step-by-step instructions for standing up a local Bitcoin Core (`bitcoind`) regtest node and two Core Lightning (`lightningd`) nodes to run the integration test in `adapters/kernel-host/tests/approved_cln_regtest.rs`.

---

## 1. Prerequisites

On Ubuntu 24.04 LTS (x86_64), ensure basic tools and required shared libraries are installed:

```bash
sudo apt-get update && sudo apt-get install -y curl tar jq sha256sum libpq5
```

---

## 2. Download and Verify Binaries

Create a disposable directory for binaries and download verified release archives.

### Bitcoin Core 27.0
```bash
mkdir -p /tmp/regtest-bin
cd /tmp/regtest-bin

curl -sSLO https://bitcoincore.org/bin/bitcoin-core-27.0/bitcoin-27.0-x86_64-linux-gnu.tar.gz
curl -sSLO https://bitcoincore.org/bin/bitcoin-core-27.0/SHA256SUMS

grep "bitcoin-27.0-x86_64-linux-gnu.tar.gz" SHA256SUMS | sha256sum -c -
tar -xzf bitcoin-27.0-x86_64-linux-gnu.tar.gz
```

### Core Lightning v26.06.7
```bash
curl -sSLO https://github.com/ElementsProject/lightning/releases/download/v26.06.7/clightning-v26.06.7-Ubuntu-24.04-amd64.tar.xz
curl -sSLO https://github.com/ElementsProject/lightning/releases/download/v26.06.7/SHA256SUMS-v26.06.7

grep "clightning-v26.06.7-Ubuntu-24.04-amd64.tar.xz" SHA256SUMS-v26.06.7 | sha256sum -c -
tar -xJf clightning-v26.06.7-Ubuntu-24.04-amd64.tar.xz
```

---

## 3. Launch Bitcoin Core and Core Lightning Nodes

Create data directories and launch the daemons in `regtest` mode.

```bash
mkdir -p /tmp/regtest-data/bitcoin /tmp/regtest-data/cln1 /tmp/regtest-data/cln2

# Set PATH to local binaries
export PATH="/tmp/regtest-bin/bitcoin-27.0/bin:/tmp/regtest-bin/usr/bin:$PATH"

# 1. Start bitcoind
bitcoind -regtest \
  -datadir=/tmp/regtest-data/bitcoin \
  -rpcuser=satbraid \
  -rpcpassword=satbraidpass \
  -rpcport=18443 \
  -fallbackfee=0.0002 \
  -daemon

# Wait for bitcoind RPC
until bitcoin-cli -regtest -datadir=/tmp/regtest-data/bitcoin -rpcuser=satbraid -rpcpassword=satbraidpass getblockchaininfo >/dev/null 2>&1; do
    sleep 0.5
done

# 2. Create wallet & mine initial 101 blocks
bitcoin-cli -regtest -datadir=/tmp/regtest-data/bitcoin -rpcuser=satbraid -rpcpassword=satbraidpass createwallet "regtestwallet"
MINING_ADDR=$(bitcoin-cli -regtest -datadir=/tmp/regtest-data/bitcoin -rpcuser=satbraid -rpcpassword=satbraidpass getnewaddress)
bitcoin-cli -regtest -datadir=/tmp/regtest-data/bitcoin -rpcuser=satbraid -rpcpassword=satbraidpass generatetoaddress 101 "$MINING_ADDR"

# 3. Start CLN1 (Payer Node)
lightningd --network=regtest \
  --lightning-dir=/tmp/regtest-data/cln1 \
  --bitcoin-rpcuser=satbraid \
  --bitcoin-rpcpassword=satbraidpass \
  --bitcoin-rpcport=18443 \
  --bitcoin-datadir=/tmp/regtest-data/bitcoin \
  --addr=127.0.0.1:9735 \
  --log-file=/tmp/regtest-data/cln1/lightningd.log \
  --daemon

# 4. Start CLN2 (Payee Node)
lightningd --network=regtest \
  --lightning-dir=/tmp/regtest-data/cln2 \
  --bitcoin-rpcuser=satbraid \
  --bitcoin-rpcpassword=satbraidpass \
  --bitcoin-rpcport=18443 \
  --bitcoin-datadir=/tmp/regtest-data/bitcoin \
  --addr=127.0.0.1:9737 \
  --grpc-port=9738 \
  --log-file=/tmp/regtest-data/cln2/lightningd.log \
  --daemon

# Wait for both CLN node RPCs
until lightning-cli --network=regtest --lightning-dir=/tmp/regtest-data/cln1 getinfo >/dev/null 2>&1; do sleep 0.5; done
until lightning-cli --network=regtest --lightning-dir=/tmp/regtest-data/cln2 getinfo >/dev/null 2>&1; do sleep 0.5; done
```

---

## 4. Fund CLN1 and Establish Active Channel to CLN2

```bash
BITCOIN_CLI="bitcoin-cli -regtest -datadir=/tmp/regtest-data/bitcoin -rpcuser=satbraid -rpcpassword=satbraidpass"
CLN1_CLI="lightning-cli --network=regtest --lightning-dir=/tmp/regtest-data/cln1"
CLN2_CLI="lightning-cli --network=regtest --lightning-dir=/tmp/regtest-data/cln2"

# 1. Get CLN1 funding address & send 10 BTC
CLN1_ADDR=$($CLN1_CLI newaddr | grep -o 'bcrt1q[a-z0-9]*' | head -n1)
$BITCOIN_CLI sendtoaddress "$CLN1_ADDR" 10.0
$BITCOIN_CLI generatetoaddress 6 "$MINING_ADDR"

# 2. Connect CLN1 to CLN2
CLN2_ID=$($CLN2_CLI getinfo | jq -r '.id')
$CLN1_CLI connect "$CLN2_ID@127.0.0.1:9737"

# 3. Fund channel from CLN1 to CLN2 (1,000,000 sat capacity)
$CLN1_CLI fundchannel "$CLN2_ID" 1000000

# 4. Mine 110 blocks to confirm funding transaction and lockin
$BITCOIN_CLI generatetoaddress 110 "$MINING_ADDR" >/dev/null
sleep 3

# Verify channel state is CHANNELD_NORMAL
$CLN1_CLI listpeerchannels | jq -r '.channels[0].state'
# Output should be: CHANNELD_NORMAL
```

---

## 5. Generate Invoice & Run Integration Test

```bash
# 1. Generate 50,000 msat BOLT11 invoice on CLN2
INVOICE=$($CLN2_CLI invoice 50000msat "satbraid-regtest-$(date +%s)" "SatBraid live approved host settlement" | jq -r '.bolt11')

# 2. Export environment variables expected by the test
export SATBRAID_CLN_PAYER_RPC="/tmp/regtest-data/cln1/regtest/lightning-rpc"
export SATBRAID_CLN_BOLT11="$INVOICE"

# 3. Run the integration test
cd adapters/kernel-host
cargo test --test approved_cln_regtest -- --ignored
```

Expected test output:
```text
running 1 test
test signed_approval_settles_once_through_separate_host_and_survives_restart ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.19s
```

---

## 6. Teardown Process

To stop all nodes and remove temporary data:

```bash
lightning-cli --network=regtest --lightning-dir=/tmp/regtest-data/cln1 stop
lightning-cli --network=regtest --lightning-dir=/tmp/regtest-data/cln2 stop
bitcoin-cli -regtest -datadir=/tmp/regtest-data/bitcoin -rpcuser=satbraid -rpcpassword=satbraidpass stop
rm -rf /tmp/regtest-bin /tmp/regtest-data
```
