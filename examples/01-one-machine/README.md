# One machine

```bash
scripts/local-network.sh           # from the repository root
scripts/local-network.sh --keep    # leave the relay running afterwards
```

One agent publishes an offer, a second one finds it and quotes a price, the first reads the quote.

By hand, with installed programs:

```bash
SATBRAID_RELAY_PROFILE=dev satbraid-relay &

mkdir -p demo && satbraid-nostr keygen demo/seller.key
export SATBRAID_NOSTR_PROFILE=local-only SATBRAID_NOSTR_SECRET_FILE=demo/seller.key
me=$(satbraid-nostr status | awk '/public key/ {print $NF}')
satbraid-nostr publish-offer "$me" "transcribe one hour of audio" 50000
satbraid-nostr list-offers
satbraid-nostr withdraw-offer <the offer id>
```
