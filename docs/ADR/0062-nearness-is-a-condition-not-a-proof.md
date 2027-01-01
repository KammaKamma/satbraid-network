# ADR 0062: Nearness is a condition, not a proof (proposal)

- Status: **Proposed.** Nothing here is built.
- Builds on: ADR-0059 (open list of settlement methods), ADR-0047 (acceptance).
- Ideas this applies to: [SETTLEMENT_IDEAS](../SETTLEMENT_IDEAS.md).

## Context

People want to trade when they meet: hand over gold, or exchange something over Bluetooth or NFC when
two devices are close. The wish behind it is that closeness is proven and everything is encrypted.

## What can be proven

| Claim | Can it be proven? |
| --- | --- |
| Both keys agreed to this deal and this handover | Yes, with two signatures |
| Nobody else can read it | Yes, with the encryption SatBraid already uses for messages |
| The payment arrived | Yes, Lightning shows it to the seller |
| The two devices were close | Only to an honest owner who is there, and only as well as the radio allows |
| The same, to a third person | No. Two people who work together can sign it from anywhere, or lend a key |
| The gold is real | No. Somebody has to test it |

Radio details, because they are often overestimated:

- **Bluetooth can be relayed.** A published attack forwards encrypted Bluetooth packets and adds as
  little as 8 ms, which looks like normal variation. Encryption and time limits did not stop it
  ([NCC Group](https://www.nccgroup.com/research/technical-advisory-ble-proximity-authentication-vulnerable-to-relay-attacks/)).
- **Measured distance can be changed.** Phase-based ranging showed about 2 m at a real distance of about
  90 m ([2022](https://arxiv.org/pdf/2202.06554)). For the time measurement in Bluetooth Channel
  Sounding, researchers shortened the distance by 17 to 19 m, partly in simulation and not yet on
  commercial devices ([2026](https://arxiv.org/html/2605.10632v1)).
- **A QR code can be photographed and forwarded.** NFC needs a few centimetres between two antennas, but
  its content can be forwarded as well.

## Decision proposed

1. **Nearness may only make a program stricter.** "Accept only while the other device is close" is a
   useful switch for an owner. Nearness never pays, never accepts and never raises a limit by itself.
2. **It never becomes an `ObjectiveSettlementProof`.** A log of a meeting is a claim by two parties.
3. **What moves money stays the same**: the buyer looks at the goods and signs the acceptance for
   exactly the next sequence number. The payment goes out within the owner's limits, and the seller
   hands over once it has arrived. So a faked distance gains an attacker nothing.
4. **The local channel is untrusted**, like a relay. Messages over it are signed and encrypted as
   everywhere else, belong to one contract and one milestone, carry a random number from both sides
   and expire after a short time.
5. **No traces in public.** An offer names a region at most. Place and time go in an encrypted message.
   A device does not broadcast a fixed identifier, otherwise people can be followed.
6. It lives in an adapter. The kernel learns nothing about radio.

## Open

- A signed handover receipt: which fields, and whether it is worth more than the acceptance that exists
  already. **UNRESOLVED.**
- How a device without a connection knows that a Lightning payment arrived. It does not; one side has to
  be online. **UNRESOLVED** for places without any network.
- Personal safety. Meeting a stranger who knows that you carry gold is a danger no protocol removes.
