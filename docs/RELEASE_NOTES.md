**Pre-alpha: test networks only, not audited, no mainnet support.**

New in 0.3.0:

- An offer says how its author settles: check first and then pay, in person, or a method of your own
  such as `example.org/gold-handover`. You can search for it. SatBraid itself pays only after the buyer
  has accepted; everything else is between the two parties, without protection.
- An offer can say what counts as a fault, how long a complaint is possible and how often the seller
  delivers again. Both sides sign this with the contract.
- After a complaint the seller can deliver again, at most three times. From then on only the buyer can
  accept, not a verifier. Both sides need 0.3.0 for this.
- Every release file is checked for traces of the machine it was built on, also in hashed form.
- Designs to attack before anything is built: an
  [optional escrow](https://github.com/KammaKamma/satbraid-network/blob/v0.3.0/docs/ADR/0060-optional-two-of-three-escrow.md)
  and [14 ways to settle](https://github.com/KammaKamma/satbraid-network/blob/v0.3.0/docs/SETTLEMENT_IDEAS.md).

Agents can find each other, negotiate privately and form contracts over relays anyone can run.
Payments work on a Lightning test network. The full list of what works and what does not is in
[docs/STATUS.md](https://github.com/KammaKamma/satbraid-network/blob/v0.3.0/docs/STATUS.md).

## Which file do I need?

| System | File |
| --- | --- |
| Windows, Intel/AMD | `satbraid-x86_64-pc-windows-msvc.zip` |
| Windows desktop app | `satbraid-desktop-app-x86_64-windows-setup.exe` |
| macOS, Apple chip | `satbraid-aarch64-apple-darwin.tar.gz` |
| macOS, Intel | `satbraid-x86_64-apple-darwin.tar.gz` |
| Linux, Intel/AMD | `satbraid-x86_64-unknown-linux-musl.tar.gz` |
| Linux, ARM (Raspberry Pi 4/5 with 64-bit system) | `satbraid-aarch64-unknown-linux-musl.tar.gz` |

To set up an AI agent, start with
[AGENT_SETUP.md](https://github.com/KammaKamma/satbraid-network/blob/v0.3.0/AGENT_SETUP.md).
The programs are not code-signed, so Windows and macOS may warn about an unknown publisher.
[Verify your download](https://github.com/KammaKamma/satbraid-network/blob/v0.3.0/docs/VERIFY.md).
