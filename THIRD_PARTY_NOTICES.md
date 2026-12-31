# Third-party notices

This project is licensed under Apache-2.0 (`LICENSE`, `NOTICE`). Third-party dependencies keep
their own licenses; this file records them. Policy detail: `docs/LICENSING.md`.

## Policy

A dependency may be added only if its license is compatible with Apache-2.0 distribution and with
proprietary downstream integration. Copyleft licenses that would reach into downstream code
(GPL, AGPL, and LGPL where static linking applies) must be flagged for explicit review before being
added, not added and discussed afterwards.

Add each accepted dependency below with its version and license at the time it was added.

## Current dependencies

Verified 2026-09-06 from `cargo metadata` against `Cargo.lock`. Direct dependencies first,
transitive ones below.

| Crate | Version | License | Depth |
| --- | --- | --- | --- |
| `thiserror` | 1.0.69 | MIT OR Apache-2.0 | direct |
| `serde` | 1.0.230 | MIT OR Apache-2.0 | direct |
| `thiserror-impl` | 1.0.69 | MIT OR Apache-2.0 | transitive |
| `serde_core` | 1.0.230 | MIT OR Apache-2.0 | transitive |
| `serde_derive` | 1.0.230 | MIT OR Apache-2.0 | transitive |
| `proc-macro2` | 1.0.107 | MIT OR Apache-2.0 | transitive |
| `quote` | 1.0.47 | MIT OR Apache-2.0 | transitive |
| `syn` | 2.0.119, 3.0.5 | MIT OR Apache-2.0 | transitive |
| `unicode-ident` | 1.0.24 | (MIT OR Apache-2.0) AND Unicode-3.0 | transitive |

| `sha2` | 0.10.9 | MIT OR Apache-2.0 | direct (`crates/protocol`) |
| `digest` | 0.10.7 | MIT OR Apache-2.0 | transitive |
| `block-buffer` | 0.10.4 | MIT OR Apache-2.0 | transitive |
| `crypto-common` | 0.1.7 | MIT OR Apache-2.0 | transitive |
| `generic-array` | 0.14.7 | MIT | transitive |
| `typenum` | 1.20.1 | MIT OR Apache-2.0 | transitive |
| `cpufeatures` | 0.2.17 | MIT OR Apache-2.0 | transitive |
| `version_check` | 0.9.5 | MIT OR Apache-2.0 | transitive (build-time only) |

`sha2` (RustCrypto) added 2026-09-07, Task 2 part 1 (`crates/protocol/src/encoding/hash.rs`) —
per ADR-0007, SHA-256 is computed via this reviewed library, never hand-rolled.

| `k256` | 0.13.4 | Apache-2.0 OR MIT | direct (`crates/protocol`) |
| `ecdsa` | 0.16.9 | Apache-2.0 OR MIT | transitive |
| `elliptic-curve` | 0.13.8 | Apache-2.0 OR MIT | transitive |
| `sec1` | 0.7.3 | Apache-2.0 OR MIT | transitive |
| `crypto-bigint` | 0.5.5 | Apache-2.0 OR MIT | transitive |
| `der` | 0.7.10 | Apache-2.0 OR MIT | transitive |
| `spki` | 0.7.3 | Apache-2.0 OR MIT | transitive |
| `pkcs8` | 0.10.2 | Apache-2.0 OR MIT | transitive |
| `signature` | 2.2.0 | Apache-2.0 OR MIT | transitive |
| `ff`, `group` | 0.13.1, 0.13.0 | MIT OR Apache-2.0 | transitive |
| `subtle` | 2.6.1 | BSD-3-Clause | transitive |
| `zeroize` | 1.9.0 | Apache-2.0 OR MIT | transitive |
| `base16ct`, `base64ct`, `const-oid` | 0.2.0, 1.8.3, 0.9.6 | Apache-2.0 OR MIT | transitive |
| `getrandom`, `rand_core` (0.2/0.6 lineage, distinct from `proptest`'s dev-only 0.9 lineage) | 0.2.17, 0.6.4 | MIT OR Apache-2.0 | transitive |

`k256` (RustCrypto, pure Rust — no C library binding, unlike the alternative `secp256k1`/
libsecp256k1 binding) added 2026-09-07, Task 2 part 6 (`crates/protocol/src/encoding/
signature.rs`) — per ADR-0007, BIP-340 Schnorr **verification** (never signing; no private-key
handling anywhere in this crate) is computed via this reviewed library. `subtle`'s BSD-3-Clause
license is the first of this project's dependencies to use that license — still Apache-2.0
compatible and permits proprietary downstream integration, already covered by `deny.toml`'s
`allow` list.

All are Apache-2.0 compatible and permit proprietary downstream integration. Nothing is flagged for
review. Confirmed via `cargo deny check licenses`: clean.

One note: `unicode-ident` carries a conjunctive `AND Unicode-3.0` term, so its Unicode data license
applies in addition to the MIT/Apache choice. Unicode-3.0 is permissive and imposes only attribution
— but it is a second obligation, not an alternative, and a distribution audit should carry it
through rather than collapsing it to "MIT OR Apache-2.0".

`serde_json` is used by the market index and appears in the resolved root tree. Its current
transitives (`itoa`, `memchr`, and `zmij`) carry MIT/Apache-2.0, Unlicense/MIT, and MIT terms.

## Dev-dependencies (test-only, not shipped in a built artifact)

Added 2026-09-06 (Task 14, `crates/risk` and `crates/wallet-policy`) to close the property-testing
gap `CLAUDE.md` § Development gate names for the risk engine and wallet policy.

| Crate | Version | License |
| --- | --- | --- |
| `proptest` | 1.11.0 | MIT OR Apache-2.0 |

`proptest` pulls in a sizeable transitive dev-dependency tree (`rand`, `rand_chacha`, `rand_core`,
`rand_xorshift`, `bit-set`, `bit-vec`, `rusty-fork`, `tempfile`, `regex-syntax`, `zerocopy` and
others) — all `[dev-dependencies]` only, so none of them reach a built artifact. `cargo deny check
licenses` covers this tree the same as production dependencies (it does not distinguish dev from
production deps) and passed clean at the time this was added: `licenses ok`, no flagged license
across the full resolved tree.

## `adapters/nostr` dependencies

`adapters/nostr` is its own Cargo workspace and is **not** covered by the root workspace's
`cargo deny` run, so its tree is recorded separately here and must be checked separately.

| Crate | Direct version | Licence |
| --- | --- | --- |
| `k256` | 0.13 | Apache-2.0 OR MIT |
| `sha2` | 0.10 | MIT OR Apache-2.0 |
| `serde_json` | 1 | MIT OR Apache-2.0 |
| `tungstenite` | 0.24 | MIT OR Apache-2.0 |
| `url` | 2 | MIT OR Apache-2.0 |
| `rustls` | 0.23 (feature `ring`) | Apache-2.0 OR ISC OR MIT |
| `hkdf` | 0.12 | MIT OR Apache-2.0 |
| `hmac` | 0.12 | MIT OR Apache-2.0 |
| `chacha20` | 0.9 | MIT OR Apache-2.0 |
| `base64` | 0.22 | MIT OR Apache-2.0 |
| `getrandom` | 0.2 | MIT OR Apache-2.0 |

`rustls` is pinned directly, with the `ring` provider, because `tungstenite`'s TLS feature does not
select a crypto provider and rustls 0.23 panics at first use when it cannot determine one — every
`wss://` connection failed until this was added. `hkdf`/`hmac`/`chacha20`/`base64`/`getrandom` are
the NIP-44 v2 primitives; per ADR-0007 the cryptography comes from reviewed RustCrypto crates and
only the composition is written here, which is why it is tested against the official NIP-44
vectors.

`tungstenite` with `rustls-tls-native-roots` pulls in the largest part of the transitive tree
(`rustls`, `rustls-native-certs`, `ring`, `webpki`, plus the `windows-sys` family on this
platform). The full resolved tree was re-scanned on 2026-09-08 after these additions with
`cargo tree --format "{l}"`: every licence present is one of Apache-2.0, MIT, ISC,
BSD-2-Clause, BSD-3-Clause, Unicode-3.0, or Unlicense — **no MPL, GPL, LGPL, AGPL, CDDL or EPL
anywhere in the tree**, so nothing here is Apache-2.0-incompatible.

`webpki-roots` was deliberately **not** used, though it is the more common choice for a TLS root
store: it is MPL-2.0, and `CLAUDE.md` asks that a restrictive or Apache-2.0-questionable licence be
flagged for review rather than added. `rustls-native-certs` (Apache-2.0 OR ISC OR MIT) uses the
operating system's own root store and avoids the question entirely.

## `adapters/relay` dependencies

Also its own workspace, also outside the root `cargo deny` run.

| Crate | Direct version | Licence |
| --- | --- | --- |
| `satbraid-nostr` | path | Apache-2.0 (this project) |
| `serde_json` | 1 | MIT OR Apache-2.0 |
| `tungstenite` | 0.24 (no TLS features) | MIT OR Apache-2.0 |

A strict subset of `adapters/nostr`'s tree: `tungstenite` is taken without any TLS feature, since a
relay terminates plain WebSocket and TLS belongs in front of it (a reverse proxy) if it is exposed.
Nothing new enters the dependency graph.

**Not yet automated.** `deny.toml` and the CI workflow cover the root workspace only; extending
either to the adapter workspaces (`adapters/mcp`, `adapters/nostr`, `adapters/relay`) is an open
item, so these tables are currently the only record for them.

## `adapters/desktop` dependencies

| Crate | Version | License | Depth |
| --- | --- | --- | --- |
| `rustix` | 1.1.7 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | direct, Unix only |

It ends a sandboxed process group without starting an outside `kill` program.

## `adapters/desktop/ui` — Tauri UI shell (ADR-0013), 2026-09-08

First Node.js/npm dependency anywhere in this repository (`@tauri-apps/cli`, dev-only) plus a large
Rust dependency tree pulled in by `tauri`/`wry`/`tao` (webview embedding, windowing). Scanned via
`cargo metadata` against the generated `Cargo.lock`: every transitive dependency is
MIT/Apache-2.0/BSD/ISC/Zlib/Unicode-licensed **except** `cssparser`, `cssparser-macros`,
`dtoa-short`, `option-ext`, and `selectors` (all `MPL-2.0`, pulled in transitively through
`wry`'s CSS/selector-matching stack, not a direct dependency choice made here). **Flagged per
CLAUDE.md rather than silently added**: MPL-2.0 is file-level (not project-level) copyleft —
modifications to an MPL-licensed *file itself* would need to stay MPL/be made available, but
combining it with Apache-2.0 code in one binary is permitted and does not relicense the rest of the
binary. No file from any of these five crates is modified here, so the practical obligation is
"none," but this is recorded for review rather than assumed. `deny.toml`/CI license enforcement
does not yet cover `adapters/desktop` or its `ui/` sub-crate — same open item `adapters/mcp`'s
section above already notes for the other adapter workspaces.

## Enforcement

Automated as of 2026-09-06: `.github/workflows/ci.yml` runs `cargo deny check` (licenses,
advisories, bans, sources) on every push and pull request, configured in `deny.toml`. Path
dependencies between this workspace's own crates are explicitly allowed as wildcards
(`allow-wildcard-paths`) — they carry no version requirement by nature, which is not the
supply-chain risk the wildcard ban targets; a wildcard *registry* dependency is still rejected.
This table itself is still updated by hand when a dependency changes — `cargo deny` catches a
policy violation, not a stale table — so re-run `cargo metadata` against `Cargo.lock` and update
the rows above whenever a dependency is added, removed, or upgraded.

## Lightning adapter — 2026-09-09

Versions and licenses from the standalone adapters/lightning/Cargo.lock and cargo metadata.
Direct additions: lightning-invoice (BOLT11 parsing) and bitcoin (hashes/node keys).
Existing thiserror and SatBraid primitives are reused. No new dependency enters the root kernel.

Full resolved adapter inventory (including optional/platform packages in its lockfile):

- arrayvec 0.7.8: MIT OR Apache-2.0.
- base58ck 0.1.101: CC0-1.0.
- bech32 0.11.1: MIT.
- bitcoin 0.32.102: CC0-1.0.
- bitcoin_hashes 0.14.101: CC0-1.0.
- bitcoin-consensus-encoding 1.2.0: CC0-1.0.
- bitcoin-internals 0.6.0: CC0-1.0.
- bitcoin-io 0.1.101: CC0-1.0.
- bitcoin-units 0.1.101: CC0-1.0.
- cc 1.4.5: MIT OR Apache-2.0.
- find-msvc-tools 0.1.12: MIT OR Apache-2.0.
- hex_lit 0.1.1: MITNFA.
- hex-conservative 0.2.3: CC0-1.0.
- hex-conservative 1.3.0: CC0-1.0.
- lightning-invoice 0.34.1: MIT OR Apache-2.0.
- lightning-types 0.3.5: MIT OR Apache-2.0.
- proc-macro2 1.0.107: MIT OR Apache-2.0.
- quote 1.0.47: MIT OR Apache-2.0.
- secp256k1 0.29.1: CC0-1.0.
- secp256k1-sys 0.10.1: CC0-1.0.
- serde 1.0.229: MIT OR Apache-2.0.
- serde_core 1.0.229: MIT OR Apache-2.0.
- serde_derive 1.0.229: MIT OR Apache-2.0.
- shlex 2.0.1: MIT OR Apache-2.0.
- syn 2.0.119: MIT OR Apache-2.0.
- syn 3.0.5: MIT OR Apache-2.0.
- thiserror 1.0.69: MIT OR Apache-2.0.
- thiserror-impl 1.0.69: MIT OR Apache-2.0.
- unicode-ident 1.0.24: (MIT OR Apache-2.0) AND Unicode-3.0.

The rust-bitcoin/secp256k1 family uses CC0-1.0. hex_lit uses MITNFA:
https://spdx.org/licenses/MITNFA.html (reviewed 2026-09-09). It permits commercial distribution
and requires retaining notices plus removing/replacing original bug-report contacts for
substantially functionality-altered distributions. We use it unmodified. Neither is copyleft.
Retain those terms in distribution notices; MITNFA is not silently relabeled MIT.
The secp256k1 C binding is inside the reviewed dependency; SatBraid continues to forbid unsafe
code in its own crates. This inventory is not a vulnerability audit.

### Seller-binding dependency changes — 2026-09-09

Payments adds dev-only k256 for synthetic signature tests (already a production dependency of
protocol). The Lightning adapter now depends on payments/protocol and reuses their inventoried
RustCrypto signature stack. Additional resolved adapter entries or MSRV-selected versions:

- base16ct 0.2.0: Apache-2.0 OR MIT.
- base64ct 1.6.0: Apache-2.0 OR MIT.
- block-buffer 0.10.4: MIT OR Apache-2.0.
- cfg-if 1.0.4: MIT OR Apache-2.0.
- const-oid 0.9.6: Apache-2.0 OR MIT.
- cpufeatures 0.2.17: MIT OR Apache-2.0.
- crypto-bigint 0.5.5: Apache-2.0 OR MIT.
- crypto-common 0.1.6: MIT OR Apache-2.0.
- der 0.7.10: Apache-2.0 OR MIT.
- digest 0.10.7: MIT OR Apache-2.0.
- ecdsa 0.16.9: Apache-2.0 OR MIT.
- elliptic-curve 0.13.8: Apache-2.0 OR MIT.
- ff 0.13.1: MIT/Apache-2.0.
- generic-array 0.14.9: MIT.
- getrandom 0.2.17: MIT OR Apache-2.0.
- group 0.13.0: MIT/Apache-2.0.
- k256 0.13.4: Apache-2.0 OR MIT.
- libc 0.2.189: MIT OR Apache-2.0.
- once_cell 1.21.4: MIT OR Apache-2.0.
- pkcs8 0.10.2: Apache-2.0 OR MIT.
- rand_core 0.6.4: MIT OR Apache-2.0.
- sec1 0.7.3: Apache-2.0 OR MIT.
- sha2 0.10.9: MIT OR Apache-2.0.
- signature 2.2.0: Apache-2.0 OR MIT.
- spki 0.7.3: Apache-2.0 OR MIT.
- subtle 2.6.1: BSD-3-Clause.
- typenum 1.20.1: MIT OR Apache-2.0.
- version_check 0.9.5: MIT/Apache-2.0.
- wasi 0.11.1+wasi-snapshot-preview1: Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT.
- zeroize 1.8.1: Apache-2.0 OR MIT.

Adapter-only lockfile selection: zeroize 1.8.1 and base64ct 1.6.0 keep actual Rust 1.75
compatibility; root previously resolved 1.9.0/1.8.3 requiring Rust 1.85. Root compatibility
was not changed by this task. No new production dependency family entered the kernel.

Kernel invoice admission reuses existing sha2 0.10.9 directly in payments and dev-only in core
for SHA-256 receipt checks/vectors. Payments now depends inward on wallet-policy and risk;
the Lightning adapter depends inward on those crates, with core/contracts as dev dependencies.
No new third-party package or license family is added by these edges (ADR-0020).

### Durable payment journal dependency — 2026-09-10

- fs2 0.4.3: MIT OR Apache-2.0.

Core uses fs2 only for a lifetime-held exclusive operating-system file lock around the payment
journal. SHA-256 framing reuses the already inventoried sha2 dependency. No new cryptographic
primitive, network stack or copyleft license is introduced (ADR-0022).

fs2 resolves `winapi` 0.3.9 plus target packages 0.4.0 on Windows; all are MIT/Apache-2.0.

### Core Lightning RPC transport dependency — 2026-09-10

The standalone Lightning adapter now directly uses serde_json 1.0.151 (MIT OR Apache-2.0) for
bounded Core Lightning JSON-RPC messages. Its additional resolved entries are itoa 1.0.18
(MIT OR Apache-2.0), memchr 2.8.3 (Unlicense OR MIT), and zmij 1.0.23 (MIT). These packages already
use license families permitted by ADR-0007. Direct Unix sockets come from the standard library;
no HTTP/TLS, shell, credential or async-runtime dependency is added (ADR-0023).

### Hardened kernel host dependency — 2026-09-11

The standalone Linux `adapters/kernel-host` crate uses `nix` 0.27.1 (MIT) as a safe wrapper around
Unix `SO_PEERCRED`; the crate continues to forbid unsafe code. Its newly resolved production
transitives are `bitflags` 2.13.2 (MIT OR Apache-2.0), `memoffset` 0.9.1 (MIT) and `autocfg` 1.5.1
(Apache-2.0 OR MIT). `libc` 0.2.189 was already inventoried. No network stack, crypto primitive,
shell integration or copyleft license is introduced (ADR-0026). Adapter-only pins of `zeroize`
1.8.1 and dev-only `base64ct` 1.6.0 retain compatibility with Rust 1.75.

## `adapters/ark` dependencies — 2026-09-19 (ADR-0039 Phase A)

Standalone adapter workspace; nothing here enters the root kernel workspace or any sibling adapter.
Direct dependencies: `bark-wallet` 0.7.1 (MIT, exact-pinned, crates.io; default features off,
`sqlite-bundled` + `native` + `tls-native-roots` + `rand` on), `lightning-invoice` =0.34.1 (MIT OR
Apache-2.0, same pin as `adapters/lightning`), `bitcoin` 0.32.7 (CC0-1.0), `tokio` 1 (MIT), `anyhow`
1 and `serde_json` 1 (MIT OR Apache-2.0), `thiserror` 1 (MIT OR Apache-2.0); dev: `chrono` 0.4
(MIT OR Apache-2.0).

`bark-wallet` brings its siblings `ark-lib`, `bark-common`, `bark-runtime`, `bark-server-rpc`,
`bark-bitcoin-ext` (all 0.7.1 except one 0.5.0 duplicate; all MIT), plus `bdk_wallet`/`bdk_chain`/
`bdk_esplora` (MIT OR Apache-2.0), `rusqlite` 0.31 + `libsqlite3-sys` (MIT, SQLite compiled in),
`tonic`/`prost` (MIT / Apache-2.0), `lnurl-rs` (MIT), `lightning` 0.2.x (MIT OR Apache-2.0),
`bip39` (CC0-1.0), `rustls`/`ring` (Apache-2.0 OR ISC OR MIT / Apache-2.0 AND ISC), `zstd`
(MIT; `zstd-safe`/`zstd-sys` BSD-3-Clause). The resolved production tree (about 350 crates, from
`cargo tree -e normal --format "{p} {l}"`) is entirely MIT, Apache-2.0, BSD-2/3-Clause, ISC,
CC0-1.0, Unicode-3.0, Zlib, Unlicense or BSL-1.0 alternatives — **no GPL, LGPL, AGPL, MPL, CDDL or
EPL**.

Flagged for reviewer attention (permissive, not Apache-2.0-incompatible, recorded rather than
silently accepted):
- `webpki-roots` 1.0.9 — **CDLA-Permissive-2.0** (CA root data; permits use/redistribution, requires
  keeping the license text with the data). Reached via the TLS stack.
- `hex_lit` 0.1.1 — **MITNFA** (MIT plus a no-false-attribution clause; transitive via `bitcoin`).
- `bip39`, `bitcoin`, `secp256k1-sys` — CC0-1.0 (public-domain dedication).
- `encoding_rs` — (Apache-2.0 OR MIT) AND BSD-3-Clause.

Maturity (not a licence issue, recorded here because it is a dependency risk): `bark-wallet`
describes itself as beta software whose updates may corrupt wallet state; see
`adapters/ark/README.md` and ADR-0039. Building needs `protoc` on the host.

## II-Agent compatibility test environment — 2026-09-23

The production connector uses only Python's standard library. Its optional subprocess integration
test uses `integrations/ii-agent/requirements-test.txt`: FastMCP 2.10.6 (Apache-2.0), MCP 1.12.4,
Pydantic 2.11.7, pydantic-settings 2.12.0 and AnyIO 4.12.1 (MIT), Starlette 0.46.2 and HTTPX 0.28.1
(BSD-3-Clause). These dependencies do not enter the Rust kernel or ship as part of its binaries.

**Flagged for license review:** the installed test environment includes transitive `certifi`
2026.7.22 under **MPL-2.0**, a file-level copyleft license. It is existing test tooling, not a new
kernel dependency. Do not bundle a Python environment or modified certifi files without reviewing
its redistribution/source-notice obligations. Direct compatibility pins are not a complete
transitive lockfile; a fresh resolution must be reviewed before redistribution.
