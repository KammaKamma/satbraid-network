# ADR 0043: Threshold ("all-or-nothing") funding — analysis and options

- Status: **Accepted 2026-09-19** for options C, D and A. The owner decided: **C/D are the
  default, A is opt-in.** Options **B and E are not decided** and remain Proposed — B is a separate
  later decision, E is not actionable. Nothing here is implemented yet; this ADR now authorises
  work on C/D/A within a properly scoped `TASK.md`, and authorises nothing on B or E.
- Date: 2026-09-19
- Supersedes nothing. Resolves the "not verified here / UNRESOLVED" item in
  [ADR-0042](0042-public-goods-bounties-and-sponsored-credit.md) § What this deliberately does not
  solve, by answering its question rather than by building anything.
- Owner instruction 2026-09-19: "Threshold-Funding sauber lösen oder andere Wege finden —
  analysieren, brainstormen, recherchieren, mehrere Optionen möglich."

## The question, stated precisely

*N* funders want: **either** the full target *T* is raised and every funder pays their pledge,
**or** the target is missed and nobody pays anything. No custodian may hold the pooled funds
(ADR-0042 rejected pooled custody; it is the R-10 pattern and a honeypot). ADR-0042 asked whether
*one shared Lightning payment hash across several payers* does this.

## Three results that decide most of the design space

These were checked against the specification and implementation documentation, not assumed.

### F-1 · A shared payment hash gives atomicity *at the payee's option*, never as a guarantee

BOLT 4's `basic_mpp` is exactly the wanted shape: several HTLCs share one `payment_hash`, carry the
same `total_msat`, and the final node "MUST NOT fulfill any HTLCs in the HTLC set" while the sum is
below `total_msat`. Nothing in the spec requires the parts to come from one payer — the final node
matches on `payment_hash`/`payment_secret`/`total_msat`, not on sender. So *N* funders paying one
invoice is mechanically possible today.

But the threshold rule is a **receiver-side SHOULD/MUST in the protocol text, not a consensus or
cryptographic constraint**. The payee holds the preimage; it can fulfil a subset of the set at any
time and keep an under-target amount. Lightning Labs' own documentation states this plainly as the
reason AMP exists: MPP shards share one payment hash and are "prone to only partial settlement".

Consequence: a shared payment hash **cannot** deliver "nobody pays unless the target is reached".
It delivers "nobody pays unless the payee chooses to be paid", which is a different and weaker
statement. Every funder's worst case is: pays their own pledge into an under-funded goal.

### F-2 · Reusing one payment hash across *separate* invoices is a theft vector, not a workaround

The obvious repair — give each funder their own invoice but the same hash, so one preimage release
settles all of them — is unsafe. Any routing node that has already forwarded a payment for that
hash knows the preimage and can claim any later in-flight HTLC carrying it ("free money for
relaying nodes"). Hash reuse also destroys payment privacy and enables wormhole correlation.

Consequence: the *only* sound shared-hash form is a **single invoice with one MPP HTLC set**. Any
design that mints several invoices on one hash is rejected outright, independent of the economics.

### F-3 · The funding window is seconds, not days

BOLT 4 has the final node fail the whole set "after some reasonable timeout", recommending at least
60 seconds from the first HTLC. Senders and routing nodes enforce their own limits, and a held HTLC
locks the liquidity of every hop on every path; `max_cltv_expiry` in lnd was deliberately lowered
toward roughly a week and forwarding nodes force-close rather than tolerate long holds. Holding an
HTLC set open for a human-scale crowdfunding window (hours, days) means inviting force-closes from
every intermediary.

Consequence: a shared-hash funding round is a **commit round on the order of a minute**, not a
campaign. That is unusable for human crowdfunding — and entirely usable for *agents*, which can be
told to fire simultaneously.

## The result that applies to every option, including the on-chain one

**F-4 · A threshold is not evidence of independent demand.** The beneficiary can always supply the
shortfall itself and trigger settlement, paying only fees, because that money returns to it. This
is Assume-Sybil (I-10/I-11) applied to funding: a reached target proves *T was collected*, never
*that N independent actors each valued the good*. No mechanism below fixes this, on-chain or off.
It must be stated in any UI that shows "goal reached", and a reached threshold must never widen a
limit, a reputation figure or a risk parameter (R-4, R-5, ADR-0031).

## Options

### Option A · Coordinated funding round: one hold invoice, one MPP set, many funders

The beneficiary issues one invoice for *T* (`basic_mpp`, optionally a hold invoice). Funders that
signed pledges in a prior off-band phase all pay their share within the same short window. If the
sum reaches `total_msat`, the payee settles the set; otherwise every part fails and no money moves.

- Real all-or-nothing **in the honest case**, with no custodian and no new primitive.
- Bounded downside per F-1: max loss per funder = own pledge; the party who can defect is the one
  the funders chose to fund, and it gains at most the shortfall.
- Only works for machine-speed funders (F-3), small *N*, and sizes that route (MPP part failure
  rate rises with *N* and amount).
- Per-funder receipts are weak: the preimage is shared, so a funder can prove *it* paid (local
  settlement, as the existing `InvoiceAdapter` already treats it) but cannot prove to a third party
  who else did, and the payee cannot prove the composition of the set.
- Griefing: a funder can send a part and stall, tying up everyone's liquidity for the window. Cost
  is bounded by the window length, which is why the window must stay short.

### Option B · On-chain assurance contract (`SIGHASH_ALL|ANYONECANPAY`)

The classic Bitcoin construction (Hearn's Lighthouse): one transaction with a fixed output of *T*
to the beneficiary; each funder signs an input with `ALL|ANYONECANPAY`. The transaction is simply
**invalid** until the inputs sum to *T* — the threshold is enforced by consensus, not by anyone's
good behaviour, which is strictly stronger than Option A.

- No custodian, no new opcode, no covenant. Satisfies the project's "no unactivated opcode" rule.
- Campaign windows of days or weeks; pledges are revocable by spending the input elsewhere, which
  is a feature (a funder can withdraw) and a liveness risk (pledges evaporate near the deadline).
- Costs: on-chain fees per funder input, a dust floor on pledge size, UTXO management, and
  confirmation latency. The output can be a channel open/splice so the proceeds land on Lightning.
- Needs real on-chain key handling — today the project's wallet surface is Lightning/Spark/Ark
  rails, so this is the most new-code-heavy option by a wide margin.

### Option C · Pledges + bounded slices (ADR-0042 as it stands, made explicit)

No threshold primitive at all. Each funder's pledge is an independent, expiring, funder-held offer;
the worker decomposes the goal into milestones each covered by pledges it has actually collected,
and never exposes more than one milestone's cost at a time. "Threshold reached" becomes a purely
informational count of signed pledges in discovery.

- Zero new mechanism, zero new failure mode, works today.
- The real risk moves to *pledge non-performance* (a funder that does not pay when the criterion is
  met), which is handled the way this project handles everything unprovable: bound exposure
  (milestone size) rather than adjudicate. Expiry lapses, it never implies fraud (R-7).
- The cost ADR-0042 already named: fragmentation; a goal that only makes sense fully funded cannot
  be expressed.

### Option D · Threshold as coordination, payment as *N* independent contracts

Middle path, and the one that fits the existing kernel best. The pledge round is collected and
counted off-band (signed pledges, expiry, criterion hash). When the count reaches *T*, each funder
independently forms an ordinary contract and pays over the existing hash-bound invoice path —
**sequentially or in parallel, but each with its own hash, its own reservation and its own
receipt**. Atomicity across funders is not attempted; what is guaranteed is that no funder pays
before the target was *claimed* to be reached, and each funder can verify the pledge set it is
joining.

- Every existing invariant survives untouched: one payment, one hash, one permit, one receipt.
- Failure mode: a funder pays and a later funder does not, leaving partial funding — bounded by
  that funder's own pledge, the same bound Option A gives in its defection case (F-1). The
  difference between A and D is therefore smaller than it first appears: A buys honest-case
  atomicity, not guaranteed atomicity.
- Optional upgrade path: use Option A as an *optimisation* for the commit round when all funders
  are online agents, falling back to D on any MPP failure.

### Option E · Deferred: PTLCs, Spark, Ark

PTLCs would replace the shared hash with a shared point and adaptor signatures. They remove the
correlation/privacy problem and the F-2 hash-reuse vector — but **not F-1**: the payee still
chooses whether to release the scalar, and partial release is still possible. PTLCs remain
proof-of-concept, not deployed. Spark's HTLC mode (`adapters/breez`) inherits F-1 and F-2 as
stated. Ark has no hash-bound receipt for an arkoor payment at all (ADR-0040), so it cannot carry a
threshold round. Nothing here is actionable now; revisit only if PTLC channels ship.

## Rejected outright

- **Several invoices sharing one payment hash** — F-2, theft by on-path nodes. Universal.
- **Pooled escrow / a threshold coordinator that holds funds** — custody, honeypot, R-10. Already
  rejected in ADR-0042; a "threshold" label does not change it.
- **Dominant assurance contracts** (refund bonus if the goal fails) — the bonus must be held by
  someone, so it re-introduces custody, and a Sybil funder farms the bonus by pledging into
  campaigns it knows will fail (I-10). Universal in this form.
- **Treating a reached threshold as a trust, reputation or limit signal** — F-4, R-4, R-5.
- **Punishing a funder whose pledge lapses** — absence is not proof (R-7, I-9).

## Decision (owner, 2026-09-19)

**C/D are the default. A is opt-in. B and E are not decided.**

Binding consequences of that choice:

1. **The default path uses no threshold primitive.** A funding goal is expressed as ADR-0042
   pledges plus bounded milestones (C), with the threshold counted off-band and each funder then
   paying its own ordinary, hash-bound contract (D). One payment, one hash, one permit, one
   receipt — every existing kernel invariant is untouched, and no funder is exposed beyond its own
   pledge at any moment.
2. **A is an optimisation, never a dependency.** A coordinated single-invoice MPP round may be
   offered where all funders are online agents, and **must fall back to D** on any MPP failure,
   timeout or partial-set condition. A configuration in which A is the only available path is not
   permitted: a fresh install with no configuration must fund via C/D.
3. **A's limits are stated to the user, not implied.** Any surface offering A states that its
   atomicity is honest-case only (F-1) and its window is about a minute (F-3). "All-or-nothing"
   must not appear unqualified anywhere in UI, docs or offer metadata for option A.
4. **Never several invoices on one payment hash** (F-2). A's shared-hash form is exactly one
   invoice with one `basic_mpp` HTLC set, and this is a hard constraint on any implementation, not
   a preference.
5. **A reached threshold has zero security weight** (F-4). It may be displayed and counted; it must
   never widen a limit, a reservation, a risk parameter or a reputation figure, under either C/D or
   A (R-4, R-5, ADR-0031).
6. **B stays open as a real choice, not a flag.** The standing "build both, configurable" policy
   covers A-vs-D — they differ in liveness, not in security ceiling. B is not in that class: it is
   the only consensus-enforced threshold and the only option worth building if human-scale campaign
   windows are ever required, and it is a new on-chain signing surface. It needs its own owner
   decision and its own ADR-level treatment before any code.

## UNRESOLVED

- ~~Whether a pledge is a protocol object~~ — **settled 2026-09-20 by
  [ADR-0050](0050-a-pledge-is-a-market-layer-object.md): market layer, nothing in `protocol`.**
- ~~Option A's MPP part-failure rate~~ — **measured 2026-09-20; see the addendum below.**
- Whether Option B's output should pay an address or open/splice a channel.

## Consequences

If A and/or D are accepted: a pledge type and a funding-round state machine in the market/discovery
layer (a claim, never settlement authority), reusing the existing invoice path unchanged; no kernel
dependency edge, no wire-format change, no new opcode, no token, no custodian. If B is accepted:
a new on-chain signing surface, which is a `wallet-policy`/WALLET_SECURITY question before it is a
funding question.

## Addendum, 2026-09-20 — option A's mechanism measured on regtest

This ADR said the "small *N* only" claim was "reasoning, not data, and a regtest study would settle
it cheaply". The study is done, on three real Core Lightning funder nodes each with its own channel
to one payee (`docs/testing/REGTEST_CLN.md` § multi-payer MPP).

**What was observed, stated as what it is: a behaviour characterisation at *N* = 3, one trial per
case. It is not a failure *rate*, and one hop on regtest has no congestion, no competing traffic
and no adversary.**

| Case | Result |
| --- | --- |
| All 3 parts sent (20,000 msat each, shared `payment_secret`, `total_msat` 60,000) | Set completed. Invoice `paid`, 60,000 msat received. |
| Only 2 of 3 parts sent | Payee held the incomplete set, then released it: parts `failed` between **t+60s and t+90s**. Invoice stayed `unpaid`; **payee balance unchanged; no funder lost anything.** |

Three things this settles, and one it does not:

1. **Multi-payer MPP against one ordinary invoice works.** Independent nodes can each pay a part,
   which is option A's core mechanism, and it needs no hold-invoice plugin — the payee's node holds
   the HTLC set until it completes.
2. **An incomplete set pays nothing and costs nobody money.** The failure mode is not partial
   payment; it is the funders' liquidity being locked for the window. That is a **liveness** cost,
   which is what F-1 said the difference between A and D would come down to.
3. **F-3's "seconds, not days" is confirmed empirically**: the observed window was under 90
   seconds, which is the timeout, not a tunable campaign length.
4. **It does not settle whether A is worth building.** A is an opt-in optimisation over a path that
   already exists (C/D, implemented), its window is a minute, and its atomicity is honest-case only.
   That remains the owner's call, exactly as the Decision section says — what has changed is that
   the call can now be made on an observation rather than on an argument.

## Sources

- BOLT 4 § final-node `basic_mpp` requirements — <https://github.com/lightning/bolts/blob/master/04-onion-routing.md>
- Lightning Labs, AMP ("MPP shards share one payment hash … prone to only partial settlement") —
  <https://docs.lightning.engineering/lightning-network-tools/lnd/amp>
- lnd `max_cltv_expiry` lowering — <https://github.com/lightningnetwork/lnd/pull/3348>
- Bitcoin assurance contracts / `ALL|ANYONECANPAY` — <https://en.bitcoin.it/wiki/Dominant_Assurance_Contracts>,
  <https://bcoin.io/guides/crowdfund-tx.html>
- PTLC status — <https://bitcoinops.org/en/topics/ptlc/>
