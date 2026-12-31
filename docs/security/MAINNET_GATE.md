# The mainnet gate

**This is a checklist to satisfy, not a task to complete.** Nothing in this repository can tick
these items; every one of them is discharged by a deploying operator, in their environment, and
several can only be discharged by someone spending real money to find out.

It exists because "mainnet support" is not a feature to be implemented. Mainnet is *unrepresentable*
in this codebase — `satbraid_lightning::Network` has no mainnet variant and `satbraidd` refuses the
word — and the right time to remove that refusal is when every row below reads **satisfied**, in a
specific deployment, on the record.

Derived from [DEPLOYMENT_BOUNDARY_REVIEW](DEPLOYMENT_BOUNDARY_REVIEW.md) §  "Concrete external
trust assumptions per component" and [COMPLETION_PLAN](../COMPLETION_PLAN.md) § P3-3. The status
column is the **repository's** status as of 2026-09-20, which is not the same as any deployment's.

---

## 1. Anchor independence (ADR-0024)

**The rule.** The journal's rollback anchor must live on storage independent of the journal's own
filesystem — a separate device, host, or service — with its own atomic compare-and-advance.

**Why it is not a detail.** The anchor's entire job is to notice that the journal was rolled back.
An anchor that rolls back with it notices nothing, and a restored backup silently re-admits every
reservation that was already spent.

**Repository status: NOT SATISFIED, and deliberately so.**
`adapters/kernel-host::anchor` supplies a *file-backed* anchor in a directory the daemon refuses to
nest inside the state directory. That catches the common accident (restoring the state directory
without its anchors) and does **not** survive a whole-machine snapshot restore or an adversary with
write access to both paths. ADR-0045 says this in those words rather than claiming the gate.

**To satisfy:** supply your own `RollbackAnchor` — the trait is public and takes nothing from this
crate — backed by something the journal's host cannot roll back on its own.

## 2. Time-source authenticity (ADR-0025)

**The rule.** `TrustedTimeSource` must be backed by a real authenticated source in production.

**Repository status: NOT SATISFIED.** `satbraidd` uses `SystemClockSource` — this machine's clock,
which anyone with root can move. What holds regardless is the *anchor*: a clock moved backwards
across a restart is refused (`TrustedTimeError::Rewind`), because the high-water mark outlives the
process.

**To satisfy:** a source that resists operator and attacker rollback independently of this
repository, and an argument for why it does.

## 3. Transport preconditions (ADR-0026)

**The rule.** The kernel host's guarantee is exactly what an authenticated Unix socket, a peer-UID
check and a constant-time capability comparison can enforce — no more.

**Repository status: ENFORCED WHERE IT CAN BE.** 0700 directory, 0600 socket, `SO_PEERCRED` UID
check, constant-time capability compare, all validated at bind time.

**To satisfy, and these are yours:**
- the socket's directory and files genuinely have the modes and ownership the host validated (no
  process with a head start tampered first);
- `SO_PEERCRED` is not defeated by a compromised kernel or namespace boundary;
- **capability provisioning**: this repository specifies *no* transport for delivering the 32-byte
  capability to the legitimate client. That channel is yours to choose and defend.

None of this authenticates a *human*. It authenticates a *process* with the right UID and the right
capability.

## 4. Approver-key custody (ADR-0027)

**The rule.** Above the approval threshold, a payment needs an envelope signed by the one
configured key.

**Repository status: MECHANISM COMPLETE, CUSTODY OUT OF SCOPE.** Signature verification, scope
binding and replay protection are implemented and tested.

**To satisfy:** the private key is held and used only by the actual authorizing human, on a device
and workflow this repository neither specifies nor controls. A signature proves the key signed;
it cannot prove a human understood what they signed.

## 5. Envelope delivery

**The rule.** The approval envelope has to reach the host from the human.

**Repository status: UNSPECIFIED, BY DESIGN.** Tampering in transit is caught by signature
verification. **Withholding is not, and neither is social engineering of what the human is shown.**
A signature cannot fix either.

**To satisfy:** a delivery path where the human sees the real terms, and where an envelope that
never arrives is noticed.

## 6. A rail that has actually moved money (P3-1)

**The rule.** A rail that has never moved money is a set of types that agree with each other.

**Repository status: PARTLY SATISFIED — one rail, once, on regtest.** On 2026-09-20 the Core
Lightning rail moved 50,000 msat through the whole chain against two real CLN nodes, including the
restart path, verified at the nodes afterwards
([docs/testing/REGTEST_CLN.md](../testing/REGTEST_CLN.md)). **Breez/Spark and Ark have still never
moved anything.** Regtest is also not evidence about routing, liquidity, or a payee who is not
you.

**One failure condition has now been run too:** with the payee stopped, the dispatch failed, the
attempt went **`Uncertain` and stayed there** — refused before and after a daemon restart — and
the payee's invoice was still `unpaid` afterwards. Treating a failed dispatch as a fresh start is
how a double payment gets made, and that had never been checked against a real node.

**To satisfy:** the remaining two rails, and the failure conditions still unrun — contention for a
route, and a restart *during* dispatch rather than after it.

## 7. An external security review

**The rule.** `README.md` says "unaudited". That should stop being true before real funds are
involved.

**Repository status: NOT SATISFIED.** Internal adversarial passes and four Google Jules review
sessions have been done and triaged; none of that is an external audit.

## 8. Everything the operator owns

Not derived from a threat model — from the fact that a deployment is a real thing in the world:
release-signing key custody, the supply chain of the binary actually running, backup and restore
procedure for **state and anchors together** (restoring one without the other is item 1's failure,
and the daemon will refuse to start), and whatever the jurisdiction requires.

---

## How to use this

Work down it for a specific deployment. For each row, write what you did and who checked it. A row
that reads "probably fine" is a row that is not satisfied.

When every row is satisfied, removing the mainnet refusal is a code change in exactly two places
(`satbraid_lightning::Network` and the daemon's configuration parser) — both trivial, both
deliberately left as the *last* thing anyone does, so that no one can arrive at mainnet by
accident.
