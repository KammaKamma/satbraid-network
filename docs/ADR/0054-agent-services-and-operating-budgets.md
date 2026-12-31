# ADR 0054: Agent services, public-goods jobs and bounded operating budgets

- Renumbered from 0044 on 2026-09-21: 0044 was taken by the accepted contract-formation ADR.

- Status: Accepted for implementation under the owner's 2026-09-19 instruction to implement all
  five integration points. Completion is tracked in TASK.md; this record is not a completion claim.
- Supplements ADR-0041/0042's proposals with the implementation scope below. No architecture
  boundary changes. ADR-0043's threshold options are not prerequisites for ordinary funded jobs.

## Decisions

1. An II-Agent connector uses the existing market MCP interface. Its upstream integration
   interface must be inspected and pinned in the integration guide. No external service is a
   default; the connector has no economic authority.
2. Structured service metadata lives in the existing offer description as a versioned JSON
   envelope. The existing canonical OfferId therefore commits to every metadata byte as well
   as price and offering party, without changing the frozen protocol codec. Existing free-text
   offers remain valid. Strict parsing, explicit resource bounds and version rejection apply.
   One published price buys exactly the stated lot, not an unbounded stream of metered usage.
3. Model/dataset/environment/verifier digests and license identifiers are claims. Artifact
   integrity checks compare bytes with a committed digest only; they neither execute code nor
   issue an ObjectiveSettlementProof. Inference quality stays subjective unless an existing
   objective verifier independently establishes the contract's exact acceptance predicate.
4. A public-goods job is funded by a particular owner's capped operating allocation, with an
   expiry and fixed scope. Discovery alone does not reserve money. Sponsors retain funds and
   authorize individual contract payments through the existing kernel. No pooled escrow,
   minting, subjective slashing, or assumption that identities represent independent funders.
5. Reserve accounting has no agent debit interface. Owner refill narrows reserve and increases
   operating funds atomically. Parent/child allocations conserve the shared total; creating an
   identity cannot increase it. Spending is charged before dispatch, including bounded fees;
   uncertainty keeps funds encumbered, and replay cannot debit or dispatch again. Restart must
   not restore spent capacity. Accounting cannot claim actual wallet funding it has not observed.

## Consequences and verification

Discovery remains separate from settlement and can be integrated first. Funding and reserve
features are not complete until connected to the real authority/dispatch path and tested across
restart, duplicate requests and competing children. The five-point implementation must retain
those requirements, not declare success based on metadata or standalone accounting alone.
Physical reserve custody stays external and owner-controlled; the adapter stores references and
allocations, never reserve signing keys. Existing wallet layouts may share a signer or use separate
wallets, but both must enforce identical caps.
