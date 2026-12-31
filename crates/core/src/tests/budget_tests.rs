//! Operating budgets on the kernel's *spending* path (ADR-0054 § 5).
//!
//! `crates/risk/tests/budgets.rs` proves the book conserves money in isolation. That is not the
//! same claim as "a payment cannot exceed the cap": these tests drive the real dispatch entry
//! points, on both rails, and check the charge happens before the rail is ever called, that an
//! uncertain payment keeps funds encumbered, and that restarting from the journal does not hand
//! spent capacity back.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use satbraid_payments::{
    AuthenticatedPaymentBinding, AuthenticatedSparkPaymentBinding, InvoiceLookup, InvoiceRail,
    InvoiceReceipt, PaymentBinding, SignedPaymentBinding, SignedSparkPaymentBinding,
    SparkPaymentBinding, SparkPaymentRail,
};
use satbraid_risk::budget::{BudgetError, ContractBudget};
use satbraid_risk::budget_command::{
    BudgetAction, BudgetCommand, BudgetConfig, ReserveLayout, SignedBudgetCommand,
    BUDGET_COMMAND_TAG,
};
use satbraid_wallet_policy::{PaymentPermit, PaymentScope};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

const DESTINATION: &str = "synthetic spark destination";
const PREIMAGE: [u8; 32] = [77; 32];
const OWNER_SEED: u8 = 8;
const LEDGER: [u8; 32] = [4; 32];

struct CountingSparkRail {
    calls: Arc<AtomicUsize>,
    timeout: bool,
}

impl SparkPaymentRail for CountingSparkRail {
    fn validate_destination(
        &self,
        _: &str,
        _: &AuthenticatedSparkPaymentBinding,
        _: Timestamp,
    ) -> Result<Timestamp, PaymentError> {
        Ok(Timestamp::from_u64(1900))
    }

    fn pay(&self, permit: PaymentPermit, _: &str) -> Result<InvoiceReceipt, PaymentError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.timeout {
            return Err(PaymentError::Timeout);
        }
        let scope: PaymentScope = permit.scope();
        Ok(InvoiceReceipt::new(
            PREIMAGE,
            scope.recipient_amount,
            permit.maximum_debit(),
        ))
    }

    fn lookup_payment(&self, _: [u8; 32]) -> Result<InvoiceLookup, PaymentError> {
        Ok(InvoiceLookup::NotFound)
    }
}

impl InvoiceRail for CountingSparkRail {
    fn validate_invoice(
        &self,
        _: &str,
        _: &AuthenticatedPaymentBinding,
        _: Timestamp,
    ) -> Result<Timestamp, PaymentError> {
        Ok(Timestamp::from_u64(1900))
    }

    fn pay_invoice(
        &self,
        permit: PaymentPermit,
        invoice: &str,
    ) -> Result<InvoiceReceipt, PaymentError> {
        self.pay(permit, invoice)
    }

    fn lookup_payment(&self, hash: [u8; 32]) -> Result<InvoiceLookup, PaymentError> {
        SparkPaymentRail::lookup_payment(self, hash)
    }
}

fn invoice_nomination(contract: &Contract) -> SignedPaymentBinding {
    use k256::schnorr::signature::hazmat::PrehashSigner;
    let body = PaymentBinding {
        contract: *contract.id(),
        contract_digest: PaymentBinding::document_digest(contract).unwrap(),
        milestone: MilestoneId::from_u32(0),
        seller: *contract.seller(),
        amount: contract.milestones()[0].amount(),
        invoice_digest: satbraid_protocol::encoding::content_digest(DESTINATION.as_bytes()),
        payment_hash: Sha256::digest(PREIMAGE).into(),
        expires_at: 2_000,
    };
    let signature: k256::schnorr::Signature = signing_key(2)
        .sign_prehash(&body.signing_digest().unwrap())
        .unwrap();
    SignedPaymentBinding::new(body, signature.to_bytes())
}

#[test]
fn invoice_budget_includes_fees_before_dispatch_and_holds_uncertain_money() {
    for (cap, timeout) in [(509, false), (510, false), (510, true)] {
        let calls = Arc::new(AtomicUsize::new(0));
        let kernel = Kernel::with_invoice_rail(
            generous_limits(),
            Msat::from_u64(10),
            Box::new(CountingSparkRail {
                calls: Arc::clone(&calls),
                timeout,
            }),
        );
        kernel.configure_budget(config(1_000)).unwrap();
        let contract = sample_contract(184, 500);
        fund(&kernel, &contract, 1_000, cap);
        accept(&kernel, &contract);
        let result = kernel.pay_invoice(
            &invoice_nomination(&contract),
            DESTINATION,
            now(),
            expires_at(),
        );
        let totals = kernel.budget_status().unwrap().unwrap().totals;
        if cap == 509 {
            assert_eq!(result, Err(KernelError::Budget(BudgetError::Exhausted)));
            assert_eq!(calls.load(Ordering::SeqCst), 0);
            assert_eq!(totals.earmarked, Msat::from_u64(509));
            assert_eq!(totals.held, Msat::ZERO);
            assert_eq!(totals.spent, Msat::ZERO);
        } else {
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            if timeout {
                assert_eq!(result, Err(KernelError::Rail(PaymentError::Timeout)));
                assert_eq!(totals.held, Msat::from_u64(510));
                assert_eq!(totals.spent, Msat::ZERO);
            } else {
                assert_eq!(result.unwrap().total_debit(), Msat::from_u64(510));
                assert_eq!(totals.spent, Msat::from_u64(510));
                assert_eq!(totals.held, Msat::ZERO);
            }
            assert_eq!(
                kernel.pay_invoice(
                    &invoice_nomination(&contract),
                    DESTINATION,
                    now(),
                    expires_at()
                ),
                Err(KernelError::PaymentAlreadyAttempted)
            );
            assert_eq!(calls.load(Ordering::SeqCst), 1);
        }
    }
}

#[test]
fn competing_children_cannot_duplicate_the_parent_allocation_or_its_sequence() {
    let (kernel, calls) = spark_kernel(false);
    kernel.configure_budget(config(1_000)).unwrap();
    kernel
        .apply_budget_command(
            &command(
                0,
                BudgetAction::Refill {
                    account: BUYER(),
                    amount: Msat::from_u64(1_000),
                },
            ),
            now(),
        )
        .unwrap();
    let barrier = std::sync::Barrier::new(2);
    let children = [agent(5), agent(6)];
    let results = std::thread::scope(|scope| {
        let handles: Vec<_> = children
            .iter()
            .map(|child| {
                let kernel = &kernel;
                let barrier = &barrier;
                scope.spawn(move || {
                    let signed = command(
                        1,
                        BudgetAction::Delegate {
                            parent: BUYER(),
                            child: *child,
                            amount: Msat::from_u64(600),
                        },
                    );
                    barrier.wait();
                    kernel.apply_budget_command(&signed, now())
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    let winner = results.iter().position(Result::is_ok).unwrap();
    let loser = results.iter().position(Result::is_err).unwrap();
    assert_eq!(
        results[loser],
        Err(KernelError::Budget(BudgetError::Authorization))
    );
    // A fresh sequence cannot turn the rejected child's request into newly minted capacity.
    assert_eq!(
        kernel.apply_budget_command(
            &command(
                2,
                BudgetAction::Delegate {
                    parent: BUYER(),
                    child: children[loser],
                    amount: Msat::from_u64(600),
                }
            ),
            now()
        ),
        Err(KernelError::Budget(BudgetError::Exhausted))
    );
    assert_eq!(kernel.budget_status().unwrap().unwrap().next_sequence, 2);
    let contract = sample_contract(185, 500);
    kernel
        .apply_budget_command(
            &command(
                2,
                BudgetAction::Grant(ContractBudget {
                    account: children[winner],
                    contract: *contract.id(),
                    seller: *contract.seller(),
                    cap: Msat::from_u64(510),
                    expires_at: Timestamp::from_u64(4_000),
                }),
            ),
            now(),
        )
        .unwrap();
    accept(&kernel, &contract);
    kernel
        .pay_spark(&nomination(&contract), DESTINATION, now(), expires_at())
        .unwrap();
    let totals = kernel.budget_status().unwrap().unwrap().totals;
    assert_eq!(totals.operating, Msat::from_u64(490));
    assert_eq!(totals.spent, Msat::from_u64(510));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

fn owner() -> AgentId {
    AgentId::from_bytes(signing_key(OWNER_SEED).verifying_key().to_bytes().into())
}

fn config(endowed: u64) -> BudgetConfig {
    BudgetConfig {
        ledger_id: LEDGER,
        owner: owner(),
        root: BUYER(),
        endowed: Msat::from_u64(endowed),
        layout: ReserveLayout::SharedWallet,
    }
}

fn command(sequence: u64, action: BudgetAction) -> SignedBudgetCommand {
    use k256::schnorr::signature::hazmat::PrehashSigner;
    let body = BudgetCommand {
        ledger_id: LEDGER,
        sequence,
        expires_at: Timestamp::from_u64(5_000),
        action,
    };
    let digest = body.signing_digest().unwrap();
    let signature: k256::schnorr::Signature =
        signing_key(OWNER_SEED).sign_prehash(&digest).unwrap();
    SignedBudgetCommand {
        command: body,
        signature: signature.to_bytes(),
    }
}

/// Endow, refill the root's operating allocation, and earmark `cap` for this contract.
fn fund(kernel: &Kernel, contract: &Contract, refill: u64, cap: u64) {
    kernel
        .apply_budget_command(
            &command(
                0,
                BudgetAction::Refill {
                    account: BUYER(),
                    amount: Msat::from_u64(refill),
                },
            ),
            now(),
        )
        .unwrap();
    kernel
        .apply_budget_command(
            &command(
                1,
                BudgetAction::Grant(ContractBudget {
                    account: BUYER(),
                    contract: *contract.id(),
                    seller: *contract.seller(),
                    cap: Msat::from_u64(cap),
                    expires_at: Timestamp::from_u64(4_000),
                }),
            ),
            now(),
        )
        .unwrap();
}

fn nomination(contract: &Contract) -> SignedSparkPaymentBinding {
    use k256::schnorr::signature::hazmat::PrehashSigner;
    let body = SparkPaymentBinding {
        contract: *contract.id(),
        contract_digest: SparkPaymentBinding::document_digest(contract).unwrap(),
        milestone: MilestoneId::from_u32(0),
        seller: *contract.seller(),
        amount: contract.milestones()[0].amount(),
        destination_digest: satbraid_protocol::encoding::content_digest(DESTINATION.as_bytes()),
        payment_hash: Sha256::digest(PREIMAGE).into(),
        expires_at: 2_000,
    };
    let signature: k256::schnorr::Signature = signing_key(2)
        .sign_prehash(&body.signing_digest().unwrap())
        .unwrap();
    SignedSparkPaymentBinding::new(body, signature.to_bytes())
}

fn accept(kernel: &Kernel, contract: &Contract) {
    kernel
        .apply_event(&opened(contract, 1), now(), expires_at())
        .unwrap();
    kernel
        .apply_event(&delivered(contract, 2), now(), expires_at())
        .unwrap();
    kernel
        .apply_event(&accepted(contract, 3), now(), expires_at())
        .unwrap();
}

fn spark_kernel(timeout: bool) -> (Kernel, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let rail = Box::new(CountingSparkRail {
        calls: Arc::clone(&calls),
        timeout,
    });
    (
        Kernel::with_spark_rail(generous_limits(), Msat::from_u64(10), rail),
        calls,
    )
}

#[test]
fn a_spark_payment_over_its_grant_is_refused_before_the_rail_is_touched() {
    let (kernel, calls) = spark_kernel(false);
    kernel.configure_budget(config(10_000)).unwrap();
    let contract = sample_contract(180, 500);
    // The cap is fee-inclusive: 500 plus a 10 max fee needs 510, and 509 is one short.
    fund(&kernel, &contract, 1_000, 509);
    accept(&kernel, &contract);
    assert_eq!(
        kernel.pay_spark(&nomination(&contract), DESTINATION, now(), expires_at()),
        Err(KernelError::Budget(BudgetError::Exhausted))
    );
    // Not merely refused after the fact: no payment was ever dispatched.
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(kernel
        .spark_payment(*contract.id(), MilestoneId::from_u32(0))
        .is_none());
    let totals = kernel.budget_status().unwrap().unwrap().totals;
    assert_eq!(totals.held, Msat::from_u64(0));
    assert_eq!(totals.spent, Msat::from_u64(0));
}

#[test]
fn a_spark_payment_within_its_grant_charges_then_settles_the_actual_debit() {
    let (kernel, calls) = spark_kernel(false);
    kernel.configure_budget(config(10_000)).unwrap();
    let contract = sample_contract(181, 500);
    fund(&kernel, &contract, 1_000, 510);
    accept(&kernel, &contract);
    let receipt = kernel
        .pay_spark(&nomination(&contract), DESTINATION, now(), expires_at())
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let totals = kernel.budget_status().unwrap().unwrap().totals;
    assert_eq!(totals.held, Msat::from_u64(0));
    assert_eq!(totals.spent, receipt.total_debit());
    // Conservation: nothing appeared or vanished across the whole transition.
    assert_eq!(
        totals
            .reserve
            .checked_add(totals.operating)
            .and_then(|v| v.checked_add(totals.earmarked))
            .and_then(|v| v.checked_add(totals.held))
            .and_then(|v| v.checked_add(totals.spent))
            .unwrap(),
        totals.endowed
    );
}

#[test]
fn an_uncertain_spark_payment_keeps_the_money_encumbered_and_cannot_be_retried() {
    let (kernel, calls) = spark_kernel(true);
    kernel.configure_budget(config(10_000)).unwrap();
    let contract = sample_contract(182, 500);
    fund(&kernel, &contract, 1_000, 510);
    accept(&kernel, &contract);
    assert_eq!(
        kernel.pay_spark(&nomination(&contract), DESTINATION, now(), expires_at()),
        Err(KernelError::Rail(PaymentError::Timeout))
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    // Absence of a receipt is not evidence the money is safe (I-6): it stays held, not released.
    let totals = kernel.budget_status().unwrap().unwrap().totals;
    assert_eq!(totals.held, Msat::from_u64(510));
    assert_eq!(totals.spent, Msat::from_u64(0));
    assert_eq!(
        kernel.pay_spark(&nomination(&contract), DESTINATION, now(), expires_at()),
        Err(KernelError::PaymentAlreadyAttempted)
    );
    assert_eq!(
        kernel.budget_status().unwrap().unwrap().totals.held,
        Msat::from_u64(510)
    );
}

#[test]
fn restarting_from_the_journal_does_not_restore_spent_capacity() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let path = file.path().to_path_buf();
    drop(file);
    let contract = sample_contract(183, 500);
    let calls = Arc::new(AtomicUsize::new(0));
    let after = {
        let kernel = Kernel::with_persistent_spark_rail(
            &path,
            generous_limits(),
            Msat::from_u64(10),
            Box::new(CountingSparkRail {
                calls: Arc::clone(&calls),
                timeout: false,
            }),
        )
        .unwrap();
        kernel.configure_budget(config(10_000)).unwrap();
        fund(&kernel, &contract, 1_000, 510);
        accept(&kernel, &contract);
        kernel
            .pay_spark(&nomination(&contract), DESTINATION, now(), expires_at())
            .unwrap();
        kernel.budget_status().unwrap().unwrap()
    };

    let reopened = Kernel::with_persistent_spark_rail(
        &path,
        generous_limits(),
        Msat::from_u64(10),
        Box::new(CountingSparkRail {
            calls: Arc::clone(&calls),
            timeout: false,
        }),
    )
    .unwrap();
    let replayed = reopened.budget_status().unwrap().unwrap();
    assert_eq!(replayed.config, after.config);
    assert_eq!(replayed.totals, after.totals);
    assert_eq!(replayed.next_sequence, after.next_sequence);
    // Replay must not have re-dispatched anything, and a command the journal already contains
    // must not be applicable a second time.
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        reopened.apply_budget_command(
            &command(
                0,
                BudgetAction::Refill {
                    account: BUYER(),
                    amount: Msat::from_u64(1),
                },
            ),
            now()
        ),
        Err(KernelError::Budget(BudgetError::Authorization))
    );
}

#[test]
fn a_budget_cannot_be_attached_to_a_mock_rail_or_silently_replaced() {
    let mock = Kernel::new(generous_limits(), Box::new(MockPaymentRail::new()));
    assert_eq!(
        mock.configure_budget(config(10_000)),
        Err(KernelError::Budget(BudgetError::Scope))
    );
    assert!(mock.budget_status().unwrap().is_none());

    let (kernel, _) = spark_kernel(false);
    kernel.configure_budget(config(10_000)).unwrap();
    kernel.configure_budget(config(10_000)).unwrap(); // identical setup is a no-op
    assert_eq!(
        kernel.configure_budget(config(9_999)),
        Err(KernelError::Budget(BudgetError::Duplicate))
    );
    assert_eq!(
        kernel.budget_status().unwrap().unwrap().totals.endowed,
        Msat::from_u64(10_000)
    );
}

#[test]
fn an_agent_forged_budget_command_is_refused_however_well_formed() {
    let (kernel, _) = spark_kernel(false);
    kernel.configure_budget(config(10_000)).unwrap();
    let body = BudgetCommand {
        ledger_id: LEDGER,
        sequence: 0,
        expires_at: Timestamp::from_u64(5_000),
        action: BudgetAction::Refill {
            account: BUYER(),
            amount: Msat::from_u64(1_000),
        },
    };
    // Same bytes, same tag, a non-owner key: the signature is valid, the signer is not.
    use k256::schnorr::signature::hazmat::PrehashSigner;
    let digest = satbraid_protocol::encoding::tagged_hash(
        BUDGET_COMMAND_TAG,
        &body.canonical_bytes().unwrap(),
    );
    let signature: k256::schnorr::Signature = signing_key(2).sign_prehash(&digest).unwrap();
    assert_eq!(
        kernel.apply_budget_command(
            &SignedBudgetCommand {
                command: body,
                signature: signature.to_bytes()
            },
            now()
        ),
        Err(KernelError::Budget(BudgetError::Authorization))
    );
    assert_eq!(
        kernel.budget_status().unwrap().unwrap().totals.operating,
        Msat::from_u64(0)
    );
}
