use proptest::prelude::*;
use satbraid_protocol::{AgentId, ContractId, Msat};
use satbraid_risk::budget::{BudgetBook, BudgetError, ContractBudget};
use satbraid_risk::Timestamp;

fn agent(n: u8) -> AgentId {
    AgentId::from_bytes([n; 32])
}
fn amount(n: u64) -> Msat {
    Msat::from_u64(n)
}
fn terms(n: u8, cap: u64) -> ContractBudget {
    ContractBudget {
        account: agent(1),
        contract: ContractId::from_bytes([n; 32]),
        seller: agent(9),
        cap: amount(cap),
        expires_at: Timestamp::from_u64(100),
    }
}

#[test]
fn reserve_cannot_be_spent_and_children_do_not_multiply_money() {
    let mut book = BudgetBook::new(agent(1), amount(10_000));
    assert_eq!(
        book.grant(terms(1, 1), Timestamp::from_u64(1)),
        Err(BudgetError::Exhausted)
    );
    book.refill(agent(1), amount(1000)).unwrap();
    book.delegate(agent(1), agent(2), amount(600)).unwrap();
    assert_eq!(book.operating(agent(1)).unwrap(), amount(400));
    assert_eq!(book.operating(agent(2)).unwrap(), amount(600));
    assert_eq!(
        book.delegate(agent(1), agent(3), amount(401)),
        Err(BudgetError::Exhausted)
    );
    assert_eq!(
        book.delegate(agent(1), agent(2), amount(1)),
        Err(BudgetError::Duplicate)
    );
    book.sweep(agent(2), amount(200)).unwrap();
    assert_eq!(book.totals().unwrap().reserve, amount(9200));
    assert_eq!(book.totals().unwrap().operating, amount(800));
}

#[test]
fn uncertain_charges_survive_expiry_revocation_and_identity_reuse() {
    let mut book = BudgetBook::new(agent(1), amount(1000));
    book.refill(agent(1), amount(500)).unwrap();
    book.grant(terms(1, 400), Timestamp::from_u64(1)).unwrap();
    book.charge(
        terms(1, 0).contract,
        agent(9),
        [1; 32],
        amount(300),
        Timestamp::from_u64(2),
    )
    .unwrap();
    assert_eq!(
        book.sweep(agent(1), amount(101)),
        Err(BudgetError::Exhausted)
    );
    book.close(terms(1, 0).contract).unwrap();
    book.close(terms(1, 0).contract).unwrap();
    assert_eq!(book.operating(agent(1)).unwrap(), amount(200));
    assert_eq!(book.totals().unwrap().held, amount(300));
    assert_eq!(
        book.grant(terms(1, 10), Timestamp::from_u64(2)),
        Err(BudgetError::Duplicate)
    );
    book.settle([1; 32], amount(250)).unwrap();
    book.settle([1; 32], amount(250)).unwrap();
    assert_eq!(book.operating(agent(1)).unwrap(), amount(250));
    assert_eq!(book.totals().unwrap().held, Msat::ZERO);
    assert_eq!(book.totals().unwrap().spent, amount(250));
    assert_eq!(
        book.settle([1; 32], amount(249)),
        Err(BudgetError::Settlement)
    );
}

#[test]
fn seller_expiry_replay_fee_ceiling_and_rewind_are_enforced_atomically() {
    let mut book = BudgetBook::new(agent(1), amount(1000));
    book.refill(agent(1), amount(1000)).unwrap();
    book.grant(terms(1, 1000), Timestamp::from_u64(5)).unwrap();
    let contract = terms(1, 0).contract;
    for (seller, value, time, expected) in [
        (agent(8), 100, 5, BudgetError::Scope),
        (agent(9), 100, 100, BudgetError::Scope),
        (agent(9), 100, 4, BudgetError::Rewind),
        (agent(9), 1001, 5, BudgetError::Exhausted),
    ] {
        let before = book.totals().unwrap();
        assert_eq!(
            book.charge(
                contract,
                seller,
                [1; 32],
                amount(value),
                Timestamp::from_u64(time)
            ),
            Err(expected)
        );
        assert_eq!(book.totals().unwrap(), before);
    }
    book.charge(
        contract,
        agent(9),
        [1; 32],
        amount(1000),
        Timestamp::from_u64(6),
    )
    .unwrap();
    assert_eq!(
        book.charge(
            contract,
            agent(9),
            [1; 32],
            amount(1000),
            Timestamp::from_u64(6)
        ),
        Err(BudgetError::Duplicate)
    );
    assert_eq!(
        book.settle([1; 32], amount(1001)),
        Err(BudgetError::Settlement)
    );
    book.settle([1; 32], amount(950)).unwrap();
    assert_eq!(book.totals().unwrap().earmarked, amount(50));
}

proptest! {
    #[test]
    fn arbitrary_carve_sweep_grant_charge_and_settle_sequences_conserve_all_money(
        endowment in any::<u64>(),
        operations in prop::collection::vec((0u8..7, any::<u64>(), 1u8..20), 0..160)
    ) {
        let mut book = BudgetBook::new(agent(1), amount(endowment));
        for (op, raw, id) in operations {
            let before = book.totals().unwrap();
            let result = match op {
                0 => book.refill(agent(1), amount(raw)),
                1 => book.delegate(agent(1), agent(id), amount(raw)),
                2 => book.sweep(agent(id), amount(raw)),
                3 => book.grant(ContractBudget { account:agent(id), ..terms(id, raw) }, Timestamp::from_u64(1)),
                4 => book.charge(terms(id,0).contract, agent(9), [id;32], amount(raw), Timestamp::from_u64(1)),
                5 => book.close(terms(id,0).contract),
                _ => book.settle([id;32], amount(raw)),
            };
            let totals = book.totals().unwrap();
            if result.is_err() { prop_assert_eq!(totals, before); }
            let sum = totals.reserve.checked_add(totals.operating).unwrap()
                .checked_add(totals.earmarked).unwrap().checked_add(totals.held).unwrap()
                .checked_add(totals.spent).unwrap();
            prop_assert_eq!(sum, amount(endowment));
        }
    }
}
