#![no_main]
use libfuzzer_sys::fuzz_target;
use satbraid_protocol::{AgentId, ContractId, Msat};
use satbraid_risk::budget::{BudgetBook, ContractBudget};
use satbraid_risk::Timestamp;

fuzz_target!(|data: &[u8]| {
    let root = AgentId::from_bytes([0;32]);
    let mut book = BudgetBook::new(root, Msat::MAX);
    for chunk in data.chunks_exact(10).take(500) {
        let op = chunk[0];
        let id = chunk[1];
        let mut raw = [0;8];
        raw.copy_from_slice(&chunk[2..]);
        let amount = Msat::from_u64(u64::from_le_bytes(raw));
        let account = AgentId::from_bytes([id;32]);
        let contract = ContractId::from_bytes([id;32]);
        let before = book.totals().unwrap();
        let result = match op % 7 {
            0 => book.refill(root, amount),
            1 => book.delegate(root, account, amount),
            2 => book.sweep(account, amount),
            3 => book.grant(ContractBudget {account, contract, seller:root, cap:amount,
                expires_at:Timestamp::from_u64(100)}, Timestamp::from_u64(1)),
            4 => book.charge(contract, root, [id;32], amount, Timestamp::from_u64(1)),
            5 => book.close(contract),
            _ => book.settle([id;32], amount),
        };
        let totals = book.totals().unwrap();
        if result.is_err() { assert_eq!(totals, before); }
        assert_eq!(totals.reserve.checked_add(totals.operating).unwrap()
            .checked_add(totals.earmarked).unwrap().checked_add(totals.held).unwrap()
            .checked_add(totals.spent).unwrap(), Msat::MAX);
    }
});
