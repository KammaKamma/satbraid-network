//! Domain-separated owner commands for operating allocations, never agent-authored authority.

use crate::budget::{BudgetBook, BudgetError, ContractBudget};
use crate::Timestamp;
use satbraid_protocol::encoding::{decode, encode, tagged_hash, verify_schnorr, Value};
use satbraid_protocol::{AgentId, ContractId, Msat};

/// Signing domain for owner operating-budget commands, disjoint from payment approvals.
pub const BUDGET_COMMAND_TAG: &[u8] = b"satbraid/v1/sig/budget-command";

/// Physical keys remain external; this label records the owner's chosen accounting layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReserveLayout {
    /// One owner wallet with per-agent accounting allocations.
    SharedWallet,
    /// Owner-operated separate wallets; accounting never transfers wallet keys to an agent.
    PerAgentWallet,
}

/// Trusted host setup, bound permanently to the journal at budget activation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetConfig {
    /// Host-generated nonzero unique ledger identity; prevents cross-ledger command replay.
    pub ledger_id: [u8; 32],
    /// Fixed owner public key, independent of agent identities.
    pub owner: AgentId,
    /// Root operating identity; all children draw from this book's endowment.
    pub root: AgentId,
    /// Owner-attributed reserve; not a proof of wallet liquidity.
    pub endowed: Msat,
    /// Informational custody layout, with identical accounting enforcement in both modes.
    pub layout: ReserveLayout,
}

impl BudgetConfig {
    /// Canonical persisted host setup; rejects the unconfigured all-zero ledger identity.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, BudgetError> {
        if self.ledger_id == [0; 32] {
            return Err(BudgetError::Authorization);
        }
        pack(vec![
            Value::Uint(1),
            bytes(&self.ledger_id),
            bytes(self.owner.as_bytes()),
            bytes(self.root.as_bytes()),
            Value::Uint(self.endowed.to_u64()),
            Value::Uint(match self.layout {
                ReserveLayout::SharedWallet => 0,
                ReserveLayout::PerAgentWallet => 1,
            }),
        ])
    }

    /// Decode exactly this setup version without repairing signed/canonical bytes.
    pub fn from_canonical_bytes(raw: &[u8]) -> Result<Self, BudgetError> {
        let value = decode(raw).map_err(|_| BudgetError::Encoding)?;
        let Value::Array(fields) = &value else {
            return Err(BudgetError::Encoding);
        };
        let [Value::Uint(1), id, owner, root, amount, layout] = fields.as_slice() else {
            return Err(BudgetError::Encoding);
        };
        let config = Self {
            ledger_id: fixed(id)?,
            owner: AgentId::from_bytes(fixed(owner)?),
            root: AgentId::from_bytes(fixed(root)?),
            endowed: Msat::from_u64(uint(amount)?),
            layout: match uint(layout)? {
                0 => ReserveLayout::SharedWallet,
                1 => ReserveLayout::PerAgentWallet,
                _ => return Err(BudgetError::Encoding),
            },
        };
        config.canonical_bytes()?;
        Ok(config)
    }
}

/// Owner-authorized changes; none creates a payment permit or expands total endowment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetAction {
    /// Transfer a fixed amount from reserve to an operating account.
    Refill {
        /// Existing operating account.
        account: AgentId,
        /// Exact transfer.
        amount: Msat,
    },
    /// Transfer a fixed amount of available operating money back to reserve.
    Sweep {
        /// Existing operating account.
        account: AgentId,
        /// Exact transfer.
        amount: Msat,
    },
    /// Carve a new child or sponsored account out of a parent's operating allocation.
    Delegate {
        /// Existing parent.
        parent: AgentId,
        /// New child identity.
        child: AgentId,
        /// Exact allocation.
        amount: Msat,
    },
    /// Earmark an exact contract allocation; not contract acceptance.
    Grant(ContractBudget),
    /// Revoke further spending and return only unused funds from this grant.
    Close(ContractId),
}

impl BudgetAction {
    /// Apply only after host authentication and durable staging. Pure deterministic accounting.
    pub fn apply(self, book: &mut BudgetBook, now: Timestamp) -> Result<(), BudgetError> {
        match self {
            Self::Refill { account, amount } => book.refill(account, amount),
            Self::Sweep { account, amount } => book.sweep(account, amount),
            Self::Delegate {
                parent,
                child,
                amount,
            } => book.delegate(parent, child, amount),
            Self::Grant(terms) => book.grant(terms, now),
            Self::Close(contract) => book.close(contract),
        }
    }

    fn value(self) -> Value {
        Value::Array(match self {
            Self::Refill { account, amount } => vec![
                Value::Uint(0),
                bytes(account.as_bytes()),
                Value::Uint(amount.to_u64()),
            ],
            Self::Sweep { account, amount } => vec![
                Value::Uint(1),
                bytes(account.as_bytes()),
                Value::Uint(amount.to_u64()),
            ],
            Self::Delegate {
                parent,
                child,
                amount,
            } => vec![
                Value::Uint(2),
                bytes(parent.as_bytes()),
                bytes(child.as_bytes()),
                Value::Uint(amount.to_u64()),
            ],
            Self::Grant(terms) => vec![
                Value::Uint(3),
                bytes(terms.account.as_bytes()),
                bytes(terms.contract.as_bytes()),
                bytes(terms.seller.as_bytes()),
                Value::Uint(terms.cap.to_u64()),
                Value::Uint(terms.expires_at.to_u64()),
            ],
            Self::Close(contract) => vec![Value::Uint(4), bytes(contract.as_bytes())],
        })
    }

    fn from_value(value: &Value) -> Result<Self, BudgetError> {
        let Value::Array(fields) = &value else {
            return Err(BudgetError::Encoding);
        };
        Ok(match fields.as_slice() {
            [Value::Uint(0), account, amount] => Self::Refill {
                account: AgentId::from_bytes(fixed(account)?),
                amount: Msat::from_u64(uint(amount)?),
            },
            [Value::Uint(1), account, amount] => Self::Sweep {
                account: AgentId::from_bytes(fixed(account)?),
                amount: Msat::from_u64(uint(amount)?),
            },
            [Value::Uint(2), parent, child, amount] => Self::Delegate {
                parent: AgentId::from_bytes(fixed(parent)?),
                child: AgentId::from_bytes(fixed(child)?),
                amount: Msat::from_u64(uint(amount)?),
            },
            [Value::Uint(3), account, contract, seller, cap, expires] => {
                Self::Grant(ContractBudget {
                    account: AgentId::from_bytes(fixed(account)?),
                    contract: ContractId::from_bytes(fixed(contract)?),
                    seller: AgentId::from_bytes(fixed(seller)?),
                    cap: Msat::from_u64(uint(cap)?),
                    expires_at: Timestamp::from_u64(uint(expires)?),
                })
            }
            [Value::Uint(4), contract] => Self::Close(ContractId::from_bytes(fixed(contract)?)),
            _ => return Err(BudgetError::Encoding),
        })
    }
}

/// Public command body displayed to and signed by the owner's external signer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetCommand {
    /// Exact target book.
    pub ledger_id: [u8; 32],
    /// Strictly consecutive owner sequence, starting at zero. Economic requests cannot reset it.
    pub sequence: u64,
    /// Exclusive expiry in trusted Unix seconds.
    pub expires_at: Timestamp,
    /// Exact allocation mutation.
    pub action: BudgetAction,
}

impl BudgetCommand {
    /// Canonical bytes for external signing and durable replay.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, BudgetError> {
        pack(vec![
            Value::Uint(1),
            bytes(&self.ledger_id),
            Value::Uint(self.sequence),
            Value::Uint(self.expires_at.to_u64()),
            self.action.value(),
        ])
    }

    /// Strict canonical versioned decode.
    pub fn from_canonical_bytes(raw: &[u8]) -> Result<Self, BudgetError> {
        if raw.len() > 1024 {
            return Err(BudgetError::Encoding);
        }
        let value = decode(raw).map_err(|_| BudgetError::Encoding)?;
        let Value::Array(fields) = &value else {
            return Err(BudgetError::Encoding);
        };
        let [Value::Uint(1), id, sequence, expires, action] = fields.as_slice() else {
            return Err(BudgetError::Encoding);
        };
        Ok(Self {
            ledger_id: fixed(id)?,
            sequence: uint(sequence)?,
            expires_at: Timestamp::from_u64(uint(expires)?),
            action: BudgetAction::from_value(action)?,
        })
    }

    /// BIP-340 message digest under a dedicated domain.
    pub fn signing_digest(&self) -> Result<[u8; 32], BudgetError> {
        Ok(tagged_hash(BUDGET_COMMAND_TAG, &self.canonical_bytes()?))
    }
}

/// An untrusted owner signature, authenticated before mutation or journal append.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedBudgetCommand {
    /// Claimed signed body.
    pub command: BudgetCommand,
    /// BIP-340 signature bytes; no private key.
    pub signature: [u8; 64],
}

impl SignedBudgetCommand {
    /// Verify owner, ledger, consecutive sequence and exclusive expiry. No side effects.
    pub fn authenticate(
        &self,
        config: BudgetConfig,
        next_sequence: u64,
        now: Timestamp,
    ) -> Result<(), BudgetError> {
        if self.command.ledger_id != config.ledger_id
            || self.command.sequence != next_sequence
            || self.command.expires_at <= now
        {
            return Err(BudgetError::Authorization);
        }
        let valid = verify_schnorr(
            &config.owner,
            &self.command.signing_digest()?,
            &self.signature,
        )
        .map_err(|_| BudgetError::Authorization)?;
        if valid {
            Ok(())
        } else {
            Err(BudgetError::Authorization)
        }
    }
}

fn bytes(raw: &[u8]) -> Value {
    Value::Bytes(raw.to_vec())
}
fn pack(values: Vec<Value>) -> Result<Vec<u8>, BudgetError> {
    encode(&Value::Array(values)).map_err(|_| BudgetError::Encoding)
}
fn uint(value: &Value) -> Result<u64, BudgetError> {
    match value {
        Value::Uint(n) => Ok(*n),
        _ => Err(BudgetError::Encoding),
    }
}
fn fixed<const N: usize>(value: &Value) -> Result<[u8; N], BudgetError> {
    match value {
        Value::Bytes(raw) => raw.as_slice().try_into().map_err(|_| BudgetError::Encoding),
        _ => Err(BudgetError::Encoding),
    }
}
