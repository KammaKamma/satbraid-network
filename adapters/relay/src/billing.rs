//! Economic integration, resource usage metering, operational cost tracking,
//! pricing models, and commercial billing for `satbraid-relay`.
//!
//! # Bookkeeping only — never a gate (owner decision, A + C1 hardening)
//!
//! Nothing in this module proves a payment happened, and nothing here may steer access:
//! there is deliberately no public "mark this invoice paid from an id string" entry — that
//! string-ID entry was the hole, not the manual-bookkeeping idea, so it was removed rather
//! than renamed. Operator credits go through [`BillingEngine::credit_manual`], invoice
//! settlement state only ever reflects internal prepaid-balance deduction, and
//! [`BillingEngine::record_and_check_access`] is not connected to any request path.
//!
//! # If enforcement is ever ordered: B3, prepaid-only with receipt binding
//!
//! The only design that upholds "no economic consequence from proof-free claims" at relay
//! level is prepaid-only: deposits accepted exclusively as `InvoiceReceipt` with
//! `lookup(payment_hash) == Succeeded` + `check()`, `Uncertain` staying `Pending`, and a
//! binding of payment-hash ↔ amount ↔ account — on top of prerequisites that do not exist
//! yet (authenticated admin surface, global exposure caps, per-hash anti-replay). No
//! postpaid `pay_invoice`, no unwired `record_and_check_access` enforcement until then.

use serde::{Deserialize, Serialize};
use std::collections::hash_map::RandomState;
use std::collections::HashMap;
use std::hash::BuildHasher;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// Detailed resource usage metrics recorded for a specific client account or IP.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct UsageRecord {
    /// Total bytes sent to relay by client (ingress).
    pub ingress_bytes: u64,
    /// Total bytes delivered from relay to client (egress).
    pub egress_bytes: u64,
    /// Total bytes currently stored in relay store on behalf of client.
    pub storage_bytes: u64,
    /// Total number of valid events published by client.
    pub events_published: u64,
    /// Total number of filter query REQ requests processed for client.
    pub queries_executed: u64,
    /// Total compute duration spent processing client requests in microseconds.
    pub compute_micros: u64,
    /// Total active connection duration in seconds.
    pub connection_seconds: u64,
}

impl UsageRecord {
    /// Creates a new empty usage record.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Accumulates usage from another record.
    pub fn accumulate(&mut self, other: &UsageRecord) {
        self.ingress_bytes = self.ingress_bytes.saturating_add(other.ingress_bytes);
        self.egress_bytes = self.egress_bytes.saturating_add(other.egress_bytes);
        self.storage_bytes = self.storage_bytes.saturating_add(other.storage_bytes);
        self.events_published = self.events_published.saturating_add(other.events_published);
        self.queries_executed = self.queries_executed.saturating_add(other.queries_executed);
        self.compute_micros = self.compute_micros.saturating_add(other.compute_micros);
        self.connection_seconds = self
            .connection_seconds
            .saturating_add(other.connection_seconds);
    }
}

/// Lock-free thread-safe usage meter for real-time connection and account tracking.
#[derive(Debug)]
pub struct UsageMeter {
    pub ingress_bytes: AtomicU64,
    pub egress_bytes: AtomicU64,
    pub storage_bytes: AtomicU64,
    pub events_published: AtomicU64,
    pub queries_executed: AtomicU64,
    pub compute_micros: AtomicU64,
    pub connection_seconds: AtomicU64,
}

impl Default for UsageMeter {
    fn default() -> Self {
        Self::new()
    }
}

impl UsageMeter {
    /// Creates a new initialized usage meter.
    #[must_use]
    pub fn new() -> Self {
        Self {
            ingress_bytes: AtomicU64::new(0),
            egress_bytes: AtomicU64::new(0),
            storage_bytes: AtomicU64::new(0),
            events_published: AtomicU64::new(0),
            queries_executed: AtomicU64::new(0),
            compute_micros: AtomicU64::new(0),
            connection_seconds: AtomicU64::new(0),
        }
    }

    /// Records ingress byte count.
    pub fn record_ingress(&self, bytes: u64) {
        self.ingress_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Records egress byte count.
    pub fn record_egress(&self, bytes: u64) {
        self.egress_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Updates stored byte count gauge.
    pub fn set_storage_bytes(&self, bytes: u64) {
        self.storage_bytes.store(bytes, Ordering::Relaxed);
    }

    /// Records an event publish.
    pub fn record_event_published(&self, bytes: u64, compute_micros: u64) {
        self.events_published.fetch_add(1, Ordering::Relaxed);
        self.record_ingress(bytes);
        self.compute_micros
            .fetch_add(compute_micros, Ordering::Relaxed);
    }

    /// Records a query REQ execution.
    pub fn record_query_executed(&self, egress_bytes: u64, compute_micros: u64) {
        self.queries_executed.fetch_add(1, Ordering::Relaxed);
        self.record_egress(egress_bytes);
        self.compute_micros
            .fetch_add(compute_micros, Ordering::Relaxed);
    }

    /// Records connection duration in seconds.
    pub fn record_connection_duration(&self, duration_secs: u64) {
        self.connection_seconds
            .fetch_add(duration_secs, Ordering::Relaxed);
    }

    /// Exports a snapshot copy as a `UsageRecord`.
    #[must_use]
    pub fn snapshot(&self) -> UsageRecord {
        UsageRecord {
            ingress_bytes: self.ingress_bytes.load(Ordering::Relaxed),
            egress_bytes: self.egress_bytes.load(Ordering::Relaxed),
            storage_bytes: self.storage_bytes.load(Ordering::Relaxed),
            events_published: self.events_published.load(Ordering::Relaxed),
            queries_executed: self.queries_executed.load(Ordering::Relaxed),
            compute_micros: self.compute_micros.load(Ordering::Relaxed),
            connection_seconds: self.connection_seconds.load(Ordering::Relaxed),
        }
    }
}

/// Converts a computed `f64` cost total to `u64` satoshis, fail-closed on `NaN`.
///
/// Rust's `f64 as u64` already saturates `+Infinity` to `u64::MAX` and any negative value to `0`
/// — but it maps `NaN` to `0`, the *opposite* of fail-closed for a cost calculation (a NaN rate
/// — e.g. an operator-supplied `RateCard` field that is unvalidated `NaN`/non-finite — would
/// silently bill nothing rather than erroring or billing the maximum). No `RateCard`/
/// `InfrastructureCostRates` is built from untrusted input today (only `Default`/hardcoded
/// literals), so this is defense-in-depth rather than a live gap; treating an unrepresentable
/// total as maximally billable matches the same fail-closed direction already used for the
/// `i64::try_from` casts elsewhere in this module.
fn finite_ceil_to_u64(total: f64) -> u64 {
    if total.is_nan() {
        u64::MAX
    } else {
        total.ceil() as u64
    }
}

/// Operational cost rates for hosting infrastructure (in millisatoshis or micro-sats).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct InfrastructureCostRates {
    /// Storage cost per MB-month in satoshis.
    pub storage_sats_per_mb_month: f64,
    /// Egress bandwidth cost per GB in satoshis.
    pub egress_sats_per_gb: f64,
    /// Ingress bandwidth cost per GB in satoshis.
    pub ingress_sats_per_gb: f64,
    /// CPU compute cost per CPU-second in satoshis.
    pub cpu_sats_per_second: f64,
    /// Fixed base infrastructure hosting cost per day in satoshis.
    pub base_daily_hosting_sats: u64,
}

impl Default for InfrastructureCostRates {
    fn default() -> Self {
        Self {
            storage_sats_per_mb_month: 10.0, // 10 sats per MB/month
            egress_sats_per_gb: 100.0,       // 100 sats per GB egress
            ingress_sats_per_gb: 10.0,       // 10 sats per GB ingress
            cpu_sats_per_second: 5.0,        // 5 sats per CPU second
            base_daily_hosting_sats: 500,    // 500 sats base hosting overhead/day
        }
    }
}

/// Operational cost tracker for calculating relay infrastructure costs.
#[derive(Debug)]
pub struct OpCostTracker {
    rates: InfrastructureCostRates,
    total_operational_sats: AtomicU64,
}

impl OpCostTracker {
    /// Creates a new operational cost tracker with given cost rates.
    #[must_use]
    pub fn new(rates: InfrastructureCostRates) -> Self {
        Self {
            rates,
            total_operational_sats: AtomicU64::new(0),
        }
    }

    /// Calculates estimated infrastructure cost for a usage record over a given duration in seconds.
    #[must_use]
    pub fn calculate_usage_cost(&self, usage: &UsageRecord, duration_secs: u64) -> u64 {
        let storage_mb = usage.storage_bytes as f64 / 1_048_576.0;
        let storage_cost = storage_mb
            * self.rates.storage_sats_per_mb_month
            * (duration_secs as f64 / (30.0 * 86400.0));

        let ingress_gb = usage.ingress_bytes as f64 / 1_073_741_824.0;
        let ingress_cost = ingress_gb * self.rates.ingress_sats_per_gb;

        let egress_gb = usage.egress_bytes as f64 / 1_073_741_824.0;
        let egress_cost = egress_gb * self.rates.egress_sats_per_gb;

        let cpu_secs = usage.compute_micros as f64 / 1_000_000.0;
        let cpu_cost = cpu_secs * self.rates.cpu_sats_per_second;

        let days = duration_secs as f64 / 86400.0;
        let base_cost = days * self.rates.base_daily_hosting_sats as f64;

        let total = storage_cost + ingress_cost + egress_cost + cpu_cost + base_cost;
        finite_ceil_to_u64(total)
    }

    /// Records operational hosting cost.
    pub fn add_cost(&self, cost_sats: u64) {
        self.total_operational_sats
            .fetch_add(cost_sats, Ordering::Relaxed);
    }

    /// Returns cumulative operational cost in satoshis.
    #[must_use]
    pub fn total_operational_cost_sats(&self) -> u64 {
        self.total_operational_sats.load(Ordering::Relaxed)
    }
}

/// Supported usage-based commercial pricing models.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum PricingModelType {
    /// Free access with optional quotas.
    Free,
    /// Pay-As-You-Go per byte, query, event, and compute microsecond.
    PayAsYouGo,
    /// Tiered pricing based on total monthly volume.
    Tiered,
    /// Flat periodic subscription fee + overage charges.
    Freemium,
}

/// Rate card defining prices for relay resources in satoshis.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RateCard {
    /// Price per 1MB ingress in satoshis.
    pub sats_per_mb_ingress: f64,
    /// Price per 1MB egress in satoshis.
    pub sats_per_mb_egress: f64,
    /// Price per 1MB-month storage in satoshis.
    pub sats_per_mb_month_storage: f64,
    /// Price per 1,000 published events in satoshis.
    pub sats_per_1k_events: f64,
    /// Price per 1,000 executed queries in satoshis.
    pub sats_per_1k_queries: f64,
    /// Price per CPU second in satoshis.
    pub sats_per_cpu_second: f64,
    /// Base periodic subscription fee in satoshis.
    pub base_subscription_sats: u64,
    /// Free resource allowance included per billing cycle.
    pub free_allowance: UsageRecord,
}

impl Default for RateCard {
    fn default() -> Self {
        Self {
            sats_per_mb_ingress: 20.0,
            sats_per_mb_egress: 50.0,
            sats_per_mb_month_storage: 50.0,
            sats_per_1k_events: 100.0,
            sats_per_1k_queries: 100.0,
            sats_per_cpu_second: 10.0,
            base_subscription_sats: 0,
            free_allowance: UsageRecord::default(),
        }
    }
}

/// Pricing tier for tiered commercial plans.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PricingTier {
    pub tier_name: String,
    pub max_storage_bytes: u64,
    pub max_monthly_queries: u64,
    pub monthly_fee_sats: u64,
    pub overage_rate_card: RateCard,
}

/// Pricing model calculator for commercial relay services.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PricingModel {
    pub model_type: PricingModelType,
    pub rate_card: RateCard,
    pub tiers: Vec<PricingTier>,
}

impl Default for PricingModel {
    fn default() -> Self {
        Self {
            model_type: PricingModelType::PayAsYouGo,
            rate_card: RateCard::default(),
            tiers: Vec::new(),
        }
    }
}

impl PricingModel {
    /// Creates a Pay-As-You-Go pricing model.
    #[must_use]
    pub fn pay_as_you_go(rate_card: RateCard) -> Self {
        Self {
            model_type: PricingModelType::PayAsYouGo,
            rate_card,
            tiers: Vec::new(),
        }
    }

    /// Creates a Freemium pricing model with free tier allowance.
    #[must_use]
    pub fn freemium(free_allowance: UsageRecord, overage_rate_card: RateCard) -> Self {
        let mut rate_card = overage_rate_card;
        rate_card.free_allowance = free_allowance;
        Self {
            model_type: PricingModelType::Freemium,
            rate_card,
            tiers: Vec::new(),
        }
    }

    /// Calculates billable amount in satoshis for a usage record over a given period in seconds.
    #[must_use]
    pub fn calculate_billable_sats(&self, usage: &UsageRecord, duration_secs: u64) -> u64 {
        match self.model_type {
            PricingModelType::Free => 0,
            PricingModelType::PayAsYouGo | PricingModelType::Freemium => {
                let free = &self.rate_card.free_allowance;

                let billable_ingress = usage.ingress_bytes.saturating_sub(free.ingress_bytes);
                let billable_egress = usage.egress_bytes.saturating_sub(free.egress_bytes);
                let billable_storage = usage.storage_bytes.saturating_sub(free.storage_bytes);
                let billable_events = usage.events_published.saturating_sub(free.events_published);
                let billable_queries = usage.queries_executed.saturating_sub(free.queries_executed);
                let billable_compute = usage.compute_micros.saturating_sub(free.compute_micros);

                let ingress_mb = billable_ingress as f64 / 1_048_576.0;
                let ingress_cost = ingress_mb * self.rate_card.sats_per_mb_ingress;

                let egress_mb = billable_egress as f64 / 1_048_576.0;
                let egress_cost = egress_mb * self.rate_card.sats_per_mb_egress;

                let storage_mb = billable_storage as f64 / 1_048_576.0;
                let storage_cost = storage_mb
                    * self.rate_card.sats_per_mb_month_storage
                    * (duration_secs as f64 / (30.0 * 86400.0));

                let events_cost =
                    (billable_events as f64 / 1000.0) * self.rate_card.sats_per_1k_events;
                let queries_cost =
                    (billable_queries as f64 / 1000.0) * self.rate_card.sats_per_1k_queries;

                let cpu_secs = billable_compute as f64 / 1_000_000.0;
                let cpu_cost = cpu_secs * self.rate_card.sats_per_cpu_second;

                let total = self.rate_card.base_subscription_sats as f64
                    + ingress_cost
                    + egress_cost
                    + storage_cost
                    + events_cost
                    + queries_cost
                    + cpu_cost;

                finite_ceil_to_u64(total)
            }
            PricingModelType::Tiered => {
                // Find matching tier based on usage bounds
                for tier in &self.tiers {
                    if usage.storage_bytes <= tier.max_storage_bytes
                        && usage.queries_executed <= tier.max_monthly_queries
                    {
                        return tier.monthly_fee_sats;
                    }
                }
                // Fallback to highest tier fee + overage calculation using last tier's rate card
                let base = self
                    .tiers
                    .last()
                    .map(|t| t.monthly_fee_sats)
                    .unwrap_or(1_000);
                let overage_card = self
                    .tiers
                    .last()
                    .map(|t| &t.overage_rate_card)
                    .unwrap_or(&self.rate_card);

                let overage_model = PricingModel::pay_as_you_go(overage_card.clone());
                base.saturating_add(overage_model.calculate_billable_sats(usage, duration_secs))
            }
        }
    }
}

/// Status of a client billing account.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum AccountStatus {
    /// Account is active and permitted to use relay resources.
    Active,
    /// Prepaid balance exhausted or payment overdue.
    Overdue,
    /// Account quota or hard limit exceeded.
    ExceededQuota,
    /// Account suspended by administrator or abuse prevention.
    Suspended,
}

/// Commercial hosting client account state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountState {
    pub account_id: String,
    pub pubkey: Option<String>,
    pub balance_sats: i64,
    pub credit_limit_sats: u64,
    pub status: AccountStatus,
    pub usage: UsageRecord,
    pub pricing_model: PricingModel,
    pub registered_at: u64,
}

/// Line item in a generated relay hosting invoice.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InvoiceLineItem {
    pub description: String,
    pub quantity: u64,
    pub unit_name: String,
    pub amount_sats: u64,
}

/// Status of an invoice.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum InvoiceStatus {
    Pending,
    Paid,
    Cancelled,
}

/// Commercial hosting billing invoice.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Invoice {
    pub invoice_id: String,
    pub account_id: String,
    pub created_at: u64,
    pub period_start: u64,
    pub period_end: u64,
    pub usage_snapshot: UsageRecord,
    pub line_items: Vec<InvoiceLineItem>,
    pub total_sats: u64,
    pub status: InvoiceStatus,
}

/// Maximum number of billing invoices retained in memory.
pub const MAX_BILLING_INVOICES: usize = 10_000;

/// Maximum number of client billing accounts supported in memory.
pub const MAX_BILLING_ACCOUNTS: usize = 10_000;

/// Builds an unpredictable invoice id from a sequence counter: 128 bits from two keyed
/// hashes. `RandomState` keys come from OS entropy, so successive invoices cannot be
/// enumerated from outside — unlike the previous `INV-%06d` counter, which leaked volume
/// and was directly guessable. The counter still feeds uniqueness if entropy ever repeated.
fn new_invoice_id(seq: u64) -> String {
    let hi = RandomState::new().hash_one(seq);
    let lo = RandomState::new().hash_one(!seq);
    format!("INV-{hi:016x}{lo:016x}")
}

/// The most negative balance an account may hold, as an `i64`.
///
/// `credit_limit_sats` is a `u64` and the balance is an `i64`, so the obvious
/// `-(credit_limit_sats as i64)` is wrong twice over: a limit above `i64::MAX` wraps to a
/// *negative* value whose negation is then positive, inverting every comparison it guards, and a
/// limit of exactly `i64::MAX as u64 + 1` negates to `i64::MIN`, which overflows. Both were live
/// in this file until 2026-09-19 — the same bug class the three `try_from` comments elsewhere in
/// it were already written to prevent.
///
/// Saturating at `i64::MIN` for an unrepresentable limit is permissive, deliberately: an operator
/// who configured a credit limit above nine quintillion sats asked for an effectively unbounded
/// one. The direction that must never happen is the wrapped one, where a large limit silently
/// becomes a *tighter* floor than a small one.
fn credit_floor_sats(credit_limit_sats: u64) -> i64 {
    i64::try_from(credit_limit_sats)
        .map(i64::saturating_neg)
        .unwrap_or(i64::MIN)
}

/// Commercial hosting profitability summary report.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BillingReport {
    pub total_revenue_sats: u64,
    pub total_operational_cost_sats: u64,
    pub net_margin_sats: i64,
    pub active_accounts_count: usize,
    pub total_invoices_generated: usize,
    pub total_invoices_paid: usize,
}

/// Commercial relay hosting billing engine managing accounts, metering, invoices, and profitability.
#[derive(Debug)]
pub struct BillingEngine {
    accounts: RwLock<HashMap<String, AccountState>>,
    invoices: Mutex<Vec<Invoice>>,
    op_cost_tracker: OpCostTracker,
    next_invoice_num: AtomicU64,
    total_revenue_sats: AtomicU64,
}

impl BillingEngine {
    /// Creates a new commercial billing engine with default operational cost rates.
    #[must_use]
    pub fn new(cost_rates: InfrastructureCostRates) -> Self {
        Self {
            accounts: RwLock::new(HashMap::new()),
            invoices: Mutex::new(Vec::new()),
            op_cost_tracker: OpCostTracker::new(cost_rates),
            next_invoice_num: AtomicU64::new(1),
            total_revenue_sats: AtomicU64::new(0),
        }
    }

    /// Registers or updates a client billing account.
    pub fn register_account(
        &self,
        account_id: String,
        pubkey: Option<String>,
        initial_balance_sats: i64,
        pricing_model: PricingModel,
    ) -> AccountState {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let account = AccountState {
            account_id: account_id.clone(),
            pubkey,
            balance_sats: initial_balance_sats,
            credit_limit_sats: 0,
            status: if initial_balance_sats >= 0 {
                AccountStatus::Active
            } else {
                AccountStatus::Overdue
            },
            usage: UsageRecord::default(),
            pricing_model,
            registered_at: now,
        };

        let mut accounts = self.accounts.write().unwrap_or_else(|p| p.into_inner());
        if accounts.len() >= MAX_BILLING_ACCOUNTS && !accounts.contains_key(&account_id) {
            if let Some(evict_id) = accounts
                .iter()
                .find(|(_, a)| a.status != AccountStatus::Active)
                .map(|(k, _)| k.clone())
            {
                accounts.remove(&evict_id);
            } else if let Some(oldest_id) = accounts.keys().next().cloned() {
                accounts.remove(&oldest_id);
            }
        }
        accounts.insert(account_id, account.clone());
        account
    }

    /// Records a manual operator credit (e.g. an out-of-band arrangement) into an
    /// account balance.
    ///
    /// Bookkeeping only: this proves no payment and must never steer access. The only
    /// thing counted as revenue is such manual credits; internal prepaid-balance
    /// deductions on invoicing move existing credit and add no new revenue.
    pub fn credit_manual(&self, account_id: &str, amount_sats: u64) -> Result<i64, &'static str> {
        // A bare `as i64` would silently wrap negative past `i64::MAX` and *debit* the account
        // instead of crediting it. Fail closed: reject rather than apply a wrapped amount.
        let amount_i64 =
            i64::try_from(amount_sats).map_err(|_| "amount exceeds representable range")?;

        let mut accounts = self.accounts.write().unwrap_or_else(|p| p.into_inner());
        let account = accounts.get_mut(account_id).ok_or("account not found")?;

        account.balance_sats = account.balance_sats.saturating_add(amount_i64);
        self.total_revenue_sats
            .fetch_add(amount_sats, Ordering::Relaxed);

        if account.balance_sats >= credit_floor_sats(account.credit_limit_sats)
            && account.status == AccountStatus::Overdue
        {
            account.status = AccountStatus::Active;
        }

        Ok(account.balance_sats)
    }

    /// Records resource usage for a client account and checks if access is allowed.
    ///
    /// Deliberately not connected to any request path: wiring this in would be access
    /// enforcement, which is the B3 design documented at the top of this module and
    /// requires an authenticated admin surface, global exposure caps and per-hash
    /// anti-replay first. Evaluated in tests only.
    pub fn record_and_check_access(
        &self,
        account_id: &str,
        usage_delta: &UsageRecord,
    ) -> Result<(), &'static str> {
        let mut accounts = self.accounts.write().unwrap_or_else(|p| p.into_inner());
        let account = accounts.get_mut(account_id).ok_or("account not found")?;

        if account.status == AccountStatus::Suspended {
            return Err("account suspended");
        }

        account.usage.accumulate(usage_delta);

        // Check if prepaid balance + credit limit is exhausted for non-free models
        if account.pricing_model.model_type != PricingModelType::Free {
            let billable = account
                .pricing_model
                .calculate_billable_sats(&account.usage, 30 * 86400);

            // A bare `as i64` would silently wrap a huge `billable` negative, turning a
            // subtraction into an addition and bypassing the quota check entirely. Fail closed:
            // an unrepresentable `billable` is treated as maximally billable, never as free.
            let billable_i64 = i64::try_from(billable).unwrap_or(i64::MAX);
            // The subtraction itself needed the same care the cast above already got: a very
            // negative balance minus a maximal `billable_i64` underflows, and a wrapped result is
            // a large *positive* remaining balance — the quota check the two lines above exist to
            // enforce, bypassed one operation later. `saturating_sub` pins it at `i64::MIN`, which
            // is below every representable credit floor and therefore fails closed.
            if account.balance_sats.saturating_sub(billable_i64)
                < credit_floor_sats(account.credit_limit_sats)
            {
                account.status = AccountStatus::ExceededQuota;
                return Err("insufficient balance / credit limit exceeded");
            }
        }

        Ok(())
    }

    /// Generates an invoice for an account over a billing period.
    pub fn generate_invoice(
        &self,
        account_id: &str,
        period_start: u64,
        period_end: u64,
    ) -> Result<Invoice, &'static str> {
        let mut accounts = self.accounts.write().unwrap_or_else(|p| p.into_inner());
        let account = accounts.get_mut(account_id).ok_or("account not found")?;

        let duration = period_end.saturating_sub(period_start);
        let total_sats = account
            .pricing_model
            .calculate_billable_sats(&account.usage, duration);

        let inv_num = self.next_invoice_num.fetch_add(1, Ordering::Relaxed);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let line_items = vec![
            InvoiceLineItem {
                description: "Ingress Bandwidth".to_owned(),
                quantity: account.usage.ingress_bytes / 1024,
                unit_name: "KB".to_owned(),
                amount_sats: finite_ceil_to_u64(
                    account.usage.ingress_bytes as f64 / 1_048_576.0
                        * account.pricing_model.rate_card.sats_per_mb_ingress,
                ),
            },
            InvoiceLineItem {
                description: "Egress Bandwidth".to_owned(),
                quantity: account.usage.egress_bytes / 1024,
                unit_name: "KB".to_owned(),
                amount_sats: finite_ceil_to_u64(
                    account.usage.egress_bytes as f64 / 1_048_576.0
                        * account.pricing_model.rate_card.sats_per_mb_egress,
                ),
            },
            InvoiceLineItem {
                description: "Event Storage & Queries".to_owned(),
                quantity: account
                    .usage
                    .events_published
                    .saturating_add(account.usage.queries_executed),
                unit_name: "Ops".to_owned(),
                amount_sats: total_sats.saturating_sub(0),
            },
        ];

        let invoice = Invoice {
            invoice_id: new_invoice_id(inv_num),
            account_id: account_id.to_owned(),
            created_at: now,
            period_start,
            period_end,
            usage_snapshot: account.usage.clone(),
            line_items,
            total_sats,
            status: InvoiceStatus::Pending,
        };

        // Deduct from account balance if prepaid. This moves already-credited funds and
        // therefore adds no new revenue — revenue counts manual credits only, so a
        // credit followed by an auto-settled invoice is counted exactly once.
        //
        // `total_sats` is `u64`; a bare `as i64` cast would silently wrap negative past
        // `i64::MAX` and could compare as "sufficient balance" for an amount that is not.
        // `try_from` fails closed instead: an unrepresentable total never auto-settles, and
        // the invoice falls through to `Pending` below, same as any other insufficient-balance
        // case.
        if let Ok(total_sats_i64) = i64::try_from(total_sats) {
            if account.balance_sats >= total_sats_i64 {
                // `total_sats_i64` is non-negative (it came through `try_from` on a `u64`) and the
                // guard above establishes `balance >= total`, so this cannot underflow. Written
                // saturating anyway: the guard and the subtraction are two separate statements
                // and nothing structural keeps them together.
                account.balance_sats = account.balance_sats.saturating_sub(total_sats_i64);
                let mut inv_paid = invoice.clone();
                inv_paid.status = InvoiceStatus::Paid;

                let mut invoices = self.invoices.lock().unwrap_or_else(|p| p.into_inner());
                if invoices.len() >= MAX_BILLING_INVOICES {
                    if let Some(pos) = invoices
                        .iter()
                        .position(|i| i.status != InvoiceStatus::Pending)
                    {
                        invoices.remove(pos);
                    } else {
                        invoices.remove(0);
                    }
                }
                invoices.push(inv_paid.clone());
                return Ok(inv_paid);
            }
        }

        let mut invoices = self.invoices.lock().unwrap_or_else(|p| p.into_inner());
        if invoices.len() >= MAX_BILLING_INVOICES {
            if let Some(pos) = invoices
                .iter()
                .position(|i| i.status != InvoiceStatus::Pending)
            {
                invoices.remove(pos);
            } else {
                invoices.remove(0);
            }
        }
        invoices.push(invoice.clone());
        Ok(invoice)
    }

    /// Records operational hosting costs incurred by the relay.
    pub fn record_operational_cost(&self, cost_sats: u64) {
        self.op_cost_tracker.add_cost(cost_sats);
    }

    /// Generates a hosting economics profitability report.
    #[must_use]
    pub fn generate_report(&self) -> BillingReport {
        let revenue = self.total_revenue_sats.load(Ordering::Relaxed);
        let op_cost = self.op_cost_tracker.total_operational_cost_sats();
        // Both totals are `u64` accumulators. A bare `as i64` cast wraps negative past
        // `i64::MAX`, and subtracting a wrapped-negative `op_cost` turns this into an *addition*
        // — reporting a large profit precisely when operational costs are at their most extreme.
        // Fail closed the same way `credit_manual` and `generate_invoice` already do: an
        // unrepresentable figure saturates rather than wrapping, so the margin can only ever be
        // understated, never flattered.
        let margin = i64::try_from(revenue)
            .unwrap_or(i64::MAX)
            .saturating_sub(i64::try_from(op_cost).unwrap_or(i64::MAX));

        let accounts = self.accounts.read().unwrap_or_else(|p| p.into_inner());
        let active_count = accounts
            .values()
            .filter(|a| a.status == AccountStatus::Active)
            .count();

        let invoices = self.invoices.lock().unwrap_or_else(|p| p.into_inner());
        let total_inv = invoices.len();
        let paid_inv = invoices
            .iter()
            .filter(|i| i.status == InvoiceStatus::Paid)
            .count();

        BillingReport {
            total_revenue_sats: revenue,
            total_operational_cost_sats: op_cost,
            net_margin_sats: margin,
            active_accounts_count: active_count,
            total_invoices_generated: total_inv,
            total_invoices_paid: paid_inv,
        }
    }

    /// Reference to operational cost tracker.
    #[must_use]
    pub fn op_cost_tracker(&self) -> &OpCostTracker {
        &self.op_cost_tracker
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod margin_overflow_tests {
    use super::*;

    #[test]
    fn an_extreme_operational_cost_never_reports_a_profit() {
        // `op_cost` past `i64::MAX` used to wrap negative, turning the margin subtraction into
        // an addition and reporting an enormous profit at the exact moment costs were highest.
        let engine = BillingEngine::new(InfrastructureCostRates::default());
        engine.record_operational_cost(u64::MAX);
        let report = engine.generate_report();
        assert!(
            report.net_margin_sats <= 0,
            "extreme operational cost reported a positive margin of {}",
            report.net_margin_sats
        );
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn test_usage_meter_and_snapshot() {
        let meter = UsageMeter::new();
        meter.record_event_published(500, 100);
        meter.record_query_executed(1000, 200);
        meter.set_storage_bytes(5000);
        meter.record_connection_duration(60);

        let snap = meter.snapshot();
        assert_eq!(snap.ingress_bytes, 500);
        assert_eq!(snap.egress_bytes, 1000);
        assert_eq!(snap.storage_bytes, 5000);
        assert_eq!(snap.events_published, 1);
        assert_eq!(snap.queries_executed, 1);
        assert_eq!(snap.compute_micros, 300);
        assert_eq!(snap.connection_seconds, 60);
    }

    #[test]
    fn test_op_cost_calculation() {
        let tracker = OpCostTracker::new(InfrastructureCostRates::default());
        let usage = UsageRecord {
            storage_bytes: 10_000_000,    // ~10MB
            ingress_bytes: 1_000_000_000, // ~1GB
            egress_bytes: 2_000_000_000,  // ~2GB
            compute_micros: 5_000_000,    // 5 CPU seconds
            ..Default::default()
        };

        let cost = tracker.calculate_usage_cost(&usage, 86400); // 1 day
        assert!(cost > 500); // Should include base daily cost (500) + bandwidth + CPU
    }

    #[test]
    fn finite_ceil_to_u64_fails_closed_on_nan_instead_of_silently_zero() {
        // The bare `as u64` cast this helper replaces maps NaN to 0 — the dangerous direction
        // for a cost calculation (silently billing nothing). Must saturate to the maximum
        // instead, matching the fail-closed direction already used for the i64 overflow casts.
        assert_eq!(finite_ceil_to_u64(f64::NAN), u64::MAX);
        // Sanity: ordinary values and the existing saturating directions are unaffected.
        assert_eq!(finite_ceil_to_u64(4.2), 5);
        assert_eq!(finite_ceil_to_u64(f64::INFINITY), u64::MAX);
        assert_eq!(finite_ceil_to_u64(f64::NEG_INFINITY), 0);
    }

    #[test]
    fn a_nan_rate_card_field_bills_maximally_not_zero() {
        let model = PricingModel::pay_as_you_go(RateCard {
            sats_per_mb_ingress: f64::NAN,
            ..RateCard::default()
        });
        let usage = UsageRecord {
            ingress_bytes: 1_048_576,
            ..Default::default()
        };
        assert_eq!(model.calculate_billable_sats(&usage, 30 * 86400), u64::MAX);
    }

    #[test]
    fn test_pay_as_you_go_pricing_model() {
        let model = PricingModel::pay_as_you_go(RateCard::default());
        let usage = UsageRecord {
            ingress_bytes: 10_485_760, // 10 MB
            queries_executed: 5_000,
            ..Default::default()
        };

        let cost = model.calculate_billable_sats(&usage, 30 * 86400);
        assert!(cost >= 200); // Ingress (10MB * 20 = 200) + Queries (5k * 100 = 500)
    }

    #[test]
    fn test_freemium_pricing_model() {
        let free_allowance = UsageRecord {
            ingress_bytes: 100_000_000,
            queries_executed: 10_000,
            ..Default::default()
        };
        let model = PricingModel::freemium(free_allowance, RateCard::default());

        let usage = UsageRecord {
            ingress_bytes: 50_000_000, // Under allowance
            queries_executed: 5_000,   // Under allowance
            ..Default::default()
        };

        let cost = model.calculate_billable_sats(&usage, 30 * 86400);
        assert_eq!(cost, 0);
    }

    #[test]
    fn test_billing_engine_lifecycle() {
        let engine = BillingEngine::new(InfrastructureCostRates::default());

        let account = engine.register_account(
            "acc_123".to_owned(),
            Some("pubkey_abc".to_owned()),
            1000,
            PricingModel::pay_as_you_go(RateCard::default()),
        );
        assert_eq!(account.balance_sats, 1000);
        assert_eq!(account.status, AccountStatus::Active);

        let usage_delta = UsageRecord {
            ingress_bytes: 1_048_576,
            queries_executed: 1_000,
            ..Default::default()
        };
        assert!(engine
            .record_and_check_access("acc_123", &usage_delta)
            .is_ok());

        let inv = engine.generate_invoice("acc_123", 0, 30 * 86400).unwrap();
        assert_eq!(inv.status, InvoiceStatus::Paid); // Paid automatically via balance deduction

        engine.record_operational_cost(100);
        let report = engine.generate_report();
        assert_eq!(report.active_accounts_count, 1);
        assert_eq!(report.total_operational_cost_sats, 100);
    }

    #[test]
    fn test_manual_credit_counts_revenue_exactly_once() {
        // A credit followed by an auto-settled invoice must count revenue once: the
        // internal balance deduction moves existing credit, it is not new revenue.
        let engine = BillingEngine::new(InfrastructureCostRates::default());
        engine.register_account(
            "acc_rev".to_owned(),
            None,
            0,
            PricingModel::pay_as_you_go(RateCard::default()),
        );
        assert_eq!(engine.credit_manual("acc_rev", 10_000).unwrap(), 10_000);
        let usage = UsageRecord {
            ingress_bytes: 10_485_760,
            queries_executed: 5_000,
            ..Default::default()
        };
        assert!(engine.record_and_check_access("acc_rev", &usage).is_ok());
        let invoice = engine.generate_invoice("acc_rev", 0, 30 * 86400).unwrap();
        assert_eq!(invoice.status, InvoiceStatus::Paid);
        assert!(invoice.total_sats > 0);
        assert_eq!(engine.generate_report().total_revenue_sats, 10_000);
    }

    #[test]
    fn credit_manual_fails_closed_on_an_unrepresentable_amount() {
        // A bare `as i64` cast on an amount past `i64::MAX` would wrap negative and silently
        // *debit* the account instead of crediting it. Must be rejected instead.
        let engine = BillingEngine::new(InfrastructureCostRates::default());
        engine.register_account(
            "acc_overflow".to_owned(),
            None,
            1_000,
            PricingModel::pay_as_you_go(RateCard::default()),
        );
        let unrepresentable = i64::MAX as u64 + 1;
        assert!(engine
            .credit_manual("acc_overflow", unrepresentable)
            .is_err());
        // The balance and revenue counter must be untouched by the rejected credit.
        assert_eq!(engine.generate_report().total_revenue_sats, 0);
    }

    #[test]
    fn quota_check_fails_closed_when_billable_usage_overflows_i64() {
        // A bare `as i64` cast on a huge `billable` would wrap negative, turning the
        // subtraction into an addition and bypassing the credit-limit check entirely. An
        // unrepresentable billable amount must be treated as maximally billable, not free.
        let engine = BillingEngine::new(InfrastructureCostRates::default());
        engine.register_account(
            "acc_huge_usage".to_owned(),
            None,
            0,
            PricingModel::pay_as_you_go(RateCard {
                // An absurd per-MB rate makes `calculate_billable_sats` saturate at u64::MAX —
                // far past i64::MAX — from a realistic byte count, without needing to construct
                // an actual u64::MAX-sized `UsageRecord` field.
                sats_per_mb_ingress: 1e30,
                ..RateCard::default()
            }),
        );
        let usage = UsageRecord {
            ingress_bytes: 10 * 1024 * 1024,
            ..Default::default()
        };
        assert_eq!(
            engine.record_and_check_access("acc_huge_usage", &usage),
            Err("insufficient balance / credit limit exceeded")
        );
    }

    #[test]
    fn test_invoice_ids_are_unique_and_not_sequential() {
        let engine = BillingEngine::new(InfrastructureCostRates::default());
        engine.register_account(
            "acc_ids".to_owned(),
            None,
            0,
            PricingModel::pay_as_you_go(RateCard::default()),
        );
        let mut ids = std::collections::HashSet::new();
        for _ in 0..50 {
            let invoice = engine.generate_invoice("acc_ids", 0, 3600).unwrap();
            assert!(
                invoice.invoice_id.len() == 36 && invoice.invoice_id.starts_with("INV-"),
                "unexpected id shape: {}",
                invoice.invoice_id
            );
            assert!(
                invoice.invoice_id["INV-".len()..]
                    .chars()
                    .all(|c| c.is_ascii_hexdigit()),
                "id body must be hex: {}",
                invoice.invoice_id
            );
            assert!(ids.insert(invoice.invoice_id), "duplicate invoice id");
        }
    }

    #[test]
    fn test_billing_capacity_bounding() {
        let engine = BillingEngine::new(InfrastructureCostRates::default());
        for i in 0..(MAX_BILLING_INVOICES + 50) {
            let acc_id = format!("acc_{i}");
            engine.register_account(
                acc_id.clone(),
                None,
                0,
                PricingModel::pay_as_you_go(RateCard::default()),
            );
            let _ = engine.generate_invoice(&acc_id, 0, 3600);
        }
        let invoices = engine.invoices.lock().unwrap();
        assert!(invoices.len() <= MAX_BILLING_INVOICES);
    }

    /// Regression: `-(credit_limit_sats as i64)` inverted the credit floor for large limits.
    ///
    /// Red against the pre-2026-09-19 expression at every assertion below: for `u64::MAX` it
    /// produced `1` (a *positive* floor — stricter than a zero limit, the exact inversion), and
    /// for `i64::MAX as u64 + 1` it overflowed on the negation.
    #[test]
    fn credit_floor_is_never_positive_and_never_overflows() {
        assert_eq!(credit_floor_sats(0), 0);
        assert_eq!(credit_floor_sats(1_000), -1_000);
        assert_eq!(credit_floor_sats(i64::MAX as u64), -i64::MAX);

        // The two cases the old expression got wrong. Neither may be positive: a floor above zero
        // would mean a larger credit limit permits *less* debt than a smaller one.
        for limit in [i64::MAX as u64 + 1, u64::MAX] {
            let floor = credit_floor_sats(limit);
            assert!(
                floor <= 0,
                "credit floor for limit {limit} must not be positive, got {floor}"
            );
            assert!(
                floor <= credit_floor_sats(1_000),
                "a larger credit limit must not produce a tighter floor"
            );
        }
    }

    /// Regression: the quota check's subtraction could underflow and report a large positive
    /// remaining balance for a maximally indebted account, admitting it.
    ///
    /// Red against the pre-2026-09-19 `account.balance_sats - billable_i64`: that wrapped to a
    /// positive value and the comparison against a zero floor passed, returning `Ok(())`.
    #[test]
    fn maximally_indebted_account_is_refused_not_wrapped_into_credit() {
        let engine = BillingEngine::new(InfrastructureCostRates::default());
        engine.register_account(
            "broke".to_owned(),
            None,
            i64::MIN,
            PricingModel::pay_as_you_go(RateCard::default()),
        );

        // Usage large enough that `calculate_billable_sats` is non-zero; the exact figure does not
        // matter, only that the subtraction below it is a real one.
        let usage = UsageRecord {
            events_published: 1_000_000,
            queries_executed: 1_000_000,
            ingress_bytes: u64::MAX / 2,
            egress_bytes: u64::MAX / 2,
            ..UsageRecord::default()
        };

        let result = engine.record_and_check_access("broke", &usage);
        assert!(
            result.is_err(),
            "an account at i64::MIN with a zero credit limit must be refused, got {result:?}"
        );

        let accounts = engine.accounts.read().unwrap();
        assert_eq!(
            accounts.get("broke").map(|a| a.status),
            Some(AccountStatus::ExceededQuota)
        );
    }
}
