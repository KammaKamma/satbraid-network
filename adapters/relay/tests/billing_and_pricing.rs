//! Integration tests for relay economic integration, usage metering, operational cost tracking,
//! pricing models, and commercial billing.

use satbraid_relay::billing::{
    BillingEngine, InfrastructureCostRates, InvoiceStatus, PricingModel, PricingModelType,
    PricingTier, RateCard, UsageRecord,
};

#[test]
fn test_end_to_end_commercial_hosting_billing() {
    let cost_rates = InfrastructureCostRates {
        storage_sats_per_mb_month: 20.0,
        egress_sats_per_gb: 200.0,
        ingress_sats_per_gb: 50.0,
        cpu_sats_per_second: 10.0,
        base_daily_hosting_sats: 1000,
    };

    let engine = BillingEngine::new(cost_rates);

    // 1. Pay-As-You-Go Client Account
    let payg_model = PricingModel::pay_as_you_go(RateCard {
        sats_per_mb_ingress: 10.0,
        sats_per_mb_egress: 50.0,
        sats_per_mb_month_storage: 30.0,
        sats_per_1k_events: 100.0,
        sats_per_1k_queries: 50.0,
        sats_per_cpu_second: 5.0,
        base_subscription_sats: 500,
        free_allowance: UsageRecord::default(),
    });

    engine.register_account("client_payg".to_owned(), None, 5000, payg_model);

    // Record usage
    let usage1 = UsageRecord {
        ingress_bytes: 10_485_760, // 10 MB
        egress_bytes: 20_971_520,  // 20 MB
        storage_bytes: 5_242_880,  // 5 MB
        events_published: 2_000,
        queries_executed: 10_000,
        compute_micros: 2_000_000, // 2 CPU seconds
        connection_seconds: 3600,
    };

    assert!(engine
        .record_and_check_access("client_payg", &usage1)
        .is_ok());

    let invoice = engine
        .generate_invoice("client_payg", 0, 30 * 86400)
        .unwrap();
    assert_eq!(invoice.account_id, "client_payg");
    assert_eq!(invoice.status, InvoiceStatus::Paid); // Paid via prepaid balance
    assert!(invoice.total_sats > 0);

    // 2. Freemium Client Account Exceeding Allowance
    let free_allowance = UsageRecord {
        ingress_bytes: 5_000_000,
        queries_executed: 1_000,
        ..Default::default()
    };
    let freemium_model = PricingModel::freemium(free_allowance, RateCard::default());

    engine.register_account("client_freemium".to_owned(), None, 0, freemium_model);

    let usage_under = UsageRecord {
        ingress_bytes: 1_000_000,
        queries_executed: 500,
        ..Default::default()
    };
    assert!(engine
        .record_and_check_access("client_freemium", &usage_under)
        .is_ok());

    // Record usage exceeding free allowance
    let usage_over = UsageRecord {
        ingress_bytes: 10_000_000,
        queries_executed: 5_000,
        ..Default::default()
    };
    // Should fail with quota exceeded because balance is 0 and no credit limit
    assert_eq!(
        engine.record_and_check_access("client_freemium", &usage_over),
        Err("insufficient balance / credit limit exceeded")
    );

    // 3. Manual operator credit to clear overdue/exceeded status
    let new_balance = engine.credit_manual("client_freemium", 10_000).unwrap();
    assert_eq!(new_balance, 10_000);

    // Re-attempt after deposit
    assert!(engine
        .record_and_check_access("client_freemium", &usage_over)
        .is_ok());

    // 4. Tiered Pricing Model Test
    let tiered_model = PricingModel {
        model_type: PricingModelType::Tiered,
        rate_card: RateCard::default(),
        tiers: vec![
            PricingTier {
                tier_name: "Basic".to_owned(),
                max_storage_bytes: 100_000_000,
                max_monthly_queries: 10_000,
                monthly_fee_sats: 1000,
                overage_rate_card: RateCard::default(),
            },
            PricingTier {
                tier_name: "Pro".to_owned(),
                max_storage_bytes: 1_000_000_000,
                max_monthly_queries: 100_000,
                monthly_fee_sats: 5000,
                overage_rate_card: RateCard::default(),
            },
        ],
    };

    engine.register_account("client_tiered".to_owned(), None, 10_000, tiered_model);
    let tiered_usage = UsageRecord {
        storage_bytes: 50_000_000,
        queries_executed: 5_000,
        ..Default::default()
    };
    assert!(engine
        .record_and_check_access("client_tiered", &tiered_usage)
        .is_ok());

    let tiered_inv = engine
        .generate_invoice("client_tiered", 0, 30 * 86400)
        .unwrap();
    assert_eq!(tiered_inv.total_sats, 1000); // Matched Basic tier fee

    // 5. Host Operational Cost Tracking & Profitability Report
    engine.record_operational_cost(1500);
    let report = engine.generate_report();

    assert_eq!(report.total_revenue_sats, 10_000); // Manual credits only: the one
                                                   // 10_000 credit above. Internal prepaid-balance deductions on auto-settled
                                                   // invoices move existing credit and must not add revenue a second time.
    assert_eq!(report.total_operational_cost_sats, 1500);
    assert!(report.net_margin_sats > 0);
    assert_eq!(report.active_accounts_count, 2);
}
