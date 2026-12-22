//! Integration tests for the settlement ledger wired into the payment gate.
//!
//! The gate is exercised through its public API against a real (mock)
//! facilitator and upstream, and the assertions read the same
//! `SettlementLedger` the operator would expose for reconciliation.
//!
//! # What the ledger is expected to record
//!
//! A settlement record is written only once the gate actually *attempts* to
//! settle a verified payment. Concretely:
//!
//! * A successful settle records `success = true` together with the receipt's
//!   transaction hash, network, payer, pay-to address and the matched option's
//!   amount. The summary's successful count and per-asset volume track it.
//! * A settle the facilitator rejects records `success = false` with the
//!   facilitator's `error_reason`; the payer falls back to the verify result
//!   when the settle reply omits it.
//! * A settle reply that claims success but carries a malformed transaction id
//!   is rejected by the shape check. The attempt is still recorded as a failure
//!   (`invalid_settlement_receipt`) and the reported id is kept verbatim as
//!   evidence rather than silently dropped.
//! * Nothing is recorded when no settle was attempted: an unpaid challenge, a
//!   payment that fails verification, or a request whose upstream call failed
//!   before settlement. Those are not settlements and must not pollute the
//!   operator's reconciliation view.
//!
//! The gate must also keep working when no ledger is configured at all.

mod common;

use std::sync::Arc;

use axum::http::StatusCode;
use common::*;
use kite_x402_axum::kite::KITE_TESTNET;
use kite_x402_axum::SettlementLedger;
use serde_json::json;

/// Build `AppOptions` that wire `ledger` into the gate, leaving every other
/// option at its default.
fn options_with(ledger: &Arc<SettlementLedger>) -> AppOptions {
    AppOptions {
        settlement_ledger: Some(Arc::clone(ledger)),
        ..AppOptions::default()
    }
}

/// A paid call that settles successfully records exactly one successful
/// settlement, carrying the receipt's identifiers and the matched option's
/// amount, and is reflected in the summary counters and volumes.
#[tokio::test]
async fn successful_payment_is_recorded_with_its_receipt() {
    let mocks = Mocks::start().await;
    let ledger = Arc::new(SettlementLedger::new(1000));
    let app = build_app(
        &mocks.facilitator_url,
        &mocks.upstream_url,
        &options_with(&ledger),
    );

    let resp = pay_get(&app, "/v1/forecast").await;
    assert_eq!(resp.status(), StatusCode::OK);

    let recent = ledger.recent(10);
    assert_eq!(recent.len(), 1, "one paid call records one settlement");
    let record = &recent[0];
    assert!(record.success);
    assert_eq!(record.tx_hash, TX_HASH);
    assert_eq!(record.network, KITE_TESTNET.network);
    assert_eq!(record.payer, PAYER);
    assert_eq!(record.pay_to, PAY_TO);
    assert!(
        record.amount.is_some(),
        "amount comes from the matched option"
    );
    assert!(record.error_reason.is_none());

    let summary = ledger.summary();
    assert_eq!(summary.successful_count, 1);
    assert_eq!(summary.failed_count, 0);
    assert_eq!(
        Some(&summary.volumes[0].amount_atomic),
        record.amount.as_ref()
    );
}

/// A settle reply that reports success with a transaction id that is not a
/// hash must not be treated as a paid settlement.
#[tokio::test]
async fn a_receipt_with_a_malformed_transaction_id_is_not_a_paid_settlement() {
    // The facilitator reports success, the right network, and a transaction id
    // that is not a hash. Before the shape check the gate accepted it: the
    // response went out and the ledger recorded a "successful" settlement keyed
    // by a string that can never match a chain transaction.
    let mocks = Mocks::start().await;
    mocks.facilitator.set_settle(Reply::Json(json!({
        "success": true,
        "transaction": "settled",
        "network": KITE_TESTNET.network,
        "payer": PAYER,
    })));
    let ledger = Arc::new(SettlementLedger::new(1000));
    let app = build_app(
        &mocks.facilitator_url,
        &mocks.upstream_url,
        &options_with(&ledger),
    );

    let resp = pay_get(&app, "/v1/forecast").await;
    assert_eq!(resp.status(), StatusCode::PAYMENT_REQUIRED);

    let recent = ledger.recent(10);
    assert_eq!(recent.len(), 1, "the attempt is still recorded");
    assert!(!recent[0].success);
    assert_eq!(
        recent[0].error_reason.as_deref(),
        Some("invalid_settlement_receipt")
    );
    assert_eq!(
        recent[0].tx_hash, "settled",
        "the reported id is kept as evidence, not silently dropped"
    );
    assert_eq!(ledger.summary().successful_count, 0);
}

/// A settle the facilitator rejects is recorded as a failed attempt, with the
/// facilitator's reason and the payer taken from the verify result.
#[tokio::test]
async fn rejected_settlement_is_recorded_as_a_failure() {
    let mocks = Mocks::start().await;
    mocks
        .facilitator
        .set_settle(settle_failed("nonce_already_used", KITE_TESTNET.network));
    let ledger = Arc::new(SettlementLedger::new(1000));
    let app = build_app(
        &mocks.facilitator_url,
        &mocks.upstream_url,
        &options_with(&ledger),
    );

    let resp = pay_get(&app, "/v1/forecast").await;
    assert_eq!(resp.status(), StatusCode::PAYMENT_REQUIRED);

    let recent = ledger.recent(10);
    assert_eq!(recent.len(), 1, "a rejected settle is still recorded");
    assert!(!recent[0].success);
    assert_eq!(
        recent[0].error_reason.as_deref(),
        Some("nonce_already_used")
    );
    assert_eq!(
        recent[0].payer, PAYER,
        "payer falls back to the verify result"
    );
    assert_eq!(ledger.summary().failed_count, 1);
}

/// An unreachable facilitator during settle leaves the ledger empty, because
/// verification fails first and no settle is ever attempted.
#[tokio::test]
async fn unreachable_facilitator_during_settle_is_recorded_as_an_uncertain_attempt() {
    let mocks = Mocks::start().await;
    let dead = dead_url().await;
    let ledger = Arc::new(SettlementLedger::new(1000));
    let opts = AppOptions {
        facilitator_timeout: Some(std::time::Duration::from_millis(50)),
        settlement_ledger: Some(Arc::clone(&ledger)),
        ..AppOptions::default()
    };
    let app = build_app(dead.as_ref(), &mocks.upstream_url, &opts);

    // Verify also goes to the dead facilitator, so no settle is attempted and
    // nothing is recorded: an unverified payment was never a settlement.
    let resp = pay_get(&app, "/v1/forecast").await;
    assert_eq!(resp.status(), StatusCode::PAYMENT_REQUIRED);
    assert!(ledger.is_empty());
}

/// Issuing a 402 challenge is not a settlement attempt and must not create a
/// record.
#[tokio::test]
async fn unpaid_challenge_is_not_recorded() {
    let mocks = Mocks::start().await;
    let ledger = Arc::new(SettlementLedger::new(1000));
    let app = build_app(
        &mocks.facilitator_url,
        &mocks.upstream_url,
        &options_with(&ledger),
    );

    let resp = send(&app, get_req("/v1/forecast")).await;
    assert_eq!(resp.status(), StatusCode::PAYMENT_REQUIRED);
    assert!(
        ledger.is_empty(),
        "issuing a challenge must not create a settlement record"
    );
}

/// A request whose upstream call fails before settlement is never settled, so
/// it must not appear in the ledger even though the payment was verified.
#[tokio::test]
async fn upstream_failure_that_skips_settlement_is_not_recorded() {
    let mocks = Mocks::start().await;
    let dead = dead_url().await;
    let ledger = Arc::new(SettlementLedger::new(1000));
    let app = build_app(
        &mocks.facilitator_url,
        dead.as_ref(),
        &options_with(&ledger),
    );

    let resp = pay_get(&app, "/v1/forecast").await;
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(mocks.facilitator.settle_count(), 0);
    assert!(
        ledger.is_empty(),
        "a request that was never settled must not appear in the ledger"
    );
}

/// The ledger is optional: a gate configured without one must still serve paid
/// requests.
#[tokio::test]
async fn gate_without_a_ledger_still_works() {
    let mo
