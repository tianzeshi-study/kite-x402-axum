//! Timing for the settlement ledger's two lock-held paths.
//!
//! `cargo run --release -p kite-x402-axum --example ledger_bench`

use kite_x402_axum::{SettlementLedger, SettlementRecord};
use std::{hint::black_box, time::Instant};

fn record(i: usize) -> SettlementRecord {
    SettlementRecord {
        tx_hash: format!("0x{i:064x}"),
        payer: "0x1111111111111111111111111111111111111111".into(),
        pay_to: "0x2222222222222222222222222222222222222222".into(),
        amount: Some("1000000000000000000".into()),
        asset: "0x3333333333333333333333333333333333333333".into(),
        network: "eip155:2368".into(),
        timestamp_secs: i as u64,
        success: true,
        error_reason: None,
    }
}

fn main() {
    for capacity in [100, 5_000, 50_000] {
        let ledger = SettlementLedger::new(capacity);
        (0..capacity).for_each(|i| ledger.record(record(i)));

        // Full ledger, one payer: every insert evicts that payer's oldest record.
        let inserts: Vec<_> = (capacity..capacity + 20_000).map(record).collect();
        let count = inserts.len() as u128;
        let start = Instant::now();
        inserts.into_iter().for_each(|r| ledger.record(r));
        let record_ns = start.elapsed().as_nanos() / count;

        // Evictions must keep the ledger capped at its configured capacity.
        let summary = ledger.summary();
        assert_eq!(
            summary.total_settlements, capacity as u64,
            "ledger should retain exactly `capacity` records after evictions"
        );

        let start = Instant::now();
        (0..20).for_each(|_| {
            black_box(ledger.summary());
        });
        let summary_us = start.elapsed().as_micros() / 20;

        println!(
            "capacity {capacity:>6}: record {record_ns:>8} ns/op, summary {summary_us:>6} us/op"
        );
    }
}
