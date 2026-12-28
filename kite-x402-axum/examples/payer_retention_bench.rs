//! 有界的付款方历史保留基准：只保存未确认本地记录，不请求网络或执行支付。
//!
//! Run with `cargo run -p kite-x402-axum --release --locked --example payer_retention_bench`.
//! Compare timings on the same machine/profile; the output is not a CI performance threshold.

use kite_x402_axum::{SettlementLedger, SettlementRecord};
use std::time::Instant;

fn attempt(index: u64) -> SettlementRecord {
    SettlementRecord {
        tx_hash: String::new(),
        payer: "benchmark-payer".to_owned(),
        pay_to: "benchmark-recipient".to_owned(),
        amount: None,
        asset: "fixture-asset".to_owned(),
        network: "fixture-network".to_owned(),
        timestamp_secs: index,
        success: false,
        error_reason: Some("local unconfirmed benchmark".to_owned()),
    }
}

fn main() {
    const WRITES: usize = 20_000;
    for capacity in [100, 1_000, 10_000] {
        for repeat in 0..3 {
            let ledger = SettlementLedger::new(capacity);
            for index in 0..capacity {
                ledger.record(attempt(u64::try_from(index).expect("bounded index")));
            }
            // 预填充与结果查询不计时；仅测满容量后持续写入及必要的索引回收。
            let start = Instant::now();
            for index in capacity..capacity + WRITES {
                ledger.record(attempt(u64::try_from(index).expect("bounded index")));
            }
            let elapsed_ns = start.elapsed().as_nanos();
            let retained = ledger.find_by_payer("BENCHMARK-PAYER");
            assert_eq!(retained.len(), capacity);
            assert_eq!(ledger.len(), capacity);
            assert!(retained.iter().enumerate().all(|(offset, record)| {
                record.timestamp_secs == u64::try_from(WRITES + offset).expect("bounded index")
                    && !record.success
                    && record.amount.is_none()
            }));
            assert_eq!(
                ledger.summary().failed_count,
                u64::try_from(capacity).expect("bounded capacity")
            );
            println!(
                "{}",
                serde_json::json!({
                    "benchmark": "payer-retention",
                    "capacity": capacity,
                    "writes": WRITES,
                    "repeat": repeat,
                    "elapsed_ns": elapsed_ns,
                    "retained": retained.len(),
                    "first_retained_timestamp": retained[0].timestamp_secs,
                    "last_retained_timestamp": retained[capacity - 1].timestamp_secs,
                    "real_payment": false,
                })
            );
        }
    }
}
