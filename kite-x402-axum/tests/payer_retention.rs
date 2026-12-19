//! 付款方保留队列回归；仅写入本地未确认记录，不访问RPC或声明链上结算。

use kite_x402_axum::{SettlementLedger, SettlementRecord};

fn attempt(index: u64, payer: &str) -> SettlementRecord {
    SettlementRecord {
        tx_hash: String::new(),
        payer: payer.to_owned(),
        pay_to: "fixture-recipient".to_owned(),
        amount: None,
        asset: "fixture-asset".to_owned(),
        network: "fixture-network".to_owned(),
        timestamp_secs: index,
        success: false,
        error_reason: Some("local unconfirmed fixture".to_owned()),
    }
}

fn timestamps(ledger: &SettlementLedger, payer: &str) -> Vec<u64> {
    ledger
        .find_by_payer(payer)
        .iter()
        .map(|record| record.timestamp_secs)
        .collect()
}

#[test]
fn payer_retention_preserves_latest_attempts_after_many_wraps() {
    let ledger = SettlementLedger::new(100);
    for index in 0..1024 {
        ledger.record(attempt(index, "Agent-A"));
    }
    assert_eq!(ledger.len(), 100);
    assert_eq!(
        timestamps(&ledger, "agent-a"),
        (924..1024).collect::<Vec<_>>()
    );
    assert_eq!(
        ledger
            .recent(100)
            .iter()
            .map(|record| record.timestamp_secs)
            .collect::<Vec<_>>(),
        (924..1024).rev().collect::<Vec<_>>()
    );
    let summary = ledger.summary();
    assert_eq!(summary.failed_count, 100);
    assert_eq!(summary.successful_count, 0);
    assert!(summary.volumes.is_empty());
    assert_eq!(ledger.find_by_payer("AGENT-A")[0].payer, "Agent-A");
}

#[test]
fn payer_retention_keeps_interleaved_histories_in_retained_order() {
    let ledger = SettlementLedger::new(100);
    for index in 0..275 {
        ledger.record(attempt(index, &format!("Agent-{}", index % 3)));
    }
    for payer in 0..3 {
        let expected = (175..275)
            .filter(|index| index % 3 == payer)
            .collect::<Vec<_>>();
        assert_eq!(timestamps(&ledger, &format!("AGENT-{payer}")), expected);
    }
    assert_eq!(ledger.len(), 100);
}

#[test]
fn payer_retention_replaces_failed_records_across_payers_after_wraps() {
    let ledger = SettlementLedger::new(100);
    for index in 0..180 {
        let mut record = attempt(index, "Agent-A");
        // 这些只是内存索引标识，不是交易哈希或支付凭据。
        record.tx_hash = format!("tx-{index}");
        ledger.record(record);
    }
    let mut replacement = attempt(1000, "AGENT-B");
    replacement.tx_hash = "TX-130".to_owned();
    ledger.record(replacement.clone());
    assert_eq!(timestamps(&ledger, "agent-b"), vec![1000]);
    assert_eq!(
        timestamps(&ledger, "agent-a"),
        (80..180).filter(|index| *index != 130).collect::<Vec<_>>()
    );
    assert_eq!(
        ledger.get_by_network_tx("fixture-network", " tx-130 "),
        Some(replacement)
    );
    ledger.record(attempt(1001, "Agent-A"));
    assert_eq!(
        timestamps(&ledger, "agent-a"),
        (81..180)
            .filter(|index| *index != 130)
            .chain([1001])
            .collect::<Vec<_>>()
    );
    // 同一失败记录再次转回原付款方时，旧索引必须清空，也不能多淘汰一项。
    let mut returned = attempt(1002, "Agent-A");
    returned.tx_hash = "tx-130".to_owned();
    ledger.record(returned);
    assert!(ledger.find_by_payer("agent-b").is_empty());
    assert_eq!(
        timestamps(&ledger, "agent-a"),
        (81..180)
            .filter(|index| *index != 130)
            .chain([1001, 1002])
            .collect::<Vec<_>>()
    );
    assert_eq!(ledger.len(), 100);
    assert_eq!(
        ledger
            .recent(3)
            .iter()
            .map(|record| record.timestamp_secs)
            .collect::<Vec<_>>(),
        vec![1002, 1001, 179]
    );
}

#[test]
fn payer_retention_snapshots_are_owned_and_cloned_handles_share_history() {
    let ledger = SettlementLedger::new(100);
    let shared = ledger.clone();
    for index in 0..250 {
        if index % 2 == 0 {
            ledger.record(attempt(index, "Agent-A"));
        } else {
            shared.record(attempt(index, "agent-a"));
        }
    }
    let mut snapshot = ledger.find_by_payer("agent-a");
    snapshot[0].payer = "snapshot-only".to_owned();
    snapshot[0].error_reason = None;
    snapshot.reverse();
    assert_eq!(
        timestamps(&shared, "AGENT-A"),
        (150..250).collect::<Vec<_>>()
    );
    shared.record(attempt(250, "Agent-A"));
    assert_eq!(
        timestamps(&ledger, "agent-a"),
        (151..251).collect::<Vec<_>>()
    );
    assert_eq!(ledger.len(), 100);
    assert_eq!(ledger.recent(1)[0].timestamp_secs, 250);
    assert_eq!(snapshot[99].payer, "snapshot-only");
}
