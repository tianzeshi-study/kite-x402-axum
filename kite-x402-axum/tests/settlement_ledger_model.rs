//! Public in-memory ledger contract compared with an independent scan model.
//! Synthetic caller records exercise retention and queries, not chain verification.

use kite_x402_axum::{
    LedgerSummary, SettlementLedger, SettlementReconciliation, SettlementRecord, SettlementVolume,
};
use num_bigint::BigUint;

const NETWORKS: [&str; 2] = ["eip155:2366", "eip155:2368"];

#[derive(Clone, Debug)]
struct Entry {
    record: SettlementRecord,
    volume: Option<BigUint>,
}

#[derive(Debug)]
struct ScanModel {
    capacity: usize,
    entries: Vec<Entry>,
    removed: Vec<SettlementRecord>,
}

impl ScanModel {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            entries: Vec::new(),
            removed: Vec::new(),
        }
    }

    fn record(&mut self, entry: Entry) {
        self.removed.clear();
        let candidate = &entry.record;
        if !candidate.tx_hash.trim().is_empty() {
            let previous = self.entries.iter().position(|item| {
                item.record.network == candidate.network
                    && item
                        .record
                        .tx_hash
                        .trim()
                        .eq_ignore_ascii_case(candidate.tx_hash.trim())
            });
            if let Some(index) = previous {
                if self.entries[index].record.success {
                    return;
                }
                self.removed.push(self.entries.remove(index).record);
            }
        }
        self.entries.push(entry);
        if self.entries.len() > self.capacity {
            self.removed.push(self.entries.remove(0).record);
        }
    }

    fn by_network_tx(&self, network: &str, hash: &str) -> Option<SettlementRecord> {
        self.entries
            .iter()
            .find(|item| {
                !item.record.tx_hash.trim().is_empty()
                    && item.record.network == network
                    && item.record.tx_hash.trim().eq_ignore_ascii_case(hash.trim())
            })
            .map(|item| item.record.clone())
    }

    fn by_tx(&self, hash: &str) -> Option<SettlementRecord> {
        let found: Vec<_> = self
            .entries
            .iter()
            .filter(|item| {
                !item.record.tx_hash.trim().is_empty()
                    && item.record.tx_hash.trim().eq_ignore_ascii_case(hash.trim())
            })
            .collect();
        (found.len() == 1).then(|| found[0].record.clone())
    }

    fn summary(&self) -> LedgerSummary {
        // 参考模型只全表扫描；不复用生产索引、金额解析器或BTreeMap分组算法。
        let mut volumes: Vec<SettlementVolume> = Vec::new();
        let mut successful_count = 0;
        let mut failed_count = 0;
        for entry in &self.entries {
            if !entry.record.success {
                failed_count += 1;
                continue;
            }
            successful_count += 1;
            let Some(amount) = &entry.volume else {
                continue;
            };
            let record = &entry.record;
            if let Some(total) = volumes.iter_mut().find(|total| {
                total.network == record.network && total.asset.eq_ignore_ascii_case(&record.asset)
            }) {
                let previous = total.amount_atomic.parse::<BigUint>().unwrap();
                total.amount_atomic = (previous + amount).to_string();
            } else {
                volumes.push(SettlementVolume {
                    network: record.network.clone(),
                    asset: record.asset.to_ascii_lowercase(),
                    amount_atomic: amount.to_string(),
                });
            }
        }
        LedgerSummary {
            volumes,
            successful_count,
            failed_count,
        }
    }
}

#[derive(Debug)]
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn tx(id: u64) -> String {
    format!("0x{id:064x}")
}
fn payer(id: u64) -> String {
    format!("0x{:040x}", 0xaa + id)
}

fn amount(variant: u64) -> (Option<String>, Option<BigUint>) {
    // 每个输入的预期贡献预先声明；不照搬被测decimal_uint256的判断过程。
    match variant % 9 {
        0 => (Some("1".into()), Some(1_u8.into())),
        1 => (Some("0007".into()), Some(7_u8.into())),
        2 => (Some("19".into()), Some(19_u8.into())),
        3 => (None, None),
        4 => (Some("0".into()), None),
        5 => (Some("not-an-amount".into()), None),
        6 => (
            Some(
                "115792089237316195423570985008687907853269984665640564039457584007913129639935"
                    .into(),
            ),
            Some(BigUint::from_bytes_be(&[0xff; 32])),
        ),
        7 => (
            Some(
                "115792089237316195423570985008687907853269984665640564039457584007913129639936"
                    .into(),
            ),
            None,
        ),
        _ => {
            let value: BigUint = BigUint::from(1_u8) << 255_usize;
            (Some(value.to_string()), Some(value))
        }
    }
}

fn entry(id: u64, network: usize, owner: u64, success: bool, variant: u64, ordinal: u64) -> Entry {
    let (amount, volume) = amount(variant);
    Entry {
        record: SettlementRecord {
            tx_hash: tx(id),
            payer: payer(owner),
            pay_to: "synthetic-recipient".into(),
            amount,
            asset: format!("0x{:040x}", 0xcafe + id % 2),
            network: NETWORKS[network].into(),
            // 故意与写入顺序相反：recent承诺的是最近写入，不是按时间字段排序。
            timestamp_secs: 2_000_000 - ordinal,
            success,
            error_reason: (!success).then(|| "synthetic unconfirmed attempt".into()),
        },
        volume,
    }
}

fn sorted_volumes(mut summary: LedgerSummary) -> LedgerSummary {
    // 汇总只比较分组内容，不额外规定公开接口未承诺的分组排列顺序。
    summary
        .volumes
        .sort_by(|a, b| a.network.cmp(&b.network).then(a.asset.cmp(&b.asset)));
    summary
}

fn check(ledger: &SettlementLedger, model: &ScanModel, capacity: usize, seed: u64, step: u64) {
    assert_eq!(
        ledger.len(),
        model.entries.len(),
        "capacity={capacity} seed={seed} step={step}"
    );
    assert_eq!(ledger.is_empty(), model.entries.is_empty());
    assert_eq!(
        sorted_volumes(ledger.summary()),
        sorted_volumes(model.summary())
    );
    let expected: Vec<_> = model
        .entries
        .iter()
        .rev()
        .map(|item| item.record.clone())
        .collect();
    for limit in [0, 1, 5, capacity, usize::MAX] {
        let newest: Vec<_> = expected.iter().take(limit).cloned().collect();
        assert_eq!(ledger.recent(limit), newest);
        let with_details: Vec<_> = newest
            .into_iter()
            .map(|record| (record, None::<SettlementReconciliation>))
            .collect();
        assert_eq!(ledger.recent_with_reconciliation(limit), with_details);
        let filtered: Vec<_> = expected
            .iter()
            .filter(|record| record.network == NETWORKS[1] && !record.success)
            .take(limit)
            .cloned()
            .map(|record| (record, None::<SettlementReconciliation>))
            .collect();
        assert_eq!(
            ledger.recent_with_reconciliation_matching(limit, |record| {
                record.network == NETWORKS[1] && !record.success
            }),
            filtered
        );
    }

    let mut hashes = vec![
        String::new(),
        "   ".into(),
        tx(1),
        tx(2),
        tx(3),
        tx(999_999),
    ];
    hashes.extend(
        model
            .entries
            .iter()
            .map(|item| item.record.tx_hash.trim().to_ascii_lowercase()),
    );
    // 淘汰/替换后的旧键也立即检查，不能只验证仍被保留的记录。
    hashes.extend(
        model
            .removed
            .iter()
            .map(|record| record.tx_hash.trim().to_ascii_lowercase()),
    );
    hashes.sort();
    hashes.dedup();
    for hash in hashes {
        let alias = format!("  {}  ", hash.to_ascii_uppercase());
        assert_eq!(ledger.get_by_tx(&alias), model.by_tx(&hash));
        for network in NETWORKS {
            assert_eq!(
                ledger.get_by_network_tx(network, &alias),
                model.by_network_tx(network, &hash)
            );
        }
        assert!(ledger
            .get_by_network_tx("synthetic-unknown-network", &alias)
            .is_none());
    }
    for id in 0..6 {
        let query = payer(id).to_ascii_uppercase();
        let mut actual = ledger.find_by_payer(&query);
        let mut wanted: Vec<_> = model
            .entries
            .iter()
            .filter(|item| item.record.payer.eq_ignore_ascii_case(&query))
            .map(|item| item.record.clone())
            .collect();
        // 付款方查询只比较完整成员；这里不强加未文档化的返回顺序。
        actual.sort_unstable_by_key(|record| record.timestamp_secs);
        wanted.sort_unstable_by_key(|record| record.timestamp_secs);
        assert_eq!(actual, wanted);
    }
}

fn trace(capacity: usize, seed: u64) {
    let ledger = SettlementLedger::new(capacity);
    let writer = ledger.clone();
    let mut model = ScanModel::new(capacity);
    let mut ordinal: u64 = 0;
    let mut submit = |candidate: Entry| {
        if ordinal.is_multiple_of(2) {
            ledger.record(candidate.record.clone());
        } else {
            writer.record(candidate.record.clone());
        }
        model.record(candidate);
        check(&ledger, &model, capacity, seed, ordinal);
        ordinal += 1;
    };

    check(&writer, &ScanModel::new(capacity), capacity, seed, 0);
    // 固定序列保证替换、确认不可回退、跨网络歧义、空哈希与淘汰都真实发生。
    submit(entry(1, 0, 0, false, 1, 0));
    submit(entry(2, 0, 1, true, 2, 1));
    submit(entry(1, 0, 2, true, 6, 2));
    submit(entry(1, 0, 3, false, 0, 3));
    submit(entry(1, 1, 4, true, 2, 4));
    for index in 0..2 {
        let mut anonymous = entry(3, 1, index, false, 3, 5 + index);
        anonymous.record.tx_hash = if index == 0 { "" } else { "   " }.into();
        submit(anonymous);
    }
    for index in 0..u64::try_from(capacity + 7).unwrap() {
        submit(entry(
            1000 + index,
            usize::try_from(index % 2).unwrap(),
            index % 5,
            index.is_multiple_of(2),
            index % 9,
            7 + index,
        ));
    }
    // 确认不可变只在保留期间成立；旧记录淘汰后允许重新出现相同标识。
    submit(entry(1, 0, 1, true, 1, 500));
    let mut random = Random(seed);
    for step in 0..1024 {
        let id = random.next() % 41;
        let network = usize::try_from(random.next() % 2).unwrap();
        let owner = random.next() % 5;
        let success = !random.next().is_multiple_of(4);
        let mut candidate = entry(id, network, owner, success, random.next(), 1000 + step);
        match random.next() % 10 {
            0 => candidate.record.tx_hash.clear(),
            1 => candidate.record.tx_hash = "   ".into(),
            2 => {
                candidate.record.tx_hash =
                    format!(" {} ", candidate.record.tx_hash.to_ascii_uppercase())
            }
            _ => {}
        }
        if random.next().is_multiple_of(2) {
            candidate.record.payer.make_ascii_uppercase();
            candidate.record.asset.make_ascii_uppercase();
        }
        submit(candidate);
    }
    check(&writer, &model, capacity, seed, ordinal);
}

#[test]
fn ledger_model_capacity100_seed1() {
    trace(100, 1);
}
#[test]
fn ledger_model_capacity100_seed2() {
    trace(100, 0x1a2b_3c4d);
}
#[test]
fn ledger_model_capacity100_seed3() {
    trace(100, 0xdead_beef);
}
#[test]
fn ledger_model_capacity137_seed1() {
    trace(137, 1);
}
#[test]
fn ledger_model_capacity137_seed2() {
    trace(137, 0x1a2b_3c4d);
}
#[test]
fn ledger_model_capacity137_seed3() {
    trace(137, 0xdead_beef);
}
