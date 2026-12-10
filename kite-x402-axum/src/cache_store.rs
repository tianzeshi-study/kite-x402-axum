//! In-memory TTL payment verification cache store for Kite x402 services.

use std::collections::{BTreeSet, HashMap};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// A cached payment verification result.
#[derive(Debug, Clone)]
pub struct CachedVerification {
    /// Whether the cached verification succeeded.
    pub is_valid: bool,
    /// Address of the payer.
    pub payer: String,
    /// Payment amount in atomic token units.
    pub amount: String,
    /// When the entry was inserted into the cache.
    pub cached_at: Instant,
    /// How long the entry stays valid after `cached_at`.
    pub ttl: Duration,
}

/// In-memory verification cache with per-entry time-to-live.
#[derive(Debug)]
pub struct VerificationCacheStore {
    default_ttl: Duration,
    entries: Mutex<Retained>,
}

#[derive(Debug, Default)]
struct Retained {
    values: HashMap<String, CachedVerification>,
    expiries: BTreeSet<(Instant, String)>,
}

impl Retained {
    fn remove(&mut self, key: &str) {
        if let Some(entry) = self.values.remove(key) {
            if let Some(deadline) = entry.cached_at.checked_add(entry.ttl) {
                self.expiries.remove(&(deadline, key.to_owned()));
            }
        }
    }

    fn reclaim(&mut self, now: Instant) {
        // 只取已到期前缀；同一 key 覆盖时移除旧索引，避免反复续期积累失效节点。
        while let Some((deadline, key)) = self.expiries.first() {
            if *deadline > now {
                break;
            }
            let key = key.clone();
            self.remove(&key);
        }
    }

    fn get_at(&mut self, key: &str, now: Instant) -> Option<CachedVerification> {
        let entry = self.values.get(key)?;
        if now.saturating_duration_since(entry.cached_at) < entry.ttl {
            Some(entry.clone())
        } else {
            self.remove(key);
            None
        }
    }

    fn insert_at(
        &mut self,
        key: &str,
        is_valid: bool,
        payer: &str,
        amount: &str,
        ttl: Duration,
        now: Instant,
    ) {
        self.reclaim(now);
        self.remove(key);
        if ttl.is_zero() {
            return;
        }
        // 保留任意合法 Duration；不可表示的远期期限不入索引，不能溢出并毒化锁。
        if let Some(deadline) = now.checked_add(ttl) {
            self.expiries.insert((deadline, key.to_owned()));
        }
        self.values.insert(
            key.to_owned(),
            CachedVerification {
                is_valid,
                payer: payer.to_owned(),
                amount: amount.to_owned(),
                cached_at: now,
                ttl,
            },
        );
    }
}

impl VerificationCacheStore {
    /// Creates a cache whose entries expire after `default_ttl` unless overridden on insert.
    #[must_use]
    pub fn new(default_ttl: Duration) -> Self {
        Self {
            default_ttl,
            entries: Mutex::new(Retained::default()),
        }
    }

    /// Returns the cached verification for `signature_hash`, if present and not expired.
    pub fn get(&self, signature_hash: &str) -> Option<CachedVerification> {
        self.entries
            .lock()
            .unwrap()
            .get_at(signature_hash, Instant::now())
    }

    /// Stores a verification result under `signature_hash`, using `custom_ttl` or the default TTL.
    ///
    /// Reclaims unread expired entries through an ordered index on each write;
    /// writes cost O(log n) plus O(k log n) for k expired entries. Zero TTL disables retention.
    /// Live entries have no fixed capacity limit. An idle expired entry is reclaimed by
    /// reading that key, another write, or [`Self::clear`].
    pub fn insert(
        &self,
        signature_hash: &str,
        is_valid: bool,
        payer: &str,
        amount: &str,
        custom_ttl: Option<Duration>,
    ) {
        self.entries.lock().unwrap().insert_at(
            signature_hash,
            is_valid,
            payer,
            amount,
            custom_ttl.unwrap_or(self.default_ttl),
            Instant::now(),
        );
    }

    /// Removes every entry from the cache.
    pub fn clear(&self) {
        let mut state = self.entries.lock().unwrap();
        state.values.clear();
        state.expiries.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verification_cache_index_reclaims_deadlines_in_order() {
        let now = Instant::now();
        let mut state = Retained::default();
        for (key, ttl) in [("late", 30), ("first", 5), ("equal", 5), ("middle", 10)] {
            state.insert_at(key, true, "payer", "1", Duration::from_secs(ttl), now);
        }
        state.reclaim(now + Duration::from_secs(5));
        assert!(state.get_at("first", now).is_none());
        assert!(state.get_at("equal", now).is_none());
        assert_eq!(state.values.len(), 2);
        assert_eq!(state.expiries.len(), 2);
        assert!(state
            .get_at("middle", now + Duration::from_secs(9))
            .is_some());
        state.reclaim(now + Duration::from_secs(10));
        assert_eq!(state.values.keys().collect::<Vec<_>>(), vec!["late"]);
    }

    #[test]
    fn verification_cache_index_overwrites_do_not_accumulate_deadlines() {
        let now = Instant::now();
        let mut state = Retained::default();
        for seconds in 1..=2048 {
            state.insert_at(
                "same",
                true,
                "payer",
                "1",
                Duration::from_secs(seconds),
                now,
            );
            assert_eq!(state.values.len(), 1);
            assert_eq!(state.expiries.len(), 1);
        }
        state.reclaim(now + Duration::from_secs(2047));
        assert!(state.get_at("same", now).is_some());
        state.reclaim(now + Duration::from_secs(2048));
        assert!(state.values.is_empty() && state.expiries.is_empty());
    }

    #[test]
    fn verification_cache_index_expired_reads_remove_the_deadline() {
        let now = Instant::now();
        let mut state = Retained::default();
        state.insert_at("read", false, "payer", "7", Duration::from_secs(5), now);
        assert!(state.get_at("read", now + Duration::from_secs(5)).is_none());
        assert!(state.values.is_empty() && state.expiries.is_empty());
    }

    #[test]
    fn verification_cache_index_zero_ttl_removes_old_index_and_reclaims() {
        let now = Instant::now();
        let mut state = Retained::default();
        state.insert_at("stale", true, "payer", "1", Duration::from_secs(1), now);
        state.insert_at("same", true, "payer", "1", Duration::from_secs(60), now);
        state.insert_at(
            "same",
            false,
            "payer",
            "2",
            Duration::ZERO,
            now + Duration::from_secs(2),
        );
        assert!(state.values.is_empty() && state.expiries.is_empty());
    }

    #[test]
    fn verification_cache_index_unrepresentable_expiry_keeps_valid_results() {
        let now = Instant::now();
        let mut state = Retained::default();
        state.insert_at("far", true, "payer", "1", Duration::MAX, now);
        assert_eq!(
            state.expiries.len(),
            usize::from(now.checked_add(Duration::MAX).is_some())
        );
        assert!(state.get_at("far", now + Duration::from_secs(60)).is_some());
        state.insert_at("far", false, "payer", "2", Duration::from_secs(5), now);
        assert_eq!(state.expiries.len(), 1);
        assert!(!state.get_at("far", now).unwrap().is_valid);
        state.reclaim(now + Duration::from_secs(5));
        assert!(state.values.is_empty() && state.expiries.is_empty());
    }

    #[test]
    fn verification_cache_index_clear_removes_deadlines_before_reuse() {
        let cache = VerificationCacheStore::new(Duration::from_secs(60));
        cache.insert("same", true, "old", "1", None);
        cache.clear();
        {
            let state = cache.entries.lock().unwrap();
            assert!(state.values.is_empty() && state.expiries.is_empty());
        }
        cache.insert("same", false, "new", "2", None);
        let state = cache.entries.lock().unwrap();
        assert_eq!(state.values.len(), 1);
        assert_eq!(state.expiries.len(), 1);
        assert_eq!(state.values["same"].payer, "new");
    }

    #[test]
    fn verification_cache_index_matches_full_scan_reference_model() {
        let start = Instant::now();
        for seed in [1_u64, 0x1a2b_3c4d, 0xdead_beef] {
            let mut random = seed;
            let mut millis = 0;
            let mut state = Retained::default();
            let mut model: HashMap<String, CachedVerification> = HashMap::new();
            for step in 0..2048 {
                random = random.wrapping_mul(6364136223846793005).wrapping_add(1);
                millis += (random >> 32) % 6;
                let now = start + Duration::from_millis(millis);
                let key = format!("key-{}", (random >> 16) % 17);
                if step % 4 == 0 {
                    let expected = model
                        .get(&key)
                        .filter(|entry| now.saturating_duration_since(entry.cached_at) < entry.ttl)
                        .cloned();
                    if expected.is_none() {
                        model.remove(&key);
                    }
                    let actual = state.get_at(&key, now);
                    assert_eq!(
                        actual.as_ref().map(|entry| (
                            &entry.payer,
                            &entry.amount,
                            entry.is_valid,
                            entry.ttl
                        )),
                        expected.as_ref().map(|entry| (
                            &entry.payer,
                            &entry.amount,
                            entry.is_valid,
                            entry.ttl
                        ))
                    );
                } else {
                    let ttl = match (random >> 40) % 5 {
                        0 => Duration::ZERO,
                        1 => Duration::MAX,
                        value => Duration::from_millis(value * 4),
                    };
                    // 简单全表扫描只作业务参照，不复用生产索引、清理顺序或累计值。
                    model.retain(|_, entry| {
                        now.saturating_duration_since(entry.cached_at) < entry.ttl
                    });
                    model.remove(&key);
                    if !ttl.is_zero() {
                        model.insert(
                            key.clone(),
                            CachedVerification {
                                is_valid: step % 2 == 0,
                                payer: "payer".to_owned(),
                                amount: step.to_string(),
                                cached_at: now,
                                ttl,
                            },
                        );
                    }
                    state.insert_at(&key, step % 2 == 0, "payer", &step.to_string(), ttl, now);
                }
                assert_eq!(state.values.len(), model.len(), "seed={seed} step={step}");
                for (key, expected) in &model {
                    let actual = &state.values[key];
                    assert_eq!(
                        (
                            &actual.payer,
                            &actual.amount,
                            actual.is_valid,
                            actual.ttl,
                            actual.cached_at
                        ),
                        (
                            &expected.payer,
                            &expected.amount,
                            expected.is_valid,
                            expected.ttl,
                            expected.cached_at
                        )
                    );
                }
                let expected_index: BTreeSet<_> = model
                    .iter()
                    .filter_map(|(key, entry)| {
                        entry
                            .cached_at
                            .checked_add(entry.ttl)
                            .map(|deadline| (deadline, key.clone()))
                    })
                    .collect();
                assert_eq!(state.expiries, expected_index, "seed={seed} step={step}");
            }
        }
    }

    #[test]
    fn verification_cache_zero_ttl_does_not_accumulate_one_use_signatures() {
        let cache = VerificationCacheStore::new(Duration::ZERO);
        for index in 0..64 {
            cache.insert(&format!("one-use-{index}"), true, "payer", "1", None);
        }
        // get 会自行移除被查询的过期项，不能用它掩盖从未再访问的物理条目滞留。
        assert!(
            cache.entries.lock().unwrap().values.is_empty(),
            "zero-TTL cache retained signature allocations"
        );
    }

    #[test]
    fn verification_cache_writes_reclaim_unread_expired_entries_and_keep_live_results() {
        let cache = VerificationCacheStore::new(Duration::from_secs(60));
        cache.insert("live", false, "live-payer", "7", None);
        cache.insert(
            "stale",
            true,
            "stale-payer",
            "3",
            Some(Duration::from_millis(1)),
        );
        std::thread::sleep(Duration::from_millis(5));
        cache.insert("fresh", true, "fresh-payer", "9", None);
        assert_eq!(
            cache.entries.lock().unwrap().values.len(),
            2,
            "write retained an unread expired verification"
        );
        let live = cache.get("live").unwrap();
        assert!(!live.is_valid);
        assert_eq!(
            (live.payer.as_str(), live.amount.as_str()),
            ("live-payer", "7")
        );
        assert_eq!(cache.get("fresh").unwrap().amount, "9");
        assert!(cache.get("stale").is_none());
    }

    #[test]
    fn verification_cache_zero_ttl_overwrite_removes_the_previous_result() {
        let cache = VerificationCacheStore::new(Duration::from_secs(60));
        cache.insert("same", true, "old-payer", "4", None);
        cache.insert("same", false, "new-payer", "5", Some(Duration::ZERO));
        assert!(
            cache.entries.lock().unwrap().values.is_empty(),
            "zero-TTL overwrite retained a physical entry"
        );
        assert!(cache.get("same").is_none());
    }
}
