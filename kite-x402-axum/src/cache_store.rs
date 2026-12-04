//! In-memory TTL payment verification cache store for Kite x402 services.

use std::collections::HashMap;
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
    entries: Mutex<HashMap<String, CachedVerification>>,
}

impl VerificationCacheStore {
    /// Creates a cache whose entries expire after `default_ttl` unless overridden on insert.
    #[must_use]
    pub fn new(default_ttl: Duration) -> Self {
        Self {
            default_ttl,
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Returns the cached verification for `signature_hash`, if present and not expired.
    pub fn get(&self, signature_hash: &str) -> Option<CachedVerification> {
        let mut map = self.entries.lock().unwrap();
        if let Some(entry) = map.get(signature_hash) {
            if entry.cached_at.elapsed() < entry.ttl {
                return Some(entry.clone());
            } else {
                map.remove(signature_hash);
            }
        }
        None
    }

    /// Stores a verification result under `signature_hash`, using `custom_ttl` or the default TTL.
    ///
    /// Reclaims unread expired entries on each write (O(n)); zero TTL disables retention.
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
        let mut map = self.entries.lock().unwrap();
        let now = Instant::now();
        // 一次性签名可能永不再读取；写入时回收过期条目，避免 TTL 失效后仍持续保留分配。
        map.retain(|_, entry| now.saturating_duration_since(entry.cached_at) < entry.ttl);
        let ttl = custom_ttl.unwrap_or(self.default_ttl);
        if ttl.is_zero() {
            // 零 TTL 覆盖仍须使旧结果失效，但不为本次结果保留物理条目。
            map.remove(signature_hash);
            return;
        }
        map.insert(
            signature_hash.to_owned(),
            CachedVerification {
                is_valid,
                payer: payer.to_owned(),
                amount: amount.to_owned(),
                cached_at: Instant::now(),
                ttl,
            },
        );
    }

    /// Removes every entry from the cache.
    pub fn clear(&self) {
        let mut map = self.entries.lock().unwrap();
        map.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verification_cache_zero_ttl_does_not_accumulate_one_use_signatures() {
        let cache = VerificationCacheStore::new(Duration::ZERO);
        for index in 0..64 {
            cache.insert(&format!("one-use-{index}"), true, "payer", "1", None);
        }
        // get 会自行移除被查询的过期项，不能用它掩盖从未再访问的物理条目滞留。
        assert!(
            cache.entries.lock().unwrap().is_empty(),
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
            cache.entries.lock().unwrap().len(),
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
            cache.entries.lock().unwrap().is_empty(),
            "zero-TTL overwrite retained a physical entry"
        );
        assert!(cache.get("same").is_none());
    }
}
