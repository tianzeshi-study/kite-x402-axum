//! In-memory idempotency cache for x402 payment and upstream responses.
//!
//! Prevents duplicate payment settlements and redundant upstream API calls
//! when clients retry identical requests with an `Idempotency-Key` header.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Configuration for the idempotency cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdempotencyConfig {
    /// Time-to-live for cached responses before eviction.
    pub ttl: Duration,
    /// Maximum number of cached keys retained in memory.
    pub max_entries: usize,
    /// Lock timeout for in-progress operations before treating as abandoned.
    pub in_progress_timeout: Duration,
}

impl Default for IdempotencyConfig {
    fn default() -> Self {
        Self {
            ttl: Duration::from_secs(300),
            max_entries: 5000,
            in_progress_timeout: Duration::from_secs(60),
        }
    }
}

/// A cached HTTP response recorded for an idempotency key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedResponse {
    /// HTTP status code of the cached response.
    pub status: u16,
    /// Response headers as name/value pairs.
    pub headers: Vec<(String, String)>,
    /// Raw response body bytes.
    pub body: Vec<u8>,
}

#[derive(Debug)]
enum Entry {
    InProgress {
        started_at: Instant,
        /// Identity of the lease holder that created this entry.
        ///
        /// `in_progress_timeout` lets a later `acquire` take over an expired
        /// lease, which means two holders can exist for one key in sequence.
        /// The first one can still come back (its upstream call failed late, or
        /// its task was only polled after the timeout). Comparing this token is
        /// what stops that stale holder from cancelling or overwriting the
        /// holder that owns the key now — the same generation check
        /// `PaymentNonceReservation::drop` uses.
        generation: Arc<()>,
    },
    Completed {
        response: CachedResponse,
        cached_at: Instant,
    },
}

impl Entry {
    /// When this entry was recorded; used to pick the oldest one for eviction.
    fn timestamp(&self) -> Instant {
        match self {
            Self::InProgress { started_at, .. } => *started_at,
            Self::Completed { cached_at, .. } => *cached_at,
        }
    }

    /// Whether the entry is still within its TTL / in-progress window.
    fn is_live(&self, now: Instant, config: &IdempotencyConfig) -> bool {
        match self {
            Self::InProgress { started_at, .. } => {
                now.duration_since(*started_at) < config.in_progress_timeout
            }
            Self::Completed { cached_at, .. } => now.duration_since(*cached_at) < config.ttl,
        }
    }
}

/// Outcome of attempting to acquire an idempotency key slot.
#[derive(Debug, PartialEq, Eq)]
pub enum AcquireResult {
    /// Key slot acquired; caller should proceed to verify, process, and complete.
    Acquired,
    /// A concurrent request with this key is already executing.
    InProgress,
    /// Response already cached from a previous completed execution.
    Cached(CachedResponse),
    /// The cache is full of live execution leases and no completed entry can
    /// be evicted. Callers must retry later, never proceed: admitting another
    /// key by evicting a live lease would hand the same payment two leases and
    /// risk a duplicate settlement. The sibling `PaymentNonceReplayGuard`
    /// applies the same fail-at-capacity policy to pending reservations.
    CapacityBusy,
}

/// Result of an acquisition, before it is reshaped for the public API.
enum TryAcquire {
    Acquired(Arc<()>),
    InProgress,
    Cached(CachedResponse),
    CapacityBusy,
}

/// Outcome of [`IdempotencyCache::acquire_lease`].
#[derive(Debug)]
pub enum LeaseAcquire<'a> {
    /// The lease was acquired.
    Acquired(IdempotencyLease<'a>),
    /// A concurrent request with this key is already executing.
    InProgress,
    /// Response already cached from a previous completed execution.
    Cached(CachedResponse),
    /// The cache is full of live execution leases; callers must retry later.
    CapacityBusy,
}

/// An execution lease for one idempotency key.
///
/// Dropping the lease releases it, but only while this holder still owns the
/// key. A holder whose lease expired and was reclaimed by a newer request
/// cannot cancel that request's lease — it just loses the right to act on the
/// key, which is what stops one payment from being executed twice.
pub struct IdempotencyLease<'a> {
    cache: &'a IdempotencyCache,
    key: String,
    generation: Arc<()>,
    finished: bool,
}

impl IdempotencyLease<'_> {
    /// The idempotency key this lease holds.
    #[must_use]
    pub fn key(&self) -> &str {
        &self.key
    }

    /// Publishes the response and gives up the lease.
    ///
    /// Returns `false`, caching nothing, when this holder no longer owns the
    /// key: the lease expired and another request took it over, so this result
    /// must not become the key's answer.
    #[must_use]
    pub fn complete(mut self, status: u16, headers: Vec<(String, String)>, body: Vec<u8>) -> bool {
        let published =
            self.cache
                .complete_if_current(&self.key, &self.generation, status, headers, body);
        self.finished = true;
        published
    }

    /// Gives up the lease explicitly, with the same ownership check as drop.
    ///
    /// Returns whether the lease was still this holder's to release.
    #[must_use]
    pub fn release(mut self) -> bool {
        let released = self.cache.release_if_current(&self.key, &self.generation);
        self.finished = true;
        released
    }
}

impl std::fmt::Debug for IdempotencyLease<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdempotencyLease")
            .field("key", &self.key)
            .field("finished", &self.finished)
            .finish_non_exhaustive()
    }
}

impl Drop for IdempotencyLease<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.cache.release_if_current(&self.key, &self.generation);
        }
    }
}

/// Thread-safe idempotency cache.
#[derive(Debug, Clone)]
pub struct IdempotencyCache {
    config: IdempotencyConfig,
    entries: Arc<Mutex<HashMap<String, Entry>>>,
}

impl IdempotencyCache {
    /// Creates a cache with default configuration.
    #[must_use]
    pub fn new() -> Self {
        Self::with_config(IdempotencyConfig::default())
    }

    /// Creates a cache with custom configuration.
    #[must_use]
    pub fn with_config(config: IdempotencyConfig) -> Self {
        // A zero bound would evict every key immediately; clamp like the sibling
        // `NonceGuard` does so a misconfigured cache still holds one entry.
        let config = IdempotencyConfig {
            max_entries: config.max_entries.max(1),
            ..config
        };
        Self {
            config,
            entries: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Attempts to acquire an execution lease for the given idempotency key.
    ///
    /// This is the single-holder entry point: it returns no handle, so a caller
    /// that later calls [`Self::complete`] or [`Self::release`] after its lease
    /// expired — and was reclaimed by another request — cannot prove it still
    /// owns the key. Use [`Self::acquire_lease`] whenever the work can outlive
    /// `in_progress_timeout`.
    #[must_use]
    pub fn acquire(&self, key: &str) -> AcquireResult {
        match self.try_acquire(key) {
            TryAcquire::Acquired(_) => AcquireResult::Acquired,
            TryAcquire::InProgress => AcquireResult::InProgress,
            TryAcquire::Cached(response) => AcquireResult::Cached(response),
            TryAcquire::CapacityBusy => AcquireResult::CapacityBusy,
        }
    }

    /// Acquires an execution lease that can only be completed or released by
    /// its holder.
    ///
    /// The returned [`IdempotencyLease`] carries the generation of the entry it
    /// created. If the lease expires and another request takes the key over,
    /// the older holder's `complete`/`release` become no-ops instead of
    /// cancelling the newer holder's lease — which would let a third request
    /// acquire a key that is still executing.
    #[must_use]
    pub fn acquire_lease(&self, key: &str) -> LeaseAcquire<'_> {
        match self.try_acquire(key) {
            TryAcquire::Acquired(generation) => LeaseAcquire::Acquired(IdempotencyLease {
                cache: self,
                key: key.to_owned(),
                generation,
                finished: false,
            }),
            TryAcquire::InProgress => LeaseAcquire::InProgress,
            TryAcquire::Cached(response) => LeaseAcquire::Cached(response),
            TryAcquire::CapacityBusy => LeaseAcquire::CapacityBusy,
        }
    }

    fn try_acquire(&self, key: &str) -> TryAcquire {
        let mut entries = self.entries.lock().expect("idempotency cache poisoned");
        let now = Instant::now();

        if let Some(entry) = entries.get(key) {
            match entry {
                Entry::InProgress { started_at, .. } => {
                    if now.duration_since(*started_at) < self.config.in_progress_timeout {
                        return TryAcquire::InProgress;
                    }
                    // In-progress entry expired/timed out; allow re-acquisition.
                }
                Entry::Completed {
                    response,
                    cached_at,
                } => {
                    if now.duration_since(*cached_at) < self.config.ttl {
                        return TryAcquire::Cached(response.clone());
                    }
                    // TTL expired; allow re-acquisition.
                }
            }
        }

        if !self.make_room(&mut entries, now) {
            return TryAcquire::CapacityBusy;
        }

        let generation = Arc::new(());
        entries.insert(
            key.to_owned(),
            Entry::InProgress {
                started_at: now,
                generation: Arc::clone(&generation),
            },
        );
        TryAcquire::Acquired(generation)
    }

    /// Frees one slot. Returns `false` when every slot holds a live lease.
    fn make_room(&self, entries: &mut HashMap<String, Entry>, now: Instant) -> bool {
        // Clean up expired entries if reaching capacity limit
        if entries.len() >= self.config.max_entries {
            entries.retain(|_, entry| entry.is_live(now, &self.config));
        }

        // Make room for the new key without ever evicting a live execution
        // lease. A `Completed` entry can be dropped early under memory
        // pressure: worst case a client re-drives a request and the response is
        // recomputed, but the facilitator/nonce guard still prevent a second
        // settlement. An `InProgress` entry is different — it is the only
        // thing stopping a concurrent retry of the *same* key from settling
        // again. Evicting one would hand out a second lease for one payment.
        //
        // So evict only the oldest `Completed` entries. If the cache is full of
        // live leases there is nothing safe to remove: fail at capacity (same
        // policy as `PaymentNonceReplayGuard`) and let the caller retry rather
        // than break the idempotency guarantee to preserve the memory bound.
        while entries.len() >= self.config.max_entries {
            let oldest_completed = entries
                .iter()
                .filter(|(_, entry)| matches!(entry, Entry::Completed { .. }))
                .min_by_key(|(_, entry)| entry.timestamp())
                .map(|(key, _)| key.clone());
            let Some(oldest_completed) = oldest_completed else {
                return false;
            };
            entries.remove(&oldest_completed);
        }
        true
    }

    /// Removes `key`'s lease only if `generation` still identifies its holder.
    ///
    /// Returns whether the entry was removed, so a stale holder can tell that
    /// its release was ignored.
    fn release_if_current(&self, key: &str, generation: &Arc<()>) -> bool {
        let mut entries = self.entries.lock().expect("idempotency cache poisoned");
        if entries.get(key).is_some_and(|entry| {
            matches!(entry, Entry::InProgress { generation: current, .. } if Arc::ptr_eq(current, generation))
        }) {
            entries.remove(key);
            return true;
        }
        false
    }

    /// Publishes a response only if `generation` still identifies the holder.
    fn complete_if_current(
        &self,
        key: &str,
        generation: &Arc<()>,
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> bool {
        let mut entries = self.entries.lock().expect("idempotency cache poisoned");
        let still_owner = entries.get(key).is_some_and(|entry| {
            matches!(entry, Entry::InProgress { generation: current, .. } if Arc::ptr_eq(current, generation))
        });
        if !still_owner {
            return false;
        }
        entries.insert(
            key.to_owned(),
            Entry::Completed {
                response: CachedResponse {
                    status,
                    headers,
                    body,
                },
                cached_at: Instant::now(),
            },
        );
        true
    }

    /// Marks an idempotency key as completed and stores the response.
    ///
    /// This matches on the key alone, so it cannot tell whether the caller
    /// still owns the key. If the lease expired and another request took it
    /// over, this overwrites that request's lease with a stale result. Use
    /// [`IdempotencyLease::complete`] whenever the work can outlive
    /// `in_progress_timeout`.
    pub fn complete(&self, key: &str, status: u16, headers: Vec<(String, String)>, body: Vec<u8>) {
        let mut entries = self.entries.lock().expect("idempotency cache poisoned");
        // A key that was never acquired (or was evicted) needs its own slot.
        // When all slots are in flight the response is not cached.
        if !entries.contains_key(key) && !self.make_room(&mut entries, Instant::now()) {
            return;
        }
        entries.insert(
            key.to_owned(),
            Entry::Completed {
                response: CachedResponse {
                    status,
                    headers,
                    body,
                },
                cached_at: Instant::now(),
            },
        );
    }

    /// Releases an in-progress idempotency key if an operation fails or was aborted.
    ///
    /// Like [`Self::complete`], this matches on the key alone: a caller whose
    /// lease already expired can release the lease of the request that took the
    /// key over, and the next acquire then runs one payment twice. Use
    /// [`IdempotencyLease::release`] (or just drop the lease) whenever the work
    /// can outlive `in_progress_timeout`.
    pub fn release(&self, key: &str) {
        let mut entries = self.entries.lock().expect("idempotency cache poisoned");
        if let Some(Entry::InProgress { .. }) = entries.get(key) {
            entries.remove(key);
        }
    }

    /// Returns the number of tracked entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries
            .lock()
            .expect("idempotency cache poisoned")
            .len()
    }

    /// Returns whether the cache is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Default for IdempotencyCache {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn max_entries_is_a_hard_bound() {
        let cache = IdempotencyCache::with_config(IdempotencyConfig {
            max_entries: 3,
            ttl: Duration::from_secs(300),
            in_progress_timeout: Duration::from_secs(60),
        });

        // Every entry is still a live lease, so nothing is eligible for TTL
        // pruning and there is no Completed entry to evict. The bound must
        // hold by rejecting new keys, not by evicting a live lease.
        for i in 0..3 {
            assert_eq!(cache.acquire(&format!("key-{i}")), AcquireResult::Acquired);
        }
        for i in 3..10 {
            assert_eq!(
                cache.acquire(&format!("key-{i}")),
                AcquireResult::CapacityBusy,
                "a full cache of live leases must reject, not evict"
            );
        }

        assert!(
            cache.len() <= 3,
            "cache grew past max_entries: {}",
            cache.len()
        );
        // The original leases were never evicted.
        for i in 0..3 {
            assert_eq!(
                cache.acquire(&format!("key-{i}")),
                AcquireResult::InProgress
            );
        }
    }

    #[test]
    fn completed_response_is_still_returned_under_capacity() {
        let cache = IdempotencyCache::new();
        assert_eq!(cache.acquire("k"), AcquireResult::Acquired);
        cache.complete("k", 200, Vec::new(), b"ok".to_vec());

        match cache.acquire("k") {
            AcquireResult::Cached(response) => {
                assert_eq!(response.status, 200);
                assert_eq!(response.body, b"ok");
            }
            other => panic!("expected a cached response, got {other:?}"),
        }
    }

    #[test]
    fn live_in_progress_lease_is_not_evicted_under_capacity_pressure() {
        // A live InProgress entry is an execution lease: another request with
        // the same key must see InProgress, not be handed a second lease and
        // settle the same payment twice. Capacity eviction must never remove
        // one — the sibling `PaymentNonceReplayGuard` already treats pending
        // reservations as non-evictable and fails admission at capacity.
        let cache = IdempotencyCache::with_config(IdempotencyConfig {
            max_entries: 2,
            ..IdempotencyConfig::default()
        });
        assert_eq!(cache.acquire("a"), AcquireResult::Acquired);
        assert_eq!(cache.acquire("b"), AcquireResult::Acquired);

        // Admitting "c" fills the cache. Whatever it does, "a" is still live
        // (in_progress_timeout is 60s, no time has passed) so its lease must
        // survive; re-acquiring it must still report InProgress.
        let _ = cache.acquire("c");
        assert_eq!(
            cache.acquire("a"),
            AcquireResult::InProgress,
            "a live in-progress lease was evicted under capacity pressure"
        );
    }

    #[test]
    fn oldest_completed_entry_is_evicted_first() {
        let cache = IdempotencyCache::with_config(IdempotencyConfig {
            max_entries: 2,
            ..IdempotencyConfig::default()
        });
        // "a" completes first, so it is the oldest evictable entry. "b" stays
        // a live lease and must survive capacity pressure.
        assert_eq!(cache.acquire("a"), AcquireResult::Acquired);
        cache.complete("a", 200, Vec::new(), b"a".to_vec());
        assert_eq!(cache.acquire("b"), AcquireResult::Acquired);

        assert_eq!(cache.acquire("c"), AcquireResult::Acquired);
        assert!(cache.len() <= 2);
        // The live lease survived; the oldest completed response was evicted.
        assert_eq!(cache.acquire("b"), AcquireResult::InProgress);
        // "a" is gone, and what remains are two live leases, so a fresh
        // acquire is refused rather than served from a resurrected cache.
        assert_eq!(cache.acquire("a"), AcquireResult::CapacityBusy);
    }

    #[test]
    fn random_operations_never_exceed_the_capacity() {
        let mut rng = crate::test_util::Rng::new(0x1de0);
        for max_entries in 1..=4 {
            let cache = IdempotencyCache::with_config(IdempotencyConfig {
                max_entries,
                ..IdempotencyConfig::default()
            });
            for step in 0..3000 {
                let key = format!("key-{}", rng.below(12));
                match rng.below(3) {
                    0 => {
                        let _ = cache.acquire(&key);
                    }
                    1 => cache.complete(&key, 200, Vec::new(), Vec::new()),
                    _ => cache.release(&key),
                }
                assert!(cache.len() <= max_entries, "step {step}: {}", cache.len());
            }
        }
    }

    #[test]
    fn complete_for_an_unknown_key_never_evicts_a_live_lease() {
        // The randomized test above reaches this branch only by luck; pin it.
        // Every slot holds a live execution lease, so a response for a key that
        // never acquired one has no slot: it must be dropped, not bought by
        // evicting a lease (which would let the same payment run twice).
        let cache = IdempotencyCache::with_config(IdempotencyConfig {
            max_entries: 2,
            ..IdempotencyConfig::default()
        });
        assert_eq!(cache.acquire("a"), AcquireResult::Acquired);
        assert_eq!(cache.acquire("b"), AcquireResult::Acquired);

        cache.complete("never-acquired", 200, Vec::new(), b"x".to_vec());

        assert_eq!(cache.len(), 2);
        assert_eq!(cache.acquire("a"), AcquireResult::InProgress);
        assert_eq!(cache.acquire("b"), AcquireResult::InProgress);
    }

    #[test]
    fn complete_for_an_unknown_key_evicts_the_oldest_cached_response() {
        // The other branch of the same call: a slot can be bought from a live
        // `Completed` entry, and only from the oldest one. The lease is never
        // the thing evicted, and the response that pays for the slot is then
        // served for its own key.
        let cache = IdempotencyCache::with_config(IdempotencyConfig {
            max_entries: 2,
            ..IdempotencyConfig::default()
        });
        assert_eq!(cache.acquire("a"), AcquireResult::Acquired);
        cache.complete("a", 200, Vec::new(), b"a".to_vec());
        assert_eq!(cache.acquire("b"), AcquireResult::Acquired);

        cache.complete("c", 201, Vec::new(), b"c".to_vec());

        assert_eq!(cache.len(), 2);
        assert_eq!(cache.acquire("b"), AcquireResult::InProgress);
        match cache.acquire("c") {
            AcquireResult::Cached(response) => {
                assert_eq!(response.status, 201);
                assert_eq!(response.body, b"c".to_vec());
            }
            other => panic!("the freshly completed response was not cached: {other:?}"),
        }
    }
    
    #[test]
    fn racing_threads_get_exactly_one_lease_per_key() {
        let cache = IdempotencyCache::new();
        for round in 0..200 {
            let key = format!("payment-{round}");
            let barrier = std::sync::Barrier::new(8);
            let winners = std::thread::scope(|scope| {
                let handles: Vec<_> = (0..8)
                    .map(|_| {
                        scope.spawn(|| {
                            barrier.wait();
                            matches!(cache.acquire(&key), AcquireResult::Acquired)
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|handle| usize::from(handle.join().unwrap()))
                    .sum::<usize>()
            });
            assert_eq!(winners, 1, "round {round}");
        }
    }
}
