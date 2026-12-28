//! Public cache compatibility controls; these also pass on the original implementation.
//!
//! These tests pin down the observable contract of [`VerificationCacheStore`] so that
//! refactors of the internal storage or locking strategy cannot silently change behavior:
//!
//! * `get` returns an owned snapshot, so mutating it never affects cached state.
//! * `insert` overwrites an existing entry, including its validity flag and metadata.
//! * Per-entry TTLs override the cache default, and a zero TTL means "do not retain".
//! * Entries for distinct keys are independent of one another.
//! * `clear` removes everything and the cache remains usable afterwards.
//! * Unrepresentable deadlines (e.g. `Duration::MAX`) must not poison the internal lock.
use kite_x402_axum::VerificationCacheStore;
use std::time::Duration;

/// Snapshots returned by `get` are owned: mutating them must not mutate the cache.
#[test]
fn verification_cache_contract_snapshots_are_owned() {
    let cache = VerificationCacheStore::new(Duration::from_secs(60));
    cache.insert("key", true, "payer", "7", None);
    let mut snapshot = cache.get("key").unwrap();
    snapshot.is_valid = false;
    snapshot.payer.clear();
    snapshot.amount.clear();
    snapshot.ttl = Duration::ZERO;
    let unchanged = cache.get("key").unwrap();
    assert!(unchanged.is_valid);
    assert_eq!(
        (unchanged.payer.as_str(), unchanged.amount.as_str()),
        ("payer", "7")
    );
}

/// Re-inserting a key replaces the previous entry, and a zero TTL evicts it.
#[test]
fn verification_cache_contract_overwrite_and_zero_ttl() {
    let cache = VerificationCacheStore::new(Duration::from_secs(60));
    cache.insert("key", true, "first", "1", None);
    cache.insert("key", false, "second", "2", Some(Duration::from_secs(30)));
    assert!(!cache.get("key").unwrap().is_valid);
    assert_eq!(cache.get("key").unwrap().payer, "second");
    cache.insert("key", true, "third", "3", Some(Duration::ZERO));
    assert!(cache.get("key").is_none());
}

/// A zero default TTL retains nothing, while an explicit per-entry TTL still applies.
#[test]
fn verification_cache_contract_zero_default_and_custom_retention() {
    let cache = VerificationCacheStore::new(Duration::ZERO);
    cache.insert("absent", true, "payer", "1", None);
    cache.insert("kept", false, "payer", "2", Some(Duration::from_secs(60)));
    assert!(cache.get("absent").is_none());
    assert_eq!(cache.get("kept").unwrap().amount, "2");
}

/// Distinct keys do not collide or overwrite each other's cached values.
#[test]
fn verification_cache_contract_independent_keys() {
    let cache = VerificationCacheStore::new(Duration::from_secs(60));
    for index in 0..512 {
        cache.insert(
            &format!("key-{index}"),
            index % 2 == 0,
            "payer",
            &index.to_string(),
            None,
        );
    }
    for index in 0..512 {
        let value = cache.get(&format!("key-{index}")).unwrap();
        assert_eq!(value.is_valid, index % 2 == 0);
        assert_eq!(value.amount, index.to_string());
    }
}

/// `clear` drops all entries and leaves the cache ready for new inserts.
#[test]
fn verification_cache_contract_clear_and_reuse() {
    let cache = VerificationCacheStore::new(Duration::from_secs(60));
    cache.insert("old", true, "payer", "1", None);
    cache.clear();
    assert!(cache.get("old").is_none());
    cache.insert("new", false, "payer", "2", None);
    assert!(!cache.get("new").unwrap().is_valid);
}

/// Deadlines that overflow `Instant` must be handled without leaving the lock poisoned.
#[test]
fn verification_cache_contract_unrepresentable_deadlines_do_not_poison_lock() {
    let cache = VerificationCacheStore::new(Duration::MAX);
    cache.insert("far", true, "payer", "1", None);
    assert_eq!(cache.get("far").unwrap().ttl, Duration::MAX);
    cache.insert("other", false, "payer", "2", Some(Duration::from_secs(60)));
    assert!(!cache.get("other").unwrap().is_valid);
    cache.clear();
    assert!(cache.get("far").is_none());
}
