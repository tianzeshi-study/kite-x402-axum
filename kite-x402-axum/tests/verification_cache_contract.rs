//! Public cache compatibility controls; these also pass on the original implementation.
//!
//! These tests pin the observable contract of [`VerificationCacheStore`] so that
//! future refactors (for example, changing the internal locking strategy or
//! storage layout) cannot silently alter cache semantics. Each test targets a
//! single guarantee:
//!
//! * snapshots returned by [`VerificationCacheStore::get`] are owned copies,
//! * inserting an existing key overwrites the previous entry,
//! * a zero TTL (either the default or a per-entry override) prevents retention,
//! * distinct keys are stored independently,
//! * [`VerificationCacheStore::clear`] removes all entries and allows reuse,
//! * unrepresentable deadlines do not poison the internal lock.
use kite_x402_axum::VerificationCacheStore;
use std::time::Duration;

/// Mutating a snapshot must not affect the cached entry, and a subsequent
/// `get` must return the original values.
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

/// Re-inserting an existing key replaces the stored entry, and an explicit
/// zero TTL drops the entry instead of retaining it.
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

/// A zero default TTL disables retention for entries that do not override it,
/// while a per-entry TTL still keeps the entry alive.
#[test]
fn verification_cache_contract_zero_default_and_custom_retention() {
    let cache = VerificationCacheStore::new(Duration::ZERO);
    cache.insert("absent", true, "payer", "1", None);
    cache.insert("kept", false, "payer", "2", Some(Duration::from_secs(60)));
    assert!(cache.get("absent").is_none());
    assert_eq!(cache.get("kept").unwrap().amount, "2");
}

/// Entries stored under different keys must not collide or overwrite each
/// other, even across a large number of keys.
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

/// `clear` removes every previously stored entry and the cache remains usable
/// for subsequent inserts.
#[test]
fn verification_cache_contract_clear_and_reuse() {
    let cache = VerificationCacheStore::new(Duration::from_secs(60));
    cache.insert("old", true, "payer", "1", None);
    cache.clear();
    assert!(cache.get("old").is_none());
    cache.insert("new", false, "payer", "2", None);
    assert!(!cache.get("new").unwrap().is_valid);
}

/// A TTL that cannot be represented as a deadline must still be reported
/// verbatim and must not leave the internal lock poisoned for later operations.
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
