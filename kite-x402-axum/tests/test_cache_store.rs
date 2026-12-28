//! Integration tests for the verification cache store.
//!
//! These tests exercise [`VerificationCacheStore`] behavior around:
//! - inserting and retrieving cached verification entries by signature hash,
//! - expiring entries once their TTL elapses, including per-entry TTL overrides.

use kite_x402_axum::cache_store::VerificationCacheStore;
use std::time::Duration;

/// Verifies that an inserted entry can be retrieved by its signature hash and
/// that the stored validity flag and payer address are preserved.
#[test]
fn test_verification_cache_get_and_insert() {
    let cache = VerificationCacheStore::new(Duration::from_secs(60));
    cache.insert("sig_hash_01", true, "0xPayer", "10.00", None);

    let res = cache.get("sig_hash_01");
    assert!(res.is_some());
    let entry = res.unwrap();
    assert!(entry.is_valid);
    assert_eq!(entry.payer, "0xPayer");
}

/// Verifies that an entry expires after its TTL elapses. The entry is inserted
/// with an explicit per-entry TTL override of 10ms so the test can wait past
/// the expiry window and confirm the cache returns `None`.
#[test]
fn test_verification_cache_expiration() {
    let cache = VerificationCacheStore::new(Duration::from_millis(10));
    cache.insert(
        "sig_hash_exp",
        true,
        "0xPayer",
        "10.00",
        Some(Duration::from_millis(10)),
    );

    std::thread::sleep(Duration::from_millis(25));
    assert!(cache.get("sig_hash_exp").is_none());
}
