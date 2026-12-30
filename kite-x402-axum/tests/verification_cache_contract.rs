//! Public cache compatibility controls; these also pass on the original implementation.
use kite_x402_axum::VerificationCacheStore;
use std::time::Duration;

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

#[test]
fn verification_cache_contract_zero_default_and_custom_retention() {
    let cache = VerificationCacheStore::new(Duration::ZERO);
    cache.insert("absent", true, "payer", "1", None);
    cache.insert("kept", false, "payer", "2", Some(Duration::from_secs(60)));
    assert!(cache.get("absent").is_none());
    assert_eq!(cache.get("kept").unwrap().amount, "2");
}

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

#[test]
fn verification_cache_contract_clear_and_reuse() {
    let cache = VerificationCacheStore::new(Duration::from_secs(60));
    cache.insert("old", true, "payer", "1", None);
    cache.clear();
    assert!(cache.get("old").is_none());
    cache.insert("new", false, "payer", "2", None);
    assert!(!cache.get("new").unwrap().is_valid);
}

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

#[test]
fn verification_cache_contract_empty_key_does_not_alias_entries() {
    let cache = VerificationCacheStore::new(Duration::from_secs(60));
    assert!(cache.get("").is_none());
    cache.insert("", true, "payer", "1", None);
    cache.insert("key", false, "payer", "2", None);
    assert!(cache.get("").unwrap().is_valid);
    assert_eq!(cache.get("").unwrap().amount, "1");
    assert!(!cache.get("key").unwrap().is_valid);
    assert_eq!(cache.get("key").unwrap().amount, "2");
}
