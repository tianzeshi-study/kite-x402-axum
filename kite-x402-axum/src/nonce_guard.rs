//! Atomic, process-local replay protection for payment authorizations.
//!
//! Pending reservations are never expired or evicted. Known failures can release
//! them; completed or uncertain operations retain protection for the configured TTL.

use std::{
    collections::{BTreeSet, HashMap},
    fmt,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use thiserror::Error;

use crate::types::PaymentPayload;

/// Errors produced by the payment nonce replay guard.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum NonceReplayError {
    #[error("payment signature/nonce has already been used: {nonce}")]
    /// The authorization was already used (the nonce is redacted in errors).
    ReplayDetected {
        /// Redacted identifier of the replayed nonce.
        nonce: String,
    },
    #[error("payment replay protection cache is full")]
    /// The replay-protection cache has no room for another authorization.
    CapacityExceeded,
}

struct NonceEntry {
    generation: Arc<()>,
    // 仅完成且截止时间可表示的记录可过期；在途或无法表示的保留截止时间均为None。
    retained_until: Option<Instant>,
}

#[derive(Default)]
struct NonceStore {
    entries: HashMap<String, NonceEntry>,
    expirations: BTreeSet<(Instant, String)>,
}

impl NonceStore {
    fn expire(&mut self, now: Instant, requested_key: &str) {
        let mut budget = 64;
        let requested_deadline = self
            .entries
            .get(requested_key)
            .and_then(|entry| entry.retained_until)
            .filter(|deadline| *deadline <= now);
        if let Some(deadline) = requested_deadline {
            // 优先处理当前键，但计入同一个64条总预算；旧索引不能移除下一代预约。
            self.entries.remove(requested_key);
            self.expirations
                .remove(&(deadline, requested_key.to_owned()));
            budget -= 1;
        }
        // Bound admission work even when many retained authorizations expire together.
        for _ in 0..budget {
            match self.expirations.first().cloned() {
                Some((deadline, key)) if deadline <= now => {
                    self.expirations.pop_first();
                    self.entries.remove(&key);
                }
                _ => break,
            }
        }
    }
}

/// Thread-safe, bounded replay protection for one service process.
///
/// Admission fails at capacity instead of evicting unexpired authorizations.
/// Pending reservations do not expire. Retention TTL begins when an operation ends.
pub struct PaymentNonceReplayGuard {
    max_capacity: usize,
    ttl: Duration,
    store: Mutex<NonceStore>,
}

impl fmt::Debug for PaymentNonceReplayGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PaymentNonceReplayGuard")
            .field("max_capacity", &self.max_capacity)
            .field("ttl", &self.ttl)
            .field("len", &self.len())
            .finish()
    }
}

/// An exclusive reservation for an authorization.
///
/// Dropping a new reservation releases it. Call [`Self::retain_on_drop`] before
/// starting work whose outcome could become uncertain; dropping it then retains
/// replay protection for the guard's TTL. An explicitly known safe failure can
/// still call [`Self::release`]. No lock is held while the reservation is alive.
#[must_use = "keep the reservation alive until the protected operation finishes"]
pub struct PaymentNonceReservation<'a> {
    guard: &'a PaymentNonceReplayGuard,
    key: String,
    generation: Arc<()>,
    retain: bool,
}

impl PaymentNonceReservation<'_> {
    /// Retains protection on completion, cancellation, or unwinding.
    ///
    /// Call this before an operation that must not be repeated if its outcome
    /// becomes unknown, and keep this handle alive until that operation finishes.
    pub fn retain_on_drop(&mut self) {
        self.retain = true;
    }

    /// Releases the authorization after a failure known to be safe to retry.
    /// Never use this after an uncertain settlement.
    pub fn release(mut self) {
        self.retain = false;
    }
}

// Manual `Debug` so the replay key (derived from the payment authorization)
// is never written to logs.
impl std::fmt::Debug for PaymentNonceReservation<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PaymentNonceReservation")
            .field("retain", &self.retain)
            .finish_non_exhaustive()
    }
}

impl Drop for PaymentNonceReservation<'_> {
    fn drop(&mut self) {
        let mut store = self.guard.store.lock().unwrap();
        // A handle predating clear() must not mutate a replacement reservation.
        if !store
            .entries
            .get(&self.key)
            .is_some_and(|entry| Arc::ptr_eq(&entry.generation, &self.generation))
        {
            return;
        }
        if self.retain {
            // An unrepresentable deadline stays protected and remains capacity-bounded.
            let deadline = Instant::now().checked_add(self.guard.ttl);
            // 同一把锁内已确认代际与记录存在，保存截止时间用于按键检查过期状态。
            store
                .entries
                .get_mut(&self.key)
                .expect("current reservation exists")
                .retained_until = deadline;
            if let Some(deadline) = deadline {
                store.expirations.insert((deadline, self.key.clone()));
            }
        } else {
            store.entries.remove(&self.key);
        }
    }
}

impl Default for PaymentNonceReplayGuard {
    fn default() -> Self {
        Self::new(10_000, 3600)
    }
}

impl PaymentNonceReplayGuard {
    /// Creates a guard holding up to `max_capacity` authorizations, each retained for `ttl_seconds`.
    #[must_use]
    pub fn new(max_capacity: usize, ttl_seconds: u64) -> Self {
        Self {
            max_capacity: max_capacity.max(1),
            ttl: Duration::from_secs(ttl_seconds.max(1)),
            store: Mutex::new(NonceStore::default()),
        }
    }

    /// Atomically reserves a payment authorization before verification.
    ///
    /// EIP-3009 nonces are scoped by scheme, network, asset and authorizer, with
    /// EVM hex casing normalized. Other payloads use their complete payment data
    /// and requirements as an opaque key. Resource and extension metadata do not
    /// identify the authorization. Errors never include the generated key.
    pub fn reserve(
        &self,
        payload: &PaymentPayload,
    ) -> Result<PaymentNonceReservation<'_>, NonceReplayError> {
        self.reserve_key(Self::authorization_key(payload), Instant::now())
            .map_err(|error| match error {
                NonceReplayError::ReplayDetected { .. } => NonceReplayError::ReplayDetected {
                    nonce: "[redacted]".to_owned(),
                },
                other @ NonceReplayError::CapacityExceeded => other,
            })
    }

    fn authorization_key(payload: &PaymentPayload) -> String {
        let requirements = &payload.accepted;
        if requirements.scheme == "exact" && requirements.network.starts_with("eip155:") {
            if let Some(auth) = payload.payload.get("authorization") {
                if let (Some(from), Some(nonce)) = (
                    auth.get("from")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty()),
                    auth.get("nonce")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty()),
                ) {
                    return serde_json::to_string(&(
                        "eip3009",
                        payload.x402_version,
                        &requirements.scheme,
                        &requirements.network,
                        requirements.asset.to_ascii_lowercase(),
                        from.to_ascii_lowercase(),
                        nonce.to_ascii_lowercase(),
                    ))
                    .expect("authorization identity serializes");
                }
            }
        }
        serde_json::to_string(&(
            "opaque",
            payload.x402_version,
            requirements,
            &payload.payload,
        ))
        .expect("payment payload serializes")
    }

    fn reserve_key(
        &self,
        key: String,
        now: Instant,
    ) -> Result<PaymentNonceReservation<'_>, NonceReplayError> {
        let mut store = self.store.lock().unwrap();
        store.expire(now, &key);
        if store.entries.contains_key(&key) {
            return Err(NonceReplayError::ReplayDetected { nonce: key });
        }
        if store.entries.len() >= self.max_capacity {
            return Err(NonceReplayError::CapacityExceeded);
        }
        let generation = Arc::new(());
        store.entries.insert(
            key.clone(),
            NonceEntry {
                generation: generation.clone(),
                retained_until: None,
            },
        );
        Ok(PaymentNonceReservation {
            guard: self,
            key,
            generation,
            retain: false,
        })
    }

    /// Extracts the legacy raw nonce/signature key, preserving the existing API.
    ///
    /// This method does not scope nonces by payer or network. Prefer [`Self::reserve`]
    /// when protecting complete payment authorizations.
    pub fn extract_nonce_key(&self, payload: &PaymentPayload) -> String {
        if let Some(auth) = payload.payload.get("authorization") {
            if let Some(nonce) = auth.get("nonce") {
                if let Some(s) = nonce.as_str() {
                    return s.to_owned();
                }
                return nonce.to_string();
            }
        }
        if let Some(nonce) = payload.payload.get("nonce") {
            if let Some(s) = nonce.as_str() {
                return s.to_owned();
            }
            return nonce.to_string();
        }
        if let Some(sig) = payload.payload.get("signature") {
            if let Some(s) = sig.as_str() {
                return s.to_owned();
            }
        }
        payload.payload.to_string()
    }

    /// Immediately records a caller-supplied legacy key for the retention TTL.
    ///
    /// Unlike [`Self::reserve`], this API cannot release known failed operations.
    /// Returns [`NonceReplayError::CapacityExceeded`] rather than evicting a live key.
    pub fn check_and_record(&self, nonce: &str) -> Result<(), NonceReplayError> {
        let mut reservation = self.reserve_key(nonce.to_owned(), Instant::now())?;
        reservation.retain_on_drop();
        Ok(())
    }

    /// Number of pending and retained authorizations, including idle expired entries
    /// not yet reclaimed by a subsequent admission.
    pub fn len(&self) -> usize {
        self.store.lock().unwrap().entries.len()
    }

    /// Returns `true` if the guard holds no entries.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Clears all protection, including pending reservations.
    ///
    /// This is an explicit administrative reset: using it during active requests
    /// permits overlapping admissions. Existing handles cannot change replacement entries.
    pub fn clear(&self) {
        let mut store = self.store.lock().unwrap();
        store.entries.clear();
        store.expirations.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::PaymentRequirements;
    use serde_json::json;

    fn sample_requirements() -> PaymentRequirements {
        PaymentRequirements {
            scheme: "exact".into(),
            network: "eip155:2368".into(),
            amount: "1000".into(),
            asset: "0x0000000000000000000000000000000000000000".into(),
            pay_to: "0x1111111111111111111111111111111111111111".into(),
            max_timeout_seconds: 60,
            extra: None,
        }
    }

    #[test]
    fn records_new_nonce_successfully() {
        let guard = PaymentNonceReplayGuard::new(100, 60);
        assert_eq!(guard.len(), 0);
        assert!(guard.check_and_record("nonce-1").is_ok());
        assert_eq!(guard.len(), 1);
    }

    #[test]
    fn rejects_replayed_nonce() {
        let guard = PaymentNonceReplayGuard::new(100, 60);
        assert!(guard.check_and_record("nonce-repeat").is_ok());
        let err = guard.check_and_record("nonce-repeat").unwrap_err();
        assert_eq!(
            err,
            NonceReplayError::ReplayDetected {
                nonce: "nonce-repeat".into()
            }
        );
    }

    #[test]
    fn isolates_distinct_nonces() {
        let guard = PaymentNonceReplayGuard::new(100, 60);
        assert!(guard.check_and_record("nonce-a").is_ok());
        assert!(guard.check_and_record("nonce-b").is_ok());
        assert!(guard.check_and_record("nonce-c").is_ok());
        assert_eq!(guard.len(), 3);
    }

    #[test]
    fn extracts_nonce_from_authorization_subfield() {
        let guard = PaymentNonceReplayGuard::default();
        let payload = PaymentPayload {
            x402_version: 2,
            resource: None,
            accepted: sample_requirements(),
            payload: json!({
                "authorization": {
                    "nonce": "0xdeadbeef1234"
                }
            }),
            extensions: None,
        };
        assert_eq!(guard.extract_nonce_key(&payload), "0xdeadbeef1234");
    }

    #[test]
    fn extracts_nonce_from_top_level_payload() {
        let guard = PaymentNonceReplayGuard::default();
        let payload = PaymentPayload {
            x402_version: 2,
            resource: None,
            accepted: sample_requirements(),
            payload: json!({
                "nonce": "0x5678"
            }),
            extensions: None,
        };
        assert_eq!(guard.extract_nonce_key(&payload), "0x5678");
    }

    fn payment() -> PaymentPayload {
        PaymentPayload {
            x402_version: 2,
            resource: None,
            accepted: sample_requirements(),
            payload: json!({
                "signature": "private-signature",
                "authorization": { "from": "0xAbC1", "nonce": "0xDeAd" }
            }),
            extensions: None,
        }
    }

    #[test]
    fn capacity_never_evicts_unexpired_legacy_keys() {
        let guard = PaymentNonceReplayGuard::new(2, 60);
        guard.check_and_record("nonce-1").unwrap();
        guard.check_and_record("nonce-2").unwrap();
        assert_eq!(
            guard.check_and_record("nonce-3"),
            Err(NonceReplayError::CapacityExceeded)
        );
        assert_eq!(guard.len(), 2);
        assert!(matches!(
            guard.check_and_record("nonce-1"),
            Err(NonceReplayError::ReplayDetected { .. })
        ));
        assert!(matches!(
            guard.check_and_record("nonce-2"),
            Err(NonceReplayError::ReplayDetected { .. })
        ));
    }

    #[test]
    fn dropping_an_unprotected_reservation_releases_capacity() {
        let guard = PaymentNonceReplayGuard::new(1, 60);
        for _ in 0..1000 {
            let reservation = guard.reserve(&payment()).unwrap();
            assert_eq!(guard.len(), 1);
            drop(reservation);
            assert!(guard.is_empty());
            assert!(guard.store.lock().unwrap().expirations.is_empty());
        }
    }

    #[test]
    fn protected_drop_retains_but_known_failure_can_release() {
        let guard = PaymentNonceReplayGuard::new(1, 60);
        let mut reservation = guard.reserve(&payment()).unwrap();
        reservation.retain_on_drop();
        reservation.release();
        assert!(guard.is_empty());
        let mut reservation = guard.reserve(&payment()).unwrap();
        reservation.retain_on_drop();
        drop(reservation);
        assert!(matches!(
            guard.reserve(&payment()),
            Err(NonceReplayError::ReplayDetected { .. })
        ));
        assert_eq!(guard.store.lock().unwrap().expirations.len(), 1);
    }

    #[test]
    fn pending_authorizations_do_not_expire_or_get_evicted() {
        let guard = PaymentNonceReplayGuard::new(1, 1);
        let now = Instant::now();
        let reservation = guard.reserve_key("pending".into(), now).unwrap();
        let later = now + Duration::from_secs(3600);
        assert!(matches!(
            guard.reserve_key("pending".into(), later),
            Err(NonceReplayError::ReplayDetected { .. })
        ));
        assert!(matches!(
            guard.reserve_key("other".into(), later),
            Err(NonceReplayError::CapacityExceeded)
        ));
        drop(reservation);
        assert!(guard.reserve_key("other".into(), later).is_ok());
    }

    #[test]
    fn retained_authorizations_expire_and_recover_capacity() {
        let guard = PaymentNonceReplayGuard::new(1, 60);
        guard.check_and_record("completed").unwrap();
        let deadline = guard.store.lock().unwrap().expirations.first().unwrap().0;
        assert!(matches!(
            guard.reserve_key("other".into(), deadline - Duration::from_nanos(1)),
            Err(NonceReplayError::CapacityExceeded)
        ));
        let next = guard.reserve_key("other".into(), deadline).unwrap();
        assert_eq!(guard.len(), 1);
        assert!(guard.store.lock().unwrap().expirations.is_empty());
        drop(next);
    }

    #[test]
    fn stale_handles_cannot_release_or_retain_replacement_entries() {
        for retain in [false, true] {
            let guard = PaymentNonceReplayGuard::new(1, 60);
            let mut old = guard.reserve(&payment()).unwrap();
            if retain {
                old.retain_on_drop();
            }
            guard.clear();
            let replacement = guard.reserve(&payment()).unwrap();
            drop(old);
            assert_eq!(guard.len(), 1);
            assert!(guard.store.lock().unwrap().expirations.is_empty());
            drop(replacement);
            assert!(guard.is_empty());
        }
    }

    #[test]
    fn authorizations_are_isolated_by_payer_asset_and_network() {
        let guard = PaymentNonceReplayGuard::new(10, 60);
        let original = payment();
        let _first = guard.reserve(&original).unwrap();
        for field in ["payer", "asset", "network"] {
            let mut other = original.clone();
            match field {
                "payer" => other.payload["authorization"]["from"] = json!("0xOtherPayer"),
                "asset" => other.accepted.asset = "0xOtherAsset".into(),
                "network" => other.accepted.network = "eip155:2369".into(),
                _ => unreachable!(),
            }
            assert!(guard.reserve(&other).is_ok(), "{field}");
        }
    }

    #[test]
    fn hex_case_signatures_and_metadata_do_not_bypass_authorization_identity() {
        let guard = PaymentNonceReplayGuard::new(10, 60);
        let mut original = payment();
        original.accepted.asset = "0xAbCd".into();
        let _first = guard.reserve(&original).unwrap();
        let mut alias = original.clone();
        alias.accepted.asset = "0xabcd".into();
        alias.payload["authorization"]["from"] = json!("0xabc1");
        alias.payload["authorization"]["nonce"] = json!("0xdead");
        alias.payload["signature"] = json!("different-signature");
        alias.extensions = Some(json!({"custom":true}));
        alias.resource = Some(crate::types::ResourceInfo {
            url: "/other".into(),
            description: None,
            mime_type: None,
        });
        assert!(matches!(
            guard.reserve(&alias),
            Err(NonceReplayError::ReplayDetected { .. })
        ));
    }

    #[test]
    fn opaque_fallback_uses_complete_payload_instead_of_a_bare_nonce() {
        let guard = PaymentNonceReplayGuard::new(10, 60);
        let mut first = payment();
        first.payload = json!({"nonce":"same", "signature":"first"});
        let _reserved = guard.reserve(&first).unwrap();
        let mut other = first.clone();
        other.payload["signature"] = json!("second");
        assert!(guard.reserve(&other).is_ok());
        assert!(matches!(
            guard.reserve(&first),
            Err(NonceReplayError::ReplayDetected { .. })
        ));
    }

    #[test]
    fn replay_errors_and_guard_debug_do_not_expose_authorization_data() {
        let guard = PaymentNonceReplayGuard::new(10, 60);
        let mut payload = payment();
        payload.payload = json!({"signature":"private-signature"});
        let _first = guard.reserve(&payload).unwrap();
        let Err(error) = guard.reserve(&payload) else {
            panic!("duplicate accepted");
        };
        for text in [
            error.to_string(),
            format!("{error:?}"),
            format!("{guard:?}"),
        ] {
            assert!(!text.contains("private-signature"));
        }
    }

    #[test]
    fn concurrent_duplicates_admit_one_pending_reservation() {
        let guard = PaymentNonceReplayGuard::new(10, 60);
        let barrier = std::sync::Barrier::new(32);
        let admitted: usize = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..32)
                .map(|_| {
                    scope.spawn(|| {
                        let reservation = guard.reserve(&payment());
                        let admitted = reservation.is_ok();
                        barrier.wait();
                        drop(reservation);
                        usize::from(admitted)
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .sum()
        });
        assert_eq!(admitted, 1);
        assert!(guard.is_empty());
    }

    // 使用实际完成记录的最晚截止时间推进测试时钟，不睡眠、不改全局时钟。
    fn expiry_backlog_fixture() -> (PaymentNonceReplayGuard, String, Instant) {
        let guard = PaymentNonceReplayGuard::new(200, 60);
        for index in 0..130 {
            guard
                .check_and_record(&format!("expiry-record-{index:03}"))
                .unwrap();
        }
        let (deadline, key) = guard
            .store
            .lock()
            .unwrap()
            .expirations
            .last()
            .unwrap()
            .clone();
        (guard, key, deadline)
    }

    #[test]
    fn expiry_on_access_admits_the_requested_expired_nonce_beyond_cleanup_budget() {
        let (guard, key, deadline) = expiry_backlog_fixture();
        let replacement = guard.reserve_key(key.clone(), deadline).unwrap();
        assert!(guard.store.lock().unwrap().entries.contains_key(&key));
        drop(replacement);
    }

    #[test]
    fn expiry_on_access_keeps_unrelated_backlog_cleanup_bounded() {
        let (guard, key, deadline) = expiry_backlog_fixture();
        let replacement = guard.reserve_key(key, deadline).unwrap();
        let store = guard.store.lock().unwrap();
        // 当前键优先，占用64条总预算的一条，其余只回收63条。
        assert_eq!(store.expirations.len(), 66);
        assert_eq!(store.entries.len(), 67);
        drop(store);
        drop(replacement);
    }

    #[test]
    fn expiry_on_access_removes_the_old_index_before_a_pending_replacement() {
        let (guard, key, deadline) = expiry_backlog_fixture();
        let replacement = guard.reserve_key(key.clone(), deadline).unwrap();
        for index in 0..3 {
            let cleanup = guard
                .reserve_key(format!("after-expiry-{index}"), deadline)
                .unwrap();
            drop(cleanup);
        }
        // 旧截止时间不能在后续批次里移除尚未完成的新一代预约。
        assert!(matches!(
            guard.reserve_key(key, deadline + Duration::from_secs(3600)),
            Err(NonceReplayError::ReplayDetected { .. })
        ));
        assert!(guard.store.lock().unwrap().expirations.is_empty());
        drop(replacement);
    }

    #[test]
    fn expiry_on_access_still_rejects_a_nonce_before_its_exact_deadline() {
        let (guard, key, deadline) = expiry_backlog_fixture();
        assert!(matches!(
            guard.reserve_key(key, deadline - Duration::from_nanos(1)),
            Err(NonceReplayError::ReplayDetected { .. })
        ));
    }

    #[test]
    fn expiry_on_access_never_expires_an_inflight_reservation() {
        let (guard, _, deadline) = expiry_backlog_fixture();
        let pending = guard
            .reserve_key("inflight-authorization".into(), Instant::now())
            .unwrap();
        assert!(matches!(
            guard.reserve_key(
                "inflight-authorization".into(),
                deadline + Duration::from_secs(3600)
            ),
            Err(NonceReplayError::ReplayDetected { .. })
        ));
        drop(pending);
    }

    #[test]
    fn expiry_on_access_preserves_unrepresentable_retention_deadlines() {
        let guard = PaymentNonceReplayGuard::new(1, u64::MAX);
        guard.check_and_record("indefinitely-protected").unwrap();
        assert!(guard.store.lock().unwrap().expirations.is_empty());
        assert!(matches!(
            guard.reserve_key(
                "indefinitely-protected".into(),
                Instant::now() + Duration::from_secs(3600)
            ),
            Err(NonceReplayError::ReplayDetected { .. })
        ));
    }

    #[test]
    fn expiry_index_is_bounded_by_retained_entries() {
        let guard = PaymentNonceReplayGuard::new(130, 60);
        for index in 0..130 {
            guard.check_and_record(&format!("{index}")).unwrap();
        }
        let later = guard.store.lock().unwrap().expirations.last().unwrap().0;
        let reservation = guard.reserve_key("replacement".into(), later).unwrap();
        let store = guard.store.lock().unwrap();
        assert_eq!(store.entries.len(), 67);
        assert_eq!(store.expirations.len(), 66);
        drop(store);
        drop(reservation);
        assert_eq!(guard.store.lock().unwrap().entries.len(), 66);
    }

    // ---- randomized tests ---------------------------------------------------

    use crate::test_util::Rng;
    use std::collections::HashMap as Map;

    const HEX: &[char] = &[
        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
    ];

    fn hex(rng: &mut Rng, digits: usize) -> String {
        format!("0x{}", rng.string_from(HEX, digits))
    }

    /// Flips the case of every ASCII letter, so the value is equal ignoring case.
    fn flip_case(value: &str) -> String {
        value
            .chars()
            .map(|c| {
                if c.is_ascii_lowercase() {
                    c.to_ascii_uppercase()
                } else {
                    c.to_ascii_lowercase()
                }
            })
            .collect()
    }

    /// Changes the value in a way that survives lower-casing.
    fn different(value: &str) -> String {
        let mut chars: Vec<char> = value.chars().collect();
        let last = chars.len() - 1;
        chars[last] = if chars[last] == '0' { '1' } else { '0' };
        chars.into_iter().collect()
    }

    struct Authorization {
        version: u32,
        scheme: String,
        network: String,
        asset: String,
        from: String,
        nonce: String,
    }

    impl Authorization {
        fn random(rng: &mut Rng) -> Self {
            Self {
                version: 2,
                scheme: "exact".to_owned(),
                network: ["eip155:2368", "eip155:2366"][rng.index(2)].to_owned(),
                asset: hex(rng, 40),
                from: hex(rng, 40),
                nonce: hex(rng, 64),
            }
        }

        fn payload(&self, rng: &mut Rng) -> PaymentPayload {
            // Everything that does NOT identify the authorization is randomized.
            let mut requirements = sample_requirements();
            requirements.scheme = self.scheme.clone();
            requirements.network = self.network.clone();
            requirements.asset = self.asset.clone();
            requirements.amount = rng.below(1_000_000).to_string();
            requirements.pay_to = hex(rng, 40);
            requirements.max_timeout_seconds = rng.below(3600);
            PaymentPayload {
                x402_version: self.version,
                resource: None,
                accepted: requirements,
                payload: json!({
                    "signature": hex(rng, 130),
                    "authorization": {
                        "from": self.from,
                        "nonce": self.nonce,
                        "to": hex(rng, 40),
                        "value": rng.below(1_000_000).to_string(),
                        "validBefore": rng.below(u64::MAX).to_string(),
                    }
                }),
                extensions: rng
                    .chance(2)
                    .then(|| json!({"note": rng.hostile_string(8)})),
            }
        }
    }

    #[test]
    fn authorization_identity_ignores_case_and_metadata_but_nothing_else() {
        let mut rng = Rng::new(0xA17E);
        for round in 0..1500 {
            let guard = PaymentNonceReplayGuard::new(100, 3600);
            let base = Authorization::random(&mut rng);
            let mut first = guard.reserve(&base.payload(&mut rng)).expect("fresh");
            first.retain_on_drop();

            // Same authorization, however it is dressed up: replay.
            let mut dressed = Authorization::random(&mut rng);
            dressed.version = base.version;
            dressed.network = base.network.clone();
            dressed.asset = flip_case(&base.asset);
            dressed.from = flip_case(&base.from);
            dressed.nonce = if rng.chance(2) {
                flip_case(&base.nonce)
            } else {
                base.nonce.clone()
            };
            match guard.reserve(&dressed.payload(&mut rng)) {
                Err(NonceReplayError::ReplayDetected { nonce }) => {
                    assert_eq!(nonce, "[redacted]", "round {round}: key must not leak");
                }
                other => panic!("round {round}: replay not detected: {other:?}"),
            }

            // Anything that changes the authorization's identity: not a replay.
            let mut variants = Vec::new();
            let mut v = Authorization {
                ..Authorization::random(&mut rng)
            };
            v.network = base.network.clone();
            v.asset = base.asset.clone();
            v.from = base.from.clone();
            v.nonce = different(&base.nonce);
            variants.push(("nonce", v));
            let mut v = Authorization::random(&mut rng);
            v.network = base.network.clone();
            v.asset = base.asset.clone();
            v.nonce = base.nonce.clone();
            v.from = different(&base.from);
            variants.push(("from", v));
            let mut v = Authorization::random(&mut rng);
            v.network = base.network.clone();
            v.from = base.from.clone();
            v.nonce = base.nonce.clone();
            v.asset = different(&base.asset);
            variants.push(("asset", v));
            let mut v = Authorization::random(&mut rng);
            v.asset = base.asset.clone();
            v.from = base.from.clone();
            v.nonce = base.nonce.clone();
            v.network = if base.network == "eip155:2368" {
                "eip155:2366".to_owned()
            } else {
                "eip155:2368".to_owned()
            };
            variants.push(("network", v));
            let mut v = Authorization::random(&mut rng);
            v.network = base.network.clone();
            v.asset = base.asset.clone();
            v.from = base.from.clone();
            v.nonce = base.nonce.clone();
            v.version = 1;
            variants.push(("version", v));

            for (what, variant) in variants {
                let mut reservation =
                    guard
                        .reserve(&variant.payload(&mut rng))
                        .unwrap_or_else(|e| {
                            panic!("round {round}: changing {what} must not collide: {e:?}")
                        });
                reservation.retain_on_drop();
            }
        }
    }

    /// Reservations behave like a small state machine; compare against a model.
    #[test]
    fn reservation_lifecycle_matches_a_model_under_random_operations() {
        #[derive(Clone, Copy, PartialEq, Debug)]
        enum State {
            Pending,
            Retained,
        }
        const CAPACITY: usize = 5;
        const KEYS: usize = 9;

        let guard = PaymentNonceReplayGuard::new(CAPACITY, 3600);
        let mut rng = Rng::new(0xBEEF);
        let identities: Vec<Authorization> =
            (0..KEYS).map(|_| Authorization::random(&mut rng)).collect();

        let mut model: Map<usize, State> = Map::new();
        // Live handles by key, and handles that predate a `clear()`.
        let mut handles: Map<usize, PaymentNonceReservation<'_>> = Map::new();
        let mut stale: Vec<PaymentNonceReservation<'_>> = Vec::new();

        for step in 0..20_000 {
            match rng.below(10) {
                // Reserve a random key.
                0..=4 => {
                    let key = rng.index(KEYS);
                    let result = guard.reserve(&identities[key].payload(&mut rng));
                    match (model.get(&key), result) {
                        (Some(_), Err(NonceReplayError::ReplayDetected { .. })) => {}
                        (None, Err(NonceReplayError::CapacityExceeded)) => {
                            assert!(
                                model.len() >= CAPACITY,
                                "step {step}: capacity error while not full"
                            );
                        }
                        (None, Ok(handle)) => {
                            assert!(
                                model.len() < CAPACITY,
                                "step {step}: admitted past capacity"
                            );
                            model.insert(key, State::Pending);
                            handles.insert(key, handle);
                        }
                        (state, other) => {
                            panic!("step {step}: key {key} model {state:?} got {other:?}")
                        }
                    }
                }
                // Finish a pending operation in one of three ways.
                5..=8 => {
                    let pending: Vec<usize> = handles.keys().copied().collect();
                    if pending.is_empty() {
                        continue;
                    }
                    let key = pending[rng.index(pending.len())];
                    let mut handle = handles.remove(&key).unwrap();
                    match rng.below(3) {
                        0 => {
                            drop(handle); // dropped: released
                            model.remove(&key);
                        }
                        1 => {
                            handle.release(); // explicitly released
                            model.remove(&key);
                        }
                        _ => {
                            handle.retain_on_drop(); // outcome uncertain: retained
                            drop(handle);
                            model.insert(key, State::Retained);
                        }
                    }
                }
                // Administrative reset: outstanding handles become inert.
                _ => {
                    if rng.chance(15) {
                        guard.clear();
                        model.clear();
                        stale.extend(handles.drain().map(|(_, h)| h));
                    }
                }
            }
            assert_eq!(guard.len(), model.len(), "step {step}");
            // Releasing a pre-clear handle must never disturb newer state.
            if rng.chance(25) {
                if let Some(old) = stale.pop() {
                    drop(old);
                    assert_eq!(
                        guard.len(),
                        model.len(),
                        "step {step}: stale handle changed state"
                    );
                }
            }
        }
    }

    /// The key must never appear in the formatted guard, error or handle.
    #[test]
    fn debug_and_error_output_never_contain_authorization_material() {
        let mut rng = Rng::new(5);
        let guard = PaymentNonceReplayGuard::new(1_000, 3600);
        for _ in 0..200 {
            let auth = Authorization::random(&mut rng);
            let payload = auth.payload(&mut rng);
            let mut reservation = guard.reserve(&payload).unwrap();
            reservation.retain_on_drop();
            let error = guard.reserve(&payload).unwrap_err();
            let shown = format!("{guard:?} {reservation:?} {error:?} {error}");
            for secret in [&auth.from, &auth.nonce, &auth.asset] {
                assert!(
                    !shown
                        .to_ascii_lowercase()
                        .contains(&secret.to_ascii_lowercase()),
                    "leaked {secret} in {shown}"
                );
            }
        }
    }
}
