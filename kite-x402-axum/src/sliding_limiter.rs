//! Memory-efficient sliding-window rate limiter for Kite x402 payment endpoints.
//!
//! Each key owns the timestamps it was admitted at, pruned to the current
//! window on every admission. Keys that stop calling are reclaimed by a sweep
//! of the whole key space that runs once every [`SWEEP_EVERY_ADMISSIONS`]
//! admissions, so the number of retained keys stays bounded by the churn of a
//! few dozen admissions instead of growing with every key ever seen. That
//! matters because keys are caller-controlled strings (client IPs, API keys,
//! payer addresses): an unauthenticated caller can rotate them, and an entry
//! that was only valid for one window must not be retained forever.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// How many admissions may pass between two sweeps of the whole key space.
///
/// A sweep is one pass over the retained keys, so running it at most once per
/// this many admissions keeps the amortized cost per admission constant while
/// still reclaiming keys within a bounded number of calls.
pub const SWEEP_EVERY_ADMISSIONS: usize = 64;

/// Configuration for the sliding-window rate limiter.
#[derive(Debug, Clone)]
pub struct SlidingWindowConfig {
    /// Maximum requests allowed per key within the window.
    pub max_requests: usize,
    /// Length of the sliding window.
    pub window_duration: Duration,
}

impl Default for SlidingWindowConfig {
    fn default() -> Self {
        Self {
            max_requests: 60,
            window_duration: Duration::from_secs(60),
        }
    }
}

/// The retained timestamps per key, plus the admission counter that paces sweeps.
#[derive(Debug, Default)]
struct Retained {
    keys: HashMap<String, VecDeque<Instant>>,
    admissions: usize,
}

/// Per-key sliding-window rate limiter.
#[derive(Debug)]
pub struct SlidingWindowLimiter {
    config: SlidingWindowConfig,
    state: Mutex<Retained>,
}

/// Drops the timestamps that are older than `window` as of `now`.
///
/// Ages are compared instead of a precomputed cutoff on purpose: `now - window`
/// is not representable while the clock is younger than the window (a host
/// that booted a minute ago), and the previous `unwrap_or(now)` fallback then
/// used `now` as the cutoff — which expired every recorded timestamp, so the
/// limiter admitted every request for the whole first window of uptime.
/// `saturating_duration_since` also treats a timestamp from the future as age
/// zero instead of wrapping, so a backward clock step cannot drop live quota.
fn trim(timestamps: &mut VecDeque<Instant>, now: Instant, window: Duration) {
    while let Some(&first) = timestamps.front() {
        if now.saturating_duration_since(first) > window {
            timestamps.pop_front();
        } else {
            break;
        }
    }
}

/// Trims every key, then forgets the keys left with no timestamps in the window.
fn trim_all(keys: &mut HashMap<String, VecDeque<Instant>>, now: Instant, window: Duration) {
    keys.retain(|_, timestamps| {
        trim(timestamps, now, window);
        !timestamps.is_empty()
    });
}

impl SlidingWindowLimiter {
    /// Creates a limiter with the given configuration.
    #[must_use]
    pub fn new(config: SlidingWindowConfig) -> Self {
        Self {
            config,
            state: Mutex::new(Retained::default()),
        }
    }

    /// Number of keys currently retained.
    ///
    /// Includes keys whose timestamps all expired but that the next sweep has
    /// not reached yet, so this is an upper bound on the keys still within
    /// their window. Exposed so a caller can watch the limiter's memory use.
    #[must_use]
    pub fn tracked_keys(&self) -> usize {
        self.state.lock().unwrap().keys.len()
    }

    /// Records a request for `key`; returns the remaining quota, or `Err(retry_after)` if the limit is exceeded.
    pub fn check_and_record(&self, key: &str) -> Result<usize, Duration> {
        // A zero allowance means "reject everything". There is no recorded
        // timestamp to derive a retry hint from, so the whole window is
        // reported. Checking this first also keeps the code below off the
        // empty-window path, where `timestamps.front().unwrap()` would panic.
        // It also records nothing, so a zero allowance retains no keys.
        if self.config.max_requests == 0 {
            return Err(self.config.window_duration);
        }

        let mut state = self.state.lock().unwrap();
        let now = Instant::now();
        let window = self.config.window_duration;

        // Reclaim keys that stopped calling instead of keeping one queue per
        // key ever seen. The sweep costs one pass over the retained keys and
        // runs at most once per `SWEEP_EVERY_ADMISSIONS` admissions, so a
        // caller cannot make every admission pay for it.
        state.admissions += 1;
        if state.admissions >= SWEEP_EVERY_ADMISSIONS {
            state.admissions = 0;
            trim_all(&mut state.keys, now, window);
        }

        let timestamps = state.keys.entry(key.to_owned()).or_default();
        trim(timestamps, now, window);

        if timestamps.len() >= self.config.max_requests {
            let earliest = *timestamps.front().unwrap();
            // `window - age`, not `earliest + window - now`: adding a huge
            // window to an `Instant` overflows and panics, while this form
            // cannot. `trim` guarantees `age <= window`; the saturation is
            // belt and braces.
            let age = now.saturating_duration_since(earliest);
            return Err(window.saturating_sub(age));
        }

        timestamps.push_back(now);
        Ok(self.config.max_requests - timestamps.len())
    }

    /// Clears all recorded requests for `key`.
    pub fn reset(&self, key: &str) {
        let mut state = self.state.lock().unwrap();
        state.keys.remove(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limiter(max_requests: usize, window_duration: Duration) -> SlidingWindowLimiter {
        SlidingWindowLimiter::new(SlidingWindowConfig {
            max_requests,
            window_duration,
        })
    }

    #[test]
    fn oversized_window_rejection_keeps_the_limiter_usable() {
        for window in [Duration::MAX, Duration::from_secs(u64::MAX)] {
            let limiter = limiter(1, window);
            assert_eq!(limiter.check_and_record("limited-client"), Ok(0));

            // 超大但合法的 Duration 不能在拒绝请求时变成 Instant 溢出并毒化共享锁。
            let retry = limiter.check_and_record("limited-client").unwrap_err();
            assert!(retry > Duration::ZERO && retry <= window);
            assert_eq!(limiter.check_and_record("other-client"), Ok(0));
            limiter.reset("limited-client");
            assert_eq!(limiter.check_and_record("limited-client"), Ok(0));
        }
    }

    #[test]
    fn zero_allowance_rejects_instead_of_panicking() {
        let limiter = limiter(0, Duration::from_secs(30));

        assert_eq!(
            limiter.check_and_record("client-a"),
            Err(Duration::from_secs(30))
        );
        // The window is still empty on the second call: the previous code
        // reached `timestamps.front().unwrap()` and panicked here.
        assert_eq!(
            limiter.check_and_record("client-a"),
            Err(Duration::from_secs(30))
        );
    }

    #[test]
    fn zero_allowance_does_not_retain_keys() {
        let limiter = limiter(0, Duration::from_secs(30));

        for i in 0..100 {
            assert!(limiter.check_and_record(&format!("client-{i}")).is_err());
        }
        assert_eq!(limiter.state.lock().unwrap().keys.len(), 0);
    }

    #[test]
    fn a_usable_allowance_still_counts_down_to_zero() {
        let limiter = limiter(2, Duration::from_secs(30));

        assert_eq!(limiter.check_and_record("client"), Ok(1));
        assert_eq!(limiter.check_and_record("client"), Ok(0));
        assert!(limiter.check_and_record("client").is_err());
    }

    #[test]
    fn quota_is_tracked_per_key() {
        let limiter = limiter(1, Duration::from_secs(30));

        assert_eq!(limiter.check_and_record("a"), Ok(0));
        assert!(limiter.check_and_record("a").is_err());
        assert_eq!(limiter.check_and_record("b"), Ok(0));
    }

    #[test]
    fn keys_that_stop_calling_are_reclaimed() {
        // One millisecond window: every key retained before the sleep below is
        // out of the window by the time the next sweep runs, which is the
        // worst case for a caller that rotates keys.
        let limiter = limiter(1, Duration::from_millis(1));

        for i in 0..100 {
            assert_eq!(limiter.check_and_record(&format!("client-{i}")), Ok(0));
        }
        std::thread::sleep(Duration::from_millis(20));
        for i in 0..SWEEP_EVERY_ADMISSIONS {
            assert_eq!(limiter.check_and_record(&format!("next-{i}")), Ok(0));
        }

        assert!(
            limiter.tracked_keys() <= SWEEP_EVERY_ADMISSIONS,
            "retained {} keys after 164 single-window keys",
            limiter.tracked_keys()
        );
    }

    #[test]
    fn the_window_survives_a_clock_younger_than_the_window() {
        // A host that booted less than one window ago cannot represent
        // `now - window`: the limit must still apply instead of expiring every
        // timestamp on sight and admitting every request.
        let limiter = limiter(2, Duration::from_secs(365 * 24 * 60 * 60));

        assert_eq!(limiter.check_and_record("client"), Ok(1));
        assert_eq!(limiter.check_and_record("client"), Ok(0));
        assert!(limiter.check_and_record("client").is_err());
    }

    #[test]
    fn a_sweep_never_resets_a_key_still_inside_its_window() {
        let limiter = limiter(2, Duration::from_secs(3600));

        assert_eq!(limiter.check_and_record("busy-client"), Ok(1));
        assert_eq!(limiter.check_and_record("busy-client"), Ok(0));
        // Push the retained keys past the sweep threshold with keys of their own.
        for i in 0..(SWEEP_EVERY_ADMISSIONS * 4) {
            limiter.check_and_record(&format!("other-{i}")).unwrap();
        }

        assert!(
            limiter.check_and_record("busy-client").is_err(),
            "a live key must keep its window across sweeps"
        );
    }

    #[test]
    fn resetting_a_key_still_releases_its_quota() {
        let limiter = limiter(1, Duration::from_secs(30));

        assert_eq!(limiter.check_and_record("client"), Ok(0));
        assert!(limiter.check_and_record("client").is_err());
        limiter.reset("client");
        assert_eq!(limiter.check_and_record("client"), Ok(0));
        assert_eq!(limiter.tracked_keys(), 1);
    }

    // ---- randomized tests ---------------------------------------------------

    use crate::test_util::Rng;
    use std::collections::{HashMap as Map, HashSet};

    /// With a window so long nothing expires, the limiter must behave exactly
    /// like a per-key counter that `reset` clears.
    #[test]
    fn behaves_like_a_per_key_counter_under_random_operations() {
        const MAX: usize = 5;
        let limiter = limiter(MAX, Duration::from_secs(3600));
        let mut model: Map<String, usize> = Map::new();
        let mut ever_seen: HashSet<String> = HashSet::new();
        let mut rng = Rng::new(0xC0FFEE);
        let mut keys: Vec<String> = (0..10).map(|i| format!("client-{i}")).collect();
        keys.extend((0..6).map(|_| rng.hostile_string(24)));

        for step in 0..30_000 {
            let key = keys[rng.index(keys.len())].clone();
            if rng.chance(12) {
                limiter.reset(&key);
                model.remove(&key);
                continue;
            }
            ever_seen.insert(key.clone());
            let used = model.entry(key.clone()).or_default();
            let outcome = limiter.check_and_record(&key);
            if *used < MAX {
                *used += 1;
                assert_eq!(outcome, Ok(MAX - *used), "step {step}, key {key:?}");
            } else {
                let retry = outcome.expect_err("must be limited once the quota is spent");
                assert!(
                    retry > Duration::ZERO && retry <= Duration::from_secs(3600),
                    "step {step}: retry hint {retry:?} out of range"
                );
            }
            assert!(limiter.tracked_keys() <= ever_seen.len(), "step {step}");
        }
    }

    /// Keys are opaque bytes: similar-looking keys must not share quota.
    #[test]
    fn lookalike_keys_have_independent_quotas() {
        let limiter = limiter(1, Duration::from_secs(3600));
        let keys = [
            "1.2.3.4",
            "1.2.3.4 ",
            " 1.2.3.4",
            "1.2.3.4\0",
            "1.2.3.04",
            "::ffff:1.2.3.4",
            "İ",
            "i",
            "I",
            "ǅ",
            "ǆ",
            "",
        ];
        for key in keys {
            assert!(
                limiter.check_and_record(key).is_ok(),
                "first hit for {key:?}"
            );
        }
        for key in keys {
            assert!(
                limiter.check_and_record(key).is_err(),
                "second hit for {key:?}"
            );
        }
        assert_eq!(limiter.tracked_keys(), keys.len());
    }

    /// Extreme configurations must degrade gracefully, never panic.
    #[test]
    fn extreme_configurations_never_panic() {
        let windows = [
            Duration::ZERO,
            Duration::from_nanos(1),
            Duration::from_secs(1),
            Duration::from_secs(u64::from(u32::MAX)),
            Duration::from_secs(u64::MAX / 2),
            Duration::MAX,
        ];
        let mut rng = Rng::new(99);
        for window in windows {
            for max in [0usize, 1, 2, 3, usize::MAX] {
                let limiter = limiter(max, window);
                for _ in 0..8 {
                    let key = rng.hostile_string(6);
                    let _ = limiter.check_and_record(&key);
                }
                limiter.reset("x");
            }
        }
    }
}
