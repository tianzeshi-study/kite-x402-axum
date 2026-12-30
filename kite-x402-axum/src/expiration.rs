//! Validation guard for EIP-3009 payment authorization validity timestamps.
//!
//! Validates `validAfter` and `validBefore` against current server time
//! taking clock drift tolerance and minimum remaining validity into account.

use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

/// Errors produced when validating a payment authorization's time window.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ExpirationError {
    #[error("payment authorization has expired (validBefore: {valid_before}, now: {now})")]
    /// The authorization's `validBefore` timestamp has passed.
    Expired {
        /// The `validBefore` timestamp (Unix seconds).
        valid_before: u64,
        /// The current time (Unix seconds).
        now: u64,
    },
    #[error("payment authorization is not yet active (validAfter: {valid_after}, now: {now})")]
    /// The authorization's `validAfter` timestamp has not been reached yet.
    NotYetValid {
        /// The `validAfter` timestamp (Unix seconds).
        valid_after: u64,
        /// The current time (Unix seconds).
        now: u64,
    },
    #[error("payment authorization validity window is inverted (validAfter: {valid_after} > validBefore: {valid_before})")]
    /// `validAfter` is later than `validBefore`, so the window is empty.
    InvertedWindow {
        /// The `validAfter` timestamp (Unix seconds).
        valid_after: u64,
        /// The `validBefore` timestamp (Unix seconds).
        valid_before: u64,
    },
    #[error("payment authorization expires too soon for settlement (remaining: {remaining}s < min: {min_required}s)")]
    /// The authorization will expire before settlement can reasonably complete.
    InsufficientRemainingValidity {
        /// Seconds of validity remaining.
        remaining: u64,
        /// Minimum number of seconds required.
        min_required: u64,
    },
}

/// Configuration options for validating payment authorization timestamps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExpirationGuardConfig {
    /// Maximum allowable clock drift between buyer and server in seconds.
    /// Default: 30 seconds.
    pub max_drift_seconds: u64,
    /// Minimum remaining validity seconds required before settlement.
    /// Default: 5 seconds.
    pub min_remaining_validity_seconds: u64,
}

impl Default for ExpirationGuardConfig {
    fn default() -> Self {
        Self {
            max_drift_seconds: 30,
            min_remaining_validity_seconds: 5,
        }
    }
}

impl ExpirationGuardConfig {
    /// Creates a config with the given clock-drift tolerance and minimum remaining validity, both in seconds.
    #[must_use]
    pub fn new(max_drift_seconds: u64, min_remaining_validity_seconds: u64) -> Self {
        Self {
            max_drift_seconds,
            min_remaining_validity_seconds,
        }
    }

    /// Validates `valid_after` and `valid_before` against `now_secs`.
    pub fn validate(
        &self,
        valid_after: u64,
        valid_before: u64,
        now_secs: u64,
    ) -> Result<(), ExpirationError> {
        if valid_after > valid_before {
            return Err(ExpirationError::InvertedWindow {
                valid_after,
                valid_before,
            });
        }

        // Check if not yet valid with clock drift tolerance
        let earliest_allowed = now_secs.saturating_add(self.max_drift_seconds);
        if valid_after > earliest_allowed {
            return Err(ExpirationError::NotYetValid {
                valid_after,
                now: now_secs,
            });
        }

        // Check if expired with clock drift tolerance
        let latest_allowed = now_secs.saturating_sub(self.max_drift_seconds);
        if valid_before < latest_allowed {
            return Err(ExpirationError::Expired {
                valid_before,
                now: now_secs,
            });
        }

        // `latest_allowed` above is the single expiry decision. An earlier
        // unconditional `now > valid_before` check made the drift tolerance
        // unreachable: anything inside `[now - drift, now]` passed the
        // tolerance check and was then rejected by that second check with the
        // identical `Expired` error. A buyer whose clock runs behind the
        // server would have every authorization refused at the boundary.
        //
        // Remaining validity is a separate, stricter gate below: it uses a
        // saturating subtraction so an authorization inside the drift window
        // reports 0 remaining and is accepted only when the configured
        // minimum is also 0.
        let remaining = valid_before.saturating_sub(now_secs);
        if remaining < self.min_remaining_validity_seconds {
            return Err(ExpirationError::InsufficientRemainingValidity {
                remaining,
                min_required: self.min_remaining_validity_seconds,
            });
        }

        Ok(())
    }

    /// Validates against the current system time.
    pub fn validate_now(&self, valid_after: u64, valid_before: u64) -> Result<(), ExpirationError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.validate(valid_after, valid_before, now)
    }
}

/// What [`ExpirationGuardConfig::validate`] should accept, written in `u128` so
/// that nothing saturates or wraps. Shared by the unit test and the Kani proof.
#[cfg(any(test, kani))]
fn accepts(config: ExpirationGuardConfig, after: u64, before: u64, now: u64) -> bool {
    let (after, before, now) = (u128::from(after), u128::from(before), u128::from(now));
    let drift = u128::from(config.max_drift_seconds);
    let min = u128::from(config.min_remaining_validity_seconds);
    after <= before
        && after <= now + drift
        && before + drift >= now
        && (min == 0 || before >= now + min)
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// For every `u64` input: no panic, and acceptance matches the specification.
    #[kani::proof]
    fn validate_matches_the_specification() {
        let config = ExpirationGuardConfig::new(kani::any(), kani::any());
        let (after, before, now) = (kani::any(), kani::any(), kani::any());
        assert_eq!(
            config.validate(after, before, now).is_ok(),
            accepts(config, after, before, now)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_authorization_window() {
        let guard = ExpirationGuardConfig::default();
        let now = 1_700_000_000;
        let valid_after = now - 100;
        let valid_before = now + 3600;
        assert!(guard.validate(valid_after, valid_before, now).is_ok());
    }

    #[test]
    fn rejects_inverted_window() {
        let guard = ExpirationGuardConfig::default();
        let res = guard.validate(2000, 1000, 1500);
        assert_eq!(
            res,
            Err(ExpirationError::InvertedWindow {
                valid_after: 2000,
                valid_before: 1000,
            })
        );
    }

    #[test]
    fn rejects_expired_authorization() {
        let guard = ExpirationGuardConfig::default();
        let now = 10_000;
        let valid_after = 1000;
        let valid_before = 5000;
        let res = guard.validate(valid_after, valid_before, now);
        assert_eq!(
            res,
            Err(ExpirationError::Expired {
                valid_before: 5000,
                now: 10_000,
            })
        );
    }

    #[test]
    fn rejects_premature_authorization() {
        let guard = ExpirationGuardConfig::default();
        let now = 1000;
        let valid_after = 1200; // 200s in future > 30s drift
        let valid_before = 5000;
        let res = guard.validate(valid_after, valid_before, now);
        assert_eq!(
            res,
            Err(ExpirationError::NotYetValid {
                valid_after: 1200,
                now: 1000,
            })
        );
    }

    #[test]
    fn rejects_insufficient_remaining_validity() {
        let guard = ExpirationGuardConfig::new(10, 5);
        let now = 1000;
        let valid_after = 500;
        let valid_before = 1003; // only 3s remaining < 5s min
        let res = guard.validate(valid_after, valid_before, now);
        assert_eq!(
            res,
            Err(ExpirationError::InsufficientRemainingValidity {
                remaining: 3,
                min_required: 5,
            })
        );
    }

    /// A buyer whose clock is 20s behind the server signs an authorization with
    /// `validBefore = buyer_now + 40`. On the server, `validBefore` is 20s in
    /// the past — inside the 30s drift tolerance, so this is exactly the case
    /// `max_drift_seconds` exists to accept. With no minimum-remaining
    /// requirement, the drift-aware expiry check accepts it.
    #[test]
    fn accepts_an_authorization_inside_the_expiry_drift_window() {
        let guard = ExpirationGuardConfig::new(30, 0);
        let now = 10_000;
        // validBefore is 20s before server now, within the 30s tolerance.
        assert_eq!(guard.validate(now - 100, now - 20, now), Ok(()));
    }

    /// The same drift window must still fail once the configured minimum
    /// remaining validity is non-zero: remaining is 0 after saturating, which
    /// is below the 5s floor. This is the independent settlement-safety gate,
    /// not the drift check.
    #[test]
    fn drift_window_still_respects_minimum_remaining_validity() {
        let guard = ExpirationGuardConfig::new(30, 5);
        let now = 10_000;
        assert_eq!(
            guard.validate(now - 100, now - 20, now),
            Err(ExpirationError::InsufficientRemainingValidity {
                remaining: 0,
                min_required: 5,
            })
        );
    }

    #[test]
    fn not_yet_valid_boundary_is_inclusive_of_the_drift_allowance() {
        let guard = ExpirationGuardConfig::new(30, 0);
        let now = 1_000;
        assert!(guard.validate(now + 30, now + 3600, now).is_ok());
        assert_eq!(
            guard.validate(now + 31, now + 3600, now),
            Err(ExpirationError::NotYetValid {
                valid_after: now + 31,
                now,
            })
        );
    }

    #[test]
    fn minimum_remaining_validity_boundary_is_inclusive() {
        let guard = ExpirationGuardConfig::new(30, 5);
        let now = 1_000;
        assert!(guard.validate(0, now + 5, now).is_ok());
        assert_eq!(
            guard.validate(0, now + 4, now),
            Err(ExpirationError::InsufficientRemainingValidity {
                remaining: 4,
                min_required: 5,
            })
        );
    }

    /// Pin the production default: with the shipped `min_remaining = 5`, an
    /// authorization in the drift window is still refused. The drift-aware
    /// expiry check passes, but the independent settlement-safety gate rejects
    /// the authorization because no validity remains according to server time.
    #[test]
    fn default_config_still_rejects_inside_the_drift_window() {
        let guard = ExpirationGuardConfig::default();
        let now = 10_000;
        assert_eq!(
            guard.validate(now - 100, now - 20, now),
            Err(ExpirationError::InsufficientRemainingValidity {
                remaining: 0,
                min_required: 5,
            })
        );
    }

    /// Beyond the drift tolerance the authorization is expired regardless of
    /// the minimum-remaining setting.
    #[test]
    fn rejects_authorization_past_the_expiry_drift_window() {
        let guard = ExpirationGuardConfig::new(30, 0);
        let now = 10_000;
        assert_eq!(
            guard.validate(now - 100, now - 31, now),
            Err(ExpirationError::Expired {
                valid_before: now - 31,
                now,
            })
        );
    }

    #[test]
    fn valid_before_equal_to_now_is_accepted_only_without_a_minimum() {
        let now = 1_000;
        assert!(ExpirationGuardConfig::new(30, 0)
            .validate(0, now, now)
            .is_ok());
        assert_eq!(
            ExpirationGuardConfig::new(30, 1).validate(0, now, now),
            Err(ExpirationError::InsufficientRemainingValidity {
                remaining: 0,
                min_required: 1,
            })
        );
    }

    #[test]
    fn extreme_timestamps_do_not_overflow() {
        let guard = ExpirationGuardConfig::new(u64::MAX, u64::MAX);
        assert!(guard.validate(u64::MAX, u64::MAX, u64::MAX).is_err());

        let guard = ExpirationGuardConfig::new(30, 0);
        assert!(guard.validate(0, u64::MAX, 0).is_ok());
        assert!(guard.validate(0, 0, u64::MAX).is_err());
    }

    // ---- randomized tests ---------------------------------------------------

    use crate::test_util::Rng;

    /// Reference verdict in 128-bit arithmetic, where nothing can saturate or
    /// overflow, with the documented order of checks.
    fn reference(
        config: ExpirationGuardConfig,
        valid_after: u64,
        valid_before: u64,
        now: u64,
    ) -> Result<(), ExpirationError> {
        let (after, before, now_w) = (
            i128::from(valid_after),
            i128::from(valid_before),
            i128::from(now),
        );
        let drift = i128::from(config.max_drift_seconds);
        if after > before {
            return Err(ExpirationError::InvertedWindow {
                valid_after,
                valid_before,
            });
        }
        if after > now_w + drift {
            return Err(ExpirationError::NotYetValid { valid_after, now });
        }
        if before < now_w - drift {
            return Err(ExpirationError::Expired { valid_before, now });
        }
        let remaining = (before - now_w).max(0);
        if remaining < i128::from(config.min_remaining_validity_seconds) {
            return Err(ExpirationError::InsufficientRemainingValidity {
                remaining: remaining as u64,
                min_required: config.min_remaining_validity_seconds,
            });
        }
        Ok(())
    }

    fn interesting(rng: &mut Rng, now: u64) -> u64 {
        match rng.below(8) {
            0 => 0,
            1 => 1,
            2 => u64::MAX,
            3 => u64::MAX - rng.below(100),
            4 => now.saturating_add(rng.below(200)).saturating_sub(100),
            5 => now,
            6 => rng.next_u64(),
            _ => rng.below(4_000_000_000),
        }
    }

    #[test]
    fn validation_matches_a_128_bit_reference_including_extreme_values() {
        let mut rng = Rng::new(0xE791);
        let mut verdicts = std::collections::BTreeMap::<String, u32>::new();
        for round in 0..200_000 {
            let now = interesting(&mut rng, 1_700_000_000);
            let config = ExpirationGuardConfig::new(
                [0, 1, 30, 3600, u64::MAX][rng.index(5)],
                [0, 1, 5, 3600, u64::MAX][rng.index(5)],
            );
            let valid_after = interesting(&mut rng, now);
            let valid_before = interesting(&mut rng, now);
            let got = config.validate(valid_after, valid_before, now);
            let expected = reference(config, valid_after, valid_before, now);
            assert_eq!(
                got, expected,
                "round {round}: {config:?} after={valid_after} before={valid_before} now={now}"
            );
            let label = match &got {
                Ok(()) => "ok".to_owned(),
                Err(error) => format!("{error:?}")
                    .split(|c: char| !c.is_alphanumeric())
                    .next()
                    .unwrap()
                    .to_owned(),
            };
            *verdicts.entry(label).or_default() += 1;
        }
        // The generator must reach every outcome, or the comparison proves little.
        for outcome in [
            "ok",
            "InvertedWindow",
            "NotYetValid",
            "Expired",
            "InsufficientRemainingValidity",
        ] {
            assert!(
                verdicts.get(outcome).copied().unwrap_or(0) > 100,
                "{outcome} rarely hit: {verdicts:?}"
            );
        }
    }

    /// Time can only help a window that has already started: moving `now`
    /// forward never turns "expired" back into "valid", and moving it back never
    /// turns "not yet valid" into "valid".
    #[test]
    fn validity_is_monotonic_in_time() {
        let mut rng = Rng::new(0x71BE);
        for _ in 0..50_000 {
            let config = ExpirationGuardConfig::new(rng.below(100), rng.below(20));
            let valid_after = rng.below(10_000);
            let valid_before = valid_after + rng.below(10_000);
            let now = rng.below(30_000);
            let later = now + 1 + rng.below(100);
            if matches!(
                config.validate(valid_after, valid_before, now),
                Err(ExpirationError::Expired { .. })
            ) {
                assert!(config.validate(valid_after, valid_before, later).is_err());
            }
            if matches!(
                config.validate(valid_after, valid_before, later),
                Err(ExpirationError::NotYetValid { .. })
            ) {
                assert!(config.validate(valid_after, valid_before, now).is_err());
            }
        }
    }

    #[test]
    fn every_combination_of_boundary_values_matches_the_specification() {
        const M: u64 = u64::MAX;
        let values = [
            0,
            1,
            4,
            5,
            6,
            29,
            30,
            31,
            1_000,
            M - 31,
            M - 30,
            M - 5,
            M - 1,
            M,
        ];
        for drift in values {
            for min in values {
                let config = ExpirationGuardConfig::new(drift, min);
                for after in values {
                    for before in values {
                        for now in values {
                            assert_eq!(
                                config.validate(after, before, now).is_ok(),
                                accepts(config, after, before, now),
                                "{config:?} {after} {before} {now}"
                            );
                        }
                    }
                }
            }
        }
    }
}
