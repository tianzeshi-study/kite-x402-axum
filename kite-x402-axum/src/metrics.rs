//! In-memory atomic telemetry and performance metrics collector for x402 payments.
//!
//! Tracks request volumes, 402 challenge issuances, signature verification results,
//! settlement outcomes, and settlement latency without locks on the fast path.

use serde::{Deserialize, Serialize};
use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

/// High-performance thread-safe collector for x402 payment lifecycle events.
#[derive(Debug, Default)]
pub struct PaymentMetrics {
    requests_total: AtomicU64,
    challenges_total: AtomicU64,
    verifications_success: AtomicU64,
    verifications_failed: AtomicU64,
    settlements_success: AtomicU64,
    settlements_failed: AtomicU64,
    total_settlement_latency_ms: AtomicU64,
    aggregate: Option<Arc<Self>>,
}

/// Point-in-time snapshot of x402 payment statistics, serializable to JSON.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PaymentMetricsSnapshot {
    /// Total requests seen by the middleware.
    pub requests_total: u64,
    /// Total `402 Payment Required` challenges issued.
    pub challenges_total: u64,
    /// Payments successfully verified.
    pub verifications_success: u64,
    /// Payments that failed verification.
    pub verifications_failed: u64,
    /// Payments successfully settled.
    pub settlements_success: u64,
    /// Settlement attempts that failed.
    pub settlements_failed: u64,
    /// Cumulative settlement latency in milliseconds.
    pub total_settlement_latency_ms: u64,
    /// Mean settlement latency in milliseconds.
    pub avg_settlement_latency_ms: f64,
    /// Fraction of settlements that succeeded, in `0.0..=1.0`.
    pub settlement_success_rate: f64,
}

impl PaymentMetricsSnapshot {
    /// Renders the snapshot in the Prometheus text exposition format
    /// (version 0.0.4), ready to serve with the content type
    /// [`PROMETHEUS_CONTENT_TYPE`].
    ///
    /// Everything is exposed as a monotonic counter, so rates and averages
    /// are computed by the monitoring system (for example mean settlement
    /// latency is `rate(..._sum) / rate(..._count)`); the precomputed
    /// averages in the JSON snapshot are deliberately not repeated.
    #[must_use]
    pub fn to_prometheus(&self) -> String {
        let mut out = String::new();
        prometheus_family(
            &mut out,
            "kite_x402_requests_total",
            "Requests seen by the payment middleware.",
            &[("", self.requests_total)],
        );
        prometheus_family(
            &mut out,
            "kite_x402_challenges_total",
            "402 Payment Required challenges issued.",
            &[("", self.challenges_total)],
        );
        prometheus_family(
            &mut out,
            "kite_x402_verifications_total",
            "Payment verifications by result.",
            &[
                ("result=\"success\"", self.verifications_success),
                ("result=\"failed\"", self.verifications_failed),
            ],
        );
        prometheus_family(
            &mut out,
            "kite_x402_settlements_total",
            "Settlement attempts by result.",
            &[
                ("result=\"success\"", self.settlements_success),
                ("result=\"failed\"", self.settlements_failed),
            ],
        );
        prometheus_family(
            &mut out,
            "kite_x402_settlement_latency_milliseconds_sum",
            "Cumulative settlement latency in milliseconds.",
            &[("", self.total_settlement_latency_ms)],
        );
        prometheus_family(
            &mut out,
            "kite_x402_settlement_latency_milliseconds_count",
            "Settlement attempts contributing to the latency sum.",
            &[("", self.settlements_success + self.settlements_failed)],
        );
        out
    }
}

/// `Content-Type` for [`PaymentMetricsSnapshot::to_prometheus`] output.
pub const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Appends one counter family: `# HELP`, `# TYPE`, then one sample per
/// `(labels, value)` pair (`labels` is the inside of the braces, or empty).
fn prometheus_family(out: &mut String, name: &str, help: &str, samples: &[(&str, u64)]) {
    use std::fmt::Write as _;
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} counter");
    for (labels, value) in samples {
        if labels.is_empty() {
            let _ = writeln!(out, "{name} {value}");
        } else {
            let _ = writeln!(out, "{name}{{{labels}}} {value}");
        }
    }
}

impl PaymentMetrics {
    /// Creates a new metrics collector with zeroed counters.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an independent collector that also forwards payment events to an aggregate.
    /// Reading or resetting this collector only affects its local counters.
    #[must_use]
    pub fn with_aggregate(aggregate: Arc<Self>) -> Self {
        Self {
            aggregate: Some(aggregate),
            ..Self::default()
        }
    }

    /// Records an incoming request to an x402-protected route.
    pub fn record_request(&self) {
        self.requests_total.fetch_add(1, Ordering::Relaxed);
        if let Some(aggregate) = &self.aggregate {
            aggregate.record_request();
        }
    }

    /// Records a 402 challenge response sent to a client.
    pub fn record_challenge(&self) {
        self.challenges_total.fetch_add(1, Ordering::Relaxed);
        if let Some(aggregate) = &self.aggregate {
            aggregate.record_challenge();
        }
    }

    /// Records facilitator signature verification outcome.
    pub fn record_verification(&self, success: bool) {
        if success {
            self.verifications_success.fetch_add(1, Ordering::Relaxed);
        } else {
            self.verifications_failed.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(aggregate) = &self.aggregate {
            aggregate.record_verification(success);
        }
    }

    /// Records facilitator settlement outcome and execution latency.
    pub fn record_settlement(&self, success: bool, latency: Duration) {
        if success {
            self.settlements_success.fetch_add(1, Ordering::Relaxed);
        } else {
            self.settlements_failed.fetch_add(1, Ordering::Relaxed);
        }
        self.total_settlement_latency_ms
            .fetch_add(latency.as_millis() as u64, Ordering::Relaxed);
        if let Some(aggregate) = &self.aggregate {
            aggregate.record_settlement(success, latency);
        }
    }

    /// Captures a point-in-time snapshot with calculated rates.
    pub fn snapshot(&self) -> PaymentMetricsSnapshot {
        let requests_total = self.requests_total.load(Ordering::Relaxed);
        let challenges_total = self.challenges_total.load(Ordering::Relaxed);
        let verifications_success = self.verifications_success.load(Ordering::Relaxed);
        let verifications_failed = self.verifications_failed.load(Ordering::Relaxed);
        let settlements_success = self.settlements_success.load(Ordering::Relaxed);
        let settlements_failed = self.settlements_failed.load(Ordering::Relaxed);
        let total_settlement_latency_ms = self.total_settlement_latency_ms.load(Ordering::Relaxed);

        let total_settlements = settlements_success + settlements_failed;
        let avg_settlement_latency_ms = if total_settlements > 0 {
            total_settlement_latency_ms as f64 / total_settlements as f64
        } else {
            0.0
        };

        let settlement_success_rate = if total_settlements > 0 {
            settlements_success as f64 / total_settlements as f64
        } else {
            1.0
        };

        PaymentMetricsSnapshot {
            requests_total,
            challenges_total,
            verifications_success,
            verifications_failed,
            settlements_success,
            settlements_failed,
            total_settlement_latency_ms,
            avg_settlement_latency_ms,
            settlement_success_rate,
        }
    }

    /// Resets all counters to zero.
    pub fn reset(&self) {
        self.requests_total.store(0, Ordering::Relaxed);
        self.challenges_total.store(0, Ordering::Relaxed);
        self.verifications_success.store(0, Ordering::Relaxed);
        self.verifications_failed.store(0, Ordering::Relaxed);
        self.settlements_success.store(0, Ordering::Relaxed);
        self.settlements_failed.store(0, Ordering::Relaxed);
        self.total_settlement_latency_ms.store(0, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metrics_initial_state() {
        let metrics = PaymentMetrics::new();
        let snap = metrics.snapshot();
        assert_eq!(snap.requests_total, 0);
        assert_eq!(snap.challenges_total, 0);
        assert_eq!(snap.settlements_success, 0);
        assert_eq!(snap.settlements_failed, 0);
        assert_eq!(snap.avg_settlement_latency_ms, 0.0);
        assert_eq!(snap.settlement_success_rate, 1.0);
    }

    #[test]
    fn metrics_record_and_snapshot() {
        let metrics = PaymentMetrics::new();
        metrics.record_request();
        metrics.record_challenge();
        metrics.record_verification(true);
        metrics.record_settlement(true, Duration::from_millis(50));
        metrics.record_settlement(false, Duration::from_millis(150));

        let snap = metrics.snapshot();
        assert_eq!(snap.requests_total, 1);
        assert_eq!(snap.challenges_total, 1);
        assert_eq!(snap.verifications_success, 1);
        assert_eq!(snap.settlements_success, 1);
        assert_eq!(snap.settlements_failed, 1);
        assert_eq!(snap.total_settlement_latency_ms, 200);
        assert_eq!(snap.avg_settlement_latency_ms, 100.0);
        assert_eq!(snap.settlement_success_rate, 0.5);
    }

    #[test]
    fn metrics_reset() {
        let metrics = PaymentMetrics::new();
        metrics.record_request();
        metrics.record_settlement(true, Duration::from_millis(100));
        assert_eq!(metrics.snapshot().requests_total, 1);

        metrics.reset();
        let snap = metrics.snapshot();
        assert_eq!(snap.requests_total, 0);
        assert_eq!(snap.settlements_success, 0);
        assert_eq!(snap.total_settlement_latency_ms, 0);
    }

    #[test]
    fn prometheus_output_is_well_formed_and_matches_the_snapshot() {
        let metrics = PaymentMetrics::new();
        metrics.record_request();
        metrics.record_request();
        metrics.record_challenge();
        metrics.record_verification(true);
        metrics.record_verification(false);
        metrics.record_settlement(true, Duration::from_millis(40));
        metrics.record_settlement(false, Duration::from_millis(60));
        let text = metrics.snapshot().to_prometheus();

        assert!(text.ends_with('\n'));
        assert!(text.contains("kite_x402_requests_total 2\n"));
        assert!(text.contains("kite_x402_challenges_total 1\n"));
        assert!(text.contains("kite_x402_verifications_total{result=\"success\"} 1\n"));
        assert!(text.contains("kite_x402_verifications_total{result=\"failed\"} 1\n"));
        assert!(text.contains("kite_x402_settlements_total{result=\"success\"} 1\n"));
        assert!(text.contains("kite_x402_settlements_total{result=\"failed\"} 1\n"));
        assert!(text.contains("kite_x402_settlement_latency_milliseconds_sum 100\n"));
        assert!(text.contains("kite_x402_settlement_latency_milliseconds_count 2\n"));
    }

    #[test]
    fn prometheus_output_has_one_help_and_type_per_family_before_its_samples() {
        let text = PaymentMetrics::new().snapshot().to_prometheus();
        let mut seen_type = std::collections::HashSet::new();
        let mut current = String::new();
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("# HELP ") {
                current = rest.split(' ').next().unwrap().to_owned();
            } else if let Some(rest) = line.strip_prefix("# TYPE ") {
                let (name, kind) = rest.split_once(' ').unwrap();
                assert_eq!(name, current, "TYPE must follow its HELP");
                assert_eq!(kind, "counter");
                assert!(seen_type.insert(name.to_owned()), "duplicate family {name}");
            } else {
                let name = line.split(['{', ' ']).next().unwrap();
                assert_eq!(name, current, "sample outside its family: {line}");
                let value = line.rsplit(' ').next().unwrap();
                assert!(value.parse::<u64>().is_ok(), "bad value in {line}");
            }
        }
        assert_eq!(seen_type.len(), 6);
    }

    #[test]
    fn prometheus_zero_state_exports_zeroes_not_nothing() {
        let text = PaymentMetrics::new().snapshot().to_prometheus();
        assert!(text.contains("kite_x402_requests_total 0\n"));
        assert!(text.contains("kite_x402_settlements_total{result=\"failed\"} 0\n"));
    }

    #[test]
    fn concurrent_recording_loses_nothing_and_reaches_the_aggregate() {
        let aggregate = Arc::new(PaymentMetrics::new());
        let routes: Vec<_> = (0..4)
            .map(|_| PaymentMetrics::with_aggregate(Arc::clone(&aggregate)))
            .collect();
        std::thread::scope(|scope| {
            for route in &routes {
                scope.spawn(move || {
                    for i in 0..1000 {
                        route.record_request();
                        route.record_challenge();
                        route.record_verification(i % 2 == 0);
                        route.record_settlement(i % 4 == 0, Duration::from_millis(3));
                    }
                });
            }
        });
        for (snapshot, scale) in routes
            .iter()
            .map(|r| (r.snapshot(), 1))
            .chain([(aggregate.snapshot(), 4)])
        {
            assert_eq!(snapshot.requests_total, 1000 * scale);
            assert_eq!(snapshot.challenges_total, 1000 * scale);
            assert_eq!(snapshot.verifications_success, 500 * scale);
            assert_eq!(snapshot.verifications_failed, 500 * scale);
            assert_eq!(snapshot.settlements_success, 250 * scale);
            assert_eq!(snapshot.settlements_failed, 750 * scale);
            assert_eq!(snapshot.total_settlement_latency_ms, 3000 * scale);
        }
    }
}
