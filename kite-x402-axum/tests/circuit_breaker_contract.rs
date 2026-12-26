//! Regression coverage of the public facilitator circuit-breaker contract.

use kite_x402_axum::{
    CircuitBreaker, CircuitBreakerConfig, CircuitBreakerError, CircuitBreakerSnapshot, CircuitState,
};
use std::time::Duration;

fn breaker(failures: u32, cooldown: Duration, successes: u32) -> CircuitBreaker {
    CircuitBreaker::with_config(CircuitBreakerConfig {
        failure_threshold: failures,
        recovery_timeout: cooldown,
        half_open_success_threshold: successes,
    })
}

fn expect_snapshot(
    breaker: &CircuitBreaker,
    state: CircuitState,
    failures: u32,
    successes: u32,
    rejected: u64,
    trips: u64,
) {
    assert_eq!(
        breaker.snapshot(),
        CircuitBreakerSnapshot {
            state,
            consecutive_failures: failures,
            consecutive_successes: successes,
            total_rejected: rejected,
            total_trips: trips,
        }
    );
}

#[test]
fn only_consecutive_failures_reach_the_configured_threshold() {
    for threshold in [1, 2, 5] {
        let breaker = breaker(threshold, Duration::from_secs(3600), 2);
        expect_snapshot(&breaker, CircuitState::Closed, 0, 0, 0, 0);
        for failures in 1..threshold {
            assert_eq!(breaker.can_execute(), Ok(()));
            breaker.record_failure();
            expect_snapshot(&breaker, CircuitState::Closed, failures, 0, 0, 0);
        }

        // 成功会中断失败序列；下一次触发必须重新累计完整阈值。
        breaker.record_success();
        expect_snapshot(&breaker, CircuitState::Closed, 0, 0, 0, 0);
        for failures in 1..=threshold {
            assert_eq!(breaker.can_execute(), Ok(()));
            breaker.record_failure();
            let (state, trips) = if failures == threshold {
                (CircuitState::Open, 1)
            } else {
                (CircuitState::Closed, 0)
            };
            expect_snapshot(&breaker, state, failures, 0, 0, trips);
        }
    }
}

#[test]
fn open_admissions_count_rejections_without_observer_side_effects() {
    let breaker = breaker(1, Duration::from_secs(3600), 2);
    breaker.record_failure();

    for rejected in 1..=8 {
        // 读取状态或指标不等于拒绝一次调用，不能污染运维计数。
        assert_eq!(breaker.state(), CircuitState::Open);
        expect_snapshot(&breaker, CircuitState::Open, 1, 0, rejected - 1, 1);
        match breaker.can_execute() {
            Err(CircuitBreakerError::CircuitOpen { retry_after_secs }) => {
                assert!((1..=3600).contains(&retry_after_secs));
            }
            Ok(()) => panic!("an open breaker admitted a request during cooldown"),
        }
        expect_snapshot(&breaker, CircuitState::Open, 1, 0, rejected, 1);
        assert_eq!(breaker.snapshot(), breaker.snapshot());
    }
}

#[test]
fn half_open_recovery_requires_a_fresh_consecutive_success_sequence() {
    for threshold in [1, 2, 3] {
        // 零冷却只消除等待；仍然通过公开接口驱动真实状态转换。
        let breaker = breaker(2, Duration::ZERO, threshold);
        breaker.record_failure();
        breaker.record_failure();
        expect_snapshot(&breaker, CircuitState::HalfOpen, 2, 0, 0, 1);
        for successes in 1..threshold {
            assert_eq!(breaker.can_execute(), Ok(()));
            breaker.record_success();
            expect_snapshot(&breaker, CircuitState::HalfOpen, 0, successes, 0, 1);
        }

        // 探测失败会重新打开熔断器，上一轮的成功不能带入下一轮。
        breaker.record_failure();
        let failures = if threshold == 1 { 3 } else { 1 };
        expect_snapshot(&breaker, CircuitState::HalfOpen, failures, 0, 0, 2);
        for successes in 1..=threshold {
            assert_eq!(breaker.can_execute(), Ok(()));
            breaker.record_success();
            let (state, retained_successes) = if successes == threshold {
                (CircuitState::Closed, 0)
            } else {
                (CircuitState::HalfOpen, successes)
            };
            expect_snapshot(&breaker, state, 0, retained_successes, 0, 2);
        }

        // 恢复后仍使用原失败阈值，累计 trip 指标不能被恢复清零。
        breaker.record_failure();
        expect_snapshot(&breaker, CircuitState::Closed, 1, 0, 0, 2);
        breaker.record_failure();
        expect_snapshot(&breaker, CircuitState::HalfOpen, 2, 0, 0, 3);
    }
}

#[test]
fn clones_share_state_but_separate_breakers_remain_independent() {
    let original = breaker(2, Duration::ZERO, 2);
    let clone = original.clone();
    let independent = breaker(2, Duration::ZERO, 2);

    original.record_failure();
    expect_snapshot(&clone, CircuitState::Closed, 1, 0, 0, 0);
    clone.record_failure();
    expect_snapshot(&original, CircuitState::HalfOpen, 2, 0, 0, 1);
    original.record_success();
    expect_snapshot(&clone, CircuitState::HalfOpen, 0, 1, 0, 1);
    clone.record_success();
    expect_snapshot(&original, CircuitState::Closed, 0, 0, 0, 1);
    expect_snapshot(&independent, CircuitState::Closed, 0, 0, 0, 0);
}

#[test]
fn concurrent_failure_reports_preserve_counts_and_trip_only_once() {
    const WORKERS: u32 = 8;
    const FAILURES_PER_WORKER: u32 = 128;
    let breaker = breaker(17, Duration::from_secs(3600), 2);

    // 克隆给不同调用方并发报告失败；不要求某个线程先到达阈值。
    std::thread::scope(|scope| {
        for _ in 0..WORKERS {
            let shared = breaker.clone();
            scope.spawn(move || {
                for _ in 0..FAILURES_PER_WORKER {
                    shared.record_failure();
                }
            });
        }
    });
    expect_snapshot(
        &breaker,
        CircuitState::Open,
        WORKERS * FAILURES_PER_WORKER,
        0,
        0,
        1,
    );
}
