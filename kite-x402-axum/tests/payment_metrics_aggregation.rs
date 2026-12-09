//! 验证公开指标聚合的转发、局部复位和线程结束后的精确计数。

use std::{
    sync::{Arc, Barrier},
    thread,
    time::Duration,
};

use kite_x402_axum::{PaymentMetrics, PaymentMetricsSnapshot};

#[derive(Clone, Copy)]
enum Event {
    Request,
    Challenge,
    Verification(bool),
    Settlement(bool, u64),
}

fn record(metrics: &PaymentMetrics, events: &[Event]) {
    for event in events {
        match *event {
            Event::Request => metrics.record_request(),
            Event::Challenge => metrics.record_challenge(),
            Event::Verification(success) => metrics.record_verification(success),
            Event::Settlement(success, milliseconds) => {
                metrics.record_settlement(success, Duration::from_millis(milliseconds));
            }
        }
    }
}

// 从调用事件日志独立计算期望值；不读取私有原子计数器或递归调用生产聚合逻辑。
fn expected(events: &[Event]) -> PaymentMetricsSnapshot {
    let count = |predicate: fn(Event) -> bool| {
        events
            .iter()
            .copied()
            .filter(|event| predicate(*event))
            .count() as u64
    };
    let successes = count(|event| matches!(event, Event::Settlement(true, _)));
    let failures = count(|event| matches!(event, Event::Settlement(false, _)));
    let total = successes + failures;
    let milliseconds = events
        .iter()
        .filter_map(|event| match event {
            Event::Settlement(_, milliseconds) => Some(*milliseconds),
            _ => None,
        })
        .sum::<u64>();
    PaymentMetricsSnapshot {
        requests_total: count(|event| matches!(event, Event::Request)),
        challenges_total: count(|event| matches!(event, Event::Challenge)),
        verifications_success: count(|event| matches!(event, Event::Verification(true))),
        verifications_failed: count(|event| matches!(event, Event::Verification(false))),
        settlements_success: successes,
        settlements_failed: failures,
        total_settlement_latency_ms: milliseconds,
        avg_settlement_latency_ms: if total == 0 {
            0.0
        } else {
            milliseconds as f64 / total as f64
        },
        settlement_success_rate: if total == 0 {
            1.0
        } else {
            successes as f64 / total as f64
        },
    }
}

#[test]
fn aggregate_siblings_and_direct_events_keep_independent_local_totals() {
    let root = Arc::new(PaymentMetrics::new());
    let first = PaymentMetrics::with_aggregate(Arc::clone(&root));
    let second = PaymentMetrics::with_aggregate(Arc::clone(&root));
    let first_events = [
        Event::Request,
        Event::Challenge,
        Event::Verification(true),
        Event::Settlement(true, 25),
        Event::Verification(false),
    ];
    let second_events = [
        Event::Request,
        Event::Request,
        Event::Challenge,
        Event::Verification(false),
        Event::Settlement(false, 75),
        Event::Settlement(true, 20),
    ];
    let direct = [
        Event::Request,
        Event::Verification(true),
        Event::Settlement(false, 5),
    ];
    record(&first, &first_events);
    record(&second, &second_events);
    record(&root, &direct);
    assert_eq!(first.snapshot(), expected(&first_events));
    assert_eq!(second.snapshot(), expected(&second_events));
    assert_eq!(
        root.snapshot(),
        expected(&[&first_events[..], &second_events[..], &direct[..]].concat())
    );
}

#[test]
fn aggregate_local_reset_preserves_parent_peer_and_future_forwarding() {
    let root = Arc::new(PaymentMetrics::new());
    let local = PaymentMetrics::with_aggregate(Arc::clone(&root));
    let peer = PaymentMetrics::with_aggregate(Arc::clone(&root));
    let before = [
        Event::Request,
        Event::Verification(false),
        Event::Settlement(false, 40),
    ];
    let peer_events = [
        Event::Challenge,
        Event::Verification(true),
        Event::Settlement(true, 10),
    ];
    record(&local, &before);
    record(&peer, &peer_events);
    let saved = local.snapshot();
    local.reset();
    assert_eq!(local.snapshot(), expected(&[]));
    assert_eq!(saved, expected(&before));
    assert_eq!(peer.snapshot(), expected(&peer_events));
    assert_eq!(
        root.snapshot(),
        expected(&[&before[..], &peer_events[..]].concat())
    );
    let after = [
        Event::Request,
        Event::Challenge,
        Event::Verification(true),
        Event::Settlement(true, 30),
    ];
    record(&local, &after);
    assert_eq!(local.snapshot(), expected(&after));
    assert_eq!(
        root.snapshot(),
        expected(&[&before[..], &peer_events[..], &after[..]].concat())
    );
}

#[test]
fn aggregate_parent_reset_does_not_reset_or_replay_child_history() {
    let root = Arc::new(PaymentMetrics::new());
    let child = PaymentMetrics::with_aggregate(Arc::clone(&root));
    let old = [
        Event::Request,
        Event::Verification(true),
        Event::Settlement(true, 80),
    ];
    record(&child, &old);
    root.reset();
    assert_eq!(root.snapshot(), expected(&[]));
    // 读取已有子快照不能把父节点已复位的历史重新灌回。
    for _ in 0..3 {
        assert_eq!(child.snapshot(), expected(&old));
        assert_eq!(root.snapshot(), expected(&[]));
    }
    let later = [
        Event::Request,
        Event::Verification(false),
        Event::Settlement(false, 20),
    ];
    record(&child, &later);
    let direct = [Event::Challenge, Event::Settlement(true, 10)];
    record(&root, &direct);
    assert_eq!(
        root.snapshot(),
        expected(&[&later[..], &direct[..]].concat())
    );
    assert_eq!(child.snapshot(), expected(&[&old[..], &later[..]].concat()));
}

#[test]
fn aggregate_nested_collectors_forward_each_event_once_at_each_level() {
    let root = Arc::new(PaymentMetrics::new());
    let region = Arc::new(PaymentMetrics::with_aggregate(Arc::clone(&root)));
    let group = Arc::new(PaymentMetrics::with_aggregate(Arc::clone(&region)));
    let leaf = PaymentMetrics::with_aggregate(Arc::clone(&group));
    let a = [
        Event::Request,
        Event::Challenge,
        Event::Verification(false),
        Event::Settlement(false, 11),
    ];
    let b = [
        Event::Request,
        Event::Verification(true),
        Event::Settlement(true, 23),
    ];
    let d = [
        Event::Challenge,
        Event::Verification(false),
        Event::Settlement(true, 7),
    ];
    let e = [Event::Request, Event::Settlement(false, 3)];
    record(&leaf, &a);
    record(&group, &b);
    record(&region, &d);
    record(&root, &e);
    assert_eq!(leaf.snapshot(), expected(&a));
    assert_eq!(group.snapshot(), expected(&[&a[..], &b[..]].concat()));
    assert_eq!(
        region.snapshot(),
        expected(&[&a[..], &b[..], &d[..]].concat())
    );
    assert_eq!(
        root.snapshot(),
        expected(&[&a[..], &b[..], &d[..], &e[..]].concat())
    );
}

#[test]
fn aggregate_concurrent_writers_keep_exact_joined_totals_and_route_isolation() {
    let root = Arc::new(PaymentMetrics::new());
    let group = Arc::new(PaymentMetrics::with_aggregate(Arc::clone(&root)));
    let routes: Vec<_> = (0..4)
        .map(|_| Arc::new(PaymentMetrics::with_aggregate(Arc::clone(&group))))
        .collect();
    let barrier = Arc::new(Barrier::new(9));
    let workers: Vec<_> = (0..8)
        .map(|worker| {
            let route_id = worker % routes.len();
            let route = Arc::clone(&routes[route_id]);
            let ready = Arc::clone(&barrier);
            thread::spawn(move || {
                let mut journal = Vec::new();
                for step in 0..256_u64 {
                    journal.push(Event::Request);
                    if step % 3 == 0 {
                        journal.push(Event::Challenge);
                    }
                    journal.push(Event::Verification(
                        (step + worker as u64).is_multiple_of(2),
                    ));
                    journal.push(Event::Settlement(
                        !(step + worker as u64).is_multiple_of(4),
                        step % 13 + worker as u64 + 1,
                    ));
                }
                ready.wait();
                record(&route, &journal);
                (route_id, journal)
            })
        })
        .collect();
    barrier.wait();
    let mut by_route = vec![Vec::new(); routes.len()];
    for worker in workers {
        let (route, journal) = worker.join().expect("metrics writer must complete");
        by_route[route].extend(journal);
    }
    // 只在全部写线程结束后断言精确总数；不声称并发中的多字段快照原子一致。
    for (route, journal) in routes.iter().zip(&by_route) {
        assert_eq!(route.snapshot(), expected(journal));
    }
    let all = by_route.concat();
    assert_eq!(group.snapshot(), expected(&all));
    assert_eq!(root.snapshot(), expected(&all));
}
