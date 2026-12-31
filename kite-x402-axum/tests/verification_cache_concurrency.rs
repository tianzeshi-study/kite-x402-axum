//! Public verification-cache snapshots under concurrent replacement and clearing.

use kite_x402_axum::{cache_store::CachedVerification, VerificationCacheStore};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

const WORKERS: usize = 8;
const WRITES_PER_WORKER: usize = 256;
const KEY: &str = "fixture-verification";

fn write_generation(cache: &VerificationCacheStore, generation: usize) {
    cache.insert(
        KEY,
        generation.is_multiple_of(2),
        &format!("fixture-payer-{generation}"),
        &generation.to_string(),
        Some(Duration::from_secs(3600 + generation as u64)),
    );
}

fn assert_whole_snapshot(snapshot: &CachedVerification) {
    let generation: usize = snapshot.amount.parse().expect("synthetic generation");
    assert!((1..=WORKERS * WRITES_PER_WORKER).contains(&generation));
    // 同一代的各字段互相关联；读取可以看到其他线程的新版本，但不能拼接两个版本。
    assert_eq!(snapshot.payer, format!("fixture-payer-{generation}"));
    assert_eq!(snapshot.is_valid, generation.is_multiple_of(2));
    assert_eq!(snapshot.ttl, Duration::from_secs(3600 + generation as u64));
}

fn exercise_shared_cache(clear_concurrently: bool) {
    let cache = Arc::new(VerificationCacheStore::new(Duration::from_secs(60)));
    write_generation(&cache, 1);
    let start = Arc::new(Barrier::new(WORKERS + usize::from(clear_concurrently)));

    thread::scope(|scope| {
        let mut writers = Vec::new();
        for worker in 0..WORKERS {
            let cache = Arc::clone(&cache);
            let start = Arc::clone(&start);
            writers.push(scope.spawn(move || {
                start.wait();
                let mut observed = 0;
                for step in 0..WRITES_PER_WORKER {
                    write_generation(&cache, worker * WRITES_PER_WORKER + step + 1);
                    if let Some(snapshot) = cache.get(KEY) {
                        assert_whole_snapshot(&snapshot);
                        observed += 1;
                    } else {
                        // 并发clear可合法地发生在本次写入与读取之间；不能要求读回自己的值。
                        assert!(
                            clear_concurrently,
                            "replacement alone cannot remove the key"
                        );
                    }
                    thread::yield_now();
                }
                observed
            }));
        }
        let clearer = clear_concurrently.then(|| {
            let cache = Arc::clone(&cache);
            let start = Arc::clone(&start);
            scope.spawn(move || {
                start.wait();
                for _ in 0..WRITES_PER_WORKER {
                    cache.clear();
                    thread::yield_now();
                }
            })
        });
        let observed: usize = writers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .sum();
        if let Some(clearer) = clearer {
            clearer.join().unwrap();
        } else {
            assert_eq!(observed, WORKERS * WRITES_PER_WORKER);
        }
    });

    // join后不存在迟到写入；清空必须对所有共享句柄生效，同一实例仍能重新使用。
    cache.clear();
    assert!(cache.get(KEY).is_none());
    write_generation(&cache, WORKERS * WRITES_PER_WORKER);
    let snapshot = cache.get(KEY).expect("reusable shared cache");
    assert_eq!(snapshot.amount, (WORKERS * WRITES_PER_WORKER).to_string());
    assert_whole_snapshot(&snapshot);
}

#[test]
fn concurrent_replacements_return_whole_public_snapshots() {
    exercise_shared_cache(false);
}

#[test]
fn concurrent_clear_and_replacements_keep_public_snapshots_consistent() {
    exercise_shared_cache(true);
}
