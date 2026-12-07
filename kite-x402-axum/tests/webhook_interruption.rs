//! Cancellation of real localhost delivery tasks must not strand target claims.
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{body::Bytes, extract::State, http::HeaderMap, routing::post, Router};
use kite_x402_axum::{
    webhook::delivery_client, DeliveryStatus, WebhookConfig, WebhookDispatcher, WebhookEventType,
    DELIVERY_ID_HEADER, EVENT_ID_HEADER,
};
use tokio::{net::TcpListener, sync::Notify, task::JoinHandle};

#[derive(Clone, Default)]
struct Receiver {
    seen: Arc<Mutex<Vec<(HeaderMap, Vec<u8>)>>>,
    started: Arc<Notify>,
    release: Arc<Notify>,
    block_first: bool,
}

async fn receive(State(receiver): State<Receiver>, headers: HeaderMap, body: Bytes) {
    let first = {
        let mut seen = receiver.seen.lock().unwrap();
        seen.push((headers, body.to_vec()));
        seen.len() == 1
    };
    receiver.started.notify_one();
    // 首次HTTP请求保持在途；后续请求立即成功，不访问钱包、RPC或资金。
    if first && receiver.block_first {
        receiver.release.notified().await;
    }
}

struct Running {
    dispatcher: WebhookDispatcher,
    stop: Option<tokio::sync::watch::Sender<bool>>,
    worker: Option<JoinHandle<()>>,
    server: JoinHandle<()>,
    receiver: Receiver,
}

impl Drop for Running {
    fn drop(&mut self) {
        if let Some(worker) = &self.worker {
            worker.abort();
        }
        self.receiver.release.notify_one();
        self.server.abort();
    }
}

#[derive(Clone, Copy)]
enum Stop {
    Signal,
    DropSender,
    Abort,
}

async fn wait_until(condition: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(2), async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("delivery state did not reach the expected condition");
}

fn enqueue(dispatcher: &WebhookDispatcher) {
    assert_eq!(
        dispatcher
            .enqueue_event(
                WebhookEventType::PaymentSettled,
                None,
                Some("eip155:2368".into()),
                Some("1".into()),
                None,
                Some("/fixture".into()),
            )
            .len(),
        1
    );
}

impl Running {
    async fn new(max_retries: u32, block_first: bool) -> Self {
        let receiver = Receiver {
            block_first,
            ..Default::default()
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = Router::new()
            .route("/hook", post(receive))
            .with_state(receiver.clone());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let dispatcher = WebhookDispatcher::new(WebhookConfig {
            target_urls: vec![format!("http://{address}/hook")],
            max_retries,
            initial_backoff: Duration::ZERO,
            max_queue_size: 1,
            ..Default::default()
        });
        enqueue(&dispatcher);
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let worker = tokio::spawn(kite_x402_axum::run_delivery_worker(
            dispatcher.clone(),
            delivery_client().unwrap(),
            Duration::from_secs(3600),
            stopped,
        ));
        let running = Self {
            dispatcher,
            stop: Some(stop),
            worker: Some(worker),
            server,
            receiver,
        };
        tokio::time::timeout(Duration::from_secs(2), running.receiver.started.notified())
            .await
            .expect("receiver must see the actual first HTTP request");
        running
    }

    async fn stop(&mut self, how: Stop) {
        let worker = self.worker.take().unwrap();
        match how {
            Stop::Signal => self.stop.as_ref().unwrap().send(true).unwrap(),
            Stop::DropSender => drop(self.stop.take()),
            Stop::Abort => worker.abort(),
        }
        let result = tokio::time::timeout(Duration::from_secs(2), worker)
            .await
            .expect("worker must stop promptly");
        match how {
            Stop::Abort => assert!(result.unwrap_err().is_cancelled()),
            Stop::Signal | Stop::DropSender => result.unwrap(),
        }
        // JoinSet的取消清理可能在下一次调度发生，等待资源实际释放而非只等父任务。
        wait_until(|| self.dispatcher.metrics_snapshot().in_flight == 0).await;
    }
}

async fn assert_requeued(how: Stop) {
    let mut running = Running::new(2, true).await;
    assert_eq!(running.dispatcher.metrics_snapshot().in_flight, 1);
    running.stop(how).await;
    let metrics = running.dispatcher.metrics_snapshot();
    assert_eq!(metrics.queued, 1);
    assert_eq!(metrics.attempts_total, 1);
    assert_eq!(metrics.failed_attempts_total, 1);
    assert_eq!(metrics.abandoned_total, 0);
    assert_eq!(running.dispatcher.history_count(), 0);
    assert!(running
        .dispatcher
        .next_retry_delay_for_idle_targets()
        .is_some());
}

#[tokio::test]
async fn shutdown_requeues_an_interrupted_attempt() {
    assert_requeued(Stop::Signal).await;
}

#[tokio::test]
async fn dropped_shutdown_sender_requeues_an_interrupted_attempt() {
    assert_requeued(Stop::DropSender).await;
}

#[tokio::test]
async fn aborted_worker_requeues_an_interrupted_attempt() {
    assert_requeued(Stop::Abort).await;
}

#[tokio::test]
async fn interrupted_attempt_exhausts_the_retry_budget() {
    let mut running = Running::new(0, true).await;
    running.stop(Stop::Signal).await;
    let metrics = running.dispatcher.metrics_snapshot();
    assert_eq!(metrics.queued, 0);
    assert_eq!(metrics.attempts_total, 1);
    assert_eq!(metrics.failed_attempts_total, 1);
    assert_eq!(metrics.abandoned_total, 1);
    let history = running.dispatcher.history();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].status, DeliveryStatus::Abandoned);
    assert_eq!(history[0].attempts, 1);
    assert!(history[0]
        .last_error
        .as_deref()
        .unwrap()
        .contains("interrupted"));
}

#[tokio::test]
async fn replacement_worker_reuses_the_original_delivery_identity() {
    let mut running = Running::new(2, true).await;
    running.stop(Stop::Signal).await;
    let (stop, stopped) = tokio::sync::watch::channel(false);
    running.stop = Some(stop);
    running.worker = Some(tokio::spawn(kite_x402_axum::run_delivery_worker(
        running.dispatcher.clone(),
        delivery_client().unwrap(),
        Duration::from_secs(3600),
        stopped,
    )));
    wait_until(|| running.dispatcher.metrics_snapshot().delivered_total == 1).await;
    running.stop(Stop::Signal).await;
    let metrics = running.dispatcher.metrics_snapshot();
    assert_eq!(metrics.attempts_total, 2);
    assert_eq!(metrics.failed_attempts_total, 1);
    assert_eq!(metrics.queued, 0);
    let seen = running.receiver.seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    for header in [DELIVERY_ID_HEADER, EVENT_ID_HEADER] {
        assert_eq!(seen[0].0[header], seen[1].0[header]);
    }
    assert_eq!(seen[0].1, seen[1].1);
}

#[tokio::test]
async fn completed_attempt_is_not_recorded_as_interrupted() {
    let mut running = Running::new(2, false).await;
    wait_until(|| running.dispatcher.metrics_snapshot().delivered_total == 1).await;
    running.stop(Stop::Signal).await;
    let metrics = running.dispatcher.metrics_snapshot();
    assert_eq!(metrics.attempts_total, 1);
    assert_eq!(metrics.failed_attempts_total, 0);
    assert_eq!(metrics.queued, 0);
    assert_eq!(running.dispatcher.history_count(), 1);
}

#[tokio::test]
async fn already_stopped_worker_preserves_unclaimed_deliveries() {
    let dispatcher = WebhookDispatcher::new(WebhookConfig {
        target_urls: vec!["http://127.0.0.1:1/unused".into()],
        ..Default::default()
    });
    enqueue(&dispatcher);
    let (_stop, stopped) = tokio::sync::watch::channel(true);
    kite_x402_axum::run_delivery_worker(
        dispatcher.clone(),
        delivery_client().unwrap(),
        Duration::from_secs(3600),
        stopped,
    )
    .await;
    let metrics = dispatcher.metrics_snapshot();
    assert_eq!(metrics.queued, 1);
    assert_eq!(metrics.in_flight, 0);
    assert_eq!(metrics.attempts_total, 0);
}
