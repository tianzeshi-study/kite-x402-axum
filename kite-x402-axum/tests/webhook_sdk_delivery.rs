//! Direct SDK delivery uses the same queue ownership as the background worker.

use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

use axum::{http::StatusCode, routing::post, Router};
use kite_x402_axum::{
    DeliveryStatus, WebhookConfig, WebhookDeliveryRecord, WebhookDispatcher, WebhookEventType,
};
use tokio::{net::TcpListener, sync::Notify, task::JoinHandle, time::timeout};

const T0: u64 = 1_700_000_000_000;
const BACKOFF_MS: u64 = 10_000;
const TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Clone, Default)]
struct Signals {
    requests: Arc<AtomicUsize>,
    started: Arc<Notify>,
    release: Arc<Notify>,
}

struct Receiver {
    signals: Signals,
    url: String,
    task: JoinHandle<()>,
}

impl Receiver {
    async fn start() -> Self {
        let signals = Signals::default();
        let handler = signals.clone();
        let app = Router::new().route(
            "/hook",
            post(move || {
                let signals = handler.clone();
                async move {
                    if signals.requests.fetch_add(1, Ordering::Relaxed) == 0 {
                        signals.started.notify_one();
                        signals.release.notified().await;
                    }
                    StatusCode::NO_CONTENT
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/hook", listener.local_addr().unwrap());
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self { signals, url, task }
    }

    fn dispatcher(&self) -> WebhookDispatcher {
        WebhookDispatcher::new(WebhookConfig {
            target_urls: vec![self.url.clone()],
            max_queue_size: 1,
            max_retries: 1,
            initial_backoff: Duration::from_millis(BACKOFF_MS),
            ..Default::default()
        })
    }
}

impl Drop for Receiver {
    fn drop(&mut self) {
        self.signals.release.notify_one();
        self.task.abort();
    }
}

fn enqueue(dispatcher: &WebhookDispatcher) -> u64 {
    dispatcher.enqueue_event(
        WebhookEventType::PaymentSettled,
        None,
        None,
        None,
        None,
        None,
    )[0]
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(TIMEOUT)
        .build()
        .unwrap()
}

async fn send(
    dispatcher: &WebhookDispatcher,
    client: &reqwest::Client,
    fixed_clock: bool,
) -> Option<WebhookDeliveryRecord> {
    if fixed_clock {
        dispatcher.deliver_next_at(client, T0).await
    } else {
        dispatcher.deliver_next(client).await
    }
}

#[tokio::test]
async fn sdk_send_keeps_its_slot_when_a_new_event_fills_the_queue() {
    for fixed_clock in [false, true] {
        let receiver = Receiver::start().await;
        let dispatcher = receiver.dispatcher();
        let first = enqueue(&dispatcher);

        let http = client();
        let sending = send(&dispatcher, &http, fixed_clock);
        tokio::pin!(sending);
        tokio::select! {
            started = timeout(TIMEOUT, receiver.signals.started.notified()) => started.unwrap(),
            result = &mut sending => panic!("delivery ended before the receiver was released: {result:?}"),
        }
        let second = enqueue(&dispatcher);
        assert_ne!(first, second);
        let dropped = dispatcher
            .history()
            .pop()
            .expect("full queue must account for the drop");
        receiver.signals.release.notify_one();

        let delivered = timeout(TIMEOUT, sending)
            .await
            .unwrap()
            .expect("receiver's 204 must be recorded");
        assert_eq!(delivered.delivery_id, first);
        assert_eq!(delivered.status, DeliveryStatus::Delivered);
        assert_eq!(delivered.last_status_code, Some(204));
        assert_eq!(dropped.delivery_id, second);
        assert_eq!(dropped.status, DeliveryStatus::Abandoned);
        let metrics = dispatcher.metrics_snapshot();
        assert_eq!(metrics.in_flight, 0);
        assert_eq!(metrics.queued, 0);
        assert_eq!(metrics.attempts_total, 1);
        assert_eq!(metrics.delivered_total, 1);
        assert_eq!(metrics.abandoned_total, 1);
    }
}

#[tokio::test]
async fn sdk_send_cancellation_releases_its_claim_and_preserves_retry_time() {
    for fixed_clock in [false, true] {
        let receiver = Receiver::start().await;
        let dispatcher = receiver.dispatcher();
        let first = enqueue(&dispatcher);
        let http = client();
        {
            let sending = send(&dispatcher, &http, fixed_clock);
            tokio::pin!(sending);
            tokio::select! {
                started = timeout(TIMEOUT, receiver.signals.started.notified()) => started.unwrap(),
                result = &mut sending => panic!("delivery ended before it could be canceled: {result:?}"),
            }
        }
        receiver.signals.release.notify_one();
        let metrics = dispatcher.metrics_snapshot();
        assert_eq!(metrics.in_flight, 0);
        assert_eq!(metrics.queued, 1);
        assert_eq!(metrics.failed_attempts_total, 1);
        assert_eq!(metrics.abandoned_total, 0);

        let pending = dispatcher
            .next_due(u64::MAX)
            .expect("interrupted delivery was not requeued");
        let canceled_at = pending
            .last_attempt_ms
            .expect("cancellation must consume an attempt");
        if fixed_clock {
            assert_eq!(canceled_at, T0);
        }
        let retry_at = canceled_at + BACKOFF_MS;
        assert!(dispatcher
            .deliver_next_at(&http, retry_at - 1)
            .await
            .is_none());
        let retry = dispatcher
            .deliver_next_at(&http, retry_at)
            .await
            .expect("the original delivery should be retryable");
        assert_eq!(retry.delivery_id, first);
        assert_eq!(retry.payload.event_id, pending.payload.event_id);
        assert_eq!(retry.status, DeliveryStatus::Delivered);
        assert_eq!(retry.attempts, 2);
        assert_eq!(receiver.signals.requests.load(Ordering::Relaxed), 2);
    }
}
