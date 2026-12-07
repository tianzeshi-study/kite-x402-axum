//! Retry delays start after an HTTP attempt completes, not before a slow send.

use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::post,
    Router,
};
use kite_x402_axum::{
    run_delivery_worker, verify_signature_at, DeliveryStatus, WebhookConfig, WebhookDispatcher,
    WebhookEventType, SIGNATURE_HEADER, TIMESTAMP_HEADER,
};
use tokio::{net::TcpListener, sync::watch, task::JoinHandle};

const BACKOFF_MS: u64 = 10_000;
const T0: u64 = 1_700_000_000_000;

#[derive(Clone)]
struct ReceiverState {
    status: StatusCode,
    completed_ms: Arc<AtomicU64>,
    seen: Arc<Mutex<Vec<(HeaderMap, Vec<u8>)>>>,
}

struct LocalReceiver {
    url: String,
    state: ReceiverState,
    task: JoinHandle<()>,
}

impl Drop for LocalReceiver {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn unix_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

async fn hook(State(state): State<ReceiverState>, headers: HeaderMap, body: Bytes) -> StatusCode {
    state.seen.lock().unwrap().push((headers, body.to_vec()));
    // 刻意让请求跨过若干毫秒，记录回包前的时间；断言边界不用真实等待整个退避期。
    tokio::time::sleep(Duration::from_millis(30)).await;
    state.completed_ms.store(unix_ms(), Ordering::Release);
    state.status
}

async fn receiver(status: StatusCode) -> LocalReceiver {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let state = ReceiverState {
        status,
        completed_ms: Arc::new(AtomicU64::new(0)),
        seen: Arc::new(Mutex::new(Vec::new())),
    };
    let app = Router::new()
        .route("/hook", post(hook))
        .with_state(state.clone());
    let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    LocalReceiver {
        url: format!("http://{address}/hook"),
        state,
        task,
    }
}

fn dispatcher(receiver: &LocalReceiver, max_retries: u32, delay: Duration) -> WebhookDispatcher {
    WebhookDispatcher::new(WebhookConfig {
        target_urls: vec![receiver.url.clone()],
        max_retries,
        initial_backoff: delay,
        max_queue_size: 10,
        ..Default::default()
    })
}

fn enqueue(dispatcher: &WebhookDispatcher) {
    let ids = dispatcher.enqueue_event(
        WebhookEventType::PaymentFailed,
        None,
        Some("eip155:2368".into()),
        None,
        None,
        Some("/synthetic-local-test".into()),
    );
    assert_eq!(ids.len(), 1);
}

fn client() -> reqwest::Client {
    // 不读取代理设置，确保新回归只投递localhost，不连外部webhook/RPC或触发付款。
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap()
}

#[tokio::test]
async fn failed_runtime_delivery_waits_a_full_backoff_after_completion() {
    // 短退避证明慢请求结束时旧版已经到期；长退避再核对完整等待窗口。无需真实等待10秒。
    for backoff_ms in [10, BACKOFF_MS] {
        let rx = receiver(StatusCode::SERVICE_UNAVAILABLE).await;
        let d = dispatcher(&rx, 1, Duration::from_millis(backoff_ms));
        enqueue(&d);
        let record = d.deliver_next(&client()).await.unwrap();
        assert_eq!(record.status, DeliveryStatus::Failed);
        let completed = rx.state.completed_ms.load(Ordering::Acquire);
        assert_ne!(completed, 0, "receiver did not finish its response");
        assert!(
            d.next_due(completed).is_none(),
            "slow request made its retry due as soon as the response completed"
        );
        assert!(
            record.last_attempt_ms.unwrap() >= completed,
            "retry timestamp was captured before the HTTP response completed"
        );
        assert!(
            d.next_due(completed + backoff_ms - 1).is_none(),
            "request time consumed the receiver's retry quiet period"
        );
        assert!(d
            .next_due(record.last_attempt_ms.unwrap() + backoff_ms)
            .is_some());
    }
}

#[tokio::test]
async fn successful_runtime_delivery_records_its_completion_time() {
    let rx = receiver(StatusCode::NO_CONTENT).await;
    let d = dispatcher(&rx, 1, Duration::from_millis(BACKOFF_MS));
    enqueue(&d);
    let record = d.deliver_next(&client()).await.unwrap();
    assert_eq!(record.status, DeliveryStatus::Delivered);
    assert!(
        record.last_attempt_ms.unwrap() >= rx.state.completed_ms.load(Ordering::Acquire),
        "successful delivery timestamp was captured before response completion"
    );
    assert_eq!(d.pending_count(), 0);
}

#[tokio::test]
async fn background_worker_records_failure_after_http_completion() {
    let rx = receiver(StatusCode::SERVICE_UNAVAILABLE).await;
    let d = dispatcher(&rx, 0, Duration::from_millis(BACKOFF_MS));
    enqueue(&d);
    let (shutdown, signal) = watch::channel(false);
    let worker = tokio::spawn(run_delivery_worker(
        d.clone(),
        client(),
        Duration::from_secs(3600),
        signal,
    ));
    let record = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(record) = d.history().into_iter().next() {
                break record;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("worker did not complete its local HTTP attempt");
    // 强断言前先结束后台worker；原版反例失败时也不保留后台任务。
    shutdown.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(5), worker)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(record.status, DeliveryStatus::Abandoned);
    assert!(
        record.last_attempt_ms.unwrap() >= rx.state.completed_ms.load(Ordering::Acquire),
        "background worker measured retry time before HTTP completion"
    );
}

#[tokio::test]
async fn explicit_clock_keeps_signature_and_record_timestamp_deterministic() {
    let rx = receiver(StatusCode::OK).await;
    let secret = ["fixture", "only", "not", "a", "deployed", "key"].join("-");
    let d = WebhookDispatcher::new(WebhookConfig {
        target_urls: vec![rx.url.clone()],
        signing_secret: Some(secret.clone()),
        ..Default::default()
    });
    enqueue(&d);
    let record = d.deliver_next_at(&client(), T0).await.unwrap();
    assert_eq!(record.last_attempt_ms, Some(T0));
    let seen = rx.state.seen.lock().unwrap();
    let (headers, body) = &seen[0];
    let timestamp = headers[TIMESTAMP_HEADER].to_str().unwrap().parse().unwrap();
    assert_eq!(timestamp, T0 / 1000);
    assert!(verify_signature_at(
        &secret,
        timestamp,
        body,
        headers[SIGNATURE_HEADER].to_str().unwrap(),
        T0 / 1000,
        300,
    ));
}

#[tokio::test]
async fn explicit_clock_keeps_the_existing_retry_boundary() {
    let rx = receiver(StatusCode::SERVICE_UNAVAILABLE).await;
    let d = dispatcher(&rx, 1, Duration::from_millis(BACKOFF_MS));
    enqueue(&d);
    let record = d.deliver_next_at(&client(), T0).await.unwrap();
    assert_eq!(record.status, DeliveryStatus::Failed);
    assert_eq!(record.last_attempt_ms, Some(T0));
    assert!(d.next_due(T0 + BACKOFF_MS - 1).is_none());
    assert!(d.next_due(T0 + BACKOFF_MS).is_some());
}

#[tokio::test]
async fn exhausted_retry_budget_still_abandons_the_first_failure() {
    let rx = receiver(StatusCode::SERVICE_UNAVAILABLE).await;
    let d = dispatcher(&rx, 0, Duration::from_millis(BACKOFF_MS));
    enqueue(&d);
    let record = d.deliver_next(&client()).await.unwrap();
    assert_eq!(record.status, DeliveryStatus::Abandoned);
    assert_eq!(record.attempts, 1);
    assert_eq!(d.pending_count(), 0);
}

#[tokio::test]
async fn zero_backoff_still_permits_an_immediate_retry() {
    let rx = receiver(StatusCode::SERVICE_UNAVAILABLE).await;
    let d = dispatcher(&rx, 1, Duration::ZERO);
    enqueue(&d);
    let record = d.deliver_next(&client()).await.unwrap();
    assert_eq!(record.status, DeliveryStatus::Failed);
    assert!(d.next_due(record.last_attempt_ms.unwrap()).is_some());
}
