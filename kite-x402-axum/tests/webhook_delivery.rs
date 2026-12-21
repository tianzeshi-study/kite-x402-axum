//! HTTP delivery of webhooks: signing, retry scheduling, redirects and
//! error hygiene, against a real local receiver.

mod common;

use std::{
    collections::HashSet,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
    Router,
};
use kite_x402_axum::{
    verify_signature_at, DeliveryStatus, WebhookConfig, WebhookDispatcher, WebhookEventType,
    DELIVERY_ID_HEADER, EVENT_ID_HEADER, SIGNATURE_HEADER, TIMESTAMP_HEADER,
};
use tokio::net::TcpListener;

#[derive(Clone, Default)]
struct Receiver {
    /// Status codes to answer with, in order; 200 once exhausted.
    script: Arc<Mutex<Vec<u16>>>,
    /// (headers, body) of every request received.
    seen: Arc<Mutex<Vec<(HeaderMap, Vec<u8>)>>>,
}

async fn hook(State(rx): State<Receiver>, headers: HeaderMap, body: Bytes) -> Response {
    rx.seen.lock().unwrap().push((headers, body.to_vec()));
    let status = {
        let mut script = rx.script.lock().unwrap();
        if script.is_empty() {
            200
        } else {
            script.remove(0)
        }
    };
    StatusCode::from_u16(status).unwrap().into_response()
}

async fn serve(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

async fn receiver(script: &[u16]) -> (String, Receiver) {
    let rx = Receiver {
        script: Arc::new(Mutex::new(script.to_vec())),
        ..Default::default()
    };
    let url = serve(
        Router::new()
            .route("/hook", post(hook))
            .with_state(rx.clone()),
    )
    .await;
    (format!("{url}/hook"), rx)
}

fn dispatcher(url: &str, secret: Option<&str>, max_retries: u32) -> WebhookDispatcher {
    WebhookDispatcher::new(WebhookConfig {
        target_urls: vec![url.to_owned()],
        max_retries,
        initial_backoff: Duration::from_secs(10),
        max_queue_size: 100,
        signing_secret: secret.map(str::to_owned),
    })
}

fn enqueue(d: &WebhookDispatcher) -> u64 {
    d.enqueue_event(
        WebhookEventType::PaymentSettled,
        Some("0xpayer".into()),
        Some("eip155:2368".into()),
        Some("1000".into()),
        Some("0xtx".into()),
        Some("/v1/data".into()),
    )[0]
}

fn client() -> reqwest::Client {
    kite_x402_axum::webhook::delivery_client().unwrap()
}

const T0: u64 = 1_700_000_000_000;

#[tokio::test]
async fn delivers_signed_json_and_marks_the_record_delivered() {
    let (url, rx) = receiver(&[]).await;
    let d = dispatcher(&url, Some("whsec"), 3);
    let id = enqueue(&d);

    let record = d.deliver_next_at(&client(), T0).await.expect("due");
    assert_eq!(record.delivery_id, id);
    assert_eq!(record.status, DeliveryStatus::Delivered);
    assert_eq!(record.last_status_code, Some(200));
    assert_eq!(d.pending_count(), 0);

    let seen = rx.seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    let (headers, body) = &seen[0];
    assert_eq!(headers["content-type"], "application/json");
    assert!(!headers[DELIVERY_ID_HEADER].is_empty());
    let timestamp: u64 = headers[TIMESTAMP_HEADER].to_str().unwrap().parse().unwrap();
    assert_eq!(timestamp, T0 / 1000);
    assert!(verify_signature_at(
        "whsec",
        timestamp,
        body,
        headers[SIGNATURE_HEADER].to_str().unwrap(),
        T0 / 1000,
        300,
    ));
    let json: serde_json::Value = serde_json::from_slice(body).unwrap();
    assert_eq!(json["event_type"], "payment_settled");
    assert_eq!(json["tx_hash"], "0xtx");
    assert_eq!(headers[EVENT_ID_HEADER], json["event_id"].as_str().unwrap());
}

#[tokio::test]
async fn delivery_ids_stay_distinct_across_dispatchers_and_restarts() {
    let (url, rx) = receiver(&[]).await;
    let http = client();
    let first = dispatcher(&url, None, 3);
    let second = dispatcher(&url, None, 3);

    let first_id = enqueue(&first);
    assert_eq!(enqueue(&second), first_id);
    first.deliver_next_at(&http, T0).await.unwrap();
    second.deliver_next_at(&http, T0).await.unwrap();
    drop(first);

    let restarted = dispatcher(&url, None, 3);
    assert_eq!(enqueue(&restarted), first_id);
    restarted.deliver_next_at(&http, T0).await.unwrap();

    let seen = rx.seen.lock().unwrap();
    assert_eq!(seen.len(), 3);
    let ids: HashSet<_> = seen
        .iter()
        .map(|(headers, _)| &headers[DELIVERY_ID_HEADER])
        .collect();
    assert_eq!(ids.len(), seen.len());
}

#[tokio::test]
async fn one_event_uses_a_distinct_delivery_id_for_each_target() {
    let (first_url, first_rx) = receiver(&[]).await;
    let (second_url, second_rx) = receiver(&[]).await;
    let dispatcher = WebhookDispatcher::new(WebhookConfig {
        target_urls: vec![first_url, second_url],
        ..WebhookConfig::default()
    });
    let http = client();
    enqueue(&dispatcher);
    dispatcher.deliver_next_at(&http, T0).await.unwrap();
    dispatcher.deliver_next_at(&http, T0).await.unwrap();

    let first = first_rx.seen.lock().unwrap();
    let second = second_rx.seen.lock().unwrap();
    assert_eq!(first[0].0[EVENT_ID_HEADER], second[0].0[EVENT_ID_HEADER]);
    assert_ne!(
        first[0].0[DELIVERY_ID_HEADER],
        second[0].0[DELIVERY_ID_HEADER]
    );
}

#[tokio::test]
async fn omits_the_signature_when_no_secret_is_configured() {
    let (url, rx) = receiver(&[]).await;
    let d = dispatcher(&url, None, 3);
    enqueue(&d);
    d.deliver_next_at(&client(), T0).await.unwrap();
    let seen = rx.seen.lock().unwrap();
    assert!(seen[0].0.get(SIGNATURE_HEADER).is_none());
    assert!(seen[0].0.get(TIMESTAMP_HEADER).is_some());
}

#[tokio::test]
async fn a_failed_attempt_is_retried_only_after_the_backoff_elapses() {
    let (url, rx) = receiver(&[503, 200]).await;
    let d = dispatcher(&url, None, 3);
    enqueue(&d);

    let first = d.deliver_next_at(&client(), T0).await.unwrap();
    assert_eq!(first.status, DeliveryStatus::Failed);
    assert_eq!(first.last_status_code, Some(503));
    assert_eq!(
        first.last_error.as_deref(),
        Some("HTTP 503 Service Unavailable")
    );

    // 9.999 s later: still backing off, nothing is sent.
    assert!(d.deliver_next_at(&client(), T0 + 9_999).await.is_none());
    assert_eq!(rx.seen.lock().unwrap().len(), 1);

    // Exactly the initial backoff later: due again, and this time it succeeds.
    let second = d.deliver_next_at(&client(), T0 + 10_000).await.unwrap();
    assert_eq!(second.status, DeliveryStatus::Delivered);
    assert_eq!(second.attempts, 2);
    let seen = rx.seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].0[DELIVERY_ID_HEADER], seen[1].0[DELIVERY_ID_HEADER]);
}

#[tokio::test]
async fn backoff_doubles_between_consecutive_failures() {
    let (url, _rx) = receiver(&[500, 500, 200]).await;
    let d = dispatcher(&url, None, 5);
    enqueue(&d);

    d.deliver_next_at(&client(), T0).await.unwrap(); // fails, wait 10 s
    d.deliver_next_at(&client(), T0 + 10_000).await.unwrap(); // fails, wait 20 s
    assert!(d.deliver_next_at(&client(), T0 + 29_999).await.is_none());
    let done = d.deliver_next_at(&client(), T0 + 30_000).await.unwrap();
    assert_eq!(done.status, DeliveryStatus::Delivered);
}

#[tokio::test]
async fn a_delivery_is_abandoned_once_retries_are_exhausted() {
    let (url, rx) = receiver(&[500, 500, 500, 500]).await;
    let d = dispatcher(&url, None, 1);
    enqueue(&d);

    d.deliver_next_at(&client(), T0).await.unwrap();
    let last = d.deliver_next_at(&client(), T0 + 10_000).await.unwrap();
    assert_eq!(last.status, DeliveryStatus::Abandoned);
    assert_eq!(d.pending_count(), 0);
    assert!(d.deliver_next_at(&client(), T0 + 1_000_000).await.is_none());
    assert_eq!(rx.seen.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn redirects_are_not_followed() {
    let (elsewhere, hits) = receiver(&[]).await;
    let target = elsewhere.clone();
    let app = Router::new().route(
        "/hook",
        post(move || {
            let target = target.clone();
            async move { (StatusCode::TEMPORARY_REDIRECT, [("location", target)]) }
        }),
    );
    let url = format!("{}/hook", serve(app).await);
    let d = dispatcher(&url, None, 3);
    enqueue(&d);

    let record = d.deliver_next_at(&client(), T0).await.unwrap();
    assert_eq!(record.status, DeliveryStatus::Failed);
    assert_eq!(record.last_status_code, Some(307));
    assert!(
        hits.seen.lock().unwrap().is_empty(),
        "redirect target was contacted"
    );
}

#[tokio::test]
async fn transport_errors_are_recorded_without_leaking_the_url() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let url = format!("http://{addr}/hook?token=SUPERSECRET");
    let d = dispatcher(&url, None, 3);
    enqueue(&d);

    let record = d.deliver_next_at(&client(), T0).await.unwrap();
    assert_eq!(record.status, DeliveryStatus::Failed);
    assert_eq!(record.last_status_code, None);
    let error = record.last_error.unwrap();
    assert!(!error.contains("SUPERSECRET"), "{error}");
    assert!(!error.contains(&addr.to_string()), "{error}");
}

#[tokio::test]
async fn deliveries_go_out_oldest_first_and_only_due_ones() {
    let (url, rx) = receiver(&[500]).await;
    let d = dispatcher(&url, None, 3);
    let a = enqueue(&d);
    let b = enqueue(&d);

    // First call fails `a`; `b` is still never-attempted, so it is next.
    assert_eq!(
        d.deliver_next_at(&client(), T0).await.unwrap().delivery_id,
        a
    );
    assert_eq!(
        d.deliver_next_at(&client(), T0).await.unwrap().delivery_id,
        b
    );
    // Nothing else is due until `a` has backed off.
    assert!(d.deliver_next_at(&client(), T0 + 1).await.is_none());
    assert_eq!(rx.seen.lock().unwrap().len(), 2);
    assert_eq!(d.next_due(T0 + 10_000).unwrap().delivery_id, a);
}

// ---------------------------------------------------------------------------
// background worker
// ---------------------------------------------------------------------------

async fn wait_until(what: &str, mut condition: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !condition() {
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn fast_dispatcher(url: &str, max_retries: u32) -> WebhookDispatcher {
    WebhookDispatcher::new(WebhookConfig {
        target_urls: vec![url.to_owned()],
        max_retries,
        initial_backoff: Duration::from_millis(30),
        max_queue_size: 100,
        signing_secret: Some("whsec".into()),
    })
}

#[tokio::test]
async fn worker_delivers_events_enqueued_while_it_is_running_and_retries_failures() {
    let (url, rx) = receiver(&[500]).await;
    let d = fast_dispatcher(&url, 3);
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let worker = tokio::spawn(kite_x402_axum::run_delivery_worker(
        d.clone(),
        client(),
        Duration::from_millis(10),
        stopped,
    ));

    tokio::time::sleep(Duration::from_millis(50)).await;
    enqueue(&d);
    wait_until("delivery after one retry", || d.history_count() == 1).await;

    assert_eq!(d.pending_count(), 0);
    assert_eq!(
        rx.seen.lock().unwrap().len(),
        2,
        "one failure then one success"
    );
    assert_eq!(d.history()[0].status, DeliveryStatus::Delivered);

    stop.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(2), worker)
        .await
        .expect("worker stops on shutdown")
        .unwrap();
}

#[tokio::test]
async fn draining_worker_sends_due_deliveries_without_waiting_for_retry_backoff() {
    let (url, rx) = receiver(&[503]).await;
    let d = dispatcher(&url, None, 1);
    enqueue(&d);
    let (_drain_tx, drain_rx) = tokio::sync::watch::channel(true);

    tokio::time::timeout(
        Duration::from_secs(2),
        kite_x402_axum::webhook::run_draining_delivery_worker(
            d.clone(),
            client(),
            Duration::from_secs(3600),
            drain_rx,
        ),
    )
    .await
    .expect("the worker must not wait for the retry backoff");

    assert_eq!(rx.seen.lock().unwrap().len(), 1);
    assert_eq!(d.pending_count(), 1, "the retry remains queued");
}

#[tokio::test]
async fn worker_stops_promptly_even_with_a_long_poll_interval() {
    let (url, _rx) = receiver(&[]).await;
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let worker = tokio::spawn(kite_x402_axum::run_delivery_worker(
        fast_dispatcher(&url, 1),
        client(),
        Duration::from_secs(3600),
        stopped,
    ));
    tokio::time::sleep(Duration::from_millis(20)).await;
    stop.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(2), worker)
        .await
        .expect("worker must not sleep through shutdown")
        .unwrap();
}

#[tokio::test]
async fn worker_stops_when_the_shutdown_sender_is_dropped() {
    let (url, _rx) = receiver(&[]).await;
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let worker = tokio::spawn(kite_x402_axum::run_delivery_worker(
        fast_dispatcher(&url, 1),
        client(),
        Duration::from_secs(3600),
        stopped,
    ));
    drop(stop);
    tokio::time::timeout(Duration::from_secs(2), worker)
        .await
        .expect("worker stops when the sender goes away")
        .unwrap();
}

#[tokio::test]
async fn worker_does_not_send_after_shutdown() {
    let (url, rx) = receiver(&[]).await;
    let d = fast_dispatcher(&url, 1);
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let worker = tokio::spawn(kite_x402_axum::run_delivery_worker(
        d.clone(),
        client(),
        Duration::from_millis(10),
        stopped,
    ));
    stop.send(true).unwrap();
    worker.await.unwrap();

    enqueue(&d);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(rx.seen.lock().unwrap().len(), 0);
    assert_eq!(d.pending_count(), 1);
}

#[tokio::test]
async fn worker_delivers_to_healthy_target_while_slow_target_is_busy() {
    let gate = Arc::new(tokio::sync::Notify::new());
    let gate_handler = Arc::clone(&gate);
    let slow_seen = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let slow_seen_handler = Arc::clone(&slow_seen);
    let slow_app = Router::new().route(
        "/hook",
        post(move |body: Bytes| {
            let gate = Arc::clone(&gate_handler);
            let seen = Arc::clone(&slow_seen_handler);
            async move {
                gate.notified().await;
                seen.lock().unwrap().push(body.to_vec());
                StatusCode::OK
            }
        }),
    );
    let slow_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_addr = slow_listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(slow_listener, slow_app).await.unwrap() });
    let slow_url = format!("http://{slow_addr}/hook");

    let (healthy_url, healthy_rx) = receiver(&[]).await;
    let d = WebhookDispatcher::new(WebhookConfig {
        target_urls: vec![slow_url, healthy_url],
        max_retries: 1,
        initial_backoff: Duration::from_millis(30),
        max_queue_size: 100,
        signing_secret: Some("whsec".into()),
    });
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let worker = tokio::spawn(kite_x402_axum::run_delivery_worker(
        d.clone(),
        client(),
        Duration::from_millis(50),
        stopped,
    ));

    enqueue(&d);
    wait_until(
        "healthy target receives event while slow target blocks",
        || healthy_rx.seen.lock().unwrap().len() == 1,
    )
    .await;
    assert_eq!(slow_seen.lock().unwrap().len(), 0);

    gate.notify_one();
    wait_until("slow target completes after unblocking", || {
        slow_seen.lock().unwrap().len() == 1
    })
    .await;

    stop.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(2), worker)
        .await
        .expect("worker stops on shutdown")
        .unwrap();
}

/// A facilitator that pads the fields it echoes is still talking about one
/// payment, and a receiver joining the webhook on `payer` or `tx_hash` needs
/// the spelling the journal and `PAYMENT-RESPONSE` use.
#[tokio::test]
async fn a_padded_settlement_reaches_the_receiver_without_its_padding() {
    use common::{AppOptions, Mocks, Reply, PAYER, TX_HASH};
    use kite_x402_axum::kite::KITE_TESTNET;
    use serde_json::json;

    let mocks = Mocks::start().await;
    mocks.facilitator.set_settle(Reply::Json(json!({
        "success": true,
        "transaction": format!("  {TX_HASH}  "),
        "network": format!("  {}  ", KITE_TESTNET.network),
        "payer": format!("  {PAYER}  "),
    })));
    let (url, rx) = receiver(&[]).await;
    let webhooks = Arc::new(dispatcher(&url, None, 1));
    let app = mocks.app_with(&AppOptions {
        webhooks: Some(Arc::clone(&webhooks)),
        ..AppOptions::default()
    });

    let resp = common::pay_get(&app, "/v1/forecast").await;
    assert_eq!(resp.status(), StatusCode::OK);
    let receipt: serde_json::Value = common::header_json(resp.headers(), "PAYMENT-RESPONSE");
    // The receipt itself is echoed as the facilitator sent it — only the
    // transaction hash is normalized there, because a client has to be able to
    // look the payment up. The webhook is the other direction, and that is where
    // a joined-on field must already be the canonical spelling.
    assert_eq!(receipt["transaction"], TX_HASH);
    assert_eq!(receipt["payer"], format!("  {PAYER}  "));

    let record = webhooks
        .deliver_next_at(&client(), T0)
        .await
        .expect("the settlement should have queued one event");
    assert_eq!(record.status, DeliveryStatus::Delivered);

    let seen = rx.seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    let event: serde_json::Value = serde_json::from_slice(&seen[0].1).unwrap();
    assert_eq!(event["event_type"], "payment_settled");
    assert_eq!(event["payer"], PAYER);
    assert_eq!(event["tx_hash"], TX_HASH);
}
