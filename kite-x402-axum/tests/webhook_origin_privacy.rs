//! Webhook target URLs can carry access tokens outside the query string too.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::{
    body::to_bytes,
    extract::{Request, State},
    http::{HeaderMap, StatusCode},
    Router,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use kite_x402_axum::{
    delivery_client, sign_payload, DeliveryStatus, WebhookConfig, WebhookDispatcher,
    WebhookEventType, DELIVERY_ID_HEADER, EVENT_ID_HEADER, SIGNATURE_HEADER, TIMESTAMP_HEADER,
};

const MARKER: &str = "synthetic-webhook-target-private-value";

fn target() -> String {
    format!(
        "https://{MARKER}:{MARKER}@merchant.example:8443/hooks/{MARKER}?token={MARKER}#{MARKER}"
    )
}

fn dispatcher(url: String) -> WebhookDispatcher {
    WebhookDispatcher::new(WebhookConfig {
        target_urls: vec![url],
        ..Default::default()
    })
}

fn enqueue(dispatcher: &WebhookDispatcher) -> u64 {
    dispatcher.enqueue_event(
        WebhookEventType::PaymentSettled,
        None,
        Some("eip155:2368".into()),
        Some("1".into()),
        None,
        Some("/v1/example".into()),
    )[0]
}

fn assert_private(output: &str) {
    assert!(
        !output.contains(MARKER),
        "webhook target capability appeared in Debug"
    );
    assert!(
        !output.contains("/hooks/"),
        "webhook path appeared in Debug"
    );
    assert!(output.contains("https://merchant.example:8443"));
}

#[test]
fn webhook_origin_privacy_config_keeps_origin_without_target_components() {
    let url = target();
    let config = WebhookConfig {
        target_urls: vec![url.clone()],
        max_retries: 7,
        ..Default::default()
    };
    for copy in [config.clone(), config] {
        for output in [format!("{copy:?}"), format!("{copy:#?}")] {
            assert_private(&output);
            assert!(output.contains("target_origins"));
            assert!(output.contains("max_retries: 7"));
        }
        assert_eq!(copy.target_urls.as_slice(), std::slice::from_ref(&url));
    }
}

#[test]
fn webhook_origin_privacy_delivery_record_keeps_metadata_and_explicit_url() {
    let url = target();
    let dispatcher = dispatcher(url.clone());
    let id = enqueue(&dispatcher);
    let record = dispatcher.next_due(0).unwrap();
    for copy in [record.clone(), record] {
        for output in [format!("{copy:?}"), format!("{copy:#?}")] {
            assert_private(&output);
            assert!(output.contains("delivery_id"));
            assert!(output.contains("Pending"));
            assert!(output.contains("last_status_code"));
        }
        assert_eq!(copy.delivery_id, id);
        assert_eq!(copy.target_url, url);
        // Serialize/字段仍用于明确的数据访问，不能为了安全Debug破坏投递地址。
        assert_eq!(serde_json::to_value(&copy).unwrap()["target_url"], url);
    }
}

#[test]
fn webhook_origin_privacy_nested_queue_and_history_omit_target_components() {
    let dispatcher = dispatcher(target());
    let id = enqueue(&dispatcher);
    assert_eq!(dispatcher.pending_count(), 1);
    assert_private(&format!("{dispatcher:?}"));
    assert_private(&format!("{dispatcher:#?}"));
    let delivered = dispatcher
        .record_attempt_result(id, true, Some(204), None)
        .unwrap();
    assert_eq!(delivered.status, DeliveryStatus::Delivered);
    assert_eq!(dispatcher.pending_count(), 0);
    assert_eq!(dispatcher.history_count(), 1);
    for copy in [dispatcher.clone(), dispatcher] {
        assert_private(&format!("{copy:?}"));
        assert_private(&format!("{copy:#?}"));
        assert_eq!(copy.history()[0].target_url, target());
    }
}

#[test]
fn webhook_origin_privacy_invalid_targets_do_not_echo_and_ipv6_keeps_origin() {
    for url in [
        format!("invalid/{MARKER}"),
        format!("mailto:{MARKER}@example.test"),
        format!("file:///{MARKER}"),
    ] {
        let config = WebhookConfig {
            target_urls: vec![url.clone()],
            ..Default::default()
        };
        let output = format!("{config:?}");
        assert!(
            !output.contains(MARKER),
            "invalid webhook target appeared in Debug"
        );
        assert!(output.contains("[invalid webhook URL]"));
        assert_eq!(config.target_urls, [url]);
    }
    let url = format!("https://{MARKER}:{MARKER}@[::1]:8443/{MARKER}?q={MARKER}#{MARKER}");
    let config = WebhookConfig {
        target_urls: vec![url],
        ..Default::default()
    };
    let output = format!("{config:#?}");
    assert!(!output.contains(MARKER));
    assert!(output.contains("https://[::1]:8443"));
}

struct Seen {
    path: String,
    headers: HeaderMap,
    body: Vec<u8>,
}

async fn receive(State(records): State<Arc<Mutex<Vec<Seen>>>>, request: Request) -> StatusCode {
    let path = request.uri().path_and_query().unwrap().as_str().to_owned();
    let (parts, body) = request.into_parts();
    let body = to_bytes(body, 65536).await.unwrap().to_vec();
    let mut records = records.lock().unwrap();
    records.push(Seen {
        path,
        headers: parts.headers,
        body,
    });
    if records.len() == 1 {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::NO_CONTENT
    }
}

#[tokio::test]
async fn webhook_origin_privacy_control_preserves_signed_http_and_retry_identity() {
    let records = Arc::new(Mutex::new(Vec::new()));
    let app = Router::new()
        .fallback(receive)
        .with_state(Arc::clone(&records));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let url =
        format!("http://fixture-user:{MARKER}@{address}/hooks/{MARKER}?token={MARKER}#{MARKER}");
    let signing_key = ["fixture", "only", "signing", "key"].join("-");
    let config = WebhookConfig {
        target_urls: vec![url.clone()],
        signing_secret: Some(signing_key.clone()),
        max_retries: 1,
        initial_backoff: Duration::ZERO,
        ..Default::default()
    };
    let dispatcher = WebhookDispatcher::new(config.clone());
    let _ = format!("{config:#?}");
    let id = enqueue(&dispatcher);
    let client = delivery_client().unwrap();
    let failed = dispatcher.deliver_next_at(&client, 42_000).await.unwrap();
    assert_eq!(failed.status, DeliveryStatus::Failed);
    assert_eq!(failed.attempts, 1);
    assert_eq!(failed.last_status_code, Some(503));
    let _ = format!("{failed:#?}");
    let delivered = dispatcher.deliver_next_at(&client, 43_000).await.unwrap();
    assert_eq!(delivered.status, DeliveryStatus::Delivered);
    assert_eq!(delivered.attempts, 2);
    assert_eq!(delivered.delivery_id, id);
    assert_eq!(delivered.target_url, url);
    assert!(delivered.last_error.is_none());
    let seen = records.lock().unwrap();
    assert_eq!(seen.len(), 2);
    for (index, record) in seen.iter().enumerate() {
        assert_eq!(record.path, format!("/hooks/{MARKER}?token={MARKER}"));
        assert_eq!(
            record.headers["authorization"],
            format!(
                "Basic {}",
                STANDARD.encode(format!("fixture-user:{MARKER}"))
            )
        );
        let timestamp = 42 + index as u64;
        assert_eq!(record.headers[TIMESTAMP_HEADER], timestamp.to_string());
        assert_eq!(
            record.headers[SIGNATURE_HEADER],
            sign_payload(&signing_key, timestamp, &record.body)
        );
        assert_eq!(record.headers[EVENT_ID_HEADER], delivered.payload.event_id);
        assert_eq!(
            record.headers[DELIVERY_ID_HEADER],
            seen[0].headers[DELIVERY_ID_HEADER]
        );
    }
    assert_eq!(seen[0].body, seen[1].body);
    let metrics = dispatcher.metrics_snapshot();
    assert_eq!(
        (
            metrics.attempts_total,
            metrics.failed_attempts_total,
            metrics.delivered_total
        ),
        (2, 1, 1)
    );
    assert_eq!(config.target_urls, [url]);
    assert_eq!(config.signing_secret.as_deref(), Some(signing_key.as_str()));
    server.abort();
}
