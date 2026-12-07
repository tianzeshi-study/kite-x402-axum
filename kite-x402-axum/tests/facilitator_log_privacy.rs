//! Facilitator failure diagnostics must omit remote bodies and URL credentials.

mod common;

use std::{
    io::{self, Write},
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{http::StatusCode, Router};
use common::{payload_for, settle_ok, verify_ok, Mocks, Reply};
use kite_x402_axum::{FacilitatorClient, FacilitatorError, RetryConfig};
use serde_json::json;
use tracing::instrument::WithSubscriber;

const MARKER: &str = "synthetic-facilitator-private-value";

// 同一测试二进制中，无订阅器调用可能先注册全局callsite兴趣缓存；仅隔离这三项
// 异步测试的本地facilitator调用，不改变应用并发，也不削弱日志存在性/隐私断言。
static TRACE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[derive(Clone, Default)]
struct LogBuffer(Arc<Mutex<Vec<u8>>>);

impl Write for LogBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn requirements() -> kite_x402_axum::types::PaymentRequirements {
    serde_json::from_value(json!({
        "scheme": "exact", "network": "eip155:2368", "amount": "1000",
        "asset": "0xabc", "payTo": "0xdef", "maxTimeoutSeconds": 60
    }))
    .unwrap()
}

fn assert_private(value: &str) {
    assert!(
        !value.contains(MARKER),
        "facilitator value appeared in diagnostics"
    );
}

#[test]
fn facilitator_privacy_error_formats_keep_status_and_explicit_body_access() {
    let error = FacilitatorError::BadResponse {
        op: "settle",
        status: 503,
        body: MARKER.into(),
    };
    let display = error.to_string();
    let debug = format!("{error:?}");
    assert_private(&display);
    assert_private(&debug);
    assert!(display.contains("settle") && display.contains("503"));
    assert!(debug.contains("settle") && debug.contains("503"));
    // 公共变体/字段仍可显式检查；安全格式化不等于删除调用方的诊断证据。
    assert!(matches!(error, FacilitatorError::BadResponse { body, .. } if body == MARKER));
}

#[test]
fn facilitator_privacy_local_capability_details_require_safe_network_identifiers() {
    const PREFIX: &str = "x402 v2 exact capability is not offered for: ";
    let local = FacilitatorError::BadResponse {
        op: "probe",
        status: 200,
        body: format!("{PREFIX}eip155:2366, solana:mainnet"),
    };
    assert!(local.to_string().contains("eip155:2366, solana:mainnet"));
    for (op, status, value) in [
        ("probe", 200, MARKER.to_owned()),
        ("probe", 200, format!("eip155:2366, {MARKER}")),
        ("probe", 200, format!("eip155:{MARKER}?credential=value")),
        ("probe", 503, MARKER.to_owned()),
        ("verify", 200, MARKER.to_owned()),
    ] {
        let error = FacilitatorError::BadResponse {
            op,
            status,
            body: format!("{PREFIX}{value}"),
        };
        assert_private(&error.to_string());
        assert_private(&format!("{error:?}"));
    }
}

#[test]
fn facilitator_privacy_client_debug_keeps_endpoint_without_url_values() {
    let url = format!("https://{MARKER}:{MARKER}@example.test:8443/v2?key={MARKER}#{MARKER}");
    let client = FacilitatorClient::new(&url);
    let debug = format!("{client:?}");
    assert_private(&debug);
    assert!(debug.contains("https://example.test:8443/v2"));
    assert!(debug.contains("retry_config"));
    assert_eq!(client.base_url(), url);
}

#[tokio::test]
async fn facilitator_privacy_transport_error_keeps_classification_without_url() {
    let _trace_guard = TRACE_LOCK.lock().await;
    let base = common::dead_url().await;
    let url = format!("{}/v2?credential={MARKER}", base.as_ref());
    let client = FacilitatorClient::new(&url);
    let error = client
        .verify(&payload_for(&requirements()), &requirements())
        .await
        .unwrap_err();
    let FacilitatorError::Request(ref source) = error else {
        panic!("expected transport error");
    };
    assert!(source.is_connect());
    assert_private(&error.to_string());
    assert_private(&format!("{error:?}"));
    assert!(
        source.url().is_none(),
        "request URL retained in error source"
    );
    assert!(std::error::Error::source(&error).is_some());
}

#[tokio::test]
async fn facilitator_privacy_remote_failures_omit_body_and_decoder_values() {
    let _trace_guard = TRACE_LOCK.lock().await;
    for (op, status, body) in [
        ("verify", 503, MARKER.to_owned()),
        ("verify", 200, json!({"isValid": MARKER}).to_string()),
        ("settle", 503, MARKER.to_owned()),
        ("settle", 200, json!({"success": MARKER}).to_string()),
        ("probe", 200, json!({"kinds": MARKER}).to_string()),
    ] {
        let reply = body.clone();
        let app = Router::new().fallback(move || {
            let reply = reply.clone();
            async move { (StatusCode::from_u16(status).unwrap(), reply) }
        });
        let client = FacilitatorClient::new(common::serve(app).await);
        let buffer = LogBuffer::default();
        let writer = buffer.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_env_filter("kite_x402_axum=debug")
            .without_time()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        // 将订阅器绑定Future的每次poll，避免异步调度脱离线程局部捕获范围。
        let error = async {
            match op {
                "verify" => client
                    .verify(&payload_for(&requirements()), &requirements())
                    .await
                    .map(|_| ()),
                "settle" => client
                    .settle(&payload_for(&requirements()), &requirements())
                    .await
                    .map(|_| ()),
                _ => client.probe().await,
            }
        }
        .with_subscriber(subscriber)
        .await
        .unwrap_err();
        let FacilitatorError::BadResponse {
            op: actual,
            status: actual_status,
            body: ref detail,
        } = error
        else {
            panic!("expected response error");
        };
        assert_eq!((actual, actual_status), (op, status));
        assert!(
            detail.contains(MARKER),
            "fixture did not exercise an echoing error"
        );
        let logs = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
        assert_private(&logs);
        assert_private(&error.to_string());
        assert_private(&format!("{error:?}"));
        if op != "probe" {
            assert!(
                logs.contains("Sending HTTP request to facilitator"),
                "missing request event for {op}/{status}: {logs}"
            );
            assert!(
                logs.contains("body_bytes="),
                "missing body metadata for {op}/{status}: {logs}"
            );
            if status == 200 {
                assert!(logs.contains("category=Data"));
                assert!(logs.contains("line=") && logs.contains("column="));
            }
        }
    }
}

#[tokio::test]
async fn facilitator_privacy_control_preserves_retries_raw_fields_and_success() {
    let _trace_guard = TRACE_LOCK.lock().await;
    let mocks = Mocks::start().await;
    let client = FacilitatorClient::new(&mocks.facilitator_url).with_retry_config(
        RetryConfig::new(2, Duration::from_millis(1), Duration::from_millis(2)),
    );
    let reqs = requirements();
    let payload = payload_for(&reqs);
    mocks.facilitator.set_verify(Reply::Raw {
        status: 503,
        body: "maintenance".into(),
    });
    let error = client.verify(&payload, &reqs).await.unwrap_err();
    assert!(
        matches!(error, FacilitatorError::BadResponse { status: 503, body, .. } if body == "maintenance")
    );
    assert_eq!(mocks.facilitator.verify_count(), 3);
    mocks.facilitator.set_settle(Reply::Raw {
        status: 503,
        body: "unconfirmed".into(),
    });
    assert!(client.settle(&payload, &reqs).await.is_err());
    assert_eq!(mocks.facilitator.settle_count(), 1);
    mocks.facilitator.set_verify(verify_ok());
    mocks.facilitator.set_settle(settle_ok(&reqs.network));
    assert!(client.verify(&payload, &reqs).await.unwrap().is_valid);
    assert!(client.settle(&payload, &reqs).await.unwrap().success);
    let sent = mocks.facilitator.verify_requests.lock().unwrap();
    assert_eq!(
        sent[0]["paymentPayload"],
        serde_json::to_value(&payload).unwrap()
    );
    assert_eq!(
        sent[0]["paymentRequirements"],
        serde_json::to_value(&reqs).unwrap()
    );
}
