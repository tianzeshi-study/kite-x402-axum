//! Payment header rejection must not copy decoded values into diagnostics.

use std::{
    io::{self, Write},
    sync::{Arc, Mutex},
};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use kite_x402_axum::wire::decode_payment_payload;
use serde_json::{json, Value};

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

fn capture_logs(operation: impl FnOnce()) -> String {
    let buffer = LogBuffer::default();
    let writer = buffer.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .without_time()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    // 使用当前线程的订阅器，避免并行测试全局设置或读取其它请求的日志。
    tracing::subscriber::with_default(subscriber, operation);
    let bytes = buffer.0.lock().unwrap().clone();
    String::from_utf8(bytes).unwrap()
}

fn sample() -> Value {
    json!({
        "x402Version": 2,
        "accepted": {
            "scheme": "exact", "network": "eip155:2368", "amount": "1000",
            "asset": "0xabc", "payTo": "0xdef", "maxTimeoutSeconds": 60
        },
        "payload": {"signature": "synthetic-public-fixture"}
    })
}

fn assert_private_rejection(body: &Value, marker: &str) {
    let bytes = serde_json::to_vec_pretty(body).unwrap();
    let header = STANDARD.encode(&bytes);
    let error =
        serde_json::from_slice::<kite_x402_axum::types::PaymentPayload>(&bytes).unwrap_err();
    // 先确认夹具会使原始serde错误包含输入值，不能用本来就安全的错误冒充回归。
    assert!(error.to_string().contains(marker));
    let output = capture_logs(|| {
        let failure = decode_payment_payload(&header).unwrap_err();
        assert_eq!(failure.to_string(), "invalid x402 header value");
    });
    assert!(output.contains("Failed to parse JSON payment payload"));
    assert!(
        !output.contains(marker),
        "decoded payment marker appeared in diagnostic log"
    );
    assert!(
        !output.contains(&header),
        "raw payment header appeared in diagnostic log"
    );
    assert!(output.contains("category=Data"));
    assert!(output.contains(&format!("line={}", error.line())));
    assert!(output.contains(&format!("column={}", error.column())));
}

#[test]
fn wire_log_privacy_rejects_string_version_without_echoing_it() {
    let marker = ["fixture", "version", "private", "value"].join("-");
    let mut body = sample();
    body["x402Version"] = json!(marker);
    assert_private_rejection(&body, &marker);
}

#[test]
fn wire_log_privacy_rejects_string_timeout_without_echoing_it() {
    let marker = ["fixture", "timeout", "private", "value"].join("-");
    let mut body = sample();
    body["accepted"]["maxTimeoutSeconds"] = json!(marker);
    assert_private_rejection(&body, &marker);
}

#[test]
fn wire_log_privacy_rejects_top_level_string_without_echoing_it() {
    let marker = ["fixture", "root", "private", "value"].join("-");
    assert_private_rejection(&json!(marker), &marker);
}

#[test]
fn wire_log_privacy_rejects_empty_header_without_echoing_it() {
    let output = capture_logs(|| {
        let failure = decode_payment_payload("").unwrap_err();
        assert_eq!(failure.to_string(), "invalid x402 header value");
    });
    assert!(output.contains("Failed to base64-decode payment header"));
    assert!(!output.contains("Failed to parse JSON payment payload"));
}

#[test]
fn wire_log_privacy_preserves_decoder_contract() {
    let body = sample();
    let header = STANDARD.encode(serde_json::to_vec(&body).unwrap());
    let output = capture_logs(|| {
        let decoded = decode_payment_payload(&format!("  {header}\n")).unwrap();
        assert_eq!(serde_json::to_value(decoded).unwrap(), body);
        assert!(decode_payment_payload("not-base64!").is_err());
        assert!(decode_payment_payload(&STANDARD.encode(b"{")).is_err());
        let mut unsupported = body.clone();
        unsupported["x402Version"] = json!(1);
        assert!(decode_payment_payload(&STANDARD.encode(unsupported.to_string())).is_err());
    });
    // 保留可诊断的静态事件与版本拒绝；不要为了隐私把错误日志全部关闭。
    assert!(output.contains("Failed to base64-decode payment header"));
    assert!(output.contains("Failed to parse JSON payment payload"));
    assert!(output.contains("Unsupported x402 payment version"));
}
