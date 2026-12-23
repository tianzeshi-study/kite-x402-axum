//! End-to-end tests: launch the **real `kite-x402-service` binary** as a child
//! process, configured purely through environment variables like a
//! deployment, and talk to it over real TCP with a real HTTP client. Behind it
//! sit a mock facilitator and a mock upstream API (also real HTTP servers).
//!
//! What this covers that the in-process tests cannot: environment parsing and
//! defaults, startup failures and exit codes, the listener, and graceful
//! shutdown on SIGTERM.
//!
//! The mock servers are shared with the library's integration tests.

#[path = "../../kite-x402-axum/tests/common/mod.rs"]
mod common;

use std::{
    io::{Read, Write},
    net::{TcpListener as StdListener, TcpStream},
    process::{Child, Command, ExitStatus, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::post,
    Router,
};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use common::{
    encode_payload, payload_for, payment_header, settle_failed, settle_ok, verify_invalid, Mocks,
    Reply, UpstreamReply, PAYER, TX_HASH,
};
use kite_x402_axum::{
    types::PaymentRequirements, verify_signature_at, SIGNATURE_HEADER, TIMESTAMP_HEADER,
};
use serde_json::{json, Value};
use tokio::sync::Semaphore;

const BIN: &str = env!("CARGO_BIN_EXE_kite-x402-service");
const PAY_TO: &str = "0xE2E0000000000000000000000000000000000E2E";
const WEBHOOK_SECRET: &str = "fixture-webhook-secret-with-at-least-32-bytes";

#[derive(Clone, Debug)]
struct CapturedWebhook {
    headers: HeaderMap,
    body: Vec<u8>,
}

#[derive(Default)]
struct WebhookReceiver {
    requests: Mutex<Vec<CapturedWebhook>>,
    fail_first_settlement: AtomicBool,
    fail_all_settlements: AtomicBool,
    first_response_gate: Option<Arc<Semaphore>>,
}

async fn capture_webhook(
    State(receiver): State<Arc<WebhookReceiver>>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    let payload: Value = serde_json::from_slice(&body).unwrap();
    let fail = payload["event_type"] == "payment_settled"
        && (receiver.fail_all_settlements.load(Ordering::SeqCst)
            || receiver
                .fail_first_settlement
                .compare_exchange(true, false, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok());
    let first_request = {
        let mut requests = receiver.requests.lock().unwrap();
        let first_request = requests.is_empty();
        requests.push(CapturedWebhook {
            headers,
            body: body.to_vec(),
        });
        first_request
    };
    if let Some(gate) = receiver
        .first_response_gate
        .as_ref()
        .filter(|_| first_request)
    {
        let _permit = gate.acquire().await.unwrap();
    }
    if fail {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::NO_CONTENT
    }
}

async fn start_webhook_receiver(fail_first_settlement: bool) -> (String, Arc<WebhookReceiver>) {
    start_webhook_receiver_with(WebhookReceiver {
        fail_first_settlement: AtomicBool::new(fail_first_settlement),
        ..Default::default()
    })
    .await
}

async fn start_webhook_receiver_with(receiver: WebhookReceiver) -> (String, Arc<WebhookReceiver>) {
    let receiver = Arc::new(receiver);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = Router::new()
        .route("/events", post(capture_webhook))
        .with_state(Arc::clone(&receiver));
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{address}/events"), receiver)
}

async fn wait_for_webhook_count(receiver: &WebhookReceiver, count: usize) {
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        if receiver.requests.lock().unwrap().len() >= count {
            return;
        }
        assert!(Instant::now() < deadline, "timed out waiting for webhooks");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

// ---------------------------------------------------------------------------
// process harness
// ---------------------------------------------------------------------------

fn isolated_service_command() -> Command {
    let mut command = Command::new(BIN);
    command.env_clear();
    // Windows 的套接字提供程序需要 SystemRoot；只恢复系统目录，不继承调用方付款配置。
    #[cfg(windows)]
    if let Some(system_root) = std::env::var_os("SystemRoot") {
        command.env("SystemRoot", system_root);
    }
    command
}

fn free_port() -> u16 {
    StdListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// A running service process, killed on drop so a failing test never leaks it.
struct Service {
    child: Child,
    port: u16,
    http: reqwest::Client,
    logs: Option<std::thread::JoinHandle<String>>,
}

impl Service {
    /// Environment for a working service pointed at `mocks`.
    fn base_env(mocks: &Mocks, port: u16) -> Vec<(String, String)> {
        vec![
            ("PORT".into(), port.to_string()),
            ("PAY_TO".into(), PAY_TO.into()),
            ("UPSTREAM_URL".into(), mocks.upstream_url.clone()),
            ("FACILITATOR_URL".into(), mocks.facilitator_url.clone()),
            ("KITE_NETWORK".into(), "testnet".into()),
            ("RUST_LOG".into(), "off".into()),
        ]
    }

    fn debug_env(mocks: &Mocks, port: u16) -> Vec<(String, String)> {
        let mut env = Self::base_env(mocks, port);
        env.extend([
            (
                "RUST_LOG".into(),
                "kite_x402_service=debug,kite_x402_axum=debug".into(),
            ),
            ("NO_COLOR".into(), "1".into()),
        ]);
        env
    }

    async fn start(env: Vec<(String, String)>) -> Self {
        let port: u16 = env
            .iter()
            .find(|(k, _)| k == "PORT")
            .map(|(_, v)| v.parse().unwrap())
            .unwrap();
        let mut child = isolated_service_command()
            .envs(env)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn service binary");
        let mut stdout = child.stdout.take().unwrap();
        // Drain logs continuously so DEBUG output cannot block the service on a full pipe.
        let logs = std::thread::spawn(move || {
            let mut output = String::new();
            stdout.read_to_string(&mut output).unwrap();
            output
        });
        let mut svc = Self {
            child,
            port,
            logs: Some(logs),
            // Never follow redirects or use system proxies: we test the service as-is.
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .timeout(Duration::from_secs(10))
                .build()
                .unwrap(),
        };
        svc.wait_until_ready().await;
        svc
    }

    async fn start_with(mocks: &Mocks) -> Self {
        Self::start(Self::base_env(mocks, free_port())).await
    }

    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }

    fn stop_and_read_logs(mut self) -> String {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
        self.logs.take().unwrap().join().unwrap()
    }

    async fn wait_until_ready(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                panic!(
                    "service exited during startup with {status}: {}",
                    self.stderr_so_far()
                );
            }
            if self.http.get(self.url("/healthz")).send().await.is_ok() {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "service did not become ready in 20s"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    fn stderr_so_far(&mut self) -> String {
        let mut out = String::new();
        if let Some(mut e) = self.child.stderr.take() {
            let _ = e.read_to_string(&mut out);
        }
        out
    }

    async fn get(&self, path: &str) -> reqwest::Response {
        self.http.get(self.url(path)).send().await.unwrap()
    }

    /// Unpaid probe -> requirements, then the paid request with `method`/`body`.
    async fn pay(&self, method: &str, path: &str, body: Option<Vec<u8>>) -> reqwest::Response {
        let reqs = self.requirements(path).await;
        let mut req = self
            .http
            .request(method.parse().unwrap(), self.url(path))
            .header("PAYMENT-SIGNATURE", payment_header(&reqs));
        if let Some(b) = body {
            req = req.body(b);
        }
        req.send().await.unwrap()
    }

    async fn pay_get(&self, path: &str) -> reqwest::Response {
        self.pay("GET", path, None).await
    }

    async fn requirements(&self, path: &str) -> PaymentRequirements {
        let resp = self.get(path).await;
        assert_eq!(resp.status(), 402, "probe of {path} must be challenged");
        let challenge = header_json(&resp, "payment-required");
        serde_json::from_value(challenge["accepts"][0].clone()).unwrap()
    }

    /// Asks the process to stop like a container runtime would and waits for it.
    #[cfg(unix)]
    fn terminate(&mut self) -> ExitStatus {
        let status = Command::new("kill")
            .args(["-TERM", &self.child.id().to_string()])
            .status()
            .unwrap();
        assert!(status.success());
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(s) = self.child.try_wait().unwrap() {
                return s;
            }
            assert!(
                Instant::now() < deadline,
                "service did not stop within 10s of SIGTERM"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(logs) = self.logs.take() {
            let _ = logs.join();
        }
    }
}

fn header_json(resp: &reqwest::Response, name: &str) -> Value {
    let raw = resp
        .headers()
        .get(name)
        .unwrap_or_else(|| panic!("missing {name}"))
        .to_str()
        .unwrap();
    serde_json::from_slice(&STANDARD.decode(raw).unwrap()).unwrap()
}

/// Runs the binary expecting it to fail at startup; returns (status, stderr).
fn run_expecting_failure(env: Vec<(&str, &str)>) -> (ExitStatus, String) {
    let out = isolated_service_command()
        .envs(env)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("spawn service binary");
    (
        out.status,
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

// ===========================================================================
// Payment webhooks
// ===========================================================================

#[cfg(windows)]
#[tokio::test]
async fn windows_service_harness_keeps_host_configuration_isolated() {
    const PROBE: &str = "KITE_WINDOWS_ENV_ISOLATION_PROBE";
    if std::env::var_os(PROBE).is_none() {
        // 在独立测试进程里注入错误配置，避免改写并行测试共用的父进程环境。
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "windows_service_harness_keeps_host_configuration_isolated",
                "--nocapture",
            ])
            .env(PROBE, "1")
            .env("PAYMENT_REPLAY_CACHE_SIZE", "invalid-host-value")
            .env("SETTLEMENT_DATABASE_URL", "invalid-host-database")
            .output()
            .expect("run isolated Windows environment probe");
        assert!(
            output.status.success(),
            "isolated environment probe failed: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    assert_eq!(
        std::env::var("PAYMENT_REPLAY_CACHE_SIZE").unwrap(),
        "invalid-host-value"
    );
    assert_eq!(
        std::env::var("SETTLEMENT_DATABASE_URL").unwrap(),
        "invalid-host-database"
    );
    let mocks = Mocks::start().await;
    let service = Service::start_with(&mocks).await;
    assert_eq!(service.get("/healthz").await.status(), 200);
    assert_eq!(service.pay_get("/v1/items").await.status(), 200);
    assert_eq!(mocks.facilitator.verify_count(), 1);
    assert_eq!(mocks.facilitator.settle_count(), 1);
}

fn webhook_env(mocks: &Mocks, url: String) -> Vec<(String, String)> {
    let mut env = Service::base_env(mocks, free_port());
    env.extend([
        ("WEBHOOK_URLS".into(), url),
        ("WEBHOOK_SECRET".into(), WEBHOOK_SECRET.into()),
    ]);
    env
}

fn prometheus_sample(body: &str, name: &str) -> Option<u64> {
    body.lines()
        .filter_map(|line| line.split_once(' '))
        .find_map(|(metric, value)| (metric == name).then(|| value.parse().unwrap()))
}

async fn wait_for_prometheus(svc: &Service, matches: impl Fn(&str) -> bool) -> String {
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        let text = svc.get("/metrics/prometheus").await.text().await.unwrap();
        if matches(&text) {
            return text;
        }
        assert!(Instant::now() < deadline, "unexpected metrics:\n{text}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn prometheus_counts_webhook_delivery_abandoned_after_failure() {
    const METRIC: &str = "kite_x402_webhook_abandoned_total";
    let mocks = Mocks::start().await;
    let (url, receiver) = start_webhook_receiver(true).await;
    let mut env = webhook_env(&mocks, url);
    env.push(("WEBHOOK_MAX_RETRIES".into(), "0".into()));
    let svc = Service::start(env).await;

    let text = svc.get("/metrics/prometheus").await.text().await.unwrap();
    assert_eq!(prometheus_sample(&text, METRIC), Some(0));
    assert_eq!(svc.pay_get("/v1/forecast").await.status(), 200);
    let text = wait_for_prometheus(&svc, |text| prometheus_sample(text, METRIC) == Some(1)).await;
    assert!(text.contains(&format!("# TYPE {METRIC} counter\n")));
    assert_eq!(receiver.requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn webhook_events_are_signed_retried_and_isolated_from_payment_responses() {
    let mocks = Mocks::start().await;
    let (webhook_url, receiver) = start_webhook_receiver(true).await;
    let svc = Service::start(webhook_env(&mocks, webhook_url)).await;

    let challenge = svc.get("/v1/forecast?private=do-not-forward").await;
    assert_eq!(challenge.status(), 402);
    let challenged = svc.pay_get("/v1/forecast").await;
    assert_eq!(challenged.status(), 200);

    wait_for_webhook_count(&receiver, 2).await;
    let requests = receiver.requests.lock().unwrap().clone();
    assert_eq!(requests.len(), 2, "settlement should retry once after 503");
    for request in &requests {
        let timestamp: u64 = request.headers[TIMESTAMP_HEADER]
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        let signature = request.headers[SIGNATURE_HEADER].to_str().unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!(verify_signature_at(
            WEBHOOK_SECRET,
            timestamp,
            &request.body,
            signature,
            now,
            30,
        ));
    }

    let events: Vec<Value> = requests
        .iter()
        .map(|request| serde_json::from_slice(&request.body).unwrap())
        .collect();
    assert_eq!(events[0]["event_type"], "payment_settled");
    assert_eq!(events[0]["tx_hash"], TX_HASH);
    assert_eq!(events[0]["payer"], PAYER);
    assert_eq!(events[1]["event_id"], events[0]["event_id"]);
    assert!(events
        .iter()
        .all(|event| event.get("payment_signature").is_none()));

    let metrics: Value = svc.get("/metrics").await.json().await.unwrap();
    assert_eq!(metrics["webhooks"]["enabled"], true);
    assert_eq!(metrics["webhooks"]["queued"], 0);
    assert_eq!(metrics["webhooks"]["in_flight"], 0);
    assert_eq!(metrics["webhooks"]["attempts_total"], 2);
    assert_eq!(metrics["webhooks"]["delivered_total"], 1);
    assert_eq!(metrics["webhooks"]["failed_attempts_total"], 1);
    assert_eq!(metrics["webhooks"]["abandoned_total"], 0);
    let metrics_text = metrics.to_string();
    assert!(!metrics_text.contains(WEBHOOK_SECRET));
    assert!(!metrics_text.contains("fixture-webhook"));
}

#[tokio::test]
async fn webhook_delivers_to_healthy_receivers_while_a_slow_receiver_is_busy() {
    let mocks = Mocks::start().await;
    let gate = Arc::new(Semaphore::new(0));
    let (slow_url, slow) = start_webhook_receiver_with(WebhookReceiver {
        first_response_gate: Some(Arc::clone(&gate)),
        ..Default::default()
    })
    .await;
    let (healthy_url, healthy) = start_webhook_receiver(false).await;
    let svc = Service::start(webhook_env(&mocks, format!("{slow_url},{healthy_url}"))).await;

    let first = svc.pay_get("/v1/forecast").await;
    assert_eq!(first.status(), 200);
    wait_for_webhook_count(&slow, 1).await;

    tokio::time::timeout(Duration::from_secs(3), async {
        let second = svc.pay_get("/v1/forecast").await;
        assert_eq!(second.status(), 200);
        wait_for_webhook_count(&healthy, 2).await;
    })
    .await
    .expect("the healthy receiver should get the settlement before the slow receiver times out");

    let healthy_event: Value =
        serde_json::from_slice(&healthy.requests.lock().unwrap()[1].body).unwrap();
    assert_eq!(healthy_event["event_type"], "payment_settled");
    assert_eq!(healthy_event["tx_hash"], TX_HASH);
    assert_eq!(slow.requests.lock().unwrap().len(), 1);

    gate.add_permits(1);
    wait_for_webhook_count(&slow, 2).await;
    let slow_event: Value = serde_json::from_slice(&slow.requests.lock().unwrap()[1].body).unwrap();
    assert_eq!(slow_event["event_id"], healthy_event["event_id"]);
}

#[tokio::test]
async fn webhook_skips_requests_rejected_before_the_payment_gate() {
    let mocks = Mocks::start().await;
    let (url, receiver) = start_webhook_receiver(false).await;
    let mut env = webhook_env(&mocks, url);
    env.extend([
        ("RATE_LIMIT_RPS".into(), "0.001".into()),
        ("RATE_LIMIT_BURST".into(), "1".into()),
    ]);
    let svc = Service::start(env).await;

    let response = svc.pay_get("/v1/forecast").await;
    assert_eq!(response.status(), 429);
    assert!(mocks.timeline().is_empty());
    tokio::time::sleep(Duration::from_millis(500)).await;
    let requests = receiver.requests.lock().unwrap();
    assert!(requests.is_empty());
}

#[tokio::test]
async fn webhook_reports_a_failed_settlement_with_the_verified_payer() {
    let mocks = Mocks::start().await;
    mocks.facilitator.set_settle(settle_failed(
        "settlement declined",
        kite_x402_axum::KITE_TESTNET.network,
    ));
    let (url, receiver) = start_webhook_receiver(false).await;
    let svc = Service::start(webhook_env(&mocks, url)).await;

    let response = svc.pay_get("/v1/forecast").await;
    assert_eq!(response.status(), 402);
    assert_eq!(mocks.facilitator.settle_count(), 1);
    wait_for_webhook_count(&receiver, 1).await;
    let requests = receiver.requests.lock().unwrap();
    let event: Value = serde_json::from_slice(&requests[0].body).unwrap();
    assert_eq!(event["event_type"], "payment_failed");
    assert_eq!(event["payer"], PAYER);
    assert_eq!(event["network"], kite_x402_axum::KITE_TESTNET.network);
    assert!(event["tx_hash"].is_null());
}

// ===========================================================================
// HTTP header privacy
// ===========================================================================

#[tokio::test]
async fn debug_header_logs_protect_credentials_during_paid_requests() {
    let mocks = Mocks::start().await;
    let mut reply = UpstreamReply::json(200);
    reply.headers.extend([
        (
            "set-cookie".into(),
            "session=fixture-session; HttpOnly".into(),
        ),
        (
            "set-cookie".into(),
            "refresh=fixture-refresh; HttpOnly".into(),
        ),
        ("x-response-secret".into(), "fixture-response-secret".into()),
    ]);
    mocks.upstream.set_reply(reply);
    let mut env = Service::debug_env(&mocks, free_port());
    env.extend([
        (
            "UPSTREAM_AUTH_HEADER".into(),
            "X-Upstream-Credential".into(),
        ),
        (
            "UPSTREAM_AUTH_VALUE".into(),
            "fixture-injected-credential".into(),
        ),
    ]);
    let svc = Service::start(env).await;
    let challenge = svc.get("/v1/forecast").await;
    assert_eq!(challenge.status(), 402);
    let required_header = challenge.headers()["payment-required"]
        .to_str()
        .unwrap()
        .to_owned();
    let requirements =
        serde_json::from_value(header_json(&challenge, "payment-required")["accepts"][0].clone())
            .unwrap();
    let signature_header = payment_header(&requirements);
    let mut receipt_header = String::new();

    for payment_name in ["PAYMENT-SIGNATURE", "X-PAYMENT"] {
        let paid = svc
            .http
            .get(svc.url("/v1/forecast"))
            .header(payment_name, &signature_header)
            .header("Authorization", "Bearer fixture-buyer-credential")
            .header("Cookie", "session=fixture-buyer-cookie")
            .header("X-Custom-Credential", "fixture-custom-credential")
            .header("X-Upstream-Credential", "fixture-overridden-credential")
            .header("X-Request-Id", "paid-header-log-test")
            .send()
            .await
            .unwrap();
        assert_eq!(paid.status(), 200);
        assert_eq!(paid.headers()["x-request-id"], "paid-header-log-test");
        assert_eq!(
            paid.headers()["x-response-secret"],
            "fixture-response-secret"
        );
        let cookies: Vec<_> = paid
            .headers()
            .get_all("set-cookie")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(
            cookies,
            [
                "session=fixture-session; HttpOnly",
                "refresh=fixture-refresh; HttpOnly"
            ]
        );
        receipt_header = paid.headers()["payment-response"]
            .to_str()
            .unwrap()
            .to_owned();
        assert_eq!(header_json(&paid, "payment-response")["success"], true);
        assert_eq!(
            paid.json::<Value>().await.unwrap(),
            json!({ "upstream": true })
        );

        let seen = mocks.upstream.last();
        assert_eq!(seen.header("x-request-id"), Some("paid-header-log-test"));
        assert_eq!(
            seen.header("authorization"),
            Some("Bearer fixture-buyer-credential")
        );
        assert_eq!(seen.header("cookie"), Some("session=fixture-buyer-cookie"));
        assert_eq!(
            seen.header("x-custom-credential"),
            Some("fixture-custom-credential")
        );
        assert_eq!(
            seen.header("x-upstream-credential"),
            Some("fixture-injected-credential")
        );
        assert_eq!(seen.header("payment-signature"), None);
        assert_eq!(seen.header("x-payment"), None);
    }
    assert_eq!(mocks.facilitator.verify_count(), 2);
    assert_eq!(mocks.upstream.count(), 2);
    assert_eq!(mocks.facilitator.settle_count(), 2);

    let logs = svc.stop_and_read_logs();
    assert!(logs.contains("header_names="));
    assert!(logs.contains("response_header_names="));
    for name in [
        "authorization",
        "cookie",
        "payment-signature",
        "x-payment",
        "set-cookie",
        "x-custom-credential",
        "x-response-secret",
    ] {
        assert!(
            logs.contains(name),
            "missing diagnostic header name: {name}"
        );
    }
    for secret in [
        "fixture-",
        &required_header,
        &signature_header,
        &receipt_header,
    ] {
        assert!(
            !logs.contains(secret),
            "HTTP header value leaked into service logs"
        );
    }
    assert!(logs.contains("status=200"));
    assert!(logs.contains("status=402"));
    assert!(logs.contains("request_id=paid-header-log-test"));
    assert!(logs.contains("Payment settled successfully on-chain"));
}

#[tokio::test]
async fn debug_header_logs_protect_credentials_on_rejected_and_failed_requests() {
    let mocks = Mocks::start().await;
    let svc = Service::start(Service::debug_env(&mocks, free_port())).await;
    for payment_name in ["PAYMENT-SIGNATURE", "X-PAYMENT"] {
        let rejected = svc
            .http
            .get(svc.url("/v1/forecast"))
            .header(payment_name, "fixture-malformed-payment")
            .header("Authorization", "Bearer fixture-rejected-credential")
            .send()
            .await
            .unwrap();
        assert_eq!(rejected.status(), 402);
        assert_eq!(
            header_json(&rejected, "payment-required")["error"],
            "Invalid payment signature"
        );
    }
    assert!(mocks.timeline().is_empty());
    let requirements = svc.requirements("/v1/forecast").await;
    let signature_header = payment_header(&requirements);
    for status in [401, 500] {
        let mut reply = UpstreamReply::json(status);
        reply
            .headers
            .push(("set-cookie".into(), "error=fixture-error-cookie".into()));
        mocks.upstream.set_reply(reply);
        let failed = svc
            .http
            .get(svc.url("/v1/forecast"))
            .header("PAYMENT-SIGNATURE", &signature_header)
            .header("Authorization", "Bearer fixture-failed-credential")
            .send()
            .await
            .unwrap();
        assert_eq!(failed.status().as_u16(), status);
        assert_eq!(failed.headers()["set-cookie"], "error=fixture-error-cookie");
        assert!(failed.headers().get("payment-response").is_none());
        assert_eq!(
            failed.json::<Value>().await.unwrap(),
            json!({ "upstream": true })
        );
    }
    assert_eq!(mocks.facilitator.verify_count(), 2);
    assert_eq!(mocks.upstream.count(), 2);
    assert_eq!(mocks.facilitator.settle_count(), 0);
    let logs = svc.stop_and_read_logs();
    assert!(!logs.contains("fixture-"));
    assert!(!logs.contains(&signature_header));
    for status in [402, 401, 500] {
        assert!(logs.contains(&format!("status={status}")));
    }
    assert!(logs.contains("HTTP request client error"));
    assert!(logs.contains("HTTP request failed (server error)"));
}

#[tokio::test]
async fn debug_header_logs_omit_repeated_and_non_utf8_values() {
    let mocks = Mocks::start().await;
    let mut reply = UpstreamReply::json(200);
    reply.headers.push((
        "x-binary-response".into(),
        "fixture-response-\u{00ff}".into(),
    ));
    mocks.upstream.set_reply(reply);
    let svc = Service::start(Service::debug_env(&mocks, free_port())).await;
    let requirements = svc.requirements("/v1/forecast").await;
    let paid = svc
        .http
        .get(svc.url("/v1/forecast"))
        .header("PAYMENT-SIGNATURE", payment_header(&requirements))
        .header("X-Multiple", "fixture-first-value")
        .header("X-Multiple", "fixture-second-value")
        .header("Proxy-Authorization", "Basic fixture-proxy-credential")
        .header("Content-Type", "application/x-fixture-private-type")
        .header(
            "X-Binary-Request",
            reqwest::header::HeaderValue::from_bytes(b"fixture-request-\xff\xfe").unwrap(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(paid.status(), 200);
    assert_eq!(
        paid.headers()["x-binary-response"].as_bytes(),
        b"fixture-response-\xc3\xbf"
    );
    assert_eq!(
        paid.json::<Value>().await.unwrap(),
        json!({ "upstream": true })
    );
    let seen = mocks.upstream.last();
    assert_eq!(
        seen.header_all("x-multiple"),
        ["fixture-first-value", "fixture-second-value"]
    );
    // The shared recording mock decodes request headers with from_utf8_lossy.
    assert_eq!(
        seen.header("x-binary-request"),
        Some("fixture-request-\u{fffd}\u{fffd}")
    );
    assert_eq!(
        seen.header("content-type"),
        Some("application/x-fixture-private-type")
    );
    assert_eq!(mocks.facilitator.verify_count(), 1);
    assert_eq!(mocks.facilitator.settle_count(), 1);
    let logs = svc.stop_and_read_logs();
    assert!(!logs.contains("fixture-"));
    for name in [
        "x-multiple",
        "x-binary-request",
        "x-binary-response",
        "proxy-authorization",
        "content-type",
    ] {
        assert!(
            logs.contains(name),
            "missing diagnostic header name: {name}"
        );
    }
    assert!(logs.contains("status=200"));
}

// ===========================================================================
// the happy path, end to end
// ===========================================================================

#[tokio::test]
async fn healthz_is_free_and_never_contacts_the_backends() {
    let mocks = Mocks::start().await;
    let svc = Service::start_with(&mocks).await;

    let resp = svc.get("/healthz").await;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.json::<Value>().await.unwrap(),
        json!({
            "ok": true,
            "network": "eip155:2368",
            "asset": "pieUSD",
            "price": "$0.001",
        })
    );
    assert!(mocks.timeline().is_empty());
}

#[tokio::test]
async fn well_known_x402_publishes_the_payment_surface_without_contacting_the_backends() {
    let mocks = Mocks::start().await;
    let port = free_port();
    let mut env = Service::base_env(&mocks, port);
    env.push(("PRICE_USD".into(), "0.01".into()));
    env.push(("EXTRA_PAYMENT_OPTIONS".into(), "mainnet:$0.002".into()));
    let svc = Service::start(env).await;

    let resp = svc.get("/.well-known/x402").await;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers().get("cache-control").unwrap(), "no-store");
    // It sits on the same router as `/healthz`, so it gets the same headers.
    assert_eq!(
        resp.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
    assert_eq!(
        resp.json::<Value>().await.unwrap(),
        json!({
            "x402Version": 2,
            "scheme": "exact",
            "networks": ["eip155:2368", "eip155:2366"],
            "assets": [
                {
                    "network": "eip155:2368",
                    "address": "0x38129cf4CE5E183eFF248F42A7D345Bb1B47621A",
                    "symbol": "pieUSD",
                    "decimals": 18,
                    "name": "pieUSD",
                    "version": "1",
                },
                {
                    "network": "eip155:2366",
                    "address": "0x7aB6f3ed87C42eF0aDb67Ed95090f8bF5240149e",
                    "symbol": "USDC.e",
                    "decimals": 6,
                    "name": "Bridged USDC (Kite AI)",
                    "version": "2",
                },
            ],
            "payTo": PAY_TO,
            "price": "$0.01",
            "description": "Paid API access via Kite x402",
            "quote": {
                "endpoint": "/.well-known/x402/quote",
                "parameters": ["method", "path"],
            },
            "extraPaymentOptions": [{"network": "eip155:2366", "price": "$0.002"}],
        })
    );
    // The advertised endpoint must resolve on this very router.
    let quote = svc
        .get("/.well-known/x402/quote?method=POST&path=/v1/x")
        .await;
    assert_eq!(quote.status(), 200);
    // Unmetered and off the critical path: neither backend heard anything.
    assert!(mocks.timeline().is_empty());
}

#[tokio::test]
async fn public_discovery_routes_link_to_the_effective_quotes() {
    let mocks = Mocks::start().await;
    let mut env = Service::base_env(&mocks, free_port());
    env.extend([
        ("ROUTE_PRICES_REQUIRE_MATCH".into(), "true".into()),
        (
            "ROUTE_PRICES_USD".into(),
            json!([
                {"method": "GET", "path": "/v1/forecast", "price": "0.002"},
                {"method": "POST", "path": "/v1/reports/{id}", "price": "0.03"},
                {"method": "POST", "path": "/v1/internal", "price": "0.10"},
            ])
            .to_string(),
        ),
        (
            "X402_DISCOVERY_ROUTES".into(),
            r#"[{"method":"GET","path":"/v1/forecast"},{"method":"POST","path":"/v1/reports/a%20b"}]"#.into(),
        ),
    ]);
    let svc = Service::start(env).await;
    let discovery = svc.get("/.well-known/x402").await;
    assert_eq!(discovery.status(), 200);
    assert_eq!(discovery.headers()["cache-control"], "no-store");
    let document: Value = discovery.json().await.unwrap();
    assert_eq!(
        document["routes"],
        json!([
            {"method": "GET", "path": "/v1/forecast"},
            {"method": "POST", "path": "/v1/reports/a%20b"},
        ])
    );
    let endpoint = document["quote"]["endpoint"].as_str().unwrap();
    for (target, amount) in document["routes"]
        .as_array()
        .unwrap()
        .iter()
        .zip(["2000000000000000", "30000000000000000"])
    {
        let method = target["method"].as_str().unwrap();
        let path = target["path"].as_str().unwrap();
        let quote = svc
            .http
            .get(svc.url(endpoint))
            .query(&[("method", method), ("path", path)])
            .send()
            .await
            .unwrap();
        assert_eq!(quote.status(), 200);
        let quote: Value = quote.json().await.unwrap();
        assert_eq!(quote["accepts"][0]["amount"], amount);
        let challenge = svc
            .http
            .request(method.parse().unwrap(), svc.url(path))
            .send()
            .await
            .unwrap();
        assert_eq!(challenge.status(), 402);
        assert_eq!(
            quote["accepts"],
            header_json(&challenge, "payment-required")["accepts"]
        );
    }
    assert!(mocks.timeline().is_empty());
}

#[tokio::test]
async fn livez_is_free_and_reports_uptime() {
    let mocks = Mocks::start().await;
    let svc = Service::start_with(&mocks).await;

    let resp = svc.get("/livez").await;
    assert_eq!(resp.status(), 200);
    let body = resp.json::<Value>().await.unwrap();
    assert_eq!(body["status"], "ok");
    assert!(body["uptime_seconds"].as_u64().is_some());
    assert!(mocks.timeline().is_empty());
}

#[tokio::test]
async fn metrics_is_free_and_reports_real_activity() {
    let mocks = Mocks::start().await;
    let svc = Service::start_with(&mocks).await;

    let resp = svc.get("/metrics").await;
    assert_eq!(resp.status(), 200);
    let body = resp.json::<Value>().await.unwrap();
    assert_eq!(body["status"], "ok");
    assert!(body["total_requests"].as_u64().unwrap() >= 2);
    assert!(body["successful_requests"].as_u64().unwrap() >= 1);
    assert_eq!(body["server_errors"], 0);
    assert!(mocks.timeline().is_empty());
}

#[tokio::test]
async fn readyz_probes_facilitator_and_returns_status() {
    let mocks = Mocks::start().await;
    let svc = Service::start_with(&mocks).await;

    let resp = svc.get("/readyz").await;
    assert_eq!(resp.status(), 200);
    let body = resp.json::<Value>().await.unwrap();
    assert_eq!(body["status"], "ready");
    assert_eq!(body["facilitator"], "ok");
    assert_eq!(body["network"], "eip155:2368");
    assert_eq!(body["networks"], json!(["eip155:2368"]));
}

#[tokio::test]
async fn readyz_checks_global_extra_networks_in_one_probe() {
    use std::sync::atomic::Ordering;

    let mocks = Mocks::start().await;
    for version in [1, 2] {
        let (facilitator_url, hits) = counting_facilitator(json!([
            {"x402Version": 2, "scheme": "exact", "network": "eip155:2368"},
            {"x402Version": version, "scheme": "exact", "network": "eip155:2366"}
        ]))
        .await;
        let env = env_with(
            Service::base_env(&mocks, free_port()),
            "FACILITATOR_URL",
            &facilitator_url,
        );
        let env = env_with(env, "EXTRA_PAYMENT_OPTIONS", "mainnet:0.002,mainnet:0.003");
        let svc = Service::start(env).await;

        let resp = svc.get("/readyz").await;
        assert_eq!(resp.status(), if version == 2 { 200 } else { 503 });
        let body = resp.json::<Value>().await.unwrap();
        assert_eq!(body["networks"], json!(["eip155:2366", "eip155:2368"]));
        if version == 2 {
            assert_eq!(body["network"], "eip155:2368");
        } else {
            assert!(body["error"].as_str().unwrap().contains("eip155:2366"));
        }
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert_eq!(svc.get("/healthz").await.status(), 200);
    }
}

#[tokio::test]
async fn readyz_checks_only_networks_offered_by_paid_routes() {
    let mocks = Mocks::start().await;
    let (facilitator_url, _) = counting_facilitator(json!([
        {"x402Version": 2, "scheme": "exact", "network": "eip155:2368"}
    ]))
    .await;
    let exact = json!({
        "method": "GET", "path": "/v1/summary", "price": "0.02", "extra_payment_options": []
    });
    for (strict, global_extras, route_extras, expected) in [
        (true, "mainnet:0.03", Some(json!([])), 200),
        (true, "mainnet:0.03", None, 503),
        (
            true,
            "",
            Some(json!([{"network": "mainnet", "price": "0.06"}])),
            503,
        ),
        (false, "mainnet:0.03", Some(json!([])), 503),
    ] {
        let mut rule = json!({"method": "GET", "path": "/v1/reports/{id}", "price": "0.05"});
        if let Some(extras) = route_extras {
            rule["extra_payment_options"] = extras;
        }
        let mut env = Service::base_env(&mocks, free_port());
        env.extend([
            ("FACILITATOR_URL".into(), facilitator_url.clone()),
            ("EXTRA_PAYMENT_OPTIONS".into(), global_extras.into()),
            ("ROUTE_PRICES_REQUIRE_MATCH".into(), strict.to_string()),
            ("ROUTE_PRICES_USD".into(), json!([exact, rule]).to_string()),
        ]);
        let svc = Service::start(env).await;

        let resp = svc.get("/readyz").await;
        let status = resp.status();
        let body = resp.json::<Value>().await.unwrap();
        assert_eq!(status, expected, "strict={strict}, {rule}: {body}");
        if expected == 200 {
            assert_eq!(body["network"], "eip155:2368");
            assert_eq!(body["networks"], json!(["eip155:2368"]));
        } else {
            assert_eq!(body["networks"], json!(["eip155:2366", "eip155:2368"]));
            assert!(body["error"].as_str().unwrap().contains("eip155:2366"));
        }
    }
}

#[tokio::test]
async fn readyz_returns_503_when_facilitator_is_down_while_healthz_stays_200() {
    let mocks = Mocks::start().await;
    let mut env = Service::base_env(&mocks, free_port());
    for (k, v) in env.iter_mut() {
        if k == "FACILITATOR_URL" {
            *v = "http://127.0.0.1:1".into();
        }
    }
    let svc = Service::start(env).await;

    let healthz = svc.get("/healthz").await;
    assert_eq!(healthz.status(), 200);

    let readyz = svc.get("/readyz").await;
    assert_eq!(readyz.status(), 503);
    let body = readyz.json::<Value>().await.unwrap();
    assert_eq!(body["status"], "not_ready");
    assert_eq!(body["facilitator"], "unreachable");
    assert!(body["error"].as_str().is_some());
}

#[tokio::test]
async fn unknown_routes_outside_v1_are_404_and_free() {
    let mocks = Mocks::start().await;
    let svc = Service::start_with(&mocks).await;

    assert_eq!(svc.get("/nope").await.status(), 404);
    assert_eq!(svc.get("/").await.status(), 404);
    assert!(mocks.timeline().is_empty());
}

#[tokio::test]
async fn full_pay_per_call_flow_over_real_http() {
    let mocks = Mocks::start().await;
    let svc = Service::start_with(&mocks).await;

    // 1. unpaid request -> 402 challenge
    let unpaid = svc.get("/v1/forecast?latitude=52.52&longitude=13.41").await;
    assert_eq!(unpaid.status(), 402);
    assert_eq!(unpaid.headers()["cache-control"], "no-store");
    let challenge = header_json(&unpaid, "payment-required");
    assert_eq!(
        challenge["resource"]["url"],
        svc.url("/v1/forecast?latitude=52.52&longitude=13.41")
    );
    assert_eq!(challenge["accepts"][0]["payTo"], PAY_TO);
    assert_eq!(challenge["accepts"][0]["network"], "eip155:2368");
    assert!(
        mocks.timeline().is_empty(),
        "a challenge must be free of side effects"
    );

    // 2. paid request -> 200 + receipt + upstream body
    let reqs: PaymentRequirements =
        serde_json::from_value(challenge["accepts"][0].clone()).unwrap();
    let paid = svc
        .http
        .get(svc.url("/v1/forecast?latitude=52.52&longitude=13.41"))
        .header("PAYMENT-SIGNATURE", payment_header(&reqs))
        .send()
        .await
        .unwrap();
    assert_eq!(paid.status(), 200);
    assert_eq!(paid.headers()["cache-control"], "private");
    let receipt = header_json(&paid, "payment-response");
    assert_eq!(receipt["success"], true);
    assert_eq!(receipt["transaction"], TX_HASH);
    assert_eq!(receipt["payer"], PAYER);
    assert_eq!(
        paid.json::<Value>().await.unwrap(),
        json!({ "upstream": true })
    );

    // 3. side effects, in the right order, exactly once each
    assert_eq!(mocks.timeline(), vec!["verify", "upstream", "settle"]);
    assert_eq!(
        mocks.upstream.last().path_and_query,
        "/forecast?latitude=52.52&longitude=13.41",
        "/v1 stripped, query preserved"
    );
}

#[test]
fn settlement_queries_refuse_invalid_listener_ports() {
    for port in ["0", "65536", "invalid"] {
        let (status, stderr) = run_expecting_failure(vec![
            ("PAY_TO", PAY_TO),
            ("UPSTREAM_URL", "http://127.0.0.1:1"),
            ("SETTLEMENT_QUERY_PORT", port),
        ]);
        assert!(!status.success(), "accepted invalid port {port}");
        assert!(
            stderr.contains("SETTLEMENT_QUERY_PORT must be an integer"),
            "{stderr}"
        );
    }
}

#[test]
fn settlement_queries_refuse_to_share_the_gate_port() {
    // The gate binds 0.0.0.0:PORT, which already covers loopback, so a query
    // listener on the same number can never bind. The process must say that up
    // front instead of failing as a socket error after the gate is listening.
    let (status, stderr) = run_expecting_failure(vec![
        ("PAY_TO", PAY_TO),
        ("UPSTREAM_URL", "http://127.0.0.1:1"),
        ("PORT", "8402"),
        ("SETTLEMENT_QUERY_PORT", "8402"),
    ]);
    assert!(!status.success(), "a shared port must refuse to start");
    assert!(
        stderr.contains("SETTLEMENT_QUERY_PORT must differ from PORT (8402)"),
        "{stderr}"
    );
}

#[test]
fn refuses_an_invalid_settlement_ledger_capacity() {
    for value in ["0", "99", "1000001", "abc"] {
        let (status, stderr) = run_expecting_failure(vec![
            ("PAY_TO", PAY_TO),
            ("UPSTREAM_URL", "http://127.0.0.1:1"),
            ("SETTLEMENT_LEDGER_CAPACITY", value),
        ]);
        assert!(!status.success(), "accepted invalid capacity {value}");
        assert!(
            stderr
                .contains("SETTLEMENT_LEDGER_CAPACITY must be an integer between 100 and 1000000"),
            "{value}: {stderr}"
        );
    }
}

#[tokio::test]
async fn settlement_queries_are_disabled_on_the_payment_port() {
    let mocks = Mocks::start().await;
    let svc = Service::start_with(&mocks).await;
    assert_eq!(svc.get("/settlements").await.status(), 404);
    assert!(mocks.timeline().is_empty());
}

#[tokio::test]
async fn settlement_queries_show_recent_and_hash_indexed_attempts() {
    let mocks = Mocks::start().await;
    let query_port = free_port();
    let mut public_port = free_port();
    while public_port == query_port {
        public_port = free_port();
    }
    let mut env = Service::base_env(&mocks, public_port);
    env.extend([
        ("SETTLEMENT_QUERY_PORT".into(), query_port.to_string()),
        ("FACILITATOR_TIMEOUT_MS".into(), "500".into()),
        (
            "ROUTE_PRICES_USD".into(),
            r#"[{"method":"GET","path":"/v1/forecast","price":"0.002"}]"#.into(),
        ),
    ]);
    let svc = Service::start(env).await;
    let recent_url = format!("http://127.0.0.1:{query_port}/settlements");
    let tx_url = format!("{recent_url}/eip155:2368/{TX_HASH}");

    assert_eq!(svc.get("/settlements").await.status(), 404);
    let blocked = svc
        .http
        .get(&recent_url)
        .header("host", "merchant.example")
        .send()
        .await
        .unwrap();
    assert_eq!(blocked.status(), 403);
    assert_eq!(blocked.headers()["cache-control"], "no-store");
    let unpaid = svc.get("/v1/forecast").await;
    assert_eq!(unpaid.status(), 402);
    let recent = svc.http.get(&recent_url).send().await.unwrap();
    assert_eq!(recent.status(), 200);
    assert_eq!(recent.headers()["cache-control"], "no-store");
    assert_eq!(recent.json::<Value>().await.unwrap(), json!([]));
    assert_eq!(svc.http.get(&tx_url).send().await.unwrap().status(), 404);
    assert!(mocks.timeline().is_empty());

    assert_eq!(svc.pay_get("/v1/forecast").await.status(), 200);
    let stored = svc.http.get(&tx_url).send().await.unwrap();
    assert_eq!(stored.status(), 200);
    let stored = stored.json::<Value>().await.unwrap();
    assert_eq!(stored["status"], "reported_success");
    assert_eq!(stored["network"], "eip155:2368");
    assert_eq!(stored["transaction"], TX_HASH);
    assert_eq!(stored["payer"], PAYER);
    assert_eq!(stored["pay_to"], PAY_TO);
    assert_eq!(stored["amount_atomic"], "2000000000000000");
    assert!(stored.get("reconciliation").is_none());

    mocks
        .facilitator
        .set_verify(Reply::Json(json!({ "isValid": true })));
    mocks.facilitator.set_settle(Reply::Delayed(
        Duration::from_secs(10),
        json!({ "success": false }),
    ));
    let requirements = svc.requirements("/v1/forecast").await;
    let payer = "0x11223344556677889900AABBCCDDEEFF00112233";
    let nonce = format!("0x{}", "AB".repeat(32));
    let amount = "20000000000000000000";
    let mut payment = payload_for(&requirements);
    payment.payload["authorization"] = json!({
        "from": payer,
        "to": requirements.pay_to,
        "value": amount,
        "nonce": nonce,
    });
    let signed = svc
        .http
        .get(svc.url("/v1/forecast"))
        .header("PAYMENT-SIGNATURE", encode_payload(&payment))
        .send()
        .await
        .unwrap();
    assert_eq!(signed.status(), 402);
    assert!(header_json(&signed, "payment-response")
        .get("reconciliation")
        .is_none());
    let latest = svc
        .http
        .get(format!("{recent_url}?limit=1"))
        .send()
        .await
        .unwrap();
    assert_eq!(latest.status(), 200);
    let latest = latest.json::<Vec<Value>>().await.unwrap();
    assert_eq!(latest.len(), 1);
    assert_eq!(latest[0]["status"], "unconfirmed");
    assert_eq!(latest[0]["transaction"], Value::Null);
    assert_eq!(latest[0]["amount_atomic"], requirements.amount);
    assert!(!latest[0].as_object().unwrap().contains_key("error_reason"));
    assert_eq!(
        latest[0]["reconciliation"],
        json!({
            "network": requirements.network,
            "asset": requirements.asset.to_ascii_lowercase(),
            "payer": payer.to_ascii_lowercase(),
            "pay_to": PAY_TO.to_ascii_lowercase(),
            "amount_atomic": amount,
            "nonce": nonce.to_ascii_lowercase(),
        })
    );
    assert_eq!(
        mocks.timeline(),
        ["verify", "upstream", "settle", "verify", "upstream", "settle"]
    );

    let timestamp = stored["timestamp_secs"].as_u64().unwrap();
    let successful = svc
        .http
        .get(format!(
            "{recent_url}?status=reported_success&since={timestamp}&before={}&limit=1",
            timestamp + 1,
        ))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(successful, json!([stored]));
    let summary = svc
        .http
        .get(format!("{recent_url}/summary"))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(summary["status_counts"]["unconfirmed"], 1);
    assert_eq!(summary["status_counts"]["reported_success"], 1);
    assert_eq!(summary["status_counts"]["confirmed"], 0);
    assert_eq!(summary["reported_success_volumes"], summary["volumes"]);
    assert_eq!(summary["confirmed_volumes"], json!([]));
    assert_eq!(
        svc.http
            .get(format!("{recent_url}/id/1"))
            .send()
            .await
            .unwrap()
            .status(),
        404,
    );

    for url in [
        format!("{recent_url}?limit=0"),
        format!("{recent_url}?limit=101"),
        format!("{recent_url}?since=10&before=10"),
        format!("{recent_url}?since=-1"),
        format!("{recent_url}?before=253402300800"),
        format!("{recent_url}?status=verifying"),
        format!("{recent_url}/id/0"),
        format!("{recent_url}/id/invalid"),
        format!("{recent_url}/eip155:2368/bad-hash"),
    ] {
        assert_eq!(svc.http.get(url).send().await.unwrap().status(), 400);
    }
    assert_eq!(mocks.facilitator.settle_count(), 2);

    #[cfg(unix)]
    {
        let mut svc = svc;
        assert!(svc.terminate().success());
        assert!(svc.http.get(&recent_url).send().await.is_err());
    }
}

async fn isolated_settlement_database() -> (sqlx::PgPool, reqwest::Url, String) {
    let mut db_url =
        reqwest::Url::parse(&std::env::var("SETTLEMENT_TEST_DATABASE_URL").unwrap()).unwrap();
    let admin = sqlx::PgPool::connect(db_url.as_str()).await.unwrap();
    let schema = format!(
        "kite_test_{}_{:x}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    sqlx::query(&format!("CREATE SCHEMA {schema}"))
        .execute(&admin)
        .await
        .unwrap();
    db_url
        .query_pairs_mut()
        .append_pair("options[search_path]", &schema);
    (admin, db_url, schema)
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL server; see SETTLEMENT_TEST_DATABASE_URL"]
async fn durable_settlement_cursor_preserves_microseconds_and_breaks_timestamp_ties() {
    let (admin, db_url, schema) = isolated_settlement_database().await;
    let mocks = Mocks::start().await;
    let query_port = free_port();
    let mut port = free_port();
    while port == query_port {
        port = free_port();
    }
    let mut env = Service::base_env(&mocks, port);
    env.extend([
        ("SETTLEMENT_DATABASE_URL".into(), db_url.to_string()),
        ("SETTLEMENT_QUERY_PORT".into(), query_port.to_string()),
    ]);
    let svc = Service::start(env).await;
    let journal = sqlx::PgPool::connect(db_url.as_str()).await.unwrap();
    sqlx::query(
        "INSERT INTO kite_x402_settlement_v1
            (id, network, asset, payer, pay_to, nonce, amount_atomic, state, lease_until, updated_at)
         SELECT id, 'eip155:2368', 'token', 'payer', 'recipient', id::text, 7, state,
            NOW() + INTERVAL '1 hour', TIMESTAMPTZ '2023-11-14 22:13:20+00' + age
         FROM (VALUES
            (1, 'confirmed', INTERVAL '3 microseconds'),
            (2, 'confirmed', INTERVAL '2 microseconds'),
            (3, 'confirmed', INTERVAL '2 microseconds'),
            (4, 'confirmed', INTERVAL '1 microsecond'),
            (5, 'upstream_failed', INTERVAL '4 microseconds'),
            (6, 'confirmed', INTERVAL '1 second'),
            (7, 'confirmed', INTERVAL '-1 microsecond')
         ) AS fixture(id, state, age)",
    )
    .execute(&journal)
    .await
    .unwrap();

    let url = format!("http://127.0.0.1:{query_port}/settlements");
    let filters = "status=confirmed&since=1700000000&before=1700000001";
    let mut cursor = None;
    for (limit, expected, has_more) in [
        (1, &[1][..], true),
        (2, &[3, 2][..], true),
        (2, &[4][..], false),
    ] {
        let mut request_url = format!("{url}?{filters}&limit={limit}");
        if let Some(position) = &cursor {
            request_url.push_str(&format!("&cursor={position}"));
        }
        let page = svc.http.get(request_url).send().await.unwrap();
        assert_eq!(page.status(), 200);
        cursor = page
            .headers()
            .get("x-next-cursor")
            .map(|next| next.to_str().unwrap().to_owned());
        assert_eq!(cursor.is_some(), has_more);
        let entries = page.json::<Vec<Value>>().await.unwrap();
        assert_eq!(
            entries
                .iter()
                .map(|entry| entry["id"].as_i64().unwrap())
                .collect::<Vec<_>>(),
            expected
        );
        assert!(entries
            .iter()
            .all(|entry| entry["timestamp_secs"] == 1700000000));
    }
    for cursor in [
        "v1.m.1",
        "v1.p.1700000000000000.0",
        "v1.p.9223372036854775807.1",
    ] {
        let invalid = svc
            .http
            .get(format!("{url}?cursor={cursor}"))
            .send()
            .await
            .unwrap();
        assert_eq!(invalid.status(), 400, "{cursor}");
    }

    drop(svc);
    journal.close().await;
    sqlx::query(&format!("DROP SCHEMA {schema} CASCADE"))
        .execute(&admin)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL server; see SETTLEMENT_TEST_DATABASE_URL"]
async fn durable_settlement_survives_timeout_and_crash_across_replicas() {
    use axum::{extract::State, routing::post, Json, Router};
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };

    const SIGNER: &str = "0x1111111111111111111111111111111111111111";
    const USED: &str = "0x98de503528ee59b575ef0c0a2576a82497bfc029a5685b209e9ec333479b10a5";
    const TRANSFER: &str = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
    const AMOUNT: &str = "20000000000000000000";
    let (admin, db_url, schema) = isolated_settlement_database().await;

    let rpc_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rpc_url = format!("http://{}", rpc_listener.local_addr().unwrap());
    let chain_has_payment = Arc::new(AtomicBool::new(false));
    let rpc_unavailable = Arc::new(AtomicBool::new(false));
    let reported_mined = Arc::new(AtomicBool::new(false));
    type RpcState = (Arc<AtomicBool>, Arc<AtomicBool>, Arc<AtomicBool>);
    let rpc = Router::new().route("/", post(|State((has_payment, unavailable, reported_mined)): State<RpcState>, Json(req): Json<Value>| async move {
        if unavailable.load(Ordering::SeqCst) {
            return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({})));
        }
        let signer_topic = format!("0x{:0>64}", &SIGNER[2..]);
        let pay_to = PAY_TO.to_ascii_lowercase();
        let pay_to_topic = format!("0x{:0>64}", &pay_to[2..]);
        let asset = kite_x402_axum::kite::KITE_TESTNET.asset_address.to_ascii_lowercase();
        let block_hash = format!("0x{:064x}", 9001);
        let method = req["method"].as_str().unwrap();
        let params = &req["params"];
        let visible = has_payment.load(Ordering::SeqCst);
        let reported_nonce = [19, 21].into_iter().find(|nonce| params[0] == format!("0x{nonce:064x}"));
        let reported_mined = reported_mined.load(Ordering::SeqCst);
        let first_nonce = format!("0x{:064x}", 17);
        let second_nonce = format!("0x{:064x}", 18);
        let second_tx = format!("0x{:064x}", 18);
        let (nonce, tx) = if let Some(nonce) = reported_nonce {
            let hash = format!("0x{nonce:064x}");
            (hash.clone(), hash)
        } else if params[0]["topics"][2] == second_nonce || params[0] == second_tx {
            (second_nonce, second_tx)
        } else {
            (first_nonce, TX_HASH.to_owned())
        };
        let event = json!({"address": asset, "topics": [USED, signer_topic, nonce],
            "removed": false, "transactionHash": tx, "blockHash": block_hash,
            "blockNumber": "0x111", "logIndex": "0x1"});
        let token_amount = if reported_nonce == Some(21) { 1 } else { AMOUNT.parse::<u128>().unwrap() };
        let result = match method {
            "eth_chainId" => json!("0x940"),
            "eth_blockNumber" if visible => json!("0x130"),
            "eth_blockNumber" if reported_mined => json!("0x11d"),
            "eth_blockNumber" => json!("0x110"),
            "eth_getLogs" if visible => {
                assert_eq!(params[0]["address"], asset);
                assert_eq!(params[0]["topics"][1], signer_topic);
                let start = params[0]["fromBlock"].as_str().unwrap();
                let start = i64::from_str_radix(&start[2..], 16).unwrap();
                assert!(start <= 0x111, "journal must preserve the pre-submit range");
                json!([event])
            }
            "eth_getLogs" => json!([]),
            "eth_getBlockByNumber" if visible || reported_mined => {
                assert_eq!(params, &json!(["0x111", false]));
                json!({"number": "0x111", "hash": block_hash})
            }
            "eth_getTransactionReceipt" if visible || (reported_mined && reported_nonce.is_some()) => json!({"transactionHash": tx,
                "blockHash": block_hash, "blockNumber": "0x111", "status": "0x1", "logs": [
                    event, {"address": asset, "topics": [TRANSFER, signer_topic, pay_to_topic],
                    "data": format!("0x{token_amount:064x}")}
                ]}),
            "eth_getTransactionReceipt" => Value::Null,
            _ => panic!("unexpected RPC method: {method}"),
        };
        (StatusCode::OK, Json(json!({"jsonrpc": "2.0", "id": req["id"], "result": result})))
    })).with_state((Arc::clone(&chain_has_payment), Arc::clone(&rpc_unavailable), Arc::clone(&reported_mined)));
    let rpc_task = tokio::spawn(async move { axum::serve(rpc_listener, rpc).await.unwrap() });

    let mocks = Mocks::start().await;
    mocks
        .facilitator
        .set_verify(Reply::Json(json!({"isValid": true, "payer": SIGNER})));
    mocks
        .facilitator
        .set_settle(Reply::Delayed(Duration::from_secs(3), json!({})));
    let (webhook_url, receiver) = start_webhook_receiver(false).await;
    let settings = |port, query, timeout: &str| {
        let mut env = Service::base_env(&mocks, port);
        env.extend([
            ("SETTLEMENT_DATABASE_URL".into(), db_url.to_string()),
            ("SETTLEMENT_TESTNET_RPC_URL".into(), rpc_url.clone()),
            ("SETTLEMENT_QUERY_PORT".into(), u16::to_string(&query)),
            ("FACILITATOR_TIMEOUT_MS".into(), timeout.into()),
            ("PRICE_USD".into(), "20".into()),
        ]);
        env
    };
    let port_a = free_port();
    let port_b = free_port();
    let query_a = free_port();
    let query_b = free_port();
    let mut settings_a = settings(port_a, query_a, "500");
    settings_a.extend([
        ("WEBHOOK_URLS".into(), webhook_url),
        ("WEBHOOK_SECRET".into(), WEBHOOK_SECRET.into()),
    ]);
    let a = Service::start(settings_a).await;
    let b = Service::start(settings(port_b, query_b, "5000")).await;
    let path = "/v1/durable";
    let req = a.requirements(path).await;
    assert_eq!(req.amount, AMOUNT);
    let signed = |nonce: u8| {
        let mut payload = payload_for(&req);
        payload.payload = json!({"signature": "fixture", "authorization": {
            "from": SIGNER, "to": PAY_TO, "value": AMOUNT, "nonce": format!("0x{nonce:064x}")
        }});
        encode_payload(&payload)
    };
    let first = signed(17);
    let second = signed(18);
    let first_request = a.http.get(a.url(path)).header("PAYMENT-SIGNATURE", &first);
    let replay_request = b.http.get(b.url(path)).header("PAYMENT-SIGNATURE", &first);
    let winner_task = tokio::spawn(first_request.send());
    tokio::time::timeout(Duration::from_secs(3), async {
        while mocks.facilitator.verify_count() == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let rejected = replay_request.send().await;
    let winner = winner_task.await.unwrap();
    let mut statuses = [
        winner.unwrap().status().as_u16(),
        rejected.unwrap().status().as_u16(),
    ];
    statuses.sort_unstable();
    assert_eq!(statuses, [402, 409]);
    assert_eq!(mocks.timeline(), ["verify", "upstream", "settle"]);
    let recent_url = format!("http://127.0.0.1:{query_a}/settlements");
    let pending = a
        .http
        .get(format!("{recent_url}?status=settling"))
        .send()
        .await
        .unwrap()
        .json::<Vec<Value>>()
        .await
        .unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0]["status"], "settling");
    assert!(pending[0]["transaction"].is_null());
    assert_eq!(pending[0]["reconciliation"]["amount_atomic"], AMOUNT);
    let attempt_url = format!("{recent_url}/id/{}", pending[0]["id"].as_i64().unwrap());
    let by_id = a.http.get(&attempt_url).send().await.unwrap();
    assert_eq!(by_id.headers()["cache-control"], "no-store");
    assert_eq!(by_id.json::<Value>().await.unwrap(), pending[0]);
    let pending_summary = a
        .http
        .get(format!("{recent_url}/summary"))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(pending_summary["status_counts"]["settling"], 1);
    assert_eq!(pending_summary["status_counts"]["confirmed"], 0);
    assert_eq!(pending_summary["failed_count"], 0);
    assert_eq!(pending_summary["successful_count"], 0);
    wait_for_webhook_count(&receiver, 1).await;
    {
        let requests = receiver.requests.lock().unwrap();
        let event: Value = serde_json::from_slice(&requests[0].body).unwrap();
        assert_eq!(event["event_type"], "payment_failed");
        assert_eq!(event["amount_atomic"], AMOUNT);
        assert_eq!(event["payer"], SIGNER);
        assert!(event["tx_hash"].is_null());
    }

    let in_flight = b.http.get(b.url(path)).header("PAYMENT-SIGNATURE", &second);
    let paid_task = tokio::spawn(in_flight.send());
    tokio::time::timeout(Duration::from_secs(3), async {
        while mocks.facilitator.settle_count() < 2 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    drop(b); // SIGKILL after the mock receives /settle and before it sends a receipt.
    assert!(paid_task.await.unwrap().is_err());
    drop(a);
    chain_has_payment.store(true, Ordering::SeqCst);
    rpc_unavailable.store(true, Ordering::SeqCst);
    // Age the pending attempts while both replicas are down, including one
    // legacy attempt with no separate settlement start time.
    let journal = sqlx::PgPool::connect(db_url.as_str()).await.unwrap();
    let scheduled = sqlx::query(
        "UPDATE kite_x402_settlement_v1 SET next_check_at = NOW(),
         settlement_started_at = CASE WHEN nonce = $1 THEN NULL ELSE NOW() - INTERVAL '20 minutes' END,
         updated_at = CASE WHEN nonce = $1 THEN NOW() - INTERVAL '16 minutes' ELSE NOW() END
         WHERE state = 'settling'",
    )
    .bind(format!("0x{:064x}", 17))
    .execute(&journal)
    .await
    .unwrap();
    assert_eq!(scheduled.rows_affected(), 2);
    let restarted = Service::start(settings(port_a, query_a, "500")).await;
    let metrics = wait_for_prometheus(&restarted, |text| {
        prometheus_sample(text, "kite_x402_reconciliation_pending") == Some(2)
            && prometheus_sample(text, "kite_x402_reconciliation_rpc_errors_total") == Some(2)
    })
    .await;
    assert_eq!(
        prometheus_sample(&metrics, "kite_x402_reconciliation_snapshot_up"),
        Some(1)
    );
    assert!(
        prometheus_sample(
            &metrics,
            "kite_x402_reconciliation_oldest_pending_age_seconds"
        )
        .unwrap()
            >= 1200
    );
    rpc_unavailable.store(false, Ordering::SeqCst);
    // Expire the retry lease to exercise recovery without waiting 90 seconds.
    sqlx::query(
        "UPDATE kite_x402_settlement_v1 SET next_check_at = NOW() WHERE state = 'settling'",
    )
    .execute(&journal)
    .await
    .unwrap();
    let entries = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let entries = restarted
                .http
                .get(&recent_url)
                .send()
                .await
                .unwrap()
                .json::<Vec<Value>>()
                .await
                .unwrap();
            if entries.len() == 2 && entries.iter().all(|e| e["status"] == "confirmed") {
                break entries;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    assert!(entries.iter().any(|entry| entry["transaction"] == TX_HASH));
    assert!(entries.iter().all(|entry| entry["amount_atomic"] == AMOUNT));
    let metrics = wait_for_prometheus(&restarted, |text| {
        prometheus_sample(text, "kite_x402_reconciliation_pending") == Some(0)
    })
    .await;
    assert_eq!(
        prometheus_sample(
            &metrics,
            "kite_x402_reconciliation_oldest_pending_age_seconds"
        ),
        Some(0)
    );
    assert_eq!(
        prometheus_sample(&metrics, "kite_x402_reconciliation_rpc_errors_total"),
        Some(2)
    );
    let confirmed = restarted
        .http
        .get(&attempt_url)
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(confirmed["id"], pending[0]["id"]);
    assert_eq!(confirmed["status"], "confirmed");
    assert_eq!(confirmed["transaction"], TX_HASH);
    let timestamp = confirmed["timestamp_secs"].as_u64().unwrap();
    let filtered = restarted
        .http
        .get(format!(
            "{recent_url}?status=confirmed&since={timestamp}&before={}",
            timestamp + 1,
        ))
        .send()
        .await
        .unwrap()
        .json::<Vec<Value>>()
        .await
        .unwrap();
    assert!(filtered.contains(&confirmed));
    let no_longer_pending = restarted
        .http
        .get(format!("{recent_url}?status=settling"))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(no_longer_pending, json!([]));
    for payment in [first, second] {
        let response = restarted
            .http
            .get(restarted.url(path))
            .header("PAYMENT-SIGNATURE", payment)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 409);
    }
    let summary = restarted
        .http
        .get(format!("{recent_url}/summary"))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(summary["successful_count"], 2);
    assert_eq!(summary["status_counts"]["settling"], 0);
    assert_eq!(summary["status_counts"]["reported_success"], 0);
    assert_eq!(summary["status_counts"]["confirmed"], 2);
    assert_eq!(
        summary["volumes"][0]["amount_atomic"],
        "40000000000000000000"
    );
    assert_eq!(summary["volumes"][0]["network"], "eip155:2368");
    assert_eq!(
        mocks.timeline(),
        ["verify", "upstream", "settle", "verify", "upstream", "settle"]
    );

    // A successful facilitator receipt is tracked separately from the two
    // attempts the reconciliation worker confirmed with chain proof.
    chain_has_payment.store(false, Ordering::SeqCst);
    mocks.facilitator.set_settle(Reply::Json(json!({
        "success": true,
        "network": req.network,
        "transaction": format!("0x{:064x}", 19),
        "payer": SIGNER,
        "amount": AMOUNT,
    })));
    let receipt = restarted
        .http
        .get(restarted.url(path))
        .header("PAYMENT-SIGNATURE", signed(19))
        .send()
        .await
        .unwrap();
    assert_eq!(receipt.status(), 200);
    let summary = restarted
        .http
        .get(format!("{recent_url}/summary"))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(summary["status_counts"]["reported_success"], 1);
    assert_eq!(summary["status_counts"]["confirmed"], 2);
    assert_eq!(summary["successful_count"], 3);
    assert_eq!(
        summary["volumes"][0]["amount_atomic"],
        "60000000000000000000"
    );

    // A receipt hash with surrounding whitespace must settle like a clean one:
    // the gate accepts the shape and the journal stores the trimmed hash.
    chain_has_payment.store(false, Ordering::SeqCst);
    let padded_hash = format!("0x{:064x}", 21);
    mocks.facilitator.set_settle(Reply::Json(json!({
        "success": true,
        "network": req.network,
        "transaction": format!("  {padded_hash}  "),
        "payer": SIGNER,
        "amount": AMOUNT,
    })));
    let padded = restarted
        .http
        .get(restarted.url(path))
        .header("PAYMENT-SIGNATURE", signed(21))
        .send()
        .await
        .unwrap();
    assert_eq!(padded.status(), 200);
    let stored = restarted
        .http
        .get(format!("{recent_url}/{}/{padded_hash}", req.network))
        .send()
        .await
        .unwrap();
    assert_eq!(
        stored.status(),
        200,
        "the journal must store the trimmed transaction hash"
    );
    let summary = restarted
        .http
        .get(format!("{recent_url}/summary"))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(summary["status_counts"]["reported_success"], 2);
    assert_eq!(summary["successful_count"], 4);
    assert_eq!(
        summary["reported_success_volumes"][0]["amount_atomic"],
        "40000000000000000000"
    );
    assert_eq!(
        summary["confirmed_volumes"][0]["amount_atomic"],
        "40000000000000000000"
    );
    assert_eq!(
        summary["volumes"][0]["amount_atomic"],
        "80000000000000000000"
    );

    // Both hashes now have deep receipts. Mark one schedule NULL to exercise
    // rows left behind by older versions and release the other retry lease.
    reported_mined.store(true, Ordering::SeqCst);
    let scheduled = sqlx::query(
        "UPDATE kite_x402_settlement_v1 SET next_check_at = CASE WHEN transaction_hash = $1
         THEN NULL ELSE NOW() END WHERE state = 'reported_success'",
    )
    .bind(&padded_hash)
    .execute(&journal)
    .await
    .unwrap();
    assert_eq!(scheduled.rows_affected(), 2);
    let summary = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let summary = restarted
                .http
                .get(format!("{recent_url}/summary"))
                .send()
                .await
                .unwrap()
                .json::<Value>()
                .await
                .unwrap();
            if summary["status_counts"]["reported_success"] == 0 {
                break summary;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(summary["status_counts"]["confirmed"], 3);
    assert_eq!(summary["status_counts"]["transfer_mismatch"], 1);
    assert_eq!(summary["successful_count"], 3);
    assert_eq!(summary["failed_count"], 1);
    assert_eq!(summary["reported_success_volumes"], json!([]));
    assert_eq!(summary["confirmed_volumes"], summary["volumes"]);
    assert_eq!(
        summary["volumes"][0]["amount_atomic"],
        "60000000000000000000"
    );
    for (hash, expected) in [
        (format!("0x{:064x}", 19), "confirmed"),
        (padded_hash, "transfer_mismatch"),
    ] {
        let entry = restarted
            .http
            .get(format!("{recent_url}/{}/{hash}", req.network))
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap();
        assert_eq!(entry["status"], expected);
        assert_eq!(entry["transaction"], hash);
    }

    drop(restarted);
    journal.close().await;
    sqlx::query(&format!("DROP SCHEMA {schema} CASCADE"))
        .execute(&admin)
        .await
        .unwrap();
    rpc_task.abort();
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL server; see SETTLEMENT_TEST_DATABASE_URL"]
async fn durable_settlement_webhook_outbox_survives_replica_loss() {
    use axum::Json;

    const SIGNER: &str = "0x1111111111111111111111111111111111111111";
    let (admin, db_url, schema) = isolated_settlement_database().await;
    let journal = sqlx::PgPool::connect(db_url.as_str()).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rpc_url = format!("http://{}", listener.local_addr().unwrap());
    let rpc = Router::new().route(
        "/",
        post(|Json(req): Json<Value>| async move {
            let result = match req["method"].as_str().unwrap() {
                "eth_chainId" => json!("0x940"),
                "eth_blockNumber" => json!("0x111"),
                "eth_getLogs" => json!([]),
                "eth_getTransactionReceipt" => Value::Null,
                method => panic!("unexpected RPC method: {method}"),
            };
            Json(json!({"jsonrpc": "2.0", "id": req["id"], "result": result}))
        }),
    );
    let rpc_task = tokio::spawn(async move { axum::serve(listener, rpc).await.unwrap() });
    let mocks = Mocks::start().await;
    let stalled_response = Arc::new(Semaphore::new(0));
    let (slow_url, slow) = start_webhook_receiver_with(WebhookReceiver {
        first_response_gate: Some(stalled_response.clone()),
        ..Default::default()
    })
    .await;
    let (fast_url, fast) = start_webhook_receiver(false).await;
    let settings = || {
        let mut env = Service::base_env(&mocks, free_port());
        env.extend([
            ("SETTLEMENT_DATABASE_URL".into(), db_url.to_string()),
            ("SETTLEMENT_TESTNET_RPC_URL".into(), rpc_url.clone()),
            (
                "WEBHOOK_URLS".into(),
                format!("{slow_url}?token=private-fixture,{fast_url}"),
            ),
            ("WEBHOOK_SECRET".into(), WEBHOOK_SECRET.into()),
            ("WEBHOOK_MAX_RETRIES".into(), "1".into()),
        ]);
        env
    };
    let a = Service::start(settings()).await;
    let path = "/v1/durable-webhook";
    let req = a.requirements(path).await;
    let signature = |nonce: u8| {
        let mut payload = payload_for(&req);
        payload.payload = json!({"signature": "fixture", "authorization": {
            "from": SIGNER, "to": PAY_TO, "value": req.amount, "nonce": format!("0x{nonce:064x}")
        }});
        encode_payload(&payload)
    };
    mocks
        .facilitator
        .set_verify(Reply::Json(json!({"isValid": true, "payer": SIGNER})));
    mocks.facilitator.set_settle(Reply::Json(json!({
        "success": true, "network": req.network, "transaction": TX_HASH, "payer": SIGNER,
        "amount": req.amount,
    })));
    let pay = |service: &Service, nonce| {
        service
            .http
            .get(service.url(path))
            .header("PAYMENT-SIGNATURE", signature(nonce))
    };
    assert_eq!(pay(&a, 31).send().await.unwrap().status(), 200);
    wait_for_webhook_count(&slow, 1).await;
    wait_for_webhook_count(&fast, 1).await;

    let (state, events, deliveries): (String, i64, i64) = sqlx::query_as(
        "SELECT state, (SELECT count(*) FROM kite_x402_webhook_event_v1),
                (SELECT count(*) FROM kite_x402_webhook_delivery_v1) FROM kite_x402_settlement_v1",
    )
    .fetch_one(&journal)
    .await
    .unwrap();
    assert_eq!(
        (state.as_str(), events, deliveries),
        ("reported_success", 1, 2)
    );
    let keys: Vec<String> =
        sqlx::query_scalar("SELECT target_key FROM kite_x402_webhook_delivery_v1")
            .fetch_all(&journal)
            .await
            .unwrap();
    assert!(keys
        .iter()
        .all(|key| key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit())));

    let b = Service::start(settings()).await;
    tokio::time::sleep(Duration::from_millis(650)).await;
    assert_eq!(
        slow.requests.lock().unwrap().len(),
        1,
        "live lease must exclude replica B"
    );
    drop(a); // Killed after POST, before acknowledgement could be recorded.
    stalled_response.add_permits(1);
    slow.fail_first_settlement.store(true, Ordering::SeqCst);
    let expired = sqlx::query(
        "UPDATE kite_x402_webhook_delivery_v1 SET lease_until = NOW()
                    WHERE outcome IS NULL AND lease_until IS NOT NULL",
    )
    .execute(&journal)
    .await
    .unwrap();
    assert_eq!(expired.rows_affected(), 1);
    wait_for_webhook_count(&slow, 3).await; // reclaimed send fails, then retries successfully
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let outcomes: Vec<(i32, String)> = sqlx::query_as(
                "SELECT attempts, outcome FROM kite_x402_webhook_delivery_v1
                 WHERE outcome IS NOT NULL ORDER BY attempts",
            )
            .fetch_all(&journal)
            .await
            .unwrap();
            if outcomes.len() == 2 {
                assert_eq!(outcomes, [(1, "delivered".into()), (2, "delivered".into())]);
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
    {
        let slow = slow.requests.lock().unwrap();
        let fast = fast.requests.lock().unwrap();
        assert_eq!(
            fast.len(),
            1,
            "retrying one destination must not resend to another"
        );
        assert_ne!(
            fast[0].headers["x-kite-delivery-id"],
            slow[0].headers["x-kite-delivery-id"]
        );
        let event: Value = serde_json::from_slice(&fast[0].body).unwrap();
        assert_eq!(event["event_type"], "payment_settled");
        assert_eq!(event["tx_hash"], TX_HASH);
        assert_eq!(event["amount_atomic"], req.amount);
        assert_eq!(
            event["event_id"],
            fast[0].headers["x-kite-event-id"].to_str().unwrap()
        );
        for attempt in slow.iter().chain(fast.iter()) {
            assert_eq!(
                attempt.headers["x-kite-event-id"],
                fast[0].headers["x-kite-event-id"]
            );
            assert_eq!(attempt.body, fast[0].body);
            let timestamp = attempt.headers[TIMESTAMP_HEADER]
                .to_str()
                .unwrap()
                .parse()
                .unwrap();
            assert!(verify_signature_at(
                WEBHOOK_SECRET,
                timestamp,
                &attempt.body,
                attempt.headers[SIGNATURE_HEADER].to_str().unwrap(),
                timestamp,
                300
            ));
        }
        assert!(slow
            .iter()
            .all(|attempt| attempt.headers["x-kite-delivery-id"]
                == slow[0].headers["x-kite-delivery-id"]));
    }
    assert_eq!(pay(&b, 31).send().await.unwrap().status(), 409);

    slow.fail_all_settlements.store(true, Ordering::SeqCst);
    assert_eq!(pay(&b, 32).send().await.unwrap().status(), 200);
    wait_for_webhook_count(&slow, 5).await;
    wait_for_webhook_count(&fast, 2).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let abandoned: Option<i32> = sqlx::query_scalar(
                "SELECT attempts FROM kite_x402_webhook_delivery_v1 WHERE outcome = 'abandoned'",
            )
            .fetch_optional(&journal)
            .await
            .unwrap();
            if let Some(attempts) = abandoned {
                assert_eq!(attempts, 2, "one attempt and one retry, as configured");
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();

    // Force a failure in the *delivery* insert, after the event and journal
    // updates. Neither may survive that transaction and no 200 may escape.
    sqlx::query("ALTER TABLE kite_x402_webhook_delivery_v1 ADD CONSTRAINT reject_new CHECK (false) NOT VALID")
        .execute(&journal).await.unwrap();
    let rejected = pay(&b, 33).send().await.unwrap();
    assert_eq!(rejected.status(), 402);
    let state: String =
        sqlx::query_scalar("SELECT state FROM kite_x402_settlement_v1 WHERE nonce = $1")
            .bind(format!("0x{:064x}", 33))
            .fetch_one(&journal)
            .await
            .unwrap();
    assert_eq!(state, "settling");
    let event_count: i64 = sqlx::query_scalar("SELECT count(*) FROM kite_x402_webhook_event_v1")
        .fetch_one(&journal)
        .await
        .unwrap();
    assert_eq!(event_count, 2);
    assert_eq!(
        mocks.timeline(),
        [
            "verify", "upstream", "settle", "verify", "upstream", "settle", "verify", "upstream",
            "settle"
        ]
    );

    drop(b);
    journal.close().await;
    sqlx::query(&format!("DROP SCHEMA {schema} CASCADE"))
        .execute(&admin)
        .await
        .unwrap();
    rpc_task.abort();
}

#[tokio::test]
async fn post_bodies_and_headers_travel_through_the_whole_stack() {
    let mocks = Mocks::start().await;
    let svc = Service::start_with(&mocks).await;

    let reqs = svc.requirements("/v1/orders").await;
    let resp = svc
        .http
        .post(svc.url("/v1/orders"))
        .header("PAYMENT-SIGNATURE", payment_header(&reqs))
        .header("content-type", "application/json")
        .header("x-trace", "e2e-42")
        .body(r#"{"sku":"A1","qty":3}"#)
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    let seen = mocks.upstream.last();
    assert_eq!(seen.method, "POST");
    assert_eq!(seen.body, br#"{"sku":"A1","qty":3}"#);
    assert_eq!(seen.header("x-trace"), Some("e2e-42"));
    assert_eq!(
        seen.header("payment-signature"),
        None,
        "the payment must not reach the upstream"
    );
}

#[tokio::test]
async fn upstream_response_headers_and_status_survive_the_trip() {
    let mocks = Mocks::start().await;
    let mut reply = UpstreamReply::json(201);
    reply.headers.push(("x-request-id".into(), "up-7".into()));
    reply.headers.push(("location".into(), "/things/7".into()));
    mocks.upstream.set_reply(reply);
    let svc = Service::start_with(&mocks).await;

    let resp = svc.pay("POST", "/v1/things", Some(b"{}".to_vec())).await;
    assert_eq!(resp.status(), 201);
    assert_eq!(resp.headers()["x-request-id"], "up-7");
    assert_eq!(resp.headers()["location"], "/things/7");
    assert!(resp.headers().contains_key("payment-response"));
}

// ===========================================================================
// money-safety rules, end to end
// ===========================================================================

#[tokio::test]
async fn a_failing_upstream_is_passed_through_and_never_charged() {
    for status in [400u16, 404, 429, 500, 503] {
        let mocks = Mocks::start().await;
        mocks.upstream.set_status(status);
        let svc = Service::start_with(&mocks).await;

        let resp = svc.pay_get("/v1/forecast").await;
        assert_eq!(resp.status().as_u16(), status);
        assert!(resp.headers().get("payment-response").is_none());
        assert_eq!(mocks.facilitator.settle_count(), 0, "{status}");
    }
}

#[tokio::test]
async fn an_unreachable_upstream_is_a_502_and_never_charged() {
    let mocks = Mocks::start().await;
    let dead = common::dead_url().await;
    let mut env = Service::base_env(&mocks, free_port());
    for (k, v) in env.iter_mut() {
        if k == "UPSTREAM_URL" {
            *v = dead.as_ref().to_owned();
        }
    }
    let svc = Service::start(env).await;

    let resp = svc.pay_get("/v1/forecast").await;
    assert_eq!(resp.status(), 502);
    assert_eq!(
        resp.json::<Value>().await.unwrap()["error"],
        "upstream unreachable"
    );
    assert_eq!(mocks.facilitator.settle_count(), 0);
}

#[tokio::test]
async fn a_rejected_payment_is_a_402_and_the_upstream_is_never_called() {
    let mocks = Mocks::start().await;
    mocks
        .facilitator
        .set_verify(verify_invalid(Some("insufficient_funds")));
    let svc = Service::start_with(&mocks).await;

    let resp = svc.pay_get("/v1/forecast").await;
    assert_eq!(resp.status(), 402);
    assert_eq!(
        header_json(&resp, "payment-required")["error"],
        "insufficient_funds"
    );
    assert_eq!(mocks.upstream.count(), 0);
    assert_eq!(mocks.facilitator.settle_count(), 0);
}

#[tokio::test]
async fn a_failed_settlement_withholds_the_upstream_data() {
    let mocks = Mocks::start().await;
    mocks
        .facilitator
        .set_settle(settle_failed("nonce_already_used", "eip155:2368"));
    let svc = Service::start_with(&mocks).await;

    let resp = svc.pay_get("/v1/forecast").await;
    assert_eq!(resp.status(), 402);
    assert_eq!(
        header_json(&resp, "payment-response")["errorReason"],
        "nonce_already_used"
    );
    assert_eq!(resp.json::<Value>().await.unwrap(), json!({}));
}

#[tokio::test]
async fn successful_settlement_returns_the_transaction_hash_without_padding() {
    let mocks = Mocks::start().await;
    mocks.facilitator.set_settle(Reply::Json(json!({
        "success": true,
        "transaction": format!(" \t{TX_HASH}  "),
        "network": "eip155:2368",
    })));
    let svc = Service::start_with(&mocks).await;

    let resp = svc.pay_get("/v1/forecast").await;
    assert_eq!(resp.status(), 200);
    let receipt = header_json(&resp, "payment-response");
    assert_eq!(receipt["success"], true);
    assert_eq!(receipt["transaction"], TX_HASH);
    assert_eq!(mocks.facilitator.settle_count(), 1);
}

#[tokio::test]
async fn a_padded_network_on_a_successful_receipt_is_still_that_network() {
    let mocks = Mocks::start().await;
    mocks.facilitator.set_settle(Reply::Json(json!({
        "success": true,
        "transaction": TX_HASH,
        "network": " eip155:2368 ",
    })));
    let svc = Service::start_with(&mocks).await;

    let resp = svc.pay_get("/v1/forecast").await;
    // The receipt names the network the client paid on; stray whitespace is not
    // a different network. Refusing it here tells a client whose payment already
    // settled on-chain that it failed, and hides data it paid for.
    assert_eq!(resp.status(), 200);
    let receipt = header_json(&resp, "payment-response");
    assert_eq!(receipt["success"], true);
    assert_eq!(receipt["transaction"], TX_HASH);
    assert_eq!(
        resp.json::<Value>().await.unwrap(),
        json!({"upstream": true})
    );

    // A receipt for another chain is still refused: the check is about which
    // network, not about spelling.
    mocks.facilitator.set_settle(Reply::Json(json!({
        "success": true,
        "transaction": TX_HASH,
        "network": "eip155:1",
    })));
    let resp = svc.pay_get("/v1/forecast").await;
    assert_eq!(resp.status(), 402);
    assert_eq!(
        header_json(&resp, "payment-response")["errorReason"],
        "invalid_settlement_receipt"
    );
}

#[tokio::test]
async fn an_invalid_successful_settlement_receipt_withholds_the_upstream_data() {
    let mocks = Mocks::start().await;
    let mut env = Service::base_env(&mocks, free_port());
    env.push(("EXTRA_PAYMENT_OPTIONS".into(), "mainnet:$0.05".into()));
    let svc = Service::start(env).await;
    let challenge = svc.get("/v1/forecast").await;
    let challenge = header_json(&challenge, "payment-required");
    let chosen: PaymentRequirements =
        serde_json::from_value(challenge["accepts"][1].clone()).unwrap();
    let payment = payment_header(&chosen);

    let invalid_receipts = [
        ("", chosen.network.as_str()),
        ("  \t", chosen.network.as_str()),
        (TX_HASH, "eip155:2368"),
    ];
    for (transaction, network) in invalid_receipts {
        mocks.facilitator.set_settle(Reply::Json(json!({
            "success": true,
            "transaction": transaction,
            "network": network,
        })));
        let resp = svc
            .http
            .get(svc.url("/v1/forecast"))
            .header("PAYMENT-SIGNATURE", &payment)
            .send()
            .await
            .unwrap();

        assert_eq!(resp.status(), 402, "receipt {transaction:?} on {network}");
        assert_eq!(resp.headers()["cache-control"], "no-store");
        let receipt = header_json(&resp, "payment-response");
        assert_eq!(receipt["success"], false);
        assert_eq!(receipt["errorReason"], "invalid_settlement_receipt");
        assert_eq!(receipt["transaction"], transaction);
        assert_eq!(receipt["network"], network);
        assert_eq!(resp.json::<Value>().await.unwrap(), json!({}));
    }

    let metrics: kite_x402_axum::PaymentMetricsSnapshot =
        svc.get("/metrics/x402").await.json().await.unwrap();
    assert_eq!(metrics.settlements_success, 0);
    assert_eq!(metrics.settlements_failed, invalid_receipts.len() as u64);
    assert_eq!(mocks.upstream.count(), invalid_receipts.len());
    assert_eq!(mocks.facilitator.settle_count(), invalid_receipts.len());
}

#[tokio::test]
async fn settlement_receipt_must_match_the_selected_amount_and_verified_payer() {
    let mocks = Mocks::start().await;
    let mut env = Service::base_env(&mocks, free_port());
    env.push(("EXTRA_PAYMENT_OPTIONS".into(), "mainnet:$0.05".into()));
    let svc = Service::start(env).await;
    let challenge = svc.get("/v1/forecast").await;
    let challenge = header_json(&challenge, "payment-required");
    let chosen: PaymentRequirements =
        serde_json::from_value(challenge["accepts"][1].clone()).unwrap();
    let payment = payment_header(&chosen);

    let cases = [
        (
            "different amount",
            json!({"amount": "1", "payer": PAYER}),
            false,
        ),
        ("invalid amount", json!({"amount": "invalid"}), false),
        (
            "different payer",
            json!({"amount": chosen.amount, "payer": PAY_TO}),
            false,
        ),
        (
            "equivalent values",
            json!({"amount": format!("0{}", chosen.amount), "payer": PAYER.to_ascii_lowercase()}),
            true,
        ),
        (
            "amount with surrounding whitespace",
            json!({"amount": format!(" {} ", chosen.amount), "payer": PAYER}),
            true,
        ),
        ("omitted optional fields", json!({}), true),
    ];
    for (case, mut reported, success) in cases {
        reported["success"] = json!(true);
        reported["network"] = json!(chosen.network);
        reported["transaction"] = json!(TX_HASH);
        mocks.facilitator.set_settle(Reply::Json(reported));
        let response = svc
            .http
            .get(svc.url("/v1/forecast"))
            .header("PAYMENT-SIGNATURE", &payment)
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), if success { 200 } else { 402 }, "{case}");
        let receipt = header_json(&response, "payment-response");
        assert_eq!(receipt["success"], success, "{case}");
        if success {
            assert_eq!(
                response.json::<Value>().await.unwrap(),
                json!({"upstream": true})
            );
        } else {
            assert_eq!(receipt["errorReason"], "invalid_settlement_receipt");
            assert_eq!(receipt["transaction"], TX_HASH);
            assert_eq!(response.json::<Value>().await.unwrap(), json!({}));
        }
    }

    let metrics: kite_x402_axum::PaymentMetricsSnapshot =
        svc.get("/metrics/x402").await.json().await.unwrap();
    assert_eq!(metrics.settlements_success, 3);
    assert_eq!(metrics.settlements_failed, 3);
}

#[tokio::test]
async fn an_unreachable_facilitator_is_a_402_and_the_upstream_is_never_called() {
    let mocks = Mocks::start().await;
    let dead = common::dead_url().await;
    let mut env = Service::base_env(&mocks, free_port());
    for (k, v) in env.iter_mut() {
        if k == "FACILITATOR_URL" {
            *v = dead.as_ref().to_owned();
        }
    }
    let svc = Service::start(env).await;

    let resp = svc.pay_get("/v1/forecast").await;
    assert_eq!(resp.status(), 402);
    assert!(header_json(&resp, "payment-required")["error"]
        .as_str()
        .unwrap()
        .starts_with("facilitator verify unavailable"));
    assert_eq!(mocks.upstream.count(), 0);
}

#[tokio::test]
async fn a_payment_for_the_wrong_amount_is_rejected_without_calling_the_facilitator() {
    let mocks = Mocks::start().await;
    let svc = Service::start_with(&mocks).await;

    let mut reqs = svc.requirements("/v1/forecast").await;
    reqs.amount = "1".into();
    let resp = svc
        .http
        .get(svc.url("/v1/forecast"))
        .header("PAYMENT-SIGNATURE", payment_header(&reqs))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 402);
    assert_eq!(
        header_json(&resp, "payment-required")["error"],
        "No matching payment requirements"
    );
    assert!(mocks.timeline().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_concurrent_buyers_are_each_charged_exactly_once() {
    const N: usize = 20;
    let mocks = Mocks::start().await;
    let svc = std::sync::Arc::new(Service::start_with(&mocks).await);

    let tasks: Vec<_> = (0..N)
        .map(|i| {
            let svc = svc.clone();
            tokio::spawn(async move {
                let resp = svc.pay_get(&format!("/v1/item/{i}")).await;
                assert_eq!(resp.status(), 200);
            })
        })
        .collect();
    for t in tasks {
        t.await.unwrap();
    }
    assert_eq!(mocks.facilitator.settle_count(), N);
    assert_eq!(mocks.upstream.count(), N);
}

// ===========================================================================
// configuration (environment variables)
// ===========================================================================

#[tokio::test]
async fn defaults_are_mainnet_and_one_tenth_of_a_cent() {
    let mocks = Mocks::start().await;
    let mut env = Service::base_env(&mocks, free_port());
    env.retain(|(k, _)| k != "KITE_NETWORK"); // rely on the default
    let svc = Service::start(env).await;

    let reqs = svc.requirements("/v1/x").await;
    assert_eq!(reqs.network, "eip155:2366");
    assert_eq!(reqs.amount, "1000"); // $0.001 at 6 decimals
    assert_eq!(reqs.asset, "0x7aB6f3ed87C42eF0aDb67Ed95090f8bF5240149e");
    assert_eq!(reqs.extra.unwrap()["name"], "Bridged USDC (Kite AI)");
}

#[tokio::test]
async fn testnet_uses_eighteen_decimals() {
    let mocks = Mocks::start().await;
    let svc = Service::start_with(&mocks).await;
    assert_eq!(svc.requirements("/v1/x").await.amount, "1000000000000000");
}

#[tokio::test]
async fn price_usd_is_honoured_with_or_without_a_dollar_sign() {
    for (price, expected) in [("0.05", "50000000000000000"), ("$2", "2000000000000000000")] {
        let mocks = Mocks::start().await;
        let mut env = Service::base_env(&mocks, free_port());
        env.push(("PRICE_USD".into(), price.into()));
        let svc = Service::start(env).await;
        assert_eq!(svc.requirements("/v1/x").await.amount, expected, "{price}");
    }
}

#[tokio::test]
async fn blank_optional_variables_fall_back_to_their_defaults() {
    let mocks = Mocks::start().await;
    let mut env = Service::base_env(&mocks, free_port());
    env.retain(|(k, _)| k != "KITE_NETWORK");
    env.push(("KITE_NETWORK".into(), "   ".into()));
    env.push(("PRICE_USD".into(), "".into()));
    let svc = Service::start(env).await;

    let reqs = svc.requirements("/v1/x").await;
    assert_eq!(
        (reqs.network.as_str(), reqs.amount.as_str()),
        ("eip155:2366", "1000")
    );
}

#[tokio::test]
async fn service_description_appears_in_the_challenge() {
    let mocks = Mocks::start().await;
    let mut env = Service::base_env(&mocks, free_port());
    env.push(("SERVICE_DESCRIPTION".into(), "Weather forecasts".into()));
    let svc = Service::start(env).await;

    let resp = svc.get("/v1/x").await;
    assert_eq!(
        header_json(&resp, "payment-required")["resource"]["description"],
        "Weather forecasts"
    );
}

#[tokio::test]
async fn default_service_description_is_used_when_unset() {
    let mocks = Mocks::start().await;
    let svc = Service::start_with(&mocks).await;
    let resp = svc.get("/v1/x").await;
    assert_eq!(
        header_json(&resp, "payment-required")["resource"]["description"],
        "Paid API access via Kite x402"
    );
}

#[tokio::test]
async fn upstream_credential_is_injected_under_the_configured_header() {
    let mocks = Mocks::start().await;
    let mut env = Service::base_env(&mocks, free_port());
    env.push(("UPSTREAM_AUTH_HEADER".into(), "X-Api-Key".into()));
    env.push(("UPSTREAM_AUTH_VALUE".into(), "k-12345".into()));
    let svc = Service::start(env).await;

    let reqs = svc.requirements("/v1/x").await;
    svc.http
        .get(svc.url("/v1/x"))
        .header("PAYMENT-SIGNATURE", payment_header(&reqs))
        .header("x-api-key", "buyer-supplied")
        .send()
        .await
        .unwrap();

    assert_eq!(
        mocks.upstream.last().header_all("x-api-key"),
        vec!["k-12345"]
    );
}

#[tokio::test]
async fn upstream_credential_defaults_to_the_authorization_header() {
    let mocks = Mocks::start().await;
    let mut env = Service::base_env(&mocks, free_port());
    env.push(("UPSTREAM_AUTH_VALUE".into(), "Bearer tok".into()));
    let svc = Service::start(env).await;

    svc.pay_get("/v1/x").await;
    assert_eq!(
        mocks.upstream.last().header("authorization"),
        Some("Bearer tok")
    );
}

#[tokio::test]
async fn no_credential_is_injected_when_none_is_configured() {
    let mocks = Mocks::start().await;
    let svc = Service::start_with(&mocks).await;
    svc.pay_get("/v1/x").await;
    assert_eq!(mocks.upstream.last().header("authorization"), None);
}

fn upstream_auth_config_expect_failure(settings: Vec<(&str, std::ffi::OsString)>, expected: &str) {
    let mut child = Command::new(BIN)
        .env_clear()
        .env("PAY_TO", PAY_TO)
        .env("UPSTREAM_URL", "http://localhost:1")
        .env("PORT", free_port().to_string())
        .env("RUST_LOG", "off")
        .envs(settings)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let exited = loop {
        if child.try_wait().unwrap().is_some() {
            break true;
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            break false;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    // 先回收原实现可能启动的进程再断言，失败回放也不能遗留服务。
    let output = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        exited,
        "service remained running with invalid upstream credentials"
    );
    assert!(!output.status.success());
    assert!(
        stderr.contains(expected),
        "missing fixed setting diagnostic"
    );
    assert!(
        !stderr.contains("fixture-credential"),
        "credential was echoed at startup"
    );
    assert!(
        !stderr.contains("fixture-header"),
        "header input was echoed at startup"
    );
}

#[test]
fn upstream_auth_config_rejects_invalid_header_names_before_serving() {
    for name in [
        "fixture-header name",
        "fixture-header:name",
        "fixture-header\nname",
    ] {
        upstream_auth_config_expect_failure(
            vec![
                ("UPSTREAM_AUTH_HEADER", name.into()),
                ("UPSTREAM_AUTH_VALUE", "fixture-credential".into()),
            ],
            "UPSTREAM_AUTH_HEADER must be a valid HTTP header name",
        );
    }
}

#[test]
fn upstream_auth_config_rejects_invalid_header_values_without_echoing_them() {
    for value in [
        "fixture-credential\nvalue",
        "fixture-credential\rvalue",
        "fixture-credential\x7fvalue",
    ] {
        upstream_auth_config_expect_failure(
            vec![
                ("UPSTREAM_AUTH_HEADER", "X-Api-Key".into()),
                ("UPSTREAM_AUTH_VALUE", value.into()),
            ],
            "UPSTREAM_AUTH_VALUE must be a valid HTTP header value",
        );
    }
}

#[cfg(unix)]
#[test]
fn upstream_auth_config_rejects_non_unicode_credentials_instead_of_disabling_them() {
    use std::os::unix::ffi::OsStringExt;
    for key in ["UPSTREAM_AUTH_HEADER", "UPSTREAM_AUTH_VALUE"] {
        let mut settings = vec![
            ("UPSTREAM_AUTH_HEADER", "X-Api-Key".into()),
            ("UPSTREAM_AUTH_VALUE", "fixture-credential".into()),
        ];
        settings.push((key, std::ffi::OsString::from_vec(vec![0xff])));
        upstream_auth_config_expect_failure(settings, &format!("{key} must be valid Unicode"));
    }
}

#[tokio::test]
async fn upstream_auth_config_preserves_custom_default_and_disabled_modes() {
    for (name, value, header, expected) in [
        (
            " X-Api-Key ",
            " fixture\tcredential ",
            "x-api-key",
            Some("fixture\tcredential"),
        ),
        (
            " \t ",
            " Bearer fixture ",
            "authorization",
            Some("Bearer fixture"),
        ),
        ("unused invalid header", " \t ", "authorization", None),
    ] {
        let mocks = Mocks::start().await;
        let mut env = Service::base_env(&mocks, free_port());
        env.extend([
            ("UPSTREAM_AUTH_HEADER".into(), name.into()),
            ("UPSTREAM_AUTH_VALUE".into(), value.into()),
        ]);
        let service = Service::start(env).await;
        let response = service.pay_get("/v1/x").await;
        assert_eq!(response.status(), 200);
        assert_eq!(mocks.upstream.last().header(header), expected);
        assert_eq!(mocks.facilitator.verify_count(), 1);
        assert_eq!(mocks.facilitator.settle_count(), 1);
    }
}

#[tokio::test]
async fn upstream_url_trailing_slash_is_trimmed() {
    let mocks = Mocks::start().await;
    let mut env = Service::base_env(&mocks, free_port());
    for (k, v) in env.iter_mut() {
        if k == "UPSTREAM_URL" {
            v.push('/');
        }
    }
    let svc = Service::start(env).await;

    svc.pay_get("/v1/forecast").await;
    assert_eq!(
        mocks.upstream.last().path_and_query,
        "/forecast",
        "no '//forecast'"
    );
}

#[tokio::test]
async fn facilitator_url_is_used_verbatim_including_its_version_prefix() {
    let mocks = Mocks::start().await;
    // The mock only serves /verify and /settle at the root; pointing the
    // service at a sub-path that does not exist must therefore fail closed.
    let mut env = Service::base_env(&mocks, free_port());
    for (k, v) in env.iter_mut() {
        if k == "FACILITATOR_URL" {
            v.push_str("/v2");
        }
    }
    let svc = Service::start(env).await;

    let resp = svc.pay_get("/v1/forecast").await;
    assert_eq!(
        resp.status(),
        402,
        "a wrong facilitator path must never let a request through"
    );
    assert_eq!(mocks.upstream.count(), 0);
}

#[tokio::test]
async fn an_invalid_price_starts_fine_but_fails_every_metered_request_with_500() {
    // Documents current behaviour: PRICE_USD is validated per request, not at
    // startup, so a typo is only noticed on the first call. /healthz stays green.
    let mocks = Mocks::start().await;
    let mut env = Service::base_env(&mocks, free_port());
    env.push(("PRICE_USD".into(), "cheap".into()));
    let svc = Service::start(env).await;

    assert_eq!(svc.get("/healthz").await.status(), 200);
    let resp = svc.get("/v1/x").await;
    assert_eq!(resp.status(), 500);
    assert!(resp.json::<Value>().await.unwrap()["error"]
        .as_str()
        .unwrap()
        .contains("invalid PRICE_USD"));

    let quote = svc
        .get("/.well-known/x402/quote?method=GET&path=/v1/x")
        .await;
    assert_eq!(quote.status(), 500);
    assert_eq!(
        quote.json::<Value>().await.unwrap()["error"],
        "invalid_payment_configuration"
    );
    assert!(mocks.timeline().is_empty());
}

#[tokio::test]
async fn a_price_no_authorization_could_carry_is_a_500_not_a_challenge() {
    // One unit above the uint256 an EIP-3009 `value` can hold, written as a
    // USD price with mainnet's six decimals. Nothing is wrong with it as a
    // decimal, so without the bound it went into every challenge: a price no
    // buyer could sign.
    let mocks = Mocks::start().await;
    let mut env = Service::base_env(&mocks, free_port());
    env.push(("KITE_NETWORK".into(), "mainnet".into()));
    let max = kite_x402_axum::kite::MAX_UINT256_DECIMAL;
    let fraction = max[max.len() - 6..].parse::<u32>().unwrap() + 1;
    env.push((
        "PRICE_USD".into(),
        format!("{}.{fraction:06}", &max[..max.len() - 6]),
    ));
    let svc = Service::start(env).await;

    assert_eq!(svc.get("/healthz").await.status(), 200);
    let resp = svc.get("/v1/x").await;
    assert_eq!(resp.status(), 500);
    let error = resp.json::<Value>().await.unwrap()["error"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(
        error.contains("invalid PRICE_USD") && error.contains("more than a uint256 can hold"),
        "{error}"
    );
}

#[tokio::test]
async fn route_prices_require_match_rejects_unlisted_requests_before_payment() {
    let mocks = Mocks::start().await;
    let mut env = Service::base_env(&mocks, free_port());
    env.extend([
        ("ROUTE_PRICES_REQUIRE_MATCH".into(), "true".into()),
        (
            "ROUTE_PRICES_USD".into(),
            json!([
                {"method": "GET", "path": "/v1/reports/{id}", "price": "0.05"},
                {"method": "GET", "path": "/v1/reports/sample", "price": "0.02"}
            ])
            .to_string(),
        ),
    ]);
    let svc = Service::start(env).await;
    let requirements = svc.requirements("/v1/reports/sample").await;
    let valid_signature = payment_header(&requirements);

    for (method, path) in [
        (reqwest::Method::GET, "/v1/admin"),
        (reqwest::Method::GET, "/v1/reports"),
        (reqwest::Method::GET, "/v1/reports/"),
        (reqwest::Method::GET, "/v1/reports/a/b"),
        (reqwest::Method::POST, "/v1/reports/sample"),
        (reqwest::Method::DELETE, "/v1/reports/42"),
        (reqwest::Method::OPTIONS, "/v1/reports/sample"),
        (reqwest::Method::HEAD, "/v1/reports/sample"),
    ] {
        for signature in [
            None,
            Some("invalid-payment"),
            Some(valid_signature.as_str()),
        ] {
            let mut request = svc.http.request(method.clone(), svc.url(path));
            if let Some(signature) = signature {
                request = request.header("PAYMENT-SIGNATURE", signature);
            }
            let response = request.send().await.unwrap();
            assert_eq!(response.status(), 404, "{method} {path}");
            assert!(!response.headers().contains_key("payment-required"));
            assert!(!response.headers().contains_key("payment-response"));
            if method != reqwest::Method::HEAD {
                assert_eq!(
                    response.json::<Value>().await.unwrap(),
                    json!({"error": "not_found", "message": "route not found"})
                );
            }
        }
    }
    assert!(mocks.timeline().is_empty());
    assert_eq!(mocks.facilitator.verify_count(), 0);
    assert_eq!(mocks.upstream.count(), 0);
    assert_eq!(mocks.facilitator.settle_count(), 0);

    for (path, upstream_path, amount) in [
        (
            "/v1/reports/sample?format=json",
            "/reports/sample?format=json",
            "20000000000000000",
        ),
        (
            "/v1/reports/second%20id",
            "/reports/second%20id",
            "50000000000000000",
        ),
    ] {
        let requirements = svc.requirements(path).await;
        assert_eq!(requirements.amount, amount);
        let response = svc
            .http
            .get(svc.url(path))
            .header("PAYMENT-SIGNATURE", payment_header(&requirements))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(header_json(&response, "payment-response")["success"], true);
        assert_eq!(mocks.upstream.last().path_and_query, upstream_path);
    }
    assert_eq!(mocks.facilitator.verify_count(), 2);
    assert_eq!(mocks.upstream.count(), 2);
    assert_eq!(mocks.facilitator.settle_count(), 2);
    let settlements = mocks.facilitator.settle_requests.lock().unwrap();
    assert_eq!(
        settlements[0]["paymentRequirements"]["amount"],
        "20000000000000000"
    );
    assert_eq!(
        settlements[1]["paymentRequirements"]["amount"],
        "50000000000000000"
    );
}

#[tokio::test]
async fn route_prices_require_match_preserves_cors_and_free_endpoints() {
    let mocks = Mocks::start().await;
    let mut env = Service::base_env(&mocks, free_port());
    env.extend([
        ("ROUTE_PRICES_REQUIRE_MATCH".into(), "true".into()),
        ("CORS_ORIGIN".into(), "https://app.example.com".into()),
        (
            "ROUTE_PRICES_USD".into(),
            r#"[{"method":"GET","path":"/v1/data","price":"0.01"}]"#.into(),
        ),
    ]);
    let svc = Service::start(env).await;
    for path in [
        "/healthz",
        "/livez",
        "/metrics",
        "/metrics/x402",
        "/.well-known/x402",
    ] {
        assert_eq!(svc.get(path).await.status(), 200, "{path}");
    }
    for path in ["/v1/data", "/v1/admin"] {
        let preflight = svc
            .http
            .request(reqwest::Method::OPTIONS, svc.url(path))
            .header("Origin", "https://app.example.com")
            .header("Access-Control-Request-Method", "GET")
            .send()
            .await
            .unwrap();
        assert_eq!(preflight.status(), 204);
        assert_eq!(
            preflight.headers()["access-control-allow-origin"],
            "https://app.example.com"
        );
        let response = svc
            .http
            .get(svc.url(path))
            .header("Origin", "https://app.example.com")
            .send()
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            if path == "/v1/data" { 402 } else { 404 }
        );
        assert_eq!(
            response.headers()["access-control-allow-origin"],
            "https://app.example.com"
        );
    }
    assert!(mocks.timeline().is_empty());
}

#[test]
fn route_prices_require_match_rejects_invalid_configuration_at_startup() {
    for (strict, rules, expected) in [
        ("true", "", "requires at least one route rule"),
        ("true", "[]", "requires at least one route rule"),
        ("true", "  ", "requires at least one route rule"),
        (
            "1",
            "[]",
            "ROUTE_PRICES_REQUIRE_MATCH must be true or false",
        ),
        (
            "TRUE",
            "[]",
            "ROUTE_PRICES_REQUIRE_MATCH must be true or false",
        ),
        ("", "[]", "ROUTE_PRICES_REQUIRE_MATCH must be true or false"),
    ] {
        let (status, stderr) = run_expecting_failure(vec![
            ("PAY_TO", PAY_TO),
            ("UPSTREAM_URL", "http://127.0.0.1:1"),
            ("RUST_LOG", "off"),
            ("ROUTE_PRICES_REQUIRE_MATCH", strict),
            ("ROUTE_PRICES_USD", rules),
        ]);
        assert!(!status.success(), "{strict:?} {rules:?}");
        assert!(stderr.contains(expected), "{stderr}");
    }
}

#[tokio::test]
async fn route_prices_control_challenges_and_settlement() {
    let mocks = Mocks::start().await;
    let mut env = Service::base_env(&mocks, free_port());
    env.extend([
        ("ROUTE_PRICES_REQUIRE_MATCH".into(), "false".into()),
        ("PRICE_USD".into(), "0.01".into()),
        (
            "ROUTE_PRICES_USD".into(),
            json!([
                {"method": "GET", "path": "/v1/forecast", "price": "0.001"},
                {"method": "POST", "path": "/v1/report", "price": "0.05"},
            ])
            .to_string(),
        ),
    ]);
    let svc = Service::start(env).await;

    let forecast = svc.requirements("/v1/forecast?city=Berlin").await;
    assert_eq!(forecast.amount, "1000000000000000");
    assert_eq!(
        svc.requirements("/v1/report").await.amount,
        "10000000000000000"
    );
    assert_eq!(
        svc.requirements("/v1/forecast/daily").await.amount,
        "10000000000000000"
    );
    let report = svc.http.post(svc.url("/v1/report")).send().await.unwrap();
    assert_eq!(report.status(), 402);
    let report: PaymentRequirements =
        serde_json::from_value(header_json(&report, "payment-required")["accepts"][0].clone())
            .unwrap();
    assert_eq!(report.amount, "50000000000000000");

    let rejected = svc
        .http
        .post(svc.url("/v1/report"))
        .header("PAYMENT-SIGNATURE", payment_header(&forecast))
        .send()
        .await
        .unwrap();
    assert_eq!(rejected.status(), 402);
    assert_eq!(
        header_json(&rejected, "payment-required")["accepts"][0]["amount"],
        report.amount
    );
    assert!(mocks.timeline().is_empty());

    for (method, path, requirements) in [
        (reqwest::Method::GET, "/v1/forecast?city=Berlin", &forecast),
        (reqwest::Method::POST, "/v1/report", &report),
    ] {
        let paid = svc
            .http
            .request(method, svc.url(path))
            .header("PAYMENT-SIGNATURE", payment_header(requirements))
            .send()
            .await
            .unwrap();
        assert_eq!(paid.status(), 200);
        assert_eq!(header_json(&paid, "payment-response")["success"], true);
    }
    assert_eq!(mocks.upstream.count(), 2);
    let settlements = mocks.facilitator.settle_requests.lock().unwrap();
    assert_eq!(settlements.len(), 2);
    assert_eq!(
        settlements[0]["paymentRequirements"]["amount"],
        forecast.amount
    );
    assert_eq!(
        settlements[1]["paymentRequirements"]["amount"],
        report.amount
    );
}

#[tokio::test]
async fn route_resource_metadata_describes_the_result_in_payment_challenges() {
    let mocks = Mocks::start().await;
    let mut env = Service::base_env(&mocks, free_port());
    env.extend([
        ("SERVICE_DESCRIPTION".into(), "Paid reports".into()),
        (
            "ROUTE_PRICES_USD".into(),
            json!([
                {"method": "GET", "path": "/v1/reports/{id}", "price": "0.05",
                 "description": "Download the PDF report", "mime_type": "Application/PDF",
                 "extra_payment_options": [{"network": "mainnet", "price": "0.06"}]},
                {"method": "GET", "path": "/v1/reports/sample", "price": "0.01",
                 "description": "View a sample report"},
            ])
            .to_string(),
        ),
    ]);
    let svc = Service::start(env).await;
    for (path, description, mime_type, options) in [
        (
            "/v1/reports/42",
            "Download the PDF report",
            "application/pdf",
            2,
        ),
        (
            "/v1/reports/sample",
            "View a sample report",
            "application/json",
            1,
        ),
        ("/v1/forecast", "Paid reports", "application/json", 1),
    ] {
        let response = svc.get(path).await;
        assert_eq!(response.status(), 402);
        assert_eq!(response.headers()["content-type"], "application/json");
        let challenge = header_json(&response, "payment-required");
        assert_eq!(challenge["resource"]["description"], description);
        assert_eq!(challenge["resource"]["mimeType"], mime_type);
        assert_eq!(challenge["accepts"].as_array().unwrap().len(), options);
    }
    let response = svc
        .http
        .get(svc.url("/v1/reports/42"))
        .header("PAYMENT-SIGNATURE", "invalid")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 402);
    let challenge = header_json(&response, "payment-required");
    assert_eq!(challenge["error"], "Invalid payment signature");
    assert_eq!(challenge["resource"]["mimeType"], "application/pdf");
    assert!(mocks.timeline().is_empty());
}

#[tokio::test]
async fn route_prices_apply_path_templates_to_challenges_and_settlement() {
    let mocks = Mocks::start().await;
    let mut env = Service::base_env(&mocks, free_port());
    env.extend([
        ("PRICE_USD".into(), "0.01".into()),
        (
            "ROUTE_PRICES_USD".into(),
            json!([
                {"method": "GET", "path": "/v1/reports/{id}/result", "price": "0.05"},
                {"method": "GET", "path": "/v1/reports/sample/result", "price": "0.02"},
                {"method": "GET", "path": "/v1/reports/{id}/summary", "price": "0.03"},
                {"method": "POST", "path": "/v1/reports/{id}/result", "price": "0.06"}
            ])
            .to_string(),
        ),
    ]);
    let svc = Service::start(env).await;

    for path in [
        "/v1/reports//result",
        "/v1/reports/a/b/result",
        "/v1/reports/a",
    ] {
        assert_eq!(svc.requirements(path).await.amount, "10000000000000000");
    }
    let sample = svc.requirements("/v1/reports/sample/result").await;
    assert_eq!(sample.amount, "20000000000000000");
    assert_eq!(
        svc.requirements("/v1/reports/first/summary").await.amount,
        "30000000000000000"
    );
    let post = svc
        .http
        .post(svc.url("/v1/reports/first/result"))
        .send()
        .await
        .unwrap();
    assert_eq!(post.status(), 402);
    assert_eq!(
        header_json(&post, "payment-required")["accepts"][0]["amount"],
        "60000000000000000"
    );

    let rejected = svc
        .http
        .get(svc.url("/v1/reports/first/result"))
        .header("PAYMENT-SIGNATURE", payment_header(&sample))
        .send()
        .await
        .unwrap();
    assert_eq!(rejected.status(), 402);
    assert!(mocks.timeline().is_empty());

    let mut expected_requirements = Vec::new();
    for path in [
        "/reports/first/result?format=json",
        "/reports/second%20id/result",
    ] {
        let public_path = format!("/v1{path}");
        let requirements = svc.requirements(&public_path).await;
        assert_eq!(requirements.amount, "50000000000000000");
        let paid = svc
            .http
            .get(svc.url(&public_path))
            .header("PAYMENT-SIGNATURE", payment_header(&requirements))
            .send()
            .await
            .unwrap();
        assert_eq!(paid.status(), 200);
        assert_eq!(header_json(&paid, "payment-response")["success"], true);
        assert_eq!(mocks.upstream.last().path_and_query, path);
        expected_requirements.push(serde_json::to_value(requirements).unwrap());
    }
    assert_eq!(mocks.upstream.count(), 2);
    for recorded in [
        &mocks.facilitator.verify_requests,
        &mocks.facilitator.settle_requests,
    ] {
        let recorded = recorded.lock().unwrap();
        assert_eq!(recorded.len(), expected_requirements.len());
        for (request, expected) in recorded.iter().zip(&expected_requirements) {
            assert_eq!(&request["paymentRequirements"], expected);
        }
    }
}

#[tokio::test]
async fn route_prices_resolve_extra_payment_options_per_route() {
    let mocks = Mocks::start().await;
    let mut env = Service::base_env(&mocks, free_port());
    env.extend([
        ("EXTRA_PAYMENT_OPTIONS".into(), "mainnet:0.002".into()),
        (
            "ROUTE_PRICES_USD".into(),
            json!([
                {"method": "GET", "path": "/v1/forecast", "price": "0.001"},
                {"method": "POST", "path": "/v1/report", "price": "0.05",
                 "extra_payment_options": [{"network": "mainnet", "price": "0.06"}]},
                {"method": "GET", "path": "/v1/private", "price": "0.07",
                 "extra_payment_options": []},
            ])
            .to_string(),
        ),
    ]);
    let svc = Service::start(env).await;

    let forecast = svc.get("/v1/forecast").await;
    let inherited = header_json(&forecast, "payment-required")["accepts"].clone();
    let unmatched = svc.get("/v1/report").await;
    assert_eq!(
        header_json(&unmatched, "payment-required")["accepts"],
        inherited
    );
    assert_eq!(inherited.as_array().unwrap().len(), 2);
    assert_eq!(inherited[1]["network"], "eip155:2366");
    assert_eq!(inherited[1]["amount"], "2000");

    let report = svc.http.post(svc.url("/v1/report")).send().await.unwrap();
    assert_eq!(report.status(), 402);
    let challenge = header_json(&report, "payment-required");
    let accepts = challenge["accepts"].as_array().unwrap();
    assert_eq!(accepts.len(), 2);
    assert_eq!(accepts[0]["network"], "eip155:2368");
    assert_eq!(accepts[0]["amount"], "50000000000000000");
    assert_eq!(accepts[1]["network"], "eip155:2366");
    assert_eq!(accepts[1]["amount"], "60000");

    let cheaper = serde_json::from_value(inherited[1].clone()).unwrap();
    let private = svc.get("/v1/private").await;
    let private_challenge = header_json(&private, "payment-required");
    let private_options = private_challenge["accepts"].as_array().unwrap();
    assert_eq!(private_options.len(), 1);
    assert_eq!(private_options[0]["network"], "eip155:2368");
    assert_eq!(private_options[0]["amount"], "70000000000000000");

    for (method, path) in [
        (reqwest::Method::POST, "/v1/report"),
        (reqwest::Method::GET, "/v1/private"),
    ] {
        let rejected = svc
            .http
            .request(method, svc.url(path))
            .header("PAYMENT-SIGNATURE", payment_header(&cheaper))
            .send()
            .await
            .unwrap();
        assert_eq!(rejected.status(), 402);
    }
    assert!(mocks.timeline().is_empty());

    let alternative: PaymentRequirements = serde_json::from_value(accepts[1].clone()).unwrap();
    mocks
        .facilitator
        .set_settle(settle_ok(&alternative.network));
    let paid = svc
        .http
        .post(svc.url("/v1/report"))
        .header("PAYMENT-SIGNATURE", payment_header(&alternative))
        .send()
        .await
        .unwrap();
    assert_eq!(paid.status(), 200);
    assert_eq!(
        header_json(&paid, "payment-response")["network"],
        alternative.network
    );
    assert_eq!(mocks.timeline(), vec!["verify", "upstream", "settle"]);
    for recorded in [
        &mocks.facilitator.verify_requests,
        &mocks.facilitator.settle_requests,
    ] {
        let recorded = recorded.lock().unwrap();
        assert_eq!(recorded[0]["paymentRequirements"], accepts[1]);
    }
}

#[tokio::test]
async fn route_quotes_match_payment_challenges_without_backend_calls() {
    let mocks = Mocks::start().await;
    let mut env = Service::base_env(&mocks, free_port());
    env.extend([
        ("EXTRA_PAYMENT_OPTIONS".into(), "mainnet:0.002".into()),
        (
            "ROUTE_PRICES_USD".into(),
            json!([
                {"method": "POST", "path": "/v1/reports/{id}", "price": "0.05",
                 "extra_payment_options": [{"network": "mainnet", "price": "0.06"}]},
                {"method": "POST", "path": "/v1/reports/special", "price": "0.07",
                 "extra_payment_options": []},
                {"method": "GET", "path": "/v1/reports/{id}", "price": "0.03"},
            ])
            .to_string(),
        ),
    ]);
    let svc = Service::start(env).await;
    for (method, path, expected_amount, expected_alternative) in [
        ("POST", "/v1/reports/42", "50000000000000000", Some("60000")),
        ("POST", "/v1/reports/special", "70000000000000000", None),
        (
            "GET",
            "/v1/reports/a%20b",
            "30000000000000000",
            Some("2000"),
        ),
        ("DELETE", "/v1/reports/42", "1000000000000000", Some("2000")),
    ] {
        let quote = svc
            .http
            .get(svc.url("/.well-known/x402/quote"))
            .query(&[("method", method), ("path", path)])
            .send()
            .await
            .unwrap();
        assert_eq!(quote.status(), 200);
        assert_eq!(quote.headers()["cache-control"], "no-store");
        let quote: Value = quote.json().await.unwrap();
        assert_eq!(quote["method"], method);
        assert_eq!(quote["path"], path);
        assert_eq!(quote["accepts"][0]["amount"], expected_amount);
        assert_eq!(
            quote["accepts"].as_array().unwrap().len(),
            1 + usize::from(expected_alternative.is_some())
        );
        if let Some(expected) = expected_alternative {
            assert_eq!(quote["accepts"][1]["amount"], expected);
        }

        let challenge = svc
            .http
            .request(method.parse().unwrap(), svc.url(path))
            .send()
            .await
            .unwrap();
        assert_eq!(challenge.status(), 402);
        let challenge = header_json(&challenge, "payment-required");
        assert_eq!(quote["x402Version"], challenge["x402Version"]);
        assert_eq!(quote["accepts"], challenge["accepts"]);
    }
    assert!(mocks.timeline().is_empty());
}

#[tokio::test]
async fn route_quotes_reject_invalid_and_unlisted_targets_in_strict_mode() {
    let mocks = Mocks::start().await;
    let mut env = Service::base_env(&mocks, free_port());
    env.extend([
        ("ROUTE_PRICES_REQUIRE_MATCH".into(), "true".into()),
        (
            "ROUTE_PRICES_USD".into(),
            json!([
                {"method": "POST", "path": "/v1/reports/{id}", "price": "0.05"},
            ])
            .to_string(),
        ),
    ]);
    let svc = Service::start(env).await;
    for (method, path, expected_status) in [
        ("POST", "/v1/reports/42", 200),
        ("GET", "/v1/reports/42", 404),
        ("POST", "/v1/other", 404),
        ("post", "/v1/reports/42", 400),
        ("POST", "/v1/reports/{id}", 400),
        ("POST", "/v1/reports/42?format=json", 400),
        ("GET", "/healthz", 400),
    ] {
        let quote = svc
            .http
            .get(svc.url("/.well-known/x402/quote"))
            .query(&[("method", method), ("path", path)])
            .send()
            .await
            .unwrap();
        assert_eq!(quote.status(), expected_status, "{method} {path}");
    }
    assert_eq!(
        svc.get("/.well-known/x402/quote?method=GET").await.status(),
        400
    );
    assert!(mocks.timeline().is_empty());
}

#[tokio::test]
async fn flat_pricing_rejects_unfollowed_upstream_redirects_without_settling() {
    let target = Mocks::start().await;
    let mocks = Mocks::start().await;
    let svc = Service::start_with(&mocks).await;
    let target_url = format!("{}/report", target.upstream_url);

    for location in [Some(target_url), None] {
        let mut redirect = UpstreamReply::json(302);
        if let Some(location) = location {
            redirect.headers.push(("location".into(), location));
        }
        mocks.upstream.set_reply(redirect);

        let paid = svc.pay_get("/v1/report").await;
        assert_eq!(paid.status(), 502);
        assert!(!paid.headers().contains_key("location"));
        assert!(!paid.headers().contains_key("payment-response"));
        assert_eq!(
            paid.json::<Value>().await.unwrap(),
            json!({"error": "upstream redirect was not followed"})
        );
    }

    assert_eq!(mocks.upstream.count(), 2);
    assert_eq!(target.upstream.count(), 0);
    assert_eq!(mocks.facilitator.settle_count(), 0);
}

#[tokio::test]
async fn route_prices_reject_upstream_redirects_without_settling() {
    let mocks = Mocks::start().await;
    let mut redirect = UpstreamReply::json(307);
    redirect.headers.push(("location".into(), "/report".into()));
    mocks.upstream.set_reply(redirect);
    let mut env = Service::base_env(&mocks, free_port());
    env.push((
        "ROUTE_PRICES_USD".into(),
        r#"[{"method":"GET","path":"/v1/reports/{id}","price":"0.05"}]"#.into(),
    ));
    let svc = Service::start(env).await;

    let paid = svc.pay_get("/v1/reports/first").await;
    assert_eq!(paid.status(), 502);
    assert!(!paid.headers().contains_key("location"));
    assert!(!paid.headers().contains_key("payment-response"));
    assert_eq!(
        paid.json::<Value>().await.unwrap(),
        json!({"error": "upstream redirect was not followed"})
    );
    assert_eq!(mocks.upstream.count(), 1);
    assert_eq!(mocks.facilitator.settle_count(), 0);
}

#[tokio::test]
async fn flat_pricing_settles_once_after_a_followed_same_origin_redirect() {
    let mocks = Mocks::start().await;
    let upstream = common::serve(
        Router::new()
            .route(
                "/report",
                axum::routing::get(|| async { axum::response::Redirect::temporary("/final") }),
            )
            .route("/final", axum::routing::get(|| async { "final report" })),
    )
    .await;
    let mut env = Service::base_env(&mocks, free_port());
    env.push(("UPSTREAM_URL".into(), upstream));
    let svc = Service::start(env).await;

    let paid = svc.pay_get("/v1/report").await;
    assert_eq!(paid.status(), 200);
    assert_eq!(header_json(&paid, "payment-response")["success"], true);
    assert_eq!(paid.text().await.unwrap(), "final report");
    assert_eq!(mocks.facilitator.settle_count(), 1);
}

async fn assert_upstream_protocol_switch_is_not_settled(route_pricing: bool) {
    let mocks = Mocks::start().await;
    let mut reply = UpstreamReply::json(101);
    reply.body.clear();
    reply.headers.extend([
        ("connection".into(), "upgrade".into()),
        ("upgrade".into(), "websocket".into()),
    ]);
    mocks.upstream.set_reply(reply);
    let mut env = Service::base_env(&mocks, free_port());
    if route_pricing {
        env.push((
            "ROUTE_PRICES_USD".into(),
            r#"[{"method":"GET","path":"/v1/report","price":"0.05"}]"#.into(),
        ));
    }
    let svc = Service::start(env).await;
    let paid = svc.pay_get("/v1/report").await;

    // 先检验真正的支付边界，不能把其他502错误冒充“原版错误结算”的反例。
    assert_eq!(
        mocks.facilitator.settle_count(),
        0,
        "upstream protocol switch reached settlement"
    );
    assert_eq!(mocks.facilitator.verify_count(), 1);
    assert_eq!(mocks.upstream.count(), 1);
    assert_eq!(mocks.timeline(), ["verify", "upstream"]);
    assert_eq!(paid.status(), 502);
    for name in ["connection", "upgrade", "payment-response"] {
        assert!(!paid.headers().contains_key(name), "unexpected {name}");
    }
    assert_eq!(
        paid.json::<Value>().await.unwrap(),
        json!({"error": "upstream protocol switching is not supported"})
    );
}

#[tokio::test]
async fn flat_pricing_rejects_upstream_protocol_switch_without_settling() {
    assert_upstream_protocol_switch_is_not_settled(false).await;
}

#[tokio::test]
async fn route_pricing_rejects_upstream_protocol_switch_without_settling() {
    assert_upstream_protocol_switch_is_not_settled(true).await;
}

#[tokio::test]
async fn paid_head_keeps_upstream_content_length_without_a_body() {
    let mocks = Mocks::start().await;
    let mut reply = UpstreamReply::json(200);
    reply.body.clear();
    reply
        .headers
        .push(("content-length".into(), "12345".into()));
    mocks.upstream.set_reply(reply);
    let svc = Service::start_with(&mocks).await;

    let paid = svc.pay("HEAD", "/v1/report", None).await;
    assert_eq!(paid.status(), 200);
    assert_eq!(paid.headers()["content-length"], "12345");
    assert_eq!(header_json(&paid, "payment-response")["success"], true);
    assert!(paid.bytes().await.unwrap().is_empty());
    assert_eq!(mocks.upstream.last().method, "HEAD");
    assert_eq!(mocks.facilitator.settle_count(), 1);
}

#[tokio::test]
async fn a_paid_conditional_request_can_return_not_modified() {
    let mocks = Mocks::start().await;
    let mut reply = UpstreamReply::json(304);
    reply.body.clear();
    reply.headers.push(("etag".into(), r#""v1""#.into()));
    mocks.upstream.set_reply(reply);
    let svc = Service::start_with(&mocks).await;
    let requirements = svc.requirements("/v1/report").await;

    let paid = svc
        .http
        .get(svc.url("/v1/report"))
        .header("if-none-match", r#""v1""#)
        .header("payment-signature", payment_header(&requirements))
        .send()
        .await
        .unwrap();
    assert_eq!(paid.status(), 304);
    assert_eq!(paid.headers()["etag"], r#""v1""#);
    assert_eq!(
        mocks.upstream.last().header("if-none-match"),
        Some(r#""v1""#)
    );
    assert_eq!(header_json(&paid, "payment-response")["success"], true);
    assert!(paid.bytes().await.unwrap().is_empty());
    assert_eq!(mocks.facilitator.settle_count(), 1);
}

#[tokio::test]
async fn route_prices_require_encoded_paths() {
    let mocks = Mocks::start().await;
    let mut env = Service::base_env(&mocks, free_port());
    env.push((
        "ROUTE_PRICES_USD".into(),
        r#"[{"method":"GET","path":"/v1/report%7Bdraft%7D","price":"0.05"}]"#.into(),
    ));
    let svc = Service::start(env).await;
    let requirements = svc.requirements("/v1/report%7Bdraft%7D").await;
    assert_eq!(requirements.amount, "50000000000000000");

    let mut socket = TcpStream::connect(("127.0.0.1", svc.port)).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    socket
        .write_all(
            b"GET /v1/report{draft} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
    let mut raw_response = String::new();
    socket.read_to_string(&mut raw_response).unwrap();
    assert!(raw_response.starts_with("HTTP/1.1 400 "));
    assert!(raw_response.contains("request path must use URL encoding"));
    assert!(mocks.timeline().is_empty());
}

#[test]
fn route_prices_reject_invalid_configuration_at_startup() {
    let rule = json!({"method": "GET", "path": "/v1/forecast", "price": "0.001"});
    let with_extras = |extras| {
        let mut rule = rule.clone();
        rule["extra_payment_options"] = extras;
        json!([rule]).to_string()
    };
    for (rules, expected_error) in [
        ("{".into(), "invalid ROUTE_PRICES_USD"),
        (with_extras(json!(null)), "expected a sequence"),
        (
            with_extras(json!([{"network": "", "price": "0.002"}])),
            "extra_payment_options entry 1 needs a network",
        ),
        (
            with_extras(json!([{"network": "unknown", "price": "0.002"}])),
            "extra_payment_options entry 1: unknown KITE_NETWORK",
        ),
        (
            with_extras(json!([{"network": "mainnet", "price": "0.0000001"}])),
            "extra_payment_options entry 1 has an invalid USD price",
        ),
        (
            with_extras(json!([{"network": "mainnet", "price": "0.001"}])),
            "rule 1 payment options option 2 duplicates an earlier payment option",
        ),
        (
            json!([&rule, &rule]).to_string(),
            "duplicates a method and path",
        ),
        (
            json!([{"method":"NOT A METHOD","path":"/v1/forecast","price":"0.001"}]).to_string(),
            "invalid HTTP method",
        ),
        (
            json!([{"method":"GET","path":"/healthz","price":"0.001"}]).to_string(),
            "a valid path under /v1/",
        ),
        (
            json!([{"method":"GET","path":"/v1/{*path}","price":"0.001"}]).to_string(),
            "a valid path under /v1/",
        ),
        (
            json!([{"method":"GET","path":"/v1/reports/item-{id}","price":"0.001"}]).to_string(),
            "a valid path under /v1/",
        ),
        (
            json!([{"method":"GET","path":"/v1/reports/{id}/%2e%2E","price":"0.001"}]).to_string(),
            "a valid path under /v1/",
        ),
        (
            json!([
                {"method":"GET","path":"/v1/reports/{id}","price":"0.001"},
                {"method":"GET","path":"/v1/reports/{name}","price":"0.002"}
            ])
            .to_string(),
            "rule 2 overlaps an earlier path template",
        ),
        (
            json!([
                {"method":"GET","path":"/v1/reports/{id}/result","price":"0.001"},
                {"method":"GET","path":"/v1/reports/latest/{view}","price":"0.002"}
            ])
            .to_string(),
            "rule 2 overlaps an earlier path template",
        ),
        (
            json!([{"method":"GET","path":"/v1/forecast?city=Berlin","price":"0.001"}]).to_string(),
            "a valid path under /v1/",
        ),
        (
            json!([{"method":"GET","path":"/v1/forecast%xyz","price":"0.001"}]).to_string(),
            "a valid path under /v1/",
        ),
        (
            json!([{"method":"GET","path":"/v1/forecast","price":"cheap"}]).to_string(),
            "invalid USD price",
        ),
    ] {
        // A reserved port makes the test exit even if validation regresses.
        let listener = StdListener::bind("0.0.0.0:0").unwrap();
        let port = listener.local_addr().unwrap().port().to_string();
        let (status, stderr) = run_expecting_failure(vec![
            ("PORT", &port),
            ("PAY_TO", PAY_TO),
            ("UPSTREAM_URL", "http://localhost:1"),
            ("RUST_LOG", "off"),
            ("ROUTE_PRICES_USD", &rules),
        ]);
        assert!(!status.success());
        assert!(stderr.contains("invalid ROUTE_PRICES_USD"), "{stderr}");
        assert!(stderr.contains(expected_error), "{stderr}");
    }
}

// ===========================================================================
// startup failures
// ===========================================================================

fn check_payment_config(env: &[(&str, &str)]) -> std::process::Output {
    isolated_service_command()
        .arg("--check-config")
        .env("PORT", "invalid")
        .env("SETTLEMENT_DATABASE_URL", "invalid")
        .envs(env.iter().copied())
        .output()
        .expect("run payment configuration check")
}

#[test]
fn check_config_accepts_defaults_and_strict_route_overrides() {
    for config in [
        vec![("PAY_TO", PAY_TO)],
        vec![
            ("PAY_TO", PAY_TO),
            ("KITE_NETWORK", "testnet"),
            ("EXTRA_PAYMENT_OPTIONS", "testnet:0.02"),
            ("ROUTE_PRICES_REQUIRE_MATCH", "true"),
            (
                "ROUTE_PRICES_USD",
                r#"[{"method":"GET","path":"/v1/reports/{id}","price":"0.02","extra_payment_options":[],"description":"Download the report","mime_type":"application/pdf"}]"#,
            ),
        ],
    ] {
        let output = check_payment_config(&config);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).trim(),
            "Payment configuration is valid"
        );
    }
}

#[test]
fn check_config_rejects_invalid_route_resource_metadata() {
    for (field, value) in [
        ("description", "   ".to_owned()),
        ("description", "line\nbreak".to_owned()),
        ("description", "x".repeat(501)),
        ("mime_type", "application/*".to_owned()),
        ("mime_type", "text/plain; charset=utf-8".to_owned()),
        ("mime_type", "not-a-media-type".to_owned()),
    ] {
        let mut rule = json!({"method": "GET", "path": "/v1/report", "price": "0.05"});
        rule[field] = json!(value);
        let rules = json!([rule]).to_string();
        let output = check_payment_config(&[("PAY_TO", PAY_TO), ("ROUTE_PRICES_USD", &rules)]);
        assert!(!output.status.success(), "{rule}");
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains(&format!("rule 1 {field}")), "{error}");
    }
}

#[test]
fn check_config_validates_public_discovery_routes() {
    let config = [
        ("PAY_TO", PAY_TO),
        (
            "ROUTE_PRICES_USD",
            r#"[{"method":"GET","path":"/v1/reports/{id}","price":"0.02"}]"#,
        ),
    ];
    for (routes, expected_error) in [
        (r#"[{"method":"GET","path":"/v1/reports/42"}]"#, ""),
        ("[]", ""),
        ("{}", "expected a JSON array"),
        (
            r#"[{"method":"GET","path":"/v1/reports/{id}"}]"#,
            "concrete URL-encoded path",
        ),
        (
            r#"[{"method":"get","path":"/v1/reports/42"}]"#,
            "uppercase HTTP method",
        ),
        (
            r#"[{"method":"GET","path":"/v1/reports/42?limit=1"}]"#,
            "concrete URL-encoded path",
        ),
        (
            r#"[{"method":"POST","path":"/v1/reports/42"}]"#,
            "must match a ROUTE_PRICES_USD rule",
        ),
        (
            r#"[{"method":"GET","path":"/v1/reports/42"},{"method":"GET","path":"/v1/reports/42"}]"#,
            "duplicates an earlier method/path pair",
        ),
    ] {
        let mut env = config.to_vec();
        env.push(("X402_DISCOVERY_ROUTES", routes));
        let output = check_payment_config(&env);
        let stderr = String::from_utf8_lossy(&output.stderr);
        if expected_error.is_empty() {
            assert!(output.status.success(), "{routes}: {stderr}");
        } else {
            assert_eq!(output.status.code(), Some(1), "{routes}: {stderr}");
            assert!(stderr.contains("invalid X402_DISCOVERY_ROUTES"), "{stderr}");
            assert!(stderr.contains(expected_error), "{stderr}");
        }
    }
}

#[test]
fn check_config_rejects_invalid_payment_settings_before_serving() {
    for (config, expected) in [
        (vec![("PAY_TO", "")], "PAY_TO is required"),
        (vec![("KITE_NETWORK", "unknown")], "invalid KITE_NETWORK"),
        (vec![("PRICE_USD", "0.0000001")], "invalid PRICE_USD"),
        (
            vec![("EXTRA_PAYMENT_OPTIONS", "testnet:0.01,mainnet:0")],
            "invalid EXTRA_PAYMENT_OPTIONS entry 2",
        ),
        (
            vec![("EXTRA_PAYMENT_OPTIONS", "mainnet:0.001")],
            "invalid EXTRA_PAYMENT_OPTIONS",
        ),
        (
            vec![("ROUTE_PRICES_REQUIRE_MATCH", "yes")],
            "ROUTE_PRICES_REQUIRE_MATCH must be true or false",
        ),
        (
            vec![
                ("ROUTE_PRICES_REQUIRE_MATCH", "true"),
                ("ROUTE_PRICES_USD", "[]"),
            ],
            "requires at least one route rule",
        ),
        (
            vec![(
                "ROUTE_PRICES_USD",
                r#"[{"method":"GET","path":"/v1/report","price":"0"}]"#,
            )],
            "rule 1 has an invalid USD price",
        ),
        (
            vec![
                ("KITE_NETWORK", "testnet"),
                ("EXTRA_PAYMENT_OPTIONS", "testnet:0.02"),
                ("ROUTE_PRICES_REQUIRE_MATCH", "true"),
                (
                    "ROUTE_PRICES_USD",
                    r#"[{"method":"GET","path":"/v1/reports/{id}","price":"0.02"}]"#,
                ),
            ],
            "rule 1 payment options option 2 duplicates an earlier payment option",
        ),
    ] {
        let mut env = vec![("PAY_TO", PAY_TO)];
        env.extend(config);
        let output = check_payment_config(&env);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{expected}: {stderr}");
        assert!(stderr.contains(expected), "{expected}: {stderr}");
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn refuses_to_start_without_pay_to() {
    let (status, stderr) = run_expecting_failure(vec![
        ("UPSTREAM_URL", "http://localhost:1"),
        ("RUST_LOG", "off"),
    ]);
    assert!(!status.success());
    assert!(stderr.contains("PAY_TO is required"), "{stderr}");
}

#[test]
fn refuses_a_pay_to_that_is_not_an_address() {
    let (status, stderr) = run_expecting_failure(vec![
        ("PAY_TO", "0x123"),
        ("UPSTREAM_URL", "http://localhost:1"),
        ("RUST_LOG", "off"),
    ]);
    assert!(!status.success());
    assert!(
        stderr.contains("PAY_TO must be a 0x-prefixed 40-character hex address"),
        "{stderr}"
    );
}

#[test]
fn refuses_to_start_without_upstream_url() {
    let (status, stderr) = run_expecting_failure(vec![("PAY_TO", PAY_TO), ("RUST_LOG", "off")]);
    assert!(!status.success());
    assert!(stderr.contains("UPSTREAM_URL is required"), "{stderr}");
}

#[test]
fn refuses_an_unknown_network() {
    let (status, stderr) = run_expecting_failure(vec![
        ("PAY_TO", PAY_TO),
        ("UPSTREAM_URL", "http://localhost:1"),
        ("KITE_NETWORK", "devnet"),
        ("RUST_LOG", "off"),
    ]);
    assert!(!status.success());
    assert!(stderr.contains("invalid KITE_NETWORK"), "{stderr}");
}

#[test]
fn refuses_a_non_numeric_port() {
    // `0` is included: it parses as a u16 and `bind` accepts it, so the gate
    // would come up on a kernel-assigned ephemeral port while the startup line
    // and health checks still expected 0.0.0.0:0.
    // (A blank PORT falls back to the default and would start serving
    // forever, so it is deliberately excluded from this list.)
    for bad in ["abc", "-1", "70000", "0"] {
        let (status, stderr) = run_expecting_failure(vec![
            ("PAY_TO", PAY_TO),
            ("UPSTREAM_URL", "http://localhost:1"),
            ("PORT", bad),
            ("RUST_LOG", "off"),
        ]);
        assert!(!status.success(), "PORT={bad:?}");
        assert!(
            stderr.contains("PORT must be an integer between 1 and 65535"),
            "PORT={bad:?}: {stderr}"
        );
    }
}

#[test]
fn refuses_to_start_when_the_port_is_already_taken() {
    let taken = StdListener::bind("0.0.0.0:0").unwrap();
    let port = taken.local_addr().unwrap().port().to_string();
    let (status, stderr) = run_expecting_failure(vec![
        ("PAY_TO", PAY_TO),
        ("UPSTREAM_URL", "http://localhost:1"),
        ("PORT", &port),
        ("RUST_LOG", "off"),
    ]);
    assert!(!status.success());
    assert!(stderr.contains("could not bind"), "{stderr}");
}

#[test]
fn refuses_negative_and_non_finite_rate_limits() {
    for key in ["RATE_LIMIT_RPS", "RATE_LIMIT_BURST"] {
        for value in ["-5", "NaN", "inf", "-inf", "1e999"] {
            let (status, stderr) = run_expecting_failure(vec![
                ("PAY_TO", PAY_TO),
                ("UPSTREAM_URL", "http://localhost:1"),
                (key, value),
                ("RUST_LOG", "off"),
            ]);
            assert!(!status.success(), "{key}={value} must fail startup");
            assert!(
                stderr.contains(&format!("{key} must be a finite non-negative number")),
                "{key}={value}: {stderr}"
            );
        }
    }
}

#[tokio::test]
async fn rate_limiting_protects_service_without_charging() {
    let mocks = Mocks::start().await;
    let mut env = Service::base_env(&mocks, free_port());
    env.push(("RATE_LIMIT_RPS".into(), "1".into()));
    env.push(("RATE_LIMIT_BURST".into(), "1".into()));
    let svc = Service::start(env).await;

    // First request reaches gate / 402 challenge
    let res1 = svc.get("/v1/test").await;
    assert_eq!(res1.status(), 402);

    // Second immediate request from same client is rate limited to 429
    let res2 = svc.get("/v1/test").await;
    assert_eq!(res2.status(), 429);
    assert_eq!(res2.headers()["retry-after"], "1");
    assert_eq!(res2.headers()["cache-control"], "no-store");
    // Crucial: rate limit rejection happens before payment verification, zero facilitator calls
    assert!(mocks.timeline().is_empty());
}

#[tokio::test]
async fn untrusted_forwarding_headers_cannot_reset_rate_limits() {
    let mocks = Mocks::start().await;
    let mut env = Service::base_env(&mocks, free_port());
    env.extend([
        ("RATE_LIMIT_RPS".into(), "0.001".into()),
        ("RATE_LIMIT_BURST".into(), "1".into()),
    ]);
    let svc = Service::start(env).await;
    assert_eq!(svc.get("/v1/test").await.status(), 402);
    for (name, value) in [
        ("X-Forwarded-For", "192.0.2.1"),
        ("X-Forwarded-For", "192.0.2.2"),
        ("X-Real-IP", "203.0.113.1"),
        ("X-Forwarded-For", "invalid"),
    ] {
        assert_eq!(
            svc.http
                .get(svc.url("/v1/test"))
                .header(name, value)
                .send()
                .await
                .unwrap()
                .status(),
            429
        );
    }
    assert_eq!(svc.get("/healthz").await.status(), 200);
    assert!(mocks.timeline().is_empty());
}

#[tokio::test]
async fn trusted_proxy_chains_keep_client_quotas_isolated() {
    let mocks = Mocks::start().await;
    let mut env = Service::base_env(&mocks, free_port());
    env.extend([
        ("RATE_LIMIT_RPS".into(), "0.001".into()),
        ("RATE_LIMIT_BURST".into(), "1".into()),
        ("RATE_LIMIT_TRUSTED_PROXIES".into(), "127.0.0.0/8".into()),
    ]);
    let svc = Service::start(env).await;
    for (value, status) in [
        ("192.0.2.1, 198.51.100.1, 127.0.0.2", 402),
        ("192.0.2.2, 198.51.100.1, 127.0.0.2", 429),
        ("198.51.100.2, 127.0.0.2", 402),
        ("198.51.100.3, bad", 400),
    ] {
        assert_eq!(
            svc.http
                .get(svc.url("/v1/test"))
                .header("X-Forwarded-For", value)
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
            status,
            "{value}"
        );
    }
    assert_eq!(
        svc.http
            .get(svc.url("/v1/test"))
            .header("X-Real-IP", "198.51.100.3")
            .send()
            .await
            .unwrap()
            .status(),
        402
    );
    assert_eq!(
        svc.http
            .get(svc.url("/v1/test"))
            .header("X-Forwarded-For", "198.51.100.3")
            .send()
            .await
            .unwrap()
            .status(),
        429
    );
    assert!(mocks.timeline().is_empty());
}

#[test]
fn refuses_invalid_trusted_proxy_configuration() {
    for value in ["*", "127.0.0.1/33", "::/129", "127.0.0.1,", "not-an-ip"] {
        let (status, stderr) = run_expecting_failure(vec![
            ("PAY_TO", PAY_TO),
            ("UPSTREAM_URL", "http://localhost:1"),
            ("RATE_LIMIT_TRUSTED_PROXIES", value),
            ("RUST_LOG", "off"),
        ]);
        assert!(!status.success());
        assert!(stderr.contains("RATE_LIMIT_TRUSTED_PROXIES"), "{stderr}");
    }
}

#[test]
fn refuses_invalid_rate_limit_cache_configuration() {
    for (key, values) in [
        (
            "RATE_LIMIT_MAX_CLIENTS",
            ["0", "-1", "1000001", "NaN", "1.5"],
        ),
        (
            "RATE_LIMIT_IDLE_TIMEOUT_SECS",
            ["0", "-1", "86401", "inf", "1.5"],
        ),
    ] {
        for value in values {
            let (status, stderr) = run_expecting_failure(vec![
                ("PAY_TO", PAY_TO),
                ("UPSTREAM_URL", "http://localhost:1"),
                (key, value),
                ("RUST_LOG", "off"),
            ]);
            assert!(!status.success(), "{key}={value} must fail startup");
            assert!(stderr.contains(key), "{key}={value}: {stderr}");
        }
    }
}

#[tokio::test]
async fn rate_limit_capacity_rejects_new_clients_before_payment_work() {
    let mocks = Mocks::start().await;
    let mut env = Service::base_env(&mocks, free_port());
    env.extend([
        ("RATE_LIMIT_RPS".into(), "0.001".into()),
        ("RATE_LIMIT_BURST".into(), "1".into()),
        ("RATE_LIMIT_MAX_CLIENTS".into(), "1".into()),
        ("RATE_LIMIT_IDLE_TIMEOUT_SECS".into(), "1".into()),
        ("RATE_LIMIT_TRUSTED_PROXIES".into(), "127.0.0.1".into()),
    ]);
    let svc = Service::start(env).await;
    let challenge = svc
        .http
        .get(svc.url("/v1/test"))
        .header("x-forwarded-for", "192.0.2.1")
        .send()
        .await
        .unwrap();
    assert_eq!(challenge.status(), 402);
    let requirements =
        serde_json::from_value(header_json(&challenge, "payment-required")["accepts"][0].clone())
            .unwrap();
    let payment = payment_header(&requirements);
    for (ip, status, error) in [
        ("192.0.2.1", 429, "rate_limit_exceeded"),
        ("192.0.2.2", 503, "rate_limit_capacity_exceeded"),
    ] {
        let response = svc
            .http
            .get(svc.url("/v1/test"))
            .header("x-forwarded-for", ip)
            .header("payment-signature", &payment)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), status);
        assert_eq!(response.headers()["cache-control"], "no-store");
        assert!(response.headers().contains_key("retry-after"));
        assert_eq!(response.json::<Value>().await.unwrap()["error"], error);
    }
    for path in ["/healthz", "/livez", "/metrics"] {
        assert_eq!(svc.get(path).await.status(), 200);
    }
    assert!(mocks.timeline().is_empty());
}

#[tokio::test]
async fn rate_limit_capacity_recovers_after_idle_clients_expire() {
    let mocks = Mocks::start().await;
    let mut env = Service::base_env(&mocks, free_port());
    env.extend([
        ("RATE_LIMIT_RPS".into(), "10".into()),
        ("RATE_LIMIT_BURST".into(), "1".into()),
        ("RATE_LIMIT_MAX_CLIENTS".into(), "1".into()),
        ("RATE_LIMIT_IDLE_TIMEOUT_SECS".into(), "1".into()),
        ("RATE_LIMIT_TRUSTED_PROXIES".into(), "127.0.0.1".into()),
    ]);
    let svc = Service::start(env).await;
    assert_eq!(
        svc.http
            .get(svc.url("/v1/test"))
            .header("x-forwarded-for", "192.0.2.1")
            .send()
            .await
            .unwrap()
            .status(),
        402
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut observed_capacity = false;
    loop {
        let response = svc
            .http
            .get(svc.url("/v1/test"))
            .header("x-forwarded-for", "192.0.2.2")
            .send()
            .await
            .unwrap();
        match response.status().as_u16() {
            402 => break,
            503 => observed_capacity = true,
            status => panic!("unexpected status: {status}"),
        }
        assert!(Instant::now() < deadline, "idle client was not reclaimed");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(observed_capacity);
    assert!(mocks.timeline().is_empty());
}

#[test]
fn refuses_invalid_timeout_configurations() {
    let (status, stderr) = run_expecting_failure(vec![
        ("PAY_TO", PAY_TO),
        ("UPSTREAM_URL", "http://localhost:1"),
        ("UPSTREAM_TIMEOUT_MS", "50"),
        ("RUST_LOG", "off"),
    ]);
    assert!(!status.success());
    assert!(
        stderr.contains("UPSTREAM_TIMEOUT_MS must be between 100 and 300000 ms"),
        "{stderr}"
    );

    let (status2, stderr2) = run_expecting_failure(vec![
        ("PAY_TO", PAY_TO),
        ("UPSTREAM_URL", "http://localhost:1"),
        ("FACILITATOR_TIMEOUT_MS", "500000"),
        ("RUST_LOG", "off"),
    ]);
    assert!(!status2.success());
    assert!(
        stderr2.contains("FACILITATOR_TIMEOUT_MS must be between 100 and 300000 ms"),
        "{stderr2}"
    );
}

#[test]
fn refuses_unsafe_or_invalid_facilitator_retry_configuration() {
    for (key, value) in [
        ("FACILITATOR_SETTLE_RETRIES", "2"),
        ("FACILITATOR_SETTLE_RETRIES", "oops"),
        ("FACILITATOR_VERIFY_RETRIES", "6"),
        ("FACILITATOR_VERIFY_BACKOFF_MS", "0"),
    ] {
        let (status, stderr) = run_expecting_failure(vec![
            ("PAY_TO", PAY_TO),
            ("UPSTREAM_URL", "http://localhost:1"),
            ("RUST_LOG", "off"),
            (key, value),
        ]);
        assert!(!status.success());
        assert!(stderr.contains(key), "{stderr}");
    }
}
// ===========================================================================
// shutdown
// ===========================================================================

#[cfg(unix)]
#[tokio::test]
async fn sigterm_shuts_the_service_down_gracefully_with_exit_code_zero() {
    let mocks = Mocks::start().await;
    let mut svc = Service::start_with(&mocks).await;
    assert_eq!(svc.get("/healthz").await.status(), 200);

    let status = svc.terminate();
    assert!(status.success(), "expected a clean exit, got {status}");
    assert!(
        svc.http.get(svc.url("/healthz")).send().await.is_err(),
        "the port must be closed"
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_delivers_webhook_for_an_in_flight_paid_request() {
    let mocks = Mocks::start().await;
    let mut reply = UpstreamReply::json(200);
    reply.delay = Some(Duration::from_millis(700));
    mocks.upstream.set_reply(reply);
    let (url, receiver) = start_webhook_receiver(false).await;
    let mut svc = Service::start(webhook_env(&mocks, url)).await;

    let reqs = svc.requirements("/v1/slow").await;
    let client = svc.http.clone();
    let url = svc.url("/v1/slow");
    let in_flight = tokio::spawn(async move {
        client
            .get(url)
            .header("PAYMENT-SIGNATURE", payment_header(&reqs))
            .send()
            .await
            .unwrap()
    });

    // Wait until the upstream has the request, then ask the service to stop.
    let deadline = Instant::now() + Duration::from_secs(5);
    while mocks.upstream.count() == 0 {
        assert!(
            Instant::now() < deadline,
            "request never reached the upstream"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let status = svc.terminate();

    let resp = in_flight.await.unwrap();
    assert_eq!(
        resp.status(),
        200,
        "graceful shutdown must let the paid request finish"
    );
    assert!(
        resp.headers().contains_key("payment-response"),
        "and settle it"
    );
    assert_eq!(mocks.facilitator.settle_count(), 1);
    assert!(status.success());

    let requests = receiver.requests.lock().unwrap();
    assert_eq!(
        requests.len(),
        1,
        "shutdown must send the settlement webhook"
    );
    let event: Value = serde_json::from_slice(&requests[0].body).unwrap();
    assert_eq!(event["event_type"], "payment_settled");
    assert_eq!(
        event["tx_hash"],
        header_json(&resp, "payment-response")["transaction"]
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_deadline_bounds_wait_for_a_stalled_webhook_receiver() {
    let mocks = Mocks::start().await;
    let (url, receiver) = start_webhook_receiver_with(WebhookReceiver {
        first_response_gate: Some(Arc::new(Semaphore::new(0))),
        ..Default::default()
    })
    .await;
    let mut env = webhook_env(&mocks, url);
    env.push(("SHUTDOWN_TIMEOUT_SECONDS".into(), "1".into()));
    env.push(("RUST_LOG".into(), "kite_x402_service=warn".into()));
    let mut svc = Service::start(env).await;
    assert_eq!(svc.pay_get("/v1/forecast").await.status(), 200);
    wait_for_webhook_count(&receiver, 1).await;

    let start = Instant::now();
    let status = svc.terminate();
    assert!(status.success());
    assert!(start.elapsed() < Duration::from_millis(3500));
    let logs = svc.logs.take().unwrap().join().unwrap();
    assert!(
        logs.contains("Graceful shutdown timeout exceeded"),
        "{logs}"
    );
    assert_eq!(receiver.requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn unknown_routes_return_structured_json_404_with_request_id() {
    let mocks = Mocks::start().await;
    let svc = Service::start_with(&mocks).await;

    let resp = svc.get("/unknown-route").await;
    assert_eq!(resp.status(), 404);
    assert!(resp.headers().contains_key("x-request-id"));
    assert_eq!(
        resp.json::<Value>().await.unwrap(),
        json!({
            "error": "not_found",
            "message": "route not found"
        })
    );
}

#[tokio::test]
async fn request_id_is_echoed_and_forwarded_upstream() {
    let mocks = Mocks::start().await;
    let svc = Service::start_with(&mocks).await;

    // Custom valid request ID.
    let reqs = svc.requirements("/v1/items").await;
    let resp = svc
        .http
        .get(svc.url("/v1/items"))
        .header("PAYMENT-SIGNATURE", payment_header(&reqs))
        .header("X-Request-Id", "trace-client-abc-123")
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers()
            .get("x-request-id")
            .unwrap()
            .to_str()
            .unwrap(),
        "trace-client-abc-123"
    );
    assert_eq!(
        mocks.upstream.last().header("x-request-id"),
        Some("trace-client-abc-123")
    );

    // Missing request ID gets auto-generated.
    let health = svc.get("/healthz").await;
    assert_eq!(health.status(), 200);
    let auto_id = health
        .headers()
        .get("x-request-id")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(auto_id.starts_with("req-"));
}

#[tokio::test]
async fn cors_wildcard_handles_preflight_and_exposes_headers() {
    let mocks = Mocks::start().await;
    let mut env = Service::base_env(&mocks, free_port());
    env.push(("CORS_ORIGIN".into(), "*".into()));
    let svc = Service::start(env).await;

    // 1. Preflight OPTIONS request on /v1/data.
    let preflight = svc
        .http
        .request(reqwest::Method::OPTIONS, svc.url("/v1/data"))
        .header("Origin", "https://app.kiteai.com")
        .header("Access-Control-Request-Method", "GET")
        .send()
        .await
        .unwrap();
    assert_eq!(preflight.status(), 204);
    assert_eq!(
        preflight
            .headers()
            .get("access-control-allow-origin")
            .unwrap(),
        "*"
    );
    assert!(preflight
        .headers()
        .contains_key("access-control-allow-methods"));
    assert!(preflight
        .headers()
        .contains_key("access-control-allow-headers"));

    // 2. Unpaid GET challenge on /v1/data includes exposed headers.
    let challenge = svc
        .http
        .get(svc.url("/v1/data"))
        .header("Origin", "https://app.kiteai.com")
        .send()
        .await
        .unwrap();
    assert_eq!(challenge.status(), 402);
    assert_eq!(
        challenge
            .headers()
            .get("access-control-allow-origin")
            .unwrap(),
        "*"
    );
    let expose = challenge
        .headers()
        .get("access-control-expose-headers")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(expose.contains("Payment-Required"));
    assert!(expose.contains("Payment-Response"));
}

#[tokio::test]
async fn cors_origin_matching_and_vary() {
    let mocks = Mocks::start().await;
    let mut env = Service::base_env(&mocks, free_port());
    env.push((
        "CORS_ORIGIN".into(),
        "https://app.example.com,http://localhost:3000".into(),
    ));
    let svc = Service::start(env).await;

    // Matching origin.
    let preflight = svc
        .http
        .request(reqwest::Method::OPTIONS, svc.url("/v1/data"))
        .header("Origin", "https://app.example.com")
        .header("Access-Control-Request-Method", "GET")
        .send()
        .await
        .unwrap();
    assert_eq!(preflight.status(), 204);
    assert_eq!(
        preflight
            .headers()
            .get("access-control-allow-origin")
            .unwrap(),
        "https://app.example.com"
    );
    assert_eq!(preflight.headers().get("vary").unwrap(), "Origin");

    // Unmatched origin.
    let unmatched = svc
        .http
        .request(reqwest::Method::OPTIONS, svc.url("/v1/data"))
        .header("Origin", "https://unauthorized.org")
        .header("Access-Control-Request-Method", "GET")
        .send()
        .await
        .unwrap();
    assert_eq!(unmatched.status(), 204);
    assert!(!unmatched
        .headers()
        .contains_key("access-control-allow-origin"));
}

#[tokio::test]
async fn cors_nonpreflight_options_keep_payment_and_paid_forwarding() {
    for policy in ["*", "https://app.example.com"] {
        let mocks = Mocks::start().await;
        let mut env = Service::base_env(&mocks, free_port());
        env.extend([
            ("CORS_ORIGIN".into(), policy.into()),
            ("ROUTE_PRICES_REQUIRE_MATCH".into(), "true".into()),
            (
                "ROUTE_PRICES_USD".into(),
                json!([
                    {"method":"GET", "path":"/v1/data", "price":"0.01"},
                    {"method":"OPTIONS", "path":"/v1/data", "price":"0.02"}
                ])
                .to_string(),
            ),
        ]);
        let svc = Service::start(env).await;
        let challenge = svc
            .http
            .request(reqwest::Method::OPTIONS, svc.url("/v1/data"))
            .header("Origin", "https://app.example.com")
            .send()
            .await
            .unwrap();
        assert_eq!(
            challenge.status(),
            402,
            "ordinary OPTIONS lost its payment challenge"
        );
        assert_eq!(challenge.headers()["access-control-allow-origin"], policy);
        assert!(!challenge
            .headers()
            .contains_key("access-control-allow-methods"));
        let required = header_json(&challenge, "payment-required");
        let requirements: PaymentRequirements =
            serde_json::from_value(required["accepts"][0].clone()).unwrap();
        assert_eq!(requirements.amount, "20000000000000000");
        assert!(mocks.timeline().is_empty());
        let response = svc
            .http
            .request(reqwest::Method::OPTIONS, svc.url("/v1/data?format=json"))
            .header("Origin", "https://app.example.com")
            .header("PAYMENT-SIGNATURE", payment_header(&requirements))
            .body("ordinary-options-body")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(header_json(&response, "payment-response")["success"], true);
        assert_eq!(response.headers()["access-control-allow-origin"], policy);
        let forwarded = mocks.upstream.last();
        assert_eq!(forwarded.method, "OPTIONS");
        assert_eq!(forwarded.path_and_query, "/data?format=json");
        assert_eq!(forwarded.body, b"ordinary-options-body");
        assert_eq!(mocks.facilitator.verify_count(), 1);
        assert_eq!(mocks.upstream.count(), 1);
        assert_eq!(mocks.facilitator.settle_count(), 1);
        assert_eq!(mocks.timeline(), ["verify", "upstream", "settle"]);
    }
}

#[tokio::test]
async fn cors_nonpreflight_options_keep_strict_rejection_and_real_preflights() {
    let mocks = Mocks::start().await;
    let mut env = Service::base_env(&mocks, free_port());
    env.extend([
        ("CORS_ORIGIN".into(), "https://app.example.com".into()),
        ("ROUTE_PRICES_REQUIRE_MATCH".into(), "true".into()),
        (
            "ROUTE_PRICES_USD".into(),
            r#"[{"method":"GET","path":"/v1/data","price":"0.01"}]"#.into(),
        ),
    ]);
    let svc = Service::start(env).await;
    for path in ["/v1/data", "/v1/admin"] {
        for signature in [None, Some("synthetic-invalid-payment")] {
            let mut request = svc
                .http
                .request(reqwest::Method::OPTIONS, svc.url(path))
                .header("Origin", "https://app.example.com");
            if let Some(signature) = signature {
                request = request.header("PAYMENT-SIGNATURE", signature);
            }
            let response = request.send().await.unwrap();
            assert_eq!(
                response.status(),
                404,
                "ordinary OPTIONS lost strict-route rejection"
            );
            assert_eq!(
                response.headers()["access-control-allow-origin"],
                "https://app.example.com"
            );
            assert!(!response.headers().contains_key("payment-required"));
            assert_eq!(
                response.json::<Value>().await.unwrap(),
                json!({"error":"not_found","message":"route not found"})
            );
        }
        for origin in ["https://app.example.com", "https://denied.example"] {
            // 真预检不进入支付门；未知路由和被拒绝来源保留原有204/头部策略。
            let preflight = svc
                .http
                .request(reqwest::Method::OPTIONS, svc.url(path))
                .header("Origin", origin)
                .header("Access-Control-Request-Method", "GET")
                .header("Access-Control-Request-Headers", "Payment-Signature")
                .send()
                .await
                .unwrap();
            assert_eq!(preflight.status(), 204);
            assert_eq!(
                preflight
                    .headers()
                    .contains_key("access-control-allow-origin"),
                origin == "https://app.example.com"
            );
            assert_eq!(preflight.headers()["vary"], "Origin");
            assert!(!preflight.headers().contains_key("payment-required"));
        }
    }
    assert!(mocks.timeline().is_empty());
    assert_eq!(mocks.facilitator.verify_count(), 0);
    assert_eq!(mocks.upstream.count(), 0);
    assert_eq!(mocks.facilitator.settle_count(), 0);
}

fn expired_payment_header(requirements: &PaymentRequirements) -> String {
    let payload = kite_x402_axum::types::PaymentPayload {
        x402_version: 2,
        resource: None,
        accepted: requirements.clone(),
        payload: json!({
            "signature": "0xfixture",
            "authorization": {
                "from": PAYER,
                "to": PAY_TO,
                "value": requirements.amount,
                "validAfter": "0",
                "validBefore": "1000",
                "nonce": format!("0x{:064x}", 42),
            }
        }),
        extensions: None,
    };
    STANDARD.encode(serde_json::to_vec(&payload).unwrap())
}

#[tokio::test]
async fn expired_payment_signature_is_rejected_without_calling_facilitator() {
    let mocks = Mocks::start().await;
    let mut env = Service::base_env(&mocks, free_port());
    env.push(("PAYMENT_CLOCK_DRIFT_SECS".into(), "10".into()));
    let svc = Service::start(env).await;

    let reqs = svc.requirements("/v1/forecast").await;
    let resp = svc
        .http
        .get(svc.url("/v1/forecast"))
        .header("PAYMENT-SIGNATURE", expired_payment_header(&reqs))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 402);
    let challenge = header_json(&resp, "payment-required");
    assert!(challenge["error"].as_str().unwrap().contains("expired"));
    assert_eq!(mocks.facilitator.verify_count(), 0);
    assert_eq!(mocks.upstream.count(), 0);
}

#[tokio::test]
async fn metrics_endpoint_tracks_unpaid_challenge_and_settlement() {
    let mocks = Mocks::start().await;
    let svc = Service::start_with(&mocks).await;

    // Check initial metrics
    let resp = svc.get("/metrics/x402").await;
    assert_eq!(resp.status(), 200);
    let init_snap: kite_x402_axum::PaymentMetricsSnapshot = resp.json().await.unwrap();
    assert_eq!(init_snap.requests_total, 0);
    assert_eq!(init_snap.challenges_total, 0);
    assert_eq!(init_snap.settlements_success, 0);

    // Make an unpaid probe (returns 402 challenge)
    let probe = svc.get("/v1/forecast").await;
    assert_eq!(probe.status(), 402);

    // Make a paid request that settles
    let paid = svc.pay_get("/v1/forecast").await;
    assert_eq!(paid.status(), 200);

    // Verify metrics updated
    let resp2 = svc.get("/metrics/x402").await;
    assert_eq!(resp2.status(), 200);
    let after_snap: kite_x402_axum::PaymentMetricsSnapshot = resp2.json().await.unwrap();
    assert!(after_snap.requests_total >= 2);
    assert!(after_snap.challenges_total >= 1);
    assert_eq!(after_snap.settlements_success, 1);
    assert_eq!(after_snap.settlement_success_rate, 1.0);
}

#[tokio::test]
async fn response_carries_security_headers_by_default() {
    let mocks = Mocks::start().await;
    let svc = Service::start_with(&mocks).await;

    let res = svc.http.get(svc.url("/healthz")).send().await.unwrap();
    assert_eq!(res.status(), 200);
    assert_eq!(res.headers()["x-content-type-options"], "nosniff");
    assert_eq!(res.headers()["x-frame-options"], "DENY");
    assert_eq!(res.headers()["x-xss-protection"], "0");
    assert_eq!(
        res.headers()["referrer-policy"],
        "strict-origin-when-cross-origin"
    );
    assert_eq!(
        res.headers()["content-security-policy"],
        "default-src 'none'; frame-ancestors 'none'"
    );

    let res = svc.http.get(svc.url("/v1/forecast")).send().await.unwrap();
    assert_eq!(res.status(), 402);
    assert_eq!(res.headers()["x-content-type-options"], "nosniff");
    assert_eq!(res.headers()["x-frame-options"], "DENY");
}

#[tokio::test]
async fn security_headers_can_be_disabled_via_env() {
    let mocks = Mocks::start().await;
    let mut env = Service::base_env(&mocks, free_port());
    env.push(("SECURITY_HEADERS_ENABLED".into(), "false".into()));
    let svc = Service::start(env).await;

    let res = svc.http.get(svc.url("/healthz")).send().await.unwrap();
    assert_eq!(res.status(), 200);
    assert!(!res.headers().contains_key("x-content-type-options"));
    assert!(!res.headers().contains_key("x-frame-options"));
    assert!(!res.headers().contains_key("content-security-policy"));
}

#[tokio::test]
async fn replay_guard_retries_known_failures_and_blocks_completed_payments() {
    let mocks = Mocks::start().await;
    let mut env = Service::base_env(&mocks, free_port());
    env.push(("PAYMENT_REPLAY_CACHE_SIZE".into(), "1".into()));
    let svc = Service::start(env).await;
    let requirements = svc.requirements("/v1/items").await;
    let payment = payment_header(&requirements);
    mocks.facilitator.set_verify(Reply::Raw {
        status: 503,
        body: "temporary outage".into(),
    });
    let rejected = svc
        .http
        .get(svc.url("/v1/items"))
        .header("PAYMENT-SIGNATURE", &payment)
        .send()
        .await
        .unwrap();
    assert_eq!(rejected.status(), 402);
    assert!(header_json(&rejected, "payment-required")["error"]
        .as_str()
        .unwrap()
        .contains("facilitator verify unavailable"));
    assert_eq!(mocks.upstream.count(), 0);

    mocks.facilitator.set_verify(common::verify_ok());
    mocks.upstream.set_reply(UpstreamReply::json(503));
    let rejected = svc
        .http
        .get(svc.url("/v1/items"))
        .header("X-PAYMENT", &payment)
        .send()
        .await
        .unwrap();
    assert_eq!(rejected.status(), 503);
    assert_eq!(mocks.facilitator.settle_count(), 0);

    mocks.upstream.set_reply(UpstreamReply::json(200));
    let completed = svc
        .http
        .get(svc.url("/v1/items"))
        .header("PAYMENT-SIGNATURE", &payment)
        .send()
        .await
        .unwrap();
    assert_eq!(completed.status(), 200);
    assert!(completed.headers().contains_key("payment-response"));
    let duplicate = svc
        .http
        .get(svc.url("/v1/items"))
        .header("X-PAYMENT", &payment)
        .send()
        .await
        .unwrap();
    assert_eq!(duplicate.status(), 402);
    assert!(header_json(&duplicate, "payment-required")["error"]
        .as_str()
        .unwrap()
        .contains("already been used"));
    assert_eq!(mocks.facilitator.verify_count(), 3);
    assert_eq!(mocks.upstream.count(), 2);
    assert_eq!(mocks.facilitator.settle_count(), 1);
}

#[test]
fn refuses_invalid_replay_cache_configuration() {
    for value in ["0", "-1", "1000001", "NaN", "1.5", "18446744073709551616"] {
        let (status, stderr) = run_expecting_failure(vec![
            ("PAY_TO", PAY_TO),
            ("UPSTREAM_URL", "http://localhost:1"),
            ("PAYMENT_REPLAY_CACHE_SIZE", value),
            ("RUST_LOG", "off"),
        ]);
        assert!(!status.success(), "PAYMENT_REPLAY_CACHE_SIZE={value}");
        assert!(
            stderr.contains("PAYMENT_REPLAY_CACHE_SIZE must be an integer between 1 and 1000000"),
            "{stderr}"
        );
    }
}

#[tokio::test]
async fn blank_replay_configuration_keeps_protection_disabled() {
    let mocks = Mocks::start().await;
    let mut env = Service::base_env(&mocks, free_port());
    env.push(("PAYMENT_REPLAY_CACHE_SIZE".into(), "  ".into()));
    let svc = Service::start(env).await;
    let payment = payment_header(&svc.requirements("/v1/items").await);
    for _ in 0..2 {
        let response = svc
            .http
            .get(svc.url("/v1/items"))
            .header("PAYMENT-SIGNATURE", &payment)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
    }
    assert_eq!(mocks.facilitator.verify_count(), 2);
    assert_eq!(mocks.facilitator.settle_count(), 2);
}

#[cfg(unix)]
#[test]
fn refuses_non_unicode_replay_cache_configuration() {
    use std::os::unix::ffi::OsStringExt;

    let output = isolated_service_command()
        .env("PAY_TO", PAY_TO)
        .env("UPSTREAM_URL", "http://localhost:1")
        .env("RUST_LOG", "off")
        .env(
            "PAYMENT_REPLAY_CACHE_SIZE",
            std::ffi::OsString::from_vec(vec![0xff]),
        )
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr)
        .contains("PAYMENT_REPLAY_CACHE_SIZE must be an integer between 1 and 1000000"));
}

#[tokio::test]
async fn replay_guard_capacity_preserves_records_and_keeps_health_routes_free() {
    let mocks = Mocks::start().await;
    let mut env = Service::base_env(&mocks, free_port());
    env.push(("PAYMENT_REPLAY_CACHE_SIZE".into(), "1".into()));
    let svc = Service::start(env).await;
    let requirements = svc.requirements("/v1/items").await;
    let encode = |nonce: &str| {
        STANDARD.encode(serde_json::to_vec(&json!({
        "x402Version": 2,
        "accepted": requirements,
        "payload": {"signature":"test-signature", "authorization":{"from":PAYER, "nonce":nonce}}
    })).unwrap())
    };
    let first = encode("0xaaaa");
    let second = encode("0xbbbb");
    let completed = svc
        .http
        .get(svc.url("/v1/items"))
        .header("PAYMENT-SIGNATURE", &first)
        .send()
        .await
        .unwrap();
    assert_eq!(completed.status(), 200);
    let saturated = svc
        .http
        .get(svc.url("/v1/items"))
        .header("PAYMENT-SIGNATURE", &second)
        .send()
        .await
        .unwrap();
    assert_eq!(saturated.status(), 503);
    assert_eq!(saturated.headers()["cache-control"], "no-store");
    assert_eq!(saturated.headers()["retry-after"], "1");
    assert_eq!(
        saturated.json::<Value>().await.unwrap()["error"],
        "payment_replay_capacity_exceeded"
    );
    assert_eq!(
        svc.http
            .get(svc.url("/v1/items"))
            .header("PAYMENT-SIGNATURE", &first)
            .send()
            .await
            .unwrap()
            .status(),
        402
    );
    for path in ["/healthz", "/livez", "/metrics"] {
        assert_eq!(svc.get(path).await.status(), 200);
    }
    assert_eq!(mocks.facilitator.verify_count(), 1);
    assert_eq!(mocks.upstream.count(), 1);
    assert_eq!(mocks.facilitator.settle_count(), 1);
}

#[tokio::test]
async fn replay_guard_retains_authorization_after_uncertain_settlement() {
    let mocks = Mocks::start().await;
    let mut env = Service::base_env(&mocks, free_port());
    env.extend([
        ("PAYMENT_REPLAY_CACHE_SIZE".into(), "1".into()),
        ("FACILITATOR_TIMEOUT_MS".into(), "200".into()),
        ("FACILITATOR_SETTLE_RETRIES".into(), "0".into()),
    ]);
    let svc = Service::start(env).await;
    let payment = payment_header(&svc.requirements("/v1/items").await);
    mocks
        .facilitator
        .set_settle(Reply::Delayed(Duration::from_secs(60), json!({})));
    let uncertain = svc
        .http
        .get(svc.url("/v1/items"))
        .header("PAYMENT-SIGNATURE", &payment)
        .send()
        .await
        .unwrap();
    assert_eq!(uncertain.status(), 402);
    assert_eq!(
        header_json(&uncertain, "payment-response")["success"],
        false
    );
    let duplicate = svc
        .http
        .get(svc.url("/v1/items"))
        .header("PAYMENT-SIGNATURE", &payment)
        .send()
        .await
        .unwrap();
    assert_eq!(duplicate.status(), 402);
    assert!(header_json(&duplicate, "payment-required")["error"]
        .as_str()
        .unwrap()
        .contains("already been used"));
    assert_eq!(mocks.facilitator.verify_count(), 1);
    assert_eq!(mocks.upstream.count(), 1);
    assert_eq!(mocks.facilitator.settle_count(), 1);
}

#[tokio::test]
async fn replayed_payment_signature_is_rejected_on_second_request() {
    let mocks = Mocks::start().await;
    let mut env = Service::base_env(&mocks, free_port());
    env.push(("PAYMENT_REPLAY_CACHE_SIZE".into(), "100".into()));
    let svc = Service::start(env).await;

    let reqs = svc.requirements("/v1/forecast").await;
    let header_val = payment_header(&reqs);

    let resp1 = svc
        .http
        .get(svc.url("/v1/forecast"))
        .header("PAYMENT-SIGNATURE", &header_val)
        .send()
        .await
        .unwrap();
    assert_eq!(resp1.status(), 200);
    assert_eq!(mocks.facilitator.verify_count(), 1);

    let resp2 = svc
        .http
        .get(svc.url("/v1/forecast"))
        .header("PAYMENT-SIGNATURE", &header_val)
        .send()
        .await
        .unwrap();
    assert_eq!(resp2.status(), 402);
    let challenge = header_json(&resp2, "payment-required");
    assert!(challenge["error"]
        .as_str()
        .unwrap()
        .contains("already been used"));
    assert_eq!(mocks.facilitator.verify_count(), 1);
}

#[tokio::test]
async fn concurrency_overflow_rejects_with_503_before_payment_and_releases_after() {
    let mocks = Mocks::start().await;
    let mut env = Service::base_env(&mocks, free_port());
    env.push(("MAX_CONCURRENT_REQUESTS".into(), "1".into()));
    let mut reply = UpstreamReply::json(200);
    reply.delay = Some(Duration::from_millis(600));
    mocks.upstream.set_reply(reply);
    let svc = Service::start(env).await;

    let reqs = svc.requirements("/v1/items").await;
    let client = svc.http.clone();
    let url = svc.url("/v1/items");
    let sig = payment_header(&reqs);

    // In-flight request #1 takes the 1 available slot
    let in_flight = tokio::spawn({
        let client = client.clone();
        let url = url.clone();
        let sig = sig.clone();
        async move {
            client
                .get(url)
                .header("PAYMENT-SIGNATURE", sig)
                .send()
                .await
                .unwrap()
        }
    });

    // Wait for request #1 to reach upstream
    let deadline = Instant::now() + Duration::from_secs(5);
    while mocks.upstream.count() == 0 {
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Request #2 arrives while capacity is saturated: must be rejected with 503
    let overflow = client.get(&url).send().await.unwrap();
    assert_eq!(overflow.status(), 503);
    assert_eq!(
        overflow
            .headers()
            .get("retry-after")
            .unwrap()
            .to_str()
            .unwrap(),
        "1"
    );
    assert_eq!(
        overflow
            .headers()
            .get("cache-control")
            .unwrap()
            .to_str()
            .unwrap(),
        "no-store"
    );
    assert_eq!(
        overflow.json::<Value>().await.unwrap(),
        json!({ "error": "service_busy" })
    );

    // Healthz is outside /v1 and remains accessible during saturation
    let health = svc.get("/healthz").await;
    assert_eq!(health.status(), 200);

    // Let in-flight request finish
    let resp1 = in_flight.await.unwrap();
    assert_eq!(resp1.status(), 200);

    // Reset reply delay to zero
    mocks.upstream.set_reply(UpstreamReply::json(200));

    // Request #3 after slot release succeeds
    let resp3 = client.get(&url).send().await.unwrap();
    assert_eq!(
        resp3.status(),
        402,
        "Challenge issued after permit released"
    );
}

#[test]
fn refuses_invalid_max_concurrent_requests() {
    for invalid in ["0", "-1", "not_a_number", "10001"] {
        let (status, stderr) = run_expecting_failure(vec![
            ("PAY_TO", PAY_TO),
            ("UPSTREAM_URL", "http://localhost:1"),
            ("MAX_CONCURRENT_REQUESTS", invalid),
            ("RUST_LOG", "off"),
        ]);
        assert!(
            !status.success(),
            "MAX_CONCURRENT_REQUESTS={invalid} must cause startup failure"
        );
        assert!(
            stderr.contains("MAX_CONCURRENT_REQUESTS"),
            "stderr should mention MAX_CONCURRENT_REQUESTS: {stderr}"
        );
    }
}

#[test]
fn refuses_an_invalid_shutdown_timeout() {
    for bad in ["abc", "-1", "0", "86401", "18446744073709551615"] {
        let (status, stderr) = run_expecting_failure(vec![
            ("PAY_TO", PAY_TO),
            ("UPSTREAM_URL", "http://localhost:1"),
            ("SHUTDOWN_TIMEOUT_SECONDS", bad),
            ("RUST_LOG", "off"),
        ]);
        assert!(!status.success(), "SHUTDOWN_TIMEOUT_SECONDS={bad:?}");
        assert!(
            stderr.contains("SHUTDOWN_TIMEOUT_SECONDS must be an integer between 1 and 86400"),
            "SHUTDOWN_TIMEOUT_SECONDS={bad:?}: {stderr}"
        );
    }
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_timeout_forces_exit_when_exceeded() {
    let mocks = Mocks::start().await;
    let mut reply = UpstreamReply::json(200);
    // Upstream delay is 5s, but shutdown timeout is 1s
    reply.delay = Some(Duration::from_millis(5000));
    mocks.upstream.set_reply(reply);

    let mut env = Service::base_env(&mocks, free_port());
    env.push(("SHUTDOWN_TIMEOUT_SECONDS".into(), "1".into()));
    let mut svc = Service::start(env).await;

    let reqs = svc.requirements("/v1/stuck").await;
    let client = svc.http.clone();
    let url = svc.url("/v1/stuck");
    tokio::spawn(async move {
        let _ = client
            .get(url)
            .header("PAYMENT-SIGNATURE", payment_header(&reqs))
            .send()
            .await;
    });

    let deadline = Instant::now() + Duration::from_secs(5);
    while mocks.upstream.count() == 0 {
        assert!(
            Instant::now() < deadline,
            "request never reached the upstream"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let start = Instant::now();
    let status = svc.terminate();
    let elapsed = start.elapsed();

    // The shutdown timeout was 1s, so the process must exit well before the 5s upstream delay
    assert!(
        elapsed < Duration::from_millis(3500),
        "shutdown should have timed out and terminated within ~1-2s, took {elapsed:?}"
    );
    assert!(status.success());
    assert_eq!(
        mocks.facilitator.settle_count(),
        0,
        "unfinished responses must not settle"
    );
}

#[tokio::test]
async fn shutdown_timeout_does_not_limit_server_uptime() {
    let mocks = Mocks::start().await;
    let mut env = Service::base_env(&mocks, free_port());
    env.push(("SHUTDOWN_TIMEOUT_SECONDS".into(), "1".into()));
    let svc = Service::start(env).await;
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(svc.get("/healthz").await.status(), 200);
}

// Keep the import used on non-unix targets too.
#[allow(dead_code)]
fn _unused(_: Reply) {}

// ---------------------------------------------------------------------------
// background facilitator health probe (FACILITATOR_HEALTH_INTERVAL_SECS)
// ---------------------------------------------------------------------------

/// A facilitator whose `/supported` endpoint counts how often it is hit.
async fn counting_facilitator(
    kinds: Value,
) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    use std::sync::{atomic::Ordering, Arc};

    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    let app = axum::Router::new().route(
        "/supported",
        axum::routing::get(move || {
            let counter = Arc::clone(&counter);
            let kinds = kinds.clone();
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                axum::Json(json!({"kinds": kinds}))
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), hits)
}

fn env_with(mut env: Vec<(String, String)>, key: &str, value: &str) -> Vec<(String, String)> {
    env.retain(|(k, _)| k != key);
    env.push((key.into(), value.into()));
    env
}

#[tokio::test]
async fn background_probe_startup_does_not_fall_back_to_live_requests() {
    use std::sync::{atomic::Ordering, Arc};

    let mocks = Mocks::start().await;
    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let release = Arc::new(tokio::sync::Semaphore::new(0));
    let app = axum::Router::new().route(
        "/supported",
        axum::routing::get({
            let hits = Arc::clone(&hits);
            let release = Arc::clone(&release);
            move || {
                let hits = Arc::clone(&hits);
                let release = Arc::clone(&release);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    // Hold the initial probe open without relying on a slow timer.
                    release.acquire().await.unwrap().forget();
                    axum::Json(json!({"kinds": [
                        {"x402Version": 2, "scheme": "exact", "network": "eip155:2368"}
                    ]}))
                }
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let env = env_with(
        Service::base_env(&mocks, free_port()),
        "FACILITATOR_URL",
        &format!("http://{addr}"),
    );
    let env = env_with(env, "FACILITATOR_HEALTH_INTERVAL_SECS", "86400");
    let svc = Service::start(env).await;

    let deadline = Instant::now() + Duration::from_secs(10);
    while hits.load(Ordering::SeqCst) == 0 {
        assert!(Instant::now() < deadline, "initial probe never started");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    for _ in 0..10 {
        let resp = tokio::time::timeout(Duration::from_secs(2), svc.get("/readyz"))
            .await
            .expect("readiness must not wait for the initial facilitator probe");
        assert_eq!(resp.status(), 503);
        let body = resp.json::<Value>().await.unwrap();
        assert_eq!(body["status"], "not_ready");
        assert_eq!(body["facilitator"], "pending");
        assert!(body.get("checked_at").is_none());
    }
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert_eq!(svc.get("/healthz").await.status(), 200);

    release.add_permits(1);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let resp = svc.get("/readyz").await;
        if resp.status() == 200 {
            let body = resp.json::<Value>().await.unwrap();
            assert_eq!(body["facilitator"], "ok");
            assert!(body["checked_at"].as_u64().unwrap() > 0);
            break;
        }
        assert_eq!(resp.status(), 503);
        assert!(
            Instant::now() < deadline,
            "initial result never reached the cache"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert!(
        mocks.timeline().is_empty(),
        "health polling must not invoke payment or upstream work"
    );
    server.abort();
}

#[tokio::test]
async fn background_probe_serves_readyz_from_cache_instead_of_probing_per_request() {
    use std::sync::atomic::Ordering;

    let mocks = Mocks::start().await;
    let (facilitator_url, hits) = counting_facilitator(json!([
        {"x402Version": 2, "scheme": "exact", "network": "eip155:2368"}
    ]))
    .await;
    let env = env_with(
        Service::base_env(&mocks, free_port()),
        "FACILITATOR_URL",
        &facilitator_url,
    );
    let env = env_with(env, "FACILITATOR_HEALTH_INTERVAL_SECS", "30");
    let svc = Service::start(env).await;

    // The first probe runs right at startup; wait until it has landed.
    let deadline = Instant::now() + Duration::from_secs(10);
    while hits.load(Ordering::SeqCst) == 0 {
        assert!(Instant::now() < deadline, "no background probe within 10s");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let before = hits.load(Ordering::SeqCst);

    for _ in 0..10 {
        let resp = svc.get("/readyz").await;
        assert_eq!(resp.status(), 200);
        let body = resp.json::<Value>().await.unwrap();
        assert_eq!(body["status"], "ready");
        assert!(body["checked_at"].as_u64().unwrap() > 0);
    }
    assert_eq!(
        hits.load(Ordering::SeqCst),
        before,
        "/readyz must not contact the facilitator when the background probe is on"
    );
}

#[tokio::test]
async fn background_probe_checks_route_specific_networks() {
    use std::sync::atomic::Ordering;

    let mocks = Mocks::start().await;
    let (facilitator_url, hits) = counting_facilitator(json!([
        {"x402Version": 2, "scheme": "exact", "network": "eip155:2368"}
    ]))
    .await;
    let env = env_with(
        Service::base_env(&mocks, free_port()),
        "FACILITATOR_URL",
        &facilitator_url,
    );
    let env = env_with(env, "FACILITATOR_HEALTH_INTERVAL_SECS", "86400");
    let env = env_with(
        env,
        "ROUTE_PRICES_USD",
        r#"[{"method":"GET","path":"/v1/reports/{id}","price":"0.05","extra_payment_options":[{"network":"mainnet","price":"0.06"}]}]"#,
    );
    let svc = Service::start(env).await;

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let resp = svc.get("/readyz").await;
        let status = resp.status();
        let body = resp.json::<Value>().await.unwrap();
        if body.get("checked_at").is_some() {
            assert_eq!(status, 503);
            assert_eq!(body["networks"], json!(["eip155:2366", "eip155:2368"]));
            assert!(body["error"].as_str().unwrap().contains("eip155:2366"));
            break;
        }
        assert!(Instant::now() < deadline, "no cached result within 10s");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(svc.get("/readyz").await.status(), 503);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn background_probe_reports_an_unreachable_facilitator_as_503_with_check_time() {
    let mocks = Mocks::start().await;
    let env = env_with(
        Service::base_env(&mocks, free_port()),
        "FACILITATOR_URL",
        "http://127.0.0.1:1",
    );
    let env = env_with(env, "FACILITATOR_HEALTH_INTERVAL_SECS", "30");
    let svc = Service::start(env).await;

    // Readiness stays 503 while the initial probe is pending and after it
    // fails; only a completed probe has `checked_at`.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let resp = svc.get("/readyz").await;
        assert_eq!(resp.status(), 503);
        let body = resp.json::<Value>().await.unwrap();
        assert_eq!(body["status"], "not_ready");
        if body.get("checked_at").is_some() {
            assert_eq!(body["facilitator"], "unreachable");
            return;
        }
        assert!(Instant::now() < deadline, "no cached result within 10s");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[test]
fn refuses_invalid_facilitator_health_interval() {
    for value in ["abc", "-1", "1.5", "86401"] {
        let (status, stderr) = run_expecting_failure(vec![
            ("PAY_TO", PAY_TO),
            ("UPSTREAM_URL", "http://localhost:1"),
            ("FACILITATOR_HEALTH_INTERVAL_SECS", value),
            ("RUST_LOG", "off"),
        ]);
        assert!(!status.success(), "{value} must fail startup");
        assert!(
            stderr.contains("FACILITATOR_HEALTH_INTERVAL_SECS"),
            "{value}: {stderr}"
        );
    }
}

// ---------------------------------------------------------------------------
// EXTRA_PAYMENT_OPTIONS
// ---------------------------------------------------------------------------

#[tokio::test]
async fn extra_payment_options_are_advertised_after_the_primary() {
    let mocks = Mocks::start().await;
    let mut env = Service::base_env(&mocks, free_port());
    env.push(("EXTRA_PAYMENT_OPTIONS".into(), "mainnet:$0.05".into()));
    let svc = Service::start(env).await;

    let resp = svc.get("/v1/forecast").await;
    assert_eq!(resp.status(), 402);
    let challenge = header_json(&resp, "payment-required");
    let accepts = challenge["accepts"].as_array().unwrap();
    assert_eq!(accepts.len(), 2, "primary plus one extra option");

    // Primary first: testnet pieUSD, 18 decimals.
    assert_eq!(accepts[0]["network"], "eip155:2368");
    assert_eq!(accepts[0]["amount"], "1000000000000000");
    // The extra option follows in configured order: mainnet USDC.e, 6 decimals.
    assert_eq!(accepts[1]["network"], "eip155:2366");
    assert_eq!(accepts[1]["amount"], "50000");
    assert_eq!(accepts[1]["payTo"], PAY_TO);

    // Paying the extra option settles against that option's requirements.
    let chosen: PaymentRequirements = serde_json::from_value(accepts[1].clone()).unwrap();
    mocks.facilitator.set_settle(settle_ok(&chosen.network));
    let resp = svc
        .http
        .get(svc.url("/v1/forecast"))
        .header("PAYMENT-SIGNATURE", payment_header(&chosen))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        header_json(&resp, "payment-response")["network"],
        chosen.network
    );
    assert_eq!(
        mocks.timeline(),
        vec!["verify", "upstream", "settle"],
        "the extra option must verify and settle like the primary"
    );
    let sent = mocks.facilitator.verify_requests.lock().unwrap()[0].clone();
    assert_eq!(
        sent["paymentRequirements"]["network"], "eip155:2366",
        "the facilitator must see the option the client chose"
    );
}

#[tokio::test]
async fn extra_payment_options_keep_the_single_option_shape_when_unset() {
    let mocks = Mocks::start().await;
    let svc = Service::start_with(&mocks).await;

    let resp = svc.get("/v1/forecast").await;
    assert_eq!(resp.status(), 402);
    let challenge = header_json(&resp, "payment-required");
    assert_eq!(
        challenge["accepts"].as_array().unwrap().len(),
        1,
        "no EXTRA_PAYMENT_OPTIONS means exactly the primary option"
    );
}

#[test]
fn refuses_malformed_extra_payment_options() {
    for value in ["no-colon-here", "devnet:0.01"] {
        let (status, stderr) = run_expecting_failure(vec![
            ("PAY_TO", PAY_TO),
            ("UPSTREAM_URL", "http://localhost:1"),
            ("EXTRA_PAYMENT_OPTIONS", value),
            ("RUST_LOG", "off"),
        ]);
        assert!(!status.success(), "{value} must fail startup");
        assert!(
            stderr.contains("EXTRA_PAYMENT_OPTIONS"),
            "{value}: {stderr}"
        );
    }
}

#[test]
fn refuses_duplicate_extra_payment_options() {
    for (value, expected_error) in [
        (
            "mainnet:0.001",
            "default payment options option 2 duplicates an earlier payment option",
        ),
        (
            "mainnet:0.05,mainnet:$0.05",
            "default payment options option 3 duplicates an earlier payment option",
        ),
    ] {
        let (status, stderr) = run_expecting_failure(vec![
            ("PAY_TO", PAY_TO),
            ("UPSTREAM_URL", "http://localhost:1"),
            ("EXTRA_PAYMENT_OPTIONS", value),
            ("RUST_LOG", "off"),
        ]);
        assert!(!status.success(), "{value} must fail startup");
        assert!(stderr.contains(expected_error), "{value}: {stderr}");
    }
}

// ---------------------------------------------------------------------------
// webhook delivery (WEBHOOK_URLS / WEBHOOK_SECRET)
// ---------------------------------------------------------------------------

type Seen = std::sync::Arc<std::sync::Mutex<Vec<(axum::http::HeaderMap, Vec<u8>)>>>;

/// A webhook receiver that records every request; returns its URL.
async fn webhook_receiver() -> (String, Seen) {
    let seen: Seen = Default::default();
    let sink = std::sync::Arc::clone(&seen);
    let app = axum::Router::new().route(
        "/hook",
        axum::routing::post(
            move |headers: axum::http::HeaderMap, body: axum::body::Bytes| {
                let sink = std::sync::Arc::clone(&sink);
                async move {
                    sink.lock().unwrap().push((headers, body.to_vec()));
                    axum::http::StatusCode::NO_CONTENT
                }
            },
        ),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{addr}/hook"), seen)
}

const E2E_WEBHOOK_SECRET: &str = "e2e-webhook-secret-0123456789";

#[tokio::test]
async fn a_paid_call_delivers_a_signed_payment_settled_webhook() {
    let mocks = Mocks::start().await;
    let (hook_url, seen) = webhook_receiver().await;
    let env = env_with(
        Service::base_env(&mocks, free_port()),
        "WEBHOOK_URLS",
        &hook_url,
    );
    let env = env_with(env, "WEBHOOK_SECRET", E2E_WEBHOOK_SECRET);
    let svc = Service::start(env).await;

    assert_eq!(svc.pay_get("/v1/forecast").await.status(), 200);

    let deadline = Instant::now() + Duration::from_secs(10);
    while seen.lock().unwrap().is_empty() {
        assert!(Instant::now() < deadline, "no webhook delivered within 10s");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1, "one paid call, one event");
    let (headers, body) = &seen[0];

    let timestamp: u64 = headers["x-kite-timestamp"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(
        kite_x402_axum::verify_signature_at(
            E2E_WEBHOOK_SECRET,
            timestamp,
            body,
            headers["x-kite-signature"].to_str().unwrap(),
            now,
            300,
        ),
        "signature must verify with the configured secret"
    );
    let event: Value = serde_json::from_slice(body).unwrap();
    assert_eq!(event["event_type"], "payment_settled");
    assert_eq!(event["payer"], PAYER);
    assert_eq!(event["tx_hash"], TX_HASH);
}

#[tokio::test]
async fn webhooks_are_off_by_default_and_unsigned_without_a_secret() {
    let mocks = Mocks::start().await;
    let (hook_url, seen) = webhook_receiver().await;

    // Off: no WEBHOOK_URLS, nothing is ever sent anywhere.
    let svc = Service::start(Service::base_env(&mocks, free_port())).await;
    assert_eq!(svc.pay_get("/v1/forecast").await.status(), 200);
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(seen.lock().unwrap().is_empty());
    drop(svc);

    // On without a secret: delivered, but carries no signature header.
    let env = env_with(
        Service::base_env(&mocks, free_port()),
        "WEBHOOK_URLS",
        &hook_url,
    );
    let svc = Service::start(env).await;
    assert_eq!(svc.pay_get("/v1/forecast").await.status(), 200);
    let deadline = Instant::now() + Duration::from_secs(10);
    while seen.lock().unwrap().is_empty() {
        assert!(Instant::now() < deadline, "no webhook delivered within 10s");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let seen = seen.lock().unwrap();
    assert!(seen[0].0.get("x-kite-signature").is_none());
    assert!(seen[0].0.get("x-kite-timestamp").is_some());
}

#[test]
fn refuses_invalid_webhook_configuration() {
    for (key, value, needle) in [
        ("WEBHOOK_URLS", "not a url", "WEBHOOK_URLS"),
        ("WEBHOOK_URLS", "ftp://hooks.example", "WEBHOOK_URLS"),
        ("WEBHOOK_SECRET", "0123456789abcdef", "WEBHOOK_URLS is not"),
        ("WEBHOOK_MAX_RETRIES", "3", "WEBHOOK_URLS is not"),
    ] {
        let (status, stderr) = run_expecting_failure(vec![
            ("PAY_TO", PAY_TO),
            ("UPSTREAM_URL", "http://localhost:1"),
            (key, value),
            ("RUST_LOG", "off"),
        ]);
        assert!(!status.success(), "{key}={value} must fail startup");
        assert!(stderr.contains(needle), "{key}={value}: {stderr}");
    }

    let (status, stderr) = run_expecting_failure(vec![
        ("PAY_TO", PAY_TO),
        ("UPSTREAM_URL", "http://localhost:1"),
        ("WEBHOOK_URLS", "https://hooks.example/h"),
        ("WEBHOOK_SECRET", "too-short"),
        ("RUST_LOG", "off"),
    ]);
    assert!(!status.success());
    assert!(stderr.contains("at least 16"), "{stderr}");
    assert!(
        !stderr.contains("too-short"),
        "the secret must not be echoed"
    );
}

// ---------------------------------------------------------------------------
// Prometheus exposition (/metrics/prometheus)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn prometheus_groups_payment_outcomes_by_configured_route() {
    let mocks = Mocks::start().await;
    let mut env = Service::base_env(&mocks, free_port());
    env.extend([
        ("X402_ROUTE_METRICS".into(), "true".into()),
        (
            "ROUTE_PRICES_USD".into(),
            json!([
                {"method": "GET", "path": "/v1/reports/{id}", "price": "0.05",
                 "extra_payment_options": [{"network": "mainnet", "price": "0.06"}]},
                {"method": "GET", "path": "/v1/reports/sample", "price": "0.02"},
                {"method": "POST", "path": "/v1/reports/{id}", "price": "0.03"}
            ])
            .to_string(),
        ),
    ]);
    let svc = Service::start(env).await;

    assert_eq!(svc.get("/.well-known/x402").await.status(), 200);
    let quote = svc
        .http
        .get(svc.url("/.well-known/x402/quote"))
        .query(&[("method", "GET"), ("path", "/v1/reports/quote-only")])
        .send()
        .await
        .unwrap();
    assert_eq!(quote.status(), 200);

    assert_eq!(
        svc.pay_get("/v1/reports/first?format=json").await.status(),
        200
    );
    mocks.facilitator.set_settle(settle_failed(
        "settlement declined",
        kite_x402_axum::KITE_TESTNET.network,
    ));
    assert_eq!(svc.pay_get("/v1/reports/second").await.status(), 402);
    assert_eq!(svc.get("/v1/reports/sample").await.status(), 402);
    assert_eq!(
        svc.http
            .post(svc.url("/v1/reports/third"))
            .send()
            .await
            .unwrap()
            .status(),
        402
    );
    assert_eq!(svc.get("/v1/unconfigured").await.status(), 402);

    let text = svc.get("/metrics/prometheus").await.text().await.unwrap();
    for (method, route, challenges, settled, failed) in [
        ("GET", "/v1/reports/{id}", 2, 1, 1),
        ("GET", "/v1/reports/sample", 1, 0, 0),
        ("POST", "/v1/reports/{id}", 1, 0, 0),
    ] {
        let labels = format!(r#"method="{method}",route="{route}""#);
        assert_eq!(
            prometheus_sample(
                &text,
                &format!("kite_x402_route_challenges_total{{{labels}}}")
            ),
            Some(challenges),
        );
        for (result, count) in [("success", settled), ("failed", failed)] {
            let sample =
                format!(r#"kite_x402_route_settlements_total{{{labels},result="{result}"}}"#);
            assert_eq!(prometheus_sample(&text, &sample), Some(count));
        }
    }
    assert_eq!(
        prometheus_sample(&text, "kite_x402_challenges_total"),
        Some(5)
    );
    assert_eq!(
        prometheus_sample(&text, r#"kite_x402_settlements_total{result="success"}"#),
        Some(1)
    );
    assert_eq!(
        prometheus_sample(&text, r#"kite_x402_settlements_total{result="failed"}"#),
        Some(1)
    );
    for path in [
        "/first",
        "/second",
        "/third",
        "/unconfigured",
        "/quote-only",
    ] {
        assert!(!text.contains(path), "unexpected path {path} in metrics");
    }
    assert!(!text.contains("format=json"));
}

#[tokio::test]
async fn prometheus_endpoint_is_free_typed_and_reflects_traffic() {
    let mocks = Mocks::start().await;
    let mut env = Service::base_env(&mocks, free_port());
    env.push((
        "ROUTE_PRICES_USD".into(),
        r#"[{"method":"GET","path":"/v1/forecast","price":"0.02"}]"#.into(),
    ));
    let svc = Service::start(env).await;

    assert_eq!(svc.get("/v1/forecast").await.status(), 402);
    assert_eq!(svc.pay_get("/v1/forecast").await.status(), 200);

    // Payment counters must agree with the JSON endpoint (read first; the
    // payment counters are not touched by diagnostics requests).
    let json = svc
        .get("/metrics/x402")
        .await
        .json::<Value>()
        .await
        .unwrap();
    let challenges = json["challenges_total"].as_u64().unwrap();
    let settled = json["settlements_success"].as_u64().unwrap();
    assert!(challenges >= 1 && settled == 1, "{json}");

    let resp = svc.get("/metrics/prometheus").await;
    assert_eq!(resp.status(), 200, "diagnostics are free");
    assert_eq!(
        resp.headers()["content-type"],
        "text/plain; version=0.0.4; charset=utf-8"
    );
    assert_eq!(resp.headers()["cache-control"], "no-store");
    let text = resp.text().await.unwrap();

    assert!(!text.contains("kite_x402_route_"));
    assert!(!text.contains("kite_x402_reconciliation_"));
    assert!(
        !text.contains("kite_x402_webhook_"),
        "no webhook metrics unless WEBHOOK_URLS is set"
    );

    assert!(
        text.contains(&format!(
            "kite_x402_settlements_total{{result=\"success\"}} {settled}\n"
        )),
        "{text}"
    );
    assert!(
        text.contains(&format!("kite_x402_challenges_total {challenges}\n")),
        "{text}"
    );
    // Process counters from the service: the paid call and its challenge(s)
    // were all counted, and the types are declared.
    assert!(text.contains("# TYPE kite_x402_service_requests_total counter\n"));
    assert!(text.contains("# TYPE kite_x402_service_active_requests gauge\n"));
    let sample = |name: &str| -> u64 {
        text.lines()
            .find_map(|l| l.strip_prefix(&format!("{name} ")))
            .unwrap_or_else(|| panic!("missing {name}"))
            .parse()
            .unwrap()
    };
    assert!(sample("kite_x402_service_requests_total") >= 3);
    assert!(sample("kite_x402_service_paid_challenges_total") >= 1);

    // Every non-comment line is `name[{labels}] <number>`.
    for line in text.lines().filter(|l| !l.starts_with('#')) {
        let value = line.rsplit(' ').next().unwrap();
        assert!(value.parse::<i64>().is_ok(), "bad sample line: {line}");
    }
    // One TYPE line per family, no duplicates.
    let mut families: Vec<&str> = text
        .lines()
        .filter_map(|l| l.strip_prefix("# TYPE "))
        .map(|l| l.split(' ').next().unwrap())
        .collect();
    let total = families.len();
    families.sort_unstable();
    families.dedup();
    assert_eq!(families.len(), total, "duplicate metric family");
}

#[tokio::test]
async fn the_json_metrics_endpoints_are_unchanged() {
    let mocks = Mocks::start().await;
    let svc = Service::start(Service::base_env(&mocks, free_port())).await;
    let json = svc.get("/metrics").await.json::<Value>().await.unwrap();
    assert_eq!(json["status"], "ok");
    let payments = svc
        .get("/metrics/x402")
        .await
        .json::<Value>()
        .await
        .unwrap();
    assert!(payments.get("settlements_success").is_some());
}

const WEBHOOK_METRICS: [&str; 6] = [
    "kite_x402_webhook_queued",
    "kite_x402_webhook_in_flight",
    "kite_x402_webhook_attempts_total",
    "kite_x402_webhook_delivered_total",
    "kite_x402_webhook_failed_attempts_total",
    "kite_x402_webhook_abandoned_total",
];

#[tokio::test]
async fn prometheus_reports_the_full_webhook_picture_after_a_successful_delivery() {
    let mocks = Mocks::start().await;
    let (url, receiver) = start_webhook_receiver(false).await;
    let svc = Service::start(webhook_env(&mocks, url)).await;

    let text = svc.get("/metrics/prometheus").await.text().await.unwrap();
    for name in WEBHOOK_METRICS {
        assert_eq!(
            prometheus_sample(&text, name),
            Some(0),
            "{name} before traffic"
        );
    }
    assert!(text.contains("# TYPE kite_x402_webhook_queued gauge\n"));
    assert!(text.contains("# TYPE kite_x402_webhook_in_flight gauge\n"));
    assert!(text.contains("# TYPE kite_x402_webhook_attempts_total counter\n"));
    assert!(text.contains("# TYPE kite_x402_webhook_delivered_total counter\n"));
    assert!(text.contains("# TYPE kite_x402_webhook_failed_attempts_total counter\n"));

    assert_eq!(svc.pay_get("/v1/forecast").await.status(), 200);
    let text = wait_for_prometheus(&svc, |text| {
        prometheus_sample(text, "kite_x402_webhook_delivered_total") == Some(1)
            && prometheus_sample(text, "kite_x402_webhook_queued") == Some(0)
            && prometheus_sample(text, "kite_x402_webhook_in_flight") == Some(0)
    })
    .await;
    assert_eq!(
        prometheus_sample(&text, "kite_x402_webhook_attempts_total"),
        Some(1)
    );
    assert_eq!(
        prometheus_sample(&text, "kite_x402_webhook_failed_attempts_total"),
        Some(0)
    );
    assert_eq!(
        prometheus_sample(&text, "kite_x402_webhook_abandoned_total"),
        Some(0)
    );
    assert_eq!(receiver.requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn prometheus_counts_a_failed_attempt_and_the_resulting_abandonment_separately() {
    let mocks = Mocks::start().await;
    let (url, _receiver) = start_webhook_receiver(true).await;
    let mut env = webhook_env(&mocks, url);
    env.push(("WEBHOOK_MAX_RETRIES".into(), "0".into()));
    let svc = Service::start(env).await;

    assert_eq!(svc.pay_get("/v1/forecast").await.status(), 200);
    let text = wait_for_prometheus(&svc, |text| {
        prometheus_sample(text, "kite_x402_webhook_abandoned_total") == Some(1)
    })
    .await;
    assert_eq!(
        prometheus_sample(&text, "kite_x402_webhook_attempts_total"),
        Some(1)
    );
    assert_eq!(
        prometheus_sample(&text, "kite_x402_webhook_failed_attempts_total"),
        Some(1)
    );
    assert_eq!(
        prometheus_sample(&text, "kite_x402_webhook_delivered_total"),
        Some(0)
    );
    assert_eq!(
        prometheus_sample(&text, "kite_x402_webhook_queued"),
        Some(0)
    );
}

// 非成功/畸形facilitator响应可能回显签名；错误格式化不能复制到日志或买方响应。
#[tokio::test]
async fn facilitator_privacy_verify_failures_keep_402_and_retry_counts() {
    const MARKER: &str = "synthetic-facilitator-private-value";
    for (status, body, calls) in [
        (503, MARKER.to_owned(), 2),
        (200, json!({"isValid": MARKER}).to_string(), 1),
    ] {
        let mocks = Mocks::start().await;
        mocks.facilitator.set_verify(Reply::Raw { status, body });
        let mut env = Service::debug_env(&mocks, free_port());
        env.push(("FACILITATOR_VERIFY_RETRIES".into(), "1".into()));
        let svc = Service::start(env).await;
        let response = svc.pay_get("/v1/forecast").await;
        assert_eq!(response.status(), 402);
        let challenge = header_json(&response, "payment-required");
        let body = response.text().await.unwrap();
        assert_eq!(mocks.facilitator.verify_count(), calls);
        assert_eq!(mocks.facilitator.settle_count(), 0);
        assert_eq!(mocks.upstream.count(), 0);
        assert!(challenge["error"]
            .as_str()
            .unwrap()
            .contains("facilitator verify unavailable"));
        assert!(
            !challenge.to_string().contains(MARKER) && !body.contains(MARKER),
            "facilitator body exposed to buyer"
        );
        let logs = svc.stop_and_read_logs();
        assert!(
            !logs.contains(MARKER),
            "facilitator body exposed in verify logs"
        );
        assert!(logs.contains("Facilitator verify unavailable") && logs.contains("status=402"));
        if status == 503 {
            assert!(logs.contains("retrying with backoff"));
        }
    }
}

#[tokio::test]
async fn facilitator_privacy_settle_failures_remain_unconfirmed_and_single_attempt() {
    const MARKER: &str = "synthetic-facilitator-private-value";
    for (status, body) in [
        (503, MARKER.to_owned()),
        (200, json!({"success": MARKER}).to_string()),
    ] {
        let mocks = Mocks::start().await;
        mocks.facilitator.set_settle(Reply::Raw { status, body });
        let mut env = Service::debug_env(&mocks, free_port());
        env.push(("FACILITATOR_VERIFY_RETRIES".into(), "2".into()));
        let svc = Service::start(env).await;
        let response = svc.pay_get("/v1/forecast").await;
        assert_eq!(response.status(), 402);
        let receipt = header_json(&response, "payment-response");
        let body = response.text().await.unwrap();
        assert_eq!(receipt["success"], false);
        assert!(receipt["errorReason"]
            .as_str()
            .unwrap()
            .contains("facilitator settle unavailable"));
        assert_eq!(mocks.facilitator.verify_count(), 1);
        assert_eq!(mocks.facilitator.settle_count(), 1);
        assert_eq!(mocks.upstream.count(), 1);
        assert!(
            !receipt.to_string().contains(MARKER) && !body.contains(MARKER),
            "facilitator body exposed in unconfirmed receipt"
        );
        let logs = svc.stop_and_read_logs();
        assert!(
            !logs.contains(MARKER),
            "facilitator body exposed in settlement logs"
        );
        assert!(logs.contains("Facilitator returned") && logs.contains("status=402"));
    }
}

#[tokio::test]
async fn facilitator_privacy_transport_and_startup_omit_endpoint_credentials() {
    const MARKER: &str = "synthetic-facilitator-private-value";
    let mocks = Mocks::start().await;
    // 端口0无监听，显式失败而不依赖外部网络；凭据仅为公开合成夹具。
    let target = format!("http://{MARKER}:{MARKER}@127.0.0.1:0/v2?key={MARKER}#{MARKER}");
    let mut env = Service::debug_env(&mocks, free_port());
    env.push(("FACILITATOR_URL".into(), target));
    let svc = Service::start(env).await;
    let ready = svc.get("/readyz").await;
    assert_eq!(ready.status(), 503);
    let ready_body = ready.text().await.unwrap();
    let response = svc.pay_get("/v1/forecast").await;
    assert_eq!(response.status(), 402);
    let challenge = header_json(&response, "payment-required");
    assert_eq!(mocks.facilitator.verify_count(), 0);
    assert_eq!(mocks.upstream.count(), 0);
    assert!(
        !ready_body.contains(MARKER) && !challenge.to_string().contains(MARKER),
        "facilitator URL exposed in error response"
    );
    let logs = svc.stop_and_read_logs();
    assert!(
        !logs.contains(MARKER),
        "facilitator URL exposed in startup or request logs"
    );
    assert!(logs.contains("127.0.0.1:0/v2"));
    assert!(
        logs.contains("Configured kite-x402 wrapper")
            && logs.contains("Facilitator HTTP request failed")
    );
}

// URL 查询参数可能包含调用凭据；诊断日志不能复制它们，实际转发仍须保留。
#[tokio::test]
async fn debug_query_paid_requests_preserve_forwarding_without_logging_values() {
    let mocks = Mocks::start().await;
    let svc = Service::start(Service::debug_env(&mocks, free_port())).await;
    let path = "/v1/forecast?api_key=query-privacy-fixture&region=north";
    let challenge = svc.get(path).await;
    assert_eq!(challenge.status(), 402);
    let requirements =
        serde_json::from_value(header_json(&challenge, "payment-required")["accepts"][0].clone())
            .unwrap();
    let response = svc
        .http
        .get(svc.url(path))
        .header("PAYMENT-SIGNATURE", payment_header(&requirements))
        .header("X-Request-Id", "query-log-paid")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["x-request-id"], "query-log-paid");
    assert_eq!(
        mocks.upstream.last().path_and_query,
        "/forecast?api_key=query-privacy-fixture&region=north"
    );
    assert_eq!(mocks.facilitator.settle_count(), 1);
    let logs = svc.stop_and_read_logs();
    assert!(
        !logs.contains("query-privacy-fixture"),
        "request query leaked into paid service logs"
    );
    assert!(
        logs.contains("/v1/forecast")
            && logs.contains("status=200")
            && logs.contains("query-log-paid")
    );
}

#[tokio::test]
async fn debug_query_free_and_unpaid_paths_do_not_log_query_values() {
    let mocks = Mocks::start().await;
    let svc = Service::start(Service::debug_env(&mocks, free_port())).await;
    for (path, status) in [
        ("/healthz?token=query-privacy-fixture", 200),
        ("/missing?token=query-privacy-fixture", 404),
        ("/v1/forecast?token=query-privacy-fixture", 402),
    ] {
        assert_eq!(svc.get(path).await.status(), status);
    }
    assert_eq!(mocks.upstream.count(), 0);
    assert_eq!(mocks.facilitator.verify_count(), 0);
    let logs = svc.stop_and_read_logs();
    assert!(
        !logs.contains("query-privacy-fixture"),
        "request query leaked into unpaid service logs"
    );
    assert!(
        logs.contains("status=200") && logs.contains("status=404") && logs.contains("status=402")
    );
}

#[tokio::test]
async fn debug_query_transport_failures_do_not_reintroduce_urls_through_errors() {
    let mocks = Mocks::start().await;
    let mut env = Service::debug_env(&mocks, free_port());
    env.push(("UPSTREAM_URL".into(), "http://127.0.0.1:0".into()));
    let svc = Service::start(env).await;
    let path = "/v1/forecast?token=query-privacy-fixture";
    let challenge = svc.get(path).await;
    assert_eq!(challenge.status(), 402);
    let requirements =
        serde_json::from_value(header_json(&challenge, "payment-required")["accepts"][0].clone())
            .unwrap();
    let response = svc
        .http
        .get(svc.url(path))
        .header("PAYMENT-SIGNATURE", payment_header(&requirements))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 502);
    assert_eq!(mocks.facilitator.verify_count(), 1);
    assert_eq!(mocks.facilitator.settle_count(), 0);
    let logs = svc.stop_and_read_logs();
    assert!(
        !logs.contains("query-privacy-fixture"),
        "request query leaked into transport-error logs"
    );
    assert!(logs.contains("Upstream API request failed") && logs.contains("status=502"));
}

#[tokio::test]
async fn upstream_startup_privacy_omits_userinfo_at_info_level() {
    let mocks = Mocks::start().await;
    let mut target = reqwest::Url::parse(&mocks.upstream_url).unwrap();
    target.set_username("synthetic-upstream-user").unwrap();
    target
        .set_password(Some("synthetic-upstream-password"))
        .unwrap();
    target.set_path("/api");
    let mut env = Service::base_env(&mocks, free_port());
    env.extend([
        ("UPSTREAM_URL".into(), target.to_string()),
        ("RUST_LOG".into(), "kite_x402_service=info".into()),
        ("NO_COLOR".into(), "1".into()),
    ]);
    let service = Service::start(env).await;
    assert_eq!(service.get("/healthz").await.status(), 200);
    assert!(mocks.timeline().is_empty());
    let logs = service.stop_and_read_logs();
    assert!(
        !logs.contains("synthetic-upstream-user") && !logs.contains("synthetic-upstream-password"),
        "configured upstream secret appeared in startup logs"
    );
    assert!(
        logs.contains("Configured kite-x402 wrapper")
            && logs.contains("127.0.0.1")
            && logs.contains("/api")
    );
}

#[test]
fn upstream_startup_rejects_query_and_fragment_without_echoing_them() {
    // 占用端口，确保 URL 校验失效时子进程也会退出。
    let listener = StdListener::bind("0.0.0.0:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let output = isolated_service_command()
        .env("PORT", port.to_string())
        .env("PAY_TO", PAY_TO)
        .env(
            "UPSTREAM_URL",
            "http://127.0.0.1:1/api?token=synthetic-upstream-query#synthetic-upstream-fragment",
        )
        .env("RUST_LOG", "kite_x402_service=info")
        .output()
        .expect("spawn service binary");
    assert!(!output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    for logs in [&stdout, &stderr] {
        assert!(
            !logs.contains("synthetic-upstream-query")
                && !logs.contains("synthetic-upstream-fragment"),
            "configured upstream secret appeared in startup logs"
        );
    }
    assert!(stderr.contains("UPSTREAM_URL must not contain a query or fragment"));
    assert!(!stderr.contains("could not bind"));
}

#[tokio::test]
async fn upstream_startup_privacy_keeps_url_credentials_on_paid_forwarding() {
    let mocks = Mocks::start().await;
    let mut target = reqwest::Url::parse(&mocks.upstream_url).unwrap();
    target.set_username("synthetic-paid-user").unwrap();
    target
        .set_password(Some("synthetic-paid-password"))
        .unwrap();
    target.set_path("/base");
    let mut env = Service::debug_env(&mocks, free_port());
    env.push(("UPSTREAM_URL".into(), target.to_string()));
    let service = Service::start(env).await;
    let response = service.pay_get("/v1/forecast?region=north").await;
    assert_eq!(response.status(), 200);
    let expected = format!(
        "Basic {}",
        STANDARD.encode("synthetic-paid-user:synthetic-paid-password")
    );
    assert_eq!(
        mocks.upstream.last().header("authorization"),
        Some(expected.as_str())
    );
    assert_eq!(
        mocks.upstream.last().path_and_query,
        "/base/forecast?region=north"
    );
    assert_eq!(mocks.timeline(), ["verify", "upstream", "settle"]);
    let logs = service.stop_and_read_logs();
    assert!(
        !logs.contains("synthetic-paid-user")
            && !logs.contains("synthetic-paid-password")
            && !logs.contains(&expected),
        "configured upstream secret appeared in startup logs"
    );
    assert!(logs.contains("Configured kite-x402 wrapper") && logs.contains("/base"));
}

#[tokio::test]
async fn upstream_startup_privacy_preserves_plain_targets_and_safe_metadata() {
    let mocks = Mocks::start().await;
    let mut env = Service::debug_env(&mocks, free_port());
    env.extend([
        (
            "UPSTREAM_URL".into(),
            format!("{}/base", mocks.upstream_url),
        ),
        ("UPSTREAM_AUTH_HEADER".into(), "X-Api-Key".into()),
        (
            "UPSTREAM_AUTH_VALUE".into(),
            "synthetic-configured-value".into(),
        ),
    ]);
    let service = Service::start(env).await;
    let response = service.pay_get("/v1/forecast?region=north").await;
    assert_eq!(response.status(), 200);
    assert_eq!(
        mocks.upstream.last().header("x-api-key"),
        Some("synthetic-configured-value")
    );
    assert_eq!(
        mocks.upstream.last().path_and_query,
        "/base/forecast?region=north"
    );
    assert_eq!(mocks.timeline(), ["verify", "upstream", "settle"]);
    let logs = service.stop_and_read_logs();
    assert!(!logs.contains("synthetic-configured-value"));
    assert!(
        logs.contains("Configured kite-x402 wrapper")
            && logs.contains("auth_injected=true")
            && logs.contains("price_usd=")
            && logs.contains("network=testnet")
    );
}
// ---------------------------------------------------------------------------
// HTTP-level fuzzing of the running service (deterministic, seeded)
// ---------------------------------------------------------------------------

/// Same xorshift64* generator as the library's unit tests; seeds are constants,
/// so any failure reproduces exactly.
struct FuzzRng(u64);

impl FuzzRng {
    fn next_u64(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, bound: u64) -> u64 {
        self.next_u64() % bound
    }
    fn index(&mut self, len: usize) -> usize {
        self.below(len as u64) as usize
    }
    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.index(items.len())]
    }
    fn chance(&mut self, one_in: u64) -> bool {
        self.below(one_in) == 0
    }
    /// Between 0 and `max - 1` random bytes.
    fn bytes_up_to(&mut self, max: usize) -> Vec<u8> {
        let len = self.index(max);
        (0..len).map(|_| (self.next_u64() >> 24) as u8).collect()
    }
    fn text(&mut self, pool: &[&str], pieces: usize) -> String {
        (0..pieces).map(|_| *self.pick(pool)).collect()
    }
}

const PATH_PIECES: &[&str] = &[
    "/",
    "v1",
    "forecast",
    "..",
    ".",
    "%2e",
    "%2E%2e",
    "%2f",
    "%5c",
    "%00",
    "%",
    "%zz",
    "%c0%ae",
    "%e2%80%ae",
    "%F0%9F%98%80",
    "//",
    ";",
    "?",
    "?a=b",
    "#",
    "\\",
    "é",
    "中",
    "*",
    "@",
    ":",
    "~",
    "healthz",
    "metrics",
    "readyz",
    "metrics/prometheus",
    "x402",
    "a",
    "0",
    " ",
];

const HEADER_VALUE_PIECES: &[&str] = &[
    "",
    " ",
    "a",
    "0",
    "-1",
    "999999999999999999999999",
    "null",
    "{}",
    "[",
    "\"",
    "\\",
    ",",
    ";",
    "=",
    "*",
    "://",
    "::1",
    "127.0.0.1",
    "1.2.3.4, 5.6.7.8",
    "eyJ4NDAyVmVyc2lvbiI6Mn0=",
    "e30=",
    "AAAA",
    "====",
    "%",
    "\t",
    "é",
    "中",
    "😀",
    "Bearer x",
    "chunked",
    "gzip",
    "identity",
];

/// Sends `request` over a fresh TCP connection and returns the numeric status
/// of the first response, or `None` if the server closed without answering.
async fn raw_exchange(port: u16, request: &[u8]) -> Option<u16> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let work = async {
        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .ok()?;
        stream.write_all(request).await.ok()?;
        let mut head = Vec::new();
        let mut chunk = [0u8; 2048];
        while head.len() < 16 && !head.windows(2).any(|w| w == b"\r\n") {
            let n = stream.read(&mut chunk).await.ok()?;
            if n == 0 {
                break;
            }
            head.extend_from_slice(&chunk[..n]);
        }
        let line = String::from_utf8_lossy(&head);
        let mut parts = line.split_whitespace();
        let version = parts.next()?;
        if !version.starts_with("HTTP/") {
            return None;
        }
        parts.next()?.parse::<u16>().ok()
    };
    tokio::time::timeout(Duration::from_secs(3), work)
        .await
        .ok()
        .flatten()
}

fn fuzz_request(rng: &mut FuzzRng) -> Vec<u8> {
    let methods = [
        "GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD", "TRACE", "CONNECT", "BREW",
        "get", "",
    ];
    let mut out: Vec<u8> = Vec::new();

    match rng.below(10) {
        // Pure garbage, sometimes with a plausible prefix.
        0 => {
            if rng.chance(2) {
                out.extend_from_slice(b"GET / HTTP/1.1\r\n");
            }
            out.extend(rng.bytes_up_to(600));
            return out;
        }
        // Absolute-form, asterisk-form and odd versions.
        1 => {
            let target = *rng.pick(&[
                "http://evil.example/v1/x",
                "*",
                "/",
                "//v1//x",
                "http://127.0.0.1:1/",
            ]);
            let version = *rng.pick(&[
                "HTTP/1.1",
                "HTTP/1.0",
                "HTTP/0.9",
                "HTTP/2.0",
                "HTTP/9.9",
                "HTCPCP/1.0",
                "",
            ]);
            out.extend_from_slice(
                format!("{} {} {}\r\n", rng.pick(&methods), target, version).as_bytes(),
            );
        }
        _ => {
            let path_pieces = 1 + rng.index(8);
            // Most requests aim at the paid area so the payment gate, the
            // route matcher and the proxy see hostile input, not just the router.
            let prefix = if rng.chance(3) { "/" } else { "/v1/" };
            let mut path = format!("{prefix}{}", rng.text(PATH_PIECES, path_pieces));
            if rng.chance(20) {
                path.push_str(&"a".repeat(rng.index(20_000)));
            }
            let method = *rng.pick(&methods);
            out.extend_from_slice(format!("{method} {path} HTTP/1.1\r\n").as_bytes());
        }
    }

    out.extend_from_slice(b"Host: 127.0.0.1\r\n");
    let header_count = rng.index(10);
    let names = [
        "X-PAYMENT",
        "PAYMENT-SIGNATURE",
        "PAYMENT-REQUIRED",
        "X-Forwarded-For",
        "Forwarded",
        "X-Real-IP",
        "Origin",
        "Access-Control-Request-Method",
        "Access-Control-Request-Headers",
        "Content-Type",
        "Authorization",
        "Cookie",
        "Referer",
        "User-Agent",
        "Idempotency-Key",
        "Accept-Encoding",
        "Range",
        "If-None-Match",
        "X-Kite-Signature",
    ];
    // Framing headers are what make a request unparseable, so use them rarely;
    // otherwise nearly every case would stop at the HTTP layer.
    let framing = [
        "Content-Length",
        "Transfer-Encoding",
        "Expect",
        "Connection",
        "Upgrade",
        "TE",
        "Trailer",
        "Host",
    ];
    for _ in 0..header_count {
        let name = if rng.chance(8) {
            *rng.pick(&framing)
        } else {
            *rng.pick(&names)
        };
        let piece_count = rng.index(5);
        let mut value = rng.text(HEADER_VALUE_PIECES, piece_count).into_bytes();
        if rng.chance(8) {
            value.extend(rng.bytes_up_to(40)); // arbitrary, often non-UTF-8, bytes
            value.retain(|b| *b != b'\r' && *b != b'\n');
        }
        if rng.chance(25) {
            value = "x".repeat(rng.index(70_000)).into_bytes(); // oversized header
        }
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(&value);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");

    // Body: absent, mismatching, chunked-looking, or random.
    match rng.below(5) {
        0 => out.extend(rng.bytes_up_to(300)),
        1 => out.extend_from_slice(b"5\r\nhello\r\n0\r\n\r\n"),
        2 => out.extend_from_slice(b"ffffffffffffffff\r\nx"),
        _ => {}
    }
    out
}

#[tokio::test]
async fn fuzzed_http_traffic_never_yields_a_5xx_a_crash_or_a_panic() {
    let mocks = Mocks::start().await;
    let mut svc = Service::start(Service::base_env(&mocks, free_port())).await;
    let port = svc.port;
    let mut rng = FuzzRng(0xF022_5EED);

    let mut seen_status = std::collections::BTreeMap::<u16, usize>::new();
    let mut unanswered = 0usize;
    for round in 0..2000 {
        let request = fuzz_request(&mut rng);
        match raw_exchange(port, &request).await {
            Some(status) => {
                *seen_status.entry(status).or_default() += 1;
                assert!(
                    status < 500,
                    "round {round}: {status} for request {:?}",
                    String::from_utf8_lossy(&request[..request.len().min(300)])
                );
            }
            None => unanswered += 1,
        }
        if round % 100 == 0 {
            assert!(
                svc.child.try_wait().unwrap().is_none(),
                "service died at round {round}"
            );
        }
    }

    // The service must still serve normal traffic, correctly.
    assert_eq!(svc.get("/healthz").await.status(), 200);
    assert_eq!(svc.get("/v1/forecast").await.status(), 402);
    assert!(svc.child.try_wait().unwrap().is_none(), "service exited");
    eprintln!("fuzz status distribution: {seen_status:?}, unanswered: {unanswered}");
    assert!(
        seen_status.values().sum::<usize>() > 300,
        "too few answered requests to be meaningful: {seen_status:?} (unanswered {unanswered})"
    );

    svc.child.kill().unwrap();
    svc.child.wait().unwrap();
    let stderr = svc.stderr_so_far();
    assert!(
        !stderr.contains("panicked"),
        "the service panicked:\n{stderr}"
    );
}

/// Same idea over paid routes: hostile payment headers on real paths must be
/// refused with a 4xx challenge, never settle, and never crash anything.
#[tokio::test]
async fn fuzzed_payment_headers_are_always_refused_and_never_reach_the_facilitator() {
    let mocks = Mocks::start().await;
    let svc = Service::start(Service::base_env(&mocks, free_port())).await;
    let mut rng = FuzzRng(0x009A_71ED);

    let valid = STANDARD.encode(r#"{"x402Version":2,"accepted":{},"payload":{}}"#);
    for round in 0..600 {
        let header_value = match rng.below(6) {
            0 => valid.clone(),
            1 => STANDARD.encode(rng.bytes_up_to(200)),
            2 => {
                let pieces = 1 + rng.index(6);
                rng.text(HEADER_VALUE_PIECES, pieces)
            }
            3 => "A".repeat(rng.index(9000)),
            4 => valid[..rng.index(valid.len())].to_owned(),
            _ => format!("{valid}{}", rng.text(HEADER_VALUE_PIECES, 2)),
        };
        let header_value: String = header_value.chars().filter(|c| !c.is_control()).collect();
        let name = *rng.pick(&["X-PAYMENT", "PAYMENT-SIGNATURE"]);
        let request = format!(
            "GET /v1/forecast HTTP/1.1\r\nHost: 127.0.0.1\r\n{name}: {header_value}\r\nConnection: close\r\n\r\n"
        );
        let status = raw_exchange(svc.port, request.as_bytes()).await;
        assert!(
            matches!(status, Some(400..=499) | None),
            "round {round}: status {status:?} for header {header_value:?}"
        );
    }
    assert_eq!(
        mocks.facilitator.settle_count(),
        0,
        "nothing hostile may ever settle"
    );
    assert_eq!(svc.get("/healthz").await.status(), 200);
}

#[tokio::test]
async fn equivalent_spellings_of_a_priced_path_get_the_priced_challenge() {
    let mocks = Mocks::start().await;
    let mut env = Service::base_env(&mocks, free_port());
    env.extend([
        ("PRICE_USD".into(), "0.01".into()),
        (
            "ROUTE_PRICES_USD".into(),
            json!([
                {"method": "GET", "path": "/v1/premium", "price": "0.50"},
                {"method": "GET", "path": "/v1/reports/{id}", "price": "0.25"},
            ])
            .to_string(),
        ),
    ]);
    let svc = Service::start(env).await;

    // 0.50 and 0.25 in the asset's 18-decimal atomic units.
    for path in [
        "/v1/premium",
        "/v1/%70remium",
        "/v1/p%72emium",
        "/v1//premium",
        "/v1/premium/",
        "/v1//%70remium//",
    ] {
        assert_eq!(
            svc.requirements(path).await.amount,
            "500000000000000000",
            "{path} must cost the premium price"
        );
    }
    for path in ["/v1/reports/42", "/v1/reports/%34%32", "/v1/reports//42/"] {
        assert_eq!(
            svc.requirements(path).await.amount,
            "250000000000000000",
            "{path}"
        );
    }
    // Genuinely different resources keep the default price.
    for path in ["/v1/Premium", "/v1/premium2", "/v1/a/premium"] {
        assert_eq!(
            svc.requirements(path).await.amount,
            "10000000000000000",
            "{path}"
        );
    }
}
