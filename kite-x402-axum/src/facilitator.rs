//! A small HTTP client for the Kite facilitator's `/verify` and `/settle`
//! endpoints. Mirrors the request/response shape the TypeScript and Go
//! SDKs put on the wire: `POST {base}/verify` and `POST {base}/settle`
//! with `{x402Version, paymentPayload, paymentRequirements}`, JSON in,
//! JSON out.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::types::{PaymentPayload, PaymentRequirements, SettleResponse, VerifyResponse};

/// Default per-request timeout for facilitator HTTP calls.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum body size for all facilitator responses, including HTTP errors (64 KiB).
pub const MAX_FACILITATOR_RESPONSE_BYTES: usize = 64 * 1024;

/// Retry policy for verification only. Settlement outcomes may be unknown after
/// a transport or server error, so settlement is never automatically repeated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetryConfig {
    /// Maximum retries for transient verification failures. 0 disables retries.
    pub max_retries: u32,
    /// Initial backoff delay for the first retry.
    pub initial_backoff: Duration,
    /// Upper bound for exponential backoff delay.
    pub max_backoff: Duration,
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self {
            max_retries: 0,
            initial_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_secs(2),
        }
    }
}

impl RetryConfig {
    /// Creates a new retry configuration.
    #[must_use]
    pub fn new(max_retries: u32, initial_backoff: Duration, max_backoff: Duration) -> Self {
        Self {
            max_retries,
            initial_backoff,
            max_backoff,
        }
    }

    /// Calculates backoff duration for the given 0-indexed attempt using exponential backoff.
    #[must_use]
    pub fn calculate_backoff(&self, attempt: u32) -> Duration {
        let factor = 2u32.saturating_pow(attempt);
        let backoff = self.initial_backoff.saturating_mul(factor);
        std::cmp::min(backoff, self.max_backoff)
    }
}

/// A facilitator call failed at the transport or protocol level (the
/// facilitator was unreachable, timed out, or returned something that
/// isn't a valid verify/settle response). This is distinct from the
/// facilitator successfully answering "payment invalid" or "settlement
/// failed", which are ordinary [`VerifyResponse`]/[`SettleResponse`]
/// values, not errors.
#[derive(Error)]
pub enum FacilitatorError {
    /// Response exceeded the bounded buffer; this failure is never retried.
    #[error("facilitator {op} response exceeds {limit} bytes (HTTP {status})")]
    ResponseTooLarge {
        /// Operation being performed.
        op: &'static str,
        /// HTTP response status.
        status: u16,
        /// Maximum accepted body size in bytes.
        limit: usize,
    },
    /// The HTTP request to the facilitator failed (network, TLS, timeout, or decoding error).
    #[error("facilitator request failed: {}", request_error_kind(.0))]
    Request(#[source] reqwest::Error),
    /// The facilitator answered with a non-success status or an unparseable body.
    #[error("facilitator {op} returned {status} ({})", safe_response_detail(.op, *.status, .body))]
    BadResponse {
        /// The operation being performed (e.g. `verify` or `settle`).
        op: &'static str,
        /// HTTP status code returned by the facilitator.
        status: u16,
        /// Response body or parse detail, retained for explicit inspection.
        ///
        /// This may contain sensitive data. Display/Debug omit remote values;
        /// Display retains recognized local capability messages with valid
        /// network IDs. Review explicit field access before logging or forwarding.
        body: String,
    },
}

fn safe_response_detail<'a>(op: &str, status: u16, body: &'a str) -> &'a str {
    const MISSING: &str = "configured x402 v2 exact capability is not offered";
    const PREFIX: &str = "x402 v2 exact capability is not offered for: ";
    fn is_network(value: &str) -> bool {
        let Some((namespace, reference)) = value.split_once(':') else {
            return false;
        };
        (3..=8).contains(&namespace.len())
            && namespace
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && (1..=32).contains(&reference.len())
            && reference
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    }
    // probe的缺失能力提示来自本地配置比对，不是远端body；只保留固定文本和合法
    // CAIP-2标识，防止隐藏部署错误，也防止伪造前缀的任意字符串绕过脱敏。
    if op == "probe"
        && (200..300).contains(&status)
        && (body == MISSING
            || body
                .strip_prefix(PREFIX)
                .is_some_and(|values| values.split(", ").all(is_network)))
    {
        body
    } else {
        "response details omitted"
    }
}

fn request_error_kind(error: &reqwest::Error) -> &'static str {
    if error.is_timeout() {
        "timeout"
    } else if error.is_connect() {
        "connection"
    } else if error.is_body() {
        "body"
    } else if error.is_decode() {
        "decode"
    } else if error.is_builder() {
        "request construction"
    } else {
        "transport"
    }
}

impl From<reqwest::Error> for FacilitatorError {
    fn from(error: reqwest::Error) -> Self {
        // 保留超时/连接分类及错误源；URL副本可能包含部署凭据，不能随错误链传播。
        Self::Request(error.without_url())
    }
}

impl std::fmt::Debug for FacilitatorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ResponseTooLarge { op, status, limit } => f
                .debug_struct("ResponseTooLarge")
                .field("op", op)
                .field("status", status)
                .field("limit", limit)
                .finish(),
            Self::Request(error) => f
                .debug_tuple("Request")
                .field(&request_error_kind(error))
                .finish(),
            Self::BadResponse { op, status, .. } => f
                .debug_struct("BadResponse")
                .field("op", op)
                .field("status", status)
                .field("body", &"[redacted]")
                .finish(),
        }
    }
}

/// Check actual bytes without relying on response length metadata.
async fn read_bounded_body(
    mut response: reqwest::Response,
    op: &'static str,
) -> Result<Vec<u8>, FacilitatorError> {
    let status = response.status().as_u16();
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if chunk.len() > MAX_FACILITATOR_RESPONSE_BYTES - bytes.len() {
            return Err(FacilitatorError::ResponseTooLarge {
                op,
                status,
                limit: MAX_FACILITATOR_RESPONSE_BYTES,
            });
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

/// HTTP client for one facilitator base URL (e.g.
/// `https://facilitator.pieverse.io/v2`). Operation names are appended to
/// the URL path, preserving the query and ignoring the fragment.
#[derive(Clone)]
pub struct FacilitatorClient {
    http: reqwest::Client,
    base_url: String,
    retry_config: RetryConfig,
}

impl std::fmt::Debug for FacilitatorClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FacilitatorClient")
            .field("base_url", &crate::diagnostics::url_for_log(&self.base_url))
            .field("retry_config", &self.retry_config)
            .finish_non_exhaustive()
    }
}

#[derive(Serialize)]
struct FacilitatorRequest<'a> {
    #[serde(rename = "x402Version")]
    x402_version: u32,
    #[serde(rename = "paymentPayload")]
    payment_payload: &'a PaymentPayload,
    #[serde(rename = "paymentRequirements")]
    payment_requirements: &'a PaymentRequirements,
}

impl FacilitatorClient {
    /// Returns the facilitator base URL.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Returns the active retry configuration.
    #[must_use]
    pub fn retry_config(&self) -> RetryConfig {
        self.retry_config
    }

    /// Sets retry configuration using a builder pattern.
    #[must_use]
    pub fn with_retry_config(mut self, config: RetryConfig) -> Self {
        self.retry_config = config;
        self
    }

    /// Sets retry configuration in-place.
    pub fn set_retry_config(&mut self, config: RetryConfig) {
        self.retry_config = config;
    }

    /// Builds a client for `base_url` with [`DEFAULT_TIMEOUT`].
    pub fn new(base_url: impl Into<String>) -> Self {
        Self::with_timeout(base_url, DEFAULT_TIMEOUT)
    }

    /// Builds a client for `base_url` with a custom per-request timeout.
    pub fn with_timeout(base_url: impl Into<String>, timeout: Duration) -> Self {
        let http = reqwest::Client::builder()
            .timeout(timeout)
            // Every request built here carries the buyer's signed payment
            // authorization in its body. reqwest's default policy follows a
            // redirect to any host and keeps the POST body on 307/308, which
            // would hand that signature to whatever host the facilitator
            // points at. Reuse the proxy's policy: follow same-origin hops
            // (so a trailing-slash or http->https redirect still works) and
            // stop at everything else, surfacing the 3xx as an error.
            .redirect(crate::proxy::same_origin_redirect_policy())
            .build()
            .expect("reqwest client with default TLS backend");
        let mut base_url = base_url.into();
        if !base_url.contains(['?', '#']) {
            base_url.truncate(base_url.trim_end_matches('/').len());
        }
        Self {
            http,
            base_url,
            retry_config: RetryConfig::default(),
        }
    }

    /// Builds a client for `base_url` with custom timeout and retry configuration.
    pub fn with_retry(
        base_url: impl Into<String>,
        timeout: Duration,
        retry_config: RetryConfig,
    ) -> Self {
        Self::with_timeout(base_url, timeout).with_retry_config(retry_config)
    }

    /// Posts to the facilitator's `/verify` endpoint.
    pub async fn verify(
        &self,
        payload: &PaymentPayload,
        requirements: &PaymentRequirements,
    ) -> Result<VerifyResponse, FacilitatorError> {
        self.call("verify", payload, requirements).await
    }

    /// Posts to the facilitator's `/settle` endpoint.
    pub async fn settle(
        &self,
        payload: &PaymentPayload,
        requirements: &PaymentRequirements,
    ) -> Result<SettleResponse, FacilitatorError> {
        self.call("settle", payload, requirements).await
    }

    /// Checks that the facilitator advertises a valid x402 v2 exact capability.
    pub async fn probe(&self) -> Result<(), FacilitatorError> {
        self.probe_networks(&[]).await
    }

    /// Checks x402 v2 exact support for the configured CAIP-2 network.
    /// This is a readiness check, not proof of successful settlement.
    pub async fn probe_network(&self, network: &str) -> Result<(), FacilitatorError> {
        self.probe_networks(&[network]).await
    }

    /// Checks x402 v2 exact support for every configured CAIP-2 network in one request.
    /// An empty slice checks that at least one such capability exists, as [`Self::probe`] does.
    pub async fn probe_networks(&self, networks: &[&str]) -> Result<(), FacilitatorError> {
        #[derive(Deserialize)]
        struct Supported {
            kinds: Vec<Kind>,
        }
        #[derive(Deserialize)]
        struct Kind {
            #[serde(rename = "x402Version")]
            version: u32,
            scheme: String,
            network: String,
        }
        let url = self.endpoint_url("supported");
        let response = self.http.get(&url).send().await?;
        let status = response.status();
        let bytes = read_bounded_body(response, "probe").await?;
        if !status.is_success() {
            return Err(FacilitatorError::BadResponse {
                op: "probe",
                status: status.as_u16(),
                body: "supported endpoint rejected readiness check".into(),
            });
        }
        let supported = serde_json::from_slice::<Supported>(&bytes).map_err(|error| {
            FacilitatorError::BadResponse {
                op: "probe",
                status: status.as_u16(),
                body: format!("could not parse facilitator supported response: {error}"),
            }
        })?;
        let exact_networks: std::collections::HashSet<_> = supported
            .kinds
            .iter()
            .filter(|kind| kind.version == 2 && kind.scheme == "exact" && !kind.network.is_empty())
            .map(|kind| kind.network.as_str())
            .collect();
        let missing: Vec<_> = networks
            .iter()
            .copied()
            .filter(|network| !exact_networks.contains(network))
            .collect();
        if !exact_networks.is_empty() && missing.is_empty() {
            return Ok(());
        }
        let body = if networks.len() > 1 {
            format!(
                "x402 v2 exact capability is not offered for: {}",
                missing.join(", ")
            )
        } else {
            "configured x402 v2 exact capability is not offered".into()
        };
        Err(FacilitatorError::BadResponse {
            op: "probe",
            status: status.as_u16(),
            body,
        })
    }

    fn endpoint_url(&self, op: &str) -> String {
        let Ok(mut url) = reqwest::Url::parse(&self.base_url) else {
            // 交给 reqwest 按现有方式报告请求构建错误。
            return self.base_url.clone();
        };
        let path = format!("{}/{op}", url.path().trim_end_matches('/'));
        url.set_path(&path);
        url.set_fragment(None);
        url.into()
    }

    async fn call<T: serde::de::DeserializeOwned>(
        &self,
        op: &'static str,
        payload: &PaymentPayload,
        requirements: &PaymentRequirements,
    ) -> Result<T, FacilitatorError> {
        let max_retries = if op == "verify" {
            self.retry_config.max_retries
        } else {
            0
        };

        let mut attempt = 0;
        loop {
            match self.send_single(op, payload, requirements).await {
                Ok(resp) => return Ok(resp),
                Err(err) => {
                    let is_transient = match &err {
                        FacilitatorError::ResponseTooLarge { .. } => false,
                        FacilitatorError::Request(error) => {
                            error.is_connect() || error.is_timeout()
                        }
                        FacilitatorError::BadResponse { status, .. } => {
                            *status >= 500 && *status < 600
                        }
                    };

                    if attempt < max_retries && is_transient {
                        let backoff = self.retry_config.calculate_backoff(attempt);
                        tracing::warn!(
                            op = %op,
                            attempt = attempt + 1,
                            max_retries = max_retries,
                            backoff_ms = backoff.as_millis(),
                            error = %err,
                            "Transient facilitator failure, retrying with backoff"
                        );
                        tokio::time::sleep(backoff).await;
                        attempt += 1;
                    } else {
                        return Err(err);
                    }
                }
            }
        }
    }

    async fn send_single<T: serde::de::DeserializeOwned>(
        &self,
        op: &'static str,
        payload: &PaymentPayload,
        requirements: &PaymentRequirements,
    ) -> Result<T, FacilitatorError> {
        let body = FacilitatorRequest {
            x402_version: payload.x402_version,
            payment_payload: payload,
            payment_requirements: requirements,
        };

        let url = self.endpoint_url(op);
        let log_url = crate::diagnostics::url_for_log(&url);
        tracing::debug!(op = %op, url = %log_url, "Sending HTTP request to facilitator");

        let response = match self.http.post(&url).json(&body).send().await {
            Ok(resp) => resp,
            Err(err) => {
                let error = FacilitatorError::from(err);
                tracing::error!(op = %op, url = %log_url, error = %error, "Facilitator HTTP request failed");
                return Err(error);
            }
        };

        let status = response.status();
        let bytes = read_bounded_body(response, op).await?;
        let text = String::from_utf8_lossy(&bytes);

        if !status.is_success() {
            tracing::warn!(
                op = %op,
                url = %log_url,
                status = status.as_u16(),
                body_bytes = bytes.len(),
                "Facilitator returned non-success HTTP status"
            );
            return Err(FacilitatorError::BadResponse {
                op,
                status: status.as_u16(),
                body: text.into_owned(),
            });
        }

        tracing::debug!(
            op = %op,
            url = %log_url,
            status = status.as_u16(),
            "Facilitator returned success HTTP status"
        );

        serde_json::from_slice(&bytes).map_err(|e| {
            tracing::error!(
                op = %op,
                url = %log_url,
                status = status.as_u16(),
                // serde类型错误可能回显响应字符串；诊断只保留固定类别与位置。
                category = ?e.classify(),
                line = e.line(),
                column = e.column(),
                body_bytes = bytes.len(),
                "Failed to parse facilitator JSON response"
            );
            FacilitatorError::BadResponse {
                op,
                status: status.as_u16(),
                body: format!("could not parse facilitator {op} response: {e}"),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    use axum::{
        body::to_bytes,
        extract::{Request, State},
        http::{header, StatusCode},
        response::{IntoResponse, Response},
        Router,
    };
    use serde_json::{json, Value};
    use tokio::net::TcpListener;

    /// One request as the fake facilitator saw it.
    #[derive(Clone, Debug)]
    struct Seen {
        path: String,
        query: Option<String>,
        content_type: Option<String>,
        body: Value,
    }

    /// A minimal fake facilitator: records requests, answers every `/verify`
    /// and `/settle` (under any prefix) with a canned `(status, body)`.
    struct Fake {
        verify: Mutex<(u16, String)>,
        settle: Mutex<(u16, String)>,
        settle_sequence: Mutex<Vec<(u16, String)>>,
        delay: Mutex<Option<Duration>>,
        seen: Mutex<Vec<Seen>>,
    }

    impl Fake {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                verify: Mutex::new((200, json!({ "isValid": true }).to_string())),
                settle: Mutex::new((
                    200,
                    json!({ "success": true, "transaction": "0xtx", "network": "eip155:2368" })
                        .to_string(),
                )),
                settle_sequence: Mutex::new(vec![]),
                delay: Mutex::new(None),
                seen: Mutex::new(vec![]),
            })
        }
        fn set_verify(&self, status: u16, body: &str) {
            *self.verify.lock().unwrap() = (status, body.to_owned());
        }
        fn set_settle(&self, status: u16, body: &str) {
            *self.settle.lock().unwrap() = (status, body.to_owned());
        }
        fn set_settle_sequence(&self, responses: Vec<(u16, String)>) {
            *self.settle_sequence.lock().unwrap() = responses;
        }
        fn seen(&self) -> Vec<Seen> {
            self.seen.lock().unwrap().clone()
        }
    }

    async fn handler(State(fake): State<Arc<Fake>>, req: Request) -> Response {
        let (parts, body) = req.into_parts();
        let bytes = to_bytes(body, usize::MAX).await.unwrap();
        let path = parts.uri.path().to_owned();
        fake.seen.lock().unwrap().push(Seen {
            path: path.clone(),
            query: parts.uri.query().map(str::to_owned),
            content_type: parts
                .headers
                .get(header::CONTENT_TYPE)
                .map(|v| v.to_str().unwrap().to_owned()),
            body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        });
        let delay = *fake.delay.lock().unwrap();
        if let Some(d) = delay {
            tokio::time::sleep(d).await;
        }
        let (status, body) = if path.ends_with("/supported") {
            (
                200,
                json!({"kinds":[{"x402Version":2,"scheme":"exact","network":"eip155:2368"}]})
                    .to_string(),
            )
        } else if path.ends_with("/verify") {
            fake.verify.lock().unwrap().clone()
        } else {
            let mut seq = fake.settle_sequence.lock().unwrap();
            if !seq.is_empty() {
                seq.remove(0)
            } else {
                fake.settle.lock().unwrap().clone()
            }
        };
        (StatusCode::from_u16(status).unwrap(), body).into_response()
    }

    async fn start() -> (String, Arc<Fake>) {
        let fake = Fake::new();
        let app = Router::new().fallback(handler).with_state(fake.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{addr}"), fake)
    }

    fn requirements() -> PaymentRequirements {
        PaymentRequirements {
            scheme: "exact".into(),
            network: "eip155:2368".into(),
            amount: "1000".into(),
            asset: "0xasset".into(),
            pay_to: "0xpayto".into(),
            max_timeout_seconds: 60,
            extra: None,
        }
    }

    fn payload() -> PaymentPayload {
        PaymentPayload {
            x402_version: 2,
            resource: None,
            accepted: requirements(),
            payload: json!({ "signature": "0xsig" }),
            extensions: None,
        }
    }

    // ---- construction ------------------------------------------------------

    #[test]
    fn default_timeout_is_thirty_seconds() {
        assert_eq!(DEFAULT_TIMEOUT, Duration::from_secs(30));
    }

    #[test]
    fn base_url_has_trailing_slashes_trimmed_but_keeps_the_version_prefix() {
        assert_eq!(
            FacilitatorClient::new("https://f.example/v2").base_url(),
            "https://f.example/v2"
        );
        assert_eq!(
            FacilitatorClient::new("https://f.example/v2/").base_url(),
            "https://f.example/v2"
        );
        assert_eq!(
            FacilitatorClient::new("https://f.example/v2///").base_url(),
            "https://f.example/v2"
        );
        assert_eq!(
            FacilitatorClient::new(String::from("http://x")).base_url(),
            "http://x"
        );
    }

    #[test]
    fn client_is_clone_and_debug() {
        let c = FacilitatorClient::with_timeout("http://x/v2", Duration::from_secs(1));
        let d = c.clone();
        assert_eq!(c.base_url(), d.base_url());
        assert!(format!("{c:?}").contains("http://x/v2"));
    }

    // ---- request shape -----------------------------------------------------

    #[tokio::test]
    async fn verify_posts_json_to_slash_verify() {
        let (url, fake) = start().await;
        FacilitatorClient::new(&url)
            .verify(&payload(), &requirements())
            .await
            .unwrap();

        let seen = fake.seen();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].path, "/verify");
        assert!(seen[0]
            .content_type
            .as_deref()
            .unwrap()
            .starts_with("application/json"));
        assert_eq!(seen[0].body["x402Version"], 2);
        assert_eq!(
            seen[0].body["paymentPayload"]["payload"]["signature"],
            "0xsig"
        );
        assert_eq!(
            seen[0].body["paymentPayload"]["accepted"]["payTo"],
            "0xpayto"
        );
        assert_eq!(seen[0].body["paymentRequirements"]["amount"], "1000");
        assert_eq!(
            seen[0].body.as_object().unwrap().len(),
            3,
            "exactly three top-level keys"
        );
    }

    #[tokio::test]
    async fn settle_posts_json_to_slash_settle() {
        let (url, fake) = start().await;
        FacilitatorClient::new(&url)
            .settle(&payload(), &requirements())
            .await
            .unwrap();

        let seen = fake.seen();
        assert_eq!(seen[0].path, "/settle");
        assert_eq!(
            seen[0].body["paymentRequirements"]["network"],
            "eip155:2368"
        );
    }

    #[tokio::test]
    async fn the_version_prefix_in_the_base_url_is_kept_and_trailing_slash_is_not_doubled() {
        let (url, fake) = start().await;
        let client = FacilitatorClient::new(format!("{url}/v2/"));
        client.verify(&payload(), &requirements()).await.unwrap();
        client.settle(&payload(), &requirements()).await.unwrap();

        let paths: Vec<_> = fake.seen().into_iter().map(|s| s.path).collect();
        assert_eq!(paths, vec!["/v2/verify", "/v2/settle"]);
    }

    #[tokio::test]
    async fn facilitator_endpoints_extend_the_path_and_preserve_the_query() {
        let query = "tenant=a%2Fb&tenant=&token=fixture/";
        for (suffix, expected_query) in [
            (format!("?{query}"), Some(query)),
            (format!("?{query}#note"), Some(query)),
            ("#note".to_owned(), None),
        ] {
            let (url, fake) = start().await;
            let client = FacilitatorClient::new(format!("{url}/v2/tenant%2Fid///{suffix}"));
            let probe = client.probe_network("eip155:2368").await;
            let verify = client.verify(&payload(), &requirements()).await;
            let settle = client.settle(&payload(), &requirements()).await;

            let seen = fake.seen();
            let targets: Vec<_> = seen
                .iter()
                .map(|request| (request.path.as_str(), request.query.as_deref()))
                .collect();
            assert_eq!(
                targets,
                [
                    ("/v2/tenant%2Fid/supported", expected_query),
                    ("/v2/tenant%2Fid/verify", expected_query),
                    ("/v2/tenant%2Fid/settle", expected_query),
                ],
            );
            probe.unwrap();
            assert!(verify.unwrap().is_valid);
            assert!(settle.unwrap().success);
        }
    }

    #[tokio::test]
    async fn x402_version_on_the_wire_comes_from_the_payload() {
        let (url, fake) = start().await;
        let mut p = payload();
        p.x402_version = 1;
        FacilitatorClient::new(&url)
            .verify(&p, &requirements())
            .await
            .unwrap();
        assert_eq!(fake.seen()[0].body["x402Version"], 1);
    }

    #[tokio::test]
    async fn optional_fields_that_are_none_are_not_sent() {
        let (url, fake) = start().await;
        FacilitatorClient::new(&url)
            .verify(&payload(), &requirements())
            .await
            .unwrap();
        let body = &fake.seen()[0].body;
        assert!(body["paymentRequirements"].get("extra").is_none());
        assert!(body["paymentPayload"].get("resource").is_none());
        assert!(body["paymentPayload"].get("extensions").is_none());
    }

    // ---- response parsing --------------------------------------------------

    #[tokio::test]
    async fn verify_parses_a_valid_answer() {
        let (url, fake) = start().await;
        fake.set_verify(200, r#"{"isValid":true,"payer":"0xabc"}"#);
        let v = FacilitatorClient::new(&url)
            .verify(&payload(), &requirements())
            .await
            .unwrap();
        assert!(v.is_valid);
        assert_eq!(v.payer.as_deref(), Some("0xabc"));
    }

    #[tokio::test]
    async fn an_invalid_payment_is_an_ok_value_not_an_error() {
        let (url, fake) = start().await;
        fake.set_verify(
            200,
            r#"{"isValid":false,"invalidReason":"expired","invalidMessage":"too late"}"#,
        );
        let v = FacilitatorClient::new(&url)
            .verify(&payload(), &requirements())
            .await
            .unwrap();
        assert!(!v.is_valid);
        assert_eq!(v.invalid_reason.as_deref(), Some("expired"));
        assert_eq!(v.invalid_message.as_deref(), Some("too late"));
    }

    #[tokio::test]
    async fn a_failed_settlement_is_an_ok_value_not_an_error() {
        let (url, fake) = start().await;
        fake.set_settle(
            200,
            r#"{"success":false,"errorReason":"reverted","errorMessage":"boom","transaction":"","network":"eip155:2368"}"#,
        );
        let s = FacilitatorClient::new(&url)
            .settle(&payload(), &requirements())
            .await
            .unwrap();
        assert!(!s.success);
        assert_eq!(s.error_reason.as_deref(), Some("reverted"));
        assert_eq!(s.error_message.as_deref(), Some("boom"));
    }

    #[tokio::test]
    async fn settle_parses_a_success_receipt() {
        let (url, fake) = start().await;
        fake.set_settle(
            200,
            r#"{"success":true,"transaction":"0xhash","network":"eip155:2368","payer":"0xp","amount":"1000"}"#,
        );
        let s = FacilitatorClient::new(&url)
            .settle(&payload(), &requirements())
            .await
            .unwrap();
        assert!(s.success);
        assert_eq!(
            (s.transaction.as_str(), s.amount.as_deref()),
            ("0xhash", Some("1000"))
        );
    }

    // ---- error mapping -----------------------------------------------------

    #[tokio::test]
    async fn non_success_status_becomes_bad_response_with_op_status_and_body() {
        for status in [400u16, 401, 404, 429, 500, 502, 503] {
            let (url, fake) = start().await;
            fake.set_verify(status, "upstream said no");
            fake.set_settle(status, "settle said no");
            let client = FacilitatorClient::new(&url);

            match client
                .verify(&payload(), &requirements())
                .await
                .unwrap_err()
            {
                FacilitatorError::BadResponse {
                    op,
                    status: s,
                    body,
                } => {
                    assert_eq!(
                        (op, s, body.as_str()),
                        ("verify", status, "upstream said no")
                    );
                }
                other => {
                    panic!("expected BadResponse, got {other:?}")
                }
            }
            match client
                .settle(&payload(), &requirements())
                .await
                .unwrap_err()
            {
                FacilitatorError::BadResponse {
                    op,
                    status: s,
                    body,
                } => {
                    assert_eq!((op, s, body.as_str()), ("settle", status, "settle said no"));
                }
                other => {
                    panic!("expected BadResponse, got {other:?}")
                }
            }
        }
    }

    #[tokio::test]
    async fn unparseable_success_body_becomes_bad_response() {
        let (url, fake) = start().await;
        for body in [
            "",
            "<html>hi</html>",
            "null",
            "[]",
            r#"{"isValid":"yes"}"#,
            r#"{"other":1}"#,
        ] {
            fake.set_verify(200, body);
            let err = FacilitatorClient::new(&url)
                .verify(&payload(), &requirements())
                .await
                .unwrap_err();
            match err {
                FacilitatorError::BadResponse {
                    op: "verify",
                    status: 200,
                    body,
                } => {
                    assert!(
                        body.starts_with("could not parse facilitator verify response"),
                        "{body}"
                    );
                }
                other => panic!("expected BadResponse for {body:?}, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn settle_body_missing_required_fields_becomes_bad_response() {
        let (url, fake) = start().await;
        fake.set_settle(200, r#"{"success":true}"#); // no transaction / network
        let err = FacilitatorClient::new(&url)
            .settle(&payload(), &requirements())
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            FacilitatorError::BadResponse {
                op: "settle",
                status: 200,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn connection_refused_becomes_a_request_error() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let err = FacilitatorClient::new(format!("http://{addr}"))
            .verify(&payload(), &requirements())
            .await
            .unwrap_err();
        match err {
            FacilitatorError::Request(e) => assert!(e.is_connect(), "{e}"),
            other => {
                panic!("expected Request, got {other:?}")
            }
        }
    }

    #[tokio::test]
    async fn slow_facilitator_becomes_a_timeout_request_error() {
        let (url, fake) = start().await;
        *fake.delay.lock().unwrap() = Some(Duration::from_millis(600));

        let client = FacilitatorClient::with_timeout(&url, Duration::from_millis(80));
        let started = std::time::Instant::now();
        let err = client
            .settle(&payload(), &requirements())
            .await
            .unwrap_err();

        assert!(started.elapsed() < Duration::from_millis(500));
        match err {
            FacilitatorError::Request(e) => assert!(e.is_timeout(), "{e}"),
            other => {
                panic!("expected Request, got {other:?}")
            }
        }
    }

    #[tokio::test]
    async fn a_facilitator_that_is_fast_enough_is_not_timed_out() {
        let (url, fake) = start().await;
        *fake.delay.lock().unwrap() = Some(Duration::from_millis(50));
        let client = FacilitatorClient::with_timeout(&url, Duration::from_secs(5));
        assert!(client.verify(&payload(), &requirements()).await.is_ok());
    }

    #[test]
    fn error_messages_name_the_operation_and_status_without_the_body() {
        let e = FacilitatorError::BadResponse {
            op: "verify",
            status: 503,
            body: "down".into(),
        };
        assert_eq!(
            e.to_string(),
            "facilitator verify returned 503 (response details omitted)"
        );
        assert!(matches!(e, FacilitatorError::BadResponse { body, .. } if body == "down"));
    }

    #[tokio::test]
    async fn request_errors_display_with_a_prefix() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let err = FacilitatorClient::new(format!("http://{addr}"))
            .verify(&payload(), &requirements())
            .await
            .unwrap_err();
        assert!(
            err.to_string().starts_with("facilitator request failed:"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn cloned_clients_can_be_used_concurrently() {
        let (url, fake) = start().await;
        let client = FacilitatorClient::new(&url);
        let tasks: Vec<_> = (0..20)
            .map(|_| {
                let c = client.clone();
                tokio::spawn(async move {
                    c.verify(&payload(), &requirements())
                        .await
                        .unwrap()
                        .is_valid
                })
            })
            .collect();
        for t in tasks {
            assert!(t.await.unwrap());
        }
        assert_eq!(fake.seen().len(), 20);
    }

    #[tokio::test]
    async fn probe_returns_ok_when_facilitator_is_reachable() {
        let (url, _) = start().await;
        let client = FacilitatorClient::new(&url);
        assert!(client.probe().await.is_ok());
    }

    #[tokio::test]
    async fn probe_fails_when_facilitator_is_unreachable() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let client = FacilitatorClient::new(format!("http://{addr}"));
        assert!(client.probe().await.is_err());
    }

    #[tokio::test]
    async fn readiness_requires_successful_supported_json_and_matching_capability() {
        for (status, body, expected) in [
            (404, "{}", false),
            (401, "{}", false),
            (200, "<html>ok</html>", false),
            (200, "{}", false),
            (200, r#"{"kinds":[]}"#, false),
            (
                200,
                r#"{"kinds":[{"x402Version":1,"scheme":"exact","network":"eip155:2368"}]}"#,
                false,
            ),
            (
                200,
                r#"{"kinds":[{"x402Version":2,"scheme":"upto","network":"eip155:2368"}]}"#,
                false,
            ),
            (
                200,
                r#"{"kinds":[{"x402Version":2,"scheme":"exact","network":"eip155:2366"}]}"#,
                false,
            ),
            (
                200,
                r#"{"kinds":[{"x402Version":2,"scheme":"exact","network":"eip155:2368"}]}"#,
                true,
            ),
        ] {
            let app = Router::new()
                .fallback(move || async move { (StatusCode::from_u16(status).unwrap(), body) });
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let task = tokio::spawn(async move {
                axum::serve(listener, app).await.unwrap();
            });
            let result = FacilitatorClient::new(format!("http://{addr}"))
                .probe_network("eip155:2368")
                .await;
            assert_eq!(result.is_ok(), expected, "{status}: {body}");
            task.abort();
        }
    }

    #[tokio::test]
    async fn body_limits_cover_verify_settle_and_supported() {
        for op in ["verify", "settle", "probe"] {
            for extra in [0, 1] {
                for status in [200, 503] {
                    let json = match op {
                        "verify" => r#"{"isValid":true}"#,
                        "settle" => {
                            r#"{"success":true,"transaction":"tx","network":"eip155:2368"}"#
                        }
                        _ => {
                            r#"{"kinds":[{"x402Version":2,"scheme":"exact","network":"eip155:2368"}]}"#
                        }
                    };
                    let body = format!(
                        "{json}{}",
                        " ".repeat(MAX_FACILITATOR_RESPONSE_BYTES + extra - json.len())
                    );
                    let app = Router::new().fallback(move || {
                        let body = body.clone();
                        async move { (StatusCode::from_u16(status).unwrap(), body) }
                    });
                    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let addr = listener.local_addr().unwrap();
                    let task = tokio::spawn(async move {
                        axum::serve(listener, app).await.unwrap();
                    });
                    let client = FacilitatorClient::new(format!("http://{addr}"));
                    let result = match op {
                        "verify" => client.verify(&payload(), &requirements()).await.map(|_| ()),
                        "settle" => client.settle(&payload(), &requirements()).await.map(|_| ()),
                        _ => client.probe().await,
                    };
                    task.abort();
                    if extra == 1 {
                        assert!(
                            matches!(result, Err(FacilitatorError::ResponseTooLarge { op: actual, status: actual_status, limit: MAX_FACILITATOR_RESPONSE_BYTES }) if actual == op && actual_status == status),
                            "{result:?}"
                        );
                    } else if status == 200 {
                        assert!(result.is_ok(), "{result:?}");
                    } else {
                        assert!(matches!(
                            result,
                            Err(FacilitatorError::BadResponse { status: 503, .. })
                        ));
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn oversized_responses_are_not_retried() {
        let (url, fake) = start().await;
        let body = "x".repeat(MAX_FACILITATOR_RESPONSE_BYTES + 1);
        fake.set_verify(503, &body);
        fake.set_settle(503, &body);
        let client = FacilitatorClient::new(url).with_retry_config(RetryConfig::new(
            3,
            Duration::ZERO,
            Duration::ZERO,
        ));
        assert!(matches!(
            client.verify(&payload(), &requirements()).await,
            Err(FacilitatorError::ResponseTooLarge { .. })
        ));
        assert!(matches!(
            client.settle(&payload(), &requirements()).await,
            Err(FacilitatorError::ResponseTooLarge { .. })
        ));
        assert_eq!(fake.seen().len(), 2);
    }

    #[test]
    fn retry_config_calculates_exponential_backoff_and_caps_at_maximum() {
        let config = RetryConfig::new(3, Duration::from_millis(50), Duration::from_millis(300));
        assert_eq!(config.calculate_backoff(0), Duration::from_millis(50));
        assert_eq!(config.calculate_backoff(1), Duration::from_millis(100));
        assert_eq!(config.calculate_backoff(2), Duration::from_millis(200));
        assert_eq!(config.calculate_backoff(3), Duration::from_millis(300));
        assert_eq!(config.calculate_backoff(4), Duration::from_millis(300));
    }

    #[tokio::test]
    async fn settle_does_not_repeat_an_indeterminate_503() {
        let (url, fake) = start().await;
        fake.set_settle_sequence(vec![
            (503, "Service Unavailable".into()),
            (
                200,
                json!({ "success": true, "transaction": "0xretry_tx", "network": "eip155:2368" })
                    .to_string(),
            ),
        ]);

        let retry = RetryConfig::new(2, Duration::from_millis(10), Duration::from_millis(50));
        let client = FacilitatorClient::new(&url).with_retry_config(retry);

        assert!(client.settle(&payload(), &requirements()).await.is_err());
        assert_eq!(fake.seen().len(), 1);
    }

    #[tokio::test]
    async fn settle_does_not_retry_non_transient_400() {
        let (url, fake) = start().await;
        fake.set_settle(400, "Bad Request");

        let retry = RetryConfig::new(3, Duration::from_millis(10), Duration::from_millis(50));
        let client = FacilitatorClient::new(&url).with_retry_config(retry);

        let err = client
            .settle(&payload(), &requirements())
            .await
            .unwrap_err();
        match err {
            FacilitatorError::BadResponse { status, .. } => assert_eq!(status, 400),
            other => {
                panic!("expected BadResponse 400, got: {other:?}")
            }
        }
        assert_eq!(fake.seen().len(), 1);
    }

    #[tokio::test]
    async fn verification_retries_are_bounded_and_explicit() {
        let (url, fake) = start().await;
        fake.set_verify(503, "Facilitator Unavailable");

        let retry = RetryConfig::new(3, Duration::from_millis(10), Duration::from_millis(50));
        let client = FacilitatorClient::new(&url).with_retry_config(retry);

        let err = client
            .verify(&payload(), &requirements())
            .await
            .unwrap_err();
        match err {
            FacilitatorError::BadResponse { status, .. } => assert_eq!(status, 503),
            other => {
                panic!("expected BadResponse 503, got: {other:?}")
            }
        }
        assert_eq!(fake.seen().len(), 4);
    }

    #[tokio::test]
    async fn settlement_timeout_is_not_retried_even_with_a_retry_policy() {
        let (url, fake) = start().await;
        *fake.delay.lock().unwrap() = Some(Duration::from_millis(100));
        let client =
            FacilitatorClient::with_timeout(url, Duration::from_millis(20)).with_retry_config(
                RetryConfig::new(3, Duration::from_millis(1), Duration::from_millis(2)),
            );
        assert!(client.settle(&payload(), &requirements()).await.is_err());
        assert_eq!(fake.seen().len(), 1);
    }
    #[tokio::test]
    async fn streamed_bodies_enforce_limit_and_preserve_read_errors() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for mode in ["chunked", "close-delimited", "truncated", "timeout"] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let task = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                let mut byte = [0; 1];
                while !request.ends_with(&[13, 10, 13, 10]) {
                    socket.read_exact(&mut byte).await.unwrap();
                    request.push(byte[0]);
                }
                let headers = String::from_utf8(request).unwrap();
                let length: usize = headers
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse().unwrap())
                    })
                    .unwrap_or(0);
                socket.read_exact(&mut vec![0; length]).await.unwrap();
                let body = "x".repeat(MAX_FACILITATOR_RESPONSE_BYTES / 2);
                let wire = match mode {
                    "chunked" => format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n{:x}\r\n{body}\r\n1\r\nx\r\n", body.len(), body.len()),
                    "close-delimited" => format!("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{body}{body}x"),
                    _ => "HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n{".to_owned(),
                };
                let _ = socket.write_all(wire.as_bytes()).await;
                if mode != "truncated" {
                    std::future::pending::<()>().await;
                }
            });
            let result =
                FacilitatorClient::with_timeout(format!("http://{addr}"), Duration::from_secs(2))
                    .settle(&payload(), &requirements())
                    .await;
            task.abort();
            match (mode, result) {
                ("chunked" | "close-delimited", Err(FacilitatorError::ResponseTooLarge { .. })) => {
                }
                ("truncated", Err(FacilitatorError::Request(error))) => {
                    assert!(error.is_body() || error.is_decode(), "{error}")
                }
                ("timeout", Err(FacilitatorError::Request(error))) => {
                    assert!(error.is_timeout(), "{error}")
                }
                (_, other) => panic!("{mode}: unexpected result {other:?}"),
            }
        }
    }
}
