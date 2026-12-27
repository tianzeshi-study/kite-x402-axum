//! Local Kite testnet example for a single vLLM model served as "qwen".
//! Set PAY_TO and VLLM_API_KEY, then run
//! `cargo run --locked -p kite-x402-service --example qwen_chat`.
//! Start vLLM on 127.0.0.1:8000 with --served-model-name qwen,
//! --max-model-len 2048 and the same VLLM_API_KEY. Keep both ports private.
//! This example has process-local replay protection and no durable journal.
//! With both processes running, request a quote without sending a payment:
//!
//! ```sh
//! python service/scripts/kite_x402_client.py --quote-only --method POST \
//!   --url http://127.0.0.1:8402/v1/chat/completions \
//!   --body '{"model":"qwen","messages":[{"role":"user","content":"Hello"}]}'
//! ```
//!
//! The price covers one non-streaming text reply, regardless of usage.
//! A 402 after submitting a signature can indicate an uncertain settlement.
//! Reconcile the authorization before paying again.

use std::{env, sync::Arc, time::Duration};

use axum::{
    body::{to_bytes, Body},
    extract::{Query, Request, State},
    http::{header, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use kite_x402_axum::{
    kite::FACILITATOR_URL, proxy, x402_payment, ExpirationGuardConfig, FacilitatorClient,
    PaymentConfig, PaymentNonceReplayGuard, PaymentOption, UpstreamConfig, KITE_TESTNET,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

const CHAT: &str = "/v1/chat/completions";
const PRICE: &str = "0.001";
const MODEL: &str = "qwen";
const MAX_TOKENS: u16 = 256;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Message {
    role: String,
    content: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Chat {
    model: String,
    messages: Vec<Message>,
    #[serde(default)]
    stream: bool,
    #[serde(default = "one")]
    n: u8,
    #[serde(default = "limit", alias = "max_completion_tokens")]
    max_tokens: u16,
}

fn one() -> u8 {
    1
}
fn limit() -> u16 {
    MAX_TOKENS
}

// Reject unsupported work before reserving an authorization. Reserialize the
// typed request so the upstream receives the same limits we checked.
async fn validate(req: Request, next: Next) -> Result<Response, StatusCode> {
    if req.uri().query().is_some() || req.headers().contains_key(header::CONTENT_ENCODING) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let (parts, body) = req.into_parts();
    let bytes = to_bytes(body, 32 * 1024)
        .await
        .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
    let chat: Chat = serde_json::from_slice(&bytes).map_err(|_| StatusCode::BAD_REQUEST)?;
    if chat.model != MODEL
        || chat.stream
        || chat.n != 1
        || !(1..=MAX_TOKENS).contains(&chat.max_tokens)
        || chat.messages.is_empty()
        || chat.messages.iter().any(|m| {
            !matches!(m.role.as_str(), "system" | "user" | "assistant")
                || m.content.trim().is_empty()
        })
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let body = serde_json::to_vec(&chat).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(next.run(Request::from_parts(parts, Body::from(body))).await)
}

async fn infer(state: State<Arc<UpstreamConfig>>, req: Request) -> Result<Response, StatusCode> {
    // Only the normalized body and operator credential go to the model.
    let upstream = Request::post(CHAT)
        .header(header::CONTENT_TYPE, "application/json")
        .body(req.into_body())
        .expect("static request");
    let response = proxy(state, upstream).await;
    let bad = StatusCode::BAD_GATEWAY;
    if response.status() == StatusCode::BAD_REQUEST {
        // Includes prompts outside the model's context window.
        return Err(StatusCode::BAD_REQUEST);
    }
    if response.status() != StatusCode::OK {
        return Err(bad);
    }
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .map_err(|_| bad)?;
    let data: Value = serde_json::from_slice(&bytes).map_err(|_| bad)?;
    if data["object"] != "chat.completion"
        || data["model"] != MODEL
        || data.get("error").is_some_and(|error| !error.is_null())
        || data["choices"]
            .as_array()
            .is_none_or(|choices| choices.len() != 1)
        || data["choices"][0]["message"]["role"] != "assistant"
        || !data["choices"][0]["message"]["content"].is_string()
        || !matches!(
            data["choices"][0]["finish_reason"].as_str(),
            Some("stop" | "length")
        )
    {
        return Err(bad);
    }
    Ok((
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        bytes,
    )
        .into_response())
}

#[derive(Deserialize)]
struct Target {
    method: String,
    path: String,
}

fn app(pay_to: String, facilitator: String, base_url: String, key: &str) -> Router {
    let terms = PaymentOption::new(KITE_TESTNET, PRICE)
        .to_requirements(&pay_to)
        .expect("fixed price");
    // Reserve 8s each for verification and settlement, 25s for generation
    // (including queueing) and 4s of slack within the advertised 60s window.
    let payment = PaymentConfig::new(
        pay_to,
        KITE_TESTNET,
        PRICE,
        "One Qwen chat completion, up to 256 output tokens",
        FacilitatorClient::with_timeout(facilitator, Duration::from_secs(8)),
    )
    .with_expiration_guard(ExpirationGuardConfig::new(0, 45))
    .with_nonce_guard(Arc::new(PaymentNonceReplayGuard::default()));
    let upstream = UpstreamConfig {
        base_url,
        auth_header: "authorization".into(),
        auth_value: format!("Bearer {key}"),
        http: reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(25))
            .build()
            .expect("HTTP client"),
    };
    Router::new()
        .route(
            CHAT,
            post(infer)
                .route_layer(middleware::from_fn_with_state(
                    Arc::new(payment),
                    x402_payment,
                ))
                .route_layer(middleware::from_fn(validate)),
        )
        .route(
            "/.well-known/x402/quote",
            get(move |Query(target): Query<Target>| async move {
                if target.method != "POST" || target.path != CHAT {
                    return StatusCode::NOT_FOUND.into_response();
                }
                (
                    [(header::CACHE_CONTROL, "no-store")],
                    Json(json!({
                        "x402Version":2, "method":"POST", "path":CHAT, "accepts":[terms]
                    })),
                )
                    .into_response()
            }),
        )
        .with_state(Arc::new(upstream))
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let pay_to = env::var("PAY_TO").expect("set PAY_TO");
    assert!(
        pay_to.len() == 42
            && pay_to.starts_with("0x")
            && pay_to[2..].bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid PAY_TO"
    );
    let key = env::var("VLLM_API_KEY").unwrap_or_default();
    assert!(
        !key.is_empty() && key.bytes().all(|b| b.is_ascii_graphic()),
        "invalid VLLM_API_KEY"
    );
    let facilitator = env::var("FACILITATOR_URL").unwrap_or_else(|_| FACILITATOR_URL.into());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:8402").await?;
    axum::serve(
        listener,
        app(pay_to, facilitator, "http://127.0.0.1:8000/v1".into(), &key),
    )
    .await
}

#[cfg(test)]
#[path = "../../kite-x402-axum/tests/common/mod.rs"]
mod common;

#[cfg(test)]
mod tests {
    use super::*;
    use common::{
        body_json, encode_payload, get_req, payload_for, req_with, requirements_of, send, Mocks,
        UpstreamReply, PAY_TO,
    };

    fn prompt() -> Value {
        json!({"model": MODEL, "messages": [{"role":"user","content":"hello"}]})
    }

    fn router(mocks: &Mocks) -> Router {
        app(
            PAY_TO.into(),
            mocks.facilitator_url.clone(),
            format!("{}/v1", mocks.upstream_url),
            "test-key",
        )
    }

    #[tokio::test]
    async fn rejects_unpriced_work_before_the_payment_gate() {
        let mocks = Mocks::start().await;
        let app = router(&mocks);
        for (field, value) in [
            ("model", json!("other")),
            ("stream", json!(true)),
            ("n", json!(2)),
            ("max_tokens", json!(0)),
            ("max_tokens", json!(257)),
            ("max_completion_tokens", json!(257)),
            ("best_of", json!(2)),
            ("messages", json!([])),
            ("messages", json!([{"role":"user","content":[]}])),
        ] {
            let mut body = prompt();
            body[field] = value;
            let req = req_with("POST", CHAT, &[], body.to_string().into_bytes());
            assert_eq!(send(&app, req).await.status(), 400, "{field}");
        }
        let mut body = prompt();
        body["max_tokens"] = json!(1);
        body["max_completion_tokens"] = json!(2);
        assert_eq!(
            send(
                &app,
                req_with("POST", CHAT, &[], body.to_string().into_bytes())
            )
            .await
            .status(),
            400
        );
        assert_eq!(
            send(&app, req_with("POST", CHAT, &[], vec![0; 32769]))
                .await
                .status(),
            413
        );
        assert!(mocks.timeline().is_empty());
    }

    #[tokio::test]
    async fn only_complete_chat_responses_can_settle() {
        let mocks = Mocks::start().await;
        let app = router(&mocks);
        let quote = send(
            &app,
            get_req("/.well-known/x402/quote?method=POST&path=/v1/chat/completions"),
        )
        .await;
        let post = |headers: &[(&str, &str)]| {
            req_with("POST", CHAT, headers, prompt().to_string().into_bytes())
        };
        let unpaid = send(&app, post(&[])).await;
        assert_eq!(unpaid.status(), 402);
        let terms = requirements_of(&unpaid);
        assert_eq!(body_json(quote).await["accepts"][0], json!(terms));
        assert!(mocks.timeline().is_empty());

        let mut payload = payload_for(&terms);
        payload.payload["authorization"]["validAfter"] = json!("0");
        payload.payload["authorization"]["validBefore"] = json!("1");
        let expired = encode_payload(&payload);
        assert_eq!(
            send(&app, post(&[("payment-signature", &expired)]))
                .await
                .status(),
            402
        );
        assert!(mocks.timeline().is_empty());
        payload.payload["authorization"]["validBefore"] = json!("4102444800");
        let signature = encode_payload(&payload);
        let paid = || post(&[("payment-signature", &signature), ("cookie", "private")]);
        // A 200 response with no completion must not settle.
        assert_eq!(send(&app, paid()).await.status(), 502);
        assert_eq!(mocks.timeline(), ["verify", "upstream"]);
        let seen = mocks.upstream.last();
        let body: Value = serde_json::from_slice(&seen.body).unwrap();
        assert_eq!(body["max_tokens"], MAX_TOKENS);
        assert_eq!(seen.header("cookie"), None);
        assert_eq!(seen.header("authorization"), Some("Bearer test-key"));
        assert_eq!(seen.path_and_query, CHAT);

        let completion = json!({"object":"chat.completion","model":MODEL,
            "choices":[{"message":{"role":"assistant","content":"hi"},"finish_reason":"stop"}],
            "usage":{"total_tokens":10}});
        let mut reply = UpstreamReply::json(200);
        reply.body = completion.to_string().into_bytes();
        mocks.upstream.set_reply(reply);
        let response = send(&app, paid()).await;
        assert_eq!(response.status(), 200);
        assert!(response.headers().contains_key("payment-response"));
        assert_eq!(body_json(response).await, completion);
        assert_eq!(send(&app, paid()).await.status(), 402);
        assert_eq!(
            mocks.timeline(),
            ["verify", "upstream", "verify", "upstream", "settle"]
        );
    }
}
