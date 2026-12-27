//! Private upstream for a strict, route-priced x402 service. Run with
//! `cargo run --locked -p kite-x402-service --example vllm_router`.
//! See VLLM_ROUTER.md for the two-process setup and price rules.

use std::{collections::BTreeMap, env, sync::Arc, time::Duration};

use axum::{
    body::{to_bytes, Body},
    extract::{Path, Request, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
    Router,
};
use kite_x402_axum::{proxy, UpstreamConfig};
use serde::{Deserialize, Serialize};
use serde_json::Value;

type Backends = Arc<BTreeMap<String, Arc<UpstreamConfig>>>;
const PORT: u16 = 8403;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Backend {
    model: String,
    port: u16,
}

fn backends(config: &str, key: &str) -> Result<Backends, &'static str> {
    if key.is_empty() || !key.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("set VLLM_API_KEY to a nonempty token");
    }
    let models: Vec<Backend> = serde_json::from_str(config).map_err(|_| "invalid VLLM_BACKENDS")?;
    if models.is_empty() {
        return Err("provide at least one backend");
    }
    let http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(25))
        .build()
        .map_err(|_| "could not build vLLM client")?;
    let mut map = BTreeMap::new();
    for Backend { model, port } in models {
        if !(1..=64).contains(&model.len())
            || !model
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            || matches!(port, 0 | PORT)
        {
            return Err("invalid model alias or loopback port");
        }
        let upstream = Arc::new(UpstreamConfig {
            base_url: format!("http://127.0.0.1:{port}/v1"),
            http: http.clone(),
            auth_header: "authorization".into(),
            auth_value: format!("Bearer {key}"),
        });
        if map.insert(model, upstream).is_some() {
            return Err("duplicate model alias");
        }
    }
    Ok(Arc::new(map))
}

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
    #[serde(alias = "max_completion_tokens")]
    max_tokens: Option<u16>,
}

fn one() -> u8 {
    1
}

async fn chat(
    State(models): State<Backends>,
    Path((model, budget)): Path<(String, u16)>,
    req: Request,
) -> Result<Response, StatusCode> {
    let backend = models.get(&model).ok_or(StatusCode::NOT_FOUND)?;
    if !(1..=4096).contains(&budget)
        || req.uri().query().is_some()
        || req.headers().contains_key(header::CONTENT_ENCODING)
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let bytes = to_bytes(req.into_body(), 32 * 1024)
        .await
        .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
    let mut input: Chat = serde_json::from_slice(&bytes).map_err(|_| StatusCode::BAD_REQUEST)?;
    let limit = *input.max_tokens.get_or_insert(budget);
    if input.model != model
        || input.stream
        || input.n != 1
        || !(1..=budget).contains(&limit)
        || input.messages.is_empty()
        || input.messages.iter().any(|m| {
            !matches!(m.role.as_str(), "user" | "assistant" | "system")
                || m.content.trim().is_empty()
        })
    {
        return Err(StatusCode::BAD_REQUEST);
    }

    // Use only validated fields. Never pass through caller headers or URLs.
    let body = serde_json::to_vec(&input).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let request = Request::post("/v1/chat/completions")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .expect("static request");
    let response = proxy(State(Arc::clone(backend)), request).await;
    let bad = StatusCode::BAD_GATEWAY;
    match response.status() {
        StatusCode::OK => {}
        StatusCode::BAD_REQUEST | StatusCode::TOO_MANY_REQUESTS => return Err(response.status()),
        _ => return Err(bad),
    }
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .map_err(|_| bad)?;
    let data: Value = serde_json::from_slice(&bytes).map_err(|_| bad)?;
    let first = &data["choices"][0];
    if data["object"] != "chat.completion"
        || data["model"] != model
        || !data["error"].is_null()
        || data["choices"].as_array().is_none_or(|a| a.len() != 1)
        || first["message"]["role"] != "assistant"
        || !first["message"]["content"].is_string()
        || !matches!(first["finish_reason"].as_str(), Some("stop" | "length"))
        || data["usage"]["completion_tokens"]
            .as_u64()
            .is_none_or(|n| n > u64::from(limit))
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

fn app(models: Backends) -> Router {
    Router::new()
        .route("/v1/{model}/{budget}/chat/completions", post(chat))
        .with_state(models)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let models = backends(
        &env::var("VLLM_BACKENDS")?,
        &env::var("VLLM_API_KEY").unwrap_or_default(),
    )?;
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", PORT)).await?;
    axum::serve(listener, app(models)).await?;
    Ok(())
}

#[cfg(test)]
#[path = "../../kite-x402-axum/tests/common/mod.rs"]
mod common;

#[cfg(test)]
mod tests {
    use super::*;
    use common::{req_with, send, Mocks, UpstreamReply};
    use serde_json::json;

    #[test]
    fn rejects_bad_configuration() {
        for spec in [
            "[]",
            r#"[{"model":"a","port":8403}]"#,
            r#"[{"model":"../x","port":8000}]"#,
            r#"[{"model":"a","port":1},{"model":"a","port":2}]"#,
        ] {
            assert!(backends(spec, "key").is_err());
        }
    }

    #[tokio::test]
    async fn route_selects_backend_and_enforces_package_before_forwarding() {
        let small = Mocks::start().await;
        let large = Mocks::start().await;
        let port = |m: &Mocks| {
            reqwest::Url::parse(&m.upstream_url)
                .unwrap()
                .port()
                .unwrap()
        };
        let cfg =
            json!([{"model":"small","port":port(&small)},{"model":"large","port":port(&large)}]);
        let router = app(backends(&cfg.to_string(), "operator").unwrap());
        let path = "/v1/large/128/chat/completions";
        let prompt = json!({"model":"large","messages":[{"role":"user","content":"Hi"}]});
        let request = |value: &Value| {
            req_with(
                "POST",
                path,
                &[("cookie", "private")],
                value.to_string().into_bytes(),
            )
        };
        for (field, value) in [
            ("model", json!("small")),
            ("n", json!(2)),
            ("stream", json!(true)),
            ("max_completion_tokens", json!(129)),
            ("max_tokens", json!(0)),
            ("best_of", json!(4)),
        ] {
            let mut invalid = prompt.clone();
            invalid[field] = value;
            assert_eq!(send(&router, request(&invalid)).await.status(), 400);
        }
        assert!(large.timeline().is_empty());
        let mut reply = UpstreamReply::json(200);
        reply.body = json!({"model":"large","object":"chat.completion",
            "choices":[{"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],
            "usage":{"completion_tokens":2}})
        .to_string()
        .into_bytes();
        large.upstream.set_reply(reply);
        assert_eq!(send(&router, request(&prompt)).await.status(), 200);
        let seen = large.upstream.last();
        assert_eq!(seen.path_and_query, "/v1/chat/completions");
        assert_eq!(seen.header("cookie"), None);
        assert_eq!(seen.header("authorization"), Some("Bearer operator"));
        assert_eq!(
            serde_json::from_slice::<Value>(&seen.body).unwrap()["max_tokens"],
            128
        );
        let mut shorter = prompt;
        shorter["max_tokens"] = json!(1);
        assert_eq!(send(&router, request(&shorter)).await.status(), 502);
        assert!(small.timeline().is_empty());
    }
}
