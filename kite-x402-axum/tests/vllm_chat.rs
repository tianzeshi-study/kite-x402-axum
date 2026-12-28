//! Optional inference smoke test. Only vLLM is real. The Axum router runs
//! in process and the facilitator is a loopback mock, so no funds move.

mod common;

use std::time::Duration;

use common::{
    body_json, build_app, header_json, payment_header, req_with, requirements_of, send, AppOptions,
    Mocks, TX_HASH,
};
use serde_json::json;

#[tokio::test]
#[ignore = "requires local vLLM with model alias qwen and VLLM_API_KEY"]
async fn local_vllm_returns_a_completion_and_usage_through_the_payment_gate() {
    let key = std::env::var("VLLM_API_KEY").expect("set VLLM_API_KEY for the local vLLM server");
    assert!(
        !key.is_empty() && key.bytes().all(|b| b.is_ascii_graphic()),
        "invalid VLLM_API_KEY"
    );
    let mocks = Mocks::start().await;
    let options = AppOptions {
        auth_value: format!("Bearer {key}"),
        upstream_client: Some(
            reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(30))
                .build()
                .unwrap(),
        ),
        ..AppOptions::default()
    };
    let app = build_app(&mocks.facilitator_url, "http://127.0.0.1:8000/v1", &options);
    let prompt = json!({
        "model": "qwen",
        "messages": [{"role":"user","content":"What is two plus two? Answer in one word."}],
        "stream": false,
        "max_tokens": 32,
        "temperature": 0
    })
    .to_string()
    .into_bytes();
    let post = |headers: &[(&str, &str)]| {
        let mut request = req_with("POST", "/v1/chat/completions", headers, prompt.clone());
        request
            .headers_mut()
            .insert("content-type", "application/json".parse().unwrap());
        request
    };

    let challenge = send(&app, post(&[])).await;
    assert_eq!(challenge.status(), 402);
    assert!(mocks.timeline().is_empty());
    let signature = payment_header(&requirements_of(&challenge));
    let response = send(&app, post(&[("payment-signature", &signature)])).await;
    assert_eq!(
        response.status(),
        200,
        "check vLLM readiness, alias and key"
    );
    assert_eq!(mocks.timeline(), ["verify", "settle"]);
    assert_eq!(
        header_json(response.headers(), "payment-response")["transaction"],
        TX_HASH
    );

    // Assert the response contract without depending on a particular model's wording.
    let result = body_json(response).await;
    assert_eq!(result["model"], "qwen");
    assert_eq!(result["object"], "chat.completion");
    let message = &result["choices"][0]["message"];
    assert_eq!(message["role"], "assistant");
    assert!(message["content"]
        .as_str()
        .is_some_and(|s| !s.trim().is_empty()));
    let usage = &result["usage"];
    let input = usage["prompt_tokens"].as_u64().unwrap();
    let output = usage["completion_tokens"].as_u64().unwrap();
    assert!(input > 0 && (1..=32).contains(&output));
    assert_eq!(usage["total_tokens"], input + output);
}
