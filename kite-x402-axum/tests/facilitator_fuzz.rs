//! Randomized tests for the facilitator client: whatever a (buggy, hostile or
//! compromised) facilitator answers, the client must not panic, must only report
//! success for a well-formed success response, and must never retry a settle.

mod common;

use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::time::Duration;

use axum::{
    body::Bytes,
    extract::State,
    http::{header::CONTENT_TYPE, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Router,
};
use common::{payload_for, serve};
use kite_x402_axum::{
    facilitator::{FacilitatorClient, FacilitatorError, RetryConfig},
    types::{PaymentRequirements, SettleResponse, VerifyResponse},
};
use serde_json::json;

/// xorshift64*; constant seeds make every failure reproducible.
struct Rng(u64);
impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn index(&mut self, len: usize) -> usize {
        (self.next_u64() % len as u64) as usize
    }
}

fn requirements() -> PaymentRequirements {
    PaymentRequirements {
        scheme: "exact".into(),
        network: "eip155:2368".into(),
        amount: "1000".into(),
        asset: "0x1111111111111111111111111111111111111111".into(),
        pay_to: "0x2222222222222222222222222222222222222222".into(),
        max_timeout_seconds: 60,
        extra: None,
    }
}

/// What the fake facilitator will answer next, and how often it was asked.
#[derive(Clone)]
struct Fake {
    next: Arc<Mutex<(u16, &'static str, Vec<u8>)>>,
    hits: Arc<AtomicUsize>,
}

async fn answer(State(fake): State<Fake>, _body: Bytes) -> Response {
    fake.hits.fetch_add(1, Ordering::SeqCst);
    let (status, content_type, body) = fake.next.lock().unwrap().clone();
    (
        StatusCode::from_u16(status).unwrap(),
        [(CONTENT_TYPE, content_type)],
        body,
    )
        .into_response()
}

async fn start() -> (String, Fake) {
    let fake = Fake {
        next: Arc::new(Mutex::new((200, "application/json", b"{}".to_vec()))),
        hits: Arc::new(AtomicUsize::new(0)),
    };
    let app = Router::new()
        .route("/verify", post(answer))
        .route("/settle", post(answer))
        .route("/supported", get(answer))
        .with_state(fake.clone());
    (serve(app).await, fake)
}

fn client(url: &str, max_retries: u32) -> FacilitatorClient {
    FacilitatorClient::with_retry(
        url,
        Duration::from_secs(5),
        RetryConfig::new(
            max_retries,
            Duration::from_millis(1),
            Duration::from_millis(2),
        ),
    )
}

const STATUSES: [u16; 12] = [200, 201, 202, 301, 400, 401, 404, 429, 500, 502, 503, 504];
const CONTENT_TYPES: [&str; 4] = ["application/json", "text/plain", "text/html", ""];

fn random_body(rng: &mut Rng, valid: &serde_json::Value) -> Vec<u8> {
    let text = valid.to_string();
    match rng.index(9) {
        0 => text.into_bytes(),
        1 => Vec::new(),
        2 => text.as_bytes()[..rng.index(text.len())].to_vec(), // truncated
        3 => (0..rng.index(200)).map(|_| rng.next_u64() as u8).collect(),
        4 => b"null".to_vec(),
        5 => json!({"isValid": "yes", "success": 1, "payer": 5})
            .to_string()
            .into_bytes(),
        6 => "[".repeat(150_000).into_bytes(), // nesting bomb
        7 => {
            let mut doc = valid.clone();
            doc["unexpectedField"] = json!({"a": [1, 2, 3]});
            doc.to_string().into_bytes()
        }
        _ => format!("{text}{text}").into_bytes(), // trailing data
    }
}

#[tokio::test]
async fn random_facilitator_answers_never_panic_and_success_requires_a_conforming_response() {
    let (url, fake) = start().await;
    let client = client(&url, 0);
    let req = requirements();
    let payload = payload_for(&req);
    let mut rng = Rng(0xFAC1);

    for round in 0..800 {
        let status = STATUSES[rng.index(STATUSES.len())];
        let content_type = CONTENT_TYPES[rng.index(CONTENT_TYPES.len())];

        // verify
        let valid = json!({"isValid": true, "payer": "0xabc"});
        let body = random_body(&mut rng, &valid);
        *fake.next.lock().unwrap() = (status, content_type, body.clone());
        let expected_ok =
            (200..300).contains(&status) && serde_json::from_slice::<VerifyResponse>(&body).is_ok();
        let got = client.verify(&payload, &req).await;
        assert_eq!(
            got.is_ok(),
            expected_ok,
            "round {round}: verify {status} {body:?}"
        );

        // settle
        let valid = json!({"success": true, "transaction": "0xdead", "network": "eip155:2368", "payer": "0xabc"});
        let body = random_body(&mut rng, &valid);
        *fake.next.lock().unwrap() = (status, content_type, body.clone());
        let expected_ok =
            (200..300).contains(&status) && serde_json::from_slice::<SettleResponse>(&body).is_ok();
        let got = client.settle(&payload, &req).await;
        assert_eq!(
            got.is_ok(),
            expected_ok,
            "round {round}: settle {status} {body:?}"
        );

        // readiness probe: Ok only for a 2xx body that really offers x402 v2 exact
        let supported =
            json!({"kinds": [{"x402Version": 2, "scheme": "exact", "network": "eip155:2368"}]});
        let body = random_body(&mut rng, &supported);
        *fake.next.lock().unwrap() = (status, content_type, body.clone());
        let expected_ok = (200..300).contains(&status)
            && serde_json::from_slice::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| v.get("kinds").cloned())
                .and_then(|k| k.as_array().cloned())
                .is_some_and(|kinds| {
                    kinds.iter().any(|k| {
                        k["x402Version"] == 2
                            && k["scheme"] == "exact"
                            && k["network"].as_str().is_some_and(|n| !n.is_empty())
                    })
                });
        assert_eq!(
            client.probe().await.is_ok(),
            expected_ok,
            "round {round}: probe {status} {body:?}"
        );
    }
}

#[tokio::test]
async fn a_settle_is_sent_once_even_when_the_facilitator_keeps_failing() {
    let (url, fake) = start().await;
    let client = client(&url, 3);
    let req = requirements();
    let payload = payload_for(&req);

    for status in [500u16, 502, 503, 504] {
        fake.hits.store(0, Ordering::SeqCst);
        *fake.next.lock().unwrap() = (status, "text/plain", b"try later".to_vec());
        let result = client.settle(&payload, &req).await;
        assert!(
            matches!(result, Err(FacilitatorError::BadResponse { .. })),
            "{status}"
        );
        // A retried settle could move funds twice.
        assert_eq!(
            fake.hits.load(Ordering::SeqCst),
            1,
            "settle must never be retried ({status})"
        );
    }
}

#[tokio::test]
async fn verify_retries_only_server_errors_and_only_up_to_the_limit() {
    let (url, fake) = start().await;
    let client = client(&url, 2);
    let req = requirements();
    let payload = payload_for(&req);

    for (status, expected_hits) in [
        (500u16, 3),
        (503, 3),
        (400, 1),
        (401, 1),
        (404, 1),
        (429, 1),
        (301, 1),
    ] {
        fake.hits.store(0, Ordering::SeqCst);
        *fake.next.lock().unwrap() = (status, "text/plain", b"no".to_vec());
        assert!(client.verify(&payload, &req).await.is_err(), "{status}");
        assert_eq!(
            fake.hits.load(Ordering::SeqCst),
            expected_hits,
            "attempts for {status}"
        );
    }
}

#[tokio::test]
async fn oversized_and_endless_bodies_are_cut_off_without_exhausting_memory() {
    let (url, fake) = start().await;
    let client = client(&url, 0);
    let req = requirements();
    let payload = payload_for(&req);

    // A well-formed document that is simply far too large.
    let huge = format!(
        r#"{{"isValid":true,"payer":"{}"}}"#,
        "a".repeat(8 * 1024 * 1024)
    );
    *fake.next.lock().unwrap() = (200, "application/json", huge.into_bytes());
    let result = client.verify(&payload, &req).await;
    assert!(
        matches!(result, Err(FacilitatorError::ResponseTooLarge { .. })),
        "{result:?}"
    );
}
