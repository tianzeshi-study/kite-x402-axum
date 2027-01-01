//! An ambiguous upstream base must never settle a request sent to another path.
//!
//! These tests pin the boundary between a valid upstream base (which may include
//! an ordinary path prefix) and an ambiguous one (which contains a query or
//! fragment delimiter). An ambiguous base must be rejected before the request is
//! forwarded upstream and before any settlement occurs, even if payment
//! verification succeeds.
mod common;

use axum::http::StatusCode;
use common::*;

/// Asserts that an upstream base ending in `suffix` is rejected as ambiguous.
///
/// The request must fail with `BAD_GATEWAY` before reaching the upstream and
/// before settlement, while verification may still have run. The configured
/// base value must not be echoed back to the buyer.
async fn rejects_base_suffix(suffix: &str) {
    let mocks = Mocks::start().await;
    let app = build_app(
        &mocks.facilitator_url,
        &format!("{}/api{suffix}", mocks.upstream_url),
        &AppOptions::default(),
    );
    let response = pay_get(&app, "/v1/orders?buyer=fixture").await;
    let received = mocks.upstream.requests.lock().unwrap().clone();
    // 验签成功不代表可以为错路径收费；配置错误须在发出上游请求前终止。
    assert_eq!(
        response.status(),
        StatusCode::BAD_GATEWAY,
        "suffix={suffix:?}; upstream={received:?}; settlements={}",
        mocks.facilitator.settle_count(),
    );
    assert!(received.is_empty(), "ambiguous base reached the upstream");
    assert_eq!(mocks.facilitator.verify_count(), 1);
    assert_eq!(mocks.facilitator.settle_count(), 0);
    assert!(!response.headers().contains_key("payment-response"));
    let body = String::from_utf8(body_bytes(response).await).unwrap();
    assert!(
        !body.contains("fixture-base-value"),
        "configuration echoed to buyer"
    );
}

#[tokio::test]
async fn configured_query_is_rejected_before_upstream_and_settlement() {
    rejects_base_suffix("?key=fixture-base-value").await;
}

#[tokio::test]
async fn empty_configured_query_is_still_ambiguous() {
    rejects_base_suffix("?").await;
}

#[tokio::test]
async fn configured_fragment_is_rejected_before_upstream_and_settlement() {
    rejects_base_suffix("#fixture-base-value").await;
}

#[tokio::test]
async fn empty_configured_fragment_is_still_ambiguous() {
    rejects_base_suffix("#").await;
}

/// Asserts that a valid upstream base forwards the buyer's request to the
/// expected path and query, and that verification and settlement both occur.
async fn forwards_expected_path(base_path: &str, incoming: &str, expected: &str) {
    let mocks = Mocks::start().await;
    let app = build_app(
        &mocks.facilitator_url,
        &format!("{}{base_path}", mocks.upstream_url),
        &AppOptions::default(),
    );
    let response = pay_get(&app, incoming).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(mocks.upstream.last().path_and_query, expected);
    assert_eq!(mocks.facilitator.verify_count(), 1);
    assert_eq!(mocks.facilitator.settle_count(), 1);
    assert!(response.headers().contains_key("payment-response"));
}

#[tokio::test]
async fn ordinary_base_path_preserves_the_buyers_query() {
    forwards_expected_path(
        "/api/v3/",
        "/v1/orders?tag=a&tag=b&value=%23%3F",
        "/api/v3/orders?tag=a&tag=b&value=%23%3F",
    )
    .await;
}

#[tokio::test]
async fn encoded_delimiters_remain_valid_path_data() {
    forwards_expected_path(
        "/api%3Fpart%23part",
        "/v1/orders?buyer=fixture",
        "/api%3Fpart%23part/orders?buyer=fixture",
    )
    .await;
}
