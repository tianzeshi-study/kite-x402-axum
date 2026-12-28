//! A paid reverse proxy with signed payment webhooks, in one file.
//!
//! # Running
//!
//! ```text
//! PAY_TO=0xYourWallet UPSTREAM_URL=https://api.example.com \
//! WEBHOOK_URL=https://hooks.example.com/kite WEBHOOK_SECRET=0123456789abcdef \
//!     cargo run -p kite-x402-axum --example paid_proxy_with_webhooks
//! ```
//!
//! # What it does
//!
//! Requests under `/v1/*` are forwarded to `UPSTREAM_URL` after a Kite
//! payment is verified and settled. Every settle attempt queues a
//! `payment_settled` / `payment_failed` event that a background worker
//! delivers to `WEBHOOK_URL`, signed when `WEBHOOK_SECRET` is set.
//!
//! The flow for a single paid request is:
//!
//! 1. `x402_payment` inspects the request and, if no payment proof is present,
//!    responds with a `402 Payment Required` challenge built from `PaymentConfig`.
//! 2. The client retries with a payment proof; the middleware verifies and
//!    settles it through the Kite facilitator (`FACILITATOR_URL`).
//! 3. On settle, a `payment_settled` (or `payment_failed`) event is queued on the
//!    `WebhookDispatcher`.
//! 4. The background delivery worker drains the queue and POSTs each event to
//!    `WEBHOOK_URL`, attaching an HMAC signature when `WEBHOOK_SECRET` is set.
//! 5. Only after settlement succeeds is the request proxied to `UPSTREAM_URL`.
//!
//! # Environment variables
//!
//! | Variable          | Required | Default   | Purpose                                              |
//! |-------------------|----------|-----------|------------------------------------------------------|
//! | `PAY_TO`          | yes      | —         | Recipient wallet address for the x402 payment.       |
//! | `UPSTREAM_URL`    | yes      | —         | Base URL that `/v1/*` requests are proxied to.       |
//! | `WEBHOOK_URL`     | no       | —         | Enables webhook delivery when set.                   |
//! | `WEBHOOK_SECRET`  | no       | —         | Signs delivered webhook payloads when set.           |
//! | `KITE_NETWORK`    | no       | `testnet` | `testnet` or `mainnet` chain selection.              |
//! | `PORT`            | no       | `8402`    | Local port the server binds to (`127.0.0.1`).        |
//!
//! Without `WEBHOOK_URL` no dispatcher is attached and no background worker is
//! spawned; payment settlement still happens, it is just not reported outward.

use std::{env, sync::Arc, time::Duration};

use axum::{middleware, routing::any, Router};
use kite_x402_axum::{
    delivery_client,
    facilitator::FacilitatorClient,
    kite::{kite_chain_by_name, FACILITATOR_URL},
    middleware::{x402_payment, PaymentConfig},
    proxy::{proxy, same_origin_redirect_policy, UpstreamConfig},
    run_delivery_worker, WebhookConfig, WebhookDispatcher,
};

/// Read a mandatory environment variable, failing fast with a clear message.
fn required(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("{name} must be set"))
}

#[tokio::main]
async fn main() {
    // Chain selection: `testnet` unless KITE_NETWORK says otherwise.
    let network = env::var("KITE_NETWORK").unwrap_or_else(|_| "testnet".into());
    let chain = kite_chain_by_name(&network).expect("KITE_NETWORK must be mainnet or testnet");

    // Base payment config: 0.001 units per request, verified/settled via the
    // shared Kite facilitator endpoint.
    let mut payment_cfg = PaymentConfig::new(
        required("PAY_TO"),
        chain,
        "0.001",
        "Paid API access",
        FacilitatorClient::new(FACILITATOR_URL),
    );

    // Webhooks are optional: without WEBHOOK_URL no dispatcher is attached.
    // Keep the shutdown sender alive for as long as the worker should run; the
    // worker exits once `stopped` flips to `true` (here, when `_shutdown` drops).
    let (_shutdown, stopped) = tokio::sync::watch::channel(false);
    if let Ok(url) = env::var("WEBHOOK_URL") {
        let dispatcher = Arc::new(WebhookDispatcher::new(WebhookConfig {
            target_urls: vec![url],
            // When present, the worker HMAC-signs each delivered payload.
            signing_secret: env::var("WEBHOOK_SECRET").ok(),
            ..WebhookConfig::default()
        }));
        // Poll the queue every 500ms and deliver pending events.
        tokio::spawn(run_delivery_worker(
            (*dispatcher).clone(),
            delivery_client().expect("webhook HTTP client"),
            Duration::from_millis(500),
            stopped,
        ));
        payment_cfg = payment_cfg.with_webhooks(dispatcher);
    }

    // Do not follow redirects to other hosts: the injected credential would go along.
    let http = reqwest::Client::builder()
        .redirect(same_origin_redirect_policy())
        .build()
        .expect("HTTP client");

    // Upstream target plus the header used to forward the caller's credential.
    // `auth_value` is left empty here; fill it in when the upstream needs a
    // static credential instead of a per-request one.
    let upstream_cfg = Arc::new(UpstreamConfig {
        http,
        base_url: required("UPSTREAM_URL"),
        auth_header: "Authorization".to_owned(),
        auth_value: String::new(),
    });

    // Everything under `/v1/*` is gated by the payment middleware and then
    // proxied to the upstream.
    let paid = Router::new()
        .route("/{*path}", any(proxy))
        .with_state(upstream_cfg)
        .layer(middleware::from_fn_with_state(
            Arc::new(payment_cfg),
            x402_payment,
        ));
    let app: Router = Router::new().nest("/v1", paid);

    let port = env::var("PORT").unwrap_or_else(|_| "8402".into());
    let listener = tokio::net::TcpListener::bind(format!("127.0.0.1:{port}"))
        .await
        .expect("bind");
    println!("listening on http://{}", listener.local_addr().unwrap());
    axum::serve(listener, app).await.expect("server");
}
