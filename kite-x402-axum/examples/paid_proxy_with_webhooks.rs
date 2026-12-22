//! A paid reverse proxy with signed payment webhooks, in one file.
//!
//! ```text
//! PAY_TO=0xYourWallet UPSTREAM_URL=https://api.example.com \
//! WEBHOOK_URL=https://hooks.example.com/kite WEBHOOK_SECRET=0123456789abcdef \
//!     cargo run -p kite-x402-axum --example paid_proxy_with_webhooks
//! ```
//!
//! Requests under `/v1/*` are forwarded to `UPSTREAM_URL` after a Kite
//! payment is verified and settled. Every settle attempt queues a
//! `payment_settled` / `payment_failed` event that a background worker
//! delivers to `WEBHOOK_URL`, signed when `WEBHOOK_SECRET` is set.
//! `PORT` (default 8402) and `KITE_NETWORK` (`testnet` by default) are optional.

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

fn required(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("{name} must be set"))
}

/// Reads an optional environment variable, treating unset and empty as `None`.
fn optional(name: &str) -> Option<String> {
    env::var(name).ok().filter(|value| !value.is_empty())
}

#[tokio::main]
async fn main() {
    let network = env::var("KITE_NETWORK").unwrap_or_else(|_| "testnet".into());
    let chain = kite_chain_by_name(&network).expect("KITE_NETWORK must be mainnet or testnet");

    let mut payment_cfg = PaymentConfig::new(
        required("PAY_TO"),
        chain,
        "0.001",
        "Paid API access",
        FacilitatorClient::new(FACILITATOR_URL),
    );

    // Webhooks are optional: without WEBHOOK_URL no dispatcher is attached.
    // Keep the shutdown sender alive for as long as the worker should run.
    let (_shutdown, stopped) = tokio::sync::watch::channel(false);
    if let Some(url) = optional("WEBHOOK_URL") {
        let dispatcher = Arc::new(WebhookDispatcher::new(WebhookConfig {
            target_urls: vec![url],
            signing_secret: optional("WEBHOOK_SECRET"),
            ..WebhookConfig::default()
        }));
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
    let upstream_cfg = Arc::new(UpstreamConfig {
        http,
        base_url: required("UPSTREAM_URL"),
        auth_header: "Authorization".to_owned(),
        auth_value: String::new(),
    });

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
