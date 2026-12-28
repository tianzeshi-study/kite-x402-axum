//! Axum building blocks for wrapping an HTTP API behind [x402](https://www.x402.org)
//! payments settled on the [Kite](https://gokite.ai) chain.
//!
//! This crate is the Rust/Axum counterpart to the TypeScript/Express and
//! Go/Gin templates in
//! [`kite-x402-services`](https://github.com/gokite-ai/kite-x402-services):
//! it answers `402 Payment Required`, verifies and settles payment through
//! the Kite facilitator, and proxies paid requests to your upstream. It
//! reads the same environment variables and protects the same `/v1/*`
//! route prefix as the other two templates — see
//! `templates/rust-axum/service` in that repository for a ready-to-run
//! example service built on this crate.
//!
//! ```text
//! agent (Kite Passport)                 your wrapper                      upstream API
//! ────────────────────                 ─────────────                     ────────────
//! GET /v1/forecast ───────────────────► 402 + PAYMENT-REQUIRED
//!                                        (network, asset, amount, payTo)
//! sign EIP-3009 authorization
//! GET /v1/forecast
//!   PAYMENT-SIGNATURE: … ─────────────► facilitator /verify ✓
//!                                        GET /forecast ──────────────────► 200 JSON
//!                                        facilitator /settle ✓ (on-chain)
//! ◄──────────────────────────────────── 200 JSON + PAYMENT-RESPONSE (tx hash)
//! ```
//!
//! # Quick start
//!
//! The common path is three lines: build a [`PaymentConfig`], wrap your
//! router with [`x402_payment`], and forward paid requests with [`proxy`].
//!
//! ```no_run
//! use axum::{routing::get, Router};
//! use kite_x402_axum::{proxy, x402_payment, PaymentConfig};
//!
//! # async fn build() -> Router {
//! let config = PaymentConfig::from_env();
//! Router::new()
//!     .route("/v1/forecast", get(proxy))
//!     .layer(axum::middleware::from_fn_with_state(config, x402_payment))
//! # }
//! ```
//!
//! # Modules
//!
//! Core protocol:
//!
//! - [`kite`] — the two Kite networks (mainnet/testnet), their stablecoin,
//!   and the `$0.001`-style price parser. Mirrors `kite.ts` / `kite.go` —
//!   you should not need to touch it.
//! - [`types`] — the x402 v2 wire types (`PaymentRequirements`,
//!   `PaymentRequired`, `PaymentPayload`, `VerifyResponse`,
//!   `SettleResponse`).
//! - [`wire`] — base64 header encode/decode helpers for the
//!   `PAYMENT-REQUIRED` / `PAYMENT-SIGNATURE` / `PAYMENT-RESPONSE` headers.
//! - [`facilitator`] — a small HTTP client for the Kite facilitator's
//!   `/verify` and `/settle` endpoints.
//! - [`middleware`] — the [`axum::middleware::from_fn_with_state`]-shaped
//!   payment gate: verify before the handler runs, settle only after a
//!   successful (`< 400`) response.
//! - [`mod@proxy`] — a minimal reverse-proxy handler that forwards a paid
//!   request to `UPSTREAM_URL` with the `/v1` prefix stripped and an
//!   upstream credential injected.
//! - [`payment_options`] — matching a presented payment against a list of
//!   [`PaymentOption`]s, used by the multi-option middleware.
//!
//! Hardening and operational building blocks (all optional):
//!
//! - [`cache_store`] — pluggable verification cache so repeated
//!   `PAYMENT-SIGNATURE` headers skip the facilitator round-trip.
//! - [`circuit_breaker`] — trips when the facilitator keeps failing, so a
//!   dead dependency does not stall every request.
//! - [`cors_guard`] / [`security_headers`] — opinionated CORS and response
//!   header defaults for browser-facing deployments.
//! - [`expiration`] — rejects authorizations whose `validBefore` has passed.
//! - [`firewall`] — IP allow/deny rules evaluated before payment handling.
//! - [`idempotency`] — request-level leases and cached responses so a
//!   retried paid request is not charged twice.
//! - [`nonce_guard`] — replay protection keyed on the EIP-3009 nonce.
//! - [`sliding_limiter`] — per-key sliding-window rate limiting.
//! - [`metrics`] — counters and snapshots exposed in Prometheus text format.
//! - [`settlement_ledger`] / [`settlement_store`] — durable authorization
//!   fencing and a journal of settlement attempts for reconciliation.
//! - [`webhook`] / [`webhook_signing`] — payment event types, an HMAC
//!   signing helper, and a retrying delivery dispatcher.
//!
//! # Error semantics (please read)
//!
//! The official TypeScript and Go SDKs disagree with each other on the
//! HTTP status used when the **facilitator itself** cannot be reached
//! (as opposed to the facilitator answering "payment invalid"): the
//! TypeScript SDK surfaces a `502` (or occasionally a bare `500`)
//! depending on which internal error type was thrown, while the Go SDK
//! uniformly reports a `402` for any verify or settle failure, facilitator
//! outage included, with the reason in the response body. This crate
//! deliberately follows the **Go SDK's uniform-402 contract**: any problem
//! verifying or settling a payment — whether the payment is invalid or the
//! facilitator is unreachable — is reported as `402 Payment Required` with
//! the reason in `error` (verify) or `PAYMENT-RESPONSE`'s `errorReason`
//! (settle), never a `500`/`502`. This keeps the contract simple and
//! predictable for callers. A settlement transport failure can have an unknown
//! outcome: reconcile it before retrying or issuing a new payment. What both official SDKs agree on — and what this crate
//! also guarantees — is untouched: a request is only settled after the
//! upstream responds with a status below 400.
//!
//! # Request lifecycle
//!
//! 1. **Guard rails** (optional): firewall, CORS/security headers, rate
//!    limiting, and nonce replay checks run before any payment work.
//! 2. **Challenge**: with no `PAYMENT-SIGNATURE` header the middleware
//!    responds `402` and a base64 `PAYMENT-REQUIRED` header describing the
//!    accepted [`PaymentOption`]s.
//! 3. **Verify**: the presented payload is checked against the cache, then
//!    the facilitator's `/verify` endpoint. Failures return `402`.
//! 4. **Handle**: the inner handler (typically [`proxy`]) runs and produces
//!    a response.
//! 5. **Settle**: only when the response status is below `400`, the
//!    facilitator's `/settle` endpoint is called and the transaction hash is
//!    returned in `PAYMENT-RESPONSE`. Settlement results are journaled when a
//!    [`SettlementStore`] is configured, and events are dispatched to
//!    configured webhooks.

pub mod cache_store;
pub mod circuit_breaker;
pub mod cors_guard;
mod diagnostics;
pub mod expiration;
pub mod facilitator;
pub mod firewall;
pub mod idempotency;
pub mod kite;
pub mod metrics;
pub mod middleware;
pub mod nonce_guard;
pub mod payment_options;
pub mod proxy;
pub mod security_headers;
pub mod settlement_ledger;
/// Durable authorization fencing and settlement journaling.
pub mod settlement_store;
pub mod sliding_limiter;
pub mod types;
/// Webhook event types and a retrying dispatcher for payment notifications.
pub mod webhook;
pub mod webhook_signing;
pub mod wire;

#[cfg(test)]
mod test_util;

pub use cache_store::{CachedVerification, VerificationCacheStore};
pub use circuit_breaker::{
    CircuitBreaker, CircuitBreakerConfig, CircuitBreakerError, CircuitBreakerSnapshot, CircuitState,
};
pub use cors_guard::{CorsGuardConfig, CorsSecurityGuard};
pub use expiration::{ExpirationError, ExpirationGuardConfig};
pub use facilitator::{FacilitatorClient, FacilitatorError, RetryConfig};
pub use firewall::{FirewallRule, IpFilterAction, IpFirewall, IpFirewallConfig};
pub use idempotency::{
    AcquireResult, CachedResponse, IdempotencyCache, IdempotencyConfig, IdempotencyLease,
    LeaseAcquire,
};
pub use kite::{kite_chain_by_name, KiteChain, KiteError, KITE_MAINNET, KITE_TESTNET};
pub use metrics::{PaymentMetrics, PaymentMetricsSnapshot, PROMETHEUS_CONTENT_TYPE};
pub use middleware::{x402_payment, x402_payment_multi, MultiPaymentConfig, PaymentConfig};
pub use nonce_guard::{NonceReplayError, PaymentNonceReplayGuard, PaymentNonceReservation};
pub use payment_options::{find_matching_requirements, requirements_all, PaymentOption};
pub use proxy::{proxy, UpstreamConfig};
pub use security_headers::SecurityHeadersConfig;
pub use settlement_ledger::{
    LedgerSummary, SettlementLedger, SettlementReconciliation, SettlementRecord, SettlementVolume,
};
pub use settlement_store::{SettlementStorageError, SettlementStore};
pub use sliding_limiter::{SlidingWindowConfig, SlidingWindowLimiter};
pub use webhook::{
    delivery_client, run_delivery_worker, DeliveryStatus, WebhookConfig, WebhookDeliveryRecord,
    WebhookDispatcher, WebhookEventType, WebhookMetricsSnapshot, WebhookPayload,
    DELIVERY_ID_HEADER, EVENT_ID_HEADER, MAX_RETRY_BACKOFF,
};
pub use webhook_signing::{
    sign_payload, verify_signature, verify_signature_at, SIGNATURE_HEA