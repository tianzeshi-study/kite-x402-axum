//! The x402 payment gate: verify before the protected handler runs, settle
//! only after it answers with a status below 400.
//!
//! See the [crate-level docs][crate] for the deliberate choice to report
//! every verify/settle problem — including the facilitator being
//! unreachable — as `402 Payment Required`, matching the Go SDK rather than
//! the TypeScript SDK's `500`/`502` split.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::{
    extract::{OriginalUri, Request, State},
    http::{header, HeaderValue, StatusCode},
    middleware::Next,
    response::{IntoResponse, Json, Response},
    Extension,
};
use serde_json::json;

use crate::{
    facilitator::FacilitatorClient,
    kite::{KiteChain, KITE_MAINNET, KITE_TESTNET},
    settlement_ledger::{
        decimal_uint256, SettlementLedger, SettlementReconciliation, SettlementRecord,
    },
    settlement_store::SettlementStore,
    types::{PaymentPayload, PaymentRequired, PaymentRequirements, ResourceInfo, SettleResponse},
    webhook::{PaymentEvent, WebhookEventType},
    wire::{decode_payment_payload, encode_payment_required, encode_settle_response},
};

/// Shared configuration for the payment gate on a route (or group of
/// routes). Build one and pass it to [`axum::middleware::from_fn_with_state`]
/// wrapped in an [`Arc`].
#[derive(Clone, Debug)]
pub struct PaymentConfig {
    /// The Kite wallet address that receives payments.
    pub pay_to: String,
    /// `mainnet` or `testnet`.
    pub chain: KiteChain,
    /// A `"0.001"`-or-`"$0.001"`-style USD price per call.
    pub price_usd: String,
    /// Shown to the buyer as the resource description in the 402 challenge.
    pub description: String,
    /// Client for the Kite facilitator's `/verify` and `/settle`.
    pub facilitator: FacilitatorClient,
    /// Optional expiration guard to reject expired or premature authorizations early.
    pub expiration_guard: Option<crate::expiration::ExpirationGuardConfig>,
    /// Optional metrics collector to track payment telemetry.
    pub metrics: Option<Arc<crate::metrics::PaymentMetrics>>,
    /// Optional nonce replay guard to reject duplicate payment signatures before calling facilitator.
    pub nonce_guard: Option<Arc<crate::nonce_guard::PaymentNonceReplayGuard>>,
    /// Optional settlement ledger that retains settle outcomes for
    /// reconciliation. A ledger configured with a shared store also fences
    /// authorizations and journals them before submitting settlement.
    pub settlement_ledger: Option<Arc<crate::settlement_ledger::SettlementLedger>>,
    /// Optional webhook dispatcher. Every settle attempt enqueues one
    /// `payment_settled` or `payment_failed` event for its configured
    /// targets; delivery itself is done by a worker (see
    /// [`crate::webhook::run_delivery_worker`]).
    pub webhooks: Option<Arc<crate::webhook::WebhookDispatcher>>,
}

impl PaymentConfig {
    /// Creates a payment config with no optional guards or metrics enabled.
    pub fn new(
        pay_to: impl Into<String>,
        chain: KiteChain,
        price_usd: impl Into<String>,
        description: impl Into<String>,
        facilitator: FacilitatorClient,
    ) -> Self {
        Self {
            pay_to: pay_to.into(),
            chain,
            price_usd: price_usd.into(),
            description: description.into(),
            facilitator,
            expiration_guard: None,
            metrics: None,
            nonce_guard: None,
            settlement_ledger: None,
            webhooks: None,
        }
    }

    /// Enables validation of the authorization's validity window.
    #[must_use]
    pub fn with_expiration_guard(
        mut self,
        guard: crate::expiration::ExpirationGuardConfig,
    ) -> Self {
        self.expiration_guard = Some(guard);
        self
    }

    /// Records payment events into the given metrics collector.
    #[must_use]
    pub fn with_metrics(mut self, metrics: Arc<crate::metrics::PaymentMetrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Enables replay protection using the given nonce guard.
    #[must_use]
    pub fn with_nonce_guard(
        mut self,
        guard: Arc<crate::nonce_guard::PaymentNonceReplayGuard>,
    ) -> Self {
        self.nonce_guard = Some(guard);
        self
    }

    /// Retains settle outcomes in the given ledger for post-settlement
    /// reconciliation and auditing. Attempts whose on-chain outcome is unknown
    /// (a settle transport error) are recorded as failures so an operator can
    /// find and reconcile them; a later confirmation with the same network and
    /// transaction hash replaces that record.
    #[must_use]
    pub fn with_settlement_ledger(
        mut self,
        ledger: Arc<crate::settlement_ledger::SettlementLedger>,
    ) -> Self {
        self.settlement_ledger = Some(ledger);
        self
    }

    /// Enqueues a webhook event for every settle attempt: `payment_settled`
    /// on success, `payment_failed` otherwise (including attempts whose
    /// on-chain outcome is unknown). Enqueueing never delays or fails the
    /// request.
    #[must_use]
    pub fn with_webhooks(mut self, webhooks: Arc<crate::webhook::WebhookDispatcher>) -> Self {
        self.webhooks = Some(webhooks);
        self
    }

    fn requirements(&self) -> Result<PaymentRequirements, String> {
        let asset = self
            .chain
            .parse_price(&self.price_usd)
            .map_err(|e| format!("invalid PRICE_USD configured on the server: {e}"))?;
        Ok(PaymentRequirements {
            scheme: "exact".to_owned(),
            network: self.chain.network.to_owned(),
            amount: asset.amount,
            asset: asset.asset,
            pay_to: self.pay_to.clone(),
            max_timeout_seconds: 60,
            extra: Some(asset.extra),
        })
    }
}

/// Overrides the resource MIME type advertised by the payment gate.
///
/// Insert this into the request extensions before the gate, for example with
/// [`axum::Extension`]. The HTTP challenge itself remains JSON.
#[derive(Clone, Debug)]
pub struct ResourceMimeType(String);

impl ResourceMimeType {
    /// Creates a concrete media type from a type and subtype without parameters.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        fn valid_name(name: &str) -> bool {
            name.as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
                && name.len() <= 127
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"!#$&^_.+-".contains(&byte))
        }

        let (kind, subtype) = value.split_once('/')?;
        (valid_name(kind) && valid_name(subtype)).then(|| Self(value.to_ascii_lowercase()))
    }
}

fn payment_required_response(
    requirements: &[PaymentRequirements],
    resource: ResourceInfo,
    error: Option<String>,
) -> Response {
    let body = PaymentRequired {
        x402_version: 2,
        error,
        resource,
        accepts: requirements.to_vec(),
    };

    let event = PaymentEvent {
        event_type: if body.error.is_some() {
            WebhookEventType::PaymentFailed
        } else {
            WebhookEventType::PaymentPrompted
        },
        payer: None,
        network: requirements.first().map(|item| item.network.clone()),
        amount_atomic: requirements.first().map(|item| item.amount.clone()),
        tx_hash: None,
    };
    let mut response = (
        StatusCode::PAYMENT_REQUIRED,
        Extension(event),
        Json(json!({})),
    )
        .into_response();
    let headers = response.headers_mut();
    headers.insert(
        "PAYMENT-REQUIRED",
        HeaderValue::from_str(&encode_payment_required(&body))
            .unwrap_or_else(|_| HeaderValue::from_static("")),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn settlement_failure_response(settle: &SettleResponse) -> Response {
    let mut response = (StatusCode::PAYMENT_REQUIRED, Json(json!({}))).into_response();
    let headers = response.headers_mut();
    headers.insert(
        "PAYMENT-RESPONSE",
        HeaderValue::from_str(&encode_settle_response(settle))
            .unwrap_or_else(|_| HeaderValue::from_static("")),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn settlement_event(
    settle: &SettleResponse,
    requirements: &PaymentRequirements,
    verified_payer: Option<String>,
) -> PaymentEvent {
    // The event and the journal describe the same payment, so they have to
    // spell it the same way. `settlement_record` trims both strings, for the
    // reason its comments give: `payer_key` only lowercases, so a padded
    // address is an address `find_by_payer` cannot find. The success path also
    // trims the hash before it echoes it in `PAYMENT-RESPONSE`. Trimming here
    // is that same decision taken before the padding reaches a webhook
    // consumer, which joins on these fields instead of reading them; whitespace
    // is never part of an address or a transaction hash, so the payment this
    // describes is unchanged. A payer that is only whitespace is no payer: the
    // journal stores an empty string for it, and an event should say nothing
    // rather than hand over a field that cannot be parsed.
    let payer = settle
        .payer
        .as_deref()
        .filter(|payer| !payer.trim().is_empty())
        .map(str::trim)
        .map(str::to_owned)
        .or_else(|| {
            verified_payer
                .map(|payer| payer.trim().to_owned())
                .filter(|payer| !payer.is_empty())
        });
    PaymentEvent {
        event_type: if settle.success {
            WebhookEventType::PaymentSettled
        } else {
            WebhookEventType::PaymentFailed
        },
        payer,
        network: Some(requirements.network.clone()),
        amount_atomic: atomic_amount(requirements, settle),
        tx_hash: (settle.network.trim() == requirements.network.trim()
            && !settle.transaction.trim().is_empty())
        .then(|| settle.transaction.trim().to_owned()),
    }
}

/// Builds the absolute resource URL advertised in a 402 challenge.
///
/// A request URI that is already absolute is kept. Otherwise the `Host`
/// header and, when it is `http` or `https`, the first `X-Forwarded-Proto`
/// value are used. In-process calls that carry neither stay on the path, so
/// a missing host never invents one.
fn absolute_resource_url(req: &Request, path_and_query: &str) -> String {
    if path_and_query.starts_with("http://") || path_and_query.starts_with("https://") {
        return path_and_query.to_owned();
    }
    if !path_and_query.starts_with('/') {
        return path_and_query.to_owned();
    }
    let Some(host) = req
        .headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .filter(|host| is_resource_host(host))
    else {
        return path_and_query.to_owned();
    };
    let scheme = forwarded_scheme(req).unwrap_or("http");
    format!("{scheme}://{host}{path_and_query}")
}

/// Accepts a host or host:port and rejects anything that could change the URL
/// structure. Besides whitespace and non-graphic bytes, this rejects the
/// userinfo delimiter (`@`), path separators (`/`, `\`), and the query and
/// fragment delimiters (`?`, `#`) — all of which would let a hostile `Host`
/// turn the advertised `resource.url` into a different URL.
fn is_resource_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 262
        && host
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#'))
}

fn forwarded_scheme(req: &Request) -> Option<&'static str> {
    let value = req
        .headers()
        .get("x-forwarded-proto")
        .and_then(|value| value.to_str().ok())?;
    match value.split(',').next()?.trim() {
        scheme if scheme.eq_ignore_ascii_case("https") => Some("https"),
        scheme if scheme.eq_ignore_ascii_case("http") => Some("http"),
        _ => None,
    }
}

/// Whether `value` is a 32-byte hash in `0x` form: the prefix plus exactly 64
/// hex digits, surrounding whitespace ignored.
///
/// The settlement ledger keys each successful record by network plus this
/// string, so a receipt that carries anything else — "settled", "pending" or a
/// truncated hash — would occupy a key that can never match a chain
/// transaction. The gate therefore only enforces the shape when a ledger is
/// configured: with no ledger the string is echoed back untouched (callers and
/// the kx402 client contract rely on that pass-through), while with a ledger
/// the attempt is recorded as unconfirmed instead of poisoning the index.
fn is_transaction_hash(value: &str) -> bool {
    let Some(hex) = value.trim().strip_prefix("0x") else {
        return false;
    };
    hex.len() == 64 && hex.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Prefer a canonical receipt amount and fall back to the advertised amount.
fn atomic_amount(requirements: &PaymentRequirements, settle: &SettleResponse) -> Option<String> {
    settle
        .amount
        .as_deref()
        .and_then(|amount| decimal_uint256(amount.trim()))
        .or_else(|| decimal_uint256(&requirements.amount))
}

fn reconciliation_details(
    payload: &PaymentPayload,
    requirements: &PaymentRequirements,
) -> Option<SettlementReconciliation> {
    fn fixed_hex(value: &str, bytes: usize) -> Option<String> {
        let digits = value
            .strip_prefix("0x")
            .or_else(|| value.strip_prefix("0X"))?;
        (digits.len() == bytes * 2 && digits.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| format!("0x{}", digits.to_ascii_lowercase()))
    }

    if requirements.scheme != "exact" {
        return None;
    }
    let chain = [KITE_MAINNET, KITE_TESTNET].into_iter().find(|chain| {
        chain.network == requirements.network
            && chain
                .asset_address
                .eq_ignore_ascii_case(&requirements.asset)
    })?;
    let authorization = payload.payload.get("authorization")?;
    let payer = fixed_hex(authorization.get("from")?.as_str()?, 20)?;
    let pay_to = fixed_hex(authorization.get("to")?.as_str()?, 20)?;
    if !pay_to.eq_ignore_ascii_case(&requirements.pay_to) {
        return None;
    }
    let nonce = fixed_hex(authorization.get("nonce")?.as_str()?, 32)?;
    let amount = decimal_uint256(authorization.get("value")?.as_str()?)?;

    Some(SettlementReconciliation {
        network: chain.network.to_owned(),
        asset: chain.asset_address.to_ascii_lowercase(),
        payer,
        pay_to,
        amount_atomic: amount,
        nonce,
    })
}

fn settlement_record(
    requirements: &PaymentRequirements,
    verified_payer: Option<&str>,
    settle: &SettleResponse,
) -> SettlementRecord {
    let payer = settle
        .payer
        .as_deref()
        .filter(|payer| !payer.trim().is_empty())
        .or(verified_payer)
        .unwrap_or_default();
    // Trim before storing: the emptiness check above already treats
    // surrounding whitespace as insignificant, and `transaction_key` uses the
    // network as half of the ledger's identity. Keeping raw padding here would
    // make the same network hash to two different identities.
    let network = if settle.network.trim().is_empty() {
        requirements.network.trim().to_owned()
    } else {
        settle.network.trim().to_owned()
    };
    SettlementRecord {
        // `is_transaction_hash` trims, and the durable journal names the
        // transaction through `normalized_hex`, which does not. Keeping raw
        // padding here would journal the receipt without a transaction hash.
        tx_hash: settle.transaction.trim().to_owned(),
        // The emptiness filter above already trims, and `payer_key` only
        // lowercases. Store the trimmed form so find_by_payer(clean_address)
        // can actually find this record.
        payer: payer.trim().to_owned(),
        pay_to: requirements.pay_to.clone(),
        amount: atomic_amount(requirements, settle),
        asset: requirements.asset.to_ascii_lowercase(),
        network,
        timestamp_secs: unix_now_secs(),
        success: settle.success,
        error_reason: settle.error_reason.clone(),
    }
}

fn record_local_settlement(
    ledger: &SettlementLedger,
    payload: &PaymentPayload,
    requirements: &PaymentRequirements,
    record: SettlementRecord,
) {
    let reconciliation = if !record.success && record.tx_hash.trim().is_empty() {
        reconciliation_details(payload, requirements)
    } else {
        None
    };
    ledger.record_with_reconciliation(record, reconciliation);
}

struct DurablePayment<'a> {
    store: &'a dyn SettlementStore,
    id: i64,
    details: SettlementReconciliation,
}

impl DurablePayment<'_> {
    async fn release(&self) {
        if let Err(error) = self.store.release(self.id).await {
            tracing::error!(%error, "Unable to release settlement verification lease");
        }
    }
}

fn settlement_store_unavailable(
    error: &crate::settlement_store::SettlementStorageError,
) -> Response {
    tracing::error!(%error, "Durable payment operation failed before settlement");
    (
        StatusCode::SERVICE_UNAVAILABLE,
        [("cache-control", "no-store"), ("retry-after", "1")],
        Json(json!({ "error": "settlement_store_unavailable" })),
    )
        .into_response()
}

fn durable_duplicate() -> Response {
    (
        StatusCode::CONFLICT,
        [("cache-control", "no-store")],
        Json(json!({ "error": "payment_authorization_already_reserved", "message": "Reconcile the original authorization before issuing a new one." })),
    ).into_response()
}

/// Shared gate engine.
///
/// `options` are the wire-level requirements this route accepts; the client's
/// `accepted` must match one of them. Both the single-option and multi-option
/// entry points funnel through here, so verify/settle logic is written once.
async fn payment_gate_inner(
    cfg: &PaymentConfig,
    options: &[PaymentRequirements],
    req: Request,
    next: Next,
) -> Response {
    // Prefer the pre-`nest()` URI (e.g. `/v1/forecast`) so the 402 challenge
    // describes the path the client actually requested, not the
    // `/v1`-stripped path the proxy handler sees. Attach scheme and host when
    // the request has them, matching the absolute `resource.url` the official
    // x402 SDKs put on the wire.
    let path_and_query = req
        .extensions()
        .get::<OriginalUri>()
        .map(|OriginalUri(uri)| uri.to_string())
        .unwrap_or_else(|| req.uri().to_string());
    let resource_url = absolute_resource_url(&req, &path_and_query);
    // 支付资源仍绑定完整查询串；诊断字段只保留去除查询值的表示。
    let log_resource_url = crate::diagnostics::url_for_log(&resource_url);
    let method = req.method().clone();

    let mime_type = req.extensions().get::<ResourceMimeType>().cloned();
    let challenge = move |error| {
        payment_required_response(
            options,
            ResourceInfo {
                url: resource_url,
                description: Some(cfg.description.clone()),
                mime_type: Some(
                    mime_type.map_or_else(|| "application/json".to_owned(), |value| value.0),
                ),
            },
            error,
        )
    };

    if let Some(metrics) = &cfg.metrics {
        metrics.record_request();
    }

    tracing::debug!(
        method = %method,
        uri = %log_resource_url,
        "Processing request through x402 payment gate"
    );

    let header_value = req
        .headers()
        .get("PAYMENT-SIGNATURE")
        .or_else(|| req.headers().get("X-PAYMENT"))
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let Some(header_value) = header_value else {
        tracing::info!(
            uri = %log_resource_url,
            "No payment signature header found; returning 402 Payment Required challenge"
        );
        tracing::debug!(
            uri = %log_resource_url,
            options = ?options,
            "402 challenge requirements details"
        );
        if let Some(metrics) = &cfg.metrics {
            metrics.record_challenge();
        }
        return challenge(None);
    };

    tracing::debug!(
        uri = %log_resource_url,
        "Payment signature header present; decoding payload"
    );

    let Ok(payload) = decode_payment_payload(&header_value) else {
        tracing::warn!(
            uri = %log_resource_url,
            "Failed to decode payment signature header; returning 402"
        );
        if let Some(metrics) = &cfg.metrics {
            metrics.record_challenge();
        }
        return challenge(Some("Invalid payment signature".to_owned()));
    };

    // Find which advertised option the client chose. Single-option callers
    // pass a one-element slice, making this equivalent to the old `==` check.
    let Some(requirements) =
        crate::payment_options::find_matching_requirements(&payload.accepted, options)
    else {
        tracing::warn!(
            uri = %log_resource_url,
            expected = ?options,
            actual = ?payload.accepted,
            "Payment requirements mismatch; returning 402"
        );
        if let Some(metrics) = &cfg.metrics {
            metrics.record_challenge();
        }
        return challenge(Some("No matching payment requirements".to_owned()));
    };

    if let Some(guard) = &cfg.expiration_guard {
        if let Some(auth) = payload.payload.get("authorization") {
            let valid_after = auth.get("validAfter").and_then(|v| {
                v.as_str()
                    .and_then(|s| s.parse::<u64>().ok())
                    .or_else(|| v.as_u64())
            });
            let valid_before = auth.get("validBefore").and_then(|v| {
                v.as_str()
                    .and_then(|s| s.parse::<u64>().ok())
                    .or_else(|| v.as_u64())
            });

            // An authorization object that carries no usable validity window
            // cannot be checked, so it must not be let through: skipping the
            // guard here would turn a configured expiration check into a no-op
            // for any client that simply omits `validAfter`/`validBefore`
            // (or sends them as non-integers). EIP-3009 requires both fields,
            // so rejecting is the only interpretation that keeps the guard's
            // promise. Payloads without an `authorization` object at all are a
            // different scheme and still skip the guard on purpose.
            let (Some(valid_after), Some(valid_before)) = (valid_after, valid_before) else {
                tracing::warn!(
                    uri = %log_resource_url,
                    "Payment authorization has a missing or malformed validity window; returning 402"
                );
                if let Some(metrics) = &cfg.metrics {
                    metrics.record_challenge();
                }
                return challenge(Some(
                    "Payment authorization is missing a valid time window".to_owned(),
                ));
            };

            if let Err(e) = guard.validate_now(valid_after, valid_before) {
                tracing::warn!(
                    uri = %log_resource_url,
                    error = %e,
                    "Payment authorization rejected by expiration guard; returning 402"
                );
                return challenge(Some(e.to_string()));
            }
        }
    }

    let durable = if let Some(store) = cfg
        .settlement_ledger
        .as_deref()
        .and_then(SettlementLedger::store)
    {
        let details = reconciliation_details(&payload, requirements)
            .filter(|details| details.amount_atomic == requirements.amount);
        let Some(details) = details else {
            return challenge(Some(
                "A matching Kite EIP-3009 authorization is required".to_owned(),
            ));
        };
        match store.reserve(&details).await {
            Ok(Some(id)) => Some(DurablePayment { store, id, details }),
            Ok(None) => return durable_duplicate(),
            Err(error) => return settlement_store_unavailable(&error),
        }
    } else {
        None
    };

    let mut reservation =
        if let Some(guard) = cfg.nonce_guard.as_ref().filter(|_| durable.is_none()) {
            match guard.reserve(&payload) {
                Ok(reservation) => Some(reservation),
                Err(crate::nonce_guard::NonceReplayError::CapacityExceeded) => {
                    return (
                        StatusCode::SERVICE_UNAVAILABLE,
                        [("cache-control", "no-store"), ("retry-after", "1")],
                        Json(json!({ "error": "payment_replay_capacity_exceeded" })),
                    )
                        .into_response();
                }
                Err(error) => {
                    tracing::warn!(
                        uri = %log_resource_url,
                        error = %error,
                        "Payment authorization rejected by nonce replay guard; returning 402"
                    );
                    if let Some(metrics) = &cfg.metrics {
                        metrics.record_challenge();
                    }
                    return challenge(Some(error.to_string()));
                }
            }
        } else {
            None
        };

    tracing::debug!(
        uri = %log_resource_url,
        facilitator = %crate::diagnostics::url_for_log(cfg.facilitator.base_url()),
        network = %requirements.network,
        amount = %requirements.amount,
        pay_to = %requirements.pay_to,
        "Calling facilitator to verify payment signature"
    );

    let verify_outcome = cfg.facilitator.verify(&payload, requirements).await;
    let verify = match verify_outcome {
        Ok(v) => v,
        Err(e) => {
            if let Some(payment) = &durable {
                payment.release().await;
            }
            // Facilitator unreachable / bad response: 402, not 500/502.
            // See the crate-level docs for why.
            tracing::error!(
                uri = %log_resource_url,
                error = %e,
                "Facilitator verify unavailable; returning 402"
            );
            if let Some(metrics) = &cfg.metrics {
                metrics.record_verification(false);
                metrics.record_challenge();
            }
            return challenge(Some(format!("facilitator verify unavailable: {e}")));
        }
    };

    if !verify.is_valid {
        if let Some(payment) = &durable {
            payment.release().await;
        }
        let reason = verify
            .invalid_reason
            .unwrap_or_else(|| "Payment invalid".to_owned());
        tracing::warn!(
            uri = %log_resource_url,
            reason = %reason,
            payer = ?verify.payer,
            "Payment rejected by facilitator; returning 402"
        );
        if let Some(metrics) = &cfg.metrics {
            metrics.record_verification(false);
            metrics.record_challenge();
        }
        return challenge(Some(reason));
    }

    if let Some(metrics) = &cfg.metrics {
        metrics.record_verification(true);
    }

    tracing::info!(
        uri = %log_resource_url,
        payer = ?verify.payer,
        "Payment signature verified successfully by facilitator"
    );

    // Verified: run the protected handler ("authorization" flow — settle
    // happens after, and only on success). This is the rule both official
    // templates call out explicitly: never settle before the upstream call
    // succeeds.
    tracing::debug!(
        uri = %log_resource_url,
        "Running inner handler (forwarding to upstream)"
    );
    // Cancellation after entering the handler has an uncertain execution outcome.
    // Keep the reservation pending until completion, then retain it conservatively.
    if let Some(reservation) = reservation.as_mut() {
        reservation.retain_on_drop();
    }
    if let Some(payment) = &durable {
        match payment
            .store
            .begin_execution(payment.id, &payment.details)
            .await
        {
            Ok(true) => {}
            Ok(false) => return durable_duplicate(),
            Err(error) => {
                payment.release().await;
                return settlement_store_unavailable(&error);
            }
        }
    }
    let response = next.run(req).await;

    let status = response.status();
    if status.as_u16() >= 400 {
        if let Some(payment) = &durable {
            if let Err(error) = payment.store.upstream_failed(payment.id).await {
                tracing::error!(%error, "Could not record upstream failure; execution fence retained");
            }
        }
        // Preserve the retry semantics of the optional in-memory guard.
        if let Some(reservation) = reservation.take() {
            reservation.release();
        }
        tracing::warn!(
            uri = %log_resource_url,
            status = status.as_u16(),
            "Upstream returned HTTP status >= 400; skipping settlement"
        );
        let event = PaymentEvent {
            event_type: WebhookEventType::PaymentVerified,
            payer: verify.payer,
            network: Some(requirements.network.clone()),
            amount_atomic: Some(requirements.amount.clone()),
            tx_hash: None,
        };
        return (Extension(event), response).into_response();
    }

    tracing::info!(
        uri = %log_resource_url,
        status = status.as_u16(),
        payer = ?verify.payer,
        "Upstream succeeded; settling payment with facilitator"
    );

    if let Some(payment) = &durable {
        if let Err(error) = payment.store.begin_settlement(payment.id).await {
            return settlement_store_unavailable(&error);
        }
    }
    let settle_start = std::time::Instant::now();
    let settle_outcome = cfg.facilitator.settle(&payload, requirements).await;
    let settle_duration = settle_start.elapsed();
    let mut settle = settle_outcome.unwrap_or_else(|error| {
        tracing::error!(%error, uri = %log_resource_url, "Facilitator settle unavailable");
        SettleResponse {
            success: false,
            error_reason: Some(format!("facilitator settle unavailable: {error}")),
            error_message: None,
            payer: None,
            transaction: String::new(),
            network: requirements.network.clone(),
            amount: None,
        }
    });

    if settle.success {
        let expected_payer = durable
            .as_ref()
            .map(|payment| payment.details.payer.as_str())
            .or_else(|| {
                verify
                    .payer
                    .as_deref()
                    .filter(|payer| !payer.trim().is_empty())
            });
        // Durable settlement already requires the authorization amount to match this option.
        // Normalize both sides before comparing: `atomic_amount` already trims and
        // canonicalizes the receipt amount, so a receipt reporting " 500 " for a
        // "500" option must be accepted just as "0500" is. Comparing the raw
        // strings here would reject an otherwise valid settlement with a 402.
        let detail_error = if settle.amount.as_deref().is_some_and(|amount| {
            decimal_uint256(amount.trim()).as_deref() != Some(requirements.amount.as_str())
        }) {
            Some("Settlement receipt amount does not match the selected payment option")
        } else if settle
            .payer
            .as_deref()
            .zip(expected_payer)
            // Compare by value, like the amount above. The payer is an address,
            // and whitespace is not part of an address: `settlement_record`
            // stores this same field trimmed (a lookup with the clean address
            // has to find it), and `verify` already accepts the same payer for
            // the same reason. Comparing the raw strings here turned an
            // on-chain settlement into "does not match the verified payment" —
            // a 402 that withheld the data the client had just paid for.
            .is_some_and(|(reported, expected)| {
                !reported.trim().eq_ignore_ascii_case(expected.trim())
            })
        {
            Some("Settlement receipt payer does not match the verified payment")
        } else {
            None
        };
        // Compare the network by value, not by spelling. `settlement_record` and
        // the event already trim it before it becomes half of a ledger identity,
        // and the amount check right above normalizes both sides for the same
        // reason: surrounding whitespace is not part of a network name. Comparing
        // the raw strings turned a receipt for the network the client paid on
        // into "does not match the selected payment option" — the payment already
        // settled on-chain, and the client was told it failed and got nothing.
        let receipt_error = if settle.network.trim() != requirements.network.trim() {
            Some("Settlement receipt network does not match the selected payment option")
        } else if durable.is_some()
            && (detail_error.is_some() || !is_transaction_hash(&settle.transaction))
        {
            // Same predicate as the ledger path below: the journal is keyed by
            // the same hash, so a shape the ledger accepts must not be refused
            // here for a reason the ledger does not share (surrounding space).
            Some("Settlement receipt does not match the journaled authorization")
        } else if settle.transaction.trim().is_empty() {
            Some("Settlement receipt is missing a transaction ID")
        } else if cfg.settlement_ledger.is_some() && !is_transaction_hash(&settle.transaction) {
            Some("Settlement receipt transaction ID is not a 32-byte 0x hash")
        } else {
            detail_error
        };
        if let Some(message) = receipt_error {
            // Preserve the reported network and transaction for reconciliation.
            settle.success = false;
            settle.error_reason = Some("invalid_settlement_receipt".to_owned());
            settle.error_message =
                Some(format!("{message}. Reconcile the payment before retrying."));
        }
    }
    if let Some(ledger) = &cfg.settlement_ledger {
        let record = settlement_record(requirements, verify.payer.as_deref(), &settle);
        if let Some(payment) = &durable {
            let event = settlement_event(&settle, requirements, verify.payer.clone());
            match payment
                .store
                .finish_settlement_with_event(payment.id, &record, &event)
                .await
            {
                Ok(true) => {}
                Ok(false) => {
                    settle.success = false;
                    settle.error_reason = Some("invalid_settlement_receipt".into());
                    settle.error_message = Some("The journal does not agree with the receipt. Reconcile the original payment.".into());
                }
                Err(error) => {
                    tracing::error!(%error, "Could not persist facilitator settlement response");
                    settle.success = false;
                    settle.error_reason = Some("settlement_outcome_unconfirmed".into());
                    settle.error_message =
                        Some("Reconcile the original payment before retrying.".into());
                }
            }
        } else {
            record_local_settlement(ledger, &payload, requirements, record);
        }
    }

    if let Some(metrics) = &cfg.metrics {
        metrics.record_settlement(settle.success, settle_duration);
    }
    let event = settlement_event(&settle, requirements, verify.payer);
    if let Some(webhooks) = &cfg.webhooks {
        let _ = webhooks.enqueue_event(
            event.event_type.clone(),
            event.payer.clone(),
            event.network.clone(),
            event.amount_atomic.clone(),
            event.tx_hash.clone(),
            None,
        );
    }

    if !settle.success {
        tracing::error!(
            uri = %log_resource_url,
            error_reason = ?settle.error_reason,
            error_message = ?settle.error_message,
            "Facilitator settlement failed"
        );
        tracing::warn!(
            target: "kite_x402::audit",
            event = "settlement_failure",
            uri = %log_resource_url,
            error_reason = ?settle.error_reason,
            "Payment settlement audit: failed"
        );
        return (Extension(event), settlement_failure_response(&settle)).into_response();
    }

    tracing::info!(
        uri = %log_resource_url,
        tx = %settle.transaction,
        network = %settle.network,
        payer = ?settle.payer,
        amount = ?settle.amount,
        "Payment settled successfully on-chain"
    );
    tracing::info!(
        target: "kite_x402::audit",
        event = "settlement_success",
        uri = %log_resource_url,
        tx = %settle.transaction,
        network = %settle.network,
        payer = ?settle.payer,
        amount = ?settle.amount,
        "Payment settlement audit: confirmed"
    );
    tracing::debug!(
        settle = ?settle,
        "Full settlement response details"
    );

    let trimmed_hash = settle.transaction.trim();
    if trimmed_hash.len() < settle.transaction.len() && is_transaction_hash(trimmed_hash) {
        settle.transaction = trimmed_hash.to_owned();
    }

    let (mut parts, body) = response.into_parts();
    parts.extensions.insert(event);
    parts.headers.insert(
        "PAYMENT-RESPONSE",
        HeaderValue::from_str(&encode_settle_response(&settle))
            .unwrap_or_else(|_| HeaderValue::from_static("")),
    );
    let private = HeaderValue::from_static("private");
    match parts.headers.get_mut(header::CACHE_CONTROL) {
        Some(value) if value.is_empty() => *value = private,
        Some(value) => {
            let directives = [value.as_bytes(), b", private"].concat();
            *value = HeaderValue::from_bytes(&directives)
                .expect("appending an ASCII directive preserves header validity");
        }
        None => {
            parts.headers.insert(header::CACHE_CONTROL, private);
        }
    }

    Response::from_parts(parts, body)
}

/// The x402 payment middleware. Apply with
/// [`axum::middleware::from_fn_with_state`] to the `/v1/*` route group:
///
/// ```
/// use std::sync::Arc;
/// use axum::{middleware, routing::get, Router};
/// use kite_x402_axum::{facilitator::FacilitatorClient, kite::KITE_TESTNET,
///     middleware::{x402_payment, PaymentConfig}};
///
/// let cfg = Arc::new(PaymentConfig::new(
///     "0x0000000000000000000000000000000000000001", KITE_TESTNET, "0.001",
///     "Paid data", FacilitatorClient::new("http://localhost:8000/v2"),
/// ));
/// let paid: Router = Router::new()
///     .route("/v1/data", get(|| async { "paid data" }))
///     .layer(middleware::from_fn_with_state(cfg, x402_payment));
/// ```
///
/// This is the single-option gate: it builds one `PaymentRequirements` from
/// the route's static config (one price/network/asset) and delegates to the
/// shared engine. Existing callers keep working unchanged. Behavior:
///
/// 1. No `PAYMENT-SIGNATURE` (or legacy `X-PAYMENT`) header → `402` with a
///    `PAYMENT-REQUIRED` header describing how to pay.
/// 2. Header present but doesn't decode, or doesn't match this route's
///    price/network/asset/payTo → `402` with `error` explaining why.
/// 3. Facilitator `/verify` says invalid, or the facilitator could not be
///    reached at all → `402` with `error` set to the reason (see the
///    crate-level docs for why facilitator-unreachable is also a `402`).
/// 4. Verified → the inner handler runs. If it answers `>= 400`, that
///    response is returned unchanged and **no settlement is attempted**.
/// 5. If it answers `< 400`, `/settle` is called. With a durable store, the
///    EIP-3009 identity is reserved across replicas, and the settlement intent
///    is journaled before the facilitator request. A successful receipt must
///    identify the selected network and carry a nonblank transaction ID —
///    and, when a settlement ledger is configured, a full 32-byte `0x` hash,
///    since that is the key the ledger indexes on. It
///    is attached as `PAYMENT-RESPONSE` and `Cache-Control` gets `private`
///    merged in. On failure, a `402` with `PAYMENT-RESPONSE` (`success: false`)
///    is returned instead of the handler's response.
pub async fn x402_payment(
    State(cfg): State<Arc<PaymentConfig>>,
    req: Request,
    next: Next,
) -> Response {
    let requirements = match cfg.requirements() {
        Ok(r) => r,
        Err(msg) => {
            tracing::error!(
                error = %msg,
                "Failed to compute payment requirements (invalid server configuration)"
            );
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": msg })),
            )
                .into_response();
        }
    };
    payment_gate_inner(&cfg, std::slice::from_ref(&requirements), req, next).await
}

/// Configuration for the multi-option gate: the shared infrastructure (who
/// receives payment, the facilitator, guards, metrics, description) plus the
/// list of payment options to advertise on this route.
///
/// `PaymentOption` values are rendered into wire requirements at request time
/// using the same integer price parser as the single-option gate.
#[derive(Clone, Debug)]
pub struct MultiPaymentConfig {
    /// Address that receives payments (shared by every option).
    pub pay_to: String,
    /// The payment options advertised on this route.
    pub options: Vec<crate::payment_options::PaymentOption>,
    /// Shown to the buyer in the 402 challenge.
    pub description: String,
    /// Client for the Kite facilitator's `/verify` and `/settle`.
    pub facilitator: FacilitatorClient,
    /// Optional expiration guard.
    pub expiration_guard: Option<crate::expiration::ExpirationGuardConfig>,
    /// Optional metrics collector.
    pub metrics: Option<Arc<crate::metrics::PaymentMetrics>>,
    /// Optional nonce replay guard.
    pub nonce_guard: Option<Arc<crate::nonce_guard::PaymentNonceReplayGuard>>,
    /// Optional settlement ledger shared with the single-option gate.
    pub settlement_ledger: Option<Arc<crate::settlement_ledger::SettlementLedger>>,
    /// Optional webhook dispatcher, like [`PaymentConfig::webhooks`].
    pub webhooks: Option<Arc<crate::webhook::WebhookDispatcher>>,
}

impl MultiPaymentConfig {
    /// Creates a multi-option config with no optional guards or metrics.
    pub fn new(
        pay_to: impl Into<String>,
        options: Vec<crate::payment_options::PaymentOption>,
        description: impl Into<String>,
        facilitator: FacilitatorClient,
    ) -> Self {
        Self {
            pay_to: pay_to.into(),
            options,
            description: description.into(),
            facilitator,
            expiration_guard: None,
            metrics: None,
            nonce_guard: None,
            settlement_ledger: None,
            webhooks: None,
        }
    }

    /// Enqueues webhook events for settle attempts, like
    /// [`PaymentConfig::with_webhooks`].
    #[must_use]
    pub fn with_webhooks(mut self, webhooks: Arc<crate::webhook::WebhookDispatcher>) -> Self {
        self.webhooks = Some(webhooks);
        self
    }

    /// Retains settle outcomes in the given ledger, like the single-option
    /// [`PaymentConfig::with_settlement_ledger`].
    #[must_use]
    pub fn with_settlement_ledger(
        mut self,
        ledger: Arc<crate::settlement_ledger::SettlementLedger>,
    ) -> Self {
        self.settlement_ledger = Some(ledger);
        self
    }

    /// Builds a `PaymentConfig` view over this config's shared infrastructure.
    /// The gate engine only reads these fields; options are passed separately.
    fn as_base(&self) -> PaymentConfig {
        PaymentConfig {
            pay_to: self.pay_to.clone(),
            // `chain`/`price_usd` are unused by the engine on the multi path
            // (options carry their own chains). Keep them coherent anyway.
            chain: self
                .options
                .first()
                .map(|o| o.chain)
                .unwrap_or(crate::kite::KITE_TESTNET),
            price_usd: String::new(),
            description: self.description.clone(),
            facilitator: self.facilitator.clone(),
            expiration_guard: self.expiration_guard,
            metrics: self.metrics.clone(),
            nonce_guard: self.nonce_guard.clone(),
            settlement_ledger: self.settlement_ledger.clone(),
            webhooks: self.webhooks.clone(),
        }
    }
}

/// Multi-option payment gate. Advertises every configured option in the 402
/// challenge and accepts a client payment matching any one of them. Uses the
/// exact same verify/settle engine as [`x402_payment`].
pub async fn x402_payment_multi(
    State(cfg): State<Arc<MultiPaymentConfig>>,
    req: Request,
    next: Next,
) -> Response {
    let options = match crate::payment_options::requirements_all(&cfg.options, &cfg.pay_to) {
        Ok(o) if !o.is_empty() => o,
        Ok(_) => {
            tracing::error!("MultiPaymentConfig has no payment options configured");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "no payment options configured" })),
            )
                .into_response();
        }
        Err(msg) => {
            tracing::error!(error = %msg, "Failed to compute payment requirements");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": msg })),
            )
                .into_response();
        }
    };
    let base = cfg.as_base();
    payment_gate_inner(&base, &options, req, next).await
}

#[cfg(test)]
mod tests {
    //! Unit tests for the parts of the gate that do not need a working
    //! facilitator: requirement building, the two response builders, and every
    //! branch that returns before `/verify` is called. The inner service is a
    //! stub so we can prove it is (not) reached. Full verify/settle flows are
    //! covered by `tests/payment_flow.rs`.

    use std::{
        convert::Infallible,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use axum::{body::to_bytes, middleware::from_fn_with_state};
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use serde_json::{json, Value};
    use tower::{service_fn, util::BoxCloneService, ServiceBuilder, ServiceExt};

    use super::*;
    use crate::{
        kite::{KITE_MAINNET, KITE_TESTNET},
        types::{PaymentPayload, SettleResponse},
    };

    const PAY_TO: &str = "0xC0FFEE0000000000000000000000000000C0FFEE";

    /// Nothing listens on port 1: any facilitator call fails fast with
    /// "connection refused", which is distinguishable from the branches under test.
    fn dead_facilitator() -> FacilitatorClient {
        FacilitatorClient::new("http://127.0.0.1:1")
    }

    fn config(chain: KiteChain, price: &str) -> Arc<PaymentConfig> {
        Arc::new(PaymentConfig {
            pay_to: PAY_TO.to_owned(),
            chain,
            price_usd: price.to_owned(),
            description: "Unit test service".to_owned(),
            facilitator: dead_facilitator(),
            expiration_guard: None,
            metrics: None,
            nonce_guard: None,
            settlement_ledger: None,
            webhooks: None,
        })
    }

    type Svc = BoxCloneService<Request, Response, Infallible>;

    /// The gate wrapped around a stub that counts how often it is reached.
    fn gate(cfg: Arc<PaymentConfig>) -> (Svc, Arc<AtomicUsize>) {
        let reached = Arc::new(AtomicUsize::new(0));
        let counter = reached.clone();
        let svc = ServiceBuilder::new()
            .layer(from_fn_with_state(cfg, x402_payment))
            .service(service_fn(move |_req: Request| {
                let counter = counter.clone();
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    Ok::<_, Infallible>((StatusCode::OK, "inner").into_response())
                }
            }))
            .boxed_clone();
        (svc, reached)
    }

    fn request(uri: &str, headers: &[(&str, &str)]) -> Request {
        let mut b = axum::http::Request::builder().uri(uri);
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        b.body(axum::body::Body::empty()).unwrap()
    }

    fn decode_header(resp: &Response, name: &str) -> Value {
        let raw = resp
            .headers()
            .get(name)
            .unwrap_or_else(|| panic!("no {name} header"))
            .to_str()
            .unwrap();
        serde_json::from_slice(&STANDARD.decode(raw).unwrap()).unwrap()
    }

    fn payload_header(requirements: &PaymentRequirements) -> String {
        let p = PaymentPayload {
            x402_version: 2,
            resource: None,
            accepted: requirements.clone(),
            payload: json!({}),
            extensions: None,
        };
        STANDARD.encode(serde_json::to_vec(&p).unwrap())
    }

    // ---- PaymentConfig::requirements --------------------------------------

    #[test]
    fn requirements_for_testnet() {
        let r = config(KITE_TESTNET, "0.001").requirements().unwrap();
        assert_eq!(r.scheme, "exact");
        assert_eq!(r.network, "eip155:2368");
        assert_eq!(r.amount, "1000000000000000");
        assert_eq!(r.asset, KITE_TESTNET.asset_address);
        assert_eq!(r.pay_to, PAY_TO);
        assert_eq!(r.max_timeout_seconds, 60);
        assert_eq!(r.extra, Some(json!({ "name": "pieUSD", "version": "1" })));
    }

    #[test]
    fn requirements_for_mainnet() {
        let r = config(KITE_MAINNET, "$1.50").requirements().unwrap();
        assert_eq!(r.network, "eip155:2366");
        assert_eq!(r.amount, "1500000");
        assert_eq!(r.asset, KITE_MAINNET.asset_address);
        assert_eq!(r.extra.unwrap()["name"], "Bridged USDC (Kite AI)");
    }

    #[test]
    fn requirements_are_deterministic() {
        let c = config(KITE_TESTNET, "0.25");
        assert_eq!(c.requirements().unwrap(), c.requirements().unwrap());
    }

    #[test]
    fn requirements_report_bad_prices_with_context() {
        for bad in ["", "abc", "-1", "0", "0.0000001", "1e3"] {
            let err = config(KITE_MAINNET, bad).requirements().unwrap_err();
            assert!(
                err.starts_with("invalid PRICE_USD configured on the server: "),
                "{bad:?}: {err}"
            );
        }
    }

    #[test]
    fn a_price_no_authorization_could_carry_is_reported_not_advertised() {
        // One unit above 2^256 - 1. It is a positive decimal with exactly
        // mainnet's six fractional digits, so nothing else is wrong with it;
        // an EIP-3009 `value` still cannot hold it.
        let max = crate::kite::MAX_UINT256_DECIMAL;
        let fraction = max[max.len() - 6..].parse::<u32>().unwrap() + 1;
        let too_large = format!("{}.{fraction:06}", &max[..max.len() - 6]);
        let err = config(KITE_MAINNET, &too_large).requirements().unwrap_err();
        assert!(
            err.starts_with("invalid PRICE_USD configured on the server: ")
                && err.contains("more than a uint256 can hold"),
            "{err}"
        );
    }

    #[test]
    fn config_is_clone_and_debug() {
        let c = config(KITE_TESTNET, "0.001");
        let d = (*c).clone();
        assert_eq!(d.pay_to, PAY_TO);
        assert!(format!("{d:?}").contains("Unit test service"));
    }

    #[test]
    fn reconciliation_details_require_a_supported_payment_and_valid_authorization() {
        let req = config(KITE_MAINNET, "0.001").requirements().unwrap();
        let max = "115792089237316195423570985008687907853269984665640564039457584007913129639935";
        let payer = "0x11223344556677889900aabbccddeeff00112233";
        let nonce = format!("0x{}", "55".repeat(32));
        let mut payment = PaymentPayload {
            x402_version: 2,
            resource: None,
            accepted: req.clone(),
            payload: json!({
                "authorization": {
                    "from": payer,
                    "to": req.pay_to,
                    "value": format!("0{max}"),
                    "nonce": nonce,
                },
            }),
            extensions: None,
        };
        let details = reconciliation_details(&payment, &req).unwrap();
        assert_eq!(details.network, KITE_MAINNET.network);
        assert_eq!(details.amount_atomic, max);

        let other_asset = PaymentRequirements {
            asset: KITE_TESTNET.asset_address.to_owned(),
            ..req.clone()
        };
        assert!(reconciliation_details(&payment, &other_asset).is_none());
        for invalid in [
            "0",
            "1.5",
            "115792089237316195423570985008687907853269984665640564039457584007913129639936",
        ] {
            payment.payload["authorization"]["value"] = json!(invalid);
            assert!(reconciliation_details(&payment, &req).is_none());
        }
        payment.payload["authorization"]["value"] = json!("1000");
        payment.payload["authorization"]["to"] = json!(payer);
        assert!(reconciliation_details(&payment, &req).is_none());
        payment.payload["authorization"]["to"] = json!(req.pay_to);
        payment.payload["authorization"]["nonce"] = json!("0xabc");
        assert!(reconciliation_details(&payment, &req).is_none());
    }

    #[test]
    fn a_transaction_hash_must_be_a_full_32_byte_hex_id() {
        assert!(is_transaction_hash(
            "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
        ));
        assert!(is_transaction_hash(
            "0xDEADBEEFdeadbeefDEADBEEFdeadbeefDEADBEEFdeadbeefDEADBEEFdeadbeef"
        ));
        assert!(is_transaction_hash(
            "  0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef  "
        ));
        // What a facilitator actually sends when it cannot name a transaction.
        for rejected in [
            "settled",
            "pending",
            "0x",
            "0xdeadbeef",
            "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
            "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeeg",
            "0Xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
        ] {
            assert!(!is_transaction_hash(rejected), "accepted {rejected:?}");
        }
    }

    #[test]
    fn atomic_amount_preserves_uint256_and_falls_back_without_a_sentinel() {
        let mut req = requirements();
        let advertised = req.amount.clone();
        let network = req.network.clone();
        let settle = |amount: Option<&str>| SettleResponse {
            success: true,
            error_reason: None,
            error_message: None,
            payer: None,
            transaction: "0xdead".into(),
            network: network.clone(),
            amount: amount.map(str::to_owned),
        };
        let max = "115792089237316195423570985008687907853269984665640564039457584007913129639935";
        let overflow =
            "115792089237316195423570985008687907853269984665640564039457584007913129639936";
        assert_eq!(
            atomic_amount(&req, &settle(Some("20000000000000000000"))).as_deref(),
            Some("20000000000000000000")
        );
        assert_eq!(
            atomic_amount(&req, &settle(Some(max))).as_deref(),
            Some(max)
        );
        assert_eq!(
            atomic_amount(&req, &settle(Some(overflow))).as_deref(),
            Some(advertised.as_str())
        );
        assert_eq!(
            atomic_amount(&req, &settle(Some(" 00042 "))).as_deref(),
            Some("42")
        );
        req.amount = overflow.to_owned();
        assert_eq!(atomic_amount(&req, &settle(None)), None);
    }

    #[test]
    fn settle_network_is_trimmed_before_it_becomes_a_ledger_identity() {
        use crate::settlement_ledger::SettlementLedger;
        use std::sync::Arc;

        let ledger = Arc::new(SettlementLedger::new(100));
        let guard = crate::expiration::ExpirationGuardConfig::new(5, 5);
        let cfg = Arc::new(
            PaymentConfig::new(
                PAY_TO,
                KITE_TESTNET,
                "0.001",
                "Unit test service",
                dead_facilitator(),
            )
            .with_expiration_guard(guard)
            .with_settlement_ledger(Arc::clone(&ledger)),
        );
        let req = requirements();
        let clean_network = req.network.clone();
        let settle = SettleResponse {
            success: false,
            error_reason: Some("boom".to_owned()),
            error_message: None,
            payer: None,
            transaction: "0xdead".to_owned(),
            // A facilitator echoing the network with stray whitespace. The
            // emptiness check trims, so the value is clearly intended to be
            // whitespace-tolerant — but the raw value is what gets stored as
            // half of the ledger's identity key.
            network: format!("  {clean_network}  "),
            amount: None,
        };
        // The local journal also takes the decoded payload so it can
        // attach on-chain reconciliation details when a settlement comes back
        // without a transaction hash. This case has a hash, so the payload is
        // only a required argument.
        let payload = PaymentPayload {
            x402_version: 2,
            resource: None,
            accepted: req.clone(),
            payload: serde_json::Value::Null,
            extensions: None,
        };
        let record = settlement_record(&req, Some("0xabc"), &settle);
        record_local_settlement(
            cfg.settlement_ledger.as_deref().unwrap(),
            &payload,
            &req,
            record,
        );

        assert!(
            ledger.get_by_network_tx(&clean_network, "0xdead").is_some(),
            "a settle network with surrounding whitespace must be stored trimmed, \
             otherwise the same network produces two different ledger identities"
        );
    }

    #[test]
    fn settle_payer_is_trimmed_before_it_becomes_a_ledger_key() {
        use crate::settlement_ledger::SettlementLedger;

        let ledger = SettlementLedger::new(100);
        let req = requirements();
        let settle = SettleResponse {
            success: false,
            error_reason: Some("boom".to_owned()),
            error_message: None,
            payer: Some("  0xABC  ".to_owned()),
            transaction: "0xdead".to_owned(),
            network: req.network.clone(),
            amount: None,
        };
        let payload = PaymentPayload {
            x402_version: 2,
            resource: None,
            accepted: req.clone(),
            payload: serde_json::Value::Null,
            extensions: None,
        };
        let record = settlement_record(&req, Some("0xabc"), &settle);
        record_local_settlement(&ledger, &payload, &req, record);

        // payer_key() only lowercases; it does not trim. Looking up the clean
        // address must still find the record.
        assert_eq!(
            ledger.find_by_payer("0xabc").len(),
            1,
            "a settle payer with surrounding whitespace must be stored trimmed, \
             otherwise find_by_payer with the clean address misses the record"
        );
    }

    #[test]
    fn settle_transaction_is_stored_trimmed_so_the_journal_can_name_it() {
        use crate::settlement_ledger::SettlementLedger;

        const HASH: &str = "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
        let ledger = SettlementLedger::new(100);
        let req = requirements();
        let settle = SettleResponse {
            success: true,
            error_reason: None,
            error_message: None,
            payer: Some("0xabc".to_owned()),
            // A padded hash that is_transaction_hash() already accepts.
            transaction: format!("  {HASH}  "),
            network: req.network.clone(),
            amount: Some(req.amount.clone()),
        };
        let payload = PaymentPayload {
            x402_version: 2,
            resource: None,
            accepted: req.clone(),
            payload: serde_json::Value::Null,
            extensions: None,
        };
        let record = settlement_record(&req, Some("0xabc"), &settle);
        // The durable journal names the transaction with normalized_hex(), which
        // does not trim: storing the padded value journals NULL and the receipt
        // can never be matched to its chain transaction.
        assert_eq!(record.tx_hash, HASH);
        record_local_settlement(&ledger, &payload, &req, record);
        assert!(
            ledger.get_by_network_tx(&req.network, HASH).is_some(),
            "the trimmed hash must be the one the ledger can look up"
        );
    }

    #[test]
    fn a_padded_receipt_network_still_names_the_settlement() {
        const HASH: &str = "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
        let req = requirements();
        let settle = SettleResponse {
            success: true,
            error_reason: None,
            error_message: None,
            payer: Some("0xabc".to_owned()),
            transaction: HASH.to_owned(),
            network: format!("  {}  ", req.network),
            amount: Some(req.amount.clone()),
        };
        // The event always reports the selected option's network, but its
        // `tx_hash` was gated on a raw string equality: the same network with
        // stray whitespace dropped the hash, so the webhook described a settled
        // payment with no transaction to look up.
        let event = settlement_event(&settle, &req, None);
        assert_eq!(event.network.as_deref(), Some(req.network.as_str()));
        assert_eq!(event.tx_hash.as_deref(), Some(HASH));

        // A receipt for a *different* network still carries no hash: the guard
        // exists so a receipt that speaks about another chain cannot name this
        // payment's transaction.
        let foreign = SettleResponse {
            network: "eip155:8453".to_owned(),
            ..settle
        };
        assert_eq!(settlement_event(&foreign, &req, None).tx_hash, None);
    }

    #[test]
    fn the_event_names_the_payer_and_the_hash_the_journal_names() {
        const HASH: &str = "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
        let req = requirements();
        let padded = SettleResponse {
            success: true,
            error_reason: None,
            error_message: None,
            payer: Some("  0xABC  ".to_owned()),
            transaction: format!("  {HASH}  "),
            network: req.network.clone(),
            amount: Some(req.amount.clone()),
        };
        // `settlement_record` stores this same receipt trimmed — its test
        // (`settle_payer_is_trimmed_before_it_becomes_a_ledger_key`) pins that
        // the padded address is the address a lookup uses. The event is the
        // other reader of that receipt, and it used to carry the padding into
        // every webhook payload.
        let event = settlement_event(&padded, &req, None);
        assert_eq!(event.payer.as_deref(), Some("0xABC"));
        assert_eq!(event.tx_hash.as_deref(), Some(HASH));

        // A payer that only the verify step knows is the same field, so it gets
        // the same spelling.
        let without_payer = SettleResponse {
            payer: None,
            ..padded
        };
        assert_eq!(
            settlement_event(&without_payer, &req, Some(" 0xabc ".to_owned()))
                .payer
                .as_deref(),
            Some("0xabc")
        );

        // Whitespace is not a payer. The journal stores an empty string here
        // (its filter trims, then `unwrap_or_default`); an event that says
        // "  " hands a consumer a field it will try to parse as an address.
        let blank = SettleResponse {
            payer: Some("   ".to_owned()),
            ..without_payer
        };
        assert_eq!(settlement_event(&blank, &req, None).payer, None);
        assert_eq!(
            settlement_event(&blank, &req, Some("  ".to_owned())).payer,
            None
        );
    }

    // ---- response builders -------------------------------------------------

    fn requirements() -> PaymentRequirements {
        config(KITE_TESTNET, "0.001").requirements().unwrap()
    }

    #[tokio::test]
    async fn payment_required_response_has_status_headers_and_empty_body() {
        let resp = payment_required_response(
            std::slice::from_ref(&requirements()),
            ResourceInfo {
                url: "/v1/x".into(),
                description: Some("desc".into()),
                mime_type: Some("application/json".into()),
            },
            None,
        );
        assert_eq!(resp.status(), StatusCode::PAYMENT_REQUIRED);
        assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(resp.headers()[header::CONTENT_TYPE], "application/json");
        assert!(resp.headers().get("PAYMENT-RESPONSE").is_none());

        let challenge = decode_header(&resp, "PAYMENT-REQUIRED");
        assert_eq!(challenge["x402Version"], 2);
        assert!(challenge.get("error").is_none());
        assert_eq!(challenge["resource"]["url"], "/v1/x");
        assert_eq!(challenge["resource"]["description"], "desc");
        assert_eq!(challenge["resource"]["mimeType"], "application/json");
        assert_eq!(challenge["accepts"][0]["payTo"], PAY_TO);

        assert_eq!(
            &to_bytes(resp.into_body(), usize::MAX).await.unwrap()[..],
            b"{}"
        );
    }

    #[test]
    fn payment_required_response_includes_the_error_when_given() {
        let resp = payment_required_response(
            std::slice::from_ref(&requirements()),
            ResourceInfo {
                url: "/v1/x".into(),
                description: Some("d".into()),
                mime_type: Some("application/json".into()),
            },
            Some("because".into()),
        );
        assert_eq!(decode_header(&resp, "PAYMENT-REQUIRED")["error"], "because");
        let event = resp.extensions().get::<PaymentEvent>().unwrap();
        assert_eq!(event.event_type, WebhookEventType::PaymentFailed);
        assert!(event.payer.is_none());
    }

    #[test]
    fn payment_required_response_survives_unusual_text() {
        // base64 output is always a valid header value, whatever the inputs.
        let resp = payment_required_response(
            std::slice::from_ref(&requirements()),
            ResourceInfo {
                url: "/v1/ünï?q=\n\t\"x\"".into(),
                description: Some("line1\nline2 — \u{1F4B8}".into()),
                mime_type: Some("application/json".into()),
            },
            Some("err\r\nInjected: header".into()),
        );
        assert_eq!(resp.status(), StatusCode::PAYMENT_REQUIRED);
        assert!(resp.headers().get("Injected").is_none());
        assert_eq!(
            decode_header(&resp, "PAYMENT-REQUIRED")["error"],
            "err\r\nInjected: header"
        );
    }

    #[tokio::test]
    async fn settlement_failure_response_shape() {
        let settle = SettleResponse {
            success: false,
            error_reason: Some("reverted".into()),
            error_message: None,
            payer: Some("0xp".into()),
            transaction: String::new(),
            network: "eip155:2368".into(),
            amount: None,
        };
        let resp = settlement_failure_response(&settle);

        assert_eq!(resp.status(), StatusCode::PAYMENT_REQUIRED);
        assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
        assert!(resp.headers().get("PAYMENT-REQUIRED").is_none());
        let receipt = decode_header(&resp, "PAYMENT-RESPONSE");
        assert_eq!(receipt["success"], false);
        assert_eq!(receipt["errorReason"], "reverted");
        assert_eq!(receipt["payer"], "0xp");
        assert_eq!(
            &to_bytes(resp.into_body(), usize::MAX).await.unwrap()[..],
            b"{}"
        );
    }

    // ---- branches that return before /verify --------------------------------

    #[tokio::test]
    async fn missing_header_returns_a_plain_challenge_without_reaching_the_inner_service() {
        let (svc, reached) = gate(config(KITE_TESTNET, "0.001"));
        let resp = svc.oneshot(request("/anything", &[])).await.unwrap();

        assert_eq!(resp.status(), StatusCode::PAYMENT_REQUIRED);
        assert!(decode_header(&resp, "PAYMENT-REQUIRED")
            .get("error")
            .is_none());
        assert_eq!(reached.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn resource_url_falls_back_to_the_request_uri_without_original_uri() {
        let (svc, _) = gate(config(KITE_TESTNET, "0.001"));
        let resp = svc.oneshot(request("/some/path?x=1", &[])).await.unwrap();
        assert_eq!(
            decode_header(&resp, "PAYMENT-REQUIRED")["resource"]["url"],
            "/some/path?x=1"
        );
    }

    #[tokio::test]
    async fn resource_url_prefers_the_original_uri_extension() {
        let (svc, _) = gate(config(KITE_TESTNET, "0.001"));
        let mut req = request("/stripped", &[]);
        req.extensions_mut()
            .insert(OriginalUri("/v1/stripped?a=b".parse().unwrap()));
        let resp = svc.oneshot(req).await.unwrap();
        assert_eq!(
            decode_header(&resp, "PAYMENT-REQUIRED")["resource"]["url"],
            "/v1/stripped?a=b"
        );
    }

    #[tokio::test]
    async fn resource_url_is_absolute_when_the_request_has_a_host() {
        let (svc, _) = gate(config(KITE_TESTNET, "0.001"));
        let mut req = request(
            "/v1/forecast?latitude=52.52",
            &[("host", "pay.example:8402")],
        );
        req.headers_mut()
            .insert("x-forwarded-proto", HeaderValue::from_static("https, http"));
        req.extensions_mut()
            .insert(OriginalUri("/v1/forecast?latitude=52.52".parse().unwrap()));
        let resp = svc.oneshot(req).await.unwrap();
        assert_eq!(
            decode_header(&resp, "PAYMENT-REQUIRED")["resource"]["url"],
            "https://pay.example:8402/v1/forecast?latitude=52.52"
        );
    }

    #[tokio::test]
    async fn resource_url_ignores_a_host_that_could_rewrite_the_url() {
        for host in [
            "evil.example/other",
            "evil.example?x=1",
            "evil.example#frag",
        ] {
            let (svc, _) = gate(config(KITE_TESTNET, "0.001"));
            let resp = svc
                .oneshot(request("/v1/x", &[("host", host)]))
                .await
                .unwrap();
            assert_eq!(
                decode_header(&resp, "PAYMENT-REQUIRED")["resource"]["url"],
                "/v1/x",
                "host {host} must not change the URL structure"
            );
        }
    }

    #[tokio::test]
    async fn undecodable_header_is_rejected_as_an_invalid_signature() {
        for name in ["PAYMENT-SIGNATURE", "X-PAYMENT"] {
            let (svc, reached) = gate(config(KITE_TESTNET, "0.001"));
            let resp = svc
                .oneshot(request("/x", &[(name, "%%%not-base64%%%")]))
                .await
                .unwrap();

            assert_eq!(resp.status(), StatusCode::PAYMENT_REQUIRED, "{name}");
            assert_eq!(
                decode_header(&resp, "PAYMENT-REQUIRED")["error"],
                "Invalid payment signature",
                "{name}"
            );
            assert_eq!(reached.load(Ordering::SeqCst), 0);
        }
    }

    #[tokio::test]
    async fn requirement_mismatch_is_rejected_before_the_facilitator_is_contacted() {
        // If the gate had called the (dead) facilitator the error would say
        // "facilitator verify unavailable" instead.
        let cfg = config(KITE_TESTNET, "0.001");
        let mut wrong = cfg.requirements().unwrap();
        wrong.amount = "1".into();
        let (svc, reached) = gate(cfg);

        let resp = svc
            .oneshot(request(
                "/x",
                &[("PAYMENT-SIGNATURE", &payload_header(&wrong))],
            ))
            .await
            .unwrap();

        assert_eq!(
            decode_header(&resp, "PAYMENT-REQUIRED")["error"],
            "No matching payment requirements"
        );
        assert_eq!(reached.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn matching_payment_with_dead_facilitator_is_402_unavailable_and_never_runs_the_handler()
    {
        let cfg = config(KITE_TESTNET, "0.001");
        let good = cfg.requirements().unwrap();
        let (svc, reached) = gate(cfg);

        let resp = svc
            .oneshot(request(
                "/x",
                &[("PAYMENT-SIGNATURE", &payload_header(&good))],
            ))
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::PAYMENT_REQUIRED);
        let err = decode_header(&resp, "PAYMENT-REQUIRED")["error"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(err.starts_with("facilitator verify unavailable: "), "{err}");
        assert_eq!(reached.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn invalid_server_price_is_a_500_json_error_even_when_a_payment_is_attached() {
        let (svc, reached) = gate(config(KITE_TESTNET, "not-a-price"));
        let resp = svc
            .oneshot(request("/x", &[("PAYMENT-SIGNATURE", "whatever")]))
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(resp.headers().get("PAYMENT-REQUIRED").is_none());
        let body: Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert!(body["error"]
            .as_str()
            .unwrap()
            .contains("invalid PRICE_USD"));
        assert_eq!(reached.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn header_names_are_case_insensitive() {
        let cfg = config(KITE_TESTNET, "0.001");
        let mut wrong = cfg.requirements().unwrap();
        wrong.pay_to = "0xsomeoneelse".into();
        let (svc, _) = gate(cfg);
        let resp = svc
            .oneshot(request(
                "/x",
                &[("payment-signature", &payload_header(&wrong))],
            ))
            .await
            .unwrap();
        // Read as a payment (and rejected for its content), not ignored as absent.
        assert_eq!(
            decode_header(&resp, "PAYMENT-REQUIRED")["error"],
            "No matching payment requirements"
        );
    }

    #[tokio::test]
    async fn expired_authorization_is_rejected_before_facilitator_call() {
        let guard = crate::expiration::ExpirationGuardConfig::new(5, 5);
        let cfg = Arc::new(
            PaymentConfig::new(
                PAY_TO,
                KITE_TESTNET,
                "0.001",
                "Unit test service",
                dead_facilitator(),
            )
            .with_expiration_guard(guard),
        );
        let reqs = cfg.requirements().unwrap();
        let payload = PaymentPayload {
            x402_version: 2,
            resource: None,
            accepted: reqs,
            payload: json!({
                "authorization": {
                    "validAfter": "0",
                    "validBefore": "1000",
                }
            }),
            extensions: None,
        };
        let encoded = STANDARD.encode(serde_json::to_vec(&payload).unwrap());

        let (svc, reached) = gate(cfg);
        let resp = svc
            .oneshot(request("/v1/data", &[("PAYMENT-SIGNATURE", &encoded)]))
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::PAYMENT_REQUIRED);
        assert_eq!(reached.load(Ordering::SeqCst), 0);
        let header = decode_header(&resp, "PAYMENT-REQUIRED");
        assert!(header["error"].as_str().unwrap().contains("expired"));
    }

    /// Builds a gate whose payload carries `authorization` but an unusable
    /// validity window, and returns the status, the challenge body and how
    /// often the inner service was reached.
    async fn gate_response_for_authorization(authorization: Value) -> (StatusCode, Value, usize) {
        let guard = crate::expiration::ExpirationGuardConfig::new(5, 5);
        let cfg = Arc::new(
            PaymentConfig::new(
                PAY_TO,
                KITE_TESTNET,
                "0.001",
                "Unit test service",
                dead_facilitator(),
            )
            .with_expiration_guard(guard),
        );
        let reqs = cfg.requirements().unwrap();
        let payload = PaymentPayload {
            x402_version: 2,
            resource: None,
            accepted: reqs,
            payload: json!({ "authorization": authorization }),
            extensions: None,
        };
        let encoded = STANDARD.encode(serde_json::to_vec(&payload).unwrap());

        let (svc, reached) = gate(cfg);
        let resp = svc
            .oneshot(request("/v1/data", &[("PAYMENT-SIGNATURE", &encoded)]))
            .await
            .unwrap();
        let status = resp.status();
        let header = decode_header(&resp, "PAYMENT-REQUIRED");
        (status, header, reached.load(Ordering::SeqCst))
    }

    #[tokio::test]
    async fn authorization_without_validity_window_is_rejected() {
        let (status, header, reached) = gate_response_for_authorization(json!({})).await;

        assert_eq!(status, StatusCode::PAYMENT_REQUIRED);
        assert_eq!(reached, 0, "the guard must reject before the inner service");
        assert!(
            header["error"]
                .as_str()
                .unwrap()
                .contains("missing a valid time window"),
            "expected an explicit time-window rejection, got {header}"
        );
    }

    #[tokio::test]
    async fn authorization_with_malformed_validity_window_is_rejected() {
        let (status, header, reached) =
            gate_response_for_authorization(json!({ "validAfter": "soon", "validBefore": -1 }))
                .await;

        assert_eq!(status, StatusCode::PAYMENT_REQUIRED);
        assert_eq!(reached, 0);
        assert!(header["error"]
            .as_str()
            .unwrap()
            .contains("missing a valid time window"));
    }

    /// Positive control: the fail-closed branch must not reject payloads that
    /// do carry a checkable window. With a dead facilitator the next failure
    /// is the verify call, not the guard.
    #[tokio::test]
    async fn authorization_with_a_usable_window_still_reaches_verification() {
        let guard = crate::expiration::ExpirationGuardConfig::new(5, 5);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let cfg = Arc::new(
            PaymentConfig::new(
                PAY_TO,
                KITE_TESTNET,
                "0.001",
                "Unit test service",
                dead_facilitator(),
            )
            .with_expiration_guard(guard),
        );
        let reqs = cfg.requirements().unwrap();
        let payload = PaymentPayload {
            x402_version: 2,
            resource: None,
            accepted: reqs,
            payload: json!({
                "authorization": {
                    "validAfter": (now - 10).to_string(),
                    "validBefore": (now + 600).to_string(),
                }
            }),
            extensions: None,
        };
        let encoded = STANDARD.encode(serde_json::to_vec(&payload).unwrap());

        let (svc, reached) = gate(cfg);
        let resp = svc
            .oneshot(request("/v1/data", &[("PAYMENT-SIGNATURE", &encoded)]))
            .await
            .unwrap();

        let header = decode_header(&resp, "PAYMENT-REQUIRED");
        assert!(
            header["error"]
                .as_str()
                .unwrap()
                .contains("facilitator verify unavailable"),
            "a usable window must pass the guard, got {header}"
        );
        assert_eq!(reached.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn middleware_records_metrics_on_unauthenticated_request() {
        let metrics = Arc::new(crate::metrics::PaymentMetrics::new());
        let cfg = Arc::new(
            PaymentConfig::new(
                PAY_TO,
                KITE_TESTNET,
                "0.001",
                "Unit test service",
                dead_facilitator(),
            )
            .with_metrics(metrics.clone()),
        );

        let (svc, _) = gate(cfg);
        let resp = svc.oneshot(request("/v1/data", &[])).await.unwrap();
        assert_eq!(resp.status(), StatusCode::PAYMENT_REQUIRED);

        let snap = metrics.snapshot();
        assert_eq!(snap.requests_total, 1);
        assert_eq!(snap.challenges_total, 1);
        assert_eq!(snap.verifications_success, 0);
        assert_eq!(snap.settlements_success, 0);
    }

    #[tokio::test]
    async fn failed_verification_does_not_poison_the_authorization() {
        let guard = Arc::new(crate::nonce_guard::PaymentNonceReplayGuard::new(100, 60));
        let cfg = Arc::new(
            PaymentConfig::new(
                PAY_TO,
                KITE_TESTNET,
                "0.001",
                "Unit test service",
                dead_facilitator(),
            )
            .with_nonce_guard(guard),
        );
        let reqs = cfg.requirements().unwrap();
        let payload = PaymentPayload {
            x402_version: 2,
            resource: None,
            accepted: reqs,
            payload: json!({
                "authorization": {
                    "nonce": "0xreplayed_nonce_123"
                }
            }),
            extensions: None,
        };
        let encoded = STANDARD.encode(serde_json::to_vec(&payload).unwrap());

        let (svc, reached) = gate(cfg);

        // A verification failure must not consume the authorization.
        let resp1 = svc
            .clone()
            .oneshot(request("/v1/data", &[("PAYMENT-SIGNATURE", &encoded)]))
            .await
            .unwrap();
        assert_eq!(resp1.status(), StatusCode::PAYMENT_REQUIRED);
        let header1 = decode_header(&resp1, "PAYMENT-REQUIRED");
        assert!(!header1["error"]
            .as_str()
            .unwrap()
            .contains("already been used"));

        // The same authorization reaches verification again.
        let resp2 = svc
            .oneshot(request("/v1/data", &[("PAYMENT-SIGNATURE", &encoded)]))
            .await
            .unwrap();
        assert_eq!(resp2.status(), StatusCode::PAYMENT_REQUIRED);
        assert_eq!(reached.load(Ordering::SeqCst), 0);
        let header2 = decode_header(&resp2, "PAYMENT-REQUIRED");
        assert!(header2["error"]
            .as_str()
            .unwrap()
            .contains("facilitator verify unavailable"));
    }

    // ---- multi-option gate ------------------------------------------------

    fn multi_gate(options: Vec<crate::payment_options::PaymentOption>) -> Svc {
        let cfg = Arc::new(MultiPaymentConfig::new(
            PAY_TO,
            options,
            "Multi test service",
            dead_facilitator(),
        ));
        ServiceBuilder::new()
            .layer(from_fn_with_state(cfg, x402_payment_multi))
            .service(service_fn(|_req: Request| async {
                Ok::<_, Infallible>((StatusCode::OK, "inner").into_response())
            }))
            .boxed_clone()
    }

    #[tokio::test]
    async fn multi_option_challenge_advertises_every_option() {
        let svc = multi_gate(vec![
            crate::payment_options::PaymentOption::new(KITE_TESTNET, "0.001"),
            crate::payment_options::PaymentOption::new(KITE_MAINNET, "$1.50"),
        ]);

        let resp = svc.oneshot(request("/v1/data", &[])).await.unwrap();
        assert_eq!(resp.status(), StatusCode::PAYMENT_REQUIRED);
        let challenge = decode_header(&resp, "PAYMENT-REQUIRED");
        let accepts = challenge["accepts"].as_array().unwrap();
        assert_eq!(accepts.len(), 2, "challenge must advertise both options");
        assert_eq!(accepts[0]["network"], KITE_TESTNET.network);
        assert_eq!(accepts[1]["network"], KITE_MAINNET.network);
    }

    #[tokio::test]
    async fn multi_option_accepts_a_client_choice_that_matches_one_option() {
        // The chosen option is the second one. A dead facilitator means verify
        // fails, but critically the gate must NOT answer "No matching payment
        // requirements" — proving the match against option #2 succeeded and
        // the request reached the facilitator stage.
        let options = vec![
            crate::payment_options::PaymentOption::new(KITE_TESTNET, "0.001"),
            crate::payment_options::PaymentOption::new(KITE_MAINNET, "$1.50"),
        ];
        let all = crate::payment_options::requirements_all(&options, PAY_TO).unwrap();
        let chosen = payload_header(&all[1]);

        let svc = multi_gate(options);
        let resp = svc
            .oneshot(request("/v1/data", &[("PAYMENT-SIGNATURE", &chosen)]))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::PAYMENT_REQUIRED);
        let challenge = decode_header(&resp, "PAYMENT-REQUIRED");
        let error = challenge["error"].as_str().unwrap();
        assert!(
            error.contains("facilitator verify unavailable"),
            "expected verify stage reached, got: {error}"
        );
        assert!(!error.contains("No matching payment requirements"));
    }

    #[tokio::test]
    async fn multi_option_accepts_a_choice_that_differs_only_in_address_case() {
        // A client that echoes the addresses back with a different case (EIP-55
        // checksummed asset, lowercased `pay_to`) is naming the same accounts.
        // The option match must survive the round trip through the client: a
        // string comparison here would reject the choice and answer "No
        // matching payment requirements" even though the payment is addressed
        // to exactly this service.
        let options = vec![
            crate::payment_options::PaymentOption::new(KITE_TESTNET, "0.001"),
            crate::payment_options::PaymentOption::new(KITE_MAINNET, "$1.50"),
        ];
        let all = crate::payment_options::requirements_all(&options, PAY_TO).unwrap();
        let mut echoed = all[0].clone();
        echoed.asset = format!("0x{}", echoed.asset.trim_start_matches("0x").to_uppercase());
        echoed.pay_to = echoed.pay_to.to_lowercase();
        assert_ne!(
            echoed.asset, all[0].asset,
            "test must change the asset case"
        );
        assert_ne!(
            echoed.pay_to, all[0].pay_to,
            "test must change the pay_to case"
        );
        let chosen = payload_header(&echoed);

        let svc = multi_gate(options);
        let resp = svc
            .oneshot(request("/v1/data", &[("PAYMENT-SIGNATURE", &chosen)]))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::PAYMENT_REQUIRED);
        let challenge = decode_header(&resp, "PAYMENT-REQUIRED");
        let error = challenge["error"].as_str().unwrap();
        assert!(
            error.contains("facilitator verify unavailable"),
            "expected verify stage reached, got: {error}"
        );
        assert!(!error.contains("No matching payment requirements"));
    }

    #[tokio::test]
    async fn multi_option_rejects_a_choice_matching_no_option() {
        let options = vec![
            crate::payment_options::PaymentOption::new(KITE_TESTNET, "0.001"),
            crate::payment_options::PaymentOption::new(KITE_MAINNET, "$1.50"),
        ];
        let all = crate::payment_options::requirements_all(&options, PAY_TO).unwrap();
        let mut foreign = all[0].clone();
        foreign.network = "eip155:1".to_owned();
        let chosen = payload_header(&foreign);

        let svc = multi_gate(options);
        let resp = svc
            .oneshot(request("/v1/data", &[("PAYMENT-SIGNATURE", &chosen)]))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::PAYMENT_REQUIRED);
        let challenge = decode_header(&resp, "PAYMENT-REQUIRED");
        assert_eq!(challenge["error"], "No matching payment requirements");
    }
}
