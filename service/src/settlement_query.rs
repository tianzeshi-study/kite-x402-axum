use std::{net::SocketAddrV4, sync::Arc};

use axum::{
    extract::{Path, Query, Request, State},
    http::{header, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use kite_x402_axum::{SettlementLedger, SettlementReconciliation, SettlementRecord};

use crate::durable_settlement::{Attempt, DurableStore, QuerySummary, StatusCounts};
use serde::{Deserialize, Serialize};

pub(crate) fn configured_port(main_port: u16) -> Result<Option<u16>, String> {
    // `.ok()` would turn a present non-Unicode value into `None`, silently
    // leaving the settlement query listener off.
    let raw = match std::env::var("SETTLEMENT_QUERY_PORT") {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err("SETTLEMENT_QUERY_PORT must be valid Unicode".to_owned());
        }
    };
    parse_port(raw.as_deref(), main_port)
}

/// Read `SETTLEMENT_QUERY_PORT` against the gate's port.
///
/// The gate binds `0.0.0.0:PORT`, which already covers loopback, so a query
/// listener asking for the same number can never bind — whichever platform,
/// one of the two listeners owns the port and the other exits. That is a
/// configuration mistake, not a runtime condition, so it is rejected here with
/// a message naming both variables instead of surfacing later as a socket error
/// from the second `bind`.
fn parse_port(raw: Option<&str>, main_port: u16) -> Result<Option<u16>, String> {
    const INVALID: &str = "SETTLEMENT_QUERY_PORT must be an integer between 1 and 65535";
    let Some(value) = raw else {
        return Ok(None);
    };
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    let port = value.parse::<u16>().map_err(|_| INVALID.to_owned())?;
    if port == 0 {
        return Err(INVALID.to_owned());
    }
    if port == main_port {
        return Err(format!(
            "SETTLEMENT_QUERY_PORT must differ from PORT ({main_port}): the gate already binds \
             0.0.0.0:{main_port}, so a query listener on 127.0.0.1:{main_port} could never bind"
        ));
    }
    Ok(Some(port))
}

#[derive(Clone)]
pub(crate) enum Source {
    Local(Arc<SettlementLedger>),
    Durable(Arc<DurableStore>),
}

pub(crate) fn router(source: Source, addr: SocketAddrV4) -> Router {
    Router::new()
        .route("/settlements", get(recent))
        .route("/settlements/summary", get(summary))
        .route("/settlements/id/{id}", get(by_id))
        .route("/settlements/{network}/{transaction}", get(by_transaction))
        .with_state(source)
        .layer(middleware::from_fn_with_state(addr.to_string(), local_host))
}

async fn local_host(State(host): State<String>, request: Request, next: Next) -> Response {
    // 要求使用数字地址，防止浏览器通过 DNS 重绑定读取账本。
    let allowed = request.headers().get(header::HOST).is_some_and(|value| {
        value.as_bytes() == host.as_bytes()
            && request.headers().get_all(header::HOST).iter().count() == 1
    }) && request
        .uri()
        .authority()
        .is_none_or(|value| value.as_str() == host);
    let mut response = if allowed {
        next.run(request).await
    } else {
        StatusCode::FORBIDDEN.into_response()
    };
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[derive(Serialize)]
struct Entry {
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<i64>,
    network: String,
    asset: String,
    transaction: Option<String>,
    payer: String,
    pay_to: String,
    amount_atomic: Option<String>,
    timestamp_secs: u64,
    status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    reconciliation: Option<SettlementReconciliation>,
}

impl From<SettlementRecord> for Entry {
    fn from(record: SettlementRecord) -> Self {
        let transaction = record.tx_hash.trim();
        let status = local_status(&record).to_owned();
        Self {
            id: None,
            network: record.network,
            asset: record.asset,
            transaction: (!transaction.is_empty()).then(|| transaction.to_owned()),
            payer: record.payer,
            pay_to: record.pay_to,
            amount_atomic: record.amount,
            timestamp_secs: record.timestamp_secs,
            status,
            reconciliation: None,
        }
    }
}

fn local_status(record: &SettlementRecord) -> &'static str {
    if record.success {
        "reported_success"
    } else {
        "unconfirmed"
    }
}

impl From<Attempt> for Entry {
    fn from(attempt: Attempt) -> Self {
        let payment = attempt.payment;
        Self {
            id: Some(attempt.id),
            network: payment.network.clone(),
            asset: payment.asset.clone(),
            transaction: attempt.transaction,
            payer: payment.payer.clone(),
            pay_to: payment.pay_to.clone(),
            amount_atomic: Some(payment.amount_atomic.clone()),
            timestamp_secs: u64::try_from(attempt.timestamp_secs).unwrap_or_default(),
            reconciliation: (attempt.state == "settling").then_some(payment),
            status: attempt.state,
        }
    }
}

fn query_error(error: &sqlx::Error) -> StatusCode {
    tracing::error!(%error, "Settlement journal query failed");
    StatusCode::SERVICE_UNAVAILABLE
}

async fn summary(State(source): State<Source>) -> Result<Json<QuerySummary>, StatusCode> {
    match source {
        Source::Local(ledger) => {
            let totals = ledger.summary();
            Ok(Json(QuerySummary {
                status_counts: StatusCounts {
                    reported_success: totals.successful_count,
                    unconfirmed: totals.failed_count,
                    ..StatusCounts::default()
                },
                reported_success_volumes: totals.volumes.clone(),
                confirmed_volumes: Vec::new(),
                totals,
            }))
        }
        Source::Durable(store) => store
            .summary()
            .await
            .map(Json)
            .map_err(|error| query_error(&error)),
    }
}

#[derive(Deserialize)]
struct RecentQuery {
    limit: Option<usize>,
    status: Option<String>,
    since: Option<u64>,
    before: Option<u64>,
}

async fn recent(
    State(source): State<Source>,
    Query(query): Query<RecentQuery>,
) -> Result<Json<Vec<Entry>>, StatusCode> {
    // Bound timestamps to the final second of year 9999, within PostgreSQL's
    // supported range and exactly representable by to_timestamp's float input.
    const MAX_UNIX_SECONDS: u64 = 253_402_300_799;
    let limit = query.limit.unwrap_or(20);
    let status = query.status.as_deref();
    if !(1..=100).contains(&limit)
        || query.since.is_some_and(|since| since > MAX_UNIX_SECONDS)
        || query.before.is_some_and(|before| before > MAX_UNIX_SECONDS)
        || query
            .since
            .zip(query.before)
            .is_some_and(|(since, before)| since >= before)
        || status.is_some_and(|status| {
            !matches!(
                status,
                "executing"
                    | "settling"
                    | "reported_success"
                    | "confirmed"
                    | "upstream_failed"
                    | "canceled"
                    | "transfer_mismatch"
                    | "unconfirmed"
            )
        })
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let entries = match source {
        Source::Local(ledger) => ledger
            .recent_with_reconciliation_matching(limit, |record| {
                status.is_none_or(|status| status == local_status(record))
                    && query
                        .since
                        .is_none_or(|since| record.timestamp_secs >= since)
                    && query
                        .before
                        .is_none_or(|before| record.timestamp_secs < before)
            })
            .into_iter()
            .map(|(record, reconciliation)| Entry {
                reconciliation,
                ..Entry::from(record)
            })
            .collect(),
        Source::Durable(store) => store
            .recent(
                i64::try_from(limit).expect("validated limit"),
                status,
                query
                    .since
                    .map(|value| i64::try_from(value).expect("validated since")),
                query
                    .before
                    .map(|value| i64::try_from(value).expect("validated before")),
            )
            .await
            .map_err(|error| query_error(&error))?
            .into_iter()
            .map(Entry::from)
            .collect(),
    };
    Ok(Json(entries))
}

async fn by_id(
    State(source): State<Source>,
    Path(id): Path<i64>,
) -> Result<Json<Entry>, StatusCode> {
    if id <= 0 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let Source::Durable(store) = source else {
        return Err(StatusCode::NOT_FOUND);
    };
    store
        .by_id(id)
        .await
        .map_err(|error| query_error(&error))?
        .map(|attempt| Json(Entry::from(attempt)))
        .ok_or(StatusCode::NOT_FOUND)
}

async fn by_transaction(
    State(source): State<Source>,
    Path((network, transaction)): Path<(String, String)>,
) -> Result<Json<Entry>, StatusCode> {
    let network_valid = network.strip_prefix("eip155:").is_some_and(|chain_id| {
        (1..=32).contains(&chain_id.len()) && chain_id.bytes().all(|b| b.is_ascii_digit())
    });
    let transaction_valid = transaction
        .strip_prefix("0x")
        .or_else(|| transaction.strip_prefix("0X"))
        .is_some_and(|hash| hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()));
    if !network_valid || !transaction_valid {
        return Err(StatusCode::BAD_REQUEST);
    }
    let entry = match source {
        Source::Local(ledger) => ledger
            .get_by_network_tx(&network, &transaction)
            .map(Entry::from),
        Source::Durable(store) => store
            .by_transaction(&network, &transaction)
            .await
            .map_err(|error| query_error(&error))?
            .map(Entry::from),
    };
    entry.map(Json).ok_or(StatusCode::NOT_FOUND)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_preserves_amounts_above_u64_max() {
        let entry = Entry::from(SettlementRecord {
            tx_hash: "0xabc".into(),
            payer: "0xp".into(),
            pay_to: "0xq".into(),
            amount: Some("20000000000000000000".into()),
            asset: "0xtest".into(),
            network: "eip155:2368".into(),
            timestamp_secs: 1,
            success: true,
            error_reason: None,
        });
        assert_eq!(entry.amount_atomic.as_deref(), Some("20000000000000000000"));
    }

    #[test]
    fn the_query_port_is_off_by_default_and_rejects_anything_unusable() {
        assert_eq!(parse_port(None, 8402), Ok(None));
        assert_eq!(parse_port(Some(""), 8402), Ok(None));
        assert_eq!(parse_port(Some("   "), 8402), Ok(None));
        assert_eq!(parse_port(Some(" 8500 "), 8402), Ok(Some(8500)));
        for rejected in ["0", "65536", "-1", "http", "8402.0"] {
            let error = parse_port(Some(rejected), 8402)
                .expect_err("port settings other than 1..=65535 must be refused");
            assert!(error.contains("between 1 and 65535"), "{rejected}: {error}");
        }
    }

    #[test]
    fn the_query_port_must_not_reuse_the_gate_port() {
        let error = parse_port(Some("8402"), 8402)
            .expect_err("the gate port and the query port cannot be the same");
        assert!(error.contains("must differ from PORT (8402)"), "{error}");
        // The message names both binds so an operator can see why, not just
        // that something went wrong.
        assert!(error.contains("0.0.0.0:8402"), "{error}");
        assert!(error.contains("127.0.0.1:8402"), "{error}");
        // A different port is still accepted, including the gate's port number
        // used by a deployment that moved the gate elsewhere.
        assert_eq!(parse_port(Some("8403"), 8402), Ok(Some(8403)));
    }

    #[tokio::test]
    async fn hostile_query_strings_are_answered_or_refused_never_crash() {
        use tower::ServiceExt as _;

        let addr: SocketAddrV4 = "127.0.0.1:9".parse().unwrap();
        let ledger = Arc::new(SettlementLedger::new(100));
        let app = router(Source::Local(ledger), addr);
        let mut rng = crate::test_util::Rng::new(0x9e47);
        let names = ["limit", "status", "since", "before", "x"];
        let values = [
            "",
            "0",
            "1",
            "100",
            "101",
            "-1",
            "1e3",
            "confirmed",
            "CONFIRMED",
            "253402300800",
            "18446744073709551616",
            "%00",
            "%FF",
        ];
        for _ in 0..2000 {
            let query: Vec<String> = (0..rng.below(5))
                .map(|_| {
                    let name = names[rng.index(names.len())];
                    format!("{name}={}", values[rng.index(values.len())])
                })
                .collect();
            let uri = format!("/settlements?{}", query.join("&"));
            let request = Request::builder()
                .uri(&uri)
                .header(header::HOST, "127.0.0.1:9")
                .body(axum::body::Body::empty())
                .unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            assert!(
                matches!(response.status(), StatusCode::OK | StatusCode::BAD_REQUEST),
                "{uri}: {}",
                response.status()
            );
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        }
    }
}
