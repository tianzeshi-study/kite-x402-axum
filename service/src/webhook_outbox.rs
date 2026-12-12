//! PostgreSQL-backed delivery of committed facilitator outcomes.

use std::{sync::Mutex, time::Duration};

use kite_x402_axum::{
    sign_payload,
    webhook::{
        PaymentEvent, WebhookConfig, WebhookMetricsSnapshot, DELIVERY_ID_HEADER, EVENT_ID_HEADER,
    },
    SIGNATURE_HEADER, TIMESTAMP_HEADER,
};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool};
use tokio::{sync::watch, task::JoinSet};

pub(crate) struct Outbox {
    pool: PgPool,
    config: WebhookConfig,
    target_keys: Vec<String>,
    metrics: Mutex<WebhookMetricsSnapshot>,
}

type Delivery = (i64, String, i32, i32, String, String);

impl Outbox {
    pub(crate) fn new(pool: PgPool, config: WebhookConfig) -> Self {
        // Destination URLs can contain credentials. Persist only fingerprints;
        // workers can send exclusively to destinations in their current config.
        let target_keys = config
            .target_urls
            .iter()
            .map(|url| format!("{:x}", Sha256::digest(url.as_bytes())))
            .collect();
        Self {
            pool,
            config,
            target_keys,
            metrics: Mutex::default(),
        }
    }

    pub(crate) async fn enqueue(
        &self,
        tx: &mut PgConnection,
        settlement_id: i64,
        event: &PaymentEvent,
        success: bool,
    ) -> Result<(), sqlx::Error> {
        let kind = if success {
            "payment_settled"
        } else {
            "payment_failed"
        };
        // Generate one event ID for all targets and store the exact body that
        // retries will sign. An already journaled outcome does not fan out again.
        sqlx::query(
            "WITH identity AS (SELECT gen_random_uuid() AS id), inserted AS (
                INSERT INTO kite_x402_webhook_event_v1 (settlement_id, event_id, payload)
                SELECT $1, id, jsonb_build_object(
                    'event_id', id, 'event_type', $2::text,
                    'timestamp_ms', FLOOR(EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::bigint,
                    'payer', $3::text, 'network', $4::text, 'amount_atomic', $5::text,
                    'tx_hash', $6::text, 'request_path', NULL
                )::text FROM identity
                ON CONFLICT (settlement_id) DO NOTHING RETURNING settlement_id
             )
             INSERT INTO kite_x402_webhook_delivery_v1 (settlement_id, target_key, max_retries)
             SELECT settlement_id, target_key, $8 FROM inserted CROSS JOIN unnest($7::text[]) AS target(target_key)",
        )
        .bind(settlement_id)
        .bind(kind)
        .bind(&event.payer)
        .bind(&event.network)
        .bind(&event.amount_atomic)
        .bind(&event.tx_hash)
        .bind(&self.target_keys)
        .bind(i32::try_from(self.config.max_retries).unwrap_or(i32::MAX))
        .execute(tx)
        .await?;
        Ok(())
    }

    async fn claim(&self, key: &str) -> Result<Option<Delivery>, sqlx::Error> {
        // Longer than the HTTP timeout. Do not hold a connection/transaction
        // during HTTP. The token fences a completion made after a new claim.
        sqlx::query_as(
            "WITH claimed AS (
                UPDATE kite_x402_webhook_delivery_v1
                SET claim_token = gen_random_uuid(), lease_until = NOW() + INTERVAL '30 seconds'
                WHERE id = (
                    SELECT id FROM kite_x402_webhook_delivery_v1
                    WHERE target_key = $1 AND outcome IS NULL AND next_attempt_at <= NOW()
                      AND (lease_until IS NULL OR lease_until <= NOW())
                    ORDER BY next_attempt_at, id LIMIT 1 FOR UPDATE SKIP LOCKED
                )
                RETURNING id, claim_token, attempts, max_retries, settlement_id
             )
             SELECT claimed.id, claimed.claim_token::text, claimed.attempts, claimed.max_retries,
                    event.event_id::text, event.payload
             FROM claimed JOIN kite_x402_webhook_event_v1 AS event USING (settlement_id)",
        )
        .bind(key)
        .fetch_optional(&self.pool)
        .await
    }

    async fn send(
        &self,
        client: &reqwest::Client,
        target: &str,
        delivery: Delivery,
    ) -> Result<(), sqlx::Error> {
        let (id, claim, attempts, max_retries, event_id, body) = delivery;
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut request = client
            .post(target)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header(TIMESTAMP_HEADER, timestamp.to_string())
            .header(EVENT_ID_HEADER, &event_id)
            .header(DELIVERY_ID_HEADER, format!("{event_id}.{id}"));
        if let Some(secret) = &self.config.signing_secret {
            request = request.header(
                SIGNATURE_HEADER,
                sign_payload(secret, timestamp, body.as_bytes()),
            );
        }
        // Never log a reqwest error here: it can contain the destination URL.
        let delivered = request
            .body(body)
            .send()
            .await
            .is_ok_and(|response| response.status().is_success());
        let finished_attempts = attempts + 1;
        let outcome = if delivered {
            Some("delivered")
        } else if finished_attempts > max_retries {
            Some("abandoned")
        } else {
            None
        };
        let backoff = self
            .config
            .backoff_for(u32::try_from(finished_attempts).unwrap_or_default());
        let updated = sqlx::query(
            "UPDATE kite_x402_webhook_delivery_v1
             SET attempts = attempts + 1, claim_token = NULL, lease_until = NULL,
                 next_attempt_at = NOW() + $3::double precision * INTERVAL '1 second', outcome = $4,
                 finished_at = CASE WHEN $4 IS NOT NULL THEN NOW() END
             WHERE id = $1 AND claim_token = $2::text::uuid AND outcome IS NULL",
        )
        .bind(id)
        .bind(claim)
        .bind(backoff.as_secs_f64())
        .bind(outcome)
        .execute(&self.pool)
        .await;
        {
            let mut metrics = self.metrics.lock().unwrap();
            metrics.attempts_total += 1;
            if delivered {
                metrics.delivered_total += 1;
            } else {
                metrics.failed_attempts_total += 1;
            }
            if outcome == Some("abandoned")
                && updated.as_ref().is_ok_and(|r| r.rows_affected() == 1)
            {
                metrics.abandoned_total += 1;
                tracing::warn!(id, "Durable webhook retry budget exhausted");
            }
        }
        updated.map(|_| ())
    }

    pub(crate) fn metrics_snapshot(&self) -> WebhookMetricsSnapshot {
        *self.metrics.lock().unwrap()
    }

    async fn run_metrics(&self, mut shutdown: watch::Receiver<bool>) {
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = shutdown.wait_for(|stopping| *stopping) => return,
                _ = async {
                    interval.tick().await;
                    let counts: Result<(i64, i64), _> = sqlx::query_as(
                        "SELECT COUNT(*) FILTER (WHERE lease_until IS NULL OR lease_until <= NOW()),
                                COUNT(*) FILTER (WHERE lease_until > NOW())
                         FROM kite_x402_webhook_delivery_v1 WHERE outcome IS NULL",
                    ).fetch_one(&self.pool).await;
                    if let Ok((queued, in_flight)) = counts {
                        let mut metrics = self.metrics.lock().unwrap();
                        metrics.queued = usize::try_from(queued).unwrap_or(usize::MAX);
                        metrics.in_flight = usize::try_from(in_flight).unwrap_or(usize::MAX);
                    } else {
                        tracing::warn!("Could not sample durable webhook queue metrics");
                    }
                } => {}
            }
        }
    }

    pub(crate) async fn run(
        self: std::sync::Arc<Self>,
        client: reqwest::Client,
        shutdown: watch::Receiver<bool>,
    ) {
        let mut workers = JoinSet::new();
        let metrics = self.clone();
        let stop_metrics = shutdown.clone();
        workers.spawn(async move { metrics.run_metrics(stop_metrics).await });
        for (index, _) in self.target_keys.iter().enumerate() {
            let outbox = self.clone();
            let client = client.clone();
            let mut shutdown = shutdown.clone();
            workers.spawn(async move {
                loop {
                    if *shutdown.borrow() || shutdown.has_changed().is_err() {
                        break;
                    }
                    match outbox.claim(&outbox.target_keys[index]).await {
                        Ok(Some(delivery)) => {
                            // Once claimed, finish the active attempt within the
                            // service's shutdown budget; otherwise the lease expires.
                            if outbox
                                .send(&client, &outbox.config.target_urls[index], delivery)
                                .await
                                .is_ok()
                            {
                                continue;
                            }
                            tracing::warn!(
                                "Could not record durable webhook result; the lease will expire"
                            );
                        }
                        Ok(None) => {}
                        Err(_) => tracing::warn!("Could not claim durable webhook delivery"),
                    }
                    tokio::select! {
                        _ = shutdown.wait_for(|stopping| *stopping) => break,
                        _ = tokio::time::sleep(Duration::from_millis(500)) => {}
                    }
                }
            });
        }
        while let Some(result) = workers.join_next().await {
            result.expect("durable webhook worker panicked");
        }
    }
}
