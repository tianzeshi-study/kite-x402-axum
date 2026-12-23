//! Shared PostgreSQL settlement journal. SQL transitions fence replicas by ID.

use std::{
    fmt,
    sync::atomic::{AtomicU64, Ordering},
    sync::Arc,
    time::Duration,
};

use async_trait::async_trait;
use kite_x402_axum::{
    settlement_ledger::{
        LedgerSummary, SettlementReconciliation, SettlementRecord, SettlementVolume,
    },
    settlement_store::{SettlementStorageError, SettlementStore},
    webhook::{PaymentEvent, WebhookConfig},
};
use serde::Serialize;
use sqlx::{
    postgres::{PgConnectOptions, PgPoolOptions},
    types::chrono::{DateTime, Utc},
    ConnectOptions, PgPool, Postgres, QueryBuilder, Row,
};
use tokio::sync::watch;

use crate::{
    chain_reconciliation::{normalized_hex, ChainRpc, ScanResult},
    webhook_outbox::Outbox,
};

pub(crate) struct DurableStore {
    pool: PgPool,
    rpc: ChainRpc,
    outbox: Option<Arc<Outbox>>,
    pending_metrics: watch::Sender<Option<PendingMetrics>>,
    rpc_scan_errors: AtomicU64,
}

#[derive(Clone, Copy)]
pub(crate) struct PendingMetrics {
    pub(crate) count: i64,
    pub(crate) oldest_age_seconds: i64,
}

impl fmt::Debug for DurableStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DurableStore").finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub(crate) struct Attempt {
    pub(crate) id: i64,
    pub(crate) payment: SettlementReconciliation,
    pub(crate) transaction: Option<String>,
    pub(crate) state: String,
    pub(crate) updated_at: DateTime<Utc>,
    scan_from: Option<i64>,
}

const COLUMNS: &str = "id, network, asset, payer, pay_to, nonce, amount_atomic::text AS amount, \
                      state, transaction_hash, updated_at, scan_from";

#[derive(Debug, Default, Serialize)]
pub(crate) struct StatusCounts {
    pub(crate) executing: u64,
    pub(crate) settling: u64,
    pub(crate) reported_success: u64,
    pub(crate) confirmed: u64,
    pub(crate) upstream_failed: u64,
    pub(crate) canceled: u64,
    pub(crate) transfer_mismatch: u64,
    pub(crate) unconfirmed: u64,
}

#[derive(Serialize)]
pub(crate) struct QuerySummary {
    #[serde(flatten)]
    pub(crate) totals: LedgerSummary,
    pub(crate) status_counts: StatusCounts,
    pub(crate) reported_success_volumes: Vec<SettlementVolume>,
    pub(crate) confirmed_volumes: Vec<SettlementVolume>,
}

impl Attempt {
    fn from_row(row: &sqlx::postgres::PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            payment: SettlementReconciliation {
                network: row.try_get("network")?,
                asset: row.try_get("asset")?,
                payer: row.try_get("payer")?,
                pay_to: row.try_get("pay_to")?,
                nonce: row.try_get("nonce")?,
                amount_atomic: row.try_get("amount")?,
            },
            transaction: row.try_get("transaction_hash")?,
            state: row.try_get("state")?,
            updated_at: row.try_get("updated_at")?,
            scan_from: row.try_get("scan_from")?,
        })
    }
}

impl DurableStore {
    pub(crate) async fn connect(
        url: &str,
        rpc: ChainRpc,
        webhooks: Option<WebhookConfig>,
    ) -> Result<Self, sqlx::Error> {
        let options = url
            .parse::<PgConnectOptions>()?
            .options([("statement_timeout", "5000"), ("synchronous_commit", "on")])
            .log_statements(tracing::log::LevelFilter::Off)
            .log_slow_statements(tracing::log::LevelFilter::Warn, Duration::from_secs(1));
        let pool = PgPoolOptions::new()
            .max_connections(8)
            .acquire_timeout(Duration::from_secs(5))
            .connect_with(options)
            .await?;
        let mut tx = pool.begin().await?;
        // Serialize schema initialization across replicas. Also bound waits for
        // DDL so an unavailable database cannot hang startup indefinitely.
        sqlx::query("SET LOCAL statement_timeout = '10s'")
            .execute(&mut *tx)
            .await?;
        sqlx::query("SELECT pg_advisory_xact_lock(1602490402)")
            .execute(&mut *tx)
            .await?;
        sqlx::raw_sql(include_str!("../sql/settlements.sql"))
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(Self {
            outbox: webhooks.map(|config| Arc::new(Outbox::new(pool.clone(), config))),
            pool,
            rpc,
            pending_metrics: watch::channel(None).0,
            rpc_scan_errors: AtomicU64::new(0),
        })
    }

    pub(crate) fn outbox(&self) -> Option<Arc<Outbox>> {
        self.outbox.clone()
    }

    async fn persist_outcome(
        &self,
        id: i64,
        record: &SettlementRecord,
        event: Option<&PaymentEvent>,
    ) -> Result<bool, sqlx::Error> {
        let mut tx = self.pool.begin().await?;
        let hash = normalized_hex(&record.tx_hash, 32);
        let updated = sqlx::query(
            "UPDATE kite_x402_settlement_v1 SET state = CASE WHEN $2 THEN 'reported_success' ELSE state END, \
             transaction_hash = $3, updated_at = NOW(), \
             next_check_at = NOW() WHERE id = $1 AND state = 'settling'",
        ).bind(id).bind(record.success).bind(&hash).execute(&mut *tx).await?;
        let accepted = if updated.rows_affected() == 1 {
            true
        } else {
            // The read-only worker can resolve an attempt before /settle returns.
            // Lock the extant row so the decision and the event commit together.
            let agrees: Option<(bool,)> = sqlx::query_as(
                "SELECT COALESCE(state = 'confirmed' AND transaction_hash = $2, false)
                 FROM kite_x402_settlement_v1 WHERE id = $1 FOR UPDATE",
            )
            .bind(id)
            .bind(hash)
            .fetch_optional(&mut *tx)
            .await?;
            let Some((agrees,)) = agrees else {
                return Ok(false);
            };
            !record.success || agrees
        };
        if let Some((outbox, event)) = self.outbox.as_ref().zip(event) {
            outbox
                .enqueue(&mut tx, id, event, record.success && accepted)
                .await?;
        }
        tx.commit().await?;
        Ok(accepted)
    }

    pub(crate) fn metrics(&self) -> (Option<PendingMetrics>, u64) {
        (
            *self.pending_metrics.borrow(),
            self.rpc_scan_errors.load(Ordering::Relaxed),
        )
    }

    async fn collect_pending_metrics(&self) -> Result<PendingMetrics, sqlx::Error> {
        // Older attempts lack a start time. Their last status update is the
        // closest available estimate. Scan leases leave both times untouched.
        let (count, oldest_age_seconds) = sqlx::query_as(
            "SELECT COUNT(*), GREATEST(0, FLOOR(EXTRACT(EPOCH FROM
                (NOW() - MIN(COALESCE(settlement_started_at, updated_at))))))::bigint
             FROM kite_x402_settlement_v1 WHERE state = 'settling'",
        )
        .fetch_one(&self.pool)
        .await?;
        Ok(PendingMetrics {
            count,
            oldest_age_seconds,
        })
    }

    pub(crate) async fn run_metrics(&self, mut shutdown: watch::Receiver<bool>) {
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = shutdown.wait_for(|stopping| *stopping) => return,
                () = async {
                    interval.tick().await;
                    let snapshot = match tokio::time::timeout(Duration::from_secs(3), self.collect_pending_metrics()).await {
                        Ok(Ok(metrics)) => Some(metrics),
                        Ok(Err(error)) => {
                            tracing::warn!(%error, "Could not collect reconciliation metrics");
                            None
                        }
                        Err(_) => {
                            tracing::warn!("Timed out collecting reconciliation metrics");
                            None
                        }
                    };
                    self.pending_metrics.send_replace(snapshot);
                } => {}
            }
        }
    }

    pub(crate) async fn recent(
        &self,
        limit: i64,
        status: Option<&str>,
        since: Option<i64>,
        before: Option<i64>,
        cursor: Option<(DateTime<Utc>, i64)>,
    ) -> Result<Vec<Attempt>, sqlx::Error> {
        let mut query = QueryBuilder::<Postgres>::new(format!(
            "SELECT {COLUMNS} FROM kite_x402_settlement_v1 WHERE state <> 'verifying'"
        ));
        if let Some(status) = status {
            query.push(" AND state = ").push_bind(status);
        }
        if let Some(since) = since {
            query
                .push(" AND updated_at >= to_timestamp(")
                .push_bind(since)
                .push("::bigint::double precision)");
        }
        if let Some(before) = before {
            query
                .push(" AND updated_at < to_timestamp(")
                .push_bind(before)
                .push("::bigint::double precision)");
        }
        if let Some((updated_at, id)) = cursor {
            query
                .push(" AND (updated_at, id) < (")
                .push_bind(updated_at)
                .push(", ")
                .push_bind(id)
                .push(")");
        }
        let rows = query
            .push(" ORDER BY updated_at DESC, id DESC LIMIT ")
            .push_bind(limit)
            .build()
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(Attempt::from_row).collect()
    }

    pub(crate) async fn by_id(&self, id: i64) -> Result<Option<Attempt>, sqlx::Error> {
        let sql = format!(
            "SELECT {COLUMNS} FROM kite_x402_settlement_v1 WHERE id = $1 AND state <> 'verifying'"
        );
        sqlx::query(&sql)
            .bind(id)
            .fetch_optional(&self.pool)
            .await?
            .as_ref()
            .map(Attempt::from_row)
            .transpose()
    }

    pub(crate) async fn by_transaction(
        &self,
        network: &str,
        tx: &str,
    ) -> Result<Option<Attempt>, sqlx::Error> {
        let sql = format!("SELECT {COLUMNS} FROM kite_x402_settlement_v1 WHERE network = $1 AND transaction_hash = $2 ORDER BY (state = 'confirmed') DESC, (state = 'reported_success') DESC, id DESC LIMIT 1");
        sqlx::query(&sql)
            .bind(network)
            .bind(tx.to_ascii_lowercase())
            .fetch_optional(&self.pool)
            .await?
            .as_ref()
            .map(Attempt::from_row)
            .transpose()
    }

    pub(crate) async fn summary(&self) -> Result<QuerySummary, sqlx::Error> {
        // PostgreSQL NUMERIC has enough precision for each uint256 and SUM
        // yields unconstrained NUMERIC, so the sum may exceed uint256.
        let rows = sqlx::query(
            "SELECT network, asset, \
             (SUM(amount_atomic) FILTER (WHERE state IN ('reported_success', 'confirmed')))::text AS amount, \
             (SUM(amount_atomic) FILTER (WHERE state = 'reported_success'))::text AS reported_amount, \
             (SUM(amount_atomic) FILTER (WHERE state = 'confirmed'))::text AS confirmed_amount, \
             COUNT(*) FILTER (WHERE state = 'executing') AS executing, \
             COUNT(*) FILTER (WHERE state = 'settling') AS settling, \
             COUNT(*) FILTER (WHERE state = 'reported_success') AS reported_success, \
             COUNT(*) FILTER (WHERE state = 'confirmed') AS confirmed, \
             COUNT(*) FILTER (WHERE state = 'upstream_failed') AS upstream_failed, \
             COUNT(*) FILTER (WHERE state = 'canceled') AS canceled, \
             COUNT(*) FILTER (WHERE state = 'transfer_mismatch') AS transfer_mismatch \
             FROM kite_x402_settlement_v1 WHERE state <> 'verifying' \
             GROUP BY network, asset ORDER BY network, asset",
        ).fetch_all(&self.pool).await?;
        let mut volumes = Vec::with_capacity(rows.len());
        let mut status_counts = StatusCounts::default();
        let mut reported_success_volumes = Vec::new();
        let mut confirmed_volumes = Vec::new();
        for row in rows {
            status_counts.executing += row.try_get::<i64, _>("executing")?.unsigned_abs();
            status_counts.settling += row.try_get::<i64, _>("settling")?.unsigned_abs();
            status_counts.reported_success +=
                row.try_get::<i64, _>("reported_success")?.unsigned_abs();
            status_counts.confirmed += row.try_get::<i64, _>("confirmed")?.unsigned_abs();
            status_counts.upstream_failed +=
                row.try_get::<i64, _>("upstream_failed")?.unsigned_abs();
            status_counts.canceled += row.try_get::<i64, _>("canceled")?.unsigned_abs();
            status_counts.transfer_mismatch +=
                row.try_get::<i64, _>("transfer_mismatch")?.unsigned_abs();
            for (column, target) in [
                ("amount", &mut volumes),
                ("reported_amount", &mut reported_success_volumes),
                ("confirmed_amount", &mut confirmed_volumes),
            ] {
                if let Some(amount) = row.try_get::<Option<String>, _>(column)? {
                    target.push(SettlementVolume {
                        network: row.try_get("network")?,
                        asset: row.try_get("asset")?,
                        amount_atomic: amount,
                    });
                }
            }
        }
        Ok(QuerySummary {
            totals: LedgerSummary {
                volumes,
                successful_count: status_counts.reported_success + status_counts.confirmed,
                failed_count: status_counts.upstream_failed
                    + status_counts.canceled
                    + status_counts.transfer_mismatch,
            },
            status_counts,
            reported_success_volumes,
            confirmed_volumes,
        })
    }

    async fn claim(&self) -> Result<Option<Attempt>, sqlx::Error> {
        // A NULL schedule denotes a successful receipt recorded by an older version.
        let sql = format!(
            "UPDATE kite_x402_settlement_v1 SET next_check_at = NOW() + INTERVAL '90 seconds' \
             WHERE id = (SELECT id FROM kite_x402_settlement_v1 \
                         WHERE state IN ('settling', 'reported_success') \
                         AND COALESCE(next_check_at, '-infinity'::timestamptz) <= NOW() \
                         ORDER BY COALESCE(next_check_at, '-infinity'::timestamptz), id LIMIT 1 FOR UPDATE SKIP LOCKED) \
             RETURNING {COLUMNS}"
        );
        sqlx::query(&sql)
            .fetch_optional(&self.pool)
            .await?
            .as_ref()
            .map(Attempt::from_row)
            .transpose()
    }

    async fn reconcile_one(&self, attempt: Attempt) -> Result<(), SettlementStorageError> {
        if attempt.state == "reported_success" {
            self.reconcile_reported(&attempt).await
        } else {
            self.reconcile_scan(&attempt).await
        }
    }

    async fn reconcile_reported(&self, attempt: &Attempt) -> Result<(), SettlementStorageError> {
        let transaction = attempt.transaction.as_deref().ok_or_else(|| {
            SettlementStorageError("Reported settlement has no transaction hash".into())
        })?;
        let state = self
            .rpc
            .check_reported(&attempt.payment, transaction)
            .await
            .inspect_err(|_| {
                self.rpc_scan_errors.fetch_add(1, Ordering::Relaxed);
            })?;
        if let Some(state) = state {
            sqlx::query(
                "UPDATE kite_x402_settlement_v1 SET state = $2, updated_at = NOW(), next_check_at = NULL \
                 WHERE id = $1 AND state = 'reported_success' AND transaction_hash = $3",
            ).bind(attempt.id).bind(state).bind(transaction).execute(&self.pool).await.map_err(storage_error)?;
        }
        Ok(())
    }

    async fn reconcile_scan(&self, attempt: &Attempt) -> Result<(), SettlementStorageError> {
        let Some(from) = attempt.scan_from else {
            return Ok(());
        };
        let scan = self
            .rpc
            .scan(&attempt.payment, from)
            .await
            .inspect_err(|_| {
                self.rpc_scan_errors.fetch_add(1, Ordering::Relaxed);
            })?;
        match scan {
            ScanResult::Wait => {}
            ScanResult::Advance(to) => {
                sqlx::query(
                    "UPDATE kite_x402_settlement_v1 SET scan_from = $2, next_check_at = NOW() \
                     WHERE id = $1 AND state = 'settling' AND scan_from = $3",
                )
                .bind(attempt.id)
                .bind(to)
                .bind(from)
                .execute(&self.pool)
                .await
                .map_err(storage_error)?;
            }
            ScanResult::Resolved { state, transaction } => {
                sqlx::query(
                    "UPDATE kite_x402_settlement_v1 SET state = $2, transaction_hash = $3, \
                     updated_at = NOW(), next_check_at = NULL WHERE id = $1 AND state = 'settling' AND scan_from = $4",
                ).bind(attempt.id).bind(state).bind(transaction).bind(from).execute(&self.pool).await.map_err(storage_error)?;
            }
        }
        Ok(())
    }

    async fn sweep(&self) -> Result<(), sqlx::Error> {
        sqlx::query(
            "DELETE FROM kite_x402_settlement_v1 WHERE id IN \
             (SELECT id FROM kite_x402_settlement_v1 WHERE state = 'verifying' AND lease_until <= NOW() \
              ORDER BY lease_until LIMIT 256 FOR UPDATE SKIP LOCKED)",
        ).execute(&self.pool).await?;
        for _ in 0..32 {
            let Some(attempt) = self.claim().await? else {
                break;
            };
            let id = attempt.id;
            if let Err(error) = self.reconcile_one(attempt).await {
                tracing::warn!(%error, id, "Settlement reconciliation will retry");
            }
        }
        Ok(())
    }

    pub(crate) async fn run(&self, mut shutdown: watch::Receiver<bool>) {
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = shutdown.wait_for(|stopping| *stopping) => return,
                () = async {
                    interval.tick().await;
                    if let Err(error) = self.sweep().await {
                        tracing::error!(%error, "Could not scan settlement journal");
                    }
                } => {}
            }
        }
    }
}

fn storage_error(error: sqlx::Error) -> SettlementStorageError {
    SettlementStorageError(Box::new(error))
}

#[async_trait]
impl SettlementStore for DurableStore {
    async fn reserve(
        &self,
        p: &SettlementReconciliation,
    ) -> Result<Option<i64>, SettlementStorageError> {
        // A new ID fences workers whose verification ran longer than the lease.
        sqlx::query_scalar(
            "INSERT INTO kite_x402_settlement_v1 AS journal \
             (network, asset, payer, pay_to, nonce, amount_atomic, state, lease_until) \
             VALUES ($1, $2, $3, $4, $5, $6::text::numeric, 'verifying', NOW() + INTERVAL '5 minutes') \
             ON CONFLICT (network, asset, payer, nonce) DO UPDATE SET \
             id = EXCLUDED.id, lease_until = EXCLUDED.lease_until, pay_to = EXCLUDED.pay_to, \
             amount_atomic = EXCLUDED.amount_atomic, updated_at = NOW() \
             WHERE journal.state = 'verifying' AND journal.lease_until <= NOW() RETURNING id",
        ).bind(&p.network).bind(&p.asset).bind(&p.payer).bind(&p.pay_to)
            .bind(&p.nonce).bind(&p.amount_atomic).fetch_optional(&self.pool).await.map_err(storage_error)
    }

    async fn release(&self, id: i64) -> Result<(), SettlementStorageError> {
        sqlx::query("DELETE FROM kite_x402_settlement_v1 WHERE id = $1 AND state = 'verifying'")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(storage_error)?;
        Ok(())
    }

    async fn begin_execution(
        &self,
        id: i64,
        payment: &SettlementReconciliation,
    ) -> Result<bool, SettlementStorageError> {
        let head = self.rpc.head(&payment.network).await?;
        // Include older blocks to tolerate shallow forks and small head discrepancies.
        let from = head.saturating_sub(32).max(0);
        let result = sqlx::query(
            "UPDATE kite_x402_settlement_v1 SET state = 'executing', scan_from = $2, updated_at = NOW() \
             WHERE id = $1 AND state = 'verifying' AND lease_until > NOW()",
        ).bind(id).bind(from).execute(&self.pool).await.map_err(storage_error)?;
        Ok(result.rows_affected() == 1)
    }

    async fn upstream_failed(&self, id: i64) -> Result<(), SettlementStorageError> {
        sqlx::query(
            "UPDATE kite_x402_settlement_v1 SET state = 'upstream_failed', updated_at = NOW() \
             WHERE id = $1 AND state = 'executing'",
        )
        .bind(id)
        .execute(&self.pool)
        .await
        .map_err(storage_error)?;
        Ok(())
    }

    async fn begin_settlement(&self, id: i64) -> Result<(), SettlementStorageError> {
        let result = sqlx::query(
            "UPDATE kite_x402_settlement_v1 SET state = 'settling', \
             next_check_at = NOW(), updated_at = NOW(), settlement_started_at = NOW() \
             WHERE id = $1 AND state = 'executing' AND scan_from IS NOT NULL",
        )
        .bind(id)
        .execute(&self.pool)
        .await
        .map_err(storage_error)?;
        if result.rows_affected() != 1 {
            return Err(SettlementStorageError(
                "Settlement intent lost its execution reservation".into(),
            ));
        }
        Ok(())
    }

    async fn finish_settlement(
        &self,
        id: i64,
        record: &SettlementRecord,
    ) -> Result<bool, SettlementStorageError> {
        self.persist_outcome(id, record, None)
            .await
            .map_err(storage_error)
    }

    async fn finish_settlement_with_event(
        &self,
        id: i64,
        record: &SettlementRecord,
        event: &PaymentEvent,
    ) -> Result<bool, SettlementStorageError> {
        self.persist_outcome(id, record, Some(event))
            .await
            .map_err(storage_error)
    }
}
