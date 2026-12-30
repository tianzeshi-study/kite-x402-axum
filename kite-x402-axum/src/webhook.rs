use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Webhook event trigger type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookEventType {
    /// A payment challenge (402) was issued.
    PaymentPrompted,
    /// A payment was verified.
    PaymentVerified,
    /// A payment was settled on-chain.
    PaymentSettled,
    /// A payment failed verification or settlement.
    PaymentFailed,
}

/// The x402 payment gate's outcome, attached as an in-process response extension.
///
/// The gate emits at most one event per request. Downstream middleware can
/// consume this extension to notify a merchant without interpreting HTTP headers.
#[derive(Debug, Clone)]
pub struct PaymentEvent {
    /// Kind of payment outcome.
    pub event_type: WebhookEventType,
    /// Address reported by the facilitator, if available.
    pub payer: Option<String>,
    /// Network identifier (CAIP-2), if known.
    pub network: Option<String>,
    /// Amount in atomic token units, if known.
    pub amount_atomic: Option<String>,
    /// Transaction hash on the selected network, if reported by the facilitator.
    pub tx_hash: Option<String>,
}

/// A dispatched webhook event payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookPayload {
    /// Unique identifier of the event.
    pub event_id: String,
    /// Kind of event.
    pub event_type: WebhookEventType,
    /// Event time in Unix milliseconds.
    pub timestamp_ms: u64,
    /// Address of the payer, if known.
    pub payer: Option<String>,
    /// Network identifier (CAIP-2), if known.
    pub network: Option<String>,
    /// Amount in atomic token units, if known.
    pub amount_atomic: Option<String>,
    /// Settlement transaction hash, if any.
    pub tx_hash: Option<String>,
    /// Path of the request that triggered the event.
    pub request_path: Option<String>,
}

/// Delivery status of a webhook invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryStatus {
    /// Waiting for its first or next delivery attempt.
    Pending,
    /// Delivered successfully.
    Delivered,
    /// The latest attempt failed; a retry may follow.
    Failed,
    /// Retries exhausted; delivery was given up.
    Abandoned,
}

/// Record of an external webhook delivery attempt.
#[derive(Clone, Serialize, Deserialize)]
pub struct WebhookDeliveryRecord {
    /// Dispatcher-local identifier used to look up this delivery.
    pub delivery_id: u64,
    /// Endpoint the payload is delivered to. Explicit field access and serialization
    /// retain the complete URL; Debug shows only its origin.
    pub target_url: String,
    /// The payload being delivered.
    pub payload: WebhookPayload,
    /// Number of attempts made so far.
    pub attempts: u32,
    /// Maximum number of retries allowed.
    pub max_retries: u32,
    /// Current delivery status.
    pub status: DeliveryStatus,
    /// HTTP status code of the last attempt, if any.
    pub last_status_code: Option<u16>,
    /// Error message of the last attempt, if any.
    pub last_error: Option<String>,
    /// Completion time of the last attempt in Unix milliseconds; retry backoff starts here.
    pub last_attempt_ms: Option<u64>,
}

fn target_origin_for_debug(value: &str) -> String {
    reqwest::Url::parse(value)
        .ok()
        .filter(|url| matches!(url.scheme(), "http" | "https") && url.host_str().is_some())
        .map(|url| url.origin().ascii_serialization())
        .unwrap_or_else(|| "[invalid webhook URL]".to_owned())
}

impl std::fmt::Debug for WebhookDeliveryRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // 接收地址的路径本身也可能是访问令牌；队列/历史诊断只保留站点来源。
        f.debug_struct("WebhookDeliveryRecord")
            .field("delivery_id", &self.delivery_id)
            .field("target_origin", &target_origin_for_debug(&self.target_url))
            .field("payload", &self.payload)
            .field("attempts", &self.attempts)
            .field("max_retries", &self.max_retries)
            .field("status", &self.status)
            .field("last_status_code", &self.last_status_code)
            .field("last_error", &self.last_error)
            .field("last_attempt_ms", &self.last_attempt_ms)
            .finish()
    }
}

/// Configuration for webhook dispatcher.
#[derive(Clone)]
pub struct WebhookConfig {
    /// Endpoints to deliver events to. Debug omits userinfo, path, query and fragment.
    pub target_urls: Vec<String>,
    /// Maximum number of retries per delivery.
    pub max_retries: u32,
    /// Delay before the first retry; later retries back off from this.
    pub initial_backoff: Duration,
    /// Maximum number of queued deliveries retained.
    pub max_queue_size: usize,
    /// Optional secret used to sign delivery payloads.
    pub signing_secret: Option<String>,
}

impl std::fmt::Debug for WebhookConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Debug常用于诊断；签名密钥及接收URL中的能力令牌都不能随配置对象输出。
        f.debug_struct("WebhookConfig")
            .field(
                "target_origins",
                &self
                    .target_urls
                    .iter()
                    .map(|url| target_origin_for_debug(url))
                    .collect::<Vec<_>>(),
            )
            .field("max_retries", &self.max_retries)
            .field("initial_backoff", &self.initial_backoff)
            .field("max_queue_size", &self.max_queue_size)
            .field(
                "signing_secret",
                &self.signing_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl Default for WebhookConfig {
    fn default() -> Self {
        Self {
            target_urls: Vec::new(),
            max_retries: 3,
            initial_backoff: Duration::from_millis(500),
            max_queue_size: 1000,
            signing_secret: None,
        }
    }
}

/// Header carrying the opaque delivery ID, stable across retries of one delivery.
pub const DELIVERY_ID_HEADER: &str = "X-Kite-Delivery-Id";
/// Header carrying the event id (shared by all targets of one event).
pub const EVENT_ID_HEADER: &str = "X-Kite-Event-Id";

use crate::webhook_signing::{SIGNATURE_HEADER, TIMESTAMP_HEADER};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Builds the HTTP client webhooks should be delivered with: a 10 second
/// timeout and **no redirect following**, so a configured target cannot
/// bounce the service's POST to an unintended host.
///
/// # Errors
///
/// Returns an error if the TLS backend cannot be initialised.
pub fn delivery_client() -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .user_agent(concat!("kite-x402-axum/", env!("CARGO_PKG_VERSION")))
        .build()
}

/// Upper bound on the delay between two delivery attempts of one webhook.
pub const MAX_RETRY_BACKOFF: Duration = Duration::from_secs(3600);

impl WebhookConfig {
    /// Delay to wait after `failed_attempts` consecutive failures before the
    /// next attempt: `initial_backoff` after the first failure, doubling each
    /// time, capped at [`MAX_RETRY_BACKOFF`]. Zero failures means no delay.
    #[must_use]
    pub fn backoff_for(&self, failed_attempts: u32) -> Duration {
        if failed_attempts == 0 {
            return Duration::ZERO;
        }
        let factor = 2u32.saturating_pow(failed_attempts - 1);
        self.initial_backoff
            .saturating_mul(factor)
            .min(MAX_RETRY_BACKOFF)
    }
}

/// Runs webhook deliveries in the background until `shutdown` becomes `true`
/// (or its sender is dropped).
///
/// Each wake-up dispatches up to one concurrent delivery per idle target URL,
/// then waits for an in-flight delivery to finish, for the next retry or
/// `poll_interval`, or for shutdown. Run exactly one worker per dispatcher.
/// Pending deliveries live in memory only: on shutdown anything still queued is
/// not delivered and is lost when the process exits.
/// Interrupted active attempts release their target claim and consume an attempt
/// under the usual retry budget. A replacement worker can retry the same delivery
/// ID; the receiver must deduplicate because cancellation cannot undo receipt.
pub async fn run_delivery_worker(
    dispatcher: WebhookDispatcher,
    client: reqwest::Client,
    poll_interval: Duration,
    shutdown: tokio::sync::watch::Receiver<bool>,
) {
    delivery_loop(dispatcher, client, poll_interval, shutdown, false).await;
}

/// Runs webhook deliveries and finishes active and due work when `drain` becomes `true`.
///
/// Stop producing events before signaling. The worker exits once no attempt is
/// running and no delivery is due. Dropping the sender stops normal processing.
/// Bound the worker's lifetime with the application's shutdown deadline.
pub async fn run_draining_delivery_worker(
    dispatcher: WebhookDispatcher,
    client: reqwest::Client,
    poll_interval: Duration,
    drain: tokio::sync::watch::Receiver<bool>,
) {
    delivery_loop(dispatcher, client, poll_interval, drain, true).await;
}

// guard在spawn之前创建；即使子任务从未被poll，也必须释放已占用的投递槽。
struct DeliveryAttemptGuard<F: Fn() -> u64> {
    dispatcher: WebhookDispatcher,
    delivery_id: u64,
    event_id: String,
    attempts: u32,
    completed_at: F,
}

impl<F: Fn() -> u64> DeliveryAttemptGuard<F> {
    fn new(
        dispatcher: &WebhookDispatcher,
        record: &WebhookDeliveryRecord,
        completed_at: F,
    ) -> Self {
        Self {
            dispatcher: dispatcher.clone(),
            delivery_id: record.delivery_id,
            event_id: record.payload.event_id.clone(),
            attempts: record.attempts,
            completed_at,
        }
    }
}

impl<F: Fn() -> u64> Drop for DeliveryAttemptGuard<F> {
    fn drop(&mut self) {
        self.dispatcher.record_interrupted_attempt(
            self.delivery_id,
            &self.event_id,
            self.attempts,
            &self.completed_at,
        );
    }
}

async fn delivery_loop(
    dispatcher: WebhookDispatcher,
    client: reqwest::Client,
    poll_interval: Duration,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    drain: bool,
) {
    let mut attempts = tokio::task::JoinSet::new();
    loop {
        let stopping = *shutdown.borrow_and_update();
        if stopping && !drain {
            return;
        }
        while let Some(result) = attempts.try_join_next() {
            if let Err(error) = result {
                tracing::error!(%error, "Webhook delivery task failed");
            }
        }
        while drain || !*shutdown.borrow() {
            let Some(record) = dispatcher.claim_next_for_idle_target() else {
                break;
            };
            let attempt = DeliveryAttemptGuard::new(&dispatcher, &record, now_ms);
            let dispatcher = dispatcher.clone();
            let client = client.clone();
            attempts.spawn(async move {
                // 取消清理与完成时钟分别覆盖占用生命周期和重试期限，不能二选一。
                let _attempt = attempt;
                dispatcher
                    .deliver_record(&client, record, now_ms(), now_ms)
                    .await;
            });
        }
        let result = if stopping {
            match attempts.join_next().await {
                Some(result) => Some(result),
                None => return,
            }
        } else {
            let wait = dispatcher
                .next_retry_delay_for_idle_targets()
                .map_or(poll_interval, |delay| delay.min(poll_interval));
            tokio::select! {
                () = tokio::time::sleep(wait) => None,
                result = attempts.join_next(), if !attempts.is_empty() => result,
                changed = shutdown.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    None
                }
            }
        };
        if let Some(Err(error)) = result {
            tracing::error!(%error, "Webhook delivery task failed");
        }
    }
}

/// Aggregate delivery counters and queue gauges for a webhook dispatcher.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WebhookMetricsSnapshot {
    /// Deliveries waiting in the queue, including retries awaiting backoff.
    pub queued: usize,
    /// Deliveries currently being sent.
    pub in_flight: usize,
    /// Total completed HTTP delivery attempts.
    pub attempts_total: u64,
    /// Total deliveries accepted with a successful HTTP response.
    pub delivered_total: u64,
    /// Total failed HTTP delivery attempts, including attempts later abandoned.
    pub failed_attempts_total: u64,
    /// Total abandoned deliveries, including queue drops and exhausted retries.
    pub abandoned_total: u64,
}

/// Thread-safe webhook queue and dispatcher.
#[derive(Debug, Clone)]
pub struct WebhookDispatcher {
    config: WebhookConfig,
    state: Arc<RwLock<WebhookState>>,
}

#[derive(Debug)]
struct WebhookState {
    next_delivery_id: u64,
    queue: VecDeque<WebhookDeliveryRecord>,
    in_flight: HashMap<u64, WebhookDeliveryRecord>,
    history: VecDeque<WebhookDeliveryRecord>,
    attempts_total: u64,
    delivered_total: u64,
    failed_attempts_total: u64,
    abandoned_total: u64,
}

impl WebhookState {
    fn target_is_idle(&self, target_url: &str) -> bool {
        self.in_flight
            .values()
            .all(|delivery| delivery.target_url != target_url)
    }
}

impl WebhookDispatcher {
    /// Creates a dispatcher with the given configuration.
    #[must_use]
    pub fn new(config: WebhookConfig) -> Self {
        Self {
            config,
            state: Arc::new(RwLock::new(WebhookState {
                next_delivery_id: 1,
                queue: VecDeque::new(),
                in_flight: HashMap::new(),
                history: VecDeque::new(),
                attempts_total: 0,
                delivered_total: 0,
                failed_attempts_total: 0,
                abandoned_total: 0,
            })),
        }
    }

    /// Enqueues a payment lifecycle event for all registered webhook targets.
    #[must_use]
    pub fn enqueue_event(
        &self,
        event_type: WebhookEventType,
        payer: Option<String>,
        network: Option<String>,
        amount_atomic: Option<String>,
        tx_hash: Option<String>,
        request_path: Option<String>,
    ) -> Vec<u64> {
        // A zero-capacity queue must schedule nothing. Without this guard the
        // check below is `0 >= 0` on an empty queue, `pop_front()` is a no-op,
        // and the `push_back` still leaves one pending delivery: the caller
        // gets a delivery id that silently ignores the configured bound.
        if self.config.max_queue_size == 0 || self.config.target_urls.is_empty() {
            return Vec::new();
        }

        let now = now_ms();
        let mut random = [0; 16];
        if let Err(error) = getrandom::getrandom(&mut random) {
            tracing::error!(%error, "Could not generate webhook event ID; abandoning deliveries");
            let mut state = self.state.write().expect("lock poisoned");
            state.abandoned_total = state
                .abandoned_total
                .saturating_add(self.config.target_urls.len() as u64);
            return Vec::new();
        }
        let event_id = format!("evt_{now}_{:032x}", u128::from_be_bytes(random));
        let payload = WebhookPayload {
            event_id,
            event_type,
            timestamp_ms: now,
            payer,
            network,
            amount_atomic,
            tx_hash,
            request_path,
        };

        let mut delivery_ids = Vec::new();
        let mut state = self.state.write().expect("lock poisoned");

        for target in &self.config.target_urls {
            let delivery_id = state.next_delivery_id;
            state.next_delivery_id += 1;

            let mut record = WebhookDeliveryRecord {
                delivery_id,
                target_url: target.clone(),
                payload: payload.clone(),
                attempts: 0,
                max_retries: self.config.max_retries,
                status: DeliveryStatus::Pending,
                last_status_code: None,
                last_error: None,
                last_attempt_ms: None,
            };

            if state.queue.len() + state.in_flight.len() >= self.config.max_queue_size {
                if let Some(mut evicted) = state.queue.pop_front() {
                    // Keep dropped deliveries visible to callers that already
                    // received their delivery id.
                    evicted.status = DeliveryStatus::Abandoned;
                    state.abandoned_total = state.abandoned_total.saturating_add(1);
                    evicted.last_error = Some("evicted: webhook queue full".into());
                    if state.history.len() >= self.config.max_queue_size {
                        state.history.pop_front();
                    }
                    state.history.push_back(evicted);
                } else {
                    // In-flight work cannot be evicted safely. Record the new
                    // delivery as abandoned rather than exceeding the bound.
                    record.status = DeliveryStatus::Abandoned;
                    state.abandoned_total = state.abandoned_total.saturating_add(1);
                    record.last_error = Some("dropped: webhook queue full".into());
                    if state.history.len() >= self.config.max_queue_size {
                        state.history.pop_front();
                    }
                    state.history.push_back(record);
                    delivery_ids.push(delivery_id);
                    continue;
                }
            }
            state.queue.push_back(record);
            delivery_ids.push(delivery_id);
        }

        delivery_ids
    }

    /// Atomically claims a pending delivery that is ready, preventing duplicate sends across workers.
    #[must_use]
    pub fn claim_next_pending(&self) -> Option<WebhookDeliveryRecord> {
        self.claim_pending(unix_time_ms(), false)
    }

    /// Claims a due delivery whose target URL has no in-flight attempt.
    ///
    /// Use this method for all claims on a dispatcher to limit concurrency to
    /// one attempt per target URL. Record every result to release the target.
    #[must_use]
    pub fn claim_next_for_idle_target(&self) -> Option<WebhookDeliveryRecord> {
        self.claim_pending(unix_time_ms(), true)
    }

    fn claim_pending(&self, now: u64, idle_targets_only: bool) -> Option<WebhookDeliveryRecord> {
        let mut state = self.state.write().expect("lock poisoned");
        let position = state.queue.iter().position(|record| {
            (!idle_targets_only || state.target_is_idle(&record.target_url))
                && match &record.status {
                    DeliveryStatus::Pending => true,
                    DeliveryStatus::Failed => {
                        retry_is_due(record, now, retry_delay(&self.config, record))
                    }
                    DeliveryStatus::Delivered | DeliveryStatus::Abandoned => false,
                }
        })?;
        let mut record = state.queue.remove(position)?;
        record.status = DeliveryStatus::Pending;
        state.in_flight.insert(record.delivery_id, record.clone());
        Some(record)
    }

    /// Returns the delay until the next delivery can be claimed, or `None` when no deliveries are queued.
    #[must_use]
    pub fn next_retry_delay(&self) -> Option<Duration> {
        self.retry_delay_for_targets(false)
    }

    /// Returns the next claim delay for idle targets, or `None` if they have no queued work.
    ///
    /// A busy target becomes eligible when its in-flight result is recorded.
    #[must_use]
    pub fn next_retry_delay_for_idle_targets(&self) -> Option<Duration> {
        self.retry_delay_for_targets(true)
    }

    fn retry_delay_for_targets(&self, idle_targets_only: bool) -> Option<Duration> {
        let now = unix_time_ms();
        let state = self.state.read().expect("lock poisoned");
        state
            .queue
            .iter()
            .filter(|record| !idle_targets_only || state.target_is_idle(&record.target_url))
            .filter_map(|record| match &record.status {
                DeliveryStatus::Pending => Some(Duration::ZERO),
                DeliveryStatus::Failed => {
                    let last_attempt_ms = record.last_attempt_ms.unwrap_or_default();
                    let delay = retry_delay(&self.config, record);
                    let elapsed = Duration::from_millis(now.saturating_sub(last_attempt_ms));
                    Some(delay.saturating_sub(elapsed))
                }
                DeliveryStatus::Delivered | DeliveryStatus::Abandoned => None,
            })
            .min()
    }

    /// Records the result of a delivery attempt.
    #[must_use]
    pub fn record_attempt_result(
        &self,
        delivery_id: u64,
        success: bool,
        status_code: Option<u16>,
        error_msg: Option<String>,
    ) -> Option<WebhookDeliveryRecord> {
        self.record_attempt_result_at(delivery_id, success, status_code, error_msg, now_ms())
    }

    fn record_attempt_result_at(
        &self,
        delivery_id: u64,
        success: bool,
        status_code: Option<u16>,
        error_msg: Option<String>,
        now: u64,
    ) -> Option<WebhookDeliveryRecord> {
        let mut state = self.state.write().expect("lock poisoned");
        let record = if let Some(pos) = state
            .queue
            .iter()
            .position(|r| r.delivery_id == delivery_id)
        {
            state.queue.remove(pos)
        } else {
            state.in_flight.remove(&delivery_id)
        };
        record.map(|record| {
            self.finish_attempt(&mut state, record, success, status_code, error_msg, now)
        })
    }

    fn record_interrupted_attempt(
        &self,
        delivery_id: u64,
        event_id: &str,
        attempts: u32,
        completed_at: impl FnOnce() -> u64,
    ) {
        // Drop可能在展开栈时执行；已中毒的锁不能再次触发panic。正常完成的记录已离开in_flight。
        let Ok(mut state) = self.state.write() else {
            return;
        };
        let current = state.in_flight.get(&delivery_id).is_some_and(|record| {
            record.payload.event_id == event_id && record.attempts == attempts
        });
        if current {
            if let Some(record) = state.in_flight.remove(&delivery_id) {
                // 只结算本次占用；较早guard不能修改已经重新领取的后续尝试。
                self.finish_attempt(
                    &mut state,
                    record,
                    false,
                    None,
                    Some("delivery interrupted".to_owned()),
                    completed_at(),
                );
            }
        }
    }

    fn finish_attempt(
        &self,
        state: &mut WebhookState,
        mut record: WebhookDeliveryRecord,
        success: bool,
        status_code: Option<u16>,
        error_msg: Option<String>,
        now: u64,
    ) -> WebhookDeliveryRecord {
        state.attempts_total = state.attempts_total.saturating_add(1);
        // 清理也可能从Drop进入；计数到达表示上限时保守结束重试，不能溢出后再次panic。
        let attempts_exhausted = record.attempts == u32::MAX;
        record.attempts = record.attempts.saturating_add(1);
        record.last_attempt_ms = Some(now);
        record.last_status_code = status_code;
        record.last_error = error_msg;

        if success {
            state.delivered_total = state.delivered_total.saturating_add(1);
            record.status = DeliveryStatus::Delivered;
            if state.history.len() >= self.config.max_queue_size {
                state.history.pop_front();
            }
            state.history.push_back(record.clone());
        } else if attempts_exhausted || record.attempts > record.max_retries {
            state.failed_attempts_total = state.failed_attempts_total.saturating_add(1);
            state.abandoned_total = state.abandoned_total.saturating_add(1);
            record.status = DeliveryStatus::Abandoned;
            if state.history.len() >= self.config.max_queue_size {
                state.history.pop_front();
            }
            state.history.push_back(record.clone());
        } else {
            state.failed_attempts_total = state.failed_attempts_total.saturating_add(1);
            record.status = DeliveryStatus::Failed;
            state.queue.push_back(record.clone());
        }
        record
    }

    /// Returns a copy of the oldest queued delivery that is due at `now_ms`
    /// (Unix milliseconds), or `None` if nothing is due.
    ///
    /// A delivery is due if it has never been attempted, or if
    /// [`WebhookConfig::backoff_for`] has elapsed since its last attempt.
    #[must_use]
    pub fn next_due(&self, now_ms: u64) -> Option<WebhookDeliveryRecord> {
        let state = self.state.read().expect("lock poisoned");
        state
            .queue
            .iter()
            .find(|record| match record.last_attempt_ms {
                None => true,
                Some(last) => {
                    let wait = u64::try_from(retry_delay(&self.config, record).as_millis())
                        .unwrap_or(u64::MAX);
                    now_ms >= last.saturating_add(wait)
                }
            })
            .cloned()
    }

    /// Delivers the next due webhook over HTTP and records the outcome.
    ///
    /// Returns the updated record, or `None` if nothing was due. The delivery
    /// is a `POST` of the JSON [`WebhookPayload`] with `X-Kite-Timestamp`,
    /// `X-Kite-Delivery-Id`, `X-Kite-Event-Id` and, when a signing secret is
    /// configured, `X-Kite-Signature` (see [`crate::webhook_signing`]). Any
    /// 2xx status counts as delivered; everything else, including transport
    /// errors, is a failed attempt that is retried per [`WebhookConfig`].
    ///
    /// Use [`delivery_client`] to build `client`. Active attempts hold their
    /// queue slot and block other SDK or worker sends to the same target.
    /// Dropping a started send counts as a failed attempt and releases its claim.
    pub async fn deliver_next(&self, client: &reqwest::Client) -> Option<WebhookDeliveryRecord> {
        self.deliver_next_with_clock(client, now_ms(), now_ms).await
    }

    /// Like [`Self::deliver_next`], using a fixed caller-supplied time for
    /// scheduling, signing and result records so tests need not sleep.
    /// Use `deliver_next` for runtime delivery with a live completion clock.
    pub async fn deliver_next_at(
        &self,
        client: &reqwest::Client,
        now_ms: u64,
    ) -> Option<WebhookDeliveryRecord> {
        self.deliver_next_with_clock(client, now_ms, || now_ms)
            .await
    }

    async fn deliver_next_with_clock(
        &self,
        client: &reqwest::Client,
        started_at: u64,
        completed_at: impl Fn() -> u64,
    ) -> Option<WebhookDeliveryRecord> {
        let record = self.claim_pending(started_at, true)?;
        let _attempt = DeliveryAttemptGuard::new(self, &record, &completed_at);
        self.deliver_record(client, record, started_at, &completed_at)
            .await
    }

    async fn deliver_record(
        &self,
        client: &reqwest::Client,
        record: WebhookDeliveryRecord,
        now_ms: u64,
        completed_at: impl FnOnce() -> u64,
    ) -> Option<WebhookDeliveryRecord> {
        let timestamp_secs = now_ms / 1000;

        let outcome = match serde_json::to_vec(&record.payload) {
            Err(error) => Err((None, format!("could not serialize payload: {error}"))),
            Ok(body) => {
                let mut request = client
                    .post(&record.target_url)
                    .header(reqwest::header::CONTENT_TYPE, "application/json")
                    .header(TIMESTAMP_HEADER, timestamp_secs.to_string())
                    .header(
                        DELIVERY_ID_HEADER,
                        format!("{}.{}", record.payload.event_id, record.delivery_id),
                    )
                    .header(EVENT_ID_HEADER, record.payload.event_id.as_str());
                if let Some(secret) = &self.config.signing_secret {
                    request = request.header(
                        SIGNATURE_HEADER,
                        crate::webhook_signing::sign_payload(secret, timestamp_secs, &body),
                    );
                }
                match request.body(body).send().await {
                    Ok(response) if response.status().is_success() => {
                        Ok(response.status().as_u16())
                    }
                    Ok(response) => Err((
                        Some(response.status().as_u16()),
                        format!("HTTP {}", response.status()),
                    )),
                    // Drop the URL from the message: webhook URLs often carry
                    // secrets in their path or query, and this text is stored
                    // and may be logged.
                    Err(error) => Err((None, error.without_url().to_string())),
                }
            }
        };

        // 请求耗时不能抵扣失败后的退避期；签名仍使用请求发出前的时间。
        // 显式时间接口注入固定时钟，保留原有可重复测试的调度与签名语义。
        let finished_at = completed_at();
        match outcome {
            Ok(status) => self.record_attempt_result_at(
                record.delivery_id,
                true,
                Some(status),
                None,
                finished_at,
            ),
            Err((status, message)) => self.record_attempt_result_at(
                record.delivery_id,
                false,
                status,
                Some(message),
                finished_at,
            ),
        }
    }

    /// Returns aggregate delivery counters and queue gauges.
    #[must_use]
    pub fn metrics_snapshot(&self) -> WebhookMetricsSnapshot {
        let state = self.state.read().expect("lock poisoned");
        WebhookMetricsSnapshot {
            queued: state.queue.len(),
            in_flight: state.in_flight.len(),
            attempts_total: state.attempts_total,
            delivered_total: state.delivered_total,
            failed_attempts_total: state.failed_attempts_total,
            abandoned_total: state.abandoned_total,
        }
    }

    /// Number of pending deliveries in queue.
    #[must_use]
    pub fn pending_count(&self) -> usize {
        let state = self.state.read().expect("lock poisoned");
        state.queue.len() + state.in_flight.len()
    }

    /// Number of completed deliveries in history.
    #[must_use]
    pub fn history_count(&self) -> usize {
        let state = self.state.read().expect("lock poisoned");
        state.history.len()
    }

    /// Completed and abandoned deliveries, oldest first.
    ///
    /// Includes deliveries abandoned because a full queue evicted them, so a
    /// caller holding an old `delivery_id` can find out what happened to it.
    #[must_use]
    pub fn history(&self) -> Vec<WebhookDeliveryRecord> {
        let state = self.state.read().expect("lock poisoned");
        state.history.iter().cloned().collect()
    }
}

fn unix_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn retry_delay(config: &WebhookConfig, record: &WebhookDeliveryRecord) -> Duration {
    // One schedule, defined once: `backoff_for` is the documented curve and the
    // only place that applies `MAX_RETRY_BACKOFF`. Recomputing the exponential
    // here (as this function used to) let the two paths disagree: past 12 failed
    // attempts the queue would wait minutes to hours longer than the cap, and
    // `Duration::MAX` from an overflow made a retry wait effectively forever,
    // while `next_due` still considered the same record due after one hour.
    config.backoff_for(record.attempts)
}

fn retry_is_due(record: &WebhookDeliveryRecord, now_ms: u64, delay: Duration) -> bool {
    let retry_at = record
        .last_attempt_ms
        .unwrap_or_default()
        .saturating_add(u64::try_from(delay.as_millis()).unwrap_or(u64::MAX));
    now_ms >= retry_at
}

#[cfg(test)]
mod tests {
    use super::*;

    fn interruption_dispatcher() -> WebhookDispatcher {
        WebhookDispatcher::new(WebhookConfig {
            target_urls: vec!["http://127.0.0.1:1/unused".into()],
            initial_backoff: Duration::ZERO,
            max_retries: 3,
            ..Default::default()
        })
    }

    #[test]
    fn unpolled_delivery_claim_is_requeued_on_guard_drop() {
        let dispatcher = interruption_dispatcher();
        let _ids = dispatcher.enqueue_event(
            WebhookEventType::PaymentSettled,
            None,
            None,
            None,
            None,
            None,
        );
        let record = dispatcher.claim_next_for_idle_target().unwrap();
        let guard = DeliveryAttemptGuard::new(&dispatcher, &record, now_ms);
        // 不进入async任务，覆盖JoinSet取消一个尚未被poll的future。
        drop(guard);
        let metrics = dispatcher.metrics_snapshot();
        assert_eq!(metrics.in_flight, 0);
        assert_eq!(metrics.queued, 1);
        assert_eq!(metrics.attempts_total, 1);
        assert_eq!(metrics.failed_attempts_total, 1);
    }

    #[test]
    fn old_interruption_guard_does_not_release_a_later_claim() {
        let dispatcher = interruption_dispatcher();
        let _ids = dispatcher.enqueue_event(
            WebhookEventType::PaymentSettled,
            None,
            None,
            None,
            None,
            None,
        );
        let first = dispatcher.claim_next_for_idle_target().unwrap();
        let old_guard = DeliveryAttemptGuard::new(&dispatcher, &first, now_ms);
        let _result = dispatcher.record_attempt_result(first.delivery_id, false, Some(503), None);
        let next = dispatcher.claim_next_for_idle_target().unwrap();
        let next_guard = DeliveryAttemptGuard::new(&dispatcher, &next, now_ms);
        drop(old_guard);
        assert_eq!(dispatcher.metrics_snapshot().in_flight, 1);
        assert_eq!(dispatcher.metrics_snapshot().attempts_total, 1);
        drop(next_guard);
        assert_eq!(dispatcher.metrics_snapshot().in_flight, 0);
        assert_eq!(dispatcher.metrics_snapshot().attempts_total, 2);
    }

    #[test]
    fn interruption_guard_does_not_overflow_the_attempt_counter() {
        let dispatcher = interruption_dispatcher();
        let _ids = dispatcher.enqueue_event(
            WebhookEventType::PaymentSettled,
            None,
            None,
            None,
            None,
            None,
        );
        let mut record = dispatcher.claim_next_for_idle_target().unwrap();
        record.attempts = u32::MAX;
        record.max_retries = u32::MAX;
        dispatcher
            .state
            .write()
            .unwrap()
            .in_flight
            .insert(record.delivery_id, record.clone());
        drop(DeliveryAttemptGuard::new(&dispatcher, &record, now_ms));
        let metrics = dispatcher.metrics_snapshot();
        assert_eq!(metrics.in_flight, 0);
        assert_eq!(metrics.queued, 0);
        assert_eq!(metrics.abandoned_total, 1);
        assert_eq!(dispatcher.history()[0].attempts, u32::MAX);
    }

    #[test]
    fn webhook_debug_redacts_config_signing_secret() {
        let secret = ["fixture", "only", "not", "a", "deployed", "key"].join("-");
        let config = WebhookConfig {
            signing_secret: Some(secret.clone()),
            max_retries: 7,
            ..Default::default()
        };
        for output in [format!("{config:?}"), format!("{config:#?}")] {
            assert!(
                !output.contains(&secret),
                "configured HMAC key appeared in Debug"
            );
            assert!(output.contains("[REDACTED]"));
            assert!(output.contains("max_retries: 7"));
        }
        let unset = format!("{:?}", WebhookConfig::default());
        assert!(unset.contains("signing_secret: None"));
    }

    #[test]
    fn webhook_debug_redacts_nested_signing_secret() {
        let secret = ["fixture", "only", "not", "a", "deployed", "key"].join("-");
        let dispatcher = WebhookDispatcher::new(WebhookConfig {
            signing_secret: Some(secret.clone()),
            ..Default::default()
        });
        for copy in [dispatcher.clone(), dispatcher] {
            for output in [format!("{copy:?}"), format!("{copy:#?}")] {
                // 嵌套和克隆对象同样走配置的安全诊断表示，不能经dispatcher再次暴露密钥。
                assert!(
                    !output.contains(&secret),
                    "nested HMAC key appeared in Debug"
                );
                assert!(output.contains("[REDACTED]"));
            }
        }
    }

    #[test]
    fn webhook_debug_preserves_signing_material() {
        let secret = ["fixture", "only", "not", "a", "deployed", "key"].join("-");
        let config = WebhookConfig {
            signing_secret: Some(secret.clone()),
            ..Default::default()
        };
        let expected = crate::webhook_signing::sign_payload(&secret, 42, b"synthetic-body");
        let _ = format!("{config:#?}");
        let cloned = config.clone();
        // 只改变Debug输出；真实签名所用值和Clone行为必须保持原样。
        assert_eq!(
            crate::webhook_signing::sign_payload(
                cloned.signing_secret.as_deref().unwrap(),
                42,
                b"synthetic-body"
            ),
            expected
        );
        assert_eq!(config.signing_secret.as_deref(), Some(secret.as_str()));
    }

    #[test]
    fn metrics_snapshot_tracks_queue_attempts_and_abandonment() {
        let dispatcher = WebhookDispatcher::new(WebhookConfig {
            target_urls: vec!["https://one.example/hook".into()],
            max_queue_size: 1,
            max_retries: 1,
            initial_backoff: Duration::ZERO,
            ..Default::default()
        });
        assert_eq!(
            dispatcher.metrics_snapshot(),
            WebhookMetricsSnapshot::default()
        );

        let first = dispatcher.enqueue_event(
            WebhookEventType::PaymentSettled,
            None,
            None,
            None,
            None,
            None,
        )[0];
        assert_eq!(dispatcher.metrics_snapshot().queued, 1);
        let claimed = dispatcher.claim_next_for_idle_target().unwrap();
        assert_eq!(claimed.delivery_id, first);
        let snapshot = dispatcher.metrics_snapshot();
        assert_eq!(snapshot.queued, 0);
        assert_eq!(snapshot.in_flight, 1);

        let _ = dispatcher.enqueue_event(
            WebhookEventType::PaymentSettled,
            None,
            None,
            None,
            None,
            None,
        );
        let snapshot = dispatcher.metrics_snapshot();
        assert_eq!(snapshot.in_flight, 1);
        assert_eq!(snapshot.abandoned_total, 1);

        dispatcher
            .record_attempt_result(first, false, Some(503), None)
            .unwrap();
        let snapshot = dispatcher.metrics_snapshot();
        assert_eq!(snapshot.queued, 1);
        assert_eq!(snapshot.in_flight, 0);
        assert_eq!(snapshot.attempts_total, 1);
        assert_eq!(snapshot.failed_attempts_total, 1);

        let retry = dispatcher.claim_next_for_idle_target().unwrap();
        dispatcher
            .record_attempt_result(retry.delivery_id, false, Some(503), None)
            .unwrap();
        let snapshot = dispatcher.metrics_snapshot();
        assert_eq!(snapshot.queued, 0);
        assert_eq!(snapshot.in_flight, 0);
        assert_eq!(snapshot.attempts_total, 2);
        assert_eq!(snapshot.failed_attempts_total, 2);
        assert_eq!(snapshot.delivered_total, 0);
        assert_eq!(snapshot.abandoned_total, 2);

        let delivered = dispatcher.enqueue_event(
            WebhookEventType::PaymentSettled,
            None,
            None,
            None,
            None,
            None,
        )[0];
        dispatcher.claim_next_for_idle_target().unwrap();
        dispatcher
            .record_attempt_result(delivered, true, Some(204), None)
            .unwrap();
        let snapshot = dispatcher.metrics_snapshot();
        assert_eq!(snapshot.attempts_total, 3);
        assert_eq!(snapshot.delivered_total, 1);
        assert_eq!(snapshot.failed_attempts_total, 2);
        assert_eq!(snapshot.abandoned_total, 2);
    }

    #[test]
    fn idle_target_claims_skip_busy_receivers_and_respect_retry_delay() {
        let slow_url = "https://slow.example.com/webhook";
        let fast_url = "https://fast.example.com/webhook";
        let dispatcher = WebhookDispatcher::new(WebhookConfig {
            target_urls: vec![slow_url.into(), fast_url.into()],
            initial_backoff: Duration::from_secs(60),
            ..Default::default()
        });
        let prompted = dispatcher.enqueue_event(
            WebhookEventType::PaymentPrompted,
            None,
            None,
            None,
            None,
            None,
        );
        let settled = dispatcher.enqueue_event(
            WebhookEventType::PaymentSettled,
            None,
            None,
            None,
            None,
            None,
        );
        let slow = dispatcher.claim_next_for_idle_target().unwrap();
        let fast = dispatcher.claim_next_for_idle_target().unwrap();
        assert_eq!(slow.delivery_id, prompted[0]);
        assert_eq!(fast.delivery_id, prompted[1]);
        assert!(dispatcher.claim_next_for_idle_target().is_none());
        assert_eq!(dispatcher.next_retry_delay_for_idle_targets(), None);

        dispatcher
            .record_attempt_result(fast.delivery_id, true, Some(204), None)
            .unwrap();
        assert_eq!(
            dispatcher.next_retry_delay_for_idle_targets(),
            Some(Duration::ZERO)
        );
        let fast = dispatcher.claim_next_for_idle_target().unwrap();
        assert_eq!(fast.delivery_id, settled[1]);
        assert!(dispatcher.claim_next_for_idle_target().is_none());

        dispatcher
            .record_attempt_result(slow.delivery_id, false, Some(503), None)
            .unwrap();
        let next_slow = dispatcher.claim_next_for_idle_target().unwrap();
        assert_eq!(next_slow.delivery_id, settled[0]);
        assert_eq!(dispatcher.next_retry_delay_for_idle_targets(), None);
        dispatcher
            .record_attempt_result(next_slow.delivery_id, true, Some(204), None)
            .unwrap();
        assert!(dispatcher.claim_next_for_idle_target().is_none());
        assert!(dispatcher.next_retry_delay_for_idle_targets().unwrap() > Duration::ZERO);
    }

    #[test]
    fn test_webhook_enqueue_and_delivery() {
        let config = WebhookConfig {
            target_urls: vec!["https://example.com/webhook".into()],
            max_retries: 2,
            initial_backoff: Duration::from_millis(100),
            max_queue_size: 50,
            signing_secret: Some("secret-key".into()),
        };

        let dispatcher = WebhookDispatcher::new(config);
        let ids = dispatcher.enqueue_event(
            WebhookEventType::PaymentSettled,
            Some("0x1234".into()),
            Some("kite-mainnet".into()),
            Some("5000000".into()),
            Some("0xabc...".into()),
            Some("/v1/data".into()),
        );

        assert_eq!(ids.len(), 1);
        assert_eq!(dispatcher.pending_count(), 1);

        let delivery = dispatcher.record_attempt_result(ids[0], true, Some(200), None);
        assert!(delivery.is_some());
        assert_eq!(delivery.unwrap().status, DeliveryStatus::Delivered);
        assert_eq!(dispatcher.pending_count(), 0);
        assert_eq!(dispatcher.history_count(), 1);
    }

    #[test]
    fn test_webhook_retry_and_abandonment() {
        let config = WebhookConfig {
            target_urls: vec!["https://example.com/webhook".into()],
            max_retries: 1,
            ..Default::default()
        };

        let dispatcher = WebhookDispatcher::new(config);
        let ids = dispatcher.enqueue_event(
            WebhookEventType::PaymentFailed,
            None,
            None,
            None,
            None,
            None,
        );

        // First attempt fails -> requeued
        let d1 =
            dispatcher.record_attempt_result(ids[0], false, Some(500), Some("Server error".into()));
        assert_eq!(d1.unwrap().status, DeliveryStatus::Failed);
        assert_eq!(dispatcher.pending_count(), 1);

        // Second attempt fails (exceeds max_retries = 1) -> Abandoned
        let d2 =
            dispatcher.record_attempt_result(ids[0], false, Some(500), Some("Server error".into()));
        assert_eq!(d2.unwrap().status, DeliveryStatus::Abandoned);
        assert_eq!(dispatcher.pending_count(), 0);
        assert_eq!(dispatcher.history_count(), 1);
    }

    #[test]
    fn zero_queue_capacity_never_schedules_a_delivery() {
        let dispatcher = WebhookDispatcher::new(WebhookConfig {
            target_urls: vec!["https://example.com/webhook".into()],
            max_queue_size: 0,
            ..Default::default()
        });

        let ids = dispatcher.enqueue_event(
            WebhookEventType::PaymentSettled,
            None,
            None,
            Some("1000".into()),
            None,
            None,
        );

        assert!(
            ids.is_empty(),
            "a queue configured with zero capacity must not hand out delivery ids"
        );
        assert_eq!(
            dispatcher.pending_count(),
            0,
            "max_queue_size = 0 was silently exceeded"
        );
        assert_eq!(dispatcher.history_count(), 0);
    }

    #[test]
    fn evicting_a_pending_delivery_leaves_an_audit_record() {
        let dispatcher = WebhookDispatcher::new(WebhookConfig {
            target_urls: vec!["https://example.com/webhook".into()],
            max_queue_size: 1,
            max_retries: 3,
            ..Default::default()
        });

        let first = dispatcher.enqueue_event(
            WebhookEventType::PaymentPrompted,
            None,
            None,
            None,
            None,
            None,
        );
        assert_eq!(dispatcher.pending_count(), 1);

        // The first delivery id was already returned to the caller. Evicting it
        // must not erase every trace of it.
        let _second = dispatcher.enqueue_event(
            WebhookEventType::PaymentSettled,
            None,
            None,
            None,
            None,
            None,
        );
        assert_eq!(dispatcher.pending_count(), 1);
        assert_eq!(
            dispatcher.history_count(),
            1,
            "the evicted delivery disappeared without any audit record"
        );

        let history = dispatcher.history();
        let evicted = history
            .iter()
            .find(|record| record.delivery_id == first[0])
            .expect("the evicted delivery must be inspectable in history");
        assert_eq!(evicted.status, DeliveryStatus::Abandoned);
        assert_eq!(evicted.attempts, 0);
        assert!(
            evicted
                .last_error
                .as_deref()
                .is_some_and(|error| error.contains("queue")),
            "the reason for abandoning it must be recorded"
        );
    }

    fn dispatcher(targets: &[&str], max_retries: u32, max_queue_size: usize) -> WebhookDispatcher {
        WebhookDispatcher::new(WebhookConfig {
            target_urls: targets.iter().map(|target| (*target).to_owned()).collect(),
            max_retries,
            max_queue_size,
            ..Default::default()
        })
    }

    fn enqueue(dispatcher: &WebhookDispatcher) -> Vec<u64> {
        dispatcher.enqueue_event(
            WebhookEventType::PaymentSettled,
            None,
            None,
            None,
            None,
            None,
        )
    }

    #[test]
    fn one_event_fans_out_to_every_target_with_distinct_delivery_ids() {
        let dispatcher = dispatcher(&["https://a.example/hook", "https://b.example/hook"], 3, 10);
        let ids = enqueue(&dispatcher);
        assert_eq!(ids.len(), 2);
        assert_ne!(ids[0], ids[1]);
        assert_eq!(dispatcher.pending_count(), 2);

        let first = dispatcher
            .record_attempt_result(ids[0], true, Some(200), None)
            .unwrap();
        let second = dispatcher
            .record_attempt_result(ids[1], true, Some(204), None)
            .unwrap();
        assert_eq!(first.target_url, "https://a.example/hook");
        assert_eq!(second.target_url, "https://b.example/hook");
        assert_eq!(
            first.payload.event_id, second.payload.event_id,
            "one event, two deliveries"
        );
    }

    #[test]
    fn no_targets_means_nothing_is_queued() {
        let dispatcher = dispatcher(&[], 3, 10);
        assert!(enqueue(&dispatcher).is_empty());
        assert_eq!(dispatcher.pending_count(), 0);
    }

    #[test]
    fn unknown_or_finished_delivery_ids_are_ignored() {
        let dispatcher = dispatcher(&["https://a.example/hook"], 3, 10);
        assert!(dispatcher
            .record_attempt_result(999, true, Some(200), None)
            .is_none());

        let id = enqueue(&dispatcher)[0];
        assert!(dispatcher
            .record_attempt_result(id, true, Some(200), None)
            .is_some());
        assert!(
            dispatcher
                .record_attempt_result(id, true, Some(200), None)
                .is_none(),
            "a delivered record must not be accepted twice"
        );
        assert_eq!(dispatcher.history_count(), 1);
    }

    #[test]
    fn attempt_results_are_recorded_and_cleared_on_success() {
        let dispatcher = dispatcher(&["https://a.example/hook"], 3, 10);
        let id = enqueue(&dispatcher)[0];

        let failed = dispatcher
            .record_attempt_result(id, false, Some(503), Some("unavailable".into()))
            .unwrap();
        assert_eq!(failed.status, DeliveryStatus::Failed);
        assert_eq!(failed.attempts, 1);
        assert_eq!(failed.last_status_code, Some(503));
        assert_eq!(failed.last_error.as_deref(), Some("unavailable"));
        assert!(failed.last_attempt_ms.is_some());

        let delivered = dispatcher
            .record_attempt_result(id, true, Some(200), None)
            .unwrap();
        assert_eq!(delivered.status, DeliveryStatus::Delivered);
        assert_eq!(delivered.attempts, 2);
        assert_eq!(delivered.last_status_code, Some(200));
        assert!(
            delivered.last_error.is_none(),
            "stale error must not survive a success"
        );
    }

    #[test]
    fn a_delivery_is_abandoned_after_max_retries_plus_the_first_attempt() {
        let dispatcher = dispatcher(&["https://a.example/hook"], 2, 10);
        let id = enqueue(&dispatcher)[0];
        for expected in [
            DeliveryStatus::Failed,
            DeliveryStatus::Failed,
            DeliveryStatus::Abandoned,
        ] {
            let record = dispatcher
                .record_attempt_result(id, false, Some(500), None)
                .unwrap();
            assert_eq!(record.status, expected);
        }
        assert_eq!(dispatcher.pending_count(), 0);
        assert_eq!(dispatcher.history_count(), 1);
    }

    #[test]
    fn a_full_queue_drops_the_oldest_pending_delivery() {
        let dispatcher = dispatcher(&["https://a.example/hook"], 3, 2);
        let first = enqueue(&dispatcher)[0];
        let second = enqueue(&dispatcher)[0];
        let third = enqueue(&dispatcher)[0];
        assert_eq!(dispatcher.pending_count(), 2);
        assert!(dispatcher
            .record_attempt_result(first, true, Some(200), None)
            .is_none());
        assert!(dispatcher
            .record_attempt_result(second, true, Some(200), None)
            .is_some());
        assert!(dispatcher
            .record_attempt_result(third, true, Some(200), None)
            .is_some());
    }

    #[test]
    fn in_flight_deliveries_count_toward_queue_capacity() {
        let dispatcher = dispatcher(&["https://a.example/hook"], 3, 1);
        let first = enqueue(&dispatcher)[0];
        assert_eq!(dispatcher.claim_next_pending().unwrap().delivery_id, first);

        let second = enqueue(&dispatcher)[0];
        assert_eq!(dispatcher.pending_count(), 1);
        assert!(dispatcher.claim_next_pending().is_none());
        let dropped = dispatcher
            .history()
            .into_iter()
            .find(|record| record.delivery_id == second)
            .expect("capacity overflow must remain visible in history");
        assert_eq!(dropped.status, DeliveryStatus::Abandoned);
        assert_eq!(
            dropped.last_error.as_deref(),
            Some("dropped: webhook queue full")
        );
    }

    #[test]
    fn history_is_bounded_and_keeps_the_newest_records() {
        let dispatcher = dispatcher(&["https://a.example/hook"], 0, 2);
        let mut delivered_ids = Vec::new();
        for _ in 0..5 {
            let id = enqueue(&dispatcher)[0];
            assert!(dispatcher
                .record_attempt_result(id, true, Some(200), None)
                .is_some());
            delivered_ids.push(id);
        }

        assert_eq!(dispatcher.history_count(), 2);
        let history = dispatcher.history();
        assert_eq!(history[0].delivery_id, delivered_ids[3]);
        assert_eq!(history[1].delivery_id, delivered_ids[4]);
    }

    #[test]
    fn claimed_deliveries_are_exclusive_and_retry_after_backoff() {
        let dispatcher = WebhookDispatcher::new(WebhookConfig {
            target_urls: vec!["https://a.example/hook".into()],
            max_retries: 1,
            initial_backoff: Duration::ZERO,
            max_queue_size: 10,
            signing_secret: None,
        });
        let id = enqueue(&dispatcher)[0];

        let first = dispatcher.claim_next_pending().unwrap();
        assert_eq!(first.delivery_id, id);
        assert!(dispatcher.claim_next_pending().is_none());
        assert_eq!(dispatcher.pending_count(), 1);

        let failed = dispatcher
            .record_attempt_result(id, false, Some(503), Some("unavailable".into()))
            .unwrap();
        assert_eq!(failed.status, DeliveryStatus::Failed);
        assert_eq!(failed.attempts, 1);

        let retry = dispatcher.claim_next_pending().unwrap();
        assert_eq!(retry.delivery_id, id);
        assert_eq!(retry.attempts, 1);
        assert_eq!(
            dispatcher
                .record_attempt_result(id, true, Some(204), None)
                .unwrap()
                .status,
            DeliveryStatus::Delivered
        );
    }

    #[test]
    fn failed_claims_wait_for_the_configured_backoff() {
        let dispatcher = WebhookDispatcher::new(WebhookConfig {
            target_urls: vec!["https://a.example/hook".into()],
            max_retries: 1,
            initial_backoff: Duration::from_secs(60),
            max_queue_size: 10,
            signing_secret: None,
        });
        let id = enqueue(&dispatcher)[0];
        assert!(dispatcher.claim_next_pending().is_some());
        dispatcher
            .record_attempt_result(id, false, Some(503), None)
            .unwrap();

        assert!(dispatcher.claim_next_pending().is_none());
        assert!(dispatcher.next_retry_delay().unwrap() > Duration::ZERO);
    }

    #[test]
    fn backoff_doubles_from_the_initial_delay_and_is_capped() {
        let config = WebhookConfig {
            initial_backoff: Duration::from_millis(500),
            ..Default::default()
        };
        assert_eq!(config.backoff_for(0), Duration::ZERO);
        assert_eq!(config.backoff_for(1), Duration::from_millis(500));
        assert_eq!(config.backoff_for(2), Duration::from_secs(1));
        assert_eq!(config.backoff_for(3), Duration::from_secs(2));
        assert_eq!(config.backoff_for(4), Duration::from_secs(4));
        assert_eq!(config.backoff_for(40), MAX_RETRY_BACKOFF);
        assert_eq!(config.backoff_for(u32::MAX), MAX_RETRY_BACKOFF);
    }

    #[test]
    fn backoff_never_exceeds_the_cap_even_for_huge_initial_delays() {
        let config = WebhookConfig {
            initial_backoff: Duration::MAX,
            ..Default::default()
        };
        assert_eq!(config.backoff_for(1), MAX_RETRY_BACKOFF);
        assert_eq!(config.backoff_for(30), MAX_RETRY_BACKOFF);
    }

    #[test]
    fn a_zero_initial_backoff_retries_immediately() {
        let config = WebhookConfig {
            initial_backoff: Duration::ZERO,
            ..Default::default()
        };
        assert_eq!(config.backoff_for(5), Duration::ZERO);
    }

    #[test]
    fn the_queue_retry_delay_is_the_documented_capped_curve() {
        // The queue path (`claim_next_pending`, `next_retry_delay`) used to
        // recompute `initial_backoff * 2^(attempts-1)` on its own, without the
        // cap. At 14 failed attempts that is 4096 s and past 32 it overflowed to
        // `Duration::MAX`, while `next_due` treated the same record as due after
        // `MAX_RETRY_BACKOFF`. Both paths must answer with one curve.
        let config = WebhookConfig {
            initial_backoff: Duration::from_millis(500),
            ..Default::default()
        };
        let record = WebhookDeliveryRecord {
            delivery_id: 1,
            target_url: "https://a.example/hook".into(),
            payload: WebhookPayload {
                event_id: "evt_1".into(),
                event_type: WebhookEventType::PaymentSettled,
                timestamp_ms: 0,
                payer: None,
                network: None,
                amount_atomic: None,
                tx_hash: None,
                request_path: None,
            },
            attempts: 14,
            max_retries: 20,
            status: DeliveryStatus::Failed,
            last_status_code: Some(500),
            last_error: None,
            last_attempt_ms: Some(0),
        };

        assert_eq!(retry_delay(&config, &record), MAX_RETRY_BACKOFF);
        let huge = WebhookDeliveryRecord {
            attempts: u32::MAX,
            ..record
        };
        assert_eq!(retry_delay(&config, &huge), MAX_RETRY_BACKOFF);
    }

    #[test]
    fn next_retry_delay_never_exceeds_the_cap() {
        // A record that has failed 14 times and was tried just now must sleep
        // no longer than the documented bound, or the worker parks for hours
        // while `next_due` says the same delivery is overdue.
        let dispatcher = dispatcher(&["https://a.example/hook"], 20, 10);
        let id = enqueue(&dispatcher)[0];
        for _ in 0..14 {
            dispatcher
                .record_attempt_result(id, false, Some(503), None)
                .expect("the delivery stays retryable while under max_retries");
        }

        let delay = dispatcher.next_retry_delay().expect("a retry is pending");
        assert!(
            delay <= MAX_RETRY_BACKOFF,
            "retry delay {delay:?} exceeded the documented cap"
        );
        assert!(
            delay > Duration::from_secs(600),
            "the curve must still back off past the initial delay: {delay:?}"
        );
    }

    #[test]
    fn idle_target_claims_follow_the_same_capped_curve() {
        // The per-target claim path added in #178 reads the same queue delay, so
        // it has to inherit the cap too: otherwise a receiver held busy by one
        // attempt would wait 4096 s after 14 failures while a plain claim on the
        // same record releases it after an hour.
        let dispatcher = dispatcher(&["https://a.example/hook"], 20, 10);
        let id = enqueue(&dispatcher)[0];
        for _ in 0..14 {
            dispatcher
                .record_attempt_result(id, false, Some(503), None)
                .expect("the delivery stays retryable while under max_retries");
        }

        let delay = dispatcher
            .next_retry_delay_for_idle_targets()
            .expect("a retry is pending");
        assert!(
            delay <= MAX_RETRY_BACKOFF,
            "idle-target delay {delay:?} exceeded the documented cap"
        );
        assert!(
            delay > Duration::from_secs(600),
            "the cap must not collapse the curve to no wait: {delay:?}"
        );
        assert!(dispatcher.claim_next_for_idle_target().is_none());
    }
}
