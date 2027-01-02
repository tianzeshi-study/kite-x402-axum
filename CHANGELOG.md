# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the crate adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Performance

- A full `SettlementLedger` no longer shifts all of a payer's records on each
  eviction, and checks the uint256 bound of amounts without big integers.

### Verification

- The authorization validity window has a written specification, checked at its
  boundaries by a unit test, with a Kani proof harness run in CI.

### Added

- Route pricing rules can describe the paid resource and its MIME type in the
  x402 challenge, for example to advertise a PDF download.

- `X402_DISCOVERY_ROUTES` lets operators list selected paid operations in
  `/.well-known/x402`. Agents can send those method and path pairs to the route
  quote endpoint.

- `/.well-known/x402` now names the route quote endpoint (`quote.endpoint`,
  `quote.parameters`). The document only publishes default prices, so without
  this pointer an agent had to provoke a `402` on a paid route to learn what a
  concrete method and path costs. The endpoint is registered from the same
  constant the document publishes, so the two cannot drift.

- `GET /.well-known/x402/quote` reports the configured x402 payment options for a
  method and path before the client sends the business request.

- Python client: `--quote-only` displays a route's selected x402 payment option
  without a payer key or a signed request.
- `service`: `/metrics/prometheus` now exports the whole webhook picture
  (`kite_x402_webhook_queued`, `_in_flight`, `_attempts_total`, `_delivered_total`,
  `_failed_attempts_total`) next to the existing `_abandoned_total`, matching the
  JSON `/metrics` snapshot. Only present when `WEBHOOK_URLS` is set.
- `service`: `/metrics` now includes aggregate webhook queue gauges and
  process-local attempt, success, failure and abandonment counters without
  exposing endpoint URLs or payment event data.

- `service`: optional `ROUTE_PRICES_REQUIRE_MATCH=true` limits paid proxy access
  to the methods and paths configured in `ROUTE_PRICES_USD`. Unmatched requests
  return `404` before verification, forwarding or settlement. Empty rule lists
  are rejected at startup when enabled.

- `kite-x402-axum`: `IdempotencyCache::acquire_lease` returns an
  `IdempotencyLease` whose `complete`/`release` only act while the caller still
  owns the key. The key-only `acquire`/`complete`/`release` cannot tell a holder
  whose lease expired and was reclaimed from the holder that owns it now, so a
  late call could cancel the live lease and let a third request execute the same
  payment twice. The old methods stay for single-holder callers and now document
  that limitation.
- `kite-x402-axum/examples/paid_proxy_with_webhooks.rs`: a runnable paid proxy with
  signed webhooks (built by `cargo clippy --all-targets` in CI).
- `GET /metrics/prometheus` serves the service and payment counters in the Prometheus
  text format; library: `PaymentMetricsSnapshot::to_prometheus` and
  `PROMETHEUS_CONTENT_TYPE`.
- Payment webhooks: the gate queues `payment_settled` / `payment_failed` events
  for every settle attempt, and the service delivers them over HTTP when
  `WEBHOOK_URLS` is set. Deliveries are signed with HMAC-SHA256
  (`WEBHOOK_SECRET`), retried with exponential backoff (`WEBHOOK_MAX_RETRIES`)
  and never follow redirects. Library additions: `webhook_signing`
  (`sign_payload`, `verify_signature`, `verify_signature_at`),
  `WebhookConfig::backoff_for`, `WebhookDispatcher::{next_due, deliver_next,
  deliver_next_at}`, `delivery_client`, `run_delivery_worker`,
  `PaymentConfig::with_webhooks` and `MultiPaymentConfig::with_webhooks`.
- `service`: `SETTLEMENT_LEDGER_CAPACITY` (100..=1000000) bounds how many
  settlement attempts the process retains for reconciliation queries; unset keeps
  the library default of 5000. The lower bound matches the library's own floor —
  accepting a smaller number would silently retain more than requested. The value
  is validated even when `SETTLEMENT_QUERY_PORT` is off, so a typo fails startup.
- `service`: `FACILITATOR_HEALTH_INTERVAL_SECS` starts a background facilitator
  probe; `/readyz` then answers from the latest result and reports `checked_at`.
- CI: `cargo-deny` (licenses, bans, sources) and a Docker build + smoke test.
- Release workflow that verifies the tag against the crate version and creates
  a GitHub release.

### Changed

- `service`: payment webhooks now deliver concurrently across endpoint URLs,
  with at most one in-flight attempt per URL. Receivers share the existing
  bounded queue and retry policy.
- **Breaking for struct-literal users:** `PaymentConfig` and
  `MultiPaymentConfig` gain a public `webhooks` field; add `webhooks: None`
  or use the builders. New dependencies: `hmac` and `sha2`.
- `kite-x402-axum`: `cors_guard`, `cache_store` and `sliding_limiter` types are
  re-exported by name instead of through glob re-exports. The set of exported
  names is unchanged.

### Fixed

- The service rejects non-Unicode values of its other environment settings at
  startup (for example `RATE_LIMIT_RPS`, `SETTLEMENT_DATABASE_URL`,
  `PRICE_USD`, `PAYMENT_CLOCK_DRIFT_SECS` and `SETTLEMENT_QUERY_PORT`) instead of
  treating them as unset and silently using the default.

- `service`: a `SECURITY_CSP` or `SECURITY_REFERRER_POLICY` that cannot be sent
  as a header (for example a multi-line value) now stops startup instead of
  silently omitting the header.
- Successful `PAYMENT-RESPONSE` receipts omit surrounding whitespace from
  valid transaction hashes so clients can recognize the settlement.
- A successful settlement whose receipt reports the payer with surrounding
  whitespace is accepted instead of refused with `402`; the payment events carry
  that payer and the transaction hash exactly as the settlement ledger stores
  them, so a webhook receiver joining on either field finds the payment.
- Paid responses preserve all upstream `Cache-Control` values when adding
  `private`, including `no-store` sent on a separate line.
- `IdempotencyCache::complete` no longer grows the cache past `max_entries`
  when called for a key that holds no slot.
- `service`: `CORS_ORIGIN` entries written with capital letters now match;
  browsers always send the scheme and host in lowercase.
- `service`: a blank `UPSTREAM_URL`, or one without `http`/`https`, now
  stops startup instead of failing every paid request later.
- The service keeps delivering settlement webhooks as HTTP requests drain on
  shutdown. Active and due deliveries can finish within the existing shutdown
  deadline.
- `service`: `X-RateLimit-Limit` advertised the bucket's refill rate
  (`RATE_LIMIT_RPS`) instead of its capacity, so a deployment that configures a
  burst above the refill rate — the shape the README's own example uses — could
  answer an admitted request with more `X-RateLimit-Remaining` than
  `X-RateLimit-Limit`. The header now reports the bucket capacity
  (`RATE_LIMIT_BURST`), which is the number `remaining` counts down from, on both
  admitted and `429` responses.
- `service`: route prices were looked up by the raw request path, so with
  `ROUTE_PRICES_REQUIRE_MATCH=false` (the default) a priced route could be called at
  the default price through a spelling the upstream treats as the same resource, for
  example `/v1/%70remium`, `/v1//premium` or `/v1/premium/` instead of `/v1/premium`.
  Price lookup now canonicalizes the path (decodes escapes of unreserved characters,
  upper-cases other escape hex digits, merges repeated slashes, ignores a trailing
  slash); rule paths are canonicalized the same way. The path forwarded to the
  upstream is unchanged. Case-sensitivity and encoded separators are unchanged.
- `kite-x402-axum`: `SlidingWindowLimiter` panicked ("overflow when adding duration to
  instant") on the first rejected request when `window_duration` was large enough to
  overflow an `Instant` (for example `Duration::MAX`). The retry hint is now computed as
  `window - age` with saturating arithmetic; ordinary windows give the same value as before.
- `kite-x402-axum`: `VerificationCacheStore` was an unbounded `HashMap` keyed by a
  caller-supplied signature hash, and an expired entry was only removed when that same
  key was read again, so a stream of distinct, never-repeated hashes grew memory without
  limit. It now holds at most `DEFAULT_MAX_ENTRIES` (10 000; `with_max_entries` sets
  another bound), sweeps expired entries once per `SWEEP_EVERY_INSERTS` inserts, and
  evicts the oldest insertion when full. Re-inserting a key makes it the newest entry.
  It also no longer panics on every call after another thread panicked while holding its
  lock. New: `purge_expired`, `len`, `is_empty`. `new`, `get`, `insert` and `clear` keep
  their signatures; behaviour changes only once the bound is reached.
- `kite-x402-axum`: `SlidingWindowLimiter` expired every retained timestamp for
  the first window of uptime. It derived its cutoff as `now - window`, which is
  not representable on a host that booted less than one window ago, and the
  `unwrap_or(now)` fallback then used `now` as the cutoff — so each admission
  trimmed its own key empty and the limit admitted every request. Window
  membership is now judged by timestamp age, which needs no subtraction from the
  clock. The same limiter now also reclaims keys that stop calling: a sweep runs
  once per `SWEEP_EVERY_ADMISSIONS` admissions, so keys taken from caller
  strings (client IPs, API keys) no longer occupy one queue each forever.
- The service returns HTTP `502` without settling when an upstream redirect
  remains unfollowed. Paid conditional requests can still return `304`.
- Webhook delivery IDs remain stable on retries and no longer restart at 1
  across service instances. Receivers should treat `X-Kite-Delivery-Id` as
  an opaque string. The Rust queue API still uses local numeric IDs.
- Python client: the USD payment cap checks the quoted token contract as well
  as the network and rejects unrecognized assets before signing.
- Docker Compose passes the configured default price, strict route matching,
  and extra payment options to the service.
- `kite-x402-axum`: `payment_options::find_matching_requirements` compared the
  client's echoed `asset` and `pay_to` byte-for-byte, while the single-option
  gate in `middleware` compares both case-insensitively. A client that echoed
  an EIP-55 checksummed form of the address the server itself advertised was
  answered with `402 No matching payment requirements`; the multi-option match
  now folds address case the same way (`scheme`, `network` and `amount` stay
  exact, because they are not addresses).
- `kite-x402-axum`: the durable settlement path refused a successful receipt
  whose transaction hash carried surrounding whitespace, while the ledger-only
  path accepted the same hash. `is_transaction_hash` trims and the inline copy
  of that predicate in the durable branch did not, so an already-settled payment
  was answered with a failure. The gate now uses the one shape predicate, and
  the recorded hash is stored trimmed, because the journal normalizes it
  through `normalized_hex`, which does not trim: a padded hash was journaled as
  `NULL` and the record could never be matched to its chain transaction.
- `service` reconciliation script rejects boolean JSON-RPC response IDs, which
  Python otherwise compares equal to numeric request ID `1` and could misreport an
  untrusted RPC response as confirmed.
- `service`: `PORT=0` is now refused at startup. Zero parses as a valid `u16`
  and `TcpListener::bind` accepts it, so the gate came up on a kernel-assigned
  ephemeral port while the startup line and container health checks still
  expected `0.0.0.0:0`, and the `SETTLEMENT_QUERY_PORT` collision check compared
  against a port that was never bound. `PORT` is now validated where it is read
  with a message naming the variable and the accepted range.
- `service`: `SETTLEMENT_QUERY_PORT` equal to `PORT` is now refused at startup.
  The gate binds `0.0.0.0:PORT`, which already covers loopback, so the query
  listener could never take the same number: the process died on the second
  `bind` with an `EADDRINUSE` that named neither variable. The port is now
  validated where it is read and the message shows both binds. The end-to-end
  test that picks two ports already had to loop until they differed; the
  configuration is now explicit about it.
- `kite-x402-axum`: the payment gate rejects successful settlement receipts
  whose reported amount differs from the selected quote or whose reported payer
  conflicts with the verified payer, including without a durable ledger.
- README: `FACILITATOR_HEALTH_INTERVAL_SECS` accepts `1..=86400`, not
  `60..=86400`.
- `service` now declares the workspace license.
- `kite-x402-axum`: webhook retries now follow one schedule. `claim_next_pending`
  and `next_retry_delay` recomputed `initial_backoff * 2^(attempts-1)` without
  the documented `MAX_RETRY_BACKOFF` cap, so past 13 failed attempts the queue
  waited longer than one hour (4096 s at 14, overflowing to `Duration::MAX`
  later) while `next_due` considered the same delivery overdue after an hour.
  Both paths now call `WebhookConfig::backoff_for`.
- `kite-x402-axum`: `CorsSecurityGuard` now advertises the legacy `X-PAYMENT`
  header in `Access-Control-Allow-Headers`, and sends `Vary: Origin` whenever it
  echoes the caller's origin.
- `kite-x402-axum`: when a settlement ledger is configured, a settlement
  receipt whose `transaction` is not `0x` plus 64 hex digits is now recorded as
  `invalid_settlement_receipt` instead of claiming a successful settlement
  under a key no chain transaction can match. The ledger indexes records by
  that string, so the shape only matters once a ledger is present; without one
  the receipt is still echoed untouched.

### Removed

- Unreferenced files that were never part of the build: the top-level `src/`
  tree, `kite-x402-axum/src/middleware/` and `kite-x402-axum/src/telemetry/`.
