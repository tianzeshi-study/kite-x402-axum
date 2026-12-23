# Rust + Axum template

A ready-to-deploy reverse proxy that charges x402 payments on the Kite chain
for every request under `/v1/*` and forwards paid requests to `UPSTREAM_URL`.

```bash
cd service
cp .env.example .env        # fill PAY_TO, UPSTREAM_URL, PRICE_USD
set -a && source .env && set +a
cargo run
curl -i "localhost:8402/v1/forecast?latitude=52.52&longitude=13.41&current=temperature_2m"
# HTTP/1.1 402 Payment Required + PAYMENT-REQUIRED header
```

Two crates:

- `kite-x402-axum/` — the reusable library: Kite network constants and the
  `$0.001`-style price parser (`kite.rs`), x402 v2 wire types (`types.rs`),
  header encode/decode (`wire.rs`), the facilitator HTTP client
  (`facilitator.rs`), the payment-gate middleware (`middleware.rs`), and
  the reverse proxy handler (`proxy.rs`). Published to crates.io as
  [`kite-x402-axum`](https://crates.io/crates/kite-x402-axum); leave as is
  unless you're changing the wrapper's protocol behavior.
- `service/` — configuration, routing, wiring. Edit this: `src/main.rs`
  reads the environment and assembles the two crates above into a running
  server, the same shape as `main.go` / `src/index.ts` in the other two
  templates.

The payment middleware verifies the signature before calling your upstream and
settles only when the protected handler returns a status below 400. The service
converts unfollowed upstream redirects into HTTP `502` before settlement. See
[`kite-x402-axum`'s crate docs](kite-x402-axum/src/lib.rs) for the one place
this template's behavior is a deliberate choice rather than a direct port:
what happens when the facilitator itself can't be reached.

## Upstream base URL

`UPSTREAM_URL` accepts an origin and optional path prefix, for example
`https://api.example.com/public`. The service refuses to start if the URL
contains a query (`?`, even empty) or fragment (`#`, even empty): appending
a request path there would change query data or discard the requested path.
Configure upstream authentication with `UPSTREAM_AUTH_HEADER` and
`UPSTREAM_AUTH_VALUE`.

Query parameters on the incoming request are still forwarded unchanged.
Percent-encoded `%3F` and `%23` in a configured path remain path data.
For library callers that construct `UpstreamConfig` directly, the proxy
still returns `502` for a base URL with a query or fragment before
contacting that upstream or settling the payment.

## Service manifests and quote checks

### Optional verification cache

The exported `VerificationCacheStore` is an opt-in in-memory helper; the default
service does not use it to bypass facilitator verification. Each write reclaims
expired records through an ordered index, rather than scanning all live records.
Writes cost O(log n), plus O(k log n) for k expired records. Overwrite, zero TTL,
snapshot ownership and clear semantics are unchanged. The index holds at most one
deadline per live key; live records remain uncapped as before. This cache stores
verification results, not proof of on-chain settlement or replay prevention.

The [service catalog](services/README.md) documents published routes, sample
requests, and USD prices. Its CI check starts the real Axum binary with each
service's checked-in pricing configuration and compares every unpaid
`PAYMENT-REQUIRED` quote with the corresponding manifest entry.

## Pricing by route

Set `ROUTE_PRICES_USD` in the service environment to charge different prices
from the same proxy. The value is a JSON array of rules.

```dotenv
PRICE_USD=0.01
ROUTE_PRICES_USD='[{"method":"GET","path":"/v1/forecast","price":"0.001"},{"method":"GET","path":"/v1/reports/{id}","price":"0.05"}]'
```

Each rule matches the exact HTTP method and the full, case-sensitive URL path
under `/v1/`. Write methods in uppercase (`GET`, `POST`, …): HTTP methods are
case-sensitive and lowercase rules are rejected at startup, because such a rule
could never match a request and would silently leave the route at the default
price. A `{name}` placeholder matches one nonempty path segment, so
`GET /v1/reports/42` and `GET /v1/reports/43` both cost `$0.05` in this example.
Use ASCII letters, digits and underscores in placeholder names, starting with a
letter or underscore. Placeholders must fill the entire segment. Paths are
matched as URL-encoded strings, so a literal brace must be encoded as `%7B` or
`%7D`. Query strings do not affect pricing.

The proxy forwards the request path byte for byte, and many upstream servers
treat several spellings as one resource, so price lookup first puts the request
path in a canonical form: percent-escapes of unreserved characters are decoded
(`/v1/%70remium` is `/v1/premium`), the hex digits of other escapes are
upper-cased, repeated slashes are merged and a trailing slash is ignored
(`/v1//premium/` is `/v1/premium`). Rule paths are canonicalized the same way, so
two rules that differ only in spelling count as duplicates. Case still matters
(`/v1/Premium` is a different path) and encoded separators (`%2f`, `%5c`) are left
alone, because whether they separate segments depends on your upstream. If your
upstream resolves paths in other ways that this does not cover, use
`ROUTE_PRICES_REQUIRE_MATCH=true` so that only the listed paths can be paid for.

An exact path rule takes priority over a matching template for the same method.
Invalid rules, duplicate exact rules, and overlapping templates for the same
method fail at startup. By default, unmatched metered requests use `PRICE_USD`,
as do all metered requests when the array is empty or unset.

Set `ROUTE_PRICES_REQUIRE_MATCH=true` to expose only the methods and paths
configured in `ROUTE_PRICES_USD`. With the example above, `GET /v1/forecast`
and `GET /v1/reports/42` can be paid for. `POST /v1/forecast` and
`GET /v1/admin` return HTTP `404` with
`{"error":"not_found","message":"route not found"}` before payment verification,
upstream forwarding or settlement, including when a payment signature is supplied.
Exact paths keep priority over templates, and query strings do not affect matching.
`HEAD` and ordinary `OPTIONS` requests need their own rules. When CORS is enabled,
the outer middleware still answers browser preflights without contacting the
upstream; the actual request must match a rule. Free diagnostic and discovery
endpoints remain available.

The switch accepts only `true` or `false` and defaults to `false`. Enabling it
with an empty or unset rule list fails at startup. Use it to limit the proxy's
published routes and keep upstream authorization for user-specific permissions.

To tell buyers what a route returns before they pay, add a `description` and
`mime_type` to its rule:

```dotenv
ROUTE_PRICES_USD='[{"method":"GET","path":"/v1/reports/{id}","price":"0.05","description":"Download the PDF report","mime_type":"application/pdf"}]'
```

These optional fields set `resource.description` and `resource.mimeType` in
the `PAYMENT-REQUIRED` header. Omit either field to keep its default
(`SERVICE_DESCRIPTION` or `application/json`). Descriptions must be nonblank,
at most 500 UTF-8 bytes, and free of control characters. Use a concrete media
type such as `application/pdf` or `text/csv`, without parameters or wildcards.
This is metadata for buyers; the paid response still uses the upstream
response's content type.

Use `extra_payment_options` in a rule to set the alternatives for that route.
Omit the field to inherit `EXTRA_PAYMENT_OPTIONS`, use `[]` to offer only the
primary option, or provide an array of `{"network":"mainnet","price":"0.06"}`
objects to replace the defaults. The primary option stays first. Each extra uses
`mainnet` or `testnet` and a positive USD amount valid for that network's token.
An invalid local list prevents the service from starting. With strict matching
disabled, unmatched routes use `PRICE_USD` and `EXTRA_PAYMENT_OPTIONS`.

```dotenv
EXTRA_PAYMENT_OPTIONS=mainnet:0.002
ROUTE_PRICES_USD='[{"method":"GET","path":"/v1/forecast","price":"0.001"},{"method":"POST","path":"/v1/report","price":"0.05","extra_payment_options":[{"network":"mainnet","price":"0.06"}]}]'
```

With `KITE_NETWORK=testnet`, this example offers the forecast for `$0.001` on
testnet or `$0.002` on mainnet. The report costs `$0.05` on testnet or `$0.06`
on mainnet.

Configure the same price for each public path or method your upstream treats as
an alias of the same operation. Without pricing rules, the service follows
same-origin redirects allowed by the upstream client policy. With pricing rules,
it follows no redirects so each payment applies to the requested route. An
unfollowed redirect returns HTTP `502` and skips settlement. Configure the final
upstream URL to serve routes that would otherwise redirect. A `304 Not Modified`
response can still complete a paid conditional request.

The proxy buffers finite HTTP responses and does not tunnel upgraded connections.
An upstream `101 Switching Protocols` returns HTTP `502` without settlement or a
payment receipt; its upgrade headers are not passed to the buyer. This applies
to flat and route-specific pricing and to the library proxy used on its own.

## Rate Limiting

The service includes an in-memory token-bucket rate limiter that guards `/v1/*`
before payment verification. It is disabled by default and stores quotas separately
in each service process; restarting a process resets its buckets. Multiple replicas
do not share a global quota.

| Variable | Default | Description |
| --- | --- | --- |
| `RATE_LIMIT_RPS` | `0` | Finite, non-negative refill rate in requests per second; `0` disables limiting. Fractional rates are supported. |
| `RATE_LIMIT_BURST` | `RATE_LIMIT_RPS` | Finite, non-negative burst capacity, with an effective minimum of one token when enabled. |
| `RATE_LIMIT_TRUSTED_PROXIES` | Empty | Comma-separated proxy IP addresses or CIDRs (IPv4 or IPv6). Forwarding headers from other peers are ignored. |
| `RATE_LIMIT_MAX_CLIENTS` | `10000` | Maximum cached client IPs, an integer from `1` to `1000000`. |
| `RATE_LIMIT_IDLE_TIMEOUT_SECS` | `300` | Minimum idle time before a bucket can expire, an integer from `1` to `86400` seconds. |

All settings are validated at startup, including when limiting is disabled.

**Client identity and proxy migration.** By default, the client is the TCP peer IP;
changing `X-Forwarded-For` or `X-Real-IP` cannot create a new quota. Deployments that
previously relied on forwarding headers must explicitly trust their proxy addresses.
For example, when the service is reachable through a local reverse proxy:

```bash
RATE_LIMIT_RPS=10 RATE_LIMIT_BURST=20 \
  RATE_LIMIT_TRUSTED_PROXIES=127.0.0.1,::1 cargo run -p kite-x402-service
```

Only trust proxies you control, and configure them to append the actual connecting
peer to `X-Forwarded-For`, or overwrite the header with authoritative client data.
When the TCP peer is trusted, the service reads `X-Forwarded-For` from right to left,
across repeated header fields, stopping at the first untrusted address. Values to
its left cannot select the quota. `X-Real-IP` is used only when `X-Forwarded-For` is
absent and the TCP peer is trusted. Malformed trusted forwarding metadata returns
`400` with `{"error":"invalid_forwarded_ip"}` and `Cache-Control: no-store`; it
does not fall back to another header. IPv4-mapped IPv6 addresses share the matching
IPv4 quota.

**Capacity and expiry.** Both the client cache and its expiry index are bounded by
`RATE_LIMIT_MAX_CLIENTS`. A bucket expires only after the idle timeout **and** enough
time to refill completely, so a short timeout cannot reset a low-rate quota early.
Expired entries are reclaimed on requests, at most 64 per request. When the cache
is full, unknown clients receive `503` with
`{"error":"rate_limit_capacity_exceeded"}`, `Retry-After: 1`, and
`Cache-Control: no-store`. This retry value is a retry hint, not a guarantee that
capacity will be available in one second. Existing clients retain their quotas.

Clients exceeding their quota receive `429 Too Many Requests` with
`Retry-After: <seconds>`, `X-RateLimit-Limit`, `X-RateLimit-Remaining: 0`, and
`Cache-Control: no-store`. Successful admission also sets `X-RateLimit-Limit` and
`X-RateLimit-Remaining` on the response, including a payment challenge.
`X-RateLimit-Limit` reports the client's bucket capacity (`RATE_LIMIT_BURST`), not
the refill rate, and `X-RateLimit-Remaining` the whole tokens left after the
request — so `remaining` never exceeds `limit`, including when a deployment
configures a burst above its refill rate.
Rejected requests never contact the facilitator or upstream and incur no payment.
`/healthz`, `/livez`, and `/metrics` remain free and outside this limiter.

## Payment replay protection

Set `PAYMENT_REPLAY_CACHE_SIZE=10000` to enable process-local authorization replay
protection. Unset or blank values keep it disabled; configured values must be
integers from `1` to `1000000`, otherwise startup fails. The service retains
completed or uncertain authorizations for one hour after the operation ends.

The guard reserves an authorization atomically before verification. Concurrent
copies receive the existing `402` payment challenge without reaching the facilitator
or upstream. EIP-3009 identity includes the network, asset, authorizer and nonce,
so different payers can use the same nonce. Hex casing, signature variants, and
resource/extension metadata do not create a fresh structured authorization.
Payloads without this structure use their complete payment data and requirements
as an opaque identity instead of a bare nonce or signature.

| Outcome | Replay protection |
| --- | --- |
| Verification rejection, error, timeout, or cancellation | Release; the same authorization can be retried. |
| Protected handler returns a status >= 400 | Release; settlement is never attempted. |
| Any settlement attempt, including rejection, malformed response, or timeout | Retain conservatively; the authorization is not automatically reusable. |
| Cancellation or unwinding after entering the protected handler | Retain; the execution outcome may be unknown. |

Pending reservations never expire or get evicted. At cache capacity, new
authorizations receive `503`, `Cache-Control: no-store`, `Retry-After: 1`, and
`{"error":"payment_replay_capacity_exceeded"}` before any backend work. Existing
duplicates still receive `402`. Unpaid challenges and free health/diagnostic routes
remain available. The retry header is a hint, not a guarantee that a slot becomes
available after one second. Expired retained entries are reclaimed on admissions,
at most 64 per admission; both storage and the expiry index are capacity-bounded.
The requested key is checked first so an expired retained authorization is not
misreported as a replay merely because it is behind the cleanup batch. Reclaiming
that key uses one of the same 64 slots. Pending reservations and unrepresentable
retention deadlines remain protected.

This protection is local to one process, resets on restart, and ends after the
retention TTL. It does not replace on-chain authorization checks, provide a shared
cache across replicas, or guarantee exactly-once business effects. Transport errors
can leave an upstream operation's result unknown even when no settlement occurs.
Use a new authorization or reconcile an uncertain settlement rather than clearing
the guard to retry it blindly. Settlement is sent once: a timeout, malformed reply,
or server error can conceal a successful charge. Reconcile the original payment
before issuing another authorization. `FACILITATOR_SETTLE_RETRIES` must be 0;
nonzero legacy settings fail startup. `FACILITATOR_VERIFY_RETRIES` optionally
enables 0–5 bounded retries for transient verification failures (default 0).
The library's `RetryConfig` now applies only to verification.

The server returns paid content only when a successful settlement receipt
matches the selected payment network and includes a nonblank transaction ID.
A receipt that fails either check returns `402` with `success: false` and
`errorReason: invalid_settlement_receipt` in `PAYMENT-RESPONSE`. The reported
network and transaction are kept for reconciliation before signing again.

Use the final endpoint URL with the Python client. A `3xx` response stops
it at either request. If the signed request returns `3xx`, run the printed
reconciliation command before retrying.

The [Python test client](service/scripts/kite_x402_client.py) exits with `0`
only after receiving a payment challenge and a successful HTTP response with a
settlement receipt for the requested network and a 32-byte transaction hash.
Non-null optional `payer` and `amount` fields must match the original signed
authorization. Payer comparison is case-insensitive; amounts accept surrounding
whitespace and leading zeros as the server does. Missing or null fields retain
legacy compatibility and do not provide additional evidence. These checks reject
conflicting service reports; they do not verify the transaction on-chain.
When the client reports an unconfirmed settlement, reconcile the original
payment before signing another authorization.

With `EXTRA_PAYMENT_OPTIONS` or `ROUTE_PRICES_USD` the challenge can offer
several payment options. The Python test client pays the first one unless
`--network <CAIP-2>` names another (for example `--network eip155:2368` for
Kite testnet); a network the challenge does not offer stops the client
before it signs. If a network offers multiple token contracts, add
`--asset <EVM-address>` to select one explicitly; `--asset` requires
`--network` so the client cannot choose an asset from an unintended chain.
This filter works in paid and all quote modes and compares addresses without
case sensitivity. No single payment may cost more than **$1** unless you
raise the limit with `--max-usd` (or `X402_MAX_PAYMENT_USD`); `--max-usd 0`
removes it. When the cap is enabled, the client checks the network and token
contract before using the configured precision for USDC.e on Kite mainnet
or pieUSD on Kite testnet. It refuses to sign for other assets or for prices
above the cap. Use `--quote-only` to inspect the quoted asset and atomic amount.

For JSON requests, pass `--method POST --body '<JSON>'`. An explicit
`--body 'null'` sends the JSON literal `null` with `Content-Type: application/json`
on the initial request and the signed retry; omitting `--body` sends no body.
Quote-only mode preserves the same body without loading a payer key or signing.

### Reconcile an uncertain Kite payment

Before sending `PAYMENT-SIGNATURE`, the Python client prints a reconciliation
command to stderr with the original authorization's nonce and expected payment
details. Save that line and run the printed command if the signed request times
out or the settlement receipt is missing. It queries Kite RPC using public chain
data, without a private key or a new signature. To build the command manually:

```sh
python service/scripts/kite_x402_reconcile.py \
  --network eip155:2368 --asset 0x38129cf4CE5E183eFF248F42A7D345Bb1B47621A \
  --payer "$PAYER" --pay-to "$PAY_TO" --amount "$ATOMIC_AMOUNT" --nonce "$NONCE"
```

Use the original payer, recipient, nonce, and amount in atomic token units.
`--transaction <hash>` checks a known transaction directly. Otherwise the tool
searches the last 1,000 blocks by nonce. Use `--blocks` to change that window
(1–10,000), subject to provider limits. Kite's default mainnet endpoint does
not serve `eth_getLogs`. For mainnet nonce searches, set `--rpc-url` to a Kite
RPC endpoint that supports it. The command supports the USDC.e and pieUSD
contracts configured for this service.

| JSON `status` | Exit code | Meaning |
| --- | --- | --- |
| `confirmed` | 0 | A successful receipt pairs the nonce's authorization event with a transfer matching the token, payer, recipient, and amount. |
| `canceled` | 2 | A successful receipt contains the nonce's cancellation event. |
| `consumed_unverified` | 2 | The contract marks the nonce as consumed, but the query could not prove the expected payment or a cancellation. |
| `not_observed` | 2 | The contract has not consumed the nonce at `observed_block`. A pending settlement can still land. |

Each RPC request uses a 10-second connect and read timeout by default.
For slower providers, use `--rpc-timeout 30` (allowed range: 1–300 seconds).
The Python RPC helper streams each response and accepts at most 1 MiB of decoded
JSON, matching the service's RPC body limit. The actual decoded bytes are checked
even when `Content-Length` is missing, inaccurate, or describes a gzip body.
Oversized, incomplete, and invalid responses close the response and cannot
confirm a payment. This limit also covers the testnet smoke script's RPC
preflight and reconciliation; it does not bound paid HTTP endpoint responses.
Before reporting a transfer or cancellation, the Python verifier uses
`eth_getBlockByNumber` to check that the receipt's block hash matches the RPC's
current block at that height. A missing block or a different hash leaves the
result as `consumed_unverified`. RPC errors exit with code 1 and print a
diagnostic to stderr. The check reflects the RPC's current chain view; a later
reorganization can still change the result. A missing match
does not establish that it is safe to pay again. A confirmed transfer proves the
payment only. It does not show whether the upstream service fulfilled the request.

## Health, Liveness & Diagnostics

The service exposes endpoints outside `/v1/*` that are unmetered (free) and never invoke payment verification or settlement:

- **`GET /healthz`**: Liveness check; returns `{"ok": true, "network", "asset", "price"}` when the HTTP listener is operational. `network` is the CAIP-2 id, `asset` is the stablecoin symbol, and `price` is the configured USD price with a leading `$`.
- **`GET /.well-known/x402`**: Payment discovery for agents that should not have to request a paid route first; returns the protocol version, every network and asset the service accepts, the payee and the prices (see [Health and Readiness Probes](#health-and-readiness-probes)).
- **`GET /livez`**: Liveness probe; returns `{"status": "ok", "uptime_seconds": ...}`.
- **`GET /metrics`**: Operational diagnostics; returns a JSON snapshot of atomic counters:
  - `total_requests`: Lifetime total requests received.
  - `active_requests`: Currently in-flight concurrent requests.
  - `paid_challenges`: Count of `402 Payment Required` challenges issued.
  - `successful_requests`: Requests returning status < 400.
  - `server_errors`: Requests returning status >= 500.
  - `uptime_seconds`: Seconds elapsed since service startup.
  - `webhooks`: Aggregate webhook delivery metrics. `enabled` indicates whether
    `WEBHOOK_URLS` is configured; `queued` counts waiting deliveries, including
    retries; `in_flight` counts active HTTP attempts (unexpired delivery leases
    in PostgreSQL mode). In PostgreSQL mode both gauges describe the shared
    outbox and refresh every five seconds; do not sum them across replicas.
    `attempts_total`,
    `delivered_total`, `failed_attempts_total`, and `abandoned_total` are
    process-local cumulative counters. Failed attempts include attempts later
    abandoned. Abandoned deliveries include retry exhaustion, queue drops and
    event ID generation failures. The snapshot contains no endpoint URLs or
    payment event data. Counters reset when the process restarts.
- **`GET /metrics/prometheus`** serves process and payment metrics in Prometheus
  text format, plus [reconciliation and webhook metrics](#reconciliation-alerts)
  for the corresponding enabled features.
- **`GET /metrics/x402`**: JSON snapshot of the payment counters: requests, challenges issued, verification and settlement successes/failures, cumulative and mean settlement latency (ms) and the settlement success rate.
- **`GET /metrics/prometheus`**: Both sets of counters in the Prometheus text exposition format (`text/plain; version=0.0.4`), for scraping. Payment counters are monotonic counters (`kite_x402_requests_total`, `kite_x402_challenges_total`, `kite_x402_verifications_total{result}`, `kite_x402_settlements_total{result}`, and `kite_x402_settlement_latency_milliseconds_sum` / `_count`); process figures are prefixed `kite_x402_service_`. Mean settlement latency is `rate(..._sum[5m]) / rate(..._count[5m])`. Like the other diagnostics routes it is free and unauthenticated, so keep it on an internal network or behind your proxy if the figures are sensitive.

Set `X402_ROUTE_METRICS=true` to add
`kite_x402_route_challenges_total{method,route}` and
`kite_x402_route_settlements_total{method,route,result}` to the Prometheus
endpoint. Labels use the methods and paths from `ROUTE_PRICES_USD`. For
example, requests to `/v1/reports/42` and `/v1/reports/93` share the
`/v1/reports/{id}` label. An exact rule takes precedence over a template.
Requests using the default price contribute only to the service-wide counters.
Quote lookups do not emit challenges. The metrics endpoint is unauthenticated,
so restrict access at your proxy if configured route names are private.

To see failed settlements per route over the last five minutes:

```promql
sum by (method, route) (
  increase(kite_x402_route_settlements_total{result="failed"}[5m])
)
```

## Timeouts & Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `PAY_TO` | Required | Receiving wallet address on Kite (`0x` plus 40 hex characters). |
| `UPSTREAM_URL` | Required | Protected upstream `http` or `https` base URL without a query or fragment; invalid values stop startup. |
| `KITE_NETWORK` | `mainnet` | `mainnet` or `testnet`. |
| `PRICE_USD` | `0.001` | Default price per call in USD, e.g. `0.001` or `$0.001`. It may use at most the asset's decimals and must be an amount a uint256 can hold. |
| `ROUTE_PRICES_USD` | Empty | Optional JSON array of [route price overrides](#pricing-by-route). |
| `ROUTE_PRICES_REQUIRE_MATCH` | `false` | Accept only methods and paths in `ROUTE_PRICES_USD`; unmatched requests return `404` before payment processing. Requires at least one rule. Accepts `true` or `false`. |
| `X402_ROUTE_METRICS` | `false` | Expose payment challenge and settlement counts for configured pricing rules in `/metrics/prometheus`. Accepts `true` or `false`. |
| `X402_DISCOVERY_ROUTES` | Empty | Optional JSON array of concrete method/path pairs to list publicly in `/.well-known/x402`. Each pair must match a pricing rule. |
| `EXTRA_PAYMENT_OPTIONS` | *(unset)* | Comma-separated default alternatives, e.g. `testnet:0.002,mainnet:$0.05`. A route rule can replace or disable them. |
| `PORT` | `8402` | Port for the reverse proxy service (1..=65535; `0` is rejected at startup). |
| `FACILITATOR_URL` | `https://facilitator.pieverse.io/v2` | Kite facilitator URL (retaining `/v2`). |
| `UPSTREAM_TIMEOUT_MS` | `10000` | Upstream request timeout in milliseconds (100..=300000). |
| `FACILITATOR_TIMEOUT_MS` | `30000` | Facilitator verification/settlement timeout in milliseconds (100..=300000). |
| `UPSTREAM_AUTH_HEADER` | `Authorization` | Credential header injected into upstream calls; must be a valid header name when a credential is enabled. |
| `UPSTREAM_AUTH_VALUE` | Empty | Upstream secret credential (redacted from logs); invalid header values and non-Unicode credential settings fail startup. Blank disables injection. |
| `SERVICE_DESCRIPTION` | `Paid API access via Kite x402` | Resource description shown in the 402 challenge. |
| `SHUTDOWN_TIMEOUT_SECONDS` | `30` | Bounded graceful-shutdown window in seconds (1..=86400). |
| `CORS_ORIGIN` | Empty (disabled) | `*` for any origin, or a comma-separated allowlist; see [Browser CORS support](#browser-cors-support). |
| `RATE_LIMIT_RPS` | `0` (off) | Per-client requests per second. |
| `RATE_LIMIT_BURST` | `=RATE_LIMIT_RPS` | Token-bucket burst size. |
| `RATE_LIMIT_TRUSTED_PROXIES` | Empty | Comma-separated proxy IPs/CIDRs whose `X-Forwarded-For` is trusted for client identification. |
| `RATE_LIMIT_MAX_CLIENTS` | `10000` | Tracked client buckets (1..=1000000). |
| `RATE_LIMIT_IDLE_TIMEOUT_SECS` | `300` | Idle client bucket retention in seconds. |
| `MAX_CONCURRENT_REQUESTS` | `64` | Concurrency admission cap; excess requests queue. |
| `FACILITATOR_VERIFY_RETRIES` | `0` | Retries for facilitator verify on transient failures. |
| `FACILITATOR_VERIFY_BACKOFF_MS` | `150` | Backoff between verify retries in milliseconds. |
| `FACILITATOR_SETTLE_RETRIES` | `0` | Must be 0 — settlement is never retried (indeterminate outcomes stay visible). |
| `SETTLEMENT_QUERY_PORT` | Empty (off) | Enables [local settlement queries](#merchant-settlement-queries) on a separate IPv4 loopback port; must differ from `PORT`. |
| `SETTLEMENT_DATABASE_URL` | Empty (off) | PostgreSQL connection URL for the [shared settlement journal](#durable-settlement-and-automatic-reconciliation). |
| `SETTLEMENT_MAINNET_RPC_URL` / `SETTLEMENT_TESTNET_RPC_URL` | Kite public RPCs | Optional trusted JSON-RPC endpoints for automatic reconciliation. |
| `SETTLEMENT_LEDGER_CAPACITY` | Library default (5000) | Retained settlement attempts per process (100..=1000000); read even when queries are off, so an invalid value fails startup. |
| `FACILITATOR_HEALTH_INTERVAL_SECS` | Empty (off) | Background facilitator probe interval; 1..=86400 enables, 0 or empty keeps live per-request probes. |
| `WEBHOOK_URLS` | Empty (off) | Comma-separated `http(s)` endpoints (at most 16) that receive [payment webhooks](#payment-webhooks). |
| `WEBHOOK_SECRET` | Empty (unsigned) | HMAC-SHA256 signing key, at least 16 characters. Requires `WEBHOOK_URLS`. |
| `WEBHOOK_MAX_RETRIES` | `5` | Retries after the first attempt (0..=20). Requires `WEBHOOK_URLS`. |
| `PAYMENT_CLOCK_DRIFT_SECS` | Empty (off) | Enables the expiration guard with this clock-drift tolerance. |
| `PAYMENT_REPLAY_CACHE_SIZE` | Empty (off) | Enables nonce replay protection with this cache capacity (1..=1000000). |
| `SECURITY_CSP` | `default-src 'none'; frame-ancestors 'none'` | Content-Security-Policy header value. |
| `SECURITY_REFERRER_POLICY` | `strict-origin-when-cross-origin` | Referrer-Policy header value. |
| `SECURITY_HEADERS_ENABLED` | `true` | Set `false` to drop the security-header layer. |

Facilitator response bodies from verification, settlement, and readiness checks
are limited to 64 KiB, including HTTP error responses. The limit is enforced
while reading, even without a Content-Length header. Oversized responses are not
automatically retried; body transport errors are preserved. An unreadable settlement
response may conceal a successful charge: reconcile the original payment before
issuing another authorization. The library exposes this new failure as
`FacilitatorError::ResponseTooLarge`; exhaustive error matches must handle it.

### Check payment configuration before deployment

Run the service with `--check-config` using the same environment or `.env` file
as the deployment.

```sh
cargo run --locked -p kite-x402-service -- --check-config
```

The command checks the receiving address, Kite network, default and alternate
prices, route pricing rules, and public discovery routes. It applies the same
strict matching and option inheritance rules as the service. Global prices
must be valid even if every route overrides them, because `/.well-known/x402`
publishes the default pricing.

Exit code `0` confirms valid payment settings. Exit code `1` reports an invalid
setting or route rule on stderr. This check runs offline without binding a port
or connecting to the facilitator, upstream, or settlement database. Runtime
settings and external dependencies still require the usual deployment checks.

## Logging

The service and library use [`tracing`](https://crates.io/crates/tracing) for structured diagnostic and protocol logging.

JSON decoder diagnostics log only the error category and line/column, because a JSON type-error message can include rejected header values. Both `PAYMENT-SIGNATURE` and legacy `X-PAYMENT` use this decoder and keep the same rejection behavior.

Facilitator transport, non-success HTTP and malformed-response diagnostics omit URL credentials and remote body values. `FacilitatorClient` Debug and the example service's facilitator startup metadata use an endpoint copy without userinfo, query or fragment. Request errors retain their classification and source while omitting the request URL. `FacilitatorError` Display/Debug preserve the operation, HTTP status or transport category without including the remote body; the resulting unavailable-payment errors also avoid copying those values into buyer responses. Display retains the local readiness capability diagnostic when it contains only the fixed message and valid CAIP-2 network identifiers, so missing-network configuration remains actionable. Decoder logs retain category, line/column and byte count. The public `BadResponse.body` remains available for explicit inspection and may contain sensitive data: review it before logging or forwarding it. These changes preserve verification retries, single-attempt settlement and receipt checks. They do not sanitize valid protocol reason strings, path segments, arbitrary caller/source-chain logs or third-party logs.

The service startup event uses `upstream` with the existing safe `UpstreamConfig` Debug representation instead of a raw `upstream_url` string. It omits URL userinfo and redacts the configured auth value while retaining endpoint/path and non-secret configuration metadata. Startup rejects URLs with queries or fragments before this event and reports a fixed error without echoing the URL. The validated URL and credentials still reach the upstream client; path segments and third-party logs remain outside this protection.

The log level is configured via the standard `RUST_LOG` environment variable (defaults to `info` if unset):

```bash
# Standard informational logs
RUST_LOG=info cargo run

# Enable detailed protocol and payment flow logs
RUST_LOG=debug cargo run

# Scope debug logs to kite-x402 crates specifically
RUST_LOG=kite_x402_service=debug,kite_x402_axum=debug cargo run
```

- **`INFO`**: High-level lifecycle events (server startup, listening address, network/chain configuration, 402 challenge issuance, payment verification success, on-chain settlement success with transaction hash, graceful shutdown).
- **`DEBUG`**: Detailed diagnostic traces (payment requirements comparison, facilitator `/verify` and `/settle` requests, upstream proxy paths, HTTP header names, round-trip timings and status codes).
- **`WARN` / `ERROR`**: Client errors, payment signature decode failures, requirement mismatches, upstream errors, facilitator connectivity issues or settlement rejections.
- **HTTP header privacy**: The service's request and response header diagnostics record names only. Values are omitted for every header, including `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, all x402 payment headers, and custom credential headers. Repeated and binary header values receive the same protection. The request and response headers sent over HTTP are preserved.
- **Log fields**: Request diagnostics use `header_names`; response diagnostics use `response_header_names`. These replace the previous `headers` and `response_headers` fields containing full header maps. Method, request path, request ID, status, and latency remain available. The service `uri` field now contains the path without its query. Payment-gate and proxy URL metadata omit query strings, fragments and URL userinfo, including in upstream configuration `Debug` output; proxy transport errors omit their embedded request URL. Full resource URLs are still used for x402 binding and HTTP forwarding. Path segments, explicitly inspected facilitator response fields and logs produced by third-party libraries remain outside this protection.
- **`X-Request-Id` tracing**: Every request receives an `x-request-id` correlation identifier (echoing incoming alphanumeric headers or generating a unique `req-<timestamp>-<counter>` identifier). The request ID is attached to all outbound responses (including 402 challenges and error responses) and forwarded to the upstream API. Its value is logged separately as `request_id` for correlation.

## Security headers

The service wraps all responses (including `/healthz`, `/v1/*`, and 402 payment challenge responses) with defensive HTTP security headers to protect clients and webviews against MIME-sniffing, clickjacking, and XSS:

| Header | Default Value | Description |
| --- | --- | --- |
| `X-Content-Type-Options` | `nosniff` | Blocks MIME-type sniffing |
| `X-Frame-Options` | `DENY` | Prevents iframe embedding / clickjacking |
| `X-XSS-Protection` | `0` | Disables legacy buggy XSS auditor |
| `Referrer-Policy` | `strict-origin-when-cross-origin` | Protects referrer leakage across origins |
| `Content-Security-Policy` | `default-src 'none'; frame-ancestors 'none'` | Restricts executable resource loading |

Security headers are enabled by default and can be configured via environment variables:
- `SECURITY_HEADERS_ENABLED=false` to disable the middleware.
- `SECURITY_CSP="..."` to override the default Content-Security-Policy.
- `SECURITY_REFERRER_POLICY="..."` to configure a custom Referrer-Policy.


## Error Responses

The service emits structured JSON error bodies:

- **`404 Not Found`**: Returns `{"error": "not_found", "message": "route not found"}` for unknown paths outside `/v1/*` and `/healthz`.
- **`402 Payment Required`**: Issues standard x402 challenge with `PAYMENT-REQUIRED` headers.
- **`502 Bad Gateway`**: An unreachable upstream returns `{"error": "upstream unreachable"}`. An unfollowed upstream redirect returns `{"error": "upstream redirect was not followed"}`. The service skips settlement in both cases.

## Health and Readiness Probes

Paid proxy responses are finite and buffered up to 16 MiB before settlement.
An incomplete, oversized, or timed-out upstream body returns 502 without a
settlement call. Configure the upstream client's timeout to bound body reads.
This template does not support indefinite/SSE streams. Buffering verifies upstream
completion; it cannot guarantee that a disconnected buyer receives every byte.

The service exposes lightweight Kubernetes-compatible health endpoints outside the metered `/v1/*` namespace:

- **`GET /healthz`** (Liveness probe): Returns `200 OK` with `{"ok": true, "network", "asset", "price"}` immediately without contacting backends. Free and unmetered.
- **`GET /readyz`** checks x402 v2 `exact` support for every network offered by the paid routes. Each probe uses a single facilitator `/supported` request to check the primary network and applicable alternatives. Global alternatives are checked if an unmatched route can use the default price or if any route inherits them. The `networks` field lists the checked networks without duplicates. On success, `network` identifies the primary network.
  - Returns `200` when all checked networks are supported, or `503` when the response is unsuccessful, malformed, or missing support for a checked network. This checks advertised capabilities only. Confirm funded settlements separately.
  - By default, each readiness request runs a live check. Set `FACILITATOR_HEALTH_INTERVAL_SECS` (1 to 86400) to probe in the background and return the cached result with its Unix `checked_at` timestamp. Until the first probe completes, `/readyz` returns `503` with `status` set to `not_ready` and `facilitator` set to `pending`. `/healthz` remains available during this wait.

- **`GET /.well-known/x402`** (Payment discovery): Returns `200 OK` with the service's payment surface, so a client can learn what it accepts without requesting a paid route first. It is built from configuration only — no facilitator or upstream call — and is sent with `Cache-Control: no-store`:

  ```json
  {
    "x402Version": 2,
    "scheme": "exact",
    "networks": ["eip155:2368", "eip155:2366"],
    "assets": [
      {
        "network": "eip155:2368",
        "address": "0x38129cf4CE5E183eFF248F42A7D345Bb1B47621A",
        "symbol": "pieUSD",
        "decimals": 18,
        "name": "pieUSD",
        "version": "1"
      }
    ],
    "payTo": "0x…",
    "price": "$0.01",
    "description": "Paid API access via Kite x402",
    "quote": {
      "endpoint": "/.well-known/x402/quote",
      "parameters": ["method", "path"]
    },
    "extraPaymentOptions": [{ "network": "eip155:2366", "price": "$0.002" }]
  }
  ```

  - `networks` and `assets` list the primary `KITE_NETWORK` first and then every network named in `EXTRA_PAYMENT_OPTIONS`, each once. An `assets` entry carries the token contract, its symbol and decimals, and the EIP-712 domain name and version the facilitator checks.
  - `price` is `PRICE_USD` and `extraPaymentOptions` mirrors `EXTRA_PAYMENT_OPTIONS`; the latter is absent when none is configured. Where the document and the 402 challenge both have a field, the key is the same.
  - `quote` names the endpoint described below and the two query parameters it takes, so an agent can resolve the price of a concrete operation without provoking a `402` on a paid route first. The endpoint is registered from the same constant the document publishes.
  - `routes` lists the method and path pairs explicitly configured in `X402_DISCOVERY_ROUTES`. The field is omitted when the list is empty.
  - This document shows default prices. For a specific operation, query the route quote below.

  To publish selected operations from the [pricing rules](#pricing-by-route),
  set a list like this in the service environment:

  ```dotenv
  X402_DISCOVERY_ROUTES='[{"method":"GET","path":"/v1/forecast"},{"method":"GET","path":"/v1/reports/42"}]'
  ```

  Each pair must use an uppercase method and a concrete, URL-encoded path with
  no query string. For a template such as `/v1/reports/{id}`, supply a public
  example such as `/v1/reports/42`. Startup and `--check-config` reject invalid
  pairs, duplicates, and pairs that do not match an explicit pricing rule.
  Agents can pass either pair directly to the quote endpoint. This list
  controls what discovery displays. Request admission still follows the
  service's route and upstream authorization settings.

- **`GET /.well-known/x402/quote`** returns the configured payment options for a supplied HTTP method and path. For example, request a quote for the `POST /v1/report` operation in [Pricing by route](#pricing-by-route):

  ```sh
  curl --fail-with-body --get 'http://localhost:8402/.well-known/x402/quote' \
    --data-urlencode 'method=POST' \
    --data-urlencode 'path=/v1/report'
  ```

  Use an uppercase HTTP method and a concrete URL-encoded `/v1/` path. Omit
  the target's query string because it does not affect pricing. The response
  includes `x402Version`, `method`, `path`, and `accepts`. The ordered `accepts`
  array uses the same payment requirements as a `402` challenge, including the
  amount in atomic units, network, asset, and recipient. The service computes
  the quote from configuration and serves it with `Cache-Control: no-store`.

  Invalid parameters return `400`. With strict matching enabled, an unlisted
  method and path return `404`. Otherwise, an unmatched route gets the default
  payment options. A quote describes gate pricing and does not check whether
  the upstream implements the operation. Invalid configured pricing returns
  `500`. The quote does not invoke the upstream, verify a signature, or settle
  a payment.

## Payment webhooks

Set `WEBHOOK_URLS` to receive settlement notifications. The service queues one
event with a separate delivery per configured URL. Background workers send it
as a `POST` with a JSON body:

```json
{"event_id": "evt_...", "event_type": "payment_settled", "timestamp_ms": 1700000000000,
 "payer": "0x...", "network": "eip155:2368", "amount_atomic": "1000",
 "tx_hash": "0x...", "request_path": null}
```

`event_type` is `payment_settled` for a successful settlement and
`payment_failed` for anything else, including attempts whose on-chain outcome
is unknown (reconcile those before retrying a payment). Unpaid challenges and
rejected verifications do not reach settlement and send nothing.

Every delivery carries `X-Kite-Delivery-Id` (unique to that delivery across
service instances and stable across its retries), `X-Kite-Event-Id` (shared by
all URLs of one event) and `X-Kite-Timestamp`
(Unix seconds). With `WEBHOOK_SECRET` set it also carries
`X-Kite-Signature: v1=<hex>`, the HMAC-SHA256 of `"{timestamp}.{raw body}"`.
Verify it over the **raw** body bytes and reject old timestamps to stop replays:

```python
import hashlib, hmac, time

def verify(secret: str, timestamp: str, body: bytes, header: str, tolerance=300) -> bool:
    if abs(time.time() - int(timestamp)) > tolerance:
        return False
    expected = "v1=" + hmac.new(secret.encode(), timestamp.encode() + b"." + body,
                                hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, header)
```

Any `2xx` answer counts as delivered. Other statuses and network errors are
retried with exponential backoff (500 ms, doubling, capped at one hour) up to
`WEBHOOK_MAX_RETRIES` times, then abandoned. Redirects are **not** followed and
each request times out after 10 seconds. Deliveries are at-least-once: make your
receiver idempotent on `X-Kite-Delivery-Id`. Store and compare the full header
as an opaque string. Before upgrading the sender, update receivers that parse
it as an integer to accept both earlier numeric IDs and the new string IDs.

The worker and SDK `deliver_next` start the retry delay after the HTTP attempt
finishes, so a slow receiver does not consume its own backoff while the request
is in flight. Delivery records' `last_attempt_ms` is the completion time; the
request's signing timestamp is still captured before sending. The explicit-clock
`deliver_next_at` API keeps the supplied time for scheduling, signing and result
records to support deterministic tests.

**Memory mode** (no `SETTLEMENT_DATABASE_URL`): the queue lives in memory,
and a full queue drops its oldest entries. During
[graceful shutdown](#bounded-graceful-shutdown), the service finishes active and
due webhook deliveries within the shutdown window. Pending deliveries are lost
when the process exits.
If an active worker is stopped, its shutdown sender is dropped, or its task is
aborted, interrupted HTTP attempts release their target claims. Each interruption
counts as a failed attempt under the configured retry budget; exhausted deliveries
are recorded as abandoned. A replacement worker using the same dispatcher can retry
queued work with its original delivery/event IDs. Cancellation cannot undo a request
already received, so receivers must still deduplicate. This does not persist the queue
across process exits or change the graceful worker's shutdown deadline.

**PostgreSQL mode** (`SETTLEMENT_DATABASE_URL` and `WEBHOOK_URLS` are both
set; requires PostgreSQL 13+): the service commits the facilitator outcome
and one outbox delivery per configured target in the same database transaction.
If that commit fails, it does not return payment success or fall back to the
in-memory queue. `payment_settled` still means the facilitator reported a
valid success; it does not wait for chain confirmation. Background
reconciliation does not emit a second event,
and existing journal rows are not backfilled. If a process dies before it
commits a facilitator outcome, there is no event for that outcome.

Replicas claim pending deliveries with a 30-second database lease, then POST
without holding a transaction open. If a process dies before recording the
result, another replica can retry the same body and IDs after the lease expires.
Only completed and recorded attempts count towards the persisted retry budget.
A receiver can still see a duplicate if it accepted a POST before the worker
died or lost the database connection. During graceful shutdown the worker
finishes active attempts within the service deadline and leaves pending work
in PostgreSQL. There is no ordering guarantee across replicas.

Use the same `WEBHOOK_URLS` and signing configuration on all replicas sharing
a settlement schema. PostgreSQL stores a SHA-256 fingerprint of each target,
not its URL or signing secret. Removing or changing a URL leaves its old deliveries
pending until a replica with the original URL drains them. New URLs receive new
events only. The retry limit is captured when the event is queued; each attempt
uses the signing secret configured on its worker at send time. Roll out receiver
support for a rotated secret before changing the sender. An older binary still
uses the memory queue for requests it serves, so complete the rollout to get
transactional delivery for all new outcomes.

The outbox retains delivered and abandoned rows for audit; it has no automatic
retention or queue-size cap. Monitor database growth and archive or delete
completed events according to your retention policy. Only remove an event whose
deliveries are all terminal (`outcome` is `delivered` or `abandoned` and
`finished_at` is set); deleting the event from `kite_x402_webhook_event_v1`
cascades to its deliveries without deleting the settlement journal entry.

Run `cargo test -p kite-x402-axum --locked --test webhook_interruption` for the
localhost HTTP regression scenarios, alongside the normal workspace checks. They
exercise worker stop/abort, retry exhaustion, replacement-worker ID stability and
successful/unclaimed controls without any wallet, public RPC or payment.

Use a `https` URL: the payload contains the payer address and amount, and
startup warns about plain `http` to non-loopback hosts. The library exposes the
same pieces (`WebhookDispatcher`, `run_delivery_worker`, `sign_payload`,
`verify_signature_at`) for use outside this service.

Webhook configuration and delivery-record `Debug` output show `target_origins`
or `target_origin` (scheme, host and port) instead of full target URLs. This also
applies to parsed service settings and nested dispatcher queue/history diagnostics.
Userinfo, path, query and fragment are omitted because webhook access tokens can
occur in any of those components. Invalid or unsupported target strings produce a
fixed placeholder. The original targets remain unchanged for delivery, cloning and
explicit field access/serialization; handle those values as sensitive data.
Other payload fields and caller-supplied error strings are outside this protection.

## Browser CORS support

The wrapper service supports Cross-Origin Resource Sharing (CORS) for web frontends, browser-based agents, and sandbox environments:

- **Configuration**: Set `CORS_ORIGIN="*"` to allow any origin, or provide a comma-separated list of allowed origins (e.g. `https://app.kiteai.com,http://localhost:3000`).
- **Zero overhead when disabled**: When `CORS_ORIGIN` is unset (default), CORS middleware is not registered, ensuring zero overhead and complete backward compatibility.
- **Safe preflight handling**: Browser preflight `OPTIONS` requests receive `204 No Content` with appropriate allow headers without triggering 402 challenges or charging buyers. A preflight includes both `Origin` and `Access-Control-Request-Method`, as defined by the [Fetch Standard](https://fetch.spec.whatwg.org/#http-requests). Ordinary `OPTIONS` requests without the request-method header continue through normal routing and payment checks, including strict-route `404` responses.
- **Header exposure**: Automatically exposes `Payment-Required`, `Payment-Response`, `X-Payment`, `Payment-Signature`, and `Retry-After` via `Access-Control-Expose-Headers`, allowing browser `fetch()` calls to read 402 challenge parameters and settlement receipts.

## Concurrency Admission Control

The service provides built-in concurrency admission control for metered `/v1/*` requests using a semaphore:

- Configured via the `MAX_CONCURRENT_REQUESTS` environment variable (defaults to `64`, accepts integers from `1` to `10000`).
- If inbound concurrency exceeds the limit, incoming metered requests are immediately rejected with `503 Service Unavailable`, `Retry-After: 1`, `Cache-Control: no-store`, and JSON `{"error": "service_busy"}` before any facilitator verification or upstream proxying takes place.
- Requests outside `/v1/*` (such as `/healthz`) do not consume concurrency slots and remain accessible during load spikes.

## Bounded graceful shutdown

`SHUTDOWN_TIMEOUT_SECONDS` bounds draining after `SIGTERM` or Ctrl+C (default
`30`, valid range `1..=86400` seconds). It does not limit normal server uptime.
The server stops accepting connections and lets in-flight requests finish their
upstream processing and settlement. Once HTTP requests finish, the webhook
worker finishes active and due deliveries using the time left in the same
window. Retries keep their normal backoff, and the worker exits when there is
only future retry work. If the deadline expires, the process exits. Settlement
still requires a completed response. If the process exits during settlement,
reconcile the outcome before retrying.

Security headers continue to use the existing configurable middleware described
above; no duplicate response-header layer is installed.

## Running the tests

```bash
cargo test --workspace
```

The suite grows with every feature PR, so this README does not repeat test counts; `cargo test --workspace` prints the current ones. It is organized in three layers:

- **Unit tests**, inside `src/` next to the code they cover, `#[cfg(test)]`:
  - `kite-x402-axum/src/kite.rs` — network constants and the `$0.001`-style
    price parser (decimal edge cases, decimals-per-asset limits, integer
    math has no float rounding error).
  - `kite-x402-axum/src/types.rs` / `wire.rs` — x402 wire-type
    (de)serialization (camelCase field names, optional fields, rejecting
    malformed JSON) and the base64 header encode/decode round trip
    (URL-safe alphabet and missing padding are both rejected).
  - `kite-x402-axum/src/facilitator.rs` — the facilitator HTTP client
    against an in-process fake server: request shape, response parsing,
    non-200 status and unparseable-body error mapping, connection-refused
    and timeout behavior.
  - `kite-x402-axum/src/middleware.rs` — every branch that returns
    *before* the facilitator is called (missing header, undecodable
    header, requirements mismatch, invalid `PRICE_USD`), proven by
    wrapping the gate around a counting stub inner service.
  - `kite-x402-axum/src/proxy.rs` — the request-body size cap, hop-by-hop
    header list, and credential redaction in `Debug` output.
  - `service/src/main.rs` — `env_or`'s trimming/blank/fallback behavior
    and the request logger passing every response through unchanged.
- **Integration tests**, in `kite-x402-axum/tests/`, exercising the
  library's public API against real (mock) HTTP servers over localhost —
  no part of the request path is stubbed out:
  - `middleware.rs` *(pre-existing)* — the original core-flow checks.
  - `payment_flow.rs` — the full challenge → verify → settle contract:
    header/requirements validation (every field of a tampered
    `PaymentRequirements` is individually checked), every facilitator
    verify/settle outcome (invalid, down, slow/timeout, malformed body),
    that settlement only ever follows a sub-400 upstream response, and
    concurrent-request safety (25 simultaneous paid requests are each
    settled exactly once).
  - `proxy_forwarding.rs` — what the upstream actually receives (method,
    path, query, headers, body, byte-for-byte) and what the client gets
    back (status, headers, large/streamed bodies), hop-by-hop stripping,
    credential injection and override, and failure modes (unreachable/slow
    upstream, oversized request body).
  - `proxy_regressions.rs` — see below.
- **End-to-end tests**, in `service/tests/e2e.rs`, spawning the
  **actual `kite-x402-service` binary** as a child process (configured
  purely through environment variables, as in a real deployment) and
  talking to it over real TCP with a real HTTP client: the full pay-per-call
  flow, every money-safety rule (no charge on a failed upstream, rejected
  payment, or failed settlement), environment-variable parsing and
  defaults, startup failures (`PAY_TO`/`UPSTREAM_URL` missing, bad
  `KITE_NETWORK`, unparseable or taken `PORT`) with their exit codes, and
  graceful shutdown on `SIGTERM` (an in-flight paid request is allowed to
  finish, and settle, before the process exits).

The service process harness clears the inherited environment before applying
each test's settings. On Windows it restores only `SystemRoot`, which the
socket provider needs; host payment, database and credential settings remain
excluded. A Windows subprocess regression supplies invalid host payment and
database settings, then checks a real health request and mocked paid flow.

For a faster inner loop, run just the library's unit + integration tests
(skips compiling and spawning the service binary that `service/tests/e2e.rs`
needs):

```bash
cargo test -p kite-x402-axum
```

### Proxy regression tests

`kite-x402-axum/tests/proxy_regressions.rs` pins down defects that were found
in the reverse proxy and then fixed; each test's doc comment says what used to
go wrong:

1. **`/v1` was stripped twice.** The router's `nest("/v1", ..)` already removes
   the prefix, so `/v1/v1/orders` reached the upstream as `/orders`. The proxy
   now strips nothing itself when it runs under `Router::nest` (it checks for
   axum's `NestedPath`), and strips exactly one whole `/v1` segment otherwise.
2. **`content-encoding` was dropped from a still-encoded body.** The header is
   now passed through, since nothing in the proxy decompresses.
3. **The legacy `X-PAYMENT` header reached the upstream.** Both payment
   headers are now removed before forwarding.
4. **An injected credential followed cross-host redirects.** For flat pricing,
   the service uses `proxy::same_origin_redirect_policy()` to restrict the hops
   the upstream client follows. The paid service returns `502` without settling
   if it receives an unfollowed redirect. Use the same policy when supplying
   your own `reqwest::Client` to the library proxy.
5. **Dot segments could climb out of the upstream base path.** With
   `UPSTREAM_URL=https://host/public`, a request for `/v1/../secret` (or
   `%2e%2e`) used to be forwarded to `/secret` with the credential attached.
   Such paths are now rejected with `400`, which the payment gate never settles.

See [`TODO.md`](TODO.md) for other known follow-ups (an upstream
SDK-disagreement decision that may need revisiting, a live testnet run, etc.).

### Merchant settlement queries

Set `SETTLEMENT_QUERY_PORT=8412` to enable the query listener on
`127.0.0.1:8412`. It must differ from `PORT`: the gate already binds
`0.0.0.0:PORT`, which covers loopback, so a shared number cannot bind and the
service now refuses to start with a message naming both variables instead of a
socket error. This also enables in-memory recording when the database
URL is unset. Use the numeric address in requests. The
listener only accepts the configured loopback address and port as the HTTP
host. In a container, run the query from within its network namespace. Local
processes that can reach the listener can read the records. Enable this port
only in a trusted network namespace.

```sh
curl --fail-with-body 'http://127.0.0.1:8412/settlements?limit=20'
curl --fail-with-body "http://127.0.0.1:8412/settlements/eip155:2368/$TX_HASH"
curl --fail-with-body 'http://127.0.0.1:8412/settlements?status=settling&since=1700000000&before=1700086400'
curl --fail-with-body 'http://127.0.0.1:8412/settlements/id/42'
```

`GET /settlements` returns a JSON array, newest entries first. `limit` defaults
to 20 and accepts 1 through 100. Filter by an exact `status` and by Unix
timestamps in whole seconds with `since` (inclusive) and `before` (exclusive).
The filters apply before `limit`, using the record's `timestamp_secs`. In
PostgreSQL mode this is the last status update time. In memory it is the
time the outcome was recorded. Memory mode lists `reported_success` and
`unconfirmed`. PostgreSQL mode lists the statuses in the table below.

When more matching records are available, the response includes an
`X-Next-Cursor` header. Pass its value as the `cursor` query parameter on the
same endpoint with the same `status`, `since`, and `before` filters. `limit`
may change between requests. The header is absent on the final or empty page.
Treat the cursor as an opaque value. Malformed cursors and cursors from a
different storage mode return `400`.

```sh
curl --fail-with-body -i 'http://127.0.0.1:8412/settlements?limit=20&status=reported_success'
# Set NEXT_CURSOR to the X-Next-Cursor value returned above.
curl --fail-with-body -G 'http://127.0.0.1:8412/settlements' \
  --data-urlencode "cursor=$NEXT_CURSOR" --data-urlencode 'status=reported_success' \
  --data-urlencode 'limit=20'
```

Each page reflects the ledger when queried. Status updates can move entries
above the cursor before you reach them. In-memory entries can also be evicted
between pages, and in-memory cursors apply only to the running instance that
issued them.

`GET /settlements/{network}/{transaction}` returns one record for an `eip155`
chain ID and a 32-byte `0x` transaction hash. With PostgreSQL,
`GET /settlements/id/{id}` looks up the stable numeric ID returned by the list,
including attempts whose transaction hash is still unknown.
Invalid input returns `400`, an unrecognized host returns `403`, and a missing
record returns `404`. Responses use `Cache-Control: no-store`.

Each record contains `network`, `transaction`, `payer`, `pay_to`,
`amount_atomic`, `timestamp_secs`, and `status`. `transaction` is `null` if
the facilitator supplied no hash. Amounts are decimal strings, or `null` if
the amount is unknown. `asset` identifies the token contract. `reported_success`
means the service accepted a successful receipt. `unconfirmed` covers
rejections, incomplete receipts, and unknown outcomes such as timeouts.

When a Kite EIP-3009 attempt is `unconfirmed` and has no transaction hash,
`GET /settlements` includes a `reconciliation` object if the service has all
the original authorization details. It contains `network`, `asset`, `payer`,
`pay_to`, `amount_atomic`, and `nonce`. The nested amount is the full decimal
amount from the signed authorization, including amounts above the ledger's
`u64` limit. The object carries no payment signature. It is omitted if the
original authorization is incomplete or uses a different payment format.

Select the attempt you want to check and copy its `reconciliation` fields into
this command to check the observed chain state by nonce. See [reconciliation
results](#reconcile-an-uncertain-kite-payment) for the possible outcomes.
Reconcile an unknown outcome before retrying.

```sh
python service/scripts/kite_x402_reconcile.py \
  --network "$NETWORK" --asset "$ASSET" --payer "$PAYER" \
  --pay-to "$PAY_TO" --amount "$AMOUNT_ATOMIC" --nonce "$NONCE"
```

The ledger retains up to 5,000 entries per process by default and clears on
restart; the oldest entries are evicted first. Set `SETTLEMENT_LEDGER_CAPACITY`
(100 through 1,000,000 — the library keeps at least 100) to bound it to what your
memory budget or reconciliation window needs. Requests that never reach
settlement create no record. To disable recording and querying, unset the port
and restart the service.

`GET /settlements/summary` includes `status_counts` with separate counts for
each status. In PostgreSQL mode `failed_count` counts `upstream_failed`,
`canceled`, and `transfer_mismatch`. Attempts in `settling` appear in
`status_counts.settling` while they await a result. In memory mode
`failed_count` retains its original meaning and counts all `unconfirmed`
records. Use `status_counts.confirmed` for the count backed by chain proof.
`successful_count` and `volumes` include both `reported_success` and
`confirmed`. Use `reported_success_volumes` for accepted facilitator receipts
awaiting chain verification and `confirmed_volumes` for chain-confirmed volume.
Each array groups amounts by `network` and `asset` and uses a decimal
`amount_atomic` string in that token's atomic units. A confirmation moves the
amount between the two arrays without changing the combined total. Memory mode
reports all successful volume in `reported_success_volumes` and returns an empty
`confirmed_volumes` array.

### Durable settlement and automatic reconciliation

Set `SETTLEMENT_DATABASE_URL` to a PostgreSQL connection URL. Point all
replicas of the same service at the same database and schema. The service
initializes its tables and indexes at startup, so the database role needs
schema creation privileges on the selected schema. Use `sslmode=verify-full`
for production connections with a trusted certificate. The query port is
optional and remains on loopback when enabled.

A unique database constraint reserves each `(network, asset, payer, nonce)`
across replicas. The verification lease expires after five minutes. Once the
upstream handler starts, the authorization stays reserved, including after
an upstream failure or interrupted request. A duplicate returns `409` with
`payment_authorization_already_reserved`. If the database or the selected
chain RPC is unavailable before upstream execution, the service returns `503`
with `settlement_store_unavailable`. A database failure while saving the
facilitator response returns `402` with `settlement_outcome_unconfirmed`.

The service stores a chain scan starting block and commits the settlement
intent before calling `/settle`. Each replica can run the read-only worker.
For `settling` attempts it resumes from the saved block and checks the
matching authorization event and transfer in the receipt. A valid facilitator
success still releases the upstream response immediately. The worker checks
`reported_success` attempts by their saved transaction hash, including rows
recorded by older versions. Both paths wait for 12 blocks after the receipt
block and check that the RPC's canonical block at that height matches the
receipt's block hash before resolving an attempt.

Missing, shallow, or inconsistent RPC evidence leaves the attempt pending for
retry. A sufficiently deep canonical receipt that reverted or does not prove
the expected payment moves a reported success to `transfer_mismatch` (or
`canceled` if it proves cancellation). These entries no longer count towards
successful volume. Use a trusted RPC endpoint with historical logs and receipts
if the default endpoints do not cover an outage. The worker never resubmits payment.

Supplied receipt-log indices must be valid JSON-RPC quantities. When the
matching transfer provides an index, it must immediately follow the
authorization's block-global index; array adjacency alone cannot override a
contradiction. Omitted optional indices retain compatibility with older RPC
responses, without implying stronger evidence for the missing fields.

The durable query adds an `id` and these statuses:

| Status | Meaning |
|---|---|
| `executing` | The handler started. Check the upstream outcome if this stays unchanged after restart. |
| `upstream_failed` | The handler returned an error and the service skipped settlement. |
| `settling` | The attempt awaits a valid receipt or chain proof. Query results include the reconciliation fields. |
| `reported_success` | The service accepted the facilitator's success receipt and chain verification is pending. |
| `confirmed` | The worker verified the authorization and matching on-chain transfer. |
| `canceled` / `transfer_mismatch` | The chain proved cancellation, or the receipt failed to prove the expected payment. |

The database retains execution fences and settlement history across restarts.
Back it up and monitor pending attempts and storage growth. Existing
in-memory records do not migrate. The PostgreSQL end-to-end test uses a
separate schema and mock upstream, facilitator, and RPC endpoints:

```sh
SETTLEMENT_TEST_DATABASE_URL=postgres://kite:password@127.0.0.1:5432/kite \
  cargo test -p kite-x402-service --locked --test e2e durable_settlement -- --ignored --test-threads=1
```

### Reconciliation alerts

Scrape `/metrics/prometheus` on each service replica. Use one Prometheus `job`
per logical service and shared settlement schema. The example rules group by
`job` and use the maximum age across replicas because they share the same journal.

With `SETTLEMENT_DATABASE_URL` configured, the service samples PostgreSQL
every five seconds in the background. The scrape reads the cached sample.

| Metric | Meaning |
| --- | --- |
| `kite_x402_reconciliation_pending` | Number of journal records in `settling`. |
| `kite_x402_reconciliation_oldest_pending_age_seconds` | Seconds since the oldest pending attempt entered `settling`, or zero when the queue is empty. Records created before this metric use their last status update as an estimate. |
| `kite_x402_reconciliation_snapshot_up` | `1` after a successful database sample and `0` before the first sample or after a collection failure. The pending count and age are omitted when this is `0`. |
| `kite_x402_reconciliation_rpc_errors_total` | Process-local counter of background reconciliation scans that failed to query or validate chain RPC data. |
| `kite_x402_webhook_queued` | Gauge: deliveries awaiting a send or retry (shared across replicas in PostgreSQL mode). Exposed when `WEBHOOK_URLS` is configured. |
| `kite_x402_webhook_in_flight` | Gauge: deliveries being sent (shared leases in PostgreSQL mode). |
| `kite_x402_webhook_attempts_total` | Process-local counter of completed HTTP delivery attempts. |
| `kite_x402_webhook_delivered_total` | Process-local counter of deliveries the receiver accepted with a 2xx response. |
| `kite_x402_webhook_failed_attempts_total` | Process-local counter of failed attempts, including attempts that were later abandoned. |
| `kite_x402_webhook_abandoned_total` | Process-local counter of deliveries abandoned after retry exhaustion, a queue capacity drop, or an event ID generation failure. |

The webhook figures are per replica and reset on restart, so use `increase()` or `rate()` and aggregate across replicas with `sum by (job)`. For example, the share of attempts failing over ten minutes is `sum(increase(kite_x402_webhook_failed_attempts_total[10m])) / clamp_min(sum(increase(kite_x402_webhook_attempts_total[10m])), 1)`.

Add [`monitoring/alerts.yml`](monitoring/alerts.yml) to Prometheus `rule_files`
and configure an Alertmanager receiver for notifications. The example rules
fire when the oldest pending settlement stays above 15 minutes for 5 minutes,
or when any webhook delivery has been abandoned in the past 10 minutes. Adjust
the time thresholds for your deployment. If the settlement alert fires, list
the affected records with `GET /settlements?status=settling` on the local
settlement query port and check the reconciliation worker logs.

```sh
promtool check rules monitoring/alerts.yml
promtool test rules monitoring/alerts.test.yml
```

### Paying the service end to end, no Passport agent needed

The [Passport release check](#passport-testnet-release-acceptance) uses an
approved testnet spending session. For everything short of on-chain settlement you can pay the
real service binary locally with any x402 client. The
[kx402](https://github.com/wilsonqc223/kite-x402-client) toolkit ships a
one-command harness that starts a mock facilitator and upstream, launches
this service exactly as a deployment would (pure env vars), and pays it
with a real EIP-3009 signature:

```bash
git clone https://github.com/wilsonqc223/kite-x402-client
cd kite-x402-client
go run ./examples/e2e-axum-service -bin ../kite-x402-axum/target/release/kite-x402-service
```

The signature format is the same one the live facilitator at
`facilitator.pieverse.io/v2` verifies (see that repo's
`examples/facilitator-livecheck`), so a green run here means only the
on-chain funds transfer is left untested.

The Python client uses a 75-second read timeout for the signed request to
allow time for verification, upstream processing, and settlement. Use
`--payment-timeout SECONDS` (1–3600) to match your deployment. The unsigned
challenge and connection timeouts are 30 seconds. If the signed request times
out, use the printed reconciliation command to check the original authorization
before attempting another payment.

The client exits successfully only with an HTTP 2xx response and a matching
successful settlement receipt. An informational response such as HTTP 103 does
not confirm that the paid operation completed, even if it includes a settlement
header. Reconcile the original authorization before retrying; the client does
not send another payment automatically.

Add `--verify-on-chain` when the command must also verify the Kite transaction
receipt. After the paid HTTP response, the client performs read-only RPC calls
and exits successfully only when the receipt contains the original EIP-3009
authorization and the immediately following token transfer matches its payer,
recipient, and amount. The option supports the configured Kite networks and
token contracts only. Use `--rpc-url` to override the network RPC or
`--rpc-timeout` to set its 1–300 second timeout. This check is disabled by
default; requests without the option keep their existing behavior.

If the RPC is unavailable, the receipt is not yet visible, or the chain data
does not confirm the exact transfer, the client returns an error. Use the
reconciliation command printed with `--transaction` to look up the hash from
the settlement receipt directly before retrying. The client does not send
another paid request.

### Inspect a route's payment quote

With `requests` installed, run the Python client against a running wrapper
to read the price advertised for the target method and URL. Quote-only mode
does not import `eth-account`; install that additional dependency for signed
payments. A missing signing dependency stops paid mode before any HTTP request:

```bash
python -m pip install requests
python service/scripts/kite_x402_client.py --quote-only \
  --url 'http://localhost:8402/v1/forecast?latitude=52.52&longitude=13.41' \
  --network eip155:2368 --asset 0x38129cf4CE5E183eFF248F42A7D345Bb1B47621A
```

The command sends the requested method and optional JSON `--body` once without
a payment header. On a valid x402 v2 `exact` challenge it prints the selected
option's `network`, `asset`, `amount` in atomic token units, and `payTo`. For
example, `50000000000000000` atomic units represent `0.05` pieUSD on Kite testnet.
Without `--network`, the client shows the first advertised option. The command
needs no payer key and skips the `--max-usd` payment cap. Redirects, missing
challenges, and invalid quotes return a nonzero status. Use a target and method
you are prepared to invoke, since the request still reaches the target.
When a network advertises multiple assets, pass both `--network` and
`--asset` to inspect the exact token option.

For this Axum wrapper, use `--read-only-quote` to look up a configured price
without calling the business endpoint. For example, with `POST /v1/report`
configured on your wrapper:

```bash
python service/scripts/kite_x402_client.py --read-only-quote \
  --url 'http://localhost:8402/v1/report' --method POST \
  --network eip155:2368 --asset 0x38129cf4CE5E183eFF248F42A7D345Bb1B47621A \
  > quote.json
```

The client sends one GET to `/.well-known/x402/quote` on the same origin with
the target method and path. It omits the target query string, does not accept
`--body`, and does not load a payer key or check the spending cap. If the
quote endpoint is unavailable or rejects the query, the client exits with an
error without calling the business endpoint. The quote reflects the wrapper's
pricing configuration; it does not check whether the upstream implements the
operation. Only use the saved file if the command succeeds and you have
reviewed the terms.

### Pay only if the quote matches

Save the selected quote to a new file with `--read-only-quote` or
`--quote-json`. Review its network, token contract (`asset`), atomic amount,
and recipient (`payTo`) before using the file to approve payment. Use the same
target URL, method, network and asset selectors when paying, and supply the
intended business request body separately.

```bash
TARGET='http://localhost:8402/v1/forecast?latitude=52.52&longitude=13.41'
python service/scripts/kite_x402_client.py --quote-json \
  --url "$TARGET" --network eip155:2368 > quote.json
cat quote.json

# After reviewing the quote, use your testnet payer via X402_PRIVATE_KEY.
python service/scripts/kite_x402_client.py --expect-quote quote.json \
  --url "$TARGET" --network eip155:2368 --max-usd 0.01 --verify-on-chain
```

`--quote-json` writes one JSON object to stdout on success. With
`--expect-quote`, the client requests a fresh quote and stops before signing
if any of the four fields differ. The USD cap still applies. By default, the
file contains only the payment terms. Supply the intended request separately
and use a quote file you have reviewed.

When a quote is approved for a specific request, add `--bind-request` to
both the export and payment commands:

```bash
python service/scripts/kite_x402_client.py --quote-json --bind-request \
  --url "$TARGET" --network eip155:2368 > quote.json
python service/scripts/kite_x402_client.py --expect-quote quote.json --bind-request \
  --url "$TARGET" --network eip155:2368 --max-usd 0.01
```

The exported `requestSha256` fingerprint covers the prepared HTTP method,
URL including its query but excluding any fragment, and serialized body.
An omitted body differs from explicit JSON `null`. To bind a quote without
contacting the business endpoint, use `--read-only-quote --bind-request`
and supply the intended `--method` and `--body`. The quote endpoint still
receives only the method and route path.

`--expect-quote` always checks the fingerprint when present and stops before
HTTP or signing if it differs. Use `--bind-request` with it to also reject
files without a fingerprint. Use trusted quote files, as the fingerprint is
a consistency check, not a signature. The fresh payment terms and USD cap
are still checked before signing.

### Read a payment result in automation

Use `--payment-json` with the signed client command to save a payment summary
without parsing progress messages:

```bash
python service/scripts/kite_x402_client.py --payment-json --expect-quote quote.json \
  --url "$TARGET" --network eip155:2368 --max-usd 0.01 > payment.json
```

On exit code zero, stdout contains one JSON object with `httpStatus` (an
integer), `transaction` (the reported transaction hash), the selected
terms `network`, `asset`, `amount` (a decimal string in atomic token units),
and the authorization identity `payer`, `payTo`, `nonce`. Together with
`network`, `asset` and `amount` these are exactly the arguments of the
reconciliation command printed on stderr, so a caller that keeps this file can
rebuild that command without re-parsing progress output.
This mode omits the business response body and raw payment headers.
The summary requires HTTP 2xx and a matching settlement receipt reported by
the service. Combine it with `--verify-on-chain` to emit the summary only
after the Kite RPC check confirms the transfer.

On a payment failure, stdout is empty and diagnostics go to stderr. If the
signed request was attempted, use the reconciliation command printed on
stderr before trying again. An empty result does not mean you were not charged.
The client sends no additional paid request in this mode. Omit
`--payment-json` to see the usual human-readable output and response body.

If the client cannot write or flush the summary after receiving a valid
receipt, it exits with an error and prints a reconciliation command with
`--transaction` on stderr. Discard any partial output and check that
transaction before retrying.

### Recover an uncertain payment in automation

Use `--payment-events-json` for a JSON Lines stream on stdout. The client
flushes an `authorization_prepared` event with `network`, `asset`, `amount`,
`payer`, `payTo`, and `nonce` before sending the signed request. This event
does not prove the request was sent or the payment settled. It omits the
private key, signature, and request URL and body. The client emits a second
event, `payment_completed`, with the successful payment summary only after
the normal settlement checks and any requested on-chain verification pass.
Diagnostics stay on stderr.

```bash
python service/scripts/kite_x402_client.py --payment-events-json \
  --expect-quote quote.json --url "$TARGET" --network eip155:2368 \
  --max-usd 0.01 > payment.jsonl

# After the client exits, check the original authorization if the result is uncertain.
python service/scripts/kite_x402_reconcile.py --payment-event payment.jsonl
```

`--payment-event` reads the first line from the file (or stdin with `-`).
It accepts UTF-8 and UTF-16 with a byte-order mark, including files saved by
Windows PowerShell 5.1 redirection. It uses the same read-only Kite RPC
checks as the explicit reconciliation arguments. Run it after the payment
command exits rather than piping the live stream directly: a query made
before settlement may not see the transfer yet. An empty output means no
authorization event was emitted. A prepared event without a completion event
is not a reason to immediately pay again. `--payment-events-json` is separate
from `--payment-json`, whose success-only output remains unchanged.

### Passport testnet release acceptance

The `Release` workflow checks a pushed version tag. To publish it, manually
run that workflow on the same tag with Passport testnet payment evidence.
The workflow checks the fixture body against the tag commit and verifies the
`PAYMENT-RESPONSE` transaction against Kite testnet RPC. It attaches the
verified `passport-testnet-acceptance.json` to the GitHub Release.
See the [release runbook](service/PASSPORT_RELEASE.md) for the fixture and
operator commands.

### Verify a payment on Kite testnet with a local key

The manual smoke test sends one paid GET through the live Kite facilitator.
Use a dedicated testnet payer with at least `0.001` pieUSD and a different
recipient address that you control. Set `PAY_TO` to that recipient in the
service and client shells. Pass the payer's key via `X402_PRIVATE_KEY` in the
client shell only.

From the repository root, serve a deterministic upstream fixture in one shell:

```sh
fixture_dir=$(mktemp -d)
printf '%s\n' '{"status":"paid"}' > "$fixture_dir/smoke.json"
python -m http.server 8403 --bind 127.0.0.1 --directory "$fixture_dir"
```

Start the service in another shell using the real facilitator:

```sh
KITE_NETWORK=testnet PRICE_USD=0.001 PAY_TO="$PAY_TO" PORT=8402 \
  UPSTREAM_URL=http://127.0.0.1:8403 FACILITATOR_URL=https://facilitator.pieverse.io/v2 \
  cargo run -p kite-x402-service --locked
```

Run the smoke test from the client shell:

```sh
python -m pip install eth-account requests
python service/scripts/kite_x402_testnet_smoke.py \
  --url http://127.0.0.1:8402/v1/smoke.json --pay-to "$PAY_TO" \
  --amount 1000000000000000 --expect-json '{"status":"paid"}'
```

The script checks the challenge and payer's pieUSD balance before signing.
Exit code `0` and `upstream_verified: true` mean the paid HTTP response matched
the fixture and the transaction in `PAYMENT-RESPONSE` proved the expected
transfer on Kite testnet. Save the transaction hash from the JSON output as
evidence. Once the script prints the nonce to stderr, reconcile that nonce
before rerunning after an uncertain outcome. Only the read-only receipt lookup
is retried. The automated tests mock the network and use no funded wallet.

JSON exceeding the interpreter's decoding or encoding depth limit follows the
same error paths as other unusable JSON. An invalid challenge stops before
signing; an invalid settlement header keeps the nonce reconciliation warning.
If the transfer is confirmed but the paid body cannot be decoded, the command
reports the confirmed transfer and fails upstream verification without resending.
An unusable `--expect-json` is a usage error before payment preflight.

## Continuous integration

`.github/workflows/ci.yml` runs on every push to `main` and every pull
request; the same commands work locally:

| Job | Command |
| --- | --- |
| rustfmt | `cargo fmt --all -- --check` |
| clippy | `cargo clippy --workspace --all-targets --locked -- -D warnings` |
| test | `cargo test --workspace --locked` |
| msrv | `cargo check --workspace --all-targets --locked` on Rust 1.88 |
| rustdoc | `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` |
| package | `cargo package -p kite-x402-axum --locked` |
| scripts | Compile the Python client and run its settlement regression tests with `python -m unittest discover -s service/scripts`. Install `eth-account` and `requests` first. |
| scripts | `python -m py_compile service/scripts/kite_x402_client.py` |
| service manifests and x402 quotes | Validate the catalog schema and compare quotes from the built service. See [local commands](services/README.md). |
| kx402 client contract | Builds the service, then pays it end to end with the [kx402](https://github.com/wilsonqc223/kite-x402-client) reference client (pinned tag, mock facilitator) — the server↔client wire contract in CI. |
| scripts | Compile the client, reconciliation, and testnet smoke scripts with `python -m py_compile` and run their offline tests with `python -m unittest discover -s service/scripts -p 'test_kite_x402_*.py'`. Install `eth-account` and `requests` first. |
| Docker Compose smoke test | Checks required settings, builds and starts the image, then verifies `/healthz` and the unsigned payment challenge. |

Mark **CI success** as the required check in branch protection; it passes only
if all of the jobs above pass. `.github/workflows/audit.yml` checks
`Cargo.lock` against the RustSec advisory database weekly and whenever
dependencies change, and Dependabot proposes cargo and GitHub Actions updates
weekly. `Cargo.lock` is committed (the workspace ships a binary), so CI builds
use the exact dependency versions you have tested. The minimum supported Rust
version is 1.88, set by the dependency tree (`icu_*` via `reqwest`); keep
`rust-version` in `Cargo.toml` and the `msrv` job in step.

See the repository [README](../../README.md) for the full flow and how to
test with a Kite Passport agent.

## Running with Docker

You can package and deploy the service using the provided multi-stage `Dockerfile`:

```bash
# Build the production container image
docker build -t kite-x402-axum-service .

# Run with environment variables
docker run -d --name kite-service \
  -p 8402:8402 \
  -e PAY_TO=0xYourWalletAddress \
  -e UPSTREAM_URL=https://api.example.com \
  -e KITE_NETWORK=testnet \
  kite-x402-axum-service
```

For Docker Compose, create a `.env` file in the repository root. Replace the
example values with your receiving wallet address and the base URL of your API.

```dotenv
PAY_TO=0xYourWalletAddress
UPSTREAM_URL=https://api.example.com
```

You can also export these variables in your shell. Exported values take
precedence over `.env`. Compose requires both values to be nonempty. The
Compose service uses Kite testnet by default. Set `PRICE_USD` to override the
default price of `0.001`. For [route pricing](#pricing-by-route), set
`ROUTE_PRICES_USD`, `ROUTE_PRICES_REQUIRE_MATCH`, or `EXTRA_PAYMENT_OPTIONS`
in the same `.env` file or export them in your shell. Strict matching
defaults to `false`, and extra payment options are optional.

```bash
docker compose up --build -d
curl -fsS http://localhost:8402/healthz
curl -i http://localhost:8402/v1/example
```

`/healthz` returns HTTP 200 once the service is up. The unsigned `/v1/example`
request returns HTTP 402 with the `PAYMENT-REQUIRED` header.


## Contributing

Contributions are welcome! Please follow these guidelines when submitting a pull request.

### Before Submitting a Pull Request

1. **Format your code.** Run `cargo fmt` before creating a pull request to ensure consistent code formatting.
2. **Add tests.** New features and improvements must include corresponding tests to verify their behavior.
3. **Run tests.** Run `cargo test` and ensure all tests pass before submitting your changes.

### Pull Request Guidelines

- Keep pull requests focused and clearly describe the changes.
- Explain the motivation behind new features or improvements.
- Include relevant test coverage for all new functionality and behavior changes.
- Ensure your changes do not introduce unnecessary regressions.

Thank you for contributing!

Add the project’s required checksExplain how to open a pull request
