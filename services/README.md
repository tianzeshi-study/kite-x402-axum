# Service catalog

| Service | Status | Network | Public routes |
| --- | --- | --- | --- |
| [Open-Meteo Weather](open-meteo-weather/README.md) | `draft` | Kite testnet | `GET /v1/forecast`, `GET /v1/elevation` |

Each service directory contains a `service.yaml` manifest, an `.env.example`
with the corresponding pricing configuration, and a README with invocation
examples. The catalog follows the v1 `gokite-ai/kite-x402-services` manifest
shape. Use `source: custom` for Axum. Use `draft` for code-only services and
provide a public HTTPS `base_url` for `testnet` or `live` entries. Keep
credentials and deployment secrets out of the example configuration.

`ROUTE_PRICES_REQUIRE_MATCH=true` makes the proxy expose only the routes in
`ROUTE_PRICES_USD`. The checker reports malformed dotenv lines in
`.env.example` by line number, without printing their contents. For
`ROUTE_PRICES_USD`, it reports JSON syntax errors by line and column within the
value and identifies the rule number if an entry has an invalid shape. The
route list must match the manifest exactly. For each
route, the checker sends an unpaid request using its method, path and example
query. It compares the `402` challenge's payment options in order, including
scheme, network, asset address, atomic amount and recipient. Example headers
and body are documentation. The checker also expects HTTP 404 for ordinary
`OPTIONS` requests to each distinct example target and for an undeclared path
under each distinct method in the manifest. It uses loopback and makes no payment.

Quote addresses and USD prices in YAML. For Axum routes with additional payment
choices, list their effective alternatives in `extra_payment_options`, in quote
order, as `{network: 'eip155:2366', price_usd: '0.002'}` entries. Omitting the
field declares a single payment option. For a route template like
`/v1/reports/{id}`, set `example_request.path_params.id` to a string such as
`"42"`. Both fields extend the upstream schema for Axum. The Open-Meteo example
uses the upstream-compatible fields only. As in the Axum router, literal path
segments must not be `.` or `..`, including percent-encoded forms like `.%2E`.

Generate the Axum payment settings after editing a manifest:

```sh
python service/scripts/kite_x402_manifest.py --generate-env open-meteo-weather
```

The command prints `PAY_TO`, `KITE_NETWORK`, strict route matching, and the
per-route prices and payment options as dotenv assignments. It preserves route
templates and explicitly configures each route's alternatives, so the routes
do not inherit `EXTRA_PAYMENT_OPTIONS`. Review the output and replace the
matching assignments in your service configuration. Keep existing upstream,
discovery, and deployment settings. Draft manifests may contain a placeholder
recipient; use a wallet you control before enabling payments.

The generator validates the manifest without starting a service. Run the
service's `--check-config` and the quote check below to validate the settings
with Axum before deploying.

Run the same check as the required CI job from the repository root. Use a Python
virtual environment for the validator dependencies.

```sh
python -m pip install -r service/scripts/manifest-requirements.txt
cargo build -p kite-x402-service --locked
python service/scripts/kite_x402_manifest.py --service-bin target/debug/kite-x402-service
```

The local checker isolates the child service from the parent environment. On
Windows it retains `SystemRoot` for socket initialization; merchant credentials,
database settings and other host overrides are not inherited. The child still
uses the catalog pricing and loopback-only upstream/facilitator addresses.

After deploying a `testnet` or `live` service, compare the manifest with the
quotes returned by its HTTPS `base_url`.

```sh
python service/scripts/kite_x402_manifest.py --deployed YOUR_SERVICE_NAME
```

Use the service directory name. The command sends a free `GET` to
`/.well-known/x402/quote` for each documented method and example path. It
exits with code `1` and identifies the route if the deployed quote differs in
option order, scheme, network, asset, amount or recipient, or if the quote
endpoint fails. No wallet or local Axum binary is required.

If the deployment should advertise every catalog operation to agents, enable
the public discovery check:

```sh
python service/scripts/kite_x402_manifest.py --deployed YOUR_SERVICE_NAME --require-discovery
```

The checker reads `GET /.well-known/x402` once and requires every manifest
method and concrete URL-encoded example path in its `routes` array. For a
template, publish the path expanded from `example_request.path_params` in
`X402_DISCOVERY_ROUTES`. Omit query parameters from the published path. Extra
published routes are allowed. If a catalog route is missing, the command lists
it and exits with code `1`. The command only requests public discovery and
quotes. For deployments that publish selected operations, use `--deployed`
on its own to check quotes.
