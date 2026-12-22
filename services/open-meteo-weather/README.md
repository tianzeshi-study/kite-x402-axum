# Open-Meteo Weather (Axum)

This draft example wraps the Open-Meteo forecast and elevation endpoints with
separate testnet prices. The request examples and prices are in
[`service.yaml`](service.yaml).

From the repository root, start the wrapper using the included pricing config.

Before accepting payments:

- Set `PAY_TO` to an address you control.
- Keep the manifest and pricing configuration in sync when publishing the
  service.

```sh
set -a
. services/open-meteo-weather/.env.example
set +a
cargo run -p kite-x402-service --locked
```

These unpaid requests return HTTP `402` with a `PAYMENT-REQUIRED` header.

```sh
curl -i 'http://127.0.0.1:8402/v1/forecast?latitude=52.52&longitude=13.41&current=temperature_2m,wind_speed_10m'
curl -i 'http://127.0.0.1:8402/v1/elevation?latitude=52.52&longitude=13.41'
```
