# Serve multiple local vLLM models behind the gateway

The `vllm_router` example is a private upstream adapter. The existing x402
service quotes and charges for an exact POST path. The adapter maps that
path to a local vLLM process and caps generation. A smaller response still
costs the quoted package price.

Use a trusted single-tenant host. Anyone who can reach the adapter or vLLM
directly can bypass the payment gate. Keep those listeners on loopback.
Expose only the payment gateway through your deployment's access controls.

## Start the backends and adapter

In the vLLM processes and the adapter, set the same private `VLLM_API_KEY`.
Start each model with its configured alias, port and a server-side context
limit. For example, run these commands in separate shells on a host with
enough GPU memory. Adjust memory fractions and checkpoint paths as needed.

```bash
vllm serve /path/to/Qwen2.5-0.5B-Instruct --host 127.0.0.1 --port 8101 \
  --served-model-name small --max-model-len 2048 --gpu-memory-utilization 0.42 --enforce-eager
vllm serve /path/to/Qwen2.5-1.5B-Instruct --host 127.0.0.1 --port 8102 \
  --served-model-name large --max-model-len 2048 --gpu-memory-utilization 0.42 --enforce-eager
```

In the repository root, run the adapter on `127.0.0.1:8403`.

```bash
export VLLM_BACKENDS='[{"model":"small","port":8101},{"model":"large","port":8102}]'
cargo run --locked -p kite-x402-service --example vllm_router
```

Aliases must be unique and contain 1–64 ASCII letters, digits, underscores
or hyphens. Ports come from operator configuration only.

## Configure the payment gateway

In another shell, set `PAY_TO` to your testnet receiving address and run
the following from the repository root. The gateway does not need the model
API key. Use exact rules with strict matching. A wildcard budget or a
fallback price could sell larger packages at the lowest price.

```bash
export KITE_NETWORK=testnet
export UPSTREAM_URL=http://127.0.0.1:8403/v1
export UPSTREAM_TIMEOUT_MS=30000
export MAX_CONCURRENT_REQUESTS=4
export PAYMENT_REPLAY_CACHE_SIZE=10000
export ROUTE_PRICES_REQUIRE_MATCH=true
export ROUTE_PRICES_USD='[{"method":"POST","path":"/v1/small/128/chat/completions","price":"0.001256"},{"method":"POST","path":"/v1/large/512/chat/completions","price":"0.004048"}]'
cargo run --locked -p kite-x402-service -- --check-config
cargo run --locked -p kite-x402-service
```

Probe a POST without signing or spending funds.

```bash
python service/scripts/kite_x402_client.py --quote-only --method POST \
  --url http://127.0.0.1:8402/v1/small/128/chat/completions \
  --body '{"model":"small","messages":[{"role":"user","content":"Hello"}]}'
```

A quote describes the route. The adapter validates the body **after** the
gateway verifies authorization and before calling vLLM. Invalid requests
return an error without settlement. A durable gateway can retain the
authorization after an upstream failure.

The path format is `/v1/{model}/{budget}/chat/completions`. The body must
name the same model. The budget is 1–4096 output tokens. Omit the token
limit to use the full package or supply one of `max_tokens` and
`max_completion_tokens` to lower it. The context limit also includes the
prompt. Only a single non-streaming, text-only completion is accepted.
The adapter requires a completed response with the expected model alias,
a text message and a completion count within the limit. The 25-second
upstream timeout includes queueing. Allow time for verification and settlement
within the payment authorization window.

Run the adapter tests without model weights or a wallet.

```bash
cargo test --locked -p kite-x402-service --example vllm_router
```
