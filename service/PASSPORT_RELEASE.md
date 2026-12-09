# Passport testnet release acceptance

A version tag push runs the release checks. After the Passport payment, select
that tag when manually dispatching `Release`. GitHub verifies the evidence
against the tag commit and Kite testnet RPC before publishing.

## Start the fixture on staging

Check out the release tag in a clean checkout and build the service binary there.
Point public HTTPS ingress at port `8404` on the same host as the fixture and
preserve the URL path. Keep the Axum listener on `8402` private. Use a testnet payer and a different recipient you control.
Set `PASSPORT_STAGING_ORIGIN` to the HTTPS origin, `PASSPORT_PAYER` to the EVM
address Passport uses for the authorization, and `PASSPORT_PAY_TO` to the recipient.

```sh
python -m pip install requests
cargo build --release --locked -p kite-x402-service
RELEASE_COMMIT=$(git rev-parse HEAD)
python service/scripts/kite_x402_passport_release.py serve \
  --service-bin target/release/kite-x402-service --commit "$RELEASE_COMMIT" \
  --public-origin "$PASSPORT_STAGING_ORIGIN" --payer "$PASSPORT_PAYER" \
  --pay-to "$PASSPORT_PAY_TO" --capture merchant-capture.json
```

The fixture prints a unique URL and serves one paid GET at a fixed price of
`0.001` pieUSD. It records the payer, nonce, and settlement response from the
proxied Axum call. Keep the fixture running until you have both captures.

## Check the fixture before paying

Set `PASSPORT_TEST_URL` to the printed fixture URL. Run this command on the
staging host with the fixture still running:

```sh
python service/scripts/kite_x402_passport_release.py preflight \
  --url "$PASSPORT_TEST_URL" --pay-to "$PASSPORT_PAY_TO"
```

If `serve` uses a custom `--axum-port`, pass the same port to `preflight`.
The command sends an unsigned GET over HTTPS and checks that the response is
HTTP 402 with a single x402 v2 `exact` quote for `eip155:2368`,
`1000000000000000` atomic pieUSD, and `PASSPORT_PAY_TO`. It then checks the
local Axum `/readyz` endpoint, which probes the facilitator's support for the
configured network. If either check fails, fix the reported step and rerun
`preflight` before paying.

## Pay through Passport and submit the proof

Use a Passport sandbox that supports Kite testnet (`eip155:2368`) and pieUSD.
Use a funded, approved session with at least `0.001` pieUSD available. The
fixture only accepts that amount.
Set `PASSPORT_SESSION_ID` to the approved session ID. An environment that only
supports Arc testnet cannot pay this fixture.

```sh
kpass sandbox status --no-interactive
kpass session execute --method GET --url "$PASSPORT_TEST_URL" \
  --session-id "$PASSPORT_SESSION_ID" --output json --no-interactive > passport-result.json
```

Copy the merchant capture from staging to the workstation holding
`passport-result.json`. From the release tag checkout, run the recorder and
paste the single line from `passport-evidence.json` into the `passport_evidence`
input when dispatching the `Release` workflow for that tag. Use `--ref` with
the GitHub CLI to select the tag directly. Set `RELEASE_TAG` to the version
tag you checked out.

```sh
python service/scripts/kite_x402_passport_release.py record \
  --commit "$(git rev-parse HEAD)" --capture merchant-capture.json \
  --passport-output passport-result.json > passport-evidence.json
gh workflow run release.yml --ref "$RELEASE_TAG" \
  --field passport_evidence=@passport-evidence.json
```

The recorder and verifier accept UTF-8 JSON files, including a leading BOM,
and UTF-16/UTF-32 exports in either byte order. This includes Windows PowerShell
5's default UTF-16 `Out-File` output. JSON object requirements and the existing
commit, fixture, payment and chain checks still apply. The scripts do not convert
the original files. Prefer UTF-8 when preparing `passport-evidence.json` for
other tools such as `gh workflow run`; this compatibility applies to the three
Python file inputs (`--capture`, `--passport-output`, and `--evidence`).

Keep the original CLI response local. GitHub stores the verified commit, fixture
response, `PAYMENT-RESPONSE` fields and chain proof in
`passport-testnet-acceptance.json`. The proof includes the transaction hash,
payer, recipient, token, amount, and authorization nonce.

If the paid request times out or loses its response after the fixture prints
an authorization nonce, reconcile the original attempt before starting a new
fixture. The `record` and `verify` commands query the chain read-only and can be
rerun against the same captures. Shut down the temporary fixture when finished.

## Invalid JSON and uncertain attempts

Malformed or overly nested payment JSON is rejected with HTTP 400 before an
attempt is reserved, or HTTP 502 after a paid attempt has started. Parsing and
serializing the merchant capture finish before the capture file is created,
so a JSON error does not leave an empty file that looks like recorded evidence.
The paid-attempt lock remains set after a response error: repeating the request
returns 409 and does not send another payment. Reconcile that original attempt
before starting a new fixture. This is error containment, not proof that an
uncertain payment failed.

The `record` and `verify` commands reject evidence beyond the JSON decoder's
nesting limit with a concise error and exit status 1. Header and evidence contents
are not included in those diagnostics. No global decoder limit is raised.
