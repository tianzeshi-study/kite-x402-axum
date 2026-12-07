#!/usr/bin/env python3
"""Capture and verify a Passport payment against a tagged Axum test fixture."""

import argparse
import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
from urllib.parse import urlsplit

import requests

from kite_x402_reconcile import NETWORKS, QueryError, hex_field, reconcile


NETWORK = "eip155:2368"
ASSET, RPC_URL = NETWORKS[NETWORK]
AMOUNT = 10**15  # 0.001 pieUSD
FACILITATOR_URL = "https://facilitator.pieverse.io/v2"


class AcceptanceError(ValueError):
    """The payment did not pass release acceptance."""


def decode_header(value, name):
    try:
        decoded = json.loads(base64.b64decode(value or "", validate=True))
    except (ValueError, TypeError, RecursionError):
        decoded = None
    if not isinstance(decoded, dict):
        raise AcceptanceError(f"invalid or missing {name}")
    return decoded


def address(value, name):
    normalized = hex_field(value, 20)
    if normalized is None or int(normalized, 16) == 0:
        raise AcceptanceError(f"{name} must be a nonzero EVM address")
    return normalized


def fixture(commit, probe):
    if (
        not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit)
        or not isinstance(probe, str) or not re.fullmatch(r"[0-9a-f]{32}", probe)
    ):
        raise AcceptanceError("expected a full Git commit SHA and a fixture probe ID")
    return {"status": "paid", "commit": commit, "probe": probe}


def authorization(header, payer, pay_to):
    payment = decode_header(header, "PAYMENT-SIGNATURE")
    accepted, payload = payment.get("accepted"), payment.get("payload")
    if payment.get("x402Version") != 2 or not isinstance(accepted, dict) or not isinstance(payload, dict):
        raise AcceptanceError("expected an x402 v2 payment")
    auth = payload.get("authorization")
    if not isinstance(auth, dict):
        raise AcceptanceError("expected a token authorization")
    nonce = hex_field(auth.get("nonce"), 32)
    if (
        accepted.get("scheme") != "exact" or accepted.get("network") != NETWORK
        or hex_field(accepted.get("asset"), 20) != ASSET or hex_field(accepted.get("payTo"), 20) != pay_to
        or accepted.get("amount") != str(AMOUNT) or auth.get("value") != str(AMOUNT)
        or hex_field(auth.get("from"), 20) != payer or hex_field(auth.get("to"), 20) != pay_to or nonce is None
    ):
        raise AcceptanceError("payment does not match the fixture's testnet quote or configured payer")
    return nonce


def checked_receipt(receipt, payer):
    transaction = hex_field(receipt.get("transaction"), 32)
    if receipt.get("success") is not True or receipt.get("network") != NETWORK or transaction is None:
        raise AcceptanceError("PAYMENT-RESPONSE must confirm a Kite testnet transaction")
    if "payer" in receipt and hex_field(receipt["payer"], 20) != payer:
        raise AcceptanceError("PAYMENT-RESPONSE payer does not match the authorization")
    if "amount" in receipt and receipt["amount"] != str(AMOUNT):
        raise AcceptanceError("PAYMENT-RESPONSE amount does not match the quote")
    return {"success": True, "network": NETWORK, "transaction": transaction}


def passport_body(output):
    details = output.get("x402")
    if output.get("status") != "success" or not isinstance(details, dict) or details.get("status_code") != 200:
        raise AcceptanceError("Passport did not receive HTTP 200 from the paid endpoint")
    if details.get("chain_id", 2368) != 2368:
        raise AcceptanceError("Passport reported a chain other than Kite testnet")
    if "parsed_response_body" in details:
        return details["parsed_response_body"]
    try:
        return json.loads(details.get("response_body", ""))
    except (ValueError, TypeError, RecursionError):
        raise AcceptanceError("Passport did not return the expected JSON fixture") from None


def verify(http, evidence, commit):
    expected = fixture(commit, evidence.get("probe"))
    if evidence.get("passport_response") != expected or evidence.get("service_response") != expected:
        raise AcceptanceError("both responses must match this commit's paid fixture and probe ID")
    payer = address(evidence.get("payer"), "payer")
    pay_to = address(evidence.get("pay_to"), "pay_to")
    nonce = hex_field(evidence.get("nonce"), 32)
    receipt = evidence.get("payment_response")
    if payer == pay_to or nonce is None or not isinstance(receipt, dict):
        raise AcceptanceError("expected separate payer and recipient, nonce, and PAYMENT-RESPONSE evidence")
    receipt = checked_receipt(receipt, payer)
    args = SimpleNamespace(
        rpc_url=RPC_URL, network=NETWORK, asset=ASSET, payer=payer, pay_to=pay_to,
        nonce=nonce, amount=AMOUNT, transaction=receipt["transaction"],
    )
    # Only the read-only RPC calls may repeat. An existing payment is never resent here.
    for attempt in range(5):
        proof = reconcile(http, args)
        if proof["status"] == "confirmed":
            return {
                "commit": commit, "probe": expected["probe"], "upstream_verified": True,
                "passport_response": expected, "payment_response": receipt, "chain_proof": proof,
                "payer": payer, "pay_to": pay_to, "nonce": nonce, "asset": ASSET, "amount": str(AMOUNT),
            }
        if proof["status"] == "canceled" or attempt == 4:
            raise AcceptanceError(f"Kite RPC did not confirm the matching transfer ({proof['status']})")
        time.sleep(2)


def submission(evidence, proof):
    """The document the Release workflow re-verifies.

    `payer`, `pay_to`, `nonce` and `payment_response` are re-emitted from the
    verified proof so the workflow sees the normalised values it checked. The
    two response bodies are the point of the pair, though: `service_response` is
    what the merchant fixture itself observed, passed through untouched, because
    `verify` re-checks that it agrees with what Passport reported. Copying
    Passport's body into this field would leave that check comparing one value
    with itself.
    """
    document = {
        key: proof[key]
        for key in ("probe", "payer", "pay_to", "nonce", "payment_response", "passport_response")
    }
    document["service_response"] = evidence["service_response"]
    return document


class FixtureHandler(BaseHTTPRequestHandler):
    def reply(self, status, body=b"", headers=None):
        self.send_response(status)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        for key, value in (headers or {}).items():
            if value:
                self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == self.server.fixture_path:
            self.reply(200, self.server.body, {"Content-Type": "application/json"})
        else:
            self.reply(404)


class CaptureHandler(FixtureHandler):
    def do_GET(self):
        if self.path != self.server.fixture_path:
            self.reply(404)
            return
        headers = {"Host": self.server.public_host, "X-Forwarded-Proto": "https"}
        nonce = None
        try:
            for name in ("PAYMENT-SIGNATURE", "X-PAYMENT"):
                value = self.headers.get(name)
                if value is not None:
                    nonce = authorization(value, self.server.payer, self.server.pay_to)
                    headers[name] = value
                    break
            if nonce:
                # Keep the first paid attempt, even if its outcome is uncertain.
                with self.server.attempt_lock:
                    if self.server.attempt_started:
                        self.reply(409)
                        return
                    self.server.attempt_started = True
                print(f"Paid attempt started, nonce {nonce}", file=sys.stderr, flush=True)
            with requests.Session() as http:
                http.trust_env = False
                response = http.get(self.server.axum_url + self.path, headers=headers, timeout=75, allow_redirects=False)
            response_headers = {
                key: response.headers.get(key) for key in ("PAYMENT-REQUIRED", "PAYMENT-RESPONSE", "Content-Type")
            }
            if nonce and response.status_code == 200:
                settlement = decode_header(response_headers["PAYMENT-RESPONSE"], "PAYMENT-RESPONSE")
                receipt = checked_receipt(settlement, self.server.payer)
                # 先完成JSON解析和序列化；失败时保留首次尝试锁，不创建空的付款证据文件。
                capture = json.dumps({
                    "probe": self.server.probe, "payer": self.server.payer, "pay_to": self.server.pay_to,
                    "nonce": nonce, "payment_response": receipt, "service_response": response.json(),
                })
                with self.server.capture.open("x", encoding="utf-8") as output:
                    output.write(capture)
            self.reply(response.status_code, response.content, response_headers)
        except (ValueError, OSError, requests.RequestException, RecursionError) as error:
            # Do not print the incoming signature, request headers, or Passport session data.
            print(f"Fixture request failed ({type(error).__name__})", file=sys.stderr, flush=True)
            self.reply(502 if nonce else 400)


def serve(args):
    public = urlsplit(args.public_origin)
    if (
        public.scheme != "https" or not public.hostname or public.username is not None
        or public.port == 0 or public.path or public.query or public.fragment
    ):
        raise AcceptanceError("--public-origin must be a public HTTPS origin without a path")
    payer = address(args.payer, "payer")
    pay_to = address(args.pay_to, "pay-to")
    if payer == pay_to or args.capture.exists():
        raise AcceptanceError("use different wallets and a fresh capture file")
    probe = secrets.token_hex(16)
    body = json.dumps(fixture(args.commit, probe)).encode()
    paid_path = f"/v1/passport-release-{probe}"
    with ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler) as upstream, ThreadingHTTPServer(
        ("127.0.0.1", args.port), CaptureHandler,
    ) as proxy:
        upstream.fixture_path = paid_path.removeprefix("/v1")
        upstream.body = body
        thread = threading.Thread(target=upstream.serve_forever, daemon=True)
        thread.start()
        proxy.fixture_path = paid_path
        proxy.payer, proxy.pay_to, proxy.probe = payer, pay_to, probe
        proxy.capture = args.capture
        proxy.public_host = public.netloc
        proxy.attempt_lock = threading.Lock()
        proxy.attempt_started = False
        proxy.axum_url = f"http://127.0.0.1:{args.axum_port}"
        env = {
            "PORT": str(args.axum_port), "KITE_NETWORK": "testnet", "PRICE_USD": "0.001",
            "PAY_TO": pay_to, "UPSTREAM_URL": f"http://127.0.0.1:{upstream.server_port}",
            "FACILITATOR_URL": FACILITATOR_URL, "ROUTE_PRICES_REQUIRE_MATCH": "true",
            "ROUTE_PRICES_USD": json.dumps([{"method": "GET", "path": paid_path, "price": "0.001"}]),
        }
        # The child gets an isolated cwd and pricing environment.
        with tempfile.TemporaryDirectory(prefix="kite-passport-fixture-") as directory:
            (Path(directory) / ".env").touch()
            with subprocess.Popen([args.service_bin.resolve()], env=env, cwd=directory) as service:
                try:
                    with requests.Session() as http:
                        http.trust_env = False
                        for _ in range(80):
                            if service.poll() is not None:
                                raise AcceptanceError("Axum fixture process exited during startup")
                            try:
                                if http.get(proxy.axum_url + "/healthz", timeout=1).status_code == 200:
                                    break
                            except requests.RequestException:
                                pass
                            time.sleep(0.1)
                        else:
                            raise AcceptanceError("Axum fixture did not become healthy")
                    print(
                        f"Forward HTTPS ingress to 127.0.0.1:{proxy.server_port}. "
                        f"Fixture URL: {args.public_origin}{paid_path}", flush=True,
                    )
                    proxy.serve_forever()
                finally:
                    if service.poll() is None:
                        service.terminate()
                        try:
                            service.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            service.kill()
                    upstream.shutdown()


def read_object(path):
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
    except RecursionError:
        # 本地捕获同样可能来自不可信输入，错误信息只给文件名而不回显内容。
        raise AcceptanceError(f"JSON nesting exceeds the decoder limit in {path.name}") from None
    if not isinstance(obj, dict):
        raise AcceptanceError(f"expected a JSON object in {path.name}")
    return obj


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    subcommands = parser.add_subparsers(dest="command", required=True)
    fixture_cmd = subcommands.add_parser("serve", help="serve a temporary release fixture and capture its settlement")
    fixture_cmd.add_argument("--service-bin", required=True, type=Path)
    fixture_cmd.add_argument("--public-origin", required=True)
    fixture_cmd.add_argument("--payer", required=True)
    fixture_cmd.add_argument("--pay-to", required=True)
    fixture_cmd.add_argument("--port", type=int, default=8404)
    fixture_cmd.add_argument("--axum-port", type=int, default=8402)
    fixture_cmd.add_argument("--capture", required=True, type=Path)
    record_cmd = subcommands.add_parser("record", help="extract a small release proof from the two local captures")
    record_cmd.add_argument("--capture", required=True, type=Path)
    record_cmd.add_argument("--passport-output", required=True, type=Path)
    verify_cmd = subcommands.add_parser("verify", help="recheck the proof for the tag being released")
    verify_cmd.add_argument("--evidence", required=True, type=Path)
    for command in (fixture_cmd, record_cmd, verify_cmd):
        command.add_argument("--commit", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "serve":
            serve(args)
        else:
            if args.command == "record":
                evidence = read_object(args.capture)
                evidence["passport_response"] = passport_body(read_object(args.passport_output))
            else:
                evidence = read_object(args.evidence)
            with requests.Session() as http:
                proof = verify(http, evidence, args.commit)
            if args.command == "record":
                print(json.dumps(submission(evidence, proof), separators=(",", ":")))
            else:
                print(json.dumps(proof, indent=2))
    except (QueryError, ValueError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
