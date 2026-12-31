import io
import json
import os
import threading
import unittest
from contextlib import nullcontext, redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

import requests
from eth_account import Account

import kite_x402_testnet_smoke as smoke
from kite_x402_client import b64_decode_json, b64_encode_json
from kite_x402_reconcile import AUTHORIZATION_USED, TRANSFER, padded_address


PAYEE = "0x" + "42" * 20
TX = "0x" + "10" * 32
BLOCK = "0x" + "20" * 32
AMOUNT = 1000
UPSTREAM = {"status": "paid"}


def response(status, obj=None, **headers):
    result = requests.Response()
    result.status_code = status
    result.headers.update(headers)
    result._content = json.dumps(obj).encode()
    result._content_consumed = True
    return result


class TestnetSmokeTests(unittest.TestCase):
    def setUp(self):
        self.account = Account.create()
        self.requirements = {
            "network": smoke.NETWORK, "asset": smoke.ASSET, "scheme": "exact",
            "amount": str(AMOUNT), "payTo": PAYEE, "maxTimeoutSeconds": 60,
            "extra": {"name": "pieUSD", "version": "1"},
        }
        self.resource = {"url": "/v1/smoke"}
        self.receipt = {"success": True, "network": smoke.NETWORK, "transaction": TX}
        self.upstream = UPSTREAM
        self.balance = AMOUNT
        self.chain_amount = AMOUNT
        self.chain_network = 2368
        self.paid_status = 200
        self.paid_timeout = False
        self.rpc_not_ready = False
        self.canonical_hash = BLOCK
        self.authorization = None
        self.calls = []
        self.errors = io.StringIO()

    def request(self, url, *, timeout, allow_redirects, headers=None, stream=False):
        self.calls.append(headers is not None)
        self.assertFalse(allow_redirects)
        if headers is None:
            return response(402, **{"PAYMENT-REQUIRED": b64_encode_json({
                "x402Version": 2, "resource": self.resource, "accepts": [self.requirements],
            })})
        payment = b64_decode_json(headers["PAYMENT-SIGNATURE"])
        self.assertEqual(payment["resource"], self.resource)
        self.authorization = payment["payload"]["authorization"]
        diagnostic = json.loads(self.errors.getvalue().splitlines()[0])
        self.assertEqual(diagnostic["nonce"], self.authorization["nonce"])
        self.assertNotIn(payment["payload"]["signature"], self.errors.getvalue())
        if self.paid_timeout:
            raise requests.Timeout()
        return response(self.paid_status, self.upstream, **{"PAYMENT-RESPONSE": b64_encode_json(self.receipt)})

    def rpc(self, url, *, json, timeout, allow_redirects, stream, hooks):
        self.assertTrue(stream)
        method, params = json["method"], json["params"]
        if method == "eth_chainId":
            result = hex(self.chain_network)
        elif method == "eth_blockNumber":
            result = "0x123"
        elif method == "eth_call":
            if params[0]["data"].startswith("0x70a08231"):
                self.assertEqual(params[0]["data"], "0x70a08231" + padded_address(self.account.address.lower())[2:])
                result = f"0x{self.balance:064x}"
            else:
                result = f"0x{1:064x}"
        elif method == "eth_getBlockByNumber":
            self.assertEqual(params, ("0x123", False))
            result = {"number": "0x123", "hash": self.canonical_hash}
        else:
            self.assertEqual((method, params), ("eth_getTransactionReceipt", (TX,)))
            payer = padded_address(self.authorization["from"])
            result = {
                "transactionHash": TX, "blockHash": BLOCK, "blockNumber": "0x123", "status": "0x1",
                "logs": [
                    {"address": smoke.ASSET, "topics": [AUTHORIZATION_USED, payer, self.authorization["nonce"]]},
                    {
                        "address": smoke.ASSET, "topics": [TRANSFER, payer, padded_address(PAYEE)],
                        "data": f"0x{self.chain_amount:064x}",
                    },
                ],
            }
            if self.rpc_not_ready:
                result = None
                self.rpc_not_ready = False
        reply = response(200, {"jsonrpc": "2.0", "id": json["id"], "result": result})
        hooks["response"](reply)
        return reply

    def run_smoke(self, *, url=None):
        out = io.StringIO()
        self.errors = io.StringIO()
        self.calls = []
        with (
            patch.dict(os.environ, {"X402_PRIVATE_KEY": self.account.key.hex()}),
            patch.object(requests.Session, "get", side_effect=self.request) if url is None else nullcontext(),
            patch.object(requests.Session, "post", side_effect=self.rpc),
            patch.object(smoke.time, "sleep"),
            redirect_stdout(out),
            redirect_stderr(self.errors),
        ):
            status = smoke.main([
                "--url", url or "http://127.0.0.1:8402/v1/smoke", "--pay-to", PAYEE,
                "--amount", str(AMOUNT), "--expect-json", json.dumps(UPSTREAM),
            ])
        self.assertNotIn(self.account.key.hex(), self.errors.getvalue())
        return status, json.loads(out.getvalue() or "null")

    def test_invalid_endpoint_ports_stop_before_payment_preflight(self):
        # mock 掉付款边界；这里只验证参数拒绝，不创建链上授权或访问网络。
        for flag, host in (("--url", "https://merchant.example"), ("--rpc-url", "https://rpc.example")):
            for port in ("0", "abc", "-1", "65536"):
                with self.subTest(flag=flag, port=port):
                    argv = ["--url", "http://127.0.0.1:8402/v1/smoke", "--pay-to", PAYEE,
                            "--amount", str(AMOUNT), "--expect-json", json.dumps(UPSTREAM)]
                    argv += [flag, f"{host}:{port}"]
                    with (patch.dict(os.environ, {"X402_PRIVATE_KEY": self.account.key.hex()}),
                          patch.object(smoke, "check_payment", return_value={"status": "confirmed"}) as checked,
                          redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO())):
                        with self.assertRaises(SystemExit) as error:
                            smoke.main(argv)
                        self.assertEqual(error.exception.code, 2)
                        checked.assert_not_called()

    def test_valid_ports_and_ipv6_preserve_payment_preflight(self):
        for url, rpc in (("https://merchant.example/v1/tool", "https://rpc.example"),
                         ("http://[::1]:8402/v1/tool", "https://[::1]:8545"),
                         ("https://merchant.example:65535/v1/tool", "https://rpc.example:443")):
            with self.subTest(url=url, rpc=rpc):
                argv = ["--url", url, "--rpc-url", rpc, "--pay-to", PAYEE,
                        "--amount", str(AMOUNT), "--expect-json", json.dumps(UPSTREAM)]
                with (patch.dict(os.environ, {"X402_PRIVATE_KEY": self.account.key.hex()}),
                      patch.object(smoke, "check_payment", return_value={"status": "confirmed"}) as checked,
                      redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO())):
                    self.assertEqual(smoke.main(argv), 0)
                    checked.assert_called_once()

    def test_confirms_paid_body_and_matching_chain_receipt_after_rpc_catches_up(self):
        self.rpc_not_ready = True
        status, output = self.run_smoke()
        self.assertEqual(status, 0)
        self.assertEqual(output["transaction"], TX)
        self.assertEqual(output["status"], "confirmed")
        self.assertTrue(output["upstream_verified"])
        self.assertEqual(self.calls, [False, True])

    def test_conflicting_receipt_details_fail_even_with_a_matching_chain_transfer(self):
        for details in (
            {"payer": PAYEE}, {"amount": str(AMOUNT + 1)},
            {"payer": True}, {"amount": AMOUNT},
        ):
            with (
                self.subTest(details=details),
                patch.dict(self.receipt, details),
                patch.object(smoke, "reconcile", wraps=smoke.reconcile) as lookup,
            ):
                self.assertEqual(self.run_smoke(), (1, None))
                self.assertEqual(self.calls, [False, True])
                lookup.assert_not_called()
                self.assertIn("PAYMENT-RESPONSE", self.errors.getvalue())
                self.assertIn("Reconcile this nonce before retrying", self.errors.getvalue())

    def test_accepts_matching_or_null_optional_receipt_details(self):
        for details in (
            {"payer": self.account.address.upper(), "amount": f" 00{AMOUNT} "},
            {"payer": None, "amount": None},
        ):
            with self.subTest(details=details), patch.dict(self.receipt, details):
                status, output = self.run_smoke()
                self.assertEqual(status, 0)
                self.assertTrue(output["upstream_verified"])
                self.assertEqual(self.calls, [False, True])

    def test_does_not_sign_challenges_for_a_different_payment(self):
        for field, value in (
            ("network", "eip155:2366"), ("asset", PAYEE), ("payTo", smoke.ASSET),
            ("amount", str(AMOUNT + 1)), ("extra", {"name": "pieUSD", "version": "2"}),
        ):
            with self.subTest(field=field), patch.dict(self.requirements, {field: value}):
                self.assertEqual(self.run_smoke(), (1, None))
                self.assertEqual(self.calls, [False])

    def test_does_not_sign_if_balance_is_insufficient(self):
        self.balance = AMOUNT - 1
        self.assertEqual(self.run_smoke(), (1, None))
        self.assertEqual(self.calls, [False])
        self.assertIn("insufficient pieUSD", self.errors.getvalue())

    def test_wrong_rpc_chain_stops_before_the_challenge(self):
        self.chain_network = 2366
        self.assertEqual(self.run_smoke(), (1, None))
        self.assertEqual(self.calls, [])

    def test_wrong_transfer_amount_fails_without_resending_payment(self):
        self.chain_amount = AMOUNT + 1
        self.assertEqual(self.run_smoke(), (1, None))
        self.assertEqual(self.calls, [False, True])
        self.assertIn("Reconcile this nonce", self.errors.getvalue())

    def test_stale_receipt_block_fails_without_resending_payment(self):
        self.canonical_hash = "0x" + "30" * 32
        self.assertEqual(self.run_smoke(), (1, None))
        self.assertEqual(self.calls, [False, True])
        self.assertIn("consumed_unverified", self.errors.getvalue())
        self.assertIn("Reconcile this nonce", self.errors.getvalue())

    def test_signed_timeout_keeps_the_nonce_and_never_resends(self):
        self.paid_timeout = True
        self.assertEqual(self.run_smoke(), (1, None))
        self.assertEqual(self.calls, [False, True])
        self.assertIn("Reconcile this nonce", self.errors.getvalue())

    def test_interrupted_paid_body_keeps_only_a_matching_receipt(self):
        calls = []
        challenge = b64_encode_json({
            "x402Version": 2, "resource": self.resource, "accepts": [self.requirements],
        })

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self):
                signed = self.headers.get("PAYMENT-SIGNATURE") is not None
                calls.append(signed)
                if not signed:
                    self.send_response(402)
                    self.send_header("PAYMENT-REQUIRED", challenge)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("PAYMENT-RESPONSE", b64_encode_json(receipt))
                self.send_header("Content-Length", "20")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(b'{"status":')
                self.close_connection = True

            def log_message(self, *_args):
                pass

        for amount, matches in (("1000", True), ("1001", False)):
            with self.subTest(amount=amount), ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
                calls.clear()
                receipt = {**self.receipt, "payer": self.account.address, "amount": amount}
                worker = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
                worker.start()
                try:
                    with patch.object(smoke, "reconcile") as lookup:
                        result = self.run_smoke(url=f"http://127.0.0.1:{server.server_port}/v1/smoke")
                finally:
                    server.shutdown()
                    worker.join(timeout=5)
                self.assertFalse(worker.is_alive())
                self.assertEqual(result, (1, None))
                self.assertEqual(calls, [False, True])
                lookup.assert_not_called()
                errors = self.errors.getvalue()
                self.assertEqual(json.loads(errors.splitlines()[0])["stage"], "signed_request")
                if matches:
                    self.assertIn(TX, errors)
                    self.assertEqual(json.loads(errors.splitlines()[1]), {
                        "stage": "settlement_receipt", "transaction": TX,
                    })
                    self.assertIn("Reconcile this transaction before retrying", errors)
                else:
                    self.assertNotIn(TX, errors)
                    self.assertIn("Reconcile this nonce before retrying", errors)

    def test_wrong_paid_json_fails_even_with_a_confirmed_transfer(self):
        self.upstream = {"status": "unexpected"}
        self.assertEqual(self.run_smoke(), (1, None))
        self.assertIn("transfer confirmed", self.errors.getvalue())

    def test_invalid_receipt_or_redirect_never_passes(self):
        for field, value in (("transaction", "invalid"), ("success", False), ("network", "eip155:2366")):
            with self.subTest(field=field), patch.dict(self.receipt, {field: value}):
                self.assertEqual(self.run_smoke(), (1, None))
                self.assertEqual(self.calls, [False, True])
        self.paid_status = 302
        self.assertEqual(self.run_smoke(), (1, None))
        self.assertEqual(self.calls, [False, True])
