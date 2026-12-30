"""HTTP success and a reported settlement are independent conditions."""

import io
import json
import os
import sys
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from unittest.mock import patch

import requests

# 直接替换SDK类的方法，客户端延迟导入后仍能阻止真实密钥加载或签名。
from eth_account import Account

import kite_x402_client as client


NETWORK = "eip155:2368"
ASSET = client.NETWORKS[NETWORK][0]
PAYER = "0x" + "11" * 20
RECIPIENT = "0x" + "22" * 20
NONCE = "0x" + "33" * 32
TRANSACTION = "0x" + "44" * 32
RECEIPT = {"success": True, "network": NETWORK, "transaction": TRANSACTION}
OPTION = {
    "scheme": "exact", "network": NETWORK, "asset": ASSET,
    "amount": "1000", "payTo": RECIPIENT,
}
AUTHORIZATION = {
    "from": PAYER, "to": RECIPIENT, "value": "1000",
    "validAfter": "0", "validBefore": "2000000000", "nonce": NONCE,
}
PAYMENT = client.b64_encode_json({"payload": {"authorization": AUTHORIZATION}})


def response(status, receipt=RECEIPT):
    result = requests.Response()
    result.status_code = status
    result._content = b"{}"
    if receipt is not None:
        result.headers["PAYMENT-RESPONSE"] = client.b64_encode_json(receipt)
    return result


class ClientHttpStatusTests(unittest.TestCase):
    def run_client(self, url, *, responses=None, args=()):
        output, errors = io.StringIO(), io.StringIO()
        with (
            patch.object(sys, "argv", ["kite_x402_client.py", "--url", url, *args]),
            patch.dict(os.environ, {"X402_PRIVATE_KEY": "synthetic-not-a-key"}, clear=True),
            patch.object(Account, "from_key", return_value=SimpleNamespace(address=PAYER)),
            patch.object(client, "build_payment_header", return_value=PAYMENT) as construct,
            redirect_stdout(output), redirect_stderr(errors),
        ):
            if responses is None:
                # 本地服务场景保留真实 Requests 解析，只有签名构造被替换为合成授权。
                status = client.main()
                sends = None
            else:
                challenge = response(402, None)
                challenge.headers["PAYMENT-REQUIRED"] = client.b64_encode_json({
                    "x402Version": 2, "accepts": [OPTION],
                })
                with patch.object(requests, "request", side_effect=[challenge, responses]) as sends:
                    status = client.main()
                self.assertEqual(sends.call_count, 2)
                unsigned, signed = sends.call_args_list
                self.assertNotIn("PAYMENT-SIGNATURE", unsigned.kwargs["headers"])
                self.assertEqual(signed.kwargs["headers"]["PAYMENT-SIGNATURE"], PAYMENT)
                self.assertFalse(signed.kwargs["allow_redirects"])
            construct.assert_called_once()
        self.assertIn(NONCE, errors.getvalue())
        self.assertIn("To reconcile this authorization:", errors.getvalue())
        return status, output.getvalue(), errors.getvalue()

    def test_informational_status_is_not_success_even_with_matching_receipt(self):
        for code in (101, 102, 103):
            with self.subTest(code=code):
                status, output, errors = self.run_client("http://localhost/v1/fixture", responses=response(code))
                self.assertEqual(status, 1)
                self.assertIn(f"HTTP {code}", output)
                self.assertIn("Reconcile the original payment before retrying", errors)

    def test_loopback_early_hints_cannot_confirm_the_paid_http_operation(self):
        observed = []

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self):
                signed = self.headers.get("PAYMENT-SIGNATURE")
                observed.append(signed)
                if signed:
                    # 103 只是信息响应；真实 Requests 可能将它直接交给调用方。
                    self.send_response_only(103)
                    self.send_header("PAYMENT-RESPONSE", client.b64_encode_json(RECEIPT))
                    self.end_headers()
                else:
                    self.send_response(402)
                    self.send_header("PAYMENT-REQUIRED", client.b64_encode_json({
                        "x402Version": 2, "accepts": [OPTION],
                    }))
                    self.end_headers()
                self.close_connection = True

            def log_message(self, *_args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            status, output, errors = self.run_client(f"http://127.0.0.1:{server.server_port}/v1/fixture")
        finally:
            server.shutdown()
            server.server_close()
            worker.join(timeout=5)
        self.assertFalse(worker.is_alive())
        self.assertEqual(observed, [None, PAYMENT])
        # 若后续传输库改为拒绝不完整的信息响应，同样只能报告未知结果，不能再次付款。
        self.assertTrue("HTTP 103" in output or "signed request failed" in errors)
        self.assertEqual(status, 1)
        self.assertIn("Reconcile the original payment before retrying", errors)

    def test_successful_http_status_still_requires_matching_settlement(self):
        for code in (200, 201, 204, 206, 299):
            for receipt, expected in ((RECEIPT, 0), (None, 1), ({**RECEIPT, "success": False}, 1)):
                with self.subTest(code=code, receipt=receipt):
                    status, _, _ = self.run_client("http://localhost/v1/fixture", responses=response(code, receipt))
                    self.assertEqual(status, expected)

    def test_not_modified_reports_matching_transaction_without_claiming_success(self):
        for mode in ("--payment-json", "--payment-events-json"):
            with self.subTest(mode=mode), patch.object(client, "reconcile") as reconcile:
                status, output, errors = self.run_client(
                    "http://localhost/v1/fixture",
                    responses=response(304),
                    args=(mode, "--verify-on-chain"),
                )
                self.assertEqual(status, 1)
                self.assertIn("HTTP 304 Not Modified", errors)
                self.assertNotIn("redirect", errors)
                self.assertIn("To reconcile this transaction:", errors)
                self.assertIn(f"--transaction {TRANSACTION}", errors)
                self.assertNotIn(TRANSACTION, output)
                if mode == "--payment-events-json":
                    self.assertIn("authorization_prepared", output)
                    self.assertNotIn("payment_completed", output)
                else:
                    self.assertEqual(output, "")
                reconcile.assert_not_called()

    def test_not_modified_with_unusable_receipt_falls_back_to_authorization(self):
        malformed = response(304)
        malformed.headers["PAYMENT-RESPONSE"] = "!"
        for label, paid_response in (
            ("missing", response(304, None)),
            ("malformed", malformed),
            ("mismatched", response(304, {**RECEIPT, "amount": "1001"})),
        ):
            with self.subTest(receipt=label):
                status, _, errors = self.run_client("http://localhost/v1/fixture", responses=paid_response)
                self.assertEqual(status, 1)
                self.assertIn("HTTP 304 Not Modified", errors)
                self.assertIn("Reconcile the original payment before retrying", errors)
                self.assertNotIn("--transaction", errors)

    def test_redirects_and_http_errors_never_trigger_another_payment(self):
        for code in (300, 302, 307, 308, 400, 402, 500, 502):
            with self.subTest(code=code):
                status, _, _ = self.run_client("http://localhost/v1/fixture", responses=response(code))
                self.assertEqual(status, 1)

    def test_loopback_interrupted_body_preserves_only_a_matching_receipt_for_recovery(self):
        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self):
                signed = self.headers.get("PAYMENT-SIGNATURE")
                observed.append(signed)
                if signed is None:
                    self.send_response(402)
                    self.send_header("PAYMENT-REQUIRED", client.b64_encode_json({
                        "x402Version": 2, "accepts": [OPTION],
                    }))
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return

                body = b'{"status":"ready"}'
                self.send_response(paid_status)
                if receipt is not None:
                    self.send_header("PAYMENT-RESPONSE", client.b64_encode_json(receipt))
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body if complete else body[:5])
                self.close_connection = True

            def log_message(self, *_args):
                pass

        for label, paid_status, receipt, complete in (
            ("complete", 200, RECEIPT, True),
            ("matching", 200, {**RECEIPT, "payer": PAYER, "amount": "1000"}, False),
            ("mismatched", 200, {**RECEIPT, "amount": "1001"}, False),
            ("missing", 200, None, False),
            ("http error", 502, RECEIPT, False),
        ):
            with self.subTest(case=label), ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
                observed = []
                worker = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
                worker.start()
                try:
                    with patch.object(client, "reconcile", return_value={
                        "status": "confirmed", "transaction": TRANSACTION,
                    }) as reconcile:
                        status, output, errors = self.run_client(
                            f"http://127.0.0.1:{server.server_port}/v1/fixture",
                            args=("--payment-events-json", "--verify-on-chain"),
                        )
                finally:
                    server.shutdown()
                    worker.join(timeout=5)
                self.assertFalse(worker.is_alive())
                self.assertEqual(observed, [None, PAYMENT])
                events = [json.loads(line)["event"] for line in output.splitlines()]
                if complete:
                    self.assertEqual((status, events), (0, ["authorization_prepared", "payment_completed"]))
                    reconcile.assert_called_once()
                else:
                    self.assertEqual((status, events), (1, ["authorization_prepared"]))
                    self.assertIn("Reconcile the original payment before retrying", errors)
                    reconcile.assert_not_called()
                self.assertEqual(f"--transaction {TRANSACTION}" in errors, label == "matching")


if __name__ == "__main__":
    unittest.main()
