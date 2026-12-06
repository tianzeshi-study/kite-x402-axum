"""Exercise JSON bodies over real loopback HTTP without a payer key or signing."""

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

# 直接替换SDK类的方法，客户端延迟导入后仍能阻止真实密钥加载或签名。
from eth_account import Account

import kite_x402_client as client


NETWORK = "eip155:2368"
PAYER = "0x" + "11" * 20
RECIPIENT = "0x" + "22" * 20
NONCE = "0x" + "33" * 32
OPTION = {
    "scheme": "exact", "network": NETWORK, "asset": client.NETWORKS[NETWORK][0],
    "amount": "1000", "payTo": RECIPIENT,
}
PAYMENT = client.b64_encode_json({"payload": {"authorization": {
    "from": PAYER, "to": RECIPIENT, "value": "1000", "nonce": NONCE,
}}})


class ClientNullBodyTests(unittest.TestCase):
    def run_loopback(self, body=None, *, quote_only=False):
        observed = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                signed = self.headers.get("PAYMENT-SIGNATURE")
                observed.append((self.rfile.read(length), self.headers.get("Content-Type"), signed))
                self.send_response(200 if signed else 402)
                if signed:
                    header, value = "PAYMENT-RESPONSE", {
                        "success": True, "network": NETWORK, "transaction": "0x" + "44" * 32,
                    }
                else:
                    header, value = "PAYMENT-REQUIRED", {"x402Version": 2, "accepts": [OPTION]}
                self.send_header(header, client.b64_encode_json(value))
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")

            def log_message(self, *_args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        argv = ["kite_x402_client.py", "--method", "POST", "--url", f"http://127.0.0.1:{server.server_port}/fixture"]
        if body is not None:
            argv += ["--body", body]
        if quote_only:
            argv += ["--quote-only"]
        output, errors = io.StringIO(), io.StringIO()
        try:
            with (
                patch.object(sys, "argv", argv),
                patch.dict(os.environ, {} if quote_only else {"X402_PRIVATE_KEY": "synthetic-not-a-key"}, clear=True),
                patch.object(Account, "from_key", return_value=SimpleNamespace(address=PAYER)) as load_key,
                patch.object(client, "build_payment_header", return_value=PAYMENT) as sign,
                redirect_stdout(output), redirect_stderr(errors),
            ):
                # 保留真实 Requests 编码与 HTTP 传输；仅替换付款身份和授权构造。
                status = client.main()
                if quote_only:
                    load_key.assert_not_called()
                    sign.assert_not_called()
                else:
                    load_key.assert_called_once()
                    sign.assert_called_once()
        finally:
            server.shutdown()
            server.server_close()
            worker.join(timeout=5)
        self.assertFalse(worker.is_alive())
        self.assertEqual(status, 0, errors.getvalue())
        self.assertEqual(len(observed), 1 if quote_only else 2)
        self.assertIsNone(observed[0][2])
        if not quote_only:
            self.assertEqual(observed[1][2], PAYMENT)
            self.assertEqual(observed[0][:2], observed[1][:2])
            self.assertIn(NONCE, errors.getvalue())
        return observed

    def test_explicit_null_is_json_on_challenge_and_signed_retry(self):
        for body in ("null", " \n null\t"):
            with self.subTest(body=body):
                for raw, content_type, _ in self.run_loopback(body):
                    self.assertEqual(raw, b"null")
                    self.assertEqual(content_type, "application/json")

    def test_quote_only_preserves_null_without_loading_or_signing(self):
        observed = self.run_loopback("null", quote_only=True)
        self.assertEqual(observed[0][:2], (b"null", "application/json"))

    def test_omitted_body_remains_empty_without_json_content_type(self):
        for raw, content_type, _ in self.run_loopback():
            self.assertEqual(raw, b"")
            self.assertIsNone(content_type)

    def test_other_json_values_keep_their_types_on_both_requests(self):
        for body in ("false", "0", '""', "[]", "{}", '{"value": null, "label": "Kite"}'):
            with self.subTest(body=body):
                for raw, content_type, _ in self.run_loopback(body):
                    self.assertEqual(json.loads(raw), json.loads(body))
                    self.assertEqual(content_type, "application/json")


if __name__ == "__main__":
    unittest.main()
