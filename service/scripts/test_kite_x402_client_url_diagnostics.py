"""Verify URL diagnostics without changing real loopback requests or making signatures."""

import base64
import io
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
PAYER = "0x" + "11" * 20
RECIPIENT = "0x" + "22" * 20
OPTION = {
    "scheme": "exact", "network": NETWORK, "asset": client.NETWORKS[NETWORK][0],
    "amount": "1000", "payTo": RECIPIENT, "maxTimeoutSeconds": 60,
}
CHALLENGE = {"x402Version": 2, "accepts": [OPTION]}
PAYMENT = client.b64_encode_json({"payload": {"authorization": {
    "from": PAYER, "to": RECIPIENT, "value": "1000", "nonce": "0x" + "33" * 32,
}}})
RECEIPT = {"success": True, "network": NETWORK, "transaction": "0x" + "44" * 32}
MARKERS = ("fixture-user", "fixture-password", "fixture-query-value", "fixture-fragment")


def response(status, header, value):
    result = requests.Response()
    result.status_code = status
    result.headers[header] = client.b64_encode_json(value)
    result._content = b"{}"
    return result


class ClientUrlDiagnosticsTests(unittest.TestCase):
    def invoke(self, url, *, quote_only=False, responses=None):
        output, errors = io.StringIO(), io.StringIO()
        argv = ["kite_x402_client.py", "--url", url]
        if quote_only:
            argv += ["--quote-only"]
        with (
            patch.object(sys, "argv", argv),
            patch.dict(os.environ, {} if quote_only else {"X402_PRIVATE_KEY": "synthetic-not-a-key"}, clear=True),
            patch.object(Account, "from_key", return_value=SimpleNamespace(address=PAYER)) as load_key,
            patch.object(client, "build_payment_header", return_value=PAYMENT) as sign,
            redirect_stdout(output), redirect_stderr(errors),
        ):
            if responses is None:
                status = client.main()
                send = None
            else:
                with patch.object(client.requests, "request", side_effect=responses) as send:
                    status = client.main()
        return status, output.getvalue(), errors.getvalue(), send, load_key, sign

    def assert_private_free(self, output, errors):
        for marker in MARKERS:
            self.assertNotIn(marker, output + errors)

    def loopback(self, quote_only):
        observed = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                signed = bool(self.headers.get("PAYMENT-SIGNATURE"))
                observed.append((self.path, self.headers.get("Authorization"), signed))
                self.send_response(200 if signed else 402)
                self.send_header("PAYMENT-RESPONSE" if signed else "PAYMENT-REQUIRED",
                                 client.b64_encode_json(RECEIPT if signed else CHALLENGE))
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")

            def log_message(self, *_args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        endpoint = f"http://127.0.0.1:{server.server_port}/v1/fixture"
        url = endpoint.replace("http://", "http://fixture-user:fixture-password@")
        url += "?access=fixture-query-value&format=json#fixture-fragment"
        try:
            # 真实 Requests/HTTP 编码保留 URL 参数和 Basic 凭据；仅付款身份与授权构造为 mock。
            status, output, errors, _, load_key, sign = self.invoke(url, quote_only=quote_only)
        finally:
            server.shutdown()
            server.server_close()
            worker.join(timeout=5)
        self.assertFalse(worker.is_alive())
        self.assertEqual(status, 0, errors)
        self.assertEqual(len(observed), 1 if quote_only else 2)
        basic = "Basic " + base64.b64encode(b"fixture-user:fixture-password").decode()
        for path, authorization, _ in observed:
            self.assertEqual(path, "/v1/fixture?access=fixture-query-value&format=json")
            self.assertEqual(authorization, basic)
        self.assertEqual([item[2] for item in observed], [False] if quote_only else [False, True])
        if quote_only:
            load_key.assert_not_called()
            sign.assert_not_called()
        else:
            load_key.assert_called_once()
            sign.assert_called_once()
        self.assertIn(endpoint, output)
        self.assert_private_free(output, errors)

    def test_quote_only_banner_redacts_credentials_but_preserves_http_target(self):
        self.loopback(True)

    def test_both_paid_banners_redact_credentials_but_preserve_http_target(self):
        self.loopback(False)

    def test_unsigned_transport_failure_does_not_echo_url_components(self):
        url = "https://fixture-user:fixture-password@example.test/v1/fixture?access=fixture-query-value#fixture-fragment"
        status, output, errors, send, load_key, sign = self.invoke(
            url, quote_only=True, responses=[requests.Timeout(url)],
        )
        self.assertEqual(status, 1)
        self.assertIn("initial request failed (Timeout)", errors)
        self.assertEqual(send.call_args.args[1], url)
        load_key.assert_not_called()
        sign.assert_not_called()
        self.assert_private_free(output, errors)

    def test_signed_transport_failure_retains_reconciliation_without_echoing_url(self):
        url = "https://fixture-user:fixture-password@example.test/v1/fixture?access=fixture-query-value#fixture-fragment"
        status, output, errors, send, _, sign = self.invoke(url, responses=[
            response(402, "PAYMENT-REQUIRED", CHALLENGE), requests.Timeout(url),
        ])
        self.assertEqual(status, 1)
        self.assertEqual(send.call_count, 2)
        self.assertTrue(all(call.args[1] == url for call in send.call_args_list))
        self.assertIn("To reconcile this authorization:", errors)
        sign.assert_called_once()
        self.assert_private_free(output, errors)

    def test_malformed_target_uses_safe_diagnostic_without_changing_request_input(self):
        url = "http://fixture-user:fixture-password@[broken/v1/fixture?access=fixture-query-value#fixture-fragment"
        status, output, errors, send, _, _ = self.invoke(
            url, quote_only=True, responses=[requests.exceptions.InvalidURL(url)],
        )
        self.assertEqual(status, 1)
        self.assertEqual(send.call_args.args[1], url)
        self.assertIn("[invalid URL]", output)
        self.assert_private_free(output, errors)

    def test_plain_endpoint_still_appears_in_the_progress_banner(self):
        for url in ("http://example.test/v1/fixture", "https://example.test:8443/v1/fixture",
                    "http://[::1]:8402/v1/fixture"):
            with self.subTest(url=url):
                status, output, errors, send, _, sign = self.invoke(
                    url, quote_only=True, responses=[response(402, "PAYMENT-REQUIRED", CHALLENGE)],
                )
                self.assertEqual(status, 0, errors)
                self.assertIn("unauthenticated GET " + url, output)
                self.assertEqual(send.call_args.args[1], url)
                sign.assert_not_called()


if __name__ == "__main__":
    unittest.main()
