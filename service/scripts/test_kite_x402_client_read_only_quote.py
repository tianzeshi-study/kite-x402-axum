import io
import json
import os
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import kite_x402_client as client
from kite_x402_client import load_expected_quote


class ReadOnlyQuoteTests(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.quote = {
            "network": "eip155:2368",
            "asset": "0x38129cf4ce5e183eff248f42a7d345bb1b47621a",
            "amount": "1000000000000000",
            "payTo": "0x" + "22" * 20,
        }
        self.path = "/v1/report/caf%C3%A9"
        self.payload = {
            "x402Version": 2, "method": "POST", "path": self.path,
            "accepts": [
                {"scheme": "exact", **self.quote, "network": "eip155:2366"},
                {"scheme": "exact", **self.quote},
            ],
        }
        self.status = 200
        self.raw_body = None
        test = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                target = urlsplit(self.path)
                test.calls.append((
                    self.command, target.path, parse_qs(target.query),
                    self.headers.get("PAYMENT-SIGNATURE"), self.headers.get("Content-Length"),
                ))
                body = test.raw_body if test.raw_body is not None else json.dumps(test.payload).encode()
                self.send_response(test.status if target.path == "/.well-known/x402/quote" else 404)
                if test.status == 302:
                    self.send_header("Location", "/v1/report")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                try:
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            do_POST = do_GET

            def log_message(self, *_args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        worker = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        worker.start()
        self.addCleanup(worker.join)
        self.addCleanup(server.shutdown)
        self.url = f"http://127.0.0.1:{server.server_port}/v1/report/café?private=omit"

    def invoke(self, *args, url=None, method="POST"):
        self.calls.clear()
        return subprocess.run(
            [sys.executable, "-B", str(Path(__file__).with_name("kite_x402_client.py")),
             "--read-only-quote", "--url", url or self.url, "--method", method,
             "--network", "eip155:2368", *args],
            env={**os.environ, "X402_PRIVATE_KEY": "intentionally-invalid", "no_proxy": "127.0.0.1"},
            capture_output=True, text=True, encoding="utf-8", timeout=10,
        )

    def assert_only_quote_requested(self):
        self.assertEqual(self.calls, [
            ("GET", "/.well-known/x402/quote", {"method": ["POST"], "path": [self.path]}, None, None),
        ])

    def test_post_quote_is_read_only_and_can_be_loaded_for_payment(self):
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assert_only_quote_requested()
        with TemporaryDirectory() as directory:
            quote_file = Path(directory) / "quote.json"
            quote_file.write_text(result.stdout, encoding="utf-8")
            self.assertEqual(load_expected_quote(quote_file), self.quote)

    def test_request_binding_includes_the_intended_body_without_sending_it_to_the_quote_endpoint(self):
        result = self.invoke("--bind-request", "--body", '{"name":"private-body"}')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assert_only_quote_requested()
        self.assertNotIn("private-body", result.stdout)
        self.assertNotIn("private=omit", result.stdout)
        bound = json.loads(result.stdout)
        self.assertRegex(bound.pop("requestSha256"), r"^[0-9a-f]{64}$")
        self.assertEqual(bound, self.quote)

        quote_file = Path(self.enterContext(TemporaryDirectory())) / "quote.json"
        quote_file.write_text(result.stdout, encoding="utf-8")
        argv = [
            "kite_x402_client.py", "--url", self.url, "--method", "POST",
            "--expect-quote", str(quote_file), "--bind-request",
        ]
        for body, expected in (
            ('{"name":"different-body"}', "request does not match --expect-quote"),
            ('{"name":"private-body"}', "missing --private-key"),
        ):
            with (
                self.subTest(expected=expected),
                patch.object(sys, "argv", [*argv, "--body", body]),
                patch.dict(os.environ, {}, clear=True),
                patch.object(client.requests, "request") as send,
                redirect_stderr(io.StringIO()) as errors,
            ):
                self.assertEqual(client.main(), 2)
                self.assertIn(expected, errors.getvalue())
                send.assert_not_called()

    def test_read_only_asset_quote_matches_the_paid_selection_and_cap(self):
        from eth_account import Account
        from test_kite_x402_client import encode_header, response

        chosen = {"scheme": "exact", **self.quote}
        other = {**chosen, "asset": "0x" + "ab" * 20}
        self.payload["accepts"] = [other, chosen]
        selector = ["--asset", "0x" + self.quote["asset"][2:].upper()]
        result = self.invoke(*selector)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_only_quote_requested()
        self.assertEqual(json.loads(result.stdout), self.quote)

        quote_file = Path(self.enterContext(TemporaryDirectory())) / "quote.json"
        quote_file.write_text(result.stdout, encoding="utf-8")
        payer = "0x" + "11" * 20
        authorization = {
            "from": payer, "to": self.quote["payTo"], "value": self.quote["amount"],
            "nonce": "0x" + "34" * 32,
        }
        receipt = {"success": True, "network": self.quote["network"], "transaction": "0x" + "42" * 32}
        argv = [
            "kite_x402_client.py", "--url", self.url, "--method", "POST",
            "--network", self.quote["network"], *selector,
            "--private-key", "mock-key", "--expect-quote", str(quote_file),
        ]
        for offer, cap, expected_error in (
            ({**chosen, "amount": "2000000000000000"}, "0.01", "quote differs"),
            (chosen, "0.0005", "exceeds the per-payment cap"),
            (chosen, "0.01", None),
        ):
            with self.subTest(cap=cap, expected_error=expected_error):
                challenge = response(402, **{"Payment-Required": encode_header({
                    "x402Version": 2, "accepts": [other, offer],
                })})
                settled = response(200, **{"Payment-Response": encode_header(receipt)})
                with (
                    patch.object(sys, "argv", [*argv, "--max-usd", cap]),
                    patch.object(Account, "from_key", return_value=SimpleNamespace(address=payer)),
                    patch.object(client, "build_payment_header", return_value=encode_header({
                        "payload": {"authorization": authorization},
                    })) as sign,
                    patch.object(client.requests, "request", side_effect=[challenge, settled]) as send,
                    redirect_stdout(io.StringIO()),
                    redirect_stderr(io.StringIO()) as errors,
                ):
                    status = client.main()
                self.assertNotIn("PAYMENT-SIGNATURE", send.call_args_list[0].kwargs["headers"])
                if expected_error:
                    self.assertEqual(status, 1)
                    self.assertIn(expected_error, errors.getvalue())
                    send.assert_called_once()
                    sign.assert_not_called()
                else:
                    self.assertEqual(status, 0, errors.getvalue())
                    self.assertEqual(send.call_count, 2)
                    sign.assert_called_once_with("mock-key", payer, chosen, resource=None)
                    self.assertEqual(send.call_args.kwargs["headers"]["PAYMENT-SIGNATURE"], sign.return_value)

    def test_missing_asset_returns_an_error_without_calling_the_business_route(self):
        result = self.invoke("--asset", "0x" + "ab" * 20)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertIn("no payment option for the requested network and asset", result.stderr)
        self.assert_only_quote_requested()

    def test_http_errors_and_redirects_do_not_invoke_business_route(self):
        for self.status in (302, 404, 503):
            with self.subTest(status=self.status):
                result = self.invoke()
                self.assertEqual(result.returncode, 1)
                self.assertIn(f"quote endpoint returned HTTP {self.status}", result.stderr)
                self.assertEqual(result.stdout, "")
                self.assert_only_quote_requested()

    def test_invalid_or_oversized_quotes_do_not_produce_output(self):
        overflow = json.dumps(self.payload | {"extension": "number"}).replace('"number"', "1e400")
        for body, error in (
            (b"{", "invalid JSON"),
            (overflow.encode(), "invalid JSON"),
            (b" " * (256 * 1024 + 1), "exceeds 256 KiB"),
            (json.dumps(self.payload | {"path": "/v1/other"}).encode(), "requested method and path"),
            (json.dumps(self.payload | {"accepts": []}).encode(), "no payment option"),
            (json.dumps(self.payload | {"x402Version": 1}).encode(), "expected an x402 v2 exact"),
        ):
            with self.subTest(error=error):
                self.raw_body = body
                result = self.invoke()
                self.assertEqual(result.returncode, 1)
                self.assertIn(error, result.stderr)
                self.assertEqual(result.stdout, "")
                self.assert_only_quote_requested()

    def test_non_json_constants_in_quote_extensions_are_rejected(self):
        self.raw_body = json.dumps(self.payload | {"extension": [float("nan")]}).encode()
        result = self.invoke()
        self.assertEqual(result.returncode, 1)
        self.assertIn("invalid JSON", result.stderr)
        self.assertEqual(result.stdout, "")
        self.assert_only_quote_requested()

    def test_duplicate_fields_are_rejected_even_when_the_last_value_matches(self):
        body = json.dumps(self.payload).encode()
        for field, response in (
            ("method", body.replace(b'"method":', b'"method":"GET","method":')),
            ("amount", body.replace(b'"amount":', b'"amount":"9","amount":')),
        ):
            with self.subTest(field=field):
                self.raw_body = response
                result = self.invoke()
                self.assertEqual(result.returncode, 1)
                self.assertIn("invalid JSON", result.stderr)
                self.assertEqual(result.stdout, "")
                self.assert_only_quote_requested()

    def test_invalid_arguments_stop_before_http(self):
        for args, kwargs in (
            (["--body", "{}"], {}),
            (["--expect-quote", "unused.json"], {}),
            ([], {"method": "post"}),
            ([], {"url": self.url.replace("127.0.0.1", "user:secret@127.0.0.1")}),
        ):
            with self.subTest(args=args):
                result = self.invoke(*args, **kwargs)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
                self.assertNotIn("user:secret", result.stderr)
                self.assertEqual(self.calls, [])


if __name__ == "__main__":
    unittest.main()
