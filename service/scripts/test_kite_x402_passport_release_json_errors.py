"""Malformed JSON must preserve the release fixture's single-attempt boundary."""

import base64
import http.client
import io
import os
import subprocess
from functools import wraps
import json
import sys
import tempfile
import threading
import unittest
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import Mock, patch

import requests

import kite_x402_passport_release as release


COMMIT, PROBE = "a" * 40, "b" * 32
PAYER, PAY_TO = "0x" + "11" * 20, "0x" + "22" * 20
NONCE, TX = "0x" + "33" * 32, "0x" + "44" * 32


def encoded(value):
    return base64.b64encode(json.dumps(value).encode()).decode()


class QuietCapture(release.CaptureHandler):
    def log_message(self, *_args):
        pass


class ObservedServer(ThreadingHTTPServer):
    def handle_error(self, _request, _address):
        # 记录真实处理线程的异常类型，避免原版断连被误当测试框架错误。
        self.handler_errors.append(type(sys.exc_info()[1]).__name__)


def standalone_release_process(test):
    @wraps(test)
    def isolated(self):
        if os.environ.get("KITE_PASSPORT_JSON_ISOLATED_TEST") == "1":
            return test(self)
        # 其他支付客户端依赖会提高全局递归上限；独立进程还原release脚本实际入口。
        # 不调整解码器限制，不mock解析器，也不放宽任何HTTP、文件或重复付款断言。
        reply = subprocess.run(
            [sys.executable, "-B", "-X", "utf8", "-m", "unittest", self.id(), "-v"],
            cwd=Path(__file__).resolve().parent,
            env={**os.environ, "KITE_PASSPORT_JSON_ISOLATED_TEST": "1"},
            capture_output=True, timeout=15,
        )
        self.assertEqual(reply.returncode, 0, (reply.stdout + reply.stderr).decode("utf-8", "replace"))
    return isolated


class PassportReleaseJsonErrorsTests(unittest.TestCase):
    def setUp(self):
        if os.environ.get("KITE_PASSPORT_JSON_ISOLATED_TEST") != "1":
            return
        self.body = release.fixture(COMMIT, PROBE)
        self.receipt = {"success": True, "network": release.NETWORK, "transaction": TX}
        self.payment = encoded({
            "x402Version": 2,
            "accepted": {"scheme": "exact", "network": release.NETWORK,
                         "asset": release.ASSET, "payTo": PAY_TO, "amount": str(release.AMOUNT)},
            "payload": {"authorization": {"from": PAYER, "to": PAY_TO,
                                         "value": str(release.AMOUNT), "nonce": NONCE}},
        })
        # Linux允许比Windows更深的C栈；保持真实JSON和64KiB头长约束，不修改解析限制。
        depth = 16384
        self.deep = '{"private-fixture-marker":' + '[' * depth + '0' + ']' * depth + '}'
        with self.assertRaises(RecursionError):
            json.loads(self.deep)
        self.deep_header = base64.b64encode(self.deep.encode()).decode()
        self.assertLess(len(self.deep_header), 64 * 1024)

    @contextmanager
    def capture(self, *, response_body=None, receipt_header=None):
        response = requests.Response()
        response.status_code = 200
        response._content = response_body if response_body is not None else json.dumps(self.body).encode()
        response.headers.update({"Content-Type": "application/json", "PAYMENT-RESPONSE":
                                 receipt_header if receipt_header is not None else encoded(self.receipt)})
        session = Mock()
        session.__enter__ = Mock(return_value=session)
        session.__exit__ = Mock(return_value=False)
        session.get.return_value = response
        errors = io.StringIO()
        with tempfile.TemporaryDirectory() as folder, ObservedServer(("127.0.0.1", 0), QuietCapture) as server:
            server.fixture_path = "/v1/fixture"
            server.public_host, server.axum_url = "fixture.invalid", "http://127.0.0.1:9"
            server.payer, server.pay_to, server.probe = PAYER, PAY_TO, PROBE
            server.capture = Path(folder) / "capture.json"
            server.attempt_started, server.attempt_lock = False, threading.Lock()
            server.handler_errors = []
            with patch.object(release.requests, "Session", return_value=session), redirect_stderr(errors):
                thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
                thread.start()
                try:
                    # 只有测试客户端到临时loopback端口的真实HTTP；转发会话是内存Response。
                    yield server, session.get, errors
                finally:
                    server.shutdown()
                    thread.join(timeout=2)
                    self.assertFalse(thread.is_alive())
            self.assertNotIn("private-fixture-marker", errors.getvalue())
            self.assertNotIn(self.payment, errors.getvalue())
            self.assertNotIn(self.deep_header, errors.getvalue())

    def request(self, server, header):
        connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=2)
        try:
            connection.request("GET", server.fixture_path, headers={"PAYMENT-SIGNATURE": header})
            reply = connection.getresponse()
            body = reply.read()
            return reply.status, body
        except http.client.RemoteDisconnected:
            # 原版异常被服务端关闭连接；按实际HTTP结果做断言，而非吞掉产品失败。
            return None, b""
        finally:
            connection.close()

    @standalone_release_process
    def test_duplicate_nonce_is_rejected_before_reserving_or_forwarding(self):
        raw = base64.b64decode(self.payment).replace(
            b'"nonce":', br'"n\u006fnce":"private-fixture-marker","nonce":'
        )
        with self.capture() as (server, forward, _errors):
            self.assertEqual(self.request(server, base64.b64encode(raw).decode())[0], 400)
            self.assertFalse(server.attempt_started)
            self.assertFalse(server.capture.exists())
            forward.assert_not_called()

    @standalone_release_process
    def test_duplicate_receipt_or_body_fields_keep_the_attempt_locked_without_evidence(self):
        receipt = '{"success":false,' + json.dumps(self.receipt)[1:]
        body = '{"status":"unpaid",' + json.dumps(self.body)[1:]
        for options in ({"receipt_header": base64.b64encode(receipt.encode()).decode()},
                        {"response_body": body.encode()}):
            with self.subTest(source=next(iter(options))), self.capture(**options) as (server, forward, _errors):
                self.assertEqual(self.request(server, self.payment)[0], 502)
                self.assertTrue(server.attempt_started)
                self.assertFalse(server.capture.exists())
                self.assertEqual(self.request(server, self.payment)[0], 409)
                forward.assert_called_once()

    @standalone_release_process
    def test_deep_authorization_is_rejected_before_reserving_or_forwarding(self):
        with self.capture() as (server, forward, _errors):
            outcome = self.request(server, self.deep_header)
            self.assertEqual(outcome[0], 400, server.handler_errors)
            self.assertFalse(server.attempt_started)
            self.assertFalse(server.capture.exists())
            forward.assert_not_called()
            self.assertEqual(server.handler_errors, [])

    @standalone_release_process
    def test_invalid_settlement_json_keeps_the_attempt_locked_without_a_capture(self):
        for header in [self.deep_header, "not-base64!", encoded([])]:
            with self.subTest(header_kind="deep" if header == self.deep_header else "invalid"):
                with self.capture(receipt_header=header) as (server, forward, _errors):
                    outcome = self.request(server, self.payment)
                    self.assertEqual(outcome[0], 502, server.handler_errors)
                    self.assertTrue(server.attempt_started)
                    self.assertFalse(server.capture.exists())
                    self.assertEqual(self.request(server, self.payment)[0], 409)
                    forward.assert_called_once()
                    self.assertEqual(server.handler_errors, [])

    @standalone_release_process
    def test_invalid_merchant_json_does_not_leave_an_empty_capture(self):
        for body in [self.deep.encode(), b"not-json"]:
            with self.subTest(deep=body == self.deep.encode()):
                with self.capture(response_body=body) as (server, forward, _errors):
                    outcome = self.request(server, self.payment)
                    self.assertEqual(outcome[0], 502, server.handler_errors)
                    self.assertFalse(server.capture.exists(), "invalid evidence must not create a capture file")
                    self.assertTrue(server.attempt_started)
                    self.assertEqual(self.request(server, self.payment)[0], 409)
                    forward.assert_called_once()
                    self.assertEqual(server.handler_errors, [])

    @standalone_release_process
    def test_deep_record_and_verify_files_fail_before_rpc_with_a_short_error(self):
        with tempfile.TemporaryDirectory() as folder:
            capture, passport, evidence = [Path(folder) / name for name in ["capture.json", "passport.json", "proof.json"]]
            for mode, bad_path in [("record", capture), ("record", passport), ("verify", evidence)]:
                with self.subTest(mode=mode, bad_file=bad_path.name):
                    for path in [capture, passport, evidence]:
                        path.write_text("{}", encoding="utf-8")
                    bad_path.write_text(self.deep, encoding="utf-8")
                    argv = [mode, "--commit", COMMIT]
                    argv += ["--capture", str(capture), "--passport-output", str(passport)] if mode == "record" else ["--evidence", str(evidence)]
                    out, err = io.StringIO(), io.StringIO()
                    with patch.object(release.requests, "Session") as http, redirect_stdout(out), redirect_stderr(err):
                        try:
                            status = release.main(argv)
                        except RecursionError:
                            status = "uncaught RecursionError"
                    self.assertEqual(status, 1)
                    self.assertEqual(out.getvalue(), "")
                    self.assertTrue(err.getvalue().startswith("error:"))
                    self.assertNotIn("private-fixture-marker", err.getvalue())
                    self.assertNotIn("Traceback", err.getvalue())
                    http.assert_not_called()

    @standalone_release_process
    def test_deep_passport_body_is_an_acceptance_error_and_valid_modes_still_work(self):
        details = {"status_code": 200, "chain_id": 2368, "response_body": self.deep}
        try:
            release.passport_body({"status": "success", "x402": details})
        except (release.AcceptanceError, RecursionError) as error:
            observed = type(error)
        else:
            observed = None
        self.assertIs(observed, release.AcceptanceError)
        for body in [{"response_body": json.dumps(self.body)}, {"parsed_response_body": self.body}]:
            self.assertEqual(release.passport_body({"status": "success", "x402": details | body}), self.body)

    @standalone_release_process
    def test_valid_capture_keeps_the_merchant_body_and_never_resends(self):
        with self.capture() as (server, forward, _errors):
            self.assertEqual(self.request(server, self.payment), (200, json.dumps(self.body).encode()))
            document = json.loads(server.capture.read_text(encoding="utf-8"))
            self.assertEqual(document, {"probe": PROBE, "payer": PAYER, "pay_to": PAY_TO,
                                       "nonce": NONCE, "payment_response": self.receipt, "service_response": self.body})
            self.assertTrue(server.attempt_started)
            self.assertEqual(self.request(server, self.payment)[0], 409)
            forward.assert_called_once_with(server.axum_url + server.fixture_path,
                                           headers={"Host": server.public_host, "X-Forwarded-Proto": "https",
                                                    "PAYMENT-SIGNATURE": self.payment},
                                           timeout=75, allow_redirects=False)
            self.assertEqual(server.handler_errors, [])


if __name__ == "__main__":
    unittest.main()
