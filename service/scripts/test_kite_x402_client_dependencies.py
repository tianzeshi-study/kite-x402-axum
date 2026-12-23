"""Quote-only startup must work without loading the payment signing dependency."""

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path


# 每个用例启动新解释器，避免父进程已导入的签名库掩盖只读模式的依赖。
RUN_CLIENT = r'''
import base64
import importlib.abc
import json
import runpy
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace

import requests

script = Path(sys.argv.pop(1))
sdk_mode = sys.argv.pop(1)
sys.argv[0] = str(script)
sys.path.insert(0, str(script.parent))
evidence = {"sdk_imports": [], "key_loads": 0, "signatures": 0, "requests": []}

class MissingSigningSDK(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname == "eth_account" or fullname.startswith("eth_account."):
            evidence["sdk_imports"].append(fullname)
            raise ModuleNotFoundError("signing SDK deliberately absent", name=fullname)

class FakeAccount:
    @staticmethod
    def from_key(key):
        evidence["key_loads"] += 1
        return SimpleNamespace(address="0x" + "11" * 20)

    @staticmethod
    def sign_typed_data(*args, **kwargs):
        evidence["signatures"] += 1
        return SimpleNamespace(signature=b"s" * 65)

if sdk_mode == "absent":
    sys.meta_path.insert(0, MissingSigningSDK())
else:
    sdk = ModuleType("eth_account")
    sdk.Account = FakeAccount
    sys.modules["eth_account"] = sdk

def encode(value):
    return base64.b64encode(json.dumps(value).encode()).decode()

def request(method, url, **kwargs):
    # 只在内存里回放 HTTP；任何测试都不连接商家、RPC 或付款设施。
    evidence["requests"].append({
        "method": method, "body": kwargs.get("json"),
        "signed": "PAYMENT-SIGNATURE" in kwargs.get("headers", {}),
        "redirects": kwargs.get("allow_redirects"),
    })
    reply = requests.Response()
    reply._content = b'{}'
    if len(evidence["requests"]) == 1:
        reply.status_code = 402
        reply.headers["PAYMENT-REQUIRED"] = encode({"x402Version": 2, "accepts": [{
            "scheme": "exact", "network": "eip155:2368", "amount": "1000",
            "asset": "0x38129cf4ce5e183eff248f42a7d345bb1b47621a",
            "payTo": "0x" + "22" * 20,
            "extra": {"name": "pieUSD", "version": "1"},
        }]})
    else:
        reply.status_code = 200
        reply.headers["PAYMENT-RESPONSE"] = encode({
            "success": True, "network": "eip155:2368", "transaction": "0x" + "ab" * 32,
        })
    return reply

requests.request = request
try:
    runpy.run_path(str(script), run_name="__main__")
finally:
    print("\nDEPENDENCY_EVIDENCE " + json.dumps(evidence), file=sys.stderr)
'''


class ClientDependencyTests(unittest.TestCase):
    def invoke(self, *args, sdk="absent", stdout=subprocess.PIPE):
        env = os.environ.copy()
        env.pop("X402_PRIVATE_KEY", None)
        env.pop("X402_MAX_PAYMENT_USD", None)
        reply = subprocess.run(
            [sys.executable, "-I", "-B", "-X", "utf8", "-c", RUN_CLIENT,
             str(Path(__file__).with_name("kite_x402_client.py")), sdk, *args],
            env=env, stdout=stdout, stderr=subprocess.PIPE, text=True, encoding="utf-8", timeout=30,
        )
        marker = "DEPENDENCY_EVIDENCE "
        lines = [line for line in reply.stderr.splitlines() if line.startswith(marker)]
        self.assertEqual(len(lines), 1, reply.stderr)
        return reply, json.loads(lines[0][len(marker):])

    def assert_unsigned_quote(self, reply, evidence, method, body):
        self.assertEqual(reply.returncode, 0, reply.stderr)
        self.assertIn('"amount": "1000"', reply.stdout)
        self.assertEqual(evidence, {
            "sdk_imports": [], "key_loads": 0, "signatures": 0,
            "requests": [{"method": method, "body": body, "signed": False, "redirects": False}],
        })

    def test_get_quote_needs_no_signing_sdk(self):
        reply, evidence = self.invoke("--quote-only", "--url", "http://localhost/v1/example")
        self.assert_unsigned_quote(reply, evidence, "GET", None)

    def test_post_quote_preserves_body_without_signing_sdk(self):
        body = {"city": "Beijing", "days": 2}
        reply, evidence = self.invoke(
            "--quote-only", "--url", "http://localhost/v1/example",
            "--method", "POST", "--body", json.dumps(body),
        )
        self.assert_unsigned_quote(reply, evidence, "POST", body)

    def test_help_needs_no_signing_sdk_or_http(self):
        reply, evidence = self.invoke("--help")
        self.assertEqual(reply.returncode, 0, reply.stderr)
        self.assertIn("--quote-only", reply.stdout)
        self.assertEqual(evidence, {"sdk_imports": [], "key_loads": 0, "signatures": 0, "requests": []})

    def test_invalid_quote_arguments_stop_without_signing_sdk_or_http(self):
        reply, evidence = self.invoke(
            "--quote-only", "--url", "http://localhost/v1/example", "--payment-timeout", "0",
        )
        self.assertEqual(reply.returncode, 2, reply.stderr)
        self.assertIn("--payment-timeout must be between", reply.stderr)
        self.assertEqual(evidence, {"sdk_imports": [], "key_loads": 0, "signatures": 0, "requests": []})

    def test_paid_mode_without_sdk_stops_before_http_with_install_hint(self):
        reply, evidence = self.invoke(
            "--url", "http://localhost/v1/example", "--private-key", "synthetic-key-placeholder",
        )
        self.assertEqual(reply.returncode, 2, reply.stderr)
        self.assertIn("payments require eth-account", reply.stderr)
        self.assertNotIn("Traceback", reply.stderr)
        self.assertNotIn("synthetic-key-placeholder", reply.stdout + reply.stderr)
        self.assertEqual(evidence, {
            "sdk_imports": ["eth_account"], "key_loads": 0, "signatures": 0, "requests": [],
        })

    def test_paid_mode_keeps_one_key_load_signature_and_retry(self):
        reply, evidence = self.invoke(
            "--url", "http://localhost/v1/example", "--private-key", "synthetic-key-placeholder", sdk="fake",
        )
        self.assertEqual(reply.returncode, 0, reply.stderr)
        self.assertEqual(evidence["key_loads"], 1)
        self.assertEqual(evidence["signatures"], 1)
        self.assertEqual(evidence["requests"], [
            {"method": "GET", "body": None, "signed": False, "redirects": False},
            {"method": "GET", "body": None, "signed": True, "redirects": False},
        ])

    def invoke_with_closed_pipe(self, mode):
        # A real pipe also catches errors deferred until Python flushes stdout at exit.
        reader, writer = os.pipe()
        os.close(reader)
        with os.fdopen(writer, "wb") as output:
            reply, evidence = self.invoke(
                mode, "--url", "http://localhost/v1/example",
                "--private-key", "synthetic-key-placeholder", sdk="fake", stdout=output,
            )
        self.assertEqual(reply.returncode, 1, reply.stderr)
        self.assertNotIn("Traceback", reply.stderr)
        self.assertNotIn("BrokenPipeError", reply.stderr)
        return reply.stderr, [request["signed"] for request in evidence["requests"]]

    def test_closed_pipe_after_payment_preserves_transaction_without_retrying(self):
        errors, signed = self.invoke_with_closed_pipe("--payment-json")
        self.assertEqual(signed, [False, True])
        self.assertIn("could not write the payment summary", errors)
        self.assertIn("Reconcile the original payment before retrying", errors)
        self.assertIn("--transaction 0x" + "ab" * 32, errors)

    def test_closed_pipe_before_payment_stops_the_signed_request(self):
        errors, signed = self.invoke_with_closed_pipe("--payment-events-json")
        self.assertEqual(signed, [False])
        self.assertIn("no signed request was sent", errors)


if __name__ == "__main__":
    unittest.main()
