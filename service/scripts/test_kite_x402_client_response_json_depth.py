"""Signed-response decoding must preserve the existing single-attempt recovery flow."""

import base64
import io
import json
import os
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from types import SimpleNamespace
from unittest.mock import patch

import requests
from eth_account import Account

import kite_x402_client as client


def response(status, body=b"{}", **headers):
    result = requests.Response()
    result.status_code = status
    result.headers.update(headers)
    result.raw = io.BytesIO(body)
    return result


class SignedResponseDepthTests(unittest.TestCase):
    def setUp(self):
        self.network = "eip155:2368"
        self.payer = "0x" + "11" * 20
        self.requirements = {
            "scheme": "exact", "network": self.network,
            "asset": client.NETWORKS[self.network][0], "amount": "1000",
            "payTo": "0x" + "22" * 20, "maxTimeoutSeconds": 60,
            "extra": {"name": "pieUSD", "version": "1"},
        }
        self.challenge = {"x402Version": 2, "accepts": [self.requirements]}
        self.receipt = {"success": True, "network": self.network, "transaction": "0x" + "42" * 32}
        self.nonce = "0x" + "77" * 32
        self.payment = client.b64_encode_json({
            "payload": {"authorization": {
                "from": self.payer, "to": self.requirements["payTo"],
                "value": self.requirements["amount"], "nonce": self.nonce,
            }, "signature": "synthetic-signature"}
        })
        # 真实平衡JSON超过当前解析深度；不调整全局递归限制，也不只mock异常类型。
        depth = sys.getrecursionlimit() + 100
        self.deep_json = '{"nested":' + '[' * depth + '0' + ']' * depth + '}'
        with self.assertRaises(RecursionError):
            json.loads(self.deep_json)
        self.deep_header = base64.b64encode(self.deep_json.encode()).decode()

    def run_client(self, signed_response):
        initial = response(402, **{"PAYMENT-REQUIRED": client.b64_encode_json(self.challenge)})
        output, errors = io.StringIO(), io.StringIO()
        with (
            patch.object(sys, "argv", ["kite_x402_client.py", "--url", "http://localhost/v1/example"]),
            patch.dict(os.environ, {"X402_PRIVATE_KEY": "fixture", "X402_MAX_PAYMENT_USD": "1"}),
            patch.object(Account, "from_key", return_value=SimpleNamespace(address=self.payer)),
            patch.object(client, "build_payment_header", return_value=self.payment) as sign,
            patch.object(requests, "request", side_effect=[initial, signed_response]) as send,
            redirect_stdout(output), redirect_stderr(errors),
        ):
            status = client.main()
        # 构造签名和加载账户均是stub；只验证已签名请求后的解析与恢复，不创建钱包或付款。
        sign.assert_called_once()
        self.assertEqual(send.call_count, 2)
        self.assertNotIn("PAYMENT-SIGNATURE", send.call_args_list[0].kwargs["headers"])
        self.assertEqual(send.call_args_list[1].kwargs["headers"]["PAYMENT-SIGNATURE"], self.payment)
        self.assertIn("To reconcile this authorization:", errors.getvalue())
        self.assertIn("--nonce " + self.nonce, errors.getvalue())
        return status, output.getvalue(), errors.getvalue()

    def test_deep_settlement_header_keeps_unknown_outcome_and_reconciliation(self):
        status, _, errors = self.run_client(response(200, **{"PAYMENT-RESPONSE": self.deep_header}))
        self.assertEqual(status, 1)
        self.assertIn("invalid PAYMENT-RESPONSE header", errors)
        self.assertIn("Reconcile the original payment before retrying", errors)

    def test_deep_rejection_challenge_remains_a_failed_single_attempt(self):
        status, _, errors = self.run_client(response(402, **{"PAYMENT-REQUIRED": self.deep_header}))
        self.assertEqual(status, 1)
        self.assertIn("invalid PAYMENT-REQUIRED header", errors)

    def test_deep_response_body_keeps_text_fallback_with_a_valid_receipt(self):
        status, output, _ = self.run_client(response(
            200, body=self.deep_json.encode(), **{"PAYMENT-RESPONSE": client.b64_encode_json(self.receipt)}
        ))
        self.assertEqual(status, 0)
        self.assertIn(self.deep_json, output)

    def test_existing_receipt_and_non_json_fallback_contracts_remain(self):
        for body, header, expected in [
            (b"{}", client.b64_encode_json(self.receipt), 0),
            (b"opaque-success-body", client.b64_encode_json(self.receipt), 0),
            (b"{}", "not-base64!", 1),
            (b"{}", client.b64_encode_json({**self.receipt, "network": "eip155:2366"}), 1),
        ]:
            with self.subTest(body=body, expected=expected):
                status, _, errors = self.run_client(response(200, body=body, **{"PAYMENT-RESPONSE": header}))
                self.assertEqual(status, expected)
                if expected:
                    self.assertIn("Reconcile the original payment before retrying", errors)


if __name__ == "__main__":
    unittest.main()
