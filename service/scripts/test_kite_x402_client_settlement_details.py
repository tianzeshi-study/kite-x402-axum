"""结算回报必须与原授权兼容；身份加载、签名和HTTP均为本地夹具。"""
import io
import os
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from types import SimpleNamespace
from unittest.mock import patch

# 直接替换SDK类的方法，客户端延迟导入后仍能阻止真实密钥加载或签名。
from eth_account import Account

import kite_x402_client as client
from test_kite_x402_client import encode_header, response


NETWORK = "eip155:2368"
PAYER = "0x" + "ab" * 20
REQUIREMENTS = {
    "scheme": "exact", "network": NETWORK,
    "asset": "0x38129cf4CE5E183eFF248F42A7D345Bb1B47621A",
    "amount": "100", "payTo": "0x" + "22" * 20,
    "maxTimeoutSeconds": 60, "extra": {"name": "pieUSD", "version": "1"},
}
RECEIPT = {"success": True, "network": NETWORK, "transaction": "0x" + "42" * 32}


class ClientSettlementDetailsTests(unittest.TestCase):
    def run_client(self, receipt, *, integer_amount=False):
        requirements = {**REQUIREMENTS, "amount": 100 if integer_amount else "100"}
        authorization = {"from": PAYER, "to": requirements["payTo"], "value": "100",
                         "validAfter": "0", "validBefore": "2000000000", "nonce": "0x" + "ff" * 32}
        # 非真实签名，仅固定原授权，检查CLI重试与返回码，不构造钱包或新付款。
        header = encode_header({"x402Version": 2, "accepted": requirements,
                                "payload": {"authorization": authorization, "signature": "fixture-only"}})
        challenge = response(402, **{"Payment-Required": encode_header({"x402Version": 2, "accepts": [requirements]})})
        settled = response(200, **{"Payment-Response": encode_header(receipt)})
        errors = io.StringIO()
        with (
            patch.object(sys, "argv", ["kite_x402_client.py", "--url", "http://localhost:8402/v1/fixture",
                                       "--private-key", "fixture-not-a-private-key"]),
            patch.dict(os.environ, {"X402_MAX_PAYMENT_USD": "1"}),
            patch.object(Account, "from_key", return_value=SimpleNamespace(address=PAYER)) as load,
            patch.object(Account, "sign_typed_data", side_effect=AssertionError("Real signing forbidden")) as real_sign,
            patch.object(client.secrets, "token_bytes", side_effect=AssertionError("Nonce generation forbidden")) as random,
            patch.object(client, "build_payment_header", return_value=header) as build,
            patch.object(client.requests, "request", side_effect=[challenge, settled]) as send,
            redirect_stdout(io.StringIO()), redirect_stderr(errors),
        ):
            status = client.main()
        self.assertEqual(load.call_count, 1)
        self.assertEqual(build.call_count, 1)
        real_sign.assert_not_called()
        random.assert_not_called()
        self.assertEqual(send.call_count, 2)
        self.assertNotIn("PAYMENT-SIGNATURE", send.call_args_list[0].kwargs["headers"])
        self.assertEqual(send.call_args_list[1].kwargs["headers"]["PAYMENT-SIGNATURE"], header)
        self.assertEqual(errors.getvalue().count("To reconcile this authorization:"), 1)
        return status, errors.getvalue()

    def assert_unconfirmed(self, receipt):
        status, error = self.run_client(receipt)
        self.assertEqual(status, 1)
        self.assertIn("Reconcile the original payment before retrying", error)

    def test_rejects_reported_payer_for_another_authorization(self):
        other_payer = "0x" + "cd" * 20
        self.assert_unconfirmed({**RECEIPT, "payer": f" {other_payer} ", "amount": "100"})

    def test_rejects_reported_amount_different_from_the_signed_authorization(self):
        self.assert_unconfirmed({**RECEIPT, "payer": PAYER, "amount": "101"})

    def test_rejects_malformed_present_settlement_details(self):
        for fields in [{"payer": {}}, {"payer": True}, {"payer": " \t"}, {"payer": "not-an-address"},
                       {"amount": 100}, {"amount": True}, {"amount": []}, {"amount": "-100"},
                       {"amount": "1e2"}, {"amount": "0"}, {"amount": ""},
                       {"amount": str(2 ** 256)}, {"amount": "1" * 5000}]:
            self.assert_unconfirmed({**RECEIPT, **fields})

    def test_accepts_matching_case_insensitive_payer_and_normalized_amount(self):
        status, _ = self.run_client({**RECEIPT, "payer": PAYER.upper(), "amount": " \t000100\n"})
        self.assertEqual(status, 0)

    def test_preserves_receipts_omitting_optional_payer_and_amount(self):
        status, _ = self.run_client(RECEIPT)
        self.assertEqual(status, 0)

    def test_preserves_null_optional_details_like_the_service_response_type(self):
        status, _ = self.run_client({**RECEIPT, "payer": None, "amount": None})
        self.assertEqual(status, 0)

    def test_matches_details_against_the_original_integer_amount_authorization(self):
        status, _ = self.run_client({**RECEIPT, "payer": PAYER, "amount": "100"}, integer_amount=True)
        self.assertEqual(status, 0)

    def test_matching_details_do_not_bypass_existing_receipt_guards(self):
        for fields in [{"success": False}, {"network": " eip155:2366 "}, {"network": 2368},
                       {"transaction": "not-a-hash"}]:
            with self.subTest(fields=fields):
                self.assert_unconfirmed({**RECEIPT, "payer": PAYER, "amount": "100", **fields})


if __name__ == "__main__":
    unittest.main()
