"""远端挑战必须在签名之前通过与只读报价相同的协议校验。"""
import copy
import unittest
from unittest.mock import patch

import kite_x402_client as client
import test_kite_x402_client as fixtures


class PaidOptionValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures.ClientOptionAndCapTests.setUpClass()
        cls.payer_key = fixtures.ClientOptionAndCapTests.payer_key
        cls.option = fixtures.ClientOptionAndCapTests.testnet_option
        cls.receipt = {"success": True, "network": fixtures.NETWORK, "transaction": "0x" + "42" * 32}

    def run_option(self, option=None, version=2, *, mock_signing=True):
        option = copy.deepcopy(self.option if option is None else option)
        challenge = fixtures.response(402, **{"Payment-Required": fixtures.encode_header({
            "x402Version": version, "accepts": [option],
        })})
        settled = fixtures.response(200, **{"Payment-Response": fixtures.encode_header(self.receipt)})
        # 无效挑战的负向用例只观察是否触及签名入口，不使用钱包或网络。
        payment = client.b64_encode_json({"payload": {"authorization": {
            "from": "0x" + "11" * 20, "to": self.option["payTo"], "value": "1000", "nonce": "0x" + "22" * 32,
        }}})
        kwargs = {"return_value": payment} if mock_signing else {"wraps": client.build_payment_header}
        with patch.object(client, "build_payment_header", **kwargs) as sign:
            status, errors, send = fixtures.ClientOptionAndCapTests.run_client(
                self, challenge, settled, argv=["--max-usd", "0"]
            )
        return status, errors, send, sign

    def test_paid_mode_rejects_unsupported_protocol_versions_before_signing(self):
        for version in (1, 3, "2", True, None):
            with self.subTest(version=version):
                status, errors, send, sign = self.run_option(version=version)
                self.assertEqual(status, 1)
                self.assertIn("x402 v2 exact", errors)
                self.assertEqual(send.call_count, 1)
                sign.assert_not_called()

    def test_paid_mode_rejects_unsupported_schemes_before_signing(self):
        for scheme in ("upto", "exact-permit2", "", None):
            with self.subTest(scheme=scheme):
                status, errors, send, sign = self.run_option({**self.option, "scheme": scheme})
                self.assertEqual(status, 1)
                self.assertIn("x402 v2 exact", errors)
                self.assertEqual(send.call_count, 1)
                sign.assert_not_called()

    def test_disabling_the_price_cap_does_not_disable_protocol_amount_validation(self):
        for amount in ("0", "-1", str(1 << 256), True, None):
            with self.subTest(amount=amount):
                status, errors, send, sign = self.run_option({**self.option, "amount": amount})
                self.assertEqual(status, 1)
                self.assertIn("positive uint256 decimal string", errors)
                self.assertEqual(send.call_count, 1)
                sign.assert_not_called()

    def test_valid_v2_exact_payment_still_signs_once_and_requires_settlement(self):
        status, _, send, sign = self.run_option(mock_signing=False)
        self.assertEqual(status, 0)
        self.assertEqual(send.call_count, 2)
        sign.assert_called_once()

    def test_existing_positive_json_integer_amount_remains_compatible(self):
        status, _, send, sign = self.run_option({**self.option, "amount": 1000}, mock_signing=False)
        self.assertEqual(status, 0)
        self.assertEqual(send.call_count, 2)
        sign.assert_called_once()


if __name__ == "__main__":
    unittest.main()
