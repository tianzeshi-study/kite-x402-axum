import base64
import json
import unittest
from io import BytesIO
from json import dumps
from types import SimpleNamespace
from unittest.mock import patch
from requests import Response

import kite_x402_passport_release as release
from kite_x402_reconcile import AUTHORIZATION_USED, TRANSFER, padded_address


COMMIT = "a" * 40
PROBE = "b" * 32
PAYER = "0x" + "11" * 20
PAY_TO = "0x" + "22" * 20
NONCE = "0x" + "33" * 32
TX = "0x" + "44" * 32
BLOCK_HASH = "0x" + "55" * 32


class PassportReleaseTests(unittest.TestCase):
    def setUp(self):
        self.body = release.fixture(COMMIT, PROBE)
        self.receipt = {"success": True, "network": release.NETWORK, "transaction": TX}
        self.evidence = {
            "probe": PROBE, "payer": PAYER, "pay_to": PAY_TO, "nonce": NONCE,
            "payment_response": self.receipt, "passport_response": self.body, "service_response": self.body,
        }

    def rpc(self, recipient=PAY_TO, amount=release.AMOUNT):
        receipt = {
            "transactionHash": TX, "blockHash": BLOCK_HASH, "blockNumber": "0x12", "status": "0x1",
            "logs": [
                {"address": release.ASSET, "topics": [AUTHORIZATION_USED, padded_address(PAYER), NONCE]},
                {
                    "address": release.ASSET, "topics": [TRANSFER, padded_address(PAYER), padded_address(recipient)],
                    "data": f"0x{amount:064x}",
                },
            ],
        }
        responses = {
            "eth_chainId": hex(2368), "eth_blockNumber": "0x13", "eth_call": f"0x{1:064x}",
            "eth_getTransactionReceipt": receipt,
        }

        def post(url, *, json, timeout, allow_redirects, stream):
            self.assertEqual(url, release.RPC_URL)
            self.assertFalse(allow_redirects)
            self.assertTrue(stream)
            method = json["method"]
            if method == "eth_getTransactionReceipt":
                self.assertEqual(json["params"], (TX,))
            # 用纯内存Requests响应保留流读取及context manager契约，不访问RPC。
            reply = Response()
            reply.status_code = 200
            reply.raw = BytesIO(dumps({"jsonrpc": "2.0", "id": 1, "result": responses[method]}).encode())
            return reply

        return SimpleNamespace(post=post)

    def test_verifies_chain_and_records_the_settlement(self):
        proof = release.verify(self.rpc(), self.evidence, COMMIT)
        self.assertEqual(proof["commit"], COMMIT)
        self.assertTrue(proof["upstream_verified"])
        self.assertEqual(proof["chain_proof"]["transaction"], TX)
        self.assertEqual(proof["chain_proof"]["status"], "confirmed")
        self.assertEqual(proof["payment_response"], self.receipt)

    def test_submission_keeps_the_merchant_response_instead_of_copying_passports(self):
        # The workflow's "both responses must match" check only means something if
        # the two bodies came from different observers.
        proof = release.verify(self.rpc(), self.evidence, COMMIT)
        document = release.submission(self.evidence, proof)
        self.assertEqual(document["service_response"], self.body)
        self.assertEqual(document["passport_response"], self.body)
        disagreement = self.body | {"status": "pending"}
        with self.assertRaisesRegex(release.AcceptanceError, "both responses"):
            release.verify(self.rpc(), self.evidence | {"service_response": disagreement}, COMMIT)

    def test_rejects_missing_or_mismatched_release_evidence_before_rpc(self):
        cases = (
            ({"passport_response": {}}, COMMIT, "both responses"),
            ({}, "c" * 40, "both responses"),
            ({"payment_response": {}}, COMMIT, "PAYMENT-RESPONSE"),
            ({"nonce": None}, COMMIT, "nonce"),
        )
        for changes, commit, message in cases:
            with self.subTest(changes=changes, commit=commit), self.assertRaisesRegex(release.AcceptanceError, message):
                release.verify(None, self.evidence | changes, commit)

    @patch.object(release.time, "sleep")
    def test_rejects_a_receipt_that_transferred_the_wrong_amount_or_recipient(self, sleep):
        for rpc in (self.rpc(amount=1), self.rpc(recipient=PAYER)):
            with self.assertRaisesRegex(release.AcceptanceError, "matching transfer"):
                release.verify(rpc, self.evidence, COMMIT)
        self.assertEqual(sleep.call_count, 8)

    def test_passport_must_return_success_and_the_expected_chain(self):
        details = {"status_code": 200, "chain_id": 2368, "response_body": json.dumps(self.body)}
        self.assertEqual(release.passport_body({"status": "success", "x402": details}), self.body)
        for changes in ({"status_code": 402}, {"chain_id": 5042002}):
            with self.assertRaises(release.AcceptanceError):
                release.passport_body({"status": "success", "x402": details | changes})

    def test_captures_nonce_only_for_the_expected_testnet_authorization(self):
        envelope = {
            "x402Version": 2,
            "accepted": {
                "scheme": "exact", "network": release.NETWORK, "asset": release.ASSET,
                "payTo": PAY_TO, "amount": str(release.AMOUNT),
            },
            "payload": {"authorization": {"from": PAYER, "to": PAY_TO, "value": str(release.AMOUNT), "nonce": NONCE}},
        }
        header = base64.b64encode(json.dumps(envelope).encode()).decode()
        self.assertEqual(release.authorization(header, PAYER, PAY_TO), NONCE)
        with self.assertRaisesRegex(release.AcceptanceError, "configured payer"):
            release.authorization(header, PAY_TO, PAYER)


if __name__ == "__main__":
    unittest.main()
