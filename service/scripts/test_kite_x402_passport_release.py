import base64
import json
import unittest
from io import BytesIO
from json import dumps
from types import SimpleNamespace
from unittest.mock import Mock, call, patch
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
FIXTURE_PATH = f"/v1/passport-release-{PROBE}"
FIXTURE_URL = f"https://fixture.example:8443{FIXTURE_PATH}"


class PassportPreflightTests(unittest.TestCase):
    def setUp(self):
        self.https = self.enterContext(patch.object(release, "HTTPSConnection"))
        self.http = self.enterContext(patch.object(release, "HTTPConnection"))
        self.cli_args = ["preflight", "--url", FIXTURE_URL, "--pay-to", PAY_TO]
        self.option = {
            "scheme": "exact", "network": release.NETWORK, "asset": release.ASSET,
            "amount": str(release.AMOUNT), "payTo": PAY_TO,
        }
        self.quote = {"x402Version": 2, "accepts": [self.option]}
        self.set_public_quote(self.quote)
        self.http.return_value.getresponse.return_value.__enter__.return_value = Mock(status=200)

    def set_public_quote(self, quote, status=402):
        response = Mock(status=status)
        response.getheader.return_value = base64.b64encode(dumps(quote).encode()).decode() if quote else None
        self.https.return_value.getresponse.return_value.__enter__.return_value = response
        return response

    def test_cli_checks_the_quote_and_custom_readiness_port_with_unsigned_gets(self):
        with patch("sys.stdout") as stdout:
            self.assertEqual(release.main(self.cli_args + ["--axum-port", "8403"]), 0)
        stdout.write.assert_any_call("Preflight passed: public eip155:2368 quote and local Axum /readyz are ready.")
        self.assertEqual(self.https.call_args.args, ("fixture.example", 8443))
        self.assertEqual(self.http.call_args.args, ("127.0.0.1", 8403))
        self.assertEqual(self.https.return_value.request.call_args_list, [call("GET", FIXTURE_PATH)])
        self.assertEqual(self.http.return_value.request.call_args_list, [call("GET", "/readyz")])

    def test_rejects_invalid_public_quotes_without_probing_readiness(self):
        cases = [
            (302, None, "public fixture returned HTTP 302"),
            (402, None, "missing public fixture PAYMENT-REQUIRED"),
            (402, self.quote | {"x402Version": 1}, "one x402 v2 payment option"),
            (402, self.quote | {"accepts": [self.option, self.option]}, "one x402 v2 payment option"),
        ]
        for field, wrong_value in {
            "scheme": "other", "network": "eip155:2366", "asset": PAYER, "amount": "1", "payTo": PAYER,
        }.items():
            cases.append((402, self.quote | {"accepts": [self.option | {field: wrong_value}]}, field))
        for status, quote, message in cases:
            with self.subTest(status=status, message=message):
                response = self.set_public_quote(quote, status=status)
                with self.assertRaisesRegex(release.AcceptanceError, message):
                    release.preflight(FIXTURE_URL, PAY_TO, 8402)
                response.read.assert_not_called()
        self.http.assert_not_called()

    def test_cli_fails_when_the_quote_is_correct_but_axum_is_not_ready(self):
        self.http.return_value.getresponse.return_value.__enter__.return_value.status = 503
        with patch("sys.stderr") as stderr, patch("sys.stdout") as stdout:
            self.assertEqual(release.main(self.cli_args), 1)
        stderr.write.assert_any_call("error: local Axum /readyz returned HTTP 503, expected 200")
        stdout.write.assert_not_called()

    def test_rejects_excessive_quote_nesting_without_probing_readiness(self):
        response = self.set_public_quote(self.quote)
        depth = 10000
        nested = b'{"nested":' + b"[" * depth + b"0" + b"]" * depth + b"}"
        response.getheader.return_value = base64.b64encode(nested).decode()
        with self.assertRaisesRegex(release.AcceptanceError, "public fixture PAYMENT-REQUIRED"):
            release.preflight(FIXTURE_URL, PAY_TO, 8402)
        self.http.assert_not_called()

    def test_rejects_raw_whitespace_and_controls_before_serving_or_probing(self):
        for origin in (
            " https://fixture.example", "https://fix\tture.example", "https://fix\nture.example",
            "https://fixture.example\r", "https://fix ture.example", "https://fix\u00a0ture.example",
            "https://fix\x00ture.example", "https://fix\x7fture.example",
        ):
            with self.subTest(origin=origin, command="preflight"), self.assertRaises(release.AcceptanceError):
                release.preflight(origin + FIXTURE_PATH, PAY_TO, 8402)
            with self.subTest(origin=origin, command="serve"), patch.object(release, "address") as address:
                with self.assertRaises(release.AcceptanceError):
                    release.serve(SimpleNamespace(public_origin=origin, payer=PAYER, pay_to=PAY_TO))
                address.assert_not_called()
        self.https.assert_not_called()
        self.http.assert_not_called()

    def test_rejects_non_fixture_urls_before_network_io(self):
        for url in (f"http://fixture.example{FIXTURE_PATH}", FIXTURE_URL + "?query", "https://fixture.example/"):
            with self.subTest(url=url), self.assertRaisesRegex(release.AcceptanceError, "public HTTPS fixture URL"):
                release.preflight(url, PAY_TO, 8402)
        self.https.assert_not_called()
        self.http.assert_not_called()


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
            "eth_getBlockByNumber": {"number": "0x12", "hash": BLOCK_HASH},
        }

        def post(url, *, json, timeout, allow_redirects, stream, hooks):
            self.assertEqual(url, release.RPC_URL)
            self.assertFalse(allow_redirects)
            self.assertTrue(stream)
            method = json["method"]
            if method == "eth_getTransactionReceipt":
                self.assertEqual(json["params"], (TX,))
            elif method == "eth_getBlockByNumber":
                self.assertEqual(json["params"], ("0x12", False))
            # 用纯内存Requests响应保留流读取及context manager契约，不访问RPC。
            reply = Response()
            reply.status_code = 200
            reply.raw = BytesIO(dumps({"jsonrpc": "2.0", "id": 1, "result": responses[method]}).encode())
            hooks["response"](reply)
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
