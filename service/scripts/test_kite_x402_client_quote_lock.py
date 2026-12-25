import base64
import io
import json
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from eth_account import Account

import kite_x402_client as client
from test_kite_x402_client import NETWORK, TESTNET_ASSET, URL, encode_header, response


class ClientQuoteLockTests(unittest.TestCase):
    def setUp(self):
        self.payer = "0x" + "ab" * 20
        self.quote = {
            "network": NETWORK, "asset": TESTNET_ASSET, "amount": "1000000000000000",
            "payTo": "0x" + "cd" * 20,
        }
        self.quote_file = Path(self.enterContext(TemporaryDirectory())) / "quote.json"
        self.quote_file.write_text(json.dumps(self.quote), encoding="utf-8")
        self.load_key = self.enterContext(patch.object(Account, "from_key", return_value=SimpleNamespace(
            address=self.payer,
        )))
        self.sign = self.enterContext(patch.object(client, "build_payment_header"))
        self.payment_args = ["--private-key", "mock-key", "--expect-quote", str(self.quote_file)]

    def challenge(self, **changes):
        return response(402, **{"Payment-Required": encode_header({
            "x402Version": 2, "accepts": [{"scheme": "exact", **self.quote, **changes}],
        })})

    def invoke(self, args, *replies):
        output = io.StringIO()
        errors = io.StringIO()
        with (
            patch.object(sys, "argv", ["kite_x402_client.py", "--url", URL, *args]),
            patch.object(client.requests, "request", side_effect=replies) as send,
            redirect_stdout(output),
            redirect_stderr(errors),
        ):
            status = client.main()
        return status, output.getvalue(), errors.getvalue(), send

    def test_json_export_can_be_used_for_a_matching_payment(self):
        result, output, _, send = self.invoke(["--quote-json", "--network", NETWORK], self.challenge())
        self.assertEqual(result, 0)
        self.assertEqual(json.loads(output), self.quote)
        self.load_key.assert_not_called()
        self.sign.assert_not_called()
        send.assert_called_once()
        self.assertEqual(send.call_args.kwargs["headers"], {})
        self.quote_file.write_text(output, encoding="utf-8")

        authorization = {
            "from": self.payer, "to": self.quote["payTo"], "value": self.quote["amount"],
            "nonce": "0x" + "34" * 32,
        }
        self.sign.return_value = encode_header({"payload": {"authorization": authorization}})
        receipt = {"success": True, "network": NETWORK, "transaction": "0x" + "42" * 32}
        result, _, _, send = self.invoke(
            [*self.payment_args, "--max-usd", "0.01", "--network", NETWORK],
            self.challenge(asset=TESTNET_ASSET.lower(), amount="0" + self.quote["amount"],
                           payTo="0x" + "CD" * 20),
            response(200, **{"Payment-Response": encode_header(receipt)}),
        )
        self.assertEqual(result, 0)
        self.sign.assert_called_once()
        self.assertEqual(send.call_count, 2)
        self.assertEqual(send.call_args_list[0].kwargs["headers"], {})
        self.assertEqual(send.call_args_list[1].kwargs["headers"], {"PAYMENT-SIGNATURE": self.sign.return_value})

    def test_duplicate_challenge_fields_block_quote_export_and_payment(self):
        option = json.dumps({"scheme": "exact", **self.quote})
        nested_duplicate = option.replace('"amount":', '"amount": "1", "amount":')
        cases = (
            ("x402Version", '{"x402Version": 1, "x402Version": 2, "accepts": [' + option + ']}'),
            ("amount", '{"x402Version": 2, "accepts": [' + nested_duplicate + ']}'),
        )
        self.sign.side_effect = AssertionError("ambiguous quote reached the signer")
        for field, raw in cases:
            challenge = response(402, **{"Payment-Required": base64.b64encode(raw.encode()).decode()})
            for args in (["--quote-json"], [*self.payment_args, "--payment-json"]):
                with self.subTest(field=field, mode=args[-1]):
                    status, output, errors, send = self.invoke(args, challenge)
                    self.assertEqual((status, output), (1, ""))
                    self.assertIn("invalid PAYMENT-REQUIRED header", errors)
                    send.assert_called_once()
                    self.sign.assert_not_called()

    def test_each_changed_term_stops_before_signing(self):
        for field, value in {
            "network": "eip155:2366", "asset": "0x" + "23" * 20,
            "amount": "2000000000000000", "payTo": "0x" + "45" * 20,
        }.items():
            with self.subTest(field=field):
                result, _, errors, send = self.invoke(
                    [*self.payment_args, "--max-usd", "0.01"], self.challenge(**{field: value})
                )
                self.assertEqual(result, 1)
                self.assertIn(f"quote differs from --expect-quote in {field}", errors)
                self.assertEqual(send.call_count, 1)
                self.assertEqual(send.call_args.kwargs["headers"], {})
                self.sign.assert_not_called()

    def test_matching_quote_still_obeys_the_cap(self):
        result, _, errors, send = self.invoke(
            [*self.payment_args, "--max-usd", "0.0005"], self.challenge()
        )
        self.assertEqual(result, 1)
        self.assertIn("exceeds the per-payment cap", errors)
        send.assert_called_once()
        self.sign.assert_not_called()

    def test_bad_quote_files_are_rejected_before_loading_a_key_or_sending_http(self):
        for contents in (
            None, "{", "[]", json.dumps(self.quote)[:-1] + ', "payTo": "' + self.quote["payTo"] + '"}',
            " " * 4097,
            json.dumps(self.quote | {"amount": True}),
            json.dumps(self.quote | {"payTo": "invalid"}),
            json.dumps(self.quote | {"unexpected": "value"}),
        ):
            with self.subTest(case=None if contents is None else contents[:20]):
                if contents is None:
                    self.quote_file.unlink()
                else:
                    self.quote_file.write_text(contents, encoding="utf-8")
                result, _, errors, send = self.invoke(self.payment_args)
                self.assertEqual(result, 2)
                self.assertIn("--expect-quote file", errors)
                self.load_key.assert_not_called()
                send.assert_not_called()
                self.sign.assert_not_called()

    def test_json_export_does_not_write_a_file_payload_on_failure(self):
        for reply in (response(200), response(302), self.challenge(amount="invalid")):
            with self.subTest(status=reply.status_code):
                result, output, errors, _ = self.invoke(["--quote-json"], reply)
                self.assertEqual(result, 1)
                self.assertEqual(output, "")
                self.assertIn("error:", errors)
                self.load_key.assert_not_called()
                self.sign.assert_not_called()

    def test_bound_quote_checks_the_request_before_loading_a_key_or_sending_http(self):
        target = "http://localhost/v1/report?query=private-query"
        body = '{"name":"private-body"}'
        request = ["--url", target, "--method", "POST", "--body", body]
        status, output, errors, send = self.invoke(["--quote-json", "--bind-request", *request], self.challenge())
        self.assertEqual(status, 0, errors)
        send.assert_called_once()
        self.load_key.assert_not_called()
        self.sign.assert_not_called()
        bound = json.loads(output)
        self.assertRegex(bound.pop("requestSha256"), r"^[0-9a-f]{64}$")
        self.assertEqual(bound, self.quote)
        self.assertNotIn("private-query", output)
        self.assertNotIn("private-body", output)
        self.quote_file.write_text(output, encoding="utf-8")

        for changed in (
            ["--method", "PUT"],
            ["--url", target.replace("localhost", "example.test")],
            ["--url", target.replace("/report", "/other")],
            ["--url", target.replace("private-query", "another-query")],
            ["--body", '{"name":"another-body"}'],
        ):
            with self.subTest(changed=changed):
                status, output, errors, send = self.invoke([*self.payment_args, *request, *changed])
                self.assertEqual((status, output), (2, ""))
                self.assertIn("request does not match --expect-quote", errors)
                self.assertNotIn("private-query", errors)
                self.assertNotIn("private-body", errors)
                self.load_key.assert_not_called()
                self.sign.assert_not_called()
                send.assert_not_called()

        status, _, errors, send = self.invoke(
            [*self.payment_args, *request], self.challenge(amount="2000000000000000"),
        )
        self.assertEqual(status, 1)
        self.assertIn("quote differs from --expect-quote in amount", errors)
        send.assert_called_once()
        self.sign.assert_not_called()

        authorization = {
            "from": self.payer, "to": self.quote["payTo"], "value": self.quote["amount"],
            "nonce": "0x" + "34" * 32,
        }
        self.sign.return_value = encode_header({"payload": {"authorization": authorization}})
        receipt = {"success": True, "network": NETWORK, "transaction": "0x" + "42" * 32}
        status, _, errors, send = self.invoke(
            [*self.payment_args, "--bind-request", *request, "--url", target + "#local-fragment",
             "--body", '{ "name": "private-body" }'],
            self.challenge(),
            response(200, **{"Payment-Response": encode_header(receipt)}),
        )
        self.assertEqual(status, 0, errors)
        self.sign.assert_called_once()
        self.assertEqual(send.call_count, 2)
        self.assertNotIn("PAYMENT-SIGNATURE", send.call_args_list[0].kwargs["headers"])
        self.assertEqual(send.call_args_list[1].kwargs["headers"]["PAYMENT-SIGNATURE"], self.sign.return_value)
        self.assertEqual(send.call_args_list[0].kwargs["json"], {"name": "private-body"})
        self.assertEqual(send.call_args_list[1].kwargs["json"], {"name": "private-body"})

    def test_bound_quote_distinguishes_serialized_bodies_including_null_and_no_body(self):
        digests = {}
        for body_args in ((), ("--body", "null"), ("--body", "false"), ("--body", '""'), ("--body", "0")):
            with self.subTest(body_args=body_args):
                status, output, errors, send = self.invoke(
                    ["--quote-json", "--bind-request", *body_args], self.challenge(),
                )
                self.assertEqual(status, 0, errors)
                digests[body_args] = json.loads(output)["requestSha256"]
                if body_args == ("--body", "null"):
                    self.assertEqual(send.call_args.kwargs["data"], b"null")
        self.assertEqual(len(set(digests.values())), len(digests))
        self.load_key.assert_not_called()
        self.sign.assert_not_called()

    def test_malformed_or_missing_required_binding_stops_before_http(self):
        for quote, message in (
            (self.quote, "requires a requestSha256 field"),
            (self.quote | {"requestSha256": None}, "must contain 64 lowercase hexadecimal digits"),
            (self.quote | {"requestSha256": "z" * 64}, "must contain 64 lowercase hexadecimal digits"),
            (self.quote | {"requestSha256": "0" * 63}, "must contain 64 lowercase hexadecimal digits"),
        ):
            with self.subTest(quote=quote):
                self.quote_file.write_text(json.dumps(quote), encoding="utf-8")
                status, output, errors, send = self.invoke([*self.payment_args, "--bind-request"])
                self.assertEqual((status, output), (2, ""))
                self.assertIn(message, errors)
                self.load_key.assert_not_called()
                self.sign.assert_not_called()
                send.assert_not_called()

    def test_quote_binding_rejects_url_credentials_without_echoing_them(self):
        status, output, errors, send = self.invoke([
            "--quote-json", "--bind-request", "--url", "http://user:private-secret@localhost/v1/report",
        ])
        self.assertEqual((status, output), (2, ""))
        self.assertIn("without credentials", errors)
        self.assertNotIn("private-secret", errors)
        send.assert_not_called()
