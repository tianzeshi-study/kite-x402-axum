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

import requests
from eth_account import Account

import kite_x402_client as client
from test_kite_x402_client_http_status import (
    ASSET, NETWORK, NONCE, OPTION, PAYER, PAYMENT, RECEIPT, RECIPIENT, TRANSACTION, response,
)


class ClientPaymentJsonTests(unittest.TestCase):
    def setUp(self):
        self.challenge = response(402, None)
        self.challenge.headers["PAYMENT-REQUIRED"] = client.b64_encode_json({
            "x402Version": 2, "accepts": [OPTION], "description": "raw-challenge-marker",
        })

    def invoke(self, *replies, args=(), expected_exit=None, payment=PAYMENT, selected_option=None):
        output, errors = io.StringIO(), io.StringIO()
        with (
            patch.object(sys, "argv", [
                "kite_x402_client.py", "--payment-json", "--private-key", "synthetic-not-a-key",
                "--url", "http://localhost/v1/fixture?key=query-marker", *args,
            ]),
            patch.object(Account, "from_key", return_value=SimpleNamespace(address=PAYER)) as load,
            patch.object(client, "build_payment_header", return_value=payment) as sign,
            patch.object(requests, "request", side_effect=replies) as send,
            redirect_stdout(output), redirect_stderr(errors),
        ):
            if expected_exit is None:
                status = client.main()
            else:
                with self.assertRaises(SystemExit) as stopped:
                    client.main()
                status = stopped.exception.code
                self.assertEqual(status, expected_exit)
            self.assertEqual(send.call_count, len(replies))
            if replies:
                self.assertNotIn("PAYMENT-SIGNATURE", send.call_args_list[0].kwargs["headers"])
            if len(replies) == 2:
                sign.assert_called_once()
                if selected_option is not None:
                    sign.assert_called_once_with("synthetic-not-a-key", PAYER, selected_option, resource=None)
                self.assertEqual(send.call_args.kwargs["headers"]["PAYMENT-SIGNATURE"], payment)
                self.assertFalse(send.call_args.kwargs["allow_redirects"])
            else:
                sign.assert_not_called()
            if expected_exit is not None:
                load.assert_not_called()
        return status, output.getvalue(), errors.getvalue()

    def test_summary_is_one_json_object_and_accepts_an_approved_quote(self):
        # 付款模式接受整数报价，结果始终将金额写成字符串。
        self.challenge.headers["PAYMENT-REQUIRED"] = client.b64_encode_json({
            "x402Version": 2, "accepts": [{**OPTION, "amount": 1000}],
            "description": "raw-challenge-marker",
        })
        reply = response(201, {**RECEIPT, "extension": "raw-receipt-marker"})
        reply._content = b'{"value":"raw-body-marker"}'
        with TemporaryDirectory() as directory:
            quote = Path(directory) / "quote.json"
            quote.write_text(json.dumps({
                "network": NETWORK, "asset": ASSET, "amount": "1000", "payTo": RECIPIENT,
            }), encoding="utf-8")
            status, out, err = self.invoke(self.challenge, reply, args=("--expect-quote", str(quote)))
        self.assertEqual(status, 0)
        self.assertEqual(json.loads(out), {
            "httpStatus": 201, "transaction": TRANSACTION, "network": NETWORK,
            "asset": ASSET, "amount": "1000", "payer": PAYER, "payTo": RECIPIENT,
            "nonce": NONCE,
        })
        self.assertIn("HTTP 201", err)
        self.assertIn(NONCE, err)
        for marker in ("query-marker", "raw-challenge-marker", "raw-receipt-marker", "raw-body-marker"):
            self.assertNotIn(marker, out + err)

    def test_summary_matches_the_selected_asset_and_authorized_amount(self):
        other_option = {**OPTION, "asset": "0x" + "55" * 20}
        selected = {**OPTION, "amount": "2000", "payTo": "0x" + "66" * 20}
        self.challenge.headers["PAYMENT-REQUIRED"] = client.b64_encode_json({
            "x402Version": 2, "accepts": [other_option, selected],
        })
        payment = client.b64_encode_json({"accepted": selected, "payload": {"authorization": {
            "from": PAYER, "to": selected["payTo"], "value": selected["amount"], "nonce": NONCE,
        }}})
        reply = response(200, {**RECEIPT, "amount": selected["amount"]})
        status, out, _ = self.invoke(
            self.challenge, reply, args=("--network", NETWORK, "--asset", ASSET),
            payment=payment, selected_option=selected,
        )
        self.assertEqual(status, 0)
        self.assertEqual(json.loads(out), {
            "httpStatus": 200, "transaction": TRANSACTION, "network": NETWORK,
            "asset": ASSET, "amount": "2000", "payer": PAYER, "payTo": selected["payTo"],
            "nonce": NONCE,
        })

    def test_summary_accepts_matching_receipt_fields_with_surrounding_whitespace(self):
        for fields in ({"network": f" \t{NETWORK}\n"}, {"payer": f" \t{PAYER}\n"}):
            with self.subTest(fields=fields):
                reply = response(200, {**RECEIPT, **fields})
                status, out, _ = self.invoke(self.challenge, reply)
                self.assertEqual(status, 0)
                summary = json.loads(out)
                self.assertEqual(summary["transaction"], TRANSACTION)
                self.assertEqual(summary["network"], NETWORK)
                self.assertEqual(summary["payer"], PAYER)

    def test_non_json_constants_in_challenge_stop_before_signing(self):
        for value in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(value=value):
                self.challenge.headers["PAYMENT-REQUIRED"] = client.b64_encode_json({
                    "x402Version": 2, "accepts": [{**OPTION, "extension": [value]}],
                })
                status, out, err = self.invoke(self.challenge)
                self.assertEqual((status, out), (1, ""))
                self.assertIn("invalid PAYMENT-REQUIRED header", err)

    def test_non_json_constants_in_receipt_keep_recovery_without_a_summary(self):
        for value in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(value=value):
                reply = response(200, {**RECEIPT, "extension": {"value": value}})
                status, out, err = self.invoke(self.challenge, reply)
                self.assertEqual((status, out), (1, ""))
                self.assertIn("invalid PAYMENT-RESPONSE header", err)
                self.assertIn("--nonce " + NONCE, err)

    def test_overflowing_receipt_exponent_keeps_recovery_without_a_summary(self):
        raw = json.dumps({**RECEIPT, "extension": ["number"]}).replace('"number"', "1e400")
        reply = response(200, None)
        reply.headers["PAYMENT-RESPONSE"] = base64.b64encode(raw.encode()).decode()
        status, out, err = self.invoke(self.challenge, reply)
        self.assertEqual((status, out), (1, ""))
        self.assertIn("invalid PAYMENT-RESPONSE header", err)
        self.assertIn("--nonce " + NONCE, err)

    def test_quoted_constant_names_and_finite_numbers_are_valid_in_extensions(self):
        reply = response(200, {**RECEIPT, "extension": ["NaN", "Infinity", "-Infinity", "1e400", 1.5, 1e308]})
        status, out, _ = self.invoke(self.challenge, reply)
        self.assertEqual(status, 0)
        self.assertEqual(json.loads(out)["transaction"], TRANSACTION)

    def test_duplicate_receipt_fields_keep_recovery_without_a_summary(self):
        receipt_json = json.dumps(RECEIPT)
        cases = (
            ("success", receipt_json.replace('"success":', '"success": false, "success":')),
            (
                "transaction",
                receipt_json.replace(
                    '"transaction":',
                    f'"transaction": "0x{"99" * 32}", "transaction":',
                ),
            ),
        )
        for field, raw in cases:
            with self.subTest(field=field):
                reply = response(200, None)
                reply.headers["PAYMENT-RESPONSE"] = base64.b64encode(raw.encode()).decode()
                status, out, err = self.invoke(self.challenge, reply)
                self.assertEqual((status, out), (1, ""))
                self.assertIn("invalid PAYMENT-RESPONSE header", err)
                self.assertIn("--nonce " + NONCE, err)
                self.assertIn("Reconcile the original payment before retrying", err)

    def test_failures_after_signing_leave_stdout_empty_and_keep_recovery(self):
        for reply in (
            response(500),
            response(307),
            response(200, None),
            response(200, {**RECEIPT, "success": False}),
            response(200, {**RECEIPT, "amount": "999"}),
            requests.ReadTimeout(),
        ):
            with self.subTest(reply=reply):
                status, out, err = self.invoke(self.challenge, reply)
                self.assertEqual((status, out), (1, ""))
                self.assertIn("To reconcile this authorization:", err)
                self.assertIn(NONCE, err)
                self.assertIn("Reconcile the original payment before retrying", err)

    def test_unexpected_initial_status_does_not_emit_a_summary_or_body(self):
        reply = response(200)
        reply._content = b"raw-body-marker"
        status, out, err = self.invoke(reply)
        self.assertEqual((status, out), (1, ""))
        self.assertIn("expected HTTP 402, received 200", err)
        self.assertNotIn("raw-body-marker", err)
        self.assertNotIn("To reconcile this authorization:", err)

    def test_quote_only_flags_are_rejected_before_io(self):
        for flag in ("--quote-only", "--quote-json", "--read-only-quote"):
            with self.subTest(flag=flag):
                _, out, err = self.invoke(args=(flag,), expected_exit=2)
                self.assertEqual(out, "")
                self.assertIn("--payment-json requires a signed payment", err)

    def test_summary_carries_the_identity_the_reconcile_command_needs(self):
        # stdout 必须足以重建 stderr 上打印的对账命令，否则自动化路径只能反解进度日志。
        status, out, err = self.invoke(self.challenge, response(200, RECEIPT))
        self.assertEqual(status, 0)
        summary = json.loads(out)
        command = next(
            line for line in err.splitlines() if "To reconcile this authorization:" in line
        )
        self.assertIn(f"--payer {summary['payer']}", command)
        self.assertIn(f"--pay-to {summary['payTo']}", command)
        self.assertIn(f"--amount {summary['amount']}", command)
        self.assertIn(f"--nonce {summary['nonce']}", command)
