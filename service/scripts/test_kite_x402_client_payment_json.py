import io
import json
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from errno import ENOSPC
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

    def invoke(self, *replies, args=(), expected_exit=None, payment=PAYMENT, selected_option=None, payment_json=True):
        output, errors = io.StringIO(), io.StringIO()
        with (
            patch.object(sys, "argv", [
                "kite_x402_client.py", *(["--payment-json"] if payment_json else []),
                "--private-key", "synthetic-not-a-key",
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

    def test_response_output_with_a_bound_quote(self):
        with TemporaryDirectory() as directory:
            quote = Path(directory) / "quote.json"
            destination = Path(directory) / "paid-response"
            request = ("--method", "POST", "--body", "null")
            status, out, err = self.invoke(
                self.challenge, args=("--quote-json", "--bind-request", *request), payment_json=False,
            )
            self.assertEqual(status, 0, err)
            quote.write_text(out, encoding="utf-8")
            payment_args = ("--expect-quote", str(quote), "--bind-request", "--response-output", str(destination))

            status, out, err = self.invoke(args=(*payment_args, "--method", "POST"))
            self.assertEqual((status, out), (2, ""))
            self.assertIn("request does not match --expect-quote", err)
            self.assertEqual(list(Path(directory).iterdir()), [quote])

            reply = response(200)
            reply._content = b"purchased response"
            status, out, err = self.invoke(self.challenge, reply, args=(*payment_args, *request))
            self.assertEqual(status, 0, err)
            self.assertEqual(json.loads(out)["transaction"], TRANSACTION)
            self.assertEqual(destination.read_bytes(), b"purchased response")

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

    def test_response_output_saves_exact_bytes_without_changing_the_summary(self):
        for body in (b"\x00\xffbusiness-response\r\n", b""):
            with self.subTest(body=body), TemporaryDirectory() as directory:
                destination = Path(directory) / "paid-response"
                status_code = 200 if body else 204
                reply = response(status_code)
                reply._content = body
                status, out, err = self.invoke(
                    self.challenge, reply, args=("--response-output", str(destination)),
                )
                self.assertEqual(status, 0)
                self.assertEqual(json.loads(out), {
                    "httpStatus": status_code, "transaction": TRANSACTION, "network": NETWORK,
                    "asset": ASSET, "amount": "1000", "payer": PAYER, "payTo": RECIPIENT,
                    "nonce": NONCE,
                })
                self.assertEqual(destination.read_bytes(), body)
                self.assertNotIn("business-response", out + err)
                self.assertEqual(list(Path(directory).iterdir()), [destination])

    def test_invalid_response_output_is_rejected_before_any_request(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            existing = root / "existing"
            existing.write_bytes(b"leave unchanged")
            dangling = root / "dangling"
            dangling.symlink_to(root / "missing")
            for destination in (root, existing, dangling, root / "missing" / "output", existing / "output"):
                with self.subTest(destination=destination):
                    status, out, err = self.invoke(args=("--response-output", str(destination)))
                    self.assertEqual((status, out), (2, ""))
                    self.assertIn("No payment was signed", err)
            self.assertEqual(existing.read_bytes(), b"leave unchanged")
            self.assertTrue(dangling.is_symlink())

    def test_response_output_rejects_quote_modes_before_io(self):
        with TemporaryDirectory() as directory:
            destination = Path(directory) / "paid-response"
            for flag in ("--quote-only", "--quote-json", "--read-only-quote"):
                with self.subTest(flag=flag):
                    _, out, err = self.invoke(
                        args=("--response-output", str(destination), flag), expected_exit=2, payment_json=False,
                    )
                    self.assertEqual(out, "")
                    self.assertIn("--response-output requires a signed payment", err)
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_response_output_also_works_with_human_readable_payment_output(self):
        with TemporaryDirectory() as directory:
            destination = Path(directory) / "paid-response"
            reply = response(200)
            reply._content = b"business response"
            status, out, _ = self.invoke(
                self.challenge, reply, args=("--response-output", str(destination)), payment_json=False,
            )
            self.assertEqual(status, 0)
            self.assertIn(TRANSACTION, out)
            self.assertNotIn("business response", out)
            self.assertEqual(destination.read_bytes(), b"business response")

    def test_failed_payment_or_chain_verification_leaves_no_response_file(self):
        for reply, verify in (
            (response(500), False),
            (response(200, None), False),
            (requests.ReadTimeout(), False),
            (response(200), True),
        ):
            with self.subTest(reply=reply, verify=verify), TemporaryDirectory() as directory:
                destination = Path(directory) / "paid-response"
                args = ["--response-output", str(destination)]
                if verify:
                    args.append("--verify-on-chain")
                with patch.object(client, "reconcile", return_value={"status": "not_observed"}) as rpc:
                    status, out, err = self.invoke(self.challenge, reply, args=args)
                self.assertEqual(rpc.call_count, int(verify))
                self.assertEqual((status, out), (1, ""))
                self.assertIn("Reconcile the original payment before retrying", err)
                self.assertEqual(list(Path(directory).iterdir()), [])

    def test_paid_response_is_not_published_until_chain_verification_succeeds(self):
        with TemporaryDirectory() as directory:
            destination = Path(directory) / "paid-response"
            reply = response(200)
            reply._content = b"business response"

            def verify(*args, **kwargs):
                self.assertFalse(destination.exists())
                return {"status": "confirmed", "transaction": TRANSACTION}

            with patch.object(client, "reconcile", side_effect=verify) as rpc:
                status, out, _ = self.invoke(
                    self.challenge, reply, args=("--response-output", str(destination), "--verify-on-chain"),
                )
            rpc.assert_called_once()
            self.assertEqual(status, 0)
            self.assertEqual(json.loads(out)["transaction"], TRANSACTION)
            self.assertEqual(destination.read_bytes(), b"business response")

    def test_destination_created_after_preflight_is_not_overwritten_or_retried(self):
        with TemporaryDirectory() as directory:
            destination = Path(directory) / "paid-response"
            reply = response(200)
            reply._content = b"business response"

            def verify(*args, **kwargs):
                with destination.open("xb") as competing:
                    competing.write(b"leave unchanged")
                return {"status": "confirmed", "transaction": TRANSACTION}

            with patch.object(client, "reconcile", side_effect=verify) as rpc:
                status, out, err = self.invoke(
                    self.challenge, reply, args=("--response-output", str(destination), "--verify-on-chain"),
                )
            rpc.assert_called_once()
            self.assertEqual((status, out), (1, ""))
            self.assertIn(TRANSACTION, err)
            self.assertIn("Reconcile the original payment before retrying", err)
            self.assertEqual(destination.read_bytes(), b"leave unchanged")
            self.assertEqual(list(Path(directory).iterdir()), [destination])

    def test_disk_write_failure_keeps_recovery_and_leaves_no_partial_output(self):
        with TemporaryDirectory() as directory:
            destination = Path(directory) / "paid-response"
            reply = response(200)
            reply._content = b"business response"

            def partial_write(path, content):
                with path.open("wb") as output:
                    output.write(content[:1])
                raise OSError(ENOSPC, "No space left on device")

            with patch.object(Path, "write_bytes", autospec=True, side_effect=partial_write):
                status, out, err = self.invoke(
                    self.challenge, reply, args=("--response-output", str(destination)),
                )
            self.assertEqual((status, out), (1, ""))
            self.assertIn(TRANSACTION, err)
            self.assertIn("Reconcile the original payment before retrying", err)
            self.assertEqual(list(Path(directory).iterdir()), [])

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
