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
import kite_x402_reconcile as reconcile
from test_kite_x402_client_http_status import (
    ASSET, NETWORK, NONCE, OPTION, PAYER, PAYMENT, RECIPIENT, TRANSACTION, response,
)


IDENTITY = {
    "network": NETWORK, "asset": ASSET, "amount": "1000",
    "payer": PAYER, "payTo": RECIPIENT, "nonce": NONCE,
}
PREPARED = {"event": "authorization_prepared", **IDENTITY}


class PaymentEventTests(unittest.TestCase):
    def run_client(self, paid_result, *, fail_flush=False, fail_completion_flush=False, first=None):
        output, errors = io.StringIO(), io.StringIO()
        challenge = response(402, None)
        challenge.headers["PAYMENT-REQUIRED"] = client.b64_encode_json({
            "x402Version": 2, "accepts": [OPTION],
        })

        def send(*args, **kwargs):
            if "PAYMENT-SIGNATURE" not in kwargs["headers"]:
                self.assertEqual(output.getvalue(), "")
                return first if first is not None else challenge
            self.assertEqual(kwargs["headers"]["PAYMENT-SIGNATURE"], PAYMENT)
            self.assertEqual(json.loads(output.getvalue()), PREPARED)
            flush.assert_called_once()
            if isinstance(paid_result, Exception):
                raise paid_result
            return paid_result

        flush_results = [OSError if fail_flush else None, OSError if fail_completion_flush else None]
        with (
            patch.object(sys, "argv", [
                "kite_x402_client.py", "--payment-events-json", "--private-key", "mock-private-key",
                "--url", "http://localhost/v1/fixture?secret=mock-query",
            ]),
            patch.object(Account, "from_key", return_value=SimpleNamespace(address=PAYER)),
            patch.object(client, "build_payment_header", return_value=PAYMENT) as sign,
            patch.object(requests, "request", side_effect=send) as http,
            patch.object(output, "flush", side_effect=flush_results) as flush,
            redirect_stdout(output),
            redirect_stderr(errors),
        ):
            status = client.main()
        signed = [call for call in http.call_args_list if "PAYMENT-SIGNATURE" in call.kwargs["headers"]]
        self.assertEqual(len(signed), int(not fail_flush and first is None))
        self.assertEqual(sign.call_count, int(first is None))
        return status, output.getvalue(), errors.getvalue()

    def test_success_emits_two_events_without_protocol_or_business_payloads(self):
        reply = response(201)
        reply._content = b"business-body"
        status, out, err = self.run_client(reply)
        self.assertEqual(status, 0, err)
        self.assertEqual([json.loads(line) for line in out.splitlines()], [
            PREPARED,
            {"event": "payment_completed", "httpStatus": 201, "transaction": TRANSACTION, **IDENTITY},
        ])
        for sensitive in ("business-body", "mock-private-key", "mock-query", PAYMENT):
            self.assertNotIn(sensitive, out + err)

    def test_timeout_can_be_reconciled_from_the_original_event(self):
        status, out, err = self.run_client(requests.ReadTimeout())
        self.assertEqual(status, 1)
        self.assertEqual(json.loads(out), PREPARED)
        self.assertNotIn("--transaction", err)
        self.assertIn("Reconcile the original payment before retrying", err)
        with TemporaryDirectory() as directory:
            path = Path(directory) / "payment.jsonl"
            path.write_text(out, encoding="utf-8")
            result = self.run_reconciliation(["--payment-event", str(path)])
        self.assertEqual(result, {"status": "confirmed", "transaction": TRANSACTION})

    def test_reconciliation_reads_only_the_authorization_event_from_stdin(self):
        data = json.dumps(PREPARED).encode() + b"\n" + json.dumps({
            "event": "payment_completed", "transaction": TRANSACTION,
        }).encode() + b"\n"
        with patch.object(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(data))):
            self.run_reconciliation(["--payment-event", "-"])

    def test_reconciliation_reads_a_utf16_authorization_event(self):
        first_line = json.dumps(PREPARED) + "\r\n"
        with TemporaryDirectory() as directory:
            path = Path(directory) / "payment.jsonl"
            for encoding in ("utf-16-le", "utf-16-be"):
                with self.subTest(encoding=encoding):
                    data = "\ufeff".encode(encoding) + first_line.encode(encoding)
                    path.write_bytes(data + b"\xff")
                    self.run_reconciliation(["--payment-event", str(path)])
                    stream = io.BytesIO(data + b"\xff")
                    with patch.object(sys, "stdin", SimpleNamespace(buffer=stream)):
                        self.run_reconciliation(["--payment-event", "-"])
                    self.assertEqual(stream.read(), b"\xff")

    def run_reconciliation(self, args):
        output = io.StringIO()
        result = {"status": "confirmed", "transaction": TRANSACTION}
        with patch.object(reconcile, "reconcile", return_value=result) as query, redirect_stdout(output):
            self.assertEqual(reconcile.main(args), 0)
        query.assert_called_once()
        identity = query.call_args.args[1]
        self.assertEqual(
            (identity.network, identity.asset, identity.payer, identity.pay_to, identity.amount, identity.nonce),
            (NETWORK, ASSET, PAYER, RECIPIENT, 1000, NONCE),
        )
        self.assertIsNone(identity.transaction)
        return json.loads(output.getvalue())

    def test_incompatible_event_modes_stop_before_http(self):
        for flag in ("--payment-json", "--quote-only", "--quote-json", "--read-only-quote"):
            with (
                self.subTest(flag=flag),
                patch.object(sys, "argv", ["client", "--url", "http://localhost/v1/fixture", "--payment-events-json", flag]),
                patch.object(requests, "request") as http,
                redirect_stderr(io.StringIO()),
                self.assertRaises(SystemExit) as exit,
            ):
                client.main()
            self.assertEqual(exit.exception.code, 2)
            http.assert_not_called()

    def test_failure_to_flush_the_event_prevents_payment(self):
        status, _, err = self.run_client(None, fail_flush=True)
        self.assertEqual(status, 1)
        self.assertIn("no signed request was sent", err)

    def test_failure_to_flush_completion_preserves_transaction_recovery(self):
        status, _, err = self.run_client(response(200), fail_completion_flush=True)
        self.assertEqual(status, 1)
        self.assertIn("could not write the completion event", err)
        self.assertIn(f"--transaction {TRANSACTION}", err)

    def test_duplicate_receipt_fields_keep_only_authorization_event(self):
        raw = json.dumps({
            "success": True, "network": NETWORK, "transaction": TRANSACTION,
        }).replace('"success":', '"success": false, "success":')
        reply = response(200, None)
        reply.headers["PAYMENT-RESPONSE"] = base64.b64encode(raw.encode()).decode()
        status, out, err = self.run_client(reply)
        self.assertEqual(status, 1)
        self.assertEqual(json.loads(out), PREPARED)
        self.assertIn("invalid PAYMENT-RESPONSE header", err)
        self.assertIn("Reconcile the original payment before retrying", err)

    def test_unsigned_failure_has_no_authorization_event(self):
        status, out, err = self.run_client(None, first=response(503, None))
        self.assertEqual((status, out), (1, ""))
        self.assertIn("expected HTTP 402", err)

    def test_invalid_event_inputs_do_not_call_rpc(self):
        for data, extra in (
            (b"", []),
            (b" " * 1025 + json.dumps(PREPARED).encode(), []),
            (("\ufeff" + (" " * 512) + json.dumps(PREPARED) + "\n").encode("utf-16-le"), []),
            (("\ufeff" + json.dumps(PREPARED)).encode("utf-16-le") + b"\xff", []),
            (json.dumps(PREPARED | {"event": "payment_completed"}).encode(), []),
            (json.dumps(PREPARED | {"nonce": "bad"}).encode(), []),
            (json.dumps(PREPARED | {"network": "eip155:1"}).encode(), []),
            (json.dumps(PREPARED | {"amount": "0"}).encode(), []),
            (json.dumps(PREPARED | {"amount": True}).encode(), []),
            (json.dumps(PREPARED | {"rpcUrl": "https://example.test"}).encode(), []),
            (json.dumps(PREPARED).encode(), ["--nonce", NONCE]),
        ):
            with (
                self.subTest(data=data[:30], extra=extra),
                patch.object(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(data))),
                patch.object(requests.Session, "post") as post,
                redirect_stderr(io.StringIO()) as errors,
                self.assertRaises(SystemExit) as exit,
            ):
                reconcile.main(["--payment-event", "-", *extra])
            self.assertEqual(exit.exception.code, 2)
            self.assertIn("error:", errors.getvalue())
            post.assert_not_called()
