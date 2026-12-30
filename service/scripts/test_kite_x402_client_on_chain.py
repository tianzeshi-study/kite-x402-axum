import io
import json
import os
import shlex
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from types import SimpleNamespace
from unittest.mock import patch

import requests
from eth_account import Account

import kite_x402_client as client
from kite_x402_reconcile import QueryError
from test_kite_x402_client_http_status import (
    ASSET, AUTHORIZATION, NETWORK, OPTION, PAYMENT, PAYER, RECIPIENT, TRANSACTION, response,
)


class ClientOnChainVerificationTests(unittest.TestCase):
    def run_client(self, *, args=(), proof=None, proof_error=None, options=(OPTION,), rpc_url=None, payment=PAYMENT):
        challenge = response(402, None)
        challenge.headers["PAYMENT-REQUIRED"] = client.b64_encode_json({
            "x402Version": 2, "accepts": options,
        })
        settled = response(200)
        output, errors = io.StringIO(), io.StringIO()
        verify = patch.object(client, "reconcile", return_value=proof or {
            "status": "confirmed", "transaction": TRANSACTION,
        })
        if proof_error:
            verify = patch.object(client, "reconcile", side_effect=proof_error)
        with (
            patch.object(sys, "argv", [
                "kite_x402_client.py", "--url", "http://localhost:8402/v1/fixture",
                "--private-key", "synthetic-not-a-key", *args,
                *(["--rpc-url", rpc_url] if rpc_url is not None else []),
            ]),
            patch.dict(os.environ, {}, clear=True),
            patch.object(Account, "from_key", return_value=SimpleNamespace(address=PAYER)),
            patch.object(client, "build_payment_header", return_value=payment) as build,
            patch.object(client.requests, "request", side_effect=[challenge, settled]) as send,
            verify as reconcile_call,
            redirect_stdout(output), redirect_stderr(errors),
        ):
            status = client.main()
        self.assertEqual(send.call_count, 2)
        signed_calls = [
            call for call in send.call_args_list
            if "PAYMENT-SIGNATURE" in call.kwargs["headers"]
        ]
        return status, output.getvalue(), errors.getvalue(), reconcile_call, build, signed_calls

    def test_matching_chain_receipt_confirms_the_original_signed_authorization(self):
        proof = {"status": "confirmed", "transaction": TRANSACTION}
        rpc_url = "https://rpc.example.test/custom"
        status, _, errors, verify, build, signed = self.run_client(
            args=("--verify-on-chain", "--rpc-timeout", "25"),
            proof=proof, rpc_url=rpc_url,
        )
        self.assertEqual(status, 0)
        self.assertIn(f"on-chain payment confirmed: {TRANSACTION}", errors)
        self.assertNotIn("--transaction", errors)
        self.assertEqual(build.call_count, 1)
        self.assertEqual(len(signed), 1)
        args = verify.call_args.args[1]
        self.assertEqual(
            (args.network, args.asset, args.payer, args.pay_to, args.nonce, args.amount, args.transaction),
            (NETWORK, ASSET, AUTHORIZATION["from"], RECIPIENT, AUTHORIZATION["nonce"], 1000, TRANSACTION),
        )
        self.assertEqual(args.rpc_url, rpc_url)
        self.assertEqual(verify.call_args.kwargs["rpc_timeout"], 25)

    def test_unknown_or_consumed_authorizations_remain_unconfirmed_without_repayment(self):
        for state in ("not_observed", "consumed_unverified", "canceled"):
            with self.subTest(state=state):
                status, _, errors, _, build, signed = self.run_client(
                    args=("--verify-on-chain",), proof={"status": state},
                )
                self.assertEqual(status, 1)
                self.assertIn(f"status: {state}", errors)
                self.assertIn("Reconcile the original payment before retrying", errors)
                self.assertIn(f"--transaction {TRANSACTION}", errors)
                self.assertEqual(build.call_count, 1)
                self.assertEqual(len(signed), 1)

    def test_asset_selection_and_chain_verification_gate_json_output(self):
        other = {**OPTION, "asset": "0x" + "55" * 20}
        selected = {**OPTION, "amount": "2000", "payTo": "0x" + "66" * 20}
        authorization = AUTHORIZATION | {"value": selected["amount"], "to": selected["payTo"]}
        payment = client.b64_encode_json({
            "accepted": selected, "payload": {"authorization": authorization},
        })
        for proof in (
            {"status": "confirmed", "transaction": TRANSACTION},
            {"status": "consumed_unverified"},
        ):
            with self.subTest(proof=proof["status"]):
                status, output, errors, verify, build, signed = self.run_client(
                    args=("--network", NETWORK, "--asset", ASSET, "--verify-on-chain", "--payment-json"),
                    options=(other, selected),
                    payment=payment,
                    proof=proof,
                )
                build.assert_called_once_with("synthetic-not-a-key", PAYER, selected, resource=None)
                self.assertEqual(len(signed), 1)
                self.assertEqual(signed[0].kwargs["headers"]["PAYMENT-SIGNATURE"], payment)
                verify.assert_called_once()
                rpc = verify.call_args.args[1]
                self.assertEqual(
                    (rpc.network, rpc.asset, rpc.payer, rpc.pay_to, rpc.nonce, rpc.amount, rpc.transaction),
                    (NETWORK, ASSET, PAYER, selected["payTo"], authorization["nonce"], 2000, TRANSACTION),
                )
                if proof["status"] == "confirmed":
                    self.assertEqual(status, 0)
                    # 与 `test_kite_x402_client_payment_json.py` 同一份契约：摘要同时携带授权身份。
                    self.assertEqual(json.loads(output), {
                        "httpStatus": 200, "transaction": TRANSACTION, "network": NETWORK,
                        "asset": ASSET, "amount": "2000", "payer": PAYER,
                        "payTo": selected["payTo"], "nonce": authorization["nonce"],
                    })
                else:
                    self.assertEqual((status, output), (1, ""))
                    self.assertIn(authorization["nonce"], errors)
                    self.assertIn("Reconcile the original payment before retrying", errors)

    def test_normalizes_checksum_addresses_before_chain_log_matching(self):
        authorization = AUTHORIZATION | {
            "from": "0x" + AUTHORIZATION["from"][2:].upper(),
            "to": "0x" + AUTHORIZATION["to"][2:].upper(),
        }
        payment = client.b64_encode_json({"payload": {"authorization": authorization}})
        status, _, _, verify, _, _ = self.run_client(
            args=("--verify-on-chain",), payment=payment,
        )
        self.assertEqual(status, 0)
        args = verify.call_args.args[1]
        self.assertEqual(args.payer, PAYER.lower())
        self.assertEqual(args.pay_to, RECIPIENT.lower())

    def test_rpc_failures_remain_unknown_and_do_not_retry_the_paid_request(self):
        for error in (QueryError("RPC unavailable"), requests.Timeout()):
            with self.subTest(error=type(error).__name__):
                status, output, errors, _, build, signed = self.run_client(
                    args=("--verify-on-chain", "--payment-json"), proof_error=error,
                )
                self.assertEqual((status, output), (1, ""))
                self.assertIn("on-chain payment verification failed", errors)
                self.assertIn("Reconcile the original payment before retrying", errors)
                commands = [
                    shlex.split(line.partition(": ")[2])
                    for line in errors.splitlines() if line.startswith("To reconcile ")
                ]
                self.assertEqual(len(commands), 2)
                self.assertNotIn("--transaction", commands[0])
                self.assertNotIn("--rpc-timeout", commands[0])
                self.assertNotIn("Custom RPC:", errors)
                self.assertEqual(commands[1], [*commands[0], "--transaction", TRANSACTION])
                self.assertEqual(build.call_count, 1)
                self.assertEqual(len(signed), 1)

    def test_recovery_commands_preserve_custom_timeout_without_disclosing_rpc_url(self):
        rpc_url = "https://rpc.example.test/synthetic-path-key?api_key=synthetic-query-key"
        status, output, errors, verify, _, signed = self.run_client(
            args=("--verify-on-chain", "--rpc-timeout", "25", "--payment-json"),
            rpc_url=rpc_url,
            proof_error=requests.Timeout(),
        )
        self.assertEqual((status, output), (1, ""))
        self.assertEqual(len(signed), 1)
        self.assertEqual(verify.call_args.args[1].rpc_url, rpc_url)
        self.assertEqual(verify.call_args.kwargs["rpc_timeout"], 25)
        self.assertIn("Custom RPC: append --rpc-url with the original value", errors)
        self.assertNotIn("rpc.example.test", errors)
        self.assertNotIn("synthetic-path-key", errors)
        self.assertNotIn("synthetic-query-key", errors)
        commands = [
            shlex.split(line.partition(": ")[2])
            for line in errors.splitlines() if line.startswith("To reconcile this ")
        ]
        self.assertEqual(len(commands), 2)
        authorization, transaction = commands
        self.assertNotIn("--rpc-url", authorization)
        self.assertEqual(authorization[-2:], ["--rpc-timeout", "25"])
        self.assertEqual(transaction, [*authorization, "--transaction", TRANSACTION])

    def test_unverified_kite_network_or_asset_is_rejected_before_signing(self):
        for option in (
            {**OPTION, "network": "eip155:8453"},
            {**OPTION, "asset": "0x" + "44" * 20},
        ):
            with self.subTest(network=option["network"], asset=option["asset"]):
                challenge = response(402, None)
                challenge.headers["PAYMENT-REQUIRED"] = client.b64_encode_json({
                    "x402Version": 2, "accepts": [option],
                })
                with (
                    patch.object(sys, "argv", [
                        "kite_x402_client.py", "--url", "http://localhost/v1/fixture",
                        "--private-key", "synthetic-not-a-key", "--max-usd", "0",
                        "--verify-on-chain",
                    ]),
                    patch.dict(os.environ, {}, clear=True),
                    patch.object(Account, "from_key", return_value=SimpleNamespace(address=PAYER)),
                    patch.object(client, "build_payment_header") as build,
                    patch.object(client.requests, "request", return_value=challenge) as send,
                    redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as errors,
                ):
                    status = client.main()
                self.assertEqual(status, 1)
                self.assertIn("supports only configured Kite networks", errors.getvalue())
                build.assert_not_called()
                send.assert_called_once()

    def test_verification_is_opt_in(self):
        status, _, _, verify, _, _ = self.run_client()
        self.assertEqual(status, 0)
        verify.assert_not_called()

    def test_chain_verification_rejects_quote_modes_before_http(self):
        for mode in ("--read-only-quote", "--quote-only", "--quote-json"):
            with self.subTest(mode=mode):
                with (
                    patch.object(sys, "argv", [
                        "kite_x402_client.py", "--url", "http://localhost/v1/fixture",
                        "--verify-on-chain", mode,
                    ]),
                    redirect_stderr(io.StringIO()) as errors,
                    patch.object(client.requests.sessions.Session, "request") as send,
                    patch.object(Account, "from_key") as load_key,
                ):
                    with self.assertRaises(SystemExit) as raised:
                        client.main()
                self.assertEqual(raised.exception.code, 2)
                self.assertIn("--verify-on-chain requires a signed payment", errors.getvalue())
                send.assert_not_called()
                load_key.assert_not_called()

    def test_invalid_rpc_url_is_rejected_before_http(self):
        for url in ("http://example.com:0", "https://exa mple.com", "file:///tmp/rpc"):
            with self.subTest(url=url):
                with (
                    patch.object(sys, "argv", [
                        "kite_x402_client.py", "--url", "http://localhost/v1/fixture",
                        "--private-key", "synthetic-not-a-key", "--verify-on-chain", "--rpc-url", url,
                    ]),
                    redirect_stderr(io.StringIO()) as errors,
                    patch.object(client.requests, "request") as send,
                ):
                    with self.assertRaises(SystemExit) as raised:
                        client.main()
                self.assertEqual(raised.exception.code, 2)
                self.assertIn("valid HTTP or HTTPS URL", errors.getvalue())
                send.assert_not_called()


if __name__ == "__main__":
    unittest.main()
