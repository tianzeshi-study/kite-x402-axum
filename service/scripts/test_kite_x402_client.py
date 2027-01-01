import base64
import io
import json
import os
import shlex
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import Mock, patch

import requests
from eth_account import Account

import kite_x402_client as client


NETWORK = "eip155:2368"
TESTNET_ASSET = "0x38129cf4CE5E183eFF248F42A7D345Bb1B47621A"
URL = "http://localhost:8402/v1/example"


def encode_header(data):
    return base64.b64encode(json.dumps(data).encode()).decode()


def response(status, **headers):
    result = requests.Response()
    result.status_code = status
    result.headers.update(headers)
    result.raw = io.BytesIO(b"{}")
    return result


class ClientSettlementTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        payer = Account.create()
        cls.payer_key = payer.key.hex()
        requirements = {
            "scheme": "exact",
            "network": NETWORK,
            "asset": TESTNET_ASSET,
            "amount": "1000",
            "payTo": Account.create().address,
            "maxTimeoutSeconds": 60,
            "extra": {"name": "pieUSD", "version": "1"},
        }
        cls.resource = {
            "url": URL,
            "description": "Example paid endpoint",
            "mimeType": "application/json",
        }
        challenge = {"x402Version": 2, "resource": cls.resource, "accepts": [requirements]}
        cls.challenge = response(402, **{"Payment-Required": encode_header(challenge)})
        cls.receipt = {"success": True, "network": NETWORK, "transaction": "0x" + "42" * 32}

    def run_client(self, *responses, argv=(), env=None):
        errors = io.StringIO()
        with (
            patch.object(sys, "argv", ["kite_x402_client.py", "--url", URL, *argv]),
            patch.dict(os.environ, {"X402_PRIVATE_KEY": self.payer_key, **(env or {})}),
            patch.object(requests, "request", side_effect=responses) as send,
            redirect_stdout(io.StringIO()),
            redirect_stderr(errors),
        ):
            status = client.main()
        return status, errors.getvalue(), send

    def test_success_requires_a_matching_settlement_receipt(self):
        settled = response(200, **{"Payment-Response": encode_header(self.receipt)})
        status, errors, send = self.run_client(self.challenge, settled)
        self.assertEqual(status, 0)
        self.assertIn("To reconcile this authorization:", errors)
        self.assertEqual(send.call_count, 2)
        self.assertNotIn("PAYMENT-SIGNATURE", send.call_args_list[0].kwargs["headers"])
        self.assertIn("PAYMENT-SIGNATURE", send.call_args_list[1].kwargs["headers"])

    def test_payment_read_timeout_defaults_to_75_seconds_and_can_be_overridden(self):
        for argv, expected in [((), 75), (("--payment-timeout", "120"), 120)]:
            with self.subTest(argv=argv):
                settled = response(200, **{"Payment-Response": encode_header(self.receipt)})
                status, _, send = self.run_client(self.challenge, settled, argv=argv)
                self.assertEqual(status, 0)
                unsigned, signed = send.call_args_list
                self.assertEqual(unsigned.kwargs["timeout"], 30)
                self.assertEqual(signed.kwargs["timeout"], (30, expected))

    def test_invalid_payment_read_timeout_stops_before_http_or_signing(self):
        for timeout in ("0", "-1", "3601", "1.5"):
            with self.subTest(timeout=timeout):
                argv = ["kite_x402_client.py", "--url", URL, "--payment-timeout", timeout]
                with (
                    patch.object(sys, "argv", argv),
                    patch.object(Account, "from_key") as load_key,
                    patch.object(requests, "request") as send,
                    redirect_stderr(io.StringIO()) as errors,
                    self.assertRaises(SystemExit) as exit_code,
                ):
                    client.main()
                self.assertEqual(exit_code.exception.code, 2)
                self.assertIn("--payment-timeout", errors.getvalue())
                load_key.assert_not_called()
                send.assert_not_called()

    def test_initial_success_without_a_challenge_is_not_a_payment(self):
        status, _, send = self.run_client(response(200))
        self.assertEqual(status, 1)
        self.assertEqual(send.call_count, 1)

    def test_invalid_target_ports_stop_before_key_loading_or_http(self):
        for origin, mode in (
            ("http://127.0.0.1:0", []),
            ("https://merchant.test:0", ["--quote-only"]),
            ("https://merchant.test:000", ["--quote-json", "--bind-request"]),
            ("http://[::1]:0", ["--read-only-quote"]),
            ("https://merchant.test:bad", []),
            ("https://merchant.test:65536", []),
        ):
            url = origin + "/v1/report?token=private-query"
            with (
                self.subTest(origin=origin, mode=mode),
                patch.object(sys, "argv", ["kite_x402_client.py", "--url", url, "--private-key", "fake", *mode]),
                patch.object(Account, "from_key") as load_key,
                patch.object(requests.Session, "send", return_value=response(404)) as send,
                redirect_stdout(io.StringIO()) as output,
                redirect_stderr(io.StringIO()) as errors,
            ):
                with self.assertRaises(SystemExit) as stopped:
                    client.main()
                self.assertEqual(stopped.exception.code, 2)
                self.assertIn("--url must be a valid URL", errors.getvalue())
                self.assertNotIn("private-query", errors.getvalue())
                self.assertEqual(output.getvalue(), "")
                load_key.assert_not_called()
                send.assert_not_called()

    def test_bound_quotes_accept_omitted_and_valid_target_ports(self):
        for origin in ("https://merchant.test", "http://127.0.0.1:1", "https://[::1]:65535"):
            url = origin + "/v1/report?value=:0"
            with self.subTest(origin=origin):
                status, errors, send = self.run_client(
                    self.challenge, argv=["--url", url, "--quote-json", "--bind-request"],
                )
                self.assertEqual(status, 0, errors)
                self.assertEqual(send.call_args.args[1], url)

    def test_non_array_accepts_is_rejected_before_signing(self):
        for accepts in (True, 1, 1.5, "invalid", {"network": NETWORK}):
            with self.subTest(accepts=accepts):
                challenge = response(402, **{"Payment-Required": encode_header({"accepts": accepts})})
                with patch.object(client, "build_payment_header") as sign:
                    status, errors, send = self.run_client(challenge)
                self.assertEqual(status, 1)
                self.assertIn("accepts", errors)
                self.assertIn("no payment was signed", errors)
                self.assertEqual(send.call_count, 1)
                sign.assert_not_called()

    def test_malformed_reported_transaction_is_not_confirmation(self):
        for transaction in ("not-a-hash", "0x12", "0x" + "gg" * 32, "0x" + "42" * 33,
                            " " + self.receipt["transaction"], self.receipt["transaction"] + "\n"):
            with self.subTest(transaction=transaction):
                settled = response(200, **{"Payment-Response": encode_header({**self.receipt, "transaction": transaction})})
                status, errors, send = self.run_client(self.challenge, settled)
                self.assertEqual(status, 1)
                self.assertIn("Reconcile the original payment before retrying", errors)
                self.assertEqual(send.call_count, 2)

    def test_uppercase_hex_transaction_remains_supported(self):
        settled = response(200, **{"Payment-Response": encode_header({**self.receipt, "transaction": "0x" + "aB" * 32})})
        status, _, send = self.run_client(self.challenge, settled)
        self.assertEqual(status, 0)
        self.assertEqual(send.call_count, 2)

    def test_invalid_payer_key_is_reported_without_echoing_it(self):
        for key in ("not-a-hex-test-key", "0x1234", "0x" + "ff" * 32):
            with self.subTest(key=key):
                status, errors, send = self.run_client(env={"X402_PRIVATE_KEY": key})
                self.assertEqual(status, 2)
                self.assertIn("invalid private key", errors)
                self.assertNotIn(key, errors)
                send.assert_not_called()

    def test_invalid_json_body_stops_before_any_request(self):
        for body in ('{"message":}', ""):
            with self.subTest(body=body):
                with patch.object(Account, "from_key") as load_key:
                    status, errors, send = self.run_client(argv=["--method", "POST", "--body", body])
                self.assertEqual(status, 2)
                self.assertIn("--body must be valid JSON", errors)
                load_key.assert_not_called()
                send.assert_not_called()

    def test_duplicate_body_fields_stop_before_key_loading_or_http(self):
        for body in ('{"units":1,"units":2}', r'{"items":[{"id":1,"\u0069d":2}]}'):
            with self.subTest(body=body), patch.object(Account, "from_key") as load_key:
                status, errors, send = self.run_client(
                    response(200), argv=["--method", "POST", "--body", body]
                )
                self.assertEqual(status, 2)
                self.assertIn("--body must be valid JSON", errors)
                load_key.assert_not_called()
                send.assert_not_called()

    def test_non_finite_json_body_stops_before_any_request(self):
        for number in ("NaN", "Infinity", "-Infinity", "1e400"):
            with self.subTest(number=number):
                body = '{"values": [' + number + ']}'
                with patch.object(Account, "from_key") as load_key:
                    status, errors, send = self.run_client(argv=["--method", "POST", "--body", body])
                self.assertEqual(status, 2)
                self.assertIn("--body must be valid JSON", errors)
                load_key.assert_not_called()
                send.assert_not_called()

    def test_valid_json_body_is_sent_on_both_requests(self):
        body = {"message": "hello"}
        settled = response(200, **{"Payment-Response": encode_header(self.receipt)})
        status, _, send = self.run_client(
            self.challenge, settled, argv=["--method", "POST", "--body", json.dumps(body)]
        )
        self.assertEqual(status, 0)
        self.assertEqual(send.call_count, 2)
        for request in send.call_args_list:
            self.assertEqual(request.args[0], "POST")
            self.assertEqual(request.kwargs["json"], body)

    def test_initial_request_failure_stops_before_signing(self):
        for failure in (requests.ConnectionError, requests.Timeout):
            with self.subTest(failure=failure.__name__):
                with patch.object(client, "build_payment_header") as sign:
                    status, errors, send = self.run_client(failure())
                self.assertEqual(status, 1)
                self.assertIn(f"initial request failed ({failure.__name__})", errors)
                self.assertEqual(send.call_count, 1)
                sign.assert_not_called()

    def test_initial_redirect_stops_before_signing(self):
        redirected = response(302, Location="/v1/final")
        with patch.object(client, "build_payment_header") as sign:
            status, errors, send = self.run_client(redirected)

        self.assertEqual(status, 1)
        self.assertIn("Use the final endpoint URL", errors)
        self.assertNotIn("To reconcile this authorization:", errors)
        sign.assert_not_called()
        send.assert_called_once()
        self.assertIs(send.call_args.kwargs["allow_redirects"], False)

    def test_signed_redirect_requires_reconciliation_even_with_a_receipt(self):
        redirected = response(
            307, Location="/v1/final", **{"Payment-Response": encode_header(self.receipt)}
        )
        status, errors, send = self.run_client(self.challenge, redirected)

        self.assertEqual(status, 1)
        self.assertIn("Reconcile the original payment before retrying", errors)
        self.assertEqual(send.call_count, 2)
        signed_request = send.call_args_list[1]
        self.assertEqual(signed_request.args[1], URL)
        self.assertIs(signed_request.kwargs["allow_redirects"], False)
        payment = client.b64_decode_json(signed_request.kwargs["headers"]["PAYMENT-SIGNATURE"])
        nonce = payment["payload"]["authorization"]["nonce"]
        self.assertIn(f"--nonce {nonce}", errors)

    def test_payment_signature_carries_the_challenge_resource(self):
        settled = response(200, **{"Payment-Response": encode_header(self.receipt)})
        status, _, send = self.run_client(self.challenge, settled)
        self.assertEqual(status, 0)
        header = send.call_args.kwargs["headers"]["PAYMENT-SIGNATURE"]
        self.assertEqual(json.loads(base64.b64decode(header))["resource"], self.resource)

    def test_invalid_challenge_resource_stops_before_the_signed_request(self):
        challenge = client.b64_decode_json(self.challenge.headers["Payment-Required"])
        for resource in ("not an object", {}, {"url": " "}):
            with self.subTest(resource=resource):
                challenge["resource"] = resource
                invalid = response(402, **{"Payment-Required": encode_header(challenge)})
                status, errors, send = self.run_client(invalid)
                self.assertEqual(status, 1)
                self.assertIn("invalid `resource`", errors)
                self.assertEqual(send.call_count, 1)

    def test_unconfirmed_settlement_is_not_successful(self):
        cases = {
            "missing header": None,
            "invalid base64": encode_header(self.receipt) + "!",
            "invalid JSON": base64.b64encode(b"{").decode(),
            "non-object JSON": encode_header([]),
            "rejected settlement": encode_header({**self.receipt, "success": False}),
            "truthy non-boolean success": encode_header({**self.receipt, "success": "true"}),
            "wrong network": encode_header({**self.receipt, "network": "eip155:2366"}),
            "missing network": encode_header({
                "success": True, "transaction": self.receipt["transaction"]
            }),
            "blank transaction": encode_header({**self.receipt, "transaction": " "}),
        }
        for label, header in cases.items():
            with self.subTest(label=label):
                headers = {} if header is None else {"Payment-Response": header}
                status, errors, send = self.run_client(self.challenge, response(200, **headers))
                self.assertEqual(status, 1)
                self.assertIn("Reconcile the original payment", errors)
                self.assertEqual(send.call_count, 2)

    def test_http_failure_is_not_success_even_with_a_receipt(self):
        failed = response(502, **{"Payment-Response": encode_header(self.receipt)})
        status, _, _ = self.run_client(self.challenge, failed)
        self.assertEqual(status, 1)

    def test_signed_request_timeout_requires_reconciliation(self):
        challenge = client.b64_decode_json(self.challenge.headers["Payment-Required"])
        challenge["accepts"][0]["amount"] = 1000
        challenge_response = response(402, **{"Payment-Required": encode_header(challenge)})
        errors = io.StringIO()
        errors.flush = Mock()

        def send(*args, **kwargs):
            headers = kwargs["headers"]
            if "PAYMENT-SIGNATURE" not in headers:
                return challenge_response

            signed = client.b64_decode_json(headers["PAYMENT-SIGNATURE"])
            authorization = signed["payload"]["authorization"]
            output = errors.getvalue()
            errors.flush.assert_called()
            prefix = "To reconcile this authorization: "
            self.assertTrue(output.startswith(prefix))
            command = shlex.split(output.removeprefix(prefix))
            self.assertTrue(command[1].endswith("kite_x402_reconcile.py"))
            self.assertEqual(command[2:], [
                "--network", NETWORK, "--asset", signed["accepted"]["asset"],
                "--payer", authorization["from"], "--pay-to", authorization["to"],
                "--amount", "1000", "--nonce", authorization["nonce"],
            ])
            self.assertNotIn(self.payer_key, output)
            self.assertNotIn(signed["payload"]["signature"], output)
            raise requests.ReadTimeout()

        with (
            patch.object(sys, "argv", ["kite_x402_client.py", "--url", URL]),
            patch.dict(os.environ, {"X402_PRIVATE_KEY": self.payer_key}),
            patch.object(requests, "request", side_effect=send) as request,
            redirect_stdout(io.StringIO()),
            redirect_stderr(errors),
        ):
            status = client.main()
        self.assertEqual(status, 1)
        self.assertIn("Reconcile the original payment", errors.getvalue())
        self.assertEqual(request.call_count, 2)


MAINNET = "eip155:2366"
MAINNET_ASSET = "0x7ab6f3ed87c42ef0adb67ed95090f8bf5240149e"


class UsdToMicroTests(unittest.TestCase):
    def test_plain_and_dollar_prefixed_amounts(self):
        for value, expected in {
            "1": 1_000_000,
            "$1": 1_000_000,
            "0.001": 1000,
            " $0.05 ": 50_000,
            "1.50": 1_500_000,
            "0.000001": 1,
            "12": 12_000_000,
        }.items():
            with self.subTest(value=value):
                self.assertEqual(client.usd_to_micro(value), expected)

    def test_rejects_malformed_amounts(self):
        for value in ("", " ", "$", ".", ".5", "1.", "-1", "+1", "1e3", "1,000", "0.0000001", "abc", "١"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    client.usd_to_micro(value)


class ExceedsCapTests(unittest.TestCase):
    def test_price_exactly_at_the_cap_is_allowed_on_both_networks(self):
        # 1 pieUSD on testnet (18 decimals) and 1 USDC.e on mainnet (6).
        self.assertFalse(client.exceeds_cap(str(10**18), NETWORK, TESTNET_ASSET, "1"))
        self.assertFalse(client.exceeds_cap("1000000", MAINNET, MAINNET_ASSET, "1"))

    def test_one_unit_above_the_cap_is_refused(self):
        self.assertTrue(client.exceeds_cap(str(10**18 + 1), NETWORK, TESTNET_ASSET, "1"))
        self.assertTrue(client.exceeds_cap("1000001", MAINNET, MAINNET_ASSET, "1"))

    def test_sub_cent_caps_are_exact(self):
        # 1 micro-dollar on testnet is 10**12 units.
        self.assertFalse(client.exceeds_cap(str(10**12), NETWORK, TESTNET_ASSET, "0.000001"))
        self.assertTrue(client.exceeds_cap(str(10**12 + 1), NETWORK, TESTNET_ASSET, "0.000001"))

    def test_a_cap_of_zero_disables_the_check(self):
        self.assertFalse(client.exceeds_cap(str(10**30), NETWORK, TESTNET_ASSET, "0"))
        # ...including on a network whose decimals the script does not know.
        self.assertFalse(client.exceeds_cap("1", "eip155:8453", None, "0"))

    def test_an_unknown_network_is_an_error_not_a_silent_pass(self):
        for network in ("eip155:8453", None, "", []):
            with self.subTest(network=network):
                with self.assertRaisesRegex(ValueError, "unknown network"):
                    client.exceeds_cap("1", network, TESTNET_ASSET, "1")

    def test_a_malformed_price_or_cap_is_an_error(self):
        for amount in ("", "-5", "1.5", "lots", 1.5, None, True):
            with self.subTest(amount=amount):
                with self.assertRaises(ValueError):
                    client.exceeds_cap(amount, NETWORK, TESTNET_ASSET, "1")
        with self.assertRaises(ValueError):
            client.exceeds_cap("1", NETWORK, TESTNET_ASSET, "one dollar")
        with self.assertRaises(ValueError):
            client.exceeds_cap("1", NETWORK, TESTNET_ASSET, "")


class SelectOptionTests(unittest.TestCase):
    options = [
        {"network": MAINNET, "amount": "50000"},
        "not an object",
        {"network": NETWORK, "amount": "1000"},
    ]

    def test_without_a_network_the_first_option_is_kept(self):
        self.assertEqual(client.select_option(self.options, None), self.options[0])

    def test_with_a_network_the_first_option_there_is_chosen(self):
        self.assertEqual(client.select_option(self.options, NETWORK), self.options[2])
        self.assertEqual(client.select_option(self.options, MAINNET), self.options[0])

    def test_a_network_that_is_not_advertised_yields_nothing(self):
        self.assertIsNone(client.select_option(self.options, "eip155:8453"))
        self.assertIsNone(client.select_option([], NETWORK))
        self.assertIsNone(client.select_option(["not an object"], None))

    def test_the_match_is_exact_not_prefix_based(self):
        self.assertIsNone(client.select_option(self.options, "eip155:236"))

    def test_asset_selection_is_case_insensitive_and_combines_with_network(self):
        options = [
            {"network": MAINNET, "asset": TESTNET_ASSET},
            {"network": NETWORK, "asset": "0x" + "ab" * 20},
            {"network": NETWORK, "asset": TESTNET_ASSET},
        ]
        self.assertIs(
            client.select_option(options, NETWORK, TESTNET_ASSET.lower()), options[2]
        )
        self.assertIsNone(client.select_option(options, MAINNET, "0x" + "ab" * 20))


class ClientOptionAndCapTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        payer = Account.create()
        cls.payer_key = payer.key.hex()
        pay_to = Account.create().address
        cls.resource = {"url": URL, "description": "Example paid endpoint", "mimeType": "application/json"}
        cls.testnet_option = {
            "scheme": "exact", "network": NETWORK,
            "asset": TESTNET_ASSET,
            "amount": "1000", "payTo": pay_to, "maxTimeoutSeconds": 60,
            "extra": {"name": "pieUSD", "version": "1"},
        }
        cls.mainnet_option = {
            "scheme": "exact", "network": MAINNET, "asset": MAINNET_ASSET,
            "amount": "50000", "payTo": pay_to, "maxTimeoutSeconds": 60,
            "extra": {"name": "Bridged USDC (Kite AI)", "version": "2"},
        }

    def challenge(self, *accepts):
        return response(402, **{
            "Payment-Required": encode_header(
                {"x402Version": 2, "resource": self.resource, "accepts": list(accepts)}
            )
        })

    def run_client(self, challenge, *responses, argv=(), env=None):
        errors = io.StringIO()
        replies = (challenge, *responses)
        with (
            patch.object(sys, "argv", ["kite_x402_client.py", "--url", URL, *argv]),
            patch.dict(os.environ, {"X402_PRIVATE_KEY": self.payer_key, **(env or {})}),
            patch.object(requests, "request", side_effect=replies) as send,
            redirect_stdout(io.StringIO()),
            redirect_stderr(errors),
        ):
            status = client.main()
        return status, errors.getvalue(), send

    def signed_header(self, send):
        return json.loads(base64.b64decode(send.call_args.kwargs["headers"]["PAYMENT-SIGNATURE"]))

    def run_quote(self, challenge, *argv, env=None):
        output = io.StringIO()
        errors = io.StringIO()
        with (
            patch.object(sys, "argv", ["kite_x402_client.py", "--url", URL, "--quote-only", *argv]),
            patch.dict(os.environ, env or {}, clear=True),
            patch.object(requests, "request", return_value=challenge) as send,
            patch.object(Account, "from_key") as load_key,
            patch.object(client, "build_payment_header") as sign,
            redirect_stdout(output),
            redirect_stderr(errors),
        ):
            status = client.main()
        load_key.assert_not_called()
        sign.assert_not_called()
        return status, output.getvalue(), errors.getvalue(), send

    def test_quote_uses_the_target_method_and_selects_the_requested_network(self):
        amount = "50000000000000000"
        route_option = {**self.testnet_option, "amount": amount}
        status, output, errors, send = self.run_quote(
            self.challenge(self.mainnet_option, route_option),
            "--method", "POST", "--body", '{"units": 2}',
            "--network", NETWORK, "--max-usd", "0.01",
        )

        self.assertEqual((status, errors), (0, ""))
        send.assert_called_once_with(
            "POST", URL, json={"units": 2}, headers={}, timeout=30, allow_redirects=False,
        )
        self.assertEqual(json.loads(output.split("payment quote (amount in atomic units):\n")[1]), {
            "network": NETWORK,
            "asset": route_option["asset"],
            "amount": amount,
            "payTo": route_option["payTo"],
        })

    def test_quote_can_select_a_token_when_a_network_advertises_multiple_assets(self):
        alternate = {**self.testnet_option, "asset": "0x" + "ab" * 20}
        status, output, errors, send = self.run_quote(
            self.challenge(alternate, self.testnet_option),
            "--network", NETWORK, "--asset", TESTNET_ASSET.lower(),
        )

        self.assertEqual((status, errors, send.call_count), (0, "", 1))
        quote = json.loads(output.split("payment quote (amount in atomic units):\n")[1])
        self.assertEqual(quote["asset"], TESTNET_ASSET)

    def test_asset_selection_requires_a_network_and_valid_evm_address(self):
        for extra_args in (
            ("--asset", TESTNET_ASSET),
            ("--network", NETWORK, "--asset", "not-an-address"),
        ):
            with self.subTest(extra_args=extra_args):
                with (
                    patch.object(sys, "argv", ["kite_x402_client.py", "--url", URL, *extra_args]),
                    patch.object(requests, "request") as send,
                    redirect_stderr(io.StringIO()) as errors,
                    self.assertRaises(SystemExit) as exit_code,
                ):
                    client.main()
                self.assertEqual(exit_code.exception.code, 2)
                self.assertIn("--asset", errors.getvalue())
                send.assert_not_called()

    def test_paid_request_can_select_a_specific_asset_on_a_network(self):
        alternate = {**self.testnet_option, "asset": "0x" + "ab" * 20}
        receipt = {"success": True, "network": NETWORK, "transaction": "0x" + "42" * 32}
        status, errors, send = self.run_client(
            self.challenge(alternate, self.testnet_option),
            response(200, **{"Payment-Response": encode_header(receipt)}),
            argv=["--network", NETWORK, "--asset", TESTNET_ASSET.lower(), "--max-usd", "0"],
        )

        self.assertEqual(status, 0)
        self.assertEqual(send.call_count, 2)
        self.assertEqual(self.signed_header(send)["accepted"], self.testnet_option)

    def test_missing_asset_on_selected_network_stops_before_signing(self):
        status, errors, send = self.run_client(
            self.challenge(self.testnet_option),
            argv=["--network", NETWORK, "--asset", "0x" + "ab" * 20],
        )
        self.assertEqual((status, send.call_count), (1, 1))
        self.assertIn("no payment option", errors)
        self.assertIn("advertised assets", errors)
        self.assertIn("no payment was signed", errors)

    def test_quote_defaults_to_first_option_and_ignores_payer_settings(self):
        status, output, errors, send = self.run_quote(
            self.challenge(self.mainnet_option, self.testnet_option),
            env={"X402_PRIVATE_KEY": "invalid-key", "X402_MAX_PAYMENT_USD": "invalid-cap"},
        )

        self.assertEqual((status, errors, send.call_count), (0, "", 1))
        quote = json.loads(output.split("payment quote (amount in atomic units):\n")[1])
        self.assertEqual(quote["network"], MAINNET)
        self.assertEqual(quote["amount"], self.mainnet_option["amount"])

    def test_quote_reports_an_unrecognized_asset_without_signing(self):
        option = {**self.testnet_option, "asset": MAINNET_ASSET}
        status, output, errors, send = self.run_quote(self.challenge(option))

        self.assertEqual((status, errors, send.call_count), (0, "", 1))
        quote = json.loads(output.split("payment quote (amount in atomic units):\n")[1])
        self.assertEqual(quote["asset"], MAINNET_ASSET)

    def test_overflowing_exponents_stop_before_signing(self):
        option = {**self.testnet_option, "extension": {"weight": "number"}}
        raw = json.dumps({"x402Version": 2, "accepts": [option]})
        for token in ("1e400", "-1e400"):
            with (
                self.subTest(token=token),
                patch.object(client, "sign_authorization", return_value="fixture") as sign,
            ):
                # Keep the exponent on the wire. Serializing a Python float would emit Infinity.
                header = base64.b64encode(raw.replace('"number"', token).encode()).decode()
                challenge = response(402, **{"PAYMENT-REQUIRED": header})
                status, errors, send = self.run_client(challenge)
                self.assertEqual(status, 1)
                self.assertIn("invalid PAYMENT-REQUIRED header", errors)
                sign.assert_not_called()
                send.assert_called_once()

    def test_quote_rejects_malformed_options(self):
        invalid_options = (
            ("amount", "0"), ("amount", "-1"), ("amount", 12), ("amount", str(1 << 256)),
            ("asset", None), ("payTo", "not-an-address"), ("network", []), ("scheme", "upto"),
        )
        for field, value in invalid_options:
            with self.subTest(field=field, value=value):
                bad_option = {**self.testnet_option, field: value}
                status, output, errors, send = self.run_quote(self.challenge(bad_option))
                self.assertEqual((status, send.call_count), (1, 1))
                self.assertIn(field if field != "scheme" else "exact payment option", errors)
                self.assertNotIn("payment quote", output)

    def test_quote_rejects_responses_without_a_usable_challenge(self):
        cases = (
            (response(302, Location="http://localhost:8403/"), (), "redirect"),
            (response(200), (), ""),
            (response(402), (), "no PAYMENT-REQUIRED"),
            (response(402, **{"Payment-Required": "invalid-base64"}), (), "invalid PAYMENT-REQUIRED"),
            (response(402, **{"Payment-Required": encode_header({
                "x402Version": 1, "accepts": [self.testnet_option],
            })}), (), "x402 v2"),
            (self.challenge(), (), "accepts"),
            (self.challenge(self.testnet_option), ("--network", MAINNET), "no payment option"),
        )
        for challenge, argv, expected_error in cases:
            with self.subTest(challenge=challenge, argv=argv, expected_error=expected_error):
                status, output, errors, send = self.run_quote(challenge, *argv)
                self.assertEqual((status, send.call_count), (1, 1))
                self.assertIs(send.call_args.kwargs["allow_redirects"], False)
                self.assertIn(expected_error or "Expected 402", errors or output)
                self.assertNotIn("payment quote", output)

    def test_network_selects_the_option_advertised_there(self):
        challenge = self.challenge(self.mainnet_option, self.testnet_option)

        # No receipt is supplied, so the run ends "unconfirmed" (status 1);
        # what matters here is which option got signed.
        _, _, send = self.run_client(challenge, response(200), argv=["--network", NETWORK])
        self.assertEqual(send.call_count, 2)
        self.assertEqual(self.signed_header(send)["accepted"], self.testnet_option)

        _, _, send = self.run_client(challenge, response(200), argv=["--network", MAINNET])
        self.assertEqual(send.call_count, 2)
        self.assertEqual(self.signed_header(send)["accepted"], self.mainnet_option)

    def test_a_matching_receipt_for_the_chosen_network_confirms_the_payment(self):
        challenge = self.challenge(self.mainnet_option, self.testnet_option)
        receipt = {"success": True, "network": MAINNET, "transaction": "0x" + "42" * 32}
        settled = response(200, **{"Payment-Response": encode_header(receipt)})
        status, _, _ = self.run_client(challenge, settled, argv=["--network", MAINNET])
        self.assertEqual(status, 0)

    def test_without_network_the_first_option_is_still_paid(self):
        challenge = self.challenge(self.mainnet_option, self.testnet_option)
        _, _, send = self.run_client(challenge, response(200))
        self.assertEqual(self.signed_header(send)["accepted"], self.mainnet_option)

    def test_a_network_that_is_not_advertised_stops_before_signing(self):
        challenge = self.challenge(self.mainnet_option, self.testnet_option)
        status, errors, send = self.run_client(challenge, argv=["--network", "eip155:8453"])
        self.assertEqual((status, send.call_count), (1, 1))
        self.assertIn("no payment option on --network 'eip155:8453'", errors)
        self.assertIn(f"advertised: {MAINNET}, {NETWORK}", errors)
        self.assertIn("no payment was signed", errors)

    def test_a_price_above_the_default_cap_stops_before_signing(self):
        expensive = {**self.testnet_option, "amount": str(5 * 10**18)}

        status, errors, send = self.run_client(self.challenge(expensive))
        self.assertEqual((status, send.call_count), (1, 1))
        self.assertIn("exceeds the per-payment cap of $1 USD", errors)
        self.assertIn("no payment was signed", errors)

        # The same challenge is paid once the caller raises the cap.
        _, _, send = self.run_client(
            self.challenge(expensive), response(200), argv=["--max-usd", "10"]
        )
        self.assertEqual(send.call_count, 2)
        self.assertEqual(self.signed_header(send)["accepted"]["amount"], str(5 * 10**18))

    def test_the_cap_boundary_is_exact_through_the_cli(self):
        at_cap = {**self.testnet_option, "amount": str(10**12)}
        over_cap = {**self.testnet_option, "amount": str(10**12 + 1)}
        argv = ["--max-usd", "0.000001"]

        _, _, send = self.run_client(self.challenge(at_cap), response(200), argv=argv)
        self.assertEqual(send.call_count, 2)

        status, errors, send = self.run_client(self.challenge(over_cap), argv=argv)
        self.assertEqual((status, send.call_count), (1, 1))
        self.assertIn("exceeds the per-payment cap of $0.000001 USD", errors)

    def test_the_cap_can_come_from_the_environment(self):
        expensive = {**self.testnet_option, "amount": str(5 * 10**18)}

        status, errors, send = self.run_client(
            self.challenge(expensive), env={"X402_MAX_PAYMENT_USD": "0.5"}
        )
        self.assertEqual((status, send.call_count), (1, 1))
        self.assertIn("per-payment cap of $0.5 USD", errors)

        # A blank variable counts as unset, so the default applies.
        status, errors, send = self.run_client(
            self.challenge(expensive), env={"X402_MAX_PAYMENT_USD": "  "}
        )
        self.assertEqual((status, send.call_count), (1, 1))
        self.assertIn("per-payment cap of $1 USD", errors)

    def test_enabled_cap_rejects_unrecognized_or_malformed_assets_before_signing(self):
        for asset in (MAINNET_ASSET, "0x" + "ab" * 20, None, [], "not-an-address"):
            with self.subTest(asset=asset), patch.object(client, "build_payment_header") as sign:
                option = {**self.testnet_option, "asset": asset}
                status, errors, send = self.run_client(
                    self.challenge(option), argv=["--max-usd", "1"]
                )

                self.assertEqual((status, send.call_count), (1, 1))
                self.assertIn("unrecognized payment asset", errors)
                self.assertIn("no payment was signed", errors)
                self.assertNotIn("PAYMENT-SIGNATURE", send.call_args.kwargs["headers"])
                sign.assert_not_called()

    def test_an_unknown_network_needs_an_explicit_opt_out(self):
        foreign = {
            **self.testnet_option,
            "network": "eip155:8453",
            "asset": "0x4200000000000000000000000000000000000006",
        }

        status, errors, send = self.run_client(self.challenge(foreign))
        self.assertEqual((status, send.call_count), (1, 1))
        self.assertIn("cannot price a payment on unknown network 'eip155:8453'", errors)
        self.assertIn("no payment was signed", errors)

        _, _, send = self.run_client(self.challenge(foreign), response(200), argv=["--max-usd", "0"])
        self.assertEqual(send.call_count, 2)
        self.assertEqual(self.signed_header(send)["accepted"]["network"], "eip155:8453")

    def test_a_malformed_cap_stops_before_loading_the_key_or_sending_a_request(self):
        for argv, env in (
            (["--max-usd", "one dollar"], {}),
            (["--max-usd", ""], {}),
            ([], {"X402_MAX_PAYMENT_USD": "0.0000001"}),
        ):
            with self.subTest(argv=argv, env=env), patch.object(Account, "from_key") as load_key:
                status, errors, send = self.run_client(
                    self.challenge(self.testnet_option), argv=argv, env=env
                )
                self.assertEqual(status, 2)
                self.assertIn("--max-usd", errors)
                self.assertIn("X402_MAX_PAYMENT_USD", errors)
                load_key.assert_not_called()
                send.assert_not_called()
