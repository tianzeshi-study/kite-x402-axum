"""通过离线客户端流程检验真正打印的恢复命令，付款和签名边界全部使用mock。"""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import re
import shlex
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from eth_account import Account
import requests

import kite_x402_client as client
import test_kite_x402_client as fixtures


class ReconcileCommandTests(unittest.TestCase):
    def emitted_hint(self, platform, directory, executable="C:\\Program Files\\Python\\python.exe"):
        payer, recipient = "0x" + "12" * 20, "0x" + "34" * 20
        nonce = "0x" + "56" * 32
        requirements = {
            "scheme": "exact", "network": fixtures.NETWORK,
            "asset": fixtures.TESTNET_ASSET, "amount": "1000", "payTo": recipient,
        }
        first = fixtures.response(402, **{"Payment-Required": fixtures.encode_header({
            "x402Version": 2, "accepts": [requirements],
        })})
        header = fixtures.encode_header({"payload": {"authorization": {
            "from": payer, "to": recipient, "value": "1000", "nonce": nonce,
        }}})
        location = (Path(directory) / "kite_x402_client.py").resolve()
        expected = [executable, str(location.with_name("kite_x402_reconcile.py")),
                    "--network", fixtures.NETWORK, "--asset", fixtures.TESTNET_ASSET,
                    "--payer", payer, "--pay-to", recipient, "--amount", "1000", "--nonce", nonce]
        error = io.StringIO()
        with (
            patch.object(sys, "platform", platform),
            patch.object(sys, "executable", executable),
            patch.object(sys, "argv", ["client", "--url", "http://127.0.0.1:0/v1/example",
                                       "--private-key", "offline-fixture", "--max-usd", "1"]),
            patch.object(client, "__file__", str(location)),
            patch.object(Account, "from_key", return_value=SimpleNamespace(address=payer)),
            patch.object(client, "build_payment_header", return_value=header),
            patch.object(client, "sign_authorization") as sign,
            patch.object(requests, "request", side_effect=[first, requests.ReadTimeout()]) as send,
            redirect_stdout(io.StringIO()), redirect_stderr(error),
        ):
            self.assertEqual(client.main(), 1)
        sign.assert_not_called()
        self.assertEqual(send.call_count, 2)
        self.assertIn("Reconcile the original payment", error.getvalue())
        lines = error.getvalue().splitlines()
        self.assertTrue(lines[0].startswith("To reconcile this authorization: "))
        self.assertNotIn("offline-fixture", lines[0])
        return lines[0].removeprefix("To reconcile this authorization: "), expected

    def powershell_arguments(self, command):
        self.assertTrue(command.startswith("& "), "quoted executable needs PowerShell's call operator")
        position = 2
        values = []
        # 独立读取PowerShell单引号字面量；真实PS5/PS7回放另有本机验收。
        while position < len(command):
            if command[position] == "'":
                token = re.match(r"'((?:[^']|'')*)'(?= |$)", command[position:])
                self.assertIsNotNone(token)
                values.append(token[1].replace("''", "'"))
            else:
                token = re.match(r"[^ ]+", command[position:])
                self.assertIsNotNone(token)
                values.append(token[0])
            position += token.end()
            if position < len(command):
                self.assertEqual(command[position], " ")
                position += 1
        return values

    def test_posix_hint_still_round_trips_original_authorization_arguments(self):
        command, expected = self.emitted_hint("linux", "recovery samples")
        self.assertEqual(shlex.split(command), expected)

    def test_windows_hint_invokes_quoted_interpreter_and_preserves_arguments(self):
        command, expected = self.emitted_hint("win32", "recovery samples")
        self.assertEqual(self.powershell_arguments(command), expected)

    def test_windows_hint_preserves_apostrophes_and_unicode_in_script_directory(self):
        command, expected = self.emitted_hint("win32", "Agent's 恢复记录")
        self.assertEqual(self.powershell_arguments(command), expected)


if __name__ == "__main__":
    unittest.main()
