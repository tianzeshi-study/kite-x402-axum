"""Seeded damage to receipts and hostile payment events for the reconciler."""

import copy
import io
import json
import os
import random
import tempfile
import unittest
from contextlib import redirect_stderr
from unittest.mock import patch

import requests

import kite_x402_reconcile as reconcile
from test_kite_x402_reconcile import ASSET, BLOCK, NETWORK, NONCE, PAYEE, PAYER, TX

REPLY_HEAD = 0xBF4
RECEIPT_BLOCK = "0xbe0"


def valid_receipt(*, block_hash=BLOCK):
    padded = reconcile.padded_address
    event = {
        "address": ASSET,
        "topics": [reconcile.AUTHORIZATION_USED, padded(PAYER), NONCE],
        "transactionHash": TX,
        "blockHash": block_hash,
        "blockNumber": RECEIPT_BLOCK,
        "logIndex": "0x0",
    }
    transfer = {
        "address": ASSET,
        "topics": [reconcile.TRANSFER, padded(PAYER), padded(PAYEE)],
        "data": f"0x{1000:064x}",
    }
    receipt = {
        "transactionHash": TX,
        "blockHash": block_hash,
        "blockNumber": RECEIPT_BLOCK,
        "status": "0x1",
        "logs": [event, transfer],
    }
    return event, receipt


def random_value(rng):
    return rng.choice([
        None, True, False, 0, 1, -1, 2**64, 1.5, "", "0x", "0x1", "0xzz", "x" * 70,
        "0x" + "00" * 32, "0x" + "ff" * 20, "0x" + "AB" * 32, [], {}, [[]], {"a": 1},
    ])


class Reply:
    """Answers the reconciler's RPC calls from a fixed table."""

    def __init__(self, event, receipt):
        self.results = {
            "eth_chainId": "0x940",
            "eth_blockNumber": hex(REPLY_HEAD),
            "eth_call": f"0x{1:064x}",
            "eth_getLogs": [event],
            "eth_getTransactionReceipt": receipt,
            # Keep the canonical block independent of any damage to the event or receipt.
            "eth_getBlockByNumber": {"number": RECEIPT_BLOCK, "hash": BLOCK},
        }

    def post(self, url, *, json, timeout, allow_redirects, stream, hooks):
        reply = requests.Response()
        reply.status_code = 200
        body = {"jsonrpc": "2.0", "id": 1, "result": self.results[json["method"]]}
        reply._content = __import__("json").dumps(body).encode()
        reply._content_consumed = True
        hooks["response"](reply)
        return reply


def reconcile_once(event, receipt):
    args = [
        "--network", NETWORK, "--asset", ASSET, "--payer", PAYER,
        "--pay-to", PAYEE, "--nonce", NONCE, "--amount", "1000",
    ]
    with patch.object(requests.Session, "post", side_effect=Reply(event, receipt).post), \
            redirect_stderr(io.StringIO()), patch("builtins.print"):
        return reconcile.main(args)


class ReceiptDamageTests(unittest.TestCase):
    def test_the_undamaged_receipt_confirms(self):
        event, receipt = valid_receipt()
        self.assertEqual(reconcile_once(event, receipt), 0)

    def test_matching_event_and_receipt_from_an_orphaned_block_stay_unverified(self):
        event, receipt = valid_receipt(block_hash="0x" + "66" * 32)
        self.assertEqual(reconcile_once(event, receipt), 2)

    def test_damage_never_confirms_a_different_transfer_or_escapes_as_a_traceback(self):
        rng = random.Random(0xDA11A9E)
        transfer_fields = ["address", "topics", "data", "removed"]
        for round_number in range(3000):
            event, receipt = valid_receipt()
            receipt = copy.deepcopy(receipt)
            event = copy.deepcopy(event)
            target = rng.choice(["transfer", "event", "receipt"])
            if target == "transfer":
                field = rng.choice(transfer_fields)
                value = random_value(rng)
                if value == receipt["logs"][1].get(field, object()) or (
                    field == "removed" and value is False
                ):
                    continue  # not damage: the same value, or the explicit default
                receipt["logs"][1][field] = value
            elif target == "event":
                field = rng.choice(["address", "topics", "blockHash", "logIndex", "blockNumber"])
                receipt["logs"][0][field] = random_value(rng)
            else:
                field = rng.choice(["transactionHash", "blockHash", "blockNumber", "status", "logs"])
                receipt[field] = random_value(rng)
            # Any outcome is fine except a traceback; a transfer that was
            # damaged must not be reported as the confirmed payment.
            status = reconcile_once(event, receipt)
            self.assertIn(status, (0, 1, 2), (round_number, target, field))
            if target == "transfer":
                self.assertNotEqual(status, 0, (round_number, field, receipt["logs"][1]))

    def test_hostile_payment_event_files_raise_only_the_documented_errors(self):
        rng = random.Random(0xE7E47)
        good = {
            "event": "authorization_prepared", "network": NETWORK, "asset": ASSET,
            "payer": PAYER, "payTo": PAYEE, "nonce": NONCE, "amount": "1000",
        }
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "event.json")
            for _ in range(3000):
                kind = rng.randrange(4)
                if kind == 0:
                    data = bytes(rng.randrange(256) for _ in range(rng.randrange(60)))
                elif kind == 1:
                    event = dict(good)
                    event[rng.choice(list(good))] = random_value(rng)
                    data = json.dumps(event).encode() + rng.choice([b"", b"\n", b"\r\n", b"x"])
                elif kind == 2:
                    data = json.dumps(good).encode()[: rng.randrange(150)]
                else:
                    data = b"[" * rng.randrange(2000) + b"1"
                with open(path, "wb") as file:
                    file.write(data)
                try:
                    fields = reconcile.load_payment_event(path)
                except (ValueError, RecursionError):
                    continue
                # Content is checked later by main(); the loader only promises
                # a complete, well-typed set of identity fields.
                self.assertEqual(set(fields), set(reconcile.PAYMENT_EVENT_FIELDS.values()), data)
                self.assertIsInstance(fields["amount"], int, data)
                self.assertTrue(
                    all(isinstance(v, str) for k, v in fields.items() if k != "amount"), data
                )


if __name__ == "__main__":
    unittest.main()
