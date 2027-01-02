import copy
import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

import requests

import kite_x402_reconcile as reconcile


NETWORK = "eip155:2368"
ASSET = "0x38129cf4ce5e183eff248f42a7d345bb1b47621a"
PAYER = "0x" + "11" * 20
PAYEE = "0x" + "22" * 20
NONCE = "0x" + "33" * 32
TX = "0x" + "ab" * 32
BLOCK = "0x" + "55" * 32


class ReconciliationTests(unittest.TestCase):
    def setUp(self):
        self.event = {
            "address": ASSET,
            "topics": [reconcile.AUTHORIZATION_USED, reconcile.padded_address(PAYER), NONCE],
            "transactionHash": TX,
            "blockHash": BLOCK,
            "blockNumber": "0xbe0",
            "logIndex": "0x0",
        }
        self.transfer = {
            "address": ASSET,
            "topics": [reconcile.TRANSFER, reconcile.padded_address(PAYER), reconcile.padded_address(PAYEE)],
            "data": f"0x{1000:064x}",
        }
        self.receipt = {
            "transactionHash": TX,
            "blockHash": BLOCK,
            "blockNumber": "0xbe0",
            "status": "0x1",
            "logs": [self.event.copy(), self.transfer.copy()],
        }
        self.responses = {
            "eth_chainId": {"result": "0x940"},
            "eth_blockNumber": {"result": "0xbf4"},
            "eth_call": {"result": f"0x{1:064x}"},
            "eth_getLogs": {"result": [self.event]},
            "eth_getTransactionReceipt": {"result": self.receipt},
            "eth_getBlockByNumber": {"result": {"number": "0xbe0", "hash": BLOCK}},
        }
        self.response_ids = {}
        self.calls = {}
        self.timeouts = []

    def run_query(self, *extra, rewrite_response=None):
        def post(url, *, json, timeout, allow_redirects, stream, hooks):
            self.assertTrue(stream)
            method = json["method"]
            self.timeouts.append(timeout)
            self.calls[method] = json["params"]
            reply = requests.Response()
            reply.status_code = 200
            reply._content = encode_response(
                self.responses[method], response_id=self.response_ids.get(method, 1)
            )
            if rewrite_response:
                reply._content = rewrite_response(method, reply._content)
            reply._content_consumed = True
            hooks["response"](reply)
            return reply

        stdout, stderr = io.StringIO(), io.StringIO()
        with (
            patch.object(requests.Session, "post", side_effect=post),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            status = reconcile.main([
                "--network", NETWORK, "--asset", ASSET, "--payer", PAYER,
                "--pay-to", PAYEE, "--nonce", NONCE, "--amount", "1000", *extra,
            ])
        return status, json.loads(stdout.getvalue() or "null"), stderr.getvalue()

    def test_rpc_json_decoder_recursion_error_is_reported_without_a_traceback(self):
        original_loads = json.loads

        def decode(value, *args, **kwargs):
            if isinstance(value, (bytes, bytearray)):
                raise RecursionError("decoder detail")
            return original_loads(value, *args, **kwargs)

        with patch.object(reconcile.json, "loads", side_effect=decode):
            status, result, errors = self.run_query()
        self.assertEqual((status, result), (1, None))
        self.assertEqual(errors, "error: eth_chainId request failed (RecursionError)\n")
        self.assertEqual(set(self.calls), {"eth_chainId"})

    def test_oversized_block_number_stops_before_authorization_lookup(self):
        self.responses["eth_call"]["result"] = "0x" + "0" * 64
        for head in ("0x8000000000000000", "0x" + "f" * 5000):
            with self.subTest(digits=len(head) - 2):
                self.responses["eth_blockNumber"]["result"] = head
                status, result, errors = self.run_query()
                self.assertEqual((status, result), (1, None))
                self.assertIn("eth_blockNumber returned an invalid quantity", errors)
                self.assertNotIn("eth_call", self.calls)

    def test_largest_supported_block_number_can_be_reported(self):
        self.responses["eth_blockNumber"]["result"] = "0x7FFFFFFFFFFFFFFF"
        self.responses["eth_call"]["result"] = "0x" + "0" * 64
        status, result, errors = self.run_query()
        self.assertEqual((status, result["observed_block"], errors), (2, 2**63 - 1, ""))

    def test_duplicate_rpc_fields_cannot_confirm_payment(self):
        for field, duplicate, method in (
            (b'"id": 1', b'"id": 2, "id": 1', "eth_chainId"),
            (b'"status": "0x1"', b'"status": "0x0", "status": "0x1"', "eth_getTransactionReceipt"),
        ):
            with self.subTest(method=method):
                def rewrite(name, body):
                    return body.replace(field, duplicate, 1) if name == method else body

                status, result, errors = self.run_query(rewrite_response=rewrite)
                self.assertEqual((status, result), (1, None))
                self.assertEqual(errors, f"error: {method} request failed (ValueError)\n")

    def test_non_json_constants_in_rpc_metadata_cannot_confirm_payment(self):
        for token in ("NaN", "Infinity", "-Infinity"):
            with self.subTest(token=token):
                self.receipt["metadata"] = {"score": float(token)}
                status, result, errors = self.run_query()
                self.assertEqual((status, result), (1, None))
                self.assertEqual(errors, "error: eth_getTransactionReceipt request failed (ValueError)\n")
                self.assertNotIn("eth_getBlockByNumber", self.calls)

    def test_rpc_metadata_accepts_quoted_constants_and_finite_numbers(self):
        self.receipt["metadata"] = {"label": "NaN", "score": 0.5}
        status, result, errors = self.run_query()
        self.assertEqual((status, result["status"], errors), (0, "confirmed", ""))

    def test_boolean_rpc_response_ids_are_rejected_for_every_method(self):
        methods = (
            "eth_chainId",
            "eth_blockNumber",
            "eth_call",
            "eth_getLogs",
            "eth_getTransactionReceipt",
            "eth_getBlockByNumber",
        )
        for method in methods:
            with self.subTest(method=method):
                self.setUp()
                self.response_ids[method] = True
                status, result, errors = self.run_query()
                self.assertEqual((status, result), (1, None))
                self.assertIn(f"{method} returned an invalid RPC response", errors)

    def test_fractional_rpc_ids_cannot_round_to_the_requested_id(self):
        for token in (b"1.0000000000000001", b"0.99999999999999999"):
            with self.subTest(token=token):
                def rewrite(method, body):
                    if method == "eth_getTransactionReceipt":
                        return body.replace(b'"id": 1', b'"id": ' + token, 1)
                    return body

                status, result, errors = self.run_query(rewrite_response=rewrite)
                self.assertEqual((status, result), (1, None))
                self.assertIn("eth_getTransactionReceipt returned an invalid RPC response", errors)
                self.assertNotIn("eth_getBlockByNumber", self.calls)

    def test_unrepresentable_rpc_exponent_is_a_query_error(self):
        def rewrite(method, body):
            return body.replace(b'"id": 1', b'"id": 1e999999999999999999999', 1)

        status, result, errors = self.run_query(rewrite_response=rewrite)
        self.assertEqual((status, result), (1, None))
        self.assertIn("eth_chainId request failed", errors)
        self.assertEqual(set(self.calls), {"eth_chainId"})

    def test_integral_numeric_rpc_response_ids_remain_compatible(self):
        for response_id in (1, 1.0):
            with self.subTest(response_id=response_id):
                self.setUp()
                self.response_ids["eth_chainId"] = response_id
                status, result, errors = self.run_query()
                self.assertEqual((status, result["status"], errors), (0, "confirmed", ""))

    def test_transfer_log_indices_must_be_adjacent_when_provided(self):
        for lookup in ((), ("--transaction", TX)):
            for invalid in ("0x0", "0x2", "0x10", "0x01", None, 1):
                with self.subTest(lookup=lookup, log_index=invalid):
                    self.setUp()
                    self.receipt["logs"][1]["logIndex"] = invalid
                    status, result, errors = self.run_query(*lookup)
                    self.assertEqual(status, 1)
                    self.assertIsNone(result)
                    self.assertIn("log", errors.lower())

    def test_valid_global_log_indices_preserve_confirmation_and_missing_field_compatibility(self):
        self.event["logIndex"] = "0x7"
        self.receipt["logs"][0]["logIndex"] = "0x7"
        self.receipt["logs"][1]["logIndex"] = "0x8"
        status, result, errors = self.run_query()
        self.assertEqual((status, result["status"], errors), (0, "confirmed", ""))
        self.receipt["logs"][1].pop("logIndex")
        status, result, errors = self.run_query("--transaction", TX)
        self.assertEqual((status, result["status"], errors), (0, "confirmed", ""))

    def test_nonce_lookup_confirms_payment_using_a_bounded_window(self):
        status, result, errors = self.run_query("--blocks", "30")
        self.assertEqual((status, errors), (0, ""))
        self.assertEqual(result, {
            "status": "confirmed", "network": NETWORK, "observed_block": 3060,
            "searched_from_block": 3031, "transaction": TX,
        })
        payer = "0x" + "0" * 24 + PAYER[2:]
        self.assertEqual(self.calls["eth_call"], ({
            "to": ASSET, "data": "0xe94a0102" + payer[2:] + NONCE[2:],
        }, "0xbf4"))
        self.assertEqual(self.calls["eth_getLogs"], ({
            "address": ASSET, "fromBlock": hex(3031), "toBlock": "0xbf4",
            "topics": [[reconcile.AUTHORIZATION_USED, reconcile.AUTHORIZATION_CANCELED], payer, NONCE],
        },))
        self.assertEqual(self.calls["eth_getTransactionReceipt"], (TX,))
        self.assertEqual(self.calls["eth_getBlockByNumber"], ("0xbe0", False))

    def test_known_transaction_does_not_need_log_search(self):
        del self.responses["eth_getLogs"]
        status, result, _ = self.run_query("--transaction", "0x" + TX[2:].upper())
        self.assertEqual((status, result["status"], result["transaction"]), (0, "confirmed", TX))
        self.assertEqual(self.calls["eth_getBlockByNumber"], ("0xbe0", False))

    def test_stale_or_missing_block_cannot_prove_transfer_or_cancellation(self):
        blocks = (None, {"number": "0xbe0", "hash": "0x" + "66" * 32})
        for lookup in ((), ("--transaction", TX)):
            for canceled in (False, True):
                for block in blocks:
                    with self.subTest(lookup=lookup, canceled=canceled, block=block):
                        self.setUp()
                        if canceled:
                            self.event["topics"][0] = reconcile.AUTHORIZATION_CANCELED
                            self.receipt["logs"] = [self.event]
                        self.responses["eth_getBlockByNumber"]["result"] = block
                        status, result, errors = self.run_query(*lookup)
                        self.assertEqual((status, result["status"], errors), (2, "consumed_unverified", ""))
                        self.assertEqual(self.calls["eth_getBlockByNumber"], ("0xbe0", False))

    def test_malformed_canonical_block_response_is_an_rpc_error(self):
        for block in ([], {}, {"number": "0xbe1", "hash": BLOCK}, {"number": "0xbe0", "hash": "0x1"}):
            with self.subTest(block=block):
                self.responses["eth_getBlockByNumber"]["result"] = block
                status, result, errors = self.run_query("--transaction", TX)
                self.assertEqual((status, result), (1, None))
                self.assertIn("eth_getBlockByNumber", errors)

    def test_contradictory_receipt_log_membership_never_confirms(self):
        for lookup in ((), ("--transaction", TX)):
            for index in (0, 1):
                for field, wrong in (("transactionHash", "0x" + "77" * 32),
                                     ("blockHash", "0x" + "88" * 32), ("blockNumber", "0xbe1")):
                    with self.subTest(lookup=lookup, index=index, field=field):
                        self.setUp()
                        self.receipt["logs"][index][field] = wrong
                        status, result, errors = self.run_query(*lookup)
                        self.assertEqual(status, 1)
                        self.assertIsNone(result)
                        self.assertIn("receipt", errors)

    def test_consistent_optional_log_metadata_preserves_legacy_and_direct_lookups(self):
        self.receipt["logs"][1].update({"transactionHash": TX, "blockHash": BLOCK, "blockNumber": "0xbe0"})
        status, result, errors = self.run_query("--transaction", TX)
        self.assertEqual((status, result["status"], errors), (0, "confirmed", ""))

    def test_known_transaction_must_contain_the_original_nonce(self):
        self.receipt["logs"][0]["topics"] = [*self.event["topics"][:2], "0x" + "77" * 32]
        status, result, _ = self.run_query("--transaction", TX)
        self.assertEqual((status, result["status"]), (2, "consumed_unverified"))

    def test_does_not_confirm_a_different_transfer_in_the_same_receipt(self):
        for wrong in (
            {"data": f"0x{999:064x}"},
            {"topics": [reconcile.TRANSFER, reconcile.padded_address(PAYER), reconcile.padded_address(PAYER)]},
            {"topics": [reconcile.TRANSFER, reconcile.padded_address(PAYEE), reconcile.padded_address(PAYEE)]},
            {"address": PAYER},
        ):
            with self.subTest(wrong=wrong):
                self.receipt["logs"] = [self.event, {**self.transfer, **wrong}, self.transfer]
                status, result, _ = self.run_query()
                self.assertEqual((status, result["status"]), (2, "consumed_unverified"))

    def test_canceled_authorization(self):
        self.event["topics"] = [reconcile.AUTHORIZATION_CANCELED, reconcile.padded_address(PAYER), NONCE]
        self.receipt["logs"] = [self.event]
        status, result, _ = self.run_query()
        self.assertEqual((status, result["status"], result["transaction"]), (2, "canceled", TX))

    def test_consumed_without_an_event_in_the_window(self):
        self.responses["eth_getLogs"]["result"] = []
        status, result, _ = self.run_query()
        self.assertEqual((status, result["status"]), (2, "consumed_unverified"))
        self.assertNotIn("eth_getTransactionReceipt", self.calls)

    def test_unused_at_observed_block(self):
        self.responses["eth_call"]["result"] = f"0x{0:064x}"
        status, result, _ = self.run_query()
        self.assertEqual((status, result["status"]), (2, "not_observed"))
        self.assertNotIn("eth_getLogs", self.calls)

    def test_reverted_receipt_does_not_confirm_payment(self):
        self.receipt["status"] = "0x0"
        status, result, _ = self.run_query("--transaction", TX)
        self.assertEqual((status, result["status"]), (2, "consumed_unverified"))

    def test_rejects_a_receipt_from_a_different_block(self):
        self.receipt["blockHash"] = "0x" + "66" * 32
        status, result, errors = self.run_query()
        self.assertEqual((status, result), (1, None))
        self.assertIn("disagree on the block", errors)

    def test_rejects_a_receipt_from_a_different_transaction(self):
        self.receipt["transactionHash"] = "0x" + "66" * 32
        status, result, errors = self.run_query()
        self.assertEqual((status, result), (1, None))
        self.assertIn("invalid transaction receipt", errors)

    def test_rejects_wrong_chain_before_querying_authorization(self):
        self.responses["eth_chainId"] = {"result": "0x93e"}
        status, result, errors = self.run_query()
        self.assertEqual((status, result), (1, None))
        self.assertIn("chain ID does not match", errors)
        self.assertNotIn("eth_call", self.calls)

    def test_invalid_rpc_port_is_rejected_before_any_request(self):
        for port in ("abc", "-1", "65536", "0"):
            with self.subTest(port=port):
                with self.assertRaises(SystemExit) as error:
                    self.run_query("--rpc-url", f"http://localhost:{port}")
                self.assertEqual(error.exception.code, 2)
                self.assertEqual(self.calls, {})

    def test_rpc_url_whitespace_and_control_characters_are_rejected_before_request(self):
        for url in (
            " https://rpc.example",
            "https://rpc.example/ ",
            "https://rpc.example/ten\nant",
            "https://rpc.example/\tpath",
            "\x00https://rpc.example",
            "https://rpc.example/\x7fpath",
        ):
            with self.subTest(url=url):
                with self.assertRaises(SystemExit) as error:
                    self.run_query("--rpc-url", url)
                self.assertEqual(error.exception.code, 2)
                self.assertEqual(self.calls, {})

    def test_accepts_percent_encoded_whitespace_in_rpc_url(self):
        status, result, errors = self.run_query("--rpc-url", "https://rpc.example/my%20tenant")
        self.assertEqual((status, result["status"], errors), (0, "confirmed", ""))

    def test_rpc_timeout_defaults_to_ten_seconds(self):
        status, result, errors = self.run_query()
        self.assertEqual((status, result["status"], errors), (0, "confirmed", ""))
        self.assertEqual(self.timeouts, [10] * len(self.responses))

    def test_custom_rpc_timeout_applies_to_every_request(self):
        status, result, errors = self.run_query("--rpc-timeout", "45")
        self.assertEqual((status, result["status"], errors), (0, "confirmed", ""))
        self.assertEqual(self.timeouts, [45] * len(self.responses))

    def test_invalid_rpc_timeout_is_rejected_before_any_request(self):
        for timeout in ("0", "-1", "301", "nan"):
            with self.subTest(timeout=timeout):
                with self.assertRaises(SystemExit) as error:
                    self.run_query("--rpc-timeout", timeout)
                self.assertEqual(error.exception.code, 2)
                self.assertEqual(self.calls, {})

    def test_accepts_a_custom_rpc_port_on_an_ipv6_host(self):
        status, result, errors = self.run_query("--rpc-url", "http://[::1]:8545")
        self.assertEqual((status, result["status"], errors), (0, "confirmed", ""))

    def test_rpc_without_log_search_reports_how_to_continue(self):
        self.responses["eth_getLogs"] = {"error": {"code": -32601}}
        status, result, errors = self.run_query()
        self.assertEqual((status, result), (1, None))
        self.assertIn("--rpc-url or supply --transaction", errors)




class DamagedReceiptTests(ReconciliationTests):
    """Issue #391: damage one field of a receipt at a time.

    A damaged receipt must raise (non-zero exit, no result) or fall back to an
    unconfirmed status - it must never panic and never come back as "confirmed".
    """

    def query_with_receipt(self, receipt):
        self.responses["eth_getTransactionReceipt"] = {"result": receipt}
        return self.run_query("--transaction", TX)

    def assert_refused(self, receipt):
        status, result, errors = self.query_with_receipt(receipt)
        self.assertEqual((status, result), (1, None))
        self.assertTrue(errors.strip())

    def mutated(self, **changes):
        receipt = copy.deepcopy(self.receipt)
        for key, value in changes.items():
            if value is _DROP:
                receipt.pop(key, None)
            else:
                receipt[key] = value
        return receipt

    def test_bad_transaction_hash_is_refused(self):
        for value in ("0x" + "cc" * 32, "0x1234", None):
            with self.subTest(transactionHash=value):
                self.assert_refused(self.mutated(transactionHash=value))

    def test_missing_transaction_hash_is_refused(self):
        self.assert_refused(self.mutated(transactionHash=_DROP))

    def test_bad_block_hash_is_refused(self):
        for value in ("0x" + "66" * 32, "0x12", None):
            with self.subTest(blockHash=value):
                self.assert_refused(self.mutated(blockHash=value))

    def test_missing_block_hash_is_refused(self):
        self.assert_refused(self.mutated(blockHash=_DROP))

    def test_bad_block_number_is_refused(self):
        for value in ("0xbe1", "0xzz", "0x", 1234, None):
            with self.subTest(blockNumber=value):
                self.assert_refused(self.mutated(blockNumber=value))

    def test_failed_or_malformed_status_never_confirms(self):
        for value in ("0x0", "0x2", "1", "0xzz", None):
            with self.subTest(status=value):
                status, result, errors = self.query_with_receipt(self.mutated(status=value))
                if value == "0x0":
                    self.assertEqual(status, 2)
                    self.assertNotEqual(result["status"], "confirmed")
                else:
                    self.assertEqual((status, result), (1, None))
                    self.assertTrue(errors.strip())

    def test_logs_of_wrong_shape_are_refused(self):
        for value in ("not-a-list", {"a": 1}, None, [None], ["log"]):
            with self.subTest(logs=value):
                self.assert_refused(self.mutated(logs=value))

    def test_invalid_extra_logs_cannot_be_ignored_when_confirming_payment(self):
        for lookup in ((), ("--transaction", TX)):
            for invalid in (
                {"address": "0x12", "topics": []},
                {"address": PAYEE, "topics": "not-a-list"},
                {"address": PAYEE, "topics": [TX, "private-rpc-value"]},
                {"address": PAYEE, "topics": [], "removed": True},
                {"address": PAYEE, "topics": [], "removed": 0},
            ):
                with self.subTest(lookup=lookup, invalid=invalid):
                    self.receipt["logs"] = [self.event, self.transfer, invalid]
                    status, result, errors = self.run_query(*lookup)
                    self.assertEqual((status, result), (1, None))
                    self.assertIn("invalid log", errors)
                    self.assertNotIn("private-rpc-value", errors)
                    self.assertNotIn("eth_getBlockByNumber", self.calls)

    def test_removed_log_alongside_a_cancellation_is_a_query_error(self):
        self.event["topics"] = [reconcile.AUTHORIZATION_CANCELED, reconcile.padded_address(PAYER), NONCE]
        self.receipt["logs"] = [self.event, {**self.transfer, "removed": True}]
        self.assert_refused(self.receipt)
        self.assertNotIn("eth_getBlockByNumber", self.calls)

    def test_valid_unrelated_logs_do_not_prevent_confirmation(self):
        self.receipt["logs"].append({"address": PAYEE, "topics": [], "removed": False})
        self.receipt["logs"].append({"address": PAYER, "topics": [TX]})
        for lookup in ((), ("--transaction", TX)):
            with self.subTest(lookup=lookup):
                status, result, errors = self.run_query(*lookup)
                self.assertEqual((status, result["status"], errors), (0, "confirmed", ""))

    def test_log_metadata_disagreeing_with_receipt_is_refused(self):
        cases = {
            "transactionHash": "0x" + "cd" * 32,
            "blockHash": "0x" + "77" * 32,
            "blockNumber": "0xbe1",
            "logIndex": "0xzz",
        }
        for field, value in cases.items():
            with self.subTest(field=field):
                receipt = self.mutated()
                receipt["logs"][0][field] = value
                self.assert_refused(receipt)

    def test_transaction_index_must_agree_even_when_the_receipt_omits_it(self):
        self.receipt["logs"][0]["transactionIndex"] = "0x0"
        self.receipt["logs"][1]["transactionIndex"] = "0x1"
        for lookup in ((), ("--transaction", TX)):
            with self.subTest(lookup=lookup):
                status, result, errors = self.run_query(*lookup)
                self.assertEqual((status, result), (1, None))
                self.assertIn("transaction index", errors)

    def test_transaction_index_must_match_the_receipt_even_on_unrelated_logs(self):
        self.receipt["transactionIndex"] = "0x2"
        self.receipt["logs"].append({"address": PAYEE, "topics": []})
        for position in (0, 1, 2):
            with self.subTest(position=position):
                receipt = self.mutated()
                receipt["logs"][position]["transactionIndex"] = "0x3"
                self.assert_refused(receipt)

    def test_scanned_transaction_index_conflict_prevents_cancellation(self):
        self.receipt["transactionIndex"] = "0x2"
        self.event["topics"][0] = reconcile.AUTHORIZATION_CANCELED
        self.receipt["logs"] = [self.event.copy()]
        self.event["transactionIndex"] = "0x3"
        status, result, errors = self.run_query()
        self.assertEqual((status, result), (1, None))
        self.assertIn("transaction index", errors)

    def test_invalid_transaction_index_is_a_query_error(self):
        records = {"event": self.event, "receipt": self.receipt, "log": self.receipt["logs"][1]}
        for source, record in records.items():
            for value in (None, 1, "0x00", "0x8000000000000000", "private-rpc-value"):
                with self.subTest(source=source, value=value), patch.dict(record, transactionIndex=value):
                    status, result, errors = self.run_query()
                    self.assertEqual((status, result), (1, None))
                    self.assertIn("invalid quantity", errors)
                    self.assertNotIn("private-rpc-value", errors)

    def test_matching_transaction_indices_preserve_confirmation(self):
        self.receipt["logs"][1]["logIndex"] = "0x1"
        for index, transfer_index in (("0x0", "0x0"), ("0xa", "0xA")):
            self.event["transactionIndex"] = index
            self.receipt["transactionIndex"] = index
            self.receipt["logs"][1]["transactionIndex"] = transfer_index
            for lookup in ((), ("--transaction", TX)):
                with self.subTest(index=index, lookup=lookup):
                    status, result, errors = self.run_query(*lookup)
                    self.assertEqual((status, result["status"], errors), (0, "confirmed", ""))

    def test_transfer_log_with_wrong_amount_does_not_confirm(self):
        changed = self.mutated()
        changed["logs"][1]["data"] = f"0x{999:064x}"
        status, result, errors = self.query_with_receipt(changed)
        self.assertEqual(status, 2)
        self.assertNotEqual(result["status"], "confirmed")
        self.assertEqual(errors, "")

    def test_non_adjacent_transfer_log_index_is_refused(self):
        changed = self.mutated()
        changed["logs"][0]["logIndex"] = "0x0"
        changed["logs"][1]["logIndex"] = "0x2"
        self.assert_refused(changed)

    def test_receipt_for_another_transaction_is_refused(self):
        receipt = self.mutated(transactionHash="0x" + "cd" * 32)
        self.responses["eth_getTransactionReceipt"] = {"result": receipt}
        status, result, errors = self.run_query("--transaction", TX)
        self.assertEqual((status, result), (1, None))
        self.assertIn("invalid transaction receipt", errors)

    def test_damage_never_raises_an_unexpected_exception(self):
        damages = [
            {"transactionHash": None},
            {"blockHash": "0x"},
            {"blockNumber": "not-hex"},
            {"status": "0x99"},
            {"logs": "broken"},
            {"logs": [1, 2, 3]},
        ]
        for damage in damages:
            with self.subTest(damage=damage):
                try:
                    self.query_with_receipt(self.mutated(**damage))
                except Exception as error:  # pragma: no cover - the assertion is the failure
                    self.fail(f"damage {damage} raised {type(error).__name__}: {error}")


_DROP = object()

def encode_response(payload, *, response_id=1):
    return json.dumps({"jsonrpc": "2.0", "id": response_id, **payload}).encode()
