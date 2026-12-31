"""本地证据文件的编码兼容；外部链上回查替身不代表实际付款。"""

import codecs
from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import kite_x402_passport_release as release


FORMATS = (
    ("utf-8", b""),
    ("utf-8", codecs.BOM_UTF8),
    ("utf-16-le", codecs.BOM_UTF16_LE),
    ("utf-16-be", codecs.BOM_UTF16_BE),
    ("utf-32-le", codecs.BOM_UTF32_LE),
    ("utf-32-be", codecs.BOM_UTF32_BE),
)
COMMIT = "a" * 40
PROBE = "b" * 32
PAYER = "0x" + "11" * 20
PAY_TO = "0x" + "22" * 20
NONCE = "0x" + "33" * 32
TRANSACTION = "0x" + "44" * 32


class PassportFileEncodingTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.document = {"label": "中文诊断 🚀", "nested": {"observed": True}}
        self.body = release.fixture(COMMIT, PROBE)
        self.evidence = {
            "probe": PROBE, "payer": PAYER, "pay_to": PAY_TO, "nonce": NONCE,
            "payment_response": {"success": True, "network": release.NETWORK, "transaction": TRANSACTION},
            "passport_response": self.body, "service_response": self.body,
        }

    def write_json(self, name, value, format):
        encoding, prefix = format
        path = self.directory / name
        path.write_bytes(prefix + json.dumps(value, ensure_ascii=False).encode(encoding))
        return path

    def call_cli(self, args):
        output, error = io.StringIO(), io.StringIO()
        # 保留真正的 verify 及证据绑定，只替换它调用的只读链上回查边界。
        with patch.object(release, "reconcile", return_value={"status": "confirmed", "transaction": TRANSACTION}) as rpc:
            with patch.object(release.requests, "Session") as sessions:
                with redirect_stdout(output), redirect_stderr(error):
                    status = release.main(args)
        return status, output.getvalue(), error.getvalue(), rpc, sessions

    def test_plain_utf8_objects_remain_supported(self):
        path = self.write_json("plain.json", self.document, FORMATS[0])
        self.assertEqual(release.read_object(path), self.document)

    def test_utf8_bom_objects_are_read_without_changing_unicode_values(self):
        path = self.write_json("utf8-bom.json", self.document, FORMATS[1])
        self.assertEqual(release.read_object(path), self.document)

    def test_utf16_exports_are_read_in_both_byte_orders(self):
        for index in [2, 3]:
            path = self.write_json(f"utf16-{index}.json", self.document, FORMATS[index])
            self.assertEqual(release.read_object(path), self.document)

    def test_utf32_exports_are_read_in_both_byte_orders(self):
        for index in [4, 5]:
            path = self.write_json(f"utf32-{index}.json", self.document, FORMATS[index])
            self.assertEqual(release.read_object(path), self.document)

    def test_record_reads_encoded_merchant_and_passport_exports(self):
        capture = self.evidence.copy()
        capture.pop("passport_response")
        merchant = self.write_json("merchant.json", capture, FORMATS[1])
        passport = self.write_json("passport.json", {
            "status": "success", "note": "本地导出",
            "x402": {"status_code": 200, "chain_id": 2368, "parsed_response_body": self.body},
        }, FORMATS[2])
        status, output, error, rpc, sessions = self.call_cli([
            "record", "--commit", COMMIT, "--capture", str(merchant), "--passport-output", str(passport),
        ])
        self.assertEqual((status, error), (0, ""))
        self.assertEqual(json.loads(output), self.evidence)
        rpc.assert_called_once()
        args = rpc.call_args.args[1]
        self.assertEqual((args.network, args.payer, args.pay_to, args.nonce), (release.NETWORK, PAYER, PAY_TO, NONCE))
        sessions.return_value.__enter__.return_value.post.assert_not_called()

    def test_verify_reads_encoded_evidence_before_the_existing_binding_checks(self):
        for index in range(1, len(FORMATS)):
            path = self.write_json(f"evidence-{index}.json", self.evidence, FORMATS[index])
            status, output, error, rpc, sessions = self.call_cli([
                "verify", "--commit", COMMIT, "--evidence", str(path),
            ])
            self.assertEqual((status, error), (0, ""))
            proof = json.loads(output)
            self.assertEqual((proof["commit"], proof["probe"]), (COMMIT, PROBE))
            self.assertEqual(proof["payment_response"], self.evidence["payment_response"])
            rpc.assert_called_once()
            sessions.return_value.__enter__.return_value.post.assert_not_called()

    def test_decoding_an_export_does_not_relax_the_required_object_shape(self):
        for index, format in enumerate(FORMATS):
            for value in [None, [], True]:
                path = self.write_json(f"nonobject-{index}.json", value, format)
                with self.assertRaisesRegex(release.AcceptanceError, "expected a JSON object"):
                    release.read_object(path)

    def test_unusable_files_fail_before_rpc_without_echoing_their_contents(self):
        marker = "SYNTHETIC_LOCAL_JSON_CONTENT"
        malformed = '{"note":"' + marker + '"'
        cases = [malformed.encode(), codecs.BOM_UTF8 + malformed.encode(), b"\xff\xff" + marker.encode()]
        for index, data in enumerate(cases):
            path = self.directory / f"invalid-{index}.json"
            path.write_bytes(data)
            status, output, error, rpc, sessions = self.call_cli([
                "verify", "--commit", COMMIT, "--evidence", str(path),
            ])
            self.assertEqual(status, 1)
            self.assertEqual(output, "")
            self.assertIn("error:", error)
            self.assertNotIn(marker, error)
            rpc.assert_not_called()
            sessions.assert_not_called()


if __name__ == "__main__":
    unittest.main()
