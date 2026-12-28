"""Offline tests for the token package compiler."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from kite_x402_token_pricing import compile_packages

MODEL = dict(model="qwen-small", base_usd="0.001", output_usd_per_million="2", limits=[512, 128])


class TokenPackages(unittest.TestCase):
    def test_quotes_and_rules_share_exact_paths(self):
        settings = compile_packages(json.dumps([MODEL, dict(MODEL, model="large", limits=[1])]))
        rules = json.loads(settings["ROUTE_PRICES_USD"])
        self.assertEqual(settings["ROUTE_PRICES_REQUIRE_MATCH"], "true")
        self.assertEqual([r["price"] for r in rules], ["0.001256", "0.002024", "0.001002"])
        self.assertEqual([r["path"] for r in rules], [
            "/v1/qwen-small/128/chat/completions",
            "/v1/qwen-small/512/chat/completions",
            "/v1/large/1/chat/completions",
        ])
        self.assertEqual(json.loads(settings["X402_DISCOVERY_ROUTES"]), [
            {"method": "POST", "path": rule["path"]} for rule in rules
        ])

    def test_rounding_is_once_per_package(self):
        model = dict(MODEL, base_usd="0", output_usd_per_million="0.100001", limits=[1, 10, 100])
        settings = compile_packages(json.dumps([model]))
        rules = json.loads(settings["ROUTE_PRICES_USD"])
        self.assertEqual([r["price"] for r in rules], ["0.000001", "0.000002", "0.000011"])

    def test_rejects_invalid_and_ambiguous_input(self):
        for invalid in [
            [], [MODEL, MODEL], [dict(MODEL, model="a/b")], [dict(MODEL, model="a'b")],
            [dict(MODEL, unknown=True)], [dict(MODEL, base_usd="0", output_usd_per_million="0")],
            *[[dict(MODEL, limits=v)] for v in [[], [0], [4097], [True], [2, 2], [1.5]]],
            *[[dict(MODEL, base_usd=v)] for v in [0.1, "0.0000001", "1e3", "NaN", "-1", "1\n"]],
        ]:
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                compile_packages(json.dumps(invalid))
        with self.assertRaisesRegex(ValueError, "duplicate JSON field"):
            compile_packages('[{"model":"a","model":"b"}]')

    def test_no_partial_output_when_last_model_is_invalid(self):
        with tempfile.TemporaryDirectory() as directory:
            spec = Path(directory) / "models.json"
            spec.write_text(json.dumps([MODEL, {}]), encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(Path(__file__).with_name("kite_x402_token_pricing.py")), str(spec)],
                capture_output=True, check=False,
            )
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, b"")
