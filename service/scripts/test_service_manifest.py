import base64
from contextlib import nullcontext, redirect_stderr, redirect_stdout
from copy import deepcopy
from io import StringIO
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, urlsplit

from jsonschema import Draft202012Validator
import yaml

import kite_x402_manifest as catalog


SAMPLE = catalog.ROOT / "services/open-meteo-weather/service.yaml"
VALIDATOR = Draft202012Validator(json.loads((catalog.ROOT / "schema/service.schema.json").read_text()))


def encode_challenge(options):
    return base64.b64encode(json.dumps({"x402Version": 2, "accepts": options}).encode()).decode()


class ServiceManifestTests(unittest.TestCase):
    def setUp(self):
        self.manifest = yaml.safe_load(SAMPLE.read_text())
        self.endpoint = self.manifest["endpoints"][0]

    def write_catalog(self, root):
        sample = root / "services" / self.manifest["name"]
        sample.mkdir(parents=True)
        (sample / "service.yaml").write_text(yaml.safe_dump(self.manifest), encoding="utf-8")
        schema = root / "schema"
        schema.mkdir()
        (schema / "service.schema.json").write_text(json.dumps(VALIDATOR.schema), encoding="utf-8")

    def run_generate_env(self, root):
        self.write_catalog(root)
        output, errors = StringIO(), StringIO()
        with (
            patch.object(catalog, "ROOT", root),
            patch.object(sys, "argv", ["catalog", "--generate-env", self.manifest["name"]]),
            redirect_stdout(output),
            redirect_stderr(errors),
        ):
            status = catalog.main()
        return status, output.getvalue(), errors.getvalue()

    def test_generate_env_preserves_templates_and_effective_options(self):
        self.endpoint.update(
            method="POST",
            path="/v1/team's-reports/{id}",
            example_request={"path_params": {"id": "sample report"}, "query": {"format": "short"}},
            extra_payment_options=[
                {"network": "eip155:2366", "price_usd": "0.002"},
                {"network": "eip155:2368", "price_usd": "0.004"},
            ],
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            status, output, errors = self.run_generate_env(root)
            self.assertEqual(status, 0, errors)
            self.assertEqual(errors, "")
            config = root / "payment.env"
            config.write_text(output, encoding="utf-8")
            pricing = catalog.load_pricing(config, {("POST", self.endpoint["path"]), ("GET", "/v1/elevation")})

        self.assertEqual(set(pricing), {line.split("=", 1)[0] for line in output.splitlines()})
        self.assertEqual(json.loads(pricing.pop("ROUTE_PRICES_USD")), [
            {
                "method": "POST", "path": "/v1/team's-reports/{id}", "price": "0.001",
                "extra_payment_options": [
                    {"network": "mainnet", "price": "0.002"}, {"network": "testnet", "price": "0.004"},
                ],
            },
            {"method": "GET", "path": "/v1/elevation", "price": "0.002", "extra_payment_options": []},
        ])
        self.assertEqual(pricing, {
            "PAY_TO": self.manifest["pay_to"], "KITE_NETWORK": "testnet", "ROUTE_PRICES_REQUIRE_MATCH": "true",
        })

    def test_generate_env_fails_without_emitting_config_for_an_invalid_price(self):
        self.manifest["endpoints"][1]["price_usd"] = "0"
        with tempfile.TemporaryDirectory() as directory:
            status, output, errors = self.run_generate_env(Path(directory))
        self.assertEqual(status, 1)
        self.assertEqual(output, "")
        self.assertIn("GET /v1/elevation", errors)
        self.assertIn("outside the positive uint256 range", errors)

    def test_converts_both_networks_in_quote_order(self):
        self.endpoint["extra_payment_options"] = [{"network": "eip155:2366", "price_usd": "0.002"}]
        expected = catalog.expected_options(self.manifest, self.endpoint)
        self.assertEqual([option["amount"] for option in expected], ["1000000000000000", "2000"])
        catalog.check_quote(402, encode_challenge(expected), expected)
        with self.assertRaisesRegex(catalog.ManifestError, "option 1 network"):
            catalog.check_quote(402, encode_challenge(expected[::-1]), expected)
        with self.assertRaisesRegex(catalog.ManifestError, "expected 2 payment options"):
            catalog.check_quote(402, encode_challenge(expected[:1]), expected)

    def test_rejects_quote_drift(self):
        expected = catalog.expected_options(self.manifest, self.endpoint)
        for field in ("amount", "asset", "payTo", "network", "scheme"):
            with self.subTest(field=field):
                quote = deepcopy(expected)
                quote[0][field] = "changed"
                with self.assertRaisesRegex(catalog.ManifestError, f"option 1 {field}"):
                    catalog.check_quote(402, encode_challenge(quote), expected)
        with self.assertRaisesRegex(catalog.ManifestError, "malformed PAYMENT-REQUIRED"):
            catalog.check_quote(402, "???", expected)
        with self.assertRaisesRegex(catalog.ManifestError, "expected HTTP 402"):
            catalog.check_quote(200, encode_challenge(expected), expected)

    def test_rejects_unpayable_prices(self):
        self.manifest["network"] = "eip155:2366"
        for price, message in [("0", "positive uint256"), ("0.0000001", "exceeds 6"), ("9" * 78, "positive uint256")]:
            with self.subTest(price=price), self.assertRaisesRegex(catalog.ManifestError, message):
                self.endpoint["price_usd"] = price
                catalog.expected_options(self.manifest, self.endpoint)

    def test_route_coverage_rejects_unlisted_routes(self):
        _, routes, _ = catalog.load_manifest(SAMPLE, VALIDATOR)
        catalog.load_pricing(SAMPLE.with_name(".env.example"), routes)
        with self.assertRaisesRegex(catalog.ManifestError, r"extra in config .*?/v1/elevation"):
            catalog.load_pricing(SAMPLE.with_name(".env.example"), {("GET", "/v1/forecast")})
        with self.assertRaisesRegex(catalog.ManifestError, r"missing in config .*?/v1/reports"):
            catalog.load_pricing(SAMPLE.with_name(".env.example"), routes | {("GET", "/v1/reports")})

    def test_binary_probe_rejects_a_quote_for_an_undeclared_path(self):
        target = "/v1/reports/sample"
        routes = {("GET", "/v1/{section}/{id}")}
        expected = catalog.expected_options(self.manifest, self.endpoint)
        requests = []

        def respond(port, method, path):
            requests.append((method, path))
            self.assertEqual(port, 8402)
            if method == "OPTIONS":
                return 404, None
            return 402, encode_challenge(expected)

        with (
            patch.object(catalog, "load_manifest", return_value=({}, routes, [("GET", target, expected)])),
            patch.object(catalog, "load_pricing", return_value={}),
            patch.object(catalog, "running_service", return_value=nullcontext(8402)),
            patch.object(catalog, "request", side_effect=respond),
            self.assertRaisesRegex(catalog.ManifestError, r"undeclared path .*HTTP 404, got 402"),
        ):
            catalog.validate_service(SAMPLE, VALIDATOR, Path("unused"))
        self.assertEqual(requests[:-1], [("GET", target), ("OPTIONS", target)])
        method, path = requests[-1]
        self.assertEqual(method, "GET")
        self.assertTrue(path.startswith("/v1/"))
        self.assertGreater(path.count("/"), max(route.count("/") for _, route in routes))

    def test_binary_checks_undeclared_method_on_a_later_example_path(self):
        expected = catalog.expected_options(self.manifest, self.endpoint)
        probes = [
            ("GET", "/v1/forecast", expected),
            ("GET", "/v1/elevation?unit=metric", expected),
        ]
        routes = {(method, target.partition("?")[0]) for method, target, _ in probes}
        options_targets = []

        def respond(port, method, target):
            if method == "OPTIONS":
                options_targets.append(target)
                return (405 if target == "/v1/elevation?unit=metric" else 404), None
            if (method, target.partition("?")[0]) in routes:
                return 402, encode_challenge(expected)
            return 404, None

        with (
            patch.object(catalog, "load_manifest", return_value=(self.manifest, routes, probes)),
            patch.object(catalog, "load_pricing", return_value={}),
            patch.object(catalog, "running_service", return_value=nullcontext(8402)),
            patch.object(catalog, "request", side_effect=respond),
            self.assertRaisesRegex(catalog.ManifestError, r"OPTIONS /v1/elevation.*HTTP 404, got 405"),
        ):
            catalog.validate_service(SAMPLE, VALIDATOR, Path("unused"))
        self.assertEqual(options_targets, ["/v1/forecast", "/v1/elevation?unit=metric"])

    def test_binary_checks_unlisted_path_for_each_distinct_declared_method(self):
        expected = catalog.expected_options(self.manifest, self.endpoint)
        probes = [
            ("GET", "/v1/forecast", expected),
            ("GET", "/v1/elevation", expected),
            ("POST", "/v1/report", expected),
        ]
        routes = {(method, target) for method, target, _ in probes}
        unknown_requests = []

        def respond(port, method, path):
            if (method, path) in routes:
                return 402, encode_challenge(expected)
            if method == "OPTIONS":
                return 404, None
            unknown_requests.append((method, path))
            return (405 if method == "POST" else 404), None

        with (
            patch.object(catalog, "load_manifest", return_value=(self.manifest, routes, probes)),
            patch.object(catalog, "load_pricing", return_value={}),
            patch.object(catalog, "running_service", return_value=nullcontext(8402)),
            patch.object(catalog, "request", side_effect=respond),
            self.assertRaisesRegex(catalog.ManifestError, r"undeclared path POST .*HTTP 404, got 405"),
        ):
            catalog.validate_service(SAMPLE, VALIDATOR, Path("unused"))
        self.assertEqual([method for method, _ in unknown_requests], ["GET", "POST"])
        self.assertEqual(unknown_requests[0][1], unknown_requests[1][1])

    def test_deployed_cli_compares_the_public_quote_without_invoking_the_route(self):
        self.manifest.update(status="testnet", base_url="https://catalog.example:8443")
        self.endpoint.update(path="/v1/reports/{id}", method="POST", example_request={
            "path_params": {"id": "some report"}, "query": {"fields": "summary"},
        })
        self.manifest["endpoints"] = [self.endpoint]
        expected = catalog.expected_options(self.manifest, self.endpoint)
        quote = {
            "x402Version": 2, "method": "POST", "path": "/v1/reports/some%20report",
            "accepts": expected,
        }
        for status, payload, message in [
            (200, quote, ""),
            (200, {**quote, "accepts": [{**expected[0], "amount": "1"}]}, "payment option 1 amount"),
            (200, {**quote, "method": "GET"}, "does not identify the requested method and path"),
            (302, quote, "quote endpoint returned HTTP 302"),
        ]:
            with self.subTest(status=status, message=message), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                self.write_catalog(root)
                errors, output = StringIO(), StringIO()
                with (
                    patch.object(catalog, "ROOT", root),
                    patch.object(sys, "argv", ["catalog", "--deployed", self.manifest["name"]]),
                    patch.object(catalog, "HTTPSConnection") as connect,
                    redirect_stderr(errors),
                    redirect_stdout(output),
                ):
                    connection = connect.return_value
                    response = connection.getresponse.return_value
                    response.status = status
                    response.read.return_value = json.dumps(payload).encode()
                    self.assertEqual(catalog.main(), 1 if message else 0)
                connect.assert_called_once_with("catalog.example", 8443, timeout=5)
                connection.request.assert_called_once()
                connection.close.assert_called_once()
                method, target = connection.request.call_args.args
                self.assertEqual(method, "GET")
                self.assertEqual(urlsplit(target).path, "/.well-known/x402/quote")
                self.assertEqual(parse_qs(urlsplit(target).query), {"method": ["POST"], "path": [quote["path"]]})
                if message:
                    self.assertIn("POST /v1/reports/some%20report", errors.getvalue())
                    self.assertIn(message, errors.getvalue())
                else:
                    self.assertIn("deployed quote matches", output.getvalue())

    def test_deployed_cli_can_require_catalog_examples_in_public_discovery(self):
        self.manifest.update(status="testnet", base_url="https://catalog.example:8443")
        self.endpoint.update(method="POST", path="/v1/reports/{id}", example_request={
            "path_params": {"id": "some report"}, "query": {"fields": "summary"},
        })
        report = {"method": "POST", "path": "/v1/reports/some%20report"}
        elevation = {"method": "GET", "path": "/v1/elevation"}
        quotes = [
            {"x402Version": 2, **target, "accepts": catalog.expected_options(self.manifest, endpoint)}
            for target, endpoint in zip((report, elevation), self.manifest["endpoints"])
        ]
        for status, payload, message in (
            (200, {"routes": [elevation, report, {"method": "GET", "path": "/v1/other"}]}, ""),
            (200, {"routes": [elevation, {**report, "method": "GET"}]}, "missing routes in public discovery: POST /v1/reports/some%20report"),
            (200, {}, "missing routes in public discovery: GET /v1/elevation, POST /v1/reports/some%20report"),
            (200, {"routes": [None]}, "discovery route 1 must contain a string method and path"),
            (302, {}, "discovery endpoint returned HTTP 302"),
        ):
            with self.subTest(status=status, message=message), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                self.write_catalog(root)
                errors, output = StringIO(), StringIO()
                with (
                    patch.object(catalog, "ROOT", root),
                    patch.object(sys, "argv", ["catalog", "--deployed", self.manifest["name"], "--require-discovery"]),
                    patch.object(catalog, "HTTPSConnection") as connect,
                    redirect_stderr(errors),
                    redirect_stdout(output),
                ):
                    connection = connect.return_value
                    response = connection.getresponse.return_value
                    response.status = status
                    response.read.side_effect = [json.dumps(body).encode() for body in [payload, *quotes]]
                    self.assertEqual(catalog.main(), 1 if message else 0)
                requests = [call.args for call in connection.request.call_args_list]
                self.assertEqual(requests[0], ("GET", "/.well-known/x402"))
                if message:
                    self.assertIn(f"/.well-known/x402: {message}", errors.getvalue())
                    self.assertEqual(len(requests), 1)
                else:
                    self.assertIn("public discovery includes all 2 catalog route(s)", output.getvalue())
                    self.assertEqual(len(requests), 3)
                    for (method, target), route in zip(requests[1:], (report, elevation)):
                        self.assertEqual(method, "GET")
                        self.assertEqual(urlsplit(target).path, "/.well-known/x402/quote")
                        self.assertEqual(parse_qs(urlsplit(target).query), {key: [value] for key, value in route.items()})

    def test_require_discovery_uses_deployed_mode_only(self):
        errors = StringIO()
        with (
            patch.object(sys, "argv", ["catalog", "--service-bin", "unused", "--require-discovery"]),
            redirect_stderr(errors),
            self.assertRaises(SystemExit) as error,
        ):
            catalog.main()
        self.assertEqual(error.exception.code, 2)
        self.assertIn("--require-discovery requires --deployed", errors.getvalue())

    def test_deployed_check_does_not_probe_draft_services(self):
        with (
            patch.object(catalog, "HTTPSConnection") as connect,
            self.assertRaisesRegex(catalog.ManifestError, "require a testnet or live manifest"),
        ):
            catalog.validate_deployed_service(SAMPLE, VALIDATOR)
        connect.assert_not_called()

    def test_pricing_rejects_duplicate_pricing_assignments(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ".env.example"
            routes = {("GET", "/v1/forecast")}
            rules = [{"method": "GET", "path": "/v1/forecast", "price": "0.001"}]
            config = (
                "ROUTE_PRICES_REQUIRE_MATCH=true\n"
                f"ROUTE_PRICES_USD='{json.dumps(rules)}'\n"
                "OTHER=first\nOTHER=second\n"
            )
            path.write_text(config, encoding="utf-8")
            self.assertNotIn("OTHER", catalog.load_pricing(path, routes))
            for assignment, key, line in (
                ("\n  export ROUTE_PRICES_REQUIRE_MATCH=true", "ROUTE_PRICES_REQUIRE_MATCH", 6),
                ("PRICE_USD='0.002'\nPRICE_USD=0.003", "PRICE_USD", 6),
            ):
                with self.subTest(key=key):
                    path.write_text(config + assignment + "\n", encoding="utf-8")
                    with self.assertRaisesRegex(catalog.ManifestError, f"duplicate {key} assignment at line {line}"):
                        catalog.load_pricing(path, routes)

    def test_pricing_rejects_duplicate_method_and_path(self):
        for route in ("/v1/forecast", "/v1/reports/{id}"):
            with self.subTest(route=route), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / ".env.example"
                routes = {("GET", route), ("POST", route)}
                rules = [
                    {"method": method, "path": route, "price": "0.001"}
                    for method in ("GET", "POST")
                ]
                config = "ROUTE_PRICES_REQUIRE_MATCH=true\nROUTE_PRICES_USD="
                path.write_text(config + json.dumps(rules), encoding="utf-8")
                catalog.load_pricing(path, routes)
                path.write_text(config + json.dumps([*rules, rules[0]]), encoding="utf-8")
                with self.assertRaisesRegex(catalog.ManifestError, r"rule 3 duplicates GET /v1/"):
                    catalog.load_pricing(path, routes)

    def test_schema_rejects_numeric_prices_and_duplicate_yaml_keys(self):
        with tempfile.TemporaryDirectory() as directory:
            manifest_path = Path(directory) / "service.yaml"
            self.manifest["endpoints"][0]["price_usd"] = 0.001
            manifest_path.write_text(yaml.safe_dump(self.manifest))
            with self.assertRaisesRegex(catalog.ManifestError, r"endpoints\.0\.price_usd"):
                catalog.load_manifest(manifest_path, VALIDATOR)
            manifest_path.write_text("price_usd: '0.001'\nprice_usd: '0.002'\n")
            with self.assertRaisesRegex(catalog.ManifestError, "duplicate YAML key"):
                catalog.load_manifest(manifest_path, VALIDATOR)

    def test_expands_route_templates_with_example_query(self):
        endpoint = {"path": "/v1/reports/{id}", "example_request": {
            "path_params": {"id": "some report"}, "query": {"fields": ["a", "b"]},
        }}
        self.assertEqual(catalog.example_target(endpoint), "/v1/reports/some%20report?fields=a&fields=b")
        endpoint["example_request"]["path_params"] = {}
        with self.assertRaisesRegex(catalog.ManifestError, r"path_params\.id"):
            catalog.example_target(endpoint)


class ManifestEnvironmentTests(unittest.TestCase):
    def capture_launch(self, platform, host):
        pricing = {"PAY_TO": "catalog-recipient", "PRICE_USD": "0.001"}
        child = MagicMock()
        child.poll.return_value = None
        process = MagicMock()
        process.__enter__.return_value = child
        listener = MagicMock()
        listener.__enter__.return_value.getsockname.return_value = ("0.0.0.0", 43210)
        with (
            patch.object(catalog.sys, "platform", platform),
            patch.dict(os.environ, host, clear=True),
            patch.object(catalog.socket, "socket", return_value=listener),
            patch.object(catalog.subprocess, "Popen", return_value=process) as launch,
            patch.object(catalog, "request", return_value=(200, None)) as health,
        ):
            with catalog.running_service("unused-service-binary", pricing) as port:
                self.assertEqual(port, 43210)
                options = launch.call_args.kwargs
                # 空dotenv文件必须在子进程启动时已经存在，隔离父目录中的真实配置。
                directory = Path(options["cwd"])
                self.assertEqual((directory / ".env").read_bytes(), b"")
                health.assert_called_once_with(43210, "GET", "/healthz")
                env = dict(options["env"])
            child.terminate.assert_called_once_with()
            child.wait.assert_called_once_with(timeout=3)
            self.assertFalse(directory.exists())
        return env

    def test_windows_retains_exact_system_root_without_other_host_settings(self):
        root = "C:\\系统目录\\Windows"
        env = self.capture_launch("win32", {
            "SystemRoot": root,
            "PAY_TO": "host-recipient",
            "UPSTREAM_URL": "https://host.invalid",
            "SETTLEMENT_DATABASE_URL": "host-database-setting",
            "WEBHOOK_SECRET": "host-only-test-setting",
            "PATH": "host-path-setting",
        })
        self.assertEqual(env, {
            "PAY_TO": "catalog-recipient",
            "PRICE_USD": "0.001",
            "PORT": "43210",
            "UPSTREAM_URL": "http://127.0.0.1:0",
            "FACILITATOR_URL": "http://127.0.0.1:0",
            "RUST_LOG": "warn",
            "SystemRoot": root,
        })

    def test_non_windows_does_not_inherit_a_host_system_root_variable(self):
        env = self.capture_launch("linux", {"SystemRoot": "host-only-setting"})
        self.assertNotIn("SystemRoot", env)

    def test_missing_windows_system_root_is_not_invented(self):
        env = self.capture_launch("win32", {})
        self.assertNotIn("SystemRoot", env)

    def test_controlled_listener_and_loopback_settings_ignore_parent_overrides(self):
        env = self.capture_launch("linux", {
            "PORT": "8402",
            "UPSTREAM_URL": "https://parent.invalid",
            "FACILITATOR_URL": "https://parent.invalid",
            "RUST_LOG": "trace",
            "KITE_NETWORK": "parent-only-setting",
        })
        self.assertEqual(env["PORT"], "43210")
        self.assertEqual(env["UPSTREAM_URL"], "http://127.0.0.1:0")
        self.assertEqual(env["FACILITATOR_URL"], "http://127.0.0.1:0")
        self.assertEqual(env["RUST_LOG"], "warn")
        self.assertNotIn("KITE_NETWORK", env)


if __name__ == "__main__":
    unittest.main()
