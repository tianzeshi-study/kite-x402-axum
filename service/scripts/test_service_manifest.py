import base64
from contextlib import nullcontext, redirect_stderr, redirect_stdout
from copy import deepcopy
import hashlib
from io import StringIO
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from jsonschema import Draft202012Validator
import yaml

import kite_x402_manifest as catalog


SAMPLE = catalog.ROOT / "services/open-meteo-weather/service.yaml"
VALIDATOR = Draft202012Validator(json.loads((catalog.ROOT / "schema/service.schema.json").read_text()))
NETWORK_ALIASES = {"eip155:2366": "mainnet", "eip155:2368": "testnet"}
SCRIPT = Path(catalog.__file__).resolve()
# The C decoder can have a different depth limit than Python frames.
DEEP_JSON = "[" * 20_000 + "]" * 20_000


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

    def test_generate_env_rejects_equivalent_exact_price_paths(self):
        for first, alias in (
            ("/v1/forecast", "/v1//forecast/"),
            ("/v1/forecast", "/v1/%66orecast"),
            ("/v1/a%2Fb", "/v1/a%2fb"),
        ):
            with self.subTest(alias=alias), tempfile.TemporaryDirectory() as directory:
                self.endpoint["path"] = first
                self.manifest["endpoints"][1]["path"] = alias
                status, output, errors = self.run_generate_env(Path(directory))
                self.assertEqual(status, 1)
                self.assertEqual(output, "")
                self.assertIn(f"GET {alias} duplicates", errors)
                self.assertIn(first, errors)

    def test_generate_env_keeps_distinct_exact_prices(self):
        self.endpoint["path"] = "/v1/a/b"
        for method, path in (("POST", "/v1//a/b"), ("GET", "/v1/a%2Fb")):
            with self.subTest(method=method, path=path), tempfile.TemporaryDirectory() as directory:
                self.manifest["endpoints"][1].update(method=method, path=path)
                status, output, errors = self.run_generate_env(Path(directory))
                self.assertEqual(status, 0, errors)
                self.assertIn(path, output)

    def test_generate_env_rejects_overlapping_templates_even_with_distinct_examples(self):
        self.endpoint.update(path="/v1/users/{id}/posts", example_request={"path_params": {"id": "42"}})
        other = self.manifest["endpoints"][1]
        for path in ("/v1/users/{name}/posts", "/v1/users/me/{name}", "/v1/%75sers//me/{name}/"):
            with self.subTest(path=path), tempfile.TemporaryDirectory() as directory:
                other.update(path=path, example_request={"path_params": {"name": "recent"}})
                status, output, errors = self.run_generate_env(Path(directory))
                self.assertEqual(status, 1)
                self.assertEqual(output, "")
                self.assertIn(f"GET {path} overlaps", errors)
                self.assertIn(self.endpoint["path"], errors)

    def test_generate_env_allows_nonconflicting_routes(self):
        self.endpoint.update(path="/v1/users/{id}", example_request={"path_params": {"id": "42"}})
        other = self.manifest["endpoints"][1]
        for method, path in (
            ("GET", "/v1/users/me"), ("POST", "/v1/users/{name}"),
            ("GET", "/v1/teams/{name}"), ("GET", "/v1/users/{name}/posts"),
        ):
            with self.subTest(method=method, path=path), tempfile.TemporaryDirectory() as directory:
                params = {"name": "recent"} if "{name}" in path else {}
                other.update(method=method, path=path, example_request={"path_params": params})
                status, output, errors = self.run_generate_env(Path(directory))
                self.assertEqual(status, 0, errors)
                self.assertIn(path, output)

    def test_generate_env_rejects_literal_dot_segments_before_writing_config(self):
        for segment in (".", "..", "%2e", ".%2E", "%2e.", "%2E%2e"):
            with self.subTest(segment=segment), tempfile.TemporaryDirectory() as directory:
                self.endpoint["path"] = f"/v1/{segment}/forecast"
                status, output, errors = self.run_generate_env(Path(directory))
                self.assertEqual(status, 1)
                self.assertEqual(output, "")
                self.assertIn(f"GET {self.endpoint['path']}", errors)
                self.assertIn("dot segment", errors)

    def test_template_literals_distinguish_dot_segments_from_lookalikes(self):
        endpoint = {"path": "/v1/%2e%2E/{id}", "example_request": {"path_params": {"id": "42"}}}
        with self.assertRaisesRegex(catalog.ManifestError, "dot segment"):
            catalog.example_target(endpoint)
        endpoint["path"] = "/v1/v1.0/%2ereports/%252E/{id}"
        self.assertEqual(catalog.example_target(endpoint), "/v1/v1.0/%2ereports/%252E/42")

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

    def test_quote_header_rejects_duplicate_amount_even_if_last_matches(self):
        body = b'{"x402Version":2,"accepts":[{"amount":"9","amount":"1"}]}'
        header = base64.b64encode(body).decode()
        with self.assertRaisesRegex(catalog.ManifestError, "malformed PAYMENT-REQUIRED header"):
            catalog.check_quote(402, header, [{"amount": "1"}])

    def test_deployed_responses_reject_duplicate_fields_and_non_json_constants(self):
        origin = urlsplit("https://catalog.example")
        for endpoint, body in [
            ("quote", b'{"method":"POST","method":"GET"}'),
            ("discovery", b'{"routes":[],"routes":[{"method":"GET","path":"/weather"}]}'),
            ("quote", b'{"method":"GET","extra":NaN}'),
            ("discovery", b'{"routes":[],"extra":Infinity}'),
        ]:
            with self.subTest(endpoint=endpoint, body=body), patch.object(catalog, "HTTPSConnection") as connect:
                response = connect.return_value.getresponse.return_value
                response.status = 200
                response.read.return_value = body
                with self.assertRaisesRegex(catalog.ManifestError, f"{endpoint} endpoint returned invalid JSON"):
                    catalog.fetch_deployed_json(origin, "/", endpoint)

    def test_quote_header_rejects_non_json_constants_in_metadata(self):
        for token in (b"NaN", b"Infinity", b"-Infinity"):
            with self.subTest(token=token):
                body = b'{"x402Version":2,"accepts":[{"amount":"1","extra":{"rate":' + token + b'}}]}'
                with self.assertRaisesRegex(catalog.ManifestError, "malformed PAYMENT-REQUIRED header"):
                    catalog.check_quote(402, base64.b64encode(body).decode(), [{"amount": "1"}])

    def test_quote_header_allows_constant_names_as_strings(self):
        body = b'{"x402Version":2,"accepts":[{"amount":"1","extra":{"label":"NaN","rate":1.5}}]}'
        catalog.check_quote(402, base64.b64encode(body).decode(), [{"amount": "1"}])

    def test_rejects_deeply_nested_quote_header(self):
        header = base64.b64encode(DEEP_JSON.encode()).decode()
        with self.assertRaisesRegex(catalog.ManifestError, "malformed PAYMENT-REQUIRED header"):
            catalog.check_quote(402, header, [])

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

    def test_pricing_rejects_duplicate_json_fields(self):
        routes = {("GET", "/v1/forecast")}
        config = "ROUTE_PRICES_REQUIRE_MATCH=true\nROUTE_PRICES_USD="
        rule = '{"method":"GET","path":"/v1/forecast","price":"0.001",'
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ".env.example"
            # A rule and its nested option each have their own price.
            option = '"extra_payment_options":[{"network":"mainnet","price":"0.1"}]'
            path.write_text(config + "'[" + rule + option + "}]'\n", encoding="utf-8")
            catalog.load_pricing(path, routes)
            for fields, key in (
                ('"price":"0.002"', "price"),
                (r'"m\u0065thod":"GET"', "method"),
                ('"extra_payment_options":[{"network":"mainnet","network":"testnet","price":"0.1"}]', "network"),
            ):
                with self.subTest(key=key):
                    path.write_text(config + "'[" + rule + fields + "}]'\n", encoding="utf-8")
                    with self.assertRaisesRegex(catalog.ManifestError, f"ROUTE_PRICES_USD.*duplicate.*{key}"):
                        catalog.load_pricing(path, routes)

    def test_pricing_rejects_malformed_dotenv_lines(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ".env.example"
            routes = {("GET", "/v1/forecast")}
            config = (
                "# Pricing example\n"
                "ROUTE_PRICES_REQUIRE_MATCH=true\n"
                "ROUTE_PRICES_USD='[{\"method\": \"GET\", \"path\": \"/v1/forecast\", \"price\": \"0.001\"}]'\n"
                "UNRELATED='valid\nmultiline value'\n"
            )
            path.write_text(config, encoding="utf-8")
            self.assertNotIn("UNRELATED", catalog.load_pricing(path, routes))
            for assignment in ("PRICE_USD='typo", "UNRELATED='typo"):
                with self.subTest(assignment=assignment):
                    path.write_text(config + f"\n  {assignment}\n", encoding="utf-8")
                    with self.assertRaisesRegex(
                        catalog.ManifestError, r"^invalid dotenv syntax at line 7 in \.env\.example$"
                    ):
                        catalog.load_pricing(path, routes)

    def test_pricing_identifies_invalid_json_and_rule_fields(self):
        routes = {("GET", "/v1/forecast")}
        valid_rule = '{"method":"GET","path":"/v1/forecast","price":"0.001"}'
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ".env.example"
            for value, message in (
                ("[invalid-token]", "ROUTE_PRICES_USD contains invalid JSON at line 1, column 2"),
                (DEEP_JSON, "ROUTE_PRICES_USD JSON is nested too deeply"),
                ("{}", "ROUTE_PRICES_USD must be a JSON array"),
                # Python's `json` accepts these three; JSON and `serde_json` do
                # not, so a file that reached the service would stop it at
                # startup with the same value the loader called valid.
                (
                    '[{"method":"GET","path":"/v1/forecast","price":NaN}]',
                    "ROUTE_PRICES_USD contains the non-JSON constant NaN",
                ),
                (
                    '[{"method":"GET","path":"/v1/forecast","price":Infinity}]',
                    "ROUTE_PRICES_USD contains the non-JSON constant Infinity",
                ),
                (
                    '[{"method":"GET","path":"/v1/forecast","price":-Infinity}]',
                    "ROUTE_PRICES_USD contains the non-JSON constant -Infinity",
                ),
                (f"[{valid_rule}, null]", "ROUTE_PRICES_USD rule 2 must be an object"),
                (f'[{valid_rule}, {{"method":"POST"}}]', "ROUTE_PRICES_USD rule 2 needs a string path"),
                ('[{"method":1,"path":"/v1/forecast"}]', "ROUTE_PRICES_USD rule 1 needs a string method"),
                # The service's `Rule` is `deny_unknown_fields` with a required
                # string `price`; the loader has to refuse the same files or it
                # reports a pricing file the service cannot start from.
                (
                    '[{"method":"GET","path":"/v1/forecast"}]',
                    "ROUTE_PRICES_USD rule 1 needs a string price",
                ),
                (
                    '[{"method":"GET","path":"/v1/forecast","price":0.001}]',
                    "ROUTE_PRICES_USD rule 1 needs a string price",
                ),
                (
                    '[{"method":"GET","path":"/v1/forecast","price":"0.001","descrption":"typo"}]',
                    "ROUTE_PRICES_USD rule 1 has fields the service refuses: descrption",
                ),
                (
                    '[{"method":"GET","path":"/v1/forecast","price":"0.001","description":1}]',
                    "ROUTE_PRICES_USD rule 1 needs a string description when present",
                ),
                (
                    '[{"method":"GET","path":"/v1/forecast","price":"0.001","extra_payment_options":{}}]',
                    "ROUTE_PRICES_USD rule 1 extra_payment_options must be a JSON array",
                ),
                (
                    '[{"method":"GET","path":"/v1/forecast","price":"0.001","extra_payment_options":[{"network":"eip155:2366"}]}]',
                    "ROUTE_PRICES_USD rule 1 extra_payment_options 1 needs a string price",
                ),
                (
                    '[{"method":"GET","path":"/v1/forecast","price":"0.001","extra_payment_options":[{"network":"eip155:2366","price":"0.1","price2":"x"}]}]',
                    "ROUTE_PRICES_USD rule 1 extra_payment_options 1 has fields the service refuses: price2",
                ),
            ):
                with self.subTest(message=message):
                    path.write_text(
                        f"ROUTE_PRICES_REQUIRE_MATCH=true\nROUTE_PRICES_USD='{value}'\n",
                        encoding="utf-8",
                    )
                    with self.assertRaises(catalog.ManifestError) as error:
                        catalog.load_pricing(path, routes)
                    self.assertEqual(str(error.exception), message)

    def test_pricing_checks_the_address_a_file_names_it_settles_to(self):
        # `require_pay_to` trims, refuses a blank value, and otherwise requires
        # `0x` plus exactly 40 hex digits — the assistant here has to refuse the
        # same text rather than blessing a wallet the service will not boot with.
        routes = {("GET", "/v1/forecast")}
        rule = '{"method":"GET","path":"/v1/forecast","price":"0.001"}'
        address = "0xC0FFEE0000000000000000000000000000C0FFEE"
        assert len(address) == 42, "the fixture should be a real address shape"

        def config(pay_to):
            lines = ["KITE_NETWORK=mainnet", "ROUTE_PRICES_REQUIRE_MATCH=true", f"ROUTE_PRICES_USD='[{rule}]'"]
            if pay_to is not None:
                lines.insert(0, f"PAY_TO={pay_to}")
            return "\n".join(lines) + "\n"

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ".env.example"
            for pay_to, message in (
                (None, None),
                (address, None),
                (f'"{address}"', None),
                (f'"  {address}  "', None),
                ("0x" + "a" * 39, "shape"),
                ("0x" + "a" * 41, "shape"),
                ("0X" + "a" * 40, "shape"),
                ("a" * 40, "shape"),
                ("0x" + "g" * 40, "shape"),
                ("", "required"),
            ):
                with self.subTest(pay_to=pay_to):
                    path.write_text(config(pay_to), encoding="utf-8")
                    if message is None:
                        self.assertIn("ROUTE_PRICES_USD", catalog.load_pricing(path, routes))
                        continue
                    with self.assertRaises(catalog.ManifestError) as error:
                        catalog.load_pricing(path, routes)
                    expected = (
                        "PAY_TO is required (the wallet that receives payment)"
                        if message == "required"
                        else f"PAY_TO {pay_to!r} must be a 0x-prefixed 40-character hex address"
                    )
                    self.assertEqual(str(error.exception), expected)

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

    def test_pricing_checks_the_route_the_service_routes_on(self):
        # `route_prices::parse` judges two fields before anything else: the
        # method has to be an uppercase token (the router only ever sees
        # canonical uppercase methods, so a lowercase rule matches nothing and
        # would fall back to the default price), and the path has to be a
        # concrete `/v1/` path with complete escapes and no `*` or dot segment.
        # Each of those is a startup failure the type check cannot see.
        accepted = (("GET", "/v1/forecast", None),)
        rejected = (
            ("get", "/v1/forecast", "uppercase"),
            ("Get", "/v1/forecast", "uppercase"),
            ("*", "/v1/forecast", "concrete method"),
            ("", "/v1/forecast", "method token"),
            ("G ET", "/v1/forecast", "method token"),
            ("GET/", "/v1/forecast", "method token"),
            ("GET", "/v2/forecast", "concrete path under /v1/"),
            ("GET", "/v1/", "concrete path under /v1/"),
            ("GET", "/v1/a*b", "concrete path under /v1/"),
            ("GET", "/v1/a?b=1", "concrete path under /v1/"),
            ("GET", "/v1/a#b", "concrete path under /v1/"),
            ("GET", "/v1/a%2", "concrete path under /v1/"),
            ("GET", "/v1/./x", "concrete path under /v1/"),
            ("GET", "/v1/../x", "concrete path under /v1/"),
            ("GET", "/v1/%2e/x", "concrete path under /v1/"),
            ("GET", "/v1/reports/{1id}", "placeholder"),
            ("GET", "/v1/reports/{i d}", "placeholder"),
            ("GET", "/v1/reports/{id", "concrete path under /v1/"),
        )
        for method, route, message in accepted + rejected:
            with self.subTest(method=method, route=route), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / ".env.example"
                rules = [{"method": method, "path": route, "price": "0.001"}]
                path.write_text(
                    "ROUTE_PRICES_REQUIRE_MATCH=true\nROUTE_PRICES_USD=" + json.dumps(rules),
                    encoding="utf-8",
                )
                routes = {(method, route)}
                if message is None:
                    self.assertIn("ROUTE_PRICES_USD", catalog.load_pricing(path, routes))
                    continue
                with self.assertRaisesRegex(catalog.ManifestError, message):
                    catalog.load_pricing(path, routes)

    def test_pricing_refuses_a_rule_option_that_repeats_another(self):
        # `validate_payment_options` compares a rule's own price with the options
        # it lists as token units, so `1.0`, `1.00`, `$1` and `" 1 "` are the same
        # option and the service refuses to boot on the repeat. The check that
        # blessed the file has to reach the same verdict, not "pass, it will not
        # start".
        routes = {("GET", "/v1/forecast")}

        def config(price, options, network="mainnet"):
            rule = {
                "method": "GET",
                "path": "/v1/forecast",
                "price": price,
                "extra_payment_options": options,
            }
            return (
                f"KITE_NETWORK={network}\n"
                "ROUTE_PRICES_REQUIRE_MATCH=true\n"
                f"ROUTE_PRICES_USD={json.dumps([rule])}\n"
            )

        def option(network, price):
            return {"network": network, "price": price}

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ".env.example"
            for network, price, options, message in (
                # A second price on the same network is what the list is for, and
                # the price below carries a different asset, so neither repeats.
                ("mainnet", "0.001", [option("mainnet", "0.002"), option("testnet", "0.001")], None),
                ("mainnet", "0.001", [option("testnet", "0.001")], None),
                ("mainnet", "0.001", [option("mainnet", "0.001")], "extra_payment_options 1 duplicates the rule's own price"),
                ("mainnet", "0.001", [option("mainnet", " $0.001 ")], "extra_payment_options 1 duplicates the rule's own price"),
                ("mainnet", "2", [option("mainnet", "1.0"), option("mainnet", "$1.00")], "extra_payment_options 2 duplicates extra_payment_options 1"),
                ("testnet", "0.5", [option("testnet", "0.5")], "extra_payment_options 1 duplicates the rule's own price"),
            ):
                with self.subTest(network=network, price=price, options=options):
                    path.write_text(config(price, options, network), encoding="utf-8")
                    if message is None:
                        self.assertIn("ROUTE_PRICES_USD", catalog.load_pricing(path, routes))
                        continue
                    with self.assertRaises(catalog.ManifestError) as error:
                        catalog.load_pricing(path, routes)
                    self.assertEqual(str(error.exception), f"ROUTE_PRICES_USD rule 1 {message}")

    def test_pricing_reads_the_default_payment_options(self):
        # `EXTRA_PAYMENT_OPTIONS` is not JSON: the service splits it on commas and
        # reads each entry as `<network>:<price>`, then compares the option built
        # from `KITE_NETWORK` and `PRICE_USD` with every entry. A rule that lists
        # no options of its own inherits that list and is compared with it too, so
        # a value the service refuses has to be refused by the check that blessed
        # the file. Neither side is read from a manifest here: the key is written
        # by hand, which is exactly how it reaches the service.
        routes = {("GET", "/v1/forecast")}

        def config(spec, price="0.001", options=None):
            rule = {"method": "GET", "path": "/v1/forecast", "price": price}
            if options is not None:
                rule["extra_payment_options"] = options
            return (
                f"EXTRA_PAYMENT_OPTIONS={spec}\n"
                "ROUTE_PRICES_REQUIRE_MATCH=true\n"
                f"ROUTE_PRICES_USD={json.dumps([rule])}\n"
            )

        def option(network, price):
            return {"network": network, "price": price}

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ".env.example"
            for spec, price, options, message in (
                # A second price on the other network, and one on the same network
                # below the default price, are the cases the key exists for.
                ("testnet:0.5,mainnet:0.002", "0.001", None, None),
                ("testnet : 0.5", "0.001", None, None),
                # A blank network names the default one, as `kite_chain_by_name`
                # reads it; the empty entries around it are dropped first, so the
                # entry numbering the service reports starts at the first one left.
                (", :0.5 ,", "0.001", None, None),
                # An optionless rule is compared with the inherited list.
                ("mainnet:0.002", "0.002", None, "ROUTE_PRICES_USD rule 1 has the price of EXTRA_PAYMENT_OPTIONS entry 1, which the rule inherits"),
                # A rule that lists its own options replaces the list, so the same
                # price is not a repeat there and the service accepts the file.
                ("mainnet:0.002", "0.002", [option("testnet", "0.5")], None),
                ("mainnet", "0.001", None, "EXTRA_PAYMENT_OPTIONS entry 1 'mainnet' must be <network>:<price>"),
                ("kite:0.5", "0.001", None, "EXTRA_PAYMENT_OPTIONS entry 1 names network 'kite', which is neither mainnet nor testnet"),
                ("testnet:0.5,,mainnet", "0.001", None, "EXTRA_PAYMENT_OPTIONS entry 2 'mainnet' must be <network>:<price>"),
                ("mainnet:0.002,mainnet:0.002", "0.001", None, "EXTRA_PAYMENT_OPTIONS entry 2 duplicates EXTRA_PAYMENT_OPTIONS entry 1"),
                ("testnet:1,mainnet:$0.001", "0.001", None, "EXTRA_PAYMENT_OPTIONS entry 2 duplicates PRICE_USD"),
            ):
                with self.subTest(spec=spec, price=price, options=options):
                    path.write_text(config(spec, price, options), encoding="utf-8")
                    if message is None:
                        self.assertIn("ROUTE_PRICES_USD", catalog.load_pricing(path, routes))
                        continue
                    with self.assertRaises(catalog.ManifestError) as error:
                        catalog.load_pricing(path, routes)
                    self.assertEqual(str(error.exception), message)
            # The key the generator writes is absent rather than empty, and an
            # empty value builds no option, so the file reads as it always did.
            path.write_text(
                "EXTRA_PAYMENT_OPTIONS=\n"
                "ROUTE_PRICES_REQUIRE_MATCH=true\n"
                f"ROUTE_PRICES_USD={json.dumps([{'method': 'GET', 'path': '/v1/forecast', 'price': '0.001'}])}\n",
                encoding="utf-8",
            )
            self.assertIn("ROUTE_PRICES_USD", catalog.load_pricing(path, routes))

    def test_pricing_reads_the_default_network_and_price(self):
        # `PaymentSettings::from_env` resolves `KITE_NETWORK` with
        # `kite_chain_by_name` before anything else, and `check` runs
        # `parse_price` over `PRICE_USD`. Neither is a comparison, so neither was
        # reachable from the duplicate checks: a file naming `devnet` or `0`
        # passed the whole check and stopped the service at startup.
        rules = [{"method": "GET", "path": "/v1/forecast", "price": "0.001"}]
        routes = {("GET", "/v1/forecast")}

        def config(network=None, price=None):
            lines = ["ROUTE_PRICES_REQUIRE_MATCH=true", f"ROUTE_PRICES_USD={json.dumps(rules)}"]
            if network is not None:
                lines.insert(0, f"KITE_NETWORK={network}")
            if price is not None:
                lines.insert(0, f"PRICE_USD={price}")
            return "\n".join(lines) + "\n"

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ".env.example"
            for network, price, message in (
                # Both defaults are what the service would use, and a blank
                # network is mainnet the way `kite_chain_by_name` reads it.
                (None, None, None),
                ("mainnet", "$0.001", None),
                ("", "0.002", None),
                ("testnet", "0.5", None),
                # Neither of these boots: the first has no chain, the second a
                # price `parse_price` refuses for four different reasons.
                ("devnet", None, "KITE_NETWORK 'devnet' is neither mainnet nor testnet"),
                ("mainnet", "", "PRICE_USD '' is not a plain decimal"),
                ("mainnet", "1e-3", "PRICE_USD '1e-3' is not a plain decimal"),
                ("mainnet", "0", "PRICE_USD '0' is zero"),
                ("mainnet", "0.0000001", "PRICE_USD '0.0000001' carries 7 fractional digits, more than the 6 this chain's asset carries"),
                ("mainnet", "1" + "0" * 78, "PRICE_USD '1000000000000000000000000000000000000000000000000000000000000000000000000000000' is above the 256-bit ceiling"),
            ):
                with self.subTest(network=network, price=price):
                    path.write_text(config(network, price), encoding="utf-8")
                    if message is None:
                        self.assertIn("ROUTE_PRICES_USD", catalog.load_pricing(path, routes))
                        continue
                    with self.assertRaises(catalog.ManifestError) as error:
                        catalog.load_pricing(path, routes)
                    self.assertEqual(str(error.exception), message)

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
        # An empty value would be dropped by the service's path canonicalization
        # (`/v1/reports/` becomes `/v1/reports`), so the probe would ask about
        # another route and fail as a quote mismatch instead of a manifest typo.
        for unusable in ("", ".", "..", "a/b", "a\\b"):
            with self.subTest(value=unusable):
                endpoint["example_request"]["path_params"] = {"id": unusable}
                with self.assertRaisesRegex(catalog.ManifestError, r"path_params\.id"):
                    catalog.example_target(endpoint)


class GenerateEnvSubprocessTests(unittest.TestCase):
    """Run the unchanged generator in child processes against throwaway catalogs."""

    def setUp(self):
        self.manifest = yaml.safe_load(SAMPLE.read_text(encoding="utf-8"))
        self.name = self.manifest["name"]
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def build_catalog(self, root, manifest):
        service = root / "services" / manifest["name"]
        service.mkdir(parents=True)
        (service / "service.yaml").write_text(yaml.safe_dump(manifest, allow_unicode=True), encoding="utf-8")
        schema = root / "schema"
        schema.mkdir()
        (schema / "service.schema.json").write_text(json.dumps(VALIDATOR.schema), encoding="utf-8")
        script = root / "service" / "scripts" / SCRIPT.name
        script.parent.mkdir(parents=True)
        shutil.copyfile(SCRIPT, script)
        self.assertEqual(script.read_bytes(), SCRIPT.read_bytes())
        return script

    def run_cli(self, root, *arguments, cwd=None):
        completed = subprocess.run(
            [sys.executable, str(root / "service" / "scripts" / SCRIPT.name), *arguments],
            cwd=str(root if cwd is None else cwd),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=120,
        )
        return completed.returncode, completed.stdout, completed.stderr

    def expected_configuration(self, manifest):
        rules = [
            {
                "method": endpoint["method"],
                "path": endpoint["path"],
                "price": endpoint["price_usd"],
                "extra_payment_options": [
                    {"network": NETWORK_ALIASES[option["network"]], "price": option["price_usd"]}
                    for option in endpoint.get("extra_payment_options", [])
                ],
            }
            for endpoint in manifest["endpoints"]
        ]
        encoded = json.dumps(rules, separators=(",", ":")).replace("'", r"\u0027")
        return (
            f"PAY_TO={manifest['pay_to']}\n"
            f"KITE_NETWORK={NETWORK_ALIASES[manifest['network']]}\n"
            "ROUTE_PRICES_REQUIRE_MATCH=true\n"
            f"ROUTE_PRICES_USD='{encoded}'\n"
        ).encode()

    def tree_state(self, root):
        directories, files = [], {}
        for path in sorted(root.rglob("*")):
            relative = path.relative_to(root).as_posix()
            if path.is_dir():
                directories.append(relative)
            else:
                files[relative] = hashlib.sha256(path.read_bytes()).hexdigest()
        return directories, files

    def assert_configuration(self, output, manifest):
        # print() writes the platform newline; compare the logical bytes.
        self.assertEqual(output.replace(b"\r\n", b"\n"), self.expected_configuration(manifest))

    def assert_untouched(self, root, before):
        self.assertEqual(self.tree_state(root), before)

    def contract_manifest(self):
        manifest = deepcopy(self.manifest)
        manifest["endpoints"] = [
            {
                "method": "POST",
                "path": "/v1/team's-reports/{id}",
                "summary": "Fetch a stored team report by its opaque identifier.",
                "price_usd": "0.001",
                "extra_payment_options": [
                    {"network": "eip155:2366", "price_usd": "0.002"},
                    {"network": "eip155:2368", "price_usd": "0.004"},
                ],
                "example_request": {"path_params": {"id": "sample report"}, "query": {"format": "short"}},
            },
            {
                "method": "GET",
                "path": "/v1/elevation",
                "summary": "Terrain elevation in metres for a coordinate.",
                "price_usd": "0.002",
                "example_request": {"query": {"latitude": 52.52, "longitude": 13.41}},
            },
        ]
        return manifest

    def test_generate_env_prints_the_configuration_and_exits_zero(self):
        manifest = self.contract_manifest()
        root = self.root / "catalog"
        root.mkdir()
        self.build_catalog(root, manifest)
        before = self.tree_state(root)

        status, output, errors = self.run_cli(root, "--generate-env", self.name)

        self.assertEqual(status, 0)
        self.assertEqual(errors, b"")
        self.assert_configuration(output, manifest)
        self.assert_untouched(root, before)

        config = self.root / "payment.env"
        config.write_bytes(output)
        routes = {(endpoint["method"], endpoint["path"]) for endpoint in manifest["endpoints"]}
        pricing = catalog.load_pricing(config, routes)
        self.assertEqual(
            [(rule["method"], rule["path"]) for rule in json.loads(pricing["ROUTE_PRICES_USD"])],
            [("POST", "/v1/team's-reports/{id}"), ("GET", "/v1/elevation")],
        )
        self.assertEqual(pricing["PAY_TO"], manifest["pay_to"])

    def test_generate_env_maps_both_kite_network_aliases(self):
        for network, alias in NETWORK_ALIASES.items():
            with self.subTest(network=network):
                manifest = deepcopy(self.manifest)
                manifest["network"] = network
                root = self.root / alias
                root.mkdir()
                self.build_catalog(root, manifest)

                status, output, errors = self.run_cli(root, "--generate-env", self.name)

                self.assertEqual(status, 0)
                self.assertEqual(errors, b"")
                self.assert_configuration(output, manifest)

    def test_generate_env_reads_the_catalog_beside_the_script_not_the_working_directory(self):
        manifest = self.contract_manifest()
        root = self.root / "catalog"
        root.mkdir()
        self.build_catalog(root, manifest)
        decoy = self.root / "working-directory"
        decoy.mkdir()
        decoy_manifest = deepcopy(manifest)
        decoy_manifest["pay_to"] = "0x" + "2" * 40
        decoy_manifest["endpoints"][0]["price_usd"] = "7"
        self.build_catalog(decoy, decoy_manifest)
        before = self.tree_state(decoy)

        status, output, errors = self.run_cli(root, "--generate-env", self.name, cwd=decoy)

        self.assertEqual(status, 0)
        self.assertEqual(errors, b"")
        self.assert_configuration(output, manifest)
        self.assertNotIn(decoy_manifest["pay_to"].encode(), output)
        self.assert_untouched(decoy, before)

    def test_generate_env_supports_unicode_catalog_paths(self):
        manifest = self.contract_manifest()
        manifest["display_name"] = "Open-Meteo 天气（测试）"
        manifest["endpoints"][0]["summary"] = "读取已保存的团队报告，包含中文说明。"
        root = self.root / "目录 with space-测试-café"
        root.mkdir()
        self.build_catalog(root, manifest)
        before = self.tree_state(root)

        status, output, errors = self.run_cli(root, "--generate-env", self.name, cwd=self.root)

        self.assertEqual(status, 0)
        self.assertEqual(errors, b"")
        self.assert_configuration(output, manifest)
        self.assert_untouched(root, before)

    def test_generate_env_emits_no_configuration_for_missing_or_invalid_input(self):
        def delete_manifest(root, manifest):
            (root / "services" / manifest["name"] / "service.yaml").unlink()

        def zero_price(root, manifest):
            manifest["endpoints"][1]["price_usd"] = "0"
            path = root / "services" / manifest["name"] / "service.yaml"
            path.write_text(yaml.safe_dump(manifest), encoding="utf-8")

        def duplicate_key(root, manifest):
            path = root / "services" / manifest["name"] / "service.yaml"
            path.write_text(f"name: {manifest['name']}\nname: {manifest['name']}\n", encoding="utf-8")

        def rename_directory(root, manifest):
            (root / "services" / manifest["name"]).rename(root / "services" / "renamed-service")

        missing = f"services{os.sep}{self.name}{os.sep}service.yaml: ".encode()
        for label, damage, service, expected_error in (
            ("missing manifest file", delete_manifest, self.name, missing),
            ("unpayable price", zero_price, self.name, b"outside the positive uint256 range"),
            ("duplicate YAML key", duplicate_key, self.name, b"duplicate YAML key"),
            ("directory name mismatch", rename_directory, "renamed-service", b"name must match the directory name"),
        ):
            with self.subTest(label):
                manifest = self.contract_manifest()
                root = self.root / label.replace(" ", "-")
                root.mkdir()
                self.build_catalog(root, manifest)
                damage(root, manifest)
                before = self.tree_state(root)

                status, output, errors = self.run_cli(root, "--generate-env", service)

                self.assertEqual(status, 1)
                self.assertEqual(output, b"")
                self.assertIn(expected_error, errors)
                self.assert_untouched(root, before)

    def test_generate_env_validates_help_and_mode_selection(self):
        root = self.root / "catalog"
        root.mkdir()
        self.build_catalog(root, self.manifest)
        before = self.tree_state(root)

        status, output, errors = self.run_cli(root, "--help")

        self.assertEqual(status, 0)
        self.assertEqual(errors, b"")
        self.assertIn(b"usage: ", output)
        self.assertIn(b"--generate-env SERVICE", output)
        self.assertIn(b"print payment dotenv settings", output)
        for arguments, expected_error in (
            ((), b"one of the arguments --service-bin --deployed --generate-env is required"),
            (("--generate-env",), b"expected one argument"),
            (("--generate-env", self.name, "--deployed", self.name), b"not allowed with argument"),
            (("--generate-env", self.name, "--require-discovery"), b"--require-discovery requires --deployed"),
            (("--generate-env", "../escape"), b"--generate-env requires a catalog service name"),
            (("--generate-env", "Open-Meteo"), b"--generate-env requires a catalog service name"),
            (("--generate-env", "a"), b"--generate-env requires a catalog service name"),
        ):
            with self.subTest(arguments=arguments):
                status, output, errors = self.run_cli(root, *arguments)
                self.assertEqual(status, 2)
                self.assertEqual(output, b"")
                self.assertIn(expected_error, errors)
        self.assert_untouched(root, before)

    def test_generate_env_leaves_every_input_byte_unchanged(self):
        manifest = self.contract_manifest()
        root = self.root / "catalog"
        root.mkdir()
        script = self.build_catalog(root, manifest)
        before = self.tree_state(root)

        for arguments in (
            ("--generate-env", self.name),
            ("--generate-env", self.name),
            ("--generate-env", "renamed-service"),
            ("--help",),
        ):
            with self.subTest(arguments=arguments):
                self.run_cli(root, *arguments)
                self.assert_untouched(root, before)

        self.assertEqual(script.read_bytes(), SCRIPT.read_bytes())


if __name__ == "__main__":
    unittest.main()
