#!/usr/bin/env python3
"""Check catalog quotes and discovery, or generate Axum payment configuration."""

import argparse
import base64
from contextlib import contextmanager
from http.client import HTTPConnection, HTTPException, HTTPSConnection
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time
from urllib.parse import quote, urlencode, urlsplit

from dotenv.parser import parse_stream
from jsonschema import Draft202012Validator
import yaml


ROOT = Path(__file__).resolve().parents[2]
# Keep expected chain data independent of the binary being checked.
ASSETS = {
    "eip155:2366": ("0x7ab6f3ed87c42ef0adb67ed95090f8bf5240149e", 6),
    "eip155:2368": ("0x38129cf4ce5e183eff248f42a7d345bb1b47621a", 18),
}
NETWORK_NAMES = {"eip155:2366": "mainnet", "eip155:2368": "testnet"}
PRICING_ENV = {
    "PAY_TO", "KITE_NETWORK", "PRICE_USD", "EXTRA_PAYMENT_OPTIONS",
    "ROUTE_PRICES_USD", "ROUTE_PRICES_REQUIRE_MATCH",
}
PLACEHOLDER = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
# The fields of the service's `route_prices::Rule` and `ExtraOption`, both of
# which are `#[serde(deny_unknown_fields)]`.
RULE_FIELDS = {"method", "path", "price", "description", "mime_type", "extra_payment_options"}
OPTION_FIELDS = {"network", "price"}

QUOTE_PATH = "/.well-known/x402/quote"
DISCOVERY_PATH = "/.well-known/x402"
MAX_RESPONSE_BYTES = 256 * 1024


class ManifestError(ValueError):
    """The manifest, pricing configuration, or service response is invalid."""


def _reject_json_constant(field):
    """`parse_constant` for `json.loads` that names the field, not just the token."""

    def reject(token):
        raise ManifestError(f"{field} contains the non-JSON constant {token}")

    return reject


class ManifestLoader(yaml.SafeLoader):
    """Reject repeated YAML keys instead of silently using the last value."""

    def construct_mapping(self, node, deep=False):
        mapping = super().construct_mapping(node, deep=deep)
        if len(mapping) != len(node.value):
            raise ManifestError(f"duplicate YAML key at line {node.start_mark.line + 1}")
        return mapping


def expected_options(manifest, endpoint):
    options = [{"network": manifest["network"], "price_usd": endpoint["price_usd"]}]
    options.extend(endpoint.get("extra_payment_options", []))
    expected = []
    for option in options:
        network = option["network"]
        asset, decimals = ASSETS[network]
        price = option["price_usd"]
        whole, _, fraction = price.partition(".")
        if len(fraction) > decimals:
            raise ManifestError(f"{price} exceeds {decimals} decimal places on {network}")
        amount = (whole + fraction.ljust(decimals, "0")).lstrip("0") or "0"
        if amount == "0" or len(amount) > 78 or int(amount) >= 2 ** 256:
            raise ManifestError(f"price {price} is outside the positive uint256 range on {network}")
        requirements = {
            "scheme": "exact", "network": network, "asset": asset,
            "payTo": manifest["pay_to"].lower(), "amount": amount,
        }
        if requirements in expected:
            raise ManifestError(f"duplicate payment option on {network} for {price}")
        expected.append(requirements)
    return expected


def example_target(endpoint):
    example = endpoint["example_request"]
    path = endpoint["path"]
    params = example.get("path_params", {})
    names = set()
    segments = []
    for segment in path.split("/"):
        placeholder = PLACEHOLDER.fullmatch(segment)
        if placeholder:
            name = placeholder[1]
            names.add(name)
            value = params.get(name)
            # An empty value is not usable: the price lookup canonicalizes the
            # request path by dropping empty segments, so `/v1/reports/` would
            # be priced as `/v1/reports` — a different route — and the probe
            # would report a quote mismatch that points at the wrong cause.
            if not value or value in {".", ".."} or "/" in value or "\\" in value:
                raise ManifestError(f"{path} needs a usable example_request.path_params.{name}")
            segment = quote(value, safe="")
        elif "{" in segment or "}" in segment:
            raise ManifestError(f"invalid placeholder segment {segment!r} in {path}")
        # Match the service's is_paid_path check without recursively decoding.
        elif segment.replace("%2e", ".").replace("%2E", ".") in {".", ".."}:
            raise ManifestError(f"invalid dot segment {segment!r}")
        segments.append(segment)
    if params.keys() != names:
        raise ManifestError(f"example_request.path_params must match the placeholders in {path}")
    query = urlencode(example.get("query", {}), doseq=True)
    return "/".join(segments) + (f"?{query}" if query else "")


def load_manifest(path, validator):
    manifest = yaml.load(path.read_text(encoding="utf-8"), Loader=ManifestLoader)
    error = next(validator.iter_errors(manifest), None)
    if error:
        field = ".".join(map(str, error.absolute_path)) or "manifest"
        raise ManifestError(f"{field}: {error.message}")
    if manifest["name"] != path.parent.name:
        raise ManifestError("name must match the directory name")

    keys = {(endpoint["method"], endpoint["path"]) for endpoint in manifest["endpoints"]}
    if len(keys) != len(manifest["endpoints"]):
        raise ManifestError("duplicate method and path in manifest endpoints")
    probes = []
    for endpoint in manifest["endpoints"]:
        method, path = endpoint["method"], endpoint["path"]
        try:
            target = example_target(endpoint)
            example_path = target.partition("?")[0]
            if example_path != path and (method, example_path) in keys:
                raise ManifestError(f"example resolves to the higher-priority route {example_path}")
            options = expected_options(manifest, endpoint)
        except ManifestError as error:
            raise ManifestError(f"{method} {path}: {error}") from error
        probes.append((method, target, options))
    return manifest, keys, probes


def check_price_path_conflicts(endpoints):
    # Match canonical_price_path: decode only RFC 3986 unreserved bytes.
    def canonical_escape(match):
        char = chr(int(match[1], 16))
        if char.isascii() and (char.isalnum() or char in "-._~"):
            return char
        return match[0].upper()

    exact = {}
    templates = {}
    for endpoint in endpoints:
        method, path = endpoint["method"], endpoint["path"]
        segments = tuple(
            None if PLACEHOLDER.fullmatch(part) else re.sub(r"%([0-9a-fA-F]{2})", canonical_escape, part)
            for part in path.split("/") if part
        )
        if None not in segments:
            key = (method, segments)
            if key in exact:
                raise ManifestError(f"{method} {path} duplicates earlier exact route {exact[key]}")
            exact[key] = path
            continue  # Exact routes take priority and may match a template.
        earlier = templates.setdefault((method, len(segments)), [])
        for other_path, other_segments in earlier:
            if all(a is None or b is None or a == b for a, b in zip(segments, other_segments)):
                raise ManifestError(f"{method} {path} overlaps earlier template {other_path}")
        earlier.append((path, segments))


def generate_payment_env(path, validator):
    manifest, _, _ = load_manifest(path, validator)
    check_price_path_conflicts(manifest["endpoints"])
    rules = [
        {
            "method": endpoint["method"],
            "path": endpoint["path"],
            "price": endpoint["price_usd"],
            "extra_payment_options": [
                {"network": NETWORK_NAMES[option["network"]], "price": option["price_usd"]}
                for option in endpoint.get("extra_payment_options", [])
            ],
        }
        for endpoint in manifest["endpoints"]
    ]
    # Keep apostrophes inside the single-quoted dotenv value via JSON escaping.
    encoded_rules = json.dumps(rules, separators=(",", ":")).replace("'", r"\u0027")
    return "\n".join((
        f"PAY_TO={manifest['pay_to']}",
        f"KITE_NETWORK={NETWORK_NAMES[manifest['network']]}",
        "ROUTE_PRICES_REQUIRE_MATCH=true",
        f"ROUTE_PRICES_USD='{encoded_rules}'",
    ))


def dotenv_line(original):
    # The parser includes preceding blank lines in each binding's source span.
    leading = len(original.string) - len(original.string.lstrip())
    return original.line + original.string.count("\n", 0, leading)


def _unique_pricing_fields(pairs):
    # Serde rejects repeated fields in both Rule and ExtraOption. Do not let
    # a later value silently replace an earlier one during offline checks.
    fields = {}
    for key, value in pairs:
        if key in fields:
            raise ManifestError(f"ROUTE_PRICES_USD contains duplicate JSON field {key!r}")
        fields[key] = value
    return fields


# `0x` + 40 hex digits, exactly what `require_pay_to` accepts: the prefix is
# lowercase (the service strips only `0x`), and the digits may be either case.
PAY_TO_ADDRESS = re.compile(r"0x[0-9A-Fa-f]{40}")


def check_pay_to(raw):
    """Reject a `PAY_TO` the service refuses at startup.

    `main::require_pay_to` trims the value, refuses a blank one, and otherwise
    requires the address the facilitator settles to: `0x` followed by exactly
    40 hex digits. A file that names a wallet the service will not boot with is
    the same failure this checker exists to catch one layer up, so the shape is
    checked here rather than discovered at startup.

    A file without `PAY_TO` is left alone: `load_pricing` is also run on partial
    files, and the generator always writes the line, so absence is the caller's
    question, not this one's.
    """
    address = raw.strip()
    if not address:
        raise ManifestError("PAY_TO is required (the wallet that receives payment)")
    if not PAY_TO_ADDRESS.fullmatch(address):
        raise ManifestError(
            f"PAY_TO {raw!r} must be a 0x-prefixed 40-character hex address"
        )


# The token characters RFC 9110 allows in a method, which is what
# `Method::from_bytes` accepts. A rule whose method is not one of these cannot
# become a method the router matches.
METHOD_TOKEN = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
# Characters `is_encoded_path` refuses because URL parsing would encode, strip
# or treat them as delimiters.
URL_DELIMITERS = set('"<>`{}\\?#')
TEMPLATE_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def _is_encoded_path(path):
    for byte in path.encode("utf-8"):
        if not 0x21 <= byte <= 0x7E or chr(byte) in URL_DELIMITERS:
            return False
    for index, character in enumerate(path):
        if character == "%" and not re.fullmatch(r"[0-9A-Fa-f]{2}", path[index + 1:index + 3]):
            return False
    return True


def _is_paid_path(path):
    """`is_paid_path` in `service/src/route_prices.rs`, minus `PathAndQuery`.

    The service additionally feeds the path to `http::uri::PathAndQuery`, which
    refuses nothing this mirror accepts once the bytes are known to be ASCII
    graphic and every escape complete — those are the two ways a path fails to
    parse there. A path that passes here and fails there would be a hole in this
    mirror, so the check is written to fail closed on both.
    """
    if not path.startswith("/v1/") or len(path) == 4:
        return False
    if not _is_encoded_path(path) or "*" in path:
        return False
    for segment in path.split("/"):
        if segment.replace("%2e", ".").replace("%2E", ".") in (".", ".."):
            return False
    return True


def check_rule_route(index, method, path):
    """Reject a route the service cannot route to, before the config is written.

    `route_prices::parse` refuses two things here that a type check cannot see.
    A method that is not an uppercase token silently matches nothing, because
    the router only ever sees canonical uppercase methods — the service rejects
    it rather than mispricing the traffic, and this checker has to as well. A
    path has to be a concrete `/v1/` path (or a pattern of one) with complete
    escapes and no `*`, `/./` or `/../` segment: the service refuses those at
    startup, so a file naming one is a service that will not boot.
    """
    if not METHOD_TOKEN.fullmatch(method):
        raise ManifestError(
            f"ROUTE_PRICES_USD rule {index} method {method!r} is not an HTTP method token"
        )
    if method != method.upper():
        raise ManifestError(
            f"ROUTE_PRICES_USD rule {index} method {method!r} must be an uppercase HTTP method token"
        )
    if method == "*":
        raise ManifestError(
            f"ROUTE_PRICES_USD rule {index} must name a concrete method, not '*'"
        )
    if "{" in path or "}" in path:
        # `parse_path_pattern` accepts a placeholder only as a whole segment
        # spelling `{name}`, validates the rest of the path with each placeholder
        # replaced by one segment, and returns nothing otherwise. A stray brace
        # in a literal segment therefore reaches `is_paid_path` as itself and is
        # refused there, which is why it is left to the check below.
        pieces = []
        for segment in path[4:].split("/"):
            name = segment[1:-1] if segment.startswith("{") and segment.endswith("}") else None
            if name is not None and not TEMPLATE_NAME.fullmatch(name):
                raise ManifestError(
                    f"ROUTE_PRICES_USD rule {index} path {path!r} has a placeholder that is not a name"
                )
            pieces.append("x" if name is not None else segment)
        path = "/v1/" + "/".join(pieces)
    if not _is_paid_path(path):
        raise ManifestError(
            f"ROUTE_PRICES_USD rule {index} path {path!r} is not a concrete path under /v1/"
        )


# The two names `kite_chain_by_name` knows, keyed by the CAIP-2 id `ASSETS` uses.
KITE_CHAINS = {name: network for network, name in NETWORK_NAMES.items()}
# `^\d+(\.\d+)?$` as `KiteChain::parse_price` reads it: ASCII digits only, at
# most one dot, no sign, no leading or trailing dot, no scientific notation.
PLAIN_DECIMAL = re.compile(r"[0-9]+(?:\.[0-9]+)?")


def chain_by_name(raw):
    """The chain `kite_chain_by_name` resolves `raw` to, or `None` where it refuses.

    The service trims the name, reads a blank one as mainnet, and knows only the
    two literals `mainnet` and `testnet` — case-sensitively, so `Mainnet` is a
    startup failure rather than an alias. A name it refuses is left to that
    startup failure: no option can be compared without a chain.
    """
    name = raw.strip() or "mainnet"
    return KITE_CHAINS.get(name)


def price_refusal(network, price):
    """Why `parse_price` would refuse this price on this chain, or `None`.

    `KiteChain::parse_price` trims the price, drops one leading `$`, accepts only
    `^\\d+(\\.\\d+)?$`, refuses more fractional digits than the asset carries, and
    refuses zero and anything above `2**256 - 1`. The reasons are the service's
    own, in the order it checks them, so a `.env` that names a price it refuses is
    reported with the rule that refused it rather than as a duplicate option.
    """
    text = price.strip()
    if text.startswith("$"):
        text = text[1:]
    if not PLAIN_DECIMAL.fullmatch(text):
        return "is not a plain decimal"
    whole, _, fraction = text.partition(".")
    decimals = ASSETS[network][1]
    if len(fraction) > decimals:
        return f"carries {len(fraction)} fractional digits, more than the {decimals} this chain's asset carries"
    amount = (whole + fraction.ljust(decimals, "0")).lstrip("0") or "0"
    if amount == "0":
        return "is zero"
    if len(amount) > 78 or int(amount) >= 2 ** 256:
        return "is above the 256-bit ceiling"
    return None


def canonical_amount(network, price):
    """The integer token units `parse_price` would charge, or `None` if it refuses.

    A price the service refuses joins no duplicate comparison here: `option 2
    duplicates option 1` is the less useful of the two answers when the real
    problem is the price itself, which `check_defaults` reports on its own.
    """
    if price_refusal(network, price) is not None:
        return None
    text = price.strip()
    if text.startswith("$"):
        text = text[1:]
    whole, _, fraction = text.partition(".")
    decimals = ASSETS[network][1]
    return (whole + fraction.ljust(decimals, "0")).lstrip("0") or "0"


def check_defaults(env):
    """Read `KITE_NETWORK` and `PRICE_USD` the way `PaymentSettings::from_env` does.

    `from_env` resolves the network with `kite_chain_by_name` and refuses a name
    it does not know before anything else is read, then `check` runs
    `parse_price` over the price and refuses a price it cannot charge. Neither is
    a comparison, so neither was reachable from the duplicate checks: a `.env`
    naming `KITE_NETWORK=devnet` or `PRICE_USD=0` passed the whole check and
    stopped the service at startup, with the very failure this module exists to
    catch. A blank network still means mainnet, the way `kite_chain_by_name`
    reads it.
    """
    network_name = env.get("KITE_NETWORK", "mainnet")
    network = chain_by_name(network_name)
    if network is None:
        raise ManifestError(
            f"KITE_NETWORK {network_name.strip()!r} is neither mainnet nor testnet"
        )
    price = env.get("PRICE_USD", "0.001")
    refusal = price_refusal(network, price)
    if refusal is not None:
        raise ManifestError(f"PRICE_USD {price!r} {refusal}")


def check_rule_options(index, rule, options, network_name):
    """Mirror `validate_payment_options` over the options a rule lists itself.

    The service compares a rule's own price with every option that rule lists and
    refuses a repeat of the same (network, asset, amount) at startup — `rule N
    payment options option 2 duplicates an earlier payment option`. Prices are
    compared as token units, so `1.0`, `1.00`, `$1` and `" 1 "` all collide while
    a second price on the same network does not: advertising the other stablecoin
    at a different price is the case the list exists for.

    A rule that lists no options falls back to `EXTRA_PAYMENT_OPTIONS`, so a
    default option colliding with such a rule's price is a failure the service
    reports against that rule; `check_default_options` reads the same key and
    makes that comparison, one pass over both sides of it.
    """
    primary = chain_by_name(network_name)
    if primary is None:
        return
    seen = {}
    amount = canonical_amount(primary, rule["price"])
    if amount is not None:
        seen[(primary, amount)] = "the rule's own price"
    for position, option in enumerate(options, start=1):
        chain = chain_by_name(option["network"])
        if chain is None:
            continue
        amount = canonical_amount(chain, option["price"])
        if amount is None:
            continue
        key = (chain, amount)
        earlier = seen.get(key)
        if earlier is not None:
            raise ManifestError(
                f"ROUTE_PRICES_USD rule {index} extra_payment_options {position} duplicates {earlier}"
            )
        seen[key] = f"extra_payment_options {position}"


def parse_default_options(spec):
    """Mirror `parse_extra_payment_options` over the raw value.

    The key is not JSON: `PaymentSettings::from_env` splits it on commas, drops
    the entries that are empty after trimming, and reads each one as
    `<network>:<price>` with `split_once(':')` — so `:0.5` names the default
    network and `mainnet:0.5:1` leaves `0.5:1` as the price. A network it does
    not know and an entry with no colon both stop the service before any rule is
    read; this keeps the same allowance (a blank network is mainnet) and the same
    entry numbering, which starts at the first non-empty entry.
    """
    entries = [part.strip() for part in spec.split(",") if part.strip()]
    options = []
    for position, entry in enumerate(entries, start=1):
        if ":" not in entry:
            raise ManifestError(
                f"EXTRA_PAYMENT_OPTIONS entry {position} {entry!r} must be <network>:<price>"
            )
        network, _, price = entry.partition(":")
        chain = chain_by_name(network)
        if chain is None:
            raise ManifestError(
                f"EXTRA_PAYMENT_OPTIONS entry {position} names network "
                f"{network.strip()!r}, which is neither mainnet nor testnet"
            )
        options.append((position, chain, price.strip()))
    return options


def check_default_options(env, rules):
    """Mirror `validate_payment_options` over the options the defaults build.

    `PaymentSettings::from_env` builds one option from `KITE_NETWORK` and
    `PRICE_USD`, compares it with the entries of `EXTRA_PAYMENT_OPTIONS`, and
    refuses a repeat — `default payment options option N duplicates an earlier
    payment option`. A rule that lists no options of its own inherits that list,
    and `route_prices::parse` then compares the rule's price with it, so the same
    file can pass the default check and still stop the service at every optionless
    rule that prices its payload like one of the defaults.

    Prices that `parse_price` refuses join no comparison for the same reason as
    in `check_rule_options`: the service reports the price itself, and a
    duplicate claim would be the less useful of the two answers.
    """
    options = parse_default_options(env.get("EXTRA_PAYMENT_OPTIONS", ""))
    if not options:
        return
    primary = chain_by_name(env.get("KITE_NETWORK", "mainnet"))
    if primary is None:
        return
    seen = {}
    amount = canonical_amount(primary, env.get("PRICE_USD", "0.001"))
    if amount is not None:
        seen[(primary, amount)] = "PRICE_USD"
    defaults = {}
    for position, chain, price in options:
        amount = canonical_amount(chain, price)
        if amount is None:
            continue
        key = (chain, amount)
        earlier = seen.get(key)
        if earlier is not None:
            raise ManifestError(
                f"EXTRA_PAYMENT_OPTIONS entry {position} duplicates {earlier}"
            )
        seen[key] = f"EXTRA_PAYMENT_OPTIONS entry {position}"
        defaults[key] = position
    for index, rule in enumerate(rules, start=1):
        if rule.get("extra_payment_options") is not None:
            continue
        amount = canonical_amount(primary, rule["price"])
        if amount is None:
            continue
        position = defaults.get((primary, amount))
        if position is not None:
            raise ManifestError(
                f"ROUTE_PRICES_USD rule {index} has the price of "
                f"EXTRA_PAYMENT_OPTIONS entry {position}, which the rule inherits"
            )


def load_pricing(path, manifest_routes):
    if not path.is_file():
        raise ManifestError(f"missing {path.name}")
    env = {}
    # Reject duplicate assignments before the parser can collapse them. The
    # validator must not use a different value than the service's dotenv loader.
    with path.open(encoding="utf-8") as stream:
        for binding in parse_stream(stream):
            if binding.error:
                line = dotenv_line(binding.original)
                raise ManifestError(f"invalid dotenv syntax at line {line} in {path.name}")
            if binding.key not in PRICING_ENV or binding.value is None:
                continue
            if binding.key in env:
                line = dotenv_line(binding.original)
                raise ManifestError(f"duplicate {binding.key} assignment at line {line} in {path.name}")
            env[binding.key] = binding.value
    if "PAY_TO" in env:
        # `require_pay_to` runs before the pricing is parsed, so a file that
        # names a wallet the service refuses has to fail here, not read as
        # "the check passed and the service will not start".
        check_pay_to(env["PAY_TO"])
    # `from_env` resolves the network before it reads any rule, and refuses a price
    # it cannot charge before the options are compared; both are read here first
    # so a file naming either is refused with the service's own reason.
    check_defaults(env)
    if env.get("ROUTE_PRICES_REQUIRE_MATCH") != "true":
        raise ManifestError("set ROUTE_PRICES_REQUIRE_MATCH=true to expose exactly the listed routes")
    try:
        # `json.loads` accepts `NaN`, `Infinity` and `-Infinity`, which are not
        # JSON and which `serde_json` refuses, so a pricing file this loader
        # blessed would stop the service at startup instead of being reported
        # here. Same rule as `parse_response_json` for the responses.
        rules = json.loads(
            env.get("ROUTE_PRICES_USD", "[]"),
            object_pairs_hook=_unique_pricing_fields,
            parse_constant=_reject_json_constant("ROUTE_PRICES_USD"),
        )
    except RecursionError:
        raise ManifestError("ROUTE_PRICES_USD JSON is nested too deeply") from None
    except json.JSONDecodeError as error:
        raise ManifestError(
            f"ROUTE_PRICES_USD contains invalid JSON at line {error.lineno}, column {error.colno}"
        ) from None
    if not isinstance(rules, list):
        raise ManifestError("ROUTE_PRICES_USD must be a JSON array")
    configured_routes = set()
    for index, rule in enumerate(rules, start=1):
        if not isinstance(rule, dict):
            raise ManifestError(f"ROUTE_PRICES_USD rule {index} must be an object")
        # `#[serde(deny_unknown_fields)]` on the service's `Rule`: a misspelled
        # key is a startup failure there and ignored here, so a typo would read
        # as "the check passed and the service will not start".
        unknown = sorted(set(rule) - RULE_FIELDS)
        if unknown:
            raise ManifestError(
                f"ROUTE_PRICES_USD rule {index} has fields the service refuses: {', '.join(unknown)}"
            )
        for key in ("method", "path", "price"):
            if not isinstance(rule.get(key), str):
                raise ManifestError(f"ROUTE_PRICES_USD rule {index} needs a string {key}")
        # `route_prices::parse` judges the method and the path before it does
        # anything else, so a rule naming one it refuses is a service that will
        # not boot even though every field here has the right type.
        check_rule_route(index, rule["method"], rule["path"])
        for key in ("description", "mime_type"):
            if key in rule and not isinstance(rule[key], str):
                raise ManifestError(f"ROUTE_PRICES_USD rule {index} needs a string {key} when present")
        options = rule.get("extra_payment_options")
        if options is not None:
            if not isinstance(options, list):
                raise ManifestError(
                    f"ROUTE_PRICES_USD rule {index} extra_payment_options must be a JSON array"
                )
            for position, option in enumerate(options, start=1):
                if not isinstance(option, dict):
                    raise ManifestError(
                        f"ROUTE_PRICES_USD rule {index} extra_payment_options {position} must be an object"
                    )
                unknown = sorted(set(option) - OPTION_FIELDS)
                if unknown:
                    raise ManifestError(
                        f"ROUTE_PRICES_USD rule {index} extra_payment_options {position} has fields the service refuses: {', '.join(unknown)}"
                    )
                for key in ("network", "price"):
                    if not isinstance(option.get(key), str):
                        raise ManifestError(
                            f"ROUTE_PRICES_USD rule {index} extra_payment_options {position} needs a string {key}"
                        )
            # `validate_payment_options` compares the rule's own price with the
            # options it lists, so a file it refuses has to be refused here too.
            check_rule_options(index, rule, options, env.get("KITE_NETWORK", "mainnet"))
        route = (rule["method"], rule["path"])
        if route in configured_routes:
            raise ManifestError(f"ROUTE_PRICES_USD rule {index} duplicates {route[0]} {route[1]}")
        configured_routes.add(route)
    # The rules are read; now read the defaults they fall back on, so a file whose
    # options collide only against `EXTRA_PAYMENT_OPTIONS` is refused here rather
    # than at the service's first `PaymentSettings::from_env` or at its first rule.
    check_default_options(env, rules)
    if configured_routes != manifest_routes:
        missing = sorted(manifest_routes - configured_routes)
        extra = sorted(configured_routes - manifest_routes)
        raise ManifestError(f"route list differs from manifest: missing in config {missing}, extra in config {extra}")
    return env


def request(port, method, target):
    connection = HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        connection.request(method, target)
        response = connection.getresponse()
        return response.status, response.getheader("PAYMENT-REQUIRED")
    finally:
        connection.close()


def unique_response_fields(pairs):
    # Do not let a matching last value hide a conflicting quote or route.
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate JSON field")
    return fields


def parse_response_json(body):
    # Python accepts NaN and +/-Infinity by default, even in nested metadata.
    def reject_constant(token):
        raise ValueError(f"invalid JSON constant: {token}")

    return json.loads(body, object_pairs_hook=unique_response_fields, parse_constant=reject_constant)


def check_quote(status, header, expected):
    if status != 402:
        raise ManifestError(f"expected HTTP 402, got {status}")
    try:
        body = base64.b64decode(header or "", validate=True)
        challenge = parse_response_json(body)
    except (ValueError, RecursionError):
        raise ManifestError("missing or malformed PAYMENT-REQUIRED header") from None
    check_quote_payload(challenge, expected)


def check_quote_payload(challenge, expected):
    version = challenge.get("x402Version") if isinstance(challenge, dict) else None
    if type(version) is not int or version != 2:
        raise ManifestError("expected x402Version 2 in quote")
    accepts = challenge.get("accepts")
    if not isinstance(accepts, list) or len(accepts) != len(expected):
        raise ManifestError(f"expected {len(expected)} payment options, got {accepts!r}")
    for index, (got, wanted) in enumerate(zip(accepts, expected), start=1):
        if not isinstance(got, dict):
            raise ManifestError(f"payment option {index} must be an object")
        for field, value in wanted.items():
            actual = got.get(field)
            if field in {"asset", "payTo"} and isinstance(actual, str):
                actual = actual.lower()
            if actual != value:
                raise ManifestError(f"payment option {index} {field}: expected {value!r}, got {actual!r}")


@contextmanager
def running_service(binary, pricing_env):
    with socket.socket() as listener:
        listener.bind(("0.0.0.0", 0))
        port = listener.getsockname()[1]
    env = {
        **pricing_env,
        "PORT": str(port),
        "UPSTREAM_URL": "http://127.0.0.1:0",
        "FACILITATOR_URL": "http://127.0.0.1:0",
        "RUST_LOG": "warn",
    }
    with tempfile.TemporaryDirectory(prefix="kite-x402-quotes-") as directory, tempfile.TemporaryFile() as logs:
        # Stop dotenvy from picking up credentials in any parent directory.
        (Path(directory) / ".env").touch()
        with subprocess.Popen([binary], env=env, cwd=directory, stdout=logs, stderr=logs) as child:
            try:
                deadline = time.monotonic() + 10
                while child.poll() is None and time.monotonic() < deadline:
                    try:
                        status, _ = request(port, "GET", "/healthz")
                        if status == 200:
                            break
                    except (OSError, HTTPException):
                        pass
                    time.sleep(0.05)
                else:
                    logs.seek(0)
                    output = logs.read().decode(errors="replace").strip()
                    raise ManifestError(f"service did not become healthy (exit {child.poll()}): {output}")
                yield port
            finally:
                if child.poll() is None:
                    child.terminate()
                    try:
                        child.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        child.kill()


def validate_service(path, validator, binary):
    _, routes, probes = load_manifest(path, validator)
    pricing = load_pricing(path.with_name(".env.example"), routes)
    with running_service(binary, pricing) as port:
        for method, target, expected in probes:
            try:
                check_quote(*request(port, method, target), expected)
            except (ValueError, OSError, HTTPException) as error:
                raise ManifestError(f"{method} {target}: {error}") from error
            print(f"{path.parent.name}: {method} {target} — HTTP 402, {len(expected)} payment option(s) match")
        for target in dict.fromkeys(target for _, target, _ in probes):
            status, _ = request(port, "OPTIONS", target)
            if status != 404:
                raise ManifestError(f"undeclared method OPTIONS {target} must return HTTP 404, got {status}")

        # A template can match any single segment, but never a different depth.
        depth = max(path.count("/") for _, path in routes)
        unlisted = "/v1" + "/x" * depth
        for method in sorted({method for method, _ in routes}):
            status, _ = request(port, method, unlisted)
            if status != 404:
                raise ManifestError(f"undeclared path {method} {unlisted} must return HTTP 404, got {status}")


def fetch_deployed_json(origin, target, endpoint):
    connection = HTTPSConnection(origin.hostname, origin.port, timeout=5)
    try:
        connection.request("GET", target)
        response = connection.getresponse()
        if response.status != 200:
            raise ManifestError(f"{endpoint} endpoint returned HTTP {response.status}")
        body = response.read(MAX_RESPONSE_BYTES + 1)
    finally:
        connection.close()
    if len(body) > MAX_RESPONSE_BYTES:
        raise ManifestError(f"{endpoint} response exceeds 256 KiB")
    try:
        return parse_response_json(body)
    except (ValueError, RecursionError):
        raise ManifestError(f"{endpoint} endpoint returned invalid JSON") from None


def deployed_quote(origin, method, path):
    query = urlencode({"method": method, "path": path})
    payload = fetch_deployed_json(origin, f"{QUOTE_PATH}?{query}", "quote")
    if not isinstance(payload, dict) or payload.get("method") != method or payload.get("path") != path:
        raise ManifestError("quote response does not identify the requested method and path")
    return payload


def check_discovery_routes(payload, expected):
    if not isinstance(payload, dict):
        raise ManifestError("discovery response must be an object")
    routes = payload.get("routes", [])
    if not isinstance(routes, list):
        raise ManifestError("discovery routes must be an array")
    published = set()
    for index, route in enumerate(routes, start=1):
        if not isinstance(route, dict) or not all(isinstance(route.get(key), str) for key in ("method", "path")):
            raise ManifestError(f"discovery route {index} must contain a string method and path")
        published.add((route["method"], route["path"]))
    missing = expected - published
    if missing:
        pairs = ", ".join(f"{method} {path}" for method, path in sorted(missing))
        raise ManifestError(f"missing routes in public discovery: {pairs}")


def validate_deployed_service(path, validator, *, require_discovery=False):
    manifest, _, probes = load_manifest(path, validator)
    if manifest["status"] == "draft":
        raise ManifestError("deployed quote checks require a testnet or live manifest")
    origin = urlsplit(manifest["base_url"])
    if not origin.hostname or origin.port == 0:
        raise ManifestError("base_url must identify an HTTPS host with a valid port")
    if require_discovery:
        expected_routes = {(method, target.partition("?")[0]) for method, target, _ in probes}
        try:
            discovery = fetch_deployed_json(origin, DISCOVERY_PATH, "discovery")
            check_discovery_routes(discovery, expected_routes)
        except (ValueError, OSError, HTTPException) as error:
            raise ManifestError(f"{DISCOVERY_PATH}: {error}") from error
        print(f"{path.parent.name}: public discovery includes all {len(expected_routes)} catalog route(s)")
    for method, target, expected in probes:
        route_path = target.partition("?")[0]
        try:
            check_quote_payload(deployed_quote(origin, method, route_path), expected)
        except (ValueError, OSError, HTTPException) as error:
            raise ManifestError(f"{method} {route_path}: {error}") from error
        print(f"{path.parent.name}: {method} {route_path} — deployed quote matches ({len(expected)} option(s))")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--service-bin", type=Path, help="path to the built kite-x402-service binary")
    mode.add_argument("--deployed", metavar="SERVICE", help="check the named catalog service at its HTTPS base_url")
    mode.add_argument("--generate-env", metavar="SERVICE", help="print payment dotenv settings for the named catalog service")
    parser.add_argument(
        "--require-discovery", action="store_true",
        help="with --deployed, require all catalog example routes in public discovery",
    )
    args = parser.parse_args()
    if args.require_discovery and args.deployed is None:
        parser.error("--require-discovery requires --deployed")
    schema = json.loads((ROOT / "schema/service.schema.json").read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema, format_checker=Draft202012Validator.FORMAT_CHECKER)
    if args.deployed is not None or args.generate_env is not None:
        generating = args.generate_env is not None
        service = args.generate_env if generating else args.deployed
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,63}", service):
            option = "--generate-env" if generating else "--deployed"
            parser.error(f"{option} requires a catalog service name")
        path = ROOT / "services" / service / "service.yaml"
        try:
            if generating:
                print(generate_payment_env(path, validator))
            else:
                validate_deployed_service(path, validator, require_discovery=args.require_discovery)
        except (OSError, ValueError, yaml.YAMLError) as error:
            print(f"{path.relative_to(ROOT)}: {error}", file=sys.stderr)
            return 1
        return 0
    directories = sorted(
        path for path in (ROOT / "services").iterdir()
        if path.is_dir() and not path.name.startswith(".")
    )
    if not directories:
        parser.exit(1, "no service manifests found\n")
    failures = 0
    for directory in directories:
        path = directory / "service.yaml"
        try:
            validate_service(path, validator, args.service_bin.resolve())
        except (OSError, ValueError, yaml.YAMLError, HTTPException) as error:
            print(f"{path.relative_to(ROOT)}: {error}", file=sys.stderr)
            failures += 1
    return bool(failures)


if __name__ == "__main__":
    sys.exit(main())
