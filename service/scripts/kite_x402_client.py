#!/usr/bin/env python3
"""kite_x402_client.py — minimal x402 client for local testing.

Talks directly to your locally running wrapper (http://localhost:8402/...),
no kpass CLI and no public HTTPS required, because *this script* makes the
HTTP request from your own machine instead of Kite Passport's servers making
it for you. It only needs outbound internet access to reach the facilitator
(https://facilitator.pieverse.io by default) — which your Rust service, not
this script, actually calls.

What it does, step by step:
  1. GET/POST the URL once, unauthenticated -> expect 402 with a
     PAYMENT-REQUIRED header (base64 JSON).
  2. Decode that header to get the exact price/network/asset/payTo your
     server is asking for.
  3. Build an EIP-3009 `TransferWithAuthorization` message and sign it with
     your private key (EIP-712, matching the official @x402/evm SDK's wire
     format exactly — see the comment above `AUTHORIZATION_TYPES` below).
  4. Retry the same request with a `PAYMENT-SIGNATURE` header carrying the
     base64-encoded payment payload and the challenge's resource metadata.
  5. Print the final response. Exit successfully only when the HTTP request
     succeeds and `PAYMENT-RESPONSE` confirms settlement on the requested network.

Install:
    pip install requests              # quote-only mode
    pip install eth-account requests  # signed payments

Usage:
    python kite_x402_client.py \\
        --url "http://localhost:8402/v1/forecast?latitude=52.52&longitude=13.41&current=temperature_2m" \\
        --private-key 0xYOUR_TESTNET_PRIVATE_KEY

    # or export it instead of passing --private-key on the command line
    # (keeps it out of your shell history):
    export X402_PRIVATE_KEY=0xYOUR_TESTNET_PRIVATE_KEY
    python kite_x402_client.py --url "http://localhost:8402/v1/forecast?..."

    # Read the target's x402 quote without a payer key or a signed retry:
    python kite_x402_client.py --quote-only --url "http://localhost:8402/v1/forecast?..."

    # Read a wrapper's configured price without calling its business endpoint:
    python kite_x402_client.py --read-only-quote --method POST --url http://localhost:8402/v1/report

Choosing what to pay:
    The wrapper may advertise several payment options (see the service's
    EXTRA_PAYMENT_OPTIONS and ROUTE_PRICES_USD). By default the first one is
    paid, as before. Pass --network to pay the option advertised on that
    CAIP-2 network instead (e.g. --network eip155:2368 for Kite testnet). If
    that network offers multiple assets, add --asset with the token contract.

    No single payment may cost more than $1 unless you raise it:
        --max-usd 0.01        # refuse anything above one cent
        --max-usd 0           # disable the cap
    or export X402_MAX_PAYMENT_USD. With the cap enabled, the client prices
    only the configured Kite stablecoin on each network. It refuses unknown
    assets and prices above the cap before signing.

⚠️  Only ever use a throwaway testnet key with this script (a wallet you
    funded from https://faucet.gokite.ai / `kpass faucet drop`, holding no
    real funds). Never paste a mainnet private key into a script.
"""

import argparse
import base64
import hashlib
import json
import math
import os
import re
import secrets
import shlex
import sys
import time
from contextlib import suppress
from pathlib import Path
from typing import Optional
from urllib.parse import urlsplit, urlunsplit

import requests

from kite_x402_reconcile import NETWORKS, QueryError, hex_field, reconcile, unique_fields

# EIP-712 type definition for EIP-3009's transferWithAuthorization, exactly
# as the official @x402/evm SDK's `constants.ts` defines it (field names,
# order, and Solidity types matter — the token contract computes the same
# typed-data hash, so this must match byte for byte or every signature is
# rejected by the facilitator).
AUTHORIZATION_TYPES = {
    "TransferWithAuthorization": [
        {"name": "from", "type": "address"},
        {"name": "to", "type": "address"},
        {"name": "value", "type": "uint256"},
        {"name": "validAfter", "type": "uint256"},
        {"name": "validBefore", "type": "uint256"},
        {"name": "nonce", "type": "bytes32"},
    ],
}

# Smallest-unit decimals of the stablecoin each Kite network settles in.
# Keep in step with `asset_decimals` in kite-x402-axum/src/kite.rs: a
# challenge quotes its price in these units, and a USD cap is only
# meaningful against them.
ASSET_DECIMALS = {
    "eip155:2366": 6,  # mainnet: Bridged USDC (USDC.e)
    "eip155:2368": 18,  # testnet: pieUSD
}

# Default per-payment cap, as a USD amount ("0" disables it).
DEFAULT_MAX_USD = "1"

DEFAULT_PAYMENT_READ_TIMEOUT = 75
QUOTE_FIELDS = ("network", "asset", "amount", "payTo")
QUOTE_REQUEST_FIELD = "requestSha256"
MAX_QUOTE_FILE_BYTES = 4096
MAX_QUOTE_RESPONSE_BYTES = 256 * 1024
QUOTE_ENDPOINT = "/.well-known/x402/quote"

# USD amounts are compared as integer micro-dollars, so the price check is
# exact: no float ever touches a price.
MICRO_USD = 10**6


def b64_encode_json(obj: dict) -> str:
    return base64.b64encode(json.dumps(obj).encode("utf-8")).decode("ascii")


class _InvalidTimeout(ValueError):
    """A payment option contains a non-JSON timeout."""


def _load_payment_json(data):
    # Delay rejection until we know whether to give the caller the existing
    # maxTimeoutSeconds diagnostic. Never let a constant escape in an extension.
    invalid = object()
    has_constant = False

    def mark_constant(token):
        nonlocal has_constant
        has_constant = True
        return invalid

    value = json.loads(data, object_pairs_hook=unique_fields, parse_constant=mark_constant)
    if has_constant:
        options = value.get("accepts") if isinstance(value, dict) else None
        if isinstance(options, list) and any(
            isinstance(option, dict) and option.get("maxTimeoutSeconds") is invalid for option in options
        ):
            raise _InvalidTimeout
        raise ValueError("invalid JSON constant")
    return value


def b64_decode_json(value: str) -> dict:
    decoded = _load_payment_json(base64.b64decode(value, validate=True))
    if not isinstance(decoded, dict):
        raise ValueError("payment header must contain a JSON object")
    return decoded


def settlement_details_match(settlement: dict, authorization: dict) -> bool:
    """可选回报字段不补造证据；非空时必须匹配本次原授权。"""
    payer = settlement.get("payer")
    if payer is not None and (
        not isinstance(payer, str) or payer.strip().lower() != authorization["from"].lower()
    ):
        return False
    amount = settlement.get("amount")
    if amount is None:
        return True
    if not isinstance(amount, str):
        return False
    # 与服务端一致，金额允许空白/前导零，但必须是可编码的正uint256，不能隐式接受JSON数值或布尔值。
    digits = amount.strip().lstrip("0")
    if re.fullmatch(r"[0-9]{1,78}", digits) is None:
        return False
    value = int(digits)
    return value < (1 << 256) and value == int(authorization["value"])


def evm_chain_id(network: str) -> int:
    """"eip155:2368" -> 2368, matching the SDK's `getEvmChainId`."""
    prefix, _, chain_id = network.partition(":")
    if prefix != "eip155":
        raise ValueError(f"unsupported network format: {network!r} (expected eip155:<chainId>)")
    chain_id = int(chain_id)
    # EIP-712域的chainId是uint256，不能把不可编码的标识交给签名器。
    if not 0 < chain_id < (1 << 256):
        raise ValueError("payment network chain ID must be a positive uint256")
    return chain_id


def sign_authorization(private_key: str, requirements: dict, authorization: dict) -> str:
    extra = requirements.get("extra")
    if not isinstance(extra, dict):
        raise ValueError("payment requirements extra must be an object with string name/version")
    name, version = extra.get("name"), extra.get("version")
    if not isinstance(name, str) or not name or not isinstance(version, str) or not version:
        raise ValueError(
            "payment requirements are missing extra.name/extra.version "
            "(the EIP-712 domain) — is this really a Kite x402 wrapper?"
        )

    domain = {
        "name": name,
        "version": version,
        "chainId": evm_chain_id(requirements["network"]),
        "verifyingContract": requirements["asset"],
    }
    message = {
        "from": authorization["from"],
        "to": authorization["to"],
        "value": int(authorization["value"]),
        "validAfter": int(authorization["validAfter"]),
        "validBefore": int(authorization["validBefore"]),
        "nonce": authorization["nonce"],
    }

    # 签名库仅在实际签名时加载；读取报价不需要付款依赖或付款密钥。
    from eth_account import Account

    signed = Account.sign_typed_data(
        private_key,
        domain_data=domain,
        message_types=AUTHORIZATION_TYPES,
        message_data=message,
    )
    return "0x" + signed.signature.hex()


def usd_to_micro(value: str) -> int:
    """Exact USD amount -> integer micro-dollars: '$0.001' -> 1000.

    Raises ValueError for anything that is not a plain decimal with at most
    six fractional digits (no sign, no exponent, no thousands separator).
    """
    text = value.strip().removeprefix("$").strip()
    whole, dot, fraction = text.partition(".")
    if not (whole.isascii() and whole.isdigit()):
        raise ValueError(f"not a USD amount: {value!r}")
    if dot and not (fraction.isascii() and fraction.isdigit()):
        raise ValueError(f"not a USD amount: {value!r}")
    if len(fraction) > 6:
        raise ValueError(f"a USD amount has at most 6 decimals: {value!r}")
    return int(whole) * MICRO_USD + int((fraction + "000000")[:6])


def exceeds_cap(amount, network: object, asset: object, max_usd: str) -> bool:
    """Whether the quoted asset and amount exceed the cap expressed in USD."""
    return price_exceeds_cap(amount, network, asset, usd_to_micro(max_usd))


def price_exceeds_cap(amount, network: object, asset: object, cap_micro_usd: int) -> bool:
    if cap_micro_usd == 0:
        return False
    if not isinstance(network, str) or network not in ASSET_DECIMALS:
        raise ValueError(
            f"cannot price a payment on unknown network {network!r} "
            "(pass --max-usd 0 to pay without a cap)"
        )
    if hex_field(asset, 20) != NETWORKS[network][0]:
        raise ValueError(f"cannot price an unrecognized payment asset on {network!r}")
    decimals = ASSET_DECIMALS[network]
    units = str(amount)
    if not (units.isascii() and units.isdigit()):
        raise ValueError(f"the challenge advertises a non-numeric price {amount!r}")
    return int(units) * MICRO_USD > cap_micro_usd * 10**decimals


def select_option(
    accepts, network: Optional[str], asset: Optional[str] = None
) -> Optional[dict]:
    """The payment option to pay.

    Without selectors: the first advertised option, as this script always
    did. Selectors filter by CAIP-2 network and token contract address.
    """
    options = [option for option in accepts if isinstance(option, dict)]
    if network is not None:
        options = [option for option in options if option.get("network") == network]
    if asset is not None:
        options = [
            option
            for option in options
            if isinstance(option.get("asset"), str)
            and option["asset"].lower() == asset.lower()
        ]
    return options[0] if options else None


def default_max_usd() -> str:
    """The cap to apply unless --max-usd is given: X402_MAX_PAYMENT_USD when
    it holds a value, otherwise DEFAULT_MAX_USD. A blank variable counts as
    unset, matching the service's handling of its environment."""
    return os.environ.get("X402_MAX_PAYMENT_USD", "").strip() or DEFAULT_MAX_USD


def build_payment_header(
    private_key: str, payer_address: str, requirements: dict, *, resource: Optional[dict] = None
) -> str:
    now = int(time.time())
    timeout = requirements.get("maxTimeoutSeconds", 60)
    # JSON布尔值不能当作1秒，数字字符串/小数不能隐式截断；整数浮点值保留已有兼容。
    if type(timeout) not in (int, float) or (
        isinstance(timeout, float) and (not math.isfinite(timeout) or not timeout.is_integer())
    ):
        raise ValueError("maxTimeoutSeconds must be a positive whole number of seconds")
    seconds = int(timeout)
    valid_before = now + seconds
    if seconds <= 0 or not 0 <= valid_before < (1 << 256):
        raise ValueError("maxTimeoutSeconds must produce a positive-duration uint256 expiry")
    authorization = {
        "from": payer_address,
        "to": requirements["payTo"],
        "value": requirements["amount"],
        "validAfter": "0",
        "validBefore": str(valid_before),
        "nonce": "0x" + secrets.token_bytes(32).hex(),
    }
    signature = sign_authorization(private_key, requirements, authorization)

    payload = {
        "x402Version": 2,
        "accepted": requirements,
        "payload": {"authorization": authorization, "signature": signature},
    }
    if resource is not None:
        payload["resource"] = resource
    return b64_encode_json(payload)


def pretty(obj) -> str:
    return json.dumps(obj, indent=2, sort_keys=False)


def _write_payment_json(record: dict) -> bool:
    try:
        print(json.dumps(record), flush=True)
        return True
    except OSError:
        # A second flush at interpreter shutdown can replace exit code 1 with 120.
        # Only close the CLI's own stream, never a caller's redirected stdout.
        if __name__ == "__main__" and sys.stdout is sys.__stdout__:
            with suppress(OSError):
                sys.stdout.close()
        return False


def _validate_payment_option(version, requirements: dict, *, allow_integer_amount=False) -> None:
    if type(version) is not int or version != 2 or requirements.get("scheme") != "exact":
        raise ValueError("expected an x402 v2 exact payment option")

    network = requirements.get("network")
    if not isinstance(network, str) or not re.fullmatch(r"eip155:[1-9][0-9]*", network):
        raise ValueError("quoted `network` must be an EVM chain identifier")

    amount = requirements.get("amount")
    # 付款模式原已接受 JSON 整数金额；保留精确整数兼容，不把布尔值当作金额。
    if allow_integer_amount and type(amount) is int:
        amount = str(amount)
    if (
        not isinstance(amount, str)
        or not re.fullmatch(r"[0-9]{1,78}", amount)
        or not 0 < int(amount) < (1 << 256)
    ):
        raise ValueError("quoted `amount` must be a positive uint256 decimal string")

    for field in ("asset", "payTo"):
        address = requirements.get(field)
        if not isinstance(address, str) or not re.fullmatch(r"0x[0-9a-fA-F]{40}", address):
            raise ValueError(f"quoted `{field}` must be an EVM address")


def request_fingerprint(method: str, url: str, body_args: dict) -> str:
    prepared = requests.Request(method, url, **body_args).prepare()
    target = urlsplit(prepared.url)
    if (
        target.scheme not in ("http", "https")
        or not target.hostname
        or target.port == 0
        or target.username is not None
        or target.password is not None
        or re.fullmatch(r"[A-Z0-9!#$%&'*+.^_`|~-]+", prepared.method) is None
    ):
        raise ValueError("invalid request target")
    # Use the prepared URL and body so the fingerprint follows the request sent by Requests.
    target_url = prepared.url.partition("#")[0]
    body_digest = hashlib.sha256(prepared.body).hexdigest() if prepared.body is not None else None
    identity = json.dumps([prepared.method, target_url, body_digest], separators=(",", ":"))
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()


def print_quote(version, requirements: dict, *, json_only=False, request_sha256: Optional[str] = None) -> int:
    try:
        _validate_payment_option(version, requirements)
    except ValueError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1

    if not json_only:
        print("\npayment quote (amount in atomic units):")
    quote = {field: requirements[field] for field in QUOTE_FIELDS}
    if request_sha256 is not None:
        quote[QUOTE_REQUEST_FIELD] = request_sha256
    print(pretty(quote))
    return 0


def _url_for_log(value: str) -> str:
    """Keep endpoint diagnostics without userinfo, query values or fragments."""
    try:
        target = urlsplit(value)
        if target.scheme not in ("http", "https") or not target.hostname:
            return "[invalid URL]"
        # 端口/IPv6 等解析失败时也不能回显原值；实际 HTTP 请求仍使用未经修改的 URL。
        _ = target.port
        return urlunsplit((target.scheme, target.netloc.rsplit("@", 1)[-1], target.path, "", ""))
    except (TypeError, ValueError):
        return "[invalid URL]"


def read_only_quote(
    url: str, method: str, network: Optional[str], asset: Optional[str] = None,
    *, request_sha256: Optional[str] = None,
) -> int:
    if method == "*" or not re.fullmatch(r"[A-Z0-9!#$%&'*+.^_`|~-]+", method):
        print("error: --read-only-quote requires an uppercase HTTP method", file=sys.stderr)
        return 2
    try:
        # Match the encoded path Requests would send during an actual payment.
        target = urlsplit(requests.Request("GET", url).prepare().url)
        if (
            target.scheme not in ("http", "https")
            or not target.hostname
            or target.port == 0
            or target.username is not None
            or target.password is not None
            or not target.path.startswith("/v1/")
            or target.path == "/v1/"
        ):
            raise ValueError
    except (ValueError, requests.RequestException):
        print(
            "error: --read-only-quote requires an HTTP(S) URL under /v1/ without URL credentials",
            file=sys.stderr,
        )
        return 2

    def require_success(reply, **_kwargs):
        # Reject redirects before Requests reads their bodies to prepare a follow-up.
        if reply.status_code != 200:
            reply.close()
            raise ValueError(f"quote endpoint returned HTTP {reply.status_code}")

    endpoint = urlunsplit((target.scheme, target.netloc, QUOTE_ENDPOINT, "", ""))
    try:
        with requests.get(
            endpoint, params={"method": method, "path": target.path},
            timeout=30, allow_redirects=False, stream=True, hooks={"response": require_success},
        ) as reply:
            body = bytearray()
            for chunk in reply.iter_content(chunk_size=64 * 1024):
                if len(chunk) > MAX_QUOTE_RESPONSE_BYTES - len(body):
                    raise ValueError("quote response exceeds 256 KiB")
                body.extend(chunk)
    except requests.RequestException as error:
        print(f"error: read-only quote request failed ({type(error).__name__})", file=sys.stderr)
        return 1
    except ValueError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1

    try:
        quote = _load_payment_json(body)
    except (ValueError, RecursionError):
        print("error: quote endpoint returned invalid JSON", file=sys.stderr)
        return 1
    if not isinstance(quote, dict) or quote.get("method") != method or quote.get("path") != target.path:
        print("error: quote response does not identify the requested method and path", file=sys.stderr)
        return 1
    accepts = quote.get("accepts")
    requirements = select_option(accepts, network, asset) if isinstance(accepts, list) else None
    if requirements is None:
        target_description = "the requested network and asset" if asset else "the requested network"
        print(f"error: quote response has no payment option for {target_description}", file=sys.stderr)
        return 1
    return print_quote(
        quote.get("x402Version"), requirements, json_only=True, request_sha256=request_sha256,
    )


def load_expected_quote(path: Path) -> dict:
    with path.open("rb") as file:
        data = file.read(MAX_QUOTE_FILE_BYTES + 1)
    if len(data) > MAX_QUOTE_FILE_BYTES:
        raise ValueError(f"file exceeds {MAX_QUOTE_FILE_BYTES} bytes")
    try:
        quote = _load_payment_json(data)
    except (ValueError, RecursionError):
        raise ValueError("expected a valid JSON object with unique keys") from None
    if not isinstance(quote, dict) or quote.keys() - {QUOTE_REQUEST_FIELD} != set(QUOTE_FIELDS):
        raise ValueError("expected network, asset, amount and payTo, with optional requestSha256")
    if QUOTE_REQUEST_FIELD in quote:
        digest = quote[QUOTE_REQUEST_FIELD]
        if not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None:
            raise ValueError("requestSha256 must contain 64 lowercase hexadecimal digits")
    _validate_payment_option(2, {**quote, "scheme": "exact"})
    return quote


def quote_differences(expected: dict, actual: dict) -> list[str]:
    comparisons = (
        ("network", expected["network"], actual["network"]),
        ("asset", expected["asset"].lower(), actual["asset"].lower()),
        ("amount", int(expected["amount"]), int(actual["amount"])),
        ("payTo", expected["payTo"].lower(), actual["payTo"].lower()),
    )
    return [field for field, agreed, offered in comparisons if agreed != offered]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--url", required=True, help="Final URL of the paid endpoint, e.g. http://localhost:8402/v1/forecast?...")
    parser.add_argument("--method", default="GET", help="HTTP method (default: GET)")
    parser.add_argument("--body", default=None, help="JSON request body with unique object keys, for POST/PUT")
    quote_mode = parser.add_mutually_exclusive_group()
    quote_mode.add_argument(
        "--quote-only",
        action="store_true",
        help="show the target's 402 quote without loading a payer key or signing a payment",
    )
    quote_mode.add_argument(
        "--quote-json",
        action="store_true",
        help="write only the unsigned quote JSON to stdout",
    )
    quote_mode.add_argument(
        "--read-only-quote",
        action="store_true",
        help="write quote JSON from the wrapper's quote endpoint without calling the paid URL",
    )
    quote_mode.add_argument(
        "--expect-quote",
        type=Path,
        metavar="FILE",
        help="sign only if the selected quote matches this JSON file",
    )
    parser.add_argument(
        "--bind-request",
        action="store_true",
        help="bind an exported quote to the method, URL and body, or require that binding with --expect-quote",
    )
    parser.add_argument(
        "--payment-json",
        action="store_true",
        help="write only the successful payment summary JSON to stdout",
    )
    parser.add_argument(
        "--payment-events-json",
        action="store_true",
        help="write JSON lines for the prepared authorization and successful payment to stdout",
    )
    parser.add_argument(
        "--private-key",
        default=os.environ.get("X402_PRIVATE_KEY"),
        help="0x-prefixed testnet private key. Or set X402_PRIVATE_KEY instead.",
    )
    parser.add_argument(
        "--network",
        default=None,
        help=(
            "CAIP-2 network of the payment option to use, e.g. eip155:2368 for Kite testnet. "
            "Default: the first advertised option."
        ),
    )
    parser.add_argument(
        "--asset",
        default=None,
        help="EVM token contract address to select; requires --network",
    )
    parser.add_argument(
        "--max-usd",
        default=default_max_usd(),
        help=(
            "refuse any single payment above this USD amount (default: $1; 0 disables the cap). "
            "With the cap enabled, only the standard Kite asset on each network can be priced. "
            "Or set X402_MAX_PAYMENT_USD."
        ),
    )
    parser.add_argument(
        "--payment-timeout",
        type=int,
        default=DEFAULT_PAYMENT_READ_TIMEOUT,
        help="signed request read timeout in seconds (1–3600, default %(default)s)",
    )
    parser.add_argument(
        "--verify-on-chain",
        action="store_true",
        help="require Kite RPC to confirm the exact authorization transfer before exiting successfully",
    )
    parser.add_argument("--rpc-url", help="override the Kite RPC URL used by --verify-on-chain")
    parser.add_argument(
        "--rpc-timeout", type=int, default=10,
        help="RPC connect and read timeout in seconds (1–300, default %(default)s)",
    )
    args = parser.parse_args()
    # Requests strips leading whitespace and drops port zero during preparation.
    # Check the original port before binding a quote or contacting the default port.
    try:
        if urlsplit(args.url.lstrip()).port == 0:
            raise ValueError
    except ValueError:
        parser.error("--url must be a valid URL with port 1–65535 if specified")
    if not 1 <= args.payment_timeout <= 3600:
        parser.error("--payment-timeout must be between 1 and 3600 seconds")
    if args.asset is not None:
        if args.network is None:
            parser.error("--asset requires --network to avoid cross-network ambiguity")
        if re.fullmatch(r"0x[0-9a-fA-F]{40}", args.asset) is None:
            parser.error("--asset must be a 20-byte EVM contract address")
    if args.payment_json and (args.quote_only or args.quote_json or args.read_only_quote):
        parser.error("--payment-json requires a signed payment and cannot be used with a quote-only mode")
    if args.payment_events_json and (args.payment_json or args.quote_only or args.quote_json or args.read_only_quote):
        parser.error("--payment-events-json requires a signed payment and cannot be combined with --payment-json")
    if args.bind_request and not (args.quote_json or args.read_only_quote or args.expect_quote is not None):
        parser.error("--bind-request requires --quote-json, --read-only-quote, or --expect-quote")
    machine_output = args.payment_json or args.payment_events_json
    progress = sys.stderr if machine_output else sys.stdout

    if not 1 <= args.rpc_timeout <= 300:
        parser.error("--rpc-timeout must be between 1 and 300 seconds")
    if args.rpc_url is not None:
        try:
            if any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in args.rpc_url):
                raise ValueError
            raw_rpc_url = urlsplit(args.rpc_url)
            if (
                raw_rpc_url.scheme not in ("http", "https")
                or not raw_rpc_url.hostname
                or raw_rpc_url.port == 0
            ):
                raise ValueError
            rpc_url = args.rpc_url
        except (ValueError, requests.RequestException):
            parser.error("--rpc-url must be a valid HTTP or HTTPS URL")
    else:
        rpc_url = None

    if args.verify_on_chain and (args.read_only_quote or args.quote_only or args.quote_json):
        parser.error("--verify-on-chain requires a signed payment")
    if args.read_only_quote and args.body is not None and not args.bind_request:
        parser.error("--read-only-quote does not accept --body without --bind-request")

    if args.quote_json:
        args.quote_only = True
    expected_quote = None
    if args.expect_quote is not None:
        try:
            expected_quote = load_expected_quote(args.expect_quote)
        except OSError:
            print("error: could not read --expect-quote file", file=sys.stderr)
            return 2
        except ValueError as error:
            print(f"error: invalid --expect-quote file ({error})", file=sys.stderr)
            return 2

    try:
        body = json.loads(args.body, object_pairs_hook=unique_fields) if args.body is not None else None
        if args.body is not None:
            # Match requests' strict JSON encoding before loading the payer key.
            json.dumps(body, allow_nan=False)
    except (ValueError, RecursionError):
        print("error: --body must be valid JSON", file=sys.stderr)
        return 2

    headers = {}
    request_body = {"json": body}
    if args.body is not None and body is None:
        # Requests 将 json=None 当作无请求体；显式 JSON null 在两次请求中都必须保留。
        request_body = {"data": b"null"}
        headers["Content-Type"] = "application/json"

    expected_request = expected_quote.get(QUOTE_REQUEST_FIELD) if expected_quote is not None else None
    if args.bind_request and expected_quote is not None and expected_request is None:
        print("error: --bind-request requires a requestSha256 field in the approved quote", file=sys.stderr)
        return 2
    request_sha256 = None
    if args.bind_request or expected_request is not None:
        try:
            request_sha256 = request_fingerprint(args.method, args.url, request_body)
        except (ValueError, requests.RequestException):
            print(
                "error: request binding requires a valid HTTP method and HTTP(S) URL without credentials",
                file=sys.stderr,
            )
            return 2
        if expected_request is not None and expected_request != request_sha256:
            print("error: request does not match --expect-quote. No request was sent", file=sys.stderr)
            return 2
    if args.read_only_quote:
        return read_only_quote(args.url, args.method, args.network, args.asset, request_sha256=request_sha256)

    if not args.quote_only:
        if not args.private_key:
            print("error: missing --private-key (or set X402_PRIVATE_KEY)", file=sys.stderr)
            return 2
        try:
            cap_micro_usd = usd_to_micro(args.max_usd)
        except ValueError:
            print(
                "error: invalid USD amount for --max-usd or X402_MAX_PAYMENT_USD; "
                "use a nonnegative decimal with up to six fractional digits",
                file=sys.stderr,
            )
            return 2

        # 付款模式在第一次 HTTP 调用前确认签名依赖，缺库时不发出请求。
        try:
            from eth_account import Account
        except ImportError:
            print("error: payments require eth-account; install with: python -m pip install eth-account", file=sys.stderr)
            return 2

        try:
            account = Account.from_key(args.private_key)
        except ValueError:
            print("error: invalid private key supplied via --private-key or X402_PRIVATE_KEY", file=sys.stderr)
            return 2
        print(f"payer address: {account.address}", file=progress)

    # JSON及事件JSON进度保留stderr；普通模式仅展示脱敏副本，实际HTTP目标仍用原URL。
    if machine_output:
        print("\n--- 1) requesting a payment challenge", file=progress)
    elif not args.quote_json:
        print(f"\n--- 1) unauthenticated {args.method} {_url_for_log(args.url)}")
    try:
        first = requests.request(
            args.method, args.url, **request_body, headers=headers, timeout=30, allow_redirects=False,
        )
    except requests.RequestException as error:
        print(
            f"error: initial request failed ({type(error).__name__}); no payment was signed",
            file=sys.stderr,
        )
        return 1
    if not args.quote_json:
        print(f"HTTP {first.status_code}", file=progress)

    if 300 <= first.status_code < 400:
        print(
            "error: initial request returned a redirect status. "
            "Use the final endpoint URL; no payment was signed",
            file=sys.stderr,
        )
        return 1

    if first.status_code != 402:
        if args.quote_json or machine_output:
            print(f"error: expected HTTP 402, received {first.status_code}", file=sys.stderr)
        else:
            print("Expected 402 Payment Required. Response body:")
            print(first.text)
        return 1

    challenge_header = first.headers.get("PAYMENT-REQUIRED")
    if not challenge_header:
        print("error: 402 response has no PAYMENT-REQUIRED header", file=sys.stderr)
        return 1

    try:
        challenge = b64_decode_json(challenge_header)
    except _InvalidTimeout:
        print("error: maxTimeoutSeconds must be a positive whole number of seconds; no payment was signed",
              file=sys.stderr)
        return 1
    except (ValueError, RecursionError):
        print("error: invalid PAYMENT-REQUIRED header", file=sys.stderr)
        return 1
    if not args.quote_only and not machine_output:
        print("\npayment required:")
        print(pretty(challenge))

    accepts = challenge.get("accepts")
    # 远端 JSON 不能信任类型；在选择报价前拒绝不可迭代或非数组字段，避免异常退出。
    if not isinstance(accepts, list) or not accepts:
        print("error: 402 challenge has an invalid or empty `accepts` list; no payment was signed", file=sys.stderr)
        return 1
    requirements = select_option(accepts, args.network, args.asset)
    if requirements is None:
        if args.asset is not None:
            network_assets = sorted(
                {
                    option["asset"]
                    for option in accepts
                    if isinstance(option, dict)
                    and option.get("network") == args.network
                    and isinstance(option.get("asset"), str)
                }
            )
            print(
                f"error: the challenge advertises no payment option on --network {args.network!r} "
                f"with --asset {args.asset!r} (advertised assets: "
                f"{', '.join(network_assets) or 'none'}); no payment was signed",
                file=sys.stderr,
            )
            return 1
        advertised = sorted(
            {str(option.get("network")) for option in accepts if isinstance(option, dict)}
        )
        print(
            f"error: the challenge advertises no payment option on --network {args.network!r} "
            f"(advertised: {', '.join(advertised) or 'none'}); no payment was signed",
            file=sys.stderr,
        )
        return 1

    if args.quote_only:
        return print_quote(
            challenge.get("x402Version"), requirements, json_only=args.quote_json, request_sha256=request_sha256,
        )

    try:
        if expected_quote is not None:
            _validate_payment_option(challenge.get("x402Version"), requirements, allow_integer_amount=True)
            differences = quote_differences(expected_quote, requirements)
            if differences:
                raise ValueError(f"quote differs from --expect-quote in {', '.join(differences)}")
        over_cap = price_exceeds_cap(
            requirements.get("amount"),
            requirements.get("network"),
            requirements.get("asset"),
            cap_micro_usd,
        )
        if expected_quote is None:
            # 关闭价格上限只停止额度比较，不能跳过签名前的协议、金额与地址校验。
            _validate_payment_option(challenge.get("x402Version"), requirements, allow_integer_amount=True)
    except ValueError as error:
        print(f"error: {error}; no payment was signed", file=sys.stderr)
        return 1
    if over_cap:
        print(
            f"error: refusing to pay {requirements.get('amount')} units on "
            f"{requirements.get('network')}: it exceeds the per-payment cap of "
            f"${args.max_usd} USD (raise it with --max-usd); no payment was signed",
            file=sys.stderr,
        )
        return 1
    if args.verify_on_chain:
        network = requirements.get("network")
        asset = requirements.get("asset")
        if network not in NETWORKS or hex_field(asset, 20) != NETWORKS[network][0]:
            print(
                "error: --verify-on-chain supports only configured Kite networks and token contracts; "
                "no payment was signed",
                file=sys.stderr,
            )
            return 1
    print(
        f"\npayment option: network={requirements.get('network')} "
        f"amount={requirements.get('amount')} (cap ${args.max_usd})",
        file=progress,
    )
    resource = challenge.get("resource")
    if resource is not None and (
        not isinstance(resource, dict)
        or not isinstance(resource.get("url"), str)
        or not resource["url"].strip()
    ):
        print("error: 402 challenge has an invalid `resource`", file=sys.stderr)
        return 1

    print("\n--- 2) signing EIP-3009 TransferWithAuthorization", file=progress)
    try:
        payment_header = build_payment_header(
            args.private_key, account.address, requirements, resource=resource
        )
    except ValueError as error:
        print(f"error: {error}; no payment was signed", file=sys.stderr)
        return 1
    authorization = b64_decode_json(payment_header)["payload"]["authorization"]
    payment_identity = {
        "network": requirements["network"],
        "asset": requirements["asset"],
        "amount": str(authorization["value"]),
        "payer": authorization["from"],
        "payTo": authorization["to"],
        "nonce": authorization["nonce"],
    }
    if args.payment_events_json and not _write_payment_json(
        {"event": "authorization_prepared", **payment_identity}
    ):
        print("error: could not write the authorization event; no signed request was sent", file=sys.stderr)
        return 1
    reconcile_command = [
        sys.executable,
        str(Path(__file__).resolve().with_name("kite_x402_reconcile.py")),
        "--network", payment_identity["network"],
        "--asset", payment_identity["asset"],
        "--payer", payment_identity["payer"],
        "--pay-to", payment_identity["payTo"],
        "--amount", str(int(payment_identity["amount"])),
        "--nonce", payment_identity["nonce"],
    ]
    print(f"To reconcile this authorization: {shlex.join(reconcile_command)}", file=sys.stderr, flush=True)

    if machine_output:
        print("\n--- 3) sending the signed request", file=progress)
    else:
        print(f"\n--- 3) retrying {args.method} {_url_for_log(args.url)} with PAYMENT-SIGNATURE")
    try:
        second = requests.request(
            args.method,
            args.url,
            **request_body,
            headers={**headers, "PAYMENT-SIGNATURE": payment_header},
            timeout=(30, args.payment_timeout),
            allow_redirects=False,
            stream=True,
        )
    except requests.RequestException:
        print(
            "error: signed request failed. Reconcile the original payment before retrying",
            file=sys.stderr,
        )
        return 1

    # 先保留响应头，再完整读取业务响应体；读取失败时仍可用原回执对账。
    body_read_failed = False
    try:
        with second:
            _ = second.content
    except requests.RequestException:
        print(
            "error: could not read the signed response body. Reconcile the original payment before retrying",
            file=sys.stderr,
        )
        if not 200 <= second.status_code < 300:
            return 1
        body_read_failed = True
    print(f"HTTP {second.status_code}", file=progress)

    not_modified = second.status_code == 304
    if 300 <= second.status_code < 400 and not not_modified:
        print(
            "error: signed request returned a redirect status. "
            "Reconcile the original payment before retrying with the final endpoint URL",
            file=sys.stderr,
        )
        return 1

    # 已签名请求的响应解析失败也须保留原授权恢复流程，不能让深度异常中断或触发重新付款。
    settlement = None
    settle_header = second.headers.get("PAYMENT-RESPONSE")
    if settle_header:
        try:
            settlement = b64_decode_json(settle_header)
        except (ValueError, RecursionError):
            print("error: invalid PAYMENT-RESPONSE header", file=sys.stderr)
        if settlement is not None and not machine_output and not body_read_failed:
            print("\nsettlement (PAYMENT-RESPONSE):")
            print(pretty(settlement))

    if not machine_output and second.status_code == 402 and not settle_header:
        # 验签被拒绝时，服务可能返回新的支付挑战。
        retry_challenge = second.headers.get("PAYMENT-REQUIRED")
        if retry_challenge:
            try:
                rejection = b64_decode_json(retry_challenge)
            except (ValueError, RecursionError):
                print("error: invalid PAYMENT-REQUIRED header", file=sys.stderr)
            else:
                print("\npayment rejected:")
                print(pretty(rejection))

    if not machine_output and not (not_modified or body_read_failed):
        print("\nresponse body:")
        try:
            print(pretty(second.json()))
        except (ValueError, RecursionError):
            print(second.text)

    # 结算回报不能证明 HTTP 操作成功；Requests 也可能直接返回 103 等信息响应。
    if not (200 <= second.status_code < 300 or not_modified):
        print(
            "error: signed request did not return HTTP success. "
            "Reconcile the original payment before retrying",
            file=sys.stderr,
        )
        return 1

    if not_modified:
        print(
            "error: signed request returned HTTP 304 Not Modified without a response body. "
            "Reconcile the original payment before retrying",
            file=sys.stderr,
        )

    transaction = settlement.get("transaction") if settlement is not None else None
    receipt_network = settlement.get("network") if settlement is not None else None
    if (
        settlement is None
        or settlement.get("success") is not True
        or not isinstance(receipt_network, str)
        or receipt_network.strip() != requirements["network"]
        or not settlement_details_match(settlement, authorization)
        or not isinstance(transaction, str)
        # 标识形状只用于拒绝畸形服务回报，不能替代链上交易核验。
        or re.fullmatch(r"0x[0-9a-fA-F]{64}", transaction) is None
    ):
        if not (not_modified or body_read_failed):
            print(
                "error: settlement could not be confirmed. Reconcile the original payment before retrying",
                file=sys.stderr,
            )
        return 1
    transaction_command = shlex.join([*reconcile_command, "--transaction", transaction])
    transaction_hint = f"To reconcile this transaction: {transaction_command}"
    if not_modified or body_read_failed:
        print(transaction_hint, file=sys.stderr)
        return 1
    if args.verify_on_chain:
        rpc_args = argparse.Namespace(
            network=requirements["network"],
            asset=NETWORKS[requirements["network"]][0],
            payer=authorization["from"].lower(),
            pay_to=authorization["to"].lower(),
            nonce=authorization["nonce"].lower(),
            amount=int(authorization["value"]),
            transaction=transaction.lower(),
            rpc_url=rpc_url or NETWORKS[requirements["network"]][1],
            blocks=1000,
        )
        try:
            with requests.Session() as http:
                proof = reconcile(http, rpc_args, rpc_timeout=args.rpc_timeout)
        except (QueryError, requests.RequestException) as error:
            print(
                f"error: on-chain payment verification failed ({type(error).__name__}). "
                f"Reconcile the original payment before retrying\n{transaction_hint}",
                file=sys.stderr,
            )
            return 1
        if proof.get("status") != "confirmed":
            print(
                f"error: payment is not yet confirmed on-chain (status: {proof.get('status')}). "
                f"Reconcile the original payment before retrying\n{transaction_hint}",
                file=sys.stderr,
            )
            return 1
        print(
            f"on-chain payment confirmed: {proof['transaction']}",
            file=sys.stderr,
        )
    if machine_output:
        summary = {
            "httpStatus": second.status_code,
            "transaction": transaction,
            **payment_identity,
        }
        if args.payment_events_json:
            summary = {"event": "payment_completed", **summary}
        if not _write_payment_json(summary):
            label = "completion event" if args.payment_events_json else "payment summary"
            print(
                f"error: could not write the {label} for {transaction}. "
                f"Reconcile the original payment before retrying\n{transaction_hint}",
                file=sys.stderr,
            )
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
