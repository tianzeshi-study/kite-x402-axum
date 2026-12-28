"""Compile fixed-price output token packages into x402 gateway settings.

Run 'python service/scripts/kite_x402_token_pricing.py packages.json'.
The input is a JSON list of models. Example:

[{"model":"small","base_usd":"0.001","output_usd_per_million":"2","limits":[128,512]}]

The upstream must enforce the model and output limit encoded in each path.
The gateway charges for the package, regardless of the actual token count.
"""

import argparse
import json
from pathlib import Path
import re


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def micros(value):
    if not isinstance(value, str) or not re.fullmatch(r"(?:0|[1-9][0-9]{0,11})(?:\.[0-9]{1,6})?", value):
        raise ValueError("use nonnegative decimal USD strings with up to six decimal places")
    whole, _, fraction = value.partition(".")
    return int(whole) * 1_000_000 + int(fraction.ljust(6, "0"))


def compile_packages(text):
    models = json.loads(text, object_pairs_hook=unique_fields)
    if not isinstance(models, list) or not models:
        raise ValueError("expected a nonempty list of models")
    seen = set()
    rules = []
    targets = []
    for item in models:
        if not isinstance(item, dict) or set(item) != {
            "model", "base_usd", "output_usd_per_million", "limits"
        }:
            raise ValueError("expected model, base_usd, output_usd_per_million and limits")
        model = item["model"]
        if not isinstance(model, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", model):
            raise ValueError("invalid model alias")
        if model in seen:
            raise ValueError("duplicate model alias")
        seen.add(model)
        base = micros(item["base_usd"])
        rate = micros(item["output_usd_per_million"])
        limits = item["limits"]
        if not isinstance(limits, list) or not limits or any(
            type(n) is not int or not 1 <= n <= 4096 for n in limits
        ):
            raise ValueError("limits must be integers between 1 and 4096")
        if len(set(limits)) != len(limits):
            raise ValueError("duplicate token limit")
        for limit in sorted(limits):
            # Round once, upwards to a microdollar, before rendering exact x402 prices.
            amount = base + (rate * limit + 999_999) // 1_000_000
            if not amount:
                raise ValueError("a paid package must cost more than zero")
            whole, fraction = divmod(amount, 1_000_000)
            target = {"method": "POST", "path": f"/v1/{model}/{limit}/chat/completions"}
            targets.append(target)
            rules.append({
                **target,
                "price": f"{whole}.{fraction:06d}",
                "description": f"{model} chat with up to {limit} output tokens",
            })
    return {
        "ROUTE_PRICES_REQUIRE_MATCH": "true",
        "ROUTE_PRICES_USD": json.dumps(rules, separators=(",", ":")),
        "X402_DISCOVERY_ROUTES": json.dumps(targets, separators=(",", ":")),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("packages", type=Path)
    args = parser.parse_args()
    try:
        settings = compile_packages(args.packages.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError) as error:
        parser.error(str(error))
    # All variable text is restricted to safe aliases and decimal numbers.
    for key, value in settings.items():
        print(f"{key}='{value}'")


if __name__ == "__main__":
    main()
