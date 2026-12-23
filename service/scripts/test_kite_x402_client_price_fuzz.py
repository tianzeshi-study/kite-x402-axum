"""Seeded comparisons of the client's price arithmetic with exact references."""

import random
import unittest
from decimal import Decimal, InvalidOperation
from fractions import Fraction

import kite_x402_client as client

MAINNET = "eip155:2366"
TESTNET = "eip155:2368"


def reference_micro(text):
    """The documented grammar: digits, optionally `.` and 1-6 digits, `$` allowed."""
    body = text.strip()
    body = body[1:].strip() if body.startswith("$") else body
    whole, dot, fraction = body.partition(".")
    if not (whole.isascii() and whole.isdigit()):
        return None
    if dot and not (fraction.isascii() and fraction.isdigit() and len(fraction) <= 6):
        return None
    if not dot and fraction:
        return None
    return int(Decimal(f"{whole}.{fraction or '0'}") * 10**6)


class PriceFuzzTests(unittest.TestCase):
    def test_usd_amounts_agree_with_a_decimal_reference(self):
        rng = random.Random(0x5EED)
        alphabet = "0123456789 .$-+eE,_\u0661\uff11\t"
        for _ in range(20_000):
            text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 12)))
            expected = reference_micro(text)
            if expected is None:
                with self.assertRaises(ValueError, msg=repr(text)):
                    client.usd_to_micro(text)
            else:
                self.assertEqual(client.usd_to_micro(text), expected, repr(text))

    def test_the_cap_comparison_is_exact_for_every_boundary(self):
        rng = random.Random(0xCA9)
        assets = {
            MAINNET: (client.NETWORKS[MAINNET][0], 6),
            TESTNET: (client.NETWORKS[TESTNET][0], 18),
        }
        for _ in range(20_000):
            network = rng.choice(list(assets))
            asset, decimals = assets[network]
            cap_micro = rng.choice([1, 999_999, 1_000_000, rng.randint(1, 10**9)])
            # Land on, just under and just over the cap, in the asset's own units.
            exact = Fraction(cap_micro, 10**6) * 10**decimals
            amount = int(exact) + rng.choice([-1, 0, 1, rng.randint(-5, 5)])
            if amount < 0:
                continue
            self.assertEqual(
                client.price_exceeds_cap(str(amount), network, asset, cap_micro),
                Fraction(amount) > exact,
                (network, cap_micro, amount),
            )

    def test_a_zero_cap_disables_the_check_and_nothing_else_does(self):
        self.assertFalse(client.price_exceeds_cap("9" * 60, "bogus", None, 0))
        for network, asset, amount in [
            ("bogus", client.NETWORKS[MAINNET][0], "1"),
            (MAINNET, "0x" + "00" * 20, "1"),
            (MAINNET, client.NETWORKS[MAINNET][0], "1.5"),
            (MAINNET, client.NETWORKS[MAINNET][0], "-1"),
            (MAINNET, client.NETWORKS[MAINNET][0], "\u0661"),
            (MAINNET, client.NETWORKS[MAINNET][0], None),
            (MAINNET, client.NETWORKS[MAINNET][0], True),
            (None, client.NETWORKS[MAINNET][0], "1"),
        ]:
            with self.subTest(network=network, asset=asset, amount=amount):
                with self.assertRaises(ValueError):
                    client.price_exceeds_cap(amount, network, asset, 1)

    def test_hostile_quote_options_raise_only_value_errors(self):
        rng = random.Random(0x0F7)
        scalars = [None, True, 0, 1, -1, 2**300, 1.5, "", "x", "0x" + "1" * 40, "eip155:2368", [], {}]
        base = {
            "scheme": "exact",
            "network": TESTNET,
            "asset": client.NETWORKS[TESTNET][0],
            "payTo": "0x" + "22" * 20,
            "amount": "1000",
        }
        for _ in range(5_000):
            option = dict(base)
            for field in rng.sample(sorted(option), rng.randint(0, 3)):
                option[field] = rng.choice(scalars)
            try:
                client._validate_payment_option(rng.choice([2, 1, True, None]), option)
            except ValueError:
                pass


if __name__ == "__main__":
    unittest.main()
