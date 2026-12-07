//! Multi-option payment requirements: advertise several ways to pay for one
//! resource, then match the client's chosen `accepted` option against them.
//!
//! This module is deliberately **additive**: it does not change
//! [`crate::middleware::PaymentConfig`] or the existing single-option
//! `x402_payment` gate. It provides the data types and the pure matching
//! function needed to let a route accept more than one
//! `(network, asset, amount)` combination — the gap tracked as `TODO.md` item
//! 6. A follow-up can wire `requirements_all()` + `find_matching_requirements`
//! into a multi-option middleware without breaking existing callers.
//!
//! The x402 wire type [`PaymentRequired.accepts`][crate::types::PaymentRequired::accepts]
//! is already a `Vec<PaymentRequirements>`; this module fills that vector with
//! more than one option and supplies the search the current middleware lacks.

use crate::kite::{AssetAmount, KiteChain};
use crate::types::PaymentRequirements;

/// One way to pay for a resource: a Kite network plus a USD price.
///
/// Multiple `PaymentOption`s can be advertised on a single route so a client
/// can choose the network/asset it holds. Prices are parsed with the same
/// integer-only [`KiteChain::parse_price`] the single-option path uses, so
/// there is no floating-point rounding and no behavior drift between the two.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaymentOption {
    /// Kite network this option settles on.
    pub chain: KiteChain,
    /// A `"0.001"`- or `"$0.001"`-style USD price per call.
    pub price_usd: String,
}

impl PaymentOption {
    /// Creates an option for `chain` at `price_usd`.
    pub fn new(chain: KiteChain, price_usd: impl Into<String>) -> Self {
        Self {
            chain,
            price_usd: price_usd.into(),
        }
    }

    /// Renders this option into the on-the-wire `PaymentRequirements` the
    /// client sees in a 402 challenge.
    ///
    /// Returns `Err` with context if the configured price is malformed (same
    /// validation as the single-option path).
    pub fn to_requirements(&self, pay_to: &str) -> Result<PaymentRequirements, String> {
        let asset: AssetAmount = self
            .chain
            .parse_price(&self.price_usd)
            .map_err(|e| format!("invalid PRICE_USD configured for option: {e}"))?;
        Ok(PaymentRequirements {
            scheme: "exact".to_owned(),
            network: self.chain.network.to_owned(),
            amount: asset.amount,
            asset: asset.asset,
            pay_to: pay_to.to_owned(),
            max_timeout_seconds: 60,
            extra: Some(asset.extra),
        })
    }
}

/// Converts every option into its wire representation, preserving order.
///
/// A `pay_to` that receives all options is supplied once. An invalid price in
/// any option fails the whole set — a challenge must never advertise a subset
/// of what it actually accepts.
pub fn requirements_all(
    options: &[PaymentOption],
    pay_to: &str,
) -> Result<Vec<PaymentRequirements>, String> {
    options
        .iter()
        .map(|option| option.to_requirements(pay_to))
        .collect()
}

/// Finds the advertised option the client chose in its `accepted` field.
///
/// Compares the semantic fields only — `scheme`, `network`, `amount`,
/// `asset` and `pay_to` — and treats `max_timeout_seconds` and `extra` as
/// advisory, mirroring the TypeScript SDK's `findMatchingRequirements`: a
/// client may cap its validity window below the server's advertised
/// suggestion (the signed authorization carries the real window, and the
/// facilitator validates that), and `extra` is server-derived metadata the
/// resource server echoes authoritatively when calling `/verify` and
/// `/settle`, so a differing echo must not block verification.
///
/// `asset` and `pay_to` are addresses, so they compare case-insensitively,
/// exactly as the single-option gate in [`crate::middleware`] compares them
/// (`asset.eq_ignore_ascii_case(..)`, `pay_to.eq_ignore_ascii_case(..)`). A
/// client that echoes an EIP-55 checksummed form of the same address is
/// paying the same option; comparing bytes here would answer `402 No matching
/// payment requirements` for an option it advertised itself.
///
/// Returns `None` when the slice is empty or no option matches; callers should
/// answer `402` with `"No matching payment requirements"` in that case.
#[must_use]
pub fn find_matching_requirements<'a>(
    accepted: &PaymentRequirements,
    options: &'a [PaymentRequirements],
) -> Option<&'a PaymentRequirements> {
    options.iter().find(|candidate| {
        candidate.scheme == accepted.scheme
            && candidate.network == accepted.network
            && candidate.amount == accepted.amount
            && candidate.asset.eq_ignore_ascii_case(&accepted.asset)
            && candidate.pay_to.eq_ignore_ascii_case(&accepted.pay_to)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kite::{KITE_MAINNET, KITE_TESTNET};
    use serde_json::json;

    const PAY_TO: &str = "0xPayTo";

    #[test]
    fn option_renders_testnet_requirements() {
        let option = PaymentOption::new(KITE_TESTNET, "0.001");
        let req = option.to_requirements(PAY_TO).unwrap();
        assert_eq!(req.scheme, "exact");
        assert_eq!(req.network, KITE_TESTNET.network);
        assert_eq!(req.asset, KITE_TESTNET.asset_address);
        assert_eq!(req.pay_to, PAY_TO);
        assert_eq!(req.max_timeout_seconds, 60);
        assert!(req.extra.is_some());
    }

    #[test]
    fn option_renders_mainnet_requirements() {
        let option = PaymentOption::new(KITE_MAINNET, "$0.001");
        let req = option.to_requirements(PAY_TO).unwrap();
        assert_eq!(req.network, KITE_MAINNET.network);
        assert_eq!(req.asset, KITE_MAINNET.asset_address);
    }

    #[test]
    fn decimals_are_chain_specific() {
        // 0.001 USDC on mainnet (6 decimals) = 1000 atomic units.
        let main = PaymentOption::new(KITE_MAINNET, "0.001")
            .to_requirements(PAY_TO)
            .unwrap();
        assert_eq!(main.amount, "1000");
        // 0.001 pieUSD on testnet (18 decimals) = 10^15 atomic units.
        let test = PaymentOption::new(KITE_TESTNET, "0.001")
            .to_requirements(PAY_TO)
            .unwrap();
        assert_eq!(test.amount, "1000000000000000");
        assert_ne!(main.amount, test.amount);
    }

    #[test]
    fn invalid_price_in_any_option_fails_the_whole_set() {
        let options = vec![
            PaymentOption::new(KITE_TESTNET, "0.001"),
            PaymentOption::new(KITE_MAINNET, "not-a-price"),
        ];
        let err = requirements_all(&options, PAY_TO).unwrap_err();
        assert!(err.contains("invalid PRICE_USD"), "unexpected: {err}");
    }

    #[test]
    fn requirements_all_preserves_order() {
        let options = vec![
            PaymentOption::new(KITE_TESTNET, "0.001"),
            PaymentOption::new(KITE_MAINNET, "$1.50"),
        ];
        let all = requirements_all(&options, PAY_TO).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].network, KITE_TESTNET.network);
        assert_eq!(all[1].network, KITE_MAINNET.network);
    }

    fn accepted_for(req: &PaymentRequirements) -> PaymentRequirements {
        req.clone()
    }

    #[test]
    fn matches_the_first_of_several_options() {
        let all = requirements_all(
            &[
                PaymentOption::new(KITE_TESTNET, "0.001"),
                PaymentOption::new(KITE_MAINNET, "$1.50"),
            ],
            PAY_TO,
        )
        .unwrap();
        let chosen = accepted_for(&all[0]);
        let matched = find_matching_requirements(&chosen, &all).unwrap();
        assert_eq!(matched, &all[0]);
    }

    #[test]
    fn matches_a_later_option() {
        let all = requirements_all(
            &[
                PaymentOption::new(KITE_TESTNET, "0.001"),
                PaymentOption::new(KITE_MAINNET, "$1.50"),
            ],
            PAY_TO,
        )
        .unwrap();
        let chosen = accepted_for(&all[1]);
        let matched = find_matching_requirements(&chosen, &all).unwrap();
        assert_eq!(matched, &all[1]);
    }

    #[test]
    fn single_option_matches_exactly_like_the_old_equality_check() {
        let all = requirements_all(&[PaymentOption::new(KITE_TESTNET, "0.001")], PAY_TO).unwrap();
        let chosen = accepted_for(&all[0]);
        assert_eq!(find_matching_requirements(&chosen, &all), Some(&all[0]));

        let mut wrong_amount = all[0].clone();
        wrong_amount.amount = "1".to_owned();
        assert_eq!(find_matching_requirements(&wrong_amount, &all), None);
    }

    #[test]
    fn a_checksummed_address_still_matches_the_advertised_option() {
        // The single-option gate already compares asset/pay_to case
        // insensitively; a client that echoes EIP-55 casing must not be told
        // "no matching payment requirements" for an option the server itself
        // advertised.
        let all = requirements_all(&[PaymentOption::new(KITE_TESTNET, "0.001")], PAY_TO).unwrap();
        let mut chosen = all[0].clone();
        chosen.asset = all[0].asset.to_uppercase().replace("0X", "0x");
        chosen.pay_to = all[0].pay_to.to_uppercase();
        assert_eq!(find_matching_requirements(&chosen, &all), Some(&all[0]));
    }

    #[test]
    fn a_different_address_still_does_not_match() {
        // Case folding must not turn into address folding.
        let all = requirements_all(&[PaymentOption::new(KITE_TESTNET, "0.001")], PAY_TO).unwrap();
        let mut wrong_asset = all[0].clone();
        wrong_asset.asset = "0xdeadbeef".to_owned();
        assert_eq!(find_matching_requirements(&wrong_asset, &all), None);

        let mut wrong_pay_to = all[0].clone();
        wrong_pay_to.pay_to = "0xDifferenTPayTo".to_owned();
        assert_eq!(find_matching_requirements(&wrong_pay_to, &all), None);

        // Amount and network stay exact: case folding is for addresses only.
        let mut wrong_network = all[0].clone();
        wrong_network.network = all[0].network.to_uppercase();
        assert_eq!(find_matching_requirements(&wrong_network, &all), None);
    }

    #[test]
    fn no_match_returns_none() {
        let all = requirements_all(&[PaymentOption::new(KITE_TESTNET, "0.001")], PAY_TO).unwrap();
        let mut foreign = all[0].clone();
        foreign.network = "eip155:1".to_owned();
        assert_eq!(find_matching_requirements(&foreign, &all), None);
    }

    #[test]
    fn empty_options_never_match() {
        let req = PaymentOption::new(KITE_TESTNET, "0.001")
            .to_requirements(PAY_TO)
            .unwrap();
        assert_eq!(find_matching_requirements(&req, &[]), None);
    }

    #[test]
    fn advisory_fields_do_not_block_matching() {
        // TS-SDK semantics: max_timeout_seconds is a server suggestion the
        // client may cap, and extra is server-derived metadata echoed back —
        // neither participates in the match.
        let all = requirements_all(&[PaymentOption::new(KITE_TESTNET, "0.001")], PAY_TO).unwrap();
        let mut chosen = all[0].clone();
        chosen.max_timeout_seconds = 5;
        chosen.extra = Some(json!({ "name": "something-else" }));
        assert_eq!(find_matching_requirements(&chosen, &all), Some(&all[0]));

        let mut dropped = all[0].clone();
        dropped.extra = None;
        assert_eq!(find_matching_requirements(&dropped, &all), Some(&all[0]));
    }

    // ---- randomized tests ---------------------------------------------------

    use crate::test_util::Rng;

    fn random_option(rng: &mut Rng) -> PaymentRequirements {
        let hex = |rng: &mut Rng| {
            format!(
                "0x{}",
                rng.string_from(&"0123456789abcdefABCDEF".chars().collect::<Vec<_>>(), 40)
            )
        };
        PaymentRequirements {
            scheme: ["exact", "upto"][rng.index(2)].to_owned(),
            network: ["eip155:2368", "eip155:2366", "eip155:1"][rng.index(3)].to_owned(),
            amount: ["1", "1000", "10000000000000000"][rng.index(3)].to_owned(),
            asset: hex(rng),
            pay_to: hex(rng),
            max_timeout_seconds: rng.below(600),
            extra: rng
                .chance(2)
                .then(|| json!({"name": rng.hostile_string(6)})),
        }
    }

    /// Byte-wise reference for ASCII case-insensitive equality.
    fn same_ignoring_case(a: &str, b: &str) -> bool {
        a.len() == b.len()
            && a.bytes()
                .zip(b.bytes())
                .all(|(x, y)| x.eq_ignore_ascii_case(&y))
    }

    fn swap_case(value: &str) -> String {
        value
            .chars()
            .map(|c| {
                if c.is_ascii_lowercase() {
                    c.to_ascii_uppercase()
                } else {
                    c.to_ascii_lowercase()
                }
            })
            .collect()
    }

    /// The matcher compared with an obviously-correct reference: first option
    /// whose scheme/network/amount are equal and whose addresses are equal
    /// ignoring case. Timeout and `extra` never matter.
    #[test]
    fn matching_agrees_with_a_reference_on_random_option_sets() {
        let mut rng = Rng::new(0x0971);
        for round in 0..5_000 {
            let options: Vec<PaymentRequirements> = (0..1 + rng.index(5))
                .map(|_| random_option(&mut rng))
                .collect();

            let mut accepted = if rng.chance(5) {
                random_option(&mut rng)
            } else {
                options[rng.index(options.len())].clone()
            };
            // Perturb in ways that must / must not matter.
            if rng.chance(2) {
                accepted.asset = swap_case(&accepted.asset);
            }
            if rng.chance(2) {
                accepted.pay_to = swap_case(&accepted.pay_to);
            }
            if rng.chance(2) {
                accepted.max_timeout_seconds = rng.below(10_000);
            }
            if rng.chance(2) {
                accepted.extra = Some(json!({"anything": rng.hostile_string(5)}));
            }
            if rng.chance(6) {
                accepted.amount.push('0'); // changes the price: never a match
            }
            if rng.chance(6) {
                accepted.network = "eip155:2367".to_owned();
            }

            let expected = options.iter().position(|o| {
                o.scheme == accepted.scheme
                    && o.network == accepted.network
                    && o.amount == accepted.amount
                    && same_ignoring_case(&o.asset, &accepted.asset)
                    && same_ignoring_case(&o.pay_to, &accepted.pay_to)
            });
            let got = find_matching_requirements(&accepted, &options)
                .map(|found| options.iter().position(|o| std::ptr::eq(o, found)).unwrap());
            assert_eq!(got, expected, "round {round}");
        }
    }

    #[test]
    fn the_first_of_several_equivalent_options_wins_and_an_empty_set_matches_nothing() {
        let mut rng = Rng::new(3);
        let first = random_option(&mut rng);
        let mut second = first.clone();
        second.asset = swap_case(&first.asset);
        let options = vec![first.clone(), second];
        let found = find_matching_requirements(&first, &options).unwrap();
        assert!(std::ptr::eq(found, &options[0]));
        assert!(find_matching_requirements(&first, &[]).is_none());
    }

    #[test]
    fn rendering_never_panics_on_hostile_prices_and_all_or_nothing_holds() {
        let mut rng = Rng::new(11);
        for _ in 0..3_000 {
            let good = PaymentOption::new(KITE_TESTNET, "0.001");
            let bad = PaymentOption::new(KITE_MAINNET, rng.hostile_string(16));
            let outcome = requirements_all(&[good, bad.clone()], PAY_TO);
            match bad.to_requirements(PAY_TO) {
                Ok(_) => assert_eq!(outcome.unwrap().len(), 2),
                Err(_) => assert!(outcome.is_err(), "a bad option must fail the whole set"),
            }
        }
    }
}
