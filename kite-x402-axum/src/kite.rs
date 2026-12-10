//! Kite network constants and the `$0.001`-style price parser.
//!
//! Only the stablecoin that the Kite facilitator settles for each network is
//! listed here: the payer signs an EIP-3009 `transferWithAuthorization`, so
//! the asset must implement EIP-3009 and the EIP-712 domain (name/version)
//! must match the token contract exactly or the facilitator rejects the
//! signature. This mirrors `kite.ts` / `kite.go` field for field — leave it
//! as is.

use serde_json::{json, Value};
use thiserror::Error;

/// Errors from resolving a `KITE_NETWORK` name or parsing a `PRICE_USD` value.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum KiteError {
    /// `KITE_NETWORK` was set to something other than `mainnet` or `testnet`.
    #[error("unknown KITE_NETWORK {0:?} (want mainnet or testnet)")]
    UnknownNetwork(String),
    /// The price string was not a plain positive decimal (no `$`, no
    /// scientific notation, no sign).
    #[error("price must be a positive decimal, got {0:?}")]
    InvalidPrice(String),
    /// The price had more fractional digits than the asset supports.
    #[error("price {price} has more than {decimals} decimals ({symbol})")]
    TooManyDecimals {
        /// The offending price string.
        price: String,
        /// Maximum number of fractional digits the asset supports.
        decimals: u32,
        /// Symbol of the asset.
        symbol: &'static str,
    },
    /// The price rounded down to zero smallest units of the asset.
    #[error("price {price} is below one unit of {symbol}")]
    BelowOneUnit {
        /// The offending price string.
        price: String,
        /// Symbol of the asset.
        symbol: &'static str,
    },
    /// The price needs more units of the asset than an EIP-3009 authorization
    /// can carry: its `value` is a uint256.
    #[error("price {price} needs {amount} units of {symbol}, more than a uint256 can hold")]
    AboveUint256 {
        /// The offending price string.
        price: String,
        /// The number of smallest units it asks for.
        amount: String,
        /// Symbol of the asset.
        symbol: &'static str,
    },
}

/// One Kite network the wrapper can charge on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KiteChain {
    /// CAIP-2 network identifier, e.g. `eip155:2366`.
    pub network: &'static str,
    /// JSON-RPC endpoint of the chain.
    pub rpc_url: &'static str,
    /// Stablecoin contract address.
    pub asset_address: &'static str,
    /// Ticker symbol of the stablecoin.
    pub asset_symbol: &'static str,
    /// Number of decimals the stablecoin uses.
    pub asset_decimals: u32,
    /// EIP-712 domain `name` of the asset contract.
    pub eip712_name: &'static str,
    /// EIP-712 domain `version` of the asset contract.
    pub eip712_version: &'static str,
}

/// Kite mainnet: Bridged USDC (USDC.e), 6 decimals.
pub const KITE_MAINNET: KiteChain = KiteChain {
    network: "eip155:2366",
    rpc_url: "https://rpc.gokite.ai",
    asset_address: "0x7aB6f3ed87C42eF0aDb67Ed95090f8bF5240149e",
    asset_symbol: "USDC.e",
    asset_decimals: 6,
    eip712_name: "Bridged USDC (Kite AI)",
    eip712_version: "2",
};

/// Kite testnet: pieUSD test stablecoin, 18 decimals. This is what a Kite
/// Passport agent in sandbox mode pays with.
pub const KITE_TESTNET: KiteChain = KiteChain {
    network: "eip155:2368",
    rpc_url: "https://rpc-testnet.gokite.ai",
    asset_address: "0x38129cf4CE5E183eFF248F42A7D345Bb1B47621A",
    asset_symbol: "pieUSD",
    asset_decimals: 18,
    eip712_name: "pieUSD",
    eip712_version: "1",
};

/// The x402 facilitator that verifies and settles payments on both Kite
/// networks. The x402 SDKs append `/verify`, `/settle` and `/supported`, so
/// the `/v2` prefix must stay in the base URL.
pub const FACILITATOR_URL: &str = "https://facilitator.pieverse.io/v2";

/// The largest number an EIP-3009 `value` can hold — a uint256 — as a
/// decimal string without leading zeros. [`KiteChain::parse_price`] refuses
/// a price that needs more units than this, and settlement reconciliation
/// refuses an authorization above it.
pub const MAX_UINT256_DECIMAL: &str =
    "115792089237316195423570985008687907853269984665640564039457584007913129639935";

/// Resolves the `KITE_NETWORK` environment value (`""`/`"mainnet"` or
/// `"testnet"`) to a [`KiteChain`].
pub fn kite_chain_by_name(name: &str) -> Result<KiteChain, KiteError> {
    match name.trim() {
        "" | "mainnet" => Ok(KITE_MAINNET),
        "testnet" => Ok(KITE_TESTNET),
        other => Err(KiteError::UnknownNetwork(other.to_owned())),
    }
}

/// An asset amount ready to go on the x402 wire: an integer token-unit
/// string plus the `extra` metadata (EIP-712 name/version) the facilitator
/// needs to validate the signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetAmount {
    /// Asset contract address.
    pub asset: String,
    /// Amount in the asset's smallest unit, as an integer string.
    pub amount: String,
    /// Extra metadata (EIP-712 name/version) for the facilitator.
    pub extra: Value,
}

impl KiteChain {
    /// Parses a `"0.001"`-or-`"$0.001"`-style USD price into integer token
    /// units for this chain's stablecoin, pinning the EIP-712 domain the
    /// facilitator expects.
    ///
    /// Does integer string math (no floats) to avoid rounding, like
    /// `kite.ts`'s `kiteMoneyParser`: at most [`KiteChain::asset_decimals`]
    /// fractional digits, no scientific notation, no sign, and the result
    /// at least one smallest unit of the asset and at most
    /// [`MAX_UINT256_DECIMAL`] of them. An EIP-3009 `value` cannot carry
    /// more, so a larger price could be advertised but never paid.
    pub fn parse_price(&self, price_usd: &str) -> Result<AssetAmount, KiteError> {
        let trimmed = price_usd.trim();
        let text = trimmed.strip_prefix('$').unwrap_or(trimmed);

        if !is_plain_positive_decimal(text) {
            return Err(KiteError::InvalidPrice(price_usd.to_owned()));
        }

        let (whole, frac) = match text.split_once('.') {
            Some((w, f)) => (w, f),
            None => (text, ""),
        };

        if frac.len() as u32 > self.asset_decimals {
            return Err(KiteError::TooManyDecimals {
                price: text.to_owned(),
                decimals: self.asset_decimals,
                symbol: self.asset_symbol,
            });
        }

        let pad = self.asset_decimals as usize - frac.len();
        let mut digits = String::with_capacity(whole.len() + frac.len() + pad);
        digits.push_str(whole);
        digits.push_str(frac);
        digits.extend(std::iter::repeat_n('0', pad));

        let units = digits.trim_start_matches('0');
        let units = if units.is_empty() { "0" } else { units };

        if units == "0" {
            return Err(KiteError::BelowOneUnit {
                price: price_usd.to_owned(),
                symbol: self.asset_symbol,
            });
        }

        // `units` has no leading zeros, so the longer string is the larger
        // number, and two of the same length compare digit by digit.
        if units.len() > MAX_UINT256_DECIMAL.len()
            || (units.len() == MAX_UINT256_DECIMAL.len() && units > MAX_UINT256_DECIMAL)
        {
            return Err(KiteError::AboveUint256 {
                price: price_usd.to_owned(),
                amount: units.to_owned(),
                symbol: self.asset_symbol,
            });
        }

        Ok(AssetAmount {
            asset: self.asset_address.to_owned(),
            amount: units.to_owned(),
            extra: json!({ "name": self.eip712_name, "version": self.eip712_version }),
        })
    }
}

/// `^\d+(\.\d+)?$` without pulling in the `regex` crate: digits, at most one
/// `.`, no leading `.`, no trailing `.`, no sign, no scientific notation.
fn is_plain_positive_decimal(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let mut seen_dot = false;
    let mut has_digit = false;
    for (i, c) in s.chars().enumerate() {
        if c == '.' {
            if seen_dot || i == 0 {
                return false;
            }
            seen_dot = true;
        } else if c.is_ascii_digit() {
            has_digit = true;
        } else {
            return false;
        }
    }
    has_digit && !s.ends_with('.')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_known_networks() {
        assert_eq!(kite_chain_by_name("").unwrap(), KITE_MAINNET);
        assert_eq!(kite_chain_by_name("mainnet").unwrap(), KITE_MAINNET);
        assert_eq!(kite_chain_by_name("testnet").unwrap(), KITE_TESTNET);
    }

    #[test]
    fn rejects_unknown_network() {
        let err = kite_chain_by_name("devnet").unwrap_err();
        assert_eq!(err, KiteError::UnknownNetwork("devnet".to_owned()));
    }

    #[test]
    fn parses_mainnet_price_to_six_decimals() {
        let amount = KITE_MAINNET.parse_price("0.001").unwrap();
        assert_eq!(amount.amount, "1000");
        assert_eq!(amount.asset, KITE_MAINNET.asset_address);
        assert_eq!(amount.extra["name"], "Bridged USDC (Kite AI)");
        assert_eq!(amount.extra["version"], "2");
    }

    #[test]
    fn parses_dollar_prefixed_price() {
        let amount = KITE_MAINNET.parse_price("$0.05").unwrap();
        assert_eq!(amount.amount, "50000");
    }

    #[test]
    fn parses_testnet_price_to_eighteen_decimals() {
        let amount = KITE_TESTNET.parse_price("0.001").unwrap();
        assert_eq!(amount.amount, "1000000000000000");
        assert_eq!(amount.extra["name"], "pieUSD");
        assert_eq!(amount.extra["version"], "1");
    }

    #[test]
    fn parses_whole_dollar_amount() {
        let amount = KITE_MAINNET.parse_price("2").unwrap();
        assert_eq!(amount.amount, "2000000");
    }

    #[test]
    fn rejects_too_many_decimals() {
        let err = KITE_MAINNET.parse_price("0.0000001").unwrap_err();
        assert!(matches!(err, KiteError::TooManyDecimals { .. }));
    }

    #[test]
    fn rejects_zero() {
        let err = KITE_MAINNET.parse_price("0").unwrap_err();
        assert!(matches!(err, KiteError::BelowOneUnit { .. }));
    }

    #[test]
    fn rejects_amount_below_one_unit() {
        // 0.0000001 has 7 decimals > 6, so this is TooManyDecimals; use an
        // in-range-but-truncates-to-zero case instead: none exists at
        // exactly 6 decimals since any nonzero 6-decimal fraction is >= 1
        // unit. Zero itself is the below-one-unit case, covered above.
        let err = KITE_MAINNET.parse_price("0.000000").unwrap_err();
        assert!(matches!(err, KiteError::BelowOneUnit { .. }));
    }

    #[test]
    fn rejects_negative_and_malformed_input() {
        for bad in ["-1", "1e10", "abc", "1.2.3", ".5", "5.", ""] {
            assert!(
                KITE_MAINNET.parse_price(bad).is_err(),
                "expected {bad:?} to be rejected"
            );
        }
    }

    // ---- additional coverage ------------------------------------------------

    #[test]
    fn network_name_is_trimmed_but_case_sensitive() {
        assert_eq!(kite_chain_by_name("  testnet\n").unwrap(), KITE_TESTNET);
        assert_eq!(kite_chain_by_name("   ").unwrap(), KITE_MAINNET); // blank == default
        for bad in ["Mainnet", "TESTNET", "main", "test-net", "eip155:2366"] {
            assert_eq!(
                kite_chain_by_name(bad).unwrap_err(),
                KiteError::UnknownNetwork(bad.to_owned()),
                "{bad}"
            );
        }
    }

    #[test]
    fn chain_constants_are_internally_consistent() {
        for chain in [KITE_MAINNET, KITE_TESTNET] {
            assert!(chain.network.starts_with("eip155:"));
            assert!(chain.network["eip155:".len()..].parse::<u64>().is_ok());
            assert!(chain.rpc_url.starts_with("https://"));
            assert_eq!(chain.asset_address.len(), 42, "{}", chain.asset_address);
            assert!(chain.asset_address.starts_with("0x"));
            assert!(chain.asset_address[2..]
                .chars()
                .all(|c| c.is_ascii_hexdigit()));
            assert!(!chain.eip712_name.is_empty() && !chain.eip712_version.is_empty());
        }
        assert_ne!(KITE_MAINNET.network, KITE_TESTNET.network);
        assert_ne!(KITE_MAINNET.asset_address, KITE_TESTNET.asset_address);
        assert_eq!(
            (KITE_MAINNET.asset_decimals, KITE_TESTNET.asset_decimals),
            (6, 18)
        );
        assert_eq!(KITE_MAINNET.network, "eip155:2366");
        assert_eq!(KITE_TESTNET.network, "eip155:2368");
    }

    #[test]
    fn facilitator_url_keeps_its_version_prefix() {
        assert!(FACILITATOR_URL.starts_with("https://"));
        assert!(
            FACILITATOR_URL.ends_with("/v2"),
            "the SDKs append /verify to this base"
        );
    }

    #[test]
    fn parses_at_the_smallest_representable_unit() {
        assert_eq!(KITE_MAINNET.parse_price("0.000001").unwrap().amount, "1");
        assert_eq!(
            KITE_TESTNET
                .parse_price("0.000000000000000001")
                .unwrap()
                .amount,
            "1"
        );
    }

    #[test]
    fn accepts_exactly_the_maximum_number_of_decimals_and_no_more() {
        assert!(KITE_MAINNET.parse_price("1.123456").is_ok());
        assert!(matches!(
            KITE_MAINNET.parse_price("1.1234567").unwrap_err(),
            KiteError::TooManyDecimals {
                decimals: 6,
                symbol: "USDC.e",
                ..
            }
        ));
        assert!(KITE_TESTNET.parse_price("1.123456789012345678").is_ok());
        assert!(matches!(
            KITE_TESTNET
                .parse_price("1.1234567890123456789")
                .unwrap_err(),
            KiteError::TooManyDecimals {
                decimals: 18,
                symbol: "pieUSD",
                ..
            }
        ));
    }

    #[test]
    fn trailing_zero_decimals_beyond_the_limit_are_still_too_many() {
        // "0.0000010" has 7 fractional digits even though the last is zero.
        assert!(matches!(
            KITE_MAINNET.parse_price("0.0000010").unwrap_err(),
            KiteError::TooManyDecimals { .. }
        ));
    }

    #[test]
    fn integer_math_has_no_float_rounding_errors() {
        // 0.1 + 0.2 style trouble: these would be off by one ulp as f64 * 1e18.
        assert_eq!(
            KITE_TESTNET.parse_price("0.3").unwrap().amount,
            "300000000000000000"
        );
        assert_eq!(
            KITE_TESTNET.parse_price("0.1").unwrap().amount,
            "100000000000000000"
        );
        assert_eq!(
            KITE_TESTNET.parse_price("19.99").unwrap().amount,
            "19990000000000000000"
        );
        assert_eq!(KITE_MAINNET.parse_price("0.07").unwrap().amount, "70000");
    }

    #[test]
    fn huge_values_do_not_overflow() {
        let big = "123456789012345678901234567890";
        assert_eq!(
            KITE_MAINNET.parse_price(big).unwrap().amount,
            format!("{big}000000")
        );
    }

    #[test]
    fn leading_zeros_are_normalised() {
        assert_eq!(KITE_MAINNET.parse_price("007").unwrap().amount, "7000000");
        assert_eq!(KITE_MAINNET.parse_price("0.5").unwrap().amount, "500000");
        assert_eq!(KITE_MAINNET.parse_price("00.000001").unwrap().amount, "1");
    }

    #[test]
    fn surrounding_whitespace_is_trimmed_but_inner_whitespace_is_not() {
        assert_eq!(
            KITE_MAINNET.parse_price("  0.5  ").unwrap().amount,
            "500000"
        );
        assert_eq!(KITE_MAINNET.parse_price(" $0.5 ").unwrap().amount, "500000");
        for bad in ["$ 0.5", "0. 5", "1 000", "$\t1"] {
            assert!(
                matches!(
                    KITE_MAINNET.parse_price(bad),
                    Err(KiteError::InvalidPrice(_))
                ),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn rejects_lookalike_and_non_decimal_numerals() {
        for bad in [
            "$",
            "$$1",
            "$-1",
            "+1",
            "1e3",
            "1E3",
            "0x10",
            "1_000",
            "1,5",
            "1.5.0",
            "١٢٣",
            "１２３",
            "NaN",
            "inf",
            "--1",
            "1.",
            ".",
            "..",
            "0..1",
            "1/2",
        ] {
            assert!(
                matches!(
                    KITE_MAINNET.parse_price(bad),
                    Err(KiteError::InvalidPrice(_))
                ),
                "expected InvalidPrice for {bad:?}"
            );
        }
    }

    #[test]
    fn errors_carry_the_original_input() {
        assert_eq!(
            KITE_MAINNET.parse_price("$abc").unwrap_err(),
            KiteError::InvalidPrice("$abc".to_owned())
        );
        assert_eq!(
            KITE_MAINNET.parse_price("$0").unwrap_err(),
            KiteError::BelowOneUnit {
                price: "$0".to_owned(),
                symbol: "USDC.e"
            }
        );
        // TooManyDecimals reports the text *after* the '$' is removed.
        assert_eq!(
            KITE_MAINNET.parse_price("$0.0000001").unwrap_err(),
            KiteError::TooManyDecimals {
                price: "0.0000001".to_owned(),
                decimals: 6,
                symbol: "USDC.e"
            }
        );
    }

    #[test]
    fn error_messages_are_human_readable() {
        assert_eq!(
            KiteError::UnknownNetwork("devnet".into()).to_string(),
            "unknown KITE_NETWORK \"devnet\" (want mainnet or testnet)"
        );
        assert_eq!(
            KiteError::InvalidPrice("x".into()).to_string(),
            "price must be a positive decimal, got \"x\""
        );
        assert_eq!(
            KiteError::TooManyDecimals {
                price: "0.1234567".into(),
                decimals: 6,
                symbol: "USDC.e"
            }
            .to_string(),
            "price 0.1234567 has more than 6 decimals (USDC.e)"
        );
        assert_eq!(
            KiteError::BelowOneUnit {
                price: "0".into(),
                symbol: "pieUSD"
            }
            .to_string(),
            "price 0 is below one unit of pieUSD"
        );
    }

    #[test]
    fn asset_amount_carries_the_eip712_domain_the_facilitator_needs() {
        let a = KITE_TESTNET.parse_price("1").unwrap();
        assert_eq!(a.asset, KITE_TESTNET.asset_address);
        assert_eq!(
            a.extra,
            serde_json::json!({ "name": "pieUSD", "version": "1" })
        );
        assert_eq!(a.amount, "1000000000000000000");
    }

    #[test]
    fn plain_decimal_predicate_edge_cases() {
        for ok in ["0", "1", "10", "0.1", "10.01", "000", "0.000"] {
            assert!(is_plain_positive_decimal(ok), "{ok}");
        }
        for bad in ["", ".", "1.", ".1", "1.1.1", "a", "1a", "-1", " 1", "1 "] {
            assert!(!is_plain_positive_decimal(bad), "{bad:?}");
        }
    }

    /// `units` with its decimal point `decimals` digits from the right.
    fn price_of(units: &str, decimals: usize) -> String {
        format!(
            "{}.{}",
            &units[..units.len() - decimals],
            &units[units.len() - decimals..]
        )
    }

    /// `digits` plus one, as a decimal string.
    fn plus_one(digits: &str) -> String {
        let mut bytes = digits.as_bytes().to_vec();
        for byte in bytes.iter_mut().rev() {
            if *byte == b'9' {
                *byte = b'0';
            } else {
                *byte += 1;
                return String::from_utf8(bytes).expect("digits");
            }
        }
        unreachable!("the caller passes a number below its maximum")
    }

    #[test]
    fn accepts_a_price_up_to_the_uint256_maximum_and_no_more() {
        // EIP-3009's `value` is a uint256: a price that needs more units than
        // it can hold could be advertised, but never paid.
        let max = MAX_UINT256_DECIMAL;
        for chain in [KITE_MAINNET, KITE_TESTNET] {
            let decimals = chain.asset_decimals as usize;
            let at_most = chain
                .parse_price(&price_of(max, decimals))
                .expect("the maximum itself is payable");
            assert_eq!(at_most.amount, max, "{}", chain.asset_symbol);

            let err = chain
                .parse_price(&price_of(&plus_one(max), decimals))
                .unwrap_err();
            assert!(
                matches!(err, KiteError::AboveUint256 { ref amount, symbol, .. }
                    if *amount == plus_one(max) && symbol == chain.asset_symbol),
                "{}: one unit above the maximum, got {err}",
                chain.asset_symbol
            );
        }

        let absurd = format!("1{}", "0".repeat(78));
        let err = KITE_MAINNET.parse_price(&absurd).unwrap_err();
        assert!(matches!(err, KiteError::AboveUint256 { .. }), "{err}");
        assert!(
            err.to_string().contains("more than a uint256 can hold"),
            "{err}"
        );
    }

    // ---- randomized tests ---------------------------------------------------

    use crate::test_util::Rng;

    const DIGITS: &[char] = &['0', '1', '2', '3', '4', '5', '6', '7', '8', '9'];

    /// Independent reference for 18-decimal assets, valid while the whole part
    /// has at most 20 digits (so the result fits in `u128`).
    fn reference_units(whole: &str, frac: &str) -> u128 {
        let whole: u128 = if whole.is_empty() {
            0
        } else {
            whole.parse().unwrap()
        };
        let mut frac = frac.to_owned();
        while frac.len() < 18 {
            frac.push('0');
        }
        whole * 10u128.pow(18) + frac.parse::<u128>().unwrap()
    }

    #[test]
    fn price_parsing_matches_an_integer_reference_on_random_decimals() {
        let mut rng = Rng::new(0xD1CE);
        for round in 0..20_000 {
            let whole_len = 1 + rng.index(20);
            let whole = rng.string_from(DIGITS, whole_len);
            let has_frac = rng.chance(2);
            let frac_len = if has_frac { 1 + rng.index(18) } else { 0 };
            let frac = rng.string_from(DIGITS, frac_len);
            let mut text = if has_frac {
                format!("{whole}.{frac}")
            } else {
                whole.clone()
            };
            if rng.chance(4) {
                text = format!("${text}");
            }
            if rng.chance(4) {
                text = format!("  {text}\t");
            }

            let expected = reference_units(&whole, &frac);
            match KITE_TESTNET.parse_price(&text) {
                Ok(amount) => {
                    assert_ne!(
                        expected, 0,
                        "round {round}: {text:?} must be below one unit"
                    );
                    assert_eq!(
                        amount.amount,
                        expected.to_string(),
                        "round {round}: {text:?}"
                    );
                    assert!(!amount.amount.starts_with('0'), "no leading zeros");
                }
                Err(KiteError::BelowOneUnit { .. }) => {
                    assert_eq!(expected, 0, "round {round}: {text:?}");
                }
                Err(other) => panic!("round {round}: {text:?} rejected: {other}"),
            }
        }
    }

    #[test]
    fn price_parsing_rejects_everything_that_is_not_a_plain_decimal() {
        let mut rng = Rng::new(0xBAD);
        for _ in 0..30_000 {
            let text = rng.hostile_string(24);
            let trimmed = text.trim();
            let body = trimmed.strip_prefix('$').unwrap_or(trimmed);
            let plain = !body.is_empty()
                && body.chars().all(|c| c.is_ascii_digit() || c == '.')
                && body.matches('.').count() <= 1
                && !body.starts_with('.')
                && !body.ends_with('.')
                && body.chars().any(|c| c.is_ascii_digit());
            let result = KITE_TESTNET.parse_price(&text);
            if !plain {
                assert!(
                    matches!(result, Err(KiteError::InvalidPrice(_))),
                    "{text:?} should be InvalidPrice, got {result:?}"
                );
            }
        }
        for bad in [
            "１２", "1,5", "1e3", "0x10", "+1", "-1", "1_000", ".5", "5.", "..", "1..2", "$$1",
            "$ 1", "1 2", "٣", "१", "1\u{0}",
        ] {
            assert!(
                matches!(
                    KITE_TESTNET.parse_price(bad),
                    Err(KiteError::InvalidPrice(_))
                ),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn price_parsing_has_exact_decimal_and_uint256_boundaries() {
        // 19 decimals is one too many; 18 is fine.
        assert!(matches!(
            KITE_TESTNET.parse_price("0.0000000000000000001"),
            Err(KiteError::TooManyDecimals { .. })
        ));
        assert_eq!(
            KITE_TESTNET
                .parse_price("0.000000000000000001")
                .unwrap()
                .amount,
            "1"
        );
        assert!(matches!(
            KITE_TESTNET.parse_price("0.000000000000000000"),
            Err(KiteError::BelowOneUnit { .. })
        ));

        // The largest representable price is exactly 2^256 - 1 smallest units.
        let max = MAX_UINT256_DECIMAL;
        let (whole, frac) = max.split_at(max.len() - 18);
        let exact = format!("{whole}.{frac}");
        assert_eq!(KITE_TESTNET.parse_price(&exact).unwrap().amount, max);

        let mut above = max.as_bytes().to_vec();
        *above.last_mut().unwrap() += 1; // ...935 -> ...936
        let above = String::from_utf8(above).unwrap();
        let (whole, frac) = above.split_at(above.len() - 18);
        assert!(matches!(
            KITE_TESTNET.parse_price(&format!("{whole}.{frac}")),
            Err(KiteError::AboveUint256 { .. })
        ));
        // Plenty of digits: still an error, never a panic or overflow.
        assert!(matches!(
            KITE_TESTNET.parse_price(&"9".repeat(500)),
            Err(KiteError::AboveUint256 { .. })
        ));
        // Leading zeros do not count towards the size.
        let padded = format!("{}{}", "0".repeat(300), "1");
        assert_eq!(
            KITE_TESTNET.parse_price(&padded).unwrap().amount,
            format!("1{}", "0".repeat(18))
        );
    }
}
