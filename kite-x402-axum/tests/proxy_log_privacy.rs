//! URL metadata in diagnostics must not expose credentials or query values.
//!
//! `UpstreamConfig` derives `Debug`, which is commonly logged when an upstream
//! request fails. These tests pin down the privacy contract for that output:
//! userinfo, query values, and fragments must never be echoed back, and invalid
//! URLs must not be reflected verbatim either.
use kite_x402_axum::proxy::UpstreamConfig;

/// Builds the `Debug` representation of an `UpstreamConfig` pointing at `base_url`.
///
/// Uses an empty `auth_value` so the tests focus purely on how the configured
/// URL is rendered in diagnostics.
fn debug_config(base_url: &str) -> String {
    format!(
        "{:?}",
        UpstreamConfig {
            http: reqwest::Client::new(),
            base_url: base_url.to_owned(),
            auth_header: "X-Api-Key".to_owned(),
            auth_value: String::new(),
        }
    )
}

#[test]
fn debug_query_config_omits_userinfo_query_and_fragment() {
    let output = debug_config("https://query-privacy-fixture:query-privacy-fixture@api.example/base?token=query-privacy-fixture#query-privacy-fixture");
    assert!(
        !output.contains("query-privacy-fixture"),
        "configured URL leaked into Debug output"
    );
    // Only the scheme, host, and path should survive redaction.
    assert!(output.contains("https://api.example/base"));
}

#[test]
fn debug_query_invalid_config_does_not_echo_arbitrary_input() {
    // The fixture string is intentionally not a valid HTTP URL; the sentinel
    // value must not be reflected back regardless of parse failure.
    let output = debug_config("not an http URL query-privacy-fixture");
    assert!(
        !output.contains("query-privacy-fixture"),
        "invalid configured URL leaked into Debug output"
    );
    assert!(output.contains("invalid URL"));
}
