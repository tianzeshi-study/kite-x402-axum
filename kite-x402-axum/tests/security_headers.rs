//! Contract tests for the exported [`SecurityHeadersConfig::apply`] helper.
//!
//! `apply` is a pure, status-blind write into a `HeaderMap`: it cannot tell a
//! `402` challenge, a settled receipt, a public `/healthz` probe and a static
//! asset apart. Which responses it covers is the caller's decision, and the
//! shape of the write is what these tests pin.
//!
//! Nothing else in the workspace exercises it — `service/src/main.rs` builds
//! its own header set in `security_headers_middleware` — so this file is the
//! only executable description of the helper's behavior.

use axum::http::{header, HeaderMap, HeaderValue};
use kite_x402_axum::SecurityHeadersConfig;

/// The default configuration writes exactly these seven headers.
const DEFAULT_HEADER_NAMES: [&str; 7] = [
    "cache-control",
    "pragma",
    "referrer-policy",
    "strict-transport-security",
    "x-content-type-options",
    "x-frame-options",
    "x-xss-protection",
];

fn applied(config: &SecurityHeadersConfig) -> HeaderMap {
    let mut headers = HeaderMap::new();
    config.apply(&mut headers);
    headers
}

#[test]
fn the_default_configuration_emits_the_documented_header_set() {
    let headers = applied(&SecurityHeadersConfig::default());

    assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(headers[header::X_FRAME_OPTIONS], "DENY");
    assert_eq!(headers[header::X_XSS_PROTECTION], "0");
    assert_eq!(headers[header::REFERRER_POLICY], "no-referrer");
    assert_eq!(
        headers[header::STRICT_TRANSPORT_SECURITY],
        "max-age=31536000; includeSubDomains"
    );
    assert_eq!(
        headers[header::CACHE_CONTROL],
        "no-store, no-cache, must-revalidate"
    );
    assert_eq!(headers[header::PRAGMA], "no-cache");
}

#[test]
fn the_default_configuration_writes_nothing_else() {
    let headers = applied(&SecurityHeadersConfig::default());
    let mut names: Vec<&str> = headers.keys().map(|name| name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(names, DEFAULT_HEADER_NAMES);
    // In particular it does not invent a CSP: that is the service's job.
    assert!(!headers.contains_key(header::CONTENT_SECURITY_POLICY));
}

#[test]
fn every_switch_is_independent() {
    let all_off = SecurityHeadersConfig {
        content_type_options: false,
        frame_options: None,
        xss_protection: None,
        referrer_policy: None,
        hsts_max_age_secs: None,
        prevent_receipt_caching: false,
    };
    assert!(
        applied(&all_off).is_empty(),
        "a fully disabled config must write no headers"
    );

    // Turning exactly one field back on writes exactly one header.
    let only_nosniff = SecurityHeadersConfig {
        content_type_options: true,
        ..all_off.clone()
    };
    let headers = applied(&only_nosniff);
    assert_eq!(headers.len(), 1);
    assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");

    let only_caching = SecurityHeadersConfig {
        prevent_receipt_caching: true,
        ..all_off
    };
    let headers = applied(&only_caching);
    assert_eq!(headers.len(), 2);
    assert_eq!(
        headers[header::CACHE_CONTROL],
        "no-store, no-cache, must-revalidate"
    );
    assert_eq!(headers[header::PRAGMA], "no-cache");
}

#[test]
fn configured_values_are_written_verbatim() {
    let config = SecurityHeadersConfig {
        content_type_options: false,
        frame_options: Some("SAMEORIGIN".to_owned()),
        xss_protection: Some("1; mode=block".to_owned()),
        referrer_policy: Some("strict-origin-when-cross-origin".to_owned()),
        hsts_max_age_secs: Some(0),
        prevent_receipt_caching: false,
    };
    let headers = applied(&config);
    assert_eq!(headers[header::X_FRAME_OPTIONS], "SAMEORIGIN");
    assert_eq!(headers[header::X_XSS_PROTECTION], "1; mode=block");
    assert_eq!(
        headers[header::REFERRER_POLICY],
        "strict-origin-when-cross-origin"
    );
    // `max-age=0` is how an operator turns HSTS off from the config side.
    assert_eq!(
        headers[header::STRICT_TRANSPORT_SECURITY],
        "max-age=0; includeSubDomains"
    );
}

#[test]
fn an_extreme_max_age_still_produces_a_valid_header_value() {
    let config = SecurityHeadersConfig {
        hsts_max_age_secs: Some(u64::MAX),
        ..SecurityHeadersConfig::default()
    };
    let value = &applied(&config)[header::STRICT_TRANSPORT_SECURITY];
    assert_eq!(value, "max-age=18446744073709551615; includeSubDomains");
    assert!(HeaderValue::from_str(value.to_str().unwrap()).is_ok());
}

#[test]
fn a_value_with_control_characters_is_dropped_and_the_rest_is_still_applied() {
    // `http` rejects bytes below `0x20` and `0x7f` in a header value, so a
    // mistyped value silently produces *no* header rather than an error. That
    // is also what keeps a config value from injecting a second header line.
    // The helper has no error channel; a caller that needs one must validate
    // its configuration before reaching this point.
    for unusable in [
        "DENY\r\nX-Injected: 1",
        "DENY\nX-Injected: 1",
        "DENY\rX-Injected: 1",
        "DENY\u{0}",
        "DENY\u{1f}",
        "DENY\u{7f}",
    ] {
        let config = SecurityHeadersConfig {
            frame_options: Some(unusable.to_owned()),
            xss_protection: Some(unusable.to_owned()),
            referrer_policy: Some(unusable.to_owned()),
            ..SecurityHeadersConfig::default()
        };
        let headers = applied(&config);
        assert!(
            !headers.contains_key(header::X_FRAME_OPTIONS),
            "unusable X-Frame-Options {unusable:?} must be dropped, not sanitised"
        );
        assert!(
            !headers.contains_key(header::X_XSS_PROTECTION),
            "{unusable:?}"
        );
        assert!(
            !headers.contains_key(header::REFERRER_POLICY),
            "{unusable:?}"
        );
        // The fields that do not depend on the broken value still land.
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(headers[header::PRAGMA], "no-cache");
    }
}

#[test]
fn a_non_ascii_value_is_written_verbatim() {
    // `http` accepts bytes above `0x7f` as RFC 7230 `obs-text`, so a
    // non-ASCII configuration value is not dropped: only control characters
    // are. Pinned so the boundary between "dropped" and "written" stays where
    // the test above claims it is.
    let config = SecurityHeadersConfig {
        frame_options: Some("拒否".to_owned()),
        ..SecurityHeadersConfig::default()
    };
    assert_eq!(applied(&config)[header::X_FRAME_OPTIONS], "拒否");
}

#[test]
fn an_existing_cache_policy_is_replaced_not_appended_to() {
    // The payment gate appends `private` to an existing `Cache-Control`
    // (see `middleware.rs`), but this helper replaces it. Pinned here because
    // it decides whether an upstream `public, max-age=60` survives the freeze.
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=60"),
    );
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache-2"));

    SecurityHeadersConfig::default().apply(&mut headers);

    assert_eq!(
        headers[header::CACHE_CONTROL],
        "no-store, no-cache, must-revalidate"
    );
    assert_eq!(headers[header::PRAGMA], "no-cache");
}

#[test]
fn unrelated_headers_survive_the_write() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    headers.insert("vary", HeaderValue::from_static("Origin"));
    headers.insert(
        "payment-required",
        HeaderValue::from_static("fixture-challenge"),
    );

    SecurityHeadersConfig::default().apply(&mut headers);

    assert_eq!(headers[header::CONTENT_TYPE], "application/json");
    assert_eq!(headers["vary"], "Origin");
    assert_eq!(headers["payment-required"], "fixture-challenge");
}

#[test]
fn a_disabled_cache_freezer_leaves_an_existing_policy_alone() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=60"),
    );

    let config = SecurityHeadersConfig {
        prevent_receipt_caching: false,
        ..SecurityHeadersConfig::default()
    };
    config.apply(&mut headers);

    assert_eq!(headers[header::CACHE_CONTROL], "public, max-age=60");
    assert!(!headers.contains_key(header::PRAGMA));
    assert_eq!(headers[header::X_FRAME_OPTIONS], "DENY");
}

#[test]
fn applying_twice_leaves_one_value_per_header() {
    let config = SecurityHeadersConfig::default();
    let mut headers = HeaderMap::new();
    config.apply(&mut headers);
    let once = headers.clone();
    config.apply(&mut headers);

    assert_eq!(headers, once);
    for name in DEFAULT_HEADER_NAMES {
        assert_eq!(
            headers.get_all(name).iter().count(),
            1,
            "{name} must hold exactly one value"
        );
    }
}
