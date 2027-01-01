//! Environment configuration for webhook delivery.
//!
//! | Variable | Default | Meaning |
//! |---|---|---|
//! | `WEBHOOK_URLS` | unset (off) | Comma-separated `http(s)` endpoints that receive payment events. |
//! | `WEBHOOK_SECRET` | unset | HMAC-SHA256 signing secret, at least 16 characters. |
//! | `WEBHOOK_MAX_RETRIES` | `5` | Retries after the first attempt, `0..=20`. |

use kite_x402_axum::WebhookConfig;

/// Most webhook targets accepted, to bound per-event queue fan-out.
const MAX_TARGETS: usize = 16;
const MIN_SECRET_LEN: usize = 16;
const MAX_RETRIES_LIMIT: u32 = 20;
const DEFAULT_MAX_RETRIES: u32 = 5;

/// Validated webhook settings.
#[derive(PartialEq, Eq)]
pub(crate) struct WebhookSettings {
    pub(crate) urls: Vec<String>,
    pub(crate) secret: Option<String>,
    pub(crate) max_retries: u32,
}

impl std::fmt::Debug for WebhookSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // 服务配置已校验为HTTP(S)地址；转换SDK配置前也只显示来源，不复制路径令牌。
        let origins: Vec<_> = self
            .urls
            .iter()
            .map(|value| {
                reqwest::Url::parse(value)
                    .ok()
                    .filter(|url| {
                        matches!(url.scheme(), "http" | "https") && url.host_str().is_some()
                    })
                    .map(|url| url.origin().ascii_serialization())
                    .unwrap_or_else(|| "[invalid webhook URL]".to_owned())
            })
            .collect();
        f.debug_struct("WebhookSettings")
            .field("target_origins", &origins)
            .field("secret", &self.secret.as_ref().map(|_| "[REDACTED]"))
            .field("max_retries", &self.max_retries)
            .finish()
    }
}

impl WebhookSettings {
    /// Loads webhook settings from the process environment.
    ///
    /// Only an absent variable counts as unset. A non-Unicode value must fail
    /// startup: ignoring it could disable signing or webhook delivery entirely.
    pub(crate) fn from_env() -> Result<Option<Self>, String> {
        Self::from_env_lookup(|key| std::env::var(key))
    }

    fn from_env_lookup(
        lookup: impl Fn(&str) -> Result<String, std::env::VarError>,
    ) -> Result<Option<Self>, String> {
        let mut values = std::collections::HashMap::new();
        for key in ["WEBHOOK_URLS", "WEBHOOK_SECRET", "WEBHOOK_MAX_RETRIES"] {
            match lookup(key) {
                Ok(value) => {
                    values.insert(key, value);
                }
                Err(std::env::VarError::NotPresent) => {}
                Err(std::env::VarError::NotUnicode(_)) => {
                    return Err(format!("{key} must be valid Unicode"));
                }
            }
        }
        Self::from_lookup(|key| values.get(key).cloned())
    }

    /// Reads and validates the settings through `lookup` (normally the process
    /// environment). `Ok(None)` means webhooks are off. Any present-but-invalid
    /// value is an error rather than being ignored, so a typo cannot silently
    /// disable delivery or weaken signing.
    pub(crate) fn from_lookup(
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<Option<Self>, String> {
        let get = |key: &str| {
            lookup(key)
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };

        let Some(raw_urls) = get("WEBHOOK_URLS") else {
            for key in ["WEBHOOK_SECRET", "WEBHOOK_MAX_RETRIES"] {
                if get(key).is_some() {
                    return Err(format!("{key} is set but WEBHOOK_URLS is not"));
                }
            }
            return Ok(None);
        };

        let mut urls: Vec<String> = Vec::new();
        for entry in raw_urls.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let parsed = reqwest::Url::parse(entry)
                .map_err(|_| "WEBHOOK_URLS must contain valid http(s) URLs".to_owned())?;
            if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
                return Err("WEBHOOK_URLS must contain valid http(s) URLs".into());
            }
            let normalized = parsed.to_string();
            if !urls.contains(&normalized) {
                urls.push(normalized);
            }
        }
        if urls.is_empty() {
            return Err("WEBHOOK_URLS must contain at least one URL".into());
        }
        if urls.len() > MAX_TARGETS {
            return Err(format!("WEBHOOK_URLS accepts at most {MAX_TARGETS} URLs"));
        }

        let secret = get("WEBHOOK_SECRET");
        if let Some(secret) = &secret {
            if secret.chars().count() < MIN_SECRET_LEN {
                return Err(format!(
                    "WEBHOOK_SECRET must be at least {MIN_SECRET_LEN} characters"
                ));
            }
        }

        let max_retries = match get("WEBHOOK_MAX_RETRIES") {
            None => DEFAULT_MAX_RETRIES,
            Some(raw) => raw
                .parse::<u32>()
                .ok()
                .filter(|n| *n <= MAX_RETRIES_LIMIT)
                .ok_or_else(|| {
                    format!(
                        "WEBHOOK_MAX_RETRIES must be an integer between 0 and {MAX_RETRIES_LIMIT}"
                    )
                })?,
        };

        Ok(Some(Self {
            urls,
            secret,
            max_retries,
        }))
    }

    /// URLs that use plain `http` towards a non-loopback host: events would
    /// cross the network unencrypted. Reported as a startup warning.
    pub(crate) fn insecure_targets(&self) -> usize {
        self.urls
            .iter()
            .filter_map(|u| reqwest::Url::parse(u).ok())
            .filter(|u| {
                u.scheme() == "http"
                    && !matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))
            })
            .count()
    }

    pub(crate) fn into_config(self) -> WebhookConfig {
        WebhookConfig {
            target_urls: self.urls,
            max_retries: self.max_retries,
            signing_secret: self.secret,
            ..WebhookConfig::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[cfg(any(unix, windows))]
    fn non_unicode_value() -> std::ffi::OsString {
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let mut bytes = b"sensitive-webhook-test-value".to_vec();
            bytes.push(0xff);
            std::ffi::OsString::from_vec(bytes)
        }
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStringExt;
            let mut units: Vec<u16> = "sensitive-webhook-test-value".encode_utf16().collect();
            units.push(0xd800);
            std::ffi::OsString::from_wide(&units)
        }
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn non_unicode_webhook_environment_is_rejected_without_echoing_values() {
        let defaults = HashMap::from([
            ("WEBHOOK_URLS", "https://merchant.example/hook"),
            ("WEBHOOK_SECRET", "0123456789abcdef"),
            ("WEBHOOK_MAX_RETRIES", "2"),
        ]);
        for invalid_key in ["WEBHOOK_URLS", "WEBHOOK_SECRET", "WEBHOOK_MAX_RETRIES"] {
            for with_urls in [true, false] {
                let result = WebhookSettings::from_env_lookup(|key| {
                    if key == invalid_key {
                        Err(std::env::VarError::NotUnicode(non_unicode_value()))
                    } else if key == "WEBHOOK_URLS" && !with_urls {
                        Err(std::env::VarError::NotPresent)
                    } else {
                        defaults
                            .get(key)
                            .map(|value| (*value).to_owned())
                            .ok_or(std::env::VarError::NotPresent)
                    }
                });
                let error = result.expect_err("non-Unicode webhook setting must fail");
                assert_eq!(error, format!("{invalid_key} must be valid Unicode"));
                assert!(!error.contains("sensitive-webhook-test-value"));
            }
        }
    }

    #[test]
    fn webhook_environment_preserves_absent_blank_and_unicode_values() {
        assert_eq!(
            WebhookSettings::from_env_lookup(|_| Err(std::env::VarError::NotPresent)),
            Ok(None)
        );
        let values = HashMap::from([
            ("WEBHOOK_URLS", "https://merchant.example/hook"),
            ("WEBHOOK_SECRET", "签名密钥签名密钥签名密钥签名密钥"),
            ("WEBHOOK_MAX_RETRIES", "  "),
        ]);
        let settings = WebhookSettings::from_env_lookup(|key| {
            values
                .get(key)
                .map(|value| (*value).to_owned())
                .ok_or(std::env::VarError::NotPresent)
        })
        .unwrap()
        .unwrap();
        assert_eq!(
            settings.secret.as_deref(),
            Some("签名密钥签名密钥签名密钥签名密钥")
        );
        assert_eq!(settings.max_retries, DEFAULT_MAX_RETRIES);
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn process_environment_rejects_non_unicode_webhook_secret() {
        const CHILD: &str = "KITE_TEST_WEBHOOK_ENV_CHILD";
        if let Some(mode) = std::env::var_os(CHILD) {
            let result = WebhookSettings::from_env();
            if mode == "invalid" {
                assert_eq!(result.unwrap_err(), "WEBHOOK_SECRET must be valid Unicode");
            } else {
                let settings = result.unwrap().unwrap();
                assert_eq!(settings.secret.as_deref(), Some("0123456789abcdef"));
            }
            return;
        }
        for mode in ["invalid", "valid"] {
            let secret = if mode == "invalid" {
                non_unicode_value()
            } else {
                std::ffi::OsString::from("0123456789abcdef")
            };
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "webhooks::tests::process_environment_rejects_non_unicode_webhook_secret",
                    "--nocapture",
                ])
                .env(CHILD, mode)
                .env("WEBHOOK_URLS", "https://merchant.example/hook")
                .env("WEBHOOK_SECRET", secret)
                .env_remove("WEBHOOK_MAX_RETRIES")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success(),
                "{mode}: {stdout}\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(
                stdout.contains("1 passed"),
                "child test did not run: {stdout}"
            );
        }
    }

    fn parse(pairs: &[(&str, &str)]) -> Result<Option<WebhookSettings>, String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        WebhookSettings::from_lookup(|k| map.get(k).cloned())
    }

    #[test]
    fn webhook_debug_redacts_parsed_settings_secret() {
        let secret = ["fixture", "only", "not", "a", "deployed", "key"].join("-");
        let settings = parse(&[
            ("WEBHOOK_URLS", "https://merchant.example/hook"),
            ("WEBHOOK_SECRET", &secret),
        ])
        .unwrap()
        .unwrap();
        for output in [format!("{settings:?}"), format!("{settings:#?}")] {
            assert!(
                !output.contains(&secret),
                "parsed HMAC key appeared in Debug"
            );
            assert!(output.contains("[REDACTED]"));
            assert!(output.contains("max_retries: 5"));
        }
        let config = settings.into_config();
        assert_eq!(config.signing_secret.as_deref(), Some(secret.as_str()));
        let unsigned = parse(&[("WEBHOOK_URLS", "https://merchant.example/hook")])
            .unwrap()
            .unwrap();
        assert!(format!("{unsigned:?}").contains("secret: None"));
    }

    #[test]
    fn webhook_origin_privacy_parsed_settings_keep_only_target_origins() {
        let marker = "synthetic-webhook-target-private-value";
        let target = format!("https://{marker}:{marker}@merchant.example:8443/hooks/{marker}?token={marker}#{marker}");
        let settings = parse(&[("WEBHOOK_URLS", &target)]).unwrap().unwrap();
        let original = settings.urls.clone();
        for output in [format!("{settings:?}"), format!("{settings:#?}")] {
            assert!(
                !output.contains(marker),
                "parsed webhook URL appeared in Debug"
            );
            assert!(output.contains("https://merchant.example:8443"));
            assert!(!output.contains("/hooks/"));
            assert!(output.contains("max_retries: 5"));
        }
        assert_eq!(settings.into_config().target_urls, original);
    }

    #[test]
    fn unset_or_blank_means_off() {
        assert_eq!(parse(&[]), Ok(None));
        assert_eq!(parse(&[("WEBHOOK_URLS", "  ")]), Ok(None));
    }

    #[test]
    fn urls_are_split_trimmed_normalized_and_deduplicated() {
        let s = parse(&[(
            "WEBHOOK_URLS",
            " https://a.example/hook , https://a.example/hook,https://b.example ",
        )])
        .unwrap()
        .unwrap();
        assert_eq!(s.urls, ["https://a.example/hook", "https://b.example/"]);
        assert_eq!(s.max_retries, 5);
        assert_eq!(s.secret, None);
    }

    #[test]
    fn invalid_urls_are_rejected_without_echoing_them() {
        for bad in [
            "nope",
            "ftp://a.example",
            "file:///etc/passwd",
            "https://",
            "a.example/hook",
        ] {
            let err = parse(&[("WEBHOOK_URLS", &format!("https://ok.example,{bad}"))]).unwrap_err();
            assert_eq!(err, "WEBHOOK_URLS must contain valid http(s) URLs", "{bad}");
        }
        let err = parse(&[("WEBHOOK_URLS", "https://u:SECRET@x.example, nope")]).unwrap_err();
        assert!(!err.contains("SECRET"));
    }

    #[test]
    fn a_comma_only_list_is_an_error_and_the_target_count_is_bounded() {
        assert!(parse(&[("WEBHOOK_URLS", " , ,")]).is_err());
        let many = (0..17)
            .map(|i| format!("https://h{i}.example"))
            .collect::<Vec<_>>()
            .join(",");
        assert!(parse(&[("WEBHOOK_URLS", &many)])
            .unwrap_err()
            .contains("at most 16"));
        let ok = (0..16)
            .map(|i| format!("https://h{i}.example"))
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(
            parse(&[("WEBHOOK_URLS", &ok)]).unwrap().unwrap().urls.len(),
            16
        );
    }

    #[test]
    fn secret_must_be_long_enough_and_is_never_echoed() {
        let short = "short-secret";
        let err = parse(&[
            ("WEBHOOK_URLS", "https://a.example"),
            ("WEBHOOK_SECRET", short),
        ])
        .unwrap_err();
        assert!(err.contains("at least 16"));
        assert!(!err.contains(short));
        let ok = parse(&[
            ("WEBHOOK_URLS", "https://a.example"),
            ("WEBHOOK_SECRET", "0123456789abcdef"),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(ok.secret.as_deref(), Some("0123456789abcdef"));
    }

    #[test]
    fn max_retries_accepts_zero_to_twenty_only() {
        for (raw, ok) in [
            ("0", true),
            ("20", true),
            ("21", false),
            ("-1", false),
            ("x", false),
            ("1.5", false),
        ] {
            let r = parse(&[
                ("WEBHOOK_URLS", "https://a.example"),
                ("WEBHOOK_MAX_RETRIES", raw),
            ]);
            assert_eq!(r.is_ok(), ok, "{raw}");
        }
    }

    #[test]
    fn options_without_urls_are_a_configuration_error() {
        for key in ["WEBHOOK_SECRET", "WEBHOOK_MAX_RETRIES"] {
            let err = parse(&[(key, "0123456789abcdef")]).unwrap_err();
            assert_eq!(err, format!("{key} is set but WEBHOOK_URLS is not"));
        }
    }

    #[test]
    fn plain_http_to_remote_hosts_is_counted_but_loopback_is_not() {
        let s = parse(&[(
            "WEBHOOK_URLS",
            "http://localhost:9/h,http://127.0.0.1:9/h,http://[::1]:9/h,http://hooks.internal/h,https://ok.example",
        )])
        .unwrap()
        .unwrap();
        assert_eq!(s.insecure_targets(), 1);
    }

    #[test]
    fn settings_convert_to_a_dispatcher_config() {
        let cfg = parse(&[
            ("WEBHOOK_URLS", "https://a.example"),
            ("WEBHOOK_SECRET", "0123456789abcdef"),
            ("WEBHOOK_MAX_RETRIES", "2"),
        ])
        .unwrap()
        .unwrap()
        .into_config();
        assert_eq!(cfg.target_urls, ["https://a.example/"]);
        assert_eq!(cfg.max_retries, 2);
        assert_eq!(cfg.signing_secret.as_deref(), Some("0123456789abcdef"));
    }

    // ---- randomized tests ---------------------------------------------------

    use crate::test_util::Rng;

    fn random_url_entry(rng: &mut Rng) -> String {
        match rng.below(6) {
            0 => format!("https://h{}.example/hook", rng.below(40)),
            1 => format!(
                "http://localhost:{}/h?token=SECRETTOKEN{}",
                8000 + rng.below(5),
                rng.below(3)
            ),
            2 => format!("HTTPS://H{}.EXAMPLE:443/Hook#frag", rng.below(40)),
            3 => format!("ftp://h{}.example", rng.below(5)),
            4 => rng.hostile_string(14),
            _ => format!("https://u:SECRETPASS@h{}.example/", rng.below(3)),
        }
    }

    /// Whatever the environment holds, the parser either refuses it or returns
    /// settings that satisfy every documented limit; and error text never
    /// repeats the (possibly secret) values it was given.
    #[test]
    fn random_environments_are_refused_or_yield_settings_within_every_limit() {
        let mut rng = Rng::new(0x3E11);
        let mut accepted = 0;
        for round in 0..20_000 {
            let mut pairs: Vec<(&str, String)> = Vec::new();
            if rng.chance(8) {
                let count = rng.index(20);
                let list: Vec<String> = (0..count).map(|_| random_url_entry(&mut rng)).collect();
                pairs.push((
                    "WEBHOOK_URLS",
                    list.join(if rng.chance(2) { "," } else { " , " }),
                ));
            }
            if rng.chance(2) {
                let secret = if rng.chance(2) {
                    "0123456789abcdefSECRETVALUE".to_owned()
                } else {
                    rng.hostile_string(24)
                };
                pairs.push(("WEBHOOK_SECRET", secret));
            }
            if rng.chance(2) {
                let retries = match rng.below(4) {
                    0 => rng.below(30).to_string(),
                    1 => rng.hostile_string(5),
                    2 => format!("-{}", rng.below(5)),
                    _ => "99999999999999999999".to_owned(),
                };
                pairs.push(("WEBHOOK_MAX_RETRIES", retries));
            }
            // WEBHOOK_URLS only half the time above; make it present more often.
            if !pairs.iter().any(|(k, _)| *k == "WEBHOOK_URLS") && rng.chance(2) {
                pairs.push(("WEBHOOK_URLS", random_url_entry(&mut rng)));
            }

            let map: std::collections::HashMap<&str, String> = pairs.iter().cloned().collect();
            let result = WebhookSettings::from_lookup(|k| map.get(k).cloned());
            match result {
                Ok(None) => assert!(
                    !map.contains_key("WEBHOOK_URLS") || map["WEBHOOK_URLS"].trim().is_empty(),
                    "round {round}: URLs were silently ignored"
                ),
                Ok(Some(settings)) => {
                    accepted += 1;
                    assert!(
                        !settings.urls.is_empty() && settings.urls.len() <= 16,
                        "round {round}"
                    );
                    let unique: std::collections::HashSet<_> = settings.urls.iter().collect();
                    assert_eq!(
                        unique.len(),
                        settings.urls.len(),
                        "duplicate target survived"
                    );
                    for url in &settings.urls {
                        let parsed = reqwest::Url::parse(url).expect("stored URLs parse");
                        assert!(
                            matches!(parsed.scheme(), "http" | "https")
                                && parsed.host_str().is_some(),
                            "{url}"
                        );
                        // Normalization is idempotent.
                        assert_eq!(&parsed.to_string(), url);
                    }
                    if let Some(secret) = &settings.secret {
                        assert!(secret.chars().count() >= MIN_SECRET_LEN, "round {round}");
                    }
                    assert!(settings.max_retries <= MAX_RETRIES_LIMIT, "round {round}");
                }
                Err(message) => {
                    for secret in ["SECRETPASS", "SECRETTOKEN", "SECRETVALUE"] {
                        assert!(
                            !message.contains(secret),
                            "round {round}: error leaks a value: {message}"
                        );
                    }
                    for (key, value) in &pairs {
                        if value.len() > 3 {
                            assert!(
                                !message.contains(value.as_str()),
                                "round {round}: {key} value echoed: {message}"
                            );
                        }
                    }
                }
            }
        }
        assert!(
            accepted > 300,
            "the generator must exercise the accepting path: {accepted}"
        );
    }
}
