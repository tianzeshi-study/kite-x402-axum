//! Restricted URL representations for diagnostic metadata.
//!
//! Logs and error payloads frequently include the URL a request was aimed at.
//! Those URLs can carry credentials in the userinfo, query string, or fragment,
//! so this module exposes [`url_for_log`] as the single approved way to render
//! a request target for diagnostics.

/// Redact a request target so it is safe to emit in logs or error metadata.
///
/// The returned string keeps only the parts of the target that are useful for
/// debugging, and never echoes credential-bearing components:
///
/// * **Relative targets** (starting with `/`) keep the path only; any query
///   string or fragment is dropped.
/// * **Absolute `http`/`https` targets** keep the scheme, host, port, and path.
///   Userinfo (`user:password@`), the query string, and the fragment are
///   removed.
/// * **Anything else** — unparseable input, non-`http`/`https` schemes such as
///   `mailto:` or `ftp:`, or a URL whose userinfo cannot be cleared — yields the
///   fixed placeholder `"[invalid URL]"`. The original input is never included
///   in the placeholder, so malformed values cannot leak into logs.
///
/// Redaction operates on a freshly parsed copy of the URL, so the actual
/// request target used to perform the call is left untouched.
///
/// # Examples
///
/// ```ignore
/// assert_eq!(
///     url_for_log("https://user:pass@api.example:8443/pay?token=secret#frag"),
///     "https://api.example:8443/pay"
/// );
/// assert_eq!(url_for_log("/v1/pay?token=secret"), "/v1/pay");
/// assert_eq!(url_for_log("not a url"), "[invalid URL]");
/// ```
pub(crate) fn url_for_log(value: &str) -> String {
    if value.starts_with('/') {
        return value.split(['?', '#']).next().unwrap_or("/").to_owned();
    }
    let Ok(mut url) = reqwest::Url::parse(value) else {
        return "[invalid URL]".to_owned();
    };
    if !matches!(url.scheme(), "http" | "https")
        || url.set_username("").is_err()
        || url.set_password(None).is_err()
    {
        return "[invalid URL]".to_owned();
    }
    // 查询值、片段和用户信息可能携带凭据；只修改日志副本，不改实际请求目标。
    url.set_query(None);
    url.set_fragment(None);
    url.to_string()
}

#[cfg(test)]
mod tests {
    use super::url_for_log;

    #[test]
    fn absolute_targets_keep_the_endpoint_without_credentials() {
        assert_eq!(
            url_for_log("https://fixture:fixture@api.example:8443/pay?token=fixture#fixture"),
            "https://api.example:8443/pay"
        );
    }

    #[test]
    fn relative_targets_keep_only_the_path() {
        assert_eq!(url_for_log("/v1/pay?token=fixture#fixture"), "/v1/pay");
        assert_eq!(url_for_log("/healthz"), "/healthz");
        assert_eq!(url_for_log("/"), "/");
        assert_eq!(url_for_log("/?token=fixture#frag"), "/");
    }

    #[test]
    fn credentials_only_absolute_targets_keep_the_endpoint() {
        assert_eq!(
            url_for_log("https://fixture:fixture@api.example"),
            "https://api.example/"
        );
        assert_eq!(
            url_for_log("http://fixture@api.example:8080?token=fixture#fixture"),
            "http://api.example:8080/"
        );
    }

    #[test]
    fn unsupported_or_malformed_targets_do_not_echo_input() {
        assert_eq!(url_for_log("not an http URL fixture"), "[invalid URL]");
        assert_eq!(url_for_log("mailto:fixture@example.com"), "[invalid URL]");
        assert_eq!(url_for_log(""), "[invalid URL]");
    }

    #[test]
    fn random_urls_never_leak_credential_components() {
        let mut rng = crate::test_util::Rng::new(0x109);
        let hosts = ["a.example", "127.0.0.1:8", "[::1]", "xn--e1a.example"];
        let schemes = ["http", "https", "HTTPS", "ftp", "ws"];
        let alphabet: Vec<char> = "ab:%@. =&+".chars().collect();
        for _ in 0..5000 {
            let mut secret = || format!("zzsecret{}", rng.string_from(&alphabet, 6));
            let (user, password, query, fragment) = (secret(), secret(), secret(), secret());
            let url = format!(
                "{}://{user}:{password}@{}/pay?t={query}#{fragment}",
                schemes[rng.index(schemes.len())],
                hosts[rng.index(hosts.len())],
            );
            let logged = url_for_log(&url);
            assert!(!logged.contains("zzsecret"), "{url} -> {logged}");
        }
        for _ in 0..5000 {
            let input = format!("/{}", rng.hostile_string(30));
            assert!(!url_for_log(&input).contains(['?', '#']), "{input:?}");
            let _ = url_for_log(&rng.hostile_string(30));
        }
    }
}
