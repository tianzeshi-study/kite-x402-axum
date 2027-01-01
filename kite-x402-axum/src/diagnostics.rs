//! Restricted URL representations for diagnostic metadata.

/// Keep endpoint/path diagnostics while omitting URL credential components.
pub(crate) fn url_for_log(value: &str) -> String {
    // A target starting with "//" is a network-path reference (RFC 3986
    // section 4.2): the authority, including any "user:password@" userinfo,
    // comes right after the slashes. Treating it as a plain path would copy
    // that userinfo into the log, so parse it as an https URL and drop the
    // scheme again from the redacted result.
    if value.starts_with("//") {
        let Ok(mut url) = reqwest::Url::parse(&format!("https:{value}")) else {
            return "[invalid URL]".to_owned();
        };
        if url.set_username("").is_err() || url.set_password(None).is_err() {
            return "[invalid URL]".to_owned();
        }
        url.set_query(None);
        url.set_fragment(None);
        return url
            .to_string()
            .strip_prefix("https:")
            .map_or_else(|| "[invalid URL]".to_owned(), str::to_owned);
    }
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

#[cfg(test)]
mod protocol_relative_tests {
    use super::url_for_log;

    #[test]
    fn protocol_relative_targets_drop_userinfo_query_and_fragment() {
        assert_eq!(
            url_for_log("//fixture:zzsecret@fixture.example:8443/pay?token=zzsecret#zzsecret"),
            "//fixture.example:8443/pay"
        );
        assert_eq!(
            url_for_log("//zzsecret@fixture.example/pay"),
            "//fixture.example/pay"
        );
        assert_eq!(
            url_for_log("//fixture.example/p#zzsecret"),
            "//fixture.example/p"
        );
    }

    #[test]
    fn protocol_relative_targets_without_credentials_keep_authority_and_path() {
        assert_eq!(
            url_for_log("//api.example/v1/pay?x=1"),
            "//api.example/v1/pay"
        );
        assert_eq!(url_for_log("//api.example"), "//api.example/");
    }

    #[test]
    fn plain_paths_and_absolute_urls_keep_existing_behavior() {
        assert_eq!(url_for_log("/v1/pay?token=zzsecret"), "/v1/pay");
        assert_eq!(url_for_log("/?token=zzsecret"), "/");
        assert_eq!(
            url_for_log("https://fixture:zzsecret@api.example/pay?token=zzsecret"),
            "https://api.example/pay"
        );
    }

    #[test]
    fn malformed_protocol_relative_targets_do_not_echo_input() {
        for input in ["//", "//[zzsecret", "//zzsecret@"] {
            let logged = url_for_log(input);
            assert!(!logged.contains("zzsecret"), "{input:?} -> {logged:?}");
        }
    }
}
