//! Restricted URL representations for diagnostic metadata.

/// Keep endpoint/path diagnostics while omitting URL credential components.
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
    }

    #[test]
    fn unsupported_or_malformed_targets_do_not_echo_input() {
        assert_eq!(url_for_log("not an http URL fixture"), "[invalid URL]");
        assert_eq!(url_for_log("mailto:fixture@example.com"), "[invalid URL]");
    }
}
