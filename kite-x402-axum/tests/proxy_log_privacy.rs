//! URL metadata in diagnostics must not expose credentials or query values.
use kite_x402_axum::proxy::UpstreamConfig;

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
    assert!(output.contains("https://api.example/base"));
}

#[test]
fn debug_query_invalid_config_does_not_echo_arbitrary_input() {
    let output = debug_config("not an http URL query-privacy-fixture");
    assert!(
        !output.contains("query-privacy-fixture"),
        "invalid configured URL leaked into Debug output"
    );
    assert!(output.contains("invalid URL"));
}

#[test]
fn debug_config_omits_auth_value_secret() {
    let output = format!(
        "{:?}",
        UpstreamConfig {
            http: reqwest::Client::new(),
            base_url: "https://api.example/base".to_owned(),
            auth_header: "X-Api-Key".to_owned(),
            auth_value: "auth-value-privacy-fixture".to_owned(),
        }
    );
    assert!(
        !output.contains("auth-value-privacy-fixture"),
        "configured auth value leaked into Debug output"
    );
    assert!(output.contains("X-Api-Key"));
}
