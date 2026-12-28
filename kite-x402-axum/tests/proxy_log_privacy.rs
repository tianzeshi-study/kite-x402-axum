//! URL metadata in diagnostics must not expose credentials or query values.
use kite_x402_axum::proxy::UpstreamConfig;

const PRIVACY_FIXTURE: &str = "query-privacy-fixture";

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

fn assert_no_secret_leak(output: &str) {
    assert!(
        !output.contains(PRIVACY_FIXTURE),
        "configured URL leaked into Debug output: {output}"
    );
}

#[test]
fn debug_query_config_omits_userinfo_query_and_fragment() {
    let output = debug_config(&format!(
        "https://{PRIVACY_FIXTURE}:{PRIVACY_FIXTURE}@api.example/base?token={PRIVACY_FIXTURE}#{PRIVACY_FIXTURE}"
    ));
    assert_no_secret_leak(&output);
    assert!(output.contains("https://api.example/base"));
}

#[test]
fn debug_query_invalid_config_does_not_echo_arbitrary_input() {
    let output = debug_config(&format!("not an http URL {PRIVACY_FIXTURE}"));
    assert_no_secret_leak(&output);
    assert!(output.contains("invalid URL"));
}
