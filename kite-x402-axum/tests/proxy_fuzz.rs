//! Randomized tests for the reverse proxy: whatever path, query and headers a
//! client sends, the request may only ever reach the configured upstream under
//! its base path, with the proxy's credential and without the client's.

mod common;

use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

use axum::{body::Body, http::Request, routing::any, Router};
use common::{build_proxy_only, send, serve, upstream_cfg, Mocks};

struct Rng(u64);
impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn index(&mut self, len: usize) -> usize {
        (self.next_u64() % len as u64) as usize
    }
    fn chance(&mut self, one_in: u64) -> bool {
        self.index(one_in as usize) == 0
    }
}

const CREDENTIAL: &str = "Bearer proxy-credential-123";
const CLIENT_SECRET: &str = "client-secret-xyz";

/// Headers that carry proxy/upstream authentication and must never be
/// forwarded from the client.
fn is_auth_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("authorization")
        || name.eq_ignore_ascii_case("proxy-authorization")
}

/// Assert that no auth header forwarded upstream contains the client's secret.
fn assert_no_client_secret_leak(headers: &[(String, String)], round: usize) {
    for (name, value) in headers {
        if is_auth_header(name) {
            assert!(
                !value.contains(CLIENT_SECRET),
                "round {round}: leaked in {name}"
            );
        }
    }
}

#[tokio::test]
async fn hostile_paths_and_headers_cannot_leave_the_upstream_base_or_leak_credentials() {
    let mocks = Mocks::start().await;

    // A second server the proxy must never talk to.
    let evil_hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&evil_hits);
    let evil = serve(Router::new().fallback(any(move || {
        let counter = Arc::clone(&counter);
        async move {
            counter.fetch_add(1, Ordering::SeqCst);
            "evil"
        }
    })))
    .await;
    let evil_authority = evil.trim_start_matches("http://").to_owned();

    let mut cfg = upstream_cfg(&format!("{}/public", mocks.upstream_url));
    cfg.auth_value = CREDENTIAL.to_owned();
    let app = build_proxy_only(cfg);

    let evil_pieces = [
        format!("@{evil_authority}"),
        format!("//{evil_authority}"),
        format!("http://{evil_authority}/x"),
        format!("%2f%2f{evil_authority}"),
        format!("\\{evil_authority}"),
        format!("..;/{evil_authority}"),
    ];
    let plain_pieces = [
        "a",
        "..",
        ".",
        "%2e%2e",
        "%2E",
        "%252e",
        "%2f",
        "%5c",
        "%00",
        "%",
        "%zz",
        "//",
        ";",
        ":",
        "@",
        "?x=1",
        "?x=%2f%2f",
        "*",
        "~",
        "v1",
        "public",
        "..%2f",
        "%c0%ae",
        "a%20b",
    ];

    let mut rng = Rng(0x9A0C);
    let mut forwarded = 0usize;
    for round in 0..2_500 {
        let mut path = String::from("/v1");
        for _ in 0..1 + rng.index(5) {
            path.push('/');
            if rng.chance(4) {
                path.push_str(&evil_pieces[rng.index(evil_pieces.len())]);
            } else {
                path.push_str(&plain_pieces[rng.index(plain_pieces.len())]);
            }
        }

        let mut builder = Request::builder().uri(&path);
        let mut sent_headers = Vec::new();
        for name in [
            "authorization",
            "cookie",
            "proxy-authorization",
            "x-api-key",
        ] {
            if rng.chance(2) {
                builder = builder.header(name, CLIENT_SECRET);
                sent_headers.push(name);
            }
        }
        if rng.chance(3) {
            builder = builder.header("connection", "x-private, close");
            builder = builder.header("x-private", "hop-local");
        }
        let Ok(request) = builder.body(Body::empty()) else {
            continue; // not a valid URI: nothing reaches the proxy
        };

        let before = mocks.upstream.count();
        let response = send(&app, request).await;
        assert_ne!(response.status().as_u16(), 500, "round {round}: {path}");

        assert_eq!(
            evil_hits.load(Ordering::SeqCst),
            0,
            "round {round}: {path} reached a different host"
        );
        if mocks.upstream.count() > before {
            forwarded += 1;
            let seen = mocks.upstream.last();
            assert!(
                seen.path_and_query.starts_with("/public"),
                "round {round}: {path} left the base path: {}",
                seen.path_and_query
            );
            // Exactly the proxy's own credential; the client's never survives.
            assert_eq!(
                seen.header_all("authorization"),
                vec![CREDENTIAL],
                "round {round}"
            );
            // Cookies and API keys the client sends are ordinary request data
            // for the upstream; what must never be forwarded is a client's
            // attempt to authenticate to, or through, the proxy itself.
            assert!(
                seen.header("proxy-authorization").is_none(),
                "round {round}"
            );
            assert_no_client_secret_leak(&seen.headers, round);
            assert!(
                seen.header("x-private").is_none(),
                "round {round}: hop-local header forwarded"
            );
        }
    }
    assert!(
        forwarded > 500,
        "too few requests reached the upstream to be meaningful: {forwarded}"
    );
    assert_eq!(evil_hits.load(Ordering::SeqCst), 0);
}
