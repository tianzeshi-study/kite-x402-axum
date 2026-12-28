//! 验证不可达上游夹具的端口占用期，防止并行服务器把传输失败变成真实 HTTP 响应。

mod common;

use std::{net::SocketAddr, time::Duration};

use axum::{http::StatusCode, Router};
use common::{build_app, dead_url, pay_get, AppOptions, Mocks};
use tokio::net::TcpListener;

fn reserved_address(url: &str) -> SocketAddr {
    url.strip_prefix("http://")
        .expect("dead URL fixture must use http://")
        .parse()
        .expect("dead URL fixture must contain a valid socket address")
}

#[tokio::test]
async fn a_competing_server_cannot_turn_an_unreachable_upstream_into_a_404() {
    let mocks = Mocks::start().await;
    let dead = dead_url().await;
    let url: &str = dead.as_ref();
    let address = reserved_address(url);

    // 显式模拟旧夹具释放端口后，另一个并行测试绑定同一地址的时序。
    let competing = match TcpListener::bind(address).await {
        Ok(listener) => Some(tokio::spawn(async move {
            axum::serve(listener, Router::new()).await.unwrap();
        })),
        Err(error) => {
            assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse);
            None
        }
    };
    let app = build_app(&mocks.facilitator_url, url, &AppOptions::default());
    let response = pay_get(&app, "/v1/forecast").await;
    if let Some(task) = competing {
        task.abort();
        let _ = task.await;
    }

    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(mocks.facilitator.verify_count(), 1);
    assert_eq!(mocks.facilitator.settle_count(), 0);
}

#[tokio::test]
async fn the_reserved_endpoint_refuses_connections_instead_of_accepting_them() {
    let dead = dead_url().await;
    let url: &str = dead.as_ref();
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let error = client.get(url).send().await.unwrap_err();
    assert!(
        error.is_connect(),
        "the fixture must not start a listener: {error}"
    );
    assert!(
        !error.is_timeout(),
        "connection refusal must complete within the client deadline"
    );
}

#[tokio::test]
async fn dropping_the_fixture_releases_its_port_for_the_next_test() {
    let dead = dead_url().await;
    let url: &str = dead.as_ref();
    let address = reserved_address(url);
    drop(dead);
    let listener = TcpListener::bind(address).await.unwrap();
    assert_eq!(listener.local_addr().unwrap(), address);
}

#[tokio::test]
async fn the_fixture_reserves_a_loopback_address_with_a_nonzero_port() {
    let dead = dead_url().await;
    let url: &str = dead.as_ref();
    let address: SocketAddr = url.strip_prefix("http://").unwrap().parse().unwrap();

    assert!(
        address.ip().is_loopback(),
        "the fixture must reserve a loopback address, got {address}"
    );
    assert_ne!(
        address.port(),
        0,
        "the fixture must reserve a concrete port, got {address}"
    );
}
