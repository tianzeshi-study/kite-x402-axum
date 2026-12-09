//! 区分上传读取失败与真实长度超限，并验证失败请求不会把已读取前缀转发给上游。

use std::{
    future::ready,
    io,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
};

use axum::{
    body::{to_bytes, Body, Bytes},
    extract::State,
    http::{Request, StatusCode},
    response::Response,
    routing::post,
    Router,
};
use http_body_util::{BodyExt, Limited};
use kite_x402_axum::proxy::{proxy, same_origin_redirect_policy, UpstreamConfig};

#[derive(Debug)]
struct Upstream {
    url: String,
    bodies: Arc<Mutex<Vec<Vec<u8>>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Upstream {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Upstream {
    async fn start() -> Self {
        async fn echo(State(bodies): State<Arc<Mutex<Vec<Vec<u8>>>>>, bytes: Bytes) -> Bytes {
            bodies.lock().unwrap().push(bytes.to_vec());
            bytes
        }

        let bodies = Arc::new(Mutex::new(Vec::new()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = Router::new()
            .route("/upload", post(echo))
            .with_state(bodies.clone());
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Self {
            url: format!("http://{address}"),
            bodies,
            task,
        }
    }

    async fn call(&self, body: Body) -> Response {
        let cfg = UpstreamConfig {
            http: reqwest::Client::builder()
                .redirect(same_origin_redirect_policy())
                .build()
                .unwrap(),
            base_url: self.url.clone(),
            auth_header: "Authorization".to_owned(),
            auth_value: String::new(),
        };
        let request = Request::post("/v1/upload").body(body).unwrap();
        proxy(State(Arc::new(cfg)), request).await
    }

    fn received(&self) -> Vec<Vec<u8>> {
        self.bodies.lock().unwrap().clone()
    }
}

// 只用有限正文与已就绪的错误future，既不依赖超时，也不访问真实付费服务。
fn read_error_body(prefix: &'static [u8]) -> (Body, Arc<AtomicUsize>) {
    let observed = Arc::new(AtomicUsize::new(0));
    let count = observed.clone();
    let error = axum::Error::new(io::Error::new(
        io::ErrorKind::ConnectionReset,
        "synthetic upload reset",
    ));
    let body = Body::from(Bytes::from_static(prefix))
        .with_trailers(ready(Some(Err::<axum::http::HeaderMap, _>(error))))
        .inspect_frame(move |frame| {
            if let Some(bytes) = frame.data_ref() {
                count.fetch_add(bytes.len(), Ordering::Relaxed);
            }
        });
    (Body::new(body), observed)
}

async fn error_json(response: Response) -> serde_json::Value {
    let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn failed_empty_upload_is_bad_request_without_forwarding_or_error_detail() {
    let upstream = Upstream::start().await;
    let (body, observed) = read_error_body(b"");
    let response = upstream.call(body).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        error_json(response).await,
        serde_json::json!({"error": "invalid request body"})
    );
    assert_eq!(observed.load(Ordering::Relaxed), 0);
    assert!(upstream.received().is_empty());
}

#[tokio::test]
async fn failed_upload_after_data_is_bad_request_and_does_not_forward_the_prefix() {
    let upstream = Upstream::start().await;
    let prefix = b"already read";
    let (body, observed) = read_error_body(prefix);
    let response = upstream.call(body).await;
    assert_eq!(observed.load(Ordering::Relaxed), prefix.len());
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        error_json(response).await,
        serde_json::json!({"error": "invalid request body"})
    );
    assert!(upstream.received().is_empty());
}

#[tokio::test]
async fn proxy_size_cap_still_returns_payload_too_large_without_forwarding() {
    let upstream = Upstream::start().await;
    let response = upstream
        .call(Body::from(vec![0; 16 * 1024 * 1024 + 1]))
        .await;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        error_json(response).await,
        serde_json::json!({"error": "request body too large to proxy"})
    );
    assert!(upstream.received().is_empty());
}

#[tokio::test]
async fn nested_body_size_limit_still_returns_payload_too_large() {
    let upstream = Upstream::start().await;
    // 外层Axum Body会再包装一次原因；真实长度超限仍须保留413语义。
    let body = Body::new(Limited::new(Body::from("four bytes"), 3));
    let response = upstream.call(body).await;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        error_json(response).await,
        serde_json::json!({"error": "request body too large to proxy"})
    );
    assert!(upstream.received().is_empty());
}

#[tokio::test]
async fn valid_upload_preserves_payload_and_upstream_success() {
    let upstream = Upstream::start().await;
    let payload = b"ordinary upload bytes";
    let response = upstream.call(Body::from(Bytes::from_static(payload))).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        to_bytes(response.into_body(), 4096).await.unwrap().as_ref(),
        payload
    );
    assert_eq!(upstream.received(), vec![payload.to_vec()]);
}
