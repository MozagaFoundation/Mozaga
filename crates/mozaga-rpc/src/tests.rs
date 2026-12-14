use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tower::ServiceExt;

use crate::limit::Rates;
use crate::net::Cidr;
use crate::*;

struct Echo;

impl RpcHandler for Echo {
    fn call(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        match method {
            "echo" => Ok(params),
            "whoami" => Ok(json!("user")),
            _ => Err(RpcError::not_found(method)),
        }
    }

    fn call_admin(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        match method {
            "whoami" => Ok(json!("admin")),
            _ => self.call(method, params),
        }
    }

    fn health(&self) -> Health {
        Health {
            ready: true,
            height: 7,
        }
    }
}

const KEY: &str = "0123456789abcdef0123456789abcdef";

fn cfg() -> RpcConfig {
    let mut c = RpcConfig::loopback(0, Some(KEY.into()));
    c.cors_origins = vec!["https://wallet.example".into()];
    c
}

fn app(c: &RpcConfig, peer: [u8; 4]) -> axum::Router {
    router(c, Arc::new(Echo))
        .map(|r| r.layer(MockConnectInfo(SocketAddr::from((peer, 4000)))))
        .unwrap_or_default()
}

fn post() -> axum::http::request::Builder {
    Request::builder()
        .method("POST")
        .uri("/rpc")
        .header(header::CONTENT_TYPE, "application/json")
}

async fn send(app: axum::Router, req: Request<Body>) -> (StatusCode, Value, axum::http::HeaderMap) {
    let resp = app.oneshot(req).await.unwrap_or_default();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap_or_default();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        headers,
    )
}

fn echo_body() -> String {
    json!({"jsonrpc": "2.0", "method": "echo", "params": {"a": 1}, "id": 9}).to_string()
}

fn req(body: String, auth: Option<&str>) -> Request<Body> {
    let mut b = post();
    if let Some(a) = auth {
        b = b.header(header::AUTHORIZATION, a);
    }
    b.body(Body::from(body)).unwrap_or_default()
}

#[tokio::test]
async fn authenticated_call_round_trips() {
    let (s, v, _) = send(
        app(&cfg(), [127, 0, 0, 1]),
        req(echo_body(), Some(&format!("Bearer {KEY}"))),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v, json!({"jsonrpc": "2.0", "result": {"a": 1}, "id": 9}));
}

#[tokio::test]
async fn auth_failures() {
    for auth in [None, Some("Bearer wrong"), Some(KEY)] {
        let (s, v, h) = send(app(&cfg(), [127, 0, 0, 1]), req(echo_body(), auth)).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        assert_eq!(v["error"]["code"], -32000);
        assert_eq!(
            h.get(header::WWW_AUTHENTICATE).map(|v| v.as_bytes()),
            Some(&b"Bearer"[..])
        );
    }
}

#[tokio::test]
async fn protocol_errors() {
    let auth = format!("Bearer {KEY}");
    let a = || app(&cfg(), [127, 0, 0, 1]);
    let (_, v, _) = send(a(), req("  [1]".into(), Some(&auth))).await;
    assert_eq!(v["error"]["code"], -32600);
    let (_, v, _) = send(a(), req("{".into(), Some(&auth))).await;
    assert_eq!(v["error"]["code"], -32700);
    let (_, v, _) = send(
        a(),
        req(
            json!({"jsonrpc": "1.0", "method": "echo", "id": 1}).to_string(),
            Some(&auth),
        ),
    )
    .await;
    assert_eq!(v["error"]["code"], -32600);
    let (_, v, _) = send(
        a(),
        req(
            json!({"jsonrpc": "2.0", "method": "nope", "id": 1}).to_string(),
            Some(&auth),
        ),
    )
    .await;
    assert_eq!(v["error"]["code"], -32601);
    let r = Request::builder()
        .method("POST")
        .uri("/rpc")
        .header(header::AUTHORIZATION, &auth)
        .body(Body::from(echo_body()));
    let (s, _, _) = send(a(), r.unwrap_or_default()).await;
    assert_eq!(s, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let r = Request::builder()
        .method("GET")
        .uri("/rpc")
        .body(Body::empty())
        .unwrap_or_default();
    let (s, _, _) = send(a(), r).await;
    assert_eq!(s, StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn body_limit() {
    let mut c = cfg();
    c.max_body_bytes = 64;
    let big =
        json!({"jsonrpc": "2.0", "method": "echo", "params": "x".repeat(200), "id": 1}).to_string();
    let (s, _, _) = send(
        app(&c, [127, 0, 0, 1]),
        req(big, Some(&format!("Bearer {KEY}"))),
    )
    .await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn cors_exact_allow_list() {
    let auth = format!("Bearer {KEY}");
    let mut r = req(echo_body(), Some(&auth));
    r.headers_mut().insert(
        header::ORIGIN,
        "https://evil.example"
            .parse()
            .unwrap_or(header::HeaderValue::from_static("x")),
    );
    let (s, _, _) = send(app(&cfg(), [127, 0, 0, 1]), r).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let mut r = req(echo_body(), Some(&auth));
    r.headers_mut().insert(
        header::ORIGIN,
        header::HeaderValue::from_static("https://WALLET.example:443"),
    );
    let (s, _, h) = send(app(&cfg(), [127, 0, 0, 1]), r).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        h.get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .map(|v| v.as_bytes()),
        Some(&b"https://wallet.example"[..])
    );
}

#[tokio::test]
async fn rate_limit_runs_before_auth_and_honours_only_trusted_proxies() {
    let mut c = cfg();
    c.rates = Rates {
        per_ip: 2.0,
        trusted: 2.0,
        global: 1000.0,
        unauthenticated: 1000.0,
        unidentified: 1000.0,
        max_clients: 100,
    };
    c.trusted_proxies = vec![Cidr::parse("127.0.0.0/8").unwrap_or_else(|| unreachable!())];
    let a = app(&c, [127, 0, 0, 1]);
    let spoofed = |ip: &str| {
        let mut r = req(echo_body(), None);
        r.headers_mut().insert(
            "x-forwarded-for",
            ip.parse().unwrap_or(header::HeaderValue::from_static("x")),
        );
        r
    };
    assert_eq!(
        send(a.clone(), spoofed("9.9.9.9")).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(a.clone(), spoofed("9.9.9.9")).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(a.clone(), spoofed("9.9.9.9")).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        send(a.clone(), spoofed("8.8.8.8")).await.0,
        StatusCode::UNAUTHORIZED
    );

    let untrusted = app(&c, [5, 5, 5, 5]);
    for _ in 0..2 {
        send(untrusted.clone(), spoofed("1.1.1.1")).await;
    }
    assert_eq!(
        send(untrusted, spoofed("2.2.2.2")).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn healthz_is_unauthenticated_and_minimal() {
    let r = Request::builder()
        .uri("/healthz")
        .body(Body::empty())
        .unwrap_or_default();
    let (s, v, h) = send(app(&cfg(), [127, 0, 0, 1]), r).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v, json!({"status": "ready", "height": 7}));
    assert_eq!(
        h.get(header::CACHE_CONTROL).map(|v| v.as_bytes()),
        Some(&b"no-store"[..])
    );
}

fn rates(per_ip: f64, global: f64, unauthenticated: f64, unidentified: f64) -> Rates {
    Rates {
        per_ip,
        trusted: per_ip,
        global,
        unauthenticated,
        unidentified,
        max_clients: 100,
    }
}

/// One router (one set of limits) seen from different peers.
fn from(app: &axum::Router, peer: [u8; 4]) -> axum::Router {
    app.clone()
        .layer(MockConnectInfo(SocketAddr::from((peer, 4000))))
}

fn with_header(mut r: Request<Body>, name: &'static str, value: &str) -> Request<Body> {
    r.headers_mut().append(
        name,
        value
            .parse()
            .unwrap_or(header::HeaderValue::from_static("x")),
    );
    r
}

#[tokio::test]
async fn only_the_configured_forwarding_header_is_honoured() {
    let mut c = cfg();
    c.rates = rates(2.0, 1000.0, 1000.0, 1.0);
    c.trusted_proxies = vec![Cidr::parse("127.0.0.0/8").unwrap_or_else(|| unreachable!())];
    let r = router(&c, Arc::new(Echo)).unwrap();
    let proxy = || from(&r, [127, 0, 0, 1]);
    let via = |xff: &str, fwd: &str| {
        with_header(
            with_header(req(echo_body(), None), "x-forwarded-for", xff),
            "forwarded",
            fwd,
        )
    };

    // A spoofed `Forwarded` neither drains the victim's bucket nor buys a fresh one.
    for _ in 0..2 {
        let s = send(proxy(), via("5.5.5.5", "for=9.9.9.0")).await.0;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(
        send(proxy(), via("5.5.5.5", "for=7.7.7.7")).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        send(proxy(), via("9.9.9.0", "for=5.5.5.5")).await.0,
        StatusCode::UNAUTHORIZED
    );

    // Malformed headers share one small bucket, not the proxy's own.
    assert_eq!(
        send(proxy(), via("garbage", "")).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(proxy(), via("other-garbage", "")).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        send(proxy(), req(echo_body(), None)).await.0,
        StatusCode::UNAUTHORIZED
    );

    let mut c = c.clone();
    c.forwarded_header = crate::net::ForwardedHeader::Forwarded;
    let r = router(&c, Arc::new(Echo)).unwrap();
    for _ in 0..2 {
        send(from(&r, [127, 0, 0, 1]), via("1.1.1.1", "for=6.6.6.6")).await;
    }
    assert_eq!(
        send(from(&r, [127, 0, 0, 1]), via("2.2.2.2", "for=6.6.6.6"))
            .await
            .0,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn unauthenticated_requests_cannot_drain_the_global_bucket() {
    let mut c = cfg();
    c.rates = rates(1000.0, 2.0, 3.0, 1000.0);
    let r = router(&c, Arc::new(Echo)).unwrap();
    let mut codes = Vec::new();
    for i in 0..10u8 {
        codes.push(
            send(
                from(&r, [10, 0, 0, i]),
                req(echo_body(), Some("Bearer bad")),
            )
            .await
            .0,
        );
    }
    assert_eq!(
        codes
            .iter()
            .filter(|s| **s == StatusCode::UNAUTHORIZED)
            .count(),
        3
    );
    let auth = format!("Bearer {KEY}");
    for _ in 0..2 {
        let s = send(from(&r, [10, 1, 0, 1]), req(echo_body(), Some(&auth)))
            .await
            .0;
        assert_eq!(s, StatusCode::OK);
    }
    assert_eq!(
        send(from(&r, [10, 1, 0, 1]), req(echo_body(), Some(&auth)))
            .await
            .0,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn forbidden_origins_are_rate_limited_like_unauthenticated_requests() {
    let auth = format!("Bearer {KEY}");
    let evil = || {
        with_header(
            req(echo_body(), Some(&auth)),
            "origin",
            "https://evil.example",
        )
    };

    let mut c = cfg();
    c.rates = rates(2.0, 1000.0, 1000.0, 1000.0);
    let r = router(&c, Arc::new(Echo)).unwrap();
    for _ in 0..2 {
        assert_eq!(
            send(from(&r, [10, 0, 0, 1]), evil()).await.0,
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(
        send(from(&r, [10, 0, 0, 1]), evil()).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        send(from(&r, [10, 0, 0, 1]), req(echo_body(), Some(&auth)))
            .await
            .0,
        StatusCode::TOO_MANY_REQUESTS
    );

    let mut c = cfg();
    c.rates = rates(1000.0, 1000.0, 2.0, 1000.0);
    let r = router(&c, Arc::new(Echo)).unwrap();
    let mut codes = Vec::new();
    for i in 0..5u8 {
        codes.push(send(from(&r, [10, 2, 0, i]), evil()).await.0);
    }
    assert_eq!(
        codes,
        [
            StatusCode::FORBIDDEN,
            StatusCode::FORBIDDEN,
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::TOO_MANY_REQUESTS
        ]
    );
    assert_eq!(
        send(from(&r, [10, 3, 0, 1]), req(echo_body(), Some(&auth)))
            .await
            .0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn admin_detail_only_on_admin_listeners() {
    let call = json!({"jsonrpc": "2.0", "method": "whoami", "id": 1}).to_string();
    let auth = format!("Bearer {KEY}");
    let (_, v, _) = send(app(&cfg(), [127, 0, 0, 1]), req(call.clone(), Some(&auth))).await;
    assert_eq!(v["result"], "user");
    let mut c = cfg();
    c.admin = true;
    let (_, v, _) = send(app(&c, [127, 0, 0, 1]), req(call, Some(&auth))).await;
    assert_eq!(v["result"], "admin");
}

struct Slow {
    running: AtomicUsize,
    peak: AtomicUsize,
}

impl RpcHandler for Slow {
    fn call(&self, _: &str, _: Value) -> Result<Value, RpcError> {
        let now = self.running.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak.fetch_max(now, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(1500));
        self.running.fetch_sub(1, Ordering::SeqCst);
        Ok(Value::Null)
    }

    fn health(&self) -> Health {
        Health {
            ready: true,
            height: 0,
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timed_out_calls_do_not_pile_up() {
    let slow = Arc::new(Slow {
        running: AtomicUsize::new(0),
        peak: AtomicUsize::new(0),
    });
    let mut c = cfg();
    c.method_timeout_secs = 1;
    c.max_blocking_calls = 2;
    let r = router(&c, slow.clone()).unwrap();
    let auth = format!("Bearer {KEY}");
    let calls = (0..6).map(|_| send(from(&r, [127, 0, 0, 1]), req(echo_body(), Some(&auth))));
    let results = futures_join(calls.collect()).await;
    for (_, v, _) in &results {
        let m = v["error"]["message"].as_str().unwrap_or_default();
        assert!(m == "method timed out" || m == "server busy", "{v}");
    }
    assert_eq!(slow.peak.load(Ordering::SeqCst), 2);
}

async fn futures_join<F: std::future::Future + Send + 'static>(fs: Vec<F>) -> Vec<F::Output>
where
    F::Output: Send + 'static,
{
    let handles: Vec<_> = fs.into_iter().map(tokio::spawn).collect();
    let mut out = Vec::new();
    for h in handles {
        out.push(h.await.unwrap());
    }
    out
}

async fn spawn_server(c: RpcConfig) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = router(&c, Arc::new(Echo)).unwrap();
    tokio::spawn(async move {
        let _ = serve_listener(listener, &c, app, std::future::pending()).await;
    });
    addr
}

fn timeouts(header: u64, body: u64) -> RpcConfig {
    let mut c = cfg();
    c.header_timeout_secs = header;
    c.body_timeout_secs = body;
    c
}

/// Reads until the server closes the connection; `None` if it stays open.
async fn read_until_closed(s: &mut TcpStream, within: Duration) -> Option<String> {
    let mut out = Vec::new();
    tokio::time::timeout(within, s.read_to_end(&mut out))
        .await
        .ok()?
        .ok()?;
    Some(String::from_utf8_lossy(&out).into_owned())
}

#[tokio::test]
async fn slow_request_heads_are_cut_off() {
    let addr = spawn_server(timeouts(1, 30)).await;
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"POST /rpc HTTP/1.1\r\nHost: x\r\n")
        .await
        .unwrap();
    assert!(
        read_until_closed(&mut s, Duration::from_secs(5))
            .await
            .is_some()
    );
}

#[tokio::test]
async fn idle_keep_alive_connections_are_closed() {
    let addr = spawn_server(timeouts(1, 30)).await;
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let r = read_until_closed(&mut s, Duration::from_secs(5)).await;
    assert!(r.is_some_and(|r| r.starts_with("HTTP/1.1 200")));
}

#[tokio::test]
async fn slow_request_bodies_time_out() {
    let addr = spawn_server(timeouts(5, 1)).await;
    let mut s = TcpStream::connect(addr).await.unwrap();
    let head = format!(
        "POST /rpc HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {KEY}\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{{"
    );
    s.write_all(head.as_bytes()).await.unwrap();
    let r = read_until_closed(&mut s, Duration::from_secs(10)).await;
    assert!(r.is_some_and(|r| r.starts_with("HTTP/1.1 408")));
}

#[tokio::test]
async fn connections_are_capped() {
    let mut c = timeouts(30, 30);
    c.max_connections = 1;
    let addr = spawn_server(c).await;
    let hog = TcpStream::connect(addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 1];
    let waited = tokio::time::timeout(Duration::from_millis(500), s.read(&mut buf)).await;
    assert!(waited.is_err(), "second connection served past the cap");
    drop(hog);
    let r = read_until_closed(&mut s, Duration::from_secs(5)).await;
    assert!(r.is_some_and(|r| r.starts_with("HTTP/1.1 200")));
}

#[tokio::test]
async fn client_over_tcp() {
    let addr = spawn_server(cfg()).await;
    let client = RpcClient::new(addr, Some(KEY.into()));
    let v: Result<Value, _> = client.call("echo", &json!([1, 2])).await;
    assert_eq!(v.ok(), Some(json!([1, 2])));
    let e: Result<Value, _> = client.call("missing", &json!({})).await;
    assert!(matches!(
        e,
        Err(ClientError::Rpc(RpcError { code: -32601, .. }))
    ));
    let bad = RpcClient::new(addr, Some("x".repeat(32)));
    assert!(matches!(
        bad.call::<_, Value>("echo", &json!(1)).await,
        Err(ClientError::Rpc(RpcError { code: -32000, .. }))
    ));
}
