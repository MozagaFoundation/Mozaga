//! JSON-RPC 2.0 over HTTP, safe behind a proxy: exact CORS list, per-IP limits
//! before auth, global limit for authed requests only, constant-time bearer
//! tokens, body limits, timeouts, bounded connections and calls, no batches,
//! minimal unauthenticated `/healthz`.

use std::collections::HashSet;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tower::ServiceExt;

use crate::config::{ConfigError, RpcConfig, normalize_origin};
use crate::limit::RateLimiter;
use crate::net::{Cidr, ForwardedHeader, client_ip, contains_any};

pub const PARSE_ERROR: i64 = -32700;
pub const INVALID_REQUEST: i64 = -32600;
pub const METHOD_NOT_FOUND: i64 = -32601;
pub const INVALID_PARAMS: i64 = -32602;
pub const INTERNAL_ERROR: i64 = -32603;
pub const SERVER_ERROR: i64 = -32000;

const UNAUTHORIZED_DRAIN: usize = 64 << 10;
const MAX_HEAD_BYTES: usize = 64 << 10;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[error("{message} ({code})")]
pub struct RpcError {
    pub code: i64,
    pub message: String,
}

impl RpcError {
    pub fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn invalid_params(message: impl Into<String>) -> Self {
        Self::new(INVALID_PARAMS, message)
    }

    pub fn not_found(method: &str) -> Self {
        Self::new(METHOD_NOT_FOUND, format!("method not found: {method}"))
    }

    pub fn server(message: impl Into<String>) -> Self {
        Self::new(SERVER_ERROR, message)
    }
}

/// `/healthz` omits `peers`: a peer count tells an eclipse attacker when a
/// node is isolated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Health {
    pub ready: bool,
    pub height: u64,
}

/// Method dispatch. Calls run on the blocking pool, so they can verify proofs
/// or hit storage directly.
pub trait RpcHandler: Send + Sync + 'static {
    fn call(&self, method: &str, params: Value) -> Result<Value, RpcError>;
    /// `call` on an `RpcConfig::admin` listener; may return operator-only detail.
    fn call_admin(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        self.call(method, params)
    }
    fn health(&self) -> Health;
}

struct Shared {
    handler: Arc<dyn RpcHandler>,
    origins: HashSet<String>,
    api_key: Option<Vec<u8>>,
    limiter: RateLimiter,
    trusted_proxies: Vec<Cidr>,
    forwarded_header: ForwardedHeader,
    trusted_clients: Vec<Cidr>,
    admin: bool,
    max_body: usize,
    timeout: Duration,
    header_timeout: Duration,
    body_timeout: Duration,
    blocking: Arc<Semaphore>,
}

impl Shared {
    /// `None`: a trusted proxy didn't identify the client.
    fn client(&self, peer: SocketAddr, headers: &HeaderMap) -> Option<std::net::IpAddr> {
        client_ip(
            peer.ip(),
            self.forwarded_header,
            &header_values(headers, self.forwarded_header.name()),
            &self.trusted_proxies,
        )
    }

    fn check_client(&self, peer: SocketAddr, headers: &HeaderMap) -> bool {
        let ip = self.client(peer, headers);
        let trusted = ip.is_some_and(|ip| contains_any(&self.trusted_clients, ip));
        self.limiter.check_client(ip, trusted)
    }
}

#[derive(Deserialize)]
struct RequestBody {
    jsonrpc: String,
    method: String,
    #[serde(default)]
    params: Value,
    #[serde(default)]
    id: Value,
}

pub fn router(cfg: &RpcConfig, handler: Arc<dyn RpcHandler>) -> Result<Router, ConfigError> {
    let origins = cfg.validate()?.into_iter().collect();
    let shared = Arc::new(Shared {
        handler,
        origins,
        api_key: cfg
            .api_key
            .as_ref()
            .map(|k| format!("Bearer {k}").into_bytes()),
        limiter: RateLimiter::new(cfg.rates),
        trusted_proxies: cfg.trusted_proxies.clone(),
        forwarded_header: cfg.forwarded_header,
        trusted_clients: cfg.trusted_clients.clone(),
        admin: cfg.admin,
        max_body: cfg.max_body_bytes,
        timeout: Duration::from_secs(cfg.method_timeout_secs.max(1)),
        header_timeout: Duration::from_secs(cfg.header_timeout_secs.max(1)),
        body_timeout: Duration::from_secs(cfg.body_timeout_secs.max(1)),
        blocking: Arc::new(Semaphore::new(cfg.max_blocking_calls.max(1))),
    });
    Ok(Router::new()
        .route("/healthz", get(health))
        .route("/rpc", any(rpc))
        .route("/", any(rpc))
        .with_state(shared))
}

/// Binds and serves until `shutdown` resolves.
pub async fn serve<F>(
    cfg: RpcConfig,
    handler: Arc<dyn RpcHandler>,
    shutdown: F,
) -> std::io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let app = router(&cfg, handler).map_err(std::io::Error::other)?;
    let listener = TcpListener::bind(cfg.bind).await?;
    tracing::info!(addr = %cfg.bind, "RPC listening");
    serve_listener(listener, &cfg, app, shutdown).await
}

/// Serves a `router` over HTTP/1.1 until `shutdown` resolves. At most
/// `max_connections` open. Closes a connection with no request head within
/// `header_timeout_secs` (also between keep-alives); none outlives all timeouts summed.
pub async fn serve_listener<F>(
    listener: TcpListener,
    cfg: &RpcConfig,
    app: Router,
    shutdown: F,
) -> std::io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let slots = cfg.max_connections.max(1);
    let conns = Arc::new(Semaphore::new(slots));
    let header_timeout = Duration::from_secs(cfg.header_timeout_secs.max(1));
    let lifetime = header_timeout
        + Duration::from_secs(cfg.body_timeout_secs.max(1))
        + Duration::from_secs(cfg.method_timeout_secs.max(1))
        + Duration::from_secs(60);
    let mut http = hyper::server::conn::http1::Builder::new();
    http.timer(TokioTimer::new())
        .header_read_timeout(header_timeout)
        .max_buf_size(MAX_HEAD_BYTES);
    let (stop_tx, stop_rx) = watch::channel(false);
    let mut shutdown = std::pin::pin!(shutdown);
    loop {
        let permit = tokio::select! {
            () = &mut shutdown => break,
            p = conns.clone().acquire_owned() => match p {
                Ok(p) => p,
                Err(_) => break,
            },
        };
        let (stream, peer) = tokio::select! {
            () = &mut shutdown => break,
            r = listener.accept() => match r {
                Ok(v) => v,
                Err(e) => {
                    if !matches!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionRefused
                            | std::io::ErrorKind::ConnectionAborted
                            | std::io::ErrorKind::ConnectionReset
                    ) {
                        tracing::warn!("RPC accept failed: {e}");
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                    continue;
                }
            },
        };
        let _ = stream.set_nodelay(true);
        let app = app.clone();
        let svc =
            hyper::service::service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
                req.extensions_mut().insert(ConnectInfo(peer));
                app.clone().oneshot(req)
            });
        let conn = http.serve_connection(TokioIo::new(stream), svc);
        let mut stop = stop_rx.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let mut conn = std::pin::pin!(conn);
            let stopped = async move {
                let _ = stop.wait_for(|s| *s).await;
            };
            tokio::select! {
                r = conn.as_mut() => {
                    if let Err(e) = r {
                        tracing::debug!(%peer, "RPC connection closed: {e}");
                    }
                    return;
                }
                () = stopped => {}
                () = tokio::time::sleep(lifetime) => {}
            }
            conn.as_mut().graceful_shutdown();
            let _ = tokio::time::timeout(header_timeout, conn).await;
        });
    }
    drop(listener);
    let _ = stop_tx.send(true);
    let _ = conns
        .acquire_many(u32::try_from(slots).unwrap_or(u32::MAX))
        .await;
    Ok(())
}

async fn health(
    State(s): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if !s.check_client(peer, &headers) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    let h = s.handler.health();
    let status = if h.ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    let body =
        json!({ "status": if h.ready { "ready" } else { "unavailable" }, "height": h.height });
    (
        status,
        [(header::CACHE_CONTROL, "no-store")],
        axum::Json(body),
    )
        .into_response()
}

fn rpc_error(
    status: StatusCode,
    cors: &HeaderMap,
    code: i64,
    message: &str,
    id: Value,
) -> Response {
    let body = json!({ "jsonrpc": "2.0", "error": { "code": code, "message": message }, "id": id });
    let mut r = (status, axum::Json(body)).into_response();
    r.headers_mut().extend(cors.clone());
    r
}

fn header_values<'a>(h: &'a HeaderMap, name: &str) -> Vec<&'a str> {
    h.get_all(name)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect()
}

async fn rpc(
    State(s): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
) -> Response {
    let (parts, body) = req.into_parts();
    let headers = &parts.headers;

    let mut cors = HeaderMap::new();
    let mut forbidden_origin = false;
    if let Some(origin) = headers.get(header::ORIGIN) {
        let allowed = origin
            .to_str()
            .ok()
            .and_then(|o| normalize_origin(o).ok())
            .filter(|o| s.origins.contains(o))
            .and_then(|o| HeaderValue::from_str(&o).ok());
        if let Some(origin) = allowed {
            cors.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
            cors.insert(
                header::ACCESS_CONTROL_ALLOW_METHODS,
                HeaderValue::from_static("POST, OPTIONS"),
            );
            cors.insert(
                header::ACCESS_CONTROL_ALLOW_HEADERS,
                HeaderValue::from_static("Content-Type, Authorization"),
            );
            cors.insert(header::VARY, HeaderValue::from_static("Origin"));
        } else {
            forbidden_origin = true;
        }
    }

    let json_ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.trim()
                .to_ascii_lowercase()
                .starts_with("application/json")
        });
    let authorized = s.api_key.as_ref().is_none_or(|expected| {
        let got = headers
            .get(header::AUTHORIZATION)
            .map(|v| v.as_bytes())
            .unwrap_or_default();
        bool::from(got.ct_eq(expected.as_slice()))
    });
    let dispatch = !forbidden_origin && parts.method == Method::POST && json_ct && authorized;
    let allowed = s.check_client(peer, headers)
        && if dispatch {
            s.limiter.check_global()
        } else {
            s.limiter.check_unauthenticated()
        };
    if !allowed {
        return rpc_error(
            StatusCode::TOO_MANY_REQUESTS,
            &cors,
            SERVER_ERROR,
            "rate limit exceeded",
            Value::Null,
        );
    }
    if forbidden_origin {
        return (StatusCode::FORBIDDEN, "CORS origin forbidden").into_response();
    }

    if parts.method == Method::OPTIONS {
        let mut r = StatusCode::NO_CONTENT.into_response();
        r.headers_mut().extend(cors);
        return r;
    }
    if parts.method != Method::POST {
        let mut r = (
            StatusCode::METHOD_NOT_ALLOWED,
            [(header::ALLOW, "POST, OPTIONS")],
        )
            .into_response();
        r.headers_mut().extend(cors);
        return r;
    }
    if !json_ct {
        return rpc_error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            &cors,
            INVALID_REQUEST,
            "expected application/json",
            Value::Null,
        );
    }

    if !authorized {
        // Drain a small body so closing doesn't reset the connection before
        // the client reads the 401.
        let _ = tokio::time::timeout(
            s.header_timeout,
            axum::body::to_bytes(Body::new(body), UNAUTHORIZED_DRAIN),
        )
        .await;
        let mut r = rpc_error(
            StatusCode::UNAUTHORIZED,
            &cors,
            SERVER_ERROR,
            "unauthorized",
            Value::Null,
        );
        r.headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        return r;
    }

    let bytes = match tokio::time::timeout(
        s.body_timeout,
        axum::body::to_bytes(Body::new(body), s.max_body),
    )
    .await
    {
        Ok(Ok(b)) => b,
        Ok(Err(_)) => {
            return rpc_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                &cors,
                PARSE_ERROR,
                "request body too large or unreadable",
                Value::Null,
            );
        }
        Err(_) => {
            return rpc_error(
                StatusCode::REQUEST_TIMEOUT,
                &cors,
                PARSE_ERROR,
                "request body timed out",
                Value::Null,
            );
        }
    };
    if bytes.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'[') {
        return rpc_error(
            StatusCode::OK,
            &cors,
            INVALID_REQUEST,
            "batch requests are not supported",
            Value::Null,
        );
    }
    let Ok(req) = serde_json::from_slice::<RequestBody>(&bytes) else {
        return rpc_error(
            StatusCode::OK,
            &cors,
            PARSE_ERROR,
            "parse error",
            Value::Null,
        );
    };
    if req.jsonrpc != "2.0" {
        return rpc_error(
            StatusCode::OK,
            &cors,
            INVALID_REQUEST,
            "jsonrpc must be \"2.0\"",
            req.id,
        );
    }

    let deadline = tokio::time::Instant::now() + s.timeout;
    let Ok(Ok(permit)) =
        tokio::time::timeout_at(deadline, s.blocking.clone().acquire_owned()).await
    else {
        return rpc_error(
            StatusCode::SERVICE_UNAVAILABLE,
            &cors,
            SERVER_ERROR,
            "server busy",
            req.id,
        );
    };
    let handler = s.handler.clone();
    let method = req.method.clone();
    let admin = s.admin;
    let call = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        if admin {
            handler.call_admin(&method, req.params)
        } else {
            handler.call(&method, req.params)
        }
    });
    let outcome = match tokio::time::timeout_at(deadline, call).await {
        Ok(Ok(r)) => r,
        Ok(Err(_)) => Err(RpcError::new(INTERNAL_ERROR, "internal error")),
        Err(_) => Err(RpcError::server("method timed out")),
    };
    match outcome {
        Ok(result) => {
            tracing::debug!(method = %req.method, "rpc ok");
            let mut r = axum::Json(json!({ "jsonrpc": "2.0", "result": result, "id": req.id }))
                .into_response();
            r.headers_mut().extend(cors);
            r
        }
        Err(e) => {
            tracing::debug!(method = %req.method, code = e.code, "rpc error");
            rpc_error(StatusCode::OK, &cors, e.code, &e.message, req.id)
        }
    }
}
