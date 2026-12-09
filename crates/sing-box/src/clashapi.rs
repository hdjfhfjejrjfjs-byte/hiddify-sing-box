//! Pure-Rust Clash REST + WebSocket API controller (`experimental/clashapi`) powered by `axum`.

use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get};
use axum::{Json, Router as AxumRouter};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sing::CancelToken;
use sing_box_common::adapter::OutboundManager;
use sing_box_common::log::{LogLevel, ObservableLogFactory};
use sing_box_common::monitoring::MonitoringHub;
use sing_box_option::ClashAPIOptions;
use sing_box_option::route::BlocklistOptions;
use sing_box_route::{BoxRouter, ConnectionManager};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

use crate::cachefile::CacheFile;

/// Accepted TCP stream wrapper that aborts in-flight I/O and applies `SO_LINGER(0)` (TCP `RST`)
/// when the owning API server is shutting down.
///
/// On server-initiated shutdown, active HTTP/1.1 keep-alive or WebSocket connections closed
/// with `FIN` leave server-side `TIME_WAIT` / `FIN_WAIT_2` PCBs on the API port. On macOS XNU,
/// a `root`-owned `TIME_WAIT` PCB left by `AdminBgService` blocks an unprivileged foreground
/// core (`UID != 0`) from rebinding the same port with `EADDRINUSE` even with `SO_REUSEADDR`.
/// During normal operation (`!shutdown.is_cancelled()`), standard TCP `FIN` close is preserved.
pub(crate) struct ResetOnDropStream {
    inner: TcpStream,
    shutdown: CancelToken,
    shutdown_fut: Pin<Box<dyn Future<Output = ()> + Send + 'static>>,
}

impl ResetOnDropStream {
    pub(crate) fn new(inner: TcpStream, shutdown: CancelToken) -> Self {
        let tok = shutdown.clone();
        Self {
            inner,
            shutdown,
            shutdown_fut: Box::pin(async move {
                tok.cancelled().await;
            }),
        }
    }

    #[allow(deprecated)]
    fn enable_reset_on_close(&self) {
        // `SO_LINGER { l_onoff: 1, l_linger: 0 }` never blocks on drop: it aborts the
        // connection immediately with TCP `RST` and destroys the PCB with zero `TIME_WAIT`.
        let _ = self.inner.set_linger(Some(Duration::ZERO));
    }

    fn abort_error(&self) -> io::Error {
        self.enable_reset_on_close();
        io::Error::new(io::ErrorKind::ConnectionAborted, "api server shutting down")
    }
}

impl AsyncRead for ResetOnDropStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.shutdown.is_cancelled() || self.shutdown_fut.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(self.abort_error()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for ResetOnDropStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.shutdown.is_cancelled() {
            return Poll::Ready(Err(self.abort_error()));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.shutdown.is_cancelled() {
            return Poll::Ready(Err(self.abort_error()));
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.shutdown.is_cancelled() {
            return Poll::Ready(Err(self.abort_error()));
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl Drop for ResetOnDropStream {
    fn drop(&mut self) {
        if self.shutdown.is_cancelled() {
            self.enable_reset_on_close();
        }
    }
}

pub(crate) struct ResetOnShutdownListener {
    inner: TcpListener,
    shutdown: CancelToken,
}

impl ResetOnShutdownListener {
    pub(crate) fn new(inner: TcpListener, shutdown: CancelToken) -> Self {
        Self { inner, shutdown }
    }
}

impl axum::serve::Listener for ResetOnShutdownListener {
    type Io = ResetOnDropStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            match self.inner.accept().await {
                Ok((stream, addr)) => {
                    let _ = stream.set_nodelay(true);
                    return (ResetOnDropStream::new(stream, self.shutdown.clone()), addr);
                }
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

#[derive(Clone)]
pub struct ClashApiState {
    pub secret: String,
    pub store_selected: bool,
    pub store_mode: bool,
    pub external_ui: Option<PathBuf>,
    pub outbound_manager: Arc<dyn OutboundManager>,
    pub router: Arc<BoxRouter>,
    pub conn_mgr: Arc<ConnectionManager>,
    pub monitoring: Arc<MonitoringHub>,
    pub log_factory: Arc<ObservableLogFactory>,
    pub cache_file: Option<Arc<CacheFile>>,
    pub shutdown: CancelToken,
}

pub struct ClashApiServer {
    listen_addr: String,
    state: ClashApiState,
    bound_addr: Mutex<Option<SocketAddr>>,
    cancel: Mutex<CancelToken>,
    serve_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl ClashApiServer {
    pub fn new(
        opts: &ClashAPIOptions,
        outbound_manager: Arc<dyn OutboundManager>,
        router: Arc<BoxRouter>,
        monitoring: Arc<MonitoringHub>,
        log_factory: Arc<ObservableLogFactory>,
        cache_file: Option<Arc<CacheFile>>,
    ) -> Option<Arc<Self>> {
        if opts.external_controller.trim().is_empty() {
            return None;
        }
        let external_ui = (!opts.external_ui.is_empty()).then(|| PathBuf::from(&opts.external_ui));
        let conn_mgr = Arc::clone(router.connection_manager());
        let state = ClashApiState {
            secret: opts.secret.clone(),
            store_selected: opts.store_selected,
            store_mode: opts.store_mode,
            external_ui,
            outbound_manager,
            router,
            conn_mgr,
            monitoring,
            log_factory,
            cache_file,
            shutdown: CancelToken::new(),
        };
        Some(Arc::new(Self {
            listen_addr: opts.external_controller.clone(),
            state,
            bound_addr: Mutex::new(None),
            cancel: Mutex::new(CancelToken::new()),
            serve_task: Mutex::new(None),
        }))
    }

    pub fn bound_addr(&self) -> Option<SocketAddr> {
        *self.bound_addr.lock()
    }

    pub async fn start(&self) -> io::Result<()> {
        let mut listener = None;
        let mut last_err = None;
        for attempt in 0..3 {
            match TcpListener::bind(&self.listen_addr).await {
                Ok(l) => {
                    listener = Some(l);
                    break;
                }
                Err(e) => {
                    let retry_android = cfg!(target_os = "android")
                        && e.kind() == io::ErrorKind::AddrInUse
                        && attempt < 2;
                    last_err = Some(e);
                    if retry_android {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                    break;
                }
            }
        }
        let listener = match listener {
            Some(l) => l,
            None => return Err(last_err.unwrap()),
        };
        *self.bound_addr.lock() = listener.local_addr().ok();
        let tok = CancelToken::new();
        *self.cancel.lock() = tok.clone();

        let mut state = self.state.clone();
        state.shutdown = tok.clone();
        let app = build_clash_router(state);
        let wrapped = ResetOnShutdownListener::new(listener, tok.clone());
        let handle = tokio::spawn(async move {
            let _ = axum::serve(wrapped, app)
                .with_graceful_shutdown(async move {
                    tok.cancelled().await;
                })
                .await;
        });
        *self.serve_task.lock() = Some(handle);
        Ok(())
    }

    pub async fn close(&self) {
        self.cancel.lock().cancel();
        let task = self.serve_task.lock().take();
        if let Some(mut h) = task {
            if tokio::time::timeout(Duration::from_millis(500), &mut h)
                .await
                .is_err()
            {
                h.abort();
                let _ = h.await;
            }
        }
        *self.bound_addr.lock() = None;
    }
}

pub fn build_clash_router(state: ClashApiState) -> AxumRouter {
    AxumRouter::new()
        .route("/", get(get_root))
        .route("/version", get(get_version))
        .route("/proxies", get(get_proxies))
        .route("/proxies/{name}", get(get_proxy).put(put_proxy))
        .route("/proxies/{name}/delay", get(get_proxy_delay))
        .route(
            "/connections",
            get(get_connections).delete(delete_all_connections),
        )
        .route("/connections/{id}", delete(delete_connection))
        .route("/traffic", get(get_traffic))
        .route("/logs", get(get_logs))
        .route("/memory", get(get_memory))
        .route("/configs", get(get_configs).patch(patch_configs))
        .route("/rules", get(get_rules))
        .route("/blocklist", get(get_blocklist).put(put_blocklist))
        .route("/blocklist/events", delete(delete_blocklist_events))
        .route("/ui/{*path}", get(serve_static_ui))
        .layer(middleware::from_fn_with_state(state.clone(), auth_middleware))
        .with_state(state)
}

#[derive(Deserialize, Default)]
struct TokenQuery {
    #[serde(default)]
    token: String,
}

async fn auth_middleware(
    State(state): State<ClashApiState>,
    Query(q): Query<TokenQuery>,
    headers: HeaderMap,
    request: axum::extract::Request,
    next: Next,
) -> Response {
    if state.secret.is_empty() {
        return next.run(request).await;
    }
    let bearer_ok = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer ").or_else(|| s.strip_prefix("bearer ")))
        .is_some_and(|tok| tok.trim() == state.secret);
    if bearer_ok || q.token == state.secret {
        next.run(request).await
    } else {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "message": "Unauthorized" })),
        )
            .into_response()
    }
}

async fn get_root() -> Json<Value> {
    Json(json!({ "hello": "hiddify-sing-box-rust" }))
}

async fn get_version() -> Json<Value> {
    Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "premium": true,
        "meta": true
    }))
}

fn serialize_outbound_info(
    out: &dyn sing_box_common::adapter::Outbound,
    monitoring: &MonitoringHub,
) -> Value {
    let tag = out.tag();
    let history = monitoring
        .history(tag)
        .map(|h| {
            vec![json!({
                "time": h.timestamp_unix_ms.to_string(),
                "delay": h.delay_ms,
                "error": h.error.unwrap_or_default()
            })]
        })
        .unwrap_or_default();
    let udp = out.networks().iter().any(|n| n == "udp");
    let status = out.status().as_str();
    let status_err = out.status_error().unwrap_or_default();
    if let Some(grp) = out.as_group() {
        json!({
            "name": tag,
            "type": out.outbound_type(),
            "udp": udp,
            "now": grp.now_selected(),
            "all": grp.all_members(),
            "history": history,
            "status": status,
            "error": status_err,
        })
    } else {
        json!({
            "name": tag,
            "type": out.outbound_type(),
            "udp": udp,
            "history": history,
            "status": status,
            "error": status_err,
        })
    }
}

async fn get_proxies(State(state): State<ClashApiState>) -> Json<Value> {
    let mut map = BTreeMap::new();
    for out in state.outbound_manager.outbounds() {
        map.insert(
            out.tag().to_string(),
            serialize_outbound_info(out.as_ref(), &state.monitoring),
        );
    }
    Json(json!({ "proxies": map }))
}

async fn get_proxy(
    State(state): State<ClashApiState>,
    Path(name): Path<String>,
) -> Response {
    match state.outbound_manager.outbound(&name) {
        Some(out) => Json(serialize_outbound_info(out.as_ref(), &state.monitoring)).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({ "message": "Proxy not found" })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct SelectBody {
    name: String,
}

async fn put_proxy(
    State(state): State<ClashApiState>,
    Path(name): Path<String>,
    Json(body): Json<SelectBody>,
) -> Response {
    let Some(out) = state.outbound_manager.outbound(&name) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "message": "Group not found" })),
        )
            .into_response();
    };
    let Some(grp) = out.as_group() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "message": "Outbound is not a group" })),
        )
            .into_response();
    };
    if !grp.select_outbound(&body.name) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "message": "Selector rejected target outbound" })),
        )
            .into_response();
    }
    if state.store_selected {
        if let Some(ref cf) = state.cache_file {
            let _ = cf.store_selected(&name, &body.name);
        }
    }
    StatusCode::NO_CONTENT.into_response()
}

#[derive(Deserialize, Default)]
struct DelayQuery {
    #[serde(default)]
    url: String,
    #[serde(default)]
    timeout: u64,
}

async fn get_proxy_delay(
    State(state): State<ClashApiState>,
    Path(name): Path<String>,
    Query(q): Query<DelayQuery>,
) -> Response {
    let Some(out) = state.outbound_manager.outbound(&name) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "message": "Proxy not found" })),
        )
            .into_response();
    };
    let cancel = CancelToken::new();
    let url_opt = (!q.url.is_empty()).then_some(q.url.as_str());
    let timeout = Duration::from_millis(if q.timeout == 0 { 5000 } else { q.timeout });
    match tokio::time::timeout(
        timeout,
        state.monitoring.url_test_on_demand(&cancel, &out, url_opt),
    )
    .await
    {
        Ok(Ok(delay_ms)) => Json(json!({ "delay": delay_ms })).into_response(),
        Ok(Err(e)) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "message": e.to_string() })),
        )
            .into_response(),
        Err(_) => {
            cancel.cancel();
            (
                StatusCode::GATEWAY_TIMEOUT,
                Json(json!({ "message": "URL test timed out" })),
            )
                .into_response()
        }
    }
}

async fn get_connections(
    State(state): State<ClashApiState>,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    if let Ok(ws_up) = ws {
        return ws_up.on_upgrade(move |socket| stream_connections_ws(socket, state));
    }
    Json(build_connections_payload(&state.conn_mgr)).into_response()
}

fn build_connections_payload(conn_mgr: &ConnectionManager) -> Value {
    json!({
        "downloadTotal": conn_mgr.total_download(),
        "uploadTotal": conn_mgr.total_upload(),
        "connections": conn_mgr.snapshots(),
        "blockedTotal": conn_mgr.total_blocked(),
        "blockedConnections": conn_mgr.blocked_snapshots(),
    })
}

async fn stream_connections_ws(mut socket: WebSocket, state: ClashApiState) {
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            _ = state.shutdown.cancelled() => break,
            _ = tick.tick() => {}
        }
        let payload = build_connections_payload(&state.conn_mgr).to_string();
        if socket.send(Message::Text(payload.into())).await.is_err() {
            break;
        }
    }
}

async fn delete_all_connections(State(state): State<ClashApiState>) -> StatusCode {
    state.conn_mgr.close_all_connections();
    StatusCode::NO_CONTENT
}

async fn delete_connection(
    State(state): State<ClashApiState>,
    Path(id): Path<String>,
) -> StatusCode {
    if state.conn_mgr.close_connection(&id) {
        StatusCode::NO_CONTENT
    } else {
        StatusCode::NOT_FOUND
    }
}

async fn get_traffic(
    State(state): State<ClashApiState>,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    if let Ok(ws_up) = ws {
        return ws_up.on_upgrade(move |socket| stream_traffic_ws(socket, state));
    }
    let up = state.conn_mgr.total_upload();
    let down = state.conn_mgr.total_download();
    Json(json!({ "up": up, "down": down })).into_response()
}

async fn stream_traffic_ws(mut socket: WebSocket, state: ClashApiState) {
    let mut prev_up = state.conn_mgr.total_upload();
    let mut prev_down = state.conn_mgr.total_download();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            _ = state.shutdown.cancelled() => break,
            _ = tick.tick() => {}
        }
        let cur_up = state.conn_mgr.total_upload();
        let cur_down = state.conn_mgr.total_download();
        let delta_up = cur_up.saturating_sub(prev_up);
        let delta_down = cur_down.saturating_sub(prev_down);
        prev_up = cur_up;
        prev_down = cur_down;
        let msg = json!({ "up": delta_up, "down": delta_down }).to_string();
        if socket.send(Message::Text(msg.into())).await.is_err() {
            break;
        }
    }
}

#[derive(Deserialize, Default)]
struct LogQuery {
    #[serde(default)]
    level: String,
}

async fn get_logs(
    State(state): State<ClashApiState>,
    Query(q): Query<LogQuery>,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    let min_level = LogLevel::parse(&q.level).unwrap_or(LogLevel::Info);
    if let Ok(ws_up) = ws {
        return ws_up.on_upgrade(move |socket| stream_logs_ws(socket, state, min_level));
    }
    let entries: Vec<Value> = state
        .log_factory
        .recent_entries()
        .into_iter()
        .filter(|e| e.level >= min_level)
        .map(|e| {
            json!({
                "type": e.level.clash_str(),
                "payload": format!("[{}] {}", e.tag, e.message)
            })
        })
        .collect();
    Json(entries).into_response()
}

async fn stream_logs_ws(mut socket: WebSocket, state: ClashApiState, min_level: LogLevel) {
    let mut rx = state.log_factory.subscribe();
    loop {
        let entry = tokio::select! {
            _ = state.shutdown.cancelled() => break,
            res = rx.recv() => match res {
                Ok(entry) => entry,
                Err(_) => break,
            }
        };
        if entry.level < min_level {
            continue;
        }
        let msg = json!({
            "type": entry.level.clash_str(),
            "payload": format!("[{}] {}", entry.tag, entry.message)
        })
        .to_string();
        if socket.send(Message::Text(msg.into())).await.is_err() {
            break;
        }
    }
}

async fn get_memory(
    State(state): State<ClashApiState>,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    let approx = (state.conn_mgr.active_count() as u64) * 32768 + (8 * 1024 * 1024);
    if let Ok(ws_up) = ws {
        return ws_up.on_upgrade(move |mut socket| async move {
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            loop {
                tokio::select! {
                    _ = state.shutdown.cancelled() => break,
                    _ = tick.tick() => {}
                }
                let mem = (state.conn_mgr.active_count() as u64) * 32768 + (8 * 1024 * 1024);
                let msg = json!({ "inuse": mem, "oslimit": 0 }).to_string();
                if socket.send(Message::Text(msg.into())).await.is_err() {
                    break;
                }
            }
        });
    }
    Json(json!({ "inuse": approx, "oslimit": 0 })).into_response()
}

#[derive(Serialize, Deserialize, Default)]
struct ClashConfigsDto {
    #[serde(default)]
    mode: String,
    #[serde(rename = "log-level", default)]
    log_level: String,
}

async fn get_configs(State(state): State<ClashApiState>) -> Json<Value> {
    let mode = state.router.clash_mode();
    Json(json!({
        "mode": if mode.is_empty() { "Rule".to_string() } else { mode },
        "log-level": state.log_factory.level().clash_str(),
        "ipv6": true,
    }))
}

async fn patch_configs(
    State(state): State<ClashApiState>,
    Json(patch_dto): Json<ClashConfigsDto>,
) -> StatusCode {
    if !patch_dto.mode.is_empty() {
        state.router.set_clash_mode(patch_dto.mode.clone());
        if state.store_mode {
            if let Some(ref cf) = state.cache_file {
                let _ = cf.store_mode(&patch_dto.mode);
            }
        }
    }
    if !patch_dto.log_level.is_empty() {
        let _ = state.log_factory.set_level_str(&patch_dto.log_level);
    }
    StatusCode::NO_CONTENT
}

async fn get_rules() -> Json<Value> {
    Json(json!({ "rules": [] }))
}

fn build_blocklist_payload(state: &ClashApiState) -> Value {
    let snap = state.router.blocklist().snapshot();
    let domain_ip_cache = state.router.dns_router().export_domain_ip_cache(256);
    json!({
        "rejectMode": snap.reject_mode,
        "totalHits": snap.total_hits,
        "entries": snap.entries,
        "blockedTotal": state.conn_mgr.total_blocked(),
        "recentBlocked": state.conn_mgr.blocked_snapshots(),
        "domainIpCache": domain_ip_cache,
    })
}

async fn get_blocklist(State(state): State<ClashApiState>) -> Json<Value> {
    Json(build_blocklist_payload(&state))
}

async fn put_blocklist(
    State(state): State<ClashApiState>,
    Json(body): Json<BlocklistOptions>,
) -> Json<Value> {
    let _ = state.router.update_blocklist(&body);
    Json(build_blocklist_payload(&state))
}

async fn delete_blocklist_events(State(state): State<ClashApiState>) -> StatusCode {
    state.conn_mgr.clear_blocked();
    StatusCode::NO_CONTENT
}

async fn serve_static_ui(
    State(state): State<ClashApiState>,
    Path(rel_path): Path<String>,
) -> Response {
    let Some(ref root) = state.external_ui else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let clean = rel_path.trim_start_matches('/');
    if clean.contains("..") {
        return StatusCode::FORBIDDEN.into_response();
    }
    let full = root.join(if clean.is_empty() { "index.html" } else { clean });
    match tokio::fs::read(&full).await {
        Ok(bytes) => {
            let mime = if full.extension().is_some_and(|e| e == "html") {
                "text/html; charset=utf-8"
            } else if full.extension().is_some_and(|e| e == "js") {
                "application/javascript"
            } else if full.extension().is_some_and(|e| e == "css") {
                "text/css"
            } else {
                "application/octet-stream"
            };
            ([(axum::http::header::CONTENT_TYPE, mime)], bytes).into_response()
        }
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}
