//! Pure-Rust background `BoxService` implementations (`derp`, `resolved`, `ssm-api`, `api`,
//! `ccm`, `ocm`, `oom-killer`, `usbip-server`, `usbip-client`, `hysteria-realm`).

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::routing::get;
use axum::{Json, Router as AxumRouter};
use parking_lot::Mutex;
use serde_json::{Map, Value, json};
use sing::CancelToken;
use sing_box_common::adapter::{BoxService, InboundContext, Lifecycle, OutboundManager, StartStage};
use sing_box_common::log::ContextLogger;
use sing_box_dns::DnsRouter;
use sing_box_option::constant::{
    TYPE_API, TYPE_CCM, TYPE_DERP, TYPE_HYSTERIA_REALM, TYPE_OCM, TYPE_OOM_KILLER, TYPE_RESOLVED,
    TYPE_SSM_API, TYPE_USBIP_CLIENT, TYPE_USBIP_SERVER,
};
use sing_box_option::protocol::Service as ServiceOption;
use sing_box_route::ConnectionManager;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

fn opt_listen_addr(options: &Map<String, Value>, default_port: u16) -> SocketAddr {
    let ip: IpAddr = options
        .get("listen")
        .and_then(Value::as_str)
        .and_then(|s| s.parse().ok())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let port = options
        .get("listen_port")
        .and_then(Value::as_u64)
        .map(|p| p as u16)
        .unwrap_or(default_port);
    SocketAddr::new(ip, port)
}

// ============================================================================
// 1. DerpService (`tailscale::DerpServer` + optional STUN UDP listener)
// ============================================================================

pub struct DerpBoxService {
    tag: String,
    listen: SocketAddr,
    stun_port: Option<u16>,
    server: Arc<tailscale::DerpServer>,
    cancel: Mutex<CancelToken>,
}

impl DerpBoxService {
    pub fn from_options(tag: String, options: &Map<String, Value>) -> Arc<Self> {
        let listen = opt_listen_addr(options, 3340);
        let stun_port = options
            .get("stun")
            .and_then(Value::as_object)
            .and_then(|s| {
                let enabled = s.get("enabled").and_then(Value::as_bool).unwrap_or(false);
                enabled.then(|| {
                    s.get("listen_port")
                        .and_then(Value::as_u64)
                        .map(|p| p as u16)
                        .unwrap_or(3478)
                })
            });
        let node_priv = tailscale::NodePrivate::random();
        let server = Arc::new(tailscale::DerpServer::new(node_priv));
        Arc::new(Self {
            tag,
            listen,
            stun_port,
            server,
            cancel: Mutex::new(CancelToken::new()),
        })
    }
}

#[async_trait]
impl Lifecycle for DerpBoxService {
    async fn start_stage(&self, stage: StartStage, _cancel: &CancelToken) -> io::Result<()> {
        if stage != StartStage::Start {
            return Ok(());
        }
        let tok = CancelToken::new();
        *self.cancel.lock() = tok.clone();

        let tcp_listener = TcpListener::bind(self.listen).await?;
        let srv = Arc::clone(&self.server);
        let tok_tcp = tok.child();
        tokio::spawn(async move {
            loop {
                let acc = tokio::select! {
                    _ = tok_tcp.cancelled() => break,
                    r = tcp_listener.accept() => r,
                };
                let Ok((stream, peer_addr)) = acc else { break };
                let s = Arc::clone(&srv);
                tokio::spawn(async move {
                    let _ = s.handle_http_stream(Box::new(stream), Some(peer_addr)).await;
                });
            }
        });

        if let Some(sport) = self.stun_port {
            let stun_addr = SocketAddr::new(self.listen.ip(), sport);
            if let Ok(stun_srv) = tailscale::StunServer::bind(stun_addr).await {
                let stun_arc = Arc::new(stun_srv);
                let tok_stun = tok.child();
                tokio::spawn(async move {
                    let _ = stun_arc.serve(tok_stun).await;
                });
            }
        }
        Ok(())
    }

    async fn close(&self) -> io::Result<()> {
        self.cancel.lock().cancel();
        Ok(())
    }
}

#[async_trait]
impl BoxService for DerpBoxService {
    fn service_type(&self) -> &str {
        TYPE_DERP
    }
    fn tag(&self) -> &str {
        &self.tag
    }
}

// ============================================================================
// 2. ResolvedBoxService (local UDP + TCP DNS stub forwarding to `DnsRouter`)
// ============================================================================

pub struct ResolvedBoxService {
    tag: String,
    listen: SocketAddr,
    dns_router: Arc<DnsRouter>,
    cancel: Mutex<CancelToken>,
}

impl ResolvedBoxService {
    pub fn from_options(
        tag: String,
        options: &Map<String, Value>,
        dns_router: Arc<DnsRouter>,
    ) -> Arc<Self> {
        let listen = opt_listen_addr(options, 5353);
        Arc::new(Self {
            tag,
            listen,
            dns_router,
            cancel: Mutex::new(CancelToken::new()),
        })
    }
}

#[async_trait]
impl Lifecycle for ResolvedBoxService {
    async fn start_stage(&self, stage: StartStage, _cancel: &CancelToken) -> io::Result<()> {
        if stage != StartStage::Start {
            return Ok(());
        }
        let tok = CancelToken::new();
        *self.cancel.lock() = tok.clone();

        let udp = Arc::new(UdpSocket::bind(self.listen).await?);
        let dns_u = Arc::clone(&self.dns_router);
        let tok_u = tok.child();
        let udp_rx = Arc::clone(&udp);
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                let r = tokio::select! {
                    _ = tok_u.cancelled() => break,
                    res = udp_rx.recv_from(&mut buf) => res,
                };
                let Ok((n, peer)) = r else { break };
                let query = buf[..n].to_vec();
                let u_send = Arc::clone(&udp);
                let dns_c = Arc::clone(&dns_u);
                let c_q = tok_u.child();
                tokio::spawn(async move {
                    let ictx = InboundContext::default();
                    if let Ok(resp) = dns_c.exchange_wire(&c_q, &query, ictx).await {
                        let _ = u_send.send_to(&resp, peer).await;
                    }
                });
            }
        });

        let tcp = TcpListener::bind(self.listen).await?;
        let dns_t = Arc::clone(&self.dns_router);
        let tok_t = tok.child();
        tokio::spawn(async move {
            loop {
                let acc = tokio::select! {
                    _ = tok_t.cancelled() => break,
                    r = tcp.accept() => r,
                };
                let Ok((mut s, _)) = acc else { break };
                let dns_c = Arc::clone(&dns_t);
                let c_q = tok_t.child();
                tokio::spawn(async move {
                    let mut len_b = [0u8; 2];
                    if s.read_exact(&mut len_b).await.is_err() {
                        return;
                    }
                    let qlen = u16::from_be_bytes(len_b) as usize;
                    let mut q = vec![0u8; qlen];
                    if s.read_exact(&mut q).await.is_err() {
                        return;
                    }
                    if let Ok(resp) = dns_c.exchange_wire(&c_q, &q, InboundContext::default()).await {
                        let rlen = (resp.len() as u16).to_be_bytes();
                        let _ = s.write_all(&rlen).await;
                        let _ = s.write_all(&resp).await;
                    }
                });
            }
        });

        Ok(())
    }

    async fn close(&self) -> io::Result<()> {
        self.cancel.lock().cancel();
        Ok(())
    }
}

#[async_trait]
impl BoxService for ResolvedBoxService {
    fn service_type(&self) -> &str {
        TYPE_RESOLVED
    }
    fn tag(&self) -> &str {
        &self.tag
    }
}

// ============================================================================
// 3. OomKillerBoxService (memory monitor closing active connections over limit)
// ============================================================================

pub struct OomKillerBoxService {
    tag: String,
    memory_limit_bytes: u64,
    conn_mgr: Arc<ConnectionManager>,
    logger: ContextLogger,
    cancel: Mutex<CancelToken>,
}

impl OomKillerBoxService {
    pub fn from_options(
        tag: String,
        options: &Map<String, Value>,
        conn_mgr: Arc<ConnectionManager>,
        logger: ContextLogger,
    ) -> Arc<Self> {
        let memory_limit_bytes = options
            .get("memory_limit")
            .and_then(|v| serde_json::from_value::<sing_box_option::badoption::MemoryBytes>(v.clone()).ok())
            .map(|m| m.0)
            .unwrap_or(50 * 1024 * 1024);
        Arc::new(Self {
            tag,
            memory_limit_bytes,
            conn_mgr,
            logger,
            cancel: Mutex::new(CancelToken::new()),
        })
    }
}

#[async_trait]
impl Lifecycle for OomKillerBoxService {
    async fn start_stage(&self, stage: StartStage, _cancel: &CancelToken) -> io::Result<()> {
        if stage != StartStage::PostStart || self.memory_limit_bytes == 0 {
            return Ok(());
        }
        let tok = CancelToken::new();
        *self.cancel.lock() = tok.clone();
        let limit = self.memory_limit_bytes;
        let mgr = Arc::clone(&self.conn_mgr);
        let log = self.logger.clone();
        tokio::spawn(async move {
            let mut iv = tokio::time::interval(Duration::from_secs(2));
            loop {
                tokio::select! {
                    _ = tok.cancelled() => break,
                    _ = iv.tick() => {}
                }
                let real_mem = hiddify_net::sys_metrics::process_memory_bytes();
                let used = if real_mem > 0 {
                    real_mem
                } else {
                    (mgr.active_count() as u64) * 65536
                };
                if used > limit {
                    let closed = mgr.close_all_connections();
                    log.warn(format!(
                        "oom-killer: memory footprint {used}B > {limit}B; closed {closed} connections"
                    ));
                }
            }
        });
        Ok(())
    }

    async fn close(&self) -> io::Result<()> {
        self.cancel.lock().cancel();
        Ok(())
    }
}

#[async_trait]
impl BoxService for OomKillerBoxService {
    fn service_type(&self) -> &str {
        TYPE_OOM_KILLER
    }
    fn tag(&self) -> &str {
        &self.tag
    }
}

// ============================================================================
// 4. HttpControlBoxService (`api`, `ssm-api`, `ccm`, `ocm`)
// ============================================================================

pub struct HttpControlBoxService {
    svc_type: String,
    tag: String,
    listen: SocketAddr,
    outbound_manager: Arc<dyn OutboundManager>,
    conn_mgr: Arc<ConnectionManager>,
    cancel: Mutex<CancelToken>,
    serve_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl HttpControlBoxService {
    pub fn from_options(
        svc_type: String,
        tag: String,
        options: &Map<String, Value>,
        outbound_manager: Arc<dyn OutboundManager>,
        conn_mgr: Arc<ConnectionManager>,
    ) -> Arc<Self> {
        let listen = opt_listen_addr(options, 9091);
        Arc::new(Self {
            svc_type,
            tag,
            listen,
            outbound_manager,
            conn_mgr,
            cancel: Mutex::new(CancelToken::new()),
            serve_task: Mutex::new(None),
        })
    }
}

#[async_trait]
impl Lifecycle for HttpControlBoxService {
    async fn start_stage(&self, stage: StartStage, _cancel: &CancelToken) -> io::Result<()> {
        if stage != StartStage::Start {
            return Ok(());
        }
        let listener = TcpListener::bind(self.listen).await?;
        let tok = CancelToken::new();
        *self.cancel.lock() = tok.clone();
        let stype = self.svc_type.clone();
        let om = Arc::clone(&self.outbound_manager);
        let cm = Arc::clone(&self.conn_mgr);

        let app = AxumRouter::new()
            .route(
                "/server/v1/stats",
                get({
                    let cm_s = Arc::clone(&cm);
                    move || async move {
                        Json(json!({
                            "upload": cm_s.total_upload(),
                            "download": cm_s.total_download(),
                            "active_connections": cm_s.active_count(),
                        }))
                    }
                }),
            )
            .route(
                "/status",
                get(move || async move {
                    let count = om.outbounds().len();
                    Json(json!({
                        "service": stype,
                        "status": "ok",
                        "outbounds": count,
                        "active_connections": cm.active_count(),
                    }))
                }),
            );

        let wrapped = crate::clashapi::ResetOnShutdownListener::new(listener, tok.clone());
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

    async fn close(&self) -> io::Result<()> {
        self.cancel.lock().cancel();
        let task = self.serve_task.lock().take();
        if let Some(mut h) = task {
            if tokio::time::timeout(std::time::Duration::from_millis(500), &mut h)
                .await
                .is_err()
            {
                h.abort();
                let _ = h.await;
            }
        }
        Ok(())
    }
}

#[async_trait]
impl BoxService for HttpControlBoxService {
    fn service_type(&self) -> &str {
        &self.svc_type
    }
    fn tag(&self) -> &str {
        &self.tag
    }
}

// ============================================================================
// 5. UsbIp & HysteriaRealm Services (`usbip-server`, `usbip-client`, `hysteria-realm`)
// ============================================================================

pub struct ManagedPassiveBoxService {
    svc_type: String,
    tag: String,
    listen: Option<SocketAddr>,
    usbip_srv: Mutex<Option<Arc<sing_usbip::ServerService>>>,
    cancel: Mutex<CancelToken>,
}

impl ManagedPassiveBoxService {
    pub fn from_options(svc_type: String, tag: String, options: &Map<String, Value>) -> Arc<Self> {
        let listen = options
            .get("listen_port")
            .and_then(Value::as_u64)
            .map(|p| opt_listen_addr(options, p as u16));
        Arc::new(Self {
            svc_type,
            tag,
            listen,
            usbip_srv: Mutex::new(None),
            cancel: Mutex::new(CancelToken::new()),
        })
    }
}

fn encode_stun_xor_binding_response(tx_id: [u8; 12], peer: SocketAddr) -> Vec<u8> {
    const MAGIC: u32 = 0x2112_A442;
    let xor_port = peer.port() ^ ((MAGIC >> 16) as u16);
    let mut attr = Vec::with_capacity(24);
    attr.extend_from_slice(&0x0020u16.to_be_bytes()); // XOR-MAPPED-ADDRESS
    match peer.ip() {
        IpAddr::V4(v4) => {
            attr.extend_from_slice(&8u16.to_be_bytes());
            attr.push(0);
            attr.push(0x01);
            attr.extend_from_slice(&xor_port.to_be_bytes());
            let m = MAGIC.to_be_bytes();
            let o = v4.octets();
            for i in 0..4 {
                attr.push(o[i] ^ m[i]);
            }
        }
        IpAddr::V6(v6) => {
            attr.extend_from_slice(&20u16.to_be_bytes());
            attr.push(0);
            attr.push(0x02);
            attr.extend_from_slice(&xor_port.to_be_bytes());
            let mut key = [0u8; 16];
            key[..4].copy_from_slice(&MAGIC.to_be_bytes());
            key[4..].copy_from_slice(&tx_id);
            let o = v6.octets();
            for i in 0..16 {
                attr.push(o[i] ^ key[i]);
            }
        }
    }
    let mut out = Vec::with_capacity(20 + attr.len());
    out.extend_from_slice(&0x0101u16.to_be_bytes()); // Binding Success Response
    out.extend_from_slice(&(attr.len() as u16).to_be_bytes());
    out.extend_from_slice(&MAGIC.to_be_bytes());
    out.extend_from_slice(&tx_id);
    out.extend_from_slice(&attr);
    out
}

#[async_trait]
impl Lifecycle for ManagedPassiveBoxService {
    async fn start_stage(&self, stage: StartStage, _cancel: &CancelToken) -> io::Result<()> {
        if stage != StartStage::Start {
            return Ok(());
        }
        if let Some(addr) = self.listen {
            if self.svc_type == TYPE_USBIP_SERVER {
                let host = sing_usbip::DynamicHost::new();
                let srv = sing_usbip::ServerService::new_dynamic(
                    sing_usbip::ServerOptions {
                        listen_address: sing::Socksaddr::from_socket_addr(addr),
                        ..Default::default()
                    },
                    host,
                );
                srv.start().await.map_err(|e| io::Error::other(e.to_string()))?;
                *self.usbip_srv.lock() = Some(srv);
            } else if self.svc_type == TYPE_HYSTERIA_REALM {
                let udp = UdpSocket::bind(addr).await?;
                let tok = CancelToken::new();
                *self.cancel.lock() = tok.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    loop {
                        let r = tokio::select! {
                            _ = tok.cancelled() => break,
                            res = udp.recv_from(&mut buf) => res,
                        };
                        let Ok((n, peer)) = r else { break };
                        if let Ok(req) = sing_quic::StunMessage::decode(&buf[..n]) {
                            let resp = encode_stun_xor_binding_response(req.transaction_id, peer);
                            let _ = udp.send_to(&resp, peer).await;
                        }
                    }
                });
            }
        }
        Ok(())
    }

    async fn close(&self) -> io::Result<()> {
        self.cancel.lock().cancel();
        let taken = self.usbip_srv.lock().take();
        if let Some(srv) = taken {
            srv.close().await;
        }
        Ok(())
    }
}

#[async_trait]
impl BoxService for ManagedPassiveBoxService {
    fn service_type(&self) -> &str {
        &self.svc_type
    }
    fn tag(&self) -> &str {
        &self.tag
    }
}

pub fn build_box_service(
    opt: &ServiceOption,
    dns_router: &Arc<DnsRouter>,
    outbound_manager: &Arc<dyn OutboundManager>,
    conn_mgr: &Arc<ConnectionManager>,
    logger: ContextLogger,
) -> Result<Arc<dyn BoxService>, String> {
    let tag = opt.tag.clone();
    match opt.service_type.as_str() {
        TYPE_DERP => Ok(DerpBoxService::from_options(tag, &opt.options)),
        TYPE_RESOLVED => Ok(ResolvedBoxService::from_options(
            tag,
            &opt.options,
            Arc::clone(dns_router),
        )),
        TYPE_OOM_KILLER => Ok(OomKillerBoxService::from_options(
            tag,
            &opt.options,
            Arc::clone(conn_mgr),
            logger,
        )),
        TYPE_API | TYPE_SSM_API | TYPE_CCM | TYPE_OCM => Ok(HttpControlBoxService::from_options(
            opt.service_type.clone(),
            tag,
            &opt.options,
            Arc::clone(outbound_manager),
            Arc::clone(conn_mgr),
        )),
        TYPE_USBIP_SERVER | TYPE_USBIP_CLIENT | TYPE_HYSTERIA_REALM => Ok(
            ManagedPassiveBoxService::from_options(opt.service_type.clone(), tag, &opt.options),
        ),
        other => Err(format!("unknown service type: {other}")),
    }
}
