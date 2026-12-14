use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::Engine as _;
use bytes::Bytes;
use dnscrypt::{CachedClient as DnsCryptCachedClient, ServerStamp, StampProtoType};
use http::Request;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use ipnet::IpNet;
use parking_lot::{Mutex, RwLock};
use quinn::{Endpoint, EndpointConfig, TokioRuntime};
use regex::Regex;
use sing::{
    AsyncStream, CancelToken, Dialer, PacketBuf, Socksaddr, TlsClientConnector,
};
use sing_box_common::adapter::{
    DnsTransport, DnsTransportManager, Lifecycle, OutboundManager, StartStage,
};
use sing_box_common::dialer::build_dialer;
use sing_box_common::log::ContextLogger;
use sing_box_common::tls::build_client_tls;
use sing_box_option::constant::{
    DEFAULT_DNS_TTL, DNS_GROUP_MODE_FASTEST, DNS_GROUP_MODE_PARALLEL, DNS_GROUP_MODE_SEQUENTIAL,
    DNS_GROUP_MODE_STABLE, DNS_TYPE_DHCP, DNS_TYPE_FAKEIP, DNS_TYPE_GROUP, DNS_TYPE_HOSTS,
    DNS_TYPE_HTTP3, DNS_TYPE_HTTPS, DNS_TYPE_LOCAL, DNS_TYPE_MDNS, DNS_TYPE_MULTI, DNS_TYPE_QUIC,
    DNS_TYPE_SDNS, DNS_TYPE_TCP, DNS_TYPE_TLS, DNS_TYPE_UDP,
};
use sing_box_option::dns::{
    DNSServerOptions, DNSServerSpecific, FakeIPDNSServerOptions, GroupDNSServerOptions,
    HostsDNSServerOptions, MultiDNSServerOptions, RemoteDNSServerOptions,
    RemoteHTTPSDNSServerOptions, RemoteTLSDNSServerOptions, SDNSDNSServerOptions,
};
use sing_quic::h3_lite::{H3Request, open_h3_control_stream, read_h3_response, spawn_h3_uni_drain, write_h3_request};
use sing_quic::{QuicPacketSocket, quinn_client_config};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::wire::{
    DnsMessage, QTYPE_A, QTYPE_AAAA, RCODE_NOERROR, RCODE_NXDOMAIN, RCODE_REFUSED, RCODE_SERVFAIL,
    build_fixed_response, build_rcode_response, normalize_fqdn, set_wire_txid,
};

const DEFAULT_GROUP_ERROR_TTL: Duration = Duration::from_secs(60);
const DEFAULT_GROUP_WIN_TTL: Duration = Duration::from_secs(600);

/// Registry implementing `DnsTransportManager` with hot-reload replacement support.
#[derive(Default)]
pub struct DnsTransportRegistry {
    map: RwLock<HashMap<String, Arc<dyn DnsTransport>>>,
    order: RwLock<Vec<Arc<dyn DnsTransport>>>,
    default_tag: Mutex<Option<String>>,
    fakeip_pool: RwLock<Option<Arc<FakeIpPool>>>,
}

impl DnsTransportRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&self, transport: Arc<dyn DnsTransport>) {
        let tag = transport.tag().to_string();
        if !tag.is_empty() {
            self.map.write().insert(tag.clone(), Arc::clone(&transport));
            let mut def = self.default_tag.lock();
            if def.is_none() {
                *def = Some(tag);
            }
        }
        self.order.write().push(transport);
    }

    pub fn set_default_tag(&self, tag: impl Into<String>) {
        let s = tag.into();
        if !s.is_empty() {
            *self.default_tag.lock() = Some(s);
        }
    }

    pub fn set_fakeip_pool(&self, pool: Option<Arc<FakeIpPool>>) {
        *self.fakeip_pool.write() = pool;
    }

    pub fn fakeip_pool(&self) -> Option<Arc<FakeIpPool>> {
        self.fakeip_pool.read().clone()
    }

    pub fn replace_all(
        &self,
        transports: Vec<Arc<dyn DnsTransport>>,
        final_tag: &str,
        fakeip_pool: Option<Arc<FakeIpPool>>,
    ) {
        let mut m = HashMap::with_capacity(transports.len());
        for t in &transports {
            if !t.tag().is_empty() {
                m.insert(t.tag().to_string(), Arc::clone(t));
            }
        }
        *self.map.write() = m;
        *self.order.write() = transports;
        *self.default_tag.lock() = if final_tag.is_empty() {
            None
        } else {
            Some(final_tag.to_string())
        };
        *self.fakeip_pool.write() = fakeip_pool;
    }
}

impl DnsTransportManager for DnsTransportRegistry {
    fn transport(&self, tag: &str) -> Option<Arc<dyn DnsTransport>> {
        self.map.read().get(tag).cloned()
    }

    fn default_transport(&self) -> Option<Arc<dyn DnsTransport>> {
        if let Some(ref tag) = *self.default_tag.lock() {
            if let Some(t) = self.map.read().get(tag).cloned() {
                return Some(t);
            }
        }
        self.order.read().first().cloned()
    }

    fn direct_fallback_transport(&self) -> Option<Arc<dyn DnsTransport>> {
        let is_direct_leaf = |t: &Arc<dyn DnsTransport>| -> bool {
            let ty = t.transport_type();
            ty != DNS_TYPE_GROUP
                && ty != DNS_TYPE_MULTI
                && ty != DNS_TYPE_FAKEIP
                && ty != DNS_TYPE_HOSTS
                && t.dependencies()
                    .iter()
                    .all(|d| d.is_empty() || d == sing_box_option::constant::TYPE_DIRECT)
        };

        if let Some(def) = self.default_transport() {
            if is_direct_leaf(&def) {
                return Some(def);
            }
        }

        let map = self.map.read();
        for preferred in ["dns-direct", "dns-local", "local"] {
            if let Some(t) = map.get(preferred) {
                if is_direct_leaf(t) {
                    return Some(Arc::clone(t));
                }
            }
        }
        drop(map);

        for t in self.order.read().iter() {
            if is_direct_leaf(t) {
                return Some(Arc::clone(t));
            }
        }
        None
    }

    fn transports(&self) -> Vec<Arc<dyn DnsTransport>> {
        self.order.read().clone()
    }
}

pub type BuiltDnsTransport = (Arc<dyn DnsTransport>, Option<Arc<FakeIpPool>>);

/// Constructs a `DnsTransport` from `DNSServerOptions`.
pub fn build_dns_transport(
    opts: &DNSServerOptions,
    outbound_manager: Option<Arc<dyn OutboundManager>>,
    dns_registry: Arc<DnsTransportRegistry>,
    logger: ContextLogger,
) -> Result<BuiltDnsTransport, String> {
    let tag = opts.tag.clone();
    match &opts.specific {
        DNSServerSpecific::Local(o) => {
            let dialer = build_dialer(&o.dialer, outbound_manager, None)?;
            Ok((
                Arc::new(LocalDnsTransport {
                    transport_type: DNS_TYPE_LOCAL.into(),
                    tag,
                    dialer,
                }),
                None,
            ))
        }
        DNSServerSpecific::Dhcp(o) => {
            let dialer = build_dialer(&o.local.dialer, outbound_manager, None)?;
            Ok((
                Arc::new(LocalDnsTransport {
                    transport_type: DNS_TYPE_DHCP.into(),
                    tag,
                    dialer,
                }),
                None,
            ))
        }
        DNSServerSpecific::Mdns(o) => {
            let dialer = build_dialer(&o.local.dialer, outbound_manager, None)?;
            Ok((
                Arc::new(LocalDnsTransport {
                    transport_type: DNS_TYPE_MDNS.into(),
                    tag,
                    dialer,
                }),
                None,
            ))
        }
        DNSServerSpecific::EndpointBound(_) => {
            let dialer = Arc::new(sing::SystemDialer::new());
            Ok((
                Arc::new(LocalDnsTransport {
                    transport_type: opts.server_type.clone(),
                    tag,
                    dialer,
                }),
                None,
            ))
        }
        DNSServerSpecific::Hosts(o) => Ok((
            Arc::new(HostsDnsTransport::from_options(tag, o)?),
            None,
        )),
        DNSServerSpecific::FakeIp(o) => {
            let pool = Arc::new(FakeIpPool::from_options(o));
            Ok((
                Arc::new(FakeIpDnsTransport {
                    tag,
                    pool: Arc::clone(&pool),
                }),
                Some(pool),
            ))
        }
        DNSServerSpecific::Udp(o) => Ok((
            Arc::new(UdpDnsTransport::from_options(tag, o, outbound_manager)?),
            None,
        )),
        DNSServerSpecific::Tcp(o) => Ok((
            Arc::new(TcpDnsTransport::from_options(tag, o, outbound_manager)?),
            None,
        )),
        DNSServerSpecific::Tls(o) => Ok((
            Arc::new(TlsDnsTransport::from_options(tag, o, outbound_manager)?),
            None,
        )),
        DNSServerSpecific::Https(o) => Ok((
            Arc::new(HttpsDnsTransport::from_options(tag, o, outbound_manager)?),
            None,
        )),
        DNSServerSpecific::Quic(o) => Ok((
            Arc::new(QuicDnsTransport::from_options(tag, o, outbound_manager)?),
            None,
        )),
        DNSServerSpecific::Http3(o) => Ok((
            Arc::new(Http3DnsTransport::from_options(tag, o, outbound_manager)?),
            None,
        )),
        DNSServerSpecific::Sdns(o) => Ok((
            Arc::new(SdnsTransport::from_options(tag, o, outbound_manager)?),
            None,
        )),
        DNSServerSpecific::Group(o) => Ok((
            Arc::new(GroupDnsTransport::from_group_options(
                DNS_TYPE_GROUP.into(),
                tag,
                o,
                dns_registry,
                logger,
            )?),
            None,
        )),
        DNSServerSpecific::Multi(o) => Ok((
            Arc::new(GroupDnsTransport::from_multi_options(
                tag,
                o,
                dns_registry,
                logger,
            )?),
            None,
        )),
    }
}

// ============================================================================
// 1. UDP & TCP DNS Transports
// ============================================================================

pub struct UdpDnsTransport {
    tag: String,
    dest: Socksaddr,
    dialer: Arc<dyn Dialer>,
    deps: Vec<String>,
}

impl UdpDnsTransport {
    pub fn from_options(
        tag: String,
        opts: &RemoteDNSServerOptions,
        outbound_manager: Option<Arc<dyn OutboundManager>>,
    ) -> Result<Self, String> {
        if opts.server.is_empty() {
            return Err("missing UDP DNS server address".into());
        }
        let port = if opts.server_port == 0 {
            53
        } else {
            opts.server_port
        };
        let dest = Socksaddr::parse(&format!("{}:{port}", opts.server));
        let deps = if opts.dialer.detour.is_empty() {
            Vec::new()
        } else {
            vec![opts.dialer.detour.clone()]
        };
        let dialer = build_dialer(&opts.dialer, outbound_manager, None)?;
        Ok(Self {
            tag,
            dest,
            dialer,
            deps,
        })
    }
}

#[async_trait]
impl Lifecycle for UdpDnsTransport {}

#[async_trait]
impl DnsTransport for UdpDnsTransport {
    fn transport_type(&self) -> &str {
        DNS_TYPE_UDP
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn dependencies(&self) -> &[String] {
        &self.deps
    }

    async fn exchange(&self, cancel: &CancelToken, wire_query: &[u8]) -> io::Result<Vec<u8>> {
        let pconn = self.dialer.listen_packet(cancel, &self.dest).await?;
        pconn
            .write_packet(
                PacketBuf::from_slice_with_headroom(0, wire_query, 0),
                &self.dest,
            )
            .await?;
        let mut rbuf = PacketBuf::with_size(4096);
        let read_res = tokio::select! {
            _ = cancel.cancelled() => Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled")),
            r = tokio::time::timeout(Duration::from_secs(10), pconn.read_packet(&mut rbuf)) => {
                r.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "UDP DNS timeout"))?
            }
        };
        let _ = pconn.close().await;
        read_res?;
        Ok(rbuf.bytes().to_vec())
    }
}

pub struct TcpDnsTransport {
    tag: String,
    dest: Socksaddr,
    dialer: Arc<dyn Dialer>,
    deps: Vec<String>,
}

impl TcpDnsTransport {
    pub fn from_options(
        tag: String,
        opts: &RemoteDNSServerOptions,
        outbound_manager: Option<Arc<dyn OutboundManager>>,
    ) -> Result<Self, String> {
        if opts.server.is_empty() {
            return Err("missing TCP DNS server address".into());
        }
        let port = if opts.server_port == 0 {
            53
        } else {
            opts.server_port
        };
        let dest = Socksaddr::parse(&format!("{}:{port}", opts.server));
        let deps = if opts.dialer.detour.is_empty() {
            Vec::new()
        } else {
            vec![opts.dialer.detour.clone()]
        };
        let dialer = build_dialer(&opts.dialer, outbound_manager, None)?;
        Ok(Self {
            tag,
            dest,
            dialer,
            deps,
        })
    }
}

#[async_trait]
impl Lifecycle for TcpDnsTransport {}

#[async_trait]
impl DnsTransport for TcpDnsTransport {
    fn transport_type(&self) -> &str {
        DNS_TYPE_TCP
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn dependencies(&self) -> &[String] {
        &self.deps
    }

    async fn exchange(&self, cancel: &CancelToken, wire_query: &[u8]) -> io::Result<Vec<u8>> {
        let mut stream = self.dialer.dial_stream(cancel, &self.dest).await?;
        exchange_dns_over_stream(cancel, &mut stream, wire_query).await
    }
}

async fn exchange_dns_over_stream<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + ?Sized>(
    cancel: &CancelToken,
    stream: &mut S,
    wire_query: &[u8],
) -> io::Result<Vec<u8>> {
    let mut framed = Vec::with_capacity(2 + wire_query.len());
    framed.extend_from_slice(&(wire_query.len() as u16).to_be_bytes());
    framed.extend_from_slice(wire_query);
    stream.write_all(&framed).await?;
    stream.flush().await?;

    let mut len_buf = [0u8; 2];
    tokio::select! {
        _ = cancel.cancelled() => return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled")),
        r = stream.read_exact(&mut len_buf) => { r?; }
    }
    let resp_len = usize::from(u16::from_be_bytes(len_buf));
    let mut resp = vec![0u8; resp_len];
    stream.read_exact(&mut resp).await?;
    Ok(resp)
}

// ============================================================================
// 2. DoT (TLS) & DoH (HTTPS) DNS Transports
// ============================================================================

const DOT_IDLE_TTL: Duration = Duration::from_secs(30);
const DOT_MAX_IDLE_CONNS: usize = 4;
const DOH_H2_IDLE_TTL: Duration = Duration::from_secs(90);

struct PooledH2Sender {
    sender: hyper::client::conn::http2::SendRequest<Full<Bytes>>,
    last_used: Instant,
}

enum H2SendError {
    Transport(io::Error),
    HttpStatus(http::StatusCode),
}

pub struct TlsDnsTransport {
    tag: String,
    dest: Socksaddr,
    dialer: Arc<dyn Dialer>,
    tls: Arc<dyn TlsClientConnector>,
    deps: Vec<String>,
    pool: Arc<tokio::sync::Mutex<Vec<(sing::BoxStream, Instant)>>>,
}

impl TlsDnsTransport {
    pub fn from_options(
        tag: String,
        opts: &RemoteTLSDNSServerOptions,
        outbound_manager: Option<Arc<dyn OutboundManager>>,
    ) -> Result<Self, String> {
        if opts.remote.server.is_empty() {
            return Err("missing TLS DNS server address".into());
        }
        let port = if opts.remote.server_port == 0 {
            853
        } else {
            opts.remote.server_port
        };
        let dest = if opts.remote.server.contains(':') && !opts.remote.server.starts_with('[') {
            Socksaddr::parse(&format!("[{}]:{port}", opts.remote.server))
        } else {
            Socksaddr::parse(&format!("{}:{port}", opts.remote.server))
        };
        let deps = if opts.remote.dialer.detour.is_empty() {
            Vec::new()
        } else {
            vec![opts.remote.dialer.detour.clone()]
        };
        let dialer = build_dialer(&opts.remote.dialer, outbound_manager, None)?;
        let mut tls_opts = opts.tls.clone().unwrap_or_default();
        tls_opts.enabled = true;
        let tls = build_client_tls(&opts.remote.server, &tls_opts)?
            .ok_or_else(|| "failed to build DoT TLS client".to_string())?;
        Ok(Self {
            tag,
            dest,
            dialer,
            tls,
            deps,
            pool: Arc::new(tokio::sync::Mutex::new(Vec::new())),
        })
    }

    async fn pop_pooled_stream(&self) -> Option<sing::BoxStream> {
        let mut guard = self.pool.lock().await;
        let now = Instant::now();
        while let Some((stream, last_used)) = guard.pop() {
            if now.saturating_duration_since(last_used) < DOT_IDLE_TTL {
                return Some(stream);
            }
        }
        None
    }

    async fn push_pooled_stream(&self, stream: sing::BoxStream) {
        let mut guard = self.pool.lock().await;
        let now = Instant::now();
        guard.retain(|(_, ts)| now.saturating_duration_since(*ts) < DOT_IDLE_TTL);
        if guard.len() < DOT_MAX_IDLE_CONNS {
            guard.push((stream, now));
        }
    }
}

#[async_trait]
impl Lifecycle for TlsDnsTransport {
    async fn close(&self) -> io::Result<()> {
        self.pool.lock().await.clear();
        Ok(())
    }
}

#[async_trait]
impl DnsTransport for TlsDnsTransport {
    fn transport_type(&self) -> &str {
        DNS_TYPE_TLS
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn dependencies(&self) -> &[String] {
        &self.deps
    }

    async fn exchange(&self, cancel: &CancelToken, wire_query: &[u8]) -> io::Result<Vec<u8>> {
        if let Some(mut pooled) = self.pop_pooled_stream().await {
            if let Ok(resp) = exchange_dns_over_stream(cancel, &mut *pooled, wire_query).await {
                self.push_pooled_stream(pooled).await;
                return Ok(resp);
            }
        }
        let tcp = self.dialer.dial_stream(cancel, &self.dest).await?;
        let tls_stream = self.tls.connect(cancel, tcp).await?;
        let mut boxed: sing::BoxStream = Box::new(TlsBoxAdapter(tls_stream));
        let resp = exchange_dns_over_stream(cancel, &mut *boxed, wire_query).await?;
        self.push_pooled_stream(boxed).await;
        Ok(resp)
    }
}

pub struct HttpsDnsTransport {
    tag: String,
    dest: Socksaddr,
    host: String,
    path: String,
    method: String,
    headers: Vec<(String, String)>,
    dialer: Arc<dyn Dialer>,
    tls: Option<Arc<dyn TlsClientConnector>>,
    deps: Vec<String>,
    h2_pool: Arc<Mutex<Option<PooledH2Sender>>>,
    h2_dial_lock: Arc<tokio::sync::Mutex<()>>,
}

impl HttpsDnsTransport {
    pub fn from_options(
        tag: String,
        opts: &RemoteHTTPSDNSServerOptions,
        outbound_manager: Option<Arc<dyn OutboundManager>>,
    ) -> Result<Self, String> {
        let server = &opts.remote_tls.remote.server;
        if server.is_empty() {
            return Err("missing HTTPS DNS server address".into());
        }
        let use_tls = opts.remote_tls.tls.as_ref().map(|t| t.enabled).unwrap_or(true);
        let port = if opts.remote_tls.remote.server_port == 0 {
            if use_tls { 443 } else { 80 }
        } else {
            opts.remote_tls.remote.server_port
        };
        let dest = if server.contains(':') && !server.starts_with('[') {
            Socksaddr::parse(&format!("[{server}]:{port}"))
        } else {
            Socksaddr::parse(&format!("{server}:{port}"))
        };
        let deps = if opts.remote_tls.remote.dialer.detour.is_empty() {
            Vec::new()
        } else {
            vec![opts.remote_tls.remote.dialer.detour.clone()]
        };
        let dialer = build_dialer(&opts.remote_tls.remote.dialer, outbound_manager, None)?;
        let tls = if use_tls {
            let mut tls_opts = opts.remote_tls.tls.clone().unwrap_or_default();
            tls_opts.enabled = true;
            if tls_opts.alpn.is_empty() {
                tls_opts.alpn = vec!["h2".to_string(), "http/1.1".to_string()].into();
            }
            build_client_tls(server, &tls_opts)?
        } else {
            None
        };
        let path = if opts.path.is_empty() {
            "/dns-query".to_string()
        } else if opts.path.starts_with('/') {
            opts.path.clone()
        } else {
            format!("/{}", opts.path)
        };
        let method = if opts.method.is_empty() {
            "POST".to_string()
        } else {
            opts.method.to_ascii_uppercase()
        };
        let mut headers = Vec::new();
        for (k, vs) in &opts.headers {
            for v in vs.iter() {
                headers.push((k.clone(), v.clone()));
            }
        }
        Ok(Self {
            tag,
            dest,
            host: server.clone(),
            path,
            method,
            headers,
            dialer,
            tls,
            deps,
            h2_pool: Arc::new(Mutex::new(None)),
            h2_dial_lock: Arc::new(tokio::sync::Mutex::new(())),
        })
    }

    fn build_h2_request(&self, uri: &str, body_bytes: Bytes) -> io::Result<Request<Full<Bytes>>> {
        let full_uri = format!("https://{}{uri}", self.host);
        let mut rb = Request::builder()
            .method(self.method.as_str())
            .uri(&full_uri)
            .header("accept", "application/dns-message")
            .header("content-type", "application/dns-message");
        for (k, v) in &self.headers {
            rb = rb.header(k.as_str(), v.as_str());
        }
        rb.body(Full::new(body_bytes))
            .map_err(|e| io::Error::other(e.to_string()))
    }

    fn take_live_h2_sender(&self) -> Option<hyper::client::conn::http2::SendRequest<Full<Bytes>>> {
        let mut guard = self.h2_pool.lock();
        if let Some(entry) = guard.as_mut() {
            if !entry.sender.is_closed()
                && Instant::now().saturating_duration_since(entry.last_used) < DOH_H2_IDLE_TTL
            {
                entry.last_used = Instant::now();
                return Some(entry.sender.clone());
            }
            *guard = None;
        }
        None
    }

    async fn send_h2_request(
        mut sender: hyper::client::conn::http2::SendRequest<Full<Bytes>>,
        req: Request<Full<Bytes>>,
    ) -> Result<Vec<u8>, H2SendError> {
        sender
            .ready()
            .await
            .map_err(|e| H2SendError::Transport(io::Error::other(e.to_string())))?;
        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| H2SendError::Transport(io::Error::other(e.to_string())))?;
        if !resp.status().is_success() {
            return Err(H2SendError::HttpStatus(resp.status()));
        }
        resp.into_body()
            .collect()
            .await
            .map_err(|e| H2SendError::Transport(io::Error::other(e.to_string())))
            .map(|collected| collected.to_bytes().to_vec())
    }
}

#[async_trait]
impl Lifecycle for HttpsDnsTransport {
    async fn close(&self) -> io::Result<()> {
        self.h2_pool.lock().take();
        Ok(())
    }
}

#[async_trait]
impl DnsTransport for HttpsDnsTransport {
    fn transport_type(&self) -> &str {
        DNS_TYPE_HTTPS
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn dependencies(&self) -> &[String] {
        &self.deps
    }

    async fn exchange(&self, cancel: &CancelToken, wire_query: &[u8]) -> io::Result<Vec<u8>> {
        let mut q = wire_query.to_vec();
        let orig_id = if q.len() >= 2 {
            u16::from_be_bytes([q[0], q[1]])
        } else {
            0
        };
        set_wire_txid(&mut q, 0); // RFC 8484 §4.1 recommends TXID = 0

        let (uri, body_bytes) = if self.method == "GET" {
            let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&q);
            let sep = if self.path.contains('?') { '&' } else { '?' };
            (format!("{}{sep}dns={b64}", self.path), Bytes::new())
        } else {
            (self.path.clone(), Bytes::from(q))
        };

        // Fast path: reuse an already-open multiplexed HTTP/2 DoH connection (1 RTT).
        if let Some(sender) = self.take_live_h2_sender() {
            let req = self.build_h2_request(&uri, body_bytes.clone())?;
            match Self::send_h2_request(sender, req).await {
                Ok(mut resp_bytes) => {
                    set_wire_txid(&mut resp_bytes, orig_id);
                    return Ok(resp_bytes);
                }
                Err(H2SendError::HttpStatus(status)) => {
                    return Err(io::Error::other(format!("DoH HTTP status {status}")));
                }
                Err(H2SendError::Transport(_)) => {
                    let mut guard = self.h2_pool.lock();
                    if guard.as_ref().is_some_and(|e| e.sender.is_closed()) {
                        *guard = None;
                    }
                }
            }
        }

        // Slow path: coalesce concurrent cold dials so parallel queries share one H2 handshake.
        let dial_guard = tokio::select! {
            _ = cancel.cancelled() => return Err(io::Error::new(io::ErrorKind::Interrupted, "DNS cancelled")),
            g = self.h2_dial_lock.lock() => g,
        };
        if let Some(sender) = self.take_live_h2_sender() {
            drop(dial_guard);
            let req = self.build_h2_request(&uri, body_bytes.clone())?;
            match Self::send_h2_request(sender, req).await {
                Ok(mut resp_bytes) => {
                    set_wire_txid(&mut resp_bytes, orig_id);
                    return Ok(resp_bytes);
                }
                Err(H2SendError::HttpStatus(status)) => {
                    return Err(io::Error::other(format!("DoH HTTP status {status}")));
                }
                Err(H2SendError::Transport(e)) => return Err(e),
            }
        }

        let tcp = self.dialer.dial_stream(cancel, &self.dest).await?;
        let (io_stream, use_h2): (sing::BoxStream, bool) = if let Some(ref tls) = self.tls {
            let tls_s = tls.connect(cancel, tcp).await?;
            let h2_neg = tls_s
                .connection_state()
                .alpn_protocol
                .as_deref()
                == Some(b"h2".as_slice());
            (Box::new(TlsBoxAdapter(tls_s)), h2_neg)
        } else {
            (tcp, false)
        };

        let mut resp_bytes = if use_h2 {
            let (sender, conn) =
                hyper::client::conn::http2::handshake(TokioExecutor, TokioIo::new(io_stream))
                    .await
                    .map_err(|e| io::Error::other(e.to_string()))?;
            let pool_ref = Arc::clone(&self.h2_pool);
            tokio::spawn(async move {
                let _ = conn.await;
                let mut guard = pool_ref.lock();
                if guard.as_ref().is_some_and(|e| e.sender.is_closed()) {
                    *guard = None;
                }
            });
            *self.h2_pool.lock() = Some(PooledH2Sender {
                sender: sender.clone(),
                last_used: Instant::now(),
            });
            drop(dial_guard);

            let req = self.build_h2_request(&uri, body_bytes)?;
            match Self::send_h2_request(sender, req).await {
                Ok(bytes) => bytes,
                Err(H2SendError::HttpStatus(status)) => {
                    return Err(io::Error::other(format!("DoH HTTP status {status}")));
                }
                Err(H2SendError::Transport(e)) => {
                    let mut guard = self.h2_pool.lock();
                    if guard.as_ref().is_some_and(|entry| entry.sender.is_closed()) {
                        *guard = None;
                    }
                    return Err(e);
                }
            }
        } else {
            drop(dial_guard);
            let (mut sender, conn) =
                hyper::client::conn::http1::handshake(TokioIo::new(io_stream))
                    .await
                    .map_err(|e| io::Error::other(e.to_string()))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let mut rb = Request::builder()
                .method(self.method.as_str())
                .uri(&uri)
                .header("Host", &self.host)
                .header("Accept", "application/dns-message")
                .header("Content-Type", "application/dns-message");
            for (k, v) in &self.headers {
                rb = rb.header(k.as_str(), v.as_str());
            }
            let req = rb
                .body(Full::new(body_bytes))
                .map_err(|e| io::Error::other(e.to_string()))?;
            let resp = sender
                .send_request(req)
                .await
                .map_err(|e| io::Error::other(e.to_string()))?;
            if !resp.status().is_success() {
                return Err(io::Error::other(format!(
                    "DoH HTTP status {}",
                    resp.status()
                )));
            }
            resp.into_body()
                .collect()
                .await
                .map_err(|e| io::Error::other(e.to_string()))?
                .to_bytes()
                .to_vec()
        };

        set_wire_txid(&mut resp_bytes, orig_id);
        Ok(resp_bytes)
    }
}

#[derive(Clone, Copy, Default)]
struct TokioExecutor;

impl<F> hyper::rt::Executor<F> for TokioExecutor
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    fn execute(&self, fut: F) {
        tokio::spawn(fut);
    }
}

struct TlsBoxAdapter(sing::BoxTlsStream);

impl tokio::io::AsyncRead for TlsBoxAdapter {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut *self.0).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for TlsBoxAdapter {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut *self.0).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut *self.0).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut *self.0).poll_shutdown(cx)
    }
}

impl AsyncStream for TlsBoxAdapter {}

// ============================================================================
// 3. DoQ (QUIC RFC 9250) & DoH3 (HTTP/3) DNS Transports
// ============================================================================

fn build_rustls_for_quic(server_name: &str, insecure: bool, alpn: &[u8]) -> io::Result<quinn::ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    sing::populate_rustls_root_store(&mut roots)?;
    let tls_cfg = if insecure {
        #[derive(Debug)]
        struct InsecureQuicVerifier;
        impl rustls::client::danger::ServerCertVerifier for InsecureQuicVerifier {
            fn verify_server_cert(
                &self,
                _e: &rustls::pki_types::CertificateDer<'_>,
                _i: &[rustls::pki_types::CertificateDer<'_>],
                _s: &rustls::pki_types::ServerName<'_>,
                _o: &[u8],
                _n: rustls::pki_types::UnixTime,
            ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
                Ok(rustls::client::danger::ServerCertVerified::assertion())
            }
            fn verify_tls12_signature(
                &self,
                _m: &[u8],
                _c: &rustls::pki_types::CertificateDer<'_>,
                _d: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
                Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
            }
            fn verify_tls13_signature(
                &self,
                _m: &[u8],
                _c: &rustls::pki_types::CertificateDer<'_>,
                _d: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
                Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
            }
            fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
                rustls::crypto::ring::default_provider()
                    .signature_verification_algorithms
                    .supported_schemes()
            }
        }
        rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| io::Error::other(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureQuicVerifier))
            .with_no_client_auth()
    } else {
        rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| io::Error::other(e.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    let _ = server_name;
    quinn_client_config(tls_cfg, alpn, Arc::new(quinn::TransportConfig::default()))
}

pub struct QuicDnsTransport {
    tag: String,
    dest: Socksaddr,
    sni: String,
    insecure: bool,
    dialer: Arc<dyn Dialer>,
    deps: Vec<String>,
}

impl QuicDnsTransport {
    pub fn from_options(
        tag: String,
        opts: &RemoteTLSDNSServerOptions,
        outbound_manager: Option<Arc<dyn OutboundManager>>,
    ) -> Result<Self, String> {
        let server = &opts.remote.server;
        if server.is_empty() {
            return Err("missing QUIC DNS server address".into());
        }
        let port = if opts.remote.server_port == 0 {
            853
        } else {
            opts.remote.server_port
        };
        let dest = if server.contains(':') && !server.starts_with('[') {
            Socksaddr::parse(&format!("[{server}]:{port}"))
        } else {
            Socksaddr::parse(&format!("{server}:{port}"))
        };
        let sni = opts
            .tls
            .as_ref()
            .map(|t| t.server_name.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| server.clone());
        let insecure = opts.tls.as_ref().is_some_and(|t| t.insecure);
        let deps = if opts.remote.dialer.detour.is_empty() {
            Vec::new()
        } else {
            vec![opts.remote.dialer.detour.clone()]
        };
        let dialer = build_dialer(&opts.remote.dialer, outbound_manager, None)?;
        Ok(Self {
            tag,
            dest,
            sni,
            insecure,
            dialer,
            deps,
        })
    }
}

#[async_trait]
impl Lifecycle for QuicDnsTransport {}

#[async_trait]
impl DnsTransport for QuicDnsTransport {
    fn transport_type(&self) -> &str {
        DNS_TYPE_QUIC
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn dependencies(&self) -> &[String] {
        &self.deps
    }

    async fn exchange(&self, cancel: &CancelToken, wire_query: &[u8]) -> io::Result<Vec<u8>> {
        let mut q = wire_query.to_vec();
        let orig_id = if q.len() >= 2 {
            u16::from_be_bytes([q[0], q[1]])
        } else {
            0
        };
        set_wire_txid(&mut q, 0); // RFC 9250 §4.2.1 requires TXID = 0

        let pconn = self.dialer.listen_packet(cancel, &self.dest).await?;
        let sock = QuicPacketSocket::new(cancel, pconn, Some(self.dest.clone()), None, None);
        let mut ep = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            None,
            sock,
            Arc::new(TokioRuntime),
        )?;
        ep.set_default_client_config(build_rustls_for_quic(&self.sni, self.insecure, b"doq")?);
        let remote_sa: SocketAddr = self
            .dest
            .socket_addr()
            .unwrap_or(QuicPacketSocket::SYNTHETIC_REMOTE_ADDR);
        let conn = ep
            .connect(remote_sa, &self.sni)
            .map_err(|e| io::Error::other(e.to_string()))?
            .await
            .map_err(|e| io::Error::other(e.to_string()))?;

        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| io::Error::other(e.to_string()))?;
        let mut framed = Vec::with_capacity(2 + q.len());
        framed.extend_from_slice(&(q.len() as u16).to_be_bytes());
        framed.extend_from_slice(&q);
        send.write_all(&framed).await?;
        let _ = send.finish();

        let mut len_b = [0u8; 2];
        recv.read_exact(&mut len_b)
            .await
            .map_err(|e| io::Error::other(e.to_string()))?;
        let rlen = usize::from(u16::from_be_bytes(len_b));
        let mut resp = vec![0u8; rlen];
        recv.read_exact(&mut resp)
            .await
            .map_err(|e| io::Error::other(e.to_string()))?;
        set_wire_txid(&mut resp, orig_id);
        conn.close(0u32.into(), b"done");
        Ok(resp)
    }
}

pub struct Http3DnsTransport {
    tag: String,
    dest: Socksaddr,
    sni: String,
    path: String,
    insecure: bool,
    dialer: Arc<dyn Dialer>,
    deps: Vec<String>,
}

impl Http3DnsTransport {
    pub fn from_options(
        tag: String,
        opts: &RemoteHTTPSDNSServerOptions,
        outbound_manager: Option<Arc<dyn OutboundManager>>,
    ) -> Result<Self, String> {
        let server = &opts.remote_tls.remote.server;
        if server.is_empty() {
            return Err("missing HTTP/3 DNS server address".into());
        }
        let port = if opts.remote_tls.remote.server_port == 0 {
            443
        } else {
            opts.remote_tls.remote.server_port
        };
        let dest = if server.contains(':') && !server.starts_with('[') {
            Socksaddr::parse(&format!("[{server}]:{port}"))
        } else {
            Socksaddr::parse(&format!("{server}:{port}"))
        };
        let sni = opts
            .remote_tls
            .tls
            .as_ref()
            .map(|t| t.server_name.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| server.clone());
        let insecure = opts.remote_tls.tls.as_ref().is_some_and(|t| t.insecure);
        let path = if opts.path.is_empty() {
            "/dns-query".to_string()
        } else if opts.path.starts_with('/') {
            opts.path.clone()
        } else {
            format!("/{}", opts.path)
        };
        let deps = if opts.remote_tls.remote.dialer.detour.is_empty() {
            Vec::new()
        } else {
            vec![opts.remote_tls.remote.dialer.detour.clone()]
        };
        let dialer = build_dialer(&opts.remote_tls.remote.dialer, outbound_manager, None)?;
        Ok(Self {
            tag,
            dest,
            sni,
            path,
            insecure,
            dialer,
            deps,
        })
    }
}

#[async_trait]
impl Lifecycle for Http3DnsTransport {}

#[async_trait]
impl DnsTransport for Http3DnsTransport {
    fn transport_type(&self) -> &str {
        DNS_TYPE_HTTP3
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn dependencies(&self) -> &[String] {
        &self.deps
    }

    async fn exchange(&self, cancel: &CancelToken, wire_query: &[u8]) -> io::Result<Vec<u8>> {
        let mut q = wire_query.to_vec();
        let orig_id = if q.len() >= 2 {
            u16::from_be_bytes([q[0], q[1]])
        } else {
            0
        };
        set_wire_txid(&mut q, 0);

        let pconn = self.dialer.listen_packet(cancel, &self.dest).await?;
        let sock = QuicPacketSocket::new(cancel, pconn, Some(self.dest.clone()), None, None);
        let mut ep = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            None,
            sock,
            Arc::new(TokioRuntime),
        )?;
        ep.set_default_client_config(build_rustls_for_quic(&self.sni, self.insecure, b"h3")?);
        let remote_sa: SocketAddr = self
            .dest
            .socket_addr()
            .unwrap_or(QuicPacketSocket::SYNTHETIC_REMOTE_ADDR);
        let conn = ep
            .connect(remote_sa, &self.sni)
            .map_err(|e| io::Error::other(e.to_string()))?
            .await
            .map_err(|e| io::Error::other(e.to_string()))?;

        let _ctrl = open_h3_control_stream(&conn).await?;
        spawn_h3_uni_drain(conn.clone());

        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| io::Error::other(e.to_string()))?;
        let req = H3Request {
            method: "POST".into(),
            scheme: "https".into(),
            authority: self.sni.clone(),
            path: self.path.clone(),
            headers: vec![
                ("accept".into(), "application/dns-message".into()),
                ("content-type".into(), "application/dns-message".into()),
            ],
            body: q,
        };
        write_h3_request(&mut send, &req).await?;
        let mut resp = read_h3_response(&mut recv).await?;
        if !(200..300).contains(&resp.status) {
            return Err(io::Error::other(format!("DoH3 HTTP status {}", resp.status)));
        }
        set_wire_txid(&mut resp.body, orig_id);
        conn.close(0u32.into(), b"done");
        Ok(resp.body)
    }
}

// ============================================================================
// 4. Hosts (+ `sslip.io` IPv4/IPv6 synthesis), FakeIP, Local, & SDNS Transports
// ============================================================================

static SSLIP_V4_RE: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
    Regex::new(r"(?:^|[.-])((?:25[0-5]|2[0-4][0-9]|[0-1]?[0-9]?[0-9])[\.-](?:25[0-5]|2[0-4][0-9]|[0-1]?[0-9]?[0-9])[\.-](?:25[0-5]|2[0-4][0-9]|[0-1]?[0-9]?[0-9])[\.-](?:25[0-5]|2[0-4][0-9]|[0-1]?[0-9]?[0-9]))\.(?:sslip|nip)\.io$").unwrap()
});

static SSLIP_V6_RE: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
    Regex::new(r"(?:^|\.)(([0-9a-fA-F]{0,4}(?:-[0-9a-fA-F]{0,4}){2,7}))\.(?:sslip|nip)\.io$").unwrap()
});

pub fn resolve_sslip_io(domain: &str) -> Vec<IpAddr> {
    let lower = normalize_fqdn(domain);
    if !lower.ends_with(".sslip.io") && !lower.ends_with(".nip.io") {
        return Vec::new();
    }
    if let Some(caps) = SSLIP_V6_RE.captures(&lower) {
        if let Some(m) = caps.get(1) {
            let candidate = m.as_str().replace('-', ":");
            if let Ok(v6) = candidate.parse::<Ipv6Addr>() {
                return vec![IpAddr::V6(v6)];
            }
        }
    }
    if let Some(caps) = SSLIP_V4_RE.captures(&lower) {
        if let Some(m) = caps.get(1) {
            let candidate = m.as_str().replace('-', ".");
            if let Ok(v4) = candidate.parse::<Ipv4Addr>() {
                return vec![IpAddr::V4(v4)];
            }
        }
    }
    Vec::new()
}

pub struct HostsDnsTransport {
    tag: String,
    entries: BTreeMap<String, Vec<IpAddr>>,
}

impl HostsDnsTransport {
    pub fn from_options(tag: String, opts: &HostsDNSServerOptions) -> Result<Self, String> {
        let mut entries: BTreeMap<String, Vec<IpAddr>> = BTreeMap::new();
        let paths: Vec<String> = if opts.path.is_empty() {
            #[cfg(unix)]
            {
                vec!["/etc/hosts".to_string()]
            }
            #[cfg(windows)]
            {
                vec![r"C:\Windows\System32\drivers\etc\hosts".to_string()]
            }
        } else {
            opts.path.to_vec()
        };

        for p in paths {
            if let Ok(text) = fs::read_to_string(&p) {
                for line in text.lines() {
                    let clean = line.split('#').next().unwrap_or("").trim();
                    if clean.is_empty() {
                        continue;
                    }
                    let mut parts = clean.split_whitespace();
                    let Some(ip_str) = parts.next() else {
                        continue;
                    };
                    let Ok(ip) = ip_str.parse::<IpAddr>() else {
                        continue;
                    };
                    for host in parts {
                        entries
                            .entry(normalize_fqdn(host))
                            .or_default()
                            .push(ip);
                    }
                }
            }
        }

        for (domain, ips) in &opts.predefined {
            entries.insert(normalize_fqdn(domain), ips.to_vec());
        }

        Ok(Self { tag, entries })
    }
}

#[async_trait]
impl Lifecycle for HostsDnsTransport {}

#[async_trait]
impl DnsTransport for HostsDnsTransport {
    fn transport_type(&self) -> &str {
        DNS_TYPE_HOSTS
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    async fn exchange(&self, _cancel: &CancelToken, wire_query: &[u8]) -> io::Result<Vec<u8>> {
        let query = DnsMessage::decode(wire_query)?;
        let Some(q) = query.questions.first() else {
            return Ok(build_rcode_response(&query, RCODE_NXDOMAIN).encode());
        };
        let domain = normalize_fqdn(&q.name);
        if let Some(ips) = self.entries.get(&domain) {
            return Ok(build_fixed_response(&query, ips, DEFAULT_DNS_TTL).encode());
        }
        let sslip = resolve_sslip_io(&domain);
        if !sslip.is_empty() {
            return Ok(build_fixed_response(&query, &sslip, DEFAULT_DNS_TTL).encode());
        }

        Ok(build_rcode_response(&query, RCODE_NXDOMAIN).encode())
    }
}

/// Bidirectional `domain <-> FakeIP` allocator (`198.18.0.0/15` + `fc00::/18` defaults).
pub struct FakeIpPool {
    v4_net: IpNet,
    v6_net: IpNet,
    next_v4: AtomicU32,
    next_v6: AtomicU32,
    by_domain_v4: RwLock<HashMap<String, Ipv4Addr>>,
    by_domain_v6: RwLock<HashMap<String, Ipv6Addr>>,
    by_ip: RwLock<HashMap<IpAddr, String>>,
}

impl FakeIpPool {
    pub fn from_options(opts: &FakeIPDNSServerOptions) -> Self {
        let v4_net = opts
            .inet4_range
            .unwrap_or_else(|| "198.18.0.0/15".parse().unwrap());
        let v6_net = opts
            .inet6_range
            .unwrap_or_else(|| "fc00::/18".parse().unwrap());
        Self {
            v4_net,
            v6_net,
            next_v4: AtomicU32::new(2),
            next_v6: AtomicU32::new(2),
            by_domain_v4: RwLock::new(HashMap::new()),
            by_domain_v6: RwLock::new(HashMap::new()),
            by_ip: RwLock::new(HashMap::new()),
        }
    }

    pub fn allocate_v4(&self, domain: &str) -> Ipv4Addr {
        let norm = normalize_fqdn(domain);
        if let Some(&existing) = self.by_domain_v4.read().get(&norm) {
            return existing;
        }
        let IpAddr::V4(base_ip) = self.v4_net.network() else {
            return Ipv4Addr::new(198, 18, 0, 2);
        };
        let host_bits = 32u32.saturating_sub(u32::from(self.v4_net.prefix_len()));
        let mask = if host_bits >= 32 {
            u32::MAX
        } else {
            (1u32 << host_bits).saturating_sub(1)
        };
        let seq = self.next_v4.fetch_add(1, Ordering::Relaxed);
        let offset = (seq % mask.max(1)).max(1);
        let ip = Ipv4Addr::from((u32::from(base_ip) & !mask) | offset);
        self.by_domain_v4.write().insert(norm.clone(), ip);
        self.by_ip.write().insert(IpAddr::V4(ip), norm);
        ip
    }

    pub fn allocate_v6(&self, domain: &str) -> Ipv6Addr {
        let norm = normalize_fqdn(domain);
        if let Some(&existing) = self.by_domain_v6.read().get(&norm) {
            return existing;
        }
        let IpAddr::V6(base_ip) = self.v6_net.network() else {
            return Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 2);
        };
        let seq = u128::from(self.next_v6.fetch_add(1, Ordering::Relaxed));
        let ip = Ipv6Addr::from(u128::from(base_ip) | seq);
        self.by_domain_v6.write().insert(norm.clone(), ip);
        self.by_ip.write().insert(IpAddr::V6(ip), norm);
        ip
    }

    pub fn lookup_domain(&self, ip: IpAddr) -> Option<String> {
        self.by_ip.read().get(&ip).cloned()
    }

    pub fn is_fake_ip(&self, ip: IpAddr) -> bool {
        self.v4_net.contains(&ip) || self.v6_net.contains(&ip)
    }
}

pub struct FakeIpDnsTransport {
    tag: String,
    pool: Arc<FakeIpPool>,
}

#[async_trait]
impl Lifecycle for FakeIpDnsTransport {}

#[async_trait]
impl DnsTransport for FakeIpDnsTransport {
    fn transport_type(&self) -> &str {
        DNS_TYPE_FAKEIP
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    async fn exchange(&self, _cancel: &CancelToken, wire_query: &[u8]) -> io::Result<Vec<u8>> {
        let query = DnsMessage::decode(wire_query)?;
        let Some(q) = query.questions.first() else {
            return Ok(build_rcode_response(&query, RCODE_NXDOMAIN).encode());
        };
        match q.qtype {
            QTYPE_A => {
                let ip = IpAddr::V4(self.pool.allocate_v4(&q.name));
                Ok(build_fixed_response(&query, &[ip], 1).encode())
            }
            QTYPE_AAAA => {
                let ip = IpAddr::V6(self.pool.allocate_v6(&q.name));
                Ok(build_fixed_response(&query, &[ip], 1).encode())
            }
            _ => Ok(build_fixed_response(&query, &[], 1).encode()),
        }
    }
}

pub struct LocalDnsTransport {
    transport_type: String,
    tag: String,
    dialer: Arc<dyn Dialer>,
}

#[async_trait]
impl Lifecycle for LocalDnsTransport {}

#[async_trait]
impl DnsTransport for LocalDnsTransport {
    fn transport_type(&self) -> &str {
        &self.transport_type
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    async fn exchange(&self, cancel: &CancelToken, wire_query: &[u8]) -> io::Result<Vec<u8>> {
        let query = DnsMessage::decode(wire_query)?;
        let Some(q) = query.questions.first() else {
            return Ok(build_rcode_response(&query, RCODE_NXDOMAIN).encode());
        };

        if q.qtype == QTYPE_A || q.qtype == QTYPE_AAAA {
            let domain = normalize_fqdn(&q.name);
            let lookup_res = tokio::select! {
                _ = cancel.cancelled() => return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled")),
                r = tokio::net::lookup_host((domain.as_str(), 0u16)) => r,
            };
            if let Ok(addrs) = lookup_res {
                let ips: Vec<IpAddr> = addrs.map(|sa| sa.ip()).collect();
                return Ok(build_fixed_response(&query, &ips, DEFAULT_DNS_TTL).encode());
            }
        }

        // Fallback to first nameserver in `/etc/resolv.conf` for non-A/AAAA or when `lookup_host` fails
        if let Ok(resolv) = fs::read_to_string("/etc/resolv.conf") {
            for line in resolv.lines() {
                let trimmed = line.trim();
                if let Some(ns) = trimmed.strip_prefix("nameserver") {
                    if let Ok(ip) = ns.trim().parse::<IpAddr>() {
                        let dst = Socksaddr::from_ip(ip, 53);
                        if let Ok(pconn) = self.dialer.listen_packet(cancel, &dst).await {
                            let _ = pconn
                                .write_packet(
                                    PacketBuf::from_slice_with_headroom(0, wire_query, 0),
                                    &dst,
                                )
                                .await;
                            let mut rbuf = PacketBuf::with_size(4096);
                            if let Ok(Ok(_)) = tokio::time::timeout(
                                Duration::from_secs(3),
                                pconn.read_packet(&mut rbuf),
                            )
                            .await
                            {
                                let _ = pconn.close().await;
                                return Ok(rbuf.bytes().to_vec());
                            }
                            let _ = pconn.close().await;
                        }
                    }
                }
            }
        }

        if q.qtype != QTYPE_A && q.qtype != QTYPE_AAAA {
            return Ok(build_rcode_response(&query, RCODE_NOERROR).encode());
        }

        Ok(build_rcode_response(&query, RCODE_NXDOMAIN).encode())
    }
}

pub struct SdnsTransport {
    tag: String,
    client: DnsCryptCachedClient,
    deps: Vec<String>,
}

impl SdnsTransport {
    pub fn from_options(
        tag: String,
        opts: &SDNSDNSServerOptions,
        outbound_manager: Option<Arc<dyn OutboundManager>>,
    ) -> Result<Self, String> {
        let mut stamp = ServerStamp::parse(&opts.stamp)
            .map_err(|e| format!("sdns: parse stamp: {e}"))?;
        if stamp.proto != StampProtoType::DnsCrypt {
            return Err(format!(
                "sdns: only DNSCrypt stamps are supported, this one is {:?}; use the https, tls or udp server type for it",
                stamp.proto
            ));
        }
        if !opts.server.is_empty() {
            let port = if opts.server_port == 0 {
                443
            } else {
                opts.server_port
            };
            stamp.server_addr_str = format!("{}:{port}", opts.server);
        }
        let deps = if opts.dialer.detour.is_empty() {
            Vec::new()
        } else {
            vec![opts.dialer.detour.clone()]
        };
        let dialer = build_dialer(&opts.dialer, outbound_manager, None)?;
        let raw_client = dnscrypt::Client::new(
            dnscrypt::TransportProtocol::Udp,
            Duration::from_secs(10),
        )
        .with_dialer(dialer);
        let stamp_str = stamp.to_string();
        let client =
            DnsCryptCachedClient::new(raw_client, &stamp_str).map_err(|e| e.to_string())?;
        Ok(Self { tag, client, deps })
    }
}

#[async_trait]
impl Lifecycle for SdnsTransport {}

#[async_trait]
impl DnsTransport for SdnsTransport {
    fn transport_type(&self) -> &str {
        DNS_TYPE_SDNS
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn dependencies(&self) -> &[String] {
        &self.deps
    }

    async fn exchange(&self, cancel: &CancelToken, wire_query: &[u8]) -> io::Result<Vec<u8>> {
        tokio::select! {
            _ = cancel.cancelled() => Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled")),
            res = self.client.exchange(wire_query) => res.map_err(|e| io::Error::other(e.to_string())),
        }
    }
}

// ============================================================================
// 5. Group & Multi DNS Transport (`parallel`, `sequential`, `stable`, `fastest`)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GroupMode {
    Parallel,
    Sequential,
    Stable,
    Fastest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GroupOutcome {
    Accepted,
    Fallback,
    Failed,
}

struct GroupModeState {
    failed_until: HashMap<String, Instant>,
    current: String,
    current_until: Option<Instant>,
}

pub struct GroupDnsTransport {
    transport_type: String,
    tag: String,
    server_tags: Vec<String>,
    mode: GroupMode,
    ignore_ranges: Vec<IpNet>,
    error_ttl: Duration,
    win_ttl: Duration,
    member_timeout: Duration,
    state: Mutex<GroupModeState>,
    registry: Arc<DnsTransportRegistry>,
    logger: ContextLogger,
}

impl GroupDnsTransport {
    pub fn from_group_options(
        transport_type: String,
        tag: String,
        opts: &GroupDNSServerOptions,
        registry: Arc<DnsTransportRegistry>,
        logger: ContextLogger,
    ) -> Result<Self, String> {
        if opts.servers.is_empty() {
            return Err("missing servers".into());
        }
        let mode = match opts.mode.as_str() {
            "" | DNS_GROUP_MODE_PARALLEL => GroupMode::Parallel,
            DNS_GROUP_MODE_SEQUENTIAL => GroupMode::Sequential,
            DNS_GROUP_MODE_STABLE => GroupMode::Stable,
            DNS_GROUP_MODE_FASTEST => GroupMode::Fastest,
            other => return Err(format!("unknown group mode: {other}")),
        };
        Ok(Self {
            transport_type,
            tag,
            server_tags: opts.servers.clone(),
            mode,
            ignore_ranges: opts.ignore_ranges.clone(),
            error_ttl: opts
                .error_ttl
                .as_duration()
                .unwrap_or(DEFAULT_GROUP_ERROR_TTL),
            win_ttl: opts.win_ttl.as_duration().unwrap_or(DEFAULT_GROUP_WIN_TTL),
            member_timeout: opts.member_timeout.as_duration().unwrap_or(match mode {
                GroupMode::Sequential => Duration::from_secs(4),
                _ => Duration::from_secs(5),
            }),
            state: Mutex::new(GroupModeState {
                failed_until: HashMap::new(),
                current: String::new(),
                current_until: None,
            }),
            registry,
            logger,
        })
    }

    pub fn from_multi_options(
        tag: String,
        opts: &MultiDNSServerOptions,
        registry: Arc<DnsTransportRegistry>,
        logger: ContextLogger,
    ) -> Result<Self, String> {
        let mode = if opts.parallel {
            DNS_GROUP_MODE_PARALLEL
        } else {
            DNS_GROUP_MODE_SEQUENTIAL
        };
        Self::from_group_options(
            DNS_TYPE_MULTI.into(),
            tag,
            &GroupDNSServerOptions {
                servers: opts.servers.clone(),
                mode: mode.into(),
                ignore_ranges: opts.ignore_ranges.clone(),
                ..Default::default()
            },
            registry,
            logger,
        )
    }

    fn classify_wire(&self, res: io::Result<Vec<u8>>) -> (Option<Vec<u8>>, GroupOutcome, Option<io::Error>) {
        match res {
            Err(e) => (None, GroupOutcome::Failed, Some(e)),
            Ok(raw) => match DnsMessage::decode(&raw) {
                Err(e) => (None, GroupOutcome::Failed, Some(e)),
                Ok(msg) => {
                    if msg.rcode == RCODE_SERVFAIL || msg.rcode == RCODE_REFUSED {
                        return (
                            None,
                            GroupOutcome::Failed,
                            Some(io::Error::other(format!("DNS rcode {}", msg.rcode))),
                        );
                    }
                    let (filtered, removed) = msg.filter_ignored_ranges(&self.ignore_ranges);
                    if filtered.has_usable_answer() {
                        (Some(filtered.encode()), GroupOutcome::Accepted, None)
                    } else if removed {
                        (
                            None,
                            GroupOutcome::Failed,
                            Some(io::Error::other("filtered ignored_ranges DNS response")),
                        )
                    } else {
                        (Some(filtered.encode()), GroupOutcome::Fallback, None)
                    }
                }
            },
        }
    }

    async fn query_member(&self, cancel: &CancelToken, member_tag: &str, wire_query: &[u8]) -> io::Result<Vec<u8>> {
        let tr = self.registry.transport(member_tag).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("DNS server not found: {member_tag}"),
            )
        })?;
        tokio::time::timeout(self.member_timeout, tr.exchange(cancel, wire_query))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("DNS member {member_tag} timeout")))?
    }

    fn record_outcome(&self, member_tag: &str, outcome: GroupOutcome, elected: bool) {
        let mut st = self.state.lock();
        match outcome {
            GroupOutcome::Accepted => {
                st.failed_until.remove(member_tag);
                if elected {
                    st.current = member_tag.to_string();
                    st.current_until = Some(Instant::now() + self.win_ttl);
                }
            }
            GroupOutcome::Failed => {
                st.failed_until
                    .insert(member_tag.to_string(), Instant::now() + self.error_ttl);
                if st.current == member_tag {
                    st.current.clear();
                }
            }
            GroupOutcome::Fallback => {}
        }
    }

    fn preferred_member(&self) -> Option<String> {
        let mut st = self.state.lock();
        let now = Instant::now();
        if !st.current.is_empty()
            && st.failed_until.get(&st.current).is_some_and(|&until| now < until)
        {
            st.current.clear();
        }
        if self.mode == GroupMode::Fastest {
            if !st.current.is_empty() && st.current_until.is_some_and(|until| now < until) {
                return Some(st.current.clone());
            }
            return None;
        }
        if !st.current.is_empty() {
            return Some(st.current.clone());
        }
        for tag in &self.server_tags {
            if st.failed_until.get(tag).is_none_or(|&until| now >= until) {
                return Some(tag.clone());
            }
        }
        None
    }

    async fn race_members(
        &self,
        cancel: &CancelToken,
        candidates: &[String],
        wire_query: &[u8],
    ) -> (Option<Vec<u8>>, Option<Vec<u8>>, Option<io::Error>) {
        let race_cancel = cancel.child();
        let (tx, mut rx) = tokio::sync::mpsc::channel(candidates.len().max(1));
        for tag in candidates {
            let tx_c = tx.clone();
            let tok = race_cancel.child();
            let reg = Arc::clone(&self.registry);
            let mtag = tag.clone();
            let q = wire_query.to_vec();
            let timeout = self.member_timeout;
            tokio::spawn(async move {
                let res = match reg.transport(&mtag) {
                    Some(tr) => tokio::time::timeout(timeout, tr.exchange(&tok, &q))
                        .await
                        .unwrap_or_else(|_| {
                            Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                format!("DNS member {mtag} timeout"),
                            ))
                        }),
                    None => Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("DNS server not found: {mtag}"),
                    )),
                };
                let _ = tx_c.send((mtag, res)).await;
            });
        }
        drop(tx);

        let mut fallback: Option<Vec<u8>> = None;
        let mut first_err: Option<io::Error> = None;

        while let Some((mtag, res)) = rx.recv().await {
            let (wire_opt, outcome, err_opt) = self.classify_wire(res);
            self.record_outcome(&mtag, outcome, true);
            match outcome {
                GroupOutcome::Accepted => {
                    race_cancel.cancel();
                    return (wire_opt, fallback, first_err);
                }
                GroupOutcome::Fallback => {
                    if fallback.is_none() {
                        fallback = wire_opt;
                    }
                }
                GroupOutcome::Failed => {
                    if first_err.is_none() {
                        first_err = err_opt;
                    }
                }
            }
        }
        (None, fallback, first_err)
    }
}

#[async_trait]
impl Lifecycle for GroupDnsTransport {
    async fn start_stage(&self, stage: StartStage, _cancel: &CancelToken) -> io::Result<()> {
        if stage != StartStage::Start {
            return Ok(());
        }
        for tag in &self.server_tags {
            let tr = self.registry.transport(tag).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("DNS server not found: {tag}"),
                )
            })?;
            let tt = tr.transport_type();
            if tt == DNS_TYPE_GROUP || tt == DNS_TYPE_MULTI {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("group cannot contain another group: {tag}"),
                ));
            }
            if tt == DNS_TYPE_FAKEIP {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("group cannot contain fakeip server: {tag}"),
                ));
            }
        }
        Ok(())
    }
}

#[async_trait]
impl DnsTransport for GroupDnsTransport {
    fn transport_type(&self) -> &str {
        &self.transport_type
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn dependencies(&self) -> &[String] {
        &self.server_tags
    }

    async fn exchange(&self, cancel: &CancelToken, wire_query: &[u8]) -> io::Result<Vec<u8>> {
        let _ = &self.logger;
        match self.mode {
            GroupMode::Parallel => {
                let (accepted, fallback, err) =
                    self.race_members(cancel, &self.server_tags, wire_query).await;
                if let Some(ans) = accepted.or(fallback) {
                    return Ok(ans);
                }
                Err(err.unwrap_or_else(|| io::Error::other("all DNS servers failed")))
            }
            GroupMode::Sequential => {
                let now = Instant::now();
                let ordered: Vec<String> = {
                    let st = self.state.lock();
                    let mut healthy = Vec::new();
                    let mut cooling = Vec::new();
                    for t in &self.server_tags {
                        if st.failed_until.get(t).is_some_and(|&u| now < u) {
                            cooling.push(t.clone());
                        } else {
                            healthy.push(t.clone());
                        }
                    }
                    healthy.extend(cooling);
                    healthy
                };
                let mut fallback: Option<Vec<u8>> = None;
                let mut last_err: Option<io::Error> = None;
                for mtag in ordered {
                    let res = self.query_member(cancel, &mtag, wire_query).await;
                    let (wire_opt, outcome, err_opt) = self.classify_wire(res);
                    self.record_outcome(&mtag, outcome, false);
                    match outcome {
                        GroupOutcome::Accepted => return Ok(wire_opt.unwrap()),
                        GroupOutcome::Fallback => {
                            if fallback.is_none() {
                                fallback = wire_opt;
                            }
                        }
                        GroupOutcome::Failed => {
                            last_err = err_opt;
                        }
                    }
                }
                if let Some(fb) = fallback {
                    return Ok(fb);
                }
                Err(last_err.unwrap_or_else(|| io::Error::other("all DNS servers failed")))
            }
            GroupMode::Stable | GroupMode::Fastest => {
                let mut fallback: Option<Vec<u8>> = None;
                let mut first_err: Option<io::Error> = None;
                let preferred = self.preferred_member();
                if let Some(ref pref) = preferred {
                    let res = self.query_member(cancel, pref, wire_query).await;
                    let (wire_opt, outcome, err_opt) = self.classify_wire(res);
                    self.record_outcome(pref, outcome, self.mode == GroupMode::Stable);
                    match outcome {
                        GroupOutcome::Accepted => return Ok(wire_opt.unwrap()),
                        GroupOutcome::Fallback => fallback = wire_opt,
                        GroupOutcome::Failed => first_err = err_opt,
                    }
                }
                let candidates: Vec<String> = {
                    let st = self.state.lock();
                    let now = Instant::now();
                    let mut healthy = Vec::new();
                    let mut rest = Vec::new();
                    for t in &self.server_tags {
                        if preferred.as_deref() == Some(t.as_str()) {
                            continue;
                        }
                        if st.failed_until.get(t).is_some_and(|&u| now < u) {
                            rest.push(t.clone());
                        } else {
                            healthy.push(t.clone());
                        }
                    }
                    if healthy.is_empty() { rest } else { healthy }
                };
                if !candidates.is_empty() {
                    let (acc, fb2, err2) =
                        self.race_members(cancel, &candidates, wire_query).await;
                    if let Some(ans) = acc {
                        return Ok(ans);
                    }
                    if fallback.is_none() {
                        fallback = fb2;
                    }
                    if first_err.is_none() {
                        first_err = err2;
                    }
                }
                if let Some(fb) = fallback {
                    return Ok(fb);
                }
                Err(first_err.unwrap_or_else(|| io::Error::other("all DNS servers failed")))
            }
        }
    }
}
