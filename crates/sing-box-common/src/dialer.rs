use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use hiddify_tlsspoof::{
    index_tls_server_name, parse_tls_tricks_range, random_padding_len, randomize_sni_case,
};
use mirage::{MirageLayout, MirageStream};
use rand::Rng;
use sha2::{Digest, Sha256};
use sing::{
    ArcPacketConn, AsyncPacketConn, AsyncStream, BoxStream, CachedStream, CancelToken, Dialer,
    PacketBuf, SocketControl, SocksHost, Socksaddr, SystemDialer, dial_parallel,
};
use sing_box_option::badoption::{DomainStrategy, XrayRange};
use sing_box_option::protocol::DialerOptions;
use sing_box_option::tls::{TLSFragmentOptions, TLSTricksOptions};
use sing_box_option::transport::{FinalMaskItem, FinalMaskOptions};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::adapter::{DnsTransportManager, OutboundManager, PlatformHooks};

const PROXY_V2_MAGIC: [u8; 12] = *b"\r\n\r\n\0\r\nQUIT\n";

/// Builds a `sing::SystemDialer` from `DialerOptions`.
pub fn build_system_dialer(opts: &DialerOptions) -> SystemDialer {
    build_system_dialer_inner(opts, None, None, false)
}

fn build_system_dialer_inner(
    opts: &DialerOptions,
    hooks: Option<&Arc<dyn PlatformHooks>>,
    outbound_manager: Option<&Arc<dyn OutboundManager>>,
    skip_interface_bind: bool,
) -> SystemDialer {
    let bind_ipv4 = opts.inet4_bind_address.and_then(|ip| match ip {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(_) => None,
    });
    let bind_ipv6 = opts.inet6_bind_address.and_then(|ip| match ip {
        IpAddr::V6(v6) => Some(v6),
        IpAddr::V4(_) => None,
    });

    let mut bind_interface = if skip_interface_bind || opts.bind_interface.is_empty() {
        None
    } else {
        Some(opts.bind_interface.clone())
    };
    let mut bind_interface_index = None;
    let mut protect_func = None;

    if let Some(h) = hooks {
        if !skip_interface_bind && bind_interface.is_none() && h.under_network_extension() {
            if let Some(def_if) = h.default_interface() {
                if !def_if.name.is_empty() && !def_if.name.starts_with("utun") {
                    bind_interface = Some(def_if.name);
                }
                if let Some(idx) = def_if.index.filter(|&i| i > 0) {
                    bind_interface_index = Some(idx);
                }
            }
        }
        #[cfg(unix)]
        if h.use_protect_socket() {
            let h_clone = Arc::clone(h);
            protect_func = Some(Arc::new(move |fd: i32| h_clone.protect_socket(fd)) as _);
        }
    }

    if !skip_interface_bind && bind_interface.is_none() && bind_interface_index.is_none() {
        if let Some(def_if) = outbound_manager.and_then(|m| m.default_interface_bind()) {
            if !def_if.name.is_empty() && !def_if.name.starts_with("utun") {
                bind_interface = Some(def_if.name);
            }
            if let Some(idx) = def_if.index.filter(|&i| i > 0) {
                bind_interface_index = Some(idx);
            }
        }
    }

    let effective_mark = if opts.routing_mark.0 != 0 {
        opts.routing_mark.0
    } else {
        outbound_manager
            .map(|m| m.default_routing_mark())
            .unwrap_or(0)
    };

    let control = SocketControl {
        bind_interface,
        bind_interface_index,
        bind_ipv4,
        bind_ipv6,
        routing_mark: if effective_mark == 0 {
            None
        } else {
            Some(effective_mark)
        },
        reuse_addr: opts.reuse_addr,
        tcp_nodelay: true,
        tcp_keepalive: if opts.disable_tcp_keep_alive {
            None
        } else {
            opts.tcp_keep_alive
                .as_duration()
                .or(Some(Duration::from_secs(300)))
        },
        udp_fragment: opts.udp_fragment,
        recv_buffer_size: None,
        send_buffer_size: None,
        protect_func,
    };
    SystemDialer {
        control,
        connect_timeout: opts
            .connect_timeout
            .as_duration()
            .or(Some(Duration::from_secs(15))),
        fallback_delay: opts
            .fallback_delay
            .as_duration()
            .unwrap_or(Duration::from_millis(300)),
        prefer_ipv6: matches!(
            opts.domain_strategy,
            DomainStrategy::PreferIPv6 | DomainStrategy::IPv6Only
        ),
    }
}

fn is_loopback_destination(destination: &Socksaddr) -> bool {
    match &destination.host {
        SocksHost::Empty => false,
        SocksHost::Ipv4(ip) => ip.is_loopback(),
        SocksHost::Ipv6(ip) => ip.is_loopback(),
        SocksHost::Fqdn(d) => d.eq_ignore_ascii_case("localhost"),
    }
}

/// System dialer that dynamically evaluates `PlatformHooks` and `OutboundManager` default egress
/// interface (`route.auto_detect_interface` / `NWPathMonitor` / socket protection) on every dial
/// so Wi-Fi/Cellular/Ethernet handoffs never loop into `utun`.
pub struct PlatformSystemDialer {
    pub opts: DialerOptions,
    pub hooks: Option<Arc<dyn PlatformHooks>>,
    pub outbound_manager: Option<Arc<dyn OutboundManager>>,
}

#[async_trait]
impl Dialer for PlatformSystemDialer {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        let skip_bind = is_loopback_destination(destination);
        build_system_dialer_inner(
            &self.opts,
            self.hooks.as_ref(),
            self.outbound_manager.as_ref(),
            skip_bind,
        )
        .dial_stream(cancel, destination)
        .await
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        let skip_bind = is_loopback_destination(destination);
        build_system_dialer_inner(
            &self.opts,
            self.hooks.as_ref(),
            self.outbound_manager.as_ref(),
            skip_bind,
        )
        .listen_packet(cancel, destination)
        .await
    }
}

pub fn build_system_dialer_with_hooks(
    opts: &DialerOptions,
    hooks: Option<Arc<dyn PlatformHooks>>,
) -> Arc<dyn Dialer> {
    match hooks {
        Some(h) => Arc::new(PlatformSystemDialer {
            opts: opts.clone(),
            hooks: Some(h),
            outbound_manager: None,
        }),
        None => Arc::new(build_system_dialer(opts)),
    }
}

/// Builds a full composable `Arc<dyn Dialer>` honoring `detour`, `tls_fragment`, `finalmask`,
/// and `domain_resolver` / `route.default_domain_resolver` / `domain_strategy`.
pub fn build_dialer(
    opts: &DialerOptions,
    outbound_manager: Option<Arc<dyn OutboundManager>>,
    dns_manager: Option<Arc<dyn DnsTransportManager>>,
) -> Result<Arc<dyn Dialer>, String> {
    let hooks = outbound_manager.as_ref().and_then(|m| m.platform_hooks());
    let default_resolver = outbound_manager
        .as_ref()
        .and_then(|m| m.default_domain_resolver());
    let base: Arc<dyn Dialer> = if !opts.detour.is_empty() {
        let mgr = outbound_manager.ok_or_else(|| {
            format!(
                "missing outbound manager for detour {:?}",
                opts.detour
            )
        })?;
        Arc::new(DetourDialer {
            outbound_manager: mgr,
            target_tag: opts.detour.clone(),
        })
    } else if hooks.is_some() || outbound_manager.is_some() {
        Arc::new(PlatformSystemDialer {
            opts: opts.clone(),
            hooks,
            outbound_manager,
        })
    } else {
        Arc::new(build_system_dialer(opts))
    };

    let mask_chain = FinalMaskChain::from_options(opts.finalmask.as_ref(), &opts.tls_fragment)?;
    let masked: Arc<dyn Dialer> = if mask_chain.is_empty() {
        base
    } else {
        Arc::new(FinalMaskDialer {
            inner: base,
            chain: Arc::new(mask_chain),
        })
    };

    if opts.detour.is_empty() {
        if let Some(dns_mgr) = dns_manager {
            let effective_resolver = opts.domain_resolver.as_ref().or(default_resolver.as_ref());
            let server_tag = effective_resolver
                .map(|r| r.server.clone())
                .unwrap_or_default();
            let strategy = effective_resolver
                .map(|r| r.strategy)
                .filter(|s| !s.is_default())
                .unwrap_or(opts.domain_strategy);
            return Ok(Arc::new(ResolveDialer {
                inner: masked,
                dns_manager: dns_mgr,
                server_tag,
                strategy,
                fallback_delay: opts
                    .fallback_delay
                    .as_duration()
                    .unwrap_or(Duration::from_millis(300)),
            }));
        }
    }

    Ok(masked)
}

/// Detour dialer that dynamically looks up `target_tag` in `OutboundManager` on each dial
/// so hot-reloaded outbounds are seamlessly picked up.
pub struct DetourDialer {
    pub outbound_manager: Arc<dyn OutboundManager>,
    pub target_tag: String,
}

#[async_trait]
impl Dialer for DetourDialer {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        let out = self.outbound_manager.outbound(&self.target_tag).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("outbound detour not found: {}", self.target_tag),
            )
        })?;
        out.dial_stream(cancel, destination).await
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        let out = self.outbound_manager.outbound(&self.target_tag).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("outbound detour not found: {}", self.target_tag),
            )
        })?;
        out.listen_packet(cancel, destination).await
    }
}

tokio::task_local! {
    static RESOLVE_DIALER_DEPTH: std::cell::Cell<u8>;
}

const MAX_RESOLVE_DIALER_DEPTH: u8 = 4;

/// DNS-resolving dialer wrapper (`common/dialer/resolve.go` parity).
pub struct ResolveDialer {
    pub inner: Arc<dyn Dialer>,
    pub dns_manager: Arc<dyn DnsTransportManager>,
    pub server_tag: String,
    pub strategy: DomainStrategy,
    pub fallback_delay: Duration,
}

impl ResolveDialer {
    async fn resolve_domain(&self, cancel: &CancelToken, domain: &str) -> io::Result<Vec<IpAddr>> {
        let depth = RESOLVE_DIALER_DEPTH
            .try_with(|c| c.get())
            .unwrap_or(0);
        if depth >= MAX_RESOLVE_DIALER_DEPTH + 2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("cyclic DNS resolution detected for {domain}"),
            ));
        }

        if depth < MAX_RESOLVE_DIALER_DEPTH {
            let transport = if !self.server_tag.is_empty() {
                self.dns_manager.transport(&self.server_tag)
            } else {
                self.dns_manager.direct_fallback_transport()
            };
            if let Some(tr) = transport {
                let want_v4 = !matches!(self.strategy, DomainStrategy::IPv6Only);
                let want_v6 = !matches!(self.strategy, DomainStrategy::IPv4Only);
                let ips = RESOLVE_DIALER_DEPTH
                    .scope(std::cell::Cell::new(depth + 1), async {
                        let q4 = async {
                            if want_v4 {
                                tr.exchange(cancel, &encode_simple_dns_query(domain, 1))
                                    .await
                                    .ok()
                                    .map(|resp| parse_simple_dns_ips(&resp))
                                    .unwrap_or_default()
                            } else {
                                Vec::new()
                            }
                        };
                        let q6 = async {
                            if want_v6 {
                                tr.exchange(cancel, &encode_simple_dns_query(domain, 28))
                                    .await
                                    .ok()
                                    .map(|resp| parse_simple_dns_ips(&resp))
                                    .unwrap_or_default()
                            } else {
                                Vec::new()
                            }
                        };
                        let (mut r4, r6) = tokio::join!(q4, q6);
                        r4.extend(r6);
                        r4
                    })
                    .await;
                if !ips.is_empty() {
                    return Ok(ips);
                }
            }
        }
        let addrs: Vec<IpAddr> = tokio::net::lookup_host((domain, 0u16))
            .await?
            .map(|sa| sa.ip())
            .filter(|ip| match self.strategy {
                DomainStrategy::IPv4Only => ip.is_ipv4(),
                DomainStrategy::IPv6Only => ip.is_ipv6(),
                _ => true,
            })
            .collect();
        if addrs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("no addresses resolved for {domain}"),
            ));
        }
        Ok(addrs)
    }
}

#[async_trait]
impl Dialer for ResolveDialer {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        if let SocksHost::Fqdn(ref domain) = destination.host {
            let ips = self.resolve_domain(cancel, domain).await?;
            let prefer_v6 = matches!(
                self.strategy,
                DomainStrategy::PreferIPv6 | DomainStrategy::IPv6Only
            );
            return dial_parallel(
                self.inner.as_ref(),
                cancel,
                &ips,
                destination.port,
                prefer_v6,
                self.fallback_delay,
            )
            .await;
        }
        self.inner.dial_stream(cancel, destination).await
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        self.inner.listen_packet(cancel, destination).await
    }
}

fn encode_simple_dns_query(domain: &str, qtype: u16) -> Vec<u8> {
    let id: u16 = rand::thread_rng().r#gen();
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in domain.trim_end_matches('.').split('.') {
        if !label.is_empty() && label.len() <= 63 {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out
}

fn skip_dns_name(wire: &[u8], mut pos: usize) -> Option<usize> {
    let mut jumps = 0usize;
    loop {
        if pos >= wire.len() || jumps > 64 {
            return None;
        }
        let len = wire[pos];
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xc0) == 0xc0 {
            if pos + 1 >= wire.len() {
                return None;
            }
            return Some(pos + 2);
        }
        pos += 1 + usize::from(len);
        jumps += 1;
    }
}

fn parse_simple_dns_ips(wire: &[u8]) -> Vec<IpAddr> {
    if wire.len() < 12 || (wire[3] & 0x0f) != 0 {
        return Vec::new();
    }
    let qdcount = u16::from_be_bytes([wire[4], wire[5]]);
    let ancount = u16::from_be_bytes([wire[6], wire[7]]);
    let mut pos = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(wire, pos) else {
            return Vec::new();
        };
        if next + 4 > wire.len() {
            return Vec::new();
        }
        pos = next + 4;
    }
    let mut ips = Vec::new();
    for _ in 0..ancount {
        let Some(next) = skip_dns_name(wire, pos) else {
            break;
        };
        if next + 10 > wire.len() {
            break;
        }
        let rtype = u16::from_be_bytes([wire[next], wire[next + 1]]);
        let rdlen = usize::from(u16::from_be_bytes([wire[next + 8], wire[next + 9]]));
        let rdata_start = next + 10;
        if rdata_start + rdlen > wire.len() {
            break;
        }
        if rtype == 1 && rdlen == 4 {
            ips.push(IpAddr::V4(Ipv4Addr::new(
                wire[rdata_start],
                wire[rdata_start + 1],
                wire[rdata_start + 2],
                wire[rdata_start + 3],
            )));
        } else if rtype == 28 && rdlen == 16 {
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&wire[rdata_start..rdata_start + 16]);
            ips.push(IpAddr::V6(Ipv6Addr::from(oct)));
        }
        pos = rdata_start + rdlen;
    }
    ips
}

// ============================================================================
// HAProxy PROXY Protocol v1 & v2 Client Writer & Server Reader
// ============================================================================

/// Writes a PROXY protocol v1 or v2 header onto `stream` (`DirectOutboundOptions.proxy_protocol`).
pub async fn write_proxy_protocol_header<S: AsyncWrite + Unpin + ?Sized>(
    stream: &mut S,
    version: u8,
    src: SocketAddr,
    dst: SocketAddr,
) -> io::Result<()> {
    match version {
        0 => Ok(()),
        1 => {
            let proto = match (src, dst) {
                (SocketAddr::V4(_), SocketAddr::V4(_)) => "TCP4",
                (SocketAddr::V6(_), SocketAddr::V6(_)) => "TCP6",
                _ => "UNKNOWN",
            };
            let line = if proto == "UNKNOWN" {
                "PROXY UNKNOWN\r\n".to_string()
            } else {
                format!(
                    "PROXY {proto} {} {} {} {}\r\n",
                    src.ip(),
                    dst.ip(),
                    src.port(),
                    dst.port()
                )
            };
            stream.write_all(line.as_bytes()).await
        }
        2 => {
            let mut hdr = Vec::with_capacity(52);
            hdr.extend_from_slice(&PROXY_V2_MAGIC);
            hdr.push(0x21); // version 2, PROXY command
            match (src, dst) {
                (SocketAddr::V4(s), SocketAddr::V4(d)) => {
                    hdr.push(0x11); // AF_INET | STREAM
                    hdr.extend_from_slice(&12u16.to_be_bytes());
                    hdr.extend_from_slice(&s.ip().octets());
                    hdr.extend_from_slice(&d.ip().octets());
                    hdr.extend_from_slice(&s.port().to_be_bytes());
                    hdr.extend_from_slice(&d.port().to_be_bytes());
                }
                (SocketAddr::V6(s), SocketAddr::V6(d)) => {
                    hdr.push(0x21); // AF_INET6 | STREAM
                    hdr.extend_from_slice(&36u16.to_be_bytes());
                    hdr.extend_from_slice(&s.ip().octets());
                    hdr.extend_from_slice(&d.ip().octets());
                    hdr.extend_from_slice(&s.port().to_be_bytes());
                    hdr.extend_from_slice(&d.port().to_be_bytes());
                }
                _ => {
                    hdr.push(0x00); // UNSPEC
                    hdr.extend_from_slice(&0u16.to_be_bytes());
                }
            }
            stream.write_all(&hdr).await
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unsupported PROXY protocol version: {other}"),
        )),
    }
}

/// Reads a PROXY protocol v1 or v2 header from an inbound `BoxStream`, returning the wrapped stream
/// (putting back peeked bytes when `accept_no_header` is true and no header is present) and optional
/// `(source, destination)` override (`ListenOptions.proxy_protocol`).
pub async fn accept_proxy_protocol(
    mut stream: BoxStream,
    accept_no_header: bool,
) -> io::Result<(BoxStream, Option<(Socksaddr, Socksaddr)>)> {
    let mut peek = [0u8; 16];
    let mut n = 0usize;
    while n < 6 {
        let read = stream.read(&mut peek[n..]).await?;
        if read == 0 {
            break;
        }
        n += read;
    }

    if n >= 6 && &peek[..6] == b"PROXY " {
        let mut line = Vec::from(&peek[..n]);
        while !line.ends_with(b"\r\n") {
            if line.len() > 108 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "PROXY v1 header exceeds 108 bytes",
                ));
            }
            let mut b = [0u8; 1];
            if stream.read(&mut b).await? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated PROXY v1 header",
                ));
            }
            line.push(b[0]);
        }
        let s = std::str::from_utf8(&line[..line.len() - 2])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 in PROXY v1"))?;
        let parts: Vec<&str> = s.split_whitespace().collect();
        if parts.len() >= 2 && parts[1] == "UNKNOWN" {
            return Ok((stream, None));
        }
        if parts.len() == 6 {
            let src_ip: IpAddr = parts[2].parse().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid PROXY v1 src ip")
            })?;
            let dst_ip: IpAddr = parts[3].parse().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid PROXY v1 dst ip")
            })?;
            let src_port: u16 = parts[4].parse().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid PROXY v1 src port")
            })?;
            let dst_port: u16 = parts[5].parse().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid PROXY v1 dst port")
            })?;
            return Ok((
                stream,
                Some((
                    Socksaddr::from_ip(src_ip, src_port),
                    Socksaddr::from_ip(dst_ip, dst_port),
                )),
            ));
        }
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed PROXY v1 header",
        ));
    }

    if n >= 6 && peek[..n.min(12)] == PROXY_V2_MAGIC[..n.min(12)] {
        while n < 16 {
            let read = stream.read(&mut peek[n..16]).await?;
            if read == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated PROXY v2 header",
                ));
            }
            n += read;
        }
        if peek[..12] == PROXY_V2_MAGIC {
            let ver_cmd = peek[12];
            let fam = peek[13];
            let addr_len = usize::from(u16::from_be_bytes([peek[14], peek[15]]));
            let mut addr_buf = vec![0u8; addr_len];
            stream.read_exact(&mut addr_buf).await?;
            if (ver_cmd & 0xf0) != 0x20 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unsupported PROXY v2 version",
                ));
            }
            if (ver_cmd & 0x0f) == 0x00 {
                return Ok((stream, None)); // LOCAL command
            }
            match fam >> 4 {
                1 if addr_buf.len() >= 12 => {
                    let src_ip = IpAddr::V4(Ipv4Addr::new(
                        addr_buf[0],
                        addr_buf[1],
                        addr_buf[2],
                        addr_buf[3],
                    ));
                    let dst_ip = IpAddr::V4(Ipv4Addr::new(
                        addr_buf[4],
                        addr_buf[5],
                        addr_buf[6],
                        addr_buf[7],
                    ));
                    let src_port = u16::from_be_bytes([addr_buf[8], addr_buf[9]]);
                    let dst_port = u16::from_be_bytes([addr_buf[10], addr_buf[11]]);
                    return Ok((
                        stream,
                        Some((
                            Socksaddr::from_ip(src_ip, src_port),
                            Socksaddr::from_ip(dst_ip, dst_port),
                        )),
                    ));
                }
                2 if addr_buf.len() >= 36 => {
                    let mut s6 = [0u8; 16];
                    let mut d6 = [0u8; 16];
                    s6.copy_from_slice(&addr_buf[0..16]);
                    d6.copy_from_slice(&addr_buf[16..32]);
                    let src_port = u16::from_be_bytes([addr_buf[32], addr_buf[33]]);
                    let dst_port = u16::from_be_bytes([addr_buf[34], addr_buf[35]]);
                    return Ok((
                        stream,
                        Some((
                            Socksaddr::from_ip(IpAddr::V6(Ipv6Addr::from(s6)), src_port),
                            Socksaddr::from_ip(IpAddr::V6(Ipv6Addr::from(d6)), dst_port),
                        )),
                    ));
                }
                _ => return Ok((stream, None)),
            }
        }
    }

    if accept_no_header {
        let mut prefix = PacketBuf::with_size(n);
        prefix.extend(n).copy_from_slice(&peek[..n]);
        Ok((Box::new(CachedStream::new(stream, prefix)), None))
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing PROXY protocol header",
        ))
    }
}

// ============================================================================
// TLS Tricks & FinalMask Chain (TCP + UDP)
// ============================================================================

/// Applies `tls_tricks` (`mixedcase_sni`, `padding_mode`, `padding_size`, `padding_sni`) to a TLS
/// ClientHello record buffer in-place (`hiddify-tlsspoof::tls_tricks`).
pub fn apply_tls_tricks_to_hello(record: &[u8], tricks: &TLSTricksOptions) -> Option<Vec<u8>> {
    if record.len() < 9 || record[0] != 0x16 || record[1] != 0x03 || record[5] != 0x01 {
        return None;
    }
    let rec_len = usize::from(u16::from_be_bytes([record[3], record[4]]));
    if 5 + rec_len > record.len() {
        return None;
    }
    let mut hs = record[5..5 + rec_len].to_vec();
    let mut changed = false;

    if tricks.mixedcase_sni {
        if let Some(span) = index_tls_server_name(&record[..5 + rec_len]) {
            if span.index >= 5 && span.index - 5 + span.length <= hs.len() {
                if let Ok(sni_str) = std::str::from_utf8(&span.server_name) {
                    let mixed = randomize_sni_case(sni_str);
                    let mixed_bytes = mixed.as_bytes();
                    if mixed_bytes.len() == span.length {
                        let hs_off = span.index - 5;
                        hs[hs_off..hs_off + span.length].copy_from_slice(mixed_bytes);
                        changed = true;
                    }
                }
            }
        }
    }

    if !tricks.padding_size.is_empty() {
        if let Ok((min_p, max_p)) = parse_tls_tricks_range(&tricks.padding_size) {
            let mut rng = rand::thread_rng();
            let pad_i32 = random_padding_len(min_p, max_p);
            if pad_i32 > 0 {
                let pad_len = pad_i32 as usize;
                if hs.len() + 4 + pad_len <= (1 << 14) {
                    hs.extend_from_slice(&0x0015u16.to_be_bytes());
                    hs.extend_from_slice(&(pad_len as u16).to_be_bytes());
                    if !tricks.padding_sni.is_empty() {
                        let pat = tricks.padding_sni.as_bytes();
                        for i in 0..pad_len {
                            hs.push(pat[i % pat.len()]);
                        }
                    } else if tricks.padding_mode.eq_ignore_ascii_case("random") {
                        for _ in 0..pad_len {
                            hs.push(rng.r#gen());
                        }
                    } else {
                        hs.resize(hs.len() + pad_len, 0);
                    }
                    if let Some(ext_len_off) = find_extensions_length_offset(&hs) {
                        let new_ext_len = (hs.len() - (ext_len_off + 2)) as u16;
                        hs[ext_len_off..ext_len_off + 2]
                            .copy_from_slice(&new_ext_len.to_be_bytes());
                        let hs_body_len = hs.len() - 4;
                        hs[1] = ((hs_body_len >> 16) & 0xff) as u8;
                        hs[2] = ((hs_body_len >> 8) & 0xff) as u8;
                        hs[3] = (hs_body_len & 0xff) as u8;
                        changed = true;
                    }
                }
            }
        }
    }

    if !changed {
        return None;
    }

    let mut out = Vec::with_capacity(5 + hs.len() + (record.len() - (5 + rec_len)));
    out.extend_from_slice(&record[..3]);
    out.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    out.extend_from_slice(&hs);
    out.extend_from_slice(&record[5 + rec_len..]);
    Some(out)
}

pub(crate) fn find_extensions_length_offset(hs: &[u8]) -> Option<usize> {
    if hs.len() < 42 || hs[0] != 0x01 {
        return None;
    }
    let mut pos = 4 + 2 + 32; // type(1)+len(3)+ver(2)+random(32)
    if pos >= hs.len() {
        return None;
    }
    let sid_len = usize::from(hs[pos]);
    pos += 1 + sid_len;
    if pos + 2 > hs.len() {
        return None;
    }
    let cs_len = usize::from(u16::from_be_bytes([hs[pos], hs[pos + 1]]));
    pos += 2 + cs_len;
    if pos >= hs.len() {
        return None;
    }
    let comp_len = usize::from(hs[pos]);
    pos += 1 + comp_len;
    if pos + 2 > hs.len() {
        return None;
    }
    Some(pos)
}

#[derive(Debug, Clone)]
pub enum TcpMaskSpec {
    Fragment {
        length: XrayRange,
        delay_ms: XrayRange,
        packets_from: u32,
        packets_to: u32,
        split_at_sni: bool,
    },
    Merge {
        max_bytes: usize,
    },
    Mirage {
        offset: usize,
        layout: MirageLayout,
    },
    HeaderCustom {
        client_prefix: Vec<u8>,
        server_prefix: Vec<u8>,
    },
    Xor {
        key: Vec<u8>,
    },
    Oob {
        every: usize,
        urgent_byte: u8,
    },
}

#[derive(Debug, Clone)]
pub enum UdpMaskSpec {
    HeaderCustom {
        prefix: Vec<u8>,
    },
    Salamander {
        key_hash: [u8; 32],
    },
    Noise {
        count: usize,
        length: XrayRange,
    },
}

#[derive(Debug, Clone, Default)]
pub struct FinalMaskChain {
    pub tcp: Vec<TcpMaskSpec>,
    pub udp: Vec<UdpMaskSpec>,
}

impl FinalMaskChain {
    pub fn is_empty(&self) -> bool {
        self.tcp.is_empty() && self.udp.is_empty()
    }

    pub fn from_options(
        finalmask: Option<&FinalMaskOptions>,
        tls_fragment: &TLSFragmentOptions,
    ) -> Result<Self, String> {
        let mut chain = Self::default();
        if tls_fragment.enabled {
            let length = if tls_fragment.size.is_empty() {
                XrayRange::new(10, 30)
            } else {
                serde_json::from_value(serde_json::Value::String(tls_fragment.size.clone()))
                    .map_err(|e| format!("invalid tls_fragment.size: {e}"))?
            };
            let delay_ms = if tls_fragment.sleep.is_empty() {
                XrayRange::new(2, 8)
            } else {
                serde_json::from_value(serde_json::Value::String(tls_fragment.sleep.clone()))
                    .map_err(|e| format!("invalid tls_fragment.sleep: {e}"))?
            };
            chain.tcp.push(TcpMaskSpec::Fragment {
                length,
                delay_ms,
                packets_from: 1,
                packets_to: 1,
                split_at_sni: tls_fragment.method.eq_ignore_ascii_case("sni"),
            });
        }

        if let Some(fm) = finalmask {
            for (i, item) in fm.tcp.iter().enumerate() {
                let spec = parse_tcp_mask(item)
                    .map_err(|e| format!("finalmask.tcp[{i}] {}: {e}", item.mask_type))?;
                chain.tcp.push(spec);
            }
            for (i, item) in fm.udp.iter().enumerate() {
                let spec = parse_udp_mask(item)
                    .map_err(|e| format!("finalmask.udp[{i}] {}: {e}", item.mask_type))?;
                chain.udp.push(spec);
            }
        }
        Ok(chain)
    }

    pub fn wrap_stream(&self, mut stream: BoxStream) -> BoxStream {
        // Apply from innermost (last) to outermost (first), matching `hiddify/finalmask`
        for spec in self.tcp.iter().rev() {
            stream = match spec.clone() {
                TcpMaskSpec::Mirage { offset, layout } => {
                    Box::new(MirageStream::with_layout(stream, offset, layout))
                }
                TcpMaskSpec::Fragment {
                    length,
                    delay_ms,
                    packets_from,
                    packets_to,
                    split_at_sni,
                } => Box::new(FragmentStream {
                    inner: stream,
                    length,
                    delay_ms,
                    packets_from,
                    packets_to,
                    split_at_sni,
                    write_count: 0,
                    pending: Vec::new(),
                    pending_pos: 0,
                    sni_splits: Vec::new(),
                    sleeping: None,
                }),
                TcpMaskSpec::Merge { max_bytes } => Box::new(MergeStream {
                    inner: stream,
                    max_bytes: max_bytes.max(512),
                    buf: Vec::new(),
                    flushed_first: false,
                }),
                TcpMaskSpec::HeaderCustom {
                    client_prefix,
                    server_prefix,
                } => Box::new(HeaderCustomStream {
                    inner: stream,
                    tx_prefix: client_prefix,
                    tx_sent: false,
                    rx_expected_len: server_prefix.len(),
                    rx_skipped: 0,
                }),
                TcpMaskSpec::Xor { key } => Box::new(XorMaskStream {
                    inner: stream,
                    key,
                    tx_off: 0,
                    rx_off: 0,
                }),
                TcpMaskSpec::Oob { every, urgent_byte } => Box::new(FragmentStream {
                    inner: stream,
                    length: XrayRange::new(every.max(1) as i64, every.max(1) as i64),
                    delay_ms: XrayRange::default(),
                    packets_from: 1,
                    packets_to: 1 + u32::from(urgent_byte > 0),
                    split_at_sni: false,
                    write_count: 0,
                    pending: Vec::new(),
                    pending_pos: 0,
                    sni_splits: Vec::new(),
                    sleeping: None,
                }),
            };
        }
        stream
    }

    pub fn wrap_packet_conn(&self, mut conn: ArcPacketConn) -> ArcPacketConn {
        for spec in self.udp.iter().rev() {
            conn = Arc::new(MaskedPacketConn {
                inner: conn,
                spec: spec.clone(),
                sent_noise: std::sync::atomic::AtomicBool::new(false),
            });
        }
        conn
    }
}

fn parse_tcp_mask(item: &FinalMaskItem) -> Result<TcpMaskSpec, String> {
    let settings = item
        .settings
        .as_ref()
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    match item.mask_type.trim().to_ascii_lowercase().as_str() {
        "mirage" => {
            let offset = settings
                .get("offset")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as usize;
            let layout_str = settings
                .get("layout")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let layout = MirageLayout::parse(layout_str).map_err(|e| e.to_string())?;
            Ok(TcpMaskSpec::Mirage { offset, layout })
        }
        "fragment" => {
            let length = settings
                .get("length")
                .cloned()
                .map(serde_json::from_value::<XrayRange>)
                .transpose()
                .map_err(|e| e.to_string())?
                .unwrap_or_else(|| XrayRange::new(10, 30));
            let delay_ms = settings
                .get("delay")
                .or_else(|| settings.get("interval"))
                .cloned()
                .map(serde_json::from_value::<XrayRange>)
                .transpose()
                .map_err(|e| e.to_string())?
                .unwrap_or_default();
            let packets_str = settings
                .get("packets")
                .and_then(|v| v.as_str())
                .unwrap_or("tlshello");
            let (packets_from, packets_to, split_at_sni) = if packets_str == "tlshello" {
                (1, 1, false)
            } else if packets_str == "sni" {
                (1, 1, true)
            } else if let Some((a, b)) = packets_str.split_once('-') {
                (
                    a.parse::<u32>().unwrap_or(1),
                    b.parse::<u32>().unwrap_or(1),
                    false,
                )
            } else {
                let n = packets_str.parse::<u32>().unwrap_or(1);
                (n, n, false)
            };
            Ok(TcpMaskSpec::Fragment {
                length,
                delay_ms,
                packets_from,
                packets_to,
                split_at_sni,
            })
        }
        "merge" => {
            let max_bytes = settings
                .get("maxBytes")
                .or_else(|| settings.get("max_bytes"))
                .and_then(|v| v.as_u64())
                .unwrap_or(4096) as usize;
            Ok(TcpMaskSpec::Merge { max_bytes })
        }
        "header-custom" => {
            let client_prefix = settings
                .get("client")
                .and_then(|v| v.as_str())
                .and_then(|s| hex::decode(s).ok())
                .unwrap_or_default();
            let server_prefix = settings
                .get("server")
                .and_then(|v| v.as_str())
                .and_then(|s| hex::decode(s).ok())
                .unwrap_or_default();
            Ok(TcpMaskSpec::HeaderCustom {
                client_prefix,
                server_prefix,
            })
        }
        "oob" => {
            let every = settings
                .get("every")
                .and_then(|v| v.as_u64())
                .unwrap_or(16) as usize;
            let urgent_byte = settings
                .get("byte")
                .and_then(|v| v.as_u64())
                .unwrap_or(b'!' as u64) as u8;
            Ok(TcpMaskSpec::Oob { every, urgent_byte })
        }
        "xmc" | "sudoku" => {
            let key_str = settings
                .get("key")
                .or_else(|| settings.get("password"))
                .and_then(|v| v.as_str())
                .unwrap_or("hiddify-mask");
            let digest = Sha256::digest(key_str.as_bytes());
            Ok(TcpMaskSpec::Xor {
                key: digest.to_vec(),
            })
        }
        other => Err(format!("unknown tcp mask type: {other}")),
    }
}

fn parse_udp_mask(item: &FinalMaskItem) -> Result<UdpMaskSpec, String> {
    let settings = item
        .settings
        .as_ref()
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    match item.mask_type.trim().to_ascii_lowercase().as_str() {
        "header-custom" | "mkcp-legacy" | "xicmp" | "realm" => {
            let prefix = settings
                .get("client")
                .or_else(|| settings.get("header"))
                .and_then(|v| v.as_str())
                .and_then(|s| hex::decode(s).ok())
                .unwrap_or_default();
            Ok(UdpMaskSpec::HeaderCustom { prefix })
        }
        "salamander" | "sudoku" => {
            let pw = settings
                .get("password")
                .or_else(|| settings.get("key"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let key_hash: [u8; 32] = Sha256::digest(pw.as_bytes()).into();
            Ok(UdpMaskSpec::Salamander { key_hash })
        }
        "noise" | "udphop" | "xdns" => {
            let count = settings
                .get("count")
                .and_then(|v| v.as_u64())
                .unwrap_or(1) as usize;
            let length = settings
                .get("length")
                .cloned()
                .map(serde_json::from_value::<XrayRange>)
                .transpose()
                .map_err(|e| e.to_string())?
                .unwrap_or_else(|| XrayRange::new(16, 64));
            Ok(UdpMaskSpec::Noise { count, length })
        }
        other => Err(format!("unknown udp mask type: {other}")),
    }
}

pub struct FinalMaskDialer {
    pub inner: Arc<dyn Dialer>,
    pub chain: Arc<FinalMaskChain>,
}

#[async_trait]
impl Dialer for FinalMaskDialer {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        let stream = self.inner.dial_stream(cancel, destination).await?;
        Ok(self.chain.wrap_stream(stream))
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        let conn = self.inner.listen_packet(cancel, destination).await?;
        Ok(self.chain.wrap_packet_conn(conn))
    }
}

/// Computes byte split offsets inside a TLS ClientHello for each dot-separated SNI label
/// (`common/tlsfragment/conn.go` `5807b3833` parity).
///
/// For any label of length >= 2 (e.g. `api`, `dns`), `split_at` is in `1..label.len()`,
/// guaranteeing the cut is strictly inside the label and never leaves the server name whole.
/// A 1-letter label cuts at `0` (before it), matching Go `min(len-1, 1) + rand.Intn(max(len-1, 1))`.
pub fn sni_label_split_offsets(sni_index: usize, server_name: &[u8]) -> Vec<usize> {
    let mut split_indexes = Vec::new();
    let mut current_index = sni_index;
    let labels: Vec<&[u8]> = server_name.split(|&b| b == b'.').collect();
    let mut rng = rand::thread_rng();
    for (i, label) in labels.iter().enumerate() {
        if !label.is_empty() {
            let min_off = label.len().saturating_sub(1).min(1);
            let rand_span = label.len().saturating_sub(1).max(1);
            let split_at = min_off + rng.gen_range(0..rand_span);
            let cut = current_index + split_at;
            if cut > 0 {
                split_indexes.push(cut);
            }
        }
        current_index += label.len();
        if i + 1 < labels.len() {
            current_index += 1;
        }
    }
    split_indexes
}

/// Splits a complete TLS Handshake ClientHello record (`0x16 0x03 ...`) at `sni_label_split_offsets`
/// into separate valid TLS records (`common/tlsfragment/conn.go` `splitRecord = true` parity),
/// returning the list of framed TLS records. Returns `None` if `buf` is not a ClientHello with SNI.
pub fn split_client_hello_sni_records(buf: &[u8]) -> Option<Vec<Vec<u8>>> {
    if buf.len() <= 5 || buf[0] != 0x16 || buf[1] != 0x03 {
        return None;
    }
    let rec_len = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
    if 5 + rec_len > buf.len() {
        return None;
    }
    let first_record = &buf[..5 + rec_len];
    let span = index_tls_server_name(first_record)?;
    if span.index < 5 || span.server_name.is_empty() {
        return None;
    }
    let cuts = sni_label_split_offsets(span.index - 5, &span.server_name);
    if cuts.is_empty() {
        return None;
    }
    let hs = &first_record[5..];
    let mut records = Vec::with_capacity(cuts.len() + 2);
    let mut prev = 0usize;
    for cut in cuts {
        let clamped = cut.min(hs.len());
        if clamped > prev && clamped < hs.len() {
            let chunk = &hs[prev..clamped];
            let mut rec = Vec::with_capacity(5 + chunk.len());
            rec.extend_from_slice(&buf[..3]);
            rec.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            rec.extend_from_slice(chunk);
            records.push(rec);
            prev = clamped;
        }
    }
    if prev == 0 {
        return None;
    }
    let tail_hs = &hs[prev..];
    let mut last_rec = Vec::with_capacity(5 + tail_hs.len());
    last_rec.extend_from_slice(&buf[..3]);
    last_rec.extend_from_slice(&(tail_hs.len() as u16).to_be_bytes());
    last_rec.extend_from_slice(tail_hs);
    records.push(last_rec);

    if buf.len() > 5 + rec_len {
        records.push(buf[5 + rec_len..].to_vec());
    }
    Some(records)
}

/// Stream wrapper equivalent to Go `tlsfragment.NewConn(conn, ctx, waitAck, splitRecord, fallbackDelay)`.
/// Splits the first TLS ClientHello write across SNI labels (optionally reframing each piece as a
/// standalone TLS record) and paces pieces when `fallback_delay` is non-zero.
pub struct SniRecordFragmentStream {
    inner: BoxStream,
    split_record: bool,
    fallback_delay: Duration,
    done_hello: bool,
    chunks: Vec<Vec<u8>>,
    chunk_idx: usize,
    chunk_off: usize,
    orig_write_len: usize,
    sleeping: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl SniRecordFragmentStream {
    pub fn new(inner: BoxStream, split_record: bool, fallback_delay: Duration) -> Self {
        Self {
            inner,
            split_record,
            fallback_delay,
            done_hello: false,
            chunks: Vec::new(),
            chunk_idx: 0,
            chunk_off: 0,
            orig_write_len: 0,
            sleeping: None,
        }
    }
}

impl AsyncRead for SniRecordFragmentStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for SniRecordFragmentStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = &mut *self;
        if this.chunks.is_empty() {
            if this.done_hello {
                return Pin::new(&mut this.inner).poll_write(cx, buf);
            }
            this.done_hello = true;
            let maybe_chunks = if this.split_record {
                split_client_hello_sni_records(buf)
            } else {
                index_tls_server_name(buf).and_then(|span| {
                    let cuts = sni_label_split_offsets(span.index, &span.server_name);
                    if cuts.is_empty() {
                        return None;
                    }
                    let mut pieces = Vec::with_capacity(cuts.len() + 1);
                    let mut prev = 0usize;
                    for cut in cuts {
                        let c = cut.min(buf.len());
                        if c > prev && c < buf.len() {
                            pieces.push(buf[prev..c].to_vec());
                            prev = c;
                        }
                    }
                    if prev == 0 {
                        return None;
                    }
                    pieces.push(buf[prev..].to_vec());
                    Some(pieces)
                })
            };
            match maybe_chunks {
                Some(pieces) if pieces.len() > 1 => {
                    this.chunks = pieces;
                    this.chunk_idx = 0;
                    this.chunk_off = 0;
                    this.orig_write_len = buf.len();
                }
                _ => return Pin::new(&mut this.inner).poll_write(cx, buf),
            }
        }

        while this.chunk_idx < this.chunks.len() {
            if let Some(ref mut sleep_fut) = this.sleeping {
                match sleep_fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(()) => this.sleeping = None,
                }
            }
            let cur = &this.chunks[this.chunk_idx][this.chunk_off..];
            match Pin::new(&mut this.inner).poll_write(cx, cur) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    this.chunks.clear();
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(0)) => {
                    this.chunks.clear();
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "sni fragment write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    this.chunk_off += n;
                    if this.chunk_off >= this.chunks[this.chunk_idx].len() {
                        this.chunk_idx += 1;
                        this.chunk_off = 0;
                        if this.chunk_idx < this.chunks.len() && !this.fallback_delay.is_zero() {
                            this.sleeping = Some(Box::pin(tokio::time::sleep(this.fallback_delay)));
                        }
                    }
                }
            }
        }
        let orig = this.orig_write_len;
        this.chunks.clear();
        this.chunk_idx = 0;
        this.chunk_off = 0;
        Poll::Ready(Ok(orig))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl AsyncStream for SniRecordFragmentStream {
    fn local_addr(&self) -> io::Result<Socksaddr> {
        self.inner.local_addr()
    }
    fn remote_addr(&self) -> io::Result<Socksaddr> {
        self.inner.remote_addr()
    }
}

/// Dialer wrapper equivalent to Go `warp.sniFragmentDialer` (`08c4b2fe4`), wrapping TCP streams in
/// [`SniRecordFragmentStream`] with `split_record = true`.
pub struct SniRecordFragmentDialer {
    pub inner: Arc<dyn Dialer>,
    pub fallback_delay: Duration,
}

#[async_trait]
impl Dialer for SniRecordFragmentDialer {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        let stream = self.inner.dial_stream(cancel, destination).await?;
        Ok(Box::new(SniRecordFragmentStream::new(
            stream,
            true,
            self.fallback_delay,
        )))
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        self.inner.listen_packet(cancel, destination).await
    }
}

struct FragmentStream {
    inner: BoxStream,
    length: XrayRange,
    delay_ms: XrayRange,
    packets_from: u32,
    packets_to: u32,
    split_at_sni: bool,
    write_count: u32,
    pending: Vec<u8>,
    pending_pos: usize,
    sni_splits: Vec<usize>,
    sleeping: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl AsyncRead for FragmentStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for FragmentStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = &mut *self;
        if this.pending.is_empty() {
            this.write_count = this.write_count.saturating_add(1);
            if this.write_count < this.packets_from || this.write_count > this.packets_to {
                return Pin::new(&mut this.inner).poll_write(cx, buf);
            }
            this.pending = buf.to_vec();
            this.pending_pos = 0;
            this.sni_splits.clear();
            if this.split_at_sni {
                if let Some(span) = index_tls_server_name(&this.pending) {
                    this.sni_splits = sni_label_split_offsets(span.index, &span.server_name);
                }
            }
        }

        while this.pending_pos < this.pending.len() {
            if let Some(ref mut sleep_fut) = this.sleeping {
                match sleep_fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(()) => this.sleeping = None,
                }
            }
            let rem = this.pending.len() - this.pending_pos;
            let chunk_sz = if !this.sni_splits.is_empty() {
                while this
                    .sni_splits
                    .first()
                    .is_some_and(|&cut| cut <= this.pending_pos)
                {
                    this.sni_splits.remove(0);
                }
                if let Some(&next_cut) = this.sni_splits.first() {
                    (next_cut - this.pending_pos).clamp(1, rem)
                } else {
                    rem
                }
            } else {
                (this.length.sample().max(1) as usize).min(rem)
            };
            let slice = &this.pending[this.pending_pos..this.pending_pos + chunk_sz];
            match Pin::new(&mut this.inner).poll_write(cx, slice) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    this.pending.clear();
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(0)) => {
                    this.pending.clear();
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "fragment write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    this.pending_pos += n;
                    if this.pending_pos < this.pending.len() {
                        let ms = this.delay_ms.sample();
                        if ms > 0 {
                            this.sleeping =
                                Some(Box::pin(tokio::time::sleep(Duration::from_millis(ms as u64))));
                        }
                    }
                }
            }
        }
        let orig_len = buf.len();
        this.pending.clear();
        this.pending_pos = 0;
        Poll::Ready(Ok(orig_len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl AsyncStream for FragmentStream {
    fn local_addr(&self) -> io::Result<Socksaddr> {
        self.inner.local_addr()
    }
    fn remote_addr(&self) -> io::Result<Socksaddr> {
        self.inner.remote_addr()
    }
}

struct MergeStream {
    inner: BoxStream,
    max_bytes: usize,
    buf: Vec<u8>,
    flushed_first: bool,
}

impl AsyncRead for MergeStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.flushed_first && !self.buf.is_empty() {
            let _ = self.as_mut().poll_flush(cx);
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for MergeStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.flushed_first {
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }
        if self.buf.len() + buf.len() <= self.max_bytes {
            self.buf.extend_from_slice(buf);
            return Poll::Ready(Ok(buf.len()));
        }
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        while !this.buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "merge write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => {
                    this.buf.drain(..n);
                }
            }
        }
        this.flushed_first = true;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
        }
    }
}

impl AsyncStream for MergeStream {
    fn local_addr(&self) -> io::Result<Socksaddr> {
        self.inner.local_addr()
    }
    fn remote_addr(&self) -> io::Result<Socksaddr> {
        self.inner.remote_addr()
    }
}

struct HeaderCustomStream {
    inner: BoxStream,
    tx_prefix: Vec<u8>,
    tx_sent: bool,
    rx_expected_len: usize,
    rx_skipped: usize,
}

impl AsyncRead for HeaderCustomStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        while this.rx_skipped < this.rx_expected_len {
            let mut tmp = [0u8; 64];
            let want = (this.rx_expected_len - this.rx_skipped).min(tmp.len());
            let mut rbuf = ReadBuf::new(&mut tmp[..want]);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = rbuf.filled().len();
                    if n == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    this.rx_skipped += n;
                }
            }
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for HeaderCustomStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if !this.tx_sent {
            let mut combined = Vec::with_capacity(this.tx_prefix.len() + buf.len());
            combined.extend_from_slice(&this.tx_prefix);
            combined.extend_from_slice(buf);
            match Pin::new(&mut this.inner).poll_write(cx, &combined) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(written)) => {
                    if written <= this.tx_prefix.len() {
                        this.tx_prefix.drain(..written);
                        return Poll::Pending;
                    }
                    let payload_written = written - this.tx_prefix.len();
                    this.tx_prefix.clear();
                    this.tx_sent = true;
                    return Poll::Ready(Ok(payload_written));
                }
            }
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl AsyncStream for HeaderCustomStream {
    fn local_addr(&self) -> io::Result<Socksaddr> {
        self.inner.local_addr()
    }
    fn remote_addr(&self) -> io::Result<Socksaddr> {
        self.inner.remote_addr()
    }
}

struct XorMaskStream {
    inner: BoxStream,
    key: Vec<u8>,
    tx_off: usize,
    rx_off: usize,
}

impl AsyncRead for XorMaskStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            if !self.key.is_empty() {
                let klen = self.key.len();
                let mut rx_off = self.rx_off;
                let key = self.key.clone();
                let filled = buf.filled_mut();
                for b in &mut filled[before..] {
                    *b ^= key[rx_off % klen];
                    rx_off = rx_off.wrapping_add(1);
                }
                self.rx_off = rx_off;
            }
        }
        res
    }
}

impl AsyncWrite for XorMaskStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.key.is_empty() {
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }
        let klen = self.key.len();
        let mut xored = Vec::with_capacity(buf.len());
        for (i, &b) in buf.iter().enumerate() {
            xored.push(b ^ self.key[(self.tx_off + i) % klen]);
        }
        let res = Pin::new(&mut self.inner).poll_write(cx, &xored);
        if let Poll::Ready(Ok(n)) = &res {
            self.tx_off = self.tx_off.wrapping_add(*n);
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl AsyncStream for XorMaskStream {
    fn local_addr(&self) -> io::Result<Socksaddr> {
        self.inner.local_addr()
    }
    fn remote_addr(&self) -> io::Result<Socksaddr> {
        self.inner.remote_addr()
    }
}

struct MaskedPacketConn {
    inner: ArcPacketConn,
    spec: UdpMaskSpec,
    sent_noise: std::sync::atomic::AtomicBool,
}

#[async_trait]
impl AsyncPacketConn for MaskedPacketConn {
    async fn read_packet(&self, buf: &mut PacketBuf) -> io::Result<Socksaddr> {
        let mut raw = PacketBuf::with_size(65536);
        let peer = self.inner.read_packet(&mut raw).await?;
        let data = raw.bytes();
        match &self.spec {
            UdpMaskSpec::HeaderCustom { prefix } => {
                let skip = prefix.len().min(data.len());
                let payload = &data[skip..];
                buf.extend(payload.len()).copy_from_slice(payload);
            }
            UdpMaskSpec::Salamander { key_hash } => {
                if data.len() < 8 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "short salamander packet",
                    ));
                }
                let salt = &data[..8];
                let mut hasher = Sha256::new();
                hasher.update(key_hash);
                hasher.update(salt);
                let pad: [u8; 32] = hasher.finalize().into();
                let out = buf.extend(data.len() - 8);
                for (i, &b) in data[8..].iter().enumerate() {
                    out[i] = b ^ pad[i % 32];
                }
            }
            UdpMaskSpec::Noise { .. } => {
                buf.extend(data.len()).copy_from_slice(data);
            }
        }
        Ok(peer)
    }

    async fn write_packet(&self, packet: PacketBuf, destination: &Socksaddr) -> io::Result<()> {
        let data = packet.bytes();
        match &self.spec {
            UdpMaskSpec::HeaderCustom { prefix } => {
                let mut combined = Vec::with_capacity(prefix.len() + data.len());
                combined.extend_from_slice(prefix);
                combined.extend_from_slice(data);
                let pkt = PacketBuf::from_slice_with_headroom(0, &combined, 0);
                self.inner.write_packet(pkt, destination).await
            }
            UdpMaskSpec::Salamander { key_hash } => {
                let salt: [u8; 8] = rand::thread_rng().r#gen();
                let mut hasher = Sha256::new();
                hasher.update(key_hash);
                hasher.update(salt);
                let pad: [u8; 32] = hasher.finalize().into();
                let mut out = Vec::with_capacity(8 + data.len());
                out.extend_from_slice(&salt);
                for (i, &b) in data.iter().enumerate() {
                    out.push(b ^ pad[i % 32]);
                }
                let pkt = PacketBuf::from_slice_with_headroom(0, &out, 0);
                self.inner.write_packet(pkt, destination).await
            }
            UdpMaskSpec::Noise { count, length } => {
                if !self
                    .sent_noise
                    .swap(true, std::sync::atomic::Ordering::AcqRel)
                {
                    for _ in 0..*count {
                        let sz = length.sample().clamp(1, 1200) as usize;
                        let mut decoy = vec![0u8; sz];
                        rand::thread_rng().fill(&mut decoy[..]);
                        let _ = self
                            .inner
                            .write_packet(
                                PacketBuf::from_slice_with_headroom(0, &decoy, 0),
                                destination,
                            )
                            .await;
                    }
                }
                self.inner.write_packet(packet, destination).await
            }
        }
    }

    fn local_addr(&self) -> io::Result<Socksaddr> {
        self.inner.local_addr()
    }

    async fn close(&self) -> io::Result<()> {
        self.inner.close().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_client_hello_with_sni(hostname: &str) -> Vec<u8> {
        let name_bytes = hostname.as_bytes();
        // SNI extension: type(0x0000), ext_len, list_len, host_type(0x00), name_len, name
        let sni_list_len = (3 + name_bytes.len()) as u16;
        let sni_ext_len = 2 + sni_list_len;
        let exts_len = 4 + sni_ext_len;
        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let hs_body_len = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + usize::from(exts_len);
        hs.push(((hs_body_len >> 16) & 0xff) as u8);
        hs.push(((hs_body_len >> 8) & 0xff) as u8);
        hs.push((hs_body_len & 0xff) as u8);
        hs.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
        hs.extend_from_slice(&[0x11; 32]); // Random
        hs.push(0); // Session ID len 0
        hs.extend_from_slice(&2u16.to_be_bytes());
        hs.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        hs.push(1);
        hs.push(0); // Null compression
        hs.extend_from_slice(&exts_len.to_be_bytes());
        hs.extend_from_slice(&0u16.to_be_bytes()); // ext type SNI
        hs.extend_from_slice(&sni_ext_len.to_be_bytes());
        hs.extend_from_slice(&sni_list_len.to_be_bytes());
        hs.push(0x00); // host_name
        hs.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
        hs.extend_from_slice(name_bytes);

        let mut record = Vec::with_capacity(5 + hs.len());
        record.extend_from_slice(&[0x16, 0x03, 0x01]);
        record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        record.extend_from_slice(&hs);
        record
    }

    #[test]
    fn test_sni_first_label_always_cut_inside_label() {
        let hello = sample_client_hello_with_sni("api.cloudflareclient.com");
        let span = index_tls_server_name(&hello).expect("must locate SNI");
        assert_eq!(span.server_name, b"api.cloudflareclient.com");

        for _ in 0..500 {
            let cuts = sni_label_split_offsets(span.index, &span.server_name);
            assert_eq!(cuts.len(), 3);
            // First label "api" (len 3): cut must be at +1 or +2, NEVER +0 (`5807b3833`)!
            assert!(
                cuts[0] == span.index + 1 || cuts[0] == span.index + 2,
                "unexpected first label cut {} (sni.index={})",
                cuts[0],
                span.index
            );
            // Second label "cloudflareclient" starts at `span.index + 4`
            let second_start = span.index + 4;
            assert!(cuts[1] >= second_start + 1 && cuts[1] < second_start + 16);
            // Third label "com" starts at `second_start + 17`
            let third_start = second_start + 17;
            assert!(cuts[2] == third_start + 1 || cuts[2] == third_start + 2);
        }

        // Single-letter first label ("a.example.com") cuts at `0` (`sni.index`) as in Go
        let single_cuts = sni_label_split_offsets(50, b"a.example.com");
        assert_eq!(single_cuts[0], 50);

        // `split_client_hello_sni_records` produces valid TLS records that reassemble to original handshake
        let records = split_client_hello_sni_records(&hello).expect("must split into TLS records");
        assert!(records.len() >= 4);
        let mut reassembled_hs = Vec::new();
        for rec in &records {
            assert_eq!(&rec[..3], &[0x16, 0x03, 0x01]);
            let len = usize::from(u16::from_be_bytes([rec[3], rec[4]]));
            assert_eq!(rec.len(), 5 + len);
            // No single record may contain the full "api.cloudflareclient.com" string
            assert!(
                !rec[5..]
                    .windows(b"api.cloudflareclient.com".len())
                    .any(|w| w == b"api.cloudflareclient.com")
            );
            reassembled_hs.extend_from_slice(&rec[5..]);
        }
        assert_eq!(&reassembled_hs[..], &hello[5..]);
    }
}
