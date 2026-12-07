//! All 11 pure-Rust Endpoint implementations (`wireguard`, `awg`, `warp`, `masque-client`,
//! `masque-server`, `openvpn-client`, `openvpn-server`, `openconnect`, `tailscale`,
//! `tunnel-client`, `tunnel-server`) backed by `sing-tun`'s userspace TCP/UDP stack (`Go`)
//! and `VirtualWire` zero-syscall packet pipes.

use std::collections::{BTreeMap, HashMap};
use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, LazyLock, Weak};
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use amneziawg_rs::outline::{
    AwgStreamDialer, DeviceConfig, DialerOptions as AwgDialerOptions, PeerConfig, gen_ipc_string,
    parse_ip_prefixes,
};
use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::{
    STANDARD as BASE64_STD, STANDARD_NO_PAD as BASE64_STD_RAW, URL_SAFE as BASE64_URL,
    URL_SAFE_NO_PAD as BASE64_URL_RAW,
};
use connect_ip::{
    Conn as ConnectIpConn, DEFAULT_MASQUE_PATH, H2_ALPN, H3_ALPN, H3ClientConn, H3ServerConn,
    IpPrefix as MasqueIpPrefix, IpRoute as MasqueIpRoute, MasqueTemplate, dial_h2, dial_h3,
};
use ipnet::IpNet;
use parking_lot::{Mutex, RwLock};
use rand::{Rng, RngCore};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::{DigitallySignedStruct, SignatureScheme};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sing::{
    ArcPacketConn, AsyncPacketConn, AsyncStream, BoxStream, CancelToken, Dialer, PacketBuf,
    SocksHost, Socksaddr, TlsClientConnector,
};
use sing_box_common::adapter::{
    ConnectionTracker, Endpoint, Inbound, InboundContext, LastError, Lifecycle, Outbound,
    PreMatchAction, PreMatchResult, ProxyStatus, Router, RuleSet, StartStage, StatusTracker,
};
use sing_box_common::dialer::{SniRecordFragmentDialer, build_dialer};
use sing_box_common::tls::build_client_tls;
use sing_box_dns::wire::{DnsMessage, QTYPE_A, QTYPE_AAAA};
use sing_box_option::constant::{
    TYPE_AWG, TYPE_MASQUE_CLIENT, TYPE_MASQUE_SERVER, TYPE_OPENCONNECT, TYPE_OPENVPN_CLIENT,
    TYPE_OPENVPN_SERVER, TYPE_TAILSCALE, TYPE_TUNNEL_CLIENT, TYPE_TUNNEL_SERVER, TYPE_WARP,
    TYPE_WIREGUARD, WARPConfig, WARPConfigEndpoint, WARPConfigPeer,
};
use sing_box_option::protocol::{
    AwgEndpointOptions, AwgOptions, DialerOptions, MASQUEClientEndpointOptions,
    MASQUEDeviceOptions, MASQUEOutboundOptions, MASQUEOutboundTLSOptions,
    MASQUEServerEndpointOptions, OpenConnectEndpointOptions, OpenVPNClientEndpointOptions,
    OpenVPNServerEndpointOptions, ServerOptions, TailscaleEndpointOptions,
    TunnelClientEndpointOptions, TunnelServerEndpointOptions, WARPEndpointOptions,
    WireGuardEndpointOptions, WireGuardPeer,
};
use sing_box_option::tls::OutboundTLSOptions;
use sing_box_transport::TlsIoAdapter;
use sing_quic::QuicPacketSocket;
use wireguard_rs::bind::SingDialerBind;
use sing_openconnect::{
    Client as OcClient, ClientOptions as OcClientOptions, Flavor as OcFlavor,
    TokenMode as OcTokenMode, TransportMode as OcTransportMode,
};
use sing_openvpn::sing_compat::{AsyncClient as OvpnAsyncClient, AsyncServer as OvpnAsyncServer};
use sing_openvpn::{
    ClientAuthenticationOptions as OvpnClientAuth, ClientDataChannelOptions as OvpnClientData,
    ClientOptions as OvpnClientOptions, ClientPullOptions as OvpnClientPull,
    ClientTLSOptions as OvpnClientTls, ClientTimingOptions as OvpnClientTiming,
    ClientTransportOptions as OvpnClientTransport, ClientTunnelOptions as OvpnClientTunnel,
    IpPrefix as OvpnIpPrefix, Material as OvpnMaterial, PullFilter as OvpnPullFilter,
    Remote as OvpnRemote, ServerAuthenticationOptions as OvpnServerAuth,
    ServerDataChannelOptions as OvpnServerData, ServerOptions as OvpnServerOptions,
    ServerResourceOptions as OvpnServerResources, ServerTLSOptions as OvpnServerTls,
    ServerTimingOptions as OvpnServerTiming, ServerTransportOptions as OvpnServerTransport,
    ServerTunnelOptions as OvpnServerTunnel, TunnelRoute as OvpnTunnelRoute,
    new_client as new_ovpn_client, new_server as new_ovpn_server,
};
use sing_tun::sing_compat::{AsyncTunHandler, SingStackDialer, TokioHandlerBridge, tun_err_to_io};
use sing_tun::{
    FlowAction, FlowVerdict, Go as UserspaceStack, IpPrefix as TunIpPrefix, MemoryTun,
    Options as TunOptions, PacketWriter, Stack, StackOptions, Tun, VirtualWire,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::Mutex as AsyncMutex;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};

use crate::context::{ProtocolContext, bind_udp_socket, new_inbound_ctx};
use crate::outbound_core::{build_rustls_quic_client, build_rustls_quic_server};

// ============================================================================
// Shared Userspace L3 Stack Helpers (`VirtualWire` + `sing_tun::Go` + DNS)
// ============================================================================

tokio::task_local! {
    static L3_RESOLVE_DEPTH: u8;
}

fn prefixes_have_families(prefixes: &[TunIpPrefix]) -> (bool, bool) {
    let mut has_v4 = false;
    let mut has_v6 = false;
    for p in prefixes {
        match p.addr() {
            IpAddr::V4(_) => has_v4 = true,
            IpAddr::V6(_) => has_v6 = true,
        }
    }
    if !has_v4 && !has_v6 {
        has_v4 = true;
    }
    (has_v4, has_v6)
}

fn filter_ips_by_family(ips: Vec<IpAddr>, has_v4: bool, has_v6: bool) -> Vec<IpAddr> {
    let mut v4s = Vec::new();
    let mut v6s = Vec::new();
    for ip in ips {
        match ip {
            IpAddr::V4(_) if has_v4 && !v4s.contains(&ip) => v4s.push(ip),
            IpAddr::V6(_) if has_v6 && !v6s.contains(&ip) => v6s.push(ip),
            _ => {}
        }
    }
    v4s.extend(v6s);
    v4s
}

async fn query_dns_over_l3(
    stack_dialer: &dyn Dialer,
    dns_ip: IpAddr,
    domain: &str,
    qtype: u16,
    cancel: &CancelToken,
) -> io::Result<Vec<IpAddr>> {
    let dns_sa = Socksaddr::from_socket_addr(SocketAddr::new(dns_ip, 53));
    let conn = stack_dialer.listen_packet(cancel, &dns_sa).await?;
    let wire = DnsMessage::new_query(domain, qtype).encode();
    let send_res = conn
        .write_packet(
            PacketBuf::from_slice_with_headroom(conn.front_headroom(), &wire, conn.rear_headroom()),
            &dns_sa,
        )
        .await;
    if let Err(e) = send_res {
        let _ = conn.close().await;
        return Err(e);
    }
    let mut rx_buf = PacketBuf::new_packet();
    let read_res = tokio::select! {
        _ = cancel.cancelled() => Err(io::Error::new(io::ErrorKind::Interrupted, "l3 dns cancelled")),
        r = tokio::time::timeout(Duration::from_millis(2500), conn.read_packet(&mut rx_buf)) => {
            r.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "l3 dns timeout"))?
        }
    };
    let _ = conn.close().await;
    let _ = read_res?;
    let decoded = DnsMessage::decode(rx_buf.as_slice())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(decoded.answer_ips())
}

pub(crate) async fn resolve_l3_ips(
    ctx: Option<&ProtocolContext>,
    stack_dialer: &dyn Dialer,
    has_v4: bool,
    has_v6: bool,
    fallback_dns: &[IpAddr],
    cancel: &CancelToken,
    domain: &str,
) -> io::Result<Vec<IpAddr>> {
    let clean = domain.trim().trim_end_matches('.');
    if clean.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty destination domain",
        ));
    }
    if let Ok(ip) = clean.trim_matches(&['[', ']'][..]).parse::<IpAddr>() {
        return Ok(vec![ip]);
    }

    let depth = L3_RESOLVE_DEPTH.try_with(|d| *d).unwrap_or(0);
    if depth == 0 {
        if let Some(pctx) = ctx {
            let lookup_fut = L3_RESOLVE_DEPTH.scope(
                1,
                tokio::time::timeout(
                    Duration::from_secs(4),
                    pctx.dns_router
                        .lookup(cancel, clean, InboundContext::default(), None),
                ),
            );
            if let Ok(Ok(ips)) = lookup_fut.await {
                let filtered = filter_ips_by_family(ips, has_v4, has_v6);
                if !filtered.is_empty() {
                    return Ok(filtered);
                }
            }
        }
    }

    // Direct in-tunnel UDP DNS fallback (handles `dns-remote` routed over WARP itself or standalone tests).
    let mut dns_servers: Vec<IpAddr> = Vec::new();
    for &ip in fallback_dns {
        if ((ip.is_ipv4() && has_v4) || (ip.is_ipv6() && has_v6)) && !dns_servers.contains(&ip) {
            dns_servers.push(ip);
        }
    }
    if has_v4 {
        for cand in [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)] {
            let ip = IpAddr::V4(cand);
            if !dns_servers.contains(&ip) {
                dns_servers.push(ip);
            }
        }
    }
    if has_v6 {
        let v6_cf = IpAddr::V6("2606:4700:4700::1111".parse().expect("valid v6 dns"));
        if !dns_servers.contains(&v6_cf) {
            dns_servers.push(v6_cf);
        }
    }

    let mut out = Vec::new();
    for dns_ip in dns_servers {
        if has_v4 {
            if let Ok(ans) = query_dns_over_l3(stack_dialer, dns_ip, clean, QTYPE_A, cancel).await
            {
                for ip in ans {
                    if ip.is_ipv4() && !out.contains(&ip) {
                        out.push(ip);
                    }
                }
            }
        }
        if has_v6 {
            if let Ok(ans) =
                query_dns_over_l3(stack_dialer, dns_ip, clean, QTYPE_AAAA, cancel).await
            {
                for ip in ans {
                    if ip.is_ipv6() && !out.contains(&ip) {
                        out.push(ip);
                    }
                }
            }
        }
        if !out.is_empty() {
            return Ok(out);
        }
    }

    Err(io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        format!("failed to resolve domain {clean} for L3 tunnel"),
    ))
}

struct L3ResolvingPacketConn {
    inner: ArcPacketConn,
    stack_dialer: Arc<dyn Dialer>,
    ctx: Option<ProtocolContext>,
    is_v6: bool,
    fallback_dns: Vec<IpAddr>,
    cached_fqdns: RwLock<HashMap<String, IpAddr>>,
}

#[async_trait]
impl AsyncPacketConn for L3ResolvingPacketConn {
    async fn read_packet(&self, buf: &mut PacketBuf) -> io::Result<Socksaddr> {
        self.inner.read_packet(buf).await
    }

    async fn write_packet(&self, packet: PacketBuf, destination: &Socksaddr) -> io::Result<()> {
        if destination.socket_addr().is_some() {
            return self.inner.write_packet(packet, destination).await;
        }
        let SocksHost::Fqdn(ref domain) = destination.host else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty packet destination",
            ));
        };
        let key = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let cached_ip = self.cached_fqdns.read().get(&key).copied();
        if let Some(ip) = cached_ip {
            let resolved = Socksaddr::from_socket_addr(SocketAddr::new(ip, destination.port));
            return self.inner.write_packet(packet, &resolved).await;
        }
        let cancel = CancelToken::new();
        let ips = resolve_l3_ips(
            self.ctx.as_ref(),
            self.stack_dialer.as_ref(),
            !self.is_v6,
            self.is_v6,
            &self.fallback_dns,
            &cancel,
            &key,
        )
        .await?;
        let ip = *ips.first().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("no resolved IP for {key}"),
            )
        })?;
        self.cached_fqdns.write().insert(key, ip);
        let resolved = Socksaddr::from_socket_addr(SocketAddr::new(ip, destination.port));
        self.inner.write_packet(packet, &resolved).await
    }

    fn local_addr(&self) -> io::Result<Socksaddr> {
        self.inner.local_addr()
    }

    fn front_headroom(&self) -> usize {
        self.inner.front_headroom()
    }

    fn rear_headroom(&self) -> usize {
        self.inner.rear_headroom()
    }

    async fn close(&self) -> io::Result<()> {
        self.inner.close().await
    }
}

pub(crate) async fn dial_l3_stream(
    ctx: Option<&ProtocolContext>,
    stack_dialer: &Arc<dyn Dialer>,
    has_v4: bool,
    has_v6: bool,
    fallback_dns: &[IpAddr],
    cancel: &CancelToken,
    destination: &Socksaddr,
) -> io::Result<BoxStream> {
    if destination.socket_addr().is_some() {
        return stack_dialer.dial_stream(cancel, destination).await;
    }
    let SocksHost::Fqdn(ref domain) = destination.host else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty stream destination",
        ));
    };
    let ips = resolve_l3_ips(
        ctx,
        stack_dialer.as_ref(),
        has_v4,
        has_v6,
        fallback_dns,
        cancel,
        domain,
    )
    .await?;
    let mut last_err = None;
    for ip in ips {
        let sa = Socksaddr::from_socket_addr(SocketAddr::new(ip, destination.port));
        match stack_dialer.dial_stream(cancel, &sa).await {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "no reachable IP for destination",
        )
    }))
}

pub(crate) async fn listen_l3_packet(
    ctx: Option<&ProtocolContext>,
    stack_dialer: &Arc<dyn Dialer>,
    has_v4: bool,
    has_v6: bool,
    fallback_dns: &[IpAddr],
    cancel: &CancelToken,
    destination: &Socksaddr,
) -> io::Result<ArcPacketConn> {
    let mut cached = HashMap::new();
    let target_sa = if let Some(sa) = destination.socket_addr() {
        Socksaddr::from_socket_addr(sa)
    } else if let SocksHost::Fqdn(ref domain) = destination.host {
        let resolved_first = resolve_l3_ips(
            ctx,
            stack_dialer.as_ref(),
            has_v4,
            has_v6,
            fallback_dns,
            cancel,
            domain,
        )
        .await
        .ok()
        .and_then(|ips| ips.first().copied());
        if let Some(first_ip) = resolved_first {
            cached.insert(
                domain.trim().trim_end_matches('.').to_ascii_lowercase(),
                first_ip,
            );
            Socksaddr::from_socket_addr(SocketAddr::new(first_ip, destination.port))
        } else if has_v4 {
            Socksaddr::from_socket_addr(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                destination.port,
            ))
        } else {
            Socksaddr::from_socket_addr(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                destination.port,
            ))
        }
    } else if has_v4 {
        Socksaddr::from_socket_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
    } else {
        Socksaddr::from_socket_addr(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0))
    };

    let is_v6 = target_sa.is_ipv6();
    let inner = stack_dialer.listen_packet(cancel, &target_sa).await?;
    Ok(Arc::new(L3ResolvingPacketConn {
        inner,
        stack_dialer: Arc::clone(stack_dialer),
        ctx: ctx.cloned(),
        is_v6,
        fallback_dns: fallback_dns.to_vec(),
        cached_fqdns: RwLock::new(cached),
    }))
}

struct ClientUserspaceStack {
    wire: VirtualWire,
    stack: Arc<UserspaceStack>,
    dialer_arc: Arc<dyn Dialer>,
    has_v4: bool,
    has_v6: bool,
}

impl ClientUserspaceStack {
    fn open(prefixes: &[TunIpPrefix], mtu: u32) -> io::Result<Self> {
        let effective_mtu = if mtu == 0 { 1380 } else { mtu };
        let wire = VirtualWire::pair(effective_mtu);
        let tun_for_stack = Arc::clone(&wire.a) as Arc<dyn Tun>;

        let mut inet4 = Vec::new();
        let mut inet6 = Vec::new();
        let mut bind_v4: Option<Ipv4Addr> = None;
        let mut bind_v6: Option<Ipv6Addr> = None;

        for p in prefixes {
            match p.addr() {
                IpAddr::V4(v4) => {
                    if bind_v4.is_none() {
                        bind_v4 = Some(v4);
                    }
                    inet4.push(*p);
                }
                IpAddr::V6(v6) => {
                    if bind_v6.is_none() {
                        bind_v6 = Some(v6);
                    }
                    inet6.push(*p);
                }
            }
        }
        if inet4.is_empty() && inet6.is_empty() {
            let fallback = TunIpPrefix::new(IpAddr::V4(Ipv4Addr::new(10, 255, 0, 2)), 30)
                .map_err(tun_err_to_io)?;
            bind_v4 = Some(Ipv4Addr::new(10, 255, 0, 2));
            inet4.push(fallback);
        }

        let has_v4 = bind_v4.is_some();
        let has_v6 = bind_v6.is_some();
        let tun_opts = TunOptions {
            inet4_address: inet4,
            inet6_address: inet6,
            mtu: effective_mtu,
            ..TunOptions::default()
        };
        let stack =
            UserspaceStack::new(StackOptions::new(tun_for_stack, tun_opts)).map_err(tun_err_to_io)?;
        stack.start().map_err(tun_err_to_io)?;
        let dialer = SingStackDialer::new(Arc::clone(&stack), bind_v4, bind_v6);
        let dialer_arc: Arc<dyn Dialer> = Arc::new(dialer);
        Ok(Self {
            wire,
            stack,
            dialer_arc,
            has_v4,
            has_v6,
        })
    }

    async fn dial_resolved_stream(
        &self,
        ctx: Option<&ProtocolContext>,
        fallback_dns: &[IpAddr],
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        dial_l3_stream(
            ctx,
            &self.dialer_arc,
            self.has_v4,
            self.has_v6,
            fallback_dns,
            cancel,
            destination,
        )
        .await
    }

    async fn listen_resolved_packet(
        &self,
        ctx: Option<&ProtocolContext>,
        fallback_dns: &[IpAddr],
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        listen_l3_packet(
            ctx,
            &self.dialer_arc,
            self.has_v4,
            self.has_v6,
            fallback_dns,
            cancel,
            destination,
        )
        .await
    }

    fn remote_tun(&self) -> Arc<MemoryTun> {
        Arc::clone(&self.wire.b)
    }

    fn close(&self) {
        let _ = self.wire.b.close();
        let _ = self.wire.a.close();
        let _ = self.stack.close();
    }
}

impl Drop for ClientUserspaceStack {
    fn drop(&mut self) {
        self.close();
    }
}

async fn read_one_from_memory_tun(tun: &MemoryTun, cancel: &CancelToken) -> io::Result<Vec<u8>> {
    let read_fut = poll_fn(|cx| {
        tun.register_waker(cx.waker());
        match tun.read_inbound_batch(1, 0, 0) {
            Ok(mut pkts) if !pkts.is_empty() => Poll::Ready(Ok(pkts.remove(0).as_slice().to_vec())),
            Ok(_) => Poll::Pending,
            Err(e) => Poll::Ready(Err(tun_err_to_io(e))),
        }
    });
    tokio::select! {
        _ = cancel.cancelled() => Err(io::Error::new(io::ErrorKind::Interrupted, "endpoint cancelled")),
        res = read_fut => res,
    }
}

struct EndpointInboundBridge {
    ep_type: &'static str,
    tag: String,
    ctx: ProtocolContext,
}

#[async_trait]
impl AsyncTunHandler for EndpointInboundBridge {
    fn judge_flow(
        &self,
        protocol: u8,
        source: SocketAddr,
        destination: SocketAddr,
        first_packet: &[u8],
    ) -> FlowVerdict {
        let net = if protocol == 6 { "tcp" } else { "udp" };
        let mut ictx = new_inbound_ctx(
            self.ep_type,
            &self.tag,
            net,
            Socksaddr::from_socket_addr(source),
            Socksaddr::from_socket_addr(destination),
            None,
        );
        ictx.pre_match = true;
        let pm = self.ctx.router.pre_match(&ictx, first_packet);
        match pm.action {
            PreMatchAction::Reject => FlowVerdict {
                action: FlowAction::Reject,
                ..Default::default()
            },
            PreMatchAction::Drop => FlowVerdict {
                action: FlowAction::Drop,
                ..Default::default()
            },
            PreMatchAction::HijackDns => FlowVerdict {
                action: FlowAction::HijackDNS,
                ..Default::default()
            },
            _ => FlowVerdict::default(),
        }
    }

    async fn handle_tcp_connection(
        &self,
        cancel: CancelToken,
        stream: BoxStream,
        source: Socksaddr,
        destination: Socksaddr,
    ) -> io::Result<()> {
        let ictx = new_inbound_ctx(self.ep_type, &self.tag, "tcp", source, destination, None);
        self.ctx.router.route_stream(cancel, stream, ictx).await
    }

    async fn handle_udp_connection(
        &self,
        cancel: CancelToken,
        conn: ArcPacketConn,
        source: Socksaddr,
        destination: Socksaddr,
    ) -> io::Result<()> {
        let ictx = new_inbound_ctx(self.ep_type, &self.tag, "udp", source, destination, None);
        self.ctx.router.route_packet_conn(cancel, conn, ictx).await
    }

    async fn handle_dns_packet(
        &self,
        payload: Vec<u8>,
        source: Socksaddr,
        destination: Socksaddr,
        writer: Arc<dyn PacketWriter>,
    ) {
        let tok = CancelToken::new();
        let ictx = new_inbound_ctx(
            self.ep_type,
            &self.tag,
            "udp",
            source,
            destination.clone(),
            None,
        );
        if let Ok(resp) = self.ctx.router.hijack_dns_packet(&tok, &payload, &ictx).await {
            let tun_src = sing_tun::sing_compat::to_tun_socksaddr(&destination);
            let _ = writer.write_packet(&resp, &tun_src);
        }
    }
}

struct ServerUserspaceStack {
    wire: VirtualWire,
    stack: Arc<UserspaceStack>,
    dialer_arc: Arc<dyn Dialer>,
    has_v4: bool,
    has_v6: bool,
}

impl ServerUserspaceStack {
    fn open(
        ep_type: &'static str,
        tag: &str,
        prefixes: &[TunIpPrefix],
        mtu: u32,
        ctx: &ProtocolContext,
    ) -> io::Result<Self> {
        let effective_mtu = if mtu == 0 { 1380 } else { mtu };
        let wire = VirtualWire::pair(effective_mtu);
        let tun_for_stack = Arc::clone(&wire.a) as Arc<dyn Tun>;

        let mut inet4 = Vec::new();
        let mut inet6 = Vec::new();
        let mut bind_v4: Option<Ipv4Addr> = None;
        let mut bind_v6: Option<Ipv6Addr> = None;
        for p in prefixes {
            match p.addr() {
                IpAddr::V4(v4) => {
                    if bind_v4.is_none() {
                        bind_v4 = Some(v4);
                    }
                    inet4.push(*p);
                }
                IpAddr::V6(v6) => {
                    if bind_v6.is_none() {
                        bind_v6 = Some(v6);
                    }
                    inet6.push(*p);
                }
            }
        }
        if inet4.is_empty() && inet6.is_empty() {
            let fallback = TunIpPrefix::new(IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1)), 24)
                .map_err(tun_err_to_io)?;
            bind_v4 = Some(Ipv4Addr::new(10, 255, 0, 1));
            inet4.push(fallback);
        }

        let has_v4 = bind_v4.is_some();
        let has_v6 = bind_v6.is_some();
        let tun_opts = TunOptions {
            inet4_address: inet4,
            inet6_address: inet6,
            mtu: effective_mtu,
            ..TunOptions::default()
        };
        let bridge = TokioHandlerBridge::new(
            tokio::runtime::Handle::current(),
            Arc::new(EndpointInboundBridge {
                ep_type,
                tag: tag.to_string(),
                ctx: ctx.clone(),
            }),
        );
        let mut stack_opts = StackOptions::new(tun_for_stack, tun_opts);
        stack_opts.handler = Some(bridge);
        let stack = UserspaceStack::new(stack_opts).map_err(tun_err_to_io)?;
        stack.start().map_err(tun_err_to_io)?;
        let dialer = SingStackDialer::new(Arc::clone(&stack), bind_v4, bind_v6);
        let dialer_arc: Arc<dyn Dialer> = Arc::new(dialer);
        Ok(Self {
            wire,
            stack,
            dialer_arc,
            has_v4,
            has_v6,
        })
    }

    async fn dial_resolved_stream(
        &self,
        ctx: Option<&ProtocolContext>,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        dial_l3_stream(
            ctx,
            &self.dialer_arc,
            self.has_v4,
            self.has_v6,
            &[],
            cancel,
            destination,
        )
        .await
    }

    async fn listen_resolved_packet(
        &self,
        ctx: Option<&ProtocolContext>,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        listen_l3_packet(
            ctx,
            &self.dialer_arc,
            self.has_v4,
            self.has_v6,
            &[],
            cancel,
            destination,
        )
        .await
    }

    fn remote_tun(&self) -> Arc<MemoryTun> {
        Arc::clone(&self.wire.b)
    }

    fn close(&self) {
        let _ = self.wire.b.close();
        let _ = self.wire.a.close();
        let _ = self.stack.close();
    }
}

impl Drop for ServerUserspaceStack {
    fn drop(&mut self) {
        self.close();
    }
}

fn ipnet_to_tun_prefix(net: IpNet) -> Result<TunIpPrefix, String> {
    TunIpPrefix::new(net.addr(), net.prefix_len()).map_err(|e| e.to_string())
}

fn apply_awg_fields(dev: &mut DeviceConfig, awg: &AwgOptions) {
    dev.jc = awg.jc.max(0) as u32;
    dev.jmin = awg.jmin.max(0) as u32;
    dev.jmax = awg.jmax.max(0) as u32;
    dev.s1 = awg.s1.max(0) as u32;
    dev.s2 = awg.s2.max(0) as u32;
    dev.s3 = awg.s3.max(0) as u32;
    dev.s4 = awg.s4.max(0) as u32;
    dev.h1 = awg.h1.clone();
    dev.h2 = awg.h2.clone();
    dev.h3 = awg.h3.clone();
    dev.h4 = awg.h4.clone();
    dev.i1 = awg.i1.clone();
    dev.i2 = awg.i2.clone();
    dev.i3 = awg.i3.clone();
    dev.i4 = awg.i4.clone();
    dev.i5 = awg.i5.clone();
}

// ============================================================================
// WireGuard / Cloudflare WARP Shared Helpers
// ============================================================================

const DEFAULT_WARP_PUBKEY: &str = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";
const MASQUE_ENDPOINT_PUBLIC_KEY: &str = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEIaU7MToJm9NKp8YfGxR6r+/h4mcG7SxI8tsW8OR1A5tv/zCzVbCRRh2t87/kxnP6lAy0lkr7qYwu+ox+k3dr6w==";
const WARP_CONNECT_URI: &str = "https://cloudflareaccess.com";
const WARP_CONNECT_SNI: &str = "consumer-masque.cloudflareclient.com";

/// Built-in MASQUE TLS server-name noise presets (`hiddify/warpscan/noise.go` `a8a38a0c9` parity).
/// `tgju.org` is tried before `www.speedtest.net` when `search_noise` is enabled.
pub const MASQUE_NOISE_PRESETS: &[(&str, &str)] = &[
    ("tgju", "tgju.org"),
    ("speedtest", "www.speedtest.net"),
];

/// Returns the ordered list of TLS server names a MASQUE auto probe tries: configured `base_sni`,
/// plus built-in noise presets when `search_noise` is enabled (`198461b34` parity).
pub fn masque_probe_server_names(base_sni: &str, search_noise: bool, presets: &[String]) -> Vec<String> {
    let primary = if base_sni.trim().is_empty() {
        WARP_CONNECT_SNI.to_string()
    } else {
        base_sni.trim().to_string()
    };
    let mut out = vec![primary.clone()];
    if !search_noise {
        return out;
    }
    let names: Vec<&str> = if presets.is_empty() {
        MASQUE_NOISE_PRESETS.iter().map(|(n, _)| *n).collect()
    } else {
        presets.iter().map(String::as_str).collect()
    };
    for name in names {
        if let Some((_, sni)) = MASQUE_NOISE_PRESETS
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
        {
            if !out.iter().any(|existing| existing.eq_ignore_ascii_case(sni)) {
                out.push((*sni).to_string());
            }
        }
    }
    out
}
const WARP_API_HOST: &str = "api.cloudflareclient.com";
const WARP_REG_API_VERSION: &str = "v0i1909051800";
const WARP_API_VERSION: &str = "v0a4471";
const WARP_DEFAULT_H2_V4: &str = "162.159.198.2";
const WARP_DEFAULT_H2_V6: &str = "2606:4700:103::2";

const WARP_WG_V4_PREFIXES: &[[u8; 3]] = &[
    [162, 159, 192],
    [162, 159, 193],
    [162, 159, 195],
    [188, 114, 96],
    [188, 114, 97],
    [188, 114, 98],
    [188, 114, 99],
];

const WARP_WG_PORTS: &[u16] = &[2408, 500, 1701, 4500];

static IN_MEMORY_WARP_STORE: LazyLock<Mutex<HashMap<String, Vec<u8>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn random_warp_wg_ip(ipv6: bool) -> IpAddr {
    let mut rng = rand::thread_rng();
    if ipv6 {
        let base: u128 = if rng.gen_bool(0.5) {
            0x2606_4700_00d0_0000_0000_0000_0000_0000
        } else {
            0x2606_4700_00d1_0000_0000_0000_0000_0000
        };
        let low: u64 = rng.r#gen();
        IpAddr::V6(Ipv6Addr::from(base | u128::from(low)))
    } else {
        let p = WARP_WG_V4_PREFIXES[rng.gen_range(0..WARP_WG_V4_PREFIXES.len())];
        let host: u8 = rng.gen_range(1..=254);
        IpAddr::V4(Ipv4Addr::new(p[0], p[1], p[2], host))
    }
}

fn split_host_and_optional_port(raw: &str) -> (String, Option<u16>) {
    let s = raw.trim();
    if s.is_empty() {
        return (String::new(), None);
    }
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return (sa.ip().to_string(), if sa.port() == 0 { None } else { Some(sa.port()) });
    }
    if let Some(rest) = s.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let host = rest[..end].to_string();
            let port = rest[end + 1..]
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .filter(|&p| p > 0);
            return (host, port);
        }
    }
    if s.matches(':').count() == 1 {
        if let Some((h, p_str)) = s.rsplit_once(':') {
            if let Ok(port) = p_str.parse::<u16>() {
                return (h.to_string(), if port == 0 { None } else { Some(port) });
            }
        }
    }
    (s.trim_matches(&['[', ']'][..]).to_string(), None)
}

async fn resolve_peer_endpoint_addr(
    ctx: &ProtocolContext,
    raw_address: &str,
    configured_port: u16,
    default_port: u16,
    cancel: &CancelToken,
) -> io::Result<SocketAddr> {
    let (host, inline_port) = split_host_and_optional_port(raw_address);
    let port = if configured_port != 0 {
        configured_port
    } else {
        inline_port.unwrap_or(default_port)
    };
    let lower = host.to_ascii_lowercase();
    if lower.is_empty() {
        return Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
    }
    if matches!(lower.as_str(), "auto" | "auto4" | "random") {
        let p = if configured_port != 0 {
            configured_port
        } else {
            WARP_WG_PORTS[rand::thread_rng().gen_range(0..WARP_WG_PORTS.len())]
        };
        return Ok(SocketAddr::new(random_warp_wg_ip(false), p));
    }
    if lower == "auto6" {
        let p = if configured_port != 0 {
            configured_port
        } else {
            WARP_WG_PORTS[rand::thread_rng().gen_range(0..WARP_WG_PORTS.len())]
        };
        return Ok(SocketAddr::new(random_warp_wg_ip(true), p));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }

    let lookup_res = tokio::time::timeout(
        Duration::from_secs(4),
        ctx.dns_router
            .lookup(cancel, &host, InboundContext::default(), None),
    )
    .await;
    if let Ok(Ok(ips)) = lookup_res {
        if let Some(&ip) = ips.iter().find(|ip| ip.is_ipv4()).or_else(|| ips.first()) {
            return Ok(SocketAddr::new(ip, port));
        }
    }

    if let Ok(Ok(mut std_iter)) =
        tokio::time::timeout(Duration::from_secs(3), tokio::net::lookup_host((host.as_str(), port)))
            .await
    {
        if let Some(sa) = std_iter.next() {
            return Ok(sa);
        }
    }

    if lower.ends_with("cloudflareclient.com") {
        return Ok(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(162, 159, 192, 1)),
            port,
        ));
    }

    Err(io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        format!("wireguard peer host unresolvable: {host}"),
    ))
}

fn format_socket_addr_endpoint(sa: SocketAddr) -> String {
    match sa {
        SocketAddr::V4(v4) => v4.to_string(),
        SocketAddr::V6(v6) => format!("[{}]:{}", v6.ip(), v6.port()),
    }
}

fn validate_wg_key_b64(label: &str, key_b64: &str) -> Result<(), String> {
    let raw = decode_flex_base64(key_b64).map_err(|e| format!("{label}: {e}"))?;
    if raw.len() != 32 {
        return Err(format!("{label}: expected 32-byte key, got {}", raw.len()));
    }
    Ok(())
}

// ============================================================================
// 1. WireGuardEndpoint & 2. AwgEndpoint (`amneziawg-rs` + `SingDialerBind`)
// ============================================================================

struct ActiveWgState {
    dialer: Arc<AwgStreamDialer>,
    dialer_dyn: Arc<dyn Dialer>,
}

pub struct WireGuardEndpoint {
    ep_type: &'static str,
    tag: String,
    networks: Vec<String>,
    deps: Vec<String>,
    ctx: ProtocolContext,
    dialer_opts: DialerOptions,
    raw_peers: Vec<WireGuardPeer>,
    dev_template: DeviceConfig,
    prefixes: Vec<TunIpPrefix>,
    has_v4: bool,
    has_v6: bool,
    fallback_dns: Vec<IpAddr>,
    preferred_nets: Vec<IpNet>,
    on_demand: bool,
    keep_idle: AtomicBool,
    active: RwLock<Option<ActiveWgState>>,
    init_lock: AsyncMutex<()>,
    tracker: StatusTracker,
    last_err: LastError,
}

impl WireGuardEndpoint {
    pub fn from_options(
        tag: String,
        opts: &WireGuardEndpointOptions,
        ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        if opts.private_key.is_empty() {
            return Err("wireguard endpoint: missing private_key".into());
        }
        validate_wg_key_b64("wireguard private_key", &opts.private_key)?;
        for p in &opts.peers {
            if !p.public_key.is_empty() {
                validate_wg_key_b64("wireguard peer public_key", &p.public_key)?;
            }
        }
        if let Some(ref awg) = opts.awg {
            if opts.peers.iter().any(|p| !p.reserved.is_empty()) {
                let _ = awg.reserved_message_types()?;
            }
        }
        let deps = if opts.dialer.detour.is_empty() {
            Vec::new()
        } else {
            vec![opts.dialer.detour.clone()]
        };
        let addr_strs: Vec<String> = if opts.address.is_empty() {
            vec!["10.7.0.2/32".into()]
        } else {
            opts.address.iter().map(ToString::to_string).collect()
        };
        let mut preferred_nets = Vec::new();
        for p in &opts.peers {
            for net in p.allowed_ips.iter() {
                if net.prefix_len() > 0 {
                    preferred_nets.push(*net);
                }
            }
        }
        let mut dev_template = DeviceConfig {
            private_key: opts.private_key.clone(),
            address: addr_strs.clone(),
            mtu: if opts.mtu == 0 { 1408 } else { opts.mtu as usize },
            ..Default::default()
        };
        if let Some(ref awg) = opts.awg {
            apply_awg_fields(&mut dev_template, awg);
        }
        let prefixes = parse_ip_prefixes(&addr_strs).map_err(|e| e.to_string())?;
        let (has_v4, has_v6) = prefixes_have_families(&prefixes);
        Ok(Arc::new(Self {
            ep_type: TYPE_WIREGUARD,
            tag,
            networks: vec!["tcp".into(), "udp".into()],
            deps,
            ctx: ctx.clone(),
            dialer_opts: opts.dialer.clone(),
            raw_peers: opts.peers.clone(),
            dev_template,
            prefixes,
            has_v4,
            has_v6,
            fallback_dns: opts.fallback_address.to_vec(),
            preferred_nets,
            on_demand: opts.on_demand,
            keep_idle: AtomicBool::new(false),
            active: RwLock::new(None),
            init_lock: AsyncMutex::new(()),
            tracker: StatusTracker::new(),
            last_err: LastError::new(),
        }))
    }

    pub fn from_awg_options(
        tag: String,
        opts: &AwgEndpointOptions,
        ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        if opts.private_key.is_empty() {
            return Err("awg endpoint: missing private_key".into());
        }
        validate_wg_key_b64("awg private_key", &opts.private_key)?;
        for p in &opts.peers {
            if !p.public_key.is_empty() {
                validate_wg_key_b64("awg peer public_key", &p.public_key)?;
            }
        }
        if opts.peers.iter().any(|p| !p.reserved.is_empty()) {
            let _ = opts.awg.reserved_message_types()?;
        }
        let deps = if opts.dialer.detour.is_empty() {
            Vec::new()
        } else {
            vec![opts.dialer.detour.clone()]
        };
        let addr_strs: Vec<String> = if opts.address.is_empty() {
            vec!["10.7.0.2/32".into()]
        } else {
            opts.address.iter().map(ToString::to_string).collect()
        };
        let mut preferred_nets = Vec::new();
        for p in &opts.peers {
            for net in p.allowed_ips.iter() {
                if net.prefix_len() > 0 {
                    preferred_nets.push(*net);
                }
            }
        }
        let mut dev_template = DeviceConfig {
            private_key: opts.private_key.clone(),
            address: addr_strs.clone(),
            mtu: if opts.mtu == 0 { 1408 } else { opts.mtu as usize },
            ..Default::default()
        };
        apply_awg_fields(&mut dev_template, &opts.awg);
        let prefixes = parse_ip_prefixes(&addr_strs).map_err(|e| e.to_string())?;
        let (has_v4, has_v6) = prefixes_have_families(&prefixes);
        Ok(Arc::new(Self {
            ep_type: TYPE_AWG,
            tag,
            networks: vec!["tcp".into(), "udp".into()],
            deps,
            ctx: ctx.clone(),
            dialer_opts: opts.dialer.clone(),
            raw_peers: opts.peers.clone(),
            dev_template,
            prefixes,
            has_v4,
            has_v6,
            fallback_dns: opts.fallback_address.to_vec(),
            preferred_nets,
            on_demand: false,
            keep_idle: AtomicBool::new(false),
            active: RwLock::new(None),
            init_lock: AsyncMutex::new(()),
            tracker: StatusTracker::new(),
            last_err: LastError::new(),
        }))
    }

    async fn ensure_dialer(&self, cancel: &CancelToken) -> io::Result<Arc<dyn Dialer>> {
        if let Some(ref s) = *self.active.read() {
            return Ok(Arc::clone(&s.dialer_dyn));
        }
        let _g = self.init_lock.lock().await;
        if let Some(ref s) = *self.active.read() {
            return Ok(Arc::clone(&s.dialer_dyn));
        }

        let log = self
            .ctx
            .logger
            .with_tag(format!("endpoint/{}[{}]", self.ep_type, self.tag));

        let outer_dialer = build_dialer(
            &self.dialer_opts,
            Some(Arc::clone(&self.ctx.outbound_manager)),
            Some(self.ctx.dns_manager()),
        )
        .map_err(|e| {
            self.last_err.set(Some(e.clone()));
            io::Error::new(io::ErrorKind::InvalidInput, e)
        })?;

        let mut peer_cfgs = Vec::with_capacity(self.raw_peers.len());
        let mut first_peer_sa: Option<SocketAddr> = None;
        for p in &self.raw_peers {
            let sa = resolve_peer_endpoint_addr(&self.ctx, &p.address, p.port, 51820, cancel)
                .await
                .inspect_err(|e| {
                    log.warn(format!("resolve peer {:?}: {e}", p.address));
                    self.last_err.set(Some(e.to_string()));
                })?;
            if first_peer_sa.is_none() {
                first_peer_sa = Some(sa);
            }
            let psk = if !p.pre_shared_key.is_empty() {
                p.pre_shared_key.clone()
            } else {
                p.preshared_key.clone()
            };
            let allowed = if p.allowed_ips.is_empty() {
                vec!["0.0.0.0/0".into(), "::/0".into()]
            } else {
                p.allowed_ips.iter().map(ToString::to_string).collect()
            };
            peer_cfgs.push(PeerConfig {
                public_key: p.public_key.clone(),
                preshared_key: psk,
                endpoint: format_socket_addr_endpoint(sa),
                allowed_ips: allowed,
                persistent_keepalive_interval: if p.persistent_keepalive_interval == 0 {
                    25
                } else {
                    p.persistent_keepalive_interval
                },
            });
        }

        let mut dev_cfg = self.dev_template.clone();
        dev_cfg.peers = peer_cfgs;
        let ipc = gen_ipc_string(&dev_cfg).map_err(|e| {
            self.last_err.set(Some(e.clone()));
            io::Error::new(io::ErrorKind::InvalidInput, e)
        })?;

        let hint = first_peer_sa
            .map(Socksaddr::from_socket_addr)
            .unwrap_or_else(|| {
                Socksaddr::from_socket_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
            });
        let bind = Arc::new(SingDialerBind::new(outer_dialer, hint));
        let awg_opts = AwgDialerOptions {
            ipc,
            prefixes: self.prefixes.clone(),
            mtu: dev_cfg.mtu as u32,
            dns: self.fallback_dns.clone(),
        };

        match AwgStreamDialer::with_bind(awg_opts, bind).await {
            Ok(d) => {
                log.info(format!(
                    "started userspace {} tunnel (peer={:?}, detour={:?})",
                    self.ep_type, first_peer_sa, self.dialer_opts.detour
                ));
                let arc = Arc::new(d);
                let dyn_d: Arc<dyn Dialer> = Arc::clone(&arc) as Arc<dyn Dialer>;
                *self.active.write() = Some(ActiveWgState {
                    dialer: arc,
                    dialer_dyn: Arc::clone(&dyn_d),
                });
                self.last_err.set(None);
                Ok(dyn_d)
            }
            Err(e) => {
                log.error(format!("failed to start {} tunnel: {e}", self.ep_type));
                self.last_err.set(Some(e.to_string()));
                Err(e)
            }
        }
    }
}

#[async_trait]
impl Dialer for WireGuardEndpoint {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        let d = self.ensure_dialer(cancel).await?;
        dial_l3_stream(
            Some(&self.ctx),
            &d,
            self.has_v4,
            self.has_v6,
            &self.fallback_dns,
            cancel,
            destination,
        )
        .await
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        let d = self.ensure_dialer(cancel).await?;
        listen_l3_packet(
            Some(&self.ctx),
            &d,
            self.has_v4,
            self.has_v6,
            &self.fallback_dns,
            cancel,
            destination,
        )
        .await
    }
}

#[async_trait]
impl Lifecycle for WireGuardEndpoint {
    async fn start_stage(&self, stage: StartStage, cancel: &CancelToken) -> io::Result<()> {
        if stage == StartStage::PostStart
            && (!self.on_demand || self.keep_idle.load(Ordering::Acquire))
        {
            let _ = self.ensure_dialer(cancel).await?;
        }
        Ok(())
    }

    async fn close(&self) -> io::Result<()> {
        let taken = self.active.write().take();
        if let Some(s) = taken {
            s.dialer.close().await?;
        }
        Ok(())
    }
}

#[async_trait]
impl Outbound for WireGuardEndpoint {
    fn outbound_type(&self) -> &str {
        self.ep_type
    }
    fn tag(&self) -> &str {
        &self.tag
    }
    fn networks(&self) -> &[String] {
        &self.networks
    }
    fn dependencies(&self) -> &[String] {
        &self.deps
    }
    fn status(&self) -> ProxyStatus {
        self.tracker.status(self.active.read().is_some())
    }
    fn status_error(&self) -> Option<String> {
        self.last_err.get()
    }
    fn preferred_address(&self, addr: IpAddr) -> bool {
        self.preferred_nets.iter().any(|n| n.contains(&addr))
    }
}

#[async_trait]
impl Endpoint for WireGuardEndpoint {
    fn on_demand(&self) -> bool {
        self.on_demand
    }
    fn set_keep_idle_connections(&self, keep: bool) {
        self.keep_idle.store(keep, Ordering::Release);
    }
}

pub type AwgEndpoint = WireGuardEndpoint;

// ============================================================================
// Cloudflare WARP Registration, MASQUE mTLS Pinning & Device Store
// ============================================================================

fn decode_flex_base64(value: &str) -> Result<Vec<u8>, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err("empty base64 string".into());
    }
    let no_pad = trimmed.trim_end_matches('=');
    if no_pad.contains('-') || no_pad.contains('_') {
        BASE64_URL_RAW
            .decode(no_pad)
            .or_else(|_| BASE64_URL.decode(trimmed))
            .map_err(|e| format!("invalid base64url: {e}"))
    } else {
        BASE64_STD_RAW
            .decode(no_pad)
            .or_else(|_| BASE64_STD.decode(trimmed))
            .map_err(|e| format!("invalid base64: {e}"))
    }
}

fn decode_spki_der(pem_or_b64: &str) -> Result<Vec<u8>, String> {
    let trimmed = pem_or_b64.trim();
    if trimmed.starts_with("-----BEGIN") {
        let body: String = trimmed
            .lines()
            .filter(|l| !l.trim_start().starts_with("-----"))
            .map(str::trim)
            .collect();
        decode_flex_base64(&body)
    } else {
        decode_flex_base64(trimmed)
    }
}

type DerTlv<'a> = (u8, &'a [u8], &'a [u8], &'a [u8]);

fn read_der_tlv(input: &[u8]) -> Option<DerTlv<'_>> {
    if input.len() < 2 {
        return None;
    }
    let tag = input[0];
    let first_len = input[1];
    let (hdr_len, body_len) = if (first_len & 0x80) == 0 {
        (2usize, usize::from(first_len))
    } else {
        let count = usize::from(first_len & 0x7f);
        if count == 0 || count > 4 || input.len() < 2 + count {
            return None;
        }
        let mut len = 0usize;
        for &b in &input[2..2 + count] {
            len = (len << 8) | usize::from(b);
        }
        (2 + count, len)
    };
    let total = hdr_len.checked_add(body_len)?;
    if input.len() < total {
        return None;
    }
    Some((
        tag,
        &input[..total],
        &input[hdr_len..total],
        &input[total..],
    ))
}

/// Extracts `RawSubjectPublicKeyInfo` (full DER TLV) from an X.509 certificate.
pub(crate) fn extract_x509_spki_der(cert_der: &[u8]) -> Result<&[u8], rustls::Error> {
    let invalid = || rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding);
    let (outer_tag, _, cert_body, _) = read_der_tlv(cert_der).ok_or_else(invalid)?;
    if outer_tag != 0x30 {
        return Err(invalid());
    }
    let (tbs_tag, _, mut tbs, _) = read_der_tlv(cert_body).ok_or_else(invalid)?;
    if tbs_tag != 0x30 {
        return Err(invalid());
    }
    // Optional `[0] EXPLICIT Version`
    if tbs.first().copied() == Some(0xa0) {
        let (_, _, _, rest) = read_der_tlv(tbs).ok_or_else(invalid)?;
        tbs = rest;
    }
    // Skip `serialNumber`, `signature`, `issuer`, `validity`, `subject` (5 fields)
    for _ in 0..5 {
        let (_, _, _, rest) = read_der_tlv(tbs).ok_or_else(invalid)?;
        tbs = rest;
    }
    let (spki_tag, spki_tlv, _, _) = read_der_tlv(tbs).ok_or_else(invalid)?;
    if spki_tag != 0x30 {
        return Err(invalid());
    }
    Ok(spki_tlv)
}

/// Converts a Go `x509.MarshalECPrivateKey` SEC1 P-256 DER key into canonical PKCS#8 v1 DER
/// accepted by `ring` / `rcgen`, or loads an already-PKCS#8 DER key directly.
pub(crate) fn load_or_convert_p256_keypair(b64_key: &str) -> Result<rcgen::KeyPair, String> {
    let raw_der = decode_flex_base64(b64_key).map_err(|e| format!("MASQUE private_key: {e}"))?;
    let pkcs8_try = PrivatePkcs8KeyDer::from(raw_der.as_slice());
    if let Ok(kp) = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(
        &pkcs8_try,
        &rcgen::PKCS_ECDSA_P256_SHA256,
    ) {
        return Ok(kp);
    }

    // Parse SEC1 `ECPrivateKey ::= SEQUENCE { version INTEGER(1), privateKey OCTET STRING(32), [0] OID?, [1] BIT STRING(66) }`
    let (seq_tag, _, mut body, _) =
        read_der_tlv(&raw_der).ok_or_else(|| "MASQUE private_key is not valid DER".to_string())?;
    if seq_tag != 0x30 {
        return Err("MASQUE private_key is not an ECDSA key".into());
    }
    let (ver_tag, _, ver_val, rest) =
        read_der_tlv(body).ok_or_else(|| "MASQUE SEC1 missing version".to_string())?;
    if ver_tag != 0x02 || ver_val != [1u8] {
        return Err("MASQUE private_key is not SEC1 v1".into());
    }
    body = rest;
    let (priv_tag, _, scalar, mut rest) =
        read_der_tlv(body).ok_or_else(|| "MASQUE SEC1 missing scalar".to_string())?;
    if priv_tag != 0x04 || scalar.len() != 32 {
        return Err("MASQUE private_key must be a P-256 32-byte key".into());
    }
    if rest.first().copied() == Some(0xa0) {
        let (_, _, _, after_oid) =
            read_der_tlv(rest).ok_or_else(|| "MASQUE SEC1 invalid curve OID".to_string())?;
        rest = after_oid;
    }
    let (pub_ctx_tag, pub_ctx_tlv, _, _) =
        read_der_tlv(rest).ok_or_else(|| "MASQUE SEC1 missing public key point".to_string())?;
    if pub_ctx_tag != 0xa1 {
        return Err("MASQUE SEC1 missing [1] publicKey".into());
    }

    // Build inner SEC1 without `[0] namedCurve` (`ring` requirement for PKCS#8 v1):
    // SEQUENCE { INTEGER 1, OCTET STRING(32), [1] BIT STRING }
    let mut inner_sec1 = Vec::with_capacity(7 + 32 + pub_ctx_tlv.len());
    inner_sec1.extend_from_slice(&[0x02, 0x01, 0x01, 0x04, 0x20]);
    inner_sec1.extend_from_slice(scalar);
    inner_sec1.extend_from_slice(pub_ctx_tlv);

    let mut sec1_seq = Vec::with_capacity(2 + inner_sec1.len());
    sec1_seq.push(0x30);
    if inner_sec1.len() < 128 {
        sec1_seq.push(inner_sec1.len() as u8);
    } else {
        sec1_seq.push(0x81);
        sec1_seq.push(inner_sec1.len() as u8);
    }
    sec1_seq.extend_from_slice(&inner_sec1);

    // Outer PKCS#8 v1 PrivateKeyInfo with id-ecPublicKey + prime256v1 AlgorithmIdentifier:
    const PKCS8_P256_ALG_ID: &[u8] = &[
        0x02, 0x01, 0x00, // version = 0
        0x30, 0x13, // AlgorithmIdentifier SEQUENCE
        0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, // id-ecPublicKey
        0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, // prime256v1
    ];
    let mut pkcs8_body = Vec::with_capacity(PKCS8_P256_ALG_ID.len() + 3 + sec1_seq.len());
    pkcs8_body.extend_from_slice(PKCS8_P256_ALG_ID);
    pkcs8_body.push(0x04); // OCTET STRING
    if sec1_seq.len() < 128 {
        pkcs8_body.push(sec1_seq.len() as u8);
    } else {
        pkcs8_body.push(0x81);
        pkcs8_body.push(sec1_seq.len() as u8);
    }
    pkcs8_body.extend_from_slice(&sec1_seq);

    let mut pkcs8_der = Vec::with_capacity(3 + pkcs8_body.len());
    pkcs8_der.push(0x30);
    if pkcs8_body.len() < 128 {
        pkcs8_der.push(pkcs8_body.len() as u8);
    } else {
        pkcs8_der.push(0x81);
        pkcs8_der.push(pkcs8_body.len() as u8);
    }
    pkcs8_der.extend_from_slice(&pkcs8_body);

    let pkcs8_ref = PrivatePkcs8KeyDer::from(pkcs8_der.as_slice());
    rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&pkcs8_ref, &rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|e| format!("MASQUE P-256 key conversion failed: {e}"))
}

#[derive(Debug)]
struct MasqueSpkiPinVerifier {
    insecure: bool,
    expected_spki_der: Vec<u8>,
    sha256_pins: Vec<[u8; 32]>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for MasqueSpkiPinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if self.insecure {
            return Ok(ServerCertVerified::assertion());
        }
        let spki = extract_x509_spki_der(end_entity.as_ref())?;
        if !self.sha256_pins.is_empty() {
            let actual: [u8; 32] = Sha256::digest(spki).into();
            if self.sha256_pins.contains(&actual) {
                return Ok(ServerCertVerified::assertion());
            }
            return Err(rustls::Error::General(
                "MASQUE peer SPKI matches none of certificate_public_key_sha256".into(),
            ));
        }
        if spki == self.expected_spki_der.as_slice() {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "MASQUE peer certificate SPKI does not match pinned WARP public key".into(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn parse_sha256_hex_or_b64_pin(s: &str) -> Result<[u8; 32], String> {
    let cleaned: String = s.trim().chars().filter(|&c| c != ':').collect();
    if let Ok(raw) = hex::decode(&cleaned) {
        if raw.len() == 32 {
            let mut out = [0u8; 32];
            out.copy_from_slice(&raw);
            return Ok(out);
        }
    }
    if let Ok(raw) = decode_flex_base64(s) {
        if raw.len() == 32 {
            let mut out = [0u8; 32];
            out.copy_from_slice(&raw);
            return Ok(out);
        }
    }
    Err(format!("invalid certificate_public_key_sha256 pin: {s:?}"))
}

fn build_warp_masque_tls_configs(
    tls_opts: &MASQUEOutboundTLSOptions,
    key_pair: &rcgen::KeyPair,
    endpoint_pub_key: &str,
) -> Result<(Arc<rustls::ClientConfig>, rustls::ClientConfig), String> {
    let expected_spki_der = if endpoint_pub_key.trim().is_empty() {
        decode_spki_der(MASQUE_ENDPOINT_PUBLIC_KEY)?
    } else {
        decode_spki_der(endpoint_pub_key)?
    };
    let mut sha256_pins = Vec::with_capacity(tls_opts.certificate_public_key_sha256.len());
    for pin in tls_opts.certificate_public_key_sha256.iter() {
        sha256_pins.push(parse_sha256_hex_or_b64_pin(pin)?);
    }

    let cert_params = rcgen::CertificateParams::default();
    let client_cert = cert_params
        .self_signed(key_pair)
        .map_err(|e| format!("generate MASQUE client certificate: {e}"))?;
    let cert_der = client_cert.der().clone();
    let key_der_bytes = key_pair.serialize_der();

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(MasqueSpkiPinVerifier {
        insecure: tls_opts.insecure,
        expected_spki_der,
        sha256_pins,
        provider: Arc::clone(&provider),
    });

    let build_one = |alpn: &[u8]| -> Result<rustls::ClientConfig, String> {
        let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|e| e.to_string())?
            .dangerous()
            .with_custom_certificate_verifier(Arc::clone(&verifier) as Arc<dyn ServerCertVerifier>)
            .with_client_auth_cert(
                vec![cert_der.clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der_bytes.clone())),
            )
            .map_err(|e| format!("configure MASQUE client auth: {e}"))?;
        cfg.alpn_protocols = vec![alpn.to_vec()];
        Ok(cfg)
    };

    let h2_cfg = Arc::new(build_one(H2_ALPN)?);
    let mut h3_cfg = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(
            vec![cert_der],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der_bytes)),
        )
        .map_err(|e| format!("configure MASQUE QUIC client auth: {e}"))?;
    h3_cfg.alpn_protocols = vec![H3_ALPN.to_vec()];
    h3_cfg.enable_early_data = true;
    Ok((h2_cfg, h3_cfg))
}

struct TokioRustlsBoxStream(tokio_rustls::client::TlsStream<BoxStream>);

impl AsyncRead for TokioRustlsBoxStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for TokioRustlsBoxStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl AsyncStream for TokioRustlsBoxStream {}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct StoredWarpWgProfile {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub license: String,
    pub config: WARPConfig,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct StoredWarpMasqueProfile {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub access_token: String,
    #[serde(default)]
    pub license: String,
    pub private_key: String,
    #[serde(default)]
    pub endpoint_pub_key: String,
    #[serde(default)]
    pub endpoint_v4: String,
    #[serde(default)]
    pub endpoint_v6: String,
    #[serde(default)]
    pub endpoint_h2_v4: String,
    #[serde(default)]
    pub endpoint_h2_v6: String,
    #[serde(default)]
    pub ipv4: String,
    #[serde(default)]
    pub ipv6: String,
    #[serde(default)]
    pub endpoint_port: u16,
}

impl StoredWarpMasqueProfile {
    fn from_device_options(dev: &MASQUEDeviceOptions) -> Result<Self, String> {
        let kp = load_or_convert_p256_keypair(&dev.private_key)?;
        let priv_b64 = BASE64_STD.encode(kp.serialize_der());
        let ep_pub = if dev.endpoint_public_key.trim().is_empty() {
            MASQUE_ENDPOINT_PUBLIC_KEY.to_string()
        } else {
            let _ = decode_spki_der(&dev.endpoint_public_key)?;
            dev.endpoint_public_key.trim().to_string()
        };
        let (ep_v4, p1) = split_host_and_optional_port(&dev.endpoint_v4);
        let (ep_v6, p2) = split_host_and_optional_port(&dev.endpoint_v6);
        let (mut h2_v4, p3) = split_host_and_optional_port(&dev.endpoint_h2_v4);
        let (mut h2_v6, p4) = split_host_and_optional_port(&dev.endpoint_h2_v6);
        if h2_v4.is_empty() && h2_v6.is_empty() {
            h2_v4 = WARP_DEFAULT_H2_V4.to_string();
            h2_v6 = WARP_DEFAULT_H2_V6.to_string();
        }
        if ep_v4.is_empty() && ep_v6.is_empty() && h2_v4.is_empty() && h2_v6.is_empty() {
            return Err("MASQUE device has no endpoint".into());
        }
        let (ipv4, _) = split_host_and_optional_port(dev.ipv4.split('/').next().unwrap_or(""));
        let (ipv6, _) = split_host_and_optional_port(dev.ipv6.split('/').next().unwrap_or(""));
        if ipv4.is_empty() && ipv6.is_empty() {
            return Err("MASQUE device has no tunnel IP address".into());
        }
        if !ipv4.is_empty() {
            ipv4.parse::<Ipv4Addr>()
                .map_err(|e| format!("invalid MASQUE device ipv4: {e}"))?;
        }
        if !ipv6.is_empty() {
            ipv6.parse::<Ipv6Addr>()
                .map_err(|e| format!("invalid MASQUE device ipv6: {e}"))?;
        }
        let port = p1.or(p2).or(p3).or(p4).unwrap_or(443);
        Ok(Self {
            id: dev.id.clone(),
            access_token: String::new(),
            license: dev.license.clone(),
            private_key: priv_b64,
            endpoint_pub_key: ep_pub,
            endpoint_v4: if ep_v4.is_empty() {
                "162.159.198.1".into()
            } else {
                ep_v4
            },
            endpoint_v6: if ep_v6.is_empty() {
                "2606:4700:103::1".into()
            } else {
                ep_v6
            },
            endpoint_h2_v4: h2_v4,
            endpoint_h2_v6: h2_v6,
            ipv4,
            ipv6,
            endpoint_port: port,
        })
    }

    fn tun_prefixes(&self) -> Result<Vec<TunIpPrefix>, String> {
        let mut out = Vec::new();
        if !self.ipv4.trim().is_empty() {
            let ip: Ipv4Addr = self
                .ipv4
                .trim()
                .split('/')
                .next()
                .unwrap_or("")
                .parse()
                .map_err(|e| format!("invalid WARP MASQUE IPv4 {:?}: {e}", self.ipv4))?;
            out.push(TunIpPrefix::new(IpAddr::V4(ip), 32).map_err(|e| e.to_string())?);
        }
        if !self.ipv6.trim().is_empty() {
            let ip: Ipv6Addr = self
                .ipv6
                .trim()
                .split('/')
                .next()
                .unwrap_or("")
                .parse()
                .map_err(|e| format!("invalid WARP MASQUE IPv6 {:?}: {e}", self.ipv6))?;
            out.push(TunIpPrefix::new(IpAddr::V6(ip), 128).map_err(|e| e.to_string())?);
        }
        if out.is_empty() {
            return Err("WARP MASQUE profile has no tunnel address".into());
        }
        Ok(out)
    }

    fn port(&self) -> u16 {
        if self.endpoint_port == 0 {
            443
        } else {
            self.endpoint_port
        }
    }
}

#[derive(Default, Deserialize)]
struct CfApiAccount {
    #[serde(default)]
    license: String,
}

#[derive(Default, Deserialize)]
struct CfApiDeviceResponse {
    #[serde(default)]
    id: String,
    #[serde(default)]
    token: String,
    #[serde(default)]
    account: CfApiAccount,
    #[serde(default)]
    config: WARPConfig,
}

fn unwrap_cf_json_envelope(raw: &[u8]) -> Result<serde_json::Value, io::Error> {
    let val: serde_json::Value = serde_json::from_slice(raw)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("WARP JSON: {e}")))?;
    if let Some(res) = val.get("result") {
        if res.is_object() {
            return Ok(res.clone());
        }
    }
    Ok(val)
}

async fn cf_api_request_via_dialer(
    dialer: &Arc<dyn Dialer>,
    api_override: Option<SocketAddr>,
    method: http::Method,
    path: &str,
    bearer_token: Option<&str>,
    json_body: Option<Vec<u8>>,
    cancel: &CancelToken,
) -> io::Result<(u16, Vec<u8>)> {
    let tls_opts = OutboundTLSOptions {
        enabled: true,
        server_name: WARP_API_HOST.into(),
        insecure: cfg!(test) && api_override.is_some(),
        alpn: vec!["http/1.1".into()].into(),
        ..Default::default()
    };
    let tls = build_client_tls(WARP_API_HOST, &tls_opts)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?
        .ok_or_else(|| io::Error::other("WARP API TLS missing"))?;

    let tcp = if let Some(sa) = api_override {
        dialer
            .dial_stream(cancel, &Socksaddr::from_socket_addr(sa))
            .await?
    } else {
        let primary = Socksaddr::parse("api.cloudflareclient.com:443");
        match tokio::time::timeout(Duration::from_secs(6), dialer.dial_stream(cancel, &primary))
            .await
        {
            Ok(Ok(s)) => s,
            first_err => {
                // Direct edge fallback `141.101.113.x:443` matching `hiddify-warp` / `warp-plus`
                let host_b: u8 = rand::thread_rng().gen_range(1..=254);
                let edge_sa = SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(141, 101, 113, host_b)),
                    443,
                );
                match tokio::time::timeout(
                    Duration::from_secs(5),
                    dialer.dial_stream(cancel, &Socksaddr::from_socket_addr(edge_sa)),
                )
                .await
                {
                    Ok(Ok(s)) => s,
                    _ => match first_err {
                        Ok(Err(e)) => return Err(e),
                        Err(_) => {
                            return Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "dial api.cloudflareclient.com:443 timed out",
                            ))
                        }
                        Ok(Ok(_)) => unreachable!(),
                    },
                }
            }
        }
    };

    let tls_stream = tokio::time::timeout(Duration::from_secs(8), tls.connect(cancel, tcp))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "WARP API TLS handshake timed out"))??;

    let (mut sender, conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(
        TlsIoAdapter(tls_stream),
    ))
    .await
    .map_err(io::Error::other)?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut builder = http::Request::builder()
        .method(method)
        .uri(path)
        .header("Host", WARP_API_HOST)
        .header("User-Agent", "WARP for Android")
        .header("CF-Client-Version", "a-6.35-4471")
        .header("Accept", "application/json")
        .header("Content-Type", "application/json; charset=UTF-8");
    if let Some(tok) = bearer_token {
        if !tok.is_empty() {
            builder = builder.header("Authorization", format!("Bearer {tok}"));
        }
    }
    let body_bytes = json_body.unwrap_or_default();
    let req = builder
        .body(http_body_util::Full::new(bytes::Bytes::from(body_bytes)))
        .map_err(io::Error::other)?;

    let resp = tokio::time::timeout(Duration::from_secs(12), sender.send_request(req))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "WARP API HTTP request timed out"))?
        .map_err(io::Error::other)?;
    let status = resp.status().as_u16();
    let collected = http_body_util::BodyExt::collect(resp.into_body())
        .await
        .map_err(io::Error::other)?
        .to_bytes()
        .to_vec();
    Ok((status, collected))
}

fn generate_clamped_wg_keypair() -> (String, String) {
    let mut sk_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut sk_bytes);
    sk_bytes[0] &= 248;
    sk_bytes[31] &= 127;
    sk_bytes[31] |= 64;
    let secret = X25519Secret::from(sk_bytes);
    let public = X25519Public::from(&secret);
    (
        BASE64_STD.encode(secret.to_bytes()),
        BASE64_STD.encode(public.as_bytes()),
    )
}

fn format_utc_rfc3339_millis() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let total_secs = dur.as_secs() as i64;
    let millis = dur.subsec_millis();
    let days = total_secs.div_euclid(86_400);
    let rem = total_secs.rem_euclid(86_400);
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    // Howard Hinnant's civil_from_days algorithm (proleptic Gregorian UTC)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}.{millis:03}Z")
}

async fn register_wg_device_via_dialer(
    dialer: &Arc<dyn Dialer>,
    api_override: Option<SocketAddr>,
    private_key_opt: &str,
    license: &str,
    cancel: &CancelToken,
) -> io::Result<StoredWarpWgProfile> {
    let (priv_b64, pub_b64) = if !private_key_opt.trim().is_empty() {
        let raw = decode_flex_base64(private_key_opt)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let arr: [u8; 32] = raw.try_into().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "WARP private_key must be 32 bytes")
        })?;
        let sec = X25519Secret::from(arr);
        let pub_k = X25519Public::from(&sec);
        (
            BASE64_STD.encode(sec.to_bytes()),
            BASE64_STD.encode(pub_k.as_bytes()),
        )
    } else {
        generate_clamped_wg_keypair()
    };

    let tos_now = format_utc_rfc3339_millis();
    // Go `common/cloudflare/api.go:43-50` 1:1 parity: `POST /v0i1909051800/reg`
    let reg_body = serde_json::to_vec(&serde_json::json!({
        "install_id": "",
        "tos": tos_now,
        "key": pub_b64,
        "fcm_token": "",
        "type": "ios",
        "locale": "en_US"
    }))
    .map_err(io::Error::other)?;

    let reg_path = format!("/{WARP_REG_API_VERSION}/reg");
    let (mut status, mut raw) = cf_api_request_via_dialer(
        dialer,
        api_override,
        http::Method::POST,
        &reg_path,
        None,
        Some(reg_body),
        cancel,
    )
    .await?;
    if !(200..300).contains(&status) {
        let v4471_body = serde_json::to_vec(&serde_json::json!({
            "key": pub_b64,
            "key_type": "curve25519",
            "tunnel_type": "wireguard",
            "install_id": "",
            "fcm_token": "",
            "tos": tos_now,
            "model": "PC",
            "type": "Android",
            "locale": "en_US",
            "warp_enabled": true
        }))
        .map_err(io::Error::other)?;
        let fallback_path = format!("/{WARP_API_VERSION}/reg");
        if let Ok((st2, raw2)) = cf_api_request_via_dialer(
            dialer,
            api_override,
            http::Method::POST,
            &fallback_path,
            None,
            Some(v4471_body),
            cancel,
        )
        .await
        {
            status = st2;
            raw = raw2;
        }
    }
    if !(200..300).contains(&status) {
        return Err(io::Error::other(format!(
            "WARP device registration returned HTTP {status}"
        )));
    }
    let unwrapped = unwrap_cf_json_envelope(&raw)?;
    let mut parsed: CfApiDeviceResponse = serde_json::from_value(unwrapped)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("WARP reg decode: {e}")))?;

    parsed.config.private_key = priv_b64;
    if parsed.config.peers.is_empty() {
        parsed.config.peers.push(WARPConfigPeer {
            public_key: DEFAULT_WARP_PUBKEY.into(),
            endpoint: WARPConfigEndpoint {
                v4: "162.159.192.1:0".into(),
                v6: "[2606:4700:d0::a29f:c001]:0".into(),
                host: "engage.cloudflareclient.com:2408".into(),
                ports: WARP_WG_PORTS.to_vec(),
            },
        });
    }

    if !license.trim().is_empty() && !parsed.id.is_empty() && !parsed.token.is_empty() {
        let lic_body = serde_json::to_vec(&serde_json::json!({ "license": license.trim() }))
            .map_err(io::Error::other)?;
        let acct_path = format!("/{WARP_REG_API_VERSION}/reg/{}/account", parsed.id);
        let (lic_status, lic_raw) = cf_api_request_via_dialer(
            dialer,
            api_override,
            http::Method::POST,
            &acct_path,
            Some(&parsed.token),
            Some(lic_body),
            cancel,
        )
        .await?;
        if (200..300).contains(&lic_status) {
            if let Ok(acct_val) = unwrap_cf_json_envelope(&lic_raw) {
                if let Ok(acct) = serde_json::from_value::<CfApiAccount>(acct_val) {
                    if !acct.license.is_empty() {
                        parsed.account.license = acct.license;
                    }
                }
            }
        }
    }

    Ok(StoredWarpWgProfile {
        id: parsed.id,
        token: parsed.token,
        license: parsed.account.license,
        config: parsed.config,
    })
}

async fn register_masque_device_via_dialer(
    dialer: &Arc<dyn Dialer>,
    api_override: Option<SocketAddr>,
    license: &str,
    cancel: &CancelToken,
) -> io::Result<StoredWarpMasqueProfile> {
    let base_wg = register_wg_device_via_dialer(dialer, api_override, "", license, cancel).await?;
    if base_wg.id.is_empty() || base_wg.token.is_empty() {
        return Err(io::Error::other(
            "WARP registration response missing id or token for MASQUE enrollment",
        ));
    }
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|e| io::Error::other(format!("generate P-256 keypair: {e}")))?;
    let pub_spki_b64 = BASE64_STD.encode(key_pair.public_key_der());
    let priv_pkcs8_b64 = BASE64_STD.encode(key_pair.serialize_der());

    let enroll_body = serde_json::to_vec(&serde_json::json!({
        "name": "PC",
        "key": pub_spki_b64,
        "key_type": "secp256r1",
        "tunnel_type": "masque"
    }))
    .map_err(io::Error::other)?;
    let enroll_path = format!("/{WARP_API_VERSION}/reg/{}", base_wg.id);
    let (status, raw) = cf_api_request_via_dialer(
        dialer,
        api_override,
        http::Method::PATCH,
        &enroll_path,
        Some(&base_wg.token),
        Some(enroll_body),
        cancel,
    )
    .await?;
    if !(200..300).contains(&status) {
        return Err(io::Error::other(format!(
            "WARP MASQUE key enrollment returned HTTP {status}"
        )));
    }
    let unwrapped = unwrap_cf_json_envelope(&raw)?;
    let enrolled: CfApiDeviceResponse = serde_json::from_value(unwrapped).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("WARP MASQUE enroll decode: {e}"),
        )
    })?;

    let peer = enrolled.config.peers.first();
    let (ep_v4, p_v4) = peer
        .map(|p| split_host_and_optional_port(&p.endpoint.v4))
        .unwrap_or_default();
    let (ep_v6, p_v6) = peer
        .map(|p| split_host_and_optional_port(&p.endpoint.v6))
        .unwrap_or_default();
    let ep_pub = peer
        .map(|p| p.public_key.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| MASQUE_ENDPOINT_PUBLIC_KEY.to_string());

    let enrolled_v4 = enrolled
        .config
        .interface
        .as_ref()
        .map(|i| i.addresses.v4.clone())
        .unwrap_or_default();
    let enrolled_v6 = enrolled
        .config
        .interface
        .as_ref()
        .map(|i| i.addresses.v6.clone())
        .unwrap_or_default();
    let base_v4 = base_wg
        .config
        .interface
        .as_ref()
        .map(|i| i.addresses.v4.clone())
        .unwrap_or_default();
    let base_v6 = base_wg
        .config
        .interface
        .as_ref()
        .map(|i| i.addresses.v6.clone())
        .unwrap_or_default();

    let ipv4 = if !enrolled_v4.is_empty() {
        enrolled_v4
    } else if !base_v4.is_empty() {
        base_v4
    } else {
        "172.16.0.2".into()
    };
    let ipv6 = if !enrolled_v6.is_empty() {
        enrolled_v6
    } else {
        base_v6
    };

    Ok(StoredWarpMasqueProfile {
        id: if enrolled.id.is_empty() {
            base_wg.id
        } else {
            enrolled.id
        },
        access_token: base_wg.token,
        license: if enrolled.account.license.is_empty() {
            base_wg.license
        } else {
            enrolled.account.license
        },
        private_key: priv_pkcs8_b64,
        endpoint_pub_key: ep_pub,
        endpoint_v4: if ep_v4.is_empty() {
            "162.159.198.1".into()
        } else {
            ep_v4
        },
        endpoint_v6: if ep_v6.is_empty() {
            "2606:4700:103::1".into()
        } else {
            ep_v6
        },
        endpoint_h2_v4: WARP_DEFAULT_H2_V4.into(),
        endpoint_h2_v6: WARP_DEFAULT_H2_V6.into(),
        ipv4,
        ipv6,
        endpoint_port: p_v4.or(p_v6).unwrap_or(443),
    })
}

fn load_cached_bytes(ctx: &ProtocolContext, is_masque: bool, key: &str) -> Option<Vec<u8>> {
    if let Some(ref store) = ctx.warp_store {
        let got = if is_masque {
            store.load_masque_profile(key)
        } else {
            store.load_warp_profile(key)
        };
        if got.is_some() {
            return got;
        }
    }
    let mem_key = format!("{}:{key}", if is_masque { "masque" } else { "warp" });
    IN_MEMORY_WARP_STORE.lock().get(&mem_key).cloned()
}

fn save_cached_bytes(ctx: &ProtocolContext, is_masque: bool, key: &str, data: &[u8]) {
    if let Some(ref store) = ctx.warp_store {
        if is_masque {
            let _ = store.save_masque_profile(key, data);
        } else {
            let _ = store.save_warp_profile(key, data);
        }
    }
    let mem_key = format!("{}:{key}", if is_masque { "masque" } else { "warp" });
    IN_MEMORY_WARP_STORE
        .lock()
        .insert(mem_key, data.to_vec());
}

// ============================================================================
// WARP MASQUE Tunnel Backend (`cf-connect-ip` H3 + H2 + Detour Failover)
// ============================================================================

struct ActiveWarpMasqueSession {
    conn: ConnectIpConn,
    stack: ClientUserspaceStack,
    quic_sock: Option<Arc<QuicPacketSocket>>,
    cancel: CancelToken,
    alive: Arc<AtomicBool>,
}

struct WarpMasqueBackend {
    tag: String,
    ctx: ProtocolContext,
    dialer: Arc<dyn Dialer>,
    is_detour: bool,
    sni: String,
    vhttp: String,
    use_ipv6: bool,
    mtu: u32,
    tls_opts: MASQUEOutboundTLSOptions,
    tls_h2: Arc<rustls::ClientConfig>,
    tls_h3: rustls::ClientConfig,
    tun_prefixes: Vec<TunIpPrefix>,
    h2_candidates: Vec<SocketAddr>,
    h3_candidates: Vec<SocketAddr>,
    preferred_h2: Mutex<Option<SocketAddr>>,
    preferred_h3: Mutex<Option<SocketAddr>>,
    prefer_h2_mode: AtomicBool,
    active: RwLock<Option<Arc<ActiveWarpMasqueSession>>>,
    init_lock: AsyncMutex<()>,
}

impl WarpMasqueBackend {
    #[allow(clippy::too_many_arguments)]
    fn build(
        tag: String,
        ctx: &ProtocolContext,
        dialer_opts: &DialerOptions,
        server_override: &ServerOptions,
        sni_override: &str,
        vhttp: &str,
        use_ipv6: bool,
        mtu: u32,
        tls_opts: &MASQUEOutboundTLSOptions,
        profile: &StoredWarpMasqueProfile,
    ) -> Result<Arc<Self>, String> {
        let dialer = build_dialer(
            dialer_opts,
            Some(Arc::clone(&ctx.outbound_manager)),
            Some(ctx.dns_manager()),
        )?;
        let is_detour = !dialer_opts.detour.is_empty()
            && !dialer_opts.detour.eq_ignore_ascii_case("direct")
            && !dialer_opts.detour.starts_with("direct");
        let sni = if !sni_override.trim().is_empty() {
            sni_override.trim().to_string()
        } else {
            WARP_CONNECT_SNI.to_string()
        };
        let key_pair = load_or_convert_p256_keypair(&profile.private_key)?;
        let (tls_h2, tls_h3) =
            build_warp_masque_tls_configs(tls_opts, &key_pair, &profile.endpoint_pub_key)?;
        let tun_prefixes = profile.tun_prefixes()?;

        let mut h2_candidates = Vec::new();
        let mut h3_candidates = Vec::new();
        let push_unique = |vec: &mut Vec<SocketAddr>, sa: SocketAddr| {
            if (!use_ipv6 || sa.is_ipv6()) && !vec.contains(&sa) {
                vec.push(sa);
            }
        };

        let def_port = if server_override.server_port != 0 {
            server_override.server_port
        } else {
            profile.port()
        };

        if !server_override.server.trim().is_empty() {
            let (h, p) = split_host_and_optional_port(&server_override.server);
            if let Ok(ip) = h.parse::<IpAddr>() {
                let sa = SocketAddr::new(ip, p.unwrap_or(def_port));
                push_unique(&mut h2_candidates, sa);
                push_unique(&mut h3_candidates, sa);
            }
        }

        if server_override.server.trim().is_empty() || h2_candidates.is_empty() {
            if !use_ipv6 {
                if let Ok(ip) = profile.endpoint_h2_v4.parse::<IpAddr>() {
                    push_unique(&mut h2_candidates, SocketAddr::new(ip, def_port));
                }
            }
            if let Ok(ip) = profile.endpoint_h2_v6.parse::<IpAddr>() {
                push_unique(&mut h2_candidates, SocketAddr::new(ip, def_port));
            }
            for raw in [
                "162.159.198.2:443",
                "162.159.198.3:443",
                "162.159.198.3:8443",
                "162.159.198.2:4443",
                "162.159.199.2:443",
                "[2606:4700:103::2]:443",
                "[2606:4700:103::2]:8443",
            ] {
                if let Ok(sa) = raw.parse::<SocketAddr>() {
                    push_unique(&mut h2_candidates, sa);
                }
            }

            if !use_ipv6 {
                if let Ok(ip) = profile.endpoint_v4.parse::<IpAddr>() {
                    push_unique(&mut h3_candidates, SocketAddr::new(ip, def_port));
                }
            }
            if let Ok(ip) = profile.endpoint_v6.parse::<IpAddr>() {
                push_unique(&mut h3_candidates, SocketAddr::new(ip, def_port));
            }
            for raw in [
                "162.159.198.1:443",
                "162.159.198.2:443",
                "162.159.198.2:8443",
                "[2606:4700:103::1]:443",
                "[2606:4700:103::2]:443",
            ] {
                if let Ok(sa) = raw.parse::<SocketAddr>() {
                    push_unique(&mut h3_candidates, sa);
                }
            }
        }

        Ok(Arc::new(Self {
            tag,
            ctx: ctx.clone(),
            dialer,
            is_detour,
            sni,
            vhttp: vhttp.trim().to_ascii_lowercase(),
            use_ipv6,
            mtu: if mtu == 0 { 1280 } else { mtu },
            tls_opts: tls_opts.clone(),
            tls_h2,
            tls_h3,
            tun_prefixes,
            h2_candidates,
            h3_candidates,
            preferred_h2: Mutex::new(None),
            preferred_h3: Mutex::new(None),
            prefer_h2_mode: AtomicBool::new(is_detour),
            active: RwLock::new(None),
            init_lock: AsyncMutex::new(()),
        }))
    }

    fn ordered_candidates(&self, http2: bool) -> Vec<SocketAddr> {
        let base = if http2 {
            &self.h2_candidates
        } else {
            &self.h3_candidates
        };
        let pref = if http2 {
            *self.preferred_h2.lock()
        } else {
            *self.preferred_h3.lock()
        };
        let _ = self.use_ipv6;
        let mut out = Vec::with_capacity(base.len());
        if let Some(p) = pref {
            if base.contains(&p) {
                out.push(p);
            }
        }
        for &sa in base {
            if !out.contains(&sa) {
                out.push(sa);
            }
        }
        out
    }

    async fn dial_one_h2(
        &self,
        endpoint: SocketAddr,
        template: &MasqueTemplate,
        cancel: &CancelToken,
    ) -> io::Result<ConnectIpConn> {
        let dest = Socksaddr::from_socket_addr(endpoint);
        let tcp = tokio::time::timeout(
            Duration::from_millis(3500),
            self.dialer.dial_stream(cancel, &dest),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("MASQUE H2 TCP {endpoint} timeout")))??;

        let _ = (self.tls_opts.fragment, self.tls_opts.record_fragment);
        let server_name = ServerName::try_from(self.sni.clone())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let connector = tokio_rustls::TlsConnector::from(Arc::clone(&self.tls_h2));
        let tls_stream = tokio::time::timeout(
            Duration::from_millis(4500),
            connector.connect(server_name, tcp),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("MASQUE H2 TLS {endpoint} timeout")))??;

        let boxed_tls: BoxStream = Box::new(TokioRustlsBoxStream(tls_stream));
        let headers = vec![
            ("user-agent".to_string(), String::new()),
            ("cf-connect-proto".to_string(), "cf-connect-ip".to_string()),
            ("pq-enabled".to_string(), "false".to_string()),
        ];
        let (conn, _) = tokio::time::timeout(
            Duration::from_millis(4500),
            dial_h2(boxed_tls, template, &headers),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("MASQUE H2 CONNECT {endpoint} timeout")))?
        .map_err(|e| io::Error::other(format!("MASQUE H2 {endpoint}: {e}")))?;
        Ok(conn)
    }

    async fn dial_one_h3(
        &self,
        endpoint: SocketAddr,
        template: &MasqueTemplate,
        cancel: &CancelToken,
    ) -> io::Result<(ConnectIpConn, Arc<QuicPacketSocket>)> {
        let dest = Socksaddr::from_socket_addr(endpoint);
        let pkt_conn = self.dialer.listen_packet(cancel, &dest).await?;
        let qsock = QuicPacketSocket::new(cancel, pkt_conn, Some(dest.clone()), None, None);
        let ep = qsock
            .clone()
            .into_endpoint(quinn::EndpointConfig::default(), None)?;

        let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(self.tls_h3.clone())
            .map_err(|e| io::Error::other(e.to_string()))?;
        let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
        let mut tp = quinn::TransportConfig::default();
        tp.datagram_receive_buffer_size(Some(1024 * 1024));
        tp.keep_alive_interval(Some(Duration::from_secs(15)));
        client_cfg.transport_config(Arc::new(tp));

        let remote_sa = qsock.remote_socket_addr_for(&dest);
        let connecting = ep
            .connect_with(client_cfg, remote_sa, &self.sni)
            .map_err(|e| {
                qsock.close();
                io::Error::other(e.to_string())
            })?;
        let qconn = match tokio::time::timeout(Duration::from_millis(3500), connecting).await {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => {
                qsock.close();
                return Err(io::Error::other(format!("MASQUE H3 QUIC {endpoint}: {e}")));
            }
            Err(_) => {
                qsock.close();
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("MASQUE H3 QUIC {endpoint} timeout"),
                ));
            }
        };
        let h3_cli = H3ClientConn::new(qconn).await.inspect_err(|_| qsock.close())?;
        let headers = vec![("user-agent".to_string(), String::new())];
        let (conn, _) = dial_h3(&h3_cli, template, "cf-connect-ip", &headers, true)
            .await
            .map_err(|e| {
                qsock.close();
                io::Error::other(format!("MASQUE H3 CONNECT {endpoint}: {e}"))
            })?;

        let all_routes = [
            MasqueIpRoute {
                start_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                end_ip: IpAddr::V4(Ipv4Addr::BROADCAST),
                ip_protocol: 0,
            },
            MasqueIpRoute {
                start_ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                end_ip: IpAddr::V6(Ipv6Addr::from(u128::MAX)),
                ip_protocol: 0,
            },
        ];
        conn.advertise_route(&all_routes).await.map_err(|e| {
            qsock.close();
            io::Error::other(format!("MASQUE H3 AdvertiseRoute {endpoint}: {e}"))
        })?;
        Ok((conn, qsock))
    }

    async fn connect_leg_h2(
        &self,
        template: &MasqueTemplate,
        cancel: &CancelToken,
    ) -> io::Result<(ConnectIpConn, Option<Arc<QuicPacketSocket>>, SocketAddr)> {
        let mut last_err = None;
        for cand in self.ordered_candidates(true) {
            if cancel.is_cancelled() {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
            }
            match self.dial_one_h2(cand, template, cancel).await {
                Ok(c) => {
                    *self.preferred_h2.lock() = Some(cand);
                    return Ok((c, None, cand));
                }
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| io::Error::other("no MASQUE H2 candidates available")))
    }

    async fn connect_leg_h3(
        &self,
        template: &MasqueTemplate,
        cancel: &CancelToken,
    ) -> io::Result<(ConnectIpConn, Option<Arc<QuicPacketSocket>>, SocketAddr)> {
        let mut last_err = None;
        for cand in self.ordered_candidates(false) {
            if cancel.is_cancelled() {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
            }
            match self.dial_one_h3(cand, template, cancel).await {
                Ok((c, qs)) => {
                    *self.preferred_h3.lock() = Some(cand);
                    return Ok((c, Some(qs), cand));
                }
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| io::Error::other("no MASQUE H3 candidates available")))
    }

    async fn connect_best(
        &self,
        cancel: &CancelToken,
    ) -> io::Result<(ConnectIpConn, Option<Arc<QuicPacketSocket>>, SocketAddr, &'static str)> {
        let template = MasqueTemplate::parse(WARP_CONNECT_URI)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let log = self
            .ctx
            .logger
            .with_tag(format!("endpoint/warp-masque[{}]", self.tag));

        match self.vhttp.as_str() {
            "h2" | "http2" => {
                let (c, qs, sa) = self.connect_leg_h2(&template, cancel).await?;
                log.info(format!("connected via MASQUE HTTP/2 ({sa})"));
                return Ok((c, qs, sa, "HTTP/2"));
            }
            "h3" | "http3" => {
                let (c, qs, sa) = self.connect_leg_h3(&template, cancel).await?;
                log.info(format!("connected via MASQUE HTTP/3 ({sa})"));
                return Ok((c, qs, sa, "HTTP/3"));
            }
            _ => {}
        }

        // Auto HTTP version selection (`transport/masque/h_connect.go` parity):
        // Over a proxy detour (where TCP is universally available and QUIC UDP is often blocked),
        // try HTTP/2 first; if HTTP/2 fails, try HTTP/3. When direct, try HTTP/3 first with fast
        // fallback to HTTP/2!
        if self.prefer_h2_mode.load(Ordering::Acquire) {
            match self.connect_leg_h2(&template, cancel).await {
                Ok((c, qs, sa)) => {
                    log.info(format!("connected via MASQUE HTTP/2 ({sa})"));
                    return Ok((c, qs, sa, "HTTP/2"));
                }
                Err(h2_err) => {
                    log.debug(format!("MASQUE HTTP/2 failed ({h2_err}), trying HTTP/3"));
                    match self.connect_leg_h3(&template, cancel).await {
                        Ok((c, qs, sa)) => {
                            self.prefer_h2_mode.store(false, Ordering::Release);
                            log.info(format!("connected via MASQUE HTTP/3 ({sa})"));
                            return Ok((c, qs, sa, "HTTP/3"));
                        }
                        Err(h3_err) => {
                            return Err(io::Error::other(format!(
                                "MASQUE connect failed (HTTP/2: {h2_err}; HTTP/3: {h3_err})"
                            )));
                        }
                    }
                }
            }
        }

        let race_cancel = cancel.child();
        let h3_tok = race_cancel.child();
        let h2_tok = race_cancel.child();
        let tpl_h3 = template.clone();
        let tpl_h2 = template;

        let h3_fut = self.connect_leg_h3(&tpl_h3, &h3_tok);
        let h2_fut = async {
            tokio::time::sleep(Duration::from_millis(800)).await;
            self.connect_leg_h2(&tpl_h2, &h2_tok).await
        };
        tokio::pin!(h3_fut);
        tokio::pin!(h2_fut);

        tokio::select! {
            r3 = &mut h3_fut => match r3 {
                Ok((c, qs, sa)) => {
                    race_cancel.cancel();
                    log.info(format!("connected via MASQUE HTTP/3 ({sa})"));
                    Ok((c, qs, sa, "HTTP/3"))
                }
                Err(e3) => {
                    log.debug(format!("MASQUE HTTP/3 failed ({e3}), falling back to HTTP/2"));
                    match self.connect_leg_h2(&tpl_h2, cancel).await {
                        Ok((c, qs, sa)) => {
                            self.prefer_h2_mode.store(true, Ordering::Release);
                            log.info(format!("connected via MASQUE HTTP/2 ({sa})"));
                            Ok((c, qs, sa, "HTTP/2"))
                        }
                        Err(e2) => Err(io::Error::other(format!(
                            "MASQUE connect failed (HTTP/3: {e3}; HTTP/2: {e2})"
                        ))),
                    }
                }
            },
            r2 = &mut h2_fut => match r2 {
                Ok((c, qs, sa)) => {
                    race_cancel.cancel();
                    self.prefer_h2_mode.store(true, Ordering::Release);
                    log.info(format!("connected via MASQUE HTTP/2 ({sa})"));
                    Ok((c, qs, sa, "HTTP/2"))
                }
                Err(e2) => match h3_fut.await {
                    Ok((c, qs, sa)) => {
                        log.info(format!("connected via MASQUE HTTP/3 ({sa})"));
                        Ok((c, qs, sa, "HTTP/3"))
                    }
                    Err(e3) => Err(io::Error::other(format!(
                        "MASQUE connect failed (HTTP/3: {e3}; HTTP/2: {e2})"
                    ))),
                },
            }
        }
    }

    async fn ensure_active(
        &self,
        cancel: &CancelToken,
    ) -> io::Result<Arc<ActiveWarpMasqueSession>> {
        let fast = { self.active.read().clone() };
        if let Some(a) = fast {
            if a.alive.load(Ordering::Acquire) {
                return Ok(a);
            }
        }
        let _g = self.init_lock.lock().await;
        let existing = { self.active.read().clone() };
        if let Some(a) = existing {
            if a.alive.load(Ordering::Acquire) {
                return Ok(a);
            }
            a.cancel.cancel();
            if let Some(ref qs) = a.quic_sock {
                qs.close();
            }
            let _ = a.conn.close().await;
            a.stack.close();
            *self.active.write() = None;
        }

        let (conn, quic_sock, _peer_sa, _ver) = self.connect_best(cancel).await?;
        let stack = ClientUserspaceStack::open(&self.tun_prefixes, self.mtu)?;
        let session_cancel = CancelToken::new();
        let alive = Arc::new(AtomicBool::new(true));

        let tun_tx = stack.remote_tun();
        let conn_tx = conn.clone();
        let cancel_tx = session_cancel.child();
        let alive_tx = Arc::clone(&alive);
        let sess_cancel_on_tx_end = session_cancel.clone();
        tokio::spawn(async move {
            while !cancel_tx.is_cancelled() {
                let Ok(mut pkt) = read_one_from_memory_tun(&tun_tx, &cancel_tx).await else {
                    break;
                };
                match conn_tx.write_packet(&mut pkt).await {
                    Ok(Some(icmp_too_big)) => {
                        let _ = tun_tx.send_outbound_packets(&[icmp_too_big.as_slice()]);
                    }
                    Ok(None) => {}
                    Err(_) => break,
                }
            }
            alive_tx.store(false, Ordering::Release);
            sess_cancel_on_tx_end.cancel();
        });

        let tun_rx = stack.remote_tun();
        let conn_rx = conn.clone();
        let cancel_rx = session_cancel.child();
        let alive_rx = Arc::clone(&alive);
        let sess_cancel_on_rx_end = session_cancel.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            while !cancel_rx.is_cancelled() {
                let read_res = tokio::select! {
                    _ = cancel_rx.cancelled() => break,
                    r = conn_rx.read_packet(&mut buf, true) => r,
                };
                match read_res {
                    Ok(n) if n > 0 => {
                        if tun_rx.send_outbound_packets(&[&buf[..n]]).is_err() {
                            break;
                        }
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
            alive_rx.store(false, Ordering::Release);
            sess_cancel_on_rx_end.cancel();
        });

        let _ = self.is_detour;
        let arc = Arc::new(ActiveWarpMasqueSession {
            conn,
            stack,
            quic_sock,
            cancel: session_cancel,
            alive,
        });
        *self.active.write() = Some(Arc::clone(&arc));
        Ok(arc)
    }

    async fn close(&self) -> io::Result<()> {
        let taken = self.active.write().take();
        if let Some(a) = taken {
            a.alive.store(false, Ordering::Release);
            a.cancel.cancel();
            if let Some(ref qs) = a.quic_sock {
                qs.close();
            }
            let _ = a.conn.close().await;
            a.stack.close();
        }
        Ok(())
    }
}

fn is_chain_hop_tag(tag: &str) -> bool {
    tag.starts_with("🔒 Extra Security")
        || tag.starts_with("🔓 Unblocker")
        || tag.contains("§chain")
}

#[async_trait]
impl Dialer for WarpMasqueBackend {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        let a = self.ensure_active(cancel).await?;
        let skip_outer_dns = is_chain_hop_tag(&self.tag)
            || self
                .ctx
                .outbound_manager
                .default_outbound()
                .is_some_and(|d| d.tag() == self.tag);
        let l3_ctx = if skip_outer_dns {
            None
        } else {
            Some(&self.ctx)
        };
        a.stack
            .dial_resolved_stream(l3_ctx, &[], cancel, destination)
            .await
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        let a = self.ensure_active(cancel).await?;
        let skip_outer_dns = is_chain_hop_tag(&self.tag)
            || self
                .ctx
                .outbound_manager
                .default_outbound()
                .is_some_and(|d| d.tag() == self.tag);
        let l3_ctx = if skip_outer_dns {
            None
        } else {
            Some(&self.ctx)
        };
        a.stack
            .listen_resolved_packet(l3_ctx, &[], cancel, destination)
            .await
    }
}

// ============================================================================
// 3. WarpEndpoint (`wg` / `awg` / `masque` / `auto` + Cloudflare registration)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WarpMode {
    WireGuard,
    Awg,
    Masque,
    Auto,
}

enum WarpActiveBackend {
    WireGuard {
        dialer: Arc<AwgStreamDialer>,
        dialer_dyn: Arc<dyn Dialer>,
        has_v4: bool,
        has_v6: bool,
    },
    Masque(Arc<WarpMasqueBackend>),
}

pub struct WarpEndpoint {
    tag: String,
    unique_id: String,
    mode: WarpMode,
    networks: Vec<String>,
    deps: Vec<String>,
    opts: WARPEndpointOptions,
    ctx: ProtocolContext,
    api_override: Mutex<Option<SocketAddr>>,
    recreated_wg: AtomicBool,
    recreated_masque: AtomicBool,
    keep_idle: AtomicBool,
    starting: AtomicBool,
    bg_started: AtomicBool,
    lifecycle_cancel: CancelToken,
    self_weak: Mutex<Option<Weak<Self>>>,
    backend: RwLock<Option<WarpActiveBackend>>,
    init_lock: AsyncMutex<()>,
    tracker: StatusTracker,
    last_err: LastError,
}

impl WarpEndpoint {
    pub fn from_options(
        tag: String,
        opts: &WARPEndpointOptions,
        ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        let mode = match opts.mode.trim().to_ascii_lowercase().as_str() {
            "wg" | "wireguard" => WarpMode::WireGuard,
            "awg" | "amneziawg" => WarpMode::Awg,
            "masque" => WarpMode::Masque,
            "auto" => WarpMode::Auto,
            "" => {
                if opts.masque.as_ref().is_some_and(|m| m.is_enabled()) {
                    WarpMode::Masque
                } else if opts.awg.as_ref().is_some_and(|a| a.is_available())
                    || !opts.noise.is_empty()
                {
                    WarpMode::Awg
                } else {
                    WarpMode::WireGuard
                }
            }
            other => return Err(format!("warp: unknown mode {other:?}")),
        };
        if let Some(ref wm) = opts.masque {
            if let Some(ref dev) = wm.device {
                let _ = StoredWarpMasqueProfile::from_device_options(dev)?;
            }
        }
        let mut deps = Vec::new();
        if !opts.dialer.detour.is_empty() {
            deps.push(opts.dialer.detour.clone());
        }
        if !opts.profile.detour.is_empty() && !deps.contains(&opts.profile.detour) {
            deps.push(opts.profile.detour.clone());
        }
        let unique_id = if opts.unique_identifier.trim().is_empty() {
            tag.clone()
        } else {
            opts.unique_identifier.trim().to_string()
        };
        let ep = Arc::new(Self {
            tag,
            unique_id,
            mode,
            networks: vec!["tcp".into(), "udp".into()],
            deps,
            opts: opts.clone(),
            ctx: ctx.clone(),
            api_override: Mutex::new(None),
            recreated_wg: AtomicBool::new(false),
            recreated_masque: AtomicBool::new(false),
            keep_idle: AtomicBool::new(false),
            starting: AtomicBool::new(false),
            bg_started: AtomicBool::new(false),
            lifecycle_cancel: CancelToken::new(),
            self_weak: Mutex::new(None),
            backend: RwLock::new(None),
            init_lock: AsyncMutex::new(()),
            tracker: StatusTracker::new(),
            last_err: LastError::new(),
        });
        *ep.self_weak.lock() = Some(Arc::downgrade(&ep));
        Ok(ep)
    }

    fn l3_dns_ctx(&self) -> Option<&ProtocolContext> {
        let skip_outer_dns = is_chain_hop_tag(&self.tag)
            || self
                .ctx
                .outbound_manager
                .default_outbound()
                .is_some_and(|d| d.tag() == self.tag);
        if skip_outer_dns {
            None
        } else {
            Some(&self.ctx)
        }
    }

    /// Waits for `detour_tag` (`protocol/warp/h_detour_wait.go` 1:1 `PathStatus` parity):
    /// returns immediately when every hop along the detour group path reports `ProxyStatus::Ready`
    /// (all standard leaf outbounds), or `ProxyStatus::Failed` ("connecting through it anyway"),
    /// and only waits while an upstream tunnel hop is itself warming (`Registering`/`Searching`)
    /// or `Connecting`/`Reconnecting` (up to 30s).
    async fn wait_for_detour_ready(&self, detour_tag: &str, cancel: &CancelToken) {
        let trimmed = detour_tag.trim();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("direct")
            || trimmed.starts_with("direct")
        {
            return;
        }
        let poll_interval = Duration::from_millis(250);
        let ready_wait_max = Duration::from_secs(30);
        let mut connecting_elapsed = Duration::ZERO;
        let mut logged_waiting: Option<String> = None;
        let log = self
            .ctx
            .logger
            .with_tag(format!("endpoint/warp[{}]", self.tag));

        loop {
            if cancel.is_cancelled() {
                return;
            }
            let mut cur_tag = trimmed.to_string();
            let mut not_ready: Option<(String, ProxyStatus)> = None;
            for _ in 0..8 {
                let Some(ob) = self.ctx.outbound_manager.outbound(&cur_tag) else {
                    break;
                };
                let st = ob.status();
                if st != ProxyStatus::Ready && not_ready.is_none() {
                    not_ready = Some((ob.tag().to_string(), st));
                }
                if let Some(g) = ob.as_group() {
                    let sel = g.now_selected();
                    if sel.is_empty() || sel == cur_tag {
                        break;
                    }
                    cur_tag = sel;
                } else {
                    break;
                }
            }

            let Some((nr_tag, status)) = not_ready else {
                if let Some(prev) = logged_waiting {
                    log.info(format!("WARP: detour {prev} is ready"));
                }
                return;
            };

            if status == ProxyStatus::Failed {
                log.warn(format!(
                    "WARP: detour {nr_tag} failed, connecting through it anyway"
                ));
                return;
            }

            let is_warming = matches!(status, ProxyStatus::Registering | ProxyStatus::Searching);
            if logged_waiting.as_deref() != Some(nr_tag.as_str()) {
                log.info(format!("WARP: waiting for detour {nr_tag} ({status:?})"));
                logged_waiting = Some(nr_tag.clone());
            }

            if !is_warming {
                if connecting_elapsed >= ready_wait_max {
                    log.warn(format!(
                        "WARP: detour {nr_tag} is still {status:?} after {ready_wait_max:?}, connecting through it anyway"
                    ));
                    return;
                }
                connecting_elapsed += poll_interval;
            }

            tokio::select! {
                _ = cancel.cancelled() => return,
                _ = tokio::time::sleep(poll_interval) => {}
            }
        }
    }

    async fn run_with_warp_api<T, F, Fut>(&self, cancel: &CancelToken, mut op: F) -> io::Result<T>
    where
        F: FnMut(Arc<dyn Dialer>, Option<SocketAddr>) -> Fut,
        Fut: std::future::Future<Output = io::Result<T>>,
    {
        let log = self
            .ctx
            .logger
            .with_tag(format!("endpoint/warp[{}]", self.tag));
        self.tracker.set_override(Some(ProxyStatus::Registering));

        let api_ovr_snap = *self.api_override.lock();
        let res = async {
            let mut failures: Vec<(String, String)> = Vec::new();
            let detour_tag = self.opts.profile.detour.trim().to_string();

            // 1. First way (`h_register_detours.go:withWARPAPI` `08c4b2fe4` parity):
            //    `profile.detour` when set, otherwise `self.opts.dialer` ("direct").
            if !detour_tag.is_empty() {
                self.wait_for_detour_ready(&detour_tag, cancel).await;
                let d_opts = DialerOptions {
                    detour: detour_tag.clone(),
                    ..Default::default()
                };
                match build_dialer(
                    &d_opts,
                    Some(Arc::clone(&self.ctx.outbound_manager)),
                    Some(self.ctx.dns_manager()),
                ) {
                    Ok(dialer) => {
                        log.info(format!(
                            "registering Cloudflare WARP device via profile.detour={detour_tag:?}"
                        ));
                        match op(Arc::clone(&dialer), api_ovr_snap).await {
                            Ok(v) => return Ok(v),
                            Err(first_err) if !cancel.is_cancelled() => {
                                log.warn(format!(
                                    "initial WARP registration via {detour_tag:?} failed ({first_err}), retrying once after settle"
                                ));
                                tokio::select! {
                                    _ = cancel.cancelled() => return Err(first_err),
                                    _ = tokio::time::sleep(Duration::from_millis(500)) => {}
                                }
                                self.wait_for_detour_ready(&detour_tag, cancel).await;
                                match op(dialer, api_ovr_snap).await {
                                    Ok(v) => return Ok(v),
                                    Err(e) => failures.push((detour_tag.clone(), e.to_string())),
                                }
                            }
                            Err(e) => return Err(e),
                        }
                    }
                    Err(e) => failures.push((detour_tag.clone(), e)),
                }
            } else {
                let primary_dialer = build_dialer(
                    &self.opts.dialer,
                    Some(Arc::clone(&self.ctx.outbound_manager)),
                    Some(self.ctx.dns_manager()),
                )
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
                match op(primary_dialer, api_ovr_snap).await {
                    Ok(v) => return Ok(v),
                    Err(first_err) => {
                        failures.push(("direct".to_string(), first_err.to_string()));
                    }
                }
            }

            if cancel.is_cancelled() {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
            }

            // 2. Second way (`08c4b2fe4`): `"direct-sni-fragment"` — direct connection with
            //    sing-box's own SNI-label + TLS-record fragmentation (`fallback_delay = 300ms`).
            const SNI_FRAGMENT_WAY: &str = "direct-sni-fragment";
            match build_dialer(
                &DialerOptions::default(),
                Some(Arc::clone(&self.ctx.outbound_manager)),
                Some(self.ctx.dns_manager()),
            ) {
                Ok(direct) => {
                    let sni_frag_dialer: Arc<dyn Dialer> = Arc::new(SniRecordFragmentDialer {
                        inner: direct,
                        fallback_delay: Duration::from_millis(300),
                    });
                    match op(sni_frag_dialer, api_ovr_snap).await {
                        Ok(v) => {
                            log.info(format!(
                                "registered Cloudflare WARP device via {SNI_FRAGMENT_WAY:?}"
                            ));
                            return Ok(v);
                        }
                        Err(e) => {
                            log.debug(format!(
                                "WARP registration via {SNI_FRAGMENT_WAY:?} failed: {e}"
                            ));
                            failures.push((SNI_FRAGMENT_WAY.to_string(), e.to_string()));
                        }
                    }
                }
                Err(e) => failures.push((SNI_FRAGMENT_WAY.to_string(), e)),
            }

            // 3. Remaining outbounds (`registerWays` parity)
            let mut candidates = self.ctx.outbound_manager.outbounds();
            candidates.retain(|ob| {
                ob.tag() != self.tag
                    && ob.tag() != detour_tag
                    && !matches!(ob.outbound_type(), "block" | "dns" | "hinvalid")
                    && !ob.dependencies().iter().any(|d| d == &self.tag)
            });
            candidates.sort_by_key(|ob| {
                self.ctx
                    .monitoring
                    .history(ob.tag())
                    .and_then(|h| (h.delay_ms > 0 && h.error.is_none()).then_some(h.delay_ms))
                    .unwrap_or(u16::MAX)
            });
            for ob in candidates.into_iter().take(6) {
                if cancel.is_cancelled() {
                    return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
                }
                let ob_dialer: Arc<dyn Dialer> = ob.clone();
                match op(ob_dialer, api_ovr_snap).await {
                    Ok(v) => {
                        log.info(format!(
                            "registered Cloudflare WARP device via fallback outbound {:?}",
                            ob.tag()
                        ));
                        return Ok(v);
                    }
                    Err(e) => {
                        log.debug(format!(
                            "WARP registration via {:?} failed: {e}",
                            ob.tag()
                        ));
                        failures.push((ob.tag().to_string(), e.to_string()));
                    }
                }
            }

            let joined = failures
                .into_iter()
                .map(|(way, err)| format!("{way}: {err}"))
                .collect::<Vec<_>>()
                .join("; ");
            Err(io::Error::other(format!(
                "WARP API registration failed across all ways: {joined}"
            )))
        }
        .await;

        self.tracker.set_override(None);
        res
    }

    fn inline_wg_config(&self) -> Option<WARPConfig> {
        if !self.opts.private_key.trim().is_empty()
            && self
                .opts
                .interface
                .as_ref()
                .is_some_and(|i| !i.addresses.v4.is_empty() || !i.addresses.v6.is_empty())
            && !self.opts.peers.is_empty()
        {
            return Some(WARPConfig {
                private_key: self.opts.private_key.clone(),
                interface: self.opts.interface.clone(),
                peers: self.opts.peers.clone(),
            });
        }
        None
    }

    async fn load_or_register_wg(
        &self,
        kind_suffix: &str,
        cancel: &CancelToken,
    ) -> io::Result<WARPConfig> {
        if let Some(inline) = self.inline_wg_config() {
            return Ok(inline);
        }
        let cache_key = format!("{}#{kind_suffix}", self.unique_id);
        let force_recreate =
            self.opts.profile.recreate && !self.recreated_wg.swap(true, Ordering::AcqRel);

        if !force_recreate {
            for key in [&cache_key, &self.unique_id] {
                if let Some(raw) = load_cached_bytes(&self.ctx, false, key) {
                    if let Ok(stored) = serde_json::from_slice::<StoredWarpWgProfile>(&raw) {
                        if !stored.config.private_key.is_empty() && !stored.config.peers.is_empty()
                        {
                            return Ok(stored.config);
                        }
                    }
                    if let Ok(legacy) = serde_json::from_slice::<WARPConfig>(&raw) {
                        if !legacy.private_key.is_empty() && !legacy.peers.is_empty() {
                            return Ok(legacy);
                        }
                    }
                }
            }
        }

        let priv_seed = self.opts.profile.private_key.clone();
        let license = self.opts.profile.license.clone();
        let stored = self
            .run_with_warp_api(cancel, |dialer, api_ovr| {
                let p = priv_seed.clone();
                let l = license.clone();
                async move { register_wg_device_via_dialer(&dialer, api_ovr, &p, &l, cancel).await }
            })
            .await?;

        if let Ok(encoded) = serde_json::to_vec(&stored) {
            save_cached_bytes(&self.ctx, false, &cache_key, &encoded);
        }
        Ok(stored.config)
    }

    async fn load_or_register_masque(
        &self,
        cancel: &CancelToken,
    ) -> io::Result<StoredWarpMasqueProfile> {
        if let Some(ref wm) = self.opts.masque {
            if let Some(ref dev) = wm.device {
                return StoredWarpMasqueProfile::from_device_options(dev)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e));
            }
        }
        let cache_key = format!("{}#masque", self.unique_id);
        let force_recreate =
            self.opts.profile.recreate && !self.recreated_masque.swap(true, Ordering::AcqRel);

        if !force_recreate {
            for key in [&cache_key, &self.unique_id] {
                if let Some(raw) = load_cached_bytes(&self.ctx, true, key) {
                    if let Ok(stored) = serde_json::from_slice::<StoredWarpMasqueProfile>(&raw) {
                        if !stored.private_key.is_empty()
                            && (!stored.ipv4.is_empty() || !stored.ipv6.is_empty())
                        {
                            return Ok(stored);
                        }
                    }
                }
            }
        }

        let license = self.opts.profile.license.clone();
        let stored = self
            .run_with_warp_api(cancel, |dialer, api_ovr| {
                let l = license.clone();
                async move { register_masque_device_via_dialer(&dialer, api_ovr, &l, cancel).await }
            })
            .await?;

        if let Ok(encoded) = serde_json::to_vec(&stored) {
            save_cached_bytes(&self.ctx, true, &cache_key, &encoded);
        }
        Ok(stored)
    }

    async fn resolve_warp_wg_peer_candidates(
        &self,
        cfg: &WARPConfig,
        cancel: &CancelToken,
    ) -> io::Result<Vec<SocketAddr>> {
        let peer = cfg.peers.first().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "WARP config has no peers")
        })?;
        let (_, host_port) = split_host_and_optional_port(&peer.endpoint.host);
        let base_port = if self.opts.server.server_port != 0 {
            self.opts.server.server_port
        } else if peer.endpoint.ports.contains(&2408) {
            2408
        } else if let Some(&first_p) = peer.endpoint.ports.first() {
            first_p
        } else {
            host_port.unwrap_or(2408)
        };

        if !self.opts.server.server.trim().is_empty() {
            let sa = resolve_peer_endpoint_addr(
                &self.ctx,
                &self.opts.server.server,
                self.opts.server.server_port,
                base_port,
                cancel,
            )
            .await?;
            return Ok(vec![sa]);
        }

        let mut candidates = Vec::new();
        let push_uniq = |vec: &mut Vec<SocketAddr>, sa: SocketAddr| {
            if !vec.contains(&sa) {
                vec.push(sa);
            }
        };

        if self.opts.scanner.as_ref().is_some_and(|s| s.enabled) {
            let ports: Vec<u16> = self
                .opts
                .scanner
                .as_ref()
                .filter(|s| !s.ports.is_empty())
                .map(|s| s.ports.to_vec())
                .unwrap_or_else(|| WARP_WG_PORTS.to_vec());
            for idx in 0..3 {
                let ip = random_warp_wg_ip(false);
                let p = ports[idx % ports.len()];
                push_uniq(&mut candidates, SocketAddr::new(ip, p));
            }
        }

        let (host_str, _) = split_host_and_optional_port(&peer.endpoint.host);
        if let Ok(ip) = host_str.parse::<IpAddr>() {
            push_uniq(&mut candidates, SocketAddr::new(ip, base_port));
        }
        for raw in [&peer.endpoint.v4, &peer.endpoint.v6] {
            let (h, _) = split_host_and_optional_port(raw);
            if let Ok(ip) = h.parse::<IpAddr>() {
                push_uniq(&mut candidates, SocketAddr::new(ip, base_port));
            }
        }
        if candidates.is_empty() {
            push_uniq(
                &mut candidates,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(162, 159, 192, 1)), base_port),
            );
        }
        Ok(candidates)
    }

    async fn open_wg_backend(
        &self,
        use_awg: bool,
        verify_handshake: bool,
        cancel: &CancelToken,
    ) -> io::Result<(Arc<AwgStreamDialer>, Arc<dyn Dialer>, bool, bool)> {
        let log = self
            .ctx
            .logger
            .with_tag(format!("endpoint/warp[{}]", self.tag));
        let kind = if use_awg { "awg" } else { "wg" };
        let cfg = self.load_or_register_wg(kind, cancel).await?;
        let peer = cfg.peers.first().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "WARP config has no peers")
        })?;
        let peer_pk = if peer.public_key.trim().is_empty() {
            DEFAULT_WARP_PUBKEY.to_string()
        } else {
            peer.public_key.trim().to_string()
        };

        let mut addrs = Vec::new();
        if let Some(ref iface) = cfg.interface {
            if !iface.addresses.v4.trim().is_empty() {
                let v4 = iface.addresses.v4.trim();
                addrs.push(if v4.contains('/') {
                    v4.to_string()
                } else {
                    format!("{v4}/32")
                });
            }
            if !iface.addresses.v6.trim().is_empty() {
                let v6 = iface.addresses.v6.trim();
                addrs.push(if v6.contains('/') {
                    v6.to_string()
                } else {
                    format!("{v6}/128")
                });
            }
        }
        if addrs.is_empty() {
            addrs.push("172.16.0.2/32".into());
        }
        let prefixes = parse_ip_prefixes(&addrs)?;
        let (has_v4, has_v6) = prefixes_have_families(&prefixes);

        let peer_candidates = self.resolve_warp_wg_peer_candidates(&cfg, cancel).await?;
        let outer_dialer = build_dialer(
            &self.opts.dialer,
            Some(Arc::clone(&self.ctx.outbound_manager)),
            Some(self.ctx.dns_manager()),
        )
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

        let mut last_err = None;
        let max_attempts = if verify_handshake {
            peer_candidates.len().min(3)
        } else {
            1
        };

        for &peer_sa in peer_candidates.iter().take(max_attempts) {
            if cancel.is_cancelled() {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
            }
            let mut dev_cfg = DeviceConfig {
                private_key: cfg.private_key.clone(),
                address: addrs.clone(),
                mtu: if self.opts.mtu == 0 {
                    1280
                } else {
                    self.opts.mtu as usize
                },
                peers: vec![PeerConfig {
                    public_key: peer_pk.clone(),
                    preshared_key: String::new(),
                    endpoint: format_socket_addr_endpoint(peer_sa),
                    allowed_ips: vec!["0.0.0.0/0".into(), "::/0".into()],
                    persistent_keepalive_interval: 25,
                }],
                ..Default::default()
            };
            if let Some(ref awg) = self.opts.awg {
                apply_awg_fields(&mut dev_cfg, awg);
            } else if use_awg || !self.opts.noise.is_empty() {
                dev_cfg.jc = 4;
                dev_cfg.jmin = 40;
                dev_cfg.jmax = 70;
            }
            let ipc = gen_ipc_string(&dev_cfg)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            let bind = Arc::new(SingDialerBind::new(
                Arc::clone(&outer_dialer),
                Socksaddr::from_socket_addr(peer_sa),
            ));
            let d = AwgStreamDialer::with_bind(
                AwgDialerOptions {
                    ipc,
                    prefixes: prefixes.clone(),
                    mtu: dev_cfg.mtu as u32,
                    dns: self.opts.fallback_address.to_vec(),
                },
                bind,
            )
            .await?;

            if !verify_handshake {
                log.info(format!(
                    "started WARP {} tunnel (peer={peer_sa}, detour={:?})",
                    if use_awg { "AmneziaWG" } else { "WireGuard" },
                    self.opts.dialer.detour
                ));
                let arc = Arc::new(d);
                let dyn_d: Arc<dyn Dialer> = Arc::clone(&arc) as Arc<dyn Dialer>;
                return Ok((arc, dyn_d, has_v4, has_v6));
            }

            // In `auto` or scanner mode, verify end-to-end tunnel reachability so blackholed UDP
            // never falsely beats working MASQUE HTTP/2!
            let probe_target = if has_v4 {
                Socksaddr::from_socket_addr(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                    80,
                ))
            } else {
                Socksaddr::from_socket_addr(SocketAddr::new(
                    IpAddr::V6("2606:4700:4700::1111".parse().expect("valid v6")),
                    80,
                ))
            };
            let probe_tok = cancel.child();
            match tokio::time::timeout(
                Duration::from_millis(2500),
                d.dial_stream(&probe_tok, &probe_target),
            )
            .await
            {
                Ok(Ok(mut stream)) => {
                    let _ = stream.shutdown().await;
                    log.info(format!(
                        "verified WARP {} tunnel end-to-end (peer={peer_sa})",
                        if use_awg { "AmneziaWG" } else { "WireGuard" }
                    ));
                    let arc = Arc::new(d);
                    let dyn_d: Arc<dyn Dialer> = Arc::clone(&arc) as Arc<dyn Dialer>;
                    return Ok((arc, dyn_d, has_v4, has_v6));
                }
                Ok(Err(e)) => {
                    let _ = d.close().await;
                    last_err = Some(e);
                }
                Err(_) => {
                    let _ = d.close().await;
                    last_err = Some(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("WARP WireGuard handshake probe timed out ({peer_sa})"),
                    ));
                }
            }
        }

        Err(last_err.unwrap_or_else(|| io::Error::other("WARP WireGuard failed")))
    }

    async fn open_masque_backend(
        &self,
        cancel: &CancelToken,
    ) -> io::Result<Arc<WarpMasqueBackend>> {
        let profile = self.load_or_register_masque(cancel).await?;
        let wm = self.opts.masque.clone().unwrap_or_default();
        let backend = WarpMasqueBackend::build(
            self.tag.clone(),
            &self.ctx,
            &self.opts.dialer,
            &self.opts.server,
            &wm.server_name,
            &wm.vhttp,
            wm.use_ipv6,
            self.opts.mtu,
            &wm.tls,
            &profile,
        )
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let _ = backend.ensure_active(cancel).await?;
        Ok(backend)
    }

    async fn ensure_backend(&self, caller_cancel: &CancelToken) -> io::Result<()> {
        if self.backend.read().is_some() {
            return Ok(());
        }
        if self.lifecycle_cancel.is_cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "warp endpoint closed",
            ));
        }
        let _g = tokio::select! {
            _ = caller_cancel.cancelled() => {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
            }
            _ = self.lifecycle_cancel.cancelled() => {
                return Err(io::Error::new(io::ErrorKind::NotConnected, "warp endpoint closed"));
            }
            guard = self.init_lock.lock() => guard,
        };
        if self.backend.read().is_some() {
            return Ok(());
        }

        // Run device registration & tunnel selection under the endpoint's own lifecycle token
        // (`endpoint_warp.go` `w.current.done` parity) so one cancelled DNS/HTTP request never
        // aborts an in-flight WARP startup for the rest of the box.
        let session_cancel = self.lifecycle_cancel.child();
        let cancel = &session_cancel;

        self.starting.store(true, Ordering::Release);
        let log = self
            .ctx
            .logger
            .with_tag(format!("endpoint/warp[{}]", self.tag));

        if !self.opts.dialer.detour.trim().is_empty() {
            self.wait_for_detour_ready(&self.opts.dialer.detour, cancel)
                .await;
        }

        let build_res: io::Result<WarpActiveBackend> = match self.mode {
            WarpMode::Masque => self
                .open_masque_backend(cancel)
                .await
                .map(WarpActiveBackend::Masque),
            WarpMode::WireGuard => self
                .open_wg_backend(false, self.opts.scanner.as_ref().is_some_and(|s| s.enabled), cancel)
                .await
                .map(|(dialer, dialer_dyn, has_v4, has_v6)| WarpActiveBackend::WireGuard {
                    dialer,
                    dialer_dyn,
                    has_v4,
                    has_v6,
                }),
            WarpMode::Awg => self
                .open_wg_backend(true, self.opts.scanner.as_ref().is_some_and(|s| s.enabled), cancel)
                .await
                .map(|(dialer, dialer_dyn, has_v4, has_v6)| WarpActiveBackend::WireGuard {
                    dialer,
                    dialer_dyn,
                    has_v4,
                    has_v6,
                }),
            WarpMode::Auto => {
                let race_cancel = cancel.child();
                let m_tok = race_cancel.child();
                let w_tok = race_cancel.child();
                let masque_fut = self.open_masque_backend(&m_tok);
                let wg_fut = self.open_wg_backend(true, true, &w_tok);
                tokio::pin!(masque_fut);
                tokio::pin!(wg_fut);

                tokio::select! {
                    rm = &mut masque_fut => match rm {
                        Ok(m) => {
                            race_cancel.cancel();
                            log.info("WARP auto mode selected MASQUE tunnel");
                            Ok(WarpActiveBackend::Masque(m))
                        }
                        Err(em) => {
                            log.warn(format!("WARP auto mode MASQUE leg failed ({em}), waiting for AmneziaWG leg"));
                            match wg_fut.await {
                                Ok((dialer, dialer_dyn, has_v4, has_v6)) => {
                                    log.info("WARP auto mode selected AmneziaWG tunnel");
                                    Ok(WarpActiveBackend::WireGuard { dialer, dialer_dyn, has_v4, has_v6 })
                                }
                                Err(ew) => Err(io::Error::other(format!(
                                    "WARP auto mode failed (MASQUE: {em}; AmneziaWG: {ew})"
                                ))),
                            }
                        }
                    },
                    rw = &mut wg_fut => match rw {
                        Ok((dialer, dialer_dyn, has_v4, has_v6)) => {
                            race_cancel.cancel();
                            log.info("WARP auto mode selected AmneziaWG tunnel");
                            Ok(WarpActiveBackend::WireGuard { dialer, dialer_dyn, has_v4, has_v6 })
                        }
                        Err(ew) => {
                            log.warn(format!("WARP auto mode AmneziaWG leg failed ({ew}), waiting for MASQUE leg"));
                            match masque_fut.await {
                                Ok(m) => {
                                    log.info("WARP auto mode selected MASQUE tunnel");
                                    Ok(WarpActiveBackend::Masque(m))
                                }
                                Err(em) => Err(io::Error::other(format!(
                                    "WARP auto mode failed (AmneziaWG: {ew}; MASQUE: {em})"
                                ))),
                            }
                        }
                    }
                }
            }
        };

        self.starting.store(false, Ordering::Release);
        match build_res {
            Ok(active) => {
                *self.backend.write() = Some(active);
                self.last_err.set(None);
                Ok(())
            }
            Err(e) => {
                log.error(format!("WARP startup failed: {e}"));
                self.last_err.set(Some(e.to_string()));
                Err(e)
            }
        }
    }
}

#[async_trait]
impl Dialer for WarpEndpoint {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        self.ensure_backend(cancel).await?;
        let snapshot = self.backend.read().as_ref().map(|b| match b {
            WarpActiveBackend::WireGuard {
                dialer_dyn,
                has_v4,
                has_v6,
                ..
            } => (Some((Arc::clone(dialer_dyn), *has_v4, *has_v6)), None),
            WarpActiveBackend::Masque(m) => (None, Some(Arc::clone(m))),
        });
        match snapshot {
            Some((Some((d, has_v4, has_v6)), _)) => {
                dial_l3_stream(
                    self.l3_dns_ctx(),
                    &d,
                    has_v4,
                    has_v6,
                    &self.opts.fallback_address,
                    cancel,
                    destination,
                )
                .await
            }
            Some((_, Some(m))) => m.dial_stream(cancel, destination).await,
            _ => Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "warp not ready",
            )),
        }
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        self.ensure_backend(cancel).await?;
        let snapshot = self.backend.read().as_ref().map(|b| match b {
            WarpActiveBackend::WireGuard {
                dialer_dyn,
                has_v4,
                has_v6,
                ..
            } => (Some((Arc::clone(dialer_dyn), *has_v4, *has_v6)), None),
            WarpActiveBackend::Masque(m) => (None, Some(Arc::clone(m))),
        });
        match snapshot {
            Some((Some((d, has_v4, has_v6)), _)) => {
                listen_l3_packet(
                    self.l3_dns_ctx(),
                    &d,
                    has_v4,
                    has_v6,
                    &self.opts.fallback_address,
                    cancel,
                    destination,
                )
                .await
            }
            Some((_, Some(m))) => m.listen_packet(cancel, destination).await,
            _ => Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "warp not ready",
            )),
        }
    }
}

#[async_trait]
impl Lifecycle for WarpEndpoint {
    async fn start_stage(&self, stage: StartStage, _cancel: &CancelToken) -> io::Result<()> {
        if stage == StartStage::PostStart
            && !self.keep_idle.load(Ordering::Acquire)
            && !self.bg_started.swap(true, Ordering::AcqRel)
        {
            if let Some(me) = self.self_weak.lock().as_ref().and_then(Weak::upgrade) {
                let bg_cancel = self.lifecycle_cancel.child();
                tokio::spawn(async move {
                    let mut backoff = Duration::from_secs(1);
                    while !bg_cancel.is_cancelled() {
                        if me.ensure_backend(&bg_cancel).await.is_ok() {
                            break;
                        }
                        tokio::select! {
                            _ = bg_cancel.cancelled() => break,
                            _ = tokio::time::sleep(backoff) => {}
                        }
                        backoff = (backoff * 2).min(Duration::from_secs(30));
                    }
                });
            }
        }
        Ok(())
    }

    async fn close(&self) -> io::Result<()> {
        self.lifecycle_cancel.cancel();
        let taken = self.backend.write().take();
        match taken {
            Some(WarpActiveBackend::WireGuard { dialer, .. }) => dialer.close().await,
            Some(WarpActiveBackend::Masque(m)) => m.close().await,
            None => Ok(()),
        }
    }
}

#[async_trait]
impl Outbound for WarpEndpoint {
    fn outbound_type(&self) -> &str {
        TYPE_WARP
    }
    fn tag(&self) -> &str {
        &self.tag
    }
    fn networks(&self) -> &[String] {
        &self.networks
    }
    fn dependencies(&self) -> &[String] {
        &self.deps
    }
    fn status(&self) -> ProxyStatus {
        let st = self.tracker.status(self.backend.read().is_some());
        if st == ProxyStatus::Connecting && self.starting.load(Ordering::Acquire) {
            ProxyStatus::Searching
        } else {
            st
        }
    }
    fn status_error(&self) -> Option<String> {
        self.last_err.get()
    }
}

#[async_trait]
impl Endpoint for WarpEndpoint {
    fn on_demand(&self) -> bool {
        true
    }
    fn set_keep_idle_connections(&self, keep: bool) {
        self.keep_idle.store(keep, Ordering::Release);
    }
}

// ============================================================================
// 4. MasqueClientEndpoint & 5. MasqueServerEndpoint (`connect-ip` + `sing-tun`)
// ============================================================================

/// Translates a Hiddify `MASQUEOutboundOptions` config into a unified `MASQUEClientEndpointOptions`.
pub fn masque_outbound_to_client_endpoint(
    opts: &MASQUEOutboundOptions,
) -> MASQUEClientEndpointOptions {
    let raw_ep = opts
        .device
        .as_ref()
        .and_then(|d| {
            if opts.use_http2 {
                if opts.use_ipv6 && !d.endpoint_h2_v6.is_empty() {
                    Some(d.endpoint_h2_v6.as_str())
                } else if !d.endpoint_h2_v4.is_empty() {
                    Some(d.endpoint_h2_v4.as_str())
                } else {
                    None
                }
            } else if opts.use_ipv6 && !d.endpoint_v6.is_empty() {
                Some(d.endpoint_v6.as_str())
            } else if !d.endpoint_v4.is_empty() {
                Some(d.endpoint_v4.as_str())
            } else {
                None
            }
        })
        .unwrap_or("162.159.198.2:443");

    let sa = Socksaddr::parse(raw_ep);
    let sni = if !opts.server_name.is_empty() {
        opts.server_name.clone()
    } else {
        WARP_CONNECT_SNI.to_string()
    };

    MASQUEClientEndpointOptions {
        dialer: opts.dialer.clone(),
        server: ServerOptions {
            server: sa.host_str(),
            server_port: if sa.port == 0 { 443 } else { sa.port },
        },
        mtu: if opts.mtu == 0 { 1280 } else { opts.mtu },
        tls: Some(OutboundTLSOptions {
            enabled: true,
            server_name: sni,
            insecure: opts.tls.insecure,
            certificate_public_key_sha256: opts.tls.certificate_public_key_sha256.clone(),
            cipher_suites: opts.tls.cipher_suites.clone(),
            curve_preferences: opts.tls.curve_preferences.clone(),
            fragment: opts.tls.fragment,
            fragment_fallback_delay: opts.tls.fragment_fallback_delay,
            record_fragment: opts.tls.record_fragment,
            kernel_tx: opts.tls.kernel_tx,
            kernel_rx: opts.tls.kernel_rx,
            ech: opts.tls.ech.clone(),
            ..Default::default()
        }),
        path: DEFAULT_MASQUE_PATH.to_string(),
        headers: BTreeMap::new(),
        version: if opts.use_http2 || opts.vhttp == "h2" {
            2
        } else {
            3
        },
        disable_version_fallback: opts.use_http2 || !opts.vhttp.is_empty(),
        udp_timeout: opts.udp_timeout,
        on_demand: true,
        ..Default::default()
    }
}

struct ActiveMasqueClient {
    conn: ConnectIpConn,
    stack: ClientUserspaceStack,
    quic_sock: Option<Arc<QuicPacketSocket>>,
    cancel: CancelToken,
    alive: Arc<AtomicBool>,
}

pub struct MasqueClientEndpoint {
    tag: String,
    networks: Vec<String>,
    deps: Vec<String>,
    opts: MASQUEClientEndpointOptions,
    ctx: ProtocolContext,
    dialer: Arc<dyn Dialer>,
    tls_h2: Option<Arc<dyn TlsClientConnector>>,
    quic_cfg: rustls::ClientConfig,
    active: RwLock<Option<Arc<ActiveMasqueClient>>>,
    init_lock: AsyncMutex<()>,
    keep_idle: AtomicBool,
    tracker: StatusTracker,
    last_err: LastError,
}

impl MasqueClientEndpoint {
    pub fn from_masque_outbound(
        tag: String,
        opts: &MASQUEOutboundOptions,
        ctx: &ProtocolContext,
    ) -> Result<Arc<dyn Endpoint>, String> {
        // Standalone `type: "masque"` outbounds in Hiddify are Cloudflare WARP MASQUE tunnels
        // (`protocol/masque/outbound.go`), either carrying `device` or enrolling via `profile`!
        let warp_opts = WARPEndpointOptions {
            dialer: opts.dialer.clone(),
            mode: "masque".into(),
            mtu: if opts.mtu == 0 { 1280 } else { opts.mtu },
            profile: opts.profile.clone(),
            unique_identifier: if opts.unique_identifier.is_empty() {
                tag.clone()
            } else {
                opts.unique_identifier.clone()
            },
            scanner: opts.scanner.clone(),
            masque: Some(sing_box_option::protocol::WARPMASQUEOptions {
                enabled: true,
                tls: opts.tls.clone(),
                use_ipv6: opts.use_ipv6,
                udp_keepalive_period: opts.udp_keepalive_period,
                udp_initial_packet_size: opts.udp_initial_packet_size,
                reconnect_delay: opts.reconnect_delay,
                vhttp: if opts.use_http2 {
                    "h2".into()
                } else {
                    opts.vhttp.clone()
                },
                server_name: opts.server_name.clone(),
                device: opts.device.clone(),
            }),
            ..Default::default()
        };
        let ep = WarpEndpoint::from_options(tag, &warp_opts, ctx)?;
        Ok(ep)
    }

    pub fn from_options(
        tag: String,
        opts: &MASQUEClientEndpointOptions,
        ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        if opts.server.server.is_empty() {
            return Err("masque-client: missing server".into());
        }
        let deps = if opts.dialer.detour.is_empty() {
            Vec::new()
        } else {
            vec![opts.dialer.detour.clone()]
        };
        let dialer = build_dialer(
            &opts.dialer,
            Some(Arc::clone(&ctx.outbound_manager)),
            Some(ctx.dns_manager()),
        )?;
        let sni = opts
            .tls
            .as_ref()
            .filter(|t| !t.server_name.is_empty())
            .map(|t| t.server_name.as_str())
            .unwrap_or(&opts.server.server);
        let tls_h2 = if let Some(ref t) = opts.tls {
            let mut patched = t.clone();
            if patched.alpn.is_empty() {
                patched.alpn = vec!["h2".to_string()].into();
            }
            build_client_tls(sni, &patched)?
        } else {
            None
        };
        let quic_cfg = build_rustls_quic_client(opts.tls.as_ref(), &[H3_ALPN])?;

        Ok(Arc::new(Self {
            tag,
            networks: vec!["tcp".into(), "udp".into()],
            deps,
            opts: opts.clone(),
            ctx: ctx.clone(),
            dialer,
            tls_h2,
            quic_cfg,
            active: RwLock::new(None),
            init_lock: AsyncMutex::new(()),
            keep_idle: AtomicBool::new(false),
            tracker: StatusTracker::new(),
            last_err: LastError::new(),
        }))
    }

    fn build_headers(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        if !self.opts.username.is_empty() || !self.opts.password.is_empty() {
            let token =
                BASE64_STD.encode(format!("{}:{}", self.opts.username, self.opts.password));
            out.push(("proxy-authorization".into(), format!("Basic {token}")));
        }
        for (k, vals) in &self.opts.headers {
            for v in vals.iter() {
                out.push((k.clone(), v.clone()));
            }
        }
        out
    }

    async fn connect_session(
        &self,
        cancel: &CancelToken,
    ) -> io::Result<(ConnectIpConn, Option<Arc<QuicPacketSocket>>)> {
        let port = if self.opts.server.server_port == 0 {
            443
        } else {
            self.opts.server.server_port
        };
        let sni = self
            .opts
            .tls
            .as_ref()
            .filter(|t| !t.server_name.is_empty())
            .map(|t| t.server_name.as_str())
            .unwrap_or(&self.opts.server.server);
        let path = if self.opts.path.is_empty() {
            DEFAULT_MASQUE_PATH
        } else {
            self.opts.path.as_str()
        };
        let uri = format!("https://{sni}:{port}{path}");
        let template = MasqueTemplate::parse(&uri)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let headers = self.build_headers();
        let dest = Socksaddr::parse(&format!("{}:{port}", self.opts.server.server));

        if self.opts.version != 2 {
            let h3_res: io::Result<(ConnectIpConn, Arc<QuicPacketSocket>)> = async {
                let pkt_conn = self.dialer.listen_packet(cancel, &dest).await?;
                let qsock = QuicPacketSocket::new(cancel, pkt_conn, Some(dest.clone()), None, None);
                let ep = qsock
                    .clone()
                    .into_endpoint(quinn::EndpointConfig::default(), None)?;
                let quic_crypto =
                    quinn::crypto::rustls::QuicClientConfig::try_from(self.quic_cfg.clone())
                        .map_err(|e| io::Error::other(e.to_string()))?;
                let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
                let mut tp = quinn::TransportConfig::default();
                tp.datagram_receive_buffer_size(Some(1024 * 1024));
                tp.keep_alive_interval(Some(Duration::from_secs(15)));
                client_cfg.transport_config(Arc::new(tp));

                let remote_sa = qsock.remote_socket_addr_for(&dest);
                let connecting = ep
                    .connect_with(client_cfg, remote_sa, sni)
                    .map_err(|e| io::Error::other(e.to_string()))?;
                let qconn = match connecting.await {
                    Ok(c) => c,
                    Err(e) => {
                        qsock.close();
                        return Err(io::Error::other(e.to_string()));
                    }
                };
                let h3_cli = H3ClientConn::new(qconn).await.inspect_err(|_| qsock.close())?;
                let (conn, _) = dial_h3(&h3_cli, &template, "connect-ip", &headers, true)
                    .await
                    .map_err(|e| {
                        qsock.close();
                        io::Error::other(e.to_string())
                    })?;
                Ok((conn, qsock))
            }
            .await;

            match h3_res {
                Ok((conn, qsock)) => return Ok((conn, Some(qsock))),
                Err(e) if self.opts.disable_version_fallback => return Err(e),
                Err(_) => {}
            }
        }

        // HTTP/2 CONNECT-IP fallback (or primary when `version == 2`)
        let tcp = self.dialer.dial_stream(cancel, &dest).await?;
        let tls_stream: BoxStream = if let Some(ref tls) = self.tls_h2 {
            Box::new(TlsIoAdapter(tls.connect(cancel, tcp).await?))
        } else {
            tcp
        };
        let (conn, _) = dial_h2(tls_stream, &template, &headers)
            .await
            .map_err(|e| io::Error::other(e.to_string()))?;
        Ok((conn, None))
    }

    async fn ensure_active(&self, cancel: &CancelToken) -> io::Result<Arc<ActiveMasqueClient>> {
        let fast = { self.active.read().clone() };
        if let Some(a) = fast {
            if a.alive.load(Ordering::Acquire) {
                return Ok(a);
            }
        }
        let _g = self.init_lock.lock().await;
        let existing = { self.active.read().clone() };
        if let Some(a) = existing {
            if a.alive.load(Ordering::Acquire) {
                return Ok(a);
            }
            a.cancel.cancel();
            if let Some(ref qs) = a.quic_sock {
                qs.close();
            }
            let _ = a.conn.close().await;
            a.stack.close();
            *self.active.write() = None;
        }
        let (conn, quic_sock) = match self.connect_session(cancel).await {
            Ok(c) => c,
            Err(e) => {
                self.last_err.set(Some(e.to_string()));
                return Err(e);
            }
        };

        if quic_sock.is_some() && !self.opts.advertise_routes.is_empty() {
            let routes: Vec<MasqueIpRoute> = self
                .opts
                .advertise_routes
                .iter()
                .map(|net| MasqueIpRoute {
                    start_ip: net.network(),
                    end_ip: net.broadcast(),
                    ip_protocol: 0,
                })
                .collect();
            let _ = conn.advertise_route(&routes).await;
        }

        let assigned = if quic_sock.is_some() {
            tokio::time::timeout(Duration::from_millis(250), conn.local_prefixes())
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let tun_prefixes: Vec<TunIpPrefix> = assigned
            .iter()
            .filter_map(|p| TunIpPrefix::new(p.addr(), p.prefix_len()).ok())
            .collect();

        let stack = ClientUserspaceStack::open(&tun_prefixes, self.opts.mtu)?;
        let session_cancel = CancelToken::new();
        let alive = Arc::new(AtomicBool::new(true));

        let tun_tx = stack.remote_tun();
        let conn_tx = conn.clone();
        let cancel_tx = session_cancel.child();
        let alive_tx = Arc::clone(&alive);
        let end_tx = session_cancel.clone();
        tokio::spawn(async move {
            while !cancel_tx.is_cancelled() {
                let Ok(mut pkt) = read_one_from_memory_tun(&tun_tx, &cancel_tx).await else {
                    break;
                };
                match conn_tx.write_packet(&mut pkt).await {
                    Ok(Some(icmp_too_big)) => {
                        let _ = tun_tx.send_outbound_packets(&[icmp_too_big.as_slice()]);
                    }
                    Ok(None) => {}
                    Err(_) => break,
                }
            }
            alive_tx.store(false, Ordering::Release);
            end_tx.cancel();
        });

        let tun_rx = stack.remote_tun();
        let conn_rx = conn.clone();
        let cancel_rx = session_cancel.child();
        let alive_rx = Arc::clone(&alive);
        let end_rx = session_cancel.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            while !cancel_rx.is_cancelled() {
                let read_res = tokio::select! {
                    _ = cancel_rx.cancelled() => break,
                    r = conn_rx.read_packet(&mut buf, true) => r,
                };
                match read_res {
                    Ok(n) if n > 0 => {
                        if tun_rx.send_outbound_packets(&[&buf[..n]]).is_err() {
                            break;
                        }
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
            alive_rx.store(false, Ordering::Release);
            end_rx.cancel();
        });

        let arc = Arc::new(ActiveMasqueClient {
            conn,
            stack,
            quic_sock,
            cancel: session_cancel,
            alive,
        });
        *self.active.write() = Some(Arc::clone(&arc));
        self.last_err.set(None);
        Ok(arc)
    }
}

#[async_trait]
impl Dialer for MasqueClientEndpoint {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        let a = self.ensure_active(cancel).await?;
        a.stack
            .dial_resolved_stream(Some(&self.ctx), &[], cancel, destination)
            .await
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        let a = self.ensure_active(cancel).await?;
        a.stack
            .listen_resolved_packet(Some(&self.ctx), &[], cancel, destination)
            .await
    }
}

#[async_trait]
impl Lifecycle for MasqueClientEndpoint {
    async fn start_stage(&self, stage: StartStage, cancel: &CancelToken) -> io::Result<()> {
        if stage == StartStage::PostStart
            && (!self.opts.on_demand || self.keep_idle.load(Ordering::Acquire))
        {
            let _ = self.ensure_active(cancel).await?;
        }
        Ok(())
    }

    async fn close(&self) -> io::Result<()> {
        let taken = self.active.write().take();
        if let Some(a) = taken {
            a.alive.store(false, Ordering::Release);
            a.cancel.cancel();
            if let Some(ref qs) = a.quic_sock {
                qs.close();
            }
            let _ = a.conn.close().await;
            a.stack.close();
        }
        Ok(())
    }
}

#[async_trait]
impl Outbound for MasqueClientEndpoint {
    fn outbound_type(&self) -> &str {
        TYPE_MASQUE_CLIENT
    }
    fn tag(&self) -> &str {
        &self.tag
    }
    fn networks(&self) -> &[String] {
        &self.networks
    }
    fn dependencies(&self) -> &[String] {
        &self.deps
    }
    fn status(&self) -> ProxyStatus {
        self.tracker.status(
            self.active
                .read()
                .as_ref()
                .is_some_and(|a| a.alive.load(Ordering::Acquire)),
        )
    }
    fn status_error(&self) -> Option<String> {
        self.last_err.get()
    }
}

#[async_trait]
impl Endpoint for MasqueClientEndpoint {
    fn on_demand(&self) -> bool {
        self.opts.on_demand
    }
    fn set_keep_idle_connections(&self, keep: bool) {
        self.keep_idle.store(keep, Ordering::Release);
    }
}

pub struct MasqueServerEndpoint {
    tag: String,
    networks: Vec<String>,
    opts: MASQUEServerEndpointOptions,
    tls_cfg: rustls::ServerConfig,
    prefixes: Vec<TunIpPrefix>,
    ctx: ProtocolContext,
    state: RwLock<Option<(quinn::Endpoint, Arc<ServerUserspaceStack>, CancelToken)>>,
}

impl MasqueServerEndpoint {
    pub fn from_options(
        tag: String,
        opts: &MASQUEServerEndpointOptions,
        ctx: ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        let tls = opts
            .tls
            .as_ref()
            .ok_or_else(|| "masque-server requires tls".to_string())?;
        let tls_cfg = build_rustls_quic_server(Some(tls), &[H3_ALPN])?;
        let mut prefixes = Vec::new();
        for net in opts.address.iter() {
            prefixes.push(ipnet_to_tun_prefix(*net)?);
        }
        Ok(Arc::new(Self {
            tag,
            networks: vec!["tcp".into(), "udp".into()],
            opts: opts.clone(),
            tls_cfg,
            prefixes,
            ctx,
            state: RwLock::new(None),
        }))
    }
}

#[async_trait]
impl Dialer for MasqueServerEndpoint {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        let stack = self
            .state
            .read()
            .as_ref()
            .map(|(_, s, _)| Arc::clone(s))
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "masque-server closed"))?;
        stack
            .dial_resolved_stream(Some(&self.ctx), cancel, destination)
            .await
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        let stack = self
            .state
            .read()
            .as_ref()
            .map(|(_, s, _)| Arc::clone(s))
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "masque-server closed"))?;
        stack
            .listen_resolved_packet(Some(&self.ctx), cancel, destination)
            .await
    }
}

#[async_trait]
impl Lifecycle for MasqueServerEndpoint {
    async fn start_stage(&self, stage: StartStage, _cancel: &CancelToken) -> io::Result<()> {
        if stage != StartStage::Start {
            return Ok(());
        }
        let udp = bind_udp_socket(&self.opts.listen).await?.into_std()?;
        let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(self.tls_cfg.clone())
            .map_err(|e| io::Error::other(e.to_string()))?;
        let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
        let mut tp = quinn::TransportConfig::default();
        tp.datagram_receive_buffer_size(Some(1024 * 1024));
        server_cfg.transport_config(Arc::new(tp));

        let ep = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(server_cfg),
            udp,
            Arc::new(quinn::TokioRuntime),
        )?;

        let stack = Arc::new(ServerUserspaceStack::open(
            TYPE_MASQUE_SERVER,
            &self.tag,
            &self.prefixes,
            self.opts.mtu,
            &self.ctx,
        )?);
        let cancel = CancelToken::new();
        let ep_bg = ep.clone();
        let stack_bg = Arc::clone(&stack);
        let cancel_bg = cancel.child();
        let assign_addrs: Vec<MasqueIpPrefix> = self
            .opts
            .address
            .iter()
            .filter_map(|n| MasqueIpPrefix::new(n.addr(), n.prefix_len()).ok())
            .collect();

        tokio::spawn(async move {
            while !cancel_bg.is_cancelled() {
                let incoming = tokio::select! {
                    _ = cancel_bg.cancelled() => break,
                    inc = ep_bg.accept() => inc,
                };
                let Some(incoming) = incoming else { break };
                let stack_sess = Arc::clone(&stack_bg);
                let cancel_sess = cancel_bg.child();
                let addrs_sess = assign_addrs.clone();
                tokio::spawn(async move {
                    let Ok(qconn) = incoming.await else { return };
                    let Ok(h3_srv) = H3ServerConn::new(qconn).await else {
                        return;
                    };
                    while let Ok(Some(req)) = h3_srv.accept_request().await {
                        let Ok(conn) = req.accept(&[]).await else {
                            continue;
                        };
                        if !addrs_sess.is_empty() {
                            let _ = conn.assign_addresses(&addrs_sess).await;
                        }
                        let tun_rx = stack_sess.remote_tun();
                        let conn_rx = conn.clone();
                        let c_rx = cancel_sess.child();
                        tokio::spawn(async move {
                            let mut buf = vec![0u8; 65536];
                            while !c_rx.is_cancelled() {
                                match conn_rx.read_packet(&mut buf, true).await {
                                    Ok(n) if n > 0 => {
                                        if tun_rx.send_outbound_packets(&[&buf[..n]]).is_err() {
                                            break;
                                        }
                                    }
                                    Ok(_) => {}
                                    Err(_) => break,
                                }
                            }
                        });
                        let tun_tx = stack_sess.remote_tun();
                        let conn_tx = conn.clone();
                        let c_tx = cancel_sess.child();
                        tokio::spawn(async move {
                            while !c_tx.is_cancelled() {
                                let Ok(mut pkt) = read_one_from_memory_tun(&tun_tx, &c_tx).await
                                else {
                                    break;
                                };
                                if conn_tx.write_packet(&mut pkt).await.is_err() {
                                    break;
                                }
                            }
                        });
                    }
                });
            }
        });

        *self.state.write() = Some((ep, stack, cancel));
        Ok(())
    }

    async fn close(&self) -> io::Result<()> {
        let taken = self.state.write().take();
        if let Some((ep, stack, cancel)) = taken {
            cancel.cancel();
            ep.close(0u32.into(), b"closing");
            stack.close();
        }
        Ok(())
    }
}

#[async_trait]
impl Outbound for MasqueServerEndpoint {
    fn outbound_type(&self) -> &str {
        TYPE_MASQUE_SERVER
    }
    fn tag(&self) -> &str {
        &self.tag
    }
    fn networks(&self) -> &[String] {
        &self.networks
    }
}

#[async_trait]
impl Endpoint for MasqueServerEndpoint {}

// ============================================================================
// 6. OpenVpnClientEndpoint & 7. OpenVpnServerEndpoint (`sing-openvpn`)
// ============================================================================

fn material_from_lines_or_path(lines: &[String], path: &str) -> OvpnMaterial {
    if !lines.is_empty() {
        OvpnMaterial::from_content(lines.join("\n").into_bytes())
    } else if !path.is_empty() {
        OvpnMaterial::from_path(path.to_string())
    } else {
        OvpnMaterial::default()
    }
}

fn parse_key_direction(dir: &str) -> i32 {
    match dir.trim() {
        "0" => 0,
        "1" => 1,
        _ => -1,
    }
}

pub struct OpenVpnClientEndpoint {
    tag: String,
    networks: Vec<String>,
    deps: Vec<String>,
    opts: OpenVPNClientEndpointOptions,
    state: RwLock<Option<(OvpnAsyncClient, Arc<ClientUserspaceStack>, CancelToken)>>,
    preferred_nets: RwLock<Vec<IpNet>>,
    preferred_domains: RwLock<Vec<String>>,
    init_lock: AsyncMutex<()>,
    keep_idle: AtomicBool,
    tracker: StatusTracker,
    last_err: LastError,
}

impl OpenVpnClientEndpoint {
    pub fn from_options(
        tag: String,
        opts: &OpenVPNClientEndpointOptions,
        _ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        let deps = if opts.dialer.detour.is_empty() {
            Vec::new()
        } else {
            vec![opts.dialer.detour.clone()]
        };
        Ok(Arc::new(Self {
            tag,
            networks: vec!["tcp".into(), "udp".into()],
            deps,
            opts: opts.clone(),
            state: RwLock::new(None),
            preferred_nets: RwLock::new(opts.routes.to_vec()),
            preferred_domains: RwLock::new(Vec::new()),
            init_lock: AsyncMutex::new(()),
            keep_idle: AtomicBool::new(false),
            tracker: StatusTracker::new(),
            last_err: LastError::new(),
        }))
    }

    async fn ensure_started(&self, cancel: &CancelToken) -> io::Result<Arc<ClientUserspaceStack>> {
        if let Some((_, ref s, _)) = *self.state.read() {
            return Ok(Arc::clone(s));
        }
        let _g = self.init_lock.lock().await;
        if let Some((_, ref s, _)) = *self.state.read() {
            return Ok(Arc::clone(s));
        }

        let proto = if self.opts.network.is_empty() {
            "udp".to_string()
        } else {
            self.opts.network.clone()
        };
        let mut remotes = Vec::new();
        for r in &self.opts.servers {
            remotes.push(OvpnRemote {
                host: r.server.clone(),
                port: if r.server_port == 0 {
                    1194
                } else {
                    r.server_port
                },
                protocol: if r.network.is_empty() {
                    proto.clone()
                } else {
                    r.network.clone()
                },
            });
        }
        if remotes.is_empty() && !self.opts.server.server.is_empty() {
            remotes.push(OvpnRemote {
                host: self.opts.server.server.clone(),
                port: if self.opts.server.server_port == 0 {
                    1194
                } else {
                    self.opts.server.server_port
                },
                protocol: proto.clone(),
            });
        }

        let mut tls_opts = OvpnClientTls::default();
        if let Some(ref t) = self.opts.tls {
            tls_opts.certificate_authority =
                material_from_lines_or_path(&t.certificate, &t.certificate_path);
            tls_opts.certificate =
                material_from_lines_or_path(&t.client_certificate, &t.client_certificate_path);
            tls_opts.key = material_from_lines_or_path(&t.client_key, &t.client_key_path);
            tls_opts.verify_x509_name = t.server_name.clone();
            tls_opts.verify_x509_type = t.server_name_type.clone();
            tls_opts.peer_fingerprint = t.peer_fingerprint.to_vec();
            tls_opts.crl_verify = t.crl_path.clone();
            tls_opts.remote_certificate_ku = t.remote_certificate_ku.to_vec();
            tls_opts.remote_certificate_eku = t.remote_certificate_eku.clone();
            tls_opts.remote_certificate_tls = t.remote_certificate_tls.clone();
            tls_opts.ns_certificate_type = t.ns_certificate_type.clone();
            tls_opts.version_min = t.version_min.clone();
            tls_opts.version_max = t.version_max.clone();
            tls_opts.certificate_profile = t.certificate_profile.clone();
            tls_opts.cipher = t.cipher.clone();
            tls_opts.groups = t.groups.clone();
            if let Some(ref cw) = t.control_wrap {
                let mat = material_from_lines_or_path(&cw.key, &cw.key_path);
                match cw.wrap_type.as_str() {
                    "tls-auth" | "auth" => tls_opts.auth = mat,
                    "tls-crypt-v2" | "crypt-v2" => tls_opts.crypt_v2 = mat,
                    _ => tls_opts.crypt = mat,
                }
            }
        }

        let mut local_addr = Vec::new();
        let mut tun_prefixes = Vec::new();
        for net in self.opts.address.iter() {
            if let Ok(op) = OvpnIpPrefix::new(net.addr(), net.prefix_len()) {
                local_addr.push(op);
            }
            if let Ok(tp) = ipnet_to_tun_prefix(*net) {
                tun_prefixes.push(tp);
            }
        }
        let routes: Vec<OvpnTunnelRoute> = self
            .opts
            .routes
            .iter()
            .filter_map(|n| {
                OvpnIpPrefix::new(n.addr(), n.prefix_len())
                    .ok()
                    .map(|prefix| OvpnTunnelRoute {
                        prefix,
                        gateway: self.opts.route_gateway,
                        metric: self.opts.route_metric,
                    })
            })
            .collect();

        let ovpn_opts = OvpnClientOptions {
            mode: if self.opts.mode.is_empty() {
                "tls".into()
            } else {
                self.opts.mode.clone()
            },
            transport: OvpnClientTransport {
                remotes,
                remote_random: self.opts.remote_random,
                protocol: proto,
                explicit_exit_notify: self.opts.explicit_exit_notify,
                ..Default::default()
            },
            data_channel: OvpnClientData {
                mtu: self.opts.mtu,
                mss_fix: self.opts.mss_fix,
                mss_fix_disabled: self.opts.mss_fix_disabled,
                mss_fix_mode: self.opts.mss_fix_mode.clone(),
                fragment: self.opts.fragment,
                cipher: self.opts.cipher.clone(),
                ciphers: self.opts.data_ciphers.to_vec(),
                fallback_cipher: self.opts.data_ciphers_fallback.clone(),
                auth: self.opts.auth.clone(),
                compression: self.opts.compression.clone(),
                compression_lzo: self.opts.compression_lzo.clone(),
                allow_compression: self.opts.allow_compression.clone(),
                replay_window: self.opts.replay_window,
                replay_window_time: self
                    .opts
                    .replay_window_time
                    .as_duration()
                    .unwrap_or_default(),
            },
            tls: tls_opts,
            authentication: OvpnClientAuth {
                username: self.opts.username.clone(),
                password: self.opts.password.clone(),
                auth_retry: self.opts.auth_retry.clone(),
                static_challenge: self.opts.static_challenge.clone(),
                static_challenge_echo: self.opts.static_challenge_echo,
            },
            pull: OvpnClientPull {
                enabled: !self.opts.route_no_pull,
                filters: self
                    .opts
                    .pull_filters
                    .iter()
                    .map(|f| OvpnPullFilter {
                        action: f.action.clone(),
                        text: f.text.clone(),
                    })
                    .collect(),
                route_no_pull: self.opts.route_no_pull,
            },
            tunnel: OvpnClientTunnel {
                topology: self.opts.topology.clone(),
                redirect_gateway: self.opts.redirect_gateway,
                redirect_gateway_flags: self.opts.redirect_gateway_flags.to_vec(),
                redirect_private: self.opts.redirect_private,
                route_metric: self.opts.route_metric,
                block_ipv6: self.opts.block_ipv6,
                route_gateway: self.opts.route_gateway,
                routes,
                local_address: local_addr,
                vpn_gateway: self.opts.peer_address,
                vpn_gateway_ipv6: self.opts.peer_address_ipv6,
                ..Default::default()
            },
            timing: OvpnClientTiming {
                renegotiation_interval: self
                    .opts
                    .renegotiate_interval
                    .as_duration()
                    .unwrap_or_default(),
                renegotiation_disabled: self.opts.renegotiate_disabled,
                renegotiation_bytes: self.opts.renegotiate_bytes,
                renegotiation_packets: self.opts.renegotiate_packets,
                ping_interval: self
                    .opts
                    .ping_interval
                    .as_duration()
                    .unwrap_or_default(),
                ping_restart: self.opts.ping_restart.as_duration().unwrap_or_default(),
                ping_restart_disabled: self.opts.ping_restart_disabled,
                tls_timeout: self.opts.tls_timeout.as_duration().unwrap_or_default(),
                hand_window: self
                    .opts
                    .handshake_window
                    .as_duration()
                    .unwrap_or_default(),
            },
            static_key: material_from_lines_or_path(
                &self.opts.static_key,
                &self.opts.static_key_path,
            ),
            key_direction: parse_key_direction(&self.opts.key_direction),
            ..Default::default()
        };

        let raw_client = new_ovpn_client(ovpn_opts).map_err(|e| {
            let msg = e.to_string();
            self.last_err.set(Some(msg.clone()));
            io::Error::other(msg)
        })?;
        let async_cli = OvpnAsyncClient::new(raw_client);
        async_cli.wait_ready(cancel).await.map_err(|e| {
            let msg = e.to_string();
            self.last_err.set(Some(msg.clone()));
            io::Error::other(msg)
        })?;

        let stack = Arc::new(ClientUserspaceStack::open(&tun_prefixes, self.opts.mtu)?);
        let sess_cancel = CancelToken::new();

        let tun_tx = stack.remote_tun();
        let cli_tx = async_cli.clone();
        let c_tx = sess_cancel.child();
        tokio::spawn(async move {
            while !c_tx.is_cancelled() {
                let Ok(pkt) = read_one_from_memory_tun(&tun_tx, &c_tx).await else {
                    break;
                };
                let pbuf = PacketBuf::from_slice_with_headroom(64, &pkt, 64);
                if cli_tx.write_data_packets(vec![pbuf]).is_err() {
                    break;
                }
            }
        });

        let tun_rx = stack.remote_tun();
        let cli_rx = async_cli.clone();
        let c_rx = sess_cancel.child();
        tokio::spawn(async move {
            while !c_rx.is_cancelled() {
                let Ok(pkts) = cli_rx.read_data_packets(&c_rx).await else {
                    break;
                };
                let slices: Vec<&[u8]> = pkts.iter().map(PacketBuf::as_slice).collect();
                if !slices.is_empty() && tun_rx.send_outbound_packets(&slices).is_err() {
                    break;
                }
            }
        });

        *self.state.write() = Some((async_cli, Arc::clone(&stack), sess_cancel));
        self.last_err.set(None);
        Ok(stack)
    }
}

#[async_trait]
impl Dialer for OpenVpnClientEndpoint {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        let s = self.ensure_started(cancel).await?;
        s.dial_resolved_stream(None, &[], cancel, destination).await
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        let s = self.ensure_started(cancel).await?;
        s.listen_resolved_packet(None, &[], cancel, destination)
            .await
    }
}

#[async_trait]
impl Lifecycle for OpenVpnClientEndpoint {
    async fn start_stage(&self, stage: StartStage, cancel: &CancelToken) -> io::Result<()> {
        if stage == StartStage::Start
            && (!self.opts.on_demand || self.keep_idle.load(Ordering::Acquire))
        {
            let _ = self.ensure_started(cancel).await?;
        }
        Ok(())
    }

    async fn close(&self) -> io::Result<()> {
        let taken = self.state.write().take();
        if let Some((cli, stack, cancel)) = taken {
            cancel.cancel();
            let _ = cli.close().await;
            stack.close();
        }
        Ok(())
    }
}

#[async_trait]
impl Outbound for OpenVpnClientEndpoint {
    fn outbound_type(&self) -> &str {
        TYPE_OPENVPN_CLIENT
    }
    fn tag(&self) -> &str {
        &self.tag
    }
    fn networks(&self) -> &[String] {
        &self.networks
    }
    fn dependencies(&self) -> &[String] {
        &self.deps
    }
    fn status(&self) -> ProxyStatus {
        self.tracker.status(self.state.read().is_some())
    }
    fn status_error(&self) -> Option<String> {
        self.last_err.get()
    }
    fn preferred_address(&self, addr: IpAddr) -> bool {
        self.preferred_nets.read().iter().any(|n| n.contains(&addr))
    }
    fn preferred_domain(&self, domain: &str) -> bool {
        let d = domain.trim_end_matches('.').to_ascii_lowercase();
        self.preferred_domains
            .read()
            .iter()
            .any(|s| d == *s || d.ends_with(&format!(".{s}")))
    }
}

#[async_trait]
impl Endpoint for OpenVpnClientEndpoint {
    fn on_demand(&self) -> bool {
        self.opts.on_demand
    }
    fn set_keep_idle_connections(&self, keep: bool) {
        self.keep_idle.store(keep, Ordering::Release);
    }
}

pub struct OpenVpnServerEndpoint {
    tag: String,
    networks: Vec<String>,
    opts: OpenVPNServerEndpointOptions,
    prefixes: Vec<TunIpPrefix>,
    ctx: ProtocolContext,
    state: RwLock<Option<(OvpnAsyncServer, Arc<ServerUserspaceStack>, CancelToken)>>,
}

impl OpenVpnServerEndpoint {
    pub fn from_options(
        tag: String,
        opts: &OpenVPNServerEndpointOptions,
        ctx: ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        let mut prefixes = Vec::new();
        for net in opts.address.iter() {
            prefixes.push(ipnet_to_tun_prefix(*net)?);
        }
        Ok(Arc::new(Self {
            tag,
            networks: vec!["tcp".into(), "udp".into()],
            opts: opts.clone(),
            prefixes,
            ctx,
            state: RwLock::new(None),
        }))
    }
}

#[async_trait]
impl Dialer for OpenVpnServerEndpoint {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        let stack = self
            .state
            .read()
            .as_ref()
            .map(|(_, s, _)| Arc::clone(s))
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "openvpn-server closed"))?;
        stack
            .dial_resolved_stream(Some(&self.ctx), cancel, destination)
            .await
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        let stack = self
            .state
            .read()
            .as_ref()
            .map(|(_, s, _)| Arc::clone(s))
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "openvpn-server closed"))?;
        stack
            .listen_resolved_packet(Some(&self.ctx), cancel, destination)
            .await
    }
}

#[async_trait]
impl Lifecycle for OpenVpnServerEndpoint {
    async fn start_stage(&self, stage: StartStage, _cancel: &CancelToken) -> io::Result<()> {
        if stage != StartStage::Start {
            return Ok(());
        }
        let listen_ip = self
            .opts
            .listen
            .listen
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        let listen_addr = SocketAddr::new(listen_ip, self.opts.listen.listen_port).to_string();

        let mut tls_opts = OvpnServerTls::default();
        if let Some(ref t) = self.opts.tls {
            tls_opts.certificate_authority =
                material_from_lines_or_path(&t.certificate, &t.certificate_path);
            tls_opts.certificate =
                material_from_lines_or_path(&t.client_certificate, &t.client_certificate_path);
            if !tls_opts.certificate.is_set() {
                tls_opts.certificate = tls_opts.certificate_authority.clone();
            }
            tls_opts.key = material_from_lines_or_path(&t.key, &t.key_path);
            tls_opts.verify_client_certificate = t.verify_client_certificate.clone();
            tls_opts.verify_x509_name = t.client_name.clone();
            tls_opts.verify_x509_type = t.client_name_type.clone();
            tls_opts.peer_fingerprint = t.peer_fingerprint.to_vec();
        }

        let users = self.opts.users.clone();
        let auth_fn: Option<sing_openvpn::UserPassAuthenticator> = if users.is_empty() {
            None
        } else {
            Some(Arc::new(move |_ctx, u, p| {
                if users.iter().any(|au| au.username == u && au.password == p) {
                    Ok(())
                } else {
                    Err(sing_openvpn::Error::new(
                        sing_openvpn::ErrorKind::AuthenticationFailed,
                        "invalid credentials",
                    ))
                }
            }))
        };

        let pools: Vec<OvpnIpPrefix> = self
            .opts
            .address
            .iter()
            .filter_map(|n| OvpnIpPrefix::new(n.addr(), n.prefix_len()).ok())
            .collect();

        let srv_opts = OvpnServerOptions {
            mode: if self.opts.mode.is_empty() {
                "tls".into()
            } else {
                self.opts.mode.clone()
            },
            transport: OvpnServerTransport {
                listen_address: listen_addr,
                protocol: if self.opts.network.is_empty() {
                    "udp".into()
                } else {
                    self.opts.network.clone()
                },
                ..Default::default()
            },
            resources: OvpnServerResources {
                max_clients: self.opts.max_clients.max(0) as usize,
                ..Default::default()
            },
            data_channel: OvpnServerData {
                mtu: self.opts.mtu,
                mss_fix: self.opts.mss_fix,
                mss_fix_disabled: self.opts.mss_fix_disabled,
                mss_fix_mode: self.opts.mss_fix_mode.clone(),
                cipher: self.opts.cipher.clone(),
                ciphers: self.opts.data_ciphers.to_vec(),
                fallback_cipher: self.opts.data_ciphers_fallback.clone(),
                auth: self.opts.auth.clone(),
                replay_window: self.opts.replay_window,
                replay_window_time: self
                    .opts
                    .replay_window_time
                    .as_duration()
                    .unwrap_or_default(),
            },
            tls: tls_opts,
            authentication: OvpnServerAuth {
                authenticator: auth_fn,
                duplicate_cn: self.opts.duplicate_cn,
            },
            timing: OvpnServerTiming {
                renegotiation_interval: self
                    .opts
                    .renegotiate_interval
                    .as_duration()
                    .unwrap_or_default(),
                renegotiation_disabled: self.opts.renegotiate_disabled,
                renegotiation_bytes: self.opts.renegotiate_bytes,
                renegotiation_packets: self.opts.renegotiate_packets,
                hand_window: self
                    .opts
                    .handshake_window
                    .as_duration()
                    .unwrap_or_default(),
                ping_interval: self
                    .opts
                    .ping_interval
                    .as_duration()
                    .unwrap_or_default(),
                ping_restart: self.opts.ping_restart.as_duration().unwrap_or_default(),
            },
            tunnel: OvpnServerTunnel {
                address_pools: pools.clone(),
                topology: self.opts.topology.clone(),
                local_address: pools,
                vpn_gateway: self.opts.peer_address,
                vpn_gateway_ipv6: self.opts.peer_address_ipv6,
            },
            static_key: material_from_lines_or_path(
                &self.opts.static_key,
                &self.opts.static_key_path,
            ),
            key_direction: parse_key_direction(&self.opts.key_direction),
            ..Default::default()
        };

        let raw_srv = new_ovpn_server(srv_opts).map_err(|e| io::Error::other(e.to_string()))?;
        let async_srv = OvpnAsyncServer::new(raw_srv);
        let stack = Arc::new(ServerUserspaceStack::open(
            TYPE_OPENVPN_SERVER,
            &self.tag,
            &self.prefixes,
            self.opts.mtu,
            &self.ctx,
        )?);
        let cancel = CancelToken::new();

        let tun_rx = stack.remote_tun();
        let srv_rx = async_srv.clone();
        let c_rx = cancel.child();
        tokio::spawn(async move {
            while !c_rx.is_cancelled() {
                let Ok(items) = srv_rx.read_data_packets(&c_rx).await else {
                    break;
                };
                let slices: Vec<&[u8]> = items.iter().map(|(_, p)| p.as_slice()).collect();
                if !slices.is_empty() && tun_rx.send_outbound_packets(&slices).is_err() {
                    break;
                }
            }
        });

        *self.state.write() = Some((async_srv, stack, cancel));
        Ok(())
    }

    async fn close(&self) -> io::Result<()> {
        let taken = self.state.write().take();
        if let Some((srv, stack, cancel)) = taken {
            cancel.cancel();
            let _ = srv.close().await;
            stack.close();
        }
        Ok(())
    }
}

#[async_trait]
impl Outbound for OpenVpnServerEndpoint {
    fn outbound_type(&self) -> &str {
        TYPE_OPENVPN_SERVER
    }
    fn tag(&self) -> &str {
        &self.tag
    }
    fn networks(&self) -> &[String] {
        &self.networks
    }
}

#[async_trait]
impl Endpoint for OpenVpnServerEndpoint {}

// ============================================================================
// 8. OpenConnectEndpoint (`sing-openconnect` — AnyConnect/GP/Fortinet/F5/Pulse/NC)
// ============================================================================

fn load_pem_material(inline: &[String], path: &str) -> Result<Vec<u8>, String> {
    if !inline.is_empty() {
        Ok(inline.join("\n").into_bytes())
    } else if !path.is_empty() {
        std::fs::read(path).map_err(|e| format!("read PEM {path}: {e}"))
    } else {
        Ok(Vec::new())
    }
}

pub struct OpenConnectEndpoint {
    tag: String,
    networks: Vec<String>,
    deps: Vec<String>,
    opts: OpenConnectEndpointOptions,
    client: Arc<OcClient>,
    stack: RwLock<Option<(Arc<ClientUserspaceStack>, CancelToken)>>,
    preferred_nets: RwLock<Vec<IpNet>>,
    preferred_domains: RwLock<Vec<String>>,
    init_lock: AsyncMutex<()>,
    keep_idle: AtomicBool,
    tracker: StatusTracker,
    last_err: LastError,
}

impl OpenConnectEndpoint {
    pub fn from_options(
        tag: String,
        opts: &OpenConnectEndpointOptions,
        ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        if opts.server.is_empty() {
            return Err("openconnect: missing server".into());
        }
        let deps = if opts.dialer.detour.is_empty() {
            Vec::new()
        } else {
            vec![opts.dialer.detour.clone()]
        };
        let dialer = build_dialer(
            &opts.dialer,
            Some(Arc::clone(&ctx.outbound_manager)),
            Some(ctx.dns_manager()),
        )?;
        let flavor = OcFlavor::parse(&opts.flavor).map_err(|e| e.to_string())?;
        let mut oc_opts = OcClientOptions {
            flavor,
            server: opts.server.clone(),
            username: opts.username.clone(),
            password: opts.password.clone(),
            auth_group: opts.auth_group.clone(),
            cookie: opts.cookie.clone(),
            transport_mode: if opts.no_udp {
                OcTransportMode::TlsOnly
            } else {
                OcTransportMode::Auto
            },
            disable_ipv6: opts.ipv6_disabled,
            requested_mtu: opts.mtu as u16,
            enable_compression: !opts.compression_disabled,
            server_name: opts.tls.server_name.clone(),
            insecure: opts.tls.insecure,
            allow_insecure_crypto: opts.allow_insecure_crypto,
            ca_pem: load_pem_material(
                &opts.tls.certificate_authority,
                &opts.tls.certificate_authority_path,
            )?,
            client_cert_pem: load_pem_material(
                &opts.tls.client_certificate,
                &opts.tls.client_certificate_path,
            )?,
            client_key_pem: load_pem_material(&opts.tls.client_key, &opts.tls.client_key_path)?,
            mca_cert_pem: load_pem_material(
                &opts.tls.mca_certificate,
                &opts.tls.mca_certificate_path,
            )?,
            mca_key_pem: load_pem_material(&opts.tls.mca_key, &opts.tls.mca_key_path)?,
            pinned_sha256_fingerprints: opts.tls.peer_fingerprint.to_vec(),
            dtls_local_port: opts.dtls_local_port,
            xmlpost_disabled: opts.xml_post_disabled,
            dialer: Some(dialer),
            logger: Some(Arc::new(ctx.logger.clone())),
            ..OcClientOptions::default()
        };
        if !opts.user_agent.is_empty() {
            oc_opts.user_agent = opts.user_agent.clone();
        }
        if !opts.reported_os.is_empty() {
            oc_opts.os_platform = opts.reported_os.clone();
        }
        if !opts.version.is_empty() {
            oc_opts.client_version = opts.version.clone();
        }
        if !opts.local_hostname.is_empty() {
            oc_opts.computer_name = opts.local_hostname.clone();
        }
        if let Some(d) = opts.dpd_interval.as_duration() {
            oc_opts.dpd_interval = d;
        }
        if let Some(ref tok) = opts.token {
            if let Some(mode_s) = tok.get("mode").and_then(serde_json::Value::as_str) {
                oc_opts.token_mode = OcTokenMode::parse(mode_s).map_err(|e| e.to_string())?;
            }
            if let Some(sec_s) = tok.get("secret").and_then(serde_json::Value::as_str) {
                oc_opts.token_secret = sec_s.to_string();
            }
        }
        for fe in &opts.form_entries {
            if let Ok(parsed) = serde_json::from_value(fe.clone()) {
                oc_opts.form_entries.push(parsed);
            }
        }

        let client = Arc::new(OcClient::new(oc_opts).map_err(|e| e.to_string())?);
        Ok(Arc::new(Self {
            tag,
            networks: vec!["tcp".into(), "udp".into()],
            deps,
            opts: opts.clone(),
            client,
            stack: RwLock::new(None),
            preferred_nets: RwLock::new(Vec::new()),
            preferred_domains: RwLock::new(Vec::new()),
            init_lock: AsyncMutex::new(()),
            keep_idle: AtomicBool::new(false),
            tracker: StatusTracker::new(),
            last_err: LastError::new(),
        }))
    }

    async fn ensure_started(&self, cancel: &CancelToken) -> io::Result<Arc<ClientUserspaceStack>> {
        if let Some((ref s, _)) = *self.stack.read() {
            return Ok(Arc::clone(s));
        }
        let _g = self.init_lock.lock().await;
        if let Some((ref s, _)) = *self.stack.read() {
            return Ok(Arc::clone(s));
        }

        self.client.start().map_err(|e| {
            let msg = e.to_string();
            self.last_err.set(Some(msg.clone()));
            io::Error::other(msg)
        })?;
        self.client.wait_ready(cancel).await.map_err(|e| {
            let msg = e.to_string();
            self.last_err.set(Some(msg.clone()));
            io::Error::other(msg)
        })?;

        let mut tun_prefixes = Vec::new();
        let mut mtu = self.opts.mtu;
        if let Some(ev) = self.client.latest_configuration() {
            if ev.config.mtu > 0 {
                mtu = u32::from(ev.config.mtu);
            }
            for cidr in &ev.config.addresses {
                if let Ok(tp) = TunIpPrefix::new(cidr.addr, cidr.prefix_len) {
                    tun_prefixes.push(tp);
                }
            }
            let mut pnets = Vec::new();
            for r in &ev.config.routes {
                if let Ok(net) = IpNet::new(r.prefix.addr, r.prefix.prefix_len) {
                    if net.prefix_len() > 0 {
                        pnets.push(net);
                    }
                }
            }
            *self.preferred_nets.write() = pnets;
            let mut pdoms = Vec::new();
            for dom in &ev.config.split_dns {
                pdoms.push(dom.trim_matches('.').to_ascii_lowercase());
            }
            *self.preferred_domains.write() = pdoms;
        }

        let stack = Arc::new(ClientUserspaceStack::open(&tun_prefixes, mtu)?);
        let sess_cancel = CancelToken::new();

        let tun_tx = stack.remote_tun();
        let cli_tx = Arc::clone(&self.client);
        let c_tx = sess_cancel.child();
        tokio::spawn(async move {
            while !c_tx.is_cancelled() {
                let Ok(pkt) = read_one_from_memory_tun(&tun_tx, &c_tx).await else {
                    break;
                };
                let pbuf = PacketBuf::from_slice_with_headroom(64, &pkt, 64);
                if cli_tx.write_packet(pbuf).await.is_err() {
                    break;
                }
            }
        });

        let tun_rx = stack.remote_tun();
        let cli_rx = Arc::clone(&self.client);
        let c_rx = sess_cancel.child();
        tokio::spawn(async move {
            while !c_rx.is_cancelled() {
                let Ok(pkts) = cli_rx.read_packets(&c_rx, 32).await else {
                    break;
                };
                let slices: Vec<&[u8]> = pkts.iter().map(PacketBuf::as_slice).collect();
                if !slices.is_empty() && tun_rx.send_outbound_packets(&slices).is_err() {
                    break;
                }
            }
        });

        *self.stack.write() = Some((Arc::clone(&stack), sess_cancel));
        self.last_err.set(None);
        Ok(stack)
    }
}

#[async_trait]
impl Dialer for OpenConnectEndpoint {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        let s = self.ensure_started(cancel).await?;
        s.dial_resolved_stream(None, &[], cancel, destination).await
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        let s = self.ensure_started(cancel).await?;
        s.listen_resolved_packet(None, &[], cancel, destination)
            .await
    }
}

#[async_trait]
impl Lifecycle for OpenConnectEndpoint {
    async fn start_stage(&self, stage: StartStage, cancel: &CancelToken) -> io::Result<()> {
        if stage == StartStage::Start
            && (!self.opts.on_demand || self.keep_idle.load(Ordering::Acquire))
        {
            let _ = self.ensure_started(cancel).await?;
        }
        Ok(())
    }

    async fn close(&self) -> io::Result<()> {
        let taken = self.stack.write().take();
        if let Some((stack, cancel)) = taken {
            cancel.cancel();
            stack.close();
        }
        self.client.close().await;
        Ok(())
    }
}

#[async_trait]
impl Outbound for OpenConnectEndpoint {
    fn outbound_type(&self) -> &str {
        TYPE_OPENCONNECT
    }
    fn tag(&self) -> &str {
        &self.tag
    }
    fn networks(&self) -> &[String] {
        &self.networks
    }
    fn dependencies(&self) -> &[String] {
        &self.deps
    }
    fn status(&self) -> ProxyStatus {
        self.tracker.status(self.client.ready())
    }
    fn status_error(&self) -> Option<String> {
        self.last_err.get()
    }
    fn preferred_address(&self, addr: IpAddr) -> bool {
        self.preferred_nets.read().iter().any(|n| n.contains(&addr))
    }
    fn preferred_domain(&self, domain: &str) -> bool {
        let d = domain.trim_end_matches('.').to_ascii_lowercase();
        self.preferred_domains
            .read()
            .iter()
            .any(|s| d == *s || d.ends_with(&format!(".{s}")))
    }
}

#[async_trait]
impl Endpoint for OpenConnectEndpoint {
    fn on_demand(&self) -> bool {
        self.opts.on_demand
    }
    fn set_keep_idle_connections(&self, keep: bool) {
        self.keep_idle.store(keep, Ordering::Release);
    }
}

// ============================================================================
// 9. TailscaleEndpoint (`tailscale` + `amneziawg-rs` + `MagicDnsTable`)
// ============================================================================

pub struct TailscaleEndpoint {
    tag: String,
    networks: Vec<String>,
    deps: Vec<String>,
    opts: TailscaleEndpointOptions,
    node_priv: tailscale::NodePrivate,
    magic_dns: RwLock<tailscale::MagicDnsTable>,
    preferred_nets: RwLock<Vec<IpNet>>,
    dialer: RwLock<Option<Arc<AwgStreamDialer>>>,
    init_lock: AsyncMutex<()>,
    keep_idle: AtomicBool,
    tracker: StatusTracker,
    last_err: LastError,
}

impl TailscaleEndpoint {
    pub fn from_options(
        tag: String,
        opts: &TailscaleEndpointOptions,
        _ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        let deps = if opts.dialer.detour.is_empty() {
            Vec::new()
        } else {
            vec![opts.dialer.detour.clone()]
        };
        let node_priv = tailscale::NodePrivate::random();
        let cgnat: IpNet = "100.64.0.0/10".parse().expect("valid cgnat");
        let ts_ula: IpNet = "fd7a:115c:a1e0::/48".parse().expect("valid ula");
        Ok(Arc::new(Self {
            tag,
            networks: vec!["tcp".into(), "udp".into()],
            deps,
            opts: opts.clone(),
            node_priv,
            magic_dns: RwLock::new(tailscale::MagicDnsTable::default()),
            preferred_nets: RwLock::new(vec![cgnat, ts_ula]),
            dialer: RwLock::new(None),
            init_lock: AsyncMutex::new(()),
            keep_idle: AtomicBool::new(false),
            tracker: StatusTracker::new(),
            last_err: LastError::new(),
        }))
    }

    async fn ensure_dialer(&self) -> io::Result<Arc<AwgStreamDialer>> {
        if let Some(d) = self.dialer.read().clone() {
            return Ok(d);
        }
        let _g = self.init_lock.lock().await;
        if let Some(d) = self.dialer.read().clone() {
            return Ok(d);
        }

        if !self.opts.state_directory.is_empty() {
            let _ = std::fs::create_dir_all(&self.opts.state_directory);
        }
        if !self.opts.taildrop_directory.is_empty() {
            let _ = tailscale::TaildropStore::new(&self.opts.taildrop_directory);
        }

        let ula = self.node_priv.public().tailcat_ula_ipv6();
        let addr_strs = vec![format!("{ula}/128")];
        let priv_b64 = BASE64_STD.encode(self.node_priv.as_bytes());
        let dev_cfg = DeviceConfig {
            private_key: priv_b64,
            address: addr_strs.clone(),
            mtu: if self.opts.system_interface_mtu == 0 {
                1280
            } else {
                self.opts.system_interface_mtu as usize
            },
            ..Default::default()
        };
        let ipc =
            gen_ipc_string(&dev_cfg).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let prefixes = parse_ip_prefixes(&addr_strs)?;
        let bind_port = self.opts.listen_port;
        let bind = Arc::new(
            wireguard_rs::bind::UdpSocketBind::bind_v4(bind_port)
                .await
                .inspect_err(|e| {
                    self.last_err.set(Some(e.to_string()));
                })?,
        );
        let created = Arc::new(
            AwgStreamDialer::with_bind(
                AwgDialerOptions {
                    ipc,
                    prefixes,
                    mtu: dev_cfg.mtu as u32,
                    dns: Vec::new(),
                },
                bind,
            )
            .await
            .inspect_err(|e| {
                self.last_err.set(Some(e.to_string()));
            })?,
        );
        *self.dialer.write() = Some(Arc::clone(&created));
        self.last_err.set(None);
        Ok(created)
    }
}

#[async_trait]
impl Dialer for TailscaleEndpoint {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        let d = self.ensure_dialer().await?;
        let resolved = if let sing::SocksHost::Fqdn(ref fqdn) = destination.host {
            if let Some(ips) = self.magic_dns.read().lookup(fqdn) {
                if let Some(&first_ip) = ips.first() {
                    Socksaddr::from_socket_addr(SocketAddr::new(first_ip, destination.port))
                } else {
                    destination.clone()
                }
            } else {
                destination.clone()
            }
        } else {
            destination.clone()
        };
        d.dial_stream(cancel, &resolved).await
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        let d = self.ensure_dialer().await?;
        d.listen_packet(cancel, destination).await
    }
}

#[async_trait]
impl Lifecycle for TailscaleEndpoint {
    async fn start_stage(&self, stage: StartStage, _cancel: &CancelToken) -> io::Result<()> {
        if stage == StartStage::Start
            && (!self.opts.on_demand || self.keep_idle.load(Ordering::Acquire))
        {
            let _ = self.ensure_dialer().await?;
        }
        Ok(())
    }

    async fn close(&self) -> io::Result<()> {
        let taken = self.dialer.write().take();
        if let Some(d) = taken {
            d.close().await?;
        }
        Ok(())
    }
}

#[async_trait]
impl Outbound for TailscaleEndpoint {
    fn outbound_type(&self) -> &str {
        TYPE_TAILSCALE
    }
    fn tag(&self) -> &str {
        &self.tag
    }
    fn networks(&self) -> &[String] {
        &self.networks
    }
    fn dependencies(&self) -> &[String] {
        &self.deps
    }
    fn status(&self) -> ProxyStatus {
        self.tracker.status(self.dialer.read().is_some())
    }
    fn status_error(&self) -> Option<String> {
        self.last_err.get()
    }
    fn preferred_address(&self, addr: IpAddr) -> bool {
        self.preferred_nets.read().iter().any(|n| n.contains(&addr))
    }
    fn preferred_domain(&self, domain: &str) -> bool {
        let d = domain.trim_end_matches('.').to_ascii_lowercase();
        d.ends_with(".ts.net") || self.magic_dns.read().lookup(&d).is_some()
    }
}

#[async_trait]
impl Endpoint for TailscaleEndpoint {
    fn on_demand(&self) -> bool {
        self.opts.on_demand
    }
    fn set_keep_idle_connections(&self, keep: bool) {
        self.keep_idle.store(keep, Ordering::Release);
    }
}

// ============================================================================
// 10. TunnelClientEndpoint & 11. TunnelServerEndpoint (L3 IP-over-Stream)
// ============================================================================

const TUNNEL_MAGIC_HOST: &str = "tunnel.sing-box.internal";
const TUNNEL_MAGIC_PORT: u16 = 443;

fn compute_tunnel_auth_mac(server_uuid: &str, key: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"sing-tunnel-v1:");
    h.update(server_uuid.as_bytes());
    h.update(b":");
    h.update(key.as_bytes());
    h.finalize().into()
}

pub struct TunnelClientEndpoint {
    tag: String,
    networks: Vec<String>,
    auth_mac: [u8; 32],
    inner_outbound: Arc<dyn Outbound>,
    stack: RwLock<Option<(Arc<ClientUserspaceStack>, CancelToken)>>,
    init_lock: AsyncMutex<()>,
    tracker: StatusTracker,
    last_err: LastError,
}

impl TunnelClientEndpoint {
    pub fn from_options(
        tag: String,
        opts: &TunnelClientEndpointOptions,
        ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        if opts.uuid.is_empty() || opts.key.is_empty() {
            return Err("tunnel-client: missing uuid or key".into());
        }
        let mut sub = opts.outbound.clone();
        if sub.tag.is_empty() {
            sub.tag = format!("{tag}#outbound");
        }
        let inner_outbound = crate::build_outbound(&sub, ctx)?;
        let auth_mac = compute_tunnel_auth_mac(&opts.uuid, &opts.key);

        Ok(Arc::new(Self {
            tag,
            networks: vec!["tcp".into(), "udp".into()],
            auth_mac,
            inner_outbound,
            stack: RwLock::new(None),
            init_lock: AsyncMutex::new(()),
            tracker: StatusTracker::new(),
            last_err: LastError::new(),
        }))
    }

    async fn ensure_started(&self, cancel: &CancelToken) -> io::Result<Arc<ClientUserspaceStack>> {
        if let Some((ref s, _)) = *self.stack.read() {
            return Ok(Arc::clone(s));
        }
        let _g = self.init_lock.lock().await;
        if let Some((ref s, _)) = *self.stack.read() {
            return Ok(Arc::clone(s));
        }

        let target = Socksaddr::from_host_port(TUNNEL_MAGIC_HOST, TUNNEL_MAGIC_PORT);
        let mut stream = self
            .inner_outbound
            .dial_stream(cancel, &target)
            .await
            .inspect_err(|e| {
                self.last_err.set(Some(e.to_string()));
            })?;
        stream.write_all(&self.auth_mac).await?;
        stream.flush().await?;
        let mut ack = [0u8; 1];
        stream.read_exact(&mut ack).await?;
        if ack[0] != 0x01 {
            let err = io::Error::new(
                io::ErrorKind::PermissionDenied,
                "tunnel-client rejected by server",
            );
            self.last_err.set(Some(err.to_string()));
            return Err(err);
        }

        let default_prefix = TunIpPrefix::new(IpAddr::V4(Ipv4Addr::new(10, 254, 0, 2)), 30)
            .map_err(tun_err_to_io)?;
        let stack = Arc::new(ClientUserspaceStack::open(&[default_prefix], 1380)?);
        let sess_cancel = CancelToken::new();
        let (mut rd, mut wr) = tokio::io::split(stream);

        let tun_tx = stack.remote_tun();
        let c_tx = sess_cancel.child();
        tokio::spawn(async move {
            while !c_tx.is_cancelled() {
                let Ok(pkt) = read_one_from_memory_tun(&tun_tx, &c_tx).await else {
                    break;
                };
                if pkt.len() > u16::MAX as usize {
                    continue;
                }
                let len = (pkt.len() as u16).to_be_bytes();
                if wr.write_all(&len).await.is_err() || wr.write_all(&pkt).await.is_err() {
                    break;
                }
            }
        });

        let tun_rx = stack.remote_tun();
        let c_rx = sess_cancel.child();
        tokio::spawn(async move {
            let mut len_buf = [0u8; 2];
            let mut pkt_buf = vec![0u8; 65536];
            while !c_rx.is_cancelled() {
                let r = tokio::select! {
                    _ = c_rx.cancelled() => break,
                    res = rd.read_exact(&mut len_buf) => res,
                };
                if r.is_err() {
                    break;
                }
                let n = u16::from_be_bytes(len_buf) as usize;
                if n == 0 || rd.read_exact(&mut pkt_buf[..n]).await.is_err() {
                    break;
                }
                if tun_rx.send_outbound_packets(&[&pkt_buf[..n]]).is_err() {
                    break;
                }
            }
        });

        *self.stack.write() = Some((Arc::clone(&stack), sess_cancel));
        self.last_err.set(None);
        Ok(stack)
    }
}

#[async_trait]
impl Dialer for TunnelClientEndpoint {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        let s = self.ensure_started(cancel).await?;
        s.dial_resolved_stream(None, &[], cancel, destination).await
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        let s = self.ensure_started(cancel).await?;
        s.listen_resolved_packet(None, &[], cancel, destination)
            .await
    }
}

#[async_trait]
impl Lifecycle for TunnelClientEndpoint {
    async fn start_stage(&self, stage: StartStage, cancel: &CancelToken) -> io::Result<()> {
        self.inner_outbound.start_stage(stage, cancel).await
    }

    async fn close(&self) -> io::Result<()> {
        let taken = self.stack.write().take();
        if let Some((stack, cancel)) = taken {
            cancel.cancel();
            stack.close();
        }
        self.inner_outbound.close().await
    }
}

#[async_trait]
impl Outbound for TunnelClientEndpoint {
    fn outbound_type(&self) -> &str {
        TYPE_TUNNEL_CLIENT
    }
    fn tag(&self) -> &str {
        &self.tag
    }
    fn networks(&self) -> &[String] {
        &self.networks
    }
    fn status(&self) -> ProxyStatus {
        self.tracker.status(self.stack.read().is_some())
    }
    fn status_error(&self) -> Option<String> {
        self.last_err.get()
    }
}

#[async_trait]
impl Endpoint for TunnelClientEndpoint {}

struct TunnelServerStreamInterceptor {
    valid_macs: Vec<[u8; 32]>,
    stack: Arc<RwLock<Option<Arc<ServerUserspaceStack>>>>,
    fallback_router: Arc<dyn Router>,
}

#[async_trait]
impl Lifecycle for TunnelServerStreamInterceptor {}

#[async_trait]
impl Router for TunnelServerStreamInterceptor {
    async fn route_stream(
        &self,
        cancel: CancelToken,
        mut stream: BoxStream,
        ctx: InboundContext,
    ) -> io::Result<()> {
        if ctx.destination.host_str() != TUNNEL_MAGIC_HOST {
            return self.fallback_router.route_stream(cancel, stream, ctx).await;
        }
        let mut mac = [0u8; 32];
        stream.read_exact(&mut mac).await?;
        if !self.valid_macs.contains(&mac) {
            let _ = stream.write_all(&[0x00]).await;
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "invalid tunnel client MAC",
            ));
        }
        stream.write_all(&[0x01]).await?;
        stream.flush().await?;

        let Some(stack) = self.stack.read().clone() else {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "tunnel-server stack not started",
            ));
        };
        let (mut rd, mut wr) = tokio::io::split(stream);
        let tun_rx = stack.remote_tun();
        let tun_tx = stack.remote_tun();
        let c_tx = cancel.child();
        let tx_handle = tokio::spawn(async move {
            while !c_tx.is_cancelled() {
                let Ok(pkt) = read_one_from_memory_tun(&tun_tx, &c_tx).await else {
                    break;
                };
                if pkt.len() > u16::MAX as usize {
                    continue;
                }
                let len = (pkt.len() as u16).to_be_bytes();
                if wr.write_all(&len).await.is_err() || wr.write_all(&pkt).await.is_err() {
                    break;
                }
            }
        });

        let mut len_buf = [0u8; 2];
        let mut pkt_buf = vec![0u8; 65536];
        while !cancel.is_cancelled() {
            let r = tokio::select! {
                _ = cancel.cancelled() => break,
                res = rd.read_exact(&mut len_buf) => res,
            };
            if r.is_err() {
                break;
            }
            let n = u16::from_be_bytes(len_buf) as usize;
            if n == 0 || rd.read_exact(&mut pkt_buf[..n]).await.is_err() {
                break;
            }
            if tun_rx.send_outbound_packets(&[&pkt_buf[..n]]).is_err() {
                break;
            }
        }
        tx_handle.abort();
        Ok(())
    }

    async fn route_packet_conn(
        &self,
        cancel: CancelToken,
        conn: ArcPacketConn,
        ctx: InboundContext,
    ) -> io::Result<()> {
        self.fallback_router
            .route_packet_conn(cancel, conn, ctx)
            .await
    }

    fn pre_match(&self, ctx: &InboundContext, first_packet: &[u8]) -> PreMatchResult {
        self.fallback_router.pre_match(ctx, first_packet)
    }

    async fn hijack_dns_packet(
        &self,
        cancel: &CancelToken,
        payload: &[u8],
        ctx: &InboundContext,
    ) -> io::Result<Vec<u8>> {
        self.fallback_router
            .hijack_dns_packet(cancel, payload, ctx)
            .await
    }

    fn rule_set(&self, tag: &str) -> Option<Arc<dyn RuleSet>> {
        self.fallback_router.rule_set(tag)
    }

    fn append_tracker(&self, tracker: Arc<dyn ConnectionTracker>) {
        self.fallback_router.append_tracker(tracker);
    }

    fn reset_network(&self) {
        self.fallback_router.reset_network();
    }
}

pub struct TunnelServerEndpoint {
    tag: String,
    networks: Vec<String>,
    inner_inbound: Arc<dyn Inbound>,
    stack: Arc<RwLock<Option<Arc<ServerUserspaceStack>>>>,
    ctx: ProtocolContext,
}

impl TunnelServerEndpoint {
    pub fn from_options(
        tag: String,
        opts: &TunnelServerEndpointOptions,
        ctx: ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        if opts.uuid.is_empty() {
            return Err("tunnel-server: missing uuid".into());
        }
        let valid_macs: Vec<[u8; 32]> = opts
            .users
            .iter()
            .map(|u| {
                let a = compute_tunnel_auth_mac(&opts.uuid, &u.key);
                let _ = &u.uuid;
                a
            })
            .collect();
        let stack: Arc<RwLock<Option<Arc<ServerUserspaceStack>>>> = Arc::new(RwLock::new(None));
        let interceptor = Arc::new(TunnelServerStreamInterceptor {
            valid_macs,
            stack: Arc::clone(&stack),
            fallback_router: Arc::clone(&ctx.router),
        });
        let mut sub_ctx = ctx.clone();
        sub_ctx.router = interceptor;

        let mut sub_in = opts.inbound.clone();
        if sub_in.tag.is_empty() {
            sub_in.tag = format!("{tag}#inbound");
        }
        let inner_inbound = crate::build_inbound(&sub_in, &sub_ctx)?;

        Ok(Arc::new(Self {
            tag,
            networks: vec!["tcp".into(), "udp".into()],
            inner_inbound,
            stack,
            ctx,
        }))
    }
}

#[async_trait]
impl Dialer for TunnelServerEndpoint {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        let s = self
            .stack
            .read()
            .clone()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "tunnel-server closed"))?;
        s.dial_resolved_stream(Some(&self.ctx), cancel, destination)
            .await
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        let s = self
            .stack
            .read()
            .clone()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "tunnel-server closed"))?;
        s.listen_resolved_packet(Some(&self.ctx), cancel, destination)
            .await
    }
}

#[async_trait]
impl Lifecycle for TunnelServerEndpoint {
    async fn start_stage(&self, stage: StartStage, cancel: &CancelToken) -> io::Result<()> {
        if stage == StartStage::Start {
            let default_prefix = TunIpPrefix::new(IpAddr::V4(Ipv4Addr::new(10, 254, 0, 1)), 30)
                .map_err(tun_err_to_io)?;
            let srv_stack = Arc::new(ServerUserspaceStack::open(
                TYPE_TUNNEL_SERVER,
                &self.tag,
                &[default_prefix],
                1380,
                &self.ctx,
            )?);
            *self.stack.write() = Some(srv_stack);
        }
        self.inner_inbound.start_stage(stage, cancel).await
    }

    async fn close(&self) -> io::Result<()> {
        let taken = self.stack.write().take();
        if let Some(s) = taken {
            s.close();
        }
        self.inner_inbound.close().await
    }
}

#[async_trait]
impl Outbound for TunnelServerEndpoint {
    fn outbound_type(&self) -> &str {
        TYPE_TUNNEL_SERVER
    }
    fn tag(&self) -> &str {
        &self.tag
    }
    fn networks(&self) -> &[String] {
        &self.networks
    }
}

#[async_trait]
impl Endpoint for TunnelServerEndpoint {}

// Suppress unused import warning when UdpSocket is only used on specific platforms
const _: fn() = || {
    let _ = std::mem::size_of::<UdpSocket>();
    let _ = std::mem::size_of::<Mutex<()>>();
};

#[cfg(test)]
mod warp_parity_tests {
    use super::*;
    use sing_box_common::adapter::{OutboundManager, WarpProfileStore};
    use sing_box_common::log::ContextLogger;
    use sing_box_common::monitoring::MonitoringHub;
    use sing_box_dns::DnsRouter;
    use sing_box_option::constant::WARPConfigInterface;
    use sing_box_option::dns::DNSOptions;

    #[derive(Default)]
    struct DummyManager;
    impl OutboundManager for DummyManager {
        fn outbound(&self, _tag: &str) -> Option<Arc<dyn Outbound>> {
            None
        }
        fn default_outbound(&self) -> Option<Arc<dyn Outbound>> {
            None
        }
        fn outbounds(&self) -> Vec<Arc<dyn Outbound>> {
            Vec::new()
        }
    }

    struct DummyRouter;
    #[async_trait]
    impl Lifecycle for DummyRouter {}
    #[async_trait]
    impl Router for DummyRouter {
        async fn route_stream(
            &self,
            _cancel: CancelToken,
            _stream: BoxStream,
            _ctx: InboundContext,
        ) -> io::Result<()> {
            Ok(())
        }
        async fn route_packet_conn(
            &self,
            _cancel: CancelToken,
            _conn: ArcPacketConn,
            _ctx: InboundContext,
        ) -> io::Result<()> {
            Ok(())
        }
        fn pre_match(&self, _ctx: &InboundContext, _first_packet: &[u8]) -> PreMatchResult {
            PreMatchResult {
                action: sing_box_common::adapter::PreMatchAction::Continue,
                outbound: None,
                destination: None,
                udp_timeout: None,
            }
        }
        async fn hijack_dns_packet(
            &self,
            _cancel: &CancelToken,
            _payload: &[u8],
            _ctx: &InboundContext,
        ) -> io::Result<Vec<u8>> {
            Ok(Vec::new())
        }
        fn rule_set(&self, _tag: &str) -> Option<Arc<dyn RuleSet>> {
            None
        }
        fn append_tracker(&self, _tracker: Arc<dyn ConnectionTracker>) {}
        fn reset_network(&self) {}
    }

    #[derive(Default)]
    struct MemWarpStore {
        warp: Mutex<HashMap<String, Vec<u8>>>,
        masque: Mutex<HashMap<String, Vec<u8>>>,
    }

    impl WarpProfileStore for MemWarpStore {
        fn load_warp_profile(&self, key: &str) -> Option<Vec<u8>> {
            self.warp.lock().get(key).cloned()
        }
        fn save_warp_profile(&self, key: &str, json_bytes: &[u8]) -> io::Result<()> {
            self.warp.lock().insert(key.to_string(), json_bytes.to_vec());
            Ok(())
        }
        fn load_masque_profile(&self, key: &str) -> Option<Vec<u8>> {
            self.masque.lock().get(key).cloned()
        }
        fn save_masque_profile(&self, key: &str, json_bytes: &[u8]) -> io::Result<()> {
            self.masque
                .lock()
                .insert(key.to_string(), json_bytes.to_vec());
            Ok(())
        }
    }

    fn make_dummy_ctx(store: Arc<dyn WarpProfileStore>) -> ProtocolContext {
        let mgr: Arc<dyn OutboundManager> = Arc::new(DummyManager);
        let mon = MonitoringHub::new(None, false);
        let logger = ContextLogger::nop();
        let dns = DnsRouter::from_options(
            &DNSOptions::default(),
            Some(Arc::clone(&mgr)),
            Some(Arc::clone(&mon)),
            logger.clone(),
        )
        .unwrap();
        ProtocolContext {
            outbound_manager: mgr,
            endpoint_manager: None,
            dns_router: dns,
            router: Arc::new(DummyRouter),
            monitoring: mon,
            interface_monitor: None,
            warp_store: Some(store),
            logger,
        }
    }

    #[test]
    fn test_p256_pkcs8_and_go_sec1_key_conversion_and_spki_pinning() {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let pkcs8_der = kp.serialize_der();
        let pkcs8_b64 = BASE64_STD.encode(&pkcs8_der);

        // 1. Direct PKCS#8 round-trip
        let loaded_pkcs8 = load_or_convert_p256_keypair(&pkcs8_b64).unwrap();
        assert_eq!(loaded_pkcs8.public_key_der(), kp.public_key_der());

        // 2. Construct a Go `x509.MarshalECPrivateKey` SEC1 DER (with `[0] prime256v1` OID!)
        // Extract 32-byte scalar + `[1] publicKey` from `pkcs8_der` and insert `[0] OID prime256v1`.
        let (_, _, pkcs8_body, _) = read_der_tlv(&pkcs8_der).unwrap();
        let (_, _, _, after_ver) = read_der_tlv(pkcs8_body).unwrap();
        let (_, _, _, after_alg) = read_der_tlv(after_ver).unwrap();
        let (_, _, inner_sec1_seq, _) = read_der_tlv(after_alg).unwrap();
        let (_, _, inner_sec1_body, _) = read_der_tlv(inner_sec1_seq).unwrap();
        let (_, ver_tlv, _, after_sver) = read_der_tlv(inner_sec1_body).unwrap();
        let (_, scalar_tlv, _, pub_ctx_tlv) = read_der_tlv(after_sver).unwrap();

        let mut go_sec1_body = Vec::new();
        go_sec1_body.extend_from_slice(ver_tlv);
        go_sec1_body.extend_from_slice(scalar_tlv);
        // `[0] EXPLICIT OID prime256v1`
        go_sec1_body.extend_from_slice(&[
            0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
        ]);
        go_sec1_body.extend_from_slice(pub_ctx_tlv);
        let mut go_sec1_der = vec![0x30, go_sec1_body.len() as u8];
        go_sec1_der.extend_from_slice(&go_sec1_body);

        let sec1_b64 = BASE64_STD.encode(&go_sec1_der);
        let loaded_sec1 = load_or_convert_p256_keypair(&sec1_b64).unwrap();
        assert_eq!(loaded_sec1.public_key_der(), kp.public_key_der());

        // 3. Verify X.509 SPKI extraction and MasqueSpkiPinVerifier positive + negative checks
        let cert = rcgen::CertificateParams::default()
            .self_signed(&loaded_sec1)
            .unwrap();
        let extracted_spki = extract_x509_spki_der(cert.der().as_ref()).unwrap();
        assert_eq!(extracted_spki, kp.public_key_der());

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let ok_verifier = MasqueSpkiPinVerifier {
            insecure: false,
            expected_spki_der: kp.public_key_der().to_vec(),
            sha256_pins: Vec::new(),
            provider: Arc::clone(&provider),
        };
        let sni = ServerName::try_from("consumer-masque.cloudflareclient.com".to_string()).unwrap();
        assert!(ok_verifier
            .verify_server_cert(cert.der(), &[], &sni, &[], UnixTime::now())
            .is_ok());

        let other_kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let bad_verifier = MasqueSpkiPinVerifier {
            insecure: false,
            expected_spki_der: other_kp.public_key_der().to_vec(),
            sha256_pins: Vec::new(),
            provider,
        };
        assert!(bad_verifier
            .verify_server_cert(cert.der(), &[], &sni, &[], UnixTime::now())
            .is_err());
    }

    #[tokio::test]
    async fn test_warp_peer_candidates_extract_ip_when_host_is_domain() {
        let store = Arc::new(MemWarpStore::default());
        let ctx = make_dummy_ctx(store);
        let ep = WarpEndpoint::from_options(
            "warp-test".into(),
            &WARPEndpointOptions {
                mode: "wg".into(),
                ..Default::default()
            },
            &ctx,
        )
        .unwrap();

        let cfg = WARPConfig {
            private_key: generate_clamped_wg_keypair().0,
            interface: Some(WARPConfigInterface::default()),
            peers: vec![WARPConfigPeer {
                public_key: DEFAULT_WARP_PUBKEY.into(),
                endpoint: WARPConfigEndpoint {
                    v4: "162.159.192.1:0".into(),
                    v6: "[2606:4700:d0::a29f:c001]:0".into(),
                    host: "engage.cloudflareclient.com:2408".into(),
                    ports: vec![2408, 500, 1701, 4500],
                },
            }],
        };
        let cands = ep
            .resolve_warp_wg_peer_candidates(&cfg, &CancelToken::new())
            .await
            .unwrap();
        assert_eq!(cands[0], "162.159.192.1:2408".parse::<SocketAddr>().unwrap());
        assert!(cands.contains(&"[2606:4700:d0::a29f:c001]:2408".parse::<SocketAddr>().unwrap()));
    }

    #[tokio::test]
    async fn test_warp_api_registration_masque_enrollment_and_store_caching() {
        use std::sync::atomic::AtomicUsize;

        let reg_calls = Arc::new(AtomicUsize::new(0));
        let lic_calls = Arc::new(AtomicUsize::new(0));
        let patch_calls = Arc::new(AtomicUsize::new(0));

        let api_cert =
            rcgen::generate_simple_self_signed(vec!["api.cloudflareclient.com".into()]).unwrap();
        let api_acceptor = {
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let mut srv_cfg = rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![api_cert.cert.der().clone()],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                        api_cert.key_pair.serialize_der(),
                    )),
                )
                .unwrap();
            srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
            tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg))
        };

        let api_lis = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_addr = api_lis.local_addr().unwrap();
        let reg_c = Arc::clone(&reg_calls);
        let lic_c = Arc::clone(&lic_calls);
        let patch_c = Arc::clone(&patch_calls);

        tokio::spawn(async move {
            while let Ok((tcp, _)) = api_lis.accept().await {
                let acc = api_acceptor.clone();
                let rc = Arc::clone(&reg_c);
                let lc = Arc::clone(&lic_c);
                let pc = Arc::clone(&patch_c);
                tokio::spawn(async move {
                    let Ok(tls_s) = acc.accept(tcp).await else {
                        return;
                    };
                    let io = hyper_util::rt::TokioIo::new(tls_s);
                    let svc = hyper::service::service_fn(
                        move |req: http::Request<hyper::body::Incoming>| {
                            let rc = Arc::clone(&rc);
                            let lc = Arc::clone(&lc);
                            let pc = Arc::clone(&pc);
                            async move {
                                let method = req.method().clone();
                                let path = req.uri().path().to_string();
                                let body_bytes = http_body_util::BodyExt::collect(req.into_body())
                                    .await
                                    .unwrap()
                                    .to_bytes();
                                let body_json: serde_json::Value =
                                    serde_json::from_slice(&body_bytes).unwrap_or_default();

                                let resp_val = if method == http::Method::POST
                                    && path.ends_with("/reg")
                                {
                                    rc.fetch_add(1, Ordering::Relaxed);
                                    serde_json::json!({
                                        "success": true,
                                        "result": {
                                            "id": "dev-123",
                                            "token": "tok-abc",
                                            "account": { "license": "free-lic" },
                                            "config": {
                                                "interface": {
                                                    "addresses": {
                                                        "v4": "172.16.0.9",
                                                        "v6": "2606:4700:110::9"
                                                    }
                                                },
                                                "peers": [{
                                                    "public_key": DEFAULT_WARP_PUBKEY,
                                                    "endpoint": {
                                                        "v4": "162.159.192.7:0",
                                                        "v6": "[2606:4700:d0::7]:0",
                                                        "host": "engage.cloudflareclient.com:2408",
                                                        "ports": [2408]
                                                    }
                                                }]
                                            }
                                        }
                                    })
                                } else if (method == http::Method::POST
                                    || method == http::Method::PUT)
                                    && path == "/v0i1909051800/reg/dev-123/account"
                                {
                                    lc.fetch_add(1, Ordering::Relaxed);
                                    assert_eq!(body_json["license"], "PLUS-KEY-999");
                                    serde_json::json!({
                                        "success": true,
                                        "result": { "license": "PLUS-KEY-999" }
                                    })
                                } else if method == http::Method::PATCH
                                    && path == "/v0a4471/reg/dev-123"
                                {
                                    pc.fetch_add(1, Ordering::Relaxed);
                                    assert_eq!(body_json["key_type"], "secp256r1");
                                    assert_eq!(body_json["tunnel_type"], "masque");
                                    serde_json::json!({
                                        "success": true,
                                        "result": {
                                            "id": "dev-123",
                                            "config": {
                                                "interface": {
                                                    "addresses": {
                                                        "v4": "172.16.0.10",
                                                        "v6": "2606:4700:110::10"
                                                    }
                                                },
                                                "peers": [{
                                                    "public_key": MASQUE_ENDPOINT_PUBLIC_KEY,
                                                    "endpoint": {
                                                        "v4": "162.159.198.2:443",
                                                        "v6": "[2606:4700:103::2]:443"
                                                    }
                                                }]
                                            }
                                        }
                                    })
                                } else {
                                    panic!("unexpected request {method} {path}");
                                };

                                Ok::<_, std::convert::Infallible>(
                                    http::Response::builder()
                                        .status(200)
                                        .header("content-type", "application/json")
                                        .body(http_body_util::Full::new(bytes::Bytes::from(
                                            serde_json::to_vec(&resp_val).unwrap(),
                                        )))
                                        .unwrap(),
                                )
                            }
                        },
                    );
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, svc)
                        .await;
                });
            }
        });

        let store = Arc::new(MemWarpStore::default());
        let ctx = make_dummy_ctx(Arc::clone(&store) as Arc<dyn WarpProfileStore>);
        let mut opts = WARPEndpointOptions {
            unique_identifier: "unit-test-warp-cache-id".into(),
            mode: "auto".into(),
            ..Default::default()
        };
        opts.profile.license = "PLUS-KEY-999".into();

        let ep1 =
            WarpEndpoint::from_options("warp-reg-1".into(), &opts, &ctx).unwrap();
        *ep1.api_override.lock() = Some(api_addr);

        let cancel = CancelToken::new();
        let wg_cfg = ep1.load_or_register_wg("awg", &cancel).await.unwrap();
        assert_eq!(
            wg_cfg.interface.as_ref().unwrap().addresses.v4,
            "172.16.0.9"
        );
        assert_eq!(reg_calls.load(Ordering::Relaxed), 1);
        assert_eq!(lic_calls.load(Ordering::Relaxed), 1);

        let masque_prof = ep1.load_or_register_masque(&cancel).await.unwrap();
        assert_eq!(masque_prof.ipv4, "172.16.0.10");
        assert_eq!(masque_prof.endpoint_v4, "162.159.198.2");
        assert_eq!(patch_calls.load(Ordering::Relaxed), 1);
        assert_eq!(reg_calls.load(Ordering::Relaxed), 2);

        // Clear in-memory process cache so `ep2` must load from persistent `WarpProfileStore`!
        IN_MEMORY_WARP_STORE.lock().clear();

        let ep2 = WarpEndpoint::from_options("warp-reg-2".into(), &opts, &ctx).unwrap();
        let wg_cached = ep2.load_or_register_wg("awg", &cancel).await.unwrap();
        let mq_cached = ep2.load_or_register_masque(&cancel).await.unwrap();
        assert_eq!(wg_cached.private_key, wg_cfg.private_key);
        assert_eq!(mq_cached.private_key, masque_prof.private_key);
        assert_eq!(
            reg_calls.load(Ordering::Relaxed),
            2,
            "second WarpEndpoint should hit WarpProfileStore without re-registering"
        );
    }
}
