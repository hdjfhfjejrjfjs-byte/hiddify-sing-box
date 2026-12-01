//! All 11 pure-Rust Endpoint implementations (`wireguard`, `awg`, `warp`, `masque-client`,
//! `masque-server`, `openvpn-client`, `openvpn-server`, `openconnect`, `tailscale`,
//! `tunnel-client`, `tunnel-server`) backed by `sing-tun`'s userspace TCP/UDP stack (`Go`)
//! and `VirtualWire` zero-syscall packet pipes.

use std::collections::BTreeMap;
use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;
use std::time::Duration;

use amneziawg_rs::outline::{
    AwgStreamDialer, DeviceConfig, DialerOptions as AwgDialerOptions, PeerConfig, gen_ipc_string,
    parse_ip_prefixes,
};
use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use connect_ip::{
    Conn as ConnectIpConn, DEFAULT_MASQUE_PATH, H2_ALPN, H3_ALPN, H3ClientConn, H3ServerConn,
    IpPrefix as MasqueIpPrefix, IpRoute as MasqueIpRoute, MasqueTemplate, dial_h2, dial_h3,
};
use ipnet::IpNet;
use parking_lot::{Mutex, RwLock};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sing::{
    ArcPacketConn, BoxStream, CancelToken, Dialer, PacketBuf, Socksaddr, TlsClientConnector,
};
use sing_box_common::adapter::{
    ConnectionTracker, Endpoint, Inbound, InboundContext, LastError, Lifecycle, Outbound,
    PreMatchResult, ProxyStatus, Router, RuleSet, StartStage, StatusTracker,
};
use sing_box_common::dialer::build_dialer;
use sing_box_common::tls::build_client_tls;
use sing_box_option::constant::{
    TYPE_AWG, TYPE_MASQUE_CLIENT, TYPE_MASQUE_SERVER, TYPE_OPENCONNECT, TYPE_OPENVPN_CLIENT,
    TYPE_OPENVPN_SERVER, TYPE_TAILSCALE, TYPE_TUNNEL_CLIENT, TYPE_TUNNEL_SERVER, TYPE_WARP,
    TYPE_WIREGUARD,
};
use sing_box_option::protocol::{
    AwgEndpointOptions, AwgOptions, MASQUEClientEndpointOptions, MASQUEOutboundOptions,
    MASQUEServerEndpointOptions, OpenConnectEndpointOptions, OpenVPNClientEndpointOptions,
    OpenVPNServerEndpointOptions, ServerOptions, TailscaleEndpointOptions,
    TunnelClientEndpointOptions, TunnelServerEndpointOptions, WARPEndpointOptions,
    WireGuardEndpointOptions, WireGuardPeer,
};
use sing_box_option::tls::OutboundTLSOptions;
use sing_box_transport::TlsIoAdapter;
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
    Go as UserspaceStack, IpPrefix as TunIpPrefix, MemoryTun, Options as TunOptions, PacketWriter,
    Stack, StackOptions, Tun, VirtualWire,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::Mutex as AsyncMutex;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};

use crate::context::{ProtocolContext, bind_udp_socket, new_inbound_ctx};
use crate::outbound_core::{build_rustls_quic_client, build_rustls_quic_server};

// ============================================================================
// Shared Userspace L3 Stack Helpers (`VirtualWire` + `sing_tun::Go`)
// ============================================================================

struct ClientUserspaceStack {
    wire: VirtualWire,
    stack: Arc<UserspaceStack>,
    dialer: SingStackDialer,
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
        Ok(Self {
            wire,
            stack,
            dialer,
        })
    }

    fn remote_tun(&self) -> Arc<MemoryTun> {
        Arc::clone(&self.wire.b)
    }

    fn close(&self) {
        let _ = self.wire.b.close();
        let _ = self.stack.close();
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
    dialer: SingStackDialer,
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
        Ok(Self {
            wire,
            stack,
            dialer,
        })
    }

    fn remote_tun(&self) -> Arc<MemoryTun> {
        Arc::clone(&self.wire.b)
    }

    fn close(&self) {
        let _ = self.wire.b.close();
        let _ = self.stack.close();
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

fn convert_wg_peers(peers: &[WireGuardPeer]) -> (Vec<PeerConfig>, Vec<IpNet>) {
    let mut out = Vec::with_capacity(peers.len());
    let mut preferred = Vec::new();
    for p in peers {
        let port = if p.port == 0 { 51820 } else { p.port };
        let endpoint = if p.address.is_empty() {
            format!("127.0.0.1:{port}")
        } else if p.address.contains(':') && !p.address.starts_with('[') {
            format!("[{}]:{port}", p.address)
        } else {
            format!("{}:{port}", p.address)
        };
        let psk = if !p.pre_shared_key.is_empty() {
            p.pre_shared_key.clone()
        } else {
            p.preshared_key.clone()
        };
        let mut allowed = Vec::new();
        if p.allowed_ips.is_empty() {
            allowed.push("0.0.0.0/0".into());
            allowed.push("::/0".into());
        } else {
            for net in p.allowed_ips.iter() {
                allowed.push(net.to_string());
                if net.prefix_len() > 0 {
                    preferred.push(*net);
                }
            }
        }
        out.push(PeerConfig {
            public_key: p.public_key.clone(),
            preshared_key: psk,
            endpoint,
            allowed_ips: allowed,
            persistent_keepalive_interval: if p.persistent_keepalive_interval == 0 {
                25
            } else {
                p.persistent_keepalive_interval
            },
        });
    }
    (out, preferred)
}

// ============================================================================
// 1. WireGuardEndpoint & 2. AwgEndpoint (`amneziawg-rs` + `sing-tun`)
// ============================================================================

pub struct WireGuardEndpoint {
    ep_type: &'static str,
    tag: String,
    networks: Vec<String>,
    deps: Vec<String>,
    awg_opts: AwgDialerOptions,
    preferred_nets: Vec<IpNet>,
    on_demand: bool,
    keep_idle: AtomicBool,
    dialer: RwLock<Option<Arc<AwgStreamDialer>>>,
    init_lock: AsyncMutex<()>,
    tracker: StatusTracker,
    last_err: LastError,
}

impl WireGuardEndpoint {
    pub fn from_options(
        tag: String,
        opts: &WireGuardEndpointOptions,
        _ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        if opts.private_key.is_empty() {
            return Err("wireguard endpoint: missing private_key".into());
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
        let (peers, preferred_nets) = convert_wg_peers(&opts.peers);
        let mut dev_cfg = DeviceConfig {
            private_key: opts.private_key.clone(),
            address: addr_strs.clone(),
            mtu: if opts.mtu == 0 { 1408 } else { opts.mtu as usize },
            peers,
            ..Default::default()
        };
        if let Some(ref awg) = opts.awg {
            apply_awg_fields(&mut dev_cfg, awg);
        }
        let ipc = gen_ipc_string(&dev_cfg)?;
        let prefixes = parse_ip_prefixes(&addr_strs).map_err(|e| e.to_string())?;
        let awg_opts = AwgDialerOptions {
            ipc,
            prefixes,
            mtu: dev_cfg.mtu as u32,
            dns: opts.fallback_address.to_vec(),
        };
        Ok(Arc::new(Self {
            ep_type: TYPE_WIREGUARD,
            tag,
            networks: vec!["tcp".into(), "udp".into()],
            deps,
            awg_opts,
            preferred_nets,
            on_demand: opts.on_demand,
            keep_idle: AtomicBool::new(false),
            dialer: RwLock::new(None),
            init_lock: AsyncMutex::new(()),
            tracker: StatusTracker::new(),
            last_err: LastError::new(),
        }))
    }

    pub fn from_awg_options(
        tag: String,
        opts: &AwgEndpointOptions,
        _ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        if opts.private_key.is_empty() {
            return Err("awg endpoint: missing private_key".into());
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
        let (peers, preferred_nets) = convert_wg_peers(&opts.peers);
        let mut dev_cfg = DeviceConfig {
            private_key: opts.private_key.clone(),
            address: addr_strs.clone(),
            mtu: if opts.mtu == 0 { 1408 } else { opts.mtu as usize },
            peers,
            ..Default::default()
        };
        apply_awg_fields(&mut dev_cfg, &opts.awg);
        let ipc = gen_ipc_string(&dev_cfg)?;
        let prefixes = parse_ip_prefixes(&addr_strs).map_err(|e| e.to_string())?;
        let awg_opts = AwgDialerOptions {
            ipc,
            prefixes,
            mtu: dev_cfg.mtu as u32,
            dns: opts.fallback_address.to_vec(),
        };
        Ok(Arc::new(Self {
            ep_type: TYPE_AWG,
            tag,
            networks: vec!["tcp".into(), "udp".into()],
            deps,
            awg_opts,
            preferred_nets,
            on_demand: false,
            keep_idle: AtomicBool::new(false),
            dialer: RwLock::new(None),
            init_lock: AsyncMutex::new(()),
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
        match AwgStreamDialer::new(self.awg_opts.clone()).await {
            Ok(d) => {
                let arc = Arc::new(d);
                *self.dialer.write() = Some(Arc::clone(&arc));
                self.last_err.set(None);
                Ok(arc)
            }
            Err(e) => {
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
        let d = self.ensure_dialer().await?;
        d.dial_stream(cancel, destination).await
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
impl Lifecycle for WireGuardEndpoint {
    async fn start_stage(&self, stage: StartStage, _cancel: &CancelToken) -> io::Result<()> {
        if stage == StartStage::Start && (!self.on_demand || self.keep_idle.load(Ordering::Acquire))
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
        self.tracker.status(self.dialer.read().is_some())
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
// 3. WarpEndpoint (`wg` / `awg` / `masque` / `auto` + Cloudflare registration)
// ============================================================================

#[derive(Serialize)]
struct WarpRegRequest<'a> {
    key: &'a str,
    install_id: &'a str,
    fcm_token: &'a str,
    tos: &'a str,
    model: &'a str,
    #[serde(rename = "type")]
    device_type: &'a str,
    locale: &'a str,
}

#[derive(Deserialize)]
struct WarpRegResponse {
    #[serde(default)]
    config: WarpRegConfig,
}

#[derive(Default, Deserialize)]
struct WarpRegConfig {
    #[serde(default)]
    interface: WarpRegInterface,
    #[serde(default)]
    peers: Vec<WarpRegPeer>,
}

#[derive(Default, Deserialize)]
struct WarpRegInterface {
    #[serde(default)]
    addresses: WarpRegAddresses,
}

#[derive(Default, Deserialize)]
struct WarpRegAddresses {
    #[serde(default)]
    v4: String,
    #[serde(default)]
    v6: String,
}

#[derive(Default, Deserialize)]
struct WarpRegPeer {
    #[serde(default)]
    public_key: String,
    #[serde(default)]
    endpoint: WarpRegEndpoint,
}

#[derive(Default, Deserialize)]
struct WarpRegEndpoint {
    #[serde(default)]
    host: String,
}

const DEFAULT_WARP_PUBKEY: &str = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";

enum WarpActiveBackend {
    WireGuard(Arc<AwgStreamDialer>),
    Masque(Arc<MasqueClientEndpoint>),
}

pub struct WarpEndpoint {
    tag: String,
    networks: Vec<String>,
    deps: Vec<String>,
    opts: WARPEndpointOptions,
    ctx: ProtocolContext,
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
        let mut deps = Vec::new();
        if !opts.dialer.detour.is_empty() {
            deps.push(opts.dialer.detour.clone());
        }
        if !opts.profile.detour.is_empty() && !deps.contains(&opts.profile.detour) {
            deps.push(opts.profile.detour.clone());
        }
        Ok(Arc::new(Self {
            tag,
            networks: vec!["tcp".into(), "udp".into()],
            deps,
            opts: opts.clone(),
            ctx: ctx.clone(),
            backend: RwLock::new(None),
            init_lock: AsyncMutex::new(()),
            tracker: StatusTracker::new(),
            last_err: LastError::new(),
        }))
    }

    async fn register_cloudflare_account(
        &self,
        cancel: &CancelToken,
    ) -> io::Result<(String, String, String, String, String)> {
        self.tracker.set_override(Some(ProxyStatus::Registering));
        let mut sk_bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut sk_bytes);
        let secret = X25519Secret::from(sk_bytes);
        let public = X25519Public::from(&secret);
        let priv_b64 = BASE64_STD.encode(secret.to_bytes());
        let pub_b64 = BASE64_STD.encode(public.as_bytes());

        let dialer = build_dialer(
            &self.opts.dialer,
            Some(Arc::clone(&self.ctx.outbound_manager)),
            Some(self.ctx.dns_manager()),
        )
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

        let tls_opts = OutboundTLSOptions {
            enabled: true,
            server_name: "api.cloudflareclient.com".into(),
            alpn: vec!["http/1.1".into()].into(),
            ..Default::default()
        };
        let tls = build_client_tls("api.cloudflareclient.com", &tls_opts)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?
            .ok_or_else(|| io::Error::other("warp registration TLS missing"))?;

        let api_dest = Socksaddr::parse("api.cloudflareclient.com:443");
        let tcp = dialer.dial_stream(cancel, &api_dest).await?;
        let tls_stream = tls.connect(cancel, tcp).await?;

        let req_json = serde_json::to_vec(&WarpRegRequest {
            key: &pub_b64,
            install_id: "",
            fcm_token: "",
            tos: "2020-09-01T00:00:00.000+00:00",
            model: "PC",
            device_type: "Linux",
            locale: "en_US",
        })
        .map_err(io::Error::other)?;

        let (mut sender, conn) = hyper::client::conn::http1::handshake(
            hyper_util::rt::TokioIo::new(TlsIoAdapter(tls_stream)),
        )
        .await
        .map_err(io::Error::other)?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let req = http::Request::builder()
            .method(http::Method::POST)
            .uri("/v0a4005/reg")
            .header("Host", "api.cloudflareclient.com")
            .header("Content-Type", "application/json")
            .header("CF-Client-Version", "a-6.30-4005")
            .header("User-Agent", "okhttp/3.12.1")
            .body(http_body_util::Full::new(bytes::Bytes::from(req_json)))
            .map_err(io::Error::other)?;

        let resp = sender.send_request(req).await.map_err(io::Error::other)?;
        if !resp.status().is_success() {
            return Err(io::Error::other(format!(
                "warp registration returned HTTP {}",
                resp.status()
            )));
        }
        let body_bytes = http_body_util::BodyExt::collect(resp.into_body())
            .await
            .map_err(io::Error::other)?
            .to_bytes();
        let parsed: WarpRegResponse =
            serde_json::from_slice(&body_bytes).map_err(io::Error::other)?;

        let v4 = if parsed.config.interface.addresses.v4.is_empty() {
            "172.16.0.2/32".to_string()
        } else if parsed.config.interface.addresses.v4.contains('/') {
            parsed.config.interface.addresses.v4
        } else {
            format!("{}/32", parsed.config.interface.addresses.v4)
        };
        let v6 = if parsed.config.interface.addresses.v6.is_empty() {
            "2606:4700:110::2/128".to_string()
        } else if parsed.config.interface.addresses.v6.contains('/') {
            parsed.config.interface.addresses.v6
        } else {
            format!("{}/128", parsed.config.interface.addresses.v6)
        };
        let peer_pk = parsed
            .config
            .peers
            .first()
            .map(|p| p.public_key.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_WARP_PUBKEY.into());
        let peer_ep = parsed
            .config
            .peers
            .first()
            .map(|p| p.endpoint.host.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "engage.cloudflareclient.com:2408".into());

        self.tracker.set_override(None);
        Ok((priv_b64, v4, v6, peer_pk, peer_ep))
    }

    async fn ensure_backend(&self, cancel: &CancelToken) -> io::Result<()> {
        if self.backend.read().is_some() {
            return Ok(());
        }
        let _g = self.init_lock.lock().await;
        if self.backend.read().is_some() {
            return Ok(());
        }

        let use_masque = self.opts.mode.eq_ignore_ascii_case("masque")
            || (self.opts.mode.is_empty()
                && self
                    .opts
                    .masque
                    .as_ref()
                    .is_some_and(|m| m.is_enabled()));

        if use_masque {
            let mut m_out = MASQUEOutboundOptions {
                dialer: self.opts.dialer.clone(),
                profile: self.opts.profile.clone(),
                mtu: if self.opts.mtu == 0 { 1280 } else { self.opts.mtu },
                scanner: self.opts.scanner.clone(),
                ..Default::default()
            };
            if let Some(ref wm) = self.opts.masque {
                m_out.tls = wm.tls.clone();
                m_out.use_ipv6 = wm.use_ipv6;
                m_out.udp_keepalive_period = wm.udp_keepalive_period;
                m_out.udp_initial_packet_size = wm.udp_initial_packet_size;
                m_out.reconnect_delay = wm.reconnect_delay;
                m_out.vhttp = wm.vhttp.clone();
                m_out.server_name = wm.server_name.clone();
                m_out.device = wm.device.clone();
            }
            let ep_opts = masque_outbound_to_client_endpoint(&m_out);
            let masque_ep =
                MasqueClientEndpoint::from_options(self.tag.clone(), &ep_opts, &self.ctx)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            masque_ep.start_stage(StartStage::Start, cancel).await?;
            *self.backend.write() = Some(WarpActiveBackend::Masque(masque_ep));
            self.last_err.set(None);
            return Ok(());
        }

        let (priv_key, addrs, peer_pk, peer_ep) = if !self.opts.private_key.is_empty() {
            let mut addrs = Vec::new();
            if let Some(ref iface) = self.opts.interface {
                if !iface.addresses.v4.is_empty() {
                    let v4 = if iface.addresses.v4.contains('/') {
                        iface.addresses.v4.clone()
                    } else {
                        format!("{}/32", iface.addresses.v4)
                    };
                    addrs.push(v4);
                }
                if !iface.addresses.v6.is_empty() {
                    let v6 = if iface.addresses.v6.contains('/') {
                        iface.addresses.v6.clone()
                    } else {
                        format!("{}/128", iface.addresses.v6)
                    };
                    addrs.push(v6);
                }
            }
            if addrs.is_empty() {
                addrs.push("172.16.0.2/32".into());
            }
            let pk = self
                .opts
                .peers
                .first()
                .map(|p| p.public_key.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| DEFAULT_WARP_PUBKEY.into());
            let ep_host = if !self.opts.server.server.is_empty() {
                let port = if self.opts.server.server_port == 0 {
                    2408
                } else {
                    self.opts.server.server_port
                };
                format!("{}:{port}", self.opts.server.server)
            } else if let Some(p) = self.opts.peers.first() {
                if !p.endpoint.host.is_empty() {
                    p.endpoint.host.clone()
                } else if !p.endpoint.v4.is_empty() {
                    p.endpoint.v4.clone()
                } else {
                    "engage.cloudflareclient.com:2408".into()
                }
            } else {
                "engage.cloudflareclient.com:2408".into()
            };
            (self.opts.private_key.clone(), addrs, pk, ep_host)
        } else if !self.opts.profile.private_key.is_empty() {
            let ep_host = if !self.opts.server.server.is_empty() {
                let port = if self.opts.server.server_port == 0 {
                    2408
                } else {
                    self.opts.server.server_port
                };
                format!("{}:{port}", self.opts.server.server)
            } else {
                "engage.cloudflareclient.com:2408".into()
            };
            (
                self.opts.profile.private_key.clone(),
                vec!["172.16.0.2/32".into()],
                DEFAULT_WARP_PUBKEY.into(),
                ep_host,
            )
        } else {
            let (sk, v4, v6, pk, ep) = self.register_cloudflare_account(cancel).await?;
            let host_ep = if !self.opts.server.server.is_empty() {
                let port = if self.opts.server.server_port == 0 {
                    2408
                } else {
                    self.opts.server.server_port
                };
                format!("{}:{port}", self.opts.server.server)
            } else {
                ep
            };
            (sk, vec![v4, v6], pk, host_ep)
        };

        let mut dev_cfg = DeviceConfig {
            private_key: priv_key,
            address: addrs.clone(),
            mtu: if self.opts.mtu == 0 {
                1280
            } else {
                self.opts.mtu as usize
            },
            peers: vec![PeerConfig {
                public_key: peer_pk,
                preshared_key: String::new(),
                endpoint: peer_ep,
                allowed_ips: vec!["0.0.0.0/0".into(), "::/0".into()],
                persistent_keepalive_interval: 25,
            }],
            ..Default::default()
        };
        if let Some(ref awg) = self.opts.awg {
            apply_awg_fields(&mut dev_cfg, awg);
        } else if self.opts.mode.eq_ignore_ascii_case("awg")
            || self.opts.mode.eq_ignore_ascii_case("auto")
            || !self.opts.noise.is_empty()
        {
            dev_cfg.jc = 4;
            dev_cfg.jmin = 40;
            dev_cfg.jmax = 70;
        }
        let ipc =
            gen_ipc_string(&dev_cfg).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let prefixes = parse_ip_prefixes(&addrs)?;
        let dialer = AwgStreamDialer::new(AwgDialerOptions {
            ipc,
            prefixes,
            mtu: dev_cfg.mtu as u32,
            dns: self.opts.fallback_address.to_vec(),
        })
        .await
        .inspect_err(|e| {
            self.last_err.set(Some(e.to_string()));
        })?;

        *self.backend.write() = Some(WarpActiveBackend::WireGuard(Arc::new(dialer)));
        self.last_err.set(None);
        Ok(())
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
        let guard = self.backend.read().as_ref().map(|b| match b {
            WarpActiveBackend::WireGuard(d) => (Some(Arc::clone(d)), None),
            WarpActiveBackend::Masque(m) => (None, Some(Arc::clone(m))),
        });
        match guard {
            Some((Some(d), _)) => d.dial_stream(cancel, destination).await,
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
        let guard = self.backend.read().as_ref().map(|b| match b {
            WarpActiveBackend::WireGuard(d) => (Some(Arc::clone(d)), None),
            WarpActiveBackend::Masque(m) => (None, Some(Arc::clone(m))),
        });
        match guard {
            Some((Some(d), _)) => d.listen_packet(cancel, destination).await,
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
    async fn close(&self) -> io::Result<()> {
        let taken = self.backend.write().take();
        match taken {
            Some(WarpActiveBackend::WireGuard(d)) => d.close().await,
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
        self.tracker.status(self.backend.read().is_some())
    }
    fn status_error(&self) -> Option<String> {
        self.last_err.get()
    }
}

#[async_trait]
impl Endpoint for WarpEndpoint {}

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
        "consumer-masque.cloudflareclient.com".to_string()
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
    cancel: CancelToken,
}

pub struct MasqueClientEndpoint {
    tag: String,
    networks: Vec<String>,
    deps: Vec<String>,
    opts: MASQUEClientEndpointOptions,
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

    async fn connect_session(&self, cancel: &CancelToken) -> io::Result<ConnectIpConn> {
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

        if self.opts.version != 2 {
            let target_ip: SocketAddr = tokio::net::lookup_host((self.opts.server.server.as_str(), port))
                .await?
                .next()
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::AddrNotAvailable, "masque host unresolvable")
                })?;
            let bind_addr: SocketAddr = if target_ip.is_ipv6() {
                "[::]:0".parse().expect("valid v6")
            } else {
                "0.0.0.0:0".parse().expect("valid v4")
            };
            let mut ep = quinn::Endpoint::client(bind_addr)?;
            let quic_crypto =
                quinn::crypto::rustls::QuicClientConfig::try_from(self.quic_cfg.clone())
                    .map_err(|e| io::Error::other(e.to_string()))?;
            let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
            let mut tp = quinn::TransportConfig::default();
            tp.datagram_receive_buffer_size(Some(1024 * 1024));
            tp.keep_alive_interval(Some(Duration::from_secs(15)));
            client_cfg.transport_config(Arc::new(tp));
            ep.set_default_client_config(client_cfg);

            match ep.connect(target_ip, sni) {
                Ok(connecting) => {
                    if let Ok(qconn) = connecting.await {
                        if let Ok(h3_cli) = H3ClientConn::new(qconn).await {
                            if let Ok((conn, _)) =
                                dial_h3(&h3_cli, &template, "connect-ip", &headers, true).await
                            {
                                return Ok(conn);
                            }
                        }
                    }
                }
                Err(e) if self.opts.disable_version_fallback => {
                    return Err(io::Error::other(e.to_string()));
                }
                Err(_) => {}
            }
            if self.opts.disable_version_fallback {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "masque HTTP/3 handshake failed",
                ));
            }
        }

        // HTTP/2 CONNECT-IP fallback (or primary when `version == 2`)
        let dest = Socksaddr::parse(&format!("{}:{port}", self.opts.server.server));
        let tcp = self.dialer.dial_stream(cancel, &dest).await?;
        let tls_stream: BoxStream = if let Some(ref tls) = self.tls_h2 {
            Box::new(TlsIoAdapter(tls.connect(cancel, tcp).await?))
        } else {
            tcp
        };
        let _ = H2_ALPN;
        let (conn, _) = dial_h2(tls_stream, &template, &headers)
            .await
            .map_err(|e| io::Error::other(e.to_string()))?;
        Ok(conn)
    }

    async fn ensure_active(&self, cancel: &CancelToken) -> io::Result<Arc<ActiveMasqueClient>> {
        if let Some(a) = self.active.read().clone() {
            return Ok(a);
        }
        let _g = self.init_lock.lock().await;
        if let Some(a) = self.active.read().clone() {
            return Ok(a);
        }
        let conn = match self.connect_session(cancel).await {
            Ok(c) => c,
            Err(e) => {
                self.last_err.set(Some(e.to_string()));
                return Err(e);
            }
        };

        if !self.opts.advertise_routes.is_empty() {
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

        let assigned = tokio::time::timeout(Duration::from_millis(250), conn.local_prefixes())
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or_default();
        let tun_prefixes: Vec<TunIpPrefix> = assigned
            .iter()
            .filter_map(|p| TunIpPrefix::new(p.addr(), p.prefix_len()).ok())
            .collect();

        let stack = ClientUserspaceStack::open(&tun_prefixes, self.opts.mtu)?;
        let session_cancel = CancelToken::new();

        let tun_tx = stack.remote_tun();
        let conn_tx = conn.clone();
        let cancel_tx = session_cancel.child();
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
        });

        let tun_rx = stack.remote_tun();
        let conn_rx = conn.clone();
        let cancel_rx = session_cancel.child();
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
        });

        let arc = Arc::new(ActiveMasqueClient {
            conn,
            stack,
            cancel: session_cancel,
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
        a.stack.dialer.dial_stream(cancel, destination).await
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        let a = self.ensure_active(cancel).await?;
        a.stack.dialer.listen_packet(cancel, destination).await
    }
}

#[async_trait]
impl Lifecycle for MasqueClientEndpoint {
    async fn start_stage(&self, stage: StartStage, cancel: &CancelToken) -> io::Result<()> {
        if stage == StartStage::Start
            && (!self.opts.on_demand || self.keep_idle.load(Ordering::Acquire))
        {
            let _ = self.ensure_active(cancel).await?;
        }
        Ok(())
    }

    async fn close(&self) -> io::Result<()> {
        let taken = self.active.write().take();
        if let Some(a) = taken {
            a.cancel.cancel();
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
        self.tracker.status(self.active.read().is_some())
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
        stack.dialer.dial_stream(cancel, destination).await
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
        stack.dialer.listen_packet(cancel, destination).await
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
        s.dialer.dial_stream(cancel, destination).await
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        let s = self.ensure_started(cancel).await?;
        s.dialer.listen_packet(cancel, destination).await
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
        stack.dialer.dial_stream(cancel, destination).await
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
        stack.dialer.listen_packet(cancel, destination).await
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
        s.dialer.dial_stream(cancel, destination).await
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        let s = self.ensure_started(cancel).await?;
        s.dialer.listen_packet(cancel, destination).await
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
        s.dialer.dial_stream(cancel, destination).await
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        let s = self.ensure_started(cancel).await?;
        s.dialer.listen_packet(cancel, destination).await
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
        s.dialer.dial_stream(cancel, destination).await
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
        s.dialer.listen_packet(cancel, destination).await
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
