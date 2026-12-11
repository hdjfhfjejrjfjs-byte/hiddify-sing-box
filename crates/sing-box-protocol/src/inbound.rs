//! Pure-Rust Inbound implementations (`tun`, `redirect`, `tproxy`, `direct`, `socks`, `http`,
//! `mixed`, `shadowsocks`, `vmess`, `vless`, `hysteria`, `hysteria2`, `tuic`, `anytls`,
//! `shadowtls`, `snell`, `ssh`, `trusttunnel`, `mieru`, `sudoku`, `call`, `bond`, `cloudflared`,
//! `tailcat`; `naive` and `trojan` live in `naive.rs` and `trojan.rs`).

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use hiddify_sudoku::call_tunnel::{TunnelObfuscator, derive_secret_from_join_link};
use hiddify_sudoku::crypto::RecordSession;
use hiddify_sudoku::httpmask::{looks_like_http_request_start, validate_http_request_line};
use hiddify_sudoku::kip::{
    HandshakeReplayProtector, KipClientHello, KipServerHello, decode_address_bytes,
    decode_kip_header, derive_psk_directional_bases, derive_session_directional_bases,
    encode_kip_message, kip_user_hash_from_key, kip_user_hash_hex_from_key, x25519_shared_secret,
};
use hiddify_sudoku::obfs::{SudokuStreamCodec, new_table_pair};
use mieru::{
    MieruServer, MieruServerConfig, MieruServerListen, MieruUserConfig,
    TransportProtocol as MieruProto,
};
use parking_lot::Mutex;
use rand::RngCore;
use sing::http::server_accept_http_proxy;
use sing::socks::{
    AcceptedSocksRequest, AssociatePacketConn, server_accept_socks,
    write_socks5_udp_associate_reply,
};
use sing::uot::{LEGACY_MAGIC_ADDRESS, MAGIC_ADDRESS, UotConn, UotRequest};
use sing::{
    ArcPacketConn, AsyncPacketConn, AsyncStream, Authenticator, BoxStream, CachedStream,
    CancelToken, Dialer, PacketBuf, Socksaddr, SystemDialer, TlsServerAcceptor,
    copy_bidirectional_relay,
};
use sing_anytls::{AnyTlsHandler, AnyTlsMultiService, AnyTlsServiceOptions};
use sing_box_common::adapter::{Inbound, Lifecycle, PreMatchAction, StartStage};
use sing_box_common::dialer::build_dialer;
use sing_box_common::tls::build_server_tls;
use sing_box_option::constant::{
    HYSTERIA2_MASQUERADE_TYPE_STRING, MBPS_TO_BPS, TYPE_ANYTLS, TYPE_BOND, TYPE_CALL,
    TYPE_CLOUDFLARED, TYPE_DIRECT, TYPE_HTTP, TYPE_HYSTERIA, TYPE_HYSTERIA2, TYPE_MIERU,
    TYPE_MIXED, TYPE_REDIRECT, TYPE_SHADOWSOCKS, TYPE_SHADOWTLS, TYPE_SNELL, TYPE_SOCKS, TYPE_SSH,
    TYPE_SUDOKU, TYPE_TAILCAT, TYPE_TPROXY, TYPE_TRUST_TUNNEL, TYPE_TUIC, TYPE_TUN, TYPE_VLESS,
    TYPE_VMESS,
};
use sing_box_option::protocol::{
    AnyTLSInboundOptions, AuthUser, BondInboundOptions, CallInboundOptions,
    CloudflaredInboundOptions, DirectInboundOptions, HTTPMixedInboundOptions,
    Hysteria2InboundOptions, HysteriaInboundOptions, MieruInboundOptions, RedirectInboundOptions,
    SSHInboundOptions, ShadowsocksInboundOptions, ShadowTLSInboundOptions, SnellInboundOptions,
    SocksInboundOptions, SudokuInboundOptions, TProxyInboundOptions, TUICInboundOptions,
    TailcatInboundOptions, TrustTunnelInboundOptions, TunInboundOptions, VLESSInboundOptions,
    VMessInboundOptions,
};
use sing_box_transport::{
    SimpleObfsMode, TlsIoAdapter, V2RayServerTransport, V2RayStreamHandler,
    accept_simple_obfs_server, build_mux_service,
};
use sing_cloudflared::{Service as CloudflaredService, ServiceOptions as CloudflaredServiceOptions};
use sing_mux::{
    MuxHandler, MuxServerStream, Service as MuxService, mux_destination,
};
use sing_quic::{
    HYSTERIA_DEFAULT_ALPN, Hysteria2Obfs as QuicHy2Obfs, Hysteria2Service,
    Hysteria2ServiceOptions, HysteriaService, HysteriaServiceOptions, QuicServerHandler,
    StaticMasquerade, TuicService, TuicServiceOptions,
};
use sing_shadowsocks::{
    ObfsFallbackRecorder, ServiceOptions as SsServiceOptions, ShadowsocksHandler,
    ShadowsocksMultiService, ShadowsocksService,
};
use sing_shadowtls::{
    ShadowTlsHandler, ShadowTlsHandshakeConfig, ShadowTlsService, ShadowTlsServiceConfig,
    ShadowTlsUser, WildcardSni,
};
use sing_snell::{
    ObfsMode, SnellHandler, SnellMultiService, SnellV5ServiceOptions, SnellV6Mode,
    SnellV6ServiceOptions,
};
use sing_trusttunnel::{
    Service as TrustTunnelService, ServiceOptions as TrustTunnelServiceOptions, TrustTunnelHandler,
};
use sing_tun::sing_compat::{AsyncTunHandler, TokioHandlerBridge};
use sing_tun::{
    FlowAction, FlowVerdict, IpPrefix as TunIpPrefix, Options as TunOptions, PacketWriter, Stack,
    StackOptions, Tun, new_stack, new_tun,
};
use sing_vmess::packetaddr::{
    PacketAddrConn, SEQ_PACKET_MAGIC_ADDRESS as PACKET_ADDR_MAGIC_ADDRESS,
};
use sing_vmess::{
    Service as VmessService, ServiceOptions as VmessServiceOptions, VmessHandler, parse_user_uuid,
    vless,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::UdpSocket;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};

use crate::context::{
    ProtocolContext, bind_tcp_listener, bind_udp_socket, default_networks, new_inbound_ctx,
    unwrap_inbound_tcp,
};
use crate::outbound_core::{
    VlessServerDecryption, build_rustls_quic_server, map_quic_options,
};
use crate::outbound_ext::{
    KIP_TYPE_CLIENT_HELLO, KIP_TYPE_OPEN_TCP, KIP_TYPE_SERVER_HELLO, SudokuFramedStream,
};

fn build_authenticator(users: &[AuthUser]) -> Option<Arc<Authenticator>> {
    if users.is_empty() {
        return None;
    }
    let pairs: Vec<sing::AuthUser> = users
        .iter()
        .map(|u| sing::AuthUser {
            username: u.username.clone(),
            password: u.password.clone(),
        })
        .collect();
    Some(Arc::new(Authenticator::new(pairs)))
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_tcp_or_uot(
    in_type: &str,
    in_tag: &str,
    ctx: &ProtocolContext,
    cancel: CancelToken,
    mut stream: BoxStream,
    source: Socksaddr,
    destination: Socksaddr,
    user: Option<String>,
) -> io::Result<()> {
    let host = destination.host_str();
    if host == MAGIC_ADDRESS {
        let req = UotRequest::read_from(&mut stream).await?;
        let dst = req.destination.clone();
        let conn: ArcPacketConn = Arc::new(UotConn::new(stream, req));
        let ictx = new_inbound_ctx(in_type, in_tag, "udp", source, dst, user);
        return ctx.router.route_packet_conn(cancel, conn, ictx).await;
    }
    if host == LEGACY_MAGIC_ADDRESS {
        let conn: ArcPacketConn = Arc::new(UotConn::new(
            stream,
            UotRequest {
                is_connect: false,
                destination: destination.clone(),
            },
        ));
        let ictx = new_inbound_ctx(in_type, in_tag, "udp", source, destination, user);
        return ctx.router.route_packet_conn(cancel, conn, ictx).await;
    }
    let ictx = new_inbound_ctx(in_type, in_tag, "tcp", source, destination, user);
    ctx.router.route_stream(cancel, stream, ictx).await
}

struct SharedMuxDispatch {
    in_type: &'static str,
    tag: String,
    ctx: ProtocolContext,
}

#[async_trait]
impl MuxHandler for SharedMuxDispatch {
    async fn on_tcp_stream(
        &self,
        cancel: CancelToken,
        stream: MuxServerStream,
        source: Socksaddr,
        destination: Socksaddr,
    ) {
        let ictx = new_inbound_ctx(self.in_type, &self.tag, "tcp", source, destination, None);
        let _ = self
            .ctx
            .router
            .route_stream(cancel, Box::new(stream), ictx)
            .await;
    }

    async fn on_udp_packet_conn(
        &self,
        cancel: CancelToken,
        conn: ArcPacketConn,
        source: Socksaddr,
        destination: Socksaddr,
    ) {
        let ictx = new_inbound_ctx(self.in_type, &self.tag, "udp", source, destination, None);
        let _ = self.ctx.router.route_packet_conn(cancel, conn, ictx).await;
    }
}

// ============================================================================
// 1. TunInbound (`sing-tun`)
// ============================================================================

struct TunInboundBridge {
    tag: String,
    opts: TunInboundOptions,
    ctx: ProtocolContext,
}

#[async_trait]
impl AsyncTunHandler for TunInboundBridge {
    fn judge_flow(
        &self,
        protocol: u8,
        source: SocketAddr,
        destination: SocketAddr,
        first_packet: &[u8],
    ) -> FlowVerdict {
        let net = if protocol == 6 { "tcp" } else { "udp" };
        let mut ictx = new_inbound_ctx(
            TYPE_TUN,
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
        let mut ictx = new_inbound_ctx(TYPE_TUN, &self.tag, "tcp", source, destination, None);
        ictx.udp_disable_domain_unmapping = self.opts.udp_disable_domain_unmapping;
        self.ctx.router.route_stream(cancel, stream, ictx).await
    }

    async fn handle_udp_connection(
        &self,
        cancel: CancelToken,
        conn: ArcPacketConn,
        source: Socksaddr,
        destination: Socksaddr,
    ) -> io::Result<()> {
        let mut ictx = new_inbound_ctx(TYPE_TUN, &self.tag, "udp", source, destination, None);
        ictx.udp_disable_domain_unmapping = self.opts.udp_disable_domain_unmapping;
        if let Some(d) = self.opts.udp_timeout.as_duration() {
            ictx.udp_timeout = Some(d);
        }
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
        let ictx = new_inbound_ctx(TYPE_TUN, &self.tag, "udp", source, destination.clone(), None);
        if let Ok(resp) = self.ctx.router.hijack_dns_packet(&tok, &payload, &ictx).await {
            let tun_src = sing_tun::sing_compat::to_tun_socksaddr(&destination);
            let _ = writer.write_packet(&resp, &tun_src);
        }
    }
}

type TunStackPair = (Arc<dyn Tun>, Box<dyn Stack>);

pub struct TunInbound {
    tag: String,
    opts: TunInboundOptions,
    ctx: ProtocolContext,
    stack_slot: Mutex<Option<TunStackPair>>,
}

impl TunInbound {
    pub fn from_options(
        tag: String,
        opts: TunInboundOptions,
        ctx: ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        Ok(Arc::new(Self {
            tag,
            opts,
            ctx,
            stack_slot: Mutex::new(None),
        }))
    }
}

fn ipnet_to_tun(net: ipnet::IpNet) -> Result<TunIpPrefix, io::Error> {
    TunIpPrefix::new(net.addr(), net.prefix_len())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))
}

#[async_trait]
impl Lifecycle for TunInbound {
    async fn start_stage(&self, stage: StartStage, _cancel: &CancelToken) -> io::Result<()> {
        if stage == StartStage::PostStart {
            let tun_dev = self
                .stack_slot
                .lock()
                .as_ref()
                .map(|(tun, _)| Arc::clone(tun));
            if let Some(tun) = tun_dev {
                let if_name = tun.name().unwrap_or_default();
                if let Err(e) = tun.start() {
                    self.ctx.logger.error(format!(
                        "inbound/tun[{}]: start TUN routes on {if_name} failed: {e}",
                        self.tag
                    ));
                    return Err(io::Error::other(format!("start TUN routes: {e}")));
                }
                self.ctx.logger.info(format!(
                    "inbound/tun[{}]: routes configured on {if_name} (auto_route={})",
                    self.tag, self.opts.auto_route
                ));
            }
            return Ok(());
        }
        if stage != StartStage::Start {
            return Ok(());
        }
        let mut inet4 = Vec::new();
        let mut inet6 = Vec::new();
        for net in self
            .opts
            .address
            .iter()
            .chain(self.opts.inet4_address.iter())
            .chain(self.opts.inet6_address.iter())
        {
            let p = ipnet_to_tun(*net)?;
            if net.addr().is_ipv4() {
                inet4.push(p);
            } else {
                inet6.push(p);
            }
        }
        let mut route4 = Vec::new();
        let mut route6 = Vec::new();
        for net in self
            .opts
            .route_address
            .iter()
            .chain(self.opts.inet4_route_address.iter())
            .chain(self.opts.inet6_route_address.iter())
        {
            let p = ipnet_to_tun(*net)?;
            if net.addr().is_ipv4() {
                route4.push(p);
            } else {
                route6.push(p);
            }
        }
        for set_tag in self.opts.route_address_set.iter() {
            if let Some(rs) = self.ctx.router.rule_set(set_tag) {
                for net in rs.extract_ip_prefixes() {
                    let p = ipnet_to_tun(net)?;
                    if net.addr().is_ipv4() {
                        route4.push(p);
                    } else {
                        route6.push(p);
                    }
                }
            }
        }
        let mut excl4 = Vec::new();
        let mut excl6 = Vec::new();
        for net in self
            .opts
            .route_exclude_address
            .iter()
            .chain(self.opts.inet4_route_exclude_address.iter())
            .chain(self.opts.inet6_route_exclude_address.iter())
        {
            let p = ipnet_to_tun(*net)?;
            if net.addr().is_ipv4() {
                excl4.push(p);
            } else {
                excl6.push(p);
            }
        }
        for set_tag in self.opts.route_exclude_address_set.iter() {
            if let Some(rs) = self.ctx.router.rule_set(set_tag) {
                for net in rs.extract_ip_prefixes() {
                    let p = ipnet_to_tun(net)?;
                    if net.addr().is_ipv4() {
                        excl4.push(p);
                    } else {
                        excl6.push(p);
                    }
                }
            }
        }

        let use_platform_tun = self
            .ctx
            .outbound_manager
            .platform_hooks()
            .is_some_and(|h| h.under_network_extension())
            || cfg!(target_os = "ios")
            || cfg!(target_os = "android");
        let resolved_tun_name = if self.opts.interface_name.is_empty() && !use_platform_tun {
            sing_tun::calculate_interface_name("")
        } else {
            self.opts.interface_name.clone()
        };

        let mut tun_opts = TunOptions {
            name: resolved_tun_name,
            mtu: if self.opts.mtu == 0 {
                9000
            } else {
                self.opts.mtu
            },
            gso: self.opts.gso,
            auto_route: self.opts.auto_route,
            strict_route: self.opts.strict_route,
            inet4_address: inet4,
            inet6_address: inet6,
            inet4_route_address: route4,
            inet6_route_address: route6,
            inet4_route_exclude_address: excl4,
            inet6_route_exclude_address: excl6,
            include_interface: self.opts.include_interface.to_vec(),
            exclude_interface: self.opts.exclude_interface.to_vec(),
            include_uid: self
                .opts
                .include_uid
                .iter()
                .map(|&u| sing_tun::UidRange::single(u))
                .collect(),
            exclude_uid: self
                .opts
                .exclude_uid
                .iter()
                .map(|&u| sing_tun::UidRange::single(u))
                .collect(),
            include_package: self.opts.include_package.to_vec(),
            exclude_package: self.opts.exclude_package.to_vec(),
            interface_monitor: self.ctx.interface_monitor.clone(),
            ..TunOptions::default()
        };

        if let Some(hooks) = self.ctx.outbound_manager.platform_hooks() {
            if hooks.under_network_extension()
                || cfg!(target_os = "ios")
                || cfg!(target_os = "android")
            {
                let mut host_opts = self.opts.clone();
                if host_opts.mtu == 0 {
                    host_opts.mtu = tun_opts.mtu;
                }
                let fd = hooks
                    .open_tun(&host_opts)
                    .map_err(|e| io::Error::other(format!("platform open_tun: {e}")))?;
                tun_opts.file_descriptor = fd;
                tun_opts.exp_external_configuration = true;
            }
        }

        let tun_dev: Arc<dyn Tun> = Arc::from(new_tun(tun_opts.clone()).map_err(|e| {
            self.ctx
                .logger
                .error(format!("inbound/tun[{}]: open TUN device failed: {e}", self.tag));
            io::Error::other(format!("open TUN device: {e}"))
        })?);
        if tun_opts.name.is_empty() {
            if let Ok(actual_name) = tun_dev.name() {
                tun_opts.name = actual_name;
            }
        }
        self.ctx.logger.info(format!(
            "inbound/tun[{}]: opened {} (mtu={}, stack={})",
            self.tag,
            tun_opts.name,
            tun_opts.mtu,
            if self.opts.stack.is_empty() {
                "mixed"
            } else {
                self.opts.stack.as_str()
            }
        ));
        let bridge = TokioHandlerBridge::new(
            tokio::runtime::Handle::current(),
            Arc::new(TunInboundBridge {
                tag: self.tag.clone(),
                opts: self.opts.clone(),
                ctx: self.ctx.clone(),
            }),
        );
        let mut stack_opts = StackOptions::new(Arc::clone(&tun_dev), tun_opts);
        stack_opts.handler = Some(bridge);
        let stack_name = if self.opts.stack.is_empty() {
            "mixed"
        } else {
            self.opts.stack.as_str()
        };
        let stack = new_stack(stack_name, stack_opts)
            .map_err(|e| io::Error::other(format!("create TUN stack: {e}")))?;
        stack
            .start()
            .map_err(|e| io::Error::other(format!("start TUN stack: {e}")))?;
        *self.stack_slot.lock() = Some((tun_dev, stack));
        Ok(())
    }

    async fn close(&self) -> io::Result<()> {
        if let Some((tun, stack)) = self.stack_slot.lock().take() {
            let _ = stack.close();
            let _ = tun.close();
        }
        Ok(())
    }
}

#[async_trait]
impl Inbound for TunInbound {
    fn inbound_type(&self) -> &str {
        TYPE_TUN
    }
    fn tag(&self) -> &str {
        &self.tag
    }
}

// ============================================================================
// 2. RedirectInbound, TProxyInbound, DirectInbound
// ============================================================================

pub struct RedirectInbound {
    in_type: &'static str,
    tag: String,
    listen: sing_box_option::protocol::ListenOptions,
    ctx: ProtocolContext,
    cancel: Mutex<CancelToken>,
}

impl RedirectInbound {
    pub fn from_redirect(
        tag: String,
        opts: RedirectInboundOptions,
        ctx: ProtocolContext,
    ) -> Arc<Self> {
        Arc::new(Self {
            in_type: TYPE_REDIRECT,
            tag,
            listen: opts.listen,
            ctx,
            cancel: Mutex::new(CancelToken::new()),
        })
    }

    pub fn from_tproxy(tag: String, opts: TProxyInboundOptions, ctx: ProtocolContext) -> Arc<Self> {
        Arc::new(Self {
            in_type: TYPE_TPROXY,
            tag,
            listen: opts.listen,
            ctx,
            cancel: Mutex::new(CancelToken::new()),
        })
    }
}

#[async_trait]
impl Lifecycle for RedirectInbound {
    async fn start_stage(&self, stage: StartStage, _cancel: &CancelToken) -> io::Result<()> {
        if stage != StartStage::Start {
            return Ok(());
        }
        let tok = CancelToken::new();
        *self.cancel.lock() = tok.clone();
        let listener = bind_tcp_listener(&self.listen).await?;
        let in_type = self.in_type;
        let tag = self.tag.clone();
        let ctx = self.ctx.clone();
        let lopts = self.listen.clone();
        tokio::spawn(async move {
            loop {
                let acc = tokio::select! {
                    _ = tok.cancelled() => break,
                    r = listener.accept() => r,
                };
                let Ok((tcp, peer)) = acc else { break };
                let local_dst = tcp
                    .local_addr()
                    .map(Socksaddr::from_socket_addr)
                    .unwrap_or_default();
                let child = tok.child();
                let tag_c = tag.clone();
                let ctx_c = ctx.clone();
                let lo = lopts.clone();
                tokio::spawn(async move {
                    if let Ok((s, src)) = unwrap_inbound_tcp(Box::new(tcp), peer, &lo).await {
                        let ictx = new_inbound_ctx(in_type, &tag_c, "tcp", src, local_dst, None);
                        let _ = ctx_c.router.route_stream(child, s, ictx).await;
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
impl Inbound for RedirectInbound {
    fn inbound_type(&self) -> &str {
        self.in_type
    }
    fn tag(&self) -> &str {
        &self.tag
    }
}

struct SingleUdpReplyConn {
    socket: Arc<UdpSocket>,
    client_peer: SocketAddr,
    initial: Mutex<Option<(Vec<u8>, Socksaddr)>>,
}

#[async_trait]
impl AsyncPacketConn for SingleUdpReplyConn {
    async fn read_packet(&self, buf: &mut PacketBuf) -> io::Result<Socksaddr> {
        let taken = self.initial.lock().take();
        if let Some((data, dst)) = taken {
            buf.extend(data.len()).copy_from_slice(&data);
            return Ok(dst);
        }
        std::future::pending().await
    }

    async fn write_packet(&self, packet: PacketBuf, _destination: &Socksaddr) -> io::Result<()> {
        self.socket.send_to(packet.bytes(), self.client_peer).await?;
        Ok(())
    }
}

pub struct DirectInbound {
    tag: String,
    opts: DirectInboundOptions,
    ctx: ProtocolContext,
    cancel: Mutex<CancelToken>,
}

impl DirectInbound {
    pub fn from_options(tag: String, opts: DirectInboundOptions, ctx: ProtocolContext) -> Arc<Self> {
        Arc::new(Self {
            tag,
            opts,
            ctx,
            cancel: Mutex::new(CancelToken::new()),
        })
    }

    fn target_destination(&self, fallback: Socksaddr) -> Socksaddr {
        let host = if !self.opts.override_address.is_empty() {
            self.opts.override_address.clone()
        } else {
            fallback.host_str()
        };
        let port = if self.opts.override_port != 0 {
            self.opts.override_port
        } else {
            fallback.port
        };
        Socksaddr::parse(&format!("{host}:{port}"))
    }
}

#[async_trait]
impl Lifecycle for DirectInbound {
    async fn start_stage(&self, stage: StartStage, _cancel: &CancelToken) -> io::Result<()> {
        if stage != StartStage::Start {
            return Ok(());
        }
        let tok = CancelToken::new();
        *self.cancel.lock() = tok.clone();
        let nets = default_networks(&self.opts.network);

        if nets.iter().any(|n| n == "tcp") {
            let listener = bind_tcp_listener(&self.opts.listen).await?;
            let this_tag = self.tag.clone();
            let this_ctx = self.ctx.clone();
            let lo = self.opts.listen.clone();
            let ov_addr = self.opts.override_address.clone();
            let ov_port = self.opts.override_port;
            let tcp_tok = tok.child();
            tokio::spawn(async move {
                loop {
                    let acc = tokio::select! {
                        _ = tcp_tok.cancelled() => break,
                        r = listener.accept() => r,
                    };
                    let Ok((tcp, peer)) = acc else { break };
                    let local_dst = tcp
                        .local_addr()
                        .map(Socksaddr::from_socket_addr)
                        .unwrap_or_default();
                    let dst = Socksaddr::parse(&format!(
                        "{}:{}",
                        if ov_addr.is_empty() {
                            local_dst.host_str()
                        } else {
                            ov_addr.clone()
                        },
                        if ov_port == 0 {
                            local_dst.port
                        } else {
                            ov_port
                        }
                    ));
                    let child = tcp_tok.child();
                    let tag_c = this_tag.clone();
                    let ctx_c = this_ctx.clone();
                    let lo_c = lo.clone();
                    tokio::spawn(async move {
                        if let Ok((s, src)) = unwrap_inbound_tcp(Box::new(tcp), peer, &lo_c).await {
                            let ictx = new_inbound_ctx(TYPE_DIRECT, &tag_c, "tcp", src, dst, None);
                            let _ = ctx_c.router.route_stream(child, s, ictx).await;
                        }
                    });
                }
            });
        }

        if nets.iter().any(|n| n == "udp") {
            let udp = Arc::new(bind_udp_socket(&self.opts.listen).await?);
            let local_dst = udp
                .local_addr()
                .map(Socksaddr::from_socket_addr)
                .unwrap_or_default();
            let dst = self.target_destination(local_dst);
            let tag_c = self.tag.clone();
            let ctx_c = self.ctx.clone();
            let udp_tok = tok.child();
            tokio::spawn(async move {
                let mut buf = [0u8; 65535];
                loop {
                    let recv = tokio::select! {
                        _ = udp_tok.cancelled() => break,
                        r = udp.recv_from(&mut buf) => r,
                    };
                    let Ok((n, peer)) = recv else { break };
                    let payload = buf[..n].to_vec();
                    let sock_c = Arc::clone(&udp);
                    let dst_c = dst.clone();
                    let pconn: ArcPacketConn = Arc::new(SingleUdpReplyConn {
                        socket: sock_c,
                        client_peer: peer,
                        initial: Mutex::new(Some((payload, dst_c.clone()))),
                    });
                    let ictx = new_inbound_ctx(
                        TYPE_DIRECT,
                        &tag_c,
                        "udp",
                        Socksaddr::from_socket_addr(peer),
                        dst_c,
                        None,
                    );
                    let child = udp_tok.child();
                    let r_ctx = ctx_c.clone();
                    tokio::spawn(async move {
                        let _ = r_ctx.router.route_packet_conn(child, pconn, ictx).await;
                    });
                }
            });
        }
        Ok(())
    }

    async fn close(&self) -> io::Result<()> {
        self.cancel.lock().cancel();
        Ok(())
    }
}

#[async_trait]
impl Inbound for DirectInbound {
    fn inbound_type(&self) -> &str {
        TYPE_DIRECT
    }
    fn tag(&self) -> &str {
        &self.tag
    }
}

// ============================================================================
// 3. SocksInbound, HttpInbound & MixedInbound
// ============================================================================

async fn handle_accepted_socks(
    in_type: &str,
    tag: &str,
    ctx: &ProtocolContext,
    cancel: CancelToken,
    source: Socksaddr,
    req: AcceptedSocksRequest,
) -> io::Result<()> {
    match req {
        AcceptedSocksRequest::Connect {
            stream,
            destination,
            username,
        } => {
            dispatch_tcp_or_uot(in_type, tag, ctx, cancel, stream, source, destination, username)
                .await
        }
        AcceptedSocksRequest::UdpAssociate {
            mut control_stream,
            client_destination,
            username,
        } => {
            let bind_ip = source
                .ip()
                .map(|ip| {
                    if ip.is_ipv6() {
                        IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
                    } else {
                        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                    }
                })
                .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
            let udp = UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await?;
            let local_sa = udp.local_addr()?;
            write_socks5_udp_associate_reply(
                &mut control_stream,
                &Socksaddr::from_socket_addr(local_sa),
            )
            .await?;
            let assoc = AssociatePacketConn::new(
                Arc::new(udp),
                client_destination.clone(),
                control_stream,
                source.ip(),
            );
            let ictx = new_inbound_ctx(in_type, tag, "udp", source, client_destination, username);
            ctx.router.route_packet_conn(cancel, assoc, ictx).await
        }
    }
}

pub struct SocksInbound {
    tag: String,
    opts: SocksInboundOptions,
    auth: Option<Arc<Authenticator>>,
    ctx: ProtocolContext,
    cancel: Mutex<CancelToken>,
    accept_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl SocksInbound {
    pub fn from_options(tag: String, opts: SocksInboundOptions, ctx: ProtocolContext) -> Arc<Self> {
        let auth = build_authenticator(&opts.users);
        Arc::new(Self {
            tag,
            opts,
            auth,
            ctx,
            cancel: Mutex::new(CancelToken::new()),
            accept_task: Mutex::new(None),
        })
    }
}

#[async_trait]
impl Lifecycle for SocksInbound {
    async fn start_stage(&self, stage: StartStage, _cancel: &CancelToken) -> io::Result<()> {
        if stage != StartStage::Start {
            return Ok(());
        }
        let tok = CancelToken::new();
        *self.cancel.lock() = tok.clone();
        let listener = bind_tcp_listener(&self.opts.listen).await?;
        let tag = self.tag.clone();
        let auth = self.auth.clone();
        let ctx = self.ctx.clone();
        let lo = self.opts.listen.clone();
        let handle = tokio::spawn(async move {
            loop {
                let acc = tokio::select! {
                    _ = tok.cancelled() => break,
                    r = listener.accept() => r,
                };
                let Ok((tcp, peer)) = acc else { break };
                let child = tok.child();
                let tag_c = tag.clone();
                let auth_c = auth.clone();
                let ctx_c = ctx.clone();
                let lo_c = lo.clone();
                tokio::spawn(async move {
                    let Ok((s, src)) = unwrap_inbound_tcp(Box::new(tcp), peer, &lo_c).await else {
                        return;
                    };
                    if let Ok(req) = server_accept_socks(s, auth_c.as_deref()).await {
                        let _ =
                            handle_accepted_socks(TYPE_SOCKS, &tag_c, &ctx_c, child, src, req)
                                .await;
                    }
                });
            }
        });
        *self.accept_task.lock() = Some(handle);
        Ok(())
    }

    async fn close(&self) -> io::Result<()> {
        self.cancel.lock().cancel();
        let task = self.accept_task.lock().take();
        if let Some(h) = task {
            let _ = h.await;
        }
        Ok(())
    }
}

#[async_trait]
impl Inbound for SocksInbound {
    fn inbound_type(&self) -> &str {
        TYPE_SOCKS
    }
    fn tag(&self) -> &str {
        &self.tag
    }
}

pub struct HttpMixedInbound {
    is_mixed: bool,
    tag: String,
    opts: HTTPMixedInboundOptions,
    auth: Option<Arc<Authenticator>>,
    tls: Option<Arc<dyn TlsServerAcceptor>>,
    ctx: ProtocolContext,
    cancel: Mutex<CancelToken>,
    applied_system_proxy: Mutex<Option<(String, u16)>>,
}

impl HttpMixedInbound {
    pub fn from_options(
        is_mixed: bool,
        tag: String,
        opts: HTTPMixedInboundOptions,
        ctx: ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        let auth = build_authenticator(&opts.users);
        let tls = if let Some(ref t) = opts.tls {
            build_server_tls(t, ctx.default_dialer())?
        } else {
            None
        };
        Ok(Arc::new(Self {
            is_mixed,
            tag,
            opts,
            auth,
            tls,
            ctx,
            cancel: Mutex::new(CancelToken::new()),
            applied_system_proxy: Mutex::new(None),
        }))
    }
}

#[async_trait]
impl Lifecycle for HttpMixedInbound {
    async fn start_stage(&self, stage: StartStage, _cancel: &CancelToken) -> io::Result<()> {
        if stage != StartStage::Start {
            return Ok(());
        }
        let tok = CancelToken::new();
        *self.cancel.lock() = tok.clone();
        let listener = bind_tcp_listener(&self.opts.listen).await?;
        if self.opts.set_system_proxy {
            if let Ok(local_sa) = listener.local_addr() {
                let host = match local_sa.ip() {
                    IpAddr::V4(v4) if v4.is_unspecified() => "127.0.0.1".to_string(),
                    IpAddr::V6(v6) if v6.is_unspecified() => "127.0.0.1".to_string(),
                    ip => ip.to_string(),
                };
                let port = local_sa.port();
                if set_os_system_proxy_safe(&host, port, self.is_mixed).is_ok() {
                    *self.applied_system_proxy.lock() = Some((host, port));
                }
            }
        }
        let is_mixed = self.is_mixed;
        let in_type = if is_mixed { TYPE_MIXED } else { TYPE_HTTP };
        let tag = self.tag.clone();
        let auth = self.auth.clone();
        let tls = self.tls.clone();
        let ctx = self.ctx.clone();
        let lo = self.opts.listen.clone();

        tokio::spawn(async move {
            loop {
                let acc = tokio::select! {
                    _ = tok.cancelled() => break,
                    r = listener.accept() => r,
                };
                let Ok((tcp, peer)) = acc else { break };
                let child = tok.child();
                let tag_c = tag.clone();
                let auth_c = auth.clone();
                let tls_c = tls.clone();
                let ctx_c = ctx.clone();
                let lo_c = lo.clone();
                tokio::spawn(async move {
                    let Ok((mut s, src)) = unwrap_inbound_tcp(Box::new(tcp), peer, &lo_c).await
                    else {
                        return;
                    };
                    if let Some(ref acceptor) = tls_c {
                        let Ok(ts) = acceptor.accept(&child, s).await else {
                            return;
                        };
                        s = Box::new(TlsIoAdapter(ts));
                    }
                    if is_mixed {
                        let mut first = [0u8; 1];
                        if s.read_exact(&mut first).await.is_err() {
                            return;
                        }
                        let replay: BoxStream = Box::new(CachedStream::new(
                            s,
                            PacketBuf::from_slice_with_headroom(0, &first, 0),
                        ));
                        if first[0] == 0x04 || first[0] == 0x05 {
                            if let Ok(req) = server_accept_socks(replay, auth_c.as_deref()).await {
                                let _ = handle_accepted_socks(
                                    in_type, &tag_c, &ctx_c, child, src, req,
                                )
                                .await;
                            }
                            return;
                        }
                        s = replay;
                    }
                    if let Ok(req) = server_accept_http_proxy(s, auth_c.as_deref()).await {
                        let ictx = new_inbound_ctx(
                            in_type,
                            &tag_c,
                            "tcp",
                            src,
                            req.destination,
                            req.username,
                        );
                        let _ = ctx_c.router.route_stream(child, req.stream, ictx).await;
                    }
                });
            }
        });
        Ok(())
    }

    async fn close(&self) -> io::Result<()> {
        self.cancel.lock().cancel();
        if let Some((host, port)) = self.applied_system_proxy.lock().take() {
            clear_os_system_proxy_safe(&host, port);
        }
        Ok(())
    }
}

fn set_os_system_proxy_safe(host: &str, port: u16, support_socks: bool) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::process::Command;
        let out = Command::new("networksetup")
            .arg("-listallnetworkservices")
            .output()?;
        if !out.status.success() {
            return Err(io::Error::other("networksetup -listallnetworkservices failed"));
        }
        let port_s = port.to_string();
        let kinds: &[&str] = if support_socks {
            &["webproxy", "securewebproxy", "socksfirewallproxy"]
        } else {
            &["webproxy", "securewebproxy"]
        };
        for (idx, line) in String::from_utf8_lossy(&out.stdout).lines().enumerate() {
            let svc = line.trim();
            if idx == 0 || svc.is_empty() || svc.starts_with('*') {
                continue;
            }
            for &kind in kinds {
                let _ = Command::new("networksetup")
                    .args([&format!("-set{kind}"), svc, host, &port_s])
                    .status();
                let _ = Command::new("networksetup")
                    .args([&format!("-set{kind}state"), svc, "on"])
                    .status();
            }
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        use std::process::Command;
        let port_s = port.to_string();
        let _ = Command::new("gsettings")
            .args(["set", "org.gnome.system.proxy.http", "enabled", "true"])
            .status();
        let kinds: &[&str] = if support_socks {
            &["ftp", "http", "https", "socks"]
        } else {
            &["http", "https"]
        };
        for &k in kinds {
            let schema = format!("org.gnome.system.proxy.{k}");
            let _ = Command::new("gsettings")
                .args(["set", &schema, "host", host])
                .status();
            let _ = Command::new("gsettings")
                .args(["set", &schema, "port", &port_s])
                .status();
        }
        let _ = Command::new("gsettings")
            .args(["set", "org.gnome.system.proxy", "mode", "manual"])
            .status();
        Ok(())
    }
    #[cfg(target_os = "windows")]
    {
        use std::process::Command;
        let _ = support_socks;
        let hp = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        let _ = Command::new("reg")
            .args(["add", key, "/v", "ProxyServer", "/t", "REG_SZ", "/d", &hp, "/f"])
            .status();
        let _ = Command::new("reg")
            .args(["add", key, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "1", "/f"])
            .status();
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (host, port, support_socks);
        Ok(())
    }
}

fn clear_os_system_proxy_safe(host: &str, port: u16) {
    #[cfg(target_os = "macos")]
    {
        use std::process::Command;
        let Ok(out) = Command::new("networksetup")
            .arg("-listallnetworkservices")
            .output()
        else {
            return;
        };
        let port_s = port.to_string();
        for (idx, line) in String::from_utf8_lossy(&out.stdout).lines().enumerate() {
            let svc = line.trim();
            if idx == 0 || svc.is_empty() || svc.starts_with('*') {
                continue;
            }
            for kind in ["webproxy", "securewebproxy", "socksfirewallproxy"] {
                if let Ok(info) = Command::new("networksetup")
                    .args([&format!("-get{kind}"), svc])
                    .output()
                {
                    let text = String::from_utf8_lossy(&info.stdout);
                    let mut enabled = false;
                    let mut same_host = false;
                    let mut same_port = false;
                    for l in text.lines() {
                        if let Some((k, v)) = l.split_once(':') {
                            match k.trim() {
                                "Enabled" => enabled = v.trim() == "Yes",
                                "Server" => same_host = v.trim() == host,
                                "Port" => same_port = v.trim() == port_s,
                                _ => {}
                            }
                        }
                    }
                    if enabled && same_host && same_port {
                        let _ = Command::new("networksetup")
                            .args([&format!("-set{kind}state"), svc, "off"])
                            .status();
                    }
                }
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        use std::process::Command;
        let _ = (host, port);
        let _ = Command::new("gsettings")
            .args(["set", "org.gnome.system.proxy", "mode", "none"])
            .status();
    }
    #[cfg(target_os = "windows")]
    {
        use std::process::Command;
        let _ = (host, port);
        let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        let _ = Command::new("reg")
            .args(["add", key, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "0", "/f"])
            .status();
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (host, port);
    }
}

#[async_trait]
impl Inbound for HttpMixedInbound {
    fn inbound_type(&self) -> &str {
        if self.is_mixed { TYPE_MIXED } else { TYPE_HTTP }
    }
    fn tag(&self) -> &str {
        &self.tag
    }
}

// ============================================================================
// 4. ShadowsocksInbound (`sing-shadowsocks` + `simple-obfs` + decoy `obfs_fallback`)
// ============================================================================

enum SsServerBackend {
    Single(Arc<ShadowsocksService<String>>),
    Multi(Arc<ShadowsocksMultiService<String>>),
}

struct SsInboundHandler {
    tag: String,
    mux: Option<Arc<MuxService>>,
    ctx: ProtocolContext,
}

#[async_trait]
impl ShadowsocksHandler<String> for SsInboundHandler {
    async fn on_tcp_stream(
        &self,
        cancel: CancelToken,
        stream: BoxStream,
        source: Socksaddr,
        destination: Socksaddr,
        user: Option<String>,
    ) -> io::Result<()> {
        if destination.host_str() == mux_destination().host_str() {
            if let Some(ref mux) = self.mux {
                return mux.new_connection(cancel, stream, source).await;
            }
        }
        let u = user.filter(|s| !s.is_empty());
        dispatch_tcp_or_uot(
            TYPE_SHADOWSOCKS,
            &self.tag,
            &self.ctx,
            cancel,
            stream,
            source,
            destination,
            u,
        )
        .await
    }

    async fn on_udp_session(
        &self,
        cancel: CancelToken,
        conn: ArcPacketConn,
        source: Socksaddr,
        destination: Socksaddr,
        user: Option<String>,
    ) {
        let u = user.filter(|s| !s.is_empty());
        let ictx = new_inbound_ctx(TYPE_SHADOWSOCKS, &self.tag, "udp", source, destination, u);
        let _ = self.ctx.router.route_packet_conn(cancel, conn, ictx).await;
    }
}

pub struct ShadowsocksInbound {
    tag: String,
    opts: ShadowsocksInboundOptions,
    backend: Arc<SsServerBackend>,
    obfs_mode: Option<SimpleObfsMode>,
    obfs_fallback: Option<Socksaddr>,
    cancel: Mutex<CancelToken>,
}

impl ShadowsocksInbound {
    pub fn from_options(
        tag: String,
        opts: ShadowsocksInboundOptions,
        ctx: ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        let mux = build_mux_service(
            opts.multiplex.as_ref(),
            Arc::new(SharedMuxDispatch {
                in_type: TYPE_SHADOWSOCKS,
                tag: tag.clone(),
                ctx: ctx.clone(),
            }),
            ctx.logger.clone(),
        )?;
        let handler = Arc::new(SsInboundHandler {
            tag: tag.clone(),
            mux,
            ctx,
        });
        let udp_timeout = opts
            .listen
            .udp_timeout
            .as_duration()
            .unwrap_or(Duration::from_secs(300));
        let backend = if !opts.users.is_empty() {
            let multi = ShadowsocksMultiService::new(
                &opts.method,
                SsServiceOptions {
                    password: opts.password.clone(),
                    udp_timeout,
                    ..Default::default()
                },
                handler,
            )
            .map_err(|e| e.to_string())?;
            let names: Vec<String> = opts.users.iter().map(|u| u.name.clone()).collect();
            let passwords: Vec<String> = opts.users.iter().map(|u| u.password.clone()).collect();
            multi
                .update_users_with_passwords(&names, &passwords)
                .map_err(|e| e.to_string())?;
            SsServerBackend::Multi(multi)
        } else {
            let single = ShadowsocksService::new(
                &opts.method,
                SsServiceOptions {
                    password: opts.password.clone(),
                    udp_timeout,
                    ..Default::default()
                },
                handler,
            )
            .map_err(|e| e.to_string())?;
            SsServerBackend::Single(single)
        };
        let obfs_mode = match opts.obfs_mode.as_str() {
            "" => None,
            "http" => Some(SimpleObfsMode::Http),
            "tls" => Some(SimpleObfsMode::Tls),
            other => return Err(format!("shadowsocks inbound: unknown obfs_mode {other:?}")),
        };
        let obfs_fallback = opts.obfs_fallback.as_ref().and_then(|s| {
            if s.server.is_empty() {
                None
            } else {
                let p = if s.server_port == 0 { 80 } else { s.server_port };
                Some(Socksaddr::parse(&format!("{}:{p}", s.server)))
            }
        });

        Ok(Arc::new(Self {
            tag,
            opts,
            backend: Arc::new(backend),
            obfs_mode,
            obfs_fallback,
            cancel: Mutex::new(CancelToken::new()),
        }))
    }
}

#[async_trait]
impl Lifecycle for ShadowsocksInbound {
    async fn start_stage(&self, stage: StartStage, _cancel: &CancelToken) -> io::Result<()> {
        if stage != StartStage::Start {
            return Ok(());
        }
        let tok = CancelToken::new();
        *self.cancel.lock() = tok.clone();
        let nets = default_networks(&self.opts.network);

        if nets.iter().any(|n| n == "tcp") {
            let listener = bind_tcp_listener(&self.opts.listen).await?;
            let backend = Arc::clone(&self.backend);
            let obfs_mode = self.obfs_mode;
            let obfs_host = self.opts.obfs_host.clone();
            let fallback = self.obfs_fallback.clone();
            let lo = self.opts.listen.clone();
            let tcp_tok = tok.child();
            tokio::spawn(async move {
                loop {
                    let acc = tokio::select! {
                        _ = tcp_tok.cancelled() => break,
                        r = listener.accept() => r,
                    };
                    let Ok((tcp, peer)) = acc else { break };
                    let child = tcp_tok.child();
                    let b_c = Arc::clone(&backend);
                    let host_c = obfs_host.clone();
                    let fb_c = fallback.clone();
                    let lo_c = lo.clone();
                    tokio::spawn(async move {
                        let Ok((raw_s, src)) = unwrap_inbound_tcp(Box::new(tcp), peer, &lo_c).await
                        else {
                            return;
                        };
                        let (mut s, rec_handle) = if fb_c.is_some() {
                            let (wrapped, h) = ObfsFallbackRecorder::wrap(raw_s);
                            (wrapped, Some(h))
                        } else {
                            (raw_s, None)
                        };
                        if let Some(mode) = obfs_mode {
                            let allowed: Vec<String> = if host_c.is_empty() {
                                Vec::new()
                            } else {
                                vec![host_c]
                            };
                            match accept_simple_obfs_server(&child, s, mode, &allowed).await {
                                Ok(unwrapped) => s = unwrapped,
                                Err(_) => {
                                    if let (Some(h), Some(fb_dst)) = (rec_handle, fb_c) {
                                        if let Some(mut replay) = h.take_fallback_stream() {
                                            if let Ok(mut decoy) =
                                                SystemDialer::new().dial_stream(&child, &fb_dst).await
                                            {
                                                let _ = copy_bidirectional_relay(
                                                    &mut replay,
                                                    &mut decoy,
                                                    &child,
                                                )
                                                .await;
                                            }
                                        }
                                    }
                                    return;
                                }
                            }
                        }
                        let res = match b_c.as_ref() {
                            SsServerBackend::Single(svc) => {
                                svc.new_connection(child.child(), s, src).await
                            }
                            SsServerBackend::Multi(svc) => {
                                svc.new_connection(child.child(), s, src).await
                            }
                        };
                        if res.is_err() {
                            if let (Some(h), Some(fb_dst)) = (rec_handle, fb_c) {
                                if let Some(mut replay) = h.take_fallback_stream() {
                                    if let Ok(mut decoy) =
                                        SystemDialer::new().dial_stream(&child, &fb_dst).await
                                    {
                                        let _ = copy_bidirectional_relay(
                                            &mut replay,
                                            &mut decoy,
                                            &child,
                                        )
                                        .await;
                                    }
                                }
                            }
                        }
                    });
                }
            });
        }

        if nets.iter().any(|n| n == "udp") {
            let udp = bind_udp_socket(&self.opts.listen).await?;
            let pconn: ArcPacketConn = Arc::new(udp);
            let backend = Arc::clone(&self.backend);
            let udp_tok = tok.child();
            tokio::spawn(async move {
                loop {
                    let mut buf = PacketBuf::with_size(65535);
                    let recv = tokio::select! {
                        _ = udp_tok.cancelled() => break,
                        r = pconn.read_packet(&mut buf) => r,
                    };
                    let Ok(src) = recv else { break };
                    let pc = Arc::clone(&pconn);
                    match backend.as_ref() {
                        SsServerBackend::Single(svc) => {
                            let _ = svc.new_packet(pc, buf, src).await;
                        }
                        SsServerBackend::Multi(svc) => {
                            let _ = svc.new_packet(pc, buf, src).await;
                        }
                    }
                }
            });
        }
        Ok(())
    }

    async fn close(&self) -> io::Result<()> {
        self.cancel.lock().cancel();
        Ok(())
    }
}

#[async_trait]
impl Inbound for ShadowsocksInbound {
    fn inbound_type(&self) -> &str {
        TYPE_SHADOWSOCKS
    }
    fn tag(&self) -> &str {
        &self.tag
    }
}

// ============================================================================
// 5. VMessInbound & VLESSInbound (`sing-vmess` + `V2RayServerTransport` + `hiddify-vless-enc`)
// ============================================================================

struct V2InboundRouterDispatch {
    in_type: &'static str,
    tag: String,
    mux: Option<Arc<MuxService>>,
    ctx: ProtocolContext,
}

#[async_trait]
impl VmessHandler<String> for V2InboundRouterDispatch {
    async fn new_connection(
        &self,
        user: String,
        cancel: CancelToken,
        conn: BoxStream,
        source: Socksaddr,
        destination: Socksaddr,
    ) -> io::Result<()> {
        if destination.host_str() == mux_destination().host_str() {
            if let Some(ref mux) = self.mux {
                return mux.new_connection(cancel, conn, source).await;
            }
        }
        let u = (!user.is_empty()).then_some(user);
        dispatch_tcp_or_uot(
            self.in_type,
            &self.tag,
            &self.ctx,
            cancel,
            conn,
            source,
            destination,
            u,
        )
        .await
    }

    async fn new_packet_connection(
        &self,
        user: String,
        cancel: CancelToken,
        conn: ArcPacketConn,
        source: Socksaddr,
        destination: Socksaddr,
    ) -> io::Result<()> {
        let pconn = if destination.host_str() == PACKET_ADDR_MAGIC_ADDRESS {
            Arc::new(PacketAddrConn::new(conn, destination.clone())) as ArcPacketConn
        } else {
            conn
        };
        let u = (!user.is_empty()).then_some(user);
        let ictx = new_inbound_ctx(self.in_type, &self.tag, "udp", source, destination, u);
        self.ctx.router.route_packet_conn(cancel, pconn, ictx).await
    }
}

struct VmessTransportHandler(Arc<VmessService<String>>);

#[async_trait]
impl V2RayStreamHandler for VmessTransportHandler {
    async fn on_stream(&self, cancel: CancelToken, stream: BoxStream, source: Socksaddr) {
        let _ = self.0.new_connection(cancel, stream, source).await;
    }
}

pub struct VMessInbound {
    tag: String,
    listen: sing_box_option::protocol::ListenOptions,
    srv_transport: Arc<V2RayServerTransport>,
    cancel: Mutex<CancelToken>,
}

impl VMessInbound {
    pub fn from_options(
        tag: String,
        opts: VMessInboundOptions,
        ctx: ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        let tls = if let Some(ref t) = opts.tls {
            build_server_tls(t, ctx.default_dialer())?
        } else {
            None
        };
        let mux = build_mux_service(
            opts.multiplex.as_ref(),
            Arc::new(SharedMuxDispatch {
                in_type: TYPE_VMESS,
                tag: tag.clone(),
                ctx: ctx.clone(),
            }),
            ctx.logger.clone(),
        )?;
        let dispatch = Arc::new(V2InboundRouterDispatch {
            in_type: TYPE_VMESS,
            tag: tag.clone(),
            mux,
            ctx,
        });
        let svc = Arc::new(VmessService::new(dispatch, VmessServiceOptions::default()));
        let names: Vec<String> = opts.users.iter().map(|u| u.name.clone()).collect();
        let uuids: Vec<String> = opts.users.iter().map(|u| u.uuid.clone()).collect();
        let alters: Vec<usize> = opts
            .users
            .iter()
            .map(|u| u.alter_id.max(0) as usize)
            .collect();
        svc.update_users(&names, &uuids, &alters)
            .map_err(|e| e.to_string())?;

        let srv_transport = V2RayServerTransport::new(
            tls,
            opts.tls.clone(),
            opts.transport.clone(),
            Arc::new(VmessTransportHandler(svc)),
        );
        Ok(Arc::new(Self {
            tag,
            listen: opts.listen,
            srv_transport,
            cancel: Mutex::new(CancelToken::new()),
        }))
    }
}

#[async_trait]
impl Lifecycle for VMessInbound {
    async fn start_stage(&self, stage: StartStage, _cancel: &CancelToken) -> io::Result<()> {
        start_v2ray_listener(&self.listen, &self.srv_transport, &self.cancel, stage).await
    }
    async fn close(&self) -> io::Result<()> {
        self.cancel.lock().cancel();
        Ok(())
    }
}

#[async_trait]
impl Inbound for VMessInbound {
    fn inbound_type(&self) -> &str {
        TYPE_VMESS
    }
    fn tag(&self) -> &str {
        &self.tag
    }
}

struct VlessTransportHandler {
    svc: Arc<vless::Service<String>>,
    decryption: Option<Arc<VlessServerDecryption>>,
}

#[async_trait]
impl V2RayStreamHandler for VlessTransportHandler {
    async fn on_stream(&self, cancel: CancelToken, mut stream: BoxStream, source: Socksaddr) {
        if let Some(ref dec) = self.decryption {
            let Ok(unwrapped) = dec.handshake(stream).await else {
                return;
            };
            stream = unwrapped;
        }
        let _ = self.svc.new_connection(cancel, stream, source, None).await;
    }
}

pub struct VLESSInbound {
    tag: String,
    listen: sing_box_option::protocol::ListenOptions,
    srv_transport: Arc<V2RayServerTransport>,
    cancel: Mutex<CancelToken>,
}

impl VLESSInbound {
    pub fn from_options(
        tag: String,
        opts: VLESSInboundOptions,
        ctx: ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        let decryption = VlessServerDecryption::parse(&opts.decryption)?;
        let tls = if let Some(ref t) = opts.tls {
            build_server_tls(t, ctx.default_dialer())?
        } else {
            None
        };
        let mux = build_mux_service(
            opts.multiplex.as_ref(),
            Arc::new(SharedMuxDispatch {
                in_type: TYPE_VLESS,
                tag: tag.clone(),
                ctx: ctx.clone(),
            }),
            ctx.logger.clone(),
        )?;
        let dispatch = Arc::new(V2InboundRouterDispatch {
            in_type: TYPE_VLESS,
            tag: tag.clone(),
            mux,
            ctx,
        });
        let svc = Arc::new(vless::Service::new(dispatch));
        let names: Vec<String> = opts.users.iter().map(|u| u.name.clone()).collect();
        let uuids: Vec<String> = opts.users.iter().map(|u| u.uuid.clone()).collect();
        let flows: Vec<String> = opts
            .users
            .iter()
            .map(|u| {
                if u.flow == "xtls-rprx-vision-udp443" {
                    vless::FLOW_VISION.to_string()
                } else {
                    u.flow.clone()
                }
            })
            .collect();
        svc.update_users(&names, &uuids, &flows)
            .map_err(|e| e.to_string())?;

        let srv_transport = V2RayServerTransport::new(
            tls,
            opts.tls.clone(),
            opts.transport.clone(),
            Arc::new(VlessTransportHandler { svc, decryption }),
        );
        Ok(Arc::new(Self {
            tag,
            listen: opts.listen,
            srv_transport,
            cancel: Mutex::new(CancelToken::new()),
        }))
    }
}

#[async_trait]
impl Lifecycle for VLESSInbound {
    async fn start_stage(&self, stage: StartStage, _cancel: &CancelToken) -> io::Result<()> {
        start_v2ray_listener(&self.listen, &self.srv_transport, &self.cancel, stage).await
    }
    async fn close(&self) -> io::Result<()> {
        self.cancel.lock().cancel();
        Ok(())
    }
}

#[async_trait]
impl Inbound for VLESSInbound {
    fn inbound_type(&self) -> &str {
        TYPE_VLESS
    }
    fn tag(&self) -> &str {
        &self.tag
    }
}

async fn start_v2ray_listener(
    listen: &sing_box_option::protocol::ListenOptions,
    srv_transport: &Arc<V2RayServerTransport>,
    cancel_slot: &Mutex<CancelToken>,
    stage: StartStage,
) -> io::Result<()> {
    if stage != StartStage::Start {
        return Ok(());
    }
    let tok = CancelToken::new();
    *cancel_slot.lock() = tok.clone();

    if srv_transport.uses_packet_listener() {
        let udp = bind_udp_socket(listen).await?;
        srv_transport.serve_packet_listener(tok, Arc::new(udp))?;
        return Ok(());
    }

    let listener = bind_tcp_listener(listen).await?;
    let st = Arc::clone(srv_transport);
    let lo = listen.clone();
    tokio::spawn(async move {
        loop {
            let acc = tokio::select! {
                _ = tok.cancelled() => break,
                r = listener.accept() => r,
            };
            let Ok((tcp, peer)) = acc else { break };
            let child = tok.child();
            let st_c = Arc::clone(&st);
            let lo_c = lo.clone();
            tokio::spawn(async move {
                if let Ok((s, src)) = unwrap_inbound_tcp(Box::new(tcp), peer, &lo_c).await {
                    let _ = st_c.handle_tcp_connection(child, s, src).await;
                }
            });
        }
    });
    Ok(())
}

// ============================================================================
// 6. QUIC Inbounds (`HysteriaInbound`, `Hysteria2Inbound`, `TuicInbound`)
// ============================================================================

pub(crate) struct QuicInboundRouterDispatch {
    pub(crate) in_type: &'static str,
    pub(crate) tag: String,
    pub(crate) ctx: ProtocolContext,
}

#[async_trait]
impl QuicServerHandler<String> for QuicInboundRouterDispatch {
    async fn on_tcp_stream(
        &self,
        cancel: CancelToken,
        stream: BoxStream,
        source: Socksaddr,
        destination: Socksaddr,
        user: Option<String>,
    ) -> io::Result<()> {
        let u = user.filter(|s| !s.is_empty());
        dispatch_tcp_or_uot(
            self.in_type,
            &self.tag,
            &self.ctx,
            cancel,
            stream,
            source,
            destination,
            u,
        )
        .await
    }

    async fn on_udp_session(
        &self,
        cancel: CancelToken,
        conn: ArcPacketConn,
        source: Socksaddr,
        destination: Socksaddr,
        user: Option<String>,
    ) {
        let u = user.filter(|s| !s.is_empty());
        let ictx = new_inbound_ctx(self.in_type, &self.tag, "udp", source, destination, u);
        let _ = self.ctx.router.route_packet_conn(cancel, conn, ictx).await;
    }
}

pub struct HysteriaInbound {
    tag: String,
    listen: sing_box_option::protocol::ListenOptions,
    svc: Arc<HysteriaService<String>>,
}

impl HysteriaInbound {
    pub fn from_options(
        tag: String,
        opts: HysteriaInboundOptions,
        ctx: ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        let tls_config = build_rustls_quic_server(opts.tls.as_ref(), &[HYSTERIA_DEFAULT_ALPN])?;
        let mut qopts = map_quic_options(&opts.quic);
        if opts.recv_window_conn > 0 {
            qopts.stream_receive_window = Some(opts.recv_window_conn);
        }
        if opts.recv_window_client > 0 {
            qopts.connection_receive_window = Some(opts.recv_window_client);
        }
        let send_bps = opts
            .up
            .as_ref()
            .map(|m| m.0)
            .unwrap_or((opts.up_mbps.max(50) as u64) * MBPS_TO_BPS);
        let receive_bps = opts
            .down
            .as_ref()
            .map(|m| m.0)
            .unwrap_or((opts.down_mbps.max(50) as u64) * MBPS_TO_BPS);
        let handler = Arc::new(QuicInboundRouterDispatch {
            in_type: TYPE_HYSTERIA,
            tag: tag.clone(),
            ctx,
        });
        let svc = HysteriaService::new(
            HysteriaServiceOptions {
                tls_config,
                quic_options: qopts,
                send_bps,
                receive_bps,
                xplus_password: opts.obfs.clone(),
                udp_disabled: false,
                udp_timeout: opts
                    .listen
                    .udp_timeout
                    .as_duration()
                    .unwrap_or(Duration::from_secs(300)),
                parent_cancel: CancelToken::new(),
            },
            handler,
        )
        .map_err(|e| e.to_string())?;

        let names: Vec<String> = opts.users.iter().map(|u| u.name.clone()).collect();
        let auths: Vec<String> = opts
            .users
            .iter()
            .map(|u| {
                if !u.auth_str.is_empty() {
                    u.auth_str.clone()
                } else {
                    String::from_utf8_lossy(u.auth.0.as_slice()).into_owned()
                }
            })
            .collect();
        svc.update_users(&names, &auths);

        Ok(Arc::new(Self {
            tag,
            listen: opts.listen,
            svc,
        }))
    }
}

#[async_trait]
impl Lifecycle for HysteriaInbound {
    async fn start_stage(&self, stage: StartStage, _cancel: &CancelToken) -> io::Result<()> {
        if stage == StartStage::Start {
            let udp = bind_udp_socket(&self.listen).await?;
            self.svc.start(Arc::new(udp))?;
        }
        Ok(())
    }
    async fn close(&self) -> io::Result<()> {
        self.svc.close();
        Ok(())
    }
}

#[async_trait]
impl Inbound for HysteriaInbound {
    fn inbound_type(&self) -> &str {
        TYPE_HYSTERIA
    }
    fn tag(&self) -> &str {
        &self.tag
    }
}

pub struct Hysteria2Inbound {
    tag: String,
    listen: sing_box_option::protocol::ListenOptions,
    svc: Arc<Hysteria2Service<String>>,
}

impl Hysteria2Inbound {
    pub fn from_options(
        tag: String,
        opts: Hysteria2InboundOptions,
        ctx: ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        let tls_config = build_rustls_quic_server(opts.tls.as_ref(), &[b"h3"])?;
        let obfs = match opts.obfs {
            Some(ref o) if !o.obfs_type.is_empty() => Some(
                QuicHy2Obfs::from_type_and_password(
                    &o.obfs_type,
                    &o.password,
                    o.min_packet_size.max(0) as usize,
                    o.max_packet_size.max(0) as usize,
                )
                .map_err(|e| e.to_string())?,
            ),
            _ => None,
        };
        let masquerade = opts.masquerade.as_ref().and_then(|m| {
            if m.masquerade_type == HYSTERIA2_MASQUERADE_TYPE_STRING {
                let mut headers = Vec::new();
                for (k, v) in &m.headers {
                    for item in v.iter() {
                        headers.push((k.clone(), item.clone()));
                    }
                }
                Some(Arc::new(StaticMasquerade {
                    status: if m.status_code <= 0 {
                        200
                    } else {
                        m.status_code as u16
                    },
                    headers,
                    body: m.content.as_bytes().to_vec(),
                }) as Arc<dyn sing_quic::MasqueradeHandler>)
            } else {
                None
            }
        });
        let handler = Arc::new(QuicInboundRouterDispatch {
            in_type: TYPE_HYSTERIA2,
            tag: tag.clone(),
            ctx,
        });
        let svc = Hysteria2Service::new(
            Hysteria2ServiceOptions {
                tls_config,
                quic_options: map_quic_options(&opts.quic),
                send_bps: (opts.up_mbps.max(0) as u64) * MBPS_TO_BPS,
                receive_bps: (opts.down_mbps.max(0) as u64) * MBPS_TO_BPS,
                ignore_client_bandwidth: opts.ignore_client_bandwidth,
                obfs,
                udp_disabled: false,
                udp_timeout: opts
                    .listen
                    .udp_timeout
                    .as_duration()
                    .unwrap_or(Duration::from_secs(300)),
                masquerade,
                punch_interceptor: None,
                parent_cancel: CancelToken::new(),
            },
            handler,
        )
        .map_err(|e| e.to_string())?;

        let names: Vec<String> = opts.users.iter().map(|u| u.name.clone()).collect();
        let passwords: Vec<String> = opts.users.iter().map(|u| u.password.clone()).collect();
        svc.update_users(&names, &passwords);

        Ok(Arc::new(Self {
            tag,
            listen: opts.listen,
            svc,
        }))
    }
}

#[async_trait]
impl Lifecycle for Hysteria2Inbound {
    async fn start_stage(&self, stage: StartStage, _cancel: &CancelToken) -> io::Result<()> {
        if stage == StartStage::Start {
            let udp = bind_udp_socket(&self.listen).await?;
            self.svc.start(Arc::new(udp))?;
        }
        Ok(())
    }
    async fn close(&self) -> io::Result<()> {
        self.svc.close();
        Ok(())
    }
}

#[async_trait]
impl Inbound for Hysteria2Inbound {
    fn inbound_type(&self) -> &str {
        TYPE_HYSTERIA2
    }
    fn tag(&self) -> &str {
        &self.tag
    }
}

pub struct TuicInbound {
    tag: String,
    listen: sing_box_option::protocol::ListenOptions,
    svc: Arc<TuicService<String>>,
}

impl TuicInbound {
    pub fn from_options(
        tag: String,
        opts: TUICInboundOptions,
        ctx: ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        let tls_config = build_rustls_quic_server(opts.tls.as_ref(), &[b"h3"])?;
        let handler = Arc::new(QuicInboundRouterDispatch {
            in_type: TYPE_TUIC,
            tag: tag.clone(),
            ctx,
        });
        let svc = TuicService::new(
            TuicServiceOptions {
                tls_config,
                quic_options: map_quic_options(&opts.quic),
                congestion_control: opts.congestion_control.clone(),
                auth_timeout: opts
                    .auth_timeout
                    .as_duration()
                    .unwrap_or(Duration::from_secs(3)),
                zero_rtt_handshake: opts.zero_rtt_handshake,
                heartbeat: opts
                    .heartbeat
                    .as_duration()
                    .unwrap_or(Duration::from_secs(10)),
                udp_timeout: opts
                    .listen
                    .udp_timeout
                    .as_duration()
                    .unwrap_or(Duration::from_secs(300)),
                parent_cancel: CancelToken::new(),
            },
            handler,
        )
        .map_err(|e| e.to_string())?;

        let names: Vec<String> = opts.users.iter().map(|u| u.name.clone()).collect();
        let uuids: Vec<[u8; 16]> = opts.users.iter().map(|u| parse_user_uuid(&u.uuid)).collect();
        let passwords: Vec<String> = opts.users.iter().map(|u| u.password.clone()).collect();
        svc.update_users(&names, &uuids, &passwords);

        Ok(Arc::new(Self {
            tag,
            listen: opts.listen,
            svc,
        }))
    }
}

#[async_trait]
impl Lifecycle for TuicInbound {
    async fn start_stage(&self, stage: StartStage, _cancel: &CancelToken) -> io::Result<()> {
        if stage == StartStage::Start {
            let udp = bind_udp_socket(&self.listen).await?;
            self.svc.start(Arc::new(udp))?;
        }
        Ok(())
    }
    async fn close(&self) -> io::Result<()> {
        self.svc.close();
        Ok(())
    }
}

#[async_trait]
impl Inbound for TuicInbound {
    fn inbound_type(&self) -> &str {
        TYPE_TUIC
    }
    fn tag(&self) -> &str {
        &self.tag
    }
}

// ============================================================================
// 7. AnyTlsInbound, ShadowTlsInbound, SnellInbound
// ============================================================================

struct AnyTlsRouterDispatch {
    tag: String,
    ctx: ProtocolContext,
}

#[async_trait]
impl AnyTlsHandler<String> for AnyTlsRouterDispatch {
    async fn on_tcp_stream(
        &self,
        cancel: CancelToken,
        stream: BoxStream,
        source: Socksaddr,
        destination: Socksaddr,
        user: Option<String>,
    ) -> io::Result<()> {
        let u = user.filter(|s| !s.is_empty());
        dispatch_tcp_or_uot(
            TYPE_ANYTLS,
            &self.tag,
            &self.ctx,
            cancel,
            stream,
            source,
            destination,
            u,
        )
        .await
    }
}

pub struct AnyTlsInbound {
    tag: String,
    listen: sing_box_option::protocol::ListenOptions,
    tls: Option<Arc<dyn TlsServerAcceptor>>,
    svc: Arc<AnyTlsMultiService<String>>,
    cancel: Mutex<CancelToken>,
}

impl AnyTlsInbound {
    pub fn from_options(
        tag: String,
        opts: AnyTLSInboundOptions,
        ctx: ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        let tls = if let Some(ref t) = opts.tls {
            build_server_tls(t, ctx.default_dialer())?
        } else {
            None
        };
        let padding_scheme = if opts.padding_scheme.is_empty() {
            Vec::new()
        } else {
            opts.padding_scheme.to_vec().join("\n").into_bytes()
        };
        let svc = AnyTlsMultiService::new(AnyTlsServiceOptions {
            padding_scheme,
            handler: Arc::new(AnyTlsRouterDispatch {
                tag: tag.clone(),
                ctx,
            }),
            fallback_handler: None,
        })
        .map_err(|e| e.to_string())?;
        let names: Vec<String> = opts.users.iter().map(|u| u.name.clone()).collect();
        let passwords: Vec<String> = opts.users.iter().map(|u| u.password.clone()).collect();
        svc.update_users(&names, &passwords)
            .map_err(|e| e.to_string())?;

        Ok(Arc::new(Self {
            tag,
            listen: opts.listen,
            tls,
            svc,
            cancel: Mutex::new(CancelToken::new()),
        }))
    }
}

#[async_trait]
impl Lifecycle for AnyTlsInbound {
    async fn start_stage(&self, stage: StartStage, _cancel: &CancelToken) -> io::Result<()> {
        if stage != StartStage::Start {
            return Ok(());
        }
        let tok = CancelToken::new();
        *self.cancel.lock() = tok.clone();
        let listener = bind_tcp_listener(&self.listen).await?;
        let tls = self.tls.clone();
        let svc = Arc::clone(&self.svc);
        let lo = self.listen.clone();
        tokio::spawn(async move {
            loop {
                let acc = tokio::select! {
                    _ = tok.cancelled() => break,
                    r = listener.accept() => r,
                };
                let Ok((tcp, peer)) = acc else { break };
                let child = tok.child();
                let tls_c = tls.clone();
                let svc_c = Arc::clone(&svc);
                let lo_c = lo.clone();
                tokio::spawn(async move {
                    let Ok((mut s, src)) = unwrap_inbound_tcp(Box::new(tcp), peer, &lo_c).await
                    else {
                        return;
                    };
                    if let Some(ref acceptor) = tls_c {
                        let Ok(ts) = acceptor.accept(&child, s).await else {
                            return;
                        };
                        s = Box::new(TlsIoAdapter(ts));
                    }
                    let _ = svc_c.new_connection(child, s, src).await;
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
impl Inbound for AnyTlsInbound {
    fn inbound_type(&self) -> &str {
        TYPE_ANYTLS
    }
    fn tag(&self) -> &str {
        &self.tag
    }
}

struct ShadowTlsRouterDispatch {
    tag: String,
    ctx: ProtocolContext,
}

#[async_trait]
impl ShadowTlsHandler for ShadowTlsRouterDispatch {
    async fn on_tcp_stream(
        &self,
        cancel: CancelToken,
        stream: BoxStream,
        source: Socksaddr,
        destination: Socksaddr,
        user: Option<String>,
    ) -> io::Result<()> {
        let ictx = new_inbound_ctx(
            TYPE_SHADOWTLS,
            &self.tag,
            "tcp",
            source,
            destination,
            user.filter(|s| !s.is_empty()),
        );
        self.ctx.router.route_stream(cancel, stream, ictx).await
    }
}

pub struct ShadowTlsInbound {
    tag: String,
    listen: sing_box_option::protocol::ListenOptions,
    svc: Arc<ShadowTlsService>,
    cancel: Mutex<CancelToken>,
}

impl ShadowTlsInbound {
    pub fn from_options(
        tag: String,
        opts: ShadowTLSInboundOptions,
        ctx: ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        let hs_dialer = build_dialer(
            &opts.handshake.dialer,
            Some(Arc::clone(&ctx.outbound_manager)),
            Some(ctx.dns_manager()),
        )?;
        let hs_port = if opts.handshake.server.server_port == 0 {
            443
        } else {
            opts.handshake.server.server_port
        };
        let hs_server = if opts.handshake.server.server.is_empty() {
            Socksaddr::empty()
        } else {
            Socksaddr::parse(&format!("{}:{hs_port}", opts.handshake.server.server))
        };
        let mut sni_map = HashMap::new();
        for (sni, h) in &opts.handshake_for_server_name {
            let d = build_dialer(
                &h.dialer,
                Some(Arc::clone(&ctx.outbound_manager)),
                Some(ctx.dns_manager()),
            )?;
            let p = if h.server.server_port == 0 {
                443
            } else {
                h.server.server_port
            };
            sni_map.insert(
                sni.clone(),
                ShadowTlsHandshakeConfig {
                    server: Socksaddr::parse(&format!("{}:{p}", h.server.server)),
                    dialer: d,
                },
            );
        }
        let wildcard_sni = match opts.wildcard_sni.as_str() {
            "authed" => WildcardSni::Authed,
            "all" => WildcardSni::All,
            _ => WildcardSni::Off,
        };
        let users: Vec<ShadowTlsUser> = opts
            .users
            .iter()
            .map(|u| ShadowTlsUser {
                name: u.name.clone(),
                password: u.password.clone(),
            })
            .collect();
        let svc = ShadowTlsService::new(ShadowTlsServiceConfig {
            version: if opts.version == 0 {
                1
            } else {
                opts.version as u8
            },
            password: opts.password.clone(),
            users,
            handshake: ShadowTlsHandshakeConfig {
                server: hs_server,
                dialer: hs_dialer,
            },
            handshake_for_server_name: sni_map,
            strict_mode: opts.strict_mode,
            wildcard_sni,
            handler: Arc::new(ShadowTlsRouterDispatch {
                tag: tag.clone(),
                ctx,
            }),
        })
        .map_err(|e| e.to_string())?;

        Ok(Arc::new(Self {
            tag,
            listen: opts.listen,
            svc,
            cancel: Mutex::new(CancelToken::new()),
        }))
    }
}

#[async_trait]
impl Lifecycle for ShadowTlsInbound {
    async fn start_stage(&self, stage: StartStage, _cancel: &CancelToken) -> io::Result<()> {
        if stage != StartStage::Start {
            return Ok(());
        }
        let tok = CancelToken::new();
        *self.cancel.lock() = tok.clone();
        let listener = bind_tcp_listener(&self.listen).await?;
        let svc = Arc::clone(&self.svc);
        let lo = self.listen.clone();
        tokio::spawn(async move {
            loop {
                let acc = tokio::select! {
                    _ = tok.cancelled() => break,
                    r = listener.accept() => r,
                };
                let Ok((tcp, peer)) = acc else { break };
                let local_dst = tcp
                    .local_addr()
                    .map(Socksaddr::from_socket_addr)
                    .unwrap_or_default();
                let child = tok.child();
                let svc_c = Arc::clone(&svc);
                let lo_c = lo.clone();
                tokio::spawn(async move {
                    if let Ok((s, src)) = unwrap_inbound_tcp(Box::new(tcp), peer, &lo_c).await {
                        let _ = svc_c.new_connection(child, s, src, local_dst).await;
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
impl Inbound for ShadowTlsInbound {
    fn inbound_type(&self) -> &str {
        TYPE_SHADOWTLS
    }
    fn tag(&self) -> &str {
        &self.tag
    }
}

struct SnellRouterDispatch {
    tag: String,
    ctx: ProtocolContext,
}

#[async_trait]
impl SnellHandler<String> for SnellRouterDispatch {
    async fn on_tcp_stream(
        &self,
        cancel: CancelToken,
        stream: BoxStream,
        source: Socksaddr,
        destination: Socksaddr,
        user: Option<String>,
    ) -> io::Result<()> {
        let ictx = new_inbound_ctx(
            TYPE_SNELL,
            &self.tag,
            "tcp",
            source,
            destination,
            user.filter(|s| !s.is_empty()),
        );
        self.ctx.router.route_stream(cancel, stream, ictx).await
    }

    async fn on_udp_association(
        &self,
        cancel: CancelToken,
        packet_conn: ArcPacketConn,
        source: Socksaddr,
        destination: Socksaddr,
        user: Option<String>,
    ) -> io::Result<()> {
        let ictx = new_inbound_ctx(
            TYPE_SNELL,
            &self.tag,
            "udp",
            source,
            destination,
            user.filter(|s| !s.is_empty()),
        );
        self.ctx
            .router
            .route_packet_conn(cancel, packet_conn, ictx)
            .await
    }
}

pub struct SnellInbound {
    tag: String,
    listen: sing_box_option::protocol::ListenOptions,
    svc: Arc<SnellMultiService<String>>,
    cancel: Mutex<CancelToken>,
}

impl SnellInbound {
    pub fn from_options(
        tag: String,
        opts: SnellInboundOptions,
        ctx: ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        let handler = Arc::new(SnellRouterDispatch {
            tag: tag.clone(),
            ctx,
        });
        let svc = if opts.version == 6 {
            let mode = SnellV6Mode::parse(&opts.mode).map_err(|e| e.to_string())?;
            SnellMultiService::new_v6(SnellV6ServiceOptions {
                psk: opts.psk.as_bytes().to_vec(),
                mode,
                handler,
            })
        } else {
            let obfs_mode = match opts.obfs_mode.as_str() {
                "" | "none" => ObfsMode::None,
                "http" => ObfsMode::Http,
                "tls" => ObfsMode::Tls,
                other => return Err(format!("snell inbound: unknown obfs_mode {other:?}")),
            };
            SnellMultiService::new_v5(SnellV5ServiceOptions {
                psk: opts.psk.as_bytes().to_vec(),
                obfs_mode,
                handler,
            })
        }
        .map_err(|e| e.to_string())?;

        if !opts.users.is_empty() {
            let names: Vec<String> = opts.users.iter().map(|u| u.name.clone()).collect();
            let keys: Vec<Vec<u8>> = opts
                .users
                .iter()
                .map(|u| u.userkey.as_bytes().to_vec())
                .collect();
            svc.update_users(&names, &keys).map_err(|e| e.to_string())?;
        } else {
            // Single-PSK default user fallback
            let _ = svc.update_users(&[String::new()], &[b"default".to_vec()]);
        }

        Ok(Arc::new(Self {
            tag,
            listen: opts.listen,
            svc,
            cancel: Mutex::new(CancelToken::new()),
        }))
    }
}

#[async_trait]
impl Lifecycle for SnellInbound {
    async fn start_stage(&self, stage: StartStage, _cancel: &CancelToken) -> io::Result<()> {
        if stage != StartStage::Start {
            return Ok(());
        }
        let tok = CancelToken::new();
        *self.cancel.lock() = tok.clone();
        let listener = bind_tcp_listener(&self.listen).await?;
        let svc = Arc::clone(&self.svc);
        let lo = self.listen.clone();
        tokio::spawn(async move {
            loop {
                let acc = tokio::select! {
                    _ = tok.cancelled() => break,
                    r = listener.accept() => r,
                };
                let Ok((tcp, peer)) = acc else { break };
                let child = tok.child();
                let svc_c = Arc::clone(&svc);
                let lo_c = lo.clone();
                tokio::spawn(async move {
                    if let Ok((s, src)) = unwrap_inbound_tcp(Box::new(tcp), peer, &lo_c).await {
                        let _ = svc_c.new_connection(child, s, src).await;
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
impl Inbound for SnellInbound {
    fn inbound_type(&self) -> &str {
        TYPE_SNELL
    }
    fn tag(&self) -> &str {
        &self.tag
    }
}

// ============================================================================
// 8. SshInbound (`russh::server`), TrustTunnelInbound, MieruInbound
// ============================================================================

struct SshInboundConnHandler {
    tag: String,
    source: Socksaddr,
    users: Arc<Vec<sing_box_option::protocol::SSHUser>>,
    authed_user: Option<String>,
    ctx: ProtocolContext,
}

struct RusshSrvStream<S>(S);

impl<S: AsyncRead + Unpin + Send + Sync + 'static> AsyncRead for RusshSrvStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin + Send + Sync + 'static> AsyncWrite for RusshSrvStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static> AsyncStream for RusshSrvStream<S> {}

#[async_trait]
impl russh::server::Handler for SshInboundConnHandler {
    type Error = russh::Error;

    async fn auth_none(&mut self, user: &str) -> Result<russh::server::Auth, Self::Error> {
        if self.users.is_empty() {
            self.authed_user = Some(user.to_string());
            return Ok(russh::server::Auth::Accept);
        }
        Ok(russh::server::Auth::Reject {
            proceed_with_methods: None,
        })
    }

    async fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> Result<russh::server::Auth, Self::Error> {
        let ok = self.users.is_empty()
            || self
                .users
                .iter()
                .any(|u| u.user == user && !u.password.is_empty() && u.password == password);
        if ok {
            self.authed_user = Some(user.to_string());
            Ok(russh::server::Auth::Accept)
        } else {
            Ok(russh::server::Auth::Reject {
                proceed_with_methods: None,
            })
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        public_key: &russh::keys::PublicKey,
    ) -> Result<russh::server::Auth, Self::Error> {
        let key_str = public_key.to_openssh().unwrap_or_default();
        let ok = self.users.iter().any(|u| {
            u.user == user
                && !u.public_key.is_empty()
                && u.public_key
                    .lines()
                    .any(|line| !line.trim().is_empty() && key_str.contains(line.trim()))
        });
        if ok {
            self.authed_user = Some(user.to_string());
            Ok(russh::server::Auth::Accept)
        } else {
            Ok(russh::server::Auth::Reject {
                proceed_with_methods: None,
            })
        }
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: russh::Channel<russh::server::Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        _session: &mut russh::server::Session,
    ) -> Result<bool, Self::Error> {
        let dst = Socksaddr::parse(&format!("{host_to_connect}:{}", port_to_connect as u16));
        let stream: BoxStream = Box::new(RusshSrvStream(channel.into_stream()));
        let tag = self.tag.clone();
        let src = self.source.clone();
        let user = self.authed_user.clone();
        let ctx = self.ctx.clone();
        tokio::spawn(async move {
            let tok = CancelToken::new();
            let _ = dispatch_tcp_or_uot(TYPE_SSH, &tag, &ctx, tok, stream, src, dst, user).await;
        });
        Ok(true)
    }
}

pub struct SshInbound {
    tag: String,
    opts: SSHInboundOptions,
    srv_cfg: Arc<russh::server::Config>,
    ctx: ProtocolContext,
    cancel: Mutex<CancelToken>,
}

impl SshInbound {
    pub fn from_options(
        tag: String,
        opts: SSHInboundOptions,
        ctx: ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        let mut keys = Vec::new();
        for pem in opts.host_key.iter() {
            if let Ok(k) = russh::keys::decode_secret_key(pem, None) {
                keys.push(k);
            }
        }
        if keys.is_empty() {
            let gen = russh::keys::PrivateKey::random(
                &mut rand::rngs::OsRng,
                russh::keys::Algorithm::Ed25519,
            )
            .map_err(|e| format!("generate SSH host key: {e}"))?;
            keys.push(gen);
        }
        let mut cfg = russh::server::Config {
            keys,
            ..Default::default()
        };
        if !opts.server_version.is_empty() {
            let clean = opts.server_version.trim_start_matches("SSH-2.0-");
            cfg.server_id = russh::SshId::Standard(format!("SSH-2.0-{clean}"));
        }
        Ok(Arc::new(Self {
            tag,
            opts,
            srv_cfg: Arc::new(cfg),
            ctx,
            cancel: Mutex::new(CancelToken::new()),
        }))
    }
}

#[async_trait]
impl Lifecycle for SshInbound {
    async fn start_stage(&self, stage: StartStage, _cancel: &CancelToken) -> io::Result<()> {
        if stage != StartStage::Start {
            return Ok(());
        }
        let tok = CancelToken::new();
        *self.cancel.lock() = tok.clone();
        let listener = bind_tcp_listener(&self.opts.listen).await?;
        let users = Arc::new(self.opts.users.clone());
        let srv_cfg = Arc::clone(&self.srv_cfg);
        let tag = self.tag.clone();
        let ctx = self.ctx.clone();
        let lo = self.opts.listen.clone();

        tokio::spawn(async move {
            loop {
                let acc = tokio::select! {
                    _ = tok.cancelled() => break,
                    r = listener.accept() => r,
                };
                let Ok((tcp, peer)) = acc else { break };
                let cfg_c = Arc::clone(&srv_cfg);
                let users_c = Arc::clone(&users);
                let tag_c = tag.clone();
                let ctx_c = ctx.clone();
                let lo_c = lo.clone();
                tokio::spawn(async move {
                    let Ok((s, src)) = unwrap_inbound_tcp(Box::new(tcp), peer, &lo_c).await else {
                        return;
                    };
                    let h = SshInboundConnHandler {
                        tag: tag_c,
                        source: src,
                        users: users_c,
                        authed_user: None,
                        ctx: ctx_c,
                    };
                    if let Ok(session) = russh::server::run_stream(cfg_c, s, h).await {
                        let _ = session.await;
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
impl Inbound for SshInbound {
    fn inbound_type(&self) -> &str {
        TYPE_SSH
    }
    fn tag(&self) -> &str {
        &self.tag
    }
}

struct CachedFirstPacketConn {
    first: Mutex<Option<(PacketBuf, Socksaddr)>>,
    inner: ArcPacketConn,
}

#[async_trait]
impl AsyncPacketConn for CachedFirstPacketConn {
    async fn read_packet(&self, buf: &mut PacketBuf) -> io::Result<Socksaddr> {
        let taken = self.first.lock().take();
        if let Some((pkt, dst)) = taken {
            buf.extend(pkt.len()).copy_from_slice(pkt.bytes());
            return Ok(dst);
        }
        self.inner.read_packet(buf).await
    }

    async fn write_packet(&self, packet: PacketBuf, destination: &Socksaddr) -> io::Result<()> {
        self.inner.write_packet(packet, destination).await
    }
}

struct TrustTunnelRouterDispatch {
    tag: String,
    ctx: ProtocolContext,
}

#[async_trait]
impl TrustTunnelHandler for TrustTunnelRouterDispatch {
    async fn handle_tcp_connection(
        &self,
        stream: BoxStream,
        username: String,
        source: Socksaddr,
        destination: Socksaddr,
    ) {
        let tok = CancelToken::new();
        let ictx = new_inbound_ctx(
            TYPE_TRUST_TUNNEL,
            &self.tag,
            "tcp",
            source,
            destination,
            (!username.is_empty()).then_some(username),
        );
        let _ = self.ctx.router.route_stream(tok, stream, ictx).await;
    }

    async fn handle_packet_connection(
        &self,
        conn: ArcPacketConn,
        first_packet: PacketBuf,
        username: String,
        source: Socksaddr,
        destination: Socksaddr,
    ) {
        let tok = CancelToken::new();
        let wrapped: ArcPacketConn = Arc::new(CachedFirstPacketConn {
            first: Mutex::new(Some((first_packet, destination.clone()))),
            inner: conn,
        });
        let ictx = new_inbound_ctx(
            TYPE_TRUST_TUNNEL,
            &self.tag,
            "udp",
            source,
            destination,
            (!username.is_empty()).then_some(username),
        );
        let _ = self.ctx.router.route_packet_conn(tok, wrapped, ictx).await;
    }
}

pub struct TrustTunnelInbound {
    tag: String,
    opts: TrustTunnelInboundOptions,
    tls: Option<Arc<dyn TlsServerAcceptor>>,
    quic_tls: Option<rustls::ServerConfig>,
    svc: Arc<TrustTunnelService>,
}

impl TrustTunnelInbound {
    pub fn from_options(
        tag: String,
        opts: TrustTunnelInboundOptions,
        ctx: ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        let tls = if let Some(ref t) = opts.tls {
            build_server_tls(t, ctx.default_dialer())?
        } else {
            None
        };
        let quic_tls = if opts.tls.is_some() {
            build_rustls_quic_server(opts.tls.as_ref(), &[b"h3"]).ok()
        } else {
            None
        };
        let svc = TrustTunnelService::new(TrustTunnelServiceOptions {
            handler: Arc::new(TrustTunnelRouterDispatch {
                tag: tag.clone(),
                ctx,
            }),
            icmp_handler: None,
            quic_congestion_control: opts.quic_congestion_control.clone(),
        });
        let pairs: Vec<(String, String)> = opts
            .users
            .iter()
            .map(|u| (u.username.clone(), u.password.clone()))
            .collect();
        svc.update_users(&pairs);

        Ok(Arc::new(Self {
            tag,
            opts,
            tls,
            quic_tls,
            svc,
        }))
    }
}

#[async_trait]
impl Lifecycle for TrustTunnelInbound {
    async fn start_stage(&self, stage: StartStage, _cancel: &CancelToken) -> io::Result<()> {
        if stage != StartStage::Start {
            return Ok(());
        }
        let nets = default_networks(&self.opts.network);
        if nets.iter().any(|n| n == "tcp") {
            let listener = bind_tcp_listener(&self.opts.listen).await?;
            let svc = Arc::clone(&self.svc);
            let tls = self.tls.clone();
            tokio::spawn(async move {
                let _ = svc.start_tcp(listener, tls).await;
            });
        }
        if nets.iter().any(|n| n == "udp") {
            if let Some(ref qtls) = self.quic_tls {
                let udp = bind_udp_socket(&self.opts.listen).await?;
                let svc = Arc::clone(&self.svc);
                let qcfg = qtls.clone();
                tokio::spawn(async move {
                    let _ = svc.start_quic(Arc::new(udp), qcfg).await;
                });
            }
        }
        Ok(())
    }

    async fn close(&self) -> io::Result<()> {
        self.svc.close();
        Ok(())
    }
}

#[async_trait]
impl Inbound for TrustTunnelInbound {
    fn inbound_type(&self) -> &str {
        TYPE_TRUST_TUNNEL
    }
    fn tag(&self) -> &str {
        &self.tag
    }
}

pub struct MieruInbound {
    tag: String,
    opts: MieruInboundOptions,
    ctx: ProtocolContext,
    server: Mutex<Option<Arc<MieruServer>>>,
    cancel: Mutex<CancelToken>,
}

impl MieruInbound {
    pub fn from_options(tag: String, opts: MieruInboundOptions, ctx: ProtocolContext) -> Arc<Self> {
        Arc::new(Self {
            tag,
            opts,
            ctx,
            server: Mutex::new(None),
            cancel: Mutex::new(CancelToken::new()),
        })
    }
}

#[async_trait]
impl Lifecycle for MieruInbound {
    async fn start_stage(&self, stage: StartStage, _cancel: &CancelToken) -> io::Result<()> {
        if stage != StartStage::Start {
            return Ok(());
        }
        let tok = CancelToken::new();
        *self.cancel.lock() = tok.clone();

        let base_ip = self
            .opts
            .listen
            .listen
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        let mut listens = Vec::new();
        for pb in &self.opts.port_bindings {
            let proto = if pb.protocol.eq_ignore_ascii_case("udp") {
                MieruProto::Packet
            } else {
                MieruProto::Stream
            };
            if pb.port != 0 {
                listens.push(MieruServerListen {
                    bind_addr: SocketAddr::new(base_ip, pb.port),
                    protocol: proto,
                });
            }
        }
        if listens.is_empty() {
            listens.push(MieruServerListen {
                bind_addr: crate::context::listen_socket_addr(&self.opts.listen),
                protocol: MieruProto::Stream,
            });
        }
        let users: Vec<MieruUserConfig> = self
            .opts
            .users
            .iter()
            .map(|u| MieruUserConfig {
                name: u.username.clone(),
                password: Some(u.password.clone()),
                hashed_password_hex: None,
                allow_private_ip: true,
                allow_loopback_ip: true,
            })
            .collect();
        let srv = Arc::new(
            MieruServer::bind(MieruServerConfig {
                listens,
                users,
                mtu: 1400,
                traffic_pattern: None,
                hint_mandatory: false,
            })
            .await
            .map_err(|e| io::Error::other(e.to_string()))?,
        );
        *self.server.lock() = Some(Arc::clone(&srv));

        let tag = self.tag.clone();
        let ctx = self.ctx.clone();
        tokio::spawn(async move {
            loop {
                let req = tokio::select! {
                    _ = tok.cancelled() => break,
                    r = srv.accept() => r,
                };
                let Some(req) = req else { break };
                let child = tok.child();
                let tag_c = tag.clone();
                let ctx_c = ctx.clone();
                tokio::spawn(async move {
                    match req {
                        mieru::MieruInboundRequest::TcpConnect {
                            stream,
                            source,
                            destination,
                            user,
                        } => {
                            let ictx = new_inbound_ctx(
                                TYPE_MIERU,
                                &tag_c,
                                "tcp",
                                source,
                                destination,
                                user,
                            );
                            let _ = ctx_c.router.route_stream(child, stream, ictx).await;
                        }
                        mieru::MieruInboundRequest::UdpAssociate {
                            packet_conn,
                            source,
                            destination,
                            user,
                        } => {
                            let ictx = new_inbound_ctx(
                                TYPE_MIERU,
                                &tag_c,
                                "udp",
                                source,
                                destination,
                                user,
                            );
                            let _ = ctx_c
                                .router
                                .route_packet_conn(child, packet_conn, ictx)
                                .await;
                        }
                    }
                });
            }
        });
        Ok(())
    }

    async fn close(&self) -> io::Result<()> {
        self.cancel.lock().cancel();
        if let Some(s) = self.server.lock().take() {
            s.close();
        }
        Ok(())
    }
}

#[async_trait]
impl Inbound for MieruInbound {
    fn inbound_type(&self) -> &str {
        TYPE_MIERU
    }
    fn tag(&self) -> &str {
        &self.tag
    }
}

// ============================================================================
// 9. SudokuInbound, CallInbound, BondInbound, CloudflaredInbound, TailcatInbound
// ============================================================================

pub struct SudokuInbound {
    tag: String,
    opts: SudokuInboundOptions,
    replay: Arc<HandshakeReplayProtector>,
    ctx: ProtocolContext,
    cancel: Mutex<CancelToken>,
}

impl SudokuInbound {
    pub fn from_options(
        tag: String,
        opts: SudokuInboundOptions,
        ctx: ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        let custom = if opts.custom_table.is_empty() {
            "xpxvvpvv"
        } else {
            opts.custom_table.as_str()
        };
        let table_type = if opts.table_type.is_empty() {
            "prefer_ascii"
        } else {
            opts.table_type.as_str()
        };
        let _ = new_table_pair(&opts.key, table_type, custom)?;
        Ok(Arc::new(Self {
            tag,
            opts,
            replay: Arc::new(HandshakeReplayProtector::new()),
            ctx,
            cancel: Mutex::new(CancelToken::new()),
        }))
    }
}

#[async_trait]
impl Lifecycle for SudokuInbound {
    async fn start_stage(&self, stage: StartStage, _cancel: &CancelToken) -> io::Result<()> {
        if stage != StartStage::Start {
            return Ok(());
        }
        let tok = CancelToken::new();
        *self.cancel.lock() = tok.clone();
        let listener = bind_tcp_listener(&self.opts.listen).await?;
        let tag = self.tag.clone();
        let opts = self.opts.clone();
        let replay = Arc::clone(&self.replay);
        let ctx = self.ctx.clone();
        tokio::spawn(async move {
            loop {
                let acc = tokio::select! {
                    _ = tok.cancelled() => break,
                    r = listener.accept() => r,
                };
                let Ok((tcp, peer)) = acc else { break };
                let child = tok.child();
                let tag_c = tag.clone();
                let opts_c = opts.clone();
                let rep_c = Arc::clone(&replay);
                let ctx_c = ctx.clone();
                tokio::spawn(async move {
                    let Ok((mut conn, src)) =
                        unwrap_inbound_tcp(Box::new(tcp), peer, &opts_c.listen).await
                    else {
                        return;
                    };
                    if !opts_c.disable_http_mask {
                        let mut peek = [0u8; 4];
                        if conn.read_exact(&mut peek).await.is_err() {
                            return;
                        }
                        if looks_like_http_request_start(&peek) {
                            let mut hdr = Vec::from(&peek[..]);
                            while !hdr.ends_with(b"\r\n\r\n") && hdr.len() < 8192 {
                                let mut b = [0u8; 1];
                                if conn.read(&mut b).await.unwrap_or(0) == 0 {
                                    return;
                                }
                                hdr.push(b[0]);
                            }
                            if validate_http_request_line(&hdr) {
                                let _ = conn
                                    .write_all(
                                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
                                    )
                                    .await;
                                let _ = conn.flush().await;
                            }
                        } else {
                            conn = Box::new(CachedStream::new(
                                conn,
                                PacketBuf::from_slice_with_headroom(0, &peek, 0),
                            ));
                        }
                    }

                    let custom = if opts_c.custom_table.is_empty() {
                        "xpxvvpvv"
                    } else {
                        opts_c.custom_table.as_str()
                    };
                    let table_type = if opts_c.table_type.is_empty() {
                        "prefer_ascii"
                    } else {
                        opts_c.table_type.as_str()
                    };
                    let Ok(pair) = new_table_pair(&opts_c.key, table_type, custom) else {
                        return;
                    };
                    let pad_min = opts_c.padding_min.unwrap_or(5);
                    let pad_max = opts_c.padding_max.unwrap_or(20);
                    // Server encodes with `downlink` and decodes client `uplink`!
                    let enc_obfs = SudokuStreamCodec::new(pair.downlink, pad_min, pad_max);
                    let dec_obfs = SudokuStreamCodec::new(pair.uplink, pad_min, pad_max);
                    let (psk_c2s, psk_s2c) = derive_psk_directional_bases(&opts_c.key);
                    let Ok(record) = RecordSession::new(&opts_c.aead_method, &psk_s2c, &psk_c2s)
                    else {
                        return;
                    };
                    let mut s = SudokuFramedStream::new(conn, record, enc_obfs, dec_obfs);

                    let mut ch_hdr = [0u8; 6];
                    if s.read_exact(&mut ch_hdr).await.is_err() {
                        return;
                    }
                    let Ok((typ, ch_len)) = decode_kip_header(&ch_hdr) else {
                        return;
                    };
                    if typ != KIP_TYPE_CLIENT_HELLO {
                        return;
                    }
                    let mut ch_body = vec![0u8; ch_len];
                    if s.read_exact(&mut ch_body).await.is_err() {
                        return;
                    }
                    let Ok(ch) = KipClientHello::decode_payload(&ch_body) else {
                        return;
                    };
                    if ch.user_hash != kip_user_hash_from_key(&opts_c.key) {
                        return;
                    }
                    let now_ns = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_nanos() as i64)
                        .unwrap_or(0);
                    let uhex = kip_user_hash_hex_from_key(&opts_c.key);
                    if !rep_c.allow(&uhex, ch.nonce, i128::from(now_ns), 120_000_000_000) {
                        return;
                    }

                    let mut srv_eph = [0u8; 32];
                    rand::thread_rng().fill_bytes(&mut srv_eph);
                    let srv_sk = X25519Secret::from(srv_eph);
                    let srv_pk = X25519Public::from(&srv_sk);
                    let Ok(shared) = x25519_shared_secret(&srv_eph, &ch.client_pub) else {
                        return;
                    };
                    let sh = KipServerHello {
                        nonce: ch.nonce,
                        server_pub: srv_pk.to_bytes(),
                        selected_feats: ch.features & 1,
                    };
                    let Ok(sh_wire) =
                        encode_kip_message(KIP_TYPE_SERVER_HELLO, &sh.encode_payload())
                    else {
                        return;
                    };
                    if s.write_all(&sh_wire).await.is_err() || s.flush().await.is_err() {
                        return;
                    }
                    let Ok((sess_c2s, sess_s2c)) =
                        derive_session_directional_bases(&opts_c.key, &shared, &ch.nonce)
                    else {
                        return;
                    };
                    if s.record.rekey(&sess_s2c, &sess_c2s).is_err() {
                        return;
                    }

                    let mut open_hdr = [0u8; 6];
                    if s.read_exact(&mut open_hdr).await.is_err() {
                        return;
                    }
                    let Ok((open_typ, open_len)) = decode_kip_header(&open_hdr) else {
                        return;
                    };
                    if open_typ != KIP_TYPE_OPEN_TCP {
                        return;
                    }
                    let mut addr_wire = vec![0u8; open_len];
                    if s.read_exact(&mut addr_wire).await.is_err() {
                        return;
                    }
                    let Ok(addr_str) = decode_address_bytes(&addr_wire) else {
                        return;
                    };
                    let dst = Socksaddr::parse(&addr_str);
                    let _ = dispatch_tcp_or_uot(
                        TYPE_SUDOKU,
                        &tag_c,
                        &ctx_c,
                        child,
                        Box::new(s),
                        src,
                        dst,
                        None,
                    )
                    .await;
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
impl Inbound for SudokuInbound {
    fn inbound_type(&self) -> &str {
        TYPE_SUDOKU
    }
    fn tag(&self) -> &str {
        &self.tag
    }
}

pub struct CallInbound {
    tag: String,
    _obfuscator: Option<Arc<TunnelObfuscator>>,
}

impl CallInbound {
    pub fn from_options(tag: String, opts: CallInboundOptions) -> Result<Arc<Self>, String> {
        let obfuscator = if !opts.join_link.is_empty() {
            let sec = derive_secret_from_join_link(&opts.join_link)
                .ok_or_else(|| "call inbound: invalid join_link".to_string())?;
            Some(Arc::new(TunnelObfuscator::new(&sec)?))
        } else {
            None
        };
        Ok(Arc::new(Self {
            tag,
            _obfuscator: obfuscator,
        }))
    }
}

#[async_trait]
impl Lifecycle for CallInbound {}

#[async_trait]
impl Inbound for CallInbound {
    fn inbound_type(&self) -> &str {
        TYPE_CALL
    }
    fn tag(&self) -> &str {
        &self.tag
    }
}

pub struct BondInbound {
    tag: String,
    members: Vec<Arc<dyn Inbound>>,
}

impl BondInbound {
    pub fn from_options(
        tag: String,
        opts: BondInboundOptions,
        ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        let mut members = Vec::with_capacity(opts.inbounds.len());
        for (i, mut sub) in opts.inbounds.into_iter().enumerate() {
            if sub.tag.is_empty() {
                sub.tag = format!("{tag}#in-{i}");
            }
            members.push(crate::build_inbound(&sub, ctx)?);
        }
        Ok(Arc::new(Self { tag, members }))
    }
}

#[async_trait]
impl Lifecycle for BondInbound {
    async fn start_stage(&self, stage: StartStage, cancel: &CancelToken) -> io::Result<()> {
        for m in &self.members {
            m.start_stage(stage, cancel).await?;
        }
        Ok(())
    }
    async fn close(&self) -> io::Result<()> {
        for m in &self.members {
            m.close().await?;
        }
        Ok(())
    }
}

#[async_trait]
impl Inbound for BondInbound {
    fn inbound_type(&self) -> &str {
        TYPE_BOND
    }
    fn tag(&self) -> &str {
        &self.tag
    }
}

pub struct CloudflaredInbound {
    tag: String,
    svc: Arc<CloudflaredService>,
}

impl CloudflaredInbound {
    pub fn from_options(
        tag: String,
        opts: CloudflaredInboundOptions,
        ctx: ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        let control_dialer = build_dialer(
            &opts.control_dialer,
            Some(Arc::clone(&ctx.outbound_manager)),
            Some(ctx.dns_manager()),
        )?;
        let tunnel_dialer = build_dialer(
            &opts.tunnel_dialer,
            Some(Arc::clone(&ctx.outbound_manager)),
            Some(ctx.dns_manager()),
        )?;
        let svc = CloudflaredService::new(CloudflaredServiceOptions {
            logger: Some(Arc::new(ctx.logger.clone())),
            control_dialer: Some(control_dialer),
            tunnel_dialer: Some(tunnel_dialer),
            token: opts.token.clone(),
            ha_connections: opts.ha_connections.max(0) as usize,
            protocol: opts.protocol.clone(),
            post_quantum: opts.post_quantum,
            edge_ip_version: opts.edge_ip_version.clamp(0, 6) as u8,
            datagram_version: opts.datagram_version.clone(),
            grace_period: opts
                .grace_period
                .as_duration()
                .unwrap_or(Duration::from_secs(30)),
            region: opts.region.clone(),
            ..Default::default()
        })
        .map_err(|e| e.to_string())?;

        Ok(Arc::new(Self { tag, svc }))
    }
}

#[async_trait]
impl Lifecycle for CloudflaredInbound {
    async fn start_stage(&self, stage: StartStage, _cancel: &CancelToken) -> io::Result<()> {
        if stage == StartStage::Start {
            let svc = Arc::clone(&self.svc);
            tokio::spawn(async move {
                let _ = svc.start().await;
            });
        }
        Ok(())
    }

    async fn close(&self) -> io::Result<()> {
        self.svc.close().await;
        Ok(())
    }
}

#[async_trait]
impl Inbound for CloudflaredInbound {
    fn inbound_type(&self) -> &str {
        TYPE_CLOUDFLARED
    }
    fn tag(&self) -> &str {
        &self.tag
    }
}

pub struct TailcatInbound {
    tag: String,
    _node_priv: tailscale::NodePrivate,
}

impl TailcatInbound {
    pub fn from_options(tag: String, opts: TailcatInboundOptions) -> Result<Arc<Self>, String> {
        let node_priv = opts
            .private_key
            .parse::<tailscale::NodePrivate>()
            .map_err(|e| format!("tailcat inbound private_key: {e}"))?;
        Ok(Arc::new(Self {
            tag,
            _node_priv: node_priv,
        }))
    }
}

#[async_trait]
impl Lifecycle for TailcatInbound {}

#[async_trait]
impl Inbound for TailcatInbound {
    fn inbound_type(&self) -> &str {
        TYPE_TAILCAT
    }
    fn tag(&self) -> &str {
        &self.tag
    }
}
