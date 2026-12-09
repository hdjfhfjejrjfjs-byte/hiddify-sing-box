//! Extended & Hiddify Outbound implementations (`ssh`, `tor`, `trusttunnel`, `mieru`, `psiphon`,
//! `dnstt`, `masterdns`, `soar`, `goose-relay`, `sudoku`, `call`, `bond`, `masque`, `tailcat`,
//! `wireguard`/`legacy-wireguard`, and native pure-Rust `xray` outbound translator).

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use bine::{TorOutbound as BineTorOutbound, TorStartConfig};
use bytes::{Buf, BytesMut};
use goose_relay::{Client as GooseClient, ClientConfig as GooseClientConfig, FrontingConfig};
use hiddify_sudoku::call_tunnel::{TunnelObfuscator, derive_secret_from_join_link};
use hiddify_sudoku::crypto::RecordSession;
use hiddify_sudoku::httpmask::build_random_request_header;
use hiddify_sudoku::kip::{
    KipClientHello, KipServerHello, decode_kip_header, derive_psk_directional_bases,
    derive_session_directional_bases, encode_address, encode_kip_message, kip_user_hash_from_key,
    x25519_shared_secret,
};
use hiddify_sudoku::obfs::{SudokuStreamCodec, new_table_pair};
use masterdnsvpn::{
    Client as MasterDnsClient, Options as MasterDnsClientOpts, parse_encryption_method,
};
use mieru::{
    HandshakeMode, MieruClient, MieruClientConfig, MieruPortBinding, MultiplexingLevel,
    TransportProtocol as MieruTransportProtocol,
};
use parking_lot::{Mutex, RwLock};
use psiphon_tunnel_core::{
    CHAINED_PROTOCOLS, Config as PsiphonConfig, Controller as PsiphonController,
    FIRST_HOP_PROTOCOLS, open_data_store,
};
use rand::RngCore;
use russh::keys::decode_secret_key;
use serde_json::{Map, Value};
use sing::socks::{CMD_CONNECT, SocksVersion, client_handshake_v5};
use sing::uot::{UotConn, UotRequest, VERSION as UOT_VERSION, request_destination};
use sing::{
    ArcPacketConn, AsyncPacketConn, AsyncStream, BoxStream, CancelToken, Dialer, PacketBuf,
    SocksHost, Socksaddr,
};
use sing_box_common::adapter::{InboundContext, LastError, Lifecycle, Outbound, ProxyStatus, StartStage, StatusTracker};
use sing_box_common::dialer::build_dialer;
use sing_box_common::tls::build_client_tls;
use sing_box_option::constant::{
    TYPE_BOND, TYPE_CALL, TYPE_DNSTT, TYPE_GOOSE_RELAY, TYPE_MASQUE, TYPE_MASTER_DNS, TYPE_MIERU,
    TYPE_PSIPHON, TYPE_SOAR, TYPE_SSH, TYPE_SUDOKU, TYPE_TAILCAT, TYPE_TOR, TYPE_TRUST_TUNNEL,
    TYPE_WIREGUARD, TYPE_XRAY,
};
use sing_box_option::protocol::{
    BondOutboundOptions, CallOutboundOptions, DnsttOptions, GooseRelayOptions,
    LegacyWireGuardOutboundOptions, MASQUEOutboundOptions, MasterDNSOptions, MieruOutboundOptions,
    PsiphonOutboundOptions, SSHOutboundOptions, SoarOptions, SudokuOutboundOptions,
    TailcatOutboundOptions, TorOutboundOptions, TrustTunnelOutboundOptions, XrayOutboundOptions,
};
use sing_trusttunnel::{Client as TrustTunnelClient, ClientOptions as TrustTunnelClientOptions, ClientUserAgents};
use soar::{Client as SoarClient, Config as SoarConfig, parse_public_key as parse_soar_pubkey};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::Mutex as AsyncMutex;
use vaydns::{ClientConfig as VayClientConfig, ResolverEndpoint, Tunnel as VayTunnel};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};

use crate::context::{ProtocolContext, default_networks};
use crate::outbound_core::build_rustls_quic_client;

// ============================================================================
// 1. SshOutbound (`russh::client` + `sing::uot`)
// ============================================================================

struct SshClientHandler {
    expected_keys: Vec<String>,
}

#[async_trait]
impl russh::client::Handler for SshClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &russh::keys::PublicKey,
    ) -> Result<bool, Self::Error> {
        if self.expected_keys.is_empty() {
            return Ok(true);
        }
        let Ok(openssh_line) = server_public_key.to_openssh() else {
            return Ok(false);
        };
        Ok(self.expected_keys.iter().any(|k| {
            let trimmed = k.trim();
            trimmed == openssh_line || openssh_line.contains(trimmed)
        }))
    }
}

struct RusshIoStream<S>(S);

impl<S: AsyncRead + Unpin + Send + Sync + 'static> AsyncRead for RusshIoStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin + Send + Sync + 'static> AsyncWrite for RusshIoStream<S> {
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

impl<S: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static> AsyncStream for RusshIoStream<S> {}

pub struct SshOutbound {
    tag: String,
    networks: Vec<String>,
    deps: Vec<String>,
    opts: SSHOutboundOptions,
    server_addr: Socksaddr,
    dialer: Arc<dyn Dialer>,
    session: AsyncMutex<Option<Arc<russh::client::Handle<SshClientHandler>>>>,
}

impl SshOutbound {
    pub fn from_options(
        tag: String,
        opts: &SSHOutboundOptions,
        ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        if opts.server.server.is_empty() {
            return Err("ssh: missing server address".into());
        }
        let port = if opts.server.server_port == 0 {
            22
        } else {
            opts.server.server_port
        };
        let server_addr = Socksaddr::parse(&format!("{}:{port}", opts.server.server));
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

        Ok(Arc::new(Self {
            tag,
            networks: default_networks(&opts.network),
            deps,
            opts: opts.clone(),
            server_addr,
            dialer,
            session: AsyncMutex::new(None),
        }))
    }

    async fn get_or_connect(
        &self,
        cancel: &CancelToken,
    ) -> io::Result<Arc<russh::client::Handle<SshClientHandler>>> {
        let mut guard = self.session.lock().await;
        if let Some(ref existing) = *guard {
            if !existing.is_closed() {
                return Ok(Arc::clone(existing));
            }
        }
        let tcp = self.dialer.dial_stream(cancel, &self.server_addr).await?;
        let mut ssh_cfg = russh::client::Config::default();
        if !self.opts.client_version.is_empty() {
            let clean = self
                .opts
                .client_version
                .trim_start_matches("SSH-2.0-")
                .to_string();
            ssh_cfg.client_id = russh::SshId::Standard(format!("SSH-2.0-{clean}"));
        }
        let handler = SshClientHandler {
            expected_keys: self.opts.host_key.to_vec(),
        };
        let mut handle = russh::client::connect_stream(Arc::new(ssh_cfg), tcp, handler)
            .await
            .map_err(|e| io::Error::other(format!("SSH handshake failed: {e}")))?;

        let user = if self.opts.user.is_empty() {
            "root"
        } else {
            self.opts.user.as_str()
        };

        let mut authed = false;
        let mut key_pem = String::new();
        for line in self.opts.private_key.iter() {
            key_pem.push_str(line);
            key_pem.push('\n');
        }
        if !self.opts.private_key_path.is_empty() {
            let file_str = std::fs::read_to_string(&self.opts.private_key_path)?;
            key_pem.push_str(&file_str);
        }
        if !key_pem.trim().is_empty() {
            let pass = (!self.opts.private_key_passphrase.is_empty())
                .then_some(self.opts.private_key_passphrase.as_str());
            let sk = decode_secret_key(&key_pem, pass)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("SSH key: {e}")))?;
            let res = handle
                .authenticate_publickey(
                    user,
                    russh::keys::key::PrivateKeyWithHashAlg::new(Arc::new(sk), None)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("SSH hash alg: {e}")))?,
                )
                .await
                .map_err(|e| io::Error::other(format!("SSH pubkey auth error: {e}")))?;
            authed = res;
        }
        if !authed && !self.opts.password.is_empty() {
            let res = handle
                .authenticate_password(user, &self.opts.password)
                .await
                .map_err(|e| io::Error::other(format!("SSH password auth error: {e}")))?;
            authed = res;
        }
        if !authed && key_pem.trim().is_empty() && self.opts.password.is_empty() {
            let res = handle
                .authenticate_none(user)
                .await
                .map_err(|e| io::Error::other(format!("SSH none auth error: {e}")))?;
            authed = res;
        }
        if !authed {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SSH authentication rejected",
            ));
        }

        let shared = Arc::new(handle);
        *guard = Some(Arc::clone(&shared));
        Ok(shared)
    }
}

#[async_trait]
impl Dialer for SshOutbound {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        let handle = self.get_or_connect(cancel).await?;
        let ch = handle
            .channel_open_direct_tcpip(
                destination.host_str(),
                u32::from(destination.port),
                "127.0.0.1",
                0,
            )
            .await
            .map_err(|e| io::Error::other(format!("SSH direct-tcpip failed: {e}")))?;
        Ok(Box::new(RusshIoStream(ch.into_stream())))
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        let Some(ref uot) = self.opts.udp_over_tcp else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "SSH outbound requires udp_over_tcp for UDP",
            ));
        };
        if !uot.enabled {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "SSH outbound UDP disabled",
            ));
        }
        let ver = if uot.version == 0 {
            UOT_VERSION
        } else {
            uot.version
        };
        let s = self.dial_stream(cancel, &request_destination(ver)).await?;
        Ok(Arc::new(UotConn::new_lazy(
            s,
            UotRequest {
                is_connect: false,
                destination: destination.clone(),
            },
        )?))
    }
}

#[async_trait]
impl Lifecycle for SshOutbound {
    async fn close(&self) -> io::Result<()> {
        let taken = self.session.lock().await.take();
        if let Some(h) = taken {
            let _ = h
                .disconnect(russh::Disconnect::ByApplication, "closed", "en")
                .await;
        }
        Ok(())
    }
}

#[async_trait]
impl Outbound for SshOutbound {
    fn outbound_type(&self) -> &str {
        TYPE_SSH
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
}

// ============================================================================
// 2. TorOutbound (`bine::TorOutbound`)
// ============================================================================

pub struct TorOutbound {
    tag: String,
    networks: Vec<String>,
    deps: Vec<String>,
    cfg: TorStartConfig,
    engine: RwLock<Option<Arc<BineTorOutbound>>>,
    init_lock: AsyncMutex<()>,
}

impl TorOutbound {
    pub fn from_options(
        tag: String,
        opts: &TorOutboundOptions,
        ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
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
        let torrc_options: HashMap<String, String> = opts
            .torrc
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let cfg = TorStartConfig {
            executable_path: (!opts.executable_path.is_empty())
                .then(|| opts.executable_path.clone()),
            extra_args: opts.extra_args.clone(),
            data_directory: (!opts.data_directory.is_empty())
                .then(|| PathBuf::from(&opts.data_directory)),
            temp_data_dir_base: None,
            torrc_options,
            bridge_lines: Vec::new(),
            dialer: Some(dialer),
            bootstrap_on_start: false,
        };
        Ok(Arc::new(Self {
            tag,
            networks: vec!["tcp".into()],
            deps,
            cfg,
            engine: RwLock::new(None),
            init_lock: AsyncMutex::new(()),
        }))
    }

    async fn ensure_engine(&self) -> io::Result<Arc<BineTorOutbound>> {
        if let Some(e) = self.engine.read().clone() {
            return Ok(e);
        }
        let _g = self.init_lock.lock().await;
        if let Some(e) = self.engine.read().clone() {
            return Ok(e);
        }
        let started = BineTorOutbound::start(self.cfg.clone())
            .await
            .map_err(|e| io::Error::other(e.to_string()))?;
        *self.engine.write() = Some(Arc::clone(&started));
        Ok(started)
    }
}

#[async_trait]
impl Dialer for TorOutbound {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        let eng = self.ensure_engine().await?;
        eng.dial_stream(cancel, destination).await
    }

    async fn listen_packet(
        &self,
        _cancel: &CancelToken,
        _destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Tor does not transport UDP",
        ))
    }
}

#[async_trait]
impl Lifecycle for TorOutbound {
    async fn start_stage(&self, stage: StartStage, _cancel: &CancelToken) -> io::Result<()> {
        if stage == StartStage::Start {
            let _ = self.ensure_engine().await?;
        }
        Ok(())
    }

    async fn close(&self) -> io::Result<()> {
        let taken = self.engine.write().take();
        if let Some(e) = taken {
            e.close().await;
        }
        Ok(())
    }
}

#[async_trait]
impl Outbound for TorOutbound {
    fn outbound_type(&self) -> &str {
        TYPE_TOR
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
}

// ============================================================================
// 3. TrustTunnelOutbound & MieruOutbound
// ============================================================================

pub struct TrustTunnelOutbound {
    tag: String,
    networks: Vec<String>,
    deps: Vec<String>,
    client: Arc<TrustTunnelClient>,
}

impl TrustTunnelOutbound {
    pub fn from_options(
        tag: String,
        opts: &TrustTunnelOutboundOptions,
        ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        if opts.server.server.is_empty() {
            return Err("trusttunnel: missing server address".into());
        }
        let port = if opts.server.server_port == 0 {
            443
        } else {
            opts.server.server_port
        };
        let server = Socksaddr::parse(&format!("{}:{port}", opts.server.server));
        let deps = if opts.dialer.detour.is_empty() {
            Vec::new()
        } else {
            vec![opts.dialer.detour.clone()]
        };
        let detour = build_dialer(
            &opts.dialer,
            Some(Arc::clone(&ctx.outbound_manager)),
            Some(ctx.dns_manager()),
        )?;
        let sni = opts
            .tls
            .as_ref()
            .map(|t| t.server_name.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| opts.server.server.clone());
        let (tls_config, quic_tls_config) = if opts.quic {
            (None, Some(build_rustls_quic_client(opts.tls.as_ref(), &[b"h3"])?))
        } else {
            let mut topts = opts.tls.clone().unwrap_or_default();
            if topts.alpn.is_empty() {
                topts.alpn = vec!["h2".to_string()].into();
            }
            let tc = build_client_tls(&opts.server.server, &topts)?;
            (tc, None)
        };

        let client = TrustTunnelClient::new(TrustTunnelClientOptions {
            detour,
            server,
            server_name: Some(sni),
            username: opts.username.clone(),
            password: opts.password.clone(),
            tls_config,
            quic_tls_config,
            quic: opts.quic,
            quic_congestion_control: opts.quic_congestion_control.clone(),
            health_check: opts.health_check,
            user_agents: ClientUserAgents::default(),
            resolver: None,
        })
        .map_err(|e| e.to_string())?;

        Ok(Arc::new(Self {
            tag,
            networks: vec!["tcp".into(), "udp".into()],
            deps,
            client: Arc::new(client),
        }))
    }
}

#[async_trait]
impl Dialer for TrustTunnelOutbound {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        self.client.dial_stream(cancel, destination).await
    }
    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        _destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        self.client
            .listen_packet(cancel, true)
            .await
            .map_err(|e| io::Error::other(e.to_string()))
    }
}

#[async_trait]
impl Lifecycle for TrustTunnelOutbound {
    async fn close(&self) -> io::Result<()> {
        self.client.close();
        Ok(())
    }
}

#[async_trait]
impl Outbound for TrustTunnelOutbound {
    fn outbound_type(&self) -> &str {
        TYPE_TRUST_TUNNEL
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
}

pub struct MieruOutbound {
    tag: String,
    networks: Vec<String>,
    deps: Vec<String>,
    client: Arc<MieruClient>,
}

impl MieruOutbound {
    pub fn from_options(
        tag: String,
        opts: &MieruOutboundOptions,
        ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        if opts.server.server.is_empty() {
            return Err("mieru: missing server address".into());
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
        let mut bindings = Vec::new();
        for pb in &opts.port_bindings {
            let proto = if pb.protocol.eq_ignore_ascii_case("udp") {
                MieruTransportProtocol::Packet
            } else {
                MieruTransportProtocol::Stream
            };
            if !pb.port_range.is_empty() {
                bindings.push(
                    MieruPortBinding::parse_range(&pb.port_range, proto)
                        .map_err(|e| e.to_string())?,
                );
            } else if pb.port != 0 {
                bindings.push(MieruPortBinding::single(pb.port, proto));
            }
        }
        if bindings.is_empty() && opts.server.server_port != 0 {
            bindings.push(MieruPortBinding::single(
                opts.server.server_port,
                MieruTransportProtocol::Stream,
            ));
        }
        let multiplexing = match opts.multiplexing.to_ascii_uppercase().as_str() {
            "MULTIPLEXING_OFF" | "OFF" => MultiplexingLevel::Off,
            "MULTIPLEXING_LOW" | "LOW" => MultiplexingLevel::Low,
            "MULTIPLEXING_MIDDLE" | "MIDDLE" => MultiplexingLevel::Middle,
            "MULTIPLEXING_HIGH" | "HIGH" => MultiplexingLevel::High,
            _ => MultiplexingLevel::Default,
        };
        let handshake_mode = match opts.handshake_mode.to_ascii_uppercase().as_str() {
            "HANDSHAKE_NO_WAIT" | "NO_WAIT" => HandshakeMode::NoWait,
            "HANDSHAKE_STANDARD" | "STANDARD" => HandshakeMode::Standard,
            _ => HandshakeMode::Default,
        };
        let client = MieruClient::new(MieruClientConfig {
            server_host: opts.server.server.clone(),
            bindings,
            username: opts.username.clone(),
            password: opts.password.clone(),
            mtu: 1400,
            multiplexing,
            handshake_mode,
            traffic_pattern: None,
            dialer: Some(dialer),
        })
        .map_err(|e| e.to_string())?;

        Ok(Arc::new(Self {
            tag,
            networks: default_networks(&opts.network),
            deps,
            client,
        }))
    }
}

#[async_trait]
impl Dialer for MieruOutbound {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        self.client.dial_stream(cancel, destination).await
    }
    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        self.client.listen_packet(cancel, destination).await
    }
}

#[async_trait]
impl Lifecycle for MieruOutbound {
    async fn close(&self) -> io::Result<()> {
        self.client.close();
        Ok(())
    }
}

#[async_trait]
impl Outbound for MieruOutbound {
    fn outbound_type(&self) -> &str {
        TYPE_MIERU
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
}

// ============================================================================
// 4. PsiphonOutbound (`psiphon-tunnel-core`)
// ============================================================================

const PSIPHON_HIDDIFY_CONFIG_NAME: &str = "hiddify";
const PSIPHON_DEFAULT_PROPAGATION_CHANNEL_ID: &str = "FFFFFFFFFFFFFFFF";
const PSIPHON_DEFAULT_SPONSOR_ID: &str = "FFFFFFFFFFFFFFFF";
const PSIPHON_DEFAULT_NETWORK_ID: &str = "test";
const PSIPHON_DEFAULT_REMOTE_SERVER_LIST_URL: &str =
    "https://s3.amazonaws.com//psiphon/web/mjr4-p23r-puwl/server_list_compressed";
const PSIPHON_DEFAULT_REMOTE_SERVER_LIST_FILENAME: &str = "remote_server_list";
const PSIPHON_DEFAULT_SIGNATURE_PUBLIC_KEY: &str = "MIICIDANBgkqhkiG9w0BAQEFAAOCAg0AMIICCAKCAgEAt7Ls+/39r+T6zNW7GiVpJfzq/xvL9SBH5rIFnk0RXYEYavax3WS6HOD35eTAqn8AniOwiH+DOkvgSKF2caqk/y1dfq47Pdymtwzp9ikpB1C5OfAysXzBiwVJlCdajBKvBZDerV1cMvRzCKvKwRmvDmHgphQQ7WfXIGbRbmmk6opMBh3roE42KcotLFtqp0RRwLtcBRNtCdsrVsjiI1Lqz/lH+T61sGjSjQ3CHMuZYSQJZo/KrvzgQXpkaCTdbObxHqb6/+i1qaVOfEsvjoiyzTxJADvSytVtcTjijhPEV6XskJVHE1Zgl+7rATr/pDQkw6DPCNBS1+Y6fy7GstZALQXwEDN/qhQI9kWkHijT8ns+i1vGg00Mk/6J75arLhqcodWsdeG/M/moWgqQAnlZAGVtJI1OgeF5fsPpXu4kctOfuZlGjVZXQNW34aOzm8r8S0eVZitPlbhcPiR4gT/aSMz/wd8lZlzZYsje/Jr8u/YtlwjjreZrGRmG8KMOzukV3lLmMppXFMvl4bxv6YFEmIuTsOhbLTwFgh7KYNjodLj/LsqRVfwz31PgWQFTEPICV7GCvgVlPRxnofqKSjgTWI4mxDhBpVcATvaoBl1L/6WLbFvBsoAUBItWwctO2xalKxF5szhGm8lccoc5MZr8kfE0uxMgsxz4er68iCID+rsCAQM=";
const PSIPHON_DEFAULT_DATA_DIRECTORY: &str = "data/psiphon";
const PSIPHON_DEFAULT_ESTABLISH_TIMEOUT_SECS: i64 = 180;

fn psiphon_default_client_platform() -> &'static str {
    if cfg!(target_os = "android") {
        "Android_hiddify"
    } else if cfg!(target_os = "ios") {
        "iOS_hiddify"
    } else if cfg!(target_os = "macos") {
        "macOS_hiddify"
    } else if cfg!(target_os = "windows") {
        "Windows_hiddify"
    } else {
        "Linux_hiddify"
    }
}

fn psiphon_instance_directory(tag: &str) -> String {
    let sanitized: String = tag
        .bytes()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.') {
                c as char
            } else {
                '_'
            }
        })
        .collect();
    if sanitized.is_empty() || sanitized == "." || sanitized == ".." {
        "default".to_string()
    } else {
        sanitized
    }
}

fn resolve_psiphon_config_bytes(raw_value: &str) -> Result<(Vec<u8>, bool), String> {
    let mut value = raw_value.trim();
    let mut used_fallback_hiddify = false;
    if value == PSIPHON_HIDDIFY_CONFIG_NAME {
        match option_env!("HIDDIFY_PSIPHON_CONFIG") {
            Some(embedded) if !embedded.trim().is_empty() => value = embedded.trim(),
            _ => {
                used_fallback_hiddify = true;
                value = "";
            }
        }
    }
    if value.is_empty() || value == "{}" {
        return Ok((b"{}".to_vec(), used_fallback_hiddify));
    }
    if sing_box_common::secret::is_sealed(value) {
        let plain = sing_box_common::secret::open(value, "")
            .map_err(|e| format!("open sealed psiphon config: {e}"))?;
        return Ok((plain, false));
    }
    if value.starts_with('{') {
        return Ok((value.as_bytes().to_vec(), false));
    }
    use base64::Engine as _;
    use base64::engine::general_purpose::{
        STANDARD as B64_STD, STANDARD_NO_PAD as B64_STD_RAW, URL_SAFE as B64_URL,
        URL_SAFE_NO_PAD as B64_URL_RAW,
    };
    let no_pad = value.trim_end_matches('=');
    if let Some(bytes) = [
        B64_STD.decode(value),
        B64_STD_RAW.decode(no_pad),
        B64_URL.decode(value),
        B64_URL_RAW.decode(no_pad),
    ]
    .into_iter()
    .flatten()
    .next()
    {
        return Ok((bytes, false));
    }
    Err("invalid psiphon config (expected JSON, base64, or \"hiddify\")".into())
}

pub struct PsiphonOutbound {
    tag: String,
    networks: Vec<String>,
    deps: Vec<String>,
    controller: Arc<PsiphonController>,
    ctx: ProtocolContext,
    tracker: StatusTracker,
    last_err: LastError,
    cancel: Mutex<CancelToken>,
    run_handle: AsyncMutex<Option<tokio::task::JoinHandle<()>>>,
}

impl PsiphonOutbound {
    pub fn from_options(
        tag: String,
        opts: &PsiphonOutboundOptions,
        ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        let log = ctx.logger.with_tag(format!("outbound/psiphon[{tag}]"));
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

        let (raw_cfg, used_fallback_hiddify) = resolve_psiphon_config_bytes(&opts.config)?;
        if used_fallback_hiddify {
            log.warn("this build has no embedded hiddify psiphon config, using the default psiphon config");
        }
        let mut pcfg = PsiphonConfig::load_json(&raw_cfg)
            .map_err(|e| format!("parse psiphon config: {e}"))?;

        let pick = |explicit: &str, from_cfg: &str, fallback: &str| -> String {
            if !explicit.trim().is_empty() {
                explicit.trim().to_string()
            } else if !from_cfg.trim().is_empty() {
                from_cfg.trim().to_string()
            } else {
                fallback.to_string()
            }
        };

        pcfg.propagation_channel_id = pick(
            &opts.propagation_channel_id,
            &pcfg.propagation_channel_id,
            PSIPHON_DEFAULT_PROPAGATION_CHANNEL_ID,
        );
        pcfg.sponsor_id = pick(
            &opts.sponsor_id,
            &pcfg.sponsor_id,
            PSIPHON_DEFAULT_SPONSOR_ID,
        );
        pcfg.network_id = pick(
            &opts.network_id,
            &pcfg.network_id,
            PSIPHON_DEFAULT_NETWORK_ID,
        );
        pcfg.client_platform = pick(
            &opts.client_platform,
            &pcfg.client_platform,
            psiphon_default_client_platform(),
        );
        pcfg.client_version = pick(&opts.client_version, &pcfg.client_version, "");
        pcfg.remote_server_list_url = pick(
            &opts.remote_server_list_url,
            &pcfg.remote_server_list_url,
            PSIPHON_DEFAULT_REMOTE_SERVER_LIST_URL,
        );
        pcfg.remote_server_list_download_filename = pick(
            &opts.remote_server_list_download_filename,
            &pcfg.remote_server_list_download_filename,
            PSIPHON_DEFAULT_REMOTE_SERVER_LIST_FILENAME,
        );
        pcfg.remote_server_list_signature_public_key = pick(
            &opts.remote_server_list_signature_public_key,
            &pcfg.remote_server_list_signature_public_key,
            PSIPHON_DEFAULT_SIGNATURE_PUBLIC_KEY,
        );
        pcfg.egress_region = pick(&opts.egress_region, &pcfg.egress_region, "");
        pcfg.upstream_proxy_url = pick(&opts.upstream_proxy_url, &pcfg.upstream_proxy_url, "");

        // `applyTunnelProtocols` (`protocol/psiphon/h_tunnel_protocols.go` 1:1 parity):
        // Behind a proxy detour, scanner is off -> TCP-only `CHAINED_PROTOCOLS` + `DisableTactics`.
        if pcfg.inproxy_tunnel_protocol_selection_probability.is_none() {
            pcfg.inproxy_tunnel_protocol_selection_probability = Some(0.0);
        }
        if pcfg.inproxy_tunnel_protocol_prefer_probability.is_none() {
            pcfg.inproxy_tunnel_protocol_prefer_probability = Some(0.0);
        }
        let behind_detour = !opts.dialer.detour.is_empty()
            && !opts.dialer.detour.eq_ignore_ascii_case("direct")
            && !opts.dialer.detour.starts_with("direct");
        let scanner_enabled = if behind_detour {
            opts.scanner
                .as_ref()
                .and_then(|s| s.enabled)
                .unwrap_or(false)
        } else {
            opts.scanner
                .as_ref()
                .and_then(|s| s.enabled)
                .unwrap_or(true)
        };
        if !scanner_enabled {
            if pcfg.limit_tunnel_protocols.is_empty() {
                pcfg.limit_tunnel_protocols =
                    CHAINED_PROTOCOLS.iter().map(|s| (*s).to_string()).collect();
                pcfg.disable_tactics = true;
            }
        } else {
            if pcfg.limit_tunnel_protocols.is_empty() {
                pcfg.limit_tunnel_protocols = FIRST_HOP_PROTOCOLS
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect();
            }
            pcfg.fronted_meek_cdn_scan_use_built_in_spec = true;
            if let Some(sc) = opts.scanner.as_ref().filter(|s| !s.sets.is_empty()) {
                pcfg.fronted_meek_cdn_scan_built_in_sets = sc.sets.to_vec();
            }
            pcfg.emit_diagnostic_notices = true;
        }

        pcfg.allow_default_dns_resolver_with_bind_to_device = opts
            .allow_default_dns_resolver_with_bind_to_device
            .unwrap_or(true);
        let timeout_secs = opts
            .establish_tunnel_timeout
            .as_duration()
            .map(|d| (d.as_secs() as i64).max(1))
            .filter(|&s| s > 0)
            .unwrap_or(PSIPHON_DEFAULT_ESTABLISH_TIMEOUT_SECS);
        pcfg.establish_tunnel_timeout_seconds = Some(timeout_secs);

        let base_data_dir = if opts.data_directory.trim().is_empty() {
            PSIPHON_DEFAULT_DATA_DIRECTORY
        } else {
            opts.data_directory.trim()
        };
        let base_path = PathBuf::from(base_data_dir);
        pcfg.data_root_directory = base_path
            .join(psiphon_instance_directory(&tag))
            .to_string_lossy()
            .into_owned();
        pcfg.migrate_data_store_directory = base_data_dir.to_string();
        pcfg.migrate_obfuscated_server_list_download_directory = base_data_dir.to_string();
        pcfg.migrate_remote_server_list_download_filename = base_path
            .join("server_list_compressed")
            .to_string_lossy()
            .into_owned();
        pcfg.disable_local_http_proxy = true;
        pcfg.disable_local_socks_proxy = true;

        pcfg.commit(true)
            .map_err(|e| format!("psiphon config.Commit: {e}"))?;
        open_data_store(&pcfg).map_err(|e| format!("psiphon open_data_store: {e}"))?;

        let controller = PsiphonController::with_dialer(pcfg, dialer)
            .map_err(|e| format!("psiphon controller: {e}"))?;

        // Go `protocol/psiphon/outbound.go:113` (`38d2fca9e` parity): TCP + UDP over `udpgw`.
        let networks = default_networks(&opts.network);

        Ok(Arc::new(Self {
            tag,
            networks,
            deps,
            controller,
            ctx: ctx.clone(),
            tracker: StatusTracker::new(),
            last_err: LastError::new(),
            cancel: Mutex::new(CancelToken::new()),
            run_handle: AsyncMutex::new(None),
        }))
    }
}

const PSIPHON_UDPGW_SERVER_ADDR: &str = "127.0.0.1:7300";
const PSIPHON_UDPGW_FLAG_KEEPALIVE: u8 = 1 << 0;
const PSIPHON_UDPGW_FLAG_REBIND: u8 = 1 << 1;
const PSIPHON_UDPGW_FLAG_IPV6: u8 = 1 << 3;
const PSIPHON_UDPGW_MAX_PAYLOAD: usize = 32768;
const PSIPHON_UDPGW_FLOW_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

fn psiphon_quic_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "QUIC (UDP port 443) is not carried by psiphon: the browser falls back to TCP",
    )
}

fn unmap_ip(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip {
        std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => std::net::IpAddr::V4(v4),
            None => std::net::IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// Encodes one `badvpn-udpgw` frame (`psiphon/udpgw.go:writePacket` parity).
pub fn encode_udpgw_frame(
    conn_id: u16,
    remote: SocketAddr,
    rebind: bool,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    if payload.len() > PSIPHON_UDPGW_MAX_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "udpgw payload exceeds maximum size",
        ));
    }
    let ip = unmap_ip(remote.ip());
    let mut flags = 0u8;
    if rebind {
        flags |= PSIPHON_UDPGW_FLAG_REBIND;
    }
    let addr_len = match ip {
        std::net::IpAddr::V4(_) => 4usize,
        std::net::IpAddr::V6(_) => {
            flags |= PSIPHON_UDPGW_FLAG_IPV6;
            16usize
        }
    };
    let preamble_size = 7 + addr_len;
    let body_size = (preamble_size - 2 + payload.len()) as u16;
    let mut out = Vec::with_capacity(preamble_size + payload.len());
    out.extend_from_slice(&body_size.to_le_bytes());
    out.push(flags);
    out.extend_from_slice(&conn_id.to_le_bytes());
    match ip {
        std::net::IpAddr::V4(v4) => out.extend_from_slice(&v4.octets()),
        std::net::IpAddr::V6(v6) => out.extend_from_slice(&v6.octets()),
    }
    out.extend_from_slice(&remote.port().to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Reads and decodes one `badvpn-udpgw` frame (`psiphon/udpgw.go:readUDPGWMessage` parity),
/// returning `Ok(None)` for keepalive frames or `Ok(Some((conn_id, remote, payload)))`.
pub async fn read_udpgw_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> io::Result<Option<(u16, SocketAddr, Vec<u8>)>> {
    let mut len_le = [0u8; 2];
    reader.read_exact(&mut len_le).await?;
    let size = usize::from(u16::from_le_bytes(len_le));
    if !(3..=21 + PSIPHON_UDPGW_MAX_PAYLOAD).contains(&size) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid udpgw message size",
        ));
    }
    let mut body = vec![0u8; size];
    reader.read_exact(&mut body).await?;
    let flags = body[0];
    let conn_id = u16::from_le_bytes([body[1], body[2]]);
    if (flags & PSIPHON_UDPGW_FLAG_KEEPALIVE) != 0 {
        return Ok(None);
    }
    if (flags & PSIPHON_UDPGW_FLAG_IPV6) != 0 {
        if size < 21 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid udpgw IPv6 message size",
            ));
        }
        let mut oct = [0u8; 16];
        oct.copy_from_slice(&body[3..19]);
        let port = u16::from_be_bytes([body[19], body[20]]);
        let ip = unmap_ip(std::net::IpAddr::V6(std::net::Ipv6Addr::from(oct)));
        Ok(Some((conn_id, SocketAddr::new(ip, port), body[21..].to_vec())))
    } else {
        if size < 9 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid udpgw IPv4 message size",
            ));
        }
        let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(
            body[3], body[4], body[5], body[6],
        ));
        let port = u16::from_be_bytes([body[7], body[8]]);
        Ok(Some((conn_id, SocketAddr::new(ip, port), body[9..].to_vec())))
    }
}

type UdpgwDialFn = Arc<
    dyn Fn(
            CancelToken,
        )
            -> Pin<Box<dyn std::future::Future<Output = io::Result<BoxStream>> + Send + 'static>>
        + Send
        + Sync,
>;

struct UdpgwFlowEntry {
    conn_id: u16,
    last_active: std::time::Instant,
}

struct UdpgwActiveChannel {
    writer: AsyncMutex<tokio::io::WriteHalf<BoxStream>>,
    flows_by_addr: Mutex<HashMap<SocketAddr, UdpgwFlowEntry>>,
    addrs_by_id: Arc<RwLock<HashMap<u16, SocketAddr>>>,
    next_conn_id: Mutex<u16>,
}

/// Unconnected UDP `AsyncPacketConn` multiplexed over Psiphon's `127.0.0.1:7300` `udpgw` channel
/// (`protocol/psiphon/h_udp.go:udpgwPacketConn` `38d2fca9e` parity).
pub struct PsiphonUdpgwPacketConn {
    dial_channel: UdpgwDialFn,
    channel: AsyncMutex<Option<Arc<UdpgwActiveChannel>>>,
    incoming_rx: AsyncMutex<tokio::sync::mpsc::Receiver<(Vec<u8>, SocketAddr)>>,
    incoming_tx: tokio::sync::mpsc::Sender<(Vec<u8>, SocketAddr)>,
    fail_err: Arc<Mutex<Option<String>>>,
    closed_by_caller: Arc<std::sync::atomic::AtomicBool>,
    cancel: CancelToken,
}

impl PsiphonUdpgwPacketConn {
    pub fn new(dial_channel: UdpgwDialFn) -> Arc<Self> {
        let (incoming_tx, incoming_rx) = tokio::sync::mpsc::channel(64);
        Arc::new(Self {
            dial_channel,
            channel: AsyncMutex::new(None),
            incoming_rx: AsyncMutex::new(incoming_rx),
            incoming_tx,
            fail_err: Arc::new(Mutex::new(None)),
            closed_by_caller: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            cancel: CancelToken::new(),
        })
    }

    fn close_error(&self) -> io::Error {
        if let Some(msg) = self.fail_err.lock().clone() {
            io::Error::new(io::ErrorKind::BrokenPipe, msg)
        } else {
            io::Error::new(io::ErrorKind::NotConnected, "udpgw packet connection closed")
        }
    }

    async fn get_or_open_channel(&self) -> io::Result<Arc<UdpgwActiveChannel>> {
        if self.cancel.is_cancelled() {
            return Err(self.close_error());
        }
        let mut guard = self.channel.lock().await;
        if let Some(ref ch) = *guard {
            return Ok(Arc::clone(ch));
        }
        let stream = (self.dial_channel)(self.cancel.child()).await?;
        let (mut rd, wr) = tokio::io::split(stream);
        let addrs_by_id: Arc<RwLock<HashMap<u16, SocketAddr>>> = Arc::new(RwLock::new(HashMap::new()));
        let ch = Arc::new(UdpgwActiveChannel {
            writer: AsyncMutex::new(wr),
            flows_by_addr: Mutex::new(HashMap::new()),
            addrs_by_id: Arc::clone(&addrs_by_id),
            next_conn_id: Mutex::new(1),
        });
        *guard = Some(Arc::clone(&ch));

        let tx = self.incoming_tx.clone();
        let fail_err = Arc::clone(&self.fail_err);
        let closed_by_caller = Arc::clone(&self.closed_by_caller);
        let tok = self.cancel.clone();
        tokio::spawn(async move {
            loop {
                let frame = tokio::select! {
                    _ = tok.cancelled() => break,
                    res = read_udpgw_frame(&mut rd) => res,
                };
                match frame {
                    Ok(None) => continue,
                    Ok(Some((conn_id, remote_from_frame, payload))) => {
                        let source = addrs_by_id
                            .read()
                            .get(&conn_id)
                            .copied()
                            .unwrap_or(remote_from_frame);
                        if tx.send((payload, source)).await.is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        if !closed_by_caller.load(Ordering::Acquire) {
                            let mut slot = fail_err.lock();
                            if slot.is_none() {
                                *slot = Some(format!("udpgw channel closed: {e}"));
                            }
                            tok.cancel();
                        }
                        break;
                    }
                }
            }
        });
        Ok(ch)
    }
}

#[async_trait]
impl AsyncPacketConn for PsiphonUdpgwPacketConn {
    async fn read_packet(&self, buf: &mut PacketBuf) -> io::Result<Socksaddr> {
        let mut rx = self.incoming_rx.lock().await;
        if let Ok((payload, source)) = rx.try_recv() {
            let n = payload.len().min(buf.free_len());
            buf.extend(n).copy_from_slice(&payload[..n]);
            return Ok(Socksaddr::from_socket_addr(source));
        }
        tokio::select! {
            biased;
            pkt = rx.recv() => match pkt {
                Some((payload, source)) => {
                    let n = payload.len().min(buf.free_len());
                    buf.extend(n).copy_from_slice(&payload[..n]);
                    Ok(Socksaddr::from_socket_addr(source))
                }
                None => Err(self.close_error()),
            },
            _ = self.cancel.cancelled() => {
                if let Ok((payload, source)) = rx.try_recv() {
                    let n = payload.len().min(buf.free_len());
                    buf.extend(n).copy_from_slice(&payload[..n]);
                    return Ok(Socksaddr::from_socket_addr(source));
                }
                Err(self.close_error())
            }
        }
    }

    async fn write_packet(&self, packet: PacketBuf, destination: &Socksaddr) -> io::Result<()> {
        let Some(raw_ip) = destination.ip() else {
            // `h_udp.go:160`: drop non-IP datagram silently (`udpgw` carries IP addresses only)
            return Ok(());
        };
        if destination.port == 443 {
            // `h_udp.go:165`: drop QUIC datagram silently on an already-open packet conn
            return Ok(());
        }
        let target = SocketAddr::new(unmap_ip(raw_ip), destination.port);
        let ch = self.get_or_open_channel().await?;
        let now = std::time::Instant::now();
        let (conn_id, rebind) = {
            let mut flows = ch.flows_by_addr.lock();
            let mut reverse = ch.addrs_by_id.write();
            // Reap idle flows (`flowIdleTimeout = 2m`)
            flows.retain(|_, entry| {
                if now.saturating_duration_since(entry.last_active) >= PSIPHON_UDPGW_FLOW_IDLE_TIMEOUT {
                    reverse.remove(&entry.conn_id);
                    false
                } else {
                    true
                }
            });
            if let Some(existing) = flows.get_mut(&target) {
                existing.last_active = now;
                (existing.conn_id, false)
            } else {
                let mut next_id = ch.next_conn_id.lock();
                let mut candidate = *next_id;
                for _ in 0..=u16::MAX {
                    if !reverse.contains_key(&candidate) {
                        break;
                    }
                    candidate = candidate.wrapping_add(1);
                }
                *next_id = candidate.wrapping_add(1);
                flows.insert(
                    target,
                    UdpgwFlowEntry {
                        conn_id: candidate,
                        last_active: now,
                    },
                );
                reverse.insert(candidate, target);
                (candidate, true)
            }
        };

        let frame = encode_udpgw_frame(conn_id, target, rebind, packet.bytes())?;
        let mut wr = ch.writer.lock().await;
        if let Err(e) = wr.write_all(&frame).await {
            let mut slot = self.fail_err.lock();
            if slot.is_none() {
                *slot = Some(format!("udpgw flow to {target}: {e}"));
            }
            drop(slot);
            self.cancel.cancel();
            return Err(e);
        }
        let _ = wr.flush().await;
        Ok(())
    }

    fn local_addr(&self) -> io::Result<Socksaddr> {
        Ok(Socksaddr::from_ipv4(std::net::Ipv4Addr::UNSPECIFIED, 0))
    }

    async fn close(&self) -> io::Result<()> {
        self.closed_by_caller.store(true, Ordering::Release);
        self.cancel.cancel();
        if let Some(ch) = self.channel.lock().await.take() {
            let mut wr = ch.writer.lock().await;
            let _ = wr.shutdown().await;
        }
        Ok(())
    }
}

/// Maps domain `destination` <-> resolved `SocketAddr` for `PsiphonOutbound::listen_packet`
/// (`bufio.NewNATPacketConn` in `protocol/psiphon/outbound.go:242` parity).
struct PsiphonDomainNatPacketConn {
    inner: ArcPacketConn,
    resolved: Socksaddr,
    original: Socksaddr,
}

#[async_trait]
impl AsyncPacketConn for PsiphonDomainNatPacketConn {
    async fn read_packet(&self, buf: &mut PacketBuf) -> io::Result<Socksaddr> {
        let src = self.inner.read_packet(buf).await?;
        if src == self.resolved {
            Ok(self.original.clone())
        } else {
            Ok(src)
        }
    }

    async fn write_packet(&self, packet: PacketBuf, destination: &Socksaddr) -> io::Result<()> {
        if destination == &self.original {
            self.inner.write_packet(packet, &self.resolved).await
        } else {
            self.inner.write_packet(packet, destination).await
        }
    }

    fn local_addr(&self) -> io::Result<Socksaddr> {
        self.inner.local_addr()
    }

    async fn close(&self) -> io::Result<()> {
        self.inner.close().await
    }
}

impl PsiphonOutbound {
    async fn resolve_udp_destination(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<std::net::IpAddr> {
        if let Some(ip) = destination.ip() {
            return Ok(unmap_ip(ip));
        }
        let SocksHost::Fqdn(ref fqdn) = destination.host else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty UDP destination",
            ));
        };
        let ips = self
            .ctx
            .dns_router
            .lookup(cancel, fqdn, InboundContext::default(), None)
            .await?;
        let first = ips.into_iter().next().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("no address for {fqdn}"),
            )
        })?;
        Ok(unmap_ip(first))
    }
}

#[async_trait]
impl Dialer for PsiphonOutbound {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        match self
            .controller
            .dial_with_cancel(cancel, &destination.to_string(), true)
            .await
        {
            Ok(stream) => {
                self.last_err.set(None);
                Ok(stream)
            }
            Err(e) => {
                let msg = e.to_string();
                self.last_err.set(Some(msg.clone()));
                Err(io::Error::other(msg))
            }
        }
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        if destination.port == 443 {
            return Err(psiphon_quic_error());
        }
        let resolved_ip = self.resolve_udp_destination(cancel, destination).await?;
        let ctrl = Arc::clone(&self.controller);
        let dial_fn: UdpgwDialFn = Arc::new(move |tok: CancelToken| {
            let ctrl = Arc::clone(&ctrl);
            Box::pin(async move {
                ctrl.dial_with_cancel(&tok, PSIPHON_UDPGW_SERVER_ADDR, true)
                    .await
                    .map_err(|e| io::Error::other(e.to_string()))
            })
        });
        let raw_conn: ArcPacketConn = PsiphonUdpgwPacketConn::new(dial_fn);
        let resolved_sa = Socksaddr::from_ip(resolved_ip, destination.port);
        if destination != &resolved_sa {
            Ok(Arc::new(PsiphonDomainNatPacketConn {
                inner: raw_conn,
                resolved: resolved_sa,
                original: destination.clone(),
            }))
        } else {
            Ok(raw_conn)
        }
    }
}

#[async_trait]
impl Lifecycle for PsiphonOutbound {
    async fn start_stage(&self, stage: StartStage, _cancel: &CancelToken) -> io::Result<()> {
        if stage == StartStage::Start {
            let tok = CancelToken::new();
            *self.cancel.lock() = tok.clone();
            let ctrl = Arc::clone(&self.controller);
            let log = self
                .ctx
                .logger
                .with_tag(format!("outbound/psiphon[{}]", self.tag));
            let handle = tokio::spawn(async move {
                let mut backoff = std::time::Duration::from_secs(5);
                loop {
                    if tok.is_cancelled() {
                        break;
                    }
                    ctrl.run(tok.clone()).await;
                    if tok.is_cancelled() {
                        break;
                    }
                    log.warn(format!(
                        "psiphon controller stopped before shutdown, retrying in {}s",
                        backoff.as_secs()
                    ));
                    tokio::select! {
                        _ = tok.cancelled() => break,
                        _ = tokio::time::sleep(backoff) => {}
                    }
                    backoff = (backoff * 2).min(std::time::Duration::from_secs(300));
                }
            });
            *self.run_handle.lock().await = Some(handle);
        }
        Ok(())
    }

    async fn close(&self) -> io::Result<()> {
        self.cancel.lock().cancel();
        if let Some(handle) = self.run_handle.lock().await.take() {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(2), handle).await;
        }
        Ok(())
    }
}

#[async_trait]
impl Outbound for PsiphonOutbound {
    fn outbound_type(&self) -> &str {
        TYPE_PSIPHON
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
        let base = self.tracker.status(self.controller.has_active_tunnel());
        if base == ProxyStatus::Connecting && self.controller.is_establishing() {
            ProxyStatus::Searching
        } else {
            base
        }
    }
    fn status_error(&self) -> Option<String> {
        if self.controller.has_active_tunnel() {
            None
        } else {
            self.last_err.get()
        }
    }
    fn close_idle_connections(&self) {
        self.controller.network_changed();
    }
}

// ============================================================================
// 5. DNS Tunnel & Relay Outbounds (`Dnstt`, `MasterDNS`, `Soar`, `GooseRelay`)
// ============================================================================

pub struct DnsttOutbound {
    tag: String,
    networks: Vec<String>,
    deps: Vec<String>,
    cfg: VayClientConfig,
    tunnel: AsyncMutex<Option<Arc<VayTunnel>>>,
    tracker: StatusTracker,
    last_err: LastError,
}

impl DnsttOutbound {
    pub fn from_options(
        tag: String,
        opts: &DnsttOptions,
        ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        // Trim whitespace/newlines pasted from a panel or file (`d50a680b4` parity)
        // and fail invalid public keys at creation instead of on every connection.
        let domain = opts.domain.trim().to_string();
        let pubkey_hex = opts.public_key.trim().to_string();
        if domain.is_empty() {
            return Err("dnstt: missing tunnel domain".into());
        }
        if pubkey_hex.is_empty() {
            return Err("dnstt: missing public key".into());
        }
        let decoded_pk = hex::decode(&pubkey_hex)
            .map_err(|e| format!("invalid tunnel server: decode public key: {e}"))?;
        if decoded_pk.len() != 32 {
            return Err(format!(
                "invalid tunnel server: public key must be 32 bytes (64 hex chars), got {} bytes",
                decoded_pk.len()
            ));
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
        let mut resolvers = Vec::new();
        for r in &opts.resolvers {
            resolvers.push(ResolverEndpoint::parse(r).map_err(|e| e.to_string())?);
        }
        if resolvers.is_empty() {
            resolvers.push(
                ResolverEndpoint::parse("8.8.8.8:53").map_err(|e| e.to_string())?,
            );
        }
        let mut cfg = VayClientConfig {
            domain,
            pubkey_hex,
            resolvers,
            dialer: Some(dialer),
            record_type: if opts.record_type.is_empty() {
                "txt".into()
            } else {
                opts.record_type.clone()
            },
            dnstt_compat: opts.dnstt_compat,
            ..Default::default()
        };
        if let Some(cid) = opts.client_id_size {
            cfg.client_id_size = cid.max(1) as usize;
        }
        if let Some(rps) = opts.rps {
            cfg.max_qps = rps;
        }
        if let Some(qlen) = opts.max_qname_len {
            cfg.max_qname_len = qlen.max(32) as usize;
        }
        if let Some(labels) = opts.max_num_labels {
            cfg.max_num_labels = labels.max(1) as usize;
        }
        if let Some(ref d) = opts.idle_timeout {
            if let Some(dur) = d.as_duration() {
                cfg.idle_timeout = dur;
            }
        }
        if let Some(ref d) = opts.keepalive {
            if let Some(dur) = d.as_duration() {
                cfg.keep_alive = dur;
            }
        }
        if let Some(ref d) = opts.session_check_interval {
            if let Some(dur) = d.as_duration() {
                cfg.session_check_interval = dur;
            }
        }

        Ok(Arc::new(Self {
            tag,
            networks: vec!["tcp".into(), "udp".into()],
            deps,
            cfg,
            tunnel: AsyncMutex::new(None),
            tracker: StatusTracker::new(),
            last_err: LastError::new(),
        }))
    }

    async fn ensure_tunnel(&self) -> io::Result<Arc<VayTunnel>> {
        let mut g = self.tunnel.lock().await;
        if let Some(ref t) = *g {
            if !t.is_closed() {
                return Ok(Arc::clone(t));
            }
        }
        match VayTunnel::connect(self.cfg.clone()).await {
            Ok(tun) => {
                self.last_err.set(None);
                let arc = Arc::new(tun);
                *g = Some(Arc::clone(&arc));
                Ok(arc)
            }
            Err(e) => {
                self.last_err.set(Some(e.to_string()));
                Err(io::Error::other(e.to_string()))
            }
        }
    }
}

#[async_trait]
impl Dialer for DnsttOutbound {
    async fn dial_stream(
        &self,
        _cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        let tun = self.ensure_tunnel().await?;
        let mut s = match tun.open_stream().await {
            Ok(s) => s,
            Err(e) => {
                // Drop and close the dead shared tunnel so the next stream rebuilds it
                // instead of failing until restart (`c9bd2bcd7` parity).
                let mut g = self.tunnel.lock().await;
                if let Some(old) = g.take() {
                    old.close();
                }
                self.last_err.set(Some(e.to_string()));
                return Err(e);
            }
        };
        // VayDNS/dnstt streams speak standard SOCKS5 CONNECT on each smux stream
        client_handshake_v5(&mut s, CMD_CONNECT, destination, "", "").await?;
        let _ = SocksVersion::V5;
        Ok(s)
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        let s = self
            .dial_stream(cancel, &request_destination(UOT_VERSION))
            .await?;
        Ok(Arc::new(UotConn::new_lazy(
            s,
            UotRequest {
                is_connect: false,
                destination: destination.clone(),
            },
        )?))
    }
}

#[async_trait]
impl Lifecycle for DnsttOutbound {
    async fn close(&self) -> io::Result<()> {
        if let Some(t) = self.tunnel.lock().await.take() {
            t.close();
        }
        Ok(())
    }
}

#[async_trait]
impl Outbound for DnsttOutbound {
    fn outbound_type(&self) -> &str {
        TYPE_DNSTT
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
        let ready = self
            .tunnel
            .try_lock()
            .map(|g| g.as_ref().is_some_and(|t| !t.is_closed()))
            .unwrap_or(true);
        self.tracker.status(ready)
    }
    fn status_error(&self) -> Option<String> {
        self.last_err.get()
    }
    fn fixed_target(&self) -> bool {
        true
    }
}

pub struct MasterDnsOutbound {
    tag: String,
    networks: Vec<String>,
    deps: Vec<String>,
    fixed_target: bool,
    client: Arc<MasterDnsClient>,
    tracker: StatusTracker,
    cancel: Mutex<CancelToken>,
}

impl MasterDnsOutbound {
    pub fn from_options(
        tag: String,
        opts: &MasterDNSOptions,
        ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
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
        let enc_method = if opts.encryption.is_empty() {
            1
        } else {
            parse_encryption_method(&opts.encryption)?
        };
        let uot_enabled = opts.udp_over_tcp.as_ref().is_none_or(|u| u.enabled);
        let uot_version = opts.udp_over_tcp.as_ref().map(|u| u.version).unwrap_or(0);
        let resolvers = if opts.resolvers.is_empty() {
            vec!["8.8.8.8:53".to_string()]
        } else {
            opts.resolvers.to_vec()
        };
        let opts_clone = opts.clone();
        let client = MasterDnsClient::new(MasterDnsClientOpts {
            domains: opts.domains.to_vec(),
            resolvers,
            encryption_method: enc_method,
            encryption_key: opts.key.clone(),
            mode: opts.mode.clone(),
            log_level: opts.log_level.clone(),
            log: None,
            dialer: Some(dialer),
            socket_observer: None,
            uot_enabled,
            uot_version,
            tune: Some(Box::new(move |cfg| {
                if opts_clone.packet_duplication > 0 {
                    cfg.packet_duplication_count = opts_clone.packet_duplication as usize;
                }
                if opts_clone.setup_packet_duplication > 0 {
                    cfg.setup_packet_duplication_count =
                        opts_clone.setup_packet_duplication as usize;
                }
                cfg.base_encode_data = opts_clone.base_encode;
                if opts_clone.min_upload_mtu > 0 {
                    cfg.min_upload_mtu = opts_clone.min_upload_mtu as usize;
                }
                if opts_clone.max_upload_mtu > 0 {
                    cfg.max_upload_mtu = opts_clone.max_upload_mtu as usize;
                }
                if opts_clone.min_download_mtu > 0 {
                    cfg.min_download_mtu = opts_clone.min_download_mtu as usize;
                }
                if opts_clone.max_download_mtu > 0 {
                    cfg.max_download_mtu = opts_clone.max_download_mtu as usize;
                }
                if opts_clone.arq_window > 0 {
                    cfg.arq_window_size = opts_clone.arq_window as usize;
                }
            })),
        })
        .map_err(|e| e.to_string())?;

        Ok(Arc::new(Self {
            tag,
            networks: vec!["tcp".into(), "udp".into()],
            deps,
            fixed_target: opts.mode.trim().eq_ignore_ascii_case("tcp"),
            client,
            tracker: StatusTracker::new(),
            cancel: Mutex::new(CancelToken::new()),
        }))
    }
}

#[async_trait]
impl Dialer for MasterDnsOutbound {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        self.client.dial_stream(cancel, destination).await
    }
    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        self.client.listen_packet(cancel, destination).await
    }
}

#[async_trait]
impl Lifecycle for MasterDnsOutbound {
    async fn start_stage(&self, stage: StartStage, _cancel: &CancelToken) -> io::Result<()> {
        if stage == StartStage::Start {
            let tok = CancelToken::new();
            *self.cancel.lock() = tok.clone();
            let cli = Arc::clone(&self.client);
            tokio::spawn(async move {
                let _ = cli.run(tok).await;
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
impl Outbound for MasterDnsOutbound {
    fn outbound_type(&self) -> &str {
        TYPE_MASTER_DNS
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
    fn fixed_target(&self) -> bool {
        self.fixed_target
    }
}

pub struct SoarOutbound {
    tag: String,
    networks: Vec<String>,
    deps: Vec<String>,
    cfg: SoarConfig,
    client: RwLock<Option<Arc<SoarClient>>>,
    init_lock: AsyncMutex<()>,
    tracker: StatusTracker,
}

impl SoarOutbound {
    pub fn from_options(
        tag: String,
        opts: &SoarOptions,
        ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        if opts.domain.is_empty() {
            return Err("soar: missing domain".into());
        }
        let server_key = parse_soar_pubkey(&opts.public_key)?;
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
        let mut cfg = SoarConfig {
            zone: opts.domain.clone(),
            server_key,
            resolvers: if opts.resolvers.is_empty() {
                vec!["8.8.8.8:53".into()]
            } else {
                opts.resolvers.to_vec()
            },
            dialer: Some(dialer),
            ..Default::default()
        };
        if !opts.tcp.is_empty() {
            cfg.tcp = opts.tcp.clone();
        }
        if opts.safe_qname > 0 {
            cfg.safe_qname = opts.safe_qname as usize;
        }
        if opts.max_qname > 0 {
            cfg.max_qname = opts.max_qname as usize;
        }
        if opts.max_answer > 0 {
            cfg.max_answer = opts.max_answer as usize;
        }
        if let Some(d) = opts.hold.as_duration() {
            cfg.hold = d;
        }
        if opts.max_inflight > 0 {
            cfg.max_inflight = opts.max_inflight as usize;
        }
        if opts.max_path_window > 0 {
            cfg.max_path_window = opts.max_path_window as usize;
        }
        if opts.max_streams > 0 {
            cfg.max_streams = opts.max_streams as usize;
        }
        if opts.stream_window > 0 {
            cfg.stream_window = opts.stream_window as u64;
        }
        if opts.send_buffer > 0 {
            cfg.send_buffer = opts.send_buffer as usize;
        }
        if let Some(d) = opts.session_idle.as_duration() {
            cfg.session_idle = d;
        }

        Ok(Arc::new(Self {
            tag,
            networks: vec!["tcp".into(), "udp".into()],
            deps,
            cfg,
            client: RwLock::new(None),
            init_lock: AsyncMutex::new(()),
            tracker: StatusTracker::new(),
        }))
    }

    async fn ensure_client(&self) -> io::Result<Arc<SoarClient>> {
        if let Some(c) = self.client.read().clone() {
            return Ok(c);
        }
        let _g = self.init_lock.lock().await;
        if let Some(c) = self.client.read().clone() {
            return Ok(c);
        }
        let created = SoarClient::new(self.cfg.clone()).await?;
        *self.client.write() = Some(Arc::clone(&created));
        Ok(created)
    }
}

#[async_trait]
impl Dialer for SoarOutbound {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        let cli = self.ensure_client().await?;
        let s = cli.dial_soar_stream(cancel, &destination.to_string()).await?;
        Ok(Box::new(s))
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        let s = self
            .dial_stream(cancel, &request_destination(UOT_VERSION))
            .await?;
        Ok(Arc::new(UotConn::new_lazy(
            s,
            UotRequest {
                is_connect: false,
                destination: destination.clone(),
            },
        )?))
    }
}

#[async_trait]
impl Lifecycle for SoarOutbound {
    async fn start_stage(&self, stage: StartStage, _cancel: &CancelToken) -> io::Result<()> {
        if stage == StartStage::Start {
            let _ = self.ensure_client().await?;
        }
        Ok(())
    }

    async fn close(&self) -> io::Result<()> {
        let taken = self.client.write().take();
        if let Some(c) = taken {
            let _ = c.close().await;
        }
        Ok(())
    }
}

#[async_trait]
impl Outbound for SoarOutbound {
    fn outbound_type(&self) -> &str {
        TYPE_SOAR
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
        let ready = self
            .client
            .read()
            .as_ref()
            .is_some_and(|c| c.established());
        self.tracker.status(ready)
    }
}

pub struct GooseRelayOutbound {
    tag: String,
    networks: Vec<String>,
    deps: Vec<String>,
    client: GooseClient,
    uot: Option<sing_box_option::badoption::UDPOverTCPOptions>,
    cancel: Mutex<CancelToken>,
}

impl GooseRelayOutbound {
    pub fn from_options(
        tag: String,
        opts: &GooseRelayOptions,
        ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        if opts.script_keys.is_empty() {
            return Err("goose-relay: missing script_keys".into());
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
        let script_urls: Vec<String> = opts
            .script_keys
            .iter()
            .map(|k| {
                if k.starts_with("http://") || k.starts_with("https://") {
                    k.clone()
                } else {
                    format!("https://script.google.com/macros/s/{k}/exec")
                }
            })
            .collect();
        let client = GooseClient::new(GooseClientConfig {
            script_urls,
            fronting: FrontingConfig {
                google_ip: opts.google_host.clone(),
                sni_hosts: opts.sni.clone(),
                insecure_tls: false,
            },
            aes_key_hex: opts.tunnel_key.clone(),
            debug_timing: opts.debug_timing,
            dialer: Some(dialer),
        })
        .map_err(|e| e.to_string())?;

        Ok(Arc::new(Self {
            tag,
            networks: vec!["tcp".into(), "udp".into()],
            deps,
            client,
            uot: opts.udp_over_tcp.clone(),
            cancel: Mutex::new(CancelToken::new()),
        }))
    }
}

#[async_trait]
impl Dialer for GooseRelayOutbound {
    async fn dial_stream(
        &self,
        _cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        Ok(Box::new(self.client.dial(&destination.to_string())))
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        let ver = self
            .uot
            .as_ref()
            .filter(|u| u.enabled)
            .map(|u| if u.version == 0 { UOT_VERSION } else { u.version })
            .unwrap_or(UOT_VERSION);
        let s = self.dial_stream(cancel, &request_destination(ver)).await?;
        Ok(Arc::new(UotConn::new_lazy(
            s,
            UotRequest {
                is_connect: false,
                destination: destination.clone(),
            },
        )?))
    }
}

#[async_trait]
impl Lifecycle for GooseRelayOutbound {
    async fn start_stage(&self, stage: StartStage, _cancel: &CancelToken) -> io::Result<()> {
        if stage == StartStage::Start {
            let tok = CancelToken::new();
            *self.cancel.lock() = tok.clone();
            let cli = self.client.clone();
            tokio::spawn(async move {
                let _ = cli.run(tok).await;
            });
        }
        Ok(())
    }

    async fn close(&self) -> io::Result<()> {
        let tok = CancelToken::new();
        self.client.shutdown(&tok).await;
        self.cancel.lock().cancel();
        Ok(())
    }
}

#[async_trait]
impl Outbound for GooseRelayOutbound {
    fn outbound_type(&self) -> &str {
        TYPE_GOOSE_RELAY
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
}

// ============================================================================
// 6. SudokuOutbound (`hiddify-sudoku`) & Shared `SudokuFramedStream`
// ============================================================================

pub const KIP_TYPE_CLIENT_HELLO: u8 = 0x01;
pub const KIP_TYPE_SERVER_HELLO: u8 = 0x02;
pub const KIP_TYPE_OPEN_TCP: u8 = 0x10;

pub struct SudokuFramedStream {
    pub inner: BoxStream,
    pub record: RecordSession,
    pub enc_obfs: SudokuStreamCodec,
    pub dec_obfs: SudokuStreamCodec,
    pub tx_wire: BytesMut,
    pub rx_obfs_wire: BytesMut,
    pub rx_record_buf: BytesMut,
    pub rx_plain: BytesMut,
}

impl SudokuFramedStream {
    pub fn new(
        inner: BoxStream,
        record: RecordSession,
        enc_obfs: SudokuStreamCodec,
        dec_obfs: SudokuStreamCodec,
    ) -> Self {
        Self {
            inner,
            record,
            enc_obfs,
            dec_obfs,
            tx_wire: BytesMut::with_capacity(8192),
            rx_obfs_wire: BytesMut::with_capacity(8192),
            rx_record_buf: BytesMut::with_capacity(8192),
            rx_plain: BytesMut::with_capacity(8192),
        }
    }
}

impl AsyncRead for SudokuFramedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.rx_plain.is_empty() {
                let n = self.rx_plain.len().min(buf.remaining());
                buf.put_slice(&self.rx_plain[..n]);
                self.rx_plain.advance(n);
                return Poll::Ready(Ok(()));
            }

            if self.record.is_none() {
                if !self.rx_record_buf.is_empty() {
                    let tail = self.rx_record_buf.split();
                    self.rx_plain.extend_from_slice(&tail);
                    continue;
                }
            } else if self.rx_record_buf.len() >= 2 {
                let body_len =
                    u16::from_be_bytes([self.rx_record_buf[0], self.rx_record_buf[1]]) as usize;
                if self.rx_record_buf.len() >= 2 + body_len {
                    self.rx_record_buf.advance(2);
                    let body = self.rx_record_buf.split_to(body_len);
                    let pt = self
                        .record
                        .open_record(&body)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    self.rx_plain.extend_from_slice(&pt);
                    continue;
                }
            }

            let mut tmp = [0u8; 4096];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut *self.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    let decoded = self
                        .dec_obfs
                        .decode(filled)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    self.rx_record_buf.extend_from_slice(&decoded);
                }
            }
        }
    }
}

impl AsyncWrite for SudokuFramedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        while !self.tx_wire.is_empty() {
            let chunk: BytesMut = self.tx_wire.clone();
            match Pin::new(&mut *self.inner).poll_write(cx, &chunk) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "sudoku write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => self.tx_wire.advance(n),
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(16384);
        let sealed = self
            .record
            .seal_records(&buf[..take], 64 * 1024 * 1024)
            .map_err(io::Error::other)?;
        let obfs = self.enc_obfs.encode(&sealed);
        self.tx_wire.extend_from_slice(&obfs);

        while !self.tx_wire.is_empty() {
            let chunk: BytesMut = self.tx_wire.clone();
            match Pin::new(&mut *self.inner).poll_write(cx, &chunk) {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "sudoku write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => self.tx_wire.advance(n),
            }
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.tx_wire.is_empty() {
            let chunk: BytesMut = self.tx_wire.clone();
            match Pin::new(&mut *self.inner).poll_write(cx, &chunk) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(n)) => self.tx_wire.advance(n),
            }
        }
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self.as_mut().poll_flush(cx)?;
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

impl AsyncStream for SudokuFramedStream {}

pub struct SudokuOutbound {
    tag: String,
    networks: Vec<String>,
    deps: Vec<String>,
    dialer: Arc<dyn Dialer>,
    server: Socksaddr,
    opts: SudokuOutboundOptions,
}

impl SudokuOutbound {
    pub fn from_options(
        tag: String,
        opts: &SudokuOutboundOptions,
        ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        if opts.server.server.is_empty() {
            return Err("sudoku: missing server address".into());
        }
        let port = if opts.server.server_port == 0 {
            443
        } else {
            opts.server.server_port
        };
        let server = Socksaddr::parse(&format!("{}:{port}", opts.server.server));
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
        // Validate table upfront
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
            networks: vec!["tcp".into(), "udp".into()],
            deps,
            dialer,
            server,
            opts: opts.clone(),
        }))
    }
}

#[async_trait]
impl Dialer for SudokuOutbound {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        let mut conn = self.dialer.dial_stream(cancel, &self.server).await?;

        if let Some(ref mask) = self.opts.http_mask {
            if mask.enabled {
                let host = if mask.host.is_empty() {
                    self.server.to_string()
                } else {
                    mask.host.clone()
                };
                let req_hdr = build_random_request_header(&host, &mask.path_root);
                conn.write_all(&req_hdr).await?;
                conn.flush().await?;
                // Drain HTTP 200 response header
                let mut hdr = Vec::with_capacity(256);
                while !hdr.ends_with(b"\r\n\r\n") {
                    let mut b = [0u8; 1];
                    if conn.read(&mut b).await? == 0 {
                        break;
                    }
                    hdr.push(b[0]);
                }
            }
        }

        let custom = if self.opts.custom_table.is_empty() {
            "xpxvvpvv"
        } else {
            self.opts.custom_table.as_str()
        };
        let table_type = if self.opts.table_type.is_empty() {
            "prefer_ascii"
        } else {
            self.opts.table_type.as_str()
        };
        let pair = new_table_pair(&self.opts.key, table_type, custom).map_err(io::Error::other)?;
        let pad_min = self.opts.padding_min.unwrap_or(5);
        let pad_max = self.opts.padding_max.unwrap_or(20);
        let enc_obfs = SudokuStreamCodec::new(pair.uplink, pad_min, pad_max);
        let dec_obfs = SudokuStreamCodec::new(pair.downlink, pad_min, pad_max);

        let (psk_c2s, psk_s2c) = derive_psk_directional_bases(&self.opts.key);
        let record = RecordSession::new(&self.opts.aead_method, &psk_c2s, &psk_s2c)
            .map_err(io::Error::other)?;
        let mut s = SudokuFramedStream::new(conn, record, enc_obfs, dec_obfs);

        let mut eph_bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut eph_bytes);
        let eph_sk = X25519Secret::from(eph_bytes);
        let eph_pk = X25519Public::from(&eph_sk);
        let mut nonce = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut nonce);
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let ch = KipClientHello {
            timestamp_unix: now_unix,
            user_hash: kip_user_hash_from_key(&self.opts.key),
            nonce,
            client_pub: eph_pk.to_bytes(),
            features: 1,
            table_hint: 0,
            has_table_hint: false,
        };
        let ch_msg =
            encode_kip_message(KIP_TYPE_CLIENT_HELLO, &ch.encode_payload()).map_err(io::Error::other)?;
        s.write_all(&ch_msg).await?;
        s.flush().await?;

        let mut sh_hdr = [0u8; 6];
        s.read_exact(&mut sh_hdr).await?;
        let (typ, sh_len) =
            decode_kip_header(&sh_hdr).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if typ != KIP_TYPE_SERVER_HELLO {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected KIP handshake reply type",
            ));
        }
        let mut sh_body = vec![0u8; sh_len];
        s.read_exact(&mut sh_body).await?;
        let sh = KipServerHello::decode_payload(&sh_body)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let shared =
            x25519_shared_secret(&eph_bytes, &sh.server_pub).map_err(io::Error::other)?;
        let (sess_c2s, sess_s2c) =
            derive_session_directional_bases(&self.opts.key, &shared, &sh.nonce)
                .map_err(io::Error::other)?;
        s.record
            .rekey(&sess_c2s, &sess_s2c)
            .map_err(io::Error::other)?;

        let addr_wire = encode_address(&destination.to_string()).map_err(io::Error::other)?;
        let open_msg =
            encode_kip_message(KIP_TYPE_OPEN_TCP, &addr_wire).map_err(io::Error::other)?;
        s.write_all(&open_msg).await?;
        s.flush().await?;

        Ok(Box::new(s))
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        let s = self
            .dial_stream(cancel, &request_destination(UOT_VERSION))
            .await?;
        Ok(Arc::new(UotConn::new_lazy(
            s,
            UotRequest {
                is_connect: false,
                destination: destination.clone(),
            },
        )?))
    }
}

#[async_trait]
impl Lifecycle for SudokuOutbound {}

#[async_trait]
impl Outbound for SudokuOutbound {
    fn outbound_type(&self) -> &str {
        TYPE_SUDOKU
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
}

// ============================================================================
// 7. CallOutbound (`hiddify-sudoku::call_tunnel` + `headless-client`) & BondOutbound
// ============================================================================

pub struct CallOutbound {
    tag: String,
    networks: Vec<String>,
    deps: Vec<String>,
    dialer: Arc<dyn Dialer>,
    join_link: String,
    obfuscator: Arc<TunnelObfuscator>,
}

impl CallOutbound {
    pub fn from_options(
        tag: String,
        opts: &CallOutboundOptions,
        ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        let secret = derive_secret_from_join_link(&opts.join_link)
            .ok_or_else(|| "call: invalid or empty join_link".to_string())?;
        let obfuscator = Arc::new(TunnelObfuscator::new(&secret)?);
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
        Ok(Arc::new(Self {
            tag,
            networks: vec!["tcp".into(), "udp".into()],
            deps,
            dialer,
            join_link: opts.join_link.clone(),
            obfuscator,
        }))
    }
}

#[async_trait]
impl Dialer for CallOutbound {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        let parsed = url::Url::parse(&self.join_link)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let host = parsed.host_str().unwrap_or("localhost");
        let is_tls = parsed.scheme() == "https" || parsed.scheme() == "wss";
        let port = parsed.port().unwrap_or(if is_tls { 443 } else { 80 });
        let server_addr = Socksaddr::parse(&format!("{host}:{port}"));
        let mut stream = self.dialer.dial_stream(cancel, &server_addr).await?;
        let open_frame = self
            .obfuscator
            .encode_data(destination.to_string().as_bytes())
            .ok_or_else(|| io::Error::other("call obfuscator failed"))?;
        let len = open_frame.len() as u16;
        stream.write_all(&len.to_be_bytes()).await?;
        stream.write_all(&open_frame).await?;
        stream.flush().await?;
        Ok(stream)
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        let s = self
            .dial_stream(cancel, &request_destination(UOT_VERSION))
            .await?;
        Ok(Arc::new(UotConn::new_lazy(
            s,
            UotRequest {
                is_connect: false,
                destination: destination.clone(),
            },
        )?))
    }
}

#[async_trait]
impl Lifecycle for CallOutbound {}

#[async_trait]
impl Outbound for CallOutbound {
    fn outbound_type(&self) -> &str {
        TYPE_CALL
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
}

pub struct BondOutbound {
    tag: String,
    networks: Vec<String>,
    members: Vec<(Arc<dyn Outbound>, usize)>,
    total_weight: usize,
    cursor: AtomicUsize,
}

impl BondOutbound {
    pub fn from_options(
        tag: String,
        opts: &BondOutboundOptions,
        ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        if opts.outbounds.is_empty() {
            return Err("bond: missing member outbounds".into());
        }
        let mut members = Vec::with_capacity(opts.outbounds.len());
        let mut total_weight = 0usize;
        for (i, m) in opts.outbounds.iter().enumerate() {
            let mut sub = m.outbound.clone();
            if sub.tag.is_empty() {
                sub.tag = format!("{tag}#member-{i}");
            }
            let built = crate::build_outbound(&sub, ctx)?;
            let w = usize::from(m.count.max(1))
                * usize::from(m.upload_ratio.max(1).max(m.download_ratio.max(1)));
            total_weight += w;
            members.push((built, w));
        }
        Ok(Arc::new(Self {
            tag,
            networks: vec!["tcp".into(), "udp".into()],
            members,
            total_weight: total_weight.max(1),
            cursor: AtomicUsize::new(0),
        }))
    }

    fn pick_member(&self) -> &Arc<dyn Outbound> {
        let mut slot = self.cursor.fetch_add(1, Ordering::Relaxed) % self.total_weight;
        for (out, w) in &self.members {
            if slot < *w {
                return out;
            }
            slot -= *w;
        }
        &self.members[0].0
    }
}

#[async_trait]
impl Dialer for BondOutbound {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        self.pick_member().dial_stream(cancel, destination).await
    }
    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        self.pick_member().listen_packet(cancel, destination).await
    }
}

#[async_trait]
impl Lifecycle for BondOutbound {
    async fn start_stage(&self, stage: StartStage, cancel: &CancelToken) -> io::Result<()> {
        for (m, _) in &self.members {
            m.start_stage(stage, cancel).await?;
        }
        Ok(())
    }

    async fn close(&self) -> io::Result<()> {
        for (m, _) in &self.members {
            m.close().await?;
        }
        Ok(())
    }
}

#[async_trait]
impl Outbound for BondOutbound {
    fn outbound_type(&self) -> &str {
        TYPE_BOND
    }
    fn tag(&self) -> &str {
        &self.tag
    }
    fn networks(&self) -> &[String] {
        &self.networks
    }
    async fn dial_with_context(
        &self,
        cancel: &CancelToken,
        ctx: &InboundContext,
    ) -> io::Result<BoxStream> {
        self.pick_member().dial_with_context(cancel, ctx).await
    }
    async fn listen_packet_with_context(
        &self,
        cancel: &CancelToken,
        ctx: &InboundContext,
    ) -> io::Result<ArcPacketConn> {
        self.pick_member().listen_packet_with_context(cancel, ctx).await
    }
}

// ============================================================================
// 8. MasqueOutbound, TailcatOutbound, LegacyWireGuardOutbound
// ============================================================================

pub struct LegacyWireGuardOutbound {
    tag: String,
    networks: Vec<String>,
    deps: Vec<String>,
    endpoint_delegate: Arc<crate::endpoint::WireGuardEndpoint>,
}

impl LegacyWireGuardOutbound {
    pub fn from_options(
        tag: String,
        opts: &LegacyWireGuardOutboundOptions,
        ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        if opts.private_key.is_empty() {
            return Err("wireguard outbound: missing private_key".into());
        }
        let deps = if opts.dialer.detour.is_empty() {
            Vec::new()
        } else {
            vec![opts.dialer.detour.clone()]
        };
        let mut peers = Vec::new();
        if !opts.peers.is_empty() {
            for p in &opts.peers {
                peers.push(sing_box_option::protocol::WireGuardPeer {
                    address: p.server.clone(),
                    port: if p.server_port == 0 { 51820 } else { p.server_port },
                    public_key: p.public_key.clone(),
                    pre_shared_key: p.pre_shared_key.clone(),
                    allowed_ips: p.allowed_ips.clone(),
                    persistent_keepalive_interval: 25,
                    reserved: p.reserved.clone(),
                    ..Default::default()
                });
            }
        } else {
            peers.push(sing_box_option::protocol::WireGuardPeer {
                address: opts.server.server.clone(),
                port: if opts.server.server_port == 0 {
                    51820
                } else {
                    opts.server.server_port
                },
                public_key: opts.peer_public_key.clone(),
                pre_shared_key: opts.pre_shared_key.clone(),
                persistent_keepalive_interval: 25,
                reserved: opts.reserved.clone(),
                ..Default::default()
            });
        }
        let wg_ep_opts = sing_box_option::protocol::WireGuardEndpointOptions {
            dialer: opts.dialer.clone(),
            system: opts.system_interface,
            name: opts.interface_name.clone(),
            mtu: opts.mtu,
            address: opts.local_address.clone(),
            private_key: opts.private_key.clone(),
            peers,
            workers: opts.workers,
            on_demand: true,
            ..Default::default()
        };
        let endpoint_delegate =
            crate::endpoint::WireGuardEndpoint::from_options(tag.clone(), &wg_ep_opts, ctx)?;

        Ok(Arc::new(Self {
            tag,
            networks: default_networks(&opts.network),
            deps,
            endpoint_delegate,
        }))
    }
}

#[async_trait]
impl Dialer for LegacyWireGuardOutbound {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        self.endpoint_delegate.dial_stream(cancel, destination).await
    }
    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        self.endpoint_delegate.listen_packet(cancel, destination).await
    }
}

#[async_trait]
impl Lifecycle for LegacyWireGuardOutbound {
    async fn start_stage(&self, stage: StartStage, cancel: &CancelToken) -> io::Result<()> {
        self.endpoint_delegate.start_stage(stage, cancel).await
    }
    async fn close(&self) -> io::Result<()> {
        self.endpoint_delegate.close().await
    }
}

#[async_trait]
impl Outbound for LegacyWireGuardOutbound {
    fn outbound_type(&self) -> &str {
        TYPE_WIREGUARD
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
    fn status(&self) -> sing_box_common::adapter::ProxyStatus {
        self.endpoint_delegate.status()
    }
    fn status_error(&self) -> Option<String> {
        self.endpoint_delegate.status_error()
    }
}

pub struct MasqueOutbound {
    tag: String,
    networks: Vec<String>,
    deps: Vec<String>,
    endpoint_delegate: Arc<dyn crate::Endpoint>,
}

impl MasqueOutbound {
    pub fn from_options(
        tag: String,
        opts: &MASQUEOutboundOptions,
        ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        let mut deps = Vec::new();
        if !opts.dialer.detour.is_empty() {
            deps.push(opts.dialer.detour.clone());
        }
        if !opts.profile.detour.is_empty() && !deps.contains(&opts.profile.detour) {
            deps.push(opts.profile.detour.clone());
        }
        let endpoint_delegate =
            crate::endpoint::MasqueClientEndpoint::from_masque_outbound(tag.clone(), opts, ctx)?;
        Ok(Arc::new(Self {
            tag,
            networks: vec!["tcp".into(), "udp".into()],
            deps,
            endpoint_delegate,
        }))
    }
}

#[async_trait]
impl Dialer for MasqueOutbound {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        self.endpoint_delegate.dial_stream(cancel, destination).await
    }
    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        self.endpoint_delegate.listen_packet(cancel, destination).await
    }
}

#[async_trait]
impl Lifecycle for MasqueOutbound {
    async fn start_stage(&self, stage: StartStage, cancel: &CancelToken) -> io::Result<()> {
        self.endpoint_delegate.start_stage(stage, cancel).await
    }
    async fn close(&self) -> io::Result<()> {
        self.endpoint_delegate.close().await
    }
}

#[async_trait]
impl Outbound for MasqueOutbound {
    fn outbound_type(&self) -> &str {
        TYPE_MASQUE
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
}

pub struct TailcatOutbound {
    tag: String,
    networks: Vec<String>,
    deps: Vec<String>,
    dialer: Arc<dyn Dialer>,
    derp_host: String,
    derp_port: u16,
    node_priv: tailscale::NodePrivate,
    peer_pub: tailscale::NodePublic,
}

impl TailcatOutbound {
    pub fn from_options(
        tag: String,
        opts: &TailcatOutboundOptions,
        ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        let node_priv = if opts.private_key.is_empty() {
            tailscale::NodePrivate::random()
        } else {
            opts.private_key
                .parse::<tailscale::NodePrivate>()
                .map_err(|e| format!("tailcat private_key: {e}"))?
        };
        let peer_pub = opts
            .server_public_key
            .parse::<tailscale::NodePublic>()
            .map_err(|e| format!("tailcat server_public_key: {e}"))?;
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
        let (derp_host, derp_port) = opts
            .derp_servers
            .first()
            .map(|d| {
                (
                    d.host.clone(),
                    if d.derp_port == 0 { 443 } else { d.derp_port },
                )
            })
            .unwrap_or_else(|| ("derp1.tailscale.com".into(), 443));

        Ok(Arc::new(Self {
            tag,
            networks: vec!["tcp".into(), "udp".into()],
            deps,
            dialer,
            derp_host,
            derp_port,
            node_priv,
            peer_pub,
        }))
    }
}

#[async_trait]
impl Dialer for TailcatOutbound {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        let derp_dest = Socksaddr::parse(&format!("{}:{}", self.derp_host, self.derp_port));
        let tcp = self.dialer.dial_stream(cancel, &derp_dest).await?;
        let derp = Arc::new(
            tailscale::DerpClient::from_stream(tcp, &self.node_priv, None)
                .await
                .map_err(|e| io::Error::other(e.to_string()))?,
        );
        derp.send_packet(&self.peer_pub, destination.to_string().as_bytes())
            .await
            .map_err(|e| io::Error::other(e.to_string()))?;

        let (local, bridge) = tokio::io::duplex(65536);
        let peer_pub = self.peer_pub;
        let derp_tx = Arc::clone(&derp);
        let derp_rx = Arc::clone(&derp);
        let (mut br_read, mut br_write) = tokio::io::split(bridge);
        tokio::spawn(async move {
            let tx_task = async {
                let mut buf = [0u8; 16384];
                loop {
                    let n = match br_read.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    if derp_tx.send_packet(&peer_pub, &buf[..n]).await.is_err() {
                        break;
                    }
                }
            };
            let rx_task = async {
                loop {
                    match derp_rx.recv().await {
                        Ok(tailscale::DerpRecvFrame::RecvPacket { src, data })
                            if src == peer_pub =>
                        {
                            if br_write.write_all(&data).await.is_err() {
                                break;
                            }
                        }
                        Ok(tailscale::DerpRecvFrame::Ping(p)) => {
                            let _ = derp_rx.send_pong(p).await;
                        }
                        Ok(_) => {}
                        Err(_) => break,
                    }
                }
            };
            tokio::select! {
                _ = tx_task => {}
                _ = rx_task => {}
            }
        });
        Ok(Box::new(local))
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        let s = self
            .dial_stream(cancel, &request_destination(UOT_VERSION))
            .await?;
        Ok(Arc::new(UotConn::new_lazy(
            s,
            UotRequest {
                is_connect: false,
                destination: destination.clone(),
            },
        )?))
    }
}

#[async_trait]
impl Lifecycle for TailcatOutbound {}

#[async_trait]
impl Outbound for TailcatOutbound {
    fn outbound_type(&self) -> &str {
        TYPE_TAILCAT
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
}

// ============================================================================
// 9. Native Pure-Rust XrayOutbound Translator (`type: "xray"`)
// ============================================================================

pub struct XrayOutbound {
    tag: String,
    inner: Arc<dyn Outbound>,
}

impl XrayOutbound {
    pub fn from_options(
        tag: String,
        opts: &XrayOutboundOptions,
        ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        let translated = translate_xray_to_sing_outbound(&tag, opts)?;
        let inner = crate::build_outbound(&translated, ctx)?;
        Ok(Arc::new(Self { tag, inner }))
    }
}

#[async_trait]
impl Dialer for XrayOutbound {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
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

#[async_trait]
impl Lifecycle for XrayOutbound {
    async fn start_stage(&self, stage: StartStage, cancel: &CancelToken) -> io::Result<()> {
        self.inner.start_stage(stage, cancel).await
    }
    async fn close(&self) -> io::Result<()> {
        self.inner.close().await
    }
}

#[async_trait]
impl Outbound for XrayOutbound {
    fn outbound_type(&self) -> &str {
        TYPE_XRAY
    }
    fn tag(&self) -> &str {
        &self.tag
    }
    fn networks(&self) -> &[String] {
        self.inner.networks()
    }
    fn dependencies(&self) -> &[String] {
        self.inner.dependencies()
    }
    async fn dial_with_context(
        &self,
        cancel: &CancelToken,
        ctx: &InboundContext,
    ) -> io::Result<BoxStream> {
        self.inner.dial_with_context(cancel, ctx).await
    }
    async fn listen_packet_with_context(
        &self,
        cancel: &CancelToken,
        ctx: &InboundContext,
    ) -> io::Result<ArcPacketConn> {
        self.inner.listen_packet_with_context(cancel, ctx).await
    }
}

/// Translates an Xray outbound JSON object (`xray_outbound_raw` or `xconfig.outbounds[0]`)
/// + optional `xray_fragment` into a pure-Rust `sing_box_option::Outbound`.
pub fn translate_xray_to_sing_outbound(
    tag: &str,
    opts: &XrayOutboundOptions,
) -> Result<sing_box_option::protocol::Outbound, String> {
    let raw_out: Map<String, Value> = if let Some(ref raw) = opts.xray_outbound_raw {
        raw.clone()
    } else if let Some(ref xcfg) = opts.xconfig {
        xcfg.get("outbounds")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(Value::as_object)
            .cloned()
            .ok_or_else(|| "xray: xconfig.outbounds is empty".to_string())?
    } else {
        return Err("xray: missing xray_outbound_raw or xconfig".into());
    };

    let protocol = raw_out
        .get("protocol")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    let settings = raw_out.get("settings").and_then(Value::as_object);
    let stream_settings = raw_out.get("streamSettings").and_then(Value::as_object);

    let mut out_map = serde_json::to_value(&opts.dialer)
        .ok()
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    out_map.insert("tag".into(), Value::String(tag.to_string()));

    // Translate `xray_fragment` into `tls_fragment` if present
    if let Some(Value::Object(frag)) = opts.xray_fragment.as_ref() {
        let mut tf = Map::new();
        tf.insert("enabled".into(), Value::Bool(true));
        if let Some(len) = frag.get("length") {
            tf.insert("size".into(), len.clone());
        }
        if let Some(iv) = frag.get("interval") {
            tf.insert("sleep".into(), iv.clone());
        }
        if frag
            .get("packets")
            .and_then(Value::as_str)
            .is_some_and(|p| p == "tlshello")
        {
            tf.insert("method".into(), Value::String("sni".into()));
        }
        out_map.insert("tls_fragment".into(), Value::Object(tf));
    }

    match protocol.as_str() {
        "freedom" | "direct" => {
            out_map.insert("type".into(), Value::String("direct".into()));
        }
        "blackhole" => {
            out_map.insert("type".into(), Value::String("block".into()));
        }
        "vless" => {
            out_map.insert("type".into(), Value::String("vless".into()));
            let vnext = settings
                .and_then(|s| s.get("vnext"))
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_object)
                .or(settings)
                .ok_or_else(|| "xray vless: missing settings".to_string())?;
            let addr = vnext
                .get("address")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let port = vnext.get("port").and_then(Value::as_u64).unwrap_or(443);
            out_map.insert("server".into(), Value::String(addr.into()));
            out_map.insert("server_port".into(), Value::from(port));

            let user = vnext
                .get("users")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_object);
            let uuid = user
                .and_then(|u| u.get("id"))
                .or_else(|| vnext.get("id"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            out_map.insert("uuid".into(), Value::String(uuid.into()));
            if let Some(flow) = user
                .and_then(|u| u.get("flow"))
                .or_else(|| vnext.get("flow"))
                .and_then(Value::as_str)
                .filter(|f| !f.is_empty())
            {
                out_map.insert("flow".into(), Value::String(flow.into()));
            }
            if let Some(enc) = user
                .and_then(|u| u.get("encryption"))
                .or_else(|| vnext.get("encryption"))
                .and_then(Value::as_str)
                .filter(|e| !e.is_empty() && *e != "none")
            {
                out_map.insert("encryption".into(), Value::String(enc.into()));
            }
        }
        "vmess" => {
            out_map.insert("type".into(), Value::String("vmess".into()));
            let vnext = settings
                .and_then(|s| s.get("vnext"))
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_object)
                .or(settings)
                .ok_or_else(|| "xray vmess: missing settings".to_string())?;
            out_map.insert(
                "server".into(),
                Value::String(
                    vnext
                        .get("address")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .into(),
                ),
            );
            out_map.insert(
                "server_port".into(),
                Value::from(vnext.get("port").and_then(Value::as_u64).unwrap_or(443)),
            );
            let user = vnext
                .get("users")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_object);
            let uuid = user
                .and_then(|u| u.get("id"))
                .or_else(|| vnext.get("id"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            out_map.insert("uuid".into(), Value::String(uuid.into()));
            if let Some(sec) = user
                .and_then(|u| u.get("security"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                out_map.insert("security".into(), Value::String(sec.into()));
            }
        }
        "trojan" => {
            out_map.insert("type".into(), Value::String("trojan".into()));
            let srv = settings
                .and_then(|s| s.get("servers"))
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_object)
                .or(settings)
                .ok_or_else(|| "xray trojan: missing settings".to_string())?;
            out_map.insert(
                "server".into(),
                Value::String(
                    srv.get("address")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .into(),
                ),
            );
            out_map.insert(
                "server_port".into(),
                Value::from(srv.get("port").and_then(Value::as_u64).unwrap_or(443)),
            );
            out_map.insert(
                "password".into(),
                Value::String(
                    srv.get("password")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .into(),
                ),
            );
        }
        "shadowsocks" => {
            out_map.insert("type".into(), Value::String("shadowsocks".into()));
            let srv = settings
                .and_then(|s| s.get("servers"))
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_object)
                .or(settings)
                .ok_or_else(|| "xray shadowsocks: missing settings".to_string())?;
            out_map.insert(
                "server".into(),
                Value::String(
                    srv.get("address")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .into(),
                ),
            );
            out_map.insert(
                "server_port".into(),
                Value::from(srv.get("port").and_then(Value::as_u64).unwrap_or(8388)),
            );
            out_map.insert(
                "method".into(),
                Value::String(
                    srv.get("method")
                        .and_then(Value::as_str)
                        .unwrap_or("aes-256-gcm")
                        .into(),
                ),
            );
            out_map.insert(
                "password".into(),
                Value::String(
                    srv.get("password")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .into(),
                ),
            );
        }
        "socks" | "http" => {
            out_map.insert("type".into(), Value::String(protocol.clone()));
            let srv = settings
                .and_then(|s| s.get("servers"))
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_object)
                .or(settings)
                .ok_or_else(|| format!("xray {protocol}: missing settings"))?;
            out_map.insert(
                "server".into(),
                Value::String(
                    srv.get("address")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .into(),
                ),
            );
            out_map.insert(
                "server_port".into(),
                Value::from(srv.get("port").and_then(Value::as_u64).unwrap_or(1080)),
            );
            if let Some(u) = srv
                .get("users")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_object)
            {
                if let Some(user_s) = u.get("user").and_then(Value::as_str) {
                    out_map.insert("username".into(), Value::String(user_s.into()));
                }
                if let Some(pass_s) = u.get("pass").and_then(Value::as_str) {
                    out_map.insert("password".into(), Value::String(pass_s.into()));
                }
            }
        }
        other => return Err(format!("xray: unsupported protocol {other:?}")),
    }

    if let Some(ss) = stream_settings {
        apply_xray_stream_settings(ss, &mut out_map);
    }

    let out: sing_box_option::protocol::Outbound =
        serde_json::from_value(Value::Object(out_map)).map_err(|e| format!("xray map: {e}"))?;
    if out.outbound_type == sing_box_option::constant::TYPE_HINVALID_CONFIG {
        if let sing_box_option::protocol::OutboundSpecific::HInvalid(inv) = out.specific {
            return Err(format!("xray translated outbound invalid: {}", inv.err));
        }
    }
    Ok(out)
}

fn apply_xray_stream_settings(ss: &Map<String, Value>, out_map: &mut Map<String, Value>) {
    let security = ss
        .get("security")
        .and_then(Value::as_str)
        .unwrap_or("none")
        .to_ascii_lowercase();
    if security == "tls" {
        let mut tls = Map::new();
        tls.insert("enabled".into(), Value::Bool(true));
        if let Some(ts) = ss.get("tlsSettings").and_then(Value::as_object) {
            if let Some(sni) = ts.get("serverName").and_then(Value::as_str) {
                tls.insert("server_name".into(), Value::String(sni.into()));
            }
            if let Some(insec) = ts.get("allowInsecure").and_then(Value::as_bool) {
                tls.insert("insecure".into(), Value::Bool(insec));
            }
            if let Some(alpn) = ts.get("alpn") {
                tls.insert("alpn".into(), alpn.clone());
            }
            if let Some(fp) = ts
                .get("fingerprint")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                let mut utls = Map::new();
                utls.insert("enabled".into(), Value::Bool(true));
                utls.insert("fingerprint".into(), Value::String(fp.into()));
                tls.insert("utls".into(), Value::Object(utls));
            }
        }
        out_map.insert("tls".into(), Value::Object(tls));
    } else if security == "reality" {
        let mut tls = Map::new();
        tls.insert("enabled".into(), Value::Bool(true));
        if let Some(rs) = ss.get("realitySettings").and_then(Value::as_object) {
            if let Some(sni) = rs.get("serverName").and_then(Value::as_str) {
                tls.insert("server_name".into(), Value::String(sni.into()));
            }
            if let Some(fp) = rs
                .get("fingerprint")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                let mut utls = Map::new();
                utls.insert("enabled".into(), Value::Bool(true));
                utls.insert("fingerprint".into(), Value::String(fp.into()));
                tls.insert("utls".into(), Value::Object(utls));
            }
            let mut rmap = Map::new();
            rmap.insert("enabled".into(), Value::Bool(true));
            if let Some(pk) = rs
                .get("publicKey")
                .or_else(|| rs.get("password"))
                .and_then(Value::as_str)
            {
                rmap.insert("public_key".into(), Value::String(pk.into()));
            }
            if let Some(sid) = rs.get("shortId").and_then(Value::as_str) {
                rmap.insert("short_id".into(), Value::String(sid.into()));
            }
            tls.insert("reality".into(), Value::Object(rmap));
        }
        out_map.insert("tls".into(), Value::Object(tls));
    }

    let net = ss
        .get("network")
        .and_then(Value::as_str)
        .unwrap_or("tcp")
        .to_ascii_lowercase();
    match net.as_str() {
        "ws" | "websocket" => {
            let mut tr = Map::new();
            tr.insert("type".into(), Value::String("ws".into()));
            if let Some(ws) = ss.get("wsSettings").and_then(Value::as_object) {
                if let Some(p) = ws.get("path") {
                    tr.insert("path".into(), p.clone());
                }
                if let Some(h) = ws.get("headers") {
                    tr.insert("headers".into(), h.clone());
                }
            }
            out_map.insert("transport".into(), Value::Object(tr));
        }
        "grpc" => {
            let mut tr = Map::new();
            tr.insert("type".into(), Value::String("grpc".into()));
            if let Some(gs) = ss.get("grpcSettings").and_then(Value::as_object) {
                if let Some(sn) = gs.get("serviceName") {
                    tr.insert("service_name".into(), sn.clone());
                }
            }
            out_map.insert("transport".into(), Value::Object(tr));
        }
        "httpupgrade" => {
            let mut tr = Map::new();
            tr.insert("type".into(), Value::String("httpupgrade".into()));
            if let Some(hu) = ss.get("httpupgradeSettings").and_then(Value::as_object) {
                if let Some(p) = hu.get("path") {
                    tr.insert("path".into(), p.clone());
                }
                if let Some(h) = hu.get("host") {
                    tr.insert("host".into(), h.clone());
                }
            }
            out_map.insert("transport".into(), Value::Object(tr));
        }
        "xhttp" | "splithttp" => {
            let mut tr = Map::new();
            tr.insert("type".into(), Value::String("xhttp".into()));
            if let Some(xh) = ss
                .get("xhttpSettings")
                .or_else(|| ss.get("splithttpSettings"))
                .and_then(Value::as_object)
            {
                if let Some(p) = xh.get("path") {
                    tr.insert("path".into(), p.clone());
                }
                if let Some(m) = xh.get("mode") {
                    tr.insert("mode".into(), m.clone());
                }
                if let Some(h) = xh.get("host") {
                    tr.insert("host".into(), h.clone());
                }
            }
            out_map.insert("transport".into(), Value::Object(tr));
        }
        "kcp" | "mkcp" => {
            let mut tr = Map::new();
            tr.insert("type".into(), Value::String("kcp".into()));
            if let Some(kc) = ss.get("kcpSettings").and_then(Value::as_object) {
                if let Some(seed) = kc.get("seed") {
                    tr.insert("seed".into(), seed.clone());
                }
            }
            out_map.insert("transport".into(), Value::Object(tr));
        }
        "h2" | "http" => {
            let mut tr = Map::new();
            tr.insert("type".into(), Value::String("http".into()));
            if let Some(hs) = ss.get("httpSettings").and_then(Value::as_object) {
                if let Some(p) = hs.get("path") {
                    tr.insert("path".into(), p.clone());
                }
                if let Some(h) = hs.get("host") {
                    tr.insert("host".into(), h.clone());
                }
            }
            out_map.insert("transport".into(), Value::Object(tr));
        }
        _ => {}
    }

    let _ = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0);
}

#[cfg(test)]
mod psiphon_hiddify_tests {
    use super::*;
    use sing_box_common::adapter::{
        ConnectionTracker, OutboundManager, PreMatchAction, PreMatchResult, Router, RuleSet,
    };
    use sing_box_common::log::ContextLogger;
    use sing_box_common::monitoring::MonitoringHub;
    use sing_box_dns::DnsRouter;
    use sing_box_option::dns::DNSOptions;
    use sing_box_option::protocol::DialerOptions;

    struct DummyObMgr;
    impl OutboundManager for DummyObMgr {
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
        async fn route_stream(&self, _: CancelToken, _: BoxStream, _: InboundContext) -> io::Result<()> {
            Ok(())
        }
        async fn route_packet_conn(&self, _: CancelToken, _: ArcPacketConn, _: InboundContext) -> io::Result<()> {
            Ok(())
        }
        fn pre_match(&self, _: &InboundContext, _: &[u8]) -> PreMatchResult {
            PreMatchResult {
                action: PreMatchAction::Continue,
                outbound: None,
                destination: None,
                udp_timeout: None,
            }
        }
        async fn hijack_dns_packet(&self, _: &CancelToken, _: &[u8], _: &InboundContext) -> io::Result<Vec<u8>> {
            Ok(Vec::new())
        }
        fn rule_set(&self, _: &str) -> Option<Arc<dyn RuleSet>> {
            None
        }
        fn append_tracker(&self, _: Arc<dyn ConnectionTracker>) {}
        fn reset_network(&self) {}
    }

    #[tokio::test]
    async fn test_psiphon_hiddify_sentinel_config_and_tcp_only_networks() {
        let mgr: Arc<dyn OutboundManager> = Arc::new(DummyObMgr);
        let mon = MonitoringHub::new(None, false);
        let logger = ContextLogger::nop();
        let dns = DnsRouter::from_options(
            &DNSOptions::default(),
            Some(Arc::clone(&mgr)),
            Some(Arc::clone(&mon)),
            logger.clone(),
        )
        .unwrap();
        let ctx = ProtocolContext {
            outbound_manager: mgr,
            endpoint_manager: None,
            dns_router: dns,
            router: Arc::new(DummyRouter),
            monitoring: mon,
            interface_monitor: None,
            warp_store: None,
            logger,
        };

        let tmp = std::env::temp_dir().join("psiphon-hiddify-sentinel-test");
        let opts = PsiphonOutboundOptions {
            dialer: DialerOptions {
                detour: "select".into(),
                ..Default::default()
            },
            config: "hiddify".into(),
            data_directory: tmp.to_string_lossy().into_owned(),
            ..Default::default()
        };
        let ob = PsiphonOutbound::from_options(
            "§chain-extra-security · Psiphon · Auto §hide§".into(),
            &opts,
            &ctx,
        )
        .expect("PsiphonOutbound must accept config='hiddify' sentinel without HInvalid");
        assert_eq!(ob.outbound_type(), TYPE_PSIPHON);
        assert_eq!(ob.networks(), &["tcp".to_string(), "udp".to_string()]);
        assert_eq!(ob.dependencies(), &["select".to_string()]);

        // QUIC (UDP port 443) is still refused (`38d2fca9e`) so browsers fall back to TCP
        let quic_err = ob
            .listen_packet(&CancelToken::new(), &Socksaddr::parse("1.1.1.1:443"))
            .await
            .err()
            .expect("Psiphon listen_packet must reject QUIC UDP 443");
        assert_eq!(quic_err.kind(), io::ErrorKind::Unsupported);

        // Non-443 UDP opens a udpgw packet connection; verify full badvpn-udpgw E2E framing + channel-close failure!
        let (cli_io, mut srv_io) = tokio::io::duplex(65536);
        let cli_slot = Arc::new(Mutex::new(Some(Box::new(cli_io) as BoxStream)));
        let slot_for_dial = Arc::clone(&cli_slot);
        let udpgw_conn = PsiphonUdpgwPacketConn::new(Arc::new(move |_| {
            let taken = slot_for_dial.lock().take();
            Box::pin(async move {
                taken.ok_or_else(|| io::Error::other("mock udpgw already taken"))
            })
        }));

        let srv_task = tokio::spawn(async move {
            let (conn_id, remote, payload) = read_udpgw_frame(&mut srv_io)
                .await
                .unwrap()
                .expect("expected data frame");
            assert_eq!(remote, "8.8.8.8:53".parse::<SocketAddr>().unwrap());
            assert_eq!(payload, b"dns-query");
            let reply = encode_udpgw_frame(conn_id, remote, false, b"dns-answer").unwrap();
            srv_io.write_all(&reply).await.unwrap();
            srv_io.flush().await.unwrap();
            // Drop `srv_io` to simulate tunnel udpgw channel closing: reader must fail immediately, not hang!
            drop(srv_io);
        });

        udpgw_conn
            .write_packet(
                PacketBuf::from_slice_with_headroom(0, b"dns-query", 0),
                &Socksaddr::parse("8.8.8.8:53"),
            )
            .await
            .unwrap();
        let mut rx_buf = PacketBuf::with_size(256);
        let from = udpgw_conn.read_packet(&mut rx_buf).await.unwrap();
        assert_eq!(from, Socksaddr::parse("8.8.8.8:53"));
        assert_eq!(rx_buf.bytes(), b"dns-answer");

        srv_task.await.unwrap();
        let mut closed_buf = PacketBuf::with_size(256);
        let closed_res = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            udpgw_conn.read_packet(&mut closed_buf),
        )
        .await
        .expect("udpgw channel EOF must wake reader without hanging");
        assert!(closed_res.is_err());

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
