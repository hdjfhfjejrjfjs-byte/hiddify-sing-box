//! Pure-Rust Trojan (`trojan`) Outbound and multi-user Inbound with SHA-224 hex authentication,
//! UDP packet codec, V2Ray transport integration, `sing-mux`, and decoy `fallback` forwarding.

use std::collections::HashMap;
use std::io;
use std::sync::Arc;

use async_trait::async_trait;
use parking_lot::Mutex;
use sha2::{Digest, Sha224};
use sing::metadata::SOCKSADDR_SERIALIZER;
use sing::{
    ArcPacketConn, AsyncPacketConn, BoxStream, CachedStream, CancelToken, Dialer, PacketBuf,
    Socksaddr, SystemDialer,
};
use sing_box_common::adapter::{Inbound, Lifecycle, Outbound, StartStage};
use sing_box_common::dialer::build_dialer;
use sing_box_common::tls::build_server_tls;
use sing_box_option::constant::TYPE_TROJAN;
use sing_box_option::protocol::{TrojanInboundOptions, TrojanOutboundOptions};
use sing_box_transport::{
    V2RayClientTransport, V2RayServerTransport, V2RayStreamHandler, build_mux_client,
    build_mux_service,
};
use sing_mux::{Client as MuxClient, MuxHandler, MuxServerStream, Service as MuxService, mux_destination};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex as AsyncMutex;

use crate::context::{
    ProtocolContext, bind_tcp_listener, default_networks, new_inbound_ctx, unwrap_inbound_tcp,
};

const CMD_TCP: u8 = 0x01;
const CMD_UDP: u8 = 0x03;
const CMD_MUX: u8 = 0x7f;

pub fn trojan_key_hex(password: &str) -> [u8; 56] {
    let digest = Sha224::digest(password.as_bytes());
    let mut out = [0u8; 56];
    hex::encode_to_slice(digest, &mut out).expect("28-byte SHA224 -> 56-byte hex");
    out
}

pub struct TrojanOutbound {
    tag: String,
    networks: Vec<String>,
    deps: Vec<String>,
    key_hex: [u8; 56],
    transport: Arc<V2RayClientTransport>,
    mux: Option<Arc<MuxClient>>,
}

struct TrojanMuxBaseDialer {
    key_hex: [u8; 56],
    transport: Arc<V2RayClientTransport>,
}

#[async_trait]
impl Dialer for TrojanMuxBaseDialer {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        _destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        let mut s = self.transport.open_stream(cancel).await?;
        write_trojan_header(&mut s, &self.key_hex, CMD_MUX, &mux_destination()).await?;
        Ok(s)
    }

    async fn listen_packet(
        &self,
        _cancel: &CancelToken,
        _destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "unused"))
    }
}

impl TrojanOutbound {
    pub fn from_options(
        tag: String,
        opts: &TrojanOutboundOptions,
        ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        if opts.server.server.is_empty() {
            return Err("trojan: missing server address".into());
        }
        let port = if opts.server.server_port == 0 {
            443
        } else {
            opts.server.server_port
        };
        let dest = Socksaddr::parse(&format!("{}:{port}", opts.server.server));
        let deps = if opts.dialer.detour.is_empty() {
            Vec::new()
        } else {
            vec![opts.dialer.detour.clone()]
        };
        let base_dialer = build_dialer(
            &opts.dialer,
            Some(Arc::clone(&ctx.outbound_manager)),
            Some(ctx.dns_manager()),
        )?;
        let transport = V2RayClientTransport::build(
            base_dialer,
            dest,
            opts.tls.as_ref(),
            opts.transport.as_ref(),
            Some(Arc::clone(&ctx.outbound_manager)),
        )?;
        let key_hex = trojan_key_hex(&opts.password);
        let mux_dialer: Arc<dyn Dialer> = Arc::new(TrojanMuxBaseDialer {
            key_hex,
            transport: Arc::clone(&transport),
        });
        let mux = build_mux_client(opts.multiplex.as_ref(), mux_dialer, ctx.logger.clone())?;

        Ok(Arc::new(Self {
            tag,
            networks: default_networks(&opts.network),
            deps,
            key_hex,
            transport,
            mux,
        }))
    }
}

async fn write_trojan_header(
    stream: &mut BoxStream,
    key_hex: &[u8; 56],
    cmd: u8,
    destination: &Socksaddr,
) -> io::Result<()> {
    let mut hdr = Vec::with_capacity(64 + SOCKSADDR_SERIALIZER.addr_port_len(destination));
    hdr.extend_from_slice(key_hex);
    hdr.extend_from_slice(b"\r\n");
    hdr.push(cmd);
    SOCKSADDR_SERIALIZER.write_addr_port(&mut hdr, destination)?;
    hdr.extend_from_slice(b"\r\n");
    stream.write_all(&hdr).await
}

#[async_trait]
impl Dialer for TrojanOutbound {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        if let Some(ref mux) = self.mux {
            return mux.dial_stream(cancel, destination).await;
        }
        let mut s = self.transport.open_stream(cancel).await?;
        write_trojan_header(&mut s, &self.key_hex, CMD_TCP, destination).await?;
        Ok(s)
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        if let Some(ref mux) = self.mux {
            return mux.listen_packet(cancel, destination).await;
        }
        let mut s = self.transport.open_stream(cancel).await?;
        write_trojan_header(&mut s, &self.key_hex, CMD_UDP, destination).await?;
        Ok(Arc::new(TrojanUdpPacketConn::new(s)))
    }
}

#[async_trait]
impl Lifecycle for TrojanOutbound {
    async fn close(&self) -> io::Result<()> {
        self.transport.close().await;
        Ok(())
    }
}

#[async_trait]
impl Outbound for TrojanOutbound {
    fn outbound_type(&self) -> &str {
        TYPE_TROJAN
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

pub struct TrojanUdpPacketConn {
    rd: AsyncMutex<tokio::io::ReadHalf<BoxStream>>,
    wr: AsyncMutex<tokio::io::WriteHalf<BoxStream>>,
}

impl TrojanUdpPacketConn {
    pub fn new(stream: BoxStream) -> Self {
        let (rd, wr) = tokio::io::split(stream);
        Self {
            rd: AsyncMutex::new(rd),
            wr: AsyncMutex::new(wr),
        }
    }
}

#[async_trait]
impl AsyncPacketConn for TrojanUdpPacketConn {
    async fn read_packet(&self, buf: &mut PacketBuf) -> io::Result<Socksaddr> {
        let mut rd = self.rd.lock().await;
        let dst = SOCKSADDR_SERIALIZER.read_addr_port_async(&mut *rd).await?;
        let mut len_crlf = [0u8; 4];
        rd.read_exact(&mut len_crlf).await?;
        let plen = usize::from(u16::from_be_bytes([len_crlf[0], len_crlf[1]]));
        if &len_crlf[2..4] != b"\r\n" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Trojan UDP CRLF delimiter",
            ));
        }
        if buf.free_len() < plen {
            *buf = PacketBuf::with_size(plen.max(4096));
        }
        rd.read_exact(&mut buf.free_bytes_mut()[..plen]).await?;
        buf.advance_end(plen);
        Ok(dst)
    }

    async fn write_packet(&self, packet: PacketBuf, destination: &Socksaddr) -> io::Result<()> {
        let mut frame =
            Vec::with_capacity(SOCKSADDR_SERIALIZER.addr_port_len(destination) + 4 + packet.len());
        SOCKSADDR_SERIALIZER.write_addr_port(&mut frame, destination)?;
        frame.extend_from_slice(&(packet.len() as u16).to_be_bytes());
        frame.extend_from_slice(b"\r\n");
        frame.extend_from_slice(packet.bytes());
        let mut wr = self.wr.lock().await;
        wr.write_all(&frame).await?;
        wr.flush().await
    }
}

// ============================================================================
// Trojan Inbound (`TrojanInbound`)
// ============================================================================

pub struct TrojanInbound {
    tag: String,
    opts: TrojanInboundOptions,
    srv_transport: Arc<V2RayServerTransport>,
    cancel: Mutex<CancelToken>,
}

struct TrojanStreamHandler {
    tag: String,
    users: HashMap<[u8; 56], String>,
    fallback: Option<Socksaddr>,
    mux: Option<Arc<MuxService>>,
    ctx: ProtocolContext,
}

struct TrojanMuxDispatch {
    tag: String,
    ctx: ProtocolContext,
}

#[async_trait]
impl MuxHandler for TrojanMuxDispatch {
    async fn on_tcp_stream(
        &self,
        cancel: CancelToken,
        stream: MuxServerStream,
        source: Socksaddr,
        destination: Socksaddr,
    ) {
        let ictx = new_inbound_ctx(TYPE_TROJAN, &self.tag, "tcp", source, destination, None);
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
        let ictx = new_inbound_ctx(TYPE_TROJAN, &self.tag, "udp", source, destination, None);
        let _ = self.ctx.router.route_packet_conn(cancel, conn, ictx).await;
    }
}

#[async_trait]
impl V2RayStreamHandler for TrojanStreamHandler {
    async fn on_stream(&self, cancel: CancelToken, mut stream: BoxStream, source: Socksaddr) {
        let mut first_58 = [0u8; 58];
        let mut read_n = 0usize;
        while read_n < 58 {
            match stream.read(&mut first_58[read_n..]).await {
                Ok(0) | Err(_) => return,
                Ok(n) => read_n += n,
            }
        }
        let mut candidate_key = [0u8; 56];
        candidate_key.copy_from_slice(&first_58[..56]);
        let authed_user = if &first_58[56..58] == b"\r\n" {
            self.users.get(&candidate_key).cloned()
        } else {
            None
        };

        let Some(username) = authed_user else {
            if let Some(ref fb) = self.fallback {
                if let Ok(mut decoy) = SystemDialer::new().dial_stream(&cancel, fb).await {
                    let mut cached: BoxStream = Box::new(CachedStream::new(
                        stream,
                        PacketBuf::from_slice_with_headroom(0, &first_58[..read_n], 0),
                    ));
                    let _ = tokio::io::copy_bidirectional(&mut cached, &mut decoy).await;
                }
            }
            return;
        };

        let Ok(cmd) = stream.read_u8().await else {
            return;
        };
        let Ok(dest) = SOCKSADDR_SERIALIZER.read_addr_port_async(&mut stream).await else {
            return;
        };
        let mut crlf = [0u8; 2];
        if stream.read_exact(&mut crlf).await.is_err() || &crlf != b"\r\n" {
            return;
        }
        let user_opt = if username.is_empty() {
            None
        } else {
            Some(username)
        };

        match cmd {
            CMD_TCP => {
                let ictx = new_inbound_ctx(TYPE_TROJAN, &self.tag, "tcp", source, dest, user_opt);
                let _ = self.ctx.router.route_stream(cancel, stream, ictx).await;
            }
            CMD_UDP => {
                let pconn: ArcPacketConn = Arc::new(TrojanUdpPacketConn::new(stream));
                let ictx = new_inbound_ctx(TYPE_TROJAN, &self.tag, "udp", source, dest, user_opt);
                let _ = self.ctx.router.route_packet_conn(cancel, pconn, ictx).await;
            }
            CMD_MUX => {
                if let Some(ref mux) = self.mux {
                    let _ = mux.new_connection(cancel, stream, source).await;
                }
            }
            _ => {}
        }
    }
}

impl TrojanInbound {
    pub fn from_options(
        tag: String,
        opts: TrojanInboundOptions,
        ctx: ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        let mut users = HashMap::with_capacity(opts.users.len());
        for u in &opts.users {
            users.insert(trojan_key_hex(&u.password), u.name.clone());
        }
        let fallback = opts.fallback.as_ref().and_then(|s| {
            if s.server.is_empty() {
                None
            } else {
                let p = if s.server_port == 0 { 80 } else { s.server_port };
                Some(Socksaddr::parse(&format!("{}:{p}", s.server)))
            }
        });
        let tls = if let Some(ref t) = opts.tls {
            build_server_tls(t, ctx.default_dialer())?
        } else {
            None
        };
        let mux = build_mux_service(
            opts.multiplex.as_ref(),
            Arc::new(TrojanMuxDispatch {
                tag: tag.clone(),
                ctx: ctx.clone(),
            }),
            ctx.logger.clone(),
        )?;
        let handler = Arc::new(TrojanStreamHandler {
            tag: tag.clone(),
            users,
            fallback,
            mux,
            ctx,
        });
        let srv_transport =
            V2RayServerTransport::new(tls, opts.tls.clone(), opts.transport.clone(), handler);

        Ok(Arc::new(Self {
            tag,
            opts,
            srv_transport,
            cancel: Mutex::new(CancelToken::new()),
        }))
    }
}

#[async_trait]
impl Lifecycle for TrojanInbound {
    async fn start_stage(&self, stage: StartStage, _cancel: &CancelToken) -> io::Result<()> {
        if stage != StartStage::Start {
            return Ok(());
        }
        let tok = CancelToken::new();
        *self.cancel.lock() = tok.clone();

        if self.srv_transport.uses_packet_listener() {
            let udp = crate::context::bind_udp_socket(&self.opts.listen).await?;
            self.srv_transport.serve_packet_listener(tok, Arc::new(udp))?;
            return Ok(());
        }

        let listener = bind_tcp_listener(&self.opts.listen).await?;
        let st = Arc::clone(&self.srv_transport);
        let lopts = self.opts.listen.clone();
        tokio::spawn(async move {
            loop {
                let acc = tokio::select! {
                    _ = tok.cancelled() => break,
                    r = listener.accept() => r,
                };
                let Ok((tcp, peer)) = acc else { break };
                let st_c = Arc::clone(&st);
                let lo = lopts.clone();
                let child = tok.child();
                tokio::spawn(async move {
                    if let Ok((s, src)) = unwrap_inbound_tcp(Box::new(tcp), peer, &lo).await {
                        let _ = st_c.handle_tcp_connection(child, s, src).await;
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
impl Inbound for TrojanInbound {
    fn inbound_type(&self) -> &str {
        TYPE_TROJAN
    }

    fn tag(&self) -> &str {
        &self.tag
    }
}
