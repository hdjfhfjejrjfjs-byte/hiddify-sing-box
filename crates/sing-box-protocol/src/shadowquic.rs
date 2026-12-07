//! Pure-Rust ShadowQUIC outbound & inbound (`protocol/shadowquic` & `transport/shadowquic` `66e40724e` parity).
//!
//! Wire framing matches `exclavenetwork/sing-shadowquic` / `spongebob888/shadowquic`:
//! - Auth uni-stream: `[0x05][SHA256(username || password)]`
//! - TCP bi-stream: `[0x01][Socksaddr (0x01 IPv4 / 0x03 FQDN / 0x04 IPv6 + u16 BE port)]`
//! - UDP over Datagram (`0x03`) & UDP over Stream (`0x04`):
//!   - Bidirectional control stream begins with `[cmd][0x01, 0,0,0,0, 0,0]`
//!   - Control entries are `[u16 BE id][Socksaddr]` mapping per-connection packet IDs
//!   - Datagrams carry `[u16 BE id][payload]`
//!   - Uni-streams carry `[u16 BE id]` followed by repeated `[u16 BE len][payload]` frames.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use parking_lot::Mutex;
use quinn::{EndpointConfig, VarInt};
use sha2::{Digest, Sha256};
use sing::{
    ArcPacketConn, AsyncPacketConn, BoxStream, CancelToken, Dialer, PacketBuf, SocksHost,
    Socksaddr,
};
use sing_box_common::adapter::{Inbound, Lifecycle, Outbound, StartStage};
use sing_box_common::dialer::build_dialer;
use sing_box_option::constant::TYPE_SHADOWQUIC;
use sing_box_option::protocol::{ShadowQUICInboundOptions, ShadowQUICOutboundOptions};
use sing_quic::socket::{DEFAULT_CONN_RECEIVE_WINDOW, DEFAULT_STREAM_RECEIVE_WINDOW};
use sing_quic::{
    CongestionName, QuicBiStream, QuicPacketSocket, QuicServerHandler, quinn_client_config,
    quinn_server_config,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Mutex as AsyncMutex, mpsc};

use crate::context::{ProtocolContext, bind_udp_socket};
use crate::inbound::QuicInboundRouterDispatch;

const CMD_TCP_CONNECT: u8 = 0x01;
const CMD_UDP_DATAGRAM: u8 = 0x03;
const CMD_UDP_STREAM: u8 = 0x04;
const CMD_AUTH: u8 = 0x05;

const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_UDP_PACKET_SIZE: usize = 0xffff;
const MAX_PENDING_PACKETS_PER_ID: usize = 32;

enum RecvSlot {
    Pending(Vec<Vec<u8>>),
    Ready {
        addr: Socksaddr,
        tx: mpsc::Sender<(Socksaddr, Vec<u8>)>,
    },
}

type RecvMap = Mutex<HashMap<u16, RecvSlot>>;

fn dispatch_incoming_udp(map: &RecvMap, id: u16, payload: Vec<u8>) {
    let mut g = map.lock();
    match g.get_mut(&id) {
        Some(RecvSlot::Ready { addr, tx }) => {
            let _ = tx.try_send((addr.clone(), payload));
        }
        Some(RecvSlot::Pending(buf)) => {
            if buf.len() < MAX_PENDING_PACKETS_PER_ID {
                buf.push(payload);
            }
        }
        None => {
            g.insert(id, RecvSlot::Pending(vec![payload]));
        }
    }
}

fn register_recv_id(
    map: &RecvMap,
    id: u16,
    addr: Socksaddr,
    tx: mpsc::Sender<(Socksaddr, Vec<u8>)>,
) {
    let mut g = map.lock();
    if let Some(RecvSlot::Pending(pending)) = g.remove(&id) {
        for pkt in pending {
            let _ = tx.try_send((addr.clone(), pkt));
        }
    }
    g.insert(id, RecvSlot::Ready { addr, tx });
}

fn parse_shadowquic_cc(raw: &str) -> Result<CongestionName, String> {
    match raw.trim() {
        "" | "bbr" => Ok(CongestionName::Bbr),
        "cubic" => Ok(CongestionName::Cubic),
        "new_reno" => Ok(CongestionName::NewReno),
        other => Err(format!(
            "unknown congestion_control: {other}, use bbr, cubic or new_reno"
        )),
    }
}

fn auth_digest(username: &str, password: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(username.as_bytes());
    h.update(password.as_bytes());
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn encode_socksaddr(addr: &Socksaddr) -> io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(32);
    match &addr.host {
        SocksHost::Empty => {
            buf.push(0x01);
            buf.extend_from_slice(&[0, 0, 0, 0]);
        }
        SocksHost::Ipv4(v4) => {
            buf.push(0x01);
            buf.extend_from_slice(&v4.octets());
        }
        SocksHost::Ipv6(v6) => {
            buf.push(0x04);
            buf.extend_from_slice(&v6.octets());
        }
        SocksHost::Fqdn(d) => {
            let b = d.as_bytes();
            if b.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "shadowquic domain exceeds 255 bytes",
                ));
            }
            buf.push(0x03);
            buf.push(b.len() as u8);
            buf.extend_from_slice(b);
        }
    }
    buf.extend_from_slice(&addr.port.to_be_bytes());
    Ok(buf)
}

async fn read_socksaddr<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Socksaddr> {
    let mut atyp = [0u8; 1];
    r.read_exact(&mut atyp).await?;
    let host = match atyp[0] {
        0x01 => {
            let mut b = [0u8; 4];
            r.read_exact(&mut b).await?;
            SocksHost::Ipv4(Ipv4Addr::from(b))
        }
        0x04 => {
            let mut b = [0u8; 16];
            r.read_exact(&mut b).await?;
            SocksHost::Ipv6(Ipv6Addr::from(b))
        }
        0x03 => {
            let mut len = [0u8; 1];
            r.read_exact(&mut len).await?;
            let mut b = vec![0u8; usize::from(len[0])];
            r.read_exact(&mut b).await?;
            let dom = String::from_utf8(b).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid shadowquic domain")
            })?;
            SocksHost::Fqdn(dom)
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown shadowquic atyp 0x{other:02x}"),
            ));
        }
    };
    let mut port = [0u8; 2];
    r.read_exact(&mut port).await?;
    Ok(Socksaddr {
        host,
        port: u16::from_be_bytes(port),
    })
}

async fn write_all_and_flush<W: AsyncWrite + Unpin>(w: &mut W, data: &[u8]) -> io::Result<()> {
    w.write_all(data).await?;
    w.flush().await
}

fn build_transport(congestion: CongestionName, idle_timeout: Duration) -> Arc<quinn::TransportConfig> {
    let mut transport = quinn::TransportConfig::default();
    transport.stream_receive_window(VarInt::from_u64(DEFAULT_STREAM_RECEIVE_WINDOW).unwrap());
    transport.receive_window(VarInt::from_u64(DEFAULT_CONN_RECEIVE_WINDOW).unwrap());
    transport.max_idle_timeout(Some(idle_timeout.try_into().unwrap()));
    transport.max_concurrent_uni_streams(VarInt::from_u32(1024));
    transport.datagram_receive_buffer_size(Some(1024 * 1024));
    transport.datagram_send_buffer_size(1024 * 1024);
    congestion.apply(&mut transport);
    Arc::new(transport)
}

/// ShadowQUIC accepts the site's JLS-camouflaged TLS 1.3 handshake without CA pinning.
#[derive(Debug)]
struct ShadowQuicSkipCertVerifier;

impl rustls::client::danger::ServerCertVerifier for ShadowQuicSkipCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls_pki_types::CertificateDer<'_>,
        _intermediates: &[rustls_pki_types::CertificateDer<'_>],
        _server_name: &rustls_pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls_pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls_pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::ED25519,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA512,
        ]
    }
}

struct ShadowQuicClientSession {
    endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    socket: Arc<QuicPacketSocket>,
    next_id: AtomicU16,
    recv_map: Arc<RecvMap>,
}

impl ShadowQuicClientSession {
    fn is_closed(&self) -> bool {
        self.conn.close_reason().is_some()
    }

    fn alloc_id(&self) -> u16 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    fn close(&self) {
        self.conn.close(0u32.into(), b"close");
        self.endpoint.close(0u32.into(), b"close");
        self.socket.close();
    }
}

struct ShadowQuicPacketConn {
    session: Arc<ShadowQuicClientSession>,
    udp_over_stream: bool,
    control_write: AsyncMutex<quinn::SendStream>,
    send_ids: Mutex<HashMap<Socksaddr, u16>>,
    send_streams: AsyncMutex<HashMap<Socksaddr, quinn::SendStream>>,
    rx: AsyncMutex<mpsc::Receiver<(Socksaddr, Vec<u8>)>>,
    local_addr: Socksaddr,
    closed: AtomicBool,
    cancel: CancelToken,
}

#[async_trait]
impl AsyncPacketConn for ShadowQuicPacketConn {
    async fn read_packet(&self, buf: &mut PacketBuf) -> io::Result<Socksaddr> {
        let mut rx = self.rx.lock().await;
        tokio::select! {
            biased;
            _ = self.cancel.cancelled() => Err(io::Error::new(io::ErrorKind::BrokenPipe, "shadowquic udp closed")),
            item = rx.recv() => {
                let Some((src, data)) = item else {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "shadowquic udp closed"));
                };
                *buf = PacketBuf::from_slice_with_headroom(0, &data, 0);
                Ok(src)
            }
        }
    }

    async fn write_packet(&self, packet: PacketBuf, destination: &Socksaddr) -> io::Result<()> {
        if self.closed.load(Ordering::Acquire) || self.cancel.is_cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "shadowquic udp closed",
            ));
        }
        let payload = PacketBuf::bytes(&packet);
        if payload.len() > MAX_UDP_PACKET_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "shadowquic udp datagram too large",
            ));
        }

        let (id, is_new) = {
            let mut map = self.send_ids.lock();
            if let Some(&existing) = map.get(destination) {
                (existing, false)
            } else {
                let id = self.session.alloc_id();
                map.insert(destination.clone(), id);
                (id, true)
            }
        };
        if is_new {
            let mut ctrl_entry = Vec::with_capacity(32);
            ctrl_entry.extend_from_slice(&id.to_be_bytes());
            ctrl_entry.extend_from_slice(&encode_socksaddr(destination)?);
            let mut w = self.control_write.lock().await;
            write_all_and_flush(&mut *w, &ctrl_entry).await?;
        }

        if self.udp_over_stream {
            let mut streams = self.send_streams.lock().await;
            if let Some(stream) = streams.get_mut(destination) {
                let mut frame = Vec::with_capacity(2 + payload.len());
                frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                frame.extend_from_slice(payload);
                if let Err(e) = stream.write_all(&frame).await {
                    streams.remove(destination);
                    return Err(io::Error::other(e.to_string()));
                }
            } else {
                let mut stream = self
                    .session
                    .conn
                    .open_uni()
                    .await
                    .map_err(|e| io::Error::other(e.to_string()))?;
                let mut frame = Vec::with_capacity(4 + payload.len());
                frame.extend_from_slice(&id.to_be_bytes());
                frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                frame.extend_from_slice(payload);
                stream
                    .write_all(&frame)
                    .await
                    .map_err(|e| io::Error::other(e.to_string()))?;
                streams.insert(destination.clone(), stream);
            }
        } else {
            let mut dg = Vec::with_capacity(2 + payload.len());
            dg.extend_from_slice(&id.to_be_bytes());
            dg.extend_from_slice(payload);
            self.session
                .conn
                .send_datagram(Bytes::from(dg))
                .map_err(|e| io::Error::other(e.to_string()))?;
        }
        Ok(())
    }

    fn local_addr(&self) -> io::Result<Socksaddr> {
        Ok(self.local_addr.clone())
    }

    async fn close(&self) -> io::Result<()> {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.cancel.cancel();
            let _ = self.control_write.lock().await.finish();
            for (_, mut s) in self.send_streams.lock().await.drain() {
                let _ = s.finish();
            }
        }
        Ok(())
    }
}

pub struct ShadowQUICOutbound {
    tag: String,
    networks: Vec<String>,
    deps: Vec<String>,
    dialer: Arc<dyn Dialer>,
    server: Socksaddr,
    server_name: String,
    alpn: Vec<Vec<u8>>,
    username: String,
    password: String,
    congestion: CongestionName,
    udp_over_stream: bool,
    zero_rtt: bool,
    parent_cancel: CancelToken,
    session: AsyncMutex<Option<Arc<ShadowQuicClientSession>>>,
}

impl ShadowQUICOutbound {
    pub fn from_options(
        tag: String,
        opts: &ShadowQUICOutboundOptions,
        ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        if opts.server.server.trim().is_empty() || opts.server.server_port == 0 {
            return Err("shadowquic: missing server address or port".into());
        }
        if opts.username.is_empty() {
            return Err("shadowquic: missing username".into());
        }
        if opts.password.is_empty() {
            return Err("shadowquic: missing password".into());
        }
        let congestion = parse_shadowquic_cc(&opts.congestion_control)?;
        let dialer = build_dialer(
            &opts.dialer,
            Some(Arc::clone(&ctx.outbound_manager)),
            Some(ctx.dns_manager()),
        )?;
        let deps = if opts.dialer.detour.is_empty() {
            Vec::new()
        } else {
            vec![opts.dialer.detour.clone()]
        };
        let networks = crate::context::default_networks(&opts.network);
        let server_name = if opts.server_name.trim().is_empty() {
            opts.server.server.trim().to_string()
        } else {
            opts.server_name.trim().to_string()
        };
        let alpn: Vec<Vec<u8>> = if opts.alpn.is_empty() {
            vec![b"h3".to_vec()]
        } else {
            opts.alpn.iter().map(|s| s.as_bytes().to_vec()).collect()
        };
        let server = if let Ok(ip) = opts.server.server.trim().parse::<IpAddr>() {
            Socksaddr::from_ip(ip, opts.server.server_port)
        } else {
            Socksaddr {
                host: SocksHost::Fqdn(opts.server.server.trim().to_string()),
                port: opts.server.server_port,
            }
        };
        Ok(Arc::new(Self {
            tag,
            networks,
            deps,
            dialer,
            server,
            server_name,
            alpn,
            username: opts.username.clone(),
            password: opts.password.clone(),
            congestion,
            udp_over_stream: opts.udp_over_stream,
            zero_rtt: opts.zero_rtt_handshake,
            parent_cancel: CancelToken::new(),
            session: AsyncMutex::new(None),
        }))
    }

    async fn get_session(&self, cancel: &CancelToken) -> io::Result<Arc<ShadowQuicClientSession>> {
        let mut guard = self.session.lock().await;
        if let Some(ref s) = *guard {
            if !s.is_closed() {
                return Ok(Arc::clone(s));
            }
        }

        let raw_pkt = self.dialer.listen_packet(cancel, &self.server).await?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| io::Error::other(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(ShadowQuicSkipCertVerifier))
            .with_no_client_auth();
        tls_cfg.alpn_protocols.clone_from(&self.alpn);
        tls_cfg.enable_early_data = self.zero_rtt;

        let transport = build_transport(self.congestion, DEFAULT_IDLE_TIMEOUT);
        let default_alpn = self.alpn.first().map(Vec::as_slice).unwrap_or(b"h3");
        let client_cfg = quinn_client_config(tls_cfg, default_alpn, transport)?;

        let socket = QuicPacketSocket::new(
            &self.parent_cancel,
            raw_pkt,
            Some(self.server.clone()),
            None,
            None,
        );
        let remote_sa = socket.remote_socket_addr_for(&self.server);
        let mut endpoint = Arc::clone(&socket).into_endpoint(EndpointConfig::default(), None)?;
        endpoint.set_default_client_config(client_cfg);

        let connecting = endpoint
            .connect(remote_sa, &self.server_name)
            .map_err(|e| io::Error::other(e.to_string()))?;
        let conn = tokio::select! {
            _ = cancel.cancelled() => {
                socket.close();
                return Err(io::Error::new(io::ErrorKind::Interrupted, "shadowquic connect cancelled"));
            }
            res = connecting => res.map_err(|e| {
                socket.close();
                io::Error::other(format!("shadowquic quic handshake: {e}"))
            })?,
        };

        let mut auth_stream = conn
            .open_uni()
            .await
            .map_err(|e| io::Error::other(format!("shadowquic open auth stream: {e}")))?;
        let digest = auth_digest(&self.username, &self.password);
        let mut auth_buf = [0u8; 33];
        auth_buf[0] = CMD_AUTH;
        auth_buf[1..].copy_from_slice(&digest);
        auth_stream
            .write_all(&auth_buf)
            .await
            .map_err(|e| io::Error::other(format!("shadowquic write auth: {e}")))?;
        let _ = auth_stream.finish();

        let recv_map: Arc<RecvMap> = Arc::new(Mutex::new(HashMap::new()));

        {
            let c = conn.clone();
            let rmap = Arc::clone(&recv_map);
            tokio::spawn(async move {
                while let Ok(dg) = c.read_datagram().await {
                    if dg.len() < 2 {
                        continue;
                    }
                    let id = u16::from_be_bytes([dg[0], dg[1]]);
                    dispatch_incoming_udp(&rmap, id, dg[2..].to_vec());
                }
            });
        }
        {
            let c = conn.clone();
            let rmap = Arc::clone(&recv_map);
            tokio::spawn(async move {
                while let Ok(mut uni) = c.accept_uni().await {
                    let rmap_cl = Arc::clone(&rmap);
                    tokio::spawn(async move {
                        let mut id_b = [0u8; 2];
                        if uni.read_exact(&mut id_b).await.is_err() {
                            return;
                        }
                        let id = u16::from_be_bytes(id_b);
                        loop {
                            let mut len_b = [0u8; 2];
                            if uni.read_exact(&mut len_b).await.is_err() {
                                break;
                            }
                            let len = usize::from(u16::from_be_bytes(len_b));
                            let mut payload = vec![0u8; len];
                            if uni.read_exact(&mut payload).await.is_err() {
                                break;
                            }
                            dispatch_incoming_udp(&rmap_cl, id, payload);
                        }
                    });
                }
            });
        }

        let session = Arc::new(ShadowQuicClientSession {
            endpoint,
            conn,
            socket,
            next_id: AtomicU16::new(1),
            recv_map,
        });
        *guard = Some(Arc::clone(&session));
        Ok(session)
    }
}

#[async_trait]
impl Dialer for ShadowQUICOutbound {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        let session = self.get_session(cancel).await?;
        let (mut send, recv) = session
            .conn
            .open_bi()
            .await
            .map_err(|e| io::Error::other(e.to_string()))?;
        let mut hdr = Vec::with_capacity(32);
        hdr.push(CMD_TCP_CONNECT);
        hdr.extend_from_slice(&encode_socksaddr(destination)?);
        send.write_all(&hdr)
            .await
            .map_err(|e| io::Error::other(e.to_string()))?;
        let local = Socksaddr::from_socket_addr(
            session
                .endpoint
                .local_addr()
                .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0))),
        );
        let remote = Socksaddr::from_socket_addr(session.conn.remote_address());
        Ok(Box::new(QuicBiStream::new(send, recv, local, remote, None)))
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        _destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        let session = self.get_session(cancel).await?;
        let (mut send, mut recv) = session
            .conn
            .open_bi()
            .await
            .map_err(|e| io::Error::other(e.to_string()))?;
        let cmd = if self.udp_over_stream {
            CMD_UDP_STREAM
        } else {
            CMD_UDP_DATAGRAM
        };
        let mut hdr = vec![cmd];
        hdr.extend_from_slice(&encode_socksaddr(&Socksaddr::from_ip(
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            0,
        ))?);
        send.write_all(&hdr)
            .await
            .map_err(|e| io::Error::other(e.to_string()))?;

        let (tx, rx) = mpsc::channel::<(Socksaddr, Vec<u8>)>(128);
        let assoc_cancel = CancelToken::new();
        let recv_map = Arc::clone(&session.recv_map);
        let cancel_cl = assoc_cancel.clone();
        tokio::spawn(async move {
            let mut my_ids = Vec::new();
            loop {
                let mut id_b = [0u8; 2];
                let rd = tokio::select! {
                    _ = cancel_cl.cancelled() => break,
                    r = recv.read_exact(&mut id_b) => r,
                };
                if rd.is_err() {
                    break;
                }
                let id = u16::from_be_bytes(id_b);
                let Ok(addr) = read_socksaddr(&mut recv).await else {
                    break;
                };
                register_recv_id(&recv_map, id, addr, tx.clone());
                my_ids.push(id);
            }
            let mut g = recv_map.lock();
            for id in my_ids {
                g.remove(&id);
            }
        });

        let local_addr = Socksaddr::from_socket_addr(
            session
                .endpoint
                .local_addr()
                .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0))),
        );
        Ok(Arc::new(ShadowQuicPacketConn {
            session,
            udp_over_stream: self.udp_over_stream,
            control_write: AsyncMutex::new(send),
            send_ids: Mutex::new(HashMap::new()),
            send_streams: AsyncMutex::new(HashMap::new()),
            rx: AsyncMutex::new(rx),
            local_addr,
            closed: AtomicBool::new(false),
            cancel: assoc_cancel,
        }))
    }
}

#[async_trait]
impl Lifecycle for ShadowQUICOutbound {
    async fn close(&self) -> io::Result<()> {
        self.parent_cancel.cancel();
        if let Some(s) = self.session.lock().await.take() {
            s.close();
        }
        Ok(())
    }
}

#[async_trait]
impl Outbound for ShadowQUICOutbound {
    fn outbound_type(&self) -> &str {
        TYPE_SHADOWQUIC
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
// ShadowQUIC Inbound
// ============================================================================

struct ServerPacketRelay {
    conn: quinn::Connection,
    udp_over_stream: bool,
    control_write: AsyncMutex<quinn::SendStream>,
    send_ids: Mutex<HashMap<Socksaddr, u16>>,
    send_streams: AsyncMutex<HashMap<Socksaddr, quinn::SendStream>>,
    next_id: Arc<AtomicU16>,
    rx: AsyncMutex<mpsc::Receiver<(Socksaddr, Vec<u8>)>>,
    local_addr: Socksaddr,
    cancel: CancelToken,
}

#[async_trait]
impl AsyncPacketConn for ServerPacketRelay {
    async fn read_packet(&self, buf: &mut PacketBuf) -> io::Result<Socksaddr> {
        let mut rx = self.rx.lock().await;
        tokio::select! {
            biased;
            _ = self.cancel.cancelled() => Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed")),
            item = rx.recv() => {
                let Some((dest, data)) = item else {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "closed"));
                };
                *buf = PacketBuf::from_slice_with_headroom(0, &data, 0);
                Ok(dest)
            }
        }
    }

    async fn write_packet(&self, packet: PacketBuf, destination: &Socksaddr) -> io::Result<()> {
        let payload = PacketBuf::bytes(&packet);
        let (id, is_new) = {
            let mut map = self.send_ids.lock();
            if let Some(&existing) = map.get(destination) {
                (existing, false)
            } else {
                let id = self.next_id.fetch_add(1, Ordering::Relaxed);
                map.insert(destination.clone(), id);
                (id, true)
            }
        };
        if is_new {
            let mut ctrl = Vec::with_capacity(32);
            ctrl.extend_from_slice(&id.to_be_bytes());
            ctrl.extend_from_slice(&encode_socksaddr(destination)?);
            let mut w = self.control_write.lock().await;
            write_all_and_flush(&mut *w, &ctrl).await?;
        }
        if self.udp_over_stream {
            let mut streams = self.send_streams.lock().await;
            if let Some(s) = streams.get_mut(destination) {
                let mut f = Vec::with_capacity(2 + payload.len());
                f.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                f.extend_from_slice(payload);
                s.write_all(&f)
                    .await
                    .map_err(|e| io::Error::other(e.to_string()))?;
            } else {
                let mut s = self
                    .conn
                    .open_uni()
                    .await
                    .map_err(|e| io::Error::other(e.to_string()))?;
                let mut f = Vec::with_capacity(4 + payload.len());
                f.extend_from_slice(&id.to_be_bytes());
                f.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                f.extend_from_slice(payload);
                s.write_all(&f)
                    .await
                    .map_err(|e| io::Error::other(e.to_string()))?;
                streams.insert(destination.clone(), s);
            }
        } else {
            let mut dg = Vec::with_capacity(2 + payload.len());
            dg.extend_from_slice(&id.to_be_bytes());
            dg.extend_from_slice(payload);
            self.conn
                .send_datagram(Bytes::from(dg))
                .map_err(|e| io::Error::other(e.to_string()))?;
        }
        Ok(())
    }

    fn local_addr(&self) -> io::Result<Socksaddr> {
        Ok(self.local_addr.clone())
    }

    async fn close(&self) -> io::Result<()> {
        self.cancel.cancel();
        let _ = self.control_write.lock().await.finish();
        Ok(())
    }
}

pub struct ShadowQUICService {
    users: Arc<HashMap<[u8; 32], String>>,
    congestion: CongestionName,
    alpn: Vec<Vec<u8>>,
    idle_timeout: Duration,
    jls_sni: String,
    handler: Arc<dyn QuicServerHandler<String>>,
    cancel: CancelToken,
    socket: Mutex<Option<Arc<QuicPacketSocket>>>,
    endpoint: Mutex<Option<quinn::Endpoint>>,
}

impl ShadowQUICService {
    pub fn start(self: &Arc<Self>, raw_pkt: ArcPacketConn) -> io::Result<SocketAddr> {
        let cert = rcgen::generate_simple_self_signed(vec![self.jls_sni.clone()])
            .map_err(|e| io::Error::other(e.to_string()))?;
        let cert_der = rustls_pki_types::CertificateDer::from(cert.cert.der().to_vec());
        let key_der = rustls_pki_types::PrivateKeyDer::Pkcs8(
            rustls_pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()),
        );
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| io::Error::other(e.to_string()))?
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .map_err(|e| io::Error::other(e.to_string()))?;
        tls_cfg.alpn_protocols.clone_from(&self.alpn);

        let transport = build_transport(self.congestion, self.idle_timeout);
        let default_alpn = self.alpn.first().map(Vec::as_slice).unwrap_or(b"h3");
        let srv_cfg = quinn_server_config(tls_cfg, default_alpn, transport)?;

        let local_sa = raw_pkt
            .local_addr()?
            .socket_addr()
            .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 0)));
        let qsock = QuicPacketSocket::new(&self.cancel, raw_pkt, None, None, None);
        let endpoint = Arc::clone(&qsock).into_endpoint(EndpointConfig::default(), Some(srv_cfg))?;
        *self.socket.lock() = Some(qsock);
        *self.endpoint.lock() = Some(endpoint.clone());

        let cancel = self.cancel.clone();
        let users = Arc::clone(&self.users);
        let handler = Arc::clone(&self.handler);

        tokio::spawn(async move {
            loop {
                let incoming = tokio::select! {
                    _ = cancel.cancelled() => break,
                    inc = endpoint.accept() => match inc {
                        Some(i) => i,
                        None => break,
                    }
                };
                let users_cl = Arc::clone(&users);
                let handler_cl = Arc::clone(&handler);
                let c_cl = cancel.child();
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else { return };
                    let auth_user = match tokio::time::timeout(
                        Duration::from_secs(5),
                        conn.accept_uni(),
                    )
                    .await
                    {
                        Ok(Ok(mut uni)) => {
                            let mut hdr = [0u8; 33];
                            if uni.read_exact(&mut hdr).await.is_ok() && hdr[0] == CMD_AUTH {
                                let mut digest = [0u8; 32];
                                digest.copy_from_slice(&hdr[1..]);
                                users_cl.get(&digest).cloned()
                            } else {
                                None
                            }
                        }
                        _ => None,
                    };
                    let Some(user) = auth_user else {
                        conn.close(0u32.into(), b"unauthorized");
                        return;
                    };
                    handle_authenticated_server_conn(conn, user, handler_cl, c_cl).await;
                });
            }
        });
        Ok(local_sa)
    }

    pub fn close(&self) {
        self.cancel.cancel();
        if let Some(ep) = self.endpoint.lock().take() {
            ep.close(0u32.into(), b"close");
        }
        if let Some(s) = self.socket.lock().take() {
            s.close();
        }
    }
}

pub struct ShadowQUICInbound {
    tag: String,
    listen: sing_box_option::protocol::ListenOptions,
    svc: Arc<ShadowQUICService>,
}

impl ShadowQUICInbound {
    pub fn from_options(
        tag: String,
        opts: ShadowQUICInboundOptions,
        ctx: ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        if opts.users.is_empty() {
            return Err("shadowquic inbound: missing users".into());
        }
        if opts.jls_upstream.address.trim().is_empty() {
            return Err("shadowquic inbound: missing jls_upstream.address".into());
        }
        let congestion = parse_shadowquic_cc(&opts.congestion_control)?;
        let mut users = HashMap::new();
        for u in &opts.users {
            if u.username.is_empty() || u.password.is_empty() {
                return Err("shadowquic inbound: user missing username or password".into());
            }
            users.insert(auth_digest(&u.username, &u.password), u.username.clone());
        }
        let alpn: Vec<Vec<u8>> = if opts.alpn.is_empty() {
            vec![b"h3".to_vec()]
        } else {
            opts.alpn.iter().map(|s| s.as_bytes().to_vec()).collect()
        };
        let idle_timeout = opts
            .idle_timeout
            .as_duration()
            .filter(|d| !d.is_zero())
            .unwrap_or(DEFAULT_IDLE_TIMEOUT);
        let jls_sni = if !opts.jls_upstream.server_name.is_empty() {
            opts.jls_upstream.server_name.clone()
        } else {
            opts.jls_upstream
                .address
                .split(':')
                .next()
                .unwrap_or("localhost")
                .to_string()
        };
        let handler: Arc<dyn QuicServerHandler<String>> = Arc::new(QuicInboundRouterDispatch {
            in_type: TYPE_SHADOWQUIC,
            tag: tag.clone(),
            ctx,
        });
        let svc = Arc::new(ShadowQUICService {
            users: Arc::new(users),
            congestion,
            alpn,
            idle_timeout,
            jls_sni,
            handler,
            cancel: CancelToken::new(),
            socket: Mutex::new(None),
            endpoint: Mutex::new(None),
        });
        Ok(Arc::new(Self {
            tag,
            listen: opts.listen,
            svc,
        }))
    }
}

#[async_trait]
impl Lifecycle for ShadowQUICInbound {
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

async fn handle_authenticated_server_conn(
    conn: quinn::Connection,
    user: String,
    handler: Arc<dyn QuicServerHandler<String>>,
    cancel: CancelToken,
) {
    let source = Socksaddr::from_socket_addr(conn.remote_address());
    let recv_map: Arc<RecvMap> = Arc::new(Mutex::new(HashMap::new()));
    let next_id = Arc::new(AtomicU16::new(1));

    {
        let c = conn.clone();
        let rmap = Arc::clone(&recv_map);
        tokio::spawn(async move {
            while let Ok(dg) = c.read_datagram().await {
                if dg.len() < 2 {
                    continue;
                }
                    let id = u16::from_be_bytes([dg[0], dg[1]]);
                    dispatch_incoming_udp(&rmap, id, dg[2..].to_vec());
            }
        });
    }
    {
        let c = conn.clone();
        let rmap = Arc::clone(&recv_map);
        tokio::spawn(async move {
            while let Ok(mut uni) = c.accept_uni().await {
                let rmap_cl = Arc::clone(&rmap);
                tokio::spawn(async move {
                    let mut id_b = [0u8; 2];
                    if uni.read_exact(&mut id_b).await.is_err() {
                        return;
                    }
                    let id = u16::from_be_bytes(id_b);
                    loop {
                        let mut len_b = [0u8; 2];
                        if uni.read_exact(&mut len_b).await.is_err() {
                            break;
                        }
                        let len = usize::from(u16::from_be_bytes(len_b));
                        let mut payload = vec![0u8; len];
                        if uni.read_exact(&mut payload).await.is_err() {
                            break;
                        }
                        dispatch_incoming_udp(&rmap_cl, id, payload);
                    }
                });
            }
        });
    }

    loop {
        let accepted = tokio::select! {
            _ = cancel.cancelled() => break,
            r = conn.accept_bi() => match r {
                Ok(pair) => pair,
                Err(_) => break,
            }
        };
        let (send, mut recv) = accepted;
        let conn_cl = conn.clone();
        let user_cl = user.clone();
        let handler_cl = Arc::clone(&handler);
        let src_cl = source.clone();
        let rmap_cl = Arc::clone(&recv_map);
        let next_id_cl = Arc::clone(&next_id);
        let c_cl = cancel.child();
        tokio::spawn(async move {
            let mut cmd = [0u8; 1];
            if recv.read_exact(&mut cmd).await.is_err() {
                return;
            }
            let Ok(dest) = read_socksaddr(&mut recv).await else {
                return;
            };
            match cmd[0] {
                CMD_TCP_CONNECT => {
                    let local = Socksaddr::from_socket_addr(SocketAddr::from(([0, 0, 0, 0], 0)));
                    let stream: BoxStream =
                        Box::new(QuicBiStream::new(send, recv, local, src_cl.clone(), None));
                    let _ = handler_cl
                        .on_tcp_stream(c_cl, stream, src_cl, dest, Some(user_cl))
                        .await;
                }
                CMD_UDP_DATAGRAM | CMD_UDP_STREAM => {
                    let udp_over_stream = cmd[0] == CMD_UDP_STREAM;
                    let (tx, rx) = mpsc::channel::<(Socksaddr, Vec<u8>)>(128);
                    let assoc_cancel = c_cl.child();

                    let mut id_b = [0u8; 2];
                    if recv.read_exact(&mut id_b).await.is_err() {
                        return;
                    }
                    let first_id = u16::from_be_bytes(id_b);
                    let Ok(first_dest) = read_socksaddr(&mut recv).await else {
                        return;
                    };
                    register_recv_id(&rmap_cl, first_id, first_dest.clone(), tx.clone());

                    let rmap_reader = Arc::clone(&rmap_cl);
                    let tx_reader = tx.clone();
                    let assoc_cancel_cl = assoc_cancel.clone();
                    tokio::spawn(async move {
                        let mut my_ids = vec![first_id];
                        loop {
                            let mut id_b = [0u8; 2];
                            let rd = tokio::select! {
                                _ = assoc_cancel_cl.cancelled() => break,
                                r = recv.read_exact(&mut id_b) => r,
                            };
                            if rd.is_err() {
                                break;
                            }
                            let id = u16::from_be_bytes(id_b);
                            let Ok(addr) = read_socksaddr(&mut recv).await else {
                                break;
                            };
                            register_recv_id(&rmap_reader, id, addr, tx_reader.clone());
                            my_ids.push(id);
                        }
                        let mut g = rmap_reader.lock();
                        for id in my_ids {
                            g.remove(&id);
                        }
                    });

                    let relay: ArcPacketConn = Arc::new(ServerPacketRelay {
                        conn: conn_cl,
                        udp_over_stream,
                        control_write: AsyncMutex::new(send),
                        send_ids: Mutex::new(HashMap::new()),
                        send_streams: AsyncMutex::new(HashMap::new()),
                        next_id: next_id_cl,
                        rx: AsyncMutex::new(rx),
                        local_addr: src_cl.clone(),
                        cancel: assoc_cancel,
                    });
                    handler_cl
                        .on_udp_session(c_cl, relay, src_cl, first_dest, Some(user_cl))
                        .await;
                }
                _ => {}
            }
        });
    }
}

#[async_trait]
impl Inbound for ShadowQUICInbound {
    fn inbound_type(&self) -> &str {
        TYPE_SHADOWQUIC
    }
    fn tag(&self) -> &str {
        &self.tag
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UdpSocket;

    struct EchoQuicHandler;

    #[async_trait]
    impl QuicServerHandler<String> for EchoQuicHandler {
        async fn on_tcp_stream(
            &self,
            _cancel: CancelToken,
            mut stream: BoxStream,
            _source: Socksaddr,
            _destination: Socksaddr,
            user: Option<String>,
        ) -> io::Result<()> {
            assert_eq!(user.as_deref(), Some("alice"));
            let mut buf = [0u8; 1024];
            while let Ok(n) = stream.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                stream.write_all(&buf[..n]).await?;
                stream.flush().await?;
            }
            Ok(())
        }

        async fn on_udp_session(
            &self,
            _cancel: CancelToken,
            conn: ArcPacketConn,
            _source: Socksaddr,
            _destination: Socksaddr,
            user: Option<String>,
        ) {
            assert_eq!(user.as_deref(), Some("alice"));
            loop {
                let mut buf = PacketBuf::with_size(2048);
                match conn.read_packet(&mut buf).await {
                    Ok(dst) => {
                        let mut reply = Vec::from(b"sq:".as_slice());
                        reply.extend_from_slice(PacketBuf::bytes(&buf));
                        if conn
                            .write_packet(PacketBuf::from_slice_with_headroom(0, &reply, 0), &dst)
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    }

    #[tokio::test]
    async fn test_shadowquic_tcp_udp_datagram_and_stream_and_auth_rejection() {
        let mut users = HashMap::new();
        users.insert(auth_digest("alice", "secret-password"), "alice".to_string());
        let svc = Arc::new(ShadowQUICService {
            users: Arc::new(users),
            congestion: CongestionName::Cubic,
            alpn: vec![b"h3".to_vec()],
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            jls_sni: "example.com".into(),
            handler: Arc::new(EchoQuicHandler),
            cancel: CancelToken::new(),
            socket: Mutex::new(None),
            endpoint: Mutex::new(None),
        });
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = svc.start(Arc::new(udp)).unwrap();
        let cancel = CancelToken::new();

        for udp_over_stream in [false, true] {
            let ob = Arc::new(ShadowQUICOutbound {
                tag: "sq-out".into(),
                networks: vec!["tcp".into(), "udp".into()],
                deps: Vec::new(),
                dialer: Arc::new(sing::SystemDialer::default()),
                server: Socksaddr::from_socket_addr(srv_addr),
                server_name: "example.com".into(),
                alpn: vec![b"h3".to_vec()],
                username: "alice".into(),
                password: "secret-password".into(),
                congestion: CongestionName::NewReno,
                udp_over_stream,
                zero_rtt: false,
                parent_cancel: CancelToken::new(),
                session: AsyncMutex::new(None),
            });

            // TCP echo
            let mut s = ob
                .dial_stream(&cancel, &Socksaddr::from_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443))
                .await
                .expect("dial tcp");
            s.write_all(b"hello-shadowquic").await.unwrap();
            let mut resp = [0u8; 16];
            s.read_exact(&mut resp).await.unwrap();
            assert_eq!(&resp, b"hello-shadowquic");

            // UDP echo (both datagram & stream modes)
            let target = Socksaddr::from_ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53);
            let pc = ob.listen_packet(&cancel, &target).await.expect("listen udp");
            pc.write_packet(
                PacketBuf::from_slice_with_headroom(0, b"udp-ping", 0),
                &target,
            )
            .await
            .unwrap();
            let mut rbuf = PacketBuf::with_size(2048);
            let from = tokio::time::timeout(Duration::from_secs(5), pc.read_packet(&mut rbuf))
                .await
                .expect("udp reply timeout")
                .expect("udp read");
            assert_eq!(from, target);
            assert_eq!(PacketBuf::bytes(&rbuf), b"sq:udp-ping");
            pc.close().await.unwrap();
            ob.close().await.unwrap();
        }

        // Wrong password must be rejected
        let bad_ob = Arc::new(ShadowQUICOutbound {
            tag: "sq-bad".into(),
            networks: vec!["tcp".into(), "udp".into()],
            deps: Vec::new(),
            dialer: Arc::new(sing::SystemDialer::default()),
            server: Socksaddr::from_socket_addr(srv_addr),
            server_name: "example.com".into(),
            alpn: vec![b"h3".to_vec()],
            username: "alice".into(),
            password: "wrong-password".into(),
            congestion: CongestionName::Bbr,
            udp_over_stream: false,
            zero_rtt: false,
            parent_cancel: CancelToken::new(),
            session: AsyncMutex::new(None),
        });
        let res = tokio::time::timeout(Duration::from_secs(3), async {
            let mut s = bad_ob
                .dial_stream(&cancel, &Socksaddr::from_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443))
                .await?;
            s.write_all(b"nope").await?;
            let mut b = [0u8; 4];
            s.read_exact(&mut b).await?;
            Ok::<_, io::Error>(b)
        })
        .await;
        assert!(
            matches!(res, Ok(Err(_)) | Err(_)),
            "wrong password must not reach TCP target"
        );
        bad_ob.close().await.unwrap();
        svc.close();
    }
}
