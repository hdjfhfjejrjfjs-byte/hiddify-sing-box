//! Juicity QUIC proxy protocol (`protocol/juicity` + `transport/juicity` `625a85e6d` parity):
//! - TUIC-style RFC 5705 `export_keying_material` authentication (`version = 0, cmd = 0`);
//! - `pinned_certchain_sha256` full certificate chain SHA-256 fold verification (base64/hex);
//! - Automatic overflow QUIC connections on stream limit + 10s keep-alive + BBR/Cubic/NewReno;
//! - TCP and framed-stream UDP over bidirectional QUIC streams (`NetworkTCP = 1`, `NetworkUDP = 3`);
//! - Optional `underlay` UDP (`chacha20-poly1305` + `HKDF-SHA1("juicity-reused-info")`, zero-prefixed
//!   salt intercepted via `sing-quic::QuicPacketSocket`'s `PacketInterceptor`).

use std::collections::HashMap;
use std::hash::Hash;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::{
    STANDARD as BASE64_STD, STANDARD_NO_PAD as BASE64_STD_RAW, URL_SAFE as BASE64_URL,
    URL_SAFE_NO_PAD as BASE64_URL_RAW,
};
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};
use hkdf::Hkdf;
use parking_lot::{Mutex, RwLock};
use quinn::{EndpointConfig, VarInt};
use rand::RngCore;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use sing::{
    ArcPacketConn, AsyncPacketConn, AsyncStream, BoxStream, CancelToken, Dialer, PacketBuf,
    SocksHost, Socksaddr,
};
use sing_box_common::adapter::{Inbound, Lifecycle, Outbound, StartStage};
use sing_box_common::dialer::build_dialer;
use sing_box_option::constant::TYPE_JUICITY;
use sing_box_option::protocol::{JuicityInboundOptions, JuicityOutboundOptions};
use sing_quic::socket::{
    DEFAULT_CONN_RECEIVE_WINDOW, DEFAULT_MAX_IDLE_TIMEOUT, DEFAULT_STREAM_RECEIVE_WINDOW,
    PacketInterceptor,
};
use sing_quic::{
    CongestionName, QuicBiStream, QuicOptions, QuicPacketSocket, QuicServerHandler,
    quinn_client_config, quinn_server_config, wrap_quic_connection_error,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Mutex as AsyncMutex, Notify, mpsc};
use uuid::Uuid;

use crate::context::{ProtocolContext, bind_udp_socket, default_networks};
use crate::inbound::QuicInboundRouterDispatch;
use crate::outbound_core::{build_rustls_quic_client, build_rustls_quic_server, map_quic_options};

pub const JUICITY_VERSION: u8 = 0;
pub const JUICITY_CMD_AUTHENTICATE: u8 = 0;
pub const JUICITY_NETWORK_TCP: u8 = 1;
pub const JUICITY_NETWORK_UDP: u8 = 3;
pub const JUICITY_AUTHENTICATE_LEN: usize = 2 + 16 + 32;
pub const JUICITY_ALPN: &[u8] = b"h3";
pub const JUICITY_DEFAULT_KEEP_ALIVE: Duration = Duration::from_secs(10);
pub const JUICITY_DEFAULT_AUTH_TIMEOUT: Duration = Duration::from_secs(10);

const UNDERLAY_SALT_LEN: usize = 32;
const UNDERLAY_KEY_LEN: usize = 32;
const UNDERLAY_TAG_LEN: usize = 16;
const UNDERLAY_INFO: &[u8] = b"juicity-reused-info";
const UNDERLAY_MAX_SESSIONS: usize = 4096;
const UNDERLAY_QUEUE_LEN: usize = 256;
const UNDERLAY_SETUP_TIMEOUT: Duration = Duration::from_secs(10);
const UNDERLAY_HELLO_GAP: Duration = Duration::from_millis(10);
const UNDERLAY_FIRST_KEY_DELAY: Duration = Duration::from_millis(50);

// ============================================================================
// 1. Certificate Chain Hash & Pinned Verifier (`CertChainHash` / `DecodeCertChainHash`)
// ============================================================================

/// Computes Juicity's folded SHA-256 chain hash (`juicity-server generate-certchain-hash` parity):
/// `H(leaf)`, then for each subsequent cert `c`: `H(chain_hash || H(c))`.
pub fn cert_chain_hash(raw_certs: &[&[u8]]) -> Option<[u8; 32]> {
    let mut chain_hash: Option<[u8; 32]> = None;
    for raw_cert in raw_certs {
        let cert_hash: [u8; 32] = Sha256::digest(raw_cert).into();
        chain_hash = match chain_hash {
            None => Some(cert_hash),
            Some(prev) => {
                let mut hasher = Sha256::new();
                hasher.update(prev);
                hasher.update(cert_hash);
                Some(hasher.finalize().into())
            }
        };
    }
    chain_hash
}

/// Decodes `pinned_certchain_sha256` from hex, standard base64, or URL-safe base64 (padded or raw).
pub fn decode_cert_chain_hash(value: &str) -> Result<[u8; 32], String> {
    let trimmed = value.trim();
    let candidates = [
        hex::decode(trimmed).ok(),
        BASE64_URL.decode(trimmed).ok(),
        BASE64_STD.decode(trimmed).ok(),
        BASE64_URL_RAW.decode(trimmed).ok(),
        BASE64_STD_RAW.decode(trimmed).ok(),
    ];
    for raw in candidates.into_iter().flatten() {
        if raw.len() == 32 {
            let mut out = [0u8; 32];
            out.copy_from_slice(&raw);
            return Ok(out);
        }
    }
    Err("invalid pinned_certchain_sha256: expected a SHA-256 hash in base64 or hex".into())
}

#[derive(Debug)]
struct JuicityPinnedChainVerifier {
    expected: [u8; 32],
}

impl ServerCertVerifier for JuicityPinnedChainVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let mut raw_certs: Vec<&[u8]> = Vec::with_capacity(1 + intermediates.len());
        raw_certs.push(end_entity.as_ref());
        for c in intermediates {
            raw_certs.push(c.as_ref());
        }
        let Some(actual) = cert_chain_hash(&raw_certs) else {
            return Err(rustls::Error::General(
                "juicity: server sent empty certificate chain".into(),
            ));
        };
        if constant_time_eq(&actual, &self.expected) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(format!(
                "the server's certificate chain does not match pinned_certchain_sha256: its hash is {}",
                BASE64_URL.encode(actual)
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algs = rustls::crypto::ring::default_provider().signature_verification_algorithms;
        rustls::crypto::verify_tls12_signature(message, cert, dss, &algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algs = rustls::crypto::ring::default_provider().signature_verification_algorithms;
        rustls::crypto::verify_tls13_signature(message, cert, dss, &algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// ============================================================================
// 2. Wire Address Serializer (`0x01` IPv4, `0x04` IPv6, `0x03` FQDN — Trojan wire format)
// ============================================================================

fn juicity_write_addr<W: Write>(w: &mut W, addr: &Socksaddr) -> io::Result<()> {
    match &addr.host {
        SocksHost::Ipv4(v4) => {
            w.write_all(&[0x01])?;
            w.write_all(&v4.octets())?;
            w.write_all(&addr.port.to_be_bytes())
        }
        SocksHost::Ipv6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                w.write_all(&[0x01])?;
                w.write_all(&v4.octets())?;
                w.write_all(&addr.port.to_be_bytes())
            } else {
                w.write_all(&[0x04])?;
                w.write_all(&v6.octets())?;
                w.write_all(&addr.port.to_be_bytes())
            }
        }
        SocksHost::Fqdn(domain) => {
            if domain.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "juicity domain too long",
                ));
            }
            w.write_all(&[0x03, domain.len() as u8])?;
            w.write_all(domain.as_bytes())?;
            w.write_all(&addr.port.to_be_bytes())
        }
        SocksHost::Empty => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "juicity empty destination address",
        )),
    }
}

fn juicity_read_addr_sync<R: Read>(r: &mut R) -> io::Result<Socksaddr> {
    let mut atyp = [0u8; 1];
    r.read_exact(&mut atyp)?;
    match atyp[0] {
        0x01 => {
            let mut ip = [0u8; 4];
            let mut port = [0u8; 2];
            r.read_exact(&mut ip)?;
            r.read_exact(&mut port)?;
            Ok(Socksaddr::from_ipv4(
                Ipv4Addr::from(ip),
                u16::from_be_bytes(port),
            ))
        }
        0x04 => {
            let mut ip = [0u8; 16];
            let mut port = [0u8; 2];
            r.read_exact(&mut ip)?;
            r.read_exact(&mut port)?;
            let v6 = Ipv6Addr::from(ip);
            let p = u16::from_be_bytes(port);
            if let Some(v4) = v6.to_ipv4_mapped() {
                Ok(Socksaddr::from_ipv4(v4, p))
            } else {
                Ok(Socksaddr::from_ipv6(v6, p))
            }
        }
        0x03 => {
            let mut len = [0u8; 1];
            r.read_exact(&mut len)?;
            let mut domain = vec![0u8; usize::from(len[0])];
            r.read_exact(&mut domain)?;
            let mut port = [0u8; 2];
            r.read_exact(&mut port)?;
            let host = String::from_utf8(domain)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            Ok(Socksaddr::from_host_port(host, u16::from_be_bytes(port)))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unknown juicity address type: {other:#x}"),
        )),
    }
}

async fn juicity_read_addr_async<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Socksaddr> {
    let atyp = r.read_u8().await?;
    match atyp {
        0x01 => {
            let mut ip = [0u8; 4];
            r.read_exact(&mut ip).await?;
            let port = r.read_u16().await?;
            Ok(Socksaddr::from_ipv4(Ipv4Addr::from(ip), port))
        }
        0x04 => {
            let mut ip = [0u8; 16];
            r.read_exact(&mut ip).await?;
            let port = r.read_u16().await?;
            let v6 = Ipv6Addr::from(ip);
            // Reference juicity-server responds with IPv4-mapped IPv6 for IPv4; unmap automatically
            if let Some(v4) = v6.to_ipv4_mapped() {
                Ok(Socksaddr::from_ipv4(v4, port))
            } else {
                Ok(Socksaddr::from_ipv6(v6, port))
            }
        }
        0x03 => {
            let len = usize::from(r.read_u8().await?);
            let mut domain = vec![0u8; len];
            r.read_exact(&mut domain).await?;
            let port = r.read_u16().await?;
            let host = String::from_utf8(domain)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            Ok(Socksaddr::from_host_port(host, port))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unknown juicity address type: {other:#x}"),
        )),
    }
}

// ============================================================================
// 3. Underlay AEAD Crypto & Wire Helpers (`transport/juicity/h_underlay.go` parity)
// ============================================================================

/// Returns `true` when `b` is not a QUIC packet (QUIC fixed bit `0x40` unset).
pub fn is_underlay_packet(b: &[u8]) -> bool {
    !b.is_empty() && (b[0] & 0x40) == 0
}

pub fn new_underlay_salt() -> [u8; UNDERLAY_SALT_LEN] {
    let mut salt = [0u8; UNDERLAY_SALT_LEN];
    rand::thread_rng().fill_bytes(&mut salt[2..]);
    salt
}

fn underlay_cipher(key: &[u8], salt: &[u8]) -> io::Result<ChaCha20Poly1305> {
    let hk = Hkdf::<Sha1>::new(Some(salt), key);
    let mut subkey = [0u8; UNDERLAY_KEY_LEN];
    hk.expand(UNDERLAY_INFO, &mut subkey)
        .map_err(|_| io::Error::other("juicity underlay hkdf expand failed"))?;
    ChaCha20Poly1305::new_from_slice(&subkey)
        .map_err(|_| io::Error::other("juicity underlay key size invalid"))
}

pub fn underlay_seal(key: &[u8], salt: &[u8; UNDERLAY_SALT_LEN], payload: &[u8]) -> io::Result<Vec<u8>> {
    let cipher = underlay_cipher(key, salt)?;
    let nonce = Nonce::from_slice(&[0u8; 12]);
    let mut buf = Vec::with_capacity(UNDERLAY_SALT_LEN + payload.len() + UNDERLAY_TAG_LEN);
    buf.extend_from_slice(salt);
    buf.extend_from_slice(payload);
    let tag = cipher
        .encrypt_in_place_detached(nonce, b"", &mut buf[UNDERLAY_SALT_LEN..])
        .map_err(|_| io::Error::other("juicity underlay seal failed"))?;
    buf.extend_from_slice(tag.as_slice());
    Ok(buf)
}

pub fn underlay_open(key: &[u8], packet: &[u8]) -> io::Result<Vec<u8>> {
    if packet.len() < UNDERLAY_SALT_LEN + UNDERLAY_TAG_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short underlay packet",
        ));
    }
    let salt = &packet[..UNDERLAY_SALT_LEN];
    let cipher = underlay_cipher(key, salt)?;
    let nonce = Nonce::from_slice(&[0u8; 12]);
    let ct_end = packet.len() - UNDERLAY_TAG_LEN;
    let mut plain = packet[UNDERLAY_SALT_LEN..ct_end].to_vec();
    let tag = Tag::from_slice(&packet[ct_end..]);
    cipher
        .decrypt_in_place_detached(nonce, b"", &mut plain, tag)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "juicity underlay open failed"))?;
    Ok(plain)
}

#[derive(Clone)]
struct UnderlayAuth<U> {
    salt: [u8; UNDERLAY_SALT_LEN],
    key: [u8; UNDERLAY_KEY_LEN],
    destination: Socksaddr,
    user: Option<U>,
}

impl<U> UnderlayAuth<U> {
    fn encode(&self) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(UNDERLAY_SALT_LEN + UNDERLAY_KEY_LEN + 32);
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&self.key);
        juicity_write_addr(&mut out, &self.destination)?;
        Ok(out)
    }

    async fn read_async<R: AsyncRead + Unpin>(r: &mut R, user: Option<U>) -> io::Result<Self> {
        let mut head = [0u8; UNDERLAY_SALT_LEN + UNDERLAY_KEY_LEN];
        r.read_exact(&mut head).await?;
        let destination = juicity_read_addr_async(r).await?;
        let mut salt = [0u8; UNDERLAY_SALT_LEN];
        let mut key = [0u8; UNDERLAY_KEY_LEN];
        salt.copy_from_slice(&head[..UNDERLAY_SALT_LEN]);
        key.copy_from_slice(&head[UNDERLAY_SALT_LEN..]);
        Ok(Self {
            salt,
            key,
            destination,
            user,
        })
    }
}

// ============================================================================
// 4. Stream-framed UDP PacketConn (`transport/juicity/packet.go` parity)
// ============================================================================

struct JuicityStreamUdpConn {
    reader: AsyncMutex<tokio::io::ReadHalf<BoxStream>>,
    writer: AsyncMutex<tokio::io::WriteHalf<BoxStream>>,
    local: Socksaddr,
    closed: AtomicBool,
}

impl JuicityStreamUdpConn {
    fn new(stream: BoxStream, local: Socksaddr) -> Arc<Self> {
        let (rd, wr) = tokio::io::split(stream);
        Arc::new(Self {
            reader: AsyncMutex::new(rd),
            writer: AsyncMutex::new(wr),
            local,
            closed: AtomicBool::new(false),
        })
    }
}

#[async_trait]
impl AsyncPacketConn for JuicityStreamUdpConn {
    async fn read_packet(&self, buf: &mut PacketBuf) -> io::Result<Socksaddr> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "juicity udp stream closed",
            ));
        }
        let mut rd = self.reader.lock().await;
        let dest = juicity_read_addr_async(&mut *rd).await?;
        let len = usize::from(rd.read_u16().await?);
        if buf.free_len() < len {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "juicity udp read buffer too small",
            ));
        }
        rd.read_exact(buf.extend(len)).await?;
        Ok(dest)
    }

    async fn write_packet(&self, packet: PacketBuf, destination: &Socksaddr) -> io::Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "juicity udp stream closed",
            ));
        }
        let data = PacketBuf::bytes(&packet);
        if data.len() > usize::from(u16::MAX) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "juicity udp payload exceeds 65535 bytes",
            ));
        }
        let mut frame = Vec::with_capacity(32 + data.len());
        juicity_write_addr(&mut frame, destination)?;
        frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
        frame.extend_from_slice(data);
        let mut wr = self.writer.lock().await;
        wr.write_all(&frame).await?;
        wr.flush().await
    }

    fn local_addr(&self) -> io::Result<Socksaddr> {
        Ok(self.local.clone())
    }

    async fn close(&self) -> io::Result<()> {
        if !self.closed.swap(true, Ordering::AcqRel) {
            let mut wr = self.writer.lock().await;
            let _ = wr.shutdown().await;
        }
        Ok(())
    }
}

// ============================================================================
// 5. Juicity Client (`transport/juicity/client.go` + `h_underlay.go` client)
// ============================================================================

pub struct JuicityClientOptions {
    pub dialer: Arc<dyn Dialer>,
    pub server_address: Socksaddr,
    pub server_name: String,
    pub tls_config: rustls::ClientConfig,
    pub quic_options: QuicOptions,
    pub uuid: [u8; 16],
    pub password: String,
    pub congestion_control: String,
    pub underlay: bool,
}

struct JuicityClientConn {
    quic_conn: quinn::Connection,
    socket: Arc<QuicPacketSocket>,
    streams: AtomicUsize,
    overflow: bool,
    opened_any: AtomicBool,
    close_idle: Arc<AtomicBool>,
    closed: AtomicBool,
    auth_stream: AsyncMutex<Option<(quinn::SendStream, Instant, bool)>>,
}

impl JuicityClientConn {
    fn is_active(&self) -> bool {
        !self.closed.load(Ordering::Acquire) && self.quic_conn.close_reason().is_none()
    }

    fn acquire_stream(&self) -> bool {
        if !self.is_active() {
            return false;
        }
        self.streams.fetch_add(1, Ordering::AcqRel);
        true
    }

    fn release_stream(&self) {
        let prev = self.streams.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 && (self.overflow || self.close_idle.load(Ordering::Acquire)) {
            self.close_transport();
        }
    }

    fn close_transport(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.quic_conn.close(VarInt::from_u32(0), b"");
            self.socket.close();
        }
    }

    async fn write_underlay_auth(&self, cancel: &CancelToken, record: &[u8]) -> io::Result<()> {
        let mut guard = self.auth_stream.lock().await;
        let Some((ref mut stream, auth_sent, ref mut key_sent)) = *guard else {
            return Err(io::Error::other("juicity underlay authentication stream closed"));
        };
        if !*key_sent {
            let rtt_delay = self.quic_conn.rtt().saturating_mul(2);
            let delay = rtt_delay.max(UNDERLAY_FIRST_KEY_DELAY);
            if let Some(wait) = (auth_sent + delay).checked_duration_since(Instant::now()) {
                tokio::select! {
                    _ = cancel.cancelled() => {
                        return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
                    }
                    _ = tokio::time::sleep(wait) => {}
                }
            }
            *key_sent = true;
        }
        stream
            .write_all(record)
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
        Ok(())
    }
}

struct JuicityClientStream {
    inner: QuicBiStream,
    parent: Arc<JuicityClientConn>,
    header: Option<Vec<u8>>,
    header_pos: usize,
    released: bool,
}

impl JuicityClientStream {
    fn new(
        send: quinn::SendStream,
        recv: quinn::RecvStream,
        parent: Arc<JuicityClientConn>,
        network: u8,
        destination: &Socksaddr,
    ) -> io::Result<Self> {
        let mut hdr = Vec::with_capacity(32);
        hdr.push(network);
        juicity_write_addr(&mut hdr, destination)?;
        Ok(Self {
            inner: QuicBiStream::new(send, recv, Socksaddr::empty(), destination.clone(), None),
            parent,
            header: Some(hdr),
            header_pos: 0,
            released: false,
        })
    }

    fn poll_flush_header_only(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while let Some(ref hdr) = self.header {
            let rem = &hdr[self.header_pos..];
            if rem.is_empty() {
                self.header = None;
                break;
            }
            match Pin::new(&mut self.inner).poll_write(cx, rem) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "juicity header write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.header_pos += n;
                    if self.header_pos >= hdr.len() {
                        self.header = None;
                        break;
                    }
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for JuicityClientStream {
    fn drop(&mut self) {
        if !self.released {
            self.released = true;
            self.parent.release_stream();
        }
    }
}

impl AsyncRead for JuicityClientStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // Server-speaks-first (`NeedHandshakeForWrite` parity): flush request header if read comes first!
        if self.header.is_some() {
            match self.poll_flush_header_only(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for JuicityClientStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Some(ref hdr) = self.header {
            if self.header_pos == 0 {
                // Coalesce request header and first payload into a single QUIC stream write
                let hdr_len = hdr.len();
                let mut combined = Vec::with_capacity(hdr_len + buf.len());
                combined.extend_from_slice(hdr);
                combined.extend_from_slice(buf);
                match Pin::new(&mut self.inner).poll_write(cx, &combined) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "juicity write zero",
                        )));
                    }
                    Poll::Ready(Ok(n)) => {
                        if n >= hdr_len {
                            let payload_n = n - hdr_len;
                            self.header = None;
                            return Poll::Ready(Ok(payload_n));
                        }
                        self.header_pos = n;
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                }
            } else {
                match self.poll_flush_header_only(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {}
                }
            }
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl AsyncStream for JuicityClientStream {}

struct UnderlayClientFlow {
    conn: ArcPacketConn,
    ready_at: Instant,
    parent: Arc<JuicityClientConn>,
    key: [u8; UNDERLAY_KEY_LEN],
    cancel: CancelToken,
}

struct UnderlayClientPacketConn {
    client: Arc<JuicityClient>,
    flows: AsyncMutex<HashMap<Socksaddr, Arc<UnderlayClientFlow>>>,
    packets_rx: AsyncMutex<mpsc::Receiver<(Vec<u8>, Socksaddr)>>,
    packets_tx: mpsc::Sender<(Vec<u8>, Socksaddr)>,
    cancel: CancelToken,
}

impl UnderlayClientPacketConn {
    fn new(client: Arc<JuicityClient>) -> Arc<Self> {
        let (packets_tx, packets_rx) = mpsc::channel(UNDERLAY_QUEUE_LEN);
        Arc::new(Self {
            client,
            flows: AsyncMutex::new(HashMap::new()),
            packets_rx: AsyncMutex::new(packets_rx),
            packets_tx,
            cancel: CancelToken::new(),
        })
    }

    async fn get_or_open_flow(&self, destination: &Socksaddr) -> io::Result<Arc<UnderlayClientFlow>> {
        if self.cancel.is_cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "juicity underlay packet conn closed",
            ));
        }
        let mut guard = self.flows.lock().await;
        if let Some(existing) = guard.get(destination) {
            return Ok(Arc::clone(existing));
        }

        let setup_cancel = self.cancel.child();
        let (parent, _) = tokio::time::timeout(
            UNDERLAY_SETUP_TIMEOUT,
            self.client.open_stream_or_ref(&setup_cancel, false),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "juicity underlay setup timeout"))??;

        let mut key = [0u8; UNDERLAY_KEY_LEN];
        rand::thread_rng().fill_bytes(&mut key);
        let auth = UnderlayAuth::<()> {
            salt: new_underlay_salt(),
            key,
            destination: destination.clone(),
            user: None,
        };
        let record = auth.encode()?;
        if let Err(e) = parent.write_underlay_auth(&setup_cancel, &record).await {
            parent.release_stream();
            return Err(e);
        }

        let udp_conn = match self
            .client
            .opts
            .dialer
            .listen_packet(&setup_cancel, &self.client.opts.server_address)
            .await
        {
            Ok(c) => c,
            Err(e) => {
                parent.release_stream();
                return Err(e);
            }
        };

        // Empty datagram with the announced salt opens the session on reference juicity-server
        let hello = underlay_seal(&key, &auth.salt, b"")?;
        if let Err(e) = udp_conn
            .write_packet(
                PacketBuf::from_slice_with_headroom(0, &hello, 0),
                &self.client.opts.server_address,
            )
            .await
        {
            let _ = udp_conn.close().await;
            parent.release_stream();
            return Err(e);
        }

        let flow_cancel = self.cancel.child();
        let flow = Arc::new(UnderlayClientFlow {
            conn: Arc::clone(&udp_conn),
            ready_at: Instant::now() + UNDERLAY_HELLO_GAP,
            parent,
            key,
            cancel: flow_cancel.clone(),
        });
        guard.insert(destination.clone(), Arc::clone(&flow));

        let dst_owned = destination.clone();
        let tx = self.packets_tx.clone();
        tokio::spawn(async move {
            loop {
                let mut buf = PacketBuf::with_size(65535);
                let read_res = tokio::select! {
                    _ = flow_cancel.cancelled() => break,
                    r = udp_conn.read_packet(&mut buf) => r,
                };
                if read_res.is_err() {
                    break;
                }
                if let Ok(payload) = underlay_open(&key, PacketBuf::bytes(&buf)) {
                    let _ = tx.try_send((payload, dst_owned.clone()));
                }
            }
        });
        Ok(flow)
    }
}

#[async_trait]
impl AsyncPacketConn for UnderlayClientPacketConn {
    async fn read_packet(&self, buf: &mut PacketBuf) -> io::Result<Socksaddr> {
        let mut rx = self.packets_rx.lock().await;
        tokio::select! {
            biased;
            _ = self.cancel.cancelled() => Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "juicity underlay packet conn closed",
            )),
            item = rx.recv() => match item {
                Some((payload, source)) => {
                    let n = payload.len().min(buf.free_len());
                    buf.extend(n).copy_from_slice(&payload[..n]);
                    Ok(source)
                }
                None => Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "juicity underlay packet conn closed",
                )),
            }
        }
    }

    async fn write_packet(&self, packet: PacketBuf, destination: &Socksaddr) -> io::Result<()> {
        let flow = self.get_or_open_flow(destination).await?;
        let sealed = underlay_seal(&flow.key, &new_underlay_salt(), PacketBuf::bytes(&packet))?;
        if let Some(wait) = flow.ready_at.checked_duration_since(Instant::now()) {
            tokio::time::sleep(wait).await;
        }
        flow.conn
            .write_packet(
                PacketBuf::from_slice_with_headroom(0, &sealed, 0),
                &self.client.opts.server_address,
            )
            .await
    }

    fn local_addr(&self) -> io::Result<Socksaddr> {
        Ok(Socksaddr::from_ipv4(Ipv4Addr::UNSPECIFIED, 0))
    }

    async fn close(&self) -> io::Result<()> {
        self.cancel.cancel();
        let flows = {
            let mut guard = self.flows.lock().await;
            std::mem::take(&mut *guard)
        };
        for (_, flow) in flows {
            flow.cancel.cancel();
            let _ = flow.conn.close().await;
            flow.parent.release_stream();
        }
        Ok(())
    }
}

pub struct JuicityClient {
    opts: JuicityClientOptions,
    congestion: CongestionName,
    conns: AsyncMutex<Vec<Arc<JuicityClientConn>>>,
    close_idle: Arc<AtomicBool>,
    parent_cancel: CancelToken,
}

impl JuicityClient {
    pub fn new(opts: JuicityClientOptions) -> io::Result<Arc<Self>> {
        let cc_name = if opts.congestion_control.is_empty() {
            "bbr"
        } else {
            opts.congestion_control.as_str()
        };
        let congestion = CongestionName::parse(cc_name)?;
        Ok(Arc::new(Self {
            opts,
            congestion,
            conns: AsyncMutex::new(Vec::new()),
            close_idle: Arc::new(AtomicBool::new(false)),
            parent_cancel: CancelToken::new(),
        }))
    }

    async fn dial_new_conn(
        &self,
        cancel: &CancelToken,
        overflow: bool,
    ) -> io::Result<Arc<JuicityClientConn>> {
        let raw_pkt = self
            .opts
            .dialer
            .listen_packet(cancel, &self.opts.server_address)
            .await?;

        let mut transport = quinn::TransportConfig::default();
        transport.stream_receive_window(VarInt::from_u64(DEFAULT_STREAM_RECEIVE_WINDOW).unwrap());
        transport.receive_window(VarInt::from_u64(DEFAULT_CONN_RECEIVE_WINDOW).unwrap());
        transport.max_idle_timeout(Some(DEFAULT_MAX_IDLE_TIMEOUT.try_into().unwrap()));
        transport.keep_alive_interval(Some(JUICITY_DEFAULT_KEEP_ALIVE));
        transport.max_concurrent_uni_streams(VarInt::from_u32(1024));
        self.congestion.apply(&mut transport);
        self.opts.quic_options.apply_to(&mut transport);

        let alpn_default = self
            .opts
            .tls_config
            .alpn_protocols
            .first()
            .map(Vec::as_slice)
            .unwrap_or(JUICITY_ALPN);
        let client_cfg = quinn_client_config(
            self.opts.tls_config.clone(),
            alpn_default,
            Arc::new(transport),
        )?;

        let socket = QuicPacketSocket::new(
            &self.parent_cancel,
            raw_pkt,
            Some(self.opts.server_address.clone()),
            None,
            None,
        );
        let remote_sa = socket.remote_socket_addr_for(&self.opts.server_address);
        let mut endpoint = Arc::clone(&socket).into_endpoint(EndpointConfig::default(), None)?;
        endpoint.set_default_client_config(client_cfg);

        let sni = if self.opts.server_name.is_empty() {
            let h = self.opts.server_address.host_str();
            if h.is_empty() {
                "localhost".to_string()
            } else {
                h
            }
        } else {
            self.opts.server_name.clone()
        };

        let connecting = endpoint
            .connect(remote_sa, &sni)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let quic_conn = tokio::select! {
            _ = cancel.cancelled() => {
                socket.close();
                return Err(io::Error::new(io::ErrorKind::Interrupted, "juicity connect cancelled"));
            }
            res = connecting => res.map_err(|e| {
                socket.close();
                io::Error::new(io::ErrorKind::ConnectionRefused, format!("juicity quic handshake: {e}"))
            })?,
        };

        // RFC 5705 `ExportKeyingMaterial(string(uuid[:]), []byte(password), 32)`
        let mut token = [0u8; 32];
        quic_conn
            .export_keying_material(&mut token, &self.opts.uuid, self.opts.password.as_bytes())
            .map_err(|_| io::Error::other("juicity export_keying_material failed"))?;

        let mut auth_uni = quic_conn
            .open_uni()
            .await
            .map_err(wrap_quic_connection_error)?;
        let mut auth_wire = [0u8; JUICITY_AUTHENTICATE_LEN];
        auth_wire[0] = JUICITY_VERSION;
        auth_wire[1] = JUICITY_CMD_AUTHENTICATE;
        auth_wire[2..18].copy_from_slice(&self.opts.uuid);
        auth_wire[18..50].copy_from_slice(&token);
        auth_uni
            .write_all(&auth_wire)
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;

        let auth_slot = if self.opts.underlay {
            Some((auth_uni, Instant::now(), false))
        } else {
            let _ = auth_uni.finish();
            None
        };

        Ok(Arc::new(JuicityClientConn {
            quic_conn,
            socket,
            streams: AtomicUsize::new(0),
            overflow,
            opened_any: AtomicBool::new(false),
            close_idle: Arc::clone(&self.close_idle),
            closed: AtomicBool::new(false),
            auth_stream: AsyncMutex::new(auth_slot),
        }))
    }

    async fn open_stream_or_ref(
        &self,
        cancel: &CancelToken,
        with_stream: bool,
    ) -> io::Result<(Arc<JuicityClientConn>, Option<(quinn::SendStream, quinn::RecvStream)>)> {
        let mut guard = self.conns.lock().await;
        guard.retain(|c| c.is_active());

        for conn in guard.iter() {
            if !conn.acquire_stream() {
                continue;
            }
            if !with_stream {
                return Ok((Arc::clone(conn), None));
            }
            match tokio::time::timeout(Duration::from_millis(100), conn.quic_conn.open_bi()).await {
                Ok(Ok(bi)) => {
                    conn.opened_any.store(true, Ordering::Release);
                    return Ok((Arc::clone(conn), Some(bi)));
                }
                Ok(Err(_)) => {
                    conn.release_stream();
                    continue;
                }
                Err(_) => {
                    // Server's stream limit is saturated on this connection -> open overflow conn!
                    conn.release_stream();
                    if !conn.opened_any.load(Ordering::Acquire) {
                        return Err(io::Error::other("juicity: the server allows no streams"));
                    }
                    continue;
                }
            }
        }

        let overflow = !guard.is_empty();
        let fresh = self.dial_new_conn(cancel, overflow).await?;
        fresh.acquire_stream();
        guard.push(Arc::clone(&fresh));
        if !with_stream {
            return Ok((fresh, None));
        }
        let bi = fresh
            .quic_conn
            .open_bi()
            .await
            .map_err(wrap_quic_connection_error)?;
        fresh.opened_any.store(true, Ordering::Release);
        Ok((fresh, Some(bi)))
    }

    pub async fn dial_stream(
        self: &Arc<Self>,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        let (conn, bi) = self.open_stream_or_ref(cancel, true).await?;
        let (send, recv) = bi.ok_or_else(|| io::Error::other("missing bi stream"))?;
        Ok(Box::new(JuicityClientStream::new(
            send,
            recv,
            conn,
            JUICITY_NETWORK_TCP,
            destination,
        )?))
    }

    pub async fn listen_packet(
        self: &Arc<Self>,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        if self.opts.underlay {
            return Ok(UnderlayClientPacketConn::new(Arc::clone(self)));
        }
        let (conn, bi) = self.open_stream_or_ref(cancel, true).await?;
        let (send, recv) = bi.ok_or_else(|| io::Error::other("missing bi stream"))?;
        let stream: BoxStream = Box::new(JuicityClientStream::new(
            send,
            recv,
            conn,
            JUICITY_NETWORK_UDP,
            destination,
        )?);
        Ok(JuicityStreamUdpConn::new(
            stream,
            Socksaddr::from_ipv4(Ipv4Addr::UNSPECIFIED, 0),
        ))
    }

    pub async fn close(&self) {
        self.parent_cancel.cancel();
        let conns = {
            let mut guard = self.conns.lock().await;
            std::mem::take(&mut *guard)
        };
        for c in conns {
            c.close_transport();
        }
    }

    pub fn close_idle_connections(&self) {
        if let Ok(guard) = self.conns.try_lock() {
            for c in guard.iter() {
                if c.streams.load(Ordering::Acquire) == 0 {
                    c.close_transport();
                }
            }
        }
    }
}

// ============================================================================
// 6. Juicity Server & Underlay Server (`transport/juicity/service.go` + `h_underlay.go` server)
// ============================================================================

struct UnderlayPending<U> {
    auth: Option<UnderlayAuth<U>>,
    ready: Arc<Notify>,
    taken: bool,
    created_at: Instant,
}

struct UnderlayServerSession<U> {
    server: Arc<UnderlayServer<U>>,
    source: SocketAddr,
    in_rx: AsyncMutex<mpsc::Receiver<Vec<u8>>>,
    key: RwLock<[u8; UNDERLAY_KEY_LEN]>,
    destination: RwLock<Socksaddr>,
    cancel: CancelToken,
}

#[async_trait]
impl<U: Send + Sync + 'static> AsyncPacketConn for UnderlayServerSession<U> {
    async fn read_packet(&self, buf: &mut PacketBuf) -> io::Result<Socksaddr> {
        let mut rx = self.in_rx.lock().await;
        let key = *self.key.read();
        let destination = self.destination.read().clone();
        loop {
            let data = tokio::select! {
                biased;
                _ = self.cancel.cancelled() => {
                    return Err(io::Error::new(io::ErrorKind::NotConnected, "underlay session closed"));
                }
                item = rx.recv() => match item {
                    Some(d) => d,
                    None => {
                        return Err(io::Error::new(io::ErrorKind::NotConnected, "underlay session closed"));
                    }
                }
            };
            match underlay_open(&key, &data) {
                Ok(payload) if !payload.is_empty() => {
                    let n = payload.len().min(buf.free_len());
                    buf.extend(n).copy_from_slice(&payload[..n]);
                    return Ok(destination);
                }
                _ => {
                    // Empty session-open hello or unrelated datagram: skip
                    continue;
                }
            }
        }
    }

    async fn write_packet(&self, packet: PacketBuf, _destination: &Socksaddr) -> io::Result<()> {
        let raw_conn = self
            .server
            .raw_conn
            .read()
            .clone()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "underlay listener closed"))?;
        let key = *self.key.read();
        let sealed = underlay_seal(&key, &new_underlay_salt(), PacketBuf::bytes(&packet))?;
        raw_conn
            .write_packet(
                PacketBuf::from_slice_with_headroom(0, &sealed, 0),
                &Socksaddr::from_socket_addr(self.source),
            )
            .await
    }

    fn local_addr(&self) -> io::Result<Socksaddr> {
        self.server
            .raw_conn
            .read()
            .as_ref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "underlay listener closed"))?
            .local_addr()
    }

    async fn close(&self) -> io::Result<()> {
        self.cancel.cancel();
        self.server.sessions.lock().remove(&self.source);
        Ok(())
    }
}

type UnderlaySessionEntry = (mpsc::Sender<Vec<u8>>, CancelToken);

struct UnderlayServer<U> {
    handler: Arc<dyn QuicServerHandler<U>>,
    ttl: Duration,
    raw_conn: RwLock<Option<ArcPacketConn>>,
    pending: Mutex<HashMap<[u8; UNDERLAY_SALT_LEN], UnderlayPending<U>>>,
    sessions: Mutex<HashMap<SocketAddr, UnderlaySessionEntry>>,
    cancel: CancelToken,
}

impl<U: Clone + Send + Sync + 'static> UnderlayServer<U> {
    fn new(handler: Arc<dyn QuicServerHandler<U>>, ttl: Duration, cancel: CancelToken) -> Arc<Self> {
        Arc::new(Self {
            handler,
            ttl,
            raw_conn: RwLock::new(None),
            pending: Mutex::new(HashMap::new()),
            sessions: Mutex::new(HashMap::new()),
            cancel,
        })
    }

    fn prune_pending_locked(
        map: &mut HashMap<[u8; UNDERLAY_SALT_LEN], UnderlayPending<U>>,
        ttl: Duration,
    ) {
        let now = Instant::now();
        map.retain(|_, e| now.saturating_duration_since(e.created_at) < ttl);
    }

    fn store(&self, auth: UnderlayAuth<U>) {
        let mut guard = self.pending.lock();
        Self::prune_pending_locked(&mut guard, self.ttl);
        if guard.len() >= UNDERLAY_MAX_SESSIONS && !guard.contains_key(&auth.salt) {
            return;
        }
        let entry = guard.entry(auth.salt).or_insert_with(|| UnderlayPending {
            auth: None,
            ready: Arc::new(Notify::new()),
            taken: false,
            created_at: Instant::now(),
        });
        if entry.auth.is_none() {
            entry.auth = Some(auth);
            entry.ready.notify_waiters();
        }
    }

    async fn take(&self, salt: [u8; UNDERLAY_SALT_LEN]) -> Option<UnderlayAuth<U>> {
        let ready = {
            let mut guard = self.pending.lock();
            Self::prune_pending_locked(&mut guard, self.ttl);
            if let Some(entry) = guard.get_mut(&salt) {
                if entry.auth.is_some() && !entry.taken {
                    entry.taken = true;
                    let auth = entry.auth.take();
                    guard.remove(&salt);
                    return auth;
                }
                Arc::clone(&entry.ready)
            } else {
                let notify = Arc::new(Notify::new());
                guard.insert(
                    salt,
                    UnderlayPending {
                        auth: None,
                        ready: Arc::clone(&notify),
                        taken: false,
                        created_at: Instant::now(),
                    },
                );
                notify
            }
        };

        tokio::select! {
            _ = ready.notified() => {}
            _ = tokio::time::sleep(self.ttl) => {}
            _ = self.cancel.cancelled() => {}
        }

        let mut guard = self.pending.lock();
        let entry = guard.remove(&salt)?;
        if entry.taken {
            None
        } else {
            entry.auth
        }
    }

    fn intercept(self: &Arc<Self>, data: &[u8], source: SocketAddr) -> bool {
        if !is_underlay_packet(data) {
            return false;
        }
        if data.len() < UNDERLAY_SALT_LEN + UNDERLAY_TAG_LEN {
            return true;
        }
        let owned = data.to_vec();
        let mut sessions = self.sessions.lock();
        if let Some((tx, _)) = sessions.get(&source) {
            let _ = tx.try_send(owned);
            return true;
        }
        if sessions.len() >= UNDERLAY_MAX_SESSIONS {
            return true;
        }
        let (tx, rx) = mpsc::channel(UNDERLAY_QUEUE_LEN);
        let sess_cancel = self.cancel.child();
        let _ = tx.try_send(owned.clone());
        sessions.insert(source, (tx, sess_cancel.clone()));
        drop(sessions);

        let mut salt = [0u8; UNDERLAY_SALT_LEN];
        salt.copy_from_slice(&owned[..UNDERLAY_SALT_LEN]);
        let server = Arc::clone(self);
        tokio::spawn(async move {
            let Some(auth) = server.take(salt).await else {
                server.sessions.lock().remove(&source);
                sess_cancel.cancel();
                return;
            };
            let sess = Arc::new(UnderlayServerSession {
                server: Arc::clone(&server),
                source,
                in_rx: AsyncMutex::new(rx),
                key: RwLock::new(auth.key),
                destination: RwLock::new(auth.destination.clone()),
                cancel: sess_cancel.clone(),
            });
            server
                .handler
                .on_udp_session(
                    sess_cancel,
                    Arc::clone(&sess) as ArcPacketConn,
                    Socksaddr::from_socket_addr(source),
                    auth.destination,
                    auth.user,
                )
                .await;
            let _ = sess.close().await;
        });
        true
    }

    fn close(&self) {
        self.cancel.cancel();
        let drained: Vec<_> = self.sessions.lock().drain().collect();
        for (_, (_, tok)) in drained {
            tok.cancel();
        }
        self.pending.lock().clear();
        *self.raw_conn.write() = None;
    }
}

pub struct JuicityServiceOptions {
    pub tls_config: rustls::ServerConfig,
    pub quic_options: QuicOptions,
    pub congestion_control: String,
    pub auth_timeout: Duration,
    pub parent_cancel: CancelToken,
}

type JuicityUserMap<U> = HashMap<[u8; 16], (U, String)>;

pub struct JuicityService<U> {
    opts: JuicityServiceOptions,
    congestion: CongestionName,
    handler: Arc<dyn QuicServerHandler<U>>,
    users: Arc<RwLock<JuicityUserMap<U>>>,
    underlay: Arc<UnderlayServer<U>>,
    socket: Mutex<Option<Arc<QuicPacketSocket>>>,
}

impl<U: Eq + Hash + Clone + Send + Sync + 'static> JuicityService<U> {
    pub fn new(
        mut opts: JuicityServiceOptions,
        handler: Arc<dyn QuicServerHandler<U>>,
    ) -> io::Result<Arc<Self>> {
        if opts.auth_timeout.is_zero() {
            opts.auth_timeout = JUICITY_DEFAULT_AUTH_TIMEOUT;
        }
        let cc_name = if opts.congestion_control.is_empty() {
            "bbr"
        } else {
            opts.congestion_control.as_str()
        };
        let congestion = CongestionName::parse(cc_name)?;
        let underlay = UnderlayServer::new(
            Arc::clone(&handler),
            opts.auth_timeout,
            opts.parent_cancel.child(),
        );
        Ok(Arc::new(Self {
            opts,
            congestion,
            handler,
            users: Arc::new(RwLock::new(HashMap::new())),
            underlay,
            socket: Mutex::new(None),
        }))
    }

    pub fn update_users(&self, users: &[U], uuids: &[[u8; 16]], passwords: &[String]) {
        let mut map = HashMap::with_capacity(users.len());
        for i in 0..users.len().min(uuids.len()).min(passwords.len()) {
            map.insert(uuids[i], (users[i].clone(), passwords[i].clone()));
        }
        *self.users.write() = map;
    }

    pub fn start(self: &Arc<Self>, raw_pkt: ArcPacketConn) -> io::Result<()> {
        *self.underlay.raw_conn.write() = Some(Arc::clone(&raw_pkt));

        let mut transport = quinn::TransportConfig::default();
        transport.stream_receive_window(VarInt::from_u64(DEFAULT_STREAM_RECEIVE_WINDOW).unwrap());
        transport.receive_window(VarInt::from_u64(DEFAULT_CONN_RECEIVE_WINDOW).unwrap());
        transport.max_idle_timeout(Some(DEFAULT_MAX_IDLE_TIMEOUT.try_into().unwrap()));
        transport.keep_alive_interval(Some(JUICITY_DEFAULT_KEEP_ALIVE));
        transport.max_concurrent_bidi_streams(VarInt::from_u32(4096));
        transport.max_concurrent_uni_streams(VarInt::from_u32(1024));
        self.congestion.apply(&mut transport);
        self.opts.quic_options.apply_to(&mut transport);

        let alpn_default = self
            .opts
            .tls_config
            .alpn_protocols
            .first()
            .map(Vec::as_slice)
            .unwrap_or(JUICITY_ALPN);
        let server_cfg = quinn_server_config(
            self.opts.tls_config.clone(),
            alpn_default,
            Arc::new(transport),
        )?;

        let underlay_for_ic = Arc::clone(&self.underlay);
        let interceptor: PacketInterceptor = Arc::new(move |wire, peer| {
            underlay_for_ic.intercept(wire, peer)
        });
        let socket = QuicPacketSocket::new(
            &self.opts.parent_cancel,
            raw_pkt,
            None,
            None,
            Some(interceptor),
        );
        let endpoint =
            Arc::clone(&socket).into_endpoint(EndpointConfig::default(), Some(server_cfg))?;
        *self.socket.lock() = Some(socket);

        let svc = Arc::clone(self);
        let cancel = self.opts.parent_cancel.child();
        tokio::spawn(async move {
            loop {
                let incoming = tokio::select! {
                    _ = cancel.cancelled() => break,
                    inc = endpoint.accept() => match inc {
                        Some(i) => i,
                        None => break,
                    }
                };
                let svc_conn = Arc::clone(&svc);
                let conn_cancel = cancel.child();
                tokio::spawn(async move {
                    if let Ok(conn) = incoming.await {
                        svc_conn.handle_connection(conn, conn_cancel).await;
                    }
                });
            }
        });
        Ok(())
    }

    async fn handle_connection(self: Arc<Self>, conn: quinn::Connection, cancel: CancelToken) {
        let auth_done = Arc::new(Notify::new());
        let auth_user: Arc<RwLock<Option<U>>> = Arc::new(RwLock::new(None));
        let auth_failed = Arc::new(AtomicBool::new(false));

        // 1. Auth timeout task
        {
            let timeout = self.opts.auth_timeout;
            let done_ref = Arc::clone(&auth_done);
            let user_ref = Arc::clone(&auth_user);
            let failed_ref = Arc::clone(&auth_failed);
            let qc = conn.clone();
            let tok = cancel.child();
            tokio::spawn(async move {
                tokio::select! {
                    _ = tok.cancelled() => {}
                    _ = done_ref.notified() => {}
                    _ = tokio::time::sleep(timeout) => {
                        if user_ref.read().is_none() {
                            failed_ref.store(true, Ordering::Release);
                            done_ref.notify_waiters();
                            qc.close(VarInt::from_u32(0), b"auth timeout");
                        }
                    }
                }
            });
        }

        // 2. Unidirectional stream loop (authentication + underlay key announcements)
        {
            let qc = conn.clone();
            let users_ref = Arc::clone(&self.users);
            let underlay_ref = Arc::clone(&self.underlay);
            let done_ref = Arc::clone(&auth_done);
            let user_ref = Arc::clone(&auth_user);
            let failed_ref = Arc::clone(&auth_failed);
            let tok = cancel.child();
            tokio::spawn(async move {
                loop {
                    let mut uni = tokio::select! {
                        _ = tok.cancelled() => break,
                        res = qc.accept_uni() => match res {
                            Ok(u) => u,
                            Err(_) => break,
                        }
                    };
                    let qc_inner = qc.clone();
                    let users_inner = Arc::clone(&users_ref);
                    let underlay_inner = Arc::clone(&underlay_ref);
                    let done_inner = Arc::clone(&done_ref);
                    let user_inner = Arc::clone(&user_ref);
                    let failed_inner = Arc::clone(&failed_ref);
                    tokio::spawn(async move {
                        let mut auth_buf = [0u8; JUICITY_AUTHENTICATE_LEN];
                        if uni.read_exact(&mut auth_buf).await.is_err()
                            || auth_buf[0] != JUICITY_VERSION
                            || auth_buf[1] != JUICITY_CMD_AUTHENTICATE
                        {
                            failed_inner.store(true, Ordering::Release);
                            done_inner.notify_waiters();
                            qc_inner.close(VarInt::from_u32(0), b"invalid auth");
                            return;
                        }
                        let mut uuid_bytes = [0u8; 16];
                        uuid_bytes.copy_from_slice(&auth_buf[2..18]);
                        let lookup = users_inner.read().get(&uuid_bytes).cloned();
                        let Some((user, password)) = lookup else {
                            failed_inner.store(true, Ordering::Release);
                            done_inner.notify_waiters();
                            qc_inner.close(VarInt::from_u32(0), b"unknown user");
                            return;
                        };
                        let mut expected_token = [0u8; 32];
                        if qc_inner
                            .export_keying_material(&mut expected_token, &uuid_bytes, password.as_bytes())
                            .is_err()
                            || !constant_time_eq(&expected_token, &auth_buf[18..50])
                        {
                            failed_inner.store(true, Ordering::Release);
                            done_inner.notify_waiters();
                            qc_inner.close(VarInt::from_u32(0), b"token mismatch");
                            return;
                        }
                        {
                            let mut guard = user_inner.write();
                            if guard.is_some() {
                                failed_inner.store(true, Ordering::Release);
                                qc_inner.close(VarInt::from_u32(0), b"duplicate auth");
                                return;
                            }
                            *guard = Some(user.clone());
                        }
                        done_inner.notify_waiters();

                        // Read subsequent underlay session keys until client closes the auth stream
                        while let Ok(ua) = UnderlayAuth::read_async(&mut uni, Some(user.clone())).await {
                            underlay_inner.store(ua);
                        }
                    });
                }
            });
        }

        // 3. Bidirectional stream loop (TCP & framed stream-UDP)
        let remote_src = Socksaddr::from_socket_addr(conn.remote_address());
        loop {
            let (send, mut recv) = tokio::select! {
                _ = cancel.cancelled() => break,
                res = conn.accept_bi() => match res {
                    Ok(bi) => bi,
                    Err(_) => break,
                }
            };
            let handler = Arc::clone(&self.handler);
            let done_ref = Arc::clone(&auth_done);
            let user_ref = Arc::clone(&auth_user);
            let failed_ref = Arc::clone(&auth_failed);
            let src = remote_src.clone();
            let stream_cancel = cancel.child();
            tokio::spawn(async move {
                let Ok(network) = recv.read_u8().await else {
                    return;
                };
                if network != JUICITY_NETWORK_TCP && network != JUICITY_NETWORK_UDP {
                    return;
                }
                let Ok(destination) = juicity_read_addr_async(&mut recv).await else {
                    return;
                };
                // Wait for authentication before routing
                while user_ref.read().is_none() {
                    if failed_ref.load(Ordering::Acquire) || stream_cancel.is_cancelled() {
                        return;
                    }
                    tokio::select! {
                        _ = stream_cancel.cancelled() => return,
                        _ = done_ref.notified() => {}
                    }
                }
                let user = user_ref.read().clone();
                let bi_stream: BoxStream = Box::new(QuicBiStream::new(
                    send,
                    recv,
                    destination.clone(),
                    src.clone(),
                    None,
                ));
                if network == JUICITY_NETWORK_TCP {
                    let _ = handler
                        .on_tcp_stream(stream_cancel, bi_stream, src, destination, user)
                        .await;
                } else {
                    let pconn = JuicityStreamUdpConn::new(bi_stream, destination.clone());
                    handler
                        .on_udp_session(stream_cancel, pconn, src, destination, user)
                        .await;
                }
            });
        }
    }

    pub fn close(&self) {
        self.opts.parent_cancel.cancel();
        self.underlay.close();
        if let Some(sock) = self.socket.lock().take() {
            sock.close();
        }
    }
}

// ============================================================================
// 7. JuicityOutbound & JuicityInbound (`protocol/juicity/{outbound,inbound}.go` parity)
// ============================================================================

fn parse_juicity_uuid(raw: &str) -> Result<[u8; 16], String> {
    if raw.trim().is_empty() {
        return Err("missing uuid".into());
    }
    Uuid::parse_str(raw.trim())
        .map(|u| *u.as_bytes())
        .map_err(|e| format!("invalid uuid: {e}"))
}

pub struct JuicityOutbound {
    tag: String,
    networks: Vec<String>,
    deps: Vec<String>,
    client: Arc<JuicityClient>,
}

impl JuicityOutbound {
    pub fn from_options(
        tag: String,
        opts: &JuicityOutboundOptions,
        ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        if opts.server.server.is_empty() {
            return Err("juicity: missing server address".into());
        }
        let port = if opts.server.server_port == 0 {
            443
        } else {
            opts.server.server_port
        };
        let server_address = Socksaddr::parse(&format!("{}:{port}", opts.server.server));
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

        let uuid = parse_juicity_uuid(&opts.uuid)?;

        // Juicity always uses TLS, with ALPN `h3` unless explicitly configured
        let mut tls_opts = opts.tls.clone().unwrap_or_default();
        tls_opts.enabled = true;
        if tls_opts.alpn.is_empty() {
            tls_opts.alpn = vec!["h3".to_string()].into();
        }

        let server_name = if !tls_opts.server_name.is_empty() {
            tls_opts.server_name.clone()
        } else {
            opts.server.server.clone()
        };

        let tls_config = if !opts.pinned_certchain_sha256.trim().is_empty() {
            if tls_opts.utls.as_ref().is_some_and(|u| u.enabled)
                || tls_opts.reality.as_ref().is_some_and(|r| r.enabled)
                || !tls_opts.engine.is_empty()
            {
                return Err(
                    "pinned_certchain_sha256: a pinned certificate chain needs standard TLS: remove utls, reality and engine from tls".into()
                );
            }
            let pinned_hash = decode_cert_chain_hash(&opts.pinned_certchain_sha256)?;
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|e| e.to_string())?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(JuicityPinnedChainVerifier {
                    expected: pinned_hash,
                }))
                .with_no_client_auth();
            cfg.alpn_protocols = tls_opts
                .alpn
                .iter()
                .map(|s| s.as_bytes().to_vec())
                .collect();
            cfg
        } else {
            build_rustls_quic_client(Some(&tls_opts), &[JUICITY_ALPN])?
        };

        let client = JuicityClient::new(JuicityClientOptions {
            dialer,
            server_address,
            server_name,
            tls_config,
            quic_options: map_quic_options(&opts.quic),
            uuid,
            password: opts.password.clone(),
            congestion_control: opts.congestion_control.clone(),
            underlay: opts.underlay,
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
impl Dialer for JuicityOutbound {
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
impl Lifecycle for JuicityOutbound {
    async fn close(&self) -> io::Result<()> {
        self.client.close().await;
        Ok(())
    }
}

#[async_trait]
impl Outbound for JuicityOutbound {
    fn outbound_type(&self) -> &str {
        TYPE_JUICITY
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
    fn close_idle_connections(&self) {
        self.client.close_idle_connections();
    }
}

pub struct JuicityInbound {
    tag: String,
    listen: sing_box_option::protocol::ListenOptions,
    svc: Arc<JuicityService<String>>,
}

impl JuicityInbound {
    pub fn from_options(
        tag: String,
        opts: JuicityInboundOptions,
        ctx: ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        let Some(ref tls_in) = opts.tls else {
            return Err("TLS is required for juicity inbound".into());
        };
        if !tls_in.enabled {
            return Err("TLS is required for juicity inbound".into());
        }
        if opts.users.is_empty() {
            return Err("juicity inbound: missing users".into());
        }
        let mut tls_opts = tls_in.clone();
        if tls_opts.alpn.is_empty() {
            tls_opts.alpn = vec!["h3".to_string()].into();
        }
        let tls_config = build_rustls_quic_server(Some(&tls_opts), &[JUICITY_ALPN])?;
        let handler = Arc::new(QuicInboundRouterDispatch {
            in_type: TYPE_JUICITY,
            tag: tag.clone(),
            ctx,
        });
        let svc = JuicityService::new(
            JuicityServiceOptions {
                tls_config,
                quic_options: map_quic_options(&opts.quic),
                congestion_control: opts.congestion_control.clone(),
                auth_timeout: opts
                    .auth_timeout
                    .as_duration()
                    .unwrap_or(JUICITY_DEFAULT_AUTH_TIMEOUT),
                parent_cancel: CancelToken::new(),
            },
            handler,
        )
        .map_err(|e| e.to_string())?;

        let mut names = Vec::with_capacity(opts.users.len());
        let mut uuids = Vec::with_capacity(opts.users.len());
        let mut passwords = Vec::with_capacity(opts.users.len());
        for (idx, u) in opts.users.iter().enumerate() {
            let uuid = parse_juicity_uuid(&u.uuid)
                .map_err(|e| format!("user {idx}: {e}"))?;
            names.push(u.name.clone());
            uuids.push(uuid);
            passwords.push(u.password.clone());
        }
        svc.update_users(&names, &uuids, &passwords);

        Ok(Arc::new(Self {
            tag,
            listen: opts.listen,
            svc,
        }))
    }
}

#[async_trait]
impl Lifecycle for JuicityInbound {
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
impl Inbound for JuicityInbound {
    fn inbound_type(&self) -> &str {
        TYPE_JUICITY
    }
    fn tag(&self) -> &str {
        &self.tag
    }
}

// Suppress unused warning on sync helper retained for wire-format test coverage
#[allow(dead_code)]
fn _keep_sync_reader_used() {
    let _ = juicity_read_addr_sync::<&[u8]>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use sing::SystemDialer;
    use tokio::net::UdpSocket;

    #[test]
    fn test_juicity_cert_chain_hash_and_decode_parity() {
        let leaf = b"leaf certificate";
        let ca = b"ca certificate";
        let leaf_h: [u8; 32] = Sha256::digest(leaf).into();
        let ca_h: [u8; 32] = Sha256::digest(ca).into();

        assert_eq!(cert_chain_hash(&[]), None);
        assert_eq!(cert_chain_hash(&[leaf]), Some(leaf_h));

        let mut folded_h = Sha256::new();
        folded_h.update(leaf_h);
        folded_h.update(ca_h);
        let folded: [u8; 32] = folded_h.finalize().into();
        assert_eq!(cert_chain_hash(&[leaf, ca]), Some(folded));
        assert_ne!(cert_chain_hash(&[ca, leaf]), Some(folded));

        for encoded in [
            hex::encode(folded),
            BASE64_URL.encode(folded),
            BASE64_STD.encode(folded),
            BASE64_URL_RAW.encode(folded),
            BASE64_STD_RAW.encode(folded),
            format!(" {}\n", BASE64_URL.encode(folded)),
        ] {
            assert_eq!(decode_cert_chain_hash(&encoded).unwrap(), folded, "{encoded}");
        }
        for bad in ["abc", "!!!", &BASE64_STD.encode(&folded[..16])] {
            assert!(decode_cert_chain_hash(bad).is_err(), "{bad}");
        }
    }

    struct EchoQuicHandler;

    #[async_trait]
    impl QuicServerHandler<String> for EchoQuicHandler {
        async fn on_tcp_stream(
            &self,
            _cancel: CancelToken,
            mut stream: BoxStream,
            _source: Socksaddr,
            destination: Socksaddr,
            user: Option<String>,
        ) -> io::Result<()> {
            assert_eq!(user.as_deref(), Some("alice"));
            if destination.port == 2222 {
                // Server-speaks-first banner test
                stream.write_all(b"SSH-2.0-JUICITY\r\n").await?;
                stream.flush().await?;
            }
            let mut buf = [0u8; 2048];
            loop {
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        stream.write_all(&buf[..n]).await?;
                        stream.flush().await?;
                    }
                }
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
                        let mut reply = Vec::from(b"echo:".as_slice());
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
    async fn test_juicity_tcp_stream_udp_and_underlay_e2e_with_pinned_chain() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der = cert.cert.der().to_vec();
        let pinned_hash = cert_chain_hash(&[cert_der.as_slice()]).unwrap();
        let pinned_b64 = BASE64_URL.encode(pinned_hash);

        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()),
        );
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut srv_tls = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(cert_der.clone())], key_der)
            .unwrap();
        srv_tls.alpn_protocols = vec![JUICITY_ALPN.to_vec()];

        let svc = JuicityService::new(
            JuicityServiceOptions {
                tls_config: srv_tls,
                quic_options: QuicOptions::default(),
                congestion_control: "bbr".into(),
                auth_timeout: Duration::from_secs(5),
                parent_cancel: CancelToken::new(),
            },
            Arc::new(EchoQuicHandler),
        )
        .unwrap();

        let uuid_str = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let uuid_bytes = parse_juicity_uuid(uuid_str).unwrap();
        svc.update_users(&["alice".to_string()], &[uuid_bytes], &["s3cr3t".to_string()]);

        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = udp.local_addr().unwrap();
        svc.start(Arc::new(udp)).unwrap();

        let make_client = |underlay: bool, pin: &str| {
            let expected = decode_cert_chain_hash(pin).unwrap();
            let mut cli_tls = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(JuicityPinnedChainVerifier { expected }))
                .with_no_client_auth();
            cli_tls.alpn_protocols = vec![JUICITY_ALPN.to_vec()];
            JuicityClient::new(JuicityClientOptions {
                dialer: Arc::new(SystemDialer::new()),
                server_address: Socksaddr::from_socket_addr(srv_addr),
                server_name: "localhost".into(),
                tls_config: cli_tls,
                quic_options: QuicOptions::default(),
                uuid: uuid_bytes,
                password: "s3cr3t".into(),
                congestion_control: "bbr".into(),
                underlay,
            })
            .unwrap()
        };

        let cancel = CancelToken::new();

        // 1. Wrong pin must fail TLS handshake
        let wrong_pin = hex::encode([0xabu8; 32]);
        let bad_cli = make_client(false, &wrong_pin);
        assert!(
            bad_cli
                .dial_stream(&cancel, &Socksaddr::parse("example.com:80"))
                .await
                .is_err(),
            "mismatched pinned_certchain_sha256 must be rejected"
        );

        // 2. Standard mode: TCP echo, server-speaks-first TCP, and stream-UDP echo
        let cli_stream = make_client(false, &pinned_b64);
        let mut s = cli_stream
            .dial_stream(&cancel, &Socksaddr::parse("example.com:80"))
            .await
            .unwrap();
        s.write_all(b"hello-juicity-tcp").await.unwrap();
        s.flush().await.unwrap();
        let mut echoed = [0u8; 17];
        s.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"hello-juicity-tcp");

        // Server-speaks-first (port 2222)
        let mut ssh = cli_stream
            .dial_stream(&cancel, &Socksaddr::parse("1.2.3.4:2222"))
            .await
            .unwrap();
        let mut banner = [0u8; 17];
        ssh.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"SSH-2.0-JUICITY\r\n");

        // Stream-framed UDP
        let udp_dst = Socksaddr::parse("8.8.8.8:53");
        let pconn = cli_stream.listen_packet(&cancel, &udp_dst).await.unwrap();
        pconn
            .write_packet(PacketBuf::from_slice_with_headroom(0, b"ping-stream-udp", 0), &udp_dst)
            .await
            .unwrap();
        let mut rx = PacketBuf::with_size(256);
        let from = pconn.read_packet(&mut rx).await.unwrap();
        assert_eq!(from, udp_dst);
        assert_eq!(PacketBuf::bytes(&rx), b"echo:ping-stream-udp");
        let _ = pconn.close().await;

        // 3. Underlay UDP mode: datagrams bypass QUIC and are intercepted & decrypted by UnderlayServer!
        let cli_underlay = make_client(true, &pinned_b64);
        let uconn = cli_underlay.listen_packet(&cancel, &udp_dst).await.unwrap();
        uconn
            .write_packet(
                PacketBuf::from_slice_with_headroom(0, b"ping-underlay-udp", 0),
                &udp_dst,
            )
            .await
            .unwrap();
        let mut urx = PacketBuf::with_size(256);
        let ufrom = tokio::time::timeout(Duration::from_secs(5), uconn.read_packet(&mut urx))
            .await
            .expect("underlay reply must arrive")
            .unwrap();
        assert_eq!(ufrom, udp_dst);
        assert_eq!(PacketBuf::bytes(&urx), b"echo:ping-underlay-udp");
        let _ = uconn.close().await;

        cli_stream.close().await;
        cli_underlay.close().await;
        svc.close();
    }
}
