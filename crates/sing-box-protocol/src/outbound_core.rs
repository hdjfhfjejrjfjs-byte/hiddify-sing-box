//! Core Outbound implementations (`direct`, `block`, `bridge`, `socks`, `http`, `shadowsocks`,
//! `shadowsocksr`, `vmess`, `vless` + ML-KEM-768/X25519 stream encryption, `hysteria`,
//! `hysteria2`, `tuic`, `anytls`, `shadowtls`, `snell`) and shared QUIC / VLESS-encryption helpers.

use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64_URL_RAW;
use bytes::{Buf, BytesMut};
use hiddify_vless_enc::{
    ClientCore as VlessEncClientCore, ClientHandshakeBegin, MAX_NONCE, ServerCore as VlessEncServerCore,
    ServerZeroRttOutcome, VlessAead, VlessCtr, VlessXorState, decode_header, encode_header,
};
use parking_lot::RwLock;
use sing::http::{HttpProxyClient, HttpProxyClientOptions};
use sing::socks::{SocksClient, SocksVersion};
use sing::uot::{UotConn, UotRequest, VERSION as UOT_VERSION, request_destination};
use sing::{
    ArcPacketConn, AsyncStream, BoxStream, CancelToken, Dialer, Socksaddr, TlsClientConnector,
};
use sing_anytls::{AnyTlsClient, AnyTlsClientOptions};
use sing_box_common::adapter::{InboundContext, Lifecycle, Outbound};
use sing_box_common::dialer::{build_dialer, build_system_dialer, write_proxy_protocol_header};
use sing_box_common::tls::build_client_tls;
use sing_box_option::badoption::UDPOverTCPOptions;
use sing_box_option::constant::{
    MBPS_TO_BPS, TYPE_ANYTLS, TYPE_BLOCK, TYPE_BRIDGE, TYPE_DIRECT, TYPE_HTTP, TYPE_HYSTERIA,
    TYPE_HYSTERIA2, TYPE_SHADOWSOCKS, TYPE_SHADOWSOCKSR, TYPE_SHADOWTLS, TYPE_SNELL, TYPE_SOCKS,
    TYPE_TUIC, TYPE_VLESS, TYPE_VMESS,
};
use sing_box_option::protocol::{
    AnyTLSOutboundOptions, BridgeOutboundOptions, DirectOutboundOptions, HTTPOutboundOptions,
    Hysteria2OutboundOptions, HysteriaOutboundOptions, QUICOptions, SOCKSOutboundOptions,
    ShadowsocksOutboundOptions, ShadowsocksROutboundOptions, ShadowTLSOutboundOptions,
    SnellOutboundOptions, StubOutboundOptions, TUICOutboundOptions, VLESSOutboundOptions,
    VMessOutboundOptions,
};
use sing_box_option::tls::{InboundTLSOptions, OutboundTLSOptions};
use sing_box_transport::{
    SimpleObfsClientStream, SimpleObfsConfig, SimpleObfsMode, TlsIoAdapter, V2RayClientTransport,
    build_mux_client,
};
use sing_mux::{Client as MuxClient, mux_destination};
use sing_quic::{
    HYSTERIA_DEFAULT_ALPN, Hysteria2Client, Hysteria2ClientOptions, Hysteria2Obfs as QuicHy2Obfs,
    HysteriaClient, HysteriaClientOptions, QuicOptions as SingQuicOptions, TuicClient,
    TuicClientOptions,
};
use sing_shadowsocks::{MethodOptions, ShadowsocksMethod};
use sing_shadowtls::{ShadowTlsClient, ShadowTlsClientConfig, ShadowTlsV3TlsConfig};
use sing_snell::{ObfsMode, SnellClient, SnellV4ClientOptions, SnellV6ClientOptions, SnellV6Mode};
use sing_vmess::packetaddr::{
    PacketAddrConn, SEQ_PACKET_MAGIC_ADDRESS as PACKET_ADDR_MAGIC_ADDRESS,
};
use sing_vmess::{Client as VmessClient, ClientOptions as VmessClientOptions, parse_user_uuid, vless};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::context::{ProtocolContext, default_networks};

// ============================================================================
// Shared Rustls QUIC Client & Server Builders (`ring`, zero OpenSSL)
// ============================================================================

pub fn map_quic_options(opts: &QUICOptions) -> SingQuicOptions {
    let mut q = SingQuicOptions::default();
    if let Some(d) = opts.idle_timeout.as_duration() {
        q.idle_timeout = Some(d);
    }
    if let Some(d) = opts.keep_alive_period.as_duration() {
        q.keep_alive_period = Some(d);
    }
    if let Some(ref w) = opts.stream_receive_window {
        if w.0 > 0 {
            q.stream_receive_window = Some(w.0);
        }
    }
    if let Some(ref w) = opts.connection_receive_window {
        if w.0 > 0 {
            q.connection_receive_window = Some(w.0);
        }
    }
    if opts.max_concurrent_streams > 0 {
        q.max_concurrent_streams = Some(opts.max_concurrent_streams as u64);
    }
    if opts.initial_packet_size > 0 {
        q.initial_packet_size = Some(opts.initial_packet_size as u16);
    }
    q.disable_path_mtu_discovery = opts.disable_path_mtu_discovery;
    q
}

pub fn build_rustls_quic_client(
    tls_opts: Option<&OutboundTLSOptions>,
    default_alpn: &[&[u8]],
) -> Result<rustls::ClientConfig, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let insecure = tls_opts.is_some_and(|t| t.insecure);
    let mut roots = rustls::RootCertStore::empty();
    sing::populate_rustls_root_store(&mut roots).map_err(|e| e.to_string())?;

    if let Some(t) = tls_opts {
        let mut pem_buf = Vec::new();
        for c in t.certificate.iter() {
            pem_buf.extend_from_slice(c.as_bytes());
            pem_buf.push(b'\n');
        }
        if !t.certificate_path.is_empty() {
            let f = std::fs::read(&t.certificate_path)
                .map_err(|e| format!("read tls.certificate_path: {e}"))?;
            pem_buf.extend_from_slice(&f);
        }
        if !pem_buf.is_empty() {
            let mut cursor = io::Cursor::new(pem_buf);
            for cert in rustls_pemfile::certs(&mut cursor) {
                let cert = cert.map_err(|e| format!("parse QUIC root cert PEM: {e}"))?;
                let _ = roots.add(cert);
            }
        }
    }

    let mut cfg = if insecure {
        #[derive(Debug)]
        struct NoVerify;
        impl rustls::client::danger::ServerCertVerifier for NoVerify {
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
            .map_err(|e| e.to_string())?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify))
            .with_no_client_auth()
    } else {
        rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth()
    };

    if let Some(t) = tls_opts {
        if !t.alpn.is_empty() {
            cfg.alpn_protocols = t.alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
        }
    }
    if cfg.alpn_protocols.is_empty() {
        cfg.alpn_protocols = default_alpn.iter().map(|a| a.to_vec()).collect();
    }
    cfg.enable_early_data = true;
    Ok(cfg)
}

pub fn build_rustls_quic_server(
    tls_opts: Option<&InboundTLSOptions>,
    default_alpn: &[&[u8]],
) -> Result<rustls::ServerConfig, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let default_t = InboundTLSOptions {
        enabled: true,
        insecure: true,
        ..Default::default()
    };
    let t = tls_opts.unwrap_or(&default_t);

    let mut cert_pem = Vec::new();
    for line in t.certificate.iter() {
        cert_pem.extend_from_slice(line.as_bytes());
        cert_pem.push(b'\n');
    }
    if !t.certificate_path.is_empty() {
        let f = std::fs::read(&t.certificate_path)
            .map_err(|e| format!("read server tls.certificate_path: {e}"))?;
        cert_pem.extend_from_slice(&f);
    }

    let mut key_pem = Vec::new();
    for line in t.key.iter() {
        key_pem.extend_from_slice(line.as_bytes());
        key_pem.push(b'\n');
    }
    if !t.key_path.is_empty() {
        let f = std::fs::read(&t.key_path).map_err(|e| format!("read server tls.key_path: {e}"))?;
        key_pem.extend_from_slice(&f);
    }

    if cert_pem.is_empty() || key_pem.is_empty() {
        if t.insecure {
            let san = if t.server_name.is_empty() {
                "localhost".to_string()
            } else {
                t.server_name.clone()
            };
            let gen = rcgen::generate_simple_self_signed(vec![san])
                .map_err(|e| format!("generate ephemeral QUIC cert: {e}"))?;
            cert_pem = gen.cert.pem().into_bytes();
            key_pem = gen.key_pair.serialize_pem().into_bytes();
        } else {
            return Err("QUIC server requires TLS certificate and key".into());
        }
    }

    let mut cert_cursor = io::Cursor::new(cert_pem);
    let certs: Vec<_> = rustls_pemfile::certs(&mut cert_cursor)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("parse QUIC server certs: {e}"))?;
    let mut key_cursor = io::Cursor::new(key_pem);
    let key = rustls_pemfile::private_key(&mut key_cursor)
        .map_err(|e| format!("parse QUIC server key: {e}"))?
        .ok_or_else(|| "no private key found in PEM".to_string())?;

    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("configure QUIC server TLS: {e}"))?;

    if !t.alpn.is_empty() {
        cfg.alpn_protocols = t.alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
    } else {
        cfg.alpn_protocols = default_alpn.iter().map(|a| a.to_vec()).collect();
    }
    cfg.max_early_data_size = u32::MAX;
    Ok(cfg)
}

// ============================================================================
// Shared VLESS Stream Encryption & Decryption (`hiddify-vless-enc`)
// ============================================================================

fn is_padding_segment(seg: &str) -> bool {
    let parts: Vec<&str> = seg.split('-').collect();
    parts.len() >= 3 && parts.iter().all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
}

struct TicketCacheState {
    expire: Instant,
    pfs_key: Vec<u8>,
    ticket: [u8; 16],
}

pub struct VlessClientEncryption {
    core: VlessEncClientCore,
    ticket_cache: RwLock<Option<TicketCacheState>>,
}

impl VlessClientEncryption {
    pub fn parse(raw: &str) -> Result<Option<Arc<Self>>, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed == "none" {
            return Ok(None);
        }
        let parts: Vec<&str> = trimmed.split('.').collect();
        if parts.len() < 4 {
            return Err("invalid VLESS encryption string: missing components".into());
        }
        if parts[0] != "mlkem768x25519plus" {
            return Err(format!("unsupported VLESS encryption prefix: {}", parts[0]));
        }
        let xor_mode = match parts[1] {
            "native" => 0,
            "xorpub" => 1,
            "random" => 2,
            other => return Err(format!("unknown VLESS encryption mode: {other}")),
        };
        let seconds = match parts[2] {
            "0rtt" => 1,
            "1rtt" => 0,
            other => return Err(format!("unsupported VLESS encryption RTT: {other}")),
        };
        let mut padding_phase = true;
        let mut padding_parts = Vec::new();
        let mut keys = Vec::new();
        for seg in &parts[3..] {
            let s = seg.trim();
            if s.is_empty() {
                return Err("empty segment in VLESS encryption string".into());
            }
            if padding_phase && is_padding_segment(s) {
                padding_parts.push(s.to_string());
                continue;
            }
            if let Ok(decoded) = BASE64_URL_RAW.decode(s) {
                if decoded.len() == 32 || decoded.len() == 1184 {
                    keys.push(decoded);
                    padding_phase = false;
                    continue;
                }
                return Err(format!("invalid VLESS encryption key length: {}", decoded.len()));
            }
            if padding_phase {
                padding_parts.push(s.to_string());
                continue;
            }
            return Err(format!("invalid VLESS encryption key: {s}"));
        }
        let padding = padding_parts.join(".");
        let core = VlessEncClientCore::init(keys, xor_mode, seconds, &padding)?;
        Ok(Some(Arc::new(Self {
            core,
            ticket_cache: RwLock::new(None),
        })))
    }

    pub fn is_full_random_xor(&self) -> bool {
        self.core.xor_mode == 2
    }

    pub async fn handshake(
        self: &Arc<Self>,
        mut conn: BoxStream,
    ) -> io::Result<BoxStream> {
        let use_aes = true;
        let cached = if self.core.seconds > 0 {
            self.ticket_cache
                .read()
                .as_ref()
                .filter(|t| Instant::now() < t.expire)
                .map(|t| (t.pfs_key.clone(), t.ticket))
        } else {
            None
        };
        let begin = self
            .core
            .begin_handshake(
                use_aes,
                cached.as_ref().map(|(pk, tk)| (pk.as_slice(), tk)),
            )
            .map_err(io::Error::other)?;

        match begin {
            ClientHandshakeBegin::ZeroRtt {
                iv,
                united_key,
                pre_write,
                write_cipher,
            } => {
                let out_xor = if self.core.xor_mode == 2 {
                    let ctr = VlessCtr::new(&united_key, &iv).map_err(io::Error::other)?;
                    Some(VlessXorState::new(ctr, pre_write.len()))
                } else {
                    None
                };
                Ok(Box::new(VlessEncryptedStream {
                    inner: conn,
                    use_aes,
                    united_key,
                    pre_write: Some(pre_write),
                    write_aead: VlessAead {
                        cipher: write_cipher,
                        nonce: [0u8; 12],
                    },
                    peer_aead: None,
                    peer_padding_len: 0,
                    need_xor_peer_init: self.core.xor_mode == 2,
                    out_xor,
                    in_xor: None,
                    tx_wire: BytesMut::with_capacity(8300),
                    rx_wire: BytesMut::with_capacity(17408),
                    rx_plain: BytesMut::with_capacity(17408),
                    client_ref: Some(Arc::clone(self)),
                }))
            }
            ClientHandshakeBegin::OneRtt {
                chunks,
                gaps_ms,
                pending,
            } => {
                for (idx, chunk) in chunks.iter().enumerate() {
                    if !chunk.is_empty() {
                        conn.write_all(chunk).await?;
                        conn.flush().await?;
                    }
                    if let Some(&gap) = gaps_ms.get(idx) {
                        if gap > 0 {
                            tokio::time::sleep(Duration::from_millis(gap)).await;
                        }
                    }
                }
                let mut reply = vec![0u8; (1088 + 32 + 16) + 32 + 18];
                conn.read_exact(&mut reply).await?;
                let fin = VlessEncClientCore::finish_1rtt(*pending, &reply)
                    .map_err(io::Error::other)?;
                if self.core.seconds > 0 && fin.seconds > 0 {
                    *self.ticket_cache.write() = Some(TicketCacheState {
                        expire: Instant::now() + Duration::from_secs(fin.seconds as u64),
                        pfs_key: fin.pfs_key.clone(),
                        ticket: fin.ticket,
                    });
                }
                let (out_xor, in_xor) = if self.core.xor_mode == 2 {
                    let c_out =
                        VlessCtr::new(&fin.united_key, &fin.iv).map_err(io::Error::other)?;
                    let c_in =
                        VlessCtr::new(&fin.united_key, &fin.ticket).map_err(io::Error::other)?;
                    (
                        Some(VlessXorState::new(c_out, 0)),
                        Some(VlessXorState::new(c_in, fin.peer_padding_len)),
                    )
                } else {
                    (None, None)
                };
                Ok(Box::new(VlessEncryptedStream {
                    inner: conn,
                    use_aes,
                    united_key: fin.united_key,
                    pre_write: None,
                    write_aead: VlessAead {
                        cipher: fin.write_cipher,
                        nonce: fin.write_nonce,
                    },
                    peer_aead: Some(VlessAead {
                        cipher: fin.peer_cipher,
                        nonce: fin.peer_nonce,
                    }),
                    peer_padding_len: fin.peer_padding_len,
                    need_xor_peer_init: false,
                    out_xor,
                    in_xor,
                    tx_wire: BytesMut::with_capacity(8300),
                    rx_wire: BytesMut::with_capacity(17408),
                    rx_plain: BytesMut::with_capacity(17408),
                    client_ref: None,
                }))
            }
        }
    }
}

pub struct VlessServerDecryption {
    core: VlessEncServerCore,
}

impl VlessServerDecryption {
    pub fn parse(raw: &str) -> Result<Option<Arc<Self>>, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed == "none" {
            return Ok(None);
        }
        let parts: Vec<&str> = trimmed.split('.').collect();
        if parts.len() < 4 {
            return Err("invalid VLESS decryption string: missing components".into());
        }
        if parts[0] != "mlkem768x25519plus" {
            return Err(format!("unsupported VLESS decryption prefix: {}", parts[0]));
        }
        let xor_mode = match parts[1] {
            "native" => 0,
            "xorpub" => 1,
            "random" => 2,
            other => return Err(format!("unknown VLESS decryption mode: {other}")),
        };
        let sec_trimmed = parts[2].trim().trim_end_matches('s');
        let mut sec_iter = sec_trimmed.splitn(2, '-');
        let seconds_from: i64 = sec_iter
            .next()
            .unwrap_or("0")
            .parse()
            .map_err(|e| format!("invalid VLESS decryption seconds_from: {e}"))?;
        let seconds_to: i64 = match sec_iter.next() {
            Some(s) if !s.is_empty() => s
                .parse()
                .map_err(|e| format!("invalid VLESS decryption seconds_to: {e}"))?,
            _ => 0,
        };

        let mut padding_phase = true;
        let mut padding_parts = Vec::new();
        let mut keys = Vec::new();
        for seg in &parts[3..] {
            let s = seg.trim();
            if s.is_empty() {
                return Err("empty segment in VLESS decryption string".into());
            }
            if padding_phase && is_padding_segment(s) {
                padding_parts.push(s.to_string());
                continue;
            }
            if let Ok(decoded) = BASE64_URL_RAW.decode(s) {
                if decoded.len() == 32 || decoded.len() == 64 {
                    keys.push(decoded);
                    padding_phase = false;
                    continue;
                }
                return Err(format!("invalid VLESS decryption key length: {}", decoded.len()));
            }
            if padding_phase {
                padding_parts.push(s.to_string());
                continue;
            }
            return Err(format!("invalid VLESS decryption key: {s}"));
        }
        let padding = padding_parts.join(".");
        let core = VlessEncServerCore::init(keys, xor_mode, seconds_from, seconds_to, &padding)?;
        Ok(Some(Arc::new(Self { core })))
    }

    pub async fn handshake(&self, mut conn: BoxStream) -> io::Result<BoxStream> {
        let mut iv_and_relays = vec![0u8; 16 + self.core.relays_length];
        conn.read_exact(&mut iv_and_relays).await?;
        let mut enc_len = [0u8; 18];
        conn.read_exact(&mut enc_len).await?;

        let stage1 = self
            .core
            .decode_stage1(&iv_and_relays, &enc_len)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

        if stage1.length == 32 {
            let mut enc_ticket = [0u8; 32];
            conn.read_exact(&mut enc_ticket).await?;
            match self
                .core
                .finish_0rtt(stage1, &enc_ticket)
                .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))?
            {
                ServerZeroRttOutcome::ExpiredTicket { noise } => {
                    let _ = conn.write_all(&noise).await;
                    let _ = conn.flush().await;
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "expired VLESS 0-RTT ticket",
                    ));
                }
                ServerZeroRttOutcome::Success {
                    iv,
                    use_aes,
                    united_key,
                    pre_write,
                    write_cipher,
                    peer_cipher,
                } => {
                    let (out_xor, in_xor) = if self.core.xor_mode == 2 {
                        let c_out = VlessCtr::new(&united_key, &pre_write)
                            .map_err(io::Error::other)?;
                        let c_in = VlessCtr::new(&united_key, &iv).map_err(io::Error::other)?;
                        (
                            Some(VlessXorState::new(c_out, 16)),
                            Some(VlessXorState::new(c_in, 0)),
                        )
                    } else {
                        (None, None)
                    };
                    return Ok(Box::new(VlessEncryptedStream {
                        inner: conn,
                        use_aes,
                        united_key,
                        pre_write: Some(pre_write.to_vec()),
                        write_aead: VlessAead {
                            cipher: write_cipher,
                            nonce: [0u8; 12],
                        },
                        peer_aead: Some(VlessAead {
                            cipher: peer_cipher,
                            nonce: [0u8; 12],
                        }),
                        peer_padding_len: 0,
                        need_xor_peer_init: false,
                        out_xor,
                        in_xor,
                        tx_wire: BytesMut::with_capacity(8300),
                        rx_wire: BytesMut::with_capacity(17408),
                        rx_plain: BytesMut::with_capacity(17408),
                        client_ref: None,
                    }));
                }
            }
        }

        if stage1.length < 1184 + 32 + 16 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "VLESS 1-RTT PFS key too short",
            ));
        }
        let mut enc_pfs = vec![0u8; stage1.length];
        conn.read_exact(&mut enc_pfs).await?;
        let now_sec = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let mut res1 = self
            .core
            .finish_1rtt_hello(stage1, &enc_pfs, now_sec)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

        for (idx, chunk) in res1.server_hello_chunks.iter().enumerate() {
            if !chunk.is_empty() {
                conn.write_all(chunk).await?;
                conn.flush().await?;
            }
            if let Some(&gap) = res1.gaps_ms.get(idx) {
                if gap > 0 {
                    tokio::time::sleep(Duration::from_millis(gap)).await;
                }
            }
        }

        conn.read_exact(&mut enc_len).await?;
        let pad_len_dec = res1
            .nfs_aead
            .open_auto(&enc_len, &[])
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let pad_len = hiddify_vless_enc::decode_length(&pad_len_dec);
        let mut enc_pad = vec![0u8; pad_len];
        conn.read_exact(&mut enc_pad).await?;
        res1.nfs_aead
            .open_auto(&enc_pad, &[])
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

        let (out_xor, in_xor) = if self.core.xor_mode == 2 {
            let c_out =
                VlessCtr::new(&res1.united_key, &res1.ticket).map_err(io::Error::other)?;
            let c_in = VlessCtr::new(&res1.united_key, &res1.iv).map_err(io::Error::other)?;
            (
                Some(VlessXorState::new(c_out, 0)),
                Some(VlessXorState::new(c_in, 0)),
            )
        } else {
            (None, None)
        };

        Ok(Box::new(VlessEncryptedStream {
            inner: conn,
            use_aes: res1.use_aes,
            united_key: res1.united_key,
            pre_write: None,
            write_aead: VlessAead {
                cipher: res1.write_cipher,
                nonce: res1.write_nonce,
            },
            peer_aead: Some(VlessAead {
                cipher: res1.peer_cipher,
                nonce: res1.peer_nonce,
            }),
            peer_padding_len: 0,
            need_xor_peer_init: false,
            out_xor,
            in_xor,
            tx_wire: BytesMut::with_capacity(8300),
            rx_wire: BytesMut::with_capacity(17408),
            rx_plain: BytesMut::with_capacity(17408),
            client_ref: None,
        }))
    }
}

pub struct VlessEncryptedStream {
    inner: BoxStream,
    use_aes: bool,
    united_key: Vec<u8>,
    pre_write: Option<Vec<u8>>,
    write_aead: VlessAead,
    peer_aead: Option<VlessAead>,
    peer_padding_len: usize,
    need_xor_peer_init: bool,
    out_xor: Option<VlessXorState>,
    in_xor: Option<VlessXorState>,
    tx_wire: BytesMut,
    rx_wire: BytesMut,
    rx_plain: BytesMut,
    client_ref: Option<Arc<VlessClientEncryption>>,
}

impl AsyncRead for VlessEncryptedStream {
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

            if self.peer_aead.is_none() {
                if self.rx_wire.len() >= 16 {
                    let srv_rand = self.rx_wire.split_to(16);
                    let use_aes = self.use_aes;
                    let aead = VlessAead::new(&srv_rand, &self.united_key, use_aes);
                    self.peer_aead = Some(aead);
                    if self.need_xor_peer_init {
                        let ctr = VlessCtr::new(&self.united_key, &srv_rand)
                            .map_err(io::Error::other)?;
                        let mut x = VlessXorState::new(ctr, 0);
                        if !self.rx_wire.is_empty() {
                            x.process_read(&mut self.rx_wire);
                        }
                        self.in_xor = Some(x);
                        self.need_xor_peer_init = false;
                    }
                    continue;
                }
            } else if self.peer_padding_len > 0 {
                if self.rx_wire.len() >= self.peer_padding_len {
                    let plen = self.peer_padding_len;
                    let pad = self.rx_wire.split_to(plen);
                    self.peer_aead
                        .as_mut()
                        .unwrap()
                        .open_auto(&pad, &[])
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    self.peer_padding_len = 0;
                    continue;
                }
            } else if self.rx_wire.len() >= 5 {
                let (record_len, valid) = decode_header(&self.rx_wire[..5]);
                if !valid {
                    if let Some(cli) = self.client_ref.take() {
                        *cli.ticket_cache.write() = None;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::ConnectionReset,
                            "VLESS 0-RTT ticket rejected; new handshake needed",
                        )));
                    }
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid VLESS encryption record header",
                    )));
                }
                self.client_ref = None;
                if self.rx_wire.len() >= 5 + record_len {
                    let hdr = self.rx_wire.split_to(5);
                    let body = self.rx_wire.split_to(record_len);
                    let rotate = self.peer_aead.as_ref().unwrap().nonce == MAX_NONCE;
                    let plain = self
                        .peer_aead
                        .as_mut()
                        .unwrap()
                        .open_auto(&body, &hdr)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    if rotate {
                        let mut ctx_bytes = Vec::with_capacity(5 + record_len);
                        ctx_bytes.extend_from_slice(&hdr);
                        ctx_bytes.extend_from_slice(&body);
                        let new_aead =
                            VlessAead::new(&ctx_bytes, &self.united_key, self.use_aes);
                        self.peer_aead = Some(new_aead);
                    }
                    self.rx_plain.extend_from_slice(&plain);
                    continue;
                }
            }

            let mut tmp = [0u8; 8192];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut *self.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    let mut incoming = filled.to_vec();
                    if let Some(ref mut x) = self.in_xor {
                        x.process_read(&mut incoming);
                    } else if self.need_xor_peer_init && self.rx_wire.len() < 16 {
                        // First 16 bytes of 0-RTT server reply (`serverRandom`) are un-XORed;
                        // remaining bytes will be XORed right after `in_xor` is initialized above!
                    }
                    self.rx_wire.extend_from_slice(&incoming);
                }
            }
        }
    }
}

impl AsyncWrite for VlessEncryptedStream {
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
                        "VLESS encrypted stream write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => self.tx_wire.advance(n),
            }
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let take = buf.len().min(8192);
        let mut hdr = [0u8; 5];
        encode_header(&mut hdr, take + 16);
        let rotate = self.write_aead.nonce == MAX_NONCE;
        let ct = self.write_aead.seal_auto(&buf[..take], &hdr);
        let mut record = Vec::with_capacity(5 + ct.len());
        record.extend_from_slice(&hdr);
        record.extend_from_slice(&ct);
        if rotate {
            self.write_aead = VlessAead::new(&record, &self.united_key, self.use_aes);
        }

        let mut wire = if let Some(mut pre) = self.pre_write.take() {
            pre.extend_from_slice(&record);
            pre
        } else {
            record
        };
        if let Some(ref mut x) = self.out_xor {
            x.process_write(&mut wire);
        }
        self.tx_wire.extend_from_slice(&wire);

        while !self.tx_wire.is_empty() {
            let chunk: BytesMut = self.tx_wire.clone();
            match Pin::new(&mut *self.inner).poll_write(cx, &chunk) {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "VLESS encrypted stream write zero",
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

impl AsyncStream for VlessEncryptedStream {}

// ============================================================================
// 1. DirectOutbound, BlockOutbound, BridgeOutbound
// ============================================================================

pub struct DirectOutbound {
    tag: String,
    networks: Vec<String>,
    deps: Vec<String>,
    dialer: Arc<dyn Dialer>,
    proxy_protocol: u8,
}

impl DirectOutbound {
    pub fn from_options(
        tag: String,
        opts: &DirectOutboundOptions,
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
        Ok(Arc::new(Self {
            tag,
            networks: vec!["tcp".into(), "udp".into()],
            deps,
            dialer,
            proxy_protocol: opts.proxy_protocol,
        }))
    }
}

#[async_trait]
impl Dialer for DirectOutbound {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        let mut s = self.dialer.dial_stream(cancel, destination).await?;
        if self.proxy_protocol != 0 {
            let src = s
                .local_addr()
                .ok()
                .and_then(|a| a.socket_addr())
                .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
            let dst = destination
                .socket_addr()
                .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), destination.port));
            write_proxy_protocol_header(&mut s, self.proxy_protocol, src, dst).await?;
        }
        Ok(s)
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        self.dialer.listen_packet(cancel, destination).await
    }
}

#[async_trait]
impl Lifecycle for DirectOutbound {}

#[async_trait]
impl Outbound for DirectOutbound {
    fn outbound_type(&self) -> &str {
        TYPE_DIRECT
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
    async fn dial_with_context(
        &self,
        cancel: &CancelToken,
        ctx: &InboundContext,
    ) -> io::Result<BoxStream> {
        let mut s = self.dialer.dial_stream(cancel, &ctx.destination).await?;
        if self.proxy_protocol != 0 {
            let src = ctx
                .source
                .socket_addr()
                .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
            let dst = ctx
                .destination
                .socket_addr()
                .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), ctx.destination.port));
            write_proxy_protocol_header(&mut s, self.proxy_protocol, src, dst).await?;
        }
        Ok(s)
    }
}

pub struct BlockOutbound {
    tag: String,
    networks: Vec<String>,
}

impl BlockOutbound {
    pub fn from_options(tag: String, _opts: &StubOutboundOptions) -> Arc<Self> {
        Arc::new(Self {
            tag,
            networks: vec!["tcp".into(), "udp".into()],
        })
    }
}

#[async_trait]
impl Dialer for BlockOutbound {
    async fn dial_stream(
        &self,
        _cancel: &CancelToken,
        _destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "connection blocked by block outbound",
        ))
    }

    async fn listen_packet(
        &self,
        _cancel: &CancelToken,
        _destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "packet connection blocked by block outbound",
        ))
    }
}

#[async_trait]
impl Lifecycle for BlockOutbound {}

#[async_trait]
impl Outbound for BlockOutbound {
    fn outbound_type(&self) -> &str {
        TYPE_BLOCK
    }
    fn tag(&self) -> &str {
        &self.tag
    }
    fn networks(&self) -> &[String] {
        &self.networks
    }
}

pub struct BridgeOutbound {
    tag: String,
    networks: Vec<String>,
    dialer: Arc<dyn Dialer>,
}

impl BridgeOutbound {
    pub fn from_options(tag: String, opts: &BridgeOutboundOptions) -> Arc<Self> {
        let mut dopts = sing_box_option::protocol::DialerOptions::default();
        if !opts.interface.is_empty() {
            dopts.bind_interface = opts.interface.clone();
        }
        Arc::new(Self {
            tag,
            networks: vec!["tcp".into(), "udp".into()],
            dialer: Arc::new(build_system_dialer(&dopts)),
        })
    }
}

#[async_trait]
impl Dialer for BridgeOutbound {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        self.dialer.dial_stream(cancel, destination).await
    }
    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        self.dialer.listen_packet(cancel, destination).await
    }
}

#[async_trait]
impl Lifecycle for BridgeOutbound {}

#[async_trait]
impl Outbound for BridgeOutbound {
    fn outbound_type(&self) -> &str {
        TYPE_BRIDGE
    }
    fn tag(&self) -> &str {
        &self.tag
    }
    fn networks(&self) -> &[String] {
        &self.networks
    }
}

// ============================================================================
// 2. SocksOutbound & HttpOutbound
// ============================================================================

#[derive(Clone)]
struct ArcDialerRef(Arc<dyn Dialer>);

#[async_trait]
impl Dialer for ArcDialerRef {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        self.0.dial_stream(cancel, destination).await
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        self.0.listen_packet(cancel, destination).await
    }
}

async fn dial_uot_packet(
    dialer: &dyn Dialer,
    cancel: &CancelToken,
    destination: &Socksaddr,
    uot: &UDPOverTCPOptions,
) -> io::Result<ArcPacketConn> {
    let ver = if uot.version == 0 {
        UOT_VERSION
    } else {
        uot.version
    };
    let magic = request_destination(ver);
    let stream = dialer.dial_stream(cancel, &magic).await?;
    let conn = UotConn::new_lazy(
        stream,
        UotRequest {
            is_connect: false,
            destination: destination.clone(),
        },
    )?;
    Ok(Arc::new(conn))
}

pub struct SocksOutbound {
    tag: String,
    networks: Vec<String>,
    deps: Vec<String>,
    client: SocksClient<ArcDialerRef>,
    uot: Option<UDPOverTCPOptions>,
}

impl SocksOutbound {
    pub fn from_options(
        tag: String,
        opts: &SOCKSOutboundOptions,
        ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        if opts.server.server.is_empty() {
            return Err("socks: missing server address".into());
        }
        let port = if opts.server.server_port == 0 {
            1080
        } else {
            opts.server.server_port
        };
        let server_addr = Socksaddr::parse(&format!("{}:{port}", opts.server.server));
        let version = SocksVersion::parse(&opts.version).map_err(|e| e.to_string())?;
        let deps = if opts.dialer.detour.is_empty() {
            Vec::new()
        } else {
            vec![opts.dialer.detour.clone()]
        };
        let mut base = build_dialer(
            &opts.dialer,
            Some(Arc::clone(&ctx.outbound_manager)),
            Some(ctx.dns_manager()),
        )?;
        if let Some(ref tls_opts) = opts.tls {
            if let Some(tls_conn) = build_client_tls(&opts.server.server, tls_opts)? {
                base = Arc::new(TlsDialer {
                    inner: base,
                    tls: tls_conn,
                });
            }
        }
        let client = SocksClient::new(
            ArcDialerRef(base),
            server_addr,
            version,
            opts.username.clone(),
            opts.password.clone(),
        );
        let uot = opts.udp_over_tcp.clone().filter(|u| u.enabled);
        Ok(Arc::new(Self {
            tag,
            networks: default_networks(&opts.network),
            deps,
            client,
            uot,
        }))
    }
}

#[async_trait]
impl Dialer for SocksOutbound {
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
        if let Some(ref uot) = self.uot {
            return dial_uot_packet(&self.client, cancel, destination, uot).await;
        }
        self.client.listen_packet(cancel, destination).await
    }
}

#[async_trait]
impl Lifecycle for SocksOutbound {}

#[async_trait]
impl Outbound for SocksOutbound {
    fn outbound_type(&self) -> &str {
        TYPE_SOCKS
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

struct TlsDialer {
    inner: Arc<dyn Dialer>,
    tls: Arc<dyn TlsClientConnector>,
}

#[async_trait]
impl Dialer for TlsDialer {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        let tcp = self.inner.dial_stream(cancel, destination).await?;
        let tls_s = self.tls.connect(cancel, tcp).await?;
        Ok(Box::new(TlsIoAdapter(tls_s)))
    }
    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        self.inner.listen_packet(cancel, destination).await
    }
}

pub struct HttpOutbound {
    tag: String,
    networks: Vec<String>,
    deps: Vec<String>,
    client: HttpProxyClient<ArcDialerRef>,
}

impl HttpOutbound {
    pub fn from_options(
        tag: String,
        opts: &HTTPOutboundOptions,
        ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        if opts.server.server.is_empty() {
            return Err("http: missing server address".into());
        }
        let tls = if let Some(ref t) = opts.tls {
            build_client_tls(&opts.server.server, t)?
        } else {
            None
        };
        let port = if opts.server.server_port == 0 {
            if tls.is_some() { 443 } else { 80 }
        } else {
            opts.server.server_port
        };
        let server_addr = Socksaddr::parse(&format!("{}:{port}", opts.server.server));
        let deps = if opts.dialer.detour.is_empty() {
            Vec::new()
        } else {
            vec![opts.dialer.detour.clone()]
        };
        let base = build_dialer(
            &opts.dialer,
            Some(Arc::clone(&ctx.outbound_manager)),
            Some(ctx.dns_manager()),
        )?;
        let transport_dialer: Arc<dyn Dialer> = match tls {
            Some(t) => Arc::new(TlsDialer {
                inner: base,
                tls: t,
            }),
            None => base,
        };

        let mut hdrs = BTreeMap::new();
        let mut host_override = None;
        for (k, v) in &opts.headers {
            if k.eq_ignore_ascii_case("host") {
                if let Some(first) = v.iter().next() {
                    host_override = Some(first.clone());
                }
            } else {
                hdrs.insert(k.clone(), v.to_vec());
            }
        }
        let client = HttpProxyClient::new(
            ArcDialerRef(transport_dialer),
            HttpProxyClientOptions {
                server: server_addr,
                username: opts.username.clone(),
                password: opts.password.clone(),
                host_override,
                path: (!opts.path.is_empty()).then(|| opts.path.clone()),
                headers: hdrs,
            },
        );

        Ok(Arc::new(Self {
            tag,
            networks: vec!["tcp".into()],
            deps,
            client,
        }))
    }
}

#[async_trait]
impl Dialer for HttpOutbound {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        self.client.dial_stream(cancel, destination).await
    }

    async fn listen_packet(
        &self,
        _cancel: &CancelToken,
        _destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "http outbound does not transport raw UDP",
        ))
    }
}

#[async_trait]
impl Lifecycle for HttpOutbound {}

#[async_trait]
impl Outbound for HttpOutbound {
    fn outbound_type(&self) -> &str {
        TYPE_HTTP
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
// 3. ShadowsocksOutbound & ShadowsocksROutbound
// ============================================================================

struct SsMuxDialer {
    dialer: Arc<dyn Dialer>,
    server: Socksaddr,
    obfs: Option<SimpleObfsConfig>,
    method: Arc<ShadowsocksMethod>,
}

#[async_trait]
impl Dialer for SsMuxDialer {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        let mut raw = self.dialer.dial_stream(cancel, &self.server).await?;
        if let Some(ref cfg) = self.obfs {
            raw = Box::new(SimpleObfsClientStream::new(raw, cfg.clone()));
        }
        self.method.dial_stream(cancel, raw, destination.clone()).await
    }

    async fn listen_packet(
        &self,
        _cancel: &CancelToken,
        _destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "unused"))
    }
}

pub struct ShadowsocksOutbound {
    out_type: &'static str,
    tag: String,
    networks: Vec<String>,
    deps: Vec<String>,
    dialer: Arc<dyn Dialer>,
    server: Socksaddr,
    obfs: Option<SimpleObfsConfig>,
    method: Arc<ShadowsocksMethod>,
    uot: Option<UDPOverTCPOptions>,
    mux: Option<Arc<MuxClient>>,
}

impl ShadowsocksOutbound {
    pub fn from_options(
        tag: String,
        opts: &ShadowsocksOutboundOptions,
        ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        if opts.server.server.is_empty() {
            return Err("shadowsocks: missing server address".into());
        }
        let port = if opts.server.server_port == 0 {
            8388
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
        let obfs = if opts.plugin == "obfs-local" || opts.plugin == "simple-obfs" {
            Some(SimpleObfsConfig::parse_plugin_opts(&opts.plugin_opts, port)?)
        } else if !opts.plugin.is_empty() {
            return Err(format!("shadowsocks: unsupported SIP003 plugin {:?}", opts.plugin));
        } else {
            None
        };
        let method = ShadowsocksMethod::new(
            &opts.method,
            MethodOptions {
                password: opts.password.clone(),
                ..Default::default()
            },
        )
        .map_err(|e| e.to_string())?;
        let base_ss = Arc::new(SsMuxDialer {
            dialer: Arc::clone(&dialer),
            server: server.clone(),
            obfs: obfs.clone(),
            method: Arc::clone(&method),
        });
        let mux = build_mux_client(
            opts.multiplex.as_ref(),
            base_ss as Arc<dyn Dialer>,
            ctx.logger.clone(),
        )?;
        let uot = opts.udp_over_tcp.clone().filter(|u| u.enabled);

        Ok(Arc::new(Self {
            out_type: TYPE_SHADOWSOCKS,
            tag,
            networks: default_networks(&opts.network),
            deps,
            dialer,
            server,
            obfs,
            method,
            uot,
            mux,
        }))
    }

    pub fn from_ssr_options(
        tag: String,
        opts: &ShadowsocksROutboundOptions,
        ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        if opts.server.server.is_empty() {
            return Err("shadowsocksr: missing server address".into());
        }
        let port = if opts.server.server_port == 0 {
            8388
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
        let obfs = match opts.obfs.as_str() {
            "" | "plain" => None,
            "http_simple" | "http_post" => Some(SimpleObfsConfig {
                mode: SimpleObfsMode::Http,
                host: if opts.obfs_param.is_empty() {
                    "cloudfront.net".into()
                } else {
                    opts.obfs_param.clone()
                },
                port,
            }),
            "tls1.2_ticket_auth" | "tls1.2_ticket_fastauth" => Some(SimpleObfsConfig {
                mode: SimpleObfsMode::Tls,
                host: if opts.obfs_param.is_empty() {
                    "cloudfront.net".into()
                } else {
                    opts.obfs_param.clone()
                },
                port,
            }),
            other => return Err(format!("shadowsocksr: unsupported obfs {other:?}")),
        };
        let method = ShadowsocksMethod::new(
            &opts.method,
            MethodOptions {
                password: opts.password.clone(),
                ..Default::default()
            },
        )
        .map_err(|e| e.to_string())?;

        Ok(Arc::new(Self {
            out_type: TYPE_SHADOWSOCKSR,
            tag,
            networks: default_networks(&opts.network),
            deps,
            dialer,
            server,
            obfs,
            method,
            uot: None,
            mux: None,
        }))
    }

    async fn dial_raw_ss(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        let mut raw = self.dialer.dial_stream(cancel, &self.server).await?;
        if let Some(ref cfg) = self.obfs {
            raw = Box::new(SimpleObfsClientStream::new(raw, cfg.clone()));
        }
        self.method.dial_stream(cancel, raw, destination.clone()).await
    }
}

#[async_trait]
impl Dialer for ShadowsocksOutbound {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        if let Some(ref mux) = self.mux {
            return mux.dial_stream(cancel, destination).await;
        }
        self.dial_raw_ss(cancel, destination).await
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        if let Some(ref mux) = self.mux {
            return mux.listen_packet(cancel, destination).await;
        }
        if let Some(ref uot) = self.uot {
            let ver = if uot.version == 0 {
                UOT_VERSION
            } else {
                uot.version
            };
            let s = self.dial_raw_ss(cancel, &request_destination(ver)).await?;
            return Ok(Arc::new(UotConn::new_lazy(
                s,
                UotRequest {
                    is_connect: false,
                    destination: destination.clone(),
                },
            )?));
        }
        let inner = self.dialer.listen_packet(cancel, &self.server).await?;
        self.method.wrap_packet_conn(inner, self.server.clone())
    }
}

#[async_trait]
impl Lifecycle for ShadowsocksOutbound {}

#[async_trait]
impl Outbound for ShadowsocksOutbound {
    fn outbound_type(&self) -> &str {
        self.out_type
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
// 4. VMessOutbound & VLESSOutbound
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum V2UdpEncoding {
    Raw,
    PacketAddr,
    Xudp,
}

struct VmessMuxDialer {
    client: VmessClient,
    transport: Arc<V2RayClientTransport>,
}

#[async_trait]
impl Dialer for VmessMuxDialer {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        _destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        let s = self.transport.open_stream(cancel).await?;
        let vm = self.client.dial_early_conn(s, mux_destination())?;
        Ok(Box::new(vm))
    }
    async fn listen_packet(
        &self,
        _cancel: &CancelToken,
        _destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "unused"))
    }
}

pub struct VMessOutbound {
    tag: String,
    networks: Vec<String>,
    deps: Vec<String>,
    client: VmessClient,
    transport: Arc<V2RayClientTransport>,
    udp_encoding: V2UdpEncoding,
    mux: Option<Arc<MuxClient>>,
}

impl VMessOutbound {
    pub fn from_options(
        tag: String,
        opts: &VMessOutboundOptions,
        ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        if opts.server.server.is_empty() {
            return Err("vmess: missing server address".into());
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
        let udp_encoding = match opts.packet_encoding.as_str() {
            "" => V2UdpEncoding::Raw,
            "packetaddr" => V2UdpEncoding::PacketAddr,
            "xudp" => V2UdpEncoding::Xudp,
            other => return Err(format!("vmess: unknown packet_encoding {other:?}")),
        };
        let client = VmessClient::new(
            &opts.uuid,
            &opts.security,
            opts.alter_id.max(0) as usize,
            VmessClientOptions {
                global_padding: opts.global_padding,
                authenticated_length: opts.authenticated_length,
                time_fn: None,
            },
        )
        .map_err(|e| e.to_string())?;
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
        let mux = build_mux_client(
            opts.multiplex.as_ref(),
            Arc::new(VmessMuxDialer {
                client: client.clone(),
                transport: Arc::clone(&transport),
            }),
            ctx.logger.clone(),
        )?;

        Ok(Arc::new(Self {
            tag,
            networks: default_networks(&opts.network),
            deps,
            client,
            transport,
            udp_encoding,
            mux,
        }))
    }
}

#[async_trait]
impl Dialer for VMessOutbound {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        if let Some(ref mux) = self.mux {
            return mux.dial_stream(cancel, destination).await;
        }
        let s = self.transport.open_stream(cancel).await?;
        let vm = self.client.dial_early_conn(s, destination.clone())?;
        Ok(Box::new(vm))
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        if let Some(ref mux) = self.mux {
            return mux.listen_packet(cancel, destination).await;
        }
        let s = self.transport.open_stream(cancel).await?;
        match self.udp_encoding {
            V2UdpEncoding::Raw => {
                let p = self.client.dial_early_packet_conn(s, destination.clone())?;
                Ok(Arc::new(p))
            }
            V2UdpEncoding::PacketAddr => {
                let magic = Socksaddr::from_host_port(PACKET_ADDR_MAGIC_ADDRESS, 0);
                let p = self.client.dial_early_packet_conn(s, magic)?;
                Ok(Arc::new(PacketAddrConn::new(Arc::new(p), destination.clone())))
            }
            V2UdpEncoding::Xudp => self.client.dial_early_xudp_packet_conn(s, destination.clone()),
        }
    }
}

#[async_trait]
impl Lifecycle for VMessOutbound {
    async fn close(&self) -> io::Result<()> {
        self.transport.close().await;
        Ok(())
    }
}

#[async_trait]
impl Outbound for VMessOutbound {
    fn outbound_type(&self) -> &str {
        TYPE_VMESS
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

struct VlessMuxDialer {
    client: vless::Client,
    transport: Arc<V2RayClientTransport>,
    encryption: Option<Arc<VlessClientEncryption>>,
}

#[async_trait]
impl Dialer for VlessMuxDialer {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        _destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        let mut s = self.transport.open_stream(cancel).await?;
        if let Some(ref enc) = self.encryption {
            s = enc.handshake(s).await?;
        }
        self.client.dial_early_conn(s, mux_destination(), None)
    }
    async fn listen_packet(
        &self,
        _cancel: &CancelToken,
        _destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "unused"))
    }
}

pub struct VLESSOutbound {
    tag: String,
    networks: Vec<String>,
    deps: Vec<String>,
    client: vless::Client,
    transport: Arc<V2RayClientTransport>,
    encryption: Option<Arc<VlessClientEncryption>>,
    udp_encoding: V2UdpEncoding,
    mux: Option<Arc<MuxClient>>,
}

impl VLESSOutbound {
    pub fn from_options(
        tag: String,
        opts: &VLESSOutboundOptions,
        ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        if opts.server.server.is_empty() {
            return Err("vless: missing server address".into());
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
        let udp_encoding = match opts.packet_encoding.as_deref() {
            None | Some("xudp") => V2UdpEncoding::Xudp,
            Some("") => V2UdpEncoding::Raw,
            Some("packetaddr") => V2UdpEncoding::PacketAddr,
            Some(other) => return Err(format!("vless: unknown packet_encoding {other:?}")),
        };
        let encryption = VlessClientEncryption::parse(&opts.encryption)?;
        let mux_enabled = opts.multiplex.as_ref().is_some_and(|m| m.enabled);
        // Vision cannot run over a multiplexed connection (`protocol/vless/outbound.go:118-120`)
        let effective_flow = if mux_enabled {
            ""
        } else if opts.flow == "xtls-rprx-vision-udp443" {
            vless::FLOW_VISION
        } else {
            opts.flow.as_str()
        };
        if !effective_flow.is_empty()
            && opts.tls.as_ref().is_none_or(|t| !t.enabled)
            && encryption.is_none()
        {
            return Err("VLESS flow requires TLS, REALITY, or VLESS encryption".into());
        }

        let client = vless::Client::new(&opts.uuid, effective_flow).map_err(|e| e.to_string())?;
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
        let mux = build_mux_client(
            opts.multiplex.as_ref(),
            Arc::new(VlessMuxDialer {
                client: client.clone(),
                transport: Arc::clone(&transport),
                encryption: encryption.clone(),
            }),
            ctx.logger.clone(),
        )?;

        Ok(Arc::new(Self {
            tag,
            networks: default_networks(&opts.network),
            deps,
            client,
            transport,
            encryption,
            udp_encoding,
            mux,
        }))
    }
}

#[async_trait]
impl Dialer for VLESSOutbound {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        if let Some(ref mux) = self.mux {
            return mux.dial_stream(cancel, destination).await;
        }
        let mut s = self.transport.open_stream(cancel).await?;
        if let Some(ref enc) = self.encryption {
            s = enc.handshake(s).await?;
        }
        self.client.dial_early_conn(s, destination.clone(), None)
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
        if let Some(ref enc) = self.encryption {
            s = enc.handshake(s).await?;
        }
        match self.udp_encoding {
            V2UdpEncoding::Raw => Ok(Arc::new(
                self.client.dial_early_packet_conn(s, destination.clone()),
            )),
            V2UdpEncoding::PacketAddr => {
                let magic = Socksaddr::from_host_port(PACKET_ADDR_MAGIC_ADDRESS, 0);
                let p = self.client.dial_early_packet_conn(s, magic);
                Ok(Arc::new(PacketAddrConn::new(Arc::new(p), destination.clone())))
            }
            V2UdpEncoding::Xudp => self
                .client
                .dial_early_xudp_packet_conn(s, destination.clone(), None),
        }
    }
}

#[async_trait]
impl Lifecycle for VLESSOutbound {
    async fn close(&self) -> io::Result<()> {
        self.transport.close().await;
        Ok(())
    }
}

#[async_trait]
impl Outbound for VLESSOutbound {
    fn outbound_type(&self) -> &str {
        TYPE_VLESS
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
// 5. QUIC Outbounds (`HysteriaOutbound`, `Hysteria2Outbound`, `TuicOutbound`)
// ============================================================================

pub struct HysteriaOutbound {
    tag: String,
    networks: Vec<String>,
    deps: Vec<String>,
    client: Arc<HysteriaClient>,
}

impl HysteriaOutbound {
    pub fn from_options(
        tag: String,
        opts: &HysteriaOutboundOptions,
        ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        if opts.server.server.is_empty() {
            return Err("hysteria: missing server address".into());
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
        let server_name = opts
            .tls
            .as_ref()
            .map(|t| t.server_name.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| opts.server.server.clone());
        let tls_config = build_rustls_quic_client(opts.tls.as_ref(), &[HYSTERIA_DEFAULT_ALPN])?;
        let mut qopts = map_quic_options(&opts.quic);
        if opts.recv_window_conn > 0 {
            qopts.stream_receive_window = Some(opts.recv_window_conn);
        }
        if opts.recv_window > 0 {
            qopts.connection_receive_window = Some(opts.recv_window);
        }
        if opts.disable_mtu_discovery {
            qopts.disable_path_mtu_discovery = true;
        }
        let send_bps = opts
            .up
            .as_ref()
            .map(|m| m.0)
            .unwrap_or((opts.up_mbps.max(10) as u64) * MBPS_TO_BPS);
        let receive_bps = opts
            .down
            .as_ref()
            .map(|m| m.0)
            .unwrap_or((opts.down_mbps.max(50) as u64) * MBPS_TO_BPS);
        let password = if !opts.auth_str.is_empty() {
            opts.auth_str.clone()
        } else {
            String::from_utf8_lossy(opts.auth.0.as_slice()).into_owned()
        };
        let networks = default_networks(&opts.network);
        let udp_disabled = !networks.iter().any(|n| n == "udp");

        let client = HysteriaClient::new(HysteriaClientOptions {
            dialer,
            server_address,
            server_ports: opts.server_ports.to_vec(),
            hop_interval: opts
                .hop_interval
                .as_duration()
                .unwrap_or(Duration::from_secs(30)),
            server_name,
            tls_config,
            quic_options: qopts,
            password,
            xplus_password: opts.obfs.clone(),
            send_bps,
            receive_bps,
            udp_disabled,
        })
        .map_err(|e| e.to_string())?;

        Ok(Arc::new(Self {
            tag,
            networks,
            deps,
            client,
        }))
    }
}

#[async_trait]
impl Dialer for HysteriaOutbound {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        self.client.dial_stream(cancel, destination.clone()).await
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
impl Lifecycle for HysteriaOutbound {
    async fn close(&self) -> io::Result<()> {
        self.client.close().await;
        Ok(())
    }
}

#[async_trait]
impl Outbound for HysteriaOutbound {
    fn outbound_type(&self) -> &str {
        TYPE_HYSTERIA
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

pub struct Hysteria2Outbound {
    tag: String,
    networks: Vec<String>,
    deps: Vec<String>,
    client: Arc<Hysteria2Client>,
}

impl Hysteria2Outbound {
    pub fn from_options(
        tag: String,
        opts: &Hysteria2OutboundOptions,
        ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        if opts.server.server.is_empty() {
            return Err("hysteria2: missing server address".into());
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
        let server_name = opts
            .tls
            .as_ref()
            .map(|t| t.server_name.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| opts.server.server.clone());
        let tls_config = build_rustls_quic_client(opts.tls.as_ref(), &[b"h3"])?;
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
        let networks = default_networks(&opts.network);
        let udp_disabled = !networks.iter().any(|n| n == "udp");

        let client = Hysteria2Client::new(Hysteria2ClientOptions {
            dialer,
            server_address,
            server_ports: opts.server_ports.to_vec(),
            hop_interval: opts
                .hop_interval
                .as_duration()
                .unwrap_or(Duration::from_secs(30)),
            hop_interval_max: opts
                .hop_interval_max
                .as_duration()
                .unwrap_or_default(),
            server_name,
            tls_config,
            quic_options: map_quic_options(&opts.quic),
            password: opts.password.clone(),
            send_bps: (opts.up_mbps.max(0) as u64) * MBPS_TO_BPS,
            receive_bps: (opts.down_mbps.max(0) as u64) * MBPS_TO_BPS,
            obfs,
            udp_disabled,
        })
        .map_err(|e| e.to_string())?;

        Ok(Arc::new(Self {
            tag,
            networks,
            deps,
            client,
        }))
    }
}

#[async_trait]
impl Dialer for Hysteria2Outbound {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        self.client.dial_stream(cancel, destination.clone()).await
    }
    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        _destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        self.client.listen_packet(cancel).await
    }
}

#[async_trait]
impl Lifecycle for Hysteria2Outbound {
    async fn close(&self) -> io::Result<()> {
        self.client.close().await;
        Ok(())
    }
}

#[async_trait]
impl Outbound for Hysteria2Outbound {
    fn outbound_type(&self) -> &str {
        TYPE_HYSTERIA2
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

pub struct TuicOutbound {
    tag: String,
    networks: Vec<String>,
    deps: Vec<String>,
    client: Arc<TuicClient>,
    uot: bool,
}

impl TuicOutbound {
    pub fn from_options(
        tag: String,
        opts: &TUICOutboundOptions,
        ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        if opts.server.server.is_empty() {
            return Err("tuic: missing server address".into());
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
        let server_name = opts
            .tls
            .as_ref()
            .map(|t| t.server_name.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| opts.server.server.clone());
        let tls_config = build_rustls_quic_client(opts.tls.as_ref(), &[b"h3"])?;
        let uuid = parse_user_uuid(&opts.uuid);
        let udp_stream = opts.udp_relay_mode.eq_ignore_ascii_case("quic");
        let client = TuicClient::new(TuicClientOptions {
            dialer,
            server_address,
            server_name,
            tls_config,
            quic_options: map_quic_options(&opts.quic),
            uuid,
            password: opts.password.clone(),
            congestion_control: opts.congestion_control.clone(),
            udp_stream,
            zero_rtt_handshake: opts.zero_rtt_handshake,
            heartbeat: opts
                .heartbeat
                .as_duration()
                .unwrap_or(Duration::from_secs(10)),
        })
        .map_err(|e| e.to_string())?;

        Ok(Arc::new(Self {
            tag,
            networks: default_networks(&opts.network),
            deps,
            client,
            uot: opts.udp_over_stream,
        }))
    }
}

#[async_trait]
impl Dialer for TuicOutbound {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        self.client.dial_stream(cancel, destination.clone()).await
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        if self.uot {
            let s = self
                .client
                .dial_stream(cancel, request_destination(UOT_VERSION))
                .await?;
            return Ok(Arc::new(UotConn::new_lazy(
                s,
                UotRequest {
                    is_connect: false,
                    destination: destination.clone(),
                },
            )?));
        }
        self.client.listen_packet(cancel).await
    }
}

#[async_trait]
impl Lifecycle for TuicOutbound {
    async fn close(&self) -> io::Result<()> {
        self.client.close().await;
        Ok(())
    }
}

#[async_trait]
impl Outbound for TuicOutbound {
    fn outbound_type(&self) -> &str {
        TYPE_TUIC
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
// 6. AnyTlsOutbound, ShadowTlsOutbound, SnellOutbound
// ============================================================================

pub struct AnyTlsOutbound {
    tag: String,
    networks: Vec<String>,
    deps: Vec<String>,
    client: Arc<AnyTlsClient>,
}

impl AnyTlsOutbound {
    pub fn from_options(
        tag: String,
        opts: &AnyTLSOutboundOptions,
        ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        if opts.server.server.is_empty() {
            return Err("anytls: missing server address".into());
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
        let default_tls = OutboundTLSOptions {
            enabled: true,
            ..Default::default()
        };
        let tls_connector = build_client_tls(
            &opts.server.server,
            opts.tls.as_ref().unwrap_or(&default_tls),
        )?
        .ok_or_else(|| "anytls requires TLS enabled".to_string())?;

        let client = AnyTlsClient::new(AnyTlsClientOptions {
            password: opts.password.clone(),
            client_metadata: opts.client_metadata.clone(),
            dialer,
            tls_connector,
            server_address,
            idle_session_check_interval: opts
                .idle_session_check_interval
                .as_duration()
                .unwrap_or(Duration::from_secs(30)),
            idle_session_timeout: opts
                .idle_session_timeout
                .as_duration()
                .unwrap_or(Duration::from_secs(30)),
            min_idle_session: opts.min_idle_session.max(0) as usize,
            disable_reuse: false,
        })
        .map_err(|e| e.to_string())?;

        Ok(Arc::new(Self {
            tag,
            networks: vec!["tcp".into(), "udp".into()],
            deps,
            client,
        }))
    }
}

#[async_trait]
impl Dialer for AnyTlsOutbound {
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
impl Lifecycle for AnyTlsOutbound {
    async fn close(&self) -> io::Result<()> {
        self.client.close();
        Ok(())
    }
}

#[async_trait]
impl Outbound for AnyTlsOutbound {
    fn outbound_type(&self) -> &str {
        TYPE_ANYTLS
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

pub struct ShadowTlsOutbound {
    tag: String,
    networks: Vec<String>,
    deps: Vec<String>,
    client: Arc<ShadowTlsClient>,
}

impl ShadowTlsOutbound {
    pub fn from_options(
        tag: String,
        opts: &ShadowTLSOutboundOptions,
        ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        if opts.server.server.is_empty() {
            return Err("shadowtls: missing server address".into());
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
        let version = if opts.version == 0 {
            1
        } else {
            opts.version as u8
        };
        let sni = opts
            .tls
            .as_ref()
            .map(|t| t.server_name.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| opts.server.server.clone());
        let tls_connector = if version < 3 {
            let mut topts = opts.tls.clone().unwrap_or_default();
            topts.enabled = true;
            build_client_tls(&opts.server.server, &topts)?
        } else {
            None
        };
        let mut v3_tls = ShadowTlsV3TlsConfig {
            server_name: sni,
            ..Default::default()
        };
        if let Some(ref t) = opts.tls {
            v3_tls.insecure = t.insecure;
            v3_tls.alpn = t.alpn.iter().map(|a| a.as_bytes().to_vec()).collect();
        }
        let client = ShadowTlsClient::new(ShadowTlsClientConfig {
            version,
            password: opts.password.clone(),
            server,
            dialer,
            strict_mode: false,
            tls_connector,
            v3_tls,
        })
        .map_err(|e| e.to_string())?;

        Ok(Arc::new(Self {
            tag,
            networks: vec!["tcp".into()],
            deps,
            client,
        }))
    }
}

#[async_trait]
impl Dialer for ShadowTlsOutbound {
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
impl Lifecycle for ShadowTlsOutbound {}

#[async_trait]
impl Outbound for ShadowTlsOutbound {
    fn outbound_type(&self) -> &str {
        TYPE_SHADOWTLS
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

pub struct SnellOutbound {
    tag: String,
    networks: Vec<String>,
    deps: Vec<String>,
    client: Arc<SnellClient>,
}

impl SnellOutbound {
    pub fn from_options(
        tag: String,
        opts: &SnellOutboundOptions,
        ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        if opts.server.server.is_empty() {
            return Err("snell: missing server address".into());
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
        let client = match opts.version {
            6 => {
                let mode = SnellV6Mode::parse(&opts.mode).map_err(|e| e.to_string())?;
                SnellClient::new_v6(SnellV6ClientOptions {
                    psk: opts.psk.as_bytes().to_vec(),
                    user_key: opts.userkey.as_bytes().to_vec(),
                    mode,
                    reuse: opts.reuse,
                    dialer,
                    server,
                })
            }
            _ => {
                let obfs_mode = match opts.obfs_mode.as_str() {
                    "" | "none" => ObfsMode::None,
                    "http" => ObfsMode::Http,
                    "tls" => ObfsMode::Tls,
                    other => return Err(format!("snell: unknown obfs_mode {other:?}")),
                };
                SnellClient::new_v4(SnellV4ClientOptions {
                    psk: opts.psk.as_bytes().to_vec(),
                    user_key: opts.userkey.as_bytes().to_vec(),
                    reuse: opts.reuse,
                    obfs_mode,
                    obfs_host: opts.obfs_host.clone(),
                    obfs_uri: String::new(),
                    dialer,
                    server,
                })
            }
        }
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
impl Dialer for SnellOutbound {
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
impl Lifecycle for SnellOutbound {
    async fn close(&self) -> io::Result<()> {
        self.client.close();
        Ok(())
    }
}

#[async_trait]
impl Outbound for SnellOutbound {
    fn outbound_type(&self) -> &str {
        TYPE_SNELL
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
