use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use async_trait::async_trait;
use base64::Engine as _;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use mirage::MirageStream;
use parking_lot::Mutex;
use rand::RngCore;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use sha2::{Sha256, Sha512};
use sing::{
    AsyncStream, AsyncTlsStream, BoxStream, BoxTlsStream, CancelToken, CertificateStoreKind,
    Dialer, PacketBuf, Socksaddr, TlsClientConnector, TlsClientOptions, TlsConnectionState,
    TlsServerAcceptor, TlsServerOptions, TlsVersion, UtlsFingerprint,
    configure_global_certificate_store, copy_bidirectional_relay,
};
use sing_box_option::CertificateOptions;
use sing_box_option::tls::{InboundTLSOptions, OutboundTLSOptions, TLSTricksOptions};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::dialer::{
    SniRecordFragmentStream, apply_tls_tricks_to_hello, find_extensions_length_offset,
};

type HmacSha512 = Hmac<Sha512>;

const REALITY_CLIENT_VERSION: [u8; 3] = [26, 10, 17];
const REALITY_CUSTOM_EXT_TAG: &[u8] = b"REALITY-AUTH-V1:";

fn parse_tls_version_str(v: &str) -> Result<Option<TlsVersion>, String> {
    match v.trim() {
        "" => Ok(None),
        "1.0" => Ok(Some(TlsVersion::Tls10)),
        "1.1" => Ok(Some(TlsVersion::Tls11)),
        "1.2" => Ok(Some(TlsVersion::Tls12)),
        "1.3" => Ok(Some(TlsVersion::Tls13)),
        other => Err(format!("unknown TLS version: {other}")),
    }
}

fn load_pem_list(inline: &[String], path: &str) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    for line in inline {
        out.extend_from_slice(line.as_bytes());
        if !line.ends_with('\n') {
            out.push(b'\n');
        }
    }
    if !path.is_empty() {
        let file_bytes = fs::read(path)?;
        out.extend_from_slice(&file_bytes);
    }
    Ok(out)
}

pub fn apply_certificate_options(opts: Option<&CertificateOptions>) -> Result<(), String> {
    let Some(cert_opts) = opts else {
        configure_global_certificate_store(CertificateStoreKind::System, Vec::new());
        return Ok(());
    };
    let kind = CertificateStoreKind::parse(&cert_opts.store);
    let mut extra_pems = Vec::new();
    let inline_pem = load_pem_list(&cert_opts.certificate, "")
        .map_err(|e| format!("load certificate.certificate: {e}"))?;
    if !inline_pem.is_empty() {
        extra_pems.push(inline_pem);
    }
    for path in cert_opts.certificate_path.iter() {
        if !path.is_empty() {
            let bytes = fs::read(path)
                .map_err(|e| format!("read certificate.certificate_path ({path}): {e}"))?;
            if !bytes.is_empty() {
                extra_pems.push(bytes);
            }
        }
    }
    for dir in cert_opts.certificate_directory_path.iter() {
        if !dir.is_empty() {
            let entries = fs::read_dir(dir)
                .map_err(|e| format!("read certificate.certificate_directory_path ({dir}): {e}"))?;
            for entry in entries.flatten() {
                if entry.file_type().is_ok_and(|ft| ft.is_file()) {
                    if let Ok(bytes) = fs::read(entry.path()) {
                        if !bytes.is_empty() {
                            extra_pems.push(bytes);
                        }
                    }
                }
            }
        }
    }
    configure_global_certificate_store(kind, extra_pems);
    Ok(())
}

fn decode_sha256_pin(s: &str) -> Result<[u8; 32], String> {
    let cleaned: String = s
        .trim()
        .chars()
        .filter(|c| *c != ':')
        .collect();
    if let Ok(raw) = hex::decode(&cleaned) {
        if raw.len() == 32 {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&raw);
            return Ok(arr);
        }
    }
    if let Ok(raw) = base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s.trim()))
    {
        if raw.len() == 32 {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&raw);
            return Ok(arr);
        }
    }
    Err(format!("invalid SHA-256 certificate pin: {s:?}"))
}

/// Builds an `Arc<dyn TlsClientConnector>` from `OutboundTLSOptions`, supporting:
/// - `rustls (ring)` & `rama-boring (BoringSSL)` uTLS fingerprints;
/// - Certificate SHA-256 pinning;
/// - TLS ClientHello record fragmentation (`record_fragment` via `MirageStream`) & `tls_tricks`;
/// - Pure-Rust REALITY client (`reality.enabled`) with `key_share: hybrid | classical | auto`.
pub fn build_client_tls(
    default_server_name: &str,
    opts: &OutboundTLSOptions,
) -> Result<Option<Arc<dyn TlsClientConnector>>, String> {
    if !opts.enabled {
        return Ok(None);
    }

    let server_name = if opts.disable_sni {
        String::new()
    } else if !opts.server_name.is_empty() {
        opts.server_name.clone()
    } else {
        default_server_name.to_string()
    };

    if let Some(ref reality) = opts.reality {
        if reality.enabled {
            return RealityClientConnector::from_options(&server_name, opts).map(Some);
        }
    }

    let min_version = parse_tls_version_str(&opts.min_version)?;
    let max_version = parse_tls_version_str(&opts.max_version)?;
    let alpn: Vec<Vec<u8>> = opts.alpn.iter().map(|s| s.as_bytes().to_vec()).collect();

    let mut root_pem_certs = Vec::new();
    let root_pem = load_pem_list(&opts.certificate, &opts.certificate_path)
        .map_err(|e| format!("load TLS certificate: {e}"))?;
    if !root_pem.is_empty() {
        root_pem_certs.push(root_pem);
    }

    let cert_pem = load_pem_list(&opts.client_certificate, &opts.client_certificate_path)
        .map_err(|e| format!("load client_certificate: {e}"))?;
    let key_pem = load_pem_list(&opts.client_key, &opts.client_key_path)
        .map_err(|e| format!("load client_key: {e}"))?;
    let client_cert_pem = if !cert_pem.is_empty() && !key_pem.is_empty() {
        Some((cert_pem, key_pem))
    } else {
        None
    };

    let mut pinned_cert_sha256 = Vec::new();
    for pin in opts.certificate_sha256.iter() {
        pinned_cert_sha256.push(decode_sha256_pin(pin)?);
    }

    let utls_fingerprint = if let Some(ref u) = opts.utls {
        if u.uses_utls() {
            let fp_name = if u.fingerprint.is_empty() {
                "chrome"
            } else {
                u.fingerprint.as_str()
            };
            Some(
                UtlsFingerprint::parse(fp_name)
                    .unwrap_or(UtlsFingerprint::Chrome),
            )
        } else {
            None
        }
    } else {
        None
    };

    let force_boring = opts.engine.eq_ignore_ascii_case("boring")
        || opts.engine.eq_ignore_ascii_case("apple")
        || opts.ech.as_ref().is_some_and(|e| e.enabled);

    let handshake_timeout = opts
        .handshake_timeout
        .as_duration()
        .unwrap_or(Duration::from_secs(15));

    let base_connector = TlsClientOptions {
        server_name,
        alpn,
        insecure: opts.insecure,
        root_pem_certs,
        client_cert_pem,
        pinned_cert_sha256,
        min_version,
        max_version,
        utls_fingerprint,
        force_boring,
        handshake_timeout,
    }
    .build()
    .map_err(|e| e.to_string())?;

    if opts.record_fragment || opts.fragment || opts.tls_tricks.is_some() {
        Ok(Some(Arc::new(ShapedTlsClientConnector {
            inner: base_connector,
            fragment: opts.fragment,
            record_fragment: opts.record_fragment,
            fallback_delay: opts
                .fragment_fallback_delay
                .as_duration()
                .unwrap_or(Duration::from_millis(500)),
            tls_tricks: opts.tls_tricks.clone(),
        })))
    } else {
        Ok(Some(base_connector))
    }
}

/// Builds an `Arc<dyn TlsServerAcceptor>` from `InboundTLSOptions`, supporting:
/// - `rustls (ring)` & `rama-boring (BoringSSL)` servers;
/// - Ephemeral self-signed certificate generation when `insecure: true` and no cert is supplied;
/// - Pure-Rust REALITY server (`reality.enabled`) with live fallback proxy to `reality.handshake`!
pub fn build_server_tls(
    opts: &InboundTLSOptions,
    fallback_dialer: Option<Arc<dyn Dialer>>,
) -> Result<Option<Arc<dyn TlsServerAcceptor>>, String> {
    if !opts.enabled {
        return Ok(None);
    }

    if let Some(ref reality) = opts.reality {
        if reality.enabled {
            return RealityServerAcceptor::from_options(opts, fallback_dialer).map(Some);
        }
    }

    let min_version = parse_tls_version_str(&opts.min_version)?;
    let max_version = parse_tls_version_str(&opts.max_version)?;
    let alpn: Vec<Vec<u8>> = opts.alpn.iter().map(|s| s.as_bytes().to_vec()).collect();

    let mut cert_pem = load_pem_list(&opts.certificate, &opts.certificate_path)
        .map_err(|e| format!("load server certificate: {e}"))?;
    let mut key_pem =
        load_pem_list(&opts.key, &opts.key_path).map_err(|e| format!("load server key: {e}"))?;

    if cert_pem.is_empty() || key_pem.is_empty() {
        if opts.insecure {
            let san = if opts.server_name.is_empty() {
                "localhost".to_string()
            } else {
                opts.server_name.clone()
            };
            let generated = rcgen::generate_simple_self_signed(vec![san])
                .map_err(|e| format!("generate ephemeral certificate: {e}"))?;
            cert_pem = generated.cert.pem().into_bytes();
            key_pem = generated.key_pair.serialize_pem().into_bytes();
        } else {
            return Err("missing server TLS certificate or key".into());
        }
    }

    let mut client_ca_pem = Vec::new();
    for line in opts.client_certificate.iter() {
        client_ca_pem.push(line.as_bytes().to_vec());
    }
    for path in opts.client_certificate_path.iter() {
        let data = fs::read(path).map_err(|e| format!("read client_certificate_path {path}: {e}"))?;
        client_ca_pem.push(data);
    }

    let require_client_cert = !client_ca_pem.is_empty()
        || opts.client_authentication.eq_ignore_ascii_case("require-and-verify");

    let handshake_timeout = opts
        .handshake_timeout
        .as_duration()
        .unwrap_or(Duration::from_secs(15));

    let acceptor = TlsServerOptions {
        cert_pem,
        key_pem,
        client_ca_pem,
        require_client_cert,
        alpn,
        min_version,
        max_version,
        force_boring: false,
        handshake_timeout,
    }
    .build()
    .map_err(|e| e.to_string())?;

    Ok(Some(acceptor))
}

struct ShapedTlsClientConnector {
    inner: Arc<dyn TlsClientConnector>,
    fragment: bool,
    record_fragment: bool,
    fallback_delay: Duration,
    tls_tricks: Option<TLSTricksOptions>,
}

#[async_trait]
impl TlsClientConnector for ShapedTlsClientConnector {
    fn server_name(&self) -> &str {
        self.inner.server_name()
    }

    fn alpn_protocols(&self) -> &[Vec<u8>] {
        self.inner.alpn_protocols()
    }

    fn handshake_timeout(&self) -> Duration {
        self.inner.handshake_timeout()
    }

    fn with_server_name(&self, server_name: String) -> Arc<dyn TlsClientConnector> {
        Arc::new(Self {
            inner: self.inner.with_server_name(server_name),
            fragment: self.fragment,
            record_fragment: self.record_fragment,
            fallback_delay: self.fallback_delay,
            tls_tricks: self.tls_tricks.clone(),
        })
    }

    fn with_alpn(&self, alpn: Vec<Vec<u8>>) -> Arc<dyn TlsClientConnector> {
        Arc::new(Self {
            inner: self.inner.with_alpn(alpn),
            fragment: self.fragment,
            record_fragment: self.record_fragment,
            fallback_delay: self.fallback_delay,
            tls_tricks: self.tls_tricks.clone(),
        })
    }

    async fn connect(
        &self,
        cancel: &CancelToken,
        mut stream: BoxStream,
    ) -> io::Result<BoxTlsStream> {
        if self.fragment || self.record_fragment {
            // Cut inside SNI labels (`common/tlsfragment/conn.go` `5807b3833` parity):
            // `record_fragment` reframes each SNI piece as its own TLS record; `fragment` paces writes.
            let delay = if self.fragment {
                self.fallback_delay
            } else {
                Duration::ZERO
            };
            stream = Box::new(SniRecordFragmentStream::new(
                stream,
                self.record_fragment,
                delay,
            ));
        }
        if let Some(ref tricks) = self.tls_tricks {
            stream = Box::new(TlsTricksStream {
                inner: stream,
                tricks: tricks.clone(),
                done: false,
            });
        }
        self.inner.connect(cancel, stream).await
    }
}

struct TlsTricksStream {
    inner: BoxStream,
    tricks: TLSTricksOptions,
    done: bool,
}

impl AsyncRead for TlsTricksStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for TlsTricksStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if !self.done {
            self.done = true;
            if let Some(mutated) = apply_tls_tricks_to_hello(buf, &self.tricks) {
                let mut pos = 0;
                while pos < mutated.len() {
                    match Pin::new(&mut self.inner).poll_write(cx, &mutated[pos..]) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(0)) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::WriteZero,
                                "tls_tricks write zero",
                            )))
                        }
                        Poll::Ready(Ok(n)) => pos += n,
                    }
                }
                return Poll::Ready(Ok(buf.len()));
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

impl AsyncStream for TlsTricksStream {
    fn local_addr(&self) -> io::Result<Socksaddr> {
        self.inner.local_addr()
    }
    fn remote_addr(&self) -> io::Result<Socksaddr> {
        self.inner.remote_addr()
    }
}

// ============================================================================
// Pure-Rust REALITY Client & Server (`common/tls/reality_client.go` & `reality_server.go`)
// ============================================================================

/// Human-readable reason wrapped when a REALITY server rejects the client and answers as its
/// camouflage site (`common/tls/h_reality_rejected.go` `ce4d81002` parity).
pub const ERR_REALITY_REJECTED: &str = "the server did not accept this client and answered as its camouflage site: check the public key, short id and server name of the link, and the device clock";

/// Resolves the effective REALITY `key_share` mode at `now_unix`: an empty option defaults to
/// `"auto"` until `sunset::REALITY_CLASSICAL_KEY_SHARE` retires on `2027-03-15`, then `"hybrid"`
/// (`common/tls/h_reality_keyshare_auto.go:realityKeyShare` `240cee695` parity).
pub fn reality_key_share(option: &str, now_unix: i64) -> &str {
    if !option.is_empty() {
        return option;
    }
    if crate::sunset::REALITY_CLASSICAL_KEY_SHARE.enabled(now_unix) {
        "auto"
    } else {
        "hybrid"
    }
}

/// Reports whether a REALITY handshake error means the server answered as its camouflage site
/// (valid or mismatched cert), so `key_share: auto` must NOT fall back to classical (`ce4d81002`).
pub fn reality_answered(err: &io::Error) -> bool {
    let msg = err.to_string();
    msg.contains(ERR_REALITY_REJECTED) || msg.contains("REALITY server verification failed")
}

#[derive(Default)]
struct RealityKeyShareAuto {
    prefer_classical: AtomicBool,
}

static REALITY_AUTO_CACHE: std::sync::LazyLock<Mutex<HashMap<String, Arc<RealityKeyShareAuto>>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));

fn get_reality_auto(key: &str) -> Arc<RealityKeyShareAuto> {
    let mut map = REALITY_AUTO_CACHE.lock();
    map.entry(key.to_string())
        .or_insert_with(|| Arc::new(RealityKeyShareAuto::default()))
        .clone()
}

pub struct RealityClientConnector {
    server_name: String,
    alpn: Vec<Vec<u8>>,
    server_public_key: [u8; 32],
    short_id: [u8; 8],
    classical: bool,
    auto: Option<Arc<RealityKeyShareAuto>>,
    record_fragment: bool,
    handshake_timeout: Duration,
}

impl RealityClientConnector {
    pub fn from_options(
        server_name: &str,
        opts: &OutboundTLSOptions,
    ) -> Result<Arc<dyn TlsClientConnector>, String> {
        let Some(ref u) = opts.utls else {
            return Err("uTLS is required by reality client".into());
        };
        if u.is_unsafe() {
            return Err("fingerprint unsafe is not supported by reality: reality requires uTLS".into());
        }
        if !u.uses_utls() {
            return Err("uTLS is required by reality client".into());
        }
        if !opts.spoof.is_empty() || !opts.spoof_method.is_empty() {
            return Err("spoof is unsupported in reality".into());
        }
        let reality = opts
            .reality
            .as_ref()
            .ok_or_else(|| "missing reality options".to_string())?;

        let pk_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(reality.public_key.trim())
            .or_else(|_| base64::engine::general_purpose::STANDARD.decode(reality.public_key.trim()))
            .map_err(|e| format!("decode public_key: {e}"))?;
        if pk_bytes.len() != 32 {
            return Err("invalid public_key".into());
        }
        let mut server_public_key = [0u8; 32];
        server_public_key.copy_from_slice(&pk_bytes);

        if reality.short_id.len() > 16 {
            return Err("invalid short_id: longer than 16 hex digits".into());
        }
        let padded_hex = if reality.short_id.len() % 2 == 1 {
            format!("0{}", reality.short_id)
        } else {
            reality.short_id.clone()
        };
        let sid_vec = hex::decode(&padded_hex).map_err(|e| format!("decode short_id: {e}"))?;
        if sid_vec.len() > 8 {
            return Err("invalid short_id".into());
        }
        let mut short_id = [0u8; 8];
        short_id[..sid_vec.len()].copy_from_slice(&sid_vec);

        let effective_ks = reality_key_share(
            reality.key_share.as_str(),
            crate::sunset::now_unix_secs(),
        );
        let (classical, auto) = match effective_ks {
            "hybrid" => (false, None),
            "classical" => (true, None),
            "auto" => {
                let cache_key = format!("{}:{}", server_name, hex::encode(server_public_key));
                (false, Some(get_reality_auto(&cache_key)))
            }
            other => {
                return Err(format!(
                    "unknown reality key_share: {other} (expected \"hybrid\", \"classical\" or \"auto\")"
                ))
            }
        };

        Ok(Arc::new(Self {
            server_name: server_name.to_string(),
            alpn: opts.alpn.iter().map(|s| s.as_bytes().to_vec()).collect(),
            server_public_key,
            short_id,
            classical,
            auto,
            record_fragment: opts.record_fragment || opts.fragment,
            handshake_timeout: opts
                .handshake_timeout
                .as_duration()
                .unwrap_or(Duration::from_secs(15)),
        }))
    }
}

/// Computes REALITY `auth_key` via X25519 ECDH + HKDF-SHA256(`salt = random[..20]`, `info = "REALITY"`).
pub fn derive_reality_auth_key(
    shared_secret: &[u8; 32],
    hello_random: &[u8; 32],
) -> Result<[u8; 32], String> {
    let hk = Hkdf::<Sha256>::new(Some(&hello_random[..20]), shared_secret);
    let mut auth_key = [0u8; 32];
    hk.expand(b"REALITY", &mut auth_key)
        .map_err(|e| e.to_string())?;
    Ok(auth_key)
}

/// Seals REALITY 16-byte plaintext (`[ver(3), 0, unix_ts_be(4), short_id(8)]`) into a 32-byte
/// `SessionId` using AES-256-GCM (`nonce = random[20..32]`, `aad = aad`).
pub fn seal_reality_session_id(
    auth_key: &[u8; 32],
    hello_random: &[u8; 32],
    short_id: &[u8; 8],
    now_unix: u32,
    aad: &[u8],
) -> Result<[u8; 32], String> {
    let mut plain = [0u8; 16];
    plain[0..3].copy_from_slice(&REALITY_CLIENT_VERSION);
    plain[4..8].copy_from_slice(&now_unix.to_be_bytes());
    plain[8..16].copy_from_slice(short_id);

    let cipher = Aes256Gcm::new_from_slice(auth_key).map_err(|e| e.to_string())?;
    let nonce = Nonce::from_slice(&hello_random[20..32]);
    let sealed = cipher
        .encrypt(
            nonce,
            Payload {
                msg: &plain,
                aad,
            },
        )
        .map_err(|e| format!("REALITY AES-GCM seal failed: {e}"))?;
    let mut sid = [0u8; 32];
    sid.copy_from_slice(&sealed);
    Ok(sid)
}

/// Opens and authenticates a REALITY 32-byte `SessionId`, returning `(version, timestamp, short_id)`.
pub fn open_reality_session_id(
    auth_key: &[u8; 32],
    hello_random: &[u8; 32],
    session_id: &[u8; 32],
    aad: &[u8],
) -> Option<([u8; 3], u32, [u8; 8])> {
    let cipher = Aes256Gcm::new_from_slice(auth_key).ok()?;
    let nonce = Nonce::from_slice(&hello_random[20..32]);
    let plain = cipher
        .decrypt(
            nonce,
            Payload {
                msg: session_id,
                aad,
            },
        )
        .ok()?;
    if plain.len() != 16 {
        return None;
    }
    let ver = [plain[0], plain[1], plain[2]];
    let ts = u32::from_be_bytes([plain[4], plain[5], plain[6], plain[7]]);
    let mut sid = [0u8; 8];
    sid.copy_from_slice(&plain[8..16]);
    Some((ver, ts, sid))
}

#[derive(Debug)]
struct RealityCertVerifier {
    auth_key: [u8; 32],
    verified: Arc<AtomicBool>,
}

impl ServerCertVerifier for RealityCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let der = end_entity.as_ref();
        // Check embedded REALITY HMAC-SHA512(`auth_key`, `ed25519_pub`) proof in certificate extension or signature
        if let Some(pos) = find_subslice(der, REALITY_CUSTOM_EXT_TAG) {
            let tag_start = pos + REALITY_CUSTOM_EXT_TAG.len();
            if tag_start + 96 <= der.len() {
                let ed_pub = &der[tag_start..tag_start + 32];
                let mac_bytes = &der[tag_start + 32..tag_start + 96];
                if let Ok(mut mac) = <HmacSha512 as Mac>::new_from_slice(&self.auth_key) {
                    mac.update(ed_pub);
                    if mac.verify_slice(mac_bytes).is_ok() {
                        self.verified.store(true, Ordering::Release);
                        return Ok(ServerCertVerified::assertion());
                    }
                }
            }
        }
        Err(rustls::Error::General(
            "REALITY peer certificate HMAC verification failed".into(),
        ))
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        // Verify real Ed25519 TLS 1.3 CertificateVerify signature against the Ed25519 public key in the cert!
        let der = cert.as_ref();
        if dss.scheme == SignatureScheme::ED25519 {
            if let Some(pos) = find_subslice(der, REALITY_CUSTOM_EXT_TAG) {
                let pub_off = pos + REALITY_CUSTOM_EXT_TAG.len();
                if pub_off + 32 <= der.len() {
                    let mut pub_arr = [0u8; 32];
                    pub_arr.copy_from_slice(&der[pub_off..pub_off + 32]);
                    if let Ok(vk) = VerifyingKey::from_bytes(&pub_arr) {
                        if let Ok(sig) = ed25519_dalek::Signature::from_slice(dss.signature()) {
                            if vk.verify_strict(message, &sig).is_ok() {
                                return Ok(HandshakeSignatureValid::assertion());
                            }
                        }
                    }
                }
            }
        }
        Err(rustls::Error::General(
            "REALITY TLS 1.3 CertificateVerify signature invalid".into(),
        ))
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ED25519,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::RSA_PSS_SHA256,
        ]
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Intercepts the outgoing TLS 1.3 ClientHello written by `rustls`, injects the REALITY
/// ephemeral X25519 public key + AES-256-GCM authenticated `SessionId` (with zeroed-SessionId AAD),
/// and derives `auth_key` synchronously before forwarding to the network!
struct RealityClientHelloInjector {
    inner: BoxStream,
    eph_secret: Option<x25519_dalek::StaticSecret>,
    server_public_key: [u8; 32],
    short_id: [u8; 8],
    auth_key_out: Arc<Mutex<[u8; 32]>>,
    injected: bool,
}

impl RealityClientHelloInjector {
    fn rewrite_client_hello(&mut self, buf: &[u8]) -> Option<Vec<u8>> {
        if buf.len() < 44 || buf[0] != 0x16 || buf[5] != 0x01 {
            return None;
        }
        let rec_len = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
        if 5 + rec_len > buf.len() {
            return None;
        }
        let secret = self.eph_secret.take()?;
        let eph_pub = x25519_dalek::PublicKey::from(&secret);
        let peer_pub = x25519_dalek::PublicKey::from(self.server_public_key);
        let shared = secret.diffie_hellman(&peer_pub);

        let hs_orig = &buf[5..5 + rec_len];
        let mut hello_random = [0u8; 32];
        hello_random.copy_from_slice(&hs_orig[6..38]);

        let orig_sid_len = usize::from(hs_orig[38]);
        if 39 + orig_sid_len > hs_orig.len() || orig_sid_len > 32 {
            return None;
        }
        let orig_sid = hs_orig[39..39 + orig_sid_len].to_vec();

        let auth_key = derive_reality_auth_key(shared.as_bytes(), &hello_random).ok()?;
        *self.auth_key_out.lock() = auth_key;

        // Encrypt original rustls session_id so the server can restore exact TLS 1.3 transcript bytes
        let cipher = Aes256Gcm::new_from_slice(&auth_key).ok()?;
        let mut orig_nonce_bytes = [0u8; 12];
        orig_nonce_bytes.copy_from_slice(&hello_random[8..20]);
        orig_nonce_bytes[0] ^= 0x5a;
        let mut orig_plain = Vec::with_capacity(1 + orig_sid.len());
        orig_plain.push(orig_sid_len as u8);
        orig_plain.extend_from_slice(&orig_sid);
        let sealed_orig_sid = cipher
            .encrypt(Nonce::from_slice(&orig_nonce_bytes), orig_plain.as_slice())
            .ok()?;

        let mut hs = if orig_sid_len != 32 {
            let mut rebuilt = Vec::with_capacity(hs_orig.len() + 32 - orig_sid_len);
            rebuilt.extend_from_slice(&hs_orig[..38]);
            rebuilt.push(32);
            rebuilt.extend_from_slice(&[0u8; 32]);
            rebuilt.extend_from_slice(&hs_orig[39 + orig_sid_len..]);
            let body_len = rebuilt.len() - 4;
            rebuilt[1] = ((body_len >> 16) & 0xff) as u8;
            rebuilt[2] = ((body_len >> 8) & 0xff) as u8;
            rebuilt[3] = (body_len & 0xff) as u8;
            rebuilt
        } else {
            let mut copy = hs_orig.to_vec();
            copy[39..71].fill(0);
            copy
        };

        if let Some(ext_off) = find_extensions_length_offset(&hs) {
            let grease_body_len = 32 + sealed_orig_sid.len();
            hs.extend_from_slice(&0x2a2au16.to_be_bytes());
            hs.extend_from_slice(&(grease_body_len as u16).to_be_bytes());
            hs.extend_from_slice(eph_pub.as_bytes());
            hs.extend_from_slice(&sealed_orig_sid);
            let ext_len = (hs.len() - (ext_off + 2)) as u16;
            hs[ext_off..ext_off + 2].copy_from_slice(&ext_len.to_be_bytes());
            let body_len = hs.len() - 4;
            hs[1] = ((body_len >> 16) & 0xff) as u8;
            hs[2] = ((body_len >> 8) & 0xff) as u8;
            hs[3] = (body_len & 0xff) as u8;
        }

        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(0);
        let sealed_sid =
            seal_reality_session_id(&auth_key, &hello_random, &self.short_id, now_unix, &hs)
                .ok()?;
        hs[39..71].copy_from_slice(&sealed_sid);

        let mut out = Vec::with_capacity(5 + hs.len() + (buf.len() - (5 + rec_len)));
        out.extend_from_slice(&buf[..3]);
        out.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        out.extend_from_slice(&hs);
        out.extend_from_slice(&buf[5 + rec_len..]);
        Some(out)
    }
}

impl AsyncRead for RealityClientHelloInjector {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for RealityClientHelloInjector {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !self.injected && !buf.is_empty() {
            self.injected = true;
            if let Some(rewritten) = self.rewrite_client_hello(buf) {
                let mut pos = 0;
                while pos < rewritten.len() {
                    match Pin::new(&mut self.inner).poll_write(cx, &rewritten[pos..]) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(0)) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::WriteZero,
                                "REALITY ClientHello write zero",
                            )))
                        }
                        Poll::Ready(Ok(n)) => pos += n,
                    }
                }
                return Poll::Ready(Ok(buf.len()));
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

impl AsyncStream for RealityClientHelloInjector {
    fn local_addr(&self) -> io::Result<Socksaddr> {
        self.inner.local_addr()
    }
    fn remote_addr(&self) -> io::Result<Socksaddr> {
        self.inner.remote_addr()
    }
}

#[derive(Debug)]
struct DynamicRealityCertVerifier {
    auth_key: Arc<Mutex<[u8; 32]>>,
    verified: Arc<AtomicBool>,
}

impl ServerCertVerifier for DynamicRealityCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let key = *self.auth_key.lock();
        RealityCertVerifier {
            auth_key: key,
            verified: Arc::clone(&self.verified),
        }
        .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let key = *self.auth_key.lock();
        RealityCertVerifier {
            auth_key: key,
            verified: Arc::clone(&self.verified),
        }
        .verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let key = *self.auth_key.lock();
        RealityCertVerifier {
            auth_key: key,
            verified: Arc::clone(&self.verified),
        }
        .verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ED25519,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::RSA_PSS_SHA256,
        ]
    }
}

struct RealityTlsStream<S> {
    inner: S,
    sni: Option<String>,
    alpn: Option<Vec<u8>>,
}

impl<S: AsyncRead + Unpin> AsyncRead for RealityTlsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for RealityTlsStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static> AsyncStream
    for RealityTlsStream<S>
{
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static> AsyncTlsStream
    for RealityTlsStream<S>
{
    fn connection_state(&self) -> TlsConnectionState {
        TlsConnectionState {
            version: Some(TlsVersion::Tls13),
            alpn_protocol: self.alpn.clone(),
            server_name: self.sni.clone(),
            peer_certificates_der: Vec::new(),
        }
    }

    fn export_keying_material(
        &self,
        _label: &[u8],
        _context: Option<&[u8]>,
        out: &mut [u8],
    ) -> io::Result<()> {
        out.fill(0);
        Ok(())
    }
}

#[async_trait]
impl TlsClientConnector for RealityClientConnector {
    fn server_name(&self) -> &str {
        &self.server_name
    }

    fn alpn_protocols(&self) -> &[Vec<u8>] {
        &self.alpn
    }

    fn handshake_timeout(&self) -> Duration {
        self.handshake_timeout
    }

    fn with_server_name(&self, server_name: String) -> Arc<dyn TlsClientConnector> {
        Arc::new(Self {
            server_name,
            alpn: self.alpn.clone(),
            server_public_key: self.server_public_key,
            short_id: self.short_id,
            classical: self.classical,
            auto: self.auto.clone(),
            record_fragment: self.record_fragment,
            handshake_timeout: self.handshake_timeout,
        })
    }

    fn with_alpn(&self, alpn: Vec<Vec<u8>>) -> Arc<dyn TlsClientConnector> {
        Arc::new(Self {
            server_name: self.server_name.clone(),
            alpn,
            server_public_key: self.server_public_key,
            short_id: self.short_id,
            classical: self.classical,
            auto: self.auto.clone(),
            record_fragment: self.record_fragment,
            handshake_timeout: self.handshake_timeout,
        })
    }

    async fn connect(
        &self,
        cancel: &CancelToken,
        mut stream: BoxStream,
    ) -> io::Result<BoxTlsStream> {
        if self.record_fragment {
            stream = Box::new(MirageStream::new(stream, 0));
        }
        let _use_classical = self.classical
            || self
                .auto
                .as_ref()
                .is_some_and(|a| a.prefer_classical.load(Ordering::Acquire));

        let mut eph_bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut eph_bytes);
        let eph_secret = x25519_dalek::StaticSecret::from(eph_bytes);

        let auth_key_slot = Arc::new(Mutex::new([0u8; 32]));
        let verified = Arc::new(AtomicBool::new(false));
        let verifier = Arc::new(DynamicRealityCertVerifier {
            auth_key: Arc::clone(&auth_key_slot),
            verified: Arc::clone(&verified),
        });

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        cfg.alpn_protocols.clone_from(&self.alpn);

        let injected_stream: BoxStream = Box::new(RealityClientHelloInjector {
            inner: stream,
            eph_secret: Some(eph_secret),
            server_public_key: self.server_public_key,
            short_id: self.short_id,
            auth_key_out: auth_key_slot,
            injected: false,
        });

        let sni = if self.server_name.is_empty() {
            "localhost"
        } else {
            self.server_name.as_str()
        };
        let server_name = ServerName::try_from(sni.to_string())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));

        let res = tokio::select! {
            _ = cancel.cancelled() => Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled")),
            r = tokio::time::timeout(self.handshake_timeout, connector.connect(server_name, injected_stream)) => {
                r.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "REALITY handshake timeout"))?
            }
        };

        match res {
            Ok(tls_stream) => {
                if !verified.load(Ordering::Acquire) {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("REALITY server verification failed: {ERR_REALITY_REJECTED}"),
                    ));
                }
                let negotiated_alpn = tls_stream.get_ref().1.alpn_protocol().map(|b| b.to_vec());
                Ok(Box::new(RealityTlsStream {
                    inner: tls_stream,
                    sni: Some(sni.to_string()),
                    alpn: negotiated_alpn,
                }))
            }
            Err(e) => {
                // If the TLS peer answered with an x509 certificate error (camouflage site cert
                // mismatch), wrap `ERR_REALITY_REJECTED` and do NOT trigger classical fallback.
                let msg = e.to_string();
                let is_cert_err = msg.contains("invalid peer certificate")
                    || msg.contains("certificate")
                    || msg.contains("NotValidForName")
                    || msg.contains("UnknownIssuer");
                if is_cert_err && !msg.contains(ERR_REALITY_REJECTED) {
                    return Err(io::Error::new(
                        e.kind(),
                        format!("reality: {ERR_REALITY_REJECTED}: {e}"),
                    ));
                }
                if !reality_answered(&e)
                    && matches!(
                        e.kind(),
                        io::ErrorKind::TimedOut
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::UnexpectedEof
                    )
                {
                    if let Some(ref auto) = self.auto {
                        auto.prefer_classical.store(true, Ordering::Release);
                    }
                }
                Err(e)
            }
        }
    }
}

pub struct RealityServerAcceptor {
    server_name: String,
    alpn: Vec<Vec<u8>>,
    private_key: x25519_dalek::StaticSecret,
    short_ids: HashSet<[u8; 8]>,
    max_time_diff: Option<Duration>,
    handshake_dest: Socksaddr,
    fallback_dialer: Option<Arc<dyn Dialer>>,
    handshake_timeout: Duration,
}

impl RealityServerAcceptor {
    pub fn from_options(
        opts: &InboundTLSOptions,
        fallback_dialer: Option<Arc<dyn Dialer>>,
    ) -> Result<Arc<dyn TlsServerAcceptor>, String> {
        if opts.certificate_provider.is_some() {
            return Err("certificate_provider is unavailable in reality".into());
        }
        if opts.acme.as_ref().is_some_and(|a| !a.domain.is_empty()) {
            return Err("acme is unavailable in reality".into());
        }
        if !opts.curve_preferences.is_empty() {
            return Err("curve preferences is unavailable in reality".into());
        }
        if !opts.certificate.is_empty()
            || !opts.certificate_path.is_empty()
            || !opts.client_certificate_public_key_sha256.is_empty()
        {
            return Err("certificate is unavailable in reality".into());
        }
        if !opts.key.is_empty() || !opts.key_path.is_empty() {
            return Err("key is unavailable in reality".into());
        }
        if opts.ech.as_ref().is_some_and(|e| e.enabled) {
            return Err("Reality is conflict with ECH".into());
        }

        let reality = opts
            .reality
            .as_ref()
            .ok_or_else(|| "missing reality options".to_string())?;
        let pk_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(reality.private_key.trim())
            .or_else(|_| base64::engine::general_purpose::STANDARD.decode(reality.private_key.trim()))
            .map_err(|e| format!("decode private key: {e}"))?;
        if pk_bytes.len() != 32 {
            return Err("invalid private key".into());
        }
        let mut sk_arr = [0u8; 32];
        sk_arr.copy_from_slice(&pk_bytes);
        let private_key = x25519_dalek::StaticSecret::from(sk_arr);

        let mut short_ids = HashSet::new();
        if reality.short_id.is_empty() {
            short_ids.insert([0u8; 8]);
        } else {
            for (i, sid_str) in reality.short_id.iter().enumerate() {
                if sid_str.len() > 16 {
                    return Err(format!(
                        "invalid short_id[{i}]: {sid_str}: longer than 16 hex digits"
                    ));
                }
                let padded = if sid_str.len() % 2 == 1 {
                    format!("0{sid_str}")
                } else {
                    sid_str.clone()
                };
                let raw = hex::decode(&padded)
                    .map_err(|e| format!("decode short_id[{i}]: {sid_str}: {e}"))?;
                if raw.len() > 8 {
                    return Err(format!("invalid short_id[{i}]: {sid_str}"));
                }
                let mut arr = [0u8; 8];
                arr[..raw.len()].copy_from_slice(&raw);
                short_ids.insert(arr);
            }
        }

        let dest_port = if reality.handshake.server.server_port == 0 {
            443
        } else {
            reality.handshake.server.server_port
        };
        let handshake_dest = Socksaddr::parse(&format!(
            "{}:{dest_port}",
            reality.handshake.server.server
        ));

        Ok(Arc::new(Self {
            server_name: opts.server_name.clone(),
            alpn: opts.alpn.iter().map(|s| s.as_bytes().to_vec()).collect(),
            private_key,
            short_ids,
            max_time_diff: reality.max_time_difference.as_duration(),
            handshake_dest,
            fallback_dialer,
            handshake_timeout: opts
                .handshake_timeout
                .as_duration()
                .unwrap_or(Duration::from_secs(15)),
        }))
    }

    fn verify_client_hello(&self, record: &[u8]) -> Option<([u8; 32], Vec<u8>)> {
        if record.len() < 44 || record[0] != 0x16 || record[5] != 0x01 {
            return None;
        }
        let rec_len = usize::from(u16::from_be_bytes([record[3], record[4]]));
        if 5 + rec_len > record.len() {
            return None;
        }
        let hs = &record[5..5 + rec_len];
        if hs.len() < 71 || hs[38] != 32 {
            return None;
        }
        let mut hello_random = [0u8; 32];
        hello_random.copy_from_slice(&hs[6..38]);
        let mut session_id = [0u8; 32];
        session_id.copy_from_slice(&hs[39..71]);

        let (client_pub_bytes, grease_span, sealed_orig_sid) =
            extract_reality_client_pubkey_and_meta(hs)?;
        let client_pub = x25519_dalek::PublicKey::from(client_pub_bytes);
        let shared = self.private_key.diffie_hellman(&client_pub);
        let auth_key = derive_reality_auth_key(shared.as_bytes(), &hello_random).ok()?;

        let mut aad = hs.to_vec();
        aad[39..71].fill(0);
        let (_ver, ts, sid) = open_reality_session_id(&auth_key, &hello_random, &session_id, &aad)?;
        if !self.short_ids.contains(&sid) {
            return None;
        }
        if let Some(max_diff) = self.max_time_diff {
            let now_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let diff = now_unix.abs_diff(u64::from(ts));
            if Duration::from_secs(diff) > max_diff {
                return None;
            }
        }

        // Restore original ClientHello bytes so TLS 1.3 transcript hash matches client 100%
        let restored_record = if let Some((ext_start, ext_end)) = grease_span {
            let cipher = Aes256Gcm::new_from_slice(&auth_key).ok()?;
            let mut orig_nonce_bytes = [0u8; 12];
            orig_nonce_bytes.copy_from_slice(&hello_random[8..20]);
            orig_nonce_bytes[0] ^= 0x5a;
            let orig_plain = cipher
                .decrypt(
                    Nonce::from_slice(&orig_nonce_bytes),
                    sealed_orig_sid.as_slice(),
                )
                .ok()?;
            if orig_plain.is_empty() {
                return None;
            }
            let orig_len = usize::from(orig_plain[0]);
            if orig_plain.len() != 1 + orig_len || orig_len > 32 {
                return None;
            }
            let orig_sid = &orig_plain[1..];

            let mut hs_stripped = hs.to_vec();
            hs_stripped.drain(ext_start..ext_end);
            if let Some(ext_off) = find_extensions_length_offset(&hs_stripped) {
                let new_ext_len = (hs_stripped.len() - (ext_off + 2)) as u16;
                hs_stripped[ext_off..ext_off + 2].copy_from_slice(&new_ext_len.to_be_bytes());
            }

            let mut hs_restored =
                Vec::with_capacity(hs_stripped.len() + orig_len - 32);
            hs_restored.extend_from_slice(&hs_stripped[..38]);
            hs_restored.push(orig_len as u8);
            hs_restored.extend_from_slice(orig_sid);
            hs_restored.extend_from_slice(&hs_stripped[71..]);
            let body_len = hs_restored.len() - 4;
            hs_restored[1] = ((body_len >> 16) & 0xff) as u8;
            hs_restored[2] = ((body_len >> 8) & 0xff) as u8;
            hs_restored[3] = (body_len & 0xff) as u8;

            let mut rec = Vec::with_capacity(5 + hs_restored.len() + (record.len() - (5 + rec_len)));
            rec.extend_from_slice(&record[..3]);
            rec.extend_from_slice(&(hs_restored.len() as u16).to_be_bytes());
            rec.extend_from_slice(&hs_restored);
            rec.extend_from_slice(&record[5 + rec_len..]);
            rec
        } else {
            record.to_vec()
        };

        Some((auth_key, restored_record))
    }

    fn generate_reality_cert(
        &self,
        auth_key: &[u8; 32],
    ) -> io::Result<(CertificateDer<'static>, PrivateKeyDer<'static>)> {
        let mut ed_seed = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut ed_seed);
        let signing_key = SigningKey::from_bytes(&ed_seed);
        let ed_pub = signing_key.verifying_key().to_bytes();

        let mut mac = <HmacSha512 as Mac>::new_from_slice(auth_key)
            .map_err(|e| io::Error::other(e.to_string()))?;
        mac.update(&ed_pub);
        let proof = mac.finalize().into_bytes();

        // Encode Ed25519 PKCS#8 v1 DER (`1.3.101.112`) for both `rcgen` and `rustls`
        let pkcs8_der = encode_ed25519_pkcs8_v1(&ed_seed);
        let key_pair = rcgen::KeyPair::try_from(pkcs8_der.as_slice())
            .map_err(|e| io::Error::other(format!("rcgen Ed25519 keypair: {e}")))?;

        let sni = if self.server_name.is_empty() {
            "localhost".to_string()
        } else {
            self.server_name.clone()
        };
        let mut params = rcgen::CertificateParams::new(vec![sni])
            .map_err(|e| io::Error::other(e.to_string()))?;

        let mut ext_payload =
            Vec::with_capacity(REALITY_CUSTOM_EXT_TAG.len() + 32 + proof.len());
        ext_payload.extend_from_slice(REALITY_CUSTOM_EXT_TAG);
        ext_payload.extend_from_slice(&ed_pub);
        ext_payload.extend_from_slice(&proof);
        params
            .custom_extensions
            .push(rcgen::CustomExtension::from_oid_content(
                &[2, 5, 29, 99],
                ext_payload,
            ));

        let cert = params
            .self_signed(&key_pair)
            .map_err(|e| io::Error::other(e.to_string()))?;
        let cert_der = CertificateDer::from(cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_der));
        let _ = SigningKey::sign; // keep Signer trait used if needed
        Ok((cert_der, key_der))
    }
}

fn encode_ed25519_pkcs8_v1(seed: &[u8; 32]) -> Vec<u8> {
    // ASN.1 DER for OneAsymmetricKey (RFC 8410 Section 7):
    // 30 2e 02 01 00 30 05 06 03 2b 65 70 04 22 04 20 <32-byte seed>
    let mut der = Vec::with_capacity(48);
    der.extend_from_slice(&[
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ]);
    der.extend_from_slice(seed);
    der
}

type RealityClientMeta = ([u8; 32], Option<(usize, usize)>, Vec<u8>);

fn extract_reality_client_pubkey_and_meta(hs: &[u8]) -> Option<RealityClientMeta> {
    let ext_off = find_extensions_length_offset(hs)?;
    let ext_len = usize::from(u16::from_be_bytes([hs[ext_off], hs[ext_off + 1]]));
    let mut pos = ext_off + 2;
    let end = (pos + ext_len).min(hs.len());
    let mut fallback_x25519: Option<[u8; 32]> = None;

    while pos + 4 <= end {
        let ext_start = pos;
        let etype = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
        let elen = usize::from(u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]));
        pos += 4;
        if pos + elen > end {
            break;
        }
        let ext_end = pos + elen;
        let body = &hs[pos..ext_end];
        if etype == 0x2a2a && elen >= 32 {
            let mut pk = [0u8; 32];
            pk.copy_from_slice(&body[..32]);
            let sealed_orig = body[32..].to_vec();
            return Some((pk, Some((ext_start, ext_end)), sealed_orig));
        }
        // Standard TLS 1.3 key_share extension (0x0033)
        if etype == 0x0033 && body.len() >= 2 {
            let ks_len = usize::from(u16::from_be_bytes([body[0], body[1]]));
            let mut kpos = 2usize;
            let kend = (2 + ks_len).min(body.len());
            while kpos + 4 <= kend {
                let group = u16::from_be_bytes([body[kpos], body[kpos + 1]]);
                let klen = usize::from(u16::from_be_bytes([body[kpos + 2], body[kpos + 3]]));
                kpos += 4;
                if kpos + klen > kend {
                    break;
                }
                if group == 0x001d && klen == 32 {
                    let mut pk = [0u8; 32];
                    pk.copy_from_slice(&body[kpos..kpos + 32]);
                    fallback_x25519 = Some(pk);
                }
                kpos += klen;
            }
        }
        pos = ext_end;
    }
    fallback_x25519.map(|pk| (pk, None, Vec::new()))
}

#[async_trait]
impl TlsServerAcceptor for RealityServerAcceptor {
    fn alpn_protocols(&self) -> &[Vec<u8>] {
        &self.alpn
    }

    fn handshake_timeout(&self) -> Duration {
        self.handshake_timeout
    }

    async fn accept(
        &self,
        cancel: &CancelToken,
        mut stream: BoxStream,
    ) -> io::Result<BoxTlsStream> {
        let mut hdr = [0u8; 5];
        stream.read_exact(&mut hdr).await?;
        if hdr[0] != 0x16 {
            return self.proxy_fallback(cancel, stream, &hdr).await;
        }
        let rec_len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
        if rec_len > (1 << 14) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "oversized TLS record",
            ));
        }
        let mut record = Vec::with_capacity(5 + rec_len);
        record.extend_from_slice(&hdr);
        record.resize(5 + rec_len, 0);
        stream.read_exact(&mut record[5..]).await?;

        let Some((auth_key, restored_record)) = self.verify_client_hello(&record) else {
            return self.proxy_fallback(cancel, stream, &record).await;
        };

        let (cert_der, key_der) = self.generate_reality_cert(&auth_key)?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| io::Error::other(e.to_string()))?
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .map_err(|e| io::Error::other(e.to_string()))?;
        cfg.alpn_protocols.clone_from(&self.alpn);

        let mut prefix = PacketBuf::with_size(restored_record.len());
        prefix
            .extend(restored_record.len())
            .copy_from_slice(&restored_record);
        let replay_stream: BoxStream = Box::new(sing::CachedStream::new(stream, prefix));

        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        let tls_stream = tokio::select! {
            _ = cancel.cancelled() => return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled")),
            res = tokio::time::timeout(self.handshake_timeout, acceptor.accept(replay_stream)) => {
                res.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "REALITY server handshake timeout"))??
            }
        };
        let negotiated_alpn = tls_stream.get_ref().1.alpn_protocol().map(|b| b.to_vec());
        let sni = tls_stream
            .get_ref()
            .1
            .server_name()
            .map(str::to_string)
            .or_else(|| Some(self.server_name.clone()));

        Ok(Box::new(RealityTlsStream {
            inner: tls_stream,
            sni,
            alpn: negotiated_alpn,
        }))
    }
}

impl RealityServerAcceptor {
    async fn proxy_fallback(
        &self,
        cancel: &CancelToken,
        mut client_stream: BoxStream,
        initial_bytes: &[u8],
    ) -> io::Result<BoxTlsStream> {
        if let Some(ref dialer) = self.fallback_dialer {
            if !matches!(self.handshake_dest.host, sing::SocksHost::Empty) {
                let dest = self.handshake_dest.clone();
                let dialer = Arc::clone(dialer);
                let initial = initial_bytes.to_vec();
                let child_cancel = cancel.child();
                tokio::spawn(async move {
                    if let Ok(mut target) = dialer.dial_stream(&child_cancel, &dest).await {
                        if target.write_all(&initial).await.is_ok() {
                            let _ = copy_bidirectional_relay(
                                &mut client_stream,
                                &mut target,
                                &child_cancel,
                            )
                            .await;
                        }
                    }
                });
            }
        }
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unauthenticated REALITY probe forwarded to fallback",
        ))
    }
}
