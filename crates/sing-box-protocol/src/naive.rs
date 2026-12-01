//! Pure-Rust NaiveProxy (`naive`) Outbound and Inbound over HTTP/2 (`h2`) & HTTP/3 (`sing-quic`)
//! with Chrome TLS/ECH via `sing-tls` (`rama-boring`) and Naive 8-packet padding framing.
//!
//! Wire framing (first 8 read + first 8 write frames when `Padding` header is negotiated):
//! `[u16_be(original_data_len) | u8(padding_len) | original_data | 0x00 * padding_len]`.
//! After 8 frames in a direction, raw unpadded bytes flow directly with zero framing overhead.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use async_trait::async_trait;
use base64::Engine as _;
use bytes::{Buf, Bytes, BytesMut};
use http::{Request, Response, StatusCode};
use parking_lot::Mutex;
use quinn::{Endpoint, EndpointConfig, TokioRuntime};
use rand::Rng;
use sing::uot::{UotConn, UotRequest, VERSION as UOT_VERSION, request_destination};
use sing::{
    ArcPacketConn, AsyncStream, Authenticator, BoxStream, CancelToken, Dialer, Socksaddr,
    TlsClientConnector, TlsServerAcceptor,
};
use sing_box_common::adapter::{Inbound, Lifecycle, Outbound, StartStage};
use sing_box_common::dialer::build_dialer;
use sing_box_common::tls::{build_client_tls, build_server_tls};
use sing_box_option::constant::TYPE_NAIVE;
use sing_box_option::protocol::{NaiveInboundOptions, NaiveOutboundOptions};
use sing_box_transport::{RawH2DataStream, TlsIoAdapter};
use connect_ip::{append_varint, read_varint};
use sing_quic::h3_lite::{H3_FRAME_HEADERS, open_h3_control_stream, spawn_h3_uni_drain};
use sing_quic::{QuicBiStream, QuicPacketSocket, quinn_client_config};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::context::{
    ProtocolContext, bind_tcp_listener, new_inbound_ctx, unwrap_inbound_tcp,
};

pub const NAIVE_PADDED_FRAMES: u8 = 8;
const NON_INDEXED_PADDING_CHARS: &[u8] =
    b"!#$%&'()*+,-./0123456789:;<>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[]^_`abcdefghijklmnopqrstuvwxyz{|}~";

/// Generates a random 16..=32 byte ASCII `Padding` header value avoiding frequent HPACK static chars.
pub fn generate_naive_padding_header() -> String {
    let mut rng = rand::thread_rng();
    let len = rng.gen_range(16..=32);
    let mut s = String::with_capacity(len);
    for _ in 0..len {
        let idx = rng.gen_range(0..NON_INDEXED_PADDING_CHARS.len());
        s.push(NON_INDEXED_PADDING_CHARS[idx] as char);
    }
    s
}

/// Pure-Rust Naive 8-packet padding stream (`[u16_be(len) | u8(pad_len) | data | zeros]`).
pub struct NaivePaddingStream {
    inner: BoxStream,
    read_frames_left: u8,
    write_frames_left: u8,
    is_client: bool,
    rx_raw: BytesMut,
    rx_plain: BytesMut,
    rx_discard_padding: usize,
    tx_pending: BytesMut,
    pending_plain_reported: usize,
    eof: bool,
}

impl NaivePaddingStream {
    pub fn new(inner: BoxStream, is_client: bool, negotiated_padding: bool) -> Self {
        let count = if negotiated_padding {
            NAIVE_PADDED_FRAMES
        } else {
            0
        };
        Self {
            inner,
            read_frames_left: count,
            write_frames_left: count,
            is_client,
            rx_raw: BytesMut::with_capacity(8192),
            rx_plain: BytesMut::with_capacity(8192),
            rx_discard_padding: 0,
            tx_pending: BytesMut::with_capacity(8192),
            pending_plain_reported: 0,
            eof: false,
        }
    }

    fn sample_padding_len(&self, payload_len: usize) -> u8 {
        let mut rng = rand::thread_rng();
        if self.is_client && payload_len < 100 && self.write_frames_left == NAIVE_PADDED_FRAMES {
            rng.gen_range((255usize.saturating_sub(payload_len)).min(200)..=255) as u8
        } else {
            rng.gen_range(0..=255)
        }
    }
}

impl AsyncRead for NaivePaddingStream {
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
            if self.rx_discard_padding > 0 && !self.rx_raw.is_empty() {
                let drop_n = self.rx_discard_padding.min(self.rx_raw.len());
                self.rx_raw.advance(drop_n);
                self.rx_discard_padding -= drop_n;
            }
            if self.rx_discard_padding == 0 {
                if self.read_frames_left == 0 {
                    if !self.rx_raw.is_empty() {
                        let n = self.rx_raw.len().min(buf.remaining());
                        buf.put_slice(&self.rx_raw[..n]);
                        self.rx_raw.advance(n);
                        return Poll::Ready(Ok(()));
                    }
                    return Pin::new(&mut *self.inner).poll_read(cx, buf);
                }
                if self.rx_raw.len() >= 3 {
                    let orig_len = u16::from_be_bytes([self.rx_raw[0], self.rx_raw[1]]) as usize;
                    let pad_len = self.rx_raw[2] as usize;
                    if self.rx_raw.len() >= 3 + orig_len {
                        self.rx_raw.advance(3);
                        let data = self.rx_raw.split_to(orig_len);
                        let drop_now = pad_len.min(self.rx_raw.len());
                        self.rx_raw.advance(drop_now);
                        self.rx_discard_padding = pad_len - drop_now;
                        self.read_frames_left -= 1;
                        if !data.is_empty() {
                            self.rx_plain.extend_from_slice(&data);
                            continue;
                        }
                    }
                }
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }
            let mut scratch = [0u8; 8192];
            let mut rbuf = ReadBuf::new(&mut scratch);
            match Pin::new(&mut *self.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    if rbuf.filled().is_empty() {
                        self.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    self.rx_raw.extend_from_slice(rbuf.filled());
                }
            }
        }
    }
}

impl AsyncWrite for NaivePaddingStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        while !self.tx_pending.is_empty() {
            let chunk = self.tx_pending.clone();
            match Pin::new(&mut *self.inner).poll_write(cx, &chunk) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "naive write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => self.tx_pending.advance(n),
            }
        }
        if self.pending_plain_reported > 0 {
            let rep = self.pending_plain_reported;
            self.pending_plain_reported = 0;
            return Poll::Ready(Ok(rep));
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.write_frames_left == 0 {
            return Pin::new(&mut *self.inner).poll_write(cx, buf);
        }

        let take = buf.len().min(65535);
        let pad_len = self.sample_padding_len(take);
        self.write_frames_left -= 1;

        self.tx_pending.reserve(3 + take + usize::from(pad_len));
        self.tx_pending
            .extend_from_slice(&(take as u16).to_be_bytes());
        self.tx_pending.extend_from_slice(&[pad_len]);
        self.tx_pending.extend_from_slice(&buf[..take]);
        let new_len = self.tx_pending.len() + usize::from(pad_len);
        self.tx_pending.resize(new_len, 0);

        while !self.tx_pending.is_empty() {
            let chunk = self.tx_pending.clone();
            match Pin::new(&mut *self.inner).poll_write(cx, &chunk) {
                Poll::Pending => {
                    self.pending_plain_reported = take;
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "naive write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => self.tx_pending.advance(n),
            }
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.tx_pending.is_empty() {
            let chunk = self.tx_pending.clone();
            match Pin::new(&mut *self.inner).poll_write(cx, &chunk) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(n)) => self.tx_pending.advance(n),
            }
        }
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self.as_mut().poll_flush(cx)?;
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

impl AsyncStream for NaivePaddingStream {}

pub struct NaiveOutbound {
    tag: String,
    networks: Vec<String>,
    deps: Vec<String>,
    dest: Socksaddr,
    sni: String,
    auth_header: Option<String>,
    extra_headers: Vec<(String, String)>,
    quic: bool,
    insecure: bool,
    uot_enabled: bool,
    dialer: Arc<dyn Dialer>,
    tls: Option<Arc<dyn TlsClientConnector>>,
    h2_pool: tokio::sync::Mutex<Vec<h2::client::SendRequest<Bytes>>>,
    pool_size: usize,
}

impl NaiveOutbound {
    pub fn from_options(
        tag: String,
        opts: &NaiveOutboundOptions,
        ctx: &ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        if opts.server.server.is_empty() {
            return Err("naive: missing server address".into());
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
        let dialer = build_dialer(
            &opts.dialer,
            Some(Arc::clone(&ctx.outbound_manager)),
            Some(ctx.dns_manager()),
        )?;

        let mut tls_opts = opts.tls.clone().unwrap_or_default();
        if opts.tls.is_none() {
            tls_opts.enabled = true;
        }
        if tls_opts.enabled && tls_opts.alpn.is_empty() && !opts.quic {
            tls_opts.alpn = vec!["h2".to_string()].into();
        }
        let sni = if !tls_opts.server_name.is_empty() {
            tls_opts.server_name.clone()
        } else {
            opts.server.server.clone()
        };
        let insecure = tls_opts.insecure;
        let tls = if opts.quic {
            None
        } else {
            build_client_tls(&opts.server.server, &tls_opts)?
        };

        let auth_header = if !opts.username.is_empty() {
            let raw = format!("{}:{}", opts.username, opts.password);
            Some(format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(raw.as_bytes())
            ))
        } else {
            None
        };

        let mut extra_headers = Vec::new();
        for (k, vs) in &opts.extra_headers {
            for v in vs.iter() {
                extra_headers.push((k.clone(), v.clone()));
            }
        }
        let uot_enabled = opts.udp_over_tcp.as_ref().is_some_and(|u| u.enabled);
        let networks = if uot_enabled {
            vec!["tcp".into(), "udp".into()]
        } else {
            vec!["tcp".into()]
        };

        Ok(Arc::new(Self {
            tag,
            networks,
            deps,
            dest,
            sni,
            auth_header,
            extra_headers,
            quic: opts.quic,
            insecure,
            uot_enabled,
            dialer,
            tls,
            h2_pool: tokio::sync::Mutex::new(Vec::new()),
            pool_size: opts.insecure_concurrency.clamp(1, 8) as usize,
        }))
    }

    async fn acquire_h2_sender(&self, cancel: &CancelToken) -> io::Result<h2::client::SendRequest<Bytes>> {
        {
            let mut pool = self.h2_pool.lock().await;
            pool.retain(|s| s.clone().ready().now_or_never().is_none_or(|r| r.is_ok()));
            if pool.len() >= self.pool_size {
                if let Some(first) = pool.first().cloned() {
                    return Ok(first);
                }
            }
        }

        let tcp = self.dialer.dial_stream(cancel, &self.dest).await?;
        let io_stream: BoxStream = if let Some(ref tls) = self.tls {
            let s = tls.connect(cancel, tcp).await?;
            Box::new(TlsIoAdapter(s))
        } else {
            tcp
        };
        let (sender, conn) = h2::client::handshake(io_stream)
            .await
            .map_err(|e| io::Error::other(format!("naive H2 handshake failed: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let mut pool = self.h2_pool.lock().await;
        if pool.len() < self.pool_size {
            pool.push(sender.clone());
        }
        Ok(sender)
    }

    async fn dial_h2_connect(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        let mut sender = self.acquire_h2_sender(cancel).await?;
        let authority = destination.to_string();
        let pad_hdr = generate_naive_padding_header();

        let mut rb = Request::builder()
            .method("CONNECT")
            .uri(&authority)
            .header("padding", &pad_hdr)
            .header(
                "user-agent",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            );
        if let Some(ref auth) = self.auth_header {
            rb = rb.header("proxy-authorization", auth.as_str());
        }
        for (k, v) in &self.extra_headers {
            rb = rb.header(k.as_str(), v.as_str());
        }
        let req = rb.body(()).map_err(|e| io::Error::other(e.to_string()))?;
        let (resp_fut, send_stream) = sender
            .send_request(req, false)
            .map_err(|e| io::Error::other(e.to_string()))?;
        let resp = tokio::select! {
            _ = cancel.cancelled() => return Err(io::Error::new(io::ErrorKind::Interrupted, "naive cancelled")),
            r = resp_fut => r.map_err(|e| io::Error::other(e.to_string()))?,
        };
        if resp.status() != StatusCode::OK {
            return Err(io::Error::other(format!(
                "naive CONNECT failed with HTTP {}",
                resp.status()
            )));
        }
        let negotiated_padding = resp.headers().contains_key("padding");
        let raw_h2: BoxStream = Box::new(RawH2DataStream::new(send_stream, resp.into_body()));
        Ok(Box::new(NaivePaddingStream::new(
            raw_h2,
            true,
            negotiated_padding,
        )))
    }

    async fn dial_h3_connect(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        let pconn = self.dialer.listen_packet(cancel, &self.dest).await?;
        let sock = QuicPacketSocket::new(cancel, pconn, Some(self.dest.clone()), None, None);
        let mut ep = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            None,
            Arc::clone(&sock) as Arc<dyn quinn::AsyncUdpSocket>,
            Arc::new(TokioRuntime),
        )?;
        ep.set_default_client_config(build_naive_h3_client_cfg(self.insecure)?);
        let remote_sa: SocketAddr = self
            .dest
            .socket_addr()
            .unwrap_or(QuicPacketSocket::SYNTHETIC_REMOTE_ADDR);
        let conn = ep
            .connect(remote_sa, &self.sni)
            .map_err(|e| io::Error::other(e.to_string()))?
            .await
            .map_err(|e| io::Error::other(e.to_string()))?;
        let _ctrl = open_h3_control_stream(&conn).await?;
        spawn_h3_uni_drain(conn.clone());

        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| io::Error::other(e.to_string()))?;
        let mut fields = vec![
            (":method".to_string(), "CONNECT".to_string()),
            (":authority".to_string(), destination.to_string()),
            ("padding".to_string(), generate_naive_padding_header()),
        ];
        if let Some(ref auth) = self.auth_header {
            fields.push(("proxy-authorization".to_string(), auth.clone()));
        }
        for (k, v) in &self.extra_headers {
            fields.push((k.to_ascii_lowercase(), v.clone()));
        }
        write_naive_h3_headers(&mut send, &fields).await?;
        let (status, resp_headers) = read_naive_h3_response_headers(&mut recv).await?;
        if status != 200 {
            return Err(io::Error::other(format!(
                "naive H3 CONNECT status {status}"
            )));
        }
        let negotiated = resp_headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("padding"));
        let bi: BoxStream = Box::new(QuicBiStream::new(
            send,
            recv,
            Socksaddr::empty(),
            self.dest.clone(),
            None,
        ));
        Ok(Box::new(NaivePaddingStream::new(bi, true, negotiated)))
    }
}

fn qpack_push_int(dst: &mut Vec<u8>, first_mask: u8, prefix_bits: u8, mut val: usize) {
    let max_first = (1usize << prefix_bits) - 1;
    if val < max_first {
        dst.push(first_mask | (val as u8));
        return;
    }
    dst.push(first_mask | (max_first as u8));
    val -= max_first;
    while val >= 128 {
        dst.push(((val & 0x7f) as u8) | 0x80);
        val >>= 7;
    }
    dst.push(val as u8);
}

async fn write_naive_h3_headers<W: AsyncWrite + Unpin>(
    send: &mut W,
    fields: &[(String, String)],
) -> io::Result<()> {
    let mut qpack = vec![0x00, 0x00];
    for (k, v) in fields {
        qpack_push_int(&mut qpack, 0x20, 3, k.len());
        qpack.extend_from_slice(k.as_bytes());
        qpack_push_int(&mut qpack, 0x00, 7, v.len());
        qpack.extend_from_slice(v.as_bytes());
    }
    let mut wire = Vec::with_capacity(16 + qpack.len());
    append_varint(&mut wire, H3_FRAME_HEADERS);
    append_varint(&mut wire, qpack.len() as u64);
    wire.extend_from_slice(&qpack);
    send.write_all(&wire).await?;
    send.flush().await
}

async fn read_naive_h3_response_headers<R: AsyncRead + Unpin>(
    recv: &mut R,
) -> io::Result<(u16, Vec<(String, String)>)> {
    loop {
        let ft = read_varint(recv).await?;
        let flen = read_varint(recv).await? as usize;
        if flen > 65536 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "naive H3 headers frame too large",
            ));
        }
        let mut buf = vec![0u8; flen];
        recv.read_exact(&mut buf).await?;
        if ft == H3_FRAME_HEADERS {
            // Static QPACK 200 status (`0xd9`) or literal `:status` (`200`)
            let status = if buf.get(2) == Some(&0xd9) || buf.windows(3).any(|w| w == b"200") {
                200
            } else {
                400
            };
            let has_pad = buf
                .windows(7)
                .any(|w| w.eq_ignore_ascii_case(b"padding"));
            let mut hdrs = Vec::new();
            if has_pad {
                hdrs.push(("padding".to_string(), "1".to_string()));
            }
            return Ok((status, hdrs));
        }
    }
}

use futures_util::FutureExt;

#[async_trait]
impl Dialer for NaiveOutbound {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        if self.quic {
            self.dial_h3_connect(cancel, destination).await
        } else {
            self.dial_h2_connect(cancel, destination).await
        }
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        if !self.uot_enabled {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "naive UDP requires udp_over_tcp enabled",
            ));
        }
        let uot_dst = request_destination(UOT_VERSION);
        let mut stream = self.dial_stream(cancel, &uot_dst).await?;
        let req = UotRequest {
            is_connect: false,
            destination: destination.clone(),
        };
        req.write_to(&mut stream).await?;
        Ok(Arc::new(UotConn::new(stream, req)))
    }
}

#[async_trait]
impl Lifecycle for NaiveOutbound {
    async fn close(&self) -> io::Result<()> {
        self.h2_pool.lock().await.clear();
        Ok(())
    }
}

#[async_trait]
impl Outbound for NaiveOutbound {
    fn outbound_type(&self) -> &str {
        TYPE_NAIVE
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
        if let Ok(mut pool) = self.h2_pool.try_lock() {
            pool.clear();
        }
    }
}

// ============================================================================
// NaiveProxy Inbound (`NaiveInbound`)
// ============================================================================

pub struct NaiveInbound {
    tag: String,
    opts: NaiveInboundOptions,
    auth: Option<Authenticator>,
    tls: Option<Arc<dyn TlsServerAcceptor>>,
    ctx: ProtocolContext,
    cancel: Mutex<CancelToken>,
}

impl NaiveInbound {
    pub fn from_options(
        tag: String,
        opts: NaiveInboundOptions,
        ctx: ProtocolContext,
    ) -> Result<Arc<Self>, String> {
        let auth = if opts.users.is_empty() {
            None
        } else {
            Some(Authenticator::new(opts.users.iter().map(|u| sing::AuthUser {
                username: u.username.clone(),
                password: u.password.clone(),
            })))
        };
        let tls = if let Some(ref t) = opts.tls {
            let mut patched = t.clone();
            if patched.enabled && patched.alpn.is_empty() {
                patched.alpn = vec!["h2".to_string()].into();
            }
            build_server_tls(&patched, ctx.default_dialer())?
        } else {
            None
        };
        Ok(Arc::new(Self {
            tag,
            opts,
            auth,
            tls,
            ctx,
            cancel: Mutex::new(CancelToken::new()),
        }))
    }

    fn verify_proxy_auth(&self, header_val: Option<&str>) -> Option<String> {
        let Some(ref auth) = self.auth else {
            return Some(String::new());
        };
        let raw = header_val?
            .strip_prefix("Basic ")
            .or_else(|| header_val?.strip_prefix("basic "))?
            .trim();
        let decoded = base64::engine::general_purpose::STANDARD.decode(raw).ok()?;
        let s = String::from_utf8(decoded).ok()?;
        let (u, p) = s.split_once(':')?;
        if auth.verify(u, p) {
            Some(u.to_string())
        } else {
            None
        }
    }

    async fn serve_h2_conn(self: Arc<Self>, cancel: CancelToken, stream: BoxStream, source: Socksaddr) {
        let stream: BoxStream = if let Some(ref tls) = self.tls {
            let Ok(s) = tls.accept(&cancel, stream).await else {
                return;
            };
            Box::new(TlsIoAdapter(s))
        } else {
            stream
        };
        let Ok(mut h2_srv) = h2::server::handshake(stream).await else {
            return;
        };
        while let Some(Ok((req, mut respond))) = tokio::select! {
            _ = cancel.cancelled() => None,
            r = h2_srv.accept() => r,
        } {
            let auth_hdr = req
                .headers()
                .get("proxy-authorization")
                .and_then(|v| v.to_str().ok());
            let Some(username) = self.verify_proxy_auth(auth_hdr) else {
                let resp = Response::builder()
                    .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
                    .header("proxy-authenticate", "Basic realm=\"NaiveProxy\"")
                    .body(())
                    .unwrap();
                let _ = respond.send_response(resp, true);
                continue;
            };
            if req.method() != http::Method::CONNECT {
                let resp = Response::builder()
                    .status(StatusCode::BAD_REQUEST)
                    .body(())
                    .unwrap();
                let _ = respond.send_response(resp, true);
                continue;
            }
            let authority = req
                .uri()
                .authority()
                .map(|a| a.as_str().to_string())
                .unwrap_or_else(|| req.uri().to_string());
            let dest = Socksaddr::parse(&authority);
            let want_pad = req.headers().contains_key("padding");
            let mut rb = Response::builder().status(StatusCode::OK);
            if want_pad {
                rb = rb.header("padding", generate_naive_padding_header());
            }
            let Ok(send_stream) = respond.send_response(rb.body(()).unwrap(), false) else {
                continue;
            };
            let raw_h2: BoxStream = Box::new(RawH2DataStream::new(send_stream, req.into_body()));
            let naive_stream: BoxStream =
                Box::new(NaivePaddingStream::new(raw_h2, false, want_pad));

            let router = Arc::clone(&self.ctx.router);
            let in_tag = self.tag.clone();
            let src = source.clone();
            let child = cancel.child();
            let user_opt = if username.is_empty() {
                None
            } else {
                Some(username)
            };
            tokio::spawn(async move {
                let ictx = new_inbound_ctx(TYPE_NAIVE, &in_tag, "tcp", src, dest, user_opt);
                let _ = router.route_stream(child, naive_stream, ictx).await;
            });
        }
    }
}

#[async_trait]
impl Lifecycle for NaiveInbound {
    async fn start_stage(&self, stage: StartStage, _cancel: &CancelToken) -> io::Result<()> {
        if stage != StartStage::Start {
            return Ok(());
        }
        let listener = bind_tcp_listener(&self.opts.listen).await?;
        let tok = CancelToken::new();
        *self.cancel.lock() = tok.clone();
        let listen_opts = self.opts.listen.clone();
        let this = Arc::new(Self {
            tag: self.tag.clone(),
            opts: self.opts.clone(),
            auth: self.auth.clone(),
            tls: self.tls.clone(),
            ctx: self.ctx.clone(),
            cancel: Mutex::new(tok.clone()),
        });

        tokio::spawn(async move {
            loop {
                let acc = tokio::select! {
                    _ = tok.cancelled() => break,
                    r = listener.accept() => r,
                };
                let Ok((tcp, peer)) = acc else { break };
                let srv = Arc::clone(&this);
                let lopts = listen_opts.clone();
                let child = tok.child();
                tokio::spawn(async move {
                    if let Ok((s, src)) = unwrap_inbound_tcp(Box::new(tcp), peer, &lopts).await {
                        srv.serve_h2_conn(child, s, src).await;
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
impl Inbound for NaiveInbound {
    fn inbound_type(&self) -> &str {
        TYPE_NAIVE
    }

    fn tag(&self) -> &str {
        &self.tag
    }
}

fn build_naive_h3_client_cfg(insecure: bool) -> io::Result<quinn::ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let cfg = if insecure {
        #[derive(Debug)]
        struct InsecureV;
        impl rustls::client::danger::ServerCertVerifier for InsecureV {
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
            .map_err(|e| io::Error::other(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureV))
            .with_no_client_auth()
    } else {
        rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| io::Error::other(e.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    quinn_client_config(cfg, b"h3", Arc::new(quinn::TransportConfig::default()))
}
