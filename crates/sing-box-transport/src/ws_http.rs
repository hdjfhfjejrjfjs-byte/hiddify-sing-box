//! WebSocket (`ws`), HTTPUpgrade (`httpupgrade`), and HTTP/1.1 + HTTP/2 (`http`) V2Ray transports.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use base64::Engine as _;
use bytes::{Buf, Bytes, BytesMut};
use futures_util::{Sink, Stream};
use http::{Request, Response, StatusCode};
use sing::{AsyncStream, BoxStream, CancelToken, Dialer, Socksaddr, TlsClientConnector};
use sing_box_option::transport::{
    V2RayHTTPOptions, V2RayHTTPUpgradeOptions, V2RayWebsocketOptions,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::handshake::client::generate_key;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request as WsServerReq, Response as WsServerResp};
use tokio_tungstenite::tungstenite::protocol::Message;

use crate::{TlsIoAdapter, V2RayStreamHandler};

// ============================================================================
// 1. WebSocket (`ws`) Client & Server
// ============================================================================

pub struct WsByteStream<S> {
    ws: parking_lot::Mutex<WebSocketStream<S>>,
    rx_buf: BytesMut,
    eof: bool,
}

impl<S> WsByteStream<S> {
    pub fn new(ws: WebSocketStream<S>, early_prefix: BytesMut) -> Self {
        Self {
            ws: parking_lot::Mutex::new(ws),
            rx_buf: early_prefix,
            eof: false,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncRead for WsByteStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.rx_buf.is_empty() {
                let n = self.rx_buf.len().min(buf.remaining());
                buf.put_slice(&self.rx_buf[..n]);
                self.rx_buf.advance(n);
                return Poll::Ready(Ok(()));
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }
            let poll_res = {
                let mut guard = self.ws.lock();
                Pin::new(&mut *guard).poll_next(cx)
            };
            match poll_res {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::other(e.to_string())));
                }
                Poll::Ready(Some(Ok(msg))) => match msg {
                    Message::Binary(b) => {
                        if !b.is_empty() {
                            self.rx_buf.extend_from_slice(&b);
                        }
                    }
                    Message::Text(t) => {
                        if !t.is_empty() {
                            self.rx_buf.extend_from_slice(t.as_bytes());
                        }
                    }
                    Message::Close(_) => {
                        self.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => {}
                },
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncWrite for WsByteStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut guard = self.ws.lock();
        match Pin::new(&mut *guard).poll_ready(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(io::Error::other(e.to_string()))),
            Poll::Ready(Ok(())) => {
                let msg = Message::Binary(Bytes::copy_from_slice(buf));
                Pin::new(&mut *guard)
                    .start_send(msg)
                    .map_err(|e| io::Error::other(e.to_string()))?;
                let _ = Pin::new(&mut *guard).poll_flush(cx);
                Poll::Ready(Ok(buf.len()))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut guard = self.ws.lock();
        Pin::new(&mut *guard)
            .poll_flush(cx)
            .map_err(|e| io::Error::other(e.to_string()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut guard = self.ws.lock();
        Pin::new(&mut *guard)
            .poll_close(cx)
            .map_err(|e| io::Error::other(e.to_string()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncStream for WsByteStream<S> {}

pub async fn dial_websocket(
    cancel: &CancelToken,
    dialer: &Arc<dyn Dialer>,
    dest: &Socksaddr,
    tls: Option<&Arc<dyn TlsClientConnector>>,
    default_host: &str,
    opts: &V2RayWebsocketOptions,
) -> io::Result<BoxStream> {
    let tcp = dialer.dial_stream(cancel, dest).await?;
    let (io_stream, scheme): (BoxStream, &'static str) = if let Some(tls_conn) = tls {
        let s = tls_conn.connect(cancel, tcp).await?;
        (Box::new(TlsIoAdapter(s)), "wss")
    } else {
        (tcp, "ws")
    };

    let path = normalize_slash_path(&opts.path);
    let mut host = default_host.to_string();
    for (k, vs) in &opts.headers {
        if k.eq_ignore_ascii_case("host") {
            if let Some(first) = vs.first() {
                host = first.clone();
            }
        }
    }
    if host.is_empty() {
        host = "localhost".into();
    }

    let uri = format!("{scheme}://{host}{path}");
    let mut rb = Request::builder()
        .method("GET")
        .uri(&uri)
        .header("Host", &host)
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", generate_key());

    for (k, vs) in &opts.headers {
        if k.eq_ignore_ascii_case("host") {
            continue;
        }
        for v in vs.iter() {
            rb = rb.header(k.as_str(), v.as_str());
        }
    }

    let req = rb.body(()).map_err(|e| io::Error::other(e.to_string()))?;
    let (ws, _resp) = tokio::select! {
        _ = cancel.cancelled() => return Err(io::Error::new(io::ErrorKind::Interrupted, "WS cancelled")),
        r = tokio_tungstenite::client_async(req, io_stream) => {
            r.map_err(|e| io::Error::other(format!("WS handshake failed: {e}")))?
        }
    };
    Ok(Box::new(WsByteStream::new(ws, BytesMut::new())))
}

#[allow(clippy::result_large_err)]
pub async fn accept_websocket(
    stream: BoxStream,
    opts: &V2RayWebsocketOptions,
) -> io::Result<BoxStream> {
    let expected_path = normalize_slash_path(&opts.path).split('?').next().unwrap_or("/").to_string();
    let early_hdr_name = if opts.early_data_header_name.is_empty() {
        "Sec-WebSocket-Protocol".to_string()
    } else {
        opts.early_data_header_name.clone()
    };
    let max_early = opts.max_early_data as usize;
    let early_holder = Arc::new(parking_lot::Mutex::new(BytesMut::new()));
    let early_ref = Arc::clone(&early_holder);

    let ws = tokio_tungstenite::accept_hdr_async(stream, move |req: &WsServerReq, mut resp: WsServerResp| -> Result<WsServerResp, ErrorResponse> {
        let req_path = req.uri().path();
        if expected_path != "/" && req_path != expected_path {
            let err_resp = Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(None)
                .unwrap();
            return Err(err_resp);
        }
        if max_early > 0 {
            if let Some(hval) = req.headers().get(early_hdr_name.as_str()) {
                if let Ok(s) = hval.to_str() {
                    if let Ok(decoded) = base64::engine::general_purpose::URL_SAFE_NO_PAD
                        .decode(s.trim())
                        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(s.trim()))
                    {
                        if decoded.len() <= max_early {
                            early_ref.lock().extend_from_slice(&decoded);
                        }
                    }
                    if early_hdr_name.eq_ignore_ascii_case("Sec-WebSocket-Protocol") {
                        if let Some(first_proto) = s.split(',').next() {
                            if let Ok(hv) = first_proto.trim().parse() {
                                resp.headers_mut().insert("Sec-WebSocket-Protocol", hv);
                            }
                        }
                    }
                }
            }
        }
        Ok(resp)
    })
    .await
    .map_err(|e| io::Error::other(format!("WS server accept failed: {e}")))?;

    let prefix = std::mem::take(&mut *early_holder.lock());
    Ok(Box::new(WsByteStream::new(ws, prefix)))
}

// ============================================================================
// 2. HTTPUpgrade (`httpupgrade`) Client & Server
// ============================================================================

pub async fn dial_httpupgrade(
    cancel: &CancelToken,
    dialer: &Arc<dyn Dialer>,
    dest: &Socksaddr,
    tls: Option<&Arc<dyn TlsClientConnector>>,
    default_host: &str,
    opts: &V2RayHTTPUpgradeOptions,
) -> io::Result<BoxStream> {
    let tcp = dialer.dial_stream(cancel, dest).await?;
    let mut stream: BoxStream = if let Some(tls_conn) = tls {
        Box::new(TlsIoAdapter(tls_conn.connect(cancel, tcp).await?))
    } else {
        tcp
    };

    let host = if !opts.host.is_empty() {
        opts.host.as_str()
    } else if !default_host.is_empty() {
        default_host
    } else {
        "localhost"
    };
    let path = normalize_slash_path(&opts.path);

    let mut req_str = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
    );
    for (k, vs) in &opts.headers {
        if k.eq_ignore_ascii_case("host")
            || k.eq_ignore_ascii_case("connection")
            || k.eq_ignore_ascii_case("upgrade")
        {
            continue;
        }
        for v in vs.iter() {
            req_str.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    req_str.push_str("\r\n");
    stream.write_all(req_str.as_bytes()).await?;
    stream.flush().await?;

    let (hdr_bytes, leftover) = read_http_header_block(cancel, &mut stream).await?;
    let hdr_text = String::from_utf8_lossy(&hdr_bytes);
    let first_line = hdr_text.lines().next().unwrap_or("");
    if !first_line.contains(" 101 ") {
        return Err(io::Error::other(format!(
            "HTTPUpgrade expected 101 Switching Protocols, got {first_line:?}"
        )));
    }
    if leftover.is_empty() {
        Ok(stream)
    } else {
        Ok(Box::new(PrefixedTransportStream {
            prefix: leftover,
            inner: stream,
        }))
    }
}

pub async fn accept_httpupgrade(
    cancel: &CancelToken,
    mut stream: BoxStream,
    opts: &V2RayHTTPUpgradeOptions,
) -> io::Result<BoxStream> {
    let (hdr_bytes, leftover) = read_http_header_block(cancel, &mut stream).await?;
    let hdr_text = std::str::from_utf8(&hdr_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 HTTPUpgrade request"))?;
    let mut lines = hdr_text.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let uri = parts.next().unwrap_or("");
    if !method.eq_ignore_ascii_case("GET") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "HTTPUpgrade requires GET",
        ));
    }
    let expected_path = normalize_slash_path(&opts.path);
    let uri_path = uri.split('?').next().unwrap_or("/");
    if expected_path != "/" && uri_path != expected_path.split('?').next().unwrap_or("/") {
        let _ = stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
            .await;
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "HTTPUpgrade path mismatch",
        ));
    }

    stream
        .write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
        )
        .await?;
    stream.flush().await?;

    if leftover.is_empty() {
        Ok(stream)
    } else {
        Ok(Box::new(PrefixedTransportStream {
            prefix: leftover,
            inner: stream,
        }))
    }
}

pub(crate) async fn read_http_header_block(
    cancel: &CancelToken,
    stream: &mut BoxStream,
) -> io::Result<(Vec<u8>, BytesMut)> {
    let mut buf = BytesMut::with_capacity(1024);
    let mut scratch = [0u8; 1024];
    while buf.len() < 32768 {
        let n = tokio::select! {
            _ = cancel.cancelled() => return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled")),
            r = stream.read(&mut scratch) => r?,
        };
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF while reading HTTP headers",
            ));
        }
        buf.extend_from_slice(&scratch[..n]);
        if let Some(pos) = find_double_crlf(&buf) {
            let hdr = buf.split_to(pos + 4);
            return Ok((hdr[..pos].to_vec(), buf));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "HTTP header block exceeds 32 KiB",
    ))
}

fn find_double_crlf(b: &[u8]) -> Option<usize> {
    b.windows(4).position(|w| w == b"\r\n\r\n")
}

// ============================================================================
// 3. HTTP/2 (`http`) Full-Duplex Stream Transport
// ============================================================================

pub struct RawH2DataStream {
    send: h2::SendStream<Bytes>,
    recv: h2::RecvStream,
    rx_buf: BytesMut,
    eof: bool,
}

impl RawH2DataStream {
    pub fn new(send: h2::SendStream<Bytes>, recv: h2::RecvStream) -> Self {
        Self {
            send,
            recv,
            rx_buf: BytesMut::with_capacity(16384),
            eof: false,
        }
    }
}

impl AsyncRead for RawH2DataStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.rx_buf.is_empty() {
                let n = self.rx_buf.len().min(buf.remaining());
                buf.put_slice(&self.rx_buf[..n]);
                self.rx_buf.advance(n);
                return Poll::Ready(Ok(()));
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }
            match self.recv.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::other(e.to_string())));
                }
                Poll::Ready(Some(Ok(bytes))) => {
                    let _ = self.recv.flow_control().release_capacity(bytes.len());
                    if !bytes.is_empty() {
                        self.rx_buf.extend_from_slice(&bytes);
                    }
                }
            }
        }
    }
}

impl AsyncWrite for RawH2DataStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(32768);
        self.send.reserve_capacity(n);
        match self.send.poll_capacity(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "H2 stream closed",
            ))),
            Poll::Ready(Some(Err(e))) => Poll::Ready(Err(io::Error::other(e.to_string()))),
            Poll::Ready(Some(Ok(cap))) => {
                let to_send = n.min(cap).max(1);
                self.send
                    .send_data(Bytes::copy_from_slice(&buf[..to_send]), false)
                    .map_err(|e| io::Error::other(e.to_string()))?;
                Poll::Ready(Ok(to_send))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self.send.send_data(Bytes::new(), true);
        Poll::Ready(Ok(()))
    }
}

impl AsyncStream for RawH2DataStream {}

pub async fn dial_v2ray_http(
    cancel: &CancelToken,
    dialer: &Arc<dyn Dialer>,
    dest: &Socksaddr,
    tls: Option<&Arc<dyn TlsClientConnector>>,
    default_host: &str,
    opts: &V2RayHTTPOptions,
) -> io::Result<BoxStream> {
    let tcp = dialer.dial_stream(cancel, dest).await?;
    let (io_stream, scheme): (BoxStream, &'static str) = if let Some(tls_conn) = tls {
        let s = tls_conn.connect(cancel, tcp).await?;
        (Box::new(TlsIoAdapter(s)), "https")
    } else {
        (tcp, "http")
    };

    let (mut h2_cli, conn) = h2::client::handshake(io_stream)
        .await
        .map_err(|e| io::Error::other(e.to_string()))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let host = opts
        .host
        .first()
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(if default_host.is_empty() {
            "localhost"
        } else {
            default_host
        });
    let path = normalize_slash_path(&opts.path);
    let method = if opts.method.is_empty() {
        "PUT"
    } else {
        opts.method.as_str()
    };
    let uri = format!("{scheme}://{host}{path}");
    let mut rb = Request::builder().method(method).uri(&uri);
    for (k, vs) in &opts.headers {
        for v in vs.iter() {
            rb = rb.header(k.as_str(), v.as_str());
        }
    }
    let req = rb.body(()).map_err(|e| io::Error::other(e.to_string()))?;
    let (resp_fut, send_stream) = h2_cli
        .send_request(req, false)
        .map_err(|e| io::Error::other(e.to_string()))?;
    let resp = tokio::select! {
        _ = cancel.cancelled() => return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled")),
        r = resp_fut => r.map_err(|e| io::Error::other(e.to_string()))?,
    };
    if !resp.status().is_success() {
        return Err(io::Error::other(format!("HTTP status {}", resp.status())));
    }
    Ok(Box::new(RawH2DataStream::new(send_stream, resp.into_body())))
}

pub async fn serve_v2ray_http_connection(
    cancel: CancelToken,
    stream: BoxStream,
    source: Socksaddr,
    opts: V2RayHTTPOptions,
    handler: Arc<dyn V2RayStreamHandler>,
) -> io::Result<()> {
    let expected_path = normalize_slash_path(&opts.path);
    let mut h2_srv = h2::server::handshake(stream)
        .await
        .map_err(|e| io::Error::other(e.to_string()))?;
    loop {
        let next = tokio::select! {
            _ = cancel.cancelled() => break,
            r = h2_srv.accept() => r,
        };
        let Some(Ok((req, mut respond))) = next else {
            break;
        };
        if expected_path != "/" && req.uri().path() != expected_path.split('?').next().unwrap_or("/") {
            let resp = Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(())
                .unwrap();
            let _ = respond.send_response(resp, true);
            continue;
        }
        let resp = Response::builder()
            .status(StatusCode::OK)
            .header("cache-control", "no-store")
            .body(())
            .unwrap();
        let Ok(send_stream) = respond.send_response(resp, false) else {
            continue;
        };
        let s = Box::new(RawH2DataStream::new(send_stream, req.into_body()));
        let h = Arc::clone(&handler);
        let src = source.clone();
        let child = cancel.child();
        tokio::spawn(async move {
            h.on_stream(child, s, src).await;
        });
    }
    Ok(())
}

pub(crate) fn normalize_slash_path(p: &str) -> String {
    if p.is_empty() {
        "/".into()
    } else if p.starts_with('/') {
        p.to_string()
    } else {
        format!("/{p}")
    }
}

pub(crate) struct PrefixedTransportStream {
    pub prefix: BytesMut,
    pub inner: BoxStream,
}

impl AsyncRead for PrefixedTransportStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let n = self.prefix.len().min(buf.remaining());
            buf.put_slice(&self.prefix[..n]);
            self.prefix.advance(n);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut *self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedTransportStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

impl AsyncStream for PrefixedTransportStream {}
