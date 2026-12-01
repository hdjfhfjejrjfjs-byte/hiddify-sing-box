//! Shadowsocks `simple-obfs` (`obfs=http` & `obfs=tls`) stream wrappers and `sing-mux` builders.

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::{Buf, BytesMut};
use hiddify_sniff::simple_obfs::{
    make_http_obfs_request, make_http_obfs_response, make_tls_app_data, make_tls_client_hello,
    make_tls_server_hello, parse_tls_obfs_client_hello, validate_http_obfs_request,
};
use sing::{AsyncStream, BoxStream};
use sing_box_common::log::ContextLogger;
use sing_box_option::constant::MBPS_TO_BPS;
use sing_box_option::transport::{InboundMultiplexOptions, OutboundMultiplexOptions};
use sing_mux::{BrutalOptions as MuxBrutal, Client as MuxClient, MuxHandler, Options as MuxOptions, Service as MuxService, ServiceOptions as MuxServiceOptions};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::ws_http::read_http_header_block;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimpleObfsMode {
    Http,
    Tls,
}

#[derive(Debug, Clone)]
pub struct SimpleObfsConfig {
    pub mode: SimpleObfsMode,
    pub host: String,
    pub port: u16,
}

impl SimpleObfsConfig {
    /// Parses SIP003 `plugin_opts` string (`"obfs=tls;obfs-host=www.bing.com"`).
    pub fn parse_plugin_opts(opts_str: &str, default_port: u16) -> Result<Self, String> {
        let mut map = HashMap::new();
        for part in opts_str.split(';') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once('=') {
                map.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
        let mode = match map.get("obfs").map(String::as_str).unwrap_or("http") {
            "http" => SimpleObfsMode::Http,
            "tls" => SimpleObfsMode::Tls,
            other => return Err(format!("unknown simple-obfs mode: {other}")),
        };
        let host = map
            .remove("obfs-host")
            .or_else(|| map.remove("host"))
            .unwrap_or_else(|| "cloudfront.net".to_string());
        Ok(Self {
            mode,
            host,
            port: default_port,
        })
    }
}

pub struct SimpleObfsClientStream {
    inner: BoxStream,
    cfg: SimpleObfsConfig,
    sent_first: bool,
    got_first_resp: bool,
    tx_pending: BytesMut,
    rx_raw: BytesMut,
    rx_decoded: BytesMut,
}

impl SimpleObfsClientStream {
    pub fn new(inner: BoxStream, cfg: SimpleObfsConfig) -> Self {
        Self {
            inner,
            cfg,
            sent_first: false,
            got_first_resp: false,
            tx_pending: BytesMut::new(),
            rx_raw: BytesMut::with_capacity(4096),
            rx_decoded: BytesMut::with_capacity(4096),
        }
    }
}

impl AsyncRead for SimpleObfsClientStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.rx_decoded.is_empty() {
                let n = self.rx_decoded.len().min(buf.remaining());
                buf.put_slice(&self.rx_decoded[..n]);
                self.rx_decoded.advance(n);
                return Poll::Ready(Ok(()));
            }

            match self.cfg.mode {
                SimpleObfsMode::Http => {
                    if self.got_first_resp {
                        return Pin::new(&mut *self.inner).poll_read(cx, buf);
                    }
                    if let Some(pos) = self.rx_raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        self.rx_raw.advance(pos + 4);
                        self.got_first_resp = true;
                        let tail = self.rx_raw.split();
                        self.rx_decoded.extend_from_slice(&tail);
                        continue;
                    }
                }
                SimpleObfsMode::Tls => {
                    if !self.got_first_resp {
                        // ServerHello (96B) + ChangeCipherSpec (6B) + Finished hdr (5B) = 107B + data
                        if self.rx_raw.len() >= 107 {
                            let dlen = u16::from_be_bytes([self.rx_raw[105], self.rx_raw[106]]) as usize;
                            if self.rx_raw.len() >= 107 + dlen {
                                self.rx_raw.advance(107);
                                let first_data = self.rx_raw.split_to(dlen);
                                self.got_first_resp = true;
                                self.rx_decoded.extend_from_slice(&first_data);
                                continue;
                            }
                        }
                    } else if self.rx_raw.len() >= 5 {
                        let rlen = u16::from_be_bytes([self.rx_raw[3], self.rx_raw[4]]) as usize;
                        if self.rx_raw.len() >= 5 + rlen {
                            self.rx_raw.advance(5);
                            let app = self.rx_raw.split_to(rlen);
                            self.rx_decoded.extend_from_slice(&app);
                            continue;
                        }
                    }
                }
            }

            let mut scratch = [0u8; 4096];
            let mut rbuf = ReadBuf::new(&mut scratch);
            match Pin::new(&mut *self.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    self.rx_raw.extend_from_slice(filled);
                }
            }
        }
    }
}

impl AsyncWrite for SimpleObfsClientStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        while !self.tx_pending.is_empty() {
            let chunk: BytesMut = self.tx_pending.clone();
            match Pin::new(&mut *self.inner).poll_write(cx, &chunk) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "simple-obfs write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.tx_pending.advance(n);
                }
            }
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let take = buf.len().min(16000);
        match self.cfg.mode {
            SimpleObfsMode::Http => {
                if !self.sent_first {
                    let framed = make_http_obfs_request(
                        &self.cfg.host,
                        &self.cfg.port.to_string(),
                        &buf[..take],
                    )
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
                    self.sent_first = true;
                    self.tx_pending.extend_from_slice(&framed);
                } else {
                    return Pin::new(&mut *self.inner).poll_write(cx, buf);
                }
            }
            SimpleObfsMode::Tls => {
                let framed = if !self.sent_first {
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs() as u32)
                        .unwrap_or(0);
                    self.sent_first = true;
                    make_tls_client_hello(&buf[..take], &self.cfg.host, now)
                } else {
                    make_tls_app_data(&buf[..take])
                };
                self.tx_pending.extend_from_slice(&framed);
            }
        }

        while !self.tx_pending.is_empty() {
            let chunk: BytesMut = self.tx_pending.clone();
            match Pin::new(&mut *self.inner).poll_write(cx, &chunk) {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "simple-obfs write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => self.tx_pending.advance(n),
            }
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.tx_pending.is_empty() {
            let chunk: BytesMut = self.tx_pending.clone();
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

impl AsyncStream for SimpleObfsClientStream {}

pub async fn accept_simple_obfs_server(
    cancel: &sing::CancelToken,
    mut stream: BoxStream,
    mode: SimpleObfsMode,
    allowed_hosts: &[String],
) -> io::Result<BoxStream> {
    match mode {
        SimpleObfsMode::Http => {
            let (hdr_block, mut leftover) = read_http_header_block(cancel, &mut stream).await?;
            let Some(content_len) = validate_http_obfs_request(&hdr_block, allowed_hosts) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid simple-obfs HTTP header",
                ));
            };
            while leftover.len() < content_len {
                let mut tmp = [0u8; 1024];
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    break;
                }
                leftover.extend_from_slice(&tmp[..n]);
            }
            let resp = make_http_obfs_response("Thu, 01 Jan 1970 00:00:00 GMT");
            stream.write_all(&resp).await?;
            stream.flush().await?;
            Ok(Box::new(crate::ws_http::PrefixedTransportStream {
                prefix: leftover,
                inner: stream,
            }))
        }
        SimpleObfsMode::Tls => {
            let mut rec_hdr = [0u8; 5];
            stream.read_exact(&mut rec_hdr).await?;
            if rec_hdr[0] != 22 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "expected TLS Handshake record in simple-obfs",
                ));
            }
            let rlen = u16::from_be_bytes([rec_hdr[3], rec_hdr[4]]) as usize;
            let mut body = vec![0u8; rlen];
            stream.read_exact(&mut body).await?;
            let Some((first_payload, sni)) = parse_tls_obfs_client_hello(&body) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid simple-obfs TLS ClientHello",
                ));
            };
            if !allowed_hosts.is_empty()
                && !allowed_hosts.iter().any(|h| h.eq_ignore_ascii_case(&sni))
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "simple-obfs TLS SNI not allowed",
                ));
            }
            Ok(Box::new(SimpleObfsTlsServerStream {
                inner: stream,
                sent_server_hello: false,
                tx_pending: BytesMut::new(),
                rx_raw: BytesMut::with_capacity(4096),
                rx_decoded: BytesMut::from(first_payload.as_slice()),
            }))
        }
    }
}

struct SimpleObfsTlsServerStream {
    inner: BoxStream,
    sent_server_hello: bool,
    tx_pending: BytesMut,
    rx_raw: BytesMut,
    rx_decoded: BytesMut,
}

impl AsyncRead for SimpleObfsTlsServerStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.rx_decoded.is_empty() {
                let n = self.rx_decoded.len().min(buf.remaining());
                buf.put_slice(&self.rx_decoded[..n]);
                self.rx_decoded.advance(n);
                return Poll::Ready(Ok(()));
            }
            if self.rx_raw.len() >= 5 {
                let rlen = u16::from_be_bytes([self.rx_raw[3], self.rx_raw[4]]) as usize;
                if self.rx_raw.len() >= 5 + rlen {
                    self.rx_raw.advance(5);
                    let app = self.rx_raw.split_to(rlen);
                    self.rx_decoded.extend_from_slice(&app);
                    continue;
                }
            }
            let mut scratch = [0u8; 4096];
            let mut rbuf = ReadBuf::new(&mut scratch);
            match Pin::new(&mut *self.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    if rbuf.filled().is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    self.rx_raw.extend_from_slice(rbuf.filled());
                }
            }
        }
    }
}

impl AsyncWrite for SimpleObfsTlsServerStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        while !self.tx_pending.is_empty() {
            let chunk: BytesMut = self.tx_pending.clone();
            match Pin::new(&mut *self.inner).poll_write(cx, &chunk) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(n)) => self.tx_pending.advance(n),
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(16000);
        let framed = if !self.sent_server_hello {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as u32)
                .unwrap_or(0);
            self.sent_server_hello = true;
            make_tls_server_hello(&buf[..take], now)
        } else {
            make_tls_app_data(&buf[..take])
        };
        self.tx_pending.extend_from_slice(&framed);
        while !self.tx_pending.is_empty() {
            let chunk: BytesMut = self.tx_pending.clone();
            match Pin::new(&mut *self.inner).poll_write(cx, &chunk) {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(n)) => self.tx_pending.advance(n),
            }
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.tx_pending.is_empty() {
            let chunk: BytesMut = self.tx_pending.clone();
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

impl AsyncStream for SimpleObfsTlsServerStream {}

// ============================================================================
// `sing-mux` Builders (`OutboundMultiplexOptions` & `InboundMultiplexOptions`)
// ============================================================================

pub fn build_mux_client(
    opts: Option<&OutboundMultiplexOptions>,
    inner_dialer: Arc<dyn sing::Dialer>,
    logger: ContextLogger,
) -> Result<Option<Arc<MuxClient>>, String> {
    let Some(m) = opts else {
        return Ok(None);
    };
    if !m.enabled {
        return Ok(None);
    }
    let brutal = match &m.brutal {
        Some(b) if b.enabled => MuxBrutal {
            enabled: true,
            send_bps: (b.up_mbps.max(0) as u64) * MBPS_TO_BPS,
            receive_bps: (b.down_mbps.max(0) as u64) * MBPS_TO_BPS,
        },
        _ => MuxBrutal::default(),
    };
    let proto = if m.protocol.is_empty() {
        "h2mux".to_string()
    } else {
        m.protocol.clone()
    };
    let client = MuxClient::new(MuxOptions {
        dialer: Some(inner_dialer),
        logger: Some(Arc::new(logger)),
        protocol: proto,
        max_connections: m.max_connections.max(0) as usize,
        min_streams: m.min_streams.max(0) as usize,
        max_streams: m.max_streams.max(0) as usize,
        padding: m.padding,
        brutal,
    })
    .map_err(|e| format!("sing-mux client: {e}"))?;
    Ok(Some(Arc::new(client)))
}

pub fn build_mux_service(
    opts: Option<&InboundMultiplexOptions>,
    handler: Arc<dyn MuxHandler>,
    logger: ContextLogger,
) -> Result<Option<Arc<MuxService>>, String> {
    let Some(m) = opts else {
        return Ok(None);
    };
    if !m.enabled {
        return Ok(None);
    }
    let brutal = match &m.brutal {
        Some(b) if b.enabled => MuxBrutal {
            enabled: true,
            send_bps: (b.up_mbps.max(0) as u64) * MBPS_TO_BPS,
            receive_bps: (b.down_mbps.max(0) as u64) * MBPS_TO_BPS,
        },
        _ => MuxBrutal::default(),
    };
    let svc = MuxService::new(MuxServiceOptions {
        logger: Some(Arc::new(logger)),
        handler,
        padding: m.padding,
        brutal,
        allow_brutal_fallback: true,
    })
    .map_err(|e| format!("sing-mux server: {e}"))?;
    Ok(Some(svc))
}
