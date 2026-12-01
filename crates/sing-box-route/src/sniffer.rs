use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf, BytesMut};
use hiddify_sniff::{
    SniffOutcome, SniffStatus, sniff_bittorrent, sniff_dns, sniff_dtls, sniff_http, sniff_ntp,
    sniff_quic, sniff_rdp, sniff_ssh, sniff_stream_dns, sniff_stun, sniff_tls, sniff_udp_tracker,
    sniff_utp,
};
use sing::{AsyncStream, BoxStream};
use sing_box_common::adapter::InboundContext;
use sing_box_option::constant::{
    PROTOCOL_BITTORRENT, PROTOCOL_DNS, PROTOCOL_DTLS, PROTOCOL_HTTP, PROTOCOL_NTP, PROTOCOL_QUIC,
    PROTOCOL_RDP, PROTOCOL_SSH, PROTOCOL_STUN, PROTOCOL_TLS, READ_PAYLOAD_TIMEOUT,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

const MAX_SNIFF_BUFFER: usize = 8192;

/// Stream wrapper that replays initial peeked bytes before delegating to the inner stream.
pub struct PeekedStream {
    prefix: BytesMut,
    inner: BoxStream,
}

impl PeekedStream {
    pub fn new(prefix: BytesMut, inner: BoxStream) -> Self {
        Self { prefix, inner }
    }
}

impl AsyncRead for PeekedStream {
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

impl AsyncWrite for PeekedStream {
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

impl AsyncStream for PeekedStream {}

type SnifferFn = fn(&[u8]) -> SniffOutcome;

fn sniffer_enabled(allowed: &[String], name: &str) -> bool {
    allowed.is_empty() || allowed.iter().any(|s| s.eq_ignore_ascii_case(name))
}

/// Runs stream protocol sniffers over `data` without mutating the buffer.
pub fn sniff_stream_bytes(data: &[u8], allowed: &[String]) -> SniffOutcome {
    if data.is_empty() {
        return SniffOutcome::need_more();
    }
    let mut any_need_more = false;
    let candidates: &[(&str, SnifferFn)] = &[
        (PROTOCOL_TLS, sniff_tls),
        (PROTOCOL_HTTP, sniff_http),
        (PROTOCOL_SSH, sniff_ssh),
        (PROTOCOL_RDP, sniff_rdp),
        (PROTOCOL_BITTORRENT, sniff_bittorrent),
        (PROTOCOL_DNS, sniff_stream_dns),
    ];

    for &(name, func) in candidates {
        if !sniffer_enabled(allowed, name) {
            continue;
        }
        let out = func(data);
        match out.status {
            SniffStatus::Ok => return out,
            SniffStatus::NeedMoreData => any_need_more = true,
            SniffStatus::Invalid | SniffStatus::OtherError => {}
        }
    }

    if any_need_more {
        SniffOutcome::need_more()
    } else {
        SniffOutcome::invalid()
    }
}

/// Runs UDP packet protocol sniffers over `packet` (including multi-packet QUIC state when needed).
pub fn sniff_packet_bytes(packet: &[u8], allowed: &[String], quic_ctx: &[u8]) -> SniffOutcome {
    if packet.is_empty() {
        return SniffOutcome::invalid();
    }

    if sniffer_enabled(allowed, PROTOCOL_QUIC) {
        let q = sniff_quic(packet, quic_ctx);
        if q.status == SniffStatus::Ok || q.status == SniffStatus::NeedMoreData {
            return q;
        }
    }

    let candidates: &[(&str, SnifferFn)] = &[
        (PROTOCOL_DNS, sniff_dns),
        (PROTOCOL_STUN, sniff_stun),
        (PROTOCOL_DTLS, sniff_dtls),
        (PROTOCOL_NTP, sniff_ntp),
        (PROTOCOL_BITTORRENT, sniff_utp),
        (PROTOCOL_BITTORRENT, sniff_udp_tracker),
    ];

    for &(name, func) in candidates {
        if !sniffer_enabled(allowed, name) {
            continue;
        }
        let out = func(packet);
        if out.status == SniffStatus::Ok {
            return out;
        }
    }
    SniffOutcome::invalid()
}

pub fn apply_sniff_outcome(ctx: &mut InboundContext, outcome: &SniffOutcome) {
    if outcome.status != SniffStatus::Ok {
        return;
    }
    if !outcome.protocol.is_empty() {
        ctx.protocol = outcome.protocol.clone();
    }
    if !outcome.domain.is_empty() {
        // Strip optional `:port` suffix from HTTP `Host` header while keeping valid hostnames
        let clean = strip_host_port(&outcome.domain);
        if !clean.is_empty() && clean.parse::<std::net::IpAddr>().is_err() {
            ctx.domain = clean.to_ascii_lowercase();
        }
    }
    if !outcome.client.is_empty() {
        ctx.client = outcome.client.clone();
    }
}

fn strip_host_port(host: &str) -> &str {
    let trimmed = host.trim().trim_end_matches('.');
    if let Some(bracket_end) = trimmed.find(']') {
        return trimmed[..=bracket_end]
            .trim_start_matches('[')
            .trim_end_matches(']');
    }
    if let Some((h, p)) = trimmed.rsplit_once(':') {
        if !h.contains(':') && p.bytes().all(|b| b.is_ascii_digit()) {
            return h;
        }
    }
    trimmed
}

/// Peeks up to `MAX_SNIFF_BUFFER` bytes from `stream` within `timeout`, updates `ctx`,
/// and returns a `BoxStream` that replays every read byte transparently.
pub async fn sniff_stream(
    mut stream: BoxStream,
    ctx: &mut InboundContext,
    allowed: &[String],
    timeout: Option<Duration>,
) -> BoxStream {
    let deadline = tokio::time::Instant::now() + timeout.unwrap_or(READ_PAYLOAD_TIMEOUT);
    let mut buf = BytesMut::with_capacity(2048);
    let mut scratch = [0u8; 2048];

    while buf.len() < MAX_SNIFF_BUFFER {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        let read_res = tokio::time::timeout_at(deadline, stream.read(&mut scratch)).await;
        match read_res {
            Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
            Ok(Ok(n)) => {
                buf.extend_from_slice(&scratch[..n]);
                let outcome = sniff_stream_bytes(&buf, allowed);
                match outcome.status {
                    SniffStatus::Ok => {
                        apply_sniff_outcome(ctx, &outcome);
                        break;
                    }
                    SniffStatus::NeedMoreData => continue,
                    SniffStatus::Invalid | SniffStatus::OtherError => break,
                }
            }
        }
    }

    if buf.is_empty() {
        stream
    } else {
        Box::new(PeekedStream::new(buf, stream))
    }
}
