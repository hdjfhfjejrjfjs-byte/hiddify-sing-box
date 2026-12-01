//! V2Ray `GunService` gRPC transport (`POST /{service_name}/Tun`) over HTTP/2 (`h2`).
//!
//! Wire framing per gRPC message:
//! - 1 byte compression flag (`0x00`)
//! - 4 bytes big-endian message length
//! - Protobuf `Hunk { bytes data = 1; }`: tag `0x0a` + varint(payload.len()) + payload bytes.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::{Buf, Bytes, BytesMut};
use http::{Request, Response, StatusCode};
use sing::{AsyncStream, BoxStream, CancelToken, Dialer, Socksaddr, TlsClientConnector};
use sing_box_option::transport::V2RayGRPCOptions;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::{TlsIoAdapter, V2RayStreamHandler};

pub fn encode_gun_frame(payload: &[u8]) -> Bytes {
    let mut pb_hdr = [0u8; 11];
    pb_hdr[0] = 0x0a; // field 1, wire type 2 (length-delimited bytes)
    let var_len = encode_uvarint(payload.len() as u64, &mut pb_hdr[1..]);
    let msg_len = 1 + var_len + payload.len();

    let mut out = BytesMut::with_capacity(5 + msg_len);
    out.extend_from_slice(&[0u8]); // uncompressed gRPC frame
    out.extend_from_slice(&(msg_len as u32).to_be_bytes());
    out.extend_from_slice(&pb_hdr[..1 + var_len]);
    out.extend_from_slice(payload);
    out.freeze()
}

pub fn try_decode_gun_frame(buf: &mut BytesMut) -> io::Result<Option<Bytes>> {
    if buf.len() < 5 {
        return Ok(None);
    }
    let compressed = buf[0];
    if compressed != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "compressed gRPC Gun frame is unsupported",
        ));
    }
    let msg_len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
    if msg_len > 16 * 1024 * 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "gRPC Gun frame exceeds 16 MiB",
        ));
    }
    if buf.len() < 5 + msg_len {
        return Ok(None);
    }
    buf.advance(5);
    let mut msg = buf.split_to(msg_len);
    if msg.is_empty() {
        return Ok(Some(Bytes::new()));
    }
    if msg[0] != 0x0a {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected protobuf tag in Gun Hunk: 0x{:02x}", msg[0]),
        ));
    }
    msg.advance(1);
    let (plen, vused) = decode_uvarint(&msg)?;
    msg.advance(vused);
    if msg.len() < plen {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated Gun Hunk payload",
        ));
    }
    Ok(Some(msg.split_to(plen).freeze()))
}

fn encode_uvarint(mut v: u64, out: &mut [u8]) -> usize {
    let mut i = 0;
    while v >= 0x80 {
        out[i] = (v as u8) | 0x80;
        v >>= 7;
        i += 1;
    }
    out[i] = v as u8;
    i + 1
}

fn decode_uvarint(buf: &[u8]) -> io::Result<(usize, usize)> {
    let mut x = 0u64;
    let mut s = 0u32;
    for (i, &b) in buf.iter().take(10).enumerate() {
        if b < 0x80 {
            x |= u64::from(b) << s;
            return Ok((x as usize, i + 1));
        }
        x |= u64::from(b & 0x7f) << s;
        s += 7;
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "malformed protobuf varint",
    ))
}

pub struct GunH2Stream {
    send: h2::SendStream<Bytes>,
    recv: h2::RecvStream,
    raw_rx: BytesMut,
    decoded_rx: BytesMut,
    eof: bool,
}

impl GunH2Stream {
    pub fn new(send: h2::SendStream<Bytes>, recv: h2::RecvStream) -> Self {
        Self {
            send,
            recv,
            raw_rx: BytesMut::with_capacity(16384),
            decoded_rx: BytesMut::with_capacity(16384),
            eof: false,
        }
    }
}

impl AsyncRead for GunH2Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.decoded_rx.is_empty() {
                let n = self.decoded_rx.len().min(buf.remaining());
                buf.put_slice(&self.decoded_rx[..n]);
                self.decoded_rx.advance(n);
                return Poll::Ready(Ok(()));
            }
            match try_decode_gun_frame(&mut self.raw_rx) {
                Ok(Some(chunk)) => {
                    if !chunk.is_empty() {
                        self.decoded_rx.extend_from_slice(&chunk);
                    }
                    continue;
                }
                Ok(None) => {}
                Err(e) => return Poll::Ready(Err(e)),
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
                    self.raw_rx.extend_from_slice(&bytes);
                }
            }
        }
    }
}

impl AsyncWrite for GunH2Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let chunk = &buf[..buf.len().min(32768)];
        let framed = encode_gun_frame(chunk);
        self.send.reserve_capacity(framed.len());
        match self.send.poll_capacity(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "gRPC H2 stream closed",
            ))),
            Poll::Ready(Some(Err(e))) => Poll::Ready(Err(io::Error::other(e.to_string()))),
            Poll::Ready(Some(Ok(_cap))) => {
                self.send
                    .send_data(framed, false)
                    .map_err(|e| io::Error::other(e.to_string()))?;
                Poll::Ready(Ok(chunk.len()))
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

impl AsyncStream for GunH2Stream {}

pub fn normalize_gun_path(service_name: &str) -> String {
    let svc = if service_name.is_empty() {
        "GunService"
    } else {
        service_name.trim_matches('/')
    };
    format!("/{svc}/Tun")
}

pub async fn dial_grpc_gun(
    cancel: &CancelToken,
    dialer: &Arc<dyn Dialer>,
    dest: &Socksaddr,
    tls: Option<&Arc<dyn TlsClientConnector>>,
    authority: &str,
    opts: &V2RayGRPCOptions,
) -> io::Result<BoxStream> {
    let tcp = dialer.dial_stream(cancel, dest).await?;
    let (io_stream, scheme): (BoxStream, &'static str) = if let Some(tls_conn) = tls {
        let tls_s = tls_conn.connect(cancel, tcp).await?;
        (Box::new(TlsIoAdapter(tls_s)), "https")
    } else {
        (tcp, "http")
    };

    let (mut h2_client, conn) = h2::client::handshake(io_stream)
        .await
        .map_err(|e| io::Error::other(format!("gRPC H2 handshake failed: {e}")))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let uri = format!(
        "{scheme}://{}{}",
        if authority.is_empty() {
            "localhost"
        } else {
            authority
        },
        normalize_gun_path(&opts.service_name)
    );
    let req = Request::builder()
        .method("POST")
        .uri(&uri)
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header("user-agent", "grpc-go/1.64.0")
        .body(())
        .map_err(|e| io::Error::other(e.to_string()))?;

    let (resp_fut, send_stream) = h2_client
        .send_request(req, false)
        .map_err(|e| io::Error::other(e.to_string()))?;

    let resp = tokio::select! {
        _ = cancel.cancelled() => return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled")),
        r = resp_fut => r.map_err(|e| io::Error::other(e.to_string()))?,
    };
    if resp.status() != StatusCode::OK {
        return Err(io::Error::other(format!(
            "gRPC Gun unexpected HTTP status {}",
            resp.status()
        )));
    }
    Ok(Box::new(GunH2Stream::new(send_stream, resp.into_body())))
}

pub async fn serve_grpc_gun_connection(
    cancel: CancelToken,
    stream: BoxStream,
    source: Socksaddr,
    opts: V2RayGRPCOptions,
    handler: Arc<dyn V2RayStreamHandler>,
) -> io::Result<()> {
    let expected_path = normalize_gun_path(&opts.service_name);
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
        if req.uri().path() != expected_path {
            let resp = Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(())
                .unwrap();
            let _ = respond.send_response(resp, true);
            continue;
        }
        let resp = Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/grpc")
            .header("grpc-encoding", "identity")
            .body(())
            .unwrap();
        let Ok(send_stream) = respond.send_response(resp, false) else {
            continue;
        };
        let gun = Box::new(GunH2Stream::new(send_stream, req.into_body()));
        let h = Arc::clone(&handler);
        let src = source.clone();
        let child = cancel.child();
        tokio::spawn(async move {
            h.on_stream(child, gun, src).await;
        });
    }
    Ok(())
}
