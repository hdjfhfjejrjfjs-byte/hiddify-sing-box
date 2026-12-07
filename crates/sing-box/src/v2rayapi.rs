//! Pure-Rust HTTP/2 gRPC `v2ray.core.app.stats.command.StatsService` server (`experimental/v2rayapi`)
//! supporting `GetStats`, `QueryStats`, and `GetSysStats` with zero `protoc` dependency.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes, BytesMut};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use parking_lot::Mutex;
use sing::CancelToken;
use sing_box_option::V2RayAPIOptions;
use sing_box_route::ConnectionManager;
use tokio::net::TcpListener;

use crate::clashapi::ResetOnDropStream;

pub struct V2RayApiServer {
    listen_addr: String,
    conn_mgr: Arc<ConnectionManager>,
    started_at: Instant,
    bound_addr: Mutex<Option<SocketAddr>>,
    cancel: Mutex<CancelToken>,
    serve_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl V2RayApiServer {
    pub fn new(opts: &V2RayAPIOptions, conn_mgr: Arc<ConnectionManager>) -> Option<Arc<Self>> {
        if opts.listen.trim().is_empty() {
            return None;
        }
        let enabled = opts.stats.as_ref().is_none_or(|s| s.enabled);
        if !enabled {
            return None;
        }
        Some(Arc::new(Self {
            listen_addr: opts.listen.clone(),
            conn_mgr,
            started_at: Instant::now(),
            bound_addr: Mutex::new(None),
            cancel: Mutex::new(CancelToken::new()),
            serve_task: Mutex::new(None),
        }))
    }

    pub fn bound_addr(&self) -> Option<SocketAddr> {
        *self.bound_addr.lock()
    }

    pub async fn start(&self) -> io::Result<()> {
        let listener = TcpListener::bind(&self.listen_addr).await?;
        *self.bound_addr.lock() = listener.local_addr().ok();
        let tok = CancelToken::new();
        *self.cancel.lock() = tok.clone();
        let mgr = Arc::clone(&self.conn_mgr);
        let started_at = self.started_at;

        let handle = tokio::spawn(async move {
            loop {
                let acc = tokio::select! {
                    _ = tok.cancelled() => break,
                    r = listener.accept() => r,
                };
                let Ok((tcp, _)) = acc else { break };
                let _ = tcp.set_nodelay(true);
                let wrapped = ResetOnDropStream::new(tcp, tok.clone());
                let mgr_c = Arc::clone(&mgr);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let m = Arc::clone(&mgr_c);
                        async move { handle_grpc_stats(req, m, started_at).await }
                    });
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(wrapped), svc)
                        .await;
                });
            }
        });
        *self.serve_task.lock() = Some(handle);
        Ok(())
    }

    pub async fn close(&self) {
        self.cancel.lock().cancel();
        let task = self.serve_task.lock().take();
        if let Some(mut h) = task {
            if tokio::time::timeout(Duration::from_millis(500), &mut h)
                .await
                .is_err()
            {
                h.abort();
                let _ = h.await;
            }
        }
        *self.bound_addr.lock() = None;
    }
}

async fn handle_grpc_stats(
    req: Request<Incoming>,
    conn_mgr: Arc<ConnectionManager>,
    started_at: Instant,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let path = req.uri().path().to_string();
    let body_bytes = req.into_body().collect().await?.to_bytes();
    // gRPC frame: [u8 compressed_flag (0)][u32_be msg_len][protobuf_bytes]
    let payload = if body_bytes.len() >= 5 {
        let mlen = u32::from_be_bytes([body_bytes[1], body_bytes[2], body_bytes[3], body_bytes[4]])
            as usize;
        let end = (5 + mlen).min(body_bytes.len());
        &body_bytes[5..end]
    } else {
        &body_bytes[..]
    };

    let (grpc_status, out_proto) = match path.as_str() {
        "/v2ray.core.app.stats.command.StatsService/GetStats"
        | "/xray.app.stats.command.StatsService/GetStats" => {
            let (name, reset) = decode_name_and_reset(payload);
            let all = conn_mgr.v2ray_stats(reset);
            if let Some(&val) = all.get(&name) {
                let stat = encode_stat_message(&name, val as i64);
                let mut msg = Vec::with_capacity(2 + stat.len());
                pb_write_bytes(&mut msg, 1, &stat);
                ("0", msg)
            } else {
                ("5", Vec::new()) // NOT_FOUND
            }
        }
        "/v2ray.core.app.stats.command.StatsService/QueryStats"
        | "/xray.app.stats.command.StatsService/QueryStats" => {
            let (pattern, reset) = decode_name_and_reset(payload);
            let all = conn_mgr.v2ray_stats(reset);
            let mut msg = Vec::new();
            for (name, val) in all {
                if pattern.is_empty() || name.contains(&pattern) {
                    let stat = encode_stat_message(&name, val as i64);
                    pb_write_bytes(&mut msg, 1, &stat);
                }
            }
            ("0", msg)
        }
        "/v2ray.core.app.stats.command.StatsService/GetSysStats"
        | "/xray.app.stats.command.StatsService/GetSysStats" => {
            let uptime = started_at.elapsed().as_secs();
            let mut msg = Vec::new();
            pb_write_varint_field(&mut msg, 3, conn_mgr.active_count() as u64);
            pb_write_varint_field(&mut msg, 10, uptime);
            ("0", msg)
        }
        _ => ("12", Vec::new()), // UNIMPLEMENTED
    };

    let mut grpc_frame = BytesMut::with_capacity(5 + out_proto.len());
    grpc_frame.put_u8(0);
    grpc_frame.put_u32(out_proto.len() as u32);
    grpc_frame.extend_from_slice(&out_proto);

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/grpc")
        .header("grpc-status", grpc_status)
        .body(Full::new(grpc_frame.freeze()))
        .expect("valid gRPC response"))
}

fn pb_push_varint(dst: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        dst.push(((v as u8) & 0x7f) | 0x80);
        v >>= 7;
    }
    dst.push(v as u8);
}

fn pb_write_varint_field(dst: &mut Vec<u8>, field_num: u32, v: u64) {
    if v == 0 {
        return;
    }
    pb_push_varint(dst, u64::from(field_num << 3));
    pb_push_varint(dst, v);
}

fn pb_write_bytes(dst: &mut Vec<u8>, field_num: u32, data: &[u8]) {
    pb_push_varint(dst, u64::from((field_num << 3) | 2));
    pb_push_varint(dst, data.len() as u64);
    dst.extend_from_slice(data);
}

fn encode_stat_message(name: &str, value: i64) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + name.len());
    if !name.is_empty() {
        pb_write_bytes(&mut out, 1, name.as_bytes());
    }
    pb_write_varint_field(&mut out, 2, value as u64);
    out
}

fn decode_name_and_reset(mut src: &[u8]) -> (String, bool) {
    let mut name = String::new();
    let mut reset = false;
    while !src.is_empty() {
        let Some((tag, rest)) = pb_read_varint(src) else {
            break;
        };
        src = rest;
        let field = tag >> 3;
        let wire = tag & 0x07;
        match (field, wire) {
            (1, 2) => {
                let Some((len, r2)) = pb_read_varint(src) else {
                    break;
                };
                let n = (len as usize).min(r2.len());
                name = String::from_utf8_lossy(&r2[..n]).into_owned();
                src = &r2[n..];
            }
            (2, 0) => {
                let Some((v, r2)) = pb_read_varint(src) else {
                    break;
                };
                reset = v != 0;
                src = r2;
            }
            (_, 0) => {
                let Some((_, r2)) = pb_read_varint(src) else {
                    break;
                };
                src = r2;
            }
            (_, 2) => {
                let Some((len, r2)) = pb_read_varint(src) else {
                    break;
                };
                let n = (len as usize).min(r2.len());
                src = &r2[n..];
            }
            _ => break,
        }
    }
    (name, reset)
}

fn pb_read_varint(src: &[u8]) -> Option<(u64, &[u8])> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for (i, &b) in src.iter().enumerate() {
        if shift >= 64 {
            return None;
        }
        val |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Some((val, &src[i + 1..]));
        }
        shift += 7;
    }
    None
}
