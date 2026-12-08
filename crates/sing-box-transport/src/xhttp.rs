//! XHTTP (`stream-one`, `stream-up`, `packet-up` + `xpadding` + XMUX) and XDrive transports.

use std::collections::BTreeMap;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use base64::Engine as _;
use bytes::{Buf, Bytes, BytesMut};
use hiddify_net::xpadding::{generate_padding, is_padding_valid};
use http::{Request, Response, StatusCode};
use parking_lot::Mutex;
use sing::{AsyncStream, BoxStream, CancelToken, Dialer, Socksaddr, TlsClientConnector};
use sing_box_option::transport::{
    V2RayXDriveOptions, V2RayXHTTPBaseOptions, V2RayXHTTPOptions, V2RayXHTTPXmuxOptions,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::ws_http::RawH2DataStream;
use crate::{TlsIoAdapter, V2RayStreamHandler};

fn apply_xpadding_to_request(
    mut rb: http::request::Builder,
    uri_base: &str,
    base_opts: &V2RayXHTTPBaseOptions,
) -> (http::request::Builder, String) {
    let target_len = base_opts.x_padding_bytes.sample().clamp(1, 8192) as isize;
    let pad_vec = generate_padding(base_opts.x_padding_method.as_bytes(), target_len);
    let pad_str = String::from_utf8_lossy(&pad_vec);

    if !base_opts.x_padding_obfs_mode {
        let referer = format!("https://example.com/?{}={pad_str}", base_opts.x_padding_key);
        rb = rb.header("referer", referer);
        return (rb, uri_base.to_string());
    }

    match base_opts.x_padding_placement.as_str() {
        "header" => {
            rb = rb.header(base_opts.x_padding_header.as_str(), pad_str.as_ref());
            (rb, uri_base.to_string())
        }
        "cookie" => {
            let ck = format!("{}={pad_str}", base_opts.x_padding_key);
            rb = rb.header("cookie", ck);
            (rb, uri_base.to_string())
        }
        "query" => {
            let sep = if uri_base.contains('?') { '&' } else { '?' };
            (
                rb,
                format!("{uri_base}{sep}{}={pad_str}", base_opts.x_padding_key),
            )
        }
        _ => {
            // `queryInHeader` default
            let val = format!("https://example.com/?{}={pad_str}", base_opts.x_padding_key);
            rb = rb.header(base_opts.x_padding_header.as_str(), val);
            (rb, uri_base.to_string())
        }
    }
}

pub fn validate_request_xpadding(req: &Request<h2::RecvStream>, base_opts: &V2RayXHTTPBaseOptions) -> bool {
    let from = base_opts.x_padding_bytes.from as i32;
    let to = base_opts.x_padding_bytes.to as i32;
    if from <= 0 || to <= 0 {
        return true;
    }
    let method = base_opts.x_padding_method.as_bytes();

    let extract_query_param = |q: &str, key: &str| -> Option<String> {
        for kv in q.split('&') {
            if let Some((k, v)) = kv.split_once('=') {
                if k == key {
                    return Some(v.to_string());
                }
            }
        }
        None
    };

    let candidate: Option<String> = if !base_opts.x_padding_obfs_mode {
        req.headers()
            .get("referer")
            .and_then(|v| v.to_str().ok())
            .and_then(|u| u.split_once('?').map(|(_, q)| q))
            .and_then(|q| extract_query_param(q, &base_opts.x_padding_key))
    } else {
        match base_opts.x_padding_placement.as_str() {
            "header" => req
                .headers()
                .get(base_opts.x_padding_header.as_str())
                .and_then(|v| v.to_str().ok())
                .map(str::to_string),
            "cookie" => req
                .headers()
                .get("cookie")
                .and_then(|v| v.to_str().ok())
                .and_then(|ck| {
                    for part in ck.split(';') {
                        if let Some((k, v)) = part.trim().split_once('=') {
                            if k == base_opts.x_padding_key {
                                return Some(v.to_string());
                            }
                        }
                    }
                    None
                }),
            "query" => req
                .uri()
                .query()
                .and_then(|q| extract_query_param(q, &base_opts.x_padding_key)),
            _ => req
                .headers()
                .get(base_opts.x_padding_header.as_str())
                .and_then(|v| v.to_str().ok())
                .and_then(|u| u.split_once('?').map(|(_, q)| q))
                .and_then(|q| extract_query_param(q, &base_opts.x_padding_key)),
        }
    };

    match candidate {
        Some(pad) => is_padding_valid(pad.as_bytes(), from, to, method),
        None => false,
    }
}

const XMUX_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const XMUX_KEEP_LAST_TIMEOUT: Duration = Duration::from_secs(300);

struct PooledH2Client {
    sender: h2::client::SendRequest<Bytes>,
    scheme: &'static str,
    created_at: Instant,
    max_reusable: Duration,
    requests_used: AtomicUsize,
    max_requests: usize,
    active_streams: Arc<AtomicUsize>,
    last_used: Arc<Mutex<Instant>>,
    dead: Arc<AtomicBool>,
}

impl PooledH2Client {
    fn is_usable(&self, now: Instant) -> bool {
        if self.dead.load(Ordering::Acquire) {
            return false;
        }
        if !self.max_reusable.is_zero() && now.duration_since(self.created_at) >= self.max_reusable
        {
            return false;
        }
        if self.max_requests > 0 && self.requests_used.load(Ordering::Relaxed) >= self.max_requests
        {
            return false;
        }
        true
    }
}

pub struct XmuxLease {
    active_streams: Arc<AtomicUsize>,
    last_used: Arc<Mutex<Instant>>,
}

impl Drop for XmuxLease {
    fn drop(&mut self) {
        self.active_streams.fetch_sub(1, Ordering::AcqRel);
        *self.last_used.lock() = Instant::now();
    }
}

struct XmuxGuardedStream {
    inner: BoxStream,
    _leases: Vec<XmuxLease>,
}

impl AsyncRead for XmuxGuardedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for XmuxGuardedStream {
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

impl AsyncStream for XmuxGuardedStream {
    fn local_addr(&self) -> io::Result<Socksaddr> {
        self.inner.local_addr()
    }
    fn remote_addr(&self) -> io::Result<Socksaddr> {
        self.inner.remote_addr()
    }
}

/// Shared HTTP/2 connection pool (`XmuxManager` in `transport/v2rayxhttp/mux.go` `31966360f` parity).
/// Shares 3 HTTP/2 connections by default when `xmux` is unset or empty, matching Xray.
pub struct XHttpXmuxPool {
    cfg: V2RayXHTTPXmuxOptions,
    clients: Mutex<Vec<Arc<PooledH2Client>>>,
    dial_gate: tokio::sync::Mutex<()>,
}

impl XHttpXmuxPool {
    pub fn new(xmux: Option<&V2RayXHTTPXmuxOptions>) -> Arc<Self> {
        let cfg = match xmux {
            Some(x) if *x != V2RayXHTTPXmuxOptions::default() => x.clone(),
            _ => V2RayXHTTPXmuxOptions {
                max_connections: sing_box_option::badoption::XrayRange::new(3, 3),
                h_max_request_times: sing_box_option::badoption::XrayRange::new(600, 900),
                h_max_reusable_secs: sing_box_option::badoption::XrayRange::new(1800, 3000),
                ..Default::default()
            },
        };
        Arc::new(Self {
            cfg,
            clients: Mutex::new(Vec::new()),
            dial_gate: tokio::sync::Mutex::new(()),
        })
    }

    pub fn clear(&self) {
        self.clients.lock().clear();
    }

    fn prune_locked(&self, list: &mut Vec<Arc<PooledH2Client>>, now: Instant) {
        list.retain(|c| c.is_usable(now));
        // Find most recently used idle client (`hXmuxKeep` vs `hXmuxIdle`)
        let newest_idle_idx = list
            .iter()
            .enumerate()
            .filter(|(_, c)| c.active_streams.load(Ordering::Acquire) == 0)
            .max_by_key(|(_, c)| *c.last_used.lock())
            .map(|(idx, _)| idx);
        let mut idx = 0usize;
        list.retain(|c| {
            let keep_timeout = if Some(idx) == newest_idle_idx {
                XMUX_KEEP_LAST_TIMEOUT
            } else {
                XMUX_IDLE_TIMEOUT
            };
            idx += 1;
            if c.active_streams.load(Ordering::Acquire) > 0 {
                return true;
            }
            let idle_for = now.saturating_duration_since(*c.last_used.lock());
            idle_for < keep_timeout
        });
    }

    fn try_pick_existing(&self) -> Option<(h2::client::SendRequest<Bytes>, &'static str, XmuxLease, bool)> {
        let now = Instant::now();
        let mut list = self.clients.lock();
        self.prune_locked(&mut list, now);

        let max_conns = self.cfg.max_connections.sample().max(0) as usize;
        let max_conc = self.cfg.max_concurrency.sample().max(0) as usize;

        if max_conns > 0 {
            // If we have fewer than `max_conns` and every existing client already carries >= 1 stream,
            // signal `need_more = true` so we grow up to `max_conns` (3 by default) under load!
            if list.len() < max_conns
                && list
                    .iter()
                    .all(|c| c.active_streams.load(Ordering::Acquire) > 0)
            {
                return None;
            }
            let best = list
                .iter()
                .min_by_key(|c| c.active_streams.load(Ordering::Acquire))?
                .clone();
            best.requests_used.fetch_add(1, Ordering::Relaxed);
            best.active_streams.fetch_add(1, Ordering::AcqRel);
            *best.last_used.lock() = now;
            return Some((
                best.sender.clone(),
                best.scheme,
                XmuxLease {
                    active_streams: Arc::clone(&best.active_streams),
                    last_used: Arc::clone(&best.last_used),
                },
                false,
            ));
        }

        let eff_conc = max_conc.max(1);
        let candidate = list
            .iter()
            .find(|c| c.active_streams.load(Ordering::Acquire) < eff_conc)?
            .clone();
        candidate.requests_used.fetch_add(1, Ordering::Relaxed);
        candidate.active_streams.fetch_add(1, Ordering::AcqRel);
        *candidate.last_used.lock() = now;
        Some((
            candidate.sender.clone(),
            candidate.scheme,
            XmuxLease {
                active_streams: Arc::clone(&candidate.active_streams),
                last_used: Arc::clone(&candidate.last_used),
            },
            false,
        ))
    }

    async fn acquire(
        &self,
        cancel: &CancelToken,
        dialer: &Arc<dyn Dialer>,
        dest: &Socksaddr,
        tls: Option<&Arc<dyn TlsClientConnector>>,
    ) -> io::Result<(h2::client::SendRequest<Bytes>, &'static str, XmuxLease)> {
        if let Some((sender, scheme, lease, _)) = self.try_pick_existing() {
            if sender.clone().ready().await.is_ok() {
                return Ok((sender, scheme, lease));
            }
            drop(lease);
        }

        let _guard = self.dial_gate.lock().await;
        if let Some((sender, scheme, lease, _)) = self.try_pick_existing() {
            if sender.clone().ready().await.is_ok() {
                return Ok((sender, scheme, lease));
            }
            drop(lease);
        }

        let dead = Arc::new(AtomicBool::new(false));
        let (sender, scheme) = open_h2_sender_tracked(cancel, dialer, dest, tls, Arc::clone(&dead)).await?;
        let now = Instant::now();
        let max_reusable = Duration::from_secs(self.cfg.h_max_reusable_secs.sample().max(0) as u64);
        let max_requests = self.cfg.h_max_request_times.sample().max(0) as usize;
        let active_streams = Arc::new(AtomicUsize::new(1));
        let last_used = Arc::new(Mutex::new(now));
        let client = Arc::new(PooledH2Client {
            sender: sender.clone(),
            scheme,
            created_at: now,
            max_reusable,
            requests_used: AtomicUsize::new(1),
            max_requests,
            active_streams: Arc::clone(&active_streams),
            last_used: Arc::clone(&last_used),
            dead,
        });
        self.clients.lock().push(client);
        Ok((
            sender,
            scheme,
            XmuxLease {
                active_streams,
                last_used,
            },
        ))
    }
}

async fn open_h2_sender_tracked(
    cancel: &CancelToken,
    dialer: &Arc<dyn Dialer>,
    dest: &Socksaddr,
    tls: Option<&Arc<dyn TlsClientConnector>>,
    dead: Arc<AtomicBool>,
) -> io::Result<(h2::client::SendRequest<Bytes>, &'static str)> {
    let tcp = dialer.dial_stream(cancel, dest).await?;
    let (io_stream, scheme): (BoxStream, &'static str) = if let Some(tls_conn) = tls {
        let s = tls_conn.connect(cancel, tcp).await?;
        (Box::new(TlsIoAdapter(s)), "https")
    } else {
        (tcp, "http")
    };
    let (sender, conn) = h2::client::handshake(io_stream)
        .await
        .map_err(|e| io::Error::other(format!("XHTTP H2 handshake failed: {e}")))?;
    tokio::spawn(async move {
        let _ = conn.await;
        dead.store(true, Ordering::Release);
    });
    Ok((sender, scheme))
}

pub type XHttpDownloadEndpoint = (
    Arc<dyn Dialer>,
    Socksaddr,
    Option<Arc<dyn TlsClientConnector>>,
);

/// Dials an XHTTP stream (`stream-one`, `stream-up`, `packet-up`, or `auto`), sharing HTTP/2
/// connections via `xmux_pool` when provided (`31966360f` parity).
pub async fn dial_xhttp(
    cancel: &CancelToken,
    dialer: &Arc<dyn Dialer>,
    dest: &Socksaddr,
    tls: Option<&Arc<dyn TlsClientConnector>>,
    download_dialer: Option<&XHttpDownloadEndpoint>,
    default_host: &str,
    opts: &V2RayXHTTPOptions,
) -> io::Result<BoxStream> {
    dial_xhttp_pooled(
        cancel,
        dialer,
        dest,
        tls,
        download_dialer,
        default_host,
        opts,
        None,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn dial_xhttp_pooled(
    cancel: &CancelToken,
    dialer: &Arc<dyn Dialer>,
    dest: &Socksaddr,
    tls: Option<&Arc<dyn TlsClientConnector>>,
    download_dialer: Option<&XHttpDownloadEndpoint>,
    default_host: &str,
    opts: &V2RayXHTTPOptions,
    xmux_pool: Option<&Arc<XHttpXmuxPool>>,
    dl_xmux_pool: Option<&Arc<XHttpXmuxPool>>,
) -> io::Result<BoxStream> {
    let acquire_h2 = |pool: Option<&Arc<XHttpXmuxPool>>,
                      d: Arc<dyn Dialer>,
                      dst: Socksaddr,
                      t: Option<Arc<dyn TlsClientConnector>>| {
        let pool_cloned = pool.cloned();
        async move {
            if let Some(p) = pool_cloned {
                let (s, sch, l) = p.acquire(cancel, &d, &dst, t.as_ref()).await?;
                Ok::<_, io::Error>((s, sch, Some(l)))
            } else {
                let (s, sch) = open_h2_sender_tracked(
                    cancel,
                    &d,
                    &dst,
                    t.as_ref(),
                    Arc::new(AtomicBool::new(false)),
                )
                .await?;
                Ok((s, sch, None))
            }
        }
    };

    let effective_mode = match opts.mode.as_str() {
        "" | "auto" => {
            if opts.download.is_some() {
                "stream-up"
            } else {
                "stream-one"
            }
        }
        other => other,
    };

    let host = if !opts.base.host.is_empty() {
        opts.base.host.as_str()
    } else if !default_host.is_empty() {
        default_host
    } else {
        "localhost"
    };
    let norm_path = opts.base.normalized_path();
    let norm_query = opts.base.normalized_query();

    if effective_mode == "stream-one" {
        let (mut sender, scheme, lease) = acquire_h2(
            xmux_pool,
            Arc::clone(dialer),
            dest.clone(),
            tls.cloned(),
        )
        .await?;
        let base_uri = if norm_query.is_empty() {
            format!("{scheme}://{host}{norm_path}")
        } else {
            format!("{scheme}://{host}{norm_path}?{norm_query}")
        };
        let mut rb = Request::builder().method("POST");
        for (k, v) in &opts.base.headers {
            rb = rb.header(k.as_str(), v.as_str());
        }
        let (rb, final_uri) = apply_xpadding_to_request(rb, &base_uri, &opts.base);
        let req = rb
            .uri(&final_uri)
            .body(())
            .map_err(|e| io::Error::other(e.to_string()))?;
        let (resp_fut, send_stream) = sender
            .send_request(req, false)
            .map_err(|e| io::Error::other(e.to_string()))?;
        let resp = tokio::select! {
            _ = cancel.cancelled() => return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled")),
            r = resp_fut => r.map_err(|e| io::Error::other(e.to_string()))?,
        };
        if !resp.status().is_success() {
            return Err(io::Error::other(format!("XHTTP status {}", resp.status())));
        }
        let raw: BoxStream = Box::new(RawH2DataStream::new(send_stream, resp.into_body()));
        return Ok(match lease {
            Some(l) => Box::new(XmuxGuardedStream {
                inner: raw,
                _leases: vec![l],
            }),
            None => raw,
        });
    }

    // `stream-up` & `packet-up`: split downlink GET + uplink POST/packet-POST with session UUID
    let session_id = Uuid::new_v4().to_string();
    let (dl_dialer, dl_dest, dl_tls, dl_base, eff_dl_pool) = match (&opts.download, download_dialer)
    {
        (Some(dl_cfg), Some((dd, d_addr, d_tls))) => {
            (dd, d_addr, d_tls.as_ref(), &dl_cfg.base, dl_xmux_pool)
        }
        _ => (dialer, dest, tls, &opts.base, xmux_pool),
    };
    let dl_host = if !dl_base.host.is_empty() {
        dl_base.host.as_str()
    } else {
        host
    };
    let (mut dl_sender, dl_scheme, dl_lease) = acquire_h2(
        eff_dl_pool,
        Arc::clone(dl_dialer),
        dl_dest.clone(),
        dl_tls.cloned(),
    )
    .await?;
    let dl_uri_raw = format!(
        "{dl_scheme}://{dl_host}{}{session_id}",
        dl_base.normalized_path()
    );
    let mut dl_rb = Request::builder().method("GET");
    for (k, v) in &dl_base.headers {
        dl_rb = dl_rb.header(k.as_str(), v.as_str());
    }
    let (dl_rb, dl_uri) = apply_xpadding_to_request(dl_rb, &dl_uri_raw, dl_base);
    let dl_req = dl_rb
        .uri(&dl_uri)
        .body(())
        .map_err(|e| io::Error::other(e.to_string()))?;
    let (dl_resp_fut, _) = dl_sender
        .send_request(dl_req, true)
        .map_err(|e| io::Error::other(e.to_string()))?;
    let dl_resp = tokio::select! {
        _ = cancel.cancelled() => return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled")),
        r = dl_resp_fut => r.map_err(|e| io::Error::other(e.to_string()))?,
    };
    if !dl_resp.status().is_success() {
        return Err(io::Error::other(format!(
            "XHTTP downlink status {}",
            dl_resp.status()
        )));
    }
    let dl_body = dl_resp.into_body();

    let (mut ul_sender, ul_scheme, ul_lease) = acquire_h2(
        xmux_pool,
        Arc::clone(dialer),
        dest.clone(),
        tls.cloned(),
    )
    .await?;
    let mut leases = Vec::new();
    if let Some(l) = dl_lease {
        leases.push(l);
    }
    if let Some(l) = ul_lease {
        leases.push(l);
    }
    if effective_mode == "stream-up" {
        let ul_uri_raw = format!("{ul_scheme}://{host}{norm_path}{session_id}");
        let mut ul_rb = Request::builder().method("POST");
        for (k, v) in &opts.base.headers {
            ul_rb = ul_rb.header(k.as_str(), v.as_str());
        }
        let (ul_rb, ul_uri) = apply_xpadding_to_request(ul_rb, &ul_uri_raw, &opts.base);
        let ul_req = ul_rb
            .uri(&ul_uri)
            .body(())
            .map_err(|e| io::Error::other(e.to_string()))?;
        let (ul_resp, ul_send) = ul_sender
            .send_request(ul_req, false)
            .map_err(|e| io::Error::other(e.to_string()))?;
        tokio::spawn(async move {
            let _ = ul_resp.await;
        });
        let raw: BoxStream = Box::new(RawH2DataStream::new(ul_send, dl_body));
        return Ok(if leases.is_empty() {
            raw
        } else {
            Box::new(XmuxGuardedStream {
                inner: raw,
                _leases: leases,
            })
        });
    }

    // `packet-up`: sequenced per-chunk POST/GET requests
    let (pkt_tx, mut pkt_rx) = mpsc::channel::<Vec<u8>>(256);
    let base_clone = opts.base.clone();
    let host_owned = host.to_string();
    let path_owned = norm_path;
    let sess_owned = session_id;
    tokio::spawn(async move {
        let mut seq = 0u64;
        while let Some(chunk) = pkt_rx.recv().await {
            let uri_raw = format!("{ul_scheme}://{host_owned}{path_owned}{sess_owned}/{seq}");
            seq += 1;
            let mut rb = Request::builder().method(base_clone.uplink_http_method.as_str());
            for (k, v) in &base_clone.headers {
                rb = rb.header(k.as_str(), v.as_str());
            }
            let body_payload = match base_clone.uplink_data_placement.as_str() {
                "header" => {
                    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&chunk);
                    rb = rb.header(base_clone.uplink_data_key.as_str(), b64);
                    Bytes::new()
                }
                "cookie" => {
                    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&chunk);
                    rb = rb.header("cookie", format!("{}={b64}", base_clone.uplink_data_key));
                    Bytes::new()
                }
                _ => Bytes::from(chunk),
            };
            let (rb, final_uri) = apply_xpadding_to_request(rb, &uri_raw, &base_clone);
            let Ok(req) = rb.uri(&final_uri).body(()) else {
                break;
            };
            let end_immediately = body_payload.is_empty();
            let Ok((rf, mut s)) = ul_sender.send_request(req, end_immediately) else {
                break;
            };
            if !end_immediately {
                s.reserve_capacity(body_payload.len());
                let _ = s.send_data(body_payload, true);
            }
            let _ = rf.await;
        }
    });

    let raw: BoxStream = Box::new(PacketUpClientStream {
        tx: pkt_tx,
        recv: dl_body,
        rx_buf: BytesMut::with_capacity(16384),
        max_post: opts.base.sc_max_each_post_bytes.sample().clamp(1024, 1_000_000) as usize,
        eof: false,
    });
    Ok(if leases.is_empty() {
        raw
    } else {
        Box::new(XmuxGuardedStream {
            inner: raw,
            _leases: leases,
        })
    })
}

struct PacketUpClientStream {
    tx: mpsc::Sender<Vec<u8>>,
    recv: h2::RecvStream,
    rx_buf: BytesMut,
    max_post: usize,
    eof: bool,
}

impl AsyncRead for PacketUpClientStream {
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
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(io::Error::other(e.to_string()))),
                Poll::Ready(Some(Ok(b))) => {
                    let _ = self.recv.flow_control().release_capacity(b.len());
                    self.rx_buf.extend_from_slice(&b);
                }
            }
        }
    }
}

impl AsyncWrite for PacketUpClientStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(self.max_post.max(4096));
        match self.tx.try_send(buf[..n].to_vec()) {
            Ok(()) => Poll::Ready(Ok(n)),
            Err(mpsc::error::TrySendError::Full(_)) => {
                Poll::Ready(Err(io::Error::new(io::ErrorKind::WouldBlock, "XHTTP packet-up queue full")))
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "XHTTP packet-up closed")))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncStream for PacketUpClientStream {}

type XHttpSessionSender = mpsc::Sender<(u64, Vec<u8>)>;

/// Server-side session table shared across H2 connections for `stream-up` & `packet-up`.
#[derive(Default)]
pub struct XHttpServerSessions {
    sessions: Mutex<std::collections::HashMap<String, XHttpSessionSender>>,
}

impl XHttpServerSessions {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }
}

pub async fn serve_xhttp_connection(
    cancel: CancelToken,
    stream: BoxStream,
    source: Socksaddr,
    opts: V2RayXHTTPOptions,
    sessions: Arc<XHttpServerSessions>,
    handler: Arc<dyn V2RayStreamHandler>,
) -> io::Result<()> {
    let base_path = opts.base.normalized_path();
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
        let path = req.uri().path().to_string();
        if !path.starts_with(&base_path) || !validate_request_xpadding(&req, &opts.base) {
            let resp = Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .body(())
                .unwrap();
            let _ = respond.send_response(resp, true);
            continue;
        }
        let suffix = &path[base_path.len()..];

        // 1. `stream-one`: POST directly to `base_path` (no session suffix)
        if suffix.is_empty() && req.method() == http::Method::POST {
            let resp = Response::builder()
                .status(StatusCode::OK)
                .header("x-accel-buffering", "no")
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
            continue;
        }

        // 2. `GET /{base_path}{session}`: opens downlink stream & spawns session handler
        if req.method() == http::Method::GET && !suffix.is_empty() && !suffix.contains('/') {
            let session_id = suffix.to_string();
            let (ul_tx, ul_rx) = mpsc::channel::<(u64, Vec<u8>)>(256);
            sessions.sessions.lock().insert(session_id.clone(), ul_tx);

            let mut resp_b = Response::builder()
                .status(StatusCode::OK)
                .header("x-accel-buffering", "no")
                .header("cache-control", "no-store");
            if !opts.base.no_sse_header {
                resp_b = resp_b.header("content-type", "text/event-stream");
            }
            let Ok(send_stream) = respond.send_response(resp_b.body(()).unwrap(), false) else {
                continue;
            };
            let srv_stream = Box::new(XHttpSplitServerStream {
                send: send_stream,
                ul_rx,
                reorder: BTreeMap::new(),
                next_seq: 0,
                rx_buf: BytesMut::with_capacity(16384),
                eof: false,
            });
            let h = Arc::clone(&handler);
            let src = source.clone();
            let sess_ref = Arc::clone(&sessions);
            let child = cancel.child();
            tokio::spawn(async move {
                h.on_stream(child, srv_stream, src).await;
                sess_ref.sessions.lock().remove(&session_id);
            });
            continue;
        }

        // 3. `stream-up` / `packet-up` uplink request (`/{base_path}{session}` or `/{base_path}{session}/{seq}`)
        let (session_id, seq_opt): (String, Option<u64>) = match suffix.split_once('/') {
            Some((sid, sq)) => (sid.to_string(), sq.parse::<u64>().ok()),
            None => (suffix.to_string(), None),
        };
        let maybe_tx = sessions.sessions.lock().get(&session_id).cloned();
        let Some(ul_tx) = maybe_tx else {
            let resp = Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(())
                .unwrap();
            let _ = respond.send_response(resp, true);
            continue;
        };

        let header_or_cookie_data = extract_non_body_uplink(&req, &opts.base);
        let mut body = req.into_body();
        let resp = Response::builder().status(StatusCode::OK).body(()).unwrap();
        let mut ack_stream = respond.send_response(resp, false).ok();
        tokio::spawn(async move {
            if let Some(d) = header_or_cookie_data {
                let _ = ul_tx.send((seq_opt.unwrap_or(0), d)).await;
            } else if let Some(seq) = seq_opt {
                let mut acc = Vec::new();
                while let Some(Ok(chunk)) = body.data().await {
                    let _ = body.flow_control().release_capacity(chunk.len());
                    acc.extend_from_slice(&chunk);
                }
                let _ = ul_tx.send((seq, acc)).await;
            } else {
                let mut s_seq = 0u64;
                while let Some(Ok(chunk)) = body.data().await {
                    let _ = body.flow_control().release_capacity(chunk.len());
                    if ul_tx.send((s_seq, chunk.to_vec())).await.is_err() {
                        break;
                    }
                    s_seq += 1;
                }
            }
            if let Some(ref mut s) = ack_stream {
                let _ = s.send_data(Bytes::new(), true);
            }
        });
    }
    Ok(())
}

fn extract_non_body_uplink(
    req: &Request<h2::RecvStream>,
    base_opts: &V2RayXHTTPBaseOptions,
) -> Option<Vec<u8>> {
    match base_opts.uplink_data_placement.as_str() {
        "header" => req
            .headers()
            .get(base_opts.uplink_data_key.as_str())
            .and_then(|v| v.to_str().ok())
            .and_then(|s| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s.trim()).ok()),
        "cookie" => req
            .headers()
            .get("cookie")
            .and_then(|v| v.to_str().ok())
            .and_then(|ck| {
                for part in ck.split(';') {
                    if let Some((k, v)) = part.trim().split_once('=') {
                        if k == base_opts.uplink_data_key {
                            return base64::engine::general_purpose::URL_SAFE_NO_PAD
                                .decode(v.trim())
                                .ok();
                        }
                    }
                }
                None
            }),
        _ => None,
    }
}

struct XHttpSplitServerStream {
    send: h2::SendStream<Bytes>,
    ul_rx: mpsc::Receiver<(u64, Vec<u8>)>,
    reorder: BTreeMap<u64, Vec<u8>>,
    next_seq: u64,
    rx_buf: BytesMut,
    eof: bool,
}

impl AsyncRead for XHttpSplitServerStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            while let Some(next_chunk) = {
                let s = self.next_seq;
                self.reorder.remove(&s)
            } {
                self.next_seq += 1;
                if !next_chunk.is_empty() {
                    self.rx_buf.extend_from_slice(&next_chunk);
                }
            }
            if !self.rx_buf.is_empty() {
                let n = self.rx_buf.len().min(buf.remaining());
                buf.put_slice(&self.rx_buf[..n]);
                self.rx_buf.advance(n);
                return Poll::Ready(Ok(()));
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }
            match self.ul_rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some((seq, data))) => {
                    self.reorder.insert(seq, data);
                }
            }
        }
    }
}

impl AsyncWrite for XHttpSplitServerStream {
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
                "XHTTP downlink closed",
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

impl AsyncStream for XHttpSplitServerStream {}

/// Dials an `xdrive` HTTP/2 segmented object stream (`/{remote_folder}/{session}/...`).
pub async fn dial_xdrive(
    cancel: &CancelToken,
    dialer: &Arc<dyn Dialer>,
    dest: &Socksaddr,
    tls: Option<&Arc<dyn TlsClientConnector>>,
    default_host: &str,
    opts: &V2RayXDriveOptions,
) -> io::Result<BoxStream> {
    let target = if !opts.fronting_address.is_empty() {
        let port = if opts.fronting_port == 0 {
            dest.port
        } else {
            opts.fronting_port
        };
        Socksaddr::parse(&format!("{}:{port}", opts.fronting_address))
    } else {
        dest.clone()
    };
    let folder = if opts.remote_folder.is_empty() {
        "/xdrive/"
    } else {
        opts.remote_folder.as_str()
    };
    let mut mapped = V2RayXHTTPOptions {
        mode: "packet-up".into(),
        base: V2RayXHTTPBaseOptions {
            host: default_host.to_string(),
            path: folder.to_string(),
            ..Default::default()
        },
        download: None,
    };
    let _ = mapped.base.validate_and_normalize("packet-up");
    let _ = Duration::from_millis(u64::from(opts.poll_interval_ms));
    dial_xhttp(cancel, dialer, &target, tls, None, default_host, &mapped).await
}
