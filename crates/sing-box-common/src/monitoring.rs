use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::Request;
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::TokioIo;
use parking_lot::RwLock;
use sing::{CancelToken, Socksaddr, TlsClientOptions};
use sing_box_option::{KeepTopOptions, MonitoringOptions};
use tokio::sync::broadcast;
use url::Url;

use crate::adapter::Outbound;

pub const DEFAULT_URLTEST_URL: &str = "https://www.gstatic.com/generate_204";

/// Single URL-test observation (`adapter.URLTestHistory` + Hiddify `IPv6`, `ExitIP`, `CountryCode`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct URLTestHistory {
    pub timestamp_unix_ms: u64,
    pub delay_ms: u16,
    pub ipv6: Option<bool>,
    pub exit_ip: Option<IpAddr>,
    pub country_code: String,
    pub error: Option<String>,
}

/// Live monitoring event emitted to Clash API / `libbox` subscribers.
#[derive(Debug, Clone)]
pub struct MonitoringUpdate {
    pub tag: String,
    pub history: URLTestHistory,
}

/// `KeepTopController` selects which lazy outbounds remain active vs resting (`common/monitoring/h_keep_top.go`).
#[derive(Debug)]
pub struct KeepTopController {
    options: RwLock<Option<KeepTopOptions>>,
    active_tags: RwLock<HashSet<String>>,
    selector_pinned: RwLock<HashSet<String>>,
}

impl KeepTopController {
    pub fn new(options: Option<KeepTopOptions>) -> Self {
        Self {
            options: RwLock::new(options),
            active_tags: RwLock::new(HashSet::new()),
            selector_pinned: RwLock::new(HashSet::new()),
        }
    }

    pub fn update_options(&self, options: Option<KeepTopOptions>) {
        *self.options.write() = options;
    }

    pub fn pin_selector_choice(&self, tag: impl Into<String>) {
        self.selector_pinned.write().insert(tag.into());
    }

    pub fn is_enabled(&self) -> bool {
        self.options.read().is_some()
    }

    /// Recomputes the active set of lazy outbounds from current `histories`, `options`, and `pinned` tags.
    pub fn recompute(
        &self,
        lazy_tags: &[String],
        histories: &HashMap<String, URLTestHistory>,
    ) -> HashSet<String> {
        let Some(opts) = self.options.read().clone() else {
            return lazy_tags.iter().cloned().collect();
        };

        let mut keep = HashSet::new();
        for p in opts.pinned.iter() {
            keep.insert(p.clone());
        }
        for p in self.selector_pinned.read().iter() {
            keep.insert(p.clone());
        }

        let allowed_countries: HashSet<String> = opts
            .countries
            .iter()
            .map(|c| c.trim().to_ascii_uppercase())
            .filter(|c| !c.is_empty())
            .collect();

        let mut candidates: Vec<(String, u16)> = Vec::new();
        for tag in lazy_tags {
            let Some(h) = histories.get(tag) else {
                continue;
            };
            if h.delay_ms == 0 || h.error.is_some() {
                continue;
            }
            if !allowed_countries.is_empty() {
                let cc = if !h.country_code.is_empty() {
                    h.country_code.to_ascii_uppercase()
                } else {
                    extract_country_from_tag(tag).unwrap_or_default()
                };
                if !allowed_countries.contains(&cc) {
                    continue;
                }
            }
            candidates.push((tag.clone(), h.delay_ms));
        }

        candidates.sort_by_key(|(_, d)| *d);

        if opts.answering || (opts.count <= 0 && !allowed_countries.is_empty()) {
            for (tag, _) in candidates {
                keep.insert(tag);
            }
        } else {
            let limit = opts.count.max(1) as usize;
            for (tag, _) in candidates.into_iter().take(limit) {
                keep.insert(tag);
            }
        }

        *self.active_tags.write() = keep.clone();
        keep
    }

    pub fn is_kept(&self, tag: &str) -> bool {
        if !self.is_enabled() {
            return true;
        }
        let active = self.active_tags.read();
        active.is_empty() || active.contains(tag)
    }
}

/// Extracts a 2-letter ISO country code from a regional indicator flag emoji in `tag`, if present.
pub fn extract_country_from_tag(tag: &str) -> Option<String> {
    let mut chars = tag.chars().peekable();
    while let Some(c1) = chars.next() {
        let u1 = c1 as u32;
        if (0x1F1E6..=0x1F1FF).contains(&u1) {
            if let Some(&c2) = chars.peek() {
                let u2 = c2 as u32;
                if (0x1F1E6..=0x1F1FF).contains(&u2) {
                    let a = (b'A' + (u1 - 0x1F1E6) as u8) as char;
                    let b = (b'A' + (u2 - 0x1F1E6) as u8) as char;
                    return Some(format!("{a}{b}"));
                }
            }
        }
    }
    None
}

/// Central URL-test, IPv6 capability, and lazy `KeepTop` coordinator (`common/monitoring`).
pub struct MonitoringHub {
    urls: RwLock<Vec<String>>,
    url_test_timeout: Duration,
    on_demand_timeouts: Vec<Duration>,
    unified_delay: bool,
    verify_ipv6: bool,
    histories: RwLock<HashMap<String, URLTestHistory>>,
    ipv6_support: RwLock<HashMap<String, bool>>,
    keep_top: KeepTopController,
    tx: broadcast::Sender<MonitoringUpdate>,
}

impl MonitoringHub {
    pub fn new(options: Option<&MonitoringOptions>, unified_delay: bool) -> Arc<Self> {
        let default_opts = MonitoringOptions::default();
        let opts = options.unwrap_or(&default_opts);

        let urls = if opts.urls.is_empty() {
            vec![DEFAULT_URLTEST_URL.to_string()]
        } else {
            opts.urls.clone()
        };
        let url_test_timeout = opts
            .url_test_timeout
            .as_duration()
            .unwrap_or(Duration::from_secs(10));

        let on_demand_timeouts: Vec<Duration> = if opts.on_demand_timeouts.is_empty() {
            vec![
                Duration::from_secs(1),
                Duration::from_secs(3),
                Duration::from_secs(10),
            ]
        } else {
            opts.on_demand_timeouts
                .iter()
                .filter_map(|d| d.as_duration())
                .collect()
        };

        let mut ipv6_init = HashMap::new();
        for (tag, supported) in &opts.ipv6_declared {
            ipv6_init.insert(tag.clone(), *supported);
        }

        let (tx, _) = broadcast::channel(512);
        Arc::new(Self {
            urls: RwLock::new(urls),
            url_test_timeout,
            on_demand_timeouts,
            unified_delay,
            verify_ipv6: opts.verify_ipv6,
            histories: RwLock::new(HashMap::new()),
            ipv6_support: RwLock::new(ipv6_init),
            keep_top: KeepTopController::new(opts.keep_top.clone()),
            tx,
        })
    }

    pub fn keep_top(&self) -> &KeepTopController {
        &self.keep_top
    }

    pub fn update_keep_top(&self, keep_top: Option<KeepTopOptions>) {
        self.keep_top.update_options(keep_top);
    }

    pub fn subscribe(&self) -> broadcast::Receiver<MonitoringUpdate> {
        self.tx.subscribe()
    }

    pub fn history(&self, tag: &str) -> Option<URLTestHistory> {
        self.histories.read().get(tag).cloned()
    }

    pub fn all_histories(&self) -> BTreeMap<String, URLTestHistory> {
        self.histories
            .read()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    pub fn record_history(&self, tag: &str, mut history: URLTestHistory) {
        if history.ipv6.is_none() {
            history.ipv6 = self.ipv6_support.read().get(tag).copied();
        } else if let Some(v6) = history.ipv6 {
            self.ipv6_support.write().insert(tag.to_string(), v6);
        }
        self.histories
            .write()
            .insert(tag.to_string(), history.clone());
        let _ = self.tx.send(MonitoringUpdate {
            tag: tag.to_string(),
            history,
        });
    }

    pub fn record_outbound_ipv6(&self, tag: &str, supported: bool) {
        self.ipv6_support.write().insert(tag.to_string(), supported);
        if let Some(h) = self.histories.write().get_mut(tag) {
            h.ipv6 = Some(supported);
        }
    }

    pub fn outbound_ipv6_supported(&self, tag: &str) -> Option<bool> {
        self.ipv6_support.read().get(tag).copied()
    }

    pub fn on_demand_timeouts(&self) -> &[Duration] {
        &self.on_demand_timeouts
    }

    pub fn verify_ipv6_enabled(&self) -> bool {
        self.verify_ipv6
    }

    /// Runs an HTTP(S) latency probe (`URLTest`) over `outbound`, measuring either full handshake+HTTP
    /// RTT or `unified_delay` (second HTTP request RTT over the already-established connection).
    pub async fn url_test_outbound(
        &self,
        cancel: &CancelToken,
        outbound: &Arc<dyn Outbound>,
        override_url: Option<&str>,
    ) -> io::Result<u16> {
        let candidate_urls: Vec<String> = match override_url {
            Some(u) if !u.is_empty() => vec![u.to_string()],
            _ => {
                let list: Vec<String> = self.urls.read().iter().take(3).cloned().collect();
                if list.is_empty() {
                    vec![DEFAULT_URLTEST_URL.to_string()]
                } else {
                    list
                }
            }
        };

        let mut res: Result<io::Result<u16>, tokio::time::error::Elapsed> =
            Ok(Err(io::Error::other("no URL test targets")));
        for target_url in &candidate_urls {
            res = tokio::time::timeout(
                self.url_test_timeout,
                perform_http_url_test(cancel, outbound.as_ref(), target_url, self.unified_delay),
            )
            .await;
            if matches!(res, Ok(Ok(_))) || cancel.is_cancelled() {
                break;
            }
        }

        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        match res {
            Ok(Ok(delay_ms)) => {
                self.record_history(
                    outbound.tag(),
                    URLTestHistory {
                        timestamp_unix_ms: now_ms,
                        delay_ms,
                        ipv6: self.outbound_ipv6_supported(outbound.tag()),
                        exit_ip: None,
                        country_code: extract_country_from_tag(outbound.tag()).unwrap_or_default(),
                        error: None,
                    },
                );
                Ok(delay_ms)
            }
            Ok(Err(e)) => {
                self.record_history(
                    outbound.tag(),
                    URLTestHistory {
                        timestamp_unix_ms: now_ms,
                        delay_ms: 0,
                        ipv6: self.outbound_ipv6_supported(outbound.tag()),
                        exit_ip: None,
                        country_code: String::new(),
                        error: Some(e.to_string()),
                    },
                );
                Err(e)
            }
            Err(_) => {
                let err = io::Error::new(io::ErrorKind::TimedOut, "URL test timeout");
                self.record_history(
                    outbound.tag(),
                    URLTestHistory {
                        timestamp_unix_ms: now_ms,
                        delay_ms: 0,
                        ipv6: self.outbound_ipv6_supported(outbound.tag()),
                        exit_ip: None,
                        country_code: String::new(),
                        error: Some(err.to_string()),
                    },
                );
                Err(err)
            }
        }
    }
}

pub async fn perform_http_url_test(
    cancel: &CancelToken,
    outbound: &dyn Outbound,
    url_str: &str,
    unified_delay: bool,
) -> io::Result<u16> {
    let parsed = Url::parse(url_str)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid URL: {e}")))?;
    let is_https = parsed.scheme().eq_ignore_ascii_case("https");
    let host = parsed
        .host_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing URL host"))?;
    let port = parsed.port().unwrap_or(if is_https { 443 } else { 80 });
    let dest = Socksaddr::parse(&format!("{host}:{port}"));

    let start = Instant::now();
    let tcp_stream = outbound.dial_stream(cancel, &dest).await?;

    let io_stream: sing::BoxStream = if is_https {
        let tls = TlsClientOptions {
            server_name: host.to_string(),
            alpn: vec![b"http/1.1".to_vec()],
            ..Default::default()
        }
        .build()?;
        let tls_s = tls.connect(cancel, tcp_stream).await?;
        Box::new(TlsAsAsyncStream(tls_s))
    } else {
        tcp_stream
    };

    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io_stream))
        .await
        .map_err(|e| io::Error::other(e.to_string()))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let path_and_query = match parsed.query() {
        Some(q) => format!("{}?{q}", parsed.path()),
        None => {
            if parsed.path().is_empty() {
                "/".to_string()
            } else {
                parsed.path().to_string()
            }
        }
    };

    let send_once = |sender: &mut hyper::client::conn::http1::SendRequest<Empty<Bytes>>| {
        let req = Request::builder()
            .method("GET")
            .uri(&path_and_query)
            .header("Host", host)
            .header("Connection", "keep-alive")
            .body(Empty::<Bytes>::new())
            .map_err(|e| io::Error::other(e.to_string()));
        let fut = req.map(|r| sender.send_request(r));
        async move {
            let resp = fut?
                .await
                .map_err(|e| io::Error::other(e.to_string()))?;
            let _ = resp.into_body().collect().await;
            Ok::<(), io::Error>(())
        }
    };

    send_once(&mut sender).await?;
    let elapsed = if unified_delay {
        let t2 = Instant::now();
        send_once(&mut sender).await?;
        t2.elapsed()
    } else {
        start.elapsed()
    };

    Ok(elapsed.as_millis().clamp(1, u16::MAX as u128) as u16)
}

struct TlsAsAsyncStream(sing::BoxTlsStream);

impl tokio::io::AsyncRead for TlsAsAsyncStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut *self.0).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for TlsAsAsyncStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut *self.0).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut *self.0).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut *self.0).poll_shutdown(cx)
    }
}

impl sing::AsyncStream for TlsAsAsyncStream {}
