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
use rand::Rng;
use sing::{CancelToken, Socksaddr, TlsClientOptions};
use sing_box_option::{KeepTopOptions, MonitoringOptions};
use tokio::sync::broadcast;
use url::Url;

use crate::adapter::Outbound;

pub const DEFAULT_URLTEST_URL: &str = "https://www.gstatic.com/generate_204";
/// Sentinel delay recorded when a URL test fails or times out (`common/monitoring.TimeoutDelay` parity).
pub const TIMEOUT_DELAY: u16 = 65535;
/// Freshness window within which `SelectOutbound` skips re-probing an already-measured healthy leaf (`h_selected.go` parity).
pub const SELECT_PROBE_FRESHNESS: Duration = Duration::from_secs(15);
const DEFAULT_IPINFO_USER_AGENT: &str =
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36";
const IPINFO_MAX_BODY_BYTES: usize = 64 * 1024;
const IPINFO_PROVIDER_TIMEOUT: Duration = Duration::from_secs(5);

/// Full exit IP & GeoIP metadata resolved strictly over the proxy outbound (`hiddify/ipinfo.IpInfo` parity).
#[derive(Debug, Clone, Default)]
pub struct ProxyIpInfo {
    pub ip: String,
    pub country_code: String,
    pub region: String,
    pub city: String,
    pub asn: i32,
    pub org: String,
    pub latitude: f64,
    pub longitude: f64,
    pub postal_code: String,
    pub from_cache: bool,
}

impl PartialEq for ProxyIpInfo {
    fn eq(&self, other: &Self) -> bool {
        self.ip == other.ip
            && self.country_code == other.country_code
            && self.region == other.region
            && self.city == other.city
            && self.asn == other.asn
            && self.org == other.org
            && self.latitude.to_bits() == other.latitude.to_bits()
            && self.longitude.to_bits() == other.longitude.to_bits()
            && self.postal_code == other.postal_code
            && self.from_cache == other.from_cache
    }
}

impl Eq for ProxyIpInfo {}

/// Single URL-test observation (`adapter.URLTestHistory` + Hiddify `IPv6`, `IpInfo`, `IsFromCache`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct URLTestHistory {
    pub timestamp_unix_ms: u64,
    pub delay_ms: u16,
    pub ipv6: Option<bool>,
    pub exit_ip: Option<IpAddr>,
    pub country_code: String,
    pub ip_info: Option<ProxyIpInfo>,
    pub is_from_cache: bool,
    pub error: Option<String>,
}

impl URLTestHistory {
    /// Returns `true` when this observation represents a reachable, non-timed-out URL test.
    pub fn is_alive(&self) -> bool {
        self.delay_ms > 0 && self.delay_ms < TIMEOUT_DELAY && self.error.is_none()
    }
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
            if !h.is_alive() {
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

/// Central URL-test, exit-IP GeoIP lookup, IPv6 capability, and lazy `KeepTop` coordinator (`common/monitoring`).
pub struct MonitoringHub {
    urls: RwLock<Vec<String>>,
    ipinfo_url: RwLock<String>,
    url_test_timeout: Duration,
    on_demand_timeouts: Vec<Duration>,
    unified_delay: bool,
    verify_ipv6: bool,
    histories: RwLock<HashMap<String, URLTestHistory>>,
    ipv6_support: RwLock<HashMap<String, bool>>,
    keep_top: KeepTopController,
    tx: broadcast::Sender<MonitoringUpdate>,
    selection_tx: broadcast::Sender<String>,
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
        let (selection_tx, _) = broadcast::channel(128);
        Arc::new(Self {
            urls: RwLock::new(urls),
            ipinfo_url: RwLock::new(opts.ipinfo_url.trim().to_string()),
            url_test_timeout,
            on_demand_timeouts,
            unified_delay,
            verify_ipv6: opts.verify_ipv6,
            histories: RwLock::new(HashMap::new()),
            ipv6_support: RwLock::new(ipv6_init),
            keep_top: KeepTopController::new(opts.keep_top.clone()),
            tx,
            selection_tx,
        })
    }

    pub fn keep_top(&self) -> &KeepTopController {
        &self.keep_top
    }

    pub fn update_keep_top(&self, keep_top: Option<KeepTopOptions>) {
        self.keep_top.update_options(keep_top);
    }

    pub fn update_ipinfo_url(&self, url: impl Into<String>) {
        *self.ipinfo_url.write() = url.into().trim().to_string();
    }

    pub fn subscribe(&self) -> broadcast::Receiver<MonitoringUpdate> {
        self.tx.subscribe()
    }

    /// Subscribes to immediate group-selection events (`mon.SignalChange` / `flushSelectionEvents` parity).
    pub fn subscribe_selection(&self) -> broadcast::Receiver<String> {
        self.selection_tx.subscribe()
    }

    /// Signals that a group's selected member changed so gRPC/UI streams flush immediately without debounce.
    pub fn signal_change(&self, group_tag: &str) {
        let _ = self.selection_tx.send(group_tag.to_string());
    }

    /// Reports whether a newly selected leaf outbound should be probed immediately (`h_selected.go:testSelected` parity).
    pub fn needs_selected_probe(&self, tag: &str) -> bool {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let Some(h) = self.histories.read().get(tag).cloned() else {
            return true;
        };
        if !h.is_alive() || h.is_from_cache {
            return true;
        }
        let has_live_ip = h
            .ip_info
            .as_ref()
            .is_some_and(|info| !info.ip.is_empty() && !info.from_cache);
        if !has_live_ip {
            return true;
        }
        now_ms.saturating_sub(h.timestamp_unix_ms) > SELECT_PROBE_FRESHNESS.as_millis() as u64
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

    /// Marks an existing outbound/endpoint history as `is_from_cache = true` when replaced by
    /// `hot_reload` (`common/monitoring/h_registry.go:42-45` 1:1 parity), so UI shows it as waiting
    /// until the newly created instance finishes its own probe.
    pub fn mark_replaced_from_cache(&self, tag: &str) {
        let updated = {
            let mut guard = self.histories.write();
            if let Some(h) = guard.get_mut(tag) {
                h.is_from_cache = h.delay_ms != 0;
                if let Some(ref mut info) = h.ip_info {
                    info.from_cache = true;
                }
                Some(h.clone())
            } else {
                None
            }
        };
        if let Some(history) = updated {
            let _ = self.tx.send(MonitoringUpdate {
                tag: tag.to_string(),
                history,
            });
        }
    }

    /// Removes cached monitoring history for an outbound/endpoint deleted by `hot_reload`.
    pub fn remove_history(&self, tag: &str) {
        self.histories.write().remove(tag);
        self.ipv6_support.write().remove(tag);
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

    /// Runs an HTTP(S) latency probe (`URLTest`) over `outbound`, emits the interim ping immediately,
    /// and resolves live exit-IP + GeoIP metadata over the same proxy outbound when not yet known
    /// in this run (`outbound_monitoring.go` 1:1 parity).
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

        let is_chained = !outbound.dependencies().is_empty()
            || matches!(outbound.outbound_type(), "warp" | "psiphon" | "masque");
        let had_fresh_ok = self
            .histories
            .read()
            .get(outbound.tag())
            .is_some_and(|h| h.is_alive() && !h.is_from_cache);
        let attempt_timeout = if outbound.outbound_type() == "psiphon"
            && outbound.status() != crate::adapter::ProxyStatus::Ready
        {
            // Go `defaultEstablishTunnelTimeout`: first Psiphon connect downloads RSL + opens OSSH/Meek
            self.url_test_timeout
                .saturating_mul(4)
                .max(Duration::from_secs(45))
        } else if is_chained {
            // Go `chainedTimeoutFactor = 2` (`common/monitoring/h_chain.go:16`)
            self.url_test_timeout
                .saturating_mul(2)
                .max(Duration::from_secs(20))
        } else {
            self.url_test_timeout
        };

        let mut res: Result<io::Result<u16>, tokio::time::error::Elapsed> =
            Ok(Err(io::Error::other("no URL test targets")));
        for target_url in &candidate_urls {
            res = tokio::time::timeout(
                attempt_timeout,
                perform_http_url_test(cancel, outbound.as_ref(), target_url, self.unified_delay),
            )
            .await;
            if !matches!(res, Ok(Ok(_)))
                && !cancel.is_cancelled()
                && is_chained
                && !had_fresh_ok
            {
                // Go `singleURLTest` (`h_chain.go:118-150`) 1x retry after `chainColdRetryWait = 500ms`
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_millis(500)) => {}
                }
                res = tokio::time::timeout(
                    attempt_timeout,
                    perform_http_url_test(cancel, outbound.as_ref(), target_url, self.unified_delay),
                )
                .await;
            }
            if matches!(res, Ok(Ok(_))) || cancel.is_cancelled() {
                break;
            }
        }

        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        match res {
            Ok(Ok(raw_delay_ms)) => {
                let delay_ms = raw_delay_ms.clamp(1, TIMEOUT_DELAY - 1);
                let prev_live_ip = self
                    .histories
                    .read()
                    .get(outbound.tag())
                    .and_then(|h| h.ip_info.clone())
                    .filter(|info| !info.ip.is_empty() && !info.from_cache);

                let (interim_exit_ip, interim_cc, need_ip_lookup) = match &prev_live_ip {
                    Some(info) => (info.ip.parse().ok(), info.country_code.clone(), false),
                    None => (
                        None,
                        extract_country_from_tag(outbound.tag()).unwrap_or_default(),
                        !matches!(outbound.outbound_type(), "direct" | "block" | "dns"),
                    ),
                };

                // 1. Emit interim latency immediately so UI ping rows update without waiting on GeoIP
                self.record_history(
                    outbound.tag(),
                    URLTestHistory {
                        timestamp_unix_ms: now_ms,
                        delay_ms,
                        ipv6: self.outbound_ipv6_supported(outbound.tag()),
                        exit_ip: interim_exit_ip,
                        country_code: interim_cc,
                        ip_info: prev_live_ip,
                        is_from_cache: false,
                        error: None,
                    },
                );

                // 2. Fetch live exit IP & country strictly over `outbound` (`hiddify/ipinfo` parity)
                if need_ip_lookup && !cancel.is_cancelled() {
                    let custom_url = self.ipinfo_url.read().clone();
                    if let Ok(info) =
                        fetch_outbound_ip_info(cancel, outbound.as_ref(), &custom_url).await
                    {
                        if !cancel.is_cancelled() {
                            let latest_delay = self
                                .histories
                                .read()
                                .get(outbound.tag())
                                .filter(|h| h.is_alive())
                                .map(|h| h.delay_ms)
                                .unwrap_or(delay_ms);
                            let exit_ip = info.ip.parse().ok();
                            let cc = if !info.country_code.is_empty() {
                                info.country_code.clone()
                            } else {
                                extract_country_from_tag(outbound.tag()).unwrap_or_default()
                            };
                            let done_ms = SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .map(|d| d.as_millis() as u64)
                                .unwrap_or(now_ms);
                            self.record_history(
                                outbound.tag(),
                                URLTestHistory {
                                    timestamp_unix_ms: done_ms,
                                    delay_ms: latest_delay,
                                    ipv6: self.outbound_ipv6_supported(outbound.tag()),
                                    exit_ip,
                                    country_code: cc,
                                    ip_info: Some(info),
                                    is_from_cache: false,
                                    error: None,
                                },
                            );
                        }
                    }
                }
                Ok(delay_ms)
            }
            Ok(Err(e)) => {
                self.record_history(
                    outbound.tag(),
                    URLTestHistory {
                        timestamp_unix_ms: now_ms,
                        delay_ms: TIMEOUT_DELAY,
                        ipv6: self.outbound_ipv6_supported(outbound.tag()),
                        exit_ip: None,
                        country_code: String::new(),
                        ip_info: None,
                        is_from_cache: false,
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
                        delay_ms: TIMEOUT_DELAY,
                        ipv6: self.outbound_ipv6_supported(outbound.tag()),
                        exit_ip: None,
                        country_code: String::new(),
                        ip_info: None,
                        is_from_cache: false,
                        error: Some(err.to_string()),
                    },
                );
                Err(err)
            }
        }
    }
}

#[derive(Clone, Copy)]
enum IpInfoProviderKind {
    IpApiCompatible,
    IpInfoIo,
    IpSb,
    IpWhoIs,
    IpApiCom,
    CountryIs,
    MyIpIo,
    CloudflareTrace,
}

const PRIMARY_IPINFO_PROVIDERS: &[(&str, &str, IpInfoProviderKind)] = &[
    (
        "https://ipapi.co/json/",
        "curl/8.7.1",
        IpInfoProviderKind::IpApiCompatible,
    ),
    (
        "https://ipinfo.io/json",
        DEFAULT_IPINFO_USER_AGENT,
        IpInfoProviderKind::IpInfoIo,
    ),
    (
        "https://api.ip.sb/geoip/",
        DEFAULT_IPINFO_USER_AGENT,
        IpInfoProviderKind::IpSb,
    ),
    (
        "http://ipwho.is/",
        DEFAULT_IPINFO_USER_AGENT,
        IpInfoProviderKind::IpWhoIs,
    ),
    (
        "http://ip-api.com/json/",
        DEFAULT_IPINFO_USER_AGENT,
        IpInfoProviderKind::IpApiCom,
    ),
    (
        "https://api.country.is/",
        DEFAULT_IPINFO_USER_AGENT,
        IpInfoProviderKind::CountryIs,
    ),
    (
        "https://api.my-ip.io/v2/ip.json",
        DEFAULT_IPINFO_USER_AGENT,
        IpInfoProviderKind::MyIpIo,
    ),
];

const FALLBACK_IPINFO_PROVIDERS: &[(&str, &str, IpInfoProviderKind)] = &[
    (
        "https://cloudflare.com/cdn-cgi/trace",
        DEFAULT_IPINFO_USER_AGENT,
        IpInfoProviderKind::CloudflareTrace,
    ),
    (
        "https://api.country.is/",
        DEFAULT_IPINFO_USER_AGENT,
        IpInfoProviderKind::CountryIs,
    ),
];

/// Fetches exit IP and GeoIP metadata strictly by dialing through `outbound` (never bypassing to host network).
pub async fn fetch_outbound_ip_info(
    cancel: &CancelToken,
    outbound: &dyn Outbound,
    custom_url: &str,
) -> io::Result<ProxyIpInfo> {
    let mut last_err: Option<io::Error> = None;

    let trimmed_custom = custom_url.trim();
    if !trimmed_custom.is_empty() {
        match tokio::time::timeout(
            IPINFO_PROVIDER_TIMEOUT,
            query_single_ipinfo_provider(
                cancel,
                outbound,
                trimmed_custom,
                "curl/8.7.1",
                IpInfoProviderKind::IpApiCompatible,
            ),
        )
        .await
        {
            Ok(Ok(info)) => return Ok(info),
            Ok(Err(e)) => last_err = Some(e),
            Err(_) => {
                last_err = Some(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "custom ipinfo_url timed out",
                ));
            }
        }
    }

    let start_idx = rand::thread_rng().gen_range(0..PRIMARY_IPINFO_PROVIDERS.len());
    // Try up to 3 randomized JSON providers first (gives org/ASN + city/country), then fall back to Cloudflare trace
    let primary_attempts = PRIMARY_IPINFO_PROVIDERS.len().min(3);
    for offset in 0..primary_attempts {
        if cancel.is_cancelled() {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
        }
        let (url, ua, kind) =
            PRIMARY_IPINFO_PROVIDERS[(start_idx + offset) % PRIMARY_IPINFO_PROVIDERS.len()];
        match tokio::time::timeout(
            IPINFO_PROVIDER_TIMEOUT,
            query_single_ipinfo_provider(cancel, outbound, url, ua, kind),
        )
        .await
        {
            Ok(Ok(info)) => return Ok(info),
            Ok(Err(e)) => last_err = Some(e),
            Err(_) => {
                last_err = Some(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("ipinfo timeout: {url}"),
                ));
            }
        }
    }

    for &(url, ua, kind) in FALLBACK_IPINFO_PROVIDERS {
        if cancel.is_cancelled() {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
        }
        match tokio::time::timeout(
            IPINFO_PROVIDER_TIMEOUT,
            query_single_ipinfo_provider(cancel, outbound, url, ua, kind),
        )
        .await
        {
            Ok(Ok(info)) => return Ok(info),
            Ok(Err(e)) => last_err = Some(e),
            Err(_) => {
                last_err = Some(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("ipinfo fallback timeout: {url}"),
                ));
            }
        }
    }

    Err(last_err.unwrap_or_else(|| io::Error::other("all ipinfo providers failed")))
}

async fn query_single_ipinfo_provider(
    cancel: &CancelToken,
    outbound: &dyn Outbound,
    url_str: &str,
    user_agent: &str,
    kind: IpInfoProviderKind,
) -> io::Result<ProxyIpInfo> {
    let body = fetch_http_body_via_outbound(cancel, outbound, url_str, user_agent).await?;
    parse_provider_body(&body, kind)
}

async fn fetch_http_body_via_outbound(
    cancel: &CancelToken,
    outbound: &dyn Outbound,
    url_str: &str,
    user_agent: &str,
) -> io::Result<Vec<u8>> {
    let parsed = Url::parse(url_str)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid URL: {e}")))?;
    let is_https = parsed.scheme().eq_ignore_ascii_case("https");
    let host = parsed
        .host_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing URL host"))?;
    let port = parsed.port().unwrap_or(if is_https { 443 } else { 80 });
    let dest = Socksaddr::parse(&format!("{host}:{port}"));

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

    let req = Request::builder()
        .method("GET")
        .uri(&path_and_query)
        .header("Host", host)
        .header("User-Agent", user_agent)
        .header("Accept", "application/json, text/plain, */*")
        .header("Connection", "close")
        .body(Empty::<Bytes>::new())
        .map_err(|e| io::Error::other(e.to_string()))?;

    let resp = sender
        .send_request(req)
        .await
        .map_err(|e| io::Error::other(e.to_string()))?;
    if resp.status() != http::StatusCode::OK {
        return Err(io::Error::other(format!(
            "non-200 response from [{url_str}]: {}",
            resp.status()
        )));
    }
    let collected = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| io::Error::other(e.to_string()))?;
    let bytes = collected.to_bytes();
    if bytes.len() > IPINFO_MAX_BODY_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ipinfo response exceeded size limit",
        ));
    }
    Ok(bytes.to_vec())
}

fn parse_asn_value(val: Option<&serde_json::Value>) -> i32 {
    let Some(v) = val else {
        return 0;
    };
    if let Some(n) = v.as_i64() {
        return n as i32;
    }
    if let Some(n) = v.as_f64() {
        return n as i32;
    }
    if let Some(s) = v.as_str() {
        let mut token = s.split_whitespace().next().unwrap_or("").trim();
        if token.len() > 2 && token[..2].eq_ignore_ascii_case("AS") {
            token = &token[2..];
        }
        return token.parse::<i32>().unwrap_or(0);
    }
    0
}

fn json_str_field(obj: &serde_json::Map<String, serde_json::Value>, keys: &[&str]) -> String {
    for &k in keys {
        if let Some(s) = obj.get(k).and_then(|v| v.as_str()) {
            let trimmed = s.trim();
            if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("null") {
                return trimmed.to_string();
            }
        }
    }
    String::new()
}

fn json_f64_field(obj: &serde_json::Map<String, serde_json::Value>, keys: &[&str]) -> f64 {
    for &k in keys {
        if let Some(n) = obj.get(k).and_then(|v| v.as_f64()) {
            return n;
        }
    }
    0.0
}

fn parse_provider_body(body: &[u8], kind: IpInfoProviderKind) -> io::Result<ProxyIpInfo> {
    if matches!(kind, IpInfoProviderKind::CloudflareTrace) {
        let text = std::str::from_utf8(body)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        let mut info = ProxyIpInfo::default();
        for line in text.lines() {
            let Some((k, v)) = line.trim().split_once('=') else {
                continue;
            };
            match k {
                "ip" => info.ip = v.trim().to_string(),
                "loc" => info.country_code = v.trim().to_ascii_uppercase(),
                _ => {}
            }
        }
        if info.ip.parse::<IpAddr>().is_err() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "cloudflare trace: missing valid ip",
            ));
        }
        return Ok(info);
    }

    let root: serde_json::Value = serde_json::from_slice(body)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("invalid JSON: {e}")))?;
    let obj = root
        .as_object()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "JSON root is not an object"))?;

    let mut info = ProxyIpInfo::default();
    match kind {
        IpInfoProviderKind::IpApiCompatible => {
            info.ip = json_str_field(obj, &["ip"]);
            info.country_code = json_str_field(obj, &["country_code"]).to_ascii_uppercase();
            if info.country_code.is_empty() {
                let c = json_str_field(obj, &["country"]).to_ascii_uppercase();
                if c.len() == 2 {
                    info.country_code = c;
                }
            }
            info.region = json_str_field(obj, &["region", "region_name"]);
            info.city = json_str_field(obj, &["city"]);
            info.org = json_str_field(obj, &["org"]);
            info.postal_code = json_str_field(obj, &["postal", "postal_code", "zip"]);
            info.latitude = json_f64_field(obj, &["latitude", "lat"]);
            info.longitude = json_f64_field(obj, &["longitude", "lon", "lng"]);
            info.asn = parse_asn_value(obj.get("asn"));
        }
        IpInfoProviderKind::IpInfoIo => {
            info.ip = json_str_field(obj, &["ip"]);
            info.country_code = json_str_field(obj, &["country"]).to_ascii_uppercase();
            info.region = json_str_field(obj, &["region"]);
            info.city = json_str_field(obj, &["city"]);
            info.postal_code = json_str_field(obj, &["postal"]);
            let raw_org = json_str_field(obj, &["org"]);
            if !raw_org.is_empty() {
                info.asn = parse_asn_value(obj.get("org"));
                if let Some((first, rest)) = raw_org.split_once(' ') {
                    if first.len() > 2 && first[..2].eq_ignore_ascii_case("AS") {
                        info.org = rest.trim().to_string();
                    } else {
                        info.org = raw_org;
                    }
                } else {
                    info.org = raw_org;
                }
            }
            let loc = json_str_field(obj, &["loc"]);
            if let Some((lat_s, lon_s)) = loc.split_once(',') {
                info.latitude = lat_s.trim().parse().unwrap_or(0.0);
                info.longitude = lon_s.trim().parse().unwrap_or(0.0);
            }
        }
        IpInfoProviderKind::IpSb => {
            info.ip = json_str_field(obj, &["ip"]);
            info.country_code = json_str_field(obj, &["country_code"]).to_ascii_uppercase();
            info.region = json_str_field(obj, &["region"]);
            info.city = json_str_field(obj, &["city"]);
            info.org = json_str_field(obj, &["organization", "isp", "org"]);
            info.postal_code = json_str_field(obj, &["postal_code"]);
            info.latitude = json_f64_field(obj, &["latitude"]);
            info.longitude = json_f64_field(obj, &["longitude"]);
            info.asn = parse_asn_value(obj.get("asn"));
        }
        IpInfoProviderKind::IpWhoIs => {
            if obj.get("success").and_then(|v| v.as_bool()) == Some(false) {
                return Err(io::Error::other("ipwho.is returned success=false"));
            }
            info.ip = json_str_field(obj, &["ip"]);
            info.country_code = json_str_field(obj, &["country_code"]).to_ascii_uppercase();
            info.region = json_str_field(obj, &["region"]);
            info.city = json_str_field(obj, &["city"]);
            info.postal_code = json_str_field(obj, &["postal"]);
            info.latitude = json_f64_field(obj, &["latitude"]);
            info.longitude = json_f64_field(obj, &["longitude"]);
            if let Some(conn) = obj.get("connection").and_then(|v| v.as_object()) {
                info.asn = parse_asn_value(conn.get("asn"));
                info.org = json_str_field(conn, &["org", "isp"]);
            }
        }
        IpInfoProviderKind::IpApiCom => {
            if json_str_field(obj, &["status"]) != "success" {
                return Err(io::Error::other("ip-api.com returned non-success status"));
            }
            info.ip = json_str_field(obj, &["query", "ip"]);
            info.country_code = json_str_field(obj, &["countryCode"]).to_ascii_uppercase();
            info.region = json_str_field(obj, &["regionName", "region"]);
            info.city = json_str_field(obj, &["city"]);
            info.org = json_str_field(obj, &["org", "isp"]);
            info.postal_code = json_str_field(obj, &["zip"]);
            info.latitude = json_f64_field(obj, &["lat"]);
            info.longitude = json_f64_field(obj, &["lon"]);
            info.asn = parse_asn_value(obj.get("as"));
        }
        IpInfoProviderKind::CountryIs => {
            info.ip = json_str_field(obj, &["ip"]);
            info.country_code = json_str_field(obj, &["country"]).to_ascii_uppercase();
        }
        IpInfoProviderKind::MyIpIo => {
            if obj.get("success").and_then(|v| v.as_bool()) != Some(true) {
                return Err(io::Error::other("my-ip.io returned success!=true"));
            }
            info.ip = json_str_field(obj, &["ip"]);
            if let Some(country) = obj.get("country").and_then(|v| v.as_object()) {
                info.country_code = json_str_field(country, &["code"]).to_ascii_uppercase();
            }
            info.region = json_str_field(obj, &["region"]);
            info.city = json_str_field(obj, &["city"]);
            if let Some(loc) = obj.get("location").and_then(|v| v.as_object()) {
                info.latitude = json_f64_field(loc, &["lat"]);
                info.longitude = json_f64_field(loc, &["lon"]);
            }
            if let Some(asn_obj) = obj.get("asn").and_then(|v| v.as_object()) {
                info.asn = parse_asn_value(asn_obj.get("number"));
                info.org = json_str_field(asn_obj, &["name"]);
            }
        }
        IpInfoProviderKind::CloudflareTrace => unreachable!(),
    }

    if info.ip.parse::<IpAddr>().is_err() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ipinfo provider returned invalid or empty IP",
        ));
    }
    if info.country_code == "XX" || info.country_code == "T1" {
        info.country_code.clear();
    }
    Ok(info)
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

    Ok(elapsed.as_millis().clamp(1, (TIMEOUT_DELAY - 1) as u128) as u16)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ipinfo_providers_and_cloudflare_trace() {
        let trace = b"fl=29f50\nh=cloudflare.com\nip=203.0.113.42\nloc=JP\n";
        let cf = parse_provider_body(trace, IpInfoProviderKind::CloudflareTrace).unwrap();
        assert_eq!(cf.ip, "203.0.113.42");
        assert_eq!(cf.country_code, "JP");

        let ipinfo_json = br#"{
            "ip": "198.51.100.8",
            "city": "Osaka",
            "region": "Osaka",
            "country": "JP",
            "loc": "34.6937,135.5023",
            "org": "AS2497 Internet Initiative Japan Inc.",
            "postal": "530-0001"
        }"#;
        let parsed = parse_provider_body(ipinfo_json, IpInfoProviderKind::IpInfoIo).unwrap();
        assert_eq!(parsed.ip, "198.51.100.8");
        assert_eq!(parsed.country_code, "JP");
        assert_eq!(parsed.asn, 2497);
        assert_eq!(parsed.org, "Internet Initiative Japan Inc.");
        assert_eq!(parsed.city, "Osaka");

        let ipapi_json = br#"{
            "ip": "203.0.113.99",
            "country_code": "sg",
            "org": "Cloudflare, Inc.",
            "asn": "AS13335"
        }"#;
        let parsed2 =
            parse_provider_body(ipapi_json, IpInfoProviderKind::IpApiCompatible).unwrap();
        assert_eq!(parsed2.ip, "203.0.113.99");
        assert_eq!(parsed2.country_code, "SG");
        assert_eq!(parsed2.asn, 13335);
        assert_eq!(parsed2.org, "Cloudflare, Inc.");
    }

    #[test]
    fn test_timeout_delay_is_not_alive() {
        let failed = URLTestHistory {
            timestamp_unix_ms: 1000,
            delay_ms: TIMEOUT_DELAY,
            error: Some("URL test timeout".into()),
            ..Default::default()
        };
        assert!(!failed.is_alive());
        let untested = URLTestHistory::default();
        assert!(!untested.is_alive());
        let ok = URLTestHistory {
            timestamp_unix_ms: 1000,
            delay_ms: 65,
            ..Default::default()
        };
        assert!(ok.is_alive());
    }
}
