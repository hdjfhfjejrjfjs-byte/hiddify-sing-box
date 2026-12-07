use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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
const DEFAULT_MONITORING_INTERVAL: Duration = Duration::from_secs(10 * 60);
const DEFAULT_MONITORING_IDLE_TIMEOUT: Duration = Duration::from_secs(30 * 60);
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

/// Number of timed HEAD round-trips after the initial warmup request (`urltest.JitterSamples` parity).
pub const JITTER_SAMPLES: usize = 5;

/// Single URL-test observation (`adapter.URLTestHistory` + Hiddify `IPv6`, `IpInfo`, `IsFromCache`, `Tentative`, `Jitter`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct URLTestHistory {
    pub timestamp_unix_ms: u64,
    pub delay_ms: u16,
    pub jitter_ms: u16,
    pub tentative: bool,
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

/// Gives `history` the country of the first flag emoji in `tag` as cached `ProxyIpInfo` when
/// `history.ip_info` is absent (`common/monitoring/h_name_region.go` `ed1cfac82` parity).
pub fn fill_region_from_name(tag: &str, history: &mut URLTestHistory) {
    if history.ip_info.is_some() {
        return;
    }
    if let Some(region) = extract_country_from_tag(tag) {
        if history.country_code.is_empty() {
            history.country_code = region.clone();
        }
        history.ip_info = Some(ProxyIpInfo {
            country_code: region,
            from_cache: true,
            ..Default::default()
        });
    }
}

/// Normalizes `on_demand_timeouts` (`h_staged.go:onDemandTimeouts` parity): strictly rising and
/// non-zero, defaulting to `[2s, 4s, 10s]` (`testing` at 2s, `unavailable for now` at 4s, failed at 10s).
pub fn normalize_on_demand_timeouts(raw: &[Duration]) -> Vec<Duration> {
    let mut marks = Vec::with_capacity(raw.len());
    for &d in raw {
        if d.is_zero() {
            continue;
        }
        if marks.last().is_some_and(|&prev| d <= prev) {
            continue;
        }
        marks.push(d);
    }
    if marks.is_empty() {
        vec![
            Duration::from_secs(2),
            Duration::from_secs(4),
            Duration::from_secs(10),
        ]
    } else {
        marks
    }
}

/// Mean absolute difference between consecutive round trips in milliseconds (`urltest.Jitter` parity).
pub fn compute_jitter_ms(round_trips: &[Duration]) -> u16 {
    if round_trips.len() < 2 {
        return 0;
    }
    let mut total_nanos: u128 = 0;
    for pair in round_trips.windows(2) {
        total_nanos += pair[1].abs_diff(pair[0]).as_nanos();
    }
    let mean_ms = total_nanos / ((round_trips.len() - 1) as u128) / 1_000_000;
    mean_ms.min((TIMEOUT_DELAY - 1) as u128) as u16
}

/// Central URL-test, exit-IP GeoIP lookup, IPv6 capability, and lazy `KeepTop` coordinator (`common/monitoring`).
pub struct MonitoringHub {
    urls: RwLock<Vec<String>>,
    ipinfo_url: RwLock<String>,
    url_test_timeout: Duration,
    on_demand_timeouts: Vec<Duration>,
    unified_delay: bool,
    verify_ipv6: bool,
    interval_ms: AtomicU64,
    idle_timeout_ms: AtomicU64,
    measure_jitter: AtomicBool,
    named_group_members: RwLock<HashSet<String>>,
    histories: RwLock<HashMap<String, URLTestHistory>>,
    confirmed_histories: RwLock<HashMap<String, URLTestHistory>>,
    ipv6_support: RwLock<HashMap<String, bool>>,
    keep_top: KeepTopController,
    tx: broadcast::Sender<MonitoringUpdate>,
    selection_tx: broadcast::Sender<String>,
}

fn schedule_durations(opts: &MonitoringOptions) -> (Duration, Duration) {
    let interval = opts
        .interval
        .as_duration()
        .filter(|d| !d.is_zero())
        .unwrap_or(DEFAULT_MONITORING_INTERVAL);
    let idle = opts
        .idle_timeout
        .as_duration()
        .filter(|d| !d.is_zero())
        .unwrap_or(DEFAULT_MONITORING_IDLE_TIMEOUT);
    (interval, idle)
}

impl MonitoringHub {
    pub fn new(options: Option<&MonitoringOptions>, unified_delay: bool) -> Arc<Self> {
        let default_opts = MonitoringOptions::default();
        let opts = options.unwrap_or(&default_opts);
        let (interval, idle_timeout) = schedule_durations(opts);

        let urls = if opts.urls.is_empty() {
            vec![DEFAULT_URLTEST_URL.to_string()]
        } else {
            opts.urls.clone()
        };
        let url_test_timeout = opts
            .url_test_timeout
            .as_duration()
            .unwrap_or(Duration::from_secs(10));

        let raw_marks: Vec<Duration> = opts
            .on_demand_timeouts
            .iter()
            .filter_map(|d| d.as_duration())
            .collect();
        let on_demand_timeouts = normalize_on_demand_timeouts(&raw_marks);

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
            interval_ms: AtomicU64::new(interval.as_millis() as u64),
            idle_timeout_ms: AtomicU64::new(idle_timeout.as_millis() as u64),
            measure_jitter: AtomicBool::new(opts.measure_jitter),
            named_group_members: RwLock::new(HashSet::new()),
            histories: RwLock::new(HashMap::new()),
            confirmed_histories: RwLock::new(HashMap::new()),
            ipv6_support: RwLock::new(ipv6_init),
            keep_top: KeepTopController::new(opts.keep_top.clone()),
            tx,
            selection_tx,
        })
    }

    pub fn interval(&self) -> Duration {
        Duration::from_millis(self.interval_ms.load(Ordering::Acquire))
    }

    pub fn idle_timeout(&self) -> Duration {
        Duration::from_millis(self.idle_timeout_ms.load(Ordering::Acquire))
    }

    /// Hot-reloads `interval`, `idle_timeout`, and `measure_jitter` without restarting the core
    /// (`common/monitoring/h_schedule.go:SetSchedule` `1b5a7b6d6` parity).
    /// Returns `(interval_changed, jitter_turned_on)`.
    pub fn set_schedule(&self, options: &MonitoringOptions) -> (bool, bool) {
        let (interval, idle) = schedule_durations(options);
        let new_interval_ms = interval.as_millis() as u64;
        let old_interval_ms = self.interval_ms.swap(new_interval_ms, Ordering::AcqRel);
        self.idle_timeout_ms
            .store(idle.as_millis() as u64, Ordering::Release);
        let was_jitter = self
            .measure_jitter
            .swap(options.measure_jitter, Ordering::AcqRel);
        let interval_changed = old_interval_ms != new_interval_ms;
        let jitter_on = !was_jitter && options.measure_jitter;
        if jitter_on {
            let mut guard = self.histories.write();
            for h in guard.values_mut() {
                h.is_from_cache = true;
            }
        }
        (interval_changed, jitter_on)
    }

    /// Records the set of outbound tags listed in any named routing group (`0950b6d05` parity).
    pub fn set_named_group_members(&self, members: HashSet<String>) {
        *self.named_group_members.write() = members;
    }

    /// Reports whether `outbound` is tested by opening a connection instead of an HTTP URL test:
    /// fixed-target tunnel (`DNSTT`, `MasterDNS` tcp mode) that is NOT listed in any named group
    /// (`common/monitoring/h_fixed_target.go:testsByConnection` `0950b6d05` parity).
    pub fn tests_by_connection(&self, outbound: &dyn Outbound) -> bool {
        outbound.fixed_target() && !self.named_group_members.read().contains(outbound.tag())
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

    /// Returns the confirmed view of `outbound_tag` for `group_tag` (`h_settle.go:confirmed` `32eba1293` parity):
    /// - For the catch-all / UI (`group_tag.is_empty()`), or when the member has not yet worked in
    ///   this run, a tentative stage notice is returned with `tentative = true`.
    /// - For a routing group (`!group_tag.is_empty()`) when the member HAS worked in this run,
    ///   a tentative stage notice is swapped for the member's last confirmed result so no group
    ///   moves away or cuts open connections while a re-test is still in flight.
    pub fn confirmed_history(&self, group_tag: &str, outbound_tag: &str) -> Option<URLTestHistory> {
        let his = self.histories.read().get(outbound_tag).cloned()?;
        if !his.tentative {
            return Some(his);
        }
        if !group_tag.is_empty() {
            if let Some(confirmed) = self.confirmed_histories.read().get(outbound_tag).cloned() {
                if confirmed.is_alive() && !confirmed.is_from_cache {
                    return Some(confirmed);
                }
            }
        }
        let mut marked = his;
        marked.tentative = true;
        Some(marked)
    }

    /// Seeds cached country region from a flag emoji in `tag` before the first IP lookup of a run
    /// (`common/monitoring/h_name_region.go` `ed1cfac82` parity).
    pub fn register_outbound_tag(&self, tag: &str) {
        if tag.is_empty() {
            return;
        }
        let mut guard = self.histories.write();
        if let Some(existing) = guard.get_mut(tag) {
            fill_region_from_name(tag, existing);
            return;
        }
        let mut initial = URLTestHistory {
            ipv6: self.ipv6_support.read().get(tag).copied(),
            is_from_cache: true,
            ..Default::default()
        };
        fill_region_from_name(tag, &mut initial);
        if initial.ip_info.is_some() {
            guard.insert(tag.to_string(), initial);
        }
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
        fill_region_from_name(tag, &mut history);
        if !history.tentative && !history.is_from_cache && history.is_alive() {
            self.confirmed_histories
                .write()
                .insert(tag.to_string(), history.clone());
        } else if !history.tentative && !history.is_alive() && history.delay_ms == TIMEOUT_DELAY {
            self.confirmed_histories.write().remove(tag);
        }
        self.histories
            .write()
            .insert(tag.to_string(), history.clone());
        let _ = self.tx.send(MonitoringUpdate {
            tag: tag.to_string(),
            history,
        });
    }

    /// Records a tentative staged-test notice (`491e27a95` `applyInterim` parity):
    /// `"testing"` (`delay_ms == 0, tentative == true`) is skipped if the outbound is already shown
    /// as untested (`is_from_cache || delay_ms == 0`) so its cached delay keeps ordering the list.
    fn record_tentative_notice(&self, tag: &str, delay_ms: u16, now_ms: u64) {
        let emit = {
            let mut guard = self.histories.write();
            if delay_ms == 0 {
                if let Some(cur) = guard.get(tag) {
                    if cur.is_from_cache || cur.delay_ms == 0 {
                        return;
                    }
                } else {
                    return;
                }
            }
            let prev = guard.get(tag).cloned().unwrap_or_default();
            let mut next = URLTestHistory {
                timestamp_unix_ms: now_ms,
                delay_ms,
                jitter_ms: prev.jitter_ms,
                tentative: true,
                ipv6: prev.ipv6.or_else(|| self.ipv6_support.read().get(tag).copied()),
                exit_ip: prev.exit_ip,
                country_code: prev.country_code,
                ip_info: prev.ip_info,
                is_from_cache: false,
                error: None,
            };
            fill_region_from_name(tag, &mut next);
            guard.insert(tag.to_string(), next.clone());
            next
        };
        let _ = self.tx.send(MonitoringUpdate {
            tag: tag.to_string(),
            history: emit,
        });
    }

    /// Marks an existing outbound/endpoint history as `is_from_cache = true` when replaced by
    /// `hot_reload` (`common/monitoring/h_registry.go:42-45` 1:1 parity), so UI shows it as waiting
    /// until the newly created instance finishes its own probe.
    pub fn mark_replaced_from_cache(&self, tag: &str) {
        self.confirmed_histories.write().remove(tag);
        let updated = {
            let mut guard = self.histories.write();
            if let Some(h) = guard.get_mut(tag) {
                h.is_from_cache = h.delay_ms != 0;
                h.tentative = false;
                if let Some(ref mut info) = h.ip_info {
                    info.from_cache = true;
                }
                fill_region_from_name(tag, h);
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
        } else {
            self.register_outbound_tag(tag);
        }
    }

    /// Removes cached monitoring history for an outbound/endpoint deleted by `hot_reload`.
    pub fn remove_history(&self, tag: &str) {
        self.histories.write().remove(tag);
        self.confirmed_histories.write().remove(tag);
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

    pub fn measure_jitter_enabled(&self) -> bool {
        self.measure_jitter.load(Ordering::Acquire)
    }

    fn timeout_factor(&self, outbound: &dyn Outbound) -> u32 {
        if outbound.outbound_type() == "psiphon"
            && outbound.status() != crate::adapter::ProxyStatus::Ready
        {
            4
        } else if !outbound.dependencies().is_empty()
            || matches!(outbound.outbound_type(), "warp" | "psiphon" | "masque")
        {
            2
        } else {
            1
        }
    }

    async fn finalize_successful_probe(
        &self,
        cancel: &CancelToken,
        outbound: &Arc<dyn Outbound>,
        primary_url: &str,
        raw_delay_ms: u16,
        factor: u32,
    ) -> u16 {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let delay_ms = raw_delay_ms.clamp(1, TIMEOUT_DELAY - 1);
        let (prev_live_ip, known_jitter) = {
            let guard = self.histories.read();
            let prev = guard.get(outbound.tag());
            let ip = prev
                .and_then(|h| h.ip_info.clone())
                .filter(|info| !info.ip.is_empty() && !info.from_cache);
            let jit = prev.map(|h| h.jitter_ms).unwrap_or(0);
            (ip, jit)
        };

        let (interim_exit_ip, interim_cc, need_ip_lookup) = match &prev_live_ip {
            Some(info) => (info.ip.parse().ok(), info.country_code.clone(), false),
            None => (
                None,
                extract_country_from_tag(outbound.tag()).unwrap_or_default(),
                !matches!(outbound.outbound_type(), "direct" | "block" | "dns"),
            ),
        };

        // 1. Emit interim latency immediately (preserving known `jitter_ms`, `a558b3846` parity)
        self.record_history(
            outbound.tag(),
            URLTestHistory {
                timestamp_unix_ms: now_ms,
                delay_ms,
                jitter_ms: known_jitter,
                tentative: false,
                ipv6: self.outbound_ipv6_supported(outbound.tag()),
                exit_ip: interim_exit_ip,
                country_code: interim_cc.clone(),
                ip_info: prev_live_ip.clone(),
                is_from_cache: false,
                error: None,
            },
        );

        let mut final_ip_info = prev_live_ip;
        let mut final_exit_ip = interim_exit_ip;
        let mut final_cc = interim_cc;

        // 2. Fetch live exit IP & country strictly over `outbound`
        if need_ip_lookup && !cancel.is_cancelled() {
            let custom_url = self.ipinfo_url.read().clone();
            if let Ok(info) = fetch_outbound_ip_info(cancel, outbound.as_ref(), &custom_url).await {
                if !cancel.is_cancelled() {
                    final_exit_ip = info.ip.parse().ok();
                    if !info.country_code.is_empty() {
                        final_cc = info.country_code.clone();
                    }
                    final_ip_info = Some(info);
                }
            }
        }

        // 3. Optional jitter measurement (`measure_jitter`, `a558b3846` parity)
        let mut final_jitter = known_jitter;
        if self.measure_jitter.load(Ordering::Acquire)
            && !cancel.is_cancelled()
            && !matches!(outbound.outbound_type(), "block" | "dns")
        {
            let jitter_timeout = self.url_test_timeout.saturating_mul(factor);
            if let Ok(Ok(j)) = tokio::time::timeout(
                jitter_timeout,
                perform_http_url_test_jitter(cancel, outbound.as_ref(), primary_url),
            )
            .await
            {
                final_jitter = j;
            }
        }

        if (final_ip_info.is_some() && need_ip_lookup || final_jitter != known_jitter)
            && !cancel.is_cancelled()
        {
            let latest_delay = self
                .histories
                .read()
                .get(outbound.tag())
                .filter(|h| h.is_alive())
                .map(|h| h.delay_ms)
                .unwrap_or(delay_ms);
            let done_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(now_ms);
            self.record_history(
                outbound.tag(),
                URLTestHistory {
                    timestamp_unix_ms: done_ms,
                    delay_ms: latest_delay,
                    jitter_ms: final_jitter,
                    tentative: false,
                    ipv6: self.outbound_ipv6_supported(outbound.tag()),
                    exit_ip: final_exit_ip,
                    country_code: final_cc,
                    ip_info: final_ip_info,
                    is_from_cache: false,
                    error: None,
                },
            );
        }
        delay_ms
    }

    /// Runs a staged on-demand URL test (`h_staged.go:stagedURLTest` `32eba1293` + `491e27a95` parity):
    /// - Single ping attempt (no multi-ping retry storm on tap/selection).
    /// - Earlier marks (default `2s`) emit tentative `"testing"` (`delay_ms = 0`);
    /// - Last mark before deadline (default `4s`) emits tentative `"unavailable for now"` (`TIMEOUT_DELAY`);
    /// - Final mark (default `10s`) is the attempt deadline;
    /// - An outbound that already worked in this run skips the first mark so its known latency stays until `4s`.
    pub async fn url_test_on_demand(
        &self,
        cancel: &CancelToken,
        outbound: &Arc<dyn Outbound>,
        override_url: Option<&str>,
    ) -> io::Result<u16> {
        let primary_url = match override_url {
            Some(u) if !u.is_empty() => u.to_string(),
            _ => self
                .urls
                .read()
                .first()
                .cloned()
                .unwrap_or_else(|| DEFAULT_URLTEST_URL.to_string()),
        };

        let worked = self
            .confirmed_histories
            .read()
            .get(outbound.tag())
            .is_some_and(|h| h.is_alive() && !h.is_from_cache);
        let factor = self.timeout_factor(outbound.as_ref());
        if self.tests_by_connection(outbound.as_ref()) {
            let timeout = self.url_test_timeout.saturating_mul(factor);
            return self
                .connection_test_outbound(cancel, outbound, &primary_url, timeout)
                .await;
        }

        let base_slice = if worked && self.on_demand_timeouts.len() > 1 {
            &self.on_demand_timeouts[1..]
        } else {
            &self.on_demand_timeouts[..]
        };
        let marks: Vec<Duration> = base_slice
            .iter()
            .map(|d| d.saturating_mul(factor))
            .collect();
        let deadline = marks
            .last()
            .copied()
            .unwrap_or_else(|| Duration::from_secs(10).saturating_mul(factor));
        let notices = &marks[..marks.len().saturating_sub(1)];

        let start = Instant::now();
        let mut next_notice_idx = 0usize;
        let ob_clone = Arc::clone(outbound);
        let probe_cancel = cancel.child();
        let probe_url = primary_url.clone();
        let unified = self.unified_delay;
        let mut attempt_fut = Box::pin(async move {
            perform_http_url_test(&probe_cancel, ob_clone.as_ref(), &probe_url, unified).await
        });
        let deadline_sleep = tokio::time::sleep(deadline);
        tokio::pin!(deadline_sleep);

        let outcome: io::Result<u16> = loop {
            let notice_wait = if next_notice_idx < notices.len() {
                Some(notices[next_notice_idx].saturating_sub(start.elapsed()))
            } else {
                None
            };
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    break Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
                }
                res = &mut attempt_fut => {
                    break res;
                }
                _ = &mut deadline_sleep => {
                    break Err(io::Error::new(io::ErrorKind::TimedOut, "URL test timeout"));
                }
                _ = async {
                    match notice_wait {
                        Some(d) => tokio::time::sleep(d).await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    next_notice_idx += 1;
                    let now_ms = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_millis() as u64)
                        .unwrap_or(0);
                    if next_notice_idx < notices.len() {
                        // Earlier mark: "testing" (delay 0, tentative)
                        self.record_tentative_notice(outbound.tag(), 0, now_ms);
                    } else {
                        // Final notice before deadline: "unavailable for now" (TIMEOUT_DELAY, tentative)
                        self.record_tentative_notice(outbound.tag(), TIMEOUT_DELAY, now_ms);
                    }
                }
            }
        };

        match outcome {
            Ok(raw_delay_ms) => {
                let delay_ms = self
                    .finalize_successful_probe(cancel, outbound, &primary_url, raw_delay_ms, factor)
                    .await;
                Ok(delay_ms)
            }
            Err(e) => {
                let now_ms = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                self.record_history(
                    outbound.tag(),
                    URLTestHistory {
                        timestamp_unix_ms: now_ms,
                        delay_ms: TIMEOUT_DELAY,
                        jitter_ms: 0,
                        tentative: false,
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
        }
    }

    async fn connection_test_outbound(
        &self,
        cancel: &CancelToken,
        outbound: &Arc<dyn Outbound>,
        test_url: &str,
        timeout: Duration,
    ) -> io::Result<u16> {
        let dest = url_destination(test_url);
        let start = Instant::now();
        let res = tokio::time::timeout(timeout, outbound.dial_stream(cancel, &dest)).await;
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        match res {
            Ok(Ok(stream)) => {
                drop(stream);
                let delay = (start.elapsed().as_millis() as u64)
                    .clamp(1, (TIMEOUT_DELAY - 1) as u64) as u16;
                self.record_history(
                    outbound.tag(),
                    URLTestHistory {
                        timestamp_unix_ms: now_ms,
                        delay_ms: delay,
                        jitter_ms: 0,
                        tentative: false,
                        ipv6: self.outbound_ipv6_supported(outbound.tag()),
                        exit_ip: None,
                        country_code: String::new(),
                        ip_info: None,
                        is_from_cache: false,
                        error: None,
                    },
                );
                Ok(delay)
            }
            Ok(Err(e)) => {
                self.record_history(
                    outbound.tag(),
                    URLTestHistory {
                        timestamp_unix_ms: now_ms,
                        delay_ms: TIMEOUT_DELAY,
                        jitter_ms: 0,
                        tentative: false,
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
                let err = io::Error::new(io::ErrorKind::TimedOut, "connection test timeout");
                self.record_history(
                    outbound.tag(),
                    URLTestHistory {
                        timestamp_unix_ms: now_ms,
                        delay_ms: TIMEOUT_DELAY,
                        jitter_ms: 0,
                        tentative: false,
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

        let factor = self.timeout_factor(outbound.as_ref());
        if self.tests_by_connection(outbound.as_ref()) {
            let primary = candidate_urls
                .first()
                .map(String::as_str)
                .unwrap_or(DEFAULT_URLTEST_URL);
            let timeout = self.url_test_timeout.saturating_mul(factor);
            return self
                .connection_test_outbound(cancel, outbound, primary, timeout)
                .await;
        }
        let is_chained = factor > 1;
        let had_fresh_ok = self
            .histories
            .read()
            .get(outbound.tag())
            .is_some_and(|h| h.is_alive() && !h.is_from_cache);
        let attempt_timeout = if factor >= 4 {
            self.url_test_timeout
                .saturating_mul(4)
                .max(Duration::from_secs(45))
        } else if factor == 2 {
            self.url_test_timeout
                .saturating_mul(2)
                .max(Duration::from_secs(20))
        } else {
            self.url_test_timeout
        };

        let mut res: Result<io::Result<u16>, tokio::time::error::Elapsed> =
            Ok(Err(io::Error::other("no URL test targets")));
        let mut chosen_url = candidate_urls
            .first()
            .cloned()
            .unwrap_or_else(|| DEFAULT_URLTEST_URL.to_string());
        for target_url in &candidate_urls {
            chosen_url = target_url.clone();
            res = tokio::time::timeout(
                attempt_timeout,
                perform_http_url_test(cancel, outbound.as_ref(), target_url, self.unified_delay),
            )
            .await;
            if !matches!(res, Ok(Ok(_))) && !cancel.is_cancelled() && is_chained && !had_fresh_ok {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_millis(500)) => {}
                }
                res = tokio::time::timeout(
                    attempt_timeout,
                    perform_http_url_test(
                        cancel,
                        outbound.as_ref(),
                        target_url,
                        self.unified_delay,
                    ),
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
                let delay_ms = self
                    .finalize_successful_probe(cancel, outbound, &chosen_url, raw_delay_ms, factor)
                    .await;
                Ok(delay_ms)
            }
            Ok(Err(e)) => {
                self.record_history(
                    outbound.tag(),
                    URLTestHistory {
                        timestamp_unix_ms: now_ms,
                        delay_ms: TIMEOUT_DELAY,
                        jitter_ms: 0,
                        tentative: false,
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
                        jitter_ms: 0,
                        tentative: false,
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
    IpLeak,
    CloudflareTrace,
}

/// Parses `test_url` into its host:port destination (`common/monitoring/h_fixed_target.go:urlDestination` parity).
pub fn url_destination(test_url: &str) -> Socksaddr {
    let Ok(u) = Url::parse(test_url) else {
        return Socksaddr::empty();
    };
    let Some(host) = u.host_str() else {
        return Socksaddr::empty();
    };
    let port = u
        .port()
        .unwrap_or(if u.scheme().eq_ignore_ascii_case("https") {
            443
        } else {
            80
        });
    if let Ok(ip) = host.trim_matches(&['[', ']'][..]).parse::<IpAddr>() {
        Socksaddr::from_ip(ip, port)
    } else {
        Socksaddr {
            host: sing::SocksHost::Fqdn(host.to_string()),
            port,
        }
    }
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
    (
        "https://ipleak.net/json/",
        DEFAULT_IPINFO_USER_AGENT,
        IpInfoProviderKind::IpLeak,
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
        IpInfoProviderKind::IpLeak => {
            info.ip = json_str_field(obj, &["ip"]);
            info.country_code = json_str_field(obj, &["country_code"]).to_ascii_uppercase();
            info.region = json_str_field(obj, &["region_name"]);
            info.city = json_str_field(obj, &["city_name"]);
            info.asn = parse_asn_value(obj.get("as_number"));
            info.org = json_str_field(obj, &["isp_name"]);
            info.latitude = json_f64_field(obj, &["latitude"]);
            info.longitude = json_f64_field(obj, &["longitude"]);
            info.postal_code = json_str_field(obj, &["postal_code"]);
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

/// Opens a single HTTP/1.1 keep-alive connection through `outbound` and times [`JITTER_SAMPLES`]
/// consecutive `HEAD` round-trips after an initial untimed warmup `HEAD` (`urltest.URLTestJitter`
/// `a558b3846` parity). Requires at least 2 timed round-trips on the same connection.
pub async fn perform_http_url_test_jitter(
    cancel: &CancelToken,
    outbound: &dyn Outbound,
    url_str: &str,
) -> io::Result<u16> {
    let effective_url = if url_str.is_empty() {
        DEFAULT_URLTEST_URL
    } else {
        url_str
    };
    let parsed = Url::parse(effective_url)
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

    let mut round_trips = Vec::with_capacity(JITTER_SAMPLES);
    for i in 0..=JITTER_SAMPLES {
        if cancel.is_cancelled() {
            break;
        }
        if sender.ready().await.is_err() {
            break;
        }
        let req = Request::builder()
            .method("HEAD")
            .uri(&path_and_query)
            .header("Host", host)
            .header("Connection", "keep-alive")
            .body(Empty::<Bytes>::new())
            .map_err(|e| io::Error::other(e.to_string()))?;
        let t0 = Instant::now();
        let Ok(resp) = sender.send_request(req).await else {
            break;
        };
        let _ = resp.into_body().collect().await;
        if i > 0 {
            round_trips.push(t0.elapsed());
        }
    }

    if round_trips.len() < 2 {
        return Err(io::Error::other(format!(
            "too few round trips to measure jitter: {}",
            round_trips.len()
        )));
    }
    Ok(compute_jitter_ms(&round_trips))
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

    #[test]
    fn test_flag_region_jitter_and_staged_defaults() {
        // 1. Flag in proxy tag becomes cached IpInfo (`ed1cfac82`)
        let hub = MonitoringHub::new(None, false);
        assert_eq!(
            hub.on_demand_timeouts(),
            &[
                Duration::from_secs(2),
                Duration::from_secs(4),
                Duration::from_secs(10)
            ]
        );
        hub.register_outbound_tag("🇺🇸 128 - Hysteria2/QUIC - 13337");
        let seeded = hub
            .history("🇺🇸 128 - Hysteria2/QUIC - 13337")
            .expect("flag region must be seeded");
        assert_eq!(seeded.country_code, "US");
        assert!(seeded.is_from_cache);
        let ip_info = seeded.ip_info.expect("cached IpInfo expected");
        assert_eq!(ip_info.country_code, "US");
        assert!(ip_info.from_cache);

        // 2. Jitter computation (`a558b3846`)
        assert_eq!(compute_jitter_ms(&[Duration::from_millis(50)]), 0);
        let samples = [
            Duration::from_millis(20),
            Duration::from_millis(50), // |30|
            Duration::from_millis(30), // |20|
            Duration::from_millis(70), // |40|
            Duration::from_millis(40), // |30| -> mean = 120 / 4 = 30 ms
        ];
        assert_eq!(compute_jitter_ms(&samples), 30);

        // 3. Confirmed vs tentative catch-all (`32eba1293` + `491e27a95`)
        hub.record_history(
            "node-a",
            URLTestHistory {
                timestamp_unix_ms: 1000,
                delay_ms: 120,
                ..Default::default()
            },
        );
        hub.record_tentative_notice("node-a", TIMEOUT_DELAY, 2000);
        // Catch-all (`""`) sees tentative miss marked `tentative = true`
        let catch_all = hub.confirmed_history("", "node-a").unwrap();
        assert_eq!(catch_all.delay_ms, TIMEOUT_DELAY);
        assert!(catch_all.tentative);
        // Routing group (`"proxy"`) keeps the last confirmed 120ms result!
        let group_view = hub.confirmed_history("proxy", "node-a").unwrap();
        assert_eq!(group_view.delay_ms, 120);
        assert!(!group_view.tentative);
    }
}
