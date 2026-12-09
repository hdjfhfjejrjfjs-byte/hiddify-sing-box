//! First-class, highest-priority dynamic IP / CIDR / Domain / Domain-Suffix / ASN / Org blocklist engine.
//!
//! Designed for sub-millisecond live updates and zero-blocking hot-path checks:
//! - IP, CIDR, and expanded ASN / Company / cached-domain prefixes compile into a unified
//!   `IpRangeSet` for `O(log N)` (<50ns) checks, attributing hits directly to the owning entry;
//! - Protected proxy & DNS server IPs (`exempt_ips`) are exempted at highest priority so broad
//!   ASN / Company / CIDR blocks can never sever the user's own VPN tunnel or DNS resolver;
//! - Exact domains, warm `seed_domain_ips`, and runtime-learned blocked domains use `O(1)`
//!   hash lookups so hot-path checks never block on synchronous remote DNS round-trips;
//! - Per-entry `AtomicU64` hit counters and last-hit timestamps survive live updates by key.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use hiddify_srs::ruleset_eval::IpRangeSet;
use ipnet::IpNet;
use parking_lot::{Mutex, RwLock};
use serde::Serialize;
use sing_box_common::adapter::InboundContext;
use sing_box_dns::normalize_fqdn;
use sing_box_option::constant::{REJECT_METHOD_DEFAULT, REJECT_METHOD_DROP};
use sing_box_option::route::{BlocklistEntryOptions, BlocklistOptions};

use crate::ruleset::prefixes_to_ip_range_set;
use crate::{collect_dest_ips, domain_suffix_matches};

const MAX_CLEAN_CALIBRATED_DOMAINS: usize = 4096;

#[derive(Debug, Default)]
struct EntryStats {
    hits: AtomicU64,
    last_hit_ms: AtomicU64,
}

impl EntryStats {
    fn record_hit(&self) -> u64 {
        let now_ms = current_unix_ms();
        self.last_hit_ms.store(now_ms, Ordering::Relaxed);
        self.hits.fetch_add(1, Ordering::Relaxed) + 1
    }
}

#[derive(Debug, Clone)]
pub struct BlocklistMatch {
    pub entry_id: String,
    pub kind: String,
    pub matched_value: String,
    pub drop: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct BlocklistEntrySnapshot {
    pub id: String,
    pub kind: String,
    pub value: String,
    pub enabled: bool,
    pub note: String,
    #[serde(rename = "prefixCount")]
    pub prefix_count: usize,
    pub hits: u64,
    #[serde(rename = "lastHitMs")]
    pub last_hit_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct BlocklistSnapshot {
    #[serde(rename = "rejectMode")]
    pub reject_mode: String,
    #[serde(rename = "totalHits")]
    pub total_hits: u64,
    pub entries: Vec<BlocklistEntrySnapshot>,
}

/// Selective DNS cache invalidation diff returned by [`DynamicBlocklist::update`].
#[derive(Debug, Default)]
pub struct BlocklistDnsInvalidation {
    pub changed_exact_domains: HashSet<String>,
    pub changed_suffixes: Vec<String>,
}

impl BlocklistDnsInvalidation {
    pub fn is_empty(&self) -> bool {
        self.changed_exact_domains.is_empty() && self.changed_suffixes.is_empty()
    }

    pub fn matches_qname(&self, qname: &str) -> bool {
        if self.changed_exact_domains.contains(qname) {
            return true;
        }
        self.changed_suffixes
            .iter()
            .any(|suf| domain_suffix_matches(qname, suf))
    }
}

struct CompiledEntryMeta {
    id: String,
    kind: String,
    value: String,
    normalized_key: (String, String),
    enabled: bool,
    note: String,
    prefixes: Vec<String>,
    stats: Arc<EntryStats>,
}

struct CompiledBlocklist {
    reject_mode: String,
    reject_drop: bool,
    entries: Vec<CompiledEntryMeta>,
    exempt_raw: Vec<String>,
    exempt_nets: Vec<IpNet>,
    exempt_range_set: IpRangeSet,
    has_exempt_ips: bool,
    ip_range_set: IpRangeSet,
    has_ip_rules: bool,
    ip_rules: Vec<(IpNet, usize)>,
    ip_signature: Vec<IpNet>,
    exact_domains: HashMap<String, usize>,
    suffix_domains: Vec<(String, usize)>,
    exact_domain_set: HashSet<String>,
    suffix_domain_set: HashSet<String>,
    warm_domain_ips: HashMap<String, Vec<IpAddr>>,
}

impl CompiledBlocklist {
    fn build(
        opts: &BlocklistOptions,
        prev_stats: &HashMap<(String, String), Arc<EntryStats>>,
    ) -> Self {
        let reject_drop = opts.reject_mode.eq_ignore_ascii_case(REJECT_METHOD_DROP);
        let reject_mode = if reject_drop {
            REJECT_METHOD_DROP.to_string()
        } else {
            REJECT_METHOD_DEFAULT.to_string()
        };

        let mut exempt_nets = Vec::new();
        for raw_ex in &opts.exempt_ips {
            if let Some(net) = parse_ip_or_cidr(raw_ex) {
                let trunc = net.trunc();
                if !exempt_nets.contains(&trunc) {
                    exempt_nets.push(trunc);
                }
            }
        }
        let has_exempt_ips = !exempt_nets.is_empty();
        let exempt_range_set = prefixes_to_ip_range_set(&exempt_nets);

        let mut entries = Vec::with_capacity(opts.entries.len());
        let mut ip_nets = Vec::new();
        let mut ip_rules = Vec::new();
        let mut exact_domains = HashMap::new();
        let mut suffix_domains = Vec::new();
        let mut exact_domain_set = HashSet::new();
        let mut suffix_domain_set = HashSet::new();

        for raw in &opts.entries {
            let kind = normalize_kind(&raw.kind, &raw.value);
            let Some((display_val, key_val)) = normalize_value_and_key(&kind, &raw.value) else {
                continue;
            };
            let key = (kind.clone(), key_val);
            let stats = prev_stats
                .get(&key)
                .cloned()
                .unwrap_or_else(|| Arc::new(EntryStats::default()));

            let mut normalized_prefixes = Vec::new();
            let mut parsed_prefixes = Vec::new();
            for p in &raw.prefixes {
                if let Some(net) = parse_ip_or_cidr(p) {
                    let trunc = net.trunc();
                    normalized_prefixes.push(trunc.to_string());
                    parsed_prefixes.push(trunc);
                }
            }

            let idx = entries.len();
            entries.push(CompiledEntryMeta {
                id: if raw.id.is_empty() {
                    format!("{kind}:{display_val}")
                } else {
                    raw.id.clone()
                },
                kind: kind.clone(),
                value: display_val.clone(),
                normalized_key: key,
                enabled: raw.enabled,
                note: raw.note.clone(),
                prefixes: normalized_prefixes,
                stats,
            });

            if !raw.enabled {
                continue;
            }

            match kind.as_str() {
                "ip" | "cidr" => {
                    if let Some(net) = parse_ip_or_cidr(&display_val) {
                        let trunc = net.trunc();
                        ip_nets.push(trunc);
                        ip_rules.push((trunc, idx));
                    }
                }
                "domain" => {
                    exact_domains.entry(display_val.clone()).or_insert(idx);
                    exact_domain_set.insert(display_val);
                }
                "domain_suffix" => {
                    suffix_domains.push((display_val.clone(), idx));
                    suffix_domain_set.insert(display_val);
                }
                "asn" | "org" => {}
                _ => {}
            }

            for net in parsed_prefixes {
                ip_nets.push(net);
                ip_rules.push((net, idx));
            }
        }

        let mut warm_domain_ips: HashMap<String, Vec<IpAddr>> = HashMap::new();
        for (raw_dom, raw_ips) in &opts.seed_domain_ips {
            let dom = normalize_fqdn(raw_dom);
            if dom.is_empty() {
                continue;
            }
            let mut parsed = Vec::new();
            for s in raw_ips {
                if let Ok(ip) = s.trim().parse::<IpAddr>() {
                    let norm = unwrap_v4_mapped(ip);
                    if !parsed.contains(&norm) {
                        parsed.push(norm);
                    }
                }
            }
            if !parsed.is_empty() {
                warm_domain_ips.insert(dom, parsed);
            }
        }

        let has_ip_rules = !ip_nets.is_empty();
        let ip_range_set = prefixes_to_ip_range_set(&ip_nets);
        let mut ip_signature = ip_nets;
        ip_signature.sort_unstable();
        ip_signature.dedup();

        Self {
            reject_mode,
            reject_drop,
            entries,
            exempt_raw: opts.exempt_ips.clone(),
            exempt_nets,
            exempt_range_set,
            has_exempt_ips,
            ip_range_set,
            has_ip_rules,
            ip_rules,
            ip_signature,
            exact_domains,
            suffix_domains,
            exact_domain_set,
            suffix_domain_set,
            warm_domain_ips,
        }
    }

    #[inline]
    fn is_ip_exempt(&self, norm_ip: IpAddr) -> bool {
        if !self.has_exempt_ips {
            return false;
        }
        match norm_ip {
            IpAddr::V4(v4) => self.exempt_range_set.contains_v4(u32::from(v4)),
            IpAddr::V6(v6) => self.exempt_range_set.contains_v6(&v6.octets()),
        }
    }

    fn match_domain_idx(
        &self,
        raw_domain: &str,
        learned_blocked: &HashMap<String, usize>,
    ) -> Option<usize> {
        let dom = normalize_fqdn(raw_domain);
        if dom.is_empty() {
            return None;
        }
        if let Some(&idx) = self.exact_domains.get(&dom) {
            return Some(idx);
        }
        for (suf, idx) in &self.suffix_domains {
            if domain_suffix_matches(&dom, suf) {
                return Some(*idx);
            }
        }
        if let Some(&idx) = learned_blocked.get(&dom) {
            if self.entries.get(idx).is_some_and(|e| e.enabled) {
                return Some(idx);
            }
        }
        if self.has_ip_rules {
            if let Some(warm_ips) = self.warm_domain_ips.get(&dom) {
                if let Some(idx) = self.match_ips_idx(warm_ips) {
                    return Some(idx);
                }
            }
        }
        None
    }

    fn match_ips_idx(&self, ips: &[IpAddr]) -> Option<usize> {
        if !self.has_ip_rules || ips.is_empty() {
            return None;
        }
        for &ip in ips {
            let norm_ip = unwrap_v4_mapped(ip);
            if self.is_ip_exempt(norm_ip) {
                continue;
            }
            let in_range = match norm_ip {
                IpAddr::V4(v4) => self.ip_range_set.contains_v4(u32::from(v4)),
                IpAddr::V6(v6) => self.ip_range_set.contains_v6(&v6.octets()),
            };
            if !in_range {
                continue;
            }
            for &(net, idx) in &self.ip_rules {
                if net.contains(&norm_ip) {
                    return Some(idx);
                }
            }
        }
        None
    }
}

/// Thread-safe dynamic global blocklist shared across `BoxRouter`, `DnsRouter`, and `ClashApiServer`.
pub struct DynamicBlocklist {
    inner: RwLock<CompiledBlocklist>,
    /// Domains discovered asynchronously (or via cached DNS answers) to resolve to blocked IPs/ASNs.
    learned_blocked_domains: RwLock<HashMap<String, usize>>,
    /// Clean domains already verified against the current IP rule generation so cold-cache misses
    /// do not spawn redundant background calibration tasks.
    calibrated_clean_domains: RwLock<HashSet<String>>,
    /// Deduplicates concurrent background DNS calibration lookups for the same domain.
    inflight_calibrations: Mutex<HashSet<String>>,
    total_hits: AtomicU64,
}

impl Default for DynamicBlocklist {
    fn default() -> Self {
        Self {
            inner: RwLock::new(CompiledBlocklist::build(
                &BlocklistOptions::default(),
                &HashMap::new(),
            )),
            learned_blocked_domains: RwLock::new(HashMap::new()),
            calibrated_clean_domains: RwLock::new(HashSet::new()),
            inflight_calibrations: Mutex::new(HashSet::new()),
            total_hits: AtomicU64::new(0),
        }
    }
}

impl DynamicBlocklist {
    pub fn from_options(opts: Option<&BlocklistOptions>) -> Arc<Self> {
        let default_opts = BlocklistOptions::default();
        let compiled = CompiledBlocklist::build(opts.unwrap_or(&default_opts), &HashMap::new());
        Arc::new(Self {
            inner: RwLock::new(compiled),
            learned_blocked_domains: RwLock::new(HashMap::new()),
            calibrated_clean_domains: RwLock::new(HashSet::new()),
            inflight_calibrations: Mutex::new(HashSet::new()),
            total_hits: AtomicU64::new(0),
        })
    }

    /// Atomically replaces the compiled blocklist while preserving per-entry hit counters.
    /// Returns the exact set of changed domains/suffixes so `DnsRouter` invalidates only affected
    /// cache keys instead of wiping the entire DNS cache.
    pub fn update(&self, opts: &BlocklistOptions) -> BlocklistDnsInvalidation {
        let mut guard = self.inner.write();
        let prev_stats: HashMap<(String, String), Arc<EntryStats>> = guard
            .entries
            .iter()
            .map(|e| (e.normalized_key.clone(), Arc::clone(&e.stats)))
            .collect();
        let new_compiled = CompiledBlocklist::build(opts, &prev_stats);

        let mut changed_exact: HashSet<String> = guard
            .exact_domain_set
            .symmetric_difference(&new_compiled.exact_domain_set)
            .cloned()
            .collect();
        let changed_suffixes: Vec<String> = guard
            .suffix_domain_set
            .symmetric_difference(&new_compiled.suffix_domain_set)
            .cloned()
            .collect();

        let ip_rules_changed = guard.ip_signature != new_compiled.ip_signature
            || guard.exempt_nets != new_compiled.exempt_nets;
        if ip_rules_changed {
            let mut learned = self.learned_blocked_domains.write();
            for dom in learned.keys() {
                changed_exact.insert(dom.clone());
            }
            learned.clear();
            self.calibrated_clean_domains.write().clear();
        }

        *guard = new_compiled;
        BlocklistDnsInvalidation {
            changed_exact_domains: changed_exact,
            changed_suffixes,
        }
    }

    /// Returns `true` if at least one enabled IP, CIDR, ASN, Org, or cached-domain IP prefix is active.
    pub fn has_ip_rules(&self) -> bool {
        self.inner.read().has_ip_rules
    }

    /// Returns whether the configured reject mode is `drop` (`true`) or fast reject (`false`).
    pub fn is_drop_mode(&self) -> bool {
        self.inner.read().reject_drop
    }

    /// Checks a domain (used by `DnsRouter` at highest priority) and records a hit if blocked.
    pub fn match_dns_domain(&self, domain: &str) -> Option<BlocklistMatch> {
        let guard = self.inner.read();
        let learned = self.learned_blocked_domains.read();
        let idx = guard.match_domain_idx(domain, &learned)?;
        let meta = &guard.entries[idx];
        meta.stats.record_hit();
        self.total_hits.fetch_add(1, Ordering::Relaxed);
        Some(BlocklistMatch {
            entry_id: meta.id.clone(),
            kind: meta.kind.clone(),
            matched_value: meta.value.clone(),
            drop: guard.reject_drop,
        })
    }

    /// Checks a domain (used by `DnsRouter` at highest priority) and records a hit if blocked.
    pub fn check_dns_domain(&self, domain: &str) -> Option<bool> {
        self.match_dns_domain(domain).map(|m| m.drop)
    }

    /// Matches a connection context (domain + warm/learned domain cache first, then destination IPs),
    /// incrementing hit counters on match. Never performs blocking I/O.
    pub fn match_context(&self, ctx: &InboundContext) -> Option<BlocklistMatch> {
        let guard = self.inner.read();
        let dom = ctx.effective_domain();
        let matched_idx = if !dom.is_empty() {
            let learned = self.learned_blocked_domains.read();
            guard.match_domain_idx(dom, &learned)
        } else {
            None
        }
        .or_else(|| {
            let ips = collect_dest_ips(ctx);
            guard.match_ips_idx(&ips)
        })?;

        let meta = &guard.entries[matched_idx];
        meta.stats.record_hit();
        self.total_hits.fetch_add(1, Ordering::Relaxed);
        Some(BlocklistMatch {
            entry_id: meta.id.clone(),
            kind: meta.kind.clone(),
            matched_value: meta.value.clone(),
            drop: guard.reject_drop,
        })
    }

    /// Checks non-blocking cached/resolved `ips` for `domain`. If any non-exempt IP matches an active
    /// IP/CIDR/ASN/Org rule, caches `domain` in `learned_blocked_domains` for `0ms` future blocks
    /// and records a hit on the owning entry.
    pub fn match_cached_ips_for_domain(
        &self,
        domain: &str,
        ips: &[IpAddr],
    ) -> Option<BlocklistMatch> {
        if ips.is_empty() {
            return None;
        }
        let guard = self.inner.read();
        let matched_idx = guard.match_ips_idx(ips)?;
        let norm_dom = normalize_fqdn(domain);
        if !norm_dom.is_empty() {
            self.learned_blocked_domains
                .write()
                .insert(norm_dom, matched_idx);
        }
        let meta = &guard.entries[matched_idx];
        meta.stats.record_hit();
        self.total_hits.fetch_add(1, Ordering::Relaxed);
        Some(BlocklistMatch {
            entry_id: meta.id.clone(),
            kind: meta.kind.clone(),
            matched_value: meta.value.clone(),
            drop: guard.reject_drop,
        })
    }

    /// Attempts to claim a deduplicated background DNS calibration slot for `domain`.
    /// Returns `Some(normalized_domain)` if the caller should spawn background resolution.
    pub fn try_begin_bg_calibration(&self, domain: &str) -> Option<String> {
        let norm = normalize_fqdn(domain);
        if norm.is_empty() {
            return None;
        }
        if self.calibrated_clean_domains.read().contains(&norm) {
            return None;
        }
        if self.learned_blocked_domains.read().contains_key(&norm) {
            return None;
        }
        let mut inflight = self.inflight_calibrations.lock();
        if !inflight.insert(norm.clone()) {
            return None;
        }
        Some(norm)
    }

    /// Releases an in-flight background calibration slot and records `norm_domain` as verified clean
    /// when `is_clean` is `true`.
    pub fn finish_bg_calibration(&self, norm_domain: &str, is_clean: bool) {
        self.inflight_calibrations.lock().remove(norm_domain);
        if is_clean && !norm_domain.is_empty() {
            let mut clean = self.calibrated_clean_domains.write();
            if clean.len() >= MAX_CLEAN_CALIBRATED_DOMAINS {
                clean.clear();
            }
            clean.insert(norm_domain.to_string());
        }
    }

    /// Side-effect-free match check (used when pruning active connections after live updates).
    pub fn is_context_blocked(&self, ctx: &InboundContext) -> bool {
        let guard = self.inner.read();
        let dom = ctx.effective_domain();
        if !dom.is_empty() {
            let learned = self.learned_blocked_domains.read();
            if guard.match_domain_idx(dom, &learned).is_some() {
                return true;
            }
        }
        let ips = collect_dest_ips(ctx);
        guard.match_ips_idx(&ips).is_some()
    }

    pub fn snapshot(&self) -> BlocklistSnapshot {
        let guard = self.inner.read();
        let entries = guard
            .entries
            .iter()
            .map(|e| BlocklistEntrySnapshot {
                id: e.id.clone(),
                kind: e.kind.clone(),
                value: e.value.clone(),
                enabled: e.enabled,
                note: e.note.clone(),
                prefix_count: e.prefixes.len(),
                hits: e.stats.hits.load(Ordering::Relaxed),
                last_hit_ms: e.stats.last_hit_ms.load(Ordering::Relaxed),
            })
            .collect();
        BlocklistSnapshot {
            reject_mode: guard.reject_mode.clone(),
            total_hits: self.total_hits.load(Ordering::Relaxed),
            entries,
        }
    }

    pub fn options_snapshot(&self) -> BlocklistOptions {
        let guard = self.inner.read();
        let mut seed_domain_ips = BTreeMap::new();
        for (dom, ips) in &guard.warm_domain_ips {
            seed_domain_ips.insert(
                dom.clone(),
                ips.iter().map(ToString::to_string).collect(),
            );
        }
        BlocklistOptions {
            reject_mode: guard.reject_mode.clone(),
            entries: guard
                .entries
                .iter()
                .map(|e| BlocklistEntryOptions {
                    id: e.id.clone(),
                    kind: e.kind.clone(),
                    value: e.value.clone(),
                    enabled: e.enabled,
                    note: e.note.clone(),
                    prefixes: e.prefixes.clone(),
                })
                .collect(),
            exempt_ips: guard.exempt_raw.clone(),
            seed_domain_ips,
        }
    }
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn unwrap_v4_mapped(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

fn parse_ip_or_cidr(s: &str) -> Option<IpNet> {
    let trimmed = s.trim();
    if let Ok(net) = trimmed.parse::<IpNet>() {
        return Some(match net {
            IpNet::V6(v6) => {
                if let Some(v4) = v6.addr().to_ipv4_mapped() {
                    if v6.prefix_len() >= 96 {
                        IpNet::V4(ipnet::Ipv4Net::new(v4, v6.prefix_len() - 96).ok()?)
                    } else {
                        IpNet::V6(v6)
                    }
                } else {
                    IpNet::V6(v6)
                }
            }
            v4 => v4,
        });
    }
    let ip: IpAddr = trimmed.parse().ok()?;
    let norm = unwrap_v4_mapped(ip);
    let prefix = if norm.is_ipv4() { 32 } else { 128 };
    IpNet::new(norm, prefix).ok()
}

fn normalize_asn(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let digits = if trimmed.len() > 2 && trimmed[..2].eq_ignore_ascii_case("as") {
        trimmed[2..].trim()
    } else {
        trimmed
    };
    let num: u32 = digits.parse().ok()?;
    if num == 0 {
        return None;
    }
    Some(format!("AS{num}"))
}

fn normalize_kind(raw_kind: &str, raw_value: &str) -> String {
    match raw_kind.trim().to_ascii_lowercase().as_str() {
        "ip" => "ip".to_string(),
        "cidr" => "cidr".to_string(),
        "domain" => "domain".to_string(),
        "domain_suffix" | "domainsuffix" | "suffix" => "domain_suffix".to_string(),
        "asn" => "asn".to_string(),
        "org" | "company" | "organization" => "org".to_string(),
        _ => {
            let trimmed = raw_value.trim();
            if let Some(net) = parse_ip_or_cidr(trimmed) {
                let is_host = (net.addr().is_ipv4() && net.prefix_len() == 32)
                    || (net.addr().is_ipv6() && net.prefix_len() == 128);
                if is_host {
                    "ip".to_string()
                } else {
                    "cidr".to_string()
                }
            } else if trimmed.len() > 2
                && trimmed[..2].eq_ignore_ascii_case("as")
                && normalize_asn(trimmed).is_some()
            {
                "asn".to_string()
            } else if trimmed.starts_with('.') {
                "domain_suffix".to_string()
            } else {
                "domain".to_string()
            }
        }
    }
}

/// Returns `(display_value, stats_key_value)`.
fn normalize_value_and_key(kind: &str, raw_value: &str) -> Option<(String, String)> {
    let trimmed = raw_value.trim();
    if trimmed.is_empty() {
        return None;
    }
    match kind {
        "ip" | "cidr" => {
            let net = parse_ip_or_cidr(trimmed)?;
            let s = net.trunc().to_string();
            Some((s.clone(), s))
        }
        "domain" => {
            let dom = normalize_fqdn(trimmed);
            if dom.is_empty() {
                None
            } else {
                Some((dom.clone(), dom))
            }
        }
        "domain_suffix" => {
            let clean = trimmed.trim_end_matches('.').to_ascii_lowercase();
            let stripped = clean.trim_start_matches('.');
            if stripped.is_empty() {
                None
            } else {
                Some((clean.clone(), clean))
            }
        }
        "asn" => {
            let asn = normalize_asn(trimmed)?;
            Some((asn.clone(), asn))
        }
        "org" => {
            let collapsed = trimmed.split_whitespace().collect::<Vec<_>>().join(" ");
            if collapsed.is_empty() {
                None
            } else {
                let key = collapsed.to_lowercase();
                Some((collapsed, key))
            }
        }
        _ => None,
    }
}
