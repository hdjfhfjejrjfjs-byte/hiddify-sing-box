//! First-class, highest-priority dynamic IP / CIDR / Domain / Domain-Suffix blocklist engine.
//!
//! Designed for sub-millisecond live updates without tearing down `BoxRouter` or re-downloading
//! remote `ManagedRuleSet`s:
//! - IP & CIDR entries compile into an `IpRangeSet` for `O(log N)` fast-path checks;
//! - Exact domains use an `O(1)` `HashMap` lookup;
//! - Domain suffixes preserve sing-box semantics (`.example.com` matches subdomains only;
//!   `example.com` matches apex + subdomains);
//! - Per-entry `AtomicU64` hit counters and last-hit timestamps survive live updates by key.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use hiddify_srs::ruleset_eval::IpRangeSet;
use ipnet::IpNet;
use parking_lot::RwLock;
use serde::Serialize;
use sing_box_common::adapter::InboundContext;
use sing_box_dns::normalize_fqdn;
use sing_box_option::constant::{REJECT_METHOD_DEFAULT, REJECT_METHOD_DROP};
use sing_box_option::route::{BlocklistEntryOptions, BlocklistOptions};

use crate::ruleset::prefixes_to_ip_range_set;
use crate::{collect_dest_ips, domain_suffix_matches};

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

struct CompiledEntryMeta {
    id: String,
    kind: String,
    value: String,
    normalized_key: (String, String),
    enabled: bool,
    note: String,
    stats: Arc<EntryStats>,
}

struct CompiledBlocklist {
    reject_mode: String,
    reject_drop: bool,
    entries: Vec<CompiledEntryMeta>,
    ip_range_set: IpRangeSet,
    has_ip_rules: bool,
    ip_rules: Vec<(IpNet, usize)>,
    exact_domains: HashMap<String, usize>,
    suffix_domains: Vec<(String, usize)>,
    domain_signature: HashSet<(String, String)>,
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

        let mut entries = Vec::with_capacity(opts.entries.len());
        let mut ip_nets = Vec::new();
        let mut ip_rules = Vec::new();
        let mut exact_domains = HashMap::new();
        let mut suffix_domains = Vec::new();
        let mut domain_signature = HashSet::new();

        for raw in &opts.entries {
            let kind = normalize_kind(&raw.kind, &raw.value);
            let Some(norm_val) = normalize_value(&kind, &raw.value) else {
                continue;
            };
            let key = (kind.clone(), norm_val.clone());
            let stats = prev_stats
                .get(&key)
                .cloned()
                .unwrap_or_else(|| Arc::new(EntryStats::default()));
            let idx = entries.len();
            entries.push(CompiledEntryMeta {
                id: if raw.id.is_empty() {
                    format!("{kind}:{norm_val}")
                } else {
                    raw.id.clone()
                },
                kind: kind.clone(),
                value: norm_val.clone(),
                normalized_key: key.clone(),
                enabled: raw.enabled,
                note: raw.note.clone(),
                stats,
            });

            if !raw.enabled {
                continue;
            }

            match kind.as_str() {
                "ip" | "cidr" => {
                    if let Some(net) = parse_ip_or_cidr(&norm_val) {
                        ip_nets.push(net);
                        ip_rules.push((net, idx));
                    }
                }
                "domain" => {
                    exact_domains.entry(norm_val.clone()).or_insert(idx);
                    domain_signature.insert(key);
                }
                "domain_suffix" => {
                    suffix_domains.push((norm_val.clone(), idx));
                    domain_signature.insert(key);
                }
                _ => {}
            }
        }

        let has_ip_rules = !ip_nets.is_empty();
        let ip_range_set = prefixes_to_ip_range_set(&ip_nets);

        Self {
            reject_mode,
            reject_drop,
            entries,
            ip_range_set,
            has_ip_rules,
            ip_rules,
            exact_domains,
            suffix_domains,
            domain_signature,
        }
    }

    fn match_domain_idx(&self, raw_domain: &str) -> Option<usize> {
        if self.exact_domains.is_empty() && self.suffix_domains.is_empty() {
            return None;
        }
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
        None
    }

    fn match_ips_idx(&self, ips: &[IpAddr]) -> Option<usize> {
        if !self.has_ip_rules || ips.is_empty() {
            return None;
        }
        for &ip in ips {
            let norm_ip = unwrap_v4_mapped(ip);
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
    total_hits: AtomicU64,
}

impl Default for DynamicBlocklist {
    fn default() -> Self {
        Self {
            inner: RwLock::new(CompiledBlocklist::build(
                &BlocklistOptions::default(),
                &HashMap::new(),
            )),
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
            total_hits: AtomicU64::new(0),
        })
    }

    /// Atomically replaces the compiled blocklist while preserving per-entry hit counters.
    /// Returns `true` if enabled domain/suffix rules changed (signaling DNS cache clear).
    pub fn update(&self, opts: &BlocklistOptions) -> bool {
        let mut guard = self.inner.write();
        let prev_stats: HashMap<(String, String), Arc<EntryStats>> = guard
            .entries
            .iter()
            .map(|e| (e.normalized_key.clone(), Arc::clone(&e.stats)))
            .collect();
        let new_compiled = CompiledBlocklist::build(opts, &prev_stats);
        let domains_changed = guard.domain_signature != new_compiled.domain_signature
            || guard.reject_drop != new_compiled.reject_drop;
        *guard = new_compiled;
        domains_changed
    }

    /// Returns `true` if at least one enabled IP or CIDR entry is currently active.
    pub fn has_ip_rules(&self) -> bool {
        self.inner.read().has_ip_rules
    }

    /// Returns whether the configured reject mode is `drop` (`true`) or fast reject (`false`).
    pub fn is_drop_mode(&self) -> bool {
        self.inner.read().reject_drop
    }

    /// Checks a domain (used by `DnsRouter` at highest priority) and records a hit if blocked.
    /// Returns full match metadata so callers can also record blocked DNS events.
    pub fn match_dns_domain(&self, domain: &str) -> Option<BlocklistMatch> {
        let guard = self.inner.read();
        let idx = guard.match_domain_idx(domain)?;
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
    /// Returns `Some(drop)` when blocked, or `None` when allowed.
    pub fn check_dns_domain(&self, domain: &str) -> Option<bool> {
        self.match_dns_domain(domain).map(|m| m.drop)
    }

    /// Matches a connection context (domain first, then all destination IPs), incrementing hit counters.
    pub fn match_context(&self, ctx: &InboundContext) -> Option<BlocklistMatch> {
        let guard = self.inner.read();
        let dom = ctx.effective_domain();
        let matched_idx = if !dom.is_empty() {
            guard.match_domain_idx(dom)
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

    /// Side-effect-free match check (used when pruning active connections after live updates).
    pub fn is_context_blocked(&self, ctx: &InboundContext) -> bool {
        let guard = self.inner.read();
        let dom = ctx.effective_domain();
        if !dom.is_empty() && guard.match_domain_idx(dom).is_some() {
            return true;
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
                })
                .collect(),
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

fn normalize_kind(raw_kind: &str, raw_value: &str) -> String {
    match raw_kind.trim().to_ascii_lowercase().as_str() {
        "ip" => "ip".to_string(),
        "cidr" => "cidr".to_string(),
        "domain" => "domain".to_string(),
        "domain_suffix" | "domainsuffix" | "suffix" => "domain_suffix".to_string(),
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
            } else if trimmed.starts_with('.') {
                "domain_suffix".to_string()
            } else {
                "domain".to_string()
            }
        }
    }
}

fn normalize_value(kind: &str, raw_value: &str) -> Option<String> {
    let trimmed = raw_value.trim();
    if trimmed.is_empty() {
        return None;
    }
    match kind {
        "ip" | "cidr" => {
            let net = parse_ip_or_cidr(trimmed)?;
            Some(net.trunc().to_string())
        }
        "domain" => {
            let dom = normalize_fqdn(trimmed);
            if dom.is_empty() { None } else { Some(dom) }
        }
        "domain_suffix" => {
            let clean = trimmed.trim_end_matches('.').to_ascii_lowercase();
            let stripped = clean.trim_start_matches('.');
            if stripped.is_empty() {
                None
            } else {
                Some(clean)
            }
        }
        _ => None,
    }
}
