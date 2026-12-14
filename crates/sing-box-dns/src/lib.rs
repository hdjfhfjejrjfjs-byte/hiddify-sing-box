#![forbid(unsafe_code)]

pub mod transport;
pub mod wire;

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use ipnet::IpNet;
use parking_lot::{Mutex, RwLock};
use regex::Regex;
use sing::CancelToken;
use sing_box_common::adapter::{
    DnsQueryOptions, DnsTransport, DnsTransportManager, InboundContext, Lifecycle, OutboundManager,
    RuleSet, StartStage,
};
use sing_box_common::log::ContextLogger;
use sing_box_common::monitoring::MonitoringHub;
use sing_box_option::badoption::DomainStrategy;
use sing_box_option::constant::{
    DEFAULT_DNS_TTL, LOGICAL_TYPE_AND, LOGICAL_TYPE_OR, REJECT_METHOD_DROP, RULE_ACTION_EVALUATE,
    RULE_ACTION_PREDEFINED, RULE_ACTION_REJECT, RULE_ACTION_RESPOND, RULE_ACTION_ROUTE,
    RULE_ACTION_ROUTE_OPTIONS,
};
use sing_box_option::dns::{
    AbstractDNSRouteActionOptions, DNSClientOptions, DNSOptions, DNSRouteActionPredefined, DNSRule,
    DNSRuleAction, RawDefaultDNSRule,
};

pub use transport::{
    DnsTransportRegistry, FakeIpDnsTransport, FakeIpPool, GroupDnsTransport, HostsDnsTransport,
    Http3DnsTransport, HttpsDnsTransport, LocalDnsTransport, QuicDnsTransport, SdnsTransport,
    TcpDnsTransport, TlsDnsTransport, UdpDnsTransport, build_dns_transport, resolve_sslip_io,
};
pub use wire::{
    DnsMessage, DnsQuestion, DnsRdata, DnsRecord, QTYPE_A, QTYPE_AAAA, QTYPE_CNAME, QTYPE_HTTPS,
    QTYPE_OPT, QTYPE_PTR, QTYPE_SOA, QTYPE_TXT, RCODE_FORMERR, RCODE_NOERROR, RCODE_NOTIMP,
    RCODE_NXDOMAIN, RCODE_REFUSED, RCODE_SERVFAIL, build_fixed_response, build_rcode_response,
    inject_edns0_client_subnet, normalize_fqdn, set_wire_txid,
};

pub type RuleSetResolver = Arc<dyn Fn(&str) -> Option<Arc<dyn RuleSet>> + Send + Sync>;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    transport_tag: String,
    qname: String,
    qtype: u16,
    ecs: Option<IpNet>,
}

const DEFAULT_DNS_CACHE_CAPACITY: usize = 4096;

#[derive(Debug)]
struct CacheEntry {
    message: Arc<DnsMessage>,
    expires_at: Instant,
    optimistic_until: Option<Instant>,
    last_accessed: AtomicU64,
}

type InFlightReceiver = tokio::sync::watch::Receiver<Option<Result<DnsMessage, String>>>;

/// Caching, deduplicating, strategy-aware DNS client (`dns.Client`).
pub struct DnsClient {
    options: RwLock<DNSClientOptions>,
    cache: RwLock<HashMap<CacheKey, Arc<CacheEntry>>>,
    access_seq: AtomicU64,
    dirty: AtomicBool,
    inflight: Mutex<HashMap<CacheKey, InFlightReceiver>>,
}

impl DnsClient {
    pub fn new(options: DNSClientOptions) -> Arc<Self> {
        Arc::new(Self {
            options: RwLock::new(options),
            cache: RwLock::new(HashMap::new()),
            access_seq: AtomicU64::new(1),
            dirty: AtomicBool::new(false),
            inflight: Mutex::new(HashMap::new()),
        })
    }

    pub fn take_dirty(&self) -> bool {
        self.dirty.swap(false, Ordering::AcqRel)
    }

    fn next_access_seq(&self) -> u64 {
        self.access_seq.fetch_add(1, Ordering::Relaxed)
    }

    pub fn update_options(&self, options: DNSClientOptions) {
        *self.options.write() = options;
    }

    pub fn clear_cache(&self) {
        let mut cache = self.cache.write();
        if !cache.is_empty() {
            cache.clear();
            self.dirty.store(true, Ordering::Release);
        }
    }

    /// Removes only cached DNS entries whose normalized `qname` satisfies `predicate`.
    pub fn invalidate_domains<F>(&self, mut predicate: F)
    where
        F: FnMut(&str) -> bool,
    {
        let mut cache = self.cache.write();
        let before = cache.len();
        cache.retain(|k, _| !predicate(&k.qname));
        if cache.len() != before {
            self.dirty.store(true, Ordering::Release);
        }
    }

    /// Exports all unexpired (or still optimistic-eligible) cache entries as compact `(key, blob)`
    /// pairs suitable for atomic disk persistence (`[expires_unix: u64 BE][opt_unix: u64 BE][wire]`).
    pub fn export_persisted_entries(&self) -> Vec<(String, Vec<u8>)> {
        let client_opts = self.options.read().clone();
        if client_opts.disable_cache {
            return Vec::new();
        }
        let now_inst = Instant::now();
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let cache = self.cache.read();
        let mut out = Vec::with_capacity(cache.len());
        for (key, entry) in cache.iter() {
            let valid = client_opts.disable_expire
                || now_inst < entry.expires_at
                || entry.optimistic_until.is_some_and(|u| now_inst < u);
            if !valid {
                continue;
            }
            let exp_unix = if now_inst < entry.expires_at {
                now_unix.saturating_add(entry.expires_at.saturating_duration_since(now_inst).as_secs())
            } else {
                now_unix
            };
            let opt_unix = entry
                .optimistic_until
                .filter(|u| now_inst < *u)
                .map(|u| now_unix.saturating_add(u.saturating_duration_since(now_inst).as_secs()))
                .unwrap_or(0);
            let wire = entry.message.encode();
            let mut blob = Vec::with_capacity(16 + wire.len());
            blob.extend_from_slice(&exp_unix.to_be_bytes());
            blob.extend_from_slice(&opt_unix.to_be_bytes());
            blob.extend_from_slice(&wire);

            let ecs_str = key.ecs.map(|n| n.to_string()).unwrap_or_default();
            let key_str = format!("{}\0{}\0{}\0{}", key.transport_tag, key.qname, key.qtype, ecs_str);
            out.push((key_str, blob));
        }
        out
    }

    /// Restores persisted `(key, blob)` entries exported by `export_persisted_entries` into memory,
    /// discarding entries whose expiration and optimistic windows have both elapsed.
    pub fn import_persisted_entries(&self, rows: &[(String, Vec<u8>)]) -> usize {
        if rows.is_empty() {
            return 0;
        }
        let client_opts = self.options.read().clone();
        if client_opts.disable_cache {
            return 0;
        }
        let capacity = if client_opts.cache_capacity == 0 {
            DEFAULT_DNS_CACHE_CAPACITY
        } else {
            client_opts.cache_capacity as usize
        };
        let now_inst = Instant::now();
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let mut cache = self.cache.write();
        let mut imported = 0usize;
        for (raw_key, blob) in rows {
            if cache.len() >= capacity {
                break;
            }
            if blob.len() <= 16 {
                continue;
            }
            let exp_unix = u64::from_be_bytes(blob[0..8].try_into().unwrap());
            let opt_unix = u64::from_be_bytes(blob[8..16].try_into().unwrap());
            if !client_opts.disable_expire && exp_unix <= now_unix && opt_unix <= now_unix {
                continue;
            }
            let mut parts = raw_key.splitn(4, '\0');
            let (Some(transport_tag), Some(qname), Some(qtype_str), Some(ecs_str)) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            let Ok(qtype) = qtype_str.parse::<u16>() else {
                continue;
            };
            let ecs = if ecs_str.is_empty() {
                None
            } else {
                match ecs_str.parse::<IpNet>() {
                    Ok(net) => Some(net),
                    Err(_) => continue,
                }
            };
            let Ok(decoded) = DnsMessage::decode(&blob[16..]) else {
                continue;
            };
            let norm_qname = normalize_fqdn(qname);
            if norm_qname.is_empty() {
                continue;
            }
            let key = CacheKey {
                transport_tag: if client_opts.independent_cache {
                    transport_tag.to_string()
                } else {
                    String::new()
                },
                qname: norm_qname,
                qtype,
                ecs,
            };
            if cache.contains_key(&key) {
                continue;
            }
            let expires_at = now_inst + Duration::from_secs(exp_unix.saturating_sub(now_unix));
            let optimistic_until = if opt_unix > now_unix {
                Some(now_inst + Duration::from_secs(opt_unix - now_unix))
            } else {
                None
            };
            let seq = self.next_access_seq();
            cache.insert(
                key,
                Arc::new(CacheEntry {
                    message: Arc::new(decoded),
                    expires_at,
                    optimistic_until,
                    last_accessed: AtomicU64::new(seq),
                }),
            );
            imported += 1;
        }
        imported
    }

    /// Non-blocking zero-I/O read of currently cached A/AAAA IP answers for `raw_domain`.
    pub fn peek_cached_ips(&self, raw_domain: &str) -> Vec<IpAddr> {
        let qname = normalize_fqdn(raw_domain);
        if qname.is_empty() {
            return Vec::new();
        }
        let client_opts = self.options.read().clone();
        if client_opts.disable_cache {
            return Vec::new();
        }
        let now = Instant::now();
        let cache = self.cache.read();
        let mut out = Vec::new();
        for (key, entry) in cache.iter() {
            if key.qname != qname || (key.qtype != QTYPE_A && key.qtype != QTYPE_AAAA) {
                continue;
            }
            let valid = client_opts.disable_expire
                || now < entry.expires_at
                || entry.optimistic_until.is_some_and(|u| now < u);
            if !valid {
                continue;
            }
            for ip in entry.message.answer_ips() {
                let norm = unwrap_v4_mapped_dns(ip);
                if !out.contains(&norm) {
                    out.push(norm);
                }
            }
        }
        out
    }

    /// Exports up to `max_domains` cached `domain -> [ip, ...]` mappings for persistent disk caching.
    pub fn export_domain_ips(&self, max_domains: usize) -> BTreeMap<String, Vec<String>> {
        if max_domains == 0 {
            return BTreeMap::new();
        }
        let client_opts = self.options.read().clone();
        let now = Instant::now();
        let cache = self.cache.read();
        let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (key, entry) in cache.iter() {
            if key.qtype != QTYPE_A && key.qtype != QTYPE_AAAA {
                continue;
            }
            let valid = client_opts.disable_expire
                || now < entry.expires_at
                || entry.optimistic_until.is_some_and(|u| now < u);
            if !valid {
                continue;
            }
            let ips = entry.message.answer_ips();
            if ips.is_empty() {
                continue;
            }
            if !out.contains_key(&key.qname) && out.len() >= max_domains {
                continue;
            }
            let list = out.entry(key.qname.clone()).or_default();
            for ip in ips {
                let ip_str = unwrap_v4_mapped_dns(ip).to_string();
                if !list.contains(&ip_str) {
                    list.push(ip_str);
                }
            }
        }
        out
    }

    pub fn default_strategy(&self) -> DomainStrategy {
        self.options.read().strategy
    }

    pub async fn exchange(
        self: &Arc<Self>,
        cancel: &CancelToken,
        transport: &Arc<dyn DnsTransport>,
        query: &DnsMessage,
        opts: &DnsQueryOptions,
    ) -> io::Result<DnsMessage> {
        let client_opts = self.options.read().clone();
        let q = query.questions.first().cloned().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "DNS query has no question")
        })?;

        let ecs = opts
            .client_subnet
            .or_else(|| client_opts.client_subnet.map(|p| p.0));
        let cache_enabled = !client_opts.disable_cache
            && !opts.disable_cache
            && transport.transport_type() != sing_box_option::constant::DNS_TYPE_FAKEIP;
        let cache_tag = if client_opts.independent_cache {
            transport.tag().to_string()
        } else {
            String::new()
        };
        let key = CacheKey {
            transport_tag: cache_tag,
            qname: normalize_fqdn(&q.name),
            qtype: q.qtype,
            ecs,
        };

        if cache_enabled {
            let now = Instant::now();
            let cached_hit = self.cache.read().get(&key).cloned();
            if let Some(entry) = cached_hit {
                entry
                    .last_accessed
                    .store(self.next_access_seq(), Ordering::Relaxed);
                if client_opts.disable_expire || now < entry.expires_at {
                    let mut resp = (*entry.message).clone();
                    resp.id = query.id;
                    if let Some(rttl) = opts.rewrite_ttl {
                        resp.rewrite_ttl(rttl);
                    }
                    return Ok(resp);
                }
                if !opts.disable_optimistic_cache
                    && entry.optimistic_until.is_some_and(|u| now < u)
                {
                    let mut inflight = self.inflight.lock();
                    if !inflight.contains_key(&key) {
                        let (tx, rx) = tokio::sync::watch::channel(None);
                        inflight.insert(key.clone(), rx);
                        drop(inflight);
                        let this = Arc::clone(self);
                        let tr = Arc::clone(transport);
                        let bg_query = query.clone();
                        let bg_opts = opts.clone();
                        let bg_key = key.clone();
                        tokio::spawn(async move {
                            let tok = CancelToken::new();
                            let res = this
                                .fetch_and_store(&tok, &tr, &bg_query, &bg_opts, ecs)
                                .await;
                            let broadcast = res.map_err(|e| e.to_string());
                            let _ = tx.send(Some(broadcast));
                            this.inflight.lock().remove(&bg_key);
                        });
                    }
                    let mut resp = (*entry.message).clone();
                    resp.id = query.id;
                    resp.rewrite_ttl(opts.rewrite_ttl.unwrap_or(1));
                    return Ok(resp);
                }
            }
        }

        // Deduplicate concurrent identical queries
        let existing_rx = {
            let map = self.inflight.lock();
            map.get(&key).cloned()
        };

        if let Some(mut rx) = existing_rx {
            while rx.borrow().is_none() {
                if rx.changed().await.is_err() {
                    break;
                }
            }
            if let Some(res) = rx.borrow().clone() {
                return match res {
                    Ok(mut msg) => {
                        msg.id = query.id;
                        Ok(msg)
                    }
                    Err(e) => Err(io::Error::other(e)),
                };
            }
        }

        let (tx, rx) = tokio::sync::watch::channel(None);
        self.inflight.lock().insert(key.clone(), rx);

        let result = self.fetch_and_store(cancel, transport, query, opts, ecs).await;
        let broadcast_val = match &result {
            Ok(m) => Ok(m.clone()),
            Err(e) => Err(e.to_string()),
        };
        let _ = tx.send(Some(broadcast_val));
        self.inflight.lock().remove(&key);

        result
    }

    async fn fetch_and_store(
        &self,
        cancel: &CancelToken,
        transport: &Arc<dyn DnsTransport>,
        query: &DnsMessage,
        opts: &DnsQueryOptions,
        ecs: Option<IpNet>,
    ) -> io::Result<DnsMessage> {
        let client_opts = self.options.read().clone();
        let mut wire_msg = query.clone();
        if let Some(subnet) = ecs {
            inject_edns0_client_subnet(&mut wire_msg, subnet);
        }
        let wire_bytes = wire_msg.encode();

        let timeout = opts
            .timeout
            .or_else(|| client_opts.timeout.as_duration())
            .unwrap_or(Duration::from_secs(10));

        let resp_wire = tokio::select! {
            _ = cancel.cancelled() => return Err(io::Error::new(io::ErrorKind::Interrupted, "DNS cancelled")),
            r = tokio::time::timeout(timeout, async {
                match transport.exchange(cancel, &wire_bytes).await {
                    Err(e) if e.kind() == io::ErrorKind::ConnectionAborted && !cancel.is_cancelled() => {
                        // A proxy group switch aborted the in-flight DNS socket: retry immediately on the new node.
                        transport.exchange(cancel, &wire_bytes).await
                    }
                    other => other,
                }
            }) => {
                r.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS exchange timeout"))??
            }
        };

        let mut decoded = DnsMessage::decode(&resp_wire)?;
        decoded.id = query.id;

        if let Some(rttl) = opts.rewrite_ttl {
            decoded.rewrite_ttl(rttl);
        }

        let cache_enabled = !client_opts.disable_cache
            && !opts.disable_cache
            && transport.transport_type() != sing_box_option::constant::DNS_TYPE_FAKEIP;
        if cache_enabled && (decoded.rcode == RCODE_NOERROR || decoded.rcode == RCODE_NXDOMAIN) {
            if let Some(q) = query.questions.first() {
                let ttl_secs = decoded.min_ttl(DEFAULT_DNS_TTL).max(1);
                let now = Instant::now();
                let expires_at = now + Duration::from_secs(u64::from(ttl_secs));
                let optimistic_until = client_opts.optimistic.and_then(|opt| {
                    if opt.enabled {
                        let extra = opt
                            .timeout
                            .as_duration()
                            .unwrap_or(Duration::from_secs(86_400 * 3));
                        Some(expires_at + extra)
                    } else {
                        None
                    }
                });
                let capacity = if client_opts.cache_capacity == 0 {
                    DEFAULT_DNS_CACHE_CAPACITY
                } else {
                    client_opts.cache_capacity as usize
                };
                let cache_tag = if client_opts.independent_cache {
                    transport.tag().to_string()
                } else {
                    String::new()
                };
                let key = CacheKey {
                    transport_tag: cache_tag,
                    qname: normalize_fqdn(&q.name),
                    qtype: q.qtype,
                    ecs,
                };
                let access_seq = self.next_access_seq();
                let mut cache = self.cache.write();
                if cache.len() >= capacity && !cache.contains_key(&key) {
                    if !client_opts.disable_expire {
                        cache.retain(|_, existing| {
                            now < existing.expires_at
                                || existing.optimistic_until.is_some_and(|u| now < u)
                        });
                    }
                    if cache.len() >= capacity {
                        if let Some(evict_key) = cache
                            .iter()
                            .min_by_key(|(_, existing)| {
                                existing.last_accessed.load(Ordering::Relaxed)
                            })
                            .map(|(k, _)| k.clone())
                        {
                            cache.remove(&evict_key);
                        }
                    }
                }
                cache.insert(
                    key,
                    Arc::new(CacheEntry {
                        message: Arc::new(decoded.clone()),
                        expires_at,
                        optimistic_until,
                        last_accessed: AtomicU64::new(access_seq),
                    }),
                );
                self.dirty.store(true, Ordering::Release);
            }
        }

        Ok(decoded)
    }

    pub async fn lookup(
        self: &Arc<Self>,
        cancel: &CancelToken,
        transport: &Arc<dyn DnsTransport>,
        domain: &str,
        opts: &DnsQueryOptions,
    ) -> io::Result<Vec<IpAddr>> {
        let strategy = if opts.strategy != DomainStrategy::AsIs {
            opts.strategy
        } else {
            self.default_strategy()
        };

        match strategy {
            DomainStrategy::IPv4Only => {
                let msg = self
                    .exchange(cancel, transport, &DnsMessage::new_query(domain, QTYPE_A), opts)
                    .await?;
                Ok(msg
                    .answer_ips()
                    .into_iter()
                    .filter(IpAddr::is_ipv4)
                    .collect())
            }
            DomainStrategy::IPv6Only => {
                let msg = self
                    .exchange(
                        cancel,
                        transport,
                        &DnsMessage::new_query(domain, QTYPE_AAAA),
                        opts,
                    )
                    .await?;
                Ok(msg
                    .answer_ips()
                    .into_iter()
                    .filter(IpAddr::is_ipv6)
                    .collect())
            }
            DomainStrategy::AsIs | DomainStrategy::PreferIPv4 | DomainStrategy::PreferIPv6 => {
                let q4 = DnsMessage::new_query(domain, QTYPE_A);
                let q6 = DnsMessage::new_query(domain, QTYPE_AAAA);
                let (r4, r6) = tokio::join!(
                    self.exchange(cancel, transport, &q4, opts),
                    self.exchange(cancel, transport, &q6, opts),
                );
                let mut v4: Vec<IpAddr> = Vec::new();
                let mut v6: Vec<IpAddr> = Vec::new();
                let mut last_err: Option<io::Error> = None;
                match r4 {
                    Ok(m) => v4.extend(m.answer_ips().into_iter().filter(IpAddr::is_ipv4)),
                    Err(e) => last_err = Some(e),
                }
                match r6 {
                    Ok(m) => v6.extend(m.answer_ips().into_iter().filter(IpAddr::is_ipv6)),
                    Err(e) => {
                        if last_err.is_none() {
                            last_err = Some(e);
                        }
                    }
                }
                let mut merged = Vec::with_capacity(v4.len() + v6.len());
                if strategy == DomainStrategy::PreferIPv6 {
                    merged.extend(v6);
                    merged.extend(v4);
                } else {
                    merged.extend(v4);
                    merged.extend(v6);
                }
                if merged.is_empty() {
                    if let Some(e) = last_err {
                        return Err(e);
                    }
                }
                Ok(merged)
            }
        }
    }
}

// ============================================================================
// Compiled DNS Rule & DNS Router (`dns.Router` + Hiddify `bypass_if_failed` & `ipv6_by_outbound`)
// ============================================================================

enum CompiledDnsRule {
    Default {
        raw: Box<RawDefaultDNSRule>,
        domain_regexes: Vec<Regex>,
        action: Box<DNSRuleAction>,
    },
    Logical {
        is_and: bool,
        subrules: Vec<CompiledDnsRule>,
        invert: bool,
        action: Box<DNSRuleAction>,
    },
}

impl CompiledDnsRule {
    fn compile(rule: &DNSRule) -> Result<Self, String> {
        match rule {
            DNSRule::Default { rule: raw, action } => {
                let mut domain_regexes = Vec::with_capacity(raw.domain_regex.len());
                for pat in raw.domain_regex.iter() {
                    let re = Regex::new(pat)
                        .map_err(|e| format!("invalid DNS domain_regex {pat:?}: {e}"))?;
                    domain_regexes.push(re);
                }
                Ok(Self::Default {
                    raw: raw.clone(),
                    domain_regexes,
                    action: action.clone(),
                })
            }
            DNSRule::Logical {
                mode,
                rules,
                invert,
                action,
            } => {
                let is_and = match mode.as_str() {
                    "" | LOGICAL_TYPE_AND => true,
                    LOGICAL_TYPE_OR => false,
                    other => return Err(format!("unknown logical DNS rule mode: {other}")),
                };
                let mut subrules = Vec::with_capacity(rules.len());
                for sub in rules {
                    subrules.push(Self::compile(sub)?);
                }
                Ok(Self::Logical {
                    is_and,
                    subrules,
                    invert: *invert,
                    action: action.clone(),
                })
            }
        }
    }

    fn action(&self) -> &DNSRuleAction {
        match self {
            Self::Default { action, .. } | Self::Logical { action, .. } => action,
        }
    }

    fn matches(
        &self,
        ctx: &InboundContext,
        clash_mode: &str,
        rule_sets: Option<&RuleSetResolver>,
        evaluated: &HashMap<String, DnsMessage>,
    ) -> bool {
        match self {
            Self::Default {
                raw,
                domain_regexes,
                ..
            } => {
                let matched =
                    match_default_dns_rule(raw, domain_regexes, ctx, clash_mode, rule_sets, evaluated);
                if raw.invert { !matched } else { matched }
            }
            Self::Logical {
                is_and,
                subrules,
                invert,
                ..
            } => {
                let res = if *is_and {
                    subrules
                        .iter()
                        .all(|r| r.matches(ctx, clash_mode, rule_sets, evaluated))
                } else {
                    subrules
                        .iter()
                        .any(|r| r.matches(ctx, clash_mode, rule_sets, evaluated))
                };
                if *invert { !res } else { res }
            }
        }
    }
}

fn match_default_dns_rule(
    raw: &RawDefaultDNSRule,
    domain_regexes: &[Regex],
    ctx: &InboundContext,
    clash_mode: &str,
    rule_sets: Option<&RuleSetResolver>,
    evaluated: &HashMap<String, DnsMessage>,
) -> bool {
    if !raw.inbound.is_empty() && !raw.inbound.iter().any(|i| i == &ctx.inbound) {
        return false;
    }
    if raw.ip_version != 0 && i32::from(ctx.ip_version) != raw.ip_version {
        return false;
    }
    if !raw.query_type.is_empty() && !raw.query_type.iter().any(|qt| qt.0 == ctx.query_type) {
        return false;
    }
    if raw.query_dnssec && !ctx.query_dnssec {
        return false;
    }
    if !raw.network.is_empty()
        && !raw
            .network
            .iter()
            .any(|n| n.eq_ignore_ascii_case(&ctx.network))
    {
        return false;
    }
    if !raw.auth_user.is_empty() && !raw.auth_user.iter().any(|u| u == &ctx.user) {
        return false;
    }
    if !raw.protocol.is_empty()
        && !raw
            .protocol
            .iter()
            .any(|p| p.eq_ignore_ascii_case(&ctx.protocol))
    {
        return false;
    }
    if !raw.outbound.is_empty() {
        let want_any = raw.outbound.iter().any(|o| o == "any");
        if want_any {
            if ctx.outbound.is_empty() {
                return false;
            }
        } else if !raw.outbound.iter().any(|o| o == &ctx.outbound) {
            return false;
        }
    }
    if !raw.clash_mode.is_empty() && !raw.clash_mode.eq_ignore_ascii_case(clash_mode) {
        return false;
    }
    if !raw.tunnel_source.is_empty()
        && !raw.tunnel_source.iter().any(|t| t == &ctx.tunnel_source)
    {
        return false;
    }
    if !raw.tunnel_destination.is_empty()
        && !raw
            .tunnel_destination
            .iter()
            .any(|t| t == &ctx.tunnel_destination)
    {
        return false;
    }

    let domain = normalize_fqdn(ctx.effective_domain());
    let has_domain_pred = !raw.domain.is_empty()
        || !raw.domain_suffix.is_empty()
        || !raw.domain_keyword.is_empty()
        || !domain_regexes.is_empty();
    if has_domain_pred {
        if domain.is_empty() {
            return false;
        }
        let mut dom_ok = false;
        if raw.domain.iter().any(|d| normalize_fqdn(d) == domain) {
            dom_ok = true;
        }
        if !dom_ok {
            for suf in raw.domain_suffix.iter() {
                let s = suf.trim().trim_end_matches('.').to_ascii_lowercase();
                if s.is_empty() {
                    continue;
                }
                let hit = if let Some(sub) = s.strip_prefix('.') {
                    !sub.is_empty() && domain.ends_with(&s)
                } else {
                    domain == s || domain.ends_with(&format!(".{s}"))
                };
                if hit {
                    dom_ok = true;
                    break;
                }
            }
        }
        if !dom_ok
            && raw
                .domain_keyword
                .iter()
                .any(|kw| domain.contains(&kw.to_ascii_lowercase()))
        {
            dom_ok = true;
        }
        if !dom_ok && domain_regexes.iter().any(|re| re.is_match(&domain)) {
            dom_ok = true;
        }
        if !dom_ok {
            return false;
        }
    }

    if !raw.source_ip_cidr.is_empty() {
        let Some(src_sa) = ctx.source.socket_addr() else {
            return false;
        };
        let src_ip = src_sa.ip();
        if !raw.source_ip_cidr.iter().any(|p| p.0.contains(&src_ip)) {
            return false;
        }
    }
    if raw.source_ip_is_private {
        let Some(src_sa) = ctx.source.socket_addr() else {
            return false;
        };
        if !is_private_ip(src_sa.ip()) {
            return false;
        }
    }
    if !raw.source_port.is_empty() && !raw.source_port.contains(&ctx.source.port) {
        return false;
    }
    if !raw.port.is_empty() && !raw.port.contains(&ctx.destination.port) {
        return false;
    }

    if !raw.rule_set.is_empty() {
        let Some(resolver) = rule_sets else {
            return false;
        };
        let mut rs_ctx = ctx.clone();
        rs_ctx.ip_cidr_match_source = raw.rule_set_ip_cidr_match_source;
        let any_rs = raw.rule_set.iter().any(|tag| {
            resolver(tag).is_some_and(|rs| rs.matches(&rs_ctx))
        });
        if !any_rs {
            return false;
        }
    }

    if let Some(ref mr) = raw.match_response {
        if mr.enabled {
            let target_msg = if !mr.tag.is_empty() {
                evaluated.get(&mr.tag)
            } else {
                evaluated.values().last()
            };
            let Some(resp) = target_msg else {
                return false;
            };
            let ips = resp.answer_ips();
            if raw.ip_accept_any && ips.is_empty() {
                return false;
            }
            if !raw.ip_cidr.is_empty()
                && !ips
                    .iter()
                    .any(|ip| raw.ip_cidr.iter().any(|p| p.0.contains(ip)))
            {
                return false;
            }
            if raw.ip_is_private && !ips.iter().copied().any(is_private_ip) {
                return false;
            }
        }
    }

    true
}

fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

const MAX_REVERSE_MAP_ENTRIES: usize = 4096;

fn unwrap_v4_mapped_dns(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

#[derive(Default)]
struct BoundedReverseMap {
    map: HashMap<IpAddr, String>,
    order: VecDeque<IpAddr>,
}

impl BoundedReverseMap {
    fn insert(&mut self, raw_ip: IpAddr, domain: String) {
        let ip = unwrap_v4_mapped_dns(raw_ip);
        if !self.map.contains_key(&ip) {
            while self.map.len() >= MAX_REVERSE_MAP_ENTRIES {
                if let Some(evict) = self.order.pop_front() {
                    self.map.remove(&evict);
                } else {
                    break;
                }
            }
            self.order.push_back(ip);
        }
        self.map.insert(ip, domain);
    }

    fn get(&self, raw_ip: IpAddr) -> Option<String> {
        let ip = unwrap_v4_mapped_dns(raw_ip);
        self.map.get(&ip).cloned()
    }
}

struct DnsRouterState {
    rules: Vec<CompiledDnsRule>,
    final_server: String,
    reverse_mapping: bool,
}

/// Callback wired by `BoxRouter` to enforce highest-priority dynamic domain blocklist entries
/// inside `DnsRouter::exchange` without creating a circular crate dependency.
/// Returns `Some(true)` to silently drop the DNS query, `Some(false)` to return `REFUSED`, or `None` to allow.
pub type DomainBlockChecker = Arc<dyn Fn(&InboundContext, &str) -> Option<bool> + Send + Sync>;

/// Complete rule-driven DNS router (`dns.Router`) with hot-reload, reverse-mapping, FakeIP lookup,
/// Hiddify `bypass_if_failed`, and Hiddify `ipv6_by_outbound`.
pub struct DnsRouter {
    registry: Arc<DnsTransportRegistry>,
    client: Arc<DnsClient>,
    state: RwLock<DnsRouterState>,
    reverse_map: RwLock<BoundedReverseMap>,
    clash_mode: RwLock<String>,
    rule_sets: RwLock<Option<RuleSetResolver>>,
    domain_block_checker: RwLock<Option<DomainBlockChecker>>,
    monitoring: Option<Arc<MonitoringHub>>,
    logger: ContextLogger,
}

impl DnsRouter {
    pub fn from_options(
        options: &DNSOptions,
        outbound_manager: Option<Arc<dyn OutboundManager>>,
        monitoring: Option<Arc<MonitoringHub>>,
        logger: ContextLogger,
    ) -> Result<Arc<Self>, String> {
        let registry = Arc::new(DnsTransportRegistry::new());
        Self::populate_registry(&registry, options, outbound_manager, logger.clone())?;

        let mut compiled_rules = Vec::with_capacity(options.rules.len());
        for r in &options.rules {
            compiled_rules.push(CompiledDnsRule::compile(r)?);
        }

        let client = DnsClient::new(options.client.clone());
        Ok(Arc::new(Self {
            registry,
            client,
            state: RwLock::new(DnsRouterState {
                rules: compiled_rules,
                final_server: options.final_server.clone(),
                reverse_mapping: options.reverse_mapping,
            }),
            reverse_map: RwLock::new(BoundedReverseMap::default()),
            clash_mode: RwLock::new(String::new()),
            rule_sets: RwLock::new(None),
            domain_block_checker: RwLock::new(None),
            monitoring,
            logger,
        }))
    }

    fn populate_registry(
        registry: &Arc<DnsTransportRegistry>,
        options: &DNSOptions,
        outbound_manager: Option<Arc<dyn OutboundManager>>,
        logger: ContextLogger,
    ) -> Result<(), String> {
        let mut transports: Vec<Arc<dyn DnsTransport>> = Vec::new();
        let mut fakeip_pool: Option<Arc<FakeIpPool>> = None;

        if options.servers.is_empty() {
            let default_local = sing_box_option::dns::DNSServerOptions {
                server_type: sing_box_option::constant::DNS_TYPE_LOCAL.into(),
                tag: "local".into(),
                specific: sing_box_option::dns::DNSServerSpecific::Local(Box::default()),
            };
            let (tr, _) = build_dns_transport(
                &default_local,
                outbound_manager,
                Arc::clone(registry),
                logger,
            )?;
            transports.push(tr);
        } else {
            for srv in &options.servers {
                let (tr, pool) = build_dns_transport(
                    srv,
                    outbound_manager.clone(),
                    Arc::clone(registry),
                    logger.clone(),
                )?;
                if pool.is_some() {
                    fakeip_pool = pool;
                }
                transports.push(tr);
            }
        }

        registry.replace_all(transports, &options.final_server, fakeip_pool);
        Ok(())
    }

    /// Hot-reloads DNS servers, rules, client options, and `final` server atomically (`HotReload` support).
    pub fn hot_reload(
        &self,
        options: &DNSOptions,
        outbound_manager: Option<Arc<dyn OutboundManager>>,
    ) -> Result<(), String> {
        let mut compiled_rules = Vec::with_capacity(options.rules.len());
        for r in &options.rules {
            compiled_rules.push(CompiledDnsRule::compile(r)?);
        }
        Self::populate_registry(&self.registry, options, outbound_manager, self.logger.clone())?;
        self.client.update_options(options.client.clone());
        self.client.clear_cache();
        *self.state.write() = DnsRouterState {
            rules: compiled_rules,
            final_server: options.final_server.clone(),
            reverse_mapping: options.reverse_mapping,
        };
        Ok(())
    }

    /// Hot-reloads ONLY DNS routing rules while keeping pooled upstream transports and unaffected
    /// cache entries intact. Falls back to clearing the full cache if any changed rule uses
    /// non-domain matchers (`rule_set`, `domain_keyword`, `domain_regex`, logical rules, etc.).
    pub fn hot_reload_rules_only(
        &self,
        options: &DNSOptions,
        old_rules: &[DNSRule],
    ) -> Result<(), String> {
        let mut compiled_rules = Vec::with_capacity(options.rules.len());
        for r in &options.rules {
            compiled_rules.push(CompiledDnsRule::compile(r)?);
        }
        *self.state.write() = DnsRouterState {
            rules: compiled_rules,
            final_server: options.final_server.clone(),
            reverse_mapping: options.reverse_mapping,
        };

        match diff_pure_domain_dns_rules(old_rules, &options.rules) {
            Some((exact_domains, suffix_domains)) => {
                if !exact_domains.is_empty() || !suffix_domains.is_empty() {
                    self.client.invalidate_domains(|qname| {
                        let norm = normalize_fqdn(qname);
                        exact_domains.iter().any(|d| d == &norm)
                            || suffix_domains.iter().any(|suf| {
                                norm == *suf
                                    || (norm.len() > suf.len()
                                        && norm.ends_with(suf.as_str())
                                        && norm.as_bytes()[norm.len() - suf.len() - 1] == b'.')
                            })
                    });
                }
            }
            None => self.client.clear_cache(),
        }
        Ok(())
    }

    pub fn registry(&self) -> &Arc<DnsTransportRegistry> {
        &self.registry
    }

    pub fn client(&self) -> &Arc<DnsClient> {
        &self.client
    }

    pub fn set_rule_set_resolver(&self, resolver: RuleSetResolver) {
        *self.rule_sets.write() = Some(resolver);
    }

    pub fn set_domain_block_checker(&self, checker: DomainBlockChecker) {
        *self.domain_block_checker.write() = Some(checker);
    }

    pub fn set_clash_mode(&self, mode: impl Into<String>) {
        *self.clash_mode.write() = mode.into();
    }

    pub fn lookup_reverse_mapping(&self, ip: IpAddr) -> Option<String> {
        let norm_ip = unwrap_v4_mapped_dns(ip);
        if let Some(pool) = self.registry.fakeip_pool() {
            if let Some(dom) = pool.lookup_domain(norm_ip) {
                return Some(dom);
            }
        }
        self.reverse_map.read().get(norm_ip)
    }

    /// Non-blocking zero-I/O read of currently cached A/AAAA IP answers for `domain`.
    pub fn peek_cached_ips(&self, domain: &str) -> Vec<IpAddr> {
        self.client.peek_cached_ips(domain)
    }

    /// Pre-warms `IP -> Domain` reverse mappings from persistent disk cache (`domain -> [ip, ...]`).
    pub fn seed_domain_ip_mappings(&self, mappings: &BTreeMap<String, Vec<String>>) {
        if mappings.is_empty() {
            return;
        }
        let mut map = self.reverse_map.write();
        for (raw_domain, raw_ips) in mappings {
            let dom = normalize_fqdn(raw_domain);
            if dom.is_empty() {
                continue;
            }
            for raw_ip in raw_ips {
                if let Ok(ip) = raw_ip.trim().parse::<IpAddr>() {
                    map.insert(ip, dom.clone());
                }
            }
        }
    }

    /// Exports active `Domain -> [IP, ...]` mappings from `DnsClient` cache + `reverse_map`.
    pub fn export_domain_ip_cache(&self, max_domains: usize) -> BTreeMap<String, Vec<String>> {
        let mut out = self.client.export_domain_ips(max_domains);
        if out.len() < max_domains {
            let rev = self.reverse_map.read();
            for &ip in rev.order.iter().rev() {
                if let Some(dom) = rev.map.get(&ip) {
                    if !out.contains_key(dom) && out.len() >= max_domains {
                        continue;
                    }
                    let list = out.entry(dom.clone()).or_default();
                    let s = ip.to_string();
                    if !list.contains(&s) {
                        list.push(s);
                    }
                }
            }
        }
        out
    }

    /// Selectively invalidates only DNS cache entries matching `predicate`, preserving warm unrelated cache.
    pub fn invalidate_domains<F>(&self, predicate: F)
    where
        F: FnMut(&str) -> bool,
    {
        self.client.invalidate_domains(predicate);
    }

    pub fn clear_cache(&self) {
        self.client.clear_cache();
    }

    fn apply_route_options(opts: &mut DnsQueryOptions, action_opts: &AbstractDNSRouteActionOptions) {
        if let Some(d) = action_opts.timeout.as_duration() {
            opts.timeout = Some(d);
        }
        if action_opts.strategy != DomainStrategy::AsIs {
            opts.strategy = action_opts.strategy;
        }
        if action_opts.disable_cache {
            opts.disable_cache = true;
        }
        if action_opts.disable_optimistic_cache {
            opts.disable_optimistic_cache = true;
        }
        if let Some(ttl) = action_opts.rewrite_ttl {
            opts.rewrite_ttl = Some(ttl);
        }
        if action_opts.remove_client_subnet {
            opts.client_subnet = None;
        } else if let Some(cs) = action_opts.client_subnet {
            opts.client_subnet = Some(cs.0);
        }
    }

    fn is_ipv6_suppressed_for_outbound(&self, outbound_tag: &str, qtype: u16) -> bool {
        if qtype != QTYPE_AAAA || outbound_tag.is_empty() {
            return false;
        }
        if let Some(ref mon) = self.monitoring {
            if mon.outbound_ipv6_supported(outbound_tag) == Some(false) {
                return true;
            }
        }
        false
    }

    fn record_reverse_mapping(&self, msg: &DnsMessage) {
        if !self.state.read().reverse_mapping {
            return;
        }
        let Some(q) = msg.questions.first() else {
            return;
        };
        let domain = normalize_fqdn(&q.name);
        if domain.is_empty() {
            return;
        }
        let ips = msg.answer_ips();
        if ips.is_empty() {
            return;
        }
        let mut map = self.reverse_map.write();
        for ip in ips {
            map.insert(ip, domain.clone());
        }
    }

    fn resolve_transport(&self, server_tag: &str) -> io::Result<Arc<dyn DnsTransport>> {
        if !server_tag.is_empty() {
            self.registry.transport(server_tag).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("DNS server not found: {server_tag}"),
                )
            })
        } else {
            self.registry.default_transport().ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "no default DNS server configured")
            })
        }
    }

    pub async fn exchange(
        &self,
        cancel: &CancelToken,
        query: &DnsMessage,
        mut ctx: InboundContext,
    ) -> io::Result<DnsMessage> {
        if let Some(q) = query.questions.first() {
            ctx.query_type = q.qtype;
            if ctx.domain.is_empty() {
                ctx.domain = normalize_fqdn(&q.name);
            }
        }

        // Highest-priority dynamic global blocklist enforcement before any DNS routing rules.
        if !ctx.domain.is_empty() {
            let checker = self.domain_block_checker.read().clone();
            if let Some(check) = checker {
                if let Some(drop) = check(&ctx, &ctx.domain) {
                    if drop {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "DNS query dropped by global blocklist",
                        ));
                    }
                    return Ok(build_rcode_response(query, RCODE_REFUSED));
                }
            }
        }

        let mut query_opts = DnsQueryOptions::default();
        let mut evaluated: HashMap<String, DnsMessage> = HashMap::new();
        let clash_mode = self.clash_mode.read().clone();
        let rs_resolver = self.rule_sets.read().clone();

        // Snapshot rule actions in order without holding RwLock across `.await`
        let matched_actions: Vec<DNSRuleAction> = {
            let st = self.state.read();
            let mut actions = Vec::new();
            for rule in &st.rules {
                if rule.matches(&ctx, &clash_mode, rs_resolver.as_ref(), &evaluated) {
                    actions.push(rule.action().clone());
                } else if rule.action().effective_action() == RULE_ACTION_RESPOND
                    || rule
                        .matches_needs_evaluated()
                {
                    // Keep rules depending on `evaluate` so we can re-check them dynamically below
                }
            }
            let _ = actions;
            Vec::new()
        };
        let _ = matched_actions;

        let rule_count = self.state.read().rules.len();
        for idx in 0..rule_count {
            let maybe_action = {
                let st = self.state.read();
                let Some(rule) = st.rules.get(idx) else {
                    break;
                };
                if rule.matches(&ctx, &clash_mode, rs_resolver.as_ref(), &evaluated) {
                    Some(rule.action().clone())
                } else {
                    None
                }
            };
            let Some(action) = maybe_action else {
                continue;
            };

            match action.effective_action() {
                RULE_ACTION_ROUTE_OPTIONS => {
                    Self::apply_route_options(&mut query_opts, &action.route.options);
                }
                RULE_ACTION_REJECT => {
                    if action.reject.effective_method() == REJECT_METHOD_DROP {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "DNS query dropped by reject rule",
                        ));
                    }
                    return Ok(build_rcode_response(query, RCODE_REFUSED));
                }
                RULE_ACTION_PREDEFINED => {
                    return Ok(build_predefined_response(query, &action.predefined));
                }
                RULE_ACTION_EVALUATE => {
                    let mut eval_opts = query_opts.clone();
                    Self::apply_route_options(&mut eval_opts, &action.route.options);
                    if self.is_ipv6_suppressed_for_outbound(
                        &action.route.options.ipv6_by_outbound,
                        ctx.query_type,
                    ) {
                        let empty = build_rcode_response(query, RCODE_NOERROR);
                        evaluated.insert(action.tag.clone(), empty);
                        continue;
                    }
                    let tr = self.resolve_transport(&action.route.server)?;
                    match self.client.exchange(cancel, &tr, query, &eval_opts).await {
                        Ok(resp) => {
                            evaluated.insert(action.tag.clone(), resp);
                        }
                        Err(e) => {
                            let switch_or_cancel = cancel.is_cancelled()
                                || matches!(
                                    e.kind(),
                                    io::ErrorKind::ConnectionAborted | io::ErrorKind::Interrupted
                                );
                            if action.route.options.bypass_if_failed && !switch_or_cancel {
                                self.logger.debug(format!(
                                    "DNS evaluate rule server {:?} failed with bypass_if_failed: {e}",
                                    action.route.server
                                ));
                                continue;
                            }
                            return Err(e);
                        }
                    }
                }
                RULE_ACTION_RESPOND => {
                    if let Some(resp) = if !action.tag.is_empty() {
                        evaluated.get(&action.tag).cloned()
                    } else {
                        evaluated.values().last().cloned()
                    } {
                        self.record_reverse_mapping(&resp);
                        return Ok(resp);
                    }
                }
                RULE_ACTION_ROUTE => {
                    let mut route_opts = query_opts.clone();
                    Self::apply_route_options(&mut route_opts, &action.route.options);
                    if self.is_ipv6_suppressed_for_outbound(
                        &action.route.options.ipv6_by_outbound,
                        ctx.query_type,
                    ) {
                        return Ok(build_rcode_response(query, RCODE_NOERROR));
                    }
                    let tr = match self.resolve_transport(&action.route.server) {
                        Ok(t) => t,
                        Err(e) if action.route.options.bypass_if_failed => {
                            self.logger.debug(format!(
                                "DNS route server {:?} missing with bypass_if_failed: {e}",
                                action.route.server
                            ));
                            continue;
                        }
                        Err(e) => return Err(e),
                    };
                    match self.client.exchange(cancel, &tr, query, &route_opts).await {
                        Ok(resp) => {
                            if action.route.options.bypass_if_failed
                                && (resp.rcode == RCODE_SERVFAIL || resp.rcode == RCODE_REFUSED)
                            {
                                self.logger.debug(format!(
                                    "DNS route server {:?} returned rcode {} with bypass_if_failed; falling through",
                                    action.route.server, resp.rcode
                                ));
                                continue;
                            }
                            self.record_reverse_mapping(&resp);
                            return Ok(resp);
                        }
                        Err(e) => {
                            let switch_or_cancel = cancel.is_cancelled()
                                || matches!(
                                    e.kind(),
                                    io::ErrorKind::ConnectionAborted | io::ErrorKind::Interrupted
                                );
                            if action.route.options.bypass_if_failed && !switch_or_cancel {
                                self.logger.debug(format!(
                                    "DNS route server {:?} failed with bypass_if_failed: {e}",
                                    action.route.server
                                ));
                                continue;
                            }
                            return Err(e);
                        }
                    }
                }
                _ => {}
            }
        }

        let final_tag = self.state.read().final_server.clone();
        let tr = self.resolve_transport(&final_tag)?;
        let resp = self.client.exchange(cancel, &tr, query, &query_opts).await?;
        self.record_reverse_mapping(&resp);
        Ok(resp)
    }

    pub async fn exchange_wire(
        &self,
        cancel: &CancelToken,
        wire_query: &[u8],
        ctx: InboundContext,
    ) -> io::Result<Vec<u8>> {
        let query = DnsMessage::decode(wire_query)?;
        let resp = self.exchange(cancel, &query, ctx).await?;
        Ok(resp.encode())
    }

    pub async fn lookup(
        &self,
        cancel: &CancelToken,
        domain: &str,
        mut ctx: InboundContext,
        strategy_override: Option<DomainStrategy>,
    ) -> io::Result<Vec<IpAddr>> {
        if let Ok(ip) = domain.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        ctx.domain = normalize_fqdn(domain);
        let strategy = strategy_override.unwrap_or_else(|| self.client.default_strategy());
        match strategy {
            DomainStrategy::IPv4Only => {
                let m = self
                    .exchange(cancel, &DnsMessage::new_query(domain, QTYPE_A), ctx)
                    .await?;
                Ok(m.answer_ips().into_iter().filter(IpAddr::is_ipv4).collect())
            }
            DomainStrategy::IPv6Only => {
                let m = self
                    .exchange(cancel, &DnsMessage::new_query(domain, QTYPE_AAAA), ctx)
                    .await?;
                Ok(m.answer_ips().into_iter().filter(IpAddr::is_ipv6).collect())
            }
            DomainStrategy::AsIs | DomainStrategy::PreferIPv4 | DomainStrategy::PreferIPv6 => {
                let q4 = DnsMessage::new_query(domain, QTYPE_A);
                let q6 = DnsMessage::new_query(domain, QTYPE_AAAA);
                let ctx4 = ctx.clone();
                let (r4, r6) = tokio::join!(
                    self.exchange(cancel, &q4, ctx4),
                    self.exchange(cancel, &q6, ctx),
                );
                let mut v4 = Vec::new();
                let mut v6 = Vec::new();
                let mut last_err = None;
                match r4 {
                    Ok(m) => v4.extend(m.answer_ips().into_iter().filter(IpAddr::is_ipv4)),
                    Err(e) => last_err = Some(e),
                }
                match r6 {
                    Ok(m) => v6.extend(m.answer_ips().into_iter().filter(IpAddr::is_ipv6)),
                    Err(e) => {
                        if last_err.is_none() {
                            last_err = Some(e);
                        }
                    }
                }
                let mut out = Vec::with_capacity(v4.len() + v6.len());
                if strategy == DomainStrategy::PreferIPv6 {
                    out.extend(v6);
                    out.extend(v4);
                } else {
                    out.extend(v4);
                    out.extend(v6);
                }
                if out.is_empty() {
                    if let Some(e) = last_err {
                        return Err(e);
                    }
                }
                Ok(out)
            }
        }
    }
}

impl CompiledDnsRule {
    fn matches_needs_evaluated(&self) -> bool {
        match self {
            Self::Default { raw, .. } => raw.match_response.as_ref().is_some_and(|m| m.enabled),
            Self::Logical { subrules, .. } => subrules.iter().any(Self::matches_needs_evaluated),
        }
    }
}

#[async_trait]
impl Lifecycle for DnsRouter {
    async fn start_stage(&self, stage: StartStage, cancel: &CancelToken) -> io::Result<()> {
        for tr in self.registry.transports() {
            tr.start_stage(stage, cancel).await?;
        }
        Ok(())
    }

    async fn close(&self) -> io::Result<()> {
        for tr in self.registry.transports() {
            let _ = tr.close().await;
        }
        Ok(())
    }
}

fn build_predefined_response(query: &DnsMessage, pred: &DNSRouteActionPredefined) -> DnsMessage {
    let rcode = match &pred.rcode {
        Some(serde_json::Value::Number(n)) => n.as_u64().unwrap_or(0) as u8,
        Some(serde_json::Value::String(s)) => match s.trim().to_ascii_uppercase().as_str() {
            "" | "NOERROR" => RCODE_NOERROR,
            "FORMERR" => RCODE_FORMERR,
            "SERVFAIL" => RCODE_SERVFAIL,
            "NXDOMAIN" => RCODE_NXDOMAIN,
            "NOTIMP" => RCODE_NOTIMP,
            "REFUSED" => RCODE_REFUSED,
            _ => RCODE_NOERROR,
        },
        _ => RCODE_NOERROR,
    };
    let mut msg = build_rcode_response(query, rcode);
    let qname = query
        .questions
        .first()
        .map(|q| q.name.clone())
        .unwrap_or_default();
    for line in pred.answer.iter() {
        if let Some(rec) = parse_predefined_rr(&qname, line) {
            msg.answers.push(rec);
        }
    }
    msg
}

fn parse_predefined_rr(default_name: &str, line: &str) -> Option<DnsRecord> {
    let trimmed = line.trim();
    if let Ok(v4) = trimmed.parse::<Ipv4Addr>() {
        return Some(DnsRecord {
            name: default_name.to_string(),
            rtype: QTYPE_A,
            rclass: 1,
            ttl: DEFAULT_DNS_TTL,
            rdata: DnsRdata::A(v4),
        });
    }
    if let Ok(v6) = trimmed.parse::<Ipv6Addr>() {
        return Some(DnsRecord {
            name: default_name.to_string(),
            rtype: QTYPE_AAAA,
            rclass: 1,
            ttl: DEFAULT_DNS_TTL,
            rdata: DnsRdata::AAAA(v6),
        });
    }
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    if tokens.len() >= 4 {
        let name = normalize_fqdn(tokens[0]);
        let rtype_str = tokens[tokens.len() - 2].to_ascii_uppercase();
        let val = tokens[tokens.len() - 1];
        match rtype_str.as_str() {
            "A" => {
                if let Ok(v4) = val.parse::<Ipv4Addr>() {
                    return Some(DnsRecord {
                        name,
                        rtype: QTYPE_A,
                        rclass: 1,
                        ttl: DEFAULT_DNS_TTL,
                        rdata: DnsRdata::A(v4),
                    });
                }
            }
            "AAAA" => {
                if let Ok(v6) = val.parse::<Ipv6Addr>() {
                    return Some(DnsRecord {
                        name,
                        rtype: QTYPE_AAAA,
                        rclass: 1,
                        ttl: DEFAULT_DNS_TTL,
                        rdata: DnsRdata::AAAA(v6),
                    });
                }
            }
            "CNAME" => {
                return Some(DnsRecord {
                    name,
                    rtype: QTYPE_CNAME,
                    rclass: 1,
                    ttl: DEFAULT_DNS_TTL,
                    rdata: DnsRdata::Cname(normalize_fqdn(val)),
                });
            }
            _ => {}
        }
    }
    None
}

fn extract_pure_domain_matchers(rule: &DNSRule) -> Option<(Vec<String>, Vec<String>)> {
    let DNSRule::Default { rule: raw, .. } = rule else {
        return None;
    };
    if raw.invert || (raw.domain.is_empty() && raw.domain_suffix.is_empty()) {
        return None;
    }
    let mut stripped = (**raw).clone();
    stripped.domain = Default::default();
    stripped.domain_suffix = Default::default();
    if stripped != RawDefaultDNSRule::default() {
        return None;
    }
    let exact = raw
        .domain
        .iter()
        .map(|d| normalize_fqdn(d))
        .filter(|d| !d.is_empty())
        .collect();
    let suffix = raw
        .domain_suffix
        .iter()
        .map(|d| normalize_fqdn(d.trim_start_matches('.')))
        .filter(|d| !d.is_empty())
        .collect();
    Some((exact, suffix))
}

/// Computes the exact set of `(exact_domains, suffix_domains)` affected by a DNS rule slice edit.
/// Returns `None` if any added, removed, or reordered rule uses non-domain matchers so callers can
/// safely fall back to clearing the full cache.
fn diff_pure_domain_dns_rules(
    old_rules: &[DNSRule],
    new_rules: &[DNSRule],
) -> Option<(Vec<String>, Vec<String>)> {
    let mut prefix = 0usize;
    let min_len = old_rules.len().min(new_rules.len());
    while prefix < min_len && old_rules[prefix] == new_rules[prefix] {
        prefix += 1;
    }
    let mut suffix = 0usize;
    while suffix < (min_len - prefix)
        && old_rules[old_rules.len() - 1 - suffix] == new_rules[new_rules.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let old_changed = &old_rules[prefix..old_rules.len() - suffix];
    let new_changed = &new_rules[prefix..new_rules.len() - suffix];
    let mut exact = Vec::new();
    let mut suffixes = Vec::new();
    for rule in old_changed.iter().chain(new_changed.iter()) {
        let (e, s) = extract_pure_domain_matchers(rule)?;
        exact.extend(e);
        suffixes.extend(s);
    }
    Some((exact, suffixes))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use sing_box_common::log::ObservableLogFactory;
    use sing_box_option::MonitoringOptions;

    use super::*;

    type MockDnsHandler = Box<dyn Fn(&DnsMessage) -> io::Result<DnsMessage> + Send + Sync>;

    struct MockDnsServer {
        tag: String,
        calls: AtomicUsize,
        handler: MockDnsHandler,
    }

    #[async_trait]
    impl Lifecycle for MockDnsServer {}

    #[async_trait]
    impl DnsTransport for MockDnsServer {
        fn transport_type(&self) -> &str {
            "udp"
        }

        fn tag(&self) -> &str {
            &self.tag
        }

        async fn exchange(&self, _cancel: &CancelToken, wire_query: &[u8]) -> io::Result<Vec<u8>> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            let q = DnsMessage::decode(wire_query)?;
            let resp = (self.handler)(&q)?;
            Ok(resp.encode())
        }
    }

    #[test]
    fn test_h_dns_wire_roundtrip_and_edns0_ecs() {
        let mut q = DnsMessage::new_query("Example.COM.", QTYPE_A);
        inject_edns0_client_subnet(&mut q, "203.0.113.0/24".parse().unwrap());
        let encoded = q.encode();
        let decoded = DnsMessage::decode(&encoded).expect("decode query");
        assert_eq!(decoded.questions[0].name, "example.com");
        assert_eq!(decoded.questions[0].qtype, QTYPE_A);
        assert_eq!(decoded.additionals.len(), 1);
        assert_eq!(decoded.additionals[0].rtype, QTYPE_OPT);

        let resp = build_fixed_response(&decoded, &[IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))], 120);
        let decoded_resp = DnsMessage::decode(&resp.encode()).expect("decode resp");
        assert_eq!(
            decoded_resp.answer_ips(),
            vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]
        );
        assert_eq!(decoded_resp.min_ttl(300), 120);
    }

    #[tokio::test]
    async fn test_h_hosts_and_sslip_io_v4_v6() {
        let mut predefined = std::collections::BTreeMap::new();
        predefined.insert(
            "api.internal".to_string(),
            vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 42))].into(),
        );
        let hosts = HostsDnsTransport::from_options(
            "hosts".into(),
            &sing_box_option::dns::HostsDNSServerOptions {
                path: Vec::<String>::new().into(),
                predefined,
            },
        )
        .unwrap();

        let tok = CancelToken::new();
        let r1 = DnsMessage::decode(
            &hosts
                .exchange(&tok, &DnsMessage::new_query("api.internal", QTYPE_A).encode())
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(r1.answer_ips(), vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 42))]);

        // Hiddify sslip.io IPv4 & IPv6 synthesis
        let r_v4 = DnsMessage::decode(
            &hosts
                .exchange(
                    &tok,
                    &DnsMessage::new_query("edge.198-51-100-7.sslip.io", QTYPE_A).encode(),
                )
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            r_v4.answer_ips(),
            vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))]
        );

        let r_v6 = DnsMessage::decode(
            &hosts
                .exchange(
                    &tok,
                    &DnsMessage::new_query("2001-db8--1.sslip.io", QTYPE_AAAA).encode(),
                )
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            r_v6.answer_ips(),
            vec![IpAddr::V6("2001:db8::1".parse().unwrap())]
        );
    }

    #[tokio::test]
    async fn test_h_fakeip_bidirectional_pool() {
        let pool = Arc::new(FakeIpPool::from_options(
            &sing_box_option::dns::FakeIPDNSServerOptions::default(),
        ));
        let ip1 = pool.allocate_v4("service.example.org");
        let ip1_again = pool.allocate_v4("SERVICE.EXAMPLE.ORG.");
        assert_eq!(ip1, ip1_again);
        assert!(pool.is_fake_ip(IpAddr::V4(ip1)));
        assert_eq!(
            pool.lookup_domain(IpAddr::V4(ip1)).as_deref(),
            Some("service.example.org")
        );

        let ip6 = pool.allocate_v6("service.example.org");
        assert!(pool.is_fake_ip(IpAddr::V6(ip6)));
        assert_eq!(
            pool.lookup_domain(IpAddr::V6(ip6)).as_deref(),
            Some("service.example.org")
        );
    }

    #[tokio::test]
    async fn test_h_group_dns_modes_and_ignore_ranges() {
        let registry = Arc::new(DnsTransportRegistry::new());

        // Poisoned server returns CNAME + 10.10.34.35 (inside ignored `10.10.34.0/24`)
        let poisoned = Arc::new(MockDnsServer {
            tag: "poisoned".into(),
            calls: AtomicUsize::new(0),
            handler: Box::new(|q| {
                let mut m = build_rcode_response(q, RCODE_NOERROR);
                m.answers.push(DnsRecord {
                    name: q.questions[0].name.clone(),
                    rtype: QTYPE_CNAME,
                    rclass: 1,
                    ttl: 60,
                    rdata: DnsRdata::Cname("cdn.example.net".into()),
                });
                m.answers.push(DnsRecord {
                    name: "cdn.example.net".into(),
                    rtype: QTYPE_A,
                    rclass: 1,
                    ttl: 60,
                    rdata: DnsRdata::A(Ipv4Addr::new(10, 10, 34, 35)),
                });
                Ok(m)
            }),
        });

        let clean = Arc::new(MockDnsServer {
            tag: "clean".into(),
            calls: AtomicUsize::new(0),
            handler: Box::new(|q| {
                Ok(build_fixed_response(
                    q,
                    &[IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))],
                    120,
                ))
            }),
        });

        registry.register(poisoned.clone());
        registry.register(clean.clone());

        let log_factory =
            ObservableLogFactory::new_in_memory(sing_box_common::log::LogLevel::Warn);
        for mode in ["parallel", "sequential", "stable", "fastest"] {
            let grp = GroupDnsTransport::from_group_options(
                "group".into(),
                format!("grp-{mode}"),
                &sing_box_option::dns::GroupDNSServerOptions {
                    servers: vec!["poisoned".into(), "clean".into()],
                    mode: mode.into(),
                    ignore_ranges: vec!["10.10.34.0/24".parse().unwrap()],
                    ..Default::default()
                },
                Arc::clone(&registry),
                log_factory.logger("dns"),
            )
            .unwrap();

            let tok = CancelToken::new();
            grp.start_stage(StartStage::Start, &tok).await.unwrap();
            let raw = grp
                .exchange(&tok, &DnsMessage::new_query("example.net", QTYPE_A).encode())
                .await
                .unwrap();
            let decoded = DnsMessage::decode(&raw).unwrap();
            assert_eq!(
                decoded.answer_ips(),
                vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))],
                "mode {mode} must reject lonely CNAME after ignore_ranges filter and pick clean"
            );
        }
    }

    #[test]
    fn test_h_sdns_stamp_validation() {
        // Valid AdGuard DNSCrypt stamp
        let valid_dnscrypt = "sdns://AQMAAAAAAAAAETk0LjE0MC4xNC4xNDo1NDQzINErR_JS3PLCu_iZEIbq95zkSV2LFsigxDIuUso_OQhzIjIuZG5zY3J5cHQuZGVmYXVsdC5uczEuYWRndWFyZC5jb20";
        let ok = SdnsTransport::from_options(
            "adguard-sdns".into(),
            &sing_box_option::dns::SDNSDNSServerOptions {
                stamp: valid_dnscrypt.into(),
                ..Default::default()
            },
            None,
        );
        assert!(ok.is_ok(), "expected DNSCrypt stamp to succeed: {:?}", ok.err());

        // Plain DoH stamp (`sdns://Ag...`) must be rejected with clear server-type hint
        let doh_stamp = "sdns://AgcAAAAAAAAABzEuMS4xLjEAEmRucy5jbG91ZGZsYXJlLmNvbQovZG5zLXF1ZXJ5";
        let err = SdnsTransport::from_options(
            "cf-doh".into(),
            &sing_box_option::dns::SDNSDNSServerOptions {
                stamp: doh_stamp.into(),
                ..Default::default()
            },
            None,
        )
        .err()
        .expect("DoH stamp must be rejected by sdns transport");
        assert!(err.contains("only DNSCrypt stamps are supported"));
    }

    #[tokio::test]
    async fn test_h_dns_router_bypass_if_failed_and_ipv6_by_outbound() {
        let mut mon_opts = MonitoringOptions::default();
        mon_opts.ipv6_declared.insert("v4-only-proxy".into(), false);
        let mon = MonitoringHub::new(Some(&mon_opts), false);

        let dns_json = r#"{
            "servers": [
                {
                    "type": "hosts",
                    "tag": "fallback-hosts",
                    "predefined": {
                        "target.example": ["203.0.113.99"]
                    }
                }
            ],
            "rules": [
                {
                    "domain": ["target.example"],
                    "server": "broken-primary",
                    "bypass_if_failed": true,
                    "ipv6_by_outbound": "v4-only-proxy"
                }
            ],
            "final": "fallback-hosts",
            "reverse_mapping": true
        }"#;
        let opts: DNSOptions = serde_json::from_str(dns_json).expect("parse DNSOptions");
        let log_factory =
            ObservableLogFactory::new_in_memory(sing_box_common::log::LogLevel::Warn);
        let router = DnsRouter::from_options(&opts, None, Some(mon), log_factory.logger("dns"))
            .expect("build DnsRouter");

        // Register a failing primary server to verify `bypass_if_failed` falls through to `final`
        router.registry().register(Arc::new(MockDnsServer {
            tag: "broken-primary".into(),
            calls: AtomicUsize::new(0),
            handler: Box::new(|_| Err(io::Error::other("simulated upstream failure"))),
        }));

        let tok = CancelToken::new();

        // 1. AAAA query for `target.example` -> suppressed immediately by `ipv6_by_outbound` (`NOERROR`, 0 answers)
        let resp_aaaa = router
            .exchange(
                &tok,
                &DnsMessage::new_query("target.example", QTYPE_AAAA),
                InboundContext::default(),
            )
            .await
            .unwrap();
        assert_eq!(resp_aaaa.rcode, RCODE_NOERROR);
        assert!(resp_aaaa.answers.is_empty());

        // 2. A query -> `broken-primary` fails, `bypass_if_failed` falls through to `fallback-hosts`!
        let ips = router
            .lookup(
                &tok,
                "target.example",
                InboundContext::default(),
                Some(DomainStrategy::IPv4Only),
            )
            .await
            .unwrap();
        let expected_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99));
        assert_eq!(ips, vec![expected_ip]);
        assert_eq!(
            router.lookup_reverse_mapping(expected_ip).as_deref(),
            Some("target.example")
        );
    }

    #[tokio::test]
    async fn test_dns_domain_suffix_leading_dot_matches_subdomains_only() {
        let dns_json = r#"{
            "servers": [
                {
                    "type": "hosts",
                    "tag": "hosts-ok",
                    "predefined": {
                        "blocked.test": ["203.0.113.10"],
                        "sub.blocked.test": ["203.0.113.11"],
                        "allblocked.test": ["203.0.113.12"],
                        "sub.allblocked.test": ["203.0.113.13"]
                    }
                }
            ],
            "rules": [
                {
                    "domain_suffix": [".blocked.test"],
                    "action": "predefined",
                    "rcode": "REFUSED"
                },
                {
                    "domain_suffix": ["allblocked.test"],
                    "action": "predefined",
                    "rcode": "REFUSED"
                }
            ],
            "final": "hosts-ok"
        }"#;
        let opts: DNSOptions = serde_json::from_str(dns_json).unwrap();
        let log_factory =
            ObservableLogFactory::new_in_memory(sing_box_common::log::LogLevel::Warn);
        let router = DnsRouter::from_options(&opts, None, None, log_factory.logger("dns")).unwrap();
        let tok = CancelToken::new();

        // `.blocked.test` blocks subdomains ONLY, not apex `blocked.test`
        let sub_resp = router
            .exchange(
                &tok,
                &DnsMessage::new_query("sub.blocked.test", QTYPE_A),
                InboundContext::default(),
            )
            .await
            .unwrap();
        assert_eq!(sub_resp.rcode, RCODE_REFUSED);

        let apex_resp = router
            .exchange(
                &tok,
                &DnsMessage::new_query("blocked.test", QTYPE_A),
                InboundContext::default(),
            )
            .await
            .unwrap();
        assert_eq!(apex_resp.rcode, RCODE_NOERROR);
        assert_eq!(apex_resp.answers.len(), 1);

        // Bare `allblocked.test` blocks BOTH apex and subdomains
        let all_apex = router
            .exchange(
                &tok,
                &DnsMessage::new_query("allblocked.test", QTYPE_A),
                InboundContext::default(),
            )
            .await
            .unwrap();
        assert_eq!(all_apex.rcode, RCODE_REFUSED);

        let all_sub = router
            .exchange(
                &tok,
                &DnsMessage::new_query("sub.allblocked.test", QTYPE_A),
                InboundContext::default(),
            )
            .await
            .unwrap();
        assert_eq!(all_sub.rcode, RCODE_REFUSED);
    }

    #[tokio::test]
    async fn lru_eviction_preserves_hot_domain_and_evicts_least_recently_used() {
        let server = Arc::new(MockDnsServer {
            tag: "upstream".to_string(),
            calls: AtomicUsize::new(0),
            handler: Box::new(|q| {
                Ok(build_fixed_response(
                    q,
                    &[IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))],
                    300,
                ))
            }),
        });
        let transport: Arc<dyn DnsTransport> = server.clone();

        let client = DnsClient::new(DNSClientOptions {
            cache_capacity: 2,
            ..Default::default()
        });
        let tok = CancelToken::new();
        let opts = DnsQueryOptions::default();

        // Populate a.test then b.test (cache full at 2).
        let _ = client
            .exchange(&tok, &transport, &DnsMessage::new_query("a.test", QTYPE_A), &opts)
            .await
            .unwrap();
        let _ = client
            .exchange(&tok, &transport, &DnsMessage::new_query("b.test", QTYPE_A), &opts)
            .await
            .unwrap();
        assert_eq!(server.calls.load(Ordering::Relaxed), 2);

        // Touch a.test so b.test becomes the least-recently-used entry.
        let _ = client
            .exchange(&tok, &transport, &DnsMessage::new_query("a.test", QTYPE_A), &opts)
            .await
            .unwrap();
        assert_eq!(server.calls.load(Ordering::Relaxed), 2);

        // Inserting c.test MUST evict b.test, NOT hot a.test.
        let _ = client
            .exchange(&tok, &transport, &DnsMessage::new_query("c.test", QTYPE_A), &opts)
            .await
            .unwrap();
        assert_eq!(server.calls.load(Ordering::Relaxed), 3);

        let _ = client
            .exchange(&tok, &transport, &DnsMessage::new_query("a.test", QTYPE_A), &opts)
            .await
            .unwrap();
        assert_eq!(
            server.calls.load(Ordering::Relaxed),
            3,
            "hot domain a.test must remain cached"
        );

        let _ = client
            .exchange(&tok, &transport, &DnsMessage::new_query("b.test", QTYPE_A), &opts)
            .await
            .unwrap();
        assert_eq!(
            server.calls.load(Ordering::Relaxed),
            4,
            "cold domain b.test must have been evicted"
        );
    }

    #[tokio::test]
    async fn hot_reload_rules_only_invalidates_changed_domains_without_flushing_unrelated_cache() {
        let dns_json_before = r#"{
            "servers": [
                {
                    "type": "hosts",
                    "tag": "hosts-main",
                    "predefined": {
                        "keep.test": "203.0.113.10",
                        "target.test": "203.0.113.20"
                    }
                }
            ],
            "rules": [],
            "final": "hosts-main"
        }"#;
        let opts_before: DNSOptions = serde_json::from_str(dns_json_before).unwrap();
        let log_factory =
            ObservableLogFactory::new_in_memory(sing_box_common::log::LogLevel::Warn);
        let router =
            DnsRouter::from_options(&opts_before, None, None, log_factory.logger("dns")).unwrap();
        let tok = CancelToken::new();

        // Warm both keep.test and target.test into DnsClient cache.
        let _ = router
            .exchange(&tok, &DnsMessage::new_query("keep.test", QTYPE_A), InboundContext::default())
            .await
            .unwrap();
        let _ = router
            .exchange(&tok, &DnsMessage::new_query("target.test", QTYPE_A), InboundContext::default())
            .await
            .unwrap();
        assert_eq!(router.peek_cached_ips("keep.test").len(), 1);
        assert_eq!(router.peek_cached_ips("target.test").len(), 1);

        // Add a pure domain_suffix rule for target.test -> only target.test should be evicted.
        let dns_json_after = r#"{
            "servers": [
                {
                    "type": "hosts",
                    "tag": "hosts-main",
                    "predefined": {
                        "keep.test": "203.0.113.10",
                        "target.test": "203.0.113.20"
                    }
                }
            ],
            "rules": [
                {
                    "domain_suffix": ["target.test"],
                    "action": "predefined",
                    "rcode": "REFUSED"
                }
            ],
            "final": "hosts-main"
        }"#;
        let opts_after: DNSOptions = serde_json::from_str(dns_json_after).unwrap();
        router
            .hot_reload_rules_only(&opts_after, &opts_before.rules)
            .unwrap();

        assert_eq!(
            router.peek_cached_ips("keep.test").len(),
            1,
            "unrelated cached domain must survive pure-domain rule reload"
        );
        assert!(
            router.peek_cached_ips("target.test").is_empty(),
            "changed domain must be evicted immediately"
        );
    }

    #[tokio::test]
    async fn persisted_dns_cache_roundtrip_restores_live_entries_without_upstream_query() {
        let server = Arc::new(MockDnsServer {
            tag: "upstream".to_string(),
            calls: AtomicUsize::new(0),
            handler: Box::new(|q| {
                Ok(build_fixed_response(
                    q,
                    &[IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))],
                    300,
                ))
            }),
        });
        let transport: Arc<dyn DnsTransport> = server.clone();

        let client1 = DnsClient::new(DNSClientOptions::default());
        let tok = CancelToken::new();
        let opts = DnsQueryOptions::default();

        let _ = client1
            .exchange(&tok, &transport, &DnsMessage::new_query("persisted.test", QTYPE_A), &opts)
            .await
            .unwrap();
        assert!(client1.take_dirty());
        assert!(!client1.take_dirty());

        let snapshot = client1.export_persisted_entries();
        assert_eq!(snapshot.len(), 1);

        // Fresh DnsClient simulating app restart restores the entry and serves it in 0 upstream calls
        let client2 = DnsClient::new(DNSClientOptions::default());
        assert_eq!(client2.import_persisted_entries(&snapshot), 1);

        let resp = client2
            .exchange(&tok, &transport, &DnsMessage::new_query("persisted.test", QTYPE_A), &opts)
            .await
            .unwrap();
        assert_eq!(resp.answer_ips(), vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))]);
        assert_eq!(server.calls.load(Ordering::Relaxed), 1);
    }
}
