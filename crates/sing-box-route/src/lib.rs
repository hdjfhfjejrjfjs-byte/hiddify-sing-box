#![forbid(unsafe_code)]

pub mod blocklist;
pub mod ruleset;
pub mod sniffer;
pub mod tracker;

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::RwLock;
use regex::Regex;
use sing::{
    ArcPacketConn, BoxStream, CancelToken, PacketBuf, SocksHost, Socksaddr,
};
use sing_box_common::adapter::{
    ConnectionTracker, EndpointManager, InboundContext, Lifecycle, Outbound, OutboundManager,
    PreMatchAction, PreMatchResult, ProcessInfo, Router, RuleSet, StartStage,
};
use sing_box_common::dialer::{FinalMaskChain, build_system_dialer_with_hooks};
use sing_box_common::log::ContextLogger;
use sing_box_common::monitoring::MonitoringHub;
use sing_box_dns::{DnsRouter, normalize_fqdn};
use sing_box_option::badoption::DomainStrategy;
use sing_box_option::constant::{
    LOGICAL_TYPE_AND, LOGICAL_TYPE_OR, REJECT_METHOD_DROP, RULE_ACTION_BYPASS,
    RULE_ACTION_HIJACK_DNS, RULE_ACTION_REJECT, RULE_ACTION_RESOLVE, RULE_ACTION_ROUTE,
    RULE_ACTION_ROUTE_OPTIONS, RULE_ACTION_SNIFF, UDP_TIMEOUT,
};
use sing_box_option::protocol::DialerOptions;
use sing_box_option::route::{
    BlocklistOptions, RawDefaultRule, RawRouteOptionsActionOptions, RouteOptions, Rule, RuleAction,
};
use sing_box_option::tls::TLSFragmentOptions;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub use blocklist::{
    BlocklistEntrySnapshot, BlocklistMatch, BlocklistSnapshot, DynamicBlocklist,
};
pub use ruleset::{
    CompiledRuleSetBundle, ManagedRuleSet, compile_headless_rules, compile_plain_ruleset_to_srs,
    decompile_srs_to_plain_ruleset, load_ruleset_bytes, parse_port_range, prefixes_to_ip_range_set,
};
pub use sniffer::{
    PeekedStream, apply_sniff_outcome, sniff_packet_bytes, sniff_stream, sniff_stream_bytes,
};
pub use tracker::{
    BlockedAttemptSnapshot, ConnectionManager, ConnectionMetadataView, ConnectionSnapshot,
};

enum CompiledRouteRule {
    Default {
        raw: Box<RawDefaultRule>,
        domain_regexes: Vec<Regex>,
        process_path_regexes: Vec<Regex>,
        package_name_regexes: Vec<Regex>,
        src_port_ranges: Vec<(u16, u16)>,
        dst_port_ranges: Vec<(u16, u16)>,
        dst_ip_set: Option<hiddify_srs::ruleset_eval::IpRangeSet>,
        action: Box<RuleAction>,
    },
    Logical {
        is_and: bool,
        subrules: Vec<CompiledRouteRule>,
        invert: bool,
        action: Box<RuleAction>,
    },
}

impl CompiledRouteRule {
    fn compile(rule: &Rule) -> Result<Self, String> {
        match rule {
            Rule::Default { rule: raw, action } => {
                let mut domain_regexes = Vec::with_capacity(raw.domain_regex.len());
                for pat in raw.domain_regex.iter() {
                    domain_regexes.push(
                        Regex::new(pat)
                            .map_err(|e| format!("invalid route domain_regex {pat:?}: {e}"))?,
                    );
                }
                let mut process_path_regexes = Vec::with_capacity(raw.process_path_regex.len());
                for pat in raw.process_path_regex.iter() {
                    process_path_regexes.push(
                        Regex::new(pat).map_err(|e| {
                            format!("invalid route process_path_regex {pat:?}: {e}")
                        })?,
                    );
                }
                let mut package_name_regexes = Vec::with_capacity(raw.package_name_regex.len());
                for pat in raw.package_name_regex.iter() {
                    package_name_regexes.push(
                        Regex::new(pat).map_err(|e| {
                            format!("invalid route package_name_regex {pat:?}: {e}")
                        })?,
                    );
                }
                let mut src_port_ranges = Vec::with_capacity(raw.source_port_range.len());
                for pr in raw.source_port_range.iter() {
                    src_port_ranges.push(parse_port_range(pr)?);
                }
                let mut dst_port_ranges = Vec::with_capacity(raw.port_range.len());
                for pr in raw.port_range.iter() {
                    dst_port_ranges.push(parse_port_range(pr)?);
                }
                let dst_ip_set = if raw.ip_cidr.is_empty() {
                    None
                } else {
                    let nets: Vec<ipnet::IpNet> = raw.ip_cidr.iter().map(|p| p.0).collect();
                    Some(prefixes_to_ip_range_set(&nets))
                };
                Ok(Self::Default {
                    raw: raw.clone(),
                    domain_regexes,
                    process_path_regexes,
                    package_name_regexes,
                    src_port_ranges,
                    dst_port_ranges,
                    dst_ip_set,
                    action: action.clone(),
                })
            }
            Rule::Logical {
                mode,
                rules,
                invert,
                action,
            } => {
                let is_and = match mode.as_str() {
                    "" | LOGICAL_TYPE_AND => true,
                    LOGICAL_TYPE_OR => false,
                    other => return Err(format!("unknown logical route rule mode: {other}")),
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

    fn action(&self) -> &RuleAction {
        match self {
            Self::Default { action, .. } | Self::Logical { action, .. } => action,
        }
    }

    fn summary(&self, index: usize) -> String {
        let act = self.action().effective_action();
        if act == RULE_ACTION_ROUTE && !self.action().route.outbound.is_empty() {
            format!("rule[{index}]=>{}", self.action().route.outbound)
        } else {
            format!("rule[{index}]:{act}")
        }
    }

    fn matches(&self, router: &BoxRouter, ctx: &InboundContext, clash_mode: &str) -> bool {
        match self {
            Self::Default {
                raw,
                domain_regexes,
                process_path_regexes,
                package_name_regexes,
                src_port_ranges,
                dst_port_ranges,
                dst_ip_set,
                ..
            } => {
                let m = match_default_route_rule(
                    router,
                    raw,
                    domain_regexes,
                    process_path_regexes,
                    package_name_regexes,
                    src_port_ranges,
                    dst_port_ranges,
                    dst_ip_set.as_ref(),
                    ctx,
                    clash_mode,
                );
                if raw.invert { !m } else { m }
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
                        .all(|r| r.matches(router, ctx, clash_mode))
                } else {
                    subrules
                        .iter()
                        .any(|r| r.matches(router, ctx, clash_mode))
                };
                if *invert { !res } else { res }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn match_default_route_rule(
    router: &BoxRouter,
    raw: &RawDefaultRule,
    domain_regexes: &[Regex],
    process_path_regexes: &[Regex],
    package_name_regexes: &[Regex],
    src_port_ranges: &[(u16, u16)],
    dst_port_ranges: &[(u16, u16)],
    dst_ip_set: Option<&hiddify_srs::ruleset_eval::IpRangeSet>,
    ctx: &InboundContext,
    clash_mode: &str,
) -> bool {
    if !raw.inbound.is_empty() && !raw.inbound.contains(&ctx.inbound) {
        return false;
    }
    if raw.ip_version != 0 {
        let eff_ver = effective_ip_version(ctx);
        if i32::from(eff_ver) != raw.ip_version {
            return false;
        }
    }
    if !raw.ipv6_unavailable_via.is_empty() {
        if ctx.ipv6_route_lookahead {
            return false;
        }
        if effective_ip_version(ctx) != 6 {
            return false;
        }
        if !router.is_ipv6_unavailable_via(&raw.ipv6_unavailable_via, ctx) {
            return false;
        }
    }
    if !raw.network.is_empty()
        && !raw
            .network
            .iter()
            .any(|n| n.eq_ignore_ascii_case(&ctx.network))
    {
        return false;
    }
    if !raw.auth_user.is_empty() && !raw.auth_user.contains(&ctx.user) {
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
    if !raw.client.is_empty()
        && !raw
            .client
            .iter()
            .any(|c| ctx.client.to_ascii_lowercase().contains(&c.to_ascii_lowercase()))
    {
        return false;
    }
    if !raw.clash_mode.is_empty() && !raw.clash_mode.eq_ignore_ascii_case(clash_mode) {
        return false;
    }
    if !raw.tunnel_source.is_empty() && !raw.tunnel_source.contains(&ctx.tunnel_source) {
        return false;
    }
    if !raw.tunnel_destination.is_empty()
        && !raw.tunnel_destination.contains(&ctx.tunnel_destination)
    {
        return false;
    }

    let domain = normalize_fqdn(ctx.effective_domain());
    let has_dom = !raw.domain.is_empty()
        || !raw.domain_suffix.is_empty()
        || !raw.domain_keyword.is_empty()
        || !domain_regexes.is_empty();
    if has_dom {
        if domain.is_empty() {
            return false;
        }
        let mut ok = raw.domain.iter().any(|d| normalize_fqdn(d) == domain);
        if !ok {
            ok = raw
                .domain_suffix
                .iter()
                .any(|suf| domain_suffix_matches(&domain, suf));
        }
        if !ok {
            ok = raw
                .domain_keyword
                .iter()
                .any(|kw| domain.contains(&kw.to_ascii_lowercase()));
        }
        if !ok {
            ok = domain_regexes.iter().any(|re| re.is_match(&domain));
        }
        if !ok {
            return false;
        }
    }

    if !raw.source_ip_cidr.is_empty() {
        let Some(sa) = ctx.source.socket_addr() else {
            return false;
        };
        if !raw.source_ip_cidr.iter().any(|p| p.0.contains(&sa.ip())) {
            return false;
        }
    }
    if raw.source_ip_is_private {
        let Some(sa) = ctx.source.socket_addr() else {
            return false;
        };
        if !is_private_ip(sa.ip()) {
            return false;
        }
    }

    let dst_ips = collect_dest_ips(ctx);
    if !raw.ip_cidr.is_empty() {
        let matched = if let Some(ip_set) = dst_ip_set {
            let set_has = |addr: IpAddr| match addr {
                IpAddr::V4(v4) => ip_set.contains_v4(u32::from(v4)),
                IpAddr::V6(v6) => ip_set.contains_v6(&v6.octets()),
            };
            dst_ips.iter().any(|&ip| {
                let norm = match ip {
                    IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
                    v4 => v4,
                };
                set_has(norm) || set_has(ip)
            })
        } else {
            dst_ips
                .iter()
                .any(|ip| raw.ip_cidr.iter().any(|p| p.0.contains(ip)))
        };
        if !matched {
            return false;
        }
    }
    if raw.ip_is_private && (dst_ips.is_empty() || !dst_ips.iter().copied().any(is_private_ip)) {
        return false;
    }

    let has_src_port = !raw.source_port.is_empty() || !src_port_ranges.is_empty();
    if has_src_port {
        let p = ctx.source.port;
        let hit = raw.source_port.contains(&p)
            || src_port_ranges.iter().any(|&(s, e)| p >= s && p <= e);
        if !hit {
            return false;
        }
    }
    let has_dst_port = !raw.port.is_empty() || !dst_port_ranges.is_empty();
    if has_dst_port {
        let p = ctx.destination.port;
        let hit = raw.port.contains(&p) || dst_port_ranges.iter().any(|&(s, e)| p >= s && p <= e);
        if !hit {
            return false;
        }
    }

    let has_proc = !raw.process_name.is_empty()
        || !raw.process_path.is_empty()
        || !process_path_regexes.is_empty()
        || !raw.package_name.is_empty()
        || !package_name_regexes.is_empty();
    if has_proc {
        let Some(ref pinfo) = ctx.process_info else {
            return false;
        };
        if !raw.process_name.is_empty() && !raw.process_name.contains(&pinfo.process_name) {
            return false;
        }
        if !raw.process_path.is_empty() && !raw.process_path.contains(&pinfo.process_path) {
            return false;
        }
        if !process_path_regexes.is_empty()
            && !process_path_regexes
                .iter()
                .any(|re| re.is_match(&pinfo.process_path))
        {
            return false;
        }
        if !raw.package_name.is_empty()
            && !pinfo
                .package_names
                .iter()
                .any(|pkg| raw.package_name.contains(pkg))
        {
            return false;
        }
        if !package_name_regexes.is_empty()
            && !pinfo
                .package_names
                .iter()
                .any(|pkg| package_name_regexes.iter().any(|re| re.is_match(pkg)))
        {
            return false;
        }
    }

    if !raw.preferred_by.is_empty() {
        let matched_pref = raw.preferred_by.iter().any(|tag| {
            let ob = router
                .outbound_manager
                .outbound(tag)
                .or_else(|| {
                    router
                        .endpoint_manager
                        .as_ref()
                        .and_then(|em| em.endpoint(tag).map(|e| e as Arc<dyn Outbound>))
                });
            let Some(ob) = ob else {
                return false;
            };
            if !domain.is_empty() && ob.preferred_domain(&domain) {
                return true;
            }
            dst_ips.iter().copied().any(|ip| ob.preferred_address(ip))
        });
        if !matched_pref {
            return false;
        }
    }

    if !raw.rule_set.is_empty() {
        let mut rs_ctx = ctx.clone();
        rs_ctx.ip_cidr_match_source =
            raw.rule_set_ip_cidr_match_source || raw.rule_set_ipcidr_match_source;
        let hit = raw
            .rule_set
            .iter()
            .any(|tag| router.rule_set(tag).is_some_and(|rs| rs.matches(&rs_ctx)));
        if !hit {
            return false;
        }
    }

    true
}

fn effective_ip_version(ctx: &InboundContext) -> u8 {
    if ctx.ip_version == 4 || ctx.ip_version == 6 {
        return ctx.ip_version;
    }
    match ctx.destination.host {
        SocksHost::Ipv4(_) => 4,
        SocksHost::Ipv6(_) => 6,
        _ => {
            if let Some(first) = ctx.destination_addresses.first() {
                if first.is_ipv6() { 6 } else { 4 }
            } else {
                0
            }
        }
    }
}

/// Matches `domain` against sing-box `domain_suffix` semantics:
/// - Leading `.` (`.example.com`): matches subdomains (`a.example.com`) only, NOT apex `example.com`.
/// - Bare suffix (`example.com`): matches apex `example.com` AND any subdomain (`a.example.com`).
pub fn domain_suffix_matches(domain: &str, suffix: &str) -> bool {
    let suf = suffix.trim().trim_end_matches('.').to_ascii_lowercase();
    if suf.is_empty() {
        return false;
    }
    if let Some(sub) = suf.strip_prefix('.') {
        !sub.is_empty() && domain.ends_with(&suf)
    } else {
        domain == suf || domain.ends_with(&format!(".{suf}"))
    }
}

fn collect_dest_ips(ctx: &InboundContext) -> Vec<IpAddr> {
    let mut out = Vec::with_capacity(ctx.destination_addresses.len() + 1);
    match ctx.destination.host {
        SocksHost::Ipv4(v4) => out.push(IpAddr::V4(v4)),
        SocksHost::Ipv6(v6) => out.push(IpAddr::V6(v6)),
        _ => {}
    }
    for &ip in &ctx.destination_addresses {
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    out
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

struct ActiveRuleSet {
    key: String,
    set: Arc<ManagedRuleSet>,
    cancel: CancelToken,
}

struct CompiledRouterState {
    state: RouterState,
    newly_added: Vec<(Arc<ManagedRuleSet>, CancelToken)>,
    stale_cancels: Vec<CancelToken>,
}

struct RouterState {
    rules: Vec<CompiledRouteRule>,
    rule_sets: HashMap<String, ActiveRuleSet>,
    final_outbound: String,
    ipv6_fallback: bool,
    find_process: bool,
}

#[derive(Clone)]
enum RouteDecision {
    Outbound(Arc<dyn Outbound>),
    Bypass,
    Reject { drop: bool },
    HijackDns,
}

/// Pure-Rust `BoxRouter` (`route.Router`) implementing rule matching, sniffing, FakeIP unmapping,
/// DNS hijacking, Hiddify `ipv6_unavailable_via`, Hiddify `route.ipv6_fallback`, dynamic global
/// blocklist enforcement, and connection tracking.
pub struct BoxRouter {
    state: RwLock<RouterState>,
    outbound_manager: Arc<dyn OutboundManager>,
    endpoint_manager: Option<Arc<dyn EndpointManager>>,
    dns_router: Arc<DnsRouter>,
    monitoring: Option<Arc<MonitoringHub>>,
    connection_manager: Arc<ConnectionManager>,
    blocklist: Arc<DynamicBlocklist>,
    trackers: RwLock<Vec<Arc<dyn ConnectionTracker>>>,
    clash_mode: RwLock<String>,
    bg_cancel: CancelToken,
    logger: ContextLogger,
}

impl BoxRouter {
    pub fn from_options(
        options: &RouteOptions,
        outbound_manager: Arc<dyn OutboundManager>,
        endpoint_manager: Option<Arc<dyn EndpointManager>>,
        dns_router: Arc<DnsRouter>,
        monitoring: Option<Arc<MonitoringHub>>,
        logger: ContextLogger,
    ) -> Result<Arc<Self>, String> {
        let bg_cancel = CancelToken::new();
        let compiled = Self::compile_state(
            options,
            None,
            &bg_cancel,
            Some(Arc::clone(&outbound_manager)),
            logger.clone(),
        )?;
        let state = compiled.state;
        let connection_manager = ConnectionManager::new();
        let blocklist = DynamicBlocklist::from_options(options.blocklist.as_ref());
        if let Some(ref bl_opts) = options.blocklist {
            dns_router.seed_domain_ip_mappings(&bl_opts.seed_domain_ips);
        }
        let trackers: Vec<Arc<dyn ConnectionTracker>> =
            vec![Arc::clone(&connection_manager) as Arc<dyn ConnectionTracker>];

        let router = Arc::new(Self {
            state: RwLock::new(state),
            outbound_manager,
            endpoint_manager,
            dns_router: Arc::clone(&dns_router),
            monitoring,
            connection_manager: Arc::clone(&connection_manager),
            blocklist: Arc::clone(&blocklist),
            trackers: RwLock::new(trackers),
            clash_mode: RwLock::new(String::new()),
            bg_cancel,
            logger,
        });

        // Wire DNS rule-set lookup to this router
        let weak_router = Arc::downgrade(&router);
        dns_router.set_rule_set_resolver(Arc::new(move |tag| {
            weak_router.upgrade().and_then(|r| r.rule_set(tag))
        }));

        // Wire highest-priority DNS domain blocklist enforcement + blocked-event recording
        let bl_for_dns = Arc::clone(&blocklist);
        let cm_for_dns = Arc::clone(&connection_manager);
        dns_router.set_domain_block_checker(Arc::new(move |ctx, domain| {
            let m = bl_for_dns.match_dns_domain(domain)?;
            cm_for_dns.record_blocked(ctx, "blocklist-dns", &m.matched_value, m.drop);
            Some(m.drop)
        }));

        Ok(router)
    }

    fn compile_state(
        options: &RouteOptions,
        prev_rule_sets: Option<&HashMap<String, ActiveRuleSet>>,
        bg_cancel: &CancelToken,
        outbound_manager: Option<Arc<dyn OutboundManager>>,
        logger: ContextLogger,
    ) -> Result<CompiledRouterState, String> {
        let mut rule_sets = HashMap::new();
        let mut newly_added = Vec::new();
        for rs_opt in &options.rule_set {
            let opt_key = serde_json::to_string(rs_opt).unwrap_or_default();
            let expanded = ManagedRuleSet::expand_from_options(
                rs_opt,
                outbound_manager.clone(),
                logger.clone(),
            )?;
            for managed in expanded {
                let tag = managed.name().to_string();
                let entry_key = format!("{tag}:{opt_key}");
                if let Some(prev) = prev_rule_sets.and_then(|m| m.get(&tag)) {
                    if prev.key == entry_key {
                        rule_sets.insert(
                            tag,
                            ActiveRuleSet {
                                key: prev.key.clone(),
                                set: Arc::clone(&prev.set),
                                cancel: prev.cancel.clone(),
                            },
                        );
                        continue;
                    }
                }
                let cancel = bg_cancel.child();
                newly_added.push((Arc::clone(&managed), cancel.clone()));
                rule_sets.insert(
                    tag,
                    ActiveRuleSet {
                        key: entry_key,
                        set: managed,
                        cancel,
                    },
                );
            }
        }
        let mut stale_cancels = Vec::new();
        if let Some(prev_map) = prev_rule_sets {
            for (tag, prev) in prev_map {
                let kept = rule_sets
                    .get(tag)
                    .is_some_and(|cur| cur.key == prev.key);
                if !kept {
                    stale_cancels.push(prev.cancel.clone());
                }
            }
        }
        let mut rules = Vec::with_capacity(options.rules.len());
        for r in &options.rules {
            rules.push(CompiledRouteRule::compile(r)?);
        }
        Ok(CompiledRouterState {
            state: RouterState {
                rules,
                rule_sets,
                final_outbound: options.final_outbound.clone(),
                ipv6_fallback: options.ipv6_fallback,
                find_process: options.find_process,
            },
            newly_added,
            stale_cancels,
        })
    }

    pub fn hot_reload(&self, options: &RouteOptions) -> Result<(), String> {
        let compiled = {
            let guard = self.state.read();
            Self::compile_state(
                options,
                Some(&guard.rule_sets),
                &self.bg_cancel,
                Some(Arc::clone(&self.outbound_manager)),
                self.logger.clone(),
            )?
        };
        for (rs, cancel) in compiled.newly_added {
            rs.spawn_background_updater(cancel);
        }
        *self.state.write() = compiled.state;
        for cancel in compiled.stale_cancels {
            cancel.cancel();
        }
        let bl_opts = options.blocklist.clone().unwrap_or_default();
        self.dns_router
            .seed_domain_ip_mappings(&bl_opts.seed_domain_ips);
        let dns_inv = self.blocklist.update(&bl_opts);
        if !dns_inv.is_empty() {
            self.dns_router
                .invalidate_domains(|qname| dns_inv.matches_qname(qname));
        }
        Ok(())
    }

    /// Returns the shared dynamic global blocklist engine.
    pub fn blocklist(&self) -> &Arc<DynamicBlocklist> {
        &self.blocklist
    }

    /// Returns the attached DNS router.
    pub fn dns_router(&self) -> &Arc<DnsRouter> {
        &self.dns_router
    }

    /// Atomically updates the global blocklist in-place without rebuilding routing rules or
    /// tearing down rule-sets, selectively invalidates only affected DNS cache domains, seeds
    /// warm `Domain <-> IP` mappings, and immediately closes newly blocked active connections.
    pub fn update_blocklist(&self, opts: &BlocklistOptions) -> BlocklistSnapshot {
        self.dns_router
            .seed_domain_ip_mappings(&opts.seed_domain_ips);
        let dns_inv = self.blocklist.update(opts);
        if !dns_inv.is_empty() {
            self.dns_router
                .invalidate_domains(|qname| dns_inv.matches_qname(qname));
        }
        let closed = self.close_connections_affected_by_reload(&[]);
        if closed > 0 {
            self.logger.info(format!(
                "global blocklist updated; closed {closed} newly blocked active connection(s)"
            ));
        }
        self.blocklist.snapshot()
    }

    /// Re-evaluates every active connection against the current routing rules and global blocklist,
    /// closing only those whose outbound was removed/replaced or whose routing decision changed
    /// (e.g. newly blocked).
    pub fn close_connections_affected_by_reload(&self, invalid_outbounds: &[String]) -> usize {
        self.connection_manager
            .close_matching_connections(|ctx, current_outbound| {
                if invalid_outbounds.iter().any(|t| t == current_outbound) {
                    return true;
                }
                if self.blocklist.is_context_blocked(ctx) {
                    return true;
                }
                match self.select_sync(ctx) {
                    RouteDecision::Reject { .. }
                    | RouteDecision::Bypass
                    | RouteDecision::HijackDns => true,
                    RouteDecision::Outbound(new_ob) => new_ob.tag() != current_outbound,
                }
            })
    }

    pub fn connection_manager(&self) -> &Arc<ConnectionManager> {
        &self.connection_manager
    }

    pub fn set_clash_mode(&self, mode: impl Into<String>) {
        let m = mode.into();
        *self.clash_mode.write() = m.clone();
        self.dns_router.set_clash_mode(m);
    }

    pub fn clash_mode(&self) -> String {
        self.clash_mode.read().clone()
    }

    fn resolve_real_outbound_tag(&self, tag: &str) -> String {
        let mut cur = tag.to_string();
        for _ in 0..8 {
            let Some(ob) = self.outbound_manager.outbound(&cur) else {
                break;
            };
            let Some(grp) = ob.as_group() else {
                break;
            };
            let next = grp.now_selected();
            if next.is_empty() || next == cur {
                break;
            }
            cur = next;
        }
        cur
    }

    fn is_ipv6_unavailable_via(&self, spec: &str, ctx: &InboundContext) -> bool {
        let Some(ref mon) = self.monitoring else {
            return false;
        };
        let target_tag = if spec.eq_ignore_ascii_case("auto") {
            let mut look_ctx = ctx.clone();
            look_ctx.ipv6_route_lookahead = true;
            match self.select_sync(&look_ctx) {
                RouteDecision::Outbound(ob) => ob.tag().to_string(),
                _ => return false,
            }
        } else {
            spec.to_string()
        };
        let real_tag = self.resolve_real_outbound_tag(&target_tag);
        mon.outbound_ipv6_supported(&real_tag) == Some(false)
            || mon.outbound_ipv6_supported(&target_tag) == Some(false)
    }

    fn select_sync(&self, ctx: &InboundContext) -> RouteDecision {
        let clash_mode = self.clash_mode.read().clone();
        let st = self.state.read();
        let mut blocklist_checked = false;
        for rule in &st.rules {
            if !rule.matches(self, ctx, &clash_mode) {
                continue;
            }
            let act = rule.action().effective_action();
            match act {
                RULE_ACTION_ROUTE_OPTIONS | RULE_ACTION_SNIFF | RULE_ACTION_RESOLVE => continue,
                RULE_ACTION_HIJACK_DNS => return RouteDecision::HijackDns,
                _ => {
                    if !blocklist_checked {
                        blocklist_checked = true;
                        if self.blocklist.is_context_blocked(ctx) {
                            return RouteDecision::Reject {
                                drop: self.blocklist.is_drop_mode(),
                            };
                        }
                    }
                    match act {
                        RULE_ACTION_BYPASS => return RouteDecision::Bypass,
                        RULE_ACTION_REJECT => {
                            return RouteDecision::Reject {
                                drop: rule.action().reject.effective_method() == REJECT_METHOD_DROP,
                            };
                        }
                        RULE_ACTION_ROUTE => {
                            if let Some(ob) = self.lookup_outbound(&rule.action().route.outbound) {
                                return RouteDecision::Outbound(ob);
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        if !blocklist_checked && self.blocklist.is_context_blocked(ctx) {
            return RouteDecision::Reject {
                drop: self.blocklist.is_drop_mode(),
            };
        }
        if let Some(ob) = self.lookup_final_outbound(&st.final_outbound) {
            RouteDecision::Outbound(ob)
        } else {
            RouteDecision::Bypass
        }
    }

    fn lookup_outbound(&self, tag: &str) -> Option<Arc<dyn Outbound>> {
        if tag.is_empty() {
            return self.outbound_manager.default_outbound();
        }
        self.outbound_manager.outbound(tag).or_else(|| {
            self.endpoint_manager
                .as_ref()
                .and_then(|em| em.endpoint(tag).map(|e| e as Arc<dyn Outbound>))
        })
    }

    fn lookup_final_outbound(&self, final_tag: &str) -> Option<Arc<dyn Outbound>> {
        if !final_tag.is_empty() {
            if let Some(ob) = self.lookup_outbound(final_tag) {
                return Some(ob);
            }
        }
        self.outbound_manager.default_outbound()
    }

    fn outbound_supports_network(&self, ob: &Arc<dyn Outbound>, network: &str) -> bool {
        if network.is_empty() {
            return true;
        }
        let mut cur = Arc::clone(ob);
        for _ in 0..8 {
            if let Some(grp) = cur.as_group() {
                let next = grp.now_selected();
                if !next.is_empty() && next != cur.tag() {
                    if let Some(next_ob) = self.lookup_outbound(&next) {
                        cur = next_ob;
                        continue;
                    }
                }
            }
            break;
        }
        let nets = cur.networks();
        nets.is_empty() || nets.iter().any(|n| n.eq_ignore_ascii_case(network))
    }

    fn unmap_destination_domain(&self, ctx: &mut InboundContext) {
        if ctx.udp_disable_domain_unmapping && ctx.network.eq_ignore_ascii_case("udp") {
            return;
        }
        if let Some(sa) = ctx.destination.socket_addr() {
            let ip = sa.ip();
            if let Some(pool) = self.dns_router.registry().fakeip_pool() {
                if pool.is_fake_ip(ip) {
                    ctx.fake_ip = true;
                    if let Some(dom) = pool.lookup_domain(ip) {
                        ctx.domain = dom.clone();
                        ctx.origin_destination = ctx.destination.clone();
                        ctx.destination = Socksaddr {
                            host: SocksHost::Fqdn(dom),
                            port: sa.port(),
                        };
                        return;
                    }
                }
            }
            if ctx.domain.is_empty() {
                if let Some(dom) = self.dns_router.lookup_reverse_mapping(ip) {
                    ctx.domain = dom;
                }
            }
        }
    }

    fn apply_route_options(ctx: &mut InboundContext, opts: &RawRouteOptionsActionOptions) {
        if !opts.override_address.is_empty() {
            let port = ctx.destination.port;
            ctx.destination = Socksaddr::parse(&format!("{}:{port}", opts.override_address));
        }
        if opts.override_port != 0 {
            ctx.destination.port = opts.override_port;
        }
        if !opts.override_tunnel_destination.is_empty() {
            ctx.tunnel_destination = opts.override_tunnel_destination.clone();
        }
        if let Some(ns) = opts.network_strategy {
            ctx.network_strategy = Some(ns);
        }
        if opts.fallback_delay != 0 {
            ctx.fallback_delay = Duration::from_millis(u64::from(opts.fallback_delay));
        }
        if opts.udp_disable_domain_unmapping {
            ctx.udp_disable_domain_unmapping = true;
        }
        if opts.udp_connect {
            ctx.udp_connect = true;
        }
        if let Some(d) = opts.udp_timeout.as_duration() {
            ctx.udp_timeout = Some(d);
        }
        if opts.tls_fragment {
            ctx.tls_fragment = true;
        }
        if let Some(d) = opts.tls_fragment_fallback_delay.as_duration() {
            ctx.tls_fragment_fallback_delay = d;
        }
        if opts.tls_record_fragment {
            ctx.tls_record_fragment = true;
        }
        if !opts.tls_spoof.is_empty() {
            ctx.tls_spoof = opts.tls_spoof.clone();
        }
        if !opts.tls_spoof_method.is_empty() {
            ctx.tls_spoof_method = opts.tls_spoof_method.clone();
        }
    }

    fn populate_process_info(&self, ctx: &mut InboundContext) {
        if ctx.process_info.is_some() || !self.state.read().find_process {
            return;
        }
        let Some(src_sa) = ctx.source.socket_addr() else {
            return;
        };
        let dst_sa = ctx
            .destination
            .socket_addr()
            .unwrap_or_else(|| std::net::SocketAddr::new(src_sa.ip(), ctx.destination.port));
        if let Some(hooks) = self.outbound_manager.platform_hooks() {
            if let Some(pinfo) = hooks.find_process_info(&ctx.network, src_sa, dst_sa) {
                ctx.process_info = Some(pinfo);
                return;
            }
        }
        let proto = if ctx.network.eq_ignore_ascii_case("udp") {
            17
        } else {
            6
        };
        if let Some(owner) =
            hiddify_net::sys_metrics::find_socket_owner(proto, src_sa.ip(), src_sa.port())
        {
            ctx.process_info = Some(ProcessInfo {
                process_id: owner.pid,
                user_id: owner.uid,
                user_name: owner.user_name,
                process_name: owner.process_name,
                process_path: owner.process_path,
                package_names: Vec::new(),
            });
        }
    }

    /// Zero-blocking hot-path global blocklist check:
    /// 1. Synchronously matches exact/suffix domains, warm `seed_domain_ips`, runtime-learned
    ///    blocked domains, and any already-known destination IPs (`0ms`).
    /// 2. If IP/ASN/Org rules exist and destination is a domain without resolved addresses yet:
    ///    - Peeks `DnsRouter`'s in-memory DNS cache (`0ms`, zero network I/O).
    ///    - On cache hit: rejects immediately if blocked, or proceeds immediately if clean.
    ///    - On cold cache miss: lets the connection proceed immediately (`0ms`, no DNS RTT stall)
    ///      and spawns a deduplicated background DNS calibration task that learns the domain and
    ///      severs any active connection if its resolved IPs match the blocklist.
    fn check_global_blocklist_fast(&self, ctx: &mut InboundContext) -> Option<RouteDecision> {
        if let Some(m) = self.blocklist.match_context(ctx) {
            ctx.route_rule = format!("blocklist:{}", m.matched_value);
            self.connection_manager
                .record_blocked(ctx, "blocklist", &m.matched_value, m.drop);
            return Some(RouteDecision::Reject { drop: m.drop });
        }

        if self.blocklist.has_ip_rules()
            && !ctx.fake_ip
            && ctx.destination.is_domain()
            && ctx.destination_addresses.is_empty()
        {
            let dom = ctx.effective_domain().to_string();
            if !dom.is_empty() {
                let cached_ips = self.dns_router.peek_cached_ips(&dom);
                if !cached_ips.is_empty() {
                    if let Some(m) = self.blocklist.match_cached_ips_for_domain(&dom, &cached_ips) {
                        ctx.destination_addresses = cached_ips;
                        ctx.route_rule = format!("blocklist:{}", m.matched_value);
                        self.connection_manager
                            .record_blocked(ctx, "blocklist", &m.matched_value, m.drop);
                        return Some(RouteDecision::Reject { drop: m.drop });
                    }
                } else {
                    self.spawn_bg_domain_calibration(&dom, ctx);
                }
            }
        }
        None
    }

    fn spawn_bg_domain_calibration(&self, dom: &str, sample_ctx: &InboundContext) {
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let Some(norm_dom) = self.blocklist.try_begin_bg_calibration(dom) else {
            return;
        };
        let dns_router = Arc::clone(&self.dns_router);
        let blocklist = Arc::clone(&self.blocklist);
        let conn_mgr = Arc::clone(&self.connection_manager);
        let cancel = self.bg_cancel.clone();
        let mut ctx_snap = sample_ctx.clone();
        let logger = self.logger.clone();

        tokio::spawn(async move {
            let res = dns_router
                .lookup(&cancel, &norm_dom, ctx_snap.clone(), None)
                .await;
            match res {
                Ok(ips) if !ips.is_empty() => {
                    if let Some(m) = blocklist.match_cached_ips_for_domain(&norm_dom, &ips) {
                        blocklist.finish_bg_calibration(&norm_dom, false);
                        ctx_snap.destination_addresses = ips;
                        ctx_snap.route_rule = format!("blocklist:{}", m.matched_value);
                        conn_mgr.record_blocked(
                            &ctx_snap,
                            "blocklist-async",
                            &m.matched_value,
                            m.drop,
                        );
                        let closed = conn_mgr.close_matching_connections(|c, _| {
                            sing_box_dns::normalize_fqdn(c.effective_domain()) == norm_dom
                                || blocklist.is_context_blocked(c)
                        });
                        if closed > 0 {
                            logger.info(format!(
                                "async blocklist calibration matched {norm_dom} -> {}; severed {closed} active connection(s)",
                                m.matched_value
                            ));
                        }
                    } else {
                        blocklist.finish_bg_calibration(&norm_dom, true);
                    }
                }
                _ => {
                    blocklist.finish_bg_calibration(&norm_dom, false);
                }
            }
        });
    }

    async fn evaluate_rules_for_stream(
        &self,
        cancel: &CancelToken,
        mut stream: BoxStream,
        ctx: &mut InboundContext,
    ) -> io::Result<(BoxStream, RouteDecision)> {
        self.unmap_destination_domain(ctx);
        self.populate_process_info(ctx);
        let clash_mode = self.clash_mode.read().clone();
        let rule_count = self.state.read().rules.len();
        let mut blocklist_checked = false;

        for idx in 0..rule_count {
            let matched_action = {
                let st = self.state.read();
                let Some(rule) = st.rules.get(idx) else {
                    break;
                };
                if rule.matches(self, ctx, &clash_mode) {
                    Some((rule.action().clone(), rule.summary(idx)))
                } else {
                    None
                }
            };
            let Some((action, summary)) = matched_action else {
                continue;
            };

            match action.effective_action() {
                RULE_ACTION_SNIFF => {
                    stream = sniff_stream(
                        stream,
                        ctx,
                        &action.sniff.sniffer,
                        action.sniff.timeout.as_duration(),
                    )
                    .await;
                }
                RULE_ACTION_RESOLVE => {
                    // Only resolve domain destinations without addresses yet; a TUN connection
                    // that already arrived with an IP destination must keep its real IP without
                    // being polluted by CDN round-robin re-resolution.
                    if ctx.destination.is_domain() && ctx.destination_addresses.is_empty() {
                        let dom = ctx.effective_domain().to_string();
                        if !dom.is_empty() {
                            let strat = if action.resolve.strategy == DomainStrategy::AsIs {
                                None
                            } else {
                                Some(action.resolve.strategy)
                            };
                            match self
                                .dns_router
                                .lookup(cancel, &dom, ctx.clone(), strat)
                                .await
                            {
                                Ok(ips) => {
                                    ctx.destination_addresses = ips;
                                }
                                Err(err) => {
                                    self.logger.warn(format!(
                                        "resolve destination {dom}: {err}; routing it by its domain"
                                    ));
                                }
                            }
                        }
                    }
                }
                RULE_ACTION_ROUTE_OPTIONS => {
                    Self::apply_route_options(ctx, &action.route.options);
                }
                RULE_ACTION_HIJACK_DNS => {
                    ctx.route_rule = summary;
                    return Ok((stream, RouteDecision::HijackDns));
                }
                RULE_ACTION_BYPASS | RULE_ACTION_REJECT | RULE_ACTION_ROUTE => {
                    if !blocklist_checked {
                        blocklist_checked = true;
                        if let Some(dec) = self.check_global_blocklist_fast(ctx) {
                            return Ok((stream, dec));
                        }
                    }
                    match action.effective_action() {
                        RULE_ACTION_BYPASS => {
                            ctx.route_rule = summary;
                            return Ok((stream, RouteDecision::Bypass));
                        }
                        RULE_ACTION_REJECT => {
                            let drop = action.reject.effective_method() == REJECT_METHOD_DROP;
                            ctx.route_rule = summary.clone();
                            self.connection_manager
                                .record_blocked(ctx, &summary, "", drop);
                            return Ok((stream, RouteDecision::Reject { drop }));
                        }
                        RULE_ACTION_ROUTE => {
                            Self::apply_route_options(ctx, &action.route.options);
                            ctx.route_rule = summary;
                            let ob = self.lookup_outbound(&action.route.outbound).ok_or_else(|| {
                                io::Error::new(
                                    io::ErrorKind::NotFound,
                                    format!("outbound not found: {}", action.route.outbound),
                                )
                            })?;
                            return Ok((stream, RouteDecision::Outbound(ob)));
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }

        if !blocklist_checked {
            if let Some(dec) = self.check_global_blocklist_fast(ctx) {
                return Ok((stream, dec));
            }
        }

        ctx.route_rule = "final".into();
        let final_tag = self.state.read().final_outbound.clone();
        if let Some(ob) = self.lookup_final_outbound(&final_tag) {
            Ok((stream, RouteDecision::Outbound(ob)))
        } else {
            Ok((stream, RouteDecision::Bypass))
        }
    }

    async fn dial_outbound_stream_with_ipv6_fallback(
        &self,
        cancel: &CancelToken,
        outbound: &Arc<dyn Outbound>,
        ctx: &InboundContext,
    ) -> io::Result<BoxStream> {
        let ipv6_fallback = self.state.read().ipv6_fallback;
        let is_v6_dest = ctx.destination.is_ipv6()
            || (ctx.destination.is_domain()
                && ctx
                    .destination_addresses
                    .first()
                    .is_some_and(IpAddr::is_ipv6));

        match outbound.dial_with_context(cancel, ctx).await {
            Ok(mut upstream) => {
                if ctx.tls_fragment || ctx.tls_record_fragment {
                    let frag = TLSFragmentOptions {
                        enabled: true,
                        ..Default::default()
                    };
                    if let Ok(chain) = FinalMaskChain::from_options(None, &frag) {
                        upstream = chain.wrap_stream(upstream);
                    }
                }
                Ok(upstream)
            }
            Err(first_err) => {
                // If an active group switch interrupted this dial, immediately retry once on the
                // newly selected node rather than misclassifying the outbound's IPv6 support or failing.
                if first_err.kind() == io::ErrorKind::ConnectionAborted && !cancel.is_cancelled() {
                    let mut retry_stream = outbound.dial_with_context(cancel, ctx).await?;
                    if ctx.tls_fragment || ctx.tls_record_fragment {
                        let frag = TLSFragmentOptions {
                            enabled: true,
                            ..Default::default()
                        };
                        if let Ok(chain) = FinalMaskChain::from_options(None, &frag) {
                            retry_stream = chain.wrap_stream(retry_stream);
                        }
                    }
                    return Ok(retry_stream);
                }
                if !ipv6_fallback {
                    return Err(first_err);
                }
                let dom = ctx.effective_domain().to_string();
                if !is_v6_dest && dom.is_empty() {
                    return Err(first_err);
                }

                // Record IPv6 failure on the real leaf outbound so subsequent `AAAA` & `ipv6_unavailable_via` rules react!
                if is_v6_dest {
                    let real_tag = self.resolve_real_outbound_tag(outbound.tag());
                    if let Some(ref mon) = self.monitoring {
                        mon.record_outbound_ipv6(&real_tag, false);
                    }
                }

                // Resolve IPv4 fallback candidate if domain is known or already resolved
                let mut v4_candidate = ctx
                    .destination_addresses
                    .iter()
                    .copied()
                    .find(IpAddr::is_ipv4);
                if v4_candidate.is_none() && !dom.is_empty() {
                    if let Ok(ips) = self
                        .dns_router
                        .lookup(cancel, &dom, ctx.clone(), Some(DomainStrategy::IPv4Only))
                        .await
                    {
                        v4_candidate = ips.into_iter().find(IpAddr::is_ipv4);
                    }
                }

                if let Some(v4_ip) = v4_candidate {
                    let real_tag = self.resolve_real_outbound_tag(outbound.tag());
                    if let Some(ref mon) = self.monitoring {
                        mon.record_outbound_ipv6(&real_tag, false);
                    }
                    let mut retry_ctx = ctx.clone();
                    retry_ctx.destination = Socksaddr::from_ip(v4_ip, ctx.destination.port);
                    retry_ctx.ip_version = 4;
                    return outbound.dial_with_context(cancel, &retry_ctx).await;
                }

                Err(first_err)
            }
        }
    }

    fn wrap_tracked_stream(
        &self,
        mut stream: BoxStream,
        ctx: &InboundContext,
        outbound: &dyn Outbound,
    ) -> BoxStream {
        for tr in self.trackers.read().iter() {
            stream = tr.routed_stream(stream, ctx, outbound);
        }
        stream
    }

    fn wrap_tracked_packet_conn(
        &self,
        mut conn: ArcPacketConn,
        ctx: &InboundContext,
        outbound: &dyn Outbound,
    ) -> ArcPacketConn {
        for tr in self.trackers.read().iter() {
            conn = tr.routed_packet_conn(conn, ctx, outbound);
        }
        conn
    }

    async fn handle_tcp_dns_hijack(
        &self,
        cancel: &CancelToken,
        mut stream: BoxStream,
        ctx: &InboundContext,
    ) -> io::Result<()> {
        loop {
            let mut len_b = [0u8; 2];
            let read_len = tokio::select! {
                _ = cancel.cancelled() => break,
                r = stream.read_exact(&mut len_b) => r,
            };
            if read_len.is_err() {
                break;
            }
            let qlen = usize::from(u16::from_be_bytes(len_b));
            if qlen == 0 || qlen > 65535 {
                break;
            }
            let mut qbuf = vec![0u8; qlen];
            stream.read_exact(&mut qbuf).await?;
            let resp = self.dns_router.exchange_wire(cancel, &qbuf, ctx.clone()).await?;
            let mut framed = Vec::with_capacity(2 + resp.len());
            framed.extend_from_slice(&(resp.len() as u16).to_be_bytes());
            framed.extend_from_slice(&resp);
            stream.write_all(&framed).await?;
            stream.flush().await?;
        }
        Ok(())
    }
}

#[async_trait]
impl Lifecycle for BoxRouter {
    async fn start_stage(&self, stage: StartStage, cancel: &CancelToken) -> io::Result<()> {
        if stage == StartStage::PostStart {
            let sets: Vec<(Arc<ManagedRuleSet>, CancelToken)> = self
                .state
                .read()
                .rule_sets
                .values()
                .map(|rs| (Arc::clone(&rs.set), rs.cancel.clone()))
                .collect();
            for (rs, tok) in sets {
                rs.spawn_background_updater(tok);
            }
        }
        let _ = cancel;
        Ok(())
    }

    async fn close(&self) -> io::Result<()> {
        self.bg_cancel.cancel();
        self.connection_manager.close_all_connections();
        Ok(())
    }
}

#[async_trait]
impl Router for BoxRouter {
    async fn route_stream(
        &self,
        cancel: CancelToken,
        stream: BoxStream,
        mut ctx: InboundContext,
    ) -> io::Result<()> {
        if ctx.network.is_empty() {
            ctx.network = "tcp".into();
        }
        let (mut inbound_stream, decision) =
            self.evaluate_rules_for_stream(&cancel, stream, &mut ctx).await?;

        match decision {
            RouteDecision::Reject { drop } => {
                if drop {
                    tokio::select! {
                        _ = cancel.cancelled() => {}
                        _ = tokio::time::sleep(Duration::from_secs(10)) => {}
                    }
                }
                let _ = inbound_stream.shutdown().await;
                Ok(())
            }
            RouteDecision::HijackDns => {
                self.handle_tcp_dns_hijack(&cancel, inbound_stream, &ctx)
                    .await
            }
            RouteDecision::Bypass => {
                let dialer = build_system_dialer_with_hooks(
                    &DialerOptions::default(),
                    self.outbound_manager.platform_hooks(),
                );
                let mut upstream = dialer.dial_stream(&cancel, &ctx.destination).await?;
                let _ = tokio::select! {
                    _ = cancel.cancelled() => Ok((0, 0)),
                    r = tokio::io::copy_bidirectional(&mut inbound_stream, &mut upstream) => r,
                };
                Ok(())
            }
            RouteDecision::Outbound(outbound) => {
                ctx.outbound = outbound.tag().to_string();
                let upstream_raw = self
                    .dial_outbound_stream_with_ipv6_fallback(&cancel, &outbound, &ctx)
                    .await?;
                let mut upstream = self.wrap_tracked_stream(upstream_raw, &ctx, outbound.as_ref());
                let _ = tokio::select! {
                    _ = cancel.cancelled() => Ok((0, 0)),
                    r = tokio::io::copy_bidirectional(&mut inbound_stream, &mut upstream) => r,
                };
                Ok(())
            }
        }
    }

    async fn route_packet_conn(
        &self,
        cancel: CancelToken,
        conn: ArcPacketConn,
        mut ctx: InboundContext,
    ) -> io::Result<()> {
        if ctx.network.is_empty() {
            ctx.network = "udp".into();
        }
        self.unmap_destination_domain(&mut ctx);
        self.populate_process_info(&mut ctx);

        // Read first UDP packet so sniff & hijack-dns rules can inspect payload immediately
        let mut first_buf = PacketBuf::with_size(65535);
        let first_dst = tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            r = conn.read_packet(&mut first_buf) => r?,
        };
        if matches!(ctx.destination.host, SocksHost::Empty) {
            ctx.destination = first_dst.clone();
            self.unmap_destination_domain(&mut ctx);
        }

        let clash_mode = self.clash_mode.read().clone();
        let mut decision: Option<RouteDecision> = None;
        let mut blocklist_checked = false;
        let rule_count = self.state.read().rules.len();
        for idx in 0..rule_count {
            let matched = {
                let st = self.state.read();
                let Some(rule) = st.rules.get(idx) else {
                    break;
                };
                if rule.matches(self, &ctx, &clash_mode) {
                    Some((rule.action().clone(), rule.summary(idx)))
                } else {
                    None
                }
            };
            let Some((action, summary)) = matched else {
                continue;
            };
            match action.effective_action() {
                RULE_ACTION_SNIFF => {
                    let out = sniff_packet_bytes(first_buf.bytes(), &action.sniff.sniffer, &[]);
                    apply_sniff_outcome(&mut ctx, &out);
                }
                RULE_ACTION_RESOLVE => {
                    if ctx.destination.is_domain() && ctx.destination_addresses.is_empty() {
                        let dom = ctx.effective_domain().to_string();
                        if !dom.is_empty() {
                            let strat = if action.resolve.strategy == DomainStrategy::AsIs {
                                None
                            } else {
                                Some(action.resolve.strategy)
                            };
                            if let Ok(ips) = self
                                .dns_router
                                .lookup(&cancel, &dom, ctx.clone(), strat)
                                .await
                            {
                                ctx.destination_addresses = ips;
                            }
                        }
                    }
                }
                RULE_ACTION_ROUTE_OPTIONS => {
                    Self::apply_route_options(&mut ctx, &action.route.options);
                }
                RULE_ACTION_HIJACK_DNS => {
                    ctx.route_rule = summary;
                    decision = Some(RouteDecision::HijackDns);
                    break;
                }
                RULE_ACTION_BYPASS | RULE_ACTION_REJECT | RULE_ACTION_ROUTE => {
                    if !blocklist_checked {
                        blocklist_checked = true;
                        if let Some(dec) = self.check_global_blocklist_fast(&mut ctx) {
                            decision = Some(dec);
                            break;
                        }
                    }
                    match action.effective_action() {
                        RULE_ACTION_BYPASS => {
                            ctx.route_rule = summary;
                            decision = Some(RouteDecision::Bypass);
                            break;
                        }
                        RULE_ACTION_REJECT => {
                            let drop = action.reject.effective_method() == REJECT_METHOD_DROP;
                            ctx.route_rule = summary.clone();
                            self.connection_manager
                                .record_blocked(&ctx, &summary, "", drop);
                            decision = Some(RouteDecision::Reject { drop });
                            break;
                        }
                        RULE_ACTION_ROUTE => {
                            Self::apply_route_options(&mut ctx, &action.route.options);
                            ctx.route_rule = summary;
                            let ob = self.lookup_outbound(&action.route.outbound).ok_or_else(|| {
                                io::Error::new(
                                    io::ErrorKind::NotFound,
                                    format!("outbound not found: {}", action.route.outbound),
                                )
                            })?;
                            decision = Some(RouteDecision::Outbound(ob));
                            break;
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }

        if decision.is_none() && !blocklist_checked {
            if let Some(dec) = self.check_global_blocklist_fast(&mut ctx) {
                decision = Some(dec);
            }
        }

        let final_decision = match decision {
            Some(d) => d,
            None => {
                ctx.route_rule = "final".into();
                let ftag = self.state.read().final_outbound.clone();
                if let Some(ob) = self.lookup_final_outbound(&ftag) {
                    RouteDecision::Outbound(ob)
                } else {
                    RouteDecision::Bypass
                }
            }
        };

        let idle_timeout = ctx.udp_timeout.unwrap_or(UDP_TIMEOUT);

        match final_decision {
            RouteDecision::Reject { .. } => {
                let _ = conn.close().await;
                Ok(())
            }
            RouteDecision::HijackDns => {
                if let Ok(resp) = self
                    .hijack_dns_packet(&cancel, first_buf.bytes(), &ctx)
                    .await
                {
                    let _ = conn
                        .write_packet(
                            PacketBuf::from_slice_with_headroom(0, &resp, 0),
                            &first_dst,
                        )
                        .await;
                }
                loop {
                    let mut pbuf = PacketBuf::with_size(4096);
                    let next = tokio::select! {
                        _ = cancel.cancelled() => break,
                        r = tokio::time::timeout(Duration::from_secs(10), conn.read_packet(&mut pbuf)) => r,
                    };
                    let Ok(Ok(src_dst)) = next else {
                        break;
                    };
                    if let Ok(resp) = self.hijack_dns_packet(&cancel, pbuf.bytes(), &ctx).await {
                        let _ = conn
                            .write_packet(
                                PacketBuf::from_slice_with_headroom(0, &resp, 0),
                                &src_dst,
                            )
                            .await;
                    }
                }
                let _ = conn.close().await;
                Ok(())
            }
            RouteDecision::Bypass => {
                let dialer = build_system_dialer_with_hooks(
                    &DialerOptions::default(),
                    self.outbound_manager.platform_hooks(),
                );
                let upstream = dialer.listen_packet(&cancel, &ctx.destination).await?;
                relay_udp_bidirectional(&cancel, conn, upstream, first_buf, first_dst, idle_timeout)
                    .await
            }
            RouteDecision::Outbound(outbound) => {
                if !self.outbound_supports_network(&outbound, &ctx.network) {
                    let _ = conn.close().await;
                    return Ok(());
                }
                ctx.outbound = outbound.tag().to_string();
                let upstream_raw = outbound.listen_packet_with_context(&cancel, &ctx).await?;
                let upstream =
                    self.wrap_tracked_packet_conn(upstream_raw, &ctx, outbound.as_ref());
                relay_udp_bidirectional(&cancel, conn, upstream, first_buf, first_dst, idle_timeout)
                    .await
            }
        }
    }

    fn pre_match(&self, ctx: &InboundContext, first_packet: &[u8]) -> PreMatchResult {
        let mut tmp_ctx = ctx.clone();
        tmp_ctx.pre_match = true;
        self.unmap_destination_domain(&mut tmp_ctx);
        if !first_packet.is_empty() && tmp_ctx.network.eq_ignore_ascii_case("udp") {
            let out = sniff_packet_bytes(first_packet, &[], &[]);
            apply_sniff_outcome(&mut tmp_ctx, &out);
        }
        let sync_decision = self.select_sync(&tmp_ctx);
        if matches!(sync_decision, RouteDecision::HijackDns) {
            return PreMatchResult {
                action: PreMatchAction::HijackDns,
                outbound: None,
                destination: None,
                udp_timeout: None,
            };
        }
        if let Some(m) = self.blocklist.match_context(&tmp_ctx) {
            self.connection_manager
                .record_blocked(&tmp_ctx, "blocklist", &m.matched_value, m.drop);
            return PreMatchResult {
                action: if m.drop {
                    PreMatchAction::Drop
                } else {
                    PreMatchAction::Reject
                },
                outbound: None,
                destination: None,
                udp_timeout: None,
            };
        }
        match sync_decision {
            RouteDecision::Bypass => PreMatchResult {
                action: PreMatchAction::Bypass,
                outbound: None,
                destination: tmp_ctx.destination.socket_addr(),
                udp_timeout: tmp_ctx.udp_timeout,
            },
            RouteDecision::HijackDns => PreMatchResult {
                action: PreMatchAction::HijackDns,
                outbound: None,
                destination: None,
                udp_timeout: None,
            },
            RouteDecision::Reject { drop: true } => {
                self.connection_manager
                    .record_blocked(&tmp_ctx, "reject", "", true);
                PreMatchResult {
                    action: PreMatchAction::Drop,
                    outbound: None,
                    destination: None,
                    udp_timeout: None,
                }
            }
            RouteDecision::Reject { drop: false } => {
                self.connection_manager
                    .record_blocked(&tmp_ctx, "reject", "", false);
                PreMatchResult {
                    action: PreMatchAction::Reject,
                    outbound: None,
                    destination: None,
                    udp_timeout: None,
                }
            }
            RouteDecision::Outbound(ob) => {
                if !self.outbound_supports_network(&ob, &tmp_ctx.network) {
                    return PreMatchResult {
                        action: PreMatchAction::Reject,
                        outbound: None,
                        destination: None,
                        udp_timeout: None,
                    };
                }
                PreMatchResult {
                    action: PreMatchAction::Flow,
                    outbound: Some(ob),
                    destination: tmp_ctx.destination.socket_addr(),
                    udp_timeout: tmp_ctx.udp_timeout,
                }
            }
        }
    }

    async fn hijack_dns_packet(
        &self,
        cancel: &CancelToken,
        payload: &[u8],
        ctx: &InboundContext,
    ) -> io::Result<Vec<u8>> {
        self.dns_router
            .exchange_wire(cancel, payload, ctx.clone())
            .await
    }

    fn rule_set(&self, tag: &str) -> Option<Arc<dyn RuleSet>> {
        self.state
            .read()
            .rule_sets
            .get(tag)
            .map(|rs| Arc::clone(&rs.set) as Arc<dyn RuleSet>)
    }

    fn append_tracker(&self, tracker: Arc<dyn ConnectionTracker>) {
        self.trackers.write().push(tracker);
    }

    fn reset_network(&self) {
        self.dns_router.clear_cache();
        for ob in self.outbound_manager.outbounds() {
            ob.close_idle_connections();
        }
    }

    fn outbound_ipv6_supported(&self, tag: &str) -> Option<bool> {
        let real = self.resolve_real_outbound_tag(tag);
        self.monitoring
            .as_ref()
            .and_then(|m| m.outbound_ipv6_supported(&real))
    }
}

async fn relay_udp_bidirectional(
    cancel: &CancelToken,
    inbound: ArcPacketConn,
    upstream: ArcPacketConn,
    first_packet: PacketBuf,
    first_dst: Socksaddr,
    idle_timeout: Duration,
) -> io::Result<()> {
    upstream.write_packet(first_packet, &first_dst).await?;

    let relay_cancel = cancel.child();
    let in_r = Arc::clone(&inbound);
    let up_w = Arc::clone(&upstream);
    let tok1 = relay_cancel.clone();
    let mut up_task = tokio::spawn(async move {
        let mut buf = PacketBuf::with_size(65535);
        loop {
            buf.reset();
            let res = tokio::select! {
                _ = tok1.cancelled() => break,
                r = tokio::time::timeout(idle_timeout, in_r.read_packet(&mut buf)) => r,
            };
            let Ok(Ok(dst)) = res else {
                break;
            };
            let pkt = PacketBuf::from_slice_with_headroom(0, buf.bytes(), 0);
            if up_w.write_packet(pkt, &dst).await.is_err() {
                break;
            }
        }
    });

    let up_r = Arc::clone(&upstream);
    let in_w = Arc::clone(&inbound);
    let tok2 = relay_cancel.clone();
    let mut down_task = tokio::spawn(async move {
        let mut buf = PacketBuf::with_size(65535);
        loop {
            buf.reset();
            let res = tokio::select! {
                _ = tok2.cancelled() => break,
                r = tokio::time::timeout(idle_timeout, up_r.read_packet(&mut buf)) => r,
            };
            let Ok(Ok(src)) = res else {
                break;
            };
            let pkt = PacketBuf::from_slice_with_headroom(0, buf.bytes(), 0);
            if in_w.write_packet(pkt, &src).await.is_err() {
                break;
            }
        }
    });

    tokio::select! {
        _ = &mut up_task => {}
        _ = &mut down_task => {}
    }
    relay_cancel.cancel();
    up_task.abort();
    down_task.abort();
    let _ = upstream.close().await;
    let _ = inbound.close().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use parking_lot::Mutex;
    use sing::Dialer;
    use sing_box_common::adapter::SimpleOutboundRegistry;
    use sing_box_common::log::{LogLevel, ObservableLogFactory};
    use sing_box_dns::{DnsMessage, QTYPE_A};
    use sing_box_option::MonitoringOptions;
    use sing_box_option::dns::DNSOptions;
    use sing_box_option::route::PlainRuleSetCompat;

    use super::*;

    struct MockOutbound {
        tag: String,
        networks: Vec<String>,
        fail_ipv6: bool,
        dialed_addrs: Mutex<Vec<Socksaddr>>,
        echo_payload: Vec<u8>,
        dial_count: AtomicUsize,
    }

    impl MockOutbound {
        fn new(tag: &str, fail_ipv6: bool) -> Arc<Self> {
            Arc::new(Self {
                tag: tag.into(),
                networks: vec!["tcp".into(), "udp".into()],
                fail_ipv6,
                dialed_addrs: Mutex::new(Vec::new()),
                echo_payload: b"PONG".to_vec(),
                dial_count: AtomicUsize::new(0),
            })
        }

        fn tcp_only(tag: &str) -> Arc<Self> {
            Arc::new(Self {
                tag: tag.into(),
                networks: vec!["tcp".into()],
                fail_ipv6: false,
                dialed_addrs: Mutex::new(Vec::new()),
                echo_payload: b"PONG".to_vec(),
                dial_count: AtomicUsize::new(0),
            })
        }
    }

    #[async_trait]
    impl Dialer for MockOutbound {
        async fn dial_stream(
            &self,
            _cancel: &CancelToken,
            destination: &Socksaddr,
        ) -> io::Result<BoxStream> {
            self.dial_count.fetch_add(1, Ordering::Relaxed);
            self.dialed_addrs.lock().push(destination.clone());
            if self.fail_ipv6 && destination.is_ipv6() {
                return Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "IPv6 unreachable on mock outbound",
                ));
            }
            let (mut a, b) = tokio::io::duplex(4096);
            let reply = self.echo_payload.clone();
            tokio::spawn(async move {
                let mut rx = [0u8; 64];
                let _ = a.read(&mut rx).await;
                let _ = a.write_all(&reply).await;
                let _ = a.shutdown().await;
            });
            Ok(Box::new(b))
        }

        async fn listen_packet(
            &self,
            _cancel: &CancelToken,
            _destination: &Socksaddr,
        ) -> io::Result<ArcPacketConn> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "not used"))
        }
    }

    #[async_trait]
    impl Lifecycle for MockOutbound {}

    #[async_trait]
    impl Outbound for MockOutbound {
        fn outbound_type(&self) -> &str {
            "mock"
        }

        fn tag(&self) -> &str {
            &self.tag
        }

        fn networks(&self) -> &[String] {
            &self.networks
        }
    }

    #[tokio::test]
    async fn test_h_sniff_peeked_stream_preserves_bytes() {
        let http_req = b"GET /hello HTTP/1.1\r\nHost: Sniffed.Example.COM:8080\r\n\r\nBODY";
        let (mut client, server) = tokio::io::duplex(4096);
        client.write_all(http_req).await.unwrap();
        client.shutdown().await.unwrap();

        let mut ctx = InboundContext::default();
        let mut replay = sniff_stream(
            Box::new(server),
            &mut ctx,
            &[],
            Some(Duration::from_millis(200)),
        )
        .await;

        assert_eq!(ctx.protocol, "http");
        assert_eq!(ctx.domain, "sniffed.example.com");

        let mut full = Vec::new();
        replay.read_to_end(&mut full).await.unwrap();
        assert_eq!(full, http_req, "PeekedStream must preserve 100% of original bytes");
    }

    #[test]
    fn test_h_ruleset_inline_json_and_srs_binary_roundtrip() {
        let json_src = r#"{
            "version": 3,
            "rules": [
                {
                    "domain": ["exact.example.org"],
                    "domain_suffix": [".corp.internal"],
                    "ip_cidr": ["10.20.0.0/16", "2001:db8::/32"],
                    "port": [443, 8443]
                }
            ]
        }"#;
        let plain: PlainRuleSetCompat = serde_json::from_str(json_src).unwrap();
        let srs_bytes = compile_plain_ruleset_to_srs(&plain, None).expect("compile SRS");
        assert_eq!(&srs_bytes[0..3], b"SRS");

        // Validate via `hiddify_srs::srs_read_to_srsm` + `srs_validate_srsm`
        let srsm = hiddify_srs::srs_read_to_srsm(&srs_bytes).expect("transcode to SRSM");
        hiddify_srs::srs_validate_srsm(&srsm).expect("validate SRSM");

        // Decompile & match via `load_ruleset_bytes`
        let bundle = load_ruleset_bytes("binary", &srs_bytes).expect("load binary SRS");
        assert!(bundle.metadata.contains_ip_cidr_rule);
        assert_eq!(bundle.ip_prefixes.len(), 2);

        let managed_opts: sing_box_option::route::RuleSet = serde_json::from_str(
            r#"{
                "tag": "corp-rs",
                "rules": [
                    {
                        "domain_suffix": [".corp.internal"],
                        "port": [443]
                    }
                ]
            }"#,
        )
        .unwrap();
        let log_fac = ObservableLogFactory::new_in_memory(LogLevel::Warn);
        let expanded =
            ManagedRuleSet::expand_from_options(&managed_opts, None, log_fac.logger("route"))
                .unwrap();
        let mut ctx = InboundContext {
            domain: "git.corp.internal".into(),
            destination: Socksaddr::parse("192.0.2.1:443"),
            ..Default::default()
        };
        assert!(expanded[0].matches(&ctx));
        ctx.destination.port = 80;
        assert!(!expanded[0].matches(&ctx));
    }

    #[tokio::test]
    async fn test_h_router_ipv6_unavailable_via_and_ipv6_fallback() {
        let log_fac = ObservableLogFactory::new_in_memory(LogLevel::Warn);
        let mon = MonitoringHub::new(Some(&MonitoringOptions::default()), false);

        let dns_opts: DNSOptions = serde_json::from_str(
            r#"{
                "servers": [
                    {
                        "type": "hosts",
                        "tag": "hosts",
                        "predefined": {
                            "dual.example": ["2001:db8::55", "198.51.100.55"]
                        }
                    }
                ],
                "final": "hosts"
            }"#,
        )
        .unwrap();
        let dns_router = DnsRouter::from_options(
            &dns_opts,
            None,
            Some(Arc::clone(&mon)),
            log_fac.logger("dns"),
        )
        .unwrap();

        let ob_reg = Arc::new(SimpleOutboundRegistry::new());
        let main_proxy = MockOutbound::new("main-proxy", true);
        let reject_v6 = MockOutbound::new("v6-sink", false);
        ob_reg.register(main_proxy.clone());
        ob_reg.register(reject_v6.clone());
        ob_reg.set_default("main-proxy");

        let route_opts: RouteOptions = serde_json::from_str(
            r#"{
                "rules": [
                    {
                        "ip_version": 6,
                        "ipv6_unavailable_via": "auto",
                        "outbound": "v6-sink"
                    }
                ],
                "final": "main-proxy",
                "ipv6_fallback": true
            }"#,
        )
        .unwrap();
        let router = BoxRouter::from_options(
            &route_opts,
            ob_reg,
            None,
            dns_router,
            Some(Arc::clone(&mon)),
            log_fac.logger("route"),
        )
        .unwrap();

        // 1. First connection to `[2001:db8::55]:443` with domain `"dual.example"`:
        //    `main-proxy` fails IPv6 -> `ipv6_fallback` records `main-proxy` IPv6=false and retries IPv4 `198.51.100.55:443`!
        let (mut cli1, srv1) = tokio::io::duplex(4096);
        let tok = CancelToken::new();
        let r_clone = Arc::clone(&router);
        let t_clone = tok.clone();
        let handle = tokio::spawn(async move {
            r_clone
                .route_stream(
                    t_clone,
                    Box::new(srv1),
                    InboundContext {
                        network: "tcp".into(),
                        domain: "dual.example".into(),
                        destination: Socksaddr::parse("[2001:db8::55]:443"),
                        ..Default::default()
                    },
                )
                .await
        });
        cli1.write_all(b"PING").await.unwrap();
        cli1.shutdown().await.unwrap();
        let mut resp = Vec::new();
        cli1.read_to_end(&mut resp).await.unwrap();
        let _ = handle.await.unwrap();
        assert_eq!(resp, b"PONG");
        assert_eq!(mon.outbound_ipv6_supported("main-proxy"), Some(false));
        assert_eq!(main_proxy.dial_count.load(Ordering::Relaxed), 2);
        assert_eq!(
            main_proxy.dialed_addrs.lock().last().unwrap().socket_addr(),
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 55)), 443))
        );

        // 2. Subsequent pure IPv6 flow `[2001:db8::99]:443` now matches `ipv6_unavailable_via: "auto"` -> routed to `v6-sink`!
        let pm = router.pre_match(
            &InboundContext {
                network: "tcp".into(),
                destination: Socksaddr::parse("[2001:db8::99]:443"),
                ..Default::default()
            },
            &[],
        );
        assert_eq!(pm.action, PreMatchAction::Flow);
        assert_eq!(pm.outbound.unwrap().tag(), "v6-sink");
    }

    #[tokio::test]
    async fn test_h_router_hijack_dns_and_connection_manager_tracking() {
        let log_fac = ObservableLogFactory::new_in_memory(LogLevel::Warn);
        let dns_opts: DNSOptions = serde_json::from_str(
            r#"{
                "servers": [
                    {
                        "type": "hosts",
                        "tag": "hosts",
                        "predefined": {
                            "hijacked.local": ["192.0.2.77"]
                        }
                    }
                ],
                "final": "hosts"
            }"#,
        )
        .unwrap();
        let dns_router =
            DnsRouter::from_options(&dns_opts, None, None, log_fac.logger("dns")).unwrap();

        let ob_reg = Arc::new(SimpleOutboundRegistry::new());
        let proxy = MockOutbound::new("proxy-a", false);
        ob_reg.register(proxy);

        let route_opts: RouteOptions = serde_json::from_str(
            r#"{
                "rules": [
                    {
                        "protocol": ["dns"],
                        "action": "hijack-dns"
                    }
                ],
                "final": "proxy-a"
            }"#,
        )
        .unwrap();
        let router = BoxRouter::from_options(
            &route_opts,
            ob_reg,
            None,
            dns_router,
            None,
            log_fac.logger("route"),
        )
        .unwrap();

        // Hijack raw DNS packet directly
        let tok = CancelToken::new();
        let q = DnsMessage::new_query("hijacked.local", QTYPE_A).encode();
        let raw_resp = router
            .hijack_dns_packet(&tok, &q, &InboundContext::default())
            .await
            .unwrap();
        let decoded = DnsMessage::decode(&raw_resp).unwrap();
        assert_eq!(
            decoded.answer_ips(),
            vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77))]
        );

        // Route TCP stream and verify ConnectionManager + V2Ray stats counters
        let (mut cli, srv) = tokio::io::duplex(4096);
        let r2 = Arc::clone(&router);
        let t2 = tok.clone();
        let task = tokio::spawn(async move {
            r2.route_stream(
                t2,
                Box::new(srv),
                InboundContext {
                    inbound: "in-mixed".into(),
                    inbound_type: "mixed".into(),
                    network: "tcp".into(),
                    user: "alice".into(),
                    destination: Socksaddr::parse("93.184.216.34:80"),
                    ..Default::default()
                },
            )
            .await
        });
        cli.write_all(b"HELLO_WORLD").await.unwrap();
        cli.shutdown().await.unwrap();
        let mut reply = Vec::new();
        cli.read_to_end(&mut reply).await.unwrap();
        let _ = task.await.unwrap();
        assert_eq!(reply, b"PONG");
        assert_eq!(router.connection_manager().total_upload(), 11);
        assert_eq!(router.connection_manager().total_download(), 4);

        let v2_stats = router.connection_manager().v2ray_stats(false);
        assert_eq!(v2_stats.get("inbound>>>in-mixed>>>traffic>>>uplink"), Some(&11));
        assert_eq!(v2_stats.get("outbound>>>proxy-a>>>traffic>>>downlink"), Some(&4));
        assert_eq!(v2_stats.get("user>>>alice>>>traffic>>>uplink"), Some(&11));
    }

    #[test]
    fn test_pre_match_rejects_udp_on_tcp_only_outbound() {
        let log_fac = ObservableLogFactory::new_in_memory(LogLevel::Warn);
        let dns_opts: DNSOptions = serde_json::from_str(r#"{"servers":[{"type":"local","tag":"local"}]}"#).unwrap();
        let dns_router =
            DnsRouter::from_options(&dns_opts, None, None, log_fac.logger("dns")).unwrap();

        let ob_reg = Arc::new(SimpleOutboundRegistry::new());
        ob_reg.register(MockOutbound::tcp_only("psiphon-tcp-only"));
        ob_reg.register(MockOutbound::new("direct", false));

        let route_opts: RouteOptions = serde_json::from_str(
            r#"{
                "rules": [
                    { "protocol": ["dns"], "action": "hijack-dns" }
                ],
                "final": "psiphon-tcp-only"
            }"#,
        )
        .unwrap();
        let router = BoxRouter::from_options(
            &route_opts,
            ob_reg,
            None,
            dns_router,
            None,
            log_fac.logger("route"),
        )
        .unwrap();

        // QUIC / UDP 443 to TCP-only Psiphon outbound must immediately return Reject so TUN sends ICMP Unreachable.
        let udp_pm = router.pre_match(
            &InboundContext {
                network: "udp".into(),
                destination: Socksaddr::parse("142.250.190.46:443"),
                ..Default::default()
            },
            b"\xc0\x00\x00\x00\x01",
        );
        assert_eq!(udp_pm.action, PreMatchAction::Reject);

        // TCP 443 to TCP-only Psiphon outbound still flows normally.
        let tcp_pm = router.pre_match(
            &InboundContext {
                network: "tcp".into(),
                destination: Socksaddr::parse("142.250.190.46:443"),
                ..Default::default()
            },
            &[],
        );
        assert_eq!(tcp_pm.action, PreMatchAction::Flow);
    }

    #[tokio::test]
    async fn test_tracked_stream_wakes_idle_connection_on_close() {
        let mgr = ConnectionManager::new();
        let (peer_a, _peer_b) = tokio::io::duplex(256);
        let ob = MockOutbound::new("direct", false);
        let ctx = InboundContext {
            inbound: "tun-in".into(),
            inbound_type: "tun".into(),
            network: "tcp".into(),
            destination: Socksaddr::parse("17.57.145.134:5223"),
            ..Default::default()
        };
        let mut tracked = mgr.routed_stream(Box::new(peer_a), &ctx, ob.as_ref());
        let snaps = mgr.snapshots();
        assert_eq!(snaps.len(), 1);
        assert_eq!(snaps[0].metadata.destination_ip, "17.57.145.134");
        let conn_id = snaps[0].id.clone();

        let reader = tokio::spawn(async move {
            let mut buf = [0u8; 32];
            tracked.read(&mut buf).await
        });

        // Give reader task a moment to block inside poll_read with zero incoming traffic
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(mgr.close_connection(&conn_id));

        let res = tokio::time::timeout(Duration::from_millis(200), reader)
            .await
            .expect("idle TrackedStream must wake immediately when cancelled")
            .unwrap();
        assert_eq!(res.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
    }

    #[test]
    fn test_domain_suffix_leading_dot_and_collect_dest_ips_union() {
        assert!(!domain_suffix_matches("example.com", ".example.com"));
        assert!(domain_suffix_matches("a.example.com", ".example.com"));
        assert!(domain_suffix_matches("a.b.example.com", ".example.com"));
        assert!(!domain_suffix_matches("notexample.com", ".example.com"));
        assert!(domain_suffix_matches("example.com", "example.com"));
        assert!(domain_suffix_matches("a.example.com", "example.com"));
        assert!(!domain_suffix_matches("notexample.com", "example.com"));

        let ctx = InboundContext {
            destination: Socksaddr::parse("17.57.145.134:5223"),
            destination_addresses: vec![
                "17.57.145.132".parse().unwrap(),
                "17.57.145.134".parse().unwrap(),
            ],
            ..Default::default()
        };
        let ips = collect_dest_ips(&ctx);
        assert_eq!(
            ips,
            vec![
                "17.57.145.134".parse::<IpAddr>().unwrap(),
                "17.57.145.132".parse::<IpAddr>().unwrap(),
            ]
        );
    }

    #[tokio::test]
    async fn test_selective_reload_only_closes_newly_blocked_connections() {
        let log_fac = ObservableLogFactory::new_in_memory(LogLevel::Warn);
        let dns_opts: DNSOptions =
            serde_json::from_str(r#"{"servers":[{"type":"local","tag":"local"}]}"#).unwrap();
        let dns_router =
            DnsRouter::from_options(&dns_opts, None, None, log_fac.logger("dns")).unwrap();

        let ob_reg = Arc::new(SimpleOutboundRegistry::new());
        let direct: Arc<dyn Outbound> = MockOutbound::new("direct", false);
        ob_reg.register(Arc::clone(&direct));

        let initial_route: RouteOptions =
            serde_json::from_str(r#"{"rules":[],"final":"direct"}"#).unwrap();
        let router = BoxRouter::from_options(
            &initial_route,
            ob_reg,
            None,
            dns_router,
            None,
            log_fac.logger("route"),
        )
        .unwrap();

        let (s1, _p1) = tokio::io::duplex(64);
        let (s2, _p2) = tokio::io::duplex(64);
        let mut blocked_stream = router.connection_manager().routed_stream(
            Box::new(s1),
            &InboundContext {
                network: "tcp".into(),
                destination: Socksaddr::parse("17.57.145.134:5223"),
                domain: "courier.push.apple.com".into(),
                ..Default::default()
            },
            direct.as_ref(),
        );
        let mut allowed_stream = router.connection_manager().routed_stream(
            Box::new(s2),
            &InboundContext {
                network: "tcp".into(),
                destination: Socksaddr::parse("1.1.1.1:443"),
                domain: "cloudflare.com".into(),
                ..Default::default()
            },
            direct.as_ref(),
        );

        let updated_route: RouteOptions = serde_json::from_str(
            r#"{
                "rules": [
                    { "ip_cidr": ["17.57.145.134/32"], "action": "reject", "method": "default" }
                ],
                "final": "direct"
            }"#,
        )
        .unwrap();
        router.hot_reload(&updated_route).unwrap();
        let closed = router.close_connections_affected_by_reload(&[]);
        assert_eq!(closed, 1);
        assert_eq!(router.connection_manager().active_count(), 1);

        let mut buf = [0u8; 8];
        let err = blocked_stream.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);

        // Unrelated connection must still be alive (times out waiting for peer data, not aborted)
        let allowed_res = tokio::time::timeout(
            Duration::from_millis(30),
            allowed_stream.read(&mut buf),
        )
        .await;
        assert!(allowed_res.is_err(), "unrelated connection must stay open");
    }

    #[tokio::test]
    async fn test_dynamic_blocklist_priority_dns_live_update_and_ruleset_reuse() {
        use sing_box_dns::{DnsMessage, QTYPE_A, RCODE_REFUSED};
        use sing_box_option::route::{BlocklistEntryOptions, BlocklistOptions};

        let log_fac = ObservableLogFactory::new_in_memory(LogLevel::Warn);
        let dns_opts: DNSOptions =
            serde_json::from_str(r#"{"servers":[{"type":"local","tag":"local"}]}"#).unwrap();
        let dns_router =
            DnsRouter::from_options(&dns_opts, None, None, log_fac.logger("dns")).unwrap();

        let ob_reg = Arc::new(SimpleOutboundRegistry::new());
        let direct: Arc<dyn Outbound> = MockOutbound::new("direct", false);
        ob_reg.register(Arc::clone(&direct));

        // Explicit route rule allowing 1.2.3.4/32 -> direct, PLUS an inline rule-set
        let route_v1: RouteOptions = serde_json::from_str(
            r#"{
                "rule_set": [
                    {
                        "type": "inline",
                        "tag": "inline-geo",
                        "rules": [ { "domain_suffix": ["geo.example"] } ]
                    }
                ],
                "rules": [
                    { "ip_cidr": ["1.2.3.4/32"], "outbound": "direct" }
                ],
                "blocklist": {
                    "reject_mode": "default",
                    "entries": [
                        { "id": "ip1", "kind": "ip", "value": "1.2.3.4", "enabled": true },
                        { "id": "cidr1", "kind": "cidr", "value": "10.99.0.0/16", "enabled": true },
                        { "id": "dom1", "kind": "domain", "value": "ads.example.com", "enabled": true },
                        { "id": "suf1", "kind": "domain_suffix", "value": ".tracker.org", "enabled": true },
                        { "id": "dis1", "kind": "ip", "value": "8.8.8.8", "enabled": false }
                    ]
                },
                "final": "direct"
            }"#,
        )
        .unwrap();

        let router = BoxRouter::from_options(
            &route_v1,
            ob_reg,
            None,
            Arc::clone(&dns_router),
            None,
            log_fac.logger("route"),
        )
        .unwrap();

        // 1. Global Blocklist beats explicit `outbound: direct` rule
        let pm_blocked = router.pre_match(
            &InboundContext {
                network: "tcp".into(),
                destination: Socksaddr::parse("1.2.3.4:443"),
                ..Default::default()
            },
            &[],
        );
        assert_eq!(pm_blocked.action, PreMatchAction::Reject);

        // 2. IPv4-mapped IPv6 matches IPv4 CIDR entry via O(log N) IpRangeSet
        let pm_v4mapped = router.pre_match(
            &InboundContext {
                network: "tcp".into(),
                destination: Socksaddr::parse("[::ffff:10.99.5.7]:443"),
                ..Default::default()
            },
            &[],
        );
        assert_eq!(pm_v4mapped.action, PreMatchAction::Reject);

        // 3. Disabled entry does NOT block
        let pm_disabled = router.pre_match(
            &InboundContext {
                network: "tcp".into(),
                destination: Socksaddr::parse("8.8.8.8:443"),
                ..Default::default()
            },
            &[],
        );
        assert_eq!(pm_disabled.action, PreMatchAction::Flow);

        // 4. DNS domain blocklist enforces exact & leading-dot suffix and records blocked event
        let q = DnsMessage::new_query("sub.tracker.org", QTYPE_A);
        let cancel = CancelToken::new();
        let dns_resp = dns_router
            .exchange(
                &cancel,
                &q,
                InboundContext {
                    network: "udp".into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(dns_resp.rcode, RCODE_REFUSED);
        assert!(router.connection_manager().total_blocked() >= 3);
        let blocked_events = router.connection_manager().blocked_snapshots();
        assert!(blocked_events.iter().any(|e| e.rule == "blocklist-dns"));

        // 5. Live update via `update_blocklist` preserves existing hits, switches to `drop`, and closes matching active conn
        let (s_active, _peer) = tokio::io::duplex(64);
        let mut active_stream = router.connection_manager().routed_stream(
            Box::new(s_active),
            &InboundContext {
                network: "tcp".into(),
                destination: Socksaddr::parse("9.9.9.9:443"),
                ..Default::default()
            },
            direct.as_ref(),
        );
        let snap_after = router.update_blocklist(&BlocklistOptions {
            reject_mode: "drop".into(),
            entries: vec![
                BlocklistEntryOptions {
                    id: "ip1".into(),
                    kind: "ip".into(),
                    value: "1.2.3.4".into(),
                    enabled: true,
                    note: String::new(),
                    prefixes: Vec::new(),
                },
                BlocklistEntryOptions {
                    id: "ip2".into(),
                    kind: "ip".into(),
                    value: "9.9.9.9".into(),
                    enabled: true,
                    note: "newly blocked".into(),
                    prefixes: Vec::new(),
                },
            ],
            ..Default::default()
        });
        assert_eq!(snap_after.reject_mode, "drop");
        assert_eq!(
            snap_after.entries.iter().find(|e| e.id == "ip1").unwrap().hits,
            1,
            "existing entry hit counter must survive live update"
        );
        let mut buf = [0u8; 8];
        let err = active_stream.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);

        // 6. Hot-reload with identical rule-set reuses the exact same `Arc<ManagedRuleSet>`
        let rs_before = Arc::clone(&router.state.read().rule_sets.get("inline-geo").unwrap().set);
        router.hot_reload(&route_v1).unwrap();
        let rs_after = Arc::clone(&router.state.read().rule_sets.get("inline-geo").unwrap().set);
        assert!(
            Arc::ptr_eq(&rs_before, &rs_after),
            "unchanged ManagedRuleSet must be reused across hot_reload without wiping data"
        );
    }

    #[tokio::test]
    async fn test_blocklist_zero_blocking_cache_asn_prefixes_exempt_ips_and_async_sever() {
        use sing_box_dns::{DnsMessage, QTYPE_A, RCODE_REFUSED};
        use sing_box_option::route::{BlocklistEntryOptions, BlocklistOptions};

        let log_fac = ObservableLogFactory::new_in_memory(LogLevel::Warn);
        let dns_opts: DNSOptions = serde_json::from_str(
            r#"{
                "servers": [
                    {
                        "type": "hosts",
                        "tag": "hosts-db",
                        "predefined": {
                            "corp-ads.example": ["198.51.100.42"],
                            "proxy-node.example": ["198.51.100.1"],
                            "clean-fast.example": ["203.0.113.7"]
                        }
                    }
                ],
                "final": "hosts-db",
                "reverse_mapping": true
            }"#,
        )
        .unwrap();
        let dns_router =
            DnsRouter::from_options(&dns_opts, None, None, log_fac.logger("dns")).unwrap();

        let ob_reg = Arc::new(SimpleOutboundRegistry::new());
        let direct: Arc<dyn Outbound> = MockOutbound::new("direct", false);
        ob_reg.register(Arc::clone(&direct));

        let mut seed_map = std::collections::BTreeMap::new();
        seed_map.insert("seeded-bad.example".into(), vec!["198.51.100.88".into()]);

        let route_opts = RouteOptions {
            blocklist: Some(BlocklistOptions {
                reject_mode: "default".into(),
                exempt_ips: vec!["198.51.100.1/32".into()],
                seed_domain_ips: seed_map,
                entries: vec![
                    BlocklistEntryOptions {
                        id: "asn-corp".into(),
                        kind: "asn".into(),
                        value: "AS64500".into(),
                        enabled: true,
                        note: "Example Corp".into(),
                        prefixes: vec!["198.51.100.0/24".into()],
                    },
                    BlocklistEntryOptions {
                        id: "dom-seed".into(),
                        kind: "domain".into(),
                        value: "blocked-raw.example".into(),
                        enabled: true,
                        note: String::new(),
                        prefixes: Vec::new(),
                    },
                ],
            }),
            final_outbound: "direct".into(),
            ..Default::default()
        };

        let router = BoxRouter::from_options(
            &route_opts,
            ob_reg,
            None,
            Arc::clone(&dns_router),
            None,
            log_fac.logger("route"),
        )
        .unwrap();

        // 1. Exempted proxy IP (198.51.100.1) inside blocked ASN prefix (198.51.100.0/24) is NOT blocked!
        let pm_exempt = router.pre_match(
            &InboundContext {
                network: "tcp".into(),
                destination: Socksaddr::parse("198.51.100.1:443"),
                ..Default::default()
            },
            &[],
        );
        assert_eq!(pm_exempt.action, PreMatchAction::Flow);

        // 2. Non-exempt IP (198.51.100.25) inside blocked ASN prefix IS blocked & increments AS64500 hits!
        let pm_asn_ip = router.pre_match(
            &InboundContext {
                network: "tcp".into(),
                destination: Socksaddr::parse("198.51.100.25:443"),
                ..Default::default()
            },
            &[],
        );
        assert_eq!(pm_asn_ip.action, PreMatchAction::Reject);
        let snap1 = router.blocklist().snapshot();
        assert_eq!(
            snap1.entries.iter().find(|e| e.id == "asn-corp").unwrap().hits,
            1
        );

        // 3. Warm `seed_domain_ips`: both DNS queries to `seeded-bad.example` AND raw-IP reverse lookup work at T=0ms!
        assert_eq!(
            dns_router
                .lookup_reverse_mapping("198.51.100.88".parse().unwrap())
                .as_deref(),
            Some("seeded-bad.example")
        );
        let cancel = CancelToken::new();
        let q_seed = DnsMessage::new_query("seeded-bad.example", QTYPE_A);
        let resp_seed = dns_router
            .exchange(&cancel, &q_seed, InboundContext::default())
            .await
            .unwrap();
        assert_eq!(resp_seed.rcode, RCODE_REFUSED);

        // 4. Cold uncached domain (`corp-ads.example` -> `198.51.100.42`):
        //    First connection proceeds immediately (`0ms`), while background calibration resolves it,
        //    learns `corp-ads.example`, severs the active tracked connection, and blocks subsequent attempts in `0ms`!
        let (s_cold, _peer_cold) = tokio::io::duplex(64);
        let mut cold_ctx = InboundContext {
            network: "tcp".into(),
            destination: Socksaddr::parse("corp-ads.example:443"),
            ..Default::default()
        };
        let mut tracked = router.connection_manager().routed_stream(
            Box::new(s_cold),
            &cold_ctx,
            direct.as_ref(),
        );
        let first_dec = router.check_global_blocklist_fast(&mut cold_ctx);
        assert!(
            first_dec.is_none(),
            "cold domain must not block the connection hot path on synchronous DNS"
        );

        // Wait briefly for background calibration task to finish against in-memory hosts DNS
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let mut buf = [0u8; 8];
        let sever_err = tracked.read(&mut buf).await.unwrap_err();
        assert_eq!(sever_err.kind(), io::ErrorKind::ConnectionAborted);

        // Subsequent connection & DNS query to `corp-ads.example` are now blocked synchronously in 0ms!
        let mut second_ctx = InboundContext {
            network: "tcp".into(),
            destination: Socksaddr::parse("corp-ads.example:443"),
            ..Default::default()
        };
        assert!(matches!(
            router.check_global_blocklist_fast(&mut second_ctx),
            Some(RouteDecision::Reject { .. })
        ));
        let resp_learned = dns_router
            .exchange(
                &cancel,
                &DnsMessage::new_query("corp-ads.example", QTYPE_A),
                InboundContext::default(),
            )
            .await
            .unwrap();
        assert_eq!(resp_learned.rcode, RCODE_REFUSED);
    }
}
