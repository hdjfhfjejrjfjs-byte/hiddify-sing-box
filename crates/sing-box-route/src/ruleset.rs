use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{self, Cursor, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use hiddify_srs::domain::{DomainMatcher, SuccinctSet};
use hiddify_srs::ipset::{CRange4, CRange6, ranges4_to_prefixes, ranges6_to_prefixes};
use hiddify_srs::pattern::{KeywordMatcher, RegexSetMatcher};
use hiddify_srs::ruleset_eval::{
    CompiledDefaultNode, CompiledRuleNode, CompiledRuleSet, IpRangeSet, MatchInput,
};
use hiddify_srs::{
    MAX_LOGICAL_RULE_DEPTH, MAX_RULE_ITEM_COUNT, RULESET_VERSION_CURRENT, RawPrefix, SRS_MAGIC,
    read_byte, read_ipset, read_prefix, read_string_slice, read_u8_slice, read_u16_slice,
    read_uvarint, write_ipset, write_prefix, write_string_slice, write_u8_slice, write_u16_slice,
    write_uvarint,
};
use http::Request;
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::TokioIo;
use ipnet::IpNet;
use parking_lot::RwLock;
use sing::{AsyncStream, CancelToken, Dialer, SocksHost, Socksaddr, SystemDialer, TlsClientOptions};
use sing_box_common::adapter::{
    InboundContext, OutboundManager, RuleSet as RuleSetTrait, RuleSetMetadata,
};
use sing_box_common::log::ContextLogger;
use sing_box_option::badoption::{InterfaceType, Listable, Prefixable};
use sing_box_option::constant::{
    LOGICAL_TYPE_AND, LOGICAL_TYPE_OR, RULE_SET_FORMAT_BINARY, RULE_SET_FORMAT_SOURCE,
    RULE_SET_TAG_PLACEHOLDER, RULE_SET_VERSION_CURRENT,
};
use sing_box_option::dns::DNSQueryType;
use sing_box_option::route::{
    DefaultHeadlessRule, HeadlessRule, PlainRuleSetCompat, RuleSet as RuleSetOptions,
    RuleSetSpecific,
};
use url::Url;

const ITEM_QUERY_TYPE: u8 = 0;
const ITEM_NETWORK: u8 = 1;
const ITEM_DOMAIN: u8 = 2;
const ITEM_DOMAIN_KEYWORD: u8 = 3;
const ITEM_DOMAIN_REGEX: u8 = 4;
const ITEM_SOURCE_IP_CIDR: u8 = 5;
const ITEM_IP_CIDR: u8 = 6;
const ITEM_SOURCE_PORT: u8 = 7;
const ITEM_SOURCE_PORT_RANGE: u8 = 8;
const ITEM_PORT: u8 = 9;
const ITEM_PORT_RANGE: u8 = 10;
const ITEM_PROCESS_NAME: u8 = 11;
const ITEM_PROCESS_PATH: u8 = 12;
const ITEM_PACKAGE_NAME: u8 = 13;
const ITEM_WIFI_SSID: u8 = 14;
const ITEM_WIFI_BSSID: u8 = 15;
const ITEM_ADGUARD_DOMAIN: u8 = 16;
const ITEM_PROCESS_PATH_REGEX: u8 = 17;
const ITEM_NETWORK_TYPE: u8 = 18;
const ITEM_NETWORK_IS_EXPENSIVE: u8 = 19;
const ITEM_NETWORK_IS_CONSTRAINED: u8 = 20;
const ITEM_NETWORK_INTERFACE_ADDR: u8 = 21;
const ITEM_DEFAULT_INTERFACE_ADDR: u8 = 22;
const ITEM_PACKAGE_NAME_REGEX: u8 = 23;
const ITEM_FINAL: u8 = 0xFF;

pub fn parse_port_range(spec: &str) -> Result<(u16, u16), String> {
    let trimmed = spec.trim();
    let Some((lhs, rhs)) = trimmed.split_once(':') else {
        return Err(format!("invalid port range (missing ':'): {spec:?}"));
    };
    let start = if lhs.is_empty() {
        0u16
    } else {
        lhs.parse::<u16>()
            .map_err(|e| format!("invalid port range start in {spec:?}: {e}"))?
    };
    let end = if rhs.is_empty() {
        u16::MAX
    } else {
        rhs.parse::<u16>()
            .map_err(|e| format!("invalid port range end in {spec:?}: {e}"))?
    };
    if start > end {
        return Err(format!("inverted port range: {spec:?}"));
    }
    Ok((start, end))
}

pub fn prefixes_to_ip_range_set(prefixes: &[IpNet]) -> IpRangeSet {
    let mut r4: Vec<(u32, u32)> = Vec::new();
    let mut r6: Vec<(u128, u128)> = Vec::new();

    for net in prefixes {
        match (net.network(), net.broadcast()) {
            (IpAddr::V4(f), IpAddr::V4(t)) => r4.push((u32::from(f), u32::from(t))),
            (IpAddr::V6(f), IpAddr::V6(t)) => r6.push((u128::from(f), u128::from(t))),
            _ => {}
        }
    }

    r4.sort_by_key(|&(f, _)| f);
    let mut merged4: Vec<CRange4> = Vec::with_capacity(r4.len());
    for (f, t) in r4 {
        if let Some(last) = merged4.last_mut() {
            if (u64::from(last.to) + 1) >= u64::from(f) {
                if t > last.to {
                    last.to = t;
                }
                continue;
            }
        }
        merged4.push(CRange4 { from: f, to: t });
    }

    r6.sort_by_key(|&(f, _)| f);
    let mut merged6: Vec<CRange6> = Vec::with_capacity(r6.len());
    for (f, t) in r6 {
        if let Some(last) = merged6.last_mut() {
            let last_to = u128::from_be_bytes(last.to);
            if last_to == u128::MAX || last_to + 1 >= f {
                if t > last_to {
                    last.to = t.to_be_bytes();
                }
                continue;
            }
        }
        merged6.push(CRange6 {
            from: f.to_be_bytes(),
            to: t.to_be_bytes(),
        });
    }

    IpRangeSet {
        ranges4: merged4,
        ranges6: merged6,
    }
}

pub struct CompiledRuleSetBundle {
    pub compiled: CompiledRuleSet,
    pub metadata: RuleSetMetadata,
    pub ip_prefixes: Vec<IpNet>,
}

pub fn compile_headless_rules(rules: &[HeadlessRule]) -> Result<CompiledRuleSetBundle, String> {
    let mut meta = RuleSetMetadata::default();
    let mut ip_prefixes = Vec::new();
    let mut nodes = Vec::with_capacity(rules.len());
    for rule in rules {
        nodes.push(compile_headless_node(rule, 0, &mut meta, &mut ip_prefixes)?);
    }
    Ok(CompiledRuleSetBundle {
        compiled: CompiledRuleSet { rules: nodes },
        metadata: meta,
        ip_prefixes,
    })
}

fn compile_headless_node(
    rule: &HeadlessRule,
    depth: usize,
    meta: &mut RuleSetMetadata,
    ip_prefixes: &mut Vec<IpNet>,
) -> Result<CompiledRuleNode, String> {
    if depth > MAX_LOGICAL_RULE_DEPTH {
        return Err("logical rule depth exceeded".into());
    }
    match rule {
        HeadlessRule::Default(raw) => {
            let mut is_empty = true;
            let query_types = if raw.query_type.is_empty() {
                None
            } else {
                is_empty = false;
                meta.contains_dns_query_type_rule = true;
                meta.contains_non_ip_cidr_rule = true;
                Some(raw.query_type.iter().map(|q| q.0).collect())
            };
            let networks = if raw.network.is_empty() {
                None
            } else {
                is_empty = false;
                meta.contains_non_ip_cidr_rule = true;
                Some(raw.network.iter().map(|s| s.to_ascii_lowercase()).collect())
            };
            let tunnel_source = if raw.tunnel_source.is_empty() {
                None
            } else {
                is_empty = false;
                meta.contains_non_ip_cidr_rule = true;
                Some(raw.tunnel_source.iter().cloned().collect())
            };
            let tunnel_destination = if raw.tunnel_destination.is_empty() {
                None
            } else {
                is_empty = false;
                meta.contains_non_ip_cidr_rule = true;
                Some(raw.tunnel_destination.iter().cloned().collect())
            };
            let process_name = if raw.process_name.is_empty() {
                None
            } else {
                is_empty = false;
                meta.contains_process_rule = true;
                meta.contains_non_ip_cidr_rule = true;
                Some(raw.process_name.iter().cloned().collect())
            };
            let process_path = if raw.process_path.is_empty() {
                None
            } else {
                is_empty = false;
                meta.contains_process_rule = true;
                meta.contains_non_ip_cidr_rule = true;
                Some(raw.process_path.iter().cloned().collect())
            };
            let process_path_regex = if raw.process_path_regex.is_empty() {
                None
            } else {
                is_empty = false;
                meta.contains_process_rule = true;
                meta.contains_non_ip_cidr_rule = true;
                Some(
                    RegexSetMatcher::new(&raw.process_path_regex)
                        .map_err(|(idx, e)| format!("process_path_regex[{idx}]: {e}"))?,
                )
            };
            let package_name = if raw.package_name.is_empty() {
                None
            } else {
                is_empty = false;
                meta.contains_process_rule = true;
                meta.contains_non_ip_cidr_rule = true;
                Some(raw.package_name.iter().cloned().collect())
            };
            let package_name_regex = if raw.package_name_regex.is_empty() {
                None
            } else {
                is_empty = false;
                meta.contains_process_rule = true;
                meta.contains_non_ip_cidr_rule = true;
                Some(
                    RegexSetMatcher::new(&raw.package_name_regex)
                        .map_err(|(idx, e)| format!("package_name_regex[{idx}]: {e}"))?,
                )
            };

            if !raw.wifi_ssid.is_empty() || !raw.wifi_bssid.is_empty() {
                is_empty = false;
                meta.contains_wifi_rule = true;
                meta.contains_non_ip_cidr_rule = true;
            }

            let domain_matcher = if raw.domain.is_empty() && raw.domain_suffix.is_empty() {
                None
            } else {
                is_empty = false;
                meta.contains_non_ip_cidr_rule = true;
                let dom_low: Vec<String> = raw
                    .domain
                    .iter()
                    .map(|d| d.trim_end_matches('.').to_ascii_lowercase())
                    .collect();
                let suf_low: Vec<String> = raw
                    .domain_suffix
                    .iter()
                    .map(|d| d.trim_end_matches('.').to_ascii_lowercase())
                    .collect();
                let d_refs: Vec<&[u8]> = dom_low.iter().map(String::as_bytes).collect();
                let ds_refs: Vec<&[u8]> = suf_low.iter().map(String::as_bytes).collect();
                Some(DomainMatcher::new(&d_refs, &ds_refs, false))
            };
            let domain_keyword = if raw.domain_keyword.is_empty() {
                None
            } else {
                is_empty = false;
                meta.contains_non_ip_cidr_rule = true;
                let kws: Vec<String> = raw
                    .domain_keyword
                    .iter()
                    .map(|k| k.to_ascii_lowercase())
                    .collect();
                Some(KeywordMatcher::new(&kws))
            };
            let domain_regex = if raw.domain_regex.is_empty() {
                None
            } else {
                is_empty = false;
                meta.contains_non_ip_cidr_rule = true;
                Some(
                    RegexSetMatcher::new(&raw.domain_regex)
                        .map_err(|(idx, e)| format!("domain_regex[{idx}]: {e}"))?,
                )
            };

            let mut source_ipsets = Vec::new();
            if !raw.source_ip_cidr.is_empty() {
                is_empty = false;
                meta.contains_ip_cidr_rule = true;
                meta.contains_non_ip_cidr_rule = true;
                let nets: Vec<IpNet> = raw.source_ip_cidr.iter().map(|p| p.0).collect();
                source_ipsets.push(prefixes_to_ip_range_set(&nets));
            }

            let mut dest_ipsets = Vec::new();
            if !raw.ip_cidr.is_empty() {
                is_empty = false;
                meta.contains_ip_cidr_rule = true;
                let nets: Vec<IpNet> = raw.ip_cidr.iter().map(|p| p.0).collect();
                if !raw.invert {
                    ip_prefixes.extend(nets.iter().copied());
                }
                dest_ipsets.push(prefixes_to_ip_range_set(&nets));
            }

            let source_ports = if raw.source_port.is_empty() {
                None
            } else {
                is_empty = false;
                meta.contains_non_ip_cidr_rule = true;
                Some(raw.source_port.iter().copied().collect::<HashSet<u16>>())
            };
            let mut source_port_ranges = Vec::new();
            for pr in raw.source_port_range.iter() {
                is_empty = false;
                meta.contains_non_ip_cidr_rule = true;
                source_port_ranges.push(parse_port_range(pr)?);
            }

            let dest_ports = if raw.port.is_empty() {
                None
            } else {
                is_empty = false;
                meta.contains_non_ip_cidr_rule = true;
                Some(raw.port.iter().copied().collect::<HashSet<u16>>())
            };
            let mut dest_port_ranges = Vec::new();
            for pr in raw.port_range.iter() {
                is_empty = false;
                meta.contains_non_ip_cidr_rule = true;
                dest_port_ranges.push(parse_port_range(pr)?);
            }

            Ok(CompiledRuleNode::Default(CompiledDefaultNode {
                invert: raw.invert,
                is_empty,
                query_types,
                networks,
                tunnel_source,
                tunnel_destination,
                process_name,
                process_path,
                process_path_regex,
                package_name,
                package_name_regex,
                source_ipsets,
                dest_ipsets,
                domain_matcher,
                domain_keyword,
                domain_regex,
                adguard_matcher: None,
                source_ports,
                source_port_ranges,
                dest_ports,
                dest_port_ranges,
            }))
        }
        HeadlessRule::Logical {
            mode,
            rules,
            invert,
        } => {
            let is_and = match mode.as_str() {
                "" | LOGICAL_TYPE_AND => true,
                LOGICAL_TYPE_OR => false,
                other => return Err(format!("unknown logical rule-set mode: {other}")),
            };
            let mut sub = Vec::with_capacity(rules.len());
            for child in rules {
                sub.push(compile_headless_node(child, depth + 1, meta, ip_prefixes)?);
            }
            Ok(CompiledRuleNode::Logical {
                is_and,
                invert: *invert,
                rules: sub,
            })
        }
    }
}

/// Decodes a compressed `.srs` binary rule-set (v1–v5) into `PlainRuleSetCompat`.
pub fn decompile_srs_to_plain_ruleset(raw_srs: &[u8]) -> Result<PlainRuleSetCompat, String> {
    if raw_srs.len() < 4 || raw_srs[0..3] != SRS_MAGIC {
        return Err("invalid sing-box rule-set file".into());
    }
    let version = raw_srs[3];
    if version == 0 || version > RULESET_VERSION_CURRENT {
        return Err(format!("unsupported rule-set version: {version}"));
    }
    let mut decoder = ZlibDecoder::new(&raw_srs[4..]);
    let mut raw_body = Vec::new();
    decoder
        .read_to_end(&mut raw_body)
        .map_err(|e| format!("zlib decompress failed: {e}"))?;

    let mut cur = Cursor::new(raw_body.as_slice());
    let count = read_uvarint(&mut cur)?;
    if count > MAX_RULE_ITEM_COUNT {
        return Err(format!("too many rules: {count}"));
    }
    let mut rules = Vec::with_capacity((count as usize).min(4096));
    for i in 0..count {
        rules.push(
            decode_srs_rule(&mut cur, raw_body.as_slice(), 0)
                .map_err(|e| format!("rule[{i}]: {e}"))?,
        );
    }
    Ok(PlainRuleSetCompat { version, rules })
}

fn decode_srs_rule(
    cur: &mut Cursor<&[u8]>,
    full_buf: &[u8],
    depth: usize,
) -> Result<HeadlessRule, String> {
    if depth > MAX_LOGICAL_RULE_DEPTH {
        return Err("logical rule nested too deep".into());
    }
    let rtype = read_byte(cur)?;
    match rtype {
        0 => {
            let mut raw = DefaultHeadlessRule::default();
            loop {
                let item = read_byte(cur)?;
                match item {
                    ITEM_QUERY_TYPE => {
                        let vals = read_u16_slice(cur)?;
                        raw.query_type = vals.into_iter().map(DNSQueryType).collect::<Vec<_>>().into();
                    }
                    ITEM_NETWORK => {
                        raw.network = read_string_slice(cur)?.into();
                    }
                    ITEM_DOMAIN => {
                        let pos = cur.position() as usize;
                        let (set, consumed) = SuccinctSet::from_varbin_bytes(&full_buf[pos..])?;
                        cur.set_position((pos + consumed) as u64);
                        let dm = DomainMatcher { set };
                        let (doms, sufs) = dm.dump_owned();
                        raw.domain = doms
                            .into_iter()
                            .map(|b| String::from_utf8_lossy(&b).into_owned())
                            .collect::<Vec<_>>()
                            .into();
                        raw.domain_suffix = sufs
                            .into_iter()
                            .map(|b| String::from_utf8_lossy(&b).into_owned())
                            .collect::<Vec<_>>()
                            .into();
                    }
                    ITEM_ADGUARD_DOMAIN => {
                        let pos = cur.position() as usize;
                        let (_set, consumed) = SuccinctSet::from_varbin_bytes(&full_buf[pos..])?;
                        cur.set_position((pos + consumed) as u64);
                    }
                    ITEM_DOMAIN_KEYWORD => {
                        raw.domain_keyword = read_string_slice(cur)?.into();
                    }
                    ITEM_DOMAIN_REGEX => {
                        raw.domain_regex = read_string_slice(cur)?.into();
                    }
                    ITEM_SOURCE_IP_CIDR => {
                        let (r4, r6) = read_ipset(cur)?;
                        raw.source_ip_cidr = ranges_to_prefixables(&r4, &r6);
                    }
                    ITEM_IP_CIDR => {
                        let (r4, r6) = read_ipset(cur)?;
                        raw.ip_cidr = ranges_to_prefixables(&r4, &r6);
                    }
                    ITEM_SOURCE_PORT => {
                        raw.source_port = read_u16_slice(cur)?.into();
                    }
                    ITEM_SOURCE_PORT_RANGE => {
                        raw.source_port_range = read_string_slice(cur)?.into();
                    }
                    ITEM_PORT => {
                        raw.port = read_u16_slice(cur)?.into();
                    }
                    ITEM_PORT_RANGE => {
                        raw.port_range = read_string_slice(cur)?.into();
                    }
                    ITEM_PROCESS_NAME => {
                        raw.process_name = read_string_slice(cur)?.into();
                    }
                    ITEM_PROCESS_PATH => {
                        raw.process_path = read_string_slice(cur)?.into();
                    }
                    ITEM_PROCESS_PATH_REGEX => {
                        raw.process_path_regex = read_string_slice(cur)?.into();
                    }
                    ITEM_PACKAGE_NAME => {
                        raw.package_name = read_string_slice(cur)?.into();
                    }
                    ITEM_PACKAGE_NAME_REGEX => {
                        raw.package_name_regex = read_string_slice(cur)?.into();
                    }
                    ITEM_WIFI_SSID => {
                        raw.wifi_ssid = read_string_slice(cur)?.into();
                    }
                    ITEM_WIFI_BSSID => {
                        raw.wifi_bssid = read_string_slice(cur)?.into();
                    }
                    ITEM_NETWORK_TYPE => {
                        let vals = read_u8_slice(cur)?;
                        raw.network_type = vals
                            .into_iter()
                            .map(|b| match b {
                                0 => InterfaceType::Wifi,
                                1 => InterfaceType::Cellular,
                                2 => InterfaceType::Ethernet,
                                _ => InterfaceType::Other,
                            })
                            .collect::<Vec<_>>()
                            .into();
                    }
                    ITEM_NETWORK_IS_EXPENSIVE => {
                        raw.network_is_expensive = true;
                    }
                    ITEM_NETWORK_IS_CONSTRAINED => {
                        raw.network_is_constrained = true;
                    }
                    ITEM_NETWORK_INTERFACE_ADDR => {
                        let sz = read_uvarint(cur)?;
                        let mut map = BTreeMap::new();
                        for _ in 0..sz {
                            let k = read_byte(cur)?;
                            let it = match k {
                                0 => InterfaceType::Wifi,
                                1 => InterfaceType::Cellular,
                                2 => InterfaceType::Ethernet,
                                _ => InterfaceType::Other,
                            };
                            let pc = read_uvarint(cur)?;
                            let mut list = Vec::new();
                            for _ in 0..pc {
                                if let Some(p) = raw_prefix_to_ipnet(&read_prefix(cur)?) {
                                    list.push(Prefixable(p));
                                }
                            }
                            map.insert(it, list.into());
                        }
                        raw.network_interface_address = map;
                    }
                    ITEM_DEFAULT_INTERFACE_ADDR => {
                        let pc = read_uvarint(cur)?;
                        let mut list = Vec::new();
                        for _ in 0..pc {
                            if let Some(p) = raw_prefix_to_ipnet(&read_prefix(cur)?) {
                                list.push(Prefixable(p));
                            }
                        }
                        raw.default_interface_address = list.into();
                    }
                    ITEM_FINAL => {
                        raw.invert = read_byte(cur)? != 0;
                        return Ok(HeadlessRule::Default(Box::new(raw)));
                    }
                    other => return Err(format!("unknown SRS rule item type: {other}")),
                }
            }
        }
        1 => {
            let mode_b = read_byte(cur)?;
            let mode = match mode_b {
                0 => LOGICAL_TYPE_AND.to_string(),
                1 => LOGICAL_TYPE_OR.to_string(),
                other => return Err(format!("unknown logical mode {other}")),
            };
            let count = read_uvarint(cur)?;
            let mut sub = Vec::with_capacity((count as usize).min(1024));
            for _ in 0..count {
                sub.push(decode_srs_rule(cur, full_buf, depth + 1)?);
            }
            let invert = read_byte(cur)? != 0;
            Ok(HeadlessRule::Logical {
                mode,
                rules: sub,
                invert,
            })
        }
        other => Err(format!("unknown SRS rule type: {other}")),
    }
}

fn raw_prefix_to_ipnet(p: &RawPrefix) -> Option<IpNet> {
    if p.is_v6 {
        IpNet::new(IpAddr::V6(Ipv6Addr::from(p.addr)), p.bits).ok()
    } else {
        IpNet::new(
            IpAddr::V4(Ipv4Addr::new(p.addr[0], p.addr[1], p.addr[2], p.addr[3])),
            p.bits,
        )
        .ok()
    }
}

fn ipnet_to_raw_prefix(net: IpNet) -> RawPrefix {
    match net.addr() {
        IpAddr::V4(v4) => {
            let mut addr = [0u8; 16];
            addr[..4].copy_from_slice(&v4.octets());
            RawPrefix {
                is_v6: false,
                addr,
                bits: net.prefix_len(),
            }
        }
        IpAddr::V6(v6) => RawPrefix {
            is_v6: true,
            addr: v6.octets(),
            bits: net.prefix_len(),
        },
    }
}

fn ranges_to_prefixables(
    r4: &[(u32, u32)],
    r6: &[([u8; 16], [u8; 16])],
) -> Listable<Prefixable> {
    let c4: Vec<CRange4> = r4
        .iter()
        .map(|&(from, to)| CRange4 { from, to })
        .collect();
    let c6: Vec<CRange6> = r6
        .iter()
        .map(|&(from, to)| CRange6 { from, to })
        .collect();
    let mut out = Vec::new();
    for (oct, bits) in ranges4_to_prefixes(&c4) {
        if let Ok(n) = IpNet::new(IpAddr::V4(Ipv4Addr::from(oct)), bits) {
            out.push(Prefixable(n));
        }
    }
    for (oct, bits) in ranges6_to_prefixes(&c6) {
        if let Ok(n) = IpNet::new(IpAddr::V6(Ipv6Addr::from(oct)), bits) {
            out.push(Prefixable(n));
        }
    }
    out.into()
}

/// Compiles `PlainRuleSetCompat` into compressed `.srs` binary bytes.
pub fn compile_plain_ruleset_to_srs(
    plain: &PlainRuleSetCompat,
    version_override: Option<u8>,
) -> Result<Vec<u8>, String> {
    let version = version_override
        .unwrap_or(if plain.version == 0 {
            RULE_SET_VERSION_CURRENT
        } else {
            plain.version
        })
        .clamp(1, RULESET_VERSION_CURRENT);

    let mut body = Vec::new();
    write_uvarint(&mut body, plain.rules.len() as u64);
    for r in &plain.rules {
        encode_srs_rule(&mut body, r, version < 2)?;
    }

    let mut out = Vec::with_capacity(4 + body.len() / 2);
    out.extend_from_slice(&SRS_MAGIC);
    out.push(version);
    let mut encoder = ZlibEncoder::new(out, Compression::best());
    encoder
        .write_all(&body)
        .map_err(|e| format!("zlib write: {e}"))?;
    encoder.finish().map_err(|e| format!("zlib finish: {e}"))
}

fn encode_srs_rule(out: &mut Vec<u8>, rule: &HeadlessRule, legacy_domain: bool) -> Result<(), String> {
    match rule {
        HeadlessRule::Default(raw) => {
            out.push(0);
            if !raw.query_type.is_empty() {
                out.push(ITEM_QUERY_TYPE);
                let codes: Vec<u16> = raw.query_type.iter().map(|q| q.0).collect();
                write_u16_slice(out, &codes);
            }
            if !raw.network.is_empty() {
                out.push(ITEM_NETWORK);
                write_string_slice(out, &raw.network);
            }
            if !raw.domain.is_empty() || !raw.domain_suffix.is_empty() {
                out.push(ITEM_DOMAIN);
                let dom_low: Vec<String> = raw
                    .domain
                    .iter()
                    .map(|d| d.trim_end_matches('.').to_ascii_lowercase())
                    .collect();
                let suf_low: Vec<String> = raw
                    .domain_suffix
                    .iter()
                    .map(|d| d.trim_end_matches('.').to_ascii_lowercase())
                    .collect();
                let d_refs: Vec<&[u8]> = dom_low.iter().map(String::as_bytes).collect();
                let ds_refs: Vec<&[u8]> = suf_low.iter().map(String::as_bytes).collect();
                let dm = DomainMatcher::new(&d_refs, &ds_refs, legacy_domain);
                out.extend_from_slice(&dm.write_varbin_owned());
            }
            if !raw.domain_keyword.is_empty() {
                out.push(ITEM_DOMAIN_KEYWORD);
                write_string_slice(out, &raw.domain_keyword);
            }
            if !raw.domain_regex.is_empty() {
                out.push(ITEM_DOMAIN_REGEX);
                write_string_slice(out, &raw.domain_regex);
            }
            if !raw.source_ip_cidr.is_empty() {
                out.push(ITEM_SOURCE_IP_CIDR);
                let nets: Vec<IpNet> = raw.source_ip_cidr.iter().map(|p| p.0).collect();
                let set = prefixes_to_ip_range_set(&nets);
                let r4: Vec<(u32, u32)> = set.ranges4.iter().map(|r| (r.from, r.to)).collect();
                let r6: Vec<([u8; 16], [u8; 16])> =
                    set.ranges6.iter().map(|r| (r.from, r.to)).collect();
                write_ipset(out, &r4, &r6);
            }
            if !raw.ip_cidr.is_empty() {
                out.push(ITEM_IP_CIDR);
                let nets: Vec<IpNet> = raw.ip_cidr.iter().map(|p| p.0).collect();
                let set = prefixes_to_ip_range_set(&nets);
                let r4: Vec<(u32, u32)> = set.ranges4.iter().map(|r| (r.from, r.to)).collect();
                let r6: Vec<([u8; 16], [u8; 16])> =
                    set.ranges6.iter().map(|r| (r.from, r.to)).collect();
                write_ipset(out, &r4, &r6);
            }
            if !raw.source_port.is_empty() {
                out.push(ITEM_SOURCE_PORT);
                write_u16_slice(out, &raw.source_port);
            }
            if !raw.source_port_range.is_empty() {
                out.push(ITEM_SOURCE_PORT_RANGE);
                write_string_slice(out, &raw.source_port_range);
            }
            if !raw.port.is_empty() {
                out.push(ITEM_PORT);
                write_u16_slice(out, &raw.port);
            }
            if !raw.port_range.is_empty() {
                out.push(ITEM_PORT_RANGE);
                write_string_slice(out, &raw.port_range);
            }
            if !raw.process_name.is_empty() {
                out.push(ITEM_PROCESS_NAME);
                write_string_slice(out, &raw.process_name);
            }
            if !raw.process_path.is_empty() {
                out.push(ITEM_PROCESS_PATH);
                write_string_slice(out, &raw.process_path);
            }
            if !raw.process_path_regex.is_empty() {
                out.push(ITEM_PROCESS_PATH_REGEX);
                write_string_slice(out, &raw.process_path_regex);
            }
            if !raw.package_name.is_empty() {
                out.push(ITEM_PACKAGE_NAME);
                write_string_slice(out, &raw.package_name);
            }
            if !raw.package_name_regex.is_empty() {
                out.push(ITEM_PACKAGE_NAME_REGEX);
                write_string_slice(out, &raw.package_name_regex);
            }
            if !raw.wifi_ssid.is_empty() {
                out.push(ITEM_WIFI_SSID);
                write_string_slice(out, &raw.wifi_ssid);
            }
            if !raw.wifi_bssid.is_empty() {
                out.push(ITEM_WIFI_BSSID);
                write_string_slice(out, &raw.wifi_bssid);
            }
            if !raw.network_type.is_empty() {
                out.push(ITEM_NETWORK_TYPE);
                let vals: Vec<u8> = raw
                    .network_type
                    .iter()
                    .map(|it| match it {
                        InterfaceType::Wifi => 0,
                        InterfaceType::Cellular => 1,
                        InterfaceType::Ethernet => 2,
                        InterfaceType::Other => 3,
                    })
                    .collect();
                write_u8_slice(out, &vals);
            }
            if raw.network_is_expensive {
                out.push(ITEM_NETWORK_IS_EXPENSIVE);
            }
            if raw.network_is_constrained {
                out.push(ITEM_NETWORK_IS_CONSTRAINED);
            }
            if !raw.default_interface_address.is_empty() {
                out.push(ITEM_DEFAULT_INTERFACE_ADDR);
                write_uvarint(out, raw.default_interface_address.len() as u64);
                for p in raw.default_interface_address.iter() {
                    write_prefix(out, &ipnet_to_raw_prefix(p.0));
                }
            }
            out.push(ITEM_FINAL);
            out.push(u8::from(raw.invert));
            Ok(())
        }
        HeadlessRule::Logical {
            mode,
            rules,
            invert,
        } => {
            out.push(1);
            let mode_b = match mode.as_str() {
                "" | LOGICAL_TYPE_AND => 0u8,
                LOGICAL_TYPE_OR => 1u8,
                other => return Err(format!("unknown logical mode: {other}")),
            };
            out.push(mode_b);
            write_uvarint(out, rules.len() as u64);
            for sub in rules {
                encode_srs_rule(out, sub, legacy_domain)?;
            }
            out.push(u8::from(*invert));
            Ok(())
        }
    }
}

pub fn load_ruleset_bytes(format: &str, raw: &[u8]) -> Result<CompiledRuleSetBundle, String> {
    match format {
        RULE_SET_FORMAT_BINARY => {
            let plain = decompile_srs_to_plain_ruleset(raw)?;
            compile_headless_rules(&plain.rules)
        }
        RULE_SET_FORMAT_SOURCE | "" => {
            let clean = sing_box_option::badoption::strip_jsonc(raw)?;
            let plain: PlainRuleSetCompat =
                serde_json::from_slice(&clean).map_err(|e| format!("parse JSON rule-set: {e}"))?;
            compile_headless_rules(&plain.rules)
        }
        other => Err(format!("unknown rule-set format: {other}")),
    }
}

enum RuleSetSource {
    Inline,
    Local {
        path: String,
        format: String,
    },
    Remote {
        url: String,
        format: String,
        download_detour: String,
        update_interval: Option<Duration>,
        outbound_manager: Option<Arc<dyn OutboundManager>>,
    },
}

/// Live rule-set (`inline`, `local`, or `remote`) implementing `sing_box_common::adapter::RuleSet`.
pub struct ManagedRuleSet {
    tag: String,
    source: RuleSetSource,
    bundle: RwLock<CompiledRuleSetBundle>,
    logger: ContextLogger,
}

impl ManagedRuleSet {
    pub fn expand_from_options(
        opts: &RuleSetOptions,
        outbound_manager: Option<Arc<dyn OutboundManager>>,
        logger: ContextLogger,
    ) -> Result<Vec<Arc<Self>>, String> {
        let mut out = Vec::with_capacity(opts.tag.len());
        for tag in opts.tag.iter() {
            match &opts.specific {
                RuleSetSpecific::Inline { rules } => {
                    let bundle = compile_headless_rules(rules)?;
                    out.push(Arc::new(Self {
                        tag: tag.clone(),
                        source: RuleSetSource::Inline,
                        bundle: RwLock::new(bundle),
                        logger: logger.clone(),
                    }));
                }
                RuleSetSpecific::Local(loc) => {
                    let path = loc.path.replace(RULE_SET_TAG_PLACEHOLDER, tag);
                    let raw = fs::read(&path)
                        .map_err(|e| format!("read local rule-set {tag} ({path}): {e}"))?;
                    let bundle = load_ruleset_bytes(&opts.format, &raw)?;
                    out.push(Arc::new(Self {
                        tag: tag.clone(),
                        source: RuleSetSource::Local {
                            path,
                            format: opts.format.clone(),
                        },
                        bundle: RwLock::new(bundle),
                        logger: logger.clone(),
                    }));
                }
                RuleSetSpecific::Remote(rem) => {
                    let url = rem.url.replace(RULE_SET_TAG_PLACEHOLDER, tag);
                    let initial_path = rem.initial_path.replace(RULE_SET_TAG_PLACEHOLDER, tag);
                    let initial_bundle = if !initial_path.is_empty() {
                        match fs::read(&initial_path) {
                            Ok(raw) => load_ruleset_bytes(&opts.format, &raw)?,
                            Err(_) => compile_headless_rules(&[])?,
                        }
                    } else {
                        compile_headless_rules(&[])?
                    };
                    out.push(Arc::new(Self {
                        tag: tag.clone(),
                        source: RuleSetSource::Remote {
                            url,
                            format: opts.format.clone(),
                            download_detour: rem.download_detour.clone(),
                            update_interval: rem.update_interval.as_duration(),
                            outbound_manager: outbound_manager.clone(),
                        },
                        bundle: RwLock::new(initial_bundle),
                        logger: logger.clone(),
                    }));
                }
            }
        }
        Ok(out)
    }

    pub fn spawn_background_updater(self: &Arc<Self>, cancel: CancelToken) {
        let RuleSetSource::Remote {
            update_interval, ..
        } = &self.source
        else {
            return;
        };
        let interval = update_interval.unwrap_or(Duration::from_secs(86_400));
        let rs = Arc::clone(self);
        tokio::spawn(async move {
            let _ = rs.update(&cancel).await;
            let mut ticker = tokio::time::interval(interval);
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        if let Err(e) = rs.update(&cancel).await {
                            rs.logger.warn(format!("rule-set [{}] update failed: {e}", rs.tag));
                        }
                    }
                }
            }
        });
    }
}

#[async_trait]
impl RuleSetTrait for ManagedRuleSet {
    fn name(&self) -> &str {
        &self.tag
    }

    fn metadata(&self) -> RuleSetMetadata {
        self.bundle.read().metadata
    }

    fn matches(&self, ctx: &InboundContext) -> bool {
        let src_bytes: Vec<u8> = match ctx.source.socket_addr().map(|sa| sa.ip()) {
            Some(IpAddr::V4(v4)) => v4.octets().to_vec(),
            Some(IpAddr::V6(v6)) => v6.octets().to_vec(),
            None => Vec::new(),
        };

        let mut dst_vecs: Vec<Vec<u8>> = Vec::new();
        if !ctx.destination_addresses.is_empty() {
            for ip in &ctx.destination_addresses {
                match ip {
                    IpAddr::V4(v4) => dst_vecs.push(v4.octets().to_vec()),
                    IpAddr::V6(v6) => dst_vecs.push(v6.octets().to_vec()),
                }
            }
        } else {
            match ctx.destination.host {
                SocksHost::Ipv4(v4) => dst_vecs.push(v4.octets().to_vec()),
                SocksHost::Ipv6(v6) => dst_vecs.push(v6.octets().to_vec()),
                _ => {}
            }
        }
        let dst_slices: Vec<&[u8]> = dst_vecs.iter().map(Vec::as_slice).collect();

        let dom_low = ctx
            .effective_domain()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let net_low = ctx.network.to_ascii_lowercase();

        let mut p_paths = Vec::new();
        let mut p_names = Vec::new();
        let mut pkg_names = Vec::new();
        if let Some(ref pinfo) = ctx.process_info {
            if !pinfo.process_path.is_empty() {
                p_paths.push(pinfo.process_path.as_str());
            }
            if !pinfo.process_name.is_empty() {
                p_names.push(pinfo.process_name.as_str());
            }
            for pkg in &pinfo.package_names {
                pkg_names.push(pkg.as_str());
            }
        }

        let input = MatchInput {
            query_type: ctx.query_type,
            network: &net_low,
            domain_lower: &dom_low,
            source_ip: &src_bytes,
            dest_ips: dst_slices,
            dest_ips_from_response: false,
            source_port: ctx.source.port,
            dest_port: ctx.destination.port,
            tunnel_source: &ctx.tunnel_source,
            tunnel_destination: &ctx.tunnel_destination,
            has_process_info: ctx.process_info.is_some(),
            is_android: cfg!(target_os = "android"),
            process_paths: p_paths,
            process_names: p_names,
            package_names: pkg_names,
            ip_cidr_match_source: ctx.ip_cidr_match_source,
            ip_cidr_accept_empty: false,
            ignore_dest_ip_cidr_match: false,
        };

        self.bundle.read().compiled.match_any(&input).matched
    }

    fn extract_ip_prefixes(&self) -> Vec<IpNet> {
        self.bundle.read().ip_prefixes.clone()
    }

    async fn update(&self, cancel: &CancelToken) -> io::Result<()> {
        match &self.source {
            RuleSetSource::Inline => Ok(()),
            RuleSetSource::Local { path, format } => {
                let raw = fs::read(path)?;
                let bundle = load_ruleset_bytes(format, &raw)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                *self.bundle.write() = bundle;
                Ok(())
            }
            RuleSetSource::Remote {
                url,
                format,
                download_detour,
                outbound_manager,
                ..
            } => {
                let raw = fetch_http_bytes(
                    cancel,
                    url,
                    download_detour,
                    outbound_manager.as_ref(),
                )
                .await?;
                let bundle = load_ruleset_bytes(format, &raw)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                *self.bundle.write() = bundle;
                Ok(())
            }
        }
    }
}

async fn fetch_http_bytes(
    cancel: &CancelToken,
    url_str: &str,
    detour: &str,
    outbound_manager: Option<&Arc<dyn OutboundManager>>,
) -> io::Result<Vec<u8>> {
    let parsed = Url::parse(url_str)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid URL: {e}")))?;
    let is_https = parsed.scheme().eq_ignore_ascii_case("https");
    let host = parsed
        .host_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing URL host"))?;
    let port = parsed.port().unwrap_or(if is_https { 443 } else { 80 });
    let dest = Socksaddr::parse(&format!("{host}:{port}"));

    let tcp = if !detour.is_empty() {
        let mgr = outbound_manager.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("outbound manager unavailable for detour {detour}"),
            )
        })?;
        let ob = mgr.outbound(detour).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("download_detour outbound not found: {detour}"),
            )
        })?;
        ob.dial_stream(cancel, &dest).await?
    } else if let Some(mgr) = outbound_manager.and_then(|m| m.default_outbound()) {
        mgr.dial_stream(cancel, &dest).await?
    } else {
        SystemDialer::new().dial_stream(cancel, &dest).await?
    };

    let io_stream: sing::BoxStream = if is_https {
        let tls = TlsClientOptions {
            server_name: host.to_string(),
            alpn: vec![b"http/1.1".to_vec()],
            ..Default::default()
        }
        .build()?;
        let tls_s = tls.connect(cancel, tcp).await?;
        Box::new(TlsFetchStream(tls_s))
    } else {
        tcp
    };

    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io_stream))
        .await
        .map_err(|e| io::Error::other(e.to_string()))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let path_q = match parsed.query() {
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
        .uri(&path_q)
        .header("Host", host)
        .header("User-Agent", "sing-box")
        .body(Empty::<Bytes>::new())
        .map_err(|e| io::Error::other(e.to_string()))?;
    let resp = sender
        .send_request(req)
        .await
        .map_err(|e| io::Error::other(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(io::Error::other(format!("HTTP {}", resp.status())));
    }
    let collected = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| io::Error::other(e.to_string()))?;
    Ok(collected.to_bytes().to_vec())
}

struct TlsFetchStream(sing::BoxTlsStream);

impl tokio::io::AsyncRead for TlsFetchStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut *self.0).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for TlsFetchStream {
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

impl AsyncStream for TlsFetchStream {}
