use std::collections::HashSet;

use crate::domain::{AdGuardMatcher, DomainMatcher};
use crate::ipset::{contains_v4, contains_v6, CRange4, CRange6};
use crate::pattern::{KeywordMatcher, RegexSetMatcher};

pub const RULE_MATCH_SOURCE_ADDRESS: u8 = 1 << 0;
pub const RULE_MATCH_SOURCE_PORT: u8 = 1 << 1;
pub const RULE_MATCH_DESTINATION_ADDRESS: u8 = 1 << 2;
pub const RULE_MATCH_DESTINATION_PORT: u8 = 1 << 3;

const NODE_DEFAULT: u8 = 0;
const NODE_LOGICAL_AND: u8 = 1;
const NODE_LOGICAL_OR: u8 = 2;

// Default-node field tags in compiled binary spec
const F_QUERY_TYPES: u8 = 1;
const F_NETWORKS: u8 = 2;
const F_DOMAINS: u8 = 3; // (domains, domain_suffixes)
const F_DOMAIN_KEYWORDS: u8 = 4;
const F_DOMAIN_REGEXES: u8 = 5;
const F_ADGUARD_DOMAINS: u8 = 6;
const F_SOURCE_IPSET: u8 = 7; // (ranges4, ranges6)
const F_DEST_IPSET: u8 = 8; // (ranges4, ranges6)
const F_SOURCE_PORTS: u8 = 9;
const F_SOURCE_PORT_RANGES: u8 = 10;
const F_DEST_PORTS: u8 = 11;
const F_DEST_PORT_RANGES: u8 = 12;
const F_TUNNEL_SOURCE: u8 = 13;
const F_TUNNEL_DESTINATION: u8 = 14;
const F_PROCESS_NAME: u8 = 15;
const F_PROCESS_PATH: u8 = 16;
const F_PROCESS_PATH_REGEX: u8 = 17;
const F_PACKAGE_NAME: u8 = 18;
const F_PACKAGE_NAME_REGEX: u8 = 19;
const F_END: u8 = 0xFF;

#[derive(Clone, Debug)]
pub struct IpRangeSet {
    pub ranges4: Vec<CRange4>,
    pub ranges6: Vec<CRange6>,
}

impl IpRangeSet {
    pub fn contains_v4(&self, ip: u32) -> bool {
        contains_v4(&self.ranges4, ip)
    }

    pub fn contains_v6(&self, ip: &[u8; 16]) -> bool {
        contains_v6(&self.ranges6, ip)
    }

    pub fn contains_bytes(&self, ip: &[u8]) -> bool {
        match ip.len() {
            4 => self.contains_v4(u32::from_be_bytes([ip[0], ip[1], ip[2], ip[3]])),
            16 => {
                let mut arr = [0u8; 16];
                arr.copy_from_slice(ip);
                self.contains_v6(&arr)
            }
            _ => false,
        }
    }
}

pub struct CompiledDefaultNode {
    pub invert: bool,
    pub is_empty: bool,
    // items (AND'd)
    pub query_types: Option<HashSet<u16>>,
    pub networks: Option<HashSet<String>>,
    pub tunnel_source: Option<HashSet<String>>,
    pub tunnel_destination: Option<HashSet<String>>,
    pub process_name: Option<HashSet<String>>,
    pub process_path: Option<HashSet<String>>,
    pub process_path_regex: Option<RegexSetMatcher>,
    pub package_name: Option<HashSet<String>>,
    pub package_name_regex: Option<RegexSetMatcher>,
    // sourceAddressItems (OR'd)
    pub source_ipsets: Vec<IpRangeSet>,
    // destinationIPCIDRItems (OR'd; routed to src/dst/deferred per flags)
    pub dest_ipsets: Vec<IpRangeSet>,
    // destinationAddressItems (OR'd)
    pub domain_matcher: Option<DomainMatcher>,
    pub domain_keyword: Option<KeywordMatcher>,
    pub domain_regex: Option<RegexSetMatcher>,
    pub adguard_matcher: Option<AdGuardMatcher>,
    // sourcePortItems (OR'd)
    pub source_ports: Option<HashSet<u16>>,
    pub source_port_ranges: Vec<(u16, u16)>,
    // destinationPortItems (OR'd)
    pub dest_ports: Option<HashSet<u16>>,
    pub dest_port_ranges: Vec<(u16, u16)>,
}

pub enum CompiledRuleNode {
    Default(CompiledDefaultNode),
    Logical {
        is_and: bool,
        invert: bool,
        rules: Vec<CompiledRuleNode>,
    },
}

pub struct CompiledRuleSet {
    pub rules: Vec<CompiledRuleNode>,
}

#[derive(Clone, Debug, Default)]
pub struct MatchInput<'a> {
    pub query_type: u16,
    pub network: &'a str,
    pub domain_lower: &'a str,
    pub source_ip: &'a [u8],       // 0, 4, or 16 bytes
    pub dest_ips: Vec<&'a [u8]>,   // resolved/response/direct destination IPs
    pub dest_ips_from_response: bool,
    pub source_port: u16,
    pub dest_port: u16,
    pub tunnel_source: &'a str,
    pub tunnel_destination: &'a str,
    pub has_process_info: bool,
    pub is_android: bool,
    pub process_paths: Vec<&'a str>,
    pub process_names: Vec<&'a str>,
    pub package_names: Vec<&'a str>,
    pub ip_cidr_match_source: bool,
    pub ip_cidr_accept_empty: bool,
    pub ignore_dest_ip_cidr_match: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MatchOutcome {
    pub matched: bool,
    pub deferred_groups: u8,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MergeOutcome {
    pub items_matched: bool,
    pub required: u8,
    pub satisfied: u8,
    pub deferred_groups: u8,
}

fn match_ipset(set: &IpRangeSet, is_source: bool, input: &MatchInput) -> bool {
    if is_source || input.ip_cidr_match_source {
        return set.contains_bytes(input.source_ip);
    }
    if input.dest_ips_from_response {
        if input.dest_ips.is_empty() {
            return input.ip_cidr_accept_empty;
        }
        return input.dest_ips.iter().any(|ip| set.contains_bytes(ip));
    }
    if !input.dest_ips.is_empty() {
        return input.dest_ips.iter().any(|ip| set.contains_bytes(ip));
    }
    input.ip_cidr_accept_empty
}

impl CompiledDefaultNode {
    fn has_dest_address_items(&self) -> bool {
        self.domain_matcher.is_some()
            || self.domain_keyword.is_some()
            || self.domain_regex.is_some()
            || self.adguard_matcher.is_some()
    }

    fn has_source_port_items(&self) -> bool {
        self.source_ports.is_some() || !self.source_port_ranges.is_empty()
    }

    fn has_dest_port_items(&self) -> bool {
        self.dest_ports.is_some() || !self.dest_port_ranges.is_empty()
    }

    fn match_items(&self, input: &MatchInput) -> bool {
        if let Some(ref qts) = self.query_types {
            if input.query_type == 0 || !qts.contains(&input.query_type) {
                return false;
            }
        }
        if let Some(ref nets) = self.networks {
            if !nets.contains(input.network) {
                return false;
            }
        }
        if let Some(ref ts) = self.tunnel_source {
            if input.tunnel_source.is_empty() || !ts.contains(input.tunnel_source) {
                return false;
            }
        }
        if let Some(ref td) = self.tunnel_destination {
            if input.tunnel_destination.is_empty() || !td.contains(input.tunnel_destination) {
                return false;
            }
        }
        if let Some(ref pnames) = self.process_name {
            if !input.has_process_info
                || !input.process_names.iter().any(|n| pnames.contains(*n))
            {
                return false;
            }
        }
        if let Some(ref ppaths) = self.process_path {
            if !input.has_process_info {
                return false;
            }
            let hit = input.process_paths.iter().any(|p| ppaths.contains(*p))
                || (input.is_android
                    && input.package_names.iter().any(|p| ppaths.contains(*p)));
            if !hit {
                return false;
            }
        }
        if let Some(ref pre) = self.process_path_regex {
            if !input.has_process_info {
                return false;
            }
            let hit = input.process_paths.iter().any(|p| pre.is_match(p))
                || (input.is_android && input.package_names.iter().any(|p| pre.is_match(p)));
            if !hit {
                return false;
            }
        }
        if let Some(ref pkgs) = self.package_name {
            if !input.has_process_info || !input.package_names.iter().any(|p| pkgs.contains(*p)) {
                return false;
            }
        }
        if let Some(ref pkg_re) = self.package_name_regex {
            if !input.has_process_info || !input.package_names.iter().any(|p| pkg_re.is_match(p)) {
                return false;
            }
        }
        true
    }

    fn evaluate_groups(&self, input: &MatchInput) -> (u8, u8, u8) {
        let mut required = 0u8;
        let mut satisfied = 0u8;
        let mut deferred = 0u8;

        if !self.source_ipsets.is_empty() {
            required |= RULE_MATCH_SOURCE_ADDRESS;
            if self
                .source_ipsets
                .iter()
                .any(|s| match_ipset(s, true, input))
            {
                satisfied |= RULE_MATCH_SOURCE_ADDRESS;
            }
        }
        if input.ip_cidr_match_source && !self.dest_ipsets.is_empty() {
            required |= RULE_MATCH_SOURCE_ADDRESS;
            if (satisfied & RULE_MATCH_SOURCE_ADDRESS) == 0
                && self.dest_ipsets.iter().any(|s| match_ipset(s, false, input))
            {
                satisfied |= RULE_MATCH_SOURCE_ADDRESS;
            }
        }

        if self.has_source_port_items() {
            required |= RULE_MATCH_SOURCE_PORT;
            let hit = self
                .source_ports
                .as_ref()
                .is_some_and(|ps| ps.contains(&input.source_port))
                || self
                    .source_port_ranges
                    .iter()
                    .any(|&(s, e)| input.source_port >= s && input.source_port <= e);
            if hit {
                satisfied |= RULE_MATCH_SOURCE_PORT;
            }
        }

        let has_dst_addr = self.has_dest_address_items();
        if has_dst_addr {
            required |= RULE_MATCH_DESTINATION_ADDRESS;
            let hit = !input.domain_lower.is_empty()
                && (self
                    .domain_matcher
                    .as_ref()
                    .is_some_and(|m| unsafe { m.match_domain(input.domain_lower.as_bytes()) })
                    || self
                        .domain_keyword
                        .as_ref()
                        .is_some_and(|m| m.is_match_lower(input.domain_lower))
                    || self
                        .domain_regex
                        .as_ref()
                        .is_some_and(|m| m.is_match_lower(input.domain_lower))
                    || self
                        .adguard_matcher
                        .as_ref()
                        .is_some_and(|m| unsafe { m.match_domain(input.domain_lower.as_bytes()) }));
            if hit {
                satisfied |= RULE_MATCH_DESTINATION_ADDRESS;
            }
        }
        if !input.ignore_dest_ip_cidr_match
            && !input.ip_cidr_match_source
            && !self.dest_ipsets.is_empty()
        {
            required |= RULE_MATCH_DESTINATION_ADDRESS;
            if (satisfied & RULE_MATCH_DESTINATION_ADDRESS) == 0
                && self.dest_ipsets.iter().any(|s| match_ipset(s, false, input))
            {
                satisfied |= RULE_MATCH_DESTINATION_ADDRESS;
            }
        }

        if self.has_dest_port_items() {
            required |= RULE_MATCH_DESTINATION_PORT;
            let hit = self
                .dest_ports
                .as_ref()
                .is_some_and(|ps| ps.contains(&input.dest_port))
                || self
                    .dest_port_ranges
                    .iter()
                    .any(|&(s, e)| input.dest_port >= s && input.dest_port <= e);
            if hit {
                satisfied |= RULE_MATCH_DESTINATION_PORT;
            }
        }

        if input.ignore_dest_ip_cidr_match
            && !input.ip_cidr_match_source
            && !self.dest_ipsets.is_empty()
            && !has_dst_addr
        {
            deferred |= RULE_MATCH_DESTINATION_ADDRESS;
        }

        (required, satisfied, deferred)
    }

    pub fn eval_for_merge(&self, input: &MatchInput) -> MergeOutcome {
        let (required, satisfied, deferred) = self.evaluate_groups(input);
        if !self.match_items(input) {
            return MergeOutcome {
                items_matched: false,
                required: 0,
                satisfied: 0,
                deferred_groups: deferred,
            };
        }
        MergeOutcome {
            items_matched: true,
            required,
            satisfied,
            deferred_groups: deferred,
        }
    }

    pub fn eval(&self, input: &MatchInput) -> MatchOutcome {
        if self.is_empty {
            return MatchOutcome {
                matched: true,
                deferred_groups: 0,
            };
        }
        let (required, satisfied, mut deferred) = self.evaluate_groups(input);
        let items_ok = self.match_items(input);
        let matched = items_ok && (required & !satisfied) == 0;
        if matched {
            deferred &= !satisfied;
        }
        if self.invert {
            if !matched {
                return MatchOutcome {
                    matched: true,
                    deferred_groups: 0,
                };
            }
            return MatchOutcome {
                matched: deferred != 0,
                deferred_groups: deferred,
            };
        }
        MatchOutcome {
            matched,
            deferred_groups: if matched { deferred } else { 0 },
        }
    }
}

impl CompiledRuleNode {
    pub fn eval(&self, input: &MatchInput) -> MatchOutcome {
        match self {
            CompiledRuleNode::Default(d) => d.eval(input),
            CompiledRuleNode::Logical {
                is_and,
                invert,
                rules,
            } => {
                let mut matched = false;
                let mut deferred = 0u8;
                if *is_and {
                    matched = true;
                    for r in rules {
                        let res = r.eval(input);
                        if !res.matched {
                            matched = false;
                            deferred = 0;
                            break;
                        }
                        deferred |= res.deferred_groups;
                    }
                } else {
                    for r in rules {
                        let res = r.eval(input);
                        if res.matched {
                            matched = true;
                            if res.deferred_groups == 0 {
                                deferred = 0;
                                break;
                            }
                            deferred |= res.deferred_groups;
                        }
                    }
                }
                if *invert {
                    if !matched {
                        return MatchOutcome {
                            matched: true,
                            deferred_groups: 0,
                        };
                    }
                    return MatchOutcome {
                        matched: deferred != 0,
                        deferred_groups: deferred,
                    };
                }
                MatchOutcome {
                    matched,
                    deferred_groups: if matched { deferred } else { 0 },
                }
            }
        }
    }
}

impl CompiledRuleSet {
    pub fn match_any(&self, input: &MatchInput) -> MatchOutcome {
        let mut matched = false;
        let mut deferred = 0u8;
        for r in &self.rules {
            let res = r.eval(input);
            if res.matched {
                if res.deferred_groups == 0 {
                    return MatchOutcome {
                        matched: true,
                        deferred_groups: 0,
                    };
                }
                matched = true;
                deferred |= res.deferred_groups;
            }
        }
        MatchOutcome {
            matched,
            deferred_groups: if matched { deferred } else { 0 },
        }
    }

    pub fn eval_single_for_merge(&self, input: &MatchInput) -> Option<MergeOutcome> {
        if self.rules.len() != 1 {
            return None;
        }
        match &self.rules[0] {
            CompiledRuleNode::Default(d) if !d.invert => Some(d.eval_for_merge(input)),
            _ => None,
        }
    }
}

// --- Binary decoder for rule tree & match input ---

struct Reader<'a> {
    buf: &'a [u8],
    off: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, off: 0 }
    }

    fn read_u8(&mut self) -> Result<u8, String> {
        if self.off >= self.buf.len() {
            return Err("unexpected EOF".to_string());
        }
        let b = self.buf[self.off];
        self.off += 1;
        Ok(b)
    }

    fn read_u16(&mut self) -> Result<u16, String> {
        if self.off + 2 > self.buf.len() {
            return Err("unexpected EOF".to_string());
        }
        let v = u16::from_le_bytes([self.buf[self.off], self.buf[self.off + 1]]);
        self.off += 2;
        Ok(v)
    }

    fn read_u32(&mut self) -> Result<u32, String> {
        if self.off + 4 > self.buf.len() {
            return Err("unexpected EOF".to_string());
        }
        let v = u32::from_le_bytes(self.buf[self.off..self.off + 4].try_into().unwrap());
        self.off += 4;
        Ok(v)
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], String> {
        if self.off + len > self.buf.len() {
            return Err("unexpected EOF".to_string());
        }
        let s = &self.buf[self.off..self.off + len];
        self.off += len;
        Ok(s)
    }

    fn read_str(&mut self) -> Result<&'a str, String> {
        let len = self.read_u32()? as usize;
        let b = self.read_bytes(len)?;
        std::str::from_utf8(b).map_err(|e| format!("invalid utf8: {e}"))
    }

    fn read_str_list(&mut self) -> Result<Vec<String>, String> {
        let n = self.read_u32()? as usize;
        let mut out = Vec::with_capacity(n.min(4096));
        for _ in 0..n {
            out.push(self.read_str()?.to_string());
        }
        Ok(out)
    }

    fn read_str_refs(&mut self) -> Result<Vec<&'a str>, String> {
        let n = self.read_u32()? as usize;
        let mut out = Vec::with_capacity(n.min(4096));
        for _ in 0..n {
            out.push(self.read_str()?);
        }
        Ok(out)
    }

    fn read_ipset(&mut self) -> Result<IpRangeSet, String> {
        let n4 = self.read_u32()? as usize;
        let mut ranges4 = Vec::with_capacity(n4.min(65536));
        for _ in 0..n4 {
            let from = self.read_u32()?;
            let to = self.read_u32()?;
            ranges4.push(CRange4 { from, to });
        }
        let n6 = self.read_u32()? as usize;
        let mut ranges6 = Vec::with_capacity(n6.min(65536));
        for _ in 0..n6 {
            let mut from = [0u8; 16];
            let mut to = [0u8; 16];
            from.copy_from_slice(self.read_bytes(16)?);
            to.copy_from_slice(self.read_bytes(16)?);
            ranges6.push(CRange6 { from, to });
        }
        Ok(IpRangeSet { ranges4, ranges6 })
    }
}

fn decode_node(r: &mut Reader<'_>, depth: usize) -> Result<CompiledRuleNode, String> {
    if depth > crate::MAX_LOGICAL_RULE_DEPTH {
        return Err("logical rule depth exceeded".to_string());
    }
    let kind = r.read_u8()?;
    let invert = r.read_u8()? != 0;
    match kind {
        NODE_DEFAULT => {
            let mut node = CompiledDefaultNode {
                invert,
                is_empty: true,
                query_types: None,
                networks: None,
                tunnel_source: None,
                tunnel_destination: None,
                process_name: None,
                process_path: None,
                process_path_regex: None,
                package_name: None,
                package_name_regex: None,
                source_ipsets: Vec::new(),
                dest_ipsets: Vec::new(),
                domain_matcher: None,
                domain_keyword: None,
                domain_regex: None,
                adguard_matcher: None,
                source_ports: None,
                source_port_ranges: Vec::new(),
                dest_ports: None,
                dest_port_ranges: Vec::new(),
            };
            loop {
                let tag = r.read_u8()?;
                if tag == F_END {
                    break;
                }
                node.is_empty = false;
                match tag {
                    F_QUERY_TYPES => {
                        let n = r.read_u32()? as usize;
                        let mut set = HashSet::with_capacity(n);
                        for _ in 0..n {
                            set.insert(r.read_u16()?);
                        }
                        node.query_types = Some(set);
                    }
                    F_NETWORKS => {
                        node.networks = Some(r.read_str_list()?.into_iter().collect());
                    }
                    F_DOMAINS => {
                        let d = r.read_str_list()?;
                        let ds = r.read_str_list()?;
                        let d_refs: Vec<&[u8]> = d.iter().map(|s| s.as_bytes()).collect();
                        let ds_refs: Vec<&[u8]> = ds.iter().map(|s| s.as_bytes()).collect();
                        node.domain_matcher = Some(DomainMatcher::new(&d_refs, &ds_refs, false));
                    }
                    F_DOMAIN_KEYWORDS => {
                        let kws = r.read_str_list()?;
                        node.domain_keyword = Some(KeywordMatcher::new(&kws));
                    }
                    F_DOMAIN_REGEXES => {
                        let exprs = r.read_str_list()?;
                        let m = RegexSetMatcher::new(&exprs)
                            .map_err(|(idx, e)| format!("domain_regex[{idx}]: {e}"))?;
                        node.domain_regex = Some(m);
                    }
                    F_ADGUARD_DOMAINS => {
                        let lines = r.read_str_list()?;
                        let refs: Vec<&[u8]> = lines.iter().map(|s| s.as_bytes()).collect();
                        node.adguard_matcher = Some(AdGuardMatcher::new(&refs));
                    }
                    F_SOURCE_IPSET => {
                        node.source_ipsets.push(r.read_ipset()?);
                    }
                    F_DEST_IPSET => {
                        node.dest_ipsets.push(r.read_ipset()?);
                    }
                    F_SOURCE_PORTS => {
                        let n = r.read_u32()? as usize;
                        let mut set = HashSet::with_capacity(n);
                        for _ in 0..n {
                            set.insert(r.read_u16()?);
                        }
                        node.source_ports = Some(set);
                    }
                    F_SOURCE_PORT_RANGES => {
                        let n = r.read_u32()? as usize;
                        for _ in 0..n {
                            let s = r.read_u16()?;
                            let e = r.read_u16()?;
                            node.source_port_ranges.push((s, e));
                        }
                    }
                    F_DEST_PORTS => {
                        let n = r.read_u32()? as usize;
                        let mut set = HashSet::with_capacity(n);
                        for _ in 0..n {
                            set.insert(r.read_u16()?);
                        }
                        node.dest_ports = Some(set);
                    }
                    F_DEST_PORT_RANGES => {
                        let n = r.read_u32()? as usize;
                        for _ in 0..n {
                            let s = r.read_u16()?;
                            let e = r.read_u16()?;
                            node.dest_port_ranges.push((s, e));
                        }
                    }
                    F_TUNNEL_SOURCE => {
                        node.tunnel_source = Some(r.read_str_list()?.into_iter().collect());
                    }
                    F_TUNNEL_DESTINATION => {
                        node.tunnel_destination = Some(r.read_str_list()?.into_iter().collect());
                    }
                    F_PROCESS_NAME => {
                        node.process_name = Some(r.read_str_list()?.into_iter().collect());
                    }
                    F_PROCESS_PATH => {
                        node.process_path = Some(r.read_str_list()?.into_iter().collect());
                    }
                    F_PROCESS_PATH_REGEX => {
                        let exprs = r.read_str_list()?;
                        let m = RegexSetMatcher::new(&exprs)
                            .map_err(|(idx, e)| format!("process_path_regex[{idx}]: {e}"))?;
                        node.process_path_regex = Some(m);
                    }
                    F_PACKAGE_NAME => {
                        node.package_name = Some(r.read_str_list()?.into_iter().collect());
                    }
                    F_PACKAGE_NAME_REGEX => {
                        let exprs = r.read_str_list()?;
                        let m = RegexSetMatcher::new(&exprs)
                            .map_err(|(idx, e)| format!("package_name_regex[{idx}]: {e}"))?;
                        node.package_name_regex = Some(m);
                    }
                    _ => return Err(format!("unknown rule field tag {tag}")),
                }
            }
            Ok(CompiledRuleNode::Default(node))
        }
        NODE_LOGICAL_AND | NODE_LOGICAL_OR => {
            let n = r.read_u32()? as usize;
            let mut rules = Vec::with_capacity(n);
            for _ in 0..n {
                rules.push(decode_node(r, depth + 1)?);
            }
            Ok(CompiledRuleNode::Logical {
                is_and: kind == NODE_LOGICAL_AND,
                invert,
                rules,
            })
        }
        _ => Err(format!("unknown rule node kind {kind}")),
    }
}

pub fn compile_ruleset(encoded: &[u8]) -> Result<CompiledRuleSet, String> {
    let mut r = Reader::new(encoded);
    let count = r.read_u32()? as usize;
    let mut rules = Vec::with_capacity(count);
    for _ in 0..count {
        rules.push(decode_node(&mut r, 0)?);
    }
    Ok(CompiledRuleSet { rules })
}

pub fn decode_match_input(encoded: &[u8]) -> Result<MatchInput<'_>, String> {
    let mut r = Reader::new(encoded);
    let flags = r.read_u8()?;
    let query_type = r.read_u16()?;
    let source_port = r.read_u16()?;
    let dest_port = r.read_u16()?;
    let network = r.read_str()?;
    let domain_lower = r.read_str()?;
    let src_ip_len = r.read_u8()? as usize;
    let source_ip = r.read_bytes(src_ip_len)?;
    let dst_ip_count = r.read_u32()? as usize;
    let mut dest_ips = Vec::with_capacity(dst_ip_count.min(64));
    for _ in 0..dst_ip_count {
        let l = r.read_u8()? as usize;
        dest_ips.push(r.read_bytes(l)?);
    }
    let tunnel_source = r.read_str()?;
    let tunnel_destination = r.read_str()?;
    let has_process_info = (flags & (1 << 0)) != 0;
    let (process_paths, process_names, package_names) = if has_process_info {
        (r.read_str_refs()?, r.read_str_refs()?, r.read_str_refs()?)
    } else {
        (Vec::new(), Vec::new(), Vec::new())
    };
    Ok(MatchInput {
        query_type,
        network,
        domain_lower,
        source_ip,
        dest_ips,
        dest_ips_from_response: (flags & (1 << 1)) != 0,
        source_port,
        dest_port,
        tunnel_source,
        tunnel_destination,
        has_process_info,
        is_android: (flags & (1 << 2)) != 0,
        process_paths,
        process_names,
        package_names,
        ip_cidr_match_source: (flags & (1 << 3)) != 0,
        ip_cidr_accept_empty: (flags & (1 << 4)) != 0,
        ignore_dest_ip_cidr_match: (flags & (1 << 5)) != 0,
    })
}
