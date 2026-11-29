use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const CAPSULE_TYPE_DATAGRAM: u64 = 0x00;
pub const CAPSULE_TYPE_ADDRESS_ASSIGN: u64 = 0x01;
pub const CAPSULE_TYPE_ADDRESS_REQUEST: u64 = 0x02;
pub const CAPSULE_TYPE_ROUTE_ADVERTISEMENT: u64 = 0x03;
pub const MAX_CAPSULE_LENGTH: u64 = 1 << 20;

pub const DEFAULT_MASQUE_PATH: &str = "/.well-known/masque/ip/{target}/{ipproto}/";

// --- QUIC RFC 9000 Varint ---

#[inline]
pub fn varint_len(value: u64) -> usize {
    if value < (1 << 6) {
        1
    } else if value < (1 << 14) {
        2
    } else if value < (1 << 30) {
        4
    } else {
        8
    }
}

#[inline]
pub fn decode_varint(b: &[u8]) -> Option<(u64, usize)> {
    if b.is_empty() {
        return None;
    }
    let length = 1usize << (b[0] >> 6);
    if b.len() < length {
        return None;
    }
    let mut value = (b[0] & 0x3f) as u64;
    for &byte in &b[1..length] {
        value = (value << 8) | (byte as u64);
    }
    Some((value, length))
}

#[inline]
pub fn put_varint(dst: &mut [u8], value: u64) -> usize {
    match varint_len(value) {
        1 => {
            dst[0] = value as u8;
            1
        }
        2 => {
            let v = (value as u16) | 0x4000;
            dst[..2].copy_from_slice(&v.to_be_bytes());
            2
        }
        4 => {
            let v = (value as u32) | 0x8000_0000;
            dst[..4].copy_from_slice(&v.to_be_bytes());
            4
        }
        _ => {
            let v = value | 0xC000_0000_0000_0000;
            dst[..8].copy_from_slice(&v.to_be_bytes());
            8
        }
    }
}

pub fn append_varint(out: &mut Vec<u8>, value: u64) {
    let mut tmp = [0u8; 8];
    let n = put_varint(&mut tmp, value);
    out.extend_from_slice(&tmp[..n]);
}

pub fn encode_capsule(capsule_type: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        varint_len(capsule_type) + varint_len(payload.len() as u64) + payload.len(),
    );
    append_varint(&mut out, capsule_type);
    append_varint(&mut out, payload.len() as u64);
    out.extend_from_slice(payload);
    out
}

// --- MASQUE Address & Route Capsules ---

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssignedAddress {
    pub request_id: u64,
    pub is_v6: bool,
    pub addr: [u8; 16],
    pub prefix_bits: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddressRange {
    pub is_v6: bool,
    pub start: [u8; 16],
    pub end: [u8; 16],
    pub protocol: u8,
}

fn has_host_bits_v4(ip: [u8; 4], bits: u8) -> bool {
    if bits >= 32 {
        return false;
    }
    let v = u32::from_be_bytes(ip);
    let mask = if bits == 0 { 0 } else { !0u32 << (32 - bits) };
    (v & mask) != v
}

fn has_host_bits_v6(ip: [u8; 16], bits: u8) -> bool {
    if bits >= 128 {
        return false;
    }
    let v = u128::from_be_bytes(ip);
    let mask = if bits == 0 { 0 } else { !0u128 << (128 - bits) };
    (v & mask) != v
}

fn format_ip(is_v6: bool, raw: &[u8; 16]) -> String {
    if is_v6 {
        Ipv6Addr::from(*raw).to_string()
    } else {
        Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]).to_string()
    }
}

pub fn parse_addresses(mut payload: &[u8]) -> Result<Vec<AssignedAddress>, String> {
    let mut out = Vec::new();
    while !payload.is_empty() {
        let (request_id, req_len) =
            decode_varint(payload).ok_or_else(|| "truncated request ID".to_string())?;
        payload = &payload[req_len..];
        if payload.is_empty() {
            return Err("truncated IP version".to_string());
        }
        let (is_v6, addr_len, bit_len) = match payload[0] {
            4 => (false, 4usize, 32u8),
            6 => (true, 16usize, 128u8),
            v => return Err(format!("invalid IP version: {}", v)),
        };
        if payload.len() < 1 + addr_len + 1 {
            return Err("truncated address".to_string());
        }
        let mut addr = [0u8; 16];
        addr[..addr_len].copy_from_slice(&payload[1..1 + addr_len]);
        let prefix_bits = payload[1 + addr_len];
        payload = &payload[1 + addr_len + 1..];

        if prefix_bits > bit_len {
            return Err(format!("invalid prefix length: {}", prefix_bits));
        }
        let bad_host_bits = if is_v6 {
            has_host_bits_v6(addr, prefix_bits)
        } else {
            let mut a4 = [0u8; 4];
            a4.copy_from_slice(&addr[..4]);
            has_host_bits_v4(a4, prefix_bits)
        };
        if bad_host_bits {
            return Err(format!(
                "prefix has host bits set: {}/{}",
                format_ip(is_v6, &addr),
                prefix_bits
            ));
        }
        out.push(AssignedAddress {
            request_id,
            is_v6,
            addr,
            prefix_bits,
        });
    }
    Ok(out)
}

fn cmp_ip(is_v6: bool, a: &[u8; 16], b: &[u8; 16]) -> std::cmp::Ordering {
    if is_v6 {
        a.cmp(b)
    } else {
        a[..4].cmp(&b[..4])
    }
}

pub fn parse_routes(mut payload: &[u8]) -> Result<Vec<AddressRange>, String> {
    let mut routes: Vec<AddressRange> = Vec::new();
    while !payload.is_empty() {
        let (is_v6, addr_len) = match payload[0] {
            4 => (false, 4usize),
            6 => (true, 16usize),
            v => return Err(format!("invalid IP version: {}", v)),
        };
        if payload.len() < 1 + addr_len * 2 + 1 {
            return Err("truncated address range".to_string());
        }
        let mut start = [0u8; 16];
        let mut end = [0u8; 16];
        start[..addr_len].copy_from_slice(&payload[1..1 + addr_len]);
        end[..addr_len].copy_from_slice(&payload[1 + addr_len..1 + addr_len * 2]);
        let protocol = payload[1 + addr_len * 2];
        payload = &payload[1 + addr_len * 2 + 1..];

        if cmp_ip(is_v6, &start, &end).is_gt() {
            return Err(format!(
                "invalid address range: {}-{}",
                format_ip(is_v6, &start),
                format_ip(is_v6, &end)
            ));
        }
        if let Some(prev) = routes.last() {
            if prev.is_v6 && !is_v6 {
                return Err("address ranges are not ordered by IP version".to_string());
            }
            if prev.is_v6 == is_v6 {
                if prev.protocol > protocol {
                    return Err("address ranges are not ordered by IP protocol".to_string());
                }
                if prev.protocol == protocol && cmp_ip(is_v6, &prev.end, &start).is_ge() {
                    return Err(format!(
                        "address ranges overlap: {} and {}",
                        format_ip(is_v6, &prev.end),
                        format_ip(is_v6, &start)
                    ));
                }
            }
        }
        routes.push(AddressRange {
            is_v6,
            start,
            end,
            protocol,
        });
    }
    Ok(routes)
}

pub fn encode_address_capsule(capsule_type: u64, addresses: &[AssignedAddress]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(addresses.len() * 20);
    for a in addresses {
        append_varint(&mut payload, a.request_id);
        if a.is_v6 {
            payload.push(6);
            payload.extend_from_slice(&a.addr);
        } else {
            payload.push(4);
            payload.extend_from_slice(&a.addr[..4]);
        }
        payload.push(a.prefix_bits);
    }
    encode_capsule(capsule_type, &payload)
}

pub fn encode_route_capsule(routes: &[AddressRange]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(routes.len() * 34);
    for r in routes {
        if r.is_v6 {
            payload.push(6);
            payload.extend_from_slice(&r.start);
            payload.extend_from_slice(&r.end);
        } else {
            payload.push(4);
            payload.extend_from_slice(&r.start[..4]);
            payload.extend_from_slice(&r.end[..4]);
        }
        payload.push(r.protocol);
    }
    encode_capsule(CAPSULE_TYPE_ROUTE_ADVERTISEMENT, &payload)
}

pub fn ranges_from_prefixes(
    prefixes: &[(bool, [u8; 16], u8)],
    protocol: u8,
) -> Vec<AddressRange> {
    let mut r4: Vec<(u32, u32)> = Vec::new();
    let mut r6: Vec<(u128, u128)> = Vec::new();

    for &(is_v6, addr, bits) in prefixes {
        if !is_v6 {
            let v = u32::from_be_bytes([addr[0], addr[1], addr[2], addr[3]]);
            let b = bits.min(32);
            let mask = if b == 0 { 0 } else { !0u32 << (32 - b) };
            let start = v & mask;
            let end = start | !mask;
            r4.push((start, end));
        } else {
            let v = u128::from_be_bytes(addr);
            let b = bits.min(128);
            let mask = if b == 0 { 0 } else { !0u128 << (128 - b) };
            let start = v & mask;
            let end = start | !mask;
            r6.push((start, end));
        }
    }

    r4.sort_unstable_by_key(|x| x.0);
    let mut m4: Vec<(u32, u32)> = Vec::with_capacity(r4.len());
    for (s, e) in r4 {
        if let Some(last) = m4.last_mut() {
            if s <= last.1.saturating_add(1) {
                if e > last.1 {
                    last.1 = e;
                }
                continue;
            }
        }
        m4.push((s, e));
    }

    r6.sort_unstable_by_key(|x| x.0);
    let mut m6: Vec<(u128, u128)> = Vec::with_capacity(r6.len());
    for (s, e) in r6 {
        if let Some(last) = m6.last_mut() {
            if s <= last.1.saturating_add(1) {
                if e > last.1 {
                    last.1 = e;
                }
                continue;
            }
        }
        m6.push((s, e));
    }

    let mut out = Vec::with_capacity(m4.len() + m6.len());
    for (s, e) in m4 {
        let mut start = [0u8; 16];
        let mut end = [0u8; 16];
        start[..4].copy_from_slice(&s.to_be_bytes());
        end[..4].copy_from_slice(&e.to_be_bytes());
        out.push(AddressRange {
            is_v6: false,
            start,
            end,
            protocol,
        });
    }
    for (s, e) in m6 {
        out.push(AddressRange {
            is_v6: true,
            start: s.to_be_bytes(),
            end: e.to_be_bytes(),
            protocol,
        });
    }
    out
}

// --- MASQUE URI Template ---

#[derive(Debug, Clone)]
struct TemplateExpr {
    operator: u8,
    variables: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct MasqueTemplate {
    literals: Vec<String>,
    expressions: Vec<TemplateExpr>,
    path_segments: Vec<String>, // length = path_variables.len() + 1
    path_variables: Vec<String>,
    query_variables: Vec<(String, String)>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MasqueScope {
    pub domain: String,
    pub has_prefix: bool,
    pub is_v6: bool,
    pub prefix_addr: [u8; 16],
    pub prefix_bits: u8,
    pub protocol: u8,
}

impl MasqueTemplate {
    pub fn parse(input_path: &str) -> Result<Self, String> {
        let path = if input_path.is_empty() {
            DEFAULT_MASQUE_PATH
        } else {
            input_path
        };
        if !path.starts_with('/') {
            return Err(format!("path must start with a slash: {}", path));
        }
        for &b in path.as_bytes() {
            if !(0x21..=0x7E).contains(&b) {
                return Err(format!("path contains invalid characters: {}", path));
            }
        }

        let mut literals = Vec::new();
        let mut expressions = Vec::new();
        let mut path_segments: Vec<String> = vec![String::new()];
        let mut path_variables = Vec::new();
        let mut query_variables: Vec<(String, String)> = Vec::new();
        let mut query_var_idx: HashMap<String, usize> = HashMap::new();
        let mut in_query = false;
        let mut remaining = path;

        while let Some(open) = remaining.find('{') {
            let closing = remaining[open..]
                .find('}')
                .ok_or_else(|| format!("unterminated expression in path: {}", path))?;
            let literal = &remaining[..open];
            let mut body = &remaining[open + 1..open + closing];
            remaining = &remaining[open + closing + 1..];

            if body.is_empty() {
                return Err(format!("empty expression in path: {}", path));
            }
            let mut operator = 0u8;
            match body.as_bytes()[0] {
                b'?' | b'&' => {
                    operator = body.as_bytes()[0];
                    body = &body[1..];
                }
                b'+' | b'#' | b'.' | b'/' | b';' => {
                    return Err(format!("unsupported expression operator in path: {}", path));
                }
                _ => {}
            }
            let variables: Vec<String> = body.split(',').map(|s| s.to_string()).collect();
            for v in &variables {
                if v.is_empty() || v.contains(':') || v.contains('*') {
                    return Err(format!("unsupported expression in path: {}", path));
                }
            }

            if !in_query {
                if let Some((lit_path, _)) = literal.split_once('?') {
                    in_query = true;
                    path_segments.last_mut().unwrap().push_str(lit_path);
                } else if operator != 0 {
                    in_query = true;
                    path_segments.last_mut().unwrap().push_str(literal);
                } else {
                    if variables.len() != 1 {
                        return Err(format!("unsupported expression in path: {}", path));
                    }
                    path_segments.last_mut().unwrap().push_str(literal);
                    path_segments.push(String::new());
                    path_variables.push(variables[0].clone());
                }
            }
            if in_query && operator == 0 {
                let start_idx = literal
                    .rfind(|c| c == '?' || c == '&')
                    .map(|idx| idx + 1)
                    .unwrap_or(0);
                let query_key = &literal[start_idx..];
                if variables.len() != 1 || query_key.len() < 2 || !query_key.ends_with('=') {
                    return Err(format!("unsupported expression in path: {}", path));
                }
                let k = query_key.trim_end_matches('=').to_string();
                let v = variables[0].clone();
                if let Some(&pos) = query_var_idx.get(&k) {
                    query_variables[pos].1 = v;
                } else {
                    query_var_idx.insert(k.clone(), query_variables.len());
                    query_variables.push((k, v));
                }
            }

            literals.push(literal.to_string());
            expressions.push(TemplateExpr {
                operator,
                variables,
            });
        }

        if !in_query {
            let rem_path = remaining.split('?').next().unwrap_or(remaining);
            path_segments.last_mut().unwrap().push_str(rem_path);
        }
        literals.push(remaining.to_string());

        Ok(Self {
            literals,
            expressions,
            path_segments,
            path_variables,
            query_variables,
        })
    }

    pub fn expand(&self) -> String {
        let mut result = String::new();
        for (i, item) in self.expressions.iter().enumerate() {
            result.push_str(&self.literals[i]);
            let mut separator = item.operator;
            for var in &item.variables {
                if var != "target" && var != "ipproto" {
                    continue;
                }
                if separator != 0 {
                    result.push(separator as char);
                    result.push_str(var);
                    result.push('=');
                    separator = b'&';
                }
                result.push('*');
            }
        }
        if let Some(last) = self.literals.last() {
            result.push_str(last);
        }
        result
    }

    pub fn match_url(
        &self,
        escaped_path: &str,
        raw_query: &str,
    ) -> Result<Option<MasqueScope>, String> {
        let mut captures = vec![String::new(); self.path_variables.len()];
        if !match_path_segments(escaped_path, &self.path_segments, 0, &mut captures) {
            return Ok(None);
        }

        let mut target = "*".to_string();
        let mut protocol = "*".to_string();
        let query = parse_url_query(raw_query);

        for item in &self.expressions {
            if item.operator == 0 {
                continue;
            }
            for var in &item.variables {
                if let Some(val) = query.get(var.as_str()) {
                    if var == "target" {
                        target = val.clone();
                    } else if var == "ipproto" {
                        protocol = val.clone();
                    }
                }
            }
        }
        for (qk, var) in &self.query_variables {
            if let Some(val) = query.get(qk.as_str()) {
                if var == "target" {
                    target = val.clone();
                } else if var == "ipproto" {
                    protocol = val.clone();
                }
            }
        }
        for (i, var) in self.path_variables.iter().enumerate() {
            let value = path_unescape(&captures[i])
                .map_err(|e| format!("decode {}: {}", var, e))?;
            if var == "target" {
                target = value;
            } else if var == "ipproto" {
                protocol = value;
            }
        }

        let mut scope = MasqueScope::default();
        match target.as_str() {
            "" => return Err("empty target".to_string()),
            "*" => {}
            other => match parse_target_prefix(other) {
                Ok((is_v6, addr, bits)) => {
                    scope.has_prefix = true;
                    scope.is_v6 = is_v6;
                    scope.prefix_addr = addr;
                    scope.prefix_bits = bits;
                }
                Err(e) => {
                    if other.contains(':') || other.contains('/') {
                        return Err(format!("parse target: {}", e));
                    }
                    scope.domain = other.to_string();
                }
            },
        }

        if protocol != "*" {
            if protocol.is_empty() || !protocol.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("invalid ipproto: {}", protocol));
            }
            let proto_num = protocol
                .parse::<u8>()
                .map_err(|_| format!("invalid ipproto: {}", protocol))?;
            scope.protocol = proto_num;
        }

        Ok(Some(scope))
    }
}

fn match_path_segments(
    rem: &str,
    segments: &[String],
    idx: usize,
    captures: &mut [String],
) -> bool {
    let lit = &segments[idx];
    if !rem.starts_with(lit.as_str()) {
        return false;
    }
    let after_lit = &rem[lit.len()..];
    if idx + 1 == segments.len() {
        return after_lit.is_empty();
    }
    let max_cap = after_lit.find('/').unwrap_or(after_lit.len());
    for cap_len in (0..=max_cap).rev() {
        if !after_lit.is_char_boundary(cap_len) {
            continue;
        }
        if match_path_segments(&after_lit[cap_len..], segments, idx + 1, captures) {
            captures[idx] = after_lit[..cap_len].to_string();
            return true;
        }
    }
    false
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn unescape_bytes(s: &str, plus_as_space: bool) -> Result<String, String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err("invalid URL escape".to_string());
                }
                let hi = hex_val(bytes[i + 1]).ok_or_else(|| "invalid URL escape".to_string())?;
                let lo = hex_val(bytes[i + 2]).ok_or_else(|| "invalid URL escape".to_string())?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b'+' if plus_as_space => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

fn path_unescape(s: &str) -> Result<String, String> {
    unescape_bytes(s, false)
}

fn parse_url_query(raw_query: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in raw_query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k_raw, v_raw) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        if let (Ok(k), Ok(v)) = (unescape_bytes(k_raw, true), unescape_bytes(v_raw, true)) {
            map.entry(k).or_insert(v);
        }
    }
    map
}

fn parse_target_prefix(target: &str) -> Result<(bool, [u8; 16], u8), String> {
    if target.contains('%') {
        return Err(format!("zone identifiers are not supported: {}", target));
    }
    let (ip_str, bits_opt) = match target.split_once('/') {
        Some((a, b)) => (a, Some(b)),
        None => (target, None),
    };
    let ip: IpAddr = ip_str
        .parse()
        .map_err(|e: std::net::AddrParseError| e.to_string())?;
    match ip {
        IpAddr::V4(v4) => {
            let bits = match bits_opt {
                Some(b_str) => {
                    if b_str.is_empty() || !b_str.bytes().all(|c| c.is_ascii_digit()) {
                        return Err(format!("invalid prefix length: {}", target));
                    }
                    let b = b_str
                        .parse::<u8>()
                        .map_err(|_| format!("invalid prefix length: {}", target))?;
                    if b > 32 {
                        return Err(format!("invalid prefix length: {}", target));
                    }
                    b
                }
                None => 32,
            };
            let octets = v4.octets();
            if has_host_bits_v4(octets, bits) {
                return Err(format!("prefix has host bits set: {}", target));
            }
            let mut addr = [0u8; 16];
            addr[..4].copy_from_slice(&octets);
            Ok((false, addr, bits))
        }
        IpAddr::V6(v6) => {
            let bits = match bits_opt {
                Some(b_str) => {
                    if b_str.is_empty() || !b_str.bytes().all(|c| c.is_ascii_digit()) {
                        return Err(format!("invalid prefix length: {}", target));
                    }
                    let b = b_str
                        .parse::<u8>()
                        .map_err(|_| format!("invalid prefix length: {}", target))?;
                    if b > 128 {
                        return Err(format!("invalid prefix length: {}", target));
                    }
                    b
                }
                None => 128,
            };
            let octets = v6.octets();
            if has_host_bits_v6(octets, bits) {
                return Err(format!("prefix has host bits set: {}", target));
            }
            Ok((true, octets, bits))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_varint_and_masque_capsules() {
        for &v in &[0u64, 63, 64, 16383, 16384, (1 << 30) - 1, 1 << 30, (1 << 62) - 1] {
            let mut buf = [0u8; 8];
            let n = put_varint(&mut buf, v);
            assert_eq!(n, varint_len(v));
            assert_eq!(decode_varint(&buf[..n]), Some((v, n)));
        }

        let mut addr4 = [0u8; 16];
        addr4[..4].copy_from_slice(&[10, 0, 0, 0]);
        let cap = encode_address_capsule(
            CAPSULE_TYPE_ADDRESS_ASSIGN,
            &[AssignedAddress {
                request_id: 1,
                is_v6: false,
                addr: addr4,
                prefix_bits: 24,
            }],
        );
        let (ct, n1) = decode_varint(&cap).unwrap();
        assert_eq!(ct, CAPSULE_TYPE_ADDRESS_ASSIGN);
        let (clen, n2) = decode_varint(&cap[n1..]).unwrap();
        let addrs = parse_addresses(&cap[n1 + n2..n1 + n2 + (clen as usize)]).unwrap();
        assert_eq!(addrs.len(), 1);
        assert_eq!(addrs[0].prefix_bits, 24);

        let mut p1 = [0u8; 16];
        p1[..4].copy_from_slice(&[192, 168, 0, 0]);
        let mut p2 = [0u8; 16];
        p2[..4].copy_from_slice(&[192, 168, 1, 0]);
        let merged = ranges_from_prefixes(&[(false, p1, 24), (false, p2, 24)], 0);
        assert_eq!(merged.len(), 1);
        assert_eq!(&merged[0].start[..4], &[192, 168, 0, 0]);
        assert_eq!(&merged[0].end[..4], &[192, 168, 1, 255]);
    }

    #[test]
    fn test_masque_template_expand_and_match() {
        let tpl = MasqueTemplate::parse("").unwrap();
        assert_eq!(tpl.expand(), "/.well-known/masque/ip/*/*/");
        let m = tpl
            .match_url("/.well-known/masque/ip/10.0.0.0%2F24/17/", "")
            .unwrap()
            .unwrap();
        assert!(m.has_prefix && !m.is_v6);
        assert_eq!(m.prefix_bits, 24);
        assert_eq!(m.protocol, 17);
    }
}
