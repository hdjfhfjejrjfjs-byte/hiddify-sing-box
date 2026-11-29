use std::ptr;

use hiddify_net::capsule::{
    decode_varint, encode_address_capsule, encode_capsule, encode_route_capsule, parse_addresses,
    parse_routes, put_varint, ranges_from_prefixes, varint_len, AddressRange, AssignedAddress,
    MasqueTemplate,
};
use hiddify_net::sanitize::sanitize_report_text;
use hiddify_net::stun::{
    build_binding_request, matches_transaction, new_transaction_id, parse_response, StunAddr,
    ATTR_CHANGE_REQUEST,
};

use crate::{slice_from_raw, write_err, HiddifyBuf};

#[no_mangle]
pub unsafe extern "C" fn hiddify_sanitize_report_text(
    ptr: *const u8,
    len: usize,
    out_buf: *mut HiddifyBuf,
) {
    let input = slice_from_raw(ptr, len);
    *out_buf = HiddifyBuf::from_vec(sanitize_report_text(input));
}

// --- STUN FFI ---

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CStunAddr {
    pub valid: u8,
    pub is_v6: u8,
    pub ip: [u8; 16],
    pub port: u16,
}

impl From<StunAddr> for CStunAddr {
    fn from(a: StunAddr) -> Self {
        Self {
            valid: u8::from(a.valid),
            is_v6: u8::from(a.is_v6),
            ip: a.ip,
            port: a.port,
        }
    }
}

#[repr(C)]
pub struct CStunParsed {
    pub xor_mapped: CStunAddr,
    pub mapped: CStunAddr,
    pub other: CStunAddr,
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_stun_new_txid(out_txid: *mut u8) {
    let id = new_transaction_id();
    ptr::copy_nonoverlapping(id.as_ptr(), out_txid, 12);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_stun_build_request(
    txid_ptr: *const u8,
    has_change: u8,
    change_flags: u8,
    out_buf: *mut HiddifyBuf,
) {
    let mut txid = [0u8; 12];
    txid.copy_from_slice(slice_from_raw(txid_ptr, 12));
    let val = [0u8, 0, 0, change_flags];
    let pkt = if has_change != 0 {
        build_binding_request(&txid, &[(ATTR_CHANGE_REQUEST, &val)])
    } else {
        build_binding_request(&txid, &[])
    };
    *out_buf = HiddifyBuf::from_vec(pkt);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_stun_matches_txid(
    pkt_ptr: *const u8,
    pkt_len: usize,
    txid_ptr: *const u8,
) -> u8 {
    let mut txid = [0u8; 12];
    txid.copy_from_slice(slice_from_raw(txid_ptr, 12));
    u8::from(matches_transaction(slice_from_raw(pkt_ptr, pkt_len), &txid))
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_stun_parse_response(
    pkt_ptr: *const u8,
    pkt_len: usize,
    txid_ptr: *const u8,
    out_parsed: *mut CStunParsed,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let mut txid = [0u8; 12];
    txid.copy_from_slice(slice_from_raw(txid_ptr, 12));
    match parse_response(slice_from_raw(pkt_ptr, pkt_len), &txid) {
        Ok(p) => {
            *out_parsed = CStunParsed {
                xor_mapped: p.xor_mapped.into(),
                mapped: p.mapped.into(),
                other: p.other.into(),
            };
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

// --- QUIC Varint & MASQUE Capsule/Template FFI ---

#[no_mangle]
pub unsafe extern "C" fn hiddify_quic_varint_len(val: u64) -> usize {
    varint_len(val)
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_quic_put_varint(dst_ptr: *mut u8, dst_len: usize, val: u64) -> usize {
    let dst = std::slice::from_raw_parts_mut(dst_ptr, dst_len);
    put_varint(dst, val)
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_quic_decode_varint(
    ptr: *const u8,
    len: usize,
    out_val: *mut u64,
    out_consumed: *mut usize,
) -> u8 {
    match decode_varint(slice_from_raw(ptr, len)) {
        Some((v, n)) => {
            *out_val = v;
            *out_consumed = n;
            1
        }
        None => 0,
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_masque_encode_capsule(
    capsule_type: u64,
    ptr: *const u8,
    len: usize,
    out_buf: *mut HiddifyBuf,
) {
    *out_buf = HiddifyBuf::from_vec(encode_capsule(capsule_type, slice_from_raw(ptr, len)));
}

/// Packed AssignedAddress format: 26 bytes per entry:
/// `[request_id: u64 NE][is_v6: u8][addr: [u8; 16]][prefix_bits: u8]`
#[no_mangle]
pub unsafe extern "C" fn hiddify_masque_parse_addresses(
    ptr: *const u8,
    len: usize,
    out_packed: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    match parse_addresses(slice_from_raw(ptr, len)) {
        Ok(list) => {
            let mut raw = Vec::with_capacity(list.len() * 26);
            for a in list {
                raw.extend_from_slice(&a.request_id.to_ne_bytes());
                raw.push(u8::from(a.is_v6));
                raw.extend_from_slice(&a.addr);
                raw.push(a.prefix_bits);
            }
            *out_packed = HiddifyBuf::from_vec(raw);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_masque_encode_address_capsule(
    capsule_type: u64,
    packed_ptr: *const u8,
    count: usize,
    out_buf: *mut HiddifyBuf,
) {
    let raw = slice_from_raw(packed_ptr, count * 26);
    let mut addrs = Vec::with_capacity(count);
    for c in raw.chunks_exact(26) {
        let request_id = u64::from_ne_bytes(c[0..8].try_into().unwrap());
        let is_v6 = c[8] != 0;
        let mut addr = [0u8; 16];
        addr.copy_from_slice(&c[9..25]);
        let prefix_bits = c[25];
        addrs.push(AssignedAddress {
            request_id,
            is_v6,
            addr,
            prefix_bits,
        });
    }
    *out_buf = HiddifyBuf::from_vec(encode_address_capsule(capsule_type, &addrs));
}

/// Packed AddressRange format: 34 bytes per entry:
/// `[is_v6: u8][start: [u8; 16]][end: [u8; 16]][protocol: u8]`
#[no_mangle]
pub unsafe extern "C" fn hiddify_masque_parse_routes(
    ptr: *const u8,
    len: usize,
    out_packed: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    match parse_routes(slice_from_raw(ptr, len)) {
        Ok(list) => {
            let mut raw = Vec::with_capacity(list.len() * 34);
            for r in list {
                raw.push(u8::from(r.is_v6));
                raw.extend_from_slice(&r.start);
                raw.extend_from_slice(&r.end);
                raw.push(r.protocol);
            }
            *out_packed = HiddifyBuf::from_vec(raw);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_masque_encode_route_capsule(
    packed_ptr: *const u8,
    count: usize,
    out_buf: *mut HiddifyBuf,
) {
    let raw = slice_from_raw(packed_ptr, count * 34);
    let mut routes = Vec::with_capacity(count);
    for c in raw.chunks_exact(34) {
        let is_v6 = c[0] != 0;
        let mut start = [0u8; 16];
        let mut end = [0u8; 16];
        start.copy_from_slice(&c[1..17]);
        end.copy_from_slice(&c[17..33]);
        let protocol = c[33];
        routes.push(AddressRange {
            is_v6,
            start,
            end,
            protocol,
        });
    }
    *out_buf = HiddifyBuf::from_vec(encode_route_capsule(&routes));
}

/// Packed prefix input: 18 bytes per entry `[is_v6: u8][addr: [u8; 16]][bits: u8]`.
#[no_mangle]
pub unsafe extern "C" fn hiddify_masque_ranges_from_prefixes(
    packed_ptr: *const u8,
    count: usize,
    protocol: u8,
    out_packed_routes: *mut HiddifyBuf,
) {
    let raw = slice_from_raw(packed_ptr, count * 18);
    let mut prefixes = Vec::with_capacity(count);
    for c in raw.chunks_exact(18) {
        let is_v6 = c[0] != 0;
        let mut addr = [0u8; 16];
        addr.copy_from_slice(&c[1..17]);
        let bits = c[17];
        prefixes.push((is_v6, addr, bits));
    }
    let routes = ranges_from_prefixes(&prefixes, protocol);
    let mut out = Vec::with_capacity(routes.len() * 34);
    for r in routes {
        out.push(u8::from(r.is_v6));
        out.extend_from_slice(&r.start);
        out.extend_from_slice(&r.end);
        out.push(r.protocol);
    }
    *out_packed_routes = HiddifyBuf::from_vec(out);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_masque_template_new(
    path_ptr: *const u8,
    path_len: usize,
    out_handle: *mut usize,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let path = match std::str::from_utf8(slice_from_raw(path_ptr, path_len)) {
        Ok(s) => s,
        Err(_) => {
            return write_err(out_err, "path contains invalid characters".to_string());
        }
    };
    match MasqueTemplate::parse(path) {
        Ok(tpl) => {
            *out_handle = Box::into_raw(Box::new(tpl)) as usize;
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_masque_template_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut MasqueTemplate));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_masque_template_expand(
    handle: usize,
    out_buf: *mut HiddifyBuf,
) {
    let tpl = &*(handle as *const MasqueTemplate);
    *out_buf = HiddifyBuf::from_vec(tpl.expand().into_bytes());
}

#[repr(C)]
pub struct CMasqueScope {
    pub matched: u8,
    pub has_prefix: u8,
    pub is_v6: u8,
    pub prefix_addr: [u8; 16],
    pub prefix_bits: u8,
    pub protocol: u8,
    pub domain: HiddifyBuf,
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_masque_template_match(
    handle: usize,
    escaped_path_ptr: *const u8,
    escaped_path_len: usize,
    query_ptr: *const u8,
    query_len: usize,
    out_scope: *mut CMasqueScope,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let tpl = &*(handle as *const MasqueTemplate);
    let escaped_path = String::from_utf8_lossy(slice_from_raw(escaped_path_ptr, escaped_path_len));
    let raw_query = String::from_utf8_lossy(slice_from_raw(query_ptr, query_len));
    match tpl.match_url(&escaped_path, &raw_query) {
        Ok(Some(s)) => {
            *out_scope = CMasqueScope {
                matched: 1,
                has_prefix: u8::from(s.has_prefix),
                is_v6: u8::from(s.is_v6),
                prefix_addr: s.prefix_addr,
                prefix_bits: s.prefix_bits,
                protocol: s.protocol,
                domain: HiddifyBuf::from_vec(s.domain.into_bytes()),
            };
            0
        }
        Ok(None) => {
            *out_scope = CMasqueScope {
                matched: 0,
                has_prefix: 0,
                is_v6: 0,
                prefix_addr: [0u8; 16],
                prefix_bits: 0,
                protocol: 0,
                domain: HiddifyBuf::empty(),
            };
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_windivert_encode_filter(
    kind: u8,
    packed_addrs_ptr: *const u8,
    packed_addrs_len: usize,
    port_a: u16,
    port_b: u16,
    out_flags: *mut u64,
    out_bytecode: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    use hiddify_net::windivert_filter::*;

    let raw = slice_from_raw(packed_addrs_ptr, packed_addrs_len);
    let mut addrs: Vec<&[u8]> = Vec::new();
    let mut off = 0usize;
    while off < raw.len() {
        let alen = raw[off] as usize;
        off += 1;
        if off + alen > raw.len() {
            return write_err(out_err, "windivert: filter: invalid address".to_string());
        }
        addrs.push(&raw[off..off + alen]);
        off += alen;
    }

    let res = match kind {
        KIND_REJECT => Ok(encode_reject()),
        KIND_OUTBOUND_TCP => {
            if addrs.len() != 2 {
                Err("windivert: filter: invalid address port".to_string())
            } else {
                encode_outbound_tcp(addrs[0], port_a, addrs[1], port_b)
            }
        }
        KIND_INBOUND_TCP_PORT_RANGE => encode_inbound_tcp_port_range(&addrs, port_a, port_b),
        KIND_INBOUND_UDP_PORT_RANGE => encode_inbound_udp_port_range(&addrs, port_a, port_b),
        KIND_INBOUND_ICMP_ECHO_REPLY => encode_inbound_icmp_echo_reply(&addrs),
        KIND_INBOUND_ICMP_ERROR => encode_inbound_icmp_error(&addrs),
        _ => Err("windivert: filter: unknown filter kind".to_string()),
    };

    match res {
        Ok((bytes, flags)) => {
            if !out_flags.is_null() {
                *out_flags = flags;
            }
            *out_bytecode = HiddifyBuf::from_vec(bytes);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}
