use std::ptr;

use hiddify_tun::flow_fragment::{FragmentKey, FragmentTable};
use hiddify_tun::flow_nat::{allocate_selector, within_ranges, FlowKey, FlowTable, SelectorRange};
use hiddify_tun::flow_parse::{
    ip_transport_protocol, parse_embedded, parse_forward_packet, parse_fragment, parse_transport,
    skip_ipv6_ext_headers, ParsedForwardPacket,
};
use hiddify_tun::flow_rewrite::{
    apply_rewrite, apply_rewrite_addresses, apply_rewrite_raw, clamp_tcp_mss, recompute_checksums,
    rewrite_embedded_side, RewriteRule,
};
use hiddify_tun::icmp_error::{
    build_icmp_error, build_icmpv4_error_direct, build_icmpv6_error_direct,
};

use crate::{slice_from_raw, HiddifyBuf};

#[repr(C)]
pub struct CTunForwardPacket {
    pub ip_version: u8,
    pub protocol: u8,
    pub transport_offset: usize,
    pub transport_len: usize,
    pub src_addr: [u8; 16],
    pub dst_addr: [u8; 16],
    pub src_port: u16,
    pub dst_port: u16,
    pub tcp_flags: u8,
    pub icmp_type: u8,
    pub fragment: u8,
    pub has_flow: u8,
}

#[repr(C)]
pub struct CTunEmbeddedPacket {
    pub ip_version: u8,
    pub protocol: u8,
    pub payload_offset: usize,
    pub src_addr: [u8; 16],
    pub dst_addr: [u8; 16],
    pub src_port: u16,
    pub dst_port: u16,
}

#[repr(C)]
pub struct CTunFragmentInfo {
    pub protocol: u8,
    pub id: u32,
    pub offset: usize,
    pub more: u8,
    pub payload_offset: usize,
    pub payload_len: usize,
}

#[repr(C)]
pub struct CTunFragmentKey {
    pub is_v6: u8,
    pub src: [u8; 16],
    pub dst: [u8; 16],
    pub protocol: u8,
    pub id: u32,
}

#[repr(C)]
pub struct CTunFlowKey {
    pub protocol: u8,
    pub is_v6: u8,
    pub src_addr: [u8; 16],
    pub src_port: u16,
    pub dst_addr: [u8; 16],
    pub dst_port: u16,
}

#[repr(C)]
pub struct CTunRewriteRule {
    pub has_src_addr: u8,
    pub src_addr: [u8; 16],
    pub src_addr_len: usize,
    pub src_port: u16,
    pub rewrite_src_port: u8,
    pub has_dst_addr: u8,
    pub dst_addr: [u8; 16],
    pub dst_addr_len: usize,
    pub dst_port: u16,
    pub rewrite_dst_port: u8,
}

#[repr(C)]
pub struct CTunSelectorRange {
    pub start: u16,
    pub count: u16,
}

impl From<CTunRewriteRule> for RewriteRule {
    fn from(r: CTunRewriteRule) -> Self {
        Self {
            has_src_addr: r.has_src_addr != 0,
            src_addr: r.src_addr,
            src_addr_len: r.src_addr_len,
            src_port: r.src_port,
            rewrite_src_port: r.rewrite_src_port != 0,
            has_dst_addr: r.has_dst_addr != 0,
            dst_addr: r.dst_addr,
            dst_addr_len: r.dst_addr_len,
            dst_port: r.dst_port,
            rewrite_dst_port: r.rewrite_dst_port != 0,
        }
    }
}

impl From<CTunFragmentKey> for FragmentKey {
    fn from(k: CTunFragmentKey) -> Self {
        Self {
            is_v6: k.is_v6,
            src: k.src,
            dst: k.dst,
            protocol: k.protocol,
            id: k.id,
        }
    }
}

impl From<CTunFlowKey> for FlowKey {
    fn from(k: CTunFlowKey) -> Self {
        Self {
            protocol: k.protocol,
            is_v6: k.is_v6,
            src_addr: k.src_addr,
            src_port: k.src_port,
            dst_addr: k.dst_addr,
            dst_port: k.dst_port,
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_parse_forward(
    pkt_ptr: *const u8,
    pkt_len: usize,
    out: *mut CTunForwardPacket,
) -> u8 {
    let pkt = slice_from_raw(pkt_ptr, pkt_len);
    match parse_forward_packet(pkt) {
        Some(p) => {
            *out = CTunForwardPacket {
                ip_version: p.ip_version,
                protocol: p.protocol,
                transport_offset: p.transport_offset,
                transport_len: p.transport_len,
                src_addr: p.src_addr,
                dst_addr: p.dst_addr,
                src_port: p.src_port,
                dst_port: p.dst_port,
                tcp_flags: p.tcp_flags,
                icmp_type: p.icmp_type,
                fragment: if p.fragment { 1 } else { 0 },
                has_flow: if p.has_flow { 1 } else { 0 },
            };
            1
        }
        None => 0,
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_parse_transport(
    pkt_ptr: *const u8,
    pkt_len: usize,
    offset: usize,
    len: usize,
    io: *mut CTunForwardPacket,
) {
    let pkt = slice_from_raw(pkt_ptr, pkt_len);
    let cur = &*io;
    let mut p = ParsedForwardPacket {
        ip_version: cur.ip_version,
        protocol: cur.protocol,
        transport_offset: cur.transport_offset,
        transport_len: cur.transport_len,
        src_addr: cur.src_addr,
        dst_addr: cur.dst_addr,
        src_port: cur.src_port,
        dst_port: cur.dst_port,
        tcp_flags: cur.tcp_flags,
        icmp_type: cur.icmp_type,
        fragment: cur.fragment != 0,
        has_flow: cur.has_flow != 0,
    };
    parse_transport(&mut p, pkt, offset, len);
    *io = CTunForwardPacket {
        ip_version: p.ip_version,
        protocol: p.protocol,
        transport_offset: p.transport_offset,
        transport_len: p.transport_len,
        src_addr: p.src_addr,
        dst_addr: p.dst_addr,
        src_port: p.src_port,
        dst_port: p.dst_port,
        tcp_flags: p.tcp_flags,
        icmp_type: p.icmp_type,
        fragment: if p.fragment { 1 } else { 0 },
        has_flow: if p.has_flow { 1 } else { 0 },
    };
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_skip_ipv6_ext(
    protocol: u8,
    payload_ptr: *const u8,
    payload_len: usize,
    out_proto: *mut u8,
    out_skip: *mut usize,
    out_fragment: *mut u8,
    out_present: *mut u8,
) {
    let payload = slice_from_raw(payload_ptr, payload_len);
    let (proto, skip, frag, present) = skip_ipv6_ext_headers(protocol, payload);
    *out_proto = proto;
    *out_skip = skip;
    *out_fragment = if frag { 1 } else { 0 };
    *out_present = if present { 1 } else { 0 };
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_parse_embedded(
    inner_ptr: *const u8,
    inner_len: usize,
    out: *mut CTunEmbeddedPacket,
) -> u8 {
    match parse_embedded(slice_from_raw(inner_ptr, inner_len)) {
        Some(e) => {
            *out = CTunEmbeddedPacket {
                ip_version: e.ip_version,
                protocol: e.protocol,
                payload_offset: e.payload_offset,
                src_addr: e.src_addr,
                dst_addr: e.dst_addr,
                src_port: e.src_port,
                dst_port: e.dst_port,
            };
            1
        }
        None => 0,
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_parse_fragment(
    pkt_ptr: *const u8,
    pkt_len: usize,
    out: *mut CTunFragmentInfo,
) -> u8 {
    match parse_fragment(slice_from_raw(pkt_ptr, pkt_len)) {
        Some(f) => {
            *out = CTunFragmentInfo {
                protocol: f.protocol,
                id: f.id,
                offset: f.offset,
                more: if f.more { 1 } else { 0 },
                payload_offset: f.payload_offset,
                payload_len: f.payload_len,
            };
            1
        }
        None => 0,
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_ip_transport_proto(
    pkt_ptr: *const u8,
    pkt_len: usize,
    out_proto: *mut u8,
) -> u8 {
    match ip_transport_protocol(slice_from_raw(pkt_ptr, pkt_len)) {
        Some(p) => {
            *out_proto = p;
            1
        }
        None => 0,
    }
}

// --- FragmentTable FFI ---

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_frag_table_new() -> usize {
    Box::into_raw(Box::new(FragmentTable::new())) as usize
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_frag_table_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut FragmentTable));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_frag_table_insert(
    handle: usize,
    key: CTunFragmentKey,
    entry_id: u64,
    received: usize,
    now_ns: i64,
    out_evicted: *mut HiddifyBuf,
) -> u8 {
    if handle == 0 {
        *out_evicted = HiddifyBuf::empty();
        return 0;
    }
    let (ok, evicted) = (*(handle as *mut FragmentTable)).insert(key.into(), entry_id, received, now_ns);
    if evicted.is_empty() {
        *out_evicted = HiddifyBuf::empty();
    } else {
        let mut raw = Vec::with_capacity(evicted.len() * 8);
        for id in evicted {
            raw.extend_from_slice(&id.to_le_bytes());
        }
        *out_evicted = HiddifyBuf::from_vec(raw);
    }
    if ok { 1 } else { 0 }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_frag_table_remove(
    handle: usize,
    key: CTunFragmentKey,
    out_removed_id: *mut u64,
) -> u8 {
    if handle == 0 {
        return 0;
    }
    let fk: FragmentKey = key.into();
    match (*(handle as *mut FragmentTable)).remove(&fk) {
        Some(id) => {
            *out_removed_id = id;
            1
        }
        None => 0,
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_frag_table_lookup(
    handle: usize,
    key: CTunFragmentKey,
    offset: usize,
    payload_len: usize,
    more: u8,
    now_ns: i64,
    out_entry_id: *mut u64,
    out_removed: *mut u8,
) -> u8 {
    if handle == 0 {
        *out_removed = 0;
        return 0;
    }
    let fk: FragmentKey = key.into();
    match (*(handle as *mut FragmentTable)).lookup(&fk, offset, payload_len, more != 0, now_ns) {
        hiddify_tun::flow_fragment::FragmentLookup::NotFound => {
            *out_removed = 0;
            0
        }
        hiddify_tun::flow_fragment::FragmentLookup::Expired(id) => {
            *out_entry_id = id;
            *out_removed = 1;
            0
        }
        hiddify_tun::flow_fragment::FragmentLookup::Found {
            entry_id,
            completed,
        } => {
            *out_entry_id = entry_id;
            *out_removed = if completed { 1 } else { 0 };
            1
        }
    }
}

// --- FlowTable & Selector Allocation FFI ---

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_flow_table_new() -> usize {
    Box::into_raw(Box::new(FlowTable::new())) as usize
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_flow_table_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut FlowTable));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_flow_table_lookup(
    handle: usize,
    key: CTunFlowKey,
    out_flow_id: *mut u64,
) -> u8 {
    if handle == 0 {
        return 0;
    }
    let fk: FlowKey = key.into();
    match (*(handle as *const FlowTable)).lookup(&fk) {
        Some(id) => {
            *out_flow_id = id;
            1
        }
        None => 0,
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_flow_table_insert_if_absent(
    handle: usize,
    key: CTunFlowKey,
    flow_id: u64,
) -> u8 {
    if handle == 0 {
        return 0;
    }
    if (*(handle as *mut FlowTable)).insert_if_absent(key.into(), flow_id) {
        1
    } else {
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_flow_table_replace(
    handle: usize,
    key: CTunFlowKey,
    flow_id: u64,
) {
    if handle != 0 {
        (*(handle as *mut FlowTable)).replace(key.into(), flow_id);
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_flow_table_delete(
    handle: usize,
    key: CTunFlowKey,
    flow_id: u64,
) {
    if handle != 0 {
        let fk: FlowKey = key.into();
        let _ = (*(handle as *mut FlowTable)).delete_if_matches(&fk, flow_id);
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_within_ranges(
    ranges_ptr: *const CTunSelectorRange,
    ranges_len: usize,
    selector: u16,
) -> u8 {
    if ranges_ptr.is_null() || ranges_len == 0 {
        return 0;
    }
    let raw = std::slice::from_raw_parts(ranges_ptr, ranges_len);
    let ranges: Vec<SelectorRange> = raw
        .iter()
        .map(|r| SelectorRange {
            start: r.start,
            count: r.count,
        })
        .collect();
    if within_ranges(&ranges, selector) { 1 } else { 0 }
}

pub type CClaimSelectorCb = extern "C" fn(ctx: usize, candidate: u16) -> u8;

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_allocate_selector(
    ranges_ptr: *const CTunSelectorRange,
    ranges_len: usize,
    counter: *mut u32,
    cb_ctx: usize,
    claim_cb: CClaimSelectorCb,
    out_selector: *mut u16,
) -> u8 {
    if ranges_ptr.is_null() || ranges_len == 0 || counter.is_null() {
        return 0;
    }
    let raw = std::slice::from_raw_parts(ranges_ptr, ranges_len);
    let ranges: Vec<SelectorRange> = raw
        .iter()
        .map(|r| SelectorRange {
            start: r.start,
            count: r.count,
        })
        .collect();
    match allocate_selector(&ranges, &mut *counter, |cand| claim_cb(cb_ctx, cand) != 0) {
        Some(sel) => {
            *out_selector = sel;
            1
        }
        None => 0,
    }
}

// --- Rewrite, MSS Clamp, Checksum & ICMP Error FFI ---

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_rewrite_addresses(
    pkt_ptr: *mut u8,
    pkt_len: usize,
    ip_version: u8,
    rule: CTunRewriteRule,
) -> u64 {
    if pkt_ptr.is_null() || pkt_len == 0 {
        return 0;
    }
    let pkt = std::slice::from_raw_parts_mut(pkt_ptr, pkt_len);
    apply_rewrite_addresses(pkt, ip_version, &rule.into())
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_rewrite(
    pkt_ptr: *mut u8,
    pkt_len: usize,
    ip_version: u8,
    protocol: u8,
    transport_offset: usize,
    transport_len: usize,
    rule: CTunRewriteRule,
) {
    if pkt_ptr.is_null() || pkt_len == 0 {
        return;
    }
    let pkt = std::slice::from_raw_parts_mut(pkt_ptr, pkt_len);
    apply_rewrite(
        pkt,
        ip_version,
        protocol,
        transport_offset,
        transport_len,
        &rule.into(),
    );
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_rewrite_raw(
    pkt_ptr: *mut u8,
    pkt_len: usize,
    ip_version: u8,
    protocol: u8,
    transport_offset: usize,
    transport_len: usize,
    rule: CTunRewriteRule,
) {
    if pkt_ptr.is_null() || pkt_len == 0 {
        return;
    }
    let pkt = std::slice::from_raw_parts_mut(pkt_ptr, pkt_len);
    apply_rewrite_raw(
        pkt,
        ip_version,
        protocol,
        transport_offset,
        transport_len,
        &rule.into(),
    );
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_clamp_mss(
    pkt_ptr: *mut u8,
    pkt_len: usize,
    protocol: u8,
    transport_offset: usize,
    transport_len: usize,
    effective_mtu: u32,
) {
    if pkt_ptr.is_null() || pkt_len == 0 {
        return;
    }
    let pkt = std::slice::from_raw_parts_mut(pkt_ptr, pkt_len);
    clamp_tcp_mss(pkt, protocol, transport_offset, transport_len, effective_mtu);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_recompute_checksums(
    pkt_ptr: *mut u8,
    pkt_len: usize,
    ip_version: u8,
    protocol: u8,
    transport_offset: usize,
    transport_len: usize,
) {
    if pkt_ptr.is_null() || pkt_len == 0 {
        return;
    }
    let pkt = std::slice::from_raw_parts_mut(pkt_ptr, pkt_len);
    recompute_checksums(pkt, ip_version, protocol, transport_offset, transport_len);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_rewrite_embedded(
    inner_ptr: *mut u8,
    inner_len: usize,
    ip_version: u8,
    protocol: u8,
    payload_offset: usize,
    addr_ptr: *const u8,
    addr_len: usize,
    selector: u16,
    remap_selector: u8,
    destination_side: u8,
) {
    if inner_ptr.is_null() || inner_len == 0 {
        return;
    }
    let inner = std::slice::from_raw_parts_mut(inner_ptr, inner_len);
    let addr = slice_from_raw(addr_ptr, addr_len);
    rewrite_embedded_side(
        inner,
        ip_version,
        protocol,
        payload_offset,
        addr,
        selector,
        remap_selector != 0,
        destination_side != 0,
    );
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_build_icmp_error(
    pkt_ptr: *const u8,
    pkt_len: usize,
    error_type: u8,
    has_source: u8,
    source_is_v6: u8,
    source_addr16: *const u8,
    mtu: u32,
    headroom: usize,
    out_buf: *mut HiddifyBuf,
) -> u8 {
    let mut src = [0u8; 16];
    if !source_addr16.is_null() {
        ptr::copy_nonoverlapping(source_addr16, src.as_mut_ptr(), 16);
    }
    match build_icmp_error(
        slice_from_raw(pkt_ptr, pkt_len),
        error_type,
        has_source != 0,
        source_is_v6 != 0,
        &src,
        mtu,
        headroom,
    ) {
        Some(v) => {
            *out_buf = HiddifyBuf::from_vec(v);
            1
        }
        None => {
            *out_buf = HiddifyBuf::empty();
            0
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_build_icmp_error_direct(
    pkt_ptr: *const u8,
    pkt_len: usize,
    is_v6: u8,
    error_type: u8,
    source_addr16: *const u8,
    mtu: u32,
    headroom: usize,
    out_buf: *mut HiddifyBuf,
) {
    let pkt = slice_from_raw(pkt_ptr, pkt_len);
    if is_v6 == 0 {
        let mut s4 = [0u8; 4];
        if !source_addr16.is_null() {
            ptr::copy_nonoverlapping(source_addr16, s4.as_mut_ptr(), 4);
        }
        *out_buf = HiddifyBuf::from_vec(build_icmpv4_error_direct(pkt, error_type, &s4, mtu, headroom));
    } else {
        let mut s6 = [0u8; 16];
        if !source_addr16.is_null() {
            ptr::copy_nonoverlapping(source_addr16, s6.as_mut_ptr(), 16);
        }
        *out_buf = HiddifyBuf::from_vec(build_icmpv6_error_direct(pkt, error_type, &s6, mtu, headroom));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_bridge_fix_return_checksum(pkt_ptr: *mut u8, pkt_len: usize) {
    if pkt_ptr.is_null() || pkt_len == 0 {
        return;
    }
    let pkt = std::slice::from_raw_parts_mut(pkt_ptr, pkt_len);
    hiddify_tun::bridge_pkt::fix_return_checksum(pkt);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_bridge_ip_packet_length(pkt_ptr: *const u8, pkt_len: usize) -> usize {
    hiddify_tun::bridge_pkt::ip_packet_length(slice_from_raw(pkt_ptr, pkt_len))
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_bridge_parse_transport(
    pkt_ptr: *const u8,
    pkt_len: usize,
    is_v6: u8,
    out_protocol: *mut u8,
    out_offset: *mut usize,
    out_len: *mut usize,
    out_has_transport: *mut u8,
    out_fragmented: *mut u8,
) -> u8 {
    match hiddify_tun::bridge_pkt::parse_transport(slice_from_raw(pkt_ptr, pkt_len), is_v6 != 0) {
        Some(meta) => {
            if !out_protocol.is_null() {
                *out_protocol = meta.protocol;
            }
            if !out_offset.is_null() {
                *out_offset = meta.transport_offset;
            }
            if !out_len.is_null() {
                *out_len = meta.transport_len;
            }
            if !out_has_transport.is_null() {
                *out_has_transport = u8::from(meta.has_transport);
            }
            if !out_fragmented.is_null() {
                *out_fragmented = u8::from(meta.fragmented);
            }
            1
        }
        None => 0,
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_bridge_rewrite_address(
    pkt_ptr: *mut u8,
    pkt_len: usize,
    addr_ptr: *const u8,
    addr_len: usize,
    is_source: u8,
) -> u8 {
    if pkt_ptr.is_null() || pkt_len == 0 {
        return 0;
    }
    let pkt = std::slice::from_raw_parts_mut(pkt_ptr, pkt_len);
    let addr = slice_from_raw(addr_ptr, addr_len);
    u8::from(hiddify_tun::bridge_pkt::rewrite_address(pkt, addr, is_source != 0))
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_bridge_rewrite_icmp_error_inner_source(
    inner_ptr: *mut u8,
    inner_len: usize,
    port_addr_ptr: *const u8,
    port_addr_len: usize,
    is_v6: u8,
) -> u8 {
    if inner_ptr.is_null() || inner_len == 0 {
        return 0;
    }
    let inner = std::slice::from_raw_parts_mut(inner_ptr, inner_len);
    let addr = slice_from_raw(port_addr_ptr, port_addr_len);
    u8::from(hiddify_tun::bridge_pkt::rewrite_icmp_error_inner_source(
        inner,
        addr,
        is_v6 != 0,
    ))
}
