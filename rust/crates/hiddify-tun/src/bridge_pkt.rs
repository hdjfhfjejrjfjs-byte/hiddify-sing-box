use crate::checksum::{
    checksum_sum, combine, pseudo_header_checksum, rewrite_address_delta, update_checksum_delta,
};

pub const PROTO_ICMPV4: u8 = 1;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;
pub const PROTO_ICMPV6: u8 = 58;

const IPV4_MIN_SIZE: usize = 20;
const IPV6_MIN_SIZE: usize = 40;
const TCP_MIN_SIZE: usize = 20;
const UDP_MIN_SIZE: usize = 8;
const ICMPV4_MIN_SIZE: usize = 8;
const ICMPV6_MIN_SIZE: usize = 8;

const IPV6_EXT_HOP_BY_HOP: u8 = 0;
const IPV6_EXT_ROUTING: u8 = 43;
const IPV6_EXT_FRAGMENT: u8 = 44;
const IPV6_EXT_NO_NEXT: u8 = 59;
const IPV6_EXT_DEST_OPTS: u8 = 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BridgeTransportMeta {
    pub protocol: u8,
    pub transport_offset: usize,
    pub transport_len: usize,
    pub has_transport: bool,
    pub fragmented: bool,
}

#[inline]
pub fn ip_packet_length(packet: &[u8]) -> usize {
    if packet.is_empty() {
        return 0;
    }
    match packet[0] >> 4 {
        4 => {
            if packet.len() < IPV4_MIN_SIZE {
                return 0;
            }
            u16::from_be_bytes([packet[2], packet[3]]) as usize
        }
        6 => {
            if packet.len() < IPV6_MIN_SIZE {
                return 0;
            }
            IPV6_MIN_SIZE + (u16::from_be_bytes([packet[4], packet[5]]) as usize)
        }
        _ => 0,
    }
}

pub fn parse_transport(packet: &[u8], is_v6: bool) -> Option<BridgeTransportMeta> {
    if !is_v6 {
        if packet.len() < IPV4_MIN_SIZE || (packet[0] >> 4) != 4 {
            return None;
        }
        let ihl = ((packet[0] & 0x0f) as usize) * 4;
        let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
        if ihl < IPV4_MIN_SIZE || total_len < ihl || total_len > packet.len() {
            return None;
        }
        let flags_frag = u16::from_be_bytes([packet[6], packet[7]]);
        let more_frags = (flags_frag & 0x2000) != 0;
        let frag_offset = (flags_frag & 0x1fff) * 8;
        let has_transport = frag_offset == 0;
        return Some(BridgeTransportMeta {
            protocol: packet[9],
            transport_offset: if has_transport { ihl } else { 0 },
            transport_len: if has_transport { total_len - ihl } else { 0 },
            has_transport,
            fragmented: more_frags || frag_offset != 0,
        });
    }

    if packet.len() < IPV6_MIN_SIZE || (packet[0] >> 4) != 6 {
        return None;
    }
    let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    if payload_len > packet.len() - IPV6_MIN_SIZE {
        return None;
    }
    let payload_end = IPV6_MIN_SIZE + payload_len;
    let mut next_header = packet[6];
    let mut offset = IPV6_MIN_SIZE;
    let mut fragmented = false;
    loop {
        match next_header {
            IPV6_EXT_HOP_BY_HOP | IPV6_EXT_ROUTING | IPV6_EXT_DEST_OPTS => {
                if payload_end - offset < 2 {
                    return None;
                }
                let ext_len = ((packet[offset + 1] as usize) + 1) * 8;
                if payload_end - offset < ext_len {
                    return None;
                }
                next_header = packet[offset];
                offset += ext_len;
            }
            IPV6_EXT_FRAGMENT => {
                if payload_end - offset < 8 {
                    return None;
                }
                fragmented = true;
                let frag_off_flags = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
                let frag_off = (frag_off_flags >> 3) * 8;
                let proto = packet[offset];
                if frag_off != 0 {
                    return Some(BridgeTransportMeta {
                        protocol: proto,
                        transport_offset: 0,
                        transport_len: 0,
                        has_transport: false,
                        fragmented: true,
                    });
                }
                next_header = proto;
                offset += 8;
            }
            IPV6_EXT_NO_NEXT => return None,
            _ => {
                return Some(BridgeTransportMeta {
                    protocol: next_header,
                    transport_offset: offset,
                    transport_len: payload_end - offset,
                    has_transport: true,
                    fragmented,
                });
            }
        }
    }
}

fn recompute_transport_checksum(protocol: u8, transport: &mut [u8], src: &[u8], dst: &[u8]) {
    match protocol {
        PROTO_TCP => {
            if transport.len() < TCP_MIN_SIZE {
                return;
            }
            let data_off = ((transport[12] >> 4) as usize) * 4;
            if data_off < TCP_MIN_SIZE || data_off > transport.len() {
                return;
            }
            transport[16] = 0;
            transport[17] = 0;
            let pseudo = pseudo_header_checksum(PROTO_TCP, src, dst, transport.len() as u16);
            let sum = checksum_sum(transport, pseudo);
            let csum = !sum;
            transport[16..18].copy_from_slice(&csum.to_be_bytes());
        }
        PROTO_UDP => {
            if transport.len() < UDP_MIN_SIZE {
                return;
            }
            let udp_len = u16::from_be_bytes([transport[4], transport[5]]);
            transport[6] = 0;
            transport[7] = 0;
            let pseudo = pseudo_header_checksum(PROTO_UDP, src, dst, udp_len);
            let sum = checksum_sum(transport, pseudo);
            let mut csum = !sum;
            if csum == 0 {
                csum = 0xffff;
            }
            transport[6..8].copy_from_slice(&csum.to_be_bytes());
        }
        PROTO_ICMPV4 => {
            if transport.len() < ICMPV4_MIN_SIZE {
                return;
            }
            transport[2] = 0;
            transport[3] = 0;
            let csum = !checksum_sum(transport, 0);
            transport[2..4].copy_from_slice(&csum.to_be_bytes());
        }
        PROTO_ICMPV6 => {
            if transport.len() < ICMPV6_MIN_SIZE {
                return;
            }
            transport[2] = 0;
            transport[3] = 0;
            let pseudo = pseudo_header_checksum(PROTO_ICMPV6, src, dst, transport.len() as u16);
            let sum = checksum_sum(transport, pseudo);
            let csum = !sum;
            transport[2..4].copy_from_slice(&csum.to_be_bytes());
        }
        _ => {}
    }
}

/// Equivalent to `protocol/bridge/packet.go:fixReturnChecksum`.
pub fn fix_return_checksum(packet: &mut [u8]) {
    if packet.is_empty() {
        return;
    }
    match packet[0] >> 4 {
        4 => {
            if packet.len() < IPV4_MIN_SIZE {
                return;
            }
            let ihl = ((packet[0] & 0x0f) as usize) * 4;
            let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
            if ihl < IPV4_MIN_SIZE || total_len < ihl || total_len > packet.len() {
                return;
            }
            let flags_frag = u16::from_be_bytes([packet[6], packet[7]]);
            if (flags_frag & 0x2000) != 0 || (flags_frag & 0x1fff) != 0 {
                return;
            }
            packet[10] = 0;
            packet[11] = 0;
            let hdr_csum = !checksum_sum(&packet[..ihl], 0);
            packet[10..12].copy_from_slice(&hdr_csum.to_be_bytes());
            let proto = packet[9];
            let mut src = [0u8; 4];
            let mut dst = [0u8; 4];
            src.copy_from_slice(&packet[12..16]);
            dst.copy_from_slice(&packet[16..20]);
            recompute_transport_checksum(proto, &mut packet[ihl..total_len], &src, &dst);
        }
        6 => {
            if packet.len() < IPV6_MIN_SIZE {
                return;
            }
            let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
            if IPV6_MIN_SIZE + payload_len > packet.len() {
                return;
            }
            let proto = packet[6];
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src.copy_from_slice(&packet[8..24]);
            dst.copy_from_slice(&packet[24..40]);
            recompute_transport_checksum(
                proto,
                &mut packet[IPV6_MIN_SIZE..IPV6_MIN_SIZE + payload_len],
                &src,
                &dst,
            );
        }
        _ => {}
    }
}

fn adjust_transport_checksum_delta(protocol: u8, transport: &mut [u8], addr_delta: u64) {
    if addr_delta == 0 {
        return;
    }
    match protocol {
        PROTO_TCP => {
            if transport.len() < TCP_MIN_SIZE {
                return;
            }
            let cur = u16::from_be_bytes([transport[16], transport[17]]);
            let next = update_checksum_delta(cur, addr_delta);
            transport[16..18].copy_from_slice(&next.to_be_bytes());
        }
        PROTO_UDP => {
            if transport.len() < UDP_MIN_SIZE {
                return;
            }
            let cur = u16::from_be_bytes([transport[6], transport[7]]);
            if cur == 0 {
                return;
            }
            let mut next = update_checksum_delta(cur, addr_delta);
            if next == 0 {
                next = 0xffff;
            }
            transport[6..8].copy_from_slice(&next.to_be_bytes());
        }
        PROTO_ICMPV6 => {
            if transport.len() < ICMPV6_MIN_SIZE {
                return;
            }
            let cur = u16::from_be_bytes([transport[2], transport[3]]);
            let next = update_checksum_delta(cur, addr_delta);
            transport[2..4].copy_from_slice(&next.to_be_bytes());
        }
        _ => {}
    }
}

/// Equivalent to `protocol/bridge/backend_windows.go:rewriteAddress`.
pub fn rewrite_address(packet: &mut [u8], new_addr: &[u8], is_source: bool) -> bool {
    if packet.is_empty() {
        return false;
    }
    let version = packet[0] >> 4;
    let is_v6 = version == 6;
    let Some(info) = parse_transport(packet, is_v6) else {
        return false;
    };
    match version {
        4 => {
            if new_addr.len() != 4 {
                return false;
            }
            let field_off = if is_source { 12 } else { 16 };
            let delta = rewrite_address_delta(&mut packet[field_off..field_off + 4], new_addr);
            if delta != 0 {
                let hdr_cur = u16::from_be_bytes([packet[10], packet[11]]);
                let hdr_next = update_checksum_delta(hdr_cur, delta);
                packet[10..12].copy_from_slice(&hdr_next.to_be_bytes());
                if info.has_transport {
                    let end = info.transport_offset + info.transport_len;
                    adjust_transport_checksum_delta(
                        info.protocol,
                        &mut packet[info.transport_offset..end],
                        delta,
                    );
                }
            }
            true
        }
        6 => {
            if new_addr.len() != 16 {
                return false;
            }
            let field_off = if is_source { 8 } else { 24 };
            let delta = rewrite_address_delta(&mut packet[field_off..field_off + 16], new_addr);
            if delta != 0 && info.has_transport {
                let end = info.transport_offset + info.transport_len;
                adjust_transport_checksum_delta(
                    info.protocol,
                    &mut packet[info.transport_offset..end],
                    delta,
                );
            }
            true
        }
        _ => false,
    }
}

/// Rewrites the embedded inner packet's source IP to `port_addr` inside an ICMPv4/ICMPv6
/// error message (updating inner IPv4 header checksum and inner transport checksum).
pub fn rewrite_icmp_error_inner_source(
    inner: &mut [u8],
    port_addr: &[u8],
    is_v6: bool,
) -> bool {
    if !is_v6 {
        if inner.len() < IPV4_MIN_SIZE || port_addr.len() != 4 {
            return false;
        }
        let ihl = ((inner[0] & 0x0f) as usize) * 4;
        if ihl < IPV4_MIN_SIZE || ihl > inner.len() {
            return false;
        }
        let proto = inner[9];
        let delta = rewrite_address_delta(&mut inner[12..16], port_addr);
        if delta != 0 {
            let hdr_cur = u16::from_be_bytes([inner[10], inner[11]]);
            let hdr_next = update_checksum_delta(hdr_cur, delta);
            inner[10..12].copy_from_slice(&hdr_next.to_be_bytes());
            adjust_transport_checksum_delta(proto, &mut inner[ihl..], delta);
        }
        true
    } else {
        if inner.len() < IPV6_MIN_SIZE || port_addr.len() != 16 {
            return false;
        }
        let proto = inner[6];
        let delta = rewrite_address_delta(&mut inner[8..24], port_addr);
        if delta != 0 {
            adjust_transport_checksum_delta(proto, &mut inner[IPV6_MIN_SIZE..], delta);
        }
        true
    }
}

#[allow(dead_code)]
fn _keep_combine_used(a: u16, b: u16) -> u16 {
    combine(a, b)
}
