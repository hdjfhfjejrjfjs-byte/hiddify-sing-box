use crate::checksum::{checksum_sum, pseudo_header_checksum};
use crate::flow_parse::{
    ip_version, ipv4_is_valid, ipv6_is_valid, ICMPV4_DST_UNREACHABLE, ICMPV4_MIN_SIZE,
    ICMPV4_PARAM_PROBLEM, ICMPV4_REDIRECT, ICMPV4_SRC_QUENCH, ICMPV4_TIME_EXCEEDED,
    ICMPV6_DST_UNREACHABLE, ICMPV6_ECHO_REQUEST, ICMPV6_ERROR_HDR_SIZE, ICMPV6_MIN_SIZE,
    ICMPV6_PACKET_TOO_BIG, ICMPV6_REDIRECT_MSG, ICMPV6_TIME_EXCEEDED, IPV4_MIN_SIZE, IPV4_VERSION,
    IPV6_MIN_SIZE, IPV6_VERSION, PROTO_ICMPV4, PROTO_ICMPV6,
};

pub const SYNTHESIZED_TTL: u8 = 64;
pub const IPV4_MIN_PROCESSABLE_DATAGRAM_SIZE: usize = 576;
pub const IPV4_MIN_MTU: u32 = 68;
pub const IPV6_MIN_MTU: u32 = 1280;

pub const ICMP_ERR_NO_ROUTE: u8 = 0;
pub const ICMP_ERR_ADDR_UNREACHABLE: u8 = 1;
pub const ICMP_ERR_PORT_UNREACHABLE: u8 = 2;
pub const ICMP_ERR_SOURCE_POLICY: u8 = 3;
pub const ICMP_ERR_HOP_LIMIT_EXCEEDED: u8 = 4;
pub const ICMP_ERR_PACKET_TOO_BIG: u8 = 5;

fn ipv4_is_unspecified(a: &[u8]) -> bool {
    a == [0, 0, 0, 0]
}

fn ipv4_is_multicast(a: &[u8]) -> bool {
    (a[0] & 0xf0) == 0xe0
}

fn ipv4_is_broadcast(a: &[u8]) -> bool {
    a == [0xff, 0xff, 0xff, 0xff]
}

fn ipv6_is_unspecified(a: &[u8]) -> bool {
    a.iter().all(|&b| b == 0)
}

fn ipv6_is_multicast(a: &[u8]) -> bool {
    a[0] == 0xff
}

pub fn build_icmp_error(
    packet: &[u8],
    error_type: u8,
    has_source: bool,
    source_is_v6: bool,
    source_addr: &[u8; 16],
    mtu: u32,
    headroom: usize,
) -> Option<Vec<u8>> {
    match ip_version(packet) {
        IPV4_VERSION => {
            let (ihl, total_len) = ipv4_is_valid(packet)?;
            let frag_off = u16::from_be_bytes([packet[6], packet[7]]) & 0x1fff;
            if frag_off != 0 {
                return None;
            }
            let pkt_src = &packet[12..16];
            if ipv4_is_unspecified(pkt_src) || ipv4_is_multicast(pkt_src) {
                return None;
            }
            let pkt_dst = &packet[16..20];
            if ipv4_is_multicast(pkt_dst) || ipv4_is_broadcast(pkt_dst) {
                return None;
            }
            if packet[9] == PROTO_ICMPV4 {
                let payload = &packet[ihl..total_len];
                if payload.len() < ICMPV4_MIN_SIZE {
                    return None;
                }
                match payload[0] {
                    ICMPV4_DST_UNREACHABLE
                    | ICMPV4_SRC_QUENCH
                    | ICMPV4_REDIRECT
                    | ICMPV4_TIME_EXCEEDED
                    | ICMPV4_PARAM_PROBLEM => return None,
                    _ => {}
                }
            }
            let mut src4 = [0u8; 4];
            if has_source && !source_is_v6 {
                src4.copy_from_slice(&source_addr[..4]);
            } else {
                src4.copy_from_slice(pkt_dst);
            }
            Some(build_icmpv4_error(
                packet,
                total_len,
                error_type,
                &src4,
                pkt_src,
                mtu,
                headroom,
            ))
        }
        IPV6_VERSION => {
            let payload_len = ipv6_is_valid(packet)?;
            let pkt_src = &packet[8..24];
            if ipv6_is_unspecified(pkt_src) || ipv6_is_multicast(pkt_src) {
                return None;
            }
            let pkt_dst = &packet[24..40];
            if ipv6_is_multicast(pkt_dst) && error_type != ICMP_ERR_PACKET_TOO_BIG {
                return None;
            }
            if packet[6] == PROTO_ICMPV6 {
                let payload = &packet[IPV6_MIN_SIZE..IPV6_MIN_SIZE + payload_len];
                if payload.len() < ICMPV6_MIN_SIZE {
                    return None;
                }
                let t = payload[0];
                if t < ICMPV6_ECHO_REQUEST || t == ICMPV6_REDIRECT_MSG {
                    return None;
                }
            }
            let mut src6 = [0u8; 16];
            if has_source && source_is_v6 {
                src6.copy_from_slice(source_addr);
            } else {
                src6.copy_from_slice(pkt_dst);
            }
            Some(build_icmpv6_error(
                packet,
                IPV6_MIN_SIZE + payload_len,
                error_type,
                &src6,
                pkt_src,
                mtu,
                headroom,
            ))
        }
        _ => None,
    }
}

pub fn build_icmpv4_error_direct(
    packet: &[u8],
    error_type: u8,
    src4: &[u8; 4],
    mtu: u32,
    headroom: usize,
) -> Vec<u8> {
    if packet.len() < IPV4_MIN_SIZE {
        return vec![0u8; headroom];
    }
    let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    build_icmpv4_error(packet, total_len, error_type, src4, &packet[12..16], mtu, headroom)
}

pub fn build_icmpv6_error_direct(
    packet: &[u8],
    error_type: u8,
    src6: &[u8; 16],
    mtu: u32,
    headroom: usize,
) -> Vec<u8> {
    if packet.len() < IPV6_MIN_SIZE {
        return vec![0u8; headroom];
    }
    let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    build_icmpv6_error(
        packet,
        IPV6_MIN_SIZE + payload_len,
        error_type,
        src6,
        &packet[8..24],
        mtu,
        headroom,
    )
}

fn build_icmpv4_error(
    packet: &[u8],
    pkt_total_len: usize,
    error_type: u8,
    src4: &[u8; 4],
    dst4: &[u8],
    mtu: u32,
    headroom: usize,
) -> Vec<u8> {
    let (icmp_type, icmp_code) = match error_type {
        ICMP_ERR_NO_ROUTE | ICMP_ERR_ADDR_UNREACHABLE => (ICMPV4_DST_UNREACHABLE, 1u8),
        ICMP_ERR_PORT_UNREACHABLE => (ICMPV4_DST_UNREACHABLE, 3u8),
        ICMP_ERR_SOURCE_POLICY => (ICMPV4_DST_UNREACHABLE, 13u8),
        ICMP_ERR_HOP_LIMIT_EXCEEDED => (ICMPV4_TIME_EXCEEDED, 0u8),
        ICMP_ERR_PACKET_TOO_BIG => (ICMPV4_DST_UNREACHABLE, 4u8),
        _ => (ICMPV4_DST_UNREACHABLE, 0u8),
    };
    const MAX_PAYLOAD_LEN: usize =
        IPV4_MIN_PROCESSABLE_DATAGRAM_SIZE - IPV4_MIN_SIZE - ICMPV4_MIN_SIZE;
    let payload_len = pkt_total_len.min(packet.len()).min(MAX_PAYLOAD_LEN);
    let size = IPV4_MIN_SIZE + ICMPV4_MIN_SIZE + payload_len;
    let mut buf = vec![0u8; headroom + size];
    let resp = &mut buf[headroom..];
    resp[0] = (IPV4_VERSION << 4) | 5;
    resp[2..4].copy_from_slice(&(size as u16).to_be_bytes());
    resp[8] = SYNTHESIZED_TTL;
    resp[9] = PROTO_ICMPV4;
    resp[12..16].copy_from_slice(src4);
    resp[16..20].copy_from_slice(&dst4[..4]);
    let ip_csum = !checksum_sum(&resp[..IPV4_MIN_SIZE], 0);
    resp[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    let icmp = &mut resp[IPV4_MIN_SIZE..];
    icmp[0] = icmp_type;
    icmp[1] = icmp_code;
    if error_type == ICMP_ERR_PACKET_TOO_BIG {
        let clamped_mtu = mtu.max(IPV4_MIN_MTU).min(0xffff) as u16;
        icmp[6..8].copy_from_slice(&clamped_mtu.to_be_bytes());
    }
    icmp[ICMPV4_MIN_SIZE..ICMPV4_MIN_SIZE + payload_len].copy_from_slice(&packet[..payload_len]);
    let icmp_csum = !checksum_sum(icmp, 0);
    icmp[2..4].copy_from_slice(&icmp_csum.to_be_bytes());
    buf
}

fn build_icmpv6_error(
    packet: &[u8],
    pkt_total_len: usize,
    error_type: u8,
    src6: &[u8; 16],
    dst6: &[u8],
    mtu: u32,
    headroom: usize,
) -> Vec<u8> {
    let (icmp_type, icmp_code) = match error_type {
        ICMP_ERR_NO_ROUTE => (ICMPV6_DST_UNREACHABLE, 0u8),
        ICMP_ERR_ADDR_UNREACHABLE => (ICMPV6_DST_UNREACHABLE, 3u8),
        ICMP_ERR_PORT_UNREACHABLE => (ICMPV6_DST_UNREACHABLE, 4u8),
        ICMP_ERR_SOURCE_POLICY => (ICMPV6_DST_UNREACHABLE, 1u8),
        ICMP_ERR_HOP_LIMIT_EXCEEDED => (ICMPV6_TIME_EXCEEDED, 0u8),
        ICMP_ERR_PACKET_TOO_BIG => (ICMPV6_PACKET_TOO_BIG, 0u8),
        _ => (ICMPV6_DST_UNREACHABLE, 0u8),
    };
    const MAX_PAYLOAD_LEN: usize = (IPV6_MIN_MTU as usize) - IPV6_MIN_SIZE - ICMPV6_ERROR_HDR_SIZE;
    let payload_len = pkt_total_len.min(packet.len()).min(MAX_PAYLOAD_LEN);
    let icmp_total_len = ICMPV6_ERROR_HDR_SIZE + payload_len;
    let size = IPV6_MIN_SIZE + icmp_total_len;
    let mut buf = vec![0u8; headroom + size];
    let resp = &mut buf[headroom..];
    resp[0] = IPV6_VERSION << 4;
    resp[4..6].copy_from_slice(&(icmp_total_len as u16).to_be_bytes());
    resp[6] = PROTO_ICMPV6;
    resp[7] = SYNTHESIZED_TTL;
    resp[8..24].copy_from_slice(src6);
    resp[24..40].copy_from_slice(&dst6[..16]);

    let icmp = &mut resp[IPV6_MIN_SIZE..];
    icmp[0] = icmp_type;
    icmp[1] = icmp_code;
    if error_type == ICMP_ERR_PACKET_TOO_BIG {
        let clamped_mtu = mtu.max(IPV6_MIN_MTU);
        icmp[4..8].copy_from_slice(&clamped_mtu.to_be_bytes());
    }
    icmp[ICMPV6_ERROR_HDR_SIZE..ICMPV6_ERROR_HDR_SIZE + payload_len]
        .copy_from_slice(&packet[..payload_len]);
    let pseudo = pseudo_header_checksum(PROTO_ICMPV6, src6, &dst6[..16], icmp_total_len as u16);
    let icmp_csum = !checksum_sum(icmp, pseudo);
    icmp[2..4].copy_from_slice(&icmp_csum.to_be_bytes());
    buf
}
