use crate::checksum::{
    checksum_sum, combine, delta_u16, pseudo_header_checksum, rewrite_address_delta,
    update_checksum_delta,
};
use crate::flow_parse::{
    ICMPV4_MIN_SIZE, ICMPV6_MIN_SIZE, IPV4_MIN_SIZE, PROTO_ICMPV4, PROTO_ICMPV6,
    PROTO_TCP, PROTO_UDP, TCP_MIN_SIZE, UDP_MIN_SIZE,
};

pub const TCP_OPTION_EOL: u8 = 0;
pub const TCP_OPTION_NOP: u8 = 1;
pub const TCP_OPTION_MSS: u8 = 2;
pub const TCP_OPTION_MSS_LEN: usize = 4;
pub const TCP_MAX_MSS: u32 = 65535;

#[derive(Clone, Copy, Debug, Default)]
pub struct RewriteRule {
    pub has_src_addr: bool,
    pub src_addr: [u8; 16],
    pub src_addr_len: usize,
    pub src_port: u16,
    pub rewrite_src_port: bool,
    pub has_dst_addr: bool,
    pub dst_addr: [u8; 16],
    pub dst_addr_len: usize,
    pub dst_port: u16,
    pub rewrite_dst_port: bool,
}

fn ip_addr_offsets(ip_version: u8) -> Option<(usize, usize, usize)> {
    if ip_version == 4 {
        Some((12, 16, 4))
    } else if ip_version == 6 {
        Some((8, 24, 16))
    } else {
        None
    }
}

pub fn apply_rewrite_addresses(packet: &mut [u8], ip_version: u8, rule: &RewriteRule) -> u64 {
    let (src_off, dst_off, addr_len) = match ip_addr_offsets(ip_version) {
        Some(v) => v,
        None => return 0,
    };
    if packet.len() < dst_off + addr_len {
        return 0;
    }
    let mut address_delta = 0u64;
    if rule.has_src_addr && rule.src_addr_len == addr_len {
        address_delta += rewrite_address_delta(
            &mut packet[src_off..src_off + addr_len],
            &rule.src_addr[..addr_len],
        );
    }
    if rule.has_dst_addr && rule.dst_addr_len == addr_len {
        address_delta += rewrite_address_delta(
            &mut packet[dst_off..dst_off + addr_len],
            &rule.dst_addr[..addr_len],
        );
    }
    if ip_version == 4 && address_delta != 0 && packet.len() >= IPV4_MIN_SIZE {
        let cur = u16::from_be_bytes([packet[10], packet[11]]);
        let upd = update_checksum_delta(cur, address_delta);
        packet[10..12].copy_from_slice(&upd.to_be_bytes());
    }
    address_delta
}

fn rewrite_ports(transport: &mut [u8], rule: &RewriteRule) -> u64 {
    let mut delta = 0u64;
    if rule.rewrite_src_port {
        let old = u16::from_be_bytes([transport[0], transport[1]]);
        delta += delta_u16(old, rule.src_port);
        transport[0..2].copy_from_slice(&rule.src_port.to_be_bytes());
    }
    if rule.rewrite_dst_port {
        let old = u16::from_be_bytes([transport[2], transport[3]]);
        delta += delta_u16(old, rule.dst_port);
        transport[2..4].copy_from_slice(&rule.dst_port.to_be_bytes());
    }
    delta
}

fn set_icmp_ident_with_checksum(transport: &mut [u8], new_ident: u16) {
    let old_ident = u16::from_be_bytes([transport[4], transport[5]]);
    let delta = delta_u16(old_ident, new_ident);
    transport[4..6].copy_from_slice(&new_ident.to_be_bytes());
    if delta != 0 {
        let cur = u16::from_be_bytes([transport[2], transport[3]]);
        let upd = update_checksum_delta(cur, delta);
        transport[2..4].copy_from_slice(&upd.to_be_bytes());
    }
}

pub fn apply_rewrite(
    packet: &mut [u8],
    ip_version: u8,
    protocol: u8,
    transport_offset: usize,
    transport_len: usize,
    rule: &RewriteRule,
) {
    let address_delta = apply_rewrite_addresses(packet, ip_version, rule);
    if transport_offset + transport_len > packet.len() {
        return;
    }
    let transport = &mut packet[transport_offset..transport_offset + transport_len];
    match protocol {
        PROTO_TCP => {
            if transport.len() < TCP_MIN_SIZE {
                return;
            }
            let delta = address_delta + rewrite_ports(transport, rule);
            if delta != 0 {
                let cur = u16::from_be_bytes([transport[16], transport[17]]);
                let upd = update_checksum_delta(cur, delta);
                transport[16..18].copy_from_slice(&upd.to_be_bytes());
            }
        }
        PROTO_UDP => {
            if transport.len() < UDP_MIN_SIZE {
                return;
            }
            let cur = u16::from_be_bytes([transport[6], transport[7]]);
            if ip_version == 4 && cur == 0 {
                let _ = rewrite_ports(transport, rule);
                return;
            }
            let delta = address_delta + rewrite_ports(transport, rule);
            let mut upd = if delta != 0 {
                update_checksum_delta(cur, delta)
            } else {
                cur
            };
            if upd == 0 {
                upd = 0xffff;
            }
            transport[6..8].copy_from_slice(&upd.to_be_bytes());
        }
        PROTO_ICMPV4 => {
            if transport.len() < ICMPV4_MIN_SIZE {
                return;
            }
            if rule.rewrite_src_port {
                set_icmp_ident_with_checksum(transport, rule.src_port);
            } else if rule.rewrite_dst_port {
                set_icmp_ident_with_checksum(transport, rule.dst_port);
            }
        }
        PROTO_ICMPV6 => {
            if transport.len() < ICMPV6_MIN_SIZE {
                return;
            }
            if address_delta != 0 {
                let cur = u16::from_be_bytes([transport[2], transport[3]]);
                let upd = update_checksum_delta(cur, address_delta);
                transport[2..4].copy_from_slice(&upd.to_be_bytes());
            }
            if rule.rewrite_src_port {
                set_icmp_ident_with_checksum(transport, rule.src_port);
            } else if rule.rewrite_dst_port {
                set_icmp_ident_with_checksum(transport, rule.dst_port);
            }
        }
        _ => {}
    }
}

pub fn apply_rewrite_raw(
    packet: &mut [u8],
    ip_version: u8,
    protocol: u8,
    transport_offset: usize,
    transport_len: usize,
    rule: &RewriteRule,
) {
    if let Some((src_off, dst_off, addr_len)) = ip_addr_offsets(ip_version) {
        if packet.len() >= dst_off + addr_len {
            if rule.has_src_addr && rule.src_addr_len == addr_len {
                packet[src_off..src_off + addr_len].copy_from_slice(&rule.src_addr[..addr_len]);
            }
            if rule.has_dst_addr && rule.dst_addr_len == addr_len {
                packet[dst_off..dst_off + addr_len].copy_from_slice(&rule.dst_addr[..addr_len]);
            }
        }
    }
    if transport_offset + transport_len > packet.len() {
        return;
    }
    let transport = &mut packet[transport_offset..transport_offset + transport_len];
    match protocol {
        PROTO_TCP => {
            if transport.len() < TCP_MIN_SIZE {
                return;
            }
            if rule.rewrite_src_port {
                transport[0..2].copy_from_slice(&rule.src_port.to_be_bytes());
            }
            if rule.rewrite_dst_port {
                transport[2..4].copy_from_slice(&rule.dst_port.to_be_bytes());
            }
        }
        PROTO_UDP => {
            if transport.len() < UDP_MIN_SIZE {
                return;
            }
            if rule.rewrite_src_port {
                transport[0..2].copy_from_slice(&rule.src_port.to_be_bytes());
            }
            if rule.rewrite_dst_port {
                transport[2..4].copy_from_slice(&rule.dst_port.to_be_bytes());
            }
        }
        PROTO_ICMPV4 | PROTO_ICMPV6 => {
            if transport.len() < ICMPV4_MIN_SIZE {
                return;
            }
            if rule.rewrite_src_port {
                transport[4..6].copy_from_slice(&rule.src_port.to_be_bytes());
            } else if rule.rewrite_dst_port {
                transport[4..6].copy_from_slice(&rule.dst_port.to_be_bytes());
            }
        }
        _ => {}
    }
}

pub fn clamp_tcp_mss(
    packet: &mut [u8],
    protocol: u8,
    transport_offset: usize,
    transport_len: usize,
    effective_mtu: u32,
) {
    if effective_mtu == 0 || protocol != PROTO_TCP || transport_offset + transport_len > packet.len()
    {
        return;
    }
    let pkt_len = packet.len();
    let transport = &mut packet[transport_offset..transport_offset + transport_len];
    if transport.len() < TCP_MIN_SIZE {
        return;
    }
    let tcp_hdr_len = ((transport[12] >> 4) as usize) * 4;
    if tcp_hdr_len < TCP_MIN_SIZE || tcp_hdr_len > transport.len() {
        return;
    }
    let net_hdr_len = pkt_len - transport_len;
    if effective_mtu <= (net_hdr_len + TCP_MIN_SIZE) as u32 {
        return;
    }
    let max_mss = (effective_mtu - (net_hdr_len + TCP_MIN_SIZE) as u32).min(TCP_MAX_MSS);
    let options = &mut transport[TCP_MIN_SIZE..tcp_hdr_len];
    let mut i = 0;
    while i < options.len() {
        match options[i] {
            TCP_OPTION_EOL => return,
            TCP_OPTION_NOP => {
                i += 1;
            }
            TCP_OPTION_MSS => {
                if i + TCP_OPTION_MSS_LEN > options.len()
                    || options[i + 1] as usize != TCP_OPTION_MSS_LEN
                {
                    return;
                }
                let cur = u16::from_be_bytes([options[i + 2], options[i + 3]]);
                if (cur as u32) <= max_mss {
                    return;
                }
                options[i + 2..i + 4].copy_from_slice(&(max_mss as u16).to_be_bytes());
                return;
            }
            _ => {
                if i + 2 > options.len() {
                    return;
                }
                let opt_len = options[i + 1] as usize;
                if opt_len < 2 || i + opt_len > options.len() {
                    return;
                }
                i += opt_len;
            }
        }
    }
}

pub fn recompute_checksums(
    packet: &mut [u8],
    ip_version: u8,
    protocol: u8,
    transport_offset: usize,
    transport_len: usize,
) {
    let (src_off, dst_off, addr_len) = match ip_addr_offsets(ip_version) {
        Some(v) => v,
        None => return,
    };
    if packet.len() < dst_off + addr_len {
        return;
    }
    let mut src = [0u8; 16];
    let mut dst = [0u8; 16];
    src[..addr_len].copy_from_slice(&packet[src_off..src_off + addr_len]);
    dst[..addr_len].copy_from_slice(&packet[dst_off..dst_off + addr_len]);

    if ip_version == 4 {
        let ihl = ((packet[0] & 0x0f) as usize) * 4;
        if ihl >= IPV4_MIN_SIZE && ihl <= packet.len() {
            packet[10] = 0;
            packet[11] = 0;
            let csum = !checksum_sum(&packet[..ihl], 0);
            packet[10..12].copy_from_slice(&csum.to_be_bytes());
        }
    }

    if transport_offset + transport_len > packet.len() {
        return;
    }
    let transport = &mut packet[transport_offset..transport_offset + transport_len];
    match protocol {
        PROTO_TCP => {
            if transport.len() < TCP_MIN_SIZE {
                return;
            }
            transport[16] = 0;
            transport[17] = 0;
            let pseudo = pseudo_header_checksum(
                PROTO_TCP,
                &src[..addr_len],
                &dst[..addr_len],
                transport.len() as u16,
            );
            let total = checksum_sum(transport, pseudo);
            let csum = !total;
            transport[16..18].copy_from_slice(&csum.to_be_bytes());
        }
        PROTO_UDP => {
            if transport.len() < UDP_MIN_SIZE {
                return;
            }
            if ip_version == 4 && transport[6] == 0 && transport[7] == 0 {
                return;
            }
            let udp_len = u16::from_be_bytes([transport[4], transport[5]]);
            transport[6] = 0;
            transport[7] = 0;
            let pseudo = pseudo_header_checksum(
                PROTO_UDP,
                &src[..addr_len],
                &dst[..addr_len],
                udp_len,
            );
            let mut csum = !checksum_sum(transport, pseudo);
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
            let pseudo = pseudo_header_checksum(
                PROTO_ICMPV6,
                &src[..addr_len],
                &dst[..addr_len],
                transport.len() as u16,
            );
            let csum = !checksum_sum(transport, pseudo);
            transport[2..4].copy_from_slice(&csum.to_be_bytes());
        }
        _ => {}
    }
}

pub fn rewrite_embedded_side(
    inner: &mut [u8],
    ip_version: u8,
    protocol: u8,
    payload_offset: usize,
    new_addr: &[u8],
    selector: u16,
    remap_selector: bool,
    destination_side: bool,
) {
    let (addr_off, addr_len) = match (ip_version, destination_side) {
        (4, false) => (12, 4),
        (4, true) => (16, 4),
        (6, false) => (8, 16),
        (6, true) => (24, 16),
        _ => return,
    };
    if new_addr.len() != addr_len || inner.len() < addr_off + addr_len {
        return;
    }
    let addr_delta = rewrite_address_delta(&mut inner[addr_off..addr_off + addr_len], new_addr);
    if ip_version == 4 && addr_delta != 0 && inner.len() >= IPV4_MIN_SIZE {
        let cur = u16::from_be_bytes([inner[10], inner[11]]);
        let upd = update_checksum_delta(cur, addr_delta);
        inner[10..12].copy_from_slice(&upd.to_be_bytes());
    }
    if !remap_selector || payload_offset > inner.len() {
        return;
    }
    let payload = &mut inner[payload_offset..];
    match protocol {
        PROTO_TCP => {
            if payload.len() >= 4 {
                if destination_side {
                    payload[2..4].copy_from_slice(&selector.to_be_bytes());
                } else {
                    payload[0..2].copy_from_slice(&selector.to_be_bytes());
                }
            }
        }
        PROTO_UDP => {
            if payload.len() >= UDP_MIN_SIZE {
                let port_off = if destination_side { 2 } else { 0 };
                let old_port = u16::from_be_bytes([payload[port_off], payload[port_off + 1]]);
                payload[port_off..port_off + 2].copy_from_slice(&selector.to_be_bytes());
                let cur_csum = u16::from_be_bytes([payload[6], payload[7]]);
                if !(ip_version == 4 && cur_csum == 0) {
                    let delta = addr_delta + delta_u16(old_port, selector);
                    if delta != 0 {
                        let mut upd = update_checksum_delta(cur_csum, delta);
                        if upd == 0 {
                            upd = 0xffff;
                        }
                        payload[6..8].copy_from_slice(&upd.to_be_bytes());
                    }
                }
            }
        }
        PROTO_ICMPV4 => {
            if payload.len() >= ICMPV4_MIN_SIZE {
                set_icmp_ident_with_checksum(payload, selector);
            }
        }
        PROTO_ICMPV6 => {
            if payload.len() >= ICMPV6_MIN_SIZE {
                if addr_delta != 0 {
                    let cur = u16::from_be_bytes([payload[2], payload[3]]);
                    let upd = update_checksum_delta(cur, addr_delta);
                    payload[2..4].copy_from_slice(&upd.to_be_bytes());
                }
                set_icmp_ident_with_checksum(payload, selector);
            }
        }
        _ => {}
    }
}

#[allow(dead_code)]
pub fn combine_u16(a: u16, b: u16) -> u16 {
    combine(a, b)
}
