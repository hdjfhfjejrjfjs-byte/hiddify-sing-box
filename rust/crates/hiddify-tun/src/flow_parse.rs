pub const IPV4_VERSION: u8 = 4;
pub const IPV6_VERSION: u8 = 6;
pub const IPV4_MIN_SIZE: usize = 20;
pub const IPV6_MIN_SIZE: usize = 40;
pub const TCP_MIN_SIZE: usize = 20;
pub const UDP_MIN_SIZE: usize = 8;
pub const ICMPV4_MIN_SIZE: usize = 8;
pub const ICMPV6_MIN_SIZE: usize = 8;
pub const ICMPV6_ERROR_HDR_SIZE: usize = 8;
pub const IPV6_FRAG_HDR_SIZE: usize = 8;

pub const PROTO_ICMPV4: u8 = 1;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;
pub const PROTO_ICMPV6: u8 = 58;

pub const IPV6_EXT_HOP_BY_HOP: u8 = 0;
pub const IPV6_EXT_ROUTING: u8 = 43;
pub const IPV6_EXT_FRAGMENT: u8 = 44;
pub const IPV6_EXT_DEST_OPTS: u8 = 60;

pub const ICMPV4_ECHO_REPLY: u8 = 0;
pub const ICMPV4_DST_UNREACHABLE: u8 = 3;
pub const ICMPV4_SRC_QUENCH: u8 = 4;
pub const ICMPV4_REDIRECT: u8 = 5;
pub const ICMPV4_ECHO: u8 = 8;
pub const ICMPV4_TIME_EXCEEDED: u8 = 11;
pub const ICMPV4_PARAM_PROBLEM: u8 = 12;

pub const ICMPV6_DST_UNREACHABLE: u8 = 1;
pub const ICMPV6_PACKET_TOO_BIG: u8 = 2;
pub const ICMPV6_TIME_EXCEEDED: u8 = 3;
pub const ICMPV6_PARAM_PROBLEM: u8 = 4;
pub const ICMPV6_ECHO_REQUEST: u8 = 128;
pub const ICMPV6_ECHO_REPLY: u8 = 129;
pub const ICMPV6_REDIRECT_MSG: u8 = 137;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ParsedForwardPacket {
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
    pub fragment: bool,
    pub has_flow: bool,
}

#[inline]
pub fn ip_version(packet: &[u8]) -> u8 {
    if packet.is_empty() {
        return 0;
    }
    packet[0] >> 4
}

pub fn ipv4_is_valid(packet: &[u8]) -> Option<(usize, usize)> {
    if packet.len() < IPV4_MIN_SIZE {
        return None;
    }
    let ihl = ((packet[0] & 0x0f) as usize) * 4;
    let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if ihl < IPV4_MIN_SIZE || ihl > total_len || total_len > packet.len() {
        return None;
    }
    Some((ihl, total_len))
}

pub fn ipv6_is_valid(packet: &[u8]) -> Option<usize> {
    if packet.len() < IPV6_MIN_SIZE {
        return None;
    }
    let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    if IPV6_MIN_SIZE + payload_len > packet.len() {
        return None;
    }
    Some(payload_len)
}

pub fn parse_transport(parsed: &mut ParsedForwardPacket, packet: &[u8], offset: usize, len: usize) {
    parsed.transport_offset = offset;
    parsed.transport_len = len;
    if offset + len > packet.len() {
        return;
    }
    let payload = &packet[offset..offset + len];
    match parsed.protocol {
        PROTO_TCP => {
            if payload.len() < TCP_MIN_SIZE {
                return;
            }
            let data_off = ((payload[12] >> 4) as usize) * 4;
            if data_off < TCP_MIN_SIZE || data_off > payload.len() {
                return;
            }
            parsed.src_port = u16::from_be_bytes([payload[0], payload[1]]);
            parsed.dst_port = u16::from_be_bytes([payload[2], payload[3]]);
            parsed.tcp_flags = payload[13];
            parsed.has_flow = true;
        }
        PROTO_UDP => {
            if payload.len() < UDP_MIN_SIZE {
                return;
            }
            parsed.src_port = u16::from_be_bytes([payload[0], payload[1]]);
            parsed.dst_port = u16::from_be_bytes([payload[2], payload[3]]);
            parsed.has_flow = true;
        }
        PROTO_ICMPV4 => {
            if payload.len() < ICMPV4_MIN_SIZE {
                return;
            }
            parsed.icmp_type = payload[0];
            if payload[0] == ICMPV4_ECHO || payload[0] == ICMPV4_ECHO_REPLY {
                let ident = u16::from_be_bytes([payload[4], payload[5]]);
                parsed.src_port = ident;
                parsed.dst_port = ident;
                parsed.has_flow = true;
            }
        }
        PROTO_ICMPV6 => {
            if payload.len() < ICMPV6_MIN_SIZE {
                return;
            }
            parsed.icmp_type = payload[0];
            if payload[0] == ICMPV6_ECHO_REQUEST || payload[0] == ICMPV6_ECHO_REPLY {
                let ident = u16::from_be_bytes([payload[4], payload[5]]);
                parsed.src_port = ident;
                parsed.dst_port = ident;
                parsed.has_flow = true;
            }
        }
        _ => {}
    }
}

pub fn parse_forward_packet(packet: &[u8]) -> Option<ParsedForwardPacket> {
    match ip_version(packet) {
        IPV4_VERSION => {
            let (ihl, total_len) = ipv4_is_valid(packet)?;
            let mut parsed = ParsedForwardPacket {
                ip_version: 4,
                protocol: packet[9],
                ..Default::default()
            };
            parsed.src_addr[..4].copy_from_slice(&packet[12..16]);
            parsed.dst_addr[..4].copy_from_slice(&packet[16..20]);
            let flags_frag = u16::from_be_bytes([packet[6], packet[7]]);
            let more = (flags_frag & 0x2000) != 0;
            let frag_off = (flags_frag & 0x1fff) * 8;
            if more || frag_off != 0 {
                parsed.fragment = true;
                return Some(parsed);
            }
            parse_transport(&mut parsed, packet, ihl, total_len - ihl);
            Some(parsed)
        }
        IPV6_VERSION => {
            let payload_len = ipv6_is_valid(packet)?;
            let protocol = packet[6];
            let mut parsed = ParsedForwardPacket {
                ip_version: 6,
                protocol,
                ..Default::default()
            };
            parsed.src_addr.copy_from_slice(&packet[8..24]);
            parsed.dst_addr.copy_from_slice(&packet[24..40]);
            match protocol {
                IPV6_EXT_HOP_BY_HOP | IPV6_EXT_ROUTING | IPV6_EXT_DEST_OPTS => return None,
                IPV6_EXT_FRAGMENT => {
                    parsed.fragment = true;
                    return Some(parsed);
                }
                _ => {}
            }
            parse_transport(&mut parsed, packet, IPV6_MIN_SIZE, payload_len);
            Some(parsed)
        }
        _ => None,
    }
}

pub fn skip_ipv6_ext_headers(mut protocol: u8, mut payload: &[u8]) -> (u8, usize, bool, bool) {
    let initial_len = payload.len();
    loop {
        match protocol {
            IPV6_EXT_HOP_BY_HOP | IPV6_EXT_ROUTING | IPV6_EXT_DEST_OPTS => {
                if payload.len() < 2 {
                    return (protocol, initial_len - payload.len(), false, false);
                }
                let ext_len = ((payload[1] as usize) + 1) * 8;
                if payload.len() < ext_len {
                    return (protocol, initial_len - payload.len(), false, false);
                }
                protocol = payload[0];
                payload = &payload[ext_len..];
            }
            IPV6_EXT_FRAGMENT => {
                return (protocol, initial_len - payload.len(), true, false);
            }
            _ => {
                return (protocol, initial_len - payload.len(), false, true);
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ParsedEmbeddedPacket {
    pub ip_version: u8,
    pub protocol: u8,
    pub payload_offset: usize,
    pub src_addr: [u8; 16],
    pub dst_addr: [u8; 16],
    pub src_port: u16,
    pub dst_port: u16,
}

pub fn parse_embedded(inner: &[u8]) -> Option<ParsedEmbeddedPacket> {
    let mut emb = ParsedEmbeddedPacket::default();
    let payload: &[u8];
    match ip_version(inner) {
        IPV4_VERSION => {
            if inner.len() < IPV4_MIN_SIZE {
                return None;
            }
            let ihl = ((inner[0] & 0x0f) as usize) * 4;
            if ihl < IPV4_MIN_SIZE || ihl > inner.len() {
                return None;
            }
            emb.ip_version = 4;
            emb.protocol = inner[9];
            emb.payload_offset = ihl;
            emb.src_addr[..4].copy_from_slice(&inner[12..16]);
            emb.dst_addr[..4].copy_from_slice(&inner[16..20]);
            payload = &inner[ihl..];
        }
        IPV6_VERSION => {
            if inner.len() < IPV6_MIN_SIZE {
                return None;
            }
            let (proto, skip, _, present) =
                skip_ipv6_ext_headers(inner[6], &inner[IPV6_MIN_SIZE..]);
            if !present {
                return None;
            }
            emb.ip_version = 6;
            emb.protocol = proto;
            emb.payload_offset = IPV6_MIN_SIZE + skip;
            emb.src_addr.copy_from_slice(&inner[8..24]);
            emb.dst_addr.copy_from_slice(&inner[24..40]);
            payload = &inner[emb.payload_offset..];
        }
        _ => return None,
    }
    match emb.protocol {
        PROTO_TCP | PROTO_UDP => {
            if payload.len() < 4 {
                return None;
            }
            emb.src_port = u16::from_be_bytes([payload[0], payload[1]]);
            emb.dst_port = u16::from_be_bytes([payload[2], payload[3]]);
        }
        PROTO_ICMPV4 => {
            if payload.len() < ICMPV4_MIN_SIZE {
                return None;
            }
            let ident = u16::from_be_bytes([payload[4], payload[5]]);
            emb.src_port = ident;
            emb.dst_port = ident;
        }
        PROTO_ICMPV6 => {
            if payload.len() < ICMPV6_MIN_SIZE {
                return None;
            }
            let ident = u16::from_be_bytes([payload[4], payload[5]]);
            emb.src_port = ident;
            emb.dst_port = ident;
        }
        _ => return None,
    }
    Some(emb)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ParsedFragmentInfo {
    pub protocol: u8,
    pub id: u32,
    pub offset: usize,
    pub more: bool,
    pub payload_offset: usize,
    pub payload_len: usize,
}

pub fn parse_fragment(packet: &[u8]) -> Option<ParsedFragmentInfo> {
    match ip_version(packet) {
        IPV4_VERSION => {
            let (ihl, total_len) = ipv4_is_valid(packet)?;
            let id = u16::from_be_bytes([packet[4], packet[5]]) as u32;
            let flags_frag = u16::from_be_bytes([packet[6], packet[7]]);
            Some(ParsedFragmentInfo {
                protocol: packet[9],
                id,
                offset: ((flags_frag & 0x1fff) as usize) * 8,
                more: (flags_frag & 0x2000) != 0,
                payload_offset: ihl,
                payload_len: total_len - ihl,
            })
        }
        IPV6_VERSION => {
            let payload_len = ipv6_is_valid(packet)?;
            if payload_len < IPV6_FRAG_HDR_SIZE {
                return None;
            }
            let fh = &packet[IPV6_MIN_SIZE..IPV6_MIN_SIZE + payload_len];
            let next_header = fh[0];
            let frag_off_flags = u16::from_be_bytes([fh[2], fh[3]]);
            let frag_off = ((frag_off_flags >> 3) as usize) * 8;
            let more = (frag_off_flags & 0x0001) != 0;
            let id = u32::from_be_bytes([fh[4], fh[5], fh[6], fh[7]]);
            Some(ParsedFragmentInfo {
                protocol: next_header,
                id,
                offset: frag_off,
                more,
                payload_offset: IPV6_MIN_SIZE + IPV6_FRAG_HDR_SIZE,
                payload_len: payload_len - IPV6_FRAG_HDR_SIZE,
            })
        }
        _ => None,
    }
}

pub fn ip_transport_protocol(packet: &[u8]) -> Option<u8> {
    match ip_version(packet) {
        IPV4_VERSION => {
            let _ = ipv4_is_valid(packet)?;
            Some(packet[9])
        }
        IPV6_VERSION => {
            let payload_len = ipv6_is_valid(packet)?;
            let mut protocol = packet[6];
            let mut payload = &packet[IPV6_MIN_SIZE..IPV6_MIN_SIZE + payload_len];
            loop {
                let (next_proto, skip, fragment, present) = skip_ipv6_ext_headers(protocol, payload);
                protocol = next_proto;
                payload = &payload[skip..];
                if present {
                    return Some(protocol);
                }
                if !fragment || payload.len() < IPV6_FRAG_HDR_SIZE {
                    return None;
                }
                protocol = payload[0];
                let frag_off = u16::from_be_bytes([payload[2], payload[3]]) >> 3;
                if frag_off != 0 {
                    match protocol {
                        IPV6_EXT_HOP_BY_HOP
                        | IPV6_EXT_ROUTING
                        | IPV6_EXT_DEST_OPTS
                        | IPV6_EXT_FRAGMENT => return None,
                        _ => return Some(protocol),
                    }
                }
                payload = &payload[IPV6_FRAG_HDR_SIZE..];
            }
        }
        _ => None,
    }
}
