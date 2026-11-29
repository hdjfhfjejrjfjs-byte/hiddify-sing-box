use crate::checksum::{checksum_sum, combine, pseudo_header_checksum};

pub const SYNTHESIZED_TTL: u8 = 64;
pub const IPV4_MIN_SIZE: usize = 20;
pub const IPV6_MIN_SIZE: usize = 40;
pub const TCP_MIN_SIZE: usize = 20;
pub const UDP_MIN_SIZE: usize = 8;

pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;

pub const TCP_FLAG_FIN: u8 = 0x01;
pub const TCP_FLAG_SYN: u8 = 0x02;
pub const TCP_FLAG_RST: u8 = 0x04;
pub const TCP_FLAG_ACK: u8 = 0x10;

pub const TCP_OPT_EOL: u8 = 0;
pub const TCP_OPT_NOP: u8 = 1;
pub const TCP_OPT_MSS: u8 = 2;
pub const TCP_OPT_WS: u8 = 3;
pub const TCP_OPT_SACK_PERMITTED: u8 = 4;
pub const TCP_OPT_SACK: u8 = 5;
pub const TCP_OPT_TS: u8 = 8;

pub const MAX_SACK_BLOCKS: usize = 4;
pub const MAX_SACK_BLOCKS_SENT: usize = 3;

#[inline]
pub fn network_header_len(ip_version: u8) -> usize {
    if ip_version == 4 {
        IPV4_MIN_SIZE
    } else {
        IPV6_MIN_SIZE
    }
}

/// Encodes IPv4 or IPv6 network header (with TTL=64 and IPv4 header checksum) and returns
/// the 16-bit folded pseudo-header checksum matching gVisor/sing-tun `goEncodeNetworkHeader`.
pub fn encode_network_header(
    packet: &mut [u8],
    ip_version: u8,
    protocol: u8,
    src: &[u8],
    dst: &[u8],
    transport_len: u16,
    ident: u16,
) -> u16 {
    if ip_version == 4 {
        if packet.len() < IPV4_MIN_SIZE || src.len() < 4 || dst.len() < 4 {
            return 0;
        }
        let total_len = (IPV4_MIN_SIZE as u16).wrapping_add(transport_len);
        packet[0] = 0x45;
        packet[1] = 0;
        packet[2..4].copy_from_slice(&total_len.to_be_bytes());
        packet[4..6].copy_from_slice(&ident.to_be_bytes());
        packet[6] = 0;
        packet[7] = 0;
        packet[8] = SYNTHESIZED_TTL;
        packet[9] = protocol;
        packet[10] = 0;
        packet[11] = 0;
        packet[12..16].copy_from_slice(&src[..4]);
        packet[16..20].copy_from_slice(&dst[..4]);
        let hdr_csum = !checksum_sum(&packet[..IPV4_MIN_SIZE], 0);
        packet[10..12].copy_from_slice(&hdr_csum.to_be_bytes());
        pseudo_header_checksum(protocol, &src[..4], &dst[..4], transport_len)
    } else {
        if packet.len() < IPV6_MIN_SIZE || src.len() < 16 || dst.len() < 16 {
            return 0;
        }
        packet[0] = 0x60;
        packet[1] = 0;
        packet[2] = 0;
        packet[3] = 0;
        packet[4..6].copy_from_slice(&transport_len.to_be_bytes());
        packet[6] = protocol;
        packet[7] = SYNTHESIZED_TTL;
        packet[8..24].copy_from_slice(&src[..16]);
        packet[24..40].copy_from_slice(&dst[..16]);
        pseudo_header_checksum(protocol, &src[..16], &dst[..16], transport_len)
    }
}

#[inline]
pub fn encode_tcp_base_header(
    tcp: &mut [u8],
    src_port: u16,
    dst_port: u16,
    seq_num: u32,
    ack_num: u32,
    data_offset_bytes: u8,
    flags: u8,
    window_size: u16,
) {
    tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq_num.to_be_bytes());
    tcp[8..12].copy_from_slice(&ack_num.to_be_bytes());
    tcp[12] = (data_offset_bytes / 4) << 4;
    tcp[13] = flags;
    tcp[14..16].copy_from_slice(&window_size.to_be_bytes());
    tcp[16] = 0;
    tcp[17] = 0;
    tcp[18] = 0;
    tcp[19] = 0;
}

#[inline]
pub fn encode_timestamp_option(options: &mut [u8], ts_val: u32, ts_ecr: u32) {
    options[0] = TCP_OPT_NOP;
    options[1] = TCP_OPT_NOP;
    options[2] = TCP_OPT_TS;
    options[3] = 10;
    options[4..8].copy_from_slice(&ts_val.to_be_bytes());
    options[8..12].copy_from_slice(&ts_ecr.to_be_bytes());
}

#[inline]
pub fn encode_sack_option(options: &mut [u8], blocks: &[(u64, u64)], client_isn: u32) {
    let count = blocks.len().min(MAX_SACK_BLOCKS_SENT);
    if count == 0 {
        return;
    }
    options[0] = TCP_OPT_NOP;
    options[1] = TCP_OPT_NOP;
    options[2] = TCP_OPT_SACK;
    options[3] = (2 + 8 * count) as u8;
    let mut off = 4usize;
    for &(start, end) in &blocks[..count] {
        let s = (client_isn as u64).wrapping_add(start) as u32;
        let e = (client_isn as u64).wrapping_add(end) as u32;
        options[off..off + 4].copy_from_slice(&s.to_be_bytes());
        options[off + 4..off + 8].copy_from_slice(&e.to_be_bytes());
        off += 8;
    }
}

/// Encodes complete IPv4/IPv6 + TCP header (with optional Timestamps and SACK blocks)
/// and returns the pseudo-header checksum.
#[allow(clippy::too_many_arguments)]
pub fn encode_tcp_frame_headers(
    packet: &mut [u8],
    ip_version: u8,
    src_ip: &[u8],
    dst_ip: &[u8],
    src_port: u16,
    dst_port: u16,
    seq_num: u32,
    ack_num: u32,
    flags: u8,
    window_size: u16,
    payload_len: usize,
    ident: u16,
    ts_enabled: bool,
    ts_val: u32,
    ts_ecr: u32,
    sack_blocks: &[(u64, u64)],
    client_isn: u32,
) -> (usize, u16) {
    let ip_len = network_header_len(ip_version);
    let ts_len = if ts_enabled { 12usize } else { 0usize };
    let sack_count = sack_blocks.len().min(MAX_SACK_BLOCKS_SENT);
    let sack_len = if sack_count > 0 { 4 + 8 * sack_count } else { 0 };
    let tcp_len = TCP_MIN_SIZE + ts_len + sack_len;
    let total_hdr = ip_len + tcp_len;
    if packet.len() < total_hdr {
        return (0, 0);
    }

    encode_tcp_base_header(
        &mut packet[ip_len..total_hdr],
        src_port,
        dst_port,
        seq_num,
        ack_num,
        tcp_len as u8,
        flags,
        window_size,
    );
    let opts = &mut packet[ip_len + TCP_MIN_SIZE..total_hdr];
    if ts_enabled {
        encode_timestamp_option(&mut opts[..12], ts_val, ts_ecr);
    }
    if sack_count > 0 {
        encode_sack_option(&mut opts[ts_len..], &sack_blocks[..sack_count], client_isn);
    }
    let pseudo = encode_network_header(
        packet,
        ip_version,
        PROTO_TCP,
        src_ip,
        dst_ip,
        (tcp_len + payload_len) as u16,
        ident,
    );
    (total_hdr, pseudo)
}

/// Builds a complete IPv4/IPv6 + TCP SYN or SYN-ACK handshake packet with MSS, optional
/// WS, SACK-Permitted, Timestamps, padding, and both IP and TCP checksums.
#[allow(clippy::too_many_arguments)]
pub fn build_handshake_packet(
    packet: &mut [u8],
    ip_version: u8,
    src_ip: &[u8],
    dst_ip: &[u8],
    src_port: u16,
    dst_port: u16,
    seq_num: u32,
    ack_num: u32,
    flags: u8,
    window_size: u16,
    local_mss: u16,
    window_scale_enabled: bool,
    local_window_shift: u8,
    sack_permitted: bool,
    ts_enabled: bool,
    ts_val: u32,
    ts_ecr: u32,
    ident: u16,
) -> usize {
    let ip_len = network_header_len(ip_version);
    if packet.len() < ip_len + 60 {
        return 0;
    }
    let opts = &mut packet[ip_len + TCP_MIN_SIZE..ip_len + 60];
    let mut off = 0usize;
    // MSS (4 bytes)
    opts[off] = TCP_OPT_MSS;
    opts[off + 1] = 4;
    opts[off + 2..off + 4].copy_from_slice(&local_mss.to_be_bytes());
    off += 4;
    if window_scale_enabled {
        opts[off] = TCP_OPT_WS;
        opts[off + 1] = 3;
        opts[off + 2] = local_window_shift;
        off += 3;
    }
    if sack_permitted {
        opts[off] = TCP_OPT_SACK_PERMITTED;
        opts[off + 1] = 2;
        off += 2;
    }
    if ts_enabled {
        opts[off] = TCP_OPT_TS;
        opts[off + 1] = 10;
        opts[off + 2..off + 6].copy_from_slice(&ts_val.to_be_bytes());
        opts[off + 6..off + 10].copy_from_slice(&ts_ecr.to_be_bytes());
        off += 10;
    }
    while (off & 3) != 0 {
        opts[off] = TCP_OPT_EOL;
        off += 1;
    }
    let tcp_len = TCP_MIN_SIZE + off;
    let total_len = ip_len + tcp_len;
    encode_tcp_base_header(
        &mut packet[ip_len..total_len],
        src_port,
        dst_port,
        seq_num,
        ack_num,
        tcp_len as u8,
        flags,
        window_size,
    );
    let pseudo = encode_network_header(
        &mut packet[..total_len],
        ip_version,
        PROTO_TCP,
        src_ip,
        dst_ip,
        tcp_len as u16,
        ident,
    );
    let tcp_csum = !checksum_sum(&packet[ip_len..total_len], pseudo);
    packet[ip_len + 16..ip_len + 18].copy_from_slice(&tcp_csum.to_be_bytes());
    total_len
}

/// Builds a complete IPv4/IPv6 + TCP RST reply to an unmatched packet (mirrors `goBuildNoFlowReset`).
pub fn build_no_flow_reset(
    out: &mut [u8],
    ip_version: u8,
    src_ip: &[u8],
    dst_ip: &[u8],
    incoming_tcp: &[u8],
    ident: u16,
) -> usize {
    if incoming_tcp.len() < TCP_MIN_SIZE {
        return 0;
    }
    let data_off = ((incoming_tcp[12] >> 4) as usize) * 4;
    if data_off < TCP_MIN_SIZE || data_off > incoming_tcp.len() {
        return 0;
    }
    let ip_len = network_header_len(ip_version);
    let total_len = ip_len + TCP_MIN_SIZE;
    if out.len() < total_len {
        return 0;
    }

    let in_src_port = u16::from_be_bytes([incoming_tcp[0], incoming_tcp[1]]);
    let in_dst_port = u16::from_be_bytes([incoming_tcp[2], incoming_tcp[3]]);
    let in_seq = u32::from_be_bytes(incoming_tcp[4..8].try_into().unwrap());
    let in_ack = u32::from_be_bytes(incoming_tcp[8..12].try_into().unwrap());
    let in_flags = incoming_tcp[13];

    let (seq, ack, flags) = if (in_flags & TCP_FLAG_ACK) != 0 {
        (in_ack, 0u32, TCP_FLAG_RST)
    } else {
        let mut seg_len = (incoming_tcp.len() - data_off) as u32;
        if (in_flags & TCP_FLAG_SYN) != 0 {
            seg_len = seg_len.wrapping_add(1);
        }
        if (in_flags & TCP_FLAG_FIN) != 0 {
            seg_len = seg_len.wrapping_add(1);
        }
        (0u32, in_seq.wrapping_add(seg_len), TCP_FLAG_RST | TCP_FLAG_ACK)
    };

    encode_tcp_base_header(
        &mut out[ip_len..total_len],
        in_dst_port,
        in_src_port,
        seq,
        ack,
        TCP_MIN_SIZE as u8,
        flags,
        0,
    );
    let pseudo = encode_network_header(
        &mut out[..total_len],
        ip_version,
        PROTO_TCP,
        src_ip,
        dst_ip,
        TCP_MIN_SIZE as u16,
        ident,
    );
    let csum = !checksum_sum(&out[ip_len..total_len], pseudo);
    out[ip_len + 16..ip_len + 18].copy_from_slice(&csum.to_be_bytes());
    total_len
}

#[inline]
pub fn checksum_runs(initial: u16, runs: &[&[u8]], mut odd: bool) -> u16 {
    let mut sum = initial;
    for &run in runs {
        if odd {
            let partial = checksum_sum(run, 0);
            sum = combine(sum, partial.rotate_left(8));
        } else {
            sum = checksum_sum(run, sum);
        }
        if (run.len() & 1) == 1 {
            odd = !odd;
        }
    }
    sum
}

/// Converts a 32-bit wire TCP sequence number into a signed offset relative to `send_isn`
/// and `send_unacked` (mirrors `GoConn.sendOffset`).
#[inline]
pub fn send_offset(seq: u32, send_isn: u32, send_unacked: u64) -> i64 {
    let base = (send_isn as u64).wrapping_add(send_unacked) as u32;
    let delta = seq.wrapping_sub(base) as i32;
    (send_unacked as i64).wrapping_add(delta as i64)
}

/// Parses raw SACK option blocks into signed offsets (mirrors `goParseSackBlocks`).
pub fn parse_sack_blocks(
    options: &[u8],
    send_isn: u32,
    send_unacked: u64,
    out: &mut [(i64, i64); MAX_SACK_BLOCKS],
) -> usize {
    let mut count = 0usize;
    let mut idx = 0usize;
    while idx < options.len() {
        match options[idx] {
            TCP_OPT_EOL => return count,
            TCP_OPT_NOP => idx += 1,
            TCP_OPT_SACK => {
                if idx + 2 > options.len() {
                    return count;
                }
                let opt_len = options[idx + 1] as usize;
                if opt_len < 2 || idx + opt_len > options.len() || (opt_len - 2) % 8 != 0 {
                    return count;
                }
                let mut off = idx + 2;
                while off + 8 <= idx + opt_len && count < MAX_SACK_BLOCKS {
                    let s_seq = u32::from_be_bytes(options[off..off + 4].try_into().unwrap());
                    let e_seq = u32::from_be_bytes(options[off + 4..off + 8].try_into().unwrap());
                    let start = send_offset(s_seq, send_isn, send_unacked);
                    let end = send_offset(e_seq, send_isn, send_unacked);
                    if end > start {
                        out[count] = (start, end);
                        count += 1;
                    }
                    off += 8;
                }
                idx += opt_len;
            }
            _ => {
                if idx + 2 > options.len() {
                    return count;
                }
                let opt_len = options[idx + 1] as usize;
                if opt_len < 2 || idx + opt_len > options.len() {
                    return count;
                }
                idx += opt_len;
            }
        }
    }
    count
}

#[inline]
pub fn is_duplicate_sack(blocks: &[(i64, i64)], ack_offset: i64) -> bool {
    if blocks.is_empty() {
        return false;
    }
    let first = blocks[0];
    if first.1 <= ack_offset {
        return true;
    }
    if blocks.len() > 1 {
        let second = blocks[1];
        return second.0 <= first.0 && first.1 <= second.1;
    }
    false
}

#[inline]
pub fn select_sack_blocks(
    raw: &[(i64, i64)],
    unacked: u64,
    sent: u64,
    out: &mut [(u64, u64); MAX_SACK_BLOCKS],
) -> usize {
    let mut count = 0usize;
    for &(start, end) in raw {
        if start <= unacked as i64 || end <= start || end > sent as i64 {
            continue;
        }
        out[count] = (start as u64, end as u64);
        count += 1;
    }
    count
}

/// Encodes complete IPv4/IPv6 + UDP header and computes UDP checksum (or pseudo-header
/// checksum when `checksum_offload` is true). Mirrors `GoPacketConn.preparePacketHeader`.
#[allow(clippy::too_many_arguments)]
pub fn encode_udp_packet_header(
    packet: &mut [u8],
    ip_version: u8,
    src_ip: &[u8],
    dst_ip: &[u8],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    ident: u16,
    checksum_offload: bool,
) -> bool {
    let ip_len = network_header_len(ip_version);
    let hdr_len = ip_len + UDP_MIN_SIZE;
    if packet.len() < hdr_len {
        return false;
    }
    let udp_len = (UDP_MIN_SIZE + payload.len()) as u16;
    let pseudo = encode_network_header(
        &mut packet[..ip_len],
        ip_version,
        PROTO_UDP,
        src_ip,
        dst_ip,
        udp_len,
        ident,
    );
    let udp = &mut packet[ip_len..hdr_len];
    udp[0..2].copy_from_slice(&src_port.to_be_bytes());
    udp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    udp[4..6].copy_from_slice(&udp_len.to_be_bytes());
    udp[6] = 0;
    udp[7] = 0;
    if checksum_offload {
        udp[6..8].copy_from_slice(&pseudo.to_be_bytes());
    } else {
        let hdr_sum = checksum_sum(udp, pseudo);
        let total_sum = checksum_sum(payload, hdr_sum);
        let mut csum = !total_sum;
        if csum == 0 {
            csum = 0xffff;
        }
        udp[6..8].copy_from_slice(&csum.to_be_bytes());
    }
    true
}
