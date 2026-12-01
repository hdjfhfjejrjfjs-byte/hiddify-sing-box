//! RFC 791 / RFC 8200 / RFC 793 / RFC 1071 IPv4/IPv6 + TCP segment encoder and parser.
#![allow(clippy::too_many_arguments)]

pub const DEFAULT_TTL: u8 = 64;
pub const DEFAULT_WINDOW_SIZE: u16 = 0xFFFF;
pub const TCP_MIN_LEN: usize = 20;
pub const IPV4_MIN_LEN: usize = 20;
pub const IPV6_MIN_LEN: usize = 40;
pub const PROTO_TCP: u8 = 6;

const TCP_OPT_EOL: u8 = 0;
const TCP_OPT_NOP: u8 = 1;
const TCP_OPT_TS: u8 = 8;
const TCP_OPT_TS_LEN: u8 = 10;
const TCP_OPT_MD5: u8 = 19;
const TCP_OPT_MD5_LEN: u8 = 18;
const TCP_TS_DELTA: u32 = 3_600_000;
const TCP_FLAGS_PSH_ACK: u8 = 0x18;

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameMode {
    SeqOffset = 0,
    InvertCsum = 1,
    AckOffset = 2,
    Md5Opt = 3,
    TsOffset = 4,
}

impl FrameMode {
    pub fn from_i32(v: i32) -> Result<Self, String> {
        match v {
            0 => Ok(Self::SeqOffset),
            1 => Ok(Self::InvertCsum),
            2 => Ok(Self::AckOffset),
            3 => Ok(Self::Md5Opt),
            4 => Ok(Self::TsOffset),
            _ => Err(format!("tls_spoof: unknown method {v}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Endpoint {
    pub is_v6: bool,
    pub addr: [u8; 16],
    pub port: u16,
}

#[derive(Debug, Clone)]
pub struct SegmentParams {
    pub seq_num: u32,
    pub ack_num: u32,
    pub invert_csum: bool,
    pub options: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTcpHeader {
    pub seq_num: u32,
    pub ack_num: u32,
    pub options: Vec<u8>,
    pub payload_len: usize,
    pub ts_val: Option<u32>,
}

pub fn rfc1071_sum(data: &[u8], initial: u32) -> u32 {
    let mut sum = initial;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += (u16::from_be_bytes([rem, 0])) as u32;
    }
    sum
}

pub fn fold_csum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

pub fn encode_tcp_segment(
    src: Endpoint,
    dst: Endpoint,
    params: &SegmentParams,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    if src.is_v6 != dst.is_v6 {
        return Err("tlsspoof: mixed IPv4/IPv6 address family".to_string());
    }
    let ip_payload_len = TCP_MIN_LEN + params.options.len() + payload.len();
    let ip_hdr_len = if src.is_v6 { IPV6_MIN_LEN } else { IPV4_MIN_LEN };
    let mut frame = vec![0u8; ip_hdr_len + ip_payload_len];

    if !src.is_v6 {
        let total_len = frame.len() as u16;
        frame[0] = 0x45; // version 4, IHL 5
        frame[1] = 0;
        frame[2..4].copy_from_slice(&total_len.to_be_bytes());
        frame[4..6].copy_from_slice(&0u16.to_be_bytes());
        frame[6..8].copy_from_slice(&0u16.to_be_bytes());
        frame[8] = DEFAULT_TTL;
        frame[9] = PROTO_TCP;
        frame[12..16].copy_from_slice(&src.addr[0..4]);
        frame[16..20].copy_from_slice(&dst.addr[0..4]);
        let ip_csum = fold_csum(rfc1071_sum(&frame[0..IPV4_MIN_LEN], 0));
        frame[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    } else {
        frame[0] = 0x60; // version 6
        frame[4..6].copy_from_slice(&(ip_payload_len as u16).to_be_bytes());
        frame[6] = PROTO_TCP;
        frame[7] = DEFAULT_TTL;
        frame[8..24].copy_from_slice(&src.addr);
        frame[24..40].copy_from_slice(&dst.addr);
    }

    write_tcp_bytes(&mut frame[ip_hdr_len..], src, dst, params, payload);
    Ok(frame)
}

pub fn write_tcp_bytes(
    tcp_buf: &mut [u8],
    src: Endpoint,
    dst: Endpoint,
    params: &SegmentParams,
    payload: &[u8],
) {
    let opt_len = params.options.len();
    let hdr_len = TCP_MIN_LEN + opt_len;
    tcp_buf[0..2].copy_from_slice(&src.port.to_be_bytes());
    tcp_buf[2..4].copy_from_slice(&dst.port.to_be_bytes());
    tcp_buf[4..8].copy_from_slice(&params.seq_num.to_be_bytes());
    tcp_buf[8..12].copy_from_slice(&params.ack_num.to_be_bytes());
    tcp_buf[12] = ((hdr_len / 4) as u8) << 4;
    tcp_buf[13] = TCP_FLAGS_PSH_ACK;
    tcp_buf[14..16].copy_from_slice(&DEFAULT_WINDOW_SIZE.to_be_bytes());
    tcp_buf[16..18].copy_from_slice(&0u16.to_be_bytes());
    tcp_buf[18..20].copy_from_slice(&0u16.to_be_bytes());
    tcp_buf[TCP_MIN_LEN..hdr_len].copy_from_slice(&params.options);
    tcp_buf[hdr_len..hdr_len + payload.len()].copy_from_slice(payload);

    let tcp_len = (hdr_len + payload.len()) as u16;
    let mut sum = 0u32;
    if src.is_v6 {
        sum = rfc1071_sum(&src.addr, sum);
        sum = rfc1071_sum(&dst.addr, sum);
        sum += PROTO_TCP as u32;
        sum += tcp_len as u32;
    } else {
        sum = rfc1071_sum(&src.addr[0..4], sum);
        sum = rfc1071_sum(&dst.addr[0..4], sum);
        sum += PROTO_TCP as u32;
        sum += tcp_len as u32;
    }
    sum = rfc1071_sum(tcp_buf, sum);
    let mut csum = fold_csum(sum);
    if params.invert_csum {
        csum ^= 0xFFFF;
    }
    tcp_buf[16..18].copy_from_slice(&csum.to_be_bytes());
}

pub fn resolve_params(
    mode: FrameMode,
    send_next: u32,
    recv_next: u32,
    timestamp: u32,
    tcp_options: &[u8],
    payload_len: usize,
) -> SegmentParams {
    let mut params = SegmentParams {
        seq_num: send_next,
        ack_num: recv_next,
        invert_csum: false,
        options: Vec::new(),
    };
    match mode {
        FrameMode::SeqOffset => {
            params.seq_num = send_next.wrapping_sub(payload_len as u32);
        }
        FrameMode::InvertCsum => {
            params.invert_csum = true;
        }
        FrameMode::AckOffset => {
            params.ack_num = recv_next.wrapping_sub((DEFAULT_WINDOW_SIZE / 2) as u32);
        }
        FrameMode::Md5Opt => {
            let mut opts = vec![0u8; TCP_OPT_MD5_LEN as usize + 2];
            opts[0] = TCP_OPT_MD5;
            opts[1] = TCP_OPT_MD5_LEN;
            params.options = opts;
        }
        FrameMode::TsOffset => {
            let adjusted = timestamp.saturating_sub(TCP_TS_DELTA);
            let mut cloned = tcp_options.to_vec();
            if rewrite_ts_option(&mut cloned, adjusted) {
                params.options = cloned;
            } else {
                let mut opts = vec![0u8; TCP_OPT_TS_LEN as usize + 2];
                opts[0] = TCP_OPT_TS;
                opts[1] = TCP_OPT_TS_LEN;
                opts[2..6].copy_from_slice(&adjusted.to_be_bytes());
                opts[6..10].copy_from_slice(&0u32.to_be_bytes());
                params.options = opts;
            }
        }
    }
    params
}

pub fn rewrite_ts_option(opts: &mut [u8], ts_val: u32) -> bool {
    let mut i = 0usize;
    while i < opts.len() {
        match opts[i] {
            TCP_OPT_EOL => return false,
            TCP_OPT_NOP => {
                i += 1;
                continue;
            }
            _ => {}
        }
        if i + 1 >= opts.len() {
            return false;
        }
        let opt_len = opts[i + 1] as usize;
        if opt_len < 2 || i + opt_len > opts.len() {
            return false;
        }
        if opts[i] == TCP_OPT_TS && opt_len == TCP_OPT_TS_LEN as usize {
            opts[i + 2..i + 6].copy_from_slice(&ts_val.to_be_bytes());
            return true;
        }
        i += opt_len;
    }
    false
}

pub fn extract_ts_val(opts: &[u8]) -> Option<u32> {
    let mut i = 0usize;
    while i < opts.len() {
        match opts[i] {
            TCP_OPT_EOL => return None,
            TCP_OPT_NOP => {
                i += 1;
                continue;
            }
            _ => {}
        }
        if i + 1 >= opts.len() {
            return None;
        }
        let opt_len = opts[i + 1] as usize;
        if opt_len < 2 || i + opt_len > opts.len() {
            return None;
        }
        if opts[i] == TCP_OPT_TS && opt_len == TCP_OPT_TS_LEN as usize {
            return Some(u32::from_be_bytes([
                opts[i + 2],
                opts[i + 3],
                opts[i + 4],
                opts[i + 5],
            ]));
        }
        i += opt_len;
    }
    None
}

pub fn encode_frame(
    mode: FrameMode,
    src: Endpoint,
    dst: Endpoint,
    send_next: u32,
    recv_next: u32,
    timestamp: u32,
    tcp_options: &[u8],
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    let params = resolve_params(
        mode,
        send_next,
        recv_next,
        timestamp,
        tcp_options,
        payload.len(),
    );
    encode_tcp_segment(src, dst, &params, payload)
}

pub fn encode_tcp_only(
    mode: FrameMode,
    src: Endpoint,
    dst: Endpoint,
    send_next: u32,
    recv_next: u32,
    timestamp: u32,
    payload: &[u8],
) -> Vec<u8> {
    let params = resolve_params(mode, send_next, recv_next, timestamp, &[], payload.len());
    let mut seg = vec![0u8; TCP_MIN_LEN + params.options.len() + payload.len()];
    write_tcp_bytes(&mut seg, src, dst, &params, payload);
    seg
}

pub fn apply_bsd_host_order_ipv4(frame: &mut [u8]) {
    if frame.len() < IPV4_MIN_LEN {
        return;
    }
    let total_len = u16::from_be_bytes([frame[2], frame[3]]);
    let flags_off = u16::from_be_bytes([frame[6], frame[7]]);
    frame[2..4].copy_from_slice(&total_len.to_ne_bytes());
    frame[6..8].copy_from_slice(&flags_off.to_ne_bytes());
}

pub fn parse_tcp_packet(pkt: &[u8], is_v6: bool) -> Option<ParsedTcpHeader> {
    if is_v6 {
        if pkt.len() < IPV6_MIN_LEN + TCP_MIN_LEN {
            return None;
        }
        if pkt[6] != PROTO_TCP {
            return None;
        }
        let tcp = &pkt[IPV6_MIN_LEN..];
        let tcp_hdr = ((tcp[12] >> 4) as usize) * 4;
        if tcp_hdr < TCP_MIN_LEN || IPV6_MIN_LEN + tcp_hdr > pkt.len() {
            return None;
        }
        let ip_payload = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
        let mut total = IPV6_MIN_LEN + ip_payload;
        if total == IPV6_MIN_LEN || total > pkt.len() {
            total = pkt.len();
        }
        if total < IPV6_MIN_LEN + tcp_hdr {
            return None;
        }
        let options = tcp[TCP_MIN_LEN..tcp_hdr].to_vec();
        let ts_val = extract_ts_val(&options);
        return Some(ParsedTcpHeader {
            seq_num: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
            ack_num: u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]),
            options,
            payload_len: total - IPV6_MIN_LEN - tcp_hdr,
            ts_val,
        });
    }

    if pkt.len() < IPV4_MIN_LEN + TCP_MIN_LEN {
        return None;
    }
    if pkt[9] != PROTO_TCP {
        return None;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    if ihl < IPV4_MIN_LEN || ihl + TCP_MIN_LEN > pkt.len() {
        return None;
    }
    let tcp = &pkt[ihl..];
    let tcp_hdr = ((tcp[12] >> 4) as usize) * 4;
    if tcp_hdr < TCP_MIN_LEN || ihl + tcp_hdr > pkt.len() {
        return None;
    }
    let mut total = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    if total == 0 || total > pkt.len() {
        total = pkt.len();
    }
    if total < ihl + tcp_hdr {
        return None;
    }
    let options = tcp[TCP_MIN_LEN..tcp_hdr].to_vec();
    let ts_val = extract_ts_val(&options);
    Some(ParsedTcpHeader {
        seq_num: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
        ack_num: u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]),
        options,
        payload_len: total - ihl - tcp_hdr,
        ts_val,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4_ep(ip: [u8; 4], port: u16) -> Endpoint {
        let mut addr = [0u8; 16];
        addr[0..4].copy_from_slice(&ip);
        Endpoint {
            is_v6: false,
            addr,
            port,
        }
    }

    fn v6_ep(addr: [u8; 16], port: u16) -> Endpoint {
        Endpoint {
            is_v6: true,
            addr,
            port,
        }
    }

    #[test]
    fn test_ipv4_and_ipv6_encoding_and_parsing() {
        let src = v4_ep([10, 0, 0, 1], 54321);
        let dst = v4_ep([1, 2, 3, 4], 443);
        let payload = b"hello-world";
        let frame = encode_frame(FrameMode::SeqOffset, src, dst, 10000, 20000, 0, &[], payload).unwrap();
        assert_eq!(fold_csum(rfc1071_sum(&frame[0..20], 0)), 0);
        let parsed = parse_tcp_packet(&frame, false).unwrap();
        assert_eq!(parsed.seq_num, 10000 - payload.len() as u32);
        assert_eq!(parsed.ack_num, 20000);
        assert_eq!(parsed.payload_len, payload.len());

        let src6 = v6_ep([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 54321);
        let dst6 = v6_ep([0x26, 0x06, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 443);
        let frame6 = encode_frame(FrameMode::TsOffset, src6, dst6, 5000, 6000, 4_000_000, &[], payload).unwrap();
        let parsed6 = parse_tcp_packet(&frame6, true).unwrap();
        assert_eq!(parsed6.ts_val, Some(400_000));
        assert_eq!(parsed6.payload_len, payload.len());
    }
}
