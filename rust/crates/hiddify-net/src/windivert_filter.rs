pub const FILTER_INST_BYTES: usize = 24;
pub const FILTER_MAX_INSTS: usize = 256;

pub const FIELD_ZERO: u16 = 0;
pub const FIELD_INBOUND: u16 = 1;
pub const FIELD_OUTBOUND: u16 = 2;
pub const FIELD_IP: u16 = 5;
pub const FIELD_IPV6: u16 = 6;
pub const FIELD_ICMP: u16 = 7;
pub const FIELD_TCP: u16 = 8;
pub const FIELD_UDP: u16 = 9;
pub const FIELD_ICMPV6: u16 = 10;
pub const FIELD_IP_SRC_ADDR: u16 = 21;
pub const FIELD_IP_DST_ADDR: u16 = 22;
pub const FIELD_IPV6_SRC_ADDR: u16 = 28;
pub const FIELD_IPV6_DST_ADDR: u16 = 29;
pub const FIELD_ICMP_TYPE: u16 = 30;
pub const FIELD_ICMPV6_TYPE: u16 = 34;
pub const FIELD_TCP_SRC_PORT: u16 = 38;
pub const FIELD_TCP_DST_PORT: u16 = 39;
pub const FIELD_UDP_SRC_PORT: u16 = 53;
pub const FIELD_UDP_DST_PORT: u16 = 54;

pub const TEST_EQ: u8 = 0;
pub const TEST_LEQ: u8 = 3;
pub const TEST_GEQ: u8 = 5;

pub const RESULT_ACCEPT: u16 = 0x7FFE;
pub const RESULT_REJECT: u16 = 0x7FFF;

pub const FILTER_FLAG_INBOUND: u64 = 0x0010;
pub const FILTER_FLAG_OUTBOUND: u64 = 0x0020;
pub const FILTER_FLAG_IP: u64 = 0x0040;
pub const FILTER_FLAG_IPV6: u64 = 0x0080;

pub const KIND_REJECT: u8 = 0;
pub const KIND_OUTBOUND_TCP: u8 = 1;
pub const KIND_INBOUND_TCP_PORT_RANGE: u8 = 2;
pub const KIND_INBOUND_UDP_PORT_RANGE: u8 = 3;
pub const KIND_INBOUND_ICMP_ECHO_REPLY: u8 = 4;
pub const KIND_INBOUND_ICMP_ERROR: u8 = 5;

#[derive(Clone, Copy, Debug)]
struct FilterInst {
    field: u16,
    test: u8,
    success: u16,
    failure: u16,
    neg: bool,
    arg: [u32; 4],
}

#[derive(Default)]
struct FilterBuilder {
    insts: Vec<FilterInst>,
    any_insts: Vec<FilterInst>,
    flags: u64,
}

impl FilterBuilder {
    fn add(&mut self, field: u16, test: u8, arg: [u32; 4]) {
        self.insts.push(FilterInst {
            field,
            test,
            success: 0,
            failure: 0,
            neg: false,
            arg,
        });
    }

    fn add_any(&mut self, field: u16, test: u8, arg: [u32; 4]) {
        self.any_insts.push(FilterInst {
            field,
            test,
            success: 0,
            failure: 0,
            neg: false,
            arg,
        });
    }

    fn encode(&self) -> Result<(Vec<u8>, u64), String> {
        let total = self.insts.len() + self.any_insts.len();
        if total == 0 {
            let inst = FilterInst {
                field: FIELD_ZERO,
                test: TEST_EQ,
                success: RESULT_REJECT,
                failure: RESULT_REJECT,
                neg: false,
                arg: [0; 4],
            };
            return Ok((encode_inst(inst).to_vec(), 0));
        }
        if total > FILTER_MAX_INSTS - 1 {
            return Err("windivert: filter too long".to_string());
        }
        let mut buf = Vec::with_capacity(FILTER_INST_BYTES * total);
        for (i, &orig) in self.insts.iter().enumerate() {
            let mut inst = orig;
            inst.success = if i == total - 1 {
                RESULT_ACCEPT
            } else {
                (i + 1) as u16
            };
            inst.failure = RESULT_REJECT;
            buf.extend_from_slice(&encode_inst(inst));
        }
        for (i, &orig) in self.any_insts.iter().enumerate() {
            let mut inst = orig;
            inst.success = RESULT_ACCEPT;
            inst.failure = if self.insts.len() + i == total - 1 {
                RESULT_REJECT
            } else {
                (self.insts.len() + i + 1) as u16
            };
            buf.extend_from_slice(&encode_inst(inst));
        }
        Ok((buf, self.flags))
    }
}

#[inline]
fn arg_u32(v: u32) -> [u32; 4] {
    [v, 0, 0, 0]
}

#[inline]
fn arg_ipv4(addr: &[u8]) -> [u32; 4] {
    let w = u32::from_be_bytes([addr[0], addr[1], addr[2], addr[3]]);
    [w, 0x0000_FFFF, 0, 0]
}

#[inline]
fn arg_ipv6(addr: &[u8]) -> [u32; 4] {
    [
        u32::from_be_bytes([addr[12], addr[13], addr[14], addr[15]]),
        u32::from_be_bytes([addr[8], addr[9], addr[10], addr[11]]),
        u32::from_be_bytes([addr[4], addr[5], addr[6], addr[7]]),
        u32::from_be_bytes([addr[0], addr[1], addr[2], addr[3]]),
    ]
}

fn encode_inst(inst: FilterInst) -> [u8; FILTER_INST_BYTES] {
    let mut out = [0u8; FILTER_INST_BYTES];
    let word0 = ((inst.field & 0x7FF) as u32)
        | (((inst.test & 0x1F) as u32) << 11)
        | ((inst.success as u32) << 16);
    let mut word1 = inst.failure as u32;
    if inst.neg {
        word1 |= 1 << 16;
    }
    out[0..4].copy_from_slice(&word0.to_le_bytes());
    out[4..8].copy_from_slice(&word1.to_le_bytes());
    out[8..12].copy_from_slice(&inst.arg[0].to_le_bytes());
    out[12..16].copy_from_slice(&inst.arg[1].to_le_bytes());
    out[16..20].copy_from_slice(&inst.arg[2].to_le_bytes());
    out[20..24].copy_from_slice(&inst.arg[3].to_le_bytes());
    out
}

pub fn encode_reject() -> (Vec<u8>, u64) {
    FilterBuilder::default().encode().unwrap()
}

pub fn encode_outbound_tcp(
    src_ip: &[u8],
    src_port: u16,
    dst_ip: &[u8],
    dst_port: u16,
) -> Result<(Vec<u8>, u64), String> {
    if (src_ip.len() != 4 && src_ip.len() != 16) || (dst_ip.len() != 4 && dst_ip.len() != 16) {
        return Err("windivert: filter: invalid address port".to_string());
    }
    if src_ip.len() != dst_ip.len() {
        return Err("windivert: filter: mixed IPv4/IPv6".to_string());
    }
    let mut f = FilterBuilder {
        flags: FILTER_FLAG_OUTBOUND,
        ..Default::default()
    };
    f.add(FIELD_OUTBOUND, TEST_EQ, arg_u32(1));
    if src_ip.len() == 4 {
        f.flags |= FILTER_FLAG_IP;
        f.add(FIELD_IP, TEST_EQ, arg_u32(1));
        f.add(FIELD_TCP, TEST_EQ, arg_u32(1));
        f.add(FIELD_IP_SRC_ADDR, TEST_EQ, arg_ipv4(src_ip));
        f.add(FIELD_IP_DST_ADDR, TEST_EQ, arg_ipv4(dst_ip));
    } else {
        f.flags |= FILTER_FLAG_IPV6;
        f.add(FIELD_IPV6, TEST_EQ, arg_u32(1));
        f.add(FIELD_TCP, TEST_EQ, arg_u32(1));
        f.add(FIELD_IPV6_SRC_ADDR, TEST_EQ, arg_ipv6(src_ip));
        f.add(FIELD_IPV6_DST_ADDR, TEST_EQ, arg_ipv6(dst_ip));
    }
    f.add(FIELD_TCP_SRC_PORT, TEST_EQ, arg_u32(src_port as u32));
    f.add(FIELD_TCP_DST_PORT, TEST_EQ, arg_u32(dst_port as u32));
    f.encode()
}

fn build_inbound_to(destinations: &[&[u8]]) -> Result<(FilterBuilder, bool), String> {
    if destinations.is_empty() {
        return Err("windivert: filter: no destination address".to_string());
    }
    let first_len = destinations[0].len();
    if first_len != 4 && first_len != 16 {
        return Err("windivert: filter: invalid address".to_string());
    }
    let is_v6 = first_len == 16;
    for &dst in destinations {
        if dst.len() != 4 && dst.len() != 16 {
            return Err("windivert: filter: invalid address".to_string());
        }
        if (dst.len() == 16) != is_v6 {
            return Err("windivert: filter: mixed IPv4/IPv6".to_string());
        }
    }
    let mut f = FilterBuilder {
        flags: FILTER_FLAG_INBOUND,
        ..Default::default()
    };
    f.add(FIELD_INBOUND, TEST_EQ, arg_u32(1));
    if !is_v6 {
        f.flags |= FILTER_FLAG_IP;
        f.add(FIELD_IP, TEST_EQ, arg_u32(1));
        for &dst in destinations {
            f.add_any(FIELD_IP_DST_ADDR, TEST_EQ, arg_ipv4(dst));
        }
    } else {
        f.flags |= FILTER_FLAG_IPV6;
        f.add(FIELD_IPV6, TEST_EQ, arg_u32(1));
        for &dst in destinations {
            f.add_any(FIELD_IPV6_DST_ADDR, TEST_EQ, arg_ipv6(dst));
        }
    }
    Ok((f, is_v6))
}

pub fn encode_inbound_tcp_port_range(
    destinations: &[&[u8]],
    port_low: u16,
    port_high: u16,
) -> Result<(Vec<u8>, u64), String> {
    let (mut f, _) = build_inbound_to(destinations)?;
    f.add(FIELD_TCP, TEST_EQ, arg_u32(1));
    f.add(FIELD_TCP_DST_PORT, TEST_GEQ, arg_u32(port_low as u32));
    f.add(FIELD_TCP_DST_PORT, TEST_LEQ, arg_u32(port_high as u32));
    f.encode()
}

pub fn encode_inbound_udp_port_range(
    destinations: &[&[u8]],
    port_low: u16,
    port_high: u16,
) -> Result<(Vec<u8>, u64), String> {
    let (mut f, _) = build_inbound_to(destinations)?;
    f.add(FIELD_UDP, TEST_EQ, arg_u32(1));
    f.add(FIELD_UDP_DST_PORT, TEST_GEQ, arg_u32(port_low as u32));
    f.add(FIELD_UDP_DST_PORT, TEST_LEQ, arg_u32(port_high as u32));
    f.encode()
}

pub fn encode_inbound_icmp_echo_reply(destinations: &[&[u8]]) -> Result<(Vec<u8>, u64), String> {
    let (mut f, is_v6) = build_inbound_to(destinations)?;
    if !is_v6 {
        f.add(FIELD_ICMP, TEST_EQ, arg_u32(1));
        f.add(FIELD_ICMP_TYPE, TEST_EQ, arg_u32(0));
    } else {
        f.add(FIELD_ICMPV6, TEST_EQ, arg_u32(1));
        f.add(FIELD_ICMPV6_TYPE, TEST_EQ, arg_u32(129));
    }
    f.encode()
}

pub fn encode_inbound_icmp_error(destinations: &[&[u8]]) -> Result<(Vec<u8>, u64), String> {
    let (mut f, is_v6) = build_inbound_to(destinations)?;
    if !is_v6 {
        f.add(FIELD_ICMP, TEST_EQ, arg_u32(1));
        f.add(FIELD_ICMP_TYPE, TEST_GEQ, arg_u32(3));
        f.add(FIELD_ICMP_TYPE, TEST_LEQ, arg_u32(12));
    } else {
        f.add(FIELD_ICMPV6, TEST_EQ, arg_u32(1));
        f.add(FIELD_ICMPV6_TYPE, TEST_GEQ, arg_u32(1));
        f.add(FIELD_ICMPV6_TYPE, TEST_LEQ, arg_u32(4));
    }
    f.encode()
}
