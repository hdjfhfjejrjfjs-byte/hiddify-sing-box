pub const IP_HEADER_VERSION_IPV4: u8 = 4;
pub const IP_HEADER_VERSION_IPV6: u8 = 6;
pub const IPV4_HEADER_MIN_LENGTH: usize = 20;
pub const IPV6_HEADER_LENGTH: usize = 40;
pub const IP_PROTOCOL_TCP: u8 = 6;

pub const TCP_HEADER_MIN_LENGTH: usize = 20;
pub const TCP_CHECKSUM_OFFSET: usize = 16;
pub const TCP_FLAG_SYN: u8 = 0x02;
pub const TCP_OPTION_KIND_END: u8 = 0;
pub const TCP_OPTION_KIND_NOP: u8 = 1;
pub const TCP_OPTION_KIND_MSS: u8 = 2;
pub const TCP_MSS_OPTION_LENGTH: usize = 4;

pub fn apply_in_place(packet: &mut [u8], max_segment_size: u16) -> bool {
    if packet.is_empty() {
        return false;
    }
    let mut effective_mss = max_segment_size;
    if (packet[0] >> 4) == IP_HEADER_VERSION_IPV6 {
        effective_mss = effective_mss.wrapping_sub((IPV6_HEADER_LENGTH - IPV4_HEADER_MIN_LENGTH) as u16);
    }
    let tcp_offset = match locate_tcp_syn_offset(packet) {
        Some(off) => off,
        None => return false,
    };
    clamp_tcp_syn_segment_mss(&mut packet[tcp_offset..], effective_mss)
}

pub fn locate_tcp_syn_offset(packet: &[u8]) -> Option<usize> {
    if packet.is_empty() {
        return None;
    }
    let ip_header_len = match packet[0] >> 4 {
        IP_HEADER_VERSION_IPV4 => {
            if packet.len() < IPV4_HEADER_MIN_LENGTH {
                return None;
            }
            let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
            let frag_field = u16::from_be_bytes([packet[6], packet[7]]);
            if total_len != packet.len() || (frag_field & 0x3fff) != 0 {
                return None;
            }
            let ihl = ((packet[0] & 0x0f) as usize) * 4;
            if ihl < IPV4_HEADER_MIN_LENGTH || ihl > packet.len() {
                return None;
            }
            if packet[9] != IP_PROTOCOL_TCP {
                return None;
            }
            ihl
        }
        IP_HEADER_VERSION_IPV6 => {
            if packet.len() < IPV6_HEADER_LENGTH {
                return None;
            }
            let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
            if payload_len + IPV6_HEADER_LENGTH != packet.len() {
                return None;
            }
            if packet[6] != IP_PROTOCOL_TCP {
                return None;
            }
            IPV6_HEADER_LENGTH
        }
        _ => return None,
    };
    let tcp = &packet[ip_header_len..];
    if tcp.len() < TCP_HEADER_MIN_LENGTH {
        return None;
    }
    if (tcp[13] & TCP_FLAG_SYN) == 0 {
        return None;
    }
    Some(ip_header_len)
}

pub fn clamp_tcp_syn_segment_mss(tcp_segment: &mut [u8], max_segment_size: u16) -> bool {
    let data_offset = ((tcp_segment[12] >> 4) as usize) * 4;
    if data_offset < TCP_HEADER_MIN_LENGTH || data_offset > tcp_segment.len() {
        return false;
    }
    let mut clamped = false;
    let mut option_offset = TCP_HEADER_MIN_LENGTH;
    while option_offset < data_offset {
        let kind = tcp_segment[option_offset];
        if kind == TCP_OPTION_KIND_END {
            break;
        }
        if kind == TCP_OPTION_KIND_NOP {
            option_offset += 1;
            continue;
        }
        if option_offset + 1 >= data_offset {
            break;
        }
        let option_len = tcp_segment[option_offset + 1] as usize;
        if option_len < 2 || option_offset + option_len > data_offset {
            break;
        }
        if kind != TCP_OPTION_KIND_MSS || option_len != TCP_MSS_OPTION_LENGTH {
            option_offset += option_len;
            continue;
        }
        let value_offset = option_offset + 2;
        let advertised_mss = u16::from_be_bytes([tcp_segment[value_offset], tcp_segment[value_offset + 1]]);
        if advertised_mss > max_segment_size {
            let bytes = max_segment_size.to_be_bytes();
            tcp_segment[value_offset] = bytes[0];
            tcp_segment[value_offset + 1] = bytes[1];
            update_tcp_checksum_for_field_rewrite(
                tcp_segment,
                value_offset,
                advertised_mss,
                max_segment_size,
            );
            clamped = true;
        }
        option_offset += option_len;
    }
    clamped
}

pub fn update_tcp_checksum_for_field_rewrite(
    tcp_segment: &mut [u8],
    field_offset: usize,
    mut previous_value: u16,
    mut updated_value: u16,
) {
    if field_offset % 2 != 0 {
        previous_value = previous_value.swap_bytes();
        updated_value = updated_value.swap_bytes();
    }
    let current = u16::from_be_bytes([
        tcp_segment[TCP_CHECKSUM_OFFSET],
        tcp_segment[TCP_CHECKSUM_OFFSET + 1],
    ]);
    let updated = incrementally_update_checksum16(current, previous_value, updated_value);
    let bytes = updated.to_be_bytes();
    tcp_segment[TCP_CHECKSUM_OFFSET] = bytes[0];
    tcp_segment[TCP_CHECKSUM_OFFSET + 1] = bytes[1];
}

pub fn incrementally_update_checksum16(current: u16, old_word: u16, new_word: u16) -> u16 {
    let mut sum = ((!current) as u32) + ((!old_word) as u32) + (new_word as u32);
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
