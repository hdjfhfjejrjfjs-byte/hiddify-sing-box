/// RFC 1035 DNS query header and wire-format message validator.

const DNS_HEADER_SIZE: usize = 12;

pub fn verify_dns_query_header(header: &[u8]) -> bool {
    if header.len() > 2 {
        let is_response = (header[2] & 0x80) != 0;
        let opcode = (header[2] >> 3) & 0x0f;
        let authoritative = (header[2] & 0x04) != 0;
        let truncated = (header[2] & 0x02) != 0;
        if is_response || opcode != 0 || authoritative || truncated {
            return false;
        }
    }
    if header.len() > 3 {
        let recursion_available = (header[3] & 0x80) != 0;
        let reserved = (header[3] & 0x40) != 0;
        let rcode = header[3] & 0x0f;
        if recursion_available || reserved || rcode != 0 {
            return false;
        }
    }
    if header.len() > 5 && u16::from_be_bytes([header[4], header[5]]) == 0 {
        return false;
    }
    if header.len() > 7 && u16::from_be_bytes([header[6], header[7]]) != 0 {
        return false;
    }
    if header.len() > 9 && u16::from_be_bytes([header[8], header[9]]) != 0 {
        return false;
    }
    true
}

fn unpack_domain_name(msg: &[u8], mut off: usize) -> Result<usize, &'static str> {
    let mut ptr_count = 0usize;
    let mut off1 = 0usize;
    let mut total_len = 0usize;
    loop {
        if off >= msg.len() {
            return Err("overflow unpacking domain");
        }
        let c = msg[off];
        off += 1;
        match c & 0xc0 {
            0x00 => {
                if c == 0x00 {
                    break;
                }
                let label_len = c as usize;
                if off + label_len > msg.len() {
                    return Err("overflow unpacking label");
                }
                total_len += label_len + 1;
                if total_len > 255 {
                    return Err("domain name exceeded 255 bytes");
                }
                off += label_len;
            }
            0xc0 => {
                if off >= msg.len() {
                    return Err("overflow unpacking pointer");
                }
                let c1 = msg[off];
                off += 1;
                if ptr_count == 0 {
                    off1 = off;
                }
                ptr_count += 1;
                if ptr_count > 10 {
                    return Err("too many compression pointers");
                }
                off = (((c ^ 0xc0) as usize) << 8) | (c1 as usize);
            }
            _ => return Err("bad rdata label type"),
        }
    }
    if ptr_count == 0 {
        Ok(off)
    } else {
        Ok(off1)
    }
}

fn unpack_rr(msg: &[u8], off: usize) -> Result<usize, &'static str> {
    let off = unpack_domain_name(msg, off)?;
    if off == msg.len() {
        // miekg/dns allows header-only empty trailing in rare cases? No, RR needs 10 bytes header
        return Err("truncated rr header");
    }
    if off + 10 > msg.len() {
        return Err("truncated rr header");
    }
    let rdlength = u16::from_be_bytes([msg[off + 8], msg[off + 9]]) as usize;
    if off + 10 + rdlength > msg.len() {
        return Err("overflow unpacking rr rdata");
    }
    Ok(off + 10 + rdlength)
}

pub enum DnsResult {
    Ok,
    NeedMoreData,
    Invalid,
    Err(&'static str),
}

pub fn sniff_dns_packet(packet: &[u8]) -> DnsResult {
    if packet.len() < DNS_HEADER_SIZE {
        return DnsResult::Invalid;
    }
    if !verify_dns_query_header(packet) {
        return DnsResult::Invalid;
    }
    let mut offset = DNS_HEADER_SIZE;
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    for _ in 0..qdcount {
        match unpack_domain_name(packet, offset) {
            Ok(next) => offset = next,
            Err(e) => return DnsResult::Err(e),
        }
        if offset + 4 > packet.len() {
            return DnsResult::Invalid;
        }
        offset += 4;
    }
    let arcount = u16::from_be_bytes([packet[10], packet[11]]) as usize;
    for _ in 0..arcount {
        match unpack_rr(packet, offset) {
            Ok(next) => offset = next,
            Err(e) => return DnsResult::Err(e),
        }
    }
    if offset != packet.len() {
        return DnsResult::Invalid;
    }
    DnsResult::Ok
}

pub fn sniff_dns_stream(data: &[u8]) -> DnsResult {
    if data.len() < 2 {
        return DnsResult::NeedMoreData;
    }
    let length = u16::from_be_bytes([data[0], data[1]]) as usize;
    if length < DNS_HEADER_SIZE {
        return DnsResult::Invalid;
    }
    let body = &data[2..];
    if body.len() < length {
        if !verify_dns_query_header(body) {
            return DnsResult::Invalid;
        }
        return DnsResult::NeedMoreData;
    }
    sniff_dns_packet(&body[..length])
}
