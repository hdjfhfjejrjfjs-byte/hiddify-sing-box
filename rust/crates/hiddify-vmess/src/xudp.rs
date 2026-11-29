pub const STATUS_NEW: u8 = 1;
pub const STATUS_KEEP: u8 = 2;
pub const STATUS_END: u8 = 3;
pub const STATUS_KEEP_ALIVE: u8 = 4;
pub const OPTION_DATA: u8 = 1;
pub const OPTION_ERROR: u8 = 2;
pub const NETWORK_UDP: u8 = 2;

pub const ADDR_IPV4: u8 = 1;
pub const ADDR_FQDN: u8 = 2;
pub const ADDR_IPV6: u8 = 3;

/// Encodes an XUDP outbound frame header (frame len + 5B header + VMess addr + payload len).
pub fn encode_xudp_header(
    is_new: bool,
    addr_type: u8,
    addr_bytes: &[u8],
    port: u16,
    data_len: u16,
) -> Result<Vec<u8>, &'static str> {
    let addr_wire_len = match addr_type {
        ADDR_IPV4 => {
            if addr_bytes.len() != 4 {
                return Err("invalid ipv4 length");
            }
            2 + 1 + 4
        }
        ADDR_IPV6 => {
            if addr_bytes.len() != 16 {
                return Err("invalid ipv6 length");
            }
            2 + 1 + 16
        }
        ADDR_FQDN => {
            if addr_bytes.len() > 255 {
                return Err("fqdn too long");
            }
            2 + 1 + 1 + addr_bytes.len()
        }
        _ => return Err("unknown address type"),
    };
    let frame_len = (5 + addr_wire_len) as u16;
    let mut out = Vec::with_capacity(2 + 5 + addr_wire_len + 2);
    out.extend_from_slice(&frame_len.to_be_bytes());
    out.push(0);
    out.push(0);
    out.push(if is_new { STATUS_NEW } else { STATUS_KEEP });
    out.push(OPTION_DATA);
    out.push(NETWORK_UDP);
    out.extend_from_slice(&port.to_be_bytes());
    out.push(addr_type);
    if addr_type == ADDR_FQDN {
        out.push(addr_bytes.len() as u8);
    }
    out.extend_from_slice(addr_bytes);
    out.extend_from_slice(&data_len.to_be_bytes());
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XudpParsedAddr {
    pub addr_type: u8,
    pub addr_bytes: Vec<u8>,
    pub port: u16,
    pub payload_len: u16,
}

/// Parses the remainder of a `StatusKeep` frame when `frame_len != 4`:
/// `buf` is the `frame_len - 2` bytes following the initial 6-byte prefix:
/// `[network(1B), port(2B BE), addr_type(1B), addr..., payload_len(2B BE)]`.
pub fn parse_xudp_keep_tail(buf: &[u8]) -> Result<XudpParsedAddr, &'static str> {
    if buf.len() < 1 + 2 + 1 + 2 {
        return Err("short xudp keep frame");
    }
    let mut off = 1; // skip network byte
    let port = u16::from_be_bytes([buf[off], buf[off + 1]]);
    off += 2;
    let addr_type = buf[off];
    off += 1;
    let addr_bytes = match addr_type {
        ADDR_IPV4 => {
            if off + 4 > buf.len() {
                return Err("short ipv4 address");
            }
            let v = buf[off..off + 4].to_vec();
            off += 4;
            v
        }
        ADDR_IPV6 => {
            if off + 16 > buf.len() {
                return Err("short ipv6 address");
            }
            let v = buf[off..off + 16].to_vec();
            off += 16;
            v
        }
        ADDR_FQDN => {
            if off >= buf.len() {
                return Err("short fqdn length");
            }
            let flen = buf[off] as usize;
            off += 1;
            if off + flen > buf.len() {
                return Err("short fqdn bytes");
            }
            let v = buf[off..off + flen].to_vec();
            off += flen;
            v
        }
        _ => return Err("unknown address type"),
    };
    if off + 2 > buf.len() {
        return Err("missing xudp payload length");
    }
    let payload_len = u16::from_be_bytes([buf[off], buf[off + 1]]);
    Ok(XudpParsedAddr {
        addr_type,
        addr_bytes,
        port,
        payload_len,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xudp_header_roundtrip() {
        let hdr = encode_xudp_header(false, ADDR_FQDN, b"example.com", 443, 512).unwrap();
        let frame_len = u16::from_be_bytes([hdr[0], hdr[1]]) as usize;
        assert_eq!(frame_len, hdr.len() - 4);
        let parsed = parse_xudp_keep_tail(&hdr[6..]).unwrap();
        assert_eq!(parsed.addr_type, ADDR_FQDN);
        assert_eq!(parsed.addr_bytes, b"example.com");
        assert_eq!(parsed.port, 443);
        assert_eq!(parsed.payload_len, 512);
    }
}
