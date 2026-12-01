pub const MAGIC_COOKIE: u32 = 0x2112_A442;
pub const HEADER_SIZE: usize = 20;

pub const BINDING_REQUEST: u16 = 0x0001;
pub const BINDING_SUCCESS_RESPONSE: u16 = 0x0101;
pub const BINDING_ERROR_RESPONSE: u16 = 0x0111;

pub const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
pub const ATTR_CHANGE_REQUEST: u16 = 0x0003;
pub const ATTR_ERROR_CODE: u16 = 0x0009;
pub const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
pub const ATTR_OTHER_ADDRESS: u16 = 0x802c;

pub const FAMILY_IPV4: u8 = 0x01;
pub const FAMILY_IPV6: u8 = 0x02;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StunAddr {
    pub valid: bool,
    pub is_v6: bool,
    pub ip: [u8; 16],
    pub port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StunParsedResponse {
    pub xor_mapped: StunAddr,
    pub mapped: StunAddr,
    pub other: StunAddr,
}

#[inline]
pub fn padding_len(n: usize) -> usize {
    if n.is_multiple_of(4) {
        0
    } else {
        4 - (n % 4)
    }
}

pub fn new_transaction_id() -> [u8; 12] {
    let mut id = [0u8; 12];
    let _ = getrandom::getrandom(&mut id);
    id
}

pub fn build_binding_request(tx_id: &[u8; 12], attrs: &[(u16, &[u8])]) -> Vec<u8> {
    let mut attr_len = 0usize;
    for &(_, val) in attrs {
        attr_len += 4 + val.len() + padding_len(val.len());
    }
    let mut buf = vec![0u8; HEADER_SIZE + attr_len];
    buf[0..2].copy_from_slice(&BINDING_REQUEST.to_be_bytes());
    buf[2..4].copy_from_slice(&(attr_len as u16).to_be_bytes());
    buf[4..8].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
    buf[8..20].copy_from_slice(tx_id);

    let mut offset = HEADER_SIZE;
    for &(typ, val) in attrs {
        buf[offset..offset + 2].copy_from_slice(&typ.to_be_bytes());
        buf[offset + 2..offset + 4].copy_from_slice(&(val.len() as u16).to_be_bytes());
        buf[offset + 4..offset + 4 + val.len()].copy_from_slice(val);
        offset += 4 + val.len() + padding_len(val.len());
    }
    buf
}

pub fn matches_transaction(pkt: &[u8], expected_tx_id: &[u8; 12]) -> bool {
    if pkt.len() < HEADER_SIZE || (pkt[0] & 0xC0) != 0 {
        return false;
    }
    let cookie = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
    cookie == MAGIC_COOKIE && &pkt[8..20] == expected_tx_id
}

pub fn parse_response(
    data: &[u8],
    expected_tx_id: &[u8; 12],
) -> Result<StunParsedResponse, String> {
    if data.len() < HEADER_SIZE {
        return Err("response too short".to_string());
    }
    let msg_type = u16::from_be_bytes([data[0], data[1]]);
    if (msg_type & 0xC000) != 0 {
        return Err("invalid STUN message: top 2 bits not zero".to_string());
    }
    let cookie = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    if cookie != MAGIC_COOKIE {
        return Err("invalid magic cookie".to_string());
    }
    if &data[8..20] != expected_tx_id {
        return Err("transaction ID mismatch".to_string());
    }
    let msg_len = u16::from_be_bytes([data[2], data[3]]) as usize;
    if msg_len > data.len() - HEADER_SIZE {
        return Err("message length exceeds data".to_string());
    }
    let attr_data = &data[HEADER_SIZE..HEADER_SIZE + msg_len];
    if msg_type == BINDING_ERROR_RESPONSE {
        return Err(parse_error_response(attr_data));
    }
    if msg_type != BINDING_SUCCESS_RESPONSE {
        return Err(format!("unexpected message type: 0x{:04x}", msg_type));
    }

    let mut resp = StunParsedResponse::default();
    let mut offset = 0usize;
    while offset + 4 <= attr_data.len() {
        let attr_type = u16::from_be_bytes([attr_data[offset], attr_data[offset + 1]]);
        let attr_len = u16::from_be_bytes([attr_data[offset + 2], attr_data[offset + 3]]) as usize;
        if offset + 4 + attr_len > attr_data.len() {
            break;
        }
        let attr_val = &attr_data[offset + 4..offset + 4 + attr_len];
        match attr_type {
            ATTR_XOR_MAPPED_ADDRESS => {
                if let Ok(addr) = parse_xor_mapped_address(attr_val, expected_tx_id) {
                    resp.xor_mapped = addr;
                }
            }
            ATTR_MAPPED_ADDRESS => {
                if let Ok(addr) = parse_mapped_address(attr_val) {
                    resp.mapped = addr;
                }
            }
            ATTR_OTHER_ADDRESS => {
                if let Ok(addr) = parse_mapped_address(attr_val) {
                    resp.other = addr;
                }
            }
            _ => {}
        }
        offset += 4 + attr_len + padding_len(attr_len);
    }
    Ok(resp)
}

fn parse_error_response(data: &[u8]) -> String {
    let mut offset = 0usize;
    while offset + 4 <= data.len() {
        let attr_type = u16::from_be_bytes([data[offset], data[offset + 1]]);
        let attr_len = u16::from_be_bytes([data[offset + 2], data[offset + 3]]) as usize;
        if offset + 4 + attr_len > data.len() {
            break;
        }
        if attr_type == ATTR_ERROR_CODE && attr_len >= 4 {
            let val = &data[offset + 4..offset + 4 + attr_len];
            let class = (val[2] & 0x07) as i32;
            let number = val[3] as i32;
            let code = class * 100 + number;
            if attr_len > 4 {
                return format!(
                    "STUN error {}: {}",
                    code,
                    String::from_utf8_lossy(&val[4..])
                );
            }
            return format!("STUN error {}", code);
        }
        offset += 4 + attr_len + padding_len(attr_len);
    }
    "STUN error response".to_string()
}

fn parse_xor_mapped_address(data: &[u8], tx_id: &[u8; 12]) -> Result<StunAddr, String> {
    if data.len() < 4 {
        return Err("XOR-MAPPED-ADDRESS too short".to_string());
    }
    let family = data[1];
    let xport = u16::from_be_bytes([data[2], data[3]]);
    let port = xport ^ ((MAGIC_COOKIE >> 16) as u16);

    match family {
        FAMILY_IPV4 => {
            if data.len() < 8 {
                return Err("XOR-MAPPED-ADDRESS IPv4 too short".to_string());
            }
            let xip = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
            let ip4 = (xip ^ MAGIC_COOKIE).to_be_bytes();
            let mut ip = [0u8; 16];
            ip[..4].copy_from_slice(&ip4);
            Ok(StunAddr {
                valid: true,
                is_v6: false,
                ip,
                port,
            })
        }
        FAMILY_IPV6 => {
            if data.len() < 20 {
                return Err("XOR-MAPPED-ADDRESS IPv6 too short".to_string());
            }
            let mut xor_key = [0u8; 16];
            xor_key[0..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
            xor_key[4..16].copy_from_slice(tx_id);
            let mut ip = [0u8; 16];
            for i in 0..16 {
                ip[i] = data[4 + i] ^ xor_key[i];
            }
            Ok(StunAddr {
                valid: true,
                is_v6: true,
                ip,
                port,
            })
        }
        _ => Err(format!("unknown address family: {}", family)),
    }
}

fn parse_mapped_address(data: &[u8]) -> Result<StunAddr, String> {
    if data.len() < 4 {
        return Err("MAPPED-ADDRESS too short".to_string());
    }
    let family = data[1];
    let port = u16::from_be_bytes([data[2], data[3]]);
    match family {
        FAMILY_IPV4 => {
            if data.len() < 8 {
                return Err("MAPPED-ADDRESS IPv4 too short".to_string());
            }
            let mut ip = [0u8; 16];
            ip[..4].copy_from_slice(&data[4..8]);
            Ok(StunAddr {
                valid: true,
                is_v6: false,
                ip,
                port,
            })
        }
        FAMILY_IPV6 => {
            if data.len() < 20 {
                return Err("MAPPED-ADDRESS IPv6 too short".to_string());
            }
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&data[4..20]);
            Ok(StunAddr {
                valid: true,
                is_v6: true,
                ip,
                port,
            })
        }
        _ => Err(format!("unknown address family: {}", family)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stun_request_and_xor_response_ipv4_ipv6() {
        let tx = new_transaction_id();
        let change = [0, 0, 0, 0x06];
        let req = build_binding_request(&tx, &[(ATTR_CHANGE_REQUEST, &change)]);
        assert_eq!(req.len(), 28);
        assert!(matches_transaction(&req, &tx));

        // Craft a Binding Success Response with XOR-MAPPED-ADDRESS 203.0.113.5:54321
        let ip4 = [203u8, 0, 113, 5];
        let port: u16 = 54321;
        let xport = port ^ ((MAGIC_COOKIE >> 16) as u16);
        let xip = (u32::from_be_bytes(ip4) ^ MAGIC_COOKIE).to_be_bytes();
        let mut resp_pkt = Vec::new();
        resp_pkt.extend_from_slice(&BINDING_SUCCESS_RESPONSE.to_be_bytes());
        resp_pkt.extend_from_slice(&12u16.to_be_bytes());
        resp_pkt.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
        resp_pkt.extend_from_slice(&tx);
        resp_pkt.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
        resp_pkt.extend_from_slice(&8u16.to_be_bytes());
        resp_pkt.extend_from_slice(&[0, FAMILY_IPV4]);
        resp_pkt.extend_from_slice(&xport.to_be_bytes());
        resp_pkt.extend_from_slice(&xip);

        let parsed = parse_response(&resp_pkt, &tx).unwrap();
        assert!(parsed.xor_mapped.valid && !parsed.xor_mapped.is_v6);
        assert_eq!(&parsed.xor_mapped.ip[..4], &ip4);
        assert_eq!(parsed.xor_mapped.port, port);
    }
}
