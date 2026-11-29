pub mod dns;
pub mod ja3;
pub mod quic;
pub mod simple_obfs;

use dns::{sniff_dns_packet, sniff_dns_stream, DnsResult};
pub use quic::sniff_quic;

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SniffStatus {
    Ok = 0,
    NeedMoreData = 1,
    Invalid = 2,
    OtherError = -1,
}

#[derive(Debug, Clone)]
pub struct SniffOutcome {
    pub status: SniffStatus,
    pub protocol: String,
    pub domain: String,
    pub client: String,
    pub context: Vec<u8>,
    pub error: String,
}

impl SniffOutcome {
    pub fn ok(protocol: &str, domain: String, client: String) -> Self {
        Self {
            status: SniffStatus::Ok,
            protocol: protocol.to_string(),
            domain,
            client,
            context: Vec::new(),
            error: String::new(),
        }
    }

    pub fn need_more() -> Self {
        Self {
            status: SniffStatus::NeedMoreData,
            protocol: String::new(),
            domain: String::new(),
            client: String::new(),
            context: Vec::new(),
            error: "need more data".to_string(),
        }
    }

    pub fn invalid() -> Self {
        Self {
            status: SniffStatus::Invalid,
            protocol: String::new(),
            domain: String::new(),
            client: String::new(),
            context: Vec::new(),
            error: "invalid argument".to_string(),
        }
    }

    pub fn err(msg: impl Into<String>) -> Self {
        Self {
            status: SniffStatus::OtherError,
            protocol: String::new(),
            domain: String::new(),
            client: String::new(),
            context: Vec::new(),
            error: msg.into(),
        }
    }
}

pub fn sniff_tls(mut data: &[u8]) -> SniffOutcome {
    if data.is_empty() {
        return SniffOutcome::need_more();
    }
    if data[0] != 0x16 {
        return SniffOutcome::err("tls: first record does not look like a TLS handshake");
    }
    let mut hs_buf: Vec<u8> = Vec::new();
    loop {
        if hs_buf.len() >= 4 {
            let hs_len =
                ((hs_buf[1] as usize) << 16) | ((hs_buf[2] as usize) << 8) | (hs_buf[3] as usize);
            if hs_buf[0] != 0x01 {
                return SniffOutcome::err("tls: unexpected handshake type");
            }
            if hs_buf.len() >= 4 + hs_len {
                return parse_tls_client_hello_body(&hs_buf[4..4 + hs_len]);
            }
        }
        if data.is_empty() {
            return SniffOutcome::need_more();
        }
        if data[0] != 0x16 {
            return SniffOutcome::err("tls: unexpected non-handshake record");
        }
        if data.len() < 3 {
            return SniffOutcome::need_more();
        }
        let ver = u16::from_be_bytes([data[1], data[2]]);
        if ver < 0x0300 || ver > 0x0304 {
            return SniffOutcome::err("tls: unsupported record version");
        }
        if data.len() < 5 {
            return SniffOutcome::need_more();
        }
        let rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
        if rec_len == 0 || rec_len > 16384 {
            return SniffOutcome::err("tls: record overflow");
        }
        if data.len() < 5 + rec_len {
            if !hs_buf.is_empty() || (data.len() > 5 && data[5] != 0x01) {
                if hs_buf.is_empty() && data[5] != 0x01 {
                    return SniffOutcome::err("tls: unexpected handshake type");
                }
            }
            return SniffOutcome::need_more();
        }
        hs_buf.extend_from_slice(&data[5..5 + rec_len]);
        data = &data[5 + rec_len..];
    }
}

fn parse_tls_client_hello_body(body: &[u8]) -> SniffOutcome {
    if body.len() < 2 + 32 + 1 {
        return SniffOutcome::err("tls: truncated client hello");
    }
    let client_ver = u16::from_be_bytes([body[0], body[1]]);
    if client_ver < 0x0300 || client_ver > 0x0304 {
        return SniffOutcome::err("tls: unsupported client version");
    }
    let sid_len = body[34] as usize;
    if sid_len > 32 || body.len() < 35 + sid_len + 2 {
        return SniffOutcome::err("tls: invalid session id");
    }
    let mut pos = 35 + sid_len;
    let cs_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if cs_len < 2 || cs_len % 2 != 0 || pos + cs_len + 1 > body.len() {
        return SniffOutcome::err("tls: invalid cipher suites");
    }
    pos += cs_len;
    let comp_len = body[pos] as usize;
    pos += 1;
    if comp_len == 0 || pos + comp_len > body.len() {
        return SniffOutcome::err("tls: invalid compression methods");
    }
    pos += comp_len;
    if pos == body.len() {
        return SniffOutcome::ok("tls", String::new(), String::new());
    }
    if pos + 2 > body.len() {
        return SniffOutcome::err("tls: truncated extensions length");
    }
    let ext_total = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if pos + ext_total != body.len() {
        return SniffOutcome::err("tls: extensions length mismatch");
    }
    let mut sni = String::new();
    while pos < body.len() {
        if pos + 4 > body.len() {
            return SniffOutcome::err("tls: truncated extension header");
        }
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > body.len() {
            return SniffOutcome::err("tls: truncated extension body");
        }
        let ext_data = &body[pos..pos + ext_len];
        pos += ext_len;
        if ext_type == 0x0000 {
            if ext_data.len() < 2 {
                return SniffOutcome::err("tls: invalid server_name extension");
            }
            let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
            if 2 + list_len != ext_data.len() {
                return SniffOutcome::err("tls: server_name list length mismatch");
            }
            let mut lpos = 2usize;
            while lpos < ext_data.len() {
                if lpos + 3 > ext_data.len() {
                    return SniffOutcome::err("tls: truncated server_name entry");
                }
                let name_type = ext_data[lpos];
                let name_len = u16::from_be_bytes([ext_data[lpos + 1], ext_data[lpos + 2]]) as usize;
                lpos += 3;
                if lpos + name_len > ext_data.len() {
                    return SniffOutcome::err("tls: server_name overflow");
                }
                if name_type == 0 {
                    if !sni.is_empty() {
                        return SniffOutcome::err("tls: duplicate host_name in SNI");
                    }
                    let raw = &ext_data[lpos..lpos + name_len];
                    let Ok(s) = std::str::from_utf8(raw) else {
                        return SniffOutcome::err("tls: invalid utf8 in SNI");
                    };
                    if s.ends_with('.') {
                        return SniffOutcome::err("tls: SNI ends with dot");
                    }
                    sni = s.to_lowercase();
                }
                lpos += name_len;
            }
        }
    }
    SniffOutcome::ok("tls", sni, String::new())
}

fn is_http_token_byte(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_'
            | b'`' | b'|' | b'~' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z'
    )
}

pub fn sniff_http(data: &[u8]) -> SniffOutcome {
    if data.is_empty() {
        return SniffOutcome::need_more();
    }
    let Some(first_nl) = data.iter().position(|&b| b == b'\n') else {
        let space_pos = data.iter().position(|&b| b == b' ');
        let method_part = match space_pos {
            Some(idx) => &data[..idx],
            None => data.strip_suffix(b"\r").unwrap_or(data),
        };
        if method_part.is_empty() && space_pos.is_some() {
            return SniffOutcome::err("malformed HTTP method");
        }
        if !method_part.iter().all(|&b| is_http_token_byte(b)) {
            return SniffOutcome::err("malformed HTTP method");
        }
        if data.iter().any(|&b| b < 0x20 && b != b'\r' && b != b'\t') {
            return SniffOutcome::err("malformed HTTP request line");
        }
        return SniffOutcome::need_more();
    };

    let req_line_bytes = data[..first_nl]
        .strip_suffix(b"\r")
        .unwrap_or(&data[..first_nl]);
    let Ok(req_line) = std::str::from_utf8(req_line_bytes) else {
        return SniffOutcome::err("malformed HTTP request line");
    };
    let mut parts = req_line.splitn(3, ' ');
    let (Some(method), Some(uri), Some(proto)) = (parts.next(), parts.next(), parts.next()) else {
        return SniffOutcome::err("malformed HTTP request");
    };
    if method.is_empty()
        || !method.bytes().all(is_http_token_byte)
        || uri.is_empty()
        || !is_valid_http_version(proto)
    {
        return SniffOutcome::err("malformed HTTP request");
    }

    let mut pos = first_nl + 1;
    let mut host: Option<String> = None;
    loop {
        if pos >= data.len() {
            return SniffOutcome::need_more();
        }
        let rest = &data[pos..];
        let Some(nl) = rest.iter().position(|&b| b == b'\n') else {
            if rest.iter().any(|&b| b < 0x20 && b != b'\r' && b != b'\t') {
                return SniffOutcome::err("malformed HTTP header");
            }
            return SniffOutcome::need_more();
        };
        let line = rest[..nl].strip_suffix(b"\r").unwrap_or(&rest[..nl]);
        pos += nl + 1;
        if line.is_empty() {
            break;
        }
        if line[0] == b' ' || line[0] == b'\t' {
            continue;
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            return SniffOutcome::err("malformed MIME header line");
        };
        let key = &line[..colon];
        if key.is_empty() || !key.iter().all(|&b| is_http_token_byte(b)) {
            return SniffOutcome::err("malformed MIME header key");
        }
        let val_bytes = &line[colon + 1..];
        if key.eq_ignore_ascii_case(b"host") {
            if let Ok(val) = std::str::from_utf8(val_bytes) {
                host = Some(val.trim().to_string());
            }
        }
    }

    let final_host = host.unwrap_or_else(|| extract_uri_host(uri));
    SniffOutcome::ok("http", final_host, String::new())
}

fn is_valid_http_version(proto: &str) -> bool {
    let Some(ver) = proto.strip_prefix("HTTP/") else {
        return false;
    };
    let Some((maj, min)) = ver.split_once('.') else {
        return false;
    };
    !maj.is_empty()
        && !min.is_empty()
        && maj.bytes().all(|b| b.is_ascii_digit())
        && min.bytes().all(|b| b.is_ascii_digit())
}

fn extract_uri_host(uri: &str) -> String {
    if let Some(rest) = uri
        .strip_prefix("http://")
        .or_else(|| uri.strip_prefix("https://"))
    {
        let authority = rest.split('/').next().unwrap_or("");
        return authority.to_string();
    }
    String::new()
}

pub fn sniff_dns(packet: &[u8]) -> SniffOutcome {
    match sniff_dns_packet(packet) {
        DnsResult::Ok => SniffOutcome::ok("dns", String::new(), String::new()),
        DnsResult::NeedMoreData => SniffOutcome::need_more(),
        DnsResult::Invalid => SniffOutcome::invalid(),
        DnsResult::Err(e) => SniffOutcome::err(e),
    }
}

pub fn sniff_stream_dns(data: &[u8]) -> SniffOutcome {
    match sniff_dns_stream(data) {
        DnsResult::Ok => SniffOutcome::ok("dns", String::new(), String::new()),
        DnsResult::NeedMoreData => SniffOutcome::need_more(),
        DnsResult::Invalid => SniffOutcome::invalid(),
        DnsResult::Err(e) => SniffOutcome::err(e),
    }
}

pub fn sniff_dtls(packet: &[u8]) -> SniffOutcome {
    if packet.len() < 13 {
        return SniffOutcome::invalid();
    }
    if !matches!(packet[0], 20 | 21 | 22 | 23 | 25) {
        return SniffOutcome::invalid();
    }
    if packet[1] != 0xfe || (packet[2] != 0xff && packet[2] != 0xfd) {
        return SniffOutcome::invalid();
    }
    SniffOutcome::ok("dtls", String::new(), String::new())
}

pub fn sniff_ssh(data: &[u8]) -> SniffOutcome {
    const PREFIX: &[u8] = b"SSH-2.0-";
    let check_len = data.len().min(PREFIX.len());
    if &data[..check_len] != &PREFIX[..check_len] {
        return SniffOutcome::invalid();
    }
    if data.len() < PREFIX.len() {
        return SniffOutcome::need_more();
    }
    let Some(nl) = data.iter().position(|&b| b == b'\n') else {
        return SniffOutcome::err("EOF");
    };
    let line = data[..nl].strip_suffix(b"\r").unwrap_or(&data[..nl]);
    if line.len() < PREFIX.len() {
        return SniffOutcome::invalid();
    }
    let client = String::from_utf8_lossy(&line[PREFIX.len()..]).into_owned();
    SniffOutcome::ok("ssh", String::new(), client)
}

pub fn sniff_rdp(data: &[u8]) -> SniffOutcome {
    if data.is_empty() {
        return SniffOutcome::need_more();
    }
    if data[0] != 0x03 {
        return SniffOutcome::invalid();
    }
    if data.len() < 2 {
        return SniffOutcome::need_more();
    }
    if data[1] != 0x00 {
        return SniffOutcome::invalid();
    }
    if data.len() < 4 {
        return SniffOutcome::need_more();
    }
    if u16::from_be_bytes([data[2], data[3]]) != 19 {
        return SniffOutcome::invalid();
    }
    if data.len() < 5 {
        return SniffOutcome::need_more();
    }
    if data[4] != 14 {
        return SniffOutcome::invalid();
    }
    if data.len() < 6 {
        return SniffOutcome::need_more();
    }
    if data[5] != 0xE0 {
        return SniffOutcome::invalid();
    }
    if data.len() < 11 {
        return SniffOutcome::need_more();
    }
    if data.len() < 12 {
        return SniffOutcome::need_more();
    }
    if data[11] != 0x01 {
        return SniffOutcome::invalid();
    }
    if data.len() < 13 {
        return SniffOutcome::need_more();
    }
    if data.len() < 14 {
        return SniffOutcome::need_more();
    }
    if data[13] != 8 {
        return SniffOutcome::invalid();
    }
    SniffOutcome::ok("rdp", String::new(), String::new())
}

pub fn sniff_stun(packet: &[u8]) -> SniffOutcome {
    if packet.len() < 20 {
        return SniffOutcome::invalid();
    }
    if u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]) != 0x2112_A442 {
        return SniffOutcome::invalid();
    }
    let msg_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if packet.len() < 20 + msg_len {
        return SniffOutcome::invalid();
    }
    SniffOutcome::ok("stun", String::new(), String::new())
}

pub fn sniff_ntp(packet: &[u8]) -> SniffOutcome {
    if packet.len() < 48 {
        return SniffOutcome::invalid();
    }
    let first = packet[0];
    let li = (first >> 6) & 0x03;
    let vn = (first >> 3) & 0x07;
    let mode = first & 0x07;
    if li > 3 || (vn != 3 && vn != 4) || mode != 3 {
        return SniffOutcome::invalid();
    }
    let root_delay = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
    let root_disp = u32::from_be_bytes([packet[8], packet[9], packet[10], packet[11]]);
    if (root_delay as f64) / 65536.0 > 16.0 || (root_disp as f64) / 65536.0 > 16.0 {
        return SniffOutcome::invalid();
    }
    SniffOutcome::ok("ntp", String::new(), String::new())
}

pub fn sniff_bittorrent(data: &[u8]) -> SniffOutcome {
    if data.is_empty() {
        return SniffOutcome::need_more();
    }
    if data[0] != 19 {
        return SniffOutcome::invalid();
    }
    const HEADER: &[u8] = b"BitTorrent protocol";
    let rest = &data[1..];
    let n = rest.len().min(HEADER.len());
    if &rest[..n] != &HEADER[..n] {
        return SniffOutcome::invalid();
    }
    if n < HEADER.len() {
        return SniffOutcome::need_more();
    }
    SniffOutcome::ok("bittorrent", String::new(), String::new())
}

pub fn sniff_utp(packet: &[u8]) -> SniffOutcome {
    if packet.len() < 20 {
        return SniffOutcome::invalid();
    }
    let version = packet[0] & 0x0f;
    let ty = packet[0] >> 4;
    if version != 1 || ty > 4 {
        return SniffOutcome::invalid();
    }
    let mut extension = packet[1];
    let mut pos = 20usize;
    while extension != 0 {
        if pos >= packet.len() {
            return SniffOutcome::err("EOF");
        }
        extension = packet[pos];
        pos += 1;
        if extension > 0x04 {
            return SniffOutcome::invalid();
        }
        if pos >= packet.len() {
            return SniffOutcome::err("EOF");
        }
        let len = packet[pos] as usize;
        pos += 1;
        if pos + len > packet.len() {
            // Note: bytes.Reader.Seek(len, SeekCurrent) in Go allows seeking past end without error!
            //Wait: let's check Go's bytes.Reader.Seek!
            // bytes.Reader.Seek sets r.i = abs regardless of len(r.s) and ONLY fails if abs < 0!
            // Next loop iteration if extension != 0 will fail on binary.Read(EOF), whereas if extension == 0 the loop exits!
            pos = pos.saturating_add(len);
        } else {
            pos += len;
        }
    }
    SniffOutcome::ok("bittorrent", String::new(), String::new())
}

pub fn sniff_udp_tracker(packet: &[u8]) -> SniffOutcome {
    if packet.len() < 16 {
        return SniffOutcome::invalid();
    }
    if u64::from_be_bytes(packet[0..8].try_into().unwrap()) != 0x0000_0417_2710_1980 {
        return SniffOutcome::invalid();
    }
    if u32::from_be_bytes(packet[8..12].try_into().unwrap()) != 0 {
        return SniffOutcome::invalid();
    }
    SniffOutcome::ok("bittorrent", String::new(), String::new())
}
