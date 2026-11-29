use std::net::Ipv6Addr;

pub const TLS_HELLO_FIXED_LEN: usize = 133;
pub const TLS_HELLO_TAIL_LEN: usize = 66;
const TLS_CIPHER_SUITES_SIZE: u16 = 0x0038;

fn rand_bytes(dst: &mut [u8]) {
    let _ = getrandom::getrandom(dst);
}

fn base64_url_encode_16(input: &[u8; 16]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = Vec::with_capacity(24);
    let mut i = 0usize;
    while i + 3 <= 16 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(TABLE[((n >> 18) & 0x3f) as usize]);
        out.push(TABLE[((n >> 12) & 0x3f) as usize]);
        out.push(TABLE[((n >> 6) & 0x3f) as usize]);
        out.push(TABLE[(n & 0x3f) as usize]);
        i += 3;
    }
    // 16 % 3 == 1 remaining byte (`input[15]`)
    let n = (input[15] as u32) << 16;
    out.push(TABLE[((n >> 18) & 0x3f) as usize]);
    out.push(TABLE[((n >> 12) & 0x3f) as usize]);
    out.push(b'=');
    out.push(b'=');
    String::from_utf8(out).unwrap()
}

// --- Simple-Obfs TLS Framing ---

pub fn make_tls_client_hello(data: &[u8], server: &str, now_unix: u32) -> Vec<u8> {
    let mut random = [0u8; 28];
    let mut session_id = [0u8; 32];
    rand_bytes(&mut random);
    rand_bytes(&mut session_id);

    let s_bytes = server.as_bytes();
    let total_rec_len = (212 + data.len() + s_bytes.len()) as u16;
    let hs_len = (208 + data.len() + s_bytes.len()) as u16;
    let ext_len = (79 + data.len() + s_bytes.len()) as u16;

    let mut buf = Vec::with_capacity(5 + 212 + data.len() + s_bytes.len());
    // Record header: Handshake (22), TLS 1.0 (0x0301), length
    buf.push(22);
    buf.extend_from_slice(&[0x03, 0x01]);
    buf.extend_from_slice(&total_rec_len.to_be_bytes());

    // ClientHello: type=1, u24 len, TLS 1.2 (0x0303)
    buf.push(1);
    buf.push(0);
    buf.extend_from_slice(&hs_len.to_be_bytes());
    buf.extend_from_slice(&[0x03, 0x03]);

    // Timestamp + 28B random + 32B session ID
    buf.extend_from_slice(&now_unix.to_be_bytes());
    buf.extend_from_slice(&random);
    buf.push(32);
    buf.extend_from_slice(&session_id);

    // Cipher suites (0x0038)
    buf.extend_from_slice(&[0x00, 0x38]);
    buf.extend_from_slice(&[
        0xc0, 0x2c, 0xc0, 0x30, 0x00, 0x9f, 0xcc, 0xa9, 0xcc, 0xa8, 0xcc, 0xaa, 0xc0, 0x2b, 0xc0,
        0x2f, 0x00, 0x9e, 0xc0, 0x24, 0xc0, 0x28, 0x00, 0x6b, 0xc0, 0x23, 0xc0, 0x27, 0x00, 0x67,
        0xc0, 0x0a, 0xc0, 0x14, 0x00, 0x39, 0xc0, 0x09, 0xc0, 0x13, 0x00, 0x33, 0x00, 0x9d, 0x00,
        0x9c, 0x00, 0x3d, 0x00, 0x3c, 0x00, 0x35, 0x00, 0x2f, 0x00, 0xff,
    ]);

    // Compression
    buf.extend_from_slice(&[0x01, 0x00]);

    // Extensions length
    buf.extend_from_slice(&ext_len.to_be_bytes());

    // Session ticket (0x0023)
    buf.extend_from_slice(&[0x00, 0x23]);
    buf.extend_from_slice(&(data.len() as u16).to_be_bytes());
    buf.extend_from_slice(data);

    // Server name (0x0000)
    buf.extend_from_slice(&[0x00, 0x00]);
    buf.extend_from_slice(&((s_bytes.len() + 5) as u16).to_be_bytes());
    buf.extend_from_slice(&((s_bytes.len() + 3) as u16).to_be_bytes());
    buf.push(0);
    buf.extend_from_slice(&(s_bytes.len() as u16).to_be_bytes());
    buf.extend_from_slice(s_bytes);

    // ec_point_formats
    buf.extend_from_slice(&[0x00, 0x0b, 0x00, 0x04, 0x03, 0x01, 0x00, 0x02]);
    // supported_groups
    buf.extend_from_slice(&[
        0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x19, 0x00, 0x18,
    ]);
    // signature_algorithms
    buf.extend_from_slice(&[
        0x00, 0x0d, 0x00, 0x20, 0x00, 0x1e, 0x06, 0x01, 0x06, 0x02, 0x06, 0x03, 0x05, 0x01, 0x05,
        0x02, 0x05, 0x03, 0x04, 0x01, 0x04, 0x02, 0x04, 0x03, 0x03, 0x01, 0x03, 0x02, 0x03, 0x03,
        0x02, 0x01, 0x02, 0x02, 0x02, 0x03,
    ]);
    // encrypt_then_mac + extended_master_secret
    buf.extend_from_slice(&[0x00, 0x16, 0x00, 0x00]);
    buf.extend_from_slice(&[0x00, 0x17, 0x00, 0x00]);
    buf
}

pub fn make_tls_server_hello(data: &[u8], now_unix: u32) -> Vec<u8> {
    let mut rand_b = [0u8; 28];
    let mut session_id = [0u8; 32];
    rand_bytes(&mut rand_b);
    rand_bytes(&mut session_id);

    let mut buf = Vec::with_capacity(107 + data.len());
    // ServerHello record (96 bytes)
    buf.push(0x16);
    buf.extend_from_slice(&0x0301u16.to_be_bytes());
    buf.extend_from_slice(&91u16.to_be_bytes());
    buf.extend_from_slice(&[2, 0, 0, 87, 0x03, 0x03]);
    buf.extend_from_slice(&now_unix.to_be_bytes());
    buf.extend_from_slice(&rand_b);
    buf.push(32);
    buf.extend_from_slice(&session_id);
    buf.extend_from_slice(&[0xcc, 0xa8]);
    buf.push(0);
    buf.extend_from_slice(&[0x00, 0x00]);
    buf.extend_from_slice(&[0xff, 0x01, 0x00, 0x01, 0x00]);
    buf.extend_from_slice(&[0x00, 0x17, 0x00, 0x00]);
    buf.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);

    // ChangeCipherSpec (6 bytes)
    buf.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);

    // Finished carrying first payload (5 + data.len())
    buf.extend_from_slice(&[0x16, 0x03, 0x03]);
    buf.extend_from_slice(&(data.len() as u16).to_be_bytes());
    buf.extend_from_slice(data);
    buf
}

pub fn make_tls_app_data(data: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(5 + data.len());
    buf.extend_from_slice(&[0x17, 0x03, 0x03]);
    buf.extend_from_slice(&(data.len() as u16).to_be_bytes());
    buf.extend_from_slice(data);
    buf
}

pub fn parse_tls_obfs_client_hello(hello: &[u8]) -> Option<(Vec<u8>, String)> {
    if hello.len() < TLS_HELLO_FIXED_LEN + 4 + 9 + TLS_HELLO_TAIL_LEN {
        return None;
    }
    let hs_len = ((hello[1] as usize) << 16) | ((hello[2] as usize) << 8) | (hello[3] as usize);
    if hello[0] != 0x01 || hs_len != hello.len() - 4 {
        return None;
    }
    if hello[4] != 0x03 || hello[5] != 0x03 || hello[38] != 32 {
        return None;
    }
    if u16::from_be_bytes([hello[71], hello[72]]) != TLS_CIPHER_SUITES_SIZE
        || hello[129] != 0x01
        || hello[130] != 0x00
    {
        return None;
    }
    if (u16::from_be_bytes([hello[131], hello[132]]) as usize) != hello.len() - TLS_HELLO_FIXED_LEN
    {
        return None;
    }
    let extensions = &hello[TLS_HELLO_FIXED_LEN..];
    if u16::from_be_bytes([extensions[0], extensions[1]]) != 0x0023 {
        return None;
    }
    let ticket_len = u16::from_be_bytes([extensions[2], extensions[3]]) as usize;
    if ticket_len == 0 || 4 + ticket_len + 9 > extensions.len() {
        return None;
    }
    let payload = extensions[4..4 + ticket_len].to_vec();
    let sni = &extensions[4 + ticket_len..];
    let name_len = u16::from_be_bytes([sni[7], sni[8]]) as usize;
    if u16::from_be_bytes([sni[0], sni[1]]) != 0x0000
        || (u16::from_be_bytes([sni[2], sni[3]]) as usize) != name_len + 5
        || (u16::from_be_bytes([sni[4], sni[5]]) as usize) != name_len + 3
        || sni[6] != 0
        || sni.len() != 9 + name_len + TLS_HELLO_TAIL_LEN
    {
        return None;
    }
    let server_name = String::from_utf8_lossy(&sni[9..9 + name_len]).into_owned();
    Some((payload, server_name))
}

// --- Simple-Obfs HTTP Framing & Host Matching ---

pub fn http_obfs_url_host(host: &str) -> String {
    let (ip_part, zone_opt) = match host.split_once('%') {
        Some((a, z)) => (a, Some(z)),
        None => (host, None),
    };
    if let Ok(v6) = ip_part.parse::<Ipv6Addr>() {
        return match zone_opt {
            Some(z) if !z.is_empty() => format!("[{}%25{}]", v6, z),
            _ => format!("[{}]", v6),
        };
    }
    host.to_string()
}

fn is_valid_url_host(url_host: &str) -> bool {
    if url_host.is_empty() {
        return true;
    }
    if url_host.bytes().any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'/' | b'?' | b'#' | b'\\')) {
        return false;
    }
    if let Some(rest) = url_host.strip_prefix('[') {
        let Some((inside, after)) = rest.split_once(']') else {
            return false;
        };
        if inside.is_empty() {
            return false;
        }
        if !after.is_empty() {
            let Some(port) = after.strip_prefix(':') else {
                return false;
            };
            if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
        }
    }
    true
}

fn join_host_port(host: &str, port: &str) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

pub fn make_http_obfs_request(host: &str, port: &str, body: &[u8]) -> Result<Vec<u8>, String> {
    let url_host = http_obfs_url_host(host);
    if !is_valid_url_host(&url_host) {
        return Err(format!("invalid URL host: {host:?}"));
    }
    let req_host = if port == "80" {
        url_host.clone()
    } else {
        let trimmed = url_host.trim_matches(|c| c == '[' || c == ']');
        join_host_port(trimmed, port)
    };
    let mut rnd = [0u8; 18];
    rand_bytes(&mut rnd);
    let mut ws_raw = [0u8; 16];
    ws_raw.copy_from_slice(&rnd[..16]);
    let ws_key = base64_url_encode_16(&ws_raw);
    let ua_minor = rnd[16] % 54;
    let ua_patch = rnd[17] % 2;

    let hdr = format!(
        "GET / HTTP/1.1\r\nHost: {}\r\nUser-Agent: curl/7.{}.{}\r\nContent-Length: {}\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nUpgrade: websocket\r\n\r\n",
        req_host,
        ua_minor,
        ua_patch,
        body.len(),
        ws_key
    );
    let mut out = Vec::with_capacity(hdr.len() + body.len());
    out.extend_from_slice(hdr.as_bytes());
    out.extend_from_slice(body);
    Ok(out)
}

pub fn make_http_obfs_response(http_date_gmt: &str) -> Vec<u8> {
    let mut rnd = [0u8; 18];
    rand_bytes(&mut rnd);
    let mut ws_raw = [0u8; 16];
    ws_raw.copy_from_slice(&rnd[..16]);
    let ws_accept = base64_url_encode_16(&ws_raw);
    let v1 = rnd[16] % 11;
    let v2 = rnd[17] % 12;
    format!(
        "HTTP/1.1 101 Switching Protocols\r\nServer: nginx/1.{v1}.{v2}\r\nDate: {http_date_gmt}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {ws_accept}\r\n\r\n"
    )
    .into_bytes()
}

fn split_host_port_loose(h: &str) -> &str {
    if let Some(rest) = h.strip_prefix('[') {
        if let Some((inside, after)) = rest.split_once(']') {
            if after.starts_with(':') {
                return inside;
            }
        }
    } else if let Some((before, after)) = h.rsplit_once(':') {
        if !before.contains(':') && !after.is_empty() {
            return before;
        }
    }
    h
}

pub fn host_allowed(host: &str, allowed_hosts: &[String]) -> bool {
    if allowed_hosts.is_empty() {
        return true;
    }
    let clean = split_host_port_loose(host).trim_matches(|c| c == '[' || c == ']');
    allowed_hosts
        .iter()
        .any(|a| a.trim().eq_ignore_ascii_case(clean))
}

pub fn validate_http_obfs_request(raw_hdr_block: &[u8], allowed_hosts: &[String]) -> Option<usize> {
    let text = std::str::from_utf8(raw_hdr_block).ok()?;
    let mut lines = text.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?;
    let _uri = parts.next()?;
    let proto = parts.next()?;
    if method != "GET" || !proto.starts_with("HTTP/1.") || parts.next().is_some() {
        return None;
    }

    let mut host = "";
    let mut has_upgrade_ws = false;
    let mut has_conn_upgrade = false;
    let mut content_len = 0usize;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (k, v) = line.split_once(':')?;
        let k = k.trim();
        let v = v.trim();
        if k.eq_ignore_ascii_case("Host") {
            host = v;
        } else if k.eq_ignore_ascii_case("Upgrade") {
            if v.eq_ignore_ascii_case("websocket") {
                has_upgrade_ws = true;
            }
        } else if k.eq_ignore_ascii_case("Connection") {
            if v.to_ascii_lowercase().contains("upgrade") {
                has_conn_upgrade = true;
            }
        } else if k.eq_ignore_ascii_case("Content-Length") {
            content_len = v.parse::<usize>().ok()?;
        }
    }

    if !has_upgrade_ws || !has_conn_upgrade {
        return None;
    }
    if !host_allowed(host, allowed_hosts) {
        return None;
    }
    Some(content_len)
}
