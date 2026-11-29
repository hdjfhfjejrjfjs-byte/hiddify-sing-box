use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

pub const USER_AGENTS: &[&str] = &[
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 14; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Mobile Safari/537.36",
];

pub const ACCEPTS: &[&str] = &[
    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
    "application/json, text/plain, */*",
    "application/octet-stream",
    "*/*",
];

pub const ACCEPT_LANGUAGES: &[&str] = &[
    "en-US,en;q=0.9",
    "en-GB,en;q=0.9",
    "zh-CN,zh;q=0.9,en-US;q=0.8,en;q=0.7",
    "ja-JP,ja;q=0.9,en-US;q=0.8,en;q=0.7",
    "de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7",
];

pub const ACCEPT_ENCODINGS: &[&str] = &[
    "gzip, deflate, br",
    "gzip, deflate",
    "br, gzip, deflate",
];

pub const PATHS: &[&str] = &[
    "/api/v1/upload",
    "/data/sync",
    "/uploads/raw",
    "/api/report",
    "/feed/update",
    "/v2/events",
    "/v1/telemetry",
    "/session",
    "/stream",
    "/ws",
];

pub const CONTENT_TYPES: &[&str] = &[
    "application/octet-stream",
    "application/x-protobuf",
    "application/json",
];

const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn b64_encode_std(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_STD[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64_STD[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_STD[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_STD[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn b64_encode_raw_url(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_URL[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64_URL[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_URL[((n >> 6) & 0x3f) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(B64_URL[(n & 0x3f) as usize] as char);
        }
    }
    out
}

fn b64_url_val(b: u8) -> Option<u32> {
    match b {
        b'A'..=b'Z' => Some((b - b'A') as u32),
        b'a'..=b'z' => Some((b - b'a' + 26) as u32),
        b'0'..=b'9' => Some((b - b'0' + 52) as u32),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

fn b64_decode_raw_url(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    let mut i = 0;
    while i + 4 <= bytes.len() {
        let a = b64_url_val(bytes[i])?;
        let b = b64_url_val(bytes[i + 1])?;
        let c = b64_url_val(bytes[i + 2])?;
        let d = b64_url_val(bytes[i + 3])?;
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
        out.push((n & 0xff) as u8);
        i += 4;
    }
    let rem = bytes.len() - i;
    if rem == 2 {
        let a = b64_url_val(bytes[i])?;
        let b = b64_url_val(bytes[i + 1])?;
        if (b & 0x0f) != 0 {
            return None;
        }
        out.push(((a << 2) | (b >> 4)) as u8);
    } else if rem == 3 {
        let a = b64_url_val(bytes[i])?;
        let b = b64_url_val(bytes[i + 1])?;
        let c = b64_url_val(bytes[i + 2])?;
        if (c & 0x03) != 0 {
            return None;
        }
        let n = (a << 12) | (b << 6) | c;
        out.push(((n >> 10) & 0xff) as u8);
        out.push(((n >> 2) & 0xff) as u8);
    }
    Some(out)
}

// --- PathRoot ---

pub fn normalize_path_root(root: &str) -> String {
    let root = root.trim().trim_matches('/');
    if root.is_empty() {
        return String::new();
    }
    if !root
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
    {
        return String::new();
    }
    format!("/{}", root)
}

pub fn join_path_root(root: &str, path: &str) -> String {
    let root = normalize_path_root(root);
    if root.is_empty() {
        return path.to_string();
    }
    if path.is_empty() {
        return root;
    }
    if path.starts_with('/') {
        format!("{}{}", root, path)
    } else {
        format!("{}/{}", root, path)
    }
}

pub fn strip_path_root(root: &str, full_path: &str) -> Option<String> {
    let root = normalize_path_root(root);
    if root.is_empty() {
        return Some(full_path.to_string());
    }
    let prefix = format!("{}/", root);
    if !full_path.starts_with(&prefix) {
        return None;
    }
    Some(full_path[root.len()..].to_string())
}

// --- Tunnel Auth ---

pub fn derive_tunnel_auth_key(key: &str) -> Option<[u8; 32]> {
    let key = key.trim();
    if key.is_empty() {
        return None;
    }
    let mut h = Sha256::new();
    h.update(b"sudoku-httpmask-auth-v1:");
    h.update(key.as_bytes());
    let digest = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Some(out)
}

pub fn tunnel_auth_sign(
    auth_key: &[u8; 32],
    mode: &str,
    method: &str,
    path: &str,
    ts: i64,
) -> [u8; 16] {
    let m_trim = method.trim();
    let method_norm = if m_trim.is_empty() {
        "GET".to_string()
    } else {
        m_trim.to_ascii_uppercase()
    };
    let path_norm = path.trim();

    let mut mac = HmacSha256::new_from_slice(auth_key).expect("32-byte key valid for HMAC");
    mac.update(mode.as_bytes());
    mac.update(&[0]);
    mac.update(method_norm.as_bytes());
    mac.update(&[0]);
    mac.update(path_norm.as_bytes());
    mac.update(&[0]);
    mac.update(&(ts as u64).to_be_bytes());
    let full = mac.finalize().into_bytes();
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

pub fn tunnel_auth_token(
    auth_key: &[u8; 32],
    mode: &str,
    method: &str,
    path: &str,
    now_unix: i64,
) -> String {
    let sig = tunnel_auth_sign(auth_key, mode, method, path, now_unix);
    let mut buf = [0u8; 24];
    buf[..8].copy_from_slice(&(now_unix as u64).to_be_bytes());
    buf[8..].copy_from_slice(&sig);
    b64_encode_raw_url(&buf)
}

pub fn tunnel_auth_verify(
    auth_key: &[u8; 32],
    skew_sec: i64,
    val: &str,
    mode: &str,
    method: &str,
    path: &str,
    now_unix: i64,
) -> bool {
    let mut val = val.trim();
    if val.is_empty() {
        return false;
    }
    const BEARER: &str = "Bearer ";
    if val.len() > BEARER.len() && val[..BEARER.len()].eq_ignore_ascii_case(BEARER) {
        val = val[BEARER.len()..].trim();
    }
    if val.is_empty() {
        return false;
    }
    let raw = match b64_decode_raw_url(val) {
        Some(r) if r.len() == 24 => r,
        _ => return false,
    };
    let ts = u64::from_be_bytes(raw[..8].try_into().unwrap()) as i64;
    let delta = (now_unix as i128 - ts as i128).abs();
    if delta > (skew_sec as i128) {
        return false;
    }
    let want = tunnel_auth_sign(auth_key, mode, method, path, ts);
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= raw[8 + i] ^ want[i];
    }
    diff == 0
}

// --- Masker ---

pub fn looks_like_http_request_start(peek4: &[u8]) -> bool {
    peek4.len() >= 4
        && matches!(
            &peek4[..4],
            b"GET " | b"POST" | b"HEAD" | b"PUT " | b"OPTI" | b"PATC" | b"DELE"
        )
}

pub fn validate_http_request_line(line: &[u8]) -> bool {
    line.starts_with(b"POST ")
        || line.starts_with(b"GET ")
        || line.starts_with(b"HEAD ")
        || line.starts_with(b"PUT ")
        || line.starts_with(b"DELETE ")
        || line.starts_with(b"OPTIONS ")
        || line.starts_with(b"PATCH ")
}

pub fn trim_port_for_host(host: &str) -> &str {
    if host.is_empty() {
        return host;
    }
    if let Some(last_colon) = host.rfind(':') {
        if host.starts_with('[') {
            if let Some(end_bracket) = host.find(']') {
                if end_bracket + 1 == last_colon && end_bracket > 1 {
                    let h = &host[1..end_bracket];
                    if !h.contains('[') && !h.contains(']') {
                        return h;
                    }
                }
            }
        } else {
            let h = &host[..last_colon];
            if !h.is_empty() && !h.contains(':') && !h.contains('[') && !h.contains(']') {
                return h;
            }
        }
    }
    host
}

pub fn build_random_request_header(host: &str, path_root: &str) -> Vec<u8> {
    let mut rand_buf = [0u8; 32];
    let _ = getrandom::getrandom(&mut rand_buf);

    let path = join_path_root(path_root, PATHS[(rand_buf[0] as usize) % PATHS.len()]);
    let ctype = CONTENT_TYPES[(rand_buf[1] as usize) % CONTENT_TYPES.len()];
    let ua = USER_AGENTS[(rand_buf[2] as usize) % USER_AGENTS.len()];
    let accept = ACCEPTS[(rand_buf[3] as usize) % ACCEPTS.len()];
    let lang = ACCEPT_LANGUAGES[(rand_buf[4] as usize) % ACCEPT_LANGUAGES.len()];
    let enc = ACCEPT_ENCODINGS[(rand_buf[5] as usize) % ACCEPT_ENCODINGS.len()];

    let mut buf = Vec::with_capacity(512);
    let append_common = |b: &mut Vec<u8>| {
        b.extend_from_slice(b"Host: ");
        b.extend_from_slice(host.as_bytes());
        b.extend_from_slice(b"\r\nUser-Agent: ");
        b.extend_from_slice(ua.as_bytes());
        b.extend_from_slice(b"\r\nAccept: ");
        b.extend_from_slice(accept.as_bytes());
        b.extend_from_slice(b"\r\nAccept-Language: ");
        b.extend_from_slice(lang.as_bytes());
        b.extend_from_slice(b"\r\nAccept-Encoding: ");
        b.extend_from_slice(enc.as_bytes());
        b.extend_from_slice(b"\r\nConnection: keep-alive\r\n");
        b.extend_from_slice(b"Cache-Control: no-cache\r\nPragma: no-cache\r\n");
    };

    if (rand_buf[6] % 10) < 2 {
        let host_no_port = trim_port_for_host(host);
        let ws_key = b64_encode_std(&rand_buf[16..32]);
        buf.extend_from_slice(b"GET ");
        buf.extend_from_slice(path.as_bytes());
        buf.extend_from_slice(b" HTTP/1.1\r\n");
        append_common(&mut buf);
        buf.extend_from_slice(
            b"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: ",
        );
        buf.extend_from_slice(ws_key.as_bytes());
        buf.extend_from_slice(b"\r\nOrigin: https://");
        buf.extend_from_slice(host_no_port.as_bytes());
        buf.extend_from_slice(b"\r\n\r\n");
    } else {
        const MIN_CL: u64 = 4 * 1024;
        const MAX_CL: u64 = 10 * 1024 * 1024;
        let rnd_u64 = u64::from_le_bytes(rand_buf[8..16].try_into().unwrap());
        let content_len = MIN_CL + (rnd_u64 % (MAX_CL - MIN_CL + 1));

        buf.extend_from_slice(b"POST ");
        buf.extend_from_slice(path.as_bytes());
        buf.extend_from_slice(b" HTTP/1.1\r\n");
        append_common(&mut buf);
        buf.extend_from_slice(b"Content-Type: ");
        buf.extend_from_slice(ctype.as_bytes());
        buf.extend_from_slice(b"\r\nContent-Length: ");
        buf.extend_from_slice(content_len.to_string().as_bytes());
        if (rand_buf[7] & 1) == 0 {
            buf.extend_from_slice(b"\r\nX-Requested-With: XMLHttpRequest");
        }
        if (rand_buf[7] % 3) == 0 {
            buf.extend_from_slice(b"\r\nReferer: https://");
            buf.extend_from_slice(trim_port_for_host(host).as_bytes());
            buf.extend_from_slice(b"/");
        }
        buf.extend_from_slice(b"\r\n\r\n");
    }
    buf
}
