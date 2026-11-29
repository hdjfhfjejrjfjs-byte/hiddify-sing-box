pub const RECORD_LAYER_HEADER_LEN: usize = 5;
const HANDSHAKE_HEADER_LEN: usize = 6;
const RANDOM_DATA_LEN: usize = 32;
const SESSION_ID_HEADER_LEN: usize = 1;
const CIPHER_SUITE_HEADER_LEN: usize = 2;
const COMPRESS_METHOD_HEADER_LEN: usize = 1;
const EXTENSIONS_HEADER_LEN: usize = 2;
const EXTENSION_HEADER_LEN: usize = 4;
const SNI_EXTENSION_HEADER_LEN: usize = 5;
const CONTENT_TYPE_HANDSHAKE: u8 = 22;
const HANDSHAKE_TYPE_CLIENT_HELLO: u8 = 1;
const SNI_EXTENSION_TYPE: u16 = 0;
const SNI_NAME_DNS_HOSTNAME_TYPE: u8 = 0;
const TLS_VERSION_BITMASK: u16 = 0xFFFC;
const TLS_13: u16 = 0x0304;
pub const MAX_TLS_TRICKS_PADDING: i32 = 16000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsServerNameSpan {
    pub index: usize,
    pub length: usize,
    pub server_name: Vec<u8>,
    pub extensions_list_length_index: usize,
}

pub fn index_tls_server_name(payload: &[u8]) -> Option<TlsServerNameSpan> {
    if payload.len() < RECORD_LAYER_HEADER_LEN || payload[0] != CONTENT_TYPE_HANDSHAKE {
        return None;
    }
    let segment_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    if payload.len() < RECORD_LAYER_HEADER_LEN + segment_len {
        return None;
    }
    let mut sni = index_from_handshake(&payload[RECORD_LAYER_HEADER_LEN..])?;
    sni.index += RECORD_LAYER_HEADER_LEN;
    sni.extensions_list_length_index += RECORD_LAYER_HEADER_LEN;
    Some(sni)
}

fn index_from_handshake(handshake: &[u8]) -> Option<TlsServerNameSpan> {
    if handshake.len() < HANDSHAKE_HEADER_LEN + RANDOM_DATA_LEN + SESSION_ID_HEADER_LEN {
        return None;
    }
    if handshake[0] != HANDSHAKE_TYPE_CLIENT_HELLO {
        return None;
    }
    let handshake_len = ((handshake[1] as usize) << 16)
        | ((handshake[2] as usize) << 8)
        | (handshake[3] as usize);
    if handshake[4..].len() != handshake_len {
        return None;
    }
    let tls_version = u16::from_be_bytes([handshake[4], handshake[5]]);
    if (tls_version & TLS_VERSION_BITMASK) != 0x0300 && tls_version != TLS_13 {
        return None;
    }
    let session_id_len = handshake[38] as usize;
    let mut current_index =
        HANDSHAKE_HEADER_LEN + RANDOM_DATA_LEN + SESSION_ID_HEADER_LEN + session_id_len;
    if handshake.len() < current_index {
        return None;
    }
    let cipher_suites = &handshake[current_index..];
    if cipher_suites.len() < CIPHER_SUITE_HEADER_LEN {
        return None;
    }
    let cs_len = u16::from_be_bytes([cipher_suites[0], cipher_suites[1]]) as usize;
    if cipher_suites.len() < CIPHER_SUITE_HEADER_LEN + cs_len + COMPRESS_METHOD_HEADER_LEN {
        return None;
    }
    let compress_method_len = cipher_suites[CIPHER_SUITE_HEADER_LEN + cs_len] as usize;
    current_index +=
        CIPHER_SUITE_HEADER_LEN + cs_len + COMPRESS_METHOD_HEADER_LEN + compress_method_len;
    if handshake.len() < current_index {
        return None;
    }
    let mut sni = index_from_extensions(&handshake[current_index..])?;
    sni.index += current_index;
    sni.extensions_list_length_index = current_index;
    Some(sni)
}

fn index_from_extensions(mut exs: &[u8]) -> Option<TlsServerNameSpan> {
    if exs.len() < EXTENSIONS_HEADER_LEN {
        return None;
    }
    let exs_len = u16::from_be_bytes([exs[0], exs[1]]) as usize;
    exs = &exs[EXTENSIONS_HEADER_LEN..];
    if exs.len() < exs_len {
        return None;
    }
    let mut current_index = EXTENSIONS_HEADER_LEN;
    while !exs.is_empty() {
        if exs.len() < EXTENSION_HEADER_LEN {
            return None;
        }
        let ex_type = u16::from_be_bytes([exs[0], exs[1]]);
        let ex_len = u16::from_be_bytes([exs[2], exs[3]]) as usize;
        if exs.len() < EXTENSION_HEADER_LEN + ex_len {
            return None;
        }
        let sex = &exs[EXTENSION_HEADER_LEN..EXTENSION_HEADER_LEN + ex_len];
        if ex_type == SNI_EXTENSION_TYPE {
            if sex.len() < SNI_EXTENSION_HEADER_LEN {
                return None;
            }
            if sex[2] != SNI_NAME_DNS_HOSTNAME_TYPE {
                return None;
            }
            let sni_len = u16::from_be_bytes([sex[3], sex[4]]) as usize;
            let name_slice = &sex[SNI_EXTENSION_HEADER_LEN..];
            return Some(TlsServerNameSpan {
                index: current_index + EXTENSION_HEADER_LEN + SNI_EXTENSION_HEADER_LEN,
                length: sni_len,
                server_name: name_slice.to_vec(),
                extensions_list_length_index: 0,
            });
        }
        exs = &exs[4 + ex_len..];
        current_index += 4 + ex_len;
    }
    None
}

// --- TLS Tricks ---

pub fn parse_tls_tricks_range(value: &str) -> Result<(i32, i32), String> {
    let (from_s, to_s) = match value.split_once('-') {
        Some((a, b)) => (a, b),
        None => (value, value),
    };
    let mut from: i32 = from_s
        .trim()
        .parse::<i32>()
        .map_err(|e| format!("strconv.Atoi: parsing {:?}: {}", from_s.trim(), e))?;
    let mut to: i32 = to_s
        .trim()
        .parse::<i32>()
        .map_err(|e| format!("strconv.Atoi: parsing {:?}: {}", to_s.trim(), e))?;
    if from > to {
        std::mem::swap(&mut from, &mut to);
    }
    if from < 1 || to > MAX_TLS_TRICKS_PADDING {
        return Err(format!(
            "out of range [1, {}]: {}",
            MAX_TLS_TRICKS_PADDING, value
        ));
    }
    Ok((from, to))
}

pub fn randomize_sni_case(name: &str) -> String {
    let chars: Vec<char> = name.chars().collect();
    if chars.is_empty() {
        return String::new();
    }
    let byte_len = chars.len().div_ceil(8);
    let mut rand_bytes = vec![0u8; byte_len];
    let _ = getrandom::getrandom(&mut rand_bytes);

    let mut out = String::with_capacity(name.len());
    for (i, c) in chars.into_iter().enumerate() {
        let bit = (rand_bytes[i / 8] >> (i % 8)) & 1;
        if bit == 0 {
            for uc in c.to_uppercase() {
                out.push(uc);
            }
        } else {
            for lc in c.to_lowercase() {
                out.push(lc);
            }
        }
    }
    out
}

pub fn random_padding_len(min_len: i32, max_len: i32) -> i32 {
    if max_len <= min_len {
        return min_len;
    }
    let span = (max_len - min_len + 1) as u32;
    let zone = u32::MAX - (u32::MAX % span);
    loop {
        let mut buf = [0u8; 4];
        if getrandom::getrandom(&mut buf).is_err() {
            return min_len;
        }
        let v = u32::from_le_bytes(buf);
        if v < zone {
            return min_len + ((v % span) as i32);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tls_tricks_range_and_case() {
        assert_eq!(parse_tls_tricks_range("100-200").unwrap(), (100, 200));
        assert_eq!(parse_tls_tricks_range("300-100").unwrap(), (100, 300));
        assert_eq!(parse_tls_tricks_range("500").unwrap(), (500, 500));
        assert!(parse_tls_tricks_range("0-100").is_err());
        assert!(parse_tls_tricks_range("100-16001").is_err());

        let orig = "a-long-server-name.example.com";
        let mixed = randomize_sni_case(orig);
        assert!(mixed.eq_ignore_ascii_case(orig));

        let pad = random_padding_len(100, 120);
        assert!((100..=120).contains(&pad));
    }
}
