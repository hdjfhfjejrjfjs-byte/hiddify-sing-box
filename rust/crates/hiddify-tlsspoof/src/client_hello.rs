/// RFC 8446 / RFC 5246 TLS ClientHello record encoder using classical groups only.
pub fn encode_client_hello(server_name: &str) -> Result<Vec<u8>, String> {
    if server_name.is_empty() {
        return Err("empty sni".to_string());
    }
    let sni_bytes = server_name.as_bytes();
    if sni_bytes.len() > u16::MAX as usize - 5 {
        return Err("sni too long".to_string());
    }

    let mut random_buf = [0u8; 96];
    getrandom::getrandom(&mut random_buf).map_err(|e| format!("rng error: {e}"))?;
    let client_random = &random_buf[0..32];
    let session_id = &random_buf[32..64];
    let mut x25519_pub = [0u8; 32];
    x25519_pub.copy_from_slice(&random_buf[64..96]);
    x25519_pub[31] &= 0x7f;

    let cipher_suites: &[u16] = &[
        0x1301, 0x1302, 0x1303, // TLS 1.3
        0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, // TLS 1.2 ECDHE
    ];

    let mut exts = Vec::with_capacity(160 + sni_bytes.len());

    // server_name (0x0000)
    let sni_list_len = (sni_bytes.len() + 3) as u16;
    let sni_ext_len = sni_list_len + 2;
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&sni_ext_len.to_be_bytes());
    exts.extend_from_slice(&sni_list_len.to_be_bytes());
    exts.push(0x00);
    exts.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    exts.extend_from_slice(sni_bytes);

    // extended_master_secret (0x0017)
    exts.extend_from_slice(&[0x00, 0x17, 0x00, 0x00]);

    // renegotiation_info (0xff01)
    exts.extend_from_slice(&[0xff, 0x01, 0x00, 0x01, 0x00]);

    // supported_groups (0x000a): X25519 (0x001d), P-256 (0x0017), P-384 (0x0018)
    exts.extend_from_slice(&[
        0x00, 0x0a, 0x00, 0x08, 0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18,
    ]);

    // ec_point_formats (0x000b)
    exts.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);

    // status_request (0x0005)
    exts.extend_from_slice(&[0x00, 0x05, 0x00, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00]);

    // application_layer_protocol_negotiation (0x0010): "h2", "http/1.1"
    let alpn_body: &[u8] = &[
        0x00, 0x0c, 0x02, b'h', b'2', 0x08, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1',
    ];
    exts.extend_from_slice(&0x0010u16.to_be_bytes());
    exts.extend_from_slice(&(alpn_body.len() as u16).to_be_bytes());
    exts.extend_from_slice(alpn_body);

    // signature_algorithms (0x000d)
    let sig_algs: &[u16] = &[
        0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
    ];
    let sig_list_len = (sig_algs.len() * 2) as u16;
    exts.extend_from_slice(&0x000du16.to_be_bytes());
    exts.extend_from_slice(&(sig_list_len + 2).to_be_bytes());
    exts.extend_from_slice(&sig_list_len.to_be_bytes());
    for &alg in sig_algs {
        exts.extend_from_slice(&alg.to_be_bytes());
    }

    // supported_versions (0x002b): TLS 1.3, TLS 1.2
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03]);

    // psk_key_exchange_modes (0x002d)
    exts.extend_from_slice(&[0x00, 0x2d, 0x00, 0x02, 0x01, 0x01]);

    // key_share (0x0033): X25519 (32 bytes)
    exts.extend_from_slice(&0x0033u16.to_be_bytes());
    exts.extend_from_slice(&38u16.to_be_bytes());
    exts.extend_from_slice(&36u16.to_be_bytes());
    exts.extend_from_slice(&0x001du16.to_be_bytes());
    exts.extend_from_slice(&32u16.to_be_bytes());
    exts.extend_from_slice(&x25519_pub);

    let mut body = Vec::with_capacity(128 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    body.extend_from_slice(client_random);
    body.push(session_id.len() as u8);
    body.extend_from_slice(session_id);

    let cs_bytes_len = (cipher_suites.len() * 2) as u16;
    body.extend_from_slice(&cs_bytes_len.to_be_bytes());
    for &cs in cipher_suites {
        body.extend_from_slice(&cs.to_be_bytes());
    }
    body.extend_from_slice(&[0x01, 0x00]); // null compression
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let hs_len = body.len();
    let rec_len = hs_len + 4;
    if rec_len > u16::MAX as usize {
        return Err("record too large".to_string());
    }

    let mut record = Vec::with_capacity(5 + rec_len);
    record.extend_from_slice(&[0x16, 0x03, 0x01]);
    record.extend_from_slice(&(rec_len as u16).to_be_bytes());
    record.push(0x01); // client_hello
    record.push(((hs_len >> 16) & 0xff) as u8);
    record.push(((hs_len >> 8) & 0xff) as u8);
    record.push((hs_len & 0xff) as u8);
    record.extend_from_slice(&body);
    Ok(record)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_client_hello_structure_and_randomness() {
        assert!(encode_client_hello("").is_err());
        let a = encode_client_hello("example.com").unwrap();
        let b = encode_client_hello("example.com").unwrap();
        assert_ne!(a, b);
        assert!(a.len() < 1200);
        let rec_len = u16::from_be_bytes([a[3], a[4]]) as usize;
        assert_eq!(rec_len, a.len() - 5);
        let hs_len = ((a[6] as usize) << 16) | ((a[7] as usize) << 8) | (a[8] as usize);
        assert_eq!(hs_len, a.len() - 9);
        assert!(!a.windows(2).any(|w| w == [0x11, 0xec]));
    }
}
