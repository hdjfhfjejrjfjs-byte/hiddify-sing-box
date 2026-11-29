/// Exact port of common/ja3/parser.go ClientHello segment parser.

pub const GREASE_BITMASK: u16 = 0x0F0F;
const TLS_VERSION_BITMASK: u16 = 0xFFFC;
const TLS_13: u16 = 0x0304;

#[derive(Debug, Default, Clone)]
pub struct Ja3ClientHello {
    pub version: u16,
    pub cipher_suites: Vec<u16>,
    pub extensions: Vec<u16>,
    pub elliptic_curves: Vec<u16>,
    pub elliptic_curve_pf: Vec<u8>,
    pub versions: Vec<u16>,
    pub signature_algorithms: Vec<u16>,
    pub server_name: String,
}

pub fn parse_ja3_segment(segment: &[u8]) -> Result<Ja3ClientHello, String> {
    if segment.len() < 5 {
        return Err("length check 1 failed".to_string());
    }
    if segment[0] != 22 {
        return Err("content type not matching".to_string());
    }
    let rec_ver = u16::from_be_bytes([segment[1], segment[2]]);
    if (rec_ver & TLS_VERSION_BITMASK) != 0x0300 && rec_ver != TLS_13 {
        return Err("version check 1 failed".to_string());
    }
    let seg_len = u16::from_be_bytes([segment[3], segment[4]]) as usize;
    if segment[5..].len() < seg_len {
        return Err("length check 2 failed".to_string());
    }
    let hs = &segment[5..5 + seg_len];
    parse_handshake(hs)
}

fn parse_handshake(hs: &[u8]) -> Result<Ja3ClientHello, String> {
    if hs.len() < 6 + 32 + 1 {
        return Err("length check 3 failed".to_string());
    }
    if hs[0] != 1 {
        return Err("handshake type not matching".to_string());
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    if hs[4..].len() != hs_len {
        return Err("length check 4 failed".to_string());
    }
    let tls_ver = u16::from_be_bytes([hs[4], hs[5]]);
    if (tls_ver & TLS_VERSION_BITMASK) != 0x0300 && tls_ver != TLS_13 {
        return Err("version check 2 failed".to_string());
    }
    let sid_len = hs[38] as usize;
    if hs.len() < 39 + sid_len {
        return Err("length check 5 failed".to_string());
    }
    let cs = &hs[39 + sid_len..];
    if cs.len() < 2 {
        return Err("length check 6 failed".to_string());
    }
    let cs_len = u16::from_be_bytes([cs[0], cs[1]]) as usize;
    if cs.len() < 2 + cs_len + 1 {
        return Err("length check 7 failed".to_string());
    }
    let num_ciphers = cs_len / 2;
    let mut cipher_suites = Vec::with_capacity(num_ciphers);
    for i in 0..num_ciphers {
        cipher_suites.push(u16::from_be_bytes([cs[2 + i * 2], cs[3 + i * 2]]));
    }
    let comp_len = cs[2 + cs_len] as usize;
    if cs.len() < 2 + cs_len + 1 + comp_len {
        return Err("length check 8 failed".to_string());
    }
    let exs = &cs[2 + cs_len + 1 + comp_len..];
    let mut out = Ja3ClientHello {
        version: tls_ver,
        cipher_suites,
        ..Default::default()
    };
    parse_extensions(&mut out, exs)?;
    Ok(out)
}

fn parse_extensions(out: &mut Ja3ClientHello, mut exs: &[u8]) -> Result<(), String> {
    if exs.is_empty() {
        return Ok(());
    }
    if exs.len() < 2 {
        return Err("length check 9 failed".to_string());
    }
    let exs_len = u16::from_be_bytes([exs[0], exs[1]]) as usize;
    exs = &exs[2..];
    if exs.len() < exs_len {
        return Err("length check 10 failed".to_string());
    }
    let mut sni: &[u8] = &[];
    while !exs.is_empty() {
        if exs.len() < 4 {
            return Err("length check 11 failed".to_string());
        }
        let ex_type = u16::from_be_bytes([exs[0], exs[1]]);
        let ex_len = u16::from_be_bytes([exs[2], exs[3]]) as usize;
        out.extensions.push(ex_type);
        if exs.len() < 4 + ex_len {
            return Err("length check 12 failed".to_string());
        }
        let sex = &exs[4..4 + ex_len];
        match ex_type {
            0 => {
                if sex.len() < 5 {
                    return Err("length check 13 failed".to_string());
                }
                let sni_type = sex[2];
                let sni_len = u16::from_be_bytes([sex[3], sex[4]]) as usize;
                let name = &sex[5..];
                if name.len() != sni_len {
                    return Err("length check 14 failed".to_string());
                }
                if sni_type == 0 {
                    sni = name;
                } else {
                    return Err("SNI type not supported".to_string());
                }
            }
            10 => {
                if sex.len() < 2 {
                    return Err("length check 15 failed".to_string());
                }
                let ecs_len = u16::from_be_bytes([sex[0], sex[1]]) as usize;
                let rest = &sex[2..];
                if rest.len() != ecs_len {
                    return Err("length check 16 failed".to_string());
                }
                out.elliptic_curves = (0..ecs_len / 2)
                    .map(|i| u16::from_be_bytes([rest[i * 2], rest[i * 2 + 1]]))
                    .collect();
            }
            11 => {
                if sex.is_empty() {
                    return Err("length check 17 failed".to_string());
                }
                let pf_len = sex[0] as usize;
                let rest = &sex[1..];
                if rest.len() != pf_len {
                    return Err("length check 18 failed".to_string());
                }
                out.elliptic_curve_pf = rest.to_vec();
            }
            43 => {
                if sex.is_empty() {
                    return Err("length check 19 failed".to_string());
                }
                let vlen = sex[0] as usize;
                let rest = &sex[1..];
                if rest.len() < vlen {
                    return Err("length check 21 failed".to_string());
                }
                out.versions = (0..vlen / 2)
                    .map(|i| u16::from_be_bytes([rest[i * 2], rest[i * 2 + 1]]))
                    .collect();
            }
            13 => {
                if sex.len() < 2 {
                    return Err("length check 20 failed".to_string());
                }
                let slen = u16::from_be_bytes([sex[0], sex[1]]) as usize;
                let rest = &sex[2..];
                if rest.len() < slen {
                    return Err("length check 22 failed".to_string());
                }
                out.signature_algorithms = (0..slen / 2)
                    .map(|i| u16::from_be_bytes([rest[i * 2], rest[i * 2 + 1]]))
                    .collect();
            }
            _ => {}
        }
        exs = &exs[4 + ex_len..];
    }
    out.server_name = String::from_utf8_lossy(sni).into_owned();
    Ok(())
}
