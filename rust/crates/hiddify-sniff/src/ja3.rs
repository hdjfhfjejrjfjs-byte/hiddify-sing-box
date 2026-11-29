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

impl Ja3ClientHello {
    /// Exact port of `ClientHello.marshalJA3()` in `common/ja3/parser.go`.
    pub fn marshal_ja3(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            6 * (1 + self.cipher_suites.len() + self.extensions.len() + self.elliptic_curves.len())
                + 4 * self.elliptic_curve_pf.len(),
        );
        out.extend_from_slice(self.version.to_string().as_bytes());
        out.push(b',');

        if !self.cipher_suites.is_empty() {
            for &val in &self.cipher_suites {
                if (val & GREASE_BITMASK) != 0x0A0A {
                    continue;
                }
                out.extend_from_slice(val.to_string().as_bytes());
                out.push(b'-');
            }
            let last = out.len() - 1;
            out[last] = b',';
        } else {
            out.push(b',');
        }

        if !self.extensions.is_empty() {
            for &val in &self.extensions {
                if (val & GREASE_BITMASK) != 0x0A0A {
                    continue;
                }
                out.extend_from_slice(val.to_string().as_bytes());
                out.push(b'-');
            }
            let last = out.len() - 1;
            out[last] = b',';
        } else {
            out.push(b',');
        }

        if !self.elliptic_curves.is_empty() {
            for &val in &self.elliptic_curves {
                if (val & GREASE_BITMASK) != 0x0A0A {
                    continue;
                }
                out.extend_from_slice(val.to_string().as_bytes());
                out.push(b'-');
            }
            let last = out.len() - 1;
            out[last] = b',';
        } else {
            out.push(b',');
        }

        if !self.elliptic_curve_pf.is_empty() {
            for &val in &self.elliptic_curve_pf {
                out.extend_from_slice(val.to_string().as_bytes());
                out.push(b'-');
            }
            out.pop();
        }
        out
    }
}

/// Pure-Rust RFC 1321 MD5 digest returning 32-char lowercase hex.
pub fn md5_hex(data: &[u8]) -> String {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
    ];

    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for (i, word) in m.iter_mut().enumerate() {
            let off = i * 4;
            *word = u32::from_le_bytes([chunk[off], chunk[off + 1], chunk[off + 2], chunk[off + 3]]);
        }
        let mut a = a0;
        let mut b = b0;
        let mut c = c0;
        let mut d = d0;
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = temp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut digest = [0u8; 16];
    digest[0..4].copy_from_slice(&a0.to_le_bytes());
    digest[4..8].copy_from_slice(&b0.to_le_bytes());
    digest[8..12].copy_from_slice(&c0.to_le_bytes());
    digest[12..16].copy_from_slice(&d0.to_le_bytes());
    hex::encode(digest)
}
