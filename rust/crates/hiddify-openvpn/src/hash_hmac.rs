use hmac::{Hmac, Mac};
use md5::Md5;
use sha2::{Sha224, Sha256, Sha384, Sha512};

/// Pure-Rust FIPS 180-4 SHA-1 (no extra crate dependency).
pub fn sha1_digest(chunks: &[&[u8]]) -> [u8; 20] {
    let mut h0: u32 = 0x67452301;
    let mut h1: u32 = 0xEFCDAB89;
    let mut h2: u32 = 0x98BADCFE;
    let mut h3: u32 = 0x10325476;
    let mut h4: u32 = 0xC3D2E1F0;

    let total_len: u64 = chunks.iter().map(|c| c.len() as u64).sum();
    let mut buf = [0u8; 64];
    let mut buf_len = 0usize;

    let process_block = |block: &[u8; 64],
                         h0: &mut u32,
                         h1: &mut u32,
                         h2: &mut u32,
                         h3: &mut u32,
                         h4: &mut u32| {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (*h0, *h1, *h2, *h3, *h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        *h0 = h0.wrapping_add(a);
        *h1 = h1.wrapping_add(b);
        *h2 = h2.wrapping_add(c);
        *h3 = h3.wrapping_add(d);
        *h4 = h4.wrapping_add(e);
    };

    for &chunk in chunks {
        let mut off = 0;
        while off < chunk.len() {
            let take = (64 - buf_len).min(chunk.len() - off);
            buf[buf_len..buf_len + take].copy_from_slice(&chunk[off..off + take]);
            buf_len += take;
            off += take;
            if buf_len == 64 {
                process_block(&buf, &mut h0, &mut h1, &mut h2, &mut h3, &mut h4);
                buf_len = 0;
            }
        }
    }

    // Padding
    buf[buf_len] = 0x80;
    buf_len += 1;
    if buf_len > 56 {
        for b in &mut buf[buf_len..64] {
            *b = 0;
        }
        process_block(&buf, &mut h0, &mut h1, &mut h2, &mut h3, &mut h4);
        buf_len = 0;
    }
    for b in &mut buf[buf_len..56] {
        *b = 0;
    }
    buf[56..64].copy_from_slice(&(total_len * 8).to_be_bytes());
    process_block(&buf, &mut h0, &mut h1, &mut h2, &mut h3, &mut h4);

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

pub fn hmac_sha1(key: &[u8], chunks: &[&[u8]]) -> [u8; 20] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let h = sha1_digest(&[key]);
        k_block[..20].copy_from_slice(&h);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner_chunks = Vec::with_capacity(chunks.len() + 1);
    inner_chunks.push(&ipad[..]);
    inner_chunks.extend_from_slice(chunks);
    let inner = sha1_digest(&inner_chunks);
    sha1_digest(&[&opad[..], &inner[..]])
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum HmacAlg {
    None = 0,
    Md5 = 1,
    Sha1 = 2,
    Sha224 = 3,
    Sha256 = 4,
    Sha384 = 5,
    Sha512 = 6,
}

impl HmacAlg {
    pub fn from_name(name: &str) -> Result<Self, String> {
        match name {
            "" | "SHA1" => Ok(Self::Sha1),
            "MD5" => Ok(Self::Md5),
            "SHA224" => Ok(Self::Sha224),
            "SHA256" => Ok(Self::Sha256),
            "SHA384" => Ok(Self::Sha384),
            "SHA512" => Ok(Self::Sha512),
            "NONE" => Ok(Self::None),
            _ => Err("unsupported static key auth".to_string()),
        }
    }

    pub fn digest_size(self) -> usize {
        match self {
            Self::None => 0,
            Self::Md5 => 16,
            Self::Sha1 => 20,
            Self::Sha224 => 28,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    pub fn compute(self, key: &[u8], chunks: &[&[u8]]) -> Vec<u8> {
        match self {
            Self::None => Vec::new(),
            Self::Md5 => {
                let mut m = <Hmac<Md5> as Mac>::new_from_slice(key).expect("hmac md5");
                for c in chunks {
                    m.update(c);
                }
                m.finalize().into_bytes().to_vec()
            }
            Self::Sha1 => hmac_sha1(key, chunks).to_vec(),
            Self::Sha224 => {
                let mut m = <Hmac<Sha224> as Mac>::new_from_slice(key).expect("hmac sha224");
                for c in chunks {
                    m.update(c);
                }
                m.finalize().into_bytes().to_vec()
            }
            Self::Sha256 => {
                let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac sha256");
                for c in chunks {
                    m.update(c);
                }
                m.finalize().into_bytes().to_vec()
            }
            Self::Sha384 => {
                let mut m = <Hmac<Sha384> as Mac>::new_from_slice(key).expect("hmac sha384");
                for c in chunks {
                    m.update(c);
                }
                m.finalize().into_bytes().to_vec()
            }
            Self::Sha512 => {
                let mut m = <Hmac<Sha512> as Mac>::new_from_slice(key).expect("hmac sha512");
                for c in chunks {
                    m.update(c);
                }
                m.finalize().into_bytes().to_vec()
            }
        }
    }
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_rfc3174_vectors() {
        assert_eq!(
            sha1_digest(&[b"abc"]),
            [
                0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e, 0x25, 0x71, 0x78,
                0x50, 0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d
            ]
        );
        // RFC 2202 HMAC-SHA1 test case 1
        assert_eq!(
            hmac_sha1(&[0x0b; 20], &[b"Hi There"]),
            [
                0xb6, 0x17, 0x31, 0x86, 0x55, 0x05, 0x72, 0x64, 0xe2, 0x8b, 0xc0, 0xb6, 0xfb,
                0x37, 0x8c, 0x8e, 0xf1, 0x46, 0xbe, 0x00
            ]
        );
    }
}
