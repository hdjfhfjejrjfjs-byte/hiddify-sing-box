use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Aes128;
use aes_gcm::aead::AeadInPlace;
use aes_gcm::Aes128Gcm;
use chacha20poly1305::ChaCha20Poly1305;
use getrandom::getrandom;
use md5::{Digest as Md5Digest, Md5};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Shake128, Shake128Reader};

use crate::kdf::{kdf, KDF_SALT_AUTH_ID_ENCRYPTION_KEY, KDF_SALT_AUTH_LEN};

pub const CIPHER_OVERHEAD: usize = 16;
pub const MAX_PADDING_SIZE: u16 = 64;

pub const AEAD_AES_128_GCM: u8 = 0;
pub const AEAD_CHACHA20_POLY1305: u8 = 1;

pub fn vmess_key(user: &[u8; 16]) -> [u8; 16] {
    let mut h = Md5::new();
    Md5Digest::update(&mut h, user);
    Md5Digest::update(&mut h, b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
    h.finalize().into()
}

pub fn vmess_alter_id(user: &[u8; 16]) -> [u8; 16] {
    let mut h = Md5::new();
    Md5Digest::update(&mut h, user);
    Md5Digest::update(&mut h, b"16167dc8-16b6-4e6d-b8bb-65dd68113a81");
    loop {
        let out: [u8; 16] = h.clone().finalize().into();
        if &out != user {
            return out;
        }
        Md5Digest::update(&mut h, b"533eff8a-4113-4b10-b5ce-0f5d76b98cd2");
    }
}

pub fn vmess_auth_id(key: &[u8; 16], unix_ts: i64, rand4: Option<[u8; 4]>) -> [u8; 16] {
    let mut block = [0u8; 16];
    block[0..8].copy_from_slice(&unix_ts.to_be_bytes());
    let r = match rand4 {
        Some(v) => v,
        None => {
            let mut v = [0u8; 4];
            let _ = getrandom(&mut v);
            v
        }
    };
    block[8..12].copy_from_slice(&r);
    let crc = crc32fast::hash(&block[0..12]);
    block[12..16].copy_from_slice(&crc.to_be_bytes());

    let kdf_key = kdf(key, KDF_SALT_AUTH_ID_ENCRYPTION_KEY, &[]);
    let cipher = Aes128::new_from_slice(&kdf_key[..16]).expect("16B aes key");
    let mut aes_block = aes::Block::clone_from_slice(&block);
    cipher.encrypt_block(&mut aes_block);
    aes_block.into()
}

pub fn generate_chacha20_key(b: &[u8]) -> [u8; 32] {
    let mut key = [0u8; 32];
    let first: [u8; 16] = Md5::digest(b).into();
    key[0..16].copy_from_slice(&first);
    let second: [u8; 16] = Md5::digest(&key[0..16]).into();
    key[16..32].copy_from_slice(&second);
    key
}

pub fn fnv1a_32(data: &[u8]) -> u32 {
    let mut h: u32 = 2166136261;
    for &b in data {
        h ^= b as u32;
        h = h.wrapping_mul(16777619);
    }
    h
}

pub struct ShakeMask {
    reader: Shake128Reader,
}

impl ShakeMask {
    pub fn new(nonce: &[u8]) -> Self {
        let mut hasher = Shake128::default();
        hasher.update(nonce);
        Self {
            reader: hasher.finalize_xof(),
        }
    }

    pub fn next_u16(&mut self) -> u16 {
        let mut b = [0u8; 2];
        self.reader.read(&mut b);
        u16::from_be_bytes(b)
    }
}

enum AeadImpl {
    Aes128Gcm(Aes128Gcm),
    ChaCha20Poly1305(ChaCha20Poly1305),
}

pub struct VmessAeadCipher {
    aead: AeadImpl,
    nonce: [u8; 12],
    nonce_count: u16,
}

impl VmessAeadCipher {
    pub fn new(kind: u8, key: &[u8], nonce: &[u8]) -> Result<Self, &'static str> {
        let aead = match kind {
            AEAD_AES_128_GCM => {
                if key.len() < 16 {
                    return Err("invalid aes-128-gcm key length");
                }
                AeadImpl::Aes128Gcm(
                    Aes128Gcm::new_from_slice(&key[..16]).map_err(|_| "invalid aes key")?,
                )
            }
            AEAD_CHACHA20_POLY1305 => {
                let k32 = if key.len() == 32 {
                    let mut out = [0u8; 32];
                    out.copy_from_slice(key);
                    out
                } else {
                    generate_chacha20_key(key)
                };
                AeadImpl::ChaCha20Poly1305(ChaCha20Poly1305::new((&k32).into()))
            }
            _ => return Err("unsupported aead cipher kind"),
        };
        let mut n = [0u8; 12];
        let copy_len = nonce.len().min(12);
        n[..copy_len].copy_from_slice(&nonce[..copy_len]);
        Ok(Self {
            aead,
            nonce: n,
            nonce_count: 0,
        })
    }

    #[inline]
    fn step_nonce(&mut self) -> [u8; 12] {
        self.nonce[0..2].copy_from_slice(&self.nonce_count.to_be_bytes());
        self.nonce_count = self.nonce_count.wrapping_add(1);
        self.nonce
    }

    /// Encrypts `buf[..plain_len]` in place and writes the 16-byte tag into `buf[plain_len..plain_len+16]`.
    pub fn seal_in_place(&mut self, buf: &mut [u8], plain_len: usize) -> Result<usize, &'static str> {
        if buf.len() < plain_len + CIPHER_OVERHEAD {
            return Err("buffer too short for AEAD seal");
        }
        let nonce = self.step_nonce();
        let (pt, rest) = buf.split_at_mut(plain_len);
        let tag = match &self.aead {
            AeadImpl::Aes128Gcm(c) => c
                .encrypt_in_place_detached((&nonce).into(), &[], pt)
                .map_err(|_| "aes-gcm seal failed")?,
            AeadImpl::ChaCha20Poly1305(c) => c
                .encrypt_in_place_detached((&nonce).into(), &[], pt)
                .map_err(|_| "chacha20poly1305 seal failed")?,
        };
        rest[..CIPHER_OVERHEAD].copy_from_slice(&tag);
        Ok(plain_len + CIPHER_OVERHEAD)
    }

    /// Decrypts `buf[..total_len]` in place, verifying the trailing 16-byte tag.
    pub fn open_in_place(&mut self, buf: &mut [u8]) -> Result<usize, &'static str> {
        if buf.len() < CIPHER_OVERHEAD {
            return Err("ciphertext too short");
        }
        let nonce = self.step_nonce();
        let plain_len = buf.len() - CIPHER_OVERHEAD;
        let (ct, tag_slice) = buf.split_at_mut(plain_len);
        let mut tag = [0u8; 16];
        tag.copy_from_slice(tag_slice);
        match &self.aead {
            AeadImpl::Aes128Gcm(c) => c
                .decrypt_in_place_detached((&nonce).into(), &[], ct, (&tag).into())
                .map_err(|_| "cipher: message authentication failed")?,
            AeadImpl::ChaCha20Poly1305(c) => c
                .decrypt_in_place_detached((&nonce).into(), &[], ct, (&tag).into())
                .map_err(|_| "cipher: message authentication failed")?,
        }
        Ok(plain_len)
    }
}

pub struct VmessAeadLengthCodec {
    cipher: VmessAeadCipher,
    global_padding: Option<ShakeMask>,
}

impl VmessAeadLengthCodec {
    pub fn new(
        kind: u8,
        request_key: &[u8],
        request_nonce: &[u8],
        padding_nonce: Option<&[u8]>,
    ) -> Result<Self, &'static str> {
        let derived = kdf(request_key, KDF_SALT_AUTH_LEN, &[]);
        let cipher = VmessAeadCipher::new(kind, &derived[..16], request_nonce)?;
        let global_padding = padding_nonce.map(ShakeMask::new);
        Ok(Self {
            cipher,
            global_padding,
        })
    }

    pub fn encode_length(&mut self, buffer_len: u16, out18: &mut [u8; 18]) -> Result<u16, &'static str> {
        let mut data_len = buffer_len;
        let padding_len = if let Some(gp) = &mut self.global_padding {
            let p = gp.next_u16() % MAX_PADDING_SIZE;
            data_len = data_len.wrapping_add(p);
            p
        } else {
            0
        };
        data_len = data_len.wrapping_sub(CIPHER_OVERHEAD as u16);
        out18[0..2].copy_from_slice(&data_len.to_be_bytes());
        self.cipher.seal_in_place(out18, 2)?;
        Ok(padding_len)
    }

    /// Returns `(data_len, padding_len, raw_length_plus_overhead)`.
    pub fn decode_length(&mut self, in18: &[u8; 18]) -> Result<(i32, usize, u16), &'static str> {
        let mut buf = *in18;
        self.cipher.open_in_place(&mut buf)?;
        let length = u16::from_be_bytes([buf[0], buf[1]]).wrapping_add(CIPHER_OVERHEAD as u16);
        let mut data_len = length as i32;
        let padding_len = if let Some(gp) = &mut self.global_padding {
            let p = (gp.next_u16() % MAX_PADDING_SIZE) as usize;
            data_len -= p as i32;
            p
        } else {
            0
        };
        Ok((data_len, padding_len, length))
    }
}

pub struct VmessStreamLengthCodec {
    use_masking: bool,
    use_padding: bool,
    shake: Option<ShakeMask>,
}

impl VmessStreamLengthCodec {
    pub fn new(use_masking: bool, use_padding: bool, nonce: &[u8]) -> Self {
        let shake = if use_masking || use_padding {
            Some(ShakeMask::new(nonce))
        } else {
            None
        };
        Self {
            use_masking,
            use_padding,
            shake,
        }
    }

    /// Returns `(wire_length, padding_len)`.
    pub fn encode_length(&mut self, buffer_len: u16) -> (u16, u16) {
        let mut data_len = buffer_len;
        let padding_len = if self.use_padding {
            let p = self.shake.as_mut().unwrap().next_u16() % MAX_PADDING_SIZE;
            data_len = data_len.wrapping_add(p);
            p
        } else {
            0
        };
        if self.use_masking {
            let mask = self.shake.as_mut().unwrap().next_u16();
            data_len ^= mask;
        }
        (data_len, padding_len)
    }

    /// Returns `(data_len, padding_len, unmasked_length)`.
    pub fn decode_length(&mut self, mut wire_len: u16) -> (i32, usize, u16) {
        let padding_len = if self.use_padding {
            (self.shake.as_mut().unwrap().next_u16() % MAX_PADDING_SIZE) as usize
        } else {
            0
        };
        if self.use_masking {
            let mask = self.shake.as_mut().unwrap().next_u16();
            wire_len ^= mask;
        }
        let data_len = (wire_len as i32) - (padding_len as i32);
        (data_len, padding_len, wire_len)
    }
}

/// 128-bit AES-CFB stream cipher matching Go `crypto/cipher.NewCFBEncrypter` / `NewCFBDecrypter`.
pub struct VmessAesCfb {
    aes: Aes128,
    next: [u8; 16],
    out: [u8; 16],
    out_used: usize,
    decrypt: bool,
}

impl VmessAesCfb {
    pub fn new(key: &[u8], iv: &[u8], decrypt: bool) -> Result<Self, &'static str> {
        if key.len() != 16 || iv.len() != 16 {
            return Err("invalid aes-128-cfb key or iv length");
        }
        let aes = Aes128::new_from_slice(key).map_err(|_| "invalid aes key")?;
        let mut next = [0u8; 16];
        next.copy_from_slice(iv);
        Ok(Self {
            aes,
            next,
            out: [0u8; 16],
            out_used: 16,
            decrypt,
        })
    }

    pub fn xor_key_stream(&mut self, data: &mut [u8]) {
        let mut offset = 0;
        while offset < data.len() {
            if self.out_used == 16 {
                let mut blk = aes::Block::clone_from_slice(&self.next);
                self.aes.encrypt_block(&mut blk);
                self.out.copy_from_slice(&blk);
                self.out_used = 0;
            }
            let n = (data.len() - offset).min(16 - self.out_used);
            if self.decrypt {
                self.next[self.out_used..self.out_used + n]
                    .copy_from_slice(&data[offset..offset + n]);
                for i in 0..n {
                    data[offset + i] ^= self.out[self.out_used + i];
                }
            } else {
                for i in 0..n {
                    data[offset + i] ^= self.out[self.out_used + i];
                }
                self.next[self.out_used..self.out_used + n]
                    .copy_from_slice(&data[offset..offset + n]);
            }
            self.out_used += n;
            offset += n;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aead_and_length_roundtrip() {
        let key = [0x11u8; 16];
        let nonce = [0x22u8; 16];
        for kind in [AEAD_AES_128_GCM, AEAD_CHACHA20_POLY1305] {
            let mut enc = VmessAeadCipher::new(kind, &key, &nonce).unwrap();
            let mut dec = VmessAeadCipher::new(kind, &key, &nonce).unwrap();
            let mut buf = vec![0u8; 5 + 16];
            buf[..5].copy_from_slice(b"hello");
            let n = enc.seal_in_place(&mut buf, 5).unwrap();
            assert_eq!(n, 21);
            let m = dec.open_in_place(&mut buf[..n]).unwrap();
            assert_eq!(m, 5);
            assert_eq!(&buf[..5], b"hello");

            let mut lenc = VmessAeadLengthCodec::new(kind, &key, &nonce, Some(&nonce)).unwrap();
            let mut ldec = VmessAeadLengthCodec::new(kind, &key, &nonce, Some(&nonce)).unwrap();
            let mut hdr = [0u8; 18];
            let pad = lenc.encode_length(21, &mut hdr).unwrap();
            let (dlen, dpad, _) = ldec.decode_length(&hdr).unwrap();
            assert_eq!(dlen, 21);
            assert_eq!(dpad, pad as usize);
        }
    }

    #[test]
    fn stream_length_and_cfb_roundtrip() {
        let key = [0x33u8; 16];
        let iv = [0x44u8; 16];
        let mut enc = VmessAesCfb::new(&key, &iv, false).unwrap();
        let mut dec = VmessAesCfb::new(&key, &iv, true).unwrap();
        let plain = b"the quick brown fox jumps over the lazy dog 1234567890!";
        let mut buf = plain.to_vec();
        // Encrypt in odd chunks to verify CFB byte-boundary state.
        enc.xor_key_stream(&mut buf[..7]);
        enc.xor_key_stream(&mut buf[7..23]);
        enc.xor_key_stream(&mut buf[23..]);
        assert_ne!(&buf[..], &plain[..]);

        dec.xor_key_stream(&mut buf[..13]);
        dec.xor_key_stream(&mut buf[13..]);
        assert_eq!(&buf[..], &plain[..]);

        let mut sl_enc = VmessStreamLengthCodec::new(true, true, &iv);
        let mut sl_dec = VmessStreamLengthCodec::new(true, true, &iv);
        let (wire, pad) = sl_enc.encode_length(1234);
        let (dlen, dpad, _) = sl_dec.decode_length(wire);
        assert_eq!(dlen, 1234);
        assert_eq!(dpad, pad as usize);
    }

    #[test]
    fn fnv1a_known_vector() {
        assert_eq!(fnv1a_32(b""), 0x811c9dc5);
        assert_eq!(fnv1a_32(b"foobar"), 0xbf9cf968);
    }
}
