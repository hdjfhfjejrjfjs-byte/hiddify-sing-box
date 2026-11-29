use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::{Aes128, Aes192, Aes256};
use aes_gcm::aead::consts::U12;
use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes128Gcm, Aes256Gcm, AesGcm};
use chacha20poly1305::ChaCha20Poly1305;
use getrandom::getrandom;

use crate::control_wrap::{resolve_static_key_direction, split_static_key_material};
use crate::hash_hmac::{ct_eq, HmacAlg};
use crate::replay::ReplayWindow;

type Aes192Gcm = AesGcm<Aes192, U12>;

pub const AEAD_TAG_SIZE: usize = 16;

fn tls_data_slots(material: &[u8], server: bool) -> ((&[u8], &[u8]), (&[u8], &[u8])) {
    let (c, h) = split_static_key_material(material);
    if server {
        ((c[1], h[1]), (c[0], h[0]))
    } else {
        ((c[0], h[0]), (c[1], h[1]))
    }
}

enum AeadCipher {
    Aes128(Aes128Gcm),
    Aes192(Aes192Gcm),
    Aes256(Aes256Gcm),
    ChaCha20(ChaCha20Poly1305),
}

impl AeadCipher {
    fn new(name: &str, key: &[u8]) -> Result<Self, String> {
        match name {
            "AES-128-GCM" => Ok(Self::Aes128(
                Aes128Gcm::new_from_slice(&key[..16]).map_err(|_| "invalid key")?,
            )),
            "AES-192-GCM" => Ok(Self::Aes192(
                Aes192Gcm::new_from_slice(&key[..24]).map_err(|_| "invalid key")?,
            )),
            "AES-256-GCM" => Ok(Self::Aes256(
                Aes256Gcm::new_from_slice(&key[..32]).map_err(|_| "invalid key")?,
            )),
            "CHACHA20-POLY1305" => Ok(Self::ChaCha20(
                ChaCha20Poly1305::new_from_slice(&key[..32]).map_err(|_| "invalid key")?,
            )),
            _ => Err("unsupported aead cipher".to_string()),
        }
    }

    fn seal_detached(&self, nonce: &[u8; 12], aad: &[u8], buf: &mut [u8]) -> Result<[u8; 16], String> {
        let tag = match self {
            Self::Aes128(c) => c.encrypt_in_place_detached(nonce.into(), aad, buf),
            Self::Aes192(c) => c.encrypt_in_place_detached(nonce.into(), aad, buf),
            Self::Aes256(c) => c.encrypt_in_place_detached(nonce.into(), aad, buf),
            Self::ChaCha20(c) => c.encrypt_in_place_detached(nonce.into(), aad, buf),
        }
        .map_err(|_| "aead seal failed".to_string())?;
        Ok(tag.into())
    }

    fn open_detached(&self, nonce: &[u8; 12], aad: &[u8], buf: &mut [u8], tag: &[u8; 16]) -> Result<(), String> {
        match self {
            Self::Aes128(c) => c.decrypt_in_place_detached(nonce.into(), aad, buf, tag.into()),
            Self::Aes192(c) => c.decrypt_in_place_detached(nonce.into(), aad, buf, tag.into()),
            Self::Aes256(c) => c.decrypt_in_place_detached(nonce.into(), aad, buf, tag.into()),
            Self::ChaCha20(c) => c.decrypt_in_place_detached(nonce.into(), aad, buf, tag.into()),
        }
        .map_err(|_| "cipher: message authentication failed".to_string())
    }
}

pub struct AeadDataCodec {
    send_aead: AeadCipher,
    send_iv_suffix: [u8; 8],
    recv_aead: AeadCipher,
    recv_iv_suffix: [u8; 8],
    replay: ReplayWindow,
}

impl AeadDataCodec {
    pub fn new(
        key_material: &[u8],
        server: bool,
        cipher_name: &str,
        replay_window_size: u32,
        replay_window_time_ns: i64,
    ) -> Result<Self, String> {
        if key_material.len() < 256 {
            return Err("invalid tls key material".to_string());
        }
        let ((sc, sh), (rc, rh)) = tls_data_slots(key_material, server);
        let send_aead = AeadCipher::new(cipher_name, sc)?;
        let recv_aead = AeadCipher::new(cipher_name, rc)?;
        let mut send_iv_suffix = [0u8; 8];
        let mut recv_iv_suffix = [0u8; 8];
        send_iv_suffix.copy_from_slice(&sh[..8]);
        recv_iv_suffix.copy_from_slice(&rh[..8]);
        Ok(Self {
            send_aead,
            send_iv_suffix,
            recv_aead,
            recv_iv_suffix,
            replay: ReplayWindow::new(replay_window_size, replay_window_time_ns),
        })
    }

    pub fn encode(&self, packet_id: u32, aad_prefix: &[u8], payload: &[u8]) -> Result<Vec<u8>, String> {
        if packet_id == 0 {
            return Err("invalid data packet id".to_string());
        }
        let pid_bytes = packet_id.to_be_bytes();
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&pid_bytes);
        nonce[4..].copy_from_slice(&self.send_iv_suffix);

        let mut aad = [0u8; 16];
        let aad_len = aad_prefix.len() + 4;
        let aad_slice = if aad_len <= aad.len() {
            aad[..aad_prefix.len()].copy_from_slice(aad_prefix);
            aad[aad_prefix.len()..aad_len].copy_from_slice(&pid_bytes);
            &aad[..aad_len]
        } else {
            return Err("aad prefix too long".to_string());
        };

        let mut out = Vec::with_capacity(4 + AEAD_TAG_SIZE + payload.len());
        out.extend_from_slice(&pid_bytes);
        out.extend_from_slice(&[0u8; AEAD_TAG_SIZE]);
        out.extend_from_slice(payload);
        let tag = self
            .send_aead
            .seal_detached(&nonce, aad_slice, &mut out[4 + AEAD_TAG_SIZE..])?;
        out[4..4 + AEAD_TAG_SIZE].copy_from_slice(&tag);
        Ok(out)
    }

    pub fn decode(
        &mut self,
        aad_prefix: &[u8],
        payload: &[u8],
        now_ns: i64,
    ) -> Result<(u32, Vec<u8>), String> {
        if payload.len() < 4 + AEAD_TAG_SIZE {
            return Err("invalid gcm payload".to_string());
        }
        let packet_id = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
        let mut tag = [0u8; AEAD_TAG_SIZE];
        tag.copy_from_slice(&payload[4..4 + AEAD_TAG_SIZE]);
        let mut plain = payload[4 + AEAD_TAG_SIZE..].to_vec();

        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&payload[..4]);
        nonce[4..].copy_from_slice(&self.recv_iv_suffix);

        let mut aad = [0u8; 16];
        let aad_len = aad_prefix.len() + 4;
        if aad_len > aad.len() {
            return Err("aad prefix too long".to_string());
        }
        aad[..aad_prefix.len()].copy_from_slice(aad_prefix);
        aad[aad_prefix.len()..aad_len].copy_from_slice(&payload[..4]);

        self.recv_aead
            .open_detached(&nonce, &aad[..aad_len], &mut plain, &tag)?;
        if !self.replay.accept(packet_id, now_ns) {
            return Err("replayed gcm packet".to_string());
        }
        Ok((packet_id, plain))
    }
}

// --- AES Block Cipher (128 / 192 / 256) for CBC / CFB / OFB ---

enum AesBlock {
    None,
    Aes128(Aes128),
    Aes192(Aes192),
    Aes256(Aes256),
}

impl AesBlock {
    fn from_base_name(name: &str, key: &[u8]) -> Result<Self, String> {
        match name {
            "NONE" => Ok(Self::None),
            "AES-128-CBC" | "AES-128-CFB" | "AES-128-OFB" => Ok(Self::Aes128(
                Aes128::new_from_slice(&key[..16]).map_err(|_| "invalid aes key")?,
            )),
            "AES-192-CBC" | "AES-192-CFB" | "AES-192-OFB" => Ok(Self::Aes192(
                Aes192::new_from_slice(&key[..24]).map_err(|_| "invalid aes key")?,
            )),
            "AES-256-CBC" | "AES-256-CFB" | "AES-256-OFB" => Ok(Self::Aes256(
                Aes256::new_from_slice(&key[..32]).map_err(|_| "invalid aes key")?,
            )),
            _ => Err("unsupported aes cipher".to_string()),
        }
    }

    fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }

    fn encrypt_block(&self, blk: &mut [u8; 16]) {
        let mut b = aes::Block::clone_from_slice(blk);
        match self {
            Self::None => return,
            Self::Aes128(c) => c.encrypt_block(&mut b),
            Self::Aes192(c) => c.encrypt_block(&mut b),
            Self::Aes256(c) => c.encrypt_block(&mut b),
        }
        blk.copy_from_slice(&b);
    }

    fn decrypt_block(&self, blk: &mut [u8; 16]) {
        let mut b = aes::Block::clone_from_slice(blk);
        match self {
            Self::None => return,
            Self::Aes128(c) => c.decrypt_block(&mut b),
            Self::Aes192(c) => c.decrypt_block(&mut b),
            Self::Aes256(c) => c.decrypt_block(&mut b),
        }
        blk.copy_from_slice(&b);
    }

    fn cbc_encrypt(&self, iv: &[u8; 16], data: &mut [u8]) {
        let mut prev = *iv;
        for chunk in data.chunks_exact_mut(16) {
            let mut blk = [0u8; 16];
            for i in 0..16 {
                blk[i] = chunk[i] ^ prev[i];
            }
            self.encrypt_block(&mut blk);
            chunk.copy_from_slice(&blk);
            prev = blk;
        }
    }

    fn cbc_decrypt(&self, iv: &[u8; 16], data: &mut [u8]) {
        let mut prev = *iv;
        for chunk in data.chunks_exact_mut(16) {
            let mut ct = [0u8; 16];
            ct.copy_from_slice(chunk);
            let mut blk = ct;
            self.decrypt_block(&mut blk);
            for i in 0..16 {
                chunk[i] = blk[i] ^ prev[i];
            }
            prev = ct;
        }
    }

    fn cfb_xor(&self, iv: &[u8; 16], data: &mut [u8], decrypt: bool) {
        let mut next = *iv;
        let mut off = 0;
        while off < data.len() {
            let mut ks = next;
            self.encrypt_block(&mut ks);
            let n = (data.len() - off).min(16);
            if decrypt {
                next[..n].copy_from_slice(&data[off..off + n]);
                for i in 0..n {
                    data[off + i] ^= ks[i];
                }
            } else {
                for i in 0..n {
                    data[off + i] ^= ks[i];
                }
                next[..n].copy_from_slice(&data[off..off + n]);
            }
            off += n;
        }
    }

    fn ofb_xor(&self, iv: &[u8; 16], data: &mut [u8]) {
        let mut state = *iv;
        let mut off = 0;
        while off < data.len() {
            self.encrypt_block(&mut state);
            let n = (data.len() - off).min(16);
            for i in 0..n {
                data[off + i] ^= state[i];
            }
            off += n;
        }
    }
}

pub fn pkcs7_pad(payload: &[u8], block_size: usize) -> Vec<u8> {
    let pad = block_size - (payload.len() % block_size);
    let mut out = Vec::with_capacity(payload.len() + pad);
    out.extend_from_slice(payload);
    out.resize(payload.len() + pad, pad as u8);
    out
}

pub fn pkcs7_unpad(payload: &[u8], block_size: usize) -> Result<Vec<u8>, String> {
    if block_size == 0 || payload.is_empty() || payload.len() % block_size != 0 {
        return Err("invalid static key payload padding".to_string());
    }
    let pad = *payload.last().unwrap() as usize;
    if pad == 0 || pad > block_size || pad > payload.len() {
        return Err("invalid static key payload padding".to_string());
    }
    let start = payload.len() - pad;
    if !payload[start..].iter().all(|&b| b as usize == pad) {
        return Err("invalid static key payload padding".to_string());
    }
    Ok(payload[..start].to_vec())
}

struct CbcCandidate {
    cipher: AesBlock,
    hmac_key: Vec<u8>,
}

pub struct CbcDataCodec {
    is_static: bool,
    send_cipher: AesBlock,
    send_hmac_key: Vec<u8>,
    recv_candidates: Vec<CbcCandidate>,
    hmac_alg: HmacAlg,
    hmac_size: usize,
    send_timestamp: u32,
    replay: ReplayWindow,
}

impl CbcDataCodec {
    pub fn new_tls(
        key_material: &[u8],
        server: bool,
        cipher_name: &str,
        auth_name: &str,
        replay_window_size: u32,
        replay_window_time_ns: i64,
    ) -> Result<Self, String> {
        if key_material.len() < 256 {
            return Err("invalid tls key material".to_string());
        }
        let hmac_alg = HmacAlg::from_name(auth_name)?;
        let hmac_size = hmac_alg.digest_size();
        let ((sc, sh), (rc, rh)) = tls_data_slots(key_material, server);
        let send_cipher = AesBlock::from_base_name(cipher_name, sc)?;
        let recv_cipher = AesBlock::from_base_name(cipher_name, rc)?;
        Ok(Self {
            is_static: false,
            send_cipher,
            send_hmac_key: sh[..hmac_size].to_vec(),
            recv_candidates: vec![CbcCandidate {
                cipher: recv_cipher,
                hmac_key: rh[..hmac_size].to_vec(),
            }],
            hmac_alg,
            hmac_size,
            send_timestamp: 0,
            replay: ReplayWindow::new(replay_window_size, replay_window_time_ns),
        })
    }

    pub fn new_static(
        key_material: &[u8],
        key_direction: i32,
        cipher_name: &str,
        auth_name: &str,
        send_timestamp: u32,
        replay_window_size: u32,
        replay_window_time_ns: i64,
    ) -> Result<Self, String> {
        if key_material.len() < 256 {
            return Err("static key must contain exactly 256 bytes".to_string());
        }
        let hmac_alg = HmacAlg::from_name(auth_name)?;
        let hmac_size = hmac_alg.digest_size();
        let (c_slots, h_slots) = split_static_key_material(key_material);
        let (send_idx, recv_idx, fb_idx) = resolve_static_key_direction(key_direction);
        let send_cipher = AesBlock::from_base_name(cipher_name, c_slots[send_idx])?;
        let mut recv_candidates = vec![CbcCandidate {
            cipher: AesBlock::from_base_name(cipher_name, c_slots[recv_idx])?,
            hmac_key: h_slots[recv_idx][..hmac_size].to_vec(),
        }];
        if let Some(fb) = fb_idx {
            if fb != recv_idx {
                recv_candidates.push(CbcCandidate {
                    cipher: AesBlock::from_base_name(cipher_name, c_slots[fb])?,
                    hmac_key: h_slots[fb][..hmac_size].to_vec(),
                });
            }
        }
        Ok(Self {
            is_static: true,
            send_cipher,
            send_hmac_key: h_slots[send_idx][..hmac_size].to_vec(),
            recv_candidates,
            hmac_alg,
            hmac_size,
            send_timestamp,
            replay: ReplayWindow::new(replay_window_size, replay_window_time_ns),
        })
    }

    pub fn encoded_length(&self, payload_len: usize) -> usize {
        let plain_len = if self.is_static { 8 } else { 4 } + payload_len;
        let protected = if self.send_cipher.is_none() {
            plain_len
        } else {
            16 + ((plain_len / 16) + 1) * 16
        };
        self.hmac_size + protected
    }

    pub fn encode(&self, packet_id: u32, payload: &[u8]) -> Result<Vec<u8>, String> {
        if packet_id == 0 {
            return Err(if self.is_static {
                "invalid static key packet id"
            } else {
                "invalid data packet id"
            }
            .to_string());
        }
        let hdr_len = if self.is_static { 8 } else { 4 };
        let mut plain = Vec::with_capacity(hdr_len + payload.len());
        plain.extend_from_slice(&packet_id.to_be_bytes());
        if self.is_static {
            plain.extend_from_slice(&self.send_timestamp.to_be_bytes());
        }
        plain.extend_from_slice(payload);

        let protected = if !self.send_cipher.is_none() {
            let mut iv = [0u8; 16];
            getrandom(&mut iv).map_err(|e| e.to_string())?;
            let mut padded = pkcs7_pad(&plain, 16);
            self.send_cipher.cbc_encrypt(&iv, &mut padded);
            let mut p = Vec::with_capacity(16 + padded.len());
            p.extend_from_slice(&iv);
            p.extend_from_slice(&padded);
            p
        } else {
            plain
        };

        if self.hmac_size > 0 {
            let mac = self.hmac_alg.compute(&self.send_hmac_key, &[&protected]);
            let mut out = Vec::with_capacity(mac.len() + protected.len());
            out.extend_from_slice(&mac);
            out.extend_from_slice(&protected);
            Ok(out)
        } else {
            Ok(protected)
        }
    }

    pub fn decode(&mut self, payload: &[u8], now_ns: i64) -> Result<(u32, Vec<u8>), String> {
        let mut last_err = None;
        for cand in &self.recv_candidates {
            match self.decode_with_cand(payload, cand) {
                Ok((pid, ts, plain)) => {
                    let ok = if self.is_static {
                        self.replay.accept_long_form(pid, ts, now_ns)
                    } else {
                        self.replay.accept(pid, now_ns)
                    };
                    if !ok {
                        return Err(if self.is_static {
                            "replayed static key data packet"
                        } else {
                            "replayed tls data packet"
                        }
                        .to_string());
                    }
                    return Ok((pid, plain));
                }
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| "invalid tls data packet".to_string()))
    }

    fn decode_with_cand(
        &self,
        payload: &[u8],
        cand: &CbcCandidate,
    ) -> Result<(u32, u32, Vec<u8>), String> {
        let mut protected = payload;
        if self.hmac_size > 0 {
            if protected.len() < self.hmac_size {
                return Err("invalid tls data packet".to_string());
            }
            let recv_mac = &protected[..self.hmac_size];
            protected = &protected[self.hmac_size..];
            let expected = self.hmac_alg.compute(&cand.hmac_key, &[protected]);
            if !ct_eq(recv_mac, &expected) {
                return Err(if self.is_static {
                    "invalid static key payload hmac"
                } else {
                    "invalid tls data packet hmac"
                }
                .to_string());
            }
        }
        let plain = if !cand.cipher.is_none() {
            if protected.len() < 32 || protected.len() % 16 != 0 {
                return Err("invalid tls data packet".to_string());
            }
            let mut iv = [0u8; 16];
            iv.copy_from_slice(&protected[..16]);
            let mut ct = protected[16..].to_vec();
            cand.cipher.cbc_decrypt(&iv, &mut ct);
            pkcs7_unpad(&ct, 16)?
        } else {
            protected.to_vec()
        };
        if self.is_static {
            if plain.len() < 8 {
                return Err("invalid static key payload".to_string());
            }
            let pid = u32::from_be_bytes([plain[0], plain[1], plain[2], plain[3]]);
            if pid == 0 {
                return Err("invalid static key packet id".to_string());
            }
            let ts = u32::from_be_bytes([plain[4], plain[5], plain[6], plain[7]]);
            Ok((pid, ts, plain[8..].to_vec()))
        } else {
            if plain.len() < 4 {
                return Err("invalid tls data packet".to_string());
            }
            let pid = u32::from_be_bytes([plain[0], plain[1], plain[2], plain[3]]);
            Ok((pid, 0, plain[4..].to_vec()))
        }
    }
}

pub struct StreamDataCodec {
    is_ofb: bool,
    send_cipher: AesBlock,
    send_hmac_key: Vec<u8>,
    recv_cipher: AesBlock,
    recv_hmac_key: Vec<u8>,
    hmac_alg: HmacAlg,
    hmac_size: usize,
    send_timestamp: u32,
    replay: ReplayWindow,
}

impl StreamDataCodec {
    pub fn new(
        key_material: &[u8],
        server: bool,
        cipher_name: &str,
        auth_name: &str,
        send_timestamp: u32,
        replay_window_size: u32,
        replay_window_time_ns: i64,
    ) -> Result<Self, String> {
        if key_material.len() < 256 {
            return Err("invalid tls key material".to_string());
        }
        let is_ofb = if cipher_name.ends_with("-OFB") {
            true
        } else if cipher_name.ends_with("-CFB") {
            false
        } else {
            return Err("unsupported tls stream cipher".to_string());
        };
        let hmac_alg = HmacAlg::from_name(auth_name)?;
        let hmac_size = hmac_alg.digest_size();
        let ((sc, sh), (rc, rh)) = tls_data_slots(key_material, server);
        let send_cipher = AesBlock::from_base_name(cipher_name, sc)?;
        let recv_cipher = AesBlock::from_base_name(cipher_name, rc)?;
        Ok(Self {
            is_ofb,
            send_cipher,
            send_hmac_key: sh[..hmac_size].to_vec(),
            recv_cipher,
            recv_hmac_key: rh[..hmac_size].to_vec(),
            hmac_alg,
            hmac_size,
            send_timestamp,
            replay: ReplayWindow::new(replay_window_size, replay_window_time_ns),
        })
    }

    pub fn encoded_length(&self, payload_len: usize) -> usize {
        self.hmac_size + 16 + payload_len
    }

    pub fn encode(&self, packet_id: u32, payload: &[u8]) -> Result<Vec<u8>, String> {
        if packet_id == 0 {
            return Err("invalid data packet id".to_string());
        }
        let mut iv = [0u8; 16];
        iv[..4].copy_from_slice(&packet_id.to_be_bytes());
        iv[4..8].copy_from_slice(&self.send_timestamp.to_be_bytes());
        let mut ct = payload.to_vec();
        if self.is_ofb {
            self.send_cipher.ofb_xor(&iv, &mut ct);
        } else {
            self.send_cipher.cfb_xor(&iv, &mut ct, false);
        }
        let mut protected = Vec::with_capacity(16 + ct.len());
        protected.extend_from_slice(&iv);
        protected.extend_from_slice(&ct);
        if self.hmac_size == 0 {
            return Ok(protected);
        }
        let mac = self.hmac_alg.compute(&self.send_hmac_key, &[&protected]);
        let mut out = Vec::with_capacity(mac.len() + protected.len());
        out.extend_from_slice(&mac);
        out.extend_from_slice(&protected);
        Ok(out)
    }

    pub fn decode(&mut self, payload: &[u8], now_ns: i64) -> Result<(u32, Vec<u8>), String> {
        let mut protected = payload;
        if self.hmac_size > 0 {
            if protected.len() < self.hmac_size {
                return Err("invalid tls stream data packet".to_string());
            }
            let recv_mac = &protected[..self.hmac_size];
            protected = &protected[self.hmac_size..];
            let expected = self.hmac_alg.compute(&self.recv_hmac_key, &[protected]);
            if !ct_eq(recv_mac, &expected) {
                return Err("invalid tls stream data packet hmac".to_string());
            }
        }
        if protected.len() <= 16 {
            return Err("invalid tls stream data packet".to_string());
        }
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&protected[..16]);
        let pid = u32::from_be_bytes([iv[0], iv[1], iv[2], iv[3]]);
        let ts = u32::from_be_bytes([iv[4], iv[5], iv[6], iv[7]]);
        let mut plain = protected[16..].to_vec();
        if self.is_ofb {
            self.recv_cipher.ofb_xor(&iv, &mut plain);
        } else {
            self.recv_cipher.cfb_xor(&iv, &mut plain, true);
        }
        if !self.replay.accept_long_form(pid, ts, now_ns) {
            return Err("replayed tls stream data packet".to_string());
        }
        Ok((pid, plain))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_codecs_roundtrip() {
        let km: Vec<u8> = (0usize..256).map(|i| (i.wrapping_mul(13) ^ 0x5a) as u8).collect();
        let now = 1_700_000_000_000_000_000i64;
        for c in ["AES-128-GCM", "AES-192-GCM", "AES-256-GCM", "CHACHA20-POLY1305"] {
            let cli = AeadDataCodec::new(&km, false, c, 64, 15_000_000_000).unwrap();
            let mut srv = AeadDataCodec::new(&km, true, c, 64, 15_000_000_000).unwrap();
            let enc = cli.encode(1, b"\x48\x01\x02\x03", b"hello-aead").unwrap();
            let (pid, dec) = srv.decode(b"\x48\x01\x02\x03", &enc, now).unwrap();
            assert_eq!(pid, 1);
            assert_eq!(dec, b"hello-aead");
            assert!(srv.decode(b"\x48\x01\x02\x03", &enc, now).is_err());
        }

        let cli_cbc = CbcDataCodec::new_tls(&km, false, "AES-256-CBC", "SHA256", 64, 15_000_000_000).unwrap();
        let mut srv_cbc = CbcDataCodec::new_tls(&km, true, "AES-256-CBC", "SHA256", 64, 15_000_000_000).unwrap();
        let enc = cli_cbc.encode(7, b"hello-cbc").unwrap();
        let (pid, dec) = srv_cbc.decode(&enc, now).unwrap();
        assert_eq!(pid, 7);
        assert_eq!(dec, b"hello-cbc");

        for sc in ["AES-128-CFB", "AES-256-OFB"] {
            let cli_s = StreamDataCodec::new(&km, false, sc, "SHA1", 1_700_000_000, 64, 15_000_000_000).unwrap();
            let mut srv_s = StreamDataCodec::new(&km, true, sc, "SHA1", 1_700_000_000, 64, 15_000_000_000).unwrap();
            let enc = cli_s.encode(3, b"hello-stream-mode!").unwrap();
            let (pid, dec) = srv_s.decode(&enc, now).unwrap();
            assert_eq!(pid, 3);
            assert_eq!(dec, b"hello-stream-mode!");
        }
    }
}
