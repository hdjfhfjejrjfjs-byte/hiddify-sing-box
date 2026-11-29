use aes::Aes256;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ctr::cipher::{KeyIvInit, StreamCipher};

use crate::hash_hmac::{ct_eq, HmacAlg};
use crate::replay::{ReplayWindow, DEFAULT_REPLAY_WINDOW_SIZE, DEFAULT_REPLAY_WINDOW_TIME_NS};

type Aes256Ctr = ctr::Ctr128BE<Aes256>;

pub const TLS_CONTROL_HEADER_LEN: usize = 9;
pub const TLS_CONTROL_PACKET_ID_LEN: usize = 8;
pub const TLS_CRYPT_TAG_LEN: usize = 32;
pub const TLS_CRYPT_V2_CLIENT_KEY_DATA_LEN: usize = 256;
pub const TLS_CRYPT_V2_SERVER_KEY_LEN: usize = 128;
pub const TLS_CRYPT_V2_TLV_EARLY_NEG_FLAGS: u16 = 0x0001;

pub struct TlsPacketIdState {
    next_id: u32,
    timestamp: u32,
}

impl TlsPacketIdState {
    pub fn new() -> Self {
        Self {
            next_id: 0,
            timestamp: 0,
        }
    }

    pub fn seed_next_id(&mut self, next_id: u32, now_sec: u32) {
        self.next_id = next_id;
        if self.timestamp == 0 {
            self.timestamp = now_sec;
        }
    }

    pub fn next(&mut self, now_sec: u32) -> [u8; 8] {
        if self.timestamp == 0 {
            self.timestamp = now_sec;
        }
        if self.next_id == u32::MAX {
            if now_sec > self.timestamp {
                self.timestamp = now_sec;
            }
            self.next_id = 0;
        }
        self.next_id += 1;
        let mut out = [0u8; 8];
        out[0..4].copy_from_slice(&self.next_id.to_be_bytes());
        out[4..8].copy_from_slice(&self.timestamp.to_be_bytes());
        out
    }
}

pub fn resolve_static_key_direction(key_direction: i32) -> (usize, usize, Option<usize>) {
    if key_direction == 1 || key_direction == 2 {
        (1, 0, Some(1))
    } else if key_direction < 0 {
        (0, 0, Some(1))
    } else {
        (0, 1, Some(0))
    }
}

pub fn split_static_key_material(material: &[u8]) -> ([&[u8]; 2], [&[u8]; 2]) {
    // slot 0: cipher=[0..64], hmac=[64..128]
    // slot 1: cipher=[128..192], hmac=[192..256]
    ([&material[0..64], &material[128..192]], [&material[64..128], &material[192..256]])
}

pub struct ControlAuthCore {
    alg: HmacAlg,
    digest_size: usize,
    send_key: Vec<u8>,
    receive_keys: Vec<Vec<u8>>,
    send_state: TlsPacketIdState,
    receive_state: ReplayWindow,
}

impl ControlAuthCore {
    pub fn from_material(
        material: &[u8],
        key_direction: i32,
        auth_name: &str,
    ) -> Result<Self, String> {
        if material.len() < 256 {
            return Err("static key must contain exactly 256 bytes".to_string());
        }
        let alg = HmacAlg::from_name(auth_name)?;
        let digest_size = alg.digest_size();
        if digest_size == 0 {
            return Err("tls-auth requires a non-NONE auth algorithm".to_string());
        }
        let (_, hmac_slots) = split_static_key_material(material);
        let (send_idx, recv_idx, fallback_idx) = resolve_static_key_direction(key_direction);
        let send_key = hmac_slots[send_idx][..digest_size].to_vec();
        let mut receive_keys = vec![hmac_slots[recv_idx][..digest_size].to_vec()];
        if let Some(fb) = fallback_idx {
            if fb != recv_idx {
                receive_keys.push(hmac_slots[fb][..digest_size].to_vec());
            }
        }
        Ok(Self {
            alg,
            digest_size,
            send_key,
            receive_keys,
            send_state: TlsPacketIdState::new(),
            receive_state: ReplayWindow::new(DEFAULT_REPLAY_WINDOW_SIZE, DEFAULT_REPLAY_WINDOW_TIME_NS),
        })
    }

    pub fn new_session(&self) -> Self {
        Self {
            alg: self.alg,
            digest_size: self.digest_size,
            send_key: self.send_key.clone(),
            receive_keys: self.receive_keys.clone(),
            send_state: TlsPacketIdState::new(),
            receive_state: ReplayWindow::new(DEFAULT_REPLAY_WINDOW_SIZE, DEFAULT_REPLAY_WINDOW_TIME_NS),
        }
    }

    pub fn digest_size(&self) -> usize {
        self.digest_size
    }

    pub fn seed_next_id(&mut self, next_id: u32, now_sec: u32) {
        self.send_state.seed_next_id(next_id, now_sec);
    }

    pub fn encode(&mut self, raw_packet: &[u8], now_sec: u32) -> Vec<u8> {
        if raw_packet.len() < TLS_CONTROL_HEADER_LEN {
            return raw_packet.to_vec();
        }
        let pkt_id = self.send_state.next(now_sec);
        let digest = self.alg.compute(&self.send_key, &[&pkt_id, raw_packet]);
        let mut out = Vec::with_capacity(raw_packet.len() + digest.len() + TLS_CONTROL_PACKET_ID_LEN);
        out.extend_from_slice(&raw_packet[..TLS_CONTROL_HEADER_LEN]);
        out.extend_from_slice(&digest);
        out.extend_from_slice(&pkt_id);
        out.extend_from_slice(&raw_packet[TLS_CONTROL_HEADER_LEN..]);
        out
    }

    pub fn decode(&mut self, raw_packet: &[u8], now_ns: i64) -> Option<Vec<u8>> {
        if raw_packet.len() < TLS_CONTROL_HEADER_LEN + self.digest_size + TLS_CONTROL_PACKET_ID_LEN {
            return None;
        }
        let header = &raw_packet[..TLS_CONTROL_HEADER_LEN];
        let recv_digest = &raw_packet[TLS_CONTROL_HEADER_LEN..TLS_CONTROL_HEADER_LEN + self.digest_size];
        let pid_off = TLS_CONTROL_HEADER_LEN + self.digest_size;
        let pkt_id_bytes = &raw_packet[pid_off..pid_off + TLS_CONTROL_PACKET_ID_LEN];
        let body = &raw_packet[pid_off + TLS_CONTROL_PACKET_ID_LEN..];

        for key in &self.receive_keys {
            let expected = self.alg.compute(key, &[pkt_id_bytes, header, body]);
            if !ct_eq(recv_digest, &expected) {
                continue;
            }
            let pid = u32::from_be_bytes([
                pkt_id_bytes[0],
                pkt_id_bytes[1],
                pkt_id_bytes[2],
                pkt_id_bytes[3],
            ]);
            let ts = u32::from_be_bytes([
                pkt_id_bytes[4],
                pkt_id_bytes[5],
                pkt_id_bytes[6],
                pkt_id_bytes[7],
            ]);
            if !self.receive_state.accept_long_form(pid, ts, now_ns) {
                return None;
            }
            let mut out = Vec::with_capacity(header.len() + body.len());
            out.extend_from_slice(header);
            out.extend_from_slice(body);
            return Some(out);
        }
        None
    }
}

#[derive(Clone)]
struct CryptKeyPair {
    enc_key: [u8; 32],
    auth_key: [u8; 32],
}

pub struct ControlCryptCore {
    send: CryptKeyPair,
    receive_candidates: Vec<CryptKeyPair>,
    send_state: TlsPacketIdState,
    receive_state: ReplayWindow,
}

impl ControlCryptCore {
    pub fn from_material(material: &[u8], key_direction: i32) -> Result<Self, String> {
        if material.len() < 256 {
            return Err("static key must contain exactly 256 bytes".to_string());
        }
        let (cipher_slots, hmac_slots) = split_static_key_material(material);
        let (send_idx, recv_idx, fallback_idx) = resolve_static_key_direction(key_direction);
        let mk = |idx: usize| -> CryptKeyPair {
            let mut enc_key = [0u8; 32];
            let mut auth_key = [0u8; 32];
            enc_key.copy_from_slice(&cipher_slots[idx][..32]);
            auth_key.copy_from_slice(&hmac_slots[idx][..32]);
            CryptKeyPair { enc_key, auth_key }
        };
        let send = mk(send_idx);
        let mut receive_candidates = vec![mk(recv_idx)];
        if let Some(fb) = fallback_idx {
            if fb != recv_idx {
                receive_candidates.push(mk(fb));
            }
        }
        Ok(Self {
            send,
            receive_candidates,
            send_state: TlsPacketIdState::new(),
            receive_state: ReplayWindow::new(DEFAULT_REPLAY_WINDOW_SIZE, DEFAULT_REPLAY_WINDOW_TIME_NS),
        })
    }

    pub fn new_session(&self) -> Self {
        Self {
            send: self.send.clone(),
            receive_candidates: self.receive_candidates.clone(),
            send_state: TlsPacketIdState::new(),
            receive_state: ReplayWindow::new(DEFAULT_REPLAY_WINDOW_SIZE, DEFAULT_REPLAY_WINDOW_TIME_NS),
        }
    }

    pub fn seed_next_id(&mut self, next_id: u32, now_sec: u32) {
        self.send_state.seed_next_id(next_id, now_sec);
    }

    pub fn encode(&mut self, raw_packet: &[u8], now_sec: u32) -> Vec<u8> {
        if raw_packet.len() < TLS_CONTROL_HEADER_LEN {
            return raw_packet.to_vec();
        }
        let header = &raw_packet[..TLS_CONTROL_HEADER_LEN];
        let body = &raw_packet[TLS_CONTROL_HEADER_LEN..];
        let pkt_id = self.send_state.next(now_sec);

        let tag = HmacAlg::Sha256.compute(&self.send.auth_key, &[header, &pkt_id, body]);
        let mut ciphertext = body.to_vec();
        let mut ctr = Aes256Ctr::new((&self.send.enc_key).into(), tag[..16].into());
        ctr.apply_keystream(&mut ciphertext);

        let mut out = Vec::with_capacity(header.len() + 8 + TLS_CRYPT_TAG_LEN + ciphertext.len());
        out.extend_from_slice(header);
        out.extend_from_slice(&pkt_id);
        out.extend_from_slice(&tag);
        out.extend_from_slice(&ciphertext);
        out
    }

    pub fn decode(&mut self, raw_packet: &[u8], now_ns: i64) -> Option<Vec<u8>> {
        if raw_packet.len() < TLS_CONTROL_HEADER_LEN + TLS_CONTROL_PACKET_ID_LEN + TLS_CRYPT_TAG_LEN
        {
            return None;
        }
        let header = &raw_packet[..TLS_CONTROL_HEADER_LEN];
        let pkt_id_bytes = &raw_packet[TLS_CONTROL_HEADER_LEN..TLS_CONTROL_HEADER_LEN + 8];
        let recv_tag = &raw_packet[TLS_CONTROL_HEADER_LEN + 8..TLS_CONTROL_HEADER_LEN + 8 + 32];
        let ciphertext = &raw_packet[TLS_CONTROL_HEADER_LEN + 8 + 32..];

        for cand in &self.receive_candidates {
            let mut plaintext = ciphertext.to_vec();
            let mut ctr = Aes256Ctr::new((&cand.enc_key).into(), recv_tag[..16].into());
            ctr.apply_keystream(&mut plaintext);

            let expected = HmacAlg::Sha256.compute(&cand.auth_key, &[header, pkt_id_bytes, &plaintext]);
            if !ct_eq(recv_tag, &expected) {
                continue;
            }
            let pid = u32::from_be_bytes([
                pkt_id_bytes[0],
                pkt_id_bytes[1],
                pkt_id_bytes[2],
                pkt_id_bytes[3],
            ]);
            let ts = u32::from_be_bytes([
                pkt_id_bytes[4],
                pkt_id_bytes[5],
                pkt_id_bytes[6],
                pkt_id_bytes[7],
            ]);
            if !self.receive_state.accept_long_form(pid, ts, now_ns) {
                return None;
            }
            let mut out = Vec::with_capacity(header.len() + plaintext.len());
            out.extend_from_slice(header);
            out.extend_from_slice(&plaintext);
            return Some(out);
        }
        None
    }
}

pub fn unwrap_tls_crypt_v2_client_key(
    wrapped: &[u8],
    server_key: &[u8],
) -> Result<Vec<u8>, String> {
    if server_key.len() < TLS_CRYPT_V2_SERVER_KEY_LEN {
        return Err("invalid tls-crypt-v2 server key".to_string());
    }
    if wrapped.len() < TLS_CRYPT_TAG_LEN + 2 {
        return Err("invalid tls-crypt-v2 wrapped key".to_string());
    }
    let len_bytes = &wrapped[wrapped.len() - 2..];
    let net_len = u16::from_be_bytes([len_bytes[0], len_bytes[1]]) as usize;
    if net_len != wrapped.len() {
        return Err("invalid tls-crypt-v2 wrapped key length".to_string());
    }

    let enc_key: [u8; 32] = server_key[0..32].try_into().unwrap();
    let auth_key = &server_key[64..96];
    let tag = &wrapped[..TLS_CRYPT_TAG_LEN];
    let mut plaintext = wrapped[TLS_CRYPT_TAG_LEN..wrapped.len() - 2].to_vec();
    let mut ctr = Aes256Ctr::new((&enc_key).into(), tag[..16].into());
    ctr.apply_keystream(&mut plaintext);

    let expected = HmacAlg::Sha256.compute(auth_key, &[len_bytes, &plaintext]);
    if !ct_eq(tag, &expected) {
        return Err("tls-crypt-v2 client key authentication failed".to_string());
    }
    if plaintext.len() < TLS_CRYPT_V2_CLIENT_KEY_DATA_LEN {
        return Err("tls-crypt-v2 plaintext too short".to_string());
    }
    Ok(plaintext[..TLS_CRYPT_V2_CLIENT_KEY_DATA_LEN].to_vec())
}

pub fn parse_tls_crypt_v2_early_neg_flags(mut payload: &[u8]) -> Result<u16, String> {
    let mut flags = 0u16;
    while !payload.is_empty() {
        if payload.len() < 4 {
            return Err("malformed tls-crypt-v2 early negotiation".to_string());
        }
        let tlv_type = u16::from_be_bytes([payload[0], payload[1]]);
        let tlv_len = u16::from_be_bytes([payload[2], payload[3]]) as usize;
        payload = &payload[4..];
        if payload.len() < tlv_len {
            return Err("malformed tls-crypt-v2 early negotiation".to_string());
        }
        let val = &payload[..tlv_len];
        payload = &payload[tlv_len..];
        if tlv_type != TLS_CRYPT_V2_TLV_EARLY_NEG_FLAGS {
            continue;
        }
        if tlv_len != 2 {
            return Err("malformed tls-crypt-v2 early negotiation".to_string());
        }
        flags |= u16::from_be_bytes([val[0], val[1]]);
    }
    Ok(flags)
}

pub fn parse_static_key_material(raw: &[u8]) -> Result<[u8; 256], String> {
    if raw.len() == 256 {
        let mut out = [0u8; 256];
        out.copy_from_slice(raw);
        return Ok(out);
    }
    let mut text = std::str::from_utf8(raw).map_err(|_| "invalid static key encoding")?;
    const BEGIN: &str = "-----BEGIN OpenVPN Static key V1-----";
    const END: &str = "-----END OpenVPN Static key V1-----";
    if let Some(bi) = text.find(BEGIN) {
        text = &text[bi + BEGIN.len()..];
        let Some(ei) = text.find(END) else {
            return Err("invalid static key end marker".to_string());
        };
        text = &text[..ei];
    }
    let hex_str: String = text.split_whitespace().collect();
    if hex_str.len() != 512 {
        return Err("static key must contain exactly 256 bytes".to_string());
    }
    let b = hex_str.as_bytes();
    let mut out = [0u8; 256];
    let nibble = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    for i in 0..256 {
        let hi = nibble(b[i * 2]).ok_or_else(|| "invalid hex byte in static key".to_string())?;
        let lo = nibble(b[i * 2 + 1]).ok_or_else(|| "invalid hex byte in static key".to_string())?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

pub fn parse_named_pem(raw: &[u8], expected_type: &str) -> Result<Vec<u8>, String> {
    let text = std::str::from_utf8(raw).map_err(|_| "invalid pem content")?;
    let begin = format!("-----BEGIN {expected_type}-----");
    let end = format!("-----END {expected_type}-----");
    let Some(bi) = text.find(&begin) else {
        return Err("invalid pem content".to_string());
    };
    let rest = &text[bi + begin.len()..];
    let Some(ei) = rest.find(&end) else {
        return Err("invalid pem content".to_string());
    };
    let body: String = rest[..ei].split_whitespace().collect();
    STANDARD
        .decode(body.as_bytes())
        .map_err(|_| "invalid pem content".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_auth_and_crypt_roundtrip() {
        let mat: Vec<u8> = (0..256).map(|i| i as u8).collect();
        let mut c_auth = ControlAuthCore::from_material(&mat, 0, "SHA256").unwrap();
        let mut s_auth = ControlAuthCore::from_material(&mat, 1, "SHA256").unwrap();
        let pkt = b"\x38\x01\x02\x03\x04\x05\x06\x07\x08hello-ctrl";
        let enc = c_auth.encode(pkt, 1_700_000_000);
        let dec = s_auth.decode(&enc, 1_700_000_000_000_000_000).unwrap();
        assert_eq!(dec, pkt);
        // Replay rejected
        assert!(s_auth.decode(&enc, 1_700_000_000_000_000_000).is_none());

        let mut c_crypt = ControlCryptCore::from_material(&mat, 0).unwrap();
        let mut s_crypt = ControlCryptCore::from_material(&mat, 1).unwrap();
        let enc2 = c_crypt.encode(pkt, 1_700_000_000);
        let dec2 = s_crypt.decode(&enc2, 1_700_000_000_000_000_000).unwrap();
        assert_eq!(dec2, pkt);
        assert!(s_crypt.decode(&enc2, 1_700_000_000_000_000_000).is_none());
    }
}
