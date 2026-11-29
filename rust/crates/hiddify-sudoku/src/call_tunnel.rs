use std::sync::Mutex;

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use sha2::{Digest, Sha256};

pub const VP8_KEEPALIVE: [u8; 20] = [
    0x30, 0x01, 0x00, 0x9d, 0x01, 0x2a, 0x10, 0x00,
    0x10, 0x00, 0x00, 0x47, 0x08, 0x85, 0x85, 0x88,
    0x99, 0x84, 0x88, 0xfc,
];

pub const VP8_INTERFRAME: [u8; 17] = [
    0xb1, 0x01, 0x00, 0x08, 0x11, 0x18, 0x00, 0x18,
    0x00, 0x18, 0x58, 0x2f, 0xf4, 0x00, 0x08, 0x00,
    0x00,
];

pub const VP8_KEEPALIVE_LEN: usize = 20;
pub const VP8_INTERFRAME_LEN: usize = 17;
pub const EPOCH_FIELD_LEN: usize = 4;
pub const KEEPALIVE_HDR_LEN: usize = VP8_KEEPALIVE_LEN + EPOCH_FIELD_LEN;
pub const INTERFRAME_HDR_LEN: usize = VP8_INTERFRAME_LEN + EPOCH_FIELD_LEN;
const XNONCE_LEN: usize = 24;
const AEAD_TAG_LEN: usize = 16;

pub const CONTROL_CONN_ID: u32 = 0;
pub const MSG_CONFIG: u8 = 0x08;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DecodeResult {
    pub has_frame: bool,
    pub keepalive: bool,
    pub self_echo: bool,
    pub peer_restart: bool,
    pub payload: Vec<u8>,
    pub peer_epoch: u32,
}

struct PeerState {
    has_peer: bool,
    peer_epoch: u32,
}

pub struct TunnelObfuscator {
    aead: XChaCha20Poly1305,
    local_epoch: u32,
    peer: Mutex<PeerState>,
}

pub fn derive_secret_from_join_link(join_link: &str) -> Option<Vec<u8>> {
    let token = extract_join_token(join_link);
    if token.is_empty() {
        None
    } else {
        Some(token.as_bytes().to_vec())
    }
}

fn extract_join_token(join_link: &str) -> &str {
    let mut s = join_link.trim();
    s = s.trim_end_matches('/');
    if let Some(i) = s.find('?') {
        s = &s[..i];
    }
    if let Some(i) = s.find('#') {
        s = &s[..i];
    }
    if let Some(i) = s.rfind('/') {
        s = &s[i + 1..];
    }
    s
}

impl TunnelObfuscator {
    pub fn new(secret: &[u8]) -> Result<Self, String> {
        if secret.is_empty() {
            return Err("tunnel: obfuscator requires a non-empty secret".to_string());
        }
        let key_hash = Sha256::digest(secret);
        let aead = XChaCha20Poly1305::new(&key_hash);
        let mut epoch_bytes = [0u8; 4];
        getrandom::getrandom(&mut epoch_bytes).map_err(|e| e.to_string())?;
        let mut epoch = u32::from_be_bytes(epoch_bytes);
        if epoch == 0 {
            epoch = 1;
        }
        Ok(Self {
            aead,
            local_epoch: epoch,
            peer: Mutex::new(PeerState {
                has_peer: false,
                peer_epoch: 0,
            }),
        })
    }

    pub fn local_epoch(&self) -> u32 {
        self.local_epoch
    }

    fn keepalive_header(&self) -> [u8; KEEPALIVE_HDR_LEN] {
        let mut hdr = [0u8; KEEPALIVE_HDR_LEN];
        hdr[..VP8_KEEPALIVE_LEN].copy_from_slice(&VP8_KEEPALIVE);
        hdr[VP8_KEEPALIVE_LEN..].copy_from_slice(&self.local_epoch.to_be_bytes());
        hdr
    }

    fn data_header(&self) -> [u8; INTERFRAME_HDR_LEN] {
        let mut hdr = [0u8; INTERFRAME_HDR_LEN];
        hdr[..VP8_INTERFRAME_LEN].copy_from_slice(&VP8_INTERFRAME);
        hdr[VP8_INTERFRAME_LEN..].copy_from_slice(&self.local_epoch.to_be_bytes());
        hdr
    }

    pub fn encode_keepalive(&self, pad_len: isize) -> Vec<u8> {
        let hdr = self.keepalive_header();
        if pad_len <= 0 {
            return hdr.to_vec();
        }
        let pad_usize = pad_len as usize;
        let mut out = vec![0u8; KEEPALIVE_HDR_LEN + pad_usize];
        out[..KEEPALIVE_HDR_LEN].copy_from_slice(&hdr);
        if getrandom::getrandom(&mut out[KEEPALIVE_HDR_LEN..]).is_err() {
            return hdr.to_vec();
        }
        out
    }

    pub fn encode_data(&self, payload: &[u8]) -> Option<Vec<u8>> {
        let hdr = self.data_header();
        let mut nonce = [0u8; XNONCE_LEN];
        if getrandom::getrandom(&mut nonce).is_err() {
            return None;
        }
        let ct = self.aead.encrypt(XNonce::from_slice(&nonce), payload).ok()?;
        let mut out = Vec::with_capacity(INTERFRAME_HDR_LEN + XNONCE_LEN + ct.len());
        out.extend_from_slice(&hdr);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Some(out)
    }

    pub fn encrypt_payload(&self, plaintext: &[u8]) -> Option<Vec<u8>> {
        let mut nonce = [0u8; XNONCE_LEN];
        if getrandom::getrandom(&mut nonce).is_err() {
            return None;
        }
        let ct = self
            .aead
            .encrypt(XNonce::from_slice(&nonce), plaintext)
            .ok()?;
        let mut out = Vec::with_capacity(XNONCE_LEN + ct.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Some(out)
    }

    pub fn decrypt_payload(&self, data: &[u8]) -> Option<Vec<u8>> {
        if data.len() < XNONCE_LEN + AEAD_TAG_LEN {
            return None;
        }
        let nonce = XNonce::from_slice(&data[..XNONCE_LEN]);
        let ct = &data[XNONCE_LEN..];
        self.aead.decrypt(nonce, ct).ok()
    }

    pub fn decode(&self, frame: &[u8]) -> DecodeResult {
        if frame.is_empty() {
            return DecodeResult::default();
        }
        let (hdr_len, epoch_off, is_keepalive_frame) = match frame[0] {
            b if b == VP8_KEEPALIVE[0] => (KEEPALIVE_HDR_LEN, VP8_KEEPALIVE_LEN, true),
            b if b == VP8_INTERFRAME[0] => (INTERFRAME_HDR_LEN, VP8_INTERFRAME_LEN, false),
            _ => return DecodeResult::default(),
        };
        if frame.len() < hdr_len {
            return DecodeResult::default();
        }
        let peer_epoch = u32::from_be_bytes([
            frame[epoch_off],
            frame[epoch_off + 1],
            frame[epoch_off + 2],
            frame[epoch_off + 3],
        ]);
        if peer_epoch == self.local_epoch {
            return DecodeResult {
                has_frame: true,
                self_echo: true,
                peer_epoch,
                ..DecodeResult::default()
            };
        }
        let mut res = DecodeResult {
            has_frame: true,
            peer_epoch,
            ..DecodeResult::default()
        };
        {
            let mut guard = self.peer.lock().unwrap_or_else(|e| e.into_inner());
            if !guard.has_peer {
                guard.peer_epoch = peer_epoch;
                guard.has_peer = true;
            } else if guard.peer_epoch != peer_epoch {
                guard.peer_epoch = peer_epoch;
                res.peer_restart = true;
            }
        }
        if is_keepalive_frame || frame.len() == hdr_len {
            res.keepalive = true;
            return res;
        }
        let body = &frame[hdr_len..];
        if body.len() < XNONCE_LEN + AEAD_TAG_LEN {
            return DecodeResult::default();
        }
        let nonce = XNonce::from_slice(&body[..XNONCE_LEN]);
        let ciphertext = &body[XNONCE_LEN..];
        match self.aead.decrypt(nonce, ciphertext) {
            Ok(pt) => {
                res.payload = pt;
                res
            }
            Err(_) => DecodeResult::default(),
        }
    }
}

pub fn encode_frame(conn_id: u32, msg_type: u8, payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(9 + payload.len());
    let frame_len = (5 + payload.len()) as u32;
    buf.extend_from_slice(&frame_len.to_be_bytes());
    buf.extend_from_slice(&conn_id.to_be_bytes());
    buf.push(msg_type);
    buf.extend_from_slice(payload);
    buf
}

pub fn encode_vp8_config(fps: i32, batch: i32, track_count: i32) -> Vec<u8> {
    let f = fps.clamp(1, 0xFFFF) as u16;
    let b = batch.clamp(1, 0xFFFF) as u16;
    let t = track_count.clamp(1, 0xFFFF) as u16;
    let mut payload = [0u8; 6];
    payload[0..2].copy_from_slice(&f.to_be_bytes());
    payload[2..4].copy_from_slice(&b.to_be_bytes());
    payload[4..6].copy_from_slice(&t.to_be_bytes());
    encode_frame(CONTROL_CONN_ID, MSG_CONFIG, &payload)
}

pub fn decode_vp8_config(payload: &[u8]) -> Option<(u16, u16, u16)> {
    if payload.len() < 4 {
        return None;
    }
    let fps = u16::from_be_bytes([payload[0], payload[1]]);
    let batch = u16::from_be_bytes([payload[2], payload[3]]);
    let track_count = if payload.len() >= 6 {
        u16::from_be_bytes([payload[4], payload[5]])
    } else {
        1
    };
    Some((fps, batch, track_count))
}

pub fn looks_like_relay_frame(payload: &[u8]) -> bool {
    if payload.len() < 9 {
        return false;
    }
    let frame_len = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
    frame_len >= 5 && frame_len.saturating_add(4) <= payload.len()
}

/// Parses sequential relay frames in `data` and emits packed 13-byte records:
/// `[conn_id: u32 BE][msg_type: u8][payload_offset: u32 BE][payload_len: u32 BE]`.
pub fn decode_frame_spans(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while data.len().saturating_sub(pos) >= 4 {
        let frame_len = u32::from_be_bytes([
            data[pos],
            data[pos + 1],
            data[pos + 2],
            data[pos + 3],
        ]) as usize;
        if frame_len < 5 || pos.saturating_add(4).saturating_add(frame_len) > data.len() {
            break;
        }
        let conn_id_bytes = &data[pos + 4..pos + 8];
        let msg_type = data[pos + 8];
        let payload_off = (pos + 9) as u32;
        let payload_len = (frame_len - 5) as u32;
        out.extend_from_slice(conn_id_bytes);
        out.push(msg_type);
        out.extend_from_slice(&payload_off.to_be_bytes());
        out.extend_from_slice(&payload_len.to_be_bytes());
        pos += 4 + frame_len;
    }
    out
}
