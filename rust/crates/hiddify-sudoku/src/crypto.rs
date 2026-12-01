use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Nonce as GcmNonce};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChachaNonce};
use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::scalar::Scalar;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

const RECORD_HEADER_SIZE: usize = 12;
const MAX_FRAME_BODY_SIZE: usize = 65535;
const AEAD_OVERHEAD: usize = 16;

// --- Ed25519 Scalar/Point key splitting ---

pub fn generate_master_key() -> Result<([u8; 32], [u8; 32]), String> {
    let mut seed = [0u8; 64];
    getrandom::getrandom(&mut seed).map_err(|e| format!("rng: {e}"))?;
    let x = Scalar::from_bytes_mod_order_wide(&seed);
    let p = (ED25519_BASEPOINT_POINT * x).compress().to_bytes();
    Ok((x.to_bytes(), p))
}

pub fn split_private_key(master_scalar: &[u8]) -> Result<String, String> {
    let arr: [u8; 32] = master_scalar
        .try_into()
        .map_err(|_| "invalid master scalar length".to_string())?;
    let x: Option<Scalar> = Scalar::from_canonical_bytes(arr).into();
    let x = x.ok_or_else(|| "invalid canonical scalar".to_string())?;

    let mut seed = [0u8; 64];
    getrandom::getrandom(&mut seed).map_err(|e| format!("rng: {e}"))?;
    let r = Scalar::from_bytes_mod_order_wide(&seed);
    let k = x - r;

    let mut full = [0u8; 64];
    full[..32].copy_from_slice(&r.to_bytes());
    full[32..].copy_from_slice(&k.to_bytes());
    Ok(hex::encode(full))
}

pub fn recover_public_key(key_hex: &str) -> Result<[u8; 32], String> {
    let raw = hex::decode(key_hex).map_err(|e| format!("invalid hex: {e}"))?;
    match raw.len() {
        32 => {
            let arr: [u8; 32] = raw.try_into().unwrap();
            let s: Option<Scalar> = Scalar::from_canonical_bytes(arr).into();
            let x = s.ok_or_else(|| "invalid scalar".to_string())?;
            Ok((ED25519_BASEPOINT_POINT * x).compress().to_bytes())
        }
        64 => {
            let r_arr: [u8; 32] = raw[..32].try_into().unwrap();
            let k_arr: [u8; 32] = raw[32..].try_into().unwrap();
            let r: Option<Scalar> = Scalar::from_canonical_bytes(r_arr).into();
            let r = r.ok_or_else(|| "invalid scalar r".to_string())?;
            let k: Option<Scalar> = Scalar::from_canonical_bytes(k_arr).into();
            let k = k.ok_or_else(|| "invalid scalar k".to_string())?;
            let sum = r + k;
            Ok((ED25519_BASEPOINT_POINT * sum).compress().to_bytes())
        }
        _ => Err("invalid key length: must be 32 bytes (Master) or 64 bytes (Split)".to_string()),
    }
}

// --- Cipher Engine ---

#[derive(Clone)]
enum CipherImpl {
    None,
    Aes128Gcm(Box<Aes128Gcm>),
    ChaCha20Poly1305(ChaCha20Poly1305),
}

impl CipherImpl {
    fn from_key_bytes(method: &str, key_bytes: &[u8]) -> Result<Self, String> {
        match method {
            "none" => Ok(Self::None),
            "aes-128-gcm" => {
                let c = Aes128Gcm::new_from_slice(&key_bytes[..16])
                    .map_err(|e| format!("aes init: {e}"))?;
                Ok(Self::Aes128Gcm(Box::new(c)))
            }
            "chacha20-poly1305" => {
                let c = ChaCha20Poly1305::new_from_slice(&key_bytes[..32])
                    .map_err(|e| format!("chacha init: {e}"))?;
                Ok(Self::ChaCha20Poly1305(c))
            }
            _ => Err(format!("unsupported cipher: {method}")),
        }
    }

    fn seal(&self, nonce12: &[u8; 12], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, String> {
        let payload = Payload {
            msg: plaintext,
            aad,
        };
        match self {
            Self::None => Ok(plaintext.to_vec()),
            Self::Aes128Gcm(c) => c
                .encrypt(GcmNonce::from_slice(nonce12), payload)
                .map_err(|_| "encryption failed".to_string()),
            Self::ChaCha20Poly1305(c) => c
                .encrypt(ChachaNonce::from_slice(nonce12), payload)
                .map_err(|_| "encryption failed".to_string()),
        }
    }

    fn open(&self, nonce12: &[u8; 12], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, String> {
        let payload = Payload {
            msg: ciphertext,
            aad,
        };
        match self {
            Self::None => Ok(ciphertext.to_vec()),
            Self::Aes128Gcm(c) => c
                .decrypt(GcmNonce::from_slice(nonce12), payload)
                .map_err(|_| "decryption failed".to_string()),
            Self::ChaCha20Poly1305(c) => c
                .decrypt(ChachaNonce::from_slice(nonce12), payload)
                .map_err(|_| "decryption failed".to_string()),
        }
    }
}

// --- Simple AEADConn session ---

pub struct SimpleAeadSession {
    cipher: CipherImpl,
}

impl SimpleAeadSession {
    pub fn new(key: &str, method: &str) -> Result<Self, String> {
        if method == "none" {
            return Ok(Self {
                cipher: CipherImpl::None,
            });
        }
        let digest = Sha256::digest(key.as_bytes());
        let cipher = CipherImpl::from_key_bytes(method, &digest)?;
        Ok(Self { cipher })
    }

    pub fn is_none(&self) -> bool {
        matches!(self.cipher, CipherImpl::None)
    }

    pub fn seal_frames(&self, mut p: &[u8]) -> Result<Vec<u8>, String> {
        if self.is_none() || p.is_empty() {
            return Ok(p.to_vec());
        }
        let max_payload = MAX_FRAME_BODY_SIZE - 12 - AEAD_OVERHEAD;
        let mut out = Vec::with_capacity(p.len() + (p.len() / max_payload + 1) * 30);
        while !p.is_empty() {
            let n = p.len().min(max_payload);
            let chunk = &p[..n];
            p = &p[n..];

            let mut nonce = [0u8; 12];
            getrandom::getrandom(&mut nonce).map_err(|e| format!("rng: {e}"))?;
            let ct = self.cipher.seal(&nonce, chunk, &[])?;
            let frame_len = (12 + ct.len()) as u16;
            out.extend_from_slice(&frame_len.to_be_bytes());
            out.extend_from_slice(&nonce);
            out.extend_from_slice(&ct);
        }
        Ok(out)
    }

    pub fn open_frame(&self, body: &[u8]) -> Result<Vec<u8>, String> {
        if body.len() < 12 {
            return Err("frame too short".to_string());
        }
        let nonce: [u8; 12] = body[..12].try_into().unwrap();
        self.cipher.open(&nonce, &body[12..], &[])
    }
}

// --- RecordConn session ---

fn random_nonzero_u32() -> Result<u32, String> {
    let mut b = [0u8; 4];
    loop {
        getrandom::getrandom(&mut b).map_err(|e| format!("rng: {e}"))?;
        let v = u32::from_be_bytes(b);
        if v != 0 && v != u32::MAX {
            return Ok(v);
        }
    }
}

fn random_nonzero_u64() -> Result<u64, String> {
    let mut b = [0u8; 8];
    loop {
        getrandom::getrandom(&mut b).map_err(|e| format!("rng: {e}"))?;
        let v = u64::from_be_bytes(b);
        if v != 0 && v != u64::MAX {
            return Ok(v);
        }
    }
}

fn normalize_aead_method(method: &str) -> String {
    match method {
        "" | "chacha20-poly1305" => "chacha20-poly1305".to_string(),
        other => other.to_string(),
    }
}

fn derive_epoch_key(base: &[u8], epoch: u32, method: &str) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(base).expect("HMAC accepts any key size");
    mac.update(b"sudoku-record:");
    mac.update(method.as_bytes());
    mac.update(&epoch.to_be_bytes());
    mac.finalize().into_bytes().into()
}

pub struct RecordSession {
    method: String,
    base_send: Vec<u8>,
    base_recv: Vec<u8>,
    send_cipher: Option<(u32, CipherImpl)>,
    recv_cipher: Option<(u32, CipherImpl)>,
    send_epoch: u32,
    send_seq: u64,
    send_bytes: i64,
    send_epoch_updates: u32,
    recv_epoch: u32,
    recv_seq: u64,
    recv_initialized: bool,
}

impl RecordSession {
    pub fn new(method: &str, base_send: &[u8], base_recv: &[u8]) -> Result<Self, String> {
        let method = normalize_aead_method(method);
        if method != "none" {
            if base_send.len() < 32 {
                return Err(format!(
                    "invalid send base key: need at least 32 bytes, got {}",
                    base_send.len()
                ));
            }
            if base_recv.len() < 32 {
                return Err(format!(
                    "invalid recv base key: need at least 32 bytes, got {}",
                    base_recv.len()
                ));
            }
            // Validate cipher name upfront so bad configs fail at construction!
            let _ = CipherImpl::from_key_bytes(&method, &[0u8; 32])?;
        }
        let mut s = Self {
            method,
            base_send: base_send.to_vec(),
            base_recv: base_recv.to_vec(),
            send_cipher: None,
            recv_cipher: None,
            send_epoch: 0,
            send_seq: 0,
            send_bytes: 0,
            send_epoch_updates: 0,
            recv_epoch: 0,
            recv_seq: 0,
            recv_initialized: false,
        };
        s.reset_traffic_state()?;
        Ok(s)
    }

    pub fn is_none(&self) -> bool {
        self.method == "none"
    }

    pub fn rekey(&mut self, base_send: &[u8], base_recv: &[u8]) -> Result<(), String> {
        if self.method != "none" {
            if base_send.len() < 32 {
                return Err(format!(
                    "invalid send base key: need at least 32 bytes, got {}",
                    base_send.len()
                ));
            }
            if base_recv.len() < 32 {
                return Err(format!(
                    "invalid recv base key: need at least 32 bytes, got {}",
                    base_recv.len()
                ));
            }
        }
        self.base_send = base_send.to_vec();
        self.base_recv = base_recv.to_vec();
        self.send_cipher = None;
        self.recv_cipher = None;
        self.reset_traffic_state()
    }

    fn reset_traffic_state(&mut self) -> Result<(), String> {
        self.send_epoch = random_nonzero_u32()?;
        self.send_seq = random_nonzero_u64()?;
        self.send_bytes = 0;
        self.send_epoch_updates = 0;
        self.recv_epoch = 0;
        self.recv_seq = 0;
        self.recv_initialized = false;
        Ok(())
    }

    fn send_cipher_for(&mut self, epoch: u32) -> Result<&CipherImpl, String> {
        let needs_build = match &self.send_cipher {
            Some((ep, _)) => *ep != epoch,
            None => true,
        };
        if needs_build {
            let key = derive_epoch_key(&self.base_send, epoch, &self.method);
            let c = CipherImpl::from_key_bytes(&self.method, &key)?;
            self.send_cipher = Some((epoch, c));
        }
        Ok(&self.send_cipher.as_ref().unwrap().1)
    }

    fn recv_cipher_for(&mut self, epoch: u32) -> Result<&CipherImpl, String> {
        let needs_build = match &self.recv_cipher {
            Some((ep, _)) => *ep != epoch,
            None => true,
        };
        if needs_build {
            let key = derive_epoch_key(&self.base_recv, epoch, &self.method);
            let c = CipherImpl::from_key_bytes(&self.method, &key)?;
            self.recv_cipher = Some((epoch, c));
        }
        Ok(&self.recv_cipher.as_ref().unwrap().1)
    }

    pub fn seal_records(
        &mut self,
        mut p: &[u8],
        key_update_after_bytes: i64,
    ) -> Result<Vec<u8>, String> {
        if self.is_none() || p.is_empty() {
            return Ok(p.to_vec());
        }
        let max_plain = MAX_FRAME_BODY_SIZE - RECORD_HEADER_SIZE - AEAD_OVERHEAD;
        let mut out = Vec::with_capacity(p.len() + (p.len() / max_plain + 1) * 30);

        while !p.is_empty() {
            let n = p.len().min(max_plain);
            let chunk = &p[..n];
            p = &p[n..];

            let epoch = self.send_epoch;
            let seq = self.send_seq;
            self.send_seq = self.send_seq.wrapping_add(1);

            let mut header = [0u8; RECORD_HEADER_SIZE];
            header[..4].copy_from_slice(&epoch.to_be_bytes());
            header[4..].copy_from_slice(&seq.to_be_bytes());

            let cipher = self.send_cipher_for(epoch)?;
            let ct = cipher.seal(&header, chunk, &header)?;
            let body_len = (RECORD_HEADER_SIZE + ct.len()) as u16;
            out.extend_from_slice(&body_len.to_be_bytes());
            out.extend_from_slice(&header);
            out.extend_from_slice(&ct);

            if key_update_after_bytes > 0 {
                self.send_bytes += n as i64;
                let threshold = key_update_after_bytes * ((self.send_epoch_updates + 1) as i64);
                if self.send_bytes >= threshold {
                    self.send_epoch = self.send_epoch.wrapping_add(1);
                    self.send_epoch_updates += 1;
                    self.send_seq = random_nonzero_u64()?;
                }
            }
        }
        Ok(out)
    }

    pub fn open_record(&mut self, body: &[u8]) -> Result<Vec<u8>, String> {
        if body.len() < RECORD_HEADER_SIZE {
            return Err("frame too short".to_string());
        }
        if body.len() > MAX_FRAME_BODY_SIZE {
            return Err("frame too large".to_string());
        }
        let header: [u8; RECORD_HEADER_SIZE] = body[..RECORD_HEADER_SIZE].try_into().unwrap();
        let ct = &body[RECORD_HEADER_SIZE..];
        let epoch = u32::from_be_bytes(header[..4].try_into().unwrap());
        let seq = u64::from_be_bytes(header[4..].try_into().unwrap());

        if self.recv_initialized {
            if epoch < self.recv_epoch {
                return Err(format!(
                    "replayed epoch: got {} want >={}",
                    epoch, self.recv_epoch
                ));
            }
            if epoch == self.recv_epoch && seq != self.recv_seq {
                return Err(format!(
                    "out of order: epoch={} got={} want={}",
                    epoch, seq, self.recv_seq
                ));
            }
            if epoch > self.recv_epoch && epoch - self.recv_epoch > 8 {
                return Err(format!(
                    "epoch jump too large: got={} want<=8",
                    epoch - self.recv_epoch
                ));
            }
        }

        let cipher = self.recv_cipher_for(epoch)?;
        let pt = cipher
            .open(&header, ct, &header)
            .map_err(|e| format!("decryption failed: epoch={epoch} seq={seq}: {e}"))?;
        self.recv_epoch = epoch;
        self.recv_seq = seq.wrapping_add(1);
        self.recv_initialized = true;
        Ok(pt)
    }
}
