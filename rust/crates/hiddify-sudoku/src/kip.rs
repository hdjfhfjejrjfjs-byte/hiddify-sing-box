use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex, OnceLock};

use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

pub const KIP_MAGIC: &[u8; 3] = b"kip";
pub const KIP_USER_HASH_SIZE: usize = 8;
pub const KIP_NONCE_SIZE: usize = 16;
pub const KIP_PUB_SIZE: usize = 32;
pub const KIP_MAX_PAYLOAD: usize = 64 * 1024;
pub const KIP_TABLE_HINT_SIZE: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KipClientHello {
    pub timestamp_unix: i64,
    pub user_hash: [u8; KIP_USER_HASH_SIZE],
    pub nonce: [u8; KIP_NONCE_SIZE],
    pub client_pub: [u8; KIP_PUB_SIZE],
    pub features: u32,
    pub table_hint: u32,
    pub has_table_hint: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KipServerHello {
    pub nonce: [u8; KIP_NONCE_SIZE],
    pub server_pub: [u8; KIP_PUB_SIZE],
    pub selected_feats: u32,
}

pub fn encode_kip_message(typ: u8, payload: &[u8]) -> Result<Vec<u8>, String> {
    if payload.len() > KIP_MAX_PAYLOAD {
        return Err(format!("payload too large: {}", payload.len()));
    }
    let mut out = Vec::with_capacity(6 + payload.len());
    out.extend_from_slice(KIP_MAGIC);
    out.push(typ);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

pub fn decode_kip_header(hdr: &[u8; 6]) -> Result<(u8, usize), String> {
    if &hdr[..3] != KIP_MAGIC {
        return Err("bad magic".to_string());
    }
    let typ = hdr[3];
    let len = u16::from_be_bytes([hdr[4], hdr[5]]) as usize;
    if len > KIP_MAX_PAYLOAD {
        return Err(format!("invalid payload length: {}", len));
    }
    Ok((typ, len))
}

pub fn kip_user_hash_from_key(psk: &str) -> [u8; KIP_USER_HASH_SIZE] {
    let mut out = [0u8; KIP_USER_HASH_SIZE];
    let psk = psk.trim();
    if psk.is_empty() {
        return out;
    }
    if let Ok(key_bytes) = hex::decode(psk) {
        if !key_bytes.is_empty() {
            let sum = Sha256::digest(&key_bytes);
            out.copy_from_slice(&sum[..KIP_USER_HASH_SIZE]);
            return out;
        }
    }
    let sum = Sha256::digest(psk.as_bytes());
    out.copy_from_slice(&sum[..KIP_USER_HASH_SIZE]);
    out
}

pub fn kip_user_hash_hex_from_key(psk: &str) -> String {
    hex::encode(kip_user_hash_from_key(psk))
}

impl KipClientHello {
    pub fn encode_payload(&self) -> Vec<u8> {
        let cap = 68 + if self.has_table_hint { 4 } else { 0 };
        let mut b = Vec::with_capacity(cap);
        b.extend_from_slice(&(self.timestamp_unix as u64).to_be_bytes());
        b.extend_from_slice(&self.user_hash);
        b.extend_from_slice(&self.nonce);
        b.extend_from_slice(&self.client_pub);
        b.extend_from_slice(&self.features.to_be_bytes());
        if self.has_table_hint {
            b.extend_from_slice(&self.table_hint.to_be_bytes());
        }
        b
    }

    pub fn decode_payload(payload: &[u8]) -> Result<Self, String> {
        const MIN_LEN: usize = 8 + KIP_USER_HASH_SIZE + KIP_NONCE_SIZE + KIP_PUB_SIZE + 4;
        if payload.len() < MIN_LEN {
            return Err("client hello too short".to_string());
        }
        let ts = u64::from_be_bytes(payload[0..8].try_into().unwrap()) as i64;
        let mut off = 8;
        let mut user_hash = [0u8; KIP_USER_HASH_SIZE];
        user_hash.copy_from_slice(&payload[off..off + KIP_USER_HASH_SIZE]);
        off += KIP_USER_HASH_SIZE;
        let mut nonce = [0u8; KIP_NONCE_SIZE];
        nonce.copy_from_slice(&payload[off..off + KIP_NONCE_SIZE]);
        off += KIP_NONCE_SIZE;
        let mut client_pub = [0u8; KIP_PUB_SIZE];
        client_pub.copy_from_slice(&payload[off..off + KIP_PUB_SIZE]);
        off += KIP_PUB_SIZE;
        let features = u32::from_be_bytes(payload[off..off + 4].try_into().unwrap());
        off += 4;
        let (table_hint, has_table_hint) = if payload.len() >= off + KIP_TABLE_HINT_SIZE {
            let hint = u32::from_be_bytes(payload[off..off + 4].try_into().unwrap());
            (hint, true)
        } else {
            (0, false)
        };
        Ok(Self {
            timestamp_unix: ts,
            user_hash,
            nonce,
            client_pub,
            features,
            table_hint,
            has_table_hint,
        })
    }
}

impl KipServerHello {
    pub fn encode_payload(&self) -> [u8; KIP_NONCE_SIZE + KIP_PUB_SIZE + 4] {
        let mut out = [0u8; KIP_NONCE_SIZE + KIP_PUB_SIZE + 4];
        out[0..KIP_NONCE_SIZE].copy_from_slice(&self.nonce);
        out[KIP_NONCE_SIZE..KIP_NONCE_SIZE + KIP_PUB_SIZE].copy_from_slice(&self.server_pub);
        out[KIP_NONCE_SIZE + KIP_PUB_SIZE..].copy_from_slice(&self.selected_feats.to_be_bytes());
        out
    }

    pub fn decode_payload(payload: &[u8]) -> Result<Self, String> {
        const WANT: usize = KIP_NONCE_SIZE + KIP_PUB_SIZE + 4;
        if payload.len() != WANT {
            return Err(format!("server hello bad len: {}", payload.len()));
        }
        let mut nonce = [0u8; KIP_NONCE_SIZE];
        nonce.copy_from_slice(&payload[0..KIP_NONCE_SIZE]);
        let mut server_pub = [0u8; KIP_PUB_SIZE];
        server_pub.copy_from_slice(&payload[KIP_NONCE_SIZE..KIP_NONCE_SIZE + KIP_PUB_SIZE]);
        let selected_feats = u32::from_be_bytes(
            payload[KIP_NONCE_SIZE + KIP_PUB_SIZE..WANT]
                .try_into()
                .unwrap(),
        );
        Ok(Self {
            nonce,
            server_pub,
            selected_feats,
        })
    }
}

// --- Session Keys & X25519 ---

pub fn derive_psk_directional_bases(psk: &str) -> ([u8; 32], [u8; 32]) {
    let sum = Sha256::digest(psk.as_bytes());
    let hk = Hkdf::<Sha256>::from_prk(&sum).expect("sha256 digest is valid 32-byte PRK");
    let mut c2s = [0u8; 32];
    let mut s2c = [0u8; 32];
    hk.expand(b"sudoku-psk-c2s", &mut c2s)
        .expect("sudoku: hkdf expand failed");
    hk.expand(b"sudoku-psk-s2c", &mut s2c)
        .expect("sudoku: hkdf expand failed");
    (c2s, s2c)
}

pub fn derive_session_directional_bases(
    psk: &str,
    shared: &[u8],
    nonce: &[u8; KIP_NONCE_SIZE],
) -> Result<([u8; 32], [u8; 32]), String> {
    let sum = Sha256::digest(psk.as_bytes());
    let mut ikm = Vec::with_capacity(shared.len() + KIP_NONCE_SIZE);
    ikm.extend_from_slice(shared);
    ikm.extend_from_slice(nonce);

    let hk = Hkdf::<Sha256>::new(Some(&sum), &ikm);
    let mut c2s = [0u8; 32];
    let mut s2c = [0u8; 32];
    hk.expand(b"sudoku-session-c2s", &mut c2s)
        .map_err(|e| format!("hkdf expand c2s: {}", e))?;
    hk.expand(b"sudoku-session-s2c", &mut s2c)
        .map_err(|e| format!("hkdf expand s2c: {}", e))?;
    Ok((c2s, s2c))
}

pub fn x25519_shared_secret(priv_key: &[u8], peer_pub: &[u8]) -> Result<[u8; 32], String> {
    if priv_key.len() != 32 {
        return Err("invalid private key length".to_string());
    }
    if peer_pub.len() != 32 {
        return Err("parse peer pub: invalid public key length".to_string());
    }
    let mut sk_bytes = [0u8; 32];
    sk_bytes.copy_from_slice(priv_key);
    let mut pk_bytes = [0u8; 32];
    pk_bytes.copy_from_slice(peer_pub);

    let sk = StaticSecret::from(sk_bytes);
    let pk = PublicKey::from(pk_bytes);
    let shared = sk.diffie_hellman(&pk);
    if !shared.was_contributory() {
        return Err("ecdh: point at infinity".to_string());
    }
    Ok(*shared.as_bytes())
}

// --- Address Codec ---

fn split_host_port(addr: &str) -> Result<(&str, &str), String> {
    let last_colon = addr
        .rfind(':')
        .ok_or_else(|| format!("address {}: missing port in address", addr))?;
    if addr.starts_with('[') {
        let end_bracket = addr
            .find(']')
            .ok_or_else(|| format!("address {}: missing ']' in address", addr))?;
        if end_bracket + 1 != last_colon {
            return Err(format!("address {}: missing port in address", addr));
        }
        let host = &addr[1..end_bracket];
        let port = &addr[last_colon + 1..];
        if host.contains('[') || host.contains(']') || port.contains('[') || port.contains(']') {
            return Err(format!("address {}: unexpected '[' or ']'", addr));
        }
        Ok((host, port))
    } else {
        let host = &addr[..last_colon];
        let port = &addr[last_colon + 1..];
        if host.contains(':') {
            return Err(format!("address {}: too many colons in address", addr));
        }
        if host.contains('[') || host.contains(']') || port.contains('[') || port.contains(']') {
            return Err(format!("address {}: unexpected '[' or ']'", addr));
        }
        Ok((host, port))
    }
}

fn join_host_port(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{}]:{}", host, port)
    } else {
        format!("{}:{}", host, port)
    }
}

pub fn encode_address(raw_addr: &str) -> Result<Vec<u8>, String> {
    let (mut host, port_str) = split_host_port(raw_addr)?;
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid port: {:?}", port_str));
    }
    let port: u16 = port_str
        .parse::<u16>()
        .map_err(|e| format!("invalid port: {}", e))?;

    if let Some(i) = host.find('%') {
        host = &host[..i];
    }

    let mut buf = Vec::with_capacity(2 + host.len() + 2);
    if let Ok(ip) = host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                buf.push(0x01);
                buf.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    buf.push(0x01);
                    buf.extend_from_slice(&v4.octets());
                } else {
                    buf.push(0x04);
                    buf.extend_from_slice(&v6.octets());
                }
            }
        }
    } else {
        if host.len() > 255 {
            return Err("domain too long".to_string());
        }
        buf.push(0x03);
        buf.push(host.len() as u8);
        buf.extend_from_slice(host.as_bytes());
    }
    buf.extend_from_slice(&port.to_be_bytes());
    Ok(buf)
}

pub fn decode_address_bytes(wire: &[u8]) -> Result<String, String> {
    if wire.is_empty() {
        return Err("unexpected EOF".to_string());
    }
    match wire[0] {
        0x01 => {
            if wire.len() < 7 {
                return Err("unexpected EOF".to_string());
            }
            let ip = Ipv4Addr::new(wire[1], wire[2], wire[3], wire[4]);
            let port = u16::from_be_bytes([wire[5], wire[6]]);
            Ok(join_host_port(&ip.to_string(), port))
        }
        0x04 => {
            if wire.len() < 19 {
                return Err("unexpected EOF".to_string());
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&wire[1..17]);
            let v6 = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([wire[17], wire[18]]);
            let host_str = if let Some(v4) = v6.to_ipv4_mapped() {
                v4.to_string()
            } else {
                v6.to_string()
            };
            Ok(join_host_port(&host_str, port))
        }
        0x03 => {
            if wire.len() < 2 {
                return Err("unexpected EOF".to_string());
            }
            let l = wire[1] as usize;
            if wire.len() < 2 + l + 2 {
                return Err("unexpected EOF".to_string());
            }
            let host = String::from_utf8_lossy(&wire[2..2 + l]);
            let port = u16::from_be_bytes([wire[2 + l], wire[2 + l + 1]]);
            Ok(join_host_port(&host, port))
        }
        other => Err(format!("unknown address type: {}", other)),
    }
}

// --- Handshake Replay Protector ---

pub struct NonceSet {
    m: HashMap<[u8; KIP_NONCE_SIZE], i128>,
    max_entries: usize,
    last_prune_ns: Option<i128>,
}

impl NonceSet {
    pub fn new(max_entries: usize) -> Self {
        let cap = if max_entries == 0 { 4096 } else { max_entries };
        Self {
            m: HashMap::new(),
            max_entries: cap,
            last_prune_ns: None,
        }
    }

    pub fn allow(&mut self, nonce: [u8; KIP_NONCE_SIZE], now_ns: i128, mut ttl_ns: i128) -> bool {
        if ttl_ns <= 0 {
            ttl_ns = 60_000_000_000;
        }
        let need_prune = match self.last_prune_ns {
            None => true,
            Some(lp) => now_ns.saturating_sub(lp) > ttl_ns / 2 || self.m.len() > self.max_entries,
        };
        if need_prune {
            self.m.retain(|_, exp| now_ns < *exp);
            self.last_prune_ns = Some(now_ns);
            while self.m.len() > self.max_entries {
                if let Some(&k) = self.m.keys().next() {
                    self.m.remove(&k);
                } else {
                    break;
                }
            }
        }
        if let Some(&exp) = self.m.get(&nonce) {
            if now_ns < exp {
                return false;
            }
        }
        self.m.insert(nonce, now_ns.saturating_add(ttl_ns));
        true
    }
}

pub struct HandshakeReplayProtector {
    users: Mutex<HashMap<String, Arc<Mutex<NonceSet>>>>,
}

impl Default for HandshakeReplayProtector {
    fn default() -> Self {
        Self::new()
    }
}

impl HandshakeReplayProtector {
    pub fn new() -> Self {
        Self {
            users: Mutex::new(HashMap::new()),
        }
    }

    pub fn allow(
        &self,
        user_hash: &str,
        nonce: [u8; KIP_NONCE_SIZE],
        now_ns: i128,
        ttl_ns: i128,
    ) -> bool {
        let key = if user_hash.is_empty() { "_" } else { user_hash };
        let set = {
            let mut map = self.users.lock().unwrap_or_else(|e| e.into_inner());
            map.entry(key.to_string())
                .or_insert_with(|| Arc::new(Mutex::new(NonceSet::new(4096))))
                .clone()
        };
        let mut guard = set.lock().unwrap_or_else(|e| e.into_inner());
        guard.allow(nonce, now_ns, ttl_ns)
    }
}

static GLOBAL_REPLAY: OnceLock<HandshakeReplayProtector> = OnceLock::new();

pub fn global_replay_allow(
    user_hash: &str,
    nonce: [u8; KIP_NONCE_SIZE],
    now_ns: i128,
    ttl_ns: i128,
) -> bool {
    GLOBAL_REPLAY
        .get_or_init(HandshakeReplayProtector::new)
        .allow(user_hash, nonce, now_ns, ttl_ns)
}
