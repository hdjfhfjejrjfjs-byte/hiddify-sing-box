//! Hiddify app X25519 key pair, `henc://` sealed configs, and envelopes
//! (`hiddify/secret/{secret,envelope}.go` `362eea1f6` + `schema/h_sensitive.go` `448465685` parity).

use std::io::{Read, Write};

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD_NO_PAD as B64_STD_RAW, URL_SAFE_NO_PAD as B64_URL_RAW};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use hkdf::Hkdf;
use parking_lot::RwLock;
use rand::RngCore;
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};

pub const FULL_PREFIX: &str = "henc://";
pub const LEGACY_PREFIX: &str = "hiddify-enc:";

const HEADER_VERSION: u8 = 2;
const FLAG_PASSWORD: u8 = 1;
const COMP_MASK: u8 = 3 << 1;
const COMP_DEFLATE: u8 = 1 << 1;
const COMP_BROTLI: u8 = 2 << 1;
const FLAG_ENVELOPE: u8 = 1 << 3;

const CONTENT_KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const WRAPPED_KEY_LEN: usize = CONTENT_KEY_LEN + TAG_LEN;
const ARGON_SALT_LEN: usize = 16;
const ARGON_TIME: u32 = 2;
const ARGON_MEMORY_KIB: u32 = 19 * 1024;
const ARGON_THREADS: u32 = 1;

const CONTENT_KEY_INFO: &[u8] = b"hiddify-secret-2 content";
const PASSWORD_WRAP_AAD: &[u8] = b"hiddify-secret-2 password";
const ENVELOPE_KEY_INFO: &[u8] = b"hiddify-secret-2 envelope";
const ENVELOPE_KIND_TEXT: u8 = 0;
const ENVELOPE_KIND_SEAL: u8 = 1;

pub const MAX_SEALED_SIZE: usize = 16 << 20;
pub const HEADER_LEN: usize = 1 + 32;
pub const HEADER_WITH_PASSWORD_LEN: usize = HEADER_LEN + ARGON_SALT_LEN + WRAPPED_KEY_LEN;
const ENVELOPE_HEADER_LEN: usize = HEADER_LEN + ARGON_SALT_LEN;
const MIN_ENVELOPE_CHARS: usize = (HEADER_LEN + 1 + TAG_LEN) * 4 / 3;

/// Official public key belonging to Hiddify's CI secret `HIDDIFY_PRIVATE_KEY`.
pub const OFFICIAL_PUBLIC_KEY: &str = "hQ3aUxJdYlsau3PhwivfDoGTV0ZAKgRo6-OBI67Q_hg";

/// JSON field names marked `x-sensitive: true` in `schema/h_sensitive.go` (`448465685`).
pub const SENSITIVE_FIELDS: &[&str] = &[
    "address",
    "auth_token",
    "certificate",
    "certificate_path",
    "certificate_public_key_sha256",
    "certificate_sha256",
    "client_certificate",
    "client_certificate_path",
    "client_key",
    "client_key_path",
    "cookie",
    "derp_servers",
    "extra_headers",
    "fallback_address",
    "handshake",
    "header_protection_key",
    "headers",
    "host",
    "host_key",
    "key",
    "key_path",
    "license",
    "local_address",
    "obfs_host",
    "password",
    "path",
    "path_root",
    "peer_address",
    "peer_address_ipv6",
    "peer_public_key",
    "pin",
    "pinned_certchain_sha256",
    "pre_shared_key",
    "preshared_key",
    "private_key",
    "private_key_passphrase",
    "psk",
    "public_key",
    "remote",
    "reserved",
    "secret",
    "server",
    "server_name",
    "server_public_key",
    "server_url",
    "servers",
    "service_name",
    "short_id",
    "static_key",
    "static_key_path",
    "token",
    "user",
    "userkey",
    "username",
    "uuid",
];

pub fn is_sensitive_field(name: &str) -> bool {
    SENSITIVE_FIELDS.binary_search(&name).is_ok()
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SecretError {
    #[error("this build of Hiddify cannot open encrypted configs; use an official build")]
    NoPrivateKey,
    #[error("the decryption password is wrong, or this config cannot be decrypted")]
    WrongPassword,
    #[error("the encrypted config is damaged")]
    Corrupt,
    #[error("this text needs its opening password, or the password is wrong")]
    NeedOpeningPassword,
    #[error("bad public key: {0}")]
    BadPublicKey(String),
}

struct AppKeyPair {
    private_key: String,
    public_key: String,
}

static APP_KEYS: std::sync::LazyLock<RwLock<AppKeyPair>> = std::sync::LazyLock::new(|| {
    let env_priv = option_env!("HIDDIFY_PRIVATE_KEY").unwrap_or("").trim().to_string();
    let env_pub = option_env!("HIDDIFY_PUBLIC_KEY").unwrap_or("").trim().to_string();
    let derived_pub = if !env_pub.is_empty() {
        env_pub
    } else if let Ok(Some(priv_key)) = decode_private_key(&env_priv) {
        encode_b64(PublicKey::from(&priv_key).as_bytes())
    } else {
        OFFICIAL_PUBLIC_KEY.to_string()
    };
    RwLock::new(AppKeyPair {
        private_key: env_priv,
        public_key: derived_pub,
    })
});

pub fn public_key() -> String {
    APP_KEYS.read().public_key.clone()
}

pub fn can_open() -> bool {
    app_private_key().ok().flatten().is_some()
}

/// Overrides the runtime app key pair (used by tests or dynamic build key injection).
pub fn set_app_key_pair(private: impl Into<String>, public: impl Into<String>) -> (String, String) {
    let mut g = APP_KEYS.write();
    let old = (g.private_key.clone(), g.public_key.clone());
    g.private_key = private.into();
    g.public_key = public.into();
    old
}

fn decode_private_key(encoded: &str) -> Result<Option<StaticSecret>, SecretError> {
    if encoded.is_empty() {
        return Ok(None);
    }
    let raw = decode_b64(encoded).map_err(|_| SecretError::Corrupt)?;
    let arr: [u8; 32] = raw.try_into().map_err(|_| SecretError::Corrupt)?;
    Ok(Some(StaticSecret::from(arr)))
}

fn app_private_key() -> Result<Option<StaticSecret>, SecretError> {
    let priv_str = APP_KEYS.read().private_key.clone();
    decode_private_key(&priv_str)
}

pub fn encode_b64(data: &[u8]) -> String {
    B64_URL_RAW.encode(data)
}

pub fn decode_b64(s: &str) -> Result<Vec<u8>, base64::DecodeError> {
    let trimmed = s.trim().trim_end_matches('=');
    B64_URL_RAW
        .decode(trimmed)
        .or_else(|_| B64_STD_RAW.decode(trimmed))
}

pub fn cut_prefix(value: &str) -> (&str, bool) {
    let v = value.trim();
    if let Some(rest) = v.strip_prefix(FULL_PREFIX) {
        return (rest, true);
    }
    if let Some(rest) = v.strip_prefix(LEGACY_PREFIX) {
        return (rest, true);
    }
    (v, false)
}

pub fn is_sealed(value: &str) -> bool {
    cut_prefix(value).1
}

pub fn generate_key_pair() -> (String, String) {
    let mut raw = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut raw);
    let priv_key = StaticSecret::from(raw);
    let pub_key = PublicKey::from(&priv_key);
    (encode_b64(&priv_key.to_bytes()), encode_b64(pub_key.as_bytes()))
}

#[derive(Debug, Clone)]
pub struct ContentKey {
    pub content: [u8; CONTENT_KEY_LEN],
    pub header: String,
}

fn parse_public_key(public_key_str: &str) -> Result<(PublicKey, [u8; 32]), SecretError> {
    let effective = if public_key_str.is_empty() {
        public_key()
    } else {
        public_key_str.to_string()
    };
    let raw = decode_b64(&effective).map_err(|e| SecretError::BadPublicKey(e.to_string()))?;
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| SecretError::BadPublicKey("expected 32-byte X25519 public key".into()))?;
    Ok((PublicKey::from(arr), arr))
}

fn derive_content_key(
    priv_key: &StaticSecret,
    pub_key: &PublicKey,
    eph_pub: &[u8; 32],
    app_pub: &[u8; 32],
) -> Result<[u8; CONTENT_KEY_LEN], SecretError> {
    let shared = priv_key.diffie_hellman(pub_key);
    let mut salt = Vec::with_capacity(64);
    salt.extend_from_slice(eph_pub);
    salt.extend_from_slice(app_pub);
    let hk = Hkdf::<Sha256>::new(Some(&salt), shared.as_bytes());
    let mut okm = [0u8; CONTENT_KEY_LEN];
    hk.expand(CONTENT_KEY_INFO, &mut okm)
        .map_err(|_| SecretError::Corrupt)?;
    Ok(okm)
}

fn derive_password_key(password: &str, salt: &[u8]) -> [u8; CONTENT_KEY_LEN] {
    let params = Params::new(ARGON_MEMORY_KIB, ARGON_TIME, ARGON_THREADS, Some(CONTENT_KEY_LEN))
        .expect("valid argon2id params");
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; CONTENT_KEY_LEN];
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut out)
        .expect("argon2id derivation");
    out
}

fn derive_envelope_key(
    priv_key: &StaticSecret,
    pub_key: &PublicKey,
    eph_pub: &[u8; 32],
    app_pub: &[u8; 32],
    password: &str,
    salt: &[u8],
) -> Result<[u8; CONTENT_KEY_LEN], SecretError> {
    let shared = priv_key.diffie_hellman(pub_key);
    let mut ikm = Vec::with_capacity(64);
    ikm.extend_from_slice(shared.as_bytes());
    if !password.is_empty() {
        ikm.extend_from_slice(&derive_password_key(password, salt));
    }
    let mut hkdf_salt = Vec::with_capacity(64);
    hkdf_salt.extend_from_slice(eph_pub);
    hkdf_salt.extend_from_slice(app_pub);
    let hk = Hkdf::<Sha256>::new(Some(&hkdf_salt), &ikm);
    let mut okm = [0u8; CONTENT_KEY_LEN];
    hk.expand(ENVELOPE_KEY_INFO, &mut okm)
        .map_err(|_| SecretError::Corrupt)?;
    Ok(okm)
}

fn seal_zero_nonce(key: &[u8; 32], plain: &[u8], aad: &[u8]) -> Result<Vec<u8>, SecretError> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce = Nonce::from_slice(&[0u8; NONCE_LEN]);
    cipher
        .encrypt(nonce, Payload { msg: plain, aad })
        .map_err(|_| SecretError::Corrupt)
}

fn open_zero_nonce(key: &[u8; 32], ct: &[u8], aad: &[u8]) -> Result<Vec<u8>, SecretError> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce = Nonce::from_slice(&[0u8; NONCE_LEN]);
    cipher
        .decrypt(nonce, Payload { msg: ct, aad })
        .map_err(|_| SecretError::Corrupt)
}

pub fn seal_random(key: &[u8; 32], plain: &[u8]) -> Result<Vec<u8>, SecretError> {
    seal_random_aad(key, plain, &[])
}

pub fn open_random(key: &[u8; 32], data: &[u8]) -> Result<Vec<u8>, SecretError> {
    open_random_aad(key, data, &[])
}

fn seal_random_aad(key: &[u8; 32], plain: &[u8], aad: &[u8]) -> Result<Vec<u8>, SecretError> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(nonce, Payload { msg: plain, aad })
        .map_err(|_| SecretError::Corrupt)?;
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn open_random_aad(key: &[u8; 32], data: &[u8], aad: &[u8]) -> Result<Vec<u8>, SecretError> {
    if data.len() < NONCE_LEN + TAG_LEN {
        return Err(SecretError::Corrupt);
    }
    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce = Nonce::from_slice(&data[..NONCE_LEN]);
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: &data[NONCE_LEN..],
                aad,
            },
        )
        .map_err(|_| SecretError::Corrupt)
}

fn compress_best(content: &[u8]) -> (Vec<u8>, u8) {
    let mut best = content.to_vec();
    let mut comp = 0u8;

    let mut def = DeflateEncoder::new(Vec::new(), Compression::best());
    if def.write_all(content).is_ok() {
        if let Ok(d) = def.finish() {
            if d.len() < best.len() {
                best = d;
                comp = COMP_DEFLATE;
            }
        }
    }

    let mut br = Vec::new();
    {
        let mut w = brotli::CompressorWriter::new(&mut br, 4096, 11, 22);
        if w.write_all(content).is_ok() && w.flush().is_ok() {
            drop(w);
            if br.len() < best.len() {
                best = br;
                comp = COMP_BROTLI;
            }
        }
    }

    (best, comp)
}

fn decompress_checked(body: &[u8], comp: u8) -> Result<Vec<u8>, SecretError> {
    if comp == 0 {
        if body.len() > MAX_SEALED_SIZE {
            return Err(SecretError::Corrupt);
        }
        return Ok(body.to_vec());
    }
    let mut out = Vec::new();
    match comp {
        COMP_DEFLATE => {
            let mut dec = DeflateDecoder::new(body).take((MAX_SEALED_SIZE + 1) as u64);
            dec.read_to_end(&mut out)
                .map_err(|_| SecretError::Corrupt)?;
        }
        COMP_BROTLI => {
            let mut dec = brotli::Decompressor::new(body, 4096).take((MAX_SEALED_SIZE + 1) as u64);
            dec.read_to_end(&mut out)
                .map_err(|_| SecretError::Corrupt)?;
        }
        _ => return Err(SecretError::Corrupt),
    }
    if out.len() > MAX_SEALED_SIZE {
        return Err(SecretError::Corrupt);
    }
    Ok(out)
}

pub fn new_key(public_key_str: &str, password: &str) -> Result<ContentKey, SecretError> {
    let (pub_key, pub_raw) = parse_public_key(public_key_str)?;
    let mut eph_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut eph_bytes);
    let eph = StaticSecret::from(eph_bytes);
    let eph_pub = PublicKey::from(&eph);
    let k = derive_content_key(&eph, &pub_key, eph_pub.as_bytes(), &pub_raw)?;

    let mut h = Vec::with_capacity(if password.is_empty() {
        HEADER_LEN
    } else {
        HEADER_WITH_PASSWORD_LEN
    });
    h.push(HEADER_VERSION << 4);
    h.extend_from_slice(eph_pub.as_bytes());
    if !password.is_empty() {
        h[0] |= FLAG_PASSWORD;
        let mut salt = [0u8; ARGON_SALT_LEN];
        rand::thread_rng().fill_bytes(&mut salt);
        h.extend_from_slice(&salt);
        let pw_key = derive_password_key(password, &salt);
        let wrapped = seal_zero_nonce(&pw_key, &k, PASSWORD_WRAP_AAD)?;
        h.extend_from_slice(&wrapped);
    }
    Ok(ContentKey {
        content: k,
        header: encode_b64(&h),
    })
}

pub fn open_header(header: &str, password: &str) -> Result<[u8; CONTENT_KEY_LEN], SecretError> {
    let h = decode_b64(header).map_err(|_| SecretError::Corrupt)?;
    open_header_bytes(&h, password)
}

pub fn has_password(header: &str) -> bool {
    decode_b64(header)
        .ok()
        .is_some_and(|h| !h.is_empty() && (h[0] & FLAG_PASSWORD) != 0)
}

fn open_header_bytes(h: &[u8], password: &str) -> Result<[u8; CONTENT_KEY_LEN], SecretError> {
    if h.len() < HEADER_LEN || (h[0] >> 4) != HEADER_VERSION {
        return Err(SecretError::Corrupt);
    }
    let has_pw = (h[0] & FLAG_PASSWORD) != 0;
    if (has_pw && h.len() != HEADER_WITH_PASSWORD_LEN) || (!has_pw && h.len() != HEADER_LEN) {
        return Err(SecretError::Corrupt);
    }
    if !password.is_empty() {
        if !has_pw {
            return Err(SecretError::WrongPassword);
        }
        let salt = &h[HEADER_LEN..HEADER_LEN + ARGON_SALT_LEN];
        let wrapped = &h[HEADER_LEN + ARGON_SALT_LEN..];
        let pw_key = derive_password_key(password, salt);
        let k = open_zero_nonce(&pw_key, wrapped, PASSWORD_WRAP_AAD)
            .map_err(|_| SecretError::WrongPassword)?;
        return k.try_into().map_err(|_| SecretError::Corrupt);
    }
    let priv_key = app_private_key()?.ok_or(SecretError::NoPrivateKey)?;
    let eph_raw: [u8; 32] = h[1..HEADER_LEN]
        .try_into()
        .map_err(|_| SecretError::Corrupt)?;
    let eph = PublicKey::from(eph_raw);
    let app_pub = PublicKey::from(&priv_key);
    derive_content_key(&priv_key, &eph, &eph_raw, app_pub.as_bytes())
}

pub fn seal(public_key_str: &str, password: &str, plaintext: &[u8]) -> Result<String, SecretError> {
    let key = new_key(public_key_str, password)?;
    let mut h = decode_b64(&key.header).map_err(|_| SecretError::Corrupt)?;
    let (body, comp) = compress_best(plaintext);
    h[0] |= comp;
    let sealed = seal_random_aad(&key.content, &body, &h)?;
    let mut full = Vec::with_capacity(h.len() + sealed.len());
    full.extend_from_slice(&h);
    full.extend_from_slice(&sealed);
    Ok(format!("{FULL_PREFIX}{}", encode_b64(&full)))
}

pub fn open(value: &str, password: &str) -> Result<Vec<u8>, SecretError> {
    let (rest, _) = cut_prefix(value);
    let raw = decode_b64(rest).map_err(|_| SecretError::Corrupt)?;
    open_bytes(&raw, password)
}

pub fn open_bytes(raw: &[u8], password: &str) -> Result<Vec<u8>, SecretError> {
    if raw.len() < HEADER_LEN {
        return Err(SecretError::Corrupt);
    }
    if (raw[0] & FLAG_ENVELOPE) != 0 {
        return Err(SecretError::NeedOpeningPassword);
    }
    let header_len = if (raw[0] & FLAG_PASSWORD) != 0 {
        HEADER_WITH_PASSWORD_LEN
    } else {
        HEADER_LEN
    };
    if raw.len() < header_len {
        return Err(SecretError::Corrupt);
    }
    let h = &raw[..header_len];
    let mut key_header = Vec::with_capacity(header_len);
    key_header.push(h[0] & !COMP_MASK);
    key_header.extend_from_slice(&h[1..]);
    let k = open_header_bytes(&key_header, password)?;
    let body = open_random_aad(&k, &raw[header_len..], h).map_err(|_| {
        if password.is_empty() {
            SecretError::NoPrivateKey
        } else {
            SecretError::Corrupt
        }
    })?;
    decompress_checked(&body, h[0] & COMP_MASK)
}

pub fn try_decrypt(value: &str) -> Option<Vec<u8>> {
    if !is_sealed(value) {
        return None;
    }
    open(value, "").ok()
}

fn sealed_bytes(s: &str) -> Option<Vec<u8>> {
    let (rest, ok) = cut_prefix(s);
    if !ok {
        return None;
    }
    let raw = decode_b64(rest).ok()?;
    if raw.is_empty() || encode_b64(&raw) != rest {
        return None;
    }
    Some(raw)
}

pub fn seal_envelope(
    public_key_str: &str,
    password: &str,
    plaintext: &[u8],
) -> Result<String, SecretError> {
    let (pub_key, pub_raw) = parse_public_key(public_key_str)?;
    let mut eph_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut eph_bytes);
    let eph = StaticSecret::from(eph_bytes);
    let eph_pub = PublicKey::from(&eph);

    let mut salt = Vec::new();
    if !password.is_empty() {
        let mut s = [0u8; ARGON_SALT_LEN];
        rand::thread_rng().fill_bytes(&mut s);
        salt.extend_from_slice(&s);
    }
    let k = derive_envelope_key(&eph, &pub_key, eph_pub.as_bytes(), &pub_raw, password, &salt)?;

    let mut payload = Vec::new();
    if let Ok(text) = std::str::from_utf8(plaintext) {
        if let Some(raw) = sealed_bytes(text.trim()) {
            payload.push(ENVELOPE_KIND_SEAL);
            payload.extend_from_slice(&raw);
        }
    }
    if payload.is_empty() {
        payload.push(ENVELOPE_KIND_TEXT);
        payload.extend_from_slice(plaintext);
    }

    let (body, comp) = compress_best(&payload);
    let mut h = Vec::with_capacity(HEADER_LEN + salt.len());
    let mut flags = (HEADER_VERSION << 4) | FLAG_ENVELOPE | comp;
    if !password.is_empty() {
        flags |= FLAG_PASSWORD;
    }
    h.push(flags);
    h.extend_from_slice(eph_pub.as_bytes());
    h.extend_from_slice(&salt);

    let ct = seal_zero_nonce(&k, &body, &h)?;
    let mut full = Vec::with_capacity(h.len() + ct.len());
    full.extend_from_slice(&h);
    full.extend_from_slice(&ct);
    Ok(encode_b64(&full))
}

pub fn is_envelope(value: &str) -> bool {
    let (v, _) = cut_prefix(value);
    if v.len() < MIN_ENVELOPE_CHARS
        || !v
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return false;
    }
    decode_b64(&v[..4]).ok().is_some_and(|raw| {
        !raw.is_empty() && (raw[0] >> 4) == HEADER_VERSION && (raw[0] & FLAG_ENVELOPE) != 0
    })
}

fn envelope_bytes(value: &str) -> Result<Vec<u8>, SecretError> {
    let (rest, _) = cut_prefix(value);
    let raw = decode_b64(rest).map_err(|_| SecretError::Corrupt)?;
    if raw.len() < HEADER_LEN || (raw[0] >> 4) != HEADER_VERSION || (raw[0] & FLAG_ENVELOPE) == 0 {
        return Err(SecretError::Corrupt);
    }
    Ok(raw)
}

pub fn envelope_needs_password(value: &str) -> bool {
    envelope_bytes(value)
        .ok()
        .is_some_and(|raw| (raw[0] & FLAG_PASSWORD) != 0)
}

pub fn open_envelope(value: &str, password: &str) -> Result<Vec<u8>, SecretError> {
    let raw = envelope_bytes(value)?;
    let (header_len, effective_pw) = if (raw[0] & FLAG_PASSWORD) != 0 {
        if password.is_empty() {
            return Err(SecretError::NeedOpeningPassword);
        }
        (ENVELOPE_HEADER_LEN, password)
    } else {
        (HEADER_LEN, "")
    };
    if raw.len() < header_len {
        return Err(SecretError::Corrupt);
    }
    let priv_key = app_private_key()?.ok_or(SecretError::NoPrivateKey)?;
    let h = &raw[..header_len];
    let eph_raw: [u8; 32] = h[1..HEADER_LEN]
        .try_into()
        .map_err(|_| SecretError::Corrupt)?;
    let eph = PublicKey::from(eph_raw);
    let app_pub = PublicKey::from(&priv_key);
    let k = derive_envelope_key(
        &priv_key,
        &eph,
        &eph_raw,
        app_pub.as_bytes(),
        effective_pw,
        &h[HEADER_LEN..],
    )?;
    let body = open_zero_nonce(&k, &raw[header_len..], h).map_err(|_| {
        if effective_pw.is_empty() {
            SecretError::NoPrivateKey
        } else {
            SecretError::NeedOpeningPassword
        }
    })?;
    let payload = decompress_checked(&body, h[0] & COMP_MASK)?;
    if payload.is_empty() {
        return Err(SecretError::Corrupt);
    }
    match payload[0] {
        ENVELOPE_KIND_TEXT => Ok(payload[1..].to_vec()),
        ENVELOPE_KIND_SEAL => Ok(format!("{FULL_PREFIX}{}", encode_b64(&payload[1..])).into_bytes()),
        _ => Err(SecretError::Corrupt),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_seal_open_and_envelope_roundtrip() {
        let (priv_k, pub_k) = generate_key_pair();
        let old = set_app_key_pair(&priv_k, &pub_k);

        let plain = b"{\"outbounds\":[{\"type\":\"vless\",\"server\":\"example.com\"}]}";
        let sealed = seal("", "my-pass", plain).expect("seal");
        assert!(sealed.starts_with(FULL_PREFIX));
        assert!(is_sealed(&sealed));
        assert_eq!(open(&sealed, "").expect("open with app key"), plain);
        assert_eq!(open(&sealed, "my-pass").expect("open with password"), plain);
        assert_eq!(open(&sealed, "wrong"), Err(SecretError::WrongPassword));

        // Legacy prefix still accepted
        let legacy = format!("{LEGACY_PREFIX}{}", sealed.strip_prefix(FULL_PREFIX).unwrap());
        assert_eq!(open(&legacy, "").expect("open legacy"), plain);

        // Envelope wrapping sealed text (kind 1) with opening password
        let env = seal_envelope("", "open-pw", sealed.as_bytes()).expect("seal_envelope");
        assert!(is_envelope(&env));
        assert!(envelope_needs_password(&env));
        assert_eq!(open_envelope(&env, ""), Err(SecretError::NeedOpeningPassword));
        assert_eq!(
            open_envelope(&env, "bad"),
            Err(SecretError::NeedOpeningPassword)
        );
        let unwrapped = open_envelope(&env, "open-pw").expect("open_envelope");
        assert_eq!(unwrapped, sealed.as_bytes());

        // Sensitive fields sorted & lookup works
        assert!(is_sensitive_field("server"));
        assert!(is_sensitive_field("private_key"));
        assert!(is_sensitive_field("pinned_certchain_sha256"));
        assert!(!is_sensitive_field("alpn"));

        set_app_key_pair(old.0, old.1);
    }
}
