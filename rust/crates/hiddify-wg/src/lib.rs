pub mod allowedips;
pub mod awg_tags;
pub mod batch;
pub mod cookie;
pub mod noise;
pub mod noise_kdf;
pub mod obf;
pub mod ratelimiter;
pub mod replay;
pub mod tai64n;
pub mod transport;

use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Aes128;
use aes_gcm::aead::AeadInPlace;
use aes_gcm::Aes128Gcm;
use blake2::digest::Mac;
use blake2::{Blake2s256, Blake2sMac, Digest};
use chacha20poly1305::ChaCha20Poly1305;
use getrandom::getrandom;
use hkdf::Hkdf;
use hmac::SimpleHmac;
use rand_core::OsRng;
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};

type Blake2sMac128 = Blake2sMac<blake2::digest::consts::U16>;
type HmacBlake2s = SimpleHmac<Blake2s256>;

pub const WG_SENDER_INDEX: u32 = 28;
pub const WG_NOISE_PROTOCOL_NAME: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
pub const WG_NOISE_PROLOGUE: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
pub const WG_MAC1_LABEL: &[u8] = b"mac1----";
pub const TAI64N_BASE: u64 = 4_611_686_018_427_387_914;

pub const QUIC_MIN_INITIAL_SIZE: usize = 1200;
pub const QUIC_PACKET_NUMBER_LEN: usize = 4;
pub const DEFAULT_QUIC_SERVER_NAME: &str = "www.google.com";

pub const QUIC_V1_INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c,
    0xad, 0xcc, 0xbb, 0x7f, 0x0a,
];

const ALPHANUMERIC: &[u8; 62] =
    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const DIGITS: &[u8; 10] = b"0123456789";

fn mix_hash(h: &mut [u8; 32], data: &[u8]) {
    let mut hasher = Blake2s256::new();
    hasher.update(&*h);
    hasher.update(data);
    *h = hasher.finalize().into();
}

fn hkdf_blake2s_2(ck: &[u8; 32], ikm: &[u8]) -> ([u8; 32], [u8; 32]) {
    let mut extract = <HmacBlake2s as Mac>::new_from_slice(ck).expect("32B HMAC key");
    extract.update(ikm);
    let temp_key: [u8; 32] = extract.finalize().into_bytes().into();

    let mut m1 = <HmacBlake2s as Mac>::new_from_slice(&temp_key).expect("32B HMAC key");
    m1.update(&[0x01]);
    let out1: [u8; 32] = m1.finalize().into_bytes().into();

    let mut m2 = <HmacBlake2s as Mac>::new_from_slice(&temp_key).expect("32B HMAC key");
    m2.update(&out1);
    m2.update(&[0x02]);
    let out2: [u8; 32] = m2.finalize().into_bytes().into();

    (out1, out2)
}

fn hkdf_blake2s_3(ck: &[u8; 32], ikm: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let mut extract = <HmacBlake2s as Mac>::new_from_slice(ck).expect("32B HMAC key");
    extract.update(ikm);
    let temp_key: [u8; 32] = extract.finalize().into_bytes().into();

    let mut m1 = <HmacBlake2s as Mac>::new_from_slice(&temp_key).expect("32B HMAC key");
    m1.update(&[0x01]);
    let out1: [u8; 32] = m1.finalize().into_bytes().into();

    let mut m2 = <HmacBlake2s as Mac>::new_from_slice(&temp_key).expect("32B HMAC key");
    m2.update(&out1);
    m2.update(&[0x02]);
    let out2: [u8; 32] = m2.finalize().into_bytes().into();

    let mut m3 = <HmacBlake2s as Mac>::new_from_slice(&temp_key).expect("32B HMAC key");
    m3.update(&out2);
    m3.update(&[0x03]);
    let out3: [u8; 32] = m3.finalize().into_bytes().into();

    (out1, out2, out3)
}

fn x25519_dh(priv_bytes: &[u8; 32], pub_bytes: &[u8; 32]) -> Result<[u8; 32], String> {
    let secret = StaticSecret::from(*priv_bytes);
    let public = PublicKey::from(*pub_bytes);
    let shared = secret.diffie_hellman(&public);
    if !shared.was_contributory() {
        return Err("non-contributory X25519 shared secret".to_string());
    }
    Ok(shared.to_bytes())
}

pub fn wg_derive_public_key(private_key: &[u8]) -> Result<[u8; 32], String> {
    let priv_arr: [u8; 32] = private_key
        .try_into()
        .map_err(|_| "WARP scanner: invalid private key".to_string())?;
    let secret = StaticSecret::from(priv_arr);
    let public = PublicKey::from(&secret);
    Ok(public.to_bytes())
}

/// Stateful WireGuard Noise_IKpsk2 initiator handshake state for endpoint probing.
pub struct WgProbeState {
    ck: [u8; 32],
    h: [u8; 32],
    static_priv: [u8; 32],
    ephemeral_priv: [u8; 32],
}

impl WgProbeState {
    /// Builds a 148-byte WireGuard Type 1 Handshake Initiation packet with `sender_index = 28`
    /// and keyed `BLAKE2s-128` `mac1`, returning `(state, packet)`.
    pub fn initiate(
        static_priv: &[u8; 32],
        static_pub: &[u8; 32],
        peer_pub: &[u8; 32],
        now_unix: i64,
        now_nanos: u32,
    ) -> Result<(Self, [u8; 148]), String> {
        let eph_secret = StaticSecret::random_from_rng(OsRng);
        let eph_pub = PublicKey::from(&eph_secret);
        let eph_priv_bytes = eph_secret.to_bytes();
        let eph_pub_bytes = eph_pub.to_bytes();

        Self::initiate_with_ephemeral(
            static_priv,
            static_pub,
            peer_pub,
            &eph_priv_bytes,
            &eph_pub_bytes,
            now_unix,
            now_nanos,
        )
    }

    pub fn initiate_with_ephemeral(
        static_priv: &[u8; 32],
        static_pub: &[u8; 32],
        peer_pub: &[u8; 32],
        eph_priv: &[u8; 32],
        eph_pub: &[u8; 32],
        now_unix: i64,
        now_nanos: u32,
    ) -> Result<(Self, [u8; 148]), String> {
        // Protocol name is 37 bytes (> 32), so ck = h = BLAKE2s-256(protocol_name).
        let mut ck: [u8; 32] = Blake2s256::digest(WG_NOISE_PROTOCOL_NAME).into();
        let mut h = ck;

        // MixHash(Prologue)
        mix_hash(&mut h, WG_NOISE_PROLOGUE);
        // Pre-message <- s: MixHash(peer_static)
        mix_hash(&mut h, peer_pub);

        // Message 1: -> e, es, s, ss
        // Token `e` in a PSK handshake: MixHash(e.pub) AND MixKey(e.pub)
        mix_hash(&mut h, eph_pub);
        let (next_ck, _) = hkdf_blake2s_2(&ck, eph_pub);
        ck = next_ck;

        // Token `es`: DH(e, rs)
        let es = x25519_dh(eph_priv, peer_pub)?;
        let (next_ck, k_es) = hkdf_blake2s_2(&ck, &es);
        ck = next_ck;

        // Token `s`: EncryptAndHash(s.pub) with nonce 0
        let mut enc_static = Vec::with_capacity(48);
        enc_static.extend_from_slice(static_pub);
        let cipher_s = ChaCha20Poly1305::new((&k_es).into());
        cipher_s
            .encrypt_in_place(&[0u8; 12].into(), &h, &mut enc_static)
            .map_err(|_| "encrypt static key failed".to_string())?;
        mix_hash(&mut h, &enc_static);

        // Token `ss`: DH(s, rs)
        let ss = x25519_dh(static_priv, peer_pub)?;
        let (next_ck, k_ss) = hkdf_blake2s_2(&ck, &ss);
        ck = next_ck;

        // Payload: 12-byte TAI64N timestamp encrypted with nonce 0
        let mut tai64n = [0u8; 12];
        let secs = TAI64N_BASE.wrapping_add(now_unix as u64);
        tai64n[0..8].copy_from_slice(&secs.to_be_bytes());
        tai64n[8..12].copy_from_slice(&now_nanos.to_be_bytes());

        let mut enc_timestamp = Vec::with_capacity(28);
        enc_timestamp.extend_from_slice(&tai64n);
        let cipher_ts = ChaCha20Poly1305::new((&k_ss).into());
        cipher_ts
            .encrypt_in_place(&[0u8; 12].into(), &h, &mut enc_timestamp)
            .map_err(|_| "encrypt timestamp failed".to_string())?;
        mix_hash(&mut h, &enc_timestamp);

        // Assemble 148-byte Type 1 packet:
        // [0..4]   = [1, 0, 0, 0]
        // [4..8]   = sender_index (LE u32 = 28)
        // [8..40]  = eph_pub (32B)
        // [40..88] = enc_static (48B)
        // [88..116]= enc_timestamp (28B)
        // [116..132] = mac1 (16B keyed BLAKE2s-128 over [0..116])
        // [132..148] = mac2 (16B zeros)
        let mut pkt = [0u8; 148];
        pkt[0] = 1;
        pkt[4..8].copy_from_slice(&WG_SENDER_INDEX.to_le_bytes());
        pkt[8..40].copy_from_slice(eph_pub);
        pkt[40..88].copy_from_slice(&enc_static);
        pkt[88..116].copy_from_slice(&enc_timestamp);

        let mut mac1_key_hasher = Blake2s256::new();
        mac1_key_hasher.update(WG_MAC1_LABEL);
        mac1_key_hasher.update(peer_pub);
        let mac1_key: [u8; 32] = mac1_key_hasher.finalize().into();

        let mut mac =
            <Blake2sMac128 as Mac>::new_from_slice(&mac1_key).expect("32B BLAKE2s-128 key");
        mac.update(&pkt[0..116]);
        let mac1_bytes = mac.finalize().into_bytes();
        pkt[116..132].copy_from_slice(&mac1_bytes);

        Ok((
            Self {
                ck,
                h,
                static_priv: *static_priv,
                ephemeral_priv: *eph_priv,
            },
            pkt,
        ))
    }

    /// Checks a received UDP datagram:
    /// - Returns `Ok(false)` if not a 92-byte type 2 response for `WG_SENDER_INDEX` (caller continues reading).
    /// - Returns `Ok(true)` if the Noise_IKpsk2 response authenticates cleanly.
    /// - Returns `Err(...)` if a matching 92-byte response fails cryptographic verification.
    pub fn verify_response(&mut self, packet: &[u8]) -> Result<bool, String> {
        if packet.len() != 92
            || packet[0] != 2
            || u32::from_le_bytes([packet[8], packet[9], packet[10], packet[11]]) != WG_SENDER_INDEX
        {
            return Ok(false);
        }

        // Message 2 payload is packet[12..60]: re_pub (32B) || encrypted_empty (16B tag)
        let re_pub: [u8; 32] = packet[12..44].try_into().unwrap();
        let enc_empty = &packet[44..60];

        // Message 2: <- e, ee, se, psk
        let mut ck = self.ck;
        let mut h = self.h;

        // Token `e` (PSK handshake): MixHash(re) AND MixKey(re)
        mix_hash(&mut h, &re_pub);
        let (next_ck, _) = hkdf_blake2s_2(&ck, &re_pub);
        ck = next_ck;

        // Token `ee`: DH(e, re)
        let ee = x25519_dh(&self.ephemeral_priv, &re_pub)?;
        let (next_ck, _) = hkdf_blake2s_2(&ck, &ee);
        ck = next_ck;

        // Token `se`: DH(s, re)
        let se = x25519_dh(&self.static_priv, &re_pub)?;
        let (next_ck, _) = hkdf_blake2s_2(&ck, &se);
        ck = next_ck;

        // Token `psk` (32 zero bytes): MixKeyAndHash([0; 32])
        let psk = [0u8; 32];
        let (next_ck, temp_h, k_psk) = hkdf_blake2s_3(&ck, &psk);
        ck = next_ck;
        mix_hash(&mut h, &temp_h);

        // DecryptAndHash(enc_empty) with nonce 0
        let mut buf = enc_empty.to_vec();
        let cipher = ChaCha20Poly1305::new((&k_psk).into());
        cipher
            .decrypt_in_place(&[0u8; 12].into(), &h, &mut buf)
            .map_err(|_| "invalid handshake response: AEAD open failed".to_string())?;
        mix_hash(&mut h, enc_empty);

        self.ck = ck;
        self.h = h;
        Ok(true)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuicKeys {
    pub key: [u8; 16],
    pub iv: [u8; 12],
    pub hp: [u8; 16],
}

fn hkdf_expand_label<const N: usize>(secret: &[u8], label: &str) -> [u8; N] {
    let hk = Hkdf::<Sha256>::from_prk(secret).expect("valid HKDF PRK");
    let full_label_len = 6 + label.len();
    let mut info = Vec::with_capacity(4 + full_label_len);
    info.extend_from_slice(&(N as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label.as_bytes());
    info.push(0);
    let mut out = [0u8; N];
    hk.expand(&info, &mut out).expect("valid HKDF expand length");
    out
}

pub fn quic_client_initial_keys(destination_id: &[u8]) -> QuicKeys {
    let (prk, _) = Hkdf::<Sha256>::extract(Some(&QUIC_V1_INITIAL_SALT), destination_id);
    let client_secret: [u8; 32] = hkdf_expand_label(&prk, "client in");
    QuicKeys {
        key: hkdf_expand_label(&client_secret, "quic key"),
        iv: hkdf_expand_label(&client_secret, "quic iv"),
        hp: hkdf_expand_label(&client_secret, "quic hp"),
    }
}

pub fn quic_header_mask(hp: &[u8], sample: &[u8]) -> Result<[u8; 16], String> {
    let hp_key: &[u8; 16] = hp
        .try_into()
        .map_err(|_| format!("crypto/aes: invalid key size {}", hp.len()))?;
    if sample.len() < 16 {
        return Err("crypto/aes: input not full block".to_string());
    }
    let cipher = Aes128::new(hp_key.into());
    let mut block = aes::Block::clone_from_slice(&sample[..16]);
    cipher.encrypt_block(&mut block);
    Ok(block.into())
}

fn push_quic_varint(dst: &mut Vec<u8>, value: u64) {
    if value < (1 << 6) {
        dst.push(value as u8);
    } else if value < (1 << 14) {
        dst.extend_from_slice(&(0x4000u16 | (value as u16)).to_be_bytes());
    } else if value < (1 << 30) {
        dst.extend_from_slice(&(0x8000_0000u32 | (value as u32)).to_be_bytes());
    } else {
        dst.extend_from_slice(&(0xc000_0000_0000_0000u64 | value).to_be_bytes());
    }
}

fn quic_crypto_frame(data: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(2 + 4 + data.len());
    frame.push(0x06);
    frame.push(0x00);
    push_quic_varint(&mut frame, data.len() as u64);
    frame.extend_from_slice(data);
    frame
}

fn quic_client_hello(sni: &str, source_id: &[u8]) -> Result<Vec<u8>, String> {
    if sni.len() > 65530 {
        return Err("QUIC Initial too large".to_string());
    }
    let mut random = [0u8; 32];
    getrandom(&mut random).map_err(|e| format!("getrandom: {e}"))?;
    let mut private = [0u8; 32];
    getrandom(&mut private).map_err(|e| format!("getrandom: {e}"))?;
    let secret = StaticSecret::from(private);
    let public = PublicKey::from(&secret);

    let mut extensions = Vec::with_capacity(256);
    let mut push_ext = |kind: u16, data: &[u8]| {
        extensions.extend_from_slice(&kind.to_be_bytes());
        extensions.extend_from_slice(&(data.len() as u16).to_be_bytes());
        extensions.extend_from_slice(data);
    };

    if !sni.is_empty() {
        let sni_bytes = sni.as_bytes();
        let name_len = 1 + 2 + sni_bytes.len();
        if name_len > u16::MAX as usize {
            return Err("QUIC Initial too large".to_string());
        }
        let mut sni_ext = Vec::with_capacity(2 + name_len);
        sni_ext.extend_from_slice(&(name_len as u16).to_be_bytes());
        sni_ext.push(0);
        sni_ext.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(sni_bytes);
        push_ext(0, &sni_ext);
    }

    push_ext(10, &[0, 4, 0x00, 0x1d, 0x00, 0x17]); // supported_groups: x25519, secp256r1
    push_ext(
        13,
        &[
            0, 12, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01,
        ],
    ); // signature_algorithms
    push_ext(16, &[0, 3, 2, b'h', b'3']); // ALPN h3
    push_ext(43, &[2, 0x03, 0x04]); // supported_versions: TLS 1.3
    push_ext(45, &[1, 1]); // psk_key_exchange_modes: psk_dhe_ke

    let mut key_share = Vec::with_capacity(2 + 2 + 2 + 32);
    key_share.extend_from_slice(&(36u16).to_be_bytes());
    key_share.extend_from_slice(&[0x00, 0x1d, 0, 32]);
    key_share.extend_from_slice(public.as_bytes());
    push_ext(51, &key_share);

    let mut params = Vec::with_capacity(64);
    let mut push_varint_param = |id: u64, val: u64| {
        let mut v = Vec::with_capacity(8);
        push_quic_varint(&mut v, val);
        push_quic_varint(&mut params, id);
        push_quic_varint(&mut params, v.len() as u64);
        params.extend_from_slice(&v);
    };
    push_varint_param(0x01, 30000);
    push_varint_param(0x03, 1472);
    push_varint_param(0x04, 15_728_640);
    push_varint_param(0x05, 6_291_456);
    push_varint_param(0x06, 6_291_456);
    push_varint_param(0x07, 6_291_456);
    push_varint_param(0x08, 100);
    push_varint_param(0x09, 103);
    push_quic_varint(&mut params, 0x0f);
    push_quic_varint(&mut params, source_id.len() as u64);
    params.extend_from_slice(source_id);
    push_ext(0x39, &params);

    if extensions.len() > u16::MAX as usize {
        return Err("QUIC Initial too large".to_string());
    }

    let mut body = Vec::with_capacity(64 + extensions.len());
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&random);
    body.push(0); // legacy_session_id
    body.extend_from_slice(&[0, 6, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03]);
    body.extend_from_slice(&[1, 0]);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let body_len = body.len();
    let mut hello = Vec::with_capacity(4 + body_len);
    hello.push(1);
    hello.push(((body_len >> 16) & 0xff) as u8);
    hello.push(((body_len >> 8) & 0xff) as u8);
    hello.push((body_len & 0xff) as u8);
    hello.extend_from_slice(&body);
    Ok(hello)
}

fn protect_quic_initial(
    keys: &QuicKeys,
    header: &[u8],
    pn_offset: usize,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    let aead = Aes128Gcm::new((&keys.key).into());
    let mut nonce = keys.iv;
    let pn_bytes = &header[pn_offset..pn_offset + QUIC_PACKET_NUMBER_LEN];
    for i in 0..QUIC_PACKET_NUMBER_LEN {
        nonce[12 - QUIC_PACKET_NUMBER_LEN + i] ^= pn_bytes[i];
    }

    let mut packet = Vec::with_capacity(header.len() + payload.len() + 16);
    packet.extend_from_slice(header);
    let mut ct = payload.to_vec();
    aead.encrypt_in_place((&nonce).into(), header, &mut ct)
        .map_err(|_| "AES-GCM encrypt failed".to_string())?;
    packet.extend_from_slice(&ct);

    let sample = &packet[pn_offset + 4..pn_offset + 4 + 16];
    let mask = quic_header_mask(&keys.hp, sample)?;
    packet[0] ^= mask[0] & 0x0f;
    for i in 0..QUIC_PACKET_NUMBER_LEN {
        packet[pn_offset + i] ^= mask[1 + i];
    }
    Ok(packet)
}

fn quic_initial_packet(
    keys: &QuicKeys,
    destination_id: &[u8],
    source_id: &[u8],
    packet_number: u32,
    mut frames: Vec<u8>,
) -> Result<Vec<u8>, String> {
    let mut header = Vec::with_capacity(32);
    header.extend_from_slice(&[0xc0 | ((QUIC_PACKET_NUMBER_LEN - 1) as u8), 0, 0, 0, 1]);
    header.push(destination_id.len() as u8);
    header.extend_from_slice(destination_id);
    header.push(source_id.len() as u8);
    header.extend_from_slice(source_id);
    header.push(0); // token length

    let fixed = header.len() + 2 + QUIC_PACKET_NUMBER_LEN + 16;
    if QUIC_MIN_INITIAL_SIZE > fixed + frames.len() {
        frames.resize(QUIC_MIN_INITIAL_SIZE - fixed, 0);
    }
    let length = QUIC_PACKET_NUMBER_LEN + frames.len() + 16;
    if length >= (1 << 14) {
        return Err("QUIC Initial too large".to_string());
    }
    header.extend_from_slice(&(0x4000u16 | (length as u16)).to_be_bytes());
    let pn_offset = header.len();
    header.extend_from_slice(&packet_number.to_be_bytes());
    protect_quic_initial(keys, &header, pn_offset, &frames)
}

pub fn quic_initial_packets(sni: &str, count: isize) -> Result<Vec<Vec<u8>>, String> {
    if count <= 0 {
        return Ok(Vec::new());
    }
    let count = count as usize;
    let mut dcid = [0u8; 8];
    let mut scid = [0u8; 8];
    getrandom(&mut dcid).map_err(|e| format!("getrandom: {e}"))?;
    getrandom(&mut scid).map_err(|e| format!("getrandom: {e}"))?;

    let hello = quic_client_hello(sni, &scid)?;
    let keys = quic_client_initial_keys(&dcid);
    let mut packets = Vec::with_capacity(count);
    for pn in 0..count {
        let frames = if pn == 0 {
            quic_crypto_frame(&hello)
        } else {
            vec![0x01]
        };
        packets.push(quic_initial_packet(&keys, &dcid, &scid, pn as u32, frames)?);
    }
    Ok(packets)
}

fn random_bytes(n: usize) -> Vec<u8> {
    let mut out = vec![0u8; n];
    if n > 0 {
        let _ = getrandom(&mut out);
    }
    out
}

/// Uniform inclusive random integer in `[min(from, to), max(from, to)]` matching Go `RandBetween`.
pub fn rand_between(mut from: i64, mut to: i64) -> i64 {
    if from == to {
        return from;
    }
    if from > to {
        std::mem::swap(&mut from, &mut to);
    }
    let span = (to as i128 - from as i128 + 1) as u128;
    let limit = u128::MAX - (u128::MAX % span);
    let mut buf = [0u8; 16];
    loop {
        if getrandom(&mut buf).is_err() {
            return from;
        }
        let v = u128::from_be_bytes(buf);
        if v < limit {
            return (from as i128 + (v % span) as i128) as i64;
        }
    }
}

/// Go `strconv.Quote` (`%q`) for the error texts `ExpandPacket` returns.
fn go_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x07' => out.push_str("\\a"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x0b' => out.push_str("\\v"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c if c.is_control() => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Go `hex.DecodeString`, including its error texts.
fn go_hex_decode(s: &str) -> Result<Vec<u8>, String> {
    fn from_hex(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    }
    fn invalid(c: u8) -> String {
        let r = c as char;
        if (0x20..0x7f).contains(&c) {
            format!("encoding/hex: invalid byte: U+{:04X} '{}'", c, r)
        } else if c >= 0xa1 && c != 0xad {
            format!("encoding/hex: invalid byte: U+{:04X} '{}'", c, r)
        } else {
            format!("encoding/hex: invalid byte: U+{:04X}", c)
        }
    }
    let src = s.as_bytes();
    let mut out = Vec::with_capacity(src.len() / 2);
    let mut j = 1;
    while j < src.len() {
        let a = from_hex(src[j - 1]).ok_or_else(|| invalid(src[j - 1]))?;
        let b = from_hex(src[j]).ok_or_else(|| invalid(src[j]))?;
        out.push((a << 4) | b);
        j += 2;
    }
    if src.len() % 2 == 1 {
        let last = src[j - 1];
        if from_hex(last).is_none() {
            return Err(invalid(last));
        }
        return Err("encoding/hex: odd length hex string".to_string());
    }
    Ok(out)
}

pub fn expand_packet(template: &str, now_unix: u32) -> Result<Vec<u8>, String> {
    let mut packet = Vec::new();
    let mut remaining = template;
    loop {
        let Some(start) = remaining.find('<') else {
            let trimmed = remaining.trim();
            if !trimmed.is_empty() {
                return Err(format!("text outside a tag: {}", go_quote(trimmed)));
            }
            break;
        };
        let before = remaining[..start].trim();
        if !before.is_empty() {
            return Err(format!("text outside a tag: {}", go_quote(before)));
        }
        let after_lt = &remaining[start..];
        let Some(end) = after_lt.find('>') else {
            return Err(format!("missing > in {}", go_quote(after_lt)));
        };
        let inner = &after_lt[1..end];
        remaining = &after_lt[end + 1..];

        let mut fields = inner.split_whitespace();
        let Some(tag_name) = fields.next() else {
            return Err("empty tag".to_string());
        };
        let value = fields.next().unwrap_or("");

        let parse_size = || -> Result<usize, String> {
            match value.parse::<i64>() {
                Ok(n) if (0..=65535).contains(&n) => Ok(n as usize),
                _ => Err(format!(
                    "<{tag_name}> needs a length from 0 to 65535, not {}",
                    go_quote(value)
                )),
            }
        };

        match tag_name {
            "b" => {
                let hex_str = value.strip_prefix("0x").unwrap_or(value);
                let hex_str = hex_str.strip_prefix("0X").unwrap_or(hex_str);
                let data =
                    go_hex_decode(hex_str).map_err(|e| format!("<b> needs hex bytes: {e}"))?;
                packet.extend_from_slice(&data);
            }
            "r" => {
                let n = parse_size()?;
                packet.extend_from_slice(&random_bytes(n));
            }
            "rc" | "rd" => {
                let n = parse_size()?;
                let charset: &[u8] = if tag_name == "rd" {
                    DIGITS
                } else {
                    ALPHANUMERIC
                };
                for b in random_bytes(n) {
                    packet.push(charset[(b as usize) % charset.len()]);
                }
            }
            "t" => {
                packet.extend_from_slice(&now_unix.to_be_bytes());
            }
            "qi" => {
                let sni = if value.is_empty() {
                    DEFAULT_QUIC_SERVER_NAME
                } else {
                    value
                };
                let initials = quic_initial_packets(sni, 1)?;
                packet.extend_from_slice(&initials[0]);
            }
            _ => return Err(format!("unknown tag <{tag_name}>")),
        }
    }
    if packet.is_empty() {
        return Err("empty packet".to_string());
    }
    Ok(packet)
}

#[derive(Clone, Debug)]
pub struct BuiltFakePacket {
    pub data: Vec<u8>,
    pub no_modify: bool,
    pub delay_ms: i64,
}

fn knocker_packet(header: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(6 + 8 + 4 + payload.len());
    if !header.is_empty() {
        let idx = rand_between(0, (header.len() - 1) as i64) as usize;
        pkt.extend_from_slice(&[header[idx], 0x00, 0x00, 0x00, 0x01, 0x08]);
    } else {
        pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x08]);
    }
    pkt.extend_from_slice(&random_bytes(8));
    pkt.extend_from_slice(&[0x00, 0x00, 0x44, 0xd0]);
    pkt.extend_from_slice(payload);
    pkt
}

/// Builds the full sequence of fake packets from an already-`WithPreset()`-expanded option set.
/// Preserves Go's exact early-return behavior when `count_to == 0 || (size_to == 0 && mode != "quic")`.
pub fn build_fake_packets(
    enabled: bool,
    count_from: i32,
    count_to: i32,
    size_from: i32,
    size_to: i32,
    delay_from: i32,
    delay_to: i32,
    mode: &str,
    templates: &[&str],
    sni: &str,
    header: &[u8],
    no_modify: bool,
    now_unix: u32,
) -> Result<Vec<BuiltFakePacket>, String> {
    if !enabled {
        return Ok(Vec::new());
    }
    let sample_delay = || rand_between(delay_from as i64, delay_to as i64);
    let mut packets = Vec::new();
    for tmpl in templates {
        let data = expand_packet(tmpl, now_unix)?;
        packets.push(BuiltFakePacket {
            data,
            no_modify: true,
            delay_ms: sample_delay(),
        });
    }
    if count_to == 0 || (size_to == 0 && mode != "quic") {
        return Ok(packets);
    }
    let count = rand_between(count_from as i64, count_to as i64);
    if count <= 0 {
        if let Some(last) = packets.last_mut() {
            last.delay_ms = 0;
        }
        return Ok(packets);
    }
    let quic_packets = if mode == "quic" {
        let q_sni = if sni.is_empty() {
            DEFAULT_QUIC_SERVER_NAME
        } else {
            sni
        };
        quic_initial_packets(q_sni, count as isize)?
    } else {
        Vec::new()
    };

    for i in 0..(count as usize) {
        let delay_ms = sample_delay();
        let (data, pkt_no_modify) = match mode {
            "quic" => (quic_packets[i].clone(), true),
            "raw" => {
                let sz = rand_between(size_from as i64, size_to as i64).max(0) as usize;
                (random_bytes(sz), true)
            }
            _ => {
                let sz = rand_between(size_from as i64, size_to as i64).max(0) as usize;
                (knocker_packet(header, &random_bytes(sz)), no_modify)
            }
        };
        packets.push(BuiltFakePacket {
            data,
            no_modify: pkt_no_modify,
            delay_ms,
        });
    }
    if let Some(last) = packets.last_mut() {
        last.delay_ms = 0;
    }
    Ok(packets)
}

pub fn validate_fake_templates(templates: &[&str], now_unix: u32) -> Result<(), String> {
    for (i, tmpl) in templates.iter().enumerate() {
        if let Err(e) = expand_packet(tmpl, now_unix) {
            return Err(format!("noise packet {}: {e}", i + 1));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wg_noise_ikpsk2_roundtrip() {
        let client_priv = [7u8; 32];
        let client_pub = wg_derive_public_key(&client_priv).unwrap();
        let server_priv = [9u8; 32];
        let server_pub = wg_derive_public_key(&server_priv).unwrap();

        let (mut state, init_pkt) =
            WgProbeState::initiate(&client_priv, &client_pub, &server_pub, 1_700_000_000, 12345)
                .unwrap();
        assert_eq!(init_pkt.len(), 148);
        assert_eq!(init_pkt[0], 1);
        assert_eq!(u32::from_le_bytes(init_pkt[4..8].try_into().unwrap()), 28);

        // Simulate responder side of Noise_IKpsk2 to craft a valid 92B Type 2 response!
        let mut ck: [u8; 32] = Blake2s256::digest(WG_NOISE_PROTOCOL_NAME).into();
        let mut h = ck;
        mix_hash(&mut h, WG_NOISE_PROLOGUE);
        mix_hash(&mut h, &server_pub);

        let c_eph_pub: [u8; 32] = init_pkt[8..40].try_into().unwrap();
        mix_hash(&mut h, &c_eph_pub);
        ck = hkdf_blake2s_2(&ck, &c_eph_pub).0;

        let es = x25519_dh(&server_priv, &c_eph_pub).unwrap();
        let (next_ck, k_es) = hkdf_blake2s_2(&ck, &es);
        ck = next_ck;
        let mut dec_s = init_pkt[40..88].to_vec();
        ChaCha20Poly1305::new((&k_es).into())
            .decrypt_in_place(&[0u8; 12].into(), &h, &mut dec_s)
            .unwrap();
        assert_eq!(dec_s.as_slice(), &client_pub);
        mix_hash(&mut h, &init_pkt[40..88]);

        let ss = x25519_dh(&server_priv, &client_pub).unwrap();
        let (next_ck, k_ss) = hkdf_blake2s_2(&ck, &ss);
        ck = next_ck;
        let mut dec_ts = init_pkt[88..116].to_vec();
        ChaCha20Poly1305::new((&k_ss).into())
            .decrypt_in_place(&[0u8; 12].into(), &h, &mut dec_ts)
            .unwrap();
        mix_hash(&mut h, &init_pkt[88..116]);

        // Verify MAC1
        let mut mkey_h = Blake2s256::new();
        mkey_h.update(WG_MAC1_LABEL);
        mkey_h.update(&server_pub);
        let mkey: [u8; 32] = mkey_h.finalize().into();
        let mut mac = <Blake2sMac128 as Mac>::new_from_slice(&mkey).unwrap();
        mac.update(&init_pkt[0..116]);
        assert_eq!(mac.finalize().into_bytes().as_slice(), &init_pkt[116..132]);

        // Responder Message 2
        let r_eph_priv = [11u8; 32];
        let r_eph_pub = wg_derive_public_key(&r_eph_priv).unwrap();
        mix_hash(&mut h, &r_eph_pub);
        ck = hkdf_blake2s_2(&ck, &r_eph_pub).0;
        ck = hkdf_blake2s_2(&ck, &x25519_dh(&r_eph_priv, &c_eph_pub).unwrap()).0;
        ck = hkdf_blake2s_2(&ck, &x25519_dh(&r_eph_priv, &client_pub).unwrap()).0;
        let (_next_ck, temp_h, k_psk) = hkdf_blake2s_3(&ck, &[0u8; 32]);
        mix_hash(&mut h, &temp_h);

        let mut enc_empty = Vec::new();
        ChaCha20Poly1305::new((&k_psk).into())
            .encrypt_in_place(&[0u8; 12].into(), &h, &mut enc_empty)
            .unwrap();

        let mut resp = [0u8; 92];
        resp[0] = 2;
        resp[4..8].copy_from_slice(&99u32.to_le_bytes());
        resp[8..12].copy_from_slice(&WG_SENDER_INDEX.to_le_bytes());
        resp[12..44].copy_from_slice(&r_eph_pub);
        resp[44..60].copy_from_slice(&enc_empty);

        assert!(state.verify_response(&resp).unwrap());
        // Non-matching receiver index should return Ok(false), not Err
        let mut other = resp;
        other[8] = 99;
        assert!(!state.verify_response(&other).unwrap());
    }

    #[test]
    fn test_quic_initial_and_templates() {
        let pkts = quic_initial_packets("www.google.com", 3).unwrap();
        assert_eq!(pkts.len(), 3);
        for p in &pkts {
            assert_eq!(p.len(), QUIC_MIN_INITIAL_SIZE);
        }

        assert!(expand_packet("<b><r 4><rc 3><rd 2><t extra>", 1700000000).is_ok());
        assert!(expand_packet("<b>", 1700000000).is_err());
        assert!(expand_packet("\x0b<r 2>\x0b", 1700000000).is_ok());
    }
}

#[cfg(test)]
mod go_text_tests {
    use super::*;

    #[test]
    fn test_expand_packet_go_error_texts() {
        assert_eq!(
            expand_packet("<b 0xzz>", 0).unwrap_err(),
            "<b> needs hex bytes: encoding/hex: invalid byte: U+007A 'z'"
        );
        assert_eq!(
            expand_packet("<b abc>", 0).unwrap_err(),
            "<b> needs hex bytes: encoding/hex: odd length hex string"
        );
        assert_eq!(expand_packet("<b 0x0Xab>", 0).unwrap(), vec![0xab]);
        assert_eq!(
            expand_packet("x\t<r 1>", 0).unwrap_err(),
            "text outside a tag: \"x\""
        );
        assert_eq!(
            expand_packet("<r 70000>", 0).unwrap_err(),
            "<r> needs a length from 0 to 65535, not \"70000\""
        );
        assert_eq!(expand_packet("<b 0102", 0).unwrap_err(), "missing > in \"<b 0102\"");
        assert_eq!(expand_packet("< >", 0).unwrap_err(), "empty tag");
        assert_eq!(expand_packet("<zz>", 0).unwrap_err(), "unknown tag <zz>");
        assert_eq!(expand_packet("<t>", 0x01020304).unwrap(), vec![1, 2, 3, 4]);
    }
}
