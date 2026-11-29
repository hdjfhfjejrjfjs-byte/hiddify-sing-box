/// QUIC v1 / v2 / draft-29 Initial packet decryptor and ClientHello sniffer.

use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Aes128;
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes128Gcm, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;

use crate::ja3::{parse_ja3_segment, Ja3ClientHello, GREASE_BITMASK};
use crate::{SniffOutcome, SniffStatus};

const VERSION_DRAFT29: u32 = 0xff00_001d;
const VERSION_1: u32 = 0x0000_0001;
const VERSION_2: u32 = 0x6b33_43cf;

const SALT_OLD: [u8; 20] = [
    0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61, 0x11, 0xe0,
    0x43, 0x90, 0xa8, 0x99,
];
const SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

const X25519_KYBER768_DRAFT00: u16 = 0x11EC;
const EXT_RENEGOTIATION_INFO: u16 = 0xFF01;
const TLS_AES_256_GCM_SHA384: u16 = 0x1302;
const CURVE_X25519: u16 = 0x001d;
const SIG_ECDSA_P256_SHA256: u16 = 0x0403;

#[derive(Clone, Debug)]
struct CryptoFragment {
    offset: u64,
    payload: Vec<u8>,
}

fn encode_fragments(frags: &[CryptoFragment]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(frags.len() as u32).to_be_bytes());
    for f in frags {
        out.extend_from_slice(&f.offset.to_be_bytes());
        out.extend_from_slice(&(f.payload.len() as u64).to_be_bytes());
        out.extend_from_slice(&f.payload);
    }
    out
}

fn decode_fragments(mut data: &[u8]) -> Vec<CryptoFragment> {
    if data.len() < 4 {
        return Vec::new();
    }
    let count = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
    data = &data[4..];
    let mut out = Vec::with_capacity(count.min(64));
    for _ in 0..count {
        if data.len() < 16 {
            break;
        }
        let offset = u64::from_be_bytes(data[0..8].try_into().unwrap());
        let len = u64::from_be_bytes(data[8..16].try_into().unwrap()) as usize;
        data = &data[16..];
        if data.len() < len {
            break;
        }
        out.push(CryptoFragment {
            offset,
            payload: data[..len].to_vec(),
        });
        data = &data[len..];
    }
    out
}

fn read_uvarint(buf: &[u8], pos: &mut usize) -> Result<u64, &'static str> {
    if *pos >= buf.len() {
        return Err("EOF");
    }
    let first = buf[*pos];
    *pos += 1;
    let len = 1usize << ((first & 0xc0) >> 6);
    let mut val = (first & 0x3f) as u64;
    if *pos + (len - 1) > buf.len() {
        return Err("EOF");
    }
    for _ in 1..len {
        val = (val << 8) | (buf[*pos] as u64);
        *pos += 1;
    }
    Ok(val)
}

fn hkdf_expand_label(hkdf: &Hkdf<Sha256>, label: &str, out_len: usize) -> Vec<u8> {
    let full_label = format!("tls13 {label}");
    let mut info = Vec::with_capacity(3 + full_label.len() + 1);
    info.extend_from_slice(&(out_len as u16).to_be_bytes());
    info.push(full_label.len() as u8);
    info.extend_from_slice(full_label.as_bytes());
    info.push(0); // empty context
    let mut out = vec![0u8; out_len];
    hkdf.expand(&info, &mut out)
        .expect("HKDF-Expand-Label valid length");
    out
}

fn is_quic_go(fp: &Ja3ClientHello) -> bool {
    fp.elliptic_curves.contains(&X25519_KYBER768_DRAFT00)
        || fp.extensions.contains(&EXT_RENEGOTIATION_INFO)
}

pub fn sniff_quic(packet: &[u8], prev_ctx: &[u8]) -> SniffOutcome {
    let mut pos = 0usize;
    if packet.is_empty() {
        return SniffOutcome::err("EOF");
    }
    let type_byte = packet[0];
    pos += 1;
    if (type_byte & 0x40) == 0 {
        return SniffOutcome::err("bad type byte");
    }
    if pos + 4 > packet.len() {
        return SniffOutcome::err("EOF");
    }
    let version = u32::from_be_bytes(packet[pos..pos + 4].try_into().unwrap());
    pos += 4;
    if version != VERSION_DRAFT29 && version != VERSION_1 && version != VERSION_2 {
        return SniffOutcome::err("bad version");
    }
    let pkt_type = (type_byte & 0x30) >> 4;
    if (pkt_type == 0 && version == VERSION_2)
        || (pkt_type == 2 && version != VERSION_2)
        || pkt_type > 2
    {
        return SniffOutcome::err("bad packet type");
    }
    if pos >= packet.len() {
        return SniffOutcome::err("EOF");
    }
    let dcid_len = packet[pos] as usize;
    pos += 1;
    if dcid_len == 0 || dcid_len > 20 {
        return SniffOutcome::err("bad destination connection id length");
    }
    if pos + dcid_len > packet.len() {
        return SniffOutcome::err("EOF");
    }
    let dcid = &packet[pos..pos + dcid_len];
    pos += dcid_len;

    if pos >= packet.len() {
        return SniffOutcome::err("EOF");
    }
    let scid_len = packet[pos] as usize;
    pos += 1;
    if pos + scid_len > packet.len() {
        return SniffOutcome::err("EOF");
    }
    pos += scid_len;

    let token_len = match read_uvarint(packet, &mut pos) {
        Ok(v) => v as usize,
        Err(e) => return SniffOutcome::err(e),
    };
    if pos.checked_add(token_len).map_or(true, |end| end > packet.len()) {
        return SniffOutcome::err("EOF");
    }
    pos += token_len;

    let packet_len = match read_uvarint(packet, &mut pos) {
        Ok(v) => v as usize,
        Err(e) => return SniffOutcome::err(e),
    };
    let hdr_len = pos;
    if hdr_len.checked_add(packet_len).map_or(true, |end| end > packet.len()) {
        return SniffOutcome::invalid();
    }
    if pos + 4 + 16 > packet.len() {
        return SniffOutcome::err("EOF");
    }
    let pn_sample: [u8; 16] = packet[pos + 4..pos + 20].try_into().unwrap();

    let salt = match version {
        VERSION_1 => &SALT_V1,
        VERSION_2 => &SALT_V2,
        _ => &SALT_OLD,
    };
    let (hp_label, key_label, iv_label) = if version == VERSION_2 {
        ("quicv2 hp", "quicv2 key", "quicv2 iv")
    } else {
        ("quic hp", "quic key", "quic iv")
    };

    let (initial_secret, _) = Hkdf::<Sha256>::extract(Some(salt), dcid);
    let initial_hkdf = Hkdf::<Sha256>::from_prk(&initial_secret).unwrap();
    let client_secret = hkdf_expand_label(&initial_hkdf, "client in", 32);
    let client_hkdf = Hkdf::<Sha256>::from_prk(&client_secret).unwrap();
    let hp_key = hkdf_expand_label(&client_hkdf, hp_label, 16);

    let hp_cipher = Aes128::new_from_slice(&hp_key).unwrap();
    let mut mask = aes::Block::from(pn_sample);
    hp_cipher.encrypt_block(&mut mask);

    let mut new_packet = packet.to_vec();
    new_packet[0] ^= mask[0] & 0x0f;
    for i in 0..4 {
        new_packet[hdr_len + i] ^= mask[i + 1];
    }
    let pn_len = ((new_packet[0] & 0x03) + 1) as usize;
    if hdr_len + pn_len > hdr_len + packet_len {
        return SniffOutcome::invalid();
    }
    let pn: u32 = match pn_len {
        1 => new_packet[hdr_len] as u32,
        2 => u16::from_be_bytes([new_packet[hdr_len], new_packet[hdr_len + 1]]) as u32,
        3 => {
            ((new_packet[hdr_len] as u32) << 16)
                | ((new_packet[hdr_len + 1] as u32) << 8)
                | (new_packet[hdr_len + 2] as u32)
        }
        4 => u32::from_be_bytes(new_packet[hdr_len..hdr_len + 4].try_into().unwrap()),
        _ => return SniffOutcome::err("bad packet number length"),
    };
    let ext_hdr_len = hdr_len + pn_len;
    new_packet[ext_hdr_len..hdr_len + 4].copy_from_slice(&packet[ext_hdr_len..hdr_len + 4]);
    let aad = &new_packet[..ext_hdr_len];
    let ciphertext = &new_packet[ext_hdr_len..hdr_len + packet_len];

    let key = hkdf_expand_label(&client_hkdf, key_label, 16);
    let mut iv = hkdf_expand_label(&client_hkdf, iv_label, 12);
    let pn_bytes = (pn as u64).to_be_bytes();
    for i in 0..8 {
        iv[4 + i] ^= pn_bytes[i];
    }
    let aead = Aes128Gcm::new_from_slice(&key).unwrap();
    let decrypted = match aead.decrypt(
        Nonce::from_slice(&iv),
        Payload {
            msg: ciphertext,
            aad,
        },
    ) {
        Ok(pt) => pt,
        Err(_) => return SniffOutcome::err("quic decrypt failed"),
    };

    let mut fragments: Vec<CryptoFragment> = Vec::new();
    let mut frame_types: Vec<u8> = Vec::new();
    let mut dpos = 0usize;
    while dpos < decrypted.len() {
        let ftype = decrypted[dpos];
        dpos += 1;
        frame_types.push(ftype);
        match ftype {
            0x00 | 0x01 => continue,
            0x02 | 0x03 => {
                if read_uvarint(&decrypted, &mut dpos).is_err()
                    || read_uvarint(&decrypted, &mut dpos).is_err()
                {
                    return SniffOutcome::err("bad ack frame");
                }
                let range_cnt = match read_uvarint(&decrypted, &mut dpos) {
                    Ok(v) => v,
                    Err(_) => return SniffOutcome::err("bad ack frame"),
                };
                if read_uvarint(&decrypted, &mut dpos).is_err() {
                    return SniffOutcome::err("bad ack frame");
                }
                for _ in 0..range_cnt {
                    if read_uvarint(&decrypted, &mut dpos).is_err()
                        || read_uvarint(&decrypted, &mut dpos).is_err()
                    {
                        return SniffOutcome::err("bad ack range");
                    }
                }
                if ftype == 0x03 {
                    if read_uvarint(&decrypted, &mut dpos).is_err()
                        || read_uvarint(&decrypted, &mut dpos).is_err()
                        || read_uvarint(&decrypted, &mut dpos).is_err()
                    {
                        return SniffOutcome::err("bad ack ecn");
                    }
                }
            }
            0x06 => {
                let offset = match read_uvarint(&decrypted, &mut dpos) {
                    Ok(v) => v,
                    Err(_) => return SniffOutcome::err("bad crypto offset"),
                };
                let length = match read_uvarint(&decrypted, &mut dpos) {
                    Ok(v) => v as usize,
                    Err(_) => return SniffOutcome::err("bad crypto length"),
                };
                if length > decrypted.len() - dpos {
                    return SniffOutcome::invalid();
                }
                fragments.push(CryptoFragment {
                    offset,
                    payload: decrypted[dpos..dpos + length].to_vec(),
                });
                dpos += length;
            }
            0x1c => {
                if read_uvarint(&decrypted, &mut dpos).is_err()
                    || read_uvarint(&decrypted, &mut dpos).is_err()
                {
                    return SniffOutcome::err("bad close frame");
                }
                let reason_len = match read_uvarint(&decrypted, &mut dpos) {
                    Ok(v) => v as usize,
                    Err(_) => return SniffOutcome::err("bad close reason"),
                };
                if dpos.checked_add(reason_len).map_or(true, |e| e > decrypted.len()) {
                    return SniffOutcome::err("bad close reason");
                }
                dpos += reason_len;
            }
            _ => return SniffOutcome::invalid(),
        }
    }

    if !prev_ctx.is_empty() {
        fragments.extend(decode_fragments(prev_ctx));
    }

    let frame_len: u64 = fragments.iter().map(|f| f.payload.len() as u64).sum();
    let mut tls_buf = Vec::with_capacity(5 + frame_len as usize);
    tls_buf.push(0x16);
    tls_buf.extend_from_slice(&0x0303u16.to_be_bytes());
    tls_buf.extend_from_slice(&(frame_len as u16).to_be_bytes());

    let mut index = 0u64;
    'find: loop {
        for f in &fragments {
            if f.offset == index && !f.payload.is_empty() {
                tls_buf.extend_from_slice(&f.payload);
                index = f.offset + f.payload.len() as u64;
                continue 'find;
            }
        }
        break;
    }

    let fp = match parse_ja3_segment(&tls_buf) {
        Ok(fp) => fp,
        Err(e) => {
            return SniffOutcome {
                status: SniffStatus::NeedMoreData,
                protocol: "quic".to_string(),
                domain: String::new(),
                client: String::new(),
                context: encode_fragments(&fragments),
                error: e,
            };
        }
    };

    let client = classify_quic_client(&frame_types, &fp);
    SniffOutcome {
        status: SniffStatus::Ok,
        protocol: "quic".to_string(),
        domain: fp.server_name,
        client: client.to_string(),
        context: Vec::new(),
        error: String::new(),
    }
}

fn classify_quic_client(frame_types: &[u8], fp: &Ja3ClientHello) -> &'static str {
    if frame_types.len() == 1 {
        return "firefox";
    }
    if !frame_types.is_empty()
        && frame_types[0] == 0x06
        && frame_types[1..].iter().all(|&b| b == 0)
    {
        if fp.versions.len() == 2
            && (fp.versions[0] & GREASE_BITMASK) == 0x0A0A
            && fp.elliptic_curves.len() == 5
            && (fp.elliptic_curves[0] & GREASE_BITMASK) == 0x0A0A
        {
            return "safari";
        }
        if fp.cipher_suites == [TLS_AES_256_GCM_SHA384]
            && fp.elliptic_curves == [CURVE_X25519]
            && fp.signature_algorithms == [SIG_ECDSA_P256_SHA256]
        {
            return "safari";
        }
    }
    if !frame_types.is_empty()
        && *frame_types.last().unwrap() == 0x06
        && frame_types[..frame_types.len() - 1].iter().all(|&b| b == 0)
    {
        return "quic-go";
    }
    let crypto_cnt = frame_types.iter().filter(|&&b| b == 0x06).count();
    let ping_cnt = frame_types.iter().filter(|&&b| b == 0x01).count();
    if crypto_cnt > 1 || ping_cnt > 0 {
        if is_quic_go(fp) {
            return "quic-go";
        }
        return "chromium";
    }
    "unknown"
}
