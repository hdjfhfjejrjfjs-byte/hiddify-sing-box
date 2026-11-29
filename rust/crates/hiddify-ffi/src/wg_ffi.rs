use std::ptr;

use hiddify_wg::{
    allowedips::AllowedIpsCore,
    awg_tags::{generate_random_bytes, generate_random_junk, parse_magic_header, parse_tag_spec, TagPacketSpec},
    batch::{wg_batch_decrypt, wg_batch_encrypt, WgBatchDecryptItem, WgBatchEncryptItem},
    build_fake_packets,
    cookie::{CookieCheckerCore, CookieGeneratorCore},
    expand_packet,
    noise::{
        consume_initiation_stage1, consume_initiation_stage2, consume_response, create_initiation,
        create_response, derive_session_keys, initial_chain_key, initial_hash, mix_hash,
    },
    noise_kdf::{hmac1, hmac2, kdf1, kdf2, kdf3, x25519_public_key, x25519_shared_secret},
    obf::ObfChain,
    quic_client_initial_keys, quic_header_mask, quic_initial_packets, rand_between,
    ratelimiter::Ratelimiter,
    replay::ReplayFilter,
    tai64n,
    transport::WgAead,
    validate_fake_templates, wg_derive_public_key, WgProbeState,
};

use crate::{slice_from_raw, write_err, HiddifyBuf};

fn unpack_str_list(mut raw: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    if raw.len() < 4 {
        return out;
    }
    let count = u32::from_ne_bytes(raw[0..4].try_into().unwrap()) as usize;
    raw = &raw[4..];
    out.reserve(count.min(256));
    for _ in 0..count {
        if raw.len() < 4 {
            break;
        }
        let slen = u32::from_ne_bytes(raw[0..4].try_into().unwrap()) as usize;
        raw = &raw[4..];
        if raw.len() < slen {
            break;
        }
        out.push(String::from_utf8_lossy(&raw[..slen]).into_owned());
        raw = &raw[slen..];
    }
    out
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_derive_pubkey(
    priv_ptr: *const u8,
    priv_len: usize,
    out_pub32: *mut u8,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let priv_bytes = slice_from_raw(priv_ptr, priv_len);
    match wg_derive_public_key(priv_bytes) {
        Ok(pub_key) => {
            ptr::copy_nonoverlapping(pub_key.as_ptr(), out_pub32, 32);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_probe_init(
    static_priv32: *const u8,
    static_pub32: *const u8,
    peer_pub32: *const u8,
    now_unix: i64,
    now_nanos: u32,
    out_handle: *mut usize,
    out_pkt148: *mut u8,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let mut s_priv = [0u8; 32];
    let mut s_pub = [0u8; 32];
    let mut p_pub = [0u8; 32];
    ptr::copy_nonoverlapping(static_priv32, s_priv.as_mut_ptr(), 32);
    ptr::copy_nonoverlapping(static_pub32, s_pub.as_mut_ptr(), 32);
    ptr::copy_nonoverlapping(peer_pub32, p_pub.as_mut_ptr(), 32);

    match WgProbeState::initiate(&s_priv, &s_pub, &p_pub, now_unix, now_nanos) {
        Ok((state, pkt)) => {
            *out_handle = Box::into_raw(Box::new(state)) as usize;
            ptr::copy_nonoverlapping(pkt.as_ptr(), out_pkt148, 148);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_probe_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut WgProbeState));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_probe_verify(
    handle: usize,
    pkt_ptr: *const u8,
    pkt_len: usize,
    out_matched: *mut u8,
    out_err: *mut HiddifyBuf,
) -> i32 {
    if handle == 0 {
        return write_err(out_err, "invalid wg probe handle".to_string());
    }
    let state = &mut *(handle as *mut WgProbeState);
    let pkt = slice_from_raw(pkt_ptr, pkt_len);
    match state.verify_response(pkt) {
        Ok(matched) => {
            *out_matched = if matched { 1 } else { 0 };
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_quic_initial_packets(
    sni_ptr: *const u8,
    sni_len: usize,
    count: isize,
    out_packed: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let sni = String::from_utf8_lossy(slice_from_raw(sni_ptr, sni_len));
    match quic_initial_packets(&sni, count) {
        Ok(pkts) => {
            let total_bytes: usize = 4 + pkts.iter().map(|p| 4 + p.len()).sum::<usize>();
            let mut packed = Vec::with_capacity(total_bytes);
            packed.extend_from_slice(&(pkts.len() as u32).to_ne_bytes());
            for p in pkts {
                packed.extend_from_slice(&(p.len() as u32).to_ne_bytes());
                packed.extend_from_slice(&p);
            }
            *out_packed = HiddifyBuf::from_vec(packed);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_quic_client_initial_keys(
    dcid_ptr: *const u8,
    dcid_len: usize,
    out_key16: *mut u8,
    out_iv12: *mut u8,
    out_hp16: *mut u8,
) {
    let dcid = slice_from_raw(dcid_ptr, dcid_len);
    let keys = quic_client_initial_keys(dcid);
    ptr::copy_nonoverlapping(keys.key.as_ptr(), out_key16, 16);
    ptr::copy_nonoverlapping(keys.iv.as_ptr(), out_iv12, 12);
    ptr::copy_nonoverlapping(keys.hp.as_ptr(), out_hp16, 16);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_quic_header_mask(
    hp_ptr: *const u8,
    hp_len: usize,
    sample_ptr: *const u8,
    sample_len: usize,
    out_mask16: *mut u8,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let hp = slice_from_raw(hp_ptr, hp_len);
    let sample = slice_from_raw(sample_ptr, sample_len);
    match quic_header_mask(hp, sample) {
        Ok(mask) => {
            ptr::copy_nonoverlapping(mask.as_ptr(), out_mask16, 16);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_expand_packet(
    tmpl_ptr: *const u8,
    tmpl_len: usize,
    now_unix: u32,
    out_buf: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let tmpl = String::from_utf8_lossy(slice_from_raw(tmpl_ptr, tmpl_len));
    match expand_packet(&tmpl, now_unix) {
        Ok(pkt) => {
            *out_buf = HiddifyBuf::from_vec(pkt);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_build_fake_packets(
    enabled: u8,
    count_from: i32,
    count_to: i32,
    size_from: i32,
    size_to: i32,
    delay_from: i32,
    delay_to: i32,
    mode_ptr: *const u8,
    mode_len: usize,
    tmpl_packed_ptr: *const u8,
    tmpl_packed_len: usize,
    sni_ptr: *const u8,
    sni_len: usize,
    header_ptr: *const u8,
    header_len: usize,
    no_modify: u8,
    now_unix: u32,
    out_packed: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let mode = String::from_utf8_lossy(slice_from_raw(mode_ptr, mode_len));
    let sni = String::from_utf8_lossy(slice_from_raw(sni_ptr, sni_len));
    let header = slice_from_raw(header_ptr, header_len);
    let tmpl_owned = unpack_str_list(slice_from_raw(tmpl_packed_ptr, tmpl_packed_len));
    let tmpl_refs: Vec<&str> = tmpl_owned.iter().map(|s| s.as_str()).collect();

    match build_fake_packets(
        enabled != 0,
        count_from,
        count_to,
        size_from,
        size_to,
        delay_from,
        delay_to,
        &mode,
        &tmpl_refs,
        &sni,
        header,
        no_modify != 0,
        now_unix,
    ) {
        Ok(pkts) => {
            let total: usize = 4 + pkts.iter().map(|p| 1 + 8 + 4 + p.data.len()).sum::<usize>();
            let mut packed = Vec::with_capacity(total);
            packed.extend_from_slice(&(pkts.len() as u32).to_ne_bytes());
            for p in pkts {
                packed.push(if p.no_modify { 1 } else { 0 });
                packed.extend_from_slice(&p.delay_ms.to_ne_bytes());
                packed.extend_from_slice(&(p.data.len() as u32).to_ne_bytes());
                packed.extend_from_slice(&p.data);
            }
            *out_packed = HiddifyBuf::from_vec(packed);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_validate_fake_templates(
    tmpl_packed_ptr: *const u8,
    tmpl_packed_len: usize,
    now_unix: u32,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let tmpl_owned = unpack_str_list(slice_from_raw(tmpl_packed_ptr, tmpl_packed_len));
    let tmpl_refs: Vec<&str> = tmpl_owned.iter().map(|s| s.as_str()).collect();
    match validate_fake_templates(&tmpl_refs, now_unix) {
        Ok(()) => 0,
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_rand_between(from: i64, to: i64) -> i64 {
    rand_between(from, to)
}

// --- AmneziaWG ObfChain FFI ---

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_obf_parse(
    spec_ptr: *const u8,
    spec_len: usize,
    out_handle: *mut usize,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let spec = String::from_utf8_lossy(slice_from_raw(spec_ptr, spec_len));
    match ObfChain::parse(&spec) {
        Ok(Some(chain)) => {
            *out_handle = Box::into_raw(Box::new(chain)) as usize;
            0
        }
        Ok(None) => {
            *out_handle = 0;
            0
        }
        Err(e) => {
            *out_handle = 0;
            write_err(out_err, e)
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_obf_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut ObfChain));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_obf_len(handle: usize, src_len: usize) -> usize {
    if handle == 0 {
        return 0;
    }
    (*(handle as *const ObfChain)).obfuscated_len(src_len)
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_obf_deobf_len(handle: usize, src_len: usize) -> usize {
    if handle == 0 {
        return 0;
    }
    (*(handle as *const ObfChain)).deobfuscated_len(src_len)
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_obf_obfuscate(
    handle: usize,
    dst_ptr: *mut u8,
    dst_len: usize,
    src_ptr: *const u8,
    src_len: usize,
    now_unix: u32,
) {
    if handle == 0 {
        return;
    }
    let dst = if dst_ptr.is_null() || dst_len == 0 {
        &mut []
    } else {
        std::slice::from_raw_parts_mut(dst_ptr, dst_len)
    };
    let src = slice_from_raw(src_ptr, src_len);
    (*(handle as *const ObfChain)).obfuscate(dst, src, now_unix);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_obf_deobfuscate(
    handle: usize,
    dst_ptr: *mut u8,
    dst_len: usize,
    src_ptr: *const u8,
    src_len: usize,
) -> u8 {
    if handle == 0 {
        return 0;
    }
    let dst = if dst_ptr.is_null() || dst_len == 0 {
        &mut []
    } else {
        std::slice::from_raw_parts_mut(dst_ptr, dst_len)
    };
    let src = slice_from_raw(src_ptr, src_len);
    if (*(handle as *const ObfChain)).deobfuscate(dst, src) {
        1
    } else {
        0
    }
}

// --- WireGuard / AmneziaWG Cookie FFI ---

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_cookie_checker_new() -> usize {
    Box::into_raw(Box::new(CookieCheckerCore::new())) as usize
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_cookie_checker_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut CookieCheckerCore));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_cookie_checker_init(handle: usize, pk32: *const u8) {
    if handle == 0 || pk32.is_null() {
        return;
    }
    let mut pk = [0u8; 32];
    ptr::copy_nonoverlapping(pk32, pk.as_mut_ptr(), 32);
    (*(handle as *mut CookieCheckerCore)).init(&pk);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_cookie_checker_check_mac1(
    handle: usize,
    msg_ptr: *const u8,
    msg_len: usize,
) -> u8 {
    if handle == 0 {
        return 0;
    }
    let msg = slice_from_raw(msg_ptr, msg_len);
    if (*(handle as *const CookieCheckerCore)).check_mac1(msg) {
        1
    } else {
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_cookie_checker_check_mac2(
    handle: usize,
    msg_ptr: *const u8,
    msg_len: usize,
    src_ptr: *const u8,
    src_len: usize,
    now_ns: i64,
) -> u8 {
    if handle == 0 {
        return 0;
    }
    let msg = slice_from_raw(msg_ptr, msg_len);
    let src = slice_from_raw(src_ptr, src_len);
    if (*(handle as *const CookieCheckerCore)).check_mac2(msg, src, now_ns) {
        1
    } else {
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_cookie_checker_create_reply(
    handle: usize,
    msg_ptr: *const u8,
    msg_len: usize,
    src_ptr: *const u8,
    src_len: usize,
    now_ns: i64,
    out_nonce24: *mut u8,
    out_cookie32: *mut u8,
    out_err: *mut HiddifyBuf,
) -> i32 {
    if handle == 0 {
        return write_err(out_err, "invalid cookie checker handle".to_string());
    }
    let msg = slice_from_raw(msg_ptr, msg_len);
    let src = slice_from_raw(src_ptr, src_len);
    match (*(handle as *mut CookieCheckerCore)).create_reply(msg, src, now_ns) {
        Ok((nonce, cookie)) => {
            ptr::copy_nonoverlapping(nonce.as_ptr(), out_nonce24, 24);
            ptr::copy_nonoverlapping(cookie.as_ptr(), out_cookie32, 32);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_cookie_gen_new() -> usize {
    Box::into_raw(Box::new(CookieGeneratorCore::new())) as usize
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_cookie_gen_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut CookieGeneratorCore));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_cookie_gen_init(handle: usize, pk32: *const u8) {
    if handle == 0 || pk32.is_null() {
        return;
    }
    let mut pk = [0u8; 32];
    ptr::copy_nonoverlapping(pk32, pk.as_mut_ptr(), 32);
    (*(handle as *mut CookieGeneratorCore)).init(&pk);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_cookie_gen_consume_reply(
    handle: usize,
    nonce24: *const u8,
    cookie32: *const u8,
    now_ns: i64,
) -> u8 {
    if handle == 0 || nonce24.is_null() || cookie32.is_null() {
        return 0;
    }
    let mut nonce = [0u8; 24];
    let mut enc = [0u8; 32];
    ptr::copy_nonoverlapping(nonce24, nonce.as_mut_ptr(), 24);
    ptr::copy_nonoverlapping(cookie32, enc.as_mut_ptr(), 32);
    if (*(handle as *mut CookieGeneratorCore)).consume_reply(&nonce, &enc, now_ns) {
        1
    } else {
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_cookie_gen_add_macs(
    handle: usize,
    msg_ptr: *mut u8,
    msg_len: usize,
    now_ns: i64,
) {
    if handle == 0 || msg_ptr.is_null() || msg_len < 32 {
        return;
    }
    let msg = std::slice::from_raw_parts_mut(msg_ptr, msg_len);
    (*(handle as *mut CookieGeneratorCore)).add_macs(msg, now_ns);
}

// --- AllowedIPs Radix Trie FFI ---

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_allowedips_new() -> usize {
    Box::into_raw(Box::new(AllowedIpsCore::new())) as usize
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_allowedips_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut AllowedIpsCore));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_allowedips_insert(
    handle: usize,
    ip_ptr: *const u8,
    ip_len: usize,
    cidr: u8,
    peer_id: u64,
) {
    if handle == 0 {
        return;
    }
    let ip = slice_from_raw(ip_ptr, ip_len);
    (*(handle as *mut AllowedIpsCore)).insert(ip, cidr, peer_id);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_allowedips_remove(
    handle: usize,
    ip_ptr: *const u8,
    ip_len: usize,
    cidr: u8,
    peer_id: u64,
) {
    if handle == 0 {
        return;
    }
    let ip = slice_from_raw(ip_ptr, ip_len);
    (*(handle as *mut AllowedIpsCore)).remove(ip, cidr, peer_id);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_allowedips_remove_by_peer(handle: usize, peer_id: u64) {
    if handle == 0 {
        return;
    }
    (*(handle as *mut AllowedIpsCore)).remove_by_peer(peer_id);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_allowedips_lookup(
    handle: usize,
    ip_ptr: *const u8,
    ip_len: usize,
) -> u64 {
    if handle == 0 {
        return 0;
    }
    let ip = slice_from_raw(ip_ptr, ip_len);
    (*(handle as *const AllowedIpsCore)).lookup(ip)
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_allowedips_entries_for_peer(
    handle: usize,
    peer_id: u64,
    out_buf: *mut HiddifyBuf,
) {
    if handle == 0 {
        *out_buf = HiddifyBuf::empty();
        return;
    }
    let entries = (*(handle as *const AllowedIpsCore)).entries_for_peer(peer_id);
    let mut packed = Vec::with_capacity(entries.len() * 18);
    for (is_v6, bits, cidr) in entries {
        packed.push(if is_v6 { 1 } else { 0 });
        packed.push(cidr);
        packed.extend_from_slice(&bits);
    }
    *out_buf = HiddifyBuf::from_vec(packed);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_allowedips_is_empty(handle: usize) -> u8 {
    if handle == 0 {
        return 1;
    }
    if (*(handle as *const AllowedIpsCore)).is_empty() {
        1
    } else {
        0
    }
}

// --- Noise KDF & X25519 FFI ---

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_hmac1(
    key_ptr: *const u8,
    key_len: usize,
    in0_ptr: *const u8,
    in0_len: usize,
    out32: *mut u8,
) {
    let key = slice_from_raw(key_ptr, key_len);
    let in0 = slice_from_raw(in0_ptr, in0_len);
    let res = hmac1(key, in0);
    ptr::copy_nonoverlapping(res.as_ptr(), out32, 32);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_hmac2(
    key_ptr: *const u8,
    key_len: usize,
    in0_ptr: *const u8,
    in0_len: usize,
    in1_ptr: *const u8,
    in1_len: usize,
    out32: *mut u8,
) {
    let key = slice_from_raw(key_ptr, key_len);
    let in0 = slice_from_raw(in0_ptr, in0_len);
    let in1 = slice_from_raw(in1_ptr, in1_len);
    let res = hmac2(key, in0, in1);
    ptr::copy_nonoverlapping(res.as_ptr(), out32, 32);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_kdf1(
    key_ptr: *const u8,
    key_len: usize,
    in_ptr: *const u8,
    in_len: usize,
    t0_32: *mut u8,
) {
    let key = slice_from_raw(key_ptr, key_len);
    let input = slice_from_raw(in_ptr, in_len);
    let t0 = kdf1(key, input);
    ptr::copy_nonoverlapping(t0.as_ptr(), t0_32, 32);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_kdf2(
    key_ptr: *const u8,
    key_len: usize,
    in_ptr: *const u8,
    in_len: usize,
    t0_32: *mut u8,
    t1_32: *mut u8,
) {
    let key = slice_from_raw(key_ptr, key_len);
    let input = slice_from_raw(in_ptr, in_len);
    let (t0, t1) = kdf2(key, input);
    ptr::copy_nonoverlapping(t0.as_ptr(), t0_32, 32);
    ptr::copy_nonoverlapping(t1.as_ptr(), t1_32, 32);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_kdf3(
    key_ptr: *const u8,
    key_len: usize,
    in_ptr: *const u8,
    in_len: usize,
    t0_32: *mut u8,
    t1_32: *mut u8,
    t2_32: *mut u8,
) {
    let key = slice_from_raw(key_ptr, key_len);
    let input = slice_from_raw(in_ptr, in_len);
    let (t0, t1, t2) = kdf3(key, input);
    ptr::copy_nonoverlapping(t0.as_ptr(), t0_32, 32);
    ptr::copy_nonoverlapping(t1.as_ptr(), t1_32, 32);
    ptr::copy_nonoverlapping(t2.as_ptr(), t2_32, 32);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_x25519_pubkey(sk32: *const u8, out_pk32: *mut u8) {
    let mut sk = [0u8; 32];
    ptr::copy_nonoverlapping(sk32, sk.as_mut_ptr(), 32);
    let pk = x25519_public_key(&sk);
    ptr::copy_nonoverlapping(pk.as_ptr(), out_pk32, 32);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_x25519_shared_secret(
    sk32: *const u8,
    pk32: *const u8,
    out_ss32: *mut u8,
) -> i32 {
    let mut sk = [0u8; 32];
    let mut pk = [0u8; 32];
    ptr::copy_nonoverlapping(sk32, sk.as_mut_ptr(), 32);
    ptr::copy_nonoverlapping(pk32, pk.as_mut_ptr(), 32);
    match x25519_shared_secret(&sk, &pk) {
        Ok(ss) => {
            ptr::copy_nonoverlapping(ss.as_ptr(), out_ss32, 32);
            0
        }
        Err(_) => {
            ptr::write_bytes(out_ss32, 0, 32);
            -1
        }
    }
}

// --- WireGuard / AmneziaWG Replay, TAI64N, Noise Handshake, AEAD & AWG Tags FFI ---

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_replay_new() -> usize {
    Box::into_raw(Box::new(ReplayFilter::new())) as usize
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_replay_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut ReplayFilter));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_replay_reset(handle: usize) {
    if handle != 0 {
        (*(handle as *mut ReplayFilter)).reset();
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_replay_validate(
    handle: usize,
    counter: u64,
    limit: u64,
) -> u8 {
    if handle == 0 {
        return 0;
    }
    if (*(handle as *mut ReplayFilter)).validate_counter(counter, limit) {
        1
    } else {
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_tai64n_stamp(
    unix_secs: i64,
    nanos: u32,
    out12: *mut u8,
) {
    let ts = tai64n::stamp(unix_secs, nanos);
    ptr::copy_nonoverlapping(ts.as_ptr(), out12, 12);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_tai64n_after(t1: *const u8, t2: *const u8) -> u8 {
    let mut a = [0u8; 12];
    let mut b = [0u8; 12];
    ptr::copy_nonoverlapping(t1, a.as_mut_ptr(), 12);
    ptr::copy_nonoverlapping(t2, b.as_mut_ptr(), 12);
    if tai64n::after(&a, &b) { 1 } else { 0 }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_noise_initial_keys(out_ck32: *mut u8, out_hash32: *mut u8) {
    let ck = initial_chain_key();
    let h = initial_hash();
    ptr::copy_nonoverlapping(ck.as_ptr(), out_ck32, 32);
    ptr::copy_nonoverlapping(h.as_ptr(), out_hash32, 32);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_noise_mix_hash(
    h32: *const u8,
    data_ptr: *const u8,
    data_len: usize,
    out32: *mut u8,
) {
    let mut h = [0u8; 32];
    ptr::copy_nonoverlapping(h32, h.as_mut_ptr(), 32);
    let res = mix_hash(&h, slice_from_raw(data_ptr, data_len));
    ptr::copy_nonoverlapping(res.as_ptr(), out32, 32);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_noise_create_initiation(
    local_pub32: *const u8,
    remote_pub32: *const u8,
    precomputed_ss32: *const u8,
    now_secs: i64,
    now_nanos: u32,
    out_eph_priv32: *mut u8,
    out_eph_pub32: *mut u8,
    out_enc_static48: *mut u8,
    out_enc_ts28: *mut u8,
    out_ck32: *mut u8,
    out_hash32: *mut u8,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let mut lp = [0u8; 32];
    let mut rp = [0u8; 32];
    let mut ss = [0u8; 32];
    ptr::copy_nonoverlapping(local_pub32, lp.as_mut_ptr(), 32);
    ptr::copy_nonoverlapping(remote_pub32, rp.as_mut_ptr(), 32);
    ptr::copy_nonoverlapping(precomputed_ss32, ss.as_mut_ptr(), 32);
    match create_initiation(&lp, &rp, &ss, now_secs, now_nanos) {
        Ok(res) => {
            ptr::copy_nonoverlapping(res.local_ephemeral.as_ptr(), out_eph_priv32, 32);
            ptr::copy_nonoverlapping(res.ephemeral_pub.as_ptr(), out_eph_pub32, 32);
            ptr::copy_nonoverlapping(res.enc_static.as_ptr(), out_enc_static48, 48);
            ptr::copy_nonoverlapping(res.enc_timestamp.as_ptr(), out_enc_ts28, 28);
            ptr::copy_nonoverlapping(res.chain_key.as_ptr(), out_ck32, 32);
            ptr::copy_nonoverlapping(res.hash.as_ptr(), out_hash32, 32);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_noise_consume_init_stage1(
    local_priv32: *const u8,
    local_pub32: *const u8,
    eph_pub32: *const u8,
    enc_static48: *const u8,
    out_peer_pk32: *mut u8,
    out_ck32: *mut u8,
    out_hash32: *mut u8,
) -> i32 {
    let mut sk = [0u8; 32];
    let mut pk = [0u8; 32];
    let mut ep = [0u8; 32];
    let mut es = [0u8; 48];
    ptr::copy_nonoverlapping(local_priv32, sk.as_mut_ptr(), 32);
    ptr::copy_nonoverlapping(local_pub32, pk.as_mut_ptr(), 32);
    ptr::copy_nonoverlapping(eph_pub32, ep.as_mut_ptr(), 32);
    ptr::copy_nonoverlapping(enc_static48, es.as_mut_ptr(), 48);
    match consume_initiation_stage1(&sk, &pk, &ep, &es) {
        Ok(res) => {
            ptr::copy_nonoverlapping(res.peer_pk.as_ptr(), out_peer_pk32, 32);
            ptr::copy_nonoverlapping(res.chain_key.as_ptr(), out_ck32, 32);
            ptr::copy_nonoverlapping(res.hash.as_ptr(), out_hash32, 32);
            0
        }
        Err(_) => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_noise_consume_init_stage2(
    ck32: *const u8,
    hash32: *const u8,
    precomputed_ss32: *const u8,
    enc_ts28: *const u8,
    out_ts12: *mut u8,
    out_ck32: *mut u8,
    out_hash32: *mut u8,
) -> i32 {
    let mut ck = [0u8; 32];
    let mut h = [0u8; 32];
    let mut ss = [0u8; 32];
    let mut ets = [0u8; 28];
    ptr::copy_nonoverlapping(ck32, ck.as_mut_ptr(), 32);
    ptr::copy_nonoverlapping(hash32, h.as_mut_ptr(), 32);
    ptr::copy_nonoverlapping(precomputed_ss32, ss.as_mut_ptr(), 32);
    ptr::copy_nonoverlapping(enc_ts28, ets.as_mut_ptr(), 28);
    match consume_initiation_stage2(&ck, &h, &ss, &ets) {
        Ok(res) => {
            ptr::copy_nonoverlapping(res.timestamp.as_ptr(), out_ts12, 12);
            ptr::copy_nonoverlapping(res.chain_key.as_ptr(), out_ck32, 32);
            ptr::copy_nonoverlapping(res.hash.as_ptr(), out_hash32, 32);
            0
        }
        Err(_) => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_noise_create_response(
    ck32: *const u8,
    hash32: *const u8,
    remote_eph32: *const u8,
    remote_static32: *const u8,
    psk32: *const u8,
    out_eph_priv32: *mut u8,
    out_eph_pub32: *mut u8,
    out_enc_empty16: *mut u8,
    out_ck32: *mut u8,
    out_hash32: *mut u8,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let mut ck = [0u8; 32];
    let mut h = [0u8; 32];
    let mut re = [0u8; 32];
    let mut rs = [0u8; 32];
    let mut psk = [0u8; 32];
    ptr::copy_nonoverlapping(ck32, ck.as_mut_ptr(), 32);
    ptr::copy_nonoverlapping(hash32, h.as_mut_ptr(), 32);
    ptr::copy_nonoverlapping(remote_eph32, re.as_mut_ptr(), 32);
    ptr::copy_nonoverlapping(remote_static32, rs.as_mut_ptr(), 32);
    ptr::copy_nonoverlapping(psk32, psk.as_mut_ptr(), 32);
    match create_response(&ck, &h, &re, &rs, &psk) {
        Ok(res) => {
            ptr::copy_nonoverlapping(res.local_ephemeral.as_ptr(), out_eph_priv32, 32);
            ptr::copy_nonoverlapping(res.ephemeral_pub.as_ptr(), out_eph_pub32, 32);
            ptr::copy_nonoverlapping(res.enc_empty.as_ptr(), out_enc_empty16, 16);
            ptr::copy_nonoverlapping(res.chain_key.as_ptr(), out_ck32, 32);
            ptr::copy_nonoverlapping(res.hash.as_ptr(), out_hash32, 32);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_noise_consume_response(
    ck32: *const u8,
    hash32: *const u8,
    local_eph_priv32: *const u8,
    local_static_priv32: *const u8,
    psk32: *const u8,
    remote_eph32: *const u8,
    enc_empty16: *const u8,
    out_ck32: *mut u8,
    out_hash32: *mut u8,
) -> i32 {
    let mut ck = [0u8; 32];
    let mut h = [0u8; 32];
    let mut le = [0u8; 32];
    let mut ls = [0u8; 32];
    let mut psk = [0u8; 32];
    let mut re = [0u8; 32];
    let mut ee = [0u8; 16];
    ptr::copy_nonoverlapping(ck32, ck.as_mut_ptr(), 32);
    ptr::copy_nonoverlapping(hash32, h.as_mut_ptr(), 32);
    ptr::copy_nonoverlapping(local_eph_priv32, le.as_mut_ptr(), 32);
    ptr::copy_nonoverlapping(local_static_priv32, ls.as_mut_ptr(), 32);
    ptr::copy_nonoverlapping(psk32, psk.as_mut_ptr(), 32);
    ptr::copy_nonoverlapping(remote_eph32, re.as_mut_ptr(), 32);
    ptr::copy_nonoverlapping(enc_empty16, ee.as_mut_ptr(), 16);
    match consume_response(&ck, &h, &le, &ls, &psk, &re, &ee) {
        Ok(res) => {
            ptr::copy_nonoverlapping(res.chain_key.as_ptr(), out_ck32, 32);
            ptr::copy_nonoverlapping(res.hash.as_ptr(), out_hash32, 32);
            0
        }
        Err(_) => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_noise_derive_keys(
    ck32: *const u8,
    is_initiator: u8,
    out_send32: *mut u8,
    out_recv32: *mut u8,
) {
    let mut ck = [0u8; 32];
    ptr::copy_nonoverlapping(ck32, ck.as_mut_ptr(), 32);
    let (s, r) = derive_session_keys(&ck, is_initiator != 0);
    ptr::copy_nonoverlapping(s.as_ptr(), out_send32, 32);
    ptr::copy_nonoverlapping(r.as_ptr(), out_recv32, 32);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_aead_new(key32: *const u8) -> usize {
    let mut k = [0u8; 32];
    ptr::copy_nonoverlapping(key32, k.as_mut_ptr(), 32);
    Box::into_raw(Box::new(WgAead::new(&k))) as usize
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_aead_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut WgAead));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_aead_seal(
    handle: usize,
    nonce12: *const u8,
    aad_ptr: *const u8,
    aad_len: usize,
    buf_ptr: *mut u8,
    buf_cap: usize,
    plain_len: usize,
) -> isize {
    if handle == 0 || nonce12.is_null() {
        return -1;
    }
    let mut nonce = [0u8; 12];
    ptr::copy_nonoverlapping(nonce12, nonce.as_mut_ptr(), 12);
    let aad = slice_from_raw(aad_ptr, aad_len);
    let buf = if buf_ptr.is_null() || buf_cap == 0 {
        &mut [][..]
    } else {
        std::slice::from_raw_parts_mut(buf_ptr, buf_cap)
    };
    match (*(handle as *const WgAead)).seal_in_place(&nonce, aad, buf, plain_len) {
        Ok(n) => n as isize,
        Err(_) => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_aead_open(
    handle: usize,
    nonce12: *const u8,
    aad_ptr: *const u8,
    aad_len: usize,
    buf_ptr: *mut u8,
    ct_len: usize,
) -> isize {
    if handle == 0 || nonce12.is_null() || buf_ptr.is_null() {
        return -1;
    }
    let mut nonce = [0u8; 12];
    ptr::copy_nonoverlapping(nonce12, nonce.as_mut_ptr(), 12);
    let aad = slice_from_raw(aad_ptr, aad_len);
    let buf = std::slice::from_raw_parts_mut(buf_ptr, ct_len);
    match (*(handle as *const WgAead)).open_in_place(&nonce, aad, buf, ct_len) {
        Ok(n) => n as isize,
        Err(_) => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_awg_parse_magic(
    spec_ptr: *const u8,
    spec_len: usize,
    out_min: *mut u32,
    out_max: *mut u32,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let s = std::str::from_utf8(slice_from_raw(spec_ptr, spec_len)).unwrap_or("");
    match parse_magic_header(s) {
        Ok((min_v, max_v)) => {
            *out_min = min_v;
            *out_max = max_v;
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_awg_tag_parse(
    spec_ptr: *const u8,
    spec_len: usize,
    out_handle: *mut usize,
    out_packet_size: *mut usize,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let s = std::str::from_utf8(slice_from_raw(spec_ptr, spec_len)).unwrap_or("");
    match parse_tag_spec(s) {
        Ok(spec) => {
            *out_packet_size = spec.packet_size;
            *out_handle = Box::into_raw(Box::new(spec)) as usize;
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_awg_tag_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut TagPacketSpec));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_awg_tag_generate(
    handle: usize,
    counter: u64,
    now_unix: i64,
    out_wait_ms: *mut u32,
    out_buf: *mut HiddifyBuf,
) {
    if handle == 0 {
        *out_wait_ms = 0;
        *out_buf = HiddifyBuf::empty();
        return;
    }
    let (bytes, wait_ms) = (*(handle as *const TagPacketSpec)).generate(counter, now_unix);
    *out_wait_ms = wait_ms;
    *out_buf = HiddifyBuf::from_vec(bytes);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_awg_random_junk(
    count: usize,
    min_size: usize,
    max_size: usize,
    out_packed: *mut HiddifyBuf,
) {
    let pkts = generate_random_junk(count, min_size, max_size);
    let mut packed = Vec::new();
    for p in pkts {
        packed.extend_from_slice(&(p.len() as u32).to_le_bytes());
        packed.extend_from_slice(&p);
    }
    *out_packed = HiddifyBuf::from_vec(packed);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_awg_random_bytes(size: usize, out_buf: *mut HiddifyBuf) {
    *out_buf = HiddifyBuf::from_vec(generate_random_bytes(size));
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_batch_encrypt(
    items: *mut WgBatchEncryptItem,
    count: usize,
) {
    if items.is_null() || count == 0 {
        return;
    }
    let slice = std::slice::from_raw_parts_mut(items, count);
    wg_batch_encrypt(slice);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_batch_decrypt(
    items: *mut WgBatchDecryptItem,
    count: usize,
) {
    if items.is_null() || count == 0 {
        return;
    }
    let slice = std::slice::from_raw_parts_mut(items, count);
    wg_batch_decrypt(slice);
}

#[no_mangle]
pub extern "C" fn hiddify_wg_ratelimiter_new() -> usize {
    Box::into_raw(Box::new(Ratelimiter::new())) as usize
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_ratelimiter_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut Ratelimiter));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_ratelimiter_reset(handle: usize) {
    if handle != 0 {
        (*(handle as *const Ratelimiter)).reset();
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_ratelimiter_allow(
    handle: usize,
    ip_ptr: *const u8,
    ip_len: usize,
    now_ns: i64,
    out_first: *mut u8,
) -> u8 {
    if handle == 0 {
        if !out_first.is_null() {
            *out_first = 0;
        }
        return 0;
    }
    let ip = slice_from_raw(ip_ptr, ip_len);
    let (allowed, first) = (*(handle as *const Ratelimiter)).allow(ip, now_ns);
    if !out_first.is_null() {
        *out_first = if first { 1 } else { 0 };
    }
    if allowed { 1 } else { 0 }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_wg_ratelimiter_cleanup(handle: usize, now_ns: i64) -> u8 {
    if handle == 0 {
        return 1;
    }
    if (*(handle as *const Ratelimiter)).cleanup(now_ns) {
        1
    } else {
        0
    }
}
