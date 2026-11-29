use std::ptr;

use hiddify_wg::{
    build_fake_packets, expand_packet, quic_client_initial_keys, quic_header_mask,
    quic_initial_packets, rand_between, validate_fake_templates, wg_derive_public_key,
    WgProbeState,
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
