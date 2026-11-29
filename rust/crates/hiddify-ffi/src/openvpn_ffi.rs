use std::ptr;

use hiddify_openvpn::compression::{
    decompress_lz4_block, CompressionAlgorithm, DataFramingEngine,
};
use hiddify_openvpn::control_wrap::{
    parse_named_pem, parse_static_key_material, parse_tls_crypt_v2_early_neg_flags,
    unwrap_tls_crypt_v2_client_key, ControlAuthCore, ControlCryptCore,
};
use hiddify_openvpn::data_codec::{
    pkcs7_pad, pkcs7_unpad, AeadDataCodec, CbcDataCodec, StreamDataCodec,
};
use hiddify_openvpn::fragment::FragmentEngine;
use hiddify_openvpn::key_method::{
    build_key_method2_payload, derive_tls_key_material_prf, openvpn_prf, openvpn_tls1_prf,
    parse_key_method2_payload,
};
use hiddify_openvpn::lzo::{compress_lzo_block, decompress_lzo_block};
use hiddify_openvpn::mss_clamp::apply_in_place as mss_clamp_apply_in_place;
use hiddify_openvpn::packet::{parse_packet, serialize_packet};
use hiddify_openvpn::reliable::{IncomingReliableState, OutgoingReliableState};
use hiddify_openvpn::replay::ReplayWindow;
use hiddify_openvpn::session_id_hmac::SessionIdHmacSigner;

use crate::{slice_from_raw, write_err, HiddifyBuf};

// --- ReplayWindow FFI ---

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_replay_new(window_size: u32, time_window_ns: i64) -> usize {
    Box::into_raw(Box::new(ReplayWindow::new(window_size, time_window_ns))) as usize
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_replay_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut ReplayWindow));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_replay_accept(
    handle: usize,
    packet_id: u32,
    now_ns: i64,
) -> u8 {
    if handle == 0 {
        return 0;
    }
    if (*(handle as *mut ReplayWindow)).accept(packet_id, now_ns) {
        1
    } else {
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_replay_accept_long(
    handle: usize,
    packet_id: u32,
    timestamp: u32,
    now_ns: i64,
) -> u8 {
    if handle == 0 {
        return 0;
    }
    if (*(handle as *mut ReplayWindow)).accept_long_form(packet_id, timestamp, now_ns) {
        1
    } else {
        0
    }
}

// --- SessionIdHmacSigner FFI ---

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_sid_hmac_new(
    handwindow: i64,
    out_handle: *mut usize,
    out_err: *mut HiddifyBuf,
) -> i32 {
    match SessionIdHmacSigner::new_random(handwindow) {
        Ok(s) => {
            *out_handle = Box::into_raw(Box::new(s)) as usize;
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_sid_hmac_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut SessionIdHmacSigner));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_sid_hmac_derive(
    handle: usize,
    client_sid8: *const u8,
    addr_ptr: *const u8,
    addr_len: usize,
    now_sec: i64,
    offset: i64,
    out_sid8: *mut u8,
) {
    if handle == 0 {
        return;
    }
    let mut csid = [0u8; 8];
    ptr::copy_nonoverlapping(client_sid8, csid.as_mut_ptr(), 8);
    let addr = slice_from_raw(addr_ptr, addr_len);
    let out = (*(handle as *const SessionIdHmacSigner)).derive_session_id_at(
        &csid, addr, now_sec, offset,
    );
    ptr::copy_nonoverlapping(out.as_ptr(), out_sid8, 8);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_sid_hmac_validate(
    handle: usize,
    client_sid8: *const u8,
    addr_ptr: *const u8,
    addr_len: usize,
    server_sid8: *const u8,
    now_sec: i64,
) -> u8 {
    if handle == 0 {
        return 0;
    }
    let mut csid = [0u8; 8];
    let mut ssid = [0u8; 8];
    ptr::copy_nonoverlapping(client_sid8, csid.as_mut_ptr(), 8);
    ptr::copy_nonoverlapping(server_sid8, ssid.as_mut_ptr(), 8);
    let addr = slice_from_raw(addr_ptr, addr_len);
    if (*(handle as *const SessionIdHmacSigner)).validate_at(&csid, addr, &ssid, now_sec) {
        1
    } else {
        0
    }
}

// --- LZO FFI ---

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_lzo_compress(
    in_ptr: *const u8,
    in_len: usize,
    out_buf: *mut HiddifyBuf,
) {
    let input = slice_from_raw(in_ptr, in_len);
    *out_buf = HiddifyBuf::from_vec(compress_lzo_block(input));
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_lzo_decompress(
    in_ptr: *const u8,
    in_len: usize,
    max_out: usize,
    out_buf: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let input = slice_from_raw(in_ptr, in_len);
    match decompress_lzo_block(input, max_out) {
        Ok(v) => {
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

// --- Fragmentation FFI ---

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_frag_new(
    initial_seq: u32,
    timeout_ns: i64,
    max_bytes: usize,
    max_packet_bytes: usize,
) -> usize {
    Box::into_raw(Box::new(FragmentEngine::new(
        initial_seq,
        timeout_ns,
        max_bytes,
        max_packet_bytes,
    ))) as usize
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_frag_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut FragmentEngine));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_frag_set_limits(
    handle: usize,
    timeout_ns: i64,
    max_bytes: usize,
    max_packet_bytes: usize,
) {
    if handle != 0 {
        (*(handle as *mut FragmentEngine)).set_limits(timeout_ns, max_bytes, max_packet_bytes);
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_frag_encode(
    handle: usize,
    payload_ptr: *const u8,
    payload_len: usize,
    fragment_size: i32,
    out_packed: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    if handle == 0 {
        return write_err(out_err, "invalid fragment handle".to_string());
    }
    let payload = slice_from_raw(payload_ptr, payload_len);
    match (*(handle as *mut FragmentEngine)).encode_fragments(payload, fragment_size) {
        Ok(frags) => {
            let total: usize = 4 + frags.iter().map(|f| 4 + f.len()).sum::<usize>();
            let mut packed = Vec::with_capacity(total);
            packed.extend_from_slice(&(frags.len() as u32).to_le_bytes());
            for f in frags {
                packed.extend_from_slice(&(f.len() as u32).to_le_bytes());
                packed.extend_from_slice(&f);
            }
            *out_packed = HiddifyBuf::from_vec(packed);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_frag_decode(
    handle: usize,
    payload_ptr: *const u8,
    payload_len: usize,
    now_ns: i64,
    out_complete: *mut u8,
    out_buf: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    if handle == 0 {
        return write_err(out_err, "invalid fragment handle".to_string());
    }
    let payload = slice_from_raw(payload_ptr, payload_len);
    match (*(handle as *mut FragmentEngine)).decode_fragment(payload, now_ns) {
        Ok(Some(v)) => {
            *out_complete = 1;
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        Ok(None) => {
            *out_complete = 0;
            *out_buf = HiddifyBuf::empty();
            0
        }
        Err(e) => {
            *out_complete = 0;
            write_err(out_err, e)
        }
    }
}

// --- Packet Wire Codec FFI (proto/packet.go) ---

#[repr(C)]
pub struct COvpnParsedPacket {
    pub opcode: u8,
    pub key_id: u8,
    pub peer_id: [u8; 3],
    pub local_session_id: [u8; 8],
    pub remote_session_id: [u8; 8],
    pub packet_id: u32,
    pub payload_offset: usize,
    pub payload_len: usize,
    pub ack_ids: HiddifyBuf, // packed u32 LE
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_packet_parse(
    raw_ptr: *const u8,
    raw_len: usize,
    out_pkt: *mut COvpnParsedPacket,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let raw = slice_from_raw(raw_ptr, raw_len);
    match parse_packet(raw) {
        Ok(p) => {
            let mut ack_bytes = Vec::with_capacity(p.ack_ids.len() * 4);
            for a in p.ack_ids {
                ack_bytes.extend_from_slice(&a.to_le_bytes());
            }
            *out_pkt = COvpnParsedPacket {
                opcode: p.opcode,
                key_id: p.key_id,
                peer_id: p.peer_id,
                local_session_id: p.local_session_id,
                remote_session_id: p.remote_session_id,
                packet_id: p.packet_id,
                payload_offset: p.payload_offset,
                payload_len: p.payload_len,
                ack_ids: HiddifyBuf::from_vec(ack_bytes),
            };
            0
        }
        Err((code, msg)) => {
            let _ = write_err(out_err, msg.to_string());
            code as i32
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_packet_serialize(
    opcode: u8,
    key_id: u8,
    peer_id3: *const u8,
    local_sid8: *const u8,
    ack_ids_ptr: *const u32,
    ack_count: usize,
    remote_sid8: *const u8,
    packet_id: u32,
    payload_ptr: *const u8,
    payload_len: usize,
    out_buf: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let mut pid = [0u8; 3];
    let mut lsid = [0u8; 8];
    let mut rsid = [0u8; 8];
    if !peer_id3.is_null() {
        ptr::copy_nonoverlapping(peer_id3, pid.as_mut_ptr(), 3);
    }
    if !local_sid8.is_null() {
        ptr::copy_nonoverlapping(local_sid8, lsid.as_mut_ptr(), 8);
    }
    if !remote_sid8.is_null() {
        ptr::copy_nonoverlapping(remote_sid8, rsid.as_mut_ptr(), 8);
    }
    let acks = if ack_ids_ptr.is_null() || ack_count == 0 {
        &[]
    } else {
        std::slice::from_raw_parts(ack_ids_ptr, ack_count)
    };
    let payload = slice_from_raw(payload_ptr, payload_len);
    match serialize_packet(opcode, key_id, &pid, &lsid, acks, &rsid, packet_id, payload) {
        Ok(v) => {
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        Err((code, msg)) => {
            let _ = write_err(out_err, msg.to_string());
            code as i32
        }
    }
}

// --- Key Method 2 & TLS1 PRF FFI ---

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_tls1_prf(
    secret_ptr: *const u8,
    secret_len: usize,
    seed_ptr: *const u8,
    seed_len: usize,
    out_len: usize,
    out_buf: *mut HiddifyBuf,
) {
    let secret = slice_from_raw(secret_ptr, secret_len);
    let seed = slice_from_raw(seed_ptr, seed_len);
    *out_buf = HiddifyBuf::from_vec(openvpn_tls1_prf(secret, seed, out_len));
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_prf(
    secret_ptr: *const u8,
    secret_len: usize,
    label_ptr: *const u8,
    label_len: usize,
    cseed_ptr: *const u8,
    cseed_len: usize,
    sseed_ptr: *const u8,
    sseed_len: usize,
    csid_ptr: *const u8,
    csid_len: usize,
    ssid_ptr: *const u8,
    ssid_len: usize,
    out_len: usize,
    out_buf: *mut HiddifyBuf,
) {
    let out = openvpn_prf(
        slice_from_raw(secret_ptr, secret_len),
        slice_from_raw(label_ptr, label_len),
        slice_from_raw(cseed_ptr, cseed_len),
        slice_from_raw(sseed_ptr, sseed_len),
        slice_from_raw(csid_ptr, csid_len),
        slice_from_raw(ssid_ptr, ssid_len),
        out_len,
    );
    *out_buf = HiddifyBuf::from_vec(out);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_derive_key_material_prf(
    pre_master_ptr: *const u8,
    pre_master_len: usize,
    cr1_ptr: *const u8,
    cr1_len: usize,
    sr1_ptr: *const u8,
    sr1_len: usize,
    cr2_ptr: *const u8,
    cr2_len: usize,
    sr2_ptr: *const u8,
    sr2_len: usize,
    csid8: *const u8,
    ssid8: *const u8,
    out256: *mut u8,
) {
    let mut csid = [0u8; 8];
    let mut ssid = [0u8; 8];
    ptr::copy_nonoverlapping(csid8, csid.as_mut_ptr(), 8);
    ptr::copy_nonoverlapping(ssid8, ssid.as_mut_ptr(), 8);
    let km = derive_tls_key_material_prf(
        slice_from_raw(pre_master_ptr, pre_master_len),
        slice_from_raw(cr1_ptr, cr1_len),
        slice_from_raw(sr1_ptr, sr1_len),
        slice_from_raw(cr2_ptr, cr2_len),
        slice_from_raw(sr2_ptr, sr2_len),
        &csid,
        &ssid,
    );
    ptr::copy_nonoverlapping(km.as_ptr(), out256, 256);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_km2_build(
    server: u8,
    pm_ptr: *const u8,
    pm_len: usize,
    r1_ptr: *const u8,
    r1_len: usize,
    r2_ptr: *const u8,
    r2_len: usize,
    opt_ptr: *const u8,
    opt_len: usize,
    user_ptr: *const u8,
    user_len: usize,
    pass_ptr: *const u8,
    pass_len: usize,
    pinfo_ptr: *const u8,
    pinfo_len: usize,
    out_buf: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    match build_key_method2_payload(
        server != 0,
        slice_from_raw(pm_ptr, pm_len),
        slice_from_raw(r1_ptr, r1_len),
        slice_from_raw(r2_ptr, r2_len),
        slice_from_raw(opt_ptr, opt_len),
        slice_from_raw(user_ptr, user_len),
        slice_from_raw(pass_ptr, pass_len),
        slice_from_raw(pinfo_ptr, pinfo_len),
    ) {
        Ok(v) => {
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[repr(C)]
pub struct COvpnKm2Parsed {
    pub pre_master: HiddifyBuf,
    pub random1: [u8; 32],
    pub random2: [u8; 32],
    pub options: HiddifyBuf,
    pub username: HiddifyBuf,
    pub password: HiddifyBuf,
    pub peer_info: HiddifyBuf,
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_km2_parse(
    payload_ptr: *const u8,
    payload_len: usize,
    server: u8,
    out_msg: *mut COvpnKm2Parsed,
    out_err: *mut HiddifyBuf,
) -> i32 {
    match parse_key_method2_payload(slice_from_raw(payload_ptr, payload_len), server != 0) {
        Ok(m) => {
            *out_msg = COvpnKm2Parsed {
                pre_master: HiddifyBuf::from_vec(m.pre_master),
                random1: m.random1,
                random2: m.random2,
                options: HiddifyBuf::from_vec(m.options),
                username: HiddifyBuf::from_vec(m.username),
                password: HiddifyBuf::from_vec(m.password),
                peer_info: HiddifyBuf::from_vec(m.peer_info),
            };
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

// --- Control Wrap (tls-auth / tls-crypt / tls-crypt-v2 / PEM) FFI ---

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_ctrl_auth_new(
    mat_ptr: *const u8,
    mat_len: usize,
    key_dir: i32,
    auth_ptr: *const u8,
    auth_len: usize,
    out_handle: *mut usize,
    out_digest_size: *mut usize,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let mat = slice_from_raw(mat_ptr, mat_len);
    let auth_name = String::from_utf8_lossy(slice_from_raw(auth_ptr, auth_len));
    match ControlAuthCore::from_material(mat, key_dir, &auth_name) {
        Ok(c) => {
            *out_digest_size = c.digest_size();
            *out_handle = Box::into_raw(Box::new(c)) as usize;
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_ctrl_auth_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut ControlAuthCore));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_ctrl_auth_clone_session(handle: usize) -> usize {
    if handle == 0 {
        return 0;
    }
    Box::into_raw(Box::new((*(handle as *const ControlAuthCore)).new_session())) as usize
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_ctrl_auth_seed_next_id(
    handle: usize,
    next_id: u32,
    now_sec: u32,
) {
    if handle != 0 {
        (*(handle as *mut ControlAuthCore)).seed_next_id(next_id, now_sec);
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_ctrl_auth_encode(
    handle: usize,
    raw_ptr: *const u8,
    raw_len: usize,
    now_sec: u32,
    out_buf: *mut HiddifyBuf,
) {
    let raw = slice_from_raw(raw_ptr, raw_len);
    if handle == 0 {
        *out_buf = HiddifyBuf::from_vec(raw.to_vec());
        return;
    }
    *out_buf = HiddifyBuf::from_vec((*(handle as *mut ControlAuthCore)).encode(raw, now_sec));
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_ctrl_auth_decode(
    handle: usize,
    raw_ptr: *const u8,
    raw_len: usize,
    now_ns: i64,
    out_buf: *mut HiddifyBuf,
) -> u8 {
    if handle == 0 {
        return 0;
    }
    let raw = slice_from_raw(raw_ptr, raw_len);
    match (*(handle as *mut ControlAuthCore)).decode(raw, now_ns) {
        Some(v) => {
            *out_buf = HiddifyBuf::from_vec(v);
            1
        }
        None => 0,
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_ctrl_crypt_new(
    mat_ptr: *const u8,
    mat_len: usize,
    key_dir: i32,
    out_handle: *mut usize,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let mat = slice_from_raw(mat_ptr, mat_len);
    match ControlCryptCore::from_material(mat, key_dir) {
        Ok(c) => {
            *out_handle = Box::into_raw(Box::new(c)) as usize;
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_ctrl_crypt_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut ControlCryptCore));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_ctrl_crypt_clone_session(handle: usize) -> usize {
    if handle == 0 {
        return 0;
    }
    Box::into_raw(Box::new((*(handle as *const ControlCryptCore)).new_session())) as usize
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_ctrl_crypt_seed_next_id(
    handle: usize,
    next_id: u32,
    now_sec: u32,
) {
    if handle != 0 {
        (*(handle as *mut ControlCryptCore)).seed_next_id(next_id, now_sec);
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_ctrl_crypt_encode(
    handle: usize,
    raw_ptr: *const u8,
    raw_len: usize,
    now_sec: u32,
    out_buf: *mut HiddifyBuf,
) {
    let raw = slice_from_raw(raw_ptr, raw_len);
    if handle == 0 {
        *out_buf = HiddifyBuf::from_vec(raw.to_vec());
        return;
    }
    *out_buf = HiddifyBuf::from_vec((*(handle as *mut ControlCryptCore)).encode(raw, now_sec));
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_ctrl_crypt_decode(
    handle: usize,
    raw_ptr: *const u8,
    raw_len: usize,
    now_ns: i64,
    out_buf: *mut HiddifyBuf,
) -> u8 {
    if handle == 0 {
        return 0;
    }
    let raw = slice_from_raw(raw_ptr, raw_len);
    match (*(handle as *mut ControlCryptCore)).decode(raw, now_ns) {
        Some(v) => {
            *out_buf = HiddifyBuf::from_vec(v);
            1
        }
        None => 0,
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_unwrap_crypt_v2_client_key(
    wkc_ptr: *const u8,
    wkc_len: usize,
    skey_ptr: *const u8,
    skey_len: usize,
    out_buf: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    match unwrap_tls_crypt_v2_client_key(
        slice_from_raw(wkc_ptr, wkc_len),
        slice_from_raw(skey_ptr, skey_len),
    ) {
        Ok(v) => {
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_parse_early_neg_flags(
    payload_ptr: *const u8,
    payload_len: usize,
    out_flags: *mut u16,
    out_err: *mut HiddifyBuf,
) -> i32 {
    match parse_tls_crypt_v2_early_neg_flags(slice_from_raw(payload_ptr, payload_len)) {
        Ok(f) => {
            *out_flags = f;
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_parse_static_key(
    raw_ptr: *const u8,
    raw_len: usize,
    out256: *mut u8,
    out_err: *mut HiddifyBuf,
) -> i32 {
    match parse_static_key_material(slice_from_raw(raw_ptr, raw_len)) {
        Ok(k) => {
            ptr::copy_nonoverlapping(k.as_ptr(), out256, 256);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_parse_named_pem(
    raw_ptr: *const u8,
    raw_len: usize,
    typ_ptr: *const u8,
    typ_len: usize,
    out_buf: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let typ = String::from_utf8_lossy(slice_from_raw(typ_ptr, typ_len));
    match parse_named_pem(slice_from_raw(raw_ptr, raw_len), &typ) {
        Ok(v) => {
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

// --- Data Channel Codecs FFI (AEAD, CBC, Static, Stream) ---

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_aead_new(
    km_ptr: *const u8,
    km_len: usize,
    server: u8,
    cipher_ptr: *const u8,
    cipher_len: usize,
    replay_size: u32,
    replay_time_ns: i64,
    out_handle: *mut usize,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let km = slice_from_raw(km_ptr, km_len);
    let cipher = String::from_utf8_lossy(slice_from_raw(cipher_ptr, cipher_len));
    match AeadDataCodec::new(km, server != 0, &cipher, replay_size, replay_time_ns) {
        Ok(c) => {
            *out_handle = Box::into_raw(Box::new(c)) as usize;
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_aead_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut AeadDataCodec));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_aead_encode(
    handle: usize,
    packet_id: u32,
    aad_ptr: *const u8,
    aad_len: usize,
    payload_ptr: *const u8,
    payload_len: usize,
    out_buf: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    if handle == 0 {
        return write_err(out_err, "invalid aead handle".to_string());
    }
    match (*(handle as *const AeadDataCodec)).encode(
        packet_id,
        slice_from_raw(aad_ptr, aad_len),
        slice_from_raw(payload_ptr, payload_len),
    ) {
        Ok(v) => {
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_aead_decode(
    handle: usize,
    aad_ptr: *const u8,
    aad_len: usize,
    payload_ptr: *const u8,
    payload_len: usize,
    now_ns: i64,
    out_packet_id: *mut u32,
    out_buf: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    if handle == 0 {
        return write_err(out_err, "invalid aead handle".to_string());
    }
    match (*(handle as *mut AeadDataCodec)).decode(
        slice_from_raw(aad_ptr, aad_len),
        slice_from_raw(payload_ptr, payload_len),
        now_ns,
    ) {
        Ok((pid, v)) => {
            *out_packet_id = pid;
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_cbc_new_tls(
    km_ptr: *const u8,
    km_len: usize,
    server: u8,
    cipher_ptr: *const u8,
    cipher_len: usize,
    auth_ptr: *const u8,
    auth_len: usize,
    replay_size: u32,
    replay_time_ns: i64,
    out_handle: *mut usize,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let km = slice_from_raw(km_ptr, km_len);
    let cipher = String::from_utf8_lossy(slice_from_raw(cipher_ptr, cipher_len));
    let auth = String::from_utf8_lossy(slice_from_raw(auth_ptr, auth_len));
    match CbcDataCodec::new_tls(km, server != 0, &cipher, &auth, replay_size, replay_time_ns) {
        Ok(c) => {
            *out_handle = Box::into_raw(Box::new(c)) as usize;
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_cbc_new_static(
    km_ptr: *const u8,
    km_len: usize,
    key_dir: i32,
    cipher_ptr: *const u8,
    cipher_len: usize,
    auth_ptr: *const u8,
    auth_len: usize,
    send_ts: u32,
    replay_size: u32,
    replay_time_ns: i64,
    out_handle: *mut usize,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let km = slice_from_raw(km_ptr, km_len);
    let cipher = String::from_utf8_lossy(slice_from_raw(cipher_ptr, cipher_len));
    let auth = String::from_utf8_lossy(slice_from_raw(auth_ptr, auth_len));
    match CbcDataCodec::new_static(
        km,
        key_dir,
        &cipher,
        &auth,
        send_ts,
        replay_size,
        replay_time_ns,
    ) {
        Ok(c) => {
            *out_handle = Box::into_raw(Box::new(c)) as usize;
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_cbc_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut CbcDataCodec));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_cbc_encoded_len(handle: usize, payload_len: usize) -> usize {
    if handle == 0 {
        return 0;
    }
    (*(handle as *const CbcDataCodec)).encoded_length(payload_len)
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_cbc_encode(
    handle: usize,
    packet_id: u32,
    payload_ptr: *const u8,
    payload_len: usize,
    out_buf: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    if handle == 0 {
        return write_err(out_err, "invalid cbc handle".to_string());
    }
    match (*(handle as *const CbcDataCodec))
        .encode(packet_id, slice_from_raw(payload_ptr, payload_len))
    {
        Ok(v) => {
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_cbc_decode(
    handle: usize,
    payload_ptr: *const u8,
    payload_len: usize,
    now_ns: i64,
    out_packet_id: *mut u32,
    out_buf: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    if handle == 0 {
        return write_err(out_err, "invalid cbc handle".to_string());
    }
    match (*(handle as *mut CbcDataCodec)).decode(slice_from_raw(payload_ptr, payload_len), now_ns)
    {
        Ok((pid, v)) => {
            *out_packet_id = pid;
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_stream_new(
    km_ptr: *const u8,
    km_len: usize,
    server: u8,
    cipher_ptr: *const u8,
    cipher_len: usize,
    auth_ptr: *const u8,
    auth_len: usize,
    send_ts: u32,
    replay_size: u32,
    replay_time_ns: i64,
    out_handle: *mut usize,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let km = slice_from_raw(km_ptr, km_len);
    let cipher = String::from_utf8_lossy(slice_from_raw(cipher_ptr, cipher_len));
    let auth = String::from_utf8_lossy(slice_from_raw(auth_ptr, auth_len));
    match StreamDataCodec::new(
        km,
        server != 0,
        &cipher,
        &auth,
        send_ts,
        replay_size,
        replay_time_ns,
    ) {
        Ok(c) => {
            *out_handle = Box::into_raw(Box::new(c)) as usize;
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_stream_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut StreamDataCodec));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_stream_encoded_len(
    handle: usize,
    payload_len: usize,
) -> usize {
    if handle == 0 {
        return 0;
    }
    (*(handle as *const StreamDataCodec)).encoded_length(payload_len)
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_stream_encode(
    handle: usize,
    packet_id: u32,
    payload_ptr: *const u8,
    payload_len: usize,
    out_buf: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    if handle == 0 {
        return write_err(out_err, "invalid stream handle".to_string());
    }
    match (*(handle as *const StreamDataCodec))
        .encode(packet_id, slice_from_raw(payload_ptr, payload_len))
    {
        Ok(v) => {
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_stream_decode(
    handle: usize,
    payload_ptr: *const u8,
    payload_len: usize,
    now_ns: i64,
    out_packet_id: *mut u32,
    out_buf: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    if handle == 0 {
        return write_err(out_err, "invalid stream handle".to_string());
    }
    match (*(handle as *mut StreamDataCodec))
        .decode(slice_from_raw(payload_ptr, payload_len), now_ns)
    {
        Ok((pid, v)) => {
            *out_packet_id = pid;
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_pkcs7_pad(
    in_ptr: *const u8,
    in_len: usize,
    block_size: usize,
    out_buf: *mut HiddifyBuf,
) -> i32 {
    if block_size == 0 {
        return -1;
    }
    *out_buf = HiddifyBuf::from_vec(pkcs7_pad(slice_from_raw(in_ptr, in_len), block_size));
    0
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_pkcs7_unpad(
    in_ptr: *const u8,
    in_len: usize,
    block_size: usize,
    out_buf: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    match pkcs7_unpad(slice_from_raw(in_ptr, in_len), block_size) {
        Ok(v) => {
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

// --- OpenVPN Data Framing (Compression + Fragmentation), MSS Clamp & Reliable FFI ---

fn pack_u32_slice(ids: &[u32]) -> HiddifyBuf {
    if ids.is_empty() {
        return HiddifyBuf::empty();
    }
    let mut buf = Vec::with_capacity(ids.len() * 4);
    for &id in ids {
        buf.extend_from_slice(&id.to_le_bytes());
    }
    HiddifyBuf::from_vec(buf)
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_framing_new(
    algorithm: u8,
    swap: u8,
    adaptive: u8,
    compress_outbound: u8,
    fragment_size: i32,
    initial_seq: u32,
    timeout_ns: i64,
    max_bytes: usize,
    max_packet_bytes: usize,
) -> usize {
    Box::into_raw(Box::new(DataFramingEngine::new(
        CompressionAlgorithm::from_u8(algorithm),
        swap != 0,
        adaptive != 0,
        compress_outbound != 0,
        fragment_size,
        initial_seq,
        timeout_ns,
        max_bytes,
        max_packet_bytes,
    ))) as usize
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_framing_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut DataFramingEngine));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_framing_set_limits(
    handle: usize,
    timeout_ns: i64,
    max_bytes: usize,
    max_packet_bytes: usize,
) {
    if handle != 0 {
        (*(handle as *mut DataFramingEngine)).set_fragment_limits(
            timeout_ns,
            max_bytes,
            max_packet_bytes,
        );
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_framing_encode(
    handle: usize,
    payload_ptr: *const u8,
    payload_len: usize,
    fragment_size: i32,
    now_ns: i64,
    out_packed: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    if handle == 0 {
        return write_err(out_err, "invalid framing handle".to_string());
    }
    match (*(handle as *mut DataFramingEngine)).encode(
        slice_from_raw(payload_ptr, payload_len),
        fragment_size,
        now_ns,
    ) {
        Ok(frags) => {
            let mut packed = Vec::new();
            for f in frags {
                packed.extend_from_slice(&(f.len() as u32).to_le_bytes());
                packed.extend_from_slice(&f);
            }
            *out_packed = HiddifyBuf::from_vec(packed);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_framing_decode(
    handle: usize,
    payload_ptr: *const u8,
    payload_len: usize,
    now_ns: i64,
    out_complete: *mut u8,
    out_buf: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    if handle == 0 {
        return write_err(out_err, "invalid framing handle".to_string());
    }
    match (*(handle as *mut DataFramingEngine))
        .decode(slice_from_raw(payload_ptr, payload_len), now_ns)
    {
        Ok(Some(v)) => {
            *out_complete = 1;
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        Ok(None) => {
            *out_complete = 0;
            *out_buf = HiddifyBuf::empty();
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_lz4_decompress_block(
    in_ptr: *const u8,
    in_len: usize,
    out_buf: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    match decompress_lz4_block(slice_from_raw(in_ptr, in_len)) {
        Ok(v) => {
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_mss_clamp_in_place(
    pkt_ptr: *mut u8,
    pkt_len: usize,
    max_segment_size: u16,
) -> u8 {
    if pkt_ptr.is_null() || pkt_len == 0 {
        return 0;
    }
    let pkt = std::slice::from_raw_parts_mut(pkt_ptr, pkt_len);
    if mss_clamp_apply_in_place(pkt, max_segment_size) {
        1
    } else {
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_rel_out_new() -> usize {
    Box::into_raw(Box::new(OutgoingReliableState::new())) as usize
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_rel_out_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut OutgoingReliableState));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_rel_out_has_capacity(handle: usize) -> u8 {
    if handle == 0 {
        return 0;
    }
    if (*(handle as *const OutgoingReliableState)).has_send_capacity() {
        1
    } else {
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_rel_out_insert(handle: usize, packet_id: u32) -> u8 {
    if handle == 0 {
        return 0;
    }
    if (*(handle as *mut OutgoingReliableState)).insert_in_flight(packet_id) {
        1
    } else {
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_rel_out_on_incoming(
    handle: usize,
    opcode: u8,
    packet_id: u32,
    ack_ids_ptr: *const u32,
    ack_ids_len: usize,
    out_removed: *mut HiddifyBuf,
) {
    if handle == 0 {
        *out_removed = HiddifyBuf::empty();
        return;
    }
    let acks = if ack_ids_ptr.is_null() || ack_ids_len == 0 {
        &[][..]
    } else {
        std::slice::from_raw_parts(ack_ids_ptr, ack_ids_len)
    };
    let removed = (*(handle as *mut OutgoingReliableState)).on_incoming(opcode, packet_id, acks);
    *out_removed = pack_u32_slice(&removed);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_rel_out_pending_ack_count(handle: usize) -> usize {
    if handle == 0 {
        return 0;
    }
    (*(handle as *const OutgoingReliableState)).pending_ack_count()
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_rel_out_take_acks(
    handle: usize,
    max_count: usize,
    out_acks: *mut HiddifyBuf,
) {
    if handle == 0 {
        *out_acks = HiddifyBuf::empty();
        return;
    }
    let acks = (*(handle as *mut OutgoingReliableState)).take_ack_ids(max_count);
    *out_acks = pack_u32_slice(&acks);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_rel_out_return_acks(
    handle: usize,
    ack_ids_ptr: *const u32,
    ack_ids_len: usize,
) {
    if handle == 0 || ack_ids_ptr.is_null() || ack_ids_len == 0 {
        return;
    }
    let acks = std::slice::from_raw_parts(ack_ids_ptr, ack_ids_len);
    (*(handle as *mut OutgoingReliableState)).return_ack_ids(acks);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_rel_out_has_in_flight(handle: usize) -> u8 {
    if handle == 0 {
        return 0;
    }
    if (*(handle as *const OutgoingReliableState)).has_in_flight() {
        1
    } else {
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_rel_out_packets_ready(
    handle: usize,
    now_ns: i64,
    out_ids: *mut HiddifyBuf,
) {
    if handle == 0 {
        *out_ids = HiddifyBuf::empty();
        return;
    }
    let ready = (*(handle as *mut OutgoingReliableState)).packets_ready_to_send(now_ns);
    *out_ids = pack_u32_slice(&ready);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_rel_in_new() -> usize {
    Box::into_raw(Box::new(IncomingReliableState::new())) as usize
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_rel_in_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut IncomingReliableState));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_rel_in_try_insert(handle: usize, packet_id: u32) -> u8 {
    if handle == 0 {
        return 0;
    }
    if (*(handle as *mut IncomingReliableState)).try_insert(packet_id) {
        1
    } else {
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_rel_in_next_ordered(
    handle: usize,
    out_ids: *mut HiddifyBuf,
) {
    if handle == 0 {
        *out_ids = HiddifyBuf::empty();
        return;
    }
    let ready = (*(handle as *mut IncomingReliableState)).next_ordered_sequence();
    *out_ids = pack_u32_slice(&ready);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_pipeline_encode_batch(
    codec_kind: u8,
    codec_handle: usize,
    opcode: u8,
    key_id: u8,
    aad_ptr: *const u8,
    aad_len: usize,
    packet_ids_ptr: *const u32,
    count: usize,
    packed_payloads_ptr: *const u8,
    packed_payloads_len: usize,
    out_packed: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let aad = slice_from_raw(aad_ptr, aad_len);
    let pids = if packet_ids_ptr.is_null() || count == 0 {
        &[][..]
    } else {
        std::slice::from_raw_parts(packet_ids_ptr, count)
    };
    let packed = slice_from_raw(packed_payloads_ptr, packed_payloads_len);
    let mut payloads: Vec<&[u8]> = Vec::with_capacity(count);
    let mut off = 0usize;
    for _ in 0..count {
        if off + 4 > packed.len() {
            return write_err(out_err, "truncated packed payloads".to_string());
        }
        let plen = u32::from_le_bytes(packed[off..off + 4].try_into().unwrap()) as usize;
        off += 4;
        if off + plen > packed.len() {
            return write_err(out_err, "truncated packed payload body".to_string());
        }
        payloads.push(&packed[off..off + plen]);
        off += plen;
    }
    match hiddify_openvpn::pipeline::encode_batch(
        codec_kind,
        codec_handle,
        opcode,
        key_id,
        aad,
        pids,
        &payloads,
    ) {
        Ok(entries) => {
            *out_packed = HiddifyBuf::from_vec(hiddify_openvpn::pipeline::pack_encoded_batch(&entries));
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ovpn_pipeline_decode_batch(
    codec_kind: u8,
    codec_handle: usize,
    framing_handle: usize,
    mss_clamp_size: u16,
    now_ns: i64,
    stop_on_decode_err: u8,
    packed_inputs_ptr: *const u8,
    packed_inputs_len: usize,
    out_packed: *mut HiddifyBuf,
) {
    let packed = slice_from_raw(packed_inputs_ptr, packed_inputs_len);
    if packed.len() < 4 {
        *out_packed = HiddifyBuf::from_vec(0u32.to_le_bytes().to_vec());
        return;
    }
    let count = u32::from_le_bytes(packed[0..4].try_into().unwrap()) as usize;
    let mut inputs: Vec<(&[u8], &[u8])> = Vec::with_capacity(count.min(1024));
    let mut off = 4usize;
    for _ in 0..count {
        if off + 5 > packed.len() {
            break;
        }
        let aad_len = packed[off] as usize;
        off += 1;
        if off + aad_len + 4 > packed.len() {
            break;
        }
        let aad = &packed[off..off + aad_len];
        off += aad_len;
        let plen = u32::from_le_bytes(packed[off..off + 4].try_into().unwrap()) as usize;
        off += 4;
        if off + plen > packed.len() {
            break;
        }
        let payload = &packed[off..off + plen];
        off += plen;
        inputs.push((aad, payload));
    }
    let entries = hiddify_openvpn::pipeline::decode_batch(
        codec_kind,
        codec_handle,
        framing_handle,
        mss_clamp_size,
        now_ns,
        stop_on_decode_err != 0,
        &inputs,
    );
    *out_packed = HiddifyBuf::from_vec(hiddify_openvpn::pipeline::pack_decoded_batch(&entries));
}
