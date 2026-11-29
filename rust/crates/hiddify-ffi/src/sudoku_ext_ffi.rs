use std::ptr;

use hiddify_sudoku::call_tunnel::{
    decode_frame_spans, decode_vp8_config, derive_secret_from_join_link, encode_frame,
    encode_vp8_config, looks_like_relay_frame, TunnelObfuscator,
};
use hiddify_sudoku::httpmask::{
    build_random_request_header, derive_tunnel_auth_key, join_path_root,
    looks_like_http_request_start, normalize_path_root, strip_path_root, trim_port_for_host,
    tunnel_auth_sign, tunnel_auth_token, tunnel_auth_verify, validate_http_request_line,
};
use hiddify_sudoku::kip::{
    decode_address_bytes, decode_kip_header, derive_psk_directional_bases,
    derive_session_directional_bases, encode_address, encode_kip_message, global_replay_allow,
    kip_user_hash_from_key, kip_user_hash_hex_from_key, x25519_shared_secret,
    HandshakeReplayProtector, KipClientHello, KipServerHello, KIP_NONCE_SIZE, KIP_PUB_SIZE,
    KIP_USER_HASH_SIZE,
};

use crate::{slice_from_raw, write_err, HiddifyBuf};

// --- Call Tunnel Obfuscator & Protocol FFI ---

#[repr(C)]
pub struct CTunnelDecodeResult {
    pub has_frame: u8,
    pub keepalive: u8,
    pub self_echo: u8,
    pub peer_restart: u8,
    pub peer_epoch: u32,
    pub payload: HiddifyBuf,
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tunnel_derive_secret(
    link_ptr: *const u8,
    link_len: usize,
    out_has_secret: *mut u8,
    out_buf: *mut HiddifyBuf,
) {
    let link = String::from_utf8_lossy(slice_from_raw(link_ptr, link_len));
    match derive_secret_from_join_link(&link) {
        Some(secret) => {
            *out_has_secret = 1;
            *out_buf = HiddifyBuf::from_vec(secret);
        }
        None => {
            *out_has_secret = 0;
            *out_buf = HiddifyBuf::empty();
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tunnel_obf_new(
    secret_ptr: *const u8,
    secret_len: usize,
    out_handle: *mut usize,
    out_epoch: *mut u32,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let secret = slice_from_raw(secret_ptr, secret_len);
    match TunnelObfuscator::new(secret) {
        Ok(obf) => {
            *out_epoch = obf.local_epoch();
            *out_handle = Box::into_raw(Box::new(obf)) as usize;
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tunnel_obf_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut TunnelObfuscator));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tunnel_obf_encode_keepalive(
    handle: usize,
    pad_len: isize,
    out_buf: *mut HiddifyBuf,
) {
    let obf = &*(handle as *const TunnelObfuscator);
    *out_buf = HiddifyBuf::from_vec(obf.encode_keepalive(pad_len));
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tunnel_obf_encode_data(
    handle: usize,
    ptr: *const u8,
    len: usize,
    out_buf: *mut HiddifyBuf,
) -> i32 {
    let obf = &*(handle as *const TunnelObfuscator);
    let payload = slice_from_raw(ptr, len);
    match obf.encode_data(payload) {
        Some(v) => {
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        None => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tunnel_obf_encrypt_payload(
    handle: usize,
    ptr: *const u8,
    len: usize,
    out_buf: *mut HiddifyBuf,
) -> i32 {
    let obf = &*(handle as *const TunnelObfuscator);
    let pt = slice_from_raw(ptr, len);
    match obf.encrypt_payload(pt) {
        Some(v) => {
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        None => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tunnel_obf_decrypt_payload(
    handle: usize,
    ptr: *const u8,
    len: usize,
    out_buf: *mut HiddifyBuf,
) -> i32 {
    let obf = &*(handle as *const TunnelObfuscator);
    let data = slice_from_raw(ptr, len);
    match obf.decrypt_payload(data) {
        Some(v) => {
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        None => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tunnel_obf_decode(
    handle: usize,
    ptr: *const u8,
    len: usize,
    out_res: *mut CTunnelDecodeResult,
) {
    let obf = &*(handle as *const TunnelObfuscator);
    let frame = slice_from_raw(ptr, len);
    let r = obf.decode(frame);
    *out_res = CTunnelDecodeResult {
        has_frame: u8::from(r.has_frame),
        keepalive: u8::from(r.keepalive),
        self_echo: u8::from(r.self_echo),
        peer_restart: u8::from(r.peer_restart),
        peer_epoch: r.peer_epoch,
        payload: HiddifyBuf::from_vec(r.payload),
    };
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tunnel_encode_frame(
    conn_id: u32,
    msg_type: u8,
    ptr: *const u8,
    len: usize,
    out_buf: *mut HiddifyBuf,
) {
    let payload = slice_from_raw(ptr, len);
    *out_buf = HiddifyBuf::from_vec(encode_frame(conn_id, msg_type, payload));
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tunnel_encode_vp8_config(
    fps: i32,
    batch: i32,
    track_count: i32,
    out_buf: *mut HiddifyBuf,
) {
    *out_buf = HiddifyBuf::from_vec(encode_vp8_config(fps, batch, track_count));
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tunnel_decode_vp8_config(
    ptr: *const u8,
    len: usize,
    out_fps: *mut u16,
    out_batch: *mut u16,
    out_tracks: *mut u16,
) -> i32 {
    let payload = slice_from_raw(ptr, len);
    match decode_vp8_config(payload) {
        Some((f, b, t)) => {
            *out_fps = f;
            *out_batch = b;
            *out_tracks = t;
            0
        }
        None => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tunnel_looks_like_relay_frame(
    ptr: *const u8,
    len: usize,
) -> u8 {
    u8::from(looks_like_relay_frame(slice_from_raw(ptr, len)))
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tunnel_decode_frame_spans(
    ptr: *const u8,
    len: usize,
    out_spans: *mut HiddifyBuf,
) {
    *out_spans = HiddifyBuf::from_vec(decode_frame_spans(slice_from_raw(ptr, len)));
}

// --- Sudoku KIP, Session Keys, Address & Replay FFI ---

#[no_mangle]
pub unsafe extern "C" fn hiddify_kip_encode_msg(
    typ: u8,
    ptr: *const u8,
    len: usize,
    out_buf: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    match encode_kip_message(typ, slice_from_raw(ptr, len)) {
        Ok(v) => {
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_kip_decode_header(
    hdr_ptr: *const u8,
    out_typ: *mut u8,
    out_len: *mut usize,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let hdr_slice = slice_from_raw(hdr_ptr, 6);
    let mut hdr = [0u8; 6];
    hdr.copy_from_slice(hdr_slice);
    match decode_kip_header(&hdr) {
        Ok((t, l)) => {
            *out_typ = t;
            *out_len = l;
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_kip_user_hash(
    psk_ptr: *const u8,
    psk_len: usize,
    out_hash: *mut u8,
) {
    let psk = String::from_utf8_lossy(slice_from_raw(psk_ptr, psk_len));
    let uh = kip_user_hash_from_key(&psk);
    ptr::copy_nonoverlapping(uh.as_ptr(), out_hash, KIP_USER_HASH_SIZE);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_kip_user_hash_hex(
    psk_ptr: *const u8,
    psk_len: usize,
    out_hex: *mut HiddifyBuf,
) {
    let psk = String::from_utf8_lossy(slice_from_raw(psk_ptr, psk_len));
    *out_hex = HiddifyBuf::from_vec(kip_user_hash_hex_from_key(&psk).into_bytes());
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_kip_client_hello_encode(
    ts_unix: i64,
    user_hash_ptr: *const u8,
    nonce_ptr: *const u8,
    pub_ptr: *const u8,
    features: u32,
    table_hint: u32,
    has_table_hint: u8,
    out_buf: *mut HiddifyBuf,
) {
    let mut uh = [0u8; KIP_USER_HASH_SIZE];
    uh.copy_from_slice(slice_from_raw(user_hash_ptr, KIP_USER_HASH_SIZE));
    let mut nonce = [0u8; KIP_NONCE_SIZE];
    nonce.copy_from_slice(slice_from_raw(nonce_ptr, KIP_NONCE_SIZE));
    let mut cpub = [0u8; KIP_PUB_SIZE];
    cpub.copy_from_slice(slice_from_raw(pub_ptr, KIP_PUB_SIZE));
    let ch = KipClientHello {
        timestamp_unix: ts_unix,
        user_hash: uh,
        nonce,
        client_pub: cpub,
        features,
        table_hint,
        has_table_hint: has_table_hint != 0,
    };
    *out_buf = HiddifyBuf::from_vec(ch.encode_payload());
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_kip_client_hello_decode(
    ptr: *const u8,
    len: usize,
    out_ts_unix: *mut i64,
    out_user_hash: *mut u8,
    out_nonce: *mut u8,
    out_pub: *mut u8,
    out_features: *mut u32,
    out_table_hint: *mut u32,
    out_has_hint: *mut u8,
    out_err: *mut HiddifyBuf,
) -> i32 {
    match KipClientHello::decode_payload(slice_from_raw(ptr, len)) {
        Ok(ch) => {
            *out_ts_unix = ch.timestamp_unix;
            ptr::copy_nonoverlapping(ch.user_hash.as_ptr(), out_user_hash, KIP_USER_HASH_SIZE);
            ptr::copy_nonoverlapping(ch.nonce.as_ptr(), out_nonce, KIP_NONCE_SIZE);
            ptr::copy_nonoverlapping(ch.client_pub.as_ptr(), out_pub, KIP_PUB_SIZE);
            *out_features = ch.features;
            *out_table_hint = ch.table_hint;
            *out_has_hint = u8::from(ch.has_table_hint);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_kip_server_hello_encode(
    nonce_ptr: *const u8,
    pub_ptr: *const u8,
    selected_feats: u32,
    out_buf: *mut HiddifyBuf,
) {
    let mut nonce = [0u8; KIP_NONCE_SIZE];
    nonce.copy_from_slice(slice_from_raw(nonce_ptr, KIP_NONCE_SIZE));
    let mut spub = [0u8; KIP_PUB_SIZE];
    spub.copy_from_slice(slice_from_raw(pub_ptr, KIP_PUB_SIZE));
    let sh = KipServerHello {
        nonce,
        server_pub: spub,
        selected_feats,
    };
    *out_buf = HiddifyBuf::from_vec(sh.encode_payload().to_vec());
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_kip_server_hello_decode(
    ptr: *const u8,
    len: usize,
    out_nonce: *mut u8,
    out_pub: *mut u8,
    out_selected_feats: *mut u32,
    out_err: *mut HiddifyBuf,
) -> i32 {
    match KipServerHello::decode_payload(slice_from_raw(ptr, len)) {
        Ok(sh) => {
            ptr::copy_nonoverlapping(sh.nonce.as_ptr(), out_nonce, KIP_NONCE_SIZE);
            ptr::copy_nonoverlapping(sh.server_pub.as_ptr(), out_pub, KIP_PUB_SIZE);
            *out_selected_feats = sh.selected_feats;
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_kip_derive_psk_bases(
    psk_ptr: *const u8,
    psk_len: usize,
    out_c2s: *mut u8,
    out_s2c: *mut u8,
) {
    let psk = String::from_utf8_lossy(slice_from_raw(psk_ptr, psk_len));
    let (c2s, s2c) = derive_psk_directional_bases(&psk);
    ptr::copy_nonoverlapping(c2s.as_ptr(), out_c2s, 32);
    ptr::copy_nonoverlapping(s2c.as_ptr(), out_s2c, 32);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_kip_derive_session_bases(
    psk_ptr: *const u8,
    psk_len: usize,
    shared_ptr: *const u8,
    shared_len: usize,
    nonce_ptr: *const u8,
    out_c2s: *mut u8,
    out_s2c: *mut u8,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let psk = String::from_utf8_lossy(slice_from_raw(psk_ptr, psk_len));
    let shared = slice_from_raw(shared_ptr, shared_len);
    let mut nonce = [0u8; KIP_NONCE_SIZE];
    nonce.copy_from_slice(slice_from_raw(nonce_ptr, KIP_NONCE_SIZE));
    match derive_session_directional_bases(&psk, shared, &nonce) {
        Ok((c2s, s2c)) => {
            ptr::copy_nonoverlapping(c2s.as_ptr(), out_c2s, 32);
            ptr::copy_nonoverlapping(s2c.as_ptr(), out_s2c, 32);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_kip_x25519_shared(
    priv_ptr: *const u8,
    priv_len: usize,
    pub_ptr: *const u8,
    pub_len: usize,
    out_shared: *mut u8,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let sk = slice_from_raw(priv_ptr, priv_len);
    let pk = slice_from_raw(pub_ptr, pub_len);
    match x25519_shared_secret(sk, pk) {
        Ok(shared) => {
            ptr::copy_nonoverlapping(shared.as_ptr(), out_shared, 32);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_kip_encode_address(
    addr_ptr: *const u8,
    addr_len: usize,
    out_buf: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let addr = match std::str::from_utf8(slice_from_raw(addr_ptr, addr_len)) {
        Ok(s) => s,
        Err(e) => return write_err(out_err, e.to_string()),
    };
    match encode_address(addr) {
        Ok(v) => {
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_kip_decode_address(
    wire_ptr: *const u8,
    wire_len: usize,
    out_str: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    match decode_address_bytes(slice_from_raw(wire_ptr, wire_len)) {
        Ok(s) => {
            *out_str = HiddifyBuf::from_vec(s.into_bytes());
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_kip_replay_new() -> usize {
    Box::into_raw(Box::new(HandshakeReplayProtector::new())) as usize
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_kip_replay_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut HandshakeReplayProtector));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_kip_replay_allow(
    handle: usize,
    user_ptr: *const u8,
    user_len: usize,
    nonce_ptr: *const u8,
    now_sec: i64,
    now_nsec: i32,
    ttl_ns: i64,
) -> u8 {
    let user = String::from_utf8_lossy(slice_from_raw(user_ptr, user_len));
    let mut nonce = [0u8; KIP_NONCE_SIZE];
    nonce.copy_from_slice(slice_from_raw(nonce_ptr, KIP_NONCE_SIZE));
    let now_ns = (now_sec as i128) * 1_000_000_000 + (now_nsec as i128);
    let ok = if handle == 0 {
        global_replay_allow(&user, nonce, now_ns, ttl_ns as i128)
    } else {
        let p = &*(handle as *const HandshakeReplayProtector);
        p.allow(&user, nonce, now_ns, ttl_ns as i128)
    };
    u8::from(ok)
}

// --- Sudoku HTTPMask FFI ---

#[no_mangle]
pub unsafe extern "C" fn hiddify_httpmask_normalize_root(
    ptr: *const u8,
    len: usize,
    out_buf: *mut HiddifyBuf,
) {
    let s = String::from_utf8_lossy(slice_from_raw(ptr, len));
    *out_buf = HiddifyBuf::from_vec(normalize_path_root(&s).into_bytes());
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_httpmask_join_root(
    root_ptr: *const u8,
    root_len: usize,
    path_ptr: *const u8,
    path_len: usize,
    out_buf: *mut HiddifyBuf,
) {
    let root = String::from_utf8_lossy(slice_from_raw(root_ptr, root_len));
    let path = String::from_utf8_lossy(slice_from_raw(path_ptr, path_len));
    *out_buf = HiddifyBuf::from_vec(join_path_root(&root, &path).into_bytes());
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_httpmask_strip_root(
    root_ptr: *const u8,
    root_len: usize,
    full_ptr: *const u8,
    full_len: usize,
    out_buf: *mut HiddifyBuf,
) -> u8 {
    let root = String::from_utf8_lossy(slice_from_raw(root_ptr, root_len));
    let full = String::from_utf8_lossy(slice_from_raw(full_ptr, full_len));
    match strip_path_root(&root, &full) {
        Some(stripped) => {
            *out_buf = HiddifyBuf::from_vec(stripped.into_bytes());
            1
        }
        None => {
            *out_buf = HiddifyBuf::empty();
            0
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_httpmask_auth_derive_key(
    key_ptr: *const u8,
    key_len: usize,
    out_key: *mut u8,
) -> u8 {
    let key = String::from_utf8_lossy(slice_from_raw(key_ptr, key_len));
    match derive_tunnel_auth_key(&key) {
        Some(derived) => {
            ptr::copy_nonoverlapping(derived.as_ptr(), out_key, 32);
            1
        }
        None => 0,
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_httpmask_auth_sign(
    auth_key_ptr: *const u8,
    mode_ptr: *const u8,
    mode_len: usize,
    method_ptr: *const u8,
    method_len: usize,
    path_ptr: *const u8,
    path_len: usize,
    ts: i64,
    out_sig: *mut u8,
) {
    let mut k = [0u8; 32];
    k.copy_from_slice(slice_from_raw(auth_key_ptr, 32));
    let mode = String::from_utf8_lossy(slice_from_raw(mode_ptr, mode_len));
    let method = String::from_utf8_lossy(slice_from_raw(method_ptr, method_len));
    let path = String::from_utf8_lossy(slice_from_raw(path_ptr, path_len));
    let sig = tunnel_auth_sign(&k, &mode, &method, &path, ts);
    ptr::copy_nonoverlapping(sig.as_ptr(), out_sig, 16);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_httpmask_auth_token(
    auth_key_ptr: *const u8,
    mode_ptr: *const u8,
    mode_len: usize,
    method_ptr: *const u8,
    method_len: usize,
    path_ptr: *const u8,
    path_len: usize,
    now_unix: i64,
    out_tok: *mut HiddifyBuf,
) {
    let mut k = [0u8; 32];
    k.copy_from_slice(slice_from_raw(auth_key_ptr, 32));
    let mode = String::from_utf8_lossy(slice_from_raw(mode_ptr, mode_len));
    let method = String::from_utf8_lossy(slice_from_raw(method_ptr, method_len));
    let path = String::from_utf8_lossy(slice_from_raw(path_ptr, path_len));
    let tok = tunnel_auth_token(&k, &mode, &method, &path, now_unix);
    *out_tok = HiddifyBuf::from_vec(tok.into_bytes());
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_httpmask_auth_verify(
    auth_key_ptr: *const u8,
    skew_sec: i64,
    val_ptr: *const u8,
    val_len: usize,
    mode_ptr: *const u8,
    mode_len: usize,
    method_ptr: *const u8,
    method_len: usize,
    path_ptr: *const u8,
    path_len: usize,
    now_unix: i64,
) -> u8 {
    let mut k = [0u8; 32];
    k.copy_from_slice(slice_from_raw(auth_key_ptr, 32));
    let val = String::from_utf8_lossy(slice_from_raw(val_ptr, val_len));
    let mode = String::from_utf8_lossy(slice_from_raw(mode_ptr, mode_len));
    let method = String::from_utf8_lossy(slice_from_raw(method_ptr, method_len));
    let path = String::from_utf8_lossy(slice_from_raw(path_ptr, path_len));
    u8::from(tunnel_auth_verify(
        &k, skew_sec, &val, &mode, &method, &path, now_unix,
    ))
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_httpmask_looks_like_http(ptr: *const u8, len: usize) -> u8 {
    u8::from(looks_like_http_request_start(slice_from_raw(ptr, len)))
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_httpmask_validate_req_line(ptr: *const u8, len: usize) -> u8 {
    u8::from(validate_http_request_line(slice_from_raw(ptr, len)))
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_httpmask_random_req_header(
    host_ptr: *const u8,
    host_len: usize,
    root_ptr: *const u8,
    root_len: usize,
    out_buf: *mut HiddifyBuf,
) {
    let host = String::from_utf8_lossy(slice_from_raw(host_ptr, host_len));
    let root = String::from_utf8_lossy(slice_from_raw(root_ptr, root_len));
    *out_buf = HiddifyBuf::from_vec(build_random_request_header(&host, &root));
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_httpmask_trim_port(
    host_ptr: *const u8,
    host_len: usize,
    out_buf: *mut HiddifyBuf,
) {
    let host = String::from_utf8_lossy(slice_from_raw(host_ptr, host_len));
    *out_buf = HiddifyBuf::from_vec(trim_port_for_host(&host).as_bytes().to_vec());
}
