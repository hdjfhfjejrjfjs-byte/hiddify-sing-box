use std::ptr;

use hiddify_vmess::crypto::{
    fnv1a_32, generate_chacha20_key, vmess_alter_id, vmess_auth_id, vmess_key,
    VmessAeadCipher, VmessAeadLengthCodec, VmessAesCfb, VmessStreamLengthCodec,
};
use hiddify_vmess::kdf::kdf;
use hiddify_vmess::xudp::{encode_xudp_header, parse_xudp_keep_tail};

use crate::{slice_from_raw, write_err, HiddifyBuf};

fn unpack_byte_slices(raw: &[u8]) -> Vec<&[u8]> {
    if raw.len() < 4 {
        return Vec::new();
    }
    let count = u32::from_le_bytes(raw[0..4].try_into().unwrap()) as usize;
    let mut off = 4usize;
    let mut out = Vec::with_capacity(count.min(64));
    for _ in 0..count {
        if off + 4 > raw.len() {
            break;
        }
        let n = u32::from_le_bytes(raw[off..off + 4].try_into().unwrap()) as usize;
        off += 4;
        if off + n > raw.len() {
            break;
        }
        out.push(&raw[off..off + n]);
        off += n;
    }
    out
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vmess_kdf(
    key_ptr: *const u8,
    key_len: usize,
    salt_ptr: *const u8,
    salt_len: usize,
    path_packed_ptr: *const u8,
    path_packed_len: usize,
    out32: *mut u8,
) {
    let key = slice_from_raw(key_ptr, key_len);
    let salt = slice_from_raw(salt_ptr, salt_len);
    let path_raw = slice_from_raw(path_packed_ptr, path_packed_len);
    let path = unpack_byte_slices(path_raw);
    let res = kdf(key, salt, &path);
    ptr::copy_nonoverlapping(res.as_ptr(), out32, 32);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vmess_key(user16: *const u8, out16: *mut u8) {
    let mut u = [0u8; 16];
    ptr::copy_nonoverlapping(user16, u.as_mut_ptr(), 16);
    let res = vmess_key(&u);
    ptr::copy_nonoverlapping(res.as_ptr(), out16, 16);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vmess_alter_id(user16: *const u8, out16: *mut u8) {
    let mut u = [0u8; 16];
    ptr::copy_nonoverlapping(user16, u.as_mut_ptr(), 16);
    let res = vmess_alter_id(&u);
    ptr::copy_nonoverlapping(res.as_ptr(), out16, 16);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vmess_auth_id(key16: *const u8, unix_ts: i64, out16: *mut u8) {
    let mut k = [0u8; 16];
    ptr::copy_nonoverlapping(key16, k.as_mut_ptr(), 16);
    let res = vmess_auth_id(&k, unix_ts, None);
    ptr::copy_nonoverlapping(res.as_ptr(), out16, 16);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vmess_chacha20_key(
    in_ptr: *const u8,
    in_len: usize,
    out32: *mut u8,
) {
    let input = slice_from_raw(in_ptr, in_len);
    let res = generate_chacha20_key(input);
    ptr::copy_nonoverlapping(res.as_ptr(), out32, 32);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vmess_fnv1a_32(ptr: *const u8, len: usize) -> u32 {
    fnv1a_32(slice_from_raw(ptr, len))
}

// --- AEAD Chunk Cipher ---

#[no_mangle]
pub unsafe extern "C" fn hiddify_vmess_aead_new(
    kind: u8,
    key_ptr: *const u8,
    key_len: usize,
    nonce_ptr: *const u8,
    nonce_len: usize,
    out_handle: *mut usize,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let key = slice_from_raw(key_ptr, key_len);
    let nonce = slice_from_raw(nonce_ptr, nonce_len);
    match VmessAeadCipher::new(kind, key, nonce) {
        Ok(c) => {
            *out_handle = Box::into_raw(Box::new(c)) as usize;
            0
        }
        Err(e) => write_err(out_err, e.to_string()),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vmess_aead_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut VmessAeadCipher));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vmess_aead_seal(
    handle: usize,
    buf_ptr: *mut u8,
    buf_cap: usize,
    plain_len: usize,
) -> i32 {
    if handle == 0 || buf_ptr.is_null() {
        return -1;
    }
    let buf = std::slice::from_raw_parts_mut(buf_ptr, buf_cap);
    match (*(handle as *mut VmessAeadCipher)).seal_in_place(buf, plain_len) {
        Ok(n) => n as i32,
        Err(_) => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vmess_aead_open(
    handle: usize,
    buf_ptr: *mut u8,
    total_len: usize,
) -> i32 {
    if handle == 0 || buf_ptr.is_null() {
        return -1;
    }
    let buf = std::slice::from_raw_parts_mut(buf_ptr, total_len);
    match (*(handle as *mut VmessAeadCipher)).open_in_place(buf) {
        Ok(n) => n as i32,
        Err(_) => -1,
    }
}

// --- AEAD Length Codec ---

#[no_mangle]
pub unsafe extern "C" fn hiddify_vmess_aead_len_new(
    kind: u8,
    req_key_ptr: *const u8,
    req_key_len: usize,
    req_nonce_ptr: *const u8,
    req_nonce_len: usize,
    use_padding: u8,
    pad_nonce_ptr: *const u8,
    pad_nonce_len: usize,
    out_handle: *mut usize,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let rk = slice_from_raw(req_key_ptr, req_key_len);
    let rn = slice_from_raw(req_nonce_ptr, req_nonce_len);
    let pn = if use_padding != 0 {
        Some(slice_from_raw(pad_nonce_ptr, pad_nonce_len))
    } else {
        None
    };
    match VmessAeadLengthCodec::new(kind, rk, rn, pn) {
        Ok(c) => {
            *out_handle = Box::into_raw(Box::new(c)) as usize;
            0
        }
        Err(e) => write_err(out_err, e.to_string()),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vmess_aead_len_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut VmessAeadLengthCodec));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vmess_aead_len_encode(
    handle: usize,
    buf_len: u16,
    out18: *mut u8,
    out_padding: *mut u16,
) -> i32 {
    if handle == 0 || out18.is_null() {
        return -1;
    }
    let mut hdr = [0u8; 18];
    match (*(handle as *mut VmessAeadLengthCodec)).encode_length(buf_len, &mut hdr) {
        Ok(pad) => {
            ptr::copy_nonoverlapping(hdr.as_ptr(), out18, 18);
            *out_padding = pad;
            0
        }
        Err(_) => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vmess_aead_len_decode(
    handle: usize,
    in18: *const u8,
    out_data_len: *mut i32,
    out_padding: *mut usize,
    out_raw_len: *mut u16,
) -> i32 {
    if handle == 0 || in18.is_null() {
        return -1;
    }
    let mut hdr = [0u8; 18];
    ptr::copy_nonoverlapping(in18, hdr.as_mut_ptr(), 18);
    match (*(handle as *mut VmessAeadLengthCodec)).decode_length(&hdr) {
        Ok((dlen, pad, raw)) => {
            *out_data_len = dlen;
            *out_padding = pad;
            *out_raw_len = raw;
            0
        }
        Err(_) => -1,
    }
}

// --- Stream Length Codec (SHAKE128 Mask + Global Padding) ---

#[no_mangle]
pub unsafe extern "C" fn hiddify_vmess_stream_len_new(
    use_masking: u8,
    use_padding: u8,
    nonce_ptr: *const u8,
    nonce_len: usize,
) -> usize {
    let nonce = slice_from_raw(nonce_ptr, nonce_len);
    Box::into_raw(Box::new(VmessStreamLengthCodec::new(
        use_masking != 0,
        use_padding != 0,
        nonce,
    ))) as usize
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vmess_stream_len_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut VmessStreamLengthCodec));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vmess_stream_len_encode(
    handle: usize,
    buf_len: u16,
    out_wire_len: *mut u16,
    out_padding: *mut u16,
) {
    if handle == 0 {
        return;
    }
    let (w, p) = (*(handle as *mut VmessStreamLengthCodec)).encode_length(buf_len);
    *out_wire_len = w;
    *out_padding = p;
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vmess_stream_len_decode(
    handle: usize,
    wire_len: u16,
    out_data_len: *mut i32,
    out_padding: *mut usize,
    out_unmasked_len: *mut u16,
) {
    if handle == 0 {
        return;
    }
    let (d, p, u) = (*(handle as *mut VmessStreamLengthCodec)).decode_length(wire_len);
    *out_data_len = d;
    *out_padding = p;
    *out_unmasked_len = u;
}

// --- AES-128-CFB Stream Cipher ---

#[no_mangle]
pub unsafe extern "C" fn hiddify_vmess_cfb_new(
    key_ptr: *const u8,
    key_len: usize,
    iv_ptr: *const u8,
    iv_len: usize,
    decrypt: u8,
    out_handle: *mut usize,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let key = slice_from_raw(key_ptr, key_len);
    let iv = slice_from_raw(iv_ptr, iv_len);
    match VmessAesCfb::new(key, iv, decrypt != 0) {
        Ok(c) => {
            *out_handle = Box::into_raw(Box::new(c)) as usize;
            0
        }
        Err(e) => write_err(out_err, e.to_string()),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vmess_cfb_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut VmessAesCfb));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vmess_cfb_xor(
    handle: usize,
    data_ptr: *mut u8,
    data_len: usize,
) {
    if handle == 0 || data_ptr.is_null() || data_len == 0 {
        return;
    }
    let data = std::slice::from_raw_parts_mut(data_ptr, data_len);
    (*(handle as *mut VmessAesCfb)).xor_key_stream(data);
}

// --- XUDP Header Codec ---

#[no_mangle]
pub unsafe extern "C" fn hiddify_vmess_xudp_encode_header(
    is_new: u8,
    addr_type: u8,
    addr_ptr: *const u8,
    addr_len: usize,
    port: u16,
    data_len: u16,
    out_buf: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let addr = slice_from_raw(addr_ptr, addr_len);
    match encode_xudp_header(is_new != 0, addr_type, addr, port, data_len) {
        Ok(v) => {
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        Err(e) => write_err(out_err, e.to_string()),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vmess_xudp_parse_keep_tail(
    buf_ptr: *const u8,
    buf_len: usize,
    out_addr_type: *mut u8,
    out_port: *mut u16,
    out_payload_len: *mut u16,
    out_addr: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let buf = slice_from_raw(buf_ptr, buf_len);
    match parse_xudp_keep_tail(buf) {
        Ok(p) => {
            *out_addr_type = p.addr_type;
            *out_port = p.port;
            *out_payload_len = p.payload_len;
            *out_addr = HiddifyBuf::from_vec(p.addr_bytes);
            0
        }
        Err(e) => write_err(out_err, e.to_string()),
    }
}
