use hiddify_sniff::ja3::{md5_hex, parse_ja3_segment};
use hiddify_sniff::simple_obfs::{
    host_allowed, http_obfs_url_host, make_http_obfs_request, make_http_obfs_response,
    make_tls_app_data, make_tls_client_hello, make_tls_server_hello, parse_tls_obfs_client_hello,
    validate_http_obfs_request,
};

use crate::{slice_from_raw, write_err, HiddifyBuf};

fn pack_u16s(w: &mut Vec<u8>, vals: &[u16]) {
    w.extend_from_slice(&(vals.len() as u32).to_ne_bytes());
    for &v in vals {
        w.extend_from_slice(&v.to_ne_bytes());
    }
}

fn unpack_host_list(mut r: &[u8]) -> Vec<String> {
    if r.len() < 4 {
        return Vec::new();
    }
    let cnt = u32::from_ne_bytes(r[..4].try_into().unwrap()) as usize;
    r = &r[4..];
    let mut out = Vec::with_capacity(cnt);
    for _ in 0..cnt {
        let n = u32::from_ne_bytes(r[..4].try_into().unwrap()) as usize;
        r = &r[4..];
        out.push(String::from_utf8_lossy(&r[..n]).into_owned());
        r = &r[n..];
    }
    out
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ja3_compute(
    ptr: *const u8,
    len: usize,
    out_packed: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    match parse_ja3_segment(slice_from_raw(ptr, len)) {
        Ok(ch) => {
            let ja3_bytes = ch.marshal_ja3();
            let ja3_hash = md5_hex(&ja3_bytes);

            let mut w = Vec::new();
            w.extend_from_slice(&ch.version.to_ne_bytes());
            pack_u16s(&mut w, &ch.cipher_suites);
            pack_u16s(&mut w, &ch.extensions);
            pack_u16s(&mut w, &ch.elliptic_curves);

            w.extend_from_slice(&(ch.elliptic_curve_pf.len() as u32).to_ne_bytes());
            w.extend_from_slice(&ch.elliptic_curve_pf);

            pack_u16s(&mut w, &ch.versions);
            pack_u16s(&mut w, &ch.signature_algorithms);

            let sni = ch.server_name.as_bytes();
            w.extend_from_slice(&(sni.len() as u32).to_ne_bytes());
            w.extend_from_slice(sni);

            w.extend_from_slice(&(ja3_bytes.len() as u32).to_ne_bytes());
            w.extend_from_slice(&ja3_bytes);

            let hbytes = ja3_hash.as_bytes();
            w.extend_from_slice(&(hbytes.len() as u32).to_ne_bytes());
            w.extend_from_slice(hbytes);

            *out_packed = HiddifyBuf::from_vec(w);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ja3_md5_hex(
    ptr: *const u8,
    len: usize,
    out_hex: *mut HiddifyBuf,
) {
    let hex_str = md5_hex(slice_from_raw(ptr, len));
    *out_hex = HiddifyBuf::from_vec(hex_str.into_bytes());
}

// --- Simple-Obfs FFI ---

#[no_mangle]
pub unsafe extern "C" fn hiddify_obfs_tls_client_hello(
    data_ptr: *const u8,
    data_len: usize,
    srv_ptr: *const u8,
    srv_len: usize,
    now_unix: u32,
    out_buf: *mut HiddifyBuf,
) {
    let srv = String::from_utf8_lossy(slice_from_raw(srv_ptr, srv_len));
    let msg = make_tls_client_hello(slice_from_raw(data_ptr, data_len), &srv, now_unix);
    *out_buf = HiddifyBuf::from_vec(msg);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_obfs_tls_server_hello(
    data_ptr: *const u8,
    data_len: usize,
    now_unix: u32,
    out_buf: *mut HiddifyBuf,
) {
    let msg = make_tls_server_hello(slice_from_raw(data_ptr, data_len), now_unix);
    *out_buf = HiddifyBuf::from_vec(msg);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_obfs_tls_app_data(
    data_ptr: *const u8,
    data_len: usize,
    out_buf: *mut HiddifyBuf,
) {
    let msg = make_tls_app_data(slice_from_raw(data_ptr, data_len));
    *out_buf = HiddifyBuf::from_vec(msg);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_obfs_tls_parse_hello(
    hello_ptr: *const u8,
    hello_len: usize,
    out_payload: *mut HiddifyBuf,
    out_sni: *mut HiddifyBuf,
) -> i32 {
    match parse_tls_obfs_client_hello(slice_from_raw(hello_ptr, hello_len)) {
        Some((payload, sni)) => {
            *out_payload = HiddifyBuf::from_vec(payload);
            *out_sni = HiddifyBuf::from_vec(sni.into_bytes());
            0
        }
        None => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_obfs_http_url_host(
    host_ptr: *const u8,
    host_len: usize,
    out_buf: *mut HiddifyBuf,
) {
    let h = String::from_utf8_lossy(slice_from_raw(host_ptr, host_len));
    *out_buf = HiddifyBuf::from_vec(http_obfs_url_host(&h).into_bytes());
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_obfs_http_request(
    host_ptr: *const u8,
    host_len: usize,
    port_ptr: *const u8,
    port_len: usize,
    body_ptr: *const u8,
    body_len: usize,
    out_buf: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let host = String::from_utf8_lossy(slice_from_raw(host_ptr, host_len));
    let port = String::from_utf8_lossy(slice_from_raw(port_ptr, port_len));
    match make_http_obfs_request(&host, &port, slice_from_raw(body_ptr, body_len)) {
        Ok(b) => {
            *out_buf = HiddifyBuf::from_vec(b);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_obfs_http_response(
    date_ptr: *const u8,
    date_len: usize,
    out_buf: *mut HiddifyBuf,
) {
    let date = String::from_utf8_lossy(slice_from_raw(date_ptr, date_len));
    *out_buf = HiddifyBuf::from_vec(make_http_obfs_response(&date));
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_obfs_host_allowed(
    host_ptr: *const u8,
    host_len: usize,
    allowed_packed_ptr: *const u8,
    allowed_packed_len: usize,
) -> u8 {
    let host = String::from_utf8_lossy(slice_from_raw(host_ptr, host_len));
    let allowed = unpack_host_list(slice_from_raw(allowed_packed_ptr, allowed_packed_len));
    if host_allowed(&host, &allowed) {
        1
    } else {
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_obfs_http_validate_request(
    hdr_ptr: *const u8,
    hdr_len: usize,
    allowed_packed_ptr: *const u8,
    allowed_packed_len: usize,
    out_content_len: *mut usize,
) -> i32 {
    let hdr = slice_from_raw(hdr_ptr, hdr_len);
    let allowed = unpack_host_list(slice_from_raw(allowed_packed_ptr, allowed_packed_len));
    match validate_http_obfs_request(hdr, &allowed) {
        Some(clen) => {
            *out_content_len = clen;
            0
        }
        None => -1,
    }
}
