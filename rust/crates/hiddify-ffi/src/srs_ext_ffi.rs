use std::collections::BTreeMap;

use hiddify_srs::adguard::{format_adguard_from_groups, parse_adguard_rules};
use hiddify_srs::geosite::{
    geosite_read_bytes_counted, geosite_read_items, geosite_read_metadata, geosite_write_all,
    geosite_write_bytes,
};

use crate::{slice_from_raw, write_err, CReadCallback, CbReader, HiddifyBuf};

fn pack_strings(w: &mut Vec<u8>, items: &[String]) {
    w.extend_from_slice(&(items.len() as u32).to_ne_bytes());
    for s in items {
        w.extend_from_slice(&(s.len() as u32).to_ne_bytes());
        w.extend_from_slice(s.as_bytes());
    }
}

fn unpack_strings(r: &mut &[u8]) -> Vec<String> {
    if r.len() < 4 {
        return Vec::new();
    }
    let cnt = u32::from_ne_bytes(r[..4].try_into().unwrap()) as usize;
    *r = &r[4..];
    let mut out = Vec::with_capacity(cnt);
    for _ in 0..cnt {
        let n = u32::from_ne_bytes(r[..4].try_into().unwrap()) as usize;
        *r = &r[4..];
        out.push(String::from_utf8_lossy(&r[..n]).into_owned());
        *r = &r[n..];
    }
    out
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_adguard_to_options(
    ptr: *const u8,
    len: usize,
    out_packed: *mut HiddifyBuf,
    out_valid: *mut usize,
    out_ignored: *mut usize,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let text = String::from_utf8_lossy(slice_from_raw(ptr, len));
    match parse_adguard_rules(&text) {
        Ok(parsed) => {
            *out_valid = parsed.valid_lines;
            *out_ignored = parsed.ignored_lines;
            let mut w = Vec::new();
            if parsed.all_raw_domains {
                w.push(1);
                pack_strings(&mut w, &parsed.raw_domains);
            } else {
                w.push(0);
                pack_strings(&mut w, &parsed.important_domain);
                pack_strings(&mut w, &parsed.important_domain_regex);
                pack_strings(&mut w, &parsed.important_exclude_domain);
                pack_strings(&mut w, &parsed.important_exclude_domain_regex);
                pack_strings(&mut w, &parsed.domain);
                pack_strings(&mut w, &parsed.domain_regex);
                pack_strings(&mut w, &parsed.exclude_domain);
                pack_strings(&mut w, &parsed.exclude_domain_regex);
            }
            *out_packed = HiddifyBuf::from_vec(w);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_adguard_from_options(
    packed_ptr: *const u8,
    packed_len: usize,
    out_buf: *mut HiddifyBuf,
) {
    let mut r = slice_from_raw(packed_ptr, packed_len);
    let g0 = unpack_strings(&mut r);
    let g1 = unpack_strings(&mut r);
    let g2 = unpack_strings(&mut r);
    let g3 = unpack_strings(&mut r);
    let g4 = unpack_strings(&mut r);
    let g5 = unpack_strings(&mut r);
    let g6 = unpack_strings(&mut r);
    let g7 = unpack_strings(&mut r);
    let out = format_adguard_from_groups(&g0, &g1, &g2, &g3, &g4, &g5, &g6, &g7);
    *out_buf = HiddifyBuf::from_vec(out);
}

// --- Geosite FFI ---

#[no_mangle]
pub unsafe extern "C" fn hiddify_geosite_read_metadata_cb(
    ctx: usize,
    cb: CReadCallback,
    out_meta_offset: *mut u64,
    out_packed_entries: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let mut r = CbReader { ctx, cb };
    match geosite_read_metadata(&mut r) {
        Ok(meta) => {
            *out_meta_offset = meta.metadata_offset;
            let mut w = Vec::with_capacity(4 + meta.entries.len() * 24);
            w.extend_from_slice(&(meta.entries.len() as u32).to_ne_bytes());
            for (code, idx, len) in meta.entries {
                w.extend_from_slice(&(code.len() as u32).to_ne_bytes());
                w.extend_from_slice(&code);
                w.extend_from_slice(&(idx as u64).to_ne_bytes());
                w.extend_from_slice(&(len as u64).to_ne_bytes());
            }
            *out_packed_entries = HiddifyBuf::from_vec(w);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_geosite_read_items_cb(
    ctx: usize,
    cb: CReadCallback,
    item_count: usize,
    out_packed_items: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let mut r = CbReader { ctx, cb };
    match geosite_read_items(&mut r, item_count) {
        Ok(items) => {
            let mut w = Vec::with_capacity(4 + items.len() * 16);
            w.extend_from_slice(&(items.len() as u32).to_ne_bytes());
            for (t, val) in items {
                w.push(t);
                w.extend_from_slice(&(val.len() as u32).to_ne_bytes());
                w.extend_from_slice(&val);
            }
            *out_packed_items = HiddifyBuf::from_vec(w);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_geosite_write_all(
    packed_ptr: *const u8,
    packed_len: usize,
    out_buf: *mut HiddifyBuf,
) {
    let mut r = slice_from_raw(packed_ptr, packed_len);
    let mut map = BTreeMap::new();
    if r.len() >= 4 {
        let code_cnt = u32::from_ne_bytes(r[..4].try_into().unwrap()) as usize;
        r = &r[4..];
        for _ in 0..code_cnt {
            let clen = u32::from_ne_bytes(r[..4].try_into().unwrap()) as usize;
            r = &r[4..];
            let code = r[..clen].to_vec();
            r = &r[clen..];

            let icnt = u32::from_ne_bytes(r[..4].try_into().unwrap()) as usize;
            r = &r[4..];
            let mut items = Vec::with_capacity(icnt);
            for _ in 0..icnt {
                let t = r[0];
                let vlen = u32::from_ne_bytes(r[1..5].try_into().unwrap()) as usize;
                r = &r[5..];
                items.push((t, r[..vlen].to_vec()));
                r = &r[vlen..];
            }
            map.insert(code, items);
        }
    }
    *out_buf = HiddifyBuf::from_vec(geosite_write_all(map));
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_geosite_write_string(
    ptr: *const u8,
    len: usize,
    out_buf: *mut HiddifyBuf,
) {
    let val = slice_from_raw(ptr, len);
    let mut out = Vec::with_capacity(len + 10);
    geosite_write_bytes(&mut out, val);
    *out_buf = HiddifyBuf::from_vec(out);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_geosite_read_string_cb(
    ctx: usize,
    cb: CReadCallback,
    out_buf: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let mut r = CbReader { ctx, cb };
    let mut count = 0u64;
    match geosite_read_bytes_counted(&mut r, &mut count) {
        Ok(b) => {
            *out_buf = HiddifyBuf::from_vec(b);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}
