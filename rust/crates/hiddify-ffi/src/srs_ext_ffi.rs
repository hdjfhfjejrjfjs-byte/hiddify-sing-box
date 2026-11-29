use std::collections::BTreeMap;

use hiddify_srs::adguard::{format_adguard_from_groups, parse_adguard_rules};
use hiddify_srs::geosite::{
    geosite_read_bytes_counted, geosite_read_items, geosite_read_metadata, geosite_write_all,
    geosite_write_bytes,
};
use hiddify_srs::pattern::{KeywordMatcher, RegexSetMatcher};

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

// --- Pattern (RegexSet & Aho-Corasick Keyword) FFI ---

#[no_mangle]
pub unsafe extern "C" fn hiddify_pattern_regex_new(
    packed_ptr: *const u8,
    packed_len: usize,
    out_handle: *mut usize,
    out_bad_idx: *mut usize,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let mut r = slice_from_raw(packed_ptr, packed_len);
    let exprs = unpack_strings(&mut r);
    match RegexSetMatcher::new(&exprs) {
        Ok(m) => {
            *out_handle = Box::into_raw(Box::new(m)) as usize;
            0
        }
        Err((idx, msg)) => {
            if !out_bad_idx.is_null() {
                *out_bad_idx = idx;
            }
            write_err(out_err, msg)
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_pattern_regex_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut RegexSetMatcher));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_pattern_regex_match(
    handle: usize,
    text_ptr: *const u8,
    text_len: usize,
    to_lower: u8,
) -> u8 {
    if handle == 0 {
        return 0;
    }
    let m = &*(handle as *const RegexSetMatcher);
    let text = String::from_utf8_lossy(slice_from_raw(text_ptr, text_len));
    let matched = if to_lower != 0 {
        m.is_match_lower(&text)
    } else {
        m.is_match(&text)
    };
    if matched { 1 } else { 0 }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_pattern_regex_match_any(
    handle: usize,
    packed_ptr: *const u8,
    packed_len: usize,
) -> u8 {
    if handle == 0 {
        return 0;
    }
    let m = &*(handle as *const RegexSetMatcher);
    let mut r = slice_from_raw(packed_ptr, packed_len);
    if r.len() < 4 {
        return 0;
    }
    let cnt = u32::from_ne_bytes(r[..4].try_into().unwrap()) as usize;
    r = &r[4..];
    for _ in 0..cnt {
        if r.len() < 4 {
            break;
        }
        let n = u32::from_ne_bytes(r[..4].try_into().unwrap()) as usize;
        r = &r[4..];
        if r.len() < n {
            break;
        }
        let s = String::from_utf8_lossy(&r[..n]);
        r = &r[n..];
        if m.is_match(&s) {
            return 1;
        }
    }
    0
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_pattern_keyword_new(
    packed_ptr: *const u8,
    packed_len: usize,
) -> usize {
    let mut r = slice_from_raw(packed_ptr, packed_len);
    let kws = unpack_strings(&mut r);
    Box::into_raw(Box::new(KeywordMatcher::new(&kws))) as usize
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_pattern_keyword_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut KeywordMatcher));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_pattern_keyword_match_lower(
    handle: usize,
    text_ptr: *const u8,
    text_len: usize,
) -> u8 {
    if handle == 0 {
        return 0;
    }
    let m = &*(handle as *const KeywordMatcher);
    let text = String::from_utf8_lossy(slice_from_raw(text_ptr, text_len));
    if m.is_match_lower(&text) { 1 } else { 0 }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_srs_ruleset_compile(
    spec_ptr: *const u8,
    spec_len: usize,
    out_handle: *mut usize,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let spec = slice_from_raw(spec_ptr, spec_len);
    match hiddify_srs::ruleset_eval::compile_ruleset(spec) {
        Ok(rs) => {
            *out_handle = Box::into_raw(Box::new(rs)) as usize;
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_srs_ruleset_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(
            handle as *mut hiddify_srs::ruleset_eval::CompiledRuleSet,
        ));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_srs_ruleset_match(
    handle: usize,
    input_ptr: *const u8,
    input_len: usize,
    out_deferred: *mut u8,
) -> u8 {
    if handle == 0 {
        if !out_deferred.is_null() {
            *out_deferred = 0;
        }
        return 0;
    }
    let rs = &*(handle as *const hiddify_srs::ruleset_eval::CompiledRuleSet);
    let raw = slice_from_raw(input_ptr, input_len);
    let Ok(input) = hiddify_srs::ruleset_eval::decode_match_input(raw) else {
        if !out_deferred.is_null() {
            *out_deferred = 0;
        }
        return 0;
    };
    let outcome = rs.match_any(&input);
    if !out_deferred.is_null() {
        *out_deferred = outcome.deferred_groups;
    }
    u8::from(outcome.matched)
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_srs_ruleset_eval_merge(
    handle: usize,
    input_ptr: *const u8,
    input_len: usize,
    out_required: *mut u8,
    out_satisfied: *mut u8,
    out_deferred: *mut u8,
) -> u8 {
    if handle == 0 {
        return 0;
    }
    let rs = &*(handle as *const hiddify_srs::ruleset_eval::CompiledRuleSet);
    let raw = slice_from_raw(input_ptr, input_len);
    let Ok(input) = hiddify_srs::ruleset_eval::decode_match_input(raw) else {
        return 0;
    };
    let Some(outcome) = rs.eval_single_for_merge(&input) else {
        return 0;
    };
    if !out_required.is_null() {
        *out_required = outcome.required;
    }
    if !out_satisfied.is_null() {
        *out_satisfied = outcome.satisfied;
    }
    if !out_deferred.is_null() {
        *out_deferred = outcome.deferred_groups;
    }
    u8::from(outcome.items_matched)
}
