use std::slice;

use hiddify_srs::domain::{AdGuardMatcher, DomainMatcher, RawMmapSlices, SuccinctSet};
use hiddify_srs::ipset::{
    ranges4_to_prefixes, ranges6_to_prefixes, validate_ranges4, validate_ranges6, CRange4, CRange6,
};

use crate::{slice_from_raw, write_err, HiddifyBuf};

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CDomainMmapSlices {
    pub leaves_ptr: *const u64,
    pub leaves_len: usize,
    pub bitmap_ptr: *const u64,
    pub bitmap_len: usize,
    pub labels_ptr: *const u8,
    pub labels_len: usize,
    pub ranks_ptr: *const i32,
    pub ranks_len: usize,
    pub selects_ptr: *const i32,
    pub selects_len: usize,
    pub is_borrowed: u8,
}

impl From<CDomainMmapSlices> for RawMmapSlices {
    fn from(c: CDomainMmapSlices) -> Self {
        Self {
            leaves_ptr: c.leaves_ptr,
            leaves_len: c.leaves_len,
            bitmap_ptr: c.bitmap_ptr,
            bitmap_len: c.bitmap_len,
            labels_ptr: c.labels_ptr,
            labels_len: c.labels_len,
            ranks_ptr: c.ranks_ptr,
            ranks_len: c.ranks_len,
            selects_ptr: c.selects_ptr,
            selects_len: c.selects_len,
            is_borrowed: c.is_borrowed,
        }
    }
}

impl From<RawMmapSlices> for CDomainMmapSlices {
    fn from(r: RawMmapSlices) -> Self {
        Self {
            leaves_ptr: r.leaves_ptr,
            leaves_len: r.leaves_len,
            bitmap_ptr: r.bitmap_ptr,
            bitmap_len: r.bitmap_len,
            labels_ptr: r.labels_ptr,
            labels_len: r.labels_len,
            ranks_ptr: r.ranks_ptr,
            ranks_len: r.ranks_len,
            selects_ptr: r.selects_ptr,
            selects_len: r.selects_len,
            is_borrowed: r.is_borrowed,
        }
    }
}

fn unpack_byte_slices<'a>(mut raw: &'a [u8]) -> Vec<&'a [u8]> {
    let mut out = Vec::new();
    if raw.len() < 4 {
        return out;
    }
    let count = u32::from_ne_bytes(raw[0..4].try_into().unwrap()) as usize;
    raw = &raw[4..];
    out.reserve(count.min(4096));
    for _ in 0..count {
        if raw.len() < 4 {
            break;
        }
        let slen = u32::from_ne_bytes(raw[0..4].try_into().unwrap()) as usize;
        raw = &raw[4..];
        if raw.len() < slen {
            break;
        }
        out.push(&raw[..slen]);
        raw = &raw[slen..];
    }
    out
}

fn pack_byte_vecs(items: &[Vec<u8>]) -> HiddifyBuf {
    if items.is_empty() {
        return HiddifyBuf::empty();
    }
    let total: usize = 4 + items.iter().map(|s| 4 + s.len()).sum::<usize>();
    let mut packed = Vec::with_capacity(total);
    packed.extend_from_slice(&(items.len() as u32).to_ne_bytes());
    for s in items {
        packed.extend_from_slice(&(s.len() as u32).to_ne_bytes());
        packed.extend_from_slice(s);
    }
    HiddifyBuf::from_vec(packed)
}

unsafe fn u64_vec_from_raw(ptr: *const u64, len: usize) -> Vec<u64> {
    if ptr.is_null() || len == 0 {
        Vec::new()
    } else {
        slice::from_raw_parts(ptr, len).to_vec()
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_domain_matcher_new(
    domains_packed_ptr: *const u8,
    domains_packed_len: usize,
    suffix_packed_ptr: *const u8,
    suffix_packed_len: usize,
    legacy: u8,
    out_handle: *mut usize,
) {
    let domains = unpack_byte_slices(slice_from_raw(domains_packed_ptr, domains_packed_len));
    let suffixes = unpack_byte_slices(slice_from_raw(suffix_packed_ptr, suffix_packed_len));
    let m = DomainMatcher::new(&domains, &suffixes, legacy != 0);
    *out_handle = Box::into_raw(Box::new(m)) as usize;
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_domain_matcher_from_parts(
    leaves_ptr: *const u64,
    leaves_len: usize,
    bm_ptr: *const u64,
    bm_len: usize,
    labels_ptr: *const u8,
    labels_len: usize,
    out_handle: *mut usize,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let leaves = u64_vec_from_raw(leaves_ptr, leaves_len);
    let bm = u64_vec_from_raw(bm_ptr, bm_len);
    let labels = slice_from_raw(labels_ptr, labels_len).to_vec();
    match SuccinctSet::from_owned_parts(leaves, bm, labels) {
        Ok(set) => {
            *out_handle = Box::into_raw(Box::new(DomainMatcher { set })) as usize;
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_domain_matcher_from_mmap(
    raw: CDomainMmapSlices,
    out_handle: *mut usize,
    out_err: *mut HiddifyBuf,
) -> i32 {
    match SuccinctSet::from_borrowed_mmap(raw.into()) {
        Ok(set) => {
            *out_handle = Box::into_raw(Box::new(DomainMatcher { set })) as usize;
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_domain_matcher_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut DomainMatcher));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_domain_matcher_match(
    handle: usize,
    dom_ptr: *const u8,
    dom_len: usize,
) -> u8 {
    if handle == 0 {
        return 0;
    }
    let m = &*(handle as *const DomainMatcher);
    if m.match_domain(slice_from_raw(dom_ptr, dom_len)) {
        1
    } else {
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_domain_matcher_write(handle: usize, out_buf: *mut HiddifyBuf) {
    if handle == 0 {
        *out_buf = HiddifyBuf::empty();
        return;
    }
    let m = &*(handle as *const DomainMatcher);
    *out_buf = HiddifyBuf::from_vec(m.set.write_varbin());
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_domain_matcher_dump(
    handle: usize,
    out_domains_packed: *mut HiddifyBuf,
    out_suffix_packed: *mut HiddifyBuf,
) {
    if handle == 0 {
        *out_domains_packed = HiddifyBuf::empty();
        *out_suffix_packed = HiddifyBuf::empty();
        return;
    }
    let m = &*(handle as *const DomainMatcher);
    let (domains, suffixes) = m.dump();
    *out_domains_packed = pack_byte_vecs(&domains);
    *out_suffix_packed = pack_byte_vecs(&suffixes);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_domain_matcher_mmap(
    handle: usize,
    out_raw: *mut CDomainMmapSlices,
) {
    if handle == 0 {
        return;
    }
    let m = &*(handle as *const DomainMatcher);
    *out_raw = m.set.raw_mmap_slices().into();
}

// --- AdGuardMatcher FFI ---

#[no_mangle]
pub unsafe extern "C" fn hiddify_adguard_matcher_new(
    rules_packed_ptr: *const u8,
    rules_packed_len: usize,
    out_handle: *mut usize,
) {
    let rules = unpack_byte_slices(slice_from_raw(rules_packed_ptr, rules_packed_len));
    let m = AdGuardMatcher::new(&rules);
    *out_handle = Box::into_raw(Box::new(m)) as usize;
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_adguard_matcher_from_parts(
    leaves_ptr: *const u64,
    leaves_len: usize,
    bm_ptr: *const u64,
    bm_len: usize,
    labels_ptr: *const u8,
    labels_len: usize,
    out_handle: *mut usize,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let leaves = u64_vec_from_raw(leaves_ptr, leaves_len);
    let bm = u64_vec_from_raw(bm_ptr, bm_len);
    let labels = slice_from_raw(labels_ptr, labels_len).to_vec();
    match SuccinctSet::from_owned_parts(leaves, bm, labels) {
        Ok(set) => {
            *out_handle = Box::into_raw(Box::new(AdGuardMatcher { set })) as usize;
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_adguard_matcher_from_mmap(
    raw: CDomainMmapSlices,
    out_handle: *mut usize,
    out_err: *mut HiddifyBuf,
) -> i32 {
    match SuccinctSet::from_borrowed_mmap(raw.into()) {
        Ok(set) => {
            *out_handle = Box::into_raw(Box::new(AdGuardMatcher { set })) as usize;
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_adguard_matcher_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut AdGuardMatcher));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_adguard_matcher_match(
    handle: usize,
    dom_ptr: *const u8,
    dom_len: usize,
) -> u8 {
    if handle == 0 {
        return 0;
    }
    let m = &*(handle as *const AdGuardMatcher);
    if m.match_domain(slice_from_raw(dom_ptr, dom_len)) {
        1
    } else {
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_adguard_matcher_write(handle: usize, out_buf: *mut HiddifyBuf) {
    if handle == 0 {
        *out_buf = HiddifyBuf::empty();
        return;
    }
    let m = &*(handle as *const AdGuardMatcher);
    *out_buf = HiddifyBuf::from_vec(m.set.write_varbin());
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_adguard_matcher_dump(
    handle: usize,
    out_rules_packed: *mut HiddifyBuf,
) {
    if handle == 0 {
        *out_rules_packed = HiddifyBuf::empty();
        return;
    }
    let m = &*(handle as *const AdGuardMatcher);
    let rules = m.dump();
    *out_rules_packed = pack_byte_vecs(&rules);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_adguard_matcher_mmap(
    handle: usize,
    out_raw: *mut CDomainMmapSlices,
) {
    if handle == 0 {
        return;
    }
    let m = &*(handle as *const AdGuardMatcher);
    *out_raw = m.set.raw_mmap_slices().into();
}

// --- IPSet FFI ---

#[no_mangle]
pub unsafe extern "C" fn hiddify_ipset_validate(
    r4_ptr: *const u8,
    r4_count: usize,
    r6_ptr: *const u8,
    r6_count: usize,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let r4 = if r4_ptr.is_null() || r4_count == 0 {
        &[]
    } else {
        slice::from_raw_parts(r4_ptr as *const CRange4, r4_count)
    };
    let r6 = if r6_ptr.is_null() || r6_count == 0 {
        &[]
    } else {
        slice::from_raw_parts(r6_ptr as *const CRange6, r6_count)
    };
    if let Err(e) = validate_ranges4(r4) {
        return write_err(out_err, e);
    }
    if let Err(e) = validate_ranges6(r6) {
        return write_err(out_err, e);
    }
    0
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_ipset_prefixes(
    r4_ptr: *const u8,
    r4_count: usize,
    r6_ptr: *const u8,
    r6_count: usize,
    out_packed: *mut HiddifyBuf,
) {
    let r4 = if r4_ptr.is_null() || r4_count == 0 {
        &[]
    } else {
        slice::from_raw_parts(r4_ptr as *const CRange4, r4_count)
    };
    let r6 = if r6_ptr.is_null() || r6_count == 0 {
        &[]
    } else {
        slice::from_raw_parts(r6_ptr as *const CRange6, r6_count)
    };
    let p4 = ranges4_to_prefixes(r4);
    let p6 = ranges6_to_prefixes(r6);
    let total_count = p4.len() + p6.len();
    if total_count == 0 {
        *out_packed = HiddifyBuf::empty();
        return;
    }
    let mut out = Vec::with_capacity(4 + total_count * 18);
    out.extend_from_slice(&(total_count as u32).to_ne_bytes());
    for (addr4, bits) in p4 {
        out.push(0);
        out.extend_from_slice(&addr4);
        out.extend_from_slice(&[0u8; 12]);
        out.push(bits);
    }
    for (addr6, bits) in p6 {
        out.push(1);
        out.extend_from_slice(&addr6);
        out.push(bits);
    }
    *out_packed = HiddifyBuf::from_vec(out);
}
