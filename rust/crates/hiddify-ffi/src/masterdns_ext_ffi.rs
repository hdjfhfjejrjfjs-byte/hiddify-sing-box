use hiddify_dns_tunnel::masterdns_cache::{patch_response_for_query, DnsCacheStore};
use hiddify_dns_tunnel::masterdns_domain::DomainMatcherCore;
use hiddify_dns_tunnel::masterdns_frag::{CollectOutcome, FragmentStoreCore};
use hiddify_dns_tunnel::masterdns_mlq::MlqCore;

use crate::{slice_from_raw, write_err, HiddifyBuf};

fn pack_u64_slice(items: &[u64]) -> HiddifyBuf {
    let mut out = Vec::with_capacity(items.len() * 8);
    for &v in items {
        out.extend_from_slice(&v.to_le_bytes());
    }
    HiddifyBuf::from_vec(out)
}

fn push_len_bytes(dst: &mut Vec<u8>, b: &[u8]) {
    dst.extend_from_slice(&(b.len() as u32).to_le_bytes());
    dst.extend_from_slice(b);
}

// --- MasterDnsVPN DnsCacheStore FFI ---

#[no_mangle]
pub extern "C" fn hiddify_md_cache_new(
    max_records: usize,
    cache_ttl_ns: i64,
    pending_timeout_ns: i64,
) -> usize {
    Box::into_raw(Box::new(DnsCacheStore::new(
        max_records,
        cache_ttl_ns,
        pending_timeout_ns,
    ))) as usize
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_cache_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut DnsCacheStore));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_cache_patch_response(
    resp_ptr: *const u8,
    resp_len: usize,
    query_ptr: *const u8,
    query_len: usize,
    out_buf: *mut HiddifyBuf,
) {
    let resp = slice_from_raw(resp_ptr, resp_len);
    let query = slice_from_raw(query_ptr, query_len);
    *out_buf = HiddifyBuf::from_vec(patch_response_for_query(resp, query));
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_cache_lookup_or_create(
    handle: usize,
    key_ptr: *const u8,
    key_len: usize,
    domain_ptr: *const u8,
    domain_len: usize,
    qtype: u16,
    qclass: u16,
    now_ns: i64,
    out_status: *mut u8,
    out_dispatch: *mut u8,
    out_resp: *mut HiddifyBuf,
) {
    if handle == 0 {
        *out_status = 0;
        *out_dispatch = 0;
        *out_resp = HiddifyBuf::empty();
        return;
    }
    let store = &*(handle as *const DnsCacheStore);
    let key = slice_from_raw(key_ptr, key_len);
    let domain = std::str::from_utf8(slice_from_raw(domain_ptr, domain_len)).unwrap_or("");
    let res = store.lookup_or_create_pending(key, domain, qtype, qclass, now_ns);
    *out_status = res.status;
    *out_dispatch = u8::from(res.dispatch_needed);
    *out_resp = HiddifyBuf::from_vec(res.response);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_cache_get_ready(
    handle: usize,
    key_ptr: *const u8,
    key_len: usize,
    query_ptr: *const u8,
    query_len: usize,
    now_ns: i64,
    out_resp: *mut HiddifyBuf,
) -> u8 {
    if handle == 0 {
        *out_resp = HiddifyBuf::empty();
        return 0;
    }
    let store = &*(handle as *const DnsCacheStore);
    match store.get_ready(
        slice_from_raw(key_ptr, key_len),
        slice_from_raw(query_ptr, query_len),
        now_ns,
    ) {
        Some(v) => {
            *out_resp = HiddifyBuf::from_vec(v);
            1
        }
        None => {
            *out_resp = HiddifyBuf::empty();
            0
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_cache_set_ready(
    handle: usize,
    key_ptr: *const u8,
    key_len: usize,
    domain_ptr: *const u8,
    domain_len: usize,
    qtype: u16,
    qclass: u16,
    resp_ptr: *const u8,
    resp_len: usize,
    now_ns: i64,
) {
    if handle == 0 {
        return;
    }
    let store = &*(handle as *const DnsCacheStore);
    let domain = std::str::from_utf8(slice_from_raw(domain_ptr, domain_len)).unwrap_or("");
    store.set_ready(
        slice_from_raw(key_ptr, key_len),
        domain,
        qtype,
        qclass,
        slice_from_raw(resp_ptr, resp_len),
        now_ns,
    );
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_cache_snapshot(
    handle: usize,
    key_ptr: *const u8,
    key_len: usize,
    out_packed: *mut HiddifyBuf,
) -> u8 {
    if handle == 0 {
        *out_packed = HiddifyBuf::empty();
        return 0;
    }
    let store = &*(handle as *const DnsCacheStore);
    let Some(entry) = store.snapshot(slice_from_raw(key_ptr, key_len)) else {
        *out_packed = HiddifyBuf::empty();
        return 0;
    };
    let mut buf = Vec::with_capacity(64 + entry.domain.len() + entry.response.len());
    buf.push(entry.status);
    buf.extend_from_slice(&entry.qtype.to_le_bytes());
    buf.extend_from_slice(&entry.qclass.to_le_bytes());
    buf.extend_from_slice(&entry.created_at_ns.to_le_bytes());
    buf.extend_from_slice(&entry.last_used_at_ns.to_le_bytes());
    buf.extend_from_slice(&entry.last_dispatch_at_ns.to_le_bytes());
    push_len_bytes(&mut buf, entry.domain.as_bytes());
    push_len_bytes(&mut buf, &entry.response);
    *out_packed = HiddifyBuf::from_vec(buf);
    1
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_cache_has_pending(handle: usize) -> u8 {
    if handle == 0 {
        return 0;
    }
    u8::from((*(handle as *const DnsCacheStore)).has_pending())
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_cache_total_count(handle: usize) -> usize {
    if handle == 0 {
        return 0;
    }
    (*(handle as *const DnsCacheStore)).total_count()
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_cache_clear_pending(handle: usize) {
    if handle != 0 {
        (*(handle as *const DnsCacheStore)).clear_pending();
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_cache_encode_binary(
    handle: usize,
    now_ns: i64,
    out_count: *mut usize,
    out_buf: *mut HiddifyBuf,
) -> u8 {
    if handle == 0 {
        *out_count = 0;
        *out_buf = HiddifyBuf::empty();
        return 0;
    }
    let store = &*(handle as *const DnsCacheStore);
    match store.encode_binary(now_ns) {
        Some((count, bytes)) => {
            *out_count = count;
            *out_buf = HiddifyBuf::from_vec(bytes);
            1
        }
        None => {
            *out_count = 0;
            *out_buf = HiddifyBuf::empty();
            0
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_cache_clear_dirty(handle: usize) {
    if handle != 0 {
        (*(handle as *const DnsCacheStore)).clear_dirty();
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_cache_decode_binary(
    handle: usize,
    data_ptr: *const u8,
    data_len: usize,
    now_ns: i64,
    out_loaded: *mut usize,
    out_err: *mut HiddifyBuf,
) -> i32 {
    if handle == 0 {
        return write_err(out_err, "nil cache handle".to_string());
    }
    let store = &*(handle as *const DnsCacheStore);
    match store.decode_binary(slice_from_raw(data_ptr, data_len), now_ns) {
        Ok(n) => {
            *out_loaded = n;
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

// --- MasterDnsVPN MLQ Core FFI ---

#[no_mangle]
pub extern "C" fn hiddify_md_mlq_new(initial_cap: usize) -> usize {
    Box::into_raw(Box::new(MlqCore::new(initial_cap))) as usize
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_mlq_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut MlqCore));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_mlq_push(handle: usize, priority: i32, key: u64) -> u8 {
    if handle == 0 {
        return 0;
    }
    u8::from((*(handle as *mut MlqCore)).push(priority, key))
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_mlq_pop(
    handle: usize,
    out_key: *mut u64,
    out_priority: *mut i32,
) -> u8 {
    if handle == 0 {
        return 0;
    }
    match (*(handle as *mut MlqCore)).pop() {
        Some((k, p)) => {
            *out_key = k;
            *out_priority = p as i32;
            1
        }
        None => 0,
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_mlq_peek(
    handle: usize,
    out_key: *mut u64,
    out_priority: *mut i32,
) -> u8 {
    if handle == 0 {
        return 0;
    }
    match (*(handle as *const MlqCore)).peek() {
        Some((k, p)) => {
            *out_key = k;
            *out_priority = p as i32;
            1
        }
        None => 0,
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_mlq_peek_priority(
    handle: usize,
    priority: i32,
    out_key: *mut u64,
) -> u8 {
    if handle == 0 {
        return 0;
    }
    match (*(handle as *const MlqCore)).peek_priority(priority) {
        Some(k) => {
            *out_key = k;
            1
        }
        None => 0,
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_mlq_remove(handle: usize, key: u64) -> u8 {
    if handle == 0 {
        return 0;
    }
    u8::from((*(handle as *mut MlqCore)).remove_by_key(key))
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_mlq_count(handle: usize, priority: i32) -> usize {
    if handle == 0 {
        return 0;
    }
    (*(handle as *const MlqCore)).count(priority)
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_mlq_size(handle: usize) -> usize {
    if handle == 0 {
        return 0;
    }
    (*(handle as *const MlqCore)).size()
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_mlq_highest_priority(handle: usize) -> i32 {
    if handle == 0 {
        return -1;
    }
    (*(handle as *const MlqCore)).highest_priority()
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_mlq_keys_up_to(
    handle: usize,
    max_priority: i32,
    out_keys: *mut HiddifyBuf,
) {
    if handle == 0 {
        *out_keys = HiddifyBuf::empty();
        return;
    }
    let keys = (*(handle as *const MlqCore)).keys_up_to(max_priority);
    *out_keys = pack_u64_slice(&keys);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_mlq_clear(handle: usize, out_keys: *mut HiddifyBuf) {
    if handle == 0 {
        *out_keys = HiddifyBuf::empty();
        return;
    }
    let keys = (*(handle as *mut MlqCore)).clear();
    *out_keys = pack_u64_slice(&keys);
}

// --- MasterDnsVPN FragmentStore Core FFI ---

#[no_mangle]
pub extern "C" fn hiddify_md_frag_new(capacity: usize) -> usize {
    Box::into_raw(Box::new(FragmentStoreCore::new(capacity))) as usize
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_frag_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut FragmentStoreCore));
    }
}

/// Returns: 0 = incomplete, 1 = complete (`out_buf`), 2 = duplicate.
#[no_mangle]
pub unsafe extern "C" fn hiddify_md_frag_collect(
    handle: usize,
    key: u64,
    payload_ptr: *const u8,
    payload_len: usize,
    fragment_id: u8,
    total_fragments: u8,
    now_ns: i64,
    retention_ns: i64,
    out_buf: *mut HiddifyBuf,
) -> u8 {
    if handle == 0 {
        *out_buf = HiddifyBuf::empty();
        return 0;
    }
    let store = &mut *(handle as *mut FragmentStoreCore);
    match store.collect(
        key,
        slice_from_raw(payload_ptr, payload_len),
        fragment_id,
        total_fragments,
        now_ns,
        retention_ns,
    ) {
        CollectOutcome::Incomplete => {
            *out_buf = HiddifyBuf::empty();
            0
        }
        CollectOutcome::Complete(data) => {
            *out_buf = HiddifyBuf::from_vec(data);
            1
        }
        CollectOutcome::Duplicate => {
            *out_buf = HiddifyBuf::empty();
            2
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_frag_purge(handle: usize, now_ns: i64, retention_ns: i64) {
    if handle != 0 {
        (*(handle as *mut FragmentStoreCore)).purge(now_ns, retention_ns);
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_frag_remove(handle: usize, key: u64) {
    if handle != 0 {
        (*(handle as *mut FragmentStoreCore)).remove(key);
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_frag_keys(handle: usize, out_keys: *mut HiddifyBuf) {
    if handle == 0 {
        *out_keys = HiddifyBuf::empty();
        return;
    }
    let keys = (*(handle as *const FragmentStoreCore)).all_keys();
    *out_keys = pack_u64_slice(&keys);
}

// --- MasterDnsVPN DomainMatcher Core FFI ---

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_domain_new(
    packed_domains_ptr: *const u8,
    packed_domains_len: usize,
    min_label_length: usize,
) -> usize {
    let raw = slice_from_raw(packed_domains_ptr, packed_domains_len);
    let mut domains: Vec<&str> = Vec::new();
    if raw.len() >= 4 {
        let count = u32::from_le_bytes(raw[0..4].try_into().unwrap()) as usize;
        let mut off = 4usize;
        for _ in 0..count {
            if off + 4 > raw.len() {
                break;
            }
            let l = u32::from_le_bytes(raw[off..off + 4].try_into().unwrap()) as usize;
            off += 4;
            if off + l > raw.len() {
                break;
            }
            if let Ok(s) = std::str::from_utf8(&raw[off..off + l]) {
                domains.push(s);
            }
            off += l;
        }
    }
    Box::into_raw(Box::new(DomainMatcherCore::new(&domains, min_label_length))) as usize
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_domain_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut DomainMatcherCore));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_domain_list(handle: usize, out_packed: *mut HiddifyBuf) {
    if handle == 0 {
        *out_packed = HiddifyBuf::empty();
        return;
    }
    let m = &*(handle as *const DomainMatcherCore);
    let list = m.domains();
    let mut out = Vec::new();
    out.extend_from_slice(&(list.len() as u32).to_le_bytes());
    for d in list {
        push_len_bytes(&mut out, d.as_bytes());
    }
    *out_packed = HiddifyBuf::from_vec(out);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_domain_match(
    handle: usize,
    has_question: u8,
    qname_ptr: *const u8,
    qname_len: usize,
    qtype: u16,
    out_action: *mut u8,
    out_packed: *mut HiddifyBuf,
) {
    if handle == 0 {
        *out_action = 0;
        *out_packed = HiddifyBuf::empty();
        return;
    }
    let m = &*(handle as *const DomainMatcherCore);
    let qname = std::str::from_utf8(slice_from_raw(qname_ptr, qname_len)).unwrap_or("");
    let dec = m.match_question(has_question != 0, qname, qtype);
    *out_action = dec.action;
    let mut out = Vec::with_capacity(
        16 + dec.reason.len() + dec.request_name.len() + dec.base_domain.len() + dec.labels.len(),
    );
    push_len_bytes(&mut out, dec.reason.as_bytes());
    push_len_bytes(&mut out, dec.request_name.as_bytes());
    push_len_bytes(&mut out, dec.base_domain.as_bytes());
    push_len_bytes(&mut out, dec.labels.as_bytes());
    *out_packed = HiddifyBuf::from_vec(out);
}
