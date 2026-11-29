use std::slice;

use hiddify_edgescan::{
    marshal_compact_v2, order_indices_by_score, permute, pick_index, rand_f64, rand_u64,
    random_address_in, score_add, score_clamp, score_weight, sort_indices_by_score,
    unmarshal_compact_v2, InputSet, IpPrefix, SpaceCore, WireNetwork, WireRating, WireRecord,
    WireWalk,
};

use crate::{slice_from_raw, write_err, HiddifyBuf};

// --- Rating FFI ---

#[no_mangle]
pub extern "C" fn hiddify_rating_clamp(v: i32) -> i32 {
    score_clamp(v)
}

#[no_mangle]
pub extern "C" fn hiddify_rating_add(s: i32, delta: i32) -> i32 {
    score_add(s, delta)
}

#[no_mangle]
pub extern "C" fn hiddify_rating_weight(s: i32) -> f64 {
    score_weight(s)
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_rating_sort_indices(
    scores_ptr: *const i32,
    count: usize,
    out_indices: *mut u32,
) {
    if count == 0 || scores_ptr.is_null() || out_indices.is_null() {
        return;
    }
    let scores = slice::from_raw_parts(scores_ptr, count);
    let idx = sort_indices_by_score(scores);
    slice::from_raw_parts_mut(out_indices, count).copy_from_slice(&idx);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_rating_order_indices(
    scores_ptr: *const i32,
    count: usize,
    out_indices: *mut u32,
) {
    if count == 0 || scores_ptr.is_null() || out_indices.is_null() {
        return;
    }
    let scores = slice::from_raw_parts(scores_ptr, count);
    let idx = order_indices_by_score(scores);
    slice::from_raw_parts_mut(out_indices, count).copy_from_slice(&idx);
}

// --- Edgescan Math & Space FFI ---

#[no_mangle]
pub extern "C" fn hiddify_edgescan_permute(k: u64, size: u64, seed: u64) -> u64 {
    permute(k, size, seed)
}

#[no_mangle]
pub extern "C" fn hiddify_edgescan_rand_u64() -> u64 {
    rand_u64()
}

#[no_mangle]
pub extern "C" fn hiddify_edgescan_rand_f64() -> f64 {
    rand_f64()
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_edgescan_pick(scores_ptr: *const i32, count: usize) -> usize {
    if count <= 1 || scores_ptr.is_null() {
        return 0;
    }
    pick_index(slice::from_raw_parts(scores_ptr, count))
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_edgescan_random_addr_in(
    is_v6: u8,
    addr_ptr: *const u8,
    bits: u8,
    out_addr: *mut u8,
) {
    let mut addr = [0u8; 16];
    addr.copy_from_slice(slice::from_raw_parts(addr_ptr, 16));
    let res = random_address_in(&IpPrefix {
        is_v6: is_v6 != 0,
        addr,
        bits,
    });
    slice::from_raw_parts_mut(out_addr, 16).copy_from_slice(&res);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_edgescan_space_new(
    packed_ptr: *const u8,
    packed_len: usize,
    ports_ptr: *const u16,
    ports_len: usize,
    block_bits4: i32,
    block_bits6: i32,
    out_meta: *mut HiddifyBuf,
) -> usize {
    let mut r = slice_from_raw(packed_ptr, packed_len);
    let mut sets = Vec::new();
    if r.len() >= 4 {
        let set_count = u32::from_ne_bytes(r[..4].try_into().unwrap()) as usize;
        r = &r[4..];
        sets.reserve(set_count);
        for _ in 0..set_count {
            let nlen = u32::from_ne_bytes(r[..4].try_into().unwrap()) as usize;
            r = &r[4..];
            let name = String::from_utf8_lossy(&r[..nlen]).into_owned();
            r = &r[nlen..];

            let c_cnt = u32::from_ne_bytes(r[..4].try_into().unwrap()) as usize;
            r = &r[4..];
            let mut cidrs = Vec::with_capacity(c_cnt);
            for _ in 0..c_cnt {
                let is_v6 = r[0] != 0;
                let mut addr = [0u8; 16];
                addr.copy_from_slice(&r[1..17]);
                let bits = r[17];
                r = &r[18..];
                cidrs.push(IpPrefix { is_v6, addr, bits });
            }

            let sn_cnt = u32::from_ne_bytes(r[..4].try_into().unwrap()) as usize;
            r = &r[4..];
            let mut server_names = Vec::with_capacity(sn_cnt);
            for _ in 0..sn_cnt {
                let slen = u32::from_ne_bytes(r[..4].try_into().unwrap()) as usize;
                r = &r[4..];
                server_names.push(String::from_utf8_lossy(&r[..slen]).into_owned());
                r = &r[slen..];
            }
            sets.push(InputSet {
                name,
                cidrs,
                server_names,
            });
        }
    }
    let ports = if ports_ptr.is_null() || ports_len == 0 {
        Vec::new()
    } else {
        slice::from_raw_parts(ports_ptr, ports_len).to_vec()
    };

    let core = SpaceCore::new(sets, ports, block_bits4, block_bits6);

    // Pack metadata back to Go so Go knows set names, walk keys, totals, ranges, and server names
    let mut meta = Vec::new();
    meta.push(core.block_bits4);
    meta.push(core.block_bits6);
    meta.extend_from_slice(&(core.sets.len() as u32).to_ne_bytes());
    for s in &core.sets {
        meta.extend_from_slice(&(s.name.len() as u32).to_ne_bytes());
        meta.extend_from_slice(s.name.as_bytes());
        meta.extend_from_slice(&(s.walk.len() as u32).to_ne_bytes());
        meta.extend_from_slice(s.walk.as_bytes());
        meta.extend_from_slice(&s.total.to_ne_bytes());

        meta.extend_from_slice(&(s.ranges.len() as u32).to_ne_bytes());
        for p in &s.ranges {
            meta.push(if p.is_v6 { 1 } else { 0 });
            meta.extend_from_slice(&p.addr);
            meta.push(p.bits);
        }
        for &sz in &s.sizes {
            meta.extend_from_slice(&sz.to_ne_bytes());
        }
        meta.extend_from_slice(&(s.names.len() as u32).to_ne_bytes());
        for sn in &s.names {
            meta.extend_from_slice(&(sn.len() as u32).to_ne_bytes());
            meta.extend_from_slice(sn.as_bytes());
        }
    }
    *out_meta = HiddifyBuf::from_vec(meta);
    Box::into_raw(Box::new(core)) as usize
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_edgescan_space_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut SpaceCore));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_edgescan_space_at(
    handle: usize,
    set_idx: usize,
    index: u64,
    seed: u64,
    out_is_v6: *mut u8,
    out_addr: *mut u8,
    out_port: *mut u16,
) -> u8 {
    let core = &*(handle as *const SpaceCore);
    let Some(set) = core.sets.get(set_idx) else {
        return 0;
    };
    match set.at(index, seed, &core.ports) {
        Some((is_v6, addr, port)) => {
            *out_is_v6 = if is_v6 { 1 } else { 0 };
            slice::from_raw_parts_mut(out_addr, 16).copy_from_slice(&addr);
            *out_port = port;
            1
        }
        None => 0,
    }
}

// --- Compact v2 Marshal / Unmarshal FFI ---

fn read_str(r: &mut &[u8]) -> String {
    let n = u32::from_ne_bytes(r[..4].try_into().unwrap()) as usize;
    *r = &r[4..];
    let s = String::from_utf8_lossy(&r[..n]).into_owned();
    *r = &r[n..];
    s
}

fn write_str(w: &mut Vec<u8>, s: &str) {
    w.extend_from_slice(&(s.len() as u32).to_ne_bytes());
    w.extend_from_slice(s.as_bytes());
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_edgescan_marshal_compact(
    packed_ptr: *const u8,
    packed_len: usize,
    out_json: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let mut r = slice_from_raw(packed_ptr, packed_len);
    let net_cnt = if r.len() >= 4 {
        let c = u32::from_ne_bytes(r[..4].try_into().unwrap()) as usize;
        r = &r[4..];
        c
    } else {
        0
    };
    let mut nets = Vec::with_capacity(net_cnt);
    for _ in 0..net_cnt {
        let name = read_str(&mut r);
        let last_seen = i64::from_ne_bytes(r[..8].try_into().unwrap());
        r = &r[8..];

        let rec_cnt = u32::from_ne_bytes(r[..4].try_into().unwrap()) as usize;
        r = &r[4..];
        let mut records = Vec::with_capacity(rec_cnt);
        for _ in 0..rec_cnt {
            let key = read_str(&mut r);
            let score = i32::from_ne_bytes(r[..4].try_into().unwrap());
            let ls = i64::from_ne_bytes(r[4..12].try_into().unwrap());
            let lf = i64::from_ne_bytes(r[12..20].try_into().unwrap());
            let rtt_ms = i64::from_ne_bytes(r[20..28].try_into().unwrap());
            r = &r[28..];
            records.push(WireRecord {
                key,
                score,
                last_success: ls,
                last_failure: lf,
                rtt_ms,
            });
        }

        let m_cnt = u32::from_ne_bytes(r[..4].try_into().unwrap()) as usize;
        r = &r[4..];
        let mut methods = Vec::with_capacity(m_cnt);
        for _ in 0..m_cnt {
            let key = read_str(&mut r);
            let score = i32::from_ne_bytes(r[..4].try_into().unwrap());
            let ls = i64::from_ne_bytes(r[4..12].try_into().unwrap());
            let lf = i64::from_ne_bytes(r[12..20].try_into().unwrap());
            r = &r[20..];
            methods.push(WireRating {
                key,
                score,
                last_success: ls,
                last_failure: lf,
            });
        }

        let b_cnt = u32::from_ne_bytes(r[..4].try_into().unwrap()) as usize;
        r = &r[4..];
        let mut blocks = Vec::with_capacity(b_cnt);
        for _ in 0..b_cnt {
            let key = read_str(&mut r);
            let score = i32::from_ne_bytes(r[..4].try_into().unwrap());
            let ls = i64::from_ne_bytes(r[4..12].try_into().unwrap());
            let lf = i64::from_ne_bytes(r[12..20].try_into().unwrap());
            r = &r[20..];
            blocks.push(WireRating {
                key,
                score,
                last_success: ls,
                last_failure: lf,
            });
        }

        let w_cnt = u32::from_ne_bytes(r[..4].try_into().unwrap()) as usize;
        r = &r[4..];
        let mut walks = Vec::with_capacity(w_cnt);
        for _ in 0..w_cnt {
            let key = read_str(&mut r);
            let seed = u64::from_ne_bytes(r[..8].try_into().unwrap());
            let next = u64::from_ne_bytes(r[8..16].try_into().unwrap());
            let last_used = i64::from_ne_bytes(r[16..24].try_into().unwrap());
            r = &r[24..];
            walks.push(WireWalk {
                key,
                seed,
                next,
                last_used,
            });
        }

        nets.push(WireNetwork {
            name,
            last_seen,
            records,
            methods,
            blocks,
            walks,
        });
    }

    match marshal_compact_v2(&nets) {
        Ok(bytes) => {
            *out_json = HiddifyBuf::from_vec(bytes);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_edgescan_unmarshal_compact(
    json_ptr: *const u8,
    json_len: usize,
    out_packed: *mut HiddifyBuf,
) -> i32 {
    let content = slice_from_raw(json_ptr, json_len);
    let Some(nets) = unmarshal_compact_v2(content) else {
        return -1;
    };
    let mut w = Vec::new();
    w.extend_from_slice(&(nets.len() as u32).to_ne_bytes());
    for net in nets {
        write_str(&mut w, &net.name);
        w.extend_from_slice(&net.last_seen.to_ne_bytes());

        w.extend_from_slice(&(net.records.len() as u32).to_ne_bytes());
        for r in net.records {
            write_str(&mut w, &r.key);
            w.extend_from_slice(&r.score.to_ne_bytes());
            w.extend_from_slice(&r.last_success.to_ne_bytes());
            w.extend_from_slice(&r.last_failure.to_ne_bytes());
            w.extend_from_slice(&r.rtt_ms.to_ne_bytes());
        }

        w.extend_from_slice(&(net.methods.len() as u32).to_ne_bytes());
        for m in net.methods {
            write_str(&mut w, &m.key);
            w.extend_from_slice(&m.score.to_ne_bytes());
            w.extend_from_slice(&m.last_success.to_ne_bytes());
            w.extend_from_slice(&m.last_failure.to_ne_bytes());
        }

        w.extend_from_slice(&(net.blocks.len() as u32).to_ne_bytes());
        for b in net.blocks {
            write_str(&mut w, &b.key);
            w.extend_from_slice(&b.score.to_ne_bytes());
            w.extend_from_slice(&b.last_success.to_ne_bytes());
            w.extend_from_slice(&b.last_failure.to_ne_bytes());
        }

        w.extend_from_slice(&(net.walks.len() as u32).to_ne_bytes());
        for wk in net.walks {
            write_str(&mut w, &wk.key);
            w.extend_from_slice(&wk.seed.to_ne_bytes());
            w.extend_from_slice(&wk.next.to_ne_bytes());
            w.extend_from_slice(&wk.last_used.to_ne_bytes());
        }
    }
    *out_packed = HiddifyBuf::from_vec(w);
    0
}
