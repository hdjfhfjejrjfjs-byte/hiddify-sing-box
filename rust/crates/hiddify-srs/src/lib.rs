#![allow(
    clippy::large_enum_variant,
    clippy::missing_safety_doc,
    clippy::needless_range_loop,
    clippy::too_many_arguments,
    clippy::type_complexity
)]

use std::io::{Read, Write};

use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::Compression;

pub mod adguard;
pub mod domain;
pub mod geosite;
pub mod ipset;
pub mod pattern;
pub mod ruleset_eval;

pub const SRS_MAGIC: [u8; 3] = [0x53, 0x52, 0x53];
pub const SRSM_MAGIC: [u8; 4] = [0x53, 0x52, 0x53, 0x4D];
pub const RULESET_VERSION_CURRENT: u8 = 5;

pub const MMAP_FORMAT_VERSION: u32 = 1;
pub const MMAP_HEADER_SIZE: usize = 40;
pub const MMAP_BLOB_ENTRY_SIZE: usize = 24;
pub const MMAP_BLOB_SUCCINCT: u64 = 1;
pub const MMAP_BLOB_IPSET: u64 = 2;

pub const MAX_LOGICAL_RULE_DEPTH: usize = 100;
pub const MAX_RULE_ITEM_COUNT: u64 = 1 << 20;
pub const MAX_RULE_ITEM_STRING_LEN: u64 = 1 << 24;
const MAX_SUCCINCT_WORDS: u64 = 1 << 23;
const MAX_SUCCINCT_LABELS: u64 = 1 << 26;
const MAX_IPSET_RANGES: u64 = 1 << 22;

const ITEM_QUERY_TYPE: u8 = 0;
const ITEM_NETWORK: u8 = 1;
const ITEM_DOMAIN: u8 = 2;
const ITEM_DOMAIN_KEYWORD: u8 = 3;
const ITEM_DOMAIN_REGEX: u8 = 4;
const ITEM_SOURCE_IP_CIDR: u8 = 5;
const ITEM_IP_CIDR: u8 = 6;
const ITEM_SOURCE_PORT: u8 = 7;
const ITEM_SOURCE_PORT_RANGE: u8 = 8;
const ITEM_PORT: u8 = 9;
const ITEM_PORT_RANGE: u8 = 10;
const ITEM_PROCESS_NAME: u8 = 11;
const ITEM_PROCESS_PATH: u8 = 12;
const ITEM_PACKAGE_NAME: u8 = 13;
const ITEM_WIFI_SSID: u8 = 14;
const ITEM_WIFI_BSSID: u8 = 15;
const ITEM_ADGUARD_DOMAIN: u8 = 16;
const ITEM_PROCESS_PATH_REGEX: u8 = 17;
const ITEM_NETWORK_TYPE: u8 = 18;
const ITEM_NETWORK_IS_EXPENSIVE: u8 = 19;
const ITEM_NETWORK_IS_CONSTRAINED: u8 = 20;
const ITEM_NETWORK_INTERFACE_ADDR: u8 = 21;
const ITEM_DEFAULT_INTERFACE_ADDR: u8 = 22;
const ITEM_PACKAGE_NAME_REGEX: u8 = 23;
const ITEM_FINAL: u8 = 0xFF;

#[derive(Clone, Debug)]
pub enum MmapBlob {
    Succinct {
        leaves: Vec<u64>,
        label_bitmap: Vec<u64>,
        labels: Vec<u8>,
        ranks: Vec<i32>,
        selects: Vec<i32>,
    },
    IpSet {
        ranges4: Vec<(u32, u32)>,
        ranges6: Vec<([u8; 16], [u8; 16])>,
    },
}

pub fn align8(off: usize) -> usize {
    (off + 7) & !7
}

pub fn read_byte<R: Read>(r: &mut R) -> Result<u8, String> {
    let mut b = [0u8; 1];
    r.read_exact(&mut b).map_err(|e| format!("EOF: {e}"))?;
    Ok(b[0])
}

pub fn read_uvarint<R: Read>(r: &mut R) -> Result<u64, String> {
    let mut x = 0u64;
    let mut s = 0u32;
    for i in 0..10 {
        let b = read_byte(r)?;
        if b < 0x80 {
            if i == 9 && b > 1 {
                return Err("varint overflow".to_string());
            }
            return Ok(x | ((b as u64) << s));
        }
        x |= ((b & 0x7f) as u64) << s;
        s += 7;
    }
    Err("varint overflow".to_string())
}

pub fn write_uvarint(out: &mut Vec<u8>, mut x: u64) {
    while x >= 0x80 {
        out.push((x as u8) | 0x80);
        x >>= 7;
    }
    out.push(x as u8);
}

pub fn read_string_slice<R: Read>(r: &mut R) -> Result<Vec<String>, String> {
    let len = read_uvarint(r).map_err(|e| format!("slice length: {e}"))?;
    if len > MAX_RULE_ITEM_COUNT {
        return Err(format!("too many rule item strings: {len}"));
    }
    let mut out = Vec::with_capacity((len as usize).min(4096));
    for _ in 0..len {
        let slen = read_uvarint(r).map_err(|e| format!("string length: {e}"))?;
        if slen > MAX_RULE_ITEM_STRING_LEN {
            return Err(format!("rule item string too long: {slen}"));
        }
        if slen == 0 {
            out.push(String::new());
            continue;
        }
        let mut buf = vec![0u8; slen as usize];
        r.read_exact(&mut buf)
            .map_err(|e| format!("string value: {e}"))?;
        let s = String::from_utf8(buf).map_err(|e| format!("string utf8: {e}"))?;
        out.push(s);
    }
    Ok(out)
}

pub fn write_string_slice(out: &mut Vec<u8>, items: &[String]) {
    write_uvarint(out, items.len() as u64);
    for s in items {
        write_uvarint(out, s.len() as u64);
        out.extend_from_slice(s.as_bytes());
    }
}

pub fn read_u8_slice<R: Read>(r: &mut R) -> Result<Vec<u8>, String> {
    let len = read_uvarint(r).map_err(|e| format!("slice length: {e}"))?;
    if len > MAX_RULE_ITEM_COUNT {
        return Err(format!("too many rule item values: {len}"));
    }
    let mut buf = vec![0u8; len as usize];
    r.read_exact(&mut buf).map_err(|e| format!("u8 slice: {e}"))?;
    Ok(buf)
}

pub fn write_u8_slice(out: &mut Vec<u8>, items: &[u8]) {
    write_uvarint(out, items.len() as u64);
    out.extend_from_slice(items);
}

pub fn read_u16_slice<R: Read>(r: &mut R) -> Result<Vec<u16>, String> {
    let len = read_uvarint(r).map_err(|e| format!("slice length: {e}"))?;
    if len > MAX_RULE_ITEM_COUNT {
        return Err(format!("too many rule item values: {len}"));
    }
    let mut raw = vec![0u8; (len as usize) * 2];
    r.read_exact(&mut raw)
        .map_err(|e| format!("u16 slice: {e}"))?;
    Ok(raw
        .chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect())
}

pub fn write_u16_slice(out: &mut Vec<u8>, items: &[u16]) {
    write_uvarint(out, items.len() as u64);
    for &v in items {
        out.extend_from_slice(&v.to_be_bytes());
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RawPrefix {
    pub is_v6: bool,
    pub addr: [u8; 16],
    pub bits: u8,
}

pub fn read_prefix<R: Read>(r: &mut R) -> Result<RawPrefix, String> {
    let alen = read_uvarint(r)?;
    if alen != 4 && alen != 16 {
        return Err("invalid argument".to_string());
    }
    let mut addr = [0u8; 16];
    r.read_exact(&mut addr[..alen as usize])
        .map_err(|e| format!("prefix addr: {e}"))?;
    let bits = read_byte(r)?;
    Ok(RawPrefix {
        is_v6: alen == 16,
        addr,
        bits,
    })
}

pub fn write_prefix(out: &mut Vec<u8>, p: &RawPrefix) {
    if p.is_v6 {
        write_uvarint(out, 16);
        out.extend_from_slice(&p.addr);
    } else {
        write_uvarint(out, 4);
        out.extend_from_slice(&p.addr[..4]);
    }
    out.push(p.bits);
}

pub fn read_ipset<R: Read>(
    r: &mut R,
) -> Result<(Vec<(u32, u32)>, Vec<([u8; 16], [u8; 16])>), String> {
    let ver = read_byte(r)?;
    if ver != 1 {
        return Err("invalid argument".to_string());
    }
    let mut len_buf = [0u8; 8];
    r.read_exact(&mut len_buf)
        .map_err(|e| format!("ipset len: {e}"))?;
    let length = u64::from_be_bytes(len_buf);
    if length > MAX_IPSET_RANGES {
        return Err(format!("too many ipset ranges: {length}"));
    }
    let mut ranges4 = Vec::new();
    let mut ranges6 = Vec::new();
    for _ in 0..length {
        let flen = read_uvarint(r)?;
        if flen != 4 && flen != 16 {
            return Err("invalid argument".to_string());
        }
        let mut from = [0u8; 16];
        r.read_exact(&mut from[..flen as usize])
            .map_err(|e| format!("ipset from: {e}"))?;

        let tlen = read_uvarint(r)?;
        if tlen != 4 && tlen != 16 {
            return Err("invalid argument".to_string());
        }
        let mut to = [0u8; 16];
        r.read_exact(&mut to[..tlen as usize])
            .map_err(|e| format!("ipset to: {e}"))?;

        if flen != tlen {
            return Err("invalid argument".to_string());
        }
        if flen == 4 {
            let f = u32::from_be_bytes([from[0], from[1], from[2], from[3]]);
            let t = u32::from_be_bytes([to[0], to[1], to[2], to[3]]);
            ranges4.push((f, t));
        } else {
            ranges6.push((from, to));
        }
    }
    ranges4.sort_by_key(|&(f, _)| f);
    ranges6.sort_by_key(|a| a.0);

    for (i, &(f, t)) in ranges4.iter().enumerate() {
        if f > t || (i > 0 && ranges4[i - 1].1 >= f) {
            return Err(format!("ipset: malformed or unordered range4 {i}"));
        }
    }
    for (i, (f, t)) in ranges6.iter().enumerate() {
        if f > t || (i > 0 && ranges6[i - 1].1 >= *f) {
            return Err(format!("ipset: malformed or unordered range6 {i}"));
        }
    }
    Ok((ranges4, ranges6))
}

pub fn write_ipset(
    out: &mut Vec<u8>,
    ranges4: &[(u32, u32)],
    ranges6: &[([u8; 16], [u8; 16])],
) {
    out.push(1);
    let total = (ranges4.len() + ranges6.len()) as u64;
    out.extend_from_slice(&total.to_be_bytes());
    for &(f, t) in ranges4 {
        write_uvarint(out, 4);
        out.extend_from_slice(&f.to_be_bytes());
        write_uvarint(out, 4);
        out.extend_from_slice(&t.to_be_bytes());
    }
    for (f, t) in ranges6 {
        write_uvarint(out, 16);
        out.extend_from_slice(f);
        write_uvarint(out, 16);
        out.extend_from_slice(t);
    }
}

fn count_label_bitmap(label_bitmap: &[u64]) -> (usize, usize) {
    let mut ones = 0usize;
    let mut last_one: isize = -1;
    for (wi, &w) in label_bitmap.iter().enumerate() {
        ones += w.count_ones() as usize;
        if w != 0 {
            last_one = ((wi << 6) | (63 - w.leading_zeros() as usize)) as isize;
        }
    }
    let zeros = ((last_one + 1) - ones as isize).max(0) as usize;
    (ones, zeros)
}

fn build_ranks_and_selects(label_bitmap: &[u64]) -> (Vec<i32>, Vec<i32>) {
    let mut ranks = Vec::with_capacity(label_bitmap.len() + 1);
    let mut n = 0i32;
    for &w in label_bitmap {
        ranks.push(n);
        n += w.count_ones() as i32;
    }
    ranks.push(n);

    let total_bits = label_bitmap.len() << 6;
    let mut selects = Vec::with_capacity(label_bitmap.len());
    let mut ith: isize = -1;
    for i in 0..total_bits {
        if (label_bitmap[i >> 6] & (1u64 << (i & 63))) != 0 {
            ith += 1;
            if (ith & 31) == 0 {
                selects.push(i as i32);
            }
        }
    }
    (ranks, selects)
}

fn read_succinct_set<R: Read>(r: &mut R) -> Result<MmapBlob, String> {
    let _ver = read_byte(r)?;
    let leaves_len = read_uvarint(r)?;
    if leaves_len > MAX_SUCCINCT_WORDS {
        return Err("succinct leaves too large".to_string());
    }
    let mut leaves_raw = vec![0u8; (leaves_len as usize) * 8];
    r.read_exact(&mut leaves_raw)
        .map_err(|e| format!("succinct leaves: {e}"))?;
    let mut leaves: Vec<u64> = leaves_raw
        .chunks_exact(8)
        .map(|c| u64::from_be_bytes(c.try_into().unwrap()))
        .collect();

    let bm_len = read_uvarint(r)?;
    if bm_len > MAX_SUCCINCT_WORDS {
        return Err("succinct bitmap too large".to_string());
    }
    let mut bm_raw = vec![0u8; (bm_len as usize) * 8];
    r.read_exact(&mut bm_raw)
        .map_err(|e| format!("succinct bitmap: {e}"))?;
    let label_bitmap: Vec<u64> = bm_raw
        .chunks_exact(8)
        .map(|c| u64::from_be_bytes(c.try_into().unwrap()))
        .collect();

    let labels_len = read_uvarint(r)?;
    if labels_len > MAX_SUCCINCT_LABELS {
        return Err("succinct labels too large".to_string());
    }
    let mut labels = vec![0u8; labels_len as usize];
    r.read_exact(&mut labels)
        .map_err(|e| format!("succinct labels: {e}"))?;

    let (ones, zeros) = count_label_bitmap(&label_bitmap);
    if ones != zeros + 1 || labels.len() != zeros {
        return Err("domain: malformed succinct set".to_string());
    }
    let leaves_words = (ones + 63) >> 6;
    if leaves.len() < leaves_words {
        leaves.resize(leaves_words, 0);
    }
    let (ranks, selects) = build_ranks_and_selects(&label_bitmap);
    Ok(MmapBlob::Succinct {
        leaves,
        label_bitmap,
        labels,
        ranks,
        selects,
    })
}

fn write_succinct_set(out: &mut Vec<u8>, leaves: &[u64], label_bitmap: &[u64], labels: &[u8]) {
    out.push(0);
    write_uvarint(out, leaves.len() as u64);
    for &w in leaves {
        out.extend_from_slice(&w.to_be_bytes());
    }
    write_uvarint(out, label_bitmap.len() as u64);
    for &w in label_bitmap {
        out.extend_from_slice(&w.to_be_bytes());
    }
    write_uvarint(out, labels.len() as u64);
    out.extend_from_slice(labels);
}

fn transcode_rule_to_mmap<R: Read>(
    r: &mut R,
    depth: usize,
    rules_out: &mut Vec<u8>,
    blobs: &mut Vec<MmapBlob>,
) -> Result<(), String> {
    if depth > MAX_LOGICAL_RULE_DEPTH {
        return Err("logical rule nested too deep".to_string());
    }
    let rule_type = read_byte(r)?;
    rules_out.push(rule_type);
    match rule_type {
        0 => transcode_default_rule_to_mmap(r, rules_out, blobs),
        1 => {
            let mode = read_byte(r)?;
            if mode != 0 && mode != 1 {
                return Err(format!("unknown logical mode: {mode}"));
            }
            rules_out.push(mode);
            let count = read_uvarint(r)?;
            if count > MAX_RULE_ITEM_COUNT {
                return Err(format!("too many logical rules: {count}"));
            }
            write_uvarint(rules_out, count);
            for i in 0..count {
                transcode_rule_to_mmap(r, depth + 1, rules_out, blobs)
                    .map_err(|e| format!("read logical rule [{i}]: {e}"))?;
            }
            let invert = read_byte(r)?;
            rules_out.push(invert);
            Ok(())
        }
        _ => Err(format!("unknown rule type: {rule_type}")),
    }
}

fn transcode_default_rule_to_mmap<R: Read>(
    r: &mut R,
    rules_out: &mut Vec<u8>,
    blobs: &mut Vec<MmapBlob>,
) -> Result<(), String> {
    let mut last_item = 0u8;
    loop {
        let item = read_byte(r)?;
        rules_out.push(item);
        match item {
            ITEM_QUERY_TYPE | ITEM_SOURCE_PORT | ITEM_PORT => {
                let vals = read_u16_slice(r)?;
                write_u16_slice(rules_out, &vals);
            }
            ITEM_NETWORK
            | ITEM_DOMAIN_KEYWORD
            | ITEM_DOMAIN_REGEX
            | ITEM_SOURCE_PORT_RANGE
            | ITEM_PORT_RANGE
            | ITEM_PROCESS_NAME
            | ITEM_PROCESS_PATH
            | ITEM_PROCESS_PATH_REGEX
            | ITEM_PACKAGE_NAME
            | ITEM_PACKAGE_NAME_REGEX
            | ITEM_WIFI_SSID
            | ITEM_WIFI_BSSID => {
                let vals = read_string_slice(r)?;
                write_string_slice(rules_out, &vals);
            }
            ITEM_DOMAIN | ITEM_ADGUARD_DOMAIN => {
                let blob = read_succinct_set(r)?;
                let idx = blobs.len() as u64;
                blobs.push(blob);
                write_uvarint(rules_out, idx);
            }
            ITEM_SOURCE_IP_CIDR | ITEM_IP_CIDR => {
                let (r4, r6) = read_ipset(r)?;
                let idx = blobs.len() as u64;
                blobs.push(MmapBlob::IpSet {
                    ranges4: r4,
                    ranges6: r6,
                });
                write_uvarint(rules_out, idx);
            }
            ITEM_NETWORK_TYPE => {
                let vals = read_u8_slice(r)?;
                write_u8_slice(rules_out, &vals);
            }
            ITEM_NETWORK_IS_EXPENSIVE | ITEM_NETWORK_IS_CONSTRAINED => {}
            ITEM_NETWORK_INTERFACE_ADDR => {
                let size = read_uvarint(r)?;
                if size > MAX_RULE_ITEM_COUNT {
                    return Err(format!("too many interface entries: {size}"));
                }
                write_uvarint(rules_out, size);
                for _ in 0..size {
                    let key = read_byte(r)?;
                    rules_out.push(key);
                    let pcount = read_uvarint(r)?;
                    if pcount > MAX_RULE_ITEM_COUNT {
                        return Err(format!("too many prefixes: {pcount}"));
                    }
                    write_uvarint(rules_out, pcount);
                    for _ in 0..pcount {
                        let p = read_prefix(r)?;
                        write_prefix(rules_out, &p);
                    }
                }
            }
            ITEM_DEFAULT_INTERFACE_ADDR => {
                let pcount = read_uvarint(r)?;
                if pcount > MAX_RULE_ITEM_COUNT {
                    return Err(format!("too many prefixes: {pcount}"));
                }
                write_uvarint(rules_out, pcount);
                for _ in 0..pcount {
                    let p = read_prefix(r)?;
                    write_prefix(rules_out, &p);
                }
            }
            ITEM_FINAL => {
                let invert = read_byte(r)?;
                rules_out.push(invert);
                return Ok(());
            }
            _ => {
                return Err(format!(
                    "unknown rule item type: {item}, last type: {last_item}"
                ));
            }
        }
        last_item = item;
    }
}

pub fn build_srsm_image(version: u8, rules_stream: &[u8], blobs: &[MmapBlob]) -> Vec<u8> {
    let rules_len = rules_stream.len();
    let rules_end = MMAP_HEADER_SIZE + rules_len;
    let blob_table_offset = align8(rules_end);
    let mut blob_offset = blob_table_offset + blobs.len() * MMAP_BLOB_ENTRY_SIZE;

    let mut blob_sizes = Vec::with_capacity(blobs.len());
    for b in blobs {
        let sz = match b {
            MmapBlob::Succinct {
                leaves,
                label_bitmap,
                labels,
                ranks,
                selects,
            } => {
                40 + leaves.len() * 8
                    + label_bitmap.len() * 8
                    + align8(labels.len())
                    + align8(ranks.len() * 4)
                    + align8(selects.len() * 4)
            }
            MmapBlob::IpSet { ranges4, ranges6 } => 16 + ranges4.len() * 8 + ranges6.len() * 32,
        };
        blob_sizes.push(sz);
    }
    let total_size = blob_offset + blob_sizes.iter().sum::<usize>();
    let mut out = Vec::with_capacity(total_size);

    // 40-byte header
    out.extend_from_slice(&SRSM_MAGIC);
    out.extend_from_slice(&MMAP_FORMAT_VERSION.to_ne_bytes());
    out.extend_from_slice(&(version as u64).to_ne_bytes());
    out.extend_from_slice(&(rules_len as u64).to_ne_bytes());
    out.extend_from_slice(&(blob_table_offset as u64).to_ne_bytes());
    out.extend_from_slice(&(blobs.len() as u64).to_ne_bytes());

    out.extend_from_slice(rules_stream);
    out.resize(blob_table_offset, 0);

    for (b, &sz) in blobs.iter().zip(blob_sizes.iter()) {
        let kind = match b {
            MmapBlob::Succinct { .. } => MMAP_BLOB_SUCCINCT,
            MmapBlob::IpSet { .. } => MMAP_BLOB_IPSET,
        };
        out.extend_from_slice(&kind.to_ne_bytes());
        out.extend_from_slice(&(blob_offset as u64).to_ne_bytes());
        out.extend_from_slice(&(sz as u64).to_ne_bytes());
        blob_offset += sz;
    }

    for b in blobs {
        match b {
            MmapBlob::Succinct {
                leaves,
                label_bitmap,
                labels,
                ranks,
                selects,
            } => {
                out.extend_from_slice(&(leaves.len() as u64).to_ne_bytes());
                out.extend_from_slice(&(label_bitmap.len() as u64).to_ne_bytes());
                out.extend_from_slice(&(labels.len() as u64).to_ne_bytes());
                out.extend_from_slice(&(ranks.len() as u64).to_ne_bytes());
                out.extend_from_slice(&(selects.len() as u64).to_ne_bytes());
                for &v in leaves {
                    out.extend_from_slice(&v.to_ne_bytes());
                }
                for &v in label_bitmap {
                    out.extend_from_slice(&v.to_ne_bytes());
                }
                out.extend_from_slice(labels);
                out.resize(align8(out.len()), 0);
                for &v in ranks {
                    out.extend_from_slice(&v.to_ne_bytes());
                }
                out.resize(align8(out.len()), 0);
                for &v in selects {
                    out.extend_from_slice(&v.to_ne_bytes());
                }
                out.resize(align8(out.len()), 0);
            }
            MmapBlob::IpSet { ranges4, ranges6 } => {
                out.extend_from_slice(&(ranges4.len() as u64).to_ne_bytes());
                out.extend_from_slice(&(ranges6.len() as u64).to_ne_bytes());
                for &(f, t) in ranges4 {
                    out.extend_from_slice(&f.to_ne_bytes());
                    out.extend_from_slice(&t.to_ne_bytes());
                }
                for (f, t) in ranges6 {
                    out.extend_from_slice(f);
                    out.extend_from_slice(t);
                }
            }
        }
    }
    debug_assert_eq!(out.len(), total_size);
    out
}

/// Decompresses and validates `.srs` bytes lazily, returning an in-memory `SRSM` image.
pub fn srs_read_to_srsm(raw_srs: &[u8]) -> Result<Vec<u8>, String> {
    if raw_srs.len() < 4 {
        return Err("EOF".to_string());
    }
    if raw_srs[0..3] != SRS_MAGIC {
        return Err("invalid sing-box rule-set file".to_string());
    }
    let version = raw_srs[3];
    if version > RULESET_VERSION_CURRENT {
        return Err(format!("unsupported version: {version}"));
    }
    let mut decoder = ZlibDecoder::new(&raw_srs[4..]);
    let rule_count = read_uvarint(&mut decoder)?;
    if rule_count > MAX_RULE_ITEM_COUNT {
        return Err(format!("too many rules: {rule_count}"));
    }
    let mut rules_stream = Vec::new();
    let mut blobs = Vec::new();
    write_uvarint(&mut rules_stream, rule_count);
    for i in 0..rule_count {
        transcode_rule_to_mmap(&mut decoder, 0, &mut rules_stream, &mut blobs)
            .map_err(|e| format!("read rule[{i}]: {e}"))?;
    }
    Ok(build_srsm_image(version, &rules_stream, &blobs))
}

fn check_section(data: &[u8], offset: u64, length: u64) -> Result<&[u8], String> {
    let off = offset as usize;
    let len = length as usize;
    if !offset.is_multiple_of(8) || off > data.len() || len > data.len() - off {
        return Err("rule-set mmap section out of bounds".to_string());
    }
    Ok(&data[off..off + len])
}

fn parse_srsm_blob(data: &[u8], blob_table: &[u8], blob_count: u64, idx: u64, want_kind: u64) -> Result<MmapBlob, String> {
    if idx >= blob_count {
        return Err("rule-set mmap blob index out of range".to_string());
    }
    let entry_off = (idx as usize) * MMAP_BLOB_ENTRY_SIZE;
    let entry = &blob_table[entry_off..entry_off + MMAP_BLOB_ENTRY_SIZE];
    let kind = u64::from_ne_bytes(entry[0..8].try_into().unwrap());
    if kind != want_kind {
        return Err("rule-set mmap blob kind mismatch".to_string());
    }
    let off = u64::from_ne_bytes(entry[8..16].try_into().unwrap());
    let len = u64::from_ne_bytes(entry[16..24].try_into().unwrap());
    let blob = check_section(data, off, len)?;
    match want_kind {
        MMAP_BLOB_SUCCINCT => {
            if blob.len() < 40 {
                return Err("rule-set mmap blob truncated".to_string());
            }
            let c0 = u64::from_ne_bytes(blob[0..8].try_into().unwrap()) as usize;
            let c1 = u64::from_ne_bytes(blob[8..16].try_into().unwrap()) as usize;
            let c2 = u64::from_ne_bytes(blob[16..24].try_into().unwrap()) as usize;
            let c3 = u64::from_ne_bytes(blob[24..32].try_into().unwrap()) as usize;
            let c4 = u64::from_ne_bytes(blob[32..40].try_into().unwrap()) as usize;
            let mut cur = &blob[40..];

            let take_aligned = |s: &mut &[u8], count: usize, elem: usize| -> Result<Vec<u8>, String> {
                let raw_bytes = count.checked_mul(elem).ok_or("rule-set mmap array out of bounds")?;
                let aligned = align8(raw_bytes);
                if aligned > s.len() {
                    return Err("rule-set mmap array out of bounds".to_string());
                }
                let out = s[..raw_bytes].to_vec();
                *s = &s[aligned..];
                Ok(out)
            };

            let leaves_b = take_aligned(&mut cur, c0, 8)?;
            let bm_b = take_aligned(&mut cur, c1, 8)?;
            let labels = take_aligned(&mut cur, c2, 1)?;
            let ranks_b = take_aligned(&mut cur, c3, 4)?;
            let selects_b = take_aligned(&mut cur, c4, 4)?;

            let leaves: Vec<u64> = leaves_b
                .chunks_exact(8)
                .map(|c| u64::from_ne_bytes(c.try_into().unwrap()))
                .collect();
            let label_bitmap: Vec<u64> = bm_b
                .chunks_exact(8)
                .map(|c| u64::from_ne_bytes(c.try_into().unwrap()))
                .collect();
            let ranks: Vec<i32> = ranks_b
                .chunks_exact(4)
                .map(|c| i32::from_ne_bytes(c.try_into().unwrap()))
                .collect();
            let selects: Vec<i32> = selects_b
                .chunks_exact(4)
                .map(|c| i32::from_ne_bytes(c.try_into().unwrap()))
                .collect();

            let (ones, zeros) = count_label_bitmap(&label_bitmap);
            if ones != zeros + 1 || labels.len() != zeros {
                return Err("domain: malformed succinct set".to_string());
            }
            if leaves.len() < ((ones + 63) >> 6) {
                return Err("domain: malformed succinct set leaves".to_string());
            }
            let (exp_ranks, exp_selects) = build_ranks_and_selects(&label_bitmap);
            if ranks != exp_ranks {
                return Err("domain: malformed succinct set ranks".to_string());
            }
            if selects != exp_selects {
                return Err("domain: malformed succinct set selects".to_string());
            }
            Ok(MmapBlob::Succinct {
                leaves,
                label_bitmap,
                labels,
                ranks,
                selects,
            })
        }
        MMAP_BLOB_IPSET => {
            if blob.len() < 16 {
                return Err("rule-set mmap blob truncated".to_string());
            }
            let c4 = u64::from_ne_bytes(blob[0..8].try_into().unwrap()) as usize;
            let c6 = u64::from_ne_bytes(blob[8..16].try_into().unwrap()) as usize;
            let cur = &blob[16..];
            let need4 = c4.checked_mul(8).ok_or("rule-set mmap array out of bounds")?;
            let need6 = c6.checked_mul(32).ok_or("rule-set mmap array out of bounds")?;
            if need4.checked_add(need6).is_none_or(|t| t > cur.len()) {
                return Err("rule-set mmap array out of bounds".to_string());
            }
            let mut ranges4 = Vec::with_capacity(c4);
            for c in cur[..need4].chunks_exact(8) {
                let f = u32::from_ne_bytes(c[0..4].try_into().unwrap());
                let t = u32::from_ne_bytes(c[4..8].try_into().unwrap());
                ranges4.push((f, t));
            }
            let mut ranges6 = Vec::with_capacity(c6);
            for c in cur[need4..need4 + need6].chunks_exact(32) {
                let mut f = [0u8; 16];
                let mut t = [0u8; 16];
                f.copy_from_slice(&c[0..16]);
                t.copy_from_slice(&c[16..32]);
                ranges6.push((f, t));
            }
            for (i, &(f, t)) in ranges4.iter().enumerate() {
                if f > t || (i > 0 && ranges4[i - 1].1 >= f) {
                    return Err(format!("ipset: malformed or unordered range4 {i}"));
                }
            }
            for (i, (f, t)) in ranges6.iter().enumerate() {
                if f > t || (i > 0 && ranges6[i - 1].1 >= *f) {
                    return Err(format!("ipset: malformed or unordered range6 {i}"));
                }
            }
            Ok(MmapBlob::IpSet { ranges4, ranges6 })
        }
        _ => Err("unknown mmap blob kind".to_string()),
    }
}

/// Validates an entire `SRSM` mmap buffer in-place without copying rule arrays.
pub fn srs_validate_srsm(data: &[u8]) -> Result<(), String> {
    if data.len() < MMAP_HEADER_SIZE {
        return Err("truncated rule-set mmap".to_string());
    }
    if data[0..4] != SRSM_MAGIC {
        return Err("invalid rule-set mmap".to_string());
    }
    let fmt_ver = u32::from_ne_bytes(data[4..8].try_into().unwrap());
    if fmt_ver != MMAP_FORMAT_VERSION {
        return Err("unsupported rule-set mmap version".to_string());
    }
    let rules_len = u64::from_ne_bytes(data[16..24].try_into().unwrap());
    let blob_table_off = u64::from_ne_bytes(data[24..32].try_into().unwrap());
    let blob_count = u64::from_ne_bytes(data[32..40].try_into().unwrap());

    let rules = check_section(data, MMAP_HEADER_SIZE as u64, rules_len)?;
    let table_bytes = blob_count
        .checked_mul(MMAP_BLOB_ENTRY_SIZE as u64)
        .ok_or("rule-set mmap section out of bounds")?;
    let blob_table = check_section(data, blob_table_off, table_bytes)?;

    let mut cursor = rules;
    let count = read_uvarint(&mut cursor)?;
    if count > MAX_RULE_ITEM_COUNT {
        return Err(format!("too many rules: {count}"));
    }
    for i in 0..count {
        validate_srsm_rule(&mut cursor, 0, data, blob_table, blob_count, None)
            .map_err(|e| format!("read rule[{i}]: {e}"))?;
    }
    Ok(())
}

fn validate_srsm_rule(
    r: &mut &[u8],
    depth: usize,
    data: &[u8],
    blob_table: &[u8],
    blob_count: u64,
    mut srs_out: Option<(&mut Vec<u8>, u8)>,
) -> Result<(), String> {
    if depth > MAX_LOGICAL_RULE_DEPTH {
        return Err("logical rule nested too deep".to_string());
    }
    let rtype = read_byte(r)?;
    if let Some((ref mut out, _)) = srs_out {
        out.push(rtype);
    }
    match rtype {
        0 => validate_srsm_default_rule(r, data, blob_table, blob_count, srs_out),
        1 => {
            let mode = read_byte(r)?;
            if mode != 0 && mode != 1 {
                return Err(format!("unknown logical mode: {mode}"));
            }
            let count = read_uvarint(r)?;
            if count > MAX_RULE_ITEM_COUNT {
                return Err(format!("too many logical rules: {count}"));
            }
            if let Some((ref mut out, _)) = srs_out {
                out.push(mode);
                write_uvarint(out, count);
            }
            for i in 0..count {
                let sub = match srs_out {
                    Some((ref mut out, ver)) => Some((&mut **out, ver)),
                    None => None,
                };
                validate_srsm_rule(r, depth + 1, data, blob_table, blob_count, sub)
                    .map_err(|e| format!("read logical rule [{i}]: {e}"))?;
            }
            let inv = read_byte(r)?;
            if let Some((ref mut out, _)) = srs_out {
                out.push(inv);
            }
            Ok(())
        }
        _ => Err(format!("unknown rule type: {rtype}")),
    }
}

fn validate_srsm_default_rule(
    r: &mut &[u8],
    data: &[u8],
    blob_table: &[u8],
    blob_count: u64,
    mut srs_out: Option<(&mut Vec<u8>, u8)>,
) -> Result<(), String> {
    let mut last_item = 0u8;
    loop {
        let item = read_byte(r)?;
        if let Some((_, ver)) = srs_out {
            match item {
                ITEM_ADGUARD_DOMAIN if ver < 2 => {
                    return Err("AdGuard rule items is only supported in version 2 or later".to_string());
                }
                ITEM_NETWORK_TYPE if ver < 3 => {
                    return Err("`network_type` rule item is only supported in version 3 or later".to_string());
                }
                ITEM_NETWORK_IS_EXPENSIVE if ver < 3 => {
                    return Err("`network_is_expensive` rule item is only supported in version 3 or later".to_string());
                }
                ITEM_NETWORK_IS_CONSTRAINED if ver < 3 => {
                    return Err("`network_is_constrained` rule item is only supported in version 3 or later".to_string());
                }
                ITEM_NETWORK_INTERFACE_ADDR if ver < 4 => {
                    return Err("`network_interface_address` rule item is only supported in version 4 or later".to_string());
                }
                ITEM_DEFAULT_INTERFACE_ADDR if ver < 4 => {
                    return Err("`default_interface_address` rule item is only supported in version 4 or later".to_string());
                }
                ITEM_PACKAGE_NAME_REGEX if ver < 5 => {
                    return Err("`package_name_regex` rule item is only supported in version 5 or later".to_string());
                }
                _ => {}
            }
        }
        if let Some((ref mut out, _)) = srs_out {
            out.push(item);
        }
        match item {
            ITEM_QUERY_TYPE | ITEM_SOURCE_PORT | ITEM_PORT => {
                let vals = read_u16_slice(r)?;
                if let Some((ref mut out, _)) = srs_out {
                    write_u16_slice(out, &vals);
                }
            }
            ITEM_NETWORK
            | ITEM_DOMAIN_KEYWORD
            | ITEM_DOMAIN_REGEX
            | ITEM_SOURCE_PORT_RANGE
            | ITEM_PORT_RANGE
            | ITEM_PROCESS_NAME
            | ITEM_PROCESS_PATH
            | ITEM_PROCESS_PATH_REGEX
            | ITEM_PACKAGE_NAME
            | ITEM_PACKAGE_NAME_REGEX
            | ITEM_WIFI_SSID
            | ITEM_WIFI_BSSID => {
                let vals = read_string_slice(r)?;
                if let Some((ref mut out, _)) = srs_out {
                    write_string_slice(out, &vals);
                }
            }
            ITEM_DOMAIN | ITEM_ADGUARD_DOMAIN => {
                let idx = read_uvarint(r)?;
                let blob = parse_srsm_blob(data, blob_table, blob_count, idx, MMAP_BLOB_SUCCINCT)?;
                if let Some((ref mut out, _)) = srs_out {
                    if let MmapBlob::Succinct {
                        leaves,
                        label_bitmap,
                        labels,
                        ..
                    } = blob
                    {
                        write_succinct_set(out, &leaves, &label_bitmap, &labels);
                    }
                }
            }
            ITEM_SOURCE_IP_CIDR | ITEM_IP_CIDR => {
                let idx = read_uvarint(r)?;
                let blob = parse_srsm_blob(data, blob_table, blob_count, idx, MMAP_BLOB_IPSET)?;
                if let Some((ref mut out, _)) = srs_out {
                    if let MmapBlob::IpSet { ranges4, ranges6 } = blob {
                        write_ipset(out, &ranges4, &ranges6);
                    }
                }
            }
            ITEM_NETWORK_TYPE => {
                let vals = read_u8_slice(r)?;
                if let Some((ref mut out, _)) = srs_out {
                    write_u8_slice(out, &vals);
                }
            }
            ITEM_NETWORK_IS_EXPENSIVE | ITEM_NETWORK_IS_CONSTRAINED => {}
            ITEM_NETWORK_INTERFACE_ADDR => {
                let size = read_uvarint(r)?;
                if size > MAX_RULE_ITEM_COUNT {
                    return Err(format!("too many interface entries: {size}"));
                }
                if let Some((ref mut out, _)) = srs_out {
                    write_uvarint(out, size);
                }
                for _ in 0..size {
                    let key = read_byte(r)?;
                    let pcount = read_uvarint(r)?;
                    if pcount > MAX_RULE_ITEM_COUNT {
                        return Err(format!("too many prefixes: {pcount}"));
                    }
                    if let Some((ref mut out, _)) = srs_out {
                        out.push(key);
                        write_uvarint(out, pcount);
                    }
                    for _ in 0..pcount {
                        let p = read_prefix(r)?;
                        if let Some((ref mut out, _)) = srs_out {
                            write_prefix(out, &p);
                        }
                    }
                }
            }
            ITEM_DEFAULT_INTERFACE_ADDR => {
                let pcount = read_uvarint(r)?;
                if pcount > MAX_RULE_ITEM_COUNT {
                    return Err(format!("too many prefixes: {pcount}"));
                }
                if let Some((ref mut out, _)) = srs_out {
                    write_uvarint(out, pcount);
                }
                for _ in 0..pcount {
                    let p = read_prefix(r)?;
                    if let Some((ref mut out, _)) = srs_out {
                        write_prefix(out, &p);
                    }
                }
            }
            ITEM_FINAL => {
                let inv = read_byte(r)?;
                if let Some((ref mut out, _)) = srs_out {
                    out.push(inv);
                }
                return Ok(());
            }
            _ => {
                return Err(format!(
                    "unknown rule item type: {item}, last type: {last_item}"
                ));
            }
        }
        last_item = item;
    }
}

/// Encodes an `SRSM` image into compressed `.srs` format with version validation.
pub fn srs_write_from_srsm(srsm_data: &[u8], generate_version: u8) -> Result<Vec<u8>, String> {
    if srsm_data.len() < MMAP_HEADER_SIZE || srsm_data[0..4] != SRSM_MAGIC {
        return Err("invalid internal srsm buffer".to_string());
    }
    let rules_len = u64::from_ne_bytes(srsm_data[16..24].try_into().unwrap());
    let blob_table_off = u64::from_ne_bytes(srsm_data[24..32].try_into().unwrap());
    let blob_count = u64::from_ne_bytes(srsm_data[32..40].try_into().unwrap());

    let rules = check_section(srsm_data, MMAP_HEADER_SIZE as u64, rules_len)?;
    let table_bytes = blob_count
        .checked_mul(MMAP_BLOB_ENTRY_SIZE as u64)
        .ok_or("rule-set mmap section out of bounds")?;
    let blob_table = check_section(srsm_data, blob_table_off, table_bytes)?;

    let mut cursor = rules;
    let count = read_uvarint(&mut cursor)?;
    let mut raw_body = Vec::new();
    write_uvarint(&mut raw_body, count);
    for i in 0..count {
        validate_srsm_rule(
            &mut cursor,
            0,
            srsm_data,
            blob_table,
            blob_count,
            Some((&mut raw_body, generate_version)),
        )
        .map_err(|e| format!("write rule[{i}]: {e}"))?;
    }

    let mut out = Vec::with_capacity(4 + raw_body.len() / 2);
    out.extend_from_slice(&SRS_MAGIC);
    out.push(generate_version);
    let mut encoder = ZlibEncoder::new(out, Compression::best());
    encoder
        .write_all(&raw_body)
        .map_err(|e| format!("zlib write: {e}"))?;
    encoder.finish().map_err(|e| format!("zlib finish: {e}"))
}
