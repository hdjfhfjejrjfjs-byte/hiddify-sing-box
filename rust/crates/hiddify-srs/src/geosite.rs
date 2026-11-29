use std::collections::BTreeMap;
use std::io::Read;

use crate::write_uvarint;

fn read_byte_stream<R: Read>(r: &mut R, count: &mut u64) -> Result<u8, String> {
    let mut b = [0u8; 1];
    r.read_exact(&mut b).map_err(|e| e.to_string())?;
    *count += 1;
    Ok(b[0])
}

fn read_uvarint_counted<R: Read>(r: &mut R, count: &mut u64) -> Result<u64, String> {
    let mut x = 0u64;
    let mut s = 0u32;
    for i in 0..10 {
        let b = read_byte_stream(r, count)?;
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

/// Reads a uvarint-prefixed byte string incrementally in 4 KiB chunks so a truncated stream
/// claiming a huge length fails at EOF without pre-allocating hundreds of megabytes.
pub fn geosite_read_bytes_counted<R: Read>(r: &mut R, count: &mut u64) -> Result<Vec<u8>, String> {
    let len_u64 = read_uvarint_counted(r, count)?;
    let mut out = Vec::new();
    let mut rem = len_u64;
    let mut chunk = [0u8; 4096];
    while rem > 0 {
        let want = (rem.min(chunk.len() as u64)) as usize;
        r.read_exact(&mut chunk[..want]).map_err(|e| e.to_string())?;
        *count += want as u64;
        out.extend_from_slice(&chunk[..want]);
        rem -= want as u64;
    }
    Ok(out)
}

pub fn geosite_write_bytes(out: &mut Vec<u8>, val: &[u8]) {
    write_uvarint(out, val.len() as u64);
    out.extend_from_slice(val);
}

pub struct GeositeMetadata {
    pub metadata_offset: u64,
    pub entries: Vec<(Vec<u8>, usize, usize)>,
}

pub fn geosite_read_metadata<R: Read>(r: &mut R) -> Result<GeositeMetadata, String> {
    let mut count = 0u64;
    let ver = read_byte_stream(r, &mut count)?;
    if ver != 0 {
        return Err("unknown version".to_string());
    }
    let entry_len = read_uvarint_counted(r, &mut count)?;
    if entry_len > (i32::MAX as u64) {
        return Err("too many geosite entries".to_string());
    }
    let mut entries = Vec::with_capacity((entry_len as usize).min(1024));
    for _ in 0..entry_len {
        let code = geosite_read_bytes_counted(r, &mut count)?;
        let code_index = read_uvarint_counted(r, &mut count)?;
        let code_length = read_uvarint_counted(r, &mut count)?;
        if code_index > (i32::MAX as u64) || code_length > (i32::MAX as u64) {
            return Err(format!(
                "invalid metadata entry: {}",
                String::from_utf8_lossy(&code)
            ));
        }
        entries.push((code, code_index as usize, code_length as usize));
    }
    Ok(GeositeMetadata {
        metadata_offset: count,
        entries,
    })
}

pub fn geosite_read_items<R: Read>(r: &mut R, item_count: usize) -> Result<Vec<(u8, Vec<u8>)>, String> {
    let mut count = 0u64;
    let mut items = Vec::with_capacity(item_count.min(1024));
    for _ in 0..item_count {
        let t = read_byte_stream(r, &mut count)?;
        let val = geosite_read_bytes_counted(r, &mut count)?;
        items.push((t, val));
    }
    Ok(items)
}

pub fn geosite_write_all(domains: BTreeMap<Vec<u8>, Vec<(u8, Vec<u8>)>>) -> Vec<u8> {
    let mut content = Vec::new();
    let mut index_list = Vec::with_capacity(domains.len());
    for (code, items) in &domains {
        let idx = content.len();
        for (t, val) in items {
            content.push(*t);
            geosite_write_bytes(&mut content, val);
        }
        index_list.push((code, idx, items.len()));
    }

    let mut out = Vec::with_capacity(16 + index_list.len() * 16 + content.len());
    out.push(0);
    write_uvarint(&mut out, index_list.len() as u64);
    for (code, idx, cnt) in index_list {
        geosite_write_bytes(&mut out, code);
        write_uvarint(&mut out, idx as u64);
        write_uvarint(&mut out, cnt as u64);
    }
    out.extend_from_slice(&content);
    out
}
