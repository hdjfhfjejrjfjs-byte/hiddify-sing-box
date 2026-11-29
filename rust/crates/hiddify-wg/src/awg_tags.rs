use getrandom::getrandom;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TagOp {
    Bytes(Vec<u8>),
    Counter,
    Timestamp,
    Random(usize),
    WaitTimeoutMs(u32),
}

#[derive(Clone, Debug)]
pub struct TagPacketSpec {
    pub ops: Vec<TagOp>,
    pub packet_size: usize,
}

pub fn parse_magic_header(spec: &str) -> Result<(u32, u32), String> {
    let parts: Vec<&str> = spec.split('-').collect();
    if parts.len() != 2 {
        return Err(format!("invalid format: {spec}"));
    }
    let min: u32 = parts[0]
        .parse()
        .map_err(|e| format!("parse min {}: {e}", parts[0]))?;
    let max: u32 = parts[1]
        .parse()
        .map_err(|e| format!("parse max {}: {e}", parts[1]))?;
    if min > max {
        return Err(format!("min ({min}) cannot be greater than max ({max})"));
    }
    Ok((min, max))
}

fn hex_to_bytes(raw: &str) -> Result<Vec<u8>, String> {
    let trimmed = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .ok_or_else(|| format!("not correct hex: {raw}"))?;
    let owned;
    let hex_str = if trimmed.len() % 2 != 0 {
        owned = format!("0{trimmed}");
        owned.as_str()
    } else {
        trimmed
    };
    let bytes = hex_str.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.chunks_exact(2) {
        let hi = hex_nibble(chunk[0]).ok_or_else(|| format!("invalid hex byte: {raw}"))?;
        let lo = hex_nibble(chunk[1]).ok_or_else(|| format!("invalid hex byte: {raw}"))?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_single_tag(seg: &str) -> Result<(&str, &str), String> {
    let gt = seg
        .find('>')
        .ok_or_else(|| format!("ill formated input: {seg}"))?;
    let inner = &seg[..gt];
    let mut name_end = 0;
    for (i, ch) in inner.char_indices() {
        if ch.is_ascii_alphabetic() {
            name_end = i + ch.len_utf8();
        } else {
            break;
        }
    }
    if name_end == 0 {
        return Err(format!("invalid tag: {seg}"));
    }
    let name = &inner[..name_end];
    let rest = &inner[name_end..];
    let param = if rest.is_empty() {
        ""
    } else if rest.chars().next().is_some_and(|c| c.is_ascii_whitespace()) {
        rest.trim()
    } else {
        return Err(format!("invalid tag: {seg}"));
    };
    Ok((name, param))
}

pub fn parse_tag_spec(input: &str) -> Result<TagPacketSpec, String> {
    let parts: Vec<&str> = input.split('<').collect();
    if parts.len() <= 1 {
        return Err(format!("empty input: {input}"));
    }
    let mut seen_counter = false;
    let mut seen_timestamp = false;
    let mut ops = Vec::with_capacity(parts.len() - 1);
    let mut packet_size = 0usize;

    for seg in &parts[1..] {
        if seg.len() <= 1 {
            return Err(format!("empty tag in input: {input}"));
        }
        if seg.matches('>').count() != 1 {
            return Err(format!("ill formated input: {input}"));
        }
        let (name, param) = parse_single_tag(seg)?;
        match name {
            "b" => {
                let bytes = hex_to_bytes(param)?;
                packet_size += bytes.len();
                ops.push(TagOp::Bytes(bytes));
            }
            "c" => {
                if seen_counter {
                    return Err("tag c needs to be unique".to_string());
                }
                if !param.is_empty() {
                    return Err(format!("packet counter param needs to be empty: {param}"));
                }
                seen_counter = true;
                packet_size += 8;
                ops.push(TagOp::Counter);
            }
            "t" => {
                if seen_timestamp {
                    return Err("tag t needs to be unique".to_string());
                }
                if !param.is_empty() {
                    return Err(format!("timestamp param needs to be empty: {param}"));
                }
                seen_timestamp = true;
                packet_size += 8;
                ops.push(TagOp::Timestamp);
            }
            "r" => {
                let size: i32 = param
                    .parse()
                    .map_err(|e| format!("random packet parse int: {e}"))?;
                if size < 0 {
                    return Err("random packet size must be non-negative".to_string());
                }
                if size > 1000 {
                    return Err("random packet size must be less than 1000".to_string());
                }
                let sz = size as usize;
                packet_size += sz;
                ops.push(TagOp::Random(sz));
            }
            "wt" => {
                let timeout: i32 = param
                    .parse()
                    .map_err(|e| format!("timeout parse int: {e}"))?;
                if timeout < 0 {
                    return Err("timeout must be non-negative".to_string());
                }
                if timeout > 5000 {
                    return Err("timeout must be less than 5000ms".to_string());
                }
                ops.push(TagOp::WaitTimeoutMs(timeout as u32));
            }
            other => {
                return Err(format!("invalid tag: {other}"));
            }
        }
    }

    Ok(TagPacketSpec { ops, packet_size })
}

impl TagPacketSpec {
    pub fn generate(&self, counter: u64, now_unix: i64) -> (Vec<u8>, u32) {
        let mut out = Vec::with_capacity(self.packet_size);
        let mut total_wait_ms = 0u32;
        for op in &self.ops {
            match op {
                TagOp::Bytes(b) => out.extend_from_slice(b),
                TagOp::Counter => out.extend_from_slice(&counter.to_be_bytes()),
                TagOp::Timestamp => out.extend_from_slice(&(now_unix as u64).to_be_bytes()),
                TagOp::Random(n) => {
                    let start = out.len();
                    out.resize(start + *n, 0);
                    let _ = getrandom(&mut out[start..]);
                }
                TagOp::WaitTimeoutMs(ms) => {
                    total_wait_ms = total_wait_ms.saturating_add(*ms);
                }
            }
        }
        (out, total_wait_ms)
    }
}

pub fn generate_random_junk(count: usize, min_size: usize, max_size: usize) -> Vec<Vec<u8>> {
    if count == 0 || max_size <= min_size {
        return Vec::new();
    }
    let span = (max_size - min_size) as u64;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let mut r = [0u8; 8];
        let _ = getrandom(&mut r);
        let sz = min_size + ((u64::from_le_bytes(r) % span) as usize);
        let mut buf = vec![0u8; sz];
        let _ = getrandom(&mut buf);
        out.push(buf);
    }
    out
}

pub fn generate_random_bytes(size: usize) -> Vec<u8> {
    let mut buf = vec![0u8; size];
    if size > 0 {
        let _ = getrandom(&mut buf);
    }
    buf
}
