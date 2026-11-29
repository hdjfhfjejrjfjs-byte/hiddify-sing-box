use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const SCORE_MIN: i32 = -10;
pub const SCORE_MAX: i32 = 10;
const DOUBLING: f64 = 2.5;
const MAX_HOST_BITS: u8 = 32;
pub const DEFAULT_BLOCK_BITS_V4: u8 = 24;
pub const DEFAULT_BLOCK_BITS_V6: u8 = 48;

// --- Random Helpers ---

pub fn rand_u64() -> u64 {
    let mut b = [0u8; 8];
    let _ = getrandom::getrandom(&mut b);
    u64::from_le_bytes(b)
}

/// Uniform float64 in [0.0, 1.0) with 53 bits of precision.
pub fn rand_f64() -> f64 {
    ((rand_u64() >> 11) as f64) * (1.0 / ((1u64 << 53) as f64))
}

// --- Rating Core ---

#[inline]
pub fn score_clamp(v: i32) -> i32 {
    v.clamp(SCORE_MIN, SCORE_MAX)
}

#[inline]
pub fn score_add(mut s: i32, delta: i32) -> i32 {
    if delta > 0 && s < 0 {
        s = 0;
    }
    score_clamp(s.saturating_add(delta))
}

#[inline]
pub fn score_weight(s: i32) -> f64 {
    ((score_clamp(s) as f64) / DOUBLING).exp2()
}

pub fn sort_indices_by_score(scores: &[i32]) -> Vec<u32> {
    let mut idx: Vec<u32> = (0..scores.len() as u32).collect();
    idx.sort_by(|&a, &b| scores[b as usize].cmp(&scores[a as usize]));
    idx
}

pub fn order_indices_by_score(scores: &[i32]) -> Vec<u32> {
    let mut keyed: Vec<(u32, f64)> = scores
        .iter()
        .enumerate()
        .map(|(i, &s)| {
            let u = 1.0 - rand_f64();
            let key = u.ln() / score_weight(s);
            (i as u32, key)
        })
        .collect();
    keyed.sort_by(|a, b| b.1.total_cmp(&a.1));
    keyed.into_iter().map(|(i, _)| i).collect()
}

pub fn pick_index(scores: &[i32]) -> usize {
    let n = scores.len();
    if n <= 1 {
        return 0;
    }
    let mut good = Vec::new();
    let mut weights = Vec::new();
    let mut total = 0.0f64;
    for (i, &s) in scores.iter().enumerate() {
        if s > 0 {
            let w = score_weight(s);
            good.push(i);
            weights.push(w);
            total += w;
        }
    }
    let explore = (total / 4.0).max(1.0);
    let mut r = rand_f64() * (total + explore);
    for (j, &idx) in good.iter().enumerate() {
        if r < weights[j] {
            return idx;
        }
        r -= weights[j];
    }
    (rand_u64() % (n as u64)) as usize
}

// --- Space & Affine Coprime Permutation ---

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IpPrefix {
    pub is_v6: bool,
    pub addr: [u8; 16],
    pub bits: u8,
}

impl IpPrefix {
    pub fn bit_len(&self) -> u8 {
        if self.is_v6 { 128 } else { 32 }
    }

    pub fn masked(mut self) -> Self {
        let max_bits = self.bit_len();
        let bits = self.bits.min(max_bits);
        self.bits = bits;
        let slice_len = if self.is_v6 { 16 } else { 4 };
        for i in 0..slice_len {
            let bit_off = (i as u8) * 8;
            if bit_off >= bits {
                self.addr[i] = 0;
            } else if bit_off + 8 > bits {
                let keep = bits - bit_off;
                self.addr[i] &= 0xffu8 << (8 - keep);
            }
        }
        if !self.is_v6 {
            self.addr[4..16].fill(0);
        }
        self
    }

    pub fn display_string(&self) -> String {
        if self.is_v6 {
            let ip = Ipv6Addr::from(self.addr);
            format!("{ip}/{}", self.bits)
        } else {
            let ip = Ipv4Addr::new(self.addr[0], self.addr[1], self.addr[2], self.addr[3]);
            format!("{ip}/{}", self.bits)
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        let (ip_str, bits_str) = s.split_once('/')?;
        let bits: u8 = bits_str.parse().ok()?;
        match ip_str.parse::<IpAddr>().ok()? {
            IpAddr::V4(v4) => {
                if bits > 32 {
                    return None;
                }
                let mut addr = [0u8; 16];
                addr[..4].copy_from_slice(&v4.octets());
                Some(Self {
                    is_v6: false,
                    addr,
                    bits,
                })
            }
            IpAddr::V6(v6) => {
                if bits > 128 {
                    return None;
                }
                Some(Self {
                    is_v6: true,
                    addr: v6.octets(),
                    bits,
                })
            }
        }
    }

    pub fn overlaps(&self, other: &Self) -> bool {
        if self.is_v6 != other.is_v6 {
            return false;
        }
        let min_bits = self.bits.min(other.bits);
        let slice_len = if self.is_v6 { 16 } else { 4 };
        for i in 0..slice_len {
            let bit_off = (i as u8) * 8;
            if bit_off >= min_bits {
                break;
            }
            let mask = if bit_off + 8 <= min_bits {
                0xffu8
            } else {
                0xffu8 << (8 - (min_bits - bit_off))
            };
            if (self.addr[i] & mask) != (other.addr[i] & mask) {
                return false;
            }
        }
        true
    }
}

#[inline]
fn gcd(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a
}

pub fn permute(k: u64, size: u64, seed: u64) -> u64 {
    if size <= 1 {
        return 0;
    }
    let mut a = (seed | 1) % size;
    if a == 0 {
        a = 1;
    }
    while gcd(a, size) != 1 {
        a += 1;
    }
    let b = (seed >> 17) % size;
    let product = ((a as u128 * k as u128) % (size as u128)) as u64;
    let (sum, carry) = product.overflowing_add(b);
    if carry || sum >= size {
        sum.wrapping_sub(size)
    } else {
        sum
    }
}

pub fn address_at(prefix: &IpPrefix, mut offset: u64) -> [u8; 16] {
    let mut out = prefix.addr;
    let len = if prefix.is_v6 { 16usize } else { 4usize };
    let mut i = len as isize - 1;
    while i >= 0 && offset > 0 {
        let idx = i as usize;
        let sum = (out[idx] as u64) + (offset & 0xff);
        out[idx] = sum as u8;
        offset = (offset >> 8) + (sum >> 8);
        i -= 1;
    }
    out
}

pub fn random_address_in(prefix: &IpPrefix) -> [u8; 16] {
    let masked = prefix.masked();
    let host_bits = (masked.bit_len().saturating_sub(masked.bits)).min(MAX_HOST_BITS);
    if host_bits == 0 {
        return masked.addr;
    }
    let mask = (1u64 << host_bits) - 1;
    address_at(&masked, rand_u64() & mask)
}

pub struct InputSet {
    pub name: String,
    pub cidrs: Vec<IpPrefix>,
    pub server_names: Vec<String>,
}

pub struct SpaceSet {
    pub name: String,
    pub walk: String,
    pub ranges: Vec<IpPrefix>,
    pub sizes: Vec<u64>,
    pub names: Vec<String>,
    pub total: u64,
}

impl SpaceSet {
    pub fn turns_before(&self, round: u64) -> u64 {
        let mut turns = 0u64;
        for &sz in &self.sizes {
            turns = turns.saturating_add(sz.min(round));
        }
        turns
    }

    pub fn at(&self, index: u64, seed: u64, ports: &[u16]) -> Option<(bool, [u8; 16], u16)> {
        if index >= self.total || ports.is_empty() {
            return None;
        }
        let mut low = 0u64;
        let mut high = self.sizes[0];
        while low + 1 < high {
            let middle = low + (high - low) / 2;
            if self.turns_before(middle) <= index {
                low = middle;
            } else {
                high = middle;
            }
        }
        let k = low;
        let r = (index - self.turns_before(k)) as usize;
        let size = self.sizes[r];
        let x = permute(
            k,
            size,
            seed ^ (r as u64).wrapping_mul(0x9e3779b97f4a7c15),
        );
        let np = ports.len() as u64;
        let port = ports[(x % np) as usize];
        let host_idx = x / np;
        let addr = address_at(&self.ranges[r], host_idx);
        Some((self.ranges[r].is_v6, addr, port))
    }
}

pub struct SpaceCore {
    pub ports: Vec<u16>,
    pub sets: Vec<SpaceSet>,
    pub block_bits4: u8,
    pub block_bits6: u8,
}

impl SpaceCore {
    pub fn new(sets: Vec<InputSet>, ports: Vec<u16>, block_bits4: i32, block_bits6: i32) -> Self {
        let b4 = if block_bits4 <= 0 || block_bits4 > 32 {
            DEFAULT_BLOCK_BITS_V4
        } else {
            block_bits4 as u8
        };
        let b6 = if block_bits6 <= 0 || block_bits6 > 128 {
            DEFAULT_BLOCK_BITS_V6
        } else {
            block_bits6 as u8
        };
        if ports.is_empty() {
            return Self {
                ports,
                sets: Vec::new(),
                block_bits4: b4,
                block_bits6: b6,
            };
        }
        let mut built_sets = Vec::new();
        for set in sets {
            let names = if set.server_names.is_empty() {
                vec![String::new()]
            } else {
                set.server_names
            };
            let mut hasher = Sha256::new();
            for &p in &ports {
                hasher.update(p.to_be_bytes());
            }
            let mut seen = std::collections::HashSet::new();
            let mut ranges = Vec::new();
            let mut sizes = Vec::new();
            for raw_p in set.cidrs {
                let p = raw_p.masked();
                if seen.insert(p) {
                    let host_bits = (p.bit_len().saturating_sub(p.bits)).min(MAX_HOST_BITS);
                    let size = (1u64 << host_bits).saturating_mul(ports.len() as u64);
                    let s = format!("{},", p.display_string());
                    hasher.update(s.as_bytes());
                    ranges.push(p);
                    sizes.push(size);
                }
            }
            if ranges.is_empty() {
                continue;
            }
            let mut order: Vec<usize> = (0..ranges.len()).collect();
            order.sort_by(|&a, &b| sizes[b].cmp(&sizes[a]));
            let sorted_ranges: Vec<IpPrefix> = order.iter().map(|&j| ranges[j]).collect();
            let sorted_sizes: Vec<u64> = order.iter().map(|&j| sizes[j]).collect();
            let mut total = 0u64;
            for &sz in &sorted_sizes {
                total = total.saturating_add(sz);
            }
            let digest = hasher.finalize();
            let walk = hex::encode(&digest[..6]);
            let name = if set.name.is_empty() {
                sorted_ranges[0].display_string()
            } else {
                set.name
            };
            built_sets.push(SpaceSet {
                name,
                walk,
                ranges: sorted_ranges,
                sizes: sorted_sizes,
                names,
                total,
            });
        }
        Self {
            ports,
            sets: built_sets,
            block_bits4: b4,
            block_bits6: b6,
        }
    }

    pub fn block_of(&self, is_v6: bool, addr: [u8; 16]) -> IpPrefix {
        let bits = if is_v6 {
            self.block_bits6
        } else {
            self.block_bits4
        };
        IpPrefix { is_v6, addr, bits }.masked()
    }
}

// --- Compact v2 Serialization Codec ---

#[derive(Serialize, Deserialize)]
struct CompactBook {
    v: i32,
    n: BTreeMap<String, CompactNetwork>,
}

#[derive(Serialize, Deserialize, Default)]
struct CompactNetwork {
    t: i64,
    #[serde(rename = "r", skip_serializing_if = "BTreeMap::is_empty", default)]
    records: BTreeMap<String, Vec<i64>>,
    #[serde(rename = "m", skip_serializing_if = "BTreeMap::is_empty", default)]
    methods: BTreeMap<String, Vec<i64>>,
    #[serde(rename = "b", skip_serializing_if = "BTreeMap::is_empty", default)]
    blocks: BTreeMap<String, Vec<i64>>,
    #[serde(rename = "w", skip_serializing_if = "BTreeMap::is_empty", default)]
    walks: BTreeMap<String, String>,
}

pub struct WireRecord {
    pub key: String,
    pub score: i32,
    pub last_success: i64,
    pub last_failure: i64,
    pub rtt_ms: i64,
}

pub struct WireRating {
    pub key: String,
    pub score: i32,
    pub last_success: i64,
    pub last_failure: i64,
}

pub struct WireWalk {
    pub key: String,
    pub seed: u64,
    pub next: u64,
    pub last_used: i64,
}

pub struct WireNetwork {
    pub name: String,
    pub last_seen: i64,
    pub records: Vec<WireRecord>,
    pub methods: Vec<WireRating>,
    pub blocks: Vec<WireRating>,
    pub walks: Vec<WireWalk>,
}

fn format_base36_u64(mut v: u64) -> String {
    const DIGITS: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    if v == 0 {
        return "0".to_string();
    }
    let mut buf = Vec::with_capacity(16);
    while v > 0 {
        buf.push(DIGITS[(v % 36) as usize]);
        v /= 36;
    }
    buf.reverse();
    String::from_utf8(buf).unwrap()
}

fn format_base36_i64(v: i64) -> String {
    if v < 0 {
        format!("-{}", format_base36_u64(v.unsigned_abs()))
    } else {
        format_base36_u64(v as u64)
    }
}

pub fn is_valid_target_key(key: &str) -> bool {
    let addr_part = match key.split_once('|') {
        Some((a, _)) => a,
        None => key,
    };
    addr_part.parse::<SocketAddr>().is_ok()
}

pub fn marshal_compact_v2(networks: &[WireNetwork]) -> Result<Vec<u8>, String> {
    let mut n_map = BTreeMap::new();
    for net in networks {
        let mut cn = CompactNetwork {
            t: net.last_seen,
            ..Default::default()
        };
        for r in &net.records {
            cn.records.insert(
                r.key.clone(),
                vec![r.score as i64, r.last_success, r.last_failure, r.rtt_ms],
            );
        }
        for m in &net.methods {
            cn.methods.insert(
                m.key.clone(),
                vec![m.score as i64, m.last_success, m.last_failure],
            );
        }
        for b in &net.blocks {
            cn.blocks.insert(
                b.key.clone(),
                vec![b.score as i64, b.last_success, b.last_failure],
            );
        }
        for w in &net.walks {
            let s = format!(
                "{}:{}:{}",
                format_base36_u64(w.seed),
                format_base36_u64(w.next),
                format_base36_i64(w.last_used)
            );
            cn.walks.insert(w.key.clone(), s);
        }
        n_map.insert(net.name.clone(), cn);
    }
    let book = CompactBook { v: 2, n: n_map };
    serde_json::to_vec(&book).map_err(|e| e.to_string())
}

pub fn unmarshal_compact_v2(content: &[u8]) -> Option<Vec<WireNetwork>> {
    let book: CompactBook = serde_json::from_slice(content).ok()?;
    if book.v != 2 {
        return None;
    }
    let mut out = Vec::with_capacity(book.n.len());
    for (name, saved) in book.n {
        let mut records = Vec::with_capacity(saved.records.len());
        for (key, vals) in saved.records {
            if vals.len() < 3 || !is_valid_target_key(&key) {
                continue;
            }
            let rtt_ms = if vals.len() > 3 { vals[3] } else { 0 };
            records.push(WireRecord {
                key,
                score: score_clamp(vals[0] as i32),
                last_success: vals[1],
                last_failure: vals[2],
                rtt_ms,
            });
        }
        let mut methods = Vec::with_capacity(saved.methods.len());
        for (key, vals) in saved.methods {
            if vals.len() >= 3 {
                methods.push(WireRating {
                    key,
                    score: score_clamp(vals[0] as i32),
                    last_success: vals[1],
                    last_failure: vals[2],
                });
            }
        }
        let mut blocks = Vec::with_capacity(saved.blocks.len());
        for (key, vals) in saved.blocks {
            if vals.len() >= 3 && IpPrefix::parse_str(&key).is_some() {
                blocks.push(WireRating {
                    key,
                    score: score_clamp(vals[0] as i32),
                    last_success: vals[1],
                    last_failure: vals[2],
                });
            }
        }
        let mut walks = Vec::with_capacity(saved.walks.len());
        for (key, val) in saved.walks {
            let parts: Vec<&str> = val.split(':').collect();
            if parts.len() != 3 {
                continue;
            }
            if let (Ok(seed), Ok(next), Ok(last_used)) = (
                u64::from_str_radix(parts[0], 36),
                u64::from_str_radix(parts[1], 36),
                i64::from_str_radix(parts[2], 36),
            ) {
                walks.push(WireWalk {
                    key,
                    seed,
                    next,
                    last_used,
                });
            }
        }
        out.push(WireNetwork {
            name,
            last_seen: saved.t,
            records,
            methods,
            blocks,
            walks,
        });
    }
    Some(out)
}

/// Ranks `(score, rtt_ns, key)` best-first: higher score, lower RTT, lexicographical key.
pub fn rank_indices(scores: &[i32], rtts_ns: &[i64], keys: &[&str]) -> Vec<u32> {
    let mut idx: Vec<u32> = (0..scores.len() as u32).collect();
    idx.sort_by(|&a, &b| {
        let ia = a as usize;
        let ib = b as usize;
        match scores[ib].cmp(&scores[ia]) {
            Ordering::Equal => match rtts_ns[ia].cmp(&rtts_ns[ib]) {
                Ordering::Equal => keys[ia].cmp(keys[ib]),
                other => other,
            },
            other => other,
        }
    });
    idx
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn test_permute_bijective() {
        for size in [1u64, 2, 3, 10, 256, 1000, 4096 * 3] {
            for seed in [0u64, 1, 0x9e3779b97f4a7c15, u64::MAX] {
                let mut seen = HashSet::with_capacity(size as usize);
                for k in 0..size {
                    let x = permute(k, size, seed);
                    assert!(x < size);
                    assert!(seen.insert(x));
                }
            }
        }
    }

    #[test]
    fn test_score_rules_and_weight() {
        assert_eq!(score_add(-4, 3), 3);
        assert_eq!(score_add(-3, -4), -7);
        assert_eq!(score_add(9, 30), 10);
        assert!((score_weight(0) - 1.0).abs() < 1e-12);
        assert!((score_weight(10) - 16.0).abs() < 1e-9);
        assert!((score_weight(-10) - 0.0625).abs() < 1e-9);
    }
}
