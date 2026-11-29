use std::collections::HashMap;
use std::sync::Arc;

use sha2::{Digest, Sha256};

use crate::go_rand::GoRand;

pub type Grid = [u8; 16];

const PROB_ONE: u64 = 1u64 << 32;
const PACKED_PROTECTED_PREFIX_BYTES: usize = 14;

static PERM4: [[usize; 4]; 24] = [
    [0, 1, 2, 3],
    [0, 1, 3, 2],
    [0, 2, 1, 3],
    [0, 2, 3, 1],
    [0, 3, 1, 2],
    [0, 3, 2, 1],
    [1, 0, 2, 3],
    [1, 0, 3, 2],
    [1, 2, 0, 3],
    [1, 2, 3, 0],
    [1, 3, 0, 2],
    [1, 3, 2, 0],
    [2, 0, 1, 3],
    [2, 0, 3, 1],
    [2, 1, 0, 3],
    [2, 1, 3, 0],
    [2, 3, 0, 1],
    [2, 3, 1, 0],
    [3, 0, 1, 2],
    [3, 0, 2, 1],
    [3, 1, 0, 2],
    [3, 1, 2, 0],
    [3, 2, 0, 1],
    [3, 2, 1, 0],
];

pub fn generate_all_grids() -> Vec<Grid> {
    let mut grids = Vec::with_capacity(288);
    let mut g = [0u8; 16];
    fn backtrack(idx: usize, g: &mut Grid, grids: &mut Vec<Grid>) {
        if idx == 16 {
            grids.push(*g);
            return;
        }
        let (row, col) = (idx / 4, idx % 4);
        let (br, bc) = ((row / 2) * 2, (col / 2) * 2);
        for num in 1u8..=4 {
            let mut valid = true;
            for i in 0..4 {
                if g[row * 4 + i] == num || g[i * 4 + col] == num {
                    valid = false;
                    break;
                }
            }
            if valid {
                'box_chk: for r in 0..2 {
                    for c in 0..2 {
                        if g[(br + r) * 4 + (bc + c)] == num {
                            valid = false;
                            break 'box_chk;
                        }
                    }
                }
            }
            if valid {
                g[idx] = num;
                backtrack(idx + 1, g, grids);
                g[idx] = 0;
            }
        }
    }
    backtrack(0, &mut g, &mut grids);
    grids
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AsciiMode {
    pub uplink: String,
    pub downlink: String,
}

fn normalize_token(token: &str) -> Option<&'static str> {
    match token.trim().to_ascii_lowercase().as_str() {
        "ascii" | "prefer_ascii" => Some("ascii"),
        "entropy" | "prefer_entropy" | "" => Some("entropy"),
        _ => None,
    }
}

pub fn parse_ascii_mode(mode: &str) -> Result<AsciiMode, String> {
    let raw = mode.trim().to_ascii_lowercase();
    match raw.as_str() {
        "" | "entropy" | "prefer_entropy" => {
            return Ok(AsciiMode {
                uplink: "entropy".to_string(),
                downlink: "entropy".to_string(),
            })
        }
        "ascii" | "prefer_ascii" => {
            return Ok(AsciiMode {
                uplink: "ascii".to_string(),
                downlink: "ascii".to_string(),
            })
        }
        _ => {}
    }
    let Some(rest) = raw.strip_prefix("up_") else {
        return Err(format!("invalid ascii mode: {mode}"));
    };
    let Some((up_raw, down_raw)) = rest.split_once("_down_") else {
        return Err(format!("invalid ascii mode: {mode}"));
    };
    let Some(up) = normalize_token(up_raw) else {
        return Err(format!("invalid ascii mode: {mode}"));
    };
    let Some(down) = normalize_token(down_raw) else {
        return Err(format!("invalid ascii mode: {mode}"));
    };
    Ok(AsciiMode {
        uplink: up.to_string(),
        downlink: down.to_string(),
    })
}

impl AsciiMode {
    pub fn canonical(&self) -> String {
        if self.uplink == "ascii" && self.downlink == "ascii" {
            "prefer_ascii".to_string()
        } else if self.uplink == "entropy" && self.downlink == "entropy" {
            "prefer_entropy".to_string()
        } else {
            format!("up_{}_down_{}", self.uplink, self.downlink)
        }
    }

    pub fn uplink_pref(&self) -> &'static str {
        if self.uplink == "ascii" {
            "prefer_ascii"
        } else {
            "prefer_entropy"
        }
    }

    pub fn downlink_pref(&self) -> &'static str {
        if self.downlink == "ascii" {
            "prefer_ascii"
        } else {
            "prefer_entropy"
        }
    }
}

#[derive(Clone)]
pub struct ByteLayout {
    pub name: String,
    pub hint_mask: u8,
    pub hint_value: u8,
    pub pad_marker: u8,
    pub padding_pool: Vec<u8>,
    pub hint_table: [bool; 256],
    pub encode_hint: [[u8; 16]; 4],
    pub encode_group: [u8; 64],
    pub decode_group: [u8; 256],
    pub group_valid: [bool; 256],
}

pub fn resolve_layout(mode: &str, custom_pattern: &str) -> Result<ByteLayout, String> {
    match mode.to_ascii_lowercase().as_str() {
        "ascii" | "prefer_ascii" => return Ok(new_ascii_layout()),
        "entropy" | "prefer_entropy" | "" => {}
        _ => return Err(format!("invalid ascii mode: {mode}")),
    }
    if !custom_pattern.trim().is_empty() {
        return new_custom_layout(custom_pattern);
    }
    Ok(new_entropy_layout())
}

fn new_ascii_layout() -> ByteLayout {
    let padding_pool: Vec<u8> = (0..32u8).map(|i| 0x20 + i).collect();
    let mut layout = ByteLayout {
        name: "ascii".to_string(),
        hint_mask: 0x40,
        hint_value: 0x40,
        pad_marker: 0x3F,
        padding_pool,
        hint_table: [false; 256],
        encode_hint: [[0; 16]; 4],
        encode_group: [0; 64],
        decode_group: [0; 256],
        group_valid: [false; 256],
    };
    for val in 0..4usize {
        for pos in 0..16usize {
            let mut b = 0x40 | ((val as u8) << 4) | (pos as u8);
            if b == 0x7F {
                b = b'\n';
            }
            layout.encode_hint[val][pos] = b;
        }
    }
    for group in 0..64usize {
        let mut b = 0x40 | (group as u8);
        if b == 0x7F {
            b = b'\n';
        }
        layout.encode_group[group] = b;
    }
    for b in 0..256usize {
        let wire = b as u8;
        if (wire & 0x40) == 0x40 {
            layout.hint_table[b] = true;
            layout.decode_group[b] = wire & 0x3F;
            layout.group_valid[b] = true;
        }
    }
    layout.hint_table[b'\n' as usize] = true;
    layout.decode_group[b'\n' as usize] = 0x3F;
    layout.group_valid[b'\n' as usize] = true;
    layout
}

fn new_entropy_layout() -> ByteLayout {
    let mut padding_pool = Vec::with_capacity(16);
    for i in 0..8u8 {
        padding_pool.push(0x80 + i);
        padding_pool.push(0x10 + i);
    }
    let mut layout = ByteLayout {
        name: "entropy".to_string(),
        hint_mask: 0x90,
        hint_value: 0x00,
        pad_marker: 0x80,
        padding_pool,
        hint_table: [false; 256],
        encode_hint: [[0; 16]; 4],
        encode_group: [0; 64],
        decode_group: [0; 256],
        group_valid: [false; 256],
    };
    for val in 0..4usize {
        for pos in 0..16usize {
            layout.encode_hint[val][pos] = ((val as u8) << 5) | (pos as u8);
        }
    }
    for group in 0..64usize {
        let v = group as u8;
        layout.encode_group[group] = ((v & 0x30) << 1) | (v & 0x0F);
    }
    for b in 0..256usize {
        let wire = b as u8;
        if (wire & 0x90) != 0 {
            continue;
        }
        layout.hint_table[b] = true;
        layout.decode_group[b] = ((wire >> 1) & 0x30) | (wire & 0x0F);
        layout.group_valid[b] = true;
    }
    layout
}

fn new_custom_layout(pattern: &str) -> Result<ByteLayout, String> {
    let cleaned: String = pattern
        .trim()
        .chars()
        .filter(|c| *c != ' ')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if cleaned.len() != 8 {
        return Err(format!(
            "custom table must have 8 symbols, got {}",
            cleaned.len()
        ));
    }
    let (mut x_bits, mut p_bits, mut v_bits) = (Vec::new(), Vec::new(), Vec::new());
    for (i, c) in cleaned.chars().enumerate() {
        let bit = (7 - i) as u8;
        match c {
            'x' => x_bits.push(bit),
            'p' => p_bits.push(bit),
            'v' => v_bits.push(bit),
            _ => return Err(format!("invalid char {c:?} in custom table")),
        }
    }
    if x_bits.len() != 2 || p_bits.len() != 2 || v_bits.len() != 4 {
        return Err("custom table must contain exactly 2 x, 2 p, 4 v".to_string());
    }
    let mut x_mask = 0u8;
    for &b in &x_bits {
        x_mask |= 1 << b;
    }

    let encode_bits = |val: u8, pos: u8, drop_x: Option<usize>| -> u8 {
        let mut out = x_mask;
        if let Some(dx) = drop_x {
            out &= !(1 << x_bits[dx]);
        }
        if (val & 0x02) != 0 {
            out |= 1 << p_bits[0];
        }
        if (val & 0x01) != 0 {
            out |= 1 << p_bits[1];
        }
        for (i, &bit) in v_bits.iter().enumerate() {
            if ((pos >> (3 - i as u8)) & 0x01) == 1 {
                out |= 1 << bit;
            }
        }
        out
    };

    let mut padding = Vec::new();
    for drop in 0..x_bits.len() {
        for val in 0..4u8 {
            for pos in 0..16u8 {
                let b = encode_bits(val, pos, Some(drop));
                if b.count_ones() >= 5 && !padding.contains(&b) {
                    padding.push(b);
                }
            }
        }
    }
    padding.sort_unstable();
    if padding.is_empty() {
        return Err("custom table produced empty padding pool".to_string());
    }

    let mut layout = ByteLayout {
        name: format!("custom({cleaned})"),
        hint_mask: x_mask,
        hint_value: x_mask,
        pad_marker: padding[0],
        padding_pool: padding,
        hint_table: [false; 256],
        encode_hint: [[0; 16]; 4],
        encode_group: [0; 64],
        decode_group: [0; 256],
        group_valid: [false; 256],
    };
    for val in 0..4usize {
        for pos in 0..16usize {
            layout.encode_hint[val][pos] = encode_bits(val as u8, pos as u8, None);
        }
    }
    for group in 0..64usize {
        let val = ((group >> 4) & 0x03) as u8;
        let pos = (group & 0x0F) as u8;
        layout.encode_group[group] = encode_bits(val, pos, None);
    }
    for b in 0..256usize {
        let wire = b as u8;
        if (wire & x_mask) != x_mask {
            continue;
        }
        layout.hint_table[b] = true;
        let mut val = 0u8;
        let mut pos = 0u8;
        if (wire & (1 << p_bits[0])) != 0 {
            val |= 0x02;
        }
        if (wire & (1 << p_bits[1])) != 0 {
            val |= 0x01;
        }
        for (i, &bit) in v_bits.iter().enumerate() {
            if (wire & (1 << bit)) != 0 {
                pos |= 1 << (3 - i as u8);
            }
        }
        layout.decode_group[b] = (val << 4) | pos;
        layout.group_valid[b] = true;
    }
    Ok(layout)
}

#[inline]
pub fn pack_hint_bytes(mut h0: u8, mut h1: u8, mut h2: u8, mut h3: u8) -> u32 {
    if h0 > h1 {
        std::mem::swap(&mut h0, &mut h1);
    }
    if h2 > h3 {
        std::mem::swap(&mut h2, &mut h3);
    }
    if h0 > h2 {
        std::mem::swap(&mut h0, &mut h2);
    }
    if h1 > h3 {
        std::mem::swap(&mut h1, &mut h3);
    }
    if h1 > h2 {
        std::mem::swap(&mut h1, &mut h2);
    }
    ((h0 as u32) << 24) | ((h1 as u32) << 16) | ((h2 as u32) << 8) | (h3 as u32)
}

pub struct Table {
    pub encode_table: Vec<Vec<[u8; 4]>>,
    pub decode_map: HashMap<u32, u8>,
    pub padding_pool: Vec<u8>,
    pub is_ascii: bool,
    pub layout: ByteLayout,
    pub hint: u32,
}

pub struct DirectionTablePair {
    pub uplink: Arc<Table>,
    pub downlink: Arc<Table>,
    pub symmetric: bool,
}

fn table_hint_fingerprint(key: &str, mode: &str, up_pat: &str, down_pat: &str) -> u32 {
    let joined = [
        "sudoku-table-hint",
        key,
        mode,
        &up_pat.trim().to_ascii_lowercase(),
        &down_pat.trim().to_ascii_lowercase(),
    ]
    .join("\x00");
    let sum = Sha256::digest(joined.as_bytes());
    u32::from_be_bytes([sum[0], sum[1], sum[2], sum[3]])
}

fn build_single_table(key: &str, mode: &str, custom_pattern: &str, hint: u32) -> Result<Table, String> {
    let layout = resolve_layout(mode, custom_pattern)?;
    let is_ascii = layout.name == "ascii";
    let padding_pool = layout.padding_pool.clone();

    let all_grids = generate_all_grids();
    let hash = Sha256::digest(key.as_bytes());
    let seed = i64::from_be_bytes(hash[0..8].try_into().unwrap());
    let mut go_rng = GoRand::new(seed);
    let mut shuffled = all_grids.clone();
    go_rng.shuffle(&mut shuffled);

    let mut combinations = Vec::with_capacity(1820);
    for a in 0..13usize {
        for b in (a + 1)..14 {
            for c in (b + 1)..15 {
                for d in (c + 1)..16 {
                    combinations.push([a, b, c, d]);
                }
            }
        }
    }

    let mut encode_table = vec![Vec::new(); 256];
    let mut decode_map = HashMap::with_capacity(256 * 64);

    for byte_val in 0..256usize {
        let target_grid = shuffled[byte_val];
        for &positions in &combinations {
            let v0 = target_grid[positions[0]];
            let v1 = target_grid[positions[1]];
            let v2 = target_grid[positions[2]];
            let v3 = target_grid[positions[3]];

            let mut match_count = 0usize;
            for g in &all_grids {
                if g[positions[0]] == v0
                    && g[positions[1]] == v1
                    && g[positions[2]] == v2
                    && g[positions[3]] == v3
                {
                    match_count += 1;
                    if match_count > 1 {
                        break;
                    }
                }
            }
            if match_count == 1 {
                let hints = [
                    layout.encode_hint[(v0 - 1) as usize][positions[0]],
                    layout.encode_hint[(v1 - 1) as usize][positions[1]],
                    layout.encode_hint[(v2 - 1) as usize][positions[2]],
                    layout.encode_hint[(v3 - 1) as usize][positions[3]],
                ];
                encode_table[byte_val].push(hints);
                let k = pack_hint_bytes(hints[0], hints[1], hints[2], hints[3]);
                decode_map.insert(k, byte_val as u8);
            }
        }
    }

    Ok(Table {
        encode_table,
        decode_map,
        padding_pool,
        is_ascii,
        layout,
        hint,
    })
}

pub fn new_table_pair(key: &str, mode: &str, custom_pattern: &str) -> Result<DirectionTablePair, String> {
    let ascii_mode = parse_ascii_mode(mode)?;
    let up_pat = if ascii_mode.uplink == "entropy" {
        custom_pattern
    } else {
        ""
    };
    let down_pat = if ascii_mode.downlink == "entropy" {
        custom_pattern
    } else {
        ""
    };
    let hint = table_hint_fingerprint(key, &ascii_mode.canonical(), up_pat, down_pat);
    let uplink = Arc::new(build_single_table(key, ascii_mode.uplink_pref(), up_pat, hint)?);
    if ascii_mode.uplink == ascii_mode.downlink {
        return Ok(DirectionTablePair {
            downlink: Arc::clone(&uplink),
            uplink,
            symmetric: true,
        });
    }
    let downlink = Arc::new(build_single_table(key, ascii_mode.downlink_pref(), down_pat, hint)?);
    Ok(DirectionTablePair {
        uplink,
        downlink,
        symmetric: false,
    })
}

#[derive(Clone)]
pub struct SudokuRand {
    state: u64,
    cached: u32,
    have_cached: bool,
}

impl SudokuRand {
    pub fn from_entropy() -> Self {
        let mut seed_bytes = [0u8; 8];
        let _ = getrandom::getrandom(&mut seed_bytes);
        Self::new(i64::from_be_bytes(seed_bytes))
    }

    pub fn new(seed: i64) -> Self {
        let mut state = seed as u64;
        if state == 0 {
            state = 0x9e37_79b9_7f4a_7c15;
        }
        Self {
            state,
            cached: 0,
            have_cached: false,
        }
    }

    #[inline]
    pub fn uint64(&mut self) -> u64 {
        self.have_cached = false;
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    #[inline]
    pub fn uint32(&mut self) -> u32 {
        if self.have_cached {
            self.have_cached = false;
            return self.cached;
        }
        let v = self.uint64();
        self.cached = v as u32;
        self.have_cached = true;
        (v >> 32) as u32
    }

    #[inline]
    pub fn intn(&mut self, n: usize) -> usize {
        if n <= 1 {
            return 0;
        }
        fast_intn(self.uint32(), n)
    }
}

#[inline]
fn fast_intn(u: u32, n: usize) -> usize {
    (((u as u64) * (n as u64)) >> 32) as usize
}

pub fn pick_padding_threshold(rng: &mut SudokuRand, mut p_min: i32, mut p_max: i32) -> u64 {
    if p_min < 0 {
        p_min = 0;
    }
    if p_max < p_min {
        p_max = p_min;
    }
    if p_max > 100 {
        p_max = 100;
    }
    if p_min > 100 {
        p_min = 100;
    }
    let min = (p_min as u64) * PROB_ONE / 100;
    let max = (p_max as u64) * PROB_ONE / 100;
    if max <= min {
        return min;
    }
    let u = rng.uint32() as u64;
    min + ((u * (max - min)) >> 32)
}

pub struct SudokuStreamCodec {
    table: Arc<Table>,
    rng: SudokuRand,
    padding_threshold: u64,
    hint_buf: [u8; 4],
    hint_count: usize,
}

impl SudokuStreamCodec {
    pub fn new(table: Arc<Table>, p_min: i32, p_max: i32) -> Self {
        let mut rng = SudokuRand::from_entropy();
        let padding_threshold = pick_padding_threshold(&mut rng, p_min, p_max);
        Self {
            table,
            rng,
            padding_threshold,
            hint_buf: [0; 4],
            hint_count: 0,
        }
    }

    pub fn encode(&mut self, p: &[u8]) -> Vec<u8> {
        if p.is_empty() {
            return Vec::new();
        }
        if self.padding_threshold == 0 {
            let mut out = Vec::with_capacity(p.len() * 4);
            for &b in p {
                let puzzles = &self.table.encode_table[b as usize];
                let puzzle = puzzles[self.rng.intn(puzzles.len())];
                let perm = PERM4[self.rng.intn(PERM4.len())];
                out.extend_from_slice(&[
                    puzzle[perm[0]],
                    puzzle[perm[1]],
                    puzzle[perm[2]],
                    puzzle[perm[3]],
                ]);
            }
            return out;
        }

        let mut out = Vec::with_capacity(p.len() * 6 + 1);
        let pads = &self.table.padding_pool;
        let pad_len = pads.len();

        if self.padding_threshold >= PROB_ONE {
            for &b in p {
                out.push(pads[self.rng.intn(pad_len)]);
                let puzzles = &self.table.encode_table[b as usize];
                let puzzle = puzzles[self.rng.intn(puzzles.len())];
                let perm = PERM4[self.rng.intn(PERM4.len())];
                for idx in perm {
                    out.push(pads[self.rng.intn(pad_len)]);
                    out.push(puzzle[idx]);
                }
            }
            out.push(pads[self.rng.intn(pad_len)]);
            return out;
        }

        for &b in p {
            if (self.rng.uint32() as u64) < self.padding_threshold {
                out.push(pads[self.rng.intn(pad_len)]);
            }
            let puzzles = &self.table.encode_table[b as usize];
            let puzzle = puzzles[self.rng.intn(puzzles.len())];
            let perm = PERM4[self.rng.intn(PERM4.len())];
            for idx in perm {
                if (self.rng.uint32() as u64) < self.padding_threshold {
                    out.push(pads[self.rng.intn(pad_len)]);
                }
                out.push(puzzle[idx]);
            }
        }
        if (self.rng.uint32() as u64) < self.padding_threshold {
            out.push(pads[self.rng.intn(pad_len)]);
        }
        out
    }

    pub fn decode(&mut self, chunk: &[u8]) -> Result<Vec<u8>, &'static str> {
        let mut out = Vec::with_capacity(chunk.len() / 4 + 1);
        let hint_table = &self.table.layout.hint_table;
        let mut i = 0usize;
        while i < chunk.len() {
            if self.hint_count == 0
                && i + 3 < chunk.len()
                && hint_table[chunk[i] as usize]
                && hint_table[chunk[i + 1] as usize]
                && hint_table[chunk[i + 2] as usize]
                && hint_table[chunk[i + 3] as usize]
            {
                let key = pack_hint_bytes(chunk[i], chunk[i + 1], chunk[i + 2], chunk[i + 3]);
                let Some(&val) = self.table.decode_map.get(&key) else {
                    return Err("INVALID_SUDOKU_MAP_MISS");
                };
                out.push(val);
                i += 4;
                continue;
            }
            let b = chunk[i];
            i += 1;
            if !hint_table[b as usize] {
                continue;
            }
            self.hint_buf[self.hint_count] = b;
            self.hint_count += 1;
            if self.hint_count == 4 {
                let key = pack_hint_bytes(
                    self.hint_buf[0],
                    self.hint_buf[1],
                    self.hint_buf[2],
                    self.hint_buf[3],
                );
                let Some(&val) = self.table.decode_map.get(&key) else {
                    return Err("INVALID_SUDOKU_MAP_MISS");
                };
                out.push(val);
                self.hint_count = 0;
            }
        }
        Ok(out)
    }
}

pub struct PackedStreamCodec {
    table: Arc<Table>,
    rng: SudokuRand,
    padding_threshold: u64,
    pad_marker: u8,
    pad_pool: Vec<u8>,
    bit_buf: u64,
    bit_count: usize,
    read_bit_buf: u64,
    read_bits: usize,
}

impl PackedStreamCodec {
    pub fn new(table: Arc<Table>, p_min: i32, p_max: i32) -> Self {
        let mut rng = SudokuRand::from_entropy();
        let padding_threshold = pick_padding_threshold(&mut rng, p_min, p_max);
        let pad_marker = table.layout.pad_marker;
        let mut pad_pool: Vec<u8> = table
            .padding_pool
            .iter()
            .copied()
            .filter(|&b| b != pad_marker)
            .collect();
        if pad_pool.is_empty() {
            pad_pool.push(pad_marker);
        }
        Self {
            table,
            rng,
            padding_threshold,
            pad_marker,
            pad_pool,
            bit_buf: 0,
            bit_count: 0,
            read_bit_buf: 0,
            read_bits: 0,
        }
    }

    pub fn set_seed(&mut self, seed: i64) {
        self.rng = SudokuRand::new(seed);
    }

    #[inline]
    fn get_pad_byte(&mut self) -> u8 {
        let idx = self.rng.intn(self.pad_pool.len());
        self.pad_pool[idx]
    }

    #[inline]
    fn append_group(&mut self, out: &mut Vec<u8>, group: u8) {
        if self.padding_threshold != 0 {
            let u = self.rng.uint32();
            if (u as u64) < self.padding_threshold {
                let idx = fast_intn(self.rng.uint32(), self.pad_pool.len());
                out.push(self.pad_pool[idx]);
            }
        }
        out.push(self.table.layout.encode_group[(group & 0x3F) as usize]);
    }

    #[inline]
    fn maybe_append_padding(&mut self, out: &mut Vec<u8>) {
        if self.padding_threshold != 0 {
            let u = self.rng.uint32();
            if (u as u64) < self.padding_threshold {
                let idx = fast_intn(self.rng.uint32(), self.pad_pool.len());
                out.push(self.pad_pool[idx]);
            }
        }
    }

    pub fn encode(&mut self, p: &[u8]) -> Vec<u8> {
        if p.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(p.len() * 3 / 2 + 32);

        let limit = p.len().min(PACKED_PROTECTED_PREFIX_BYTES);
        let init_pads = 1 + self.rng.intn(2);
        for _ in 0..init_pads {
            let b = self.get_pad_byte();
            out.push(b);
        }
        let mut gap = 1 + self.rng.intn(2);
        let mut effective = 0usize;
        for &byte in &p[..limit] {
            self.bit_buf = (self.bit_buf << 8) | (byte as u64);
            self.bit_count += 8;
            while self.bit_count >= 6 {
                self.bit_count -= 6;
                let group = (self.bit_buf >> self.bit_count) as u8;
                if self.bit_count == 0 {
                    self.bit_buf = 0;
                } else {
                    self.bit_buf &= (1u64 << self.bit_count) - 1;
                }
                self.append_group(&mut out, group);
            }
            effective += 1;
            if effective >= gap {
                let b = self.get_pad_byte();
                out.push(b);
                effective = 0;
                gap = 1 + self.rng.intn(2);
            }
        }

        let mut i = limit;
        let n = p.len();
        while self.bit_count > 0 && i < n {
            let b = p[i];
            i += 1;
            self.bit_buf = (self.bit_buf << 8) | (b as u64);
            self.bit_count += 8;
            while self.bit_count >= 6 {
                self.bit_count -= 6;
                let group = (self.bit_buf >> self.bit_count) as u8;
                if self.bit_count == 0 {
                    self.bit_buf = 0;
                } else {
                    self.bit_buf &= (1u64 << self.bit_count) - 1;
                }
                self.append_group(&mut out, group);
            }
        }

        while i + 2 < n {
            let (b1, b2, b3) = (p[i], p[i + 1], p[i + 2]);
            i += 3;
            let g1 = (b1 >> 2) & 0x3F;
            let g2 = ((b1 & 0x03) << 4) | ((b2 >> 4) & 0x0F);
            let g3 = ((b2 & 0x0F) << 2) | ((b3 >> 6) & 0x03);
            let g4 = b3 & 0x3F;
            self.append_group(&mut out, g1);
            self.append_group(&mut out, g2);
            self.append_group(&mut out, g3);
            self.append_group(&mut out, g4);
        }

        while i < n {
            let b = p[i];
            i += 1;
            self.bit_buf = (self.bit_buf << 8) | (b as u64);
            self.bit_count += 8;
            while self.bit_count >= 6 {
                self.bit_count -= 6;
                let group = (self.bit_buf >> self.bit_count) as u8;
                if self.bit_count == 0 {
                    self.bit_buf = 0;
                } else {
                    self.bit_buf &= (1u64 << self.bit_count) - 1;
                }
                self.append_group(&mut out, group);
            }
        }

        if self.bit_count > 0 {
            let group = (self.bit_buf << (6 - self.bit_count)) as u8;
            self.bit_buf = 0;
            self.bit_count = 0;
            self.append_group(&mut out, group);
            out.push(self.pad_marker);
        }

        self.maybe_append_padding(&mut out);
        out
    }

    pub fn flush(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        if self.bit_count > 0 {
            let group = (self.bit_buf << (6 - self.bit_count)) as u8;
            self.bit_buf = 0;
            self.bit_count = 0;
            out.push(self.table.layout.encode_group[(group & 0x3F) as usize]);
            out.push(self.pad_marker);
        }
        self.maybe_append_padding(&mut out);
        out
    }

    pub fn decode(&mut self, chunk: &[u8]) -> Result<Vec<u8>, &'static str> {
        let mut out = Vec::with_capacity(chunk.len() * 3 / 4 + 4);
        let layout = &self.table.layout;
        let mut r_buf = self.read_bit_buf;
        let mut r_bits = self.read_bits;
        let mut i = 0usize;

        while i < chunk.len() {
            if r_bits == 0
                && i + 3 < chunk.len()
                && layout.hint_table[chunk[i] as usize]
                && layout.hint_table[chunk[i + 1] as usize]
                && layout.hint_table[chunk[i + 2] as usize]
                && layout.hint_table[chunk[i + 3] as usize]
            {
                let g1 = layout.decode_group[chunk[i] as usize];
                let g2 = layout.decode_group[chunk[i + 1] as usize];
                let g3 = layout.decode_group[chunk[i + 2] as usize];
                let g4 = layout.decode_group[chunk[i + 3] as usize];
                out.push((g1 << 2) | (g2 >> 4));
                out.push((g2 << 4) | (g3 >> 2));
                out.push((g3 << 6) | g4);
                i += 4;
                continue;
            }

            let b = chunk[i];
            i += 1;
            if !layout.hint_table[b as usize] {
                if b == self.pad_marker {
                    r_buf = 0;
                    r_bits = 0;
                }
                continue;
            }
            if !layout.group_valid[b as usize] {
                return Err("INVALID_SUDOKU_MAP_MISS");
            }
            let group = layout.decode_group[b as usize];
            r_buf = (r_buf << 6) | (group as u64);
            r_bits += 6;
            if r_bits >= 8 {
                r_bits -= 8;
                let val = (r_buf >> r_bits) as u8;
                out.push(val);
                if r_bits == 0 {
                    r_buf = 0;
                } else {
                    r_buf &= (1u64 << r_bits) - 1;
                }
            }
        }

        self.read_bit_buf = r_buf;
        self.read_bits = r_bits;
        Ok(out)
    }

    pub fn reset_on_eof(&mut self) {
        self.read_bit_buf = 0;
        self.read_bits = 0;
    }
}
