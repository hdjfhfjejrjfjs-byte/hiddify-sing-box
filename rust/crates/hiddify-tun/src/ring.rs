pub const MAX_SACK_BLOCKS: usize = 4;
pub const MAX_SACK_BLOCKS_SENT: usize = 3;
pub const MAX_OOO_RANGES: usize = 32;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SackBlock {
    pub start: u64,
    pub end: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OooRange {
    pub start: u64,
    pub end: u64,
    pub fin: u8,
}

#[derive(Clone, Debug)]
pub struct RangeSet {
    pub ranges: [OooRange; MAX_OOO_RANGES],
    pub count: usize,
    pub recent: [u64; 3],
}

impl Default for RangeSet {
    fn default() -> Self {
        Self::new()
    }
}

impl RangeSet {
    pub fn new() -> Self {
        Self {
            ranges: [OooRange::default(); MAX_OOO_RANGES],
            count: 0,
            recent: [0; 3],
        }
    }

    pub fn insert(&mut self, start: u64, end: u64, fin: bool) -> bool {
        let mut index = 0usize;
        while index < self.count && self.ranges[index].end < start {
            index += 1;
        }
        if index == self.count || self.ranges[index].start > end {
            if self.count == MAX_OOO_RANGES {
                return false;
            }
            for i in (index..self.count).rev() {
                self.ranges[i + 1] = self.ranges[i];
            }
            self.ranges[index] = OooRange {
                start,
                end,
                fin: if fin { 1 } else { 0 },
            };
            self.count += 1;
            self.touch(start);
            return true;
        }
        let merged_start = start.min(self.ranges[index].start);
        let mut merged_end = end;
        let mut merged_fin = fin;
        let mut merge_end = index;
        while merge_end < self.count && self.ranges[merge_end].start <= end {
            merged_end = merged_end.max(self.ranges[merge_end].end);
            merged_fin = merged_fin || (self.ranges[merge_end].fin != 0);
            merge_end += 1;
        }
        self.ranges[index] = OooRange {
            start: merged_start,
            end: merged_end,
            fin: if merged_fin { 1 } else { 0 },
        };
        let tail = self.count - merge_end;
        for i in 0..tail {
            self.ranges[index + 1 + i] = self.ranges[merge_end + i];
        }
        self.count -= merge_end - index - 1;
        self.touch(merged_start);
        true
    }

    fn touch(&mut self, start: u64) {
        if self.recent[0] == start {
            return;
        }
        self.recent[2] = self.recent[1];
        self.recent[1] = self.recent[0];
        self.recent[0] = start;
    }

    pub fn first(&self) -> Option<OooRange> {
        if self.count == 0 {
            return None;
        }
        Some(self.ranges[0])
    }

    pub fn remove_below(&mut self, offset: u64) {
        let mut kept = 0usize;
        for idx in 0..self.count {
            let r = self.ranges[idx];
            if r.end < offset || (r.end == offset && r.fin == 0) {
                continue;
            }
            let mut nr = r;
            if nr.start < offset {
                nr.start = offset;
            }
            self.ranges[kept] = nr;
            kept += 1;
        }
        self.count = kept;
    }

    pub fn overlap(&self, start: u64, end: u64) -> Option<(u64, u64)> {
        for idx in 0..self.count {
            let c = self.ranges[idx];
            if c.end <= start || c.start >= end {
                continue;
            }
            return Some((start.max(c.start), end.min(c.end)));
        }
        None
    }

    pub fn bytes(&self) -> u64 {
        let mut total = 0u64;
        for idx in 0..self.count {
            total += self.ranges[idx].end - self.ranges[idx].start;
        }
        total
    }

    pub fn blocks(&self, out: &mut [SackBlock; MAX_SACK_BLOCKS], base: usize) -> usize {
        let mut emitted = base;
        for &start in &self.recent {
            if emitted == MAX_SACK_BLOCKS_SENT {
                break;
            }
            if start == 0 || out[base..emitted].iter().any(|b| b.start == start) {
                continue;
            }
            if let Some(r) = self.ranges[..self.count]
                .iter()
                .find(|c| c.start == start && c.end > start)
            {
                out[emitted] = SackBlock {
                    start: r.start,
                    end: r.end,
                };
                emitted += 1;
            }
        }
        for idx in 0..self.count {
            if emitted >= MAX_SACK_BLOCKS_SENT {
                break;
            }
            let r = self.ranges[idx];
            if r.start == r.end || out[base..emitted].iter().any(|b| b.start == r.start) {
                continue;
            }
            out[emitted] = SackBlock {
                start: r.start,
                end: r.end,
            };
            emitted += 1;
        }
        emitted
    }
}
