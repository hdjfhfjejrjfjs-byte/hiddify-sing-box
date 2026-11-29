use std::collections::HashMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub protocol: u8,
    pub is_v6: u8,
    pub src_addr: [u8; 16],
    pub src_port: u16,
    pub dst_addr: [u8; 16],
    pub dst_port: u16,
}

#[derive(Clone, Copy, Debug)]
pub struct SelectorRange {
    pub start: u16,
    pub count: u16,
}

pub fn within_ranges(ranges: &[SelectorRange], selector: u16) -> bool {
    ranges
        .iter()
        .any(|r| selector >= r.start && (selector - r.start) < r.count)
}

pub fn allocate_selector<F>(ranges: &[SelectorRange], counter: &mut u32, mut claim: F) -> Option<u16>
where
    F: FnMut(u16) -> bool,
{
    let total: u32 = ranges.iter().map(|r| r.count as u32).sum();
    if total == 0 {
        return None;
    }
    for _ in 0..total {
        *counter = counter.wrapping_add(1);
        let mut index = *counter % total;
        for r in ranges {
            let c = r.count as u32;
            if index < c {
                let cand = r.start + (index as u16);
                if claim(cand) {
                    return Some(cand);
                }
                break;
            }
            index -= c;
        }
    }
    None
}

#[derive(Default)]
pub struct FlowTable {
    flows: HashMap<FlowKey, u64>,
}

impl FlowTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn lookup(&self, key: &FlowKey) -> Option<u64> {
        self.flows.get(key).copied()
    }

    pub fn insert_if_absent(&mut self, key: FlowKey, flow_id: u64) -> bool {
        use std::collections::hash_map::Entry;
        match self.flows.entry(key) {
            Entry::Occupied(_) => false,
            Entry::Vacant(v) => {
                v.insert(flow_id);
                true
            }
        }
    }

    pub fn replace(&mut self, key: FlowKey, flow_id: u64) {
        self.flows.insert(key, flow_id);
    }

    pub fn delete_if_matches(&mut self, key: &FlowKey, flow_id: u64) -> bool {
        if self.flows.get(key) == Some(&flow_id) {
            self.flows.remove(key);
            true
        } else {
            false
        }
    }
}
