use std::collections::HashMap;

pub const FRAGMENT_TIMEOUT_NS: i64 = 30 * 1_000_000_000;
pub const FRAGMENT_SWEEP_INTERVAL_NS: i64 = 1_000_000_000;
pub const FRAGMENT_TABLE_CAPACITY: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FragmentKey {
    pub is_v6: u8,
    pub src: [u8; 16],
    pub dst: [u8; 16],
    pub protocol: u8,
    pub id: u32,
}

#[derive(Clone, Copy, Debug)]
struct FragmentEntry {
    entry_id: u64,
    deadline_ns: i64,
    received: usize,
    total: isize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FragmentLookup {
    NotFound,
    Expired(u64),
    Found { entry_id: u64, completed: bool },
}

#[derive(Default)]
pub struct FragmentTable {
    entries: HashMap<FragmentKey, FragmentEntry>,
    last_sweep_ns: i64,
}

impl FragmentTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts an entry, returning evicted entry IDs (if any) and whether inserted.
    pub fn insert(
        &mut self,
        key: FragmentKey,
        entry_id: u64,
        received: usize,
        now_ns: i64,
    ) -> (bool, Vec<u64>) {
        let mut evicted = Vec::new();
        if self.entries.len() >= FRAGMENT_TABLE_CAPACITY {
            if now_ns - self.last_sweep_ns < FRAGMENT_SWEEP_INTERVAL_NS {
                return (false, evicted);
            }
            self.last_sweep_ns = now_ns;
            self.entries.retain(|_, v| {
                if v.deadline_ns < now_ns {
                    evicted.push(v.entry_id);
                    false
                } else {
                    true
                }
            });
            if self.entries.len() >= FRAGMENT_TABLE_CAPACITY {
                return (false, evicted);
            }
        }
        if let Some(prev) = self.entries.insert(
            key,
            FragmentEntry {
                entry_id,
                deadline_ns: now_ns + FRAGMENT_TIMEOUT_NS,
                received,
                total: -1,
            },
        ) {
            evicted.push(prev.entry_id);
        }
        (true, evicted)
    }

    pub fn remove(&mut self, key: &FragmentKey) -> Option<u64> {
        self.entries.remove(key).map(|e| e.entry_id)
    }

    /// Looks up a fragment entry.
    pub fn lookup(
        &mut self,
        key: &FragmentKey,
        offset: usize,
        payload_len: usize,
        more: bool,
        now_ns: i64,
    ) -> FragmentLookup {
        let expired = match self.entries.get(key) {
            None => return FragmentLookup::NotFound,
            Some(e) => e.deadline_ns < now_ns,
        };
        if expired {
            if let Some(old) = self.entries.remove(key) {
                return FragmentLookup::Expired(old.entry_id);
            }
            return FragmentLookup::NotFound;
        }
        let (entry_id, done) = {
            let e = self.entries.get_mut(key).unwrap();
            e.received += payload_len;
            if !more {
                e.total = (offset + payload_len) as isize;
            }
            let done = e.total >= 0 && (e.received as isize) >= e.total;
            (e.entry_id, done)
        };
        if done {
            self.entries.remove(key);
        }
        FragmentLookup::Found {
            entry_id,
            completed: done,
        }
    }
}
