use std::collections::HashMap;

pub const WHEEL_TICK_NS: i64 = 1_000_000; // 1ms
pub const WHEEL_LEVEL0_SLOTS: usize = 128;
pub const WHEEL_LEVEL1_SLOTS: usize = 64;
pub const WHEEL_LEVEL1_TICKS: i64 = WHEEL_LEVEL0_SLOTS as i64;
pub const WHEEL_ROTATION_TICKS: i64 = (WHEEL_LEVEL1_SLOTS as i64) * WHEEL_LEVEL1_TICKS;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Level {
    Level0(usize),
    Level1(usize),
    Overflow,
}

#[derive(Clone, Copy, Debug)]
struct NodeMeta {
    deadline: i64,
    level: Level,
}

pub struct TimingWheel {
    level0: [Vec<u64>; WHEEL_LEVEL0_SLOTS],
    level1: [Vec<u64>; WHEEL_LEVEL1_SLOTS],
    overflow: Vec<u64>,
    nodes: HashMap<u64, NodeMeta>,
    current_tick: i64,
    overflow_min: i64,
    level0_count: usize,
    level1_count: usize,
}

impl Default for TimingWheel {
    fn default() -> Self {
        Self::new()
    }
}

impl TimingWheel {
    pub fn new() -> Self {
        Self {
            level0: std::array::from_fn(|_| Vec::new()),
            level1: std::array::from_fn(|_| Vec::new()),
            overflow: Vec::new(),
            nodes: HashMap::new(),
            current_tick: 0,
            overflow_min: 0,
            level0_count: 0,
            level1_count: 0,
        }
    }

    pub fn set_current_tick(&mut self, tick: i64) {
        self.current_tick = tick;
    }

    pub fn current_tick(&self) -> i64 {
        self.current_tick
    }

    pub fn schedule(&mut self, id: u64, deadline: i64) {
        if self.nodes.contains_key(&id) {
            self.unlink(id);
        }
        self.file(id, deadline);
    }

    pub fn cancel(&mut self, id: u64) {
        if self.nodes.contains_key(&id) {
            self.unlink(id);
        }
    }

    fn file(&mut self, id: u64, deadline: i64) {
        let tick = ((deadline.saturating_add(WHEEL_TICK_NS - 1)) / WHEEL_TICK_NS)
            .max(self.current_tick + 1);
        let level = if tick - self.current_tick < WHEEL_LEVEL0_SLOTS as i64 {
            let slot = (tick.rem_euclid(WHEEL_LEVEL0_SLOTS as i64)) as usize;
            self.level0[slot].push(id);
            self.level0_count += 1;
            Level::Level0(slot)
        } else if tick.div_euclid(WHEEL_LEVEL1_TICKS)
            - self.current_tick.div_euclid(WHEEL_LEVEL1_TICKS)
            < WHEEL_LEVEL1_SLOTS as i64
        {
            let slot = (tick
                .div_euclid(WHEEL_LEVEL1_TICKS)
                .rem_euclid(WHEEL_LEVEL1_SLOTS as i64)) as usize;
            self.level1[slot].push(id);
            self.level1_count += 1;
            Level::Level1(slot)
        } else {
            if self.overflow.is_empty() || tick < self.overflow_min {
                self.overflow_min = tick;
            }
            self.overflow.push(id);
            Level::Overflow
        };
        self.nodes.insert(id, NodeMeta { deadline, level });
    }

    fn unlink(&mut self, id: u64) {
        if let Some(meta) = self.nodes.remove(&id) {
            match meta.level {
                Level::Level0(slot) => {
                    if let Some(pos) = self.level0[slot].iter().position(|&x| x == id) {
                        self.level0[slot].swap_remove(pos);
                    }
                    self.level0_count -= 1;
                }
                Level::Level1(slot) => {
                    if let Some(pos) = self.level1[slot].iter().position(|&x| x == id) {
                        self.level1[slot].swap_remove(pos);
                    }
                    self.level1_count -= 1;
                }
                Level::Overflow => {
                    if let Some(pos) = self.overflow.iter().position(|&x| x == id) {
                        self.overflow.swap_remove(pos);
                    }
                }
            }
        }
    }

    /// Advances the wheel to `now_ns` and returns IDs of all expired nodes in firing order.
    pub fn advance(&mut self, now_ns: i64) -> Vec<u64> {
        let mut fired = Vec::new();
        let target_tick = now_ns / WHEEL_TICK_NS;
        while self.current_tick < target_tick {
            if self.nodes.is_empty() {
                self.current_tick = target_tick;
                return fired;
            }
            if self.level0_count == 0 {
                let mut boundary =
                    (self.current_tick / WHEEL_LEVEL1_TICKS + 1) * WHEEL_LEVEL1_TICKS;
                if self.level1_count == 0 {
                    boundary =
                        (self.current_tick / WHEEL_ROTATION_TICKS + 1) * WHEEL_ROTATION_TICKS;
                }
                if boundary > target_tick {
                    self.current_tick = target_tick;
                    return fired;
                }
                self.current_tick = boundary;
            } else {
                self.current_tick += 1;
            }
            if self.current_tick % WHEEL_LEVEL1_TICKS == 0 {
                if self.current_tick % WHEEL_ROTATION_TICKS == 0 {
                    let items = std::mem::take(&mut self.overflow);
                    for id in items {
                        if let Some(meta) = self.nodes.remove(&id) {
                            self.file(id, meta.deadline);
                        }
                    }
                }
                let l1_slot = ((self.current_tick / WHEEL_LEVEL1_TICKS)
                    .rem_euclid(WHEEL_LEVEL1_SLOTS as i64)) as usize;
                let items = std::mem::take(&mut self.level1[l1_slot]);
                self.level1_count -= items.len();
                for id in items {
                    if let Some(meta) = self.nodes.remove(&id) {
                        self.file(id, meta.deadline);
                    }
                }
            }
            let l0_slot = (self.current_tick.rem_euclid(WHEEL_LEVEL0_SLOTS as i64)) as usize;
            let items = std::mem::take(&mut self.level0[l0_slot]);
            self.level0_count -= items.len();
            for id in items.into_iter().rev() {
                if self.nodes.remove(&id).is_some() {
                    fired.push(id);
                }
            }
        }
        fired
    }

    pub fn next_deadline(&self) -> Option<i64> {
        if self.nodes.is_empty() {
            return None;
        }
        let mut deadline = i64::MAX;
        if self.level0_count > 0 {
            for offset in 1..(WHEEL_LEVEL0_SLOTS as i64) {
                let tick = self.current_tick + offset;
                let slot = (tick.rem_euclid(WHEEL_LEVEL0_SLOTS as i64)) as usize;
                if !self.level0[slot].is_empty() {
                    deadline = tick * WHEEL_TICK_NS;
                    break;
                }
            }
        }
        if self.level1_count > 0 {
            let l1_index = self.current_tick / WHEEL_LEVEL1_TICKS;
            for offset in 1..(WHEEL_LEVEL1_SLOTS as i64) {
                let idx = l1_index + offset;
                let slot = (idx.rem_euclid(WHEEL_LEVEL1_SLOTS as i64)) as usize;
                if !self.level1[slot].is_empty() {
                    deadline = deadline.min(idx * WHEEL_LEVEL1_TICKS * WHEEL_TICK_NS);
                    break;
                }
            }
        }
        if !self.overflow.is_empty() {
            let rotation = (self.current_tick / WHEEL_ROTATION_TICKS + 1) * WHEEL_ROTATION_TICKS;
            let landing = (self.overflow_min / WHEEL_ROTATION_TICKS) * WHEEL_ROTATION_TICKS;
            deadline = deadline.min(rotation.max(landing) * WHEEL_TICK_NS);
        }
        Some(deadline)
    }
}
