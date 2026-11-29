pub const DEFAULT_REPLAY_WINDOW_SIZE: u32 = 64;
pub const MAX_REPLAY_WINDOW_SIZE: u32 = 65536;
pub const DEFAULT_REPLAY_WINDOW_TIME_NS: i64 = 15 * 1_000_000_000;

pub struct ReplayWindow {
    window_size: u32,
    initialized: bool,
    highest_id: u32,
    highest_timestamp: u32,
    bitmap: Vec<u64>,
    arrival_times_ns: Vec<i64>, // 0 means zero/unset
    minimum_id: u32,
    time_window_ns: i64,
}

impl ReplayWindow {
    pub fn new(window_size: u32, time_window_ns: i64) -> Self {
        let word_count = ((window_size as u64 + 63) / 64) as usize;
        Self {
            window_size,
            initialized: false,
            highest_id: 0,
            highest_timestamp: 0,
            bitmap: vec![0u64; word_count],
            arrival_times_ns: vec![0i64; window_size as usize],
            minimum_id: 0,
            time_window_ns,
        }
    }

    pub fn accept(&mut self, packet_id: u32, now_ns: i64) -> bool {
        if packet_id == 0 {
            return false;
        }
        self.accept_inner(packet_id, now_ns)
    }

    pub fn accept_long_form(&mut self, packet_id: u32, timestamp: u32, now_ns: i64) -> bool {
        if packet_id == 0 {
            return false;
        }
        if !self.initialized {
            if self.window_size == 0 && timestamp > 0 && packet_id != 1 {
                return false;
            }
            self.initialize(packet_id, timestamp, now_ns);
            return true;
        }
        if timestamp < self.highest_timestamp {
            return false;
        }
        if timestamp > self.highest_timestamp {
            if self.window_size == 0 && packet_id != 1 {
                return false;
            }
            self.initialize(packet_id, timestamp, now_ns);
            return true;
        }
        self.accept_inner(packet_id, now_ns)
    }

    fn accept_inner(&mut self, packet_id: u32, now_ns: i64) -> bool {
        if !self.initialized {
            self.initialize(packet_id, 0, now_ns);
            return true;
        }
        if self.window_size == 0 {
            if packet_id != self.highest_id.wrapping_add(1) {
                return false;
            }
            self.highest_id = packet_id;
            return true;
        }
        self.reap(now_ns);
        if packet_id > self.highest_id {
            let shift = packet_id - self.highest_id;
            if shift >= self.window_size {
                self.bitmap.fill(0);
                self.arrival_times_ns.fill(0);
            } else {
                shift_replay_bitmap(&mut self.bitmap, shift);
                shift_replay_times(&mut self.arrival_times_ns, shift);
            }
            self.bitmap[0] |= 1;
            self.arrival_times_ns[0] = now_ns;
            self.highest_id = packet_id;
            return true;
        }
        if packet_id < self.minimum_id {
            return false;
        }
        let offset = self.highest_id - packet_id;
        if offset >= self.window_size {
            return false;
        }
        let word_idx = (offset / 64) as usize;
        let bit_idx = offset % 64;
        let mask = 1u64 << bit_idx;
        if self.bitmap[word_idx] & mask != 0 {
            return false;
        }
        self.bitmap[word_idx] |= mask;
        self.arrival_times_ns[offset as usize] = now_ns;
        true
    }

    fn initialize(&mut self, packet_id: u32, timestamp: u32, now_ns: i64) {
        self.initialized = true;
        self.highest_timestamp = timestamp;
        self.highest_id = packet_id;
        self.minimum_id = 0;
        self.bitmap.fill(0);
        self.arrival_times_ns.fill(0);
        if self.window_size > 0 {
            self.bitmap[0] = 1;
            self.arrival_times_ns[0] = now_ns;
        }
    }

    fn reap(&mut self, now_ns: i64) {
        if self.time_window_ns <= 0 {
            return;
        }
        let cutoff = now_ns - self.time_window_ns;
        for (offset, &arrival_ns) in self.arrival_times_ns.iter().enumerate() {
            if arrival_ns == 0 || arrival_ns >= cutoff {
                continue;
            }
            let min_id = self.highest_id.wrapping_sub(offset as u32).wrapping_add(1);
            if min_id > self.minimum_id {
                self.minimum_id = min_id;
            }
            return;
        }
    }
}

fn shift_replay_bitmap(bitmap: &mut [u64], shift: u32) {
    let word_shift = (shift / 64) as isize;
    let bit_shift = shift % 64;
    let word_count = bitmap.len();
    for target in (0..word_count).rev() {
        let src = target as isize - word_shift;
        let mut res = 0u64;
        if src >= 0 {
            let s = src as usize;
            res = bitmap[s] << bit_shift;
            if bit_shift > 0 && s > 0 {
                res |= bitmap[s - 1] >> (64 - bit_shift);
            }
        }
        bitmap[target] = res;
    }
}

fn shift_replay_times(times: &mut [i64], shift: u32) {
    if shift == 0 || times.is_empty() {
        return;
    }
    let s = shift as usize;
    if s >= times.len() {
        times.fill(0);
        return;
    }
    let keep = times.len() - s;
    times.copy_within(0..keep, s);
    times[..s].fill(0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_window_basics_and_reap() {
        let mut w = ReplayWindow::new(64, 15_000_000_000);
        let t0 = 1_000_000_000_000i64;
        assert!(!w.accept(0, t0));
        assert!(w.accept(1, t0));
        assert!(!w.accept(1, t0));
        assert!(w.accept(10, t0));
        assert!(w.accept(5, t0));
        assert!(!w.accept(5, t0));
        assert!(w.accept(200, t0));
        assert!(!w.accept(100, t0));

        // Long form timestamp advance resets sequence
        let mut w2 = ReplayWindow::new(64, 15_000_000_000);
        assert!(w2.accept_long_form(5, 100, t0));
        assert!(!w2.accept_long_form(6, 99, t0));
        assert!(w2.accept_long_form(1, 101, t0));
    }
}
