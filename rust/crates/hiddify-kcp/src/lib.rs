use std::collections::{BTreeMap, VecDeque};

pub const CMD_ACK: u8 = 0;
pub const CMD_DATA: u8 = 1;
pub const CMD_TERMINATE: u8 = 2;
pub const CMD_PING: u8 = 3;

pub const DATA_SEGMENT_OVERHEAD: usize = 18;
pub const ACK_NUMBER_LIMIT: usize = 128;

// --- Wire Segment Codec ---

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedSegment {
    Data {
        conv: u16,
        option: u8,
        timestamp: u32,
        number: u32,
        sending_next: u32,
        payload: Vec<u8>,
    },
    Ack {
        conv: u16,
        option: u8,
        receiving_window: u32,
        receiving_next: u32,
        timestamp: u32,
        numbers: Vec<u32>,
    },
    Cmd {
        conv: u16,
        cmd: u8,
        option: u8,
        sending_next: u32,
        receiving_next: u32,
        peer_rto: u32,
    },
}

pub fn serialize_data_segment(
    out: &mut [u8],
    conv: u16,
    option: u8,
    timestamp: u32,
    number: u32,
    sending_next: u32,
    payload: &[u8],
) {
    out[0..2].copy_from_slice(&conv.to_be_bytes());
    out[2] = CMD_DATA;
    out[3] = option;
    out[4..8].copy_from_slice(&timestamp.to_be_bytes());
    out[8..12].copy_from_slice(&number.to_be_bytes());
    out[12..16].copy_from_slice(&sending_next.to_be_bytes());
    out[16..18].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    out[18..18 + payload.len()].copy_from_slice(payload);
}

pub fn serialize_ack_segment(
    out: &mut [u8],
    conv: u16,
    option: u8,
    receiving_window: u32,
    receiving_next: u32,
    timestamp: u32,
    numbers: &[u32],
) {
    out[0..2].copy_from_slice(&conv.to_be_bytes());
    out[2] = CMD_ACK;
    out[3] = option;
    out[4..8].copy_from_slice(&receiving_window.to_be_bytes());
    out[8..12].copy_from_slice(&receiving_next.to_be_bytes());
    out[12..16].copy_from_slice(&timestamp.to_be_bytes());
    out[16] = numbers.len() as u8;
    let mut off = 17;
    for &num in numbers {
        out[off..off + 4].copy_from_slice(&num.to_be_bytes());
        off += 4;
    }
}

pub fn serialize_cmd_segment(
    out: &mut [u8],
    conv: u16,
    cmd: u8,
    option: u8,
    sending_next: u32,
    receiving_next: u32,
    peer_rto: u32,
) {
    out[0..2].copy_from_slice(&conv.to_be_bytes());
    out[2] = cmd;
    out[3] = option;
    out[4..8].copy_from_slice(&sending_next.to_be_bytes());
    out[8..12].copy_from_slice(&receiving_next.to_be_bytes());
    out[12..16].copy_from_slice(&peer_rto.to_be_bytes());
}

/// Parses one KCP segment from `buf`, returning `(ParsedSegment, bytes_consumed)`.
pub fn parse_segment(buf: &[u8]) -> Option<(ParsedSegment, usize)> {
    if buf.len() < 4 {
        return None;
    }
    let conv = u16::from_be_bytes([buf[0], buf[1]]);
    let cmd = buf[2];
    let option = buf[3];
    let rest = &buf[4..];

    match cmd {
        CMD_DATA => {
            // Note: original Go code checks `len(buf) < 15` on `rest` (4+4+4+2 = 14 header + >=1 or 15 check!)
            // Wait: look at segment.go line 61: `if len(buf) < 15 { return false, nil }`!
            // Let's preserve that EXACT check (`rest.len() < 15`) so empty-0-byte data segment is rejected identically!
            if rest.len() < 15 {
                return None;
            }
            let timestamp = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]);
            let number = u32::from_be_bytes([rest[4], rest[5], rest[6], rest[7]]);
            let sending_next = u32::from_be_bytes([rest[8], rest[9], rest[10], rest[11]]);
            let data_len = u16::from_be_bytes([rest[12], rest[13]]) as usize;
            if rest.len() < 14 + data_len {
                return None;
            }
            let payload = rest[14..14 + data_len].to_vec();
            Some((
                ParsedSegment::Data {
                    conv,
                    option,
                    timestamp,
                    number,
                    sending_next,
                    payload,
                },
                4 + 14 + data_len,
            ))
        }
        CMD_ACK => {
            if rest.len() < 13 {
                return None;
            }
            let receiving_window = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]);
            let receiving_next = u32::from_be_bytes([rest[4], rest[5], rest[6], rest[7]]);
            let timestamp = u32::from_be_bytes([rest[8], rest[9], rest[10], rest[11]]);
            let count = rest[12] as usize;
            if rest.len() < 13 + count * 4 {
                return None;
            }
            let mut numbers = Vec::with_capacity(count);
            let mut off = 13;
            for _ in 0..count {
                numbers.push(u32::from_be_bytes([
                    rest[off],
                    rest[off + 1],
                    rest[off + 2],
                    rest[off + 3],
                ]));
                off += 4;
            }
            Some((
                ParsedSegment::Ack {
                    conv,
                    option,
                    receiving_window,
                    receiving_next,
                    timestamp,
                    numbers,
                },
                4 + 13 + count * 4,
            ))
        }
        _ => {
            if rest.len() < 12 {
                return None;
            }
            let sending_next = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]);
            let receiving_next = u32::from_be_bytes([rest[4], rest[5], rest[6], rest[7]]);
            let peer_rto = u32::from_be_bytes([rest[8], rest[9], rest[10], rest[11]]);
            Some((
                ParsedSegment::Cmd {
                    conv,
                    cmd,
                    option,
                    sending_next,
                    receiving_next,
                    peer_rto,
                },
                4 + 12,
            ))
        }
    }
}

// --- VecDeque-Backed Sending Window & Worker State Machine ---

struct SendEntry {
    number: u32,
    payload: Vec<u8>,
    timeout: u32,
    transmit: u32,
}

pub struct KcpSendState {
    cache: VecDeque<SendEntry>,
    total_in_flight_size: u32,
    pub first_unacknowledged: u32,
    pub next_number: u32,
    pub remote_next_number: u32,
    pub control_window: u32,
    pub window_size: u32,
    pub sending_in_flight_size: u32,
    pub cwnd_multiplier: u32,
    pub first_unacknowledged_updated: bool,
    pub closed: bool,
}

pub struct FlushSendOutput {
    pub segments: Vec<Vec<u8>>,
    pub ping_needed: bool,
}

impl KcpSendState {
    pub fn new(
        sending_in_flight_size: u32,
        sending_buffer_size: u32,
        cwnd_multiplier: u32,
    ) -> Self {
        Self {
            cache: VecDeque::with_capacity(64),
            total_in_flight_size: 0,
            first_unacknowledged: 0,
            next_number: 0,
            remote_next_number: 32,
            control_window: sending_in_flight_size,
            window_size: sending_buffer_size,
            sending_in_flight_size,
            cwnd_multiplier,
            first_unacknowledged_updated: false,
            closed: false,
        }
    }

    pub fn release(&mut self) {
        self.cache.clear();
        self.closed = true;
    }

    pub fn is_empty(&self) -> bool {
        self.cache.is_empty()
    }

    pub fn len(&self) -> u32 {
        self.cache.len() as u32
    }

    pub fn clear_until(&mut self, una: u32) {
        while let Some(front) = self.cache.front() {
            if front.number >= una {
                break;
            }
            self.cache.pop_front();
        }
    }

    pub fn find_first_unacknowledged(&mut self) {
        let prev = self.first_unacknowledged;
        self.first_unacknowledged = match self.cache.front() {
            Some(front) => front.number,
            None => self.next_number,
        };
        if prev != self.first_unacknowledged {
            self.first_unacknowledged_updated = true;
        }
    }

    pub fn process_receiving_next(&mut self, next_number: u32) {
        self.clear_until(next_number);
        self.find_first_unacknowledged();
    }

    fn remove_number(&mut self, number: u32) -> bool {
        if self.cache.is_empty() {
            return false;
        }
        let mut found_idx = None;
        for (idx, entry) in self.cache.iter().enumerate() {
            if entry.number > number {
                return false;
            } else if entry.number == number {
                found_idx = Some(idx);
                break;
            }
        }
        if let Some(idx) = found_idx {
            if self.total_in_flight_size > 0 {
                self.total_in_flight_size -= 1;
            }
            self.cache.remove(idx);
            true
        } else {
            false
        }
    }

    fn process_ack_one(&mut self, number: u32) -> bool {
        if number.wrapping_sub(self.first_unacknowledged) > 0x7FFFFFFF
            || number.wrapping_sub(self.next_number) < 0x7FFFFFFF
        {
            return false;
        }
        let removed = self.remove_number(number);
        if removed {
            self.find_first_unacknowledged();
        }
        removed
    }

    fn handle_fast_ack(&mut self, number: u32, rto: u32) {
        for entry in &mut self.cache {
            if number == entry.number || number.wrapping_sub(entry.number) > 0x7FFFFFFF {
                break;
            }
            if entry.transmit > 0 && entry.timeout > rto / 3 {
                entry.timeout -= rto / 3;
            }
        }
    }

    /// Processes an incoming ACK segment. Returns `Some(rtt_sample)` if `roundTrip.Update` should be called.
    pub fn process_ack_segment(
        &mut self,
        current: u32,
        receiving_window: u32,
        receiving_next: u32,
        timestamp: u32,
        numbers: &[u32],
        rto: u32,
    ) -> Option<u32> {
        if self.closed {
            return None;
        }
        if self.remote_next_number < receiving_window {
            self.remote_next_number = receiving_window;
        }
        self.process_receiving_next(receiving_next);
        if numbers.is_empty() {
            return None;
        }
        let mut maxack = 0u32;
        let mut maxack_removed = false;
        for &num in numbers {
            let removed = self.process_ack_one(num);
            if maxack < num {
                maxack = num;
                maxack_removed = removed;
            }
        }
        if maxack_removed {
            self.handle_fast_ack(maxack, rto);
            let rtt = current.wrapping_sub(timestamp);
            if rtt < 10000 {
                return Some(rtt);
            }
        }
        None
    }

    pub fn push(&mut self, payload: Vec<u8>) -> bool {
        if self.closed || self.len() > self.window_size {
            return false;
        }
        let num = self.next_number;
        self.next_number = self.next_number.wrapping_add(1);
        self.cache.push_back(SendEntry {
            number: num,
            payload,
            timeout: 0,
            transmit: 0,
        });
        true
    }

    fn on_packet_loss(&mut self, loss_rate: u32, rto: u32) {
        if rto == 0 {
            return;
        }
        if loss_rate >= 15 {
            self.control_window = 3 * self.control_window / 4;
        }
        if loss_rate <= 5 {
            self.control_window += self.control_window / 4;
        }
        if self.control_window < 16 {
            self.control_window = 16;
        }
        if self.control_window > self.sending_in_flight_size {
            self.control_window = self.sending_in_flight_size;
        }
    }

    pub fn flush(&mut self, current: u32, rto: u32, conv: u16, option: u8) -> FlushSendOutput {
        if self.closed {
            return FlushSendOutput {
                segments: Vec::new(),
                ping_needed: false,
            };
        }
        let mut cwnd = self.sending_in_flight_size;
        let rem_win = self
            .remote_next_number
            .wrapping_sub(self.first_unacknowledged);
        if cwnd > rem_win {
            cwnd = rem_win;
        }
        if cwnd > self.control_window {
            cwnd = self.control_window;
        }
        cwnd = cwnd.saturating_mul(self.cwnd_multiplier);

        let mut out_segments = Vec::new();
        if !self.cache.is_empty() {
            let mut lost = 0u32;
            let mut in_flight = 0u32;
            let sending_next = self.first_unacknowledged;
            for entry in &mut self.cache {
                if current.wrapping_sub(entry.timeout) >= 0x7FFFFFFF {
                    continue;
                }
                if entry.transmit == 0 {
                    self.total_in_flight_size += 1;
                } else {
                    lost += 1;
                }
                entry.timeout = current.wrapping_add(rto);
                entry.transmit += 1;

                let mut wire = vec![0u8; DATA_SEGMENT_OVERHEAD + entry.payload.len()];
                serialize_data_segment(
                    &mut wire,
                    conv,
                    option,
                    current,
                    entry.number,
                    sending_next,
                    &entry.payload,
                );
                out_segments.push(wire);

                in_flight += 1;
                if in_flight >= cwnd {
                    break;
                }
            }
            if in_flight > 0 && self.total_in_flight_size != 0 {
                let rate = lost * 100 / self.total_in_flight_size;
                self.on_packet_loss(rate, rto);
            }
            self.first_unacknowledged_updated = false;
        }

        let updated = self.first_unacknowledged_updated;
        self.first_unacknowledged_updated = false;
        FlushSendOutput {
            segments: out_segments,
            ping_needed: updated,
        }
    }

    pub fn close_write(&mut self) {
        self.clear_until(0xFFFFFFFF);
    }
}

// --- BTreeMap-Backed Receiving Window & AckList ---

pub struct KcpRecvState {
    cache: BTreeMap<u32, Vec<u8>>,
    pub next_number: u32,
    pub window_size: u32,
    timestamps: Vec<u32>,
    numbers: Vec<u32>,
    next_flush: Vec<u32>,
    flush_candidates: Vec<u32>,
    dirty: bool,
    ack_limit: usize,
}

impl KcpRecvState {
    pub fn new(window_size: u32, mss_plus_overhead: u32) -> Self {
        let raw_limit = (mss_plus_overhead as isize - 17) / 4;
        let ack_limit = raw_limit.clamp(1, ACK_NUMBER_LIMIT as isize) as usize;
        Self {
            cache: BTreeMap::new(),
            next_number: 0,
            window_size,
            timestamps: Vec::with_capacity(128),
            numbers: Vec::with_capacity(128),
            next_flush: Vec::with_capacity(128),
            flush_candidates: Vec::with_capacity(128),
            dirty: false,
            ack_limit,
        }
    }

    pub fn set(&mut self, id: u32, payload: Vec<u8>) -> bool {
        if let std::collections::btree_map::Entry::Vacant(e) = self.cache.entry(id) {
            e.insert(payload);
            true
        } else {
            false
        }
    }

    pub fn has(&self, id: u32) -> bool {
        self.cache.contains_key(&id)
    }

    pub fn remove(&mut self, id: u32) -> Option<Vec<u8>> {
        self.cache.remove(&id)
    }

    pub fn is_data_available(&self) -> bool {
        self.cache.contains_key(&self.next_number)
    }

    pub fn update_necessary(&self) -> bool {
        !self.numbers.is_empty()
    }

    pub fn ack_clear(&mut self, una: u32) {
        let mut count = 0usize;
        for i in 0..self.numbers.len() {
            if self.numbers[i] < una {
                continue;
            }
            if i != count {
                self.numbers[count] = self.numbers[i];
                self.timestamps[count] = self.timestamps[i];
                self.next_flush[count] = self.next_flush[i];
            }
            count += 1;
        }
        if count < self.numbers.len() {
            self.numbers.truncate(count);
            self.timestamps.truncate(count);
            self.next_flush.truncate(count);
            self.dirty = true;
        }
    }

    pub fn ack_add(&mut self, number: u32, timestamp: u32) {
        self.timestamps.push(timestamp);
        self.numbers.push(number);
        self.next_flush.push(0);
        self.dirty = true;
    }

    pub fn process_segment(&mut self, number: u32, timestamp: u32, sending_next: u32, payload: Vec<u8>) {
        let idx = number.wrapping_sub(self.next_number);
        if idx >= self.window_size {
            return;
        }
        self.ack_clear(sending_next);
        self.ack_add(number, timestamp);
        self.set(number, payload);
    }

    pub fn drain_ready_chunks(&mut self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        while let Some(payload) = self.cache.remove(&self.next_number) {
            self.next_number = self.next_number.wrapping_add(1);
            out.push(payload);
        }
        out
    }

    pub fn flush_acks(
        &mut self,
        current: u32,
        rto: u32,
        conv: u16,
        option: u8,
    ) -> Vec<Vec<u8>> {
        self.flush_candidates.clear();
        let mut out = Vec::new();
        let recv_next = self.next_number;
        let recv_win = self.next_number.wrapping_add(self.window_size);

        let mut cur_nums: Vec<u32> = Vec::with_capacity(self.ack_limit);
        let mut cur_ts: u32 = 0;

        let put_ts = |cur: &mut u32, ts: u32| {
            if ts.wrapping_sub(*cur) < 0x7FFFFFFF {
                *cur = ts;
            }
        };

        for i in 0..self.numbers.len() {
            if self.next_flush[i] > current {
                if self.flush_candidates.len() < 128 {
                    self.flush_candidates.push(self.numbers[i]);
                }
                continue;
            }
            cur_nums.push(self.numbers[i]);
            put_ts(&mut cur_ts, self.timestamps[i]);
            let timeout = (rto / 2).max(20);
            self.next_flush[i] = current.wrapping_add(timeout);

            if cur_nums.len() == self.ack_limit {
                let mut wire = vec![0u8; 17 + cur_nums.len() * 4];
                serialize_ack_segment(&mut wire, conv, option, recv_win, recv_next, cur_ts, &cur_nums);
                out.push(wire);
                cur_nums.clear();
                cur_ts = 0;
                self.dirty = false;
            }
        }

        if self.dirty || !cur_nums.is_empty() {
            for &num in &self.flush_candidates {
                if cur_nums.len() == self.ack_limit {
                    break;
                }
                cur_nums.push(num);
            }
            let mut wire = vec![0u8; 17 + cur_nums.len() * 4];
            serialize_ack_segment(&mut wire, conv, option, recv_win, recv_next, cur_ts, &cur_nums);
            out.push(wire);
            self.dirty = false;
        }

        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_segment_roundtrip() {
        let mut buf = vec![0u8; 18 + 4];
        serialize_data_segment(&mut buf, 1, 0, 3, 4, 5, b"abcd");
        let (seg, used) = parse_segment(&buf).unwrap();
        assert_eq!(used, buf.len());
        assert_eq!(
            seg,
            ParsedSegment::Data {
                conv: 1,
                option: 0,
                timestamp: 3,
                number: 4,
                sending_next: 5,
                payload: b"abcd".to_vec(),
            }
        );

        let nums = vec![1, 3, 5, 7, 9];
        let mut abuf = vec![0u8; 17 + nums.len() * 4];
        serialize_ack_segment(&mut abuf, 1, 0, 2, 3, 10, &nums);
        let (aseg, aused) = parse_segment(&abuf).unwrap();
        assert_eq!(aused, abuf.len());
        assert_eq!(
            aseg,
            ParsedSegment::Ack {
                conv: 1,
                option: 0,
                receiving_window: 2,
                receiving_next: 3,
                timestamp: 10,
                numbers: nums,
            }
        );
    }

    #[test]
    fn test_send_recv_state_machine() {
        let mut sender = KcpSendState::new(32, 64, 1);
        let mut receiver = KcpRecvState::new(32, 1350);
        assert!(sender.push(b"hello".to_vec()));
        assert!(sender.push(b"world".to_vec()));
        let flushed = sender.flush(100, 100, 7, 0);
        assert_eq!(flushed.segments.len(), 2);

        for raw in &flushed.segments {
            let (ParsedSegment::Data {
                timestamp,
                number,
                sending_next,
                payload,
                ..
            }, _) = parse_segment(raw).unwrap()
            else {
                panic!("expected data");
            };
            receiver.process_segment(number, timestamp, sending_next, payload);
        }
        assert!(receiver.is_data_available());
        let ready = receiver.drain_ready_chunks();
        assert_eq!(ready, vec![b"hello".to_vec(), b"world".to_vec()]);

        let acks = receiver.flush_acks(120, 100, 7, 0);
        assert_eq!(acks.len(), 1);
        let (ParsedSegment::Ack {
            receiving_window,
            receiving_next,
            timestamp,
            numbers,
            ..
        }, _) = parse_segment(&acks[0]).unwrap()
        else {
            panic!("expected ack");
        };
        let rtt = sender.process_ack_segment(130, receiving_window, receiving_next, timestamp, &numbers, 100);
        assert!(sender.is_empty());
        assert_eq!(rtt, None); // cleared via receiving_next=2 before numbers loop!
    }
}
