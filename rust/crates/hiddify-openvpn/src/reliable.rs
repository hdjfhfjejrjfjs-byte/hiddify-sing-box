use std::collections::{BTreeSet, HashSet};

use crate::packet::OPCODE_ACK_V1;

pub const RELIABLE_SEND_BUFFER_SIZE: usize = 6;
pub const RELIABLE_RECEIVE_BUFFER_SIZE: usize = 12;
pub const MAXIMUM_ACKNOWLEDGMENTS_PER_PACKET: usize = 4;
pub const ACKNOWLEDGMENT_SET_CAPACITY: usize = 8;
pub const INITIAL_RETRANSMISSION_TIMEOUT_NS: i64 = 2_000_000_000;
pub const MAXIMUM_RETRANSMISSION_TIMEOUT_NS: i64 = 60_000_000_000;
pub const FAST_RETRANSMISSION_ACK_THRESHOLD: i32 = 3;

#[derive(Clone, Debug)]
struct InFlightEntry {
    packet_id: u32,
    has_deadline: bool,
    retransmission_deadline_ns: i64,
    higher_packet_acknowledges: i32,
    retransmission_count: i32,
}

impl InFlightEntry {
    fn schedule_for_retransmission(&mut self, now_ns: i64) {
        self.retransmission_count += 1;
        let shift = (self.retransmission_count - 1).max(0).min(30) as u32;
        let mut interval = INITIAL_RETRANSMISSION_TIMEOUT_NS.saturating_mul(1i64 << shift);
        if interval > MAXIMUM_RETRANSMISSION_TIMEOUT_NS {
            interval = MAXIMUM_RETRANSMISSION_TIMEOUT_NS;
        }
        self.retransmission_deadline_ns = now_ns.saturating_add(interval);
        self.has_deadline = true;
    }
}

pub struct OutgoingReliableState {
    in_flight: Vec<InFlightEntry>,
    pending_acks: BTreeSet<u32>,
}

impl Default for OutgoingReliableState {
    fn default() -> Self {
        Self::new()
    }
}

impl OutgoingReliableState {
    pub fn new() -> Self {
        Self {
            in_flight: Vec::with_capacity(RELIABLE_SEND_BUFFER_SIZE),
            pending_acks: BTreeSet::new(),
        }
    }

    pub fn has_send_capacity(&self) -> bool {
        self.in_flight.len() < RELIABLE_SEND_BUFFER_SIZE
    }

    pub fn insert_in_flight(&mut self, packet_id: u32) -> bool {
        if self.in_flight.len() >= RELIABLE_SEND_BUFFER_SIZE {
            return false;
        }
        self.in_flight.push(InFlightEntry {
            packet_id,
            has_deadline: false,
            retransmission_deadline_ns: 0,
            higher_packet_acknowledges: 0,
            retransmission_count: 0,
        });
        self.in_flight.sort_by_key(|e| e.packet_id);
        true
    }

    /// Processes an incoming control/ACK packet and returns the list of
    /// packet IDs that were newly acknowledged and removed from in-flight.
    pub fn on_incoming(&mut self, opcode: u8, packet_id: u32, ack_ids: &[u32]) -> Vec<u32> {
        if opcode != OPCODE_ACK_V1 && self.pending_acks.len() < ACKNOWLEDGMENT_SET_CAPACITY {
            self.pending_acks.insert(packet_id);
        }
        let mut removed = Vec::new();
        for &ack_id in ack_ids {
            let mut idx = 0;
            while idx < self.in_flight.len() {
                if ack_id == self.in_flight[idx].packet_id {
                    removed.push(self.in_flight[idx].packet_id);
                    self.in_flight.swap_remove(idx);
                    continue;
                }
                if ack_id > self.in_flight[idx].packet_id {
                    self.in_flight[idx].higher_packet_acknowledges += 1;
                }
                idx += 1;
            }
        }
        self.in_flight.sort_by_key(|e| e.packet_id);
        removed
    }

    pub fn pending_ack_count(&self) -> usize {
        self.pending_acks.len()
    }

    pub fn take_ack_ids(&mut self, max_count: usize) -> Vec<u32> {
        if max_count == 0 || self.pending_acks.is_empty() {
            return Vec::new();
        }
        let out: Vec<u32> = self.pending_acks.iter().take(max_count).copied().collect();
        for id in &out {
            self.pending_acks.remove(id);
        }
        out
    }

    pub fn return_ack_ids(&mut self, ack_ids: &[u32]) {
        for &id in ack_ids {
            if !self.pending_acks.contains(&id)
                && self.pending_acks.len() >= ACKNOWLEDGMENT_SET_CAPACITY
            {
                return;
            }
            self.pending_acks.insert(id);
        }
    }

    pub fn has_in_flight(&self) -> bool {
        !self.in_flight.is_empty()
    }

    pub fn packets_ready_to_send(&mut self, now_ns: i64) -> Vec<u32> {
        let mut ready = Vec::new();
        for entry in &mut self.in_flight {
            if !entry.has_deadline
                || entry.retransmission_deadline_ns <= now_ns
                || entry.higher_packet_acknowledges >= FAST_RETRANSMISSION_ACK_THRESHOLD
            {
                entry.schedule_for_retransmission(now_ns);
                ready.push(entry.packet_id);
            }
        }
        ready
    }
}

pub struct IncomingReliableState {
    pending: Vec<u32>,
    buffered: HashSet<u32>,
    last_consumed_id: u32,
}

impl Default for IncomingReliableState {
    fn default() -> Self {
        Self::new()
    }
}

impl IncomingReliableState {
    pub fn new() -> Self {
        Self {
            pending: Vec::with_capacity(RELIABLE_RECEIVE_BUFFER_SIZE),
            buffered: HashSet::new(),
            last_consumed_id: 0,
        }
    }

    pub fn try_insert(&mut self, packet_id: u32) -> bool {
        if packet_id <= self.last_consumed_id {
            return false;
        }
        if self.buffered.contains(&packet_id) {
            return false;
        }
        let next_expected = self.last_consumed_id.wrapping_add(1);
        if packet_id.wrapping_sub(next_expected) >= RELIABLE_RECEIVE_BUFFER_SIZE as u32 {
            return false;
        }
        if self.pending.len() >= RELIABLE_RECEIVE_BUFFER_SIZE {
            return false;
        }
        self.pending.push(packet_id);
        self.buffered.insert(packet_id);
        true
    }

    pub fn next_ordered_sequence(&mut self) -> Vec<u32> {
        self.pending.sort_unstable();
        let mut ready = Vec::new();
        let mut retained = Vec::new();
        let mut last = self.last_consumed_id;
        for id in self.pending.drain(..) {
            let expected = last.wrapping_add(1);
            if id == expected {
                ready.push(id);
                self.buffered.remove(&id);
                last = id;
                continue;
            }
            if id > expected {
                retained.push(id);
            }
        }
        self.pending = retained;
        self.last_consumed_id = last;
        ready
    }
}
