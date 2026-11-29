use crate::tcp_rate::{
    DESCRIPTOR_AMEND, DESCRIPTOR_LOST, DESCRIPTOR_RETRANSMITTED, DESCRIPTOR_RETRANSMIT_OUT,
    DESCRIPTOR_SACKED,
};

pub const RTO_FLOOR_MICROS: i32 = 300_000;
pub const RTO_MAX_MICROS: i32 = 60_000_000;
pub const RTO_GRANULARITY_MICROS: i32 = 1_000;

/// Exact 24-byte C-compatible layout matching Go `goSentDescriptor`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SentDescriptor {
    pub end_offset: u64,
    pub sent_at: i32,
    pub delivered_stamp: i32,
    pub first_sent_stamp: i32,
    pub delivered: u32,
    pub flags: u16,
    pub _pad: [u8; 2],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlightSummary {
    pub packets_out: u32,
    pub sacked_out: u32,
    pub lost_out: u32,
    pub retransmit_out: u32,
    pub retransmitted: u32,
}

#[inline]
pub fn summarize_flight(entries: &[SentDescriptor], sack_permitted: bool, reno_sacked: u32) -> FlightSummary {
    let mut out = FlightSummary::default();
    for d in entries {
        if (d.flags & DESCRIPTOR_RETRANSMITTED) != 0 {
            out.retransmitted += 1;
        }
        if (d.flags & DESCRIPTOR_SACKED) != 0 {
            out.sacked_out += 1;
            continue;
        }
        if (d.flags & DESCRIPTOR_LOST) != 0 {
            out.lost_out += 1;
        }
        if (d.flags & DESCRIPTOR_RETRANSMIT_OUT) != 0 {
            out.retransmit_out += 1;
        }
    }
    if !sack_permitted {
        out.sacked_out = reno_sacked;
    }
    out
}

/// Applies an `amend` range flag update on sorted scoreboard entries (`stack_go_ring.go:amend`).
#[inline]
pub fn scoreboard_amend(entries: &mut [SentDescriptor], start: u64, end: u64, flags: u16) {
    let first = entries.partition_point(|d| d.end_offset <= start);
    for d in &mut entries[first..] {
        if d.end_offset > end {
            break;
        }
        d.flags |= flags;
    }
}

/// Computes Jacobson/Karels SRTT, RTTVAR, and bounded RTO (mirrors `ackUpdateRoundTrip`).
#[inline]
pub fn update_rtt_rto(
    sequence_rtt_us: i64,
    smoothed_rtt: &mut i32,
    rtt_var: &mut i32,
    rto: &mut i32,
) {
    if sequence_rtt_us < 0 {
        return;
    }
    let measured = sequence_rtt_us.min(RTO_MAX_MICROS as i64) as i32;
    if *smoothed_rtt == 0 {
        *smoothed_rtt = measured;
        *rtt_var = measured / 2;
    } else {
        let mut diff = measured - *smoothed_rtt;
        if diff < 0 {
            diff = -diff;
        }
        *rtt_var += (diff - *rtt_var) / 4;
        *smoothed_rtt += (measured - *smoothed_rtt) / 8;
    }
    let deviation = (4 * (*rtt_var)).max(RTO_GRANULARITY_MICROS);
    *rto = (*smoothed_rtt + deviation).clamp(RTO_FLOOR_MICROS, RTO_MAX_MICROS);
}

/// Rust-backed scoreboard ring for a `GoConn` (`goScoreboard` replacement).
#[derive(Default)]
pub struct ScoreboardCore {
    pub entries: Vec<SentDescriptor>,
}

impl ScoreboardCore {
    pub fn new() -> Self {
        Self {
            entries: Vec::with_capacity(16),
        }
    }

    pub fn push(&mut self, entry: SentDescriptor) {
        self.entries.push(entry);
    }

    pub fn drain_entry(&mut self, entry: SentDescriptor, unacked: u64) {
        if (entry.flags & DESCRIPTOR_AMEND) != 0 {
            let start = entry.end_offset.wrapping_sub(entry.sent_at as u64);
            scoreboard_amend(
                &mut self.entries,
                start,
                entry.end_offset,
                entry.flags & !DESCRIPTOR_AMEND,
            );
        } else if entry.end_offset > unacked {
            self.entries.push(entry);
        }
    }

    pub fn advance(&mut self, acked: u64) -> usize {
        let dropped = self.entries.partition_point(|d| d.end_offset <= acked);
        if dropped > 0 {
            self.entries.drain(..dropped);
        }
        dropped
    }

    pub fn split(&mut self, index: usize, offset: u64) {
        if index >= self.entries.len() || self.entries[index].end_offset == offset {
            return;
        }
        let copy = self.entries[index];
        self.entries.insert(index + 1, copy);
        self.entries[index].end_offset = offset;
    }

    pub fn trim(&mut self) {
        if self.entries.is_empty() && self.entries.capacity() > 16 {
            self.entries = Vec::new();
        }
    }
}
