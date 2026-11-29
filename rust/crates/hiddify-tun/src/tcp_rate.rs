pub const GO_TIME_UNIT: i64 = 4096;
pub const GO_TIMESTAMP_SHIFT: u32 = 20;

pub const DESCRIPTOR_RETRANSMITTED: u16 = 1 << 0;
pub const DESCRIPTOR_NO_SAMPLE: u16 = 1 << 1;
pub const DESCRIPTOR_SACKED: u16 = 1 << 2;
pub const DESCRIPTOR_DROPPED: u16 = 1 << 3;
pub const DESCRIPTOR_AMEND: u16 = 1 << 4;
pub const DESCRIPTOR_RETRANSMIT_OUT: u16 = 1 << 5;
pub const DESCRIPTOR_RATED: u16 = 1 << 6;
pub const DESCRIPTOR_APP_LIMITED: u16 = 1 << 7;
pub const DESCRIPTOR_TX_START: u16 = 1 << 8;
pub const DESCRIPTOR_LOST: u16 = 1 << 9;

#[inline]
pub fn stamp_micros(units: i32) -> i64 {
    (units as i64) * GO_TIME_UNIT / 1_000
}

#[inline]
pub fn stamp_after(stamp1: i32, stamp2: i32, offset1: u64, offset2: u64) -> bool {
    let delta = stamp1.wrapping_sub(stamp2);
    delta > 0 || (delta == 0 && offset1 > offset2)
}

#[inline]
pub fn pack_delivery(delivered: u32, stamp: i32) -> u64 {
    ((delivered as u64) << 32) | ((stamp as u32) as u64)
}

#[inline]
pub fn unpack_delivery(state: u64) -> (u32, i32) {
    ((state >> 32) as u32, (state as u32) as i32)
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CTcpRateSample {
    pub delivered: i64,
    pub interval_micros: i64,
    pub send_interval_micros: i64,
    pub receive_interval_micros: i64,
    pub round_trip_micros: i64,
    pub prior_delivered: u32,
    pub prior_stamp: i32,
    pub prior_in_flight: u32,
    pub acked_sacked: u32,
    pub losses: u32,
    pub last_end_offset: u64,
    pub app_limited: u8,
    pub retransmitted: u8,
    pub ack_delayed: u8,
    pub valid: u8,
    pub _pad: [u8; 4],
}

#[inline]
#[allow(clippy::too_many_arguments)]
pub fn rate_descriptor_delivered(
    desc_flags: &mut u16,
    desc_sent_at: i32,
    desc_delivered: u32,
    desc_delivered_stamp: i32,
    desc_first_sent_stamp: i32,
    desc_end_offset: u64,
    conn_first_sent_stamp: &mut i32,
    sample: &mut CTcpRateSample,
) {
    if (*desc_flags & DESCRIPTOR_RATED) == 0
        || (*desc_flags & (DESCRIPTOR_NO_SAMPLE | DESCRIPTOR_DROPPED)) != 0
    {
        return;
    }
    if sample.valid == 0
        || stamp_after(
            desc_sent_at,
            *conn_first_sent_stamp,
            desc_end_offset,
            sample.last_end_offset,
        )
    {
        sample.valid = 1;
        sample.prior_delivered = desc_delivered;
        sample.prior_stamp = desc_delivered_stamp;
        sample.app_limited = u8::from((*desc_flags & DESCRIPTOR_APP_LIMITED) != 0);
        sample.retransmitted = u8::from((*desc_flags & DESCRIPTOR_RETRANSMITTED) != 0);
        sample.last_end_offset = desc_end_offset;
        *conn_first_sent_stamp = desc_sent_at;
        sample.send_interval_micros = stamp_micros(desc_sent_at.wrapping_sub(desc_first_sent_stamp));
    }
    if (*desc_flags & DESCRIPTOR_SACKED) != 0 {
        *desc_flags &= !DESCRIPTOR_RATED;
    }
}

#[inline]
#[allow(clippy::too_many_arguments)]
pub fn rate_generate(
    sample: &mut CTcpRateSample,
    conn_delivered: u32,
    stamp: i32,
    min_rtt_us: u32,
    delivered: u32,
    lost: u32,
    sack_reneging: bool,
    rate_delivered: &mut u32,
    rate_interval_micros: &mut u32,
    rate_app_limited: &mut bool,
) {
    sample.acked_sacked = delivered;
    sample.losses = lost;
    if sample.valid == 0 || sack_reneging {
        sample.delivered = -1;
        sample.interval_micros = -1;
        return;
    }
    sample.delivered = conn_delivered.wrapping_sub(sample.prior_delivered) as i64;
    let send_micros = sample.send_interval_micros;
    let receive_micros = stamp_micros(stamp.wrapping_sub(sample.prior_stamp));
    sample.interval_micros = send_micros.max(receive_micros);
    sample.receive_interval_micros = receive_micros;
    if sample.interval_micros < min_rtt_us as i64 {
        sample.interval_micros = -1;
        return;
    }
    if sample.app_limited == 0
        || (sample.delivered as u64).saturating_mul(*rate_interval_micros as u64)
            >= (*rate_delivered as u64).saturating_mul(sample.interval_micros as u64)
    {
        *rate_delivered = sample.delivered as u32;
        *rate_interval_micros = sample.interval_micros as u32;
        *rate_app_limited = sample.app_limited != 0;
    }
}
