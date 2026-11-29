use getrandom::getrandom;

// =========================================================================
// 1. Linux lib/win_minmax.c
// =========================================================================

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MinMaxSample {
    pub time: u32,
    pub value: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MinMax {
    pub samples: [MinMaxSample; 3],
}

impl MinMax {
    #[inline]
    pub fn get(&self) -> u32 {
        self.samples[0].value
    }

    #[inline]
    pub fn reset(&mut self, time: u32, value: u32) -> u32 {
        let s = MinMaxSample { time, value };
        self.samples = [s, s, s];
        value
    }

    fn subwindow_update(&mut self, window: u32, sample: MinMaxSample) -> u32 {
        let dt = sample.time.wrapping_sub(self.samples[0].time);
        if dt > window {
            self.samples[0] = self.samples[1];
            self.samples[1] = self.samples[2];
            self.samples[2] = sample;
            if sample.time.wrapping_sub(self.samples[0].time) > window {
                self.samples[0] = self.samples[1];
                self.samples[1] = self.samples[2];
                self.samples[2] = sample;
            }
        } else if self.samples[1].time == self.samples[0].time && dt > window / 4 {
            self.samples[2] = sample;
            self.samples[1] = sample;
        } else if self.samples[2].time == self.samples[1].time && dt > window / 2 {
            self.samples[2] = sample;
        }
        self.samples[0].value
    }

    pub fn running_max(&mut self, window: u32, time: u32, value: u32) -> u32 {
        let sample = MinMaxSample { time, value };
        if value >= self.samples[0].value || time.wrapping_sub(self.samples[2].time) > window {
            return self.reset(time, value);
        }
        if value >= self.samples[1].value {
            self.samples[2] = sample;
            self.samples[1] = sample;
        } else if value >= self.samples[2].value {
            self.samples[2] = sample;
        }
        self.subwindow_update(window, sample)
    }

    pub fn running_min(&mut self, window: u32, time: u32, value: u32) -> u32 {
        let sample = MinMaxSample { time, value };
        if value <= self.samples[0].value || time.wrapping_sub(self.samples[2].time) > window {
            return self.reset(time, value);
        }
        if value <= self.samples[1].value {
            self.samples[2] = sample;
            self.samples[1] = sample;
        } else if value <= self.samples[2].value {
            self.samples[2] = sample;
        }
        self.subwindow_update(window, sample)
    }
}

// =========================================================================
// 2. TCP CUBIC (net/ipv4/tcp_cubic.c with HZ = 1000)
// =========================================================================

pub const CUBIC_BETA_SCALE: u32 = 1024;
pub const CUBIC_HZ: u32 = 10;
pub const CUBIC_BETA: u32 = 717;
pub const CUBIC_SCALE: u64 = 41;
pub const CUBIC_HYSTART_ACK_TRAIN: u32 = 1;
pub const CUBIC_HYSTART_DELAY: u32 = 2;
pub const CUBIC_HYSTART_DETECT: u32 = CUBIC_HYSTART_ACK_TRAIN | CUBIC_HYSTART_DELAY;
pub const CUBIC_HYSTART_MIN_SAMPLES: u8 = 8;
pub const CUBIC_HYSTART_DELAY_MIN: u32 = 4000;
pub const CUBIC_HYSTART_DELAY_MAX: u32 = 16000;
pub const CUBIC_HYSTART_LOW_WINDOW: u32 = 16;
pub const CUBIC_HYSTART_ACK_DELTA: i64 = 2000;
pub const CUBIC_JIFFIES_PER_SEC: u32 = 1000;
pub const CUBIC_UPDATE_INTERVAL: i32 = (CUBIC_JIFFIES_PER_SEC / 32) as i32;

const CUBIC_BETA_SCALE_FACTOR: u32 = 8 * (CUBIC_BETA_SCALE + CUBIC_BETA) / 3 / (CUBIC_BETA_SCALE - CUBIC_BETA);
const CUBIC_RTT_SCALE: u64 = CUBIC_SCALE * 10;
const CUBIC_FACTOR: u64 = (1u64 << (10 + 3 * CUBIC_HZ)) / (CUBIC_SCALE * 10);

const CUBIC_ROOT_TABLE: [u8; 64] = [
    0, 54, 54, 54, 118, 118, 118, 118, 123, 129, 134, 138, 143, 147, 151, 156, 157, 161, 164, 168,
    170, 173, 176, 179, 181, 185, 187, 190, 192, 194, 197, 199, 200, 202, 204, 206, 209, 211, 213,
    215, 217, 219, 221, 222, 224, 225, 227, 229, 231, 232, 234, 236, 237, 239, 240, 242, 244, 245,
    246, 248, 250, 251, 252, 254,
];

pub fn cubic_root(a: u64) -> u32 {
    let b = 64 - a.leading_zeros();
    if b < 7 {
        return ((CUBIC_ROOT_TABLE[a as usize] as u32) + 35) >> 6;
    }
    let b = ((b * 84) >> 8) - 1;
    let shift = (a >> (b * 3)) as usize;
    let mut x = (((CUBIC_ROOT_TABLE[shift] as u32) + 10) << b) >> 6;
    x = 2 * x + (a / ((x as u64) * ((x - 1) as u64))) as u32;
    (x * 341) >> 10
}

#[derive(Clone, Debug, Default)]
pub struct CubicState {
    pub count: u32,
    pub last_max_window: u32,
    pub last_window: u32,
    pub last_time: u32,
    pub origin_point: u32,
    pub time_to_origin: u32,
    pub min_delay: u32,
    pub epoch_start: u32,
    pub ack_count: u32,
    pub reno_window: u32,
    pub sample_count: u8,
    pub found: bool,
    pub round_start: i64,
    pub end_offset: u64,
    pub last_ack: i64,
    pub current_rtt: u32,
}

impl CubicState {
    pub fn new(now_ns: i64, sent_tail: u64) -> Self {
        let mut s = Self::default();
        s.reset();
        s.hystart_reset(now_ns, sent_tail);
        s
    }

    pub fn reset(&mut self) {
        self.count = 0;
        self.last_max_window = 0;
        self.last_window = 0;
        self.last_time = 0;
        self.origin_point = 0;
        self.time_to_origin = 0;
        self.min_delay = 0;
        self.epoch_start = 0;
        self.ack_count = 0;
        self.reno_window = 0;
        self.found = false;
    }

    pub fn hystart_reset(&mut self, now_ns: i64, sent_tail: u64) {
        let now_us = now_ns / 1000;
        self.round_start = now_us;
        self.last_ack = now_us;
        self.end_offset = sent_tail;
        self.current_rtt = u32::MAX;
        self.sample_count = 0;
    }

    fn jiffies(now_ns: i64) -> u32 {
        ((now_ns / 1_000_000) as u32).wrapping_add(1)
    }

    pub fn tx_start(&mut self, now_ns: i64, idle_nanos: i64) {
        let delta = idle_nanos / 1_000_000;
        if self.epoch_start != 0 && delta > 0 {
            let now = Self::jiffies(now_ns);
            self.epoch_start = self.epoch_start.wrapping_add(delta as u32);
            if (self.epoch_start.wrapping_sub(now) as i32) > 0 {
                self.epoch_start = now;
            }
        }
    }

    pub fn update(&mut self, now_ns: i64, window: u32, acked: u32) -> u32 {
        let now = Self::jiffies(now_ns);
        self.ack_count = self.ack_count.wrapping_add(acked);
        if self.last_window == window
            && (now.wrapping_sub(self.last_time) as i32) <= CUBIC_UPDATE_INTERVAL
        {
            return self.count;
        }
        if self.epoch_start == 0 || now != self.last_time {
            self.last_window = window;
            self.last_time = now;
            if self.epoch_start == 0 {
                self.epoch_start = now;
                self.ack_count = acked;
                self.reno_window = window;
                if self.last_max_window <= window {
                    self.time_to_origin = 0;
                    self.origin_point = window;
                } else {
                    self.time_to_origin =
                        cubic_root(CUBIC_FACTOR * ((self.last_max_window - window) as u64));
                    self.origin_point = self.last_max_window;
                }
            }
            let mut t = (now.wrapping_sub(self.epoch_start)) as u64;
            t += ((self.min_delay as u64) + 999) / 1000;
            t <<= CUBIC_HZ;
            t /= CUBIC_JIFFIES_PER_SEC as u64;
            let offset = if t < self.time_to_origin as u64 {
                (self.time_to_origin as u64) - t
            } else {
                t - (self.time_to_origin as u64)
            };
            let delta = ((CUBIC_RTT_SCALE * offset * offset * offset) >> (10 + 3 * CUBIC_HZ)) as u32;
            let target = if t < self.time_to_origin as u64 {
                self.origin_point.wrapping_sub(delta)
            } else {
                self.origin_point.wrapping_add(delta)
            };
            if target > window {
                self.count = window / (target - window);
            } else {
                self.count = 100 * window;
            }
            if self.last_max_window == 0 && self.count > 20 {
                self.count = 20;
            }
        }
        let friendly_delta = (window.wrapping_mul(CUBIC_BETA_SCALE_FACTOR)) >> 3;
        while self.ack_count > friendly_delta {
            self.ack_count -= friendly_delta;
            self.reno_window = self.reno_window.wrapping_add(1);
        }
        if self.reno_window > window {
            let max_count = window / (self.reno_window - window);
            if self.count > max_count {
                self.count = max_count;
            }
        }
        self.count = self.count.max(2);
        self.count
    }

    pub fn ssthresh(&mut self, window: u32) -> u32 {
        self.epoch_start = 0;
        if window < self.last_max_window {
            self.last_max_window =
                (window * (CUBIC_BETA_SCALE + CUBIC_BETA)) / (2 * CUBIC_BETA_SCALE);
        } else {
            self.last_max_window = window;
        }
        ((window * CUBIC_BETA) / CUBIC_BETA_SCALE).max(2)
    }

    pub fn set_state(&mut self, new_state: u8, now_ns: i64, sent_tail: u64) {
        if new_state == CONGESTION_LOSS {
            self.reset();
            self.hystart_reset(now_ns, sent_tail);
        }
    }

    /// Returns `Some(new_ssthresh)` if HyStart triggered.
    #[allow(clippy::too_many_arguments)]
    pub fn packets_acked(
        &mut self,
        now_ns: i64,
        rtt_micros: i64,
        send_unacked: u64,
        sent_tail: u64,
        cwnd: u32,
        in_slow_start: bool,
        pacing_enabled: bool,
        ack_delay_us: u32,
    ) -> Option<u32> {
        if rtt_micros < 0 {
            return None;
        }
        if self.epoch_start != 0
            && (Self::jiffies(now_ns).wrapping_sub(self.epoch_start) as i32)
                < CUBIC_JIFFIES_PER_SEC as i32
        {
            return None;
        }
        let delay = rtt_micros.max(1) as u32;
        if self.min_delay == 0 || self.min_delay > delay {
            self.min_delay = delay;
        }
        if self.found || !in_slow_start {
            return None;
        }
        if send_unacked > self.end_offset {
            self.hystart_reset(now_ns, sent_tail);
        }
        if cwnd < CUBIC_HYSTART_LOW_WINDOW {
            return None;
        }
        let mut new_ssthresh = None;
        if (CUBIC_HYSTART_DETECT & CUBIC_HYSTART_ACK_TRAIN) != 0 {
            let now_us = now_ns / 1000;
            if now_us - self.last_ack <= CUBIC_HYSTART_ACK_DELTA {
                self.last_ack = now_us;
                let mut threshold = (self.min_delay as i64) + (ack_delay_us as i64);
                if !pacing_enabled {
                    threshold >>= 1;
                }
                if now_us - self.round_start > threshold {
                    self.found = true;
                    new_ssthresh = Some(cwnd);
                }
            }
        }
        if (CUBIC_HYSTART_DETECT & CUBIC_HYSTART_DELAY) != 0 {
            if self.current_rtt > delay {
                self.current_rtt = delay;
            }
            if self.sample_count < CUBIC_HYSTART_MIN_SAMPLES {
                self.sample_count += 1;
            } else {
                let clamp = (self.min_delay >> 3)
                    .max(CUBIC_HYSTART_DELAY_MIN)
                    .min(CUBIC_HYSTART_DELAY_MAX);
                if self.current_rtt > self.min_delay.saturating_add(clamp) {
                    self.found = true;
                    new_ssthresh = Some(cwnd);
                }
            }
        }
        new_ssthresh
    }
}

// =========================================================================
// 3. TCP BBRv1 (net/ipv4/tcp_bbr.c with HZ = 1000)
// =========================================================================

pub const CONGESTION_OPEN: u8 = 0;
pub const CONGESTION_DISORDER: u8 = 1;
pub const CONGESTION_CWR: u8 = 2;
pub const CONGESTION_RECOVERY: u8 = 3;
pub const CONGESTION_LOSS: u8 = 4;

pub const INITIAL_WINDOW: u32 = 10;
pub const INFINITE_SSTHRESH: u32 = 0x7fff_ffff;
pub const PACING_SHIFT: u32 = 10;
pub const HEADER_SCRATCH_SIZE: usize = 128;

pub const BBR_BW_SCALE: u32 = 24;
pub const BBR_BW_UNIT: u64 = 1u64 << BBR_BW_SCALE;
pub const BBR_SCALE: u32 = 8;
pub const BBR_UNIT: u32 = 1u32 << BBR_SCALE;
pub const BBR_CYCLE_LENGTH: usize = 8;

pub const BBR_MODE_STARTUP: u8 = 0;
pub const BBR_MODE_DRAIN: u8 = 1;
pub const BBR_MODE_PROBE_BW: u8 = 2;
pub const BBR_MODE_PROBE_RTT: u8 = 3;

const BBR_BW_ROUNDS: u32 = (BBR_CYCLE_LENGTH as u32) + 2;
const BBR_MIN_RTT_WINDOW_MS: u32 = 10_000;
const BBR_PROBE_RTT_MODE_MS: u32 = 200;
const BBR_MIN_TSO_RATE: u64 = 1_200_000;
const BBR_PACING_MARGIN_PCT: u64 = 1;
const BBR_HIGH_GAIN: u32 = BBR_UNIT * 2885 / 1000 + 1;
const BBR_DRAIN_GAIN: u32 = BBR_UNIT * 1000 / 2885;
const BBR_WINDOW_GAIN: u32 = BBR_UNIT * 2;
const BBR_CYCLE_RANDOM: u32 = 7;
const BBR_WINDOW_MIN_TARGET: u32 = 4;
const BBR_FULL_BW_THRESH: u64 = (BBR_UNIT as u64) * 5 / 4;
const BBR_FULL_BW_COUNT: u32 = 3;
const BBR_LT_MIN_ROUNDS: u32 = 4;
const BBR_LT_LOSS_THRESH: u64 = 50;
const BBR_LT_BW_RATIO: u64 = (BBR_UNIT as u64) / 8;
const BBR_LT_BW_DIFF: u64 = 4000 / 8;
const BBR_LT_MAX_ROUNDS: u32 = 48;
const BBR_EXTRA_ACKED_GAIN: u32 = BBR_UNIT;
const BBR_EXTRA_ACKED_WINDOW_ROUNDS: u32 = 5;
const BBR_ACK_EPOCH_RESET_THRESH: u32 = 1 << 20;
const BBR_EXTRA_ACKED_MAX_MICROS: u64 = 100_000;

const BBR_PACING_GAINS: [u32; BBR_CYCLE_LENGTH] = [
    BBR_UNIT * 5 / 4,
    BBR_UNIT * 3 / 4,
    BBR_UNIT,
    BBR_UNIT,
    BBR_UNIT,
    BBR_UNIT,
    BBR_UNIT,
    BBR_UNIT,
];

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct BbrConnCtx {
    pub now_ns: i64,
    pub delivered_time_ns: i64,
    pub pacing_stamp_ns: i64,
    pub pacing_rate: u64,
    pub effective_mss: u32,
    pub smoothed_rtt_us: i64,
    pub cwnd: u32,
    pub cwnd_clamp: u32,
    pub ssthresh: u32,
    pub delivered: u32,
    pub lost: u32,
    pub in_flight: u32,
    pub app_limited: u32,
    pub ca_state: u8,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct BbrRateSample {
    pub prior_delivered: u32,
    pub delivered: i64,
    pub interval_us: i64,
    pub rtt_us: i64,
    pub losses: u32,
    pub acked_sacked: u32,
    pub prior_in_flight: u32,
    pub app_limited: u8,
    pub ack_delayed: u8,
}

#[derive(Clone, Debug, Default)]
pub struct BbrState {
    pub min_rtt_us: u32,
    pub min_rtt_stamp: u32,
    pub probe_rtt_done: u32,
    pub bandwidth: MinMax,
    pub rtt_count: u32,
    pub next_round_delivered: u32,
    pub cycle_stamp: i64,
    pub mode: u8,
    pub prev_ca_state: u8,
    pub packet_conservation: bool,
    pub round_start: bool,
    pub idle_restart: bool,
    pub probe_rtt_round_done: bool,
    pub lt_sampling: bool,
    pub lt_rounds: u32,
    pub lt_use_bw: bool,
    pub lt_bw: u32,
    pub lt_last_delivered: u32,
    pub lt_last_stamp: i64,
    pub lt_last_lost: u32,
    pub pacing_gain: u32,
    pub window_gain: u32,
    pub full_bw_reached: bool,
    pub full_bw_count: u32,
    pub cycle_index: u32,
    pub seen_rtt: bool,
    pub prior_window: u32,
    pub full_bw: u32,
    pub ack_epoch_stamp: i64,
    pub extra_acked: [u32; 2],
    pub ack_epoch_acked: u32,
    pub extra_acked_window_rounds: u32,
    pub extra_acked_window_index: usize,
}

fn rand_u32_n(n: u32) -> u32 {
    let mut b = [0u8; 4];
    let _ = getrandom(&mut b);
    u32::from_le_bytes(b) % n
}

#[inline]
fn bbr_jiffies(now_ns: i64) -> u32 {
    (now_ns / 1_000_000) as u32
}

#[inline]
fn bbr_after(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

#[inline]
fn clamp_cwnd(window: u32, clamp: u32) -> u32 {
    window.max(1).min(clamp)
}

impl BbrState {
    pub fn init(ctx: &mut BbrConnCtx, initial_min_rtt_us: u32) -> Self {
        let mut s = Self {
            next_round_delivered: ctx.delivered,
            prev_ca_state: CONGESTION_OPEN,
            min_rtt_us: initial_min_rtt_us,
            min_rtt_stamp: bbr_jiffies(ctx.now_ns),
            mode: BBR_MODE_STARTUP,
            ack_epoch_stamp: ctx.now_ns,
            ..Default::default()
        };
        ctx.ssthresh = INFINITE_SSTHRESH;
        s.bandwidth.reset(s.rtt_count, 0);
        s.init_pacing_rate_from_rtt(ctx);
        s.reset_lt_sampling(ctx);
        s
    }

    fn current_bw(&self) -> u32 {
        if self.lt_use_bw {
            self.lt_bw
        } else {
            self.bandwidth.get()
        }
    }

    fn extra_acked_max(&self) -> u32 {
        self.extra_acked[0].max(self.extra_acked[1])
    }

    fn rate_bytes_per_sec(mss: u32, rate: u64, gain: u32) -> u64 {
        let mut r = (rate as u128) * (mss as u128);
        r *= gain as u128;
        r >>= BBR_SCALE;
        r *= (1_000_000u128 / 100) * ((100 - BBR_PACING_MARGIN_PCT) as u128);
        (r >> BBR_BW_SCALE) as u64
    }

    fn init_pacing_rate_from_rtt(&mut self, ctx: &mut BbrConnCtx) {
        let rtt = if ctx.smoothed_rtt_us > 0 {
            self.seen_rtt = true;
            ctx.smoothed_rtt_us.max(1) as u64
        } else {
            1000
        };
        let bw = (ctx.cwnd as u64) * BBR_BW_UNIT / rtt;
        ctx.pacing_rate = Self::rate_bytes_per_sec(ctx.effective_mss, bw, BBR_HIGH_GAIN);
    }

    fn set_pacing_rate(&mut self, ctx: &mut BbrConnCtx, bw: u32, gain: u32) {
        let rate = Self::rate_bytes_per_sec(ctx.effective_mss, bw as u64, gain);
        if !self.seen_rtt && ctx.smoothed_rtt_us > 0 {
            self.init_pacing_rate_from_rtt(ctx);
        }
        if self.full_bw_reached || rate > ctx.pacing_rate {
            ctx.pacing_rate = rate;
        }
    }

    pub fn min_tso_segments(pacing_rate: u64) -> u32 {
        if pacing_rate < (BBR_MIN_TSO_RATE >> 3) {
            1
        } else {
            2
        }
    }

    fn tso_segments_goal(ctx: &BbrConnCtx) -> u32 {
        let bytes = (ctx.pacing_rate >> PACING_SHIFT).min((0xffff - 1 - HEADER_SCRATCH_SIZE) as u64);
        let mss = ctx.effective_mss.max(1) as u64;
        let segs = ((bytes / mss) as u32).max(Self::min_tso_segments(ctx.pacing_rate));
        segs.min(0x7f)
    }

    fn save_window(&mut self, ctx: &BbrConnCtx) {
        if self.prev_ca_state < CONGESTION_RECOVERY && self.mode != BBR_MODE_PROBE_RTT {
            self.prior_window = ctx.cwnd;
        } else {
            self.prior_window = self.prior_window.max(ctx.cwnd);
        }
    }

    pub fn tx_start(&mut self, ctx: &mut BbrConnCtx) {
        if ctx.app_limited != 0 {
            self.idle_restart = true;
            self.ack_epoch_stamp = ctx.now_ns;
            self.ack_epoch_acked = 0;
            match self.mode {
                BBR_MODE_PROBE_BW => {
                    let bw = self.current_bw();
                    self.set_pacing_rate(ctx, bw, BBR_UNIT);
                }
                BBR_MODE_PROBE_RTT => {
                    self.check_probe_rtt_done(ctx);
                }
                _ => {}
            }
        }
    }

    fn bdp(&self, bw: u32, gain: u32) -> u32 {
        if self.min_rtt_us == u32::MAX {
            return INITIAL_WINDOW;
        }
        let w = (bw as u128) * (self.min_rtt_us as u128);
        ((((w * (gain as u128)) >> BBR_SCALE) + (BBR_BW_UNIT as u128) - 1) / (BBR_BW_UNIT as u128))
            as u32
    }

    fn quantization_budget(&self, ctx: &BbrConnCtx, mut window: u32) -> u32 {
        window = window.saturating_add(3 * Self::tso_segments_goal(ctx));
        window = (window + 1) & !1;
        if self.mode == BBR_MODE_PROBE_BW && self.cycle_index == 0 {
            window = window.saturating_add(2);
        }
        window
    }

    fn inflight(&self, ctx: &BbrConnCtx, bw: u32, gain: u32) -> u32 {
        self.quantization_budget(ctx, self.bdp(bw, gain))
    }

    fn packets_in_net_at_departure(&self, ctx: &BbrConnCtx, inflight_now: u32) -> u32 {
        let departure = ctx.pacing_stamp_ns.max(ctx.now_ns);
        let interval_us = ((departure - ctx.now_ns) as u64) / 1000;
        let interval_delivered =
            (((self.current_bw() as u128) * (interval_us as u128)) >> BBR_BW_SCALE) as u32;
        let mut inflight_at_dep = inflight_now;
        if self.pacing_gain > BBR_UNIT {
            inflight_at_dep = inflight_at_dep.saturating_add(Self::tso_segments_goal(ctx));
        }
        inflight_at_dep.saturating_sub(interval_delivered)
    }

    fn ack_aggregation_window(&self) -> u32 {
        if BBR_EXTRA_ACKED_GAIN == 0 || !self.full_bw_reached {
            return 0;
        }
        let max_agg = (((self.current_bw() as u128) * (BBR_EXTRA_ACKED_MAX_MICROS as u128))
            / (BBR_BW_UNIT as u128)) as u32;
        let agg = ((BBR_EXTRA_ACKED_GAIN as u64 * self.extra_acked_max() as u64) >> BBR_SCALE) as u32;
        agg.min(max_agg)
    }

    fn set_window_recover_or_restore(
        &mut self,
        ctx: &BbrConnCtx,
        sample: &BbrRateSample,
        acked: u32,
    ) -> (u32, bool) {
        let prev = self.prev_ca_state;
        let state = ctx.ca_state;
        let mut window = ctx.cwnd;
        let in_flight = ctx.in_flight;
        if sample.losses > 0 {
            window = ((window as i64) - (sample.losses as i64)).max(1) as u32;
        }
        if state == CONGESTION_RECOVERY && prev != CONGESTION_RECOVERY {
            self.packet_conservation = true;
            self.next_round_delivered = ctx.delivered;
            window = in_flight.saturating_add(acked);
        } else if prev >= CONGESTION_RECOVERY && state < CONGESTION_RECOVERY {
            window = window.max(self.prior_window);
            self.packet_conservation = false;
        }
        self.prev_ca_state = state;
        if self.packet_conservation {
            return (window.max(in_flight.saturating_add(acked)), true);
        }
        (window, false)
    }

    fn set_window(
        &mut self,
        ctx: &mut BbrConnCtx,
        sample: &BbrRateSample,
        acked: u32,
        bw: u32,
        gain: u32,
    ) {
        let mut window = ctx.cwnd;
        if acked != 0 {
            let (w, conserving) = self.set_window_recover_or_restore(ctx, sample, acked);
            window = w;
            if !conserving {
                let mut target = self.bdp(bw, gain);
                target = target.saturating_add(self.ack_aggregation_window());
                target = self.quantization_budget(ctx, target);
                if self.full_bw_reached {
                    window = window.saturating_add(acked).min(target);
                } else if window < target || ctx.delivered < INITIAL_WINDOW {
                    window = window.saturating_add(acked);
                }
                window = window.max(BBR_WINDOW_MIN_TARGET);
            }
        }
        ctx.cwnd = clamp_cwnd(window, ctx.cwnd_clamp);
        if self.mode == BBR_MODE_PROBE_RTT {
            ctx.cwnd = clamp_cwnd(ctx.cwnd.min(BBR_WINDOW_MIN_TARGET), ctx.cwnd_clamp);
        }
    }

    fn is_next_cycle_phase(&self, ctx: &BbrConnCtx, sample: &BbrRateSample) -> bool {
        let full_length =
            ctx.delivered_time_ns - self.cycle_stamp > (self.min_rtt_us as i64) * 1000;
        if self.pacing_gain == BBR_UNIT {
            return full_length;
        }
        let inflight = self.packets_in_net_at_departure(ctx, sample.prior_in_flight);
        let bw = self.bandwidth.get();
        if self.pacing_gain > BBR_UNIT {
            return full_length
                && (sample.losses > 0 || inflight >= self.inflight(ctx, bw, self.pacing_gain));
        }
        full_length || inflight <= self.inflight(ctx, bw, BBR_UNIT)
    }

    fn advance_cycle_phase(&mut self, ctx: &BbrConnCtx) {
        self.cycle_index = (self.cycle_index + 1) & ((BBR_CYCLE_LENGTH as u32) - 1);
        self.cycle_stamp = ctx.delivered_time_ns;
    }

    fn update_cycle_phase(&mut self, ctx: &BbrConnCtx, sample: &BbrRateSample) {
        if self.mode == BBR_MODE_PROBE_BW && self.is_next_cycle_phase(ctx, sample) {
            self.advance_cycle_phase(ctx);
        }
    }

    fn reset_probe_bw_mode(&mut self, ctx: &BbrConnCtx) {
        self.mode = BBR_MODE_PROBE_BW;
        self.cycle_index = (BBR_CYCLE_LENGTH as u32) - 1 - rand_u32_n(BBR_CYCLE_RANDOM);
        self.advance_cycle_phase(ctx);
    }

    fn reset_mode(&mut self, ctx: &BbrConnCtx) {
        if !self.full_bw_reached {
            self.mode = BBR_MODE_STARTUP;
        } else {
            self.reset_probe_bw_mode(ctx);
        }
    }

    fn reset_lt_interval(&mut self, ctx: &BbrConnCtx) {
        self.lt_last_stamp = ctx.delivered_time_ns;
        self.lt_last_delivered = ctx.delivered;
        self.lt_last_lost = ctx.lost;
        self.lt_rounds = 0;
    }

    fn reset_lt_sampling(&mut self, ctx: &BbrConnCtx) {
        self.lt_bw = 0;
        self.lt_use_bw = false;
        self.lt_sampling = false;
        self.reset_lt_interval(ctx);
    }

    fn lt_interval_done(&mut self, ctx: &BbrConnCtx, bw: u32) {
        if self.lt_bw != 0 {
            let diff = bw.abs_diff(self.lt_bw);
            if (diff as u64) * (BBR_UNIT as u64) <= BBR_LT_BW_RATIO * (self.lt_bw as u64)
                || Self::rate_bytes_per_sec(ctx.effective_mss, diff as u64, BBR_UNIT)
                    <= BBR_LT_BW_DIFF
            {
                self.lt_bw = (bw.wrapping_add(self.lt_bw)) >> 1;
                self.lt_use_bw = true;
                self.pacing_gain = BBR_UNIT;
                self.lt_rounds = 0;
                return;
            }
        }
        self.lt_bw = bw;
        self.reset_lt_interval(ctx);
    }

    fn lt_sample(&mut self, ctx: &BbrConnCtx, sample: &BbrRateSample) {
        if self.lt_use_bw {
            if self.mode == BBR_MODE_PROBE_BW && self.round_start {
                self.lt_rounds += 1;
                if self.lt_rounds >= BBR_LT_MAX_ROUNDS {
                    self.reset_lt_sampling(ctx);
                    self.reset_probe_bw_mode(ctx);
                }
            }
            return;
        }
        if !self.lt_sampling {
            if sample.losses == 0 {
                return;
            }
            self.reset_lt_interval(ctx);
            self.lt_sampling = true;
        }
        if sample.app_limited != 0 {
            self.reset_lt_sampling(ctx);
            return;
        }
        if self.round_start {
            self.lt_rounds += 1;
        }
        if self.lt_rounds < BBR_LT_MIN_ROUNDS {
            return;
        }
        if self.lt_rounds > 4 * BBR_LT_MIN_ROUNDS {
            self.reset_lt_sampling(ctx);
            return;
        }
        if sample.losses == 0 {
            return;
        }
        let lost = ctx.lost.wrapping_sub(self.lt_last_lost);
        let delivered = ctx.delivered.wrapping_sub(self.lt_last_delivered);
        if delivered == 0 || ((lost as u64) << BBR_SCALE) < BBR_LT_LOSS_THRESH * (delivered as u64) {
            return;
        }
        let t = (ctx.delivered_time_ns - self.lt_last_stamp) / 1_000_000;
        if t < 1 {
            return;
        }
        if t >= (u32::MAX as i64) / 1000 {
            self.reset_lt_sampling(ctx);
            return;
        }
        let bw = ((delivered as u128) * (BBR_BW_UNIT as u128) / ((t as u128) * 1000)) as u32;
        self.lt_interval_done(ctx, bw);
    }

    fn update_bandwidth(&mut self, ctx: &BbrConnCtx, sample: &BbrRateSample) {
        self.round_start = false;
        if sample.delivered < 0 || sample.interval_us <= 0 {
            return;
        }
        if (sample.prior_delivered.wrapping_sub(self.next_round_delivered) as i32) >= 0 {
            self.next_round_delivered = ctx.delivered;
            self.rtt_count = self.rtt_count.wrapping_add(1);
            self.round_start = true;
            self.packet_conservation = false;
        }
        self.lt_sample(ctx, sample);
        let bw = ((sample.delivered as u128) * (BBR_BW_UNIT as u128) / (sample.interval_us as u128))
            as u64;
        if sample.app_limited == 0 || bw >= self.bandwidth.get() as u64 {
            self.bandwidth
                .running_max(BBR_BW_ROUNDS, self.rtt_count, bw.min(u32::MAX as u64) as u32);
        }
    }

    fn update_ack_aggregation(&mut self, ctx: &BbrConnCtx, sample: &BbrRateSample) {
        if BBR_EXTRA_ACKED_GAIN == 0
            || sample.acked_sacked == 0
            || sample.delivered < 0
            || sample.interval_us <= 0
        {
            return;
        }
        if self.round_start {
            self.extra_acked_window_rounds = (self.extra_acked_window_rounds + 1).min(0x1f);
            if self.extra_acked_window_rounds >= BBR_EXTRA_ACKED_WINDOW_ROUNDS {
                self.extra_acked_window_rounds = 0;
                self.extra_acked_window_index = 1 - self.extra_acked_window_index;
                self.extra_acked[self.extra_acked_window_index] = 0;
            }
        }
        let epoch_us = ((ctx.delivered_time_ns - self.ack_epoch_stamp) / 1000).max(0) as u128;
        let prod = (self.current_bw() as u128) * epoch_us;
        let mut expected_acked = BBR_ACK_EPOCH_RESET_THRESH;
        if prod < (BBR_ACK_EPOCH_RESET_THRESH as u128) * (BBR_BW_UNIT as u128) {
            expected_acked = (prod / (BBR_BW_UNIT as u128)) as u32;
        }
        if self.ack_epoch_acked <= expected_acked
            || self.ack_epoch_acked.saturating_add(sample.acked_sacked) >= BBR_ACK_EPOCH_RESET_THRESH
        {
            self.ack_epoch_acked = 0;
            self.ack_epoch_stamp = ctx.delivered_time_ns;
            expected_acked = 0;
        }
        self.ack_epoch_acked = self
            .ack_epoch_acked
            .saturating_add(sample.acked_sacked)
            .min(0x000f_ffff);
        let extra = self
            .ack_epoch_acked
            .saturating_sub(expected_acked)
            .min(ctx.cwnd);
        if extra > self.extra_acked[self.extra_acked_window_index] {
            self.extra_acked[self.extra_acked_window_index] = extra;
        }
    }

    fn check_full_bw_reached(&mut self, sample: &BbrRateSample) {
        if self.full_bw_reached || !self.round_start || sample.app_limited != 0 {
            return;
        }
        let threshold = (((self.full_bw as u64) * BBR_FULL_BW_THRESH) >> BBR_SCALE) as u32;
        if self.bandwidth.get() >= threshold {
            self.full_bw = self.bandwidth.get();
            self.full_bw_count = 0;
            return;
        }
        self.full_bw_count += 1;
        self.full_bw_reached = self.full_bw_count >= BBR_FULL_BW_COUNT;
    }

    fn check_drain(&mut self, ctx: &mut BbrConnCtx) {
        if self.mode == BBR_MODE_STARTUP && self.full_bw_reached {
            self.mode = BBR_MODE_DRAIN;
            ctx.ssthresh = self.inflight(ctx, self.bandwidth.get(), BBR_UNIT);
        }
        if self.mode == BBR_MODE_DRAIN
            && self.packets_in_net_at_departure(ctx, ctx.in_flight)
                <= self.inflight(ctx, self.bandwidth.get(), BBR_UNIT)
        {
            self.reset_probe_bw_mode(ctx);
        }
    }

    fn check_probe_rtt_done(&mut self, ctx: &mut BbrConnCtx) {
        let now = bbr_jiffies(ctx.now_ns);
        if self.probe_rtt_done == 0 || !bbr_after(now, self.probe_rtt_done) {
            return;
        }
        self.min_rtt_stamp = now;
        ctx.cwnd = clamp_cwnd(ctx.cwnd.max(self.prior_window), ctx.cwnd_clamp);
        self.reset_mode(ctx);
    }

    fn update_min_rtt(&mut self, ctx: &mut BbrConnCtx, sample: &BbrRateSample) {
        let now = bbr_jiffies(ctx.now_ns);
        let filter_expired = bbr_after(now, self.min_rtt_stamp.wrapping_add(BBR_MIN_RTT_WINDOW_MS));
        if sample.rtt_us >= 0
            && ((sample.rtt_us as u32) < self.min_rtt_us
                || (filter_expired && sample.ack_delayed == 0))
        {
            self.min_rtt_us = sample.rtt_us as u32;
            self.min_rtt_stamp = now;
        }
        if BBR_PROBE_RTT_MODE_MS > 0
            && filter_expired
            && !self.idle_restart
            && self.mode != BBR_MODE_PROBE_RTT
        {
            self.mode = BBR_MODE_PROBE_RTT;
            self.save_window(ctx);
            self.probe_rtt_done = 0;
        }
        if self.mode == BBR_MODE_PROBE_RTT {
            ctx.app_limited = ctx.delivered.wrapping_add(ctx.in_flight).max(1);
            if self.probe_rtt_done == 0 && ctx.in_flight <= BBR_WINDOW_MIN_TARGET {
                self.probe_rtt_done = now.wrapping_add(BBR_PROBE_RTT_MODE_MS);
                self.probe_rtt_round_done = false;
                self.next_round_delivered = ctx.delivered;
            } else if self.probe_rtt_done != 0 {
                if self.round_start {
                    self.probe_rtt_round_done = true;
                }
                if self.probe_rtt_round_done {
                    self.check_probe_rtt_done(ctx);
                }
            }
        }
        if sample.delivered > 0 {
            self.idle_restart = false;
        }
    }

    fn update_gains(&mut self) {
        match self.mode {
            BBR_MODE_STARTUP => {
                self.pacing_gain = BBR_HIGH_GAIN;
                self.window_gain = BBR_HIGH_GAIN;
            }
            BBR_MODE_DRAIN => {
                self.pacing_gain = BBR_DRAIN_GAIN;
                self.window_gain = BBR_HIGH_GAIN;
            }
            BBR_MODE_PROBE_BW => {
                self.pacing_gain = if self.lt_use_bw {
                    BBR_UNIT
                } else {
                    BBR_PACING_GAINS[self.cycle_index as usize]
                };
                self.window_gain = BBR_WINDOW_GAIN;
            }
            BBR_MODE_PROBE_RTT => {
                self.pacing_gain = BBR_UNIT;
                self.window_gain = BBR_UNIT;
            }
            _ => {}
        }
    }

    pub fn main_step(&mut self, ctx: &mut BbrConnCtx, sample: &BbrRateSample) {
        self.update_bandwidth(ctx, sample);
        self.update_ack_aggregation(ctx, sample);
        self.update_cycle_phase(ctx, sample);
        self.check_full_bw_reached(sample);
        self.check_drain(ctx);
        self.update_min_rtt(ctx, sample);
        self.update_gains();
        let bw = self.current_bw();
        self.set_pacing_rate(ctx, bw, self.pacing_gain);
        self.set_window(ctx, sample, sample.acked_sacked, bw, self.window_gain);
    }

    pub fn undo_window(&mut self, ctx: &BbrConnCtx) -> u32 {
        self.full_bw = 0;
        self.full_bw_count = 0;
        self.reset_lt_sampling(ctx);
        ctx.cwnd
    }

    pub fn ssthresh(&mut self, ctx: &BbrConnCtx) -> u32 {
        self.save_window(ctx);
        ctx.ssthresh
    }

    pub fn set_state(&mut self, ctx: &BbrConnCtx, new_state: u8) {
        if new_state == CONGESTION_LOSS {
            self.prev_ca_state = CONGESTION_LOSS;
            self.full_bw = 0;
            self.round_start = true;
            let sample = BbrRateSample {
                losses: 1,
                ..Default::default()
            };
            self.lt_sample(ctx, &sample);
        }
    }
}

// =========================================================================
// 4. Shared PRR, Pacing Rate & Congestion Helpers
// =========================================================================

pub fn prr_reduce_window(
    in_flight: u32,
    ssthresh: u32,
    prior_cwnd: u32,
    reduction_delivered: u32,
    reduction_out: u32,
    newly_acked_sacked: u32,
    newly_lost: u32,
    unacked_advanced: bool,
    cwnd_clamp: u32,
) -> u32 {
    let delta = (ssthresh as i64) - (in_flight as i64);
    let mut send_count: i64 = if delta < 0 {
        let dividend =
            (ssthresh as u64) * (reduction_delivered as u64) + (prior_cwnd as u64) - 1;
        ((dividend / (prior_cwnd as u64)) as i64) - (reduction_out as i64)
    } else {
        let mut sc = ((reduction_delivered as i64) - (reduction_out as i64))
            .max(newly_acked_sacked as i64);
        if unacked_advanced && newly_lost == 0 {
            sc += 1;
        }
        delta.min(sc)
    };
    if reduction_out == 0 {
        send_count = send_count.max(1);
    } else {
        send_count = send_count.max(0);
    }
    clamp_cwnd(in_flight.saturating_add(send_count as u32), cwnd_clamp)
}

pub fn compute_pacing_rate(
    mss: u32,
    cwnd: u32,
    ssthresh: u32,
    packets_out: u32,
    smoothed_rtt_us: i64,
) -> u64 {
    let mut rate = (mss as u128) * (1_000_000u128 / 100);
    if cwnd < ssthresh / 2 {
        rate *= 200;
    } else {
        rate *= 120;
    }
    rate *= cwnd.max(packets_out) as u128;
    if smoothed_rtt_us > 0 {
        rate /= smoothed_rtt_us as u128;
    }
    rate as u64
}
