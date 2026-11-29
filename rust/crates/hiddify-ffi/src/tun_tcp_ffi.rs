use hiddify_tun::arena::{region_map, region_unmap, ArenaSlabStore};
use hiddify_tun::ring::{OooRange, RangeSet, SackBlock, MAX_SACK_BLOCKS};
use hiddify_tun::tcp_cong::{
    compute_pacing_rate, cubic_root, prr_reduce_window, BbrConnCtx, BbrRateSample, BbrState,
    CubicState, MinMax,
};
use hiddify_tun::tcp_wire::parse_timestamp_option;
use hiddify_tun::wheel::TimingWheel;

use crate::{slice_from_raw, HiddifyBuf};

// --- TimingWheel FFI ---

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_wheel_new(initial_tick: i64) -> usize {
    let mut w = TimingWheel::new();
    w.set_current_tick(initial_tick);
    Box::into_raw(Box::new(w)) as usize
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_wheel_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut TimingWheel));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_wheel_schedule(handle: usize, id: u64, deadline: i64) {
    if handle != 0 {
        (*(handle as *mut TimingWheel)).schedule(id, deadline);
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_wheel_cancel(handle: usize, id: u64) {
    if handle != 0 {
        (*(handle as *mut TimingWheel)).cancel(id);
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_wheel_advance(
    handle: usize,
    now_ns: i64,
    out_ids: *mut HiddifyBuf,
) -> i64 {
    if handle == 0 {
        *out_ids = HiddifyBuf::empty();
        return 0;
    }
    let w = &mut *(handle as *mut TimingWheel);
    let fired = w.advance(now_ns);
    if fired.is_empty() {
        *out_ids = HiddifyBuf::empty();
    } else {
        let mut raw = Vec::with_capacity(fired.len() * 8);
        for id in fired {
            raw.extend_from_slice(&id.to_le_bytes());
        }
        *out_ids = HiddifyBuf::from_vec(raw);
    }
    w.current_tick()
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_wheel_next_deadline(
    handle: usize,
    out_deadline: *mut i64,
) -> u8 {
    if handle == 0 {
        return 0;
    }
    match (*(handle as *const TimingWheel)).next_deadline() {
        Some(d) => {
            *out_deadline = d;
            1
        }
        None => 0,
    }
}

// --- Off-Heap ArenaSlabStore & Region Map FFI ---

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_region_map(size: usize, out_len: *mut usize) -> *mut u8 {
    let (ptr, len) = region_map(size);
    *out_len = len;
    ptr
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_region_unmap(ptr: *mut u8, len: usize) {
    region_unmap(ptr, len);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_arena_new(low_water: usize) -> usize {
    Box::into_raw(Box::new(ArenaSlabStore::new(low_water))) as usize
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_arena_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut ArenaSlabStore));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_arena_acquire(handle: usize) -> *mut u8 {
    if handle == 0 {
        return std::ptr::null_mut();
    }
    (*(handle as *mut ArenaSlabStore)).acquire()
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_arena_release(handle: usize, slab: *mut u8, discard: u8) {
    if handle != 0 && !slab.is_null() {
        (*(handle as *mut ArenaSlabStore)).release(slab, discard != 0);
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_arena_purge(handle: usize) {
    if handle != 0 {
        (*(handle as *mut ArenaSlabStore)).purge();
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_arena_close(handle: usize) {
    if handle != 0 {
        (*(handle as *mut ArenaSlabStore)).close();
    }
}

// --- OOO RangeSet FFI ---

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_rangeset_new() -> usize {
    Box::into_raw(Box::new(RangeSet::new())) as usize
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_rangeset_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut RangeSet));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_rangeset_insert(
    handle: usize,
    start: u64,
    end: u64,
    fin: u8,
) -> u8 {
    if handle == 0 {
        return 0;
    }
    if (*(handle as *mut RangeSet)).insert(start, end, fin != 0) {
        1
    } else {
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_rangeset_first(handle: usize, out: *mut OooRange) -> u8 {
    if handle == 0 {
        return 0;
    }
    match (*(handle as *const RangeSet)).first() {
        Some(r) => {
            *out = r;
            1
        }
        None => 0,
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_rangeset_remove_below(handle: usize, offset: u64) {
    if handle != 0 {
        (*(handle as *mut RangeSet)).remove_below(offset);
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_rangeset_overlap(
    handle: usize,
    start: u64,
    end: u64,
    out_start: *mut u64,
    out_end: *mut u64,
) -> u8 {
    if handle == 0 {
        return 0;
    }
    match (*(handle as *const RangeSet)).overlap(start, end) {
        Some((s, e)) => {
            *out_start = s;
            *out_end = e;
            1
        }
        None => 0,
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_rangeset_bytes(handle: usize) -> u64 {
    if handle == 0 {
        return 0;
    }
    (*(handle as *const RangeSet)).bytes()
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_rangeset_count(handle: usize) -> usize {
    if handle == 0 {
        return 0;
    }
    (*(handle as *const RangeSet)).count
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_rangeset_blocks(
    handle: usize,
    out_blocks: *mut SackBlock,
    base: usize,
) -> usize {
    if handle == 0 || out_blocks.is_null() {
        return base;
    }
    let slice = std::slice::from_raw_parts_mut(out_blocks, MAX_SACK_BLOCKS);
    let mut arr = [SackBlock::default(); MAX_SACK_BLOCKS];
    arr.copy_from_slice(slice);
    let n = (*(handle as *const RangeSet)).blocks(&mut arr, base);
    slice.copy_from_slice(&arr);
    n
}

// --- MinMax, CUBIC, BBR, PRR, Pacing & TCP Wire Option FFI ---

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_minmax_reset(mm: *mut MinMax, time: u32, value: u32) -> u32 {
    (*mm).reset(time, value)
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_minmax_running_max(
    mm: *mut MinMax,
    window: u32,
    time: u32,
    value: u32,
) -> u32 {
    (*mm).running_max(window, time, value)
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_minmax_running_min(
    mm: *mut MinMax,
    window: u32,
    time: u32,
    value: u32,
) -> u32 {
    (*mm).running_min(window, time, value)
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_cubic_root(a: u64) -> u32 {
    cubic_root(a)
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_cubic_new(now_ns: i64, sent_tail: u64) -> usize {
    Box::into_raw(Box::new(CubicState::new(now_ns, sent_tail))) as usize
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_cubic_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut CubicState));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_cubic_tx_start(handle: usize, now_ns: i64, idle_nanos: i64) {
    if handle != 0 {
        (*(handle as *mut CubicState)).tx_start(now_ns, idle_nanos);
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_cubic_update(
    handle: usize,
    now_ns: i64,
    window: u32,
    acked: u32,
) -> u32 {
    if handle == 0 {
        return 2;
    }
    (*(handle as *mut CubicState)).update(now_ns, window, acked)
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_cubic_ssthresh(handle: usize, window: u32) -> u32 {
    if handle == 0 {
        return (window >> 1).max(2);
    }
    (*(handle as *mut CubicState)).ssthresh(window)
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_cubic_set_state(
    handle: usize,
    new_state: u8,
    now_ns: i64,
    sent_tail: u64,
) {
    if handle != 0 {
        (*(handle as *mut CubicState)).set_state(new_state, now_ns, sent_tail);
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_cubic_acked(
    handle: usize,
    now_ns: i64,
    rtt_micros: i64,
    send_unacked: u64,
    sent_tail: u64,
    cwnd: u32,
    in_slow_start: u8,
    pacing_enabled: u8,
    ack_delay_us: u32,
    out_ssthresh: *mut u32,
) -> u8 {
    if handle == 0 {
        return 0;
    }
    match (*(handle as *mut CubicState)).packets_acked(
        now_ns,
        rtt_micros,
        send_unacked,
        sent_tail,
        cwnd,
        in_slow_start != 0,
        pacing_enabled != 0,
        ack_delay_us,
    ) {
        Some(ss) => {
            *out_ssthresh = ss;
            1
        }
        None => 0,
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_bbr_new(
    ctx: *mut BbrConnCtx,
    initial_min_rtt_us: u32,
) -> usize {
    let s = BbrState::init(&mut *ctx, initial_min_rtt_us);
    Box::into_raw(Box::new(s)) as usize
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_bbr_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut BbrState));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_bbr_main(
    handle: usize,
    ctx: *mut BbrConnCtx,
    sample: *const BbrRateSample,
) {
    if handle != 0 {
        (*(handle as *mut BbrState)).main_step(&mut *ctx, &*sample);
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_bbr_tx_start(handle: usize, ctx: *mut BbrConnCtx) {
    if handle != 0 {
        (*(handle as *mut BbrState)).tx_start(&mut *ctx);
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_bbr_undo_window(
    handle: usize,
    ctx: *const BbrConnCtx,
) -> u32 {
    if handle == 0 {
        return (*ctx).cwnd;
    }
    (*(handle as *mut BbrState)).undo_window(&*ctx)
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_bbr_ssthresh(handle: usize, ctx: *const BbrConnCtx) -> u32 {
    if handle == 0 {
        return (*ctx).ssthresh;
    }
    (*(handle as *mut BbrState)).ssthresh(&*ctx)
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_bbr_set_state(
    handle: usize,
    ctx: *const BbrConnCtx,
    new_state: u8,
) {
    if handle != 0 {
        (*(handle as *mut BbrState)).set_state(&*ctx, new_state);
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_bbr_min_tso_segs(pacing_rate: u64) -> u32 {
    BbrState::min_tso_segments(pacing_rate)
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_prr_reduce(
    in_flight: u32,
    ssthresh: u32,
    prior_cwnd: u32,
    reduction_delivered: u32,
    reduction_out: u32,
    newly_acked_sacked: u32,
    newly_lost: u32,
    unacked_advanced: u8,
    cwnd_clamp: u32,
) -> u32 {
    prr_reduce_window(
        in_flight,
        ssthresh,
        prior_cwnd,
        reduction_delivered,
        reduction_out,
        newly_acked_sacked,
        newly_lost,
        unacked_advanced != 0,
        cwnd_clamp,
    )
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_pacing_rate(
    mss: u32,
    cwnd: u32,
    ssthresh: u32,
    packets_out: u32,
    smoothed_rtt_us: i64,
) -> u64 {
    compute_pacing_rate(mss, cwnd, ssthresh, packets_out, smoothed_rtt_us)
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_parse_ts_opt(
    opt_ptr: *const u8,
    opt_len: usize,
    out_val: *mut u32,
    out_ecr: *mut u32,
) -> u8 {
    match parse_timestamp_option(slice_from_raw(opt_ptr, opt_len)) {
        Some((v, e)) => {
            *out_val = v;
            *out_ecr = e;
            1
        }
        None => 0,
    }
}
