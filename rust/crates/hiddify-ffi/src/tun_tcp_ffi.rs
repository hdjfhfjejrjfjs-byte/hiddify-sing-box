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

// --- stack_go Rate Estimator, Frame Synthesis & Scoreboard/RTT FFI ---

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_rate_descriptor_delivered(
    desc_flags: *mut u16,
    desc_sent_at: i32,
    desc_delivered: u32,
    desc_delivered_stamp: i32,
    desc_first_sent_stamp: i32,
    desc_end_offset: u64,
    conn_first_sent_stamp: *mut i32,
    sample: *mut hiddify_tun::tcp_rate::CTcpRateSample,
) {
    if desc_flags.is_null() || conn_first_sent_stamp.is_null() || sample.is_null() {
        return;
    }
    hiddify_tun::tcp_rate::rate_descriptor_delivered(
        &mut *desc_flags,
        desc_sent_at,
        desc_delivered,
        desc_delivered_stamp,
        desc_first_sent_stamp,
        desc_end_offset,
        &mut *conn_first_sent_stamp,
        &mut *sample,
    );
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_rate_generate(
    sample: *mut hiddify_tun::tcp_rate::CTcpRateSample,
    conn_delivered: u32,
    stamp: i32,
    min_rtt_us: u32,
    delivered: u32,
    lost: u32,
    sack_reneging: u8,
    rate_delivered: *mut u32,
    rate_interval_micros: *mut u32,
    rate_app_limited: *mut u8,
) {
    if sample.is_null()
        || rate_delivered.is_null()
        || rate_interval_micros.is_null()
        || rate_app_limited.is_null()
    {
        return;
    }
    let mut app_lim = *rate_app_limited != 0;
    hiddify_tun::tcp_rate::rate_generate(
        &mut *sample,
        conn_delivered,
        stamp,
        min_rtt_us,
        delivered,
        lost,
        sack_reneging != 0,
        &mut *rate_delivered,
        &mut *rate_interval_micros,
        &mut app_lim,
    );
    *rate_app_limited = u8::from(app_lim);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_encode_network_header(
    pkt_ptr: *mut u8,
    pkt_len: usize,
    ip_version: u8,
    protocol: u8,
    src_ptr: *const u8,
    src_len: usize,
    dst_ptr: *const u8,
    dst_len: usize,
    transport_len: u16,
    ident: u16,
) -> u16 {
    if pkt_ptr.is_null() || pkt_len == 0 {
        return 0;
    }
    let pkt = std::slice::from_raw_parts_mut(pkt_ptr, pkt_len);
    hiddify_tun::tcp_frame::encode_network_header(
        pkt,
        ip_version,
        protocol,
        slice_from_raw(src_ptr, src_len),
        slice_from_raw(dst_ptr, dst_len),
        transport_len,
        ident,
    )
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_encode_tcp_frame_headers(
    pkt_ptr: *mut u8,
    pkt_len: usize,
    ip_version: u8,
    src_ptr: *const u8,
    src_len: usize,
    dst_ptr: *const u8,
    dst_len: usize,
    src_port: u16,
    dst_port: u16,
    seq_num: u32,
    ack_num: u32,
    flags: u8,
    window_size: u16,
    payload_len: usize,
    ident: u16,
    ts_enabled: u8,
    ts_val: u32,
    ts_ecr: u32,
    sack_starts: *const u64,
    sack_ends: *const u64,
    sack_count: usize,
    client_isn: u32,
    out_hdr_len: *mut usize,
) -> u16 {
    if pkt_ptr.is_null() || pkt_len == 0 {
        if !out_hdr_len.is_null() {
            *out_hdr_len = 0;
        }
        return 0;
    }
    let pkt = std::slice::from_raw_parts_mut(pkt_ptr, pkt_len);
    let mut blocks = [(0u64, 0u64); hiddify_tun::tcp_frame::MAX_SACK_BLOCKS_SENT];
    let n = sack_count.min(hiddify_tun::tcp_frame::MAX_SACK_BLOCKS_SENT);
    if n > 0 && !sack_starts.is_null() && !sack_ends.is_null() {
        let ss = std::slice::from_raw_parts(sack_starts, n);
        let se = std::slice::from_raw_parts(sack_ends, n);
        for i in 0..n {
            blocks[i] = (ss[i], se[i]);
        }
    }
    let (hdr_len, pseudo) = hiddify_tun::tcp_frame::encode_tcp_frame_headers(
        pkt,
        ip_version,
        slice_from_raw(src_ptr, src_len),
        slice_from_raw(dst_ptr, dst_len),
        src_port,
        dst_port,
        seq_num,
        ack_num,
        flags,
        window_size,
        payload_len,
        ident,
        ts_enabled != 0,
        ts_val,
        ts_ecr,
        &blocks[..n],
        client_isn,
    );
    if !out_hdr_len.is_null() {
        *out_hdr_len = hdr_len;
    }
    pseudo
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_build_handshake_packet(
    pkt_ptr: *mut u8,
    pkt_len: usize,
    ip_version: u8,
    src_ptr: *const u8,
    src_len: usize,
    dst_ptr: *const u8,
    dst_len: usize,
    src_port: u16,
    dst_port: u16,
    seq_num: u32,
    ack_num: u32,
    flags: u8,
    window_size: u16,
    local_mss: u16,
    ws_enabled: u8,
    local_ws: u8,
    sack_permitted: u8,
    ts_enabled: u8,
    ts_val: u32,
    ts_ecr: u32,
    ident: u16,
) -> usize {
    if pkt_ptr.is_null() || pkt_len == 0 {
        return 0;
    }
    let pkt = std::slice::from_raw_parts_mut(pkt_ptr, pkt_len);
    hiddify_tun::tcp_frame::build_handshake_packet(
        pkt,
        ip_version,
        slice_from_raw(src_ptr, src_len),
        slice_from_raw(dst_ptr, dst_len),
        src_port,
        dst_port,
        seq_num,
        ack_num,
        flags,
        window_size,
        local_mss,
        ws_enabled != 0,
        local_ws,
        sack_permitted != 0,
        ts_enabled != 0,
        ts_val,
        ts_ecr,
        ident,
    )
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_build_no_flow_reset(
    out_ptr: *mut u8,
    out_len: usize,
    ip_version: u8,
    src_ptr: *const u8,
    src_len: usize,
    dst_ptr: *const u8,
    dst_len: usize,
    in_tcp_ptr: *const u8,
    in_tcp_len: usize,
    ident: u16,
) -> usize {
    if out_ptr.is_null() || out_len == 0 {
        return 0;
    }
    let out = std::slice::from_raw_parts_mut(out_ptr, out_len);
    hiddify_tun::tcp_frame::build_no_flow_reset(
        out,
        ip_version,
        slice_from_raw(src_ptr, src_len),
        slice_from_raw(dst_ptr, dst_len),
        slice_from_raw(in_tcp_ptr, in_tcp_len),
        ident,
    )
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_parse_sack_blocks(
    opt_ptr: *const u8,
    opt_len: usize,
    send_isn: u32,
    send_unacked: u64,
    out_starts: *mut i64,
    out_ends: *mut i64,
) -> usize {
    let mut blocks = [(0i64, 0i64); hiddify_tun::tcp_frame::MAX_SACK_BLOCKS];
    let n = hiddify_tun::tcp_frame::parse_sack_blocks(
        slice_from_raw(opt_ptr, opt_len),
        send_isn,
        send_unacked,
        &mut blocks,
    );
    if !out_starts.is_null() && !out_ends.is_null() {
        for i in 0..n {
            *out_starts.add(i) = blocks[i].0;
            *out_ends.add(i) = blocks[i].1;
        }
    }
    n
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_select_sack_blocks(
    raw_starts: *const i64,
    raw_ends: *const i64,
    raw_count: usize,
    ack_offset: i64,
    unacked: u64,
    sent: u64,
    out_is_dsack: *mut u8,
    out_starts: *mut u64,
    out_ends: *mut u64,
) -> usize {
    if raw_starts.is_null() || raw_ends.is_null() || raw_count == 0 {
        if !out_is_dsack.is_null() {
            *out_is_dsack = 0;
        }
        return 0;
    }
    let n = raw_count.min(hiddify_tun::tcp_frame::MAX_SACK_BLOCKS);
    let mut raw = [(0i64, 0i64); hiddify_tun::tcp_frame::MAX_SACK_BLOCKS];
    for i in 0..n {
        raw[i] = (*raw_starts.add(i), *raw_ends.add(i));
    }
    let dsack = hiddify_tun::tcp_frame::is_duplicate_sack(&raw[..n], ack_offset);
    if !out_is_dsack.is_null() {
        *out_is_dsack = u8::from(dsack);
    }
    let slice = if dsack { &raw[1..n] } else { &raw[..n] };
    let mut selected = [(0u64, 0u64); hiddify_tun::tcp_frame::MAX_SACK_BLOCKS];
    let out_n = hiddify_tun::tcp_frame::select_sack_blocks(slice, unacked, sent, &mut selected);
    if !out_starts.is_null() && !out_ends.is_null() {
        for i in 0..out_n {
            *out_starts.add(i) = selected[i].0;
            *out_ends.add(i) = selected[i].1;
        }
    }
    out_n
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_encode_udp_header(
    pkt_ptr: *mut u8,
    pkt_len: usize,
    ip_version: u8,
    src_ptr: *const u8,
    src_len: usize,
    dst_ptr: *const u8,
    dst_len: usize,
    src_port: u16,
    dst_port: u16,
    payload_ptr: *const u8,
    payload_len: usize,
    ident: u16,
    checksum_offload: u8,
) -> u8 {
    if pkt_ptr.is_null() || pkt_len == 0 {
        return 0;
    }
    let pkt = std::slice::from_raw_parts_mut(pkt_ptr, pkt_len);
    u8::from(hiddify_tun::tcp_frame::encode_udp_packet_header(
        pkt,
        ip_version,
        slice_from_raw(src_ptr, src_len),
        slice_from_raw(dst_ptr, dst_len),
        src_port,
        dst_port,
        slice_from_raw(payload_ptr, payload_len),
        ident,
        checksum_offload != 0,
    ))
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_summarize_flight(
    entries_ptr: *const hiddify_tun::tcp_ack_core::SentDescriptor,
    entries_len: usize,
    sack_permitted: u8,
    reno_sacked: u32,
    out_summary: *mut hiddify_tun::tcp_ack_core::FlightSummary,
) {
    if out_summary.is_null() {
        return;
    }
    let slice = if entries_ptr.is_null() || entries_len == 0 {
        &[][..]
    } else {
        std::slice::from_raw_parts(entries_ptr, entries_len)
    };
    *out_summary = hiddify_tun::tcp_ack_core::summarize_flight(
        slice,
        sack_permitted != 0,
        reno_sacked,
    );
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tun_update_rtt_rto(
    sequence_rtt_us: i64,
    smoothed_rtt: *mut i32,
    rtt_var: *mut i32,
    rto: *mut i32,
) {
    if smoothed_rtt.is_null() || rtt_var.is_null() || rto.is_null() {
        return;
    }
    hiddify_tun::tcp_ack_core::update_rtt_rto(
        sequence_rtt_us,
        &mut *smoothed_rtt,
        &mut *rtt_var,
        &mut *rto,
    );
}
