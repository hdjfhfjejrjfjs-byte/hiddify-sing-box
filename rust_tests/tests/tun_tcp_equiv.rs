use hiddify_tun::arena::{region_map, region_unmap, ArenaSlabStore, SLAB_SIZE};
use hiddify_tun::ring::{RangeSet, SackBlock, MAX_SACK_BLOCKS};
use hiddify_tun::tcp_cong::{
    compute_pacing_rate, cubic_root, prr_reduce_window, BbrConnCtx, BbrRateSample, BbrState,
    CubicState, MinMax, BBR_MODE_DRAIN, BBR_MODE_PROBE_BW, BBR_MODE_PROBE_RTT, BBR_MODE_STARTUP,
    CONGESTION_LOSS, CONGESTION_OPEN, INFINITE_SSTHRESH, INITIAL_WINDOW,
};
use hiddify_tun::tcp_wire::{parse_timestamp_option, TCP_OPT_NOP, TCP_OPT_TS};
use hiddify_tun::wheel::{TimingWheel, WHEEL_TICK_NS};

#[test]
fn timing_wheel_multilevel_and_cancel() {
    let mut wheel = TimingWheel::new();
    wheel.set_current_tick(0);

    // Level 0 (5ms), Level 1 (500ms), Overflow (15_000ms), plus a cancelled timer (10ms)
    wheel.schedule(1, 5 * WHEEL_TICK_NS);
    wheel.schedule(2, 10 * WHEEL_TICK_NS);
    wheel.schedule(3, 500 * WHEEL_TICK_NS);
    wheel.schedule(4, 15_000 * WHEEL_TICK_NS);
    wheel.cancel(2);

    assert_eq!(wheel.next_deadline(), Some(5 * WHEEL_TICK_NS));
    assert!(wheel.advance(4 * WHEEL_TICK_NS).is_empty());

    let fired1 = wheel.advance(12 * WHEEL_TICK_NS);
    assert_eq!(fired1, vec![1]); // id 2 was cancelled

    let fired2 = wheel.advance(600 * WHEEL_TICK_NS);
    assert_eq!(fired2, vec![3]);

    // Reschedule id 4 earlier
    wheel.schedule(4, 700 * WHEEL_TICK_NS);
    let fired3 = wheel.advance(750 * WHEEL_TICK_NS);
    assert_eq!(fired3, vec![4]);
    assert_eq!(wheel.next_deadline(), None);
}

#[test]
fn arena_slab_store_and_region_map_lifecycle() {
    unsafe {
        let (ptr, len) = region_map(8192);
        assert!(!ptr.is_null());
        assert!(len >= 8192);
        std::ptr::write_bytes(ptr, 0x5a, len);
        assert_eq!(*ptr, 0x5a);
        region_unmap(ptr, len);

        let mut store = ArenaSlabStore::new(2);
        let mut slabs = Vec::new();
        for _ in 0..8 {
            let s = store.acquire();
            assert!(!s.is_null());
            std::ptr::write_bytes(s, 0xab, SLAB_SIZE);
            slabs.push(s);
        }
        // Release half normally, half with discard
        for (i, s) in slabs.into_iter().enumerate() {
            store.release(s, i % 2 == 0);
        }
        store.purge();
        let s2 = store.acquire();
        assert!(!s2.is_null());
        store.release(s2, false);
        store.close();
    }
}

#[test]
fn rangeset_coalescing_sack_and_remove_below() {
    let mut rs = RangeSet::new();
    assert!(rs.insert(100, 200, false));
    assert!(rs.insert(300, 400, false));
    assert!(rs.insert(200, 300, false)); // bridges [100,200) and [300,400) -> [100,400)
    assert_eq!(rs.count, 1);
    assert_eq!(rs.bytes(), 300);
    let first = rs.first().unwrap();
    assert_eq!((first.start, first.end, first.fin), (100, 400, 0));

    // Insert non-contiguous range with FIN
    assert!(rs.insert(500, 600, true));
    assert_eq!(rs.count, 2);
    assert_eq!(rs.overlap(350, 450), Some((350, 400)));
    assert_eq!(rs.overlap(400, 500), None);

    // SACK blocks should put most recently updated block first
    let mut blocks = [SackBlock::default(); MAX_SACK_BLOCKS];
    let n = rs.blocks(&mut blocks, 0);
    assert_eq!(n, 2);
    assert_eq!((blocks[0].start, blocks[0].end), (500, 600));
    assert_eq!((blocks[1].start, blocks[1].end), (100, 400));

    // Remove below 250 trims [100,400) -> [250,400)
    rs.remove_below(250);
    assert_eq!(rs.first().unwrap().start, 250);
    assert_eq!(rs.bytes(), 150 + 100);
    // Remove below 600 keeps zero-length FIN marker at 600; 601 clears it
    rs.remove_below(600);
    assert_eq!(rs.count, 1);
    assert_eq!(rs.first().unwrap().fin, 1);
    rs.remove_below(601);
    assert_eq!(rs.count, 0);
}

#[test]
fn minmax_windowed_filter() {
    let mut mm = MinMax::default();
    assert_eq!(mm.running_max(10, 0, 100), 100);
    assert_eq!(mm.running_max(10, 3, 50), 100);
    assert_eq!(mm.running_max(10, 6, 80), 100);
    assert_eq!(mm.running_max(10, 11, 40), 80); // 100 expired (> window 10)
    assert_eq!(mm.running_max(10, 22, 30), 30); // all previous expired

    let mut mn = MinMax::default();
    assert_eq!(mn.reset(0, 100), 100);
    assert_eq!(mn.running_min(10, 2, 20), 20);
    assert_eq!(mn.running_min(10, 5, 50), 20);
    assert_eq!(mn.running_min(10, 13, 60), 50);
}

#[test]
fn cubic_and_hystart_and_prr_and_pacing() {
    // Exact integer cube roots
    assert_eq!(cubic_root(0), 0);
    assert_eq!(cubic_root(1), 1);
    assert_eq!(cubic_root(27), 3);
    assert_eq!(cubic_root(1_000_000), 100);
    assert_eq!(cubic_root(1u64 << 30), 1 << 10);

    let t0 = 1_000_000_000i64;
    let mut cubic = CubicState::new(t0, 0);
    let ss = cubic.ssthresh(100);
    assert_eq!(ss, 70); // beta = 717/1024 ≈ 0.7

    let cnt = cubic.update(t0 + 100_000_000, 70, 1);
    assert!(cnt > 0);

    // Loss resets state
    cubic.set_state(CONGESTION_LOSS, t0 + 200_000_000, 50_000);
    assert_eq!(cubic.epoch_start, 0);

    // PRR window reduction bounds
    let cwnd = prr_reduce_window(50, 40, 80, 10, 5, 4, 2, true, 1024);
    assert!(cwnd >= 1 && cwnd <= 1024);

    // Pacing rate positive for valid RTT
    let rate = compute_pacing_rate(1448, 20, INFINITE_SSTHRESH, 10, 20_000);
    assert!(rate > 0);
}

#[test]
fn bbr_lifecycle_startup_drain_probe_bw_probe_rtt() {
    let mut ctx = BbrConnCtx {
        now_ns: 1_000_000_000,
        delivered_time_ns: 1_000_000_000,
        pacing_stamp_ns: 1_000_000_000,
        pacing_rate: 0,
        effective_mss: 1448,
        smoothed_rtt_us: 20_000,
        cwnd: INITIAL_WINDOW,
        cwnd_clamp: 4096,
        ssthresh: INFINITE_SSTHRESH,
        delivered: 0,
        lost: 0,
        in_flight: 10,
        app_limited: 0,
        ca_state: CONGESTION_OPEN,
    };
    let mut bbr = BbrState::init(&mut ctx, 20_000);
    assert_eq!(bbr.mode, BBR_MODE_STARTUP);
    assert!(ctx.pacing_rate > 0);
    assert_eq!(BbrState::min_tso_segments(ctx.pacing_rate), 2.min(BbrState::min_tso_segments(ctx.pacing_rate)).max(1));

    // Feed steady bandwidth samples across rounds -> startup plateaus -> Drain -> ProbeBW
    let mut saw_drain_or_probe_bw = false;
    for round in 1..=12u32 {
        ctx.now_ns += 20_000_000; // +20ms
        ctx.delivered_time_ns = ctx.now_ns;
        let prior_del = ctx.delivered;
        ctx.delivered += 50;
        ctx.in_flight = if bbr.mode == BBR_MODE_DRAIN { 4 } else { 40 };
        let sample = BbrRateSample {
            prior_delivered: prior_del,
            delivered: 50,
            interval_us: 20_000,
            rtt_us: 20_000,
            losses: 0,
            acked_sacked: 50,
            prior_in_flight: ctx.in_flight,
            app_limited: 0,
            ack_delayed: 0,
        };
        bbr.main_step(&mut ctx, &sample);
        if bbr.mode == BBR_MODE_DRAIN || bbr.mode == BBR_MODE_PROBE_BW {
            saw_drain_or_probe_bw = true;
        }
        let _ = round;
    }
    assert!(saw_drain_or_probe_bw, "BBR should exit Startup into Drain/ProbeBW; mode={}", bbr.mode);

    // Jump > 10s without lower min_rtt -> ProbeRTT
    ctx.now_ns += 11_000_000_000;
    ctx.delivered_time_ns = ctx.now_ns;
    let prior_del = ctx.delivered;
    ctx.delivered += 10;
    let sample = BbrRateSample {
        prior_delivered: prior_del,
        delivered: 10,
        interval_us: 20_000,
        rtt_us: 25_000,
        losses: 0,
        acked_sacked: 10,
        prior_in_flight: 10,
        app_limited: 0,
        ack_delayed: 0,
    };
    bbr.main_step(&mut ctx, &sample);
    assert_eq!(bbr.mode, BBR_MODE_PROBE_RTT);
}

#[test]
fn tcp_timestamp_option_parsing() {
    let opts = [
        TCP_OPT_NOP,
        TCP_OPT_NOP,
        TCP_OPT_TS,
        10,
        0x11, 0x22, 0x33, 0x44,
        0x55, 0x66, 0x77, 0x88,
    ];
    assert_eq!(parse_timestamp_option(&opts), Some((0x11223344, 0x55667788)));
    assert_eq!(parse_timestamp_option(&[TCP_OPT_NOP, TCP_OPT_TS, 10, 1, 2]), None);
    assert_eq!(parse_timestamp_option(&[]), None);
}
