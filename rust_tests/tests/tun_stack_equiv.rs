use hiddify_tun::checksum::{checksum_sum, pseudo_header_checksum};
use hiddify_tun::tcp_ack_core::{
    scoreboard_amend, summarize_flight, update_rtt_rto, ScoreboardCore, SentDescriptor,
    RTO_FLOOR_MICROS, RTO_MAX_MICROS,
};
use hiddify_tun::tcp_frame::{
    build_handshake_packet, build_no_flow_reset, checksum_runs, encode_tcp_frame_headers,
    encode_udp_packet_header, is_duplicate_sack, parse_sack_blocks, select_sack_blocks,
    MAX_SACK_BLOCKS, PROTO_TCP, PROTO_UDP, TCP_FLAG_ACK, TCP_FLAG_RST, TCP_FLAG_SYN,
    TCP_OPT_NOP, TCP_OPT_SACK,
};
use hiddify_tun::tcp_rate::{
    pack_delivery, rate_descriptor_delivered, rate_generate, stamp_after, stamp_micros,
    unpack_delivery, CTcpRateSample, DESCRIPTOR_APP_LIMITED, DESCRIPTOR_LOST, DESCRIPTOR_RATED,
    DESCRIPTOR_RETRANSMITTED, DESCRIPTOR_RETRANSMIT_OUT, DESCRIPTOR_SACKED,
};

#[test]
fn tun_tcp_rate_estimator_matches_go() {
    assert_eq!(stamp_micros(100), 409);
    assert!(stamp_after(10, 5, 100, 200));
    assert!(stamp_after(10, 10, 200, 100));
    assert!(!stamp_after(10, 10, 100, 100));
    assert_eq!(unpack_delivery(pack_delivery(42, -7)), (42, -7));

    let mut sample = CTcpRateSample::default();
    let mut first_sent = 0i32;
    let mut flags = DESCRIPTOR_RATED | DESCRIPTOR_SACKED;
    rate_descriptor_delivered(&mut flags, 250, 10, 200, 100, 1460, &mut first_sent, &mut sample);
    assert_eq!(sample.valid, 1);
    assert_eq!(first_sent, 250);
    assert_eq!(flags & DESCRIPTOR_RATED, 0); // cleared on SACKed descriptor
    assert_eq!(sample.send_interval_micros, stamp_micros(150));

    let mut rate_del = 0u32;
    let mut rate_int = 0u32;
    let mut rate_app = false;
    rate_generate(
        &mut sample,
        25,
        400,
        100,
        15,
        0,
        false,
        &mut rate_del,
        &mut rate_int,
        &mut rate_app,
    );
    assert_eq!(sample.delivered, 15);
    assert_eq!(sample.interval_micros, stamp_micros(200));
    assert_eq!(rate_del, 15);
    assert_eq!(rate_int, stamp_micros(200) as u32);
    assert!(!rate_app);

    // SACK reneging invalidates rate sample
    let mut s2 = sample;
    rate_generate(&mut s2, 30, 500, 100, 5, 0, true, &mut rate_del, &mut rate_int, &mut rate_app);
    assert_eq!(s2.delivered, -1);
    assert_eq!(s2.interval_micros, -1);
}

#[test]
fn tun_tcp_frame_handshake_data_reset_sack_and_udp() {
    // 1. IPv4 SYN-ACK handshake with MSS + WS + SACK-Permitted + Timestamps
    let mut hs = [0u8; 128];
    let n = build_handshake_packet(
        &mut hs,
        4,
        &[10, 0, 0, 1],
        &[10, 0, 0, 2],
        443,
        54321,
        1000,
        2001,
        TCP_FLAG_SYN | TCP_FLAG_ACK,
        65535,
        1460,
        true,
        7,
        true,
        true,
        0x11223344,
        0x55667788,
        42,
    );
    assert_eq!(n, 20 + 20 + 20); // 4(MSS)+3(WS)+2(SACKP)+10(TS)+1(EOL) = 20B opts
    assert_eq!(checksum_sum(&hs[..20], 0), 0xffff);
    let pseudo = pseudo_header_checksum(PROTO_TCP, &hs[12..16], &hs[16..20], (n - 20) as u16);
    assert_eq!(checksum_sum(&hs[20..n], pseudo), 0xffff);

    // 2. TCP data frame header with TS + 2 SACK blocks + scatter-gather checksum
    let mut hdr = [0u8; 128];
    let payload_a = b"hello ";
    let payload_b = b"rust tcp!";
    let (hdr_len, psum) = encode_tcp_frame_headers(
        &mut hdr,
        4,
        &[10, 0, 0, 1],
        &[10, 0, 0, 2],
        443,
        54321,
        1001,
        2001,
        TCP_FLAG_ACK,
        32768,
        payload_a.len() + payload_b.len(),
        43,
        true,
        111,
        222,
        &[(100, 200), (400, 600)],
        2000,
    );
    assert_eq!(hdr_len, 20 + 20 + 12 + 20); // IP(20)+TCP(20)+TS(12)+SACK(4+16)
    let tcp_hdr_sum = checksum_sum(&hdr[20..hdr_len], psum);
    let full_sum = checksum_runs(tcp_hdr_sum, &[payload_a, payload_b], false);
    let csum = !full_sum;
    hdr[20 + 16..20 + 18].copy_from_slice(&csum.to_be_bytes());
    let mut flat = Vec::new();
    flat.extend_from_slice(&hdr[20..hdr_len]);
    flat.extend_from_slice(payload_a);
    flat.extend_from_slice(payload_b);
    assert_eq!(checksum_sum(&flat, psum), 0xffff);

    // 3. Parse SACK blocks back and test DSACK + select
    let mut sack_opts = vec![TCP_OPT_NOP, TCP_OPT_NOP, TCP_OPT_SACK, 18];
    // block 0: duplicate (below ack_offset=500)
    sack_opts.extend_from_slice(&1200u32.to_be_bytes());
    sack_opts.extend_from_slice(&1400u32.to_be_bytes());
    // block 1: valid SACK above ack_offset=500
    sack_opts.extend_from_slice(&1600u32.to_be_bytes());
    sack_opts.extend_from_slice(&1900u32.to_be_bytes());
    let mut parsed = [(0i64, 0i64); MAX_SACK_BLOCKS];
    let cnt = parse_sack_blocks(&sack_opts, 1000, 500, &mut parsed);
    assert_eq!(cnt, 2);
    assert!(is_duplicate_sack(&parsed[..cnt], 500));
    let mut sel = [(0u64, 0u64); MAX_SACK_BLOCKS];
    let sel_n = select_sack_blocks(&parsed[1..cnt], 500, 1000, &mut sel);
    assert_eq!(sel_n, 1);
    assert_eq!(sel[0], (600, 900));

    // 4. Build no-flow RST reply to SYN
    let mut rst = [0u8; 64];
    let rst_n = build_no_flow_reset(&mut rst, 4, &[10, 0, 0, 2], &[10, 0, 0, 1], &hs[20..n], 99);
    assert_eq!(rst_n, 40);
    assert_eq!(rst[20 + 13], TCP_FLAG_RST);
    let rst_p = pseudo_header_checksum(PROTO_TCP, &rst[12..16], &rst[16..20], 20);
    assert_eq!(checksum_sum(&rst[20..40], rst_p), 0xffff);

    // 5. IPv6 UDP packet header + checksum
    let mut udp_hdr = [0u8; 48];
    let src6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let dst6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    let udp_payload = b"hello udp v6";
    assert!(encode_udp_packet_header(
        &mut udp_hdr,
        6,
        &src6,
        &dst6,
        53,
        40000,
        udp_payload,
        0,
        false,
    ));
    let mut udp_full = Vec::new();
    udp_full.extend_from_slice(&udp_hdr[40..48]);
    udp_full.extend_from_slice(udp_payload);
    let up = pseudo_header_checksum(PROTO_UDP, &src6, &dst6, udp_full.len() as u16);
    assert_eq!(checksum_sum(&udp_full, up), 0xffff);
}

#[test]
fn tun_tcp_scoreboard_flight_and_rto() {
    let mut sb = ScoreboardCore::new();
    sb.push(SentDescriptor {
        end_offset: 1000,
        flags: DESCRIPTOR_SACKED,
        ..Default::default()
    });
    sb.push(SentDescriptor {
        end_offset: 2000,
        flags: DESCRIPTOR_LOST | DESCRIPTOR_RETRANSMITTED | DESCRIPTOR_RETRANSMIT_OUT,
        ..Default::default()
    });
    sb.push(SentDescriptor {
        end_offset: 3000,
        flags: DESCRIPTOR_APP_LIMITED,
        ..Default::default()
    });

    scoreboard_amend(&mut sb.entries, 1000, 3000, DESCRIPTOR_RATED);
    assert_ne!(sb.entries[1].flags & DESCRIPTOR_RATED, 0);
    assert_ne!(sb.entries[2].flags & DESCRIPTOR_RATED, 0);

    let f = summarize_flight(&sb.entries, true, 0);
    assert_eq!(f.sacked_out, 1);
    assert_eq!(f.lost_out, 1);
    assert_eq!(f.retransmit_out, 1);
    assert_eq!(f.retransmitted, 1);

    sb.split(2, 2500);
    assert_eq!(sb.entries.len(), 4);
    assert_eq!(sb.entries[2].end_offset, 2500);
    assert_eq!(sb.entries[3].end_offset, 3000);
    assert_eq!(sb.advance(2000), 2);
    assert_eq!(sb.entries.len(), 2);

    let mut srtt = 0i32;
    let mut rttvar = 0i32;
    let mut rto = 1_000_000i32;
    update_rtt_rto(50_000, &mut srtt, &mut rttvar, &mut rto);
    assert_eq!(srtt, 50_000);
    assert_eq!(rttvar, 25_000);
    assert_eq!(rto, RTO_FLOOR_MICROS);

    update_rtt_rto(200_000_000, &mut srtt, &mut rttvar, &mut rto);
    assert!(rto <= RTO_MAX_MICROS);
}
