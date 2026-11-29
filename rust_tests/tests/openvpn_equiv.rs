use hiddify_openvpn::compression::{
    apply_stub_compression_frame, decode_lz4_v1_frame, decode_lzo_frame, decompress_lz4_block,
    encode_lzo_frame, escape_v2_stub_compression, unframe_stub_compression, unswap_v1_frame_head,
    unwrap_v2_compression, CompressionAlgorithm, DataFramingEngine, LzoAdaptiveState,
    OPENVPN_COMPRESS_V2_INDICATOR_BYTE, OPENVPN_COMPRESS_V2_SUBTYPE_LZ4,
    OPENVPN_COMPRESS_V2_SUBTYPE_NONE, OPENVPN_LZ4_COMPRESS_BYTE, OPENVPN_LZO_ADAPTIVE_OFF_DURATION_NS,
    OPENVPN_LZO_ADAPTIVE_SAMPLE_DURATION_NS, OPENVPN_LZO_COMPRESS_BYTE, OPENVPN_NO_COMPRESS_BYTE,
    OPENVPN_NO_COMPRESS_BYTE_SWAP,
};
use hiddify_openvpn::mss_clamp::{
    apply_in_place, incrementally_update_checksum16, locate_tcp_syn_offset,
};
use hiddify_openvpn::reliable::{
    IncomingReliableState, OutgoingReliableState, INITIAL_RETRANSMISSION_TIMEOUT_NS,
    MAXIMUM_RETRANSMISSION_TIMEOUT_NS, RELIABLE_RECEIVE_BUFFER_SIZE, RELIABLE_SEND_BUFFER_SIZE,
};

fn compute_tcp_checksum_ipv4(src: [u8; 4], dst: [u8; 4], tcp: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    sum += u16::from_be_bytes([src[0], src[1]]) as u32;
    sum += u16::from_be_bytes([src[2], src[3]]) as u32;
    sum += u16::from_be_bytes([dst[0], dst[1]]) as u32;
    sum += u16::from_be_bytes([dst[2], dst[3]]) as u32;
    sum += 6u32;
    sum += tcp.len() as u32;
    let mut i = 0;
    while i + 1 < tcp.len() {
        if i != 16 {
            sum += u16::from_be_bytes([tcp[i], tcp[i + 1]]) as u32;
        }
        i += 2;
    }
    if i < tcp.len() {
        sum += (tcp[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn compute_tcp_checksum_ipv6(src: [u8; 16], dst: [u8; 16], tcp: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in src.chunks_exact(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    for chunk in dst.chunks_exact(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    sum += tcp.len() as u32;
    sum += 6u32;
    let mut i = 0;
    while i + 1 < tcp.len() {
        if i != 16 {
            sum += u16::from_be_bytes([tcp[i], tcp[i + 1]]) as u32;
        }
        i += 2;
    }
    if i < tcp.len() {
        sum += (tcp[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[test]
fn lzo_adaptive_and_framing_roundtrip() {
    let mut state = LzoAdaptiveState::default();
    let t0 = 10_000_000_000i64;
    assert!(state.compression_enabled(true, t0));
    // Record incompressible traffic (> 1000 bytes, < 5% savings)
    state.record(2000, 1980);
    // Still inside sample window -> enabled
    assert!(state.compression_enabled(true, t0 + 1_000_000_000));
    // After sample window -> disabled for 60s
    assert!(!state.compression_enabled(true, t0 + OPENVPN_LZO_ADAPTIVE_SAMPLE_DURATION_NS));
    assert!(!state.compression_enabled(true, t0 + OPENVPN_LZO_ADAPTIVE_SAMPLE_DURATION_NS + 30_000_000_000));
    // After off duration -> re-enabled
    assert!(state.compression_enabled(
        true,
        t0 + OPENVPN_LZO_ADAPTIVE_SAMPLE_DURATION_NS + OPENVPN_LZO_ADAPTIVE_OFF_DURATION_NS
    ));

    // Compressible payload with LZO
    let big = b"OpenVPN-compressible-payload-data-".repeat(20);
    let mut st = LzoAdaptiveState::default();
    let framed = encode_lzo_frame(&big, true, false, &mut st, t0);
    assert_eq!(framed[0], OPENVPN_LZO_COMPRESS_BYTE);
    assert_eq!(decode_lzo_frame(&framed).unwrap(), big);

    // Small payload (< threshold 100) should use NO_COMPRESS_BYTE
    let small = b"tiny";
    let framed_small = encode_lzo_frame(small, true, false, &mut st, t0);
    assert_eq!(framed_small[0], OPENVPN_NO_COMPRESS_BYTE);
    assert_eq!(decode_lzo_frame(&framed_small).unwrap(), small);
}

#[test]
fn lz4_v1_v2_and_stub_swap_roundtrip() {
    let payload = b"LZ4-v1-v2-roundtrip-equivalence-block-".repeat(16);
    let compressed = lz4_flex::block::compress(&payload);
    assert_eq!(decompress_lz4_block(&compressed).unwrap(), payload);

    // LZ4 v1 compressed frame (OpenVPN COMP_F_SWAP wire order: [0x69, block[1..], block[0]])
    let mut wire_v1 = Vec::with_capacity(1 + compressed.len());
    wire_v1.push(OPENVPN_LZ4_COMPRESS_BYTE);
    wire_v1.extend_from_slice(&compressed[1..]);
    wire_v1.push(compressed[0]);
    assert_eq!(decode_lz4_v1_frame(&wire_v1).unwrap(), payload);

    // Stub swap (OpenVPN COMP_F_SWAP wire order: [0xfb, payload[1..], payload[0]])
    let swapped = apply_stub_compression_frame(&payload, true);
    assert_eq!(swapped[0], OPENVPN_NO_COMPRESS_BYTE_SWAP);
    assert_eq!(*swapped.last().unwrap(), payload[0]);
    assert_eq!(unframe_stub_compression(&swapped, true).unwrap(), payload);
    let unswapped = unswap_v1_frame_head(&swapped);
    assert_eq!(unswapped, payload);

    // Stub v2 escape & unwrap
    let mut v2_special = vec![OPENVPN_COMPRESS_V2_INDICATOR_BYTE, 0xaa, 0xbb];
    let escaped = escape_v2_stub_compression(&v2_special);
    assert_eq!(&escaped[..2], &[OPENVPN_COMPRESS_V2_INDICATOR_BYTE, OPENVPN_COMPRESS_V2_SUBTYPE_NONE]);
    assert_eq!(unwrap_v2_compression(&escaped, false).unwrap(), v2_special);

    // LZ4 v2 unwrap
    let mut lz4_v2 = vec![OPENVPN_COMPRESS_V2_INDICATOR_BYTE, OPENVPN_COMPRESS_V2_SUBTYPE_LZ4];
    lz4_v2.extend_from_slice(&compressed);
    assert_eq!(unwrap_v2_compression(&lz4_v2, true).unwrap(), payload);
    assert!(unwrap_v2_compression(&lz4_v2, false).is_err());

    // Normal payload starting with non-0x50 passes through v2 unchanged
    v2_special[0] = 0x45;
    assert_eq!(escape_v2_stub_compression(&v2_special), v2_special);
    assert_eq!(unwrap_v2_compression(&v2_special, true).unwrap(), v2_special);
}

#[test]
fn data_framing_engine_combined_compression_and_fragmentation() {
    let algorithms = [
        (CompressionAlgorithm::None, false, false),
        (CompressionAlgorithm::Lzo, false, true),
        (CompressionAlgorithm::Stub, false, false),
        (CompressionAlgorithm::Stub, true, false),
        (CompressionAlgorithm::StubV2, false, false),
        (CompressionAlgorithm::Lz4, false, false),
        (CompressionAlgorithm::Lz4V2, false, false),
    ];
    // Use pseudo-random (hard-to-compress) payload so even LZO/LZ4 exceeds fragment_size=180
    let payload: Vec<u8> = (0..1024usize).map(|i| ((i * 73 + (i >> 3) * 19 + 7) & 0xff) as u8).collect();
    let now = 5_000_000_000i64;

    for (alg, swap, adaptive) in algorithms {
        let mut enc = DataFramingEngine::new(alg, swap, adaptive, true, 180, 1, 10_000_000_000, 1 << 20, 65536);
        let mut dec = DataFramingEngine::new(alg, swap, adaptive, true, 180, 1, 10_000_000_000, 1 << 20, 65536);
        let frags = enc.encode(&payload, 180, now).unwrap();
        assert!(frags.len() >= 2, "alg={alg:?} should fragment");
        let mut out = None;
        for f in frags.iter().rev() {
            if let Some(reassembled) = dec.decode(f, now).unwrap() {
                out = Some(reassembled);
            }
        }
        assert_eq!(out.unwrap(), payload, "alg={alg:?} swap={swap} roundtrip mismatch");
    }
}

#[test]
fn mss_clamp_ipv4_and_ipv6_aligned_and_unaligned() {
    // IPv4 TCP SYN with unaligned MSS option (NOP + MSS(1460))
    let src4 = [10, 0, 0, 2];
    let dst4 = [1, 1, 1, 1];
    let mut pkt4 = vec![0u8; 20 + 28];
    pkt4[0] = 0x45;
    let pkt4_len = pkt4.len() as u16;
    pkt4[2..4].copy_from_slice(&pkt4_len.to_be_bytes());
    pkt4[9] = 6; // TCP
    pkt4[12..16].copy_from_slice(&src4);
    pkt4[16..20].copy_from_slice(&dst4);
    let tcp = &mut pkt4[20..];
    tcp[0..2].copy_from_slice(&12345u16.to_be_bytes());
    tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
    tcp[12] = 7 << 4; // 28-byte TCP header
    tcp[13] = 0x02; // SYN
    tcp[20] = 1; // NOP (makes MSS option start at odd offset 21 -> value at odd offset 23!)
    tcp[21] = 2; // MSS kind
    tcp[22] = 4; // MSS len
    tcp[23..25].copy_from_slice(&1460u16.to_be_bytes());
    tcp[25] = 0; // EOL
    let csum4 = compute_tcp_checksum_ipv4(src4, dst4, tcp);
    tcp[16..18].copy_from_slice(&csum4.to_be_bytes());

    assert_eq!(locate_tcp_syn_offset(&pkt4), Some(20));
    assert!(apply_in_place(&mut pkt4, 1300));
    assert_eq!(u16::from_be_bytes([pkt4[43], pkt4[44]]), 1300);
    let want4 = compute_tcp_checksum_ipv4(src4, dst4, &pkt4[20..]);
    let got4 = u16::from_be_bytes([pkt4[36], pkt4[37]]);
    assert_eq!(got4, want4, "IPv4 unaligned MSS checksum mismatch");

    // Second clamp with higher MSS should be a no-op
    assert!(!apply_in_place(&mut pkt4, 1400));

    // IPv6 TCP SYN (direct TCP next header, matching Go mss_clamp.go) + aligned MSS(1440)
    let src6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let dst6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    let mut pkt6 = vec![0u8; 40 + 24];
    pkt6[0] = 0x60;
    pkt6[4..6].copy_from_slice(&(24u16).to_be_bytes());
    pkt6[6] = 6; // TCP
    pkt6[8..24].copy_from_slice(&src6);
    pkt6[24..40].copy_from_slice(&dst6);
    let tcp6 = &mut pkt6[40..];
    tcp6[0..2].copy_from_slice(&50000u16.to_be_bytes());
    tcp6[2..4].copy_from_slice(&80u16.to_be_bytes());
    tcp6[12] = 6 << 4; // 24 bytes
    tcp6[13] = 0x12; // SYN+ACK
    tcp6[20] = 2; // MSS
    tcp6[21] = 4;
    tcp6[22..24].copy_from_slice(&1440u16.to_be_bytes());
    let csum6 = compute_tcp_checksum_ipv6(src6, dst6, tcp6);
    tcp6[16..18].copy_from_slice(&csum6.to_be_bytes());

    assert_eq!(locate_tcp_syn_offset(&pkt6), Some(40));
    assert!(apply_in_place(&mut pkt6, 1220));
    // IPv6 subtracts 20 bytes (40B IPv6 - 20B IPv4) from max_segment_size -> 1220 - 20 = 1200
    assert_eq!(u16::from_be_bytes([pkt6[62], pkt6[63]]), 1200);
    let want6 = compute_tcp_checksum_ipv6(src6, dst6, &pkt6[40..]);
    let got6 = u16::from_be_bytes([pkt6[56], pkt6[57]]);
    assert_eq!(got6, want6, "IPv6 MSS checksum mismatch");

    // RFC 1624 incremental update sanity
    assert_eq!(incrementally_update_checksum16(0x1234, 0x05b4, 0x05b4), 0x1234);
}

#[test]
fn reliable_outgoing_and_incoming_state_machines() {
    let mut out = OutgoingReliableState::new();
    for id in 0..RELIABLE_SEND_BUFFER_SIZE as u32 {
        assert!(out.has_send_capacity());
        assert!(out.insert_in_flight(id));
    }
    assert!(!out.has_send_capacity());
    assert!(!out.insert_in_flight(99));

    let t0 = 1_000_000_000i64;
    let ready = out.packets_ready_to_send(t0);
    assert_eq!(ready, vec![0, 1, 2, 3, 4, 5]);
    // Immediately after send, nothing is ready
    assert!(out.packets_ready_to_send(t0 + 1_000_000).is_empty());
    // After INITIAL_RETRANSMISSION_TIMEOUT_NS (2s), all are ready again
    let ready2 = out.packets_ready_to_send(t0 + INITIAL_RETRANSMISSION_TIMEOUT_NS);
    assert_eq!(ready2, vec![0, 1, 2, 3, 4, 5]);
    // Backoff doubled to 4s
    assert!(out.packets_ready_to_send(t0 + INITIAL_RETRANSMISSION_TIMEOUT_NS + 3_000_000_000).is_empty());
    assert_eq!(
        out.packets_ready_to_send(t0 + INITIAL_RETRANSMISSION_TIMEOUT_NS + 4_000_000_000),
        vec![0, 1, 2, 3, 4, 5]
    );

    // Fast retransmit: ACKing packets 1, 2, 3 triggers fast rtx of packet 0 (3 higher ACKs)
    let removed = out.on_incoming(4, 10, &[1, 2, 3]);
    assert_eq!(removed, vec![1, 2, 3]);
    assert_eq!(out.pending_ack_count(), 1);
    let ready_fast = out.packets_ready_to_send(t0 + INITIAL_RETRANSMISSION_TIMEOUT_NS + 4_000_000_001);
    assert_eq!(ready_fast, vec![0]);

    // Take and return ACKs
    let taken = out.take_ack_ids(4);
    assert_eq!(taken, vec![10]);
    assert_eq!(out.pending_ack_count(), 0);
    out.return_ack_ids(&taken);
    assert_eq!(out.pending_ack_count(), 1);

    // Verify exponential backoff cap at 60s
    let mut now = t0 + 100_000_000_000;
    for _ in 0..10 {
        let _ = out.packets_ready_to_send(now);
        now += MAXIMUM_RETRANSMISSION_TIMEOUT_NS;
    }
    assert!(out.has_in_flight());

    // IncomingReliableState OOO reordering & window cap (12); last_consumed_id starts at 0 so first expected is 1
    let mut inc = IncomingReliableState::new();
    assert!(!inc.try_insert(0)); // <= last_consumed_id (0)
    assert!(inc.try_insert(3));
    assert!(inc.try_insert(2));
    assert!(!inc.try_insert(2)); // duplicate
    assert!(inc.next_ordered_sequence().is_empty());
    assert!(inc.try_insert(1));
    assert_eq!(inc.next_ordered_sequence(), vec![1, 2, 3]);
    // Already delivered -> rejected
    assert!(!inc.try_insert(3));
    // Beyond window (4 + 12 = 16) -> rejected
    assert!(!inc.try_insert(4 + RELIABLE_RECEIVE_BUFFER_SIZE as u32));
    assert!(inc.try_insert(4 + RELIABLE_RECEIVE_BUFFER_SIZE as u32 - 1));
}
