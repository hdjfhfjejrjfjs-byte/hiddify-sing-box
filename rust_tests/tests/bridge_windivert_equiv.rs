use hiddify_net::windivert_filter::*;
use hiddify_tun::bridge_pkt::{
    fix_return_checksum, ip_packet_length, parse_transport, rewrite_address,
    rewrite_icmp_error_inner_source, PROTO_TCP, PROTO_UDP,
};
use hiddify_tun::checksum::{checksum_sum, pseudo_header_checksum};

#[test]
fn windivert_filter_outbound_tcp_v4_and_v6_and_inbound_ranges() {
    let (rej, flags) = encode_reject();
    assert_eq!(rej.len(), FILTER_INST_BYTES);
    assert_eq!(flags, 0);

    let (bin4, flags4) = encode_outbound_tcp(&[10, 1, 2, 3], 54321, &[1, 2, 3, 4], 443).unwrap();
    assert_eq!(flags4, FILTER_FLAG_OUTBOUND | FILTER_FLAG_IP);
    assert_eq!(bin4.len(), 7 * FILTER_INST_BYTES);
    // inst 3: IP_SRC_ADDR = 0x0A010203, arg1 = 0x0000FFFF
    let i3 = &bin4[3 * FILTER_INST_BYTES..4 * FILTER_INST_BYTES];
    assert_eq!(u32::from_le_bytes(i3[8..12].try_into().unwrap()), 0x0A01_0203);
    assert_eq!(u32::from_le_bytes(i3[12..16].try_into().unwrap()), 0x0000_FFFF);

    let (bin6, flags6) = encode_inbound_tcp_port_range(
        &[
            &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
        ],
        10000,
        20000,
    )
    .unwrap();
    assert_eq!(flags6, FILTER_FLAG_INBOUND | FILTER_FLAG_IPV6);
    assert_eq!(bin6.len(), 7 * FILTER_INST_BYTES);

    assert!(encode_outbound_tcp(&[10, 0, 0, 1], 1, &[0u8; 16], 2).is_err());
    assert!(encode_inbound_udp_port_range(&[], 1, 2).is_err());

    let (icmp4, f_icmp4) = encode_inbound_icmp_error(&[&[192, 0, 2, 1]]).unwrap();
    assert_eq!(f_icmp4, FILTER_FLAG_INBOUND | FILTER_FLAG_IP);
    assert_eq!(icmp4.len(), 6 * FILTER_INST_BYTES);
}

#[test]
fn bridge_pkt_fix_checksum_and_rewrite_v4_tcp_udp_and_icmp_inner() {
    // Build a valid IPv4 + TCP packet (20B IP + 20B TCP + 4B payload)
    let mut pkt = vec![0u8; 44];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(44u16).to_be_bytes());
    pkt[8] = 64;
    pkt[9] = PROTO_TCP;
    pkt[12..16].copy_from_slice(&[192, 0, 2, 10]);
    pkt[16..20].copy_from_slice(&[1, 1, 1, 1]);
    pkt[20..22].copy_from_slice(&(12345u16).to_be_bytes());
    pkt[22..24].copy_from_slice(&(443u16).to_be_bytes());
    pkt[32] = 0x50; // data offset = 20
    pkt[40..44].copy_from_slice(b"test");

    assert_eq!(ip_packet_length(&pkt), 44);
    fix_return_checksum(&mut pkt);

    // Verify IP header checksum sums to 0xffff
    assert_eq!(checksum_sum(&pkt[..20], 0), 0xffff);
    // Verify TCP checksum sums to 0xffff
    let pseudo = pseudo_header_checksum(PROTO_TCP, &pkt[12..16], &pkt[16..20], 24);
    assert_eq!(checksum_sum(&pkt[20..], pseudo), 0xffff);

    // Rewrite source address incrementally and confirm both checksums still validate
    assert!(rewrite_address(&mut pkt, &[10, 0, 0, 5], true));
    assert_eq!(&pkt[12..16], &[10, 0, 0, 5]);
    assert_eq!(checksum_sum(&pkt[..20], 0), 0xffff);
    let pseudo2 = pseudo_header_checksum(PROTO_TCP, &pkt[12..16], &pkt[16..20], 24);
    assert_eq!(checksum_sum(&pkt[20..], pseudo2), 0xffff);

    // Parse transport metadata
    let meta = parse_transport(&pkt, false).unwrap();
    assert_eq!(meta.protocol, PROTO_TCP);
    assert_eq!(meta.transport_offset, 20);
    assert_eq!(meta.transport_len, 24);
    assert!(meta.has_transport && !meta.fragmented);

    // Test ICMP inner source rewrite
    let mut inner = pkt.clone();
    assert!(rewrite_icmp_error_inner_source(&mut inner, &[192, 0, 2, 1], false));
    assert_eq!(&inner[12..16], &[192, 0, 2, 1]);
    assert_eq!(checksum_sum(&inner[..20], 0), 0xffff);
    let pseudo3 = pseudo_header_checksum(PROTO_TCP, &inner[12..16], &inner[16..20], 24);
    assert_eq!(checksum_sum(&inner[20..], pseudo3), 0xffff);

    // Build IPv6 + UDP packet and verify rewrite_address
    let mut pkt6 = vec![0u8; 40 + 12];
    pkt6[0] = 0x60;
    pkt6[4..6].copy_from_slice(&(12u16).to_be_bytes());
    pkt6[6] = PROTO_UDP;
    pkt6[7] = 64;
    pkt6[8..24].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    pkt6[24..40].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    pkt6[40..42].copy_from_slice(&(5000u16).to_be_bytes());
    pkt6[42..44].copy_from_slice(&(53u16).to_be_bytes());
    pkt6[44..46].copy_from_slice(&(12u16).to_be_bytes());
    pkt6[48..52].copy_from_slice(b"dns!");
    fix_return_checksum(&mut pkt6);
    assert!(rewrite_address(
        &mut pkt6,
        &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9],
        false
    ));
    let p6 = pseudo_header_checksum(PROTO_UDP, &pkt6[8..24], &pkt6[24..40], 12);
    assert_eq!(checksum_sum(&pkt6[40..], p6), 0xffff);
}
