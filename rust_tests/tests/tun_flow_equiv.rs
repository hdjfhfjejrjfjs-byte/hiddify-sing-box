use hiddify_tun::checksum::checksum_sum;
use hiddify_tun::flow_fragment::{FragmentKey, FragmentLookup, FragmentTable, FRAGMENT_TIMEOUT_NS};
use hiddify_tun::flow_nat::{allocate_selector, within_ranges, FlowKey, FlowTable, SelectorRange};
use hiddify_tun::flow_parse::{
    ip_transport_protocol, parse_embedded, parse_forward_packet, parse_fragment,
    skip_ipv6_ext_headers, ICMPV4_DST_UNREACHABLE, ICMPV4_ECHO, ICMPV6_PACKET_TOO_BIG,
    IPV4_VERSION, IPV6_EXT_FRAGMENT, IPV6_EXT_ROUTING, IPV6_VERSION, PROTO_ICMPV4, PROTO_ICMPV6,
    PROTO_TCP, PROTO_UDP,
};
use hiddify_tun::flow_rewrite::{
    apply_rewrite, clamp_tcp_mss, recompute_checksums, rewrite_embedded_side, RewriteRule,
};
use hiddify_tun::icmp_error::{
    build_icmp_error, build_icmpv4_error_direct, build_icmpv6_error_direct,
    ICMP_ERR_ADDR_UNREACHABLE, ICMP_ERR_HOP_LIMIT_EXCEEDED, ICMP_ERR_NO_ROUTE,
    ICMP_ERR_PACKET_TOO_BIG, ICMP_ERR_PORT_UNREACHABLE, ICMP_ERR_SOURCE_POLICY,
};

fn build_ipv4_tcp_syn(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, mss: u16) -> Vec<u8> {
    let mut pkt = vec![0u8; 20 + 24 + 8];
    pkt[0] = 0x45;
    let total = pkt.len() as u16;
    pkt[2..4].copy_from_slice(&total.to_be_bytes());
    pkt[8] = 64; // TTL
    pkt[9] = PROTO_TCP;
    pkt[12..16].copy_from_slice(&src);
    pkt[16..20].copy_from_slice(&dst);

    let tcp = &mut pkt[20..];
    tcp[0..2].copy_from_slice(&sport.to_be_bytes());
    tcp[2..4].copy_from_slice(&dport.to_be_bytes());
    tcp[12] = 6 << 4; // 24-byte header
    tcp[13] = 0x02; // SYN
    tcp[20] = 2; // MSS
    tcp[21] = 4;
    tcp[22..24].copy_from_slice(&mss.to_be_bytes());
    tcp[24..32].copy_from_slice(b"payload!");

    recompute_checksums(&mut pkt, IPV4_VERSION, PROTO_TCP, 20, 32);
    pkt
}

fn build_ipv6_udp(src: [u8; 16], dst: [u8; 16], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let mut pkt = vec![0u8; 40 + udp_len as usize];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&udp_len.to_be_bytes());
    pkt[6] = PROTO_UDP;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src);
    pkt[24..40].copy_from_slice(&dst);

    let udp = &mut pkt[40..];
    udp[0..2].copy_from_slice(&sport.to_be_bytes());
    udp[2..4].copy_from_slice(&dport.to_be_bytes());
    udp[4..6].copy_from_slice(&udp_len.to_be_bytes());
    udp[8..].copy_from_slice(payload);

    recompute_checksums(&mut pkt, IPV6_VERSION, PROTO_UDP, 40, udp_len as usize);
    pkt
}

#[test]
fn parse_and_rewrite_ipv4_tcp_checksum_equivalence() {
    let src = [10, 0, 0, 5];
    let dst = [192, 0, 2, 10];
    let mut pkt = build_ipv4_tcp_syn(src, dst, 54321, 443, 1460);

    let parsed = parse_forward_packet(&pkt).expect("parse ipv4 tcp");
    assert_eq!(parsed.ip_version, IPV4_VERSION);
    assert_eq!(parsed.protocol, PROTO_TCP);
    assert_eq!(parsed.transport_offset, 20);
    assert_eq!(parsed.src_port, 54321);
    assert_eq!(parsed.dst_port, 443);
    assert_eq!(parsed.tcp_flags, 0x02);
    assert!(parsed.has_flow);
    assert!(!parsed.fragment);
    assert_eq!(ip_transport_protocol(&pkt), Some(PROTO_TCP));

    // Apply incremental NAT rewrite (src + dst addr & ports)
    let mut rule = RewriteRule::default();
    rule.has_src_addr = true;
    rule.src_addr[..4].copy_from_slice(&[198, 51, 100, 7]);
    rule.src_addr_len = 4;
    rule.rewrite_src_port = true;
    rule.src_port = 60000;
    rule.has_dst_addr = true;
    rule.dst_addr[..4].copy_from_slice(&[203, 0, 113, 9]);
    rule.dst_addr_len = 4;
    rule.rewrite_dst_port = true;
    rule.dst_port = 8443;

    apply_rewrite(
        &mut pkt,
        parsed.ip_version,
        parsed.protocol,
        parsed.transport_offset,
        parsed.transport_len,
        &rule,
    );

    // Compare incrementally updated checksums against full recompute (bit-exact)
    let mut full = pkt.clone();
    recompute_checksums(&mut full, IPV4_VERSION, PROTO_TCP, 20, parsed.transport_len);
    assert_eq!(pkt, full, "incremental NAT rewrite must match full recompute bit-for-bit");

    // Clamp MSS (matches Go clampTCPMSS: modifies MSS option, caller calls recomputeChecksums)
    clamp_tcp_mss(&mut pkt, PROTO_TCP, 20, parsed.transport_len, 1320);
    assert_eq!(u16::from_be_bytes([pkt[42], pkt[43]]), 1280);
    recompute_checksums(&mut pkt, IPV4_VERSION, PROTO_TCP, 20, parsed.transport_len);
    assert_eq!(checksum_sum(&pkt[..20], 0), 0xffff);
}

#[test]
fn parse_and_rewrite_ipv6_udp_and_ext_headers() {
    let src = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let dst = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    let mut pkt = build_ipv6_udp(src, dst, 1234, 53, b"dns-query");

    let parsed = parse_forward_packet(&pkt).expect("parse ipv6 udp");
    assert_eq!(parsed.ip_version, IPV6_VERSION);
    assert_eq!(parsed.protocol, PROTO_UDP);
    assert_eq!(parsed.src_port, 1234);
    assert_eq!(parsed.dst_port, 53);

    let mut rule = RewriteRule::default();
    rule.has_src_addr = true;
    rule.src_addr = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9];
    rule.src_addr_len = 16;
    rule.rewrite_src_port = true;
    rule.src_port = 55555;

    apply_rewrite(&mut pkt, IPV6_VERSION, PROTO_UDP, 40, parsed.transport_len, &rule);
    let mut full = pkt.clone();
    recompute_checksums(&mut full, IPV6_VERSION, PROTO_UDP, 40, parsed.transport_len);
    assert_eq!(pkt, full);

    // IPv6 extension header skipping (matches Go skipIPv6ExtensionHeaders: stops at Fragment header)
    let mut ext_payload = vec![0u8; 8 + 8 + 8];
    ext_payload[0] = IPV6_EXT_FRAGMENT; // next header after Routing
    ext_payload[1] = 0; // 8 bytes
    ext_payload[8] = PROTO_UDP; // next header after Fragment
    ext_payload[10..12].copy_from_slice(&((1u16 << 3) | 1).to_be_bytes()); // offset=8, MF=1
    let (proto, skip, is_frag, present) = skip_ipv6_ext_headers(IPV6_EXT_ROUTING, &ext_payload);
    assert_eq!(proto, IPV6_EXT_FRAGMENT);
    assert_eq!(skip, 8);
    assert!(is_frag);
    assert!(!present);

    // Without fragment header, skips Routing straight to UDP
    ext_payload[0] = PROTO_UDP;
    let (proto2, skip2, is_frag2, present2) = skip_ipv6_ext_headers(IPV6_EXT_ROUTING, &ext_payload);
    assert_eq!(proto2, PROTO_UDP);
    assert_eq!(skip2, 8);
    assert!(!is_frag2);
    assert!(present2);
}

#[test]
fn fragment_parse_and_table_lifecycle() {
    // IPv4 fragment packet (MF=1, offset=0)
    let mut pkt = vec![0u8; 20 + 24];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(44u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
    pkt[6..8].copy_from_slice(&0x2000u16.to_be_bytes()); // MF=1, offset=0
    pkt[9] = PROTO_UDP;
    pkt[12..16].copy_from_slice(&[10, 1, 2, 3]);
    pkt[16..20].copy_from_slice(&[10, 1, 2, 4]);

    let info = parse_fragment(&pkt).expect("parse ipv4 fragment");
    assert_eq!(info.id, 0x1234);
    assert_eq!(info.offset, 0);
    assert!(info.more);
    assert_eq!(info.payload_offset, 20);
    assert_eq!(info.payload_len, 24);

    let mut table = FragmentTable::new();
    let key = FragmentKey {
        is_v6: 0,
        src: [10, 1, 2, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        dst: [10, 1, 2, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        protocol: PROTO_UDP,
        id: 0x1234,
    };

    let t0 = 1_000_000_000i64;
    let (ok, evicted) = table.insert(key, 77, 24, t0);
    assert!(ok);
    assert!(evicted.is_empty());

    // Second (final) fragment completes reassembly (total=48, received=24+24=48)
    assert_eq!(
        table.lookup(&key, 24, 24, false, t0 + 100_000_000),
        FragmentLookup::Found {
            entry_id: 77,
            completed: true
        }
    );
    // Entry should now be removed
    assert_eq!(
        table.lookup(&key, 24, 24, false, t0 + 200_000_000),
        FragmentLookup::NotFound
    );

    // Expiry check returns Expired(88) and removes entry
    assert!(table.insert(key, 88, 16, t0).0);
    assert_eq!(
        table.lookup(&key, 16, 16, true, t0 + FRAGMENT_TIMEOUT_NS + 1),
        FragmentLookup::Expired(88)
    );
    assert_eq!(
        table.lookup(&key, 16, 16, true, t0 + FRAGMENT_TIMEOUT_NS + 2),
        FragmentLookup::NotFound
    );
}

#[test]
fn flow_nat_table_and_selector_allocation() {
    let ranges = [
        SelectorRange { start: 49152, count: 4 },
        SelectorRange { start: 50000, count: 2 },
    ];
    assert!(within_ranges(&ranges, 49152));
    assert!(within_ranges(&ranges, 49155));
    assert!(!within_ranges(&ranges, 49156));
    assert!(within_ranges(&ranges, 50001));

    let mut counter = 0u32;
    let mut claimed = Vec::new();
    for _ in 0..6 {
        let sel = allocate_selector(&ranges, &mut counter, |cand| {
            if claimed.contains(&cand) {
                false
            } else {
                claimed.push(cand);
                true
            }
        })
        .expect("selector available");
        assert!(within_ranges(&ranges, sel));
    }
    // Exhausted
    assert!(allocate_selector(&ranges, &mut counter, |_| false).is_none());

    let mut tbl = FlowTable::new();
    let k = FlowKey {
        protocol: PROTO_TCP,
        is_v6: 0,
        src_addr: [10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        src_port: 12345,
        dst_addr: [1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        dst_port: 443,
    };
    assert!(tbl.insert_if_absent(k, 100));
    assert!(!tbl.insert_if_absent(k, 200));
    assert_eq!(tbl.lookup(&k), Some(100));
    tbl.replace(k, 200);
    assert_eq!(tbl.lookup(&k), Some(200));
    assert!(!tbl.delete_if_matches(&k, 100));
    assert!(tbl.delete_if_matches(&k, 200));
    assert_eq!(tbl.lookup(&k), None);
}

#[test]
fn icmp_error_synthesis_and_embedded_rewrite() {
    let src4 = [10, 0, 0, 2];
    let dst4 = [192, 0, 2, 1];
    let orig4 = build_ipv4_tcp_syn(src4, dst4, 40000, 80, 1460);

    let router_ip = [10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let router_ip4 = [10, 0, 0, 1];
    for err_type in [
        ICMP_ERR_NO_ROUTE,
        ICMP_ERR_ADDR_UNREACHABLE,
        ICMP_ERR_PORT_UNREACHABLE,
        ICMP_ERR_SOURCE_POLICY,
        ICMP_ERR_HOP_LIMIT_EXCEEDED,
        ICMP_ERR_PACKET_TOO_BIG,
    ] {
        let icmp = build_icmp_error(&orig4, err_type, true, false, &router_ip, 1400, 0)
            .expect("build ipv4 icmp error");
        assert_eq!(icmp[0] >> 4, IPV4_VERSION);
        assert_eq!(icmp[9], PROTO_ICMPV4);
        // Verify IPv4 header checksum & ICMP checksum fold to 0xffff
        assert_eq!(checksum_sum(&icmp[..20], 0), 0xffff);
        assert_eq!(checksum_sum(&icmp[20..], 0), 0xffff);

        // Parse embedded inner packet inside ICMP error
        let emb = parse_embedded(&icmp[28..]).expect("parse embedded ipv4");
        assert_eq!(emb.ip_version, IPV4_VERSION);
        assert_eq!(emb.protocol, PROTO_TCP);
        assert_eq!(emb.src_port, 40000);
        assert_eq!(emb.dst_port, 80);

        // Rewrite embedded side
        let mut inner = icmp[28..].to_vec();
        rewrite_embedded_side(&mut inner, emb.ip_version, emb.protocol, emb.payload_offset, &[172, 16, 0, 9], 55555, true, false);
        let emb2 = parse_embedded(&inner).unwrap();
        assert_eq!(&emb2.src_addr[..4], &[172, 16, 0, 9]);
        assert_eq!(emb2.src_port, 55555);
    }

    // Do not send ICMP error in response to an ICMP error
    let icmp_err_pkt = build_icmpv4_error_direct(&orig4, ICMP_ERR_PORT_UNREACHABLE, &router_ip4, 1400, 0);
    assert_eq!(icmp_err_pkt[20], ICMPV4_DST_UNREACHABLE);
    assert!(build_icmp_error(&icmp_err_pkt, ICMP_ERR_NO_ROUTE, true, false, &router_ip, 1400, 0).is_none());

    // IPv6 Packet Too Big
    let src6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let dst6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    let orig6 = build_ipv6_udp(src6, dst6, 1234, 53, &[0xab; 100]);
    let router6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfe];
    let ptb = build_icmpv6_error_direct(&orig6, ICMP_ERR_PACKET_TOO_BIG, &router6, 1280, 0);
    assert_eq!(ptb[0] >> 4, IPV6_VERSION);
    assert_eq!(ptb[6], PROTO_ICMPV6);
    assert_eq!(ptb[40], ICMPV6_PACKET_TOO_BIG);
    assert_eq!(u32::from_be_bytes([ptb[44], ptb[45], ptb[46], ptb[47]]), 1280);

    // ICMP echo request (not an error) SHOULD allow ICMP error response
    let mut echo = vec![0u8; 28];
    echo[0] = 0x45;
    echo[2..4].copy_from_slice(&28u16.to_be_bytes());
    echo[9] = PROTO_ICMPV4;
    echo[12..16].copy_from_slice(&src4);
    echo[16..20].copy_from_slice(&dst4);
    echo[20] = ICMPV4_ECHO;
    assert!(build_icmp_error(&echo, ICMP_ERR_NO_ROUTE, true, false, &router_ip, 1500, 0).is_some());
}
