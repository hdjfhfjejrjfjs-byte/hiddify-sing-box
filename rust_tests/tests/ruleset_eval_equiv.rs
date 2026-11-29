use hiddify_srs::ruleset_eval::{
    compile_ruleset, decode_match_input, MatchInput, RULE_MATCH_DESTINATION_ADDRESS,
    RULE_MATCH_DESTINATION_PORT,
};

fn push_u16(b: &mut Vec<u8>, v: u16) {
    b.extend_from_slice(&v.to_le_bytes());
}
fn push_u32(b: &mut Vec<u8>, v: u32) {
    b.extend_from_slice(&v.to_le_bytes());
}
fn push_str(b: &mut Vec<u8>, s: &str) {
    push_u32(b, s.len() as u32);
    b.extend_from_slice(s.as_bytes());
}
fn push_str_list(b: &mut Vec<u8>, list: &[&str]) {
    push_u32(b, list.len() as u32);
    for s in list {
        push_str(b, s);
    }
}

#[test]
fn ruleset_eval_logical_invert_and_deferred_ipcidr() {
    // Build a logical AND rule:
    //   child 0: domain_suffix=["example.com"] AND port=[443]
    //   child 1: dest_ipset=[10.0.0.0/8] (tests deferred destination IP CIDR!)
    let mut spec = Vec::new();
    push_u32(&mut spec, 1); // 1 top-level rule
    spec.push(1); // NODE_LOGICAL_AND
    spec.push(0); // invert = false
    push_u32(&mut spec, 2); // 2 children

    // Child 0: default, domain_suffix=["example.com"], dest_ports=[443]
    spec.push(0); // NODE_DEFAULT
    spec.push(0); // invert = false
    spec.push(3); // F_DOMAINS
    push_str_list(&mut spec, &[]);
    push_str_list(&mut spec, &["example.com"]);
    spec.push(11); // F_DEST_PORTS
    push_u32(&mut spec, 1);
    push_u16(&mut spec, 443);
    spec.push(0xFF); // F_END

    // Child 1: default, dest_ipset = 10.0.0.0..=10.255.255.255
    spec.push(0); // NODE_DEFAULT
    spec.push(0); // invert = false
    spec.push(8); // F_DEST_IPSET
    push_u32(&mut spec, 1); // 1 v4 range
    push_u32(&mut spec, u32::from_be_bytes([10, 0, 0, 0]));
    push_u32(&mut spec, u32::from_be_bytes([10, 255, 255, 255]));
    push_u32(&mut spec, 0); // 0 v6 ranges
    spec.push(0xFF);

    let rs = compile_ruleset(&spec).unwrap();

    // Exact match
    let mut inp = MatchInput {
        domain_lower: "api.example.com",
        dest_port: 443,
        dest_ips: vec![&[10, 1, 2, 3]],
        ..Default::default()
    };
    let out = rs.match_any(&inp);
    assert!(out.matched);
    assert_eq!(out.deferred_groups, 0);

    // Wrong IP fails
    inp.dest_ips = vec![&[1, 1, 1, 1]];
    assert!(!rs.match_any(&inp).matched);

    // With ignore_dest_ip_cidr_match = true: child 1 defers DESTINATION_ADDRESS
    inp.ignore_dest_ip_cidr_match = true;
    let out_def = rs.match_any(&inp);
    assert!(out_def.matched);
    assert_eq!(out_def.deferred_groups, RULE_MATCH_DESTINATION_ADDRESS);

    // Also test eval_single_for_merge on a single default rule
    let mut single_spec = Vec::new();
    push_u32(&mut single_spec, 1);
    single_spec.push(0); // NODE_DEFAULT
    single_spec.push(0);
    single_spec.push(11); // F_DEST_PORTS
    push_u32(&mut single_spec, 1);
    push_u16(&mut single_spec, 80);
    single_spec.push(0xFF);
    let rs2 = compile_ruleset(&single_spec).unwrap();
    let merge = rs2
        .eval_single_for_merge(&MatchInput {
            dest_port: 80,
            ..Default::default()
        })
        .unwrap();
    assert!(merge.items_matched);
    assert_eq!(merge.required, RULE_MATCH_DESTINATION_PORT);
    assert_eq!(merge.satisfied, RULE_MATCH_DESTINATION_PORT);
}

#[test]
fn ruleset_decode_match_input_roundtrip() {
    let mut b = Vec::new();
    b.push((1 << 0) | (1 << 5)); // has_process_info + ignore_dest_ip_cidr
    push_u16(&mut b, 1); // A
    push_u16(&mut b, 50000);
    push_u16(&mut b, 443);
    push_str(&mut b, "tcp");
    push_str(&mut b, "sub.test.org");
    b.push(4);
    b.extend_from_slice(&[192, 168, 1, 10]);
    push_u32(&mut b, 1);
    b.push(4);
    b.extend_from_slice(&[8, 8, 8, 8]);
    push_str(&mut b, "tun0");
    push_str(&mut b, "proxy0");
    push_str_list(&mut b, &["/usr/bin/curl"]);
    push_str_list(&mut b, &["curl"]);
    push_str_list(&mut b, &["com.example.app"]);

    let inp = decode_match_input(&b).unwrap();
    assert_eq!(inp.query_type, 1);
    assert_eq!(inp.source_port, 50000);
    assert_eq!(inp.dest_port, 443);
    assert_eq!(inp.network, "tcp");
    assert_eq!(inp.domain_lower, "sub.test.org");
    assert_eq!(inp.source_ip, &[192, 168, 1, 10]);
    assert_eq!(inp.dest_ips, vec![&[8u8, 8, 8, 8][..]]);
    assert!(inp.has_process_info);
    assert!(inp.ignore_dest_ip_cidr_match);
    assert_eq!(inp.process_names, vec!["curl"]);
}
