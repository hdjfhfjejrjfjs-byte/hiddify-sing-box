use hiddify_wg::awg_tags::{
    generate_random_bytes, generate_random_junk, parse_magic_header, parse_tag_spec,
};
use hiddify_wg::noise::{
    consume_initiation_stage1, consume_initiation_stage2, consume_response, create_initiation,
    create_response, derive_session_keys, initial_chain_key, initial_hash,
};
use hiddify_wg::noise_kdf::{x25519_public_key, x25519_shared_secret};
use hiddify_wg::replay::ReplayFilter;
use hiddify_wg::tai64n::{after, stamp};
use hiddify_wg::transport::{WgAead, AEAD_TAG_SIZE};

#[test]
fn replay_filter_rfc6479_window_and_limits() {
    let mut f = ReplayFilter::new();
    let limit = u64::MAX - 10;

    // Basic accept + duplicate rejection
    assert!(f.validate_counter(0, limit));
    assert!(!f.validate_counter(0, limit));
    assert!(f.validate_counter(1, limit));
    assert!(f.validate_counter(100, limit));
    assert!(!f.validate_counter(100, limit));
    // Out-of-order within window
    assert!(f.validate_counter(50, limit));
    assert!(!f.validate_counter(50, limit));

    // Jump far ahead so old counters fall behind window (~8192)
    assert!(f.validate_counter(20_000, limit));
    assert!(!f.validate_counter(5_000, limit));
    assert!(f.validate_counter(19_999, limit));
    assert!(!f.validate_counter(19_999, limit));

    // Counter at or above limit must fail
    assert!(!f.validate_counter(limit, limit));
    assert!(!f.validate_counter(limit + 1, limit));

    // Reset restores clean window
    f.reset();
    assert!(f.validate_counter(0, limit));
}

#[test]
fn tai64n_monotonic_encoding() {
    let t1 = stamp(1_700_000_000, 100_000_000);
    let t2 = stamp(1_700_000_000, 200_000_000);
    let t3 = stamp(1_700_000_001, 0);
    assert!(after(&t2, &t1));
    assert!(after(&t3, &t2));
    assert!(!after(&t1, &t2));
    assert!(!after(&t1, &t1));
    // Lower 24 bits of nanoseconds are whitened (masked to 0)
    let a = stamp(1_700_000_000, 0x05_00_00_01);
    let b = stamp(1_700_000_000, 0x05_ff_ff_ff);
    assert_eq!(a, b);
}

#[test]
fn noise_ikpsk2_full_handshake_and_tamper_rejection() {
    let mut init_priv = [0u8; 32];
    let mut resp_priv = [0u8; 32];
    let mut psk = [0u8; 32];
    for i in 0..32 {
        init_priv[i] = (i as u8).wrapping_mul(7).wrapping_add(1);
        resp_priv[i] = (i as u8).wrapping_mul(13).wrapping_add(5);
        psk[i] = (i as u8).wrapping_mul(19).wrapping_add(3);
    }
    let init_pub = x25519_public_key(&init_priv);
    let resp_pub = x25519_public_key(&resp_priv);
    let precomputed_ss = x25519_shared_secret(&init_priv, &resp_pub).unwrap();
    let precomputed_ss_resp = x25519_shared_secret(&resp_priv, &init_pub).unwrap();
    assert_eq!(precomputed_ss, precomputed_ss_resp);

    // Sanity check initial constants are non-zero
    assert_ne!(initial_chain_key(), [0u8; 32]);
    assert_ne!(initial_hash(), [0u8; 32]);

    // 1. Initiator creates initiation
    let init = create_initiation(&init_pub, &resp_pub, &precomputed_ss, 1_700_000_123, 500_000_000)
        .expect("create_initiation");

    // 2. Responder consumes initiation stage 1 & stage 2
    let st1 = consume_initiation_stage1(&resp_priv, &resp_pub, &init.ephemeral_pub, &init.enc_static)
        .expect("consume stage1");
    assert_eq!(st1.peer_pk, init_pub);

    let st2 = consume_initiation_stage2(
        &st1.chain_key,
        &st1.hash,
        &precomputed_ss_resp,
        &init.enc_timestamp,
    )
    .expect("consume stage2");
    assert_eq!(st2.chain_key, init.chain_key);
    assert_eq!(st2.hash, init.hash);

    // Tampered enc_static must fail
    let mut bad_static = init.enc_static;
    bad_static[0] ^= 0x01;
    assert!(consume_initiation_stage1(&resp_priv, &resp_pub, &init.ephemeral_pub, &bad_static).is_err());

    // 3. Responder creates response
    let resp = create_response(
        &st2.chain_key,
        &st2.hash,
        &init.ephemeral_pub,
        &init_pub,
        &psk,
    )
    .expect("create_response");

    // 4. Initiator consumes response
    let fin = consume_response(
        &init.chain_key,
        &init.hash,
        &init.local_ephemeral,
        &init_priv,
        &psk,
        &resp.ephemeral_pub,
        &resp.enc_empty,
    )
    .expect("consume_response");
    assert_eq!(fin.chain_key, resp.chain_key);
    assert_eq!(fin.hash, resp.hash);

    // Wrong PSK must fail
    let mut bad_psk = psk;
    bad_psk[31] ^= 0x80;
    assert!(consume_response(
        &init.chain_key,
        &init.hash,
        &init.local_ephemeral,
        &init_priv,
        &bad_psk,
        &resp.ephemeral_pub,
        &resp.enc_empty,
    )
    .is_err());

    // 5. Session keys match cross-directionally
    let (init_send, init_recv) = derive_session_keys(&fin.chain_key, true);
    let (resp_send, resp_recv) = derive_session_keys(&resp.chain_key, false);
    assert_eq!(init_send, resp_recv);
    assert_eq!(init_recv, resp_send);

    // 6. Transport AEAD seal/open using derived session keys
    let sender = WgAead::new(&init_send);
    let receiver = WgAead::new(&resp_recv);
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&42u64.to_le_bytes());
    let plain = b"WireGuard transport packet payload";
    let mut buf = vec![0u8; plain.len() + AEAD_TAG_SIZE];
    buf[..plain.len()].copy_from_slice(plain);
    let ct_len = sender.seal_in_place(&nonce, b"aad", &mut buf, plain.len()).unwrap();
    assert_eq!(ct_len, plain.len() + AEAD_TAG_SIZE);

    // Tamper check
    let mut tampered = buf.clone();
    tampered[0] ^= 0xff;
    assert!(receiver.open_in_place(&nonce, b"aad", &mut tampered, ct_len).is_err());

    let pt_len = receiver.open_in_place(&nonce, b"aad", &mut buf, ct_len).unwrap();
    assert_eq!(&buf[..pt_len], plain);
}

#[test]
fn awg_tags_and_magic_header_parsing() {
    assert_eq!(parse_magic_header("12345-12345").unwrap(), (12345, 12345));
    assert_eq!(parse_magic_header("100-200").unwrap(), (100, 200));
    assert!(parse_magic_header("12345").is_err());
    assert!(parse_magic_header("200-100").is_err());
    assert!(parse_magic_header("not-a-number").is_err());

    let spec = parse_tag_spec("<b 0xdeadbeef><c><t><r 16><wt 25>").unwrap();
    assert_eq!(spec.packet_size, 4 + 8 + 8 + 16);
    let (pkt, wait_ms) = spec.generate(0x0102030405060708, 0x65001122);
    assert_eq!(wait_ms, 25);
    assert_eq!(pkt.len(), 36);
    assert_eq!(&pkt[0..4], &[0xde, 0xad, 0xbe, 0xef]);
    assert_eq!(&pkt[4..12], &0x0102030405060708u64.to_be_bytes());
    assert_eq!(&pkt[12..20], &0x65001122u64.to_be_bytes());

    assert!(parse_tag_spec("<unknown 1>").is_err());
    assert!(parse_tag_spec("<r abc>").is_err());
    assert!(parse_tag_spec("<r 1001>").is_err());

    let junk = generate_random_junk(5, 10, 20);
    assert_eq!(junk.len(), 5);
    for p in &junk {
        assert!((10..=20).contains(&p.len()));
    }
    assert_eq!(generate_random_bytes(32).len(), 32);
}
