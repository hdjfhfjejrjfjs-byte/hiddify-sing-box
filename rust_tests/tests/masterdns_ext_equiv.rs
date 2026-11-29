use hiddify_dns_tunnel::masterdns_cache::{
    patch_response_for_query, DnsCacheStore, STATUS_PENDING, STATUS_READY,
};
use hiddify_dns_tunnel::masterdns_domain::{
    DomainMatcherCore, ACTION_FORMAT_ERROR, ACTION_NO_DATA, ACTION_PROCESS, DNS_RECORD_TYPE_TXT,
};
use hiddify_dns_tunnel::masterdns_frag::{CollectOutcome, FragmentStoreCore};
use hiddify_dns_tunnel::masterdns_mlq::MlqCore;

#[test]
fn masterdns_dnscache_lru_pending_and_binary_roundtrip() {
    let store = DnsCacheStore::new(64, 3_600_000_000_000, 30_000_000_000);
    let t0 = 1_700_000_000_000_000_000i64;

    let key = b"\x00\x01\x00\x01example.com";
    let r1 = store.lookup_or_create_pending(key, "example.com", 1, 1, t0);
    assert_eq!(r1.status, STATUS_PENDING);
    assert!(r1.dispatch_needed);
    assert!(store.has_pending());

    // Within pending timeout -> no redispatch
    let r2 = store.lookup_or_create_pending(key, "example.com", 1, 1, t0 + 1_000_000_000);
    assert_eq!(r2.status, STATUS_PENDING);
    assert!(!r2.dispatch_needed);

    // At pending timeout -> redispatch
    let r3 = store.lookup_or_create_pending(key, "example.com", 1, 1, t0 + 30_000_000_000);
    assert!(r3.dispatch_needed);

    // SetReady clears pending and stores normalized TXID=0x0000
    let resp = [0x12, 0x34, 0x81, 0x80, 0x00, 0x01];
    store.set_ready(key, "example.com", 1, 1, &resp, t0 + 31_000_000_000);
    assert!(!store.has_pending());

    let query = [0xAB, 0xCD, 0x01, 0x10];
    let patched = store
        .get_ready(key, &query, t0 + 32_000_000_000)
        .expect("ready response");
    assert_eq!(&patched[0..2], &[0xAB, 0xCD]);
    assert_eq!(patched, patch_response_for_query(&[0, 0, 0x81, 0x80, 0, 1], &query));

    // Binary encode/decode roundtrip
    let (cnt, bin) = store.encode_binary(t0 + 33_000_000_000).unwrap();
    assert_eq!(cnt, 1);
    assert_eq!(&bin[0..4], b"DNSC");

    let store2 = DnsCacheStore::new(64, 3_600_000_000_000, 30_000_000_000);
    let loaded = store2.decode_binary(&bin, t0 + 34_000_000_000).unwrap();
    assert_eq!(loaded, 1);
    let snap = store2.snapshot(key).unwrap();
    assert_eq!(snap.status, STATUS_READY);
    assert_eq!(snap.domain, "example.com");
}

#[test]
fn masterdns_mlq_priority_fifo_dedup_and_remove() {
    let mut q = MlqCore::new(16);
    assert_eq!(q.highest_priority(), -1);
    assert!(q.push(3, 10));
    assert!(!q.push(1, 10)); // duplicate key rejected
    assert!(q.push(1, 20));
    assert!(q.push(1, 21));
    assert!(q.push(0, 30));
    assert!(q.push(99, 40)); // out-of-range defaults to 3

    assert_eq!(q.highest_priority(), 0);
    assert_eq!(q.size(), 5);
    assert_eq!(q.count(3), 2);
    assert_eq!(q.peek(), Some((30, 0)));
    assert_eq!(q.pop(), Some((30, 0)));
    assert_eq!(q.pop(), Some((20, 1)));
    assert!(q.remove_by_key(21));
    assert_eq!(q.keys_up_to(3), vec![10, 40]);
    assert_eq!(q.clear(), vec![10, 40]);
    assert_eq!(q.size(), 0);
}

#[test]
fn masterdns_fragmentstore_reassembly_and_dedup() {
    let mut fs = FragmentStoreCore::new(16);
    let t0 = 5_000_000_000i64;
    let ret = 10_000_000_000i64;

    assert_eq!(fs.collect(1, b"world", 1, 2, t0, ret), CollectOutcome::Incomplete);
    assert_eq!(
        fs.collect(1, b"hello ", 0, 2, t0 + 100, ret),
        CollectOutcome::Complete(b"hello world".to_vec())
    );
    // Duplicate within retention
    assert_eq!(
        fs.collect(1, b"again", 0, 2, t0 + 500, ret),
        CollectOutcome::Duplicate
    );
    // After retention expires, key can be reused
    assert_eq!(
        fs.collect(1, b"fresh", 0, 1, t0 + ret + 1000, ret),
        CollectOutcome::Complete(b"fresh".to_vec())
    );
}

#[test]
fn masterdns_domainmatcher_longest_suffix_and_reasons() {
    let m = DomainMatcherCore::new(&["t.example.com.", "example.com", "EXAMPLE.COM"], 3);
    assert_eq!(m.domains(), &["t.example.com", "example.com"]);

    let d0 = m.match_question(false, "", DNS_RECORD_TYPE_TXT);
    assert_eq!(d0.action, ACTION_FORMAT_ERROR);
    assert_eq!(d0.reason, "missing-question");

    let d1 = m.match_question(true, "a.b.c.t.example.com.", DNS_RECORD_TYPE_TXT);
    assert_eq!(d1.action, ACTION_PROCESS);
    assert_eq!(d1.base_domain, "t.example.com");
    assert_eq!(d1.labels, "abc");

    let d2 = m.match_question(true, "ab.t.example.com", DNS_RECORD_TYPE_TXT);
    assert_eq!(d2.action, ACTION_NO_DATA);
    assert_eq!(d2.reason, "labels-too-short");

    let d3 = m.match_question(true, "abc.t.example.com", 1); // A instead of TXT
    assert_eq!(d3.action, ACTION_NO_DATA);
    assert_eq!(d3.reason, "unsupported-qtype");
}
