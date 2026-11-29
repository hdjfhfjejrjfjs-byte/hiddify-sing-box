use hiddify_wg::batch::{
    calculate_padding_size, wg_batch_decrypt, wg_batch_encrypt, WgBatchDecryptItem,
    WgBatchEncryptItem, AUTO_PADDING, MESSAGE_TRANSPORT_HEADER_SIZE,
};
use hiddify_wg::ratelimiter::{Ratelimiter, GARBAGE_COLLECT_TIME_NS, PACKET_COST};
use hiddify_wg::transport::{WgAead, AEAD_TAG_SIZE};

#[test]
fn wg_calculate_padding_size_matches_go() {
    assert_eq!(calculate_padding_size(0, 0), 0);
    assert_eq!(calculate_padding_size(1, 0), 15);
    assert_eq!(calculate_padding_size(16, 0), 0);
    assert_eq!(calculate_padding_size(17, 0), 15);
    assert_eq!(calculate_padding_size(1420, 1420), 0);
    assert_eq!(calculate_padding_size(1419, 1420), 1);
    assert_eq!(calculate_padding_size(1409, 1420), 11);
    assert_eq!(calculate_padding_size(1421, 1420), 15);
}

#[test]
fn wg_batch_encrypt_decrypt_roundtrip_and_tamper() {
    let key = [0x42u8; 32];
    let aead = Box::new(WgAead::new(&key));
    let handle = (&*aead as *const WgAead) as usize;

    let payloads: Vec<Vec<u8>> = vec![
        b"".to_vec(),
        b"hello wireguard!".to_vec(),
        (0u8..=255).collect(),
        vec![0xAB; 1380],
    ];
    let mut bufs: Vec<Vec<u8>> = payloads
        .iter()
        .map(|p| {
            let mut b = vec![0u8; 64 + MESSAGE_TRANSPORT_HEADER_SIZE + p.len() + 32 + AEAD_TAG_SIZE];
            b[64 + MESSAGE_TRANSPORT_HEADER_SIZE..64 + MESSAGE_TRANSPORT_HEADER_SIZE + p.len()]
                .copy_from_slice(p);
            b
        })
        .collect();

    let mut enc_items: Vec<WgBatchEncryptItem> = bufs
        .iter_mut()
        .enumerate()
        .map(|(i, b)| {
            let src_len = payloads[i].len();
            let dst_ptr = unsafe { b.as_mut_ptr().add(64) };
            let src_ptr = unsafe { dst_ptr.add(MESSAGE_TRANSPORT_HEADER_SIZE) as *const u8 };
            WgBatchEncryptItem {
                aead_handle: handle,
                msg_type: 4,
                remote_index: 0x11223344 + i as u32,
                nonce: 100 + i as u64,
                padding_size: AUTO_PADDING,
                mtu: 1420,
                src_ptr,
                src_len,
                dst_ptr,
                dst_cap: b.len() - 64,
                out_len: 0,
            }
        })
        .collect();

    unsafe { wg_batch_encrypt(&mut enc_items) };

    for (i, item) in enc_items.iter().enumerate() {
        let pad = calculate_padding_size(payloads[i].len(), 1420);
        assert_eq!(
            item.out_len as usize,
            MESSAGE_TRANSPORT_HEADER_SIZE + payloads[i].len() + pad + AEAD_TAG_SIZE
        );
        let hdr = &bufs[i][64..64 + 16];
        assert_eq!(u32::from_le_bytes(hdr[0..4].try_into().unwrap()), 4);
        assert_eq!(
            u32::from_le_bytes(hdr[4..8].try_into().unwrap()),
            0x11223344 + i as u32
        );
        assert_eq!(
            u64::from_le_bytes(hdr[8..16].try_into().unwrap()),
            100 + i as u64
        );
    }

    // Tamper with packet 2
    bufs[2][64 + MESSAGE_TRANSPORT_HEADER_SIZE + 5] ^= 0x01;

    let mut dec_items: Vec<WgBatchDecryptItem> = bufs
        .iter_mut()
        .enumerate()
        .map(|(i, b)| WgBatchDecryptItem {
            aead_handle: handle,
            pkt_ptr: unsafe { b.as_mut_ptr().add(64) },
            pkt_len: enc_items[i].out_len as usize,
            out_counter: 0,
            out_len: 0,
        })
        .collect();

    unsafe { wg_batch_decrypt(&mut dec_items) };

    for (i, item) in dec_items.iter().enumerate() {
        assert_eq!(item.out_counter, 100 + i as u64);
        if i == 2 {
            assert_eq!(item.out_len, -1);
            continue;
        }
        let pad = calculate_padding_size(payloads[i].len(), 1420);
        assert_eq!(item.out_len as usize, payloads[i].len() + pad);
        let plain = &bufs[i][64 + MESSAGE_TRANSPORT_HEADER_SIZE..64 + MESSAGE_TRANSPORT_HEADER_SIZE + payloads[i].len()];
        assert_eq!(plain, payloads[i].as_slice());
    }
}

#[test]
fn wg_ratelimiter_exact_burst_refill_and_cleanup() {
    let rl = Ratelimiter::new();
    let ip4 = [192u8, 0, 2, 1];
    let ip6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let t0: i64 = 10_000_000_000;

    // 1st packet creates entry (tokens = 4*cost), first=true
    let (ok, first) = rl.allow(&ip4, t0);
    assert!(ok && first);
    // Strict `tokens > PACKET_COST` allows 3 more immediate bursts (tokens: 4->3->2->1), then 5th denied at tokens==cost
    assert_eq!(rl.allow(&ip4, t0), (true, false));
    assert_eq!(rl.allow(&ip4, t0), (true, false));
    assert_eq!(rl.allow(&ip4, t0), (true, false));
    assert_eq!(rl.allow(&ip4, t0), (false, false));

    // After PACKET_COST + 1 ns, tokens > PACKET_COST again
    assert_eq!(rl.allow(&ip4, t0 + PACKET_COST + 1), (true, false));

    // Second IP does not set first=true
    assert_eq!(rl.allow(&ip6, t0 + PACKET_COST + 1), (true, false));

    // Cleanup within 1s keeps entries
    assert!(!rl.cleanup(t0 + PACKET_COST + 1 + GARBAGE_COLLECT_TIME_NS));
    // Cleanup strictly past 1s clears all
    assert!(rl.cleanup(t0 + PACKET_COST + 2 + GARBAGE_COLLECT_TIME_NS));
}
