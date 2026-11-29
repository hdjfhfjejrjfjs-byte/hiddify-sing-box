use hiddify_openvpn::compression::{CompressionAlgorithm, DataFramingEngine};
use hiddify_openvpn::data_codec::{AeadDataCodec, CbcDataCodec};
use hiddify_openvpn::pipeline::{
    decode_batch, encode_batch, pack_decoded_batch, pack_encoded_batch, CODEC_KIND_AEAD,
    CODEC_KIND_CBC, DECODE_STATUS_DECODE_ERR, DECODE_STATUS_OK, OPCODE_DATA_V1, OPCODE_DATA_V2,
};

#[test]
fn openvpn_pipeline_aead_v2_batch_roundtrip_and_replay_reject() {
    let km = vec![0x33u8; 256];
    let mut client = Box::new(AeadDataCodec::new(&km, false, "AES-256-GCM", 64, 60_000_000_000).unwrap());
    let mut server = Box::new(AeadDataCodec::new(&km, true, "AES-256-GCM", 64, 60_000_000_000).unwrap());

    let key_id = 3u8;
    let hdr = ((OPCODE_DATA_V2 & 0x1f) << 3) | (key_id & 0x07);
    let aad = [hdr, 0x01, 0x02, 0x03];
    let payloads: Vec<&[u8]> = vec![b"pkt-one", b"pkt-two-longer-payload", b"pkt-three"];
    let pids = [1u32, 2u32, 3u32];

    let encoded = unsafe {
        encode_batch(
            CODEC_KIND_AEAD,
            (&*client as *const AeadDataCodec) as usize,
            OPCODE_DATA_V2,
            key_id,
            &aad,
            &pids,
            &payloads,
        )
        .unwrap()
    };
    assert_eq!(encoded.len(), 3);
    for (i, e) in encoded.iter().enumerate() {
        assert_eq!(e.packet_id, pids[i]);
        assert_eq!(&e.raw_wire[..4], &aad);
        assert_eq!(e.aead_block_bytes as usize, e.raw_wire.len());
    }

    let packed_enc = pack_encoded_batch(&encoded);
    assert_eq!(u32::from_le_bytes(packed_enc[..4].try_into().unwrap()), 3);

    // Decode all 3 plus a replay of packet 2
    let inputs: Vec<(&[u8], &[u8])> = vec![
        (&aad, &encoded[0].raw_wire[4..]),
        (&aad, &encoded[1].raw_wire[4..]),
        (&aad, &encoded[2].raw_wire[4..]),
        (&aad, &encoded[1].raw_wire[4..]),
    ];
    let decoded = unsafe {
        decode_batch(
            CODEC_KIND_AEAD,
            (&mut *server as *mut AeadDataCodec) as usize,
            0,
            0,
            1_000_000_000,
            false,
            &inputs,
        )
    };
    assert_eq!(decoded.len(), 4);
    for i in 0..3 {
        assert_eq!(decoded[i].status, DECODE_STATUS_OK);
        assert_eq!(decoded[i].packet_id, pids[i]);
        assert_eq!(decoded[i].payload_or_err.as_slice(), payloads[i]);
    }
    assert_eq!(decoded[3].status, DECODE_STATUS_DECODE_ERR);

    let packed_dec = pack_decoded_batch(&decoded);
    assert_eq!(u32::from_le_bytes(packed_dec[..4].try_into().unwrap()), 4);
    let _ = &mut client;
}

#[test]
fn openvpn_pipeline_cbc_v1_with_framing_and_stop_on_err() {
    let km = vec![0x77u8; 256];
    let client = Box::new(CbcDataCodec::new_tls(&km, false, "AES-128-CBC", "SHA256", 64, 60_000_000_000).unwrap());
    let mut server = Box::new(CbcDataCodec::new_tls(&km, true, "AES-128-CBC", "SHA256", 64, 60_000_000_000).unwrap());
    let mut framing_tx = DataFramingEngine::new(CompressionAlgorithm::StubV2, false, false, true, 0, 0, 10_000_000_000, 65536, 16384);
    let mut framing_rx = Box::new(DataFramingEngine::new(CompressionAlgorithm::StubV2, false, false, true, 0, 0, 10_000_000_000, 65536, 16384));

    let p1 = framing_tx.encode(b"hello-cbc-1", 0, 1_000).unwrap();
    let p2 = framing_tx.encode(b"hello-cbc-2", 0, 2_000).unwrap();
    let payloads: Vec<&[u8]> = vec![&p1[0], &p2[0]];
    let pids = [10u32, 11u32];

    let encoded = unsafe {
        encode_batch(
            CODEC_KIND_CBC,
            (&*client as *const CbcDataCodec) as usize,
            OPCODE_DATA_V1,
            2,
            &[],
            &pids,
            &payloads,
        )
        .unwrap()
    };
    assert_eq!(encoded.len(), 2);
    assert_eq!(encoded[0].raw_wire[0], (OPCODE_DATA_V1 << 3) | 2);

    // Corrupt packet 0 and verify stop_on_decode_err aborts before packet 1
    let mut bad = encoded[0].raw_wire[1..].to_vec();
    bad[0] ^= 0xff;
    let inputs_bad: Vec<(&[u8], &[u8])> = vec![(&[], &bad), (&[], &encoded[1].raw_wire[1..])];
    let dec_bad = unsafe {
        decode_batch(
            CODEC_KIND_CBC,
            (&mut *server as *mut CbcDataCodec) as usize,
            (&mut *framing_rx as *mut DataFramingEngine) as usize,
            0,
            3_000,
            true,
            &inputs_bad,
        )
    };
    assert_eq!(dec_bad.len(), 1);
    assert_eq!(dec_bad[0].status, DECODE_STATUS_DECODE_ERR);

    // Good packets both decode cleanly with framing unwrapped
    let inputs_ok: Vec<(&[u8], &[u8])> = vec![
        (&[], &encoded[0].raw_wire[1..]),
        (&[], &encoded[1].raw_wire[1..]),
    ];
    let dec_ok = unsafe {
        decode_batch(
            CODEC_KIND_CBC,
            (&mut *server as *mut CbcDataCodec) as usize,
            (&mut *framing_rx as *mut DataFramingEngine) as usize,
            0,
            4_000,
            true,
            &inputs_ok,
        )
    };
    assert_eq!(dec_ok.len(), 2);
    assert_eq!(dec_ok[0].payload_or_err, b"hello-cbc-1");
    assert_eq!(dec_ok[1].payload_or_err, b"hello-cbc-2");
}
