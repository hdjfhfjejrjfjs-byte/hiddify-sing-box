pub mod call_tunnel;
pub mod crypto;
pub mod go_rand;
pub mod httpmask;
pub mod kip;
pub mod livekit;
pub mod obfs;

#[cfg(test)]
mod tests {
    use super::call_tunnel::*;
    use super::crypto::*;
    use super::httpmask::*;
    use super::kip::*;
    use super::obfs::*;

    #[test]
    fn test_httpmask_pathroot_auth_and_masker() {
        assert_eq!(normalize_path_root(" /abc_12-3/ "), "/abc_12-3");
        assert_eq!(normalize_path_root("a/b"), "");
        assert_eq!(join_path_root("root1", "/ws"), "/root1/ws");
        assert_eq!(
            strip_path_root("root1", "/root1/api/v1/upload").as_deref(),
            Some("/api/v1/upload")
        );
        assert!(strip_path_root("root1", "/other/ws").is_none());

        let key = derive_tunnel_auth_key("secret-key").unwrap();
        let tok = tunnel_auth_token(&key, "ws", "GET", "/ws", 1_700_000_000);
        assert!(tunnel_auth_verify(&key, 60, &tok, "ws", "GET", "/ws", 1_700_000_030));
        assert!(tunnel_auth_verify(
            &key,
            60,
            &format!("bearer {}", tok),
            "ws",
            "get",
            "/ws",
            1_700_000_030
        ));
        assert!(!tunnel_auth_verify(&key, 60, &tok, "ws", "GET", "/ws", 1_700_000_100));

        let hdr = build_random_request_header("[2001:db8::1]:443", "sec1");
        assert!(looks_like_http_request_start(&hdr));
        assert!(validate_http_request_line(&hdr));
        assert!(hdr.ends_with(b"\r\n\r\n"));
    }

    #[test]
    fn test_call_tunnel_obfuscator_and_protocol() {
        assert_eq!(
            derive_secret_from_join_link("  https://telemost.yandex.ru/j/1234567890?foo=1#bar ").as_deref(),
            Some(&b"1234567890"[..])
        );
        assert_eq!(
            derive_secret_from_join_link("  https://telemost.yandex.ru/j/1234567890/ ").as_deref(),
            Some(&b"1234567890"[..])
        );
        assert!(derive_secret_from_join_link("   ").is_none());

        let obf_a = TunnelObfuscator::new(b"shared-room-secret").unwrap();
        let obf_b = TunnelObfuscator::new(b"shared-room-secret").unwrap();

        let ka = obf_a.encode_keepalive(12);
        assert_eq!(ka.len(), KEEPALIVE_HDR_LEN + 12);
        let echo = obf_a.decode(&ka);
        assert!(echo.has_frame && echo.self_echo);

        let rx_ka = obf_b.decode(&ka);
        assert!(rx_ka.has_frame && rx_ka.keepalive && !rx_ka.peer_restart);

        let wire = obf_a.encode_data(b"vp8-payload-test").unwrap();
        let rx_data = obf_b.decode(&wire);
        assert!(rx_data.has_frame && !rx_data.keepalive && !rx_data.peer_restart);
        assert_eq!(rx_data.payload, b"vp8-payload-test");

        let obf_a2 = TunnelObfuscator::new(b"shared-room-secret").unwrap();
        if obf_a2.local_epoch() != obf_a.local_epoch() && obf_a2.local_epoch() != obf_b.local_epoch() {
            let wire2 = obf_a2.encode_data(b"after-restart").unwrap();
            let rx2 = obf_b.decode(&wire2);
            assert!(rx2.peer_restart);
            assert_eq!(rx2.payload, b"after-restart");
        }

        let cfg = encode_vp8_config(30, 4, 2);
        assert!(looks_like_relay_frame(&cfg));
        let spans = decode_frame_spans(&cfg);
        assert_eq!(spans.len(), 13);
        let off = u32::from_be_bytes(spans[5..9].try_into().unwrap()) as usize;
        let len = u32::from_be_bytes(spans[9..13].try_into().unwrap()) as usize;
        assert_eq!(decode_vp8_config(&cfg[off..off + len]), Some((30, 4, 2)));
    }

    #[test]
    fn test_kip_address_session_keys_and_replay() {
        for addr in ["1.2.3.4:443", "[2001:db8::1]:8443", "example.com:80"] {
            let enc = encode_address(addr).unwrap();
            let dec = decode_address_bytes(&enc).unwrap();
            assert_eq!(dec, addr);
        }
        // IPv6 with zone should strip %zone
        let enc_zone = encode_address("[fe80::1%en0]:53").unwrap();
        assert_eq!(decode_address_bytes(&enc_zone).unwrap(), "[fe80::1]:53");

        let ch = KipClientHello {
            timestamp_unix: 1_700_000_000,
            user_hash: kip_user_hash_from_key("deadbeef"),
            nonce: [7u8; 16],
            client_pub: [9u8; 32],
            features: 0x17,
            table_hint: 42,
            has_table_hint: true,
        };
        let decoded = KipClientHello::decode_payload(&ch.encode_payload()).unwrap();
        assert_eq!(decoded, ch);

        let protector = HandshakeReplayProtector::new();
        let nonce = [0xAAu8; 16];
        assert!(protector.allow("u1", nonce, 1_000_000_000, 60_000_000_000));
        assert!(!protector.allow("u1", nonce, 2_000_000_000, 60_000_000_000));
        assert!(protector.allow("u2", nonce, 2_000_000_000, 60_000_000_000));
        assert!(protector.allow("u1", nonce, 62_000_000_000, 60_000_000_000));

        let (c2s, s2c) = derive_psk_directional_bases("my-psk");
        assert_ne!(c2s, s2c);
    }

    #[test]
    fn test_sudoku_stream_and_packed_roundtrip() {
        let pair = new_table_pair("test-seed", "up_ascii_down_entropy", "xpxvvpvv").unwrap();
        assert!(pair.uplink.is_ascii);
        assert!(!pair.downlink.is_ascii);
        assert!(!pair.symmetric);

        let mut enc = SudokuStreamCodec::new(pair.uplink.clone(), 20, 60);
        let mut dec = SudokuStreamCodec::new(pair.uplink.clone(), 20, 60);
        let msg = b"Hello Sudoku Rust Codec 1234567890!";
        let wire = enc.encode(msg);
        let got = dec.decode(&wire).unwrap();
        assert_eq!(got, msg);

        let mut penc = PackedStreamCodec::new(pair.downlink.clone(), 10, 40);
        let mut pdec = PackedStreamCodec::new(pair.downlink.clone(), 10, 40);
        let pwire = penc.encode(msg);
        let mut pgot = pdec.decode(&pwire).unwrap();
        let fwire = penc.flush();
        pgot.extend(pdec.decode(&fwire).unwrap());
        assert_eq!(pgot, msg);
    }

    #[test]
    fn test_record_session_and_ed25519_split() {
        let (priv_scalar, pub_pt) = generate_master_key().unwrap();
        let split_hex = split_private_key(&priv_scalar).unwrap();
        let recovered = recover_public_key(&split_hex).unwrap();
        assert_eq!(pub_pt, recovered);

        let k1 = [0x11u8; 32];
        let k2 = [0x22u8; 32];
        let mut c2s = RecordSession::new("chacha20-poly1305", &k1, &k2).unwrap();
        let mut s2c = RecordSession::new("chacha20-poly1305", &k2, &k1).unwrap();
        let framed = c2s.seal_records(b"secret payload", 1024).unwrap();
        let len = u16::from_be_bytes([framed[0], framed[1]]) as usize;
        let pt = s2c.open_record(&framed[2..2 + len]).unwrap();
        assert_eq!(pt, b"secret payload");
    }
}
