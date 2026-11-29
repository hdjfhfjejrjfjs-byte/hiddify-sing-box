pub mod crypto;
pub mod go_rand;
pub mod obfs;

#[cfg(test)]
mod tests {
    use super::crypto::*;
    use super::obfs::*;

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
