package rust_tests

/*
#cgo CFLAGS: -I${SRCDIR}/../rust/include
#cgo darwin,!ios,arm64 LDFLAGS: ${SRCDIR}/../rust/target/aarch64-apple-darwin/release/libhiddify_rs.a -framework Security
#cgo darwin,!ios,amd64 LDFLAGS: ${SRCDIR}/../rust/target/x86_64-apple-darwin/release/libhiddify_rs.a -framework Security
#cgo ios,arm64,!iossimulator LDFLAGS: ${SRCDIR}/../rust/target/aarch64-apple-ios/release/libhiddify_rs.a -framework Security
#cgo ios,arm64,iossimulator LDFLAGS: ${SRCDIR}/../rust/target/aarch64-apple-ios-sim/release/libhiddify_rs.a -framework Security
#cgo ios,amd64 LDFLAGS: ${SRCDIR}/../rust/target/x86_64-apple-ios/release/libhiddify_rs.a -framework Security
#cgo linux,amd64 LDFLAGS: ${SRCDIR}/../rust/target/x86_64-unknown-linux-gnu/release/libhiddify_rs.a -lm -ldl -lpthread
#cgo linux,arm64 LDFLAGS: ${SRCDIR}/../rust/target/aarch64-unknown-linux-gnu/release/libhiddify_rs.a -lm -ldl -lpthread
#cgo windows,amd64 LDFLAGS: ${SRCDIR}/../rust/target/x86_64-pc-windows-gnu/release/libhiddify_rs.a -lws2_32 -lbcrypt -luserenv -lntdll
#include "hiddify_rs.h"
*/
import "C"

import (
	"encoding/binary"
	"errors"
	"unsafe"
)

func takeBuf(b C.HiddifyBuf) []byte {
	if b.ptr == nil || b.len == 0 {
		if b.ptr != nil {
			C.hiddify_rs_buf_free(b)
		}
		return nil
	}
	out := C.GoBytes(unsafe.Pointer(b.ptr), C.int(b.len))
	C.hiddify_rs_buf_free(b)
	return out
}

func slicePtr(b []byte) (*C.uint8_t, C.size_t) {
	if len(b) == 0 {
		return nil, 0
	}
	return (*C.uint8_t)(unsafe.Pointer(&b[0])), C.size_t(len(b))
}

func unpackLenPrefixed(raw []byte) [][]byte {
	var out [][]byte
	for off := 0; off+4 <= len(raw); {
		n := int(binary.LittleEndian.Uint32(raw[off : off+4]))
		off += 4
		if off+n > len(raw) {
			break
		}
		chunk := make([]byte, n)
		copy(chunk, raw[off:off+n])
		out = append(out, chunk)
		off += n
	}
	return out
}

// --- OpenVPN C FFI wrappers ---

func ffiOvpnTLS1PRF(secret, seed []byte, outLen int) []byte {
	sp, sl := slicePtr(secret)
	sdp, sdl := slicePtr(seed)
	var out C.HiddifyBuf
	C.hiddify_ovpn_tls1_prf(sp, sl, sdp, sdl, C.size_t(outLen), &out)
	return takeBuf(out)
}

func ffiOvpnDeriveKM(pm, r1, sr1, r2, sr2 []byte, csid, ssid [8]byte) [256]byte {
	var km [256]byte
	sp, sl := slicePtr(pm)
	r1p, r1l := slicePtr(r1)
	sr1p, sr1l := slicePtr(sr1)
	r2p, r2l := slicePtr(r2)
	sr2p, sr2l := slicePtr(sr2)
	C.hiddify_ovpn_derive_key_material_prf(
		sp, sl, r1p, r1l, sr1p, sr1l, r2p, r2l, sr2p, sr2l,
		(*C.uint8_t)(unsafe.Pointer(&csid[0])),
		(*C.uint8_t)(unsafe.Pointer(&ssid[0])),
		(*C.uint8_t)(unsafe.Pointer(&km[0])),
	)
	return km
}

func ffiOvpnKM2Roundtrip(pm, r1, r2, opts, user, pass, pinfo []byte) ([]byte, []byte, string, string, []byte, error) {
	sp, sl := slicePtr(pm)
	r1p, r1l := slicePtr(r1)
	r2p, r2l := slicePtr(r2)
	op, ol := slicePtr(opts)
	up, ul := slicePtr(user)
	pp, pl := slicePtr(pass)
	pip, pil := slicePtr(pinfo)
	var wireBuf, errBuf C.HiddifyBuf
	if C.hiddify_ovpn_km2_build(0, sp, sl, r1p, r1l, r2p, r2l, op, ol, up, ul, pp, pl, pip, pil, &wireBuf, &errBuf) != 0 {
		return nil, nil, "", "", nil, errors.New(string(takeBuf(errBuf)))
	}
	wire := takeBuf(wireBuf)
	wp, wl := slicePtr(wire)
	var parsed C.COvpnKm2Parsed
	if C.hiddify_ovpn_km2_parse(wp, wl, 0, &parsed, &errBuf) != 0 {
		return nil, nil, "", "", nil, errors.New(string(takeBuf(errBuf)))
	}
	return takeBuf(parsed.pre_master), takeBuf(parsed.options), string(takeBuf(parsed.username)), string(takeBuf(parsed.password)), takeBuf(parsed.peer_info), nil
}

func ffiOvpnLZOCompress(in []byte) []byte {
	pp, pl := slicePtr(in)
	var out C.HiddifyBuf
	C.hiddify_ovpn_lzo_compress(pp, pl, &out)
	return takeBuf(out)
}

func ffiOvpnLZODecompress(in []byte, maxOut int) ([]byte, error) {
	cp, cl := slicePtr(in)
	var out, errBuf C.HiddifyBuf
	if C.hiddify_ovpn_lzo_decompress(cp, cl, C.size_t(maxOut), &out, &errBuf) != 0 {
		return nil, errors.New(string(takeBuf(errBuf)))
	}
	return takeBuf(out), nil
}

func ffiOvpnCtrlAuthRoundtrip(mat []byte, auth string, rawPkt []byte, nowSec uint32, nowNs int64) ([]byte, bool, error) {
	mp, ml := slicePtr(mat)
	ab := []byte(auth)
	ap, al := slicePtr(ab)
	var cliH, srvH C.uintptr_t
	var digLen C.size_t
	var errBuf C.HiddifyBuf
	if C.hiddify_ovpn_ctrl_auth_new(mp, ml, 0, ap, al, &cliH, &digLen, &errBuf) != 0 {
		return nil, false, errors.New(string(takeBuf(errBuf)))
	}
	defer C.hiddify_ovpn_ctrl_auth_free(cliH)
	if C.hiddify_ovpn_ctrl_auth_new(mp, ml, 1, ap, al, &srvH, &digLen, &errBuf) != 0 {
		return nil, false, errors.New(string(takeBuf(errBuf)))
	}
	defer C.hiddify_ovpn_ctrl_auth_free(srvH)

	rp, rl := slicePtr(rawPkt)
	var encBuf, decBuf C.HiddifyBuf
	C.hiddify_ovpn_ctrl_auth_encode(cliH, rp, rl, C.uint32_t(nowSec), &encBuf)
	enc := takeBuf(encBuf)
	ep, el := slicePtr(enc)
	if C.hiddify_ovpn_ctrl_auth_decode(srvH, ep, el, C.int64_t(nowNs), &decBuf) == 0 {
		return nil, false, errors.New("ctrl_auth_decode failed")
	}
	dec := takeBuf(decBuf)
	replayAccepted := C.hiddify_ovpn_ctrl_auth_decode(srvH, ep, el, C.int64_t(nowNs), &decBuf) != 0
	return dec, replayAccepted, nil
}

func ffiOvpnUnwrapCryptV2(wrapped, serverKey []byte) ([]byte, error) {
	wp, wl := slicePtr(wrapped)
	skp, skl := slicePtr(serverKey)
	var out, errBuf C.HiddifyBuf
	if C.hiddify_ovpn_unwrap_crypt_v2_client_key(wp, wl, skp, skl, &out, &errBuf) != 0 {
		return nil, errors.New(string(takeBuf(errBuf)))
	}
	return takeBuf(out), nil
}

func ffiOvpnFramingRoundtrip(alg uint8, payload []byte, fragSize int32, nowNs int64) (int, []byte, error) {
	hEnc := C.hiddify_ovpn_framing_new(C.uint8_t(alg), 0, 1, 1, C.int32_t(fragSize), 1, C.int64_t(10_000_000_000), 1<<20, 65536)
	defer C.hiddify_ovpn_framing_free(hEnc)
	hDec := C.hiddify_ovpn_framing_new(C.uint8_t(alg), 0, 1, 1, C.int32_t(fragSize), 1, C.int64_t(10_000_000_000), 1<<20, 65536)
	defer C.hiddify_ovpn_framing_free(hDec)

	pp, pl := slicePtr(payload)
	var packedBuf, errBuf C.HiddifyBuf
	if C.hiddify_ovpn_framing_encode(hEnc, pp, pl, C.int32_t(fragSize), C.int64_t(nowNs), &packedBuf, &errBuf) != 0 {
		return 0, nil, errors.New(string(takeBuf(errBuf)))
	}
	frags := unpackLenPrefixed(takeBuf(packedBuf))
	var got []byte
	for i := len(frags) - 1; i >= 0; i-- {
		fp, fl := slicePtr(frags[i])
		var outBuf C.HiddifyBuf
		var complete C.uint8_t
		if C.hiddify_ovpn_framing_decode(hDec, fp, fl, C.int64_t(nowNs), &complete, &outBuf, &errBuf) != 0 {
			return len(frags), nil, errors.New(string(takeBuf(errBuf)))
		}
		if complete != 0 {
			got = takeBuf(outBuf)
		}
	}
	return len(frags), got, nil
}

func ffiOvpnMSSClamp(pkt []byte, mss uint16) bool {
	return C.hiddify_ovpn_mss_clamp_in_place((*C.uint8_t)(unsafe.Pointer(&pkt[0])), C.size_t(len(pkt)), C.uint16_t(mss)) != 0
}

// --- WireGuard / AmneziaWG C FFI wrappers ---

func ffiWgTestAll() error {
	rh := C.hiddify_wg_replay_new()
	defer C.hiddify_wg_replay_free(rh)
	limit := C.uint64_t(^uint64(0) - 5)
	if C.hiddify_wg_replay_validate(rh, 0, limit) == 0 {
		return errors.New("replay counter 0 rejected")
	}
	if C.hiddify_wg_replay_validate(rh, 0, limit) != 0 {
		return errors.New("replay duplicate 0 accepted")
	}
	if C.hiddify_wg_replay_validate(rh, 10000, limit) == 0 {
		return errors.New("replay counter 10000 rejected")
	}
	if C.hiddify_wg_replay_validate(rh, 1, limit) != 0 {
		return errors.New("replay behind-window 1 accepted")
	}
	C.hiddify_wg_replay_reset(rh)
	if C.hiddify_wg_replay_validate(rh, 0, limit) == 0 {
		return errors.New("replay counter 0 after reset rejected")
	}

	var ts1, ts2 [12]byte
	C.hiddify_wg_tai64n_stamp(1700000000, 100000000, (*C.uint8_t)(unsafe.Pointer(&ts1[0])))
	C.hiddify_wg_tai64n_stamp(1700000000, 200000000, (*C.uint8_t)(unsafe.Pointer(&ts2[0])))
	if C.hiddify_wg_tai64n_after((*C.uint8_t)(unsafe.Pointer(&ts2[0])), (*C.uint8_t)(unsafe.Pointer(&ts1[0]))) == 0 {
		return errors.New("tai64n after failed")
	}

	var initPriv, respPriv, psk [32]byte
	for i := 0; i < 32; i++ {
		initPriv[i] = byte(i*7 + 1)
		respPriv[i] = byte(i*11 + 3)
		psk[i] = byte(i*17 + 5)
	}
	var initPub, respPub, ss [32]byte
	C.hiddify_wg_x25519_pubkey((*C.uint8_t)(unsafe.Pointer(&initPriv[0])), (*C.uint8_t)(unsafe.Pointer(&initPub[0])))
	C.hiddify_wg_x25519_pubkey((*C.uint8_t)(unsafe.Pointer(&respPriv[0])), (*C.uint8_t)(unsafe.Pointer(&respPub[0])))
	if C.hiddify_wg_x25519_shared_secret((*C.uint8_t)(unsafe.Pointer(&initPriv[0])), (*C.uint8_t)(unsafe.Pointer(&respPub[0])), (*C.uint8_t)(unsafe.Pointer(&ss[0]))) != 0 {
		return errors.New("x25519 shared secret failed")
	}

	var iEphPriv, iEphPub, iCk, iHash [32]byte
	var encStatic [48]byte
	var encTs [28]byte
	var errBuf C.HiddifyBuf
	if C.hiddify_wg_noise_create_initiation(
		(*C.uint8_t)(unsafe.Pointer(&initPub[0])),
		(*C.uint8_t)(unsafe.Pointer(&respPub[0])),
		(*C.uint8_t)(unsafe.Pointer(&ss[0])),
		1700000500, 500000000,
		(*C.uint8_t)(unsafe.Pointer(&iEphPriv[0])),
		(*C.uint8_t)(unsafe.Pointer(&iEphPub[0])),
		(*C.uint8_t)(unsafe.Pointer(&encStatic[0])),
		(*C.uint8_t)(unsafe.Pointer(&encTs[0])),
		(*C.uint8_t)(unsafe.Pointer(&iCk[0])),
		(*C.uint8_t)(unsafe.Pointer(&iHash[0])),
		&errBuf,
	) != 0 {
		return errors.New("create_initiation: " + string(takeBuf(errBuf)))
	}

	var peerPk, s1Ck, s1Hash [32]byte
	if C.hiddify_wg_noise_consume_init_stage1(
		(*C.uint8_t)(unsafe.Pointer(&respPriv[0])),
		(*C.uint8_t)(unsafe.Pointer(&respPub[0])),
		(*C.uint8_t)(unsafe.Pointer(&iEphPub[0])),
		(*C.uint8_t)(unsafe.Pointer(&encStatic[0])),
		(*C.uint8_t)(unsafe.Pointer(&peerPk[0])),
		(*C.uint8_t)(unsafe.Pointer(&s1Ck[0])),
		(*C.uint8_t)(unsafe.Pointer(&s1Hash[0])),
	) != 0 || peerPk != initPub {
		return errors.New("consume_init_stage1 failed")
	}

	var decTs [12]byte
	var s2Ck, s2Hash [32]byte
	if C.hiddify_wg_noise_consume_init_stage2(
		(*C.uint8_t)(unsafe.Pointer(&s1Ck[0])),
		(*C.uint8_t)(unsafe.Pointer(&s1Hash[0])),
		(*C.uint8_t)(unsafe.Pointer(&ss[0])),
		(*C.uint8_t)(unsafe.Pointer(&encTs[0])),
		(*C.uint8_t)(unsafe.Pointer(&decTs[0])),
		(*C.uint8_t)(unsafe.Pointer(&s2Ck[0])),
		(*C.uint8_t)(unsafe.Pointer(&s2Hash[0])),
	) != 0 {
		return errors.New("consume_init_stage2 failed")
	}

	var rEphPriv, rEphPub, rCk, rHash [32]byte
	var encEmpty [16]byte
	if C.hiddify_wg_noise_create_response(
		(*C.uint8_t)(unsafe.Pointer(&s2Ck[0])),
		(*C.uint8_t)(unsafe.Pointer(&s2Hash[0])),
		(*C.uint8_t)(unsafe.Pointer(&iEphPub[0])),
		(*C.uint8_t)(unsafe.Pointer(&initPub[0])),
		(*C.uint8_t)(unsafe.Pointer(&psk[0])),
		(*C.uint8_t)(unsafe.Pointer(&rEphPriv[0])),
		(*C.uint8_t)(unsafe.Pointer(&rEphPub[0])),
		(*C.uint8_t)(unsafe.Pointer(&encEmpty[0])),
		(*C.uint8_t)(unsafe.Pointer(&rCk[0])),
		(*C.uint8_t)(unsafe.Pointer(&rHash[0])),
		&errBuf,
	) != 0 {
		return errors.New("create_response: " + string(takeBuf(errBuf)))
	}

	var fCk, fHash [32]byte
	if C.hiddify_wg_noise_consume_response(
		(*C.uint8_t)(unsafe.Pointer(&iCk[0])),
		(*C.uint8_t)(unsafe.Pointer(&iHash[0])),
		(*C.uint8_t)(unsafe.Pointer(&iEphPriv[0])),
		(*C.uint8_t)(unsafe.Pointer(&initPriv[0])),
		(*C.uint8_t)(unsafe.Pointer(&psk[0])),
		(*C.uint8_t)(unsafe.Pointer(&rEphPub[0])),
		(*C.uint8_t)(unsafe.Pointer(&encEmpty[0])),
		(*C.uint8_t)(unsafe.Pointer(&fCk[0])),
		(*C.uint8_t)(unsafe.Pointer(&fHash[0])),
	) != 0 {
		return errors.New("consume_response failed")
	}

	var iSend, iRecv, rSend, rRecv [32]byte
	C.hiddify_wg_noise_derive_keys((*C.uint8_t)(unsafe.Pointer(&fCk[0])), 1, (*C.uint8_t)(unsafe.Pointer(&iSend[0])), (*C.uint8_t)(unsafe.Pointer(&iRecv[0])))
	C.hiddify_wg_noise_derive_keys((*C.uint8_t)(unsafe.Pointer(&rCk[0])), 0, (*C.uint8_t)(unsafe.Pointer(&rSend[0])), (*C.uint8_t)(unsafe.Pointer(&rRecv[0])))
	if iSend != rRecv || iRecv != rSend {
		return errors.New("derived session keys mismatch")
	}

	aeadSend := C.hiddify_wg_aead_new((*C.uint8_t)(unsafe.Pointer(&iSend[0])))
	defer C.hiddify_wg_aead_free(aeadSend)
	aeadRecv := C.hiddify_wg_aead_new((*C.uint8_t)(unsafe.Pointer(&rRecv[0])))
	defer C.hiddify_wg_aead_free(aeadRecv)

	var nonce [12]byte
	binary.LittleEndian.PutUint64(nonce[4:], 99)
	plain := []byte("wg-aead-ffi-roundtrip")
	buf := make([]byte, len(plain)+16)
	copy(buf, plain)
	ctLen := C.hiddify_wg_aead_seal(aeadSend, (*C.uint8_t)(unsafe.Pointer(&nonce[0])), nil, 0, (*C.uint8_t)(unsafe.Pointer(&buf[0])), C.size_t(len(buf)), C.size_t(len(plain)))
	if int(ctLen) != len(plain)+16 {
		return errors.New("aead seal len mismatch")
	}
	ptLen := C.hiddify_wg_aead_open(aeadRecv, (*C.uint8_t)(unsafe.Pointer(&nonce[0])), nil, 0, (*C.uint8_t)(unsafe.Pointer(&buf[0])), C.size_t(ctLen))
	if int(ptLen) != len(plain) || string(buf[:ptLen]) != string(plain) {
		return errors.New("aead open mismatch")
	}

	magic := []byte("1000-2000")
	mp, ml := slicePtr(magic)
	var mMin, mMax C.uint32_t
	if C.hiddify_wg_awg_parse_magic(mp, ml, &mMin, &mMax, &errBuf) != 0 || mMin != 1000 || mMax != 2000 {
		return errors.New("awg_parse_magic failed")
	}
	spec := []byte("<b 0xcafe><c><t><r 8><wt 15>")
	sp, sl := slicePtr(spec)
	var tagH C.uintptr_t
	var pktSz C.size_t
	if C.hiddify_wg_awg_tag_parse(sp, sl, &tagH, &pktSz, &errBuf) != 0 || pktSz != 26 {
		return errors.New("awg_tag_parse failed")
	}
	defer C.hiddify_wg_awg_tag_free(tagH)
	var waitMs C.uint32_t
	var genBuf C.HiddifyBuf
	C.hiddify_wg_awg_tag_generate(tagH, 7, 1700000000, &waitMs, &genBuf)
	gen := takeBuf(genBuf)
	if waitMs != 15 || len(gen) != 26 || gen[0] != 0xca || gen[1] != 0xfe {
		return errors.New("awg_tag_generate mismatch")
	}
	return nil
}

// --- sing-tun C FFI wrappers ---

func ffiTunTestFlow() error {
	pkt := make([]byte, 20+24+4)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = 64
	pkt[9] = 6
	copy(pkt[12:16], []byte{10, 0, 0, 2})
	copy(pkt[16:20], []byte{192, 0, 2, 10})
	binary.BigEndian.PutUint16(pkt[20:22], 54321)
	binary.BigEndian.PutUint16(pkt[22:24], 443)
	pkt[32] = 6 << 4
	pkt[33] = 0x02
	pkt[40], pkt[41] = 2, 4
	binary.BigEndian.PutUint16(pkt[42:44], 1460)
	copy(pkt[44:], []byte("test"))

	C.hiddify_tun_recompute_checksums((*C.uint8_t)(unsafe.Pointer(&pkt[0])), C.size_t(len(pkt)), 4, 6, 20, 28)

	var fwd C.CTunForwardPacket
	if C.hiddify_tun_parse_forward((*C.uint8_t)(unsafe.Pointer(&pkt[0])), C.size_t(len(pkt)), &fwd) == 0 {
		return errors.New("parse_forward failed")
	}
	if fwd.ip_version != 4 || fwd.protocol != 6 || fwd.src_port != 54321 || fwd.dst_port != 443 || fwd.has_flow == 0 {
		return errors.New("parse_forward mismatch")
	}

	var rule C.CTunRewriteRule
	rule.has_src_addr = 1
	rule.src_addr_len = 4
	rule.src_addr[0], rule.src_addr[1], rule.src_addr[2], rule.src_addr[3] = 198, 51, 100, 5
	rule.rewrite_src_port = 1
	rule.src_port = 61000
	C.hiddify_tun_rewrite((*C.uint8_t)(unsafe.Pointer(&pkt[0])), C.size_t(len(pkt)), 4, 6, 20, 28, rule)

	full := append([]byte(nil), pkt...)
	C.hiddify_tun_recompute_checksums((*C.uint8_t)(unsafe.Pointer(&full[0])), C.size_t(len(full)), 4, 6, 20, 28)
	if string(pkt) != string(full) {
		return errors.New("incremental rewrite diverged from full recompute")
	}

	// Fragment expiry FFI regression test
	fh := C.hiddify_tun_frag_table_new()
	defer C.hiddify_tun_frag_table_free(fh)
	var fk C.CTunFragmentKey
	fk.src[0] = 10
	fk.dst[0] = 10
	fk.protocol = 17
	fk.id = 42
	var evictedBuf C.HiddifyBuf
	if C.hiddify_tun_frag_table_insert(fh, fk, 99, 24, 1_000_000_000, &evictedBuf) == 0 {
		return errors.New("frag insert failed")
	}
	_ = takeBuf(evictedBuf)
	var eid C.uint64_t
	var removed C.uint8_t
	found := C.hiddify_tun_frag_table_lookup(fh, fk, 24, 24, 1, 32_000_000_000, &eid, &removed)
	if found != 0 || removed != 1 || eid != 99 {
		return errors.New("expired frag lookup did not report (found=0, removed=1, id=99)")
	}

	var router [16]C.uint8_t
	router[0], router[3] = 10, 1
	var icmpBuf C.HiddifyBuf
	if C.hiddify_tun_build_icmp_error((*C.uint8_t)(unsafe.Pointer(&pkt[0])), C.size_t(len(pkt)), 5, 1, 0, &router[0], 1400, 0, &icmpBuf) == 0 {
		return errors.New("build_icmp_error failed")
	}
	icmp := takeBuf(icmpBuf)
	if len(icmp) < 28 || icmp[9] != 1 {
		return errors.New("unexpected icmp error packet")
	}
	return nil
}

func ffiTunTestTCP() error {
	wh := C.hiddify_tun_wheel_new(0)
	defer C.hiddify_tun_wheel_free(wh)
	C.hiddify_tun_wheel_schedule(wh, 10, 5_000_000)
	C.hiddify_tun_wheel_schedule(wh, 20, 10_000_000)
	C.hiddify_tun_wheel_cancel(wh, 20)
	var idsBuf C.HiddifyBuf
	C.hiddify_tun_wheel_advance(wh, 15_000_000, &idsBuf)
	idsRaw := takeBuf(idsBuf)
	if len(idsRaw) != 8 || binary.LittleEndian.Uint64(idsRaw) != 10 {
		return errors.New("wheel advance mismatch")
	}

	ah := C.hiddify_tun_arena_new(2)
	slab := C.hiddify_tun_arena_acquire(ah)
	if slab == nil {
		return errors.New("arena acquire nil")
	}
	C.hiddify_tun_arena_release(ah, slab, 0)
	C.hiddify_tun_arena_purge(ah)
	C.hiddify_tun_arena_close(ah)
	C.hiddify_tun_arena_free(ah)

	rsh := C.hiddify_tun_rangeset_new()
	defer C.hiddify_tun_rangeset_free(rsh)
	C.hiddify_tun_rangeset_insert(rsh, 100, 200, 0)
	C.hiddify_tun_rangeset_insert(rsh, 200, 350, 0)
	if C.hiddify_tun_rangeset_count(rsh) != 1 || C.hiddify_tun_rangeset_bytes(rsh) != 250 {
		return errors.New("rangeset coalesce failed")
	}

	if C.hiddify_tun_cubic_root(27) != 3 {
		return errors.New("cubic_root failed")
	}
	ch := C.hiddify_tun_cubic_new(1_000_000_000, 0)
	defer C.hiddify_tun_cubic_free(ch)
	if C.hiddify_tun_cubic_ssthresh(ch, 100) != 70 {
		return errors.New("cubic ssthresh failed")
	}

	var bctx C.CTunBbrConnCtx
	bctx.now_ns = 1_000_000_000
	bctx.delivered_time_ns = 1_000_000_000
	bctx.effective_mss = 1448
	bctx.smoothed_rtt_us = 20000
	bctx.cwnd = 10
	bctx.cwnd_clamp = 4096
	bctx.ssthresh = 0x7fffffff
	bh := C.hiddify_tun_bbr_new(&bctx, 20000)
	defer C.hiddify_tun_bbr_free(bh)
	if bctx.pacing_rate == 0 {
		return errors.New("bbr pacing_rate == 0")
	}

	tsOpt := []byte{1, 1, 8, 10, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
	var tv, tecr C.uint32_t
	if C.hiddify_tun_parse_ts_opt((*C.uint8_t)(unsafe.Pointer(&tsOpt[0])), C.size_t(len(tsOpt)), &tv, &tecr) == 0 || tv != 0x01020304 || tecr != 0x05060708 {
		return errors.New("parse_ts_opt failed")
	}
	return nil
}
