package rustffi

/*
#include "hiddify_rs.h"
*/
import "C"

import "unsafe"

type SudokuTablePairInfo struct {
	UplinkHandle   uintptr
	DownlinkHandle uintptr
	Symmetric      bool
	UpIsASCII      bool
	DownIsASCII    bool
	Hint           uint32
	UpHintTable    [256]bool
	DownHintTable  [256]bool
}

func SudokuParseASCIIMode(mode string) (up, down, canonical string, err error) {
	mp, ml := stringPtr(mode)
	var oUp, oDown, oCanon, oErr C.HiddifyBuf
	if C.hiddify_sudoku_parse_ascii_mode(mp, ml, &oUp, &oDown, &oCanon, &oErr) != 0 {
		return "", "", "", takeError(oErr, "invalid ascii mode")
	}
	return takeString(oUp), takeString(oDown), takeString(oCanon), nil
}

func SudokuGenerateGrids() [][16]uint8 {
	var oBuf C.HiddifyBuf
	C.hiddify_sudoku_generate_grids(&oBuf)
	raw := takeBytes(oBuf)
	out := make([][16]uint8, len(raw)/16)
	for i := range out {
		copy(out[i][:], raw[i*16:(i+1)*16])
	}
	return out
}

func SudokuNewTablePair(key, mode, customPattern string) (SudokuTablePairInfo, error) {
	kp, kl := stringPtr(key)
	mp, ml := stringPtr(mode)
	pp, pl := stringPtr(customPattern)
	var cPair C.CSudokuTablePair
	var oErr C.HiddifyBuf
	if C.hiddify_sudoku_new_table_pair(kp, kl, mp, ml, pp, pl, &cPair, &oErr) != 0 {
		return SudokuTablePairInfo{}, takeError(oErr, "build sudoku table failed")
	}
	info := SudokuTablePairInfo{
		UplinkHandle:   uintptr(cPair.uplink_handle),
		DownlinkHandle: uintptr(cPair.downlink_handle),
		Symmetric:      cPair.symmetric != 0,
		UpIsASCII:      cPair.up_is_ascii != 0,
		DownIsASCII:    cPair.down_is_ascii != 0,
		Hint:           uint32(cPair.hint),
	}
	for i := range 256 {
		info.UpHintTable[i] = cPair.up_hint_table[i] != 0
		info.DownHintTable[i] = cPair.down_hint_table[i] != 0
	}
	return info, nil
}

func SudokuTableFree(handle uintptr) {
	if handle != 0 {
		C.hiddify_sudoku_table_free(C.uintptr_t(handle))
	}
}

func SudokuStreamNew(tableHandle uintptr, pMin, pMax int) uintptr {
	return uintptr(C.hiddify_sudoku_stream_new(C.uintptr_t(tableHandle), C.int32_t(pMin), C.int32_t(pMax)))
}

func SudokuStreamFree(handle uintptr) {
	if handle != 0 {
		C.hiddify_sudoku_stream_free(C.uintptr_t(handle))
	}
}

func SudokuStreamEncode(handle uintptr, payload []byte) []byte {
	p, l := slicePtr(payload)
	var oBuf C.HiddifyBuf
	C.hiddify_sudoku_stream_encode(C.uintptr_t(handle), p, l, &oBuf)
	return takeBytes(oBuf)
}

func SudokuStreamDecode(handle uintptr, chunk []byte) ([]byte, bool) {
	p, l := slicePtr(chunk)
	var oBuf C.HiddifyBuf
	if C.hiddify_sudoku_stream_decode(C.uintptr_t(handle), p, l, &oBuf) != 0 {
		return nil, false
	}
	return takeBytes(oBuf), true
}

func SudokuPackedNew(tableHandle uintptr, pMin, pMax int) uintptr {
	return uintptr(C.hiddify_sudoku_packed_new(C.uintptr_t(tableHandle), C.int32_t(pMin), C.int32_t(pMax)))
}

func SudokuPackedFree(handle uintptr) {
	if handle != 0 {
		C.hiddify_sudoku_packed_free(C.uintptr_t(handle))
	}
}

func SudokuPackedSetSeed(handle uintptr, seed int64) {
	C.hiddify_sudoku_packed_set_seed(C.uintptr_t(handle), C.int64_t(seed))
}

func SudokuPackedEncode(handle uintptr, payload []byte) []byte {
	p, l := slicePtr(payload)
	var oBuf C.HiddifyBuf
	C.hiddify_sudoku_packed_encode(C.uintptr_t(handle), p, l, &oBuf)
	return takeBytes(oBuf)
}

func SudokuPackedFlush(handle uintptr) []byte {
	var oBuf C.HiddifyBuf
	C.hiddify_sudoku_packed_flush(C.uintptr_t(handle), &oBuf)
	return takeBytes(oBuf)
}

func SudokuPackedDecode(handle uintptr, chunk []byte) ([]byte, bool) {
	p, l := slicePtr(chunk)
	var oBuf C.HiddifyBuf
	if C.hiddify_sudoku_packed_decode(C.uintptr_t(handle), p, l, &oBuf) != 0 {
		return nil, false
	}
	return takeBytes(oBuf), true
}

func SudokuPackedOnEOF(handle uintptr) {
	C.hiddify_sudoku_packed_on_eof(C.uintptr_t(handle))
}

// --- Crypto ---

func SudokuEd25519Gen() (privScalar, pubPoint [32]byte, err error) {
	var oErr C.HiddifyBuf
	rc := C.hiddify_sudoku_ed25519_gen(
		(*[32]C.uint8_t)(unsafe.Pointer(&privScalar[0])),
		(*[32]C.uint8_t)(unsafe.Pointer(&pubPoint[0])),
		&oErr,
	)
	if rc != 0 {
		return privScalar, pubPoint, takeError(oErr, "ed25519 keygen failed")
	}
	return privScalar, pubPoint, nil
}

func SudokuEd25519Split(scalar []byte) (string, error) {
	p, l := slicePtr(scalar)
	var oHex, oErr C.HiddifyBuf
	if C.hiddify_sudoku_ed25519_split(p, l, &oHex, &oErr) != 0 {
		return "", takeError(oErr, "ed25519 split failed")
	}
	return takeString(oHex), nil
}

func SudokuEd25519Recover(keyHex string) ([32]byte, error) {
	var pub [32]byte
	p, l := stringPtr(keyHex)
	var oErr C.HiddifyBuf
	rc := C.hiddify_sudoku_ed25519_recover(
		p,
		l,
		(*[32]C.uint8_t)(unsafe.Pointer(&pub[0])),
		&oErr,
	)
	if rc != 0 {
		return pub, takeError(oErr, "ed25519 recover failed")
	}
	return pub, nil
}

func SudokuAEADNew(key, method string) (handle uintptr, isNone bool, err error) {
	kp, kl := stringPtr(key)
	mp, ml := stringPtr(method)
	var cHandle C.uintptr_t
	var cNone C.uint8_t
	var oErr C.HiddifyBuf
	if C.hiddify_sudoku_aead_new(kp, kl, mp, ml, &cHandle, &cNone, &oErr) != 0 {
		return 0, false, takeError(oErr, "aead new failed")
	}
	return uintptr(cHandle), cNone != 0, nil
}

func SudokuAEADFree(handle uintptr) {
	if handle != 0 {
		C.hiddify_sudoku_aead_free(C.uintptr_t(handle))
	}
}

func SudokuAEADSeal(handle uintptr, plaintext []byte) ([]byte, error) {
	p, l := slicePtr(plaintext)
	var oBuf, oErr C.HiddifyBuf
	if C.hiddify_sudoku_aead_seal(C.uintptr_t(handle), p, l, &oBuf, &oErr) != 0 {
		return nil, takeError(oErr, "aead seal failed")
	}
	return takeBytes(oBuf), nil
}

func SudokuAEADOpen(handle uintptr, body []byte) ([]byte, error) {
	p, l := slicePtr(body)
	var oBuf, oErr C.HiddifyBuf
	if C.hiddify_sudoku_aead_open(C.uintptr_t(handle), p, l, &oBuf, &oErr) != 0 {
		return nil, takeError(oErr, "decryption failed")
	}
	return takeBytes(oBuf), nil
}

func SudokuRecordNew(method string, baseSend, baseRecv []byte) (handle uintptr, isNone bool, err error) {
	mp, ml := stringPtr(method)
	sp, sl := slicePtr(baseSend)
	rp, rl := slicePtr(baseRecv)
	var cHandle C.uintptr_t
	var cNone C.uint8_t
	var oErr C.HiddifyBuf
	if C.hiddify_sudoku_record_new(mp, ml, sp, sl, rp, rl, &cHandle, &cNone, &oErr) != 0 {
		return 0, false, takeError(oErr, "record new failed")
	}
	return uintptr(cHandle), cNone != 0, nil
}

func SudokuRecordFree(handle uintptr) {
	if handle != 0 {
		C.hiddify_sudoku_record_free(C.uintptr_t(handle))
	}
}

func SudokuRecordRekey(handle uintptr, baseSend, baseRecv []byte) error {
	sp, sl := slicePtr(baseSend)
	rp, rl := slicePtr(baseRecv)
	var oErr C.HiddifyBuf
	if C.hiddify_sudoku_record_rekey(C.uintptr_t(handle), sp, sl, rp, rl, &oErr) != 0 {
		return takeError(oErr, "record rekey failed")
	}
	return nil
}

func SudokuRecordSeal(handle uintptr, plaintext []byte, keyUpdateAfterBytes int64) ([]byte, error) {
	p, l := slicePtr(plaintext)
	var oBuf, oErr C.HiddifyBuf
	if C.hiddify_sudoku_record_seal(C.uintptr_t(handle), p, l, C.int64_t(keyUpdateAfterBytes), &oBuf, &oErr) != 0 {
		return nil, takeError(oErr, "record seal failed")
	}
	return takeBytes(oBuf), nil
}

func SudokuRecordOpen(handle uintptr, body []byte) ([]byte, error) {
	p, l := slicePtr(body)
	var oBuf, oErr C.HiddifyBuf
	if C.hiddify_sudoku_record_open(C.uintptr_t(handle), p, l, &oBuf, &oErr) != 0 {
		return nil, takeError(oErr, "record open failed")
	}
	return takeBytes(oBuf), nil
}

// --- Call Tunnel Obfuscator & Protocol ---

type TunnelDecodeResult struct {
	HasFrame    bool
	Keepalive   bool
	SelfEcho    bool
	PeerRestart bool
	Payload     []byte
	PeerEpoch   uint32
}

func TunnelDeriveSecret(joinLink string) []byte {
	p, l := stringPtr(joinLink)
	var cHas C.uint8_t
	var oBuf C.HiddifyBuf
	C.hiddify_tunnel_derive_secret(p, l, &cHas, &oBuf)
	if cHas == 0 {
		return nil
	}
	return takeBytes(oBuf)
}

func TunnelObfNew(secret []byte) (handle uintptr, epoch uint32, err error) {
	p, l := slicePtr(secret)
	var cHandle C.uintptr_t
	var cEpoch C.uint32_t
	var oErr C.HiddifyBuf
	if C.hiddify_tunnel_obf_new(p, l, &cHandle, &cEpoch, &oErr) != 0 {
		return 0, 0, takeError(oErr, "tunnel obfuscator new failed")
	}
	return uintptr(cHandle), uint32(cEpoch), nil
}

func TunnelObfFree(handle uintptr) {
	if handle != 0 {
		C.hiddify_tunnel_obf_free(C.uintptr_t(handle))
	}
}

func TunnelObfEncodeKeepalive(handle uintptr, padLen int) []byte {
	var oBuf C.HiddifyBuf
	C.hiddify_tunnel_obf_encode_keepalive(C.uintptr_t(handle), C.ptrdiff_t(padLen), &oBuf)
	return takeBytes(oBuf)
}

func TunnelObfEncodeData(handle uintptr, payload []byte) []byte {
	p, l := slicePtr(payload)
	var oBuf C.HiddifyBuf
	if C.hiddify_tunnel_obf_encode_data(C.uintptr_t(handle), p, l, &oBuf) != 0 {
		return nil
	}
	return takeBytes(oBuf)
}

func TunnelObfEncryptPayload(handle uintptr, plaintext []byte) []byte {
	p, l := slicePtr(plaintext)
	var oBuf C.HiddifyBuf
	if C.hiddify_tunnel_obf_encrypt_payload(C.uintptr_t(handle), p, l, &oBuf) != 0 {
		return nil
	}
	return takeBytes(oBuf)
}

func TunnelObfDecryptPayload(handle uintptr, data []byte) ([]byte, bool) {
	p, l := slicePtr(data)
	var oBuf C.HiddifyBuf
	if C.hiddify_tunnel_obf_decrypt_payload(C.uintptr_t(handle), p, l, &oBuf) != 0 {
		return nil, false
	}
	pt := takeBytes(oBuf)
	if pt == nil {
		pt = []byte{}
	}
	return pt, true
}

func TunnelObfDecode(handle uintptr, frame []byte) TunnelDecodeResult {
	p, l := slicePtr(frame)
	var cRes C.CTunnelDecodeResult
	C.hiddify_tunnel_obf_decode(C.uintptr_t(handle), p, l, &cRes)
	payload := takeBytes(cRes.payload)
	if cRes.has_frame != 0 && cRes.keepalive == 0 && cRes.self_echo == 0 && payload == nil {
		payload = []byte{}
	}
	return TunnelDecodeResult{
		HasFrame:    cRes.has_frame != 0,
		Keepalive:   cRes.keepalive != 0,
		SelfEcho:    cRes.self_echo != 0,
		PeerRestart: cRes.peer_restart != 0,
		Payload:     payload,
		PeerEpoch:   uint32(cRes.peer_epoch),
	}
}

func TunnelEncodeFrame(connID uint32, msgType byte, payload []byte) []byte {
	p, l := slicePtr(payload)
	var oBuf C.HiddifyBuf
	C.hiddify_tunnel_encode_frame(C.uint32_t(connID), C.uint8_t(msgType), p, l, &oBuf)
	return takeBytes(oBuf)
}

func TunnelEncodeVP8Config(fps, batch, trackCount int) []byte {
	var oBuf C.HiddifyBuf
	C.hiddify_tunnel_encode_vp8_config(C.int32_t(fps), C.int32_t(batch), C.int32_t(trackCount), &oBuf)
	return takeBytes(oBuf)
}

func TunnelDecodeVP8Config(payload []byte) (fps, batch, trackCount int, ok bool) {
	p, l := slicePtr(payload)
	var cFps, cBatch, cTracks C.uint16_t
	if C.hiddify_tunnel_decode_vp8_config(p, l, &cFps, &cBatch, &cTracks) != 0 {
		return 0, 0, 0, false
	}
	return int(cFps), int(cBatch), int(cTracks), true
}

func TunnelLooksLikeRelayFrame(payload []byte) bool {
	p, l := slicePtr(payload)
	return C.hiddify_tunnel_looks_like_relay_frame(p, l) != 0
}

func TunnelDecodeFrameSpans(data []byte) []byte {
	p, l := slicePtr(data)
	var oSpans C.HiddifyBuf
	C.hiddify_tunnel_decode_frame_spans(p, l, &oSpans)
	return takeBytes(oSpans)
}

// --- Sudoku KIP, Session Keys, Address & Replay ---

func KIPEncodeMsg(typ byte, payload []byte) ([]byte, error) {
	p, l := slicePtr(payload)
	var oBuf, oErr C.HiddifyBuf
	if C.hiddify_kip_encode_msg(C.uint8_t(typ), p, l, &oBuf, &oErr) != 0 {
		return nil, takeError(oErr, "kip encode failed")
	}
	return takeBytes(oBuf), nil
}

func KIPDecodeHeader(hdr [6]byte) (typ byte, length int, err error) {
	var cTyp C.uint8_t
	var cLen C.size_t
	var oErr C.HiddifyBuf
	if C.hiddify_kip_decode_header((*C.uint8_t)(unsafe.Pointer(&hdr[0])), &cTyp, &cLen, &oErr) != 0 {
		return 0, 0, takeError(oErr, "kip bad header")
	}
	return byte(cTyp), int(cLen), nil
}

func KIPUserHash(psk string) [8]byte {
	var out [8]byte
	p, l := stringPtr(psk)
	C.hiddify_kip_user_hash(p, l, (*C.uint8_t)(unsafe.Pointer(&out[0])))
	return out
}

func KIPUserHashHex(psk string) string {
	p, l := stringPtr(psk)
	var oHex C.HiddifyBuf
	C.hiddify_kip_user_hash_hex(p, l, &oHex)
	return takeString(oHex)
}

func KIPClientHelloEncode(tsUnix int64, userHash [8]byte, nonce [16]byte, clientPub [32]byte, features uint32, tableHint uint32, hasHint bool) []byte {
	var cHas C.uint8_t
	if hasHint {
		cHas = 1
	}
	var oBuf C.HiddifyBuf
	C.hiddify_kip_client_hello_encode(
		C.int64_t(tsUnix),
		(*C.uint8_t)(unsafe.Pointer(&userHash[0])),
		(*C.uint8_t)(unsafe.Pointer(&nonce[0])),
		(*C.uint8_t)(unsafe.Pointer(&clientPub[0])),
		C.uint32_t(features),
		C.uint32_t(tableHint),
		cHas,
		&oBuf,
	)
	return takeBytes(oBuf)
}

func KIPClientHelloDecode(payload []byte) (tsUnix int64, userHash [8]byte, nonce [16]byte, clientPub [32]byte, features uint32, tableHint uint32, hasHint bool, err error) {
	p, l := slicePtr(payload)
	var cTs C.int64_t
	var cFeats, cHint C.uint32_t
	var cHas C.uint8_t
	var oErr C.HiddifyBuf
	rc := C.hiddify_kip_client_hello_decode(
		p,
		l,
		&cTs,
		(*C.uint8_t)(unsafe.Pointer(&userHash[0])),
		(*C.uint8_t)(unsafe.Pointer(&nonce[0])),
		(*C.uint8_t)(unsafe.Pointer(&clientPub[0])),
		&cFeats,
		&cHint,
		&cHas,
		&oErr,
	)
	if rc != 0 {
		err = takeError(oErr, "client hello decode failed")
		return
	}
	return int64(cTs), userHash, nonce, clientPub, uint32(cFeats), uint32(cHint), cHas != 0, nil
}

func KIPServerHelloEncode(nonce [16]byte, serverPub [32]byte, selectedFeats uint32) []byte {
	var oBuf C.HiddifyBuf
	C.hiddify_kip_server_hello_encode(
		(*C.uint8_t)(unsafe.Pointer(&nonce[0])),
		(*C.uint8_t)(unsafe.Pointer(&serverPub[0])),
		C.uint32_t(selectedFeats),
		&oBuf,
	)
	return takeBytes(oBuf)
}

func KIPServerHelloDecode(payload []byte) (nonce [16]byte, serverPub [32]byte, selectedFeats uint32, err error) {
	p, l := slicePtr(payload)
	var cFeats C.uint32_t
	var oErr C.HiddifyBuf
	rc := C.hiddify_kip_server_hello_decode(
		p,
		l,
		(*C.uint8_t)(unsafe.Pointer(&nonce[0])),
		(*C.uint8_t)(unsafe.Pointer(&serverPub[0])),
		&cFeats,
		&oErr,
	)
	if rc != 0 {
		err = takeError(oErr, "server hello decode failed")
		return
	}
	return nonce, serverPub, uint32(cFeats), nil
}

func KIPDerivePSKBases(psk string) (c2s, s2c []byte) {
	c2s = make([]byte, 32)
	s2c = make([]byte, 32)
	p, l := stringPtr(psk)
	C.hiddify_kip_derive_psk_bases(
		p,
		l,
		(*C.uint8_t)(unsafe.Pointer(&c2s[0])),
		(*C.uint8_t)(unsafe.Pointer(&s2c[0])),
	)
	return c2s, s2c
}

func KIPDeriveSessionBases(psk string, shared []byte, nonce [16]byte) (c2s, s2c []byte, err error) {
	c2s = make([]byte, 32)
	s2c = make([]byte, 32)
	pp, pl := stringPtr(psk)
	sp, sl := slicePtr(shared)
	var oErr C.HiddifyBuf
	rc := C.hiddify_kip_derive_session_bases(
		pp,
		pl,
		sp,
		sl,
		(*C.uint8_t)(unsafe.Pointer(&nonce[0])),
		(*C.uint8_t)(unsafe.Pointer(&c2s[0])),
		(*C.uint8_t)(unsafe.Pointer(&s2c[0])),
		&oErr,
	)
	if rc != 0 {
		return nil, nil, takeError(oErr, "derive session bases failed")
	}
	return c2s, s2c, nil
}

func KIPX25519Shared(privBytes, peerPub []byte) ([]byte, error) {
	out := make([]byte, 32)
	skp, skl := slicePtr(privBytes)
	pkp, pkl := slicePtr(peerPub)
	var oErr C.HiddifyBuf
	if C.hiddify_kip_x25519_shared(skp, skl, pkp, pkl, (*C.uint8_t)(unsafe.Pointer(&out[0])), &oErr) != 0 {
		return nil, takeError(oErr, "x25519 failed")
	}
	return out, nil
}

func KIPEncodeAddress(rawAddr string) ([]byte, error) {
	p, l := stringPtr(rawAddr)
	var oBuf, oErr C.HiddifyBuf
	if C.hiddify_kip_encode_address(p, l, &oBuf, &oErr) != 0 {
		return nil, takeError(oErr, "encode address failed")
	}
	return takeBytes(oBuf), nil
}

func KIPDecodeAddress(wire []byte) (string, error) {
	p, l := slicePtr(wire)
	var oStr, oErr C.HiddifyBuf
	if C.hiddify_kip_decode_address(p, l, &oStr, &oErr) != 0 {
		return "", takeError(oErr, "decode address failed")
	}
	return takeString(oStr), nil
}

func KIPReplayNew() uintptr {
	return uintptr(C.hiddify_kip_replay_new())
}

func KIPReplayFree(handle uintptr) {
	if handle != 0 {
		C.hiddify_kip_replay_free(C.uintptr_t(handle))
	}
}

func KIPReplayAllow(handle uintptr, userHash string, nonce [16]byte, nowSec int64, nowNsec int32, ttlNs int64) bool {
	up, ul := stringPtr(userHash)
	return C.hiddify_kip_replay_allow(
		C.uintptr_t(handle),
		up,
		ul,
		(*C.uint8_t)(unsafe.Pointer(&nonce[0])),
		C.int64_t(nowSec),
		C.int32_t(nowNsec),
		C.int64_t(ttlNs),
	) != 0
}

// --- Sudoku HTTPMask ---

func HTTPMaskNormalizeRoot(root string) string {
	p, l := stringPtr(root)
	var oBuf C.HiddifyBuf
	C.hiddify_httpmask_normalize_root(p, l, &oBuf)
	return takeString(oBuf)
}

func HTTPMaskJoinRoot(root, path string) string {
	rp, rl := stringPtr(root)
	pp, pl := stringPtr(path)
	var oBuf C.HiddifyBuf
	C.hiddify_httpmask_join_root(rp, rl, pp, pl, &oBuf)
	return takeString(oBuf)
}

func HTTPMaskStripRoot(root, fullPath string) (string, bool) {
	rp, rl := stringPtr(root)
	fp, fl := stringPtr(fullPath)
	var oBuf C.HiddifyBuf
	ok := C.hiddify_httpmask_strip_root(rp, rl, fp, fl, &oBuf) != 0
	return takeString(oBuf), ok
}

func HTTPMaskAuthDeriveKey(key string) ([32]byte, bool) {
	var out [32]byte
	p, l := stringPtr(key)
	ok := C.hiddify_httpmask_auth_derive_key(p, l, (*C.uint8_t)(unsafe.Pointer(&out[0]))) != 0
	return out, ok
}

func HTTPMaskAuthSign(authKey [32]byte, mode, method, path string, ts int64) [16]byte {
	var out [16]byte
	mop, mol := stringPtr(mode)
	mep, mel := stringPtr(method)
	pp, pl := stringPtr(path)
	C.hiddify_httpmask_auth_sign(
		(*C.uint8_t)(unsafe.Pointer(&authKey[0])),
		mop, mol,
		mep, mel,
		pp, pl,
		C.int64_t(ts),
		(*C.uint8_t)(unsafe.Pointer(&out[0])),
	)
	return out
}

func HTTPMaskAuthToken(authKey [32]byte, mode, method, path string, nowUnix int64) string {
	mop, mol := stringPtr(mode)
	mep, mel := stringPtr(method)
	pp, pl := stringPtr(path)
	var oTok C.HiddifyBuf
	C.hiddify_httpmask_auth_token(
		(*C.uint8_t)(unsafe.Pointer(&authKey[0])),
		mop, mol,
		mep, mel,
		pp, pl,
		C.int64_t(nowUnix),
		&oTok,
	)
	return takeString(oTok)
}

func HTTPMaskAuthVerify(authKey [32]byte, skewSec int64, val, mode, method, path string, nowUnix int64) bool {
	vp, vl := stringPtr(val)
	mop, mol := stringPtr(mode)
	mep, mel := stringPtr(method)
	pp, pl := stringPtr(path)
	return C.hiddify_httpmask_auth_verify(
		(*C.uint8_t)(unsafe.Pointer(&authKey[0])),
		C.int64_t(skewSec),
		vp, vl,
		mop, mol,
		mep, mel,
		pp, pl,
		C.int64_t(nowUnix),
	) != 0
}

func HTTPMaskLooksLikeHTTP(peek4 []byte) bool {
	p, l := slicePtr(peek4)
	return C.hiddify_httpmask_looks_like_http(p, l) != 0
}

func HTTPMaskValidateReqLine(line []byte) bool {
	p, l := slicePtr(line)
	return C.hiddify_httpmask_validate_req_line(p, l) != 0
}

func HTTPMaskRandomReqHeader(host, pathRoot string) []byte {
	hp, hl := stringPtr(host)
	rp, rl := stringPtr(pathRoot)
	var oBuf C.HiddifyBuf
	C.hiddify_httpmask_random_req_header(hp, hl, rp, rl, &oBuf)
	return takeBytes(oBuf)
}

func HTTPMaskTrimPort(host string) string {
	hp, hl := stringPtr(host)
	var oBuf C.HiddifyBuf
	C.hiddify_httpmask_trim_port(hp, hl, &oBuf)
	return takeString(oBuf)
}
