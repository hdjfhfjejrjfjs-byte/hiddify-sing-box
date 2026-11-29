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
