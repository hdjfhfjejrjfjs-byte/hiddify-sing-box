package rustffi

/*
#include "hiddify_rs.h"
*/
import "C"

import (
	"encoding/binary"
	"fmt"
	"time"
	"unsafe"
)

func packByteSlices(items [][]byte) []byte {
	total := 4
	for _, b := range items {
		total += 4 + len(b)
	}
	out := make([]byte, total)
	binary.NativeEndian.PutUint32(out[0:4], uint32(len(items)))
	off := 4
	for _, b := range items {
		binary.NativeEndian.PutUint32(out[off:off+4], uint32(len(b)))
		off += 4
		copy(out[off:], b)
		off += len(b)
	}
	return out
}

func unpackByteSlices(raw []byte) [][]byte {
	if len(raw) < 4 {
		return nil
	}
	count := int(binary.NativeEndian.Uint32(raw[0:4]))
	raw = raw[4:]
	out := make([][]byte, 0, count)
	for range count {
		if len(raw) < 4 {
			break
		}
		n := int(binary.NativeEndian.Uint32(raw[0:4]))
		raw = raw[4:]
		if len(raw) < n {
			break
		}
		item := make([]byte, n)
		copy(item, raw[:n])
		out = append(out, item)
		raw = raw[n:]
	}
	return out
}

func packTriples(items [][3]int) []byte {
	if len(items) == 0 {
		return nil
	}
	out := make([]byte, len(items)*12)
	off := 0
	for _, t := range items {
		binary.NativeEndian.PutUint32(out[off:off+4], uint32(int32(t[0])))
		binary.NativeEndian.PutUint32(out[off+4:off+8], uint32(int32(t[1])))
		binary.NativeEndian.PutUint32(out[off+8:off+12], uint32(int32(t[2])))
		off += 12
	}
	return out
}

func unpackTriples(raw []byte) [][3]int {
	if len(raw) < 12 {
		return nil
	}
	count := len(raw) / 12
	out := make([][3]int, count)
	for i := range count {
		off := i * 12
		out[i] = [3]int{
			int(int32(binary.NativeEndian.Uint32(raw[off : off+4]))),
			int(int32(binary.NativeEndian.Uint32(raw[off+4 : off+8]))),
			int(int32(binary.NativeEndian.Uint32(raw[off+8 : off+12]))),
		}
	}
	return out
}

func unpackU64DurationsMs(raw []byte) []time.Duration {
	if len(raw) < 8 {
		return nil
	}
	count := len(raw) / 8
	out := make([]time.Duration, count)
	for i := range count {
		ms := binary.NativeEndian.Uint64(raw[i*8 : (i+1)*8])
		out[i] = time.Duration(ms) * time.Millisecond
	}
	return out
}

func VlessParsePadding(padding string) (lens [][3]int, gaps [][3]int, err error) {
	pPtr, pLen := stringPtr(padding)
	var outLens, outGaps, outErr C.HiddifyBuf
	rc := C.hiddify_vless_parse_padding(pPtr, pLen, &outLens, &outGaps, &outErr)
	if rc != 0 {
		return nil, nil, takeError(outErr, "parse padding failed")
	}
	return unpackTriples(takeBytes(outLens)), unpackTriples(takeBytes(outGaps)), nil
}

func VlessCreatePadding(paddingLens, paddingGaps [][3]int) (total int, lens []int, gaps []time.Duration) {
	bLensIn := packTriples(paddingLens)
	bGapsIn := packTriples(paddingGaps)
	lPtr, lLen := slicePtr(bLensIn)
	gPtr, gLen := slicePtr(bGapsIn)
	var cTotal C.size_t
	var outLens, outGaps C.HiddifyBuf
	C.hiddify_vless_create_padding(lPtr, lLen, gPtr, gLen, &cTotal, &outLens, &outGaps)
	rawLens := takeBytes(outLens)
	lens = make([]int, len(rawLens)/8)
	for i := range lens {
		lens[i] = int(binary.NativeEndian.Uint64(rawLens[i*8 : (i+1)*8]))
	}
	rawGaps := takeBytes(outGaps)
	gaps = make([]time.Duration, len(rawGaps)/8)
	for i := range gaps {
		ms := binary.NativeEndian.Uint64(rawGaps[i*8 : (i+1)*8])
		gaps[i] = time.Duration(ms) * time.Millisecond
	}
	return int(cTotal), lens, gaps
}

func VlessIncreaseNonce(nonce []byte) []byte {
	C.hiddify_vless_increase_nonce((*C.uint8_t)(unsafe.Pointer(&nonce[0])))
	return nonce
}

func VlessEncodeHeader(h []byte, l int) {
	C.hiddify_vless_encode_header((*C.uint8_t)(unsafe.Pointer(&h[0])), C.size_t(l))
}

func VlessDecodeHeader(h []byte, invalidErr error) (int, error) {
	var cLen C.size_t
	rc := C.hiddify_vless_decode_header((*C.uint8_t)(unsafe.Pointer(&h[0])), &cLen)
	l := int(cLen)
	if rc != 0 {
		return l, fmt.Errorf("%w: %v", invalidErr, h[:5])
	}
	return l, nil
}

func VlessCipherNew(ctx, key []byte, useAES bool) uintptr {
	cPtr, cLen := slicePtr(ctx)
	kPtr, kLen := slicePtr(key)
	var aesFlag C.uint8_t
	if useAES {
		aesFlag = 1
	}
	return uintptr(C.hiddify_vless_cipher_new(cPtr, cLen, kPtr, kLen, aesFlag))
}

func VlessCipherFree(handle uintptr) {
	if handle != 0 {
		C.hiddify_vless_cipher_free(C.uintptr_t(handle))
	}
}

func VlessCipherSeal(handle uintptr, nonce []byte, plaintext, aad []byte) []byte {
	ptPtr, ptLen := slicePtr(plaintext)
	adPtr, adLen := slicePtr(aad)
	var outBuf C.HiddifyBuf
	C.hiddify_vless_cipher_seal(
		C.uintptr_t(handle),
		(*C.uint8_t)(unsafe.Pointer(&nonce[0])),
		ptPtr, ptLen,
		adPtr, adLen,
		&outBuf,
	)
	return takeBytes(outBuf)
}

func VlessCipherOpen(handle uintptr, nonce []byte, ciphertext, aad []byte) ([]byte, error) {
	ctPtr, ctLen := slicePtr(ciphertext)
	adPtr, adLen := slicePtr(aad)
	var outBuf, outErr C.HiddifyBuf
	rc := C.hiddify_vless_cipher_open(
		C.uintptr_t(handle),
		(*C.uint8_t)(unsafe.Pointer(&nonce[0])),
		ctPtr, ctLen,
		adPtr, adLen,
		&outBuf,
		&outErr,
	)
	if rc != 0 {
		return nil, takeError(outErr, "aead open failed")
	}
	return takeBytes(outBuf), nil
}

func VlessCTRNew(key, iv []byte) (uintptr, error) {
	kPtr, kLen := slicePtr(key)
	ivPtr, ivLen := slicePtr(iv)
	var handle C.uintptr_t
	var outErr C.HiddifyBuf
	rc := C.hiddify_vless_ctr_new(kPtr, kLen, ivPtr, ivLen, &handle, &outErr)
	if rc != 0 {
		return 0, takeError(outErr, "ctr init failed")
	}
	return uintptr(handle), nil
}

func VlessCTRFree(handle uintptr) {
	if handle != 0 {
		C.hiddify_vless_ctr_free(C.uintptr_t(handle))
	}
}

func VlessCTRXOR(handle uintptr, data []byte) {
	if len(data) == 0 || handle == 0 {
		return
	}
	C.hiddify_vless_ctr_xor(C.uintptr_t(handle), (*C.uint8_t)(unsafe.Pointer(&data[0])), C.size_t(len(data)))
}

func VlessCTRProcessHeaders(handle uintptr, isWrite bool, skip *int, hdrBuf *[5]byte, hdrLen *uint8, data []byte) {
	if len(data) == 0 || handle == 0 {
		return
	}
	var wFlag C.uint8_t
	if isWrite {
		wFlag = 1
	}
	cSkip := C.size_t(*skip)
	cHdrLen := C.uint8_t(*hdrLen)
	C.hiddify_vless_ctr_process_headers(
		C.uintptr_t(handle),
		wFlag,
		&cSkip,
		(*C.uint8_t)(unsafe.Pointer(&hdrBuf[0])),
		&cHdrLen,
		(*C.uint8_t)(unsafe.Pointer(&data[0])),
		C.size_t(len(data)),
	)
	*skip = int(cSkip)
	*hdrLen = uint8(cHdrLen)
}

type VlessClientInitResult struct {
	Handle       uintptr
	Hash32s      [][32]byte
	RelaysLength int
	PaddingLens  [][3]int
	PaddingGaps  [][3]int
}

func VlessClientNew(keys [][]byte, xorMode, seconds uint32, padding string) (*VlessClientInitResult, error) {
	packed := packByteSlices(keys)
	kPtr, kLen := slicePtr(packed)
	pPtr, pLen := stringPtr(padding)
	var handle C.uintptr_t
	var cRelays C.size_t
	var outHashes, outLens, outGaps, outErr C.HiddifyBuf
	rc := C.hiddify_vless_client_new(
		kPtr, kLen,
		C.uint32_t(xorMode),
		C.uint32_t(seconds),
		pPtr, pLen,
		&handle,
		&outHashes,
		&cRelays,
		&outLens,
		&outGaps,
		&outErr,
	)
	if rc != 0 {
		return nil, takeError(outErr, "client init failed")
	}
	rawH := takeBytes(outHashes)
	hashes := make([][32]byte, len(rawH)/32)
	for i := range hashes {
		copy(hashes[i][:], rawH[i*32:(i+1)*32])
	}
	return &VlessClientInitResult{
		Handle:       uintptr(handle),
		Hash32s:      hashes,
		RelaysLength: int(cRelays),
		PaddingLens:  unpackTriples(takeBytes(outLens)),
		PaddingGaps:  unpackTriples(takeBytes(outGaps)),
	}, nil
}

func VlessClientFree(handle uintptr) {
	if handle != 0 {
		C.hiddify_vless_client_free(C.uintptr_t(handle))
	}
}

type VlessClientBeginResult struct {
	Is0RTT      bool
	IV          [16]byte
	UnitedKey   []byte
	PreWrite    []byte
	Chunks      [][]byte
	Gaps        []time.Duration
	WriteCipher uintptr
	Pending     uintptr
}

func VlessClientBegin(handle uintptr, useAES bool, pfsKey []byte, ticket []byte) (*VlessClientBeginResult, error) {
	var aesFlag, hasTicket C.uint8_t
	if useAES {
		aesFlag = 1
	}
	var pfsPtr *C.uint8_t
	var pfsLen C.size_t
	var ticketPtr *C.uint8_t
	if len(pfsKey) > 0 && len(ticket) == 16 {
		hasTicket = 1
		pfsPtr, pfsLen = slicePtr(pfsKey)
		ticketPtr = (*C.uint8_t)(unsafe.Pointer(&ticket[0]))
	}
	var is0RTT C.uint8_t
	var iv [16]byte
	var outUnited, outWire, outGaps, outErr C.HiddifyBuf
	var subHandle C.uintptr_t
	rc := C.hiddify_vless_client_begin(
		C.uintptr_t(handle),
		aesFlag,
		hasTicket,
		pfsPtr, pfsLen,
		ticketPtr,
		&is0RTT,
		(*C.uint8_t)(unsafe.Pointer(&iv[0])),
		&outUnited,
		&outWire,
		&outGaps,
		&subHandle,
		&outErr,
	)
	if rc != 0 {
		return nil, takeError(outErr, "client begin failed")
	}
	res := &VlessClientBeginResult{
		Is0RTT: is0RTT != 0,
		IV:     iv,
	}
	if res.Is0RTT {
		res.UnitedKey = takeBytes(outUnited)
		res.PreWrite = takeBytes(outWire)
		C.hiddify_rs_buf_free(outGaps)
		res.WriteCipher = uintptr(subHandle)
	} else {
		C.hiddify_rs_buf_free(outUnited)
		res.Chunks = unpackByteSlices(takeBytes(outWire))
		res.Gaps = unpackU64DurationsMs(takeBytes(outGaps))
		res.Pending = uintptr(subHandle)
	}
	return res, nil
}

func VlessClientPendingFree(handle uintptr) {
	if handle != 0 {
		C.hiddify_vless_client_pending_free(C.uintptr_t(handle))
	}
}

type VlessClientFinishResult struct {
	IV             [16]byte
	UnitedKey      []byte
	PfsKey         []byte
	Ticket         [16]byte
	Seconds        int
	PeerPaddingLen int
	WriteCipher    uintptr
	WriteNonce     [12]byte
	PeerCipher     uintptr
	PeerNonce      [12]byte
}

func VlessClientFinish1RTT(pendingHandle uintptr, reply1186 []byte) (*VlessClientFinishResult, error) {
	rPtr, rLen := slicePtr(reply1186)
	var iv, ticket [16]byte
	var wNonce, pNonce [12]byte
	var cSeconds, cPadLen C.size_t
	var wCipher, pCipher C.uintptr_t
	var outUnited, outPfs, outErr C.HiddifyBuf
	rc := C.hiddify_vless_client_finish_1rtt(
		C.uintptr_t(pendingHandle),
		rPtr, rLen,
		(*C.uint8_t)(unsafe.Pointer(&iv[0])),
		&outUnited,
		&outPfs,
		(*C.uint8_t)(unsafe.Pointer(&ticket[0])),
		&cSeconds,
		&cPadLen,
		&wCipher,
		(*C.uint8_t)(unsafe.Pointer(&wNonce[0])),
		&pCipher,
		(*C.uint8_t)(unsafe.Pointer(&pNonce[0])),
		&outErr,
	)
	if rc != 0 {
		return nil, takeError(outErr, "client 1rtt finish failed")
	}
	return &VlessClientFinishResult{
		IV:             iv,
		UnitedKey:      takeBytes(outUnited),
		PfsKey:         takeBytes(outPfs),
		Ticket:         ticket,
		Seconds:        int(cSeconds),
		PeerPaddingLen: int(cPadLen),
		WriteCipher:    uintptr(wCipher),
		WriteNonce:     wNonce,
		PeerCipher:     uintptr(pCipher),
		PeerNonce:      pNonce,
	}, nil
}

type VlessServerInitResult struct {
	Handle        uintptr
	NfsPKeysBytes [][]byte
	Hash32s       [][32]byte
	RelaysLength  int
	PaddingLens   [][3]int
	PaddingGaps   [][3]int
}

func VlessServerNew(skeys [][]byte, xorMode uint32, secondsFrom, secondsTo int64, padding string) (*VlessServerInitResult, error) {
	packed := packByteSlices(skeys)
	kPtr, kLen := slicePtr(packed)
	pPtr, pLen := stringPtr(padding)
	var handle C.uintptr_t
	var cRelays C.size_t
	var outPKeys, outHashes, outLens, outGaps, outErr C.HiddifyBuf
	rc := C.hiddify_vless_server_new(
		kPtr, kLen,
		C.uint32_t(xorMode),
		C.int64_t(secondsFrom),
		C.int64_t(secondsTo),
		pPtr, pLen,
		&handle,
		&outPKeys,
		&outHashes,
		&cRelays,
		&outLens,
		&outGaps,
		&outErr,
	)
	if rc != 0 {
		return nil, takeError(outErr, "server init failed")
	}
	rawH := takeBytes(outHashes)
	hashes := make([][32]byte, len(rawH)/32)
	for i := range hashes {
		copy(hashes[i][:], rawH[i*32:(i+1)*32])
	}
	return &VlessServerInitResult{
		Handle:        uintptr(handle),
		NfsPKeysBytes: unpackByteSlices(takeBytes(outPKeys)),
		Hash32s:       hashes,
		RelaysLength:  int(cRelays),
		PaddingLens:   unpackTriples(takeBytes(outLens)),
		PaddingGaps:   unpackTriples(takeBytes(outGaps)),
	}, nil
}

func VlessServerFree(handle uintptr) {
	if handle != 0 {
		C.hiddify_vless_server_free(C.uintptr_t(handle))
	}
}

func VlessServerPrune(handle uintptr, minute int64) {
	if handle != 0 {
		C.hiddify_vless_server_prune(C.uintptr_t(handle), C.int64_t(minute))
	}
}

func VlessServerStage1(handle uintptr, ivAndRelays, encLen18 []byte) (stage1Handle uintptr, length int, err error) {
	irPtr, irLen := slicePtr(ivAndRelays)
	elPtr, elLen := slicePtr(encLen18)
	var cS1 C.uintptr_t
	var cLen C.size_t
	var outErr C.HiddifyBuf
	rc := C.hiddify_vless_server_stage1(C.uintptr_t(handle), irPtr, irLen, elPtr, elLen, &cS1, &cLen, &outErr)
	if rc != 0 {
		return 0, 0, takeError(outErr, "server stage1 failed")
	}
	return uintptr(cS1), int(cLen), nil
}

func VlessServerStage1Free(stage1Handle uintptr) {
	if stage1Handle != 0 {
		C.hiddify_vless_server_stage1_free(C.uintptr_t(stage1Handle))
	}
}

type VlessServer0RTTResult struct {
	Expired     bool
	Noise       []byte
	IV          [16]byte
	UseAES      bool
	UnitedKey   []byte
	PreWrite    [16]byte
	WriteCipher uintptr
	PeerCipher  uintptr
}

func VlessServerFinish0RTT(handle, stage1Handle uintptr, encTicket32 []byte) (*VlessServer0RTTResult, error) {
	etPtr, etLen := slicePtr(encTicket32)
	var expired, useAES C.uint8_t
	var iv, preWrite [16]byte
	var wCipher, pCipher C.uintptr_t
	var outUnited, outNoise, outErr C.HiddifyBuf
	rc := C.hiddify_vless_server_finish_0rtt(
		C.uintptr_t(handle),
		C.uintptr_t(stage1Handle),
		etPtr, etLen,
		&expired,
		(*C.uint8_t)(unsafe.Pointer(&iv[0])),
		&useAES,
		&outUnited,
		(*C.uint8_t)(unsafe.Pointer(&preWrite[0])),
		&wCipher,
		&pCipher,
		&outNoise,
		&outErr,
	)
	if rc != 0 {
		return nil, takeError(outErr, "server 0rtt failed")
	}
	if expired != 0 {
		C.hiddify_rs_buf_free(outUnited)
		return &VlessServer0RTTResult{
			Expired: true,
			Noise:   takeBytes(outNoise),
		}, nil
	}
	C.hiddify_rs_buf_free(outNoise)
	return &VlessServer0RTTResult{
		IV:          iv,
		UseAES:      useAES != 0,
		UnitedKey:   takeBytes(outUnited),
		PreWrite:    preWrite,
		WriteCipher: uintptr(wCipher),
		PeerCipher:  uintptr(pCipher),
	}, nil
}

type VlessServer1RTTResult struct {
	IV            [16]byte
	Ticket        [16]byte
	UseAES        bool
	UnitedKey     []byte
	WriteCipher   uintptr
	WriteNonce    [12]byte
	PeerCipher    uintptr
	PeerNonce     [12]byte
	Chunks        [][]byte
	Gaps          []time.Duration
	NfsAeadHandle uintptr
}

func VlessServerFinish1RTTHello(handle, stage1Handle uintptr, encPfsPub []byte, nowSec int64) (*VlessServer1RTTResult, error) {
	epPtr, epLen := slicePtr(encPfsPub)
	var iv, ticket [16]byte
	var wNonce, pNonce [12]byte
	var useAES C.uint8_t
	var wCipher, pCipher, nfsHandle C.uintptr_t
	var outUnited, outChunks, outGaps, outErr C.HiddifyBuf
	rc := C.hiddify_vless_server_finish_1rtt_hello(
		C.uintptr_t(handle),
		C.uintptr_t(stage1Handle),
		epPtr, epLen,
		C.int64_t(nowSec),
		(*C.uint8_t)(unsafe.Pointer(&iv[0])),
		(*C.uint8_t)(unsafe.Pointer(&ticket[0])),
		&useAES,
		&outUnited,
		&wCipher,
		(*C.uint8_t)(unsafe.Pointer(&wNonce[0])),
		&pCipher,
		(*C.uint8_t)(unsafe.Pointer(&pNonce[0])),
		&outChunks,
		&outGaps,
		&nfsHandle,
		&outErr,
	)
	if rc != 0 {
		return nil, takeError(outErr, "server 1rtt failed")
	}
	return &VlessServer1RTTResult{
		IV:            iv,
		Ticket:        ticket,
		UseAES:        useAES != 0,
		UnitedKey:     takeBytes(outUnited),
		WriteCipher:   uintptr(wCipher),
		WriteNonce:    wNonce,
		PeerCipher:    uintptr(pCipher),
		PeerNonce:     pNonce,
		Chunks:        unpackByteSlices(takeBytes(outChunks)),
		Gaps:          unpackU64DurationsMs(takeBytes(outGaps)),
		NfsAeadHandle: uintptr(nfsHandle),
	}, nil
}

func VlessNfsAeadFree(handle uintptr) {
	if handle != 0 {
		C.hiddify_vless_nfs_aead_free(C.uintptr_t(handle))
	}
}

func VlessNfsAeadOpenLen(handle uintptr, encLen18 []byte) (int, error) {
	ptr, n := slicePtr(encLen18)
	var cPadLen C.size_t
	var outErr C.HiddifyBuf
	rc := C.hiddify_vless_nfs_aead_open_len(C.uintptr_t(handle), ptr, n, &cPadLen, &outErr)
	if rc != 0 {
		return 0, takeError(outErr, "open pad len failed")
	}
	return int(cPadLen), nil
}

func VlessNfsAeadVerifyPad(handle uintptr, encPad []byte) error {
	ptr, n := slicePtr(encPad)
	var outErr C.HiddifyBuf
	rc := C.hiddify_vless_nfs_aead_verify_pad(C.uintptr_t(handle), ptr, n, &outErr)
	if rc != 0 {
		return takeError(outErr, "verify pad failed")
	}
	return nil
}
