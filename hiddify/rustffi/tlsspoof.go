package rustffi

/*
#include "hiddify_rs.h"
*/
import "C"

import "net/netip"

func toCEndpoint(ap netip.AddrPort) C.CEndpoint {
	var ep C.CEndpoint
	ep.port = C.uint16_t(ap.Port())
	addr := ap.Addr()
	if addr.Is4() {
		ep.is_v6 = 0
		a4 := addr.As4()
		for i := 0; i < 4; i++ {
			ep.addr[i] = C.uint8_t(a4[i])
		}
	} else {
		ep.is_v6 = 1
		a16 := addr.As16()
		for i := 0; i < 16; i++ {
			ep.addr[i] = C.uint8_t(a16[i])
		}
	}
	return ep
}

func TLSSpoofClientHello(sni string) ([]byte, error) {
	sPtr, sLen := stringPtr(sni)
	var outBuf, outErr C.HiddifyBuf
	rc := C.hiddify_tlsspoof_client_hello(sPtr, sLen, &outBuf, &outErr)
	if rc != 0 {
		return nil, takeError(outErr, "tlsspoof client hello failed")
	}
	return takeBytes(outBuf), nil
}

func TLSSpoofEncodeSegment(src, dst netip.AddrPort, seqNum, ackNum uint32, invertCsum bool, options, payload []byte) ([]byte, error) {
	var inv C.uint8_t
	if invertCsum {
		inv = 1
	}
	optPtr, optLen := slicePtr(options)
	payPtr, payLen := slicePtr(payload)
	var outBuf, outErr C.HiddifyBuf
	rc := C.hiddify_tlsspoof_encode_segment(
		toCEndpoint(src),
		toCEndpoint(dst),
		C.uint32_t(seqNum),
		C.uint32_t(ackNum),
		inv,
		optPtr,
		optLen,
		payPtr,
		payLen,
		&outBuf,
		&outErr,
	)
	if rc != 0 {
		return nil, takeError(outErr, "tlsspoof encode segment failed")
	}
	return takeBytes(outBuf), nil
}

func TLSSpoofEncodeFrame(mode int, src, dst netip.AddrPort, sendNext, recvNext, timestamp uint32, options, payload []byte) ([]byte, error) {
	optPtr, optLen := slicePtr(options)
	payPtr, payLen := slicePtr(payload)
	var outBuf, outErr C.HiddifyBuf
	rc := C.hiddify_tlsspoof_encode_frame(
		C.int32_t(mode),
		toCEndpoint(src),
		toCEndpoint(dst),
		C.uint32_t(sendNext),
		C.uint32_t(recvNext),
		C.uint32_t(timestamp),
		optPtr,
		optLen,
		payPtr,
		payLen,
		0,
		&outBuf,
		&outErr,
	)
	if rc != 0 {
		return nil, takeError(outErr, "tlsspoof encode frame failed")
	}
	return takeBytes(outBuf), nil
}

func TLSSpoofEncodeTCPOnly(mode int, src, dst netip.AddrPort, sendNext, recvNext, timestamp uint32, payload []byte) ([]byte, error) {
	payPtr, payLen := slicePtr(payload)
	var outBuf, outErr C.HiddifyBuf
	rc := C.hiddify_tlsspoof_encode_tcp_only(
		C.int32_t(mode),
		toCEndpoint(src),
		toCEndpoint(dst),
		C.uint32_t(sendNext),
		C.uint32_t(recvNext),
		C.uint32_t(timestamp),
		payPtr,
		payLen,
		&outBuf,
		&outErr,
	)
	if rc != 0 {
		return nil, takeError(outErr, "tlsspoof encode tcp failed")
	}
	return takeBytes(outBuf), nil
}

func TLSFragmentIndexSNI(payload []byte) (index, length, extListLenIdx int, serverName string, ok bool) {
	p, l := slicePtr(payload)
	var cIdx, cLen, cExtIdx C.size_t
	var oSNI C.HiddifyBuf
	if C.hiddify_tlsfragment_index_sni(p, l, &cIdx, &cLen, &cExtIdx, &oSNI) != 0 {
		return 0, 0, 0, "", false
	}
	return int(cIdx), int(cLen), int(cExtIdx), takeString(oSNI), true
}

func TLSTricksParseRange(value string) (from, to int, err error) {
	p, l := stringPtr(value)
	var cFrom, cTo C.int32_t
	var oErr C.HiddifyBuf
	if C.hiddify_tlstricks_parse_range(p, l, &cFrom, &cTo, &oErr) != 0 {
		return 0, 0, takeError(oErr, "invalid range")
	}
	return int(cFrom), int(cTo), nil
}

func TLSTricksRandomizeSNI(name string) string {
	p, l := stringPtr(name)
	var oBuf C.HiddifyBuf
	C.hiddify_tlstricks_randomize_sni(p, l, &oBuf)
	return takeString(oBuf)
}

func TLSTricksPaddingLen(minLen, maxLen int) int {
	return int(C.hiddify_tlstricks_padding_len(C.int32_t(minLen), C.int32_t(maxLen)))
}
