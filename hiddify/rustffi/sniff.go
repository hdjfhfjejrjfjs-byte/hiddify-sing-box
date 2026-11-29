package rustffi

/*
#include "hiddify_rs.h"
*/
import "C"

import "encoding/binary"

const (
	SniffKindTLS        = 0
	SniffKindHTTP       = 1
	SniffKindDNS        = 2
	SniffKindStreamDNS  = 3
	SniffKindDTLS       = 4
	SniffKindSSH        = 5
	SniffKindRDP        = 6
	SniffKindSTUN       = 7
	SniffKindNTP        = 8
	SniffKindBitTorrent = 9
	SniffKindUTP        = 10
	SniffKindUDPTracker = 11
	SniffKindQUIC       = 12
)

const (
	SniffStatusOK           = 0
	SniffStatusNeedMoreData = 1
	SniffStatusInvalid      = 2
)

type SniffResult struct {
	Status   int
	Protocol string
	Domain   string
	Client   string
	Context  []byte
	Error    string
}

func SniffRun(kind int, data, prevCtx []byte) SniffResult {
	dPtr, dLen := slicePtr(data)
	cPtr, cLen := slicePtr(prevCtx)
	var cRes C.CSniffResult
	C.hiddify_sniff_run(C.int32_t(kind), dPtr, dLen, cPtr, cLen, &cRes)
	res := SniffResult{
		Status:   int(cRes.status),
		Protocol: takeString(cRes.protocol),
		Domain:   takeString(cRes.domain),
		Client:   takeString(cRes.client),
		Context:  takeBytes(cRes.context),
		Error:    takeString(cRes.error),
	}
	return res
}

// --- JA3 & Simple-Obfs FFI ---

type JA3Parsed struct {
	Version             uint16
	CipherSuites        []uint16
	Extensions          []uint16
	EllipticCurves      []uint16
	EllipticCurvePF     []uint8
	Versions            []uint16
	SignatureAlgorithms []uint16
	ServerName          string
	JA3Bytes            []byte
	JA3Hash             string
}

func unpackU16Group(r []byte) ([]uint16, []byte) {
	cnt := int(binary.NativeEndian.Uint32(r[:4]))
	r = r[4:]
	if cnt == 0 {
		return nil, r
	}
	out := make([]uint16, cnt)
	for i := range cnt {
		out[i] = binary.NativeEndian.Uint16(r[i*2 : (i+1)*2])
	}
	return out, r[cnt*2:]
}

func JA3Compute(payload []byte) (*JA3Parsed, string) {
	ptr, n := slicePtr(payload)
	var outPacked, outErr C.HiddifyBuf
	rc := C.hiddify_ja3_compute(ptr, n, &outPacked, &outErr)
	if rc != 0 {
		return nil, takeString(outErr)
	}
	r := takeBytes(outPacked)
	res := &JA3Parsed{
		Version: binary.NativeEndian.Uint16(r[:2]),
	}
	r = r[2:]
	res.CipherSuites, r = unpackU16Group(r)
	res.Extensions, r = unpackU16Group(r)
	res.EllipticCurves, r = unpackU16Group(r)

	pfLen := int(binary.NativeEndian.Uint32(r[:4]))
	r = r[4:]
	if pfLen > 0 {
		res.EllipticCurvePF = make([]uint8, pfLen)
		copy(res.EllipticCurvePF, r[:pfLen])
		r = r[pfLen:]
	}
	res.Versions, r = unpackU16Group(r)
	res.SignatureAlgorithms, r = unpackU16Group(r)

	sniLen := int(binary.NativeEndian.Uint32(r[:4]))
	r = r[4:]
	res.ServerName = string(r[:sniLen])
	r = r[sniLen:]

	ja3Len := int(binary.NativeEndian.Uint32(r[:4]))
	r = r[4:]
	res.JA3Bytes = make([]byte, ja3Len)
	copy(res.JA3Bytes, r[:ja3Len])
	r = r[ja3Len:]

	hLen := int(binary.NativeEndian.Uint32(r[:4]))
	r = r[4:]
	res.JA3Hash = string(r[:hLen])
	return res, ""
}

func JA3MD5Hex(data []byte) string {
	ptr, n := slicePtr(data)
	var outHex C.HiddifyBuf
	C.hiddify_ja3_md5_hex(ptr, n, &outHex)
	return takeString(outHex)
}

func ObfsTLSClientHello(data []byte, server string, nowUnix uint32) []byte {
	dPtr, dLen := slicePtr(data)
	sPtr, sLen := stringPtr(server)
	var outBuf C.HiddifyBuf
	C.hiddify_obfs_tls_client_hello(dPtr, dLen, sPtr, sLen, C.uint32_t(nowUnix), &outBuf)
	return takeBytes(outBuf)
}

func ObfsTLSServerHello(data []byte, nowUnix uint32) []byte {
	dPtr, dLen := slicePtr(data)
	var outBuf C.HiddifyBuf
	C.hiddify_obfs_tls_server_hello(dPtr, dLen, C.uint32_t(nowUnix), &outBuf)
	return takeBytes(outBuf)
}

func ObfsTLSAppData(data []byte) []byte {
	dPtr, dLen := slicePtr(data)
	var outBuf C.HiddifyBuf
	C.hiddify_obfs_tls_app_data(dPtr, dLen, &outBuf)
	return takeBytes(outBuf)
}

func ObfsTLSParseHello(hello []byte) (payload []byte, sni string, ok bool) {
	hPtr, hLen := slicePtr(hello)
	var outPayload, outSNI C.HiddifyBuf
	rc := C.hiddify_obfs_tls_parse_hello(hPtr, hLen, &outPayload, &outSNI)
	if rc != 0 {
		return nil, "", false
	}
	payload = takeBytes(outPayload)
	if payload == nil {
		payload = []byte{}
	}
	return payload, takeString(outSNI), true
}

func ObfsHTTPURLHost(host string) string {
	hPtr, hLen := stringPtr(host)
	var outBuf C.HiddifyBuf
	C.hiddify_obfs_http_url_host(hPtr, hLen, &outBuf)
	return takeString(outBuf)
}

func ObfsHTTPRequest(host, port string, body []byte) ([]byte, error) {
	hPtr, hLen := stringPtr(host)
	pPtr, pLen := stringPtr(port)
	bPtr, bLen := slicePtr(body)
	var outBuf, outErr C.HiddifyBuf
	rc := C.hiddify_obfs_http_request(hPtr, hLen, pPtr, pLen, bPtr, bLen, &outBuf, &outErr)
	if rc != 0 {
		return nil, takeError(outErr, "invalid http obfs request")
	}
	return takeBytes(outBuf), nil
}

func ObfsHTTPResponse(dateGMT string) []byte {
	dPtr, dLen := stringPtr(dateGMT)
	var outBuf C.HiddifyBuf
	C.hiddify_obfs_http_response(dPtr, dLen, &outBuf)
	return takeBytes(outBuf)
}

func ObfsHostAllowed(host string, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	var b []byte
	b = appendStrGroup(b, allowed)
	hPtr, hLen := stringPtr(host)
	aPtr, aLen := slicePtr(b)
	return C.hiddify_obfs_host_allowed(hPtr, hLen, aPtr, aLen) != 0
}

func ObfsHTTPValidateRequest(hdrBlock []byte, allowed []string) (int, bool) {
	var b []byte
	b = appendStrGroup(b, allowed)
	hPtr, hLen := slicePtr(hdrBlock)
	aPtr, aLen := slicePtr(b)
	var cLen C.size_t
	rc := C.hiddify_obfs_http_validate_request(hPtr, hLen, aPtr, aLen, &cLen)
	if rc != 0 {
		return 0, false
	}
	return int(cLen), true
}
