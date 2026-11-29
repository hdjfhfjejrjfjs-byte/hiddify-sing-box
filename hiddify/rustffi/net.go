package rustffi

/*
#include "hiddify_rs.h"
*/
import "C"

import (
	"encoding/binary"
	"net/netip"
	"unsafe"
)

func SanitizeReportText(content []byte) []byte {
	p, l := slicePtr(content)
	var oBuf C.HiddifyBuf
	C.hiddify_sanitize_report_text(p, l, &oBuf)
	out := takeBytes(oBuf)
	if out == nil {
		return []byte{}
	}
	return out
}

// --- STUN ---

func cStunAddrToNetip(a C.CStunAddr) netip.AddrPort {
	if a.valid == 0 {
		return netip.AddrPort{}
	}
	if a.is_v6 == 0 {
		var ip4 [4]byte
		for i := range 4 {
			ip4[i] = byte(a.ip[i])
		}
		return netip.AddrPortFrom(netip.AddrFrom4(ip4), uint16(a.port))
	}
	var ip16 [16]byte
	for i := range 16 {
		ip16[i] = byte(a.ip[i])
	}
	return netip.AddrPortFrom(netip.AddrFrom16(ip16), uint16(a.port))
}

func STUNNewTxID() [12]byte {
	var id [12]byte
	C.hiddify_stun_new_txid((*C.uint8_t)(unsafe.Pointer(&id[0])))
	return id
}

func STUNBuildRequest(txID [12]byte, hasChange bool, changeFlags byte) []byte {
	var cHas C.uint8_t
	if hasChange {
		cHas = 1
	}
	var oBuf C.HiddifyBuf
	C.hiddify_stun_build_request(
		(*C.uint8_t)(unsafe.Pointer(&txID[0])),
		cHas,
		C.uint8_t(changeFlags),
		&oBuf,
	)
	return takeBytes(oBuf)
}

func STUNMatchesTxID(pkt []byte, txID [12]byte) bool {
	p, l := slicePtr(pkt)
	return C.hiddify_stun_matches_txid(p, l, (*C.uint8_t)(unsafe.Pointer(&txID[0]))) != 0
}

func STUNParseResponse(pkt []byte, txID [12]byte) (xorMapped, mapped, other netip.AddrPort, err error) {
	p, l := slicePtr(pkt)
	var cParsed C.CStunParsed
	var oErr C.HiddifyBuf
	if C.hiddify_stun_parse_response(p, l, (*C.uint8_t)(unsafe.Pointer(&txID[0])), &cParsed, &oErr) != 0 {
		return netip.AddrPort{}, netip.AddrPort{}, netip.AddrPort{}, takeError(oErr, "STUN parse response failed")
	}
	return cStunAddrToNetip(cParsed.xor_mapped), cStunAddrToNetip(cParsed.mapped), cStunAddrToNetip(cParsed.other), nil
}

// --- QUIC Varint & MASQUE Capsule/Template ---

type MasqueAssignedAddr struct {
	RequestID uint64
	Prefix    netip.Prefix
}

type MasqueAddrRange struct {
	Start    netip.Addr
	End      netip.Addr
	Protocol uint8
}

type MasqueScopeResult struct {
	Matched  bool
	Domain   string
	Prefix   netip.Prefix
	Protocol uint8
}

func QUICVarintLen(val uint64) int {
	return int(C.hiddify_quic_varint_len(C.uint64_t(val)))
}

func QUICPutVarint(dst []byte, val uint64) int {
	return int(C.hiddify_quic_put_varint((*C.uint8_t)(unsafe.Pointer(&dst[0])), C.size_t(len(dst)), C.uint64_t(val)))
}

func QUICDecodeVarint(b []byte) (uint64, int, bool) {
	p, l := slicePtr(b)
	var cVal C.uint64_t
	var cConsumed C.size_t
	if C.hiddify_quic_decode_varint(p, l, &cVal, &cConsumed) == 0 {
		return 0, 0, false
	}
	return uint64(cVal), int(cConsumed), true
}

func MasqueEncodeCapsule(capsuleType uint64, payload []byte) []byte {
	p, l := slicePtr(payload)
	var oBuf C.HiddifyBuf
	C.hiddify_masque_encode_capsule(C.uint64_t(capsuleType), p, l, &oBuf)
	return takeBytes(oBuf)
}

func MasqueParseAddresses(payload []byte) ([]MasqueAssignedAddr, error) {
	p, l := slicePtr(payload)
	var oPacked, oErr C.HiddifyBuf
	if C.hiddify_masque_parse_addresses(p, l, &oPacked, &oErr) != 0 {
		return nil, takeError(oErr, "parse addresses failed")
	}
	raw := takeBytes(oPacked)
	out := make([]MasqueAssignedAddr, 0, len(raw)/26)
	for off := 0; off+26 <= len(raw); off += 26 {
		reqID := binary.NativeEndian.Uint64(raw[off : off+8])
		var addr netip.Addr
		if raw[off+8] == 0 {
			var a4 [4]byte
			copy(a4[:], raw[off+9:off+13])
			addr = netip.AddrFrom4(a4)
		} else {
			var a16 [16]byte
			copy(a16[:], raw[off+9:off+25])
			addr = netip.AddrFrom16(a16)
		}
		bits := int(raw[off+25])
		out = append(out, MasqueAssignedAddr{
			RequestID: reqID,
			Prefix:    netip.PrefixFrom(addr, bits),
		})
	}
	return out, nil
}

func MasqueEncodeAddressCapsule(capsuleType uint64, addrs []MasqueAssignedAddr) []byte {
	packed := make([]byte, len(addrs)*26)
	for i, a := range addrs {
		off := i * 26
		binary.NativeEndian.PutUint64(packed[off:off+8], a.RequestID)
		ip := a.Prefix.Addr()
		if ip.Is4() {
			packed[off+8] = 0
			a4 := ip.As4()
			copy(packed[off+9:off+13], a4[:])
		} else {
			packed[off+8] = 1
			a16 := ip.As16()
			copy(packed[off+9:off+25], a16[:])
		}
		packed[off+25] = byte(a.Prefix.Bits())
	}
	p, _ := slicePtr(packed)
	var oBuf C.HiddifyBuf
	C.hiddify_masque_encode_address_capsule(C.uint64_t(capsuleType), p, C.size_t(len(addrs)), &oBuf)
	return takeBytes(oBuf)
}

func unpackMasqueRoutes(raw []byte) []MasqueAddrRange {
	out := make([]MasqueAddrRange, 0, len(raw)/34)
	for off := 0; off+34 <= len(raw); off += 34 {
		var start, end netip.Addr
		if raw[off] == 0 {
			var s4, e4 [4]byte
			copy(s4[:], raw[off+1:off+5])
			copy(e4[:], raw[off+17:off+21])
			start = netip.AddrFrom4(s4)
			end = netip.AddrFrom4(e4)
		} else {
			var s16, e16 [16]byte
			copy(s16[:], raw[off+1:off+17])
			copy(e16[:], raw[off+17:off+33])
			start = netip.AddrFrom16(s16)
			end = netip.AddrFrom16(e16)
		}
		out = append(out, MasqueAddrRange{
			Start:    start,
			End:      end,
			Protocol: raw[off+33],
		})
	}
	return out
}

func MasqueParseRoutes(payload []byte) ([]MasqueAddrRange, error) {
	p, l := slicePtr(payload)
	var oPacked, oErr C.HiddifyBuf
	if C.hiddify_masque_parse_routes(p, l, &oPacked, &oErr) != 0 {
		return nil, takeError(oErr, "parse routes failed")
	}
	return unpackMasqueRoutes(takeBytes(oPacked)), nil
}

func MasqueEncodeRouteCapsule(routes []MasqueAddrRange) []byte {
	packed := make([]byte, len(routes)*34)
	for i, r := range routes {
		off := i * 34
		if r.Start.Is4() {
			packed[off] = 0
			s4 := r.Start.As4()
			e4 := r.End.As4()
			copy(packed[off+1:off+5], s4[:])
			copy(packed[off+17:off+21], e4[:])
		} else {
			packed[off] = 1
			s16 := r.Start.As16()
			e16 := r.End.As16()
			copy(packed[off+1:off+17], s16[:])
			copy(packed[off+17:off+33], e16[:])
		}
		packed[off+33] = r.Protocol
	}
	p, _ := slicePtr(packed)
	var oBuf C.HiddifyBuf
	C.hiddify_masque_encode_route_capsule(p, C.size_t(len(routes)), &oBuf)
	return takeBytes(oBuf)
}

func MasqueRangesFromPrefixes(prefixes []netip.Prefix, protocol uint8) []MasqueAddrRange {
	packed := make([]byte, len(prefixes)*18)
	for i, pfx := range prefixes {
		off := i * 18
		ip := pfx.Addr()
		if ip.Is4() {
			packed[off] = 0
			a4 := ip.As4()
			copy(packed[off+1:off+5], a4[:])
		} else {
			packed[off] = 1
			a16 := ip.As16()
			copy(packed[off+1:off+17], a16[:])
		}
		packed[off+17] = byte(pfx.Bits())
	}
	p, _ := slicePtr(packed)
	var oPacked C.HiddifyBuf
	C.hiddify_masque_ranges_from_prefixes(p, C.size_t(len(prefixes)), C.uint8_t(protocol), &oPacked)
	return unpackMasqueRoutes(takeBytes(oPacked))
}

func MasqueTemplateNew(path string) (uintptr, error) {
	p, l := stringPtr(path)
	var cHandle C.uintptr_t
	var oErr C.HiddifyBuf
	if C.hiddify_masque_template_new(p, l, &cHandle, &oErr) != 0 {
		return 0, takeError(oErr, "parse masque template failed")
	}
	return uintptr(cHandle), nil
}

func MasqueTemplateFree(handle uintptr) {
	if handle != 0 {
		C.hiddify_masque_template_free(C.uintptr_t(handle))
	}
}

func MasqueTemplateExpand(handle uintptr) string {
	var oBuf C.HiddifyBuf
	C.hiddify_masque_template_expand(C.uintptr_t(handle), &oBuf)
	return takeString(oBuf)
}

func MasqueTemplateMatch(handle uintptr, escapedPath, rawQuery string) (MasqueScopeResult, error) {
	pp, pl := stringPtr(escapedPath)
	qp, ql := stringPtr(rawQuery)
	var cScope C.CMasqueScope
	var oErr C.HiddifyBuf
	if C.hiddify_masque_template_match(C.uintptr_t(handle), pp, pl, qp, ql, &cScope, &oErr) != 0 {
		return MasqueScopeResult{Matched: true}, takeError(oErr, "match masque template failed")
	}
	if cScope.matched == 0 {
		return MasqueScopeResult{Matched: false}, nil
	}
	res := MasqueScopeResult{
		Matched:  true,
		Domain:   takeString(cScope.domain),
		Protocol: uint8(cScope.protocol),
	}
	if cScope.has_prefix != 0 {
		var addr netip.Addr
		if cScope.is_v6 == 0 {
			var a4 [4]byte
			for i := range 4 {
				a4[i] = byte(cScope.prefix_addr[i])
			}
			addr = netip.AddrFrom4(a4)
		} else {
			var a16 [16]byte
			for i := range 16 {
				a16[i] = byte(cScope.prefix_addr[i])
			}
			addr = netip.AddrFrom16(a16)
		}
		res.Prefix = netip.PrefixFrom(addr, int(cScope.prefix_bits))
	}
	return res, nil
}
