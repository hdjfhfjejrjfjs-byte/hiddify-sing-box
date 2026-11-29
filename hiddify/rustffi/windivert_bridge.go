package rustffi

/*
#include "hiddify_rs.h"
*/
import "C"

import (
	"errors"
	"net/netip"
	"unsafe"
)

const (
	WinDivertKindReject             uint8 = 0
	WinDivertKindOutboundTCP        uint8 = 1
	WinDivertKindInboundTCPPortRng  uint8 = 2
	WinDivertKindInboundUDPPortRng  uint8 = 3
	WinDivertKindInboundICMPEcho    uint8 = 4
	WinDivertKindInboundICMPError   uint8 = 5
)

func packNetipAddrs(addrs []netip.Addr) []byte {
	out := make([]byte, 0, len(addrs)*17)
	for _, a := range addrs {
		if !a.IsValid() {
			out = append(out, 0)
			continue
		}
		b := a.AsSlice()
		out = append(out, byte(len(b)))
		out = append(out, b...)
	}
	return out
}

func WinDivertEncodeFilter(kind uint8, addrs []netip.Addr, portA, portB uint16) ([]byte, uint64, error) {
	packed := packNetipAddrs(addrs)
	ap, al := slicePtr(packed)
	var flags C.uint64_t
	var outCode, outErr C.HiddifyBuf
	rc := C.hiddify_windivert_encode_filter(
		C.uint8_t(kind),
		ap, al,
		C.uint16_t(portA),
		C.uint16_t(portB),
		&flags,
		&outCode,
		&outErr,
	)
	if rc != 0 {
		msg := takeString(outErr)
		if msg == "" {
			msg = "windivert: filter encode failed"
		}
		return nil, 0, errors.New(msg)
	}
	return takeBytes(outCode), uint64(flags), nil
}

func BridgeFixReturnChecksum(packet []byte) {
	if len(packet) == 0 {
		return
	}
	C.hiddify_bridge_fix_return_checksum((*C.uint8_t)(unsafe.Pointer(&packet[0])), C.size_t(len(packet)))
}

func BridgeIPPacketLength(packet []byte) int {
	if len(packet) == 0 {
		return 0
	}
	return int(C.hiddify_bridge_ip_packet_length((*C.uint8_t)(unsafe.Pointer(&packet[0])), C.size_t(len(packet))))
}

func BridgeParseTransport(packet []byte, isV6 bool) (protocol uint8, offset int, length int, hasTransport bool, fragmented bool, ok bool) {
	if len(packet) == 0 {
		return 0, 0, 0, false, false, false
	}
	var v6 C.uint8_t
	if isV6 {
		v6 = 1
	}
	var proto, hasT, frag C.uint8_t
	var off, l C.size_t
	res := C.hiddify_bridge_parse_transport(
		(*C.uint8_t)(unsafe.Pointer(&packet[0])),
		C.size_t(len(packet)),
		v6,
		&proto,
		&off,
		&l,
		&hasT,
		&frag,
	)
	if res == 0 {
		return 0, 0, 0, false, false, false
	}
	return uint8(proto), int(off), int(l), hasT != 0, frag != 0, true
}

func BridgeRewriteAddress(packet []byte, addr netip.Addr, isSource bool) bool {
	if len(packet) == 0 || !addr.IsValid() {
		return false
	}
	ab := addr.AsSlice()
	var srcFlag C.uint8_t
	if isSource {
		srcFlag = 1
	}
	return C.hiddify_bridge_rewrite_address(
		(*C.uint8_t)(unsafe.Pointer(&packet[0])),
		C.size_t(len(packet)),
		(*C.uint8_t)(unsafe.Pointer(&ab[0])),
		C.size_t(len(ab)),
		srcFlag,
	) != 0
}

func BridgeRewriteICMPErrorInnerSource(inner []byte, portAddr netip.Addr, isV6 bool) bool {
	if len(inner) == 0 || !portAddr.IsValid() {
		return false
	}
	ab := portAddr.AsSlice()
	var v6 C.uint8_t
	if isV6 {
		v6 = 1
	}
	return C.hiddify_bridge_rewrite_icmp_error_inner_source(
		(*C.uint8_t)(unsafe.Pointer(&inner[0])),
		C.size_t(len(inner)),
		(*C.uint8_t)(unsafe.Pointer(&ab[0])),
		C.size_t(len(ab)),
		v6,
	) != 0
}
