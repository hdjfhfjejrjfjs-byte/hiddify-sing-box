package tlsspoof

import (
	"net/netip"

	"github.com/sagernet/sing-box/hiddify/rustffi"
)

const tcpHeaderLen = 20

type spoofPacketInfo struct {
	seqNum  uint32
	ackNum  uint32
	corrupt bool
	options []byte
}

func buildFakeClientHello(sni string) ([]byte, error) {
	return rustffi.TLSSpoofClientHello(sni)
}

func buildTCPSegment(
	src netip.AddrPort,
	dst netip.AddrPort,
	packetInfo spoofPacketInfo,
	payload []byte,
) []byte {
	frame, err := rustffi.TLSSpoofEncodeSegment(
		src,
		dst,
		packetInfo.seqNum,
		packetInfo.ackNum,
		packetInfo.corrupt,
		packetInfo.options,
		payload,
	)
	if err != nil {
		panic(err.Error())
	}
	return frame
}

func buildSpoofFrame(method Method, src, dst netip.AddrPort, sendNext, receiveNext, timestamp uint32, tcpOptions, payload []byte) ([]byte, error) {
	return rustffi.TLSSpoofEncodeFrame(int(method), src, dst, sendNext, receiveNext, timestamp, tcpOptions, payload)
}

func buildSpoofTCPSegment(method Method, src, dst netip.AddrPort, sendNext, receiveNext, timestamp uint32, payload []byte) ([]byte, error) {
	return rustffi.TLSSpoofEncodeTCPOnly(int(method), src, dst, sendNext, receiveNext, timestamp, payload)
}
