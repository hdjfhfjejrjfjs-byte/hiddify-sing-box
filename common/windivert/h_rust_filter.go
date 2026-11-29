package windivert

import (
	"net/netip"

	"github.com/sagernet/sing-box/hiddify/rustffi"
)

const (
	filterInstBytes = 24
	filterMaxInsts  = 256

	fieldZero        = 0
	fieldInbound     = 1
	fieldOutbound    = 2
	fieldIP          = 5
	fieldIPv6        = 6
	fieldICMP        = 7
	fieldTCP         = 8
	fieldUDP         = 9
	fieldICMPv6      = 10
	fieldIPSrcAddr   = 21
	fieldIPDstAddr   = 22
	fieldIPv6SrcAddr = 28
	fieldIPv6DstAddr = 29
	fieldICMPType    = 30
	fieldICMPv6Type  = 34
	fieldTCPSrcPort  = 38
	fieldTCPDstPort  = 39
	fieldUDPSrcPort  = 53
	fieldUDPDstPort  = 54

	testEQ  = 0
	testLEQ = 3
	testGEQ = 5

	resultAccept uint16 = 0x7FFE
	resultReject uint16 = 0x7FFF

	filterFlagInbound  uint64 = 0x0010
	filterFlagOutbound uint64 = 0x0020
	filterFlagIP       uint64 = 0x0040
	filterFlagIPv6     uint64 = 0x0080
)

type Filter struct {
	bytecode []byte
	flags    uint64
	err      error
}

func reject() *Filter {
	code, flags, err := rustffi.WinDivertEncodeFilter(rustffi.WinDivertKindReject, nil, 0, 0)
	return &Filter{bytecode: code, flags: flags, err: err}
}

func OutboundTCP(src, dst netip.AddrPort) (*Filter, error) {
	code, flags, err := rustffi.WinDivertEncodeFilter(
		rustffi.WinDivertKindOutboundTCP,
		[]netip.Addr{src.Addr(), dst.Addr()},
		src.Port(),
		dst.Port(),
	)
	if err != nil {
		return nil, err
	}
	return &Filter{bytecode: code, flags: flags}, nil
}

func InboundTCPPortRange(destinations []netip.Addr, portLow, portHigh uint16) (*Filter, error) {
	code, flags, err := rustffi.WinDivertEncodeFilter(
		rustffi.WinDivertKindInboundTCPPortRng,
		destinations,
		portLow,
		portHigh,
	)
	if err != nil {
		return nil, err
	}
	return &Filter{bytecode: code, flags: flags}, nil
}

func InboundUDPPortRange(destinations []netip.Addr, portLow, portHigh uint16) (*Filter, error) {
	code, flags, err := rustffi.WinDivertEncodeFilter(
		rustffi.WinDivertKindInboundUDPPortRng,
		destinations,
		portLow,
		portHigh,
	)
	if err != nil {
		return nil, err
	}
	return &Filter{bytecode: code, flags: flags}, nil
}

func InboundICMPEchoReply(destinations []netip.Addr) (*Filter, error) {
	code, flags, err := rustffi.WinDivertEncodeFilter(
		rustffi.WinDivertKindInboundICMPEcho,
		destinations,
		0,
		0,
	)
	if err != nil {
		return nil, err
	}
	return &Filter{bytecode: code, flags: flags}, nil
}

func InboundICMPError(destinations []netip.Addr) (*Filter, error) {
	code, flags, err := rustffi.WinDivertEncodeFilter(
		rustffi.WinDivertKindInboundICMPError,
		destinations,
		0,
		0,
	)
	if err != nil {
		return nil, err
	}
	return &Filter{bytecode: code, flags: flags}, nil
}

func (f *Filter) encode() ([]byte, uint64, error) {
	if f == nil {
		return rustffi.WinDivertEncodeFilter(rustffi.WinDivertKindReject, nil, 0, 0)
	}
	if f.err != nil {
		return nil, 0, f.err
	}
	if len(f.bytecode) == 0 {
		return rustffi.WinDivertEncodeFilter(rustffi.WinDivertKindReject, nil, 0, 0)
	}
	out := make([]byte, len(f.bytecode))
	copy(out, f.bytecode)
	return out, f.flags, nil
}
