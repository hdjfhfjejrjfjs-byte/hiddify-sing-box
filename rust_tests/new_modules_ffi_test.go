package rust_tests

import (
	"context"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/hiddify/rustffi"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/route/rule"
	M "github.com/sagernet/sing/common/metadata"
)

func TestH_NewRustModules_FFI(t *testing.T) {
	if err := ffiNewModulesTestAll(); err != nil {
		t.Fatal(err)
	}
}

func TestH_WinDivertAndBridge_RustFFI(t *testing.T) {
	code, flags, err := rustffi.WinDivertEncodeFilter(
		rustffi.WinDivertKindOutboundTCP,
		[]netip.Addr{netip.MustParseAddr("10.1.2.3"), netip.MustParseAddr("1.2.3.4")},
		54321,
		443,
	)
	if err != nil {
		t.Fatalf("WinDivertEncodeFilter: %v", err)
	}
	if len(code) != 7*24 || flags != 0x0060 {
		t.Fatalf("unexpected filter output: len=%d flags=0x%x", len(code), flags)
	}

	// Build minimal IPv4+TCP packet and verify checksum + address rewrite via rustffi
	pkt := make([]byte, 44)
	pkt[0] = 0x45
	pkt[3] = 44
	pkt[8] = 64
	pkt[9] = 6
	copy(pkt[12:16], []byte{192, 0, 2, 10})
	copy(pkt[16:20], []byte{1, 1, 1, 1})
	pkt[32] = 0x50
	copy(pkt[40:44], []byte("ping"))

	if rustffi.BridgeIPPacketLength(pkt) != 44 {
		t.Fatalf("unexpected ip packet length: %d", rustffi.BridgeIPPacketLength(pkt))
	}
	rustffi.BridgeFixReturnChecksum(pkt)
	if !rustffi.BridgeRewriteAddress(pkt, netip.MustParseAddr("10.0.0.9"), true) {
		t.Fatal("BridgeRewriteAddress failed")
	}
	if pkt[12] != 10 || pkt[15] != 9 {
		t.Fatalf("source address not rewritten: %v", pkt[12:16])
	}
}

func TestH_CompiledRuleSet_RustFFI(t *testing.T) {
	r, err := rule.NewHeadlessRule(context.Background(), option.HeadlessRule{
		Type: C.RuleTypeLogical,
		LogicalOptions: option.LogicalHeadlessRule{
			Mode: C.LogicalTypeAnd,
			Rules: []option.HeadlessRule{
				{
					Type: C.RuleTypeDefault,
					DefaultOptions: option.DefaultHeadlessRule{
						DomainSuffix: []string{"example.com"},
					},
				},
				{
					Type: C.RuleTypeDefault,
					DefaultOptions: option.DefaultHeadlessRule{
						Port: []uint16{443},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("NewHeadlessRule: %v", err)
	}
	metaHit := &adapter.InboundContext{
		Domain:      "api.example.com",
		Destination: M.Socksaddr{Port: 443},
	}
	if !r.Match(metaHit) {
		t.Fatal("expected compiled logical rule to match")
	}
	metaMiss := &adapter.InboundContext{
		Domain:      "api.example.com",
		Destination: M.Socksaddr{Port: 80},
	}
	if r.Match(metaMiss) {
		t.Fatal("expected compiled logical rule to reject wrong port")
	}
}
