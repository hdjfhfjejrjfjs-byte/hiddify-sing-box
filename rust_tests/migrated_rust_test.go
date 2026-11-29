package rust_tests

import (
	"bytes"
	"encoding/binary"
	"math/rand"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/ipset"
	"github.com/sagernet/sing-box/hiddify/rustffi"
	"github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing-box/transport/call/livekit"
	xhttp "github.com/sagernet/sing-box/transport/v2rayxhttp"
	M "github.com/sagernet/sing/common/metadata"

	"golang.org/x/net/http2/hpack"
	"google.golang.org/protobuf/encoding/protowire"
)

// Migrated from common/ipset/h_rust_test.go
func TestH_IPSet_PrefixesMatchNetipx(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for iter := 0; iter < 3000; iter++ {
		var r4 []ipset.Range4
		next := uint32(rng.Intn(1 << 16))
		for i := rng.Intn(6); i >= 0; i-- {
			from := next + uint32(rng.Intn(3))
			to := from + uint32(rng.Intn(1<<rng.Intn(12)))
			if to < from {
				break
			}
			r4 = append(r4, ipset.Range4{From: from, To: to})
			if to == ^uint32(0) {
				break
			}
			next = to + 1
		}
		var r6 []ipset.Range6
		hi := uint64(rng.Int63())
		lo := uint64(rng.Intn(1 << 20))
		for i := rng.Intn(4); i >= 0; i-- {
			var from, to [16]byte
			binary.BigEndian.PutUint64(from[:8], hi)
			binary.BigEndian.PutUint64(from[8:], lo)
			lo += uint64(rng.Intn(1 << rng.Intn(16)))
			binary.BigEndian.PutUint64(to[:8], hi)
			binary.BigEndian.PutUint64(to[8:], lo)
			r6 = append(r6, ipset.Range6{From: from, To: to})
			lo += 1 + uint64(rng.Intn(2))
		}
		set, err := ipset.FromRanges(r4, r6, nil)
		if err != nil {
			t.Fatalf("iter %d: %v (%v %v)", iter, err, r4, r6)
		}
		got := set.Prefixes()
		want := set.IPSet().Prefixes()
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("iter %d: prefixes\n got %v\nwant %v", iter, got, want)
		}
	}
}

func TestH_IPSet_FromRangesErrors(t *testing.T) {
	cases := []struct {
		r4   []ipset.Range4
		want string
	}{
		{[]ipset.Range4{{From: 5, To: 4}}, "ipset: malformed range 0"},
		{[]ipset.Range4{{From: 1, To: 5}, {From: 5, To: 9}}, "ipset: unordered range 1"},
		{[]ipset.Range4{{From: 1, To: 5}, {From: 7, To: 9}, {From: 8, To: 8}}, "ipset: unordered range 2"},
	}
	for _, c := range cases {
		_, err := ipset.FromRanges(c.r4, nil, nil)
		if err == nil || err.Error() != c.want {
			t.Fatalf("%v: got %v, want %q", c.r4, err, c.want)
		}
	}
	if s, err := ipset.FromRanges(nil, nil, nil); err != nil || s.Prefixes() != nil {
		t.Fatalf("empty set: %v %v", s, err)
	}
	full, _ := ipset.FromRanges([]ipset.Range4{{From: 0, To: ^uint32(0)}}, nil, nil)
	if p := full.Prefixes(); len(p) != 1 || p[0] != netip.MustParsePrefix("0.0.0.0/0") {
		t.Fatalf("full v4: %v", p)
	}
}

// Migrated from route/rule/h_pattern_rust_test.go
func TestH_PatternRuleItemsRust(t *testing.T) {
	t.Run("domain_regex", func(t *testing.T) {
		item, err := rule.NewDomainRegexItem([]string{`^api\..*\.example\.com$`, `\.cn$`})
		if err != nil {
			t.Fatalf("NewDomainRegexItem: %v", err)
		}
		if item.String() != `domain_regex=[^api\..*\.example\.com$ \.cn$]` {
			t.Fatalf("unexpected String: %q", item.String())
		}
		if !item.Match(&adapter.InboundContext{Domain: "API.v1.EXAMPLE.COM"}) {
			t.Fatal("expected match for upper-cased domain")
		}
		if !item.Match(&adapter.InboundContext{Destination: M.Socksaddr{Fqdn: "test.CN"}}) {
			t.Fatal("expected match for destination fqdn")
		}
		if item.Match(&adapter.InboundContext{Domain: "example.org"}) {
			t.Fatal("unexpected match")
		}
		if item.Match(&adapter.InboundContext{}) {
			t.Fatal("empty domain should not match")
		}
		_, err = rule.NewDomainRegexItem([]string{"ok", "[bad"})
		if err == nil || !strings.Contains(err.Error(), "parse expression 1") {
			t.Fatalf("expected parse expression 1 error, got %v", err)
		}
	})

	t.Run("domain_keyword", func(t *testing.T) {
		item := rule.NewDomainKeywordItem([]string{"google", "youtube", "cdn", "extra"})
		if item.String() != "domain_keyword=[google youtube cdn...]" {
			t.Fatalf("unexpected String: %q", item.String())
		}
		if !item.Match(&adapter.InboundContext{Domain: "WWW.GOOGLE.COM"}) {
			t.Fatal("expected google match")
		}
		if item.Match(&adapter.InboundContext{Domain: "example.org"}) {
			t.Fatal("unexpected match")
		}
		if item.Match(&adapter.InboundContext{}) {
			t.Fatal("empty domain should not match")
		}
		emptyKw := rule.NewDomainKeywordItem([]string{""})
		if !emptyKw.Match(&adapter.InboundContext{Domain: "anything.test"}) {
			t.Fatal("empty keyword should match non-empty domain")
		}
	})

	t.Run("process_path_regex", func(t *testing.T) {
		item, err := rule.NewProcessPathRegexItem([]string{`^/usr/local/bin/curl$`})
		if err != nil {
			t.Fatalf("NewProcessPathRegexItem: %v", err)
		}
		if item.String() != `process_path_regex=^/usr/local/bin/curl$` {
			t.Fatalf("unexpected String: %q", item.String())
		}
		if item.Match(&adapter.InboundContext{}) {
			t.Fatal("nil ProcessInfo should not match")
		}
		if !item.Match(&adapter.InboundContext{ProcessInfo: &adapter.ConnectionOwner{ProcessPaths: []string{"/bin/sh", "/usr/local/bin/curl"}}}) {
			t.Fatal("expected match on second path")
		}
		if item.Match(&adapter.InboundContext{ProcessInfo: &adapter.ConnectionOwner{ProcessPaths: []string{"/USR/LOCAL/BIN/CURL"}}}) {
			t.Fatal("process path regex should remain case-sensitive")
		}
	})

	t.Run("package_name_regex", func(t *testing.T) {
		item, err := rule.NewPackageNameRegexItem([]string{`^com\.example\.app$`})
		if err != nil {
			t.Fatalf("NewPackageNameRegexItem: %v", err)
		}
		if !item.Match(&adapter.InboundContext{ProcessInfo: &adapter.ConnectionOwner{PackageNames: []string{"org.other", "com.example.app"}}}) {
			t.Fatal("expected match on package name")
		}
		if item.Match(&adapter.InboundContext{ProcessInfo: &adapter.ConnectionOwner{PackageNames: []string{"com.example.other"}}}) {
			t.Fatal("unexpected package name match")
		}
	})
}

// Migrated from transport/v2rayxhttp/h_rust_test.go
func TestH_XHTTP_HuffmanAndTokenishPadding(t *testing.T) {
	for b := 0; b < 256; b++ {
		s := string([]byte{byte(b)})
		if got, want := rustffi.XPaddingHuffmanLength(s), hpack.HuffmanEncodeLength(s); got != want {
			t.Fatalf("byte %#x: got %d want %d", b, got, want)
		}
	}
	rng := rand.New(rand.NewSource(7))
	for i := 0; i < 5000; i++ {
		buf := make([]byte, rng.Intn(300))
		rng.Read(buf)
		if got, want := rustffi.XPaddingHuffmanLength(string(buf)), hpack.HuffmanEncodeLength(string(buf)); got != want {
			t.Fatalf("len %d: got %d want %d", len(buf), got, want)
		}
	}
	for _, target := range []int{-5, 0, 1, 2, 10, 64, 100, 255, 1000, 4096} {
		p := xhttp.GenerateTokenishPaddingBase62(target)
		if len(p) == 0 {
			t.Fatalf("target %d: empty", target)
		}
		n := int(hpack.HuffmanEncodeLength(p))
		diff := n - target
		if diff < 0 {
			diff = -diff
		}
		if target > 1 && diff > 2 {
			t.Fatalf("target %d: huffman length %d", target, n)
		}
		for i := 0; i < len(p); i++ {
			c := p[i]
			if !(c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z') {
				t.Fatalf("target %d: non-base62 byte %q", target, c)
			}
		}
	}
	if s, ok := rustffi.XPaddingRandFromCharset(64, "ab"); !ok || len(s) != 64 {
		t.Fatalf("power-of-two charset: %q %v", s, ok)
	}
	if _, ok := rustffi.XPaddingRandFromCharset(0, "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"); ok {
		t.Fatal("n=0 accepted")
	}
}

// Migrated from transport/call/livekit/h_rust_test.go
func TestH_LiveKit_ProtobufWireEquivalence(t *testing.T) {
	for _, kind := range []int{livekit.DataPacketKindReliable, livekit.DataPacketKindLossy} {
		for _, payload := range [][]byte{{}, []byte("x"), bytes.Repeat([]byte{0xAB}, 300)} {
			wire := livekit.EncodeDataPacketUser(payload, kind)
			var user []byte
			user = protowire.AppendTag(user, 2, protowire.BytesType)
			user = protowire.AppendBytes(user, payload)
			var want []byte
			if kind != 0 {
				want = protowire.AppendTag(want, 1, protowire.VarintType)
				want = protowire.AppendVarint(want, uint64(uint32(int32(kind))))
			}
			want = protowire.AppendTag(want, 2, protowire.BytesType)
			want = protowire.AppendBytes(want, user)
			if !bytes.Equal(wire, want) {
				t.Fatalf("kind %d len %d: %x != %x", kind, len(payload), wire, want)
			}
			got, ok := livekit.DecodeDataPacketUser(wire)
			if !ok || got == nil || !bytes.Equal(got, payload) {
				t.Fatalf("decode: %x %v", got, ok)
			}
		}
	}
	if _, ok := livekit.DecodeDataPacketUser([]byte{0x12, 0x05, 0x12}); ok {
		t.Fatal("truncated packet accepted")
	}

	// Signal request encodings via rustffi
	if got := rustffi.LiveKitEncodeLeave(); !bytes.Equal(got, []byte{0x42, 0x00}) {
		t.Fatalf("leave: %x", got)
	}
	var ping []byte
	ping = protowire.AppendTag(ping, 14, protowire.VarintType)
	ping = protowire.AppendVarint(ping, 1700000000)
	inner := protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), 1700000000)
	ping = protowire.AppendBytes(protowire.AppendTag(ping, 16, protowire.BytesType), inner)
	if got := rustffi.LiveKitEncodePing(1700000000); !bytes.Equal(got, ping) {
		t.Fatalf("ping: %x != %x", got, ping)
	}

	// Fuzz random junk never panics
	rng := rand.New(rand.NewSource(3))
	for i := 0; i < 2000; i++ {
		b := make([]byte, rng.Intn(64))
		rng.Read(b)
		_, _ = rustffi.LiveKitDecodeSignalResponse(b)
		livekit.DecodeDataPacketUser(b)
		livekit.DecodeParticipantUpdate(b)
		livekit.DecodeLeaveRequest(b)
	}
}
