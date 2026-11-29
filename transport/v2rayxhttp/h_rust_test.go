package xhttp

import (
	"math/rand"
	"testing"

	"github.com/sagernet/sing-box/hiddify/rustffi"

	"golang.org/x/net/http2/hpack"
)

func tokenishLength(s string) uint64 { return rustffi.XPaddingHuffmanLength(s) }

// TestH_HuffmanLengthMatchesHPACK checks the Rust Huffman length table against x/net's HPACK,
// which the Go padding code used, on every byte value and random strings.
func TestH_HuffmanLengthMatchesHPACK(t *testing.T) {
	for b := 0; b < 256; b++ {
		s := string([]byte{byte(b)})
		if got, want := tokenishLength(s), hpack.HuffmanEncodeLength(s); got != want {
			t.Fatalf("byte %#x: got %d want %d", b, got, want)
		}
	}
	rng := rand.New(rand.NewSource(7))
	for i := 0; i < 5000; i++ {
		buf := make([]byte, rng.Intn(300))
		rng.Read(buf)
		if got, want := tokenishLength(string(buf)), hpack.HuffmanEncodeLength(string(buf)); got != want {
			t.Fatalf("len %d: got %d want %d", len(buf), got, want)
		}
	}
}

func TestH_TokenishPaddingWithinTolerance(t *testing.T) {
	for _, target := range []int{-5, 0, 1, 2, 10, 64, 100, 255, 1000, 4096} {
		p := GenerateTokenishPaddingBase62(target)
		if len(p) == 0 {
			t.Fatalf("target %d: empty", target)
		}
		n := int(hpack.HuffmanEncodeLength(p))
		if target > 1 && absInt(n-target) > validationTolerance {
			t.Fatalf("target %d: huffman length %d", target, n)
		}
		for i := 0; i < len(p); i++ {
			c := p[i]
			if !(c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z') {
				t.Fatalf("target %d: non-base62 byte %q", target, c)
			}
		}
	}
	if s, ok := randStringFromCharset(64, "ab"); !ok || len(s) != 64 {
		t.Fatalf("power-of-two charset: %q %v", s, ok)
	}
	if _, ok := randStringFromCharset(0, charsetBase62); ok {
		t.Fatal("n=0 accepted")
	}
}
