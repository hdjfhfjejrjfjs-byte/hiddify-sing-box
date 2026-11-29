package ipset

import (
	"encoding/binary"
	"math/rand"
	"net/netip"
	"reflect"
	"testing"
)

// TestH_PrefixesMatchNetipx checks the Rust CIDR decomposition against netipx, which the Go
// Prefixes used (s.IPSet().Prefixes()), including touching ranges that netipx merges.
func TestH_PrefixesMatchNetipx(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for iter := 0; iter < 3000; iter++ {
		var r4 []Range4
		next := uint32(rng.Intn(1 << 16))
		for i := rng.Intn(6); i >= 0; i-- {
			from := next + uint32(rng.Intn(3)) // 0 gap: touching ranges
			to := from + uint32(rng.Intn(1<<rng.Intn(12)))
			if to < from {
				break
			}
			r4 = append(r4, Range4{From: from, To: to})
			if to == ^uint32(0) {
				break
			}
			next = to + 1
		}
		var r6 []Range6
		hi := uint64(rng.Int63())
		lo := uint64(rng.Intn(1 << 20))
		for i := rng.Intn(4); i >= 0; i-- {
			var from, to [16]byte
			binary.BigEndian.PutUint64(from[:8], hi)
			binary.BigEndian.PutUint64(from[8:], lo)
			lo += uint64(rng.Intn(1 << rng.Intn(16)))
			binary.BigEndian.PutUint64(to[:8], hi)
			binary.BigEndian.PutUint64(to[8:], lo)
			r6 = append(r6, Range6{From: from, To: to})
			lo += 1 + uint64(rng.Intn(2))
		}
		set, err := FromRanges(r4, r6, nil)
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

func TestH_FromRangesErrors(t *testing.T) {
	cases := []struct {
		r4   []Range4
		want string
	}{
		{[]Range4{{From: 5, To: 4}}, "ipset: malformed range 0"},
		{[]Range4{{From: 1, To: 5}, {From: 5, To: 9}}, "ipset: unordered range 1"},
		{[]Range4{{From: 1, To: 5}, {From: 7, To: 9}, {From: 8, To: 8}}, "ipset: unordered range 2"},
	}
	for _, c := range cases {
		_, err := FromRanges(c.r4, nil, nil)
		if err == nil || err.Error() != c.want {
			t.Fatalf("%v: got %v, want %q", c.r4, err, c.want)
		}
	}
	if s, err := FromRanges(nil, nil, nil); err != nil || s.Prefixes() != nil {
		t.Fatalf("empty set: %v %v", s, err)
	}
	full, _ := FromRanges([]Range4{{From: 0, To: ^uint32(0)}}, nil, nil)
	if p := full.Prefixes(); len(p) != 1 || p[0] != netip.MustParsePrefix("0.0.0.0/0") {
		t.Fatalf("full v4: %v", p)
	}
}
