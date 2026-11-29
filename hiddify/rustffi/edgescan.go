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

// --- Rating FFI ---

func RatingClamp(v int) int {
	return int(C.hiddify_rating_clamp(C.int32_t(v)))
}

func RatingAdd(s, delta int) int {
	return int(C.hiddify_rating_add(C.int32_t(s), C.int32_t(delta)))
}

func RatingWeight(s int) float64 {
	return float64(C.hiddify_rating_weight(C.int32_t(s)))
}

func RatingSortIndices(scores []int32) []uint32 {
	if len(scores) == 0 {
		return nil
	}
	out := make([]uint32, len(scores))
	C.hiddify_rating_sort_indices(
		(*C.int32_t)(unsafe.Pointer(&scores[0])),
		C.size_t(len(scores)),
		(*C.uint32_t)(unsafe.Pointer(&out[0])),
	)
	return out
}

func RatingOrderIndices(scores []int32) []uint32 {
	if len(scores) == 0 {
		return nil
	}
	out := make([]uint32, len(scores))
	C.hiddify_rating_order_indices(
		(*C.int32_t)(unsafe.Pointer(&scores[0])),
		C.size_t(len(scores)),
		(*C.uint32_t)(unsafe.Pointer(&out[0])),
	)
	return out
}

// --- Edgescan FFI ---

func EdgescanPermute(k, size, seed uint64) uint64 {
	return uint64(C.hiddify_edgescan_permute(C.uint64_t(k), C.uint64_t(size), C.uint64_t(seed)))
}

func EdgescanRandUint64() uint64 {
	return uint64(C.hiddify_edgescan_rand_u64())
}

func EdgescanRandFloat64() float64 {
	return float64(C.hiddify_edgescan_rand_f64())
}

func EdgescanPick(scores []int32) int {
	if len(scores) <= 1 {
		return 0
	}
	return int(C.hiddify_edgescan_pick((*C.int32_t)(unsafe.Pointer(&scores[0])), C.size_t(len(scores))))
}

func encodePrefix18(dst []byte, p netip.Prefix) {
	addr := p.Addr().Unmap()
	if addr.Is6() {
		dst[0] = 1
		a16 := addr.As16()
		copy(dst[1:17], a16[:])
	} else if addr.Is4() {
		dst[0] = 0
		a4 := addr.As4()
		copy(dst[1:5], a4[:])
		clear(dst[5:17])
	}
	dst[17] = uint8(p.Bits())
}

func decodePrefix18(raw []byte) netip.Prefix {
	bits := int(raw[17])
	if raw[0] != 0 {
		var a16 [16]byte
		copy(a16[:], raw[1:17])
		return netip.PrefixFrom(netip.AddrFrom16(a16), bits)
	}
	var a4 [4]byte
	copy(a4[:], raw[1:5])
	return netip.PrefixFrom(netip.AddrFrom4(a4), bits)
}

func EdgescanRandomAddrIn(p netip.Prefix) netip.Addr {
	var raw [18]byte
	encodePrefix18(raw[:], p)
	var out [16]byte
	C.hiddify_edgescan_random_addr_in(
		C.uint8_t(raw[0]),
		(*C.uint8_t)(unsafe.Pointer(&raw[1])),
		C.uint8_t(raw[17]),
		(*C.uint8_t)(unsafe.Pointer(&out[0])),
	)
	if raw[0] != 0 {
		return netip.AddrFrom16(out)
	}
	return netip.AddrFrom4([4]byte{out[0], out[1], out[2], out[3]})
}

type EdgescanInputSet struct {
	Name        string
	CIDRs       []netip.Prefix
	ServerNames []string
}

type EdgescanSpaceSetMeta struct {
	Name   string
	Walk   string
	Total  uint64
	Ranges []netip.Prefix
	Sizes  []uint64
	Names  []string
}

type EdgescanSpaceInit struct {
	Handle     uintptr
	BlockBits4 int
	BlockBits6 int
	Sets       []EdgescanSpaceSetMeta
}

func EdgescanSpaceNew(sets []EdgescanInputSet, ports []uint16, blockBits4, blockBits6 int) *EdgescanSpaceInit {
	var buf []byte
	buf = binary.NativeEndian.AppendUint32(buf, uint32(len(sets)))
	for _, s := range sets {
		buf = binary.NativeEndian.AppendUint32(buf, uint32(len(s.Name)))
		buf = append(buf, s.Name...)

		var validCIDRs []netip.Prefix
		for _, p := range s.CIDRs {
			if p.IsValid() {
				validCIDRs = append(validCIDRs, p)
			}
		}
		buf = binary.NativeEndian.AppendUint32(buf, uint32(len(validCIDRs)))
		for _, p := range validCIDRs {
			var p18 [18]byte
			encodePrefix18(p18[:], p)
			buf = append(buf, p18[:]...)
		}

		buf = binary.NativeEndian.AppendUint32(buf, uint32(len(s.ServerNames)))
		for _, sn := range s.ServerNames {
			buf = binary.NativeEndian.AppendUint32(buf, uint32(len(sn)))
			buf = append(buf, sn...)
		}
	}

	bPtr, bLen := slicePtr(buf)
	var pPtr *C.uint16_t
	if len(ports) > 0 {
		pPtr = (*C.uint16_t)(unsafe.Pointer(&ports[0]))
	}
	var outMeta C.HiddifyBuf
	handle := C.hiddify_edgescan_space_new(
		bPtr, bLen,
		pPtr, C.size_t(len(ports)),
		C.int32_t(blockBits4),
		C.int32_t(blockBits6),
		&outMeta,
	)
	meta := takeBytes(outMeta)
	res := &EdgescanSpaceInit{
		Handle:     uintptr(handle),
		BlockBits4: int(meta[0]),
		BlockBits6: int(meta[1]),
	}
	setCnt := int(binary.NativeEndian.Uint32(meta[2:6]))
	r := meta[6:]
	res.Sets = make([]EdgescanSpaceSetMeta, setCnt)
	for i := range setCnt {
		nLen := int(binary.NativeEndian.Uint32(r[:4]))
		r = r[4:]
		name := string(r[:nLen])
		r = r[nLen:]

		wLen := int(binary.NativeEndian.Uint32(r[:4]))
		r = r[4:]
		walk := string(r[:wLen])
		r = r[wLen:]

		total := binary.NativeEndian.Uint64(r[:8])
		r = r[8:]

		rCnt := int(binary.NativeEndian.Uint32(r[:4]))
		r = r[4:]
		ranges := make([]netip.Prefix, rCnt)
		for j := range rCnt {
			ranges[j] = decodePrefix18(r[:18])
			r = r[18:]
		}
		sizes := make([]uint64, rCnt)
		for j := range rCnt {
			sizes[j] = binary.NativeEndian.Uint64(r[:8])
			r = r[8:]
		}
		snCnt := int(binary.NativeEndian.Uint32(r[:4]))
		r = r[4:]
		names := make([]string, snCnt)
		for j := range snCnt {
			sLen := int(binary.NativeEndian.Uint32(r[:4]))
			r = r[4:]
			names[j] = string(r[:sLen])
			r = r[sLen:]
		}
		res.Sets[i] = EdgescanSpaceSetMeta{
			Name:   name,
			Walk:   walk,
			Total:  total,
			Ranges: ranges,
			Sizes:  sizes,
			Names:  names,
		}
	}
	return res
}

func EdgescanSpaceFree(handle uintptr) {
	if handle != 0 {
		C.hiddify_edgescan_space_free(C.uintptr_t(handle))
	}
}

func EdgescanSpaceAt(handle uintptr, setIdx int, index, seed uint64) (netip.AddrPort, bool) {
	var isV6 C.uint8_t
	var addr [16]byte
	var port C.uint16_t
	ok := C.hiddify_edgescan_space_at(
		C.uintptr_t(handle),
		C.size_t(setIdx),
		C.uint64_t(index),
		C.uint64_t(seed),
		&isV6,
		(*C.uint8_t)(unsafe.Pointer(&addr[0])),
		&port,
	)
	if ok == 0 {
		return netip.AddrPort{}, false
	}
	var ip netip.Addr
	if isV6 != 0 {
		ip = netip.AddrFrom16(addr)
	} else {
		ip = netip.AddrFrom4([4]byte{addr[0], addr[1], addr[2], addr[3]})
	}
	return netip.AddrPortFrom(ip, uint16(port)), true
}

// --- Compact v2 Serialization ---

type EdgescanWireRecord struct {
	Key         string
	Score       int32
	LastSuccess int64
	LastFailure int64
	RTTMs       int64
}

type EdgescanWireRating struct {
	Key         string
	Score       int32
	LastSuccess int64
	LastFailure int64
}

type EdgescanWireWalk struct {
	Key      string
	Seed     uint64
	Next     uint64
	LastUsed int64
}

type EdgescanWireNetwork struct {
	Name     string
	LastSeen int64
	Records  []EdgescanWireRecord
	Methods  []EdgescanWireRating
	Blocks   []EdgescanWireRating
	Walks    []EdgescanWireWalk
}

func appendWireStr(b []byte, s string) []byte {
	b = binary.NativeEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}

func readWireStr(r []byte) (string, []byte) {
	n := int(binary.NativeEndian.Uint32(r[:4]))
	return string(r[4 : 4+n]), r[4+n:]
}

func EdgescanMarshalCompact(nets []EdgescanWireNetwork) ([]byte, error) {
	var b []byte
	b = binary.NativeEndian.AppendUint32(b, uint32(len(nets)))
	for _, n := range nets {
		b = appendWireStr(b, n.Name)
		b = binary.NativeEndian.AppendUint64(b, uint64(n.LastSeen))

		b = binary.NativeEndian.AppendUint32(b, uint32(len(n.Records)))
		for _, r := range n.Records {
			b = appendWireStr(b, r.Key)
			b = binary.NativeEndian.AppendUint32(b, uint32(r.Score))
			b = binary.NativeEndian.AppendUint64(b, uint64(r.LastSuccess))
			b = binary.NativeEndian.AppendUint64(b, uint64(r.LastFailure))
			b = binary.NativeEndian.AppendUint64(b, uint64(r.RTTMs))
		}

		b = binary.NativeEndian.AppendUint32(b, uint32(len(n.Methods)))
		for _, m := range n.Methods {
			b = appendWireStr(b, m.Key)
			b = binary.NativeEndian.AppendUint32(b, uint32(m.Score))
			b = binary.NativeEndian.AppendUint64(b, uint64(m.LastSuccess))
			b = binary.NativeEndian.AppendUint64(b, uint64(m.LastFailure))
		}

		b = binary.NativeEndian.AppendUint32(b, uint32(len(n.Blocks)))
		for _, blk := range n.Blocks {
			b = appendWireStr(b, blk.Key)
			b = binary.NativeEndian.AppendUint32(b, uint32(blk.Score))
			b = binary.NativeEndian.AppendUint64(b, uint64(blk.LastSuccess))
			b = binary.NativeEndian.AppendUint64(b, uint64(blk.LastFailure))
		}

		b = binary.NativeEndian.AppendUint32(b, uint32(len(n.Walks)))
		for _, wk := range n.Walks {
			b = appendWireStr(b, wk.Key)
			b = binary.NativeEndian.AppendUint64(b, wk.Seed)
			b = binary.NativeEndian.AppendUint64(b, wk.Next)
			b = binary.NativeEndian.AppendUint64(b, uint64(wk.LastUsed))
		}
	}

	ptr, n := slicePtr(b)
	var outJSON, outErr C.HiddifyBuf
	rc := C.hiddify_edgescan_marshal_compact(ptr, n, &outJSON, &outErr)
	if rc != 0 {
		return nil, takeError(outErr, "marshal compact failed")
	}
	return takeBytes(outJSON), nil
}

func EdgescanUnmarshalCompact(content []byte) ([]EdgescanWireNetwork, bool) {
	ptr, n := slicePtr(content)
	var outPacked C.HiddifyBuf
	rc := C.hiddify_edgescan_unmarshal_compact(ptr, n, &outPacked)
	if rc != 0 {
		return nil, false
	}
	r := takeBytes(outPacked)
	netCnt := int(binary.NativeEndian.Uint32(r[:4]))
	r = r[4:]
	nets := make([]EdgescanWireNetwork, netCnt)
	for i := range netCnt {
		var name string
		name, r = readWireStr(r)
		lastSeen := int64(binary.NativeEndian.Uint64(r[:8]))
		r = r[8:]

		recCnt := int(binary.NativeEndian.Uint32(r[:4]))
		r = r[4:]
		recs := make([]EdgescanWireRecord, recCnt)
		for j := range recCnt {
			var k string
			k, r = readWireStr(r)
			recs[j] = EdgescanWireRecord{
				Key:         k,
				Score:       int32(binary.NativeEndian.Uint32(r[:4])),
				LastSuccess: int64(binary.NativeEndian.Uint64(r[4:12])),
				LastFailure: int64(binary.NativeEndian.Uint64(r[12:20])),
				RTTMs:       int64(binary.NativeEndian.Uint64(r[20:28])),
			}
			r = r[28:]
		}

		mCnt := int(binary.NativeEndian.Uint32(r[:4]))
		r = r[4:]
		methods := make([]EdgescanWireRating, mCnt)
		for j := range mCnt {
			var k string
			k, r = readWireStr(r)
			methods[j] = EdgescanWireRating{
				Key:         k,
				Score:       int32(binary.NativeEndian.Uint32(r[:4])),
				LastSuccess: int64(binary.NativeEndian.Uint64(r[4:12])),
				LastFailure: int64(binary.NativeEndian.Uint64(r[12:20])),
			}
			r = r[20:]
		}

		bCnt := int(binary.NativeEndian.Uint32(r[:4]))
		r = r[4:]
		blocks := make([]EdgescanWireRating, bCnt)
		for j := range bCnt {
			var k string
			k, r = readWireStr(r)
			blocks[j] = EdgescanWireRating{
				Key:         k,
				Score:       int32(binary.NativeEndian.Uint32(r[:4])),
				LastSuccess: int64(binary.NativeEndian.Uint64(r[4:12])),
				LastFailure: int64(binary.NativeEndian.Uint64(r[12:20])),
			}
			r = r[20:]
		}

		wCnt := int(binary.NativeEndian.Uint32(r[:4]))
		r = r[4:]
		walks := make([]EdgescanWireWalk, wCnt)
		for j := range wCnt {
			var k string
			k, r = readWireStr(r)
			walks[j] = EdgescanWireWalk{
				Key:      k,
				Seed:     binary.NativeEndian.Uint64(r[:8]),
				Next:     binary.NativeEndian.Uint64(r[8:16]),
				LastUsed: int64(binary.NativeEndian.Uint64(r[16:24])),
			}
			r = r[24:]
		}

		nets[i] = EdgescanWireNetwork{
			Name:     name,
			LastSeen: lastSeen,
			Records:  recs,
			Methods:  methods,
			Blocks:   blocks,
			Walks:    walks,
		}
	}
	return nets, true
}
