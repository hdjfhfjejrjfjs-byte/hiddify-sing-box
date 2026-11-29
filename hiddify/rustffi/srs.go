package rustffi

/*
#include "hiddify_rs.h"
extern ptrdiff_t hiddifyGoRead(uintptr_t ctx, uint8_t *dst, size_t len);
*/
import "C"

import (
	"encoding/binary"
	"io"
	"net/netip"
	"os"
	"runtime/cgo"
	"unsafe"
)

//export hiddifyGoRead
func hiddifyGoRead(ctx C.uintptr_t, dst *C.uint8_t, length C.size_t) C.ptrdiff_t {
	h := cgo.Handle(ctx)
	r := h.Value().(io.Reader)
	if length == 0 {
		return 0
	}
	buf := unsafe.Slice((*byte)(unsafe.Pointer(dst)), int(length))
	n, err := r.Read(buf)
	if n > 0 {
		return C.ptrdiff_t(n)
	}
	if err == io.EOF {
		return 0
	}
	return -1
}

func mapSrsErr(buf C.HiddifyBuf, fallback string) error {
	msg := takeString(buf)
	if msg == "invalid argument" {
		return os.ErrInvalid
	}
	if msg == "" {
		msg = fallback
	}
	return &srsErr{msg: msg}
}

type srsErr struct{ msg string }

func (e *srsErr) Error() string { return e.msg }

func SRSReadToSRSM(raw []byte) ([]byte, error) {
	p, l := slicePtr(raw)
	var outBuf, outErr C.HiddifyBuf
	if C.hiddify_srs_read_to_srsm(p, l, &outBuf, &outErr) != 0 {
		return nil, mapSrsErr(outErr, "srs read failed")
	}
	return takeBytes(outBuf), nil
}

func SRSValidateSRSM(data []byte) error {
	p, l := slicePtr(data)
	var outErr C.HiddifyBuf
	if C.hiddify_srs_validate_srsm(p, l, &outErr) != 0 {
		return mapSrsErr(outErr, "srsm validate failed")
	}
	return nil
}

func SRSWriteFromSRSM(srsm []byte, version uint8) ([]byte, error) {
	p, l := slicePtr(srsm)
	var outBuf, outErr C.HiddifyBuf
	if C.hiddify_srs_write_from_srsm(p, l, C.uint8_t(version), &outBuf, &outErr) != 0 {
		return nil, mapSrsErr(outErr, "srs write failed")
	}
	return takeBytes(outBuf), nil
}

func SRSBuildSRSM(version uint8, rulesStream, blobsPack []byte) ([]byte, error) {
	rp, rl := slicePtr(rulesStream)
	bp, bl := slicePtr(blobsPack)
	var outBuf, outErr C.HiddifyBuf
	if C.hiddify_srs_build_srsm(C.uint8_t(version), rp, rl, bp, bl, &outBuf, &outErr) != 0 {
		return nil, mapSrsErr(outErr, "srsm build failed")
	}
	return takeBytes(outBuf), nil
}

func SRSReadPrefix(r io.Reader) (netip.Prefix, error) {
	h := cgo.NewHandle(r)
	defer h.Delete()
	var cp C.CRawPrefix
	var outErr C.HiddifyBuf
	if C.hiddify_srs_read_prefix_cb(C.uintptr_t(h), C.CReadCallback(C.hiddifyGoRead), &cp, &outErr) != 0 {
		return netip.Prefix{}, mapSrsErr(outErr, "read prefix failed")
	}
	var addr netip.Addr
	if cp.is_v6 != 0 {
		var a16 [16]byte
		for i := range 16 {
			a16[i] = byte(cp.addr[i])
		}
		addr = netip.AddrFrom16(a16)
	} else {
		var a4 [4]byte
		for i := range 4 {
			a4[i] = byte(cp.addr[i])
		}
		addr = netip.AddrFrom4(a4)
	}
	return netip.PrefixFrom(addr, int(cp.bits)), nil
}

func SRSWritePrefix(prefix netip.Prefix) []byte {
	var cp C.CRawPrefix
	cp.bits = C.uint8_t(prefix.Bits())
	addr := prefix.Addr()
	if addr.Is4() {
		cp.is_v6 = 0
		a4 := addr.As4()
		for i := range 4 {
			cp.addr[i] = C.uint8_t(a4[i])
		}
	} else {
		cp.is_v6 = 1
		a16 := addr.As16()
		for i := range 16 {
			cp.addr[i] = C.uint8_t(a16[i])
		}
	}
	var outBuf C.HiddifyBuf
	C.hiddify_srs_write_prefix(cp, &outBuf)
	return takeBytes(outBuf)
}

func SRSReadStrings(r io.Reader) ([]string, error) {
	h := cgo.NewHandle(r)
	defer h.Delete()
	var outPacked, outErr C.HiddifyBuf
	if C.hiddify_srs_read_strings_cb(C.uintptr_t(h), C.CReadCallback(C.hiddifyGoRead), &outPacked, &outErr) != 0 {
		return nil, mapSrsErr(outErr, "read strings failed")
	}
	packed := takeBytes(outPacked)
	if len(packed) < 4 {
		return nil, nil
	}
	count := binary.NativeEndian.Uint32(packed[0:4])
	if count == 0 {
		return nil, nil
	}
	packed = packed[4:]
	out := make([]string, count)
	for i := range out {
		slen := binary.NativeEndian.Uint32(packed[0:4])
		packed = packed[4:]
		if slen > 0 {
			out[i] = string(packed[:slen])
			packed = packed[slen:]
		}
	}
	return out, nil
}

func SRSWriteStrings(itemType uint8, hasType bool, items []string) []byte {
	total := 4
	for _, s := range items {
		total += 4 + len(s)
	}
	packed := make([]byte, 4, total)
	binary.NativeEndian.PutUint32(packed[0:4], uint32(len(items)))
	for _, s := range items {
		var lbuf [4]byte
		binary.NativeEndian.PutUint32(lbuf[:], uint32(len(s)))
		packed = append(packed, lbuf[:]...)
		packed = append(packed, s...)
	}
	pPtr, pLen := slicePtr(packed)
	var ht C.uint8_t
	if hasType {
		ht = 1
	}
	var outBuf C.HiddifyBuf
	C.hiddify_srs_write_strings(C.uint8_t(itemType), ht, pPtr, pLen, &outBuf)
	return takeBytes(outBuf)
}

func SRSReadU8s(r io.Reader) ([]byte, error) {
	h := cgo.NewHandle(r)
	defer h.Delete()
	var outBuf, outErr C.HiddifyBuf
	if C.hiddify_srs_read_u8s_cb(C.uintptr_t(h), C.CReadCallback(C.hiddifyGoRead), &outBuf, &outErr) != 0 {
		return nil, mapSrsErr(outErr, "read u8 slice failed")
	}
	return takeBytes(outBuf), nil
}

func SRSWriteU8s(itemType uint8, hasType bool, items []byte) []byte {
	pPtr, pLen := slicePtr(items)
	var ht C.uint8_t
	if hasType {
		ht = 1
	}
	var outBuf C.HiddifyBuf
	C.hiddify_srs_write_u8s(C.uint8_t(itemType), ht, pPtr, pLen, &outBuf)
	return takeBytes(outBuf)
}

func SRSReadU16s(r io.Reader) ([]uint16, error) {
	h := cgo.NewHandle(r)
	defer h.Delete()
	var outBuf, outErr C.HiddifyBuf
	if C.hiddify_srs_read_u16s_cb(C.uintptr_t(h), C.CReadCallback(C.hiddifyGoRead), &outBuf, &outErr) != 0 {
		return nil, mapSrsErr(outErr, "read u16 slice failed")
	}
	raw := takeBytes(outBuf)
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]uint16, len(raw)/2)
	for i := range out {
		out[i] = binary.NativeEndian.Uint16(raw[i*2:])
	}
	return out, nil
}

func SRSWriteU16s(itemType uint8, hasType bool, items []uint16) []byte {
	var ptr *C.uint8_t
	if len(items) > 0 {
		ptr = (*C.uint8_t)(unsafe.Pointer(&items[0]))
	}
	var ht C.uint8_t
	if hasType {
		ht = 1
	}
	var outBuf C.HiddifyBuf
	C.hiddify_srs_write_u16s(C.uint8_t(itemType), ht, ptr, C.size_t(len(items)), &outBuf)
	return takeBytes(outBuf)
}

func SRSReadIPSetRaw(r io.Reader) (raw4, raw6 []byte, err error) {
	h := cgo.NewHandle(r)
	defer h.Delete()
	var out4, out6, outErr C.HiddifyBuf
	if C.hiddify_srs_read_ipset_cb(C.uintptr_t(h), C.CReadCallback(C.hiddifyGoRead), &out4, &out6, &outErr) != 0 {
		return nil, nil, mapSrsErr(outErr, "read ipset failed")
	}
	return takeBytes(out4), takeBytes(out6), nil
}

func SRSWriteIPSetRaw(r4Ptr unsafe.Pointer, r4Count int, r6Ptr unsafe.Pointer, r6Count int) []byte {
	var outBuf C.HiddifyBuf
	C.hiddify_srs_write_ipset(
		(*C.uint8_t)(r4Ptr),
		C.size_t(r4Count),
		(*C.uint8_t)(r6Ptr),
		C.size_t(r6Count),
		&outBuf,
	)
	return takeBytes(outBuf)
}

func packPrefixes(prefixes []netip.Prefix) []byte {
	if len(prefixes) == 0 {
		return nil
	}
	out := make([]byte, len(prefixes)*18)
	for i, p := range prefixes {
		off := i * 18
		addr := p.Addr()
		if addr.Is4() {
			out[off] = 0
			a4 := addr.As4()
			copy(out[off+1:off+5], a4[:])
		} else {
			out[off] = 1
			a16 := addr.As16()
			copy(out[off+1:off+17], a16[:])
		}
		out[off+17] = byte(p.Bits())
	}
	return out
}

func unpackPrefixes(raw []byte) []netip.Prefix {
	if len(raw) == 0 {
		return []netip.Prefix{}
	}
	count := len(raw) / 18
	out := make([]netip.Prefix, count)
	for i := range count {
		c := raw[i*18 : (i+1)*18]
		var addr netip.Addr
		if c[0] != 0 {
			addr = netip.AddrFrom16([16]byte(c[1:17]))
		} else {
			addr = netip.AddrFrom4([4]byte(c[1:5]))
		}
		out[i] = netip.PrefixFrom(addr, int(c[17]))
	}
	return out
}

func SRSWriteRouteAddressSet(include, exclude []netip.Prefix) []byte {
	incPack := packPrefixes(include)
	excPack := packPrefixes(exclude)
	ip, _ := slicePtr(incPack)
	ep, _ := slicePtr(excPack)
	var outBuf C.HiddifyBuf
	C.hiddify_srs_write_route_addr_set(ip, C.size_t(len(include)), ep, C.size_t(len(exclude)), &outBuf)
	return takeBytes(outBuf)
}

func SRSReadRouteAddressSet(r io.Reader) ([]netip.Prefix, []netip.Prefix, error) {
	h := cgo.NewHandle(r)
	defer h.Delete()
	var outInc, outExc, outErr C.HiddifyBuf
	if C.hiddify_srs_read_route_addr_set_cb(C.uintptr_t(h), C.CReadCallback(C.hiddifyGoRead), &outInc, &outExc, &outErr) != 0 {
		return nil, nil, mapSrsErr(outErr, "read route address set failed")
	}
	return unpackPrefixes(takeBytes(outInc)), unpackPrefixes(takeBytes(outExc)), nil
}
