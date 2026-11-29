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
	"runtime"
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

// --- AdGuard & Geosite FFI ---

type AdGuardParsedResult struct {
	AllRawDomains               bool
	RawDomains                  []string
	ImportantDomain             []string
	ImportantDomainRegex        []string
	ImportantExcludeDomain      []string
	ImportantExcludeDomainRegex []string
	Domain                      []string
	DomainRegex                 []string
	ExcludeDomain               []string
	ExcludeDomainRegex          []string
	ValidLines                  int
	IgnoredLines                int
}

func unpackStrGroup(r []byte) ([]string, []byte) {
	cnt := int(binary.NativeEndian.Uint32(r[:4]))
	r = r[4:]
	if cnt == 0 {
		return nil, r
	}
	out := make([]string, cnt)
	for i := range cnt {
		n := int(binary.NativeEndian.Uint32(r[:4]))
		r = r[4:]
		out[i] = string(r[:n])
		r = r[n:]
	}
	return out, r
}

func appendStrGroup(b []byte, items []string) []byte {
	b = binary.NativeEndian.AppendUint32(b, uint32(len(items)))
	for _, s := range items {
		b = binary.NativeEndian.AppendUint32(b, uint32(len(s)))
		b = append(b, s...)
	}
	return b
}

func AdGuardToOptions(content []byte) (*AdGuardParsedResult, error) {
	ptr, n := slicePtr(content)
	var outPacked, outErr C.HiddifyBuf
	var cValid, cIgnored C.size_t
	rc := C.hiddify_adguard_to_options(ptr, n, &outPacked, &cValid, &cIgnored, &outErr)
	if rc != 0 {
		return nil, takeError(outErr, "adguard parse failed")
	}
	raw := takeBytes(outPacked)
	res := &AdGuardParsedResult{
		ValidLines:   int(cValid),
		IgnoredLines: int(cIgnored),
	}
	r := raw[1:]
	if raw[0] != 0 {
		res.AllRawDomains = true
		res.RawDomains, _ = unpackStrGroup(r)
		return res, nil
	}
	res.ImportantDomain, r = unpackStrGroup(r)
	res.ImportantDomainRegex, r = unpackStrGroup(r)
	res.ImportantExcludeDomain, r = unpackStrGroup(r)
	res.ImportantExcludeDomainRegex, r = unpackStrGroup(r)
	res.Domain, r = unpackStrGroup(r)
	res.DomainRegex, r = unpackStrGroup(r)
	res.ExcludeDomain, r = unpackStrGroup(r)
	res.ExcludeDomainRegex, _ = unpackStrGroup(r)
	return res, nil
}

func AdGuardFromOptions(
	importantDomain, importantDomainRegex, importantExcludeDomain, importantExcludeDomainRegex,
	domain, domainRegex, excludeDomain, excludeDomainRegex []string,
) []byte {
	var b []byte
	b = appendStrGroup(b, importantDomain)
	b = appendStrGroup(b, importantDomainRegex)
	b = appendStrGroup(b, importantExcludeDomain)
	b = appendStrGroup(b, importantExcludeDomainRegex)
	b = appendStrGroup(b, domain)
	b = appendStrGroup(b, domainRegex)
	b = appendStrGroup(b, excludeDomain)
	b = appendStrGroup(b, excludeDomainRegex)
	ptr, n := slicePtr(b)
	var outBuf C.HiddifyBuf
	C.hiddify_adguard_from_options(ptr, n, &outBuf)
	return takeBytes(outBuf)
}

type GeositeEntryMeta struct {
	Code   string
	Index  int
	Length int
}

type GeositeRawItem struct {
	Type  uint8
	Value string
}

func GeositeReadMetadata(r io.Reader) (int64, []GeositeEntryMeta, error) {
	h := cgo.NewHandle(r)
	defer h.Delete()
	var cMetaOff C.uint64_t
	var outPacked, outErr C.HiddifyBuf
	rc := C.hiddify_geosite_read_metadata_cb(C.uintptr_t(h), C.CReadCallback(C.hiddifyGoRead), &cMetaOff, &outPacked, &outErr)
	if rc != 0 {
		return 0, nil, takeError(outErr, "geosite read metadata failed")
	}
	b := takeBytes(outPacked)
	cnt := int(binary.NativeEndian.Uint32(b[:4]))
	b = b[4:]
	entries := make([]GeositeEntryMeta, cnt)
	for i := range cnt {
		cLen := int(binary.NativeEndian.Uint32(b[:4]))
		b = b[4:]
		code := string(b[:cLen])
		b = b[cLen:]
		idx := int(binary.NativeEndian.Uint64(b[:8]))
		length := int(binary.NativeEndian.Uint64(b[8:16]))
		b = b[16:]
		entries[i] = GeositeEntryMeta{Code: code, Index: idx, Length: length}
	}
	return int64(cMetaOff), entries, nil
}

func GeositeReadItems(r io.Reader, count int) ([]GeositeRawItem, error) {
	if count == 0 {
		return nil, nil
	}
	h := cgo.NewHandle(r)
	defer h.Delete()
	var outPacked, outErr C.HiddifyBuf
	rc := C.hiddify_geosite_read_items_cb(C.uintptr_t(h), C.CReadCallback(C.hiddifyGoRead), C.size_t(count), &outPacked, &outErr)
	if rc != 0 {
		return nil, takeError(outErr, "geosite read items failed")
	}
	b := takeBytes(outPacked)
	cnt := int(binary.NativeEndian.Uint32(b[:4]))
	b = b[4:]
	items := make([]GeositeRawItem, cnt)
	for i := range cnt {
		t := b[0]
		vLen := int(binary.NativeEndian.Uint32(b[1:5]))
		b = b[5:]
		val := string(b[:vLen])
		b = b[vLen:]
		items[i] = GeositeRawItem{Type: t, Value: val}
	}
	return items, nil
}

func GeositeWriteAll(domains map[string][]GeositeRawItem) []byte {
	var b []byte
	b = binary.NativeEndian.AppendUint32(b, uint32(len(domains)))
	for code, items := range domains {
		b = binary.NativeEndian.AppendUint32(b, uint32(len(code)))
		b = append(b, code...)
		b = binary.NativeEndian.AppendUint32(b, uint32(len(items)))
		for _, it := range items {
			b = append(b, it.Type)
			b = binary.NativeEndian.AppendUint32(b, uint32(len(it.Value)))
			b = append(b, it.Value...)
		}
	}
	ptr, n := slicePtr(b)
	var outBuf C.HiddifyBuf
	C.hiddify_geosite_write_all(ptr, n, &outBuf)
	return takeBytes(outBuf)
}

func GeositeWriteString(s string) []byte {
	ptr, n := stringPtr(s)
	var outBuf C.HiddifyBuf
	C.hiddify_geosite_write_string(ptr, n, &outBuf)
	return takeBytes(outBuf)
}

func GeositeReadString(r io.Reader) (string, error) {
	h := cgo.NewHandle(r)
	defer h.Delete()
	var outBuf, outErr C.HiddifyBuf
	rc := C.hiddify_geosite_read_string_cb(C.uintptr_t(h), C.CReadCallback(C.hiddifyGoRead), &outBuf, &outErr)
	if rc != 0 {
		return "", takeError(outErr, "geosite read string failed")
	}
	return string(takeBytes(outBuf)), nil
}

// --- Pattern (RegexSet & Aho-Corasick Keyword) FFI ---

type RegexSetMatcher struct {
	handle C.uintptr_t
}

func freeRegexSetMatcher(h uintptr) {
	C.hiddify_pattern_regex_free(C.uintptr_t(h))
}

func NewRegexSetMatcher(expressions []string) (*RegexSetMatcher, int, error) {
	packed := appendStrGroup(nil, expressions)
	ptr, n := slicePtr(packed)
	var handle C.uintptr_t
	var badIdx C.size_t
	var outErr C.HiddifyBuf
	if C.hiddify_pattern_regex_new(ptr, n, &handle, &badIdx, &outErr) != 0 {
		return nil, int(badIdx), takeError(outErr, "invalid regex")
	}
	m := &RegexSetMatcher{handle: handle}
	runtime.AddCleanup(m, freeRegexSetMatcher, uintptr(handle))
	return m, -1, nil
}

func (m *RegexSetMatcher) Match(text string, toLower bool) bool {
	if m == nil || m.handle == 0 {
		return false
	}
	ptr, n := stringPtr(text)
	var lower C.uint8_t
	if toLower {
		lower = 1
	}
	matched := C.hiddify_pattern_regex_match(m.handle, ptr, n, lower) != 0
	runtime.KeepAlive(m)
	return matched
}

func (m *RegexSetMatcher) MatchAny(items []string) bool {
	if m == nil || m.handle == 0 || len(items) == 0 {
		return false
	}
	if len(items) == 1 {
		return m.Match(items[0], false)
	}
	packed := appendStrGroup(nil, items)
	ptr, n := slicePtr(packed)
	matched := C.hiddify_pattern_regex_match_any(m.handle, ptr, n) != 0
	runtime.KeepAlive(m)
	return matched
}

type KeywordMatcher struct {
	handle C.uintptr_t
}

func freeKeywordMatcher(h uintptr) {
	C.hiddify_pattern_keyword_free(C.uintptr_t(h))
}

func NewKeywordMatcher(keywords []string) *KeywordMatcher {
	packed := appendStrGroup(nil, keywords)
	ptr, n := slicePtr(packed)
	handle := C.hiddify_pattern_keyword_new(ptr, n)
	m := &KeywordMatcher{handle: handle}
	runtime.AddCleanup(m, freeKeywordMatcher, uintptr(handle))
	return m
}

func (m *KeywordMatcher) MatchLower(text string) bool {
	if m == nil || m.handle == 0 || text == "" {
		return false
	}
	ptr, n := stringPtr(text)
	matched := C.hiddify_pattern_keyword_match_lower(m.handle, ptr, n) != 0
	runtime.KeepAlive(m)
	return matched
}

type CompiledRuleSet struct {
	handle C.uintptr_t
}

func freeCompiledRuleSet(h uintptr) {
	if h != 0 {
		C.hiddify_srs_ruleset_free(C.uintptr_t(h))
	}
}

func CompileRuleSet(encodedSpec []byte) (*CompiledRuleSet, error) {
	ptr, n := slicePtr(encodedSpec)
	var handle C.uintptr_t
	var outErr C.HiddifyBuf
	if C.hiddify_srs_ruleset_compile(ptr, n, &handle, &outErr) != 0 {
		return nil, takeError(outErr, "compile ruleset failed")
	}
	rs := &CompiledRuleSet{handle: handle}
	runtime.AddCleanup(rs, freeCompiledRuleSet, uintptr(handle))
	return rs, nil
}

func (r *CompiledRuleSet) Match(encodedInput []byte) (matched bool, deferredGroups uint8) {
	if r == nil || r.handle == 0 {
		return false, 0
	}
	ptr, n := slicePtr(encodedInput)
	var deferred C.uint8_t
	ok := C.hiddify_srs_ruleset_match(r.handle, ptr, n, &deferred) != 0
	runtime.KeepAlive(r)
	return ok, uint8(deferred)
}

func (r *CompiledRuleSet) EvalMerge(encodedInput []byte) (itemsMatched bool, required uint8, satisfied uint8, deferred uint8) {
	if r == nil || r.handle == 0 {
		return false, 0, 0, 0
	}
	ptr, n := slicePtr(encodedInput)
	var req, sat, def C.uint8_t
	ok := C.hiddify_srs_ruleset_eval_merge(r.handle, ptr, n, &req, &sat, &def) != 0
	runtime.KeepAlive(r)
	return ok, uint8(req), uint8(sat), uint8(def)
}
