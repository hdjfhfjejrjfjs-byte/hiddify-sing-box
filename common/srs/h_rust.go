package srs

import (
	"bytes"
	"encoding/binary"
	"io"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"unsafe"

	"github.com/sagernet/sing-box/common/ipset"
	"github.com/sagernet/sing-box/hiddify/rustffi"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/domain"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badjson"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/common/varbin"

	"go4.org/netipx"
)

var MagicBytes = [3]byte{0x53, 0x52, 0x53}

const (
	ruleItemQueryType uint8 = iota
	ruleItemNetwork
	ruleItemDomain
	ruleItemDomainKeyword
	ruleItemDomainRegex
	ruleItemSourceIPCIDR
	ruleItemIPCIDR
	ruleItemSourcePort
	ruleItemSourcePortRange
	ruleItemPort
	ruleItemPortRange
	ruleItemProcessName
	ruleItemProcessPath
	ruleItemPackageName
	ruleItemWIFISSID
	ruleItemWIFIBSSID
	ruleItemAdGuardDomain
	ruleItemProcessPathRegex
	ruleItemNetworkType
	ruleItemNetworkIsExpensive
	ruleItemNetworkIsConstrained
	ruleItemNetworkInterfaceAddress
	ruleItemDefaultInterfaceAddress
	ruleItemPackageNameRegex
	ruleItemFinal uint8 = 0xFF
)

const (
	maxLogicalRuleDepth     = 100
	maxRuleItemCount        = 1 << 20
	maxRuleItemStringLength = 1 << 24

	mmapHeaderSize    = 40
	mmapBlobEntrySize = 24
	mmapBlobSuccinct  = 1
	mmapBlobIPSet     = 2
)

type mmapStorage struct {
	release func()
}

func Read(reader io.Reader, recover bool) (ruleSetCompat option.PlainRuleSetCompat, err error) {
	raw, err := io.ReadAll(reader)
	if err != nil {
		return ruleSetCompat, err
	}
	srsm, err := rustffi.SRSReadToSRSM(raw)
	if err != nil {
		return ruleSetCompat, err
	}
	return decodeValidatedSRSM(srsm, nil, recover)
}

func Write(writer io.Writer, ruleSet option.PlainRuleSet, generateVersion uint8) error {
	srsm, err := encodeRuleSetToSRSM(option.PlainRuleSetCompat{
		Version: generateVersion,
		Options: ruleSet,
	}, false)
	if err != nil {
		return err
	}
	compressed, err := rustffi.SRSWriteFromSRSM(srsm, generateVersion)
	if err != nil {
		return err
	}
	_, err = writer.Write(compressed)
	return err
}

func WriteMmap(file io.WriteSeeker, ruleSet option.PlainRuleSetCompat) error {
	srsm, err := encodeRuleSetToSRSM(ruleSet, true)
	if err != nil {
		return err
	}
	if _, err = file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	_, err = file.Write(srsm)
	return err
}

func ReadMmap(file *os.File) (ruleSet option.PlainRuleSetCompat, err error) {
	stat, err := file.Stat()
	if err != nil {
		return ruleSet, err
	}
	if stat.Size() < mmapHeaderSize {
		return ruleSet, E.New("truncated rule-set mmap")
	}
	data, release, err := mmapFile(file, int(stat.Size()))
	if err != nil {
		return ruleSet, err
	}
	storage := &mmapStorage{release: release}
	cleanup := runtime.AddCleanup(storage, func(rel func()) { rel() }, release)
	defer func() {
		if err != nil {
			cleanup.Stop()
			release()
		}
	}()
	if err = rustffi.SRSValidateSRSM(data); err != nil {
		return ruleSet, err
	}
	return decodeValidatedSRSM(data, storage, false)
}

func ReadPrefix(reader varbin.Reader) (netip.Prefix, error) {
	return rustffi.SRSReadPrefix(reader)
}

func WritePrefix(writer varbin.Writer, prefix netip.Prefix) error {
	_, err := writer.Write(rustffi.SRSWritePrefix(prefix))
	return err
}

func WriteRouteAddressSet(writer io.Writer, include []netip.Prefix, exclude []netip.Prefix) error {
	_, err := writer.Write(rustffi.SRSWriteRouteAddressSet(include, exclude))
	return err
}

func ReadRouteAddressSet(reader io.Reader) ([]netip.Prefix, []netip.Prefix, error) {
	return rustffi.SRSReadRouteAddressSet(reader)
}

func readRuleItemString(reader varbin.Reader) ([]string, error) {
	return rustffi.SRSReadStrings(reader)
}

func writeRuleItemString(writer varbin.Writer, itemType uint8, value []string) error {
	_, err := writer.Write(rustffi.SRSWriteStrings(itemType, true, value))
	return err
}

func readRuleItemUint8[T ~uint8](reader varbin.Reader) ([]T, error) {
	raw, err := rustffi.SRSReadU8s(reader)
	if err != nil || len(raw) == 0 {
		return nil, err
	}
	out := make([]T, len(raw))
	for i, b := range raw {
		out[i] = T(b)
	}
	return out, nil
}

func writeRuleItemUint8[E ~uint8](writer varbin.Writer, itemType uint8, value []E) error {
	var raw []byte
	if len(value) > 0 {
		raw = unsafe.Slice((*byte)(unsafe.Pointer(&value[0])), len(value))
	}
	_, err := writer.Write(rustffi.SRSWriteU8s(itemType, true, raw))
	return err
}

func readRuleItemUint16(reader varbin.Reader) ([]uint16, error) {
	return rustffi.SRSReadU16s(reader)
}

func writeRuleItemUint16(writer varbin.Writer, itemType uint8, value []uint16) error {
	_, err := writer.Write(rustffi.SRSWriteU16s(itemType, true, value))
	return err
}

func readIPSet(reader varbin.Reader) (*ipset.Set, error) {
	raw4, raw6, err := rustffi.SRSReadIPSetRaw(reader)
	if err != nil {
		return nil, err
	}
	var ranges4 []ipset.Range4
	if len(raw4) > 0 {
		ranges4 = make([]ipset.Range4, len(raw4)/8)
		copy(unsafe.Slice((*byte)(unsafe.Pointer(&ranges4[0])), len(raw4)), raw4)
	}
	var ranges6 []ipset.Range6
	if len(raw6) > 0 {
		ranges6 = make([]ipset.Range6, len(raw6)/32)
		copy(unsafe.Slice((*byte)(unsafe.Pointer(&ranges6[0])), len(raw6)), raw6)
	}
	return ipset.FromRanges(ranges4, ranges6, nil)
}

func writeIPSet(writer varbin.Writer, set *ipset.Set) error {
	r4 := set.Ranges4()
	r6 := set.Ranges6()
	var p4, p6 unsafe.Pointer
	if len(r4) > 0 {
		p4 = unsafe.Pointer(&r4[0])
	}
	if len(r6) > 0 {
		p6 = unsafe.Pointer(&r6[0])
	}
	_, err := writer.Write(rustffi.SRSWriteIPSetRaw(p4, len(r4), p6, len(r6)))
	return err
}

// --- SRSM canonical encoder/decoder backed by Rust builder & validator ---

type blobPacker struct {
	count uint32
	buf   bytes.Buffer
}

func (p *blobPacker) addSuccinct(m domain.Mmap) uint64 {
	idx := uint64(p.count)
	p.count++
	p.buf.WriteByte(1)
	var hdr [40]byte
	binary.NativeEndian.PutUint64(hdr[0:8], uint64(len(m.Leaves)))
	binary.NativeEndian.PutUint64(hdr[8:16], uint64(len(m.LabelBitmap)))
	binary.NativeEndian.PutUint64(hdr[16:24], uint64(len(m.Labels)))
	binary.NativeEndian.PutUint64(hdr[24:32], uint64(len(m.Ranks)))
	binary.NativeEndian.PutUint64(hdr[32:40], uint64(len(m.Selects)))
	p.buf.Write(hdr[:])
	if len(m.Leaves) > 0 {
		p.buf.Write(unsafe.Slice((*byte)(unsafe.Pointer(&m.Leaves[0])), len(m.Leaves)*8))
	}
	if len(m.LabelBitmap) > 0 {
		p.buf.Write(unsafe.Slice((*byte)(unsafe.Pointer(&m.LabelBitmap[0])), len(m.LabelBitmap)*8))
	}
	p.buf.Write(m.Labels)
	if len(m.Ranks) > 0 {
		p.buf.Write(unsafe.Slice((*byte)(unsafe.Pointer(&m.Ranks[0])), len(m.Ranks)*4))
	}
	if len(m.Selects) > 0 {
		p.buf.Write(unsafe.Slice((*byte)(unsafe.Pointer(&m.Selects[0])), len(m.Selects)*4))
	}
	// m may view Rust-owned memory that m.Storage keeps alive; hold it until the copy is done.
	runtime.KeepAlive(m.Storage)
	return idx
}

func (p *blobPacker) addIPSet(set *ipset.Set) uint64 {
	idx := uint64(p.count)
	p.count++
	p.buf.WriteByte(2)
	r4 := set.Ranges4()
	r6 := set.Ranges6()
	var hdr [16]byte
	binary.NativeEndian.PutUint64(hdr[0:8], uint64(len(r4)))
	binary.NativeEndian.PutUint64(hdr[8:16], uint64(len(r6)))
	p.buf.Write(hdr[:])
	if len(r4) > 0 {
		p.buf.Write(unsafe.Slice((*byte)(unsafe.Pointer(&r4[0])), len(r4)*8))
	}
	if len(r6) > 0 {
		p.buf.Write(unsafe.Slice((*byte)(unsafe.Pointer(&r6[0])), len(r6)*32))
	}
	return idx
}

func (p *blobPacker) bytes() []byte {
	out := make([]byte, 4+p.buf.Len())
	binary.NativeEndian.PutUint32(out[0:4], p.count)
	copy(out[4:], p.buf.Bytes())
	return out
}

func encodeRuleSetToSRSM(rs option.PlainRuleSetCompat, allowMatcherRef bool) ([]byte, error) {
	var rulesBuf bytes.Buffer
	var blobs blobPacker
	rulesBuf.Write(binary.AppendUvarint(nil, uint64(len(rs.Options.Rules))))
	for _, r := range rs.Options.Rules {
		if err := packRule(&rulesBuf, r, rs.Version, allowMatcherRef, &blobs); err != nil {
			return nil, err
		}
	}
	return rustffi.SRSBuildSRSM(rs.Version, rulesBuf.Bytes(), blobs.bytes())
}

func packRule(w *bytes.Buffer, rule option.HeadlessRule, ver uint8, allowRef bool, blobs *blobPacker) error {
	switch rule.Type {
	case C.RuleTypeDefault:
		return packDefaultRule(w, rule.DefaultOptions, ver, allowRef, blobs)
	case C.RuleTypeLogical:
		w.WriteByte(1)
		switch rule.LogicalOptions.Mode {
		case C.LogicalTypeAnd:
			w.WriteByte(0)
		case C.LogicalTypeOr:
			w.WriteByte(1)
		default:
			return E.New("unknown logical mode: ", rule.LogicalOptions.Mode)
		}
		w.Write(binary.AppendUvarint(nil, uint64(len(rule.LogicalOptions.Rules))))
		for _, sub := range rule.LogicalOptions.Rules {
			if err := packRule(w, sub, ver, allowRef, blobs); err != nil {
				return err
			}
		}
		if rule.LogicalOptions.Invert {
			w.WriteByte(1)
		} else {
			w.WriteByte(0)
		}
		return nil
	default:
		return E.New("unknown rule type: ", rule.Type)
	}
}

func packDefaultRule(w *bytes.Buffer, rule option.DefaultHeadlessRule, ver uint8, allowRef bool, blobs *blobPacker) error {
	w.WriteByte(0)
	if len(rule.QueryType) > 0 {
		w.Write(rustffi.SRSWriteU16s(ruleItemQueryType, true, common.Map(rule.QueryType, func(it option.DNSQueryType) uint16 {
			return uint16(it)
		})))
	}
	if len(rule.Network) > 0 {
		w.Write(rustffi.SRSWriteStrings(ruleItemNetwork, true, rule.Network))
	}
	if len(rule.Domain) > 0 || len(rule.DomainSuffix) > 0 || (allowRef && rule.DomainMatcher != nil) {
		if slices.Contains(rule.Domain, "") {
			return E.New("domain: empty item is not allowed")
		}
		if slices.Contains(rule.DomainSuffix, "") {
			return E.New("domain_suffix: empty item is not allowed")
		}
		matcher := rule.DomainMatcher
		if len(rule.Domain) > 0 || len(rule.DomainSuffix) > 0 {
			matcher = domain.NewMatcher(rule.Domain, rule.DomainSuffix, ver == C.RuleSetVersion1)
		}
		w.WriteByte(ruleItemDomain)
		w.Write(binary.AppendUvarint(nil, blobs.addSuccinct(matcher.Mmap())))
	}
	if len(rule.DomainKeyword) > 0 {
		w.Write(rustffi.SRSWriteStrings(ruleItemDomainKeyword, true, rule.DomainKeyword))
	}
	if len(rule.DomainRegex) > 0 {
		w.Write(rustffi.SRSWriteStrings(ruleItemDomainRegex, true, rule.DomainRegex))
	}
	if len(rule.SourceIPCIDR) > 0 || (allowRef && rule.SourceIPSet != nil) {
		set, err := resolveIPSet(rule.SourceIPCIDR, rule.SourceIPSet)
		if err != nil {
			return E.Cause(err, "source_ip_cidr")
		}
		w.WriteByte(ruleItemSourceIPCIDR)
		w.Write(binary.AppendUvarint(nil, blobs.addIPSet(set)))
	}
	if len(rule.IPCIDR) > 0 || (allowRef && rule.IPSet != nil) {
		set, err := resolveIPSet(rule.IPCIDR, rule.IPSet)
		if err != nil {
			return E.Cause(err, "ipcidr")
		}
		w.WriteByte(ruleItemIPCIDR)
		w.Write(binary.AppendUvarint(nil, blobs.addIPSet(set)))
	}
	if len(rule.SourcePort) > 0 {
		w.Write(rustffi.SRSWriteU16s(ruleItemSourcePort, true, rule.SourcePort))
	}
	if len(rule.SourcePortRange) > 0 {
		w.Write(rustffi.SRSWriteStrings(ruleItemSourcePortRange, true, rule.SourcePortRange))
	}
	if len(rule.Port) > 0 {
		w.Write(rustffi.SRSWriteU16s(ruleItemPort, true, rule.Port))
	}
	if len(rule.PortRange) > 0 {
		w.Write(rustffi.SRSWriteStrings(ruleItemPortRange, true, rule.PortRange))
	}
	if len(rule.ProcessName) > 0 {
		w.Write(rustffi.SRSWriteStrings(ruleItemProcessName, true, rule.ProcessName))
	}
	if len(rule.ProcessPath) > 0 {
		w.Write(rustffi.SRSWriteStrings(ruleItemProcessPath, true, rule.ProcessPath))
	}
	if len(rule.ProcessPathRegex) > 0 {
		w.Write(rustffi.SRSWriteStrings(ruleItemProcessPathRegex, true, rule.ProcessPathRegex))
	}
	if len(rule.PackageName) > 0 {
		w.Write(rustffi.SRSWriteStrings(ruleItemPackageName, true, rule.PackageName))
	}
	if len(rule.PackageNameRegex) > 0 {
		w.Write(rustffi.SRSWriteStrings(ruleItemPackageNameRegex, true, rule.PackageNameRegex))
	}
	if len(rule.NetworkType) > 0 {
		raw := unsafe.Slice((*byte)(unsafe.Pointer(&rule.NetworkType[0])), len(rule.NetworkType))
		w.Write(rustffi.SRSWriteU8s(ruleItemNetworkType, true, raw))
	}
	if rule.NetworkIsExpensive {
		w.WriteByte(ruleItemNetworkIsExpensive)
	}
	if rule.NetworkIsConstrained {
		w.WriteByte(ruleItemNetworkIsConstrained)
	}
	if rule.NetworkInterfaceAddress != nil && rule.NetworkInterfaceAddress.Size() > 0 {
		w.WriteByte(ruleItemNetworkInterfaceAddress)
		w.Write(binary.AppendUvarint(nil, uint64(rule.NetworkInterfaceAddress.Size())))
		for _, entry := range rule.NetworkInterfaceAddress.Entries() {
			w.WriteByte(uint8(entry.Key.Build()))
			w.Write(binary.AppendUvarint(nil, uint64(len(entry.Value))))
			for _, rawPrefix := range entry.Value {
				w.Write(rustffi.SRSWritePrefix(rawPrefix.Build(netip.Prefix{})))
			}
		}
	}
	if len(rule.DefaultInterfaceAddress) > 0 {
		w.WriteByte(ruleItemDefaultInterfaceAddress)
		w.Write(binary.AppendUvarint(nil, uint64(len(rule.DefaultInterfaceAddress))))
		for _, rawPrefix := range rule.DefaultInterfaceAddress {
			w.Write(rustffi.SRSWritePrefix(rawPrefix.Build(netip.Prefix{})))
		}
	}
	if len(rule.WIFISSID) > 0 {
		w.Write(rustffi.SRSWriteStrings(ruleItemWIFISSID, true, rule.WIFISSID))
	}
	if len(rule.WIFIBSSID) > 0 {
		w.Write(rustffi.SRSWriteStrings(ruleItemWIFIBSSID, true, rule.WIFIBSSID))
	}
	if len(rule.AdGuardDomain) > 0 || (allowRef && rule.AdGuardDomainMatcher != nil) {
		matcher := rule.AdGuardDomainMatcher
		if len(rule.AdGuardDomain) > 0 {
			matcher = domain.NewAdGuardMatcher(rule.AdGuardDomain)
		}
		w.WriteByte(ruleItemAdGuardDomain)
		w.Write(binary.AppendUvarint(nil, blobs.addSuccinct(matcher.Mmap())))
	}
	w.WriteByte(ruleItemFinal)
	if rule.Invert {
		w.WriteByte(1)
	} else {
		w.WriteByte(0)
	}
	return nil
}

func resolveIPSet(prefixes []*badoption.Prefixable, existing *ipset.Set) (*ipset.Set, error) {
	if len(prefixes) == 0 {
		return existing, nil
	}
	var builder netipx.IPSetBuilder
	for _, p := range prefixes {
		builder.AddPrefix(p.Build(netip.Prefix{}))
	}
	built, err := builder.IPSet()
	if err != nil {
		return nil, err
	}
	return ipset.FromIPSet(built), nil
}

func alignMmap8(off uint64) uint64 {
	return (off + 7) &^ 7
}

func sliceView[T any](data []byte, count uint64) ([]T, []byte) {
	var zero T
	elem := uint64(unsafe.Sizeof(zero))
	aligned := alignMmap8(count * elem)
	if count == 0 {
		return nil, data[aligned:]
	}
	return unsafe.Slice((*T)(unsafe.Pointer(&data[0])), count), data[aligned:]
}

func decodeValidatedSRSM(data []byte, storage *mmapStorage, recover bool) (rs option.PlainRuleSetCompat, err error) {
	rs.Version = uint8(binary.NativeEndian.Uint64(data[8:16]))
	rulesLen := binary.NativeEndian.Uint64(data[16:24])
	blobTableOff := binary.NativeEndian.Uint64(data[24:32])
	blobCount := binary.NativeEndian.Uint64(data[32:40])

	rulesBytes := data[mmapHeaderSize : mmapHeaderSize+rulesLen]
	blobTable := data[blobTableOff : blobTableOff+blobCount*mmapBlobEntrySize]

	reader := bytes.NewReader(rulesBytes)
	count, err := binary.ReadUvarint(reader)
	if err != nil {
		return rs, err
	}
	for i := range count {
		r, rErr := unpackValidatedRule(reader, data, blobTable, storage, recover)
		if rErr != nil {
			return rs, E.Cause(rErr, "read rule[", i, "]")
		}
		rs.Options.Rules = append(rs.Options.Rules, r)
	}
	return rs, nil
}

func unpackBlobSuccinct(data, blobTable []byte, idx uint64, storage *mmapStorage) domain.Mmap {
	entry := blobTable[idx*mmapBlobEntrySize:]
	off := binary.NativeEndian.Uint64(entry[8:16])
	length := binary.NativeEndian.Uint64(entry[16:24])
	blob := data[off : off+length]
	c0 := binary.NativeEndian.Uint64(blob[0:8])
	c1 := binary.NativeEndian.Uint64(blob[8:16])
	c2 := binary.NativeEndian.Uint64(blob[16:24])
	c3 := binary.NativeEndian.Uint64(blob[24:32])
	c4 := binary.NativeEndian.Uint64(blob[32:40])
	cur := blob[40:]
	var m domain.Mmap
	m.Leaves, cur = sliceView[uint64](cur, c0)
	m.LabelBitmap, cur = sliceView[uint64](cur, c1)
	m.Labels, cur = sliceView[byte](cur, c2)
	m.Ranks, cur = sliceView[int32](cur, c3)
	m.Selects, _ = sliceView[int32](cur, c4)
	if storage != nil {
		m.Storage = storage
	}
	return m
}

func unpackBlobIPSet(data, blobTable []byte, idx uint64, storage *mmapStorage) (*ipset.Set, error) {
	entry := blobTable[idx*mmapBlobEntrySize:]
	off := binary.NativeEndian.Uint64(entry[8:16])
	length := binary.NativeEndian.Uint64(entry[16:24])
	blob := data[off : off+length]
	c4 := binary.NativeEndian.Uint64(blob[0:8])
	c6 := binary.NativeEndian.Uint64(blob[8:16])
	cur := blob[16:]
	var r4 []ipset.Range4
	var r6 []ipset.Range6
	if c4 > 0 {
		r4 = unsafe.Slice((*ipset.Range4)(unsafe.Pointer(&cur[0])), c4)
	}
	cur = cur[c4*8:]
	if c6 > 0 {
		r6 = unsafe.Slice((*ipset.Range6)(unsafe.Pointer(&cur[0])), c6)
	}
	var st any
	if storage != nil {
		st = storage
	}
	return ipset.FromRanges(r4, r6, st)
}

func unpackValidatedRule(reader *bytes.Reader, data, blobTable []byte, storage *mmapStorage, recover bool) (rule option.HeadlessRule, err error) {
	rtype, err := reader.ReadByte()
	if err != nil {
		return rule, err
	}
	if rtype == 1 {
		rule.Type = C.RuleTypeLogical
		mode, _ := reader.ReadByte()
		if mode == 0 {
			rule.LogicalOptions.Mode = C.LogicalTypeAnd
		} else {
			rule.LogicalOptions.Mode = C.LogicalTypeOr
		}
		cnt, _ := binary.ReadUvarint(reader)
		for range cnt {
			sub, sErr := unpackValidatedRule(reader, data, blobTable, storage, recover)
			if sErr != nil {
				return rule, sErr
			}
			rule.LogicalOptions.Rules = append(rule.LogicalOptions.Rules, sub)
		}
		inv, _ := reader.ReadByte()
		rule.LogicalOptions.Invert = inv != 0
		return rule, nil
	}
	rule.Type = C.RuleTypeDefault
	var def option.DefaultHeadlessRule
	for {
		item, err := reader.ReadByte()
		if err != nil {
			return rule, err
		}
		switch item {
		case ruleItemQueryType:
			u16s, _ := readRuleItemUint16(reader)
			def.QueryType = common.Map(u16s, func(it uint16) option.DNSQueryType { return option.DNSQueryType(it) })
		case ruleItemNetwork:
			def.Network, _ = readRuleItemString(reader)
		case ruleItemDomain:
			idx, _ := binary.ReadUvarint(reader)
			m, err := domain.NewMatcherFromMmap(unpackBlobSuccinct(data, blobTable, idx, storage))
			if err != nil {
				return rule, err
			}
			def.DomainMatcher = m
			if recover {
				def.Domain, def.DomainSuffix = m.Dump()
			}
		case ruleItemDomainKeyword:
			def.DomainKeyword, _ = readRuleItemString(reader)
		case ruleItemDomainRegex:
			def.DomainRegex, _ = readRuleItemString(reader)
		case ruleItemSourceIPCIDR:
			idx, _ := binary.ReadUvarint(reader)
			set, err := unpackBlobIPSet(data, blobTable, idx, storage)
			if err != nil {
				return rule, err
			}
			def.SourceIPSet = set
			if recover {
				def.SourceIPCIDR = common.Map(set.Prefixes(), func(it netip.Prefix) *badoption.Prefixable {
					return common.Ptr(badoption.Prefixable(it))
				})
			}
		case ruleItemIPCIDR:
			idx, _ := binary.ReadUvarint(reader)
			set, err := unpackBlobIPSet(data, blobTable, idx, storage)
			if err != nil {
				return rule, err
			}
			def.IPSet = set
			if recover {
				def.IPCIDR = common.Map(set.Prefixes(), func(it netip.Prefix) *badoption.Prefixable {
					return common.Ptr(badoption.Prefixable(it))
				})
			}
		case ruleItemSourcePort:
			def.SourcePort, _ = readRuleItemUint16(reader)
		case ruleItemSourcePortRange:
			def.SourcePortRange, _ = readRuleItemString(reader)
		case ruleItemPort:
			def.Port, _ = readRuleItemUint16(reader)
		case ruleItemPortRange:
			def.PortRange, _ = readRuleItemString(reader)
		case ruleItemProcessName:
			def.ProcessName, _ = readRuleItemString(reader)
		case ruleItemProcessPath:
			def.ProcessPath, _ = readRuleItemString(reader)
		case ruleItemProcessPathRegex:
			def.ProcessPathRegex, _ = readRuleItemString(reader)
		case ruleItemPackageName:
			def.PackageName, _ = readRuleItemString(reader)
		case ruleItemPackageNameRegex:
			def.PackageNameRegex, _ = readRuleItemString(reader)
		case ruleItemWIFISSID:
			def.WIFISSID, _ = readRuleItemString(reader)
		case ruleItemWIFIBSSID:
			def.WIFIBSSID, _ = readRuleItemString(reader)
		case ruleItemAdGuardDomain:
			idx, _ := binary.ReadUvarint(reader)
			m, err := domain.NewAdGuardMatcherFromMmap(unpackBlobSuccinct(data, blobTable, idx, storage))
			if err != nil {
				return rule, err
			}
			def.AdGuardDomainMatcher = m
			if recover {
				def.AdGuardDomain = m.Dump()
			}
		case ruleItemNetworkType:
			def.NetworkType, _ = readRuleItemUint8[option.InterfaceType](reader)
		case ruleItemNetworkIsExpensive:
			def.NetworkIsExpensive = true
		case ruleItemNetworkIsConstrained:
			def.NetworkIsConstrained = true
		case ruleItemNetworkInterfaceAddress:
			def.NetworkInterfaceAddress = new(badjson.TypedMap[option.InterfaceType, badoption.Listable[*badoption.Prefixable]])
			sz, _ := binary.ReadUvarint(reader)
			for range sz {
				key, _ := reader.ReadByte()
				pcnt, _ := binary.ReadUvarint(reader)
				var list []*badoption.Prefixable
				for range pcnt {
					p, _ := ReadPrefix(reader)
					list = append(list, common.Ptr(badoption.Prefixable(p)))
				}
				def.NetworkInterfaceAddress.Put(option.InterfaceType(key), list)
			}
		case ruleItemDefaultInterfaceAddress:
			pcnt, _ := binary.ReadUvarint(reader)
			for range pcnt {
				p, _ := ReadPrefix(reader)
				def.DefaultInterfaceAddress = append(def.DefaultInterfaceAddress, common.Ptr(badoption.Prefixable(p)))
			}
		case ruleItemFinal:
			inv, _ := reader.ReadByte()
			def.Invert = inv != 0
			rule.DefaultOptions = def
			return rule, nil
		}
	}
}
