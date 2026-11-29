package rule

import (
	"context"
	"encoding/binary"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/ipset"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/hiddify/rustffi"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service"

	"go4.org/netipx"
)

const (
	rsRuleNodeDefault    byte = 0
	rsRuleNodeLogicalAnd byte = 1
	rsRuleNodeLogicalOr  byte = 2

	rsFieldQueryTypes        byte = 1
	rsFieldNetworks          byte = 2
	rsFieldDomains           byte = 3
	rsFieldDomainKeywords    byte = 4
	rsFieldDomainRegexes     byte = 5
	rsFieldAdGuardDomains    byte = 6
	rsFieldSourceIPSet       byte = 7
	rsFieldDestIPSet         byte = 8
	rsFieldSourcePorts       byte = 9
	rsFieldSourcePortRanges  byte = 10
	rsFieldDestPorts         byte = 11
	rsFieldDestPortRanges    byte = 12
	rsFieldTunnelSource      byte = 13
	rsFieldTunnelDestination byte = 14
	rsFieldProcessName       byte = 15
	rsFieldProcessPath       byte = 16
	rsFieldProcessPathRegex  byte = 17
	rsFieldPackageName       byte = 18
	rsFieldPackageNameRegex  byte = 19
	rsFieldEnd               byte = 0xFF
)

func NewHeadlessRule(ctx context.Context, options option.HeadlessRule) (adapter.HeadlessRule, error) {
	switch options.Type {
	case "", C.RuleTypeDefault:
		if !options.DefaultOptions.IsValid() {
			return nil, E.New("missing conditions")
		}
		return NewDefaultHeadlessRule(ctx, options.DefaultOptions)
	case C.RuleTypeLogical:
		if !options.LogicalOptions.IsValid() {
			return nil, E.New("missing conditions")
		}
		return NewLogicalHeadlessRule(ctx, options.LogicalOptions)
	default:
		return nil, E.New("unknown rule type: ", options.Type)
	}
}

var _ adapter.HeadlessRule = (*DefaultHeadlessRule)(nil)

type DefaultHeadlessRule struct {
	abstractDefaultRule
	rsCompiled *rustffi.CompiledRuleSet
}

func (r *DefaultHeadlessRule) Match(metadata *adapter.InboundContext) bool {
	if r.rsCompiled != nil {
		encoded := encodeMatchInput(metadata)
		matched, deferred := r.rsCompiled.Match(encoded)
		if matched {
			metadata.DeferredIPCIDRMatchGroups |= deferred
		}
		return matched
	}
	return r.abstractDefaultRule.Match(metadata)
}

func (r *DefaultHeadlessRule) evaluateForMerge(metadata *adapter.InboundContext) (ruleGroupMatch, bool) {
	if r.rsCompiled != nil && !r.invert {
		encoded := encodeMatchInput(metadata)
		itemsOk, req, sat, deferred := r.rsCompiled.EvalMerge(encoded)
		if deferred != 0 {
			metadata.DeferredIPCIDRMatchGroups |= deferred
		}
		if !itemsOk {
			return ruleGroupMatch{}, false
		}
		return ruleGroupMatch{
			required:  ruleMatchState(req),
			satisfied: ruleMatchState(sat),
		}, true
	}
	return r.abstractDefaultRule.evaluateForMerge(metadata)
}

func NewDefaultHeadlessRule(ctx context.Context, options option.DefaultHeadlessRule) (*DefaultHeadlessRule, error) {
	networkManager := service.FromContext[adapter.NetworkManager](ctx)
	rule := &DefaultHeadlessRule{
		abstractDefaultRule: abstractDefaultRule{
			invert: options.Invert,
		},
	}
	hasDynamicNetworkItem := false
	if len(options.QueryType) > 0 {
		item := NewQueryTypeItem(options.QueryType)
		rule.items = append(rule.items, item)
		rule.allItems = append(rule.allItems, item)
	}
	if len(options.Network) > 0 {
		item := NewNetworkItem(options.Network)
		rule.items = append(rule.items, item)
		rule.allItems = append(rule.allItems, item)
	}
	if len(options.Domain) > 0 || len(options.DomainSuffix) > 0 {
		item, err := NewDomainItem(options.Domain, options.DomainSuffix)
		if err != nil {
			return nil, err
		}
		rule.destinationAddressItems = append(rule.destinationAddressItems, item)
		rule.allItems = append(rule.allItems, item)
	} else if options.DomainMatcher != nil {
		item := NewRawDomainItem(options.DomainMatcher)
		rule.destinationAddressItems = append(rule.destinationAddressItems, item)
		rule.allItems = append(rule.allItems, item)
	}
	if len(options.DomainKeyword) > 0 {
		item := NewDomainKeywordItem(options.DomainKeyword)
		rule.destinationAddressItems = append(rule.destinationAddressItems, item)
		rule.allItems = append(rule.allItems, item)
	}
	if len(options.DomainRegex) > 0 {
		item, err := NewDomainRegexItem(options.DomainRegex)
		if err != nil {
			return nil, E.Cause(err, "domain_regex")
		}
		rule.destinationAddressItems = append(rule.destinationAddressItems, item)
		rule.allItems = append(rule.allItems, item)
	}
	if len(options.SourceIPCIDR) > 0 {
		item, err := NewIPCIDRItem(true, options.SourceIPCIDR)
		if err != nil {
			return nil, E.Cause(err, "source_ip_cidr")
		}
		rule.sourceAddressItems = append(rule.sourceAddressItems, item)
		rule.allItems = append(rule.allItems, item)
	} else if options.SourceIPSet != nil {
		item := NewRawIPCIDRItem(true, options.SourceIPSet)
		rule.sourceAddressItems = append(rule.sourceAddressItems, item)
		rule.allItems = append(rule.allItems, item)
	}
	if len(options.IPCIDR) > 0 {
		item, err := NewIPCIDRItem(false, options.IPCIDR)
		if err != nil {
			return nil, E.Cause(err, "ipcidr")
		}
		rule.destinationIPCIDRItems = append(rule.destinationIPCIDRItems, item)
		rule.allItems = append(rule.allItems, item)
	} else if options.IPSet != nil {
		item := NewRawIPCIDRItem(false, options.IPSet)
		rule.destinationIPCIDRItems = append(rule.destinationIPCIDRItems, item)
		rule.allItems = append(rule.allItems, item)
	}
	if len(options.SourcePort) > 0 {
		item := NewPortItem(true, options.SourcePort)
		rule.sourcePortItems = append(rule.sourcePortItems, item)
		rule.allItems = append(rule.allItems, item)
	}
	if len(options.SourcePortRange) > 0 {
		item, err := NewPortRangeItem(true, options.SourcePortRange)
		if err != nil {
			return nil, E.Cause(err, "source_port_range")
		}
		rule.sourcePortItems = append(rule.sourcePortItems, item)
		rule.allItems = append(rule.allItems, item)
	}
	if len(options.Port) > 0 {
		item := NewPortItem(false, options.Port)
		rule.destinationPortItems = append(rule.destinationPortItems, item)
		rule.allItems = append(rule.allItems, item)
	}
	if len(options.PortRange) > 0 {
		item, err := NewPortRangeItem(false, options.PortRange)
		if err != nil {
			return nil, E.Cause(err, "port_range")
		}
		rule.destinationPortItems = append(rule.destinationPortItems, item)
		rule.allItems = append(rule.allItems, item)
	}
	if len(options.TunnelSource) > 0 {
		item := NewTunnelSourceItem(options.TunnelSource)
		rule.items = append(rule.items, item)
		rule.allItems = append(rule.allItems, item)
	}
	if len(options.TunnelDestination) > 0 {
		item := NewTunnelDestinationItem(options.TunnelDestination)
		rule.items = append(rule.items, item)
		rule.allItems = append(rule.allItems, item)
	}
	if len(options.ProcessName) > 0 {
		item := NewProcessItem(options.ProcessName)
		rule.items = append(rule.items, item)
		rule.allItems = append(rule.allItems, item)
	}
	if len(options.ProcessPath) > 0 {
		item := NewProcessPathItem(options.ProcessPath)
		rule.items = append(rule.items, item)
		rule.allItems = append(rule.allItems, item)
	}
	if len(options.ProcessPathRegex) > 0 {
		item, err := NewProcessPathRegexItem(options.ProcessPathRegex)
		if err != nil {
			return nil, E.Cause(err, "process_path_regex")
		}
		rule.items = append(rule.items, item)
		rule.allItems = append(rule.allItems, item)
	}
	if len(options.PackageName) > 0 {
		item := NewPackageNameItem(options.PackageName)
		rule.items = append(rule.items, item)
		rule.allItems = append(rule.allItems, item)
	}
	if len(options.PackageNameRegex) > 0 {
		item, err := NewPackageNameRegexItem(options.PackageNameRegex)
		if err != nil {
			return nil, E.Cause(err, "package_name_regex")
		}
		rule.items = append(rule.items, item)
		rule.allItems = append(rule.allItems, item)
	}
	if networkManager != nil {
		if len(options.NetworkType) > 0 {
			hasDynamicNetworkItem = true
			item := NewNetworkTypeItem(networkManager, common.Map(options.NetworkType, option.InterfaceType.Build))
			rule.items = append(rule.items, item)
			rule.allItems = append(rule.allItems, item)
		}
		if options.NetworkIsExpensive {
			hasDynamicNetworkItem = true
			item := NewNetworkIsExpensiveItem(networkManager)
			rule.items = append(rule.items, item)
			rule.allItems = append(rule.allItems, item)
		}
		if options.NetworkIsConstrained {
			hasDynamicNetworkItem = true
			item := NewNetworkIsConstrainedItem(networkManager)
			rule.items = append(rule.items, item)
			rule.allItems = append(rule.allItems, item)
		}
		if len(options.WIFISSID) > 0 {
			hasDynamicNetworkItem = true
			item := NewWIFISSIDItem(networkManager, options.WIFISSID)
			rule.items = append(rule.items, item)
			rule.allItems = append(rule.allItems, item)
		}
		if len(options.WIFIBSSID) > 0 {
			hasDynamicNetworkItem = true
			item := NewWIFIBSSIDItem(networkManager, options.WIFIBSSID)
			rule.items = append(rule.items, item)
			rule.allItems = append(rule.allItems, item)
		}
		if options.NetworkInterfaceAddress != nil && options.NetworkInterfaceAddress.Size() > 0 {
			hasDynamicNetworkItem = true
			item := NewNetworkInterfaceAddressItem(networkManager, options.NetworkInterfaceAddress)
			rule.items = append(rule.items, item)
			rule.allItems = append(rule.allItems, item)
		}
		if len(options.DefaultInterfaceAddress) > 0 {
			hasDynamicNetworkItem = true
			item := NewDefaultInterfaceAddressItem(networkManager, options.DefaultInterfaceAddress)
			rule.items = append(rule.items, item)
			rule.allItems = append(rule.allItems, item)
		}
	}
	if len(options.AdGuardDomain) > 0 {
		item := NewAdGuardDomainItem(options.AdGuardDomain)
		rule.destinationAddressItems = append(rule.destinationAddressItems, item)
		rule.allItems = append(rule.allItems, item)
	} else if options.AdGuardDomainMatcher != nil {
		item := NewRawAdGuardDomainItem(options.AdGuardDomainMatcher)
		rule.destinationAddressItems = append(rule.destinationAddressItems, item)
		rule.allItems = append(rule.allItems, item)
	}

	if !hasDynamicNetworkItem {
		if compiled, err := compileHeadlessRulesToRust([]option.HeadlessRule{{
			Type:           C.RuleTypeDefault,
			DefaultOptions: options,
		}}, networkManager != nil); err == nil {
			rule.rsCompiled = compiled
		}
	}
	return rule, nil
}

var _ adapter.HeadlessRule = (*LogicalHeadlessRule)(nil)

type LogicalHeadlessRule struct {
	abstractLogicalRule
	rsCompiled *rustffi.CompiledRuleSet
}

func (r *LogicalHeadlessRule) Match(metadata *adapter.InboundContext) bool {
	if r.rsCompiled != nil {
		encoded := encodeMatchInput(metadata)
		matched, deferred := r.rsCompiled.Match(encoded)
		if matched {
			metadata.DeferredIPCIDRMatchGroups |= deferred
		}
		return matched
	}
	return r.abstractLogicalRule.Match(metadata)
}

func NewLogicalHeadlessRule(ctx context.Context, options option.LogicalHeadlessRule) (*LogicalHeadlessRule, error) {
	r := &LogicalHeadlessRule{
		abstractLogicalRule: abstractLogicalRule{
			rules:  make([]adapter.HeadlessRule, len(options.Rules)),
			invert: options.Invert,
		},
	}
	switch options.Mode {
	case C.LogicalTypeAnd:
		r.mode = C.LogicalTypeAnd
	case C.LogicalTypeOr:
		r.mode = C.LogicalTypeOr
	default:
		return nil, E.New("unknown logical mode: ", options.Mode)
	}
	for i, subRule := range options.Rules {
		rule, err := NewHeadlessRule(ctx, subRule)
		if err != nil {
			return nil, E.Cause(err, "sub rule[", i, "]")
		}
		r.rules[i] = rule
	}
	networkManager := service.FromContext[adapter.NetworkManager](ctx)
	if compiled, err := compileHeadlessRulesToRust([]option.HeadlessRule{{
		Type:           C.RuleTypeLogical,
		LogicalOptions: options,
	}}, networkManager != nil); err == nil {
		r.rsCompiled = compiled
	}
	return r, nil
}

// --- Binary encoders for Rust CompiledRuleSet ---

func hasDynamicNetworkOptions(rules []option.HeadlessRule, hasNetMgr bool) bool {
	if !hasNetMgr {
		return false
	}
	for _, r := range rules {
		switch r.Type {
		case "", C.RuleTypeDefault:
			o := r.DefaultOptions
			if len(o.NetworkType) > 0 || o.NetworkIsExpensive || o.NetworkIsConstrained ||
				len(o.WIFISSID) > 0 || len(o.WIFIBSSID) > 0 ||
				(o.NetworkInterfaceAddress != nil && o.NetworkInterfaceAddress.Size() > 0) ||
				len(o.DefaultInterfaceAddress) > 0 {
				return true
			}
		case C.RuleTypeLogical:
			if hasDynamicNetworkOptions(r.LogicalOptions.Rules, true) {
				return true
			}
		}
	}
	return false
}

func compileHeadlessRulesToRust(rules []option.HeadlessRule, hasNetMgr bool) (*rustffi.CompiledRuleSet, error) {
	if len(rules) == 0 || hasDynamicNetworkOptions(rules, hasNetMgr) {
		return nil, E.New("not statically compilable")
	}
	var b []byte
	b = binary.LittleEndian.AppendUint32(b, uint32(len(rules)))
	for _, r := range rules {
		var err error
		b, err = appendEncodedHeadlessRule(b, r)
		if err != nil {
			return nil, err
		}
	}
	return rustffi.CompileRuleSet(b)
}

func appendEncodedStr(b []byte, s string) []byte {
	b = binary.LittleEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}

func appendEncodedStrList(b []byte, list []string) []byte {
	b = binary.LittleEndian.AppendUint32(b, uint32(len(list)))
	for _, s := range list {
		b = appendEncodedStr(b, s)
	}
	return b
}

func appendEncodedIPSet(b []byte, set *ipset.Set) []byte {
	r4 := set.Ranges4()
	r6 := set.Ranges6()
	b = binary.LittleEndian.AppendUint32(b, uint32(len(r4)))
	for _, r := range r4 {
		b = binary.LittleEndian.AppendUint32(b, r.From)
		b = binary.LittleEndian.AppendUint32(b, r.To)
	}
	b = binary.LittleEndian.AppendUint32(b, uint32(len(r6)))
	for _, r := range r6 {
		b = append(b, r.From[:]...)
		b = append(b, r.To[:]...)
	}
	return b
}

func parsePortRangeList(rangeList []string) ([][2]uint16, error) {
	out := make([][2]uint16, 0, len(rangeList))
	for _, pr := range rangeList {
		idx := strings.IndexByte(pr, ':')
		if idx < 0 {
			return nil, E.Extend(ErrBadPortRange, pr)
		}
		var start, end uint64
		var err error
		if idx > 0 {
			start, err = strconv.ParseUint(pr[:idx], 10, 16)
			if err != nil {
				return nil, err
			}
		}
		if idx == len(pr)-1 {
			end = 0xFFFF
		} else {
			end, err = strconv.ParseUint(pr[idx+1:], 10, 16)
			if err != nil {
				return nil, err
			}
		}
		out = append(out, [2]uint16{uint16(start), uint16(end)})
	}
	return out, nil
}

func appendEncodedHeadlessRule(b []byte, r option.HeadlessRule) ([]byte, error) {
	switch r.Type {
	case "", C.RuleTypeDefault:
		o := r.DefaultOptions
		b = append(b, rsRuleNodeDefault)
		if o.Invert {
			b = append(b, 1)
		} else {
			b = append(b, 0)
		}
		if len(o.QueryType) > 0 {
			b = append(b, rsFieldQueryTypes)
			b = binary.LittleEndian.AppendUint32(b, uint32(len(o.QueryType)))
			for _, qt := range o.QueryType {
				b = binary.LittleEndian.AppendUint16(b, uint16(qt))
			}
		}
		if len(o.Network) > 0 {
			b = append(b, rsFieldNetworks)
			b = appendEncodedStrList(b, o.Network)
		}
		if len(o.Domain) > 0 || len(o.DomainSuffix) > 0 {
			b = append(b, rsFieldDomains)
			b = appendEncodedStrList(b, o.Domain)
			b = appendEncodedStrList(b, o.DomainSuffix)
		} else if o.DomainMatcher != nil {
			d, ds := o.DomainMatcher.Dump()
			b = append(b, rsFieldDomains)
			b = appendEncodedStrList(b, d)
			b = appendEncodedStrList(b, ds)
		}
		if len(o.DomainKeyword) > 0 {
			b = append(b, rsFieldDomainKeywords)
			b = appendEncodedStrList(b, o.DomainKeyword)
		}
		if len(o.DomainRegex) > 0 {
			b = append(b, rsFieldDomainRegexes)
			b = appendEncodedStrList(b, o.DomainRegex)
		}
		if len(o.AdGuardDomain) > 0 {
			b = append(b, rsFieldAdGuardDomains)
			b = appendEncodedStrList(b, o.AdGuardDomain)
		} else if o.AdGuardDomainMatcher != nil {
			lines := o.AdGuardDomainMatcher.Dump()
			b = append(b, rsFieldAdGuardDomains)
			b = appendEncodedStrList(b, lines)
		}
		if len(o.SourceIPCIDR) > 0 {
			var builder netipx.IPSetBuilder
			for _, p := range o.SourceIPCIDR {
				builder.AddPrefix(p.Build(netip.Prefix{}))
			}
			s, err := builder.IPSet()
			if err != nil {
				return nil, err
			}
			b = append(b, rsFieldSourceIPSet)
			b = appendEncodedIPSet(b, ipset.FromIPSet(s))
		} else if o.SourceIPSet != nil {
			b = append(b, rsFieldSourceIPSet)
			b = appendEncodedIPSet(b, o.SourceIPSet)
		}
		if len(o.IPCIDR) > 0 {
			var builder netipx.IPSetBuilder
			for _, p := range o.IPCIDR {
				builder.AddPrefix(p.Build(netip.Prefix{}))
			}
			s, err := builder.IPSet()
			if err != nil {
				return nil, err
			}
			b = append(b, rsFieldDestIPSet)
			b = appendEncodedIPSet(b, ipset.FromIPSet(s))
		} else if o.IPSet != nil {
			b = append(b, rsFieldDestIPSet)
			b = appendEncodedIPSet(b, o.IPSet)
		}
		if len(o.SourcePort) > 0 {
			b = append(b, rsFieldSourcePorts)
			b = binary.LittleEndian.AppendUint32(b, uint32(len(o.SourcePort)))
			for _, p := range o.SourcePort {
				b = binary.LittleEndian.AppendUint16(b, p)
			}
		}
		if len(o.SourcePortRange) > 0 {
			prs, err := parsePortRangeList(o.SourcePortRange)
			if err != nil {
				return nil, err
			}
			b = append(b, rsFieldSourcePortRanges)
			b = binary.LittleEndian.AppendUint32(b, uint32(len(prs)))
			for _, pr := range prs {
				b = binary.LittleEndian.AppendUint16(b, pr[0])
				b = binary.LittleEndian.AppendUint16(b, pr[1])
			}
		}
		if len(o.Port) > 0 {
			b = append(b, rsFieldDestPorts)
			b = binary.LittleEndian.AppendUint32(b, uint32(len(o.Port)))
			for _, p := range o.Port {
				b = binary.LittleEndian.AppendUint16(b, p)
			}
		}
		if len(o.PortRange) > 0 {
			prs, err := parsePortRangeList(o.PortRange)
			if err != nil {
				return nil, err
			}
			b = append(b, rsFieldDestPortRanges)
			b = binary.LittleEndian.AppendUint32(b, uint32(len(prs)))
			for _, pr := range prs {
				b = binary.LittleEndian.AppendUint16(b, pr[0])
				b = binary.LittleEndian.AppendUint16(b, pr[1])
			}
		}
		if len(o.TunnelSource) > 0 {
			b = append(b, rsFieldTunnelSource)
			b = appendEncodedStrList(b, o.TunnelSource)
		}
		if len(o.TunnelDestination) > 0 {
			b = append(b, rsFieldTunnelDestination)
			b = appendEncodedStrList(b, o.TunnelDestination)
		}
		if len(o.ProcessName) > 0 {
			b = append(b, rsFieldProcessName)
			b = appendEncodedStrList(b, o.ProcessName)
		}
		if len(o.ProcessPath) > 0 {
			b = append(b, rsFieldProcessPath)
			b = appendEncodedStrList(b, o.ProcessPath)
		}
		if len(o.ProcessPathRegex) > 0 {
			b = append(b, rsFieldProcessPathRegex)
			b = appendEncodedStrList(b, o.ProcessPathRegex)
		}
		if len(o.PackageName) > 0 {
			b = append(b, rsFieldPackageName)
			b = appendEncodedStrList(b, o.PackageName)
		}
		if len(o.PackageNameRegex) > 0 {
			b = append(b, rsFieldPackageNameRegex)
			b = appendEncodedStrList(b, o.PackageNameRegex)
		}
		b = append(b, rsFieldEnd)
		return b, nil
	case C.RuleTypeLogical:
		lo := r.LogicalOptions
		if lo.Mode == C.LogicalTypeAnd {
			b = append(b, rsRuleNodeLogicalAnd)
		} else if lo.Mode == C.LogicalTypeOr {
			b = append(b, rsRuleNodeLogicalOr)
		} else {
			return nil, E.New("unknown logical mode: ", lo.Mode)
		}
		if lo.Invert {
			b = append(b, 1)
		} else {
			b = append(b, 0)
		}
		b = binary.LittleEndian.AppendUint32(b, uint32(len(lo.Rules)))
		for _, sub := range lo.Rules {
			var err error
			b, err = appendEncodedHeadlessRule(b, sub)
			if err != nil {
				return nil, err
			}
		}
		return b, nil
	default:
		return nil, E.New("unknown rule type: ", r.Type)
	}
}

func encodeMatchInput(metadata *adapter.InboundContext) []byte {
	var flags byte
	if metadata.ProcessInfo != nil {
		flags |= 1 << 0
	}
	if metadata.DestinationAddressMatchFromResponse {
		flags |= 1 << 1
	}
	if C.IsAndroid {
		flags |= 1 << 2
	}
	if metadata.IPCIDRMatchSource {
		flags |= 1 << 3
	}
	if metadata.IPCIDRAcceptEmpty {
		flags |= 1 << 4
	}
	if metadata.IgnoreDestinationIPCIDRMatch {
		flags |= 1 << 5
	}

	b := make([]byte, 0, 128)
	b = append(b, flags)
	b = binary.LittleEndian.AppendUint16(b, metadata.QueryType)
	b = binary.LittleEndian.AppendUint16(b, metadata.Source.Port)
	b = binary.LittleEndian.AppendUint16(b, metadata.Destination.Port)
	b = appendEncodedStr(b, metadata.Network)

	var domainHost string
	if metadata.Domain != "" {
		domainHost = metadata.Domain
	} else {
		domainHost = metadata.Destination.Fqdn
	}
	b = appendEncodedStr(b, strings.ToLower(domainHost))

	if metadata.Source.Addr.IsValid() {
		sb := metadata.Source.Addr.Unmap().AsSlice()
		b = append(b, byte(len(sb)))
		b = append(b, sb...)
	} else {
		b = append(b, 0)
	}

	var dstAddrs []netip.Addr
	if metadata.DestinationAddressMatchFromResponse {
		dstAddrs = metadata.DNSResponseAddressesForMatch()
	} else if metadata.Destination.IsIP() {
		dstAddrs = []netip.Addr{metadata.Destination.Addr}
	} else if len(metadata.DestinationAddresses) > 0 {
		dstAddrs = metadata.DestinationAddresses
	}
	b = binary.LittleEndian.AppendUint32(b, uint32(len(dstAddrs)))
	for _, a := range dstAddrs {
		if a.IsValid() {
			ab := a.Unmap().AsSlice()
			b = append(b, byte(len(ab)))
			b = append(b, ab...)
		} else {
			b = append(b, 0)
		}
	}

	b = appendEncodedStr(b, metadata.TunnelSource)
	b = appendEncodedStr(b, metadata.TunnelDestination)

	if metadata.ProcessInfo != nil {
		b = appendEncodedStrList(b, metadata.ProcessInfo.ProcessPaths)
		names := make([]string, len(metadata.ProcessInfo.ProcessPaths))
		for i, p := range metadata.ProcessInfo.ProcessPaths {
			names[i] = filepath.Base(p)
		}
		b = appendEncodedStrList(b, names)
		b = appendEncodedStrList(b, metadata.ProcessInfo.PackageNames)
	}
	return b
}
