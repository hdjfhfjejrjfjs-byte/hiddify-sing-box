package masque

import (
	"net/netip"
	"net/url"
	"runtime"

	"github.com/sagernet/sing-box/hiddify/rustffi"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	capsuleTypeAddressAssign      = 0x01
	capsuleTypeAddressRequest     = 0x02
	capsuleTypeRouteAdvertisement = 0x03

	DefaultPath = "/.well-known/masque/ip/{target}/{ipproto}/"
)

type AssignedAddress struct {
	RequestID uint64
	Prefix    netip.Prefix
}

type AddressRange struct {
	Start    netip.Addr
	End      netip.Addr
	Protocol uint8
}

func (r AddressRange) Contains(address netip.Addr) bool {
	return address.BitLen() == r.Start.BitLen() && r.Start.Compare(address) <= 0 && address.Compare(r.End) <= 0
}

func parseAddresses(payload []byte) ([]AssignedAddress, error) {
	raw, err := rustffi.MasqueParseAddresses(payload)
	if err != nil {
		return nil, err
	}
	out := make([]AssignedAddress, len(raw))
	for i, item := range raw {
		out[i] = AssignedAddress{
			RequestID: item.RequestID,
			Prefix:    item.Prefix,
		}
	}
	return out, nil
}

func parseRoutes(payload []byte) ([]AddressRange, error) {
	raw, err := rustffi.MasqueParseRoutes(payload)
	if err != nil {
		return nil, err
	}
	out := make([]AddressRange, len(raw))
	for i, item := range raw {
		out[i] = AddressRange{
			Start:    item.Start,
			End:      item.End,
			Protocol: item.Protocol,
		}
	}
	return out, nil
}

func newCapsule(capsuleType uint64, payload []byte) *buf.Buffer {
	encoded := rustffi.MasqueEncodeCapsule(capsuleType, payload)
	b := buf.NewSize(len(encoded))
	b.Write(encoded)
	return b
}

func newAddressCapsule(capsuleType uint64, addresses []AssignedAddress) *buf.Buffer {
	in := make([]rustffi.MasqueAssignedAddr, len(addresses))
	for i, a := range addresses {
		in[i] = rustffi.MasqueAssignedAddr{
			RequestID: a.RequestID,
			Prefix:    a.Prefix,
		}
	}
	encoded := rustffi.MasqueEncodeAddressCapsule(capsuleType, in)
	b := buf.NewSize(len(encoded))
	b.Write(encoded)
	return b
}

func newRouteCapsule(routes []AddressRange) *buf.Buffer {
	in := make([]rustffi.MasqueAddrRange, len(routes))
	for i, r := range routes {
		in[i] = rustffi.MasqueAddrRange{
			Start:    r.Start,
			End:      r.End,
			Protocol: r.Protocol,
		}
	}
	encoded := rustffi.MasqueEncodeRouteCapsule(in)
	b := buf.NewSize(len(encoded))
	b.Write(encoded)
	return b
}

func RangesFromPrefixes(prefixes []netip.Prefix, protocol uint8) ([]AddressRange, error) {
	for _, p := range prefixes {
		if !p.IsValid() {
			return nil, E.New("invalid prefix: ", p)
		}
	}
	raw := rustffi.MasqueRangesFromPrefixes(prefixes, protocol)
	out := make([]AddressRange, len(raw))
	for i, r := range raw {
		out[i] = AddressRange{
			Start:    r.Start,
			End:      r.End,
			Protocol: r.Protocol,
		}
	}
	return out, nil
}

// --- Template ---

type Template struct {
	handle uintptr
}

type Scope struct {
	Domain   string
	Prefix   netip.Prefix
	Protocol uint8
}

func ParseTemplate(path string) (*Template, error) {
	handle, err := rustffi.MasqueTemplateNew(path)
	if err != nil {
		return nil, err
	}
	tpl := &Template{handle: handle}
	runtime.SetFinalizer(tpl, func(t *Template) {
		rustffi.MasqueTemplateFree(t.handle)
		t.handle = 0
	})
	return tpl, nil
}

func (t *Template) Expand() string {
	s := rustffi.MasqueTemplateExpand(t.handle)
	runtime.KeepAlive(t)
	return s
}

func (t *Template) Match(requestURL *url.URL) (Scope, bool, error) {
	res, err := rustffi.MasqueTemplateMatch(t.handle, requestURL.EscapedPath(), requestURL.RawQuery)
	runtime.KeepAlive(t)
	if err != nil {
		return Scope{}, true, err
	}
	if !res.Matched {
		return Scope{}, false, nil
	}
	return Scope{
		Domain:   res.Domain,
		Prefix:   res.Prefix,
		Protocol: res.Protocol,
	}, true, nil
}
