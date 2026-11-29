package masque

import (
	"net/netip"
	"net/url"
	"testing"

	transportHTTP "github.com/sagernet/sing-box/transport/http"
	"github.com/stretchr/testify/require"
)

func TestH_MasqueCapsuleAndTemplateRoundTrip(t *testing.T) {
	p4 := netip.MustParsePrefix("10.10.0.0/16")
	p6 := netip.MustParsePrefix("fd00::/64")

	addrCap := newAddressCapsule(capsuleTypeAddressAssign, []AssignedAddress{
		{RequestID: 1, Prefix: p4},
		{RequestID: 2, Prefix: p6},
	})
	defer addrCap.Release()
	b := addrCap.Bytes()
	ct, n1, ok := transportHTTP.DecodeVarint(b)
	require.True(t, ok)
	require.Equal(t, uint64(capsuleTypeAddressAssign), ct)
	clen, n2, ok := transportHTTP.DecodeVarint(b[n1:])
	require.True(t, ok)
	gotAddrs, err := parseAddresses(b[n1+n2 : n1+n2+int(clen)])
	require.NoError(t, err)
	require.Equal(t, []AssignedAddress{
		{RequestID: 1, Prefix: p4},
		{RequestID: 2, Prefix: p6},
	}, gotAddrs)

	routes, err := RangesFromPrefixes([]netip.Prefix{
		netip.MustParsePrefix("192.168.0.0/24"),
		netip.MustParsePrefix("192.168.1.0/24"),
		netip.MustParsePrefix("2001:db8::/32"),
	}, 17)
	require.NoError(t, err)
	require.Len(t, routes, 2)
	require.True(t, routes[0].Contains(netip.MustParseAddr("192.168.1.200")))

	routeCap := newRouteCapsule(routes)
	defer routeCap.Release()
	rb := routeCap.Bytes()
	rct, rn1, ok := transportHTTP.DecodeVarint(rb)
	require.True(t, ok)
	require.Equal(t, uint64(capsuleTypeRouteAdvertisement), rct)
	rclen, rn2, ok := transportHTTP.DecodeVarint(rb[rn1:])
	require.True(t, ok)
	gotRoutes, err := parseRoutes(rb[rn1+rn2 : rn1+rn2+int(rclen)])
	require.NoError(t, err)
	require.Equal(t, routes, gotRoutes)

	tpl, err := ParseTemplate("/masque/{target}/{ipproto}")
	require.NoError(t, err)
	require.Equal(t, "/masque/*/*", tpl.Expand())

	u, err := url.Parse("https://example.com/masque/2001%3Adb8%3A%3A%2F32/6")
	require.NoError(t, err)
	scope, matched, err := tpl.Match(u)
	require.NoError(t, err)
	require.True(t, matched)
	require.Equal(t, netip.MustParsePrefix("2001:db8::/32"), scope.Prefix)
	require.Equal(t, uint8(6), scope.Protocol)
}
