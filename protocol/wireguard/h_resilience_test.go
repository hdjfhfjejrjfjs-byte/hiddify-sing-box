package wireguard

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/wireguard"
	"github.com/sagernet/sing/common"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/stretchr/testify/require"
)

type hStaticDNSRouter struct {
	adapter.DNSRouter
	addresses []netip.Addr
}

func (r *hStaticDNSRouter) Lookup(ctx context.Context, domain string, options adapter.DNSQueryOptions) ([]netip.Addr, error) {
	return r.addresses, nil
}

func hNewTestWGEndpoint(t *testing.T, addresses []netip.Prefix, dnsAddresses []netip.Addr) *Endpoint {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	logger := log.NewNOPFactory().NewLogger("wg-test")
	outboundDialer := common.Must1(dialer.NewDefault(ctx, option.DialerOptions{}))
	wgEndpoint, err := wireguard.NewEndpoint(wireguard.EndpointOptions{
		Context:    ctx,
		Logger:     logger,
		Dialer:     outboundDialer,
		MTU:        1280,
		Address:    addresses,
		PrivateKey: hKey(t).String(),
		Peers: []wireguard.PeerOptions{{
			Endpoint:   M.ParseSocksaddrHostPort("127.0.0.1", 9),
			PublicKey:  hKey(t).PublicKey().String(),
			AllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")},
		}},
	})
	require.NoError(t, err)
	require.NoError(t, wgEndpoint.Initialize(nil))
	require.NoError(t, wgEndpoint.Start(false))
	t.Cleanup(func() { _ = wgEndpoint.Close() })

	ep := &Endpoint{
		Adapter:        endpoint.NewAdapter(C.TypeWireGuard, "wg-test", []string{N.NetworkTCP, N.NetworkUDP}, nil),
		ctx:            ctx,
		dnsRouter:      &hStaticDNSRouter{addresses: dnsAddresses},
		logger:         logger,
		localAddresses: addresses,
		endpoint:       wgEndpoint,
	}
	ep.started.Store(true)
	return ep
}

func TestH_EndpointFiltersDestinationAddressesByFamily(t *testing.T) {
	mixedDNS := []netip.Addr{
		netip.MustParseAddr("2403:300:a0c:f000::199"),
		netip.MustParseAddr("2403:300:a0c:f100::198"),
		netip.MustParseAddr("17.253.71.197"),
	}
	ep := hNewTestWGEndpoint(t, []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32")}, mixedDNS)

	udpConn, err := ep.DialContext(context.Background(), N.NetworkUDP, M.ParseSocksaddr("captive.apple.com:80"))
	require.NoError(t, err)
	defer udpConn.Close()
	require.Equal(t, "17.253.71.197:80", udpConn.RemoteAddr().String())

	conn, chosen, err := ep.ListenPacketWithDestination(context.Background(), M.ParseSocksaddr("captive.apple.com:80"))
	require.NoError(t, err)
	defer conn.Close()
	require.Equal(t, netip.MustParseAddr("17.253.71.197"), chosen)

	// Literal IPv6 destination on IPv4-only WireGuard endpoint fails cleanly before gVisor.
	_, err = ep.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("[2403:300:a0c:f000::199]:80"))
	require.ErrorContains(t, err, "missing IPv6 local address")
	_, _, err = ep.ListenPacketWithDestination(context.Background(), M.ParseSocksaddr("[2403:300:a0c:f000::199]:80"))
	require.ErrorContains(t, err, "missing IPv6 local address")

	// Domain resolving exclusively to IPv6 on IPv4-only WireGuard endpoint returns one clean error.
	v6OnlyDNS := []netip.Addr{
		netip.MustParseAddr("2403:300:a0c:f000::199"),
		netip.MustParseAddr("2403:300:a0c:f100::198"),
	}
	epNoMatch := hNewTestWGEndpoint(t, []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32")}, v6OnlyDNS)
	_, err = epNoMatch.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("ipv6.example.com:80"))
	require.ErrorContains(t, err, "tunnel has no matching IPv4/IPv6 address family for ipv6.example.com")
	require.False(t, strings.Contains(err.Error(), "|"), err.Error())
}

func TestH_EndpointCloseDuringMultiAddressDialStopsImmediately(t *testing.T) {
	dnsAddrs := []netip.Addr{
		netip.MustParseAddr("17.253.71.197"),
		netip.MustParseAddr("17.253.71.151"),
		netip.MustParseAddr("2403:300:a0c:f000::199"),
		netip.MustParseAddr("2403:300:a0c:f100::198"),
	}
	ep := hNewTestWGEndpoint(t, []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32")}, dnsAddrs)

	go func() {
		time.Sleep(50 * time.Millisecond)
		ep.started.Store(false)
		_ = ep.endpoint.Close()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err := ep.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr("captive.apple.com:80"))
	require.ErrorIs(t, err, net.ErrClosed)
	require.False(t, strings.Contains(err.Error(), "|"), "must not cascade multiple address errors: %v", err)
	require.NotContains(t, err.Error(), "network is unreachable")
}
