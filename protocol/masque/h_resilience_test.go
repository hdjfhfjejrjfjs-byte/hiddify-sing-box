//go:build with_gvisor

package masque

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/transport/masque"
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

func hNewReadyOutbound(t *testing.T, addresses []netip.Prefix, dnsAddresses []netip.Addr) (*Outbound, *masque.Tunnel) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	logger := log.NewNOPFactory().NewLogger("masque")
	tunnel, err := masque.NewTunnel(ctx, logger, masque.TunnelOptions{
		Address: addresses,
	})
	require.NoError(t, err)
	t.Cleanup(func() { tunnel.Close() })
	require.NoError(t, tunnel.Start(false))

	await := make(chan struct{})
	close(await)
	out := &Outbound{
		ctx:       ctx,
		dnsRouter: &hStaticDNSRouter{addresses: dnsAddresses},
		logger:    logger,
		tunnel:    tunnel,
		done:      make(chan struct{}),
		await:     await,
	}
	return out, tunnel
}

// An IPv4-only MASQUE tunnel skips IPv6 DNS records instead of hitting gVisor with "network is
// unreachable", and returns a clean single error when no address matches its local family.
func TestH_OutboundFiltersDestinationAddressesByFamily(t *testing.T) {
	mixedDNS := []netip.Addr{
		netip.MustParseAddr("2403:300:a0c:f000::199"),
		netip.MustParseAddr("2403:300:a0c:f100::198"),
		netip.MustParseAddr("17.253.71.197"),
	}
	out, _ := hNewReadyOutbound(t, []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32")}, mixedDNS)

	udpConn, err := out.DialContext(context.Background(), N.NetworkUDP, M.ParseSocksaddr("captive.apple.com:80"))
	require.NoError(t, err)
	defer udpConn.Close()
	require.Equal(t, "17.253.71.197:80", udpConn.RemoteAddr().String())

	conn, chosen, err := out.ListenPacketWithDestination(context.Background(), M.ParseSocksaddr("captive.apple.com:80"))
	require.NoError(t, err)
	defer conn.Close()
	require.Equal(t, netip.MustParseAddr("17.253.71.197"), chosen)

	// Literal IPv6 destination on IPv4-only tunnel fails cleanly before gVisor.
	_, err = out.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("[2403:300:a0c:f000::199]:80"))
	require.ErrorContains(t, err, "missing IPv6 local address")
	_, _, err = out.ListenPacketWithDestination(context.Background(), M.ParseSocksaddr("[2403:300:a0c:f000::199]:80"))
	require.ErrorContains(t, err, "missing IPv6 local address")

	// Domain resolving exclusively to IPv6 on IPv4-only tunnel returns one clean error.
	v6OnlyDNS := []netip.Addr{
		netip.MustParseAddr("2403:300:a0c:f000::199"),
		netip.MustParseAddr("2403:300:a0c:f100::198"),
	}
	outNoMatch, _ := hNewReadyOutbound(t, []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32")}, v6OnlyDNS)
	_, err = outNoMatch.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("ipv6.example.com:80"))
	require.ErrorContains(t, err, "tunnel has no matching IPv4/IPv6 address family for ipv6.example.com")
	require.False(t, strings.Contains(err.Error(), "|"), err.Error())
}

// Closing the MASQUE outbound or tunnel mid-dial stops multi-address serial dialing immediately
// with net.ErrClosed instead of cascading "broken pipe | network is unreachable | ...".
func TestH_OutboundCloseDuringMultiAddressDialStopsImmediately(t *testing.T) {
	dnsAddrs := []netip.Addr{
		netip.MustParseAddr("17.253.71.197"),
		netip.MustParseAddr("17.253.71.151"),
		netip.MustParseAddr("2403:300:a0c:f000::199"),
		netip.MustParseAddr("2403:300:a0c:f100::198"),
	}
	out, _ := hNewReadyOutbound(t, []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32")}, dnsAddrs)

	// Close outbound 50ms after multi-address TCP dial starts (while 17.253.71.197:80 is in SYN wait).
	go func() {
		time.Sleep(50 * time.Millisecond)
		_ = out.Close()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err := out.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr("captive.apple.com:80"))
	require.ErrorIs(t, err, net.ErrClosed)
	require.False(t, strings.Contains(err.Error(), "|"), "must not cascade multiple address errors: %v", err)
	require.NotContains(t, err.Error(), "network is unreachable")
	require.NotContains(t, err.Error(), "broken pipe")

	// Dialing an already-closed outbound also fails immediately with net.ErrClosed.
	_, err = out.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("captive.apple.com:80"))
	require.ErrorIs(t, err, net.ErrClosed)
}
