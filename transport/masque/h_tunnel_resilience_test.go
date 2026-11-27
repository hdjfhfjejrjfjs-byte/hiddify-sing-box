//go:build with_gvisor

package masque

import (
	"context"
	stdtls "crypto/tls"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"
	"github.com/stretchr/testify/require"
)

func TestH_TunnelAddressFamilies(t *testing.T) {
	v4Only, err := NewTunnel(context.Background(), log.NewNOPFactory().NewLogger("masque"), TunnelOptions{
		Address: []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32")},
	})
	require.NoError(t, err)
	defer v4Only.Close()
	require.True(t, v4Only.HasIPv4())
	require.False(t, v4Only.HasIPv6())
	_, err = v4Only.ListenPacket(context.Background(), M.ParseSocksaddr("[2001:db8::1]:443"))
	require.ErrorContains(t, err, "missing IPv6 local address")

	v6Only, err := NewTunnel(context.Background(), log.NewNOPFactory().NewLogger("masque"), TunnelOptions{
		Address: []netip.Prefix{netip.MustParsePrefix("fd01::2/128")},
	})
	require.NoError(t, err)
	defer v6Only.Close()
	require.False(t, v6Only.HasIPv4())
	require.True(t, v6Only.HasIPv6())
	_, err = v6Only.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("17.253.71.197:80"))
	require.ErrorContains(t, err, "missing IPv4 local address")

	dual, err := NewTunnel(context.Background(), log.NewNOPFactory().NewLogger("masque"), TunnelOptions{
		Address: []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32"), netip.MustParsePrefix("fd01::2/128")},
	})
	require.NoError(t, err)
	defer dual.Close()
	require.True(t, dual.HasIPv4())
	require.True(t, dual.HasIPv6())
}

// Closing stackDevice mid-dial returns net.ErrClosed rather than gVisor's "broken pipe", and
// subsequent dials on the closed stack return net.ErrClosed rather than "network is unreachable".
func TestH_StackDeviceClosedReturnsErrClosed(t *testing.T) {
	tunnel := hNewStackTunnel(t)

	synSent := make(chan struct{})
	go func() {
		buf := make([]byte, 1500)
		if _, err := tunnel.tunnelDevice.ReadPacket(buf); err == nil {
			close(synSent)
		}
	}()

	dialErrCh := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err := tunnel.tunDevice.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr("17.253.71.197:80"))
		dialErrCh <- err
	}()

	select {
	case <-synSent:
	case <-time.After(2 * time.Second):
		t.Fatal("SYN packet never left stackDevice")
	}

	require.NoError(t, tunnel.tunDevice.Close())

	select {
	case err := <-dialErrCh:
		require.ErrorIs(t, err, net.ErrClosed)
	case <-time.After(2 * time.Second):
		t.Fatal("in-flight DialContext hung after stackDevice.Close")
	}

	_, err := tunnel.tunDevice.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("17.253.71.151:80"))
	require.ErrorIs(t, err, net.ErrClosed)
	_, err = tunnel.tunDevice.ListenPacket(context.Background(), M.ParseSocksaddr("17.253.71.151:53"))
	require.ErrorIs(t, err, net.ErrClosed)
}

// When the initial MASQUE connect fails (e.g. HTTP 403), DialContext surfaces that error
// immediately instead of hanging in gVisor SYN retransmission until TCPTimeout / ctx.Done().
func TestH_TunnelWaitConnectedSurfacesConnectError(t *testing.T) {
	original := connectTunnel
	connectTunnel = func(ctx context.Context, _ N.Dialer, _ aTLS.Config, _ *quic.Config, _ string, _ net.Addr, _ bool) (net.PacketConn, *http3.Transport, *connectip.Conn, *http.Response, error) {
		time.Sleep(30 * time.Millisecond)
		return nil, nil, nil, &http.Response{StatusCode: http.StatusForbidden, Status: "403 Forbidden"}, nil
	}
	t.Cleanup(func() { connectTunnel = original })

	tunnel, err := NewTunnel(context.Background(), log.NewNOPFactory().NewLogger("masque"), TunnelOptions{
		Address:        []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32")},
		Endpoint:       &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443},
		H2Endpoint:     &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443},
		Mode:           ModeHTTP2,
		ReconnectDelay: 5 * time.Second,
		TLSConfig:      &hTLSClient{config: &stdtls.Config{InsecureSkipVerify: true, ServerName: "example.com", NextProtos: []string{"h2"}}},
	})
	require.NoError(t, err)
	defer tunnel.Close()
	require.NoError(t, tunnel.Start(false))
	require.NoError(t, tunnel.Start(true))

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	start := time.Now()
	_, err = tunnel.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr("17.253.71.197:80"))
	require.Error(t, err)
	require.ErrorContains(t, err, "403 Forbidden")
	require.Less(t, time.Since(start), time.Second, "DialContext should fail immediately when connect fails")
}
