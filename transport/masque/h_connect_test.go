package masque

import (
	"context"
	stdtls "crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"
	"golang.org/x/net/http2"

	"github.com/stretchr/testify/require"
)

// hLegs scripts the connects of each HTTP version: an error, a stall until the context ends,
// or a success.
type hLegs struct {
	access   sync.Mutex
	behavior map[bool]string // "ok", "fail", "stall"
	calls    []bool
}

func (l *hLegs) set(http2 bool, behavior string) {
	l.access.Lock()
	l.behavior[http2] = behavior
	l.access.Unlock()
}

func (l *hLegs) connect(ctx context.Context, _ N.Dialer, _ aTLS.Config, _ *quic.Config, _ string, endpoint net.Addr, http2 bool) (net.PacketConn, *http3.Transport, *connectip.Conn, *http.Response, error) {
	l.access.Lock()
	l.calls = append(l.calls, http2)
	behavior := l.behavior[http2]
	l.access.Unlock()
	switch behavior {
	case "ok":
		return nil, nil, &connectip.Conn{}, &http.Response{StatusCode: http.StatusOK}, nil
	case "stall":
		<-ctx.Done()
		return nil, nil, nil, nil, ctx.Err()
	}
	return nil, nil, nil, nil, errors.New("refused")
}

func (l *hLegs) reset() []bool {
	l.access.Lock()
	defer l.access.Unlock()
	calls := l.calls
	l.calls = nil
	return calls
}

func hAutoTunnel(t *testing.T, legs *hLegs) *Tunnel {
	t.Helper()
	original, delay := connectTunnel, autoFallbackDelay
	connectTunnel, autoFallbackDelay = legs.connect, 100*time.Millisecond
	t.Cleanup(func() { connectTunnel, autoFallbackDelay = original, delay })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	return &Tunnel{
		ctx:      ctx,
		logger:   log.NewNOPFactory().NewLogger("masque"),
		options:  TunnelOptions{Mode: ModeAuto, Endpoint: &net.UDPAddr{Port: 443}, H2Endpoint: &net.TCPAddr{Port: 443}},
		failures: make(map[bool]int),
	}
}

// HTTP/3 that stays silent gives way to HTTP/2 after the delay; HTTP/2 is then remembered.
func TestH_AutoFallsBackFromSilentHTTP3(t *testing.T) {
	legs := &hLegs{behavior: map[bool]string{false: "stall", true: "ok"}}
	tunnel := hAutoTunnel(t, legs)
	start := time.Now()
	conn, err := tunnel.connect()
	require.NoError(t, err)
	require.True(t, conn.http2)
	require.GreaterOrEqual(t, time.Since(start), autoFallbackDelay)
	require.Equal(t, []bool{false, true}, legs.reset())
	require.True(t, tunnel.rememberedHTTP2())

	// remembered: the next connect goes straight to HTTP/2
	_, err = tunnel.connect()
	require.NoError(t, err)
	require.Equal(t, []bool{true}, legs.reset())
}

// A fast HTTP/3 error starts HTTP/2 at once.
func TestH_AutoFallsBackFromFailedHTTP3(t *testing.T) {
	legs := &hLegs{behavior: map[bool]string{false: "fail", true: "ok"}}
	tunnel := hAutoTunnel(t, legs)
	start := time.Now()
	conn, err := tunnel.connect()
	require.NoError(t, err)
	require.True(t, conn.http2)
	require.Less(t, time.Since(start), autoFallbackDelay)
}

// An HTTP/3 win clears the HTTP/2 memory; the HTTP/2 window grows with each HTTP/2 win in a row.
func TestH_AutoMemory(t *testing.T) {
	legs := &hLegs{behavior: map[bool]string{false: "fail", true: "ok"}}
	tunnel := hAutoTunnel(t, legs)
	_, err := tunnel.connect()
	require.NoError(t, err)
	require.Equal(t, 1, tunnel.http2Step)
	firstUntil := tunnel.http2Until

	// the window passed: HTTP/3 is tried again, fails, HTTP/2 wins a longer window
	tunnel.http2Until = time.Now().Add(-time.Second)
	legs.reset()
	_, err = tunnel.connect()
	require.NoError(t, err)
	require.Equal(t, []bool{false, true}, legs.reset())
	require.Equal(t, 2, tunnel.http2Step)
	require.Greater(t, tunnel.http2Until.Sub(time.Now()), firstUntil.Sub(time.Now()))

	// HTTP/3 works again after the window: memory cleared
	tunnel.http2Until = time.Now().Add(-time.Second)
	legs.set(false, "ok")
	conn, err := tunnel.connect()
	require.NoError(t, err)
	require.False(t, conn.http2)
	require.Equal(t, 0, tunnel.http2Step)
	require.False(t, tunnel.rememberedHTTP2())
}

// A remembered HTTP/2 that fails is forgotten, and HTTP/3 is tried in the same connect.
func TestH_AutoRememberedHTTP2Fails(t *testing.T) {
	legs := &hLegs{behavior: map[bool]string{false: "fail", true: "ok"}}
	tunnel := hAutoTunnel(t, legs)
	_, err := tunnel.connect()
	require.NoError(t, err)
	legs.reset()
	legs.set(true, "fail")
	legs.set(false, "ok")
	conn, err := tunnel.connect()
	require.NoError(t, err)
	require.False(t, conn.http2)
	require.Equal(t, []bool{true, false}, legs.reset())
}

// Both versions failing report both errors.
func TestH_AutoBothFail(t *testing.T) {
	legs := &hLegs{behavior: map[bool]string{false: "fail", true: "fail"}}
	tunnel := hAutoTunnel(t, legs)
	_, err := tunnel.connect()
	require.Error(t, err)
}

// After failoverAfter failures in a row the tunnel asks for another endpoint, and reports
// successes to the scores.
func TestH_TunnelFailover(t *testing.T) {
	legs := &hLegs{behavior: map[bool]string{false: "fail", true: "fail"}}
	tunnel := hAutoTunnel(t, legs)
	tunnel.options.Mode = ModeHTTP3
	replacement := &net.UDPAddr{IP: net.IPv4(162, 159, 198, 2), Port: 8443}
	var asked []net.Addr
	var connected []net.Addr
	tunnel.SetFailover(func(endpoint net.Addr, http2 bool, elapsed time.Duration) {
		connected = append(connected, endpoint)
	}, func(failed net.Addr, http2 bool) net.Addr {
		asked = append(asked, failed)
		return replacement
	})
	for range failoverAfter {
		_, err := tunnel.connect()
		require.Error(t, err)
	}
	require.Len(t, asked, 1)
	require.Equal(t, replacement, tunnel.options.Endpoint)
	legs.set(false, "ok")
	_, err := tunnel.connect()
	require.NoError(t, err)
	require.Equal(t, []net.Addr{replacement}, connected)
}

// FailoverAfter: 1 rotates immediately on the first failed connect instead of waiting for 2.
func TestH_TunnelFailoverAfterOne(t *testing.T) {
	legs := &hLegs{behavior: map[bool]string{false: "fail", true: "fail"}}
	tunnel := hAutoTunnel(t, legs)
	tunnel.options.Mode = ModeHTTP2
	tunnel.options.Endpoint = &net.TCPAddr{IP: net.IPv4(162, 159, 198, 2), Port: 443}
	tunnel.options.H2Endpoint = nil
	tunnel.options.FailoverAfter = 1

	nextAddr := &net.TCPAddr{IP: net.ParseIP("2606:4700:103::2"), Port: 443}
	var asked []net.Addr
	tunnel.SetFailover(nil, func(failed net.Addr, http2 bool) net.Addr {
		require.True(t, http2)
		asked = append(asked, failed)
		return nextAddr
	})

	_, err := tunnel.connect()
	require.Error(t, err)
	require.Len(t, asked, 1, "FailoverAfter: 1 must rotate on the very first failure")
	require.Equal(t, nextAddr, tunnel.options.Endpoint)

	legs.set(true, "ok")
	_, err = tunnel.connect()
	require.NoError(t, err)
}

type hConnectTLSClient struct {
	config *stdtls.Config
}

func (c *hConnectTLSClient) ServerName() string                 { return c.config.ServerName }
func (c *hConnectTLSClient) SetServerName(name string)          { c.config.ServerName = name }
func (c *hConnectTLSClient) NextProtos() []string               { return c.config.NextProtos }
func (c *hConnectTLSClient) SetNextProtos(nextProto []string)   { c.config.NextProtos = nextProto }
func (c *hConnectTLSClient) STDConfig() (*stdtls.Config, error) { return c.config, nil }
func (c *hConnectTLSClient) Client(conn net.Conn) (aTLS.Conn, error) {
	return stdtls.Client(conn, c.config), nil
}
func (c *hConnectTLSClient) Clone() aTLS.Config                        { return &hConnectTLSClient{config: c.config.Clone()} }
func (c *hConnectTLSClient) HandshakeTimeout() time.Duration           { return 0 }
func (c *hConnectTLSClient) SetHandshakeTimeout(timeout time.Duration) {}

type hProxyErrorDialer struct {
	dialFn func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error)
}

func (d *hProxyErrorDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return d.dialFn(ctx, network, destination)
}

func (d *hProxyErrorDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("unsupported")
}

// newHTTP2Client includes the dialed TCP endpoint IP:port on dialer failure while preserving
// IsRejected on TLS alerts and surfacing *StatusError on non-200 HTTP/2 CONNECT responses.
func TestH_ConnectTunnelHTTP2DialErrorAndStatusError(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	tlsClient := &hConnectTLSClient{config: &stdtls.Config{
		InsecureSkipVerify: true,
		ServerName:         "consumer-masque.cloudflareclient.com",
		NextProtos:         []string{"h2"},
	}}
	target := &net.TCPAddr{IP: net.IPv4(162, 159, 198, 2), Port: 443}

	// 1. Detour TCP dial error clearly reports "dial tcp 162.159.198.2:443: ...".
	proxyErrDialer := &hProxyErrorDialer{
		dialFn: func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
			return nil, errors.New("unexpected status: 502 Bad Gateway")
		},
	}
	_, _, _, _, err := ConnectTunnel(ctx, proxyErrDialer, tlsClient, DefaultQuicConfig(0, 0), DefaultConnectURI, target, true)
	require.Error(t, err)
	require.ErrorContains(t, err, "dial tcp 162.159.198.2:443: unexpected status: 502 Bad Gateway")
	require.False(t, IsRejected(err))

	// 2. Local TLS + HTTP/2 server returning 502 Bad Gateway wraps *StatusError (not rejected),
	// and 403 Forbidden wraps *StatusError (IsRejected == true).
	privDER, _, err := GenerateEcKeyPair()
	require.NoError(t, err)
	ecKey, err := x509.ParseECPrivateKey(privDER)
	require.NoError(t, err)
	rawListener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer rawListener.Close()

	certChain, err := GenerateCert(ecKey, &ecKey.PublicKey)
	require.NoError(t, err)
	tlsListener := stdtls.NewListener(rawListener, &stdtls.Config{
		Certificates: []stdtls.Certificate{{Certificate: certChain, PrivateKey: ecKey}},
		NextProtos:   []string{"h2"},
	})
	var codeMu sync.Mutex
	responseCode := http.StatusBadGateway
	h2s := &http2.Server{}
	go func() {
		for {
			c, acceptErr := tlsListener.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				if tlsConn, ok := conn.(*stdtls.Conn); ok {
					if err := tlsConn.Handshake(); err != nil {
						return
					}
				}
				h2s.ServeConn(conn, &http2.ServeConnOpts{
					Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						codeMu.Lock()
						code := responseCode
						codeMu.Unlock()
						w.WriteHeader(code)
						if f, ok := w.(http.Flusher); ok {
							f.Flush()
						}
					}),
				})
			}(c)
		}
	}()

	localTarget := tlsListener.Addr().(*net.TCPAddr)
	_, _, _, _, err = ConnectTunnel(ctx, N.SystemDialer, tlsClient, DefaultQuicConfig(0, 0), DefaultConnectURI, localTarget, true)
	require.Error(t, err)
	var statusErr *StatusError
	require.ErrorAs(t, err, &statusErr)
	require.Equal(t, http.StatusBadGateway, statusErr.Status)
	require.False(t, IsRejected(err))

	codeMu.Lock()
	responseCode = http.StatusForbidden
	codeMu.Unlock()
	_, _, _, _, err = ConnectTunnel(ctx, N.SystemDialer, tlsClient, DefaultQuicConfig(0, 0), DefaultConnectURI, localTarget, true)
	require.Error(t, err)
	require.ErrorAs(t, err, &statusErr)
	require.Equal(t, http.StatusForbidden, statusErr.Status)
	require.True(t, IsRejected(err))
}
