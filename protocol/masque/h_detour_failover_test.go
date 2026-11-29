package masque

import (
	"context"
	"crypto/ecdsa"
	stdtls "crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/htest"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/cloudflare"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/masque"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
)

type hLocalMASQUEH2Server struct {
	addr      netip.AddrPort
	serverKey *ecdsa.PrivateKey
	pubPEM    string
	status    atomic.Int32
	requests  atomic.Int32
}

func startLocalMASQUEH2Server(t *testing.T, initialStatus int) *hLocalMASQUEH2Server {
	t.Helper()
	serverKey, _, pubPEM := hECKeys(t)
	certChain, err := masque.GenerateCert(serverKey, &serverKey.PublicKey)
	require.NoError(t, err)

	rawListener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	tlsListener := stdtls.NewListener(rawListener, &stdtls.Config{
		Certificates: []stdtls.Certificate{{
			Certificate: certChain,
			PrivateKey:  serverKey,
		}},
		NextProtos: []string{"h2"},
		MinVersion: stdtls.VersionTLS13,
	})
	t.Cleanup(func() { _ = tlsListener.Close() })

	srv := &hLocalMASQUEH2Server{
		addr:      tlsListener.Addr().(*net.TCPAddr).AddrPort(),
		serverKey: serverKey,
		pubPEM:    pubPEM,
	}
	srv.status.Store(int32(initialStatus))

	h2s := &http2.Server{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srv.requests.Add(1)
		code := int(srv.status.Load())
		w.WriteHeader(code)
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		if code >= 200 && code <= 299 {
			_, _ = io.Copy(io.Discard, r.Body)
		}
	})

	go func() {
		for {
			conn, acceptErr := tlsListener.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				if tlsConn, ok := c.(*stdtls.Conn); ok {
					if err := tlsConn.Handshake(); err != nil {
						return
					}
				}
				h2s.ServeConn(c, &http2.ServeConnOpts{Handler: handler})
			}(conn)
		}
	}()
	return srv
}

type hDetourManager struct {
	adapter.OutboundManager
	outbounds map[string]adapter.Outbound
}

func (m *hDetourManager) Outbound(tag string) (adapter.Outbound, bool) {
	out, ok := m.outbounds[tag]
	return out, ok
}

type hDetourOutbound struct {
	outbound.Adapter
	dialFn func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error)

	mu    sync.Mutex
	dials []string
}

func newHDetourOutbound(tag string, dialFn func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error)) *hDetourOutbound {
	return &hDetourOutbound{
		Adapter: outbound.NewAdapter(C.TypeSOCKS, tag, []string{N.NetworkTCP, N.NetworkUDP}, nil),
		dialFn:  dialFn,
	}
}

func (o *hDetourOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	o.mu.Lock()
	o.dials = append(o.dials, network+" "+destination.String())
	o.mu.Unlock()
	return o.dialFn(ctx, network, destination)
}

func (o *hDetourOutbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	o.mu.Lock()
	o.dials = append(o.dials, "udp "+destination.String())
	o.mu.Unlock()
	return nil, errors.New("udp unsupported on test detour")
}

func (o *hDetourOutbound) recordedDials() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]string(nil), o.dials...)
}

func (o *hDetourOutbound) resetDials() {
	o.mu.Lock()
	o.dials = nil
	o.mu.Unlock()
}

// Zero False Positives ("假阳性"): a TLS 1.3 + h2 server with the pinned ECDSA public key that
// finishes the TLS handshake and then answers CONNECT-IP with 502 Bad Gateway or 403 Forbidden
// MUST fail ProbeWARP (never report MASQUE as working), and succeed once it answers 200 OK.
func TestH_ProbeWARPRejectsHTTP2Non200StatusNoFalsePositive(t *testing.T) {
	clearDetourEndpointCache()
	t.Cleanup(clearDetourEndpointCache)

	srv := startLocalMASQUEH2Server(t, http.StatusBadGateway)
	_, clientPrivB64, _ := hECKeys(t)
	cfg := &Config{
		ID:             "dev-fp-check",
		PrivateKey:     clientPrivB64,
		EndpointPubKey: srv.pubPEM,
		EndpointV4:     srv.addr.Addr().String(),
		EndpointH2V4:   srv.addr.Addr().String(),
		EndpointPort:   int(srv.addr.Port()),
		IPv4:           "172.16.0.2",
	}
	opts := option.MASQUEOutboundOptions{
		VHTTP: masque.ModeHTTP2,
	}
	peer := M.SocksaddrFromNetIP(srv.addr)
	logger := log.NewNOPFactory().NewLogger("masque")

	// 1. 502 Bad Gateway after successful TLS 1.3 + pinned cert handshake -> MUST fail with 502!
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := ProbeWARP(ctx, logger, opts, cfg, peer)
	require.Error(t, err, "502 Bad Gateway on CONNECT-IP must NOT be a false-positive ProbeWARP success")
	require.ErrorContains(t, err, "502")
	var statusErr *masque.StatusError
	require.ErrorAs(t, err, &statusErr)
	require.Equal(t, http.StatusBadGateway, statusErr.Status)
	require.False(t, masque.IsRejected(err))
	require.GreaterOrEqual(t, srv.requests.Load(), int32(1))

	// 2. 403 Forbidden after TLS handshake -> MUST fail and classify as rejected!
	srv.status.Store(http.StatusForbidden)
	_, err = ProbeWARP(ctx, logger, opts, cfg, peer)
	require.Error(t, err)
	require.ErrorContains(t, err, "403")
	require.True(t, masque.IsRejected(err))

	// 3. 200 OK -> ProbeWARP succeeds and closes the probe stream cleanly!
	srv.status.Store(http.StatusOK)
	rtt, err := ProbeWARP(ctx, logger, opts, cfg, peer)
	require.NoError(t, err)
	require.Greater(t, rtt, time.Duration(0))
}

// Detour Candidate Failover: when primary 162.159.198.2:443 fails in the detour proxy with
// "unexpected status: 502 Bad Gateway" while secondary [2606:4700:103::2]:443 reaches a working
// CONNECT-IP server (200 OK), BOTH ProbeWARP AND Outbound/Tunnel (with FailoverAfter: 1) rotate
// past the broken primary candidate and connect on [2606:4700:103::2]:443.
func TestH_DetourFailoverProbeWARPAndOutbound(t *testing.T) {
	clearDetourEndpointCache()
	t.Cleanup(clearDetourEndpointCache)

	srv := startLocalMASQUEH2Server(t, http.StatusOK)
	_, clientPrivB64, _ := hECKeys(t)
	cfg := &Config{
		ID:             "dev-detour-failover",
		PrivateKey:     clientPrivB64,
		EndpointPubKey: srv.pubPEM,
		EndpointV4:     "162.159.198.1",
		EndpointV6:     "2606:4700:103::1",
		EndpointH2V4:   cloudflare.DefaultEndpointH2V4,
		EndpointH2V6:   cloudflare.DefaultEndpointH2V6,
		IPv4:           "172.16.0.2",
		IPv6:           "2606:4700:110:8a36::1",
	}

	detour := newHDetourOutbound("proxy-out", func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
		switch destination.String() {
		case "162.159.198.2:443":
			return nil, errors.New("unexpected status: 502 Bad Gateway")
		case "[2606:4700:103::2]:443":
			var d net.Dialer
			return d.DialContext(ctx, "tcp", srv.addr.String())
		default:
			return nil, errors.New("connection refused")
		}
	})
	baseCtx := service.ContextWith[adapter.OutboundManager](context.Background(), &hDetourManager{
		outbounds: map[string]adapter.Outbound{"proxy-out": detour},
	})
	opts := option.MASQUEOutboundOptions{
		DialerOptions:  option.DialerOptions{Detour: "proxy-out"},
		VHTTP:          masque.ModeHTTP2,
		ReconnectDelay: badoption.Duration(30 * time.Millisecond),
	}
	logger := log.NewNOPFactory().NewLogger("masque")

	// Part A: ProbeWARP fails on 162.159.198.2:443 (502), advances to [2606:4700:103::2]:443, and succeeds (200 OK).
	probeCtx, probeCancel := context.WithTimeout(baseCtx, 5*time.Second)
	defer probeCancel()
	rtt, err := ProbeWARP(probeCtx, logger, opts, cfg, M.Socksaddr{})
	require.NoError(t, err)
	require.Greater(t, rtt, time.Duration(0))
	require.Equal(t, []string{
		"tcp 162.159.198.2:443",
		"tcp [2606:4700:103::2]:443",
	}, detour.recordedDials())

	// Rotator created after ProbeWARP starts directly on the remembered winning candidate [2606:4700:103::2]:443.
	seededRotator := newDetourEndpointRotator(cfg, opts)
	initialH2, err := seededRotator.InitialEndpoint(true)
	require.NoError(t, err)
	require.Equal(t, "[2606:4700:103::2]:443", initialH2.String())

	// Part B: Clear winner cache so Outbound starts cold on 162.159.198.2:443 without prior ProbeWARP,
	// proving FailoverAfter: 1 rotates immediately on the first failed connect and establishes the tunnel.
	clearDetourEndpointCache()
	detour.resetDials()

	coldRotator := newDetourEndpointRotator(cfg, opts)
	coldInitial, err := coldRotator.InitialEndpoint(true)
	require.NoError(t, err)
	require.Equal(t, "162.159.198.2:443", coldInitial.String())

	// Check whether gVisor stack is compiled into this test binary; if so, verify full Outbound end-to-end!
	outCtx, outCancel := context.WithTimeout(baseCtx, 5*time.Second)
	defer outCancel()
	probeTun, gvisorCheckErr := masque.NewTunnel(outCtx, logger, masque.TunnelOptions{
		Address: []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32")},
	})
	if probeTun != nil {
		_ = probeTun.Close()
	}
	if gvisorCheckErr == nil || !strings.Contains(gvisorCheckErr.Error(), "gVisor is not included") {
		require.NoError(t, gvisorCheckErr)
		out, err := NewWARPOutbound(outCtx, logger, "masque-detour", opts, cfg, M.Socksaddr{}, "detour-key")
		require.NoError(t, err)
		t.Cleanup(func() { _ = htest.Close(out) })
		require.NoError(t, htest.StartAll(out))

		require.Eventually(t, func() bool {
			return out.Status() == adapter.StatusReady
		}, 3*time.Second, 20*time.Millisecond, "Outbound must fail over from 162.159.198.2:443 to [2606:4700:103::2]:443 and become Ready")

		dials := detour.recordedDials()
		require.GreaterOrEqual(t, len(dials), 2)
		require.Equal(t, "tcp 162.159.198.2:443", dials[0])
		require.Equal(t, "tcp [2606:4700:103::2]:443", dials[1])

		winner, ok := rememberedDetourEndpoint(opts, cfg, true)
		require.True(t, ok)
		require.Equal(t, netip.MustParseAddrPort("[2606:4700:103::2]:443"), winner)
	} else {
		// Even without -tags with_gvisor, verify end-to-end ConnectTunnel + coldRotator rotation!
		tlsCfg, err := warpTLS(outCtx, logger, opts, cfg)
		require.NoError(t, err)
		ep, err := coldRotator.InitialEndpoint(true)
		require.NoError(t, err)
		_, _, _, _, err = masque.ConnectTunnel(outCtx, detour, tlsCfg, masque.DefaultQuicConfig(30*time.Second, 0), masque.DefaultConnectURI, ep, true)
		require.Error(t, err)
		require.ErrorContains(t, err, "dial tcp 162.159.198.2:443: unexpected status: 502 Bad Gateway")

		nextEp := coldRotator.NextEndpoint(ep, true)
		require.NotNil(t, nextEp)
		require.Equal(t, "[2606:4700:103::2]:443", nextEp.String())
		_, _, ipConn, rsp, err := masque.ConnectTunnel(outCtx, detour, tlsCfg, masque.DefaultQuicConfig(30*time.Second, 0), masque.DefaultConnectURI, nextEp, true)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, rsp.StatusCode)
		_ = ipConn.Close()
		coldRotator.OnConnected(nextEp, true, 10*time.Millisecond)
	}
}

// A hanging primary candidate (blackholed TCP SYN) is bounded by detourCandidateProbeTimeout so
// ProbeWARP still reaches working secondary candidates within ctx.
func TestH_ProbeWARPDetourCandidateTimeoutAdvances(t *testing.T) {
	clearDetourEndpointCache()
	t.Cleanup(clearDetourEndpointCache)

	origTimeout := detourCandidateProbeTimeout
	detourCandidateProbeTimeout = 60 * time.Millisecond
	t.Cleanup(func() { detourCandidateProbeTimeout = origTimeout })

	srv := startLocalMASQUEH2Server(t, http.StatusOK)
	_, clientPrivB64, _ := hECKeys(t)
	cfg := &Config{
		ID:             "dev-stall-check",
		PrivateKey:     clientPrivB64,
		EndpointPubKey: srv.pubPEM,
		EndpointV4:     "162.159.198.1",
		EndpointV6:     "2606:4700:103::1",
		EndpointH2V4:   cloudflare.DefaultEndpointH2V4,
		EndpointH2V6:   cloudflare.DefaultEndpointH2V6,
		IPv4:           "172.16.0.2",
	}

	detour := newHDetourOutbound("stall-proxy", func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
		if destination.String() == "162.159.198.2:443" {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		if destination.String() == "[2606:4700:103::2]:443" {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", srv.addr.String())
		}
		return nil, errors.New("refused")
	})
	ctx, cancel := context.WithTimeout(
		service.ContextWith[adapter.OutboundManager](context.Background(), &hDetourManager{
			outbounds: map[string]adapter.Outbound{"stall-proxy": detour},
		}),
		3*time.Second,
	)
	defer cancel()

	opts := option.MASQUEOutboundOptions{
		DialerOptions: option.DialerOptions{Detour: "stall-proxy"},
		VHTTP:         masque.ModeHTTP2,
	}
	start := time.Now()
	rtt, err := ProbeWARP(ctx, log.NewNOPFactory().NewLogger("masque"), opts, cfg, M.Socksaddr{})
	require.NoError(t, err)
	require.Greater(t, rtt, time.Duration(0))
	require.Less(t, time.Since(start), time.Second)
}

func TestH_DetourCandidatesAndRotator(t *testing.T) {
	clearDetourEndpointCache()
	t.Cleanup(clearDetourEndpointCache)

	require.Equal(t, "2606:4700:103::2", cloudflare.DefaultEndpointH2V6)

	cfg := &Config{
		ID:           "dev-rotator",
		EndpointV4:   "162.159.198.1",
		EndpointV6:   "2606:4700:103::1",
		EndpointH2V4: cloudflare.DefaultEndpointH2V4,
		EndpointH2V6: cloudflare.DefaultEndpointH2V6,
	}

	// Dual-stack H2 deduplicates 162.159.198.2:443 (even though SelectEndpointFromConfig uses net.ParseIP).
	h2Dual := detourCandidates(cfg, true, false)
	require.Equal(t, []netip.AddrPort{
		netip.MustParseAddrPort("162.159.198.2:443"),
		netip.MustParseAddrPort("[2606:4700:103::2]:443"),
		netip.MustParseAddrPort("162.159.198.3:443"),
		netip.MustParseAddrPort("162.159.198.3:8443"),
		netip.MustParseAddrPort("162.159.198.2:4443"),
		netip.MustParseAddrPort("162.159.199.2:443"),
		netip.MustParseAddrPort("[2606:4700:103::2]:8443"),
	}, h2Dual)

	// IPv6-only H2 keeps only IPv6 candidates.
	h2V6 := detourCandidates(cfg, true, true)
	require.Equal(t, []netip.AddrPort{
		netip.MustParseAddrPort("[2606:4700:103::2]:443"),
		netip.MustParseAddrPort("[2606:4700:103::2]:8443"),
		netip.MustParseAddrPort("[2606:4700:103::2]:4443"),
	}, h2V6)

	// IPv6-only H3 filters out IPv4 candidates.
	h3V6 := detourCandidates(cfg, false, true)
	require.Equal(t, []netip.AddrPort{
		netip.MustParseAddrPort("[2606:4700:103::1]:443"),
		netip.MustParseAddrPort("[2606:4700:103::2]:443"),
	}, h3V6)

	// Rotator wraps around through all candidates cleanly.
	rotator := newDetourEndpointRotator(cfg, option.MASQUEOutboundOptions{
		DialerOptions: option.DialerOptions{Detour: "p"},
		UseIPv6:       true,
	})
	current, err := rotator.InitialEndpoint(true)
	require.NoError(t, err)
	require.Equal(t, "[2606:4700:103::2]:443", current.String())
	second := rotator.NextEndpoint(current, true)
	require.Equal(t, "[2606:4700:103::2]:8443", second.String())
	third := rotator.NextEndpoint(second, true)
	require.Equal(t, "[2606:4700:103::2]:4443", third.String())
	wrapped := rotator.NextEndpoint(third, true)
	require.Equal(t, "[2606:4700:103::2]:443", wrapped.String())
}
