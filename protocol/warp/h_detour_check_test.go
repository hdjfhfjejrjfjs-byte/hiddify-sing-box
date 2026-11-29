package warp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/flynn/noise"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/htest"
	"github.com/sagernet/sing-box/common/monitoring"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/curve25519"
)

type hCustomOutbound struct {
	tag      string
	networks []string
	dial     func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error)
}

func (o *hCustomOutbound) Type() string      { return "custom" }
func (o *hCustomOutbound) Tag() string       { return o.tag }
func (o *hCustomOutbound) Network() []string { return o.networks }
func (o *hCustomOutbound) Dependencies() []string {
	return nil
}
func (o *hCustomOutbound) Status() adapter.Status { return adapter.StatusReady }
func (o *hCustomOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return o.dial(ctx, network, destination)
}
func (o *hCustomOutbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("unsupported")
}

type hCustomGroup struct {
	hCustomOutbound
	all      []string
	selected adapter.Outbound
}

func (g *hCustomGroup) All() []string                            { return g.all }
func (g *hCustomGroup) Selected(network string) adapter.Outbound { return g.selected }
func (g *hCustomGroup) AttachConnection(io.Closer) func()        { return func() {} }

func startPinnedTLSServer(t *testing.T, listenNetwork string, listenAddr string) (string, *ecdsa.PublicKey) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"consumer-masque.cloudflareclient.com"},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	require.NoError(t, err)
	tlsCert := tls.Certificate{
		Certificate: [][]byte{certDER},
		PrivateKey:  priv,
	}
	rawListener, err := net.Listen(listenNetwork, listenAddr)
	if err != nil {
		t.Skipf("listen %s %s unavailable: %v", listenNetwork, listenAddr, err)
	}
	tlsListener := tls.NewListener(rawListener, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{tlsCert},
		NextProtos:   []string{"h2"},
		// Mirrors Cloudflare MASQUE edge: requests a client cert in TLS 1.3 Flight 1 while still
		// presenting the edge certificate + CertificateVerify before client cert rejection.
		ClientAuth: tls.RequestClientCert,
	})
	t.Cleanup(func() { _ = tlsListener.Close() })
	go func() {
		for {
			conn, err := tlsListener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.(*tls.Conn).Handshake()
			}(conn)
		}
	}()
	return rawListener.Addr().String(), &priv.PublicKey
}

func closedTCPAddr(t *testing.T, network string, host string) string {
	t.Helper()
	l, err := net.Listen(network, net.JoinHostPort(host, "0"))
	require.NoError(t, err)
	addr := l.Addr().String()
	require.NoError(t, l.Close())
	return addr
}

func overrideDetourCheckGlobals(t *testing.T, key *ecdsa.PublicKey, endpoints []string) {
	t.Helper()
	origKey := detourCheckPublicKey
	origEndpoints := detourCheckEndpoints
	origStagger := detourCheckStagger
	detourCheckPublicKey = key
	detourCheckEndpoints = endpoints
	detourCheckStagger = 25 * time.Millisecond
	t.Cleanup(func() {
		detourCheckPublicKey = origKey
		detourCheckEndpoints = origEndpoints
		detourCheckStagger = origStagger
	})
}

func TestH_VerifyDetourMemberRejects502AndWrongKeyAndAcceptsIPv6PinnedEdge(t *testing.T) {
	v6Addr, pinnedPub := startPinnedTLSServer(t, "tcp6", "[::1]:0")
	spoofAddr, _ := startPinnedTLSServer(t, "tcp4", "127.0.0.1:0")
	deadV4 := closedTCPAddr(t, "tcp4", "127.0.0.1")

	overrideDetourCheckGlobals(t, pinnedPub, []string{deadV4, v6Addr})

	ep := hNewWARP(t, hTestContext(t), option.WARPEndpointOptions{Mode: modeAuto})

	// 1) Cloudflare Worker proxy returning 502 Bad Gateway fails verifyDetourMember.
	cfWorker := &hCustomOutbound{
		tag:      "cf-worker",
		networks: []string{N.NetworkTCP, N.NetworkUDP},
		dial: func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
			return nil, fmt.Errorf("dial tcp %s: unexpected status: 502 Bad Gateway", destination)
		},
	}
	err := ep.verifyDetourMember(hTestContext(t), cfWorker)
	require.ErrorContains(t, err, "502 Bad Gateway")

	// 2) Middlebox / HTTP proxy spoofing TLS with the WRONG ECDSA key fails verifyDetourMember.
	spoofProxy := &hCustomOutbound{
		tag:      "middlebox-spoof",
		networks: []string{N.NetworkTCP, N.NetworkUDP},
		dial: func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", spoofAddr)
		},
	}
	err = ep.verifyDetourMember(hTestContext(t), spoofProxy)
	require.ErrorContains(t, err, "WARP edge public key mismatch")

	// 3) Proxy forwarding TCP cleanly to the pinned ECDSA server on IPv6 ([::1]:port) while IPv4
	// (127.0.0.1:closed) fails passes verifyDetourMember.
	ipv6Proxy := &hCustomOutbound{
		tag:      "ipv6-vps",
		networks: []string{N.NetworkTCP, N.NetworkUDP},
		dial: func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, destination.String())
		},
	}
	require.NoError(t, ep.verifyDetourMember(hTestContext(t), ipv6Proxy))

	// 4) Explicit UDP-only WARP modes (wireguard / awg) reject TCP-only outbounds, whereas auto and
	// masque allow TCP-only outbounds that pass the pinned edge check.
	tcpOnlyProxy := &hCustomOutbound{
		tag:      "tcp-only-vps",
		networks: []string{N.NetworkTCP},
		dial:     ipv6Proxy.dial,
	}
	require.NoError(t, ep.verifyDetourMember(hTestContext(t), tcpOnlyProxy))
	wgOnly := hNewWARP(t, hTestContext(t), option.WARPEndpointOptions{Mode: modeWireGuard})
	require.ErrorContains(t, wgOnly.verifyDetourMember(hTestContext(t), tcpOnlyProxy), "WARP wireguard requires UDP support")
}

// When an earlier candidate fails public-key pinning (e.g. a POP serving a non-MASQUE web cert)
// and an IPv6 candidate blackholes TCP SYN on an IPv4-only VPS, progressive stagger still reaches
// the remaining working candidate instead of starving behind the blackholed candidate.
func TestH_VerifyDetourMemberAdvancesPastWrongKeyAndBlackholedIPv6(t *testing.T) {
	goodAddr, pinnedPub := startPinnedTLSServer(t, "tcp4", "127.0.0.1:0")
	spoofAddr, _ := startPinnedTLSServer(t, "tcp4", "127.0.0.1:0")
	const blackholeV6 = "[2606:4700:103::2]:443"

	overrideDetourCheckGlobals(t, pinnedPub, []string{spoofAddr, blackholeV6, goodAddr})
	ep := hNewWARP(t, hTestContext(t), option.WARPEndpointOptions{Mode: modeAuto})

	ipv4OnlyVPS := &hCustomOutbound{
		tag:      "ipv4-only-trojan",
		networks: []string{N.NetworkTCP, N.NetworkUDP},
		dial: func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
			if destination.String() == blackholeV6 {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp", destination.String())
		},
	}

	start := time.Now()
	require.NoError(t, ep.verifyDetourMember(hTestContext(t), ipv4OnlyVPS))
	require.Less(t, time.Since(start), time.Second, "must advance past blackholed IPv6 via stagger without waiting for full timeout")
}

// WARPEndpoint.Start(StartStateInitialize) registers verifyDetourMember on OutboundMonitoring for
// options.Detour, and Close() unregisters it cleanly.
func TestH_WARPEndpointRegistersAndUnregistersMonitoringCheck(t *testing.T) {
	urlServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(3 * time.Millisecond)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer urlServer.Close()
	urlAddr := M.ParseSocksaddr(urlServer.Listener.Addr().String())

	edgeAddr, pinnedPub := startPinnedTLSServer(t, "tcp4", "127.0.0.1:0")
	overrideDetourCheckGlobals(t, pinnedPub, []string{edgeAddr})
	edgeSocksaddr := M.ParseSocksaddr(edgeAddr)

	cfWorker := &hCustomOutbound{
		tag:      "cf-worker",
		networks: []string{N.NetworkTCP, N.NetworkUDP},
		dial: func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
			if destination == urlAddr {
				var d net.Dialer
				return d.DialContext(ctx, network, destination.String())
			}
			return nil, errors.New("unexpected status: 502 Bad Gateway")
		},
	}
	realVPS := &hCustomOutbound{
		tag:      "real-vps",
		networks: []string{N.NetworkTCP, N.NetworkUDP},
		dial: func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
			if destination == urlAddr || destination == edgeSocksaddr {
				var d net.Dialer
				return d.DialContext(ctx, network, destination.String())
			}
			return nil, errors.New("unreachable")
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx = service.ContextWithDefaultRegistry(ctx)
	ctx = pause.WithDefaultManager(ctx)

	detourGroup := &hCustomGroup{
		hCustomOutbound: hCustomOutbound{tag: "select", networks: []string{N.NetworkTCP, N.NetworkUDP}},
		all:             []string{"cf-worker", "real-vps"},
		selected:        realVPS,
	}
	outMgr := &hSliceOutboundManager{list: []adapter.Outbound{cfWorker, realVPS, detourGroup}}
	epMgr := &hSliceEndpointManager{}
	ctx = service.ContextWith[adapter.OutboundManager](ctx, outMgr)
	ctx = service.ContextWith[adapter.EndpointManager](ctx, epMgr)

	monitor, err := monitoring.NewOutboundMonitoring(ctx, log.NewNOPFactory().NewLogger("mon"), option.MonitoringOptions{
		Interval:       badoption.Duration(time.Hour),
		Workers:        2,
		URLTestTimeout: badoption.Duration(2 * time.Second),
		URLs:           []string{urlServer.URL + "/generate_204"},
	})
	require.NoError(t, err)
	defer monitor.Close()
	service.MustRegisterPtr[monitoring.OutboundMonitoring](ctx, monitor)

	warpOpts := option.WARPEndpointOptions{Mode: modeAuto}
	warpOpts.Detour = "select"
	ep := hNewWARP(t, ctx, warpOpts)

	require.NoError(t, htest.Start(monitor, adapter.StartStateInitialize))
	scope := adapter.NewScope(ctx, hLogger())
	defer scope.Close()
	require.NoError(t, ep.Start(adapter.StartStateInitialize, scope))
	require.NoError(t, htest.Start(monitor, adapter.StartStatePostStart))

	require.Eventually(t, func() bool {
		h := monitor.OutboundsHistory("")
		cf, vp := h["cf-worker"], h["real-vps"]
		return cf != nil && cf.Delay == monitoring.TimeoutDelay &&
			vp != nil && vp.Delay > 0 && vp.Delay < monitoring.TimeoutDelay
	}, 3*time.Second, 15*time.Millisecond)
	require.Contains(t, monitor.OutboundsHistory("")["cf-worker"].Error, "502 Bad Gateway")

	// Closing WARPEndpoint unregisters its detour check.
	require.NoError(t, ep.Close())
	require.NoError(t, monitor.InvalidateTest("cf-worker"))
	require.Eventually(t, func() bool {
		cf := monitor.OutboundsHistory("")["cf-worker"]
		return cf != nil && cf.Delay > 0 && cf.Delay < monitoring.TimeoutDelay
	}, 3*time.Second, 15*time.Millisecond)
}

type hSliceOutboundManager struct {
	adapter.OutboundManager
	list []adapter.Outbound
}

func (m *hSliceOutboundManager) Outbounds() []adapter.Outbound { return m.list }
func (m *hSliceOutboundManager) Outbound(tag string) (adapter.Outbound, bool) {
	for _, o := range m.list {
		if o.Tag() == tag {
			return o, true
		}
	}
	return nil, false
}

type hSliceEndpointManager struct {
	adapter.EndpointManager
}

func (m *hSliceEndpointManager) Endpoints() []adapter.Endpoint { return nil }

func startWireGuardHandshakeResponder(t *testing.T, network string, listenAddr string) (netip.AddrPort, string) {
	t.Helper()
	var priv [32]byte
	_, err := rand.Read(priv[:])
	require.NoError(t, err)
	priv[0] &= 248
	priv[31] = (priv[31] & 127) | 64
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	require.NoError(t, err)

	conn, err := net.ListenPacket(network, listenAddr)
	if err != nil {
		t.Skipf("listenPacket %s %s unavailable: %v", network, listenAddr, err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	serverStatic := noise.DHKey{Private: priv[:], Public: pub}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, remoteAddr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			// Ignore AmneziaWG junk/special packets before the 148-byte WireGuard initiation.
			if n != 148 || buf[0] != 1 {
				continue
			}
			state, err := noise.NewHandshakeState(noise.Config{
				CipherSuite:           noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2s),
				Pattern:               noise.HandshakeIK,
				Initiator:             false,
				StaticKeypair:         serverStatic,
				Prologue:              []byte("WireGuard v1 zx2c4 Jason@zx2c4.com"),
				PresharedKey:          make([]byte, 32),
				PresharedKeyPlacement: 2,
				Random:                rand.Reader,
			})
			if err != nil {
				continue
			}
			if _, _, _, err = state.ReadMessage(nil, buf[8:116]); err != nil {
				continue
			}
			replyBody, _, _, err := state.WriteMessage(nil, nil)
			if err != nil {
				continue
			}
			resp := make([]byte, 92)
			resp[0] = 2
			binary.LittleEndian.PutUint32(resp[4:8], 1)
			copy(resp[8:12], buf[4:8])
			copy(resp[12:60], replyBody)
			_, _ = conn.WriteTo(resp, remoteAddr)
		}
	}()

	addrPort := netip.MustParseAddrPort(conn.LocalAddr().String())
	return addrPort, base64.StdEncoding.EncodeToString(pub)
}

func generateCurve25519PrivateKey(t *testing.T) string {
	t.Helper()
	var priv [32]byte
	_, err := rand.Read(priv[:])
	require.NoError(t, err)
	priv[0] &= 248
	priv[31] = (priv[31] & 127) | 64
	return base64.StdEncoding.EncodeToString(priv[:])
}

func TestH_WarpPeerEndpointsAndDualStackRaceFallbackToIPv6(t *testing.T) {
	dualConfig := hWARPConfig(t, `{
		"private_key":"`+generateCurve25519PrivateKey(t)+`",
		"interface":{"addresses":{"v4":"172.16.0.2","v6":"2606:4700:110::2"}},
		"peers":[{"public_key":"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=","endpoint":{"host":"engage.cloudflareclient.com:2408","ports":[2408],"v4":"162.159.192.1:0","v6":"[2606:4700:d0::a29f:c001]:0"}}]
	}`)

	peers, err := warpPeerEndpoints(dualConfig, option.ServerOptions{})
	require.NoError(t, err)
	require.Equal(t, []netip.AddrPort{
		netip.MustParseAddrPort("162.159.192.1:2408"),
		netip.MustParseAddrPort("[2606:4700:d0::a29f:c001]:2408"),
	}, peers)

	// Explicit server overrides dual-stack profile addresses.
	explicit, err := warpPeerEndpoints(dualConfig, option.ServerOptions{Server: "162.159.192.9", ServerPort: 854})
	require.NoError(t, err)
	require.Equal(t, []netip.AddrPort{netip.MustParseAddrPort("162.159.192.9:854")}, explicit)

	// Stand up a real IPv6 WireGuard handshake responder on [::1]:port while IPv4 fails on an
	// IPv6-only detour outbound.
	v6Peer, peerPubKey := startWireGuardHandshakeResponder(t, "udp6", "[::1]:0")
	clientKey := generateCurve25519PrivateKey(t)

	cfg := &C.WARPConfig{
		PrivateKey: clientKey,
	}
	cfg.Interface.Addresses.V4 = "172.16.0.2"
	cfg.Interface.Addresses.V6 = "2606:4700:110::2"
	cfg.Peers = make([]struct {
		PublicKey string `json:"public_key"`
		Endpoint  struct {
			V4    string `json:"v4"`
			V6    string `json:"v6"`
			Host  string `json:"host"`
			Ports []int  `json:"ports"`
		} `json:"endpoint"`
	}, 1)
	cfg.Peers[0].PublicKey = peerPubKey
	cfg.Peers[0].Endpoint.Host = fmt.Sprintf("engage.cloudflareclient.com:%d", v6Peer.Port())
	cfg.Peers[0].Endpoint.Ports = []int{int(v6Peer.Port())}
	cfg.Peers[0].Endpoint.V4 = "127.0.0.1:0"
	cfg.Peers[0].Endpoint.V6 = "[::1]:0"

	var v4Tries, v6Tries atomic.Int32
	ipv6OnlyDetour := &hCustomOutbound{
		tag:      "ipv6-only-vps",
		networks: []string{N.NetworkTCP, N.NetworkUDP},
		dial: func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
			if destination.Addr.Is4() {
				v4Tries.Add(1)
				return nil, errors.New("dial udp4: network is unreachable")
			}
			v6Tries.Add(1)
			var d net.Dialer
			return d.DialContext(ctx, network, destination.String())
		},
	}

	ctx := hTestContext(t)
	ctx = service.ContextWith[adapter.OutboundManager](ctx, &hDetourManager{
		outbounds: map[string]adapter.Outbound{ipv6OnlyDetour.Tag(): ipv6OnlyDetour},
	})
	ctx = service.ContextWith[adapter.DNSTransportManager](ctx, hNoDNSTransports{})
	ctx = service.ContextWith[adapter.NetworkManager](ctx, hNoNetwork{})
	ctx = service.ContextWith[adapter.DNSRouter](ctx, hFixedDNS{})

	opts := option.WARPEndpointOptions{
		Mode:       modeAuto,
		WARPConfig: cfg,
	}
	opts.Detour = ipv6OnlyDetour.Tag()
	ep := hNewWARP(t, ctx, opts)

	done := make(chan struct{})
	defer close(done)
	race := ep.raceModes(done)

	require.Greater(t, v4Tries.Load(), int32(0), "IPv4 endpoint is probed first")
	require.Greater(t, v6Tries.Load(), int32(0), "falls back to IPv6 endpoint when IPv4 fails")
	require.Contains(t, race.answered, modeWireGuard)
	require.Contains(t, race.answered, modeAWG)
	require.Equal(t, v6Peer, race.peers[modeWireGuard])
	require.Equal(t, v6Peer, race.peers[modeAWG])

	// Verify connectConfig + warpPeerEndpoint selects the answering IPv6 peer ("::1", v6Peer.Port())
	// without mutating the shared WARPConfig's IPv4 endpoint.
	session := ep.newSession()
	defer session.cancel()
	pinnedCfg := ep.connectConfig(session, modeWireGuard, cfg)
	addr, port, err := warpPeerEndpoint(pinnedCfg, ep.options.ServerOptions)
	require.NoError(t, err)
	require.Equal(t, "::1", addr)
	require.Equal(t, v6Peer.Port(), port)
	require.Equal(t, "127.0.0.1:0", cfg.Peers[0].Endpoint.V4, "shared profile config must not be mutated")
}
