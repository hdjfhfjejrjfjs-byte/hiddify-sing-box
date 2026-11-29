package warp

import (
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"slices"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/cloudflare"
	"github.com/sagernet/sing-box/common/monitoring"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// detourCheckEndpoints are the Cloudflare WARP MASQUE H2 edge addresses verified on detour members
// before OutboundMonitoring publishes a green delay. Overridable in tests.
var (
	detourCheckEndpoints = []string{
		"162.159.198.3:443",
		"162.159.198.2:443",
		"[2606:4700:103::2]:443",
		"162.159.198.3:8443",
		"162.159.198.2:4443",
	}
	detourCheckPublicKey = mustParseMASQUEPublicKey(cloudflare.MASQUEEndpointPublicKey)
	detourCheckTimeout   = 4 * time.Second
	detourCheckStagger   = 300 * time.Millisecond
)

func mustParseMASQUEPublicKey(encoded string) *ecdsa.PublicKey {
	key, err := parseMASQUEPublicKey(encoded)
	if err != nil {
		panic(err)
	}
	return key
}

func parseMASQUEPublicKey(encoded string) (*ecdsa.PublicKey, error) {
	encoded = strings.TrimSpace(encoded)
	var der []byte
	if strings.HasPrefix(encoded, "-----BEGIN") {
		block, _ := pem.Decode([]byte(encoded))
		if block == nil {
			return nil, E.New("decode MASQUE public key PEM")
		}
		der = block.Bytes
	} else {
		trimmed := strings.TrimRight(encoded, "=")
		var err error
		if strings.ContainsAny(trimmed, "-_") {
			der, err = base64.RawURLEncoding.DecodeString(trimmed)
		} else {
			der, err = base64.RawStdEncoding.DecodeString(trimmed)
		}
		if err != nil {
			return nil, E.Cause(err, "decode MASQUE public key")
		}
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, E.Cause(err, "parse MASQUE public key")
	}
	ecPub, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return nil, E.New("MASQUE public key is not ECDSA")
	}
	return ecPub, nil
}

func (w *WARPEndpoint) registerDetourCheck() {
	if w.options.Detour == "" || w.candidate {
		return
	}
	monitor := monitoring.Get(w.ctx)
	if monitor == nil {
		return
	}
	unregister := monitor.RegisterGroupMemberCheck(w.options.Detour, w.verifyDetourMember)
	w.mtx.Lock()
	w.unregisterDetourCheck = unregister
	w.mtx.Unlock()
}

func (w *WARPEndpoint) clearDetourCheck() {
	w.mtx.Lock()
	unregister := w.unregisterDetourCheck
	w.unregisterDetourCheck = nil
	w.mtx.Unlock()
	if unregister != nil {
		unregister()
	}
}

// verifyDetourMember performs a keyless TLS 1.3 handshake pinned to Cloudflare's fixed ECDSA P-256
// MASQUE edge public key through outbound. Cloudflare Workers and WARP-blocking proxies fail here
// (e.g. 502 Bad Gateway) before OutboundMonitoring marks them green, while middleboxes presenting
// any other certificate fail public-key pinning.
func (w *WARPEndpoint) verifyDetourMember(ctx context.Context, outbound adapter.Outbound) error {
	if w.mode == modeWireGuard || w.mode == modeAWG {
		if !slices.Contains(outbound.Network(), N.NetworkUDP) {
			return E.New("WARP ", w.mode, " requires UDP support")
		}
	}
	targets := w.detourCheckTargets()
	if len(targets) == 0 {
		return nil
	}
	serverName := cloudflare.ConnectSNI
	if w.options.MASQUE != nil && w.options.MASQUE.ServerName != "" {
		serverName = w.options.MASQUE.ServerName
	}
	pinnedKey := w.detourPinnedKey()

	checkCtx, cancel := context.WithTimeout(ctx, detourCheckTimeout)
	defer cancel()

	checkOne := func(callCtx context.Context, target M.Socksaddr) error {
		return verifyWARPEdgeTLS(callCtx, outbound, target, serverName, pinnedKey)
	}

	return raceDetourTargets(checkCtx, targets, detourCheckStagger, checkOne)
}

func (w *WARPEndpoint) detourCheckTargets() []M.Socksaddr {
	if w.mode == modeMASQUE && w.options.Server != "" {
		port := w.options.ServerPort
		if port == 0 {
			port = 443
		}
		return []M.Socksaddr{M.ParseSocksaddrHostPort(w.options.Server, port)}
	}
	targets := make([]M.Socksaddr, 0, len(detourCheckEndpoints))
	for _, raw := range detourCheckEndpoints {
		if parsed := M.ParseSocksaddr(raw); parsed.IsValid() {
			targets = append(targets, parsed)
		}
	}
	return targets
}

func (w *WARPEndpoint) detourPinnedKey() *ecdsa.PublicKey {
	if w.options.MASQUE != nil && w.options.MASQUE.Device != nil && w.options.MASQUE.Device.EndpointPublicKey != "" {
		if key, err := parseMASQUEPublicKey(w.options.MASQUE.Device.EndpointPublicKey); err == nil {
			return key
		}
	}
	return detourCheckPublicKey
}

func raceDetourTargets(
	ctx context.Context,
	targets []M.Socksaddr,
	stagger time.Duration,
	checkOne func(context.Context, M.Socksaddr) error,
) error {
	if len(targets) == 1 {
		return checkOne(ctx, targets[0])
	}
	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	results := make(chan error, len(targets))
	launched := 0
	launchOne := func() bool {
		if launched >= len(targets) {
			return false
		}
		target := targets[launched]
		launched++
		go func() {
			results <- checkOne(raceCtx, target)
		}()
		return true
	}

	launchOne()
	var timer *time.Timer
	var timerCh <-chan time.Time
	resetTimer := func() {
		if launched >= len(targets) {
			if timer != nil {
				timer.Stop()
			}
			timerCh = nil
			return
		}
		if stagger <= 0 {
			for launchOne() {
			}
			timerCh = nil
			return
		}
		if timer == nil {
			timer = time.NewTimer(stagger)
		} else {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(stagger)
		}
		timerCh = timer.C
	}
	resetTimer()
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()

	var firstErr error
	received := 0
	for received < launched {
		select {
		case err := <-results:
			received++
			if err == nil {
				cancel()
				return nil
			}
			if firstErr == nil {
				firstErr = err
			}
			if launchOne() {
				resetTimer()
			}
		case <-timerCh:
			if launchOne() {
				resetTimer()
			} else {
				timerCh = nil
			}
		}
	}
	return firstErr
}

func verifyWARPEdgeTLS(
	ctx context.Context,
	outbound adapter.Outbound,
	target M.Socksaddr,
	serverName string,
	pinnedKey *ecdsa.PublicKey,
) error {
	conn, err := outbound.DialContext(ctx, N.NetworkTCP, target)
	if err != nil {
		return E.Cause(err, "dial WARP edge ", target)
	}
	defer conn.Close()

	tlsConn := tls.Client(conn, &tls.Config{
		MinVersion:         tls.VersionTLS13,
		ServerName:         serverName,
		NextProtos:         []string{"h2"},
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			return verifyPinnedECDSAPublicKey(rawCerts, pinnedKey)
		},
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return E.Cause(err, "verify WARP edge ", target)
	}
	return nil
}

func verifyPinnedECDSAPublicKey(rawCerts [][]byte, pinnedKey *ecdsa.PublicKey) error {
	if len(rawCerts) == 0 {
		return E.New("WARP edge presented no certificate")
	}
	if pinnedKey == nil {
		return E.New("missing pinned WARP edge public key")
	}
	cert, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return E.Cause(err, "parse WARP edge certificate")
	}
	ecPub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !ecPub.Equal(pinnedKey) {
		return E.New("WARP edge public key mismatch")
	}
	return nil
}
