package warpscan

import (
	"context"
	"encoding/base64"
	"net/netip"
	"time"

	"github.com/sagernet/sing-box/hiddify/rustffi"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/wireguard-go/hiddify"
)

// The ports Cloudflare's WARP WireGuard endpoints answer on, and their ranges.
var (
	WireGuardPorts = []uint16{
		500, 854, 859, 864, 878, 880, 890, 891, 894, 903, 908, 928, 934, 939, 942, 943, 945, 946,
		955, 968, 987, 988, 1002, 1010, 1014, 1018, 1070, 1074, 1180, 1387, 1701, 1843, 2371,
		2408, 2506, 3138, 3476, 3581, 3854, 4177, 4198, 4233, 4500, 5279, 5956, 7103, 7152,
		7156, 7281, 7559, 8319, 8742, 8854, 8886,
	}
	WireGuardCIDRs = []netip.Prefix{
		netip.MustParsePrefix("162.159.192.0/24"),
		netip.MustParsePrefix("162.159.193.0/24"),
		netip.MustParsePrefix("162.159.195.0/24"),
		netip.MustParsePrefix("188.114.96.0/24"),
		netip.MustParsePrefix("188.114.97.0/24"),
		netip.MustParsePrefix("188.114.98.0/24"),
		netip.MustParsePrefix("188.114.99.0/24"),
		netip.MustParsePrefix("2606:4700:d0::/64"),
		netip.MustParsePrefix("2606:4700:d1::/64"),
		// wider ranges WARP endpoints were seen in; the scanner picks a range first, so the
		// narrower ones above, which answer most, keep most of the tries
		netip.MustParsePrefix("162.159.192.0/21"),
		netip.MustParsePrefix("188.114.96.0/20"),
		netip.MustParsePrefix("8.6.112.0/24"),
		netip.MustParsePrefix("8.34.70.0/24"),
		netip.MustParsePrefix("8.34.146.0/24"),
		netip.MustParsePrefix("8.35.211.0/24"),
		netip.MustParsePrefix("8.39.125.0/24"),
		netip.MustParsePrefix("8.39.204.0/24"),
		netip.MustParsePrefix("8.39.214.0/24"),
		netip.MustParsePrefix("8.47.69.0/24"),
		netip.MustParsePrefix("2606:4700:100::/48"),
		netip.MustParsePrefix("2606:4700:d0::/48"),
	}
)

type wireGuardKeys struct {
	private [32]byte
	public  [32]byte
	peer    [32]byte
}

// WireGuardProbe probes with a WireGuard handshake initiation made with the profile's own keys,
// after the endpoint's noise packets when it has any, and times the handshake response. The
// Noise_IKpsk2 handshake and mac1 run in Rust (libhiddify_rs, crate hiddify-wg).
func WireGuardProbe(dialer N.Dialer, privateKey string, peerPublicKey string, noiseOptions hiddify.NoiseOptions) (Probe, error) {
	private, err := base64.StdEncoding.DecodeString(privateKey)
	if err != nil || len(private) != 32 {
		return nil, E.New("WARP scanner: invalid private key")
	}
	peer, err := base64.StdEncoding.DecodeString(peerPublicKey)
	if err != nil || len(peer) != 32 {
		return nil, E.New("WARP scanner: invalid peer public key")
	}
	public, err := rustffi.WgDerivePublicKey(private)
	if err != nil {
		return nil, err
	}
	keys := wireGuardKeys{private: [32]byte(private), public: public, peer: [32]byte(peer)}
	return func(ctx context.Context, addrPort netip.AddrPort) (time.Duration, error) {
		return wireGuardHandshake(ctx, dialer, addrPort, keys, noiseOptions)
	}, nil
}

func wireGuardHandshake(ctx context.Context, dialer N.Dialer, addrPort netip.AddrPort, keys wireGuardKeys, noiseOptions hiddify.NoiseOptions) (time.Duration, error) {
	probe, initiation, err := rustffi.WgProbeInit(keys.private, keys.public, keys.peer, time.Now())
	if err != nil {
		return 0, err
	}
	defer probe.Close()

	conn, err := dialer.DialContext(ctx, N.NetworkUDP, M.SocksaddrFromNetIP(addrPort))
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if err = sendNoise(ctx, conn, noiseOptions); err != nil {
		return 0, err
	}
	start := time.Now()
	if _, err = conn.Write(initiation); err != nil {
		return 0, err
	}
	response := make([]byte, 128)
	for {
		n, err := conn.Read(response)
		if err != nil {
			if ctx.Err() != nil {
				return 0, ctx.Err()
			}
			return 0, err
		}
		// a handshake response (type 2) for our sender index
		matched, err := probe.Verify(response[:n])
		if err != nil {
			return 0, err
		}
		if !matched {
			continue
		}
		return time.Since(start), nil
	}
}

// sendNoise sends the endpoint's fake packets before the initiation, the same ones its WireGuard
// device sends (FakePacketOptions.Build): on networks that need them, a bare initiation gets no
// answer.
func sendNoise(ctx context.Context, conn interface{ Write([]byte) (int, error) }, options hiddify.NoiseOptions) error {
	packets, err := options.FakePacket.Build()
	if err != nil {
		return err
	}
	for _, packet := range packets {
		if _, err := conn.Write(packet.Data); err != nil {
			return err
		}
		if packet.Delay > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(packet.Delay):
			}
		}
	}
	return nil
}
