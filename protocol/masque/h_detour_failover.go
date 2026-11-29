package masque

import (
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

var (
	detourH2DualStackCandidates = []netip.AddrPort{
		netip.MustParseAddrPort("162.159.198.2:443"),
		netip.MustParseAddrPort("[2606:4700:103::2]:443"),
		netip.MustParseAddrPort("162.159.198.3:443"),
		netip.MustParseAddrPort("162.159.198.3:8443"),
		netip.MustParseAddrPort("162.159.198.2:4443"),
		netip.MustParseAddrPort("162.159.199.2:443"),
		netip.MustParseAddrPort("[2606:4700:103::2]:8443"),
	}
	detourH2IPv6Candidates = []netip.AddrPort{
		netip.MustParseAddrPort("[2606:4700:103::2]:443"),
		netip.MustParseAddrPort("[2606:4700:103::2]:8443"),
		netip.MustParseAddrPort("[2606:4700:103::2]:4443"),
	}
	detourH3DualStackCandidates = []netip.AddrPort{
		netip.MustParseAddrPort("162.159.198.1:443"),
		netip.MustParseAddrPort("162.159.198.2:443"),
		netip.MustParseAddrPort("162.159.198.2:8443"),
		netip.MustParseAddrPort("[2606:4700:103::1]:443"),
		netip.MustParseAddrPort("[2606:4700:103::2]:443"),
	}
	detourH3IPv6Candidates = []netip.AddrPort{
		netip.MustParseAddrPort("[2606:4700:103::1]:443"),
		netip.MustParseAddrPort("[2606:4700:103::2]:443"),
	}
)

var (
	detourWinnerMu    sync.Mutex
	detourWinnerCache = make(map[string]netip.AddrPort)
)

func useDetourFailover(options option.MASQUEOutboundOptions, peer M.Socksaddr) bool {
	return options.Detour != "" && !hasPeer(peer) && (options.Scanner == nil || !options.Scanner.Enabled)
}

func detourCacheKey(options option.MASQUEOutboundOptions, config *Config, http2 bool) string {
	var id string
	if config != nil {
		if config.ID != "" {
			id = config.ID
		} else {
			id = config.EndpointV4 + "," + config.EndpointV6 + "," + config.EndpointH2V4 + "," + config.EndpointH2V6 + ":" + strconv.Itoa(config.EndpointPort)
		}
	}
	return options.Detour + "|" + id + "|ipv6=" + strconv.FormatBool(options.UseIPv6) + versionSuffix(http2)
}

func rememberDetourEndpoint(options option.MASQUEOutboundOptions, config *Config, http2 bool, addrPort netip.AddrPort) {
	if options.Detour == "" || !addrPort.IsValid() {
		return
	}
	normalized := netip.AddrPortFrom(addrPort.Addr().Unmap(), addrPort.Port())
	detourWinnerMu.Lock()
	detourWinnerCache[detourCacheKey(options, config, http2)] = normalized
	detourWinnerMu.Unlock()
}

func rememberedDetourEndpoint(options option.MASQUEOutboundOptions, config *Config, http2 bool) (netip.AddrPort, bool) {
	if options.Detour == "" {
		return netip.AddrPort{}, false
	}
	detourWinnerMu.Lock()
	winner, ok := detourWinnerCache[detourCacheKey(options, config, http2)]
	detourWinnerMu.Unlock()
	return winner, ok
}

func clearDetourEndpointCache() {
	detourWinnerMu.Lock()
	clear(detourWinnerCache)
	detourWinnerMu.Unlock()
}

func canonicalAddrPort(addr net.Addr) (netip.AddrPort, bool) {
	addrPort, ok := addrPortOf(addr)
	if !ok || !addrPort.IsValid() {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(addrPort.Addr().Unmap(), addrPort.Port()), true
}

// detourCandidates builds the compact deduplicated Cloudflare WARP MASQUE candidate list for a
// detour outbound without a scanner: primary endpoint from config (when valid), followed by the
// verified dual-stack or IPv6-only fallback endpoints.
func detourCandidates(config *Config, http2 bool, useIPv6 bool) []netip.AddrPort {
	var defaults []netip.AddrPort
	if http2 {
		if useIPv6 {
			defaults = detourH2IPv6Candidates
		} else {
			defaults = detourH2DualStackCandidates
		}
	} else {
		if useIPv6 {
			defaults = detourH3IPv6Candidates
		} else {
			defaults = detourH3DualStackCandidates
		}
	}
	out := make([]netip.AddrPort, 0, len(defaults)+1)
	appendUnique := func(candidate netip.AddrPort) {
		if !candidate.IsValid() {
			return
		}
		normalized := netip.AddrPortFrom(candidate.Addr().Unmap(), candidate.Port())
		if useIPv6 && !normalized.Addr().Is6() {
			return
		}
		if !slices.Contains(out, normalized) {
			out = append(out, normalized)
		}
	}
	if config != nil {
		if primary, err := config.SelectEndpointFromConfig(http2, useIPv6, config.port()); err == nil {
			if ap, ok := canonicalAddrPort(primary); ok {
				appendUnique(ap)
			}
		}
	}
	for _, candidate := range defaults {
		appendUnique(candidate)
	}
	return out
}

// orderedDetourCandidates places any remembered working candidate for this detour first while
// preserving the remaining deduplicated candidates for subsequent rotation.
func orderedDetourCandidates(config *Config, options option.MASQUEOutboundOptions, http2 bool) []netip.AddrPort {
	base := detourCandidates(config, http2, options.UseIPv6)
	winner, ok := rememberedDetourEndpoint(options, config, http2)
	if !ok {
		return base
	}
	if options.UseIPv6 && !winner.Addr().Is6() {
		return base
	}
	ordered := make([]netip.AddrPort, 0, len(base)+1)
	ordered = append(ordered, winner)
	for _, candidate := range base {
		if candidate != winner {
			ordered = append(ordered, candidate)
		}
	}
	return ordered
}

type detourEndpointRotator struct {
	mu         sync.Mutex
	config     *Config
	options    option.MASQUEOutboundOptions
	candidates map[bool][]netip.AddrPort
	index      map[bool]int
}

func newDetourEndpointRotator(config *Config, options option.MASQUEOutboundOptions) *detourEndpointRotator {
	return &detourEndpointRotator{
		config:  config,
		options: options,
		candidates: map[bool][]netip.AddrPort{
			false: orderedDetourCandidates(config, options, false),
			true:  orderedDetourCandidates(config, options, true),
		},
		index: make(map[bool]int),
	}
}

func (r *detourEndpointRotator) InitialEndpoint(http2 bool) (net.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	list := r.candidates[http2]
	if len(list) == 0 {
		return nil, E.New("no MASQUE detour candidate endpoints")
	}
	idx := r.index[http2]
	if idx < 0 || idx >= len(list) {
		idx = 0
		r.index[http2] = 0
	}
	return endpointAddr(list[idx], http2), nil
}

func (r *detourEndpointRotator) OnConnected(endpoint net.Addr, http2 bool, _ time.Duration) {
	ap, ok := canonicalAddrPort(endpoint)
	if !ok {
		return
	}
	rememberDetourEndpoint(r.options, r.config, http2, ap)
	r.mu.Lock()
	if idx := slices.Index(r.candidates[http2], ap); idx >= 0 {
		r.index[http2] = idx
	}
	r.mu.Unlock()
}

func (r *detourEndpointRotator) NextEndpoint(failed net.Addr, http2 bool) net.Addr {
	r.mu.Lock()
	defer r.mu.Unlock()
	list := r.candidates[http2]
	if len(list) <= 1 {
		return nil
	}
	failedAP, hasFailedAP := canonicalAddrPort(failed)
	nextIdx := (r.index[http2] + 1) % len(list)
	if hasFailedAP {
		if idx := slices.Index(r.candidates[http2], failedAP); idx >= 0 {
			nextIdx = (idx + 1) % len(list)
		} else if list[nextIdx] == failedAP {
			nextIdx = (nextIdx + 1) % len(list)
		}
	}
	r.index[http2] = nextIdx
	return endpointAddr(list[nextIdx], http2)
}
