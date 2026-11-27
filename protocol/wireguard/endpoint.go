package wireguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/iponly"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/hiddify/peeruser"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/service/oomkiller"
	"github.com/sagernet/sing-box/transport/wireguard"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

var (
	_ adapter.OutboundWithPreferredRoutes = (*Endpoint)(nil)
	_ adapter.InterfaceUpdateListener     = (*Endpoint)(nil)
	_ adapter.OutboundWithMultiplex       = (*Endpoint)(nil)
	_ adapter.OnDemandEndpoint            = (*Endpoint)(nil)
	_ dialer.PacketDialerWithDestination  = (*Endpoint)(nil)
)

func RegisterEndpoint(registry *endpoint.Registry) {
	endpoint.Register[option.WireGuardEndpointOptions](registry, C.TypeWireGuard, NewEndpoint)
}

type Endpoint struct {
	endpoint.Adapter
	ctx            context.Context
	router         adapter.Router
	dnsRouter      adapter.DNSRouter
	logger         logger.ContextLogger
	localAddresses []netip.Prefix
	peerUsers      *peeruser.Users //H
	endpoint       *wireguard.Endpoint
	onDemand       bool
	bindAccess     sync.Mutex
	started        atomic.Bool
}

func NewEndpoint(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.WireGuardEndpointOptions) (adapter.Endpoint, error) {
	if options.AWG.IsAvailble() { //H: it was ignored, so the endpoint ran plain WireGuard
		return nil, E.New(`the awg block is not read by "type": "wireguard", use "type": "awg"`) //H
	} //H
	if err := options.Noise.FakePacket.Validate(); err != nil { //H: a bad template fails the config, not the handshake
		return nil, E.Cause(err, "wireguard") //H
	} //H
	ep := &Endpoint{
		Adapter:        endpoint.NewAdapterWithDialerOptions(C.TypeWireGuard, tag, []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, options.DialerOptions),
		ctx:            ctx,
		router:         router,
		dnsRouter:      service.FromContext[adapter.DNSRouter](ctx),
		logger:         logger,
		localAddresses: options.Address,
		onDemand:       options.OnDemand,
	}
	ep.peerUsers = peeruser.New(common.Map(options.Peers, func(it option.WireGuardPeer) peeruser.Peer { //H
		return peeruser.Peer{User: it.Username, AllowedIPs: it.AllowedIPs}
	}))
	if options.Detour != "" && options.ListenPort != 0 {
		return nil, E.New("`listen_port` is conflict with `detour`")
	}
	// H: let the kernel fragment WireGuard's UDP, as official WireGuard does; with DF a packet
	// larger than the path MTU (a tunnel inside another tunnel) is dropped
	options.UDPFragmentDefault = true //H
	outboundDialer, err := dialer.NewWithOptions(dialer.Options{
		Context: ctx,
		Options: options.DialerOptions,
		RemoteIsDomain: common.Any(options.Peers, func(it option.WireGuardPeer) bool {
			return !M.ParseAddr(it.Address).IsValid()
		}),
		ResolverOnDetour: true,
	})
	if err != nil {
		return nil, err
	}
	var udpTimeout time.Duration
	if options.UDPTimeout != 0 {
		udpTimeout = time.Duration(options.UDPTimeout)
	} else {
		udpTimeout = C.UDPTimeout
	}
	fallback, err := peerFallback(options) //H
	if err != nil {                        //H
		return nil, err //H
	} //H
	networkManager := service.FromContext[adapter.NetworkManager](ctx)
	wgEndpoint, err := wireguard.NewEndpoint(wireguard.EndpointOptions{
		Context:         ctx,
		Logger:          logger,
		System:          options.System,
		Handler:         ep,
		UDPTimeout:      udpTimeout,
		ICMPTimeout:     C.ICMPTimeout,
		UDPMapping:      tun.NATMapping(options.UDPMapping),
		UDPFiltering:    tun.NATFiltering(options.UDPFiltering),
		UDPNATMax:       options.UDPNATMax,
		InterfaceFinder: networkManager.InterfaceFinder(),
		EgressPoolOptions: tun.UDPEgressPoolOptions{
			Logger:           logger,
			InterfaceFinder:  networkManager.InterfaceFinder(),
			InterfaceMonitor: networkManager.InterfaceMonitor(),
			IsExempt: func() bool {
				return networkManager.AutoRedirectOutputMark() != 0
			},
		},
		Dialer: outboundDialer,
		CreateDialer: func(interfaceName string) N.Dialer {
			return common.Must1(dialer.NewDefault(ctx, option.DialerOptions{
				AbstractDialerOptions: option.AbstractDialerOptions{
					BindInterface: interfaceName,
				},
			}))
		},
		Tag:        tag,
		Name:       options.Name,
		MTU:        options.MTU,
		Address:    options.Address,
		PrivateKey: options.PrivateKey,
		ListenPort: options.ListenPort,
		ResolvePeer: func(domain string) ([]netip.Addr, error) {
			return ep.dnsRouter.Lookup(ctx, domain, outboundDialer.(dialer.ResolveDialer).QueryOptions())
		},
		Peers: common.Map(options.Peers, func(it option.WireGuardPeer) wireguard.PeerOptions {
			return wireguard.PeerOptions{
				Endpoint:                    M.ParseSocksaddrHostPort(it.Address, it.Port),
				PublicKey:                   it.PublicKey,
				PreSharedKey:                it.PreSharedKey,
				AllowedIPs:                  it.AllowedIPs,
				PersistentKeepaliveInterval: it.PersistentKeepaliveInterval,
				Reserved:                    it.Reserved,
			}
		}),
		Workers: options.Workers,
		Noise:   options.Noise,
		// H: MTU discovery and the peer's fallback addresses, see transport/wireguard
		DisableMTUDiscovery: options.MTUDiscovery != nil && !*options.MTUDiscovery, //H: on unless false
		PeerFallback:        fallback,                                              //H
	})
	if err != nil {
		return nil, err
	}
	ep.endpoint = wgEndpoint
	return ep, nil
}

func (w *Endpoint) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateInitialize:
		err := w.endpoint.Initialize(oomkiller.MemoryPressure(w.ctx))
		if err != nil {
			return err
		}
		scope.Add(w.endpoint.Close)
	case adapter.StartStateStart:
		return w.endpoint.Start(false)
	case adapter.StartStatePostStart:
		err := w.endpoint.Start(true)
		if err != nil {
			return err
		}
		w.started.Store(true)
		scope.Add(func() error {
			w.bindAccess.Lock()
			w.started.Store(false)
			w.bindAccess.Unlock()
			return nil
		})
	}
	return nil
}

func (w *Endpoint) MultiplexEnabled() bool {
	return true
}

func (w *Endpoint) InterfaceUpdated(ctx context.Context) {
	if !w.started.Load() {
		return
	}
	go w.updateBind(ctx)
}

func (w *Endpoint) OnDemand() bool {
	return w.onDemand
}

func (w *Endpoint) SetKeepIdleConnections(keep bool) {
	w.endpoint.SetIdle(!keep)
}

func (w *Endpoint) updateBind(ctx context.Context) {
	w.bindAccess.Lock()
	defer w.bindAccess.Unlock()
	if ctx.Err() != nil || !w.started.Load() {
		return
	}
	err := w.endpoint.BindUpdate()
	if err != nil {
		w.logger.Error(E.Cause(err, "update WireGuard bind after network change"))
	}
}

func (w *Endpoint) PreMatchFlow(network string, destination netip.Addr) adapter.PreMatchAction {
	return adapter.PreMatchFlow
}

func (w *Endpoint) PortAddresses() (netip.Addr, netip.Addr) {
	return w.endpoint.PortAddresses()
}

func (w *Endpoint) PortMTU() uint32 {
	return w.endpoint.PortMTU()
}

func (w *Endpoint) UpstreamPort() any {
	return w.endpoint
}

func (w *Endpoint) AttachReturn(returnPath tun.Return) error {
	return w.endpoint.AttachReturn(returnPath)
}

func (w *Endpoint) DetachReturn(returnPath tun.Return) error {
	return w.endpoint.DetachReturn(returnPath)
}

func (w *Endpoint) JudgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) tun.FlowVerdict {
	for _, localPrefix := range w.localAddresses {
		if localPrefix.Contains(destination.Addr()) {
			return tun.FlowVerdict{Action: tun.ActionAccept}
		}
	}
	return adapter.JudgeFlow(w.router, adapter.InboundContext{Inbound: w.Tag(), InboundType: w.Type(), User: w.peerUsers.Lookup(source.Addr())}, network, source, destination, firstPacket) //H: user
}

func (w *Endpoint) NewDNSPacket(payload []byte, source M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
	ctx := log.ContextWithNewID(w.ctx)
	var metadata adapter.InboundContext
	metadata.Inbound = w.Tag()
	metadata.InboundType = w.Type()
	metadata.Network = N.NetworkUDP
	metadata.Source = source
	metadata.User = w.peerUsers.Lookup(source.Addr) //H
	metadata.Destination = destination
	metadata.Protocol = C.ProtocolDNS
	w.logger.InfoContext(ctx, "inbound DNS packet from ", source)
	w.router.HijackDNSPacket(ctx, payload, writer, metadata)
}

func (w *Endpoint) WritePackets(packets [][]byte) error {
	if !w.started.Load() {
		return E.New("WireGuard is not ready yet")
	}
	return w.endpoint.WritePackets(packets)
}

func (w *Endpoint) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	var metadata adapter.InboundContext
	metadata.Inbound = w.Tag()
	metadata.InboundType = w.Type()
	metadata.Source = source
	metadata.User = w.peerUsers.Lookup(source.Addr) //H
	for _, localPrefix := range w.localAddresses {
		if localPrefix.Contains(destination.Addr) {
			metadata.OriginDestination = destination
			if destination.Addr.Is4() {
				destination.Addr = netip.AddrFrom4([4]uint8{127, 0, 0, 1})
			} else {
				destination.Addr = netip.IPv6Loopback()
			}
			break
		}
	}
	metadata.Destination = destination
	w.logger.InfoContext(ctx, "inbound connection from ", source)
	w.logger.InfoContext(ctx, "inbound connection to ", metadata.Destination)
	w.router.RouteConnectionEx(ctx, conn, metadata, onClose)
}

func (w *Endpoint) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	var metadata adapter.InboundContext
	metadata.Inbound = w.Tag()
	metadata.InboundType = w.Type()
	metadata.Source = source
	metadata.User = w.peerUsers.Lookup(source.Addr) //H
	metadata.Destination = destination
	for _, localPrefix := range w.localAddresses {
		if localPrefix.Contains(destination.Addr) {
			metadata.OriginDestination = destination
			if destination.Addr.Is4() {
				metadata.Destination.Addr = netip.AddrFrom4([4]uint8{127, 0, 0, 1})
			} else {
				metadata.Destination.Addr = netip.IPv6Loopback()
			}
			conn = bufio.NewNATPacketConn(bufio.NewNetPacketConn(conn), metadata.OriginDestination, metadata.Destination)
		}
	}
	w.logger.InfoContext(ctx, "inbound packet connection from ", source)
	w.logger.InfoContext(ctx, "inbound packet connection to ", destination)
	w.router.RoutePacketConnectionEx(ctx, conn, metadata, onClose)
}

func (w *Endpoint) addressFamilies() (hasIPv4 bool, hasIPv6 bool) {
	for _, prefix := range w.localAddresses {
		unmapped := prefix.Addr().Unmap()
		if unmapped.Is4() {
			hasIPv4 = true
		} else if unmapped.Is6() {
			hasIPv6 = true
		}
	}
	return
}

func (w *Endpoint) isClosed() bool {
	if !w.started.Load() {
		return true
	}
	if w.ctx != nil && w.ctx.Err() != nil {
		return true
	}
	return false
}

func filterDestinationAddresses(addresses []netip.Addr, fqdn string, hasIPv4 bool, hasIPv6 bool) ([]netip.Addr, error) {
	filtered := make([]netip.Addr, 0, len(addresses))
	for _, addr := range addresses {
		unmapped := addr.Unmap()
		if unmapped.Is4() && hasIPv4 || unmapped.Is6() && hasIPv6 {
			filtered = append(filtered, addr)
		}
	}
	if len(filtered) == 0 {
		if len(addresses) > 0 {
			return nil, E.New("tunnel has no matching IPv4/IPv6 address family for ", fqdn)
		}
		return nil, E.New("no addresses found for ", fqdn)
	}
	return filtered, nil
}

func checkDestinationAddressFamily(addr netip.Addr, hasIPv4 bool, hasIPv6 bool) error {
	unmapped := addr.Unmap()
	if unmapped.Is4() && !hasIPv4 {
		return E.New("missing IPv4 local address")
	}
	if unmapped.Is6() && !hasIPv6 {
		return E.New("missing IPv6 local address")
	}
	return nil
}

func (w *Endpoint) dialSerialAbortOnClose(ctx context.Context, network string, port uint16, destinationAddresses []netip.Addr) (net.Conn, error) {
	var connErrors []error
	for _, address := range destinationAddresses {
		if err := ctx.Err(); err != nil {
			if len(connErrors) > 0 {
				return nil, E.Errors(connErrors...)
			}
			return nil, err
		}
		if w.isClosed() {
			return nil, net.ErrClosed
		}
		conn, err := w.endpoint.DialContext(ctx, network, M.SocksaddrFrom(address, port))
		if err == nil {
			return conn, nil
		}
		if errors.Is(err, net.ErrClosed) || w.isClosed() {
			if errors.Is(err, net.ErrClosed) {
				return nil, err
			}
			return nil, net.ErrClosed
		}
		if ctx.Err() != nil {
			if len(connErrors) == 0 {
				return nil, err
			}
			connErrors = append(connErrors, err)
			return nil, E.Errors(connErrors...)
		}
		connErrors = append(connErrors, err)
	}
	return nil, E.Errors(connErrors...)
}

func (w *Endpoint) listenSerialAbortOnClose(ctx context.Context, port uint16, destinationAddresses []netip.Addr) (net.PacketConn, netip.Addr, error) {
	var connErrors []error
	for _, address := range destinationAddresses {
		if err := ctx.Err(); err != nil {
			if len(connErrors) > 0 {
				return nil, netip.Addr{}, E.Errors(connErrors...)
			}
			return nil, netip.Addr{}, err
		}
		if w.isClosed() {
			return nil, netip.Addr{}, net.ErrClosed
		}
		conn, err := w.endpoint.ListenPacket(ctx, M.SocksaddrFrom(address, port))
		if err == nil {
			return conn, address, nil
		}
		if errors.Is(err, net.ErrClosed) || w.isClosed() {
			if errors.Is(err, net.ErrClosed) {
				return nil, netip.Addr{}, err
			}
			return nil, netip.Addr{}, net.ErrClosed
		}
		if ctx.Err() != nil {
			if len(connErrors) == 0 {
				return nil, netip.Addr{}, err
			}
			connErrors = append(connErrors, err)
			return nil, netip.Addr{}, E.Errors(connErrors...)
		}
		connErrors = append(connErrors, err)
	}
	return nil, netip.Addr{}, E.Errors(connErrors...)
}

func (w *Endpoint) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch network {
	case N.NetworkTCP:
		w.logger.InfoContext(ctx, "outbound connection to ", destination)
	case N.NetworkUDP:
		w.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	}
	if !w.started.Load() {
		return nil, E.New("WireGuard is not ready yet")
	}
	hasIPv4, hasIPv6 := w.addressFamilies()
	if destination.IsDomain() {
		destinationAddresses, err := w.dnsRouter.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{})
		if err != nil {
			return nil, err
		}
		filteredAddresses, err := filterDestinationAddresses(destinationAddresses, destination.Fqdn, hasIPv4, hasIPv6)
		if err != nil {
			return nil, err
		}
		return w.dialSerialAbortOnClose(ctx, network, destination.Port, filteredAddresses)
	} else if !destination.Addr.IsValid() {
		return nil, E.New("invalid destination: ", destination)
	}
	if err := checkDestinationAddressFamily(destination.Addr, hasIPv4, hasIPv6); err != nil {
		return nil, err
	}
	conn, err := w.endpoint.DialContext(ctx, network, destination)
	if err != nil && w.isClosed() {
		return nil, net.ErrClosed
	}
	return conn, err
}

func (w *Endpoint) ListenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	w.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	if !w.started.Load() {
		return nil, netip.Addr{}, E.New("WireGuard is not ready yet")
	}
	hasIPv4, hasIPv6 := w.addressFamilies()
	if destination.IsDomain() {
		destinationAddresses, err := w.dnsRouter.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{})
		if err != nil {
			return nil, netip.Addr{}, err
		}
		filteredAddresses, err := filterDestinationAddresses(destinationAddresses, destination.Fqdn, hasIPv4, hasIPv6)
		if err != nil {
			return nil, netip.Addr{}, err
		}
		packetConn, destinationAddress, err := w.listenSerialAbortOnClose(ctx, destination.Port, filteredAddresses)
		if err != nil {
			return nil, netip.Addr{}, err
		}
		return iponly.NewPacketConn(w.logger, packetConn), destinationAddress, nil
	}
	if destination.Addr.IsValid() {
		if err := checkDestinationAddressFamily(destination.Addr, hasIPv4, hasIPv6); err != nil {
			return nil, netip.Addr{}, err
		}
	}
	packetConn, err := w.endpoint.ListenPacket(ctx, destination)
	if err != nil {
		if w.isClosed() {
			return nil, netip.Addr{}, net.ErrClosed
		}
		return nil, netip.Addr{}, err
	}
	if destination.IsIP() {
		return iponly.NewPacketConn(w.logger, packetConn), destination.Addr, nil
	}
	return iponly.NewPacketConn(w.logger, packetConn), netip.Addr{}, nil
}

func (w *Endpoint) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	packetConn, destinationAddress, err := w.ListenPacketWithDestination(ctx, destination)
	if err != nil {
		return nil, err
	}
	if destinationAddress.IsValid() && destination != M.SocksaddrFrom(destinationAddress, destination.Port) {
		return bufio.NewNATPacketConn(bufio.NewPacketConn(packetConn), M.SocksaddrFrom(destinationAddress, destination.Port), destination), nil
	}
	return packetConn, nil
}

func (w *Endpoint) PreferredDomain(metadata *adapter.InboundContext, domain string) bool {
	return false
}

func (w *Endpoint) PreferredAddress(metadata *adapter.InboundContext, address netip.Addr) bool {
	if !w.started.Load() {
		return false
	}
	return w.endpoint.Lookup(address) != nil
}

// IpcGet returns the device's state in the UAPI format; WARP reads handshakes and traffic from it. //H
func (w *Endpoint) IpcGet() (string, error) {
	return w.endpoint.IpcGet()
}
