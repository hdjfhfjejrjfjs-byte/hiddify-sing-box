package masque

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/iponly" //H
	"github.com/sagernet/sing-box/common/monitoring"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/hiddify/warpscan"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/masque"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

// detourSettle is the least time between two moves of the tunnel when a group detour moves by
// itself (a URL test, a balancer). //H
const detourSettle = 30 * time.Second //H

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[option.MASQUEOutboundOptions](registry, C.TypeMASQUE, NewOutbound)
}

// Outbound is a MASQUE tunnel to Cloudflare WARP with a device enrolled elsewhere: the one in the
// config (device), or the one the warp endpoint registered (NewWARPOutbound). It never registers
// a device itself; the warp endpoint does, with mode masque. A self-hosted MASQUE server is
// reached with masque-client.
type Outbound struct {
	outbound.Adapter
	ctx          context.Context
	dnsRouter    adapter.DNSRouter
	logger       logger.ContextLogger
	options      option.MASQUEOutboundOptions
	tunnel       *masque.Tunnel
	startHandler func()
	scanner      *masqueScanner //H

	warpConfig   *Config     // the device of the warp endpoint, which registered it
	peer         M.Socksaddr // the endpoint of the warp endpoint's server and server_port
	profileKey   string
	scanStatus   warpscan.Status
	done         chan struct{}
	tracker      adapter.StatusTracker
	doneOnce     sync.Once
	tunnelAccess sync.Mutex //H: currentTunnel reads it while the tunnel is set up or closed

	onRejected func(err error) //H: told when Cloudflare refuses the device; see SetOnRejected

	await chan struct{}

	ownerFollowsDetour bool //H: see followDetour

	setupError adapter.LastError //H: why the device or the tunnel could not be set up; see StatusError
}

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.MASQUEOutboundOptions) (adapter.Outbound, error) {
	if options.Device == nil { //H: it does not register WARP devices
		return nil, errNoDevice //H
	} //H
	return newWARPOutbound(ctx, logger, tag, options, nil, M.Socksaddr{}, "")
}

// NewWARPOutbound creates a MASQUE tunnel to WARP for the warp endpoint, with the device it
// registered and the endpoint it chose (unset for the profile's). profileKey names the scanner
// scores.
func NewWARPOutbound(ctx context.Context, logger log.ContextLogger, tag string, options option.MASQUEOutboundOptions, config *Config, peer M.Socksaddr, profileKey string) (*Outbound, error) {
	if config == nil {
		return nil, E.New("missing WARP MASQUE config")
	}
	outbound, err := newWARPOutbound(ctx, logger, tag, options, config, peer, profileKey) //H
	if err == nil {                                                                       //H
		outbound.ownerFollowsDetour = true // H: the warp endpoint moves the tunnel itself
	} //H
	return outbound, err //H
}

func newWARPOutbound(ctx context.Context, logger log.ContextLogger, tag string, options option.MASQUEOutboundOptions, config *Config, peer M.Socksaddr, profileKey string) (*Outbound, error) {
	if _, err := tunnelMode(options); err != nil { // a wrong vhttp fails the config, not the start
		return nil, err
	}
	if err := validateNoisePresets(options.Scanner); err != nil { //H
		return nil, err //H
	} //H
	if profileKey == "" {
		profileKey = options.UniqueIdentifier //H: unique_identifier, so renaming the outbound keeps the device
	}
	if profileKey == "" {
		profileKey = tag
	}
	if config == nil && options.Device != nil { //H: an enrolled device, without the API
		var err error                                               //H
		if config, err = deviceConfig(options.Device); err != nil { //H
			return nil, err //H
		} //H
	} //H
	outbound := &Outbound{
		Adapter:    outbound.NewAdapterWithDialerOptions(C.TypeMASQUE, tag, []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, options.DialerOptions),
		ctx:        ctx,
		dnsRouter:  service.FromContext[adapter.DNSRouter](ctx),
		logger:     logger,
		options:    options,
		warpConfig: config,
		peer:       peer,
		profileKey: profileKey,
		done:       make(chan struct{}),
		await:      make(chan struct{}),
	}
	outbound.startHandler = func() {
		defer close(outbound.await)
		if err := outbound.startTunnel(outbound.warpConfig); err != nil {
			logger.ErrorContext(ctx, err)
			outbound.setupError.Set(err) //H
		}
		if outbound.isClosed() { // closed while the tunnel was set up
			outbound.closeTunnel()
		}
	}
	return outbound, nil
}

// warpTLS is the TLS of a tunnel to WARP with the device in appConfig: its MASQUE key as a client
// certificate, and the endpoint's key pinned.
func warpTLS(ctx context.Context, logger logger.ContextLogger, options option.MASQUEOutboundOptions, appConfig *Config) (tls.Config, error) {
	privKey, err := appConfig.GetEcPrivateKey()
	if err != nil {
		return nil, E.New("failed to get private key: ", err)
	}
	peerPubKey, err := appConfig.GetEcEndpointPublicKey()
	if err != nil {
		return nil, E.New("failed to get public key: ", err)
	}
	cert, err := masque.GenerateCert(privKey, &privKey.PublicKey)
	if err != nil {
		return nil, E.New("failed to generate cert: ", err)
	}
	serverName := options.ServerName //H
	if serverName == "" {
		serverName = defaultServerName
	}
	tlsConfig, err := tls.NewMASQUEClient(ctx, logger, serverName, cert, privKey, peerPubKey, options.MASQUEOutboundTLSOptions) //H
	if err != nil {
		return nil, E.New("failed to prepare TLS config: ", err)
	}
	return tlsConfig, nil
}

// startTunnel starts the tunnel to WARP with the device in appConfig.
func (w *Outbound) startTunnel(appConfig *Config) error {
	ctx, logger, options := w.ctx, w.logger, w.options
	mode, err := tunnelMode(options)
	if err != nil {
		return err
	}
	tlsConfig, err := warpTLS(ctx, logger, options, appConfig)
	if err != nil {
		return err
	}
	udpTimeout := C.UDPTimeout
	if options.UDPTimeout != 0 {
		udpTimeout = time.Duration(options.UDPTimeout)
	}
	udpKeepalivePeriod := 30 * time.Second
	if options.UDPKeepalivePeriod != 0 {
		udpKeepalivePeriod = time.Duration(options.UDPKeepalivePeriod)
	}
	outboundDialer, err := dialer.NewWithOptions(dialer.Options{
		Context:          ctx,
		Options:          options.DialerOptions,
		RemoteIsDomain:   false,
		ResolverOnDetour: true,
	})
	if err != nil {
		return err
	}
	addresses, err := appConfig.Addresses()
	if err != nil {
		return err
	}
	var scanner *masqueScanner
	var scan func(http2 bool) (net.Addr, error)
	if options.Scanner != nil && options.Scanner.Enabled && !hasPeer(w.peer) { //H: look for endpoints that answer
		scanner, err = newMASQUEScanner(ctx, logger, w.profileKey, options, outboundDialer, tlsConfig, &w.scanStatus)
		if err != nil {
			logger.WarnContext(ctx, "WARP scanner: ", err)
			scanner = nil
		} else {
			scan = func(http2 bool) (net.Addr, error) { return scanner.Scan(http2, nil) }
		}
	}
	peer := w.peer
	if peer.IsFqdn() { // the warp endpoint's server is a domain
		addresses, err := w.dnsRouter.Lookup(ctx, peer.Fqdn, adapter.DNSQueryOptions{})
		if err != nil {
			return E.Cause(err, "resolve WARP server ", peer.Fqdn)
		}
		peer = M.SocksaddrFrom(addresses[0], peer.Port)
	}
	var rotator *detourEndpointRotator
	if scanner == nil && !hasPeer(peer) && options.Detour != "" {
		rotator = newDetourEndpointRotator(appConfig, options)
		scan = rotator.InitialEndpoint
	}
	endpoint, h2Endpoint, mode, err := selectEndpoints(ctx, logger, appConfig, mode, options.UseIPv6, peer, scan)
	if err != nil {
		return E.New("failed to select endpoint: ", err)
	}
	failoverThreshold := 0
	if rotator != nil {
		failoverThreshold = 1
	}
	tunnel, err := masque.NewTunnel(ctx, logger, masque.TunnelOptions{
		Dialer:               outboundDialer,
		Address:              addresses,
		Endpoint:             endpoint,
		TLSConfig:            tlsConfig,
		UseHTTP2:             mode == masque.ModeHTTP2,
		Mode:                 mode,
		H2Endpoint:           h2Endpoint,
		UDPTimeout:           udpTimeout,
		UDPKeepalivePeriod:   udpKeepalivePeriod,
		UDPInitialPacketSize: options.UDPInitialPacketSize,
		MTU:                  options.MTU,
		ReconnectDelay:       options.ReconnectDelay.Build(),
		FailoverAfter:        failoverThreshold,
	})
	if err != nil {
		if scanner != nil { //H
			scanner.Close() //H
		} //H
		return err
	}
	if scanner != nil { //H: scores and failover
		tunnel.SetFailover(scanner.OnConnected, scanner.NextEndpoint)
		tunnel.SetTLSConfigFor(scanner.noises.TLSConfig) //H: the server name the scanner found
		w.tunnelAccess.Lock()                            //H
		w.scanner = scanner
		w.tunnelAccess.Unlock() //H
	} else if rotator != nil {
		tunnel.SetFailover(rotator.OnConnected, rotator.NextEndpoint)
	}
	if w.onRejected != nil { //H
		tunnel.SetOnRejected(w.onRejected) //H
	} //H
	w.tunnelAccess.Lock()   //H
	w.tunnel = tunnel       //H
	w.tunnelAccess.Unlock() //H
	if err = tunnel.Start(false); err != nil {
		return err
	}
	// the tunnel connects, and reconnects, by itself
	if err = tunnel.Start(true); err != nil {
		return err
	}
	w.followDetour()
	return nil
}

// followDetour reconnects the tunnel when a group detour moves to another member: the tunnel
// keeps its connection on the member it was opened through.
func (w *Outbound) followDetour() {
	if w.options.Detour == "" || w.ownerFollowsDetour { //H
		return
	}
	outboundManager := service.FromContext[adapter.OutboundManager](w.ctx)
	if outboundManager == nil {
		return
	}
	detour, loaded := outboundManager.Outbound(w.options.Detour)
	if !loaded {
		return
	}
	network := N.NetworkUDP
	if mode, _ := tunnelMode(w.options); mode == masque.ModeHTTP2 {
		network = N.NetworkTCP
	}
	// H: a move a group made by itself waits a little: another may follow soon
	monitoring.FollowDetourSettled(w.ctx, w.done, detour, network, detourSettle, func() bool { return !adapter.IsReady(w) }, func(change monitoring.DetourChange) { //H
		w.logger.InfoContext(w.ctx, "detour moved from ", change.From, " to ", change.To, ", reconnecting") //H
		if tunnel := w.currentTunnel(); tunnel != nil {                                                     //H
			tunnel.ResetConnection() //H
		} //H
	})
}

func (w *Outbound) isClosed() bool {
	select {
	case <-w.done:
		return true
	default:
		return false
	}
}

// Status is ready while the tunnel has a connection to the server, not once it is set up;
// searching while the scanner looks for an endpoint; reconnecting after it was ready; failed
// when the tunnel could not be set up. //H
func (w *Outbound) Status() adapter.Status {
	select {
	case <-w.await:
	default:
		if w.scanStatus.IsScanning() {
			return adapter.StatusSearching
		}
		return adapter.StatusConnecting
	}
	tunnel := w.currentTunnel() //H
	if tunnel == nil {
		return adapter.StatusFailed
	}
	if !tunnel.IsConnected() && w.scanStatus.IsScanning() {
		return adapter.StatusSearching
	}
	return w.tracker.Status(tunnel.IsConnected())
}

// DisplayType names the tunnel and the scanner status. //H
func (w *Outbound) DisplayType() string {
	return C.DisplayWARPMASQUE + w.scanStatus.String()
}

// ScanStatus is the status of the scanner, for the warp endpoint's display type. //H
func (w *Outbound) ScanStatus() *warpscan.Status {
	return &w.scanStatus
}

func (w *Outbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage == adapter.StartStateInitialize {
		scope.Add(w.Close) // H: closed with the box
	}
	if stage != adapter.StartStatePostStart {
		return nil
	}
	go w.startHandler()
	return nil
}

func (w *Outbound) Close() error {
	w.doneOnce.Do(func() { close(w.done) }) // ends a registration in progress

	if scanner := w.currentScanner(); scanner != nil { //H: its searches end with it
		scanner.Close() //H
	} //H
	select {
	case <-w.await:
		return w.closeTunnel()
	default:
		return nil // not started, or the start handler closes the tunnel once set up
	}
}

func (w *Outbound) closeTunnel() error {
	w.tunnelAccess.Lock()   //H
	tunnel := w.tunnel      //H
	w.tunnel = nil          //H
	w.tunnelAccess.Unlock() //H
	if tunnel == nil {
		return nil
	}
	return tunnel.Close()
}

// currentTunnel is the tunnel in use, nil before it is set up and after it is closed. //H
func (w *Outbound) currentTunnel() *masque.Tunnel {
	w.tunnelAccess.Lock()
	defer w.tunnelAccess.Unlock()
	return w.tunnel
}

func (w *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if w.isClosed() {
		return nil, net.ErrClosed
	}
	tunnel, err := w.initializedTunnel(ctx) //H
	if err != nil {
		return nil, err
	}
	if tunnel.IsClosed() {
		return nil, net.ErrClosed
	}
	switch network {
	case N.NetworkTCP:
		w.logger.InfoContext(ctx, "outbound connection to ", destination)
	case N.NetworkUDP:
		w.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	}
	if destination.IsDomain() {
		destinationAddresses, err := w.dnsRouter.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{})
		if err != nil {
			return nil, err
		}
		filteredAddresses, err := filterDestinationAddresses(destinationAddresses, destination.Fqdn, tunnel.HasIPv4(), tunnel.HasIPv6())
		if err != nil {
			return nil, err
		}
		if err := tunnel.WaitConnected(ctx); err != nil {
			return nil, err
		}
		return w.dialSerialAbortOnClose(ctx, tunnel, network, destination.Port, filteredAddresses)
	} else if !destination.Addr.IsValid() {
		return nil, E.New("invalid destination: ", destination)
	}
	if err := checkDestinationAddressFamily(destination.Addr, tunnel.HasIPv4(), tunnel.HasIPv6()); err != nil {
		return nil, err
	}
	return tunnel.DialContext(ctx, network, destination)
}

func (w *Outbound) ListenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	if w.isClosed() {
		return nil, netip.Addr{}, net.ErrClosed
	}
	tunnel, err := w.initializedTunnel(ctx) //H
	if err != nil {
		return nil, netip.Addr{}, err
	}
	if tunnel.IsClosed() {
		return nil, netip.Addr{}, net.ErrClosed
	}
	w.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	if destination.IsDomain() {
		destinationAddresses, err := w.dnsRouter.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{})
		if err != nil {
			return nil, netip.Addr{}, err
		}
		filteredAddresses, err := filterDestinationAddresses(destinationAddresses, destination.Fqdn, tunnel.HasIPv4(), tunnel.HasIPv6())
		if err != nil {
			return nil, netip.Addr{}, err
		}
		if err := tunnel.WaitConnected(ctx); err != nil {
			return nil, netip.Addr{}, err
		}
		packetConn, destinationAddress, err := w.listenSerialAbortOnClose(ctx, tunnel, destination.Port, filteredAddresses) //H
		if err != nil {                                                                                                     //H
			return nil, netip.Addr{}, err //H
		}
		return iponly.NewPacketConn(w.logger, packetConn), destinationAddress, nil //H
	}
	if destination.Addr.IsValid() {
		if err := checkDestinationAddressFamily(destination.Addr, tunnel.HasIPv4(), tunnel.HasIPv6()); err != nil {
			return nil, netip.Addr{}, err
		}
	}
	packetConn, err := tunnel.ListenPacket(ctx, destination)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	// the tunnel's netstack takes IP destinations only: a packet to a domain (Chrome's QUIC to a
	// FakeIP-mapped name) panicked in gonet.UDPConn.WriteTo and took the core down (#2569) //H
	if destination.IsIP() {
		return iponly.NewPacketConn(w.logger, packetConn), destination.Addr, nil //H
	}
	return iponly.NewPacketConn(w.logger, packetConn), netip.Addr{}, nil //H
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

func (w *Outbound) dialSerialAbortOnClose(ctx context.Context, tunnel *masque.Tunnel, network string, port uint16, destinationAddresses []netip.Addr) (net.Conn, error) {
	var connErrors []error
	for _, address := range destinationAddresses {
		if err := ctx.Err(); err != nil {
			if len(connErrors) > 0 {
				return nil, E.Errors(connErrors...)
			}
			return nil, err
		}
		if w.isClosed() || tunnel.IsClosed() {
			return nil, net.ErrClosed
		}
		conn, err := tunnel.DialContext(ctx, network, M.SocksaddrFrom(address, port))
		if err == nil {
			return conn, nil
		}
		if errors.Is(err, net.ErrClosed) || w.isClosed() || tunnel.IsClosed() {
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

func (w *Outbound) listenSerialAbortOnClose(ctx context.Context, tunnel *masque.Tunnel, port uint16, destinationAddresses []netip.Addr) (net.PacketConn, netip.Addr, error) {
	var connErrors []error
	for _, address := range destinationAddresses {
		if err := ctx.Err(); err != nil {
			if len(connErrors) > 0 {
				return nil, netip.Addr{}, E.Errors(connErrors...)
			}
			return nil, netip.Addr{}, err
		}
		if w.isClosed() || tunnel.IsClosed() {
			return nil, netip.Addr{}, net.ErrClosed
		}
		conn, err := tunnel.ListenPacket(ctx, M.SocksaddrFrom(address, port))
		if err == nil {
			return conn, address, nil
		}
		if errors.Is(err, net.ErrClosed) || w.isClosed() || tunnel.IsClosed() {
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

func (w *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	packetConn, destinationAddress, err := w.ListenPacketWithDestination(ctx, destination)
	if err != nil {
		return nil, err
	}
	if destinationAddress.IsValid() && destination != M.SocksaddrFrom(destinationAddress, destination.Port) {
		return bufio.NewNATPacketConn(bufio.NewPacketConn(packetConn), M.SocksaddrFrom(destinationAddress, destination.Port), destination), nil
	}
	return packetConn, nil
}

func (w *Outbound) initializedTunnel(ctx context.Context) (*masque.Tunnel, error) { //H: the tunnel, once set up
	select {
	case <-w.await:
	case <-w.done:
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if w.isClosed() {
		return nil, net.ErrClosed
	}
	tunnel := w.currentTunnel() //H
	if tunnel == nil {
		return nil, E.New("tunnel not initialized")
	}
	return tunnel, nil
}

// InterfaceUpdated reconnects the tunnel on the new network, after naming it for the scores. //H
func (w *Outbound) InterfaceUpdated(ctx context.Context) {
	select {
	case <-w.await:
	default:
		return
	}
	tunnel := w.currentTunnel() //H
	if tunnel == nil {
		return
	}
	go func() {
		if scanner := w.currentScanner(); scanner != nil { //H
			scanner.DetectNetwork(true)
		}
		tunnel.ResetConnection()
	}()
}

// hasPeer reports whether the warp endpoint fixed the server, its port, or both.
func hasPeer(peer M.Socksaddr) bool {
	return peer.IsValid() || peer.Port != 0
}
