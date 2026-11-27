package masque

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/sagernet/quic-go/http3"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

type TunnelDevice interface {
	ReadPacket(buf []byte) (int, error)
	WritePacket(pkt []byte) error
}

type Tunnel struct {
	ctx          context.Context
	cancel       context.CancelFunc // ends the loops and a connect in progress on close
	logger       logger.ContextLogger
	options      TunnelOptions
	tunDevice    Device
	tunnelDevice TunnelDevice

	udpConn net.PacketConn
	tr      *http3.Transport
	ipConn  *connectip.Conn

	mtx sync.Mutex

	// h_connect.go
	endpointAccess sync.Mutex
	failures       map[bool]int // consecutive failed connects, per HTTP/2
	autoAccess     sync.Mutex
	http2Until     time.Time
	http2Step      int
	activeHTTP2    atomic.Bool // the current connection is HTTP/2
	connected      atomic.Bool // H: a connection to the server is up; read without the lock, which a connect holds
	closed         atomic.Bool // H: Close was called
	started        atomic.Bool // H: Start(true) launched maintainTunnel

	stateMtx   sync.Mutex    // H: guards connecting and attemptCh (never held across I/O)
	connecting bool          // H: a connect() call is actively in flight
	attemptCh  chan struct{} // H: closed when the current connect() attempt finishes

	lastError atomic.Pointer[error] // H: why the last connect failed, nil once one worked; see LastError
}

// IsConnected reports whether the tunnel has a connection to the server. //H
func (e *Tunnel) IsConnected() bool {
	return e.connected.Load()
}

// IsClosed reports whether the tunnel has been closed. //H
func (e *Tunnel) IsClosed() bool {
	if e.closed.Load() {
		return true
	}
	if e.ctx != nil {
		select {
		case <-e.ctx.Done():
			return true
		default:
		}
	}
	return false
}

// HasIPv4 reports whether the tunnel has an IPv4 local address configured. //H
func (e *Tunnel) HasIPv4() bool {
	if e.tunDevice != nil {
		return e.tunDevice.HasIPv4()
	}
	for _, prefix := range e.options.Address {
		if prefix.Addr().Unmap().Is4() {
			return true
		}
	}
	return false
}

// HasIPv6 reports whether the tunnel has an IPv6 local address configured. //H
func (e *Tunnel) HasIPv6() bool {
	if e.tunDevice != nil {
		return e.tunDevice.HasIPv6()
	}
	for _, prefix := range e.options.Address {
		addr := prefix.Addr()
		if addr.Is6() && !addr.Is4In6() {
			return true
		}
	}
	return false
}

func (e *Tunnel) beginAttempt() {
	e.stateMtx.Lock()
	if !e.connecting {
		e.connecting = true
		e.attemptCh = make(chan struct{})
	}
	e.stateMtx.Unlock()
}

func (e *Tunnel) finishAttempt() {
	e.stateMtx.Lock()
	if e.connecting {
		e.connecting = false
		if e.attemptCh != nil {
			close(e.attemptCh)
			e.attemptCh = nil
		}
	}
	e.stateMtx.Unlock()
}

// WaitConnected waits for an in-flight MASQUE connect attempt when the tunnel is not yet
// connected, surfacing any connect error immediately instead of letting gVisor stall in SYN
// retransmission. //H
func (e *Tunnel) WaitConnected(ctx context.Context) error {
	if e.IsClosed() {
		return net.ErrClosed
	}
	if e.connected.Load() || !e.started.Load() {
		return nil
	}
	e.stateMtx.Lock()
	connecting := e.connecting
	attemptCh := e.attemptCh
	e.stateMtx.Unlock()

	if connecting && attemptCh != nil {
		select {
		case <-attemptCh:
		case <-e.ctx.Done():
			return net.ErrClosed
		case <-ctx.Done():
			return ctx.Err()
		}
		if e.IsClosed() {
			return net.ErrClosed
		}
		if e.connected.Load() {
			return nil
		}
	}
	if err := e.LastError(); err != nil {
		return E.Cause(err, "connect MASQUE tunnel")
	}
	if e.IsClosed() {
		return net.ErrClosed
	}
	if e.connected.Load() {
		return nil
	}
	return E.New("MASQUE tunnel is not connected")
}

func NewTunnel(ctx context.Context, logger logger.ContextLogger, options TunnelOptions) (*Tunnel, error) {
	if options.MTU == 0 { //H
		options.MTU = DefaultMTU //H
	} //H
	if options.MTU < DefaultMTU || options.MTU > 9000 { //H
		return nil, E.New("MASQUE mtu must be between ", DefaultMTU, " and 9000") //H
	} //H
	deviceOptions := DeviceOptions{
		Context:    ctx,
		Logger:     logger,
		Handler:    options.Handler,
		UDPTimeout: options.UDPTimeout,
		MTU:        options.MTU, //H
		Address:    options.Address,
	}
	tunDevice, err := NewDevice(deviceOptions)
	if err != nil {
		return nil, E.Cause(err, "create MASQUE device")
	}
	ctx, cancel := context.WithCancel(ctx)
	return &Tunnel{
		ctx:          ctx,
		cancel:       cancel,
		logger:       logger,
		options:      options,
		tunDevice:    tunDevice,
		tunnelDevice: NewNetstackAdapter(tunDevice),
		failures:     make(map[bool]int),
	}, nil
}

func (e *Tunnel) Start(resolve bool) error {
	if resolve {
		err := e.tunDevice.Start()
		if err != nil {
			return err
		}
		e.beginAttempt()
		e.started.Store(true)
		go e.maintainTunnel()
	}
	return nil
}

func (e *Tunnel) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if !destination.Addr.IsValid() {
		return nil, E.Cause(os.ErrInvalid, "invalid non-IP destination")
	}
	if e.IsClosed() {
		return nil, net.ErrClosed
	}
	if err := e.WaitConnected(ctx); err != nil {
		return nil, err
	}
	conn, err := e.tunDevice.DialContext(ctx, network, destination)
	if err != nil && e.IsClosed() {
		return nil, net.ErrClosed
	}
	return conn, err
}

func (e *Tunnel) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if !destination.Addr.IsValid() {
		return nil, E.Cause(os.ErrInvalid, "invalid non-IP destination")
	}
	if e.IsClosed() {
		return nil, net.ErrClosed
	}
	if err := e.WaitConnected(ctx); err != nil {
		return nil, err
	}
	conn, err := e.tunDevice.ListenPacket(ctx, destination)
	if err != nil && e.IsClosed() {
		return nil, net.ErrClosed
	}
	return conn, err
}

func (e *Tunnel) Close() error {
	// cancel first: a connect in progress holds the lock until the context ends
	e.closed.Store(true)
	e.connected.Store(false)
	e.cancel()
	e.finishAttempt()
	e.mtx.Lock()
	defer e.mtx.Unlock()
	if e.ipConn != nil {
		e.ipConn.Close()
		if e.udpConn != nil {
			e.udpConn.Close()
		}
		if e.tr != nil {
			e.tr.Close()
		}
		e.ipConn = nil
	}
	return e.tunDevice.Close()
}

func (e *Tunnel) maintainTunnel() {
	go func() {
		buf := make([]byte, e.options.MTU) //H: a packet as large as the MTU, not cut at 1280
		for e.ctx.Err() == nil {
			n, err := e.tunnelDevice.ReadPacket(buf)
			if err != nil {
				if e.ctx.Err() != nil {
					// closed: the device read fails at once, so going on would spin
					return
				}
				e.logger.ErrorContext(e.ctx, fmt.Errorf("failed to read from TUN device: %v", err))
				continue
			}
			ipConn, err := e.getIpConn()
			if err != nil {
				return
			}
			icmp, err := ipConn.WritePacket(buf[:n])
			if err != nil {
				if errors.As(err, new(*connectip.CloseError)) {
					if ok := e.closeIpConn(ipConn); ok {
						e.logger.ErrorContext(e.ctx, fmt.Errorf("connection closed while writing to IP connection: %w", err))
					}
					continue
				}
				e.logger.ErrorContext(e.ctx, fmt.Errorf("Error writing to IP connection: %v, continuing...", err))
				continue
			}
			if len(icmp) > 0 {
				if err := e.tunnelDevice.WritePacket(icmp); err != nil {
					if errors.As(err, new(*connectip.CloseError)) {
						e.logger.ErrorContext(e.ctx, fmt.Errorf("connection closed while writing ICMP to TUN device: %v", err))
						continue
					}
					e.logger.ErrorContext(e.ctx, fmt.Errorf("Error writing ICMP to TUN device: %v, continuing...", err))
				}
			}
		}
	}()
	go func() {
		buf := make([]byte, e.options.MTU) //H: a packet as large as the MTU, not cut at 1280
		for e.ctx.Err() == nil {
			ipConn, err := e.getIpConn()
			if err != nil {
				return
			}
			n, err := ipConn.ReadPacket(buf, true)
			if err != nil {
				if e.activeHTTP2.Load() || errors.As(err, new(*connectip.CloseError)) {
					if ok := e.closeIpConn(ipConn); ok {
						e.logger.ErrorContext(e.ctx, fmt.Errorf("connection closed while reading from IP connection: %v", err))
					}
					continue
				}
				e.logger.ErrorContext(e.ctx, fmt.Errorf("Error reading from IP connection: %v, continuine...", err))
				continue
			}
			if err := e.tunnelDevice.WritePacket(buf[:n]); err != nil {
				continue
			}
		}
	}()
	<-e.ctx.Done()
}

func (e *Tunnel) getIpConn() (*connectip.Conn, error) {
	e.mtx.Lock()
	defer e.mtx.Unlock()
	if e.ctx.Err() != nil {
		e.finishAttempt()
		return nil, e.ctx.Err()
	}
	if e.ipConn != nil {
		return e.ipConn, nil
	}
	timer := time.NewTimer(0)
	defer timer.Stop()
	for failures := 1; ; failures++ { //H
		e.beginAttempt()
		conn, err := e.connect()
		if err == nil {
			e.udpConn = conn.udpConn
			e.tr = conn.tr
			e.ipConn = conn.ipConn
			e.activeHTTP2.Store(conn.http2)
			e.connected.Store(true) //H
			e.lastError.Store(nil)  //H
			e.finishAttempt()
			e.logger.InfoContext(e.ctx, "connected to MASQUE server over ", map[bool]string{true: "HTTP/2", false: "HTTP/3"}[conn.http2])
			return conn.ipConn, nil
		}
		if e.ctx.Err() != nil {
			e.finishAttempt()
			return nil, e.ctx.Err()
		}
		e.logger.ErrorContext(e.ctx, E.Cause(err, "connect MASQUE tunnel"))
		e.lastError.Store(&err) //H
		e.finishAttempt()
		timer.Reset(reconnectBackoff(e.options.ReconnectDelay, failures)) //H
		select {
		case <-e.ctx.Done():
			return nil, e.ctx.Err()
		case <-timer.C:
		}
	}
}

func (e *Tunnel) closeIpConn(ipConn *connectip.Conn) bool {
	e.mtx.Lock()
	defer e.mtx.Unlock()
	if ipConn == e.ipConn {
		e.connected.Store(false) //H
		if e.ctx.Err() == nil && e.started.Load() {
			e.beginAttempt()
		}
		e.ipConn.Close()
		if e.udpConn != nil {
			e.udpConn.Close()
		}
		if e.tr != nil {
			e.tr.Close()
		}
		e.ipConn = nil
		return true
	}
	return false
}
