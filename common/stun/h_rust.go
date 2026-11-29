package stun

import (
	"context"
	"net"
	"net/netip"
	"time"

	"github.com/sagernet/sing-box/hiddify/rustffi"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/bufio/deadline"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	DefaultServer = "stun.voipgate.com:3478"

	changeIP   byte = 0x04
	changePort byte = 0x02

	defaultRTO    = 500 * time.Millisecond
	minRTO        = 250 * time.Millisecond
	maxRetransmit = 2
)

type Phase int32

const (
	PhaseBinding Phase = iota
	PhaseNATMapping
	PhaseNATFiltering
	PhaseDone
)

type NATMapping int32

const (
	NATMappingUnknown NATMapping = iota
	_
	NATMappingEndpointIndependent
	NATMappingAddressDependent
	NATMappingAddressAndPortDependent
)

func (m NATMapping) String() string {
	switch m {
	case NATMappingEndpointIndependent:
		return "Endpoint Independent"
	case NATMappingAddressDependent:
		return "Address Dependent"
	case NATMappingAddressAndPortDependent:
		return "Address and Port Dependent"
	default:
		return "Unknown"
	}
}

type NATFiltering int32

const (
	NATFilteringUnknown NATFiltering = iota
	NATFilteringEndpointIndependent
	NATFilteringAddressDependent
	NATFilteringAddressAndPortDependent
)

func (f NATFiltering) String() string {
	switch f {
	case NATFilteringEndpointIndependent:
		return "Endpoint Independent"
	case NATFilteringAddressDependent:
		return "Address Dependent"
	case NATFilteringAddressAndPortDependent:
		return "Address and Port Dependent"
	default:
		return "Unknown"
	}
}

type TransactionID [12]byte

type Options struct {
	Server     string
	Dialer     N.Dialer
	Context    context.Context
	OnProgress func(Progress)
}

type Progress struct {
	Phase        Phase
	ExternalAddr string
	LatencyMs    int32
	NATMapping   NATMapping
	NATFiltering NATFiltering
}

type Result struct {
	ExternalAddr     string
	LatencyMs        int32
	NATMapping       NATMapping
	NATFiltering     NATFiltering
	NATTypeSupported bool
}

type parsedResponse struct {
	xorMappedAddr netip.AddrPort
	mappedAddr    netip.AddrPort
	otherAddr     netip.AddrPort
}

func (r *parsedResponse) externalAddr() (netip.AddrPort, bool) {
	if r.xorMappedAddr.IsValid() {
		return r.xorMappedAddr, true
	}
	if r.mappedAddr.IsValid() {
		return r.mappedAddr, true
	}
	return netip.AddrPort{}, false
}

func newTransactionID() TransactionID {
	return TransactionID(rustffi.STUNNewTxID())
}

func roundTrip(conn net.PacketConn, addr net.Addr, txID TransactionID, hasChange bool, changeFlags byte, rto time.Duration) (*parsedResponse, time.Duration, error) {
	request := rustffi.STUNBuildRequest([12]byte(txID), hasChange, changeFlags)
	currentRTO := rto
	retransmitCount := 0

	sendTime := time.Now()
	_, err := conn.WriteTo(request, addr)
	if err != nil {
		return nil, 0, E.Cause(err, "send STUN request")
	}

	buf := make([]byte, 1024)
	for {
		err = conn.SetReadDeadline(sendTime.Add(currentRTO))
		if err != nil {
			return nil, 0, E.Cause(err, "set read deadline")
		}

		n, _, readErr := conn.ReadFrom(buf)
		if readErr != nil {
			if E.IsTimeout(readErr) && retransmitCount < maxRetransmit {
				retransmitCount++
				currentRTO *= 2
				sendTime = time.Now()
				_, err = conn.WriteTo(request, addr)
				if err != nil {
					return nil, 0, E.Cause(err, "retransmit STUN request")
				}
				continue
			}
			return nil, 0, E.Cause(readErr, "read STUN response")
		}

		if !rustffi.STUNMatchesTxID(buf[:n], [12]byte(txID)) {
			continue
		}

		latency := time.Since(sendTime)
		xorMapped, mapped, other, parseErr := rustffi.STUNParseResponse(buf[:n], [12]byte(txID))
		if parseErr != nil {
			return nil, 0, parseErr
		}
		return &parsedResponse{
			xorMappedAddr: xorMapped,
			mappedAddr:    mapped,
			otherAddr:     other,
		}, latency, nil
	}
}

func Run(options Options) (*Result, error) {
	ctx := options.Context
	if ctx == nil {
		ctx = context.Background()
	}

	server := options.Server
	if server == "" {
		server = DefaultServer
	}
	serverSocksaddr := M.ParseSocksaddr(server)
	if serverSocksaddr.Port == 0 {
		serverSocksaddr.Port = 3478
	}

	reportProgress := options.OnProgress
	if reportProgress == nil {
		reportProgress = func(Progress) {}
	}

	var (
		packetConn net.PacketConn
		serverAddr net.Addr
		err        error
	)

	if options.Dialer != nil {
		packetConn, err = options.Dialer.ListenPacket(ctx, serverSocksaddr)
		if err != nil {
			return nil, E.Cause(err, "create UDP socket")
		}
		serverAddr = serverSocksaddr
	} else {
		serverUDPAddr, resolveErr := net.ResolveUDPAddr("udp", serverSocksaddr.String())
		if resolveErr != nil {
			return nil, E.Cause(resolveErr, "resolve STUN server")
		}
		packetConn, err = net.ListenPacket("udp", "")
		if err != nil {
			return nil, E.Cause(err, "create UDP socket")
		}
		serverAddr = serverUDPAddr
	}
	defer func() {
		_ = packetConn.Close()
	}()
	if deadline.NeedAdditionalReadDeadline(packetConn) {
		packetConn = deadline.NewPacketConn(bufio.NewPacketConn(packetConn))
	}

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}

	rto := defaultRTO
	reportProgress(Progress{Phase: PhaseBinding})

	txID := newTransactionID()
	resp, latency, err := roundTrip(packetConn, serverAddr, txID, false, 0, rto)
	if err != nil {
		return nil, E.Cause(err, "binding request")
	}

	rto = max(minRTO, 3*latency)

	externalAddr, ok := resp.externalAddr()
	if !ok {
		return nil, E.New("no mapped address in response")
	}

	result := &Result{
		ExternalAddr: externalAddr.String(),
		LatencyMs:    int32(latency.Milliseconds()),
	}

	reportProgress(Progress{
		Phase:        PhaseBinding,
		ExternalAddr: result.ExternalAddr,
		LatencyMs:    result.LatencyMs,
	})

	otherAddr := resp.otherAddr
	if !otherAddr.IsValid() {
		result.NATTypeSupported = false
		reportProgress(Progress{
			Phase:        PhaseDone,
			ExternalAddr: result.ExternalAddr,
			LatencyMs:    result.LatencyMs,
		})
		return result, nil
	}
	result.NATTypeSupported = true

	select {
	case <-ctx.Done():
		return result, nil
	default:
	}

	reportProgress(Progress{
		Phase:        PhaseNATMapping,
		ExternalAddr: result.ExternalAddr,
		LatencyMs:    result.LatencyMs,
	})

	result.NATMapping = detectNATMapping(
		packetConn, serverSocksaddr.Port, externalAddr, otherAddr, rto,
	)

	reportProgress(Progress{
		Phase:        PhaseNATMapping,
		ExternalAddr: result.ExternalAddr,
		LatencyMs:    result.LatencyMs,
		NATMapping:   result.NATMapping,
	})

	select {
	case <-ctx.Done():
		return result, nil
	default:
	}

	reportProgress(Progress{
		Phase:        PhaseNATFiltering,
		ExternalAddr: result.ExternalAddr,
		LatencyMs:    result.LatencyMs,
		NATMapping:   result.NATMapping,
	})

	result.NATFiltering = detectNATFiltering(packetConn, serverAddr, rto)

	reportProgress(Progress{
		Phase:        PhaseDone,
		ExternalAddr: result.ExternalAddr,
		LatencyMs:    result.LatencyMs,
		NATMapping:   result.NATMapping,
		NATFiltering: result.NATFiltering,
	})

	return result, nil
}

func detectNATMapping(
	conn net.PacketConn,
	serverPort uint16,
	externalAddr netip.AddrPort,
	otherAddr netip.AddrPort,
	rto time.Duration,
) NATMapping {
	testIIAddr := net.UDPAddrFromAddrPort(
		netip.AddrPortFrom(otherAddr.Addr(), serverPort),
	)
	txID2 := newTransactionID()
	resp2, _, err := roundTrip(conn, testIIAddr, txID2, false, 0, rto)
	if err != nil {
		return NATMappingUnknown
	}
	externalAddr2, ok := resp2.externalAddr()
	if !ok {
		return NATMappingUnknown
	}
	if externalAddr == externalAddr2 {
		return NATMappingEndpointIndependent
	}

	testIIIAddr := net.UDPAddrFromAddrPort(otherAddr)
	txID3 := newTransactionID()
	resp3, _, err := roundTrip(conn, testIIIAddr, txID3, false, 0, rto)
	if err != nil {
		return NATMappingUnknown
	}
	externalAddr3, ok := resp3.externalAddr()
	if !ok {
		return NATMappingUnknown
	}
	if externalAddr2 == externalAddr3 {
		return NATMappingAddressDependent
	}
	return NATMappingAddressAndPortDependent
}

func detectNATFiltering(
	conn net.PacketConn,
	serverAddr net.Addr,
	rto time.Duration,
) NATFiltering {
	txID := newTransactionID()
	_, _, err := roundTrip(conn, serverAddr, txID, true, changeIP|changePort, rto)
	if err == nil {
		return NATFilteringEndpointIndependent
	}
	txID = newTransactionID()
	_, _, err = roundTrip(conn, serverAddr, txID, true, changePort, rto)
	if err == nil {
		return NATFilteringAddressDependent
	}
	return NATFilteringAddressAndPortDependent
}
