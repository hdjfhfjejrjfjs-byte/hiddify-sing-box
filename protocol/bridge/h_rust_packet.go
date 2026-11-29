//go:build linux || darwin || (windows && (amd64 || 386))

//nolint:unused
package bridge

import (
	"net/netip"
	"sync"

	"github.com/sagernet/sing-box/hiddify/rustffi"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	bridgeTunMTU         = 0xffff
	maxPacketLength      = 0xffff
	bridgeMaxInstances   = 254
	bridgeWriteBatchSize = 32
)

var (
	bridgeInet4Base = netip.MustParseAddr("192.0.2.1")
	bridgeInet6Base = netip.MustParseAddr("2001:db8::1")

	bridgeIndexAccess sync.Mutex
	bridgeIndexInUse  [bridgeMaxInstances]bool
)

func allocateBridgeIndex() (uint32, error) {
	bridgeIndexAccess.Lock()
	defer bridgeIndexAccess.Unlock()
	for index := range bridgeMaxInstances {
		if !bridgeIndexInUse[index] {
			bridgeIndexInUse[index] = true
			return uint32(index), nil
		}
	}
	return 0, E.New("too many bridge outbounds: limit is ", bridgeMaxInstances)
}

func releaseBridgeIndex(index uint32) {
	bridgeIndexAccess.Lock()
	defer bridgeIndexAccess.Unlock()
	bridgeIndexInUse[index] = false
}

func addressAt(base netip.Addr, offset uint32) netip.Addr {
	addr := base
	for range offset {
		addr = addr.Next()
	}
	return addr
}

func fixReturnChecksum(packet []byte) {
	rustffi.BridgeFixReturnChecksum(packet)
}
