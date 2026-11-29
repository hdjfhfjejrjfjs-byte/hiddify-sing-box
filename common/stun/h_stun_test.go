package stun

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestH_STUNBindingRunLocalServer(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer pc.Close()

	go func() {
		buf := make([]byte, 512)
		for {
			n, cliAddr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 20 {
				continue
			}
			var resp []byte
			resp = append(resp, 0x01, 0x01) // Binding Success Response
			resp = append(resp, 0x00, 12)   // attr length = 12
			resp = append(resp, 0x21, 0x12, 0xA4, 0x42)
			resp = append(resp, buf[8:20]...)

			// XOR-MAPPED-ADDRESS 198.51.100.42:40000
			resp = append(resp, 0x00, 0x20, 0x00, 0x08, 0x00, 0x01)
			var xp [2]byte
			binary.BigEndian.PutUint16(xp[:], 40000^uint16(0x2112))
			resp = append(resp, xp[:]...)
			var xip [4]byte
			ip := binary.BigEndian.Uint32([]byte{198, 51, 100, 42})
			binary.BigEndian.PutUint32(xip[:], ip^0x2112A442)
			resp = append(resp, xip[:]...)

			_, _ = pc.WriteTo(resp, cliAddr)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	res, err := Run(Options{
		Server:  pc.LocalAddr().String(),
		Context: ctx,
	})
	require.NoError(t, err)
	require.Equal(t, "198.51.100.42:40000", res.ExternalAddr)
	require.False(t, res.NATTypeSupported)
}
