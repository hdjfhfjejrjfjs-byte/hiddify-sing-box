package sniff

import (
	"context"
	"io"
	"os"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/hiddify/rustffi"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

type rustQuicContext []byte

func readStreamCap(reader io.Reader, limit int64) ([]byte, error) {
	return io.ReadAll(io.LimitReader(reader, limit))
}

func applySniffResult(metadata *adapter.InboundContext, res rustffi.SniffResult, normalizeHostPort bool, normalizeHost bool) error {
	if res.Protocol != "" {
		metadata.Protocol = res.Protocol
	}
	if len(res.Context) > 0 {
		metadata.SniffContext = rustQuicContext(res.Context)
	}
	switch res.Status {
	case rustffi.SniffStatusOK:
		if res.Domain != "" {
			if normalizeHostPort {
				metadata.Domain = M.ParseSocksaddrHostPort(res.Domain, 0).Fqdn
			} else if normalizeHost {
				metadata.Domain = M.ParseSocksaddr(res.Domain).Fqdn
			} else {
				metadata.Domain = res.Domain
			}
		}
		if res.Client != "" {
			metadata.Client = res.Client
		}
		return nil
	case rustffi.SniffStatusNeedMoreData:
		return E.Cause1(ErrNeedMoreData, E.New(res.Error))
	case rustffi.SniffStatusInvalid:
		return os.ErrInvalid
	default:
		if res.Error != "" {
			return E.New(res.Error)
		}
		return os.ErrInvalid
	}
}

func TLSClientHello(_ context.Context, metadata *adapter.InboundContext, reader io.Reader) error {
	data, err := readStreamCap(reader, 65536)
	if err != nil {
		return err
	}
	return applySniffResult(metadata, rustffi.SniffRun(rustffi.SniffKindTLS, data, nil), true, false)
}

func HTTPHost(_ context.Context, metadata *adapter.InboundContext, reader io.Reader) error {
	data, err := readStreamCap(reader, 65536)
	if err != nil {
		return err
	}
	return applySniffResult(metadata, rustffi.SniffRun(rustffi.SniffKindHTTP, data, nil), false, true)
}

func StreamDomainNameQuery(_ context.Context, metadata *adapter.InboundContext, reader io.Reader) error {
	data, err := readStreamCap(reader, 65538)
	if err != nil {
		return err
	}
	return applySniffResult(metadata, rustffi.SniffRun(rustffi.SniffKindStreamDNS, data, nil), false, false)
}

func DomainNameQuery(_ context.Context, metadata *adapter.InboundContext, packet []byte) error {
	return applySniffResult(metadata, rustffi.SniffRun(rustffi.SniffKindDNS, packet, nil), false, false)
}

func DTLSRecord(_ context.Context, metadata *adapter.InboundContext, packet []byte) error {
	return applySniffResult(metadata, rustffi.SniffRun(rustffi.SniffKindDTLS, packet, nil), false, false)
}

func SSH(_ context.Context, metadata *adapter.InboundContext, reader io.Reader) error {
	data, err := readStreamCap(reader, 4096)
	if err != nil {
		return err
	}
	return applySniffResult(metadata, rustffi.SniffRun(rustffi.SniffKindSSH, data, nil), false, false)
}

func RDP(_ context.Context, metadata *adapter.InboundContext, reader io.Reader) error {
	data, err := readStreamCap(reader, 64)
	if err != nil {
		return err
	}
	return applySniffResult(metadata, rustffi.SniffRun(rustffi.SniffKindRDP, data, nil), false, false)
}

func STUNMessage(_ context.Context, metadata *adapter.InboundContext, packet []byte) error {
	return applySniffResult(metadata, rustffi.SniffRun(rustffi.SniffKindSTUN, packet, nil), false, false)
}

func NTP(_ context.Context, metadata *adapter.InboundContext, packet []byte) error {
	return applySniffResult(metadata, rustffi.SniffRun(rustffi.SniffKindNTP, packet, nil), false, false)
}

func BitTorrent(_ context.Context, metadata *adapter.InboundContext, reader io.Reader) error {
	data, err := readStreamCap(reader, 64)
	if err != nil {
		return err
	}
	return applySniffResult(metadata, rustffi.SniffRun(rustffi.SniffKindBitTorrent, data, nil), false, false)
}

func UTP(_ context.Context, metadata *adapter.InboundContext, packet []byte) error {
	return applySniffResult(metadata, rustffi.SniffRun(rustffi.SniffKindUTP, packet, nil), false, false)
}

func UDPTracker(_ context.Context, metadata *adapter.InboundContext, packet []byte) error {
	return applySniffResult(metadata, rustffi.SniffRun(rustffi.SniffKindUDPTracker, packet, nil), false, false)
}

func QUICClientHello(_ context.Context, metadata *adapter.InboundContext, packet []byte) error {
	var prev []byte
	if metadata.SniffContext != nil {
		if ctxBytes, ok := metadata.SniffContext.(rustQuicContext); ok {
			prev = ctxBytes
		}
		metadata.SniffContext = nil
	}
	return applySniffResult(metadata, rustffi.SniffRun(rustffi.SniffKindQUIC, packet, prev), false, false)
}
