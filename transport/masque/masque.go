package masque

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	qtls "github.com/sagernet/sing-quic"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"
	"github.com/yosida95/uritemplate/v3"
	"golang.org/x/net/http2"
)

type (
	DialContext  func(ctx context.Context, network, address string) (net.Conn, error)
	ListenPacket func(network string, address string) (net.PacketConn, error)
)

func ConnectTunnel(ctx context.Context, dialer N.Dialer, tlsConfig aTLS.Config, quicConfig *quic.Config, connectUri string, endpoint net.Addr, useHTTP2 bool) (net.PacketConn, *http3.Transport, *connectip.Conn, *http.Response, error) {
	template := uritemplate.MustNew(connectUri)
	additionalHeaders := http.Header{
		"User-Agent": []string{""},
	}
	if useHTTP2 {
		h2Endpoint, ok := endpoint.(*net.TCPAddr)
		if !ok || h2Endpoint == nil {
			return nil, nil, nil, nil, errors.New("missing HTTP/2 TCP endpoint")
		}
		h2Headers := additionalHeaders.Clone()
		h2Headers.Set("cf-connect-proto", "cf-connect-ip")
		h2Headers.Set("pq-enabled", "false")
		h2Client, err := newHTTP2Client(dialer, tlsConfig, h2Endpoint, connectUri)
		if err != nil {
			return nil, nil, nil, nil, fmt.Errorf("failed to create HTTP/2 client: %w", err)
		}
		ipConn, rsp, err := connectip.DialH2(ctx, h2Client, template, h2Headers)
		if err != nil {
			if strings.Contains(err.Error(), "tls: access denied") {
				return nil, nil, nil, nil, errors.New("login failed! Please double-check if your tls key and cert is enrolled in the Cloudflare Access service")
			}
			if rsp != nil && rsp.StatusCode != http.StatusOK {
				return nil, nil, nil, rsp, fmt.Errorf("failed to dial connect-ip over HTTP/2: %w", &StatusError{Status: rsp.StatusCode, Text: responseStatusText(rsp)})
			}
			return nil, nil, nil, rsp, fmt.Errorf("failed to dial connect-ip over HTTP/2: %w", err)
		}
		return nil, nil, ipConn, rsp, nil
	}
	quicEndpoint, ok := endpoint.(*net.UDPAddr)
	if !ok || quicEndpoint == nil {
		return nil, nil, nil, nil, errors.New("missing HTTP/3 UDP endpoint")
	}
	udpConn, err := dialer.ListenPacket(ctx, M.SocksaddrFromNetIP(quicEndpoint.AddrPort()))
	if err != nil {
		return nil, nil, nil, nil, err
	}
	udpConn = WholePacketConn(udpConn) //H: a full QUIC packet was cut off through Shadowsocks
	conn, err := qtls.Dial(
		ctx,
		bufio.NewBindPacketConn(udpConn, quicEndpoint),
		tlsConfig,
		quicConfig,
	)
	var rejection *tls.ECHRejectionError //H: as in newHTTP2Client, once without ECH when the peer rejects it
	if errors.As(err, &rejection) {
		if capable, ok := tlsConfig.(interface{ SetECHConfigList([]byte) }); ok {
			capable.SetECHConfigList(nil)
		}
		conn, err = qtls.Dial(ctx, bufio.NewBindPacketConn(udpConn, quicEndpoint), tlsConfig, quicConfig)
	}
	if err != nil {
		_ = udpConn.Close()
		return nil, nil, nil, nil, err
	}
	tr := &http3.Transport{
		EnableDatagrams: true,
		AdditionalSettings: map[uint64]uint64{
			// official client still sends this out as well, even though
			// it's deprecated, see https://datatracker.ietf.org/doc/draft-ietf-masque-h3-datagram/00/
			// SETTINGS_H3_DATAGRAM_00 = 0x0000000000000276
			// https://github.com/cloudflare/quiche/blob/7c66757dbc55b8d0c3653d4b345c6785a181f0b7/quiche/src/h3/frame.rs#L46
			0x276: 1,
		},
		DisableCompression: true,
	}
	hconn := tr.NewClientConn(conn)
	ipConn, rsp, err := connectip.Dial(ctx, hconn, template, "cf-connect-ip", additionalHeaders, true)
	if err != nil {
		_ = tr.Close()
		_ = conn.CloseWithError(0, "connect-ip dial failed")
		if strings.Contains(err.Error(), "tls: access denied") {
			return udpConn, nil, nil, nil, errors.New("login failed! Please double-check if your tls key and cert is enrolled in the Cloudflare Access service")
		}
		if rsp != nil && rsp.StatusCode != http.StatusOK {
			return udpConn, nil, nil, rsp, fmt.Errorf("failed to dial connect-ip: %w", &StatusError{Status: rsp.StatusCode, Text: responseStatusText(rsp)})
		}
		return udpConn, nil, nil, rsp, fmt.Errorf("failed to dial connect-ip: %w", err)
	}
	err = ipConn.AdvertiseRoute(ctx, []connectip.IPRoute{
		{
			IPProtocol: 0,
			StartIP:    netip.AddrFrom4([4]byte{}),
			EndIP:      netip.AddrFrom4([4]byte{255, 255, 255, 255}),
		},
		{
			IPProtocol: 0,
			StartIP:    netip.AddrFrom16([16]byte{}),
			EndIP: netip.AddrFrom16([16]byte{
				255, 255, 255, 255,
				255, 255, 255, 255,
				255, 255, 255, 255,
				255, 255, 255, 255,
			}),
		},
	})
	if err != nil {
		return udpConn, nil, nil, nil, err
	}
	return udpConn, tr, ipConn, rsp, nil
}

func responseStatusText(rsp *http.Response) string {
	if rsp == nil {
		return ""
	}
	if rsp.Status != "" {
		return rsp.Status
	}
	return fmt.Sprintf("%d %s", rsp.StatusCode, http.StatusText(rsp.StatusCode))
}

func newHTTP2Client(dialer N.Dialer, baseTLSConfig aTLS.Config, endpoint *net.TCPAddr, connectURI string) (*http.Client, error) {
	if endpoint == nil {
		return nil, errors.New("missing HTTP/2 endpoint")
	}
	tlsConfig := baseTLSConfig.Clone()
	tlsConfig.SetNextProtos([]string{"h2"})
	dialTLS := func(ctx context.Context) (net.Conn, error) {
		addrPort := netip.AddrPortFrom(endpoint.AddrPort().Addr().Unmap(), endpoint.AddrPort().Port())
		conn, err := dialer.DialContext(ctx, "tcp", M.SocksaddrFromNetIP(addrPort))
		if err != nil {
			return nil, fmt.Errorf("dial tcp %s: %w", addrPort, err)
		}
		tlsConn, err := tlsConfig.Client(conn)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		if err = tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, err
		}
		return tlsConn, nil
	}
	h2Transport := &http2.Transport{
		DialTLSContext: func(ctx context.Context, network, _ string, _ *tls.Config) (net.Conn, error) {
			conn, err := dialTLS(ctx)
			var rejection *tls.ECHRejectionError
			if errors.As(err, &rejection) {
				// The peer does not accept the offered ECH config (WARP does not). Drop it and
				// retry once rather than failing the tunnel. //H
				if capable, ok := tlsConfig.(interface{ SetECHConfigList([]byte) }); ok {
					capable.SetECHConfigList(nil)
				}
				return dialTLS(ctx)
			}
			return conn, err
		},
	}
	return &http.Client{
		Transport: &h2SingleUseTransport{transport: h2Transport},
	}, nil
}

type h2SingleUseTransport struct {
	transport *http2.Transport
}

func (t *h2SingleUseTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	rsp, err := t.transport.RoundTrip(req)
	if err != nil {
		t.transport.CloseIdleConnections()
		return nil, err
	}
	if rsp != nil && rsp.Body != nil {
		rsp.Body = &h2ClosingBody{
			ReadCloser: rsp.Body,
			onClose:    t.transport.CloseIdleConnections,
		}
	}
	return rsp, nil
}

func (t *h2SingleUseTransport) CloseIdleConnections() {
	t.transport.CloseIdleConnections()
}

type h2ClosingBody struct {
	io.ReadCloser
	once    sync.Once
	onClose func()
}

func (b *h2ClosingBody) Close() error {
	err := b.ReadCloser.Close()
	b.once.Do(b.onClose)
	return err
}
