package obfs

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/sagernet/sing-box/hiddify/rustffi"
	B "github.com/sagernet/sing/common/buf"
)

const (
	chunkSize           = 1 << 14
	tlsHelloFixedLength = 133
	tlsHelloTailLength  = 66
)

func hHTTPObfsHost(host string) string {
	return rustffi.ObfsHTTPURLHost(host)
}

func makeClientHelloMsg(data []byte, server string) []byte {
	return rustffi.ObfsTLSClientHello(data, server, uint32(time.Now().Unix()))
}

func makeTLSServerHello(data []byte) []byte {
	return rustffi.ObfsTLSServerHello(data, uint32(time.Now().Unix()))
}

func parseTLSObfsClientHello(hello []byte) ([]byte, string, error) {
	payload, sni, ok := rustffi.ObfsTLSParseHello(hello)
	if !ok {
		return nil, "", ErrNotObfs
	}
	return payload, sni, nil
}

// --- Client-side TLS Obfs ---

type TLSObfs struct {
	net.Conn
	server        string
	remain        int
	firstRequest  bool
	firstResponse bool
}

func NewTLSObfs(conn net.Conn, server string) net.Conn {
	return &TLSObfs{
		Conn:          conn,
		server:        server,
		firstRequest:  true,
		firstResponse: true,
	}
}

func (to *TLSObfs) read(b []byte, discardN int) (int, error) {
	buf := B.Get(discardN)
	_, err := io.ReadFull(to.Conn, buf)
	B.Put(buf)
	if err != nil {
		return 0, err
	}
	var sizeBuf [2]byte
	if _, err := io.ReadFull(to.Conn, sizeBuf[:]); err != nil {
		return 0, nil
	}
	length := int(binary.BigEndian.Uint16(sizeBuf[:]))
	if length > len(b) {
		n, err := to.Conn.Read(b)
		if err != nil {
			return n, err
		}
		to.remain = length - n
		return n, nil
	}
	return io.ReadFull(to.Conn, b[:length])
}

func (to *TLSObfs) Read(b []byte) (int, error) {
	if to.remain > 0 {
		length := min(to.remain, len(b))
		n, err := io.ReadFull(to.Conn, b[:length])
		to.remain -= n
		return n, err
	}
	if to.firstResponse {
		to.firstResponse = false
		return to.read(b, 105)
	}
	return to.read(b, 3)
}

func (to *TLSObfs) Write(b []byte) (int, error) {
	length := len(b)
	for i := 0; i < length; i += chunkSize {
		end := min(i+chunkSize, length)
		n, err := to.write(b[i:end])
		if err != nil {
			return n, err
		}
	}
	return length, nil
}

func (to *TLSObfs) write(b []byte) (int, error) {
	if to.firstRequest {
		helloMsg := makeClientHelloMsg(b, to.server)
		_, err := to.Conn.Write(helloMsg)
		to.firstRequest = false
		return len(b), err
	}
	frame := rustffi.ObfsTLSAppData(b)
	_, err := to.Conn.Write(frame)
	return len(b), err
}

func (to *TLSObfs) Upstream() any {
	return to.Conn
}

// --- Server-side TLS Obfs ---

type TLSObfsServer struct {
	net.Conn
	hosts         []string
	remain        int
	pending       []byte
	handshakeDone bool
	firstResponse bool
}

func NewTLSObfsServer(conn net.Conn) net.Conn {
	return &TLSObfsServer{
		Conn:          conn,
		firstResponse: true,
	}
}

func (tos *TLSObfsServer) read(b []byte, discardN int) (int, error) {
	discard := B.Get(discardN)
	_, err := io.ReadFull(tos.Conn, discard)
	B.Put(discard)
	if err != nil {
		return 0, err
	}
	var sizeBuf [2]byte
	if _, err := io.ReadFull(tos.Conn, sizeBuf[:]); err != nil {
		return 0, err
	}
	length := int(binary.BigEndian.Uint16(sizeBuf[:]))
	if length > len(b) {
		n, err := tos.Conn.Read(b)
		if err != nil {
			return n, err
		}
		tos.remain = length - n
		return n, nil
	}
	return io.ReadFull(tos.Conn, b[:length])
}

func (tos *TLSObfsServer) handshake() ([]byte, error) {
	tos.handshakeDone = true
	header := make([]byte, 5)
	n, err := io.ReadFull(tos.Conn, header)
	if err != nil {
		return header[:n], err
	}
	if header[0] != 0x16 || header[1] != 0x03 {
		return header, ErrNotObfs
	}
	recordLength := int(binary.BigEndian.Uint16(header[3:5]))
	if recordLength < tlsHelloFixedLength+4+9+tlsHelloTailLength {
		return header, ErrNotObfs
	}
	record := make([]byte, 5+recordLength)
	copy(record, header)
	n, err = io.ReadFull(tos.Conn, record[5:])
	if err != nil {
		return record[:5+n], err
	}
	payload, serverName, err := parseTLSObfsClientHello(record[5:])
	if err != nil {
		return record, err
	}
	if !rustffi.ObfsHostAllowed(serverName, tos.hosts) {
		return record, ErrNotObfs
	}
	tos.pending = payload
	return nil, nil
}

func (tos *TLSObfsServer) Read(b []byte) (int, error) {
	if !tos.handshakeDone {
		if _, err := tos.handshake(); err != nil {
			return 0, err
		}
	}
	if len(tos.pending) > 0 {
		n := copy(b, tos.pending)
		tos.pending = tos.pending[n:]
		return n, nil
	}
	if tos.remain > 0 {
		length := min(tos.remain, len(b))
		n, err := io.ReadFull(tos.Conn, b[:length])
		tos.remain -= n
		return n, err
	}
	return tos.read(b, 3)
}

func (tos *TLSObfsServer) Write(b []byte) (int, error) {
	length := len(b)
	for i := 0; i < length; i += chunkSize {
		end := min(i+chunkSize, length)
		if _, err := tos.write(b[i:end]); err != nil {
			return i, err
		}
	}
	return length, nil
}

func (tos *TLSObfsServer) write(b []byte) (int, error) {
	if tos.firstResponse {
		serverHello := makeTLSServerHello(b)
		_, err := tos.Conn.Write(serverHello)
		tos.firstResponse = false
		return len(b), err
	}
	frame := rustffi.ObfsTLSAppData(b)
	_, err := tos.Conn.Write(frame)
	return len(b), err
}

func (tos *TLSObfsServer) Upstream() any {
	return tos.Conn
}

// --- Client-side HTTP Obfs ---

type HTTPObfs struct {
	net.Conn
	host          string
	port          string
	buf           []byte
	offset        int
	firstRequest  bool
	firstResponse bool
}

func NewHTTPObfs(conn net.Conn, host string, port string) net.Conn {
	return &HTTPObfs{
		Conn:          conn,
		firstRequest:  true,
		firstResponse: true,
		host:          host,
		port:          port,
	}
}

func (ho *HTTPObfs) Read(b []byte) (int, error) {
	if ho.buf != nil {
		n := copy(b, ho.buf[ho.offset:])
		ho.offset += n
		if ho.offset == len(ho.buf) {
			B.Put(ho.buf)
			ho.buf = nil
		}
		return n, nil
	}
	if ho.firstResponse {
		buf := B.Get(B.BufferSize)
		n, err := ho.Conn.Read(buf)
		if err != nil {
			B.Put(buf)
			return 0, err
		}
		idx := bytes.Index(buf[:n], []byte("\r\n\r\n"))
		if idx == -1 {
			B.Put(buf)
			return 0, io.EOF
		}
		ho.firstResponse = false
		length := n - (idx + 4)
		copied := copy(b, buf[idx+4:n])
		if length > copied {
			ho.buf = buf[:idx+4+length]
			ho.offset = idx + 4 + copied
		} else {
			B.Put(buf)
		}
		return copied, nil
	}
	return ho.Conn.Read(b)
}

func (ho *HTTPObfs) Write(b []byte) (int, error) {
	if ho.firstRequest {
		reqBytes, err := rustffi.ObfsHTTPRequest(ho.host, ho.port, b)
		if err != nil {
			return 0, err
		}
		_, err = ho.Conn.Write(reqBytes)
		ho.firstRequest = false
		return len(b), err
	}
	return ho.Conn.Write(b)
}

func (ho *HTTPObfs) Upstream() any {
	return ho.Conn
}

// --- Server-side HTTP Obfs ---

type HTTPObfsServer struct {
	net.Conn
	hosts         []string
	pending       []byte
	firstRequest  bool
	firstResponse bool
}

func NewHTTPObfsServer(conn net.Conn) net.Conn {
	return &HTTPObfsServer{
		Conn:          conn,
		firstRequest:  true,
		firstResponse: true,
	}
}

func (hos *HTTPObfsServer) handshake() ([]byte, error) {
	hos.firstRequest = false
	var recorded []byte
	var tmp [4096]byte

	// Read until we have at least 4 bytes to check "GET "
	for len(recorded) < 4 {
		n, err := hos.Conn.Read(tmp[:])
		if n > 0 {
			recorded = append(recorded, tmp[:n]...)
		}
		if len(recorded) >= 4 {
			break
		}
		if err != nil {
			return recorded, err
		}
	}
	if string(recorded[:4]) != "GET " {
		return recorded, ErrNotObfs
	}

	var hdrEnd int
	for {
		hdrEnd = bytes.Index(recorded, []byte("\r\n\r\n"))
		if hdrEnd != -1 {
			break
		}
		if len(recorded) > 65536 {
			return recorded, ErrNotObfs
		}
		n, err := hos.Conn.Read(tmp[:])
		if n > 0 {
			recorded = append(recorded, tmp[:n]...)
		}
		if err != nil {
			if bytes.Index(recorded, []byte("\r\n\r\n")) != -1 {
				hdrEnd = bytes.Index(recorded, []byte("\r\n\r\n"))
				break
			}
			return recorded, ErrNotObfs
		}
	}

	contentLen, ok := rustffi.ObfsHTTPValidateRequest(recorded[:hdrEnd], hos.hosts)
	if !ok {
		return recorded, ErrNotObfs
	}

	bodyStart := hdrEnd + 4
	haveBody := len(recorded) - bodyStart
	if haveBody < contentLen {
		need := contentLen - haveBody
		tail := make([]byte, need)
		n, err := io.ReadFull(hos.Conn, tail)
		recorded = append(recorded, tail[:n]...)
		if err != nil {
			return recorded, err
		}
	}

	if len(recorded) > bodyStart {
		hos.pending = bytes.Clone(recorded[bodyStart:])
	}
	return nil, nil
}

func (hos *HTTPObfsServer) Read(b []byte) (int, error) {
	if hos.firstRequest {
		if _, err := hos.handshake(); err != nil {
			return 0, err
		}
	}
	if len(hos.pending) > 0 {
		n := copy(b, hos.pending)
		hos.pending = hos.pending[n:]
		return n, nil
	}
	return hos.Conn.Read(b)
}

func (hos *HTTPObfsServer) Write(b []byte) (int, error) {
	if hos.firstResponse {
		date := time.Now().UTC().Format(http.TimeFormat)
		resp := rustffi.ObfsHTTPResponse(date)
		if _, err := hos.Conn.Write(resp); err != nil {
			return 0, err
		}
		hos.firstResponse = false
	}
	return hos.Conn.Write(b)
}

func (hos *HTTPObfsServer) Upstream() any {
	return hos.Conn
}
