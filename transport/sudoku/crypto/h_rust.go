package crypto

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"

	"filippo.io/edwards25519"
	"github.com/sagernet/sing-box/hiddify/rustffi"
)

var KeyUpdateAfterBytes int64 = 32 << 20

type KeyPair struct {
	Private *edwards25519.Scalar
	Public  *edwards25519.Point
}

func GenerateMasterKey() (*KeyPair, error) {
	privBytes, pubBytes, err := rustffi.SudokuEd25519Gen()
	if err != nil {
		return nil, err
	}
	priv, err := edwards25519.NewScalar().SetCanonicalBytes(privBytes[:])
	if err != nil {
		return nil, err
	}
	pub, err := new(edwards25519.Point).SetBytes(pubBytes[:])
	if err != nil {
		return nil, err
	}
	return &KeyPair{Private: priv, Public: pub}, nil
}

func SplitPrivateKey(x *edwards25519.Scalar) (string, error) {
	if x == nil {
		return "", fmt.Errorf("nil scalar")
	}
	return rustffi.SudokuEd25519Split(x.Bytes())
}

func RecoverPublicKey(keyHex string) (*edwards25519.Point, error) {
	pubBytes, err := rustffi.SudokuEd25519Recover(keyHex)
	if err != nil {
		return nil, err
	}
	return new(edwards25519.Point).SetBytes(pubBytes[:])
}

func EncodePoint(p *edwards25519.Point) string {
	return hex.EncodeToString(p.Bytes())
}

func EncodeScalar(s *edwards25519.Scalar) string {
	return hex.EncodeToString(s.Bytes())
}

type AEADConn struct {
	net.Conn
	handle  uintptr
	isNone  bool
	readBuf bytes.Buffer
}

func NewAEADConn(c net.Conn, key string, method string) (*AEADConn, error) {
	h, isNone, err := rustffi.SudokuAEADNew(key, method)
	if err != nil {
		return nil, err
	}
	cc := &AEADConn{Conn: c, handle: h, isNone: isNone}
	if h != 0 {
		runtime.AddCleanup(cc, rustffi.SudokuAEADFree, h)
	}
	return cc, nil
}

func (cc *AEADConn) CloseWrite() error {
	if cc == nil || cc.Conn == nil {
		return nil
	}
	if cw, ok := cc.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (cc *AEADConn) CloseRead() error {
	if cc == nil || cc.Conn == nil {
		return nil
	}
	if cr, ok := cc.Conn.(interface{ CloseRead() error }); ok {
		return cr.CloseRead()
	}
	return nil
}

func (cc *AEADConn) Write(p []byte) (int, error) {
	if cc.isNone || len(p) == 0 {
		return cc.Conn.Write(p)
	}
	framed, err := rustffi.SudokuAEADSeal(cc.handle, p)
	if err != nil {
		return 0, err
	}
	if _, err := cc.Conn.Write(framed); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (cc *AEADConn) Read(p []byte) (int, error) {
	if cc.isNone {
		return cc.Conn.Read(p)
	}
	if cc.readBuf.Len() > 0 {
		return cc.readBuf.Read(p)
	}
	var hdr [2]byte
	if _, err := io.ReadFull(cc.Conn, hdr[:]); err != nil {
		return 0, err
	}
	frameLen := int(binary.BigEndian.Uint16(hdr[:]))
	body := make([]byte, frameLen)
	if _, err := io.ReadFull(cc.Conn, body); err != nil {
		return 0, err
	}
	pt, err := rustffi.SudokuAEADOpen(cc.handle, body)
	if err != nil {
		return 0, err
	}
	cc.readBuf.Write(pt)
	return cc.readBuf.Read(p)
}

type RecordConn struct {
	net.Conn
	handle  uintptr
	isNone  bool
	writeMu sync.Mutex
	readMu  sync.Mutex
	readBuf bytes.Buffer
}

func NewRecordConn(conn net.Conn, method string, baseSend, baseRecv []byte) (*RecordConn, error) {
	if conn == nil {
		return nil, fmt.Errorf("nil conn")
	}
	h, isNone, err := rustffi.SudokuRecordNew(method, baseSend, baseRecv)
	if err != nil {
		return nil, err
	}
	rc := &RecordConn{Conn: conn, handle: h, isNone: isNone}
	if h != 0 {
		runtime.AddCleanup(rc, rustffi.SudokuRecordFree, h)
	}
	return rc, nil
}

func (c *RecordConn) CloseWrite() error {
	if c == nil || c.Conn == nil {
		return nil
	}
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (c *RecordConn) CloseRead() error {
	if c == nil || c.Conn == nil {
		return nil
	}
	if cr, ok := c.Conn.(interface{ CloseRead() error }); ok {
		return cr.CloseRead()
	}
	return nil
}

func (c *RecordConn) Rekey(baseSend, baseRecv []byte) error {
	if c == nil {
		return fmt.Errorf("nil conn")
	}
	c.writeMu.Lock()
	c.readMu.Lock()
	defer c.readMu.Unlock()
	defer c.writeMu.Unlock()

	if err := rustffi.SudokuRecordRekey(c.handle, baseSend, baseRecv); err != nil {
		return err
	}
	c.readBuf.Reset()
	return nil
}

func (c *RecordConn) Write(p []byte) (int, error) {
	if c == nil || c.Conn == nil {
		return 0, net.ErrClosed
	}
	if c.isNone || len(p) == 0 {
		return c.Conn.Write(p)
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	ku := atomic.LoadInt64(&KeyUpdateAfterBytes)
	framed, err := rustffi.SudokuRecordSeal(c.handle, p, ku)
	if err != nil {
		return 0, err
	}
	if _, err := c.Conn.Write(framed); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *RecordConn) Read(p []byte) (int, error) {
	if c == nil || c.Conn == nil {
		return 0, net.ErrClosed
	}
	if c.isNone {
		return c.Conn.Read(p)
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if c.readBuf.Len() > 0 {
		return c.readBuf.Read(p)
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(c.Conn, lenBuf[:]); err != nil {
		return 0, err
	}
	bodyLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	body := make([]byte, bodyLen)
	if _, err := io.ReadFull(c.Conn, body); err != nil {
		return 0, err
	}
	pt, err := rustffi.SudokuRecordOpen(c.handle, body)
	if err != nil {
		return 0, err
	}
	c.readBuf.Write(pt)
	return c.readBuf.Read(p)
}
