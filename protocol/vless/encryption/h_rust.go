package encryption

import (
	"bytes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/mlkem"
	"errors"
	"io"
	"net"
	"runtime"
	"sync"
	"time"

	"github.com/sagernet/sing-box/common/xray/cpuid"
	"github.com/sagernet/sing-box/hiddify/rustffi"
	E "github.com/sagernet/sing/common/exceptions"
)

var OutBytesPool = sync.Pool{
	New: func() any {
		return make([]byte, 5+8192+16)
	},
}

type EncryptionConn interface {
	net.Conn
	IsEncryptionLayer() bool
}

var (
	MaxNonce         = bytes.Repeat([]byte{255}, 12)
	ErrInvalidHeader = errors.New("invalid header")
)

func EncodeLength(l int) []byte {
	return []byte{byte(l >> 8), byte(l)}
}

func DecodeLength(b []byte) int {
	return int(b[0])<<8 | int(b[1])
}

func EncodeHeader(h []byte, l int) {
	rustffi.VlessEncodeHeader(h, l)
}

func DecodeHeader(h []byte) (int, error) {
	return rustffi.VlessDecodeHeader(h, ErrInvalidHeader)
}

func IncreaseNonce(nonce []byte) []byte {
	return rustffi.VlessIncreaseNonce(nonce)
}

func ParsePadding(padding string, paddingLens, paddingGaps *[][3]int) error {
	if padding == "" {
		return nil
	}
	lens, gaps, err := rustffi.VlessParsePadding(padding)
	if err != nil {
		return err
	}
	*paddingLens = append(*paddingLens, lens...)
	*paddingGaps = append(*paddingGaps, gaps...)
	return nil
}

func CreatePadding(paddingLens, paddingGaps [][3]int) (length int, lens []int, gaps []time.Duration) {
	return rustffi.VlessCreatePadding(paddingLens, paddingGaps)
}

type rustCipherAEAD struct {
	handle uintptr
}

func newRustCipherAEADFromHandle(handle uintptr) *rustCipherAEAD {
	c := &rustCipherAEAD{handle: handle}
	runtime.SetFinalizer(c, func(obj *rustCipherAEAD) {
		rustffi.VlessCipherFree(obj.handle)
	})
	return c
}

func (r *rustCipherAEAD) NonceSize() int { return 12 }
func (r *rustCipherAEAD) Overhead() int  { return 16 }

func (r *rustCipherAEAD) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	sealed := rustffi.VlessCipherSeal(r.handle, nonce, plaintext, additionalData)
	res := append(dst, sealed...)
	runtime.KeepAlive(r)
	return res
}

func (r *rustCipherAEAD) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	opened, err := rustffi.VlessCipherOpen(r.handle, nonce, ciphertext, additionalData)
	runtime.KeepAlive(r)
	if err != nil {
		return nil, err
	}
	return append(dst, opened...), nil
}

type AEAD struct {
	cipher.AEAD
	Nonce [12]byte
}

func NewAEAD(ctx, key []byte, useAES bool) *AEAD {
	h := rustffi.VlessCipherNew(ctx, key, useAES)
	return &AEAD{AEAD: newRustCipherAEADFromHandle(h)}
}

func newAEADFromHandle(handle uintptr, nonce [12]byte) *AEAD {
	return &AEAD{
		AEAD:  newRustCipherAEADFromHandle(handle),
		Nonce: nonce,
	}
}

func (a *AEAD) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if nonce == nil {
		nonce = IncreaseNonce(a.Nonce[:])
	}
	return a.AEAD.Seal(dst, nonce, plaintext, additionalData)
}

func (a *AEAD) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if nonce == nil {
		nonce = IncreaseNonce(a.Nonce[:])
	}
	return a.AEAD.Open(dst, nonce, ciphertext, additionalData)
}

type rustCTR struct {
	handle uintptr
}

func NewCTR(key, iv []byte) cipher.Stream {
	h, err := rustffi.VlessCTRNew(key, iv)
	if err != nil {
		panic(err)
	}
	s := &rustCTR{handle: h}
	runtime.SetFinalizer(s, func(obj *rustCTR) {
		rustffi.VlessCTRFree(obj.handle)
	})
	return s
}

func (s *rustCTR) XORKeyStream(dst, src []byte) {
	if len(src) == 0 {
		return
	}
	if len(dst) < len(src) {
		panic("cipher: output smaller than input")
	}
	if &dst[0] != &src[0] {
		copy(dst[:len(src)], src)
	}
	rustffi.VlessCTRXOR(s.handle, dst[:len(src)])
	runtime.KeepAlive(s)
}

type XorConn struct {
	net.Conn
	CTR       cipher.Stream
	PeerCTR   cipher.Stream
	OutSkip   int
	OutHeader []byte
	InSkip    int
	InHeader  []byte
	outHdrArr [5]byte
	outHdrLen uint8
	inHdrArr  [5]byte
	inHdrLen  uint8
}

func NewXorConn(conn net.Conn, ctr, peerCTR cipher.Stream, outSkip, inSkip int) *XorConn {
	return &XorConn{
		Conn:      conn,
		CTR:       ctr,
		PeerCTR:   peerCTR,
		OutSkip:   outSkip,
		OutHeader: make([]byte, 0, 5),
		InSkip:    inSkip,
		InHeader:  make([]byte, 0, 5),
	}
}

func (c *XorConn) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	if rc, ok := c.CTR.(*rustCTR); ok {
		rustffi.VlessCTRProcessHeaders(rc.handle, true, &c.OutSkip, &c.outHdrArr, &c.outHdrLen, b)
		runtime.KeepAlive(rc)
	} else {
		for p := b; ; {
			if len(p) <= c.OutSkip {
				c.OutSkip -= len(p)
				break
			}
			p = p[c.OutSkip:]
			c.OutSkip = 0
			need := 5 - len(c.OutHeader)
			if len(p) < need {
				c.OutHeader = append(c.OutHeader, p...)
				c.CTR.XORKeyStream(p, p)
				break
			}
			c.OutSkip, _ = DecodeHeader(append(c.OutHeader, p[:need]...))
			c.OutHeader = c.OutHeader[:0]
			c.CTR.XORKeyStream(p[:need], p[:need])
			p = p[need:]
		}
	}
	if _, err := c.Conn.Write(b); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *XorConn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	n, err := c.Conn.Read(b)
	if n > 0 {
		if rc, ok := c.PeerCTR.(*rustCTR); ok {
			rustffi.VlessCTRProcessHeaders(rc.handle, false, &c.InSkip, &c.inHdrArr, &c.inHdrLen, b[:n])
			runtime.KeepAlive(rc)
		} else {
			for p := b[:n]; ; {
				if len(p) <= c.InSkip {
					c.InSkip -= len(p)
					break
				}
				p = p[c.InSkip:]
				c.InSkip = 0
				need := 5 - len(c.InHeader)
				if len(p) < need {
					c.PeerCTR.XORKeyStream(p, p)
					c.InHeader = append(c.InHeader, p...)
					break
				}
				c.PeerCTR.XORKeyStream(p[:need], p[:need])
				c.InSkip, _ = DecodeHeader(append(c.InHeader, p[:need]...))
				c.InHeader = c.InHeader[:0]
				p = p[need:]
			}
		}
	}
	return n, err
}

func (c *XorConn) Upstream() any {
	return c.Conn
}

func (c *XorConn) IsEncryptionLayer() bool {
	return true
}

type CommonConn struct {
	net.Conn
	UseAES      bool
	Client      *ClientInstance
	UnitedKey   []byte
	PreWrite    []byte
	AEAD        *AEAD
	PeerAEAD    *AEAD
	PeerPadding []byte
	rawInput    bytes.Buffer
	input       bytes.Reader
}

func NewCommonConn(conn net.Conn, useAES bool) *CommonConn {
	return &CommonConn{
		Conn:   conn,
		UseAES: useAES,
	}
}

func (c *CommonConn) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	outBytes := OutBytesPool.Get().([]byte)
	defer OutBytesPool.Put(outBytes)
	for n := 0; n < len(b); {
		chunk := b[n:]
		if len(chunk) > 8192 {
			chunk = chunk[:8192]
		}
		n += len(chunk)
		headerAndData := outBytes[:5+len(chunk)+16]
		EncodeHeader(headerAndData, len(chunk)+16)
		atMax := bytes.Equal(c.AEAD.Nonce[:], MaxNonce)
		c.AEAD.Seal(headerAndData[:5], nil, chunk, headerAndData[:5])
		if atMax {
			c.AEAD = NewAEAD(headerAndData, c.UnitedKey, c.UseAES)
		}
		if c.PreWrite != nil {
			headerAndData = append(c.PreWrite, headerAndData...)
			c.PreWrite = nil
		}
		if _, err := c.Conn.Write(headerAndData); err != nil {
			return 0, err
		}
	}
	return len(b), nil
}

func (c *CommonConn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	if c.PeerAEAD == nil {
		serverRandom := make([]byte, 16)
		if _, err := io.ReadFull(c.Conn, serverRandom); err != nil {
			return 0, err
		}
		c.PeerAEAD = NewAEAD(serverRandom, c.UnitedKey, c.UseAES)
		if xorConn, ok := c.Conn.(*XorConn); ok {
			xorConn.PeerCTR = NewCTR(c.UnitedKey, serverRandom)
		}
	}
	if c.PeerPadding != nil {
		if _, err := io.ReadFull(c.Conn, c.PeerPadding); err != nil {
			return 0, err
		}
		if _, err := c.PeerAEAD.Open(c.PeerPadding[:0], nil, c.PeerPadding, nil); err != nil {
			return 0, err
		}
		c.PeerPadding = nil
	}
	if c.input.Len() > 0 {
		return c.input.Read(b)
	}
	var peerHeader [5]byte
	if _, err := io.ReadFull(c.Conn, peerHeader[:]); err != nil {
		return 0, err
	}
	l, err := DecodeHeader(peerHeader[:])
	if err != nil {
		if c.Client != nil && errors.Is(err, ErrInvalidHeader) {
			c.Client.RWLock.Lock()
			if bytes.HasPrefix(c.UnitedKey, c.Client.PfsKey) {
				c.Client.Expire = time.Now()
			}
			c.Client.RWLock.Unlock()
			return 0, E.New("new handshake needed")
		}
		return 0, err
	}
	c.Client = nil
	if c.rawInput.Cap() < l {
		c.rawInput.Grow(l)
	}
	peerData := c.rawInput.Bytes()[:l]
	if _, err := io.ReadFull(c.Conn, peerData); err != nil {
		return 0, err
	}
	dst := peerData[:l-16]
	if len(dst) <= len(b) {
		dst = b[:len(dst)]
	}
	var newAEAD *AEAD
	if bytes.Equal(c.PeerAEAD.Nonce[:], MaxNonce) {
		newAEAD = NewAEAD(append(peerHeader[:], peerData...), c.UnitedKey, c.UseAES)
	}
	_, err = c.PeerAEAD.Open(dst[:0], nil, peerData, peerHeader[:])
	if newAEAD != nil {
		c.PeerAEAD = newAEAD
	}
	if err != nil {
		return 0, err
	}
	if len(dst) > len(b) {
		c.input.Reset(dst[copy(b, dst):])
		dst = b
	}
	return len(dst), nil
}

func (c *CommonConn) Upstream() any {
	return c.Conn
}

func (c *CommonConn) IsEncryptionLayer() bool {
	return true
}

type ClientInstance struct {
	NfsPKeys      []any
	NfsPKeysBytes [][]byte
	Hash32s       [][32]byte
	RelaysLength  int
	XorMode       uint32
	Seconds       uint32
	PaddingLens   [][3]int
	PaddingGaps   [][3]int

	RWLock sync.RWMutex
	Expire time.Time
	PfsKey []byte
	Ticket []byte

	handle uintptr
}

func (i *ClientInstance) Init(nfsPKeysBytes [][]byte, xorMode, seconds uint32, padding string) error {
	if i.NfsPKeys != nil || i.handle != 0 {
		return E.New("already initialized")
	}
	res, err := rustffi.VlessClientNew(nfsPKeysBytes, xorMode, seconds, padding)
	if err != nil {
		return err
	}
	i.NfsPKeys = make([]any, len(nfsPKeysBytes))
	for j, k := range nfsPKeysBytes {
		if len(k) == 32 {
			pk, pErr := ecdh.X25519().NewPublicKey(k)
			if pErr != nil {
				rustffi.VlessClientFree(res.Handle)
				i.NfsPKeys = nil
				return pErr
			}
			i.NfsPKeys[j] = pk
		} else {
			ek, pErr := mlkem.NewEncapsulationKey768(k)
			if pErr != nil {
				rustffi.VlessClientFree(res.Handle)
				i.NfsPKeys = nil
				return pErr
			}
			i.NfsPKeys[j] = ek
		}
	}
	i.NfsPKeysBytes = nfsPKeysBytes
	i.Hash32s = res.Hash32s
	i.RelaysLength = res.RelaysLength
	i.XorMode = xorMode
	i.Seconds = seconds
	i.PaddingLens = res.PaddingLens
	i.PaddingGaps = res.PaddingGaps
	i.handle = res.Handle
	runtime.SetFinalizer(i, func(obj *ClientInstance) {
		rustffi.VlessClientFree(obj.handle)
	})
	return nil
}

func (i *ClientInstance) IsFullRandomXorMode() bool {
	return i.XorMode == 2
}

func (i *ClientInstance) Handshake(conn net.Conn) (*CommonConn, error) {
	if i.NfsPKeys == nil || i.handle == 0 {
		return nil, E.New("uninitialized")
	}
	useAES := cpuid.HasAESGCM
	c := NewCommonConn(conn, useAES)

	var pfsKey, ticket []byte
	if i.Seconds > 0 {
		i.RWLock.RLock()
		if time.Now().Before(i.Expire) && len(i.Ticket) == 16 && len(i.PfsKey) > 0 {
			pfsKey = bytes.Clone(i.PfsKey)
			ticket = bytes.Clone(i.Ticket)
		}
		i.RWLock.RUnlock()
	}

	begin, err := rustffi.VlessClientBegin(i.handle, useAES, pfsKey, ticket)
	runtime.KeepAlive(i)
	if err != nil {
		return nil, err
	}
	if begin.Is0RTT {
		c.Client = i
		c.UnitedKey = begin.UnitedKey
		c.PreWrite = begin.PreWrite
		c.AEAD = newAEADFromHandle(begin.WriteCipher, [12]byte{})
		if i.XorMode == 2 {
			c.Conn = NewXorConn(conn, NewCTR(c.UnitedKey, begin.IV[:]), nil, len(c.PreWrite), 16)
		}
		return c, nil
	}

	pending := begin.Pending
	for idx, chunk := range begin.Chunks {
		if len(chunk) > 0 {
			if _, err := conn.Write(chunk); err != nil {
				rustffi.VlessClientPendingFree(pending)
				return nil, err
			}
		}
		if len(begin.Gaps) > idx && begin.Gaps[idx] > 0 {
			time.Sleep(begin.Gaps[idx])
		}
	}

	reply := make([]byte, (1088+32+16)+32+18)
	if _, err := io.ReadFull(conn, reply); err != nil {
		rustffi.VlessClientPendingFree(pending)
		return nil, err
	}

	fin, err := rustffi.VlessClientFinish1RTT(pending, reply)
	if err != nil {
		return nil, err
	}
	c.UnitedKey = fin.UnitedKey
	c.AEAD = newAEADFromHandle(fin.WriteCipher, fin.WriteNonce)
	c.PeerAEAD = newAEADFromHandle(fin.PeerCipher, fin.PeerNonce)

	if i.Seconds > 0 && fin.Seconds > 0 {
		i.RWLock.Lock()
		i.Expire = time.Now().Add(time.Duration(fin.Seconds) * time.Second)
		i.PfsKey = fin.PfsKey
		i.Ticket = fin.Ticket[:]
		i.RWLock.Unlock()
	}
	c.PeerPadding = make([]byte, fin.PeerPaddingLen)
	if i.XorMode == 2 {
		c.Conn = NewXorConn(conn, NewCTR(c.UnitedKey, fin.IV[:]), NewCTR(c.UnitedKey, fin.Ticket[:]), 0, fin.PeerPaddingLen)
	}
	return c, nil
}

type ServerSession struct {
	PfsKey  []byte
	NfsKeys sync.Map
}

type ServerInstance struct {
	NfsSKeys      []any
	NfsPKeysBytes [][]byte
	Hash32s       [][32]byte
	RelaysLength  int
	XorMode       uint32
	SecondsFrom   int64
	SecondsTo     int64
	PaddingLens   [][3]int
	PaddingGaps   [][3]int

	RWLock   sync.RWMutex
	Closed   bool
	Lasts    map[int64][16]byte
	Tickets  [][16]byte
	Sessions map[[16]byte]*ServerSession

	handle uintptr
}

func (i *ServerInstance) Init(nfsSKeysBytes [][]byte, xorMode uint32, secondsFrom, secondsTo int64, padding string) error {
	if i.NfsSKeys != nil || i.handle != 0 {
		return E.New("already initialized")
	}
	res, err := rustffi.VlessServerNew(nfsSKeysBytes, xorMode, secondsFrom, secondsTo, padding)
	if err != nil {
		return err
	}
	i.NfsSKeys = make([]any, len(nfsSKeysBytes))
	for j, k := range nfsSKeysBytes {
		if len(k) == 32 {
			sk, pErr := ecdh.X25519().NewPrivateKey(k)
			if pErr != nil {
				rustffi.VlessServerFree(res.Handle)
				i.NfsSKeys = nil
				return pErr
			}
			i.NfsSKeys[j] = sk
		} else {
			dk, pErr := mlkem.NewDecapsulationKey768(k)
			if pErr != nil {
				rustffi.VlessServerFree(res.Handle)
				i.NfsSKeys = nil
				return pErr
			}
			i.NfsSKeys[j] = dk
		}
	}
	i.NfsPKeysBytes = res.NfsPKeysBytes
	i.Hash32s = res.Hash32s
	i.RelaysLength = res.RelaysLength
	i.XorMode = xorMode
	i.SecondsFrom = secondsFrom
	i.SecondsTo = secondsTo
	i.PaddingLens = res.PaddingLens
	i.PaddingGaps = res.PaddingGaps
	i.handle = res.Handle
	runtime.SetFinalizer(i, func(obj *ServerInstance) {
		rustffi.VlessServerFree(obj.handle)
	})
	if i.SecondsFrom > 0 || i.SecondsTo > 0 {
		go func() {
			for {
				time.Sleep(time.Minute)
				i.RWLock.Lock()
				if i.Closed {
					i.RWLock.Unlock()
					return
				}
				minute := time.Now().Unix() / 60
				rustffi.VlessServerPrune(i.handle, minute)
				runtime.KeepAlive(i)
				i.RWLock.Unlock()
			}
		}()
	}
	return nil
}

func (i *ServerInstance) Close() error {
	i.RWLock.Lock()
	i.Closed = true
	i.RWLock.Unlock()
	return nil
}

func (i *ServerInstance) IsXorMode() bool {
	return i.XorMode > 0
}

func (i *ServerInstance) IsFullRandomXorMode() bool {
	return i.XorMode == 2
}

func (i *ServerInstance) Handshake(conn net.Conn, fallback *[]byte) (*CommonConn, error) {
	if i.NfsSKeys == nil || i.handle == 0 {
		return nil, E.New("uninitialized")
	}

	ivAndRelays := make([]byte, 16+i.RelaysLength)
	if _, err := io.ReadFull(conn, ivAndRelays); err != nil {
		return nil, err
	}
	if fallback != nil {
		*fallback = append(*fallback, ivAndRelays...)
	}

	encryptedLength := make([]byte, 18)
	if _, err := io.ReadFull(conn, encryptedLength); err != nil {
		return nil, err
	}
	if fallback != nil {
		*fallback = append(*fallback, encryptedLength...)
	}

	s1Handle, length, err := rustffi.VlessServerStage1(i.handle, ivAndRelays, encryptedLength)
	runtime.KeepAlive(i)
	if err != nil {
		return nil, err
	}
	if fallback != nil {
		*fallback = nil
	}

	if length == 32 {
		if i.SecondsFrom == 0 && i.SecondsTo == 0 {
			rustffi.VlessServerStage1Free(s1Handle)
			return nil, E.New("0-RTT is not allowed")
		}
		encryptedTicket := make([]byte, 32)
		if _, err := io.ReadFull(conn, encryptedTicket); err != nil {
			rustffi.VlessServerStage1Free(s1Handle)
			return nil, err
		}
		res0, err := rustffi.VlessServerFinish0RTT(i.handle, s1Handle, encryptedTicket)
		runtime.KeepAlive(i)
		if err != nil {
			return nil, err
		}
		if res0.Expired {
			conn.Write(res0.Noise)
			return nil, E.New("expired ticket")
		}
		c := NewCommonConn(conn, res0.UseAES)
		c.UnitedKey = res0.UnitedKey
		c.PreWrite = bytes.Clone(res0.PreWrite[:])
		c.AEAD = newAEADFromHandle(res0.WriteCipher, [12]byte{})
		c.PeerAEAD = newAEADFromHandle(res0.PeerCipher, [12]byte{})
		if i.XorMode == 2 {
			c.Conn = NewXorConn(conn, NewCTR(c.UnitedKey, c.PreWrite), NewCTR(c.UnitedKey, res0.IV[:]), 16, 0)
		}
		return c, nil
	}

	if length < 1184+32+16 {
		rustffi.VlessServerStage1Free(s1Handle)
		return nil, E.New("too short length")
	}

	encryptedPfsPublicKey := make([]byte, length)
	if _, err := io.ReadFull(conn, encryptedPfsPublicKey); err != nil {
		rustffi.VlessServerStage1Free(s1Handle)
		return nil, err
	}

	res1, err := rustffi.VlessServerFinish1RTTHello(i.handle, s1Handle, encryptedPfsPublicKey, time.Now().Unix())
	runtime.KeepAlive(i)
	if err != nil {
		return nil, err
	}
	defer rustffi.VlessNfsAeadFree(res1.NfsAeadHandle)

	for idx, chunk := range res1.Chunks {
		if len(chunk) > 0 {
			if _, err := conn.Write(chunk); err != nil {
				return nil, err
			}
		}
		if len(res1.Gaps) > idx && res1.Gaps[idx] > 0 {
			time.Sleep(res1.Gaps[idx])
		}
	}

	if _, err := io.ReadFull(conn, encryptedLength); err != nil {
		return nil, err
	}
	padLen, err := rustffi.VlessNfsAeadOpenLen(res1.NfsAeadHandle, encryptedLength)
	if err != nil {
		return nil, err
	}
	encryptedPadding := make([]byte, padLen)
	if _, err := io.ReadFull(conn, encryptedPadding); err != nil {
		return nil, err
	}
	if err := rustffi.VlessNfsAeadVerifyPad(res1.NfsAeadHandle, encryptedPadding); err != nil {
		return nil, err
	}

	c := NewCommonConn(conn, res1.UseAES)
	c.UnitedKey = res1.UnitedKey
	c.AEAD = newAEADFromHandle(res1.WriteCipher, res1.WriteNonce)
	c.PeerAEAD = newAEADFromHandle(res1.PeerCipher, res1.PeerNonce)
	if i.XorMode == 2 {
		c.Conn = NewXorConn(conn, NewCTR(c.UnitedKey, res1.Ticket[:]), NewCTR(c.UnitedKey, res1.IV[:]), 0, 0)
	}
	return c, nil
}
