package sudoku

import (
	"crypto/ecdh"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"time"

	"github.com/sagernet/sing-box/hiddify/rustffi"
	sudokuobfs "github.com/sagernet/sing-box/transport/sudoku/obfs/sudoku"
)

const (
	kipMagic = "kip"

	KIPTypeClientHello byte = 0x01
	KIPTypeServerHello byte = 0x02

	KIPTypeOpenTCP   byte = 0x10
	KIPTypeStartMux  byte = 0x11
	KIPTypeStartUoT  byte = 0x12
	KIPTypeKeepAlive byte = 0x14
)

const (
	KIPFeatOpenTCP   uint32 = 1 << 0
	KIPFeatMux       uint32 = 1 << 1
	KIPFeatUoT       uint32 = 1 << 2
	KIPFeatKeepAlive uint32 = 1 << 4

	KIPFeatAll = KIPFeatOpenTCP | KIPFeatMux | KIPFeatUoT | KIPFeatKeepAlive
)

const (
	kipHelloUserHashSize        = 8
	kipHelloNonceSize           = 16
	kipHelloPubSize             = 32
	kipMaxPayload               = 64 * 1024
	kipClientHelloTableHintSize = 4
)

var errKIP = errors.New("kip protocol error")

type KIPMessage struct {
	Type    byte
	Payload []byte
}

func WriteKIPMessage(w io.Writer, typ byte, payload []byte) error {
	if w == nil {
		return fmt.Errorf("%w: nil writer", errKIP)
	}
	wire, err := rustffi.KIPEncodeMsg(typ, payload)
	if err != nil {
		return fmt.Errorf("%w: %s", errKIP, err.Error())
	}
	return writeAllChunks(w, wire)
}

func ReadKIPMessage(r io.Reader) (*KIPMessage, error) {
	if r == nil {
		return nil, fmt.Errorf("%w: nil reader", errKIP)
	}
	var hdr [6]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	typ, n, err := rustffi.KIPDecodeHeader(hdr)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", errKIP, err.Error())
	}
	var payload []byte
	if n > 0 {
		payload = make([]byte, n)
		if _, err := io.ReadFull(r, payload); err != nil {
			return nil, err
		}
	}
	return &KIPMessage{Type: typ, Payload: payload}, nil
}

type KIPClientHello struct {
	Timestamp    time.Time
	UserHash     [kipHelloUserHashSize]byte
	Nonce        [kipHelloNonceSize]byte
	ClientPub    [kipHelloPubSize]byte
	Features     uint32
	TableHint    uint32
	HasTableHint bool
}

type KIPServerHello struct {
	Nonce         [kipHelloNonceSize]byte
	ServerPub     [kipHelloPubSize]byte
	SelectedFeats uint32
}

func newKIPClientHello(userHash [kipHelloUserHashSize]byte, nonce [kipHelloNonceSize]byte, clientPub [kipHelloPubSize]byte, feats uint32, tableHint uint32, hasTableHint bool) *KIPClientHello {
	return &KIPClientHello{
		Timestamp:    time.Now(),
		UserHash:     userHash,
		Nonce:        nonce,
		ClientPub:    clientPub,
		Features:     feats,
		TableHint:    tableHint,
		HasTableHint: hasTableHint,
	}
}

func kipUserHashFromKey(psk string) [kipHelloUserHashSize]byte {
	return rustffi.KIPUserHash(psk)
}

func KIPUserHashHexFromKey(psk string) string {
	return rustffi.KIPUserHashHex(psk)
}

func (m *KIPClientHello) EncodePayload() []byte {
	return rustffi.KIPClientHelloEncode(
		m.Timestamp.Unix(),
		m.UserHash,
		m.Nonce,
		m.ClientPub,
		m.Features,
		m.TableHint,
		m.HasTableHint,
	)
}

func DecodeKIPClientHelloPayload(payload []byte) (*KIPClientHello, error) {
	ts, uh, nonce, cpub, feats, hint, hasHint, err := rustffi.KIPClientHelloDecode(payload)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", errKIP, err.Error())
	}
	return &KIPClientHello{
		Timestamp:    time.Unix(ts, 0),
		UserHash:     uh,
		Nonce:        nonce,
		ClientPub:    cpub,
		Features:     feats,
		TableHint:    hint,
		HasTableHint: hasHint,
	}, nil
}

func ResolveClientHelloTable(selected *sudokuobfs.Table, candidates []*sudokuobfs.Table, hello *KIPClientHello) (*sudokuobfs.Table, error) {
	if selected == nil {
		return nil, fmt.Errorf("nil selected table")
	}
	if hello == nil || !hello.HasTableHint {
		return selected, nil
	}
	if selected.Hint() == hello.TableHint {
		return selected, nil
	}
	if len(candidates) == 0 {
		return nil, fmt.Errorf("no table candidates")
	}
	var hinted *sudokuobfs.Table
	for _, candidate := range candidates {
		if candidate == nil || candidate.Hint() != hello.TableHint {
			continue
		}
		hinted = candidate
		break
	}
	if hinted == nil {
		return nil, fmt.Errorf("unknown table hint: %d", hello.TableHint)
	}
	if hinted != selected && (!hinted.IsASCII || !selected.IsASCII) {
		return nil, fmt.Errorf("table hint %d mismatches probed uplink table", hello.TableHint)
	}
	return hinted, nil
}

func (m *KIPServerHello) EncodePayload() []byte {
	return rustffi.KIPServerHelloEncode(m.Nonce, m.ServerPub, m.SelectedFeats)
}

func DecodeKIPServerHelloPayload(payload []byte) (*KIPServerHello, error) {
	nonce, spub, feats, err := rustffi.KIPServerHelloDecode(payload)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", errKIP, err.Error())
	}
	return &KIPServerHello{
		Nonce:         nonce,
		ServerPub:     spub,
		SelectedFeats: feats,
	}, nil
}

// --- Session Keys & X25519 ---

func derivePSKDirectionalBases(psk string) (c2s, s2c []byte) {
	return rustffi.KIPDerivePSKBases(psk)
}

func deriveSessionDirectionalBases(psk string, shared []byte, nonce [kipHelloNonceSize]byte) (c2s, s2c []byte, err error) {
	return rustffi.KIPDeriveSessionBases(psk, shared, nonce)
}

func x25519SharedSecret(priv *ecdh.PrivateKey, peerPub []byte) ([]byte, error) {
	if priv == nil {
		return nil, fmt.Errorf("nil priv")
	}
	return rustffi.KIPX25519Shared(priv.Bytes(), peerPub)
}

// --- Address Codec ---

func EncodeAddress(rawAddr string) ([]byte, error) {
	return rustffi.KIPEncodeAddress(rawAddr)
}

func DecodeAddress(r io.Reader) (string, error) {
	var atyp [1]byte
	if _, err := io.ReadFull(r, atyp[:]); err != nil {
		return "", err
	}
	var wire []byte
	switch atyp[0] {
	case 0x01:
		wire = make([]byte, 1+net.IPv4len+2)
		wire[0] = 0x01
		if _, err := io.ReadFull(r, wire[1:]); err != nil {
			return "", err
		}
	case 0x04:
		wire = make([]byte, 1+net.IPv6len+2)
		wire[0] = 0x04
		if _, err := io.ReadFull(r, wire[1:]); err != nil {
			return "", err
		}
	case 0x03:
		var lenBuf [1]byte
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			return "", err
		}
		l := int(lenBuf[0])
		wire = make([]byte, 2+l+2)
		wire[0] = 0x03
		wire[1] = lenBuf[0]
		if _, err := io.ReadFull(r, wire[2:]); err != nil {
			return "", err
		}
	default:
		return "", fmt.Errorf("unknown address type: %d", atyp[0])
	}
	return rustffi.KIPDecodeAddress(wire)
}

// --- Handshake Replay Protector ---

var handshakeReplayTTL = 60 * time.Second

type handshakeReplayProtector struct {
	handle uintptr
}

func newHandshakeReplayProtector() *handshakeReplayProtector {
	p := &handshakeReplayProtector{handle: rustffi.KIPReplayNew()}
	runtime.SetFinalizer(p, func(rp *handshakeReplayProtector) {
		rustffi.KIPReplayFree(rp.handle)
		rp.handle = 0
	})
	return p
}

func (p *handshakeReplayProtector) allow(userHash string, nonce [kipHelloNonceSize]byte, now time.Time) bool {
	var h uintptr
	if p != nil {
		h = p.handle
	}
	ok := rustffi.KIPReplayAllow(h, userHash, nonce, now.Unix(), int32(now.Nanosecond()), handshakeReplayTTL.Nanoseconds())
	runtime.KeepAlive(p)
	return ok
}

var globalHandshakeReplay = &handshakeReplayProtector{}
