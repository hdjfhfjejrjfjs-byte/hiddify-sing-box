package tunnel

import (
	"encoding/binary"
	"errors"
	"runtime"

	"github.com/sagernet/sing-box/hiddify/rustffi"
)

const (
	vp8KeepaliveLen  = 20
	vp8InterframeLen = 17
	epochFieldLen    = 4
	keepaliveHdrLen  = vp8KeepaliveLen + epochFieldLen
	InterframeHdrLen = vp8InterframeLen + epochFieldLen
)

const (
	MsgConnect    byte = 0x01
	MsgConnectOK  byte = 0x02
	MsgConnectErr byte = 0x03
	MsgData       byte = 0x04
	MsgClose      byte = 0x05
	MsgUDP        byte = 0x06
	MsgUDPReply   byte = 0x07
	MsgConfig     byte = 0x08
	MsgConfigAck  byte = 0x09

	WireHeaderLen = 4 + 1
)

const ControlConnID uint32 = 0

var ErrEmptySecret = errors.New("tunnel: obfuscator requires a non-empty secret")

type DataTunnel interface {
	SendData(data []byte)
	SetOnData(fn func([]byte))
	SetOnClose(fn func())
	Reconfigure(fps, batch int)
}

type DecodeResult struct {
	HasFrame    bool
	Keepalive   bool
	SelfEcho    bool
	PeerRestart bool
	Payload     []byte
	PeerEpoch   uint32
}

type TunnelObfuscator struct {
	handle     uintptr
	localEpoch uint32
}

func DeriveSecretFromJoinLink(joinLink string) []byte {
	return rustffi.TunnelDeriveSecret(joinLink)
}

func NewTunnelObfuscator(secret []byte) (*TunnelObfuscator, error) {
	if len(secret) == 0 {
		return nil, ErrEmptySecret
	}
	handle, epoch, err := rustffi.TunnelObfNew(secret)
	if err != nil {
		return nil, err
	}
	obf := &TunnelObfuscator{
		handle:     handle,
		localEpoch: epoch,
	}
	runtime.SetFinalizer(obf, func(o *TunnelObfuscator) {
		rustffi.TunnelObfFree(o.handle)
		o.handle = 0
	})
	return obf, nil
}

func (o *TunnelObfuscator) LocalEpoch() uint32 {
	return o.localEpoch
}

func (o *TunnelObfuscator) EncodeKeepalive(padLen int) []byte {
	res := rustffi.TunnelObfEncodeKeepalive(o.handle, padLen)
	runtime.KeepAlive(o)
	return res
}

func (o *TunnelObfuscator) EncodeData(payload []byte) []byte {
	res := rustffi.TunnelObfEncodeData(o.handle, payload)
	runtime.KeepAlive(o)
	return res
}

func (o *TunnelObfuscator) EncryptPayload(plaintext []byte) []byte {
	if o == nil {
		return plaintext
	}
	res := rustffi.TunnelObfEncryptPayload(o.handle, plaintext)
	runtime.KeepAlive(o)
	return res
}

func (o *TunnelObfuscator) DecryptPayload(data []byte) ([]byte, bool) {
	if o == nil {
		return data, true
	}
	pt, ok := rustffi.TunnelObfDecryptPayload(o.handle, data)
	runtime.KeepAlive(o)
	return pt, ok
}

func (o *TunnelObfuscator) Decode(frame []byte) DecodeResult {
	r := rustffi.TunnelObfDecode(o.handle, frame)
	runtime.KeepAlive(o)
	return DecodeResult{
		HasFrame:    r.HasFrame,
		Keepalive:   r.Keepalive,
		SelfEcho:    r.SelfEcho,
		PeerRestart: r.PeerRestart,
		Payload:     r.Payload,
		PeerEpoch:   r.PeerEpoch,
	}
}

func EncodeVP8Config(fps, batch, trackCount int) []byte {
	return rustffi.TunnelEncodeVP8Config(fps, batch, trackCount)
}

func DecodeVP8Config(payload []byte) (fps, batch, trackCount int, ok bool) {
	return rustffi.TunnelDecodeVP8Config(payload)
}

func EncodeFrame(connID uint32, msgType byte, payload []byte) []byte {
	return rustffi.TunnelEncodeFrame(connID, msgType, payload)
}

func LooksLikeRelayFrame(payload []byte) bool {
	return rustffi.TunnelLooksLikeRelayFrame(payload)
}

func DecodeFrames(data []byte, cb func(connID uint32, msgType byte, payload []byte)) {
	spans := rustffi.TunnelDecodeFrameSpans(data)
	for off := 0; off+13 <= len(spans); off += 13 {
		connID := binary.BigEndian.Uint32(spans[off : off+4])
		msgType := spans[off+4]
		payloadOff := binary.BigEndian.Uint32(spans[off+5 : off+9])
		payloadLen := binary.BigEndian.Uint32(spans[off+9 : off+13])
		cb(connID, msgType, data[payloadOff:payloadOff+payloadLen])
	}
}
