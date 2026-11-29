package rustffi

/*
#include "hiddify_rs.h"
*/
import "C"

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"runtime"
	"time"
	"unsafe"
)

// --- WARP WireGuard handshake probe ---

func WgDerivePublicKey(private []byte) ([32]byte, error) {
	var pub [32]byte
	p, l := slicePtr(private)
	var oErr C.HiddifyBuf
	if C.hiddify_wg_derive_pubkey(p, l, (*C.uint8_t)(unsafe.Pointer(&pub[0])), &oErr) != 0 {
		return pub, takeError(oErr, "WARP scanner: invalid private key")
	}
	return pub, nil
}

// WgProbe is the initiator side of one WireGuard Noise_IKpsk2 handshake.
type WgProbe struct {
	handle C.uintptr_t
}

// WgProbeInit builds the 148-byte handshake initiation (sender index 28, keyed mac1, zero mac2).
func WgProbeInit(staticPrivate, staticPublic, peerPublic [32]byte, now time.Time) (*WgProbe, []byte, error) {
	var handle C.uintptr_t
	packet := make([]byte, 148)
	var oErr C.HiddifyBuf
	rc := C.hiddify_wg_probe_init(
		(*C.uint8_t)(unsafe.Pointer(&staticPrivate[0])),
		(*C.uint8_t)(unsafe.Pointer(&staticPublic[0])),
		(*C.uint8_t)(unsafe.Pointer(&peerPublic[0])),
		C.int64_t(now.Unix()),
		C.uint32_t(now.Nanosecond()),
		&handle,
		(*C.uint8_t)(unsafe.Pointer(&packet[0])),
		&oErr,
	)
	if rc != 0 {
		return nil, nil, takeError(oErr, "wireguard handshake initiation failed")
	}
	probe := &WgProbe{handle: handle}
	runtime.SetFinalizer(probe, (*WgProbe).Close)
	return probe, packet, nil
}

// Verify reports whether packet is the handshake response for sender index 28. A response with
// the right shape that fails authentication returns an error.
func (p *WgProbe) Verify(packet []byte) (bool, error) {
	if p == nil || p.handle == 0 {
		return false, errors.New("wireguard probe closed")
	}
	ptr, l := slicePtr(packet)
	var matched C.uint8_t
	var oErr C.HiddifyBuf
	rc := C.hiddify_wg_probe_verify(p.handle, ptr, l, &matched, &oErr)
	runtime.KeepAlive(p)
	if rc != 0 {
		return false, takeError(oErr, "invalid handshake response")
	}
	return matched != 0, nil
}

func (p *WgProbe) Close() {
	if p == nil || p.handle == 0 {
		return
	}
	C.hiddify_wg_probe_free(p.handle)
	p.handle = 0
	runtime.SetFinalizer(p, nil)
}

// --- XHTTP x_padding (HPACK Huffman sized tokens) ---

func XPaddingHuffmanLength(s string) uint64 {
	p, l := stringPtr(s)
	return uint64(C.hiddify_xpad_huffman_len(p, l))
}

func XPaddingRandFromCharset(n int, charset string) (string, bool) {
	p, l := stringPtr(charset)
	var ok C.uint8_t
	var oBuf C.HiddifyBuf
	C.hiddify_xpad_rand_charset(C.ptrdiff_t(n), p, l, &ok, &oBuf)
	if ok == 0 {
		takeBytes(oBuf)
		return "", false
	}
	return takeString(oBuf), true
}

func XPaddingTokenishBase62(target int) string {
	var oBuf C.HiddifyBuf
	C.hiddify_xpad_generate_tokenish(C.ptrdiff_t(target), &oBuf)
	return takeString(oBuf)
}

// --- LiveKit signaling / DataPacket protobuf wire ---

func LiveKitEncodeDataPacketUser(payload []byte, kind int32) []byte {
	p, l := slicePtr(payload)
	var oBuf C.HiddifyBuf
	C.hiddify_livekit_enc_user_pkt(p, l, C.int32_t(kind), &oBuf)
	return takeBytes(oBuf)
}

// LiveKitDecodeDataPacketUser returns a fresh copy of the user payload; an empty payload is a
// non-nil empty slice.
func LiveKitDecodeDataPacketUser(data []byte) ([]byte, bool) {
	p, l := slicePtr(data)
	var ok C.uint8_t
	var oBuf C.HiddifyBuf
	C.hiddify_livekit_dec_user_pkt(p, l, &ok, &oBuf)
	if ok == 0 {
		takeBytes(oBuf)
		return nil, false
	}
	out := takeBytes(oBuf)
	if out == nil {
		out = []byte{}
	}
	return out, true
}

func LiveKitDecodeLeave(data []byte) (reason int, action int) {
	p, l := slicePtr(data)
	var r, a C.int64_t
	C.hiddify_livekit_dec_leave(p, l, &r, &a)
	return int(r), int(a)
}

type LiveKitParticipant struct {
	SID      string
	Identity string
	State    int32
	Name     string
}

type LiveKitICEServer struct {
	URLs       []string
	Username   string
	Credential string
}

type LiveKitJoin struct {
	RoomSID           string
	RoomName          string
	ParticipantSID    string
	ParticipantID     string
	ServerVersion     string
	ServerRegion      string
	SubscriberPrimary bool
	PingTimeoutSec    int32
	PingIntervalSec   int32
	ICEServers        []LiveKitICEServer
}

type LiveKitSDP struct {
	Type string
	SDP  string
	ID   uint32
}

type LiveKitTrickle struct {
	CandidateInit string
	Target        int
	Final         bool
}

type LiveKitSignalResponse struct {
	Kind         int
	Join         *LiveKitJoin
	SDP          *LiveKitSDP
	Trickle      *LiveKitTrickle
	Token        string
	HasLeave     bool
	LeaveReason  int
	LeaveAction  int
	Participants []LiveKitParticipant
}

type packedReader struct {
	b   []byte
	bad bool
}

func (r *packedReader) take(n int) []byte {
	if r.bad || len(r.b) < n {
		r.bad = true
		return make([]byte, n)
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *packedReader) u8() uint8   { return r.take(1)[0] }
func (r *packedReader) u32() uint32 { return binary.NativeEndian.Uint32(r.take(4)) }
func (r *packedReader) i32() int32  { return int32(r.u32()) }
func (r *packedReader) i64() int64  { return int64(binary.NativeEndian.Uint64(r.take(8))) }
func (r *packedReader) str() string { return string(r.take(int(r.u32()))) }

func (r *packedReader) participant() LiveKitParticipant {
	var p LiveKitParticipant
	p.SID = r.str()
	p.Identity = r.str()
	p.State = r.i32()
	p.Name = r.str()
	return p
}

func LiveKitDecodeParticipantInfo(data []byte) LiveKitParticipant {
	p, l := slicePtr(data)
	var oBuf C.HiddifyBuf
	C.hiddify_livekit_dec_participant_info(p, l, &oBuf)
	r := packedReader{b: takeBytes(oBuf)}
	return r.participant()
}

// LiveKitDecodeParticipantUpdate returns nil when the update carries no participants.
func LiveKitDecodeParticipantUpdate(data []byte) []LiveKitParticipant {
	p, l := slicePtr(data)
	var oBuf C.HiddifyBuf
	C.hiddify_livekit_dec_participant_update(p, l, &oBuf)
	r := packedReader{b: takeBytes(oBuf)}
	n := int(r.u32())
	if n == 0 {
		return nil
	}
	out := make([]LiveKitParticipant, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, r.participant())
	}
	return out
}

func LiveKitEncodeOffer(sdpType, sdp string, id uint32) []byte {
	tp, tl := stringPtr(sdpType)
	sp, sl := stringPtr(sdp)
	var oBuf C.HiddifyBuf
	C.hiddify_livekit_enc_offer(tp, tl, sp, sl, C.uint32_t(id), &oBuf)
	return takeBytes(oBuf)
}

func LiveKitEncodeAnswer(sdpType, sdp string, id uint32) []byte {
	tp, tl := stringPtr(sdpType)
	sp, sl := stringPtr(sdp)
	var oBuf C.HiddifyBuf
	C.hiddify_livekit_enc_answer(tp, tl, sp, sl, C.uint32_t(id), &oBuf)
	return takeBytes(oBuf)
}

func LiveKitEncodeTrickle(candidateInit string, target int32, final bool) []byte {
	cp, cl := stringPtr(candidateInit)
	var f C.uint8_t
	if final {
		f = 1
	}
	var oBuf C.HiddifyBuf
	C.hiddify_livekit_enc_trickle(cp, cl, C.int32_t(target), f, &oBuf)
	return takeBytes(oBuf)
}

func LiveKitEncodeAddTrack(cid, name string, trackType, source int32, width, height uint32) []byte {
	cp, cl := stringPtr(cid)
	np, nl := stringPtr(name)
	var oBuf C.HiddifyBuf
	C.hiddify_livekit_enc_add_track(cp, cl, np, nl, C.int32_t(trackType), C.int32_t(source), C.uint32_t(width), C.uint32_t(height), &oBuf)
	return takeBytes(oBuf)
}

func LiveKitEncodeLeave() []byte {
	var oBuf C.HiddifyBuf
	C.hiddify_livekit_enc_leave(&oBuf)
	return takeBytes(oBuf)
}

func LiveKitEncodePing(timestamp int64) []byte {
	var oBuf C.HiddifyBuf
	C.hiddify_livekit_enc_ping(C.int64_t(timestamp), &oBuf)
	return takeBytes(oBuf)
}

func LiveKitDecodeSignalResponse(data []byte) (LiveKitSignalResponse, error) {
	p, l := slicePtr(data)
	var oBuf, oErr C.HiddifyBuf
	var sr LiveKitSignalResponse
	if C.hiddify_livekit_dec_signal_resp(p, l, &oBuf, &oErr) != 0 {
		return sr, takeError(oErr, "livekit: malformed signal response")
	}
	r := packedReader{b: takeBytes(oBuf)}
	sr.Kind = int(r.i64())
	if r.u8() != 0 {
		jr := &LiveKitJoin{}
		jr.RoomSID = r.str()
		jr.RoomName = r.str()
		jr.ParticipantSID = r.str()
		jr.ParticipantID = r.str()
		jr.ServerVersion = r.str()
		jr.ServerRegion = r.str()
		jr.SubscriberPrimary = r.u8() != 0
		jr.PingTimeoutSec = r.i32()
		jr.PingIntervalSec = r.i32()
		if n := int(r.u32()); n > 0 {
			jr.ICEServers = make([]LiveKitICEServer, 0, n)
			for i := 0; i < n; i++ {
				var s LiveKitICEServer
				if un := int(r.u32()); un > 0 {
					s.URLs = make([]string, 0, un)
					for j := 0; j < un; j++ {
						s.URLs = append(s.URLs, r.str())
					}
				}
				s.Username = r.str()
				s.Credential = r.str()
				jr.ICEServers = append(jr.ICEServers, s)
			}
		}
		sr.Join = jr
	}
	if r.u8() != 0 {
		sd := &LiveKitSDP{}
		sd.Type = r.str()
		sd.SDP = r.str()
		sd.ID = r.u32()
		sr.SDP = sd
	}
	if r.u8() != 0 {
		tm := &LiveKitTrickle{}
		tm.CandidateInit = r.str()
		tm.Target = int(r.i64())
		tm.Final = r.u8() != 0
		sr.Trickle = tm
	}
	sr.Token = r.str()
	if r.u8() != 0 {
		sr.HasLeave = true
		sr.LeaveReason = int(r.i64())
		sr.LeaveAction = int(r.i64())
	}
	if n := int(r.u32()); n > 0 {
		sr.Participants = make([]LiveKitParticipant, 0, n)
		for i := 0; i < n; i++ {
			sr.Participants = append(sr.Participants, r.participant())
		}
	}
	if r.bad {
		return LiveKitSignalResponse{}, errors.New("livekit: truncated signal response from rust")
	}
	return sr, nil
}

// --- IPSet range validation and CIDR decomposition ---

// IPSetValidate checks ranges are well-formed and strictly ordered. r4 is a packed array of
// {from, to uint32} (native endian), r6 of {from, to [16]byte}.
func IPSetValidate(r4 unsafe.Pointer, r4Count int, r6 unsafe.Pointer, r6Count int) error {
	var oErr C.HiddifyBuf
	if C.hiddify_ipset_validate((*C.uint8_t)(r4), C.size_t(r4Count), (*C.uint8_t)(r6), C.size_t(r6Count), &oErr) != 0 {
		return takeError(oErr, "ipset: malformed range")
	}
	return nil
}

func IPSetPrefixes(r4 unsafe.Pointer, r4Count int, r6 unsafe.Pointer, r6Count int) []netip.Prefix {
	var oBuf C.HiddifyBuf
	C.hiddify_ipset_prefixes((*C.uint8_t)(r4), C.size_t(r4Count), (*C.uint8_t)(r6), C.size_t(r6Count), &oBuf)
	raw := takeBytes(oBuf)
	if len(raw) < 4 {
		return nil
	}
	n := int(binary.NativeEndian.Uint32(raw[:4]))
	raw = raw[4:]
	out := make([]netip.Prefix, 0, n)
	for i := 0; i < n && len(raw) >= 18; i++ {
		var addr netip.Addr
		if raw[0] == 0 {
			addr = netip.AddrFrom4([4]byte(raw[1:5]))
		} else {
			addr = netip.AddrFrom16([16]byte(raw[1:17]))
		}
		out = append(out, netip.PrefixFrom(addr, int(raw[17])))
		raw = raw[18:]
	}
	return out
}
