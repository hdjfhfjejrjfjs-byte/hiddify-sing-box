package livekit

import (
	"bytes"
	"math/rand"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
)

// These check the Rust LiveKit codec against protowire, an independent protobuf wire encoder.

func TestH_DataPacketUserRoundTrip(t *testing.T) {
	for _, kind := range []int{DataPacketKindReliable, DataPacketKindLossy} {
		for _, payload := range [][]byte{{}, []byte("x"), bytes.Repeat([]byte{0xAB}, 300)} {
			wire := EncodeDataPacketUser(payload, kind)
			var user []byte
			user = protowire.AppendTag(user, userPacketFieldPayload, protowire.BytesType)
			user = protowire.AppendBytes(user, payload)
			var want []byte
			if kind != 0 {
				want = protowire.AppendTag(want, dataPacketFieldKind, protowire.VarintType)
				want = protowire.AppendVarint(want, uint64(uint32(int32(kind))))
			}
			want = protowire.AppendTag(want, dataPacketFieldUser, protowire.BytesType)
			want = protowire.AppendBytes(want, user)
			if !bytes.Equal(wire, want) {
				t.Fatalf("kind %d len %d: %x != %x", kind, len(payload), wire, want)
			}
			got, ok := DecodeDataPacketUser(wire)
			if !ok || got == nil || !bytes.Equal(got, payload) {
				t.Fatalf("decode: %x %v", got, ok)
			}
		}
	}
	if _, ok := DecodeDataPacketUser([]byte{0x12, 0x05, 0x12}); ok {
		t.Fatal("truncated packet accepted")
	}
}

func TestH_SignalRequestsWire(t *testing.T) {
	var sd []byte
	sd = protowire.AppendTag(sd, sdpFieldType, protowire.BytesType)
	sd = protowire.AppendString(sd, "offer")
	sd = protowire.AppendTag(sd, sdpFieldSDP, protowire.BytesType)
	sd = protowire.AppendString(sd, "v=0")
	var want []byte
	want = protowire.AppendTag(want, signalReqOffer, protowire.BytesType)
	want = protowire.AppendBytes(want, sd)
	if got := encSignalRequestOffer(sessionDescription{Type: "offer", SDP: "v=0"}); !bytes.Equal(got, want) {
		t.Fatalf("offer: %x != %x", got, want)
	}

	var tr []byte
	tr = protowire.AppendTag(tr, trickleFieldCandidate, protowire.BytesType)
	tr = protowire.AppendString(tr, "{}")
	tr = protowire.AppendTag(tr, trickleFieldTarget, protowire.VarintType)
	negTarget := int32(-1)
	tr = protowire.AppendVarint(tr, uint64(uint32(negTarget))) // int32 zero-extended, as the Go writer
	tr = protowire.AppendTag(tr, trickleFieldFinal, protowire.VarintType)
	tr = protowire.AppendVarint(tr, 1)
	want = protowire.AppendBytes(protowire.AppendTag(nil, signalReqTrickle, protowire.BytesType), tr)
	if got := encSignalRequestTrickle(trickleMsg{CandidateInit: "{}", Target: -1, Final: true}); !bytes.Equal(got, want) {
		t.Fatalf("trickle: %x != %x", got, want)
	}

	if got := encSignalRequestLeave(); !bytes.Equal(got, []byte{0x42, 0x00}) {
		t.Fatalf("leave: %x", got)
	}
	var ping []byte
	ping = protowire.AppendTag(ping, signalReqPingLegacy, protowire.VarintType)
	ping = protowire.AppendVarint(ping, 1700000000)
	inner := protowire.AppendVarint(protowire.AppendTag(nil, pingFieldTimestamp, protowire.VarintType), 1700000000)
	ping = protowire.AppendBytes(protowire.AppendTag(ping, signalReqPingReq, protowire.BytesType), inner)
	if got := encSignalRequestPing(1700000000); !bytes.Equal(got, ping) {
		t.Fatalf("ping: %x != %x", got, ping)
	}
}

const (
	signalReqOffer        = 1
	signalReqTrickle      = 3
	signalReqPingLegacy   = 14
	signalReqPingReq      = 16
	sdpFieldType          = 1
	sdpFieldSDP           = 2
	trickleFieldCandidate = 1
	trickleFieldTarget    = 2
	trickleFieldFinal     = 3
	pingFieldTimestamp    = 1
	dataPacketFieldKind   = 1
	dataPacketFieldUser   = 2
	userPacketFieldPayload = 2
)

func TestH_DecodeSignalResponse(t *testing.T) {
	var ice []byte
	ice = protowire.AppendBytes(protowire.AppendTag(ice, 1, protowire.BytesType), []byte("turn:a"))
	ice = protowire.AppendBytes(protowire.AppendTag(ice, 1, protowire.BytesType), []byte("turn:b"))
	ice = protowire.AppendBytes(protowire.AppendTag(ice, 2, protowire.BytesType), []byte("user"))
	var room []byte
	room = protowire.AppendBytes(protowire.AppendTag(room, 1, protowire.BytesType), []byte("RM_1"))
	room = protowire.AppendBytes(protowire.AppendTag(room, 2, protowire.BytesType), []byte("room"))
	var part []byte
	part = protowire.AppendBytes(protowire.AppendTag(part, 1, protowire.BytesType), []byte("PA_1"))
	part = protowire.AppendBytes(protowire.AppendTag(part, 2, protowire.BytesType), []byte("me"))
	var join []byte
	join = protowire.AppendBytes(protowire.AppendTag(join, 1, protowire.BytesType), room)
	join = protowire.AppendBytes(protowire.AppendTag(join, 2, protowire.BytesType), part)
	join = protowire.AppendBytes(protowire.AppendTag(join, 5, protowire.BytesType), ice)
	join = protowire.AppendVarint(protowire.AppendTag(join, 6, protowire.VarintType), 1)
	join = protowire.AppendVarint(protowire.AppendTag(join, 10, protowire.VarintType), 15)
	join = protowire.AppendVarint(protowire.AppendTag(join, 99, protowire.VarintType), 7) // unknown field
	msg := protowire.AppendBytes(protowire.AppendTag(nil, signalRespJoin, protowire.BytesType), join)

	sr, err := decSignalResponse(msg)
	if err != nil || sr.Kind != signalRespJoin || sr.Join == nil {
		t.Fatalf("join: %+v %v", sr, err)
	}
	j := sr.Join
	if j.RoomSID != "RM_1" || j.RoomName != "room" || j.ParticipantSID != "PA_1" || j.ParticipantID != "me" ||
		!j.SubscriberPrimary || j.PingTimeoutSec != 15 || len(j.ICEServers) != 1 ||
		len(j.ICEServers[0].URLs) != 2 || j.ICEServers[0].URLs[1] != "turn:b" || j.ICEServers[0].Username != "user" {
		t.Fatalf("join fields: %+v", j)
	}

	// Kind is the raw field number as an int, as before: a large target stays positive.
	tr := protowire.AppendVarint(protowire.AppendTag(nil, 2, protowire.VarintType), 0xFFFFFFFF)
	msg = protowire.AppendBytes(protowire.AppendTag(nil, signalRespTrickle, protowire.BytesType), tr)
	sr, err = decSignalResponse(msg)
	if err != nil || sr.Trickle == nil || sr.Trickle.Target != 0xFFFFFFFF {
		t.Fatalf("trickle: %+v %v", sr.Trickle, err)
	}

	lv := protowire.AppendVarint(protowire.AppendTag(nil, 2, protowire.VarintType), 4)
	lv = protowire.AppendVarint(protowire.AppendTag(lv, 3, protowire.VarintType), 2)
	msg = protowire.AppendBytes(protowire.AppendTag(nil, signalRespLeave, protowire.BytesType), lv)
	sr, err = decSignalResponse(msg)
	if err != nil || sr.Leave == nil || sr.Leave.Reason != 4 || sr.Leave.Action != 2 {
		t.Fatalf("leave: %+v %v", sr.Leave, err)
	}

	if _, err := decSignalResponse([]byte{0x0a, 0x10, 0x01}); err == nil {
		t.Fatal("truncated response accepted")
	}

	// Random junk never panics.
	rng := rand.New(rand.NewSource(3))
	for i := 0; i < 5000; i++ {
		b := make([]byte, rng.Intn(64))
		rng.Read(b)
		decSignalResponse(b)
		DecodeDataPacketUser(b)
		DecodeParticipantUpdate(b)
		DecodeLeaveRequest(b)
	}
}
