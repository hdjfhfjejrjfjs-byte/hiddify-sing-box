package livekit

import (
	"fmt"

	"github.com/sagernet/sing-box/hiddify/rustffi"
)

// The LiveKit signaling and DataPacket protobuf wire codec runs in Rust (libhiddify_rs, crate
// hiddify-sudoku, module livekit); this file keeps the package's Go types and names.

const (
	signalRespJoin            = 1
	signalRespAnswer          = 2
	signalRespOffer           = 3
	signalRespTrickle         = 4
	signalRespUpdate          = 5
	signalRespTrackPublished  = 6
	signalRespLeave           = 8
	signalRespRoomUpdate      = 11
	signalRespRefreshToken    = 16
	signalRespPongResp        = 20
	signalRespRequestResponse = 22
	signalRespTrackSubscribed = 23

	DataPacketKindReliable = 0
	DataPacketKindLossy    = 1

	trackTypeAudio = 0
	trackTypeVideo = 1
	trackTypeData  = 2

	signalTargetPublisher  = 0
	signalTargetSubscriber = 1

	trackSourceCamera      = 1
	trackSourceScreenShare = 3
)

const (
	ParticipantStateJoining      int32 = 0
	ParticipantStateJoined       int32 = 1
	ParticipantStateActive       int32 = 2
	ParticipantStateDisconnected int32 = 3
)

var disconnectReasonNames = map[int]string{
	0:  "UNKNOWN",
	1:  "CLIENT_INITIATED",
	2:  "DUPLICATE_IDENTITY",
	3:  "SERVER_SHUTDOWN",
	4:  "PARTICIPANT_REMOVED",
	5:  "ROOM_DELETED",
	6:  "STATE_MISMATCH",
	7:  "JOIN_FAILURE",
	8:  "MIGRATION",
	9:  "SIGNAL_CLOSE",
	10: "ROOM_CLOSED",
	11: "USER_UNAVAILABLE",
	12: "USER_REJECTED",
	13: "SIP_TRUNK_FAILURE",
	14: "CONNECTION_TIMEOUT",
	15: "MEDIA_FAILURE",
	16: "AGENT_ERROR",
}

var leaveActionNames = map[int]string{
	0: "DISCONNECT",
	1: "RESUME",
	2: "RECONNECT",
}

type LeaveInfo struct {
	Reason int
	Action int
}

type sessionDescription struct {
	Type string
	SDP  string
	ID   uint32
}

type trickleMsg struct {
	CandidateInit string
	Target        int
	Final         bool
}

type iceServer struct {
	URLs       []string
	Username   string
	Credential string
}

type joinResponse struct {
	RoomSID           string
	RoomName          string
	ParticipantSID    string
	ParticipantID     string
	LocalUserID       string
	ServerVersion     string
	ServerRegion      string
	ICEServers        []iceServer
	SubscriberPrimary bool
	PingTimeoutSec    int32
	PingIntervalSec   int32
}

type signalResponse struct {
	Kind         int
	Join         *joinResponse
	SDP          *sessionDescription
	Trickle      *trickleMsg
	Token        string
	PongTime     int64
	Leave        *LeaveInfo
	Participants []ParticipantInfo
}

type ParticipantInfo struct {
	SID      string
	Identity string
	State    int32
	Name     string
}

func DisconnectReasonName(code int) string {
	if name, ok := disconnectReasonNames[code]; ok {
		return name
	}
	return fmt.Sprintf("CODE_%d", code)
}

func LeaveActionName(code int) string {
	if name, ok := leaveActionNames[code]; ok {
		return name
	}
	return fmt.Sprintf("CODE_%d", code)
}

func DecodeLeaveRequest(data []byte) LeaveInfo {
	reason, action := rustffi.LiveKitDecodeLeave(data)
	return LeaveInfo{Reason: reason, Action: action}
}

func EncodeDataPacketUser(payload []byte, kind int) []byte {
	return rustffi.LiveKitEncodeDataPacketUser(payload, int32(kind))
}

func DecodeDataPacketUser(data []byte) ([]byte, bool) {
	return rustffi.LiveKitDecodeDataPacketUser(data)
}

func participantFromRust(p rustffi.LiveKitParticipant) ParticipantInfo {
	return ParticipantInfo{SID: p.SID, Identity: p.Identity, State: p.State, Name: p.Name}
}

func DecodeParticipantInfo(data []byte) ParticipantInfo {
	return participantFromRust(rustffi.LiveKitDecodeParticipantInfo(data))
}

func DecodeParticipantUpdate(data []byte) []ParticipantInfo {
	list := rustffi.LiveKitDecodeParticipantUpdate(data)
	if list == nil {
		return nil
	}
	out := make([]ParticipantInfo, 0, len(list))
	for _, p := range list {
		out = append(out, participantFromRust(p))
	}
	return out
}

func encSignalRequestOffer(sd sessionDescription) []byte {
	return rustffi.LiveKitEncodeOffer(sd.Type, sd.SDP, sd.ID)
}

func encSignalRequestAnswer(sd sessionDescription) []byte {
	return rustffi.LiveKitEncodeAnswer(sd.Type, sd.SDP, sd.ID)
}

func encSignalRequestTrickle(m trickleMsg) []byte {
	return rustffi.LiveKitEncodeTrickle(m.CandidateInit, int32(m.Target), m.Final)
}

func encSignalRequestAddTrack(cid, name string, trackType, source int, width, height uint32) []byte {
	return rustffi.LiveKitEncodeAddTrack(cid, name, int32(trackType), int32(source), width, height)
}

func encSignalRequestLeave() []byte {
	return rustffi.LiveKitEncodeLeave()
}

func encSignalRequestPing(timestamp int64) []byte {
	return rustffi.LiveKitEncodePing(timestamp)
}

func decSignalResponse(data []byte) (signalResponse, error) {
	raw, err := rustffi.LiveKitDecodeSignalResponse(data)
	if err != nil {
		return signalResponse{}, err
	}
	sr := signalResponse{Kind: raw.Kind, Token: raw.Token}
	if raw.Join != nil {
		jr := &joinResponse{
			RoomSID:           raw.Join.RoomSID,
			RoomName:          raw.Join.RoomName,
			ParticipantSID:    raw.Join.ParticipantSID,
			ParticipantID:     raw.Join.ParticipantID,
			ServerVersion:     raw.Join.ServerVersion,
			ServerRegion:      raw.Join.ServerRegion,
			SubscriberPrimary: raw.Join.SubscriberPrimary,
			PingTimeoutSec:    raw.Join.PingTimeoutSec,
			PingIntervalSec:   raw.Join.PingIntervalSec,
		}
		for _, s := range raw.Join.ICEServers {
			jr.ICEServers = append(jr.ICEServers, iceServer{URLs: s.URLs, Username: s.Username, Credential: s.Credential})
		}
		sr.Join = jr
	}
	if raw.SDP != nil {
		sr.SDP = &sessionDescription{Type: raw.SDP.Type, SDP: raw.SDP.SDP, ID: raw.SDP.ID}
	}
	if raw.Trickle != nil {
		sr.Trickle = &trickleMsg{CandidateInit: raw.Trickle.CandidateInit, Target: raw.Trickle.Target, Final: raw.Trickle.Final}
	}
	if raw.HasLeave {
		sr.Leave = &LeaveInfo{Reason: raw.LeaveReason, Action: raw.LeaveAction}
	}
	if raw.Participants != nil {
		sr.Participants = make([]ParticipantInfo, 0, len(raw.Participants))
		for _, p := range raw.Participants {
			sr.Participants = append(sr.Participants, participantFromRust(p))
		}
	}
	return sr, nil
}
