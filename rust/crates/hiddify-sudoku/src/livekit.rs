const WIRE_VARINT: u64 = 0;
const WIRE_FIXED64: u64 = 1;
const WIRE_BYTES: u64 = 2;
const WIRE_FIXED32: u64 = 5;

pub const SIGNAL_REQ_OFFER: u64 = 1;
pub const SIGNAL_REQ_ANSWER: u64 = 2;
pub const SIGNAL_REQ_TRICKLE: u64 = 3;
pub const SIGNAL_REQ_ADD_TRACK: u64 = 4;
pub const SIGNAL_REQ_LEAVE: u64 = 8;
pub const SIGNAL_REQ_PING_LEGACY: u64 = 14;
pub const SIGNAL_REQ_PING_REQ: u64 = 16;

pub const SIGNAL_RESP_JOIN: i32 = 1;
pub const SIGNAL_RESP_ANSWER: i32 = 2;
pub const SIGNAL_RESP_OFFER: i32 = 3;
pub const SIGNAL_RESP_TRICKLE: i32 = 4;
pub const SIGNAL_RESP_UPDATE: i32 = 5;
pub const SIGNAL_RESP_LEAVE: i32 = 8;
pub const SIGNAL_RESP_REFRESH_TOKEN: i32 = 16;

const SDP_FIELD_TYPE: u64 = 1;
const SDP_FIELD_SDP: u64 = 2;
const SDP_FIELD_ID: u64 = 3;

const TRICKLE_FIELD_CANDIDATE: u64 = 1;
const TRICKLE_FIELD_TARGET: u64 = 2;
const TRICKLE_FIELD_FINAL: u64 = 3;

const ADD_TRACK_FIELD_CID: u64 = 1;
const ADD_TRACK_FIELD_NAME: u64 = 2;
const ADD_TRACK_FIELD_TYPE: u64 = 3;
const ADD_TRACK_FIELD_WIDTH: u64 = 4;
const ADD_TRACK_FIELD_HEIGHT: u64 = 5;
const ADD_TRACK_FIELD_SOURCE: u64 = 8;
const ADD_TRACK_FIELD_LAYERS: u64 = 9;

const VIDEO_LAYER_FIELD_QUALITY: u64 = 1;
const VIDEO_LAYER_FIELD_WIDTH: u64 = 2;
const VIDEO_LAYER_FIELD_HEIGHT: u64 = 3;
const VIDEO_QUALITY_HIGH: u32 = 2;

const JOIN_FIELD_ROOM: u64 = 1;
const JOIN_FIELD_PARTICIPANT: u64 = 2;
const JOIN_FIELD_OTHER_PARTICIPANTS: u64 = 3;
const JOIN_FIELD_SERVER_VERSION: u64 = 4;
const JOIN_FIELD_ICE_SERVERS: u64 = 5;
const JOIN_FIELD_SUBSCRIBER_PRIMARY: u64 = 6;
const JOIN_FIELD_SERVER_REGION: u64 = 9;
const JOIN_FIELD_PING_TIMEOUT: u64 = 10;
const JOIN_FIELD_PING_INTERVAL: u64 = 11;

const ICE_SERVER_FIELD_URLS: u64 = 1;
const ICE_SERVER_FIELD_USERNAME: u64 = 2;
const ICE_SERVER_FIELD_CREDENTIAL: u64 = 3;

const PING_FIELD_TIMESTAMP: u64 = 1;
const DATA_PACKET_FIELD_KIND: u64 = 1;
const DATA_PACKET_FIELD_USER: u64 = 2;
const USER_PACKET_FIELD_PAYLOAD: u64 = 2;

const LEAVE_FIELD_REASON: u64 = 2;
const LEAVE_FIELD_ACTION: u64 = 3;

const ROOM_FIELD_SID: u64 = 1;
const ROOM_FIELD_NAME: u64 = 2;

const PARTICIPANT_FIELD_SID: u64 = 1;
const PARTICIPANT_FIELD_IDENTITY: u64 = 2;
const PARTICIPANT_FIELD_STATE: u64 = 3;
const PARTICIPANT_FIELD_NAME: u64 = 9;

const TRACK_TYPE_VIDEO: i32 = 1;

struct PbWriter {
    buf: Vec<u8>,
}

impl PbWriter {
    fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    #[inline]
    fn varint(&mut self, mut v: u64) {
        while v >= 0x80 {
            self.buf.push((v as u8) | 0x80);
            v >>= 7;
        }
        self.buf.push(v as u8);
    }

    #[inline]
    fn tag(&mut self, field: u64, wire: u64) {
        self.varint((field << 3) | wire);
    }

    #[inline]
    fn bytes(&mut self, field: u64, b: &[u8]) {
        self.tag(field, WIRE_BYTES);
        self.varint(b.len() as u64);
        self.buf.extend_from_slice(b);
    }

    /// Matches Go `pbWriter.int32` (`w.varint(uint64(uint32(v)))`), zero-extending negative i32 to 32 bits!
    #[inline]
    fn int32(&mut self, field: u64, v: i32) {
        self.tag(field, WIRE_VARINT);
        self.varint((v as u32) as u64);
    }

    #[inline]
    fn int64(&mut self, field: u64, v: i64) {
        self.tag(field, WIRE_VARINT);
        self.varint(v as u64);
    }

    #[inline]
    fn uint32(&mut self, field: u64, v: u32) {
        self.tag(field, WIRE_VARINT);
        self.varint(v as u64);
    }

    #[inline]
    fn boolean(&mut self, field: u64, v: bool) {
        self.tag(field, WIRE_VARINT);
        self.varint(if v { 1 } else { 0 });
    }
}

struct PbReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> PbReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[inline]
    fn eof(&self) -> bool {
        self.pos >= self.buf.len()
    }

    fn varint(&mut self) -> Result<u64, String> {
        let mut v = 0u64;
        let mut shift = 0u32;
        loop {
            if self.pos >= self.buf.len() {
                return Err("varint: unexpected eof".to_string());
            }
            let b = self.buf[self.pos];
            self.pos += 1;
            v |= ((b & 0x7f) as u64) << shift;
            if b < 0x80 {
                return Ok(v);
            }
            shift += 7;
            if shift >= 64 {
                return Err("varint: overflow".to_string());
            }
        }
    }

    fn tag(&mut self) -> Result<(u64, u64), String> {
        let t = self.varint()?;
        Ok((t >> 3, t & 7))
    }

    fn bytes(&mut self) -> Result<&'a [u8], String> {
        let n_u64 = self.varint()?;
        let n = usize::try_from(n_u64).map_err(|_| "bytes: short read".to_string())?;
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| "bytes: short read".to_string())?;
        if end > self.buf.len() {
            return Err("bytes: short read".to_string());
        }
        let out = &self.buf[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    fn skip_wire(&mut self, wire: u64) -> Result<(), String> {
        match wire {
            WIRE_VARINT => {
                self.varint()?;
                Ok(())
            }
            WIRE_FIXED64 => {
                let end = self
                    .pos
                    .checked_add(8)
                    .ok_or_else(|| "skip: short fixed64".to_string())?;
                if end > self.buf.len() {
                    return Err("skip: short fixed64".to_string());
                }
                self.pos = end;
                Ok(())
            }
            WIRE_BYTES => {
                self.bytes()?;
                Ok(())
            }
            WIRE_FIXED32 => {
                let end = self
                    .pos
                    .checked_add(4)
                    .ok_or_else(|| "skip: short fixed32".to_string())?;
                if end > self.buf.len() {
                    return Err("skip: short fixed32".to_string());
                }
                self.pos = end;
                Ok(())
            }
            _ => Err(format!("unknown wire type {wire}")),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LeaveInfo {
    pub reason: i64,
    pub action: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParticipantInfo {
    pub sid: Vec<u8>,
    pub identity: Vec<u8>,
    pub state: i32,
    pub name: Vec<u8>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SessionDescription {
    pub sdp_type: Vec<u8>,
    pub sdp: Vec<u8>,
    pub id: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrickleMsg {
    pub candidate_init: Vec<u8>,
    pub target: i64,
    pub is_final: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IceServer {
    pub urls: Vec<Vec<u8>>,
    pub username: Vec<u8>,
    pub credential: Vec<u8>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JoinResponse {
    pub room_sid: Vec<u8>,
    pub room_name: Vec<u8>,
    pub participant_sid: Vec<u8>,
    pub participant_id: Vec<u8>,
    pub server_version: Vec<u8>,
    pub server_region: Vec<u8>,
    pub ice_servers: Vec<IceServer>,
    pub subscriber_primary: bool,
    pub ping_timeout_sec: i32,
    pub ping_interval_sec: i32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignalResponse {
    pub kind: i64,
    pub join: Option<JoinResponse>,
    pub sdp: Option<SessionDescription>,
    pub trickle: Option<TrickleMsg>,
    pub token: Vec<u8>,
    pub leave: Option<LeaveInfo>,
    pub participants: Vec<ParticipantInfo>,
}

pub fn encode_data_packet_user(payload: &[u8], kind: i32) -> Vec<u8> {
    let mut user_w = PbWriter::with_capacity(2 + 5 + payload.len());
    user_w.bytes(USER_PACKET_FIELD_PAYLOAD, payload);

    let mut w = PbWriter::with_capacity(8 + user_w.buf.len());
    if kind != 0 {
        w.int32(DATA_PACKET_FIELD_KIND, kind);
    }
    w.bytes(DATA_PACKET_FIELD_USER, &user_w.buf);
    w.buf
}

pub fn decode_data_packet_user(data: &[u8]) -> Option<Vec<u8>> {
    let mut r = PbReader::new(data);
    while !r.eof() {
        let (field, wire) = r.tag().ok()?;
        if field == DATA_PACKET_FIELD_USER && wire == WIRE_BYTES {
            let inner = r.bytes().ok()?;
            let mut ur = PbReader::new(inner);
            while !ur.eof() {
                let (ufield, uwire) = ur.tag().ok()?;
                if ufield == USER_PACKET_FIELD_PAYLOAD && uwire == WIRE_BYTES {
                    let payload = ur.bytes().ok()?;
                    return Some(payload.to_vec());
                }
                ur.skip_wire(uwire).ok()?;
            }
            return None;
        }
        r.skip_wire(wire).ok()?;
    }
    None
}

pub fn decode_leave_request(data: &[u8]) -> LeaveInfo {
    let mut r = PbReader::new(data);
    let mut li = LeaveInfo::default();
    while !r.eof() {
        let Ok((field, wire)) = r.tag() else {
            return li;
        };
        if field == LEAVE_FIELD_REASON && wire == WIRE_VARINT {
            let v = r.varint().unwrap_or(0);
            li.reason = v as i64;
        } else if field == LEAVE_FIELD_ACTION && wire == WIRE_VARINT {
            let v = r.varint().unwrap_or(0);
            li.action = v as i64;
        } else if r.skip_wire(wire).is_err() {
            return li;
        }
    }
    li
}

pub fn decode_participant_info(data: &[u8]) -> ParticipantInfo {
    let mut r = PbReader::new(data);
    let mut info = ParticipantInfo::default();
    while !r.eof() {
        let Ok((field, wire)) = r.tag() else {
            return info;
        };
        if field == PARTICIPANT_FIELD_SID && wire == WIRE_BYTES {
            let Ok(b) = r.bytes() else { return info };
            info.sid = b.to_vec();
        } else if field == PARTICIPANT_FIELD_IDENTITY && wire == WIRE_BYTES {
            let Ok(b) = r.bytes() else { return info };
            info.identity = b.to_vec();
        } else if field == PARTICIPANT_FIELD_STATE && wire == WIRE_VARINT {
            let Ok(v) = r.varint() else { return info };
            info.state = v as i32;
        } else if field == PARTICIPANT_FIELD_NAME && wire == WIRE_BYTES {
            let Ok(b) = r.bytes() else { return info };
            info.name = b.to_vec();
        } else if r.skip_wire(wire).is_err() {
            return info;
        }
    }
    info
}

pub fn decode_participant_update(data: &[u8]) -> Vec<ParticipantInfo> {
    let mut r = PbReader::new(data);
    let mut out = Vec::new();
    while !r.eof() {
        let Ok((field, wire)) = r.tag() else {
            return out;
        };
        if field == 1 && wire == WIRE_BYTES {
            let Ok(b) = r.bytes() else {
                return out;
            };
            out.push(decode_participant_info(b));
        } else if r.skip_wire(wire).is_err() {
            return out;
        }
    }
    out
}

fn enc_session_description(sdp_type: &[u8], sdp: &[u8], id: u32) -> Vec<u8> {
    let mut w = PbWriter::with_capacity(16 + sdp_type.len() + sdp.len());
    if !sdp_type.is_empty() {
        w.bytes(SDP_FIELD_TYPE, sdp_type);
    }
    if !sdp.is_empty() {
        w.bytes(SDP_FIELD_SDP, sdp);
    }
    if id != 0 {
        w.uint32(SDP_FIELD_ID, id);
    }
    w.buf
}

pub fn enc_signal_request_offer(sdp_type: &[u8], sdp: &[u8], id: u32) -> Vec<u8> {
    let inner = enc_session_description(sdp_type, sdp, id);
    let mut w = PbWriter::with_capacity(8 + inner.len());
    w.bytes(SIGNAL_REQ_OFFER, &inner);
    w.buf
}

pub fn enc_signal_request_answer(sdp_type: &[u8], sdp: &[u8], id: u32) -> Vec<u8> {
    let inner = enc_session_description(sdp_type, sdp, id);
    let mut w = PbWriter::with_capacity(8 + inner.len());
    w.bytes(SIGNAL_REQ_ANSWER, &inner);
    w.buf
}

pub fn enc_signal_request_trickle(candidate_init: &[u8], target: i32, is_final: bool) -> Vec<u8> {
    let mut tw = PbWriter::with_capacity(16 + candidate_init.len());
    tw.bytes(TRICKLE_FIELD_CANDIDATE, candidate_init);
    tw.int32(TRICKLE_FIELD_TARGET, target);
    if is_final {
        tw.boolean(TRICKLE_FIELD_FINAL, true);
    }
    let mut w = PbWriter::with_capacity(8 + tw.buf.len());
    w.bytes(SIGNAL_REQ_TRICKLE, &tw.buf);
    w.buf
}

pub fn enc_signal_request_add_track(
    cid: &[u8],
    name: &[u8],
    track_type: i32,
    source: i32,
    width: u32,
    height: u32,
) -> Vec<u8> {
    let mut aw = PbWriter::with_capacity(48 + cid.len() + name.len());
    aw.bytes(ADD_TRACK_FIELD_CID, cid);
    aw.bytes(ADD_TRACK_FIELD_NAME, name);
    aw.int32(ADD_TRACK_FIELD_TYPE, track_type);
    if width != 0 {
        aw.uint32(ADD_TRACK_FIELD_WIDTH, width);
    }
    if height != 0 {
        aw.uint32(ADD_TRACK_FIELD_HEIGHT, height);
    }
    aw.int32(ADD_TRACK_FIELD_SOURCE, source);
    if track_type == TRACK_TYPE_VIDEO {
        let mut lw = PbWriter::with_capacity(16);
        if VIDEO_QUALITY_HIGH != 0 {
            lw.uint32(VIDEO_LAYER_FIELD_QUALITY, VIDEO_QUALITY_HIGH);
        }
        if width != 0 {
            lw.uint32(VIDEO_LAYER_FIELD_WIDTH, width);
        }
        if height != 0 {
            lw.uint32(VIDEO_LAYER_FIELD_HEIGHT, height);
        }
        aw.bytes(ADD_TRACK_FIELD_LAYERS, &lw.buf);
    }
    let mut w = PbWriter::with_capacity(8 + aw.buf.len());
    w.bytes(SIGNAL_REQ_ADD_TRACK, &aw.buf);
    w.buf
}

pub fn enc_signal_request_leave() -> Vec<u8> {
    let mut w = PbWriter::with_capacity(2);
    w.bytes(SIGNAL_REQ_LEAVE, &[]);
    w.buf
}

pub fn enc_signal_request_ping(timestamp: i64) -> Vec<u8> {
    let mut pw = PbWriter::with_capacity(12);
    pw.int64(PING_FIELD_TIMESTAMP, timestamp);
    let mut w = PbWriter::with_capacity(24);
    w.int64(SIGNAL_REQ_PING_LEGACY, timestamp);
    w.bytes(SIGNAL_REQ_PING_REQ, &pw.buf);
    w.buf
}

fn dec_session_description(data: &[u8]) -> Result<SessionDescription, String> {
    let mut r = PbReader::new(data);
    let mut sd = SessionDescription::default();
    while !r.eof() {
        let (field, wire) = r.tag()?;
        if field == SDP_FIELD_TYPE && wire == WIRE_BYTES {
            sd.sdp_type = r.bytes()?.to_vec();
        } else if field == SDP_FIELD_SDP && wire == WIRE_BYTES {
            sd.sdp = r.bytes()?.to_vec();
        } else if field == SDP_FIELD_ID && wire == WIRE_VARINT {
            sd.id = r.varint()? as u32;
        } else {
            r.skip_wire(wire)?;
        }
    }
    Ok(sd)
}

fn dec_trickle(data: &[u8]) -> Result<TrickleMsg, String> {
    let mut r = PbReader::new(data);
    let mut m = TrickleMsg::default();
    while !r.eof() {
        let (field, wire) = r.tag()?;
        if field == TRICKLE_FIELD_CANDIDATE && wire == WIRE_BYTES {
            m.candidate_init = r.bytes()?.to_vec();
        } else if field == TRICKLE_FIELD_TARGET && wire == WIRE_VARINT {
            m.target = r.varint()? as i64;
        } else if field == TRICKLE_FIELD_FINAL && wire == WIRE_VARINT {
            m.is_final = r.varint()? != 0;
        } else {
            r.skip_wire(wire)?;
        }
    }
    Ok(m)
}

/// Matches Go `s, _ := decICEServer(b)`: fields decoded before an error are kept.
fn dec_ice_server(data: &[u8]) -> IceServer {
    let mut r = PbReader::new(data);
    let mut s = IceServer::default();
    while !r.eof() {
        let Ok((field, wire)) = r.tag() else { return s };
        if field == ICE_SERVER_FIELD_URLS && wire == WIRE_BYTES {
            let Ok(b) = r.bytes() else { return s };
            s.urls.push(b.to_vec());
        } else if field == ICE_SERVER_FIELD_USERNAME && wire == WIRE_BYTES {
            let Ok(b) = r.bytes() else { return s };
            s.username = b.to_vec();
        } else if field == ICE_SERVER_FIELD_CREDENTIAL && wire == WIRE_BYTES {
            let Ok(b) = r.bytes() else { return s };
            s.credential = b.to_vec();
        } else if r.skip_wire(wire).is_err() {
            return s;
        }
    }
    s
}

fn dec_room(data: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut r = PbReader::new(data);
    let mut sid = Vec::new();
    let mut name = Vec::new();
    while !r.eof() {
        let (field, wire) = r.tag()?;
        if field == ROOM_FIELD_SID && wire == WIRE_BYTES {
            sid = r.bytes()?.to_vec();
        } else if field == ROOM_FIELD_NAME && wire == WIRE_BYTES {
            name = r.bytes()?.to_vec();
        } else {
            r.skip_wire(wire)?;
        }
    }
    Ok((sid, name))
}

fn dec_join_response(data: &[u8]) -> Result<JoinResponse, String> {
    let mut r = PbReader::new(data);
    let mut jr = JoinResponse::default();
    while !r.eof() {
        let (field, wire) = r.tag()?;
        if field == JOIN_FIELD_ROOM && wire == WIRE_BYTES {
            let b = r.bytes()?;
            let (sid, name) = dec_room(b).unwrap_or_default();
            jr.room_sid = sid;
            jr.room_name = name;
        } else if field == JOIN_FIELD_PARTICIPANT && wire == WIRE_BYTES {
            let b = r.bytes()?;
            let info = decode_participant_info(b);
            jr.participant_sid = info.sid;
            jr.participant_id = info.identity;
        } else if field == JOIN_FIELD_SERVER_VERSION && wire == WIRE_BYTES {
            jr.server_version = r.bytes()?.to_vec();
        } else if field == JOIN_FIELD_ICE_SERVERS && wire == WIRE_BYTES {
            let b = r.bytes()?;
            jr.ice_servers.push(dec_ice_server(b));
        } else if field == JOIN_FIELD_SUBSCRIBER_PRIMARY && wire == WIRE_VARINT {
            jr.subscriber_primary = r.varint()? != 0;
        } else if field == JOIN_FIELD_SERVER_REGION && wire == WIRE_BYTES {
            jr.server_region = r.bytes()?.to_vec();
        } else if field == JOIN_FIELD_PING_TIMEOUT && wire == WIRE_VARINT {
            jr.ping_timeout_sec = r.varint()? as i32;
        } else if field == JOIN_FIELD_PING_INTERVAL && wire == WIRE_VARINT {
            jr.ping_interval_sec = r.varint()? as i32;
        } else if field == JOIN_FIELD_OTHER_PARTICIPANTS && wire == WIRE_BYTES {
            r.bytes()?;
        } else {
            r.skip_wire(wire)?;
        }
    }
    Ok(jr)
}

pub fn dec_signal_response(data: &[u8]) -> Result<SignalResponse, String> {
    let mut r = PbReader::new(data);
    let mut sr = SignalResponse::default();
    while !r.eof() {
        let (field, wire) = r.tag()?;
        if wire != WIRE_BYTES {
            r.skip_wire(wire)?;
            continue;
        }
        let inner = r.bytes()?;
        sr.kind = field as i64;
        match sr.kind {
            k if k == SIGNAL_RESP_JOIN as i64 => {
                sr.join = Some(dec_join_response(inner)?);
            }
            k if k == SIGNAL_RESP_ANSWER as i64 || k == SIGNAL_RESP_OFFER as i64 => {
                sr.sdp = Some(dec_session_description(inner)?);
            }
            k if k == SIGNAL_RESP_TRICKLE as i64 => {
                sr.trickle = Some(dec_trickle(inner)?);
            }
            k if k == SIGNAL_RESP_REFRESH_TOKEN as i64 => {
                sr.token = inner.to_vec();
            }
            k if k == SIGNAL_RESP_LEAVE as i64 => {
                sr.leave = Some(decode_leave_request(inner));
            }
            k if k == SIGNAL_RESP_UPDATE as i64 => {
                sr.participants = decode_participant_update(inner);
            }
            _ => {}
        }
        return Ok(sr);
    }
    Ok(sr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_livekit_data_packet_and_signaling() {
        // Empty payload still encodes UserPacket field 2 (len 0) and decodes to Some([])
        let wire_empty = encode_data_packet_user(&[], 0);
        assert_eq!(wire_empty, vec![0x12, 0x02, 0x12, 0x00]);
        assert_eq!(decode_data_packet_user(&wire_empty), Some(Vec::new()));

        let wire_lossy = encode_data_packet_user(b"hello", 1);
        assert_eq!(
            decode_data_packet_user(&wire_lossy),
            Some(b"hello".to_vec())
        );

        // Negative int32 target is 5-byte zero-extended, not 10-byte sign-extended
        let trickle_neg = enc_signal_request_trickle(b"{}", -1, true);
        assert!(trickle_neg.len() < 16);

        let leave = enc_signal_request_leave();
        assert_eq!(leave, vec![0x42, 0x00]);

        let ping = enc_signal_request_ping(1700000000);
        assert!(!ping.is_empty());
    }
}
