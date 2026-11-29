pub const OPCODE_CONTROL_HARD_RESET_CLIENT_V1: u8 = 1;
pub const OPCODE_CONTROL_HARD_RESET_SERVER_V1: u8 = 2;
pub const OPCODE_CONTROL_SOFT_RESET_V1: u8 = 3;
pub const OPCODE_CONTROL_V1: u8 = 4;
pub const OPCODE_ACK_V1: u8 = 5;
pub const OPCODE_DATA_V1: u8 = 6;
pub const OPCODE_CONTROL_HARD_RESET_CLIENT_V2: u8 = 7;
pub const OPCODE_CONTROL_HARD_RESET_SERVER_V2: u8 = 8;
pub const OPCODE_DATA_V2: u8 = 9;
pub const OPCODE_CONTROL_HARD_RESET_CLIENT_V3: u8 = 10;
pub const OPCODE_CONTROL_WKC_V1: u8 = 11;

#[inline]
pub fn opcode_is_control(op: u8) -> bool {
    matches!(
        op,
        OPCODE_CONTROL_HARD_RESET_CLIENT_V1
            | OPCODE_CONTROL_HARD_RESET_SERVER_V1
            | OPCODE_CONTROL_SOFT_RESET_V1
            | OPCODE_CONTROL_V1
            | OPCODE_CONTROL_HARD_RESET_CLIENT_V2
            | OPCODE_CONTROL_HARD_RESET_SERVER_V2
            | OPCODE_CONTROL_HARD_RESET_CLIENT_V3
            | OPCODE_CONTROL_WKC_V1
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPacket {
    pub opcode: u8,
    pub key_id: u8,
    pub peer_id: [u8; 3],
    pub local_session_id: [u8; 8],
    pub ack_ids: Vec<u32>,
    pub remote_session_id: [u8; 8],
    pub packet_id: u32,
    pub payload_offset: usize,
    pub payload_len: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum PacketError {
    TooShort = 1,
    Parse = 2,
    Serialize = 3,
}

pub fn parse_packet(raw: &[u8]) -> Result<ParsedPacket, (PacketError, &'static str)> {
    if raw.is_empty() {
        return Err((PacketError::TooShort, "packet too short"));
    }
    let opcode = raw[0] >> 3;
    let key_id = raw[0] & 0x07;
    let mut off = 1usize;

    let mut pkt = ParsedPacket {
        opcode,
        key_id,
        peer_id: [0u8; 3],
        local_session_id: [0u8; 8],
        ack_ids: Vec::new(),
        remote_session_id: [0u8; 8],
        packet_id: 0,
        payload_offset: 0,
        payload_len: 0,
    };

    if opcode == OPCODE_DATA_V2 {
        if raw.len() < off + 3 {
            return Err((PacketError::TooShort, "packet too short"));
        }
        pkt.peer_id.copy_from_slice(&raw[off..off + 3]);
        off += 3;
    }

    if opcode_is_control(opcode) || opcode == OPCODE_ACK_V1 {
        if raw.len() < off + 9 {
            return Err((PacketError::TooShort, "packet too short"));
        }
        pkt.local_session_id.copy_from_slice(&raw[off..off + 8]);
        off += 8;
        let ack_count = raw[off] as usize;
        off += 1;
        if raw.len() < off + ack_count * 4 {
            return Err((PacketError::Parse, "read acknowledgment id: EOF"));
        }
        pkt.ack_ids.reserve(ack_count);
        for _ in 0..ack_count {
            pkt.ack_ids.push(u32::from_be_bytes([
                raw[off],
                raw[off + 1],
                raw[off + 2],
                raw[off + 3],
            ]));
            off += 4;
        }
        if ack_count > 0 {
            if raw.len() < off + 8 {
                return Err((PacketError::Parse, "read remote session id: EOF"));
            }
            pkt.remote_session_id.copy_from_slice(&raw[off..off + 8]);
            off += 8;
        }
        if opcode != OPCODE_ACK_V1 {
            if raw.len() < off + 4 {
                return Err((PacketError::Parse, "read packet id: EOF"));
            }
            pkt.packet_id = u32::from_be_bytes([
                raw[off],
                raw[off + 1],
                raw[off + 2],
                raw[off + 3],
            ]);
            off += 4;
        }
    }

    pkt.payload_offset = off;
    pkt.payload_len = raw.len() - off;
    Ok(pkt)
}

pub fn serialize_packet(
    opcode: u8,
    key_id: u8,
    peer_id: &[u8; 3],
    local_sid: &[u8; 8],
    ack_ids: &[u32],
    remote_sid: &[u8; 8],
    packet_id: u32,
    payload: &[u8],
) -> Result<Vec<u8>, (PacketError, &'static str)> {
    let mut out = Vec::with_capacity(32 + ack_ids.len() * 4 + payload.len());
    out.push((opcode << 3) | (key_id & 0x07));

    if opcode == OPCODE_DATA_V2 {
        out.extend_from_slice(peer_id);
        out.extend_from_slice(payload);
        return Ok(out);
    }

    if opcode_is_control(opcode) || opcode == OPCODE_ACK_V1 {
        out.extend_from_slice(local_sid);
        if ack_ids.len() > u8::MAX as usize {
            return Err((PacketError::Serialize, "too many acknowledgments"));
        }
        out.push(ack_ids.len() as u8);
        for &aid in ack_ids {
            out.extend_from_slice(&aid.to_be_bytes());
        }
        if !ack_ids.is_empty() {
            out.extend_from_slice(remote_sid);
        }
        if opcode != OPCODE_ACK_V1 {
            out.extend_from_slice(&packet_id.to_be_bytes());
        }
        out.extend_from_slice(payload);
        return Ok(out);
    }

    out.extend_from_slice(payload);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_roundtrip() {
        let raw = serialize_packet(
            OPCODE_CONTROL_V1,
            3,
            &[0, 0, 0],
            &[1, 2, 3, 4, 5, 6, 7, 8],
            &[10, 11],
            &[8, 7, 6, 5, 4, 3, 2, 1],
            42,
            b"tls-data",
        )
        .unwrap();
        let parsed = parse_packet(&raw).unwrap();
        assert_eq!(parsed.opcode, OPCODE_CONTROL_V1);
        assert_eq!(parsed.key_id, 3);
        assert_eq!(parsed.ack_ids, vec![10, 11]);
        assert_eq!(parsed.packet_id, 42);
        assert_eq!(
            &raw[parsed.payload_offset..parsed.payload_offset + parsed.payload_len],
            b"tls-data"
        );
    }
}
