use std::collections::HashMap;

pub const FRAG_TYPE_WHOLE: u32 = 0;
pub const FRAG_TYPE_PARTIAL: u32 = 1;
pub const FRAG_TYPE_LAST: u32 = 2;

const FRAG_TYPE_MASK: u32 = 0x0000_0003;
const FRAG_TYPE_SHIFT: u32 = 0;
const FRAG_SEQ_MASK: u32 = 0x0000_00ff;
const FRAG_SEQ_SHIFT: u32 = 2;
const FRAG_ID_MASK: u32 = 0x0000_001f;
const FRAG_ID_SHIFT: u32 = 10;
const FRAG_SIZE_MASK: u32 = 0x0000_3fff;
const FRAG_SIZE_SHIFT: u32 = 15;
const FRAG_SIZE_ROUND_SHIFT: u32 = 2;
const FRAG_MAX_PARTS: usize = 32;
const FRAG_RECEIVE_WINDOW: i32 = 25;

pub const DEFAULT_REASSEMBLY_TIMEOUT_NS: i64 = 30 * 1_000_000_000;
pub const DEFAULT_REASSEMBLY_MAX_BYTES: usize = 4 << 20;
pub const DEFAULT_REASSEMBLY_MAX_PACKET_BYTES: usize = (1 << 16) - 1;

struct IncomingFragmentBuffer {
    max_size: usize,
    last_id: i32,
    parts: HashMap<usize, Vec<u8>>,
    bytes: usize,
    updated_ns: i64,
}

pub struct FragmentEngine {
    outgoing_sequence: u32,
    incoming_by_seq: HashMap<u32, IncomingFragmentBuffer>,
    incoming_bytes: usize,
    incoming_sequence: u32,
    incoming_sequence_set: bool,
    reassembly_timeout_ns: i64,
    reassembly_max_bytes: usize,
    reassembly_max_packet_bytes: usize,
}

impl FragmentEngine {
    pub fn new(
        initial_outgoing_seq: u32,
        timeout_ns: i64,
        max_bytes: usize,
        max_packet_bytes: usize,
    ) -> Self {
        Self {
            outgoing_sequence: initial_outgoing_seq & FRAG_SEQ_MASK,
            incoming_by_seq: HashMap::new(),
            incoming_bytes: 0,
            incoming_sequence: 0,
            incoming_sequence_set: false,
            reassembly_timeout_ns: if timeout_ns > 0 {
                timeout_ns
            } else {
                DEFAULT_REASSEMBLY_TIMEOUT_NS
            },
            reassembly_max_bytes: if max_bytes > 0 {
                max_bytes
            } else {
                DEFAULT_REASSEMBLY_MAX_BYTES
            },
            reassembly_max_packet_bytes: if max_packet_bytes > 0 {
                max_packet_bytes
            } else {
                DEFAULT_REASSEMBLY_MAX_PACKET_BYTES
            },
        }
    }

    pub fn set_limits(&mut self, timeout_ns: i64, max_bytes: usize, max_packet_bytes: usize) {
        if timeout_ns > 0 {
            self.reassembly_timeout_ns = timeout_ns;
        }
        if max_bytes > 0 {
            self.reassembly_max_bytes = max_bytes;
        }
        if max_packet_bytes > 0 {
            self.reassembly_max_packet_bytes = max_packet_bytes;
        }
    }

    pub fn encode_fragments(
        &mut self,
        payload: &[u8],
        fragment_size: i32,
    ) -> Result<Vec<Vec<u8>>, String> {
        let aligned = fragment_size & !((1 << FRAG_SIZE_ROUND_SHIFT) - 1);
        if aligned <= 0 {
            return Err("fragment packet size is too small for data channel overhead".to_string());
        }
        let frag_size = aligned as usize;
        if payload.len() <= frag_size {
            return Ok(vec![prepend_fragment_header(
                payload,
                FRAG_TYPE_WHOLE,
                0,
                0,
                0,
            )]);
        }

        let seq_id = self.outgoing_sequence;
        self.outgoing_sequence = (self.outgoing_sequence + 1) & FRAG_SEQ_MASK;

        let mut fragments = Vec::new();
        let mut offset = 0usize;
        let mut frag_id = 0usize;
        while offset < payload.len() {
            if frag_id >= FRAG_MAX_PARTS {
                return Err("too many fragments".to_string());
            }
            let chunk = frag_size.min(payload.len() - offset);
            let is_last = offset + chunk >= payload.len();
            let (ftype, max_frag_size) = if is_last {
                (FRAG_TYPE_LAST, (frag_size >> FRAG_SIZE_ROUND_SHIFT) as u32)
            } else {
                (FRAG_TYPE_PARTIAL, 0)
            };
            fragments.push(prepend_fragment_header(
                &payload[offset..offset + chunk],
                ftype,
                seq_id,
                frag_id as u32,
                max_frag_size,
            ));
            offset += chunk;
            frag_id += 1;
        }
        Ok(fragments)
    }

    pub fn decode_fragment(
        &mut self,
        payload: &[u8],
        now_ns: i64,
    ) -> Result<Option<Vec<u8>>, String> {
        if payload.len() < 4 {
            return Err("fragment header not found".to_string());
        }
        let flags = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
        let ftype = (flags >> FRAG_TYPE_SHIFT) & FRAG_TYPE_MASK;
        let body = &payload[4..];

        match ftype {
            FRAG_TYPE_WHOLE => {
                if ((flags >> FRAG_SEQ_SHIFT) & FRAG_SEQ_MASK) != 0
                    || ((flags >> FRAG_ID_SHIFT) & FRAG_ID_MASK) != 0
                {
                    return Err("spurious fragment header flags".to_string());
                }
                Ok(Some(body.to_vec()))
            }
            FRAG_TYPE_PARTIAL | FRAG_TYPE_LAST => {
                let seq_id = (flags >> FRAG_SEQ_SHIFT) & FRAG_SEQ_MASK;
                let frag_id = ((flags >> FRAG_ID_SHIFT) & FRAG_ID_MASK) as usize;
                let max_frag_size = (((flags >> FRAG_SIZE_SHIFT) & FRAG_SIZE_MASK)
                    << FRAG_SIZE_ROUND_SHIFT) as usize;
                self.store_incoming(seq_id, frag_id, max_frag_size, ftype == FRAG_TYPE_LAST, body, now_ns)
            }
            _ => Err("unknown fragment type".to_string()),
        }
    }

    fn store_incoming(
        &mut self,
        seq_id: u32,
        frag_id: usize,
        max_frag_size: usize,
        last: bool,
        payload: &[u8],
        now_ns: i64,
    ) -> Result<Option<Vec<u8>>, String> {
        self.expire_incoming(now_ns);
        if payload.len() > self.reassembly_max_packet_bytes {
            return Err("fragment exceeds maximum reassembled packet size".to_string());
        }
        self.advance_window(seq_id);

        let expected_size = if max_frag_size > 0 {
            max_frag_size
        } else {
            payload.len()
        };
        if let Some(existing) = self.incoming_by_seq.get(&seq_id) {
            if existing.max_size != expected_size {
                self.delete_buffer(seq_id);
            }
        }
        if !self.incoming_by_seq.contains_key(&seq_id) {
            self.incoming_by_seq.insert(
                seq_id,
                IncomingFragmentBuffer {
                    max_size: expected_size,
                    last_id: -1,
                    parts: HashMap::new(),
                    bytes: 0,
                    updated_ns: now_ns,
                },
            );
        }

        let prev_len = self
            .incoming_by_seq
            .get(&seq_id)
            .and_then(|b| b.parts.get(&frag_id))
            .map(|p| p.len())
            .unwrap_or(0);
        let add_bytes = payload.len() as isize - prev_len as isize;
        let cur_buf_bytes = self.incoming_by_seq[&seq_id].bytes;
        if (cur_buf_bytes as isize + add_bytes) > self.reassembly_max_packet_bytes as isize {
            self.delete_buffer(seq_id);
            return Err("fragmented packet exceeds maximum IP packet size".to_string());
        }

        while (self.incoming_bytes as isize + add_bytes) > self.reassembly_max_bytes as isize {
            let Some(oldest) = self.oldest_sequence(seq_id) else {
                self.delete_buffer(seq_id);
                return Err("fragment reassembly memory limit exceeded".to_string());
            };
            self.delete_buffer(oldest);
        }

        let buf = self.incoming_by_seq.get_mut(&seq_id).unwrap();
        if max_frag_size > 0 {
            buf.max_size = max_frag_size;
        } else if buf.max_size == 0 {
            buf.max_size = payload.len();
        }
        buf.parts.insert(frag_id, payload.to_vec());
        buf.bytes = (buf.bytes as isize + add_bytes).max(0) as usize;
        buf.updated_ns = now_ns;
        self.incoming_bytes = (self.incoming_bytes as isize + add_bytes).max(0) as usize;
        if last {
            buf.last_id = frag_id as i32;
        }
        if buf.last_id < 0 {
            return Ok(None);
        }

        let last_id = buf.last_id as usize;
        let mut total_len = 0usize;
        for id in 0..=last_id {
            let Some(part) = buf.parts.get(&id) else {
                return Ok(None);
            };
            total_len += part.len();
        }

        let mut reassembled = Vec::with_capacity(total_len);
        for id in 0..=last_id {
            reassembled.extend_from_slice(&buf.parts[&id]);
        }
        self.delete_buffer(seq_id);
        Ok(Some(reassembled))
    }

    fn advance_window(&mut self, seq_id: u32) {
        if !self.incoming_sequence_set {
            self.incoming_sequence = seq_id;
            self.incoming_sequence_set = true;
            return;
        }
        let diff = seq_difference(seq_id as i32, self.incoming_sequence as i32);
        if diff >= FRAG_RECEIVE_WINDOW || diff <= -FRAG_RECEIVE_WINDOW {
            self.incoming_by_seq.clear();
            self.incoming_bytes = 0;
            self.incoming_sequence = seq_id;
            return;
        }
        if diff <= 0 {
            return;
        }
        self.incoming_sequence = seq_id;
        let stale: Vec<u32> = self
            .incoming_by_seq
            .keys()
            .copied()
            .filter(|&k| {
                let d = seq_difference(k as i32, self.incoming_sequence as i32);
                d <= -FRAG_RECEIVE_WINDOW || d > 0
            })
            .collect();
        for k in stale {
            self.delete_buffer(k);
        }
    }

    fn expire_incoming(&mut self, now_ns: i64) {
        let timeout = self.reassembly_timeout_ns;
        let expired: Vec<u32> = self
            .incoming_by_seq
            .iter()
            .filter(|(_, b)| b.updated_ns == 0 || now_ns - b.updated_ns >= timeout)
            .map(|(&k, _)| k)
            .collect();
        for k in expired {
            self.delete_buffer(k);
        }
    }

    fn oldest_sequence(&self, exclude: u32) -> Option<u32> {
        let mut best: Option<(u32, i64)> = None;
        for (&seq, b) in &self.incoming_by_seq {
            if seq == exclude {
                continue;
            }
            if best.map_or(true, |(_, ts)| b.updated_ns < ts) {
                best = Some((seq, b.updated_ns));
            }
        }
        best.map(|(s, _)| s)
    }

    fn delete_buffer(&mut self, seq_id: u32) {
        if let Some(b) = self.incoming_by_seq.remove(&seq_id) {
            self.incoming_bytes = self.incoming_bytes.saturating_sub(b.bytes);
        }
    }
}

fn prepend_fragment_header(
    payload: &[u8],
    frag_type: u32,
    seq_id: u32,
    frag_id: u32,
    max_frag_size: u32,
) -> Vec<u8> {
    let mut flags = (frag_type & FRAG_TYPE_MASK) << FRAG_TYPE_SHIFT;
    flags |= (seq_id & FRAG_SEQ_MASK) << FRAG_SEQ_SHIFT;
    flags |= (frag_id & FRAG_ID_MASK) << FRAG_ID_SHIFT;
    if frag_type == FRAG_TYPE_LAST {
        flags |= (max_frag_size & FRAG_SIZE_MASK) << FRAG_SIZE_SHIFT;
    }
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn seq_difference(seq_id: i32, ref_seq: i32) -> i32 {
    let direct = seq_id - ref_seq;
    if direct == 0 {
        return 0;
    }
    let wrapped = if seq_id > ref_seq {
        direct - (FRAG_SEQ_MASK as i32 + 1)
    } else {
        direct + (FRAG_SEQ_MASK as i32 + 1)
    };
    if direct < 0 {
        if -direct <= wrapped {
            direct
        } else {
            wrapped
        }
    } else if direct <= -wrapped {
        direct
    } else {
        wrapped
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragment_encode_decode_ooo_roundtrip() {
        let mut enc = FragmentEngine::new(254, 0, 0, 0);
        let mut dec = FragmentEngine::new(0, 0, 0, 0);
        let payload: Vec<u8> = (0..1200).map(|i| (i % 251) as u8).collect();
        let frags = enc.encode_fragments(&payload, 300).unwrap();
        assert_eq!(frags.len(), 4);
        let now = 1_000_000_000_000i64;
        // Deliver out of order: last, 0, 2, 1
        assert!(dec.decode_fragment(&frags[3], now).unwrap().is_none());
        assert!(dec.decode_fragment(&frags[0], now).unwrap().is_none());
        assert!(dec.decode_fragment(&frags[2], now).unwrap().is_none());
        let out = dec.decode_fragment(&frags[1], now).unwrap().unwrap();
        assert_eq!(out, payload);
    }
}
