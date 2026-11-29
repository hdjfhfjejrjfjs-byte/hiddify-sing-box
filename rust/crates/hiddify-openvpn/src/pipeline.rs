use crate::compression::DataFramingEngine;
use crate::data_codec::{AeadDataCodec, CbcDataCodec, StreamDataCodec};
use crate::mss_clamp;

pub const CODEC_KIND_AEAD: u8 = 1;
pub const CODEC_KIND_CBC: u8 = 2;
pub const CODEC_KIND_STREAM: u8 = 3;

pub const OPCODE_DATA_V1: u8 = 6;
pub const OPCODE_DATA_V2: u8 = 9;

pub const DECODE_STATUS_OK: u8 = 0;
pub const DECODE_STATUS_INCOMPLETE: u8 = 1;
pub const DECODE_STATUS_DECODE_ERR: u8 = 2;
pub const DECODE_STATUS_FRAMING_ERR: u8 = 3;

pub struct EncodedPacketEntry {
    pub raw_wire: Vec<u8>,
    pub packet_id: u32,
    pub aead_block_bytes: u32,
}

pub struct DecodedPacketEntry {
    pub status: u8,
    pub packet_id: u32,
    pub payload_or_err: Vec<u8>,
}

/// Encodes a batch of already-framed data payloads with the specified codec and
/// prepends the OpenVPN DataV1 (1 byte) or DataV2 (4 bytes) header in one pass.
///
/// # Safety
/// `codec_handle` must be a valid pointer to the codec type indicated by `codec_kind`.
pub unsafe fn encode_batch(
    codec_kind: u8,
    codec_handle: usize,
    opcode: u8,
    key_id: u8,
    aad_prefix: &[u8],
    packet_ids: &[u32],
    payloads: &[&[u8]],
) -> Result<Vec<EncodedPacketEntry>, String> {
    if codec_handle == 0 {
        return Err("nil data codec handle".to_string());
    }
    if packet_ids.len() != payloads.len() {
        return Err("packet id count mismatch".to_string());
    }

    let hdr_byte = ((opcode & 0x1f) << 3) | (key_id & 0x07);
    let is_v2 = opcode == OPCODE_DATA_V2;
    let mut out = Vec::with_capacity(payloads.len());

    for (i, payload) in payloads.iter().enumerate() {
        let packet_id = packet_ids[i];
        let encoded = match codec_kind {
            CODEC_KIND_AEAD => {
                (*(codec_handle as *const AeadDataCodec)).encode(packet_id, aad_prefix, payload)?
            }
            CODEC_KIND_CBC => (*(codec_handle as *const CbcDataCodec)).encode(packet_id, payload)?,
            CODEC_KIND_STREAM => {
                (*(codec_handle as *const StreamDataCodec)).encode(packet_id, payload)?
            }
            _ => return Err("unknown data codec kind".to_string()),
        };

        let aead_block_bytes = (encoded.len() + aad_prefix.len()) as u32;
        let wire_hdr_len = if is_v2 { aad_prefix.len() } else { 1 };
        let mut raw_wire = Vec::with_capacity(wire_hdr_len + encoded.len());
        if is_v2 {
            raw_wire.extend_from_slice(aad_prefix);
        } else {
            raw_wire.push(hdr_byte);
        }
        raw_wire.extend_from_slice(&encoded);

        out.push(EncodedPacketEntry {
            raw_wire,
            packet_id,
            aead_block_bytes,
        });
    }
    Ok(out)
}

/// Decodes a batch of incoming OpenVPN data payloads through codec decryption,
/// optional framing/decompression/reassembly, and optional MSS clamping in one pass.
///
/// # Safety
/// `codec_handle` must be a valid mutable pointer for `codec_kind`, and `framing_handle`
/// (if non-zero) must be a valid mutable pointer to `DataFramingEngine`.
pub unsafe fn decode_batch(
    codec_kind: u8,
    codec_handle: usize,
    framing_handle: usize,
    mss_clamp_size: u16,
    now_ns: i64,
    stop_on_decode_err: bool,
    inputs: &[(&[u8], &[u8])],
) -> Vec<DecodedPacketEntry> {
    let mut out = Vec::with_capacity(inputs.len());
    if codec_handle == 0 {
        return out;
    }

    for &(aad_prefix, payload) in inputs {
        let dec_res = match codec_kind {
            CODEC_KIND_AEAD => {
                (*(codec_handle as *mut AeadDataCodec)).decode(aad_prefix, payload, now_ns)
            }
            CODEC_KIND_CBC => (*(codec_handle as *mut CbcDataCodec)).decode(payload, now_ns),
            CODEC_KIND_STREAM => (*(codec_handle as *mut StreamDataCodec)).decode(payload, now_ns),
            _ => Err("unknown data codec kind".to_string()),
        };

        let (packet_id, mut plain) = match dec_res {
            Ok(v) => v,
            Err(e) => {
                out.push(DecodedPacketEntry {
                    status: DECODE_STATUS_DECODE_ERR,
                    packet_id: 0,
                    payload_or_err: e.into_bytes(),
                });
                if stop_on_decode_err {
                    break;
                }
                continue;
            }
        };

        if framing_handle != 0 {
            match (*(framing_handle as *mut DataFramingEngine)).decode(&plain, now_ns) {
                Ok(Some(unframed)) => {
                    plain = unframed;
                }
                Ok(None) => {
                    out.push(DecodedPacketEntry {
                        status: DECODE_STATUS_INCOMPLETE,
                        packet_id,
                        payload_or_err: Vec::new(),
                    });
                    continue;
                }
                Err(e) => {
                    out.push(DecodedPacketEntry {
                        status: DECODE_STATUS_FRAMING_ERR,
                        packet_id,
                        payload_or_err: e.into_bytes(),
                    });
                    continue;
                }
            }
        }

        if mss_clamp_size > 0 && !plain.is_empty() {
            let _ = mss_clamp::apply_in_place(&mut plain, mss_clamp_size);
        }

        out.push(DecodedPacketEntry {
            status: DECODE_STATUS_OK,
            packet_id,
            payload_or_err: plain,
        });
    }

    out
}

/// Packs encoded batch entries into `[u32 count]([u32 wire_len][u32 packet_id][u32 aead_block_bytes][wire_bytes])...`.
pub fn pack_encoded_batch(entries: &[EncodedPacketEntry]) -> Vec<u8> {
    let mut total = 4usize;
    for e in entries {
        total += 12 + e.raw_wire.len();
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for e in entries {
        out.extend_from_slice(&(e.raw_wire.len() as u32).to_le_bytes());
        out.extend_from_slice(&e.packet_id.to_le_bytes());
        out.extend_from_slice(&e.aead_block_bytes.to_le_bytes());
        out.extend_from_slice(&e.raw_wire);
    }
    out
}

/// Packs decoded batch entries into `[u32 count]([u8 status][u32 packet_id][u32 payload_len][bytes])...`.
pub fn pack_decoded_batch(entries: &[DecodedPacketEntry]) -> Vec<u8> {
    let mut total = 4usize;
    for e in entries {
        total += 9 + e.payload_or_err.len();
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for e in entries {
        out.push(e.status);
        out.extend_from_slice(&e.packet_id.to_le_bytes());
        out.extend_from_slice(&(e.payload_or_err.len() as u32).to_le_bytes());
        out.extend_from_slice(&e.payload_or_err);
    }
    out
}
