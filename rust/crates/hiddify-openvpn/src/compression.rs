use crate::fragment::FragmentEngine;
use crate::lzo::{compress_lzo_block, decompress_lzo_block};

pub const OPENVPN_LZO_COMPRESS_BYTE: u8 = 0x66;
pub const OPENVPN_LZ4_COMPRESS_BYTE: u8 = 0x69;
pub const OPENVPN_NO_COMPRESS_BYTE: u8 = 0xfa;
pub const OPENVPN_NO_COMPRESS_BYTE_SWAP: u8 = 0xfb;

pub const OPENVPN_COMPRESS_V2_INDICATOR_BYTE: u8 = 0x50;
pub const OPENVPN_COMPRESS_V2_SUBTYPE_NONE: u8 = 0x00;
pub const OPENVPN_COMPRESS_V2_SUBTYPE_LZ4: u8 = 0x01;

pub const OPENVPN_LZO_MAX_DECOMPRESSED_SIZE: usize = 1 << 16;
pub const OPENVPN_LZ4_MAX_DECOMPRESSED_SIZE: usize = 1 << 16;
pub const OPENVPN_COMPRESSION_THRESHOLD: usize = 100;

pub const OPENVPN_LZO_ADAPTIVE_SAMPLE_DURATION_NS: i64 = 2_000_000_000;
pub const OPENVPN_LZO_ADAPTIVE_OFF_DURATION_NS: i64 = 60_000_000_000;
pub const OPENVPN_LZO_ADAPTIVE_MINIMUM_BYTES: usize = 1000;
pub const OPENVPN_LZO_ADAPTIVE_SAVE_PERCENT: usize = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CompressionAlgorithm {
    None = 0,
    Stub = 1,
    Lzo = 2,
    Lz4 = 3,
    StubV2 = 4,
    Lz4V2 = 5,
}

impl CompressionAlgorithm {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Stub,
            2 => Self::Lzo,
            3 => Self::Lz4,
            4 => Self::StubV2,
            5 => Self::Lz4V2,
            _ => Self::None,
        }
    }
}

#[derive(Default, Clone, Debug)]
pub struct LzoAdaptiveState {
    pub disabled: bool,
    pub next_ns: i64,
    pub has_next: bool,
    pub total_bytes: usize,
    pub compressed_bytes: usize,
}

impl LzoAdaptiveState {
    pub fn compression_enabled(&mut self, adaptive: bool, now_ns: i64) -> bool {
        if !adaptive {
            return true;
        }
        if !self.has_next || now_ns >= self.next_ns {
            if self.disabled {
                self.disabled = false;
                self.next_ns = now_ns.saturating_add(OPENVPN_LZO_ADAPTIVE_SAMPLE_DURATION_NS);
            } else if self.total_bytes > OPENVPN_LZO_ADAPTIVE_MINIMUM_BYTES
                && self.total_bytes.saturating_sub(self.compressed_bytes)
                    < self.total_bytes / (100 / OPENVPN_LZO_ADAPTIVE_SAVE_PERCENT)
            {
                self.disabled = true;
                self.next_ns = now_ns.saturating_add(OPENVPN_LZO_ADAPTIVE_OFF_DURATION_NS);
            } else {
                self.next_ns = now_ns.saturating_add(OPENVPN_LZO_ADAPTIVE_SAMPLE_DURATION_NS);
            }
            self.has_next = true;
            self.total_bytes = 0;
            self.compressed_bytes = 0;
        }
        !self.disabled
    }

    pub fn record(&mut self, total_bytes: usize, compressed_bytes: usize) {
        self.total_bytes = self.total_bytes.saturating_add(total_bytes);
        self.compressed_bytes = self.compressed_bytes.saturating_add(compressed_bytes);
    }
}

pub fn encode_lzo_frame(
    payload: &[u8],
    compress_outbound: bool,
    adaptive: bool,
    state: &mut LzoAdaptiveState,
    now_ns: i64,
) -> Vec<u8> {
    if !compress_outbound
        || payload.len() < OPENVPN_COMPRESSION_THRESHOLD
        || !state.compression_enabled(adaptive, now_ns)
    {
        let mut out = Vec::with_capacity(1 + payload.len());
        out.push(OPENVPN_NO_COMPRESS_BYTE);
        out.extend_from_slice(payload);
        return out;
    }
    let compressed = compress_lzo_block(payload);
    if adaptive {
        state.record(payload.len(), compressed.len());
    }
    if compressed.len() >= payload.len() {
        let mut out = Vec::with_capacity(1 + payload.len());
        out.push(OPENVPN_NO_COMPRESS_BYTE);
        out.extend_from_slice(payload);
        return out;
    }
    let mut out = Vec::with_capacity(1 + compressed.len());
    out.push(OPENVPN_LZO_COMPRESS_BYTE);
    out.extend_from_slice(&compressed);
    out
}

pub fn decode_lzo_frame(framed: &[u8]) -> Result<Vec<u8>, String> {
    if framed.is_empty() {
        return Err("missing compression marker".to_string());
    }
    match framed[0] {
        OPENVPN_NO_COMPRESS_BYTE => Ok(framed[1..].to_vec()),
        OPENVPN_LZO_COMPRESS_BYTE => decompress_lzo_block(&framed[1..], OPENVPN_LZO_MAX_DECOMPRESSED_SIZE),
        _ => Err("invalid lzo compression marker".to_string()),
    }
}

pub fn decode_lz4_v1_frame(framed: &[u8]) -> Result<Vec<u8>, String> {
    if framed.is_empty() {
        return Err("missing compression marker".to_string());
    }
    match framed[0] {
        OPENVPN_NO_COMPRESS_BYTE_SWAP => Ok(unswap_v1_frame_head(framed)),
        OPENVPN_LZ4_COMPRESS_BYTE => decompress_lz4_v1_frame(framed),
        _ => Err("invalid lz4 compression marker".to_string()),
    }
}

pub fn escape_v2_stub_compression(payload: &[u8]) -> Vec<u8> {
    if payload.is_empty() || payload[0] != OPENVPN_COMPRESS_V2_INDICATOR_BYTE {
        return payload.to_vec();
    }
    let mut out = Vec::with_capacity(2 + payload.len());
    out.push(OPENVPN_COMPRESS_V2_INDICATOR_BYTE);
    out.push(OPENVPN_COMPRESS_V2_SUBTYPE_NONE);
    out.extend_from_slice(payload);
    out
}

pub fn unwrap_v2_compression(payload: &[u8], allow_lz4_v2: bool) -> Result<Vec<u8>, String> {
    if payload.is_empty() || payload[0] != OPENVPN_COMPRESS_V2_INDICATOR_BYTE {
        return Ok(payload.to_vec());
    }
    if payload.len() < 2 {
        return Err("truncated v2 compression header".to_string());
    }
    match payload[1] {
        OPENVPN_COMPRESS_V2_SUBTYPE_NONE => Ok(payload[2..].to_vec()),
        OPENVPN_COMPRESS_V2_SUBTYPE_LZ4 => {
            if !allow_lz4_v2 {
                return Err("compressed lz4 v2 payload is not supported".to_string());
            }
            decompress_lz4_block(&payload[2..])
        }
        _ => Err("invalid v2 compression sub-type".to_string()),
    }
}

pub fn apply_stub_compression_frame(payload: &[u8], swap: bool) -> Vec<u8> {
    if !swap {
        let mut out = Vec::with_capacity(1 + payload.len());
        out.push(OPENVPN_NO_COMPRESS_BYTE);
        out.extend_from_slice(payload);
        return out;
    }
    if payload.is_empty() {
        return vec![OPENVPN_NO_COMPRESS_BYTE_SWAP];
    }
    let mut out = Vec::with_capacity(payload.len() + 1);
    out.push(OPENVPN_NO_COMPRESS_BYTE_SWAP);
    out.extend_from_slice(&payload[1..]);
    out.push(payload[0]);
    out
}

pub fn unframe_stub_compression(framed: &[u8], swap: bool) -> Result<Vec<u8>, String> {
    if framed.is_empty() {
        return Err("missing compression marker".to_string());
    }
    if !swap {
        if framed[0] != OPENVPN_NO_COMPRESS_BYTE {
            return Err("invalid compression stub marker".to_string());
        }
        return Ok(framed[1..].to_vec());
    }
    if framed[0] != OPENVPN_NO_COMPRESS_BYTE_SWAP {
        return Err("invalid compression stub marker".to_string());
    }
    Ok(unswap_v1_frame_head(framed))
}

pub fn unswap_v1_frame_head(framed: &[u8]) -> Vec<u8> {
    if framed.len() <= 1 {
        return Vec::new();
    }
    let payload_len = framed.len() - 1;
    let mut out = vec![0u8; payload_len];
    out[1..].copy_from_slice(&framed[1..payload_len]);
    out[0] = framed[payload_len];
    out
}

pub fn decompress_lz4_v1_frame(framed: &[u8]) -> Result<Vec<u8>, String> {
    if framed.len() < 2 {
        return Err("truncated lz4 v1 payload".to_string());
    }
    let block_len = framed.len() - 1;
    let mut block = vec![0u8; block_len];
    block[1..].copy_from_slice(&framed[1..block_len]);
    block[0] = framed[block_len];
    decompress_lz4_block(&block)
}

pub fn decompress_lz4_block(block: &[u8]) -> Result<Vec<u8>, String> {
    if block.is_empty() {
        return Err("empty lz4 block".to_string());
    }
    let out = lz4_flex::block::decompress(block, OPENVPN_LZ4_MAX_DECOMPRESSED_SIZE)
        .map_err(|_| "lz4 block decompression failed".to_string())?;
    if out.is_empty() {
        return Err("lz4 block decompression produced empty output".to_string());
    }
    Ok(out)
}

pub struct DataFramingEngine {
    pub algorithm: CompressionAlgorithm,
    pub swap: bool,
    pub adaptive: bool,
    pub compress_outbound: bool,
    pub fragment_size: i32,
    pub adaptive_state: LzoAdaptiveState,
    pub fragment_state: FragmentEngine,
}

impl DataFramingEngine {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        algorithm: CompressionAlgorithm,
        swap: bool,
        adaptive: bool,
        compress_outbound: bool,
        fragment_size: i32,
        initial_seq: u32,
        timeout_ns: i64,
        max_bytes: usize,
        max_packet_bytes: usize,
    ) -> Self {
        Self {
            algorithm,
            swap,
            adaptive,
            compress_outbound,
            fragment_size,
            adaptive_state: LzoAdaptiveState::default(),
            fragment_state: FragmentEngine::new(initial_seq, timeout_ns, max_bytes, max_packet_bytes),
        }
    }

    pub fn set_fragment_limits(&mut self, timeout_ns: i64, max_bytes: usize, max_packet_bytes: usize) {
        self.fragment_state
            .set_limits(timeout_ns, max_bytes, max_packet_bytes);
    }

    pub fn encode(&mut self, payload: &[u8], fragment_size: i32, now_ns: i64) -> Result<Vec<Vec<u8>>, String> {
        let framed = match self.algorithm {
            CompressionAlgorithm::None => payload.to_vec(),
            CompressionAlgorithm::Stub => apply_stub_compression_frame(payload, self.swap),
            CompressionAlgorithm::Lz4 => apply_stub_compression_frame(payload, true),
            CompressionAlgorithm::Lzo => encode_lzo_frame(
                payload,
                self.compress_outbound,
                self.adaptive,
                &mut self.adaptive_state,
                now_ns,
            ),
            CompressionAlgorithm::StubV2 | CompressionAlgorithm::Lz4V2 => {
                escape_v2_stub_compression(payload)
            }
        };
        if self.fragment_size <= 0 {
            return Ok(vec![framed]);
        }
        self.fragment_state.encode_fragments(&framed, fragment_size)
    }

    pub fn decode(&mut self, payload: &[u8], now_ns: i64) -> Result<Option<Vec<u8>>, String> {
        let framed = if self.fragment_size > 0 {
            match self.fragment_state.decode_fragment(payload, now_ns)? {
                Some(reassembled) => reassembled,
                None => return Ok(None),
            }
        } else {
            payload.to_vec()
        };
        let unframed = match self.algorithm {
            CompressionAlgorithm::None => framed,
            CompressionAlgorithm::Stub => unframe_stub_compression(&framed, self.swap)?,
            CompressionAlgorithm::Lzo => decode_lzo_frame(&framed)?,
            CompressionAlgorithm::Lz4 => decode_lz4_v1_frame(&framed)?,
            CompressionAlgorithm::StubV2 => unwrap_v2_compression(&framed, false)?,
            CompressionAlgorithm::Lz4V2 => unwrap_v2_compression(&framed, true)?,
        };
        Ok(Some(unframed))
    }
}
