use std::io::Read;
use std::ptr;
use std::slice;

use hiddify_sniff::{
    sniff_bittorrent, sniff_dns, sniff_dtls, sniff_http, sniff_ntp, sniff_quic, sniff_rdp,
    sniff_ssh, sniff_stream_dns, sniff_stun, sniff_tls, sniff_udp_tracker, sniff_utp, SniffOutcome,
};
use hiddify_srs::{
    build_srsm_image, read_ipset, read_prefix, read_string_slice, read_u16_slice, read_u8_slice,
    read_uvarint, srs_read_to_srsm, srs_validate_srsm, srs_write_from_srsm, write_ipset,
    write_prefix, write_string_slice, write_u16_slice, write_u8_slice, write_uvarint, MmapBlob,
    RawPrefix,
};
use hiddify_sudoku::crypto::{
    generate_master_key, recover_public_key, split_private_key, RecordSession, SimpleAeadSession,
};
use hiddify_sudoku::obfs::{
    generate_all_grids, new_table_pair, parse_ascii_mode, PackedStreamCodec, SudokuStreamCodec,
    Table as SudokuTable,
};
use std::sync::Arc;
use hiddify_tlsspoof::{
    apply_bsd_host_order_ipv4, encode_client_hello, encode_frame, encode_tcp_only,
    encode_tcp_segment, index_tls_server_name, parse_tcp_packet, parse_tls_tricks_range,
    random_padding_len, randomize_sni_case, Endpoint, FrameMode, SegmentParams,
};

pub mod vless_ffi;
pub use vless_ffi::*;
pub mod kcp_ffi;
pub use kcp_ffi::*;
pub mod edgescan_ffi;
pub use edgescan_ffi::*;
pub mod srs_ext_ffi;
pub use srs_ext_ffi::*;
pub mod vmess_ffi;
pub use vmess_ffi::*;
pub mod openvpn_ffi;
pub use openvpn_ffi::*;
pub mod sniff_ext_ffi;
pub use sniff_ext_ffi::*;
pub mod sudoku_ext_ffi;
pub use sudoku_ext_ffi::*;
pub mod net_ffi;
pub use net_ffi::*;
pub mod masterdns_ext_ffi;
pub use masterdns_ext_ffi::*;
pub mod wg_ffi;
pub use wg_ffi::*;
pub mod domain_ffi;
pub use domain_ffi::*;
pub mod livekit_xpad_ffi;
pub use livekit_xpad_ffi::*;
pub mod dns_tunnel_ffi;
pub use dns_tunnel_ffi::*;
pub mod soar_session_ffi;
pub use soar_session_ffi::*;
pub mod masterdns_arq_ffi;
pub use masterdns_arq_ffi::*;
pub mod tun_ffi;
pub use tun_ffi::*;
pub mod tun_tcp_ffi;
pub use tun_tcp_ffi::*;

#[repr(C)]
pub struct HiddifyBuf {
    pub ptr: *mut u8,
    pub len: usize,
}

impl HiddifyBuf {
    pub fn empty() -> Self {
        Self {
            ptr: ptr::null_mut(),
            len: 0,
        }
    }

    pub fn from_vec(v: Vec<u8>) -> Self {
        if v.is_empty() {
            return Self::empty();
        }
        let mut boxed = v.into_boxed_slice();
        let len = boxed.len();
        let ptr = boxed.as_mut_ptr();
        std::mem::forget(boxed);
        Self { ptr, len }
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_rs_buf_free(buf: HiddifyBuf) {
    if !buf.ptr.is_null() && buf.len > 0 {
        let slice_ptr = ptr::slice_from_raw_parts_mut(buf.ptr, buf.len);
        drop(Box::from_raw(slice_ptr));
    }
}

pub(crate) unsafe fn slice_from_raw<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if ptr.is_null() || len == 0 {
        &[]
    } else {
        slice::from_raw_parts(ptr, len)
    }
}

pub(crate) unsafe fn write_err(out_err: *mut HiddifyBuf, msg: String) -> i32 {
    if !out_err.is_null() {
        *out_err = HiddifyBuf::from_vec(msg.into_bytes());
    }
    -1
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CEndpoint {
    pub is_v6: u8,
    pub addr: [u8; 16],
    pub port: u16,
}

impl From<CEndpoint> for Endpoint {
    fn from(c: CEndpoint) -> Self {
        Self {
            is_v6: c.is_v6 != 0,
            addr: c.addr,
            port: c.port,
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tlsspoof_client_hello(
    sni_ptr: *const u8,
    sni_len: usize,
    out_buf: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let sni_bytes = slice_from_raw(sni_ptr, sni_len);
    let sni = match std::str::from_utf8(sni_bytes) {
        Ok(s) => s,
        Err(e) => return write_err(out_err, format!("invalid utf8 sni: {e}")),
    };
    match encode_client_hello(sni) {
        Ok(vec) => {
            *out_buf = HiddifyBuf::from_vec(vec);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tlsspoof_encode_segment(
    src: CEndpoint,
    dst: CEndpoint,
    seq_num: u32,
    ack_num: u32,
    invert_csum: u8,
    opts_ptr: *const u8,
    opts_len: usize,
    payload_ptr: *const u8,
    payload_len: usize,
    out_buf: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let params = SegmentParams {
        seq_num,
        ack_num,
        invert_csum: invert_csum != 0,
        options: slice_from_raw(opts_ptr, opts_len).to_vec(),
    };
    let payload = slice_from_raw(payload_ptr, payload_len);
    match encode_tcp_segment(src.into(), dst.into(), &params, payload) {
        Ok(vec) => {
            *out_buf = HiddifyBuf::from_vec(vec);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tlsspoof_encode_frame(
    mode: i32,
    src: CEndpoint,
    dst: CEndpoint,
    send_next: u32,
    recv_next: u32,
    timestamp: u32,
    opts_ptr: *const u8,
    opts_len: usize,
    payload_ptr: *const u8,
    payload_len: usize,
    bsd_host_order_v4: u8,
    out_buf: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let fm = match FrameMode::from_i32(mode) {
        Ok(m) => m,
        Err(e) => return write_err(out_err, e),
    };
    let opts = slice_from_raw(opts_ptr, opts_len);
    let payload = slice_from_raw(payload_ptr, payload_len);
    match encode_frame(
        fm,
        src.into(),
        dst.into(),
        send_next,
        recv_next,
        timestamp,
        opts,
        payload,
    ) {
        Ok(mut vec) => {
            if bsd_host_order_v4 != 0 && src.is_v6 == 0 {
                apply_bsd_host_order_ipv4(&mut vec);
            }
            *out_buf = HiddifyBuf::from_vec(vec);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tlsspoof_encode_tcp_only(
    mode: i32,
    src: CEndpoint,
    dst: CEndpoint,
    send_next: u32,
    recv_next: u32,
    timestamp: u32,
    payload_ptr: *const u8,
    payload_len: usize,
    out_buf: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let fm = match FrameMode::from_i32(mode) {
        Ok(m) => m,
        Err(e) => return write_err(out_err, e),
    };
    let payload = slice_from_raw(payload_ptr, payload_len);
    let vec = encode_tcp_only(fm, src.into(), dst.into(), send_next, recv_next, timestamp, payload);
    *out_buf = HiddifyBuf::from_vec(vec);
    0
}

#[repr(C)]
pub struct CParsedTcp {
    pub seq_num: u32,
    pub ack_num: u32,
    pub payload_len: usize,
    pub has_ts: u8,
    pub ts_val: u32,
    pub options: HiddifyBuf,
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tlsspoof_parse_tcp(
    pkt_ptr: *const u8,
    pkt_len: usize,
    is_v6: u8,
    out_parsed: *mut CParsedTcp,
) -> i32 {
    let pkt = slice_from_raw(pkt_ptr, pkt_len);
    match parse_tcp_packet(pkt, is_v6 != 0) {
        Some(p) => {
            *out_parsed = CParsedTcp {
                seq_num: p.seq_num,
                ack_num: p.ack_num,
                payload_len: p.payload_len,
                has_ts: if p.ts_val.is_some() { 1 } else { 0 },
                ts_val: p.ts_val.unwrap_or(0),
                options: HiddifyBuf::from_vec(p.options),
            };
            0
        }
        None => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tlsfragment_index_sni(
    ptr: *const u8,
    len: usize,
    out_index: *mut usize,
    out_length: *mut usize,
    out_ext_list_len_idx: *mut usize,
    out_sni: *mut HiddifyBuf,
) -> i32 {
    match index_tls_server_name(slice_from_raw(ptr, len)) {
        Some(span) => {
            *out_index = span.index;
            *out_length = span.length;
            *out_ext_list_len_idx = span.extensions_list_length_index;
            *out_sni = HiddifyBuf::from_vec(span.server_name);
            0
        }
        None => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tlstricks_parse_range(
    ptr: *const u8,
    len: usize,
    out_from: *mut i32,
    out_to: *mut i32,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let s = String::from_utf8_lossy(slice_from_raw(ptr, len));
    match parse_tls_tricks_range(&s) {
        Ok((f, t)) => {
            *out_from = f;
            *out_to = t;
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tlstricks_randomize_sni(
    ptr: *const u8,
    len: usize,
    out_buf: *mut HiddifyBuf,
) {
    let s = String::from_utf8_lossy(slice_from_raw(ptr, len));
    *out_buf = HiddifyBuf::from_vec(randomize_sni_case(&s).into_bytes());
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_tlstricks_padding_len(min_len: i32, max_len: i32) -> i32 {
    random_padding_len(min_len, max_len)
}

#[repr(C)]
pub struct CSniffResult {
    pub status: i32,
    pub protocol: HiddifyBuf,
    pub domain: HiddifyBuf,
    pub client: HiddifyBuf,
    pub context: HiddifyBuf,
    pub error: HiddifyBuf,
}

impl From<SniffOutcome> for CSniffResult {
    fn from(o: SniffOutcome) -> Self {
        Self {
            status: o.status as i32,
            protocol: HiddifyBuf::from_vec(o.protocol.into_bytes()),
            domain: HiddifyBuf::from_vec(o.domain.into_bytes()),
            client: HiddifyBuf::from_vec(o.client.into_bytes()),
            context: HiddifyBuf::from_vec(o.context),
            error: HiddifyBuf::from_vec(o.error.into_bytes()),
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_sniff_free(res: CSniffResult) {
    hiddify_rs_buf_free(res.protocol);
    hiddify_rs_buf_free(res.domain);
    hiddify_rs_buf_free(res.client);
    hiddify_rs_buf_free(res.context);
    hiddify_rs_buf_free(res.error);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_sniff_run(
    kind: i32,
    data_ptr: *const u8,
    data_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    out_res: *mut CSniffResult,
) {
    let data = slice_from_raw(data_ptr, data_len);
    let prev_ctx = slice_from_raw(ctx_ptr, ctx_len);
    let outcome = match kind {
        0 => sniff_tls(data),
        1 => sniff_http(data),
        2 => sniff_dns(data),
        3 => sniff_stream_dns(data),
        4 => sniff_dtls(data),
        5 => sniff_ssh(data),
        6 => sniff_rdp(data),
        7 => sniff_stun(data),
        8 => sniff_ntp(data),
        9 => sniff_bittorrent(data),
        10 => sniff_utp(data),
        11 => sniff_udp_tracker(data),
        12 => sniff_quic(data, prev_ctx),
        _ => SniffOutcome::err("unknown sniff kind"),
    };
    *out_res = CSniffResult::from(outcome);
}

pub type CReadCallback = unsafe extern "C" fn(ctx: usize, dst: *mut u8, len: usize) -> isize;

pub(crate) struct CbReader {
    pub(crate) ctx: usize,
    pub(crate) cb: CReadCallback,
}

impl Read for CbReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let n = unsafe { (self.cb)(self.ctx, buf.as_mut_ptr(), buf.len()) };
        if n < 0 {
            Err(std::io::Error::new(std::io::ErrorKind::Other, "read error"))
        } else {
            Ok(n as usize)
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_srs_read_to_srsm(
    raw_ptr: *const u8,
    raw_len: usize,
    out_srsm: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let raw = slice_from_raw(raw_ptr, raw_len);
    match srs_read_to_srsm(raw) {
        Ok(img) => {
            *out_srsm = HiddifyBuf::from_vec(img);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_srs_validate_srsm(
    data_ptr: *const u8,
    data_len: usize,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let data = slice_from_raw(data_ptr, data_len);
    match srs_validate_srsm(data) {
        Ok(()) => 0,
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_srs_write_from_srsm(
    srsm_ptr: *const u8,
    srsm_len: usize,
    generate_version: u8,
    out_srs: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let srsm = slice_from_raw(srsm_ptr, srsm_len);
    match srs_write_from_srsm(srsm, generate_version) {
        Ok(bytes) => {
            *out_srs = HiddifyBuf::from_vec(bytes);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[repr(C)]
pub struct CRawPrefix {
    pub is_v6: u8,
    pub addr: [u8; 16],
    pub bits: u8,
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_srs_read_prefix_cb(
    ctx: usize,
    cb: CReadCallback,
    out_prefix: *mut CRawPrefix,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let mut r = CbReader { ctx, cb };
    match read_prefix(&mut r) {
        Ok(p) => {
            *out_prefix = CRawPrefix {
                is_v6: if p.is_v6 { 1 } else { 0 },
                addr: p.addr,
                bits: p.bits,
            };
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_srs_write_prefix(
    p: CRawPrefix,
    out_buf: *mut HiddifyBuf,
) {
    let mut v = Vec::with_capacity(18);
    write_prefix(
        &mut v,
        &RawPrefix {
            is_v6: p.is_v6 != 0,
            addr: p.addr,
            bits: p.bits,
        },
    );
    *out_buf = HiddifyBuf::from_vec(v);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_srs_read_strings_cb(
    ctx: usize,
    cb: CReadCallback,
    out_packed: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let mut r = CbReader { ctx, cb };
    match read_string_slice(&mut r) {
        Ok(items) => {
            let mut packed = Vec::new();
            packed.extend_from_slice(&(items.len() as u32).to_ne_bytes());
            for s in items {
                packed.extend_from_slice(&(s.len() as u32).to_ne_bytes());
                packed.extend_from_slice(s.as_bytes());
            }
            *out_packed = HiddifyBuf::from_vec(packed);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_srs_write_strings(
    item_type: u8,
    has_type: u8,
    packed_ptr: *const u8,
    packed_len: usize,
    out_buf: *mut HiddifyBuf,
) {
    let mut data = slice_from_raw(packed_ptr, packed_len);
    let mut items = Vec::new();
    if data.len() >= 4 {
        let count = u32::from_ne_bytes(data[0..4].try_into().unwrap()) as usize;
        data = &data[4..];
        items.reserve(count);
        for _ in 0..count {
            let slen = u32::from_ne_bytes(data[0..4].try_into().unwrap()) as usize;
            data = &data[4..];
            items.push(String::from_utf8_lossy(&data[..slen]).into_owned());
            data = &data[slen..];
        }
    }
    let mut out = Vec::new();
    if has_type != 0 {
        out.push(item_type);
    }
    write_string_slice(&mut out, &items);
    *out_buf = HiddifyBuf::from_vec(out);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_srs_read_u8s_cb(
    ctx: usize,
    cb: CReadCallback,
    out_buf: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let mut r = CbReader { ctx, cb };
    match read_u8_slice(&mut r) {
        Ok(v) => {
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_srs_write_u8s(
    item_type: u8,
    has_type: u8,
    ptr: *const u8,
    len: usize,
    out_buf: *mut HiddifyBuf,
) {
    let items = slice_from_raw(ptr, len);
    let mut out = Vec::with_capacity(len + 12);
    if has_type != 0 {
        out.push(item_type);
    }
    write_u8_slice(&mut out, items);
    *out_buf = HiddifyBuf::from_vec(out);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_srs_read_u16s_cb(
    ctx: usize,
    cb: CReadCallback,
    out_buf: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let mut r = CbReader { ctx, cb };
    match read_u16_slice(&mut r) {
        Ok(v) => {
            let mut raw = Vec::with_capacity(v.len() * 2);
            for x in v {
                raw.extend_from_slice(&x.to_ne_bytes());
            }
            *out_buf = HiddifyBuf::from_vec(raw);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_srs_write_u16s(
    item_type: u8,
    has_type: u8,
    ptr: *const u8,
    count: usize,
    out_buf: *mut HiddifyBuf,
) {
    let raw = slice_from_raw(ptr, count * 2);
    let items: Vec<u16> = raw
        .chunks_exact(2)
        .map(|c| u16::from_ne_bytes([c[0], c[1]]))
        .collect();
    let mut out = Vec::with_capacity(count * 2 + 12);
    if has_type != 0 {
        out.push(item_type);
    }
    write_u16_slice(&mut out, &items);
    *out_buf = HiddifyBuf::from_vec(out);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_srs_read_ipset_cb(
    ctx: usize,
    cb: CReadCallback,
    out_r4: *mut HiddifyBuf,
    out_r6: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let mut r = CbReader { ctx, cb };
    match read_ipset(&mut r) {
        Ok((r4, r6)) => {
            let mut b4 = Vec::with_capacity(r4.len() * 8);
            for (f, t) in r4 {
                b4.extend_from_slice(&f.to_ne_bytes());
                b4.extend_from_slice(&t.to_ne_bytes());
            }
            let mut b6 = Vec::with_capacity(r6.len() * 32);
            for (f, t) in r6 {
                b6.extend_from_slice(&f);
                b6.extend_from_slice(&t);
            }
            *out_r4 = HiddifyBuf::from_vec(b4);
            *out_r6 = HiddifyBuf::from_vec(b6);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_srs_write_ipset(
    r4_ptr: *const u8,
    r4_count: usize,
    r6_ptr: *const u8,
    r6_count: usize,
    out_buf: *mut HiddifyBuf,
) {
    let raw4 = slice_from_raw(r4_ptr, r4_count * 8);
    let raw6 = slice_from_raw(r6_ptr, r6_count * 32);
    let r4: Vec<(u32, u32)> = raw4
        .chunks_exact(8)
        .map(|c| {
            (
                u32::from_ne_bytes(c[0..4].try_into().unwrap()),
                u32::from_ne_bytes(c[4..8].try_into().unwrap()),
            )
        })
        .collect();
    let r6: Vec<([u8; 16], [u8; 16])> = raw6
        .chunks_exact(32)
        .map(|c| {
            let mut f = [0u8; 16];
            let mut t = [0u8; 16];
            f.copy_from_slice(&c[0..16]);
            t.copy_from_slice(&c[16..32]);
            (f, t)
        })
        .collect();
    let mut out = Vec::new();
    write_ipset(&mut out, &r4, &r6);
    *out_buf = HiddifyBuf::from_vec(out);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_srs_read_route_addr_set_cb(
    ctx: usize,
    cb: CReadCallback,
    out_inc: *mut HiddifyBuf,
    out_exc: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let mut r = CbReader { ctx, cb };
    let mut sets = [Vec::new(), Vec::new()];
    for set in &mut sets {
        let count = match read_uvarint(&mut r) {
            Ok(c) if c <= hiddify_srs::MAX_RULE_ITEM_COUNT => c as usize,
            Ok(c) => return write_err(out_err, format!("too many prefixes: {c}")),
            Err(e) => return write_err(out_err, e),
        };
        set.reserve(count.min(4096) * 18);
        for _ in 0..count {
            match read_prefix(&mut r) {
                Ok(p) => {
                    set.push(if p.is_v6 { 1 } else { 0 });
                    set.extend_from_slice(&p.addr);
                    set.push(p.bits);
                }
                Err(e) => return write_err(out_err, e),
            }
        }
    }
    *out_inc = HiddifyBuf::from_vec(sets[0].clone());
    *out_exc = HiddifyBuf::from_vec(sets[1].clone());
    0
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_srs_write_route_addr_set(
    inc_ptr: *const u8,
    inc_count: usize,
    exc_ptr: *const u8,
    exc_count: usize,
    out_buf: *mut HiddifyBuf,
) {
    let inc = slice_from_raw(inc_ptr, inc_count * 18);
    let exc = slice_from_raw(exc_ptr, exc_count * 18);
    let mut out = Vec::with_capacity((inc_count + exc_count) * 18 + 16);
    for (raw, cnt) in [(inc, inc_count), (exc, exc_count)] {
        write_uvarint(&mut out, cnt as u64);
        for c in raw.chunks_exact(18) {
            let mut addr = [0u8; 16];
            addr.copy_from_slice(&c[1..17]);
            write_prefix(
                &mut out,
                &RawPrefix {
                    is_v6: c[0] != 0,
                    addr,
                    bits: c[17],
                },
            );
        }
    }
    *out_buf = HiddifyBuf::from_vec(out);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_srs_build_srsm(
    version: u8,
    rules_ptr: *const u8,
    rules_len: usize,
    blobs_ptr: *const u8,
    blobs_len: usize,
    out_srsm: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let rules = slice_from_raw(rules_ptr, rules_len);
    let mut bdata = slice_from_raw(blobs_ptr, blobs_len);
    let mut blobs = Vec::new();
    if bdata.len() >= 4 {
        let count = u32::from_ne_bytes(bdata[0..4].try_into().unwrap()) as usize;
        bdata = &bdata[4..];
        blobs.reserve(count);
        for _ in 0..count {
            if bdata.is_empty() {
                return write_err(out_err, "truncated blob pack".to_string());
            }
            let kind = bdata[0];
            bdata = &bdata[1..];
            match kind {
                1 => {
                    let c0 = u64::from_ne_bytes(bdata[0..8].try_into().unwrap()) as usize;
                    let c1 = u64::from_ne_bytes(bdata[8..16].try_into().unwrap()) as usize;
                    let c2 = u64::from_ne_bytes(bdata[16..24].try_into().unwrap()) as usize;
                    let c3 = u64::from_ne_bytes(bdata[24..32].try_into().unwrap()) as usize;
                    let c4 = u64::from_ne_bytes(bdata[32..40].try_into().unwrap()) as usize;
                    bdata = &bdata[40..];
                    let leaves: Vec<u64> = bdata[..c0 * 8]
                        .chunks_exact(8)
                        .map(|c| u64::from_ne_bytes(c.try_into().unwrap()))
                        .collect();
                    bdata = &bdata[c0 * 8..];
                    let label_bitmap: Vec<u64> = bdata[..c1 * 8]
                        .chunks_exact(8)
                        .map(|c| u64::from_ne_bytes(c.try_into().unwrap()))
                        .collect();
                    bdata = &bdata[c1 * 8..];
                    let labels = bdata[..c2].to_vec();
                    bdata = &bdata[c2..];
                    let ranks: Vec<i32> = bdata[..c3 * 4]
                        .chunks_exact(4)
                        .map(|c| i32::from_ne_bytes(c.try_into().unwrap()))
                        .collect();
                    bdata = &bdata[c3 * 4..];
                    let selects: Vec<i32> = bdata[..c4 * 4]
                        .chunks_exact(4)
                        .map(|c| i32::from_ne_bytes(c.try_into().unwrap()))
                        .collect();
                    bdata = &bdata[c4 * 4..];
                    blobs.push(MmapBlob::Succinct {
                        leaves,
                        label_bitmap,
                        labels,
                        ranks,
                        selects,
                    });
                }
                2 => {
                    let c4 = u64::from_ne_bytes(bdata[0..8].try_into().unwrap()) as usize;
                    let c6 = u64::from_ne_bytes(bdata[8..16].try_into().unwrap()) as usize;
                    bdata = &bdata[16..];
                    let r4: Vec<(u32, u32)> = bdata[..c4 * 8]
                        .chunks_exact(8)
                        .map(|c| {
                            (
                                u32::from_ne_bytes(c[0..4].try_into().unwrap()),
                                u32::from_ne_bytes(c[4..8].try_into().unwrap()),
                            )
                        })
                        .collect();
                    bdata = &bdata[c4 * 8..];
                    let r6: Vec<([u8; 16], [u8; 16])> = bdata[..c6 * 32]
                        .chunks_exact(32)
                        .map(|c| {
                            let mut f = [0u8; 16];
                            let mut t = [0u8; 16];
                            f.copy_from_slice(&c[0..16]);
                            t.copy_from_slice(&c[16..32]);
                            (f, t)
                        })
                        .collect();
                    bdata = &bdata[c6 * 32..];
                    blobs.push(MmapBlob::IpSet {
                        ranges4: r4,
                        ranges6: r6,
                    });
                }
                _ => return write_err(out_err, "invalid blob kind".to_string()),
            }
        }
    }
    *out_srsm = HiddifyBuf::from_vec(build_srsm_image(version, rules, &blobs));
    0
}

// --- Sudoku Obfs & Crypto FFI ---

#[repr(C)]
pub struct CSudokuTablePair {
    pub uplink_handle: usize,
    pub downlink_handle: usize,
    pub symmetric: u8,
    pub up_is_ascii: u8,
    pub down_is_ascii: u8,
    pub hint: u32,
    pub up_hint_table: [u8; 256],
    pub down_hint_table: [u8; 256],
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_sudoku_parse_ascii_mode(
    mode_ptr: *const u8,
    mode_len: usize,
    out_up: *mut HiddifyBuf,
    out_down: *mut HiddifyBuf,
    out_canon: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let Ok(mode) = std::str::from_utf8(slice_from_raw(mode_ptr, mode_len)) else {
        return write_err(out_err, "invalid utf8".to_string());
    };
    match parse_ascii_mode(mode) {
        Ok(m) => {
            let c = m.canonical();
            *out_up = HiddifyBuf::from_vec(m.uplink.into_bytes());
            *out_down = HiddifyBuf::from_vec(m.downlink.into_bytes());
            *out_canon = HiddifyBuf::from_vec(c.into_bytes());
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_sudoku_generate_grids(out_buf: *mut HiddifyBuf) {
    let grids = generate_all_grids();
    let mut flat = Vec::with_capacity(grids.len() * 16);
    for g in grids {
        flat.extend_from_slice(&g);
    }
    *out_buf = HiddifyBuf::from_vec(flat);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_sudoku_new_table_pair(
    key_ptr: *const u8,
    key_len: usize,
    mode_ptr: *const u8,
    mode_len: usize,
    pat_ptr: *const u8,
    pat_len: usize,
    out_pair: *mut CSudokuTablePair,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let Ok(key) = std::str::from_utf8(slice_from_raw(key_ptr, key_len)) else {
        return write_err(out_err, "invalid key utf8".to_string());
    };
    let Ok(mode) = std::str::from_utf8(slice_from_raw(mode_ptr, mode_len)) else {
        return write_err(out_err, "invalid mode utf8".to_string());
    };
    let Ok(pat) = std::str::from_utf8(slice_from_raw(pat_ptr, pat_len)) else {
        return write_err(out_err, "invalid pattern utf8".to_string());
    };
    match new_table_pair(key, mode, pat) {
        Ok(pair) => {
            let mut up_ht = [0u8; 256];
            let mut down_ht = [0u8; 256];
            for i in 0..256 {
                up_ht[i] = if pair.uplink.layout.hint_table[i] { 1 } else { 0 };
                down_ht[i] = if pair.downlink.layout.hint_table[i] { 1 } else { 0 };
            }
            let up_is_ascii = if pair.uplink.is_ascii { 1 } else { 0 };
            let down_is_ascii = if pair.downlink.is_ascii { 1 } else { 0 };
            let hint = pair.uplink.hint;
            let up_h = Box::into_raw(Box::new(pair.uplink)) as usize;
            let down_h = if pair.symmetric {
                0
            } else {
                Box::into_raw(Box::new(pair.downlink)) as usize
            };
            *out_pair = CSudokuTablePair {
                uplink_handle: up_h,
                downlink_handle: down_h,
                symmetric: if pair.symmetric { 1 } else { 0 },
                up_is_ascii,
                down_is_ascii,
                hint,
                up_hint_table: up_ht,
                down_hint_table: down_ht,
            };
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_sudoku_table_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut Arc<SudokuTable>));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_sudoku_stream_new(
    table_handle: usize,
    p_min: i32,
    p_max: i32,
) -> usize {
    let tbl = &*(table_handle as *const Arc<SudokuTable>);
    Box::into_raw(Box::new(SudokuStreamCodec::new(Arc::clone(tbl), p_min, p_max))) as usize
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_sudoku_stream_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut SudokuStreamCodec));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_sudoku_stream_encode(
    handle: usize,
    ptr: *const u8,
    len: usize,
    out_buf: *mut HiddifyBuf,
) {
    let codec = &mut *(handle as *mut SudokuStreamCodec);
    *out_buf = HiddifyBuf::from_vec(codec.encode(slice_from_raw(ptr, len)));
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_sudoku_stream_decode(
    handle: usize,
    ptr: *const u8,
    len: usize,
    out_buf: *mut HiddifyBuf,
) -> i32 {
    let codec = &mut *(handle as *mut SudokuStreamCodec);
    match codec.decode(slice_from_raw(ptr, len)) {
        Ok(v) => {
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        Err(_) => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_sudoku_packed_new(
    table_handle: usize,
    p_min: i32,
    p_max: i32,
) -> usize {
    let tbl = &*(table_handle as *const Arc<SudokuTable>);
    Box::into_raw(Box::new(PackedStreamCodec::new(Arc::clone(tbl), p_min, p_max))) as usize
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_sudoku_packed_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut PackedStreamCodec));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_sudoku_packed_set_seed(handle: usize, seed: i64) {
    let codec = &mut *(handle as *mut PackedStreamCodec);
    codec.set_seed(seed);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_sudoku_packed_encode(
    handle: usize,
    ptr: *const u8,
    len: usize,
    out_buf: *mut HiddifyBuf,
) {
    let codec = &mut *(handle as *mut PackedStreamCodec);
    *out_buf = HiddifyBuf::from_vec(codec.encode(slice_from_raw(ptr, len)));
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_sudoku_packed_flush(handle: usize, out_buf: *mut HiddifyBuf) {
    let codec = &mut *(handle as *mut PackedStreamCodec);
    *out_buf = HiddifyBuf::from_vec(codec.flush());
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_sudoku_packed_decode(
    handle: usize,
    ptr: *const u8,
    len: usize,
    out_buf: *mut HiddifyBuf,
) -> i32 {
    let codec = &mut *(handle as *mut PackedStreamCodec);
    match codec.decode(slice_from_raw(ptr, len)) {
        Ok(v) => {
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        Err(_) => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_sudoku_packed_on_eof(handle: usize) {
    let codec = &mut *(handle as *mut PackedStreamCodec);
    codec.reset_on_eof();
}

// --- Sudoku Crypto FFI ---

#[no_mangle]
pub unsafe extern "C" fn hiddify_sudoku_ed25519_gen(
    out_priv: *mut [u8; 32],
    out_pub: *mut [u8; 32],
    out_err: *mut HiddifyBuf,
) -> i32 {
    match generate_master_key() {
        Ok((sk, pk)) => {
            *out_priv = sk;
            *out_pub = pk;
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_sudoku_ed25519_split(
    scalar_ptr: *const u8,
    scalar_len: usize,
    out_hex: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    match split_private_key(slice_from_raw(scalar_ptr, scalar_len)) {
        Ok(h) => {
            *out_hex = HiddifyBuf::from_vec(h.into_bytes());
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_sudoku_ed25519_recover(
    hex_ptr: *const u8,
    hex_len: usize,
    out_pub: *mut [u8; 32],
    out_err: *mut HiddifyBuf,
) -> i32 {
    let Ok(s) = std::str::from_utf8(slice_from_raw(hex_ptr, hex_len)) else {
        return write_err(out_err, "invalid hex utf8".to_string());
    };
    match recover_public_key(s) {
        Ok(pk) => {
            *out_pub = pk;
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_sudoku_aead_new(
    key_ptr: *const u8,
    key_len: usize,
    method_ptr: *const u8,
    method_len: usize,
    out_handle: *mut usize,
    out_is_none: *mut u8,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let Ok(key) = std::str::from_utf8(slice_from_raw(key_ptr, key_len)) else {
        return write_err(out_err, "invalid key utf8".to_string());
    };
    let Ok(method) = std::str::from_utf8(slice_from_raw(method_ptr, method_len)) else {
        return write_err(out_err, "invalid method utf8".to_string());
    };
    match SimpleAeadSession::new(key, method) {
        Ok(s) => {
            *out_is_none = if s.is_none() { 1 } else { 0 };
            *out_handle = Box::into_raw(Box::new(s)) as usize;
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_sudoku_aead_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut SimpleAeadSession));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_sudoku_aead_seal(
    handle: usize,
    ptr: *const u8,
    len: usize,
    out_buf: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let s = &*(handle as *const SimpleAeadSession);
    match s.seal_frames(slice_from_raw(ptr, len)) {
        Ok(v) => {
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_sudoku_aead_open(
    handle: usize,
    ptr: *const u8,
    len: usize,
    out_buf: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let s = &*(handle as *const SimpleAeadSession);
    match s.open_frame(slice_from_raw(ptr, len)) {
        Ok(v) => {
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_sudoku_record_new(
    method_ptr: *const u8,
    method_len: usize,
    send_ptr: *const u8,
    send_len: usize,
    recv_ptr: *const u8,
    recv_len: usize,
    out_handle: *mut usize,
    out_is_none: *mut u8,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let Ok(method) = std::str::from_utf8(slice_from_raw(method_ptr, method_len)) else {
        return write_err(out_err, "invalid method utf8".to_string());
    };
    let send = slice_from_raw(send_ptr, send_len);
    let recv = slice_from_raw(recv_ptr, recv_len);
    match RecordSession::new(method, send, recv) {
        Ok(s) => {
            *out_is_none = if s.is_none() { 1 } else { 0 };
            *out_handle = Box::into_raw(Box::new(s)) as usize;
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_sudoku_record_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut RecordSession));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_sudoku_record_rekey(
    handle: usize,
    send_ptr: *const u8,
    send_len: usize,
    recv_ptr: *const u8,
    recv_len: usize,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let s = &mut *(handle as *mut RecordSession);
    match s.rekey(slice_from_raw(send_ptr, send_len), slice_from_raw(recv_ptr, recv_len)) {
        Ok(()) => 0,
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_sudoku_record_seal(
    handle: usize,
    ptr: *const u8,
    len: usize,
    key_update_after_bytes: i64,
    out_buf: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let s = &mut *(handle as *mut RecordSession);
    match s.seal_records(slice_from_raw(ptr, len), key_update_after_bytes) {
        Ok(v) => {
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_sudoku_record_open(
    handle: usize,
    ptr: *const u8,
    len: usize,
    out_buf: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let s = &mut *(handle as *mut RecordSession);
    match s.open_record(slice_from_raw(ptr, len)) {
        Ok(v) => {
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}
