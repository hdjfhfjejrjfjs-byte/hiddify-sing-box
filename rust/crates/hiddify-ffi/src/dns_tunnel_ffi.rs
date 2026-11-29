use std::ptr;
use std::slice;

use hiddify_dns_tunnel::masterdns::{
    self as md, DnsHeader, DnsResourceRecord, SecurityCodec, VpnBuildArgs, VpnPacket,
};
use hiddify_dns_tunnel::goutil::last_corrupt_offset;
use hiddify_dns_tunnel::soar;

use crate::{slice_from_raw, HiddifyBuf};

// ============================================================================
// Module 5: Soar FFI
// ============================================================================

#[repr(C)]
pub struct CSoarParsedQuery {
    pub txn: u16,
    pub rd: u8,
    pub question_end: usize,
    pub qtype: u16,
    pub edns: usize,
    pub has_opt: u8,
    pub in_zone: u8,
    pub apex: u8,
    pub has_payload: u8,
    pub payload: HiddifyBuf,
}

#[repr(C)]
pub struct CSoarParsedAnswer {
    pub txn: u16,
    pub tc: u8,
    pub rcode: u8,
    pub question_end: usize,
    pub has_txt: u8,
    pub txt: HiddifyBuf,
}

#[repr(C)]
pub struct CSoarFrameStep {
    pub is_padding_end: u8,
    pub typ: u8,
    pub id: u64,
    pub off: u64,
    pub data_offset: usize,
    pub data_len: usize,
    pub fin: u8,
    pub val: u64,
    pub consumed: usize,
    pub ranges_packed: HiddifyBuf,
    pub lost_packed: HiddifyBuf,
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_varint_len(v: u64) -> usize {
    soar::varint_len(v)
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_append_varint(v: u64, out8: *mut u8) -> usize {
    let mut b = Vec::with_capacity(8);
    soar::append_varint(&mut b, v);
    ptr::copy_nonoverlapping(b.as_ptr(), out8, b.len());
    b.len()
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_read_varint(
    ptr: *const u8,
    len: usize,
    out_val: *mut u64,
    out_used: *mut usize,
) -> i32 {
    match soar::read_varint(slice_from_raw(ptr, len)) {
        Ok((v, n)) => {
            *out_val = v;
            *out_used = n;
            0
        }
        Err(e) => e.code(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_b32_append(
    ptr: *const u8,
    len: usize,
    out_buf: *mut HiddifyBuf,
) {
    let src = slice_from_raw(ptr, len);
    let mut dst = Vec::with_capacity(soar::b32_enc_len(src.len()));
    soar::b32_append(&mut dst, src);
    *out_buf = HiddifyBuf::from_vec(dst);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_b32_decode(
    ptr: *const u8,
    len: usize,
    out_buf: *mut HiddifyBuf,
) -> i32 {
    match soar::b32_decode(slice_from_raw(ptr, len)) {
        Ok(v) => {
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        Err(e) => e.code(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_parse_zone(
    ptr: *const u8,
    len: usize,
    out_wire: *mut HiddifyBuf,
    out_text: *mut HiddifyBuf,
) -> i32 {
    match soar::parse_zone(slice_from_raw(ptr, len)) {
        Ok((wire, text)) => {
            *out_wire = HiddifyBuf::from_vec(wire);
            *out_text = HiddifyBuf::from_vec(text.into_bytes());
            0
        }
        Err(e) => e.code(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_zone_max_payload(
    zone_text_len: usize,
    name_len: isize,
) -> isize {
    soar::zone_max_payload(zone_text_len, name_len)
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_append_query(
    txn: u16,
    payload_ptr: *const u8,
    payload_len: usize,
    zwire_ptr: *const u8,
    zwire_len: usize,
    qtype: u16,
    edns: u16,
    out_buf: *mut HiddifyBuf,
) {
    let msg = soar::append_query(
        txn,
        slice_from_raw(payload_ptr, payload_len),
        slice_from_raw(zwire_ptr, zwire_len),
        qtype,
        edns,
    );
    *out_buf = HiddifyBuf::from_vec(msg);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_parse_query(
    msg_ptr: *const u8,
    msg_len: usize,
    zwire_ptr: *const u8,
    zwire_len: usize,
    out_res: *mut CSoarParsedQuery,
) -> i32 {
    match soar::parse_query(
        slice_from_raw(msg_ptr, msg_len),
        slice_from_raw(zwire_ptr, zwire_len),
    ) {
        Ok(q) => {
            let (has_payload, payload) = match q.payload {
                Some(p) => (1u8, HiddifyBuf::from_vec(p)),
                None => (0u8, HiddifyBuf::empty()),
            };
            *out_res = CSoarParsedQuery {
                txn: q.txn,
                rd: if q.rd { 1 } else { 0 },
                question_end: q.question_end,
                qtype: q.qtype,
                edns: q.edns,
                has_opt: if q.has_opt { 1 } else { 0 },
                in_zone: if q.in_zone { 1 } else { 0 },
                apex: if q.apex { 1 } else { 0 },
                has_payload,
                payload,
            };
            0
        }
        Err(e) => e.code(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_capacity(
    question_len: usize,
    qtype: u16,
    has_opt: u8,
    limit: i64,
) -> i64 {
    soar::capacity(question_len, qtype, has_opt != 0, limit)
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_append_answer(
    txn: u16,
    rd: u8,
    qtype: u16,
    has_opt: u8,
    q_ptr: *const u8,
    q_len: usize,
    rcode: u8,
    has_payload: u8,
    payload_ptr: *const u8,
    payload_len: usize,
    out_buf: *mut HiddifyBuf,
) {
    let payload = if has_payload != 0 {
        Some(slice_from_raw(payload_ptr, payload_len))
    } else {
        None
    };
    let msg = soar::append_answer(
        txn,
        rd != 0,
        qtype,
        has_opt != 0,
        slice_from_raw(q_ptr, q_len),
        rcode,
        payload,
    );
    *out_buf = HiddifyBuf::from_vec(msg);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_append_no_data(
    txn: u16,
    rd: u8,
    qtype: u16,
    apex: u8,
    has_opt: u8,
    q_ptr: *const u8,
    q_len: usize,
    zwire_ptr: *const u8,
    zwire_len: usize,
    out_buf: *mut HiddifyBuf,
) {
    let msg = soar::append_no_data(
        txn,
        rd != 0,
        qtype,
        apex != 0,
        has_opt != 0,
        slice_from_raw(q_ptr, q_len),
        slice_from_raw(zwire_ptr, zwire_len),
    );
    *out_buf = HiddifyBuf::from_vec(msg);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_parse_answer(
    msg_ptr: *const u8,
    msg_len: usize,
    out_res: *mut CSoarParsedAnswer,
) -> i32 {
    match soar::parse_answer(slice_from_raw(msg_ptr, msg_len)) {
        Ok(a) => {
            *out_res = CSoarParsedAnswer {
                txn: a.txn,
                tc: if a.tc { 1 } else { 0 },
                rcode: a.rcode,
                question_end: a.question_end,
                has_txt: if a.has_txt { 1 } else { 0 },
                txt: HiddifyBuf::from_vec(a.txt),
            };
            0
        }
        Err(e) => e.code(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_skip_name(
    msg_ptr: *const u8,
    msg_len: usize,
    offset: usize,
    out_next: *mut usize,
) -> i32 {
    match soar::skip_name(slice_from_raw(msg_ptr, msg_len), offset) {
        Ok(next) => {
            *out_next = next;
            0
        }
        Err(e) => e.code(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_cipher_nonce(
    iv12_ptr: *const u8,
    pn: u64,
    out_nonce12: *mut u8,
) {
    let mut iv = [0u8; 12];
    ptr::copy_nonoverlapping(iv12_ptr, iv.as_mut_ptr(), 12);
    let n = soar::cipher_nonce(&iv, pn);
    ptr::copy_nonoverlapping(n.as_ptr(), out_nonce12, 12);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_cipher_seal(
    key32_ptr: *const u8,
    iv12_ptr: *const u8,
    ad_ptr: *const u8,
    ad_len: usize,
    plain_ptr: *const u8,
    plain_len: usize,
    pn: u64,
    out_buf: *mut HiddifyBuf,
) {
    let mut key = [0u8; 32];
    let mut iv = [0u8; 12];
    ptr::copy_nonoverlapping(key32_ptr, key.as_mut_ptr(), 32);
    ptr::copy_nonoverlapping(iv12_ptr, iv.as_mut_ptr(), 12);
    let sealed = soar::cipher_seal(
        &key,
        &iv,
        slice_from_raw(ad_ptr, ad_len),
        slice_from_raw(plain_ptr, plain_len),
        pn,
    );
    *out_buf = HiddifyBuf::from_vec(sealed);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_cipher_open(
    key32_ptr: *const u8,
    iv12_ptr: *const u8,
    ad_ptr: *const u8,
    ad_len: usize,
    sealed_ptr: *const u8,
    sealed_len: usize,
    pn: u64,
    out_buf: *mut HiddifyBuf,
) -> i32 {
    let mut key = [0u8; 32];
    let mut iv = [0u8; 12];
    ptr::copy_nonoverlapping(key32_ptr, key.as_mut_ptr(), 32);
    ptr::copy_nonoverlapping(iv12_ptr, iv.as_mut_ptr(), 12);
    match soar::cipher_open(
        &key,
        &iv,
        slice_from_raw(ad_ptr, ad_len),
        slice_from_raw(sealed_ptr, sealed_len),
        pn,
    ) {
        Ok(plain) => {
            *out_buf = HiddifyBuf::from_vec(plain);
            0
        }
        Err(e) => e.code(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_cipher_mask(
    hp32_ptr: *const u8,
    sample_ptr: *const u8,
    sample_len: usize,
    out_mask2: *mut u8,
) -> i32 {
    let mut hp = [0u8; 32];
    ptr::copy_nonoverlapping(hp32_ptr, hp.as_mut_ptr(), 32);
    match soar::cipher_mask(&hp, slice_from_raw(sample_ptr, sample_len)) {
        Ok(m) => {
            ptr::copy_nonoverlapping(m.as_ptr(), out_mask2, 2);
            0
        }
        Err(e) => e.code(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_cipher_seal_up(
    key32_ptr: *const u8,
    iv12_ptr: *const u8,
    hp32_ptr: *const u8,
    sid: u16,
    pn: u64,
    plain_ptr: *const u8,
    plain_len: usize,
    out_buf: *mut HiddifyBuf,
) {
    let mut key = [0u8; 32];
    let mut iv = [0u8; 12];
    let mut hp = [0u8; 32];
    ptr::copy_nonoverlapping(key32_ptr, key.as_mut_ptr(), 32);
    ptr::copy_nonoverlapping(iv12_ptr, iv.as_mut_ptr(), 12);
    ptr::copy_nonoverlapping(hp32_ptr, hp.as_mut_ptr(), 32);
    let pkt = soar::cipher_seal_up(&key, &iv, &hp, sid, pn, slice_from_raw(plain_ptr, plain_len));
    *out_buf = HiddifyBuf::from_vec(pkt);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_cipher_seal_down(
    key32_ptr: *const u8,
    iv12_ptr: *const u8,
    hp32_ptr: *const u8,
    pn: u64,
    up_pn: u64,
    plain_ptr: *const u8,
    plain_len: usize,
    out_buf: *mut HiddifyBuf,
) {
    let mut key = [0u8; 32];
    let mut iv = [0u8; 12];
    let mut hp = [0u8; 32];
    ptr::copy_nonoverlapping(key32_ptr, key.as_mut_ptr(), 32);
    ptr::copy_nonoverlapping(iv12_ptr, iv.as_mut_ptr(), 12);
    ptr::copy_nonoverlapping(hp32_ptr, hp.as_mut_ptr(), 32);
    let pkt = soar::cipher_seal_down(
        &key,
        &iv,
        &hp,
        pn,
        up_pn,
        slice_from_raw(plain_ptr, plain_len),
    );
    *out_buf = HiddifyBuf::from_vec(pkt);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_session_ciphers(
    ee_ptr: *const u8,
    ee_len: usize,
    tr_ptr: *const u8,
    tr_len: usize,
    out_up76: *mut u8,
    out_down76: *mut u8,
) -> i32 {
    match soar::session_ciphers(slice_from_raw(ee_ptr, ee_len), slice_from_raw(tr_ptr, tr_len)) {
        Ok((up, down)) => {
            ptr::copy_nonoverlapping(up.as_ptr(), out_up76, 76);
            ptr::copy_nonoverlapping(down.as_ptr(), out_down76, 76);
            0
        }
        Err(e) => e.code(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_unknown_session_msg(
    q_ptr: *const u8,
    q_len: usize,
    out_buf: *mut HiddifyBuf,
) {
    *out_buf = HiddifyBuf::from_vec(soar::unknown_session_msg(slice_from_raw(q_ptr, q_len)));
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_transcript(
    ceph_ptr: *const u8,
    ceph_len: usize,
    seph_ptr: *const u8,
    seph_len: usize,
    sid: u16,
    out_buf: *mut HiddifyBuf,
) {
    *out_buf = HiddifyBuf::from_vec(soar::build_transcript(
        slice_from_raw(ceph_ptr, ceph_len),
        slice_from_raw(seph_ptr, seph_len),
        sid,
    ));
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_server_hello(
    ed_priv_ptr: *const u8,
    ed_priv_len: usize,
    ceph_ptr: *const u8,
    ceph_len: usize,
    sid: u16,
    out_reply: *mut HiddifyBuf,
    out_up76: *mut u8,
    out_down76: *mut u8,
) -> i32 {
    match soar::server_hello(
        slice_from_raw(ed_priv_ptr, ed_priv_len),
        slice_from_raw(ceph_ptr, ceph_len),
        sid,
    ) {
        Ok((reply, up, down)) => {
            *out_reply = HiddifyBuf::from_vec(reply);
            ptr::copy_nonoverlapping(up.as_ptr(), out_up76, 76);
            ptr::copy_nonoverlapping(down.as_ptr(), out_down76, 76);
            0
        }
        Err(e) => e.code(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_server_hello_with(
    ed_priv_ptr: *const u8,
    ed_priv_len: usize,
    seph_priv32_ptr: *const u8,
    ceph_ptr: *const u8,
    ceph_len: usize,
    sid: u16,
    out_reply: *mut HiddifyBuf,
    out_up76: *mut u8,
    out_down76: *mut u8,
) -> i32 {
    let mut seph = [0u8; 32];
    ptr::copy_nonoverlapping(seph_priv32_ptr, seph.as_mut_ptr(), 32);
    match soar::server_hello_with(
        slice_from_raw(ed_priv_ptr, ed_priv_len),
        &seph,
        slice_from_raw(ceph_ptr, ceph_len),
        sid,
    ) {
        Ok((reply, up, down)) => {
            *out_reply = HiddifyBuf::from_vec(reply);
            ptr::copy_nonoverlapping(up.as_ptr(), out_up76, 76);
            ptr::copy_nonoverlapping(down.as_ptr(), out_down76, 76);
            0
        }
        Err(e) => e.code(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_client_finish(
    ed_pub_ptr: *const u8,
    ed_pub_len: usize,
    ceph_priv32_ptr: *const u8,
    reply_ptr: *const u8,
    reply_len: usize,
    out_sid: *mut u16,
    out_up76: *mut u8,
    out_down76: *mut u8,
) -> i32 {
    let mut ceph = [0u8; 32];
    ptr::copy_nonoverlapping(ceph_priv32_ptr, ceph.as_mut_ptr(), 32);
    match soar::client_finish(
        slice_from_raw(ed_pub_ptr, ed_pub_len),
        &ceph,
        slice_from_raw(reply_ptr, reply_len),
    ) {
        Ok((sid, up, down)) => {
            *out_sid = sid;
            ptr::copy_nonoverlapping(up.as_ptr(), out_up76, 76);
            ptr::copy_nonoverlapping(down.as_ptr(), out_down76, 76);
            0
        }
        Err(e) => e.code(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_parse_one_frame(
    ptr: *const u8,
    len: usize,
    out_step: *mut CSoarFrameStep,
) -> i32 {
    match soar::parse_one_frame(slice_from_raw(ptr, len)) {
        Ok(step) => {
            let ranges_packed = if step.ranges.is_empty() {
                HiddifyBuf::empty()
            } else {
                let mut rp = Vec::with_capacity(step.ranges.len() * 16);
                for (lo, hi) in step.ranges {
                    rp.extend_from_slice(&lo.to_ne_bytes());
                    rp.extend_from_slice(&hi.to_ne_bytes());
                }
                HiddifyBuf::from_vec(rp)
            };
            let lost_packed = if step.lost.is_empty() {
                HiddifyBuf::empty()
            } else {
                let mut lp = Vec::with_capacity(step.lost.len() * 8);
                for v in step.lost {
                    lp.extend_from_slice(&v.to_ne_bytes());
                }
                HiddifyBuf::from_vec(lp)
            };
            *out_step = CSoarFrameStep {
                is_padding_end: if step.is_padding_end { 1 } else { 0 },
                typ: step.typ,
                id: step.id,
                off: step.off,
                data_offset: step.data_offset,
                data_len: step.data_len,
                fin: if step.fin { 1 } else { 0 },
                val: step.val,
                consumed: step.consumed,
                ranges_packed,
                lost_packed,
            };
            0
        }
        Err(e) => e.code(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_append_ack(
    spans_ptr: *const u64,
    span_count: usize,
    out_buf: *mut HiddifyBuf,
) {
    let spans: Vec<(u64, u64)> = if spans_ptr.is_null() || span_count == 0 {
        Vec::new()
    } else {
        let raw = slice::from_raw_parts(spans_ptr, span_count * 2);
        raw.chunks_exact(2).map(|c| (c[0], c[1])).collect()
    };
    *out_buf = HiddifyBuf::from_vec(soar::append_ack(&spans));
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_append_lost(
    pns_ptr: *const u64,
    count: usize,
    out_buf: *mut HiddifyBuf,
) {
    let pns = if pns_ptr.is_null() || count == 0 {
        &[]
    } else {
        slice::from_raw_parts(pns_ptr, count)
    };
    *out_buf = HiddifyBuf::from_vec(soar::append_lost(pns));
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_stream_header_len(id: u64, off: u64, n: usize) -> usize {
    soar::stream_header_len(id, off, n)
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_append_stream(
    id: u64,
    off: u64,
    data_ptr: *const u8,
    data_len: usize,
    fin: u8,
    last: u8,
    out_buf: *mut HiddifyBuf,
) {
    *out_buf = HiddifyBuf::from_vec(soar::append_stream(
        id,
        off,
        slice_from_raw(data_ptr, data_len),
        fin != 0,
        last != 0,
    ));
}

// ============================================================================
// Module 6: MasterDnsVPN FFI
// ============================================================================

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CMdVpnBuildArgs {
    pub session_id: u8,
    pub packet_type: u8,
    pub session_cookie: u8,
    pub stream_id: u16,
    pub sequence_num: u16,
    pub fragment_id: u8,
    pub total_fragments: u8,
    pub compression_type: u8,
}

#[repr(C)]
pub struct CMdVpnPacket {
    pub session_id: u8,
    pub packet_type: u8,
    pub session_cookie: u8,
    pub has_stream_id: u8,
    pub stream_id: u16,
    pub has_sequence_num: u8,
    pub sequence_num: u16,
    pub has_fragment_info: u8,
    pub fragment_id: u8,
    pub total_fragments: u8,
    pub has_compression_type: u8,
    pub compression_type: u8,
    pub header_length: usize,
    pub payload: HiddifyBuf,
}

impl From<VpnPacket> for CMdVpnPacket {
    fn from(p: VpnPacket) -> Self {
        Self {
            session_id: p.session_id,
            packet_type: p.packet_type,
            session_cookie: p.session_cookie,
            has_stream_id: if p.has_stream_id { 1 } else { 0 },
            stream_id: p.stream_id,
            has_sequence_num: if p.has_sequence_num { 1 } else { 0 },
            sequence_num: p.sequence_num,
            has_fragment_info: if p.has_fragment_info { 1 } else { 0 },
            fragment_id: p.fragment_id,
            total_fragments: p.total_fragments,
            has_compression_type: if p.has_compression_type { 1 } else { 0 },
            compression_type: p.compression_type,
            header_length: p.header_length,
            payload: HiddifyBuf::from_vec(p.payload),
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_b36_enc_len(n: usize) -> usize {
    md::encoded_len_lower_base36(n)
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_b36_encode(
    ptr: *const u8,
    len: usize,
    out_buf: *mut HiddifyBuf,
) {
    *out_buf = HiddifyBuf::from_vec(md::encode_lower_base36(slice_from_raw(ptr, len)));
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_b36_decode(
    ptr: *const u8,
    len: usize,
    out_buf: *mut HiddifyBuf,
) -> i32 {
    match md::decode_lower_base36(slice_from_raw(ptr, len)) {
        Ok(v) => {
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        Err(e) => e.code(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_b32_enc_len(n: usize) -> usize {
    md::encoded_len_lower_base32(n)
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_b32_encode(
    ptr: *const u8,
    len: usize,
    out_buf: *mut HiddifyBuf,
) {
    *out_buf = HiddifyBuf::from_vec(md::encode_lower_base32(slice_from_raw(ptr, len)));
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_b32_decode(
    ptr: *const u8,
    len: usize,
    out_buf: *mut HiddifyBuf,
    out_offset: *mut usize,
) -> i32 {
    match md::decode_lower_base32(slice_from_raw(ptr, len)) {
        Ok(v) => {
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        Err(e) => {
            *out_offset = last_corrupt_offset();
            e.code()
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_b64_enc_len(n: usize) -> usize {
    md::encoded_raw_base64_len(n)
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_b64_encode(
    ptr: *const u8,
    len: usize,
    out_buf: *mut HiddifyBuf,
) {
    *out_buf = HiddifyBuf::from_vec(md::encode_raw_base64(slice_from_raw(ptr, len)));
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_b64_decode(
    ptr: *const u8,
    len: usize,
    out_buf: *mut HiddifyBuf,
    out_offset: *mut usize,
) -> i32 {
    match md::decode_raw_base64(slice_from_raw(ptr, len)) {
        Ok(v) => {
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        Err(e) => {
            *out_offset = last_corrupt_offset();
            e.code()
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_codec_new(
    method: i32,
    key_ptr: *const u8,
    key_len: usize,
    out_handle: *mut usize,
) -> i32 {
    match SecurityCodec::new(method, slice_from_raw(key_ptr, key_len)) {
        Ok(c) => {
            *out_handle = Box::into_raw(Box::new(c)) as usize;
            0
        }
        Err(e) => e.code(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_codec_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut SecurityCodec));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_codec_method(handle: usize) -> i32 {
    if handle == 0 {
        return 0;
    }
    let c = &*(handle as *const SecurityCodec);
    c.method()
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_codec_encrypt(
    handle: usize,
    ptr: *const u8,
    len: usize,
    out_buf: *mut HiddifyBuf,
) -> i32 {
    if handle == 0 {
        return md::MdError::InvalidCodecMethod.code();
    }
    let c = &*(handle as *const SecurityCodec);
    match c.encrypt(slice_from_raw(ptr, len)) {
        Ok(v) => {
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        Err(e) => e.code(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_codec_decrypt(
    handle: usize,
    ptr: *const u8,
    len: usize,
    out_is_nil: *mut u8,
    out_buf: *mut HiddifyBuf,
) -> i32 {
    if handle == 0 {
        return md::MdError::InvalidCodecMethod.code();
    }
    let c = &*(handle as *const SecurityCodec);
    match c.decrypt(slice_from_raw(ptr, len)) {
        Ok(Some(v)) => {
            *out_is_nil = 0;
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        Ok(None) => {
            *out_is_nil = 1;
            *out_buf = HiddifyBuf::empty();
            0
        }
        Err(e) => e.code(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_codec_encrypt_encode(
    handle: usize,
    ptr: *const u8,
    len: usize,
    out_buf: *mut HiddifyBuf,
) -> i32 {
    if handle == 0 {
        return md::MdError::InvalidCodecMethod.code();
    }
    let c = &*(handle as *const SecurityCodec);
    match c.encrypt_and_encode(slice_from_raw(ptr, len)) {
        Ok(v) => {
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        Err(e) => e.code(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_codec_decode_decrypt(
    handle: usize,
    ptr: *const u8,
    len: usize,
    out_is_nil: *mut u8,
    out_buf: *mut HiddifyBuf,
) -> i32 {
    if handle == 0 {
        return md::MdError::InvalidCodecMethod.code();
    }
    let c = &*(handle as *const SecurityCodec);
    match c.decode_and_decrypt(slice_from_raw(ptr, len)) {
        Ok(Some(v)) => {
            *out_is_nil = 0;
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        Ok(None) => {
            *out_is_nil = 1;
            *out_buf = HiddifyBuf::empty();
            0
        }
        Err(e) => e.code(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_compress_payload(
    ptr: *const u8,
    len: usize,
    comp_type: u8,
    min_size: isize,
    out_used: *mut u8,
    out_buf: *mut HiddifyBuf,
) {
    let (data, used) = md::compress_payload(slice_from_raw(ptr, len), comp_type, min_size);
    *out_used = used;
    *out_buf = HiddifyBuf::from_vec(data);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_decompress_payload(
    ptr: *const u8,
    len: usize,
    comp_type: u8,
    out_ok: *mut u8,
    out_buf: *mut HiddifyBuf,
) {
    match md::try_decompress_payload(slice_from_raw(ptr, len), comp_type) {
        Some(v) => {
            *out_ok = 1;
            *out_buf = HiddifyBuf::from_vec(v);
        }
        None => {
            *out_ok = 0;
            *out_buf = HiddifyBuf::empty();
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_compress_raw(
    ptr: *const u8,
    len: usize,
    comp_type: u8,
    out_buf: *mut HiddifyBuf,
) -> i32 {
    let data = slice_from_raw(ptr, len);
    let res = match comp_type {
        md::COMP_ZSTD => md::compress_zstd(data),
        md::COMP_LZ4 => md::compress_lz4(data),
        md::COMP_ZLIB => md::compress_zlib(data),
        _ => Ok(data.to_vec()),
    };
    match res {
        Ok(v) => {
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        Err(e) => e.code(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_decompress_raw(
    ptr: *const u8,
    len: usize,
    comp_type: u8,
    out_buf: *mut HiddifyBuf,
) -> i32 {
    let data = slice_from_raw(ptr, len);
    let res = match comp_type {
        md::COMP_ZSTD => md::decompress_zstd(data),
        md::COMP_LZ4 => md::decompress_lz4(data),
        md::COMP_ZLIB => md::decompress_zlib(data),
        _ => Ok(data.to_vec()),
    };
    match res {
        Ok(v) => {
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        Err(e) => e.code(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_vpn_flags(pkt_type: u8) -> u8 {
    md::packet_flags_for(pkt_type)
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_vpn_check_byte(hdr_ptr: *const u8, hdr_len: usize) -> u8 {
    md::compute_header_check_byte(slice_from_raw(hdr_ptr, hdr_len))
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_vpn_header_size(pkt_type: u8) -> usize {
    md::header_raw_size(pkt_type)
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_vpn_is_packable(pkt_type: u8, payload_len: usize) -> u8 {
    if md::is_packable_control_packet(pkt_type, payload_len) {
        1
    } else {
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_vpn_parse(
    ptr: *const u8,
    len: usize,
    offset: usize,
    inflate: u8,
    out_pkt: *mut CMdVpnPacket,
) -> i32 {
    let data = slice_from_raw(ptr, len);
    let res = if inflate != 0 {
        md::vpn_parse_at_offset(data, offset).and_then(md::vpn_inflate_payload)
    } else {
        md::vpn_parse_header(data, offset)
    };
    match res {
        Ok(pkt) => {
            *out_pkt = pkt.into();
            0
        }
        Err(e) => e.code(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_vpn_build(
    args: CMdVpnBuildArgs,
    payload_ptr: *const u8,
    payload_len: usize,
    auto_comp: u8,
    min_size: isize,
    out_buf: *mut HiddifyBuf,
) -> i32 {
    let opts = VpnBuildArgs {
        session_id: args.session_id,
        packet_type: args.packet_type,
        session_cookie: args.session_cookie,
        stream_id: args.stream_id,
        sequence_num: args.sequence_num,
        fragment_id: args.fragment_id,
        total_fragments: args.total_fragments,
        compression_type: args.compression_type,
        payload: slice_from_raw(payload_ptr, payload_len),
    };
    let res = if auto_comp != 0 {
        md::vpn_build_raw_auto(opts, min_size)
    } else {
        md::vpn_build_raw(opts)
    };
    match res {
        Ok(v) => {
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        Err(e) => e.code(),
    }
}

fn pack_dns_header(out: &mut Vec<u8>, h: &DnsHeader) {
    out.extend_from_slice(&h.id.to_ne_bytes());
    out.extend_from_slice(&h.flags.to_ne_bytes());
    out.extend_from_slice(&[h.qr, h.opcode, h.aa, h.tc, h.rd, h.ra, h.z, h.rcode]);
    out.extend_from_slice(&h.qd_count.to_ne_bytes());
    out.extend_from_slice(&h.an_count.to_ne_bytes());
    out.extend_from_slice(&h.ns_count.to_ne_bytes());
    out.extend_from_slice(&h.ar_count.to_ne_bytes());
}

fn pack_dns_rr_section(out: &mut Vec<u8>, rrs: &[DnsResourceRecord]) {
    out.extend_from_slice(&(rrs.len() as u32).to_ne_bytes());
    for rr in rrs {
        out.extend_from_slice(&(rr.name.len() as u32).to_ne_bytes());
        out.extend_from_slice(&rr.name);
        out.extend_from_slice(&rr.rtype.to_ne_bytes());
        out.extend_from_slice(&rr.rclass.to_ne_bytes());
        out.extend_from_slice(&rr.ttl.to_ne_bytes());
        out.extend_from_slice(&rr.rdlen.to_ne_bytes());
        out.extend_from_slice(&(rr.rdata_offset as u32).to_ne_bytes());
        out.extend_from_slice(&(rr.rdata_len as u32).to_ne_bytes());
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_dns_parse_lite(
    ptr: *const u8,
    len: usize,
    mode: u8,
    out_packed: *mut HiddifyBuf,
) -> i32 {
    let data = slice_from_raw(ptr, len);
    let res = match mode {
        0 => md::parse_packet_lite(data),
        1 => md::parse_dns_request_lite(data),
        _ => md::parse_dns_datagram_lite(data),
    };
    match res {
        Ok(p) => {
            let mut out = Vec::with_capacity(64 + p.questions.len() * 32);
            pack_dns_header(&mut out, &p.header);
            out.extend_from_slice(&(p.question_end_offset as u32).to_ne_bytes());
            out.extend_from_slice(&(p.questions.len() as u32).to_ne_bytes());
            for q in p.questions {
                out.extend_from_slice(&(q.name.len() as u32).to_ne_bytes());
                out.extend_from_slice(&q.name);
                out.extend_from_slice(&q.qtype.to_ne_bytes());
                out.extend_from_slice(&q.qclass.to_ne_bytes());
            }
            *out_packed = HiddifyBuf::from_vec(out);
            0
        }
        Err(e) => e.code(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_dns_parse_full(
    ptr: *const u8,
    len: usize,
    out_packed: *mut HiddifyBuf,
) -> i32 {
    let data = slice_from_raw(ptr, len);
    match md::parse_dns_packet(data) {
        Ok(p) => {
            let mut out = Vec::with_capacity(128);
            pack_dns_header(&mut out, &p.header);
            out.extend_from_slice(&(p.questions.len() as u32).to_ne_bytes());
            for q in p.questions {
                out.extend_from_slice(&(q.name.len() as u32).to_ne_bytes());
                out.extend_from_slice(&q.name);
                out.extend_from_slice(&q.qtype.to_ne_bytes());
                out.extend_from_slice(&q.qclass.to_ne_bytes());
            }
            pack_dns_rr_section(&mut out, &p.answers);
            pack_dns_rr_section(&mut out, &p.authorities);
            pack_dns_rr_section(&mut out, &p.additional);
            *out_packed = HiddifyBuf::from_vec(out);
            0
        }
        Err(e) => e.code(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_dns_build_rcode_resp(
    req_ptr: *const u8,
    req_len: usize,
    rcode: u8,
    out_buf: *mut HiddifyBuf,
) -> i32 {
    match md::build_response_with_rcode(slice_from_raw(req_ptr, req_len), rcode) {
        Ok(v) => {
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        Err(e) => e.code(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_dns_build_lite_resp(
    req_ptr: *const u8,
    req_len: usize,
    hdr_id: u16,
    hdr_flags: u16,
    hdr_qr: u8,
    hdr_opcode: u8,
    qd: u16,
    an: u16,
    ns: u16,
    ar: u16,
    q_end: isize,
    rcode: u8,
    authoritative: u8,
    out_buf: *mut HiddifyBuf,
) -> i32 {
    let hdr = DnsHeader {
        id: hdr_id,
        flags: hdr_flags,
        qr: hdr_qr,
        opcode: hdr_opcode,
        aa: ((hdr_flags >> 10) & 0x1) as u8,
        tc: ((hdr_flags >> 9) & 0x1) as u8,
        rd: ((hdr_flags >> 8) & 0x1) as u8,
        ra: ((hdr_flags >> 7) & 0x1) as u8,
        z: ((hdr_flags >> 4) & 0x7) as u8,
        rcode: (hdr_flags & 0xF) as u8,
        qd_count: qd,
        an_count: an,
        ns_count: ns,
        ar_count: ar,
    };
    match md::build_response_from_lite(
        slice_from_raw(req_ptr, req_len),
        &hdr,
        q_end,
        rcode,
        authoritative != 0,
    ) {
        Ok(v) => {
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        Err(e) => e.code(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_dns_encode_name(
    name_ptr: *const u8,
    name_len: usize,
    out_buf: *mut HiddifyBuf,
) -> i32 {
    match md::encode_dns_name_strict(slice_from_raw(name_ptr, name_len)) {
        Ok(v) => {
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        Err(e) => e.code(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_dns_first_question_name(
    pkt_ptr: *const u8,
    pkt_len: usize,
    out_raw: *mut HiddifyBuf,
    out_parsed: *mut HiddifyBuf,
) -> u8 {
    match md::first_question_name(slice_from_raw(pkt_ptr, pkt_len)) {
        Some((raw, parsed)) => {
            *out_raw = HiddifyBuf::from_vec(raw);
            *out_parsed = HiddifyBuf::from_vec(parsed);
            1
        }
        None => 0,
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_dns_max_qname_chars(
    dom_ptr: *const u8,
    dom_len: usize,
) -> usize {
    md::calculate_max_encoded_qname_chars(slice_from_raw(dom_ptr, dom_len))
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_dns_build_txt_question(
    name_ptr: *const u8,
    name_len: usize,
    qtype: u16,
    edns: u16,
    out_buf: *mut HiddifyBuf,
) -> i32 {
    match md::build_txt_question_packet(slice_from_raw(name_ptr, name_len), qtype, edns) {
        Ok(v) => {
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        Err(e) => e.code(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_dns_build_tunnel_question_prepared(
    norm_ptr: *const u8,
    norm_len: usize,
    qname_ptr: *const u8,
    qname_len: usize,
    frame_ptr: *const u8,
    frame_len: usize,
    qtype: u16,
    edns: u16,
    out_buf: *mut HiddifyBuf,
) -> i32 {
    match md::build_tunnel_txt_question_packet_prepared(
        slice_from_raw(norm_ptr, norm_len),
        slice_from_raw(qname_ptr, qname_len),
        slice_from_raw(frame_ptr, frame_len),
        qtype,
        edns,
    ) {
        Ok(v) => {
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        Err(e) => e.code(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_dns_build_txt_response(
    q_ptr: *const u8,
    q_len: usize,
    name_bytes_ptr: *const u8,
    name_bytes_len: usize,
    payloads_packed_ptr: *const u8,
    payloads_packed_len: usize,
    out_buf: *mut HiddifyBuf,
) -> i32 {
    let mut raw = slice_from_raw(payloads_packed_ptr, payloads_packed_len);
    let mut payloads: Vec<&[u8]> = Vec::new();
    if raw.len() >= 4 {
        let count = u32::from_ne_bytes(raw[0..4].try_into().unwrap()) as usize;
        raw = &raw[4..];
        payloads.reserve(count.min(256));
        for _ in 0..count {
            if raw.len() < 4 {
                break;
            }
            let slen = u32::from_ne_bytes(raw[0..4].try_into().unwrap()) as usize;
            raw = &raw[4..];
            if raw.len() < slen {
                break;
            }
            payloads.push(&raw[..slen]);
            raw = &raw[slen..];
        }
    }
    match md::build_txt_response_packet_named(
        slice_from_raw(q_ptr, q_len),
        slice_from_raw(name_bytes_ptr, name_bytes_len),
        &payloads,
    ) {
        Ok(v) => {
            *out_buf = HiddifyBuf::from_vec(v);
            0
        }
        Err(e) => e.code(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_dns_build_txt_chunks(
    raw_frame_ptr: *const u8,
    raw_frame_len: usize,
    base_encode: u8,
    out_packed: *mut HiddifyBuf,
) -> i32 {
    match md::build_txt_answer_chunks(
        slice_from_raw(raw_frame_ptr, raw_frame_len),
        base_encode != 0,
    ) {
        Ok(chunks) => {
            let total: usize = 4 + chunks.iter().map(|c| 4 + c.len()).sum::<usize>();
            let mut packed = Vec::with_capacity(total);
            packed.extend_from_slice(&(chunks.len() as u32).to_ne_bytes());
            for c in chunks {
                packed.extend_from_slice(&(c.len() as u32).to_ne_bytes());
                packed.extend_from_slice(&c);
            }
            *out_packed = HiddifyBuf::from_vec(packed);
            0
        }
        Err(e) => e.code(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_dns_extract_vpn_response(
    pkt_ptr: *const u8,
    pkt_len: usize,
    base_encoded: u8,
    out_pkt: *mut CMdVpnPacket,
    out_offset: *mut usize,
) -> i32 {
    match md::extract_vpn_response(slice_from_raw(pkt_ptr, pkt_len), base_encoded != 0) {
        Ok(pkt) => {
            *out_pkt = pkt.into();
            0
        }
        Err(e) => {
            *out_offset = last_corrupt_offset();
            e.code()
        }
    }
}
