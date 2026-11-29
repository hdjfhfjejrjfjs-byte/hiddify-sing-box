use hiddify_net::xpadding::{
    generate_padding, generate_tokenish_padding_base62, huffman_encode_length, is_padding_valid,
    rand_string_from_charset,
};
use hiddify_sudoku::livekit::{
    dec_signal_response, decode_data_packet_user, decode_leave_request, decode_participant_info,
    decode_participant_update, enc_signal_request_add_track, enc_signal_request_answer,
    enc_signal_request_leave, enc_signal_request_offer, enc_signal_request_ping,
    enc_signal_request_trickle, encode_data_packet_user,
};

use crate::{slice_from_raw, write_err, HiddifyBuf};

// --- Module 4: XPadding FFI ---

#[no_mangle]
pub unsafe extern "C" fn hiddify_xpad_huffman_len(ptr: *const u8, len: usize) -> u64 {
    huffman_encode_length(slice_from_raw(ptr, len))
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_xpad_rand_charset(
    n: isize,
    charset_ptr: *const u8,
    charset_len: usize,
    out_ok: *mut u8,
    out_buf: *mut HiddifyBuf,
) {
    let charset = slice_from_raw(charset_ptr, charset_len);
    match rand_string_from_charset(n, charset) {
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
pub unsafe extern "C" fn hiddify_xpad_generate_tokenish(target: isize, out_buf: *mut HiddifyBuf) {
    *out_buf = HiddifyBuf::from_vec(generate_tokenish_padding_base62(target));
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_xpad_generate(
    method_ptr: *const u8,
    method_len: usize,
    length: isize,
    out_buf: *mut HiddifyBuf,
) {
    let method = slice_from_raw(method_ptr, method_len);
    *out_buf = HiddifyBuf::from_vec(generate_padding(method, length));
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_xpad_is_valid(
    val_ptr: *const u8,
    val_len: usize,
    from: i32,
    to: i32,
    method_ptr: *const u8,
    method_len: usize,
) -> u8 {
    let val = slice_from_raw(val_ptr, val_len);
    let method = slice_from_raw(method_ptr, method_len);
    if is_padding_valid(val, from, to, method) {
        1
    } else {
        0
    }
}

// --- Module 3: LiveKit Protobuf Wire FFI ---

fn push_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_ne_bytes());
    out.extend_from_slice(b);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_livekit_enc_user_pkt(
    ptr: *const u8,
    len: usize,
    kind: i32,
    out_buf: *mut HiddifyBuf,
) {
    *out_buf = HiddifyBuf::from_vec(encode_data_packet_user(slice_from_raw(ptr, len), kind));
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_livekit_dec_user_pkt(
    ptr: *const u8,
    len: usize,
    out_ok: *mut u8,
    out_buf: *mut HiddifyBuf,
) {
    match decode_data_packet_user(slice_from_raw(ptr, len)) {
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
pub unsafe extern "C" fn hiddify_livekit_dec_leave(
    ptr: *const u8,
    len: usize,
    out_reason: *mut i64,
    out_action: *mut i64,
) {
    let li = decode_leave_request(slice_from_raw(ptr, len));
    *out_reason = li.reason;
    *out_action = li.action;
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_livekit_dec_participant_info(
    ptr: *const u8,
    len: usize,
    out_packed: *mut HiddifyBuf,
) {
    let p = decode_participant_info(slice_from_raw(ptr, len));
    let mut out = Vec::with_capacity(20 + p.sid.len() + p.identity.len() + p.name.len());
    push_bytes(&mut out, &p.sid);
    push_bytes(&mut out, &p.identity);
    out.extend_from_slice(&p.state.to_ne_bytes());
    push_bytes(&mut out, &p.name);
    *out_packed = HiddifyBuf::from_vec(out);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_livekit_dec_participant_update(
    ptr: *const u8,
    len: usize,
    out_packed: *mut HiddifyBuf,
) {
    let list = decode_participant_update(slice_from_raw(ptr, len));
    let mut out = Vec::new();
    out.extend_from_slice(&(list.len() as u32).to_ne_bytes());
    for p in list {
        push_bytes(&mut out, &p.sid);
        push_bytes(&mut out, &p.identity);
        out.extend_from_slice(&p.state.to_ne_bytes());
        push_bytes(&mut out, &p.name);
    }
    *out_packed = HiddifyBuf::from_vec(out);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_livekit_enc_offer(
    type_ptr: *const u8,
    type_len: usize,
    sdp_ptr: *const u8,
    sdp_len: usize,
    id: u32,
    out_buf: *mut HiddifyBuf,
) {
    *out_buf = HiddifyBuf::from_vec(enc_signal_request_offer(
        slice_from_raw(type_ptr, type_len),
        slice_from_raw(sdp_ptr, sdp_len),
        id,
    ));
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_livekit_enc_answer(
    type_ptr: *const u8,
    type_len: usize,
    sdp_ptr: *const u8,
    sdp_len: usize,
    id: u32,
    out_buf: *mut HiddifyBuf,
) {
    *out_buf = HiddifyBuf::from_vec(enc_signal_request_answer(
        slice_from_raw(type_ptr, type_len),
        slice_from_raw(sdp_ptr, sdp_len),
        id,
    ));
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_livekit_enc_trickle(
    cand_ptr: *const u8,
    cand_len: usize,
    target: i32,
    is_final: u8,
    out_buf: *mut HiddifyBuf,
) {
    *out_buf = HiddifyBuf::from_vec(enc_signal_request_trickle(
        slice_from_raw(cand_ptr, cand_len),
        target,
        is_final != 0,
    ));
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_livekit_enc_add_track(
    cid_ptr: *const u8,
    cid_len: usize,
    name_ptr: *const u8,
    name_len: usize,
    track_type: i32,
    source: i32,
    width: u32,
    height: u32,
    out_buf: *mut HiddifyBuf,
) {
    *out_buf = HiddifyBuf::from_vec(enc_signal_request_add_track(
        slice_from_raw(cid_ptr, cid_len),
        slice_from_raw(name_ptr, name_len),
        track_type,
        source,
        width,
        height,
    ));
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_livekit_enc_leave(out_buf: *mut HiddifyBuf) {
    *out_buf = HiddifyBuf::from_vec(enc_signal_request_leave());
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_livekit_enc_ping(ts: i64, out_buf: *mut HiddifyBuf) {
    *out_buf = HiddifyBuf::from_vec(enc_signal_request_ping(ts));
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_livekit_dec_signal_resp(
    ptr: *const u8,
    len: usize,
    out_packed: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    match dec_signal_response(slice_from_raw(ptr, len)) {
        Ok(sr) => {
            let mut out = Vec::with_capacity(128);
            out.extend_from_slice(&sr.kind.to_ne_bytes());

            if let Some(jr) = sr.join {
                out.push(1);
                push_bytes(&mut out, &jr.room_sid);
                push_bytes(&mut out, &jr.room_name);
                push_bytes(&mut out, &jr.participant_sid);
                push_bytes(&mut out, &jr.participant_id);
                push_bytes(&mut out, &jr.server_version);
                push_bytes(&mut out, &jr.server_region);
                out.push(if jr.subscriber_primary { 1 } else { 0 });
                out.extend_from_slice(&jr.ping_timeout_sec.to_ne_bytes());
                out.extend_from_slice(&jr.ping_interval_sec.to_ne_bytes());
                out.extend_from_slice(&(jr.ice_servers.len() as u32).to_ne_bytes());
                for ice in jr.ice_servers {
                    out.extend_from_slice(&(ice.urls.len() as u32).to_ne_bytes());
                    for u in ice.urls {
                        push_bytes(&mut out, &u);
                    }
                    push_bytes(&mut out, &ice.username);
                    push_bytes(&mut out, &ice.credential);
                }
            } else {
                out.push(0);
            }

            if let Some(sdp) = sr.sdp {
                out.push(1);
                push_bytes(&mut out, &sdp.sdp_type);
                push_bytes(&mut out, &sdp.sdp);
                out.extend_from_slice(&sdp.id.to_ne_bytes());
            } else {
                out.push(0);
            }

            if let Some(tr) = sr.trickle {
                out.push(1);
                push_bytes(&mut out, &tr.candidate_init);
                out.extend_from_slice(&tr.target.to_ne_bytes());
                out.push(if tr.is_final { 1 } else { 0 });
            } else {
                out.push(0);
            }

            push_bytes(&mut out, &sr.token);

            if let Some(lv) = sr.leave {
                out.push(1);
                out.extend_from_slice(&lv.reason.to_ne_bytes());
                out.extend_from_slice(&lv.action.to_ne_bytes());
            } else {
                out.push(0);
            }

            out.extend_from_slice(&(sr.participants.len() as u32).to_ne_bytes());
            for p in sr.participants {
                push_bytes(&mut out, &p.sid);
                push_bytes(&mut out, &p.identity);
                out.extend_from_slice(&p.state.to_ne_bytes());
                push_bytes(&mut out, &p.name);
            }

            *out_packed = HiddifyBuf::from_vec(out);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}
