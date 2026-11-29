use std::slice;

use hiddify_kcp::{
    parse_segment, serialize_ack_segment, serialize_cmd_segment, serialize_data_segment,
    KcpRecvState, KcpSendState, ParsedSegment,
};

use crate::vless_ffi::pack_byte_slices;
use crate::{slice_from_raw, HiddifyBuf};

#[repr(C)]
pub struct CKcpParsedSegment {
    pub kind: u8, // 0 = invalid, 1 = Data, 2 = Ack, 3 = Cmd
    pub conv: u16,
    pub cmd: u8,
    pub option: u8,
    pub u32_a: u32, // Data: timestamp | Ack: receiving_window | Cmd: sending_next
    pub u32_b: u32, // Data: number    | Ack: receiving_next   | Cmd: receiving_next
    pub u32_c: u32, // Data: sending_next | Ack: timestamp     | Cmd: peer_rto
    pub consumed: usize,
    pub payload: HiddifyBuf, // Data: bytes | Ack: u32_ne array | Cmd: empty
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_kcp_parse_segment(
    buf_ptr: *const u8,
    buf_len: usize,
    out_seg: *mut CKcpParsedSegment,
) -> i32 {
    let buf = slice_from_raw(buf_ptr, buf_len);
    match parse_segment(buf) {
        Some((ParsedSegment::Data {
            conv,
            option,
            timestamp,
            number,
            sending_next,
            payload,
        }, consumed)) => {
            *out_seg = CKcpParsedSegment {
                kind: 1,
                conv,
                cmd: 1,
                option,
                u32_a: timestamp,
                u32_b: number,
                u32_c: sending_next,
                consumed,
                payload: HiddifyBuf::from_vec(payload),
            };
            0
        }
        Some((ParsedSegment::Ack {
            conv,
            option,
            receiving_window,
            receiving_next,
            timestamp,
            numbers,
        }, consumed)) => {
            let mut raw = Vec::with_capacity(numbers.len() * 4);
            for n in numbers {
                raw.extend_from_slice(&n.to_ne_bytes());
            }
            *out_seg = CKcpParsedSegment {
                kind: 2,
                conv,
                cmd: 0,
                option,
                u32_a: receiving_window,
                u32_b: receiving_next,
                u32_c: timestamp,
                consumed,
                payload: HiddifyBuf::from_vec(raw),
            };
            0
        }
        Some((ParsedSegment::Cmd {
            conv,
            cmd,
            option,
            sending_next,
            receiving_next,
            peer_rto,
        }, consumed)) => {
            *out_seg = CKcpParsedSegment {
                kind: 3,
                conv,
                cmd,
                option,
                u32_a: sending_next,
                u32_b: receiving_next,
                u32_c: peer_rto,
                consumed,
                payload: HiddifyBuf::empty(),
            };
            0
        }
        None => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_kcp_serialize_data(
    dst_ptr: *mut u8,
    dst_len: usize,
    conv: u16,
    option: u8,
    timestamp: u32,
    number: u32,
    sending_next: u32,
    payload_ptr: *const u8,
    payload_len: usize,
) {
    let dst = slice::from_raw_parts_mut(dst_ptr, dst_len);
    let payload = slice_from_raw(payload_ptr, payload_len);
    serialize_data_segment(dst, conv, option, timestamp, number, sending_next, payload);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_kcp_serialize_ack(
    dst_ptr: *mut u8,
    dst_len: usize,
    conv: u16,
    option: u8,
    receiving_window: u32,
    receiving_next: u32,
    timestamp: u32,
    nums_ptr: *const u32,
    nums_len: usize,
) {
    let dst = slice::from_raw_parts_mut(dst_ptr, dst_len);
    let nums = if nums_ptr.is_null() || nums_len == 0 {
        &[]
    } else {
        slice::from_raw_parts(nums_ptr, nums_len)
    };
    serialize_ack_segment(dst, conv, option, receiving_window, receiving_next, timestamp, nums);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_kcp_serialize_cmd(
    dst_ptr: *mut u8,
    dst_len: usize,
    conv: u16,
    cmd: u8,
    option: u8,
    sending_next: u32,
    receiving_next: u32,
    peer_rto: u32,
) {
    let dst = slice::from_raw_parts_mut(dst_ptr, dst_len);
    serialize_cmd_segment(dst, conv, cmd, option, sending_next, receiving_next, peer_rto);
}

// --- KcpSendState FFI ---

#[no_mangle]
pub unsafe extern "C" fn hiddify_kcp_send_new(
    sending_in_flight: u32,
    sending_buf_size: u32,
    cwnd_mult: u32,
) -> usize {
    Box::into_raw(Box::new(KcpSendState::new(
        sending_in_flight,
        sending_buf_size,
        cwnd_mult,
    ))) as usize
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_kcp_send_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut KcpSendState));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_kcp_send_release(handle: usize) {
    if handle != 0 {
        (&mut *(handle as *mut KcpSendState)).release();
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_kcp_send_push(
    handle: usize,
    ptr: *const u8,
    len: usize,
) -> u8 {
    let s = &mut *(handle as *mut KcpSendState);
    if s.push(slice_from_raw(ptr, len).to_vec()) {
        1
    } else {
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_kcp_send_process_receiving_next(handle: usize, next_num: u32) {
    let s = &mut *(handle as *mut KcpSendState);
    s.process_receiving_next(next_num);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_kcp_send_process_ack(
    handle: usize,
    current: u32,
    recv_win: u32,
    recv_next: u32,
    timestamp: u32,
    nums_ptr: *const u32,
    nums_len: usize,
    rto: u32,
    out_has_rtt: *mut u8,
    out_rtt: *mut u32,
) {
    let s = &mut *(handle as *mut KcpSendState);
    let nums = if nums_ptr.is_null() || nums_len == 0 {
        &[]
    } else {
        slice::from_raw_parts(nums_ptr, nums_len)
    };
    match s.process_ack_segment(current, recv_win, recv_next, timestamp, nums, rto) {
        Some(rtt) => {
            *out_has_rtt = 1;
            *out_rtt = rtt;
        }
        None => {
            *out_has_rtt = 0;
            *out_rtt = 0;
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_kcp_send_flush(
    handle: usize,
    current: u32,
    rto: u32,
    conv: u16,
    option: u8,
    out_segments: *mut HiddifyBuf,
    out_ping: *mut u8,
) {
    let s = &mut *(handle as *mut KcpSendState);
    let res = s.flush(current, rto, conv, option);
    *out_segments = HiddifyBuf::from_vec(pack_byte_slices(&res.segments));
    *out_ping = if res.ping_needed { 1 } else { 0 };
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_kcp_send_close_write(handle: usize) {
    let s = &mut *(handle as *mut KcpSendState);
    s.close_write();
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_kcp_send_is_empty(handle: usize) -> u8 {
    let s = &*(handle as *const KcpSendState);
    if s.is_empty() { 1 } else { 0 }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_kcp_send_first_unacked(handle: usize) -> u32 {
    let s = &*(handle as *const KcpSendState);
    s.first_unacknowledged
}

// --- KcpRecvState FFI ---

#[no_mangle]
pub unsafe extern "C" fn hiddify_kcp_recv_new(window_size: u32, mss_plus_overhead: u32) -> usize {
    Box::into_raw(Box::new(KcpRecvState::new(window_size, mss_plus_overhead))) as usize
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_kcp_recv_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut KcpRecvState));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_kcp_recv_process_sending_next(handle: usize, num: u32) {
    let r = &mut *(handle as *mut KcpRecvState);
    r.ack_clear(num);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_kcp_recv_process_segment(
    handle: usize,
    number: u32,
    timestamp: u32,
    sending_next: u32,
    payload_ptr: *const u8,
    payload_len: usize,
) {
    let r = &mut *(handle as *mut KcpRecvState);
    r.process_segment(
        number,
        timestamp,
        sending_next,
        slice_from_raw(payload_ptr, payload_len).to_vec(),
    );
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_kcp_recv_drain(handle: usize, out_chunks: *mut HiddifyBuf) {
    let r = &mut *(handle as *mut KcpRecvState);
    let chunks = r.drain_ready_chunks();
    *out_chunks = HiddifyBuf::from_vec(pack_byte_slices(&chunks));
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_kcp_recv_is_data_available(handle: usize) -> u8 {
    let r = &*(handle as *const KcpRecvState);
    if r.is_data_available() { 1 } else { 0 }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_kcp_recv_next_number(handle: usize) -> u32 {
    let r = &*(handle as *const KcpRecvState);
    r.next_number
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_kcp_recv_update_necessary(handle: usize) -> u8 {
    let r = &*(handle as *const KcpRecvState);
    if r.update_necessary() { 1 } else { 0 }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_kcp_recv_flush_acks(
    handle: usize,
    current: u32,
    rto: u32,
    conv: u16,
    option: u8,
    out_segments: *mut HiddifyBuf,
) {
    let r = &mut *(handle as *mut KcpRecvState);
    let segs = r.flush_acks(current, rto, conv, option);
    *out_segments = HiddifyBuf::from_vec(pack_byte_slices(&segs));
}
