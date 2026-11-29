use hiddify_dns_tunnel::masterdns_arq::{
    ArqControlItem, ArqCoreConfig, ArqDataItem, ControlRtxScanResult, DataRtxScanResult, MdArqCore,
};

use crate::{slice_from_raw, HiddifyBuf};

#[repr(C)]
pub struct CMdArqConfig {
    pub window_size: usize,
    pub receive_window_size: usize,
    pub limit: usize,
    pub rto_ns: i64,
    pub max_rto_ns: i64,
    pub data_packet_ttl_ns: i64,
    pub max_data_retries: i32,
    pub enable_control_reliability: u8,
    pub control_rto_ns: i64,
    pub control_max_rto_ns: i64,
    pub control_max_retries: i32,
    pub control_packet_ttl_ns: i64,
    pub data_nack_max_gap: i32,
    pub data_nack_initial_delay_ns: i64,
    pub data_nack_repeat_interval_ns: i64,
    pub setup_control_syn_type: u8,
    pub setup_control_socks5_type: u8,
}

#[repr(C)]
pub struct CMdArqRtoState {
    pub srtt_ns: i64,
    pub rttvar_ns: i64,
    pub current_base_ns: i64,
    pub initialized: u8,
}

#[repr(C)]
pub struct CMdArqDebugDataItem {
    pub created_at_ns: i64,
    pub last_sent_at_ns: i64,
    pub dispatched: u8,
    pub last_nack_sent_at_ns: i64,
    pub retries: i32,
    pub current_rto_ns: i64,
    pub sample_eligible: u8,
    pub compression_type: u8,
    pub ttl_ns: i64,
}

#[repr(C)]
pub struct CMdArqDebugCtrlItem {
    pub packet_type: u8,
    pub seq_num: u16,
    pub frag_id: u8,
    pub total_frags: u8,
    pub ack_type: u8,
    pub priority: i32,
    pub created_at_ns: i64,
    pub last_sent_at_ns: i64,
    pub dispatched: u8,
    pub retries: i32,
    pub current_rto_ns: i64,
    pub sample_eligible: u8,
    pub ttl_ns: i64,
}

fn pack_u16s(items: &[u16]) -> HiddifyBuf {
    if items.is_empty() {
        return HiddifyBuf::empty();
    }
    let mut out = Vec::with_capacity(items.len() * 2);
    for &v in items {
        out.extend_from_slice(&v.to_ne_bytes());
    }
    HiddifyBuf::from_vec(out)
}

#[no_mangle]
pub extern "C" fn hiddify_md_arq_new(cfg: CMdArqConfig) -> usize {
    let core = MdArqCore::new(ArqCoreConfig {
        window_size: cfg.window_size,
        receive_window_size: cfg.receive_window_size,
        limit: cfg.limit,
        rto_ns: cfg.rto_ns,
        max_rto_ns: cfg.max_rto_ns,
        data_packet_ttl_ns: cfg.data_packet_ttl_ns,
        max_data_retries: cfg.max_data_retries,
        enable_control_reliability: cfg.enable_control_reliability != 0,
        control_rto_ns: cfg.control_rto_ns,
        control_max_rto_ns: cfg.control_max_rto_ns,
        control_max_retries: cfg.control_max_retries,
        control_packet_ttl_ns: cfg.control_packet_ttl_ns,
        data_nack_max_gap: cfg.data_nack_max_gap,
        data_nack_initial_delay_ns: cfg.data_nack_initial_delay_ns,
        data_nack_repeat_interval_ns: cfg.data_nack_repeat_interval_ns,
        setup_control_syn_type: cfg.setup_control_syn_type,
        setup_control_socks5_type: cfg.setup_control_socks5_type,
    });
    Box::into_raw(Box::new(core)) as usize
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_arq_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut MdArqCore));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_arq_counts(
    handle: usize,
    out_snd_len: *mut usize,
    out_rcv_len: *mut usize,
    out_ctrl_len: *mut usize,
    out_nack_sent_len: *mut usize,
    out_snd_nxt: *mut u16,
    out_rcv_nxt: *mut u16,
) {
    let c = &*(handle as *const MdArqCore);
    if !out_snd_len.is_null() {
        *out_snd_len = c.snd_buf.len();
    }
    if !out_rcv_len.is_null() {
        *out_rcv_len = c.rcv_buf.len();
    }
    if !out_ctrl_len.is_null() {
        *out_ctrl_len = c.control_snd_buf.len();
    }
    if !out_nack_sent_len.is_null() {
        *out_nack_sent_len = c.last_nack_sent.len();
    }
    if !out_snd_nxt.is_null() {
        *out_snd_nxt = c.snd_nxt;
    }
    if !out_rcv_nxt.is_null() {
        *out_rcv_nxt = c.rcv_nxt;
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_arq_set_snd_nxt(handle: usize, sn: u16) {
    let c = &mut *(handle as *mut MdArqCore);
    c.snd_nxt = sn;
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_arq_set_windows(
    handle: usize,
    window_size: usize,
    receive_window_size: usize,
) {
    let c = &mut *(handle as *mut MdArqCore);
    if window_size > 0 {
        c.cfg.window_size = window_size;
    }
    if receive_window_size > 0 {
        c.cfg.receive_window_size = receive_window_size;
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_arq_has_snd(handle: usize, sn: u16) -> u8 {
    let c = &*(handle as *const MdArqCore);
    if c.snd_buf.contains_key(&sn) { 1 } else { 0 }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_arq_has_rcv(handle: usize, sn: u16) -> u8 {
    let c = &*(handle as *const MdArqCore);
    if c.rcv_buf.contains_key(&sn) { 1 } else { 0 }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_arq_rto_info(
    handle: usize,
    is_control: u8,
    out_state: *mut CMdArqRtoState,
    out_base_ns: *mut i64,
) {
    let c = &*(handle as *const MdArqCore);
    let (st, base) = if is_control != 0 {
        (c.control_rto, c.current_control_base_rto())
    } else {
        (c.data_rto, c.current_data_base_rto())
    };
    if !out_state.is_null() {
        *out_state = CMdArqRtoState {
            srtt_ns: st.srtt_ns,
            rttvar_ns: st.rttvar_ns,
            current_base_ns: st.current_base_ns,
            initialized: if st.initialized { 1 } else { 0 },
        };
    }
    if !out_base_ns.is_null() {
        *out_base_ns = base;
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_arq_note_rto_sample(
    handle: usize,
    is_control: u8,
    sample_ns: i64,
) {
    let c = &mut *(handle as *mut MdArqCore);
    if is_control != 0 {
        c.note_control_sample(sample_ns);
    } else {
        c.note_data_sample(sample_ns);
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_arq_note_tx_dequeued(
    handle: usize,
    is_data: u8,
    packet_type: u8,
    sn: u16,
    frag_id: u8,
    now_ns: i64,
) {
    let c = &mut *(handle as *mut MdArqCore);
    c.note_tx_dequeued(is_data != 0, packet_type, sn, frag_id, now_ns);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_arq_snd_insert_next(
    handle: usize,
    data_ptr: *const u8,
    data_len: usize,
    compression_type: u8,
    ttl_ns: i64,
    now_ns: i64,
    out_sn: *mut u16,
    out_rto_ns: *mut i64,
) {
    let c = &mut *(handle as *mut MdArqCore);
    let data = slice_from_raw(data_ptr, data_len).to_vec();
    let (sn, rto) = c.snd_insert_next(data, compression_type, ttl_ns, now_ns);
    *out_sn = sn;
    if !out_rto_ns.is_null() {
        *out_rto_ns = rto;
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_arq_snd_mark_enqueue_failed(
    handle: usize,
    sn: u16,
    now_ns: i64,
) {
    let c = &mut *(handle as *mut MdArqCore);
    c.snd_mark_enqueue_failed(sn, now_ns);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_arq_snd_ack(
    handle: usize,
    sn: u16,
    now_ns: i64,
    out_window_below: *mut u8,
    out_sample_eligible: *mut u8,
    out_sample_ns: *mut i64,
) -> u8 {
    let c = &mut *(handle as *mut MdArqCore);
    let (handled, below, elig, sample) = c.snd_ack(sn, now_ns);
    *out_window_below = if below { 1 } else { 0 };
    *out_sample_eligible = if elig { 1 } else { 0 };
    *out_sample_ns = sample;
    if handled { 1 } else { 0 }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_arq_snd_nack_prepare(
    handle: usize,
    sn: u16,
    now_ns: i64,
    out_prev_ns: *mut i64,
    out_comp: *mut u8,
    out_ttl_ns: *mut i64,
    out_data: *mut HiddifyBuf,
) -> u8 {
    let c = &mut *(handle as *mut MdArqCore);
    match c.snd_nack_prepare(sn, now_ns) {
        Some((prev, comp, ttl, data)) => {
            *out_prev_ns = prev;
            *out_comp = comp;
            *out_ttl_ns = ttl;
            *out_data = HiddifyBuf::from_vec(data);
            1
        }
        None => 0,
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_arq_snd_nack_finish(
    handle: usize,
    sn: u16,
    ok: u8,
    expected_now_ns: i64,
    prev_ns: i64,
) {
    let c = &mut *(handle as *mut MdArqCore);
    c.snd_nack_finish(sn, ok != 0, expected_now_ns, prev_ns);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_arq_retransmit_priority_kinds(
    handle: usize,
    sns_ptr: *const u16,
    count: usize,
    out_kinds: *mut u8,
) {
    if count == 0 || sns_ptr.is_null() || out_kinds.is_null() {
        return;
    }
    let c = &*(handle as *const MdArqCore);
    let sns = std::slice::from_raw_parts(sns_ptr, count);
    let kinds = c.retransmit_priority_kinds(sns);
    let out = std::slice::from_raw_parts_mut(out_kinds, count);
    for (o, k) in out.iter_mut().zip(kinds) {
        *o = if k { 1 } else { 0 };
    }
}

/// Returns status: 0=jobs packed, 1=ttl_expired, 2=retry_exceeded.
/// Packed jobs: u32 count, then per job: u16 sn, u8 comp, u8 high_prio, u32 len, [u8; len].
#[no_mangle]
pub unsafe extern "C" fn hiddify_md_arq_scan_data_rtx(
    handle: usize,
    now_ns: i64,
    draining: u8,
    out_packed: *mut HiddifyBuf,
) -> i32 {
    let c = &*(handle as *const MdArqCore);
    match c.scan_data_retransmits(now_ns, draining != 0) {
        DataRtxScanResult::TtlExpired => 1,
        DataRtxScanResult::RetryExceeded => 2,
        DataRtxScanResult::Jobs(jobs) => {
            if jobs.is_empty() {
                *out_packed = HiddifyBuf::empty();
                return 0;
            }
            let mut out = Vec::with_capacity(4 + jobs.len() * 16);
            out.extend_from_slice(&(jobs.len() as u32).to_ne_bytes());
            for j in jobs {
                out.extend_from_slice(&j.sn.to_ne_bytes());
                out.push(j.compression_type);
                out.push(if j.high_priority { 1 } else { 0 });
                out.extend_from_slice(&(j.data.len() as u32).to_ne_bytes());
                out.extend_from_slice(&j.data);
            }
            *out_packed = HiddifyBuf::from_vec(out);
            0
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_arq_mark_data_rtx(
    handle: usize,
    sn: u16,
    now_ns: i64,
    draining: u8,
) {
    let c = &mut *(handle as *mut MdArqCore);
    c.mark_data_retransmitted(sn, now_ns, draining != 0);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_arq_rcv_insert(
    handle: usize,
    sn: u16,
    data_ptr: *const u8,
    data_len: usize,
) -> u8 {
    let c = &mut *(handle as *mut MdArqCore);
    let data = slice_from_raw(data_ptr, data_len).to_vec();
    c.rcv_insert(sn, data)
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_arq_rcv_has_ready(handle: usize) -> u8 {
    let c = &*(handle as *const MdArqCore);
    if c.rcv_has_ready() { 1 } else { 0 }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_arq_rcv_contiguous_ready(handle: usize) -> usize {
    let c = &*(handle as *const MdArqCore);
    c.rcv_contiguous_ready()
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_arq_rcv_drain_contiguous(
    handle: usize,
    out_chunks: *mut usize,
    out_data: *mut HiddifyBuf,
) {
    let c = &mut *(handle as *mut MdArqCore);
    let (cnt, data) = c.rcv_drain_contiguous();
    *out_chunks = cnt;
    *out_data = HiddifyBuf::from_vec(data);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_arq_nack_on_receive(
    handle: usize,
    sn: u16,
    now_ns: i64,
    out_sns: *mut HiddifyBuf,
) {
    let c = &mut *(handle as *mut MdArqCore);
    let sns = c.nack_candidates_on_receive(sn, now_ns);
    *out_sns = pack_u16s(&sns);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_arq_nack_gap_recovery(
    handle: usize,
    now_ns: i64,
    out_sns: *mut HiddifyBuf,
) {
    let c = &mut *(handle as *mut MdArqCore);
    let sns = c.nack_gap_recovery_candidates(now_ns);
    *out_sns = pack_u16s(&sns);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_arq_nack_note_sent(handle: usize, sn: u16, now_ns: i64) {
    let c = &mut *(handle as *mut MdArqCore);
    c.note_nack_sent(sn, now_ns);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_arq_nack_clear_sn(handle: usize, sn: u16) {
    let c = &mut *(handle as *mut MdArqCore);
    c.first_nack_seen.remove(&sn);
    c.last_nack_sent.remove(&sn);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_arq_ctrl_has_key(
    handle: usize,
    packet_type: u8,
    seq_num: u16,
    frag_id: u8,
) -> u8 {
    let c = &*(handle as *const MdArqCore);
    if c.ctrl_has_key(packet_type, seq_num, frag_id) { 1 } else { 0 }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_arq_ctrl_insert(
    handle: usize,
    packet_type: u8,
    seq_num: u16,
    frag_id: u8,
    total_frags: u8,
    ack_type: u8,
    priority: i32,
    ttl_ns: i64,
    payload_ptr: *const u8,
    payload_len: usize,
    now_ns: i64,
    enqueue_ok: u8,
) -> u8 {
    let c = &mut *(handle as *mut MdArqCore);
    let payload = slice_from_raw(payload_ptr, payload_len).to_vec();
    if c.ctrl_insert(
        packet_type,
        seq_num,
        frag_id,
        total_frags,
        ack_type,
        priority,
        ttl_ns,
        payload,
        now_ns,
        enqueue_ok != 0,
    ) {
        1
    } else {
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_arq_ctrl_clear_key(
    handle: usize,
    packet_type: u8,
    seq_num: u16,
    frag_id: u8,
) {
    let c = &mut *(handle as *mut MdArqCore);
    c.ctrl_clear_key(packet_type, seq_num, frag_id);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_arq_ctrl_ack(
    handle: usize,
    origin_ptype: u8,
    seq_num: u16,
    frag_id: u8,
    is_close_stream: u8,
    now_ns: i64,
    out_sample_eligible: *mut u8,
    out_sample_ns: *mut i64,
) -> u8 {
    let c = &mut *(handle as *mut MdArqCore);
    let (tracked, elig, sample) =
        c.ctrl_ack(origin_ptype, seq_num, frag_id, is_close_stream != 0, now_ns);
    *out_sample_eligible = if elig { 1 } else { 0 };
    *out_sample_ns = sample;
    if tracked { 1 } else { 0 }
}

/// Returns 0=jobs packed, >0=expired reason_kind (1/2/3) with out_expired_ptype set.
#[no_mangle]
pub unsafe extern "C" fn hiddify_md_arq_scan_ctrl_rtx(
    handle: usize,
    now_ns: i64,
    out_expired_ptype: *mut u8,
    out_packed: *mut HiddifyBuf,
) -> i32 {
    let c = &mut *(handle as *mut MdArqCore);
    match c.scan_control_retransmits(now_ns) {
        ControlRtxScanResult::Expired {
            packet_type,
            reason_kind,
        } => {
            *out_expired_ptype = packet_type;
            reason_kind as i32
        }
        ControlRtxScanResult::Jobs(jobs) => {
            if jobs.is_empty() {
                *out_packed = HiddifyBuf::empty();
                return 0;
            }
            let mut out = Vec::with_capacity(4 + jobs.len() * 28);
            out.extend_from_slice(&(jobs.len() as u32).to_ne_bytes());
            for j in jobs {
                out.extend_from_slice(&j.key.to_ne_bytes());
                out.extend_from_slice(&j.priority.to_ne_bytes());
                out.push(j.packet_type);
                out.extend_from_slice(&j.seq_num.to_ne_bytes());
                out.push(j.frag_id);
                out.push(j.total_frags);
                out.extend_from_slice(&j.ttl_ns.to_ne_bytes());
                out.extend_from_slice(&(j.payload.len() as u32).to_ne_bytes());
                out.extend_from_slice(&j.payload);
            }
            *out_packed = HiddifyBuf::from_vec(out);
            0
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_arq_mark_ctrl_rtx(handle: usize, key: u32, now_ns: i64) {
    let c = &mut *(handle as *mut MdArqCore);
    c.mark_control_retransmitted(key, now_ns);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_arq_clear_all(handle: usize, clear_control: u8) {
    let c = &mut *(handle as *mut MdArqCore);
    c.clear_all(clear_control != 0);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_arq_clear_outbound(
    handle: usize,
    clear_control: u8,
    out_snd_keys: *mut HiddifyBuf,
    out_nack_keys: *mut HiddifyBuf,
) {
    let c = &mut *(handle as *mut MdArqCore);
    let (sk, nk) = c.clear_outbound(clear_control != 0);
    *out_snd_keys = pack_u16s(&sk);
    *out_nack_keys = pack_u16s(&nk);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_arq_clear_snd_only(
    handle: usize,
    out_snd_keys: *mut HiddifyBuf,
) {
    let c = &mut *(handle as *mut MdArqCore);
    let sk = c.clear_snd_only();
    *out_snd_keys = pack_u16s(&sk);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_arq_clear_rcv_only(handle: usize) {
    let c = &mut *(handle as *mut MdArqCore);
    c.clear_rcv_only();
}

// --- Debug / Whitebox test helpers ---

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_arq_debug_put_snd(
    handle: usize,
    sn: u16,
    item: CMdArqDebugDataItem,
    data_ptr: *const u8,
    data_len: usize,
) {
    let c = &mut *(handle as *mut MdArqCore);
    c.snd_buf.insert(
        sn,
        ArqDataItem {
            data: slice_from_raw(data_ptr, data_len).to_vec(),
            created_at_ns: item.created_at_ns,
            last_sent_at_ns: item.last_sent_at_ns,
            dispatched: item.dispatched != 0,
            last_nack_sent_at_ns: item.last_nack_sent_at_ns,
            retries: item.retries,
            current_rto_ns: item.current_rto_ns,
            sample_eligible: item.sample_eligible != 0,
            compression_type: item.compression_type,
            ttl_ns: item.ttl_ns,
        },
    );
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_arq_debug_get_snd(
    handle: usize,
    sn: u16,
    out_item: *mut CMdArqDebugDataItem,
) -> u8 {
    let c = &*(handle as *const MdArqCore);
    let Some(i) = c.snd_buf.get(&sn) else {
        return 0;
    };
    *out_item = CMdArqDebugDataItem {
        created_at_ns: i.created_at_ns,
        last_sent_at_ns: i.last_sent_at_ns,
        dispatched: if i.dispatched { 1 } else { 0 },
        last_nack_sent_at_ns: i.last_nack_sent_at_ns,
        retries: i.retries,
        current_rto_ns: i.current_rto_ns,
        sample_eligible: if i.sample_eligible { 1 } else { 0 },
        compression_type: i.compression_type,
        ttl_ns: i.ttl_ns,
    };
    1
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_arq_debug_put_rcv(
    handle: usize,
    sn: u16,
    data_ptr: *const u8,
    data_len: usize,
) {
    let c = &mut *(handle as *mut MdArqCore);
    c.rcv_buf
        .insert(sn, slice_from_raw(data_ptr, data_len).to_vec());
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_arq_debug_put_ctrl(
    handle: usize,
    key: u32,
    item: CMdArqDebugCtrlItem,
    payload_ptr: *const u8,
    payload_len: usize,
) {
    let c = &mut *(handle as *mut MdArqCore);
    c.control_snd_buf.insert(
        key,
        ArqControlItem {
            packet_type: item.packet_type,
            seq_num: item.seq_num,
            frag_id: item.frag_id,
            total_frags: item.total_frags,
            ack_type: item.ack_type,
            payload: slice_from_raw(payload_ptr, payload_len).to_vec(),
            priority: item.priority,
            created_at_ns: item.created_at_ns,
            last_sent_at_ns: item.last_sent_at_ns,
            dispatched: item.dispatched != 0,
            retries: item.retries,
            current_rto_ns: item.current_rto_ns,
            sample_eligible: item.sample_eligible != 0,
            ttl_ns: item.ttl_ns,
        },
    );
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_md_arq_debug_get_ctrl(
    handle: usize,
    key: u32,
    out_item: *mut CMdArqDebugCtrlItem,
) -> u8 {
    let c = &*(handle as *const MdArqCore);
    let Some(i) = c.control_snd_buf.get(&key) else {
        return 0;
    };
    *out_item = CMdArqDebugCtrlItem {
        packet_type: i.packet_type,
        seq_num: i.seq_num,
        frag_id: i.frag_id,
        total_frags: i.total_frags,
        ack_type: i.ack_type,
        priority: i.priority,
        created_at_ns: i.created_at_ns,
        last_sent_at_ns: i.last_sent_at_ns,
        dispatched: if i.dispatched { 1 } else { 0 },
        retries: i.retries,
        current_rto_ns: i.current_rto_ns,
        sample_eligible: if i.sample_eligible { 1 } else { 0 },
        ttl_ns: i.ttl_ns,
    };
    1
}
