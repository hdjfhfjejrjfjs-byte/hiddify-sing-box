use hiddify_dns_tunnel::soar_session::{
    decode_pn, Ctrl, RangeSet, SessionCore, SessionEvent, Span, StreamConfig,
};

use crate::{slice_from_raw, write_err, HiddifyBuf};

pub type CSoarAcceptCb = unsafe extern "C" fn(ctx: usize) -> u8;

fn encode_events(events: &[SessionEvent]) -> HiddifyBuf {
    if events.is_empty() {
        return HiddifyBuf::empty();
    }
    let mut out = Vec::with_capacity(4 + events.len() * 18);
    out.extend_from_slice(&(events.len() as u32).to_ne_bytes());
    for ev in events {
        let (kind, aux, v1, v2) = match *ev {
            SessionEvent::StreamCreated(id) => (1u8, 0u8, id, 0u64),
            SessionEvent::StreamOpened(id) => (2, 0, id, 0),
            SessionEvent::StreamReadReady(id) => (3, 0, id, 0),
            SessionEvent::StreamWriteReady(id) => (4, 0, id, 0),
            SessionEvent::StreamKilled(id) => (5, 0, id, 0),
            SessionEvent::StreamAborted { id, err_kind } => (6, err_kind, id, 0),
            SessionEvent::StreamRemoved(id) => (7, 0, id, 0),
            SessionEvent::SlotReturn => (8, 0, 0, 0),
            SessionEvent::LostUnknown(up) => (9, 0, up, 0),
            SessionEvent::SessionClosed { err_kind, code } => (10, err_kind, code, 0),
        };
        out.push(kind);
        out.push(aux);
        out.extend_from_slice(&v1.to_ne_bytes());
        out.extend_from_slice(&v2.to_ne_bytes());
    }
    HiddifyBuf::from_vec(out)
}

#[repr(C)]
pub struct CSoarSessionStats {
    pub streams: usize,
    pub sent: usize,
    pub ctrl_q: usize,
    pub lost_q: usize,
    pub to_ack: usize,
    pub largest_recv: u64,
    pub have_recv: u8,
    pub rx_data: u8,
    pub closed: u8,
    pub next_pn: u64,
}

#[repr(C)]
pub struct CSoarBuildOut {
    pub pn: u64,
    pub data: u8,
    pub has_pkt: u8,
    pub stream_count: usize,
    pub bytes: HiddifyBuf,
}

#[repr(C)]
pub struct CSoarReadOut {
    pub status: u8,
    pub err_kind: u8,
    pub grant: u8,
    pub wake_read: u8,
    pub data: HiddifyBuf,
    pub events: HiddifyBuf,
}

#[repr(C)]
pub struct CSoarWriteOut {
    pub written: usize,
    pub status: u8,
    pub err_kind: u8,
    pub wake_write: u8,
}

#[no_mangle]
pub extern "C" fn hiddify_soar_decode_pn(largest: u64, have: u8, trunc: u16) -> u64 {
    decode_pn(largest, have != 0, trunc)
}

#[no_mangle]
pub extern "C" fn hiddify_soar_sess_new(
    client: u8,
    stream_window: u64,
    send_buffer: usize,
    max_streams: usize,
) -> usize {
    let cfg = StreamConfig {
        stream_window,
        send_buffer,
        max_streams,
    };
    Box::into_raw(Box::new(SessionCore::new(client != 0, cfg))) as usize
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_sess_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut SessionCore));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_sess_stats(handle: usize, out: *mut CSoarSessionStats) {
    let s = &*(handle as *const SessionCore);
    let st = s.stats();
    *out = CSoarSessionStats {
        streams: st.streams,
        sent: st.sent,
        ctrl_q: st.ctrl_q,
        lost_q: st.lost_q,
        to_ack: st.to_ack,
        largest_recv: st.largest_recv,
        have_recv: if st.have_recv { 1 } else { 0 },
        rx_data: if st.rx_data { 1 } else { 0 },
        closed: if st.closed { 1 } else { 0 },
        next_pn: st.next_pn,
    };
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_sess_set_rx_data(handle: usize, v: u8) {
    let s = &mut *(handle as *mut SessionCore);
    s.rx_data = v != 0;
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_sess_alloc_pn(handle: usize) -> u64 {
    let s = &mut *(handle as *mut SessionCore);
    let pn = s.next_pn;
    s.next_pn += 1;
    pn
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_sess_has_sent(handle: usize, pn: u64) -> u8 {
    let s = &*(handle as *const SessionCore);
    if s.sent.contains_key(&pn) { 1 } else { 0 }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_sess_open_stream(
    handle: usize,
    out_id: *mut u64,
    out_err_kind: *mut u8,
    out_events: *mut HiddifyBuf,
) -> i32 {
    let s = &mut *(handle as *mut SessionCore);
    let mut events = Vec::new();
    match s.open_stream(&mut events) {
        Ok(id) => {
            *out_id = id;
            *out_events = encode_events(&events);
            0
        }
        Err(ek) => {
            *out_err_kind = ek;
            *out_events = encode_events(&events);
            -1
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_sess_peer_stream(
    handle: usize,
    id: u64,
    cb_ctx: usize,
    accept_cb: Option<CSoarAcceptCb>,
    out_events: *mut HiddifyBuf,
) -> u8 {
    let s = &mut *(handle as *mut SessionCore);
    let mut events = Vec::new();
    let mut accept_fn = || match accept_cb {
        Some(f) => f(cb_ctx) != 0,
        None => true,
    };
    let ok = s.peer_stream(id, &mut accept_fn, &mut events);
    *out_events = encode_events(&events);
    if ok { 1 } else { 0 }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_sess_queue_ctrl(
    handle: usize,
    typ: u8,
    id: u64,
    val: u64,
    out_events: *mut HiddifyBuf,
) {
    let s = &mut *(handle as *mut SessionCore);
    let mut events = Vec::new();
    s.queue_ctrl(Ctrl { typ, id, val }, &mut events);
    *out_events = encode_events(&events);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_sess_push_ctrl_raw(
    handle: usize,
    typ: u8,
    id: u64,
    val: u64,
) {
    let s = &mut *(handle as *mut SessionCore);
    s.ctrl_q.push(Ctrl { typ, id, val });
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_sess_close(
    handle: usize,
    err_kind: u8,
    code: u64,
    out_events: *mut HiddifyBuf,
) {
    let s = &mut *(handle as *mut SessionCore);
    let mut events = Vec::new();
    s.close_locked(err_kind, code, &mut events);
    *out_events = encode_events(&events);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_sess_receive(
    handle: usize,
    pn: u64,
    frames_ptr: *const u8,
    frames_len: usize,
    now_ns: i64,
    cb_ctx: usize,
    accept_cb: Option<CSoarAcceptCb>,
    out_fresh: *mut u8,
    out_events: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let s = &mut *(handle as *mut SessionCore);
    let frames = slice_from_raw(frames_ptr, frames_len);
    let mut accept_fn = || match accept_cb {
        Some(f) => f(cb_ctx) != 0,
        None => true,
    };
    let (fresh, res) = s.receive(pn, frames, now_ns, &mut accept_fn);
    *out_fresh = if fresh { 1 } else { 0 };
    match res {
        Ok(events) => {
            *out_events = encode_events(&events);
            0
        }
        Err(msg) => {
            *out_events = HiddifyBuf::empty();
            write_err(out_err, msg)
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_sess_build(
    handle: usize,
    prefix_ptr: *const u8,
    prefix_len: usize,
    budget: usize,
    now_ns: i64,
    reply_to: u64,
    out: *mut CSoarBuildOut,
) {
    let s = &mut *(handle as *mut SessionCore);
    let prefix = slice_from_raw(prefix_ptr, prefix_len);
    let res = s.build(prefix, budget, now_ns, reply_to);
    *out = CSoarBuildOut {
        pn: res.pn,
        data: if res.data { 1 } else { 0 },
        has_pkt: if res.has_pkt { 1 } else { 0 },
        stream_count: res.stream_count,
        bytes: HiddifyBuf::from_vec(res.bytes),
    };
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_sess_acked(
    handle: usize,
    pn: u64,
    out_events: *mut HiddifyBuf,
) {
    let s = &mut *(handle as *mut SessionCore);
    let mut events = Vec::new();
    s.acked(pn, &mut events);
    *out_events = encode_events(&events);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_sess_declare_lost(
    handle: usize,
    pn: u64,
    push_lost: u8,
    out_events: *mut HiddifyBuf,
) {
    let s = &mut *(handle as *mut SessionCore);
    let mut events = Vec::new();
    s.declare_lost(pn, &mut events);
    if push_lost != 0 {
        s.lost_q.push(pn);
    }
    *out_events = encode_events(&events);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_sess_declare_lost_before(
    handle: usize,
    now_ns: i64,
    timeout_ns: i64,
    out_events: *mut HiddifyBuf,
) -> usize {
    let s = &mut *(handle as *mut SessionCore);
    let mut events = Vec::new();
    let n = s.declare_lost_before(now_ns, timeout_ns, &mut events);
    *out_events = encode_events(&events);
    n
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_sess_requeue(handle: usize, pn: u64) -> u8 {
    let s = &mut *(handle as *mut SessionCore);
    if s.requeue(pn) { 1 } else { 0 }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_sess_has_data(handle: usize) -> u8 {
    let s = &*(handle as *const SessionCore);
    if s.has_data() { 1 } else { 0 }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_sess_data_in_flight(handle: usize) -> u8 {
    let s = &*(handle as *const SessionCore);
    if s.data_in_flight() { 1 } else { 0 }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_sess_pending_bytes(handle: usize) -> usize {
    let s = &*(handle as *const SessionCore);
    s.pending_bytes()
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_sess_maybe_remove(
    handle: usize,
    id: u64,
    out_events: *mut HiddifyBuf,
) {
    let s = &mut *(handle as *mut SessionCore);
    let mut events = Vec::new();
    s.maybe_remove(id, &mut events);
    *out_events = encode_events(&events);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_stream_append_initial(
    handle: usize,
    id: u64,
    ptr: *const u8,
    len: usize,
) {
    let s = &mut *(handle as *mut SessionCore);
    s.stream_append_initial(id, slice_from_raw(ptr, len));
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_stream_read(
    handle: usize,
    id: u64,
    max_len: usize,
    out: *mut CSoarReadOut,
) {
    let s = &mut *(handle as *mut SessionCore);
    let r = s.stream_read(id, max_len);
    *out = CSoarReadOut {
        status: r.status,
        err_kind: r.err_kind,
        grant: if r.grant { 1 } else { 0 },
        wake_read: if r.wake_read { 1 } else { 0 },
        data: HiddifyBuf::from_vec(r.data),
        events: encode_events(&r.events),
    };
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_stream_write(
    handle: usize,
    id: u64,
    ptr: *const u8,
    len: usize,
    out: *mut CSoarWriteOut,
) {
    let s = &mut *(handle as *mut SessionCore);
    let r = s.stream_write(id, slice_from_raw(ptr, len));
    *out = CSoarWriteOut {
        written: r.written,
        status: r.status,
        err_kind: r.err_kind,
        wake_write: if r.wake_write { 1 } else { 0 },
    };
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_stream_close_write(handle: usize, id: u64) {
    let s = &mut *(handle as *mut SessionCore);
    s.stream_close_write(id);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_stream_close(
    handle: usize,
    id: u64,
    out_events: *mut HiddifyBuf,
) {
    let s = &mut *(handle as *mut SessionCore);
    let events = s.stream_close(id);
    *out_events = encode_events(&events);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_stream_set_serving(handle: usize, id: u64, serving: u8) {
    let s = &mut *(handle as *mut SessionCore);
    s.stream_set_serving(id, serving != 0);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_stream_abort(
    handle: usize,
    id: u64,
    err_kind: u8,
    out_events: *mut HiddifyBuf,
) {
    let s = &mut *(handle as *mut SessionCore);
    let mut events = Vec::new();
    if let Some(st) = s.streams.get_mut(&id) {
        st.abort(err_kind, &mut events);
    }
    *out_events = encode_events(&events);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_stream_is_gone(handle: usize, id: u64) -> u8 {
    let s = &*(handle as *const SessionCore);
    match s.streams.get(&id) {
        Some(st) => {
            if st.reset || st.rclosed { 1 } else { 0 }
        }
        None => 1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_stream_on_acked(
    handle: usize,
    id: u64,
    lo: u64,
    hi: u64,
    fin: u8,
    out_events: *mut HiddifyBuf,
) {
    let s = &mut *(handle as *mut SessionCore);
    let mut events = Vec::new();
    if let Some(st) = s.streams.get_mut(&id) {
        st.on_acked(lo, hi, fin != 0, &mut events);
    }
    s.maybe_remove(id, &mut events);
    *out_events = encode_events(&events);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_stream_on_lost(
    handle: usize,
    id: u64,
    lo: u64,
    hi: u64,
    fin: u8,
) {
    let s = &mut *(handle as *mut SessionCore);
    if let Some(st) = s.streams.get_mut(&id) {
        st.on_lost(lo, hi, fin != 0);
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_stream_done_sending(handle: usize, id: u64) -> u8 {
    let s = &*(handle as *const SessionCore);
    match s.streams.get(&id) {
        Some(st) if st.done_sending() => 1,
        _ => 0,
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_stream_wants_send(handle: usize, id: u64) -> u8 {
    let s = &*(handle as *const SessionCore);
    match s.streams.get(&id) {
        Some(st) if st.wants_send() => 1,
        _ => 0,
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_stream_set_flags(
    handle: usize,
    id: u64,
    set_sfin: i8,
    set_sfin_acked: i8,
    set_rfin: i8,
    set_rclosed: i8,
    set_saborted: i8,
    set_rmax: u64,
) {
    let s = &mut *(handle as *mut SessionCore);
    if let Some(st) = s.streams.get_mut(&id) {
        if set_sfin >= 0 {
            st.sfin = set_sfin != 0;
        }
        if set_sfin_acked >= 0 {
            st.sfin_acked = set_sfin_acked != 0;
        }
        if set_rfin >= 0 {
            st.rfin = set_rfin != 0;
        }
        if set_rclosed >= 0 {
            st.rclosed = set_rclosed != 0;
        }
        if set_saborted >= 0 {
            st.saborted = set_saborted != 0;
        }
        if set_rmax > 0 {
            st.rmax = set_rmax;
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_stream_on_data(
    handle: usize,
    id: u64,
    off: u64,
    ptr: *const u8,
    len: usize,
    fin: u8,
    out_events: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let s = &mut *(handle as *mut SessionCore);
    let mut events = Vec::new();
    let Some(st) = s.streams.get_mut(&id) else {
        return write_err(out_err, "soar: unknown stream".to_string());
    };
    match st.on_data(off, slice_from_raw(ptr, len), fin != 0, &mut events) {
        Ok(()) => {
            *out_events = encode_events(&events);
            0
        }
        Err(msg) => {
            *out_events = HiddifyBuf::empty();
            write_err(out_err, msg.to_string())
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_stream_debug(
    handle: usize,
    id: u64,
    out_rfin: *mut u8,
    out_reset: *mut u8,
    out_ooo_bytes: *mut usize,
    out_ooo_pieces: *mut usize,
    out_rgot_len: *mut usize,
    out_rbuf: *mut HiddifyBuf,
) -> u8 {
    let s = &*(handle as *const SessionCore);
    let Some(st) = s.streams.get(&id) else {
        return 0;
    };
    if !out_rfin.is_null() {
        *out_rfin = if st.rfin { 1 } else { 0 };
    }
    if !out_reset.is_null() {
        *out_reset = if st.reset { 1 } else { 0 };
    }
    if !out_ooo_bytes.is_null() {
        *out_ooo_bytes = st.rooo.values().map(|v| v.len()).sum();
    }
    if !out_ooo_pieces.is_null() {
        *out_ooo_pieces = st.rooo.len();
    }
    if !out_rgot_len.is_null() {
        *out_rgot_len = st.rgot.len();
    }
    if !out_rbuf.is_null() {
        *out_rbuf = HiddifyBuf::from_vec(st.rbuf.clone());
    }
    1
}

fn spans_from_raw(ptr: *const u64, count: usize) -> RangeSet {
    if ptr.is_null() || count == 0 {
        return RangeSet::new();
    }
    let slice = unsafe { std::slice::from_raw_parts(ptr, count * 2) };
    let mut spans = Vec::with_capacity(count);
    for c in slice.chunks_exact(2) {
        spans.push(Span { lo: c[0], hi: c[1] });
    }
    RangeSet { spans }
}

fn spans_to_buf(rs: &RangeSet) -> HiddifyBuf {
    let mut out = Vec::with_capacity(rs.spans.len() * 16);
    for s in &rs.spans {
        out.extend_from_slice(&s.lo.to_ne_bytes());
        out.extend_from_slice(&s.hi.to_ne_bytes());
    }
    HiddifyBuf::from_vec(out)
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_ranges_add(
    spans_ptr: *const u64,
    span_count: usize,
    lo: u64,
    hi: u64,
    out_buf: *mut HiddifyBuf,
) {
    let mut rs = spans_from_raw(spans_ptr, span_count);
    rs.add(lo, hi);
    *out_buf = spans_to_buf(&rs);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_ranges_remove(
    spans_ptr: *const u64,
    span_count: usize,
    lo: u64,
    hi: u64,
    out_buf: *mut HiddifyBuf,
) {
    let mut rs = spans_from_raw(spans_ptr, span_count);
    rs.remove(lo, hi);
    *out_buf = spans_to_buf(&rs);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_ranges_contains(
    spans_ptr: *const u64,
    span_count: usize,
    v: u64,
) -> u8 {
    let rs = spans_from_raw(spans_ptr, span_count);
    if rs.contains(v) { 1 } else { 0 }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_soar_ranges_covered_from(
    spans_ptr: *const u64,
    span_count: usize,
    v: u64,
) -> u64 {
    let rs = spans_from_raw(spans_ptr, span_count);
    rs.covered_from(v)
}
