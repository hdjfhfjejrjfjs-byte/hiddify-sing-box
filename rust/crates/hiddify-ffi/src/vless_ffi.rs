use std::slice;

use hiddify_vless_enc::{
    create_padding, decode_header, decode_length, encode_header, increase_nonce, parse_padding,
    ClientCore, ClientHandshakeBegin, ClientOneRttPending, ServerCore, ServerStage1,
    ServerZeroRttOutcome, VlessAead, VlessCipher, VlessCtr,
};

use crate::{slice_from_raw, write_err, HiddifyBuf};

pub(crate) fn unpack_byte_slices(mut raw: &[u8]) -> Vec<Vec<u8>> {
    if raw.len() < 4 {
        return Vec::new();
    }
    let count = u32::from_ne_bytes(raw[..4].try_into().unwrap()) as usize;
    raw = &raw[4..];
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        if raw.len() < 4 {
            break;
        }
        let n = u32::from_ne_bytes(raw[..4].try_into().unwrap()) as usize;
        raw = &raw[4..];
        if raw.len() < n {
            break;
        }
        out.push(raw[..n].to_vec());
        raw = &raw[n..];
    }
    out
}

pub(crate) fn pack_byte_slices(items: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = 4 + items.iter().map(|b| 4 + b.len()).sum::<usize>();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&(items.len() as u32).to_ne_bytes());
    for b in items {
        out.extend_from_slice(&(b.len() as u32).to_ne_bytes());
        out.extend_from_slice(b);
    }
    out
}

fn pack_triples(items: &[[i32; 3]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(items.len() * 12);
    for t in items {
        for v in t {
            out.extend_from_slice(&v.to_ne_bytes());
        }
    }
    out
}

fn unpack_triples(raw: &[u8]) -> Vec<[i32; 3]> {
    raw.chunks_exact(12)
        .map(|c| {
            [
                i32::from_ne_bytes(c[0..4].try_into().unwrap()),
                i32::from_ne_bytes(c[4..8].try_into().unwrap()),
                i32::from_ne_bytes(c[8..12].try_into().unwrap()),
            ]
        })
        .collect()
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vless_parse_padding(
    pad_ptr: *const u8,
    pad_len: usize,
    out_lens: *mut HiddifyBuf,
    out_gaps: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let Ok(s) = std::str::from_utf8(slice_from_raw(pad_ptr, pad_len)) else {
        return write_err(out_err, "invalid utf8 padding".to_string());
    };
    match parse_padding(s) {
        Ok((lens, gaps)) => {
            *out_lens = HiddifyBuf::from_vec(pack_triples(&lens));
            *out_gaps = HiddifyBuf::from_vec(pack_triples(&gaps));
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vless_create_padding(
    lens_ptr: *const u8,
    lens_len: usize,
    gaps_ptr: *const u8,
    gaps_len: usize,
    out_total: *mut usize,
    out_lens: *mut HiddifyBuf,
    out_gaps_ms: *mut HiddifyBuf,
) {
    let plens = unpack_triples(slice_from_raw(lens_ptr, lens_len));
    let pgaps = unpack_triples(slice_from_raw(gaps_ptr, gaps_len));
    let (total, lens, gaps) = create_padding(&plens, &pgaps);
    *out_total = total;
    let mut b_lens = Vec::with_capacity(lens.len() * 8);
    for l in lens {
        b_lens.extend_from_slice(&(l as u64).to_ne_bytes());
    }
    let mut b_gaps = Vec::with_capacity(gaps.len() * 8);
    for g in gaps {
        b_gaps.extend_from_slice(&g.to_ne_bytes());
    }
    *out_lens = HiddifyBuf::from_vec(b_lens);
    *out_gaps_ms = HiddifyBuf::from_vec(b_gaps);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vless_increase_nonce(nonce: *mut u8) {
    let arr = &mut *(nonce as *mut [u8; 12]);
    increase_nonce(arr);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vless_encode_header(hdr: *mut u8, l: usize) {
    let slice = slice::from_raw_parts_mut(hdr, 5);
    encode_header(slice, l);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vless_decode_header(hdr: *const u8, out_len: *mut usize) -> i32 {
    let slice = slice::from_raw_parts(hdr, 5);
    let (l, valid) = decode_header(slice);
    *out_len = l;
    if valid { 0 } else { -1 }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vless_cipher_new(
    ctx_ptr: *const u8,
    ctx_len: usize,
    key_ptr: *const u8,
    key_len: usize,
    use_aes: u8,
) -> usize {
    let c = VlessCipher::new(
        slice_from_raw(ctx_ptr, ctx_len),
        slice_from_raw(key_ptr, key_len),
        use_aes != 0,
    );
    Box::into_raw(Box::new(c)) as usize
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vless_cipher_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut VlessCipher));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vless_cipher_seal(
    handle: usize,
    nonce_ptr: *const u8,
    pt_ptr: *const u8,
    pt_len: usize,
    aad_ptr: *const u8,
    aad_len: usize,
    out_buf: *mut HiddifyBuf,
) {
    let c = &*(handle as *const VlessCipher);
    let nonce = &*(nonce_ptr as *const [u8; 12]);
    let sealed = c.seal(
        nonce,
        slice_from_raw(pt_ptr, pt_len),
        slice_from_raw(aad_ptr, aad_len),
    );
    *out_buf = HiddifyBuf::from_vec(sealed);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vless_cipher_open(
    handle: usize,
    nonce_ptr: *const u8,
    ct_ptr: *const u8,
    ct_len: usize,
    aad_ptr: *const u8,
    aad_len: usize,
    out_buf: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let c = &*(handle as *const VlessCipher);
    let nonce = &*(nonce_ptr as *const [u8; 12]);
    match c.open(
        nonce,
        slice_from_raw(ct_ptr, ct_len),
        slice_from_raw(aad_ptr, aad_len),
    ) {
        Ok(pt) => {
            *out_buf = HiddifyBuf::from_vec(pt);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vless_ctr_new(
    key_ptr: *const u8,
    key_len: usize,
    iv_ptr: *const u8,
    iv_len: usize,
    out_handle: *mut usize,
    out_err: *mut HiddifyBuf,
) -> i32 {
    match VlessCtr::new(slice_from_raw(key_ptr, key_len), slice_from_raw(iv_ptr, iv_len)) {
        Ok(ctr) => {
            *out_handle = Box::into_raw(Box::new(ctr)) as usize;
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vless_ctr_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut VlessCtr));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vless_ctr_xor(handle: usize, ptr: *mut u8, len: usize) {
    if handle == 0 || ptr.is_null() || len == 0 {
        return;
    }
    let ctr = &mut *(handle as *mut VlessCtr);
    ctr.xor_key_stream(slice::from_raw_parts_mut(ptr, len));
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vless_ctr_process_headers(
    handle: usize,
    is_write: u8,
    skip: *mut usize,
    hdr_buf: *mut u8,
    hdr_len: *mut u8,
    data_ptr: *mut u8,
    data_len: usize,
) {
    if handle == 0 || data_ptr.is_null() || data_len == 0 {
        return;
    }
    let ctr = &mut *(handle as *mut VlessCtr);
    let hdr_arr = &mut *(hdr_buf as *mut [u8; 5]);
    let data = slice::from_raw_parts_mut(data_ptr, data_len);
    ctr.process_headers(is_write != 0, &mut *skip, hdr_arr, &mut *hdr_len, data);
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vless_client_new(
    keys_ptr: *const u8,
    keys_len: usize,
    xor_mode: u32,
    seconds: u32,
    pad_ptr: *const u8,
    pad_len: usize,
    out_handle: *mut usize,
    out_hash32s: *mut HiddifyBuf,
    out_relays_len: *mut usize,
    out_lens: *mut HiddifyBuf,
    out_gaps: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let keys = unpack_byte_slices(slice_from_raw(keys_ptr, keys_len));
    let Ok(pad) = std::str::from_utf8(slice_from_raw(pad_ptr, pad_len)) else {
        return write_err(out_err, "invalid utf8 padding".to_string());
    };
    match ClientCore::init(keys, xor_mode, seconds, pad) {
        Ok(core) => {
            let mut hbuf = Vec::with_capacity(core.hash32s.len() * 32);
            for h in &core.hash32s {
                hbuf.extend_from_slice(h);
            }
            *out_hash32s = HiddifyBuf::from_vec(hbuf);
            *out_relays_len = core.relays_length;
            *out_lens = HiddifyBuf::from_vec(pack_triples(&core.padding_lens));
            *out_gaps = HiddifyBuf::from_vec(pack_triples(&core.padding_gaps));
            *out_handle = Box::into_raw(Box::new(core)) as usize;
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vless_client_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut ClientCore));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vless_client_begin(
    handle: usize,
    use_aes: u8,
    has_ticket: u8,
    pfs_ptr: *const u8,
    pfs_len: usize,
    ticket_ptr: *const u8,
    out_is_0rtt: *mut u8,
    out_iv: *mut u8,
    out_united_key: *mut HiddifyBuf,
    out_wire: *mut HiddifyBuf,
    out_gaps_ms: *mut HiddifyBuf,
    out_sub_handle: *mut usize,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let core = &*(handle as *const ClientCore);
    let ticket_opt = if has_ticket != 0 && !ticket_ptr.is_null() {
        let t = &*(ticket_ptr as *const [u8; 16]);
        Some((slice_from_raw(pfs_ptr, pfs_len), t))
    } else {
        None
    };
    match core.begin_handshake(use_aes != 0, ticket_opt) {
        Ok(ClientHandshakeBegin::ZeroRtt {
            iv,
            united_key,
            pre_write,
            write_cipher,
        }) => {
            *out_is_0rtt = 1;
            slice::from_raw_parts_mut(out_iv, 16).copy_from_slice(&iv);
            *out_united_key = HiddifyBuf::from_vec(united_key);
            *out_wire = HiddifyBuf::from_vec(pre_write);
            *out_gaps_ms = HiddifyBuf::empty();
            *out_sub_handle = Box::into_raw(Box::new(write_cipher)) as usize;
            0
        }
        Ok(ClientHandshakeBegin::OneRtt {
            chunks,
            gaps_ms,
            pending,
        }) => {
            *out_is_0rtt = 0;
            slice::from_raw_parts_mut(out_iv, 16).copy_from_slice(&pending.iv);
            *out_united_key = HiddifyBuf::empty();
            *out_wire = HiddifyBuf::from_vec(pack_byte_slices(&chunks));
            let mut gbuf = Vec::with_capacity(gaps_ms.len() * 8);
            for g in gaps_ms {
                gbuf.extend_from_slice(&g.to_ne_bytes());
            }
            *out_gaps_ms = HiddifyBuf::from_vec(gbuf);
            *out_sub_handle = Box::into_raw(pending) as usize;
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vless_client_pending_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut ClientOneRttPending));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vless_client_finish_1rtt(
    pending_handle: usize,
    reply_ptr: *const u8,
    reply_len: usize,
    out_iv: *mut u8,
    out_united_key: *mut HiddifyBuf,
    out_pfs_key: *mut HiddifyBuf,
    out_ticket: *mut u8,
    out_seconds: *mut usize,
    out_peer_pad_len: *mut usize,
    out_write_cipher: *mut usize,
    out_write_nonce: *mut u8,
    out_peer_cipher: *mut usize,
    out_peer_nonce: *mut u8,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let pending = *Box::from_raw(pending_handle as *mut ClientOneRttPending);
    match ClientCore::finish_1rtt(pending, slice_from_raw(reply_ptr, reply_len)) {
        Ok(fin) => {
            slice::from_raw_parts_mut(out_iv, 16).copy_from_slice(&fin.iv);
            *out_united_key = HiddifyBuf::from_vec(fin.united_key);
            *out_pfs_key = HiddifyBuf::from_vec(fin.pfs_key);
            slice::from_raw_parts_mut(out_ticket, 16).copy_from_slice(&fin.ticket);
            *out_seconds = fin.seconds;
            *out_peer_pad_len = fin.peer_padding_len;
            *out_write_cipher = Box::into_raw(Box::new(fin.write_cipher)) as usize;
            slice::from_raw_parts_mut(out_write_nonce, 12).copy_from_slice(&fin.write_nonce);
            *out_peer_cipher = Box::into_raw(Box::new(fin.peer_cipher)) as usize;
            slice::from_raw_parts_mut(out_peer_nonce, 12).copy_from_slice(&fin.peer_nonce);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vless_server_new(
    skeys_ptr: *const u8,
    skeys_len: usize,
    xor_mode: u32,
    seconds_from: i64,
    seconds_to: i64,
    pad_ptr: *const u8,
    pad_len: usize,
    out_handle: *mut usize,
    out_pkeys_packed: *mut HiddifyBuf,
    out_hash32s: *mut HiddifyBuf,
    out_relays_len: *mut usize,
    out_lens: *mut HiddifyBuf,
    out_gaps: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let skeys = unpack_byte_slices(slice_from_raw(skeys_ptr, skeys_len));
    let Ok(pad) = std::str::from_utf8(slice_from_raw(pad_ptr, pad_len)) else {
        return write_err(out_err, "invalid utf8 padding".to_string());
    };
    match ServerCore::init(skeys, xor_mode, seconds_from, seconds_to, pad) {
        Ok(core) => {
            *out_pkeys_packed = HiddifyBuf::from_vec(pack_byte_slices(&core.nfs_pkeys_bytes));
            let mut hbuf = Vec::with_capacity(core.hash32s.len() * 32);
            for h in &core.hash32s {
                hbuf.extend_from_slice(h);
            }
            *out_hash32s = HiddifyBuf::from_vec(hbuf);
            *out_relays_len = core.relays_length;
            *out_lens = HiddifyBuf::from_vec(pack_triples(&core.padding_lens));
            *out_gaps = HiddifyBuf::from_vec(pack_triples(&core.padding_gaps));
            *out_handle = Box::into_raw(Box::new(core)) as usize;
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vless_server_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut ServerCore));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vless_server_prune(handle: usize, minute: i64) {
    if handle != 0 {
        let core = &*(handle as *const ServerCore);
        core.prune_minute(minute);
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vless_server_stage1(
    handle: usize,
    iv_relays_ptr: *const u8,
    iv_relays_len: usize,
    enc_len_ptr: *const u8,
    enc_len_len: usize,
    out_stage1_handle: *mut usize,
    out_length: *mut usize,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let core = &*(handle as *const ServerCore);
    match core.decode_stage1(
        slice_from_raw(iv_relays_ptr, iv_relays_len),
        slice_from_raw(enc_len_ptr, enc_len_len),
    ) {
        Ok(s1) => {
            *out_length = s1.length;
            *out_stage1_handle = Box::into_raw(Box::new(s1)) as usize;
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vless_server_stage1_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut ServerStage1));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vless_server_finish_0rtt(
    handle: usize,
    stage1_handle: usize,
    enc_ticket_ptr: *const u8,
    enc_ticket_len: usize,
    out_expired: *mut u8,
    out_iv: *mut u8,
    out_use_aes: *mut u8,
    out_united_key: *mut HiddifyBuf,
    out_pre_write: *mut u8,
    out_write_cipher: *mut usize,
    out_peer_cipher: *mut usize,
    out_noise: *mut HiddifyBuf,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let core = &*(handle as *const ServerCore);
    let stage1 = *Box::from_raw(stage1_handle as *mut ServerStage1);
    match core.finish_0rtt(stage1, slice_from_raw(enc_ticket_ptr, enc_ticket_len)) {
        Ok(ServerZeroRttOutcome::Success {
            iv,
            use_aes,
            united_key,
            pre_write,
            write_cipher,
            peer_cipher,
        }) => {
            *out_expired = 0;
            slice::from_raw_parts_mut(out_iv, 16).copy_from_slice(&iv);
            *out_use_aes = if use_aes { 1 } else { 0 };
            *out_united_key = HiddifyBuf::from_vec(united_key);
            slice::from_raw_parts_mut(out_pre_write, 16).copy_from_slice(&pre_write);
            *out_write_cipher = Box::into_raw(Box::new(write_cipher)) as usize;
            *out_peer_cipher = Box::into_raw(Box::new(peer_cipher)) as usize;
            *out_noise = HiddifyBuf::empty();
            0
        }
        Ok(ServerZeroRttOutcome::ExpiredTicket { noise }) => {
            *out_expired = 1;
            *out_noise = HiddifyBuf::from_vec(noise);
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vless_server_finish_1rtt_hello(
    handle: usize,
    stage1_handle: usize,
    enc_pfs_ptr: *const u8,
    enc_pfs_len: usize,
    now_sec: i64,
    out_iv: *mut u8,
    out_ticket: *mut u8,
    out_use_aes: *mut u8,
    out_united_key: *mut HiddifyBuf,
    out_write_cipher: *mut usize,
    out_write_nonce: *mut u8,
    out_peer_cipher: *mut usize,
    out_peer_nonce: *mut u8,
    out_chunks: *mut HiddifyBuf,
    out_gaps_ms: *mut HiddifyBuf,
    out_nfs_aead_handle: *mut usize,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let core = &*(handle as *const ServerCore);
    let stage1 = *Box::from_raw(stage1_handle as *mut ServerStage1);
    match core.finish_1rtt_hello(
        stage1,
        slice_from_raw(enc_pfs_ptr, enc_pfs_len),
        now_sec,
    ) {
        Ok(out) => {
            slice::from_raw_parts_mut(out_iv, 16).copy_from_slice(&out.iv);
            slice::from_raw_parts_mut(out_ticket, 16).copy_from_slice(&out.ticket);
            *out_use_aes = if out.use_aes { 1 } else { 0 };
            *out_united_key = HiddifyBuf::from_vec(out.united_key);
            *out_write_cipher = Box::into_raw(Box::new(out.write_cipher)) as usize;
            slice::from_raw_parts_mut(out_write_nonce, 12).copy_from_slice(&out.write_nonce);
            *out_peer_cipher = Box::into_raw(Box::new(out.peer_cipher)) as usize;
            slice::from_raw_parts_mut(out_peer_nonce, 12).copy_from_slice(&out.peer_nonce);
            *out_chunks = HiddifyBuf::from_vec(pack_byte_slices(&out.server_hello_chunks));
            let mut gbuf = Vec::with_capacity(out.gaps_ms.len() * 8);
            for g in out.gaps_ms {
                gbuf.extend_from_slice(&g.to_ne_bytes());
            }
            *out_gaps_ms = HiddifyBuf::from_vec(gbuf);
            *out_nfs_aead_handle = Box::into_raw(Box::new(out.nfs_aead)) as usize;
            0
        }
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vless_nfs_aead_free(handle: usize) {
    if handle != 0 {
        drop(Box::from_raw(handle as *mut VlessAead));
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vless_nfs_aead_open_len(
    handle: usize,
    enc_len_ptr: *const u8,
    enc_len_len: usize,
    out_pad_len: *mut usize,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let aead = &mut *(handle as *mut VlessAead);
    match aead.open_auto(slice_from_raw(enc_len_ptr, enc_len_len), &[]) {
        Ok(dec) if dec.len() >= 2 => {
            *out_pad_len = decode_length(&dec[..2]);
            0
        }
        Ok(_) => write_err(out_err, "invalid decrypted length".to_string()),
        Err(e) => write_err(out_err, e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hiddify_vless_nfs_aead_verify_pad(
    handle: usize,
    enc_pad_ptr: *const u8,
    enc_pad_len: usize,
    out_err: *mut HiddifyBuf,
) -> i32 {
    let aead = &mut *(handle as *mut VlessAead);
    match aead.open_auto(slice_from_raw(enc_pad_ptr, enc_pad_len), &[]) {
        Ok(_) => 0,
        Err(e) => write_err(out_err, e),
    }
}
