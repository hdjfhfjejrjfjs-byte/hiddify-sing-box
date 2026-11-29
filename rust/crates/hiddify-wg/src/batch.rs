use std::ptr;

use crate::transport::{WgAead, AEAD_NONCE_SIZE, AEAD_TAG_SIZE};

pub const PADDING_MULTIPLE: usize = 16;
pub const MESSAGE_TRANSPORT_HEADER_SIZE: usize = 16;
pub const AUTO_PADDING: usize = usize::MAX;

#[inline]
pub fn calculate_padding_size(packet_size: usize, mtu: usize) -> usize {
    let mut last_unit = packet_size;
    if mtu == 0 {
        return ((last_unit + PADDING_MULTIPLE - 1) & !(PADDING_MULTIPLE - 1)) - last_unit;
    }
    if last_unit > mtu {
        last_unit %= mtu;
    }
    let mut padded_size = (last_unit + PADDING_MULTIPLE - 1) & !(PADDING_MULTIPLE - 1);
    if padded_size > mtu {
        padded_size = mtu;
    }
    padded_size - last_unit
}

#[repr(C)]
pub struct WgBatchEncryptItem {
    pub aead_handle: usize,
    pub msg_type: u32,
    pub remote_index: u32,
    pub nonce: u64,
    pub padding_size: usize,
    pub mtu: usize,
    pub src_ptr: *const u8,
    pub src_len: usize,
    pub dst_ptr: *mut u8,
    pub dst_cap: usize,
    pub out_len: isize,
}

#[repr(C)]
pub struct WgBatchDecryptItem {
    pub aead_handle: usize,
    pub pkt_ptr: *mut u8,
    pub pkt_len: usize,
    pub out_counter: u64,
    pub out_len: isize,
}

/// Encrypts a batch of WireGuard/AWG transport packets in place (zero extra copy when
/// `src_ptr == dst_ptr + 16`).
///
/// # Safety
/// Every item's `aead_handle` must be a valid `WgAead` pointer (or 0 to mark failed),
/// `src_ptr` valid for `src_len` bytes when `src_len > 0`, and `dst_ptr` valid for
/// `dst_cap` writable bytes.
pub unsafe fn wg_batch_encrypt(items: &mut [WgBatchEncryptItem]) {
    for item in items.iter_mut() {
        if item.aead_handle == 0 || item.dst_ptr.is_null() {
            item.out_len = -1;
            continue;
        }
        if item.src_len > 0 && item.src_ptr.is_null() {
            item.out_len = -1;
            continue;
        }
        let pad = if item.padding_size == AUTO_PADDING {
            calculate_padding_size(item.src_len, item.mtu)
        } else {
            item.padding_size
        };
        let padded_len = match item.src_len.checked_add(pad) {
            Some(v) => v,
            None => {
                item.out_len = -1;
                continue;
            }
        };
        let total_needed = match MESSAGE_TRANSPORT_HEADER_SIZE
            .checked_add(padded_len)
            .and_then(|v| v.checked_add(AEAD_TAG_SIZE))
        {
            Some(v) => v,
            None => {
                item.out_len = -1;
                continue;
            }
        };
        if item.dst_cap < total_needed {
            item.out_len = -1;
            continue;
        }

        let dst = std::slice::from_raw_parts_mut(item.dst_ptr, total_needed);
        dst[0..4].copy_from_slice(&item.msg_type.to_le_bytes());
        dst[4..8].copy_from_slice(&item.remote_index.to_le_bytes());
        dst[8..16].copy_from_slice(&item.nonce.to_le_bytes());

        let payload_ptr = item.dst_ptr.add(MESSAGE_TRANSPORT_HEADER_SIZE);
        if item.src_len > 0 && item.src_ptr != payload_ptr as *const u8 {
            ptr::copy(item.src_ptr, payload_ptr, item.src_len);
        }
        if pad > 0 {
            ptr::write_bytes(payload_ptr.add(item.src_len), 0, pad);
        }

        let mut nonce12 = [0u8; AEAD_NONCE_SIZE];
        nonce12[4..12].copy_from_slice(&item.nonce.to_le_bytes());

        let aead = &*(item.aead_handle as *const WgAead);
        match aead.seal_in_place(
            &nonce12,
            &[],
            &mut dst[MESSAGE_TRANSPORT_HEADER_SIZE..],
            padded_len,
        ) {
            Ok(sealed) => {
                item.out_len = (MESSAGE_TRANSPORT_HEADER_SIZE + sealed) as isize;
            }
            Err(_) => {
                item.out_len = -1;
            }
        }
    }
}

/// Decrypts a batch of WireGuard/AWG transport packets in place.
/// On success, `out_counter` holds the little-endian u64 counter from bytes `[8..16]`
/// and plaintext occupies `pkt_ptr[16 .. 16 + out_len]`.
///
/// # Safety
/// Every item's `aead_handle` must be a valid `WgAead` pointer (or 0), and `pkt_ptr`
/// valid for `pkt_len` writable bytes.
pub unsafe fn wg_batch_decrypt(items: &mut [WgBatchDecryptItem]) {
    for item in items.iter_mut() {
        item.out_counter = 0;
        if item.aead_handle == 0
            || item.pkt_ptr.is_null()
            || item.pkt_len < MESSAGE_TRANSPORT_HEADER_SIZE + AEAD_TAG_SIZE
        {
            item.out_len = -1;
            continue;
        }
        let pkt = std::slice::from_raw_parts_mut(item.pkt_ptr, item.pkt_len);
        let counter = u64::from_le_bytes([
            pkt[8], pkt[9], pkt[10], pkt[11], pkt[12], pkt[13], pkt[14], pkt[15],
        ]);
        item.out_counter = counter;

        let mut nonce12 = [0u8; AEAD_NONCE_SIZE];
        nonce12[4..12].copy_from_slice(&counter.to_le_bytes());

        let ct_len = item.pkt_len - MESSAGE_TRANSPORT_HEADER_SIZE;
        let aead = &*(item.aead_handle as *const WgAead);
        match aead.open_in_place(
            &nonce12,
            &[],
            &mut pkt[MESSAGE_TRANSPORT_HEADER_SIZE..],
            ct_len,
        ) {
            Ok(plain_len) => {
                item.out_len = plain_len as isize;
            }
            Err(_) => {
                item.out_len = -1;
            }
        }
    }
}
