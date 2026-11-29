#[inline]
pub fn fold(mut sum: u64) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

#[inline]
pub fn checksum_sum(data: &[u8], initial: u16) -> u16 {
    let mut sum = initial as u64;
    let mut chunks = data.chunks_exact(2);
    for pair in &mut chunks {
        sum += u16::from_be_bytes([pair[0], pair[1]]) as u64;
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += ((last as u16) << 8) as u64;
    }
    fold(sum)
}

#[inline]
pub fn combine(first: u16, second: u16) -> u16 {
    fold((first as u64) + (second as u64))
}

#[inline]
pub fn pseudo_header_checksum(protocol: u8, src: &[u8], dst: &[u8], length: u16) -> u16 {
    let mut sum = checksum_sum(src, 0) as u64;
    sum += checksum_sum(dst, 0) as u64;
    sum += protocol as u64;
    sum += length as u64;
    fold(sum)
}

#[inline]
pub fn update_checksum_delta(current: u16, delta: u64) -> u16 {
    !fold(((!current) as u64) + delta)
}

#[inline]
pub fn delta_u16(previous: u16, next: u16) -> u64 {
    if previous == next {
        return 0;
    }
    ((!previous) as u64) + (next as u64)
}

#[inline]
pub fn rewrite_address_delta(field: &mut [u8], new_addr: &[u8]) -> u64 {
    if field.len() != new_addr.len() || field == new_addr {
        return 0;
    }
    let mut delta = 0u64;
    let mut offset = 0usize;
    while offset + 4 <= field.len() {
        let old_w = u32::from_be_bytes([
            field[offset],
            field[offset + 1],
            field[offset + 2],
            field[offset + 3],
        ]);
        let new_w = u32::from_be_bytes([
            new_addr[offset],
            new_addr[offset + 1],
            new_addr[offset + 2],
            new_addr[offset + 3],
        ]);
        delta += ((!old_w) as u64) + (new_w as u64);
        offset += 4;
    }
    field.copy_from_slice(new_addr);
    delta
}
