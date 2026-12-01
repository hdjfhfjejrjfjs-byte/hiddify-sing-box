use getrandom::getrandom;

pub const CHARSET_BASE62: &[u8; 62] =
    b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
pub const AVG_HUFFMAN_BYTES_PER_CHAR_BASE62: f64 = 0.8;
pub const VALIDATION_TOLERANCE: i32 = 2;

pub const PADDING_METHOD_REPEAT_X: u8 = 0;
pub const PADDING_METHOD_TOKENISH: u8 = 1;

/// Exact RFC 7541 Appendix B static Huffman bit lengths matching `golang.org/x/net/http2/hpack`.
pub const HUFFMAN_CODE_LEN: [u8; 256] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30,
    28, 28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6,
    5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7,
    6, 6, 6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22,
    23, 22, 23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23,
    23, 24, 22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23,
    22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27,
    27, 26, 24, 25, 19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20,
    21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28,
    27, 27, 27, 27, 27, 26,
];

#[inline]
pub fn huffman_encode_length(s: &[u8]) -> u64 {
    let mut bits = 0u64;
    for &b in s {
        bits += HUFFMAN_CODE_LEN[b as usize] as u64;
    }
    bits.div_ceil(8)
}

/// Unbiased random string sampling over `charset`.
/// Uses `usize` for `limit = 256 - (256 % m)` so powers of two (e.g. `m = 2`) never wrap `u8` to 0.
pub fn rand_string_from_charset(n: isize, charset: &[u8]) -> Option<Vec<u8>> {
    if n <= 0 || charset.is_empty() {
        return None;
    }
    let n = n as usize;
    let m = charset.len();
    let limit = if m >= 256 { 256 } else { 256 - (256 % m) };
    let mut result = Vec::with_capacity(n);
    let mut buf = [0u8; 256];
    while result.len() < n {
        if getrandom(&mut buf).is_err() {
            return None;
        }
        for &rb in &buf {
            let v = rb as usize;
            if v >= limit {
                continue;
            }
            result.push(charset[v % m]);
            if result.len() == n {
                break;
            }
        }
    }
    Some(result)
}

pub fn generate_tokenish_padding_base62(target_huffman_bytes: isize) -> Vec<u8> {
    let mut n = ((target_huffman_bytes as f64) / AVG_HUFFMAN_BYTES_PER_CHAR_BASE62).ceil() as isize;
    if n < 1 {
        n = 1;
    }
    let m = CHARSET_BASE62.len();
    let limit = 256 - (256 % m);
    let initial_len = n as usize;
    let mut out = Vec::with_capacity(initial_len + 150);
    let mut buf = [0u8; 256];
    while out.len() < initial_len {
        if getrandom(&mut buf).is_err() {
            return Vec::new();
        }
        for &rb in &buf {
            let v = rb as usize;
            if v >= limit {
                continue;
            }
            out.push(CHARSET_BASE62[v % m]);
            if out.len() == initial_len {
                break;
            }
        }
    }

    let mut total_bits: u64 = out
        .iter()
        .map(|&b| HUFFMAN_CODE_LEN[b as usize] as u64)
        .sum();
    let mut adjust_char = b'X';
    const MAX_ITER: usize = 150;

    for _ in 0..MAX_ITER {
        let current_len = total_bits.div_ceil(8) as isize;
        let diff = current_len - target_huffman_bytes;
        if diff.abs() <= VALIDATION_TOLERANCE as isize {
            return out;
        }
        if diff < 0 {
            out.push(adjust_char);
            total_bits += HUFFMAN_CODE_LEN[adjust_char as usize] as u64;
            adjust_char = if adjust_char == b'X' { b'Z' } else { b'X' };
        } else {
            if out.len() <= 1 {
                return out;
            }
            if let Some(removed) = out.pop() {
                total_bits -= HUFFMAN_CODE_LEN[removed as usize] as u64;
            }
        }
    }
    out
}

pub fn generate_padding(method: &[u8], length: isize) -> Vec<u8> {
    if length <= 0 {
        return Vec::new();
    }
    if method == b"tokenish" {
        let val = generate_tokenish_padding_base62(length);
        if val.is_empty() {
            return vec![b'X'; length as usize];
        }
        return val;
    }
    vec![b'X'; length as usize]
}

pub fn is_padding_valid(padding_value: &[u8], from: i32, to: i32, method: &[u8]) -> bool {
    if padding_value.is_empty() {
        return false;
    }
    if method == b"tokenish" {
        let n = huffman_encode_length(padding_value) as i64;
        let mut f = (from as i64) - (VALIDATION_TOLERANCE as i64);
        let t = (to as i64) + (VALIDATION_TOLERANCE as i64);
        if f < 0 {
            f = 0;
        }
        return n >= f && n <= t;
    }
    let n = padding_value.len() as i64;
    n >= (from as i64) && n <= (to as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tokenish_padding_bounds_and_power_of_two() {
        let s2 = rand_string_from_charset(64, b"ab").unwrap();
        assert_eq!(s2.len(), 64);
        assert!(s2.iter().all(|&b| b == b'a' || b == b'b'));

        let zero_target = generate_tokenish_padding_base62(0);
        assert_eq!(zero_target.len(), 1);

        for target in [10isize, 100, 500, 1000] {
            let p = generate_padding(b"tokenish", target);
            assert!(is_padding_valid(&p, target as i32, target as i32, b"tokenish"));
        }

        let rx = generate_padding(b"repeat-x", 42);
        assert_eq!(rx, vec![b'X'; 42]);
        assert!(is_padding_valid(&rx, 42, 42, b"repeat-x"));
        assert!(!is_padding_valid(&[], 0, 100, b"repeat-x"));
    }
}
