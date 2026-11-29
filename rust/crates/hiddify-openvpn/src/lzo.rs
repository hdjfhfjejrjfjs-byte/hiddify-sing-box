const LZO_MAX_OFFSET_M2: usize = 0x0800;
const LZO_MAX_OFFSET_M3: usize = 0x4000;
const LZO_MAX_OFFSET_M4: usize = 0xbfff;
const LZO_MAX_LENGTH_M2: usize = 8;
const LZO_MAX_LENGTH_M4: usize = 9;
const LZO_MARKER_M3: u8 = 32;
const LZO_MARKER_M4: u8 = 16;
const LZO_DICT_BITS: usize = 14;
const LZO_DICT_MASK: usize = (1 << LZO_DICT_BITS) - 1;
const LZO_DICT_HIGH: usize = (LZO_DICT_MASK >> 1) + 1;

pub fn compress_lzo_block(input: &[u8]) -> Vec<u8> {
    let input_len = input.len();
    let (mut output, literal_tail_size) = if input_len > LZO_MAX_LENGTH_M2 + 5 {
        compress_lzo_block_core(input)
    } else {
        (Vec::new(), input_len)
    };
    if literal_tail_size > 0 {
        let literal_start = input_len - literal_tail_size;
        append_lzo_literal(&mut output, &input[literal_start..]);
    }
    output.extend_from_slice(&[LZO_MARKER_M4 | 1, 0, 0]);
    output
}

fn compress_lzo_block_core(input: &[u8]) -> (Vec<u8>, usize) {
    let input_len = input.len();
    let input_limit = input_len - LZO_MAX_LENGTH_M2 - 5;
    let mut dict = vec![0usize; 1 << LZO_DICT_BITS];
    let mut output = Vec::with_capacity(input_len);
    let mut literal_start = 0usize;
    let mut input_pos = 4usize;

    loop {
        let mut key = input[input_pos + 3] as usize;
        key = (key << 6) ^ (input[input_pos + 2] as usize);
        key = (key << 5) ^ (input[input_pos + 1] as usize);
        key = (key << 5) ^ (input[input_pos] as usize);
        let mut dict_idx = ((0x21 * key) >> 5) & LZO_DICT_MASK;
        let mut matched = false;

        for attempt in 0..2 {
            if let Some((mut match_pos, mut match_off)) =
                find_lzo_candidate(&dict, input, input_pos, dict_idx)
            {
                if input[match_pos] == input[input_pos]
                    && input[match_pos + 1] == input[input_pos + 1]
                    && input[match_pos + 2] == input[input_pos + 2]
                {
                    dict[dict_idx] = input_pos + 1;
                    if input_pos != literal_start {
                        append_lzo_literal(&mut output, &input[literal_start..input_pos]);
                        literal_start = input_pos;
                    }

                    input_pos += 3;
                    let mut match_len = 3usize;
                    while match_len < 9 {
                        input_pos += 1;
                        if input[match_pos + match_len] != input[input_pos - 1] {
                            break;
                        }
                        match_len += 1;
                    }

                    if match_len < 9 {
                        input_pos -= 1;
                        match_len = input_pos - literal_start;
                        if match_off <= LZO_MAX_OFFSET_M2 {
                            match_off -= 1;
                            output.push((((match_len - 1) << 5) | ((match_off & 7) << 2)) as u8);
                            output.push((match_off >> 3) as u8);
                        } else if match_off <= LZO_MAX_OFFSET_M3 {
                            match_off -= 1;
                            output.push(LZO_MARKER_M3 | ((match_len - 2) as u8));
                            output.push(((match_off & 63) << 2) as u8);
                            output.push((match_off >> 6) as u8);
                        } else {
                            match_off -= 0x4000;
                            output.push(
                                LZO_MARKER_M4
                                    | (((match_off & 0x4000) >> 11) as u8)
                                    | ((match_len - 2) as u8),
                            );
                            output.push(((match_off & 63) << 2) as u8);
                            output.push((match_off >> 6) as u8);
                        }
                    } else {
                        match_pos += LZO_MAX_LENGTH_M2 + 1;
                        while input_pos < input_len && input[match_pos] == input[input_pos] {
                            match_pos += 1;
                            input_pos += 1;
                        }
                        match_len = input_pos - literal_start;
                        if match_off <= LZO_MAX_OFFSET_M3 {
                            match_off -= 1;
                            if match_len <= 33 {
                                output.push(LZO_MARKER_M3 | ((match_len - 2) as u8));
                            } else {
                                output.push(LZO_MARKER_M3);
                                append_lzo_multiple(&mut output, match_len - 33);
                            }
                        } else {
                            match_off -= 0x4000;
                            if match_len <= LZO_MAX_LENGTH_M4 {
                                output.push(
                                    LZO_MARKER_M4
                                        | (((match_off & 0x4000) >> 11) as u8)
                                        | ((match_len - 2) as u8),
                                );
                            } else {
                                output.push(LZO_MARKER_M4 | (((match_off & 0x4000) >> 11) as u8));
                                append_lzo_multiple(&mut output, match_len - LZO_MAX_LENGTH_M4);
                            }
                        }
                        output.push(((match_off & 63) << 2) as u8);
                        output.push((match_off >> 6) as u8);
                    }

                    literal_start = input_pos;
                    matched = true;
                    break;
                }
            }
            if attempt == 0 {
                dict_idx = (dict_idx & (LZO_DICT_MASK & 0x7ff)) ^ (LZO_DICT_HIGH | 0x1f);
            }
        }

        if matched {
            if input_pos >= input_limit {
                break;
            }
            continue;
        }
        dict[dict_idx] = input_pos + 1;
        input_pos += 1 + ((input_pos - literal_start) >> 5);
        if input_pos >= input_limit {
            break;
        }
    }

    (output, input_len - literal_start)
}

fn find_lzo_candidate(
    dict: &[usize],
    input: &[u8],
    input_pos: usize,
    dict_idx: usize,
) -> Option<(usize, usize)> {
    let entry = dict[dict_idx];
    if entry == 0 {
        return None;
    }
    let match_pos = entry - 1;
    if input_pos <= match_pos || input_pos - match_pos > LZO_MAX_OFFSET_M4 {
        return None;
    }
    let match_off = input_pos - match_pos;
    if match_off <= LZO_MAX_OFFSET_M2 || input[match_pos + 3] == input[input_pos + 3] {
        Some((match_pos, match_off))
    } else {
        None
    }
}

fn append_lzo_literal(output: &mut Vec<u8>, literal: &[u8]) {
    let count = literal.len();
    if count == 0 {
        return;
    }
    if output.is_empty() && count <= 238 {
        output.push((17 + count) as u8);
    } else if count <= 3 {
        let len = output.len();
        output[len - 2] |= count as u8;
    } else if count <= 18 {
        output.push((count - 3) as u8);
    } else {
        output.push(0);
        append_lzo_multiple(output, count - 18);
    }
    output.extend_from_slice(literal);
}

fn append_lzo_multiple(output: &mut Vec<u8>, mut value: usize) {
    while value > 255 {
        output.push(0);
        value -= 255;
    }
    output.push(value as u8);
}

/// Safe LZO1X block decompressor with strict input/output bounds checking.
pub fn decompress_lzo_block(input: &[u8], max_out: usize) -> Result<Vec<u8>, String> {
    if input.is_empty() {
        return Err("empty lzo block".to_string());
    }
    let mut out = Vec::with_capacity(input.len().min(max_out));
    let mut ip = 0usize;

    let read_u8 = |ip: &mut usize| -> Result<u8, String> {
        if *ip >= input.len() {
            return Err("unexpected end of lzo input".to_string());
        }
        let b = input[*ip];
        *ip += 1;
        Ok(b)
    };

    let copy_lit = |ip: &mut usize, out: &mut Vec<u8>, n: usize| -> Result<(), String> {
        if *ip + n > input.len() {
            return Err("unexpected end of lzo literal".to_string());
        }
        if out.len() + n > max_out {
            return Err("lzo output exceeds maximum size".to_string());
        }
        out.extend_from_slice(&input[*ip..*ip + n]);
        *ip += n;
        Ok(())
    };

    let copy_match = |out: &mut Vec<u8>, dist: usize, len: usize| -> Result<(), String> {
        if dist == 0 || dist > out.len() {
            return Err("lzo lookbehind underrun".to_string());
        }
        if out.len() + len > max_out {
            return Err("lzo output exceeds maximum size".to_string());
        }
        let start = out.len() - dist;
        for i in 0..len {
            let b = out[start + i];
            out.push(b);
        }
        Ok(())
    };

    let mut t = read_u8(&mut ip)? as usize;
    let mut state_gt_first_lit = false;

    if t > 17 {
        let lit = t - 17;
        copy_lit(&mut ip, &mut out, lit)?;
        if lit < 4 {
            t = read_u8(&mut ip)? as usize;
            state_gt_first_lit = true;
        } else {
            // match_next / first_literal_run
            t = read_u8(&mut ip)? as usize;
            if t < 16 {
                let b2 = read_u8(&mut ip)? as usize;
                let dist = 1 + LZO_MAX_OFFSET_M2 + (t >> 2) + (b2 << 2);
                copy_match(&mut out, dist, 3)?;
                let trail = t & 3;
                if trail > 0 {
                    copy_lit(&mut ip, &mut out, trail)?;
                }
                t = read_u8(&mut ip)? as usize;
                state_gt_first_lit = true;
            } else {
                state_gt_first_lit = true;
            }
        }
    }

    loop {
        if !state_gt_first_lit {
            if t < 16 {
                let mut lit = t;
                if lit == 0 {
                    while ip < input.len() && input[ip] == 0 {
                        lit += 255;
                        ip += 1;
                    }
                    lit += 15 + read_u8(&mut ip)? as usize;
                }
                lit += 3;
                copy_lit(&mut ip, &mut out, lit)?;

                t = read_u8(&mut ip)? as usize;
                if t < 16 {
                    let b2 = read_u8(&mut ip)? as usize;
                    let dist = 1 + LZO_MAX_OFFSET_M2 + (t >> 2) + (b2 << 2);
                    copy_match(&mut out, dist, 3)?;
                    let trail = t & 3;
                    if trail > 0 {
                        copy_lit(&mut ip, &mut out, trail)?;
                        t = read_u8(&mut ip)? as usize;
                        state_gt_first_lit = true;
                        continue;
                    }
                    t = read_u8(&mut ip)? as usize;
                    state_gt_first_lit = false;
                    continue;
                }
            }
        }
        state_gt_first_lit = false;

        let (dist, len, trail);
        if t >= 64 {
            let b2 = read_u8(&mut ip)? as usize;
            dist = 1 + ((t >> 2) & 7) + (b2 << 3);
            len = (t >> 5) - 1 + 2;
            trail = t & 3;
        } else if t >= 32 {
            let mut mlen = t & 31;
            if mlen == 0 {
                while ip < input.len() && input[ip] == 0 {
                    mlen += 255;
                    ip += 1;
                }
                mlen += 31 + read_u8(&mut ip)? as usize;
            }
            let b1 = read_u8(&mut ip)? as usize;
            let b2 = read_u8(&mut ip)? as usize;
            dist = 1 + (b1 >> 2) + (b2 << 6);
            len = mlen + 2;
            trail = b1 & 3;
        } else if t >= 16 {
            let hi = (t & 8) << 11;
            let mut mlen = t & 7;
            if mlen == 0 {
                while ip < input.len() && input[ip] == 0 {
                    mlen += 255;
                    ip += 1;
                }
                mlen += 7 + read_u8(&mut ip)? as usize;
            }
            let b1 = read_u8(&mut ip)? as usize;
            let b2 = read_u8(&mut ip)? as usize;
            let off = hi + (b1 >> 2) + (b2 << 6);
            if off == 0 {
                // End-of-stream marker
                break;
            }
            dist = off + 0x4000;
            len = mlen + 2;
            trail = b1 & 3;
        } else {
            let b2 = read_u8(&mut ip)? as usize;
            dist = 1 + (t >> 2) + (b2 << 2);
            len = 2;
            trail = t & 3;
        }

        copy_match(&mut out, dist, len)?;
        if trail > 0 {
            copy_lit(&mut ip, &mut out, trail)?;
            t = read_u8(&mut ip)? as usize;
            state_gt_first_lit = true;
        } else {
            t = read_u8(&mut ip)? as usize;
        }
    }

    if out.is_empty() {
        return Err("lzo block decompression produced empty output".to_string());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lzo_compress_decompress_roundtrip() {
        let inputs: Vec<Vec<u8>> = vec![
            b"hello world".to_vec(),
            b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_vec(),
            (0..2000).map(|i| ((i * 7 + (i / 17)) & 0xff) as u8).collect(),
            b"OpenVPN LZO test payload! ".repeat(80),
        ];
        for inp in inputs {
            let comp = compress_lzo_block(&inp);
            let dec = decompress_lzo_block(&comp, 65536).unwrap();
            assert_eq!(dec, inp);
        }
    }
}
