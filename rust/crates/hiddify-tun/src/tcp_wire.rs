pub const TCP_OPT_EOL: u8 = 0;
pub const TCP_OPT_NOP: u8 = 1;
pub const TCP_OPT_SACK: u8 = 5;
pub const TCP_OPT_TS: u8 = 8;
pub const TCP_OPT_TS_LEN: usize = 10;

pub fn parse_timestamp_option(options: &[u8]) -> Option<(u32, u32)> {
    let mut i = 0usize;
    while i < options.len() {
        match options[i] {
            TCP_OPT_EOL => return None,
            TCP_OPT_NOP => {
                i += 1;
            }
            TCP_OPT_TS => {
                if i + TCP_OPT_TS_LEN > options.len() || options[i + 1] as usize != TCP_OPT_TS_LEN {
                    return None;
                }
                let ts_val =
                    u32::from_be_bytes([options[i + 2], options[i + 3], options[i + 4], options[i + 5]]);
                let ts_ecr =
                    u32::from_be_bytes([options[i + 6], options[i + 7], options[i + 8], options[i + 9]]);
                return Some((ts_val, ts_ecr));
            }
            _ => {
                if i + 2 > options.len() {
                    return None;
                }
                let opt_len = options[i + 1] as usize;
                if opt_len < 2 || i + opt_len > options.len() {
                    return None;
                }
                i += opt_len;
            }
        }
    }
    None
}
