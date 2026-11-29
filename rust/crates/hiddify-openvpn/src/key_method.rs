use crate::hash_hmac::{hmac_sha1, HmacAlg};

pub const TLS_KEY_METHOD_2: u8 = 2;
pub const TLS_PRF_MASTER_SECRET_LABEL: &[u8] = b"OpenVPN master secret";
pub const TLS_PRF_KEY_EXPANSION_LABEL: &[u8] = b"OpenVPN key expansion";
pub const TLS_PRF_MASTER_SECRET_LEN: usize = 48;
pub const TLS_PRF_KEY_MATERIAL_LEN: usize = 256;

fn tls1_p_hash(alg: HmacAlg, secret: &[u8], seed: &[u8], out_len: usize) -> Vec<u8> {
    if out_len == 0 {
        return Vec::new();
    }
    let mut output = Vec::with_capacity(out_len + 20);
    let mut a = match alg {
        HmacAlg::Sha1 => hmac_sha1(secret, &[seed]).to_vec(),
        _ => alg.compute(secret, &[seed]),
    };
    while output.len() < out_len {
        let block = match alg {
            HmacAlg::Sha1 => hmac_sha1(secret, &[&a, seed]).to_vec(),
            _ => alg.compute(secret, &[&a, seed]),
        };
        output.extend_from_slice(&block);
        if output.len() >= out_len {
            break;
        }
        a = match alg {
            HmacAlg::Sha1 => hmac_sha1(secret, &[&a]).to_vec(),
            _ => alg.compute(secret, &[&a]),
        };
    }
    output.truncate(out_len);
    output
}

pub fn openvpn_tls1_prf(secret: &[u8], seed: &[u8], out_len: usize) -> Vec<u8> {
    let half = secret.len() / 2;
    let split = half + (secret.len() & 1);
    let s1 = &secret[..split];
    let s2 = &secret[half..half + split];
    let mut md5_out = tls1_p_hash(HmacAlg::Md5, s1, seed, out_len);
    let sha1_out = tls1_p_hash(HmacAlg::Sha1, s2, seed, out_len);
    for (a, b) in md5_out.iter_mut().zip(sha1_out.iter()) {
        *a ^= *b;
    }
    md5_out
}

pub fn openvpn_prf(
    secret: &[u8],
    label: &[u8],
    client_seed: &[u8],
    server_seed: &[u8],
    client_sid: &[u8],
    server_sid: &[u8],
    out_len: usize,
) -> Vec<u8> {
    let mut seed = Vec::with_capacity(
        label.len() + client_seed.len() + server_seed.len() + client_sid.len() + server_sid.len(),
    );
    seed.extend_from_slice(label);
    seed.extend_from_slice(client_seed);
    seed.extend_from_slice(server_seed);
    seed.extend_from_slice(client_sid);
    seed.extend_from_slice(server_sid);
    openvpn_tls1_prf(secret, &seed, out_len)
}

pub fn derive_tls_key_material_prf(
    client_pre_master: &[u8],
    client_random1: &[u8],
    server_random1: &[u8],
    client_random2: &[u8],
    server_random2: &[u8],
    client_sid: &[u8; 8],
    server_sid: &[u8; 8],
) -> [u8; 256] {
    let mut master = openvpn_prf(
        client_pre_master,
        TLS_PRF_MASTER_SECRET_LABEL,
        client_random1,
        server_random1,
        &[],
        &[],
        TLS_PRF_MASTER_SECRET_LEN,
    );
    let km = openvpn_prf(
        &master,
        TLS_PRF_KEY_EXPANSION_LABEL,
        client_random2,
        server_random2,
        client_sid,
        server_sid,
        TLS_PRF_KEY_MATERIAL_LEN,
    );
    master.fill(0);
    let mut out = [0u8; 256];
    out.copy_from_slice(&km);
    out
}

fn write_lp_string(out: &mut Vec<u8>, s: &[u8]) -> Result<(), String> {
    let total = s.len() + 1;
    if total > 0xffff {
        return Err("length-prefixed string too long".to_string());
    }
    out.extend_from_slice(&(total as u16).to_be_bytes());
    out.extend_from_slice(s);
    out.push(0);
    Ok(())
}

fn read_lp_string(buf: &[u8], off: &mut usize) -> Result<Vec<u8>, String> {
    if *off + 2 > buf.len() {
        return Err("EOF".to_string());
    }
    let len = u16::from_be_bytes([buf[*off], buf[*off + 1]]) as usize;
    *off += 2;
    if len == 0 {
        return Ok(Vec::new());
    }
    if *off + len > buf.len() {
        return Err("unexpected EOF".to_string());
    }
    let mut s = buf[*off..*off + len].to_vec();
    *off += len;
    if s.last() == Some(&0) {
        s.pop();
    }
    Ok(s)
}

pub fn build_key_method2_payload(
    server: bool,
    pre_master: &[u8],
    random1: &[u8],
    random2: &[u8],
    options: &[u8],
    username: &[u8],
    password: &[u8],
    peer_info: &[u8],
) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(128 + options.len() + peer_info.len());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.push(TLS_KEY_METHOD_2);
    if !server {
        if pre_master.len() != 48 {
            return Err("client key source pre-master must be 48 bytes".to_string());
        }
        out.extend_from_slice(pre_master);
    }
    if random1.len() != 32 {
        return Err("key source random1 must be 32 bytes".to_string());
    }
    out.extend_from_slice(random1);
    if random2.len() != 32 {
        return Err("key source random2 must be 32 bytes".to_string());
    }
    out.extend_from_slice(random2);
    write_lp_string(&mut out, options)?;
    write_lp_string(&mut out, username)?;
    write_lp_string(&mut out, password)?;
    write_lp_string(&mut out, peer_info)?;
    Ok(out)
}

pub struct KeyMethod2Parsed {
    pub pre_master: Vec<u8>,
    pub random1: [u8; 32],
    pub random2: [u8; 32],
    pub options: Vec<u8>,
    pub username: Vec<u8>,
    pub password: Vec<u8>,
    pub peer_info: Vec<u8>,
}

pub fn parse_key_method2_payload(payload: &[u8], server: bool) -> Result<KeyMethod2Parsed, String> {
    if payload.len() < 5 {
        return Err("unexpected EOF".to_string());
    }
    let method = payload[4];
    if method & 0x0f != TLS_KEY_METHOD_2 {
        return Err("unsupported key-method".to_string());
    }
    let mut off = 5usize;
    let pre_master = if !server {
        if off + 48 > payload.len() {
            return Err("unexpected EOF".to_string());
        }
        let v = payload[off..off + 48].to_vec();
        off += 48;
        v
    } else {
        Vec::new()
    };
    if off + 64 > payload.len() {
        return Err("unexpected EOF".to_string());
    }
    let mut random1 = [0u8; 32];
    let mut random2 = [0u8; 32];
    random1.copy_from_slice(&payload[off..off + 32]);
    off += 32;
    random2.copy_from_slice(&payload[off..off + 32]);
    off += 32;

    let options = read_lp_string(payload, &mut off)?;
    let username = if off < payload.len() {
        read_lp_string(payload, &mut off)?
    } else {
        Vec::new()
    };
    let password = if off < payload.len() {
        read_lp_string(payload, &mut off)?
    } else {
        Vec::new()
    };
    let peer_info = if off < payload.len() {
        read_lp_string(payload, &mut off)?
    } else {
        Vec::new()
    };
    Ok(KeyMethod2Parsed {
        pre_master,
        random1,
        random2,
        options,
        username,
        password,
        peer_info,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_method2_and_prf_roundtrip() {
        let pm = [0x11u8; 48];
        let r1 = [0x22u8; 32];
        let r2 = [0x33u8; 32];
        let wire = build_key_method2_payload(false, &pm, &r1, &r2, b"V4,dev-type tun", b"alice", b"secret", b"IV_VER=2.6.14\n").unwrap();
        let parsed = parse_key_method2_payload(&wire, false).unwrap();
        assert_eq!(parsed.pre_master, pm);
        assert_eq!(parsed.random1, r1);
        assert_eq!(parsed.random2, r2);
        assert_eq!(parsed.options, b"V4,dev-type tun");
        assert_eq!(parsed.username, b"alice");
        assert_eq!(parsed.password, b"secret");
        assert_eq!(parsed.peer_info, b"IV_VER=2.6.14\n");

        let km = derive_tls_key_material_prf(&pm, &r1, &r2, &r2, &r1, &[1; 8], &[2; 8]);
        assert_eq!(km.len(), 256);
    }
}
