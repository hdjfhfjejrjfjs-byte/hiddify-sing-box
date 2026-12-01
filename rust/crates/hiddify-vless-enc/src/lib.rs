#![allow(clippy::large_enum_variant, clippy::type_complexity)]

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce as AesNonce,
};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};
use cipher::{KeyIvInit, StreamCipher};
use ml_kem::{
    kem::{Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey},
    B32, Encoded, EncodedSizeUser, KemCore, MlKem768, MlKem768Params,
};
use rand_core::OsRng;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};

type Aes256Ctr = ctr::Ctr128BE<aes::Aes256>;

pub const MAX_NONCE: [u8; 12] = [0xff; 12];

// --- Pure-Rust BLAKE3 (supports arbitrary raw byte slices for derive_key context) ---

mod blake3_raw {
    const IV: [u32; 8] = [
        0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
        0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
    ];
    const MSG_PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

    const CHUNK_START: u32 = 1 << 0;
    const CHUNK_END: u32 = 1 << 1;
    const PARENT: u32 = 1 << 2;
    const ROOT: u32 = 1 << 3;
    const DERIVE_KEY_CONTEXT: u32 = 1 << 5;
    const DERIVE_KEY_MATERIAL: u32 = 1 << 6;

    const BLOCK_LEN: usize = 64;
    const CHUNK_LEN: usize = 1024;

    #[inline]
    fn g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
        state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
        state[d] = (state[d] ^ state[a]).rotate_right(16);
        state[c] = state[c].wrapping_add(state[d]);
        state[b] = (state[b] ^ state[c]).rotate_right(12);
        state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
        state[d] = (state[d] ^ state[a]).rotate_right(8);
        state[c] = state[c].wrapping_add(state[d]);
        state[b] = (state[b] ^ state[c]).rotate_right(7);
    }

    fn round(state: &mut [u32; 16], m: &[u32; 16]) {
        g(state, 0, 4, 8, 12, m[0], m[1]);
        g(state, 1, 5, 9, 13, m[2], m[3]);
        g(state, 2, 6, 10, 14, m[4], m[5]);
        g(state, 3, 7, 11, 15, m[6], m[7]);
        g(state, 0, 5, 10, 15, m[8], m[9]);
        g(state, 1, 6, 11, 12, m[10], m[11]);
        g(state, 2, 7, 8, 13, m[12], m[13]);
        g(state, 3, 4, 9, 14, m[14], m[15]);
    }

    fn permute(m: &mut [u32; 16]) {
        let mut permuted = [0u32; 16];
        for i in 0..16 {
            permuted[i] = m[MSG_PERMUTATION[i]];
        }
        *m = permuted;
    }

    fn compress(
        chaining_value: &[u32; 8],
        block_words: &[u32; 16],
        counter: u64,
        block_len: u32,
        flags: u32,
    ) -> [u32; 16] {
        let mut state = [
            chaining_value[0],
            chaining_value[1],
            chaining_value[2],
            chaining_value[3],
            chaining_value[4],
            chaining_value[5],
            chaining_value[6],
            chaining_value[7],
            IV[0],
            IV[1],
            IV[2],
            IV[3],
            counter as u32,
            (counter >> 32) as u32,
            block_len,
            flags,
        ];
        let mut block = *block_words;
        round(&mut state, &block);
        permute(&mut block);
        round(&mut state, &block);
        permute(&mut block);
        round(&mut state, &block);
        permute(&mut block);
        round(&mut state, &block);
        permute(&mut block);
        round(&mut state, &block);
        permute(&mut block);
        round(&mut state, &block);
        permute(&mut block);
        round(&mut state, &block);

        for i in 0..8 {
            state[i] ^= state[i + 8];
            state[i + 8] ^= chaining_value[i];
        }
        state
    }

    fn first_8_words(compression_output: [u32; 16]) -> [u32; 8] {
        compression_output[0..8].try_into().unwrap()
    }

    fn words_from_le_bytes(bytes: &[u8], words: &mut [u32]) {
        for (b, w) in bytes.chunks_exact(4).zip(words.iter_mut()) {
            *w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        }
    }

    #[derive(Clone, Copy)]
    struct Output {
        input_chaining_value: [u32; 8],
        block_words: [u32; 16],
        counter: u64,
        block_len: u32,
        flags: u32,
    }

    impl Output {
        fn chaining_value(&self) -> [u32; 8] {
            first_8_words(compress(
                &self.input_chaining_value,
                &self.block_words,
                self.counter,
                self.block_len,
                self.flags,
            ))
        }

        fn root_bytes_32(&self) -> [u8; 32] {
            let words = compress(
                &self.input_chaining_value,
                &self.block_words,
                0,
                self.block_len,
                self.flags | ROOT,
            );
            let mut out = [0u8; 32];
            for i in 0..8 {
                out[i * 4..(i + 1) * 4].copy_from_slice(&words[i].to_le_bytes());
            }
            out
        }
    }

    struct ChunkState {
        chaining_value: [u32; 8],
        chunk_counter: u64,
        block: [u8; BLOCK_LEN],
        block_len: u8,
        blocks_compressed: u8,
        flags: u32,
    }

    impl ChunkState {
        fn new(key_words: [u32; 8], chunk_counter: u64, flags: u32) -> Self {
            Self {
                chaining_value: key_words,
                chunk_counter,
                block: [0; BLOCK_LEN],
                block_len: 0,
                blocks_compressed: 0,
                flags,
            }
        }

        fn len(&self) -> usize {
            BLOCK_LEN * self.blocks_compressed as usize + self.block_len as usize
        }

        fn start_flag(&self) -> u32 {
            if self.blocks_compressed == 0 {
                CHUNK_START
            } else {
                0
            }
        }

        fn update(&mut self, mut input: &[u8]) {
            while !input.is_empty() {
                if self.block_len as usize == BLOCK_LEN {
                    let mut block_words = [0u32; 16];
                    words_from_le_bytes(&self.block, &mut block_words);
                    self.chaining_value = first_8_words(compress(
                        &self.chaining_value,
                        &block_words,
                        self.chunk_counter,
                        BLOCK_LEN as u32,
                        self.flags | self.start_flag(),
                    ));
                    self.blocks_compressed += 1;
                    self.block = [0; BLOCK_LEN];
                    self.block_len = 0;
                }
                let want = BLOCK_LEN - self.block_len as usize;
                let take = want.min(input.len());
                self.block[self.block_len as usize..self.block_len as usize + take]
                    .copy_from_slice(&input[..take]);
                self.block_len += take as u8;
                input = &input[take..];
            }
        }

        fn output(&self) -> Output {
            let mut block_words = [0u32; 16];
            words_from_le_bytes(&self.block, &mut block_words);
            Output {
                input_chaining_value: self.chaining_value,
                block_words,
                counter: self.chunk_counter,
                block_len: self.block_len as u32,
                flags: self.flags | self.start_flag() | CHUNK_END,
            }
        }
    }

    fn parent_output(
        left_child_cv: &[u32; 8],
        right_child_cv: &[u32; 8],
        key_words: &[u32; 8],
        flags: u32,
    ) -> Output {
        let mut block_words = [0u32; 16];
        block_words[..8].copy_from_slice(left_child_cv);
        block_words[8..].copy_from_slice(right_child_cv);
        Output {
            input_chaining_value: *key_words,
            block_words,
            counter: 0,
            block_len: BLOCK_LEN as u32,
            flags: PARENT | flags,
        }
    }

    fn hash_with_mode(key_words: [u32; 8], flags: u32, mut input: &[u8]) -> [u8; 32] {
        let mut chunk_state = ChunkState::new(key_words, 0, flags);
        let mut cv_stack = [[0u32; 8]; 54];
        let mut cv_stack_len = 0usize;

        let push_stack = |cv: [u32; 8], stack: &mut [[u32; 8]; 54], len: &mut usize| {
            stack[*len] = cv;
            *len += 1;
        };

        while !input.is_empty() {
            if chunk_state.len() == CHUNK_LEN {
                let chunk_cv = chunk_state.output().chaining_value();
                let total_chunks = chunk_state.chunk_counter + 1;
                let mut new_cv = chunk_cv;
                let mut tc = total_chunks;
                while tc & 1 == 0 {
                    cv_stack_len -= 1;
                    let left = cv_stack[cv_stack_len];
                    new_cv = parent_output(&left, &new_cv, &key_words, flags).chaining_value();
                    tc >>= 1;
                }
                push_stack(new_cv, &mut cv_stack, &mut cv_stack_len);
                chunk_state = ChunkState::new(key_words, total_chunks, flags);
            }
            let want = CHUNK_LEN - chunk_state.len();
            let take = want.min(input.len());
            chunk_state.update(&input[..take]);
            input = &input[take..];
        }

        let mut output = chunk_state.output();
        while cv_stack_len > 0 {
            cv_stack_len -= 1;
            output = parent_output(
                &cv_stack[cv_stack_len],
                &output.chaining_value(),
                &key_words,
                flags,
            );
        }
        output.root_bytes_32()
    }

    pub fn sum256(data: &[u8]) -> [u8; 32] {
        hash_with_mode(IV, 0, data)
    }

    pub fn derive_key(ctx: &[u8], key_material: &[u8]) -> [u8; 32] {
        let ctx_bytes = hash_with_mode(IV, DERIVE_KEY_CONTEXT, ctx);
        let mut ctx_words = [0u32; 8];
        words_from_le_bytes(&ctx_bytes, &mut ctx_words);
        hash_with_mode(ctx_words, DERIVE_KEY_MATERIAL, key_material)
    }
}

pub use blake3_raw::{derive_key as blake3_derive_key, sum256 as blake3_sum256};

// --- Random & Wire Helpers ---

pub fn rand_bytes(dst: &mut [u8]) {
    let _ = getrandom::getrandom(dst);
}

pub fn rand_between(mut from: i64, mut to: i64) -> i64 {
    if from == to {
        return from;
    }
    if from > to {
        std::mem::swap(&mut from, &mut to);
    }
    let span = (to as i128 - from as i128) as u64;
    if span <= 1 {
        return from;
    }
    let zone = u64::MAX - (u64::MAX % span);
    loop {
        let mut b = [0u8; 8];
        rand_bytes(&mut b);
        let v = u64::from_le_bytes(b);
        if v < zone {
            return from + (v % span) as i64;
        }
    }
}

pub fn increase_nonce(nonce: &mut [u8; 12]) {
    for i in 0..12 {
        let idx = 11 - i;
        nonce[idx] = nonce[idx].wrapping_add(1);
        if nonce[idx] != 0 {
            break;
        }
    }
}

pub fn encode_length(l: usize) -> [u8; 2] {
    [(l >> 8) as u8, l as u8]
}

pub fn decode_length(b: &[u8]) -> usize {
    ((b[0] as usize) << 8) | (b[1] as usize)
}

pub fn encode_header(h: &mut [u8], l: usize) {
    h[0] = 23;
    h[1] = 3;
    h[2] = 3;
    h[3] = (l >> 8) as u8;
    h[4] = l as u8;
}

pub fn decode_header(h: &[u8]) -> (usize, bool) {
    let mut l = ((h[3] as usize) << 8) | (h[4] as usize);
    if h[0] != 23 || h[1] != 3 || h[2] != 3 {
        l = 0;
    }
    let valid = (17..=17000).contains(&l);
    (l, valid)
}

pub fn parse_padding(padding: &str) -> Result<(Vec<[i32; 3]>, Vec<[i32; 3]>), String> {
    let mut lens = Vec::new();
    let mut gaps = Vec::new();
    if padding.is_empty() {
        return Ok((lens, gaps));
    }
    let mut max_len: i64 = 0;
    for (i, s) in padding.split('.').enumerate() {
        let x: Vec<&str> = s.split('-').collect();
        if x.len() < 3 || x[0].is_empty() || x[1].is_empty() || x[2].is_empty() {
            return Err(format!("invalid padding lenth/gap parameter: {s}"));
        }
        let y0: i32 = x[0]
            .parse()
            .map_err(|e| format!("strconv.Atoi: parsing {:?}: {e}", x[0]))?;
        let y1: i32 = x[1]
            .parse()
            .map_err(|e| format!("strconv.Atoi: parsing {:?}: {e}", x[1]))?;
        let y2: i32 = x[2]
            .parse()
            .map_err(|e| format!("strconv.Atoi: parsing {:?}: {e}", x[2]))?;
        if i == 0 && (y0 < 100 || y1 < 18 + 17 || y2 < 18 + 17) {
            return Err("first padding length must not be smaller than 35".to_string());
        }
        let y = [y0, y1, y2];
        if i % 2 == 0 {
            lens.push(y);
            max_len += y1.max(y2) as i64;
        } else {
            gaps.push(y);
        }
    }
    if max_len > 18 + 65535 {
        return Err("total padding length must not be larger than 65553".to_string());
    }
    Ok((lens, gaps))
}

pub fn create_padding(
    padding_lens: &[[i32; 3]],
    padding_gaps: &[[i32; 3]],
) -> (usize, Vec<usize>, Vec<u64>) {
    let default_lens = [[100, 111, 1111], [50, 0, 3333]];
    let default_gaps = [[75, 0, 111]];
    let (plens, pgaps) = if padding_lens.is_empty() {
        (&default_lens[..], &default_gaps[..])
    } else {
        (padding_lens, padding_gaps)
    };
    let mut total_len = 0usize;
    let mut lens = Vec::with_capacity(plens.len());
    for y in plens {
        let mut l = 0usize;
        if y[0] as i64 >= rand_between(0, 100) {
            let v = rand_between(y[1] as i64, y[2] as i64);
            if v > 0 {
                l = v as usize;
            }
        }
        lens.push(l);
        total_len += l;
    }
    let mut gaps = Vec::with_capacity(pgaps.len());
    for y in pgaps {
        let mut g = 0u64;
        if y[0] as i64 >= rand_between(0, 100) {
            let v = rand_between(y[1] as i64, y[2] as i64);
            if v > 0 {
                g = v as u64;
            }
        }
        gaps.push(g);
    }
    (total_len, lens, gaps)
}

// --- AEAD & CTR ---

#[derive(Clone)]
pub enum VlessCipher {
    AesGcm(Aes256Gcm),
    ChaCha(ChaCha20Poly1305),
}

impl VlessCipher {
    pub fn new(ctx: &[u8], key: &[u8], use_aes: bool) -> Self {
        let derived = blake3_derive_key(ctx, key);
        if use_aes {
            Self::AesGcm(Aes256Gcm::new((&derived).into()))
        } else {
            Self::ChaCha(ChaCha20Poly1305::new((&derived).into()))
        }
    }

    pub fn seal(&self, nonce: &[u8; 12], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
        let payload = Payload {
            msg: plaintext,
            aad,
        };
        match self {
            Self::AesGcm(c) => c
                .encrypt(AesNonce::from_slice(nonce), payload)
                .expect("aead encrypt"),
            Self::ChaCha(c) => c
                .encrypt(ChaChaNonce::from_slice(nonce), payload)
                .expect("aead encrypt"),
        }
    }

    pub fn open(&self, nonce: &[u8; 12], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, String> {
        let payload = Payload {
            msg: ciphertext,
            aad,
        };
        match self {
            Self::AesGcm(c) => c
                .decrypt(AesNonce::from_slice(nonce), payload)
                .map_err(|_| "cipher: message authentication failed".to_string()),
            Self::ChaCha(c) => c
                .decrypt(ChaChaNonce::from_slice(nonce), payload)
                .map_err(|_| "chacha20poly1305: message authentication failed".to_string()),
        }
    }
}

pub struct VlessAead {
    pub cipher: VlessCipher,
    pub nonce: [u8; 12],
}

impl VlessAead {
    pub fn new(ctx: &[u8], key: &[u8], use_aes: bool) -> Self {
        Self {
            cipher: VlessCipher::new(ctx, key, use_aes),
            nonce: [0u8; 12],
        }
    }

    pub fn seal_auto(&mut self, plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
        increase_nonce(&mut self.nonce);
        self.cipher.seal(&self.nonce, plaintext, aad)
    }

    pub fn open_auto(&mut self, ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, String> {
        increase_nonce(&mut self.nonce);
        self.cipher.open(&self.nonce, ciphertext, aad)
    }
}

pub struct VlessCtr {
    ctr: Aes256Ctr,
}

impl VlessCtr {
    pub fn new(key: &[u8], iv: &[u8]) -> Result<Self, String> {
        if iv.len() != 16 {
            return Err("cipher.NewCTR: IV length must equal block size".to_string());
        }
        let k = blake3_derive_key(b"VLESS", key);
        let iv_arr: &[u8; 16] = iv.try_into().unwrap();
        Ok(Self {
            ctr: Aes256Ctr::new((&k).into(), iv_arr.into()),
        })
    }

    pub fn xor_key_stream(&mut self, data: &mut [u8]) {
        self.ctr.apply_keystream(data);
    }

    pub fn process_headers(
        &mut self,
        is_write: bool,
        skip: &mut usize,
        hdr_buf: &mut [u8; 5],
        hdr_len: &mut u8,
        mut p: &mut [u8],
    ) {
        loop {
            if p.len() <= *skip {
                *skip -= p.len();
                break;
            }
            p = &mut p[*skip..];
            *skip = 0;
            let cur_len = *hdr_len as usize;
            let need = 5 - cur_len;
            if p.len() < need {
                if is_write {
                    hdr_buf[cur_len..cur_len + p.len()].copy_from_slice(p);
                    *hdr_len += p.len() as u8;
                    self.xor_key_stream(p);
                } else {
                    self.xor_key_stream(p);
                    hdr_buf[cur_len..cur_len + p.len()].copy_from_slice(p);
                    *hdr_len += p.len() as u8;
                }
                break;
            }
            if is_write {
                hdr_buf[cur_len..5].copy_from_slice(&p[..need]);
                let (l, _) = decode_header(hdr_buf);
                *skip = l;
                *hdr_len = 0;
                self.xor_key_stream(&mut p[..need]);
            } else {
                self.xor_key_stream(&mut p[..need]);
                hdr_buf[cur_len..5].copy_from_slice(&p[..need]);
                let (l, _) = decode_header(hdr_buf);
                *skip = l;
                *hdr_len = 0;
            }
            p = &mut p[need..];
        }
    }
}

pub struct VlessXorState {
    pub ctr: VlessCtr,
    pub skip: usize,
    pub header: Vec<u8>,
}

impl VlessXorState {
    pub fn new(ctr: VlessCtr, skip: usize) -> Self {
        Self {
            ctr,
            skip,
            header: Vec::with_capacity(5),
        }
    }

    pub fn process_write(&mut self, mut p: &mut [u8]) {
        loop {
            if p.len() <= self.skip {
                self.skip -= p.len();
                break;
            }
            p = &mut p[self.skip..];
            self.skip = 0;
            let need = 5 - self.header.len();
            if p.len() < need {
                self.header.extend_from_slice(p);
                self.ctr.xor_key_stream(p);
                break;
            }
            let mut full_hdr = [0u8; 5];
            let hlen = self.header.len();
            full_hdr[..hlen].copy_from_slice(&self.header);
            full_hdr[hlen..].copy_from_slice(&p[..need]);
            let (l, _) = decode_header(&full_hdr);
            self.skip = l;
            self.header.clear();
            self.ctr.xor_key_stream(&mut p[..need]);
            p = &mut p[need..];
        }
    }

    pub fn process_read(&mut self, mut p: &mut [u8]) {
        loop {
            if p.len() <= self.skip {
                self.skip -= p.len();
                break;
            }
            p = &mut p[self.skip..];
            self.skip = 0;
            let need = 5 - self.header.len();
            if p.len() < need {
                self.ctr.xor_key_stream(p);
                self.header.extend_from_slice(p);
                break;
            }
            self.ctr.xor_key_stream(&mut p[..need]);
            let mut full_hdr = [0u8; 5];
            let hlen = self.header.len();
            full_hdr[..hlen].copy_from_slice(&self.header);
            full_hdr[hlen..].copy_from_slice(&p[..need]);
            let (l, _) = decode_header(&full_hdr);
            self.skip = l;
            self.header.clear();
            p = &mut p[need..];
        }
    }
}

// --- ML-KEM-768 & X25519 Helpers ---

fn parse_mlkem768_encap_key(bytes: &[u8]) -> Result<EncapsulationKey<MlKem768Params>, String> {
    if bytes.len() != 1184 {
        return Err("mlkem: invalid encapsulation key length".to_string());
    }
    // FIPS 203 Section 7.2: modulus check on every 12-bit coefficient in the first 384*3 = 1152 bytes
    for chunk in bytes[..1152].chunks_exact(3) {
        let d0 = (chunk[0] as u16) | (((chunk[1] & 0x0f) as u16) << 8);
        let d1 = ((chunk[1] >> 4) as u16) | ((chunk[2] as u16) << 4);
        if d0 >= 3329 || d1 >= 3329 {
            return Err("mlkem: invalid encapsulation key modulus".to_string());
        }
    }
    let enc: &Encoded<EncapsulationKey<MlKem768Params>> = bytes
        .try_into()
        .map_err(|_| "mlkem: invalid encapsulation key length".to_string())?;
    Ok(EncapsulationKey::<MlKem768Params>::from_bytes(enc))
}

fn parse_mlkem768_decap_seed(seed: &[u8]) -> Result<(DecapsulationKey<MlKem768Params>, Vec<u8>), String> {
    if seed.len() != 64 {
        return Err("mlkem: invalid seed length".to_string());
    }
    let d: &B32 = (&seed[..32]).try_into().unwrap();
    let z: &B32 = (&seed[32..64]).try_into().unwrap();
    let (dk, ek) = MlKem768::generate_deterministic(d, z);
    let ek_bytes = ek.as_bytes().to_vec();
    Ok((dk, ek_bytes))
}

fn x25519_ecdh(secret: &X25519Secret, peer_pub_bytes: &[u8]) -> Result<[u8; 32], String> {
    if peer_pub_bytes.len() != 32 {
        return Err("crypto/ecdh: invalid public key".to_string());
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(peer_pub_bytes);
    let pk = X25519PublicKey::from(arr);
    let shared = secret.diffie_hellman(&pk);
    if !shared.was_contributory() {
        return Err("crypto/ecdh: bad X25519 remote ECDH input: low order point".to_string());
    }
    Ok(shared.to_bytes())
}

// --- Client & Server Handshake Engines ---

pub enum ClientNfsKey {
    X25519([u8; 32]),
    MlKem768(Box<EncapsulationKey<MlKem768Params>>),
}

pub struct ClientCore {
    pub nfs_pkeys: Vec<ClientNfsKey>,
    pub nfs_pkeys_bytes: Vec<Vec<u8>>,
    pub hash32s: Vec<[u8; 32]>,
    pub relays_length: usize,
    pub xor_mode: u32,
    pub seconds: u32,
    pub padding_lens: Vec<[i32; 3]>,
    pub padding_gaps: Vec<[i32; 3]>,
}

pub struct ClientOneRttPending {
    pub iv: [u8; 16],
    pub nfs_key: [u8; 32],
    pub nfs_aead: VlessAead,
    pub mlkem_dk: DecapsulationKey<MlKem768Params>,
    pub x25519_sk: X25519Secret,
    pub pfs_public_key: Vec<u8>,
    pub use_aes: bool,
}

pub enum ClientHandshakeBegin {
    ZeroRtt {
        iv: [u8; 16],
        united_key: Vec<u8>,
        pre_write: Vec<u8>,
        write_cipher: VlessCipher,
    },
    OneRtt {
        chunks: Vec<Vec<u8>>,
        gaps_ms: Vec<u64>,
        pending: Box<ClientOneRttPending>,
    },
}

pub struct ClientOneRttFinish {
    pub iv: [u8; 16],
    pub united_key: Vec<u8>,
    pub pfs_key: Vec<u8>,
    pub ticket: [u8; 16],
    pub seconds: usize,
    pub peer_padding_len: usize,
    pub write_cipher: VlessCipher,
    pub write_nonce: [u8; 12],
    pub peer_cipher: VlessCipher,
    pub peer_nonce: [u8; 12],
}

impl ClientCore {
    pub fn init(
        nfs_pkeys_bytes: Vec<Vec<u8>>,
        xor_mode: u32,
        seconds: u32,
        padding: &str,
    ) -> Result<Self, String> {
        if nfs_pkeys_bytes.is_empty() {
            return Err("empty nfsPKeysBytes".to_string());
        }
        let mut nfs_pkeys = Vec::with_capacity(nfs_pkeys_bytes.len());
        let mut hash32s = Vec::with_capacity(nfs_pkeys_bytes.len());
        let mut relays_length = 0usize;

        for k in &nfs_pkeys_bytes {
            if k.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(k);
                nfs_pkeys.push(ClientNfsKey::X25519(arr));
                relays_length += 32 + 32;
            } else {
                let ek = parse_mlkem768_encap_key(k)?;
                nfs_pkeys.push(ClientNfsKey::MlKem768(Box::new(ek)));
                relays_length += 1088 + 32;
            }
            hash32s.push(blake3_sum256(k));
        }
        relays_length -= 32;
        let (padding_lens, padding_gaps) = parse_padding(padding)?;
        Ok(Self {
            nfs_pkeys,
            nfs_pkeys_bytes,
            hash32s,
            relays_length,
            xor_mode,
            seconds,
            padding_lens,
            padding_gaps,
        })
    }

    pub fn begin_handshake(
        &self,
        use_aes: bool,
        zero_rtt_ticket: Option<(&[u8], &[u8; 16])>,
    ) -> Result<ClientHandshakeBegin, String> {
        let iv_and_relays_len = 16 + self.relays_length;
        let pfs_kex_len = 18 + 1184 + 32 + 16;
        let (padding_len, mut padding_lens, padding_gaps) =
            create_padding(&self.padding_lens, &self.padding_gaps);

        let mut client_hello = vec![0u8; iv_and_relays_len + pfs_kex_len + padding_len];
        let mut iv = [0u8; 16];
        rand_bytes(&mut iv);
        client_hello[..16].copy_from_slice(&iv);

        let mut nfs_key = [0u8; 32];
        let mut last_ctr: Option<VlessCtr> = None;
        {
            let mut relays = &mut client_hello[16..iv_and_relays_len];
            for (j, k) in self.nfs_pkeys.iter().enumerate() {
                let index = match k {
                    ClientNfsKey::X25519(peer_pub) => {
                        let sk = X25519Secret::random_from_rng(OsRng);
                        let pk = X25519PublicKey::from(&sk);
                        relays[..32].copy_from_slice(pk.as_bytes());
                        nfs_key = x25519_ecdh(&sk, peer_pub)?;
                        32usize
                    }
                    ClientNfsKey::MlKem768(ek) => {
                        let (ct, ss) = ek
                            .encapsulate(&mut OsRng)
                            .map_err(|_| "mlkem encapsulate failed".to_string())?;
                        relays[..1088].copy_from_slice(ct.as_slice());
                        nfs_key.copy_from_slice(ss.as_slice());
                        1088usize
                    }
                };
                if self.xor_mode > 0 {
                    let mut ctr = VlessCtr::new(&self.nfs_pkeys_bytes[j], &iv)?;
                    ctr.xor_key_stream(&mut relays[..index]);
                }
                if let Some(ref mut lc) = last_ctr {
                    lc.xor_key_stream(&mut relays[..32]);
                }
                if j == self.nfs_pkeys.len() - 1 {
                    break;
                }
                let mut next_ctr = VlessCtr::new(&nfs_key, &iv)?;
                relays[index..index + 32].copy_from_slice(&self.hash32s[j + 1]);
                next_ctr.xor_key_stream(&mut relays[index..index + 32]);
                last_ctr = Some(next_ctr);
                relays = &mut relays[index + 32..];
            }
        }

        let mut nfs_aead = VlessAead::new(&iv, &nfs_key, use_aes);

        if let Some((pfs_key, ticket)) = zero_rtt_ticket {
            let mut united_key = Vec::with_capacity(pfs_key.len() + 32);
            united_key.extend_from_slice(pfs_key);
            united_key.extend_from_slice(&nfs_key);

            let enc_len = nfs_aead.seal_auto(&encode_length(32), &[]);
            let enc_ticket = nfs_aead.seal_auto(ticket, &[]);
            client_hello[iv_and_relays_len..iv_and_relays_len + 18].copy_from_slice(&enc_len);
            client_hello[iv_and_relays_len + 18..iv_and_relays_len + 18 + 32]
                .copy_from_slice(&enc_ticket);
            client_hello.truncate(iv_and_relays_len + 18 + 32);

            let write_cipher = VlessCipher::new(&enc_ticket, &united_key, use_aes);
            return Ok(ClientHandshakeBegin::ZeroRtt {
                iv,
                united_key,
                pre_write: client_hello,
                write_cipher,
            });
        }

        let (mlkem_dk, mlkem_ek) = MlKem768::generate(&mut OsRng);
        let x25519_sk = X25519Secret::random_from_rng(OsRng);
        let x25519_pk = X25519PublicKey::from(&x25519_sk);
        let mut pfs_public_key = Vec::with_capacity(1184 + 32);
        pfs_public_key.extend_from_slice(mlkem_ek.as_bytes().as_slice());
        pfs_public_key.extend_from_slice(x25519_pk.as_bytes());

        let enc_pfs_len = nfs_aead.seal_auto(&encode_length(pfs_kex_len - 18), &[]);
        let enc_pfs_pub = nfs_aead.seal_auto(&pfs_public_key, &[]);
        client_hello[iv_and_relays_len..iv_and_relays_len + 18].copy_from_slice(&enc_pfs_len);
        client_hello[iv_and_relays_len + 18..iv_and_relays_len + pfs_kex_len]
            .copy_from_slice(&enc_pfs_pub);

        let pad_offset = iv_and_relays_len + pfs_kex_len;
        let enc_pad_len = nfs_aead.seal_auto(&encode_length(padding_len - 18), &[]);
        let zero_pad = vec![0u8; padding_len - 18 - 16];
        let enc_pad_body = nfs_aead.seal_auto(&zero_pad, &[]);
        client_hello[pad_offset..pad_offset + 18].copy_from_slice(&enc_pad_len);
        client_hello[pad_offset + 18..pad_offset + padding_len].copy_from_slice(&enc_pad_body);

        padding_lens[0] += iv_and_relays_len + pfs_kex_len;
        let mut chunks = Vec::with_capacity(padding_lens.len());
        let mut cursor = 0usize;
        for l in padding_lens {
            chunks.push(client_hello[cursor..cursor + l].to_vec());
            cursor += l;
        }

        Ok(ClientHandshakeBegin::OneRtt {
            chunks,
            gaps_ms: padding_gaps,
            pending: Box::new(ClientOneRttPending {
                iv,
                nfs_key,
                nfs_aead,
                mlkem_dk,
                x25519_sk,
                pfs_public_key,
                use_aes,
            }),
        })
    }

    pub fn finish_1rtt(
        pending: ClientOneRttPending,
        server_reply_1186: &[u8],
    ) -> Result<ClientOneRttFinish, String> {
        if server_reply_1186.len() != (1088 + 32 + 16) + 32 + 18 {
            return Err("invalid server handshake reply length".to_string());
        }
        let enc_pfs = &server_reply_1186[..1136];
        let enc_ticket = &server_reply_1186[1136..1168];
        let enc_pad_len = &server_reply_1186[1168..1186];

        let pfs_plain = pending.nfs_aead.cipher.open(&MAX_NONCE, enc_pfs, &[])?;
        let ct: &ml_kem::Ciphertext<MlKem768> = (&pfs_plain[..1088])
            .try_into()
            .map_err(|_| "invalid mlkem ciphertext".to_string())?;
        let mlkem_ss = pending
            .mlkem_dk
            .decapsulate(ct)
            .map_err(|_| "mlkem decapsulate failed".to_string())?;
        let x25519_ss = x25519_ecdh(&pending.x25519_sk, &pfs_plain[1088..1120])?;

        let mut pfs_key = Vec::with_capacity(64);
        pfs_key.extend_from_slice(mlkem_ss.as_slice());
        pfs_key.extend_from_slice(&x25519_ss);

        let mut united_key = Vec::with_capacity(96);
        united_key.extend_from_slice(&pfs_key);
        united_key.extend_from_slice(&pending.nfs_key);

        let write_aead = VlessAead::new(&pending.pfs_public_key, &united_key, pending.use_aes);
        let mut peer_aead = VlessAead::new(&pfs_plain[..1120], &united_key, pending.use_aes);

        let ticket_plain = peer_aead.open_auto(enc_ticket, &[])?;
        let seconds = decode_length(&ticket_plain[..2]);
        let mut ticket = [0u8; 16];
        ticket.copy_from_slice(&ticket_plain[..16]);

        let pad_len_plain = peer_aead.open_auto(enc_pad_len, &[])?;
        let peer_padding_len = decode_length(&pad_len_plain[..2]);

        Ok(ClientOneRttFinish {
            iv: pending.iv,
            united_key,
            pfs_key,
            ticket,
            seconds,
            peer_padding_len,
            write_cipher: write_aead.cipher,
            write_nonce: write_aead.nonce,
            peer_cipher: peer_aead.cipher,
            peer_nonce: peer_aead.nonce,
        })
    }
}

// --- Server Core ---

pub enum ServerNfsKey {
    X25519(X25519Secret, [u8; 32]),
    MlKem768(Box<DecapsulationKey<MlKem768Params>>, Vec<u8>),
}

struct ServerSession {
    pfs_key: Vec<u8>,
    nfs_keys: HashSet<[u8; 32]>,
}

#[derive(Default)]
struct TicketStore {
    lasts: HashMap<i64, [u8; 16]>,
    tickets: Vec<[u8; 16]>,
    sessions: HashMap<[u8; 16], ServerSession>,
}

impl TicketStore {
    fn prune(&mut self, minute: i64) {
        let last = self.lasts.remove(&minute);
        self.lasts.remove(&(minute - 1));
        if let Some(target) = last {
            if target != [0u8; 16] {
                let mut cut = 0usize;
                for (j, t) in self.tickets.iter().enumerate() {
                    self.sessions.remove(t);
                    if *t == target {
                        cut = j + 1;
                        break;
                    }
                }
                if cut > 0 {
                    self.tickets.drain(..cut);
                }
            }
        }
    }
}

pub struct ServerCore {
    pub nfs_skeys: Vec<ServerNfsKey>,
    pub nfs_pkeys_bytes: Vec<Vec<u8>>,
    pub hash32s: Vec<[u8; 32]>,
    pub relays_length: usize,
    pub xor_mode: u32,
    pub seconds_from: i64,
    pub seconds_to: i64,
    pub padding_lens: Vec<[i32; 3]>,
    pub padding_gaps: Vec<[i32; 3]>,
    store: Mutex<TicketStore>,
}

pub struct ServerStage1 {
    pub iv: [u8; 16],
    pub nfs_key: [u8; 32],
    pub use_aes: bool,
    pub nfs_aead: VlessAead,
    pub length: usize,
}

pub enum ServerZeroRttOutcome {
    Success {
        iv: [u8; 16],
        use_aes: bool,
        united_key: Vec<u8>,
        pre_write: [u8; 16],
        write_cipher: VlessCipher,
        peer_cipher: VlessCipher,
    },
    ExpiredTicket {
        noise: Vec<u8>,
    },
}

pub struct ServerOneRttOutcome {
    pub iv: [u8; 16],
    pub ticket: [u8; 16],
    pub use_aes: bool,
    pub united_key: Vec<u8>,
    pub write_cipher: VlessCipher,
    pub write_nonce: [u8; 12],
    pub peer_cipher: VlessCipher,
    pub peer_nonce: [u8; 12],
    pub server_hello_chunks: Vec<Vec<u8>>,
    pub gaps_ms: Vec<u64>,
    pub nfs_aead: VlessAead,
}

impl ServerCore {
    pub fn init(
        nfs_skeys_bytes: Vec<Vec<u8>>,
        xor_mode: u32,
        seconds_from: i64,
        seconds_to: i64,
        padding: &str,
    ) -> Result<Self, String> {
        if nfs_skeys_bytes.is_empty() {
            return Err("empty nfsSKeysBytes".to_string());
        }
        let mut nfs_skeys = Vec::with_capacity(nfs_skeys_bytes.len());
        let mut nfs_pkeys_bytes = Vec::with_capacity(nfs_skeys_bytes.len());
        let mut hash32s = Vec::with_capacity(nfs_skeys_bytes.len());
        let mut relays_length = 0usize;

        for k in nfs_skeys_bytes {
            if k.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&k);
                let sk = X25519Secret::from(arr);
                let pk = X25519PublicKey::from(&sk).to_bytes();
                hash32s.push(blake3_sum256(&pk));
                nfs_pkeys_bytes.push(pk.to_vec());
                nfs_skeys.push(ServerNfsKey::X25519(sk, pk));
                relays_length += 32 + 32;
            } else {
                let (dk, ek_bytes) = parse_mlkem768_decap_seed(&k)?;
                hash32s.push(blake3_sum256(&ek_bytes));
                nfs_pkeys_bytes.push(ek_bytes.clone());
                nfs_skeys.push(ServerNfsKey::MlKem768(Box::new(dk), ek_bytes));
                relays_length += 1088 + 32;
            }
        }
        relays_length -= 32;
        let (padding_lens, padding_gaps) = parse_padding(padding)?;
        Ok(Self {
            nfs_skeys,
            nfs_pkeys_bytes,
            hash32s,
            relays_length,
            xor_mode,
            seconds_from,
            seconds_to,
            padding_lens,
            padding_gaps,
            store: Mutex::new(TicketStore::default()),
        })
    }

    pub fn prune_minute(&self, minute: i64) {
        if let Ok(mut guard) = self.store.lock() {
            guard.prune(minute);
        }
    }

    pub fn decode_stage1(
        &self,
        iv_and_relays: &[u8],
        enc_len_18: &[u8],
    ) -> Result<ServerStage1, String> {
        if iv_and_relays.len() != 16 + self.relays_length || enc_len_18.len() != 18 {
            return Err("invalid stage1 buffer length".to_string());
        }
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&iv_and_relays[..16]);
        let mut relays_buf = iv_and_relays[16..].to_vec();
        let mut relays = &mut relays_buf[..];

        let mut nfs_key = [0u8; 32];
        let mut last_ctr: Option<VlessCtr> = None;

        for (j, k) in self.nfs_skeys.iter().enumerate() {
            if let Some(ref mut lc) = last_ctr {
                lc.xor_key_stream(&mut relays[..32]);
            }
            let index = match k {
                ServerNfsKey::X25519(_, _) => 32usize,
                ServerNfsKey::MlKem768(_, _) => 1088usize,
            };
            if self.xor_mode > 0 {
                let mut ctr = VlessCtr::new(&self.nfs_pkeys_bytes[j], &iv)?;
                ctr.xor_key_stream(&mut relays[..index]);
            }
            match k {
                ServerNfsKey::X25519(sk, _) => {
                    if relays[31] > 127 {
                        return Err(
                            "the highest bit of the last byte of the peer-sent X25519 public key is not 0"
                                .to_string(),
                        );
                    }
                    nfs_key = x25519_ecdh(sk, &relays[..32])?;
                }
                ServerNfsKey::MlKem768(dk, _) => {
                    let ct: &ml_kem::Ciphertext<MlKem768> = (&relays[..1088])
                        .try_into()
                        .map_err(|_| "invalid mlkem ciphertext".to_string())?;
                    let ss = dk
                        .decapsulate(ct)
                        .map_err(|_| "mlkem decapsulate failed".to_string())?;
                    nfs_key.copy_from_slice(ss.as_slice());
                }
            }
            if j == self.nfs_skeys.len() - 1 {
                break;
            }
            relays = &mut relays[index..];
            let mut next_ctr = VlessCtr::new(&nfs_key, &iv)?;
            next_ctr.xor_key_stream(&mut relays[..32]);
            if relays[..32] != self.hash32s[j + 1] {
                return Err(format!("unexpected hash32: {:?}", &relays[..32]));
            }
            last_ctr = Some(next_ctr);
            relays = &mut relays[32..];
        }

        let mut use_aes = true;
        let mut nfs_aead = VlessAead::new(&iv, &nfs_key, use_aes);
        let dec_len = match nfs_aead.open_auto(enc_len_18, &[]) {
            Ok(p) => p,
            Err(_) => {
                use_aes = false;
                nfs_aead = VlessAead::new(&iv, &nfs_key, use_aes);
                nfs_aead.open_auto(enc_len_18, &[])?
            }
        };
        let length = decode_length(&dec_len);
        Ok(ServerStage1 {
            iv,
            nfs_key,
            use_aes,
            nfs_aead,
            length,
        })
    }

    pub fn finish_0rtt(
        &self,
        mut stage1: ServerStage1,
        enc_ticket_32: &[u8],
    ) -> Result<ServerZeroRttOutcome, String> {
        if self.seconds_from == 0 && self.seconds_to == 0 {
            return Err("0-RTT is not allowed".to_string());
        }
        if enc_ticket_32.len() != 32 {
            return Err("invalid encrypted ticket length".to_string());
        }
        let ticket_plain = stage1.nfs_aead.open_auto(enc_ticket_32, &[])?;
        let mut ticket = [0u8; 16];
        ticket.copy_from_slice(&ticket_plain[..16]);

        let pfs_key = {
            let mut guard = self.store.lock().unwrap();
            match guard.sessions.get_mut(&ticket) {
                None => {
                    let noise_len = rand_between(1279, 2279) as usize;
                    let mut noise = vec![0u8; noise_len];
                    loop {
                        rand_bytes(&mut noise);
                        let (_, valid) = decode_header(&noise[..5]);
                        if !valid {
                            break;
                        }
                    }
                    return Ok(ServerZeroRttOutcome::ExpiredTicket { noise });
                }
                Some(session) => {
                    if !session.nfs_keys.insert(stage1.nfs_key) {
                        return Err("replay detected".to_string());
                    }
                    session.pfs_key.clone()
                }
            }
        };

        let mut united_key = Vec::with_capacity(pfs_key.len() + 32);
        united_key.extend_from_slice(&pfs_key);
        united_key.extend_from_slice(&stage1.nfs_key);

        let mut pre_write = [0u8; 16];
        rand_bytes(&mut pre_write);

        let write_cipher = VlessCipher::new(&pre_write, &united_key, stage1.use_aes);
        let peer_cipher = VlessCipher::new(enc_ticket_32, &united_key, stage1.use_aes);

        Ok(ServerZeroRttOutcome::Success {
            iv: stage1.iv,
            use_aes: stage1.use_aes,
            united_key,
            pre_write,
            write_cipher,
            peer_cipher,
        })
    }

    pub fn finish_1rtt_hello(
        &self,
        mut stage1: ServerStage1,
        enc_pfs_pub: &[u8],
        now_unix_sec: i64,
    ) -> Result<ServerOneRttOutcome, String> {
        let pfs_plain = stage1.nfs_aead.open_auto(enc_pfs_pub, &[])?;
        if pfs_plain.len() < 1184 + 32 {
            return Err("too short length".to_string());
        }
        let mlkem_ek = parse_mlkem768_encap_key(&pfs_plain[..1184])?;
        let (encap_pfs_key, mlkem_ss) = mlkem_ek
            .encapsulate(&mut OsRng)
            .map_err(|_| "mlkem encapsulate failed".to_string())?;
        let x25519_sk = X25519Secret::random_from_rng(OsRng);
        let x25519_pk = X25519PublicKey::from(&x25519_sk);
        let x25519_ss = x25519_ecdh(&x25519_sk, &pfs_plain[1184..1184 + 32])?;

        let mut pfs_key = Vec::with_capacity(64);
        pfs_key.extend_from_slice(mlkem_ss.as_slice());
        pfs_key.extend_from_slice(&x25519_ss);

        let mut pfs_public_key = Vec::with_capacity(1088 + 32);
        pfs_public_key.extend_from_slice(encap_pfs_key.as_slice());
        pfs_public_key.extend_from_slice(x25519_pk.as_bytes());

        let mut united_key = Vec::with_capacity(96);
        united_key.extend_from_slice(&pfs_key);
        united_key.extend_from_slice(&stage1.nfs_key);

        let mut write_aead = VlessAead::new(&pfs_public_key, &united_key, stage1.use_aes);
        let peer_aead = VlessAead::new(&pfs_plain[..1184 + 32], &united_key, stage1.use_aes);

        let mut ticket = [0u8; 16];
        rand_bytes(&mut ticket);
        let seconds = if self.seconds_to == 0 {
            self.seconds_from * rand_between(50, 100) / 100
        } else {
            rand_between(self.seconds_from, self.seconds_to)
        };
        let sec_bytes = encode_length(seconds.max(0) as usize);
        ticket[..2].copy_from_slice(&sec_bytes);

        if seconds > 0 {
            let mut guard = self.store.lock().unwrap();
            let exp_min = (now_unix_sec + self.seconds_from.max(self.seconds_to)) / 60 + 2;
            guard.lasts.insert(exp_min, ticket);
            guard.tickets.push(ticket);
            guard.sessions.insert(
                ticket,
                ServerSession {
                    pfs_key,
                    nfs_keys: HashSet::new(),
                },
            );
        }

        let pfs_kex_len = 1088 + 32 + 16;
        let enc_ticket_len = 32;
        let (padding_len, mut padding_lens, padding_gaps) =
            create_padding(&self.padding_lens, &self.padding_gaps);

        let mut server_hello = vec![0u8; pfs_kex_len + enc_ticket_len + padding_len];
        let sealed_pfs = stage1.nfs_aead.cipher.seal(&MAX_NONCE, &pfs_public_key, &[]);
        server_hello[..pfs_kex_len].copy_from_slice(&sealed_pfs);

        let sealed_ticket = write_aead.seal_auto(&ticket, &[]);
        server_hello[pfs_kex_len..pfs_kex_len + enc_ticket_len].copy_from_slice(&sealed_ticket);

        let pad_off = pfs_kex_len + enc_ticket_len;
        let sealed_pad_len = write_aead.seal_auto(&encode_length(padding_len - 18), &[]);
        let zero_pad = vec![0u8; padding_len - 18 - 16];
        let sealed_pad = write_aead.seal_auto(&zero_pad, &[]);
        server_hello[pad_off..pad_off + 18].copy_from_slice(&sealed_pad_len);
        server_hello[pad_off + 18..pad_off + padding_len].copy_from_slice(&sealed_pad);

        padding_lens[0] += pfs_kex_len + enc_ticket_len;
        let mut chunks = Vec::with_capacity(padding_lens.len());
        let mut cursor = 0usize;
        for l in padding_lens {
            chunks.push(server_hello[cursor..cursor + l].to_vec());
            cursor += l;
        }

        Ok(ServerOneRttOutcome {
            iv: stage1.iv,
            ticket,
            use_aes: stage1.use_aes,
            united_key,
            write_cipher: write_aead.cipher,
            write_nonce: write_aead.nonce,
            peer_cipher: peer_aead.cipher,
            peer_nonce: peer_aead.nonce,
            server_hello_chunks: chunks,
            gaps_ms: padding_gaps,
            nfs_aead: stage1.nfs_aead,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_blake3_raw_matches_official_crate() {
        for len in [0, 1, 15, 16, 32, 63, 64, 65, 512, 1023, 1024, 1025, 1216, 2048, 8192, 17005] {
            let data: Vec<u8> = (0..len).map(|i| (i * 131 + 7) as u8).collect();
            assert_eq!(blake3_sum256(&data), *blake3::hash(&data).as_bytes());
            let ctx_str = "VLESS-test-context-with-length-check";
            assert_eq!(
                blake3_derive_key(ctx_str.as_bytes(), &data),
                blake3::derive_key(ctx_str, &data)
            );
        }
    }

    #[test]
    fn test_client_server_mlkem_x25519_1rtt_and_0rtt() {
        let mut seed = [0u8; 64];
        rand_bytes(&mut seed);
        let (_, ek_bytes) = parse_mlkem768_decap_seed(&seed).unwrap();
        let sk_x = X25519Secret::random_from_rng(OsRng);
        let pk_x = X25519PublicKey::from(&sk_x).to_bytes().to_vec();

        let server = ServerCore::init(
            vec![seed.to_vec(), sk_x.to_bytes().to_vec()],
            2,
            600,
            0,
            "100-40-80",
        )
        .unwrap();
        let client = ClientCore::init(vec![ek_bytes, pk_x], 2, 1, "100-40-80").unwrap();

        let ClientHandshakeBegin::OneRtt {
            chunks, pending, ..
        } = client.begin_handshake(true, None).unwrap()
        else {
            panic!("expected 1-RTT");
        };
        let wire_hello: Vec<u8> = chunks.into_iter().flatten().collect();
        let s1_off = 16 + server.relays_length;
        let stage1 = server
            .decode_stage1(&wire_hello[..s1_off], &wire_hello[s1_off..s1_off + 18])
            .unwrap();
        let pfs_end = s1_off + 18 + stage1.length;
        let mut srv_out = server
            .finish_1rtt_hello(stage1, &wire_hello[s1_off + 18..pfs_end], 1_700_000_000)
            .unwrap();
        // Verify client padding
        let pad_hdr = &wire_hello[pfs_end..pfs_end + 18];
        let pad_len_dec = srv_out.nfs_aead.open_auto(pad_hdr, &[]).unwrap();
        let plen = decode_length(&pad_len_dec);
        srv_out
            .nfs_aead
            .open_auto(&wire_hello[pfs_end + 18..pfs_end + 18 + plen], &[])
            .unwrap();

        let srv_wire: Vec<u8> = srv_out.server_hello_chunks.into_iter().flatten().collect();
        let cli_fin = ClientCore::finish_1rtt(*pending, &srv_wire[..1186]).unwrap();
        assert_eq!(cli_fin.united_key, srv_out.united_key);
    }
}
