use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};

pub const AEAD_NONCE_SIZE: usize = 12;
pub const AEAD_TAG_SIZE: usize = 16;

pub struct WgAead {
    cipher: ChaCha20Poly1305,
}

impl WgAead {
    pub fn new(key: &[u8; 32]) -> Self {
        Self {
            cipher: ChaCha20Poly1305::new(key.into()),
        }
    }

    pub fn seal_in_place(
        &self,
        nonce: &[u8; AEAD_NONCE_SIZE],
        aad: &[u8],
        buf: &mut [u8],
        plaintext_len: usize,
    ) -> Result<usize, &'static str> {
        if buf.len() < plaintext_len + AEAD_TAG_SIZE {
            return Err("destination buffer too small");
        }
        let tag = self
            .cipher
            .encrypt_in_place_detached(Nonce::from_slice(nonce), aad, &mut buf[..plaintext_len])
            .map_err(|_| "chacha20poly1305 seal failed")?;
        buf[plaintext_len..plaintext_len + AEAD_TAG_SIZE].copy_from_slice(&tag);
        Ok(plaintext_len + AEAD_TAG_SIZE)
    }

    pub fn open_in_place(
        &self,
        nonce: &[u8; AEAD_NONCE_SIZE],
        aad: &[u8],
        buf: &mut [u8],
        ciphertext_len: usize,
    ) -> Result<usize, &'static str> {
        if ciphertext_len < AEAD_TAG_SIZE || buf.len() < ciphertext_len {
            return Err("ciphertext too short");
        }
        let plain_len = ciphertext_len - AEAD_TAG_SIZE;
        let mut tag_bytes = [0u8; AEAD_TAG_SIZE];
        tag_bytes.copy_from_slice(&buf[plain_len..ciphertext_len]);
        let tag = Tag::from_slice(&tag_bytes);
        self.cipher
            .decrypt_in_place_detached(Nonce::from_slice(nonce), aad, &mut buf[..plain_len], tag)
            .map_err(|_| "chacha20poly1305 open failed")?;
        Ok(plain_len)
    }
}
