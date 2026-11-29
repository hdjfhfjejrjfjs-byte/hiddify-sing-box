use getrandom::getrandom;
use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::hash_hmac::ct_eq;

pub const DEFAULT_HANDSHAKE_WINDOW_SECONDS: i64 = 60;
pub const SESSION_ID_HMAC_PAST_BUCKETS: i64 = 2;
pub const SESSION_ID_HMAC_FUTURE_BUCKETS: i64 = 1;

pub struct SessionIdHmacSigner {
    hmac_key: [u8; 32],
    handwindow: i64,
}

impl SessionIdHmacSigner {
    pub fn new_random(handwindow: i64) -> Result<Self, String> {
        let mut key = [0u8; 32];
        getrandom(&mut key).map_err(|e| format!("getrandom: {e}"))?;
        Ok(Self {
            hmac_key: key,
            handwindow: if handwindow > 0 {
                handwindow
            } else {
                DEFAULT_HANDSHAKE_WINDOW_SECONDS
            },
        })
    }

    pub fn derive_session_id_at(
        &self,
        client_sid: &[u8; 8],
        addr_encoded: &[u8],
        current_time: i64,
        offset: i64,
    ) -> [u8; 8] {
        let step = (self.handwindow + 1) / 2;
        let bucket = ((current_time / step) as u32).wrapping_add(offset as u32);
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.hmac_key).expect("hmac sha256");
        mac.update(&bucket.to_be_bytes());
        mac.update(addr_encoded);
        mac.update(client_sid);
        let digest = mac.finalize().into_bytes();
        let mut out = [0u8; 8];
        out.copy_from_slice(&digest[..8]);
        out
    }

    pub fn validate_at(
        &self,
        client_sid: &[u8; 8],
        addr_encoded: &[u8],
        server_sid: &[u8; 8],
        current_time: i64,
    ) -> bool {
        for offset in -SESSION_ID_HMAC_PAST_BUCKETS..=SESSION_ID_HMAC_FUTURE_BUCKETS {
            let expected = self.derive_session_id_at(client_sid, addr_encoded, current_time, offset);
            if ct_eq(&expected, server_sid) {
                return true;
            }
        }
        false
    }
}
