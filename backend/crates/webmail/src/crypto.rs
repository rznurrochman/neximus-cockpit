//! Random bytes, hashing and AES-256-GCM for session passwords and TOTP secrets.
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use sha2::Digest;

pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    let mut done = 0;
    while done < b.len() {
        let r = unsafe { libc::getrandom(b[done..].as_mut_ptr() as *mut _, b.len() - done, 0) };
        if r > 0 {
            done += r as usize;
        }
    }
    b
}

pub fn random_key() -> [u8; 32] {
    let mut k = [0u8; 32];
    k.copy_from_slice(&random_bytes(32));
    k
}

pub fn b64url(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

pub fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s.trim()).ok()
}

pub fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD.decode(s.trim()).ok()
}

pub fn token(n: usize) -> String {
    b64url(&random_bytes(n))
}

pub fn sha256_hex(b: &[u8]) -> String {
    hex::encode(sha2::Sha256::digest(b))
}

/// Returns (nonce, ciphertext+tag).
pub fn seal(key: &[u8; 32], plain: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let cipher = Aes256Gcm::new_from_slice(key).expect("32-byte key");
    let nonce = random_bytes(12);
    let ct = cipher.encrypt(&Nonce::try_from(&nonce[..]).expect("12-byte nonce"), plain).expect("encrypt");
    (nonce, ct)
}

pub fn open(key: &[u8; 32], nonce: &[u8], ct: &[u8]) -> Option<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key).ok()?;
    let nonce = Nonce::try_from(nonce).ok()?;
    cipher.decrypt(&nonce, ct).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_roundtrip_needs_the_key() {
        let k = random_key();
        let (n, c) = seal(&k, b"secret password");
        assert_eq!(open(&k, &n, &c).unwrap(), b"secret password");
        let other = random_key();
        assert!(open(&other, &n, &c).is_none());
        let mut tampered = c.clone();
        tampered[0] ^= 1;
        assert!(open(&k, &n, &tampered).is_none());
    }
}
