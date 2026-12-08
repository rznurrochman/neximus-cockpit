//! Secrets at rest (from NeximusAgentCoder src/secrets.rs): "nx1:" + base64(iv 12 | tag 16 | ciphertext),
//! AES-256-GCM, key = 32 random bytes in /etc/neximus/secret.key (owned by the neximus user, 0600).
//! Also password hashing (argon2id) and random tokens.
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use sha2::Digest;
use std::path::Path;

const PREFIX: &str = "nx1:";

#[derive(Clone)]
pub struct Vault {
    key: [u8; 32],
}

pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    getrandom_fill(&mut b);
    b
}

fn getrandom_fill(buf: &mut [u8]) {
    let mut done = 0;
    while done < buf.len() {
        let r = unsafe { libc::getrandom(buf[done..].as_mut_ptr() as *mut _, buf.len() - done, 0) };
        if r > 0 {
            done += r as usize;
        }
    }
}

/// URL-safe random token (`n` bytes of entropy).
pub fn token(n: usize) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(random_bytes(n))
}

/// Readable random password: letters and digits only (safe in SQL, shell, URLs).
pub fn password(len: usize) -> String {
    const SET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    random_bytes(len).iter().map(|b| SET[*b as usize % SET.len()] as char).collect()
}

pub fn sha256_hex(s: &str) -> String {
    hex::encode(sha2::Sha256::digest(s.as_bytes()))
}

impl Vault {
    /// Load the key, creating it when missing.
    pub fn open(path: &Path) -> anyhow::Result<Vault> {
        let b64 = base64::engine::general_purpose::STANDARD;
        let key = match std::fs::read_to_string(path) {
            Ok(text) => b64.decode(text.trim())?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let key = random_bytes(32);
                if let Some(dir) = path.parent() {
                    std::fs::create_dir_all(dir)?;
                }
                use std::io::Write;
                use std::os::unix::fs::OpenOptionsExt;
                let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
                f.write_all(b64.encode(&key).as_bytes())?;
                key
            }
            Err(e) => return Err(e.into()),
        };
        let key: [u8; 32] = key.try_into().map_err(|_| anyhow::anyhow!("{} must hold 32 bytes (base64)", path.display()))?;
        Ok(Vault { key })
    }

    #[cfg(test)]
    pub fn from_key(key: [u8; 32]) -> Vault {
        Vault { key }
    }

    pub fn key(&self) -> &[u8; 32] {
        &self.key
    }

    pub fn encrypt(&self, text: &str) -> String {
        let cipher = Aes256Gcm::new_from_slice(&self.key).expect("32-byte key");
        let iv = random_bytes(12);
        let sealed = cipher.encrypt(&Nonce::try_from(&iv[..]).expect("12-byte nonce"), text.as_bytes()).expect("encrypt");
        let (body, tag) = sealed.split_at(sealed.len() - 16);
        let mut raw = iv;
        raw.extend_from_slice(tag);
        raw.extend_from_slice(body);
        format!("{PREFIX}{}", base64::engine::general_purpose::STANDARD.encode(raw))
    }

    pub fn decrypt(&self, blob: &str) -> anyhow::Result<String> {
        let rest = blob.strip_prefix(PREFIX).ok_or_else(|| anyhow::anyhow!("not an nx1 secret"))?;
        let raw = base64::engine::general_purpose::STANDARD.decode(rest)?;
        anyhow::ensure!(raw.len() >= 28, "damaged secret");
        let cipher = Aes256Gcm::new_from_slice(&self.key).expect("32-byte key");
        let mut sealed = raw[28..].to_vec();
        sealed.extend_from_slice(&raw[12..28]);
        let plain = cipher.decrypt(&Nonce::try_from(&raw[..12]).expect("12-byte nonce"), sealed.as_ref()).map_err(|_| anyhow::anyhow!("the secret cannot be decrypted with this key"))?;
        Ok(String::from_utf8(plain)?)
    }
}

pub fn hash_password(pw: &str) -> String {
    use argon2::password_hash::PasswordHasher;
    argon2::Argon2::default().hash_password_with_salt(pw.as_bytes(), &random_bytes(16)).expect("argon2").to_string()
}

pub fn verify_password(pw: &str, hash: &str) -> bool {
    use argon2::password_hash::{phc::PasswordHash, PasswordVerifier};
    match PasswordHash::new(hash) {
        Ok(h) => argon2::Argon2::default().verify_password(pw.as_bytes(), &h).is_ok(),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let v = Vault::from_key([7u8; 32]);
        let s = v.encrypt("hello");
        assert!(s.starts_with("nx1:"));
        assert_eq!(v.decrypt(&s).unwrap(), "hello");
        let h = hash_password("secret123");
        assert!(verify_password("secret123", &h));
        assert!(!verify_password("nope", &h));
        assert_eq!(password(20).len(), 20);
    }
}
