//! TOTP (RFC 6238: HMAC-SHA1, 30 s, 6 digits) for optional webmail two-factor login (copied from cockpit-api).
use hmac::{KeyInit, Mac};

const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn base32(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut buffer: u32 = 0;
    let mut bits = 0;
    for &b in bytes {
        buffer = (buffer << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            out.push(ALPHABET[((buffer >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    out
}

pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buffer: u32 = 0;
    let mut bits = 0;
    for c in s.trim().trim_end_matches('=').chars().filter(|c| !c.is_whitespace()) {
        let v = ALPHABET.iter().position(|a| *a as char == c.to_ascii_uppercase())? as u32;
        buffer = (buffer << 5) | v;
        bits += 5;
        if bits >= 8 {
            out.push((buffer >> (bits - 8)) as u8);
            bits -= 8;
        }
    }
    Some(out)
}

pub fn new_secret() -> String {
    base32(&crate::crypto::random_bytes(20))
}

fn code_at(secret: &[u8], counter: u64) -> u32 {
    let mut mac = <hmac::Hmac<sha1::Sha1> as KeyInit>::new_from_slice(secret).expect("hmac");
    mac.update(&counter.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let off = (h[h.len() - 1] & 0x0f) as usize;
    let bin = ((h[off] as u32 & 0x7f) << 24) | ((h[off + 1] as u32) << 16) | ((h[off + 2] as u32) << 8) | h[off + 3] as u32;
    bin % 1_000_000
}

/// The time step the code belongs to (current step or one either side), for replay protection.
pub fn matching_step(secret_b32: &str, code: &str, now: i64) -> Option<i64> {
    let secret = base32_decode(secret_b32)?;
    let code = code.trim().replace(' ', "");
    if code.len() != 6 || !code.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let want: u32 = code.parse().ok()?;
    let step = now / 30;
    (-1..=1).map(|d| step + d).find(|s| code_at(&secret, *s as u64) == want)
}

/// Accepts the current code and one step either side (clock drift).
#[cfg(test)]
pub fn verify(secret_b32: &str, code: &str, now: i64) -> bool {
    let Some(secret) = base32_decode(secret_b32) else { return false };
    let code = code.trim().replace(' ', "");
    if code.len() != 6 || !code.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let want: u32 = code.parse().unwrap_or(u32::MAX);
    let step = now / 30;
    (-1..=1).any(|d| code_at(&secret, (step + d) as u64) == want)
}

pub fn otpauth_url(secret: &str, user: &str, issuer: &str) -> String {
    let enc = |s: &str| s.bytes().map(|b| if b.is_ascii_alphanumeric() { (b as char).to_string() } else { format!("%{b:02X}") }).collect::<String>();
    format!("otpauth://totp/{}:{}?secret={secret}&issuer={}&algorithm=SHA1&digits=6&period=30", enc(issuer), enc(user), enc(issuer))
}

#[cfg(test)]
pub fn code_for(secret_b32: &str, step: i64) -> String {
    format!("{:06}", code_at(&base32_decode(secret_b32).unwrap(), step as u64))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238() {
        // RFC 6238 test secret "12345678901234567890", T = 59 → 94287082 (8 digits) → 287082
        let secret = base32(b"12345678901234567890");
        assert_eq!(base32_decode(&secret).unwrap(), b"12345678901234567890");
        assert!(verify(&secret, "287082", 59));
        assert!(!verify(&secret, "000000", 59));
    }
}
