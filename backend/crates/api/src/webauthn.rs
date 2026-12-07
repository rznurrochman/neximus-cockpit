//! A small WebAuthn relying party (passkeys), written against the W3C spec instead of pulling `webauthn-rs`, which
//! needs OpenSSL in the release build. Supported: ES256 (-7), EdDSA (-8), RS256 (-257); attestation "none" (we do not
//! check where an authenticator comes from, only that it holds the key); discoverable credentials.
//!
//! Pure functions only: the HTTP layer stores challenges and credentials (routes/passkeys.rs).
use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const ALG_ES256: i64 = -7;
pub const ALG_EDDSA: i64 = -8;
pub const ALG_RS256: i64 = -257;

pub fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// base64url, with or without padding (browsers' `toJSON()` omit it; some libraries add it).
pub fn unb64(s: &str) -> Result<Vec<u8>, String> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s.trim().trim_end_matches('=')).map_err(|_| "Invalid base64url data.".to_string())
}

// ---------------------------------------------------------------- CBOR (RFC 8949), only what authenticators send

#[derive(Debug, Clone, PartialEq)]
pub enum Cbor {
    Uint(u64),
    Neg(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Cbor>),
    Map(Vec<(Cbor, Cbor)>),
    Bool(bool),
    Null,
}

impl Cbor {
    pub fn int(&self) -> Option<i64> {
        match self {
            Cbor::Uint(u) => i64::try_from(*u).ok(),
            Cbor::Neg(n) => Some(*n),
            _ => None,
        }
    }
    pub fn bytes(&self) -> Option<&[u8]> {
        match self {
            Cbor::Bytes(b) => Some(b),
            _ => None,
        }
    }
    pub fn text(&self) -> Option<&str> {
        match self {
            Cbor::Text(t) => Some(t),
            _ => None,
        }
    }
    /// Map lookup by integer key (COSE) or text key (attestation object).
    pub fn get_int(&self, k: i64) -> Option<&Cbor> {
        match self {
            Cbor::Map(m) => m.iter().find(|(key, _)| key.int() == Some(k)).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn get_text(&self, k: &str) -> Option<&Cbor> {
        match self {
            Cbor::Map(m) => m.iter().find(|(key, _)| key.text() == Some(k)).map(|(_, v)| v),
            _ => None,
        }
    }
}

/// Decode one CBOR item; returns it and the number of bytes used. Depth and sizes are bounded.
pub fn cbor_decode(data: &[u8]) -> Result<(Cbor, usize), String> {
    fn arg(data: &[u8], pos: &mut usize, info: u8) -> Result<u64, String> {
        let take = |pos: &mut usize, n: usize| -> Result<u64, String> {
            let s = data.get(*pos..*pos + n).ok_or("Truncated CBOR.")?;
            *pos += n;
            Ok(s.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b)))
        };
        match info {
            0..=23 => Ok(u64::from(info)),
            24 => take(pos, 1),
            25 => take(pos, 2),
            26 => take(pos, 4),
            27 => take(pos, 8),
            _ => Err("Unsupported CBOR (indefinite length).".into()),
        }
    }
    fn item(data: &[u8], pos: &mut usize, depth: u8) -> Result<Cbor, String> {
        if depth > 16 {
            return Err("CBOR nested too deeply.".into());
        }
        let b = *data.get(*pos).ok_or("Truncated CBOR.")?;
        *pos += 1;
        let (major, info) = (b >> 5, b & 0x1f);
        if major == 7 {
            return match info {
                20 => Ok(Cbor::Bool(false)),
                21 => Ok(Cbor::Bool(true)),
                22 | 23 => Ok(Cbor::Null),
                _ => Err("Unsupported CBOR simple value.".into()),
            };
        }
        let n = arg(data, pos, info)?;
        let len = |n: u64| -> Result<usize, String> { usize::try_from(n).ok().filter(|l| *l <= 1 << 20).ok_or_else(|| "CBOR item too large.".to_string()) };
        match major {
            0 => Ok(Cbor::Uint(n)),
            1 => Ok(Cbor::Neg(-1 - i64::try_from(n).map_err(|_| "CBOR integer out of range.")?)),
            2 | 3 => {
                let l = len(n)?;
                let s = data.get(*pos..*pos + l).ok_or("Truncated CBOR.")?.to_vec();
                *pos += l;
                if major == 2 {
                    Ok(Cbor::Bytes(s))
                } else {
                    String::from_utf8(s).map(Cbor::Text).map_err(|_| "Invalid CBOR text.".into())
                }
            }
            4 => {
                let l = len(n)?.min(1024);
                let mut v = Vec::with_capacity(l);
                for _ in 0..l {
                    v.push(item(data, pos, depth + 1)?);
                }
                Ok(Cbor::Array(v))
            }
            5 => {
                let l = len(n)?.min(1024);
                let mut v = Vec::with_capacity(l);
                for _ in 0..l {
                    let k = item(data, pos, depth + 1)?;
                    let val = item(data, pos, depth + 1)?;
                    v.push((k, val));
                }
                Ok(Cbor::Map(v))
            }
            6 => item(data, pos, depth + 1), // tags: ignore the tag, keep the value
            _ => Err("Unsupported CBOR type.".into()),
        }
    }
    let mut pos = 0;
    let v = item(data, &mut pos, 0)?;
    Ok((v, pos))
}

// ---------------------------------------------------------------- COSE public keys

#[derive(Debug, Clone, PartialEq)]
pub enum PublicKey {
    Es256 { x: Vec<u8>, y: Vec<u8> },
    Ed25519 { x: Vec<u8> },
    Rs256 { n: Vec<u8>, e: Vec<u8> },
}

impl PublicKey {
    pub fn alg(&self) -> i64 {
        match self {
            PublicKey::Es256 { .. } => ALG_ES256,
            PublicKey::Ed25519 { .. } => ALG_EDDSA,
            PublicKey::Rs256 { .. } => ALG_RS256,
        }
    }

    /// From a COSE_Key map (RFC 9053).
    pub fn from_cose(k: &Cbor) -> Result<PublicKey, String> {
        let kty = k.get_int(1).and_then(Cbor::int).ok_or("COSE key without kty.")?;
        let alg = k.get_int(3).and_then(Cbor::int).ok_or("COSE key without alg.")?;
        let bytes = |label: i64| k.get_int(label).and_then(Cbor::bytes).map(<[u8]>::to_vec).ok_or_else(|| format!("COSE key without parameter {label}."));
        match (kty, alg) {
            (2, ALG_ES256) => {
                if k.get_int(-1).and_then(Cbor::int) != Some(1) {
                    return Err("Only the P-256 curve is supported for ES256.".into());
                }
                let (x, y) = (bytes(-2)?, bytes(-3)?);
                if x.len() != 32 || y.len() != 32 {
                    return Err("Invalid P-256 key.".into());
                }
                // reject points that are not on the curve now, not at the first login
                let pk = PublicKey::Es256 { x, y };
                pk.es256_key()?;
                Ok(pk)
            }
            (1, ALG_EDDSA) => {
                if k.get_int(-1).and_then(Cbor::int) != Some(6) {
                    return Err("Only Ed25519 is supported for EdDSA.".into());
                }
                let x = bytes(-2)?;
                let arr: [u8; 32] = x.as_slice().try_into().map_err(|_| "Invalid Ed25519 key.")?;
                ed25519_dalek::VerifyingKey::from_bytes(&arr).map_err(|_| "Invalid Ed25519 key.")?;
                Ok(PublicKey::Ed25519 { x })
            }
            (3, ALG_RS256) => {
                let (n, e) = (bytes(-1)?, bytes(-2)?);
                if !(2048..=4096).contains(&bit_len(&n)) {
                    return Err("RSA keys must have 2048-4096 bits.".into());
                }
                let pk = PublicKey::Rs256 { n, e };
                pk.rsa_key()?;
                Ok(pk)
            }
            _ => Err(format!("Unsupported key type {kty} / algorithm {alg}.")),
        }
    }

    fn es256_key(&self) -> Result<p256::ecdsa::VerifyingKey, String> {
        let PublicKey::Es256 { x, y } = self else { return Err("Not an ES256 key.".into()) };
        let mut sec1 = Vec::with_capacity(65);
        sec1.push(0x04);
        sec1.extend_from_slice(x);
        sec1.extend_from_slice(y);
        p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1).map_err(|_| "Invalid P-256 key.".to_string())
    }

    fn rsa_key(&self) -> Result<rsa::PublicKey, String> {
        let PublicKey::Rs256 { n, e } = self else { return Err("Not an RS256 key.".into()) };
        rsa::PublicKey::new_with_size_limits(rsa::BoxedUint::from_be_slice_vartime(n), rsa::BoxedUint::from_be_slice_vartime(e), 2048..=4096).map_err(|_| "Invalid RSA key.".to_string())
    }

    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<(), String> {
        use p256::ecdsa::signature::Verifier;
        let bad = || "The passkey signature is not valid.".to_string();
        match self {
            PublicKey::Es256 { .. } => {
                let s = p256::ecdsa::DerSignature::from_bytes(sig).map_err(|_| bad())?;
                self.es256_key()?.verify(msg, &s).map_err(|_| bad())
            }
            PublicKey::Ed25519 { x } => {
                let arr: [u8; 32] = x.as_slice().try_into().map_err(|_| bad())?;
                let k = ed25519_dalek::VerifyingKey::from_bytes(&arr).map_err(|_| bad())?;
                let s = ed25519_dalek::Signature::from_slice(sig).map_err(|_| bad())?;
                k.verify_strict(msg, &s).map_err(|_| bad())
            }
            PublicKey::Rs256 { .. } => {
                let k = rsa::pkcs1v15::VerifyingKey::<Sha256>::new(self.rsa_key()?);
                let s = rsa::pkcs1v15::Signature::try_from(sig).map_err(|_| bad())?;
                k.verify(msg, &s).map_err(|_| bad())
            }
        }
    }

    /// Stored form: JSON (no binary column needed).
    pub fn to_json(&self) -> String {
        match self {
            PublicKey::Es256 { x, y } => json!({"kty": "EC2", "x": b64(x), "y": b64(y)}),
            PublicKey::Ed25519 { x } => json!({"kty": "OKP", "x": b64(x)}),
            PublicKey::Rs256 { n, e } => json!({"kty": "RSA", "n": b64(n), "e": b64(e)}),
        }
        .to_string()
    }

    pub fn from_json(s: &str) -> Result<PublicKey, String> {
        let v: Value = serde_json::from_str(s).map_err(|_| "Stored key is damaged.")?;
        let f = |k: &str| v.get(k).and_then(Value::as_str).ok_or("Stored key is damaged.".to_string()).and_then(unb64);
        match v.get("kty").and_then(Value::as_str) {
            Some("EC2") => Ok(PublicKey::Es256 { x: f("x")?, y: f("y")? }),
            Some("OKP") => Ok(PublicKey::Ed25519 { x: f("x")? }),
            Some("RSA") => Ok(PublicKey::Rs256 { n: f("n")?, e: f("e")? }),
            _ => Err("Stored key is damaged.".into()),
        }
    }
}

/// Real bit length of a big-endian unsigned integer (leading zero bytes and bits ignored).
pub fn bit_len(be: &[u8]) -> usize {
    let mut it = be.iter().skip_while(|b| **b == 0);
    match it.next() {
        Some(first) => (8 - first.leading_zeros() as usize) + 8 * it.count(),
        None => 0,
    }
}

// ---------------------------------------------------------------- authenticator data

pub const FLAG_UP: u8 = 0x01;
pub const FLAG_UV: u8 = 0x04;
pub const FLAG_BE: u8 = 0x08;
pub const FLAG_BS: u8 = 0x10;
pub const FLAG_AT: u8 = 0x40;

#[derive(Debug)]
pub struct AuthData {
    pub rp_id_hash: [u8; 32],
    pub flags: u8,
    pub sign_count: u32,
    /// present in registrations (AT flag)
    pub credential: Option<(Vec<u8>, Vec<u8>, PublicKey)>, // (aaguid, credential id, key)
}

pub fn parse_auth_data(d: &[u8]) -> Result<AuthData, String> {
    if d.len() < 37 {
        return Err("Authenticator data too short.".into());
    }
    let mut rp_id_hash = [0u8; 32];
    rp_id_hash.copy_from_slice(&d[..32]);
    let flags = d[32];
    let sign_count = u32::from_be_bytes([d[33], d[34], d[35], d[36]]);
    let mut credential = None;
    if flags & FLAG_AT != 0 {
        let rest = &d[37..];
        if rest.len() < 18 {
            return Err("Attested credential data too short.".into());
        }
        let aaguid = rest[..16].to_vec();
        let id_len = usize::from(u16::from_be_bytes([rest[16], rest[17]]));
        if id_len == 0 || id_len > 1023 {
            return Err("Invalid credential id length.".into());
        }
        let id = rest.get(18..18 + id_len).ok_or("Truncated credential id.")?.to_vec();
        let (cose, _) = cbor_decode(&rest[18 + id_len..])?;
        credential = Some((aaguid, id, PublicKey::from_cose(&cose)?));
    }
    Ok(AuthData { rp_id_hash, flags, sign_count, credential })
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// clientDataJSON: type, challenge and origin must be exactly what we issued.
pub fn check_client_data(raw: &[u8], typ: &str, challenge: &str, origin: &str) -> Result<(), String> {
    let v: Value = serde_json::from_slice(raw).map_err(|_| "Invalid clientDataJSON.")?;
    if v.get("type").and_then(Value::as_str) != Some(typ) {
        return Err("Wrong WebAuthn ceremony type.".into());
    }
    let got = v.get("challenge").and_then(Value::as_str).ok_or("clientDataJSON without challenge.")?;
    if got.trim_end_matches('=') != challenge {
        return Err("The passkey answered another challenge. Try again.".into());
    }
    if v.get("origin").and_then(Value::as_str) != Some(origin) {
        return Err("The passkey was used on another website address.".into());
    }
    if v.get("crossOrigin").and_then(Value::as_bool) == Some(true) {
        return Err("Cross-origin passkey use is not allowed.".into());
    }
    Ok(())
}

// ---------------------------------------------------------------- ceremonies

#[derive(Debug)]
pub struct NewCredential {
    pub id: Vec<u8>,
    pub key: PublicKey,
    pub aaguid: Vec<u8>,
    pub sign_count: u32,
    pub backup_eligible: bool,
    pub backed_up: bool,
}

/// Registration (`navigator.credentials.create`): verify and extract the new credential.
pub fn finish_registration(client_data: &[u8], attestation_object: &[u8], challenge: &str, origin: &str, rp_id: &str) -> Result<NewCredential, String> {
    check_client_data(client_data, "webauthn.create", challenge, origin)?;
    let (att, _) = cbor_decode(attestation_object)?;
    let auth = att.get_text("authData").and_then(Cbor::bytes).ok_or("Attestation without authenticator data.")?;
    let ad = parse_auth_data(auth)?;
    if ad.rp_id_hash != sha256(rp_id.as_bytes()) {
        return Err("The passkey was created for another domain.".into());
    }
    if ad.flags & FLAG_UP == 0 {
        return Err("The authenticator did not confirm user presence.".into());
    }
    let (aaguid, id, key) = ad.credential.ok_or("The authenticator returned no credential.")?;
    Ok(NewCredential { id, key, aaguid, sign_count: ad.sign_count, backup_eligible: ad.flags & FLAG_BE != 0, backed_up: ad.flags & FLAG_BS != 0 })
}

#[derive(Debug, PartialEq)]
pub struct Assertion {
    pub sign_count: u32,
    pub user_verified: bool,
    pub backed_up: bool,
}

/// Login (`navigator.credentials.get`): verify the signature with the stored key.
#[allow(clippy::too_many_arguments)]
pub fn finish_assertion(
    client_data: &[u8],
    auth_data: &[u8],
    signature: &[u8],
    key: &PublicKey,
    stored_count: u32,
    challenge: &str,
    origin: &str,
    rp_id: &str,
    require_uv: bool,
) -> Result<Assertion, String> {
    check_client_data(client_data, "webauthn.get", challenge, origin)?;
    let ad = parse_auth_data(auth_data)?;
    if ad.rp_id_hash != sha256(rp_id.as_bytes()) {
        return Err("The passkey belongs to another domain.".into());
    }
    if ad.flags & FLAG_UP == 0 {
        return Err("The authenticator did not confirm user presence.".into());
    }
    let uv = ad.flags & FLAG_UV != 0;
    if require_uv && !uv {
        return Err("The authenticator did not verify you (PIN or biometrics).".into());
    }
    let mut msg = auth_data.to_vec();
    msg.extend_from_slice(&sha256(client_data));
    key.verify(&msg, signature)?;
    // a counter that goes backwards means a cloned authenticator; 0 means "no counter" (most passkeys)
    // (once a key has counted, it must keep counting up: 0 or a lower value afterwards is refused)
    if stored_count != 0 && ad.sign_count <= stored_count {
        return Err("This passkey's signature counter went backwards; it may have been cloned. Remove it and register it again.".into());
    }
    Ok(Assertion { sign_count: ad.sign_count, user_verified: uv, backed_up: ad.flags & FLAG_BS != 0 })
}

/// `PublicKeyCredentialCreationOptions` as JSON (binary as base64url).
pub fn creation_options(rp_id: &str, rp_name: &str, user_handle: &[u8], username: &str, challenge: &str, exclude: &[String]) -> Value {
    json!({
        "rp": {"id": rp_id, "name": rp_name},
        "user": {"id": b64(user_handle), "name": username, "displayName": username},
        "challenge": challenge,
        "pubKeyCredParams": [
            {"type": "public-key", "alg": ALG_ES256},
            {"type": "public-key", "alg": ALG_EDDSA},
            {"type": "public-key", "alg": ALG_RS256},
        ],
        "timeout": 300_000,
        "attestation": "none",
        "authenticatorSelection": {"residentKey": "required", "requireResidentKey": true, "userVerification": "preferred"},
        "excludeCredentials": exclude.iter().map(|id| json!({"type": "public-key", "id": id})).collect::<Vec<_>>(),
    })
}

/// `PublicKeyCredentialRequestOptions` as JSON; empty `allow` = discoverable credentials (passwordless).
pub fn request_options(rp_id: &str, challenge: &str, allow: &[(String, Vec<String>)], uv_required: bool) -> Value {
    json!({
        "rpId": rp_id,
        "challenge": challenge,
        "timeout": 300_000,
        "userVerification": if uv_required { "required" } else { "preferred" },
        "allowCredentials": allow.iter().map(|(id, transports)| {
            let mut c = json!({"type": "public-key", "id": id});
            if !transports.is_empty() {
                c["transports"] = json!(transports);
            }
            c
        }).collect::<Vec<_>>(),
    })
}

/// RP ID and origin of a request, or why passkeys cannot be used there. `host` = the Host header (may carry a port).
pub fn rp_for_host(host: &str, secure: bool) -> Result<(String, String), String> {
    let host = host.trim();
    if host.is_empty() {
        return Err("The request has no host name.".into());
    }
    // [v6]:port, v4:port, name:port
    let name = if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or("").to_string()
    } else {
        host.rsplit_once(':').filter(|(_, p)| p.chars().all(|c| c.is_ascii_digit())).map(|(h, _)| h).unwrap_or(host).to_string()
    }
    .to_ascii_lowercase();
    if name.parse::<std::net::IpAddr>().is_ok() {
        return Err("Passkeys need the panel's domain name: browsers do not allow them on an IP address. Open the panel through its domain.".into());
    }
    if name.is_empty() || name.len() > 253 || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.') || name.starts_with('.') || name.ends_with('.') {
        return Err("This host name cannot be used for passkeys.".into());
    }
    let scheme = if !secure && name == "localhost" { "http" } else { "https" };
    if !secure && name != "localhost" {
        return Err("Passkeys need HTTPS.".into());
    }
    Ok((name, format!("{scheme}://{host}")))
}

#[cfg(test)]
pub mod soft {
    //! A software authenticator for tests: builds the exact bytes a browser + authenticator would send.
    use super::*;
    use p256::ecdsa::signature::Signer;

    pub fn cbor_encode(v: &Cbor, out: &mut Vec<u8>) {
        fn head(major: u8, n: u64, out: &mut Vec<u8>) {
            let m = major << 5;
            match n {
                0..=23 => out.push(m | n as u8),
                24..=0xff => out.extend_from_slice(&[m | 24, n as u8]),
                0x100..=0xffff => {
                    out.push(m | 25);
                    out.extend_from_slice(&(n as u16).to_be_bytes());
                }
                0x1_0000..=0xffff_ffff => {
                    out.push(m | 26);
                    out.extend_from_slice(&(n as u32).to_be_bytes());
                }
                _ => {
                    out.push(m | 27);
                    out.extend_from_slice(&n.to_be_bytes());
                }
            }
        }
        match v {
            Cbor::Uint(n) => head(0, *n, out),
            Cbor::Neg(n) => head(1, (-1 - *n) as u64, out),
            Cbor::Bytes(b) => {
                head(2, b.len() as u64, out);
                out.extend_from_slice(b);
            }
            Cbor::Text(t) => {
                head(3, t.len() as u64, out);
                out.extend_from_slice(t.as_bytes());
            }
            Cbor::Array(a) => {
                head(4, a.len() as u64, out);
                a.iter().for_each(|x| cbor_encode(x, out));
            }
            Cbor::Map(m) => {
                head(5, m.len() as u64, out);
                for (k, x) in m {
                    cbor_encode(k, out);
                    cbor_encode(x, out);
                }
            }
            Cbor::Bool(b) => out.push(if *b { 0xf5 } else { 0xf4 }),
            Cbor::Null => out.push(0xf6),
        }
    }

    pub fn int(n: i64) -> Cbor {
        if n >= 0 {
            Cbor::Uint(n as u64)
        } else {
            Cbor::Neg(n)
        }
    }

    /// An ES256 "platform authenticator" with a fixed key.
    pub struct SoftKey {
        pub sk: p256::ecdsa::SigningKey,
        pub id: Vec<u8>,
        pub count: u32,
        pub uv: bool,
    }

    impl SoftKey {
        pub fn new(seed: u8) -> SoftKey {
            let mut bytes = [7u8; 32];
            bytes[0] = seed;
            SoftKey { sk: p256::ecdsa::SigningKey::from_slice(&bytes).expect("key"), id: vec![seed; 20], count: 0, uv: true }
        }

        fn cose(&self) -> Cbor {
            let p = self.sk.verifying_key().to_sec1_point(false);
            let raw = p.as_bytes();
            Cbor::Map(vec![(int(1), int(2)), (int(3), int(ALG_ES256)), (int(-1), int(1)), (int(-2), Cbor::Bytes(raw[1..33].to_vec())), (int(-3), Cbor::Bytes(raw[33..65].to_vec()))])
        }

        fn flags(&self) -> u8 {
            FLAG_UP | if self.uv { FLAG_UV } else { 0 } | FLAG_BE | FLAG_BS
        }

        pub fn client_data(typ: &str, challenge: &str, origin: &str) -> Vec<u8> {
            json!({"type": typ, "challenge": challenge, "origin": origin, "crossOrigin": false}).to_string().into_bytes()
        }

        /// (clientDataJSON, attestationObject)
        pub fn register(&self, rp_id: &str, challenge: &str, origin: &str) -> (Vec<u8>, Vec<u8>) {
            let mut ad = sha256(rp_id.as_bytes()).to_vec();
            ad.push(self.flags() | FLAG_AT);
            ad.extend_from_slice(&self.count.to_be_bytes());
            ad.extend_from_slice(&[0u8; 16]);
            ad.extend_from_slice(&(self.id.len() as u16).to_be_bytes());
            ad.extend_from_slice(&self.id);
            cbor_encode(&self.cose(), &mut ad);
            let att = Cbor::Map(vec![(Cbor::Text("fmt".into()), Cbor::Text("none".into())), (Cbor::Text("attStmt".into()), Cbor::Map(vec![])), (Cbor::Text("authData".into()), Cbor::Bytes(ad))]);
            let mut out = Vec::new();
            cbor_encode(&att, &mut out);
            (Self::client_data("webauthn.create", challenge, origin), out)
        }

        /// (clientDataJSON, authenticatorData, signature)
        pub fn assert(&mut self, rp_id: &str, challenge: &str, origin: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
            self.count = self.count.wrapping_add(1);
            let cd = Self::client_data("webauthn.get", challenge, origin);
            let mut ad = sha256(rp_id.as_bytes()).to_vec();
            ad.push(self.flags());
            ad.extend_from_slice(&self.count.to_be_bytes());
            let mut msg = ad.clone();
            msg.extend_from_slice(&sha256(&cd));
            let sig: p256::ecdsa::Signature = self.sk.sign(&msg);
            (cd, ad, sig.to_der().as_bytes().to_vec())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::soft::*;
    use super::*;

    const RP: &str = "panel.example.com";
    const ORIGIN: &str = "https://panel.example.com";

    #[test]
    fn cbor_round_trip() {
        let v = Cbor::Map(vec![(int(1), int(-7)), (Cbor::Text("a".into()), Cbor::Array(vec![Cbor::Bytes(vec![1; 300]), Cbor::Bool(true), Cbor::Null]))]);
        let mut out = Vec::new();
        cbor_encode(&v, &mut out);
        let (back, used) = cbor_decode(&out).unwrap();
        assert_eq!(back, v);
        assert_eq!(used, out.len());
        assert!(cbor_decode(&[0x5f]).is_err()); // indefinite length
        assert!(cbor_decode(&[0x5a, 0xff, 0xff, 0xff, 0xff]).is_err()); // huge length
        assert!(cbor_decode(&[0x58]).is_err()); // truncated
    }

    #[test]
    fn es256_register_then_login() {
        let mut key = SoftKey::new(1);
        let (cd, att) = key.register(RP, "chal-1", ORIGIN);
        let cred = finish_registration(&cd, &att, "chal-1", ORIGIN, RP).unwrap();
        assert_eq!(cred.id, key.id);
        assert!(cred.backup_eligible && cred.backed_up);
        // stored and loaded back as JSON
        let stored = PublicKey::from_json(&cred.key.to_json()).unwrap();
        assert_eq!(stored, cred.key);

        let (cd, ad, sig) = key.assert(RP, "chal-2", ORIGIN);
        let a = finish_assertion(&cd, &ad, &sig, &stored, 0, "chal-2", ORIGIN, RP, true).unwrap();
        assert_eq!(a.sign_count, 1);
        assert!(a.user_verified);

        // replayed / wrong challenge, wrong origin, wrong RP, tampered signature, counter going back
        assert!(finish_assertion(&cd, &ad, &sig, &stored, 0, "chal-3", ORIGIN, RP, true).is_err());
        assert!(finish_assertion(&cd, &ad, &sig, &stored, 0, "chal-2", "https://evil.example", RP, true).is_err());
        assert!(finish_assertion(&cd, &ad, &sig, &stored, 0, "chal-2", ORIGIN, "other.example.com", true).is_err());
        let mut bad = sig.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(finish_assertion(&cd, &ad, &bad, &stored, 0, "chal-2", ORIGIN, RP, true).is_err());
        assert!(finish_assertion(&cd, &ad, &sig, &stored, 5, "chal-2", ORIGIN, RP, true).unwrap_err().contains("cloned"));
        // the signature from another key does not verify
        let other = SoftKey::new(2);
        let (ocd, oatt) = other.register(RP, "c", ORIGIN);
        let okey = finish_registration(&ocd, &oatt, "c", ORIGIN, RP).unwrap().key;
        assert!(finish_assertion(&cd, &ad, &sig, &okey, 0, "chal-2", ORIGIN, RP, true).is_err());
    }

    #[test]
    fn user_verification_required_for_passwordless() {
        let mut key = SoftKey::new(3);
        let (cd, att) = key.register(RP, "c1", ORIGIN);
        let stored = finish_registration(&cd, &att, "c1", ORIGIN, RP).unwrap().key;
        key.uv = false;
        let (cd, ad, sig) = key.assert(RP, "c2", ORIGIN);
        assert!(finish_assertion(&cd, &ad, &sig, &stored, 0, "c2", ORIGIN, RP, true).is_err());
        assert!(!finish_assertion(&cd, &ad, &sig, &stored, 0, "c2", ORIGIN, RP, false).unwrap().user_verified);
    }

    #[test]
    fn registration_checks() {
        let key = SoftKey::new(4);
        let (cd, att) = key.register(RP, "c1", ORIGIN);
        assert!(finish_registration(&cd, &att, "c1", ORIGIN, "evil.example.com").is_err());
        assert!(finish_registration(&cd, &att, "other", ORIGIN, RP).is_err());
        let get = SoftKey::client_data("webauthn.get", "c1", ORIGIN);
        assert!(finish_registration(&get, &att, "c1", ORIGIN, RP).is_err());
    }

    #[test]
    fn ed25519_verify() {
        use ed25519_dalek::Signer;
        let sk = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let cose = Cbor::Map(vec![(int(1), int(1)), (int(3), int(ALG_EDDSA)), (int(-1), int(6)), (int(-2), Cbor::Bytes(sk.verifying_key().to_bytes().to_vec()))]);
        let pk = PublicKey::from_cose(&cose).unwrap();
        let sig = sk.sign(b"hello");
        pk.verify(b"hello", &sig.to_bytes()).unwrap();
        assert!(pk.verify(b"hellO", &sig.to_bytes()).is_err());
        assert_eq!(PublicKey::from_json(&pk.to_json()).unwrap(), pk);
    }

    #[test]
    fn counter_never_goes_back() {
        let mut key = SoftKey::new(6);
        let (cd, att) = key.register(RP, "c1", ORIGIN);
        let stored = finish_registration(&cd, &att, "c1", ORIGIN, RP).unwrap().key;
        key.count = 9; // next assertion carries 10
        let (cd, ad, sig) = key.assert(RP, "c2", ORIGIN);
        assert_eq!(finish_assertion(&cd, &ad, &sig, &stored, 9, "c2", ORIGIN, RP, true).unwrap().sign_count, 10);
        assert!(finish_assertion(&cd, &ad, &sig, &stored, 10, "c2", ORIGIN, RP, true).is_err(), "equal is refused");
        // a key that once counted and now reports 0
        key.count = u32::MAX; // wraps to 0 on the next assertion
        let (cd, ad, sig) = key.assert(RP, "c3", ORIGIN);
        assert!(finish_assertion(&cd, &ad, &sig, &stored, 10, "c3", ORIGIN, RP, true).is_err());
        // keys without a counter stay at 0
        assert_eq!(finish_assertion(&cd, &ad, &sig, &stored, 0, "c3", ORIGIN, RP, true).unwrap().sign_count, 0);
    }

    #[test]
    fn rsa_size_by_real_bits() {
        assert_eq!(bit_len(&[0, 0, 0x01]), 1);
        assert_eq!(bit_len(&[0x80, 0]), 16);
        assert_eq!(bit_len(&[]), 0);
        let mut n = vec![0u8; 64];
        n.extend(vec![0xffu8; 200]); // 264 bytes long but only 1600 bits
        let padded = Cbor::Map(vec![(int(1), int(3)), (int(3), int(ALG_RS256)), (int(-1), Cbor::Bytes(n)), (int(-2), Cbor::Bytes(vec![1, 0, 1]))]);
        assert!(PublicKey::from_cose(&padded).unwrap_err().contains("2048-4096"));
        let huge = Cbor::Map(vec![(int(1), int(3)), (int(3), int(ALG_RS256)), (int(-1), Cbor::Bytes(vec![0xff; 600])), (int(-2), Cbor::Bytes(vec![1, 0, 1]))]);
        assert!(PublicKey::from_cose(&huge).is_err());
    }

    #[test]
    fn rejects_unsupported_or_bad_keys() {
        let p384 = Cbor::Map(vec![(int(1), int(2)), (int(3), int(-35)), (int(-1), int(2))]);
        assert!(PublicKey::from_cose(&p384).is_err());
        let off_curve = Cbor::Map(vec![(int(1), int(2)), (int(3), int(ALG_ES256)), (int(-1), int(1)), (int(-2), Cbor::Bytes(vec![1; 32])), (int(-3), Cbor::Bytes(vec![1; 32]))]);
        assert!(PublicKey::from_cose(&off_curve).is_err());
        let small_rsa = Cbor::Map(vec![(int(1), int(3)), (int(3), int(ALG_RS256)), (int(-1), Cbor::Bytes(vec![0xff; 64])), (int(-2), Cbor::Bytes(vec![1, 0, 1]))]);
        assert!(PublicKey::from_cose(&small_rsa).is_err());
    }

    #[test]
    fn rp_from_host() {
        assert_eq!(rp_for_host("panel.example.net", true).unwrap(), ("panel.example.net".into(), "https://panel.example.net".into()));
        assert_eq!(rp_for_host("Panel.Example.com:7843", true).unwrap(), ("panel.example.com".into(), "https://Panel.Example.com:7843".into()));
        assert!(rp_for_host("203.0.113.10:7843", true).is_err());
        assert!(rp_for_host("[2001:db8::1]:7843", true).is_err());
        assert_eq!(rp_for_host("localhost:5173", false).unwrap().1, "http://localhost:5173");
        assert!(rp_for_host("panel.example.com", false).is_err());
        assert!(rp_for_host("", true).is_err());
    }

    #[test]
    fn options_shape() {
        let o = creation_options(RP, "Neximus Cockpit", &[1, 2, 3], "andi", "ch", &["abc".into()]);
        assert_eq!(o["rp"]["id"], RP);
        assert_eq!(o["user"]["id"], "AQID");
        assert_eq!(o["excludeCredentials"][0]["id"], "abc");
        assert_eq!(o["authenticatorSelection"]["residentKey"], "required");
        let r = request_options(RP, "ch", &[], true);
        assert_eq!(r["userVerification"], "required");
        assert_eq!(r["allowCredentials"].as_array().unwrap().len(), 0);
    }
}
