//! Container registry client (phase 12, F11): manifest digests without pulling, for update checks.
//!
//! Anonymous bearer tokens from the registry's challenge, or the owner's saved credentials. Docker Hub HEAD manifest
//! requests do not count against its pull limit; a 429 pauses every docker.io check until the limit resets.
use cockpit_proto::imgupd::{self as iu, Challenge, ImageRef};
use serde_json::Value;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

/// docker.io checks are paused until this unix time (after a 429).
static HUB_PAUSED_UNTIL: AtomicI64 = AtomicI64::new(0);

#[derive(Debug, Clone)]
pub struct Creds {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, PartialEq)]
pub enum RegError {
    RateLimited { until: i64 },
    Unauthorized(String),
    NotFound,
    Other(String),
}

impl std::fmt::Display for RegError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RegError::RateLimited { until } => write!(f, "Docker Hub rate limit reached; checks resume after {}.", wib(*until)),
            RegError::Unauthorized(m) => write!(f, "The registry refused access ({m}). Add credentials for this registry if the image is private."),
            RegError::NotFound => write!(f, "The registry does not know this image or tag."),
            RegError::Other(m) => write!(f, "{m}"),
        }
    }
}

/// "05 Dec 14:30 WIB" (UTC+7).
pub fn wib(unix: i64) -> String {
    chrono::DateTime::from_timestamp(unix + 7 * 3600, 0).map(|d| d.format("%d %b %H:%M WIB").to_string()).unwrap_or_else(|| unix.to_string())
}

pub fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .user_agent("NeximusCockpit/1.0 (+image update check)")
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::limited(5))
        .build()
        .expect("http client")
}

pub fn hub_paused_until() -> i64 {
    HUB_PAUSED_UNTIL.load(Ordering::Relaxed)
}

fn header(r: &reqwest::Response, name: &str) -> Option<String> {
    r.headers().get(name).and_then(|v| v.to_str().ok()).map(str::to_string)
}

/// A bearer token for `repo` from the challenge (with basic credentials when given).
async fn bearer_token(c: &reqwest::Client, ch: &Challenge, repo: &str, creds: Option<&Creds>) -> Result<String, RegError> {
    let Challenge::Bearer { realm, service, scope } = ch else { return Err(RegError::Other("unexpected challenge".into())) };
    // the challenge's scope is for the URL we asked; for /v2/ (login checks) it is empty
    let url = if repo.is_empty() {
        let mut u = realm.clone();
        if let Some(s) = service {
            u.push(if u.contains('?') { '&' } else { '?' });
            u.push_str(&format!("service={}", s.replace('&', "%26")));
        }
        u
    } else {
        iu::token_url(realm, service.as_deref(), scope.as_deref(), repo)
    };
    let mut req = c.get(&url);
    if let Some(cr) = creds {
        req = req.basic_auth(&cr.username, Some(&cr.password));
    }
    let r = req.send().await.map_err(|e| RegError::Other(format!("token request: {e}")))?;
    let st = r.status().as_u16();
    if st == 401 || st == 403 {
        return Err(RegError::Unauthorized(format!("token HTTP {st}")));
    }
    if !(200..300).contains(&st) {
        return Err(RegError::Other(format!("token request: HTTP {st}")));
    }
    let v: Value = r.json().await.map_err(|e| RegError::Other(format!("token answer: {e}")))?;
    iu::token_of(&v).ok_or_else(|| RegError::Other("the token endpoint returned no token".into()))
}

/// GET or HEAD a manifest, answering the auth challenge once.
async fn manifest_req(c: &reqwest::Client, r: &ImageRef, reference: &str, head: bool, creds: Option<&Creds>) -> Result<reqwest::Response, RegError> {
    if r.is_docker_hub() {
        let until = hub_paused_until();
        if until > crate::util::now() {
            return Err(RegError::RateLimited { until });
        }
    }
    let url = r.manifest_url(reference);
    let build = |auth: Option<(&str, &str)>| {
        let mut b = if head { c.head(&url) } else { c.get(&url) };
        b = b.header("Accept", iu::MANIFEST_ACCEPT);
        match auth {
            Some(("bearer", t)) => b.bearer_auth(t),
            Some((u, p)) => b.basic_auth(u, Some(p)),
            None => b,
        }
    };
    let mut resp = build(None).send().await.map_err(|e| RegError::Other(format!("{}: {e}", r.api_host())))?;
    if resp.status().as_u16() == 401 {
        let ch = header(&resp, "www-authenticate").and_then(|h| iu::parse_challenge(&h)).ok_or_else(|| RegError::Unauthorized("no usable auth challenge".into()))?;
        resp = match &ch {
            Challenge::Bearer { .. } => {
                let t = bearer_token(c, &ch, &r.repo, creds).await?;
                build(Some(("bearer", &t))).send().await
            }
            Challenge::Basic => match creds {
                Some(cr) => build(Some((&cr.username, &cr.password))).send().await,
                None => return Err(RegError::Unauthorized("basic auth required".into())),
            },
        }
        .map_err(|e| RegError::Other(format!("{}: {e}", r.api_host())))?;
    }
    let st = resp.status().as_u16();
    match st {
        200..=299 => Ok(resp),
        401 | 403 => Err(RegError::Unauthorized(format!("HTTP {st}"))),
        404 => Err(RegError::NotFound),
        429 => {
            let wait = iu::rate_limit_wait(header(&resp, "retry-after").as_deref(), header(&resp, "ratelimit-reset").as_deref(), crate::util::now());
            let until = crate::util::now() + wait;
            if r.is_docker_hub() {
                HUB_PAUSED_UNTIL.store(until, Ordering::Relaxed);
            }
            Err(RegError::RateLimited { until })
        }
        _ => Err(RegError::Other(format!("{}: HTTP {st}", r.api_host()))),
    }
}

/// (digest, media type) of a tag, by HEAD.
pub async fn head_digest(c: &reqwest::Client, r: &ImageRef, creds: Option<&Creds>) -> Result<(String, String), RegError> {
    let resp = manifest_req(c, r, &r.reference(), true, creds).await?;
    let media = header(&resp, "content-type").unwrap_or_default();
    match header(&resp, "docker-content-digest") {
        Some(d) => Ok((d, media)),
        // a few registries omit the header on HEAD: GET and hash the body
        None => {
            let resp = manifest_req(c, r, &r.reference(), false, creds).await?;
            let media = header(&resp, "content-type").unwrap_or(media);
            let d = header(&resp, "docker-content-digest");
            let body = resp.bytes().await.map_err(|e| RegError::Other(e.to_string()))?;
            let d = d.unwrap_or_else(|| format!("sha256:{}", hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&body))));
            Ok((d, media))
        }
    }
}

/// A manifest (index or single) by digest or tag.
pub async fn get_manifest(c: &reqwest::Client, r: &ImageRef, reference: &str, creds: Option<&Creds>) -> Result<Value, RegError> {
    let resp = manifest_req(c, r, reference, false, creds).await?;
    let body = resp.bytes().await.map_err(|e| RegError::Other(e.to_string()))?;
    if body.len() > 4 * 1024 * 1024 {
        return Err(RegError::Other("manifest too large".into()));
    }
    serde_json::from_slice(&body).map_err(|e| RegError::Other(format!("manifest: {e}")))
}

/// What the local image is.
pub struct Local<'a> {
    pub id: &'a str,
    pub repo_digests: &'a [String],
}

/// Result of a remote check: status, the tag's remote digest, the host platform's manifest digest.
pub struct Checked {
    pub status: iu::Status,
    pub remote_digest: Option<String>,
    pub platform_digest: Option<String>,
    pub error: Option<String>,
}

/// Compare a local image with its registry (see docs/API.md, "Phase 12 — F11").
pub async fn check(c: &reqwest::Client, r: &ImageRef, local: &Local<'_>, creds: Option<&Creds>, os: &str, arch: &str, variant: Option<&str>) -> Checked {
    let fail = |e: RegError| Checked {
        status: if matches!(e, RegError::RateLimited { .. }) { iu::Status::RateLimited } else { iu::Status::Error },
        remote_digest: None,
        platform_digest: None,
        error: Some(e.to_string()),
    };
    let (digest, media) = match head_digest(c, r, creds).await {
        Ok(x) => x,
        Err(e) => return fail(e),
    };
    if iu::digest_in(local.repo_digests, &digest) {
        return Checked { status: iu::Status::UpToDate, remote_digest: Some(digest), platform_digest: None, error: None };
    }
    // the tag moved: did the host platform's image change, or only other platforms?
    let manifest = match get_manifest(c, r, &digest, creds).await {
        Ok(m) => m,
        Err(e) => return fail(e),
    };
    let media = manifest["mediaType"].as_str().map(str::to_string).unwrap_or(media);
    let (platform, single) = if iu::is_index(&media) || manifest["manifests"].is_array() {
        let Some(pd) = iu::platform_digest(&manifest, os, arch, variant) else {
            return Checked {
                status: iu::Status::Error,
                remote_digest: Some(digest),
                platform_digest: None,
                error: Some(format!("The image has no {os}/{arch} variant.")),
            };
        };
        if iu::digest_in(local.repo_digests, &pd) || local.id == pd {
            return Checked { status: iu::Status::UpToDate, remote_digest: Some(digest), platform_digest: Some(pd), error: None };
        }
        match get_manifest(c, r, &pd, creds).await {
            Ok(m) => (Some(pd), m),
            Err(e) => return fail(e),
        }
    } else {
        (None, manifest)
    };
    let same = iu::config_digest(&single).is_some_and(|cd| cd == local.id);
    Checked {
        status: if same { iu::Status::UpToDate } else { iu::Status::UpdateAvailable },
        remote_digest: Some(digest),
        platform_digest: platform,
        error: None,
    }
}

/// Do these credentials work for `registry` (`docker.io`, `ghcr.io`, `host:port`)?
pub async fn verify_login(c: &reqwest::Client, registry: &str, creds: &Creds) -> Result<(), RegError> {
    let host = if registry == iu::DOCKER_HUB { iu::DOCKER_HUB_API } else { registry };
    let url = format!("https://{host}/v2/");
    let resp = c.get(&url).send().await.map_err(|e| RegError::Other(format!("{host}: {e}")))?;
    match resp.status().as_u16() {
        200..=299 => Ok(()),
        401 => {
            let ch = header(&resp, "www-authenticate").and_then(|h| iu::parse_challenge(&h)).ok_or_else(|| RegError::Unauthorized("no usable auth challenge".into()))?;
            match ch {
                Challenge::Bearer { .. } => bearer_token(c, &ch, "", Some(creds)).await.map(|_| ()),
                Challenge::Basic => {
                    let r = c.get(&url).basic_auth(&creds.username, Some(&creds.password)).send().await.map_err(|e| RegError::Other(e.to_string()))?;
                    if r.status().is_success() {
                        Ok(())
                    } else {
                        Err(RegError::Unauthorized(format!("HTTP {}", r.status().as_u16())))
                    }
                }
            }
        }
        st => Err(RegError::Other(format!("{host}: HTTP {st}"))),
    }
}

/// Valid registry host for saved credentials.
pub fn valid_registry(r: &str) -> bool {
    let (host, port) = match r.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (r, None),
    };
    !host.is_empty()
        && host.len() <= 253
        && host.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-')
        && (host.contains('.') || host == "localhost")
        && !host.starts_with('.')
        && !host.starts_with('-')
        && port.is_none_or(|p| p.parse::<u16>().is_ok_and(|n| n > 0))
}

/// `auth` entry of a Docker config.json for a registry (Docker Hub's key is the v1 index URL).
pub fn docker_config_key(registry: &str) -> String {
    if registry == iu::DOCKER_HUB {
        "https://index.docker.io/v1/".into()
    } else {
        registry.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registries() {
        assert!(valid_registry("docker.io"));
        assert!(valid_registry("ghcr.io"));
        assert!(valid_registry("registry.example.com:5000"));
        assert!(valid_registry("localhost:5000"));
        assert!(!valid_registry("Ghcr.io"));
        assert!(!valid_registry("ghcr.io:0"));
        assert!(!valid_registry("https://ghcr.io"));
        assert!(!valid_registry("foo"));
        assert!(!valid_registry("a b.com"));
        assert_eq!(docker_config_key("docker.io"), "https://index.docker.io/v1/");
        assert_eq!(docker_config_key("ghcr.io"), "ghcr.io");
    }

    #[test]
    fn errors_read_well() {
        assert!(RegError::NotFound.to_string().contains("does not know"));
        assert!(RegError::Unauthorized("HTTP 401".into()).to_string().contains("credentials"));
    }
}
