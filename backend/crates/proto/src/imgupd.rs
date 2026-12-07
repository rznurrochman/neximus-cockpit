//! Docker image update checks and vulnerability scans (phase 12, F11): pure helpers shared by the API and the agent.
//!
//! - image references (Docker's grammar: registry host, `library/` for official images, tag, digest)
//! - registry auth challenges (`WWW-Authenticate: Bearer realm=…,service=…,scope=…`)
//! - manifest lists / OCI indexes resolved to the host platform
//! - rollback tags `cockpit-rollback/<name>:<unix>` and their rotation
//! - Trivy release files, checksum lines and JSON reports
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const ROLLBACK_REPO: &str = "cockpit-rollback";
/// Rollback images kept per container / stack service.
pub const ROLLBACK_KEEP: usize = 3;
pub const TRIVY_BIN: &str = "/usr/local/bin/trivy";
pub const TRIVY_CACHE: &str = "/var/lib/cockpit/trivy";
/// Volume archives made before an update: `<dir>/<label>/<volume>.tar.zst`.
pub const VOLUME_BACKUP_DIR: &str = "/var/lib/cockpit/backups/image-updates";
/// Volume archive folders older than this are removed.
pub const VOLUME_BACKUP_DAYS: i64 = 14;
/// Vulnerabilities stored per scan.
pub const VULN_MAX: usize = 2000;

pub const DOCKER_HUB: &str = "docker.io";
pub const DOCKER_HUB_API: &str = "registry-1.docker.io";

/// Accept header of a manifest request: indexes and single manifests, Docker and OCI.
pub const MANIFEST_ACCEPT: &str = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, \
application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.manifest.v1+json";

// ------------------------------------------------------------------------------------------- image references

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageRef {
    /// `docker.io`, `ghcr.io`, `quay.io`, `host:5000`
    pub registry: String,
    /// `library/postgres`, `devlikeapro/waha`
    pub repo: String,
    pub tag: Option<String>,
    pub digest: Option<String>,
}

/// An image id rather than a name: `sha256:<hex>` or bare hex (12-64 chars).
pub fn is_image_id(s: &str) -> bool {
    let h = s.strip_prefix("sha256:").unwrap_or(s);
    (12..=64).contains(&h.len()) && h.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

fn valid_path_component(c: &str) -> bool {
    !c.is_empty()
        && c.len() <= 128
        && c.chars().all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '.' | '_' | '-'))
        && c.chars().next().is_some_and(|ch| ch.is_ascii_alphanumeric())
        && c.chars().last().is_some_and(|ch| ch.is_ascii_alphanumeric())
}

fn valid_tag(t: &str) -> bool {
    !t.is_empty()
        && t.len() <= 128
        && t.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        && t.chars().next().is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn valid_digest(d: &str) -> bool {
    match d.split_once(':') {
        Some(("sha256", h)) => h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()),
        Some(("sha512", h)) => h.len() == 128 && h.chars().all(|c| c.is_ascii_hexdigit()),
        _ => false,
    }
}

impl ImageRef {
    /// Docker's reference grammar: the first part is a registry when it has a `.` or `:` or is `localhost`;
    /// one-part Docker Hub names get `library/`.
    pub fn parse(s: &str) -> Result<ImageRef, String> {
        let s = s.trim();
        if s.is_empty() || s.len() > 512 || s.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(format!("\"{s}\" is not an image reference."));
        }
        if is_image_id(s) {
            return Err(format!("{s} is an image id, not a name."));
        }
        let (name, digest) = match s.split_once('@') {
            Some((n, d)) => {
                if !valid_digest(d) {
                    return Err(format!("Invalid digest in {s}."));
                }
                (n, Some(d.to_string()))
            }
            None => (s, None),
        };
        let last_slash = name.rfind('/').map(|i| i + 1).unwrap_or(0);
        let (path, tag) = match name[last_slash..].rfind(':') {
            Some(i) => (&name[..last_slash + i], Some(name[last_slash + i + 1..].to_string())),
            None => (name, None),
        };
        if let Some(t) = &tag {
            if !valid_tag(t) {
                return Err(format!("Invalid tag in {s}."));
            }
        }
        let mut parts: Vec<&str> = path.split('/').collect();
        let registry = if parts.len() > 1 && (parts[0].contains('.') || parts[0].contains(':') || parts[0] == "localhost") {
            let r = parts.remove(0).to_ascii_lowercase();
            if r == "index.docker.io" || r == "registry-1.docker.io" {
                DOCKER_HUB.to_string()
            } else {
                r
            }
        } else {
            DOCKER_HUB.to_string()
        };
        if parts.iter().any(|p| !valid_path_component(p)) {
            return Err(format!("\"{s}\" is not a valid image name (lowercase letters, digits, . _ -)."));
        }
        let mut repo = parts.join("/");
        if registry == DOCKER_HUB && !repo.contains('/') {
            repo = format!("library/{repo}");
        }
        if repo.len() > 255 {
            return Err("Image name too long.".into());
        }
        Ok(ImageRef { registry, repo, tag, digest })
    }

    pub fn is_docker_hub(&self) -> bool {
        self.registry == DOCKER_HUB
    }

    /// Host of the registry API.
    pub fn api_host(&self) -> &str {
        if self.is_docker_hub() {
            DOCKER_HUB_API
        } else {
            &self.registry
        }
    }

    /// Tag or digest for `/v2/<repo>/manifests/<reference>`.
    pub fn reference(&self) -> String {
        self.digest.clone().or_else(|| self.tag.clone()).unwrap_or_else(|| "latest".into())
    }

    /// Canonical name used as the key of `image_updates`: `docker.io/library/postgres:17-alpine`.
    pub fn normalized(&self) -> String {
        let mut s = format!("{}/{}", self.registry, self.repo);
        if let Some(d) = &self.digest {
            s.push('@');
            s.push_str(d);
        } else {
            s.push(':');
            s.push_str(self.tag.as_deref().unwrap_or("latest"));
        }
        s
    }

    /// The repository as Docker writes it in `RepoDigests` (`postgres`, `devlikeapro/waha`, `ghcr.io/x/y`).
    pub fn short_repo(&self) -> String {
        if self.is_docker_hub() {
            self.repo.strip_prefix("library/").unwrap_or(&self.repo).to_string()
        } else {
            format!("{}/{}", self.registry, self.repo)
        }
    }

    pub fn manifest_url(&self, reference: &str) -> String {
        format!("https://{}/v2/{}/manifests/{}", self.api_host(), self.repo, reference)
    }
}

/// Is `digest` one of the image's `RepoDigests` (`repo@sha256:…`)?
pub fn digest_in(repo_digests: &[String], digest: &str) -> bool {
    repo_digests.iter().any(|r| r.rsplit_once('@').map(|(_, d)| d) == Some(digest))
}

/// The local digest recorded for this repository (RepoDigests may list several repositories).
pub fn local_digest_for(repo_digests: &[String], r: &ImageRef) -> Option<String> {
    let want = [r.short_repo(), format!("{}/{}", r.registry, r.repo), r.repo.clone()];
    repo_digests
        .iter()
        .filter_map(|x| x.rsplit_once('@'))
        .find(|(repo, _)| want.iter().any(|w| w == repo))
        .or_else(|| repo_digests.iter().filter_map(|x| x.rsplit_once('@')).next())
        .map(|(_, d)| d.to_string())
}

// ------------------------------------------------------------------------------------------- registry auth

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Challenge {
    Bearer { realm: String, service: Option<String>, scope: Option<String> },
    Basic,
}

/// `Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/x:pull"`.
pub fn parse_challenge(h: &str) -> Option<Challenge> {
    let h = h.trim();
    let (scheme, rest) = h.split_once(char::is_whitespace).unwrap_or((h, ""));
    let params = parse_params(rest);
    let get = |k: &str| params.iter().find(|(n, _)| n.eq_ignore_ascii_case(k)).map(|(_, v)| v.clone());
    if scheme.eq_ignore_ascii_case("bearer") {
        let realm = get("realm")?;
        if !realm.starts_with("https://") && !realm.starts_with("http://") {
            return None;
        }
        Some(Challenge::Bearer { realm, service: get("service"), scope: get("scope") })
    } else if scheme.eq_ignore_ascii_case("basic") {
        Some(Challenge::Basic)
    } else {
        None
    }
}

/// `k="v", k2=v2` → pairs (commas inside quotes kept).
fn parse_params(s: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut chars = s.chars().peekable();
    loop {
        while chars.peek().is_some_and(|c| *c == ',' || c.is_whitespace()) {
            chars.next();
        }
        let mut key = String::new();
        while let Some(&c) = chars.peek() {
            if c == '=' || c == ',' {
                break;
            }
            key.push(c);
            chars.next();
        }
        if key.trim().is_empty() {
            break;
        }
        if chars.peek() != Some(&'=') {
            continue;
        }
        chars.next();
        let mut val = String::new();
        if chars.peek() == Some(&'"') {
            chars.next();
            while let Some(c) = chars.next() {
                match c {
                    '\\' => {
                        if let Some(n) = chars.next() {
                            val.push(n);
                        }
                    }
                    '"' => break,
                    _ => val.push(c),
                }
            }
        } else {
            while let Some(&c) = chars.peek() {
                if c == ',' {
                    break;
                }
                val.push(c);
                chars.next();
            }
        }
        out.push((key.trim().to_string(), val.trim().to_string()));
    }
    out
}

/// Token request URL for a bearer challenge (scope defaults to pulling `repo`).
pub fn token_url(realm: &str, service: Option<&str>, scope: Option<&str>, repo: &str) -> String {
    let scope = scope.map(str::to_string).unwrap_or_else(|| format!("repository:{repo}:pull"));
    let mut url = realm.to_string();
    url.push(if realm.contains('?') { '&' } else { '?' });
    if let Some(s) = service {
        url.push_str(&format!("service={}&", urlencode(s)));
    }
    url.push_str(&format!("scope={}", urlencode(&scope)));
    url
}

fn urlencode(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

/// Token from a token endpoint answer (`token` or `access_token`).
pub fn token_of(v: &Value) -> Option<String> {
    v["token"].as_str().or(v["access_token"].as_str()).filter(|t| !t.is_empty()).map(str::to_string)
}

/// Seconds to wait after a 429: `Retry-After` (seconds), else `ratelimit-reset` (unix or seconds), else 6 h.
pub fn rate_limit_wait(retry_after: Option<&str>, reset: Option<&str>, now: i64) -> i64 {
    let parse = |s: Option<&str>| s.and_then(|v| v.trim().split(';').next()).and_then(|v| v.trim().parse::<i64>().ok());
    if let Some(s) = parse(retry_after).filter(|s| *s > 0) {
        return s.clamp(60, 24 * 3600);
    }
    if let Some(r) = parse(reset).filter(|r| *r > 0) {
        let s = if r > 1_000_000_000 { r - now } else { r };
        return s.clamp(60, 24 * 3600);
    }
    6 * 3600
}

// ------------------------------------------------------------------------------------------- manifests

pub fn is_index(media_type: &str) -> bool {
    media_type.contains("manifest.list") || media_type.contains("image.index")
}

/// Docker's `Architecture` (`x86_64`, `aarch64`, `armv7l`) → OCI (`amd64`, `arm64`, `arm`+variant).
pub fn host_platform(docker_arch: &str) -> (String, Option<String>) {
    match docker_arch {
        "x86_64" | "amd64" => ("amd64".into(), None),
        "aarch64" | "arm64" => ("arm64".into(), None),
        "armv7l" | "armhf" => ("arm".into(), Some("v7".into())),
        "armv6l" => ("arm".into(), Some("v6".into())),
        "i386" | "i686" => ("386".into(), None),
        other => (other.to_string(), None),
    }
}

/// The digest of the host platform's manifest in an index (attestation entries `unknown/unknown` skipped).
pub fn platform_digest(index: &Value, os: &str, arch: &str, variant: Option<&str>) -> Option<String> {
    let list = index["manifests"].as_array()?;
    let candidates: Vec<&Value> = list
        .iter()
        .filter(|m| m["platform"]["os"].as_str() == Some(os) && m["platform"]["architecture"].as_str() == Some(arch))
        .collect();
    let pick = match variant {
        Some(v) => candidates.iter().find(|m| m["platform"]["variant"].as_str() == Some(v)).or(candidates.first()),
        None => candidates.iter().find(|m| m["platform"]["variant"].is_null()).or(candidates.first()),
    }?;
    pick["digest"].as_str().filter(|d| valid_digest(d)).map(str::to_string)
}

/// `config.digest` of a single-platform manifest (= the image id in Docker's classic store).
pub fn config_digest(manifest: &Value) -> Option<String> {
    manifest["config"]["digest"].as_str().filter(|d| valid_digest(d)).map(str::to_string)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    UpToDate,
    UpdateAvailable,
    LocalBuild,
    Pinned,
    Error,
    RateLimited,
    Unchecked,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::UpToDate => "up_to_date",
            Status::UpdateAvailable => "update_available",
            Status::LocalBuild => "local_build",
            Status::Pinned => "pinned",
            Status::Error => "error",
            Status::RateLimited => "rate_limited",
            Status::Unchecked => "unchecked",
        }
    }
}

/// What can be decided before talking to a registry.
pub fn precheck(container_image: &str, repo_digests: &[String]) -> Result<ImageRef, Status> {
    if is_image_id(container_image) {
        return Err(Status::LocalBuild);
    }
    let r = ImageRef::parse(container_image).map_err(|_| Status::LocalBuild)?;
    if r.digest.is_some() {
        return Err(Status::Pinned);
    }
    if repo_digests.is_empty() {
        return Err(Status::LocalBuild);
    }
    Ok(r)
}

// ------------------------------------------------------------------------------------------- rollback tags

/// `cockpit-rollback/<name>` with the name made a valid repository component.
pub fn rollback_repo(name: &str) -> String {
    let mut s: String = name
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-') { c } else { '-' })
        .collect();
    s = s.trim_matches(|c: char| !c.is_ascii_alphanumeric()).to_string();
    s.truncate(100);
    let s = s.trim_end_matches(|c: char| !c.is_ascii_alphanumeric()).to_string();
    format!("{ROLLBACK_REPO}/{}", if s.is_empty() { "image".to_string() } else { s })
}

pub fn rollback_tag(name: &str, unix: i64) -> String {
    format!("{}:{unix}", rollback_repo(name))
}

/// Tags of one rollback repository to delete so that the newest `keep` stay (tags are unix times).
pub fn rollback_prune(tags: &[String], keep: usize) -> Vec<String> {
    let mut v: Vec<(i64, &String)> = tags.iter().filter_map(|t| t.rsplit_once(':').and_then(|(_, n)| n.parse().ok()).map(|n| (n, t))).collect();
    v.sort_by_key(|a| std::cmp::Reverse(a.0));
    v.into_iter().skip(keep).map(|(_, t)| t.clone()).collect()
}

/// Folder label of a pre-update volume archive.
pub fn valid_label(l: &str) -> bool {
    !l.is_empty() && l.len() <= 120 && l.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')) && !l.starts_with('.')
}

// ------------------------------------------------------------------------------------------- Trivy

pub fn valid_trivy_version(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    parts.len() == 3 && parts.iter().all(|p| !p.is_empty() && p.len() <= 4 && p.chars().all(|c| c.is_ascii_digit()))
}

/// Release asset names of a version (linux amd64).
pub fn trivy_assets(version: &str) -> (String, String) {
    (format!("trivy_{version}_Linux-64bit.tar.gz"), format!("trivy_{version}_checksums.txt"))
}

pub fn trivy_url(version: &str, asset: &str) -> String {
    format!("https://github.com/aquasecurity/trivy/releases/download/v{version}/{asset}")
}

/// `<sha256>  <file>` lines (sha256sum format) → the hash of `file`.
pub fn checksum_for(sums: &str, file: &str) -> Option<String> {
    sums.lines().find_map(|l| {
        let mut it = l.split_whitespace();
        let h = it.next()?;
        let f = it.next()?.trim_start_matches('*');
        (f == file && h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit())).then(|| h.to_ascii_lowercase())
    })
}

/// `trivy --version` → "0.58.1".
pub fn trivy_version_of(out: &str) -> Option<String> {
    out.lines().find_map(|l| l.trim().strip_prefix("Version:").map(|v| v.trim().to_string())).filter(|v| valid_trivy_version(v))
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanCounts {
    pub critical: i64,
    pub high: i64,
    pub medium: i64,
    pub low: i64,
    pub unknown: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vuln {
    pub id: String,
    pub pkg: String,
    pub installed: String,
    pub fixed: Option<String>,
    pub severity: String,
    pub title: Option<String>,
    pub url: Option<String>,
    pub target: String,
}

fn severity_rank(s: &str) -> u8 {
    match s {
        "CRITICAL" => 0,
        "HIGH" => 1,
        "MEDIUM" => 2,
        "LOW" => 3,
        _ => 4,
    }
}

fn clip(s: Option<&str>, n: usize) -> Option<String> {
    s.map(|x| x.chars().take(n).collect::<String>()).filter(|x| !x.is_empty())
}

/// Trivy `--format json` report → counts (unique CVE + package) and the list sorted by severity (≤ VULN_MAX).
pub fn parse_trivy(report: &Value) -> (ScanCounts, Vec<Vuln>) {
    let mut seen = std::collections::HashSet::new();
    let mut vulns = Vec::new();
    for r in report["Results"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
        let target = r["Target"].as_str().unwrap_or("").chars().take(200).collect::<String>();
        for v in r["Vulnerabilities"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
            let id = v["VulnerabilityID"].as_str().unwrap_or("").chars().take(80).collect::<String>();
            let pkg = v["PkgName"].as_str().unwrap_or("").chars().take(200).collect::<String>();
            let installed = v["InstalledVersion"].as_str().unwrap_or("").chars().take(100).collect::<String>();
            if id.is_empty() || !seen.insert((id.clone(), pkg.clone(), installed.clone())) {
                continue;
            }
            let sev = v["Severity"].as_str().unwrap_or("UNKNOWN").to_ascii_uppercase();
            let sev = if severity_rank(&sev) == 4 { "UNKNOWN".to_string() } else { sev };
            vulns.push(Vuln {
                id,
                pkg,
                installed,
                fixed: clip(v["FixedVersion"].as_str(), 200),
                severity: sev,
                title: clip(v["Title"].as_str(), 300),
                url: clip(v["PrimaryURL"].as_str(), 300).filter(|u| u.starts_with("https://")),
                target: target.clone(),
            });
        }
    }
    let mut c = ScanCounts::default();
    for v in &vulns {
        match v.severity.as_str() {
            "CRITICAL" => c.critical += 1,
            "HIGH" => c.high += 1,
            "MEDIUM" => c.medium += 1,
            "LOW" => c.low += 1,
            _ => c.unknown += 1,
        }
    }
    vulns.sort_by(|a, b| severity_rank(&a.severity).cmp(&severity_rank(&b.severity)).then_with(|| a.id.cmp(&b.id)).then_with(|| a.pkg.cmp(&b.pkg)));
    vulns.truncate(VULN_MAX);
    (c, vulns)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn refs() {
        let r = ImageRef::parse("postgres:17-alpine").unwrap();
        assert_eq!((r.registry.as_str(), r.repo.as_str(), r.tag.as_deref()), ("docker.io", "library/postgres", Some("17-alpine")));
        assert_eq!(r.api_host(), "registry-1.docker.io");
        assert_eq!(r.normalized(), "docker.io/library/postgres:17-alpine");
        assert_eq!(r.short_repo(), "postgres");
        assert_eq!(r.manifest_url(&r.reference()), "https://registry-1.docker.io/v2/library/postgres/manifests/17-alpine");

        let r = ImageRef::parse("devlikeapro/waha:gows").unwrap();
        assert_eq!((r.repo.as_str(), r.tag.as_deref()), ("devlikeapro/waha", Some("gows")));
        let r = ImageRef::parse("nginx").unwrap();
        assert_eq!(r.reference(), "latest");
        assert_eq!(r.normalized(), "docker.io/library/nginx:latest");
        let r = ImageRef::parse("ghcr.io/owner/app:1.2").unwrap();
        assert_eq!((r.registry.as_str(), r.repo.as_str(), r.short_repo().as_str()), ("ghcr.io", "owner/app", "ghcr.io/owner/app"));
        let r = ImageRef::parse("localhost:5000/team/app").unwrap();
        assert_eq!((r.registry.as_str(), r.repo.as_str(), r.tag), ("localhost:5000", "team/app", None));
        let r = ImageRef::parse("index.docker.io/library/redis:7").unwrap();
        assert_eq!(r.registry, "docker.io");
        let d = format!("sha256:{}", "a".repeat(64));
        let r = ImageRef::parse(&format!("alpine@{d}")).unwrap();
        assert_eq!(r.digest.as_deref(), Some(d.as_str()));
        assert_eq!(r.reference(), d);

        assert!(ImageRef::parse("Upper/Case").is_err());
        assert!(ImageRef::parse("a b").is_err());
        assert!(ImageRef::parse("app@sha256:xyz").is_err());
        assert!(ImageRef::parse(&"a".repeat(600)).is_err());
        assert!(ImageRef::parse("5c371582f702").is_err());
        assert!(is_image_id("5c371582f702"));
        assert!(is_image_id(&format!("sha256:{}", "b".repeat(64))));
        assert!(!is_image_id("ledger"));
    }

    #[test]
    fn prechecks() {
        let hub = vec!["postgres@sha256:".to_string() + &"1".repeat(64)];
        assert!(precheck("postgres:17-alpine", &hub).is_ok());
        // built on the server: no RepoDigests
        assert_eq!(precheck("neximus/backend:latest", &[]).unwrap_err(), Status::LocalBuild);
        assert_eq!(precheck("ledger", &[]).unwrap_err(), Status::LocalBuild);
        assert_eq!(precheck("7df8ad50affc", &hub).unwrap_err(), Status::LocalBuild);
        assert_eq!(precheck(&format!("alpine@sha256:{}", "c".repeat(64)), &hub).unwrap_err(), Status::Pinned);
        let d1 = format!("sha256:{}", "1".repeat(64));
        assert!(digest_in(&hub, &d1));
        assert!(!digest_in(&hub, &format!("sha256:{}", "2".repeat(64))));
        let multi = vec![format!("ghcr.io/x/y@{d1}"), format!("x/y@sha256:{}", "3".repeat(64))];
        let r = ImageRef::parse("ghcr.io/x/y:1").unwrap();
        assert_eq!(local_digest_for(&multi, &r).as_deref(), Some(d1.as_str()));
    }

    #[test]
    fn challenges() {
        let c = parse_challenge(r#"Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/postgres:pull""#).unwrap();
        assert_eq!(
            c,
            Challenge::Bearer {
                realm: "https://auth.docker.io/token".into(),
                service: Some("registry.docker.io".into()),
                scope: Some("repository:library/postgres:pull".into())
            }
        );
        // GHCR: scope with a comma inside quotes
        let c = parse_challenge(r#"Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:o/a:pull,push""#).unwrap();
        let Challenge::Bearer { scope, .. } = c else { panic!() };
        assert_eq!(scope.as_deref(), Some("repository:o/a:pull,push"));
        assert_eq!(parse_challenge(r#"Basic realm="Registry""#), Some(Challenge::Basic));
        assert_eq!(parse_challenge("Bearer service=x"), None);
        assert_eq!(parse_challenge(r#"Bearer realm="file:///etc/passwd""#), None);
        assert_eq!(
            token_url("https://auth.docker.io/token", Some("registry.docker.io"), None, "library/postgres"),
            "https://auth.docker.io/token?service=registry.docker.io&scope=repository%3Alibrary%2Fpostgres%3Apull"
        );
        assert_eq!(token_of(&json!({"token": "t"})).as_deref(), Some("t"));
        assert_eq!(token_of(&json!({"access_token": "a"})).as_deref(), Some("a"));
        assert_eq!(token_of(&json!({})), None);
        assert_eq!(rate_limit_wait(Some("120"), None, 0), 120);
        assert_eq!(rate_limit_wait(None, Some("1800"), 0), 1800);
        assert_eq!(rate_limit_wait(None, Some("1000003600"), 1_000_000_000), 3600);
        assert_eq!(rate_limit_wait(None, None, 0), 6 * 3600);
    }

    #[test]
    fn manifest_lists() {
        // Docker Hub style manifest list with an attestation entry (OCI index)
        let index = json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {"digest": format!("sha256:{}", "a".repeat(64)), "platform": {"architecture": "amd64", "os": "linux"}},
                {"digest": format!("sha256:{}", "b".repeat(64)), "platform": {"architecture": "arm", "os": "linux", "variant": "v6"}},
                {"digest": format!("sha256:{}", "c".repeat(64)), "platform": {"architecture": "arm", "os": "linux", "variant": "v7"}},
                {"digest": format!("sha256:{}", "d".repeat(64)), "platform": {"architecture": "arm64", "os": "linux", "variant": "v8"}},
                {"digest": format!("sha256:{}", "e".repeat(64)), "platform": {"architecture": "unknown", "os": "unknown"}}
            ]
        });
        assert!(is_index(index["mediaType"].as_str().unwrap()));
        assert!(is_index("application/vnd.docker.distribution.manifest.list.v2+json"));
        assert!(!is_index("application/vnd.docker.distribution.manifest.v2+json"));
        let (a, v) = host_platform("x86_64");
        assert_eq!(platform_digest(&index, "linux", &a, v.as_deref()), Some(format!("sha256:{}", "a".repeat(64))));
        let (a, v) = host_platform("armv7l");
        assert_eq!(platform_digest(&index, "linux", &a, v.as_deref()), Some(format!("sha256:{}", "c".repeat(64))));
        let (a, v) = host_platform("aarch64");
        assert_eq!(platform_digest(&index, "linux", &a, v.as_deref()), Some(format!("sha256:{}", "d".repeat(64))));
        assert_eq!(platform_digest(&index, "windows", "amd64", None), None);
        // GHCR single-platform manifest
        let m = json!({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": format!("sha256:{}", "f".repeat(64)), "size": 1}});
        assert_eq!(config_digest(&m), Some(format!("sha256:{}", "f".repeat(64))));
        assert_eq!(config_digest(&json!({"config": {"digest": "md5:x"}})), None);
    }

    #[test]
    fn rollback() {
        assert_eq!(rollback_repo("acme-erp-db-1"), "cockpit-rollback/acme-erp-db-1");
        assert_eq!(rollback_repo("My_App.Web"), "cockpit-rollback/my_app.web");
        assert_eq!(rollback_repo("--x--"), "cockpit-rollback/x");
        assert_eq!(rollback_repo("___"), "cockpit-rollback/image");
        assert_eq!(rollback_tag("Stack-web", 1700000000), "cockpit-rollback/stack-web:1700000000");
        let tags: Vec<String> = [5, 1, 9, 3, 7].iter().map(|n| format!("cockpit-rollback/a:{n}")).collect();
        let mut gone = rollback_prune(&tags, 3);
        gone.sort();
        assert_eq!(gone, vec!["cockpit-rollback/a:1".to_string(), "cockpit-rollback/a:3".to_string()]);
        assert!(rollback_prune(&tags[..2], 3).is_empty());
        assert!(valid_label("reza-cv-1700000000"));
        assert!(!valid_label("../x"));
        assert!(!valid_label(".hidden"));
    }

    #[test]
    fn trivy_helpers() {
        assert!(valid_trivy_version("0.58.1"));
        assert!(!valid_trivy_version("v0.58.1"));
        assert!(!valid_trivy_version("0.58"));
        assert!(!valid_trivy_version("0.58.1; rm"));
        let (tar, sums) = trivy_assets("0.58.1");
        assert_eq!(tar, "trivy_0.58.1_Linux-64bit.tar.gz");
        assert_eq!(trivy_url("0.58.1", &sums), "https://github.com/aquasecurity/trivy/releases/download/v0.58.1/trivy_0.58.1_checksums.txt");
        let h = "ab".repeat(32);
        let text = format!("{}  trivy_0.58.1_Linux-ARM64.tar.gz\n{h}  trivy_0.58.1_Linux-64bit.tar.gz\n", "cd".repeat(32));
        assert_eq!(checksum_for(&text, &tar).as_deref(), Some(h.as_str()));
        assert_eq!(checksum_for(&text, "other"), None);
        assert_eq!(trivy_version_of("Version: 0.58.1\nVulnerability DB:\n  Version: 2\n").as_deref(), Some("0.58.1"));
    }

    #[test]
    fn trivy_report() {
        let r = json!({
            "SchemaVersion": 2,
            "Results": [
                {"Target": "postgres:17-alpine (alpine 3.20.3)", "Class": "os-pkgs", "Vulnerabilities": [
                    {"VulnerabilityID": "CVE-2024-0001", "PkgName": "openssl", "InstalledVersion": "3.3.1", "FixedVersion": "3.3.2",
                     "Severity": "CRITICAL", "Title": "bad", "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2024-0001"},
                    {"VulnerabilityID": "CVE-2024-0002", "PkgName": "busybox", "InstalledVersion": "1.36", "Severity": "LOW"},
                    {"VulnerabilityID": "CVE-2024-0001", "PkgName": "openssl", "InstalledVersion": "3.3.1", "Severity": "CRITICAL"}
                ]},
                {"Target": "usr/local/bin/gosu", "Class": "lang-pkgs", "Vulnerabilities": [
                    {"VulnerabilityID": "GHSA-x", "PkgName": "stdlib", "InstalledVersion": "1.18", "FixedVersion": "1.22", "Severity": "HIGH",
                     "PrimaryURL": "javascript:alert(1)"},
                    {"VulnerabilityID": "CVE-2024-0003", "PkgName": "x", "InstalledVersion": "1", "Severity": "WEIRD"}
                ]},
                {"Target": "no vulns", "Class": "os-pkgs"}
            ]
        });
        let (c, v) = parse_trivy(&r);
        assert_eq!(c, ScanCounts { critical: 1, high: 1, medium: 0, low: 1, unknown: 1 });
        assert_eq!(v.len(), 4);
        assert_eq!(v[0].id, "CVE-2024-0001");
        assert_eq!(v[0].fixed.as_deref(), Some("3.3.2"));
        assert_eq!(v[1].severity, "HIGH");
        assert_eq!(v[1].url, None);
        assert_eq!(v[3].severity, "UNKNOWN");
        assert_eq!(parse_trivy(&json!({})).1.len(), 0);
    }
}
