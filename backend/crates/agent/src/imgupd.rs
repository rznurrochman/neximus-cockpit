//! Docker image updates (phase 12, F11): installing Trivy from its official release and archiving volumes before an
//! update. Registry checks, pulls, scans and container recreation run in the API (docker group, no root needed).
use crate::cmd::cmd;
use crate::fsx;
use crate::fullbackup::{sha256_async, tar_create, volume_mount};
use crate::log::Log;
use crate::sys::{self, R};
use cockpit_proto::imgupd::{self as iu, VOLUME_BACKUP_DAYS, VOLUME_BACKUP_DIR};
use cockpit_proto::paths;
use serde_json::{json, Value};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

const TARBALL_MAX: u64 = 300 * 1024 * 1024;
const SUMS_MAX: u64 = 256 * 1024;

fn client() -> R<reqwest::Client> {
    reqwest::Client::builder()
        .user_agent("NeximusCockpit-Agent")
        .connect_timeout(Duration::from_secs(20))
        .timeout(Duration::from_secs(900))
        .build()
        .map_err(|e| e.to_string())
}

/// Download `url` to `out` (≤ max bytes), returning its SHA-256.
async fn download(c: &reqwest::Client, url: &str, out: &Path, max: u64, log: &Log) -> R<String> {
    use sha2::{Digest, Sha256};
    use tokio::io::AsyncWriteExt;
    let mut resp = c.get(url).send().await.map_err(|e| format!("{url}: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("{url}: HTTP {}", resp.status().as_u16()));
    }
    if resp.content_length().is_some_and(|l| l > max) {
        return Err(format!("{url}: larger than {} MB.", max / (1024 * 1024)));
    }
    let mut f = tokio::fs::File::create(out).await.map_err(|e| e.to_string())?;
    let mut h = Sha256::new();
    let (mut total, mut next_log) = (0u64, 25u64 * 1024 * 1024);
    while let Some(chunk) = resp.chunk().await.map_err(|e| format!("{url}: {e}"))? {
        total += chunk.len() as u64;
        if total > max {
            return Err(format!("{url}: larger than {} MB.", max / (1024 * 1024)));
        }
        h.update(&chunk);
        f.write_all(&chunk).await.map_err(|e| e.to_string())?;
        if total >= next_log {
            log.line(format!("  {} MB", total / (1024 * 1024)));
            next_log += 25 * 1024 * 1024;
        }
    }
    f.flush().await.map_err(|e| e.to_string())?;
    Ok(hex::encode(h.finalize()))
}

/// Trivy from `https://github.com/aquasecurity/trivy/releases/download/v<version>/…`, checked against the release's
/// checksums file, installed to /usr/local/bin/trivy; the cache dir belongs to the panel user.
pub async fn trivy_install(version: &str, log: &Log) -> R<Value> {
    if !iu::valid_trivy_version(version) {
        return Err("Invalid Trivy version.".into());
    }
    let (tar_name, sums_name) = iu::trivy_assets(version);
    let work = PathBuf::from(paths::STATE_DIR).join(".trivy-install");
    let _ = std::fs::remove_dir_all(&work);
    fsx::ensure_dir(&work, 0o700, Some((0, 0))).map_err(|e| e.to_string())?;
    let res = trivy_install_in(&work, version, &tar_name, &sums_name, log).await;
    let _ = std::fs::remove_dir_all(&work);
    res
}

async fn trivy_install_in(work: &Path, version: &str, tar_name: &str, sums_name: &str, log: &Log) -> R<Value> {
    let c = client()?;
    log.line(format!("Downloading {sums_name}"));
    let sums_path = work.join(sums_name);
    download(&c, &iu::trivy_url(version, sums_name), &sums_path, SUMS_MAX, log).await?;
    let sums = std::fs::read_to_string(&sums_path).map_err(|e| e.to_string())?;
    let want = iu::checksum_for(&sums, tar_name).ok_or_else(|| format!("{tar_name} is not listed in {sums_name}."))?;
    log.line(format!("Downloading {tar_name}"));
    let tar_path = work.join(tar_name);
    let got = download(&c, &iu::trivy_url(version, tar_name), &tar_path, TARBALL_MAX, log).await?;
    if got != want {
        return Err(format!("Checksum mismatch for {tar_name}: expected {want}, got {got}. Nothing was installed."));
    }
    log.line(format!("SHA-256 verified ({})", &got[..16]));
    cmd("tar").arg("-xzf").arg(&tar_path).arg("-C").arg(work).arg("--no-same-owner").arg("trivy").timeout(300).ok().await?;
    let bin = work.join("trivy");
    let meta = std::fs::symlink_metadata(&bin).map_err(|e| format!("trivy is missing from the archive: {e}"))?;
    if !meta.file_type().is_file() {
        return Err("trivy in the archive is not a regular file.".into());
    }
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
    let out = cmd(&bin.to_string_lossy()).arg("--version").timeout(60).ok().await?;
    let v = iu::trivy_version_of(&out).ok_or_else(|| format!("Unexpected `trivy --version` output: {}", out.lines().next().unwrap_or("")))?;
    if v != version {
        return Err(format!("The archive contains Trivy {v}, not {version}."));
    }
    let dest = Path::new(iu::TRIVY_BIN);
    let tmp = dest.with_extension("new");
    std::fs::copy(&bin, &tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
    std::os::unix::fs::chown(&tmp, Some(0), Some(0)).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, dest).map_err(|e| e.to_string())?;
    // cache dir for the panel user (the API runs the scans)
    let owner = sys::user(paths::API_USER).map(|u| (u.uid, u.gid));
    fsx::ensure_dir(Path::new(iu::TRIVY_CACHE), 0o750, owner).map_err(|e| e.to_string())?;
    log.line(format!("Trivy {v} installed to {}", iu::TRIVY_BIN));
    Ok(json!({ "version": v, "path": iu::TRIVY_BIN, "cache_dir": iu::TRIVY_CACHE }))
}

/// Remove archive folders older than VOLUME_BACKUP_DAYS.
fn prune_old(base: &Path, now: std::time::SystemTime) {
    let Ok(rd) = std::fs::read_dir(base) else { return };
    for e in rd.flatten() {
        let Ok(m) = e.metadata() else { continue };
        let old = m.modified().ok().and_then(|t| now.duration_since(t).ok()).is_some_and(|d| d.as_secs() as i64 > VOLUME_BACKUP_DAYS * 86400);
        if m.is_dir() && old {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
}

/// Live tar.zst of each volume's mount point into VOLUME_BACKUP_DIR/<label>/ (root-only).
pub async fn volume_archive(volumes: &[String], label: &str, log: &Log) -> R<Value> {
    if !iu::valid_label(label) {
        return Err("Invalid label.".into());
    }
    let base = Path::new(VOLUME_BACKUP_DIR);
    fsx::ensure_dir(Path::new(paths::BACKUP_DIR), 0o750, None).map_err(|e| e.to_string())?;
    fsx::ensure_dir(base, 0o700, Some((0, 0))).map_err(|e| e.to_string())?;
    prune_old(base, std::time::SystemTime::now());
    let dir = base.join(label);
    fsx::ensure_dir(&dir, 0o700, Some((0, 0))).map_err(|e| e.to_string())?;
    let mut files = Vec::new();
    for v in volumes {
        cockpit_proto::fullbackup::check_volume_name(v)?;
        let mount = volume_mount(v).await?;
        let out = dir.join(format!("{v}.tar.zst"));
        log.line(format!("Archiving volume {v}"));
        tar_create(&out, &[(mount, vec![".".into()])], &[], &[], 3, 2, log).await?;
        std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
        let size = std::fs::metadata(&out).map(|m| m.len()).unwrap_or(0);
        let sha = sha256_async(out.clone()).await?;
        log.line(format!("  {} ({} KB)", out.display(), size / 1024));
        files.push(json!({ "volume": v, "file": out, "size": size, "sha256": sha }));
    }
    Ok(json!({ "dir": dir, "files": files }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prunes_only_old_folders() {
        let d = std::env::temp_dir().join(format!("cockpit-imgupd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("new")).unwrap();
        std::fs::create_dir_all(d.join("old")).unwrap();
        std::fs::write(d.join("file.txt"), "x").unwrap();
        // "now" far in the future: everything is older than 14 days, but only folders go
        let later = std::time::SystemTime::now() + Duration::from_secs(30 * 86400);
        prune_old(&d, later);
        assert!(!d.join("new").exists() && !d.join("old").exists());
        assert!(d.join("file.txt").exists());
        std::fs::create_dir_all(d.join("fresh")).unwrap();
        prune_old(&d, std::time::SystemTime::now());
        assert!(d.join("fresh").exists());
        let _ = std::fs::remove_dir_all(&d);
    }
}
