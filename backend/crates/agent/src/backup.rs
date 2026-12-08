//! Archives of an owner's files into /var/lib/neximus/backups/<owner>/ (readable by the API through the neximus
//! group) and restores. Both run as the tenant: tar archives to stdout into a file root opened (so a tenant that
//! swaps `sites` for a symlink to /etc only gets what it could read anyway), and restores read the archive from
//! stdin, so a planted symlink cannot steer root's reads or writes (docs/SECURITY.md).
use crate::cmd::cmd;
use crate::files;
use crate::fsx;
use crate::log::Log;
use crate::sys::{self, R};
use cockpit_proto::{paths, validate};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

fn compression(file: &str) -> R<&'static str> {
    if file.ends_with(".tar.zst") {
        if sys::which("zstd").is_none() {
            return Err("zstd is not installed (System → Packages → Zstd), or use .tar.gz.".into());
        }
        Ok("--zstd")
    } else if file.ends_with(".tar.gz") || file.ends_with(".tgz") {
        Ok("-z")
    } else {
        Err("Backup files end with .tar.zst or .tar.gz.".into())
    }
}

fn owner_dir(owner: &str) -> R<PathBuf> {
    validate::owner(owner)?;
    let dir = Path::new(paths::BACKUP_DIR).join(owner);
    let gid = sys::user(paths::API_USER).map(|u| u.gid).unwrap_or(0);
    fsx::ensure_dir(Path::new(paths::BACKUP_DIR), 0o750, Some((0, gid))).map_err(|e| e.to_string())?;
    fsx::ensure_dir(&dir, 0o750, Some((0, gid))).map_err(|e| e.to_string())?;
    Ok(dir)
}

pub async fn backup(owner: &str, rels: &[String], file: &str, log: &Log) -> R<Value> {
    let comp = compression(file)?;
    let sc = files::scope(owner)?;
    let rels2 = rels.to_vec();
    let (root, names) = sc
        .blocking(move |s| {
            let root = std::fs::canonicalize(&s.root).map_err(|e| e.to_string())?;
            let mut names = Vec::new();
            for r in &rels2 {
                let p = s.resolve(r)?;
                if std::fs::symlink_metadata(&p).is_err() {
                    return Err(format!("{r}: not found."));
                }
                let n = p.strip_prefix(&root).map(Path::to_path_buf).unwrap_or_default();
                names.push(if n.as_os_str().is_empty() { PathBuf::from(".") } else { n });
            }
            if names.is_empty() {
                names.push(PathBuf::from("."));
            }
            Ok((root, names))
        })
        .await?;
    let dir = owner_dir(owner)?;
    let out = dir.join(file);
    let tmp = dir.join(format!(".{file}.part"));
    let _ = fsx::remove_if_exists(&tmp);
    log.line(format!("Archiving {} item(s)…", names.len()));
    let code = match &sc.user {
        // a tenant: tar runs with the tenant's rights and writes to a file root created (O_EXCL, no symlink)
        Some(u) => {
            use std::os::unix::fs::OpenOptionsExt;
            let f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
            cmd("tar")
                .arg("-C")
                .arg(&root)
                .arg("-c")
                .arg(comp)
                .arg("-f")
                .arg("-")
                .args(["--ignore-failed-read", "--warning=no-file-changed"])
                .arg("--")
                .args(&names)
                .run_as(u)
                .stdout_file(f)
                .timeout(6 * 3600)
                .stream(log)
                .await?
        }
        // the root scope (stacks, admin file manager): root-owned trees
        None => cmd("tar").arg("-C").arg(&root).arg("-c").arg(comp).arg("-f").arg(&tmp).arg("--").args(&names).timeout(6 * 3600).stream(log).await?,
    };
    // 1 = some file changed while it was read: the archive is still usable
    if code > 1 {
        let _ = fsx::remove_if_exists(&tmp);
        return Err(format!("tar failed (exit {code})."));
    }
    let gid = sys::user(paths::API_USER).map(|u| u.gid).unwrap_or(0);
    std::os::unix::fs::chown(&tmp, Some(0), Some(gid)).map_err(|e| e.to_string())?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o640)).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &out).map_err(|e| e.to_string())?;
    let size = std::fs::metadata(&out).map(|m| m.len()).unwrap_or(0);
    Ok(json!({ "file": file, "size": size, "path": out }))
}

pub async fn restore(owner: &str, file: &str, dest: &str, log: &Log) -> R<Value> {
    let comp = compression(file)?;
    let archive = Path::new(paths::BACKUP_DIR).join(owner).join(file);
    let f = std::fs::File::open(&archive).map_err(|e| format!("{file}: {e}"))?;
    let sc = files::scope(owner)?;
    let d = dest.to_string();
    let dst = sc
        .blocking(move |s| {
            let p = s.resolve_follow(&d).or_else(|_| s.resolve(&d))?;
            std::fs::DirBuilder::new().recursive(true).create(&p).map_err(|e| e.to_string())?;
            Ok(p)
        })
        .await?;
    log.line(format!("Restoring {file}…"));
    let mut r = cmd("tar").arg("-x").arg(comp).arg("-f").arg("-").arg("-C").arg(&dst).stdin_file(f).timeout(6 * 3600);
    if let Some(u) = &sc.user {
        r = r.arg("--no-same-owner").run_as(u);
    }
    let code = r.stream(log).await?;
    if code != 0 {
        return Err(format!("tar failed (exit {code})."));
    }
    // SELinux hosts: the restored tree gets the labels of where it now lives (no-op elsewhere)
    crate::selinux::relabel(&dst).await;
    Ok(json!({ "restored": file, "dest": sc.display(&dst) }))
}
