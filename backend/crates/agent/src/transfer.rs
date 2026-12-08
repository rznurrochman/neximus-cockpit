//! Ownership transfer of a website (phase 9): the site folder and its logs move from one tenant's home to
//! another's, files the old tenant owned become the new tenant's, and the site's configs are written for the new
//! owner. Every step is undone when a later one fails.
use crate::cmd::cmd;
use crate::log::Log;
use crate::sys::{self, UserInfo, R};
use crate::tsafe;
use cockpit_proto::spec::SiteSpec;
use cockpit_proto::{paths, validate};
use serde_json::{json, Value};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

// Both homes belong to tenants who can swap any folder in them for a symlink while the move runs, so every root
// step works on descriptors walked from the root-owned tenant base (tsafe): renameat between the two real `sites`
// folders, fchown/fchmod through O_NOFOLLOW descriptors, unlinkat for cleanup (docs/SECURITY.md).
// SELinux (RHEL): the moved folder and logs are relabeled at the end (selinux::relabel refuses a path a tenant has
// meanwhile turned into a symlink; docs/SELINUX.md).

/// Names of a site's log files in a tenant's `logs` folder (<site>.*.log*), regular files only.
fn site_logs(logs: &OwnedFd, site: &str) -> Vec<String> {
    let prefix = format!("{site}.");
    let mut v: Vec<String> = tsafe::list(logs)
        .unwrap_or_default()
        .into_iter()
        .filter(|n| n.starts_with(&prefix) && n.contains(".log"))
        .filter(|n| matches!(tsafe::stat_at(logs, n), Ok(Some(st)) if st.st_mode & libc::S_IFMT == libc::S_IFREG))
        .collect();
    v.sort();
    v
}

/// Move `name` from one `sites` folder to another (descriptors). Another file system: cp -a through
/// /proc/self/fd paths of both folders, compared, then the source removed with unlinkat.
async fn move_tree(src_dir: &OwnedFd, dst_dir: &OwnedFd, name: &str, log: &Log) -> R<()> {
    match tsafe::rename_at(src_dir, name, dst_dir, name) {
        Ok(()) => return Ok(()),
        Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {}
        Err(e) => return Err(format!("{name}: {e}")),
    }
    log.line(format!("Copying {name} (another file system)…"));
    let (a, b) = (tsafe::proc_path(src_dir), tsafe::proc_path(dst_dir));
    let code = cmd("cp")
        .arg("-a")
        .arg("--")
        .arg(format!("{a}/{name}"))
        .arg(format!("{b}/{name}"))
        .keep_fd(tsafe::raw(src_dir))
        .keep_fd(tsafe::raw(dst_dir))
        .timeout(6 * 3600)
        .stream(log)
        .await?;
    let (x, y) = (tsafe::tally_at(src_dir, name), tsafe::tally_at(dst_dir, name));
    if code != 0 || x != y {
        let _ = tsafe::remove_tree_at(dst_dir, name);
        return Err(format!("Copying {name} failed (exit {code}, {x:?} vs {y:?}); nothing changed."));
    }
    tsafe::remove_tree_at(src_dir, name)
}

struct Moved {
    name: String,
    src_sites: OwnedFd,
    dst_sites: OwnedFd,
    src_logs: Option<OwnedFd>,
    dst_logs: OwnedFd,
    logs: Vec<String>,
    from: (u32, u32),
    to: (u32, u32),
}

impl Moved {
    async fn undo(&self, log: &Log) {
        let here = |d: &OwnedFd| matches!(tsafe::stat_at(d, &self.name), Ok(Some(_)));
        if here(&self.dst_sites) && !here(&self.src_sites) {
            if let Err(e) = move_tree(&self.dst_sites, &self.src_sites, &self.name, log).await {
                log.line(format!("Could not move the folder back: {e}"));
            }
        }
        if let Err(e) = tsafe::chown_tree_at(&self.src_sites, &self.name, self.to, self.from) {
            log.line(format!("Could not give the files back: {e}"));
        }
        if let Some(src_logs) = &self.src_logs {
            for f in &self.logs {
                if tsafe::rename_at(&self.dst_logs, f, src_logs, f).is_ok() {
                    let _ = tsafe::chown_tree_at(src_logs, f, self.to, self.from);
                }
            }
        }
    }
}

fn ids(u: &UserInfo) -> (u32, u32) {
    (u.uid, u.gid)
}

pub async fn site_move(name: &str, from: &str, to: &str, site: &SiteSpec, old: &SiteSpec, log: &Log) -> R<Value> {
    validate::slug(name)?;
    let (fu, tu) = (sys::tenant(from)?, sys::tenant(to)?);
    let src = PathBuf::from(paths::site_dir(from, name));
    let dst = PathBuf::from(paths::site_dir(to, name));
    let from_home = PathBuf::from(paths::tenant_home(from));
    let to_home = PathBuf::from(paths::tenant_home(to));
    let src_sites = tsafe::open_dir(&from_home.join("sites"))?;
    let dst_sites = tsafe::open_dir(&to_home.join("sites")).map_err(|e| format!("{}/sites: {e} (the account {to} is not ready)", to_home.display()))?;
    let dst_logs = tsafe::open_dir(&to_home.join("logs")).map_err(|e| format!("{}/logs: {e} (the account {to} is not ready)", to_home.display()))?;
    let src_logs = tsafe::open_dir(&from_home.join("logs")).ok();
    match tsafe::stat_at(&src_sites, name)? {
        Some(st) if tsafe::is_dir(&st) => {}
        _ => return Err(format!("{} is not a folder.", src.display())),
    }
    if tsafe::stat_at(&dst_sites, name)?.is_some() {
        return Err(format!("{} already exists: rename or remove it first.", dst.display()));
    }
    log.line(format!("Moving {} → {}", src.display(), dst.display()));
    move_tree(&src_sites, &dst_sites, name, log).await?;
    let mut moved = Moved { name: name.to_string(), src_sites, dst_sites, src_logs, dst_logs, logs: vec![], from: ids(&fu), to: ids(&tu) };
    let step = async {
        let n = tsafe::chown_tree_at(&moved.dst_sites, name, moved.from, moved.to)?;
        log.line(format!("{n} file(s) now belong to {}", tu.name));
        if let Some(src_logs) = &moved.src_logs {
            for f in site_logs(src_logs, name) {
                if tsafe::stat_at(&moved.dst_logs, &f)?.is_some() {
                    continue;
                }
                if tsafe::rename_at(src_logs, &f, &moved.dst_logs, &f).is_ok() {
                    tsafe::chown_tree_at(&moved.dst_logs, &f, moved.from, moved.to)?;
                    moved.logs.push(f);
                }
            }
        }
        log.line("Writing the site's configuration for the new owner…");
        crate::web::site_apply(site).await
    };
    match step.await {
        Ok(v) => {
            // same types on both sides, but a copy across file systems or an old wrong label must not stay
            crate::fsx::selinux::relabel(&dst).await;
            for f in &moved.logs {
                crate::fsx::selinux::relabel(&to_home.join("logs").join(f)).await;
            }
            Ok(json!({"moved": dst, "from": from, "to": to, "logs": moved.logs.len(), "apply": v}))
        }
        Err(e) => {
            log.line(format!("Failed: {e}. Putting everything back…"));
            moved.undo(log).await;
            if let Err(e2) = crate::web::site_apply(old).await {
                log.line(format!("Re-applying the old configuration failed too: {e2}"));
            }
            Err(e)
        }
    }
}

pub fn backup_move(from: &str, to: &str, files: &[String]) -> R<Value> {
    validate::username(from)?;
    validate::username(to)?;
    let base = Path::new(paths::BACKUP_DIR);
    let (a, b) = (base.join(from), base.join(to));
    let gid = sys::user(paths::API_USER).map(|u| u.gid).unwrap_or(0);
    crate::fsx::ensure_dir(base, 0o750, Some((0, gid))).map_err(|e| e.to_string())?;
    crate::fsx::ensure_dir(&b, 0o750, Some((0, gid))).map_err(|e| e.to_string())?;
    let mut moved = Vec::new();
    for f in files {
        cockpit_proto::ops::backup_file_name(f)?;
        let (src, dst) = (a.join(f), b.join(f));
        if !src.is_file() || std::fs::symlink_metadata(&src).map(|m| m.file_type().is_symlink()).unwrap_or(true) {
            continue;
        }
        if dst.exists() {
            return Err(format!("{f} already exists in {to}'s backups."));
        }
        std::fs::rename(&src, &dst).map_err(|e| format!("{f}: {e}"))?;
        moved.push(f.clone());
    }
    Ok(json!({"moved": moved}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tsafe::remap;

    #[test]
    fn remaps_only_the_old_tenant() {
        let (from, to) = ((1001, 1001), (1002, 1002));
        assert_eq!(remap(1001, 1001, from, to), (1002, 1002));
        // the web group (33) and root stay
        assert_eq!(remap(1001, 33, from, to), (1002, 33));
        assert_eq!(remap(0, 0, from, to), (0, 0));
        assert_eq!(remap(1003, 1001, from, to), (1003, 1002));
    }

    #[test]
    fn finds_site_logs() {
        let d = crate::testutil::tempdir("transfer-logs");
        std::fs::create_dir_all(d.join("logs")).unwrap();
        for f in ["shop.access.log", "shop.error.log", "shop.access.log.1", "shopping.access.log", "other.log"] {
            std::fs::write(d.join("logs").join(f), "x").unwrap();
        }
        // a symlink named like a log is not a log
        std::os::unix::fs::symlink("/etc/passwd", d.join("logs/shop.evil.log")).unwrap();
        let fd = tsafe::open_dir_under(&d, &d.join("logs")).unwrap();
        assert_eq!(site_logs(&fd, "shop"), vec!["shop.access.log", "shop.access.log.1", "shop.error.log"]);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The source tenant swaps its `sites` for a symlink after the folders were opened: the move still happens
    /// between the real folders, and the symlink's target is untouched.
    #[tokio::test]
    async fn move_uses_the_opened_folders() {
        let d = crate::testutil::tempdir("transfer-move");
        let base = d.join("users");
        std::fs::create_dir_all(base.join("a/sites/shop/x")).unwrap();
        std::fs::write(base.join("a/sites/shop/x/f"), "hello").unwrap();
        std::fs::create_dir_all(base.join("b/sites")).unwrap();
        std::fs::create_dir_all(d.join("etc/shop")).unwrap();
        let src = tsafe::open_dir_under(&base, &base.join("a/sites")).unwrap();
        let dst = tsafe::open_dir_under(&base, &base.join("b/sites")).unwrap();
        std::fs::rename(base.join("a/sites"), base.join("a/real")).unwrap();
        std::os::unix::fs::symlink(d.join("etc"), base.join("a/sites")).unwrap();
        move_tree(&src, &dst, "shop", &Log::none()).await.unwrap();
        assert_eq!(std::fs::read_to_string(base.join("b/sites/shop/x/f")).unwrap(), "hello");
        assert!(d.join("etc/shop").is_dir(), "the symlink target was moved");
        assert!(!base.join("a/real/shop").exists());
        assert_eq!(tsafe::tally_at(&dst, "shop"), (3, 5));
        let _ = std::fs::remove_dir_all(&d);
    }
}
