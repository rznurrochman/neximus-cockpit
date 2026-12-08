//! Tenants' Linux users: cp-<username>, home /var/www/users/<username> (2750 cp-<u>:<web user>):
//! the web server reads sites through the group, other tenants cannot enter.
//! SELinux (RHEL): the home is relabeled after creation (sites/tmp rw for PHP, logs httpd_log_t; docs/SELINUX.md).
use crate::cmd::cmd;
use crate::fsx::{self, selinux};
use crate::sys::{self, R};
use crate::web;
use cockpit_proto::paths;
use serde_json::{json, Value};
use std::path::Path;

pub async fn create(username: &str) -> R<Value> {
    let name = paths::linux_user(username);
    let home = paths::tenant_home(username);
    if sys::user(&name).is_none() {
        cmd("useradd")
            .args(["--home-dir", &home, "--no-create-home", "--shell", "/bin/bash", "--user-group", "--comment"])
            .arg(format!("neximus tenant {username}"))
            .arg(&name)
            .ok()
            .await
            .map_err(|e| format!("useradd {name}: {e}"))?;
    }
    let u = sys::user(&name).ok_or_else(|| format!("{name} was not created."))?;
    let web_user = web::detect_ctx().await.web_user;
    let web_gid = sys::group_gid(&web_user).ok_or_else(|| format!("The web server group {web_user} does not exist."))?;
    fsx::ensure_dir(Path::new(paths::TENANT_BASE), 0o755, Some((0, 0))).map_err(|e| e.to_string())?;
    let h = Path::new(&home);
    fsx::ensure_dir(h, 0o2750, Some((u.uid, web_gid))).map_err(|e| format!("{home}: {e}"))?;
    for (sub, mode, gid) in [("sites", 0o2750, web_gid), ("logs", 0o750, u.gid), ("tmp", 0o700, u.gid), ("backups", 0o750, u.gid)] {
        fsx::ensure_dir(&h.join(sub), mode, Some((u.uid, gid))).map_err(|e| format!("{home}/{sub}: {e}"))?;
    }
    // new folders are labeled by ensure_dir; this also fixes a home that existed already (restore, migration)
    selinux::relabel(h).await;
    Ok(json!({ "linux_user": name, "uid": u.uid, "gid": u.gid, "home": home }))
}

pub async fn delete(username: &str, remove_files: bool) -> R<Value> {
    let name = paths::linux_user(username);
    if sys::user(&name).is_some() {
        // processes of the user (terminals, cron runs) must end before userdel
        let _ = cmd("pkill").args(["-KILL", "-u", &name]).output().await;
        let _ = fsx::remove_if_exists(Path::new(&paths::cron_file(&name)));
        // a cron file a 0.1 install wrote (the upgrade renames it; this is for one that slipped through)
        let _ = fsx::remove_if_exists(&Path::new(paths::CRON_DIR).join(paths::legacy_os_name(&name)));
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        cmd("userdel").arg(&name).ok().await.map_err(|e| format!("userdel {name}: {e}"))?;
    }
    if remove_files {
        let home = paths::tenant_home(username);
        match std::fs::remove_dir_all(&home) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{home}: {e}")),
        }
        let _ = std::fs::remove_dir_all(Path::new(paths::BACKUP_DIR).join(username));
    }
    Ok(json!({ "deleted": name }))
}

pub async fn disk_usage(username: &str) -> R<Value> {
    let home = paths::tenant_home(username);
    let out = cmd("du").args(["-sb", "--", &home]).timeout(600).output().await?;
    let bytes: u64 = out.stdout.split_whitespace().next().and_then(|n| n.parse().ok()).unwrap_or(0);
    Ok(json!({ "bytes": bytes }))
}

pub async fn set_locked(username: &str, locked: bool) -> R<Value> {
    let name = paths::linux_user(username);
    sys::user(&name).ok_or_else(|| format!("{name} does not exist."))?;
    cmd("usermod").arg(if locked { "-L" } else { "-U" }).arg(&name).ok().await?;
    if locked {
        let _ = cmd("pkill").args(["-KILL", "-u", &name]).output().await;
    }
    Ok(json!({ "locked": locked }))
}
