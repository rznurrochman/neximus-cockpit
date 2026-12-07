//! Container file manager, host side: delete / mkdir / rename inside a volume or bind mount of a STOPPED container
//! (a running container is handled by the API through `docker exec`). The agent inspects the container itself, so the
//! API cannot point it at an arbitrary host directory: the host path always comes from Docker's own record of the
//! container's mounts, and every path is resolved below that mountpoint without following symlinks out of it.

use crate::cmd::cmd;
use crate::files::resolve_in;
use crate::sys::R;
use cockpit_proto::cfiles::{self, Mount, MountFsAction, MountKind};
use serde_json::{json, Value};
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};

/// The mount a container path belongs to, and the path relative to that mount (never the mount root itself).
pub fn locate<'a>(mounts: &'a [Mount], path: &str) -> R<(&'a Mount, String)> {
    let m = cfiles::mount_for(mounts, path).ok_or_else(|| {
        format!("{path} is not inside a volume or bind mount. Start the container to change files of its own filesystem.")
    })?;
    if !matches!(m.kind, MountKind::Volume | MountKind::Bind) || m.source.is_empty() {
        return Err(format!("{path} is on a temporary file system (tmpfs) that exists only while the container runs."));
    }
    if !m.rw {
        return Err(format!("{} is mounted read-only in this container.", m.destination));
    }
    let rel = m.rel(path).unwrap_or("").to_string();
    if rel.is_empty() {
        return Err(format!("{} is the root of a mount: it cannot be deleted or renamed here.", m.destination));
    }
    Ok((m, rel))
}

/// `rel` below `source`, refusing anything that resolves outside it (symlinks included).
pub fn host_path(source: &Path, rel: &str) -> R<PathBuf> {
    resolve_in(source, rel, false).map_err(|e| if e.contains("outside") { "That path leads outside the mount.".to_string() } else { e })
}

fn io(p: &Path, e: std::io::Error) -> String {
    let what = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| p.display().to_string());
    match e.kind() {
        std::io::ErrorKind::NotFound => format!("{what}: not found."),
        std::io::ErrorKind::AlreadyExists => format!("{what}: already exists."),
        std::io::ErrorKind::DirectoryNotEmpty => format!("{what}: the folder is not empty."),
        _ => format!("{what}: {e}"),
    }
}

/// The operation itself on already-resolved mounts (unit-tested with a temp dir as the "mountpoint").
/// The directory holding `rel` inside the mount `source`, as a descriptor, plus the last name. Nothing below the
/// mount root is followed: a bind mount inside a tenant's home is walked from the root-owned tenant base with
/// O_NOFOLLOW (tsafe; a tenant process could swap a folder for a symlink at any time); other mounts (Docker volumes,
/// root-owned binds) are resolved once (symlinks inside must stay inside, see `host_path`) and the canonical result
/// is then walked the same way, so a later swap is refused instead of followed.
fn parent_at(source: &Path, rel: &str) -> R<(OwnedFd, String)> {
    let comps: Vec<String> = if crate::tsafe::is_tenant_path(source) {
        cockpit_proto::validate::rel_path(rel)?;
        cockpit_proto::validate::clean_rel(rel).split('/').filter(|c| !c.is_empty()).map(str::to_string).collect()
    } else {
        let host = host_path(source, rel)?;
        let root = std::fs::canonicalize(source).map_err(|e| io(source, e))?;
        let r = host.strip_prefix(&root).map_err(|_| "That path leads outside the mount.".to_string())?;
        r.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect()
    };
    let (last, dirs) = comps.split_last().ok_or("Invalid path.")?;
    let mut fd = if crate::tsafe::is_tenant_path(source) {
        crate::tsafe::open_dir(source)?
    } else {
        let root = std::fs::canonicalize(source).map_err(|e| io(source, e))?;
        crate::tsafe::open_dir_under(&root, &root)?
    };
    for d in dirs {
        fd = crate::tsafe::openat_dir(&fd, d).map_err(|e| if e.contains("not a folder") { "That path leads outside the mount (a symbolic link).".to_string() } else { e })?;
    }
    Ok((fd, last.clone()))
}

fn unlink(dir: &OwnedFd, name: &str, rmdir: bool) -> R<()> {
    let n = std::ffi::CString::new(name).map_err(|_| "Invalid name.".to_string())?;
    if unsafe { libc::unlinkat(dir.as_raw_fd(), n.as_ptr(), if rmdir { libc::AT_REMOVEDIR } else { 0 }) } < 0 {
        let e = std::io::Error::last_os_error();
        return Err(io(Path::new(name), e));
    }
    Ok(())
}

pub fn apply(mounts: &[Mount], path: &str, op: &MountFsAction) -> R<Value> {
    let path = cfiles::container_path(path)?;
    if cfiles::is_protected(&path) {
        return Err(format!("{path} cannot be changed."));
    }
    let (m, rel) = locate(mounts, &path)?;
    let src = PathBuf::from(&m.source);
    match op {
        MountFsAction::Delete { recursive } => {
            let (dir, name) = parent_at(&src, &rel)?;
            let st = crate::tsafe::stat_at(&dir, &name)?.ok_or_else(|| format!("{name}: not found."))?;
            if crate::tsafe::is_dir(&st) {
                if *recursive {
                    crate::tsafe::remove_tree_at(&dir, &name)?; // unlinkat level by level, links not followed
                } else {
                    unlink(&dir, &name, true)?;
                }
            } else {
                unlink(&dir, &name, false)?;
            }
            Ok(json!({ "deleted": path }))
        }
        MountFsAction::Mkdir => {
            let (dir, name) = parent_at(&src, &rel)?;
            // owner of the new folder = owner of its parent (the container's user for that tree)
            let pst = crate::tsafe::fstat(&dir)?;
            if crate::tsafe::stat_at(&dir, &name)?.is_some() {
                return Err(format!("{name}: already exists."));
            }
            crate::tsafe::mkdir_at(&dir, &name, 0o755, pst.st_uid, pst.st_gid)?;
            Ok(json!({ "created": path }))
        }
        MountFsAction::Rename { to } => {
            let to = cfiles::container_path(to)?;
            if cfiles::is_protected(&to) {
                return Err(format!("{to} cannot be changed."));
            }
            let (m2, rel2) = locate(mounts, &to)?;
            if m2.destination != m.destination {
                return Err("Moving between different mounts is not possible while the container is stopped.".into());
            }
            let (a_dir, a) = parent_at(&src, &rel)?;
            let (b_dir, b) = parent_at(&src, &rel2)?;
            if crate::tsafe::stat_at(&b_dir, &b)?.is_some() {
                return Err(format!("{to}: already exists."));
            }
            crate::tsafe::stat_at(&a_dir, &a)?.ok_or_else(|| format!("{a}: not found."))?;
            crate::tsafe::rename_at(&a_dir, &a, &b_dir, &b).map_err(|e| io(Path::new(&a), e))?;
            Ok(json!({ "path": to }))
        }
    }
}

pub async fn mount_fs(container: &str, path: &str, op: MountFsAction) -> R<Value> {
    cfiles::container_ref(container)?;
    let out = cmd("docker").args(["container", "inspect", "--type", "container", container]).ok().await;
    let out = match out {
        Ok(o) => o,
        // older docker CLIs have no --type on `container inspect`
        Err(_) => cmd("docker").args(["inspect", "--type", "container", container]).ok().await?,
    };
    let v: Value = serde_json::from_str(&out).map_err(|e| format!("docker inspect: {e}"))?;
    let c = v.get(0).cloned().ok_or("No such container.")?;
    if c["State"]["Running"].as_bool() == Some(true) || c["State"]["Paused"].as_bool() == Some(true) {
        return Err("The container is running: its files are changed inside the container instead.".into());
    }
    let mounts = cfiles::mounts_from_inspect(&c);
    let path = path.to_string();
    tokio::task::spawn_blocking(move || apply(&mounts, &path, &op)).await.map_err(|e| e.to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mounts(dir: &Path) -> Vec<Mount> {
        vec![
            Mount { kind: MountKind::Volume, name: Some("data".into()), source: dir.join("vol").display().to_string(), destination: "/data".into(), rw: true },
            Mount { kind: MountKind::Bind, name: None, source: dir.join("ro").display().to_string(), destination: "/conf".into(), rw: false },
            Mount { kind: MountKind::Tmpfs, name: None, source: String::new(), destination: "/tmp".into(), rw: true },
        ]
    }

    fn setup() -> (tempdir::TempDirLite, Vec<Mount>) {
        let t = tempdir::TempDirLite::new();
        std::fs::create_dir_all(t.path().join("vol/sub")).unwrap();
        std::fs::create_dir_all(t.path().join("ro")).unwrap();
        std::fs::create_dir_all(t.path().join("outside")).unwrap();
        std::fs::write(t.path().join("vol/a.txt"), "a").unwrap();
        std::fs::write(t.path().join("vol/sub/b.txt"), "b").unwrap();
        std::fs::write(t.path().join("outside/secret"), "s").unwrap();
        let m = mounts(t.path());
        (t, m)
    }

    #[test]
    fn delete_mkdir_rename_inside_the_volume() {
        let (t, m) = setup();
        apply(&m, "/data/a.txt", &MountFsAction::Rename { to: "/data/c.txt".into() }).unwrap();
        assert!(t.path().join("vol/c.txt").exists());
        apply(&m, "/data/new", &MountFsAction::Mkdir).unwrap();
        assert!(t.path().join("vol/new").is_dir());
        assert!(apply(&m, "/data/sub", &MountFsAction::Delete { recursive: false }).is_err()); // not empty
        apply(&m, "/data/sub", &MountFsAction::Delete { recursive: true }).unwrap();
        assert!(!t.path().join("vol/sub").exists());
    }

    #[test]
    fn refuses_mount_roots_readonly_tmpfs_image_and_cross_mount() {
        let (_t, m) = setup();
        assert!(apply(&m, "/data", &MountFsAction::Delete { recursive: true }).unwrap_err().contains("root of a mount"));
        assert!(apply(&m, "/conf/x", &MountFsAction::Mkdir).unwrap_err().contains("read-only"));
        assert!(apply(&m, "/tmp/x", &MountFsAction::Mkdir).unwrap_err().contains("tmpfs"));
        assert!(apply(&m, "/etc/passwd", &MountFsAction::Delete { recursive: false }).unwrap_err().contains("not inside"));
        assert!(apply(&m, "/proc/1", &MountFsAction::Delete { recursive: false }).is_err());
        assert!(apply(&m, "/data/a.txt", &MountFsAction::Rename { to: "/conf/a.txt".into() }).is_err());
    }

    #[test]
    fn symlinks_cannot_escape_the_mount() {
        let (t, m) = setup();
        // a link inside the volume pointing at a host directory outside it
        std::os::unix::fs::symlink(t.path().join("outside"), t.path().join("vol/link")).unwrap();
        // an absolute in-container style link, which on the host would mean the host's root
        std::os::unix::fs::symlink("/etc", t.path().join("vol/etc")).unwrap();
        assert!(apply(&m, "/data/link/secret", &MountFsAction::Delete { recursive: false }).unwrap_err().contains("outside"));
        assert!(apply(&m, "/data/etc/hostname", &MountFsAction::Delete { recursive: false }).unwrap_err().contains("outside"));
        assert!(apply(&m, "/data/link/new", &MountFsAction::Mkdir).unwrap_err().contains("outside"));
        assert!(t.path().join("outside/secret").exists());
        // deleting the link itself removes the link, not its target
        apply(&m, "/data/link", &MountFsAction::Delete { recursive: true }).unwrap();
        assert!(t.path().join("outside/secret").exists());
    }

    /// Minimal temp dir (no extra dev-dependency).
    mod tempdir {
        pub struct TempDirLite(std::path::PathBuf);
        impl TempDirLite {
            pub fn new() -> Self {
                let p = std::env::temp_dir().join(format!("cockpit-cfiles-{}-{}", std::process::id(), rand_suffix()));
                std::fs::create_dir_all(&p).unwrap();
                TempDirLite(p)
            }
            pub fn path(&self) -> &std::path::Path {
                &self.0
            }
        }
        impl Drop for TempDirLite {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        fn rand_suffix() -> u64 {
            use std::sync::atomic::{AtomicU64, Ordering};
            static N: AtomicU64 = AtomicU64::new(0);
            let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos() as u64;
            t ^ (N.fetch_add(1, Ordering::Relaxed) << 32)
        }
    }
}
