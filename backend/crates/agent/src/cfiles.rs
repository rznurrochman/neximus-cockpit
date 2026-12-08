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
    fn docker_cp_needs_19_03_1() {
        for ok in ["19.03.1", "19.03.15", "20.10.24+dfsg1", "24.0.7", "29.1.0", "26.1.3-ce"] {
            assert!(cp_safe_version(ok), "{ok}");
        }
        for bad in ["18.09.9", "19.03.0", "1.13.1", "", "garbage"] {
            assert!(!cp_safe_version(bad), "{bad}");
        }
    }

    #[test]
    fn every_run_gets_its_own_unused_uid() {
        let a = run_user(Path::new("/x")).unwrap();
        let b = run_user(Path::new("/x")).unwrap();
        for u in [&a, &b] {
            assert!(u.uid >= RUN_ID_BASE && u.uid < RUN_ID_BASE + RUN_ID_SPAN && u.uid == u.gid);
            assert!(crate::sys::user(&u.name).is_none());
        }
        assert_ne!(a.uid, b.uid, "two runs share a uid (1 in 2^27)");
    }

    /// The copy is cut off past the limit instead of landing whole on the host's disk (security review M1):
    /// NXTEST_CONTAINER (running) with a big file NXTEST_PATH; prints the result.
    #[test]
    #[ignore]
    fn live_copy_out_limit() {
        let c = std::env::var("NXTEST_CONTAINER").unwrap();
        let p = std::env::var("NXTEST_PATH").unwrap();
        let out = std::env::temp_dir().join(format!("nx-cfx-{}", std::process::id()));
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let r = rt.block_on(copy_out_limited(&c, &p, &out, 64 << 20));
        let got = std::fs::metadata(&out).map(|m| m.len()).unwrap_or(0);
        let _ = std::fs::remove_file(&out);
        println!("RESULT {r:?} bytes_on_disk={got}");
        assert!(r.is_err() && got <= 64 << 20);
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

// ------------------------------------------------------------------ extract an archive inside a container

/// Archives above this are refused (they are copied out of the container to the host first). The API checks the
/// size Docker reports before asking; the copy is also cut off past it (security review M1).
const EXTRACT_MAX_ARCHIVE: u64 = cockpit_proto::archive::CONTAINER_EXTRACT_MAX_ARCHIVE;
/// Unpacked content above this (or above a third of the free space of /var/tmp: the unpacked files and the tar that
/// carries them back exist together) is refused: zip bombs.
const EXTRACT_MAX_BYTES: u64 = 16 << 30;
/// Root-only parent of the stages (no listing of their names).
const STAGE_PARENT: &str = "/var/tmp/neximus-cfx";
/// Per-run uids/gids for the unpackers (security review L2): a fresh one each time, in systemd's "unused" range
/// (UIDS-GIDS.md: 1879048192…2147483647), so no file or process on the system belongs to it and two runs (two
/// tenants' archives) cannot touch each other's stage.
const RUN_ID_BASE: u32 = 1_879_048_192;
const RUN_ID_SPAN: u32 = 1 << 27;

fn random_bytes<const N: usize>() -> R<[u8; N]> {
    use std::io::Read;
    let mut b = [0u8; N];
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)).map_err(|e| format!("random: {e}"))?;
    Ok(b)
}

/// A user that exists only for this run (no passwd entry needed: the tools never look it up).
fn run_user(dir: &Path) -> R<crate::sys::UserInfo> {
    let r = u32::from_le_bytes(random_bytes::<4>()?) % RUN_ID_SPAN;
    let id = RUN_ID_BASE + r;
    Ok(crate::sys::UserInfo { name: format!("neximus-cfx-{id}"), uid: id, gid: id, home: dir.to_path_buf(), shell: "/bin/false".into() })
}

/// The stages' parent: a real root-owned 0711 folder (made if missing; refused when it is anything else).
fn stage_parent() -> R<PathBuf> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    let p = PathBuf::from(STAGE_PARENT);
    match std::fs::DirBuilder::new().mode(0o711).create(&p) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(format!("{}: {e}", p.display())),
    }
    let m = std::fs::symlink_metadata(&p).map_err(|e| format!("{}: {e}", p.display()))?;
    if !m.file_type().is_dir() || m.uid() != 0 {
        return Err(format!("{} is not a folder of root: remove it and try again.", p.display()));
    }
    if m.mode() & 0o7777 != 0o711 {
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o711)).map_err(|e| e.to_string())?;
    }
    Ok(p)
}

/// A throwaway folder under the root-only parent (0711) with `in/` and `out/` owned by a per-run user (0700);
/// removed when dropped.
struct Stage {
    dir: PathBuf,
    user: crate::sys::UserInfo,
}

impl Stage {
    fn new() -> R<Stage> {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let name = format!("run-{}", hex::encode(random_bytes::<12>()?));
        let dir = stage_parent()?.join(name);
        // create_dir (not _all): fails when the name exists
        std::fs::DirBuilder::new().mode(0o711).create(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let user = run_user(&dir)?;
        let st = Stage { dir, user };
        for sub in ["in", "out"] {
            let p = st.dir.join(sub);
            std::fs::DirBuilder::new().mode(0o700).create(&p).map_err(|e| format!("{}: {e}", p.display()))?;
            std::os::unix::fs::chown(&p, Some(st.user.uid), Some(st.user.gid)).map_err(|e| e.to_string())?;
        }
        std::fs::set_permissions(&st.dir, std::fs::Permissions::from_mode(0o711)).map_err(|e| e.to_string())?;
        Ok(st)
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Docker before 19.03.1 lets `docker cp` follow symlinks inside a container onto the host (CVE-2018-15664,
/// CVE-2019-14271): the extraction refuses to run on it (security review L6).
pub fn cp_safe_version(v: &str) -> bool {
    let nums: Vec<u64> = v.trim().split(|c: char| !c.is_ascii_digit()).take(3).map(|x| x.parse().unwrap_or(0)).collect();
    let (a, b, c) = (nums.first().copied().unwrap_or(0), nums.get(1).copied().unwrap_or(0), nums.get(2).copied().unwrap_or(0));
    (a, b, c) >= (19, 3, 1)
}

async fn docker_cp_allowed() -> R<()> {
    let v = cmd("docker").args(["version", "--format", "{{.Server.Version}}"]).ok().await.map_err(|e| format!("docker version: {e}"))?;
    if cp_safe_version(&v) {
        Ok(())
    } else {
        Err(format!("Docker {} is too old for copying files out of containers safely (19.03.1 or newer is needed).", v.trim()))
    }
}

/// `docker cp CONTAINER:PATH -` into `out`, stopped as soon as more than `limit` bytes arrive (a huge or sparse
/// file in the container must not fill the host's disk first, security review M1).
async fn copy_out_limited(container: &str, path: &str, out: &Path, limit: u64) -> R<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut child = tokio::process::Command::new("docker")
        .env_clear()
        .env("PATH", crate::cmd::PATH)
        .args(["cp", &format!("{container}:{path}"), "-"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("docker cp: {e}"))?;
    let mut stdout = child.stdout.take().ok_or("docker cp: no output")?;
    let mut stderr = child.stderr.take().ok_or("docker cp: no output")?;
    let err_task = tokio::spawn(async move {
        let mut e = Vec::new();
        let _ = (&mut stderr).take(64 * 1024).read_to_end(&mut e).await;
        String::from_utf8_lossy(&e).into_owned()
    });
    let mut f = tokio::fs::File::create(out).await.map_err(|e| format!("{}: {e}", out.display()))?;
    let mut buf = vec![0u8; 256 * 1024];
    let mut total = 0u64;
    let copy = async {
        loop {
            let n = stdout.read(&mut buf).await.map_err(|e| e.to_string())?;
            if n == 0 {
                return Ok::<(), String>(());
            }
            total += n as u64;
            if total > limit {
                return Err(format!("{path} is larger than {} GB.", EXTRACT_MAX_ARCHIVE >> 30));
            }
            f.write_all(&buf[..n]).await.map_err(|e| e.to_string())?;
        }
    };
    let r = match tokio::time::timeout(std::time::Duration::from_secs(3600), copy).await {
        Ok(r) => r,
        Err(_) => Err("Copying out of the container took too long.".into()),
    };
    if let Err(e) = r {
        let _ = child.kill().await;
        return Err(e);
    }
    let _ = f.flush().await;
    let st = child.wait().await.map_err(|e| e.to_string())?;
    if !st.success() {
        let msg = err_task.await.unwrap_or_default();
        return Err(format!("Copying {path} out of the container failed: {}", msg.trim()));
    }
    Ok(())
}

fn free_bytes(p: &Path) -> u64 {
    let Ok(c) = std::ffi::CString::new(p.as_os_str().as_encoded_bytes()) else { return 0 };
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut s) } != 0 {
        return 0;
    }
    (s.f_bavail as u64).saturating_mul(s.f_frsize as u64)
}

/// `Op::ContainerExtract`: unpack `archive` (a file in the container) into `dest` (a folder in the container),
/// running or stopped, whatever programs the image has. The archive is copied out with `docker cp`, checked
/// (no absolute paths, `..`, links or special files; size limits), unpacked on the host as `nobody` in a throwaway
/// folder, and copied back in with `uid:gid` (the destination folder's owner). The API has checked the caller's
/// access to the container and that `dest` is a writable folder.
pub async fn extract(container: &str, archive: &str, dest: &str, uid: u32, gid: u32, log: &crate::log::Log) -> R<Value> {
    use cockpit_proto::archive::{self, Kind};
    cfiles::container_ref(container)?;
    let archive = cfiles::container_path(archive)?;
    let dest = cfiles::container_path(dest)?;
    if cfiles::is_protected(&dest) {
        return Err(format!("{dest} cannot be written."));
    }
    let kind = archive::kind(&archive).ok_or(format!("Supported archives: {}", archive::SUPPORTED))?;
    if crate::sys::which("docker").is_none() {
        return Err("The docker command is not installed on this server.".into());
    }
    docker_cp_allowed().await?;
    let st = Stage::new()?;
    let nobody = st.user.clone();
    log.line(format!("Copying {archive} out of the container…"));

    // 1. the archive out of the container: docker cp writes a tar holding that one file (cut off past the limit)
    let carrier = st.dir.join("carrier.tar");
    copy_out_limited(container, &archive, &carrier, EXTRACT_MAX_ARCHIVE + (1 << 20)).await?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&carrier, std::fs::Permissions::from_mode(0o644)).map_err(|e| e.to_string())?;
    }
    let inn = st.dir.join("in");
    let o = cmd("tar").args(["-x", "--no-same-owner", "--no-same-permissions", "-f"]).arg(&carrier).arg("-C").arg(&inn).run_as(&nobody).timeout(3600).output().await?;
    if !o.ok() {
        return Err(format!("Reading the copied archive failed: {}", o.stderr.trim()));
    }
    let _ = std::fs::remove_file(&carrier);
    // the copy must be a plain file: a link in the container would point at a host file now
    let file = inn.join(cfiles::base_name(&archive));
    let meta = std::fs::symlink_metadata(&file).map_err(|_| format!("{archive} is not a file."))?;
    if !meta.file_type().is_file() {
        return Err(format!("{archive} is not a regular file (a link or a folder): not extracted."));
    }

    // 2. check the listing (as the run's user), with the size limit
    let max = EXTRACT_MAX_BYTES.min(free_bytes(&st.dir) / 3);
    let out = st.dir.join("out");
    let unpack = match kind {
        Kind::SevenZ => {
            let bin = crate::files::sevenzip(log).await?;
            let l = cmd(&bin).args(["l", "-slt", "-ba", archive::SEVENZIP_TYPE, crate::files::SEVENZIP_NO_PASSWORD, "--"]).arg(&file).run_as(&nobody).timeout(300).output().await?;
            if !l.ok() {
                return Err(crate::files::sevenzip_error(&l.stderr, &l.stdout));
            }
            archive::check_7z(&l.stdout, max)?;
            cmd(&bin).args(["x", "-y", "-bd", "-bb0", archive::SEVENZIP_TYPE, crate::files::SEVENZIP_NO_PASSWORD]).arg(format!("-o{}", out.display())).arg("--").arg(&file)
        }
        Kind::Zip => {
            let names = cmd("unzip").arg("-Z1").arg(&file).run_as(&nobody).timeout(300).output().await?;
            let long = cmd("unzip").arg("-Zl").arg(&file).run_as(&nobody).timeout(300).output().await?;
            if !names.ok() {
                return Err(format!("unzip could not read the archive: {}", names.stderr.trim()));
            }
            archive::check_zip(&names.stdout, &long.stdout, max)?;
            cmd("unzip").args(["-o", "-q"]).arg(&file).arg("-d").arg(&out)
        }
        Kind::Tar => {
            let l = cmd("tar").args(["-t", "-v", "--numeric-owner", "-f"]).arg(&file).run_as(&nobody).timeout(600).output().await?;
            if !l.ok() {
                return Err(format!("tar could not read the archive: {}", l.stderr.trim()));
            }
            archive::check_tar(&l.stdout, max)?;
            cmd("tar").args(["-x", "--no-same-owner", "--no-same-permissions", "-f"]).arg(&file).arg("-C").arg(&out)
        }
    };

    // 3. unpack as the run's user into out/
    log.line("Extracting…");
    let o = unpack.run_as(&nobody).timeout(3600).output().await?;
    if !o.ok() {
        return Err(format!("Extracting failed: {}", o.stderr.lines().chain(o.stdout.lines()).rfind(|l| !l.trim().is_empty()).unwrap_or("").trim()));
    }
    // belt and braces: nothing but files and folders may go back into the container
    let (mut files, mut bytes) = (0u64, 0u64);
    let mut stack = vec![out.clone()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).map_err(|e| e.to_string())?.flatten() {
            let t = e.file_type().map_err(|e| e.to_string())?;
            if t.is_dir() {
                stack.push(e.path());
            } else if t.is_file() {
                files += 1;
                bytes += e.metadata().map(|m| m.len()).unwrap_or(0);
            } else {
                return Err(format!("The archive produced a link or special file ({}): not copied.", e.file_name().to_string_lossy()));
            }
        }
    }
    let top: Vec<String> = std::fs::read_dir(&out).map_err(|e| e.to_string())?.flatten().map(|e| format!("./{}", e.file_name().to_string_lossy())).collect();
    if top.is_empty() {
        return Err("The archive is empty.".into());
    }

    // the archive is not needed any more: its space goes to the tar that carries the files back
    let _ = std::fs::remove_file(&file);

    // 4. back into the container, owned like the destination folder (the folder itself is not touched)
    let back = st.dir.join("back.tar");
    let o = cmd("tar")
        .args(["-c", "--numeric-owner", &format!("--owner={uid}"), &format!("--group={gid}"), "-f"])
        .arg(&back)
        .arg("-C")
        .arg(&out)
        .arg("--")
        .args(&top)
        .timeout(3600)
        .output()
        .await?;
    if !o.ok() {
        return Err(format!("Packing the files failed: {}", o.stderr.trim()));
    }
    let f = std::fs::File::open(&back).map_err(|e| e.to_string())?;
    let o = cmd("docker").args(["cp", "-", &format!("{container}:{dest}")]).stdin_file(f).timeout(3600).output().await?;
    if !o.ok() {
        return Err(format!("Copying into the container failed: {}", o.stderr.trim()));
    }
    Ok(json!({ "files": files, "bytes": bytes, "dest": dest }))
}
