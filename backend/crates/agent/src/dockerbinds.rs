//! Bind mounts of tenant containers (security review X1, docs/SECURITY.md "Docker bind mount").
//!
//! The Docker daemon resolves a bind source path every time it starts a container, following symlinks, as root.
//! A tenant owns its home, so after the panel checked `/var/www/users/budi/data` at creation the tenant can swap
//! `data` for a symlink to `/` and the next start would mount the host root into its container. Two checks:
//!
//! - **before every start** the panel triggers (`Op::DockerBindsCheck`): each source is walked from a root-owned
//!   base with `O_NOFOLLOW` on every component (a symlink anywhere refuses the start) and, for a tenant's
//!   container, must still be inside the tenant's folders (its home, its stack folder): the creation policy.
//! - **after every start** (`Op::DockerMountsVerify`, driven by Docker `start` events, so also restarts by a
//!   restart policy or at boot that never pass through the panel, and the race between the walk and the start):
//!   the mounts the kernel actually made in the container (`/proc/<pid>/mountinfo`, mapped back to host paths
//!   through the host's mount table) must come from the tenant's folders, or the container is stopped at once.
use crate::cmd::cmd;
use crate::sys::R;
use cockpit_proto::paths;
use serde_json::{json, Value};
use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Component, Path, PathBuf};

/// Lexical normalisation (what Docker's filepath.Clean does): "." and ".." resolved, never above "/".
pub fn normalize(path: &str) -> Option<PathBuf> {
    let p = Path::new(path);
    if !p.is_absolute() || path.contains('\0') {
        return None;
    }
    let mut out = PathBuf::from("/");
    for c in p.components() {
        match c {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    return None;
                }
            }
            Component::Normal(x) => out.push(x),
            Component::Prefix(_) => return None,
        }
    }
    Some(out)
}

fn inside(p: &Path, root: &Path) -> bool {
    p == root || p.starts_with(root)
}

/// The folders a tenant's binds may come from: its home and its stack folder.
pub fn tenant_roots(owner: &str, tenant_base: &Path, stack_base: &Path) -> Vec<PathBuf> {
    vec![tenant_base.join(owner), stack_base.join(owner)]
}

fn open_dir_abs(p: &Path) -> R<OwnedFd> {
    let cs = CString::new(p.as_os_str().as_encoded_bytes()).map_err(|_| "Invalid path.".to_string())?;
    let fd = unsafe { libc::open(cs.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(format!("{}: {}", p.display(), std::io::Error::last_os_error()));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Walk `src` below `base` (both normalised, `src` inside `base`) without following any symlink below `base`.
/// Every existing component must be a real directory (the last one may also be a file). A missing tail is
/// accepted: Docker creates it, and the check after the start covers a symlink planted meanwhile.
pub fn walk_nofollow(base: &Path, src: &Path) -> R<()> {
    let rest = src.strip_prefix(base).map_err(|_| format!("{} is not below {}.", src.display(), base.display()))?;
    let names: Vec<&str> = rest
        .components()
        .map(|c| match c {
            Component::Normal(n) => n.to_str().ok_or_else(|| "Invalid path.".to_string()),
            _ => Err("Invalid path.".to_string()),
        })
        .collect::<R<_>>()?;
    let mut fd = open_dir_abs(base)?;
    let mut seen = base.to_path_buf();
    for (i, name) in names.iter().enumerate() {
        seen.push(name);
        let st = match crate::tsafe::stat_at(&fd, name)? {
            None => return Ok(()),
            Some(st) => st,
        };
        if crate::tsafe::is_symlink(&st) {
            return Err(format!("{} is a symbolic link: the container is not started (bind mounts must be real folders).", seen.display()));
        }
        if crate::tsafe::is_dir(&st) {
            fd = crate::tsafe::openat_dir(&fd, name).map_err(|e| format!("{}: {e}", seen.display()))?;
            // swapped between the lstat and the open: the open refused it, or we hold the real folder
            continue;
        }
        if i + 1 == names.len() {
            return Ok(());
        }
        return Err(format!("{} is not a folder.", seen.display()));
    }
    let _ = fd.as_raw_fd();
    Ok(())
}

/// Check the bind sources of a container about to start. `owner` = Some(tenant) for a container owned by a
/// non-admin: its sources must be inside the tenant's folders. For every container, a source inside the tenant
/// base is walked without following symlinks (an admin's container binding a tenant folder is protected too).
pub fn check_sources(owner: Option<&str>, sources: &[String], tenant_base: &Path, stack_base: &Path) -> R<()> {
    let roots = owner.map(|o| tenant_roots(o, tenant_base, stack_base));
    let mut problems = Vec::new();
    for s in sources {
        let Some(p) = normalize(s) else {
            problems.push(format!("\"{s}\" is not an absolute path."));
            continue;
        };
        if let Some(roots) = &roots {
            if s.contains("docker.sock") || s.contains("podman.sock") || s.contains("containerd.sock") {
                problems.push("Mounting the Docker socket is not allowed.".into());
                continue;
            }
            if !roots.iter().any(|r| inside(&p, r)) {
                problems.push(format!("{} is outside the owner's folders.", p.display()));
                continue;
            }
        }
        let base = if inside(&p, tenant_base) && p != tenant_base {
            tenant_base
        } else if inside(&p, stack_base) && p != stack_base {
            stack_base
        } else {
            continue;
        };
        if let Err(e) = walk_nofollow(base, &p) {
            problems.push(e);
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join(" "))
    }
}

/// `Op::DockerBindsCheck`
pub async fn check(owner: Option<String>, sources: Vec<String>) -> R<Value> {
    tokio::task::spawn_blocking(move || {
        let base = Path::new(paths::TENANT_BASE);
        // the walk starts at the tenant base: it must be root's (else a tenant could control the start)
        if let Ok(fd) = open_dir_abs(base) {
            let st = crate::tsafe::fstat(&fd)?;
            if st.st_uid != 0 || st.st_mode & 0o022 != 0 {
                return Err(format!("{} must belong to root and not be writable by others.", base.display()));
            }
        }
        check_sources(owner.as_deref(), &sources, base, Path::new(paths::STACK_DIR))
    })
    .await
    .map_err(|e| e.to_string())??;
    Ok(json!({ "ok": true }))
}

// ---------------------------------------------------------------- after the start: what the kernel mounted

#[derive(Debug, Clone, PartialEq)]
pub struct MountEntry {
    /// "major:minor" of the file system
    pub dev: String,
    /// path inside that file system that is mounted
    pub root: String,
    pub mount_point: String,
    pub fstype: String,
}

/// mountinfo escapes space, tab, newline and backslash as \ooo.
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 3 < b.len() && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c)) {
            let v = (b[i + 1] - b'0') * 64 + (b[i + 2] - b'0') * 8 + (b[i + 3] - b'0');
            out.push(v);
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// /proc/<pid>/mountinfo: "id parent maj:min root mountpoint options [optional...] - fstype source superopts"
pub fn parse_mountinfo(text: &str) -> Vec<MountEntry> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(' ').collect();
            let sep = f.iter().position(|x| *x == "-")?;
            if f.len() < 5 || sep < 6 {
                return None;
            }
            Some(MountEntry { dev: f[2].into(), root: unescape(f[3]), mount_point: unescape(f[4]), fstype: f.get(sep + 1)?.to_string() })
        })
        .collect()
}

/// Where the file system path of a container mount is on the host: a host mount of the same file system whose
/// root contains it (longest root wins). None when the host does not mount that file system at all.
pub fn host_path(e: &MountEntry, host: &[MountEntry]) -> Option<PathBuf> {
    let root = Path::new(&e.root);
    host.iter()
        .filter(|h| h.dev == e.dev && inside(root, Path::new(&h.root)))
        .max_by_key(|h| h.root.len())
        .map(|h| {
            let rel = root.strip_prefix(&h.root).unwrap_or(Path::new(""));
            if rel.as_os_str().is_empty() {
                PathBuf::from(&h.mount_point)
            } else {
                Path::new(&h.mount_point).join(rel)
            }
        })
}

/// The configured bind destinations of a container whose real host source is not inside `allowed`.
pub fn violations(destinations: &[String], container: &[MountEntry], host: &[MountEntry], allowed: &[PathBuf]) -> Vec<String> {
    let mut out = Vec::new();
    for d in destinations {
        // the topmost mount at that point (the last one in mountinfo order)
        let Some(e) = container.iter().rev().find(|e| e.mount_point == *d) else { continue };
        match host_path(e, host) {
            Some(p) if allowed.iter().any(|a| inside(&p, a)) => {}
            Some(p) => out.push(format!("{d} is mounted from {} ({})", p.display(), e.fstype)),
            None => out.push(format!("{d} is mounted from a file system the host does not show ({} {})", e.fstype, e.root)),
        }
    }
    out
}

/// Bind destinations from `docker inspect` (Mounts[] of type bind).
pub fn bind_destinations(inspect: &Value) -> Vec<String> {
    inspect["Mounts"]
        .as_array()
        .map(|a| a.iter().filter(|m| m["Type"] == "bind").filter_map(|m| m["Destination"].as_str().map(String::from)).collect())
        .unwrap_or_default()
}

/// `Op::DockerMountsVerify`: a running container of `owner` (a tenant) whose binds come from outside the tenant's
/// folders is stopped (docker stop -t 0: a restart policy does not bring it back) and the answer is an error.
pub async fn verify(owner: &str, container: &str) -> R<Value> {
    // only a violation is an error: a container that is already gone (or stopped) has nothing mounted
    let Ok(out) = cmd("docker").args(["inspect", "--type", "container", container]).ok().await else {
        return Ok(json!({ "checked": false }));
    };
    let v: Value = serde_json::from_str(&out).map_err(|e| format!("docker inspect: {e}"))?;
    let Some(c) = v.get(0).cloned() else { return Ok(json!({ "checked": false })) };
    let pid = c["State"]["Pid"].as_i64().unwrap_or(0);
    if c["State"]["Running"].as_bool() != Some(true) || pid <= 0 {
        return Ok(json!({ "checked": false }));
    }
    let dests = bind_destinations(&c);
    if dests.is_empty() {
        return Ok(json!({ "checked": true, "binds": 0 }));
    }
    let Ok(cm) = std::fs::read_to_string(format!("/proc/{pid}/mountinfo")) else { return Ok(json!({ "checked": false })) };
    // pid 1 = the host's mount namespace (the agent itself runs in a private one)
    let hm = std::fs::read_to_string("/proc/1/mountinfo").map_err(|e| format!("host mountinfo: {e}"))?;
    let allowed = tenant_roots(owner, Path::new(paths::TENANT_BASE), Path::new(paths::STACK_DIR));
    let bad = violations(&dests, &parse_mountinfo(&cm), &parse_mountinfo(&hm), &allowed);
    if bad.is_empty() {
        return Ok(json!({ "checked": true, "binds": dests.len() }));
    }
    let id = c["Id"].as_str().unwrap_or(container).to_string();
    let stopped = cmd("docker").args(["stop", "-t", "0", &id]).timeout(60).output().await.map(|o| o.ok()).unwrap_or(false);
    Err(format!(
        "Container {container} of {owner} mounted folders from outside the owner's folders and was {}: {}",
        if stopped { "stopped" } else { "NOT stopped (docker stop failed)" },
        bad.join("; ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Tmp(PathBuf);
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn tmp(tag: &str) -> Tmp {
        let p = std::env::temp_dir().join(format!("nx-binds-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(p.join("users/budi/data/sub")).unwrap();
        std::fs::create_dir_all(p.join("users/other")).unwrap();
        std::fs::create_dir_all(p.join("stacks/budi/app")).unwrap();
        std::fs::write(p.join("users/budi/data/file.conf"), "x").unwrap();
        Tmp(p)
    }

    fn s(p: &Path) -> String {
        p.display().to_string()
    }

    #[test]
    fn real_folders_pass_and_a_swapped_symlink_is_refused() {
        let t = tmp("swap");
        let (base, stacks) = (t.0.join("users"), t.0.join("stacks"));
        let data = base.join("budi/data");
        let ok = [s(&data), s(&data.join("sub")), s(&data.join("file.conf")), s(&data.join("missing/deeper")), s(&stacks.join("budi/app/x"))];
        check_sources(Some("budi"), &ok, &base, &stacks).unwrap();
        // the tenant swaps the checked folder for a symlink to /
        std::fs::rename(&data, base.join("budi/data.real")).unwrap();
        std::os::unix::fs::symlink("/", &data).unwrap();
        let e = check_sources(Some("budi"), &[s(&data)], &base, &stacks).unwrap_err();
        assert!(e.contains("symbolic link"), "{e}");
        // a symlink higher up, with the source below it
        let e = check_sources(Some("budi"), &[s(&data.join("etc"))], &base, &stacks).unwrap_err();
        assert!(e.contains("symbolic link"), "{e}");
        // admins' containers binding a tenant folder are walked too
        assert!(check_sources(None, &[s(&data)], &base, &stacks).is_err());
        // admins may bind anything outside the tenant base
        check_sources(None, &["/etc".into(), "/srv/x".into()], &base, &stacks).unwrap();
    }

    #[test]
    fn tenant_sources_stay_in_the_tenants_folders() {
        let t = tmp("roots");
        let (base, stacks) = (t.0.join("users"), t.0.join("stacks"));
        for bad in ["/etc", "/", &s(&base.join("other")), &s(&base.join("budiman")), &s(&stacks.join("other/app")), "relative/x", "/var/run/docker.sock"] {
            assert!(check_sources(Some("budi"), &[bad.to_string()], &base, &stacks).is_err(), "{bad}");
        }
        // ".." is resolved lexically like Docker does
        assert!(check_sources(Some("budi"), &[format!("{}/budi/../other", s(&base))], &base, &stacks).is_err());
        check_sources(Some("budi"), &[format!("{}/budi/data/../data", s(&base))], &base, &stacks).unwrap();
    }

    const HOST: &str = "\
22 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw
23 22 0:21 / /proc rw,nosuid,nodev,noexec,relatime shared:5 - proc proc rw
24 22 0:5 / /dev rw,nosuid shared:2 - devtmpfs udev rw
25 22 0:25 / /run rw,nosuid,nodev shared:6 - tmpfs tmpfs rw
30 22 8:2 /var/www/users /var/www/users rw,nosuid,nodev,relatime shared:9 - ext4 /dev/sda2 rw
31 22 8:3 / /srv/big\\040disk rw,relatime shared:10 - xfs /dev/sda3 rw
";

    #[test]
    fn mountinfo_maps_container_mounts_to_host_paths() {
        let host = parse_mountinfo(HOST);
        assert_eq!(host.len(), 6);
        assert_eq!(host[5].mount_point, "/srv/big disk");
        let cont = parse_mountinfo(
            "\
600 500 0:60 / / rw - overlay overlay rw
601 600 8:2 /var/www/users/budi/data /data rw - ext4 /dev/sda2 rw
602 600 8:2 /etc /data2 rw - ext4 /dev/sda2 rw
603 600 0:21 / /hostproc rw - proc proc rw
604 600 8:3 /tenants/budi /big rw - xfs /dev/sda3 rw
605 600 0:99 / /weird rw - tmpfs tmpfs rw
606 600 0:25 /lock /run-lock rw - tmpfs tmpfs rw
",
        );
        let allowed = vec![PathBuf::from("/var/www/users/budi"), PathBuf::from("/var/lib/neximus/stacks/budi")];
        assert_eq!(host_path(&cont[1], &host).unwrap(), PathBuf::from("/var/www/users/budi/data"));
        assert_eq!(host_path(&cont[4], &host).unwrap(), PathBuf::from("/srv/big disk/tenants/budi"));
        let d = |x: &[&str]| x.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(violations(&d(&["/data"]), &cont, &host, &allowed).is_empty());
        let bad = violations(&d(&["/data", "/data2", "/hostproc", "/big", "/weird", "/run-lock", "/not-mounted"]), &cont, &host, &allowed);
        assert_eq!(bad.len(), 5, "{bad:?}");
        assert!(bad[0].contains("/data2 is mounted from /etc"));
        assert!(bad[1].contains("/proc"));
        assert!(bad[4].contains("/run/lock"));
    }

    #[test]
    fn destinations_from_inspect() {
        let v = json!({"Mounts": [
            {"Type": "bind", "Source": "/var/www/users/budi/data", "Destination": "/data"},
            {"Type": "volume", "Name": "budi_db", "Destination": "/var/lib/mysql"},
            {"Type": "tmpfs", "Destination": "/cache"}
        ]});
        assert_eq!(bind_destinations(&v), vec!["/data".to_string()]);
    }

    /// Proof: the check the agent runs right before a start, on a real tree (NXTEST_BASE = tenant base,
    /// NXTEST_STACKS, NXTEST_OWNER, NXTEST_SOURCE); prints the answer.
    #[test]
    #[ignore]
    fn live_precheck() {
        let e = |k: &str| std::env::var(k).unwrap();
        let r = check_sources(Some(&e("NXTEST_OWNER")), &[e("NXTEST_SOURCE")], Path::new(&e("NXTEST_BASE")), Path::new(&e("NXTEST_STACKS")));
        println!("PRECHECK {r:?}");
    }

    /// Proof against a real container (scripts: see docs/SECURITY.md "Docker bind mount"): NXTEST_CONTAINER (running)
    /// with NXTEST_ALLOWED (a host folder); prints the violations.
    #[test]
    #[ignore]
    fn live_container_mounts() {
        let c = std::env::var("NXTEST_CONTAINER").unwrap();
        let allowed = vec![PathBuf::from(std::env::var("NXTEST_ALLOWED").unwrap())];
        let out = std::process::Command::new("docker").args(["inspect", "--type", "container", &c]).output().unwrap();
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        let pid = v[0]["State"]["Pid"].as_i64().unwrap();
        let cm = std::fs::read_to_string(format!("/proc/{pid}/mountinfo")).unwrap();
        let hm = std::fs::read_to_string("/proc/1/mountinfo").unwrap();
        let bad = violations(&bind_destinations(&v[0]), &parse_mountinfo(&cm), &parse_mountinfo(&hm), &allowed);
        println!("VIOLATIONS {bad:?}");
    }
}
