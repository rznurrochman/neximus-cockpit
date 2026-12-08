//! File manager operations inside an owner's root. Two guards:
//! 1. paths are resolved against the canonical root (symlinks of existing ancestors followed, the result must
//!    stay under the root; the last component is not followed unless asked);
//! 2. the work runs on a blocking thread whose fsuid/fsgid and supplementary groups are the tenant's
//!    (per-thread syscalls), so the kernel refuses anything the tenant could not do itself — this also defeats
//!    races between the check and the use.
//! SELinux (RHEL): renamed, copied and unpacked files keep the label of where they came from, and a folder created
//! with its parents takes its parent's label: those are relabeled afterwards (`relabel_in`, docs/SELINUX.md). New
//! files written in place (uploads, editor) take their folder's label, which is already the right one.
use crate::cmd::cmd;
use crate::fsx::selinux;
use crate::log::Log;
use crate::sys::{self, UserInfo, R};
use cockpit_proto::{validate, ArchiveFormat, OpenMode};
use serde_json::{json, Value};
use std::ffi::CString;
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

/// Who and where: a tenant (home, its Linux user) or root ("/", no switch).
#[derive(Debug, Clone)]
pub struct Scope {
    pub root: PathBuf,
    pub user: Option<UserInfo>,
}

pub fn scope(owner: &str) -> R<Scope> {
    validate::fs_owner(owner)?;
    if owner == "root" {
        return Ok(Scope { root: PathBuf::from("/"), user: None });
    }
    // "<tenant>:sites/<site>": a website's folder only (collaborators of a shared site), still as the tenant
    if let Some((tenant, sub)) = owner.split_once(':') {
        let u = sys::tenant(tenant)?;
        let home = std::fs::canonicalize(cockpit_proto::paths::tenant_home(tenant)).map_err(|e| format!("{tenant}: {e}"))?;
        let root = std::fs::canonicalize(home.join(sub)).map_err(|e| format!("{sub}: {e}"))?;
        // the site folder itself must not lead outside the tenant's sites
        if !root.starts_with(home.join("sites")) || root == home.join("sites") {
            return Err("That path leads outside the website's folder.".into());
        }
        return Ok(Scope { root, user: Some(u) });
    }
    let u = sys::tenant(owner)?;
    Ok(Scope { root: PathBuf::from(cockpit_proto::paths::tenant_home(owner)), user: Some(u) })
}

/// Resolve `rel` under `root`. With `follow_last`, the whole path is canonicalized (listing a directory);
/// otherwise the last component is kept as is (delete, rename, open with O_NOFOLLOW).
pub fn resolve_in(root: &Path, rel: &str, follow_last: bool) -> R<PathBuf> {
    validate::rel_path(rel)?;
    let clean = validate::clean_rel(rel);
    let root_c = std::fs::canonicalize(root).map_err(|e| format!("{}: {e}", root.display()))?;
    if clean.is_empty() {
        return Ok(root_c);
    }
    let full = root_c.join(&clean);
    let (walk, last) = if follow_last {
        (full.clone(), None)
    } else {
        (full.parent().map(Path::to_path_buf).unwrap_or_else(|| root_c.clone()), full.file_name().map(|n| n.to_os_string()))
    };
    // deepest existing ancestor, canonicalized; the missing tail cannot contain symlinks
    let mut base = walk;
    let mut missing = Vec::new();
    let base = loop {
        match std::fs::canonicalize(&base) {
            Ok(c) => break c,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let Some(name) = base.file_name().map(|n| n.to_os_string()) else { return Err("Invalid path.".into()) };
                missing.push(name);
                if !base.pop() {
                    return Err("Invalid path.".into());
                }
            }
            Err(e) => return Err(format!("{rel}: {e}")),
        }
    };
    if !base.starts_with(&root_c) {
        return Err("That path leads outside your folder.".into());
    }
    let mut out = base;
    for m in missing.into_iter().rev() {
        out.push(m);
    }
    if let Some(l) = last {
        out.push(l);
    }
    // belt and braces: no ".." can remain after canonicalization + clean names
    if out.components().any(|c| matches!(c, Component::ParentDir)) || !out.starts_with(&root_c) {
        return Err("That path leads outside your folder.".into());
    }
    Ok(out)
}

/// Thread-local identity switch (raw syscalls: glibc would broadcast setgroups to every thread).
struct FsId {
    saved_groups: Vec<libc::gid_t>,
}

impl FsId {
    fn enter(u: &UserInfo) -> FsId {
        let mut saved = vec![0 as libc::gid_t; 256];
        let n = unsafe { libc::getgroups(saved.len() as i32, saved.as_mut_ptr()) };
        saved.truncate(n.max(0) as usize);
        let groups = sys::groups_of(&u.name, u.gid);
        unsafe {
            libc::syscall(libc::SYS_setgroups, groups.len(), groups.as_ptr());
            libc::syscall(libc::SYS_setfsgid, u.gid);
            libc::syscall(libc::SYS_setfsuid, u.uid);
        }
        FsId { saved_groups: saved }
    }
}

impl Drop for FsId {
    fn drop(&mut self) {
        unsafe {
            libc::syscall(libc::SYS_setfsuid, 0);
            libc::syscall(libc::SYS_setfsgid, 0);
            libc::syscall(libc::SYS_setgroups, self.saved_groups.len(), self.saved_groups.as_ptr());
        }
    }
}

impl Scope {
    /// Run `f` on a blocking thread as the scope's user.
    pub async fn blocking<T: Send + 'static>(&self, f: impl FnOnce(&Scope) -> R<T> + Send + 'static) -> R<T> {
        let s = self.clone();
        tokio::task::spawn_blocking(move || {
            let _g = s.user.as_ref().map(FsId::enter);
            f(&s)
        })
        .await
        .map_err(|e| format!("internal error: {e}"))?
    }

    pub fn resolve(&self, rel: &str) -> R<PathBuf> {
        resolve_in(&self.root, rel, false)
    }

    pub fn resolve_follow(&self, rel: &str) -> R<PathBuf> {
        resolve_in(&self.root, rel, true)
    }

    /// The path shown to the user (relative to the root).
    pub fn display(&self, p: &Path) -> String {
        let root = std::fs::canonicalize(&self.root).unwrap_or_else(|_| self.root.clone());
        p.strip_prefix(&root).map(|r| r.to_string_lossy().into_owned()).unwrap_or_default()
    }

    /// `restorecon -RF` of a path in this scope once the work is done (root, after the tenant-identity thread): only
    /// when it still resolves to itself inside the root (selinux::relabel refuses symlinked paths as well).
    async fn relabel_in(&self, p: &Path) {
        if !selinux::active() {
            return;
        }
        let Ok(root) = std::fs::canonicalize(&self.root) else { return };
        if p.starts_with(&root) {
            selinux::relabel(p).await;
        }
    }

    /// A program run as the scope's user (root when the scope is the whole server).
    fn run(&self, prog: &str) -> crate::cmd::Run {
        let r = cmd(prog).timeout(3600);
        match &self.user {
            Some(u) => r.run_as(u),
            None => r,
        }
    }
}

/// The outermost folder of `p` that does not exist yet.
fn first_missing(p: &Path) -> Option<PathBuf> {
    let mut top = None;
    let mut cur = Some(p);
    while let Some(x) = cur {
        if std::fs::symlink_metadata(x).is_ok() {
            break;
        }
        top = Some(x.to_path_buf());
        cur = x.parent();
    }
    top
}

fn io(p: &Path, e: std::io::Error) -> String {
    let what = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| p.display().to_string());
    match e.kind() {
        std::io::ErrorKind::PermissionDenied => format!("{what}: permission denied."),
        std::io::ErrorKind::NotFound => format!("{what}: not found."),
        std::io::ErrorKind::AlreadyExists => format!("{what}: already exists."),
        _ => format!("{what}: {e}"),
    }
}

fn owner_name(uid: u32, cache: &mut std::collections::HashMap<u32, String>) -> String {
    cache.entry(uid).or_insert_with(|| sys::user_by_uid(uid).map(|u| u.name).unwrap_or_else(|| uid.to_string())).clone()
}

fn entry(name: &str, p: &Path, cache: &mut std::collections::HashMap<u32, String>) -> Option<Value> {
    let m = std::fs::symlink_metadata(p).ok()?;
    let ft = m.file_type();
    let kind = if ft.is_symlink() {
        "link"
    } else if ft.is_dir() {
        "dir"
    } else {
        "file"
    };
    let mut v = json!({
        "name": name,
        "kind": kind,
        "size": m.len(),
        "mode": format!("{:04o}", m.permissions().mode() & 0o7777),
        "mtime": m.mtime(),
        "owner": owner_name(m.uid(), cache),
    });
    if ft.is_symlink() {
        if let Ok(t) = std::fs::read_link(p) {
            v["target"] = json!(t.to_string_lossy());
        }
        if std::fs::metadata(p).map(|m| m.is_dir()).unwrap_or(false) {
            v["target_dir"] = json!(true);
        }
    }
    Some(v)
}

pub async fn list(owner: &str, path: &str) -> R<Value> {
    let rel = path.to_string();
    scope(owner)?
        .blocking(move |s| {
            let dir = s.resolve_follow(&rel)?;
            let rd = std::fs::read_dir(&dir).map_err(|e| io(&dir, e))?;
            let mut cache = std::collections::HashMap::new();
            let mut entries: Vec<Value> = rd
                .flatten()
                .take(20_000)
                .filter_map(|e| entry(&e.file_name().to_string_lossy(), &e.path(), &mut cache))
                .collect();
            entries.sort_by(|a, b| {
                let da = a["kind"] == "dir" || a["target_dir"] == true;
                let db = b["kind"] == "dir" || b["target_dir"] == true;
                db.cmp(&da).then_with(|| a["name"].as_str().unwrap_or("").to_lowercase().cmp(&b["name"].as_str().unwrap_or("").to_lowercase()))
            });
            Ok(json!({ "path": s.display(&dir), "entries": entries }))
        })
        .await
}

pub async fn stat(owner: &str, path: &str) -> R<Value> {
    let rel = path.to_string();
    scope(owner)?
        .blocking(move |s| {
            let p = s.resolve(&rel)?;
            let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            let mut cache = std::collections::HashMap::new();
            let mut v = entry(&name, &p, &mut cache).ok_or_else(|| format!("{rel}: not found."))?;
            v["path"] = json!(s.display(&p));
            Ok(v)
        })
        .await
}

pub async fn mkdir(owner: &str, path: &str) -> R<Value> {
    let rel = path.to_string();
    let sc = scope(owner)?;
    let (v, created) = sc
        .blocking(move |s| {
            let p = s.resolve(&rel)?;
            let created = first_missing(&p);
            std::fs::DirBuilder::new().recursive(true).create(&p).map_err(|e| io(&p, e))?;
            Ok((json!({ "path": s.display(&p) }), created))
        })
        .await?;
    if let Some(top) = created {
        sc.relabel_in(&top).await;
    }
    Ok(v)
}

pub async fn delete(owner: &str, paths: Vec<String>) -> R<Value> {
    scope(owner)?
        .blocking(move |s| {
            let mut n = 0;
            for rel in &paths {
                if validate::clean_rel(rel).is_empty() {
                    return Err("The root folder cannot be deleted.".into());
                }
                let p = s.resolve(rel)?;
                let m = std::fs::symlink_metadata(&p).map_err(|e| io(&p, e))?;
                if m.is_dir() {
                    // remove_dir_all never follows symlinks
                    std::fs::remove_dir_all(&p).map_err(|e| io(&p, e))?;
                } else {
                    std::fs::remove_file(&p).map_err(|e| io(&p, e))?;
                }
                n += 1;
            }
            Ok(json!({ "deleted": n }))
        })
        .await
}

pub async fn rename(owner: &str, from: &str, to: &str) -> R<Value> {
    let (f, t) = (from.to_string(), to.to_string());
    let sc = scope(owner)?;
    let (v, b) = sc
        .blocking(move |s| {
            if validate::clean_rel(&f).is_empty() {
                return Err("The root folder cannot be renamed.".into());
            }
            let a = s.resolve(&f)?;
            let b = s.resolve(&t)?;
            if std::fs::symlink_metadata(&b).is_ok() {
                return Err(format!("{t}: already exists."));
            }
            std::fs::rename(&a, &b).map_err(|e| io(&a, e))?;
            Ok((json!({ "path": s.display(&b) }), b))
        })
        .await?;
    // a rename keeps the source's label (logs/ → sites/, tmp/ → sites/...)
    sc.relabel_in(&b).await;
    Ok(v)
}

pub async fn copy(owner: &str, from: &str, to: &str) -> R<Value> {
    let sc = scope(owner)?;
    let (f, t) = (from.to_string(), to.to_string());
    let (a, b) = sc
        .blocking(move |s| {
            let a = s.resolve(&f)?;
            let b = s.resolve(&t)?;
            if std::fs::symlink_metadata(&a).is_err() {
                return Err(format!("{f}: not found."));
            }
            if std::fs::symlink_metadata(&b).is_ok() {
                return Err(format!("{t}: already exists."));
            }
            Ok((a, b))
        })
        .await?;
    // cp runs as the tenant: it cannot read or write anything the tenant could not
    let mut r = sc.run("cp").arg("-a");
    if sc.user.is_some() {
        r = r.arg("--no-preserve=ownership");
    }
    r.arg("--").arg(&a).arg(&b).ok().await?;
    // cp -a keeps the source's label too
    sc.relabel_in(&b).await;
    Ok(json!({ "path": sc.display(&b) }))
}

pub async fn chmod(owner: &str, path: &str, mode: &str, recursive: bool) -> R<Value> {
    validate::file_mode(mode)?;
    let m = u32::from_str_radix(mode, 8).map_err(|_| "Bad mode.".to_string())? & 0o7777;
    let rel = path.to_string();
    scope(owner)?
        .blocking(move |s| {
            let p = s.resolve(&rel)?;
            let meta = std::fs::symlink_metadata(&p).map_err(|e| io(&p, e))?;
            if meta.file_type().is_symlink() {
                return Err("Symbolic links have no mode of their own.".into());
            }
            let mut count = 0u64;
            fn walk(p: &Path, m: u32, rec: bool, count: &mut u64) -> R<()> {
                let meta = std::fs::symlink_metadata(p).map_err(|e| io(p, e))?;
                if meta.file_type().is_symlink() {
                    return Ok(());
                }
                std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).map_err(|e| io(p, e))?;
                *count += 1;
                if rec && meta.is_dir() {
                    for e in std::fs::read_dir(p).map_err(|e| io(p, e))?.flatten() {
                        walk(&e.path(), m, rec, count)?;
                    }
                }
                Ok(())
            }
            walk(&p, m, recursive, &mut count)?;
            Ok(json!({ "changed": count }))
        })
        .await
}

/// Open a file as the owner and hand the descriptor over.
pub async fn open(owner: &str, path: &str, mode: OpenMode) -> R<(Value, OwnedFd)> {
    let rel = path.to_string();
    scope(owner)?
        .blocking(move |s| {
            let p = s.resolve(&rel)?;
            let c = CString::new(p.as_os_str().as_encoded_bytes()).map_err(|_| "Invalid path.".to_string())?;
            let flags = libc::O_NOFOLLOW
                | libc::O_CLOEXEC
                | match mode {
                    OpenMode::Read => libc::O_RDONLY,
                    OpenMode::Write => libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC,
                };
            let fd = unsafe { libc::open(c.as_ptr(), flags, 0o644 as libc::c_uint) };
            if fd < 0 {
                let e = std::io::Error::last_os_error();
                if e.raw_os_error() == Some(libc::ELOOP) {
                    return Err("Symbolic links cannot be opened here.".into());
                }
                return Err(io(&p, e));
            }
            let fd = unsafe { OwnedFd::from_raw_fd(fd) };
            let file = std::fs::File::from(fd);
            let meta = file.metadata().map_err(|e| io(&p, e))?;
            if meta.is_dir() {
                return Err("That is a folder.".into());
            }
            Ok((json!({ "path": s.display(&p), "size": meta.len() }), OwnedFd::from(file)))
        })
        .await
}

pub async fn extract(owner: &str, archive: &str, dest: &str, log: &Log) -> R<Value> {
    let sc = scope(owner)?;
    let kind = cockpit_proto::archive::kind(archive).ok_or(format!("Supported archives: {}", cockpit_proto::archive::SUPPORTED))?;
    let (a, d) = (archive.to_string(), dest.to_string());
    let (src, dst) = sc
        .blocking(move |s| {
            let src = s.resolve(&a)?;
            let dst = s.resolve(&d)?;
            std::fs::DirBuilder::new().recursive(true).create(&dst).map_err(|e| io(&dst, e))?;
            Ok((src, dst))
        })
        .await?;
    use cockpit_proto::archive::Kind;
    let r = if kind == Kind::Zip {
        sc.run("unzip").args(["-o", "-q"]).arg(&src).arg("-d").arg(&dst)
    } else if kind == Kind::SevenZ {
        let bin = sevenzip(log).await?;
        // archives come from anywhere: list first, refuse paths that leave the folder and links/devices
        let list = sc.run(&bin).args(["l", "-slt", "-ba", cockpit_proto::archive::SEVENZIP_TYPE, SEVENZIP_NO_PASSWORD, "--"]).arg(&src).timeout(300).output().await?;
        if !list.ok() {
            return Err(sevenzip_error(&list.stderr, &list.stdout));
        }
        cockpit_proto::archive::check_7z(&list.stdout, 0)?;
        sc.run(&bin).args(["x", "-y", "-bd", "-bb0", cockpit_proto::archive::SEVENZIP_TYPE, SEVENZIP_NO_PASSWORD]).arg(format!("-o{}", dst.display())).arg("--").arg(&src)
    } else {
        let mut r = sc.run("tar").arg("-x").arg("-f").arg(&src).arg("-C").arg(&dst).arg("--no-same-owner");
        if src.to_string_lossy().ends_with(".zst") {
            r = r.arg("--zstd");
        }
        r
    };
    let code = r.stream(log).await?;
    // whatever was unpacked (also after a partial failure) gets the labels of where it landed
    sc.relabel_in(&dst).await;
    if code != 0 {
        return Err(format!("Extracting failed (exit {code})."));
    }
    Ok(json!({ "path": sc.display(&dst) }))
}

/// 7-Zip asks for a password on the terminal for encrypted archives; a fixed wrong one makes it fail instead.
pub(crate) const SEVENZIP_NO_PASSWORD: &str = "-pneximus-no-password";

/// The 7-Zip program (7zz on Debian 12 / Ubuntu 22.04, 7z elsewhere), installed on first use.
pub(crate) async fn sevenzip(log: &Log) -> R<String> {
    let find = || ["7zz", "7z", "7za"].into_iter().find(|b| crate::sys::which(b).is_some()).map(String::from);
    if let Some(b) = find() {
        return Ok(b);
    }
    log.line("7-Zip is not installed yet: installing it…");
    let p = crate::sys::platform();
    let mut tried = Vec::new();
    for names in p.sevenzip_packages() {
        match crate::pkg::install(&names, log).await {
            Ok(()) => break,
            Err(e) => tried.push(e),
        }
    }
    find().ok_or_else(|| format!("7-Zip could not be installed ({}). Install the 7zip package, then try again.", tried.join("; ")))
}

pub(crate) fn sevenzip_error(stderr: &str, stdout: &str) -> String {
    let all = format!("{stderr}\n{stdout}");
    if all.contains("Wrong password") || all.contains("encrypted") {
        return "This archive is password protected; extracting encrypted archives is not supported.".to_string();
    }
    let line = all.lines().map(str::trim).find(|l| l.starts_with("ERROR") || l.contains("Can not open")).unwrap_or("7-Zip could not read the archive");
    line.to_string()
}

pub async fn compress(owner: &str, paths: Vec<String>, dest: &str, format: ArchiveFormat, log: &Log) -> R<Value> {
    if paths.is_empty() {
        return Err("Choose what to compress.".into());
    }
    let sc = scope(owner)?;
    let d = dest.to_string();
    let (dst, cwd, names) = sc
        .blocking(move |s| {
            let dst = s.resolve(&d)?;
            if std::fs::symlink_metadata(&dst).is_ok() {
                return Err(format!("{d}: already exists."));
            }
            let mut resolved = Vec::new();
            for p in &paths {
                if validate::clean_rel(p).is_empty() {
                    return Err("Choose files or folders inside the root.".into());
                }
                resolved.push(s.resolve(p)?);
            }
            // one shared parent: archive members are plain names; otherwise paths from the root
            let parent = resolved[0].parent().map(Path::to_path_buf);
            let same = resolved.iter().all(|r| r.parent().map(Path::to_path_buf) == parent);
            let root = std::fs::canonicalize(&s.root).map_err(|e| io(&s.root, e))?;
            let cwd = if same { parent.unwrap_or_else(|| root.clone()) } else { root.clone() };
            let names: Vec<PathBuf> = resolved.iter().map(|r| r.strip_prefix(&cwd).map(Path::to_path_buf).unwrap_or_else(|_| r.clone())).collect();
            Ok((dst, cwd, names))
        })
        .await?;
    let r = match format {
        ArchiveFormat::Zip => sc.run("zip").args(["-r", "-q", "-y"]).arg(&dst).arg("--").args(&names).cwd(&cwd),
        ArchiveFormat::TarGz => sc.run("tar").arg("-czf").arg(&dst).arg("-C").arg(&cwd).arg("--").args(&names),
        ArchiveFormat::TarZst => sc.run("tar").arg("--zstd").arg("-cf").arg(&dst).arg("-C").arg(&cwd).arg("--").args(&names),
    };
    let code = r.stream(log).await?;
    if code != 0 {
        return Err(format!("Compressing failed (exit {code})."));
    }
    Ok(json!({ "path": sc.display(&dst) }))
}

/// Create folders (and an index.html placeholder) as a tenant — used by SiteApply.
pub async fn ensure_site_dir(owner: &str, rel_dir: &str, placeholder: Option<String>) -> R<()> {
    let rel = rel_dir.to_string();
    let sc = scope(owner)?;
    let created = sc
        .blocking(move |s| {
            let p = s.resolve(&rel)?;
            let created = first_missing(&p);
            std::fs::DirBuilder::new().recursive(true).create(&p).map_err(|e| io(&p, e))?;
            if let Some(html) = placeholder {
                let empty = std::fs::read_dir(&p).map(|mut r| r.next().is_none()).unwrap_or(false);
                if empty {
                    let f = p.join("index.html");
                    std::fs::write(&f, html).map_err(|e| io(&f, e))?;
                }
            }
            Ok(created)
        })
        .await?;
    if let Some(top) = created {
        sc.relabel_in(&top).await;
    }
    Ok(())
}

/// Read the tail of a file as the owner (PHP error logs live in the tenant's folder).
pub async fn tail_as(owner: &str, rel: &str, lines: usize) -> R<String> {
    let rel = rel.to_string();
    scope(owner)?
        .blocking(move |s| {
            let p = s.resolve(&rel)?;
            if std::fs::symlink_metadata(&p).map(|m| m.file_type().is_symlink()).unwrap_or(false) {
                return Err("The log is a symbolic link.".into());
            }
            match crate::fsx::tail(&p, lines) {
                Ok(t) => Ok(t),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
                Err(e) => Err(io(&p, e)),
            }
        })
        .await
}

/// Remove a folder tree as the owner (SiteRemove with files).
pub async fn remove_tree_as(owner: &str, rel: &str) -> R<()> {
    let rel = rel.to_string();
    scope(owner)?
        .blocking(move |s| {
            if validate::clean_rel(&rel).is_empty() {
                return Err("Refusing to remove the root.".into());
            }
            let p = s.resolve(&rel)?;
            match std::fs::remove_dir_all(&p) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(io(&p, e)),
            }
        })
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolution() {
        let base = crate::testutil::tempdir("files");
        let root = base.join("home");
        let other = base.join("other");
        std::fs::create_dir_all(root.join("sites/a")).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        std::os::unix::fs::symlink(&other, root.join("escape")).unwrap();
        std::os::unix::fs::symlink(root.join("sites"), root.join("inside")).unwrap();
        let rc = std::fs::canonicalize(&root).unwrap();

        assert_eq!(resolve_in(&root, "", false).unwrap(), rc);
        assert_eq!(resolve_in(&root, "sites/a", true).unwrap(), rc.join("sites/a"));
        // a missing tail is fine
        assert_eq!(resolve_in(&root, "sites/new/x.txt", false).unwrap(), rc.join("sites/new/x.txt"));
        // through a symlink that leaves the root: refused
        assert!(resolve_in(&root, "escape/x", false).is_err());
        assert!(resolve_in(&root, "escape", true).is_err());
        // the link itself (not followed) may be deleted or renamed
        assert_eq!(resolve_in(&root, "escape", false).unwrap(), rc.join("escape"));
        // a symlink that stays inside is followed
        assert_eq!(resolve_in(&root, "inside/a", true).unwrap(), rc.join("sites/a"));
        assert!(resolve_in(&root, "../other", false).is_err());
        assert!(resolve_in(&root, "sites/../../other", false).is_err());
        assert_eq!(resolve_in(&root, "/sites//a/", true).unwrap(), rc.join("sites/a"));
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn outermost_missing_folder() {
        let base = crate::testutil::tempdir("files-missing");
        assert_eq!(first_missing(&base), None);
        assert_eq!(first_missing(&base.join("sites/new/public_html")), Some(base.join("sites")));
        std::fs::create_dir_all(base.join("sites")).unwrap();
        assert_eq!(first_missing(&base.join("sites/new/public_html")), Some(base.join("sites/new")));
        std::fs::remove_dir_all(base).unwrap();
    }

    /// Off RHEL (unit tests: generic Debian) the relabel step is a no-op: operations behave as before.
    #[tokio::test]
    async fn relabel_is_a_noop_off_rhel() {
        assert!(!selinux::active());
        let base = crate::testutil::tempdir("files-relabel");
        let sc = Scope { root: base.clone(), user: None };
        sc.relabel_in(&base.join("x")).await;
        sc.relabel_in(Path::new("/etc")).await;
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn sevenzip_errors() {
        // formats and listing checks: cockpit_proto::archive (tested there)
        assert!(sevenzip_error("ERROR: Wrong password : x", "").contains("password"));
        assert!(sevenzip_error("", "ERROR: t.7z : Can not open the file as archive").contains("Can not open"));
    }
}
