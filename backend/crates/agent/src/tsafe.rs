//! Root file operations on tenant-owned paths (docs/SECURITY.md, "Root file operations on tenant paths").
//!
//! A tenant owns its home (`/var/www/users/<t>`) and everything below it, so between a check and a use it can swap
//! any directory for a symlink (`sites -> /etc`). A path string handed to a syscall running as root is therefore
//! never trusted below the root-owned tenant base. Everything here works on directory file descriptors walked from
//! `TENANT_BASE` with `O_NOFOLLOW` on every component, and acts with the `*at` syscalls on plain names, so a swap
//! after the walk changes nothing: the descriptor keeps pointing at the real directory.
//!
//! Operations that only need the tenant's own rights run as the tenant instead (`files::Scope::blocking`,
//! `cmd::Run::run_as`); this module is for the ones that need root (moving between tenants, chown, archiving
//! files the tenant cannot read, renaming a site folder aside).
use crate::sys::R;
use cockpit_proto::paths;
use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Component, Path};

fn errno() -> std::io::Error {
    std::io::Error::last_os_error()
}

fn cname(name: &str) -> R<CString> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') {
        return Err(format!("Invalid name \"{name}\"."));
    }
    CString::new(name).map_err(|_| "Invalid name.".to_string())
}

/// `/proc/self/fd/<n>`: a path that resolves to exactly this directory (also in a child that inherited the fd,
/// see `cmd::Run::keep_fd`), whatever happens to the names on the way to it.
pub fn proc_path(fd: &OwnedFd) -> String {
    format!("/proc/self/fd/{}", fd.as_raw_fd())
}

/// True for paths strictly below the tenant base (`/var/www/users/...`).
pub fn is_tenant_path(p: &Path) -> bool {
    p.starts_with(paths::TENANT_BASE) && p != Path::new(paths::TENANT_BASE)
}

fn open_abs_dir(p: &Path) -> R<OwnedFd> {
    let cs = CString::new(p.as_os_str().as_encoded_bytes()).map_err(|_| "Invalid path.".to_string())?;
    let fd = unsafe { libc::open(cs.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(format!("{}: {}", p.display(), errno()));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Open the directory `name` inside `parent` without following a symlink.
pub fn openat_dir(parent: &OwnedFd, name: &str) -> R<OwnedFd> {
    let n = cname(name)?;
    let fd = unsafe { libc::openat(parent.as_raw_fd(), n.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    if fd < 0 {
        let e = errno();
        return Err(if e.raw_os_error() == Some(libc::ELOOP) || e.raw_os_error() == Some(libc::ENOTDIR) {
            format!("{name} is not a folder (a symbolic link or a file): refused.")
        } else {
            format!("{name}: {e}")
        });
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Walk `p` (absolute, below `base`) from `base` with O_NOFOLLOW on every component. `base` itself is opened
/// without following a final symlink; callers pass a root-owned directory (see `open_dir`).
pub fn open_dir_under(base: &Path, p: &Path) -> R<OwnedFd> {
    let rest = p.strip_prefix(base).map_err(|_| format!("{} is not below {}.", p.display(), base.display()))?;
    let mut fd = open_abs_dir(base)?;
    for c in rest.components() {
        match c {
            Component::Normal(n) => {
                let n = n.to_str().ok_or("Invalid path.")?;
                fd = openat_dir(&fd, n)?;
            }
            Component::CurDir => {}
            _ => return Err("Invalid path.".into()),
        }
    }
    Ok(fd)
}

/// A directory below the tenant base, walked without following any symlink. The base must be root-owned and not
/// writable by anyone else (otherwise the walk would start from a place a tenant controls).
pub fn open_dir(p: &Path) -> R<OwnedFd> {
    if !is_tenant_path(p) {
        return Err(format!("{} is not inside {}.", p.display(), paths::TENANT_BASE));
    }
    let base = Path::new(paths::TENANT_BASE);
    let st = fstat(&open_abs_dir(base)?)?;
    if st.st_uid != 0 || st.st_mode & 0o022 != 0 {
        return Err(format!("{} must belong to root and not be writable by others.", base.display()));
    }
    open_dir_under(base, p)
}

/// The parent directory of `p` (walked as in `open_dir`) and the last component.
pub fn open_parent(p: &Path) -> R<(OwnedFd, String)> {
    let name = p.file_name().and_then(|n| n.to_str()).ok_or("Invalid path.")?.to_string();
    let parent = p.parent().ok_or("Invalid path.")?;
    Ok((open_dir(parent)?, name))
}

pub fn fstat(fd: &OwnedFd) -> R<libc::stat> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } < 0 {
        return Err(errno().to_string());
    }
    Ok(st)
}

/// lstat of `name` in `dir` (None when it does not exist).
pub fn stat_at(dir: &OwnedFd, name: &str) -> R<Option<libc::stat>> {
    let n = cname(name)?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatat(dir.as_raw_fd(), n.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } < 0 {
        let e = errno();
        if e.raw_os_error() == Some(libc::ENOENT) {
            return Ok(None);
        }
        return Err(format!("{name}: {e}"));
    }
    Ok(Some(st))
}

pub fn is_dir(st: &libc::stat) -> bool {
    st.st_mode & libc::S_IFMT == libc::S_IFDIR
}

pub fn is_symlink(st: &libc::stat) -> bool {
    st.st_mode & libc::S_IFMT == libc::S_IFLNK
}

/// renameat2(RENAME_NOREPLACE): `from_name` in `from_dir` → `to_name` in `to_dir`. Never follows a symlink (the
/// names are single components of directories already opened safely).
pub fn rename_at(from_dir: &OwnedFd, from_name: &str, to_dir: &OwnedFd, to_name: &str) -> std::io::Result<()> {
    let (a, b) = (cname(from_name).map_err(std::io::Error::other)?, cname(to_name).map_err(std::io::Error::other)?);
    let r = unsafe { libc::syscall(libc::SYS_renameat2, from_dir.as_raw_fd(), a.as_ptr(), to_dir.as_raw_fd(), b.as_ptr(), libc::RENAME_NOREPLACE) };
    if r < 0 {
        return Err(errno());
    }
    Ok(())
}

/// mkdirat + owner + mode, through a descriptor of the new directory (no path is followed afterwards).
pub fn mkdir_at(dir: &OwnedFd, name: &str, mode: u32, uid: u32, gid: u32) -> R<()> {
    let n = cname(name)?;
    if unsafe { libc::mkdirat(dir.as_raw_fd(), n.as_ptr(), 0o700) } < 0 {
        return Err(format!("{name}: {}", errno()));
    }
    let fd = openat_dir(dir, name)?;
    if unsafe { libc::fchown(fd.as_raw_fd(), uid, gid) } < 0 || unsafe { libc::fchmod(fd.as_raw_fd(), mode as libc::mode_t) } < 0 {
        return Err(format!("{name}: {}", errno()));
    }
    Ok(())
}

/// Entry names of an open directory (no "." / "..").
pub fn list(dir: &OwnedFd) -> R<Vec<String>> {
    let dup = unsafe { libc::fcntl(dir.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if dup < 0 {
        return Err(errno().to_string());
    }
    let d = unsafe { libc::fdopendir(dup) };
    if d.is_null() {
        unsafe { libc::close(dup) };
        return Err(errno().to_string());
    }
    unsafe { libc::rewinddir(d) };
    let mut out = Vec::new();
    loop {
        let e = unsafe { libc::readdir(d) };
        if e.is_null() {
            break;
        }
        let name = unsafe { std::ffi::CStr::from_ptr((*e).d_name.as_ptr()) };
        let name = name.to_string_lossy().into_owned();
        if name != "." && name != ".." {
            out.push(name);
        }
    }
    unsafe { libc::closedir(d) };
    Ok(out)
}

/// Remove `name` in `dir` and everything below it, never leaving the tree (each level is an O_NOFOLLOW descriptor;
/// symlinks are unlinked, not followed).
pub fn remove_tree_at(dir: &OwnedFd, name: &str) -> R<()> {
    let Some(st) = stat_at(dir, name)? else { return Ok(()) };
    let n = cname(name)?;
    if is_dir(&st) {
        let sub = openat_dir(dir, name)?;
        for child in list(&sub)? {
            remove_tree_at(&sub, &child)?;
        }
        drop(sub);
        if unsafe { libc::unlinkat(dir.as_raw_fd(), n.as_ptr(), libc::AT_REMOVEDIR) } < 0 {
            return Err(format!("{name}: {}", errno()));
        }
    } else if unsafe { libc::unlinkat(dir.as_raw_fd(), n.as_ptr(), 0) } < 0 {
        return Err(format!("{name}: {}", errno()));
    }
    Ok(())
}

/// The uid/gid pair after replacing the old tenant's ids with the new ones (other owners are kept).
pub fn remap(uid: u32, gid: u32, from: (u32, u32), to: (u32, u32)) -> (u32, u32) {
    (if uid == from.0 { to.0 } else { uid }, if gid == from.1 { to.1 } else { gid })
}

/// Give `name` in `dir` and everything below it from `from` to `to` (uid/gid remapped one by one). Symlinks are
/// changed with AT_SYMLINK_NOFOLLOW; files and directories through an O_NOFOLLOW descriptor (fchown/fchmod), so a
/// name swapped for a symlink in the meantime is never followed. Set-id bits dropped by chown are put back.
pub fn chown_tree_at(dir: &OwnedFd, name: &str, from: (u32, u32), to: (u32, u32)) -> R<u64> {
    let Some(st) = stat_at(dir, name)? else { return Ok(0) };
    let n = cname(name)?;
    let mut changed = 0u64;
    let (u, g) = remap(st.st_uid, st.st_gid, from, to);
    if is_symlink(&st) {
        if (u, g) != (st.st_uid, st.st_gid) {
            if unsafe { libc::fchownat(dir.as_raw_fd(), n.as_ptr(), u, g, libc::AT_SYMLINK_NOFOLLOW) } < 0 {
                return Err(format!("{name}: {}", errno()));
            }
            changed += 1;
        }
        return Ok(changed);
    }
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOCTTY | if is_dir(&st) { libc::O_DIRECTORY } else { 0 };
    let fd = unsafe { libc::openat(dir.as_raw_fd(), n.as_ptr(), flags) };
    if fd < 0 {
        // sockets and the like cannot be opened: fall back to the no-follow chown of the name
        if (u, g) != (st.st_uid, st.st_gid) && unsafe { libc::fchownat(dir.as_raw_fd(), n.as_ptr(), u, g, libc::AT_SYMLINK_NOFOLLOW) } == 0 {
            changed += 1;
        }
        return Ok(changed);
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let cur = fstat(&fd)?;
    let (u, g) = remap(cur.st_uid, cur.st_gid, from, to);
    if (u, g) != (cur.st_uid, cur.st_gid) {
        if unsafe { libc::fchown(fd.as_raw_fd(), u, g) } < 0 {
            return Err(format!("{name}: {}", errno()));
        }
        changed += 1;
        let mode = cur.st_mode & 0o7777;
        if mode & 0o7000 != 0 && unsafe { libc::fchmod(fd.as_raw_fd(), mode as libc::mode_t) } < 0 {
            return Err(format!("{name}: {}", errno()));
        }
    }
    if is_dir(&cur) {
        for child in list(&fd)? {
            changed += chown_tree_at(&fd, &child, from, to)?;
        }
    }
    Ok(changed)
}

/// (entries, bytes of regular files) of `name` in `dir`, symlinks not followed.
pub fn tally_at(dir: &OwnedFd, name: &str) -> (u64, u64) {
    let Ok(Some(st)) = stat_at(dir, name) else { return (0, 0) };
    let mut n = 1u64;
    let mut b = if st.st_mode & libc::S_IFMT == libc::S_IFREG { st.st_size as u64 } else { 0 };
    if is_dir(&st) {
        if let Ok(sub) = openat_dir(dir, name) {
            for c in list(&sub).unwrap_or_default() {
                let (x, y) = tally_at(&sub, &c);
                n += x;
                b += y;
            }
        }
    }
    (n, b)
}

/// Keep a raw descriptor number for `cmd::Run::keep_fd`.
pub fn raw(fd: &OwnedFd) -> RawFd {
    fd.as_raw_fd()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, MetadataExt};

    fn setup(tag: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let t = crate::testutil::tempdir(tag);
        let base = t.join("users");
        std::fs::create_dir_all(base.join("bob/sites/blog/sub")).unwrap();
        std::fs::write(base.join("bob/sites/blog/index.php"), "x").unwrap();
        std::fs::create_dir_all(t.join("etc/blog")).unwrap();
        std::fs::write(t.join("etc/blog/secret"), "s").unwrap();
        (t, base)
    }

    /// `sites` swapped for a symlink to another tree: the walk refuses it instead of following it.
    #[test]
    fn walk_refuses_a_swapped_component() {
        let (t, base) = setup("tsafe-walk");
        assert!(open_dir_under(&base, &base.join("bob/sites/blog")).is_ok());
        std::fs::rename(base.join("bob/sites"), base.join("bob/real-sites")).unwrap();
        symlink(t.join("etc"), base.join("bob/sites")).unwrap();
        let e = open_dir_under(&base, &base.join("bob/sites/blog")).unwrap_err();
        assert!(e.contains("not a folder"), "{e}");
        std::fs::remove_dir_all(t).unwrap();
    }

    /// A descriptor opened before the swap keeps pointing at the real folder: rename/remove act there only.
    #[test]
    fn operations_stay_on_the_opened_directory() {
        let (t, base) = setup("tsafe-ops");
        let sites = open_dir_under(&base, &base.join("bob/sites")).unwrap();
        // the tenant swaps `sites` after the walk
        std::fs::rename(base.join("bob/sites"), base.join("bob/real-sites")).unwrap();
        symlink(t.join("etc"), base.join("bob/sites")).unwrap();
        rename_at(&sites, "blog", &sites, ".blog.aside").unwrap();
        assert!(base.join("bob/real-sites/.blog.aside/index.php").exists());
        assert!(t.join("etc/blog/secret").exists(), "the target of the symlink was touched");
        // renaming onto an existing name is refused (no silent replace)
        std::fs::create_dir(base.join("bob/real-sites/blog")).unwrap();
        assert!(rename_at(&sites, ".blog.aside", &sites, "blog").is_err());
        remove_tree_at(&sites, ".blog.aside").unwrap();
        assert!(!base.join("bob/real-sites/.blog.aside").exists());
        assert!(t.join("etc/blog/secret").exists());
        // a symlink inside the tree is removed, not followed
        symlink(t.join("etc"), base.join("bob/real-sites/blog/link")).unwrap();
        remove_tree_at(&sites, "blog").unwrap();
        assert!(t.join("etc/blog/secret").exists());
        std::fs::remove_dir_all(t).unwrap();
    }

    #[test]
    fn tally_and_list() {
        let (t, base) = setup("tsafe-tally");
        symlink(t.join("etc"), base.join("bob/sites/blog/link")).unwrap();
        let sites = open_dir_under(&base, &base.join("bob/sites")).unwrap();
        let (n, b) = tally_at(&sites, "blog");
        assert_eq!((n, b), (4, 1)); // blog, sub, index.php, link (not followed)
        let mut l = list(&openat_dir(&sites, "blog").unwrap()).unwrap();
        l.sort();
        assert_eq!(l, vec!["index.php", "link", "sub"]);
        std::fs::remove_dir_all(t).unwrap();
    }

    /// chown as a normal user can only "change" to the same ids: check the walk itself and that symlinks are not
    /// followed (the target outside keeps its ids and is never opened).
    #[test]
    fn chown_walk_does_not_follow_links() {
        let (t, base) = setup("tsafe-chown");
        symlink(t.join("etc/blog/secret"), base.join("bob/sites/blog/link")).unwrap();
        let me = std::fs::metadata(&base).unwrap();
        let ids = (me.uid(), me.gid());
        let sites = open_dir_under(&base, &base.join("bob/sites")).unwrap();
        // from a pair that matches nothing: nothing changes, but the whole tree is walked without error
        assert_eq!(chown_tree_at(&sites, "blog", (u32::MAX - 1, u32::MAX - 1), ids).unwrap(), 0);
        assert_eq!(remap(5, 6, (5, 6), (7, 8)), (7, 8));
        assert_eq!(remap(5, 9, (5, 6), (7, 8)), (7, 9));
        std::fs::remove_dir_all(t).unwrap();
    }

    /// The full-backup archiver (`fullbackup::tar_create`) enters tenant folders as `tar -C /proc/self/fd/N`: a
    /// `sites` swapped for a symlink after the folder was opened changes nothing in the archive.
    #[tokio::test]
    async fn tar_through_a_kept_descriptor_ignores_a_later_swap() {
        let (t, base) = setup("tsafe-tar");
        let fd = open_dir_under(&base, &base.join("bob/sites/blog")).unwrap();
        std::fs::rename(base.join("bob/sites"), base.join("bob/real-sites")).unwrap();
        std::os::unix::fs::symlink(t.join("etc"), base.join("bob/sites")).unwrap();
        let out = crate::cmd::cmd("tar").arg("-C").arg(proc_path(&fd)).args(["-c", "-f", "-", "."]).keep_fd(raw(&fd)).output().await.unwrap();
        assert!(out.ok(), "{}", out.stderr);
        let list = std::process::Command::new("tar").args(["-t", "-f", "-"]).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).spawn().unwrap();
        use std::io::Write;
        let mut list = list;
        list.stdin.take().unwrap().write_all(out.stdout.as_bytes()).unwrap();
        let names = String::from_utf8(list.wait_with_output().unwrap().stdout).unwrap();
        assert!(names.contains("./index.php"), "{names}");
        assert!(!names.contains("secret"), "the symlink target was archived: {names}");
        std::fs::remove_dir_all(t).unwrap();
    }

    #[test]
    fn names_and_paths() {
        assert!(cname("..").is_err() && cname("a/b").is_err() && cname("").is_err());
        assert!(is_tenant_path(Path::new("/var/www/users/bob/sites/x")));
        assert!(!is_tenant_path(Path::new("/var/www/users")));
        assert!(!is_tenant_path(Path::new("/etc/x")));
        assert!(open_dir(Path::new("/etc")).is_err());
    }

    #[test]
    fn mkdir_sets_mode() {
        let (t, base) = setup("tsafe-mkdir");
        let sites = open_dir_under(&base, &base.join("bob/sites")).unwrap();
        let me = std::fs::metadata(&base).unwrap();
        mkdir_at(&sites, "new", 0o750, me.uid(), me.gid()).unwrap();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(base.join("bob/sites/new")).unwrap().permissions().mode() & 0o7777, 0o750);
        assert!(mkdir_at(&sites, "new", 0o750, me.uid(), me.gid()).is_err());
        std::fs::remove_dir_all(t).unwrap();
    }
}
