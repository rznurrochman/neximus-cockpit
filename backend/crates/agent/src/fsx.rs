//! Root-side file writes in system folders (/etc/nginx, /etc/php, /etc/cron.d...): atomic (temp + rename),
//! explicit mode and owner. Never used inside tenant folders (see `files` for those).
//! SELinux (RHEL): a rewritten file keeps the label of the one it replaces, a new folder gets the label the policy
//! gives its path (selinux.rs); both are no-ops elsewhere.
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// SELinux labels (agent/src/selinux.rs); `crate::fsx::selinux::relabel` and `crate::selinux::relabel` are the same.
pub(crate) use crate::selinux;

fn tmp_of(path: &Path) -> PathBuf {
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    // a leading dot: nginx/php/cron globs (*.conf, cron.d names without dots) never pick it up
    path.with_file_name(format!(".{name}.cockpit-tmp"))
}

pub fn write_atomic(path: &Path, content: &[u8], mode: u32, owner: Option<(u32, u32)>) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = tmp_of(path);
    let _ = std::fs::remove_file(&tmp);
    {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(mode).custom_flags(libc::O_NOFOLLOW).open(&tmp)?;
        f.write_all(content)?;
        f.set_permissions(std::fs::Permissions::from_mode(mode))?;
        if let Some((u, g)) = owner {
            std::os::unix::fs::fchown(&f, Some(u), Some(g))?;
        }
        selinux::copy_label(path, &f);
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)
}

pub fn write_str(path: &str, content: &str, mode: u32) -> Result<(), String> {
    write_atomic(Path::new(path), content.as_bytes(), mode, None).map_err(|e| format!("Could not write {path}: {e}"))
}

pub fn read_opt(path: &Path) -> Option<Vec<u8>> {
    std::fs::read(path).ok()
}

/// The outermost folder of `path` that does not exist yet (what create_dir_all will create first).
fn first_missing(path: &Path) -> Option<PathBuf> {
    let mut top = None;
    let mut p = Some(path);
    while let Some(x) = p {
        if std::fs::symlink_metadata(x).is_ok() {
            break;
        }
        top = Some(x.to_path_buf());
        p = x.parent();
    }
    top
}

/// Create a directory (and parents) and set its mode and owner. Folders it creates get the SELinux label of their
/// path (a new folder would otherwise take its parent's: /var/lib/neximus/acme must not stay var_lib_t).
pub fn ensure_dir(path: &Path, mode: u32, owner: Option<(u32, u32)>) -> std::io::Result<()> {
    let created = first_missing(path);
    std::fs::create_dir_all(path)?;
    if let Some(top) = &created {
        selinux::relabel_created(top);
    }
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(std::io::Error::other(format!("{} is a symbolic link", path.display())));
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    if let Some((u, g)) = owner {
        std::os::unix::fs::lchown(path, Some(u), Some(g))?;
    }
    Ok(())
}

pub fn remove_if_exists(path: &Path) -> std::io::Result<bool> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// The last `lines` lines of a file (reads at most the last 4 MB).
pub fn tail(path: &Path, lines: usize) -> std::io::Result<String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(path)?;
    let len = f.metadata()?.len();
    let start = len.saturating_sub(4 * 1024 * 1024);
    f.seek(SeekFrom::Start(start))?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf)?;
    let text = String::from_utf8_lossy(&buf);
    Ok(tail_text(&text, lines))
}

pub fn tail_text(text: &str, lines: usize) -> String {
    let all: Vec<&str> = text.lines().collect();
    let from = all.len().saturating_sub(lines);
    all[from..].join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_and_tail() {
        let dir = crate::testutil::tempdir("fsx");
        let p = dir.join("a.conf");
        write_atomic(&p, b"one\ntwo\nthree\n", 0o640, None).unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "one\ntwo\nthree\n");
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o640);
        assert_eq!(tail(&p, 2).unwrap(), "two\nthree");
        assert!(!dir.join(".a.conf.cockpit-tmp").exists());
        // replacing a file (the SELinux label copy is a no-op off RHEL)
        write_atomic(&p, b"new\n", 0o600, None).unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "new\n");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn first_missing_folder() {
        let dir = crate::testutil::tempdir("fsx-missing");
        assert_eq!(first_missing(&dir), None);
        assert_eq!(first_missing(&dir.join("a/b/c")), Some(dir.join("a")));
        ensure_dir(&dir.join("a/b/c"), 0o750, None).unwrap();
        assert_eq!(std::fs::metadata(dir.join("a/b/c")).unwrap().permissions().mode() & 0o777, 0o750);
        assert_eq!(first_missing(&dir.join("a/b/c")), None);
        assert_eq!(first_missing(&dir.join("a/b/d")), Some(dir.join("a/b/d")));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
