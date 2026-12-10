//! A login shell as a user on a fresh PTY; the master side is handed to the API (SCM_RIGHTS), which bridges it
//! to the browser's xterm.js and resizes it with TIOCSWINSZ.
use crate::sys::{self, R};
use serde_json::{json, Value};
use std::ffi::CString;
use std::os::fd::{FromRawFd, OwnedFd};
use std::path::Path;

fn usable_shell(p: &Path) -> bool {
    let s = p.to_string_lossy();
    !s.is_empty() && !s.ends_with("nologin") && !s.ends_with("/false") && sys::which(p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default().as_str()).is_some()
}

/// Where the shell starts: `cwd` (relative, already checked by `Op::check`) under the user's home, under / for root.
pub fn start_dir(home: &Path, uid: u32, cwd: Option<&str>) -> Option<std::path::PathBuf> {
    let rel = cockpit_proto::validate::clean_rel(cwd?);
    if rel.is_empty() || rel.split('/').any(|p| p == "..") {
        return None;
    }
    Some(if uid == 0 { Path::new("/").join(rel) } else { home.join(rel) })
}

pub fn open(user: &str, cols: u16, rows: u16, allow_root: bool, cwd: Option<&str>) -> R<(Value, OwnedFd)> {
    let u = if user == "root" {
        if !allow_root {
            return Err("The root terminal is switched off on this server (allow_root_terminal = false).".into());
        }
        sys::user("root").ok_or("root does not exist?")?
    } else {
        sys::tenant(user)?
    };
    let shell = if usable_shell(&u.shell) { u.shell.clone() } else if Path::new("/bin/bash").exists() { "/bin/bash".into() } else { "/bin/sh".into() };
    let base = shell.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "sh".into());
    let path = if u.uid == 0 { crate::cmd::PATH } else { "/usr/local/bin:/usr/bin:/bin" };

    // everything the child needs is built before fork (no allocation after it)
    let c = |s: &str| CString::new(s).map_err(|_| "Invalid user data.".to_string());
    let shell_c = c(&shell.to_string_lossy())?;
    let argv0 = c(&format!("-{base}"))?;
    let home_c = c(&u.home.to_string_lossy())?;
    let root_c = c("/")?;
    let start_c = match start_dir(&u.home, u.uid, cwd) {
        Some(d) => Some(c(&d.to_string_lossy())?),
        None => None,
    };
    let env: Vec<CString> = [
        "TERM=xterm-256color".to_string(),
        "COLORTERM=truecolor".to_string(),
        format!("HOME={}", u.home.display()),
        format!("USER={}", u.name),
        format!("LOGNAME={}", u.name),
        format!("SHELL={}", shell.display()),
        format!("PATH={path}"),
        "LANG=C.UTF-8".to_string(),
    ]
    .iter()
    .map(|s| c(s))
    .collect::<R<_>>()?;
    let argv: [*const libc::c_char; 2] = [argv0.as_ptr(), std::ptr::null()];
    let mut envp: Vec<*const libc::c_char> = env.iter().map(|e| e.as_ptr()).collect();
    envp.push(std::ptr::null());
    let groups = sys::groups_of(&u.name, u.gid);

    let ws = libc::winsize { ws_row: rows, ws_col: cols, ws_xpixel: 0, ws_ypixel: 0 };
    let (mut master, mut slave) = (-1, -1);
    if unsafe { libc::openpty(&mut master, &mut slave, std::ptr::null_mut(), std::ptr::null(), &ws) } != 0 {
        return Err(format!("openpty: {}", std::io::Error::last_os_error()));
    }
    unsafe {
        libc::fcntl(master, libc::F_SETFD, libc::FD_CLOEXEC);
    }
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        unsafe {
            libc::close(master);
            libc::close(slave);
        }
        return Err(format!("fork: {}", std::io::Error::last_os_error()));
    }
    if pid == 0 {
        // child: async-signal-safe calls only
        unsafe {
            libc::setsid();
            libc::ioctl(slave, libc::TIOCSCTTY as _, 0);
            libc::dup2(slave, 0);
            libc::dup2(slave, 1);
            libc::dup2(slave, 2);
            if slave > 2 {
                libc::close(slave);
            }
            libc::close(master);
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            libc::sigprocmask(libc::SIG_SETMASK, &set, std::ptr::null_mut());
            if u.uid != 0 && (libc::setgroups(groups.len(), groups.as_ptr()) != 0 || libc::setgid(u.gid) != 0 || libc::setuid(u.uid) != 0) {
                libc::_exit(126);
            }
            // security review X2: a tenant's shell never gains privileges (setuid binaries, file capabilities)
            if u.uid != 0 && libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                libc::_exit(126);
            }
            if libc::chdir(home_c.as_ptr()) != 0 {
                libc::chdir(root_c.as_ptr());
            }
            // the folder the file manager showed, entered as the user (after setuid): no access = stay home
            if let Some(s) = &start_c {
                libc::chdir(s.as_ptr());
            }
            libc::execve(shell_c.as_ptr(), argv.as_ptr(), envp.as_ptr());
            libc::_exit(127);
        }
    }
    unsafe {
        libc::close(slave);
    }
    // reap the shell when it ends
    std::thread::spawn(move || {
        let mut status = 0;
        unsafe {
            libc::waitpid(pid, &mut status, 0);
        }
    });
    Ok((json!({ "pid": pid, "user": u.name, "shell": shell }), unsafe { OwnedFd::from_raw_fd(master) }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn start_folder() {
        let home = Path::new("/var/www/users/andi");
        assert_eq!(start_dir(home, 1001, Some("sites/shop/public_html")), Some(PathBuf::from("/var/www/users/andi/sites/shop/public_html")));
        assert_eq!(start_dir(home, 1001, Some("/sites//shop/./")), Some(PathBuf::from("/var/www/users/andi/sites/shop")));
        // root: from / (the file manager's server view)
        assert_eq!(start_dir(Path::new("/root"), 0, Some("etc/nginx")), Some(PathBuf::from("/etc/nginx")));
        assert_eq!(start_dir(home, 1001, None), None);
        assert_eq!(start_dir(home, 1001, Some("")), None);
        assert_eq!(start_dir(home, 1001, Some("/")), None);
        assert_eq!(start_dir(home, 1001, Some("sites/../../root")), None);
    }
}
