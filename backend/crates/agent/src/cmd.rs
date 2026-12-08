//! Running programs: always an argument vector (never `sh -c` with input in it), a clean environment, optional
//! stdin (secrets go there, never on the command line), optional user switch, timeouts, streamed output.
use crate::log::Log;
use crate::sys::{UserInfo, R};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

pub const PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

pub struct Run {
    label: String,
    cmd: tokio::process::Command,
    stdin: Option<Vec<u8>>,
    stdin_file: Option<std::fs::File>,
    stdout_file: Option<std::fs::File>,
    timeout: Duration,
}

#[derive(Debug)]
pub struct Out {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl Out {
    pub fn ok(&self) -> bool {
        self.code == 0
    }
    /// stderr, or stdout when stderr is empty, trimmed for an error message
    pub fn message(&self) -> String {
        let t = if self.stderr.trim().is_empty() { &self.stdout } else { &self.stderr };
        let t = t.trim();
        if t.len() > 4000 {
            format!("…{}", &t[t.len() - 4000..])
        } else {
            t.to_string()
        }
    }
}

pub fn cmd(prog: &str) -> Run {
    let mut c = tokio::process::Command::new(prog);
    c.env_clear().env("PATH", PATH).env("LANG", "C.UTF-8").env("LC_ALL", "C.UTF-8").env("HOME", "/root");
    c.kill_on_drop(true);
    Run { label: prog.to_string(), cmd: c, stdin: None, stdin_file: None, stdout_file: None, timeout: Duration::from_secs(120) }
}

impl Run {
    pub fn arg(mut self, a: impl AsRef<std::ffi::OsStr>) -> Self {
        self.cmd.arg(a);
        self
    }
    pub fn args<I, S>(mut self, a: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<std::ffi::OsStr>,
    {
        self.cmd.args(a);
        self
    }
    pub fn env(mut self, k: &str, v: &str) -> Self {
        self.cmd.env(k, v);
        self
    }
    pub fn stdin(mut self, data: impl Into<Vec<u8>>) -> Self {
        self.stdin = Some(data.into());
        self
    }
    /// Feed an open file (opened by root) as stdin: the child never needs to open it itself.
    pub fn stdin_file(mut self, f: std::fs::File) -> Self {
        self.stdin_file = Some(f);
        self
    }
    /// Send stdout to an open file (opened by root, e.g. an archive written by a process running as a tenant);
    /// stderr is still streamed/collected.
    pub fn stdout_file(mut self, f: std::fs::File) -> Self {
        self.stdout_file = Some(f);
        self
    }
    /// Let the child inherit this descriptor (cleared FD_CLOEXEC in the child only), so it can use
    /// `/proc/self/fd/<fd>` (see `tsafe::proc_path`). The caller keeps the descriptor open until the run ends.
    pub fn keep_fd(mut self, fd: std::os::fd::RawFd) -> Self {
        // SAFETY: only async-signal-safe fcntl calls run between fork and exec
        unsafe {
            self.cmd.pre_exec(move || {
                let fl = libc::fcntl(fd, libc::F_GETFD);
                if fl < 0 || libc::fcntl(fd, libc::F_SETFD, fl & !libc::FD_CLOEXEC) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        self
    }
    /// PR_SET_NO_NEW_PRIVS in the child (security review X2): setuid/setgid bits and file capabilities of
    /// whatever it runs grant nothing (a tenant's cron job, a tenant command).
    pub fn no_new_privs(mut self) -> Self {
        // SAFETY: prctl is async-signal-safe
        unsafe {
            self.cmd.pre_exec(|| {
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        self
    }
    pub fn cwd(mut self, dir: impl AsRef<std::path::Path>) -> Self {
        self.cmd.current_dir(dir);
        self
    }
    pub fn timeout(mut self, secs: u64) -> Self {
        self.timeout = Duration::from_secs(secs);
        self
    }
    /// Run as this user (uid, gid; std drops supplementary groups when switching from root).
    pub fn run_as(mut self, u: &UserInfo) -> Self {
        if u.uid != 0 {
            self.cmd.uid(u.uid).gid(u.gid);
        }
        let home = u.home.to_string_lossy().into_owned();
        self.cmd.env("HOME", &home).env("USER", &u.name).env("LOGNAME", &u.name);
        if u.home.is_dir() {
            self.cmd.current_dir(&u.home);
        }
        self
    }

    fn spawn(&mut self) -> R<tokio::process::Child> {
        let input = match self.stdin_file.take() {
            Some(f) => Stdio::from(f),
            None if self.stdin.is_some() => Stdio::piped(),
            None => Stdio::null(),
        };
        self.cmd.stdin(input);
        let out = match self.stdout_file.take() {
            Some(f) => Stdio::from(f),
            None => Stdio::piped(),
        };
        self.cmd.stdout(out).stderr(Stdio::piped());
        self.cmd.spawn().map_err(|e| format!("Could not run {}: {e}", self.label))
    }

    async fn feed(&mut self, child: &mut tokio::process::Child) {
        if let (Some(data), Some(mut w)) = (self.stdin.take(), child.stdin.take()) {
            let _ = w.write_all(&data).await;
            let _ = w.shutdown().await;
        }
    }

    /// Run to the end; never fails on a non-zero exit (see `Out::ok`).
    pub async fn output(mut self) -> R<Out> {
        let mut child = self.spawn()?;
        self.feed(&mut child).await;
        let label = self.label.clone();
        match tokio::time::timeout(self.timeout, child.wait_with_output()).await {
            Ok(Ok(o)) => Ok(Out {
                code: o.status.code().unwrap_or(-1),
                stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
            }),
            Ok(Err(e)) => Err(format!("{label}: {e}")),
            Err(_) => Err(format!("{label} took too long and was stopped.")),
        }
    }

    /// Run; Err(message) on a non-zero exit, Ok(stdout) otherwise.
    pub async fn ok(self) -> R<String> {
        let label = self.label.clone();
        let o = self.output().await?;
        if o.ok() {
            Ok(o.stdout)
        } else {
            let m = o.message();
            Err(if m.is_empty() { format!("{label} failed (exit {}).", o.code) } else { m })
        }
    }

    /// Run with stdout and stderr lines going to `log`; the exit code.
    pub async fn stream(mut self, log: &Log) -> R<i32> {
        let mut child = self.spawn()?;
        self.feed(&mut child).await;
        let out = child.stdout.take();
        let err = child.stderr.take();
        let l1 = log.clone();
        let l2 = log.clone();
        let a = tokio::spawn(async move {
            if let Some(o) = out {
                let mut lines = BufReader::new(o).lines();
                while let Ok(Some(l)) = lines.next_line().await {
                    l1.line(l);
                }
            }
        });
        let b = tokio::spawn(async move {
            if let Some(o) = err {
                let mut lines = BufReader::new(o).lines();
                while let Ok(Some(l)) = lines.next_line().await {
                    l2.line(l);
                }
            }
        });
        let label = self.label.clone();
        let status = match tokio::time::timeout(self.timeout, child.wait()).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => return Err(format!("{label}: {e}")),
            Err(_) => {
                let _ = child.kill().await;
                return Err(format!("{label} took too long and was stopped."));
            }
        };
        let _ = a.await;
        let _ = b.await;
        Ok(status.code().unwrap_or(-1))
    }

    /// `stream`, failing on a non-zero exit.
    pub async fn stream_ok(self, log: &Log) -> R<()> {
        let label = self.label.clone();
        let code = self.stream(log).await?;
        if code == 0 {
            Ok(())
        } else {
            Err(format!("{label} failed (exit {code})."))
        }
    }
}

/// systemctl is-active --quiet
pub async fn is_active(unit: &str) -> bool {
    cmd("systemctl").args(["is-active", "--quiet", unit]).output().await.map(|o| o.ok()).unwrap_or(false)
}
