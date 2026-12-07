//! Pure-FTPd virtual users (puredb): one line per account in pureftpd.passwd, compiled into pureftpd.pdb.
//! Passwords go through `pure-pw` (stdin); migrated crypt hashes and the enable flag are written directly.
//! Line: login:hash:uid:gid:gecos:home:ul_bw:dl_bw:ul_ratio:dl_ratio:max_conn:quota_files:quota_size:
//!       allowed_local_ips:denied_local_ips:allowed_client_ips:denied_client_ips:time
use crate::cmd::cmd;
use crate::fsx;
use crate::sys::{self, R};
use cockpit_proto::{paths, validate};
use serde_json::{json, Value};
use std::path::Path;
use tokio::sync::Mutex;

static LOCK: Mutex<()> = Mutex::const_new(());
const FIELDS: usize = 18;
const ALLOWED_CLIENT_IPS: usize = 15;
/// No real client has this address: an account restricted to it cannot log in.
const DISABLED_IP: &str = "127.0.0.255/32";

pub fn fields_of(line: &str) -> Vec<String> {
    let mut f: Vec<String> = line.split(':').map(String::from).collect();
    f.resize(FIELDS.max(f.len()), String::new());
    f
}

/// Replace (Some) or remove (None) the line of `login`, keeping every other line as it is.
pub fn edit(text: &str, login: &str, f: impl FnOnce(Option<Vec<String>>) -> Option<Vec<String>>) -> String {
    let mut out = Vec::new();
    let mut current = None;
    for line in text.lines() {
        if line.split(':').next() == Some(login) && current.is_none() {
            current = Some(fields_of(line));
            out.push(None);
        } else {
            out.push(Some(line.to_string()));
        }
    }
    let replaced = f(current.clone());
    let mut lines: Vec<String> = Vec::new();
    let mut placed = false;
    for l in out {
        match l {
            Some(l) => lines.push(l),
            None => {
                if let Some(r) = &replaced {
                    lines.push(r.join(":"));
                }
                placed = true;
            }
        }
    }
    if !placed {
        if let Some(r) = replaced {
            lines.push(r.join(":"));
        }
    }
    let mut s = lines.join("\n");
    if !s.is_empty() {
        s.push('\n');
    }
    s
}

pub fn exists(text: &str, login: &str) -> bool {
    text.lines().any(|l| l.split(':').next() == Some(login))
}

fn read_passwd() -> String {
    std::fs::read_to_string(paths::PUREFTPD_PASSWD).unwrap_or_default()
}

async fn write_and_mkdb(text: &str) -> R<()> {
    fsx::write_atomic(Path::new(paths::PUREFTPD_PASSWD), text.as_bytes(), 0o600, Some((0, 0))).map_err(|e| e.to_string())?;
    cmd("pure-pw").args(["mkdb", paths::PUREFTPD_PDB, "-f", paths::PUREFTPD_PASSWD]).ok().await?;
    Ok(())
}

pub async fn upsert(login: &str, owner: &str, dir: &str, password: Option<&str>, hash: Option<&str>) -> R<Value> {
    if owner == "root" {
        return Err("FTP accounts belong to a tenant.".into());
    }
    if sys::which("pure-pw").is_none() {
        return Err("Pure-FTPd is not installed (System → Packages).".into());
    }
    let u = sys::tenant(owner)?;
    let rel = validate::clean_rel(dir);
    crate::files::ensure_site_dir(owner, &rel, None).await?;
    let home = crate::files::resolve_in(Path::new(&paths::tenant_home(owner)), &rel, true)?;
    let home_s = home.to_string_lossy().into_owned();
    if home_s.contains(':') {
        return Err("FTP folders cannot contain \":\".".into());
    }
    let _g = LOCK.lock().await;
    let text = read_passwd();
    let present = exists(&text, login);
    if let Some(h) = hash {
        validate::crypt_hash(h)?;
        let new = edit(&text, login, |cur| {
            let mut f = cur.unwrap_or_else(|| fields_of(""));
            f[0] = login.to_string();
            f[1] = h.to_string();
            f[2] = u.uid.to_string();
            f[3] = u.gid.to_string();
            f[5] = format!("{home_s}/./");
            Some(f)
        });
        write_and_mkdb(&new).await?;
        return Ok(json!({ "login": login, "home": home_s }));
    }
    let uid = u.uid.to_string();
    let gid = u.gid.to_string();
    if !present {
        let pw = password.ok_or("A new FTP account needs a password.")?;
        cmd("pure-pw")
            .args(["useradd", login, "-u", &uid, "-g", &gid, "-d", &home_s, "-f", paths::PUREFTPD_PASSWD, "-m"])
            .stdin(format!("{pw}\n{pw}\n"))
            .ok()
            .await?;
    } else {
        cmd("pure-pw").args(["usermod", login, "-u", &uid, "-g", &gid, "-d", &home_s, "-f", paths::PUREFTPD_PASSWD, "-m"]).ok().await?;
        if let Some(pw) = password {
            cmd("pure-pw").args(["passwd", login, "-f", paths::PUREFTPD_PASSWD, "-m"]).stdin(format!("{pw}\n{pw}\n")).ok().await?;
        }
    }
    Ok(json!({ "login": login, "home": home_s }))
}

pub async fn delete(login: &str) -> R<Value> {
    let _g = LOCK.lock().await;
    let text = read_passwd();
    if exists(&text, login) {
        let new = edit(&text, login, |_| None);
        write_and_mkdb(&new).await?;
    }
    Ok(json!({ "deleted": login }))
}

pub async fn set_enabled(login: &str, enabled: bool) -> R<Value> {
    let _g = LOCK.lock().await;
    let text = read_passwd();
    if !exists(&text, login) {
        return Err(format!("The FTP account {login} does not exist."));
    }
    let new = edit(&text, login, |cur| {
        let mut f = cur.unwrap_or_default();
        f[ALLOWED_CLIENT_IPS] = if enabled { String::new() } else { DISABLED_IP.to_string() };
        Some(f)
    });
    write_and_mkdb(&new).await?;
    Ok(json!({ "login": login, "enabled": enabled }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINE: &str = "bob:$1$abc$xyz:1001:1001::/var/www/users/bob/./::::::::::::";

    #[test]
    fn line_edits() {
        let text = format!("alice:$1$a$b:1000:1000::/home/a/./::::::::::::\n{LINE}\n");
        assert!(exists(&text, "bob"));
        assert!(!exists(&text, "bo"));
        let disabled = edit(&text, "bob", |cur| {
            let mut f = cur.unwrap();
            f[ALLOWED_CLIENT_IPS] = DISABLED_IP.into();
            Some(f)
        });
        let bob = disabled.lines().nth(1).unwrap();
        assert_eq!(bob.split(':').count(), 18);
        assert_eq!(bob.split(':').nth(15), Some(DISABLED_IP));
        assert!(disabled.starts_with("alice:"));
        let removed = edit(&disabled, "bob", |_| None);
        assert_eq!(removed, "alice:$1$a$b:1000:1000::/home/a/./::::::::::::\n");
        let added = edit(&removed, "carol", |cur| {
            assert!(cur.is_none());
            let mut f = fields_of("");
            f[0] = "carol".into();
            f[1] = "$1$s$h".into();
            Some(f)
        });
        assert!(added.ends_with("carol:$1$s$h::::::::::::::::\n"));
        assert_eq!(fields_of(LINE)[5], "/var/www/users/bob/./");
    }
}
