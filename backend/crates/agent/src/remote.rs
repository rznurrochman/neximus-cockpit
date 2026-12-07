//! Off-site copies: one interface over S3-compatible storage, SFTP (system `sftp`, key auth, pinned host key) and a
//! local folder (disaster recovery). Remote layout: `<prefix>/<hostname>/<set>/<file>`; `index.json` last.
use crate::cmd::cmd;
use crate::s3::S3;
use crate::sys::R;
use cockpit_proto::fullbackup::{Dest, DestSpec, SSH_DIR};
use std::path::{Path, PathBuf};

pub enum Remote {
    S3 { s3: S3, prefix: String },
    Sftp { host: String, port: u16, user: String, base: String, known_hosts: PathBuf },
    Dir { base: PathBuf },
}

/// SSH_DIR (COCKPIT_BACKUP_SSH_DIR overrides it for tests/development only).
pub fn ssh_dir() -> PathBuf {
    std::env::var_os("COCKPIT_BACKUP_SSH_DIR").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(SSH_DIR))
}

pub fn ssh_key() -> PathBuf {
    ssh_dir().join("id_ed25519")
}

fn join(a: &str, b: &str) -> String {
    let a = a.trim_end_matches('/');
    if a.is_empty() {
        b.trim_start_matches('/').to_string()
    } else {
        format!("{a}/{}", b.trim_start_matches('/'))
    }
}

/// Make the SSH key pair once (ed25519, no passphrase, 0600).
pub async fn ensure_ssh_key() -> R<String> {
    let dir = ssh_dir();
    crate::fsx::ensure_dir(&dir, 0o700, None).map_err(|e| format!("{}: {e}", dir.display()))?;
    let key = ssh_key();
    if !key.exists() {
        let host = crate::sys::hostname();
        cmd("ssh-keygen").args(["-q", "-t", "ed25519", "-N", "", "-C"]).arg(format!("cockpit-backup@{host}")).arg("-f").arg(&key).ok().await?;
    }
    let pubkey = std::fs::read_to_string(key.with_extension("pub")).map_err(|e| format!("SSH public key: {e}"))?;
    Ok(pubkey.trim().to_string())
}

/// SHA256 fingerprint(s) of a known_hosts file.
async fn fingerprint(file: &Path) -> R<String> {
    let out = cmd("ssh-keygen").arg("-lf").arg(file).ok().await?;
    // prefer ed25519
    let line = out.lines().find(|l| l.contains("ED25519")).or_else(|| out.lines().next()).unwrap_or("");
    line.split_whitespace().nth(1).map(str::to_string).ok_or_else(|| "Could not read the server's host key.".to_string())
}

impl Remote {
    /// Build the client; SFTP pins the host key (first contact) or checks the pinned one.
    pub async fn open(dest: &Dest) -> R<(Remote, Option<String>)> {
        dest.check()?;
        match &dest.spec {
            DestSpec::S3 { endpoint, region, bucket, prefix, access_key, secret_key, path_style } => {
                let s3 = S3::new(endpoint, region, bucket, access_key, secret_key, *path_style)?;
                Ok((Remote::S3 { s3, prefix: prefix.trim_matches('/').to_string() }, None))
            }
            DestSpec::Sftp { host, port, user, path } => {
                ensure_ssh_key().await?;
                let kh = ssh_dir().join(format!("known_hosts-{}", dest.id.max(0)));
                let mut fp = None;
                if !kh.exists() || dest.host_key_fp.is_none() {
                    let o = cmd("ssh-keyscan").args(["-T", "15", "-p"]).arg(port.to_string()).arg(host).output().await?;
                    let keys: String = o.stdout.lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty()).map(|l| format!("{l}\n")).collect();
                    if keys.is_empty() {
                        return Err(format!("{host}:{port} did not answer with an SSH host key."));
                    }
                    let tmp = kh.with_extension("new");
                    crate::fsx::write_atomic(&tmp, keys.as_bytes(), 0o600, None).map_err(|e| e.to_string())?;
                    let got = fingerprint(&tmp).await?;
                    if let Some(want) = &dest.host_key_fp {
                        if !keys_contain(&tmp, want).await {
                            let _ = std::fs::remove_file(&tmp);
                            return Err(format!("The SSH host key of {host} changed (pinned {want}, now {got}). Remove and add the destination again only if you trust the new key."));
                        }
                    }
                    std::fs::rename(&tmp, &kh).map_err(|e| e.to_string())?;
                    fp = Some(got);
                } else if let Some(want) = &dest.host_key_fp {
                    if !keys_contain(&kh, want).await {
                        return Err(format!("The pinned host key of {host} does not match {want}."));
                    }
                }
                Ok((Remote::Sftp { host: host.clone(), port: *port, user: user.clone(), base: path.trim_end_matches('/').to_string(), known_hosts: kh }, fp))
            }
            DestSpec::Dir { path } => Ok((Remote::Dir { base: PathBuf::from(path) }, None)),
        }
    }

    pub fn label(&self) -> String {
        match self {
            Remote::S3 { s3, prefix } => format!("s3://{}/{}", s3.bucket, prefix),
            Remote::Sftp { host, user, base, .. } => format!("sftp://{user}@{host}/{base}"),
            Remote::Dir { base } => base.display().to_string(),
        }
    }

    fn sftp_target(&self) -> (String, Vec<String>) {
        match self {
            Remote::Sftp { host, port, user, known_hosts, .. } => (
                format!("{user}@{host}"),
                vec![
                    "-q".into(),
                    "-P".into(),
                    port.to_string(),
                    "-i".into(),
                    ssh_key().display().to_string(),
                    "-o".into(),
                    "BatchMode=yes".into(),
                    "-o".into(),
                    "StrictHostKeyChecking=yes".into(),
                    "-o".into(),
                    format!("UserKnownHostsFile={}", known_hosts.display()),
                    "-o".into(),
                    "ConnectTimeout=20".into(),
                    "-o".into(),
                    "ServerAliveInterval=30".into(),
                ],
            ),
            _ => (String::new(), vec![]),
        }
    }

    /// Run an sftp batch (each line already validated: no spaces/quotes in paths).
    async fn sftp_batch(&self, lines: &[String], timeout: u64) -> R<String> {
        let (target, opts) = self.sftp_target();
        let o = cmd("sftp").args(&opts).arg("-b").arg("-").arg(&target).stdin(lines.join("\n") + "\n").timeout(timeout).output().await?;
        if !o.ok() {
            return Err(format!("SFTP: {}", o.message()));
        }
        Ok(o.stdout)
    }

    /// `<base>/<rel>` remote path / key.
    pub fn path(&self, rel: &str) -> String {
        match self {
            Remote::S3 { prefix, .. } => join(prefix, rel),
            Remote::Sftp { base, .. } => join(base, rel),
            Remote::Dir { base } => base.join(rel).display().to_string(),
        }
    }

    pub async fn put_file(&self, rel: &str, local: &Path) -> R<u64> {
        let size = std::fs::metadata(local).map_err(|e| e.to_string())?.len();
        match self {
            Remote::S3 { s3, .. } => s3.put_file(&self.path(rel), local).await,
            Remote::Sftp { .. } => {
                check_sftp_path(rel)?;
                let full = self.path(rel);
                let mut lines = mkdirs(&full);
                lines.push(format!("put {} {full}.part", local.display()));
                lines.push(format!("-rm {full}"));
                lines.push(format!("rename {full}.part {full}"));
                self.sftp_batch(&lines, 6 * 3600).await?;
                Ok(size)
            }
            Remote::Dir { .. } => {
                let dst = PathBuf::from(self.path(rel));
                if let Some(p) = dst.parent() {
                    std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
                }
                tokio::fs::copy(local, &dst).await.map_err(|e| format!("{}: {e}", dst.display()))
            }
        }
    }

    pub async fn put_bytes(&self, rel: &str, data: &[u8]) -> R<()> {
        match self {
            Remote::S3 { s3, .. } => s3.put_bytes(&self.path(rel), data.to_vec()).await,
            _ => {
                let tmp = std::env::temp_dir().join(format!("cockpit-put-{}", crate::fullbackup::token(8)));
                crate::fsx::write_atomic(&tmp, data, 0o600, None).map_err(|e| e.to_string())?;
                let r = self.put_file(rel, &tmp).await;
                let _ = std::fs::remove_file(&tmp);
                r.map(|_| ())
            }
        }
    }

    pub async fn get_file(&self, rel: &str, local: &Path) -> R<u64> {
        match self {
            Remote::S3 { s3, .. } => s3.get_file(&self.path(rel), local).await,
            Remote::Sftp { .. } => {
                check_sftp_path(rel)?;
                self.sftp_batch(&[format!("get {} {}", self.path(rel), local.display())], 6 * 3600).await?;
                Ok(std::fs::metadata(local).map(|m| m.len()).unwrap_or(0))
            }
            Remote::Dir { .. } => tokio::fs::copy(self.path(rel), local).await.map_err(|e| format!("{}: {e}", self.path(rel))),
        }
    }

    pub async fn get_bytes(&self, rel: &str) -> R<Vec<u8>> {
        match self {
            Remote::S3 { s3, .. } => s3.get_bytes(&self.path(rel)).await,
            _ => {
                let tmp = std::env::temp_dir().join(format!("cockpit-get-{}", crate::fullbackup::token(8)));
                let r = self.get_file(rel, &tmp).await;
                let data = std::fs::read(&tmp);
                let _ = std::fs::remove_file(&tmp);
                r?;
                data.map_err(|e| e.to_string())
            }
        }
    }

    /// Every (relative path, size) under `rel/` (one level of set folders deep is enough for SFTP).
    pub async fn list(&self, rel: &str) -> R<Vec<(String, u64)>> {
        match self {
            Remote::S3 { s3, prefix } => {
                let p = format!("{}/", join(prefix, rel));
                let base = format!("{}/", prefix.trim_end_matches('/'));
                Ok(s3.list(&p).await?.into_iter().map(|(k, s)| (if prefix.is_empty() { k } else { k.strip_prefix(&base).unwrap_or(&k).to_string() }, s)).collect())
            }
            Remote::Sftp { .. } => {
                check_sftp_path(rel)?;
                let top = self.path(rel);
                // sets, then the files of each set
                let out = match self.sftp_batch(&[format!("ls -1 {top}")], 300).await {
                    Ok(o) => o,
                    Err(e) if e.contains("No such file") || e.contains("not found") => return Ok(vec![]),
                    Err(e) => return Err(e),
                };
                let sets: Vec<String> = out.lines().map(|l| l.trim().rsplit('/').next().unwrap_or("").to_string()).filter(|n| cockpit_proto::fullbackup::check_set_id(n).is_ok()).collect();
                let mut res = Vec::new();
                for chunk in sets.chunks(50) {
                    let lines: Vec<String> = chunk.iter().map(|s| format!("-ls -ln {top}/{s}")).collect();
                    let out = self.sftp_batch(&lines, 600).await?;
                    let mut current: Option<String> = None;
                    for l in out.lines() {
                        if let Some(cmdline) = l.strip_prefix("sftp> ") {
                            current = cmdline.split_whitespace().last().map(|p| p.rsplit('/').next().unwrap_or("").to_string());
                            continue;
                        }
                        let f: Vec<&str> = l.split_whitespace().collect();
                        if f.len() >= 9 && f[0].starts_with('-') {
                            let name = f[8..].join(" ");
                            let name = name.rsplit('/').next().unwrap_or(&name).to_string();
                            if let Some(set) = &current {
                                res.push((format!("{}/{set}/{name}", rel.trim_end_matches('/')), f[4].parse().unwrap_or(0)));
                            }
                        }
                    }
                }
                Ok(res)
            }
            Remote::Dir { base } => {
                let mut res = Vec::new();
                let top = base.join(rel);
                let Ok(rd) = std::fs::read_dir(&top) else { return Ok(res) };
                for set in rd.flatten() {
                    let sname = set.file_name().to_string_lossy().into_owned();
                    if let Ok(files) = std::fs::read_dir(set.path()) {
                        for f in files.flatten() {
                            if let Ok(m) = f.metadata() {
                                if m.is_file() {
                                    res.push((format!("{}/{sname}/{}", rel.trim_end_matches('/'), f.file_name().to_string_lossy()), m.len()));
                                }
                            }
                        }
                    }
                }
                Ok(res)
            }
        }
    }

    /// Folders at the top of the destination (one per server hostname).
    pub async fn top_dirs(&self) -> R<Vec<String>> {
        let mut out: Vec<String> = match self {
            Remote::S3 { s3, prefix } => {
                let p = if prefix.is_empty() { String::new() } else { format!("{prefix}/") };
                s3.list(&p).await?.into_iter().filter_map(|(k, _)| k.strip_prefix(&p).and_then(|r| r.split_once('/')).map(|(h, _)| h.to_string())).collect()
            }
            Remote::Sftp { base, .. } => match self.sftp_batch(&[format!("ls -1 {base}")], 300).await {
                Ok(o) => o.lines().map(|l| l.trim().rsplit('/').next().unwrap_or("").to_string()).collect(),
                Err(e) if e.contains("No such file") || e.contains("not found") => vec![],
                Err(e) => return Err(e),
            },
            Remote::Dir { base } => std::fs::read_dir(base).map(|rd| rd.flatten().filter(|e| e.path().is_dir()).map(|e| e.file_name().to_string_lossy().into_owned()).collect()).unwrap_or_default(),
        };
        out.retain(|h| !h.is_empty() && !h.starts_with('.') && cockpit_proto::fullbackup::check_remote_path(h, false).is_ok());
        out.sort();
        out.dedup();
        Ok(out)
    }

    /// Delete files (relative paths) and, for SFTP and folders, the emptied set folders.
    pub async fn delete(&self, rels: &[String], dirs: &[String]) -> R<()> {
        match self {
            Remote::S3 { s3, .. } => {
                for r in rels {
                    s3.delete(&self.path(r)).await?;
                }
                Ok(())
            }
            Remote::Sftp { .. } => {
                let mut lines = Vec::new();
                for r in rels {
                    check_sftp_path(r)?;
                    lines.push(format!("-rm {}", self.path(r)));
                }
                for d in dirs {
                    check_sftp_path(d)?;
                    lines.push(format!("-rmdir {}", self.path(d)));
                }
                for chunk in lines.chunks(200) {
                    self.sftp_batch(chunk, 600).await?;
                }
                Ok(())
            }
            Remote::Dir { .. } => {
                for r in rels {
                    let _ = std::fs::remove_file(self.path(r));
                }
                for d in dirs {
                    let _ = std::fs::remove_dir(self.path(d));
                }
                Ok(())
            }
        }
    }
}

async fn keys_contain(file: &Path, fp: &str) -> bool {
    match cmd("ssh-keygen").arg("-lf").arg(file).ok().await {
        Ok(out) => out.lines().any(|l| l.split_whitespace().nth(1) == Some(fp)),
        Err(_) => false,
    }
}

/// `-mkdir a`, `-mkdir a/b`... for the parents of a remote file path.
fn mkdirs(full: &str) -> Vec<String> {
    let mut out = Vec::new();
    let parts: Vec<&str> = full.split('/').collect();
    let absolute = full.starts_with('/');
    let mut acc = String::new();
    for (i, p) in parts.iter().enumerate().take(parts.len().saturating_sub(1)) {
        if p.is_empty() {
            continue;
        }
        if !acc.is_empty() || (absolute && i > 0) {
            acc.push('/');
        }
        acc.push_str(p);
        if *p != "~" {
            out.push(format!("-mkdir {acc}"));
        }
    }
    out
}

fn check_sftp_path(rel: &str) -> R<()> {
    cockpit_proto::fullbackup::check_remote_path(rel, false).map_err(|e| format!("SFTP path {rel}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Opt-in: COCKPIT_TEST_S3="http://127.0.0.1:PORT bucket access secret" against a throwaway S3 server.
    #[tokio::test]
    #[ignore]
    async fn live_s3() {
        let Ok(v) = std::env::var("COCKPIT_TEST_S3") else { return };
        let f: Vec<&str> = v.split_whitespace().collect();
        let dest = Dest { id: 1, spec: DestSpec::S3 { endpoint: f[0].into(), region: "us-east-1".into(), bucket: f[1].into(), prefix: "cockpit/test".into(), access_key: f[2].into(), secret_key: f[3].into(), path_style: true }, host_key_fp: None };
        crate::s3::S3::new(f[0], "us-east-1", f[1], f[2], f[3], true).unwrap().create_bucket().await.unwrap();
        live_round_trip(&dest).await;
    }

    /// Opt-in: COCKPIT_TEST_SFTP="host port user path" (key in COCKPIT_BACKUP_SSH_DIR authorized there).
    #[tokio::test]
    #[ignore]
    async fn live_sftp() {
        let Ok(v) = std::env::var("COCKPIT_TEST_SFTP") else { return };
        let f: Vec<&str> = v.split_whitespace().collect();
        let dest = Dest { id: 7, spec: DestSpec::Sftp { host: f[0].into(), port: f[1].parse().unwrap(), user: f[2].into(), path: f[3].into() }, host_key_fp: None };
        let (_, fp) = Remote::open(&dest).await.unwrap();
        let fp = fp.expect("first contact pins the host key");
        // pinned: a matching fingerprint opens, a different one is refused
        let pinned = Dest { host_key_fp: Some(fp.clone()), ..dest.clone() };
        assert!(Remote::open(&pinned).await.is_ok());
        let wrong = Dest { host_key_fp: Some("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into()), ..dest.clone() };
        assert!(Remote::open(&wrong).await.is_err());
        live_round_trip(&pinned).await;
    }

    async fn live_round_trip(dest: &Dest) {
        let (r, _) = Remote::open(dest).await.unwrap();
        let dir = crate::testutil::tempdir("live-remote");
        // > one S3 part: multipart upload
        let big = dir.join("big.bin");
        {
            use std::io::Write;
            let mut f = std::fs::File::create(&big).unwrap();
            let chunk: Vec<u8> = (0..1024 * 1024).map(|i| (i % 251) as u8).collect();
            for _ in 0..70 {
                f.write_all(&chunk).unwrap();
            }
        }
        let rel = "hosttest/20261205-020000/volume-big.tar.zst";
        assert_eq!(r.put_file(rel, &big).await.unwrap(), 70 * 1024 * 1024);
        r.put_bytes("hosttest/20261205-020000/index.json", b"{}").await.unwrap();
        let list = r.list("hosttest").await.unwrap();
        assert!(list.iter().any(|(p, s)| p == rel && *s == 70 * 1024 * 1024), "{list:?}");
        let back = dir.join("back.bin");
        r.get_file(rel, &back).await.unwrap();
        assert_eq!(crate::fullbackup::tests_sha(&back), crate::fullbackup::tests_sha(&big));
        assert_eq!(r.get_bytes("hosttest/20261205-020000/index.json").await.unwrap(), b"{}");
        r.delete(&[rel.to_string(), "hosttest/20261205-020000/index.json".to_string()], &["hosttest/20261205-020000".to_string()]).await.unwrap();
        assert!(r.list("hosttest").await.unwrap().is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn paths() {
        assert_eq!(join("", "/a/b"), "a/b");
        assert_eq!(join("p/", "a"), "p/a");
        assert_eq!(mkdirs("backups/h/20261205-020000/site-a.tar.zst"), vec!["-mkdir backups", "-mkdir backups/h", "-mkdir backups/h/20261205-020000"]);
        assert_eq!(mkdirs("/srv/b/x"), vec!["-mkdir /srv", "-mkdir /srv/b"]);
        assert!(check_sftp_path("a b").is_err());
        assert!(check_sftp_path("h/20261205-020000/x.tar.zst").is_ok());
    }
}
