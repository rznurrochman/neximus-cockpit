//! Full server backup (docs/API.md "Full server backup"): one *set* per run in FULL_DIR/<id>/ (root only), one
//! archive per item + manifest.json; optional age-encrypted copies on S3/SFTP; GFS retention; browse, extract,
//! restore per item; verification. Everything heavy runs with `nice -n 19 ionice -c3`. Mail, web and database
//! services are never stopped or reloaded for a backup.
use crate::cmd::{cmd, PATH};
use crate::log::Log;
use crate::remote::Remote;
use crate::sys::{self, R};
use crate::{config, files, fsx};
use cockpit_proto::fullbackup::{
    self as fb, check_found_db_name, check_volume_name, gfs_keep, item_file, Dest, ExtractTo, Item, Manifest, RemoteFile, RemoteIndex, RestoreMode, RunSpec, SetStatus, TarEntry, FULL_DIR,
};
use cockpit_proto::{paths, DbEngine};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::AsyncReadExt;

static RUNNING: AtomicBool = AtomicBool::new(false);

const MARK_RUNNING: &str = ".running";

/// Images whose containers get a logical dump (their data volume is still archived, flagged inconsistent).
const PG_IMAGES: &[&str] = &["postgres", "postgis", "timescale", "pgvector", "supabase/postgres"];
const MY_IMAGES: &[&str] = &["mysql", "mariadb", "percona"];

/// Run inside the database container with its own environment (no secret on any command line).
const PG_DUMP_SH: &str = r#"export PGPASSWORD="${POSTGRES_PASSWORD:-}"; exec pg_dumpall -U "${POSTGRES_USER:-postgres}""#;
const PG_LOAD_SH: &str = r#"export PGPASSWORD="${POSTGRES_PASSWORD:-}"; exec psql -q -U "${POSTGRES_USER:-postgres}" -d postgres"#;
const MY_DUMP_SH: &str = r#"export MYSQL_PWD="${MARIADB_ROOT_PASSWORD:-${MYSQL_ROOT_PASSWORD:-}}"; D=$(command -v mariadb-dump || command -v mysqldump); exec "$D" -uroot --all-databases --single-transaction --quick --routines --events --triggers --hex-blob"#;
const MY_LOAD_SH: &str = r#"export MYSQL_PWD="${MARIADB_ROOT_PASSWORD:-${MYSQL_ROOT_PASSWORD:-}}"; C=$(command -v mariadb || command -v mysql); exec "$C" -uroot"#;

pub fn token(n: usize) -> String {
    let mut b = vec![0u8; n];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut b);
    }
    hex::encode(b)
}

/// SELinux is on here (RHEL family with a loaded policy).
fn selinux_on() -> bool {
    sys::platform().selinux_applicable() && Path::new("/sys/fs/selinux/enforce").exists()
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn set_dir(id: &str) -> R<PathBuf> {
    fb::check_set_id(id)?;
    Ok(Path::new(FULL_DIR).join(id))
}

fn root_owner() -> Option<(u32, u32)> {
    // tests and development run unprivileged
    (unsafe { libc::geteuid() } == 0).then_some((0, 0))
}

fn ensure_root_dir(p: &Path) -> R<()> {
    fsx::ensure_dir(p, 0o700, root_owner()).map_err(|e| format!("{}: {e}", p.display()))
}

fn base_dirs() -> R<()> {
    let gid = sys::user(paths::API_USER).map(|u| u.gid).unwrap_or(0);
    fsx::ensure_dir(Path::new(paths::BACKUP_DIR), 0o750, Some((0, gid))).map_err(|e| format!("{}: {e}", paths::BACKUP_DIR))?;
    ensure_root_dir(Path::new(FULL_DIR))
}

pub fn free_bytes(p: &Path) -> u64 {
    let Ok(c) = std::ffi::CString::new(p.as_os_str().as_encoded_bytes()) else { return 0 };
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut s) } != 0 {
        return 0;
    }
    s.f_bavail as u64 * s.f_frsize as u64
}

// ------------------------------------------------------------------ processes

fn proc(prog: &str) -> tokio::process::Command {
    let mut c = tokio::process::Command::new(prog);
    c.env_clear().env("PATH", PATH).env("LANG", "C.UTF-8").env("LC_ALL", "C.UTF-8").env("HOME", "/root").current_dir("/");
    c.kill_on_drop(true);
    c
}

/// `nice -n 19 ionice -c3 prog` (ionice when present).
fn low(prog: &str) -> tokio::process::Command {
    let mut c = proc("nice");
    c.args(["-n", "19"]);
    if sys::which("ionice").is_some() {
        c.args(["ionice", "-c3"]);
    }
    c.arg(prog);
    c
}

fn low_run(prog: &str) -> crate::cmd::Run {
    let mut r = cmd("nice").args(["-n", "19"]);
    if sys::which("ionice").is_some() {
        r = r.args(["ionice", "-c3"]);
    }
    r.arg(prog).cwd("/")
}

fn zstd_prog(level: u32, threads: u32) -> String {
    format!("zstd -q -T{threads} -{level}")
}

async fn read_limited<T: tokio::io::AsyncRead + Unpin>(r: Option<T>) -> String {
    let Some(mut r) = r else { return String::new() };
    let mut buf = Vec::new();
    let _ = (&mut r).take(64 * 1024).read_to_end(&mut buf).await;
    // drain the rest so the writer never blocks
    let mut sink = [0u8; 8192];
    while let Ok(n) = r.read(&mut sink).await {
        if n == 0 {
            break;
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

fn tail_msg(s: &str) -> String {
    let t = s.trim();
    let lines: Vec<&str> = t.lines().filter(|l| !l.trim().is_empty()).collect();
    let from = lines.len().saturating_sub(6);
    let m = lines[from..].join(" | ");
    if m.len() > 1500 {
        format!("…{}", &m[m.len() - 1500..])
    } else {
        m
    }
}

/// `a | b`: a's stdout into b's stdin. Errors carry the failing side's stderr.
async fn pipe(mut a: tokio::process::Command, mut b: tokio::process::Command, secs: u64) -> R<()> {
    a.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut ca = a.spawn().map_err(|e| format!("Could not start the producer: {e}"))?;
    let out: Stdio = ca.stdout.take().ok_or("no stdout")?.try_into().map_err(|e: std::io::Error| e.to_string())?;
    b.stdin(out).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut cb = b.spawn().map_err(|e| format!("Could not start the consumer: {e}"))?;
    let ea = tokio::spawn(read_limited(ca.stderr.take()));
    let eb = tokio::spawn(read_limited(cb.stderr.take()));
    let ob = tokio::spawn(read_limited(cb.stdout.take()));
    let waited = tokio::time::timeout(std::time::Duration::from_secs(secs), async {
        let sa = ca.wait().await;
        let sb = cb.wait().await;
        (sa, sb)
    })
    .await;
    let (sa, sb) = match waited {
        Ok(x) => x,
        Err(_) => {
            let _ = ca.kill().await;
            let _ = cb.kill().await;
            return Err("The operation took too long and was stopped.".into());
        }
    };
    let ea = ea.await.unwrap_or_default();
    let eb = eb.await.unwrap_or_default();
    let ob = ob.await.unwrap_or_default();
    let ca_ok = sa.map(|s| s.success()).unwrap_or(false);
    let cb_ok = sb.map(|s| s.success()).unwrap_or(false);
    if !ca_ok {
        return Err(tail_msg(if ea.trim().is_empty() { "the dump failed" } else { &ea }));
    }
    if !cb_ok {
        let m = if eb.trim().is_empty() { ob } else { eb };
        return Err(tail_msg(if m.trim().is_empty() { "the import failed" } else { &m }));
    }
    Ok(())
}

/// zstd from stdin to `out`.
fn zstd_to(out: &Path, level: u32, threads: u32) -> tokio::process::Command {
    let mut c = low("zstd");
    c.args(["-q", &format!("-T{threads}"), &format!("-{level}"), "-f", "-o"]).arg(out);
    c
}

fn unzstd(file: &Path) -> tokio::process::Command {
    let mut c = proc("zstd");
    c.args(["-q", "-d", "-c"]).arg(file);
    c
}

/// tar -c into a .tar.zst. `sources` are (dir for -C, member names). Exit 1 (files changed while read) is fine.
pub(crate) async fn tar_create(out: &Path, sources: &[(PathBuf, Vec<String>)], excludes: &[&str], anchored_excludes: &[String], level: u32, threads: u32, log: &Log) -> R<()> {
    let tmp = out.with_extension("part");
    let mut r = low_run("tar")
        .arg("-c")
        .arg(format!("--use-compress-program={}", zstd_prog(level, threads)))
        .arg("-f")
        .arg(&tmp)
        .args(["--warning=no-file-changed", "--warning=no-file-removed", "--warning=no-file-ignored", "--ignore-failed-read", "--sparse"])
        .timeout(12 * 3600);
    r = r.arg("--no-anchored");
    for e in excludes {
        r = r.arg(format!("--exclude={e}"));
    }
    r = r.arg("--anchored");
    for e in anchored_excludes {
        r = r.arg(format!("--exclude={e}"));
    }
    // tenant folders are entered through a descriptor walked without following symlinks (tsafe), so a tenant that
    // swaps `sites` for a symlink cannot make root archive another tree; GNU tar walks below it with openat/O_NOFOLLOW
    let mut held = Vec::new();
    for (dir, names) in sources {
        if crate::tsafe::is_tenant_path(dir) {
            let fd = crate::tsafe::open_dir(dir)?;
            r = r.arg("-C").arg(crate::tsafe::proc_path(&fd)).keep_fd(crate::tsafe::raw(&fd));
            held.push(fd);
        } else {
            r = r.arg("-C").arg(dir);
        }
        for n in names {
            r = r.arg(n);
        }
    }
    let code = r.stream(log).await?;
    drop(held);
    if code > 1 {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("tar failed (exit {code})."));
    }
    std::fs::rename(&tmp, out).map_err(|e| e.to_string())
}

fn sha256_file(p: &Path) -> R<String> {
    use sha2::{Digest, Sha256};
    let mut f = std::fs::File::open(p).map_err(|e| format!("{}: {e}", p.display()))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

pub(crate) async fn sha256_async(p: PathBuf) -> R<String> {
    tokio::task::spawn_blocking(move || sha256_file(&p)).await.map_err(|e| e.to_string())?
}

fn create_private(p: &Path) -> R<std::fs::File> {
    let _ = std::fs::remove_file(p);
    std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(p).map_err(|e| format!("{}: {e}", p.display()))
}

/// age (scrypt passphrase) encryption of a whole file.
pub fn encrypt_file(src: &Path, dst: &Path, passphrase: &str) -> R<()> {
    let mut input = std::fs::File::open(src).map_err(|e| format!("{}: {e}", src.display()))?;
    let out = create_private(dst)?;
    let enc = age::Encryptor::with_user_passphrase(age::secrecy::SecretString::from(passphrase.to_string()));
    let mut w = enc.wrap_output(std::io::BufWriter::new(out)).map_err(|e| e.to_string())?;
    std::io::copy(&mut input, &mut w).map_err(|e| e.to_string())?;
    let mut bw = w.finish().map_err(|e| e.to_string())?;
    bw.flush().map_err(|e| e.to_string())?;
    Ok(())
}

pub fn decrypt_file(src: &Path, dst: &Path, passphrase: &str) -> R<()> {
    let input = std::fs::File::open(src).map_err(|e| format!("{}: {e}", src.display()))?;
    let d = age::Decryptor::new_buffered(std::io::BufReader::new(input)).map_err(|e| format!("{}: {e}", src.display()))?;
    let id = age::scrypt::Identity::new(age::secrecy::SecretString::from(passphrase.to_string()));
    let mut r = d.decrypt(std::iter::once(&id as &dyn age::Identity)).map_err(|e| match e {
        age::DecryptError::DecryptionFailed | age::DecryptError::NoMatchingKeys => "Wrong encryption passphrase.".to_string(),
        other => format!("{}: {other}", src.display()),
    })?;
    let mut out = std::io::BufWriter::new(create_private(dst)?);
    std::io::copy(&mut r, &mut out).map_err(|e| format!("{}: {e}", src.display()))?;
    out.flush().map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
pub fn decrypt_bytes(data: &[u8], passphrase: &str) -> R<Vec<u8>> {
    let d = age::Decryptor::new_buffered(data).map_err(|e| e.to_string())?;
    let id = age::scrypt::Identity::new(age::secrecy::SecretString::from(passphrase.to_string()));
    let mut r = d.decrypt(std::iter::once(&id as &dyn age::Identity)).map_err(|_| "Wrong encryption passphrase.".to_string())?;
    let mut out = Vec::new();
    r.read_to_end(&mut out).map_err(|e| e.to_string())?;
    Ok(out)
}

/// SQLite online copy (consistent while in use).
async fn sqlite_copy(src: &Path, dst: &Path) -> R<()> {
    use sqlx::Connection;
    let _ = std::fs::remove_file(dst);
    let opts = sqlx::sqlite::SqliteConnectOptions::new().filename(src).read_only(true).busy_timeout(std::time::Duration::from_secs(30));
    let mut c = sqlx::sqlite::SqliteConnection::connect_with(&opts).await.map_err(|e| format!("{}: {e}", src.display()))?;
    sqlx::query("VACUUM INTO ?").bind(dst.display().to_string()).execute(&mut c).await.map_err(|e| format!("{}: {e}", src.display()))?;
    let _ = c.close().await;
    let _ = std::fs::set_permissions(dst, std::fs::Permissions::from_mode(0o600));
    Ok(())
}

// ------------------------------------------------------------------ docker helpers

#[derive(Debug, Clone)]
struct Container {
    name: String,
    image: String,
    running: bool,
    volumes: Vec<String>,
}

/// Kind of database a container image runs ("postgres" / "mysql").
pub fn db_image_kind(image: &str) -> Option<&'static str> {
    let img = image.to_ascii_lowercase();
    // "docker.io/library/postgres:16-alpine" → "postgres"; "bitnami/mariadb:11" → "mariadb"
    let no_tag = img.split('@').next().unwrap_or(&img);
    let no_tag = match no_tag.rsplit_once(':') {
        Some((a, b)) if !b.contains('/') => a,
        _ => no_tag,
    };
    let last = no_tag.rsplit('/').next().unwrap_or(no_tag);
    if PG_IMAGES.iter().any(|p| last.starts_with(p.rsplit('/').next().unwrap_or(p)) || no_tag == *p) || last.contains("postgres") {
        return Some("postgres");
    }
    if MY_IMAGES.iter().any(|p| last == *p || last.starts_with(&format!("{p}-")) || last.starts_with(&format!("{p}_"))) {
        return Some("mysql");
    }
    None
}

async fn docker_containers() -> R<Vec<Container>> {
    let ids = cmd("docker").args(["ps", "-a", "-q", "--no-trunc"]).ok().await?;
    let ids: Vec<&str> = ids.split_whitespace().collect();
    if ids.is_empty() {
        return Ok(vec![]);
    }
    let out = cmd("docker")
        .args(["inspect", "-f", "{{.Name}}|{{.Config.Image}}|{{.State.Running}}|{{range .Mounts}}{{if eq .Type \"volume\"}}{{.Name}},{{end}}{{end}}"])
        .args(&ids)
        .ok()
        .await?;
    Ok(out
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.splitn(4, '|').collect();
            if f.len() < 4 {
                return None;
            }
            Some(Container {
                name: f[0].trim_start_matches('/').to_string(),
                image: f[1].to_string(),
                running: f[2] == "true",
                volumes: f[3].split(',').filter(|v| !v.is_empty()).map(str::to_string).collect(),
            })
        })
        .collect())
}

pub(crate) async fn volume_mount(name: &str) -> R<PathBuf> {
    check_volume_name(name)?;
    let m = cmd("docker").args(["volume", "inspect", "-f", "{{.Mountpoint}}", name]).ok().await?;
    let p = PathBuf::from(m.trim());
    if !p.is_absolute() || !p.starts_with("/var/lib/docker") && !p.starts_with("/var/snap/docker") {
        // custom drivers / odd roots: still a real folder, but never "/"
        if p.components().count() < 3 {
            return Err(format!("Unexpected mount point for volume {name}: {}", p.display()));
        }
    }
    Ok(p)
}

// ------------------------------------------------------------------ mail helpers

/// DKIM key folder from rspamd's dkim_signing.conf (`path = "/www/server/dkim/$domain/default.private"`).
pub fn dkim_dir(conf: &str) -> Option<String> {
    for line in conf.lines() {
        let mut rest = line;
        // every `path = "..."` (top level) or `path: "..."` (inside a domain's selectors, as mailx.rs writes it)
        while let Some(i) = rest.find("path") {
            let before_ok = rest[..i].chars().last().is_none_or(|c| c.is_whitespace() || c == '{' || c == ';');
            let after = rest[i + 4..].trim_start();
            rest = &rest[i + 4..];
            if !before_ok || !(after.starts_with(':') || after.starts_with('=')) {
                continue;
            }
            let v = after[1..].trim_start();
            let Some(v) = v.strip_prefix('"').and_then(|v| v.split('"').next()) else { continue };
            let dir = match v.split_once('$') {
                Some((before, _)) => before.trim_end_matches('/').to_string(),
                // a per-domain key file: <dir>/<domain>/<selector>.private
                None => std::path::Path::new(v).parent().and_then(|p| p.parent()).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default(),
            };
            if dir.starts_with('/') && dir.len() > 1 {
                return Some(dir);
            }
        }
    }
    None
}

// ------------------------------------------------------------------ run

struct Ctx {
    dir: PathBuf,
    level: u32,
    threads: u32,
    items: Vec<Item>,
    log: Log,
}

impl Ctx {
    fn taken(&self) -> Vec<String> {
        self.items.iter().map(|i| i.file.clone()).collect()
    }

    async fn record(&mut self, kind: &str, name: &str, file: &str, consistent: bool, meta: Value, res: R<()>) {
        let path = self.dir.join(file);
        let mut item = Item { kind: kind.into(), name: name.into(), file: file.into(), size: 0, sha256: String::new(), ok: false, error: None, consistent, meta };
        match res {
            Ok(()) => match sha256_async(path.clone()).await {
                Ok(h) => {
                    item.sha256 = h;
                    item.size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                    let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
                    item.ok = true;
                    self.log.line(format!("  ✓ {file} ({})", human(item.size)));
                }
                Err(e) => item.error = Some(e),
            },
            Err(e) => {
                let _ = std::fs::remove_file(&path);
                self.log.line(format!("  ✗ {kind} {name}: {e}"));
                item.error = Some(e);
            }
        }
        self.items.push(item);
    }
}

pub fn human(n: u64) -> String {
    let units = ["B", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < units.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", units[u])
    }
}

/// Guard: one run at a time (the API also refuses a second one).
struct RunGuard;

impl Drop for RunGuard {
    fn drop(&mut self) {
        RUNNING.store(false, Ordering::SeqCst);
    }
}

pub async fn run(spec: &RunSpec, log: &Log) -> R<Value> {
    spec.check()?;
    if RUNNING.swap(true, Ordering::SeqCst) {
        return Err("A full backup is already running.".into());
    }
    let _guard = RunGuard;
    if sys::which("zstd").is_none() {
        return Err("zstd is not installed (System → Packages → Zstd).".into());
    }
    base_dirs()?;
    let dir = set_dir(&spec.id)?;
    if dir.exists() {
        return Err(format!("The set {} already exists.", spec.id));
    }
    let free = free_bytes(Path::new(FULL_DIR));
    if free < 1 << 30 {
        return Err(format!("Only {} free on the backup disk; at least 1 GB is needed.", human(free)));
    }
    ensure_root_dir(&dir)?;
    let _ = std::fs::write(dir.join(MARK_RUNNING), b"");
    let started = now();
    let mut cx = Ctx { dir: dir.clone(), level: spec.level, threads: spec.threads, items: vec![], log: log.clone() };
    log.line(format!("Full backup {} → {}", spec.id, dir.display()));

    if spec.scope.config {
        log.line("Server and panel configuration…");
        backup_config(&mut cx).await;
    }
    if spec.scope.databases {
        log.line("Databases…");
        backup_databases(&mut cx, spec).await;
    }
    if spec.scope.sites {
        log.line("Websites…");
        for s in &spec.sites {
            if spec.exclude.sites.contains(&s.name) {
                continue;
            }
            let path = PathBuf::from(paths::site_dir(&s.owner, &s.name));
            let file = item_file("site", &s.name, "tar.zst", &cx.taken());
            let res = if path.is_dir() {
                tar_create(&dir.join(&file), &[(path.clone(), vec![".".into()])], &[".cache"], &[], cx.level, cx.threads, log).await
            } else {
                Err(format!("{} is missing.", path.display()))
            };
            cx.record("site", &s.name, &file, true, json!({"owner": s.owner, "path": path}), res).await;
        }
    }
    if spec.scope.docker || spec.scope.volumes {
        if sys::which("docker").is_some() {
            log.line("Docker…");
            backup_docker(&mut cx, spec).await;
        } else {
            log.line("Docker is not installed: skipped.");
        }
    }
    if spec.scope.mail {
        log.line("Mail…");
        backup_mail(&mut cx).await;
    }
    let _ = std::fs::remove_dir_all(dir.join(".stage"));

    let items = std::mem::take(&mut cx.items);
    let total: u64 = items.iter().map(|i| i.size).sum();
    let status = Manifest::compute_status(&items);
    let manifest = Manifest {
        version: 1,
        id: spec.id.clone(),
        hostname: sys::hostname(),
        public_ipv4: spec.public_ipv4.clone(),
        cockpit_version: spec.cockpit_version.clone(),
        started_at: started,
        finished_at: Some(now()),
        status,
        items,
        total_size: total,
        encrypted: spec.passphrase.is_some(),
        platform: Some(fb::SetPlatform::of(sys::platform())),
    };
    write_manifest(&dir, &manifest)?;
    let _ = std::fs::remove_file(dir.join(MARK_RUNNING));
    let failed = manifest.items.iter().filter(|i| !i.ok).count();
    log.line(format!("Set {}: {} item(s), {} failed, {} in total.", spec.id, manifest.items.len(), failed, human(total)));

    // uploads
    let mut uploads = Vec::new();
    if status != SetStatus::Error {
        for d in &spec.destinations {
            uploads.push(upload(&dir, &manifest, d, spec.passphrase.as_deref(), log).await);
        }
    }

    // retention: locally, then on every destination the set reached
    let local_deleted = prune_local(&spec.local_retention, log);
    let mut remote_deleted = serde_json::Map::new();
    for (d, u) in spec.destinations.iter().zip(uploads.iter()) {
        if u["ok"] == true {
            match prune_remote(d, &spec.retention, log).await {
                Ok(ids) => {
                    remote_deleted.insert(d.id.to_string(), json!(ids));
                }
                Err(e) => log.line(format!("Retention on destination {}: {e}", d.id)),
            }
        }
    }
    clean_downloads();
    Ok(json!({
        "manifest": manifest,
        "uploads": uploads,
        "local_deleted": local_deleted,
        "remote_deleted": remote_deleted,
        "free_bytes": free_bytes(Path::new(FULL_DIR)),
    }))
}

fn write_manifest(dir: &Path, m: &Manifest) -> R<()> {
    let text = serde_json::to_vec_pretty(m).map_err(|e| e.to_string())?;
    fsx::write_atomic(&dir.join("manifest.json"), &text, 0o600, root_owner()).map_err(|e| e.to_string())
}

fn read_manifest(dir: &Path) -> Option<Manifest> {
    serde_json::from_slice(&std::fs::read(dir.join("manifest.json")).ok()?).ok()
}

async fn backup_config(cx: &mut Ctx) {
    let stage = cx.dir.join(".stage").join(fb::CONFIG_EXTRA);
    let res: R<()> = async {
        fsx::ensure_dir(&stage, 0o700, root_owner()).map_err(|e| e.to_string())?;
        let db = Path::new(paths::STATE_DIR).join("cockpit.db");
        if db.exists() {
            sqlite_copy(&db, &stage.join("cockpit.db")).await?;
        }
        let wm = Path::new("/var/lib/neximus-webmail/webmail.db");
        if wm.exists() {
            if let Err(e) = sqlite_copy(wm, &stage.join("webmail.db")).await {
                cx.log.line(format!("  webmail.db: {e}"));
            }
        }
        // package lists (Debian: dpkg selections + apt manual list; RHEL: rpm + dnf user-installed; Arch: pacman
        // explicit + foreign) and, on RHEL with SELinux, the local SELinux customizations
        for r in fb::config_records(sys::platform(), selinux_on()) {
            if let Ok(o) = cmd(r.argv[0]).args(&r.argv[1..]).output().await {
                let _ = std::fs::write(stage.join(r.file), o.stdout);
            }
        }
        if sys::which("docker").is_some() {
            if let Ok(o) = cmd("docker").args(["network", "ls", "--format", "{{.Name}} {{.Driver}} {{.Scope}}"]).output().await {
                let _ = std::fs::write(stage.join("docker-networks.txt"), o.stdout);
            }
        }
        let info = json!({"hostname": sys::hostname(), "os": sys::os_release(), "created_at": now()});
        let _ = std::fs::write(stage.join("info.json"), serde_json::to_vec_pretty(&info).unwrap_or_default());
        let mut names: Vec<String> = fb::config_paths(sys::platform()).into_iter().filter(|p| Path::new("/").join(p).exists()).collect();
        // the panel's own units
        if let Ok(rd) = std::fs::read_dir("/etc/systemd/system") {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().into_owned();
                if n.starts_with(paths::OS_PREFIX) && n.ends_with(".service") {
                    names.push(format!("etc/systemd/system/{n}"));
                }
            }
        }
        let anchored = vec![
            "var/lib/neximus/backups".to_string(),
            "var/lib/neximus/cockpit.db".to_string(),
            "var/lib/neximus/cockpit.db-wal".to_string(),
            "var/lib/neximus/cockpit.db-shm".to_string(),
            "var/lib/neximus/restore".to_string(),
            "var/lib/neximus-webmail/webmail.db".to_string(),
            "var/lib/neximus-webmail/webmail.db-wal".to_string(),
            "var/lib/neximus-webmail/webmail.db-shm".to_string(),
        ];
        let file = cx.dir.join("config.tar.zst");
        tar_create(&file, &[(PathBuf::from("/"), names), (cx.dir.join(".stage"), vec![fb::CONFIG_EXTRA.into()])], &[".cache"], &anchored, cx.level, cx.threads, &cx.log).await
    }
    .await;
    cx.record("config", "server", "config.tar.zst", true, json!({}), res).await;
}

async fn mariadb_list() -> R<Vec<String>> {
    let client = sys::which("mariadb").or_else(|| sys::which("mysql")).ok_or("MariaDB is not installed.")?;
    let out = cmd(&client.to_string_lossy()).args(["--protocol=socket", "-uroot", "-N", "-B", "-e", "SHOW DATABASES"]).ok().await?;
    Ok(out.lines().map(str::trim).filter(|d| !d.is_empty() && !["information_schema", "performance_schema", "mysql", "sys"].contains(d)).map(str::to_string).collect())
}

async fn pg_list() -> R<Vec<String>> {
    sys::which("psql").ok_or("PostgreSQL is not installed.")?;
    let out = cmd("runuser")
        .args(["-u", "postgres", "--", "psql", "-At", "-d", "postgres", "-c", "SELECT datname FROM pg_database WHERE NOT datistemplate AND datname <> 'postgres' ORDER BY 1"])
        .cwd("/")
        .ok()
        .await?;
    Ok(out.lines().map(str::trim).filter(|d| !d.is_empty()).map(str::to_string).collect())
}

fn mariadb_dump_prog() -> Option<String> {
    sys::which("mariadb-dump").or_else(|| sys::which("mysqldump")).map(|p| p.to_string_lossy().into_owned())
}

fn dumpable(name: &str) -> bool {
    check_found_db_name(name).is_ok() && !name.starts_with('-')
}

async fn backup_databases(cx: &mut Ctx, spec: &RunSpec) {
    let managed = |e: DbEngine, n: &str| spec.databases.iter().any(|d| d.engine == e && d.name == n);
    // MariaDB
    let has_my = spec.databases.iter().any(|d| d.engine == DbEngine::Mariadb);
    match mariadb_list().await {
        Ok(list) => {
            let dump = mariadb_dump_prog().unwrap_or_else(|| "mariadb-dump".into());
            for name in list {
                if !dumpable(&name) {
                    cx.log.line(format!("  skipped database with an unusual name: {name}"));
                    continue;
                }
                let file = item_file("db-mariadb", &name, "sql.zst", &cx.taken());
                let mut a = low(&dump);
                a.args(["--protocol=socket", "-uroot", "--single-transaction", "--quick", "--routines", "--events", "--triggers", "--hex-blob", "--default-character-set=utf8mb4"]).arg(&name);
                let res = pipe(a, zstd_to(&cx.dir.join(&file), cx.level, cx.threads), 12 * 3600).await;
                cx.record("database", &name, &file, true, json!({"engine": "mariadb", "managed": managed(DbEngine::Mariadb, &name)}), res).await;
            }
            let res = mariadb_globals(&cx.dir.join(".stage-globals.sql")).await;
            let file = "db-mariadb-users.sql.zst".to_string();
            let res = match res {
                Ok(()) => {
                    let r = zstd_file(&cx.dir.join(".stage-globals.sql"), &cx.dir.join(&file), cx.level, cx.threads).await;
                    let _ = std::fs::remove_file(cx.dir.join(".stage-globals.sql"));
                    r
                }
                Err(e) => Err(e),
            };
            cx.record("db-globals", "mariadb", &file, true, json!({"engine": "mariadb"}), res).await;
        }
        Err(e) => {
            if has_my {
                cx.record("database", "mariadb", "db-mariadb-all.sql.zst", true, json!({"engine": "mariadb"}), Err(e)).await;
            }
        }
    }
    // PostgreSQL
    let has_pg = spec.databases.iter().any(|d| d.engine == DbEngine::Postgres);
    match pg_list().await {
        Ok(list) => {
            for name in list {
                if !dumpable(&name) {
                    continue;
                }
                let file = item_file("db-postgres", &name, "sql.zst", &cx.taken());
                let mut a = low("runuser");
                a.args(["-u", "postgres", "--", "pg_dump", "-Fp", "--quote-all-identifiers", "-d"]).arg(&name);
                let res = pipe(a, zstd_to(&cx.dir.join(&file), cx.level, cx.threads), 12 * 3600).await;
                cx.record("database", &name, &file, true, json!({"engine": "postgres", "managed": managed(DbEngine::Postgres, &name)}), res).await;
            }
            let file = "db-postgres-globals.sql.zst".to_string();
            let mut a = low("runuser");
            a.args(["-u", "postgres", "--", "pg_dumpall", "--globals-only"]);
            let res = pipe(a, zstd_to(&cx.dir.join(&file), cx.level, cx.threads), 3600).await;
            cx.record("db-globals", "postgres", &file, true, json!({"engine": "postgres"}), res).await;
        }
        Err(e) => {
            if has_pg {
                cx.record("database", "postgres", "db-postgres-all.sql.zst", true, json!({"engine": "postgres"}), Err(e)).await;
            }
        }
    }
}

async fn zstd_file(src: &Path, dst: &Path, level: u32, threads: u32) -> R<()> {
    low_run("zstd").args(["-q", &format!("-T{threads}"), &format!("-{level}"), "-f"]).arg(src).arg("-o").arg(dst).timeout(6 * 3600).ok().await.map(|_| ())
}

/// CREATE USER + GRANT statements of every MariaDB account except the system ones.
async fn mariadb_globals(out: &Path) -> R<()> {
    let client = sys::which("mariadb").or_else(|| sys::which("mysql")).ok_or("MariaDB is not installed.")?;
    let client = client.to_string_lossy().into_owned();
    let users = cmd(&client)
        .args(["--protocol=socket", "-uroot", "-N", "-B", "-r", "-e", "SELECT CONCAT(QUOTE(user),'@',QUOTE(host)) FROM mysql.user WHERE user NOT IN ('root','mariadb.sys','mysql','PUBLIC','') AND is_role = 'N' ORDER BY user, host"])
        .ok()
        .await?;
    let mut sql = String::from("-- MariaDB accounts (Neximus Cockpit full backup)\n");
    let accounts: Vec<&str> = users.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    if !accounts.is_empty() {
        let mut q = String::new();
        for a in &accounts {
            q.push_str(&format!("SHOW CREATE USER {a};\nSHOW GRANTS FOR {a};\n"));
        }
        let out = cmd(&client).args(["--protocol=socket", "-uroot", "-N", "-B", "-r"]).stdin(q).ok().await?;
        for l in out.lines().filter(|l| !l.trim().is_empty()) {
            let l = l.trim_end().trim_end_matches(';');
            // CREATE USER x → CREATE USER IF NOT EXISTS x (restores next to existing accounts)
            let l = if let Some(rest) = l.strip_prefix("CREATE USER ") { format!("CREATE USER IF NOT EXISTS {rest}") } else { l.to_string() };
            sql.push_str(&l);
            sql.push_str(";\n");
        }
    }
    sql.push_str("FLUSH PRIVILEGES;\n");
    let mut f = create_private(out)?;
    f.write_all(sql.as_bytes()).map_err(|e| e.to_string())
}

async fn backup_docker(cx: &mut Ctx, spec: &RunSpec) {
    let containers = match docker_containers().await {
        Ok(c) => c,
        Err(e) => {
            cx.log.line(format!("  docker: {e}"));
            vec![]
        }
    };
    if spec.scope.docker {
        for s in &spec.stacks {
            if spec.exclude.stacks.contains(&s.name) {
                continue;
            }
            let dir = PathBuf::from(&s.dir);
            let file = item_file("stack", &s.name, "tar.zst", &cx.taken());
            let res = if dir.is_dir() {
                tar_create(&cx.dir.join(&file), &[(dir.clone(), vec![".".into()])], &[], &[], cx.level, cx.threads, &cx.log).await
            } else {
                Err(format!("{} is missing.", dir.display()))
            };
            cx.record("stack", &s.name, &file, true, json!({"dir": s.dir}), res).await;
        }
        // logical dumps of database containers
        for c in containers.iter().filter(|c| c.running) {
            let Some(kind) = db_image_kind(&c.image) else { continue };
            if fb::check_container_name(&c.name).is_err() {
                continue;
            }
            let file = item_file("cdb", &c.name, "sql.zst", &cx.taken());
            let mut a = low("docker");
            a.args(["exec", &c.name, "sh", "-c", if kind == "postgres" { PG_DUMP_SH } else { MY_DUMP_SH }]);
            let res = pipe(a, zstd_to(&cx.dir.join(&file), cx.level, cx.threads), 12 * 3600).await;
            cx.record("container-db", &c.name, &file, true, json!({"container": c.name, "image": c.image, "engine": kind}), res).await;
        }
    }
    if spec.scope.volumes {
        let list = match cmd("docker").args(["volume", "ls", "-q"]).ok().await {
            Ok(o) => o,
            Err(e) => {
                cx.log.line(format!("  docker volumes: {e}"));
                return;
            }
        };
        for name in list.lines().map(str::trim).filter(|v| !v.is_empty()) {
            if spec.exclude.volumes.iter().any(|x| x == name) || check_volume_name(name).is_err() {
                continue;
            }
            let users: Vec<&Container> = containers.iter().filter(|c| c.volumes.iter().any(|v| v == name)).collect();
            let db = users.iter().any(|c| db_image_kind(&c.image).is_some() && c.running);
            let file = item_file("volume", name, "tar.zst", &cx.taken());
            let res = match volume_mount(name).await {
                Ok(m) if m.is_dir() => tar_create(&cx.dir.join(&file), &[(m.clone(), vec![".".into()])], &[], &[], cx.level, cx.threads, &cx.log).await,
                Ok(m) => Err(format!("{} is missing.", m.display())),
                Err(e) => Err(e),
            };
            let meta = json!({
                "name": name,
                "used_by": users.iter().map(|c| c.name.clone()).collect::<Vec<_>>(),
                "in_use": users.iter().any(|c| c.running),
                "unused": users.is_empty(),
                "database": db,
            });
            cx.record("volume", name, &file, !db, meta, res).await;
        }
    }
}

async fn backup_mail(cx: &mut Ctx) {
    let cfg = config::load();
    let vmail = PathBuf::from(&cfg.vmail_dir);
    if !vmail.is_dir() && !Path::new("/etc/postfix").exists() {
        cx.log.line("  no mail server here: skipped.");
        return;
    }
    let (uid, gid) = std::fs::metadata(&vmail).map(|m| (m.uid(), m.gid())).unwrap_or((0, 0));
    if vmail.is_dir() {
        let res = tar_create(&cx.dir.join("mail-vmail.tar.zst"), &[(vmail.clone(), vec![".".into()])], &[], &[], cx.level, cx.threads, &cx.log).await;
        cx.record("mail-vmail", "mailboxes", "mail-vmail.tar.zst", true, json!({"vmail_dir": cfg.vmail_dir, "uid": uid, "gid": gid}), res).await;
    }
    let mdb = PathBuf::from(&cfg.mail_db);
    if mdb.exists() {
        let tmp = cx.dir.join(".stage-mail.db");
        let res = match sqlite_copy(&mdb, &tmp).await {
            Ok(()) => {
                let r = zstd_file(&tmp, &cx.dir.join("mail-db.sqlite.zst"), cx.level, cx.threads).await;
                let _ = std::fs::remove_file(&tmp);
                r
            }
            Err(e) => Err(e),
        };
        cx.record("mail-db", "accounts", "mail-db.sqlite.zst", true, json!({"mail_db": cfg.mail_db}), res).await;
    }
    let mut names: Vec<String> = fb::mail_config_paths(sys::platform()).iter().filter(|p| Path::new("/").join(p).exists()).map(|p| p.to_string()).collect();
    let dkim = std::fs::read_to_string("/etc/rspamd/local.d/dkim_signing.conf").ok().and_then(|c| dkim_dir(&c));
    if let Some(d) = &dkim {
        if Path::new(d).is_dir() {
            names.push(d.trim_start_matches('/').to_string());
        }
    }
    // aaPanel's Redis (used by rspamd) keeps its password there
    if Path::new("/www/server/redis/redis.conf").exists() {
        names.push("www/server/redis/redis.conf".into());
    }
    if !names.is_empty() {
        let res = tar_create(&cx.dir.join("mail-config.tar.zst"), &[(PathBuf::from("/"), names)], &[], &[], cx.level, cx.threads, &cx.log).await;
        cx.record("mail-config", "configuration", "mail-config.tar.zst", true, json!({"dkim_dir": dkim}), res).await;
    }
}

// ------------------------------------------------------------------ uploads and retention

fn host_folder() -> String {
    let h = sys::hostname();
    let h = fb::safe_part(&h);
    if h == "_" {
        "server".into()
    } else {
        h
    }
}

async fn upload(dir: &Path, m: &Manifest, d: &Dest, passphrase: Option<&str>, log: &Log) -> Value {
    let started = now();
    let res: R<(Vec<RemoteFile>, Option<String>)> = async {
        let (remote, fp) = Remote::open(d).await?;
        log.line(format!("Uploading to {}…", remote.label()));
        let host = host_folder();
        let up = dir.join(".upload");
        ensure_root_dir(&up)?;
        let mut files = Vec::new();
        let mut names: Vec<String> = m.items.iter().filter(|i| i.ok).map(|i| i.file.clone()).collect();
        names.push("manifest.json".into());
        for f in names {
            let src = dir.join(&f);
            let (path, rname) = match passphrase {
                Some(p) => {
                    let enc = up.join(format!("{f}.age"));
                    let (s2, e2, p2) = (src.clone(), enc.clone(), p.to_string());
                    tokio::task::spawn_blocking(move || encrypt_file(&s2, &e2, &p2)).await.map_err(|e| e.to_string())??;
                    (enc, format!("{f}.age"))
                }
                None => (src.clone(), f.clone()),
            };
            let r = remote.put_file(&format!("{host}/{}/{rname}", m.id), &path).await;
            if passphrase.is_some() {
                let _ = std::fs::remove_file(&path);
            }
            let size = r?;
            files.push(RemoteFile { name: rname, size });
        }
        let _ = std::fs::remove_dir_all(&up);
        let idx = RemoteIndex { id: m.id.clone(), hostname: m.hostname.clone(), status: m.status, finished_at: m.finished_at.unwrap_or_else(now), encrypted: passphrase.is_some(), files };
        let data = serde_json::to_vec_pretty(&idx).map_err(|e| e.to_string())?;
        remote.put_bytes(&format!("{host}/{}/index.json", m.id), &data).await?;
        Ok((idx.files, fp))
    }
    .await;
    let _ = std::fs::remove_dir_all(dir.join(".upload"));
    match res {
        Ok((files, fp)) => {
            let total: u64 = files.iter().map(|f| f.size).sum();
            log.line(format!("  ✓ uploaded {} file(s), {} in {} s", files.len(), human(total), now() - started));
            json!({"destination_id": d.id, "ok": true, "at": now(), "error": null, "size": total, "host_key_fp": fp})
        }
        Err(e) => {
            log.line(format!("  ✗ upload to destination {}: {e}", d.id));
            json!({"destination_id": d.id, "ok": false, "at": now(), "error": e, "host_key_fp": null})
        }
    }
}

fn local_sets() -> Vec<(String, i64, SetStatus)> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(FULL_DIR) else { return out };
    for e in rd.flatten() {
        let id = e.file_name().to_string_lossy().into_owned();
        let Some(t) = fb::parse_set_id(&id) else { continue };
        let dir = e.path();
        let st = if dir.join(MARK_RUNNING).exists() && RUNNING.load(Ordering::SeqCst) {
            SetStatus::Running
        } else {
            read_manifest(&dir).map(|m| m.status).unwrap_or(SetStatus::Error)
        };
        out.push((id, t, st));
    }
    out
}

fn prune_local(g: &fb::Gfs, log: &Log) -> Vec<String> {
    let sets = local_sets();
    let keep = gfs_keep(&sets, g, now());
    let mut deleted = Vec::new();
    for (id, ..) in sets {
        if !keep.contains(&id) {
            if let Ok(d) = set_dir(&id) {
                if std::fs::remove_dir_all(&d).is_ok() {
                    log.line(format!("Retention: removed local set {id}"));
                    deleted.push(id);
                }
            }
        }
    }
    deleted
}

/// (set id → files) of a destination; sets with an index.json are complete.
async fn remote_layout(remote: &Remote) -> R<std::collections::BTreeMap<String, Vec<(String, u64)>>> {
    let host = host_folder();
    let mut map: std::collections::BTreeMap<String, Vec<(String, u64)>> = Default::default();
    for (path, size) in remote.list(&host).await? {
        let rest = path.strip_prefix(&format!("{host}/")).unwrap_or(&path);
        let Some((set, file)) = rest.split_once('/') else { continue };
        if fb::check_set_id(set).is_err() || file.contains('/') {
            continue;
        }
        map.entry(set.to_string()).or_default().push((file.to_string(), size));
    }
    Ok(map)
}

async fn delete_remote_set(remote: &Remote, set: &str, files: &[(String, u64)]) -> R<()> {
    let host = host_folder();
    let rels: Vec<String> = files.iter().map(|(f, _)| format!("{host}/{set}/{f}")).collect();
    remote.delete(&rels, &[format!("{host}/{set}")]).await
}

async fn prune_remote(d: &Dest, g: &fb::Gfs, log: &Log) -> R<Vec<String>> {
    let (remote, _) = Remote::open(d).await?;
    let layout = remote_layout(&remote).await?;
    let sets: Vec<(String, i64, SetStatus)> = layout
        .iter()
        .filter_map(|(id, files)| {
            let t = fb::parse_set_id(id)?;
            let complete = files.iter().any(|(f, _)| f == "index.json");
            Some((id.clone(), t, if complete { SetStatus::Ok } else { SetStatus::Error }))
        })
        .collect();
    let keep = gfs_keep(&sets, g, now());
    let mut deleted = Vec::new();
    for (id, files) in &layout {
        if !keep.contains(id) {
            delete_remote_set(&remote, id, files).await?;
            log.line(format!("Retention: removed set {id} on destination {}", d.id));
            deleted.push(id.clone());
        }
    }
    Ok(deleted)
}

fn clean_downloads() {
    let dl = Path::new(FULL_DIR).join(".downloads");
    let Ok(rd) = std::fs::read_dir(&dl) else { return };
    let limit = std::time::SystemTime::now() - std::time::Duration::from_secs(24 * 3600);
    for e in rd.flatten() {
        if e.metadata().and_then(|m| m.modified()).map(|t| t < limit).unwrap_or(false) {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

// ------------------------------------------------------------------ listing, deletion, files

fn dir_size(p: &Path) -> u64 {
    std::fs::read_dir(p).map(|rd| rd.flatten().filter_map(|e| e.metadata().ok()).filter(|m| m.is_file()).map(|m| m.len()).sum()).unwrap_or(0)
}

pub async fn sets() -> R<Value> {
    let _ = base_dirs();
    let mut out = Vec::new();
    for (id, _, st) in local_sets() {
        let dir = Path::new(FULL_DIR).join(&id);
        let m = read_manifest(&dir);
        out.push(json!({
            "id": id,
            "status": st,
            "running": st == SetStatus::Running,
            "manifest": m,
            "size": dir_size(&dir),
        }));
    }
    out.sort_by(|a, b| b["id"].as_str().cmp(&a["id"].as_str()));
    Ok(json!({"sets": out, "free_bytes": free_bytes(Path::new(FULL_DIR)), "running": RUNNING.load(Ordering::SeqCst)}))
}

pub async fn delete(set: &str, dests: &[Dest], log: &Log) -> R<Value> {
    let dir = set_dir(set)?;
    if dir.join(MARK_RUNNING).exists() && RUNNING.load(Ordering::SeqCst) {
        return Err("This set is still being written.".into());
    }
    let local = if dir.exists() {
        std::fs::remove_dir_all(&dir).map_err(|e| e.to_string())?;
        true
    } else {
        false
    };
    let mut remote = Vec::new();
    for d in dests {
        let r: R<bool> = async {
            let (rm, _) = Remote::open(d).await?;
            let layout = remote_layout(&rm).await?;
            match layout.get(set) {
                Some(files) => {
                    delete_remote_set(&rm, set, files).await?;
                    Ok(true)
                }
                None => Ok(false),
            }
        }
        .await;
        match r {
            Ok(found) => remote.push(json!({"destination_id": d.id, "ok": true, "deleted": found})),
            Err(e) => {
                log.line(format!("destination {}: {e}", d.id));
                remote.push(json!({"destination_id": d.id, "ok": false, "error": e}));
            }
        }
    }
    Ok(json!({"local": local, "remote": remote}))
}

pub fn open(set: Option<&str>, file: &str) -> R<(Value, std::os::fd::OwnedFd)> {
    let path = match set {
        Some(s) => {
            fb::check_item_file(file)?;
            set_dir(s)?.join(file)
        }
        None => {
            fb::check_download_name(file)?;
            Path::new(FULL_DIR).join(".downloads").join(file)
        }
    };
    let f = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(&path).map_err(|e| format!("{file}: {e}"))?;
    let m = f.metadata().map_err(|e| e.to_string())?;
    if !m.is_file() {
        return Err(format!("{file} is not a file."));
    }
    Ok((json!({"name": file, "size": m.len()}), std::os::fd::OwnedFd::from(f)))
}

fn is_archive(file: &str) -> bool {
    file.ends_with(".tar.zst")
}

/// The cached listing of an archive (made on first use).
async fn listing(set: &str, file: &str) -> R<Vec<TarEntry>> {
    if !is_archive(file) {
        return Err("This item is a database dump, not a folder archive: download it instead.".into());
    }
    let dir = set_dir(set)?;
    let archive = dir.join(file);
    if !archive.exists() {
        return Err(format!("{file} is not in set {set}."));
    }
    let idx_dir = dir.join(".index");
    let idx = idx_dir.join(format!("{file}.json"));
    if let Ok(b) = std::fs::read(&idx) {
        if let Ok(v) = serde_json::from_slice::<Vec<TarEntry>>(&b) {
            return Ok(v);
        }
    }
    let out = low_run("tar").args(["-t", "-v", "--full-time", "--numeric-owner", "--zstd", "-f"]).arg(&archive).timeout(3 * 3600).output().await?;
    if !out.ok() && out.stdout.is_empty() {
        return Err(format!("{file}: {}", out.message()));
    }
    let entries = fb::parse_tar_listing(&out.stdout);
    ensure_root_dir(&idx_dir)?;
    let _ = fsx::write_atomic(&idx, &serde_json::to_vec(&entries).unwrap_or_default(), 0o600, root_owner());
    Ok(entries)
}

pub async fn tree(set: &str, file: &str, path: &str) -> R<Value> {
    let entries = listing(set, file).await?;
    let p = path.trim_start_matches("./").trim_matches('/');
    let mut children = fb::tree_children(&entries, p);
    let total = children.len();
    children.truncate(5000);
    Ok(json!({
        "path": p,
        "total": total,
        "entries": children.iter().map(|e| json!({"name": e.path.rsplit('/').next().unwrap_or(&e.path), "path": e.path, "type": e.kind, "size": e.size, "mtime": e.mtime})).collect::<Vec<_>>(),
    }))
}

/// Archive member names for the chosen display paths (each must exist in the listing, as an entry or a folder).
fn members(entries: &[TarEntry], picked: &[String]) -> R<Vec<String>> {
    let dot = entries.first().is_some_and(|e| e.member.starts_with("./"));
    let mut out = Vec::new();
    for p in picked {
        fb::check_extract_path(p)?;
        let clean = p.trim_start_matches("./").trim_end_matches('/');
        let prefix = format!("{clean}/");
        if !entries.iter().any(|e| e.path == clean || e.path.starts_with(&prefix)) {
            return Err(format!("{clean} is not in this archive."));
        }
        out.push(if dot { format!("./{clean}") } else { clean.to_string() });
    }
    Ok(out)
}

fn site_target(meta: &Value) -> R<(PathBuf, String)> {
    let owner = meta["owner"].as_str().ok_or("The manifest has no owner for this site.")?.to_string();
    cockpit_proto::validate::owner(&owner)?;
    let path = meta["path"].as_str().ok_or("The manifest has no path for this site.")?;
    let base = format!("{}/{owner}/sites/", paths::TENANT_BASE);
    let name = path.strip_prefix(&base).ok_or("The site folder is outside the tenant's sites folder.")?;
    cockpit_proto::validate::slug(name)?;
    Ok((PathBuf::from(path), owner))
}

/// tar -x of an archive (as `user` when given: the archive is opened by root and fed on stdin).
async fn untar(archive: &Path, dest: &Path, members: &[String], user: Option<&sys::UserInfo>, extra: &[&str], log: &Log) -> R<()> {
    let f = std::fs::File::open(archive).map_err(|e| format!("{}: {e}", archive.display()))?;
    let mut r = cmd("tar").args(["-x", "--zstd", "-f", "-", "-C"]).arg(dest).args(extra).stdin_file(f).timeout(12 * 3600);
    if let Some(u) = user {
        r = r.arg("--no-same-owner").arg("--no-same-permissions").run_as(u);
    }
    if !members.is_empty() {
        r = r.arg("--").args(members);
    }
    let code = r.stream(log).await?;
    if code != 0 {
        return Err(format!("tar failed (exit {code})."));
    }
    Ok(())
}

pub async fn extract(set: &str, file: &str, picked: &[String], to: &ExtractTo, log: &Log) -> R<Value> {
    let dir = set_dir(set)?;
    let m = read_manifest(&dir).ok_or("This set has no manifest.")?;
    let item = m.item(file).ok_or_else(|| format!("{file} is not in set {set}."))?.clone();
    let entries = listing(set, file).await?;
    let mem = members(&entries, picked)?;
    let archive = dir.join(file);
    match to {
        ExtractTo::Download => {
            let tok = token(6);
            let tmp = Path::new(FULL_DIR).join(".extract").join(&tok);
            ensure_root_dir(tmp.parent().unwrap_or(Path::new(FULL_DIR)))?;
            ensure_root_dir(&tmp)?;
            let res: R<String> = async {
                untar(&archive, &tmp, &mem, None, &[], log).await?;
                let dl = Path::new(FULL_DIR).join(".downloads");
                ensure_root_dir(&dl)?;
                let name = format!("extract-{set}-{tok}.tar.zst");
                tar_create(&dl.join(&name), &[(tmp.clone(), vec![".".into()])], &[], &[], 6, 2, log).await?;
                Ok(name)
            }
            .await;
            let _ = std::fs::remove_dir_all(&tmp);
            clean_downloads();
            let name = res?;
            let size = std::fs::metadata(Path::new(FULL_DIR).join(".downloads").join(&name)).map(|m| m.len()).unwrap_or(0);
            Ok(json!({"download": name, "size": size}))
        }
        ExtractTo::Original => {
            match item.kind.as_str() {
                "site" => {
                    let (path, owner) = site_target(&item.meta)?;
                    let u = sys::tenant(&owner)?;
                    if !path.is_dir() {
                        return Err(format!("{} does not exist any more: restore the whole site instead.", path.display()));
                    }
                    untar(&archive, &path, &mem, Some(&u), &[], log).await?;
                    crate::fsx::selinux::relabel(&path).await;
                    Ok(json!({"restored": mem.len(), "to": path}))
                }
                "stack" => {
                    let d = item.meta["dir"].as_str().ok_or("No folder in the manifest.")?;
                    fb::check_abs_dir(d)?;
                    if !Path::new(d).is_dir() {
                        return Err(format!("{d} does not exist any more."));
                    }
                    untar(&archive, Path::new(d), &mem, None, &[], log).await?;
                    Ok(json!({"restored": mem.len(), "to": d}))
                }
                "volume" => {
                    let mount = volume_mount(&item.name).await?;
                    untar(&archive, &mount, &mem, None, &[], log).await?;
                    Ok(json!({"restored": mem.len(), "to": mount}))
                }
                "mail-vmail" => {
                    let vmail = PathBuf::from(config::load().vmail_dir);
                    untar(&archive, &vmail, &mem, None, &[], log).await?;
                    crate::fsx::selinux::relabel(&vmail).await;
                    resync(None, log).await;
                    Ok(json!({"restored": mem.len(), "to": vmail}))
                }
                _ => Err("Files of this item can only be downloaded or put in a folder.".into()),
            }
        }
        ExtractTo::Folder { owner, folder } => {
            let sc = files::scope(owner)?;
            let f = folder.clone();
            let dst = sc
                .blocking(move |s| {
                    let p = s.resolve_follow(&f).or_else(|_| s.resolve(&f))?;
                    std::fs::DirBuilder::new().recursive(true).create(&p).map_err(|e| e.to_string())?;
                    Ok(p)
                })
                .await?;
            untar(&archive, &dst, &mem, sc.user.as_ref(), &[], log).await?;
            crate::fsx::selinux::relabel(&dst).await;
            Ok(json!({"restored": mem.len(), "to": sc.display(&dst)}))
        }
    }
}

async fn resync(mailbox: Option<&str>, log: &Log) {
    if sys::which("doveadm").is_none() {
        return;
    }
    let r = match mailbox {
        Some(m) => cmd("doveadm").args(["force-resync", "-u", m, "*"]).output().await,
        None => cmd("doveadm").args(["force-resync", "-A", "*"]).timeout(1800).output().await,
    };
    if let Ok(o) = r {
        if !o.ok() {
            log.line(format!("doveadm force-resync: {}", o.message()));
        }
    }
}

// ------------------------------------------------------------------ restore

fn aside_name(p: &Path, ts: &str) -> PathBuf {
    let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    p.with_file_name(format!("{name}.before-restore-{ts}"))
}

/// Move a folder aside and create an empty one with the same mode and owner. Tenant folders go through
/// descriptors (tsafe): the rename and the new folder happen in the real parent even if a component was swapped.
fn move_aside(p: &Path, ts: &str, default_owner: (u32, u32)) -> R<Option<PathBuf>> {
    if crate::tsafe::is_tenant_path(p) {
        let (parent, name) = crate::tsafe::open_parent(p)?;
        let Some(st) = crate::tsafe::stat_at(&parent, &name)? else {
            crate::tsafe::mkdir_at(&parent, &name, 0o755, default_owner.0, default_owner.1)?;
            return Ok(None);
        };
        if !crate::tsafe::is_dir(&st) {
            return Err(format!("{} is not a folder.", p.display()));
        }
        let aside = aside_name(p, ts);
        let aside_n = aside.file_name().map(|n| n.to_string_lossy().into_owned()).ok_or("Invalid path.")?;
        crate::tsafe::rename_at(&parent, &name, &parent, &aside_n).map_err(|e| format!("{}: {e}", p.display()))?;
        crate::tsafe::mkdir_at(&parent, &name, st.st_mode & 0o7777, st.st_uid, st.st_gid)?;
        return Ok(Some(aside));
    }
    if !p.exists() {
        fsx::ensure_dir(p, 0o755, Some(default_owner)).map_err(|e| e.to_string())?;
        return Ok(None);
    }
    let meta = std::fs::symlink_metadata(p).map_err(|e| e.to_string())?;
    if meta.file_type().is_symlink() {
        return Err(format!("{} is a symbolic link.", p.display()));
    }
    let aside = aside_name(p, ts);
    std::fs::rename(p, &aside).map_err(|e| format!("{}: {e}", p.display()))?;
    fsx::ensure_dir(p, meta.mode() & 0o7777, Some((meta.uid(), meta.gid()))).map_err(|e| e.to_string())?;
    Ok(Some(aside))
}

fn mysql_ident(s: &str) -> String {
    format!("`{}`", s.replace('`', "``"))
}

fn pg_ident(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

async fn mariadb_exec(sql: String) -> R<String> {
    let client = sys::which("mariadb").or_else(|| sys::which("mysql")).ok_or("MariaDB is not installed.")?;
    cmd(&client.to_string_lossy()).args(["--protocol=socket", "-uroot", "-N", "-B"]).stdin(sql).ok().await
}

async fn pg_exec(db: &str, sql: String) -> R<String> {
    cmd("runuser").args(["-u", "postgres", "--", "psql", "-v", "ON_ERROR_STOP=1", "-At", "-d", db, "-f", "-"]).cwd("/").stdin(sql).ok().await
}

async fn safety_dump(engine: &str, name: &str, ts: &str, log: &Log) -> R<PathBuf> {
    let dir = Path::new(FULL_DIR).join(".safety");
    ensure_root_dir(&dir)?;
    let out = dir.join(format!("db-{engine}-{}-{ts}.sql.zst", fb::safe_part(name)));
    let a = if engine == "mariadb" {
        let mut a = low(&mariadb_dump_prog().ok_or("mariadb-dump is missing.")?);
        a.args(["--protocol=socket", "-uroot", "--single-transaction", "--quick", "--routines", "--events", "--triggers", "--hex-blob"]).arg(name);
        a
    } else {
        let mut a = low("runuser");
        a.args(["-u", "postgres", "--", "pg_dump", "-Fp", "-d"]).arg(name);
        a
    };
    pipe(a, zstd_to(&out, 6, 2), 12 * 3600).await?;
    let _ = std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o600));
    log.line(format!("Safety copy of the current database: {}", out.display()));
    Ok(out)
}

pub async fn restore(set: &str, file: &str, mode: RestoreMode, new_name: Option<&str>, mailbox: Option<&str>, log: &Log) -> R<Value> {
    let dir = set_dir(set)?;
    let m = read_manifest(&dir).ok_or("This set has no manifest (fetch it from its destination first).")?;
    let item = m.item(file).ok_or_else(|| format!("{file} is not in set {set}."))?.clone();
    if !item.ok {
        return Err("This item failed during the backup: there is nothing to restore.".into());
    }
    let archive = dir.join(file);
    if !archive.exists() {
        return Err(format!("{file} is missing from the set folder."));
    }
    let ts = fb::set_id(now());
    log.line(format!("Restoring {} \"{}\" from set {set} ({})…", item.kind, item.name, if mode == RestoreMode::New { "as a copy" } else { "in place" }));
    match item.kind.as_str() {
        "site" => {
            let (path, owner) = site_target(&item.meta)?;
            let u = sys::tenant(&owner)?;
            match mode {
                RestoreMode::Original => {
                    let aside = move_aside(&path, &ts, (u.uid, u.gid))?;
                    if let Some(a) = &aside {
                        log.line(format!("Current files moved to {}", a.display()));
                    }
                    untar(&archive, &path, &[], Some(&u), &[], log).await?;
                    crate::fsx::selinux::relabel(&path).await;
                    Ok(json!({"restored": item.name, "to": path, "moved_aside": aside}))
                }
                RestoreMode::New => {
                    let n = new_name.ok_or("A new name is required.")?;
                    cockpit_proto::validate::slug(n)?;
                    let target = PathBuf::from(paths::site_dir(&owner, n));
                    // created in the real sites folder through a descriptor (tsafe), never through a swapped path
                    let (parent, name) = crate::tsafe::open_parent(&target)?;
                    if crate::tsafe::stat_at(&parent, &name)?.is_some() {
                        return Err(format!("{} already exists.", target.display()));
                    }
                    crate::tsafe::mkdir_at(&parent, &name, 0o750, u.uid, u.gid)?;
                    untar(&archive, &target, &[], Some(&u), &[], log).await?;
                    crate::fsx::selinux::relabel(&target).await;
                    Ok(json!({"restored": item.name, "to": target, "owner": owner}))
                }
            }
        }
        "database" => {
            let engine = item.meta["engine"].as_str().unwrap_or("mariadb");
            let name = match mode {
                RestoreMode::Original => item.name.clone(),
                RestoreMode::New => {
                    let n = new_name.ok_or("A new name is required.")?;
                    cockpit_proto::validate::db_name(n)?;
                    n.to_string()
                }
            };
            check_found_db_name(&name)?;
            let mut safety = None;
            if engine == "mariadb" {
                let exists = !mariadb_exec(format!("SELECT SCHEMA_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = {};", crate::dbadmin::mysql_str(&name))).await?.trim().is_empty();
                if exists && mode == RestoreMode::New {
                    return Err(format!("The database {name} already exists."));
                }
                if exists {
                    safety = Some(safety_dump("mariadb", &name, &ts, log).await?);
                }
                mariadb_exec(format!("DROP DATABASE IF EXISTS {0};\nCREATE DATABASE {0} CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;\n", mysql_ident(&name))).await?;
                let client = sys::which("mariadb").or_else(|| sys::which("mysql")).ok_or("MariaDB is not installed.")?;
                let mut b = low(&client.to_string_lossy());
                b.args(["--protocol=socket", "-uroot"]).arg(&name);
                pipe(unzstd(&archive), b, 12 * 3600).await?;
            } else {
                let owner = pg_exec("postgres", format!("SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = {};", crate::dbadmin::pg_str(&item.name))).await.unwrap_or_default();
                let owner = owner.trim().to_string();
                let exists = !pg_exec("postgres", format!("SELECT 1 FROM pg_database WHERE datname = {};", crate::dbadmin::pg_str(&name))).await?.trim().is_empty();
                if exists && mode == RestoreMode::New {
                    return Err(format!("The database {name} already exists."));
                }
                if exists {
                    safety = Some(safety_dump("postgres", &name, &ts, log).await?);
                    pg_exec("postgres", format!("DROP DATABASE IF EXISTS {} WITH (FORCE);", pg_ident(&name))).await?;
                }
                let own = if owner.is_empty() { String::new() } else { format!(" OWNER {}", pg_ident(&owner)) };
                pg_exec("postgres", format!("CREATE DATABASE {}{own};", pg_ident(&name))).await?;
                let mut b = low("runuser");
                b.args(["-u", "postgres", "--", "psql", "-q", "-d"]).arg(&name);
                pipe(unzstd(&archive), b, 12 * 3600).await?;
            }
            Ok(json!({"restored": item.name, "database": name, "engine": engine, "safety_copy": safety}))
        }
        "db-globals" => {
            if mode == RestoreMode::New {
                return Err("Accounts can only be restored in place.".into());
            }
            if item.meta["engine"] == "postgres" {
                let mut b = proc("runuser");
                b.args(["-u", "postgres", "--", "psql", "-q", "-d", "postgres"]);
                pipe(unzstd(&archive), b, 3600).await?;
            } else {
                let client = sys::which("mariadb").or_else(|| sys::which("mysql")).ok_or("MariaDB is not installed.")?;
                let mut b = proc(&client.to_string_lossy());
                b.args(["--protocol=socket", "-uroot", "--force"]);
                pipe(unzstd(&archive), b, 3600).await?;
            }
            Ok(json!({"restored": item.name}))
        }
        "stack" => {
            let d = item.meta["dir"].as_str().ok_or("No folder in the manifest.")?.to_string();
            fb::check_abs_dir(&d)?;
            match mode {
                RestoreMode::Original => {
                    let path = PathBuf::from(&d);
                    if path.is_dir() {
                        let _ = cmd("docker").args(["compose", "stop"]).cwd(&path).timeout(600).stream(log).await;
                    }
                    let aside = move_aside(&path, &ts, (0, 0))?;
                    untar(&archive, &path, &[], None, &[], log).await?;
                    let code = cmd("docker").args(["compose", "up", "-d"]).cwd(&path).timeout(3600).stream(log).await?;
                    Ok(json!({"restored": item.name, "to": d, "moved_aside": aside, "started": code == 0}))
                }
                RestoreMode::New => {
                    let n = new_name.ok_or("A new name is required.")?;
                    let parent = Path::new(&d).parent().ok_or("Bad folder.")?;
                    let target = parent.join(n);
                    fb::check_abs_dir(&target.display().to_string())?;
                    if target.exists() {
                        return Err(format!("{} already exists.", target.display()));
                    }
                    fsx::ensure_dir(&target, 0o755, Some((0, 0))).map_err(|e| e.to_string())?;
                    untar(&archive, &target, &[], None, &[], log).await?;
                    Ok(json!({"restored": item.name, "to": target, "started": false}))
                }
            }
        }
        "volume" => {
            let name = match mode {
                RestoreMode::Original => item.name.clone(),
                RestoreMode::New => new_name.ok_or("A new name is required.")?.to_string(),
            };
            check_volume_name(&name)?;
            let exists = cmd("docker").args(["volume", "inspect", &name]).output().await.map(|o| o.ok()).unwrap_or(false);
            if exists && mode == RestoreMode::New {
                return Err(format!("The volume {name} already exists."));
            }
            if !exists {
                cmd("docker").args(["volume", "create", &name]).ok().await?;
            }
            let mount = volume_mount(&name).await?;
            let mut stopped = Vec::new();
            if mode == RestoreMode::Original {
                let ids = cmd("docker").args(["ps", "-q", "--filter"]).arg(format!("volume={name}")).ok().await?;
                for id in ids.split_whitespace() {
                    log.line(format!("Stopping container {id}…"));
                    if cmd("docker").args(["stop", "-t", "60", id]).timeout(300).ok().await.is_ok() {
                        stopped.push(id.to_string());
                    }
                }
            }
            let res: R<Option<PathBuf>> = async {
                let aside = if mode == RestoreMode::Original { move_aside(&mount, &ts, (0, 0))? } else { None };
                untar(&archive, &mount, &[], None, &[], log).await?;
                Ok(aside)
            }
            .await;
            for id in &stopped {
                let _ = cmd("docker").args(["start", id]).timeout(300).ok().await;
            }
            let aside = res?;
            Ok(json!({"restored": item.name, "volume": name, "moved_aside": aside, "restarted": stopped}))
        }
        "container-db" => {
            if mode == RestoreMode::New {
                return Err("A container dump can only be loaded into its container.".into());
            }
            let c = item.meta["container"].as_str().ok_or("No container in the manifest.")?.to_string();
            fb::check_container_name(&c)?;
            let running = cmd("docker").args(["inspect", "-f", "{{.State.Running}}", &c]).ok().await.map(|o| o.trim() == "true").unwrap_or(false);
            if !running {
                return Err(format!("The container {c} is not running."));
            }
            let mut b = proc("docker");
            b.args(["exec", "-i", &c, "sh", "-c", if item.meta["engine"] == "postgres" { PG_LOAD_SH } else { MY_LOAD_SH }]);
            pipe(unzstd(&archive), b, 12 * 3600).await?;
            Ok(json!({"restored": item.name, "container": c}))
        }
        "mail-vmail" => {
            if mode == RestoreMode::New {
                return Err("Mail is restored into the mailboxes (missing messages are added back).".into());
            }
            let vmail = PathBuf::from(config::load().vmail_dir);
            let parent = vmail.parent().ok_or("Bad mail folder.")?;
            let tmp = parent.join(format!(".cockpit-restore-{}", token(4)));
            ensure_root_dir(&tmp)?;
            let res: R<Value> = async {
                let (members, sub) = match mailbox {
                    Some(mb) => {
                        let (local, domain) = mb.split_once('@').ok_or("Bad mailbox.")?;
                        let sub = format!("{domain}/{local}");
                        let entries = listing(set, file).await?;
                        (members(&entries, std::slice::from_ref(&sub))?, sub)
                    }
                    None => (vec![], String::new()),
                };
                untar(&archive, &tmp, &members, None, &[], log).await?;
                let src = if sub.is_empty() { tmp.clone() } else { tmp.join(&sub) };
                let dst = if sub.is_empty() { vmail.clone() } else { vmail.join(&sub) };
                if !dst.exists() {
                    std::fs::create_dir_all(&dst).map_err(|e| e.to_string())?;
                    let m = std::fs::metadata(&src).map_err(|e| e.to_string())?;
                    let _ = std::os::unix::fs::lchown(&dst, Some(m.uid()), Some(m.gid()));
                }
                // add back what is missing, never overwrite current mail
                cmd("cp").args(["-a", "--no-clobber"]).arg(format!("{}/.", src.display())).arg(format!("{}/", dst.display())).timeout(6 * 3600).ok().await?;
                crate::fsx::selinux::relabel(&dst).await;
                resync(mailbox, log).await;
                Ok(json!({"restored": item.name, "mailbox": mailbox, "to": dst}))
            }
            .await;
            let _ = std::fs::remove_dir_all(&tmp);
            res
        }
        "mail-db" => {
            if mode == RestoreMode::New {
                return Err("The mail account database can only be restored in place.".into());
            }
            let db = PathBuf::from(config::load().mail_db);
            let tmp = db.with_file_name(format!(".{}.restore", db.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()));
            cmd("zstd").args(["-q", "-d", "-f"]).arg(&archive).arg("-o").arg(&tmp).timeout(3600).ok().await?;
            let meta = std::fs::metadata(&db).ok();
            let aside = if db.exists() {
                let a = aside_name(&db, &ts);
                std::fs::copy(&db, &a).map_err(|e| e.to_string())?;
                Some(a)
            } else {
                None
            };
            if let Some(m) = meta {
                let _ = std::os::unix::fs::lchown(&tmp, Some(m.uid()), Some(m.gid()));
                let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(m.mode() & 0o7777));
            }
            std::fs::rename(&tmp, &db).map_err(|e| e.to_string())?;
            crate::fsx::selinux::relabel(&db).await;
            Ok(json!({"restored": item.name, "to": db, "previous": aside}))
        }
        _ => Err("The configuration is not restored in place from the panel: download it, or use scripts/restore-server.sh on a new server.".into()),
    }
}

// ------------------------------------------------------------------ remote sets, fetch, verify, test

pub async fn remote_sets(d: &Dest) -> R<Value> {
    let (remote, fp) = Remote::open(d).await?;
    let layout = remote_layout(&remote).await?;
    let host = host_folder();
    let mut out = Vec::new();
    for (id, files) in layout.iter().rev() {
        if files.iter().any(|(f, _)| f == "index.json") {
            match remote.get_bytes(&format!("{host}/{id}/index.json")).await.ok().and_then(|b| serde_json::from_slice::<RemoteIndex>(&b).ok()) {
                Some(idx) => out.push(json!({"id": id, "complete": true, "index": idx, "size": files.iter().map(|f| f.1).sum::<u64>()})),
                None => out.push(json!({"id": id, "complete": false, "size": files.iter().map(|f| f.1).sum::<u64>()})),
            }
        } else {
            out.push(json!({"id": id, "complete": false, "size": files.iter().map(|f| f.1).sum::<u64>()}));
        }
    }
    Ok(json!({"sets": out, "host_key_fp": fp}))
}

/// Download a set from `remote` into `out/<set>/`, decrypt, check every hash.
pub async fn fetch_into(remote: &Remote, host: &str, set: &str, passphrase: Option<&str>, out: &Path, log: &Log) -> R<Manifest> {
    fb::check_set_id(set)?;
    let target = out.join(set);
    if target.join("manifest.json").exists() {
        return Err(format!("Set {set} is already here ({}).", target.display()));
    }
    let idx_bytes = remote.get_bytes(&format!("{host}/{set}/index.json")).await.map_err(|e| format!("Set {set} is not complete on the destination: {e}"))?;
    let idx: RemoteIndex = serde_json::from_slice(&idx_bytes).map_err(|e| format!("index.json: {e}"))?;
    if idx.encrypted && passphrase.is_none() {
        return Err("This set is encrypted: the passphrase is needed.".into());
    }
    ensure_root_dir(&target)?;
    let tmp = target.join(".fetch");
    ensure_root_dir(&tmp)?;
    let res: R<Manifest> = async {
        for f in &idx.files {
            let plain = f.name.strip_suffix(".age").unwrap_or(&f.name).to_string();
            if fb::check_item_file(&plain).is_err() {
                return Err(format!("Unexpected file {} on the destination.", f.name));
            }
            log.line(format!("  ↓ {} ({})", f.name, human(f.size)));
            let dl = tmp.join(&f.name);
            remote.get_file(&format!("{host}/{set}/{}", f.name), &dl).await?;
            let dst = target.join(&plain);
            if f.name.ends_with(".age") {
                let p = passphrase.unwrap_or_default().to_string();
                let (s2, d2) = (dl.clone(), dst.clone());
                tokio::task::spawn_blocking(move || decrypt_file(&s2, &d2, &p)).await.map_err(|e| e.to_string())??;
                let _ = std::fs::remove_file(&dl);
            } else {
                std::fs::rename(&dl, &dst).map_err(|e| e.to_string())?;
                let _ = std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(0o600));
            }
        }
        let m = read_manifest(&target).ok_or("The set has no readable manifest.")?;
        for it in m.items.iter().filter(|i| i.ok) {
            let p = target.join(&it.file);
            let h = sha256_async(p).await?;
            if h != it.sha256 {
                return Err(format!("{}: the checksum does not match the manifest.", it.file));
            }
        }
        log.line(format!("Set {set}: {} file(s) fetched and checked.", idx.files.len()));
        Ok(m)
    }
    .await;
    let _ = std::fs::remove_dir_all(&tmp);
    if res.is_err() {
        let _ = std::fs::remove_dir_all(&target);
    } else {
        let _ = std::fs::write(target.join(".fetched"), b"");
    }
    res
}

pub async fn fetch(set: &str, d: &Dest, passphrase: Option<&str>, log: &Log) -> R<Value> {
    base_dirs()?;
    let (remote, _) = Remote::open(d).await?;
    let m = fetch_into(&remote, &host_folder(), set, passphrase, Path::new(FULL_DIR), log).await?;
    Ok(json!({"manifest": m}))
}

async fn verify_local(set: &str, log: &Log) -> Value {
    let dir = match set_dir(set) {
        Ok(d) => d,
        Err(e) => return json!({"id": set, "ok": false, "errors": [e]}),
    };
    let Some(m) = read_manifest(&dir) else { return json!({"id": set, "ok": false, "errors": ["manifest.json is missing or unreadable"]}) };
    let mut errors = Vec::new();
    for it in m.items.iter().filter(|i| i.ok) {
        let p = dir.join(&it.file);
        match std::fs::metadata(&p) {
            Ok(md) if md.len() == it.size => {}
            Ok(_) => {
                errors.push(format!("{}: size changed", it.file));
                continue;
            }
            Err(_) => {
                errors.push(format!("{}: missing", it.file));
                continue;
            }
        }
        match sha256_async(p.clone()).await {
            Ok(h) if h == it.sha256 => {}
            Ok(_) => {
                errors.push(format!("{}: checksum mismatch", it.file));
                continue;
            }
            Err(e) => {
                errors.push(format!("{}: {e}", it.file));
                continue;
            }
        }
        if let Ok(o) = low_run("zstd").args(["-q", "-t"]).arg(&p).timeout(6 * 3600).output().await {
            if !o.ok() {
                errors.push(format!("{}: zstd test failed: {}", it.file, o.message()));
            }
        }
    }
    log.line(format!("  set {set}: {}", if errors.is_empty() { "ok".to_string() } else { format!("{} problem(s)", errors.len()) }));
    json!({"id": set, "ok": errors.is_empty(), "errors": errors})
}

pub async fn verify(set: Option<&str>, dests: &[Dest], deep: bool, passphrase: Option<&str>, log: &Log) -> R<Value> {
    let ids: Vec<String> = match set {
        Some(s) => vec![s.to_string()],
        None => local_sets().into_iter().filter(|s| s.2 != SetStatus::Running).map(|s| s.0).collect(),
    };
    log.line(format!("Checking {} local set(s)…", ids.len()));
    let mut local = Vec::new();
    for id in &ids {
        if set_dir(id).map(|d| d.exists()).unwrap_or(false) {
            local.push(verify_local(id, log).await);
        }
    }
    let mut remote = Vec::new();
    for d in dests {
        let r: R<Value> = async {
            let (rm, _) = Remote::open(d).await?;
            log.line(format!("Checking {}…", rm.label()));
            let layout = remote_layout(&rm).await?;
            let host = host_folder();
            let mut errors = Vec::new();
            let mut checked = 0;
            let mut newest: Option<String> = None;
            for (id, files) in layout.iter() {
                if set.is_some_and(|s| s != id) {
                    continue;
                }
                if !files.iter().any(|(f, _)| f == "index.json") {
                    errors.push(format!("{id}: incomplete upload (no index.json)"));
                    continue;
                }
                let idx: RemoteIndex = match rm.get_bytes(&format!("{host}/{id}/index.json")).await.ok().and_then(|b| serde_json::from_slice(&b).ok()) {
                    Some(i) => i,
                    None => {
                        errors.push(format!("{id}: index.json unreadable"));
                        continue;
                    }
                };
                for f in &idx.files {
                    match files.iter().find(|(n, _)| n == &f.name) {
                        Some((_, s)) if *s == f.size => {}
                        Some((_, s)) => errors.push(format!("{id}/{}: size {s} instead of {}", f.name, f.size)),
                        None => errors.push(format!("{id}/{}: missing", f.name)),
                    }
                }
                checked += 1;
                newest = Some(id.clone());
            }
            let mut deep_res = Value::Null;
            if deep {
                if let Some(id) = &newest {
                    log.line(format!("Downloading set {id} to test it…"));
                    let tmp = Path::new(FULL_DIR).join(format!(".verify-{}", token(4)));
                    ensure_root_dir(&tmp)?;
                    let r = fetch_into(&rm, &host, id, passphrase, &tmp, log).await;
                    let _ = std::fs::remove_dir_all(&tmp);
                    deep_res = match r {
                        Ok(_) => json!({"set": id, "ok": true, "errors": []}),
                        Err(e) => {
                            errors.push(format!("{id}: download test failed: {e}"));
                            json!({"set": id, "ok": false, "errors": [e]})
                        }
                    };
                }
            }
            Ok(json!({"destination_id": d.id, "ok": errors.is_empty(), "errors": errors, "checked_sets": checked, "deep": deep_res}))
        }
        .await;
        remote.push(r.unwrap_or_else(|e| json!({"destination_id": d.id, "ok": false, "errors": [e], "checked_sets": 0, "deep": null})));
    }
    let ok = local.iter().all(|v| v["ok"] == true) && remote.iter().all(|v| v["ok"] == true);
    Ok(json!({"ok": ok, "local": local, "remote": remote, "at": now()}))
}

pub async fn dest_test(d: &Dest) -> R<Value> {
    let t0 = std::time::Instant::now();
    let (remote, fp) = Remote::open(d).await?;
    let host = host_folder();
    let probe = format!("{host}/.cockpit-probe-{}", token(6));
    let data = format!("neximus cockpit probe {}", now());
    remote.put_bytes(&probe, data.as_bytes()).await?;
    let back = remote.get_bytes(&probe).await;
    let del = remote.delete(std::slice::from_ref(&probe), &[]).await;
    let back = back?;
    if back != data.as_bytes() {
        return Err("The probe file came back different.".into());
    }
    del?;
    Ok(json!({"ok": true, "latency_ms": t0.elapsed().as_millis() as u64, "host_key_fp": fp, "where": remote.label()}))
}

pub async fn ssh_key() -> R<Value> {
    Ok(json!({"public_key": crate::remote::ensure_ssh_key().await?}))
}

// ------------------------------------------------------------------ disaster recovery CLI

/// `neximus-agent backup-fetch --spec FILE --out DIR [--set latest|ID] [--hostname H] [--list]`
/// FILE (0600, deleted by the caller): {"dest": Dest, "passphrase": "..."|null}
pub async fn cli_fetch(args: &[String]) -> i32 {
    let mut spec = None;
    let mut out = None;
    let mut set = "latest".to_string();
    let mut host: Option<String> = None;
    let mut list = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--spec" => {
                spec = args.get(i + 1).cloned();
                i += 1;
            }
            "--out" => {
                out = args.get(i + 1).cloned();
                i += 1;
            }
            "--set" => {
                set = args.get(i + 1).cloned().unwrap_or_default();
                i += 1;
            }
            "--hostname" => {
                host = args.get(i + 1).cloned();
                i += 1;
            }
            "--list" => list = true,
            _ => {}
        }
        i += 1;
    }
    let res: R<Value> = async {
        let spec = spec.ok_or("--spec FILE is required")?;
        let v: Value = serde_json::from_slice(&std::fs::read(&spec).map_err(|e| format!("{spec}: {e}"))?).map_err(|e| format!("{spec}: {e}"))?;
        let dest: Dest = serde_json::from_value(v["dest"].clone()).map_err(|e| format!("dest: {e}"))?;
        let pass = v["passphrase"].as_str().map(str::to_string);
        let (remote, _) = Remote::open(&dest).await?;
        let host = match host {
            Some(h) => h,
            None => {
                // the only host folder there
                let mut hosts = remote.top_dirs().await?;
                match hosts.len() {
                    1 => hosts.remove(0),
                    0 => host_folder(),
                    _ => return Err(format!("Several servers on this destination ({}): pass --hostname.", hosts.join(", "))),
                }
            }
        };
        let mut sets: Vec<String> = Vec::new();
        for (p, _) in remote.list(&host).await? {
            let rest = p.strip_prefix(&format!("{host}/")).unwrap_or(&p);
            if let Some((s, f)) = rest.split_once('/') {
                if f == "index.json" && fb::check_set_id(s).is_ok() {
                    sets.push(s.to_string());
                }
            }
        }
        sets.sort();
        if list {
            return Ok(json!({"hostname": host, "sets": sets}));
        }
        let id = if set == "latest" { sets.last().cloned().ok_or("No complete set on this destination.")? } else { set.clone() };
        let out = PathBuf::from(out.ok_or("--out DIR is required")?);
        std::fs::create_dir_all(&out).map_err(|e| e.to_string())?;
        let log = Log::none();
        eprintln!("Fetching set {id} of {host}…");
        let m = fetch_into(&remote, &host, &id, pass.as_deref(), &out, &log).await?;
        Ok(json!({"hostname": host, "set": id, "dir": out.join(&id), "items": m.items.len(), "status": m.status}))
    }
    .await;
    match res {
        Ok(v) => {
            println!("{v}");
            0
        }
        Err(e) => {
            eprintln!("backup-fetch: {e}");
            1
        }
    }
}

#[cfg(test)]
pub fn tests_sha(p: &Path) -> String {
    sha256_file(p).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Opt-in: COCKPIT_TEST_PG_CONTAINER=<running postgres container> — the logical dump used for database containers.
    #[tokio::test]
    #[ignore]
    async fn live_container_dump() {
        let Ok(c) = std::env::var("COCKPIT_TEST_PG_CONTAINER") else { return };
        let dir = crate::testutil::tempdir("live-cdb");
        let out = dir.join("cdb.sql.zst");
        let mut a = low("docker");
        a.args(["exec", &c, "sh", "-c", PG_DUMP_SH]);
        pipe(a, zstd_to(&out, 3, 1), 600).await.unwrap();
        let o = unzstd(&out).output().await.unwrap();
        let sql = String::from_utf8_lossy(&o.stdout);
        assert!(sql.contains("PostgreSQL database cluster dump"), "{}", &sql[..sql.len().min(300)]);
        assert!(sql.contains("cockpit_probe"));
        // load it back into the same container (objects exist already: psql keeps going, exit 0)
        let mut b = proc("docker");
        b.args(["exec", "-i", &c, "sh", "-c", PG_LOAD_SH]);
        pipe(unzstd(&out), b, 600).await.unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn real_tar_create_list_extract() {
        if sys::which("zstd").is_none() {
            return;
        }
        let dir = crate::testutil::tempdir("fb-tar");
        let src = dir.join("site");
        std::fs::create_dir_all(src.join("public_html/.cache")).unwrap();
        std::fs::write(src.join("public_html/index.php"), b"<?php echo 1;").unwrap();
        std::fs::write(src.join("public_html/.cache/junk"), b"x").unwrap();
        std::fs::write(src.join("name with space.txt"), b"y").unwrap();
        let out = dir.join("site-x.tar.zst");
        tar_create(&out, &[(src.clone(), vec![".".into()])], &[".cache"], &[], 3, 1, &Log::none()).await.unwrap();
        let o = cmd("tar").args(["-t", "-v", "--full-time", "--numeric-owner", "--zstd", "-f"]).arg(&out).ok().await.unwrap();
        let e = fb::parse_tar_listing(&o);
        assert!(e.iter().any(|x| x.path == "public_html/index.php" && x.size == 13), "{e:?}");
        assert!(e.iter().any(|x| x.path == "name with space.txt"));
        assert!(!e.iter().any(|x| x.path.contains(".cache")), "caches are excluded");
        let top = fb::tree_children(&e, "");
        assert!(top.iter().any(|x| x.path == "public_html" && x.kind == "dir"));
        let dst = dir.join("out");
        std::fs::create_dir_all(&dst).unwrap();
        let m = members(&e, &["public_html/index.php".into()]).unwrap();
        untar(&out, &dst, &m, None, &[], &Log::none()).await.unwrap();
        assert_eq!(std::fs::read(dst.join("public_html/index.php")).unwrap(), b"<?php echo 1;");
        assert!(!dst.join("name with space.txt").exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn container_db_detection() {
        assert_eq!(db_image_kind("postgres:16-alpine"), Some("postgres"));
        assert_eq!(db_image_kind("docker.io/library/postgres:15"), Some("postgres"));
        assert_eq!(db_image_kind("pgvector/pgvector:pg16"), Some("postgres"));
        assert_eq!(db_image_kind("timescale/timescaledb:latest-pg16"), Some("postgres"));
        assert_eq!(db_image_kind("postgis/postgis:16-3.4"), Some("postgres"));
        assert_eq!(db_image_kind("mariadb:11"), Some("mysql"));
        assert_eq!(db_image_kind("bitnami/mysql:8.0"), Some("mysql"));
        assert_eq!(db_image_kind("registry:5000/team/mariadb:10.11"), Some("mysql"));
        assert_eq!(db_image_kind("nginx:alpine"), None);
        assert_eq!(db_image_kind("ghcr.io/x/neximus-api:latest"), None);
        assert_eq!(db_image_kind("redis:7"), None);
    }

    #[test]
    fn dkim_folder() {
        assert_eq!(dkim_dir("enabled = true;\npath = \"/www/server/dkim/$domain/default.private\";\n").as_deref(), Some("/www/server/dkim"));
        assert_eq!(dkim_dir("path = \"/var/lib/rspamd/dkim/$domain.$selector.key\";"), Some("/var/lib/rspamd/dkim".into()));
        assert_eq!(dkim_dir("selector = \"default\";"), None);
        // the per-domain form mailx.rs writes (no top-level path)
        assert_eq!(dkim_dir("domain {\n  example.org {\n    selectors [ { path: \"/www/server/dkim/example.org/default.private\"; selector: \"default\" } ]\n  }\n}").as_deref(), Some("/www/server/dkim"));
        assert_eq!(dkim_dir("            path: \"/www/server/dkim/example.org/default.private\";").as_deref(), Some("/www/server/dkim"));
    }

    #[test]
    fn helpers() {
        assert_eq!(human(512), "512 B");
        assert_eq!(human(1536), "1.5 KB");
        assert_eq!(token(4).len(), 8);
        assert_eq!(mysql_ident("a`b"), "`a``b`");
        assert_eq!(pg_ident("a\"b"), "\"a\"\"b\"");
        let e = fb::parse_tar_listing("drwxr-xr-x 0/0 0 2026-12-05 09:00:01 ./public_html/\n-rw-r--r-- 0/0 3 2026-12-05 09:00:01 ./public_html/a.php\n");
        assert_eq!(members(&e, &["public_html".into()]).unwrap(), vec!["./public_html"]);
        assert_eq!(members(&e, &["public_html/a.php".into()]).unwrap(), vec!["./public_html/a.php"]);
        assert!(members(&e, &["nope".into()]).is_err());
        assert!(members(&e, &["../etc".into()]).is_err());
    }

    #[test]
    fn age_round_trip() {
        let dir = crate::testutil::tempdir("fb-age");
        let src = dir.join("a.txt");
        std::fs::write(&src, b"hello backup").unwrap();
        encrypt_file(&src, &dir.join("a.age"), "correct horse battery").unwrap();
        let enc = std::fs::read(dir.join("a.age")).unwrap();
        assert!(enc.starts_with(b"age-encryption.org/v1"));
        decrypt_file(&dir.join("a.age"), &dir.join("b.txt"), "correct horse battery").unwrap();
        assert_eq!(std::fs::read(dir.join("b.txt")).unwrap(), b"hello backup");
        assert!(decrypt_file(&dir.join("a.age"), &dir.join("c.txt"), "wrong passphrase!").is_err());
        assert_eq!(decrypt_bytes(&enc, "correct horse battery").unwrap(), b"hello backup");
        assert_eq!(sha256_file(&src).unwrap(), crate::s3::sha_hex(b"hello backup"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn pipe_works() {
        let dir = crate::testutil::tempdir("fb-pipe");
        let out = dir.join("x.zst");
        let mut a = proc("printf");
        a.arg("abc");
        if sys::which("zstd").is_some() {
            pipe(a, zstd_to(&out, 3, 1), 30).await.unwrap();
            let o = unzstd(&out).output().await.unwrap();
            assert_eq!(o.stdout, b"abc");
        }
        let mut a = proc("false");
        a.arg("x");
        assert!(pipe(a, proc("cat"), 30).await.is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn local_dir_remote_round_trip() {
        // a set uploaded to a "dir" destination, listed, fetched back (decrypted, hashes checked), pruned
        let root = crate::testutil::tempdir("fb-remote");
        let set = "20261205-020000";
        let setdir = root.join("local").join(set);
        std::fs::create_dir_all(&setdir).unwrap();
        std::fs::write(setdir.join("site-a.tar.zst"), b"archive bytes").unwrap();
        let item = Item {
            kind: "site".into(),
            name: "a".into(),
            file: "site-a.tar.zst".into(),
            size: 13,
            sha256: sha256_file(&setdir.join("site-a.tar.zst")).unwrap(),
            ok: true,
            error: None,
            consistent: true,
            meta: json!({}),
        };
        let m = Manifest {
            version: 1,
            id: set.into(),
            hostname: "h".into(),
            public_ipv4: String::new(),
            cockpit_version: "t".into(),
            started_at: 1,
            finished_at: Some(2),
            status: SetStatus::Ok,
            items: vec![item],
            total_size: 13,
            encrypted: true,
            platform: None,
        };
        std::fs::write(setdir.join("manifest.json"), serde_json::to_vec(&m).unwrap()).unwrap();
        let dest = Dest { id: 1, spec: fb::DestSpec::Dir { path: root.join("remote").display().to_string() }, host_key_fp: None };
        let up = upload(&setdir, &m, &dest, Some("a long passphrase"), &Log::none()).await;
        assert_eq!(up["ok"], true, "{up}");
        let (remote, _) = Remote::open(&dest).await.unwrap();
        let layout = remote_layout(&remote).await.unwrap();
        let files = &layout[set];
        assert!(files.iter().any(|(f, _)| f == "site-a.tar.zst.age"));
        assert!(files.iter().any(|(f, _)| f == "index.json"));
        let out = root.join("fetched");
        std::fs::create_dir_all(&out).unwrap();
        let back = fetch_into(&remote, &host_folder(), set, Some("a long passphrase"), &out, &Log::none()).await.unwrap();
        assert_eq!(back.items.len(), 1);
        assert_eq!(std::fs::read(out.join(set).join("site-a.tar.zst")).unwrap(), b"archive bytes");
        let wrong = fetch_into(&remote, &host_folder(), set, Some("not the passphrase"), &root.join("f2"), &Log::none()).await;
        assert!(wrong.is_err());
        delete_remote_set(&remote, set, files).await.unwrap();
        assert!(remote_layout(&remote).await.unwrap().is_empty());
        std::fs::remove_dir_all(root).unwrap();
    }
}
