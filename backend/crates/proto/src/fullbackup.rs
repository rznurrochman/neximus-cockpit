//! Full server backup (phase 7, docs/API.md "Full server backup"): the shapes shared by the API and the agent,
//! naming and validation rules, and the GFS retention rule. A *set* is one run: a directory
//! `/var/lib/neximus/backups/full/<YYYYMMDD-HHMMSS>/` (WIB time) holding `manifest.json` and one archive per item.
use crate::platform::{Family, Platform};
use crate::validate::{self, V};
use crate::DbEngine;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const FULL_DIR: &str = "/var/lib/neximus/backups/full";
/// SSH key and pinned host keys for SFTP destinations.
pub const SSH_DIR: &str = "/var/lib/neximus/backup-ssh";
/// Asia/Jakarta has no daylight saving time.
pub const WIB_OFFSET: i64 = 7 * 3600;
/// Sets whose run failed completely are removed after this long.
pub const ERROR_SET_MAX_AGE: i64 = 3 * 86400;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Scope {
    pub sites: bool,
    pub databases: bool,
    pub docker: bool,
    pub volumes: bool,
    pub mail: bool,
    pub config: bool,
}

impl Default for Scope {
    fn default() -> Self {
        Scope { sites: true, databases: true, docker: true, volumes: true, mail: true, config: true }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Exclude {
    pub sites: Vec<String>,
    pub stacks: Vec<String>,
    pub volumes: Vec<String>,
}

/// Grandfather-father-son retention: newest set of each of the last `daily` days, `weekly` ISO weeks and
/// `monthly` months.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Gfs {
    pub daily: u32,
    pub weekly: u32,
    pub monthly: u32,
}

impl Default for Gfs {
    fn default() -> Self {
        Gfs { daily: 7, weekly: 4, monthly: 6 }
    }
}

impl Gfs {
    pub fn check(&self) -> V {
        if self.daily > 366 || self.weekly > 260 || self.monthly > 120 {
            return Err("Retention: at most 366 daily, 260 weekly, 120 monthly copies.".into());
        }
        if self.daily + self.weekly + self.monthly == 0 {
            return Err("Retention keeps nothing: set at least one daily, weekly or monthly copy.".into());
        }
        Ok(())
    }
}

/// A site to archive (its folder is `paths::site_dir(owner, name)`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteSrc {
    pub name: String,
    pub owner: String,
}

/// A database the panel manages (others found on the server are archived too, flagged unmanaged).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbSrc {
    pub engine: DbEngine,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackSrc {
    pub name: String,
    pub dir: String,
}

/// Where uploaded copies go. Secrets travel to the agent in the op (never logged), not stored by it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum DestSpec {
    S3 {
        endpoint: String,
        #[serde(default)]
        region: String,
        bucket: String,
        #[serde(default)]
        prefix: String,
        access_key: String,
        secret_key: String,
        #[serde(default)]
        path_style: bool,
    },
    Sftp {
        host: String,
        #[serde(default = "ssh_port")]
        port: u16,
        user: String,
        path: String,
    },
    /// a local folder with the remote layout (disaster recovery from a copied bucket/disk; not offered by the API)
    Dir { path: String },
}

fn ssh_port() -> u16 {
    22
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dest {
    pub id: i64,
    pub spec: DestSpec,
    /// SFTP: the pinned host key fingerprint (SHA256:...); None = pin on first contact
    #[serde(default)]
    pub host_key_fp: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunSpec {
    /// set id (YYYYMMDD-HHMMSS, WIB) chosen by the API
    pub id: String,
    pub scope: Scope,
    pub exclude: Exclude,
    pub sites: Vec<SiteSrc>,
    pub databases: Vec<DbSrc>,
    pub stacks: Vec<StackSrc>,
    /// age passphrase for uploaded copies (None = upload unencrypted)
    pub passphrase: Option<String>,
    pub destinations: Vec<Dest>,
    pub retention: Gfs,
    pub local_retention: Gfs,
    pub public_ipv4: String,
    pub cockpit_version: String,
    /// zstd level 1-19 and threads 1-16
    pub level: u32,
    pub threads: u32,
}

/// Where extracted files go.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "to", rename_all = "lowercase")]
pub enum ExtractTo {
    /// packed as a .tar.zst in the downloads folder
    Download,
    /// back where they came from (sites, stacks, volumes, mail only)
    Original,
    /// a folder inside an owner's files scope ("root" = the whole server)
    Folder { owner: String, folder: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RestoreMode {
    Original,
    New,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SetStatus {
    Ok,
    Partial,
    Error,
    Running,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Item {
    /// site | database | db-globals | stack | volume | container-db | mail-vmail | mail-db | mail-config | config
    pub kind: String,
    pub name: String,
    pub file: String,
    pub size: u64,
    pub sha256: String,
    pub ok: bool,
    pub error: Option<String>,
    /// false = archived while in use (e.g. a database container's data volume)
    pub consistent: bool,
    #[serde(default)]
    pub meta: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Manifest {
    pub version: u32,
    pub id: String,
    pub hostname: String,
    pub public_ipv4: String,
    pub cockpit_version: String,
    pub started_at: i64,
    pub finished_at: Option<i64>,
    pub status: SetStatus,
    pub items: Vec<Item>,
    pub total_size: u64,
    pub encrypted: bool,
    /// the system the set was taken on (absent in sets of release 0.2 and older: Debian/Ubuntu); restore-server.sh
    /// refuses a set of another family
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<SetPlatform>,
}

/// The distribution of the server a set comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetPlatform {
    pub family: Family,
    /// os-release ID (ubuntu, rocky, arch...)
    pub id: String,
    #[serde(default)]
    pub version_id: String,
    #[serde(default)]
    pub pretty: String,
}

impl SetPlatform {
    pub fn of(p: &Platform) -> SetPlatform {
        SetPlatform { family: p.family, id: p.id.clone(), version_id: p.version_id.clone(), pretty: p.pretty.clone() }
    }
}

impl Manifest {
    pub fn item(&self, file: &str) -> Option<&Item> {
        self.items.iter().find(|i| i.file == file)
    }

    /// ok when every item is, partial when some are, error when none is (or nothing ran)
    pub fn compute_status(items: &[Item]) -> SetStatus {
        let ok = items.iter().filter(|i| i.ok).count();
        if items.is_empty() || ok == 0 {
            SetStatus::Error
        } else if ok == items.len() {
            SetStatus::Ok
        } else {
            SetStatus::Partial
        }
    }
}

/// The small unencrypted file uploaded last next to a set: lets the panel list, verify and prune remote sets
/// without the passphrase.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteIndex {
    pub id: String,
    pub hostname: String,
    pub status: SetStatus,
    pub finished_at: i64,
    pub encrypted: bool,
    /// remote file name (with .age when encrypted) and its size there
    pub files: Vec<RemoteFile>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteFile {
    pub name: String,
    pub size: u64,
}

// ------------------------------------------------------------------ what the configuration archive holds

/// The folder inside `config.tar.zst` with the panel's online database copies and the recorded command outputs.
pub const CONFIG_EXTRA: &str = "cockpit-extra";

/// Debian/Ubuntu: the configuration archive of release 0.2 (unchanged).
const DEBIAN_CONFIG_PATHS: &[&str] = &[
    "etc/neximus",
    "var/lib/neximus",
    "etc/nginx",
    "etc/letsencrypt",
    "etc/php",
    "etc/mysql",
    "etc/postgresql",
    "etc/pure-ftpd",
    "etc/ufw",
    "etc/fail2ban",
    "etc/cron.d",
    "var/spool/cron",
    "etc/ssh/sshd_config",
    "etc/ssh/sshd_config.d",
    "etc/docker/daemon.json",
    "etc/apache2",
    "usr/local/lsws/conf",
    "usr/local/lsws/lsphp85/etc",
    "var/lib/neximus-webmail",
    "etc/hosts",
    "etc/hostname",
];

/// The PostgreSQL files worth keeping where the configuration sits in the data directory (RHEL, Arch).
const PG_CONF_FILES: &[&str] = &["postgresql.conf", "postgresql.auto.conf", "pg_hba.conf", "pg_ident.conf", "conf.d"];

/// Paths of the server configuration archive (relative to /; missing ones are skipped by the agent).
pub fn config_paths(p: &Platform) -> Vec<String> {
    if p.family == Family::Debian {
        return DEBIAN_CONFIG_PATHS.iter().map(|s| s.to_string()).collect();
    }
    let rel = |s: &str| s.trim_start_matches('/').to_string();
    let (my_cnf, my_dir) = p.mysql_conf();
    let pg = p.pg("");
    let mut v: Vec<String> = ["etc/neximus", "var/lib/neximus", "etc/nginx", "etc/letsencrypt"].iter().map(|s| s.to_string()).collect();
    // PHP: Remi SCL keeps every version under /etc/opt/remi/php<XY>; Arch has /etc/php and /etc/php-legacy
    match p.family {
        Family::Rhel => v.push("etc/opt/remi".into()),
        _ => v.extend(["etc/php".to_string(), "etc/php-legacy".into()]),
    }
    v.push(rel(my_cnf));
    v.push(rel(my_dir));
    v.extend(PG_CONF_FILES.iter().map(|f| rel(&format!("{}/{f}", pg.conf_dir))));
    v.push(rel(&pg.tls_dir));
    let fw = match p.firewall() {
        crate::platform::FirewallKind::Firewalld => "etc/firewalld",
        crate::platform::FirewallKind::Ufw => "etc/ufw",
    };
    v.extend(["etc/pure-ftpd", fw, "etc/fail2ban", "etc/cron.d", "var/spool/cron", "etc/ssh/sshd_config", "etc/ssh/sshd_config.d", "etc/docker/daemon.json", "etc/httpd"].iter().map(|s| s.to_string()));
    if p.family == Family::Rhel {
        v.extend(["usr/local/lsws/conf", "usr/local/lsws/lsphp85/etc"].iter().map(|s| s.to_string()));
    }
    v.extend(["var/lib/neximus-webmail", "etc/hosts", "etc/hostname"].iter().map(|s| s.to_string()));
    // repositories and package manager settings (dnf-automatic, versionlock; pacman mirrors and hooks, not its keyring)
    match p.family {
        Family::Rhel => v.extend(["etc/yum.repos.d", "etc/pki/rpm-gpg", "etc/dnf"].iter().map(|s| s.to_string())),
        _ => v.extend(["etc/pacman.conf", "etc/pacman.d/mirrorlist", "etc/pacman.d/hooks"].iter().map(|s| s.to_string())),
    }
    v
}

/// Paths of `mail-config.tar.zst` (besides the DKIM key folder). RHEL 8 keeps Redis in /etc/redis.conf, RHEL 10 and
/// Arch run Valkey.
pub fn mail_config_paths(p: &Platform) -> Vec<&'static str> {
    let mut v = vec!["etc/postfix", "etc/dovecot", "etc/rspamd", "etc/pki/dovecot", "etc/opendkim", "etc/redis"];
    if p.family != Family::Debian {
        v.extend(["etc/redis.conf", "etc/valkey"]);
    }
    v
}

/// A command whose output is kept in `cockpit-extra/<file>` of the configuration archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub file: &'static str,
    pub argv: Vec<&'static str>,
}

fn record(file: &'static str, argv: &[&'static str]) -> Record {
    Record { file, argv: argv.to_vec() }
}

/// What the configuration archive records about the system: the package lists (restore-server.sh reinstalls them),
/// and on RHEL with SELinux on, the local SELinux customizations (`semanage export`, put back with `semanage import`).
/// Debian: dpkg-selections.txt and apt-manual.txt, as before the port.
pub fn config_records(p: &Platform, selinux_enabled: bool) -> Vec<Record> {
    match p.family {
        Family::Debian => vec![record("dpkg-selections.txt", &["dpkg", "--get-selections"]), record("apt-manual.txt", &["apt-mark", "showmanual"])],
        Family::Rhel => {
            let mut v = vec![
                // every package with its version (reference)
                record("rpm-packages.txt", &["rpm", "-qa", "--qf", "%{NAME}\t%{EPOCH}:%{VERSION}-%{RELEASE}.%{ARCH}\n"]),
                // what was installed on purpose (the list restore-server.sh installs); -C: no network, no cache needed
                record("dnf-userinstalled.txt", &["dnf", "-q", "-C", "repoquery", "--userinstalled", "--qf", "%{name}"]),
            ];
            if selinux_enabled {
                v.push(record("selinux-local.txt", &["semanage", "export"]));
            }
            v
        }
        Family::Arch => vec![record("pacman-explicit.txt", &["pacman", "-Qqe"]), record("pacman-foreign.txt", &["pacman", "-Qqm"])],
    }
}

// ------------------------------------------------------------------ names

/// Set id of a unix time: YYYYMMDD-HHMMSS in WIB.
pub fn set_id(unix: i64) -> String {
    let (y, mo, d, h, mi, s) = civil(unix + WIB_OFFSET);
    format!("{y:04}{mo:02}{d:02}-{h:02}{mi:02}{s:02}")
}

/// Unix time of a set id (inverse of `set_id`).
pub fn parse_set_id(id: &str) -> Option<i64> {
    let b = id.as_bytes();
    if b.len() != 15 || b[8] != b'-' || !id.chars().enumerate().all(|(i, c)| i == 8 || c.is_ascii_digit()) {
        return None;
    }
    let n = |r: std::ops::Range<usize>| id[r].parse::<i64>().ok();
    let (y, mo, d, h, mi, s) = (n(0..4)?, n(4..6)?, n(6..8)?, n(9..11)?, n(11..13)?, n(13..15)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || s > 59 {
        return None;
    }
    Some(days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + s - WIB_OFFSET)
}

pub fn check_set_id(id: &str) -> V {
    if parse_set_id(id).is_none() {
        return Err(format!("\"{id}\" is not a backup set."));
    }
    Ok(())
}

/// Archive file names inside a set: letters, digits, . _ - ; no leading dot; known suffix.
pub fn check_item_file(f: &str) -> V {
    let ok = !f.is_empty()
        && f.len() <= 200
        && !f.starts_with('.')
        && f.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
        && (f.ends_with(".tar.zst") || f.ends_with(".sql.zst") || f.ends_with(".sqlite.zst") || f == "manifest.json");
    if !ok {
        return Err(format!("\"{f}\" is not a backup file."));
    }
    Ok(())
}

/// Download names (extracted selections): extract-<set>-<token>.tar.zst
pub fn check_download_name(f: &str) -> V {
    let ok = f.starts_with("extract-") && f.ends_with(".tar.zst") && f.len() <= 120 && f.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c));
    if !ok {
        return Err("Invalid download name.".into());
    }
    Ok(())
}

/// A name made safe for a file name: [A-Za-z0-9_.-], others become '_', at most 80 chars.
pub fn safe_part(s: &str) -> String {
    let mut out: String = s.chars().map(|c| if c.is_ascii_alphanumeric() || "_.-".contains(c) { c } else { '_' }).collect();
    out = out.trim_start_matches('.').to_string();
    out.truncate(80);
    if out.is_empty() {
        out.push('_');
    }
    out
}

/// `<prefix>-<safe name>.<ext>`, unique among `taken` (adds -2, -3...).
pub fn item_file(prefix: &str, name: &str, ext: &str, taken: &[String]) -> String {
    let base = format!("{prefix}-{}", safe_part(name));
    let mut f = format!("{base}.{ext}");
    let mut n = 2;
    while taken.contains(&f) {
        f = format!("{base}-{n}.{ext}");
        n += 1;
    }
    f
}

/// Database names as found on a server (dumped and restored by name, never pasted into a shell).
pub fn check_found_db_name(v: &str) -> V {
    let ok = !v.is_empty() && v.len() <= 64 && v.chars().all(|c| c.is_ascii_alphanumeric() || "_-$".contains(c));
    if !ok {
        return Err(format!("\"{v}\" is not a database name the backup handles."));
    }
    Ok(())
}

/// Docker volume names.
pub fn check_volume_name(v: &str) -> V {
    let ok = !v.is_empty()
        && v.len() <= 128
        && v.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && v.chars().all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c));
    if !ok {
        return Err(format!("\"{v}\" is not a Docker volume name."));
    }
    Ok(())
}

/// Docker container names (no leading slash).
pub fn check_container_name(v: &str) -> V {
    check_volume_name(v).map_err(|_| format!("\"{v}\" is not a container name."))
}

/// Absolute folders outside system trees (stack folders: /www/dk_master/x, /opt/app, /var/lib/neximus/stacks/x).
pub fn check_abs_dir(v: &str) -> V {
    const DENY: &[&str] = &["/", "/etc", "/proc", "/sys", "/dev", "/boot", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/run", "/var", "/root", "/tmp"];
    let ok = v.starts_with('/')
        && v.len() < 400
        && !v.ends_with('/')
        && !v.split('/').skip(1).any(|c| c.is_empty() || c == "." || c == "..")
        && !v.chars().any(|c| c.is_control() || c == '\\')
        && v.split('/').filter(|c| !c.is_empty()).count() >= 2
        && !DENY.contains(&v)
        && !["/proc/", "/sys/", "/dev/", "/boot/", "/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/run/"].iter().any(|p| v.starts_with(p));
    if !ok {
        return Err(format!("\"{v}\" is not a folder the backup may use."));
    }
    Ok(())
}

/// Paths picked inside an archive: relative, no "..", no empty components, printable.
pub fn check_extract_path(p: &str) -> V {
    let t = p.trim_start_matches("./");
    let ok = !p.is_empty()
        && p.len() <= 1024
        && !p.starts_with('/')
        && !t.is_empty()
        && !t.split('/').any(|c| c == ".." || c == ".")
        && !t.trim_end_matches('/').split('/').any(|c| c.is_empty())
        && !p.chars().any(|c| c.is_control() || c == '\\');
    if !ok {
        return Err(format!("\"{p}\" is not a path inside the archive."));
    }
    Ok(())
}

pub fn check_mailbox(v: &str) -> V {
    crate::ops::mail_address(v)
}

impl DestSpec {
    pub fn check(&self) -> V {
        match self {
            DestSpec::S3 { endpoint, region, bucket, prefix, access_key, secret_key, .. } => {
                let host = endpoint.strip_prefix("https://").or_else(|| endpoint.strip_prefix("http://")).ok_or("S3 endpoint: https://host[:port]")?;
                let host = host.trim_end_matches('/');
                let h = host.rsplit_once(':').filter(|(_, p)| p.parse::<u16>().is_ok()).map(|(h, _)| h).unwrap_or(host);
                if h.parse::<std::net::IpAddr>().is_err() {
                    validate::domain(h).map_err(|_| "S3 endpoint: https://host[:port]".to_string())?;
                }
                if !region.is_empty() && (region.len() > 40 || !region.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')) {
                    return Err("S3 region: letters, digits and -.".into());
                }
                let bucket_ok = (3..=63).contains(&bucket.len())
                    && bucket.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '.')
                    && !bucket.starts_with(['-', '.']);
                if !bucket_ok {
                    return Err("S3 bucket: 3-63 lower-case letters, digits, - and .".into());
                }
                check_remote_path(prefix, true)?;
                if access_key.is_empty() || access_key.len() > 128 || !access_key.chars().all(|c| c.is_ascii_graphic()) {
                    return Err("S3 access key is missing or invalid.".into());
                }
                if secret_key.is_empty() || secret_key.len() > 256 || !secret_key.chars().all(|c| c.is_ascii_graphic()) {
                    return Err("S3 secret key is missing or invalid.".into());
                }
                Ok(())
            }
            DestSpec::Sftp { host, port, user, path } => {
                if host.parse::<std::net::IpAddr>().is_err() {
                    validate::domain(host).map_err(|_| "SFTP host: a host name or IP address.".to_string())?;
                }
                if *port == 0 {
                    return Err("SFTP port 1-65535.".into());
                }
                let user_ok = !user.is_empty() && user.len() <= 32 && user.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)) && !user.starts_with('-');
                if !user_ok {
                    return Err("SFTP user: letters, digits, . _ -".into());
                }
                check_remote_path(path, false)
            }
            DestSpec::Dir { path } => {
                if !path.starts_with('/') {
                    return Err("Folder: an absolute path.".into());
                }
                check_remote_path(path.trim_start_matches('/'), true)
            }
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            DestSpec::S3 { .. } => "s3",
            DestSpec::Sftp { .. } => "sftp",
            DestSpec::Dir { .. } => "dir",
        }
    }
}

/// Remote folder/prefix: [A-Za-z0-9._/-] (and ~ for SFTP homes), no "..", no spaces or quotes (SFTP batch files).
pub fn check_remote_path(p: &str, may_be_empty: bool) -> V {
    if p.is_empty() {
        return if may_be_empty { Ok(()) } else { Err("Remote folder is required.".into()) };
    }
    let ok = p.len() <= 300
        && p.chars().all(|c| c.is_ascii_alphanumeric() || "._/-~".contains(c))
        && !p.split('/').any(|c| c == ".." || c == ".")
        && !p.starts_with('-');
    if !ok {
        return Err("Remote folder: letters, digits, . _ - / only.".into());
    }
    Ok(())
}

impl RunSpec {
    pub fn check(&self) -> V {
        check_set_id(&self.id)?;
        if self.sites.len() > 5000 || self.databases.len() > 5000 || self.stacks.len() > 1000 || self.destinations.len() > 10 {
            return Err("Too many items.".into());
        }
        for s in &self.sites {
            validate::slug(&s.name)?;
            validate::owner(&s.owner)?;
        }
        for d in &self.databases {
            check_found_db_name(&d.name)?;
        }
        for s in &self.stacks {
            check_abs_dir(&s.dir)?;
            if s.name.is_empty() || s.name.len() > 100 || s.name.chars().any(|c| c.is_control()) {
                return Err("Bad stack name.".into());
            }
        }
        for v in self.exclude.volumes.iter() {
            check_volume_name(v)?;
        }
        if self.exclude.sites.len() + self.exclude.stacks.len() + self.exclude.volumes.len() > 5000 {
            return Err("Too many exclusions.".into());
        }
        if let Some(p) = &self.passphrase {
            check_passphrase(p)?;
        }
        for d in &self.destinations {
            d.check()?;
        }
        self.retention.check()?;
        self.local_retention.check()?;
        if !(1..=19).contains(&self.level) || !(1..=16).contains(&self.threads) {
            return Err("zstd level 1-19, threads 1-16.".into());
        }
        Ok(())
    }
}

impl Dest {
    pub fn check(&self) -> V {
        self.spec.check()?;
        if let Some(fp) = &self.host_key_fp {
            if fp.len() > 120 || !fp.chars().all(|c| c.is_ascii_alphanumeric() || "+/=:".contains(c)) {
                return Err("Bad host key fingerprint.".into());
            }
        }
        Ok(())
    }
}

pub fn check_passphrase(p: &str) -> V {
    if p.len() < 12 || p.len() > 256 || p.chars().any(|c| c.is_control()) {
        return Err("The encryption passphrase needs 12-256 characters.".into());
    }
    Ok(())
}

// ------------------------------------------------------------------ retention

/// What GFS keeps from `sets` = (id, unix time, status). `newest` successful set always stays; `error` sets never
/// count and are dropped after ERROR_SET_MAX_AGE; running sets are never touched.
pub fn gfs_keep(sets: &[(String, i64, SetStatus)], g: &Gfs, now: i64) -> Vec<String> {
    let mut v: Vec<&(String, i64, SetStatus)> = sets.iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.0.cmp(&a.0)));
    let mut keep: Vec<String> = Vec::new();
    let (mut days, mut weeks, mut months): (Vec<i64>, Vec<i64>, Vec<i64>) = (vec![], vec![], vec![]);
    let newest_ok = v.iter().find(|s| s.2 == SetStatus::Ok).or_else(|| v.iter().find(|s| s.2 == SetStatus::Partial)).map(|s| s.0.clone());
    for (id, t, st) in v {
        match st {
            SetStatus::Running => {
                keep.push(id.clone());
                continue;
            }
            SetStatus::Error => {
                if now - t < ERROR_SET_MAX_AGE {
                    keep.push(id.clone());
                }
                continue;
            }
            _ => {}
        }
        let local = t + WIB_OFFSET;
        let day = local.div_euclid(86400);
        let week = iso_week_key(day);
        let (y, m, ..) = civil(local);
        let month = y * 12 + m;
        let mut k = Some(id) == newest_ok.as_ref();
        if !days.contains(&day) && (days.len() as u32) < g.daily {
            days.push(day);
            k = true;
        }
        if !weeks.contains(&week) && (weeks.len() as u32) < g.weekly {
            weeks.push(week);
            k = true;
        }
        if !months.contains(&month) && (months.len() as u32) < g.monthly {
            months.push(month);
            k = true;
        }
        if k {
            keep.push(id.clone());
        }
    }
    keep
}

/// ISO week number key (monday-based weeks; the week containing the day): days since epoch of that monday.
fn iso_week_key(day: i64) -> i64 {
    // 1970-01-01 was a Thursday: weekday 0 = Monday
    let weekday = (day + 3).rem_euclid(7);
    day - weekday
}

// ------------------------------------------------------------------ calendar helpers

pub fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// (year, month, day, hour, minute, second) of a unix time (UTC; add WIB_OFFSET for WIB).
pub fn civil(t: i64) -> (i64, i64, i64, i64, i64, i64) {
    let days = t.div_euclid(86400);
    let secs = t.rem_euclid(86400);
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d, secs / 3600, secs % 3600 / 60, secs % 60)
}

// ------------------------------------------------------------------ tar listings

/// One entry of `tar -t -v --full-time --numeric-owner`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TarEntry {
    /// as stored (e.g. "./a/b" or "etc/nginx/x"), directories without the trailing slash
    pub member: String,
    /// shown to users: member without "./"
    pub path: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub size: u64,
    pub mtime: i64,
}

/// Parse a verbose tar listing. Lines that do not parse are skipped.
pub fn parse_tar_listing(text: &str) -> Vec<TarEntry> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut rest = line;
        let mut fields = Vec::with_capacity(5);
        for _ in 0..5 {
            rest = rest.trim_start();
            let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
            if end == 0 {
                break;
            }
            fields.push(&rest[..end]);
            rest = &rest[end..];
        }
        if fields.len() < 5 {
            continue;
        }
        let name = rest.strip_prefix(' ').unwrap_or(rest);
        if name.is_empty() {
            continue;
        }
        let kind = match fields[0].chars().next() {
            Some('d') => "dir",
            Some('l') => "link",
            Some('h') => "link",
            Some('-') => "file",
            _ => "other",
        };
        let member = match kind {
            "link" => name.split(" -> ").next().unwrap_or(name).split(" link to ").next().unwrap_or(name),
            _ => name,
        };
        let member = member.trim_end_matches('/').to_string();
        if member.is_empty() || member == "." {
            continue;
        }
        let size = fields[2].parse().unwrap_or(0);
        let mtime = parse_tar_time(fields[3], fields[4]).unwrap_or(0);
        let path = member.trim_start_matches("./").to_string();
        out.push(TarEntry { member, path, kind: kind.to_string(), size, mtime });
    }
    out
}

/// "2026-12-05" "09:00:01" (local time of the archive's machine; we treat it as WIB) → unix
fn parse_tar_time(date: &str, time: &str) -> Option<i64> {
    let d: Vec<i64> = date.split('-').filter_map(|x| x.parse().ok()).collect();
    let t: Vec<i64> = time.split(':').filter_map(|x| x.split('.').next()?.parse().ok()).collect();
    if d.len() != 3 || t.len() != 3 {
        return None;
    }
    Some(days_from_civil(d[0], d[1], d[2]) * 86400 + t[0] * 3600 + t[1] * 60 + t[2] - WIB_OFFSET)
}

/// Direct children of `dir` ("" = top) in a listing; folders only implied by deeper entries are added.
pub fn tree_children(entries: &[TarEntry], dir: &str) -> Vec<TarEntry> {
    let dir = dir.trim_matches('/');
    let prefix = if dir.is_empty() { String::new() } else { format!("{dir}/") };
    let dot = entries.first().is_some_and(|e| e.member.starts_with("./"));
    let mut out: Vec<TarEntry> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for e in entries {
        let Some(rest) = e.path.strip_prefix(&prefix) else { continue };
        if rest.is_empty() {
            continue;
        }
        match rest.split_once('/') {
            None => {
                if seen.insert(rest.to_string()) {
                    out.push(e.clone());
                } else if let Some(x) = out.iter_mut().find(|x| x.path == e.path) {
                    *x = e.clone();
                }
            }
            Some((first, _)) => {
                if seen.insert(first.to_string()) {
                    let path = format!("{prefix}{first}");
                    let member = if dot { format!("./{path}") } else { path.clone() };
                    out.push(TarEntry { member, path, kind: "dir".into(), size: 0, mtime: 0 });
                }
            }
        }
    }
    out.sort_by(|a, b| (a.kind != "dir").cmp(&(b.kind != "dir")).then_with(|| a.path.cmp(&b.path)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(y: i64, mo: i64, d: i64, h: i64) -> i64 {
        days_from_civil(y, mo, d) * 86400 + h * 3600 - WIB_OFFSET
    }

    #[test]
    fn ids_round_trip() {
        let now = t(2026, 12, 5, 2) + 17;
        assert_eq!(set_id(now), "20261205-020017");
        assert_eq!(parse_set_id("20261205-020017"), Some(now));
        assert!(parse_set_id("2026125-020017").is_none());
        assert!(parse_set_id("20261305-020017").is_none());
        assert!(check_set_id("../etc").is_err());
        assert_eq!(civil(0), (1970, 1, 1, 0, 0, 0));
        assert_eq!(civil(951868800), (2000, 3, 1, 0, 0, 0));
    }

    #[test]
    fn names() {
        assert_eq!(safe_part("my site/../x"), "my_site_.._x");
        let taken = vec!["db-mariadb-shop.sql.zst".to_string()];
        assert_eq!(item_file("db-mariadb", "shop", "sql.zst", &taken), "db-mariadb-shop-2.sql.zst");
        assert!(check_item_file("site-a.tar.zst").is_ok());
        assert!(check_item_file("../a.tar.zst").is_err());
        assert!(check_item_file(".a.tar.zst").is_err());
        assert!(check_item_file("a.sh").is_err());
        assert!(check_download_name("extract-20261205-020017-abc.tar.zst").is_ok());
        assert!(check_download_name("../x.tar.zst").is_err());
        assert!(check_volume_name("acme-erp_pgdata").is_ok());
        assert!(check_volume_name("-x").is_err());
        assert!(check_found_db_name("sql_webma_p5s1n9").is_ok());
        assert!(check_found_db_name("a;b").is_err());
        assert!(check_abs_dir("/www/dk_master/neximus").is_ok());
        assert!(check_abs_dir("/etc").is_err());
        assert!(check_abs_dir("/usr/lib/x").is_err());
        assert!(check_abs_dir("/www/../etc").is_err());
        assert!(check_abs_dir("/www").is_err());
    }

    #[test]
    fn extract_paths() {
        assert!(check_extract_path("public_html/index.php").is_ok());
        assert!(check_extract_path("./public_html/").is_ok());
        assert!(check_extract_path("etc/nginx").is_ok());
        assert!(check_extract_path("/etc/passwd").is_err());
        assert!(check_extract_path("a/../../b").is_err());
        assert!(check_extract_path("..").is_err());
        assert!(check_extract_path("a//b").is_err());
        assert!(check_extract_path("").is_err());
        assert!(check_extract_path("./").is_err());
    }

    #[test]
    fn dests() {
        let s3 = DestSpec::S3 {
            endpoint: "https://acc.r2.cloudflarestorage.com".into(),
            region: "auto".into(),
            bucket: "backups".into(),
            prefix: "cockpit".into(),
            access_key: "AKID".into(),
            secret_key: "secret".into(),
            path_style: true,
        };
        assert!(s3.check().is_ok());
        let bad = DestSpec::Sftp { host: "backup.example.com".into(), port: 22, user: "u".into(), path: "a b".into() };
        assert!(bad.check().is_err());
        let ok = DestSpec::Sftp { host: "10.0.0.2".into(), port: 2222, user: "backup".into(), path: "backups/cockpit".into() };
        assert!(ok.check().is_ok());
        let j = serde_json::to_value(&ok).unwrap();
        assert_eq!(j["kind"], "sftp");
    }

    fn os(name: &str) -> Platform {
        let text = std::fs::read_to_string(format!("{}/tests/fixtures/os-release/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap();
        crate::platform::detect(&text).unwrap()
    }

    /// Debian/Ubuntu archive the same paths and records as release 0.2 (production sets stay comparable).
    #[test]
    fn debian_config_unchanged() {
        for name in ["ubuntu2204", "ubuntu2404", "debian12"] {
            let p = os(name);
            let v = config_paths(&p);
            assert_eq!(v, DEBIAN_CONFIG_PATHS.iter().map(|s| s.to_string()).collect::<Vec<_>>());
            assert_eq!(v.len(), 21);
            assert_eq!(&v[..5], ["etc/neximus", "var/lib/neximus", "etc/nginx", "etc/letsencrypt", "etc/php"]);
            assert_eq!(mail_config_paths(&p), ["etc/postfix", "etc/dovecot", "etc/rspamd", "etc/pki/dovecot", "etc/opendkim", "etc/redis"]);
            let r = config_records(&p, true);
            assert_eq!(r, [record("dpkg-selections.txt", &["dpkg", "--get-selections"]), record("apt-manual.txt", &["apt-mark", "showmanual"])]);
        }
    }

    #[test]
    fn rhel_config() {
        for name in ["rocky8", "alma9", "rocky10", "centos-stream9"] {
            let p = os(name);
            let v = config_paths(&p);
            for want in ["etc/neximus", "var/lib/neximus", "etc/nginx", "etc/opt/remi", "etc/my.cnf", "etc/my.cnf.d", "var/lib/pgsql/data/postgresql.conf", "var/lib/pgsql/data/pg_hba.conf", "var/lib/pgsql/data/conf.d", "var/lib/pgsql/cockpit-ssl", "etc/firewalld", "etc/httpd", "etc/yum.repos.d", "etc/pki/rpm-gpg", "etc/dnf", "usr/local/lsws/conf", "var/lib/neximus-webmail", "etc/cron.d", "var/spool/cron"] {
                assert!(v.contains(&want.to_string()), "{name}: {want}");
            }
            for not in ["etc/php", "etc/mysql", "etc/postgresql", "etc/ufw", "etc/apache2", "var/lib/pgsql/data", "etc/pacman.conf"] {
                assert!(!v.contains(&not.to_string()), "{name}: {not}");
            }
            assert!(v.iter().all(|x| !x.starts_with('/') && !x.is_empty()));
            assert!(mail_config_paths(&p).contains(&"etc/valkey") && mail_config_paths(&p).contains(&"etc/redis.conf"));
            let r = config_records(&p, false);
            assert_eq!(r.iter().map(|x| x.file).collect::<Vec<_>>(), ["rpm-packages.txt", "dnf-userinstalled.txt"]);
            assert_eq!(r[1].argv, ["dnf", "-q", "-C", "repoquery", "--userinstalled", "--qf", "%{name}"]);
            assert_eq!(r[0].argv[3], "%{NAME}\t%{EPOCH}:%{VERSION}-%{RELEASE}.%{ARCH}\n");
            let r = config_records(&p, true);
            assert_eq!(r.last().unwrap(), &record("selinux-local.txt", &["semanage", "export"]));
        }
    }

    #[test]
    fn arch_config() {
        let p = os("arch");
        let v = config_paths(&p);
        for want in ["etc/php", "etc/php-legacy", "etc/my.cnf", "etc/my.cnf.d", "var/lib/postgres/data/postgresql.conf", "var/lib/postgres/cockpit-ssl", "etc/ufw", "etc/httpd", "etc/pacman.conf", "etc/pacman.d/mirrorlist", "etc/pacman.d/hooks"] {
            assert!(v.contains(&want.to_string()), "{want}");
        }
        for not in ["etc/pacman.d", "etc/pacman.d/gnupg", "etc/opt/remi", "etc/firewalld", "usr/local/lsws/conf", "etc/yum.repos.d", "etc/mysql"] {
            assert!(!v.contains(&not.to_string()), "{not}");
        }
        let r = config_records(&p, true);
        assert_eq!(r, [record("pacman-explicit.txt", &["pacman", "-Qqe"]), record("pacman-foreign.txt", &["pacman", "-Qqm"])]);
        assert!(mail_config_paths(&p).contains(&"etc/valkey"));
        let sp = SetPlatform::of(&p);
        assert_eq!((sp.family, sp.id.as_str()), (Family::Arch, "arch"));
    }

    #[test]
    fn manifest_round_trip() {
        let m = Manifest {
            version: 1,
            id: "20261205-020000".into(),
            hostname: "h".into(),
            public_ipv4: "1.2.3.4".into(),
            cockpit_version: "0.1.0".into(),
            started_at: 1,
            finished_at: Some(2),
            status: SetStatus::Partial,
            items: vec![Item {
                kind: "site".into(),
                name: "shop".into(),
                file: "site-shop.tar.zst".into(),
                size: 10,
                sha256: "ab".into(),
                ok: true,
                error: None,
                consistent: true,
                meta: serde_json::json!({"owner": "andi"}),
            }],
            total_size: 10,
            encrypted: true,
            platform: None,
        };
        let s = serde_json::to_string(&m).unwrap();
        assert!(s.contains("\"status\":\"partial\""));
        assert!(!s.contains("platform"), "no platform: the manifest of release 0.2");
        let back: Manifest = serde_json::from_str(&s).unwrap();
        assert_eq!(back, m);
        // a set of a newer release (with its platform) still reads, and the other way round
        let mut m2 = m.clone();
        m2.platform = Some(SetPlatform { family: Family::Rhel, id: "rocky".into(), version_id: "9.5".into(), pretty: "Rocky Linux 9.5".into() });
        let s2 = serde_json::to_string(&m2).unwrap();
        assert!(s2.contains(r#""platform":{"family":"rhel","id":"rocky","version_id":"9.5","pretty":"Rocky Linux 9.5"}"#), "{s2}");
        assert_eq!(serde_json::from_str::<Manifest>(&s2).unwrap(), m2);
        let mut v: serde_json::Value = serde_json::from_str(&s2).unwrap();
        v["platform"] = serde_json::json!({"family": "arch", "id": "arch"});
        assert_eq!(serde_json::from_value::<Manifest>(v).unwrap().platform.unwrap().family, Family::Arch);
        assert_eq!(back.item("site-shop.tar.zst").unwrap().name, "shop");
        assert_eq!(Manifest::compute_status(&[]), SetStatus::Error);
    }

    #[test]
    fn gfs() {
        // one set per day at 02:00 WIB for 400 days
        let now = t(2026, 12, 5, 3);
        let mut sets = Vec::new();
        for i in 0..400 {
            let at = t(2026, 12, 5, 2) - i * 86400;
            sets.push((set_id(at), at, SetStatus::Ok));
        }
        let keep = gfs_keep(&sets, &Gfs::default(), now);
        // 7 daily + extra weekly (4 weeks, some overlap) + monthly (6, some overlap)
        assert!(keep.contains(&set_id(t(2026, 12, 5, 2))));
        assert!(keep.contains(&set_id(t(2026, 11, 29, 2))));
        assert!(!keep.contains(&set_id(t(2026, 11, 27, 2))), "{keep:?}");
        assert!(keep.len() <= 7 + 4 + 6 && keep.len() >= 12, "{}", keep.len());
        // oldest monthly: newest set of the 6th month back (July 2026 → 31 Jul)
        assert!(keep.contains(&set_id(t(2026, 7, 31, 2))), "{keep:?}");
        assert!(!keep.contains(&set_id(t(2026, 6, 30, 2))));

        // two runs on one day: the newer one counts
        let a = t(2026, 12, 5, 2);
        let b = t(2026, 12, 5, 14);
        let keep = gfs_keep(&[(set_id(a), a, SetStatus::Ok), (set_id(b), b, SetStatus::Ok)], &Gfs { daily: 1, weekly: 0, monthly: 0 }, b);
        assert_eq!(keep, vec![set_id(b)]);

        // errors: young ones stay, old ones go, never count; running stays; newest ok always stays
        let e1 = t(2026, 12, 4, 2);
        let e2 = t(2026, 11, 20, 2);
        let ok = t(2026, 10, 1, 2);
        let r = t(2026, 12, 5, 2);
        let keep = gfs_keep(
            &[(set_id(e1), e1, SetStatus::Error), (set_id(e2), e2, SetStatus::Error), (set_id(ok), ok, SetStatus::Ok), (set_id(r), r, SetStatus::Running)],
            &Gfs { daily: 1, weekly: 0, monthly: 0 },
            now,
        );
        assert!(keep.contains(&set_id(e1)));
        assert!(!keep.contains(&set_id(e2)));
        assert!(keep.contains(&set_id(ok)));
        assert!(keep.contains(&set_id(r)));
        assert!(Gfs { daily: 0, weekly: 0, monthly: 0 }.check().is_err());
    }

    #[test]
    fn iso_weeks() {
        // Monday 2026-11-30 and Sunday 2026-12-06 share a week; Monday 2026-12-07 starts the next
        let mon = days_from_civil(2026, 11, 30);
        assert_eq!(iso_week_key(mon), mon);
        assert_eq!(iso_week_key(days_from_civil(2026, 12, 6)), mon);
        assert_eq!(iso_week_key(days_from_civil(2026, 12, 7)), days_from_civil(2026, 12, 7));
    }

    #[test]
    fn tar_listing() {
        let text = "drwxr-xr-x 0/0               0 2026-12-05 09:00:01 ./\n\
drwxr-xr-x 1001/1001        0 2026-12-05 09:00:01 ./public_html/\n\
-rw-r--r-- 1001/1001     1234 2026-12-05 09:00:02 ./public_html/index.php\n\
lrwxrwxrwx 1001/1001        0 2026-12-05 09:00:03 ./current -> public_html\n\
hrw-r--r-- 1001/1001        0 2026-12-05 09:00:03 ./hard link to ./public_html/index.php\n\
-rw-r--r-- 0/0              5 2026-12-05 09:00:02 ./name with spaces.txt\n\
garbage\n";
        let e = parse_tar_listing(text);
        assert_eq!(e.len(), 5, "{e:?}");
        assert_eq!(e[0].path, "public_html");
        assert_eq!(e[0].kind, "dir");
        assert_eq!(e[1].size, 1234);
        assert_eq!(e[1].member, "./public_html/index.php");
        assert_eq!(e[1].mtime, t(2026, 12, 5, 9) + 2);
        assert_eq!(e[2].path, "current");
        assert_eq!(e[2].kind, "link");
        assert_eq!(e[3].path, "hard");
        assert_eq!(e[4].path, "name with spaces.txt");
        let top = tree_children(&e, "");
        assert_eq!(top.iter().map(|x| x.path.as_str()).collect::<Vec<_>>(), vec!["public_html", "current", "hard", "name with spaces.txt"]);
        let sub = tree_children(&e, "public_html");
        assert_eq!(sub.len(), 1);
        assert_eq!(sub[0].path, "public_html/index.php");
        // implied folders (archives without directory entries)
        let e2 = parse_tar_listing("-rw-r--r-- 0/0 3 2026-12-05 09:00:02 etc/nginx/nginx.conf\n");
        let top = tree_children(&e2, "");
        assert_eq!(top[0].path, "etc");
        assert_eq!(top[0].member, "etc");
        assert_eq!(top[0].kind, "dir");
    }
}
