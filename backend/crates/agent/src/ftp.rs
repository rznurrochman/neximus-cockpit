//! Pure-FTPd virtual users (puredb): one line per account in pureftpd.passwd, compiled into pureftpd.pdb.
//! Passwords go through `pure-pw` (stdin); migrated crypt hashes and the enable flag are written directly.
//! Line: login:hash:uid:gid:gecos:home:ul_bw:dl_bw:ul_ratio:dl_ratio:max_conn:quota_files:quota_size:
//!       allowed_local_ips:denied_local_ips:allowed_client_ips:denied_client_ips:time
//!
//! The server per family (`Platform::ftp()`, docs/PLATFORMS.md): Debian/Ubuntu the distribution package with one file
//! per option in /etc/pure-ftpd/conf; RHEL the EPEL package with one /etc/pure-ftpd/pure-ftpd.conf; Arch the
//! panel-managed container neximus-pure-ftpd (image neximus/pure-ftpd:current from packaging/pure-ftpd/Dockerfile,
//! Debian's package inside, so the Debian layout of /etc/pure-ftpd, bind-mounted). The PureDB files are the same
//! host paths everywhere; in the container case `pure-pw` runs from the image (`docker run --rm`), also while the
//! server is stopped. `configure()` is the single entry that writes the configuration and (re)starts the server.
use crate::cmd::{cmd, Run};
use crate::fsx;
use crate::log::Log;
use crate::sys::{self, R};
use cockpit_proto::platform::{FtpMode, Platform, PureConf, FTP_PASSIVE_PORTS};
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
    pure_pw(&["mkdb", paths::PUREFTPD_PDB, "-f", paths::PUREFTPD_PASSWD]).ok().await?;
    Ok(())
}

pub async fn upsert(login: &str, owner: &str, dir: &str, password: Option<&str>, hash: Option<&str>) -> R<Value> {
    if owner == "root" {
        return Err("FTP accounts belong to a tenant.".into());
    }
    ready().await?;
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
        pure_pw(&["useradd", login, "-u", &uid, "-g", &gid, "-d", &home_s, "-f", paths::PUREFTPD_PASSWD, "-m"]).stdin(format!("{pw}\n{pw}\n")).ok().await?;
    } else {
        pure_pw(&["usermod", login, "-u", &uid, "-g", &gid, "-d", &home_s, "-f", paths::PUREFTPD_PASSWD, "-m"]).ok().await?;
        if let Some(pw) = password {
            pure_pw(&["passwd", login, "-f", paths::PUREFTPD_PASSWD, "-m"]).stdin(format!("{pw}\n{pw}\n")).ok().await?;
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

// ------------------------------------------------------------------ the server: pure-pw, configuration, (re)start

/// Tag the panel puts on the image it builds (`neximus/pure-ftpd:current`), for people only: it runs the ID.
#[cfg(test)]
pub const IMAGE_TAG: &str = "current";
/// Where a container host keeps the Dockerfile, ftp-container.sh and the unit files (the units run the script there).
pub const CONTAINER_SHARE: &str = "/usr/local/share/neximus/pure-ftpd";
/// Copies the agent carries, so it can set the container up without the release tree.
const CONTAINER_FILES: [(&str, &str, u32); 5] = [
    ("Dockerfile", include_str!("../../../../packaging/pure-ftpd/Dockerfile"), 0o644),
    ("ftp-container.sh", include_str!("../../../../scripts/lib/ftp-container.sh"), 0o755),
    ("neximus-pure-ftpd.service", include_str!("../../../../packaging/systemd/neximus-pure-ftpd.service"), 0o644),
    ("neximus-pure-ftpd-rebuild.service", include_str!("../../../../packaging/systemd/neximus-pure-ftpd-rebuild.service"), 0o644),
    ("neximus-pure-ftpd-rebuild.timer", include_str!("../../../../packaging/systemd/neximus-pure-ftpd-rebuild.timer"), 0o644),
];

/// The image ID the build recorded (ftp-container.sh `_fc_record`). The server and pure-pw run this ID, never the
/// tag: a tenant with Docker access can point any tag at its own image (security review H1).
pub const IMAGE_ID_FILE: &str = "/usr/local/share/neximus/pure-ftpd/image-id";

/// A full image ID ("sha256:" + 64 hex) from the recorded file's text.
pub fn image_id_from(text: &str) -> Option<String> {
    let t = text.trim();
    let hex = t.strip_prefix("sha256:")?;
    (hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))).then(|| t.to_string())
}

fn recorded_image() -> Option<String> {
    std::fs::read_to_string(IMAGE_ID_FILE).ok().and_then(|t| image_id_from(&t))
}

/// The argument vector of `pure-pw ARGS`: the host's binary, or the image's against the host's /etc/pure-ftpd
/// (no network, no log; stdin passes through for the password).
pub fn pure_pw_argv(mode: &FtpMode, image_id: &str, args: &[&str]) -> Vec<String> {
    let mut v: Vec<String> = match mode {
        FtpMode::Native { .. } => vec!["pure-pw".into()],
        FtpMode::Container { .. } => {
            "docker run --rm -i --network none --log-driver none --entrypoint /usr/bin/pure-pw -v /etc/pure-ftpd:/etc/pure-ftpd"
                .split(' ')
                .map(String::from)
                .chain([image_id.to_string()])
                .collect()
        }
    };
    v.extend(args.iter().map(|a| a.to_string()));
    v
}

fn pure_pw(args: &[&str]) -> Run {
    // ready() refused a container host without a recorded image before any write
    let v = pure_pw_argv(&sys::platform().ftp(), &recorded_image().unwrap_or_default(), args);
    cmd(&v[0]).args(&v[1..])
}

/// Accounts can be written: pure-pw on the host, or Docker with the built image.
async fn ready() -> R<()> {
    match sys::platform().ftp() {
        FtpMode::Native { .. } => {
            if sys::which("pure-pw").is_none() {
                return Err("Pure-FTPd is not installed (System → Packages).".into());
            }
        }
        FtpMode::Container { .. } => {
            if sys::which("docker").is_none() {
                return Err("Pure-FTPd runs in a Docker container on this server and Docker is not installed (System → Packages).".into());
            }
            let ours = match recorded_image() {
                Some(id) => cmd("docker")
                    .args(["image", "inspect", "-f", "{{index .Config.Labels \"org.neximus.image\"}}", &id])
                    .output()
                    .await
                    .map(|o| o.ok() && o.stdout.trim() == "pure-ftpd")
                    .unwrap_or(false),
                None => false,
            };
            if !ours {
                return Err("The Pure-FTPd container image is not built yet: install Pure-FTPd (System → Packages).".into());
            }
        }
    }
    Ok(())
}

/// The options the panel sets: PureDB virtual users only, everyone chrooted, passive ports of the firewall, TLS
/// allowed. Values in the Debian conf/<Key> form (the wrapper wants "39000 40000" and "133 022").
pub fn conf_dir_options() -> Vec<(&'static str, String)> {
    vec![
        ("PureDB", paths::PUREFTPD_PDB.to_string()),
        ("ChrootEveryone", "yes".into()),
        ("NoAnonymous", "yes".into()),
        ("PassivePortRange", format!("{} {}", FTP_PASSIVE_PORTS.0, FTP_PASSIVE_PORTS.1)),
        ("UnixAuthentication", "no".into()),
        ("PAMAuthentication", "no".into()),
        ("CreateHomeDir", "no".into()),
        ("MinUID", "1000".into()),
        ("DontResolve", "yes".into()),
        ("TLS", "1".into()),
        ("Umask", "133 022".into()),
    ]
}

/// The same options as "Key value" lines of EPEL's pure-ftpd.conf, plus the certificate (the EPEL build reads
/// /etc/pki/pure-ftpd/pure-ftpd.pem by default). Same keys, values and order as install.sh's rhel_ftp_configure,
/// so the installer and the agent leave the same file.
pub fn single_file_options(cert: &str) -> Vec<(&'static str, String)> {
    vec![
        ("ChrootEveryone", "yes".into()),
        ("NoAnonymous", "yes".into()),
        ("UnixAuthentication", "no".into()),
        ("PAMAuthentication", "no".into()),
        ("PureDB", paths::PUREFTPD_PDB.to_string()),
        ("PassivePortRange", format!("{} {}", FTP_PASSIVE_PORTS.0, FTP_PASSIVE_PORTS.1)),
        ("MinUID", "1000".into()),
        ("DontResolve", "yes".into()),
        ("TLS", "1".into()),
        ("Umask", "133:022".into()),
        ("CertFile", cert.to_string()),
    ]
}

/// pure-ftpd.conf with `opts` set: the first active line of a key becomes "Key value", later active lines of it go,
/// keys not present are appended in order; comments and every other line stay as they are.
pub fn render_single_file(existing: &str, opts: &[(&str, String)]) -> String {
    let mut done = vec![false; opts.len()];
    let mut out = String::new();
    for line in existing.lines() {
        let key = line.split_whitespace().next();
        if let Some(i) = opts.iter().position(|(k, _)| Some(*k) == key) {
            if !done[i] {
                out.push_str(&format!("{} {}\n", opts[i].0, opts[i].1));
                done[i] = true;
            }
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    for (i, (k, v)) in opts.iter().enumerate() {
        if !done[i] {
            out.push_str(&format!("{k} {v}\n"));
        }
    }
    out
}

/// Write when the content differs; true when it did.
fn put(path: &Path, content: &str, mode: u32) -> R<bool> {
    if std::fs::read_to_string(path).ok().as_deref() == Some(content) {
        return Ok(false);
    }
    fsx::write_atomic(path, content.as_bytes(), mode, None).map_err(|e| format!("Could not write {}: {e}", path.display()))?;
    Ok(true)
}

/// Debian: /etc/pure-ftpd/conf/<Key> files + auth/50puredb (the wrapper reads the auth links in order).
fn write_conf_dir(dir: &Path) -> R<()> {
    for (k, v) in conf_dir_options() {
        put(&dir.join(k), &format!("{v}\n"), 0o644)?;
    }
    let base = dir.parent().unwrap_or(Path::new("/etc/pure-ftpd"));
    let auth = base.join("auth/50puredb");
    if std::fs::symlink_metadata(&auth).is_err() {
        let _ = std::fs::create_dir_all(base.join("auth"));
        std::os::unix::fs::symlink("../conf/PureDB", &auth).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// RHEL: the keys in pure-ftpd.conf (the package's file is kept once as pure-ftpd.conf.neximus-orig).
fn write_single_file(path: &Path, cert: &str) -> R<()> {
    let existing = std::fs::read_to_string(path).map_err(|e| format!("Could not read {}: {e} (is pure-ftpd installed?)", path.display()))?;
    let orig = path.with_file_name(format!("{}.{}-orig", path.file_name().unwrap_or_default().to_string_lossy(), paths::OS_PREFIX));
    if !orig.exists() {
        fsx::write_atomic(&orig, existing.as_bytes(), 0o644, Some((0, 0))).map_err(|e| e.to_string())?;
    }
    put(path, &render_single_file(&existing, &single_file_options(cert)), 0o644)?;
    Ok(())
}

/// A self-signed certificate (key + certificate in one file, 0600) when there is none yet, as the installer makes it.
async fn ensure_cert(cert: &str) -> R<()> {
    let p = Path::new(cert);
    if p.exists() {
        return Ok(());
    }
    if let Some(dir) = p.parent() {
        if !dir.exists() {
            fsx::ensure_dir(dir, 0o700, Some((0, 0))).map_err(|e| e.to_string())?;
        }
    }
    let host = sys::hostname();
    let subj = format!("/CN={}", if host.is_empty() { "localhost" } else { &host });
    cmd("openssl").args(["req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "3650", "-subj", &subj, "-keyout", cert, "-out", cert]).ok().await?;
    std::fs::set_permissions(p, std::os::unix::fs::PermissionsExt::from_mode(0o600)).map_err(|e| e.to_string())?;
    Ok(())
}

/// The empty account list and its database, so the server starts with PureDB from the first moment.
async fn ensure_puredb() -> R<()> {
    let passwd = Path::new(paths::PUREFTPD_PASSWD);
    if !passwd.exists() {
        fsx::write_atomic(passwd, b"", 0o600, Some((0, 0))).map_err(|e| e.to_string())?;
    }
    if !Path::new(paths::PUREFTPD_PDB).exists() {
        pure_pw(&["mkdb", paths::PUREFTPD_PDB, "-f", paths::PUREFTPD_PASSWD]).ok().await?;
    }
    Ok(())
}

/// Container hosts: the agent's copies of the packaging files go to CONTAINER_SHARE, then ftp-container.sh builds the
/// image when needed, writes /etc/pure-ftpd (Debian layout), the certificate, the units, and (re)starts the server.
async fn configure_container(p: &Platform, unit: &str, image: &str, log: &Log) -> R<()> {
    if sys::which("docker").is_none() {
        return Err("Pure-FTPd runs in a Docker container on this server: install Docker first (System → Packages).".into());
    }
    let share = Path::new(CONTAINER_SHARE);
    for (name, content, mode) in CONTAINER_FILES {
        put(&share.join(name), content, mode)?;
    }
    cmd("bash")
        .arg(share.join("ftp-container.sh"))
        .arg("install")
        .env("COCKPIT_FTP_UNIT", unit)
        .env("COCKPIT_FTP_IMAGE", image)
        .env("COCKPIT_FTP_CERT", &p.ftp_cert())
        .env("PASSIVE_PORTS", &format!("{} {}", FTP_PASSIVE_PORTS.0, FTP_PASSIVE_PORTS.1))
        .timeout(1800)
        .stream_ok(log)
        .await
}

/// Writes Pure-FTPd's configuration for this host's family and leaves the server enabled and running with it
/// (always restarted: a freshly installed package runs with its defaults, PAM, until then). Called after the package
/// is installed (services.rs); on container hosts it also builds the image and installs the units.
pub async fn configure(log: &Log) -> R<()> {
    let p = sys::platform();
    let mode = p.ftp();
    let unit = mode.unit().to_string();
    match &mode {
        FtpMode::Container { image, .. } => return configure_container(p, &unit, image, log).await,
        FtpMode::Native { conf: PureConf::DebianConfDir, .. } => write_conf_dir(Path::new(p.ftp_conf_path()))?,
        FtpMode::Native { conf: PureConf::SingleFile, .. } => write_single_file(Path::new(p.ftp_conf_path()), &p.ftp_cert())?,
    }
    log.line(format!("Pure-FTPd: virtual users (PureDB), chroot, passive ports {}-{}", FTP_PASSIVE_PORTS.0, FTP_PASSIVE_PORTS.1));
    ensure_puredb().await?;
    ensure_cert(&p.ftp_cert()).await?;
    cmd("systemctl").args(["enable", &unit]).output().await?;
    cmd("systemctl").args(["restart", &unit]).ok().await.map_err(|e| format!("{unit} did not start: {e} (journalctl -u {unit})"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use cockpit_proto::platform::Family;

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

    /// EPEL 9's pure-ftpd.conf, shortened (active and commented keys, as the package ships them).
    const EPEL_CONF: &str = "# Pure-FTPd configuration\n\nChrootEveryone               yes\nNoAnonymous                  no\nDaemonize                    yes\nPAMAuthentication            yes\n# UnixAuthentication           yes\n# PureDB                       @sysconfigdir@/pureftpd.pdb\nDontResolve                  yes\nUmask                        133:022\nMinUID                       1000\n# PassivePortRange             30000 50000\n# TLS                          1\n# CertFile                     /etc/ssl/private/pure-ftpd.pem\nAltLog                       clf:/var/log/pureftpd.log\n";

    #[test]
    fn rhel_single_file() {
        let cert = "/etc/neximus/ssl/pure-ftpd.pem";
        let opts = single_file_options(cert);
        let out = render_single_file(EPEL_CONF, &opts);
        let expected = "# Pure-FTPd configuration\n\nChrootEveryone yes\nNoAnonymous yes\nDaemonize                    yes\nPAMAuthentication no\n# UnixAuthentication           yes\n# PureDB                       @sysconfigdir@/pureftpd.pdb\nDontResolve yes\nUmask 133:022\nMinUID 1000\n# PassivePortRange             30000 50000\n# TLS                          1\n# CertFile                     /etc/ssl/private/pure-ftpd.pem\nAltLog                       clf:/var/log/pureftpd.log\nUnixAuthentication no\nPureDB /etc/pure-ftpd/pureftpd.pdb\nPassivePortRange 39000 40000\nTLS 1\nCertFile /etc/neximus/ssl/pure-ftpd.pem\n";
        assert_eq!(out, expected);
        // idempotent: a second run changes nothing (the installer and the agent leave the same file)
        assert_eq!(render_single_file(&out, &opts), out);
        // a key set twice keeps only its first line; no trailing newline is fine
        let dup = render_single_file("TLS 0\nfoo bar\nTLS 2", &[("TLS", "1".into())]);
        assert_eq!(dup, "TLS 1\nfoo bar\n");
        assert_eq!(render_single_file("", &[("PureDB", "/x.pdb".into())]), "PureDB /x.pdb\n");
    }

    #[test]
    fn debian_conf_dir() {
        let o = conf_dir_options();
        let get = |k: &str| o.iter().find(|(n, _)| *n == k).map(|(_, v)| v.as_str());
        // the installer's range (the agent used to write 39000 39100)
        assert_eq!(get("PassivePortRange"), Some("39000 40000"));
        assert_eq!(get("PureDB"), Some("/etc/pure-ftpd/pureftpd.pdb"));
        assert_eq!(get("Umask"), Some("133 022"));
        for (k, v) in [
            ("ChrootEveryone", "yes"),
            ("NoAnonymous", "yes"),
            ("UnixAuthentication", "no"),
            ("PAMAuthentication", "no"),
            ("CreateHomeDir", "no"),
            ("MinUID", "1000"),
            ("DontResolve", "yes"),
            ("TLS", "1"),
        ] {
            assert_eq!(get(k), Some(v), "{k}");
        }
        let d = crate::testutil::tempdir("ftp-conf");
        let conf = d.join("conf");
        std::fs::create_dir_all(&conf).unwrap();
        write_conf_dir(&conf).unwrap();
        write_conf_dir(&conf).unwrap();
        assert_eq!(std::fs::read_to_string(conf.join("PassivePortRange")).unwrap(), "39000 40000\n");
        assert_eq!(std::fs::read_link(d.join("auth/50puredb")).unwrap(), Path::new("../conf/PureDB"));
        // the options of the RHEL file are the same, in its value syntax
        let r = single_file_options("/c.pem");
        assert_eq!(r.iter().find(|(k, _)| *k == "Umask").unwrap().1, "133:022");
        assert_eq!(r.iter().find(|(k, _)| *k == "PassivePortRange").unwrap().1, "39000 40000");
    }

    #[test]
    fn pure_pw_per_family() {
        let args = ["useradd", "bob", "-u", "1001", "-g", "1001", "-d", "/var/www/users/bob/sites/example.com", "-f", paths::PUREFTPD_PASSWD, "-m"];
        for fam in [Family::Debian, Family::Rhel] {
            let p = Platform::generic(fam);
            let v = pure_pw_argv(&p.ftp(), "", &args);
            assert_eq!(v[0], "pure-pw", "{fam:?}");
            assert_eq!(&v[1..], &args.map(String::from)[..]);
        }
        let arch = Platform::generic(Family::Arch);
        let id = format!("sha256:{}", "ab".repeat(32));
        let v = pure_pw_argv(&arch.ftp(), &id, &["mkdb", paths::PUREFTPD_PDB, "-f", paths::PUREFTPD_PASSWD]);
        assert_eq!(
            v.join(" "),
            format!("docker run --rm -i --network none --log-driver none --entrypoint /usr/bin/pure-pw -v /etc/pure-ftpd:/etc/pure-ftpd {id} mkdb /etc/pure-ftpd/pureftpd.pdb -f /etc/pure-ftpd/pureftpd.passwd")
        );
        // never the tag (security review H1)
        assert!(!v.join(" ").contains("neximus/pure-ftpd:current"));
        assert_eq!(image_id_from(&format!(" {id}\n")).as_deref(), Some(id.as_str()));
        for bad in ["neximus/pure-ftpd:current", "sha256:abc", &format!("sha256:{}", "AB".repeat(32)), &format!("{id} x")] {
            assert!(image_id_from(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn container_files_agree() {
        let file = |n: &str| CONTAINER_FILES.iter().find(|(f, _, _)| *f == n).unwrap().1;
        let unit = file("neximus-pure-ftpd.service");
        let p = Platform::generic(Family::Arch);
        let FtpMode::Container { unit: name, image, .. } = p.ftp() else { panic!("arch runs FTP in a container") };
        assert!(unit.contains(&format!("ExecStart=/usr/bin/bash {CONTAINER_SHARE}/ftp-container.sh run")));
        assert!(unit.contains(&format!("docker rm -f {name}")) && unit.contains(&format!("docker stop -t 10 {name}")));
        assert!(file("neximus-pure-ftpd-rebuild.service").contains(&format!("{CONTAINER_SHARE}/ftp-container.sh rebuild")));
        let sh = file("ftp-container.sh");
        assert!(sh.contains(&format!("FTP_SHARE:-{CONTAINER_SHARE}}}")));
        assert!(sh.contains(&format!("COCKPIT_FTP_IMAGE:-{image}}}:{IMAGE_TAG}")));
        assert!(sh.contains(&format!("COCKPIT_FTP_UNIT:-{name}}}")));
        assert!(sh.contains(&format!("COCKPIT_FTP_CERT:-{}}}", p.ftp_cert())));
        assert!(sh.contains(&format!("PASSIVE_PORTS:-{} {}}}", FTP_PASSIVE_PORTS.0, FTP_PASSIVE_PORTS.1)));
        assert!(sh.contains("-v \"$FTP_CERT:/etc/ssl/private/pure-ftpd.pem:ro\""));
        // the script records the ID where the agent reads it, and runs the ID
        assert_eq!(format!("{CONTAINER_SHARE}/image-id"), IMAGE_ID_FILE);
        assert!(sh.contains("FTP_IMAGE_ID_FILE=${FTP_IMAGE_ID_FILE:-$FTP_SHARE/image-id}"));
        assert!(sh.contains("--log-driver none \"$id\"") && !sh.contains("--log-driver none \"$FTP_IMAGE\""));
        let df = file("Dockerfile");
        assert!(df.contains("FROM docker.io/library/debian:12-slim@sha256:") && df.contains("pure-ftpd-wrapper"));
    }

    /// Renders a real pure-ftpd.conf for the container tests: FTP_CONF_IN=... FTP_CONF_OUT=... cargo test -- --ignored
    #[test]
    #[ignore]
    fn render_file_from_env() {
        let (Ok(i), Ok(o)) = (std::env::var("FTP_CONF_IN"), std::env::var("FTP_CONF_OUT")) else { return };
        let text = std::fs::read_to_string(i).unwrap();
        std::fs::write(o, render_single_file(&text, &single_file_options(&Platform::generic(Family::Rhel).ftp_cert()))).unwrap();
    }
}
