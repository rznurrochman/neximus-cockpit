//! Users, groups and facts about the host (libc lookups; the platform facts run `systemctl --version` and the PHP CLI).
use cockpit_proto::platform::{self, HostFacts, Platform, PlatformInfo};
use std::collections::HashMap;
use std::sync::OnceLock;
use std::ffi::{CStr, CString};
use std::path::PathBuf;

pub type R<T> = Result<T, String>;

#[derive(Debug, Clone)]
pub struct UserInfo {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: PathBuf,
    pub shell: PathBuf,
}

/// getpwnam_r
pub fn user(name: &str) -> Option<UserInfo> {
    let c = CString::new(name).ok()?;
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0u8; 16 * 1024];
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    let rc = unsafe { libc::getpwnam_r(c.as_ptr(), &mut pwd, buf.as_mut_ptr() as *mut _, buf.len(), &mut result) };
    if rc != 0 || result.is_null() {
        return None;
    }
    unsafe { Some(from_passwd(&pwd)) }
}

/// getpwuid_r
pub fn user_by_uid(uid: u32) -> Option<UserInfo> {
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0u8; 16 * 1024];
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    let rc = unsafe { libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr() as *mut _, buf.len(), &mut result) };
    if rc != 0 || result.is_null() {
        return None;
    }
    unsafe { Some(from_passwd(&pwd)) }
}

unsafe fn from_passwd(p: &libc::passwd) -> UserInfo {
    let s = |ptr: *const libc::c_char| if ptr.is_null() { String::new() } else { CStr::from_ptr(ptr).to_string_lossy().into_owned() };
    UserInfo { name: s(p.pw_name), uid: p.pw_uid, gid: p.pw_gid, home: PathBuf::from(s(p.pw_dir)), shell: PathBuf::from(s(p.pw_shell)) }
}

/// getgrnam_r
pub fn group_gid(name: &str) -> Option<u32> {
    let c = CString::new(name).ok()?;
    let mut grp: libc::group = unsafe { std::mem::zeroed() };
    let mut buf = vec![0u8; 64 * 1024];
    let mut result: *mut libc::group = std::ptr::null_mut();
    let rc = unsafe { libc::getgrnam_r(c.as_ptr(), &mut grp, buf.as_mut_ptr() as *mut _, buf.len(), &mut result) };
    if rc != 0 || result.is_null() {
        return None;
    }
    Some(grp.gr_gid)
}

/// Supplementary groups of a user (getgrouplist), primary group included.
pub fn groups_of(name: &str, gid: u32) -> Vec<libc::gid_t> {
    let Ok(c) = CString::new(name) else { return vec![gid] };
    let mut n: libc::c_int = 64;
    loop {
        let mut v: Vec<libc::gid_t> = vec![0; n as usize];
        let before = n;
        let rc = unsafe { libc::getgrouplist(c.as_ptr(), gid, v.as_mut_ptr(), &mut n) };
        if rc >= 0 {
            v.truncate(n as usize);
            return v;
        }
        if n <= before {
            n = before * 2;
        }
        if n > 65536 {
            return vec![gid];
        }
    }
}

/// The Linux user of a tenant ("cp-<owner>"), or root for owner "root".
pub fn tenant(owner: &str) -> R<UserInfo> {
    let name = cockpit_proto::paths::linux_user(owner);
    user(&name).ok_or_else(|| format!("The Linux user {name} does not exist (the account is not ready yet)."))
}

pub fn os_release() -> HashMap<String, String> {
    parse_os_release(&std::fs::read_to_string("/etc/os-release").unwrap_or_default())
}

pub fn parse_os_release(text: &str) -> HashMap<String, String> {
    text.lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.trim().trim_matches('"').trim_matches('\'').to_string()))
        .collect()
}

// ------------------------------------------------------------------ platform (proto/src/platform.rs)

/// The platform of this host as detected at startup.
#[derive(Debug, Clone)]
pub struct Detected {
    pub platform: Platform,
    /// false: an unsupported system run anyway (guessed family), or nothing recognisable (generic Debian fallback)
    pub supported: bool,
    pub reason: Option<String>,
}

static DETECTED: OnceLock<Detected> = OnceLock::new();

/// Detection from an os-release text. Unsupported systems keep their closest family (the operator forced the
/// install), or the generic Debian family (the behaviour before the port) when nothing matches.
pub fn detect_from(os_release: &str) -> Detected {
    let (platform, supported, reason) = platform::detect_or_fallback(os_release);
    Detected { platform, supported, reason }
}

/// Detects the platform once (/etc/os-release) and makes it the process-wide host of cockpit_proto (component
/// packages, unit names, PHP paths). Called by main before any work.
pub fn init_platform() -> &'static Detected {
    DETECTED.get_or_init(|| {
        // unit tests never depend on the developer's distribution: the generic Debian family
        let text = if cfg!(test) { String::from("ID=debian\nVERSION_ID=\"12\"\n") } else { std::fs::read_to_string("/etc/os-release").unwrap_or_default() };
        let d = detect_from(&text);
        if let Some(r) = &d.reason {
            tracing::warn!("{r} Continuing as the {} family.", d.platform.family.as_str());
        }
        platform::set_host(d.platform.clone());
        d
    })
}

pub fn detected() -> &'static Detected {
    init_platform()
}

/// The platform of this host.
pub fn platform() -> &'static Platform {
    &detected().platform
}

/// The systemd unit of a logical service name ("cron" → "crond" on RHEL); unknown names are returned unchanged.
pub fn unit(logical: &str) -> String {
    platform().unit_with(logical, &platform::host_php()).unwrap_or_else(|| logical.to_string())
}

/// The logical name of a unit (reverse of `unit`); unknown units are returned unchanged.
pub fn logical(unit: &str) -> String {
    platform().logical_of(unit, &platform::host_php()).unwrap_or_else(|| unit.to_string())
}

/// Probes systemd, SELinux, cgroup v2, the kernel and the installed PHP builds of a platform's layout.
pub async fn host_facts(p: &Platform) -> HostFacts {
    let systemd = match crate::cmd::cmd("systemctl").arg("--version").timeout(15).output().await {
        Ok(o) => HostFacts::parse_systemd_version(&o.stdout),
        Err(_) => 0,
    };
    let enforce = std::fs::read_to_string("/sys/fs/selinux/enforce").ok();
    let facts = HostFacts {
        systemd,
        selinux: HostFacts::parse_selinux(enforce.as_deref()),
        cgroup_v2: std::path::Path::new("/sys/fs/cgroup/cgroup.controllers").exists(),
        php_slots: php_slots(p).await,
        kernel: std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default().trim().to_string(),
    };
    facts
}

/// Installed PHP builds: Debian /usr/sbin/php-fpm<v>, Remi /opt/remi/php<XY>/root/usr/sbin/php-fpm, Arch
/// /usr/bin/php-fpm(-legacy) with the version asked from the slot's CLI.
pub async fn php_slots(p: &Platform) -> Vec<platform::PhpSlot> {
    let layout = p.php();
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(layout.probe_dir()) else { return out };
    let mut names: Vec<String> = rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    for n in names {
        let Some(mut slot) = layout.slot_from_entry(&n) else { continue };
        match layout.kind {
            platform::PhpKind::Sury => {}
            platform::PhpKind::RemiScl => {
                let fpm = format!("{}/{n}/root/usr/sbin/php-fpm", layout.probe_dir());
                if !std::path::Path::new(&fpm).exists() {
                    continue;
                }
            }
            platform::PhpKind::Arch => {
                let Some(b) = layout.resolve(&slot.id) else { continue };
                let o = crate::cmd::cmd(&b.cli_bin()).args(["-n", "-r", platform::PHP_VERSION_SNIPPET]).timeout(15).output().await;
                match o {
                    Ok(o) if o.ok() && cockpit_proto::validate::php_version(o.stdout.trim()).is_ok() => slot.version = o.stdout.trim().to_string(),
                    _ => continue,
                }
            }
        }
        out.push(slot);
    }
    out
}

/// `Op::Platform`: the host's platform with fresh facts.
pub async fn platform_info() -> PlatformInfo {
    let d = detected();
    let facts = host_facts(&d.platform).await;
    // the process-wide PHP layout follows what is installed (Arch: versions are known through the slots)
    platform::set_host_php_slots(facts.php_slots.clone());
    d.platform.info(d.supported, d.reason.clone(), Some(facts))
}

/// First executable named `prog` on the standard PATH.
pub fn which(prog: &str) -> Option<PathBuf> {
    for dir in ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"] {
        let p = PathBuf::from(dir).join(prog);
        if let Ok(m) = std::fs::metadata(&p) {
            use std::os::unix::fs::PermissionsExt;
            if m.is_file() && m.permissions().mode() & 0o111 != 0 {
                return Some(p);
            }
        }
    }
    None
}

pub fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default().trim().to_string()
}

/// Days since 1970-01-01 of a civil date (Howard Hinnant's algorithm).
pub fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

pub fn unix_time(y: i64, mo: i64, d: i64, h: i64, mi: i64, s: i64) -> i64 {
    days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + s
}

/// "Jan 30 14:49:34 2027 GMT" (openssl x509 -enddate) → unix seconds
pub fn parse_openssl_date(s: &str) -> Option<i64> {
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let f: Vec<&str> = s.split_whitespace().collect();
    if f.len() < 4 {
        return None;
    }
    let mo = MONTHS.iter().position(|m| *m == f[0])? as i64 + 1;
    let d: i64 = f[1].parse().ok()?;
    let t: Vec<i64> = f[2].split(':').filter_map(|x| x.parse().ok()).collect();
    if t.len() != 3 {
        return None;
    }
    let y: i64 = f[3].parse().ok()?;
    Some(unix_time(y, mo, d, t[0], t[1], t[2]))
}

/// "2027-01-30 14:49:34+00:00" (certbot) → unix seconds (offset applied)
pub fn parse_iso_date(s: &str) -> Option<i64> {
    let s = s.trim();
    let (date, rest) = s.split_once([' ', 'T'])?;
    let dp: Vec<i64> = date.split('-').filter_map(|x| x.parse().ok()).collect();
    if dp.len() != 3 || rest.len() < 8 {
        return None;
    }
    let tp: Vec<i64> = rest[..8].split(':').filter_map(|x| x.parse().ok()).collect();
    if tp.len() != 3 {
        return None;
    }
    let mut t = unix_time(dp[0], dp[1], dp[2], tp[0], tp[1], tp[2]);
    let off = &rest[8..];
    if off.len() >= 6 && (off.starts_with('+') || off.starts_with('-')) {
        let h: i64 = off[1..3].parse().ok()?;
        let m: i64 = off[4..6].parse().ok()?;
        let secs = h * 3600 + m * 60;
        t -= if off.starts_with('+') { secs } else { -secs };
    }
    Some(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(unix_time(1970, 1, 1, 0, 0, 0), 0);
        assert_eq!(unix_time(2000, 3, 1, 0, 0, 0), 951868800);
        assert_eq!(parse_openssl_date("Jan 30 14:49:34 2027 GMT"), Some(1801320574));
        assert_eq!(parse_openssl_date("Feb  4 09:20:48 2027 GMT"), parse_iso_date("2027-02-04 09:20:48+00:00"));
        assert_eq!(parse_iso_date("2027-01-30 16:49:34+02:00"), Some(1801320574));
    }

    #[test]
    fn platform_detection() {
        let d = detect_from("ID=rocky\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.5\"\n");
        assert!(d.supported && d.platform.is_rhel());
        assert_eq!(d.platform.unit("cron").as_deref(), Some("crond"));
        let d = detect_from("ID=manjaro\nID_LIKE=arch\n");
        assert!(!d.supported && d.platform.is_arch() && d.reason.is_some());
        // nothing recognisable: the behaviour before the port
        let d = detect_from("");
        assert!(!d.supported && d.platform.is_debian());
        assert_eq!(d.platform.web_user(), "www-data");
    }

    #[test]
    fn os() {
        let m = parse_os_release("ID=ubuntu\nVERSION_CODENAME=jammy\nPRETTY_NAME=\"Ubuntu 22.04.5 LTS\"\n");
        assert_eq!(m["ID"], "ubuntu");
        assert_eq!(m["PRETTY_NAME"], "Ubuntu 22.04.5 LTS");
        assert!(user("root").is_some());
    }
}
