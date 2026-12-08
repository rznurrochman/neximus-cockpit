//! Which Linux the panel runs on, and every name, path and command that differs between the supported families
//! (docs/PLATFORMS.md). Pure data + pure functions: detection works on the *text* of /etc/os-release and every table
//! is a `match` on the family, so each distribution is unit-tested on the developer machine with fixture files.
//!
//! - Debian family (Ubuntu 22.04/24.04, Debian 12): the values reproduce what the panel did before this module.
//! - RHEL family (Rocky/AlmaLinux/RHEL 8-10, CentOS Stream 9/10): Remi SCL PHP, firewalld, SELinux, dnf.
//! - Arch: official repositories only, PHP `php` + `php-legacy` slots, ufw, Pure-FTPd in a panel-managed container.
//!
//! Facts that need probing (systemd version, SELinux mode, cgroup v2, installed PHP builds) are collected by the root
//! agent into [`HostFacts`] (`Op::Platform`); the API caches its answer. Logical service names (`nginx`,
//! `php8.3-fpm`, `redis-server`, `firewall`, ...) stay on the wire and in the UI; [`Platform::unit`] maps them to the
//! real systemd unit of this host.
//!
//! The process-wide platform ([`host`]) is set once at startup by the binary ([`set_host`]); until then (and in unit
//! tests) it is the generic Debian family, i.e. exactly the behaviour of the panel before the port.
use crate::ops::Component;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::{OnceLock, RwLock};

// ================================================================================================ detection

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Family {
    Debian,
    Rhel,
    Arch,
}

impl Family {
    pub fn as_str(&self) -> &'static str {
        match self {
            Family::Debian => "debian",
            Family::Rhel => "rhel",
            Family::Arch => "arch",
        }
    }
}

/// The distribution, as read from /etc/os-release.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Platform {
    pub family: Family,
    /// ID: ubuntu, debian, rocky, almalinux, rhel, centos, arch
    pub id: String,
    /// ID_LIKE, lower case
    #[serde(default)]
    pub id_like: Vec<String>,
    /// VERSION_ID: "24.04", "12", "9.5", "10", "" (Arch)
    pub version_id: String,
    /// 22/24/12, 8/9/10, 0 (Arch)
    pub major: u32,
    /// VERSION_CODENAME (Debian family only): jammy, noble, bookworm
    pub codename: Option<String>,
    /// CentOS Stream (no security errata: updates are check + notify only)
    pub stream: bool,
    pub pretty: String,
}

/// Why /etc/os-release is refused. `guess` is the closest family (derivatives, other versions), used only when the
/// operator forces it (`--force-os`); None for a completely unknown system.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unsupported {
    pub reason: String,
    pub guess: Option<Box<Platform>>,
}

impl std::fmt::Display for Unsupported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.reason)
    }
}

/// What the panel supports, for messages.
pub const SUPPORTED_TEXT: &str = "Ubuntu 22.04/24.04, Debian 12, Rocky Linux / AlmaLinux / RHEL 8, 9, 10, CentOS Stream 9/10, Arch Linux";

/// KEY=value lines of an os-release file. Double-quoted values are unescaped (\" \\ \$ \`), single quotes stripped;
/// comments, blank lines and malformed keys are skipped.
pub fn parse_os_release(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else { continue };
        let k = k.trim();
        if k.is_empty() || !k.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_') {
            continue;
        }
        let v = v.trim();
        let v = if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
            let inner = &v[1..v.len() - 1];
            let mut s = String::with_capacity(inner.len());
            let mut it = inner.chars();
            while let Some(c) = it.next() {
                if c == '\\' {
                    match it.next() {
                        Some(n @ ('"' | '\\' | '$' | '`')) => s.push(n),
                        Some(n) => {
                            s.push('\\');
                            s.push(n);
                        }
                        None => s.push('\\'),
                    }
                } else {
                    s.push(c);
                }
            }
            s
        } else if v.len() >= 2 && v.starts_with('\'') && v.ends_with('\'') {
            v[1..v.len() - 1].to_string()
        } else {
            v.to_string()
        };
        out.insert(k.to_string(), v);
    }
    out
}

fn leading_number(s: &str) -> Option<u32> {
    let d: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
    d.parse().ok()
}

/// The platform of an /etc/os-release text, or why it is not supported.
///
/// - Debian family: ID debian 12, ubuntu 22.04 / 24.04 (derivatives like Mint are refused, guess = Debian).
/// - RHEL family: ID rhel, rocky, almalinux (8, 9, 10) and centos = CentOS Stream (9, 10); major from VERSION_ID,
///   else PLATFORM_ID "platform:el9". Other ID_LIKE rhel/centos systems are refused (guess = RHEL). Oracle Linux
///   ("ol", ID_LIKE fedora) and Fedora are unknown.
/// - Arch: ID arch (no VERSION_ID: rolling); ID_LIKE arch derivatives are refused (guess = Arch).
pub fn detect(os_release: &str) -> Result<Platform, Unsupported> {
    let m = parse_os_release(os_release);
    let get = |k: &str| m.get(k).map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let id = get("ID").unwrap_or_default().to_ascii_lowercase();
    let id_like: Vec<String> = get("ID_LIKE").unwrap_or_default().split_whitespace().map(|s| s.to_ascii_lowercase()).collect();
    let version_id = get("VERSION_ID").unwrap_or_default();
    let pretty = get("PRETTY_NAME").or_else(|| get("NAME")).unwrap_or_else(|| if id.is_empty() { "Linux".into() } else { id.clone() });
    let like = |x: &str| id == x || id_like.iter().any(|l| l == x);
    let family = if like("debian") || like("ubuntu") {
        Family::Debian
    } else if ["rhel", "rocky", "almalinux", "centos"].contains(&id.as_str()) || like("rhel") || like("centos") {
        Family::Rhel
    } else if like("arch") {
        Family::Arch
    } else {
        return Err(Unsupported { reason: format!("{pretty} is not supported (supported: {SUPPORTED_TEXT})."), guess: None });
    };
    // Arch is rolling: its images carry a build date as VERSION_ID (e.g. 20261129.0.632636) — no major version
    let mut major = if family == Family::Arch { 0 } else { leading_number(&version_id).unwrap_or(0) };
    if family == Family::Rhel && major == 0 {
        major = get("PLATFORM_ID").and_then(|p| p.strip_prefix("platform:el").and_then(leading_number)).unwrap_or(0);
    }
    let codename = if family == Family::Debian { get("VERSION_CODENAME").or_else(|| get("UBUNTU_CODENAME")) } else { None };
    let p = Platform { family, id: id.clone(), id_like: id_like.clone(), version_id: version_id.clone(), major, codename, stream: family == Family::Rhel && id == "centos", pretty: pretty.clone() };
    let refuse = |reason: String| Err(Unsupported { reason, guess: Some(Box::new(p.clone())) });
    match family {
        Family::Debian => match id.as_str() {
            "debian" if version_id == "12" => Ok(p.clone()),
            "ubuntu" if version_id == "22.04" || version_id == "24.04" => Ok(p.clone()),
            "debian" | "ubuntu" => refuse(format!("{pretty}: this version is not supported (supported: {SUPPORTED_TEXT}).")),
            _ => refuse(format!("{pretty} is based on Debian/Ubuntu but is not a supported distribution (supported: {SUPPORTED_TEXT}).")),
        },
        Family::Rhel => match id.as_str() {
            "rhel" | "rocky" | "almalinux" if (8..=10).contains(&major) => Ok(p.clone()),
            "centos" if major == 9 || major == 10 => Ok(p.clone()),
            "rhel" | "rocky" | "almalinux" | "centos" => refuse(format!("{pretty}: this version is not supported (supported: {SUPPORTED_TEXT}).")),
            _ => refuse(format!("{pretty} is based on RHEL but is not a supported distribution (supported: {SUPPORTED_TEXT}).")),
        },
        Family::Arch => match id.as_str() {
            "arch" => Ok(p.clone()),
            _ => refuse(format!("{pretty} is based on Arch Linux but is not a supported distribution (supported: {SUPPORTED_TEXT}).")),
        },
    }
}

/// `detect`, or with `force` the closest family of a refused system (None: unknown system, or refused without force).
/// The bool is "supported".
pub fn detect_lenient(os_release: &str, force: bool) -> Result<(Platform, bool), Unsupported> {
    match detect(os_release) {
        Ok(p) => Ok((p, true)),
        Err(e) => match (&e.guess, force) {
            (Some(g), true) => Ok(((**g).clone(), false)),
            _ => Err(e),
        },
    }
}

/// Detection that never fails, for a binary's own host: an unsupported system keeps its closest family (supported =
/// false: the operator forced the install), an unknown one the generic Debian family (the behaviour before the
/// port). Returns (platform, supported, reason when unsupported).
pub fn detect_or_fallback(os_release: &str) -> (Platform, bool, Option<String>) {
    match detect(os_release) {
        Ok(p) => (p, true, None),
        Err(e) => (e.guess.map(|g| *g).unwrap_or_else(|| Platform::generic(Family::Debian)), false, Some(e.reason)),
    }
}

// ================================================================================================ process-wide host

static HOST: OnceLock<Platform> = OnceLock::new();
static FALLBACK: OnceLock<Platform> = OnceLock::new();
static HOST_PHP_SLOTS: RwLock<Vec<PhpSlot>> = RwLock::new(Vec::new());
static HOST_PHP_REPO: RwLock<Vec<PhpSlot>> = RwLock::new(Vec::new());

/// Sets the platform of this host (agent: from /etc/os-release at startup; API: the same, then the agent's answer).
/// First call wins; false when it was already set.
pub fn set_host(p: Platform) -> bool {
    HOST.set(p).is_ok()
}

/// The platform of this host: what `set_host` stored, else the generic Debian family (behaviour before the port).
pub fn host() -> &'static Platform {
    HOST.get().unwrap_or_else(|| FALLBACK.get_or_init(|| Platform::generic(Family::Debian)))
}

/// Installed PHP builds of this host (agent: `HostFacts::php_slots` after each probe). Needed on Arch, where a
/// version is only known through its slot.
pub fn set_host_php_slots(slots: Vec<PhpSlot>) {
    if let Ok(mut g) = HOST_PHP_SLOTS.write() {
        *g = slots;
    }
}

/// PHP builds the package manager offers on this host (agent, cached probe of `dnf repoquery` / `pacman -Si`, see
/// agent/src/php.rs). RHEL: id = version; Arch: "current" / "legacy" with the repository's x.y, which lets the panel
/// install a slot that is not installed yet. Empty: not probed (the static lists apply).
pub fn set_host_php_repo(slots: Vec<PhpSlot>) {
    if let Ok(mut g) = HOST_PHP_REPO.write() {
        *g = slots;
    }
}

/// PHP layout of this host, with the last known slots (and what the repositories offer, when probed).
pub fn host_php() -> PhpLayout {
    let slots = HOST_PHP_SLOTS.read().map(|g| g.clone()).unwrap_or_default();
    let repo = HOST_PHP_REPO.read().map(|g| g.clone()).unwrap_or_default();
    host().php_with(slots).with_repo(repo)
}

impl Platform {
    /// A family without version details (the fallback host; tests).
    pub fn generic(family: Family) -> Platform {
        Platform { family, id: family.as_str().into(), id_like: vec![], version_id: String::new(), major: 0, codename: None, stream: false, pretty: "Linux".into() }
    }

    pub fn is_debian(&self) -> bool {
        self.family == Family::Debian
    }
    pub fn is_rhel(&self) -> bool {
        self.family == Family::Rhel
    }
    pub fn is_arch(&self) -> bool {
        self.family == Family::Arch
    }
    /// Red Hat Enterprise Linux proper (subscription-manager for CRB, EPEL from a URL).
    pub fn is_rhel_proper(&self) -> bool {
        self.family == Family::Rhel && self.id == "rhel"
    }
}

// ================================================================================================ package manager

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PkgMgr {
    Apt,
    Dnf,
    Pacman,
}

impl PkgMgr {
    pub fn as_str(&self) -> &'static str {
        match self {
            PkgMgr::Apt => "apt",
            PkgMgr::Dnf => "dnf",
            PkgMgr::Pacman => "pacman",
        }
    }
}

/// Command lines of the package manager (argv; package names are appended). Consumed by the package runners
/// (agent/src/pkg/*, WP3). Debian = the options agent/src/services.rs used before the port.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PkgCommands {
    /// environment of every run
    pub env: &'static [(&'static str, &'static str)],
    /// program + fixed options, followed by one of the action argument lists below
    pub base: &'static [&'static str],
    pub install: &'static [&'static str],
    /// refresh metadata (None: done by install, pacman -Syu)
    pub refresh: Option<&'static [&'static str]>,
    /// upgrade the named packages only (pacman: a full -Syu, partial upgrades are unsupported)
    pub upgrade_pkgs: &'static [&'static str],
    /// upgrade everything
    pub upgrade_all: &'static [&'static str],
    /// remove, keeping configuration and data, never removing dependencies
    pub remove: &'static [&'static str],
    /// download only (aaPanel defer mode)
    pub download_only: &'static [&'static str],
    /// installed versions of the named packages (full argv; names appended)
    pub query_installed: &'static [&'static str],
    /// candidate versions (full argv; names appended)
    pub query_candidate: &'static [&'static str],
    /// pending updates (full argv). dnf check-update exits 100 when there are updates.
    pub query_pending: &'static [&'static str],
    /// hold / unhold a package (full argv; names appended). None: not supported (Arch: IgnorePkg, avoided)
    pub hold: Option<&'static [&'static str]>,
    pub unhold: Option<&'static [&'static str]>,
    pub list_held: Option<&'static [&'static str]>,
    /// lock files that mean "busy" and the processes to look for
    pub lock_files: &'static [&'static str],
    pub busy_processes: &'static [&'static str],
    /// package cache and how to clean it (full argv)
    pub cache_dir: &'static str,
    pub clean: &'static [&'static str],
}

impl Platform {
    pub fn pkg(&self) -> PkgMgr {
        match self.family {
            Family::Debian => PkgMgr::Apt,
            Family::Rhel => PkgMgr::Dnf,
            Family::Arch => PkgMgr::Pacman,
        }
    }

    pub fn pkg_commands(&self) -> PkgCommands {
        match self.family {
            Family::Debian => PkgCommands {
                env: &[("DEBIAN_FRONTEND", "noninteractive"), ("NEEDRESTART_MODE", "l"), ("NEEDRESTART_SUSPEND", "1")],
                base: &[
                    "apt-get",
                    "-y",
                    "-q",
                    "-o",
                    "Dpkg::Options::=--force-confdef",
                    "-o",
                    "Dpkg::Options::=--force-confold",
                    "-o",
                    "DPkg::Lock::Timeout=600",
                    "-o",
                    "Acquire::http::Timeout=30",
                    "-o",
                    "Acquire::https::Timeout=30",
                ],
                install: &["install"],
                refresh: Some(&["update"]),
                upgrade_pkgs: &["install", "--only-upgrade"],
                upgrade_all: &["upgrade"],
                remove: &["remove"],
                download_only: &["install", "--download-only"],
                query_installed: &["dpkg-query", "-W", "-f", "${Package}\t${db:Status-Abbrev}\t${Version}\n"],
                query_candidate: &["apt-cache", "policy"],
                query_pending: &["apt-get", "-s", "upgrade"],
                hold: Some(&["apt-mark", "hold"]),
                unhold: Some(&["apt-mark", "unhold"]),
                list_held: Some(&["apt-mark", "showhold"]),
                lock_files: &["/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock", "/var/lib/apt/lists/lock"],
                busy_processes: &["apt", "apt-get", "dpkg", "unattended-upgr", "aptitude"],
                cache_dir: "/var/cache/apt/archives",
                clean: &["apt-get", "clean"],
            },
            Family::Rhel => PkgCommands {
                env: &[("LANG", "C.UTF-8")],
                base: &["dnf", "-y", "--setopt=timeout=30", "--setopt=retries=3"],
                install: &["install"],
                refresh: Some(&["-q", "makecache"]),
                upgrade_pkgs: &["upgrade"],
                upgrade_all: &["upgrade"],
                // keep dependencies (dnf would remove what only the package needed)
                remove: &["--setopt=clean_requirements_on_remove=False", "remove"],
                download_only: &["install", "--downloadonly"],
                query_installed: &["rpm", "-q", "--qf", "%{NAME}\t%{EPOCH}:%{VERSION}-%{RELEASE}\n"],
                query_candidate: &["dnf", "-q", "repoquery", "--latest-limit", "1", "--qf", "%{name}\t%{evr}\n"],
                query_pending: &["dnf", "-q", "check-update"],
                hold: Some(&["dnf", "-y", "versionlock", "add"]),
                unhold: Some(&["dnf", "-y", "versionlock", "delete"]),
                list_held: Some(&["dnf", "-q", "versionlock", "list"]),
                lock_files: &["/var/run/dnf.pid"],
                busy_processes: &["dnf", "rpm", "dnf-automatic", "packagekitd", "yum"],
                cache_dir: "/var/cache/dnf",
                clean: &["dnf", "clean", "packages"],
            },
            Family::Arch => PkgCommands {
                env: &[("LANG", "C.UTF-8")],
                base: &["pacman", "--noconfirm"],
                // never -S alone: Arch does not support partial upgrades
                install: &["-Syu", "--needed"],
                refresh: None,
                upgrade_pkgs: &["-Syu"],
                upgrade_all: &["-Syu"],
                remove: &["-R"],
                download_only: &["-Sw"],
                query_installed: &["pacman", "-Q"],
                query_candidate: &["pacman", "-Si"],
                query_pending: &["checkupdates"],
                hold: None,
                unhold: None,
                list_held: None,
                lock_files: &["/var/lib/pacman/db.lck"],
                busy_processes: &["pacman", "paccache"],
                cache_dir: "/var/cache/pacman/pkg",
                clean: &["paccache", "-rk1"],
            },
        }
    }
}

// ================================================================================================ repositories

/// How CRB / PowerTools is enabled.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrbTool {
    /// `dnf config-manager --set-enabled <id>`
    DnfConfigManager,
    /// `subscription-manager repos --enable <id>` (RHEL proper: needs a registered subscription)
    SubscriptionManager,
}

/// Third-party repositories of the RHEL family (the installer and the agent's component installs add them).
/// Debian repositories stay where they were (scripts/install.sh add_repos, agent services.rs: codename-based apt
/// sources), so every field is None/false on Debian; Arch uses the official repositories only.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Repos {
    /// argument of `dnf -y install` that enables EPEL: "epel-release" or the RHEL URL
    pub epel: Option<String>,
    /// CRB / PowerTools (EPEL packages need it)
    pub crb: Option<(CrbTool, String)>,
    /// Remi release RPM (SCL PHP packages phpXY-php-*)
    pub remi: Option<String>,
    /// nginx.org: baseurl + key for /etc/yum.repos.d/nginx.repo (module_hotfixes=true)
    pub nginx: Option<(String, String)>,
    /// MariaDB 10.11 from rpm.mariadb.org: baseurl + key (None on EL10: AppStream mariadb-server 10.11, UNVERIFIED
    /// whether rpm.mariadb.org builds EL10)
    pub mariadb: Option<(String, String)>,
    /// EL8: `dnf -y module disable mariadb mysql` before the mariadb.org packages
    pub mariadb_module_disable: bool,
    /// `dnf -y module enable postgresql:16` (EL8/EL9; EL10 has 16 by default)
    pub postgresql_module: Option<String>,
    /// `dnf config-manager --add-repo <url>`
    pub docker: Option<String>,
    /// packages to remove before Docker CE (EL8 ships podman/buildah/runc that conflict)
    pub docker_conflicts: Vec<String>,
    /// `curl -o /etc/yum.repos.d/rspamd.repo <url>`
    pub rspamd: Option<String>,
}

/// The text of a /etc/yum.repos.d file with one repository.
pub fn yum_repo_file(id: &str, name: &str, baseurl: &str, gpgkey: &str, module_hotfixes: bool) -> String {
    let mut s = format!("[{id}]\nname={name}\nbaseurl={baseurl}\ngpgcheck=1\nenabled=1\ngpgkey={gpgkey}\n");
    if module_hotfixes {
        s.push_str("module_hotfixes=1\n");
    }
    s
}

impl Platform {
    pub fn repos(&self) -> Repos {
        if self.family != Family::Rhel {
            return Repos::default();
        }
        let m = self.major;
        let arch = std::env::consts::ARCH;
        let epel = if self.is_rhel_proper() { format!("https://dl.fedoraproject.org/pub/epel/epel-release-latest-{m}.noarch.rpm") } else { "epel-release".into() };
        let crb = if self.is_rhel_proper() {
            (CrbTool::SubscriptionManager, format!("codeready-builder-for-rhel-{m}-{arch}-rpms"))
        } else if m == 8 {
            (CrbTool::DnfConfigManager, "powertools".into())
        } else {
            (CrbTool::DnfConfigManager, "crb".into())
        };
        Repos {
            epel: Some(epel),
            crb: Some(crb),
            remi: Some(format!("https://rpms.remirepo.net/enterprise/remi-release-{m}.rpm")),
            nginx: Some(("https://nginx.org/packages/rhel/$releasever/$basearch/".into(), "https://nginx.org/keys/nginx_signing.key".into())),
            mariadb: (m < 10).then(|| ("https://rpm.mariadb.org/10.11/rhel/$releasever/$basearch".into(), "https://rpm.mariadb.org/RPM-GPG-KEY-MariaDB".into())),
            mariadb_module_disable: m == 8,
            postgresql_module: (m < 10).then(|| "postgresql:16".into()),
            docker: Some(if self.stream { "https://download.docker.com/linux/centos/docker-ce.repo".into() } else { "https://download.docker.com/linux/rhel/docker-ce.repo".into() }),
            docker_conflicts: if m == 8 { vec!["podman".into(), "buildah".into(), "runc".into()] } else { vec![] },
            rspamd: Some(format!("https://rspamd.com/rpm-stable/centos-{m}/rspamd.repo")),
        }
    }
}

// ================================================================================================ packages per component

fn s(x: &[&str]) -> Vec<String> {
    x.iter().map(|v| v.to_string()).collect()
}

impl Platform {
    /// Base tools the installer puts on every server.
    pub fn base_packages(&self) -> Vec<String> {
        match self.family {
            Family::Debian => s(&["ca-certificates", "curl", "gnupg", "lsb-release", "apt-transport-https", "rsync", "zstd", "ufw", "sqlite3", "openssl", "acl", "unzip", "python3", "dnsutils"]),
            Family::Rhel => s(&[
                "ca-certificates",
                "curl",
                "gnupg2",
                "rsync",
                "zstd",
                "firewalld",
                "sqlite",
                "openssl",
                "acl",
                "unzip",
                "python3",
                "bind-utils",
                "tar",
                "psmisc",
                "cronie",
                "dnf-plugins-core",
                "python3-dnf-plugin-versionlock",
                "dnf-utils",
                "policycoreutils-python-utils",
            ]),
            Family::Arch => s(&["ca-certificates", "curl", "gnupg", "rsync", "zstd", "ufw", "sqlite", "openssl", "acl", "unzip", "python", "bind", "tar", "psmisc", "cronie", "pacman-contrib", "fakeroot", "arch-audit"]),
        }
    }

    /// 7-Zip for the file manager's .7z extraction, in the order to try (installed on first use). RHEL: EPEL's
    /// `7zip` (EL9/EL10); older EPEL only has p7zip.
    pub fn sevenzip_packages(&self) -> Vec<Vec<String>> {
        match self.family {
            Family::Debian | Family::Arch => vec![s(&["7zip"])],
            Family::Rhel => vec![s(&["7zip"]), s(&["p7zip", "p7zip-plugins"])],
        }
    }

    /// Packages that make a component (the first one decides "installed" and the version shown). Never empty: a
    /// component the platform cannot have keeps a name that no repository has, so it shows as not installed
    /// (see `supports` for what the UI hides).
    pub fn component_packages(&self, c: &Component) -> Vec<String> {
        let lsphp = |t: &str, mysql: &str| vec![format!("lsphp{t}"), format!("lsphp{t}-common"), format!("lsphp{t}-{mysql}"), format!("lsphp{t}-curl"), format!("lsphp{t}-intl"), format!("lsphp{t}-opcache")];
        match self.family {
            Family::Debian => match c {
                Component::Nginx => s(&["nginx"]),
                Component::Php { version } => vec![format!("php{version}-fpm"), format!("php{version}-cli"), format!("php{version}-common")],
                Component::Mariadb => s(&["mariadb-server", "mariadb-client"]),
                Component::Postgresql => s(&["postgresql"]),
                Component::PureFtpd => s(&["pure-ftpd", "pure-ftpd-common"]),
                Component::Certbot => s(&["certbot", "python3-certbot-dns-cloudflare"]),
                Component::Docker => s(&["docker-ce", "docker-ce-cli", "containerd.io", "docker-compose-plugin", "docker-buildx-plugin"]),
                Component::Ufw => s(&["ufw"]),
                Component::Fail2ban => s(&["fail2ban"]),
                Component::Zstd => s(&["zstd"]),
                Component::Modsecurity => s(&["libmodsecurity3", "modsecurity-crs"]),
                Component::Apache => s(&["apache2"]),
                Component::Openlitespeed => s(&["openlitespeed"]),
                Component::Lsphp { version } => lsphp(&crate::php::lsphp_tag(version), "mysql"),
            },
            Family::Rhel => match c {
                Component::Nginx => s(&["nginx"]),
                Component::Php { version } => {
                    let t = php_tag(version);
                    vec![format!("php{t}-php-fpm"), format!("php{t}-php-cli"), format!("php{t}-php-common")]
                }
                Component::Mariadb if self.major >= 10 => s(&["mariadb-server", "mariadb"]),
                Component::Mariadb => s(&["MariaDB-server", "MariaDB-client"]),
                Component::Postgresql => s(&["postgresql-server", "postgresql", "postgresql-contrib"]),
                Component::PureFtpd => s(&["pure-ftpd"]),
                Component::Certbot => s(&["certbot", "python3-certbot-dns-cloudflare"]),
                Component::Docker => s(&["docker-ce", "docker-ce-cli", "containerd.io", "docker-compose-plugin", "docker-buildx-plugin"]),
                Component::Ufw => s(&["firewalld"]),
                Component::Fail2ban => s(&["fail2ban", "fail2ban-firewalld"]),
                Component::Zstd => s(&["zstd"]),
                Component::Modsecurity => s(&["libmodsecurity"]),
                Component::Apache => s(&["httpd"]),
                Component::Openlitespeed => s(&["openlitespeed"]),
                // the RPMs build curl into lsphp<XY> itself (there is no lsphp<XY>-curl)
                Component::Lsphp { version } => {
                    let t = crate::php::lsphp_tag(version);
                    lsphp(&t, "mysqlnd").into_iter().filter(|p| *p != format!("lsphp{t}-curl")).collect()
                }
            },
            Family::Arch => match c {
                Component::Nginx => s(&["nginx"]),
                Component::Php { version } => match self.php().resolve(version).and_then(|b| b.slot) {
                    Some(slot) if slot == "legacy" => s(&["php-legacy-fpm", "php-legacy"]),
                    Some(_) => s(&["php-fpm", "php"]),
                    // not one of this host's slots: Arch has no versioned PHP packages
                    None => vec![format!("php{}", php_tag(version))],
                },
                Component::Mariadb => s(&["mariadb", "mariadb-clients"]),
                Component::Postgresql => s(&["postgresql"]),
                // a panel-managed container (FtpMode::Container), not a package
                Component::PureFtpd => s(&["pure-ftpd"]),
                Component::Certbot => s(&["certbot", "certbot-dns-cloudflare"]),
                Component::Docker => s(&["docker", "docker-buildx", "docker-compose"]),
                Component::Ufw => s(&["ufw"]),
                Component::Fail2ban => s(&["fail2ban"]),
                Component::Zstd => s(&["zstd"]),
                Component::Modsecurity => s(&["libmodsecurity", "nginx-mod-modsecurity"]),
                Component::Apache => s(&["apache"]),
                Component::Openlitespeed => s(&["openlitespeed"]),
                Component::Lsphp { version } => vec![format!("lsphp{}", crate::php::lsphp_tag(version))],
            },
        }
    }

    /// Packages to install for a component (status uses `component_packages`). Debian = the lists of
    /// agent/src/services.rs `install` before the port. ModSecurity: the build dependencies too.
    pub fn component_install_packages(&self, c: &Component) -> Vec<String> {
        match (self.family, c) {
            (_, Component::Php { version }) => self.php().resolve(version).map(|b| b.install_packages()).unwrap_or_else(|| self.component_packages(c)),
            (Family::Debian, Component::Postgresql) => s(&["postgresql", "postgresql-contrib"]),
            (Family::Debian, Component::PureFtpd) => s(&["pure-ftpd"]),
            (Family::Debian, Component::Docker) => s(&["docker-ce", "docker-ce-cli", "containerd.io", "docker-buildx-plugin", "docker-compose-plugin"]),
            (Family::Debian, Component::Fail2ban) => s(&["fail2ban", "python3-systemd"]),
            (Family::Debian, Component::Modsecurity) => {
                s(&["libmodsecurity3", "libmodsecurity-dev", "modsecurity-crs", "build-essential", "libpcre2-dev", "zlib1g-dev", "libssl-dev"])
            }
            (Family::Rhel, Component::Postgresql) => s(&["postgresql-server", "postgresql-contrib"]),
            (Family::Rhel, Component::PureFtpd) => s(&["pure-ftpd", "pure-ftpd-selinux"]),
            (Family::Rhel, Component::Fail2ban) => s(&["fail2ban", "fail2ban-firewalld", "python3-systemd"]),
            // EL10: libmodsecurity is built from source as well (no package): its build dependencies (CRB for Lua and
            // libmaxminddb; zlib is zlib-ng-compat there)
            (Family::Rhel, Component::Modsecurity) if self.major >= 10 => s(&[
                "gcc",
                "gcc-c++",
                "make",
                "pkgconf-pkg-config",
                "pcre2-devel",
                "libxml2-devel",
                "libcurl-devel",
                "libmaxminddb-devel",
                "lua-devel",
                "zlib-ng-compat-devel",
                "openssl-devel",
            ]),
            (Family::Rhel, Component::Modsecurity) => s(&["libmodsecurity", "libmodsecurity-devel", "gcc", "make", "pcre2-devel", "zlib-devel", "openssl-devel"]),
            (Family::Arch, Component::Mariadb) => s(&["mariadb"]),
            (Family::Arch, Component::Fail2ban) => s(&["fail2ban", "python-systemd"]),
            // the image is built from packaging/pure-ftpd (WP8); the host needs Docker
            (Family::Arch, Component::PureFtpd) => s(&["docker", "docker-buildx"]),
            _ => self.component_packages(c),
        }
    }

    /// What scripts/install.sh installs for a component (sh output `COCKPIT_PKGS_*` / `COCKPIT_PHP_PKGS_*`). The same
    /// as `component_install_packages` except where the installer always differed on Debian (PostgreSQL client, the
    /// larger PHP set): Debian = install.sh before the port.
    pub fn installer_packages(&self, c: &Component) -> Vec<String> {
        match (self.family, c) {
            (_, Component::Php { version }) => self.php().resolve(version).map(|b| b.installer_packages()).unwrap_or_else(|| self.component_packages(c)),
            (Family::Debian, Component::Postgresql) => s(&["postgresql", "postgresql-client"]),
            (Family::Debian, Component::Docker) => s(&["docker-ce", "docker-ce-cli", "containerd.io", "docker-compose-plugin", "docker-buildx-plugin"]),
            _ => self.component_install_packages(c),
        }
    }
}

// ================================================================================================ PHP

/// "8.3" → "83"
pub fn php_tag(version: &str) -> String {
    version.replace('.', "")
}

/// "83" → "8.3" (Remi directory names)
pub fn php_version_of_tag(tag: &str) -> Option<String> {
    let b = tag.as_bytes();
    (b.len() == 2 && b.iter().all(|c| c.is_ascii_digit())).then(|| format!("{}.{}", b[0] as char, b[1] as char)).filter(|v| crate::validate::php_version(v).is_ok())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PhpKind {
    /// ondrej / sury: /etc/php/<v>, php<v>-fpm
    Sury,
    /// Remi SCL: /etc/opt/remi/php<XY>, php<XY>-php-fpm
    RemiScl,
    /// Arch: two slots, `php` ("current") and `php-legacy` ("legacy")
    Arch,
}

/// An installed PHP build. Debian/RHEL: id = version ("8.3"). Arch: id = "current" | "legacy", version = its real x.y.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhpSlot {
    pub id: String,
    pub version: String,
}

/// How PHP extensions are switched on and off.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtToggle {
    /// phpenmod / phpdismod -v <v> -s <sapi> (mods-available)
    Phpenmod,
    /// comment / uncomment the module's `extension=` (`zend_extension=`) line where the packages declare it: the
    /// scan dir's ini files (Remi `php.d/NN-name.ini`, Arch `conf.d/redis.ini`) and, on Arch, php.ini (its
    /// `;extension=intl` block of modules shipped with `php`). A module without any line (Arch) gets a panel file
    /// `conf.d/cockpit-ext-<name>.ini`. Edited files survive package upgrades (rpm %config(noreplace), pacman backup
    /// files); renaming a Remi ini away would be undone by the next rpm upgrade, which recreates missing config files.
    EditIni,
}

/// Where an extension comes from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "package", rename_all = "snake_case")]
pub enum ExtSource {
    /// a package to install
    Package(String),
    /// compiled into / shipped with the base PHP packages: only needs enabling
    Builtin,
    /// not in the platform's repositories (the agent still checks the package manager before offering anything)
    Unavailable,
}

/// The PHP layout of a platform, with the slots known on this host (needed on Arch only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PhpLayout {
    pub kind: PhpKind,
    /// installed builds
    pub slots: Vec<PhpSlot>,
    /// builds the package manager offers (`set_host_php_repo`); empty = unknown
    pub repo: Vec<PhpSlot>,
}

/// One PHP build resolved on a layout: every path, unit and package of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PhpBuild {
    pub kind: PhpKind,
    /// x.y
    pub version: String,
    /// Arch: "current" | "legacy"
    pub slot: Option<String>,
}

impl Platform {
    /// The PHP layout of this platform. For the host itself (`host()`), with its installed slots and what its
    /// repositories offer: on Arch a version is only known through those, so component packages and units of the
    /// host resolve without the caller passing `host_php()`.
    pub fn php(&self) -> PhpLayout {
        if self == host() {
            return host_php();
        }
        self.php_with(vec![])
    }

    pub fn php_with(&self, slots: Vec<PhpSlot>) -> PhpLayout {
        let kind = match self.family {
            Family::Debian => PhpKind::Sury,
            Family::Rhel => PhpKind::RemiScl,
            Family::Arch => PhpKind::Arch,
        };
        PhpLayout { kind, slots, repo: vec![] }
    }
}

/// Numeric order of x.y versions ("8.10" after "8.9").
fn php_version_key(v: &str) -> (u32, u32) {
    let (a, b) = v.split_once('.').unwrap_or((v, "0"));
    (a.parse().unwrap_or(0), b.parse().unwrap_or(0))
}

impl PhpLayout {
    pub fn with_repo(mut self, repo: Vec<PhpSlot>) -> PhpLayout {
        self.repo = repo;
        self
    }

    /// Versions the panel offers. Debian: php::PHP_VERSIONS (as before the port). RHEL: php::PHP_VERSIONS, narrowed
    /// to what Remi builds once the repositories were probed (`repo`; Remi EL8/9/10 had 7.4-8.6 in Dec 2026), plus
    /// whatever is installed. Arch: the versions of the installed slots and of the repositories' `php` /
    /// `php-legacy` (real x.y, read at runtime).
    pub fn offered_versions(&self) -> Vec<String> {
        let valid = |v: &String| crate::validate::php_version(v).is_ok();
        let mut v: Vec<String> = match self.kind {
            PhpKind::Sury => return crate::php::PHP_VERSIONS.iter().map(|v| v.to_string()).collect(),
            PhpKind::RemiScl if self.repo.is_empty() => crate::php::PHP_VERSIONS.iter().map(|v| v.to_string()).collect(),
            PhpKind::RemiScl => crate::php::PHP_VERSIONS
                .iter()
                .filter(|x| self.repo.iter().any(|r| r.version == **x))
                .map(|x| x.to_string())
                .chain(self.slots.iter().map(|s| s.version.clone()))
                .filter(valid)
                .collect(),
            PhpKind::Arch => self.slots.iter().chain(self.repo.iter()).map(|s| s.version.clone()).filter(valid).collect(),
        };
        v.sort_by_key(|x| php_version_key(x));
        v.dedup();
        v
    }

    /// A version this host has installed (`slots`).
    pub fn is_installed(&self, v: &str) -> bool {
        self.slots.iter().any(|s| s.version == v)
    }

    /// A version ("8.3"; Arch also a slot id "current" / "legacy") → its build. None: not a version, or (Arch) not
    /// one of the known slots.
    pub fn resolve(&self, v: &str) -> Option<PhpBuild> {
        match self.kind {
            PhpKind::Sury | PhpKind::RemiScl => crate::validate::php_version(v).ok().map(|_| PhpBuild { kind: self.kind, version: v.to_string(), slot: None }),
            PhpKind::Arch => {
                if v == "current" || v == "legacy" {
                    let version = self.slots.iter().chain(self.repo.iter()).find(|s| s.id == v).map(|s| s.version.clone()).unwrap_or_default();
                    return Some(PhpBuild { kind: self.kind, version, slot: Some(v.to_string()) });
                }
                // installed slots first (a pending upgrade may move the repository's version), then the repositories;
                // the current slot wins when both report the same version
                for list in [&self.slots, &self.repo] {
                    let mut found: Vec<&PhpSlot> = list.iter().filter(|s| s.version == v).collect();
                    found.sort_by_key(|s| s.id != "current");
                    if let Some(s) = found.first() {
                        return Some(PhpBuild { kind: self.kind, version: v.to_string(), slot: Some(s.id.clone()) });
                    }
                }
                None
            }
        }
    }

    /// A unit name of this layout → the logical name ("php83-php-fpm" → "php8.3-fpm").
    pub fn logical_of_unit(&self, unit: &str) -> Option<String> {
        let unit = unit.strip_suffix(".service").unwrap_or(unit);
        match self.kind {
            PhpKind::Sury => unit.strip_prefix("php").and_then(|r| r.strip_suffix("-fpm")).filter(|v| crate::validate::php_version(v).is_ok()).map(|v| format!("php{v}-fpm")),
            PhpKind::RemiScl => unit.strip_prefix("php").and_then(|r| r.strip_suffix("-php-fpm")).and_then(php_version_of_tag).map(|v| format!("php{v}-fpm")),
            PhpKind::Arch => {
                let slot = match unit {
                    "php-fpm" => "current",
                    "php-fpm-legacy" => "legacy",
                    _ => return None,
                };
                self.slots.iter().chain(self.repo.iter()).find(|s| s.id == slot).filter(|s| crate::validate::php_version(&s.version).is_ok()).map(|s| format!("php{}-fpm", s.version))
            }
        }
    }

    /// FPM and CLI read the same ini/scan dir (Remi, Arch): a CLI copy of the drop-in is never needed.
    pub fn cli_follows_fpm(&self) -> bool {
        self.kind != PhpKind::Sury
    }

    pub fn ext_toggle(&self) -> ExtToggle {
        match self.kind {
            PhpKind::Sury => ExtToggle::Phpenmod,
            PhpKind::RemiScl | PhpKind::Arch => ExtToggle::EditIni,
        }
    }

    /// The `php` on the PATH of root, cron and the tenants' shells. Debian: /usr/bin/php (update-alternatives). RHEL:
    /// Remi SCL has no /usr/bin/php, the panel keeps /usr/local/bin/php → the default version's CLI. Arch:
    /// /usr/bin/php (the current slot; /usr/local/bin/php → php-legacy when only the legacy slot is installed).
    pub fn default_cli(&self) -> &'static str {
        match self.kind {
            PhpKind::Sury | PhpKind::Arch => "/usr/bin/php",
            PhpKind::RemiScl => MANAGED_PHP_CLI,
        }
    }

    /// Where installed builds are found: (directory, how to read an entry). See `slot_from_entry`.
    pub fn probe_dir(&self) -> &'static str {
        match self.kind {
            PhpKind::Sury => "/usr/sbin",
            PhpKind::RemiScl => "/opt/remi",
            PhpKind::Arch => "/usr/bin",
        }
    }

    /// One entry of `probe_dir` → an installed slot. Debian: "php-fpm8.3"; Remi: "php83" (the caller checks that
    /// root/usr/sbin/php-fpm exists inside); Arch: "php-fpm" / "php-fpm-legacy" with an unknown version (the agent
    /// asks the CLI binary for it).
    pub fn slot_from_entry(&self, name: &str) -> Option<PhpSlot> {
        match self.kind {
            PhpKind::Sury => name.strip_prefix("php-fpm").filter(|v| crate::validate::php_version(v).is_ok()).map(|v| PhpSlot { id: v.into(), version: v.into() }),
            PhpKind::RemiScl => name.strip_prefix("php").and_then(php_version_of_tag).map(|v| PhpSlot { id: v.clone(), version: v }),
            PhpKind::Arch => match name {
                "php-fpm" => Some(PhpSlot { id: "current".into(), version: String::new() }),
                "php-fpm-legacy" => Some(PhpSlot { id: "legacy".into(), version: String::new() }),
                _ => None,
            },
        }
    }
}

/// The default-CLI symlink the panel manages on RHEL (and on Arch without the current slot).
pub const MANAGED_PHP_CLI: &str = "/usr/local/bin/php";

/// `php -r` code printing "x.y" (Arch slot probe).
pub const PHP_VERSION_SNIPPET: &str = "echo PHP_MAJOR_VERSION.\".\".PHP_MINOR_VERSION;";

impl PhpBuild {
    fn legacy(&self) -> bool {
        self.slot.as_deref() == Some("legacy")
    }

    pub fn tag(&self) -> String {
        php_tag(&self.version)
    }

    /// The name used on the wire / in the UI: "php8.3-fpm".
    pub fn logical_unit(&self) -> String {
        format!("php{}-fpm", self.version)
    }

    /// systemd unit (without .service).
    pub fn unit(&self) -> String {
        match self.kind {
            PhpKind::Sury => format!("php{}-fpm", self.version),
            PhpKind::RemiScl => format!("php{}-php-fpm", self.tag()),
            PhpKind::Arch if self.legacy() => "php-fpm-legacy".into(),
            PhpKind::Arch => "php-fpm".into(),
        }
    }

    pub fn fpm_bin(&self) -> String {
        match self.kind {
            PhpKind::Sury => format!("/usr/sbin/php-fpm{}", self.version),
            PhpKind::RemiScl => format!("/opt/remi/php{}/root/usr/sbin/php-fpm", self.tag()),
            PhpKind::Arch if self.legacy() => "/usr/bin/php-fpm-legacy".into(),
            PhpKind::Arch => "/usr/bin/php-fpm".into(),
        }
    }

    pub fn cli_bin(&self) -> String {
        match self.kind {
            PhpKind::Sury => format!("/usr/bin/php{}", self.version),
            PhpKind::RemiScl => format!("/opt/remi/php{}/root/usr/bin/php", self.tag()),
            PhpKind::Arch if self.legacy() => "/usr/bin/php-legacy".into(),
            PhpKind::Arch => "/usr/bin/php".into(),
        }
    }

    /// /etc/php/8.3 | /etc/opt/remi/php83 | /etc/php | /etc/php-legacy
    pub fn etc_dir(&self) -> String {
        match self.kind {
            PhpKind::Sury => format!("/etc/php/{}", self.version),
            PhpKind::RemiScl => format!("/etc/opt/remi/php{}", self.tag()),
            PhpKind::Arch if self.legacy() => "/etc/php-legacy".into(),
            PhpKind::Arch => "/etc/php".into(),
        }
    }

    /// php.ini of a SAPI (one shared file on Remi and Arch).
    pub fn ini(&self, sapi: crate::php::Sapi) -> String {
        match self.kind {
            PhpKind::Sury => format!("/etc/php/{}/{}/php.ini", self.version, sapi.as_str()),
            _ => format!("{}/php.ini", self.etc_dir()),
        }
    }

    /// PHP_INI_SCAN_DIR of a SAPI.
    pub fn scan_dir(&self, sapi: crate::php::Sapi) -> String {
        match self.kind {
            PhpKind::Sury => format!("/etc/php/{}/{}/conf.d", self.version, sapi.as_str()),
            PhpKind::RemiScl => format!("{}/php.d", self.etc_dir()),
            PhpKind::Arch => format!("{}/conf.d", self.etc_dir()),
        }
    }

    /// The panel's drop-in (php::DROPIN) of a SAPI.
    pub fn dropin(&self, sapi: crate::php::Sapi) -> String {
        format!("{}/{}", self.scan_dir(sapi), crate::php::DROPIN)
    }

    /// Directory of the shared modules (*.so). Debian: not needed (mods-available lists them).
    pub fn modules_dir(&self) -> Option<String> {
        match self.kind {
            PhpKind::Sury => None,
            PhpKind::RemiScl => Some(format!("/opt/remi/php{}/root/usr/lib64/php/modules", self.tag())),
            PhpKind::Arch if self.legacy() => Some("/usr/lib/php-legacy/modules".into()),
            PhpKind::Arch => Some("/usr/lib/php/modules".into()),
        }
    }

    /// Debian's mods-available (phpenmod); None elsewhere.
    pub fn mods_available(&self) -> Option<String> {
        (self.kind == PhpKind::Sury).then(|| format!("/etc/php/{}/mods-available", self.version))
    }

    pub fn pool_dir(&self) -> String {
        match self.kind {
            PhpKind::Sury => format!("/etc/php/{}/fpm/pool.d", self.version),
            PhpKind::RemiScl | PhpKind::Arch => format!("{}/php-fpm.d", self.etc_dir()),
        }
    }

    /// The pool of a site (name kept from release 0.1: "cockpit-<site>.conf").
    pub fn pool_file(&self, site: &str) -> String {
        format!("{}/cockpit-{site}.conf", self.pool_dir())
    }

    /// The package's default pool (rewritten to the web user on Remi, whose www.conf runs as `apache`).
    pub fn www_pool(&self) -> String {
        format!("{}/www.conf", self.pool_dir())
    }

    /// FPM's own log directory (None: journal).
    pub fn log_dir(&self) -> Option<String> {
        (self.kind == PhpKind::RemiScl).then(|| format!("/var/opt/remi/php{}/log/php-fpm", self.tag()))
    }

    /// The include_path / open_basedir PEAR directory.
    pub fn pear_dir(&self) -> String {
        match self.kind {
            PhpKind::Sury => "/usr/share/php".into(),
            PhpKind::RemiScl => format!("/opt/remi/php{}/root/usr/share/pear", self.tag()),
            PhpKind::Arch => "/usr/share/pear".into(),
        }
    }

    /// Base packages of the build.
    pub fn packages(&self) -> Vec<String> {
        let (v, t) = (&self.version, self.tag());
        match self.kind {
            PhpKind::Sury => vec![format!("php{v}-fpm"), format!("php{v}-cli"), format!("php{v}-common")],
            PhpKind::RemiScl => vec![format!("php{t}-php-fpm"), format!("php{t}-php-cli"), format!("php{t}-php-common")],
            PhpKind::Arch if self.legacy() => s(&["php-legacy-fpm", "php-legacy"]),
            PhpKind::Arch => s(&["php-fpm", "php"]),
        }
    }

    /// What a PHP install puts on the server (Debian: the list agent/src/services.rs used before the port).
    pub fn install_packages(&self) -> Vec<String> {
        let v = &self.version;
        // opcache is built into PHP 8.5+
        let opcache = v.as_str() < "8.5";
        match self.kind {
            PhpKind::Sury => {
                let mut p: Vec<String> = ["fpm", "cli", "mysql", "pgsql", "mbstring", "xml", "curl", "zip", "gd", "intl", "bcmath", "redis"].iter().map(|e| format!("php{v}-{e}")).collect();
                if opcache {
                    p.push(format!("php{v}-opcache"));
                }
                p
            }
            PhpKind::RemiScl => {
                let t = self.tag();
                let mut p: Vec<String> = ["fpm", "cli", "mysqlnd", "pgsql", "mbstring", "xml", "gd", "intl", "bcmath", "pecl-zip", "pecl-redis6"].iter().map(|e| format!("php{t}-php-{e}")).collect();
                if opcache {
                    p.push(format!("php{t}-php-opcache"));
                }
                p
            }
            // intl is part of `php` / `php-legacy` (no php-intl package since 8.x; verified on archlinux Dec 2026)
            PhpKind::Arch if self.legacy() => s(&["php-legacy", "php-legacy-fpm", "php-legacy-gd", "php-legacy-pgsql", "php-legacy-sqlite"]),
            PhpKind::Arch => s(&["php", "php-fpm", "php-gd", "php-pgsql", "php-sqlite", "php-redis"]),
        }
    }

    /// What scripts/install.sh installs per PHP version: `install_packages` + SQLite, SOAP (+ Imagick on Debian).
    /// Debian = install.sh `php_packages` before the port. Remi/Arch add only names that are certain (Imagick's Remi
    /// package name differs per EL version, UNVERIFIED: installed later from the extensions page).
    pub fn installer_packages(&self) -> Vec<String> {
        let v = &self.version;
        match self.kind {
            PhpKind::Sury => {
                let mut p: Vec<String> = ["fpm", "cli", "mysql", "pgsql", "sqlite3", "mbstring", "xml", "curl", "zip", "gd", "intl", "bcmath", "soap", "imagick", "redis"].iter().map(|e| format!("php{v}-{e}")).collect();
                if v.as_str() < "8.5" {
                    p.push(format!("php{v}-opcache"));
                }
                p
            }
            PhpKind::RemiScl => {
                let t = self.tag();
                let mut p = self.install_packages();
                p.extend([format!("php{t}-php-pdo"), format!("php{t}-php-soap")]);
                p
            }
            PhpKind::Arch => self.install_packages(),
        }
    }

    /// Package of a whitelisted extension (php::EXTENSIONS). Debian: php<v>-<name> as before the port. Remi and Arch
    /// names follow the design table; entries marked UNVERIFIED there are best guesses, so the agent must still ask
    /// the package manager before offering one.
    pub fn ext_source(&self, name: &str) -> ExtSource {
        let v = &self.version;
        match self.kind {
            PhpKind::Sury => ExtSource::Package(format!("php{v}-{name}")),
            PhpKind::RemiScl => {
                let t = self.tag();
                let p = |x: &str| ExtSource::Package(format!("php{t}-php-{x}"));
                match name {
                    "curl" | "bz2" | "readline" | "xsl" => ExtSource::Builtin,
                    "redis" => p("pecl-redis6"),
                    "imagick" => p("pecl-imagick-im7"),
                    "mongodb" => p("pecl-mongodb2"),
                    "xdebug" => p("pecl-xdebug3"),
                    "swoole" => p("pecl-swoole6"),
                    "zip" => p("pecl-zip"),
                    "mysql" => p("mysqlnd"),
                    "sqlite3" => p("pdo"),
                    "imap" if v.as_str() >= "8.4" => p("pecl-imap"),
                    "ldap" | "gmp" | "imap" | "soap" | "intl" | "bcmath" | "gd" | "mbstring" | "xml" | "pgsql" | "opcache" | "tidy" => p(name),
                    _ => p(&format!("pecl-{name}")),
                }
            }
            // verified with `pacman -Si` on archlinux (Dec 2026): intl/ldap/gmp/soap/... are modules of `php` itself
            // (commented `;extension=` lines in php.ini); xdebug is the package `xdebug` (current slot only).
            PhpKind::Arch => {
                let legacy = self.legacy();
                let prefix = if legacy { "php-legacy" } else { "php" };
                let p = |x: &str| ExtSource::Package(format!("{prefix}-{x}"));
                match name {
                    "gmp" | "soap" | "bcmath" | "zip" | "mbstring" | "xml" | "curl" | "mysql" | "opcache" | "readline" | "bz2" | "ldap" | "intl" => ExtSource::Builtin,
                    "sqlite3" => p("sqlite"),
                    "xdebug" if legacy => ExtSource::Unavailable,
                    "xdebug" => ExtSource::Package("xdebug".into()),
                    "redis" | "imagick" | "memcached" | "apcu" | "igbinary" | "gd" | "pgsql" | "tidy" | "xsl" | "mongodb" | "grpc" => p(name),
                    _ => ExtSource::Unavailable,
                }
            }
        }
    }
}

// ================================================================================================ services

/// Logical service names used on the wire and in the UI (PHP-FPM is `php<x.y>-fpm`, see `PhpBuild::logical_unit`).
pub const LOGICAL_SERVICES: &[&str] = &[
    "nginx",
    "mariadb",
    "postgresql",
    "pure-ftpd",
    "redis-server",
    "cron",
    "ssh",
    "firewall",
    "certbot.timer",
    "apache2",
    "lshttpd",
    "clamav-freshclam",
    "docker",
    "containerd",
    "postfix",
    "dovecot",
    "rspamd",
    "fail2ban",
    "pdns",
];

/// Older or alternative logical names: `ufw` (before `firewall`), `mysql`, `lsws`.
fn alias(logical: &str) -> &str {
    match logical {
        "ufw" => "firewall",
        n => n,
    }
}

impl Platform {
    /// The systemd unit (without .service) of a logical service name on this platform; None for a name the panel does
    /// not know. `php<x.y>-fpm` goes through the PHP layout (Arch: only versions of the slots in `php_with`, see
    /// `unit_with`).
    pub fn unit(&self, logical: &str) -> Option<String> {
        self.unit_with(logical, &self.php())
    }

    pub fn unit_with(&self, logical: &str, php: &PhpLayout) -> Option<String> {
        let f = self.family;
        let u = match alias(logical) {
            "firewall" => match self.firewall() {
                FirewallKind::Ufw => "ufw",
                FirewallKind::Firewalld => "firewalld",
            },
            "redis-server" => match f {
                Family::Debian => "redis-server",
                Family::Rhel if self.major >= 10 => "valkey",
                Family::Rhel => "redis",
                Family::Arch => "valkey",
            },
            "cron" => match f {
                Family::Debian => "cron",
                Family::Rhel => "crond",
                Family::Arch => "cronie",
            },
            "ssh" => match f {
                Family::Debian => "ssh",
                _ => "sshd",
            },
            "apache2" => match f {
                Family::Debian => "apache2",
                _ => "httpd",
            },
            // EPEL ships certbot-renew.timer (UNVERIFIED); Arch has none: the panel installs its own
            "certbot.timer" => match f {
                Family::Debian => "certbot.timer",
                Family::Rhel => "certbot-renew.timer",
                Family::Arch => return Some(crate::paths::os_name("certbot.timer")),
            },
            "pure-ftpd" => return Some(self.ftp().unit().to_string()),
            "mysql" | "lsws" => logical,
            n if LOGICAL_SERVICES.contains(&n) => n,
            n => {
                let v = n.strip_prefix("php")?.strip_suffix("-fpm")?;
                return php.resolve(v).filter(|b| !b.version.is_empty()).map(|b| b.unit());
            }
        };
        Some(u.to_string())
    }

    /// Every logical service with its unit (the UI's "Unit" column, the API's platform answer).
    pub fn logical_units(&self) -> Vec<(&'static str, String)> {
        LOGICAL_SERVICES.iter().filter_map(|l| self.unit(l).map(|u| (*l, u))).collect()
    }

    /// A unit (with or without .service) → its logical name, the reverse of `unit_with`.
    pub fn logical_of(&self, unit: &str, php: &PhpLayout) -> Option<String> {
        let unit = unit.strip_suffix(".service").unwrap_or(unit);
        if let Some(l) = LOGICAL_SERVICES.iter().find(|l| self.unit_with(l, php).as_deref() == Some(unit)) {
            return Some(l.to_string());
        }
        php.logical_of_unit(unit)
    }
}

// ================================================================================================ users, paths, mechanisms

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FirewallKind {
    Ufw,
    Firewalld,
}

impl FirewallKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            FirewallKind::Ufw => "ufw",
            FirewallKind::Firewalld => "firewalld",
        }
    }
}

/// Pure-FTPd's configuration style.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PureConf {
    /// /etc/pure-ftpd/conf/<Key> one file per option + auth/50puredb (pure-ftpd-wrapper): Debian, and the Arch container
    DebianConfDir,
    /// /etc/pure-ftpd/pure-ftpd.conf "Key value" lines (EPEL)
    SingleFile,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum FtpMode {
    Native { unit: String, conf: PureConf },
    /// A panel-managed container (packaging/pure-ftpd, unit neximus-pure-ftpd.service)
    Container { unit: String, image: String, conf: PureConf },
}

impl FtpMode {
    pub fn unit(&self) -> &str {
        match self {
            FtpMode::Native { unit, .. } | FtpMode::Container { unit, .. } => unit,
        }
    }
    pub fn conf(&self) -> PureConf {
        match self {
            FtpMode::Native { conf, .. } | FtpMode::Container { conf, .. } => *conf,
        }
    }
    pub fn is_container(&self) -> bool {
        matches!(self, FtpMode::Container { .. })
    }
}

/// Container name / image of the Arch FTP server.
pub const FTP_CONTAINER_IMAGE: &str = "neximus/pure-ftpd";
/// Passive port range the installer opens (also the FTP configuration's PassivePortRange).
pub const FTP_PASSIVE_PORTS: (u16, u16) = (39000, 40000);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoUpdates {
    /// unattended-upgrades drop-in (Debian)
    Unattended,
    /// dnf-automatic, upgrade_type = security, with the critical-package excludes (Rocky/Alma/RHEL)
    DnfAutomatic,
    /// check + notify only (CentOS Stream: no security errata; Arch: rolling)
    NotifyOnly,
}

/// dnf `exclude=` globs of the critical packages (same policy as Debian's maintenance::CRITICAL_BLACKLIST regexes).
pub const DNF_CRITICAL_EXCLUDES: &[&str] = &["docker-ce*", "containerd.io", "MariaDB-*", "mariadb*", "postfix*", "dovecot*", "rspamd*", "nginx*", "redis*", "valkey*"];

/// How "a reboot is needed" is found.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "path", rename_all = "snake_case")]
pub enum RebootProbe {
    /// the file exists (Debian: /var/run/reboot-required)
    File(String),
    /// `needs-restarting -r` exits 1 (dnf-utils)
    NeedsRestarting,
    /// /usr/lib/modules/$(uname -r) is gone (the running kernel was upgraded: Arch)
    KernelModules,
}

/// ModSecurity's OWASP CRS.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CrsLayout {
    /// Debian's modsecurity-crs package
    Packaged { setup: String, rules: String },
    /// a pinned upstream tarball unpacked by the panel into dir/<version>
    Owned { dir: String },
}

/// PostgreSQL locations of a cluster.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PgLayout {
    pub conf_dir: String,
    pub data_dir: String,
    /// unit used for restarts (Debian: the cluster unit)
    pub unit: String,
    pub bin_dir: String,
    /// server log file (None: logging_collector files under `log_dir`, or the journal)
    pub log_file: Option<String>,
    pub log_dir: Option<String>,
    /// the panel's TLS files for remote access
    pub tls_dir: String,
    /// the installer must append include_dir = 'conf.d' (and create it) after initdb
    pub needs_include_dir: bool,
    /// how the cluster is created: none (package does it), postgresql-setup --initdb, initdb -D <data_dir>
    pub init: PgInit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PgInit {
    Package,
    PostgresqlSetup,
    Initdb,
}

/// Optional features that depend on the platform.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Feature {
    /// aaPanel Redis → packages.redis.io (Debian only)
    RedisMigration,
    /// OpenLiteSpeed engine (LiteSpeed's repositories: Debian, RHEL; hidden on Arch)
    Openlitespeed,
    /// LiteSpeed PHP builds (with OpenLiteSpeed)
    Lsphp,
    /// Apache engine behind nginx
    Apache,
    /// ufw `limit` firewall rules (firewalld has no per-source rate limit)
    FirewallLimit,
    /// in-place aaPanel migration (install.sh --defer-conflicting / --finish)
    AapanelInPlace,
    /// automatic security updates (unattended-upgrades / dnf-automatic); else check + notify only
    AutoSecurityUpdates,
    /// SELinux labels and booleans are managed
    Selinux,
    /// Pure-FTPd from the distribution (else a container)
    FtpNative,
    /// any of the offered PHP versions side by side (Arch: the two slots only)
    PhpAnyVersion,
    /// apt-mark hold / dnf versionlock (Arch: none)
    PackageHold,
}

impl Feature {
    pub const ALL: &'static [Feature] = &[
        Feature::RedisMigration,
        Feature::Openlitespeed,
        Feature::Lsphp,
        Feature::Apache,
        Feature::FirewallLimit,
        Feature::AapanelInPlace,
        Feature::AutoSecurityUpdates,
        Feature::Selinux,
        Feature::FtpNative,
        Feature::PhpAnyVersion,
        Feature::PackageHold,
    ];
}

impl Platform {
    pub fn firewall(&self) -> FirewallKind {
        match self.family {
            Family::Rhel => FirewallKind::Firewalld,
            _ => FirewallKind::Ufw,
        }
    }

    pub fn ftp(&self) -> FtpMode {
        match self.family {
            Family::Debian => FtpMode::Native { unit: "pure-ftpd".into(), conf: PureConf::DebianConfDir },
            Family::Rhel => FtpMode::Native { unit: "pure-ftpd".into(), conf: PureConf::SingleFile },
            Family::Arch => FtpMode::Container { unit: crate::paths::os_name("pure-ftpd"), image: FTP_CONTAINER_IMAGE.into(), conf: PureConf::DebianConfDir },
        }
    }

    /// Pure-FTPd configuration: the conf directory (DebianConfDir) or the single file.
    pub fn ftp_conf_path(&self) -> &'static str {
        match self.ftp().conf() {
            PureConf::DebianConfDir => "/etc/pure-ftpd/conf",
            PureConf::SingleFile => "/etc/pure-ftpd/pure-ftpd.conf",
        }
    }

    /// TLS certificate Pure-FTPd reads. Debian: where it always was; elsewhere the panel's SSL dir (RHEL has no
    /// /etc/ssl/private). The design moves Debian too (WP8 decides).
    pub fn ftp_cert(&self) -> String {
        match self.family {
            Family::Debian => "/etc/ssl/private/pure-ftpd.pem".into(),
            _ => format!("{}/pure-ftpd.pem", crate::paths::CERT_DIR),
        }
    }

    pub fn auto_updates(&self) -> AutoUpdates {
        match self.family {
            Family::Debian => AutoUpdates::Unattended,
            Family::Rhel if self.stream => AutoUpdates::NotifyOnly,
            Family::Rhel => AutoUpdates::DnfAutomatic,
            Family::Arch => AutoUpdates::NotifyOnly,
        }
    }

    /// nginx workers, pool listen.owner, the group of tenant homes.
    pub fn web_user(&self) -> &'static str {
        match self.family {
            Family::Debian => "www-data",
            Family::Rhel => "nginx",
            Family::Arch => "http",
        }
    }

    pub fn web_group(&self) -> &'static str {
        self.web_user()
    }

    /// Members may use sudo.
    pub fn admin_group(&self) -> &'static str {
        match self.family {
            Family::Debian => "sudo",
            _ => "wheel",
        }
    }

    /// Group of /var/log/nginx/<panel> (Arch has no `adm`, UNVERIFIED → root).
    pub fn log_group(&self) -> &'static str {
        match self.family {
            Family::Arch => "root",
            _ => "adm",
        }
    }

    pub fn nologin(&self) -> &'static str {
        match self.family {
            Family::Arch => "/usr/bin/nologin",
            _ => "/usr/sbin/nologin",
        }
    }

    /// Always resolve by name: gid 8 on Debian, 12 on RHEL and Arch.
    pub fn mail_group(&self) -> &'static str {
        "mail"
    }

    pub fn rspamd_group(&self) -> &'static str {
        match self.family {
            Family::Arch => "rspamd",
            _ => "_rspamd",
        }
    }

    pub fn nginx_modules_dir(&self) -> &'static str {
        match self.family {
            Family::Rhel => "/usr/lib64/nginx/modules",
            _ => "/usr/lib/nginx/modules",
        }
    }

    /// Arch's nginx.conf has no `include /etc/nginx/conf.d/*.conf;`, no `user` line and an inline default server: the
    /// installer adds/fixes them.
    pub fn nginx_needs_confd_include(&self) -> bool {
        self.family == Family::Arch
    }

    pub fn mariadb_socket(&self) -> &'static str {
        match self.family {
            // UNVERIFIED for the rpm.mariadb.org packages
            Family::Rhel => "/var/lib/mysql/mysql.sock",
            _ => "/run/mysqld/mysqld.sock",
        }
    }

    /// (main my.cnf, drop-in directory the panel writes to)
    pub fn mysql_conf(&self) -> (&'static str, &'static str) {
        match self.family {
            Family::Debian => ("/etc/mysql/my.cnf", "/etc/mysql/mariadb.conf.d"),
            _ => ("/etc/my.cnf", "/etc/my.cnf.d"),
        }
    }

    /// The panel's MariaDB TLS directory (remote access).
    pub fn mysql_tls_dir(&self) -> &'static str {
        match self.family {
            Family::Debian => "/etc/mysql/cockpit-ssl",
            _ => "/etc/my.cnf.d/cockpit-ssl",
        }
    }

    /// PostgreSQL cluster layout; `version` is used on Debian only (one cluster per version).
    pub fn pg(&self, version: &str) -> PgLayout {
        match self.family {
            Family::Debian => PgLayout {
                conf_dir: format!("/etc/postgresql/{version}/main"),
                data_dir: format!("/var/lib/postgresql/{version}/main"),
                unit: format!("postgresql@{version}-main"),
                bin_dir: format!("/usr/lib/postgresql/{version}/bin"),
                log_file: Some(format!("/var/log/postgresql/postgresql-{version}-main.log")),
                log_dir: None,
                tls_dir: "/etc/postgresql/cockpit-ssl".into(),
                needs_include_dir: false,
                init: PgInit::Package,
            },
            Family::Rhel => PgLayout {
                conf_dir: "/var/lib/pgsql/data".into(),
                data_dir: "/var/lib/pgsql/data".into(),
                unit: "postgresql".into(),
                bin_dir: "/usr/bin".into(),
                log_file: None,
                log_dir: Some("/var/lib/pgsql/data/log".into()),
                tls_dir: "/var/lib/pgsql/cockpit-ssl".into(),
                needs_include_dir: true,
                init: PgInit::PostgresqlSetup,
            },
            Family::Arch => PgLayout {
                conf_dir: "/var/lib/postgres/data".into(),
                data_dir: "/var/lib/postgres/data".into(),
                unit: "postgresql".into(),
                bin_dir: "/usr/bin".into(),
                log_file: None,
                log_dir: None,
                tls_dir: "/var/lib/postgres/cockpit-ssl".into(),
                needs_include_dir: true,
                init: PgInit::Initdb,
            },
        }
    }

    pub fn ca_bundle(&self) -> &'static str {
        match self.family {
            Family::Rhel => "/etc/pki/tls/certs/ca-bundle.crt",
            _ => "/etc/ssl/certs/ca-certificates.crt",
        }
    }

    /// Hashed CA directory (CApath); None on RHEL (use the bundle file).
    pub fn ca_dir(&self) -> Option<&'static str> {
        match self.family {
            Family::Rhel => None,
            _ => Some("/etc/ssl/certs"),
        }
    }

    /// File log sources: (id, path, label). Ids shared across families mean the same thing (`syslog`, `auth`,
    /// `mail`) so saved alerts and default views keep working. Debian = proto/src/logs.rs FILES before the port.
    pub fn log_files(&self) -> &'static [(&'static str, &'static str, &'static str)] {
        match self.family {
            Family::Debian => &[
                ("syslog", "/var/log/syslog", "syslog"),
                ("auth", "/var/log/auth.log", "auth.log (SSH, sudo)"),
                ("kern", "/var/log/kern.log", "kern.log"),
                ("mail", "/var/log/mail.log", "mail.log"),
                ("mail.err", "/var/log/mail.err", "mail.err"),
                ("nginx-error", "/var/log/nginx/error.log", "nginx error.log"),
                ("nginx-access", "/var/log/nginx/access.log", "nginx access.log"),
                ("apt-history", "/var/log/apt/history.log", "apt history"),
                ("apt-term", "/var/log/apt/term.log", "apt terminal output"),
                ("dpkg", "/var/log/dpkg.log", "dpkg.log"),
                ("letsencrypt", "/var/log/letsencrypt/letsencrypt.log", "Let's Encrypt"),
                ("ufw", "/var/log/ufw.log", "ufw.log"),
                ("fail2ban", "/var/log/fail2ban.log", "fail2ban.log"),
            ],
            Family::Rhel => &[
                ("syslog", "/var/log/messages", "messages"),
                ("auth", "/var/log/secure", "secure (SSH, sudo)"),
                ("mail", "/var/log/maillog", "maillog"),
                ("cron", "/var/log/cron", "cron"),
                ("nginx-error", "/var/log/nginx/error.log", "nginx error.log"),
                ("nginx-access", "/var/log/nginx/access.log", "nginx access.log"),
                ("dnf", "/var/log/dnf.log", "dnf.log"),
                ("dnf-rpm", "/var/log/dnf.rpm.log", "dnf.rpm.log"),
                ("letsencrypt", "/var/log/letsencrypt/letsencrypt.log", "Let's Encrypt"),
                ("firewalld", "/var/log/firewalld", "firewalld"),
                ("fail2ban", "/var/log/fail2ban.log", "fail2ban.log"),
            ],
            // no rsyslog by default: everything else is in the journal
            Family::Arch => &[
                ("nginx-error", "/var/log/nginx/error.log", "nginx error.log"),
                ("nginx-access", "/var/log/nginx/access.log", "nginx access.log"),
                ("pacman", "/var/log/pacman.log", "pacman.log"),
                ("letsencrypt", "/var/log/letsencrypt/letsencrypt.log", "Let's Encrypt"),
                ("fail2ban", "/var/log/fail2ban.log", "fail2ban.log"),
            ],
        }
    }

    pub fn crs(&self) -> CrsLayout {
        match self.family {
            Family::Debian => CrsLayout::Packaged { setup: "/etc/modsecurity/crs/crs-setup.conf".into(), rules: "/usr/share/modsecurity-crs/rules".into() },
            _ => CrsLayout::Owned { dir: format!("/usr/local/share/{}/crs", crate::paths::OS_PREFIX) },
        }
    }

    pub fn reboot_probe(&self) -> RebootProbe {
        match self.family {
            Family::Debian => RebootProbe::File("/var/run/reboot-required".into()),
            Family::Rhel => RebootProbe::NeedsRestarting,
            Family::Arch => RebootProbe::KernelModules,
        }
    }

    /// SELinux labels/booleans are the panel's business (RHEL family; Debian/Arch have no SELinux by default).
    pub fn selinux_applicable(&self) -> bool {
        self.family == Family::Rhel
    }

    pub fn supports(&self, f: Feature) -> bool {
        let fam = self.family;
        match f {
            Feature::RedisMigration | Feature::AapanelInPlace => fam == Family::Debian,
            Feature::Openlitespeed | Feature::Lsphp => fam != Family::Arch,
            Feature::Apache => true,
            Feature::FirewallLimit => self.firewall() == FirewallKind::Ufw,
            Feature::AutoSecurityUpdates => self.auto_updates() != AutoUpdates::NotifyOnly,
            Feature::Selinux => self.selinux_applicable(),
            Feature::FtpNative => !self.ftp().is_container(),
            Feature::PhpAnyVersion => fam != Family::Arch,
            Feature::PackageHold => self.pkg_commands().hold.is_some(),
        }
    }
}

// ================================================================================================ host facts

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SelinuxMode {
    #[default]
    Disabled,
    Permissive,
    Enforcing,
}

/// Facts the root agent probes (`Op::Platform`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostFacts {
    /// `systemctl --version` (0 = unknown)
    pub systemd: u32,
    /// /sys/fs/selinux/enforce (absent = disabled)
    pub selinux: SelinuxMode,
    /// /sys/fs/cgroup/cgroup.controllers exists (unified hierarchy)
    pub cgroup_v2: bool,
    /// installed PHP builds (Arch: slot ids with their real x.y)
    pub php_slots: Vec<PhpSlot>,
    pub kernel: String,
}

impl HostFacts {
    /// "systemd 239 (239-82.el8)" → 239
    pub fn parse_systemd_version(text: &str) -> u32 {
        text.lines().next().and_then(|l| l.split_whitespace().nth(1)).and_then(leading_number).unwrap_or(0)
    }

    /// Content of /sys/fs/selinux/enforce (None: not mounted).
    pub fn parse_selinux(enforce: Option<&str>) -> SelinuxMode {
        match enforce.map(str::trim) {
            Some("1") => SelinuxMode::Enforcing,
            Some("0") => SelinuxMode::Permissive,
            _ => SelinuxMode::Disabled,
        }
    }

    /// systemd ≥ n (unknown = false). LoadCredential= and ProtectProc= need 247.
    pub fn systemd_at_least(&self, n: u32) -> bool {
        self.systemd >= n
    }
}

// ================================================================================================ the API/UI view

/// What the API serves at GET /api/system/platform (frontend type `PlatformInfo`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformInfo {
    #[serde(flatten)]
    pub platform: Platform,
    /// false: the operator forced an unsupported system (`--force-os`), or detection failed and this is a fallback
    pub supported: bool,
    pub unsupported_reason: Option<String>,
    pub pkg: PkgMgr,
    pub firewall: FirewallKind,
    pub auto_updates: AutoUpdates,
    pub php: PhpKind,
    pub ftp: FtpMode,
    pub web_user: String,
    pub selinux_applicable: bool,
    pub features: BTreeMap<Feature, bool>,
    /// logical service name → systemd unit (PHP-FPM of the offered versions included)
    pub units: BTreeMap<String, String>,
    /// PHP versions the panel offers on this platform (Arch: the installed slots)
    pub php_versions: Vec<String>,
    /// None until the agent answered
    pub facts: Option<HostFacts>,
}

impl Platform {
    pub fn info(&self, supported: bool, unsupported_reason: Option<String>, facts: Option<HostFacts>) -> PlatformInfo {
        let php = self.php_with(facts.as_ref().map(|f| f.php_slots.clone()).unwrap_or_default());
        let mut units: BTreeMap<String, String> = self.logical_units().into_iter().map(|(l, u)| (l.to_string(), u)).collect();
        let versions = php.offered_versions();
        for v in &versions {
            if let Some(b) = php.resolve(v) {
                units.insert(b.logical_unit(), b.unit());
            }
        }
        PlatformInfo {
            platform: self.clone(),
            supported,
            unsupported_reason,
            pkg: self.pkg(),
            firewall: self.firewall(),
            auto_updates: self.auto_updates(),
            php: php.kind,
            ftp: self.ftp(),
            web_user: self.web_user().into(),
            selinux_applicable: self.selinux_applicable(),
            features: Feature::ALL.iter().map(|f| (*f, self.supports(*f))).collect(),
            units,
            php_versions: versions,
            facts,
        }
    }
}

// ================================================================================================ installer (sh)

/// `'value'` for sh: single quotes, `'` as `'\''`, control characters (newlines included) as spaces. Safe to `eval`.
pub fn sh_quote(v: &str) -> String {
    let clean: String = v.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    format!("'{}'", clean.replace('\'', "'\\''"))
}

/// "redis-server" → "REDIS_SERVER"
pub fn sh_name(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' }).collect()
}

/// Version of the variable set below (bump when a variable changes meaning).
pub const SH_SCHEMA: u32 = 1;

impl Platform {
    /// Variables for scripts/install.sh (`eval "$(neximus-agent platform --format sh)"`), in output order. Names are
    /// COCKPIT_* (the installer's existing env convention); see docs/PLATFORMS.md for the list.
    pub fn sh_vars(&self, supported: bool, facts: Option<&HostFacts>) -> Vec<(String, String)> {
        let mut v: Vec<(String, String)> = Vec::new();
        let mut put = |k: &str, val: String| v.push((format!("COCKPIT_{k}"), val));
        let b = |x: bool| if x { "1".to_string() } else { "0".to_string() };
        put("PLATFORM_SCHEMA", SH_SCHEMA.to_string());
        put("FAMILY", self.family.as_str().into());
        put("OS_ID", self.id.clone());
        put("OS_ID_LIKE", self.id_like.join(" "));
        put("OS_VERSION_ID", self.version_id.clone());
        put("OS_MAJOR", self.major.to_string());
        put("OS_CODENAME", self.codename.clone().unwrap_or_default());
        put("OS_STREAM", b(self.stream));
        put("OS_PRETTY", self.pretty.clone());
        put("OS_SUPPORTED", b(supported));
        put("PKG", self.pkg().as_str().into());
        put("PKG_CACHE_DIR", self.pkg_commands().cache_dir.into());
        put("FIREWALL", self.firewall().as_str().into());
        put(
            "AUTO_UPDATES",
            match self.auto_updates() {
                AutoUpdates::Unattended => "unattended",
                AutoUpdates::DnfAutomatic => "dnf-automatic",
                AutoUpdates::NotifyOnly => "notify",
            }
            .into(),
        );
        put("DNF_EXCLUDES", if self.family == Family::Rhel { DNF_CRITICAL_EXCLUDES.join(" ") } else { String::new() });
        put("SELINUX_APPLICABLE", b(self.selinux_applicable()));
        put("WEB_USER", self.web_user().into());
        put("WEB_GROUP", self.web_group().into());
        put("ADMIN_GROUP", self.admin_group().into());
        put("LOG_GROUP", self.log_group().into());
        put("NOLOGIN", self.nologin().into());
        put("MAIL_GROUP", self.mail_group().into());
        put("RSPAMD_GROUP", self.rspamd_group().into());
        put("NGINX_MODULES_DIR", self.nginx_modules_dir().into());
        put("NGINX_ADD_CONFD_INCLUDE", b(self.nginx_needs_confd_include()));
        put("MARIADB_SOCKET", self.mariadb_socket().into());
        let (cnf, cnf_dir) = self.mysql_conf();
        put("MYSQL_CNF", cnf.into());
        put("MYSQL_CONF_DIR", cnf_dir.into());
        let pg = self.pg("");
        let rhel_like = self.family != Family::Debian;
        put("PG_DATA_DIR", if rhel_like { pg.data_dir.clone() } else { String::new() });
        put(
            "PG_INIT",
            match pg.init {
                PgInit::Package => "package",
                PgInit::PostgresqlSetup => "postgresql-setup",
                PgInit::Initdb => "initdb",
            }
            .into(),
        );
        put("PG_NEEDS_INCLUDE_DIR", b(pg.needs_include_dir));
        put("CA_BUNDLE", self.ca_bundle().into());
        put("CA_DIR", self.ca_dir().unwrap_or("").into());
        let ftp = self.ftp();
        put("FTP_MODE", if ftp.is_container() { "container" } else { "native" }.into());
        put("FTP_UNIT", ftp.unit().into());
        put("FTP_CONF", self.ftp_conf_path().into());
        put("FTP_IMAGE", if let FtpMode::Container { image, .. } = &ftp { image.clone() } else { String::new() });
        put("FTP_CERT", self.ftp_cert());
        put("FTP_PASSIVE_PORTS", format!("{}:{}", FTP_PASSIVE_PORTS.0, FTP_PASSIVE_PORTS.1));
        put(
            "REBOOT_PROBE",
            match self.reboot_probe() {
                RebootProbe::File(p) => format!("file:{p}"),
                RebootProbe::NeedsRestarting => "needs-restarting".into(),
                RebootProbe::KernelModules => "kernel-modules".into(),
            },
        );
        // units
        for (l, u) in self.logical_units() {
            put(&format!("UNIT_{}", sh_name(l)), u);
        }
        // PHP: one key per version (Debian/RHEL: tag "83") or per slot (Arch: CURRENT, LEGACY)
        let php = self.php_with(facts.map(|f| f.php_slots.clone()).unwrap_or_default());
        put(
            "PHP_LAYOUT",
            match php.kind {
                PhpKind::Sury => "sury",
                PhpKind::RemiScl => "remi-scl",
                PhpKind::Arch => "arch",
            }
            .into(),
        );
        let builds: Vec<(String, PhpBuild)> = match php.kind {
            PhpKind::Arch => ["current", "legacy"].iter().filter_map(|s| php.resolve(s).map(|b| (sh_name(s), b))).collect(),
            _ => php.offered_versions().iter().filter_map(|x| php.resolve(x).map(|b| (b.tag(), b))).collect(),
        };
        put("PHP_KEYS", builds.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>().join(" "));
        for (k, b) in &builds {
            put(&format!("PHP_UNIT_{k}"), b.unit());
            put(&format!("PHP_PKGS_{k}"), b.installer_packages().join(" "));
            put(&format!("PHP_POOL_DIR_{k}"), b.pool_dir());
            put(&format!("PHP_FPM_BIN_{k}"), b.fpm_bin());
            put(&format!("PHP_CLI_BIN_{k}"), b.cli_bin());
        }
        // packages
        put("PKGS_BASE", self.base_packages().join(" "));
        let comps: [(&str, Component); 11] = [
            ("NGINX", Component::Nginx),
            ("MARIADB", Component::Mariadb),
            ("POSTGRESQL", Component::Postgresql),
            ("PURE_FTPD", Component::PureFtpd),
            ("CERTBOT", Component::Certbot),
            ("DOCKER", Component::Docker),
            ("FIREWALL", Component::Ufw),
            ("FAIL2BAN", Component::Fail2ban),
            ("ZSTD", Component::Zstd),
            ("MODSECURITY", Component::Modsecurity),
            ("APACHE", Component::Apache),
        ];
        for (k, c) in comps.iter() {
            put(&format!("PKGS_{k}"), self.installer_packages(c).join(" "));
        }
        // repositories (RHEL)
        let r = self.repos();
        put("REPO_EPEL", r.epel.unwrap_or_default());
        let (crb_tool, crb_id) = match r.crb {
            Some((CrbTool::DnfConfigManager, id)) => ("dnf".to_string(), id),
            Some((CrbTool::SubscriptionManager, id)) => ("subscription-manager".to_string(), id),
            None => (String::new(), String::new()),
        };
        put("REPO_CRB_TOOL", crb_tool);
        put("REPO_CRB", crb_id);
        put("REPO_REMI", r.remi.unwrap_or_default());
        let (nb, nk) = r.nginx.unwrap_or_default();
        put("REPO_NGINX_BASEURL", nb);
        put("REPO_NGINX_GPGKEY", nk);
        let (mb, mk) = r.mariadb.unwrap_or_default();
        put("REPO_MARIADB_BASEURL", mb);
        put("REPO_MARIADB_GPGKEY", mk);
        put("REPO_MARIADB_MODULE_DISABLE", b(r.mariadb_module_disable));
        put("REPO_POSTGRESQL_MODULE", r.postgresql_module.unwrap_or_default());
        put("REPO_DOCKER", r.docker.unwrap_or_default());
        put("REPO_DOCKER_CONFLICTS", r.docker_conflicts.join(" "));
        put("REPO_RSPAMD", r.rspamd.unwrap_or_default());
        // facts
        if let Some(f) = facts {
            put("SYSTEMD", f.systemd.to_string());
            put(
                "SELINUX",
                match f.selinux {
                    SelinuxMode::Disabled => "disabled",
                    SelinuxMode::Permissive => "permissive",
                    SelinuxMode::Enforcing => "enforcing",
                }
                .into(),
            );
            put("CGROUP_V2", b(f.cgroup_v2));
            put("PHP_INSTALLED", f.php_slots.iter().map(|s| if s.id == s.version { s.id.clone() } else { format!("{}={}", s.id, s.version) }).collect::<Vec<_>>().join(" "));
        }
        v
    }
}

/// `NAME='value'` lines (names are checked: [A-Z][A-Z0-9_]*).
pub fn render_sh(vars: &[(String, String)]) -> String {
    let mut out = String::new();
    for (k, v) in vars {
        let ok = k.chars().next().is_some_and(|c| c.is_ascii_uppercase()) && k.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
        if ok {
            out.push_str(k);
            out.push('=');
            out.push_str(&sh_quote(v));
            out.push('\n');
        }
    }
    out
}

// ================================================================================================ tests

#[cfg(test)]
mod tests {
    use super::*;
    use crate::php::Sapi;

    macro_rules! fixture {
        ($name:literal) => {
            include_str!(concat!("../tests/fixtures/os-release/", $name))
        };
    }

    fn ok(text: &str) -> Platform {
        detect(text).unwrap_or_else(|e| panic!("refused: {e}"))
    }

    fn deb() -> Platform {
        ok(fixture!("ubuntu2204"))
    }
    fn r8() -> Platform {
        ok(fixture!("rocky8"))
    }
    fn r9() -> Platform {
        ok(fixture!("alma9"))
    }
    fn r10() -> Platform {
        ok(fixture!("rocky10"))
    }
    fn arch() -> Platform {
        ok(fixture!("arch"))
    }

    #[test]
    fn arch_image_build_date_is_not_a_major_version() {
        // the archlinux docker image sets VERSION_ID to a build date
        let p = ok(fixture!("arch-image"));
        assert_eq!((p.family, p.major), (Family::Arch, 0));
    }

    #[test]
    fn supported_fixtures() {
        // (fixture, family, id, version_id, major, codename, stream)
        type Case<'a> = (&'a str, Family, &'a str, &'a str, u32, Option<&'a str>, bool);
        let cases: &[Case] = &[
            (fixture!("ubuntu2204"), Family::Debian, "ubuntu", "22.04", 22, Some("jammy"), false),
            (fixture!("ubuntu2404"), Family::Debian, "ubuntu", "24.04", 24, Some("noble"), false),
            (fixture!("debian12"), Family::Debian, "debian", "12", 12, Some("bookworm"), false),
            (fixture!("rocky8"), Family::Rhel, "rocky", "8.10", 8, None, false),
            (fixture!("rocky9"), Family::Rhel, "rocky", "9.5", 9, None, false),
            (fixture!("rocky10"), Family::Rhel, "rocky", "10.0", 10, None, false),
            (fixture!("alma8"), Family::Rhel, "almalinux", "8.10", 8, None, false),
            (fixture!("alma9"), Family::Rhel, "almalinux", "9.5", 9, None, false),
            (fixture!("alma10"), Family::Rhel, "almalinux", "10.0", 10, None, false),
            (fixture!("rhel9"), Family::Rhel, "rhel", "9.5", 9, None, false),
            (fixture!("centos-stream9"), Family::Rhel, "centos", "9", 9, None, true),
            (fixture!("centos-stream10"), Family::Rhel, "centos", "10", 10, None, true),
            (fixture!("arch"), Family::Arch, "arch", "", 0, None, false),
        ];
        for (text, fam, id, ver, major, codename, stream) in cases {
            let p = ok(text);
            assert_eq!((p.family, p.id.as_str(), p.version_id.as_str(), p.major, p.codename.as_deref(), p.stream), (*fam, *id, *ver, *major, *codename, *stream), "{}", p.pretty);
            assert!(!p.pretty.is_empty());
            assert_eq!(detect_lenient(text, false).unwrap(), (p.clone(), true));
        }
        assert_eq!(ok(fixture!("rocky9")).id_like, vec!["rhel", "centos", "fedora"]);
        assert_eq!(ok(fixture!("rocky9")).pretty, "Rocky Linux 9.5 (Blue Onyx)");
    }

    #[test]
    fn refused_fixtures() {
        // (fixture, guessed family)
        let cases: &[(&str, Option<Family>)] = &[
            (fixture!("centos7"), Some(Family::Rhel)),
            (fixture!("centos-stream8"), Some(Family::Rhel)),
            (fixture!("ol9"), None),
            (fixture!("fedora41"), None),
            (fixture!("debian11"), Some(Family::Debian)),
            (fixture!("debian13"), Some(Family::Debian)),
            (fixture!("ubuntu2004"), Some(Family::Debian)),
            (fixture!("linuxmint21"), Some(Family::Debian)),
            (fixture!("manjaro"), Some(Family::Arch)),
            (fixture!("cachyos"), Some(Family::Arch)),
            (fixture!("cloudlinux9"), Some(Family::Rhel)),
            (fixture!("opensuse-leap15"), None),
            (fixture!("alpine"), None),
            (fixture!("empty"), None),
        ];
        for (text, fam) in cases {
            let e = detect(text).expect_err(text);
            assert_eq!(e.guess.as_ref().map(|g| g.family), *fam, "{}", e.reason);
            assert!(e.reason.contains("supported"), "{}", e.reason);
            match fam {
                Some(f) => assert_eq!(detect_lenient(text, true).unwrap().0.family, *f),
                None => assert!(detect_lenient(text, true).is_err()),
            }
            assert!(detect_lenient(text, false).is_err());
        }
    }

    #[test]
    fn os_release_parsing() {
        let m = parse_os_release("# c\nID=\"rocky\"\nNAME='Rocky'\nPRETTY_NAME=\"A \\\"q\\\" \\$x\"\nbad key=1\n=x\nEMPTY=\n");
        assert_eq!(m["ID"], "rocky");
        assert_eq!(m["NAME"], "Rocky");
        assert_eq!(m["PRETTY_NAME"], "A \"q\" $x");
        assert_eq!(m["EMPTY"], "");
        assert!(!m.contains_key("bad key"));
        // RHEL major from PLATFORM_ID when VERSION_ID is missing
        let p = ok("ID=rocky\nID_LIKE=\"rhel centos fedora\"\nPLATFORM_ID=\"platform:el9\"\nNAME=Rocky\n");
        assert_eq!((p.family, p.major), (Family::Rhel, 9));
        // ID_LIKE alone decides the family, the exact ID decides support
        let e = detect("ID=eurolinux\nID_LIKE=\"rhel fedora centos\"\nVERSION_ID=9.4\n").unwrap_err();
        assert_eq!(e.guess.unwrap().family, Family::Rhel);
        assert_eq!(detect_or_fallback("ID=manjaro\nID_LIKE=arch\n").0.family, Family::Arch);
        let (p, supported, reason) = detect_or_fallback("ID=alpine\n");
        assert_eq!((p.family, supported, reason.is_some()), (Family::Debian, false, true));
        assert!(detect_or_fallback(fixture!("debian12")).1);
    }

    #[test]
    fn host_defaults_to_debian() {
        // never set in unit tests: the behaviour before the port
        assert_eq!(host().family, Family::Debian);
        assert_eq!(host().web_user(), "www-data");
        assert_eq!(host_php().kind, PhpKind::Sury);
    }

    #[test]
    fn debian_reproduces_old_values() {
        let p = deb();
        let c = p.pkg_commands();
        assert_eq!(c.base[0], "apt-get");
        assert!(c.base.contains(&"DPkg::Lock::Timeout=600"));
        assert_eq!(c.query_installed, ["dpkg-query", "-W", "-f", "${Package}\t${db:Status-Abbrev}\t${Version}\n"]);
        assert_eq!(p.component_packages(&Component::Php { version: "8.3".into() }), ["php8.3-fpm", "php8.3-cli", "php8.3-common"]);
        assert_eq!(p.component_packages(&Component::Ufw), ["ufw"]);
        assert_eq!(p.component_packages(&Component::Lsphp { version: "8.3".into() })[0], "lsphp83");
        let php = p.component_install_packages(&Component::Php { version: "8.3".into() });
        assert_eq!(php.len(), 13);
        assert!(php.contains(&"php8.3-opcache".into()));
        assert!(!p.component_install_packages(&Component::Php { version: "8.5".into() }).contains(&"php8.5-opcache".into()));
        let b = p.php().resolve("8.3").unwrap();
        assert_eq!(b.unit(), "php8.3-fpm");
        assert_eq!(b.fpm_bin(), "/usr/sbin/php-fpm8.3");
        assert_eq!(b.cli_bin(), "/usr/bin/php8.3");
        assert_eq!(b.ini(Sapi::Fpm), crate::php::ini_path("8.3", Sapi::Fpm));
        assert_eq!(b.dropin(Sapi::Cli), crate::php::dropin_path("8.3", Sapi::Cli));
        assert_eq!(b.pool_file("shop"), "/etc/php/8.3/fpm/pool.d/cockpit-shop.conf");
        assert_eq!(b.mods_available().unwrap(), "/etc/php/8.3/mods-available");
        assert_eq!(b.ext_source("redis"), ExtSource::Package("php8.3-redis".into()));
        assert!(!p.php().cli_follows_fpm());
        for (l, u) in [("nginx", "nginx"), ("ufw", "ufw"), ("firewall", "ufw"), ("cron", "cron"), ("redis-server", "redis-server"), ("pure-ftpd", "pure-ftpd"), ("apache2", "apache2"), ("certbot.timer", "certbot.timer"), ("php8.3-fpm", "php8.3-fpm"), ("ssh", "ssh"), ("mysql", "mysql")] {
            assert_eq!(p.unit(l).as_deref(), Some(u), "{l}");
        }
        assert_eq!(p.unit("sshd"), None);
        assert_eq!(p.unit("php9-fpm"), None);
        assert_eq!(p.log_files(), crate::logs::FILES);
        assert_eq!(p.reboot_probe(), RebootProbe::File("/var/run/reboot-required".into()));
        assert_eq!(p.pg("16").unit, "postgresql@16-main");
        assert_eq!(p.mariadb_socket(), "/run/mysqld/mysqld.sock");
        assert_eq!(p.ftp(), FtpMode::Native { unit: "pure-ftpd".into(), conf: PureConf::DebianConfDir });
        assert_eq!(p.repos(), Repos::default());
        assert!(p.supports(Feature::RedisMigration) && p.supports(Feature::FirewallLimit) && p.supports(Feature::Openlitespeed));
        assert!(!p.supports(Feature::Selinux));
        assert_eq!(p.auto_updates(), AutoUpdates::Unattended);
    }

    #[test]
    fn rhel_values() {
        let p = r9();
        assert_eq!(p.pkg(), PkgMgr::Dnf);
        assert_eq!(p.firewall(), FirewallKind::Firewalld);
        assert_eq!(p.web_user(), "nginx");
        assert_eq!(p.admin_group(), "wheel");
        assert_eq!(p.component_packages(&Component::Php { version: "8.3".into() }), ["php83-php-fpm", "php83-php-cli", "php83-php-common"]);
        assert_eq!(p.component_packages(&Component::Ufw), ["firewalld"]);
        assert_eq!(p.component_packages(&Component::Mariadb)[0], "MariaDB-server");
        assert_eq!(r10().component_packages(&Component::Mariadb)[0], "mariadb-server");
        assert_eq!(p.component_packages(&Component::Apache), ["httpd"]);
        assert_eq!(p.component_packages(&Component::Lsphp { version: "8.3".into() }), ["lsphp83", "lsphp83-common", "lsphp83-mysqlnd", "lsphp83-intl", "lsphp83-opcache"]);
        assert_eq!(deb().component_packages(&Component::Lsphp { version: "8.3".into() }), ["lsphp83", "lsphp83-common", "lsphp83-mysql", "lsphp83-curl", "lsphp83-intl", "lsphp83-opcache"]);
        let b = p.php().resolve("8.3").unwrap();
        assert_eq!(b.unit(), "php83-php-fpm");
        assert_eq!(b.fpm_bin(), "/opt/remi/php83/root/usr/sbin/php-fpm");
        assert_eq!(b.cli_bin(), "/opt/remi/php83/root/usr/bin/php");
        assert_eq!(b.ini(Sapi::Fpm), "/etc/opt/remi/php83/php.ini");
        assert_eq!(b.ini(Sapi::Cli), b.ini(Sapi::Fpm));
        assert_eq!(b.dropin(Sapi::Fpm), "/etc/opt/remi/php83/php.d/99-cockpit.ini");
        assert_eq!(b.pool_file("shop"), "/etc/opt/remi/php83/php-fpm.d/cockpit-shop.conf");
        assert_eq!(b.log_dir().unwrap(), "/var/opt/remi/php83/log/php-fpm");
        assert_eq!(b.mods_available(), None);
        assert!(p.php().cli_follows_fpm());
        assert_eq!(p.php().ext_toggle(), ExtToggle::EditIni);
        assert_eq!(b.ext_source("mysql"), ExtSource::Package("php83-php-mysqlnd".into()));
        assert_eq!(b.ext_source("curl"), ExtSource::Builtin);
        assert_eq!(b.ext_source("ssh2"), ExtSource::Package("php83-php-pecl-ssh2".into()));
        assert_eq!(p.php().resolve("8.4").unwrap().ext_source("imap"), ExtSource::Package("php84-php-pecl-imap".into()));
        assert!(p.component_install_packages(&Component::Php { version: "8.3".into() }).contains(&"php83-php-pecl-redis6".into()));
        for (l, u) in [("firewall", "firewalld"), ("ufw", "firewalld"), ("cron", "crond"), ("redis-server", "redis"), ("ssh", "sshd"), ("apache2", "httpd"), ("php8.3-fpm", "php83-php-fpm"), ("pure-ftpd", "pure-ftpd"), ("certbot.timer", "certbot-renew.timer")] {
            assert_eq!(p.unit(l).as_deref(), Some(u), "{l}");
        }
        assert_eq!(r10().unit("redis-server").as_deref(), Some("valkey"));
        assert_eq!(p.logical_of("php83-php-fpm.service", &p.php()).as_deref(), Some("php8.3-fpm"));
        assert_eq!(p.logical_of("crond", &p.php()).as_deref(), Some("cron"));
        assert_eq!(p.logical_of("firewalld", &p.php()).as_deref(), Some("firewall"));
        assert_eq!(p.mariadb_socket(), "/var/lib/mysql/mysql.sock");
        assert_eq!(p.mysql_conf(), ("/etc/my.cnf", "/etc/my.cnf.d"));
        assert_eq!(p.pg("16").conf_dir, "/var/lib/pgsql/data");
        assert_eq!(p.pg("16").init, PgInit::PostgresqlSetup);
        assert_eq!(p.ca_bundle(), "/etc/pki/tls/certs/ca-bundle.crt");
        assert_eq!(p.ca_dir(), None);
        assert_eq!(p.nginx_modules_dir(), "/usr/lib64/nginx/modules");
        assert_eq!(p.ftp(), FtpMode::Native { unit: "pure-ftpd".into(), conf: PureConf::SingleFile });
        assert_eq!(p.ftp_conf_path(), "/etc/pure-ftpd/pure-ftpd.conf");
        assert_eq!(p.reboot_probe(), RebootProbe::NeedsRestarting);
        assert_eq!(p.log_files().iter().find(|f| f.0 == "auth").unwrap().1, "/var/log/secure");
        assert_eq!(p.auto_updates(), AutoUpdates::DnfAutomatic);
        assert_eq!(ok(fixture!("centos-stream9")).auto_updates(), AutoUpdates::NotifyOnly);
        assert!(p.supports(Feature::Selinux) && p.supports(Feature::Openlitespeed) && p.supports(Feature::PackageHold));
        assert!(!p.supports(Feature::FirewallLimit) && !p.supports(Feature::RedisMigration) && !p.supports(Feature::AapanelInPlace));
        assert!(!ok(fixture!("centos-stream10")).supports(Feature::AutoSecurityUpdates));
    }

    #[test]
    fn rhel_repos() {
        let arch = std::env::consts::ARCH;
        let r = r8().repos();
        assert_eq!(r.crb, Some((CrbTool::DnfConfigManager, "powertools".into())));
        assert_eq!(r.epel.as_deref(), Some("epel-release"));
        assert!(r.mariadb_module_disable);
        assert_eq!(r.remi.as_deref(), Some("https://rpms.remirepo.net/enterprise/remi-release-8.rpm"));
        assert_eq!(r.docker_conflicts, ["podman", "buildah", "runc"]);
        assert_eq!(r.rspamd.as_deref(), Some("https://rspamd.com/rpm-stable/centos-8/rspamd.repo"));
        let r = r9().repos();
        assert_eq!(r.crb, Some((CrbTool::DnfConfigManager, "crb".into())));
        assert_eq!(r.postgresql_module.as_deref(), Some("postgresql:16"));
        assert!(r.docker.unwrap().contains("/linux/rhel/"));
        let r = ok(fixture!("rhel9")).repos();
        assert_eq!(r.crb, Some((CrbTool::SubscriptionManager, format!("codeready-builder-for-rhel-9-{arch}-rpms"))));
        assert!(r.epel.unwrap().ends_with("epel-release-latest-9.noarch.rpm"));
        assert!(ok(fixture!("centos-stream10")).repos().docker.unwrap().contains("/linux/centos/"));
        let r = r10().repos();
        assert_eq!(r.mariadb, None);
        assert_eq!(r.postgresql_module, None);
        assert!(r.docker_conflicts.is_empty());
        assert_eq!(arch_or_debian_repos(), (Repos::default(), Repos::default()));
        let f = yum_repo_file("nginx-stable", "nginx stable", "https://nginx.org/packages/rhel/$releasever/$basearch/", "https://nginx.org/keys/nginx_signing.key", true);
        assert!(f.starts_with("[nginx-stable]\n") && f.ends_with("module_hotfixes=1\n"));
    }

    fn arch_or_debian_repos() -> (Repos, Repos) {
        (arch().repos(), deb().repos())
    }

    #[test]
    fn arch_values() {
        let p = arch();
        assert_eq!(p.pkg(), PkgMgr::Pacman);
        assert_eq!(p.pkg_commands().install, ["-Syu", "--needed"]);
        assert_eq!(p.firewall(), FirewallKind::Ufw);
        assert_eq!(p.web_user(), "http");
        assert_eq!(p.log_group(), "root");
        assert_eq!(p.nologin(), "/usr/bin/nologin");
        assert!(p.nginx_needs_confd_include());
        assert_eq!(p.unit("cron").as_deref(), Some("cronie"));
        assert_eq!(p.unit("redis-server").as_deref(), Some("valkey"));
        assert_eq!(p.unit("pure-ftpd").as_deref(), Some("neximus-pure-ftpd"));
        assert_eq!(p.unit("certbot.timer").as_deref(), Some("neximus-certbot.timer"));
        assert!(p.ftp().is_container());
        assert_eq!(p.ftp().conf(), PureConf::DebianConfDir);
        assert!(!p.supports(Feature::Openlitespeed) && !p.supports(Feature::Lsphp) && !p.supports(Feature::AutoSecurityUpdates) && !p.supports(Feature::PackageHold));
        assert!(p.supports(Feature::FirewallLimit) && p.supports(Feature::Apache));
        assert_eq!(p.reboot_probe(), RebootProbe::KernelModules);
        // PHP slots
        let none = p.php();
        assert_eq!(none.offered_versions(), Vec::<String>::new());
        assert_eq!(none.resolve("8.4"), None);
        assert_eq!(p.unit("php8.4-fpm"), None);
        assert_eq!(p.component_packages(&Component::Php { version: "8.4".into() }), ["php84"]);
        let slots = vec![PhpSlot { id: "current".into(), version: "8.4".into() }, PhpSlot { id: "legacy".into(), version: "8.2".into() }];
        let php = p.php_with(slots.clone());
        assert_eq!(php.offered_versions(), ["8.2", "8.4"]);
        let cur = php.resolve("8.4").unwrap();
        assert_eq!((cur.unit(), cur.fpm_bin(), cur.cli_bin()), ("php-fpm".into(), "/usr/bin/php-fpm".into(), "/usr/bin/php".into()));
        assert_eq!(cur.dropin(Sapi::Cli), "/etc/php/conf.d/99-cockpit.ini");
        assert_eq!(cur.pool_file("shop"), "/etc/php/php-fpm.d/cockpit-shop.conf");
        let leg = php.resolve("8.2").unwrap();
        assert_eq!((leg.unit(), leg.cli_bin(), leg.ini(Sapi::Fpm)), ("php-fpm-legacy".into(), "/usr/bin/php-legacy".into(), "/etc/php-legacy/php.ini".into()));
        assert_eq!(leg.ext_source("redis"), ExtSource::Package("php-legacy-redis".into()));
        assert_eq!(cur.ext_source("gmp"), ExtSource::Builtin);
        assert_eq!(cur.ext_source("swoole"), ExtSource::Unavailable);
        assert_eq!(php.resolve("legacy").unwrap().version, "8.2");
        assert_eq!(p.unit_with("php8.2-fpm", &php).as_deref(), Some("php-fpm-legacy"));
        assert_eq!(p.logical_of("php-fpm-legacy", &php).as_deref(), Some("php8.2-fpm"));
        assert_eq!(p.logical_of("cronie", &php).as_deref(), Some("cron"));
        // both slots on the same version: current wins
        let same = p.php_with(vec![PhpSlot { id: "legacy".into(), version: "8.4".into() }, PhpSlot { id: "current".into(), version: "8.4".into() }]);
        assert_eq!(same.resolve("8.4").unwrap().slot.as_deref(), Some("current"));
        // the package rows follow the slots of the host
        let info = p.info(true, None, Some(HostFacts { php_slots: slots, ..Default::default() }));
        assert_eq!(info.units["php8.2-fpm"], "php-fpm-legacy");
        assert_eq!(info.php_versions, ["8.2", "8.4"]);
    }

    /// Values verified in containers (Dec 2026): rockylinux:8/9 + almalinux:10 with Remi, archlinux with php 8.5.13 /
    /// php-legacy 8.3.37.
    #[test]
    fn php_layouts_verified() {
        // Arch: repositories offer both slots before anything is installed
        let a = arch();
        let repo = vec![PhpSlot { id: "current".into(), version: "8.5".into() }, PhpSlot { id: "legacy".into(), version: "8.3".into() }];
        let php = a.php().with_repo(repo.clone());
        assert_eq!(php.offered_versions(), ["8.3", "8.5"]);
        assert!(!php.is_installed("8.3"));
        let leg = php.resolve("8.3").unwrap();
        assert_eq!((leg.unit(), leg.fpm_bin(), leg.cli_bin()), ("php-fpm-legacy".into(), "/usr/bin/php-fpm-legacy".into(), "/usr/bin/php-legacy".into()));
        assert_eq!(leg.modules_dir().as_deref(), Some("/usr/lib/php-legacy/modules"));
        assert_eq!(leg.scan_dir(Sapi::Fpm), "/etc/php-legacy/conf.d");
        assert_eq!(leg.pool_dir(), "/etc/php-legacy/php-fpm.d");
        assert_eq!(leg.install_packages(), ["php-legacy", "php-legacy-fpm", "php-legacy-gd", "php-legacy-pgsql", "php-legacy-sqlite"]);
        let cur = php.resolve("8.5").unwrap();
        assert_eq!(cur.modules_dir().as_deref(), Some("/usr/lib/php/modules"));
        assert!(!cur.install_packages().iter().any(|p| p.contains("intl")), "intl is part of php on Arch");
        assert_eq!(cur.ext_source("intl"), ExtSource::Builtin);
        assert_eq!(cur.ext_source("xdebug"), ExtSource::Package("xdebug".into()));
        assert_eq!(leg.ext_source("xdebug"), ExtSource::Unavailable);
        assert_eq!(cur.ext_source("mongodb"), ExtSource::Package("php-mongodb".into()));
        assert_eq!(leg.ext_source("grpc"), ExtSource::Package("php-legacy-grpc".into()));
        assert_eq!(cur.ext_source("sqlite3"), ExtSource::Package("php-sqlite".into()));
        assert_eq!(cur.ext_source("yaml"), ExtSource::Unavailable);
        // not the host: packages resolve through php_with / with_repo only
        assert_eq!(a.component_packages(&Component::Php { version: "8.3".into() }), ["php83"]);
        assert_eq!(a.unit_with("php8.3-fpm", &php).as_deref(), Some("php-fpm-legacy"));
        assert_eq!(a.logical_of("php-fpm", &php).as_deref(), Some("php8.5-fpm"));
        assert_eq!(php.default_cli(), "/usr/bin/php");
        assert_eq!(php.ext_toggle(), ExtToggle::EditIni);
        // installed slots win over the repositories (an upgrade may be pending)
        let inst = a.php_with(vec![PhpSlot { id: "current".into(), version: "8.4".into() }]).with_repo(repo);
        assert_eq!(inst.offered_versions(), ["8.3", "8.4", "8.5"]);
        assert_eq!(inst.resolve("8.4").unwrap().slot.as_deref(), Some("current"));
        assert_eq!(inst.resolve("current").unwrap().version, "8.4");
        // RHEL: PHP_VERSIONS narrowed to what Remi builds, installed ones always listed
        let r = r9();
        assert_eq!(r.php().offered_versions().len(), crate::php::PHP_VERSIONS.len());
        let remi = |v: &[&str]| v.iter().map(|x| PhpSlot { id: x.to_string(), version: x.to_string() }).collect::<Vec<_>>();
        let l = r.php_with(remi(&["8.6"])).with_repo(remi(&["8.2", "8.3", "8.4", "8.6"]));
        assert_eq!(l.offered_versions(), ["8.2", "8.3", "8.4", "8.6"]);
        assert_eq!(r.php().with_repo(remi(&["8.3", "8.6"])).offered_versions(), ["8.3"]);
        let b = l.resolve("8.3").unwrap();
        assert_eq!(b.modules_dir().as_deref(), Some("/opt/remi/php83/root/usr/lib64/php/modules"));
        assert_eq!(b.scan_dir(Sapi::Cli), "/etc/opt/remi/php83/php.d");
        assert_eq!(b.www_pool(), "/etc/opt/remi/php83/php-fpm.d/www.conf");
        assert_eq!(b.ext_source("imagick"), ExtSource::Package("php83-php-pecl-imagick-im7".into()));
        assert_eq!(b.ext_source("sqlite3"), ExtSource::Package("php83-php-pdo".into()));
        assert_eq!(l.default_cli(), MANAGED_PHP_CLI);
        assert_eq!(r.php().ext_toggle(), ExtToggle::EditIni);
        // Debian unchanged
        let d = deb().php().with_repo(remi(&["8.3"]));
        assert_eq!(d.offered_versions().len(), crate::php::PHP_VERSIONS.len());
        assert_eq!(d.default_cli(), "/usr/bin/php");
        assert_eq!(d.resolve("8.3").unwrap().modules_dir(), None);
    }

    #[test]
    fn slot_probes() {
        let d = deb().php();
        assert_eq!(d.slot_from_entry("php-fpm8.3"), Some(PhpSlot { id: "8.3".into(), version: "8.3".into() }));
        assert_eq!(d.slot_from_entry("php-fpm"), None);
        let r = r9().php();
        assert_eq!(r.probe_dir(), "/opt/remi");
        assert_eq!(r.slot_from_entry("php83"), Some(PhpSlot { id: "8.3".into(), version: "8.3".into() }));
        assert_eq!(r.slot_from_entry("php8"), None);
        assert_eq!(r.slot_from_entry("phpxx"), None);
        let a = arch().php();
        assert_eq!(a.slot_from_entry("php-fpm-legacy").unwrap().id, "legacy");
        assert_eq!(a.slot_from_entry("php"), None);
        assert_eq!(php_version_of_tag("74").as_deref(), Some("7.4"));
        assert_eq!(php_version_of_tag("1"), None);
    }

    #[test]
    fn facts_parsing() {
        assert_eq!(HostFacts::parse_systemd_version("systemd 239 (239-82.el8_10.2)\n+PAM +AUDIT"), 239);
        assert_eq!(HostFacts::parse_systemd_version("systemd 255 (255.4-1ubuntu8.4)"), 255);
        assert_eq!(HostFacts::parse_systemd_version("systemd 257.2-2-arch (257.2-2-arch)"), 257);
        assert_eq!(HostFacts::parse_systemd_version(""), 0);
        assert_eq!(HostFacts::parse_selinux(Some("1\n")), SelinuxMode::Enforcing);
        assert_eq!(HostFacts::parse_selinux(Some("0")), SelinuxMode::Permissive);
        assert_eq!(HostFacts::parse_selinux(None), SelinuxMode::Disabled);
        let f = HostFacts { systemd: 239, ..Default::default() };
        assert!(!f.systemd_at_least(247));
    }

    #[test]
    fn info_json_shape() {
        let info = r9().info(true, None, Some(HostFacts { systemd: 252, selinux: SelinuxMode::Enforcing, cgroup_v2: true, php_slots: vec![], kernel: "5.14.0".into() }));
        let j = serde_json::to_value(&info).unwrap();
        assert_eq!(j["family"], "rhel");
        assert_eq!(j["id"], "almalinux");
        assert_eq!(j["pkg"], "dnf");
        assert_eq!(j["firewall"], "firewalld");
        assert_eq!(j["auto_updates"], "dnf_automatic");
        assert_eq!(j["php"], "remi_scl");
        assert_eq!(j["ftp"]["mode"], "native");
        assert_eq!(j["ftp"]["conf"], "single_file");
        assert_eq!(j["features"]["firewall_limit"], false);
        assert_eq!(j["features"]["selinux"], true);
        assert_eq!(j["units"]["firewall"], "firewalld");
        assert_eq!(j["units"]["php8.3-fpm"], "php83-php-fpm");
        assert_eq!(j["facts"]["selinux"], "enforcing");
        assert_eq!(j["php_versions"].as_array().unwrap().len(), crate::php::PHP_VERSIONS.len());
        let back: PlatformInfo = serde_json::from_value(j).unwrap();
        assert_eq!(back, info);
        assert_eq!(serde_json::to_value(deb().info(true, None, None)).unwrap()["facts"], serde_json::Value::Null);
    }

    #[test]
    fn sh_output_is_safe() {
        assert_eq!(sh_quote("a'b"), "'a'\\''b'");
        assert_eq!(sh_quote("x\ny"), "'x y'");
        assert_eq!(sh_name("certbot.timer"), "CERTBOT_TIMER");
        let mut p = r9();
        p.pretty = "Evil'; touch /tmp/pwned; echo '$(id) `id` \\ \n".into();
        let vars = p.sh_vars(true, None);
        let out = render_sh(&vars);
        for line in out.lines() {
            let (k, v) = line.split_once('=').unwrap();
            assert!(k.starts_with("COCKPIT_") && k.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'), "{k}");
            assert!(v.starts_with('\'') && v.ends_with('\''), "{line}");
        }
        assert_eq!(render_sh(&[("bad name".into(), "x".into()), ("lower".into(), "x".into())]), "");
        // evaluate it with a real shell when one is there
        if std::path::Path::new("/bin/sh").exists() {
            let script = format!("{out}\nprintf '%s|%s|%s' \"$COCKPIT_OS_PRETTY\" \"$COCKPIT_UNIT_CRON\" \"$COCKPIT_PHP_UNIT_83\"");
            let o = std::process::Command::new("/bin/sh").arg("-c").arg(&script).env_clear().output().unwrap();
            assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
            assert_eq!(String::from_utf8_lossy(&o.stdout), "Evil'; touch /tmp/pwned; echo '$(id) `id` \\  |crond|php83-php-fpm");
        }
    }

    #[test]
    fn sh_vars_per_family() {
        let get = |p: &Platform, f: Option<&HostFacts>, k: &str| p.sh_vars(true, f).into_iter().find(|(n, _)| n == k).map(|(_, v)| v);
        let d = deb();
        assert_eq!(get(&d, None, "COCKPIT_FAMILY").as_deref(), Some("debian"));
        assert_eq!(get(&d, None, "COCKPIT_WEB_USER").as_deref(), Some("www-data"));
        assert_eq!(get(&d, None, "COCKPIT_OS_CODENAME").as_deref(), Some("jammy"));
        assert_eq!(get(&d, None, "COCKPIT_UNIT_FIREWALL").as_deref(), Some("ufw"));
        assert_eq!(get(&d, None, "COCKPIT_PHP_UNIT_83").as_deref(), Some("php8.3-fpm"));
        assert_eq!(get(&d, None, "COCKPIT_REPO_REMI").as_deref(), Some(""));
        assert_eq!(get(&d, None, "COCKPIT_SYSTEMD"), None);
        // the installer's lists of release 0.1 (scripts/install.sh add_repos, php_packages, install_packages)
        assert_eq!(get(&d, None, "COCKPIT_PKGS_BASE").as_deref(), Some("ca-certificates curl gnupg lsb-release apt-transport-https rsync zstd ufw sqlite3 openssl acl unzip python3 dnsutils"));
        assert_eq!(
            get(&d, None, "COCKPIT_PHP_PKGS_83").as_deref(),
            Some("php8.3-fpm php8.3-cli php8.3-mysql php8.3-pgsql php8.3-sqlite3 php8.3-mbstring php8.3-xml php8.3-curl php8.3-zip php8.3-gd php8.3-intl php8.3-bcmath php8.3-soap php8.3-imagick php8.3-redis php8.3-opcache")
        );
        assert!(!get(&d, None, "COCKPIT_PHP_PKGS_85").unwrap().contains("opcache"));
        assert_eq!(get(&d, None, "COCKPIT_PKGS_POSTGRESQL").as_deref(), Some("postgresql postgresql-client"));
        assert_eq!(get(&d, None, "COCKPIT_PKGS_CERTBOT").as_deref(), Some("certbot python3-certbot-dns-cloudflare"));
        assert_eq!(get(&d, None, "COCKPIT_PKGS_DOCKER").as_deref(), Some("docker-ce docker-ce-cli containerd.io docker-compose-plugin docker-buildx-plugin"));
        assert!(get(&r9(), None, "COCKPIT_PHP_PKGS_83").unwrap().ends_with("php83-php-pdo php83-php-soap"));
        let r = r8();
        assert_eq!(get(&r, None, "COCKPIT_PKGS_FIREWALL").as_deref(), Some("firewalld"));
        assert_eq!(get(&r, None, "COCKPIT_REPO_CRB").as_deref(), Some("powertools"));
        assert_eq!(get(&r, None, "COCKPIT_AUTO_UPDATES").as_deref(), Some("dnf-automatic"));
        let f = HostFacts { systemd: 239, selinux: SelinuxMode::Enforcing, cgroup_v2: false, php_slots: vec![PhpSlot { id: "8.3".into(), version: "8.3".into() }], kernel: String::new() };
        assert_eq!(get(&r, Some(&f), "COCKPIT_SYSTEMD").as_deref(), Some("239"));
        assert_eq!(get(&r, Some(&f), "COCKPIT_SELINUX").as_deref(), Some("enforcing"));
        assert_eq!(get(&r, Some(&f), "COCKPIT_CGROUP_V2").as_deref(), Some("0"));
        assert_eq!(get(&r, Some(&f), "COCKPIT_PHP_INSTALLED").as_deref(), Some("8.3"));
        let a = arch();
        assert_eq!(get(&a, None, "COCKPIT_PHP_KEYS").as_deref(), Some("CURRENT LEGACY"));
        assert_eq!(get(&a, None, "COCKPIT_PHP_UNIT_LEGACY").as_deref(), Some("php-fpm-legacy"));
        assert_eq!(get(&a, None, "COCKPIT_FTP_MODE").as_deref(), Some("container"));
        assert_eq!(get(&a, None, "COCKPIT_FTP_IMAGE").as_deref(), Some("neximus/pure-ftpd"));
        let af = HostFacts { php_slots: vec![PhpSlot { id: "current".into(), version: "8.4".into() }], ..Default::default() };
        assert_eq!(get(&a, Some(&af), "COCKPIT_PHP_INSTALLED").as_deref(), Some("current=8.4"));
    }
}
