//! Phase 12 F9: websites that run an application (Node.js, Python, Go or any binary) instead of static/PHP files.
//!
//! The app runs as a system unit `neximus-app-<site>.service` under the tenant's Linux user, sandboxed to the site
//! folder, listening on a loopback port the panel assigns; nginx stays in front (TLS, WAF, protection) and proxies to it.
//! Builds (`npm ci`, `pip install`...) run as a transient unit with the same sandbox plus CPU/RAM/time limits.
use crate::paths;
use crate::platform::Family;
use crate::validate::{self, V};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Ports the panel hands out to apps (loopback only; ufw keeps them closed from outside).
pub const PORT_MIN: u16 = 20000;
pub const PORT_MAX: u16 = 29999;
/// Node.js major versions the panel installs (official binaries, one folder per major).
pub const NODE_VERSIONS: &[&str] = &["18", "20", "22", "24"];
pub const RUNTIME_DIR: &str = "/opt/cockpit/runtimes";
/// Environment files of the apps: 0640 root:cp-<tenant>, written from the panel's encrypted copy.
pub const ENV_DIR: &str = "/etc/neximus/apps";
/// Unix-socket listen mode: /run/neximus-apps/<site>/app.sock (folder 2750 cp-<tenant>:<web group>, made at boot by
/// /etc/tmpfiles.d/neximus-app-<site>.conf).
pub const RUN_DIR: &str = "/run/neximus-apps";
pub const TMPFILES_DIR: &str = "/etc/tmpfiles.d";
pub const UNIT_DIR: &str = "/etc/systemd/system";
/// Names the environment of an app may not set (the panel sets them, or they would escape the sandbox's intent).
pub const RESERVED_ENV: &[&str] = &["PORT", "HOST", "SOCKET", "HOME", "PATH", "USER", "LOGNAME", "SHELL", "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "NODE_OPTIONS_UNSAFE"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum AppRuntime {
    #[default]
    Node,
    Python,
    /// a Go program: same as `binary`, labelled for the UI
    Go,
    /// any executable in the site folder
    Binary,
}

impl AppRuntime {
    pub fn as_str(&self) -> &'static str {
        match self {
            AppRuntime::Node => "node",
            AppRuntime::Python => "python",
            AppRuntime::Go => "go",
            AppRuntime::Binary => "binary",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum RestartPolicy {
    #[default]
    Always,
    OnFailure,
}

impl RestartPolicy {
    pub fn as_systemd(&self) -> &'static str {
        match self {
            RestartPolicy::Always => "always",
            RestartPolicy::OnFailure => "on-failure",
        }
    }
}

/// How nginx reaches the app: its loopback TCP port ($PORT) or a Unix socket ($SOCKET). The socket cannot be taken
/// by another local process (the folder belongs to the tenant and the web group only), the port can (systemd 249 has
/// no SocketBind enforcement): the panel's port watchdog then stops the squatter (see `verdict`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ListenMode {
    #[default]
    Port,
    Socket,
}

/// What the agent needs to run an app. `env` holds plain values: the API decrypts its stored copy before sending.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSpec {
    pub runtime: AppRuntime,
    /// node: "18" | "20" | "22" | "24"; python: "3.10", "3.12"... (a python3.X on the server); go/binary: ignored
    pub version: Option<String>,
    /// start command. Without `shell` it is split into arguments (quotes allowed) and run without a shell;
    /// `${PORT}` style references are expanded by systemd from the app's environment.
    pub start: String,
    /// run `start` through `/bin/sh -c` (as the tenant, inside the sandbox)
    pub shell: bool,
    /// working directory relative to the site folder ("" = the site folder)
    pub workdir: String,
    /// loopback port given by the panel (PORT_MIN..=PORT_MAX; kept reserved in socket mode too)
    pub port: u16,
    /// port (default) or Unix socket
    pub listen: ListenMode,
    pub env: BTreeMap<String, String>,
    /// build command run through `/bin/sh -c` in a transient sandboxed unit (None = nothing to build)
    pub build: Option<String>,
    /// GET this path on 127.0.0.1:<port> to tell "running" from "answering" (None = TCP connect only)
    pub health_path: Option<String>,
    pub memory_max_mb: u32,
    /// percent of one CPU (100 = one core)
    pub cpu_quota: u32,
    pub tasks_max: u32,
    pub restart: RestartPolicy,
    pub build_memory_mb: u32,
    pub build_cpu_quota: u32,
    pub build_timeout_s: u32,
}

impl Default for AppSpec {
    fn default() -> Self {
        AppSpec {
            runtime: AppRuntime::Node,
            version: Some("22".into()),
            start: String::new(),
            shell: false,
            workdir: String::new(),
            port: 0,
            listen: ListenMode::Port,
            env: BTreeMap::new(),
            build: None,
            health_path: None,
            memory_max_mb: 512,
            cpu_quota: 100,
            tasks_max: 512,
            restart: RestartPolicy::Always,
            build_memory_mb: 1024,
            build_cpu_quota: 200,
            build_timeout_s: 900,
        }
    }
}

pub fn env_key_ok(k: &str) -> bool {
    !k.is_empty()
        && k.len() <= 128
        && k.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn text_ok(s: &str, max: usize) -> bool {
    s.len() <= max && !s.chars().any(|c| c == '\0' || c == '\n' || c == '\r' || (c.is_control() && c != '\t'))
}

pub fn check_python_version(v: &str) -> V {
    let ok = v.strip_prefix("3.").is_some_and(|m| !m.is_empty() && m.len() <= 2 && m.chars().all(|c| c.is_ascii_digit()));
    if ok {
        Ok(())
    } else {
        Err("Python version: 3.X (a python3.X installed on the server).".into())
    }
}

impl AppSpec {
    pub fn check(&self) -> V {
        match self.runtime {
            AppRuntime::Node => {
                let v = self.version.as_deref().unwrap_or("");
                if !NODE_VERSIONS.contains(&v) {
                    return Err(format!("Node.js version: one of {}.", NODE_VERSIONS.join(", ")));
                }
            }
            AppRuntime::Python => check_python_version(self.version.as_deref().unwrap_or(""))?,
            AppRuntime::Go | AppRuntime::Binary => {}
        }
        if self.start.trim().is_empty() {
            return Err("Enter the start command.".into());
        }
        if !text_ok(&self.start, 2000) {
            return Err("Start command: one line, at most 2000 characters.".into());
        }
        if !self.shell {
            let args = split_args(&self.start)?;
            if args.is_empty() || args.len() > 64 {
                return Err("Start command: 1-64 arguments.".into());
            }
        }
        validate::rel_path(&self.workdir)?;
        if !(PORT_MIN..=PORT_MAX).contains(&self.port) {
            return Err(format!("App port: {PORT_MIN}-{PORT_MAX}."));
        }
        if self.env.len() > 100 {
            return Err("At most 100 environment variables.".into());
        }
        for (k, v) in &self.env {
            if !env_key_ok(k) {
                return Err(format!("Environment variable \"{k}\": letters, digits and _, not starting with a digit."));
            }
            if RESERVED_ENV.contains(&k.as_str()) {
                return Err(format!("{k} is set by the panel and cannot be changed."));
            }
            if !text_ok(v, 4096) {
                return Err(format!("{k}: one line, at most 4096 characters."));
            }
        }
        if let Some(b) = &self.build {
            if b.trim().is_empty() || !text_ok(b, 2000) {
                return Err("Build command: one line, at most 2000 characters.".into());
            }
        }
        if let Some(h) = &self.health_path {
            if !h.starts_with('/') || h.len() > 200 || h.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err("Health check path: starts with /, no spaces, at most 200 characters.".into());
            }
        }
        if !(64..=16384).contains(&self.memory_max_mb) || !(64..=16384).contains(&self.build_memory_mb) {
            return Err("Memory limit: 64-16384 MB.".into());
        }
        if !(10..=800).contains(&self.cpu_quota) || !(10..=800).contains(&self.build_cpu_quota) {
            return Err("CPU limit: 10-800 % of one core.".into());
        }
        if !(16..=4096).contains(&self.tasks_max) {
            return Err("Process limit: 16-4096.".into());
        }
        if !(30..=3600).contains(&self.build_timeout_s) {
            return Err("Build time limit: 30-3600 seconds.".into());
        }
        Ok(())
    }

    /// The runtime folder an app needs before it can start (None = nothing to install).
    pub fn runtime_dir(&self) -> Option<String> {
        match self.runtime {
            AppRuntime::Node => self.version.as_deref().map(node_dir),
            _ => None,
        }
    }

    pub fn python_bin(&self) -> Option<String> {
        match self.runtime {
            AppRuntime::Python => self.version.as_deref().map(|v| format!("/usr/bin/python{v}")),
            _ => None,
        }
    }
}

/// How the agent tells that python3.X can create a virtualenv (`python3.X -m venv` needs ensurepip and its wheels).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VenvProbe {
    /// Debian/Ubuntu: ensurepip is split off into python3.X-venv; this file is there when it is installed
    File(String),
    /// RHEL, Arch: ensurepip is part of the interpreter's packages (RHEL: its wheels in python3.X-pip-wheel /
    /// -setuptools-wheel, required by python3.X-libs). Run `python3.X -I -c VENV_PROBE`; exit 0 = usable.
    Import,
}

/// Python code of `VenvProbe::Import`: venv and ensurepip import, and the wheels ensurepip would install exist.
/// RHEL debundles them (/usr/share/python3.X-wheels, python3.X-pip-wheel), and `import ensurepip` alone still
/// succeeds when they were removed (checked on rockylinux:8 with 3.6 and 3.11, rockylinux:9 with 3.9, Arch 3.14):
/// 3.11+ list them in `_get_packages()`, older RHEL builds keep them in `_WHEEL_DIR`.
pub const VENV_PROBE: &str = "import ensurepip as e, os, sysconfig, venv
d = os.path.join(os.path.dirname(e.__file__), '_bundled')
g = getattr(e, '_get_packages', None)
if g:
    for p in g().values():
        assert os.path.exists(p.wheel_path or os.path.join(d, p.wheel_name)), p
else:
    ds = [x for x in (sysconfig.get_config_var('WHEEL_PKG_DIR'), getattr(e, '_WHEEL_DIR', None), d) if x and os.path.isdir(x)]
    assert any(f.startswith('pip-') and f.endswith('.whl') for x in ds for f in os.listdir(x)), 'no pip wheel'
";

pub fn venv_probe(family: Family, v: &str) -> VenvProbe {
    match family {
        Family::Debian => VenvProbe::File(format!("/usr/lib/python{v}/ensurepip/__init__.py")),
        Family::Rhel | Family::Arch => VenvProbe::Import,
    }
}

/// Packages that give python3.X its virtualenv support. `owner`: the package that owns /usr/bin/python3.X (RHEL
/// `rpm -qf`, e.g. python3.11, python39, python3; Arch `pacman -Qqo`, python). Debian: python3.X-venv. RHEL: the
/// ensurepip wheels of that interpreter (<owner>-pip-wheel, and <owner>-setuptools-wheel before 3.12). Arch: the
/// interpreter's own package again (it ships ensurepip). Empty: nothing the panel can install.
pub fn venv_packages(family: Family, v: &str, owner: Option<&str>) -> Vec<String> {
    match family {
        Family::Debian => vec![format!("python{v}-venv")],
        Family::Rhel => {
            let Some(o) = owner.filter(|o| !o.is_empty()) else { return Vec::new() };
            let minor: u32 = v.strip_prefix("3.").and_then(|m| m.parse().ok()).unwrap_or(0);
            // EL8's python36 uses the wheels of the system python (python3-pip-wheel)
            let o = if o == "python36" { "python3" } else { o };
            let mut p = vec![format!("{o}-pip-wheel")];
            if minor < 12 {
                p.push(format!("{o}-setuptools-wheel"));
            }
            p
        }
        Family::Arch => owner.filter(|o| !o.is_empty()).map(|o| vec![o.to_string()]).unwrap_or_default(),
    }
}

pub fn node_dir(major: &str) -> String {
    format!("{RUNTIME_DIR}/node/{major}")
}

/// Prefix of the app units ("neximus-app-"; "cockpit-app-" before release 0.2, renamed by the upgrade).
pub fn unit_prefix() -> String {
    format!("{}-app-", paths::OS_PREFIX)
}

pub fn unit_name(site: &str) -> String {
    format!("{}{site}.service", unit_prefix())
}

pub fn unit_path(site: &str) -> String {
    format!("{UNIT_DIR}/{}", unit_name(site))
}

/// Unix socket of an app in socket mode.
pub fn socket_path(site: &str) -> String {
    format!("{RUN_DIR}/{site}/app.sock")
}

pub fn socket_dir(site: &str) -> String {
    format!("{RUN_DIR}/{site}")
}

/// The socket nginx connects to (security review L5): a hard link of the app's socket that root makes in
/// root's folder RUN_DIR after checking it is a socket of the folder's owner. The tenant can replace app.sock in its
/// own folder at any time (a symlink to another tenant's socket, say); it cannot touch this name.
pub fn proxy_socket_path(site: &str) -> String {
    format!("{RUN_DIR}/{site}.sock")
}

/// The agent binary the unit calls (as root, `+`) after the start to make that link.
pub const AGENT_BIN: &str = "/usr/local/bin/neximus-agent";

pub fn tmpfiles_path(site: &str) -> String {
    format!("{TMPFILES_DIR}/{}{site}.conf", unit_prefix())
}

/// systemd-tmpfiles line recreating the socket folder at boot: setgid, owned by the tenant, group = web server, so
/// nginx (and nobody else) can reach the socket.
pub fn render_tmpfiles(owner: &str, site: &str, web_group: &str) -> String {
    format!("# Managed by Neximus Cockpit. Changes made here are overwritten.\nd {} 2750 {} {} -\n", socket_dir(site), paths::linux_user(owner), web_group)
}

pub fn env_path(site: &str) -> String {
    format!("{ENV_DIR}/{site}.env")
}

/// The journal source name of an app's logs (logs::journal_units knows it).
pub fn journal_name(site: &str) -> String {
    format!("app-{site}")
}

/// Shell-like split without a shell: whitespace separates, '...' is literal, "..." allows \" and \\, \ escapes outside.
pub fn split_args(s: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut has = false;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' => {
                if has {
                    out.push(std::mem::take(&mut cur));
                    has = false;
                }
            }
            '\'' => {
                has = true;
                loop {
                    match chars.next() {
                        Some('\'') => break,
                        Some(x) => cur.push(x),
                        None => return Err("Start command: unclosed ' quote.".into()),
                    }
                }
            }
            '"' => {
                has = true;
                loop {
                    match chars.next() {
                        Some('"') => break,
                        Some('\\') => match chars.next() {
                            Some(x @ ('"' | '\\' | '$')) => cur.push(x),
                            Some(x) => {
                                cur.push('\\');
                                cur.push(x);
                            }
                            None => return Err("Start command: unclosed \" quote.".into()),
                        },
                        Some(x) => cur.push(x),
                        None => return Err("Start command: unclosed \" quote.".into()),
                    }
                }
            }
            '\\' => {
                has = true;
                match chars.next() {
                    Some(x) => cur.push(x),
                    None => return Err("Start command: ends with \\.".into()),
                }
            }
            x => {
                has = true;
                cur.push(x);
            }
        }
    }
    if has {
        out.push(cur);
    }
    Ok(out)
}

/// One ExecStart argument for systemd: double-quoted, \ and " escaped, % doubled. `keep_vars` leaves `$` alone
/// (systemd expands ${VAR} from the environment); otherwise `$` becomes `$$` (a literal dollar for the program).
pub fn systemd_arg(a: &str, keep_vars: bool) -> String {
    let mut s = String::with_capacity(a.len() + 2);
    s.push('"');
    for c in a.chars() {
        match c {
            '\\' => s.push_str("\\\\"),
            '"' => s.push_str("\\\""),
            '%' => s.push_str("%%"),
            '$' if !keep_vars => s.push_str("$$"),
            c => s.push(c),
        }
    }
    s.push('"');
    s
}

/// A value of an EnvironmentFile line: double-quoted with \ " $ ` escaped (systemd does not expand them there,
/// but escaping keeps the value literal however it is read).
pub fn env_value(v: &str) -> String {
    let mut s = String::with_capacity(v.len() + 2);
    s.push('"');
    for c in v.chars() {
        match c {
            '\\' => s.push_str("\\\\"),
            '"' => s.push_str("\\\""),
            c => s.push(c),
        }
    }
    s.push('"');
    s
}

pub fn site_root(owner: &str, site: &str) -> String {
    paths::site_dir(owner, site)
}

pub fn workdir(owner: &str, site: &str, spec: &AppSpec) -> String {
    let w = validate::clean_rel(&spec.workdir);
    let base = site_root(owner, site);
    if w.is_empty() {
        base
    } else {
        format!("{base}/{w}")
    }
}

/// $HOME of the app (npm/pip caches): inside the site folder, the only writable place.
pub fn home_dir(owner: &str, site: &str) -> String {
    format!("{}/.home", site_root(owner, site))
}

pub fn search_path(owner: &str, site: &str, spec: &AppSpec) -> String {
    let wd = workdir(owner, site, spec);
    let root = site_root(owner, site);
    let mut p: Vec<String> = Vec::new();
    match spec.runtime {
        AppRuntime::Node => {
            p.push(format!("{wd}/node_modules/.bin"));
            if let Some(d) = spec.runtime_dir() {
                p.push(format!("{d}/bin"));
            }
        }
        AppRuntime::Python => p.push(format!("{root}/.venv/bin")),
        AppRuntime::Go | AppRuntime::Binary => p.push(wd.clone()),
    }
    p.extend(["/usr/local/bin", "/usr/bin", "/bin"].iter().map(|s| s.to_string()));
    p.join(":")
}

// ------------------------------------------------------------------ systemd versions (RHEL 8 = 239)

/// Where a property line goes: an app's unit file, or a `systemd-run --property=` of a build. They differ: systemd
/// only warns about (and ignores) a key it does not know in a unit file, but `systemd-run` refuses the whole
/// transient unit ("Unknown assignment"), and its client knows fewer keys than the unit file parser.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    UnitFile,
    Transient,
}

/// Oldest systemd that takes the property `key` (the part before `=`) in `t`; 0 = every supported version.
/// Upstream versions, except where a supported distribution differs (checked on rockylinux:8, systemd 239-82.el8:
/// `systemd-analyze verify` for unit files, `systemd-run --property=` for transient units):
/// - RestrictSUIDSGID= (upstream 242) is known to RHEL 8's unit file parser (backport); an upstream 239-241 would
///   warn and ignore it, which is harmless in a unit file. RHEL 8's systemd-run refuses it.
/// - LockPersonality= (235) is refused by RHEL 8's systemd-run although its unit files take it; 249 takes it.
pub fn min_systemd(key: &str, t: Target) -> u32 {
    match (key, t) {
        ("ProtectHostname", _) => 242,
        ("ProtectKernelLogs", _) => 244,
        ("ProtectClock", _) => 245,
        ("ProtectProc" | "ProcSubset", _) => 247,
        ("SocketBindAllow" | "SocketBindDeny", _) => 249,
        ("RestrictSUIDSGID", Target::UnitFile) => 239,
        ("RestrictSUIDSGID", Target::Transient) => 242,
        ("LockPersonality", Target::Transient) => 240,
        _ => 0,
    }
}

/// Is the property line `Key=value` taken by systemd `version` in `t`? 0 = unknown version: everything (the
/// behaviour before the port; every Debian/Ubuntu target has systemd ≥ 249).
pub fn supported(line: &str, version: u32, t: Target) -> bool {
    let key = line.split_once('=').map(|(k, _)| k).unwrap_or(line);
    version == 0 || version >= min_systemd(key, t)
}

/// Removes the lines systemd `version` does not take in `t` and adds what replaces them on old systemd: the system
/// calls ProtectClock=, ProtectKernelLogs= and ProtectHostname= block (`~@clock`, `syslog`, `sethostname`
/// `setdomainname`, answered with EPERM like those settings do). Nothing replaces ProtectProc=invisible
/// (/proc per-mount options need Linux 5.8), RestrictSUIDSGID= (NoNewPrivileges= already makes set-uid bits
/// ineffective) and LockPersonality= of a build on 239. SocketBind* is covered by the panel's port watchdog.
/// On systemd ≥ 249 the lines are returned unchanged.
pub fn adapt(lines: Vec<String>, version: u32, t: Target) -> Vec<String> {
    let mut deny: Vec<&str> = Vec::new();
    let mut out = Vec::with_capacity(lines.len() + 2);
    for l in lines {
        if supported(&l, version, t) {
            out.push(l);
            continue;
        }
        match l.as_str() {
            "ProtectClock=yes" => deny.push("@clock"),
            "ProtectKernelLogs=yes" => deny.push("syslog"),
            "ProtectHostname=yes" => deny.extend(["sethostname", "setdomainname"]),
            _ => {}
        }
    }
    if !deny.is_empty() {
        out.push(format!("SystemCallFilter=~{}", deny.join(" ")));
        out.push("SystemCallErrorNumber=EPERM".into());
    }
    out
}

/// `systemd-run` learned `--working-directory=` in 240; older ones take the WorkingDirectory= property.
pub fn run_working_directory(dir: &str, version: u32) -> String {
    if version != 0 && version < 240 {
        format!("--property=WorkingDirectory={dir}")
    } else {
        format!("--working-directory={dir}")
    }
}

/// systemd 239 (RHEL 8) applies the unit's UMask= to the folders it creates as mount points for BindPaths= inside
/// TemporaryFileSystem=: /var/www/users/<tenant> becomes 0750 root and the app cannot reach its own site folder
/// (seen on rockylinux:8; 249 and later create them 0755). Below 249 the umask is set by a shell in front of the
/// program instead of UMask=.
pub fn umask_by_shell(version: u32) -> bool {
    version != 0 && version < 249
}

/// `/bin/sh -c "umask U && exec \"$@\"" sh <ExecStart>`: `exec_start` (already in systemd syntax) runs with that
/// umask; `$$` is systemd's literal `$`.
pub fn umask_wrap(exec: &str, umask: &str) -> String {
    format!("/bin/sh -c \"umask {umask} && exec \\\"$$@\\\"\" sh {exec}")
}

/// The sandbox of the app service on a host with systemd `version` (0 = unknown: the full set).
pub fn sandbox_for(owner: &str, site: &str, version: u32, t: Target) -> Vec<String> {
    adapt(sandbox(owner, site), version, t)
}

/// The sandbox shared by the service and its builds (systemd property lines, without the `[Service]` header), as
/// systemd ≥ 249 takes it; `sandbox_for` adapts it to the host.
pub fn sandbox(owner: &str, site: &str) -> Vec<String> {
    let root = site_root(owner, site);
    vec![
        "NoNewPrivileges=yes".into(),
        "ProtectSystem=strict".into(),
        "ProtectHome=yes".into(),
        // other tenants' folders are not even visible: only this site's folder is mounted back
        format!("TemporaryFileSystem={}:ro", paths::TENANT_BASE),
        format!("BindPaths={root}"),
        format!("ReadWritePaths={root}"),
        "PrivateTmp=yes".into(),
        "PrivateDevices=yes".into(),
        "ProtectKernelTunables=yes".into(),
        "ProtectKernelModules=yes".into(),
        "ProtectKernelLogs=yes".into(),
        "ProtectControlGroups=yes".into(),
        "ProtectClock=yes".into(),
        "ProtectHostname=yes".into(),
        "ProtectProc=invisible".into(),
        "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK".into(),
        "RestrictNamespaces=yes".into(),
        "RestrictRealtime=yes".into(),
        "RestrictSUIDSGID=yes".into(),
        "LockPersonality=yes".into(),
        "SystemCallArchitectures=native".into(),
        "UMask=0027".into(),
    ]
}

/// The environment the panel sets (the EnvironmentFile overrides nothing of it: reserved names are refused).
pub fn base_env(owner: &str, site: &str, spec: &AppSpec) -> Vec<(String, String)> {
    let mut v = match spec.listen {
        ListenMode::Port => vec![("PORT".to_string(), spec.port.to_string()), ("HOST".to_string(), "127.0.0.1".to_string())],
        ListenMode::Socket => vec![("SOCKET".to_string(), socket_path(site))],
    };
    v.push(("HOME".to_string(), home_dir(owner, site)));
    v.push(("PATH".to_string(), search_path(owner, site, spec)));
    if spec.runtime == AppRuntime::Node && !spec.env.contains_key("NODE_ENV") {
        v.push(("NODE_ENV".into(), "production".into()));
    }
    if spec.runtime == AppRuntime::Python && !spec.env.contains_key("PYTHONUNBUFFERED") {
        v.push(("PYTHONUNBUFFERED".into(), "1".into()));
    }
    v
}

/// ExecStart value: `/usr/bin/env -- argv…` (PATH from the unit resolves the program) or `/bin/sh -c "…"`.
pub fn exec_start(spec: &AppSpec) -> Result<String, String> {
    if spec.shell {
        Ok(format!("/bin/sh -c {}", systemd_arg(&spec.start, false)))
    } else {
        let args = split_args(&spec.start)?;
        let quoted: Vec<String> = args.iter().map(|a| systemd_arg(a, true)).collect();
        Ok(format!("/usr/bin/env -- {}", quoted.join(" ")))
    }
}

/// /etc/systemd/system/neximus-app-<site>.service for a host with systemd `systemd` (`HostFacts::systemd`; 0 =
/// unknown: every property, as on systemd ≥ 249). On older systemd (RHEL 8: 239) the properties it does not know
/// are left out or replaced (`adapt`). cgroup v1 needs nothing here: systemd applies MemoryMax= as MemoryLimit= on
/// the legacy hierarchy (src/core/cgroup.c since 231), CPUQuota= and TasksMax= have v1 controllers.
pub fn render_unit(owner: &str, site: &str, spec: &AppSpec, systemd: u32) -> Result<String, String> {
    let user = paths::linux_user(owner);
    let mut l = vec![
        "# Managed by Neximus Cockpit. Changes made here are overwritten.".to_string(),
        "[Unit]".into(),
        format!("Description=Neximus Cockpit app {site} ({})", spec.runtime.as_str()),
        "After=network-online.target".into(),
        "Wants=network-online.target".into(),
        "StartLimitIntervalSec=300".into(),
        "StartLimitBurst=10".into(),
        String::new(),
        "[Service]".into(),
        "Type=simple".into(),
        format!("User={user}"),
        format!("Group={user}"),
        format!("WorkingDirectory={}", workdir(owner, site, spec)),
    ];
    for (k, v) in base_env(owner, site, spec) {
        // Environment= values are not variable-expanded by systemd: keep `$` as it is
        l.push(format!("Environment={}", systemd_arg(&format!("{k}={v}"), true)));
    }
    l.push(format!("EnvironmentFile=-{}", env_path(site)));
    if spec.listen == ListenMode::Socket {
        // a stale socket from the previous run would make bind() fail (removed as the tenant, it owns it)
        l.push(format!("ExecStartPre=-/bin/rm -f -- {}", socket_path(site)));
    }
    // the umask of the app's files: 0027, socket mode 0007 (nginx's group must be able to connect)
    let umask = if spec.listen == ListenMode::Socket { "0007" } else { "0027" };
    let by_shell = umask_by_shell(systemd);
    if by_shell {
        l.push(format!("ExecStart={}", umask_wrap(&exec_start(spec)?, umask)));
    } else {
        l.push(format!("ExecStart={}", exec_start(spec)?));
    }
    if spec.listen == ListenMode::Socket {
        // root (+) links the socket the app made into root's folder, where nginx connects (security review L5);
        // `-`: an app that is slow to create its socket still starts (the panel's periodic check links it later)
        l.push(format!("ExecStartPost=-+{AGENT_BIN} app-socket-link {site} --wait 30"));
    }
    l.push(format!("Restart={}", spec.restart.as_systemd()));
    l.push("RestartSec=3".into());
    l.push("TimeoutStopSec=20".into());
    l.push("KillMode=mixed".into());
    l.push(format!("SyslogIdentifier=app-{site}"));
    l.push(format!("MemoryMax={}M", spec.memory_max_mb));
    l.push(format!("CPUQuota={}%", spec.cpu_quota));
    l.push(format!("TasksMax={}", spec.tasks_max));
    l.extend(sandbox_for(owner, site, systemd, Target::UnitFile).into_iter().filter(|p| !(by_shell && p.starts_with("UMask="))));
    let mut bind = Vec::new();
    match spec.listen {
        ListenMode::Port => {
            // the app may listen on its own port only (outbound connections and UDP are not affected); ignored by
            // systemd builds without BPF (249 on Ubuntu 22.04): the panel's port watchdog covers those
            bind.push(format!("SocketBindAllow=tcp:{}", spec.port));
        }
        ListenMode::Socket => {
            l.push(format!("ReadWritePaths={}", socket_dir(site)));
            // the socket must be writable by the web group (nginx connects to it); the folder is setgid web group
            if !by_shell {
                l.push(format!("UMask={umask}"));
            }
        }
    }
    bind.push("SocketBindAllow=udp".into());
    bind.push("SocketBindDeny=any".into());
    l.extend(bind.into_iter().filter(|b| supported(b, systemd, Target::UnitFile)));
    l.push(String::new());
    l.push("[Install]".into());
    l.push("WantedBy=multi-user.target".into());
    l.push(String::new());
    Ok(l.join("\n"))
}

/// /etc/neximus/apps/<site>.env
pub fn render_env(spec: &AppSpec) -> String {
    let mut s = String::from("# Managed by Neximus Cockpit. Changes made here are overwritten.\n");
    for (k, v) in &spec.env {
        s.push_str(&format!("{k}={}\n", env_value(v)));
    }
    s
}

/// `systemd-run` arguments of a build (after `systemd-run`): a transient unit with the app's sandbox and limits, as
/// systemd `systemd` takes them (0 = unknown: as systemd ≥ 249). systemd-run refuses a transient unit with one
/// property it does not know, so the set is adapted to the host (`adapt`).
pub fn build_args(owner: &str, site: &str, spec: &AppSpec, unit: &str, systemd: u32) -> Result<Vec<String>, String> {
    let Some(cmd) = &spec.build else { return Err("This app has no build command.".into()) };
    let user = paths::linux_user(owner);
    let mut a = vec![
        "--quiet".to_string(),
        "--wait".into(),
        "--pipe".into(),
        "--collect".into(),
        format!("--unit={unit}"),
        format!("--uid={user}"),
        format!("--gid={user}"),
        run_working_directory(&workdir(owner, site, spec), systemd),
        format!("--property=MemoryMax={}M", spec.build_memory_mb),
        format!("--property=CPUQuota={}%", spec.build_cpu_quota),
        format!("--property=RuntimeMaxSec={}", spec.build_timeout_s),
        format!("--property=TasksMax={}", spec.tasks_max.max(256)),
        format!("--property=EnvironmentFile=-{}", env_path(site)),
    ];
    let by_shell = umask_by_shell(systemd);
    for p in sandbox_for(owner, site, systemd, Target::Transient).into_iter().filter(|p| !(by_shell && p.starts_with("UMask="))) {
        a.push(format!("--property={p}"));
    }
    for (k, v) in base_env(owner, site, spec) {
        if k == "PORT" || k == "HOST" {
            continue;
        }
        a.push(format!("--setenv={k}={v}"));
    }
    let script = build_command(owner, site, spec, cmd);
    a.extend(["/bin/sh".to_string(), "-c".into(), if by_shell { format!("umask 0027; {script}") } else { script }]);
    Ok(a)
}

/// The shell text of a build: Python apps get their virtualenv created first (paths are slugs: no quoting needed).
pub fn build_command(owner: &str, site: &str, spec: &AppSpec, cmd: &str) -> String {
    match spec.python_bin() {
        Some(py) => {
            let venv = format!("{}/.venv", site_root(owner, site));
            format!("[ -x {venv}/bin/python ] || {py} -m venv {venv} || exit 1; {cmd}")
        }
        None => cmd.to_string(),
    }
}

/// Pick the Linux tarball of `arch` (x64 / arm64) from a Node.js SHASUMS256.txt: (file name, sha256 hex).
pub fn node_tarball(shasums: &str, arch: &str) -> Option<(String, String)> {
    shasums.lines().find_map(|l| {
        let mut it = l.split_whitespace();
        let sha = it.next()?;
        let file = it.next()?;
        let ok = file.starts_with("node-v") && file.ends_with(&format!("-linux-{arch}.tar.xz")) && sha.len() == 64 && sha.chars().all(|c| c.is_ascii_hexdigit());
        ok.then(|| (file.to_string(), sha.to_lowercase()))
    })
}

pub fn node_base_url(major: &str) -> String {
    format!("https://nodejs.org/dist/latest-v{major}.x")
}

pub fn node_arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        _ => "x64",
    }
}

/// Who listens on an app's port (SocketBind* is not enforced by systemd builds without the BPF framework, e.g. 249 on Ubuntu 22.04).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "owner", rename_all = "snake_case")]
pub enum PortOwner {
    /// nobody listens
    None,
    /// the app itself
    App,
    /// another app site's unit: its site name
    OtherApp { site: String },
    /// any other process (its systemd unit when known)
    Other { unit: Option<String> },
}

/// The systemd unit of a process from its /proc/<pid>/cgroup text ("0::/system.slice/neximus-app-shop.service").
pub fn unit_from_cgroup(cg: &str) -> Option<String> {
    cg.lines().find_map(|l| {
        let path = l.rsplit(':').next()?;
        path.split('/').rev().find(|c| c.ends_with(".service") || c.ends_with(".scope")).map(|c| c.to_string())
    })
}

/// "neximus-app-<site>.service" → site (also the name before release 0.2, "cockpit-app-<site>.service": an app
/// started before the upgrade is still the site's own app)
pub fn site_of_unit(unit: &str) -> Option<String> {
    let legacy = paths::legacy_os_name("app-");
    let s = unit.strip_prefix(unit_prefix().as_str()).or_else(|| unit.strip_prefix(legacy.as_str()))?.strip_suffix(".service")?;
    validate::slug(s).ok().map(|_| s.to_string())
}

/// Classify the listener of `site`'s port from the listener's cgroup text (None = nobody listens).
pub fn classify(site: &str, listener_cgroup: Option<&str>) -> PortOwner {
    let Some(cg) = listener_cgroup else { return PortOwner::None };
    let unit = unit_from_cgroup(cg);
    match unit.as_deref().and_then(site_of_unit) {
        Some(s) if s == site => PortOwner::App,
        Some(s) => PortOwner::OtherApp { site: s },
        None => PortOwner::Other { unit },
    }
}

impl PortOwner {
    /// The value stored as `app_sites.port_conflict` (None = no conflict).
    pub fn conflict(&self) -> Option<String> {
        match self {
            PortOwner::None | PortOwner::App => None,
            PortOwner::OtherApp { site } => Some(format!("app:{site}")),
            PortOwner::Other { unit } => Some(format!("other:{}", unit.as_deref().unwrap_or("unknown"))),
        }
    }
}

/// What the periodic check does with a stored conflict and the one just seen.
#[derive(Debug, PartialEq, Eq)]
pub enum ConflictStep {
    /// a new (or different) conflict: store + audit + notify once
    Raise(String),
    /// the conflict is gone: clear it
    Clear,
    Nothing,
}

pub fn conflict_step(stored: Option<&str>, seen: Option<&str>) -> ConflictStep {
    match (stored, seen) {
        (None, None) => ConflictStep::Nothing,
        (Some(_), None) => ConflictStep::Clear,
        (Some(a), Some(b)) if a == b => ConflictStep::Nothing,
        (_, Some(b)) => ConflictStep::Raise(b.to_string()),
    }
}

/// What the port watchdog does with one listener in the panel's app port range (PORT_MIN..=PORT_MAX).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// the app the port belongs to (its own unit)
    Ok,
    /// a tenant's or unprivileged process: SIGTERM, then SIGKILL after 3 s
    Kill,
    /// root or a system account: never killed, only reported
    Report,
}

/// `expected_site`: the app site the port is assigned to (None = a free port of the range: nobody may listen on it,
/// pre-binding free ports is how a squatter would wait for the next app). `unit`: the listener's systemd unit.
/// `uid`/`user`: the listener's owner.
pub fn verdict(expected_site: Option<&str>, unit: Option<&str>, uid: u32, user: Option<&str>) -> Verdict {
    if let (Some(site), Some(u)) = (expected_site, unit) {
        if site_of_unit(u).as_deref() == Some(site) {
            return Verdict::Ok;
        }
    }
    if uid == 0 {
        return Verdict::Report;
    }
    if user.is_some_and(|u| u.starts_with("cp-")) || uid >= 1000 {
        return Verdict::Kill;
    }
    Verdict::Report
}

/// Local port of an `ss -ltnpH` line (column 4: "127.0.0.1:20001", "[::1]:20001", "*:20001").
pub fn ss_port(line: &str) -> Option<u16> {
    line.split_whitespace().nth(3)?.rsplit(':').next()?.parse().ok()
}

/// Every pid of an `ss -ltnpH` line (`users:(("node",pid=12,fd=3),("node",pid=13,fd=3))`).
pub fn ss_pids(line: &str) -> Vec<u32> {
    let mut out = Vec::new();
    let mut rest = line;
    while let Some(i) = rest.find("pid=") {
        rest = &rest[i + 4..];
        let n: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(p) = n.parse::<u32>() {
            if !out.contains(&p) {
                out.push(p);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watchdog_verdicts() {
        // the app itself on its own port
        assert_eq!(verdict(Some("shop"), Some("neximus-app-shop.service"), 1001, Some("cp-bob")), Verdict::Ok);
        // another app, a tenant's cron/PHP/shell process, or anything on a free port of the range: killed
        assert_eq!(verdict(Some("shop"), Some("neximus-app-blog.service"), 1002, Some("cp-eve")), Verdict::Kill);
        assert_eq!(verdict(Some("shop"), Some("php8.3-fpm.service"), 1002, Some("cp-eve")), Verdict::Kill);
        assert_eq!(verdict(None, Some("cron.service"), 1002, Some("cp-eve")), Verdict::Kill);
        assert_eq!(verdict(Some("shop"), None, 1500, None), Verdict::Kill);
        // root and system accounts are never killed
        assert_eq!(verdict(Some("shop"), Some("docker.service"), 0, Some("root")), Verdict::Report);
        assert_eq!(verdict(None, None, 33, Some("www-data")), Verdict::Report);
        // a unit named like the app but the port belongs to another app: not "Ok"
        assert_eq!(verdict(Some("blog"), Some("neximus-app-shop.service"), 1001, Some("cp-bob")), Verdict::Kill);
    }

    #[test]
    fn ss_parsing() {
        let l = r#"LISTEN 0 511 127.0.0.1:20001 0.0.0.0:* users:(("node",pid=1234,fd=18),("node",pid=1240,fd=18))"#;
        assert_eq!(ss_port(l), Some(20001));
        assert_eq!(ss_pids(l), vec![1234, 1240]);
        assert_eq!(ss_port("LISTEN 0 4096 [::1]:25000 [::]:*"), Some(25000));
        assert_eq!(ss_port("LISTEN 0 4096 *:80 *:*"), Some(80));
        assert!(ss_pids("LISTEN 0 4096 *:80 *:*").is_empty());
    }

    #[test]
    fn socket_mode_unit_and_tmpfiles() {
        let mut s = AppSpec { start: "node server.js".into(), port: 20001, listen: ListenMode::Socket, ..Default::default() };
        s.env.clear();
        let u = render_unit("bob", "shop", &s, 249).unwrap();
        assert!(u.contains("Environment=\"SOCKET=/run/neximus-apps/shop/app.sock\""), "{u}");
        assert!(!u.contains("PORT="));
        assert!(u.contains("ReadWritePaths=/run/neximus-apps/shop"));
        assert!(u.contains("ExecStartPre=-/bin/rm -f -- /run/neximus-apps/shop/app.sock"));
        assert!(u.contains("UMask=0007") && !u.contains("SocketBindAllow=tcp"));
        // security review L5: root links the socket where nginx connects, after the start
        assert!(u.contains("ExecStartPost=-+/usr/local/bin/neximus-agent app-socket-link shop --wait 30"), "{u}");
        assert_eq!(proxy_socket_path("shop"), "/run/neximus-apps/shop.sock");
        let p = render_unit("bob", "shop", &AppSpec { start: "node server.js".into(), port: 20001, ..Default::default() }, 249).unwrap();
        assert!(p.contains("PORT=20001") && p.contains("SocketBindAllow=tcp:20001") && !p.contains("SOCKET="));
        assert_eq!(render_tmpfiles("bob", "shop", "www-data").lines().nth(1), Some("d /run/neximus-apps/shop 2750 cp-bob www-data -"));
        let mut r = AppSpec { start: "x".into(), port: 20001, ..Default::default() };
        r.env.insert("SOCKET".into(), "/tmp/x".into());
        assert!(r.check().is_err(), "SOCKET is reserved");
    }

    fn spec() -> AppSpec {
        AppSpec { start: "node server.js".into(), port: 20001, ..Default::default() }
    }

    #[test]
    fn split() {
        assert_eq!(split_args("node  server.js --port ${PORT}").unwrap(), vec!["node", "server.js", "--port", "${PORT}"]);
        assert_eq!(split_args(r#"a 'b c' "d \"e\" \\ f" g\ h"#).unwrap(), vec!["a", "b c", "d \"e\" \\ f", "g h"]);
        assert_eq!(split_args("x ''").unwrap(), vec!["x", ""]);
        assert!(split_args("a 'b").is_err() && split_args("a \"b").is_err() && split_args("a\\").is_err());
    }

    #[test]
    fn validation() {
        assert!(spec().check().is_ok());
        let mut s = spec();
        s.version = Some("16".into());
        assert!(s.check().is_err());
        let mut s = spec();
        s.port = 8080;
        assert!(s.check().is_err());
        let mut s = spec();
        s.env.insert("PATH".into(), "/x".into());
        assert!(s.check().unwrap_err().contains("PATH"));
        let mut s = spec();
        s.env.insert("1BAD".into(), "x".into());
        assert!(s.check().is_err());
        let mut s = spec();
        s.env.insert("GOOD".into(), "a\nb".into());
        assert!(s.check().is_err());
        let mut s = spec();
        s.start = "node a.js\nrm -rf /".into();
        assert!(s.check().is_err());
        let mut s = spec();
        s.workdir = "../other".into();
        assert!(s.check().is_err());
        let mut s = spec();
        s.health_path = Some("health".into());
        assert!(s.check().is_err());
        let s = AppSpec { runtime: AppRuntime::Python, version: Some("3.10".into()), start: "python app.py".into(), port: 20002, ..Default::default() };
        assert!(s.check().is_ok());
        let s = AppSpec { runtime: AppRuntime::Python, version: Some("2.7".into()), ..s };
        assert!(s.check().is_err());
        let s = AppSpec { runtime: AppRuntime::Go, version: None, start: "./server".into(), port: 20003, ..Default::default() };
        assert!(s.check().is_ok());
        let mut s = spec();
        s.memory_max_mb = 10;
        assert!(s.check().is_err());
    }

    #[test]
    fn unit() {
        let mut s = spec();
        s.start = "node server.js --name \"my app\" 100% $HOME".into();
        s.workdir = "app".into();
        let u = render_unit("budi", "shop", &s, 249).unwrap();
        assert!(u.contains("User=cp-budi\nGroup=cp-budi\n"));
        assert!(u.contains("WorkingDirectory=/var/www/users/budi/sites/shop/app\n"));
        assert!(u.contains("Environment=\"PORT=20001\"\n"));
        assert!(u.contains("Environment=\"PATH=/var/www/users/budi/sites/shop/app/node_modules/.bin:/opt/cockpit/runtimes/node/22/bin:/usr/local/bin:/usr/bin:/bin\"\n"));
        assert!(u.contains("Environment=\"NODE_ENV=production\"\n"));
        assert!(u.contains("EnvironmentFile=-/etc/neximus/apps/shop.env\n"));
        assert!(u.contains("ExecStart=/usr/bin/env -- \"node\" \"server.js\" \"--name\" \"my app\" \"100%%\" \"$HOME\"\n"), "{u}");
        assert!(u.contains("TemporaryFileSystem=/var/www/users:ro\nBindPaths=/var/www/users/budi/sites/shop\nReadWritePaths=/var/www/users/budi/sites/shop\n"));
        assert!(u.contains("SocketBindAllow=tcp:20001\nSocketBindAllow=udp\nSocketBindDeny=any\n"));
        assert!(u.contains("MemoryMax=512M\nCPUQuota=100%\nTasksMax=512\n"));
        assert!(u.contains("Restart=always\n") && u.contains("WantedBy=multi-user.target"));
        // shell mode: $ is left to the shell
        let mut s = spec();
        s.shell = true;
        s.start = "npm start -- --port $PORT".into();
        let u = render_unit("budi", "shop", &s, 249).unwrap();
        assert!(u.contains("ExecStart=/bin/sh -c \"npm start -- --port $$PORT\"\n"), "{u}");
        // python: the venv first in PATH, unbuffered output
        let s = AppSpec { runtime: AppRuntime::Python, version: Some("3.10".into()), start: "uvicorn main:app --port ${PORT}".into(), port: 20005, ..Default::default() };
        let u = render_unit("budi", "api", &s, 249).unwrap();
        assert!(u.contains("PATH=/var/www/users/budi/sites/api/.venv/bin:/usr/local/bin"));
        assert!(u.contains("PYTHONUNBUFFERED=1") && !u.contains("NODE_ENV"));
    }

    #[test]
    fn env_file() {
        let mut s = spec();
        s.env.insert("DATABASE_URL".into(), r#"postgres://u:p"w\d@h/db"#.into());
        s.env.insert("EMPTY".into(), String::new());
        let e = render_env(&s);
        assert!(e.contains("DATABASE_URL=\"postgres://u:p\\\"w\\\\d@h/db\"\n"), "{e}");
        assert!(e.contains("EMPTY=\"\"\n"));
    }

    #[test]
    fn build() {
        let mut s = spec();
        assert!(build_args("budi", "shop", &s, "u", 249).is_err());
        s.build = Some("npm ci && npm run build".into());
        let a = build_args("budi", "shop", &s, "neximus-build-shop-1", 249).unwrap();
        assert!(a.contains(&"--uid=cp-budi".to_string()) && a.contains(&"--wait".to_string()) && a.contains(&"--pipe".to_string()));
        assert!(a.contains(&"--property=MemoryMax=1024M".to_string()) && a.contains(&"--property=RuntimeMaxSec=900".to_string()));
        assert!(a.contains(&"--property=TemporaryFileSystem=/var/www/users:ro".to_string()));
        assert!(a.iter().any(|x| x.starts_with("--setenv=PATH=")) && !a.iter().any(|x| x.starts_with("--setenv=PORT=")));
        assert_eq!(&a[a.len() - 3..], &["/bin/sh".to_string(), "-c".into(), "npm ci && npm run build".into()]);
        let p = AppSpec { runtime: AppRuntime::Python, version: Some("3.10".into()), start: "python app.py".into(), port: 20002, build: Some("pip install -r requirements.txt".into()), ..Default::default() };
        let a = build_args("budi", "api", &p, "u", 249).unwrap();
        assert_eq!(a.last().unwrap(), "[ -x /var/www/users/budi/sites/api/.venv/bin/python ] || /usr/bin/python3.10 -m venv /var/www/users/budi/sites/api/.venv || exit 1; pip install -r requirements.txt");
    }

    #[test]
    fn shasums() {
        let t = "aaaa  node-v22.11.0.tar.gz\n\
                 1111111111111111111111111111111111111111111111111111111111111111  node-v22.11.0-darwin-x64.tar.xz\n\
                 ABCDEF1111111111111111111111111111111111111111111111111111111111  node-v22.11.0-linux-x64.tar.xz\n\
                 2222222222222222222222222222222222222222222222222222222222222222  node-v22.11.0-linux-arm64.tar.xz\n";
        let (f, s) = node_tarball(t, "x64").unwrap();
        assert_eq!(f, "node-v22.11.0-linux-x64.tar.xz");
        assert!(s.starts_with("abcdef"));
        assert_eq!(node_tarball(t, "arm64").unwrap().0, "node-v22.11.0-linux-arm64.tar.xz");
        assert!(node_tarball("zz  node-v1-linux-x64.tar.xz", "x64").is_none());
        assert_eq!(node_base_url("20"), "https://nodejs.org/dist/latest-v20.x");
    }

    /// Units, env files and build arguments of sample apps for a systemd container test, plus the nginx front
    /// next to render::dump_samples' files (`COCKPIT_RENDER_DIR=/tmp/x cargo test -p cockpit-proto dump_app_samples -- --ignored`).
    #[test]
    #[ignore]
    fn dump_app_samples() {
        let dir = std::env::var("COCKPIT_RENDER_DIR").expect("COCKPIT_RENDER_DIR");
        // the target's systemd (`systemctl --version`) and web group: COCKPIT_SYSTEMD=239 for Rocky 8
        let sd: u32 = std::env::var("COCKPIT_SYSTEMD").ok().and_then(|v| v.parse().ok()).unwrap_or(249);
        let web_group = std::env::var("COCKPIT_WEB_GROUP").unwrap_or_else(|_| "www-data".into());
        let pyv = std::env::var("COCKPIT_PY_VERSION").unwrap_or_else(|_| "3.10".into());
        let w = |rel: &str, text: &str| {
            let p = std::path::Path::new(&dir).join(rel.trim_start_matches('/'));
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        };
        let mut node = AppSpec { start: "node server.js".into(), port: 20001, build: Some("npm install --no-audit --no-fund".into()), health_path: Some("/health".into()), ..Default::default() };
        node.env.insert("GREETING".into(), "hello \"world\" $HOME".into());
        let py = AppSpec { runtime: AppRuntime::Python, version: Some(pyv.clone()), start: "python -m http.server ${PORT} --bind 127.0.0.1".into(), port: 20002, build: Some("pip --version".into()), ..Default::default() };
        let go = AppSpec { runtime: AppRuntime::Go, version: None, start: "./server".into(), port: 20003, ..Default::default() };
        let spy = AppSpec { runtime: AppRuntime::Python, version: Some(pyv.clone()), start: "python3 -c 'import socket; s=socket.socket(); s.bind((\"127.0.0.1\", 20099)); print(\"BOUND\")'".into(), shell: false, port: 20004, restart: RestartPolicy::OnFailure, ..Default::default() };
        let snoop = AppSpec { runtime: AppRuntime::Binary, version: None, start: "cat /var/www/users/ali/sites/secret/key.txt".into(), port: 20005, restart: RestartPolicy::OnFailure, ..Default::default() };
        for (site, owner, s) in [("nodeapp", "budi", &node), ("pyapp", "budi", &py), ("goapp", "budi", &go), ("bindtest", "budi", &spy), ("snoop", "budi", &snoop)] {
            w(&unit_path(site), &render_unit(owner, site, s, sd).unwrap());
            w(&env_path(site), &render_env(s));
            if s.build.is_some() {
                let a = build_args(owner, site, s, &format!("neximus-build-{site}-1"), sd).unwrap();
                w(&format!("/build/{site}.args"), &a.join("\n"));
            }
        }
        let site = crate::spec::SiteSpec {
            id: 90,
            name: "nodeapp".into(),
            owner: "budi".into(),
            kind: crate::spec::SiteKind::App,
            domains: vec!["app.example.com".into()],
            web_root: String::new(),
            php_version: None,
            preset: Default::default(),
            php: Default::default(),
            tls: crate::spec::Tls { cert: Some("demo".into()), letsencrypt: false, force_https: true, http2: true, hsts: false },
            rewrite: String::new(),
            enabled: true,
            client_max_body_mb: None,
            waf: Default::default(),
            engine: crate::spec::Engine::Nginx,
            lscache: false,
            hardening: Default::default(),
            app: Some(node.clone()),
        };
        site.check().unwrap();
        w("/etc/nginx/neximus/sites/nodeapp.conf", &crate::render::site_config(&site, &crate::render::Ctx::default()));
        // the same app in Unix-socket mode: nginx proxies to root's link unix:/run/neximus-apps/sockapp.sock
        let mut sock = site.clone();
        sock.id = 91;
        sock.name = "sockapp".into();
        sock.domains = vec!["sock.example.com".into()];
        sock.app = Some(AppSpec { listen: ListenMode::Socket, port: 20006, ..node.clone() });
        sock.check().unwrap();
        let conf = crate::render::site_config(&sock, &crate::render::Ctx::default());
        assert!(conf.contains("proxy_pass http://unix:/run/neximus-apps/sockapp.sock:;"), "{conf}");
        w("/etc/nginx/neximus/sites/sockapp.conf", &conf);
        w(&unit_path("sockapp"), &render_unit("budi", "sockapp", sock.app.as_ref().unwrap(), sd).unwrap());
        w(&tmpfiles_path("sockapp"), &render_tmpfiles("budi", "sockapp", &web_group));
        // a Python app in socket mode (stdlib only: http.server on a Unix socket), for a live start on any target
        let pysock = AppSpec {
            listen: ListenMode::Socket,
            port: 20007,
            shell: false,
            start: r#"python -c "import http.server as h,socketserver as s,os; R=type('R',(h.SimpleHTTPRequestHandler,),{'address_string':lambda self:'unix'}); s.UnixStreamServer(os.environ['SOCKET'],R).serve_forever()""#.into(),
            ..py.clone()
        };
        pysock.check().unwrap();
        w(&unit_path("pysock"), &render_unit("budi", "pysock", &pysock, sd).unwrap());
        w(&tmpfiles_path("pysock"), &render_tmpfiles("budi", "pysock", &web_group));
        w(&env_path("pysock"), &render_env(&pysock));
    }

    #[test]
    fn port_owner() {
        assert_eq!(unit_from_cgroup("0::/system.slice/neximus-app-shop.service\n").as_deref(), Some("neximus-app-shop.service"));
        assert_eq!(unit_from_cgroup("0::/user.slice/user-1000.slice/session-3.scope").as_deref(), Some("session-3.scope"));
        assert_eq!(unit_from_cgroup("0::/"), None);
        assert_eq!(site_of_unit("neximus-app-shop.service").as_deref(), Some("shop"));
        assert_eq!(site_of_unit("cockpit-app-shop.service").as_deref(), Some("shop"));
        assert_eq!(unit_name("shop"), "neximus-app-shop.service");
        assert_eq!(unit_path("shop"), "/etc/systemd/system/neximus-app-shop.service");
        assert_eq!(tmpfiles_path("shop"), "/etc/tmpfiles.d/neximus-app-shop.conf");
        assert_eq!(site_of_unit("neximus-build-shop-1.service"), None);
        assert_eq!(classify("shop", None), PortOwner::None);
        assert_eq!(classify("shop", Some("0::/system.slice/neximus-app-shop.service")), PortOwner::App);
        let other = classify("shop", Some("0::/system.slice/neximus-app-evil.service"));
        assert_eq!(other, PortOwner::OtherApp { site: "evil".into() });
        assert_eq!(other.conflict().as_deref(), Some("app:evil"));
        let foreign = classify("shop", Some("0::/system.slice/php8.3-fpm.service"));
        assert_eq!(foreign.conflict().as_deref(), Some("other:php8.3-fpm.service"));
        assert_eq!(classify("shop", Some("0::/")).conflict().as_deref(), Some("other:unknown"));
        assert_eq!(PortOwner::App.conflict(), None);
        // once per conflict: raise on new/different, nothing while unchanged, clear when gone
        assert_eq!(conflict_step(None, Some("app:evil")), ConflictStep::Raise("app:evil".into()));
        assert_eq!(conflict_step(Some("app:evil"), Some("app:evil")), ConflictStep::Nothing);
        assert_eq!(conflict_step(Some("app:evil"), Some("other:x.service")), ConflictStep::Raise("other:x.service".into()));
        assert_eq!(conflict_step(Some("app:evil"), None), ConflictStep::Clear);
        assert_eq!(conflict_step(None, None), ConflictStep::Nothing);
    }

    /// The sandbox keys a unit / a build may carry on systemd `v`.
    fn keys(lines: &[String]) -> Vec<String> {
        lines.iter().map(|l| l.split_once('=').map(|(k, _)| k.to_string()).unwrap_or_default()).collect()
    }

    #[test]
    fn systemd_versions() {
        let full = sandbox("budi", "shop");
        // 249 (Ubuntu 22.04), 252 (Debian 12, RHEL 9), 255 (Ubuntu 24.04), 257 (RHEL 10), unknown: unchanged
        for v in [0, 249, 252, 255, 257, 262] {
            assert_eq!(sandbox_for("budi", "shop", v, Target::UnitFile), full, "unit file on {v}");
            assert_eq!(sandbox_for("budi", "shop", v, Target::Transient), full, "transient on {v}");
        }
        // 239 (RHEL 8) unit file: what `systemd-analyze verify` reports unknown is gone, replaced by a syscall filter
        let u = sandbox_for("budi", "shop", 239, Target::UnitFile);
        let k = keys(&u);
        for gone in ["ProtectKernelLogs", "ProtectClock", "ProtectHostname", "ProtectProc"] {
            assert!(!k.contains(&gone.to_string()), "{gone} on 239: {u:?}");
        }
        for kept in ["RestrictSUIDSGID", "LockPersonality", "TemporaryFileSystem", "ProtectSystem", "RestrictNamespaces", "UMask"] {
            assert!(k.contains(&kept.to_string()), "{kept} on 239");
        }
        assert_eq!(&u[u.len() - 2..], &["SystemCallFilter=~syslog @clock sethostname setdomainname".to_string(), "SystemCallErrorNumber=EPERM".into()]);
        // 239 transient: systemd-run of RHEL 8 also refuses RestrictSUIDSGID= and LockPersonality=
        let b = keys(&sandbox_for("budi", "shop", 239, Target::Transient));
        assert!(!b.contains(&"RestrictSUIDSGID".to_string()) && !b.contains(&"LockPersonality".to_string()));
        assert!(b.contains(&"SystemCallFilter".to_string()) && b.contains(&"NoNewPrivileges".to_string()));
        // in between (not a target, upstream versions): 245 knows ProtectClock but not ProtectProc
        let m = sandbox_for("budi", "shop", 245, Target::Transient);
        assert!(m.contains(&"ProtectClock=yes".to_string()) && !keys(&m).contains(&"ProtectProc".to_string()));
        assert!(!m.iter().any(|l| l.starts_with("SystemCallFilter")), "nothing to replace on 245: {m:?}");
        let h = sandbox_for("budi", "shop", 243, Target::UnitFile);
        assert!(h.contains(&"SystemCallFilter=~syslog @clock".to_string()), "{h:?}");
        assert!(supported("SocketBindDeny=any", 249, Target::UnitFile) && !supported("SocketBindDeny=any", 248, Target::UnitFile));
        assert!(supported("Whatever=1", 1, Target::Transient));
    }

    #[test]
    fn unit_on_systemd_239() {
        let s = spec();
        let new = render_unit("budi", "shop", &s, 249).unwrap();
        // Debian/Ubuntu (≥ 249) and an unknown version: the same text
        for v in [0, 252, 255, 257] {
            assert_eq!(render_unit("budi", "shop", &s, v).unwrap(), new);
        }
        let old = render_unit("budi", "shop", &s, 239).unwrap();
        for gone in ["SocketBind", "ProtectProc", "ProtectClock", "ProtectHostname", "ProtectKernelLogs"] {
            assert!(!old.contains(gone), "{gone}: {old}");
        }
        assert!(old.contains("SystemCallFilter=~syslog @clock sethostname setdomainname\nSystemCallErrorNumber=EPERM\n"), "{old}");
        assert!(old.contains("MemoryMax=512M\nCPUQuota=100%\nTasksMax=512\n") && old.contains("RestrictSUIDSGID=yes"));
        // 239 applies UMask= to the mount points inside TemporaryFileSystem=: the umask comes from a shell instead
        assert!(!old.contains("UMask="), "{old}");
        assert!(old.contains("ExecStart=/bin/sh -c \"umask 0027 && exec \\\"$$@\\\"\" sh /usr/bin/env -- \"node\" \"server.js\"\n"), "{old}");
        assert!(new.contains("UMask=0027\n") && new.contains("ExecStart=/usr/bin/env -- \"node\" \"server.js\"\n"));
        // socket mode on 239: the socket folder stays writable, umask 0007 for the socket
        let sock = render_unit("budi", "shop", &AppSpec { listen: ListenMode::Socket, ..spec() }, 239).unwrap();
        assert!(sock.contains("ReadWritePaths=/run/neximus-apps/shop\n\n[Install]") && !sock.contains("UMask="), "{sock}");
        assert!(sock.contains("ExecStart=/bin/sh -c \"umask 0007 && exec \\\"$$@\\\"\" sh /usr/bin/env -- "), "{sock}");
        let mut sh = spec();
        sh.shell = true;
        sh.start = "npm start".into();
        let u = render_unit("budi", "shop", &sh, 239).unwrap();
        assert!(u.contains("ExecStart=/bin/sh -c \"umask 0027 && exec \\\"$$@\\\"\" sh /bin/sh -c \"npm start\"\n"), "{u}");
    }

    #[test]
    fn build_on_systemd_239() {
        let mut s = spec();
        s.build = Some("npm ci".into());
        let new = build_args("budi", "shop", &s, "neximus-build-shop-1", 249).unwrap();
        assert!(new.contains(&"--working-directory=/var/www/users/budi/sites/shop".to_string()));
        assert!(new.contains(&"--property=ProtectProc=invisible".to_string()) && new.contains(&"--property=LockPersonality=yes".to_string()));
        assert_eq!(build_args("budi", "shop", &s, "neximus-build-shop-1", 0).unwrap(), new);
        assert_eq!(build_args("budi", "shop", &s, "neximus-build-shop-1", 257).unwrap(), new);
        let old = build_args("budi", "shop", &s, "neximus-build-shop-1", 239).unwrap();
        // systemd-run 239 has no --working-directory and refuses these properties
        assert!(old.contains(&"--property=WorkingDirectory=/var/www/users/budi/sites/shop".to_string()), "{old:?}");
        assert!(!old.iter().any(|a| a.starts_with("--working-directory")));
        for gone in ["ProtectProc", "ProtectClock", "ProtectHostname", "ProtectKernelLogs", "RestrictSUIDSGID", "LockPersonality"] {
            assert!(!old.iter().any(|a| a.starts_with(&format!("--property={gone}="))), "{gone}");
        }
        assert!(old.contains(&"--property=SystemCallFilter=~syslog @clock sethostname setdomainname".to_string()));
        assert!(old.contains(&"--property=MemoryMax=1024M".to_string()) && old.contains(&"--property=TemporaryFileSystem=/var/www/users:ro".to_string()));
        assert_eq!(&old[old.len() - 3..], &["/bin/sh".to_string(), "-c".into(), "umask 0027; npm ci".into()]);
        assert!(!old.iter().any(|a| a.starts_with("--property=UMask=")) && new.contains(&"--property=UMask=0027".to_string()));
        assert_eq!(run_working_directory("/x", 240), "--working-directory=/x");
    }

    #[test]
    fn cgroup_v1_listener() {
        // /proc/<pid>/cgroup on cgroup v1 (RHEL 8 before the switch): one line per hierarchy, some at the slice only
        let v1 = "12:pids:/system.slice/neximus-app-shop.service\n11:cpuset:/\n4:memory:/system.slice/neximus-app-shop.service\n1:name=systemd:/system.slice/neximus-app-shop.service\n";
        assert_eq!(unit_from_cgroup(v1).as_deref(), Some("neximus-app-shop.service"));
        assert_eq!(classify("shop", Some(v1)), PortOwner::App);
        let session = "11:cpuset:/\n4:memory:/user.slice\n1:name=systemd:/user.slice/user-1000.slice/session-3.scope\n0::/user.slice/user-1000.slice/session-3.scope";
        assert_eq!(unit_from_cgroup(session).as_deref(), Some("session-3.scope"));
    }

    #[test]
    fn venv_per_family() {
        assert_eq!(venv_probe(Family::Debian, "3.10"), VenvProbe::File("/usr/lib/python3.10/ensurepip/__init__.py".into()));
        assert_eq!(venv_probe(Family::Rhel, "3.11"), VenvProbe::Import);
        assert_eq!(venv_probe(Family::Arch, "3.13"), VenvProbe::Import);
        assert_eq!(venv_packages(Family::Debian, "3.12", None), vec!["python3.12-venv"]);
        // RHEL: <owner of /usr/bin/python3.X>-pip-wheel (+ setuptools before 3.12), as python3.X-libs requires them
        assert_eq!(venv_packages(Family::Rhel, "3.11", Some("python3.11")), vec!["python3.11-pip-wheel", "python3.11-setuptools-wheel"]);
        assert_eq!(venv_packages(Family::Rhel, "3.9", Some("python39")), vec!["python39-pip-wheel", "python39-setuptools-wheel"]);
        assert_eq!(venv_packages(Family::Rhel, "3.9", Some("python3")), vec!["python3-pip-wheel", "python3-setuptools-wheel"]);
        assert_eq!(venv_packages(Family::Rhel, "3.12", Some("python3.12")), vec!["python3.12-pip-wheel"]);
        assert_eq!(venv_packages(Family::Rhel, "3.6", Some("python36")), vec!["python3-pip-wheel", "python3-setuptools-wheel"]);
        assert!(VENV_PROBE.contains("_get_packages") && VENV_PROBE.contains("_WHEEL_DIR") && !VENV_PROBE.contains('"'));
        assert!(venv_packages(Family::Rhel, "3.12", None).is_empty());
        assert_eq!(venv_packages(Family::Arch, "3.13", Some("python")), vec!["python"]);
        assert!(venv_packages(Family::Arch, "3.13", Some("")).is_empty());
        // the interpreter path is the same everywhere
        let p = AppSpec { runtime: AppRuntime::Python, version: Some("3.11".into()), ..spec() };
        assert_eq!(p.python_bin().as_deref(), Some("/usr/bin/python3.11"));
    }

    #[test]
    fn env_names() {
        assert!(env_key_ok("A_1") && env_key_ok("_X") && !env_key_ok("1A") && !env_key_ok("A-B") && !env_key_ok(""));
    }
}
