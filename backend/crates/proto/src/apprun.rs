//! Phase 12 F9: websites that run an application (Node.js, Python, Go or any binary) instead of static/PHP files.
//!
//! The app runs as a system unit `cockpit-app-<site>.service` under the tenant's Linux user, sandboxed to the site
//! folder, listening on a loopback port the panel assigns; nginx stays in front (TLS, WAF, protection) and proxies to it.
//! Builds (`npm ci`, `pip install`...) run as a transient unit with the same sandbox plus CPU/RAM/time limits.
use crate::paths;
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
pub const ENV_DIR: &str = "/etc/cockpit/apps";
/// Unix-socket listen mode: /run/cockpit-apps/<site>/app.sock (folder 2750 cp-<tenant>:<web group>, made at boot by
/// /etc/tmpfiles.d/cockpit-app-<site>.conf).
pub const RUN_DIR: &str = "/run/cockpit-apps";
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

pub fn node_dir(major: &str) -> String {
    format!("{RUNTIME_DIR}/node/{major}")
}

pub fn unit_name(site: &str) -> String {
    format!("cockpit-app-{site}.service")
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

pub fn tmpfiles_path(site: &str) -> String {
    format!("{TMPFILES_DIR}/cockpit-app-{site}.conf")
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

/// The sandbox shared by the service and its builds (systemd property lines, without the `[Service]` header).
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

/// /etc/systemd/system/cockpit-app-<site>.service
pub fn render_unit(owner: &str, site: &str, spec: &AppSpec) -> Result<String, String> {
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
    l.push(format!("ExecStart={}", exec_start(spec)?));
    l.push(format!("Restart={}", spec.restart.as_systemd()));
    l.push("RestartSec=3".into());
    l.push("TimeoutStopSec=20".into());
    l.push("KillMode=mixed".into());
    l.push(format!("SyslogIdentifier=app-{site}"));
    l.push(format!("MemoryMax={}M", spec.memory_max_mb));
    l.push(format!("CPUQuota={}%", spec.cpu_quota));
    l.push(format!("TasksMax={}", spec.tasks_max));
    l.extend(sandbox(owner, site));
    match spec.listen {
        ListenMode::Port => {
            // the app may listen on its own port only (outbound connections and UDP are not affected); ignored by
            // systemd builds without BPF (249 on Ubuntu 22.04): the panel's port watchdog covers those
            l.push(format!("SocketBindAllow=tcp:{}", spec.port));
        }
        ListenMode::Socket => {
            l.push(format!("ReadWritePaths={}", socket_dir(site)));
            // the socket must be writable by the web group (nginx connects to it); the folder is setgid web group
            l.push("UMask=0007".into());
        }
    }
    l.push("SocketBindAllow=udp".into());
    l.push("SocketBindDeny=any".into());
    l.push(String::new());
    l.push("[Install]".into());
    l.push("WantedBy=multi-user.target".into());
    l.push(String::new());
    Ok(l.join("\n"))
}

/// /etc/cockpit/apps/<site>.env
pub fn render_env(spec: &AppSpec) -> String {
    let mut s = String::from("# Managed by Neximus Cockpit. Changes made here are overwritten.\n");
    for (k, v) in &spec.env {
        s.push_str(&format!("{k}={}\n", env_value(v)));
    }
    s
}

/// `systemd-run` arguments of a build (after `systemd-run`): a transient unit with the app's sandbox and limits.
pub fn build_args(owner: &str, site: &str, spec: &AppSpec, unit: &str) -> Result<Vec<String>, String> {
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
        format!("--working-directory={}", workdir(owner, site, spec)),
        format!("--property=MemoryMax={}M", spec.build_memory_mb),
        format!("--property=CPUQuota={}%", spec.build_cpu_quota),
        format!("--property=RuntimeMaxSec={}", spec.build_timeout_s),
        format!("--property=TasksMax={}", spec.tasks_max.max(256)),
        format!("--property=EnvironmentFile=-{}", env_path(site)),
    ];
    for p in sandbox(owner, site) {
        a.push(format!("--property={p}"));
    }
    for (k, v) in base_env(owner, site, spec) {
        if k == "PORT" || k == "HOST" {
            continue;
        }
        a.push(format!("--setenv={k}={v}"));
    }
    a.extend(["/bin/sh".to_string(), "-c".into(), build_command(owner, site, spec, cmd)]);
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

/// The systemd unit of a process from its /proc/<pid>/cgroup text ("0::/system.slice/cockpit-app-shop.service").
pub fn unit_from_cgroup(cg: &str) -> Option<String> {
    cg.lines().find_map(|l| {
        let path = l.rsplit(':').next()?;
        path.split('/').rev().find(|c| c.ends_with(".service") || c.ends_with(".scope")).map(|c| c.to_string())
    })
}

/// "cockpit-app-<site>.service" → site
pub fn site_of_unit(unit: &str) -> Option<String> {
    let s = unit.strip_prefix("cockpit-app-")?.strip_suffix(".service")?;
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
        assert_eq!(verdict(Some("shop"), Some("cockpit-app-shop.service"), 1001, Some("cp-bob")), Verdict::Ok);
        // another app, a tenant's cron/PHP/shell process, or anything on a free port of the range: killed
        assert_eq!(verdict(Some("shop"), Some("cockpit-app-blog.service"), 1002, Some("cp-eve")), Verdict::Kill);
        assert_eq!(verdict(Some("shop"), Some("php8.3-fpm.service"), 1002, Some("cp-eve")), Verdict::Kill);
        assert_eq!(verdict(None, Some("cron.service"), 1002, Some("cp-eve")), Verdict::Kill);
        assert_eq!(verdict(Some("shop"), None, 1500, None), Verdict::Kill);
        // root and system accounts are never killed
        assert_eq!(verdict(Some("shop"), Some("docker.service"), 0, Some("root")), Verdict::Report);
        assert_eq!(verdict(None, None, 33, Some("www-data")), Verdict::Report);
        // a unit named like the app but the port belongs to another app: not "Ok"
        assert_eq!(verdict(Some("blog"), Some("cockpit-app-shop.service"), 1001, Some("cp-bob")), Verdict::Kill);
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
        let u = render_unit("bob", "shop", &s).unwrap();
        assert!(u.contains("Environment=\"SOCKET=/run/cockpit-apps/shop/app.sock\""), "{u}");
        assert!(!u.contains("PORT="));
        assert!(u.contains("ReadWritePaths=/run/cockpit-apps/shop"));
        assert!(u.contains("ExecStartPre=-/bin/rm -f -- /run/cockpit-apps/shop/app.sock"));
        assert!(u.contains("UMask=0007") && !u.contains("SocketBindAllow=tcp"));
        let p = render_unit("bob", "shop", &AppSpec { start: "node server.js".into(), port: 20001, ..Default::default() }).unwrap();
        assert!(p.contains("PORT=20001") && p.contains("SocketBindAllow=tcp:20001") && !p.contains("SOCKET="));
        assert_eq!(render_tmpfiles("bob", "shop", "www-data").lines().nth(1), Some("d /run/cockpit-apps/shop 2750 cp-bob www-data -"));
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
        let u = render_unit("budi", "shop", &s).unwrap();
        assert!(u.contains("User=cp-budi\nGroup=cp-budi\n"));
        assert!(u.contains("WorkingDirectory=/var/www/users/budi/sites/shop/app\n"));
        assert!(u.contains("Environment=\"PORT=20001\"\n"));
        assert!(u.contains("Environment=\"PATH=/var/www/users/budi/sites/shop/app/node_modules/.bin:/opt/cockpit/runtimes/node/22/bin:/usr/local/bin:/usr/bin:/bin\"\n"));
        assert!(u.contains("Environment=\"NODE_ENV=production\"\n"));
        assert!(u.contains("EnvironmentFile=-/etc/cockpit/apps/shop.env\n"));
        assert!(u.contains("ExecStart=/usr/bin/env -- \"node\" \"server.js\" \"--name\" \"my app\" \"100%%\" \"$HOME\"\n"), "{u}");
        assert!(u.contains("TemporaryFileSystem=/var/www/users:ro\nBindPaths=/var/www/users/budi/sites/shop\nReadWritePaths=/var/www/users/budi/sites/shop\n"));
        assert!(u.contains("SocketBindAllow=tcp:20001\nSocketBindAllow=udp\nSocketBindDeny=any\n"));
        assert!(u.contains("MemoryMax=512M\nCPUQuota=100%\nTasksMax=512\n"));
        assert!(u.contains("Restart=always\n") && u.contains("WantedBy=multi-user.target"));
        // shell mode: $ is left to the shell
        let mut s = spec();
        s.shell = true;
        s.start = "npm start -- --port $PORT".into();
        let u = render_unit("budi", "shop", &s).unwrap();
        assert!(u.contains("ExecStart=/bin/sh -c \"npm start -- --port $$PORT\"\n"), "{u}");
        // python: the venv first in PATH, unbuffered output
        let s = AppSpec { runtime: AppRuntime::Python, version: Some("3.10".into()), start: "uvicorn main:app --port ${PORT}".into(), port: 20005, ..Default::default() };
        let u = render_unit("budi", "api", &s).unwrap();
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
        assert!(build_args("budi", "shop", &s, "u").is_err());
        s.build = Some("npm ci && npm run build".into());
        let a = build_args("budi", "shop", &s, "cockpit-build-shop-1").unwrap();
        assert!(a.contains(&"--uid=cp-budi".to_string()) && a.contains(&"--wait".to_string()) && a.contains(&"--pipe".to_string()));
        assert!(a.contains(&"--property=MemoryMax=1024M".to_string()) && a.contains(&"--property=RuntimeMaxSec=900".to_string()));
        assert!(a.contains(&"--property=TemporaryFileSystem=/var/www/users:ro".to_string()));
        assert!(a.iter().any(|x| x.starts_with("--setenv=PATH=")) && !a.iter().any(|x| x.starts_with("--setenv=PORT=")));
        assert_eq!(&a[a.len() - 3..], &["/bin/sh".to_string(), "-c".into(), "npm ci && npm run build".into()]);
        let p = AppSpec { runtime: AppRuntime::Python, version: Some("3.10".into()), start: "python app.py".into(), port: 20002, build: Some("pip install -r requirements.txt".into()), ..Default::default() };
        let a = build_args("budi", "api", &p, "u").unwrap();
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
        let w = |rel: &str, text: &str| {
            let p = std::path::Path::new(&dir).join(rel.trim_start_matches('/'));
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        };
        let mut node = AppSpec { start: "node server.js".into(), port: 20001, build: Some("npm install --no-audit --no-fund".into()), health_path: Some("/health".into()), ..Default::default() };
        node.env.insert("GREETING".into(), "hello \"world\" $HOME".into());
        let py = AppSpec { runtime: AppRuntime::Python, version: Some("3.10".into()), start: "python -m http.server ${PORT} --bind 127.0.0.1".into(), port: 20002, build: Some("pip --version".into()), ..Default::default() };
        let go = AppSpec { runtime: AppRuntime::Go, version: None, start: "./server".into(), port: 20003, ..Default::default() };
        let spy = AppSpec { runtime: AppRuntime::Python, version: Some("3.10".into()), start: "python3 -c 'import socket; s=socket.socket(); s.bind((\"127.0.0.1\", 20099)); print(\"BOUND\")'".into(), shell: false, port: 20004, restart: RestartPolicy::OnFailure, ..Default::default() };
        let snoop = AppSpec { runtime: AppRuntime::Binary, version: None, start: "cat /var/www/users/ali/sites/secret/key.txt".into(), port: 20005, restart: RestartPolicy::OnFailure, ..Default::default() };
        for (site, owner, s) in [("nodeapp", "budi", &node), ("pyapp", "budi", &py), ("goapp", "budi", &go), ("bindtest", "budi", &spy), ("snoop", "budi", &snoop)] {
            w(&unit_path(site), &render_unit(owner, site, s).unwrap());
            w(&env_path(site), &render_env(s));
            if s.build.is_some() {
                let a = build_args(owner, site, s, &format!("cockpit-build-{site}-1")).unwrap();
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
        w("/etc/nginx/cockpit/sites/nodeapp.conf", &crate::render::site_config(&site, &crate::render::Ctx::default()));
        // the same app in Unix-socket mode: nginx proxies to unix:/run/cockpit-apps/sockapp/app.sock
        let mut sock = site.clone();
        sock.id = 91;
        sock.name = "sockapp".into();
        sock.domains = vec!["sock.example.com".into()];
        sock.app = Some(AppSpec { listen: ListenMode::Socket, port: 20006, ..node.clone() });
        sock.check().unwrap();
        let conf = crate::render::site_config(&sock, &crate::render::Ctx::default());
        assert!(conf.contains("proxy_pass http://unix:/run/cockpit-apps/sockapp/app.sock:;"), "{conf}");
        w("/etc/nginx/cockpit/sites/sockapp.conf", &conf);
        w(&unit_path("sockapp"), &render_unit("budi", "sockapp", sock.app.as_ref().unwrap()).unwrap());
        w(&tmpfiles_path("sockapp"), &render_tmpfiles("budi", "sockapp", "www-data"));
    }

    #[test]
    fn port_owner() {
        assert_eq!(unit_from_cgroup("0::/system.slice/cockpit-app-shop.service\n").as_deref(), Some("cockpit-app-shop.service"));
        assert_eq!(unit_from_cgroup("0::/user.slice/user-1000.slice/session-3.scope").as_deref(), Some("session-3.scope"));
        assert_eq!(unit_from_cgroup("0::/"), None);
        assert_eq!(site_of_unit("cockpit-app-shop.service").as_deref(), Some("shop"));
        assert_eq!(site_of_unit("cockpit-build-shop-1.service"), None);
        assert_eq!(classify("shop", None), PortOwner::None);
        assert_eq!(classify("shop", Some("0::/system.slice/cockpit-app-shop.service")), PortOwner::App);
        let other = classify("shop", Some("0::/system.slice/cockpit-app-evil.service"));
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

    #[test]
    fn env_names() {
        assert!(env_key_ok("A_1") && env_key_ok("_X") && !env_key_ok("1A") && !env_key_ok("A-B") && !env_key_ok(""));
    }
}
