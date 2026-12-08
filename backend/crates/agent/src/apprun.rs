//! Phase 12 F9: app sites. The service unit + environment file of each app, its builds (transient sandboxed units)
//! and the runtimes (Node.js official binaries per major version, Python virtualenv support from the distro).
//! Every family (docs/PLATFORMS.md): the unit and the build's systemd-run properties follow the host's systemd
//! (RHEL 8 = 239, see `apprun::adapt`); Python venv support is python3.X-venv on Debian and part of the
//! interpreter's packages on RHEL / Arch. SELinux: new runtime, socket and build output files are relabelled.
use crate::cmd::cmd;
use crate::fsx;
use crate::log::Log;
use crate::sys::{self, R};
use cockpit_proto::apprun::{self as ar, AppRuntime, AppSpec};
use cockpit_proto::platform::{Family, HostFacts};
use cockpit_proto::spec::{SiteKind, SiteSpec};
use cockpit_proto::{paths, AppAction};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

/// Sites with a build running (one build per site at a time).
static BUILDING: Mutex<Option<HashSet<String>>> = Mutex::new(None);
/// Runtime installs serialize (two apps asking for Node 22 at once download it once).
static RUNTIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const NODE_MAX: u64 = 200 * 1024 * 1024;

fn unit(name: &str) -> String {
    ar::unit_name(name)
}

async fn systemctl(args: &[&str]) -> R<String> {
    cmd("systemctl").args(args).timeout(120).ok().await
}

/// The running systemd's version (`HostFacts::systemd`; 0 = unknown: units are rendered for systemd ≥ 249, the
/// behaviour before the port). Asked each time: systemd may have been upgraded (it re-executes) since the start.
async fn systemd_version() -> u32 {
    match cmd("systemctl").arg("--version").timeout(15).output().await {
        Ok(o) => HostFacts::parse_systemd_version(&o.stdout),
        Err(_) => 0,
    }
}

fn runtime_ready(app: &AppSpec) -> R<()> {
    if let Some(d) = app.runtime_dir() {
        if !Path::new(&format!("{d}/bin/node")).exists() {
            return Err(format!("Node.js {} is not installed yet (it is installed automatically with the first app that needs it).", app.version.as_deref().unwrap_or("?")));
        }
    }
    if let Some(py) = app.python_bin() {
        if !Path::new(&py).exists() {
            return Err(format!("{py} is not installed on this server."));
        }
    }
    Ok(())
}

/// Write the unit + environment file of an app site and (re)start it, or stop it when the site is disabled.
/// A crashing app is not an error here (it may need a build first): the answer carries warnings and the state.
pub async fn apply(site: &SiteSpec) -> R<Vec<String>> {
    let app = site.app.as_ref().ok_or("This site has no app settings.")?;
    if site.kind != SiteKind::App {
        return Err("Not an app site.".into());
    }
    let tenant = sys::tenant(&site.owner)?;
    runtime_ready(app)?;
    let wd = cockpit_proto::validate::clean_rel(&app.workdir);
    let base = format!("sites/{}", site.name);
    crate::files::ensure_site_dir(&site.owner, &base, None).await?;
    if !wd.is_empty() {
        crate::files::ensure_site_dir(&site.owner, &format!("{base}/{wd}"), None).await?;
    }
    crate::files::ensure_site_dir(&site.owner, &format!("{base}/.home"), None).await?;
    let unit_text = ar::render_unit(&site.owner, &site.name, app, systemd_version().await)?;
    let env_text = ar::render_env(app);
    let unit_p = ar::unit_path(&site.name);
    let env_p = ar::env_path(&site.name);
    let old_unit = fsx::read_opt(Path::new(&unit_p));
    let old_env = fsx::read_opt(Path::new(&env_p));
    fsx::ensure_dir(Path::new(ar::ENV_DIR), 0o750, Some((0, 0))).map_err(|e| e.to_string())?;
    fsx::write_atomic(Path::new(&env_p), env_text.as_bytes(), 0o640, Some((0, tenant.gid))).map_err(|e| format!("{env_p}: {e}"))?;
    fsx::write_atomic(Path::new(&unit_p), unit_text.as_bytes(), 0o644, Some((0, 0))).map_err(|e| format!("{unit_p}: {e}"))?;
    socket_dir_apply(&site.owner, &site.name, app.listen).await?;
    if let Err(e) = systemctl(&["daemon-reload"]).await {
        restore(&unit_p, old_unit, &env_p, old_env).await;
        return Err(format!("systemd did not take the app unit: {e}"));
    }
    let u = unit(&site.name);
    let mut warnings = Vec::new();
    if site.enabled {
        systemctl(&["enable", &u]).await.map_err(|e| format!("{u}: {e}"))?;
        let port = (app.listen == ar::ListenMode::Port).then_some(app.port);
        match control(&site.name, AppAction::Restart, port).await {
            Err(e) => warnings.push(format!("The app did not start: {e}")),
            Ok(v) => {
                if v["active"].as_bool() != Some(true) {
                    warnings.push(format!("The app stopped right after starting:\n{}", v["log"].as_str().unwrap_or_default()));
                }
                if let Some(a) = v["squatters"].as_array().filter(|a| !a.is_empty()) {
                    warnings.push(format!("A process that held the app's port was stopped: {}", Value::Array(a.clone())));
                }
            }
        }
    } else {
        let _ = systemctl(&["disable", "--now", &u]).await;
    }
    Ok(warnings)
}

async fn restore(unit_p: &str, old_unit: Option<Vec<u8>>, env_p: &str, old_env: Option<Vec<u8>>) {
    for (p, b, mode) in [(unit_p, old_unit, 0o644), (env_p, old_env, 0o640)] {
        match b {
            Some(b) => {
                let _ = fsx::write_atomic(Path::new(p), &b, mode, None);
            }
            None => {
                let _ = fsx::remove_if_exists(Path::new(p));
            }
        }
    }
    let _ = systemctl(&["daemon-reload"]).await;
}

// ------------------------------------------------------------------ socket mode: root's link for nginx (review L5)

fn cname(s: &str) -> R<std::ffi::CString> {
    std::ffi::CString::new(s).map_err(|_| "Invalid name.".to_string())
}

/// Link the app's socket (`<RUN_DIR>/<site>/app.sock`, made by the app as the tenant) to `<RUN_DIR>/<site>.sock`,
/// where nginx connects. Everything by descriptor: the site folder is opened without following a symlink, the entry
/// is linked with linkat (no follow), and the LINK — in root's folder, which the tenant cannot change — must be a
/// socket owned by the folder's owner (the tenant); otherwise it is removed. Ok(false): no socket (yet).
pub fn link_socket_in(run_dir: &Path, site: &str) -> R<bool> {
    use std::os::fd::AsRawFd;
    cockpit_proto::validate::slug(site)?;
    let run = crate::tsafe::open_dir_under(run_dir, run_dir)?;
    let rst = crate::tsafe::fstat(&run)?;
    if rst.st_mode & 0o022 != 0 || (rst.st_uid != 0 && rst.st_uid != unsafe { libc::geteuid() }) {
        return Err(format!("{} must belong to root and not be writable by others.", run_dir.display()));
    }
    let dir = crate::tsafe::openat_dir(&run, site)?;
    let owner = crate::tsafe::fstat(&dir)?.st_uid;
    let is_sock = |st: &libc::stat| st.st_mode & libc::S_IFMT == libc::S_IFSOCK;
    let Some(src) = crate::tsafe::stat_at(&dir, "app.sock")? else { return Ok(false) };
    if !is_sock(&src) || src.st_uid != owner {
        return Err(format!("{}/{site}/app.sock is not the app's socket (a link or a file of someone else): not used.", run_dir.display()));
    }
    let name = format!("{site}.sock");
    if let Some(cur) = crate::tsafe::stat_at(&run, &name)? {
        if is_sock(&cur) && cur.st_ino == src.st_ino && cur.st_dev == src.st_dev && cur.st_uid == owner {
            return Ok(true);
        }
    }
    let tmp = format!(".{site}.sock.new");
    let (tmp_c, name_c, app_c) = (cname(&tmp)?, cname(&name)?, cname("app.sock")?);
    unsafe {
        libc::unlinkat(run.as_raw_fd(), tmp_c.as_ptr(), 0);
    }
    if unsafe { libc::linkat(dir.as_raw_fd(), app_c.as_ptr(), run.as_raw_fd(), tmp_c.as_ptr(), 0) } != 0 {
        return Err(format!("link {site}.sock: {}", std::io::Error::last_os_error()));
    }
    // whatever got linked is checked now, where the tenant cannot swap it any more
    let ok = crate::tsafe::stat_at(&run, &tmp)?.is_some_and(|st| is_sock(&st) && st.st_uid == owner && owner != 0);
    if !ok {
        unsafe {
            libc::unlinkat(run.as_raw_fd(), tmp_c.as_ptr(), 0);
        }
        return Err(format!("{}/{site}/app.sock changed while it was linked: not used.", run_dir.display()));
    }
    if unsafe { libc::renameat(run.as_raw_fd(), tmp_c.as_ptr(), run.as_raw_fd(), name_c.as_ptr()) } != 0 {
        let e = std::io::Error::last_os_error();
        unsafe {
            libc::unlinkat(run.as_raw_fd(), tmp_c.as_ptr(), 0);
        }
        return Err(format!("{name}: {e}"));
    }
    Ok(true)
}

pub fn link_socket(site: &str) -> R<bool> {
    link_socket_in(Path::new(ar::RUN_DIR), site)
}

/// `neximus-agent app-socket-link <site> [--wait SECS]` (the unit's ExecStartPost, as root): waits for the app's
/// socket, then links it. Exit 0 also when it is not there in time (the periodic check links it later).
pub async fn link_socket_cli(args: &[String]) -> i32 {
    let Some(site) = args.first() else {
        eprintln!("usage: neximus-agent app-socket-link <site> [--wait SECS]");
        return 2;
    };
    let wait: u64 = match args.get(1).map(String::as_str) {
        Some("--wait") => args.get(2).and_then(|v| v.parse().ok()).unwrap_or(30).min(600),
        _ => 0,
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(wait);
    loop {
        match link_socket(site) {
            Ok(true) => return 0,
            Ok(false) if std::time::Instant::now() < deadline => tokio::time::sleep(std::time::Duration::from_millis(200)).await,
            Ok(false) => {
                eprintln!("app-socket-link {site}: the app has not created its socket yet");
                return 0;
            }
            Err(e) => {
                eprintln!("app-socket-link {site}: {e}");
                return 1;
            }
        }
    }
}

fn unlink_socket(site: &str) {
    let _ = std::fs::remove_file(ar::proxy_socket_path(site));
}

/// Stop, disable and delete an app's unit + environment file (no-op when the site never was an app).
pub async fn remove(name: &str) -> R<bool> {
    let unit_p = ar::unit_path(name);
    let env_p = ar::env_path(name);
    let had = Path::new(&unit_p).exists() || Path::new(&env_p).exists();
    if !had {
        return Ok(false);
    }
    let u = unit(name);
    let _ = systemctl(&["disable", "--now", &u]).await;
    let _ = fsx::remove_if_exists(Path::new(&unit_p));
    let _ = fsx::remove_if_exists(Path::new(&env_p));
    let _ = fsx::remove_if_exists(Path::new(&ar::tmpfiles_path(name)));
    let _ = std::fs::remove_dir_all(ar::socket_dir(name));
    unlink_socket(name);
    let _ = systemctl(&["daemon-reload"]).await;
    let _ = systemctl(&["reset-failed", &u]).await;
    Ok(true)
}

/// Socket mode: /etc/tmpfiles.d/neximus-app-<site>.conf (the folder comes back at every boot) + the folder now.
/// Port mode: both removed.
async fn socket_dir_apply(owner: &str, site: &str, mode: ar::ListenMode) -> R<()> {
    let tf = ar::tmpfiles_path(site);
    if mode == ar::ListenMode::Port {
        let _ = fsx::remove_if_exists(Path::new(&tf));
        let _ = std::fs::remove_dir_all(ar::socket_dir(site));
        unlink_socket(site);
        return Ok(());
    }
    let web = crate::web::detect_ctx().await.web_user;
    fsx::write_atomic(Path::new(&tf), ar::render_tmpfiles(owner, site, &web).as_bytes(), 0o644, Some((0, 0))).map_err(|e| format!("{tf}: {e}"))?;
    // the parent through fsx (labelled on SELinux hosts); systemd-tmpfiles makes the site's folder
    fsx::ensure_dir(Path::new(ar::RUN_DIR), 0o755, Some((0, 0))).map_err(|e| format!("{}: {e}", ar::RUN_DIR))?;
    cmd("systemd-tmpfiles").args(["--create", &tf]).ok().await.map_err(|e| format!("systemd-tmpfiles: {e}"))?;
    fsx::selinux::relabel(Path::new(&ar::socket_dir(site))).await;
    Ok(())
}

async fn is_active(u: &str) -> bool {
    cmd("systemctl").args(["is-active", "--quiet", u]).output().await.map(|o| o.ok()).unwrap_or(false)
}

async fn journal_tail(u: &str, n: u32) -> String {
    cmd("journalctl").args(["-u", u, "-n", &n.to_string(), "--no-pager", "-o", "cat"]).output().await.map(|o| o.stdout).unwrap_or_default()
}

pub async fn control(name: &str, action: AppAction, port: Option<u16>) -> R<Value> {
    if !Path::new(&ar::unit_path(name)).exists() {
        return Err("This app has no service yet: save the site first.".into());
    }
    let u = unit(name);
    let mut squatters = Vec::new();
    // port mode: nobody else may hold the app's port when it starts (systemd 249 cannot enforce SocketBind*)
    if let (Some(p), true) = (port, action != AppAction::Stop) {
        squatters.extend(clear_port(name, p).await?);
    }
    let r = systemctl(&[action.as_str(), &u]).await;
    if let Err(e) = r {
        return Err(format!("{e}\n{}", journal_tail(&u, 20).await));
    }
    if action != AppAction::Stop {
        tokio::time::sleep(Duration::from_millis(1500)).await;
    }
    // after the start the listener must be the app's own unit; a squatter that slipped in is stopped and the app
    // restarted once, otherwise the app is stopped (it could not bind) and the start reported as failed
    if let (Some(p), true) = (port, action != AppAction::Stop) {
        let (owner, _) = owner_in(&ss_listeners().await, name, p);
        if !matches!(owner, ar::PortOwner::App | ar::PortOwner::None) {
            squatters.extend(clear_port(name, p).await?);
            let _ = systemctl(&["restart", &u]).await;
            tokio::time::sleep(Duration::from_millis(1500)).await;
            let (owner, _) = owner_in(&ss_listeners().await, name, p);
            if !matches!(owner, ar::PortOwner::App | ar::PortOwner::None) {
                let _ = systemctl(&["stop", &u]).await;
                return Err(format!("Port {p} of this app is taken by {} and could not be freed: the app was stopped.", owner.conflict().unwrap_or_default()));
            }
        }
    }
    let active = is_active(&u).await;
    let mut v = json!({ "action": action.as_str(), "active": active, "squatters": squatters });
    if action != AppAction::Stop && !active {
        v["log"] = json!(journal_tail(&u, 20).await);
    }
    Ok(v)
}

/// uid of a process (real uid from /proc/<pid>/status)
fn uid_of(pid: u32) -> Option<u32> {
    let st = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    st.lines().find_map(|l| l.strip_prefix("Uid:")).and_then(|r| r.split_whitespace().next()).and_then(|n| n.parse().ok())
}

/// Start time of a process (field 22 of /proc/<pid>/stat): a pid reused by another process has another one.
fn start_time(pid: u32) -> Option<u64> {
    let st = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after = &st[st.rfind(')')? + 2..];
    after.split_whitespace().nth(19)?.parse().ok()
}

/// SIGTERM, then SIGKILL after 3 s if the same process (same start time) is still there.
async fn stop_process(pid: u32) -> &'static str {
    let Some(t0) = start_time(pid) else { return "gone" };
    unsafe { libc::kill(pid as i32, libc::SIGTERM) };
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if start_time(pid) != Some(t0) {
            return "terminated";
        }
    }
    if start_time(pid) == Some(t0) {
        unsafe { libc::kill(pid as i32, libc::SIGKILL) };
        return "killed";
    }
    "terminated"
}

/// One listener of the app port range and what was done with it.
async fn judge(line: &str, expected: Option<&str>, act: bool) -> Vec<Value> {
    let port = ar::ss_port(line).unwrap_or(0);
    let mut out = Vec::new();
    for pid in ar::ss_pids(line) {
        let unit = cgroup_of(pid).as_deref().and_then(ar::unit_from_cgroup);
        let uid = uid_of(pid).unwrap_or(0);
        let user = sys::user_by_uid(uid).map(|u| u.name);
        let v = ar::verdict(expected, unit.as_deref(), uid, user.as_deref());
        if v == ar::Verdict::Ok {
            continue;
        }
        let action = match (v, act) {
            (ar::Verdict::Kill, true) => stop_process(pid).await,
            (ar::Verdict::Kill, false) => "would_stop",
            _ => "reported",
        };
        out.push(json!({ "port": port, "pid": pid, "uid": uid, "user": user, "unit": unit, "expected": expected, "verdict": v, "action": action }));
    }
    out
}

/// Free one app's port before it starts: tenant/unprivileged squatters are stopped; root/system ones refuse the start.
async fn clear_port(name: &str, port: u16) -> R<Vec<Value>> {
    let ss = ss_listeners().await;
    let mut done = Vec::new();
    for line in ss.lines().filter(|l| ar::ss_port(l) == Some(port)) {
        for a in judge(line, Some(name), true).await {
            if a["action"] == "reported" {
                return Err(format!(
                    "Port {port} of this app is held by a system process ({}, pid {}): stop it or move the app to the socket mode.",
                    a["unit"].as_str().or(a["user"].as_str()).unwrap_or("unknown"),
                    a["pid"]
                ));
            }
            done.push(a);
        }
    }
    Ok(done)
}

/// `systemctl show` key=value output → map
pub fn parse_show(text: &str) -> std::collections::HashMap<String, String> {
    text.lines().filter_map(|l| l.split_once('=')).map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

/// HTTP status of a GET on the app (plain HTTP/1.0 on loopback; no client library needed).
fn probe_http(port: u16, path: &str) -> Option<u16> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
    s.set_write_timeout(Some(Duration::from_secs(2))).ok()?;
    write!(s, "GET {path} HTTP/1.0\r\nHost: 127.0.0.1\r\nUser-Agent: NeximusCockpit-health\r\nConnection: close\r\n\r\n").ok()?;
    let mut buf = [0u8; 64];
    let n = s.read(&mut buf).ok()?;
    parse_status_line(&String::from_utf8_lossy(&buf[..n]))
}

pub fn parse_status_line(s: &str) -> Option<u16> {
    let mut it = s.split_whitespace();
    let proto = it.next()?;
    if !proto.starts_with("HTTP/") {
        return None;
    }
    it.next()?.parse().ok()
}

/// pid=N of the process listening on 127.0.0.1:<port> in `ss -ltnpH` output.
pub fn listener_pid(ss: &str, port: u16) -> Option<u32> {
    let suffix = format!(":{port}");
    ss.lines().find(|l| l.split_whitespace().nth(3).is_some_and(|a| a.ends_with(&suffix))).and_then(|l| {
        let i = l.find("pid=")? + 4;
        l[i..].chars().take_while(|c| c.is_ascii_digit()).collect::<String>().parse().ok()
    })
}

fn cgroup_of(pid: u32) -> Option<String> {
    std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()
}

/// Who listens on an app's port, from one `ss -ltnpH` output.
fn owner_in(ss: &str, name: &str, port: u16) -> (ar::PortOwner, Option<u32>) {
    match listener_pid(ss, port) {
        None if ss.lines().any(|l| l.split_whitespace().nth(3).is_some_and(|a| a.ends_with(&format!(":{port}")))) => {
            // listening but no pid shown (should not happen as root): unknown owner
            (ar::PortOwner::Other { unit: None }, None)
        }
        None => (ar::PortOwner::None, None),
        Some(pid) => (ar::classify(name, Some(&cgroup_of(pid).unwrap_or_default())), Some(pid)),
    }
}

async fn ss_listeners() -> String {
    cmd("ss").args(["-ltnpH"]).output().await.map(|o| o.stdout).unwrap_or_default()
}

pub async fn port_owner(name: &str, port: u16) -> ar::PortOwner {
    owner_in(&ss_listeners().await, name, port).0
}

/// {apps: [{name, port, owner, pid}], actions: [...]} for the periodic port check. With `enforce`, every listener of
/// the app port range that is not the assigned app's own unit is stopped when it is a tenant's/unprivileged process
/// (free ports of the range included: pre-binding them is how a squatter waits for the next app); root and system
/// accounts are only reported.
pub async fn ports(apps: &[(String, u16)], enforce: bool) -> R<Value> {
    let mut ss = ss_listeners().await;
    let mut actions = Vec::new();
    if enforce {
        for line in ss.lines().filter(|l| ar::ss_port(l).is_some_and(|p| (ar::PORT_MIN..=ar::PORT_MAX).contains(&p))) {
            let port = ar::ss_port(line).unwrap_or(0);
            let expected = apps.iter().find(|(_, p)| *p == port).map(|(n, _)| n.as_str());
            actions.extend(judge(line, expected, true).await);
        }
        if actions.iter().any(|a| a["action"] != "reported") {
            ss = ss_listeners().await;
        }
    }
    // socket-mode apps: root's link for nginx follows the socket the app made last (security review L5)
    let mut sockets = Vec::new();
    for (n, _) in apps {
        if Path::new(&ar::socket_dir(n)).is_dir() {
            if let Err(e) = link_socket(n) {
                sockets.push(json!({ "app": n, "error": e }));
            }
        }
    }
    let out: Vec<Value> = apps
        .iter()
        .map(|(n, p)| {
            let (owner, pid) = owner_in(&ss, n, *p);
            json!({ "name": n, "port": p, "owner": owner, "pid": pid })
        })
        .collect();
    Ok(json!({ "apps": out, "actions": actions, "sockets": sockets }))
}

pub async fn status(name: &str, port: u16, health_path: Option<&str>) -> R<Value> {
    let u = unit(name);
    let installed = Path::new(&ar::unit_path(name)).exists();
    let out = cmd("systemctl")
        .args(["show", &u, "-p", "ActiveState", "-p", "SubState", "-p", "MainPID", "-p", "MemoryCurrent", "-p", "NRestarts", "-p", "ActiveEnterTimestamp", "-p", "UnitFileState", "-p", "ExecMainStatus"])
        .output()
        .await
        .map(|o| o.stdout)
        .unwrap_or_default();
    let m = parse_show(&out);
    let num = |k: &str| m.get(k).and_then(|v| v.parse::<u64>().ok());
    let pid = num("MainPID").filter(|p| *p > 0);
    // MemoryCurrent is [not set] / 18446744073709551615 when unknown
    let memory = num("MemoryCurrent").filter(|m| *m < u64::MAX / 2);
    let port_ok = port;
    let path = health_path.map(|s| s.to_string());
    let (listening, health) = tokio::task::spawn_blocking(move || {
        let listening = TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], port_ok)), Duration::from_secs(1)).is_ok();
        let health = match (&path, listening) {
            (Some(p), true) => probe_http(port_ok, p),
            _ => None,
        };
        (listening, health)
    })
    .await
    .unwrap_or((false, None));
    Ok(json!({
        "installed": installed,
        "active": m.get("ActiveState").map(|s| s.as_str()) == Some("active"),
        "state": m.get("ActiveState").cloned().unwrap_or_default(),
        "sub": m.get("SubState").cloned().unwrap_or_default(),
        "enabled": m.get("UnitFileState").map(|s| s.as_str()) == Some("enabled"),
        "pid": pid,
        "memory": memory,
        "restarts": num("NRestarts").unwrap_or(0),
        "since": m.get("ActiveEnterTimestamp").cloned().filter(|s| !s.is_empty()),
        "exit_status": num("ExecMainStatus"),
        "port": port,
        "listening": listening,
        "port_owner": if listening { port_owner(name, port).await } else { ar::PortOwner::None },
        "health": health,
    }))
}

struct BuildGuard(String);

impl Drop for BuildGuard {
    fn drop(&mut self) {
        if let Ok(mut g) = BUILDING.lock() {
            if let Some(s) = g.as_mut() {
                s.remove(&self.0);
            }
        }
    }
}

pub async fn build(site: &SiteSpec, log: &Log) -> R<Value> {
    let app = site.app.as_ref().ok_or("This site has no app settings.")?;
    sys::tenant(&site.owner)?;
    runtime_ready(app)?;
    let _guard = {
        let mut g = BUILDING.lock().map_err(|_| "lock")?;
        let set = g.get_or_insert_with(HashSet::new);
        if !set.insert(site.name.clone()) {
            return Err("A build of this app is already running.".into());
        }
        BuildGuard(site.name.clone())
    };
    let base = format!("sites/{}", site.name);
    crate::files::ensure_site_dir(&site.owner, &format!("{base}/.home"), None).await?;
    let wd = cockpit_proto::validate::clean_rel(&app.workdir);
    if !wd.is_empty() {
        crate::files::ensure_site_dir(&site.owner, &format!("{base}/{wd}"), None).await?;
    }
    let started = std::time::Instant::now();
    let unit_name = format!("{}-build-{}-{}", paths::OS_PREFIX, site.name, std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0));
    let args = ar::build_args(&site.owner, &site.name, app, &unit_name, systemd_version().await)?;
    log.line(format!("Building {} as {} (limits: {} MB, {} % CPU, {} s)", site.name, paths::linux_user(&site.owner), app.build_memory_mb, app.build_cpu_quota, app.build_timeout_s));
    log.line(format!("$ {}", app.build.as_deref().unwrap_or("")));
    let code = cmd("systemd-run").args(&args).timeout(app.build_timeout_s as u64 + 60).stream(log).await?;
    let secs = started.elapsed().as_secs();
    // what the build wrote (node_modules, .venv, dist/...) gets the site's labels (no-op without SELinux)
    fsx::selinux::relabel(Path::new(&ar::site_root(&site.owner, &site.name))).await;
    if code != 0 {
        return Err(format!("The build failed (exit {code}) after {secs} s."));
    }
    log.line(format!("Build finished in {secs} s"));
    Ok(json!({ "ok": true, "seconds": secs }))
}

// ------------------------------------------------------------------ runtimes

fn family() -> Family {
    sys::platform().family
}

/// python3.X in /usr/bin (RHEL: the python3.X / python3X packages; Arch: the current python only).
fn python_names() -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/usr/bin") {
        let mut names: Vec<String> = rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        for n in names {
            let Some(v) = n.strip_prefix("python") else { continue };
            if ar::check_python_version(v).is_ok() {
                out.push(v.to_string());
            }
        }
    }
    out
}

/// Can python3.X create a virtualenv on this host?
async fn venv_ok(v: &str) -> bool {
    match ar::venv_probe(family(), v) {
        ar::VenvProbe::File(f) => Path::new(&f).exists(),
        ar::VenvProbe::Import => cmd(&format!("/usr/bin/python{v}")).args(["-I", "-c", ar::VENV_PROBE]).timeout(30).output().await.map(|o| o.ok()).unwrap_or(false),
    }
}

async fn python_versions() -> Vec<Value> {
    let mut out = Vec::new();
    for v in python_names() {
        let venv = venv_ok(&v).await;
        out.push(json!({ "version": v, "venv": venv }));
    }
    out
}

/// The package that owns /usr/bin/python3.X (RHEL rpm, Arch pacman; Debian: not needed).
async fn python_owner(v: &str) -> Option<String> {
    let bin = format!("/usr/bin/python{v}");
    let out = match family() {
        Family::Debian => return None,
        Family::Rhel => cmd("rpm").args(["-qf", "--qf", "%{NAME}\n", &bin]).timeout(30).ok().await,
        Family::Arch => cmd("pacman").args(["-Qqo", &bin]).timeout(30).ok().await,
    };
    out.ok().and_then(|o| o.lines().next().map(|l| l.trim().to_string())).filter(|o| !o.is_empty() && !o.contains(' '))
}

fn node_versions() -> Vec<String> {
    let mut out: Vec<String> = ar::NODE_VERSIONS.iter().filter(|v| Path::new(&format!("{}/bin/node", ar::node_dir(v))).exists()).map(|v| v.to_string()).collect();
    out.sort();
    out
}

pub async fn runtimes() -> R<Value> {
    Ok(json!({ "node": node_versions(), "node_available": ar::NODE_VERSIONS, "python": python_versions().await, "arch": ar::node_arch() }))
}

pub async fn runtime_install(runtime: AppRuntime, version: &str, log: &Log) -> R<Value> {
    let _g = RUNTIME.lock().await;
    match runtime {
        AppRuntime::Node => node_install(version, log).await,
        AppRuntime::Python => python_venv_install(version, log).await,
        _ => Err("Go and binary apps need no runtime.".into()),
    }
}

async fn python_venv_install(v: &str, log: &Log) -> R<Value> {
    ar::check_python_version(v)?;
    if !Path::new(&format!("/usr/bin/python{v}")).exists() {
        return Err(format!("Python {v} is not installed on this server (available: {}).", python_names().join(", ")));
    }
    if family() == Family::Debian {
        // unchanged since release 0.2: python3.X-venv through apt
        if venv_ok(v).await {
            log.line(format!("python{v}-venv is already installed"));
            return Ok(json!({ "runtime": "python", "version": v, "installed": true }));
        }
        let pkg = format!("python{v}-venv");
        log.line(format!("Installing {pkg}"));
        let _apt = crate::services::APT.lock().await;
        let _hold = crate::services::HoldServices::on(true);
        crate::services::apt_pub(&["install", &pkg]).stream_ok(log).await?;
        return Ok(json!({ "runtime": "python", "version": v, "installed": true }));
    }
    // RHEL / Arch: venv is part of the interpreter's packages; only missing ensurepip wheels can be installed
    if venv_ok(v).await {
        log.line(format!("Python {v} can create virtual environments (venv is part of its packages)"));
        return Ok(json!({ "runtime": "python", "version": v, "installed": true }));
    }
    let owner = python_owner(v).await;
    let pkgs = ar::venv_packages(family(), v, owner.as_deref());
    if pkgs.is_empty() {
        return Err(format!("Python {v} cannot create virtual environments (ensurepip is missing) and its package is unknown: reinstall the package that provides /usr/bin/python{v}."));
    }
    log.line(format!("Python {v} cannot create virtual environments: installing {}", pkgs.join(" ")));
    crate::pkg::install(&pkgs, log).await?;
    if !venv_ok(v).await {
        return Err(format!("Python {v} still cannot create virtual environments after installing {}: reinstall {}.", pkgs.join(" "), owner.unwrap_or_else(|| format!("python{v}"))));
    }
    Ok(json!({ "runtime": "python", "version": v, "installed": true }))
}

async fn node_install(major: &str, log: &Log) -> R<Value> {
    use sha2::{Digest, Sha256};
    if !ar::NODE_VERSIONS.contains(&major) {
        return Err("Unknown Node.js version.".into());
    }
    let dir = ar::node_dir(major);
    if Path::new(&format!("{dir}/bin/node")).exists() {
        log.line(format!("Node.js {major} is already installed in {dir}"));
        return Ok(json!({ "runtime": "node", "version": major, "installed": true, "dir": dir }));
    }
    let c = reqwest::Client::builder()
        .user_agent("NeximusCockpit-Agent")
        .connect_timeout(Duration::from_secs(20))
        .timeout(Duration::from_secs(900))
        .build()
        .map_err(|e| e.to_string())?;
    let base = ar::node_base_url(major);
    let get = |url: String, max: u64| {
        let c = c.clone();
        async move {
            let r = c.get(&url).send().await.map_err(|e| format!("{url}: {e}"))?;
            if !r.status().is_success() {
                return Err(format!("{url}: HTTP {}", r.status().as_u16()));
            }
            if r.content_length().is_some_and(|l| l > max) {
                return Err(format!("{url}: too large."));
            }
            let b = r.bytes().await.map_err(|e| format!("{url}: {e}"))?;
            if b.len() as u64 > max {
                return Err(format!("{url}: too large."));
            }
            Ok::<Vec<u8>, String>(b.to_vec())
        }
    };
    log.line(format!("Reading {base}/SHASUMS256.txt"));
    let sums = get(format!("{base}/SHASUMS256.txt"), 1024 * 1024).await?;
    let (file, sha) = ar::node_tarball(&String::from_utf8_lossy(&sums), ar::node_arch()).ok_or("No Linux tarball for this machine in SHASUMS256.txt.")?;
    log.line(format!("Downloading {base}/{file}"));
    let tar = get(format!("{base}/{file}"), NODE_MAX).await?;
    let have = hex::encode(Sha256::digest(&tar));
    if have != sha {
        return Err(format!("{file} does not match its published SHA-256: nothing was installed."));
    }
    log.line("SHA-256 checked");
    let root = Path::new(ar::RUNTIME_DIR).join("node");
    fsx::ensure_dir(Path::new(ar::RUNTIME_DIR), 0o755, Some((0, 0))).map_err(|e| e.to_string())?;
    fsx::ensure_dir(&root, 0o755, Some((0, 0))).map_err(|e| e.to_string())?;
    let tmp = root.join(format!(".tmp-{major}"));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;
    let tarball = tmp.join(&file);
    std::fs::write(&tarball, &tar).map_err(|e| e.to_string())?;
    let unpack = tmp.join("node");
    std::fs::create_dir_all(&unpack).map_err(|e| e.to_string())?;
    let r = cmd("tar").arg("-xJf").arg(&tarball).arg("-C").arg(&unpack).args(["--strip-components=1", "--no-same-owner"]).timeout(600).ok().await;
    if let Err(e) = r {
        let _ = std::fs::remove_dir_all(&tmp);
        return Err(format!("Unpacking {file}: {e}"));
    }
    let v = cmd(&format!("{}/bin/node", unpack.display())).arg("--version").ok().await;
    let version = match v {
        Ok(v) => v.trim().to_string(),
        Err(e) => {
            let _ = std::fs::remove_dir_all(&tmp);
            return Err(format!("The unpacked node does not run: {e}"));
        }
    };
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::rename(&unpack, &dir).map_err(|e| format!("{dir}: {e}"))?;
    let _ = std::fs::remove_dir_all(&tmp);
    let _ = cmd("chmod").args(["-R", "go-w", &dir]).ok().await;
    // unpacked under a temporary name: the policy's labels for the runtime folder (no-op without SELinux)
    fsx::selinux::relabel(Path::new(&dir)).await;
    log.line(format!("Node.js {version} installed in {dir}"));
    Ok(json!({ "runtime": "node", "version": major, "full_version": version, "installed": true, "dir": dir }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// security review L5: only a real socket of the folder's owner is linked where nginx connects; a symlink planted
    /// as app.sock (to another tenant's socket) is refused and nothing is linked.
    #[test]
    fn socket_link_only_for_the_apps_own_socket() {
        use std::os::unix::fs::PermissionsExt;
        let run = std::env::temp_dir().join(format!("nx-l5-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&run);
        std::fs::create_dir_all(run.join("shop")).unwrap();
        std::fs::create_dir_all(run.join("other")).unwrap();
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(!link_socket_in(&run, "shop").unwrap(), "no socket yet");
        let _l = std::os::unix::net::UnixListener::bind(run.join("shop/app.sock")).unwrap();
        assert!(link_socket_in(&run, "shop").unwrap());
        let a = std::fs::metadata(run.join("shop/app.sock")).unwrap();
        let b = std::fs::symlink_metadata(run.join("shop.sock")).unwrap();
        use std::os::unix::fs::MetadataExt;
        assert_eq!((a.ino(), b.file_type().is_symlink()), (b.ino(), false));
        std::os::unix::net::UnixStream::connect(run.join("shop.sock")).unwrap();
        assert!(link_socket_in(&run, "shop").unwrap(), "idempotent");
        // the tenant replaces its socket with a symlink to another app's socket
        let _o = std::os::unix::net::UnixListener::bind(run.join("other/app.sock")).unwrap();
        std::fs::remove_file(run.join("shop/app.sock")).unwrap();
        std::os::unix::fs::symlink(run.join("other/app.sock"), run.join("shop/app.sock")).unwrap();
        let e = link_socket_in(&run, "shop").unwrap_err();
        assert!(e.contains("not the app's socket"), "{e}");
        // the link nginx uses still is the old (now dead) socket, never the other app's
        let b2 = std::fs::symlink_metadata(run.join("shop.sock")).unwrap();
        assert_eq!(b2.ino(), b.ino());
        // a regular file is refused too; a symlinked site folder is not entered
        std::fs::remove_file(run.join("shop/app.sock")).unwrap();
        std::fs::write(run.join("shop/app.sock"), "x").unwrap();
        assert!(link_socket_in(&run, "shop").is_err());
        std::os::unix::fs::symlink(run.join("other"), run.join("evil")).unwrap();
        assert!(link_socket_in(&run, "evil").is_err());
        assert!(link_socket_in(&run, "../x").is_err());
        std::fs::remove_dir_all(&run).unwrap();
    }

    #[test]
    fn show_and_status_line() {
        let m = parse_show("ActiveState=active\nSubState=running\nMainPID=1234\nMemoryCurrent=[not set]\nNRestarts=2\n");
        assert_eq!(m["ActiveState"], "active");
        assert_eq!(m["MainPID"], "1234");
        assert!(m["MemoryCurrent"].parse::<u64>().is_err());
        assert_eq!(parse_status_line("HTTP/1.1 204 No Content\r\n"), Some(204));
        assert_eq!(parse_status_line("HTTP/1.0 200 OK"), Some(200));
        assert_eq!(parse_status_line("SSH-2.0-OpenSSH"), None);
        assert_eq!(parse_status_line(""), None);
    }

    #[test]
    fn listener() {
        let ss = "LISTEN 0 511 127.0.0.1:20001 0.0.0.0:* users:((\"node\",pid=201,fd=21))\nLISTEN 0 5 127.0.0.1:200010 0.0.0.0:* users:((\"x\",pid=9,fd=3))\nLISTEN 0 5 [::1]:20002 [::]:* users:((\"py\",pid=223,fd=3))";
        assert_eq!(listener_pid(ss, 20001), Some(201));
        assert_eq!(listener_pid(ss, 20002), Some(223));
        assert_eq!(listener_pid(ss, 20003), None);
    }

    #[test]
    fn probe_local_server() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = l.accept() {
                let mut b = [0u8; 256];
                let _ = s.read(&mut b);
                let _ = s.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n");
            }
        });
        assert_eq!(probe_http(port, "/health"), Some(503));
    }
}
