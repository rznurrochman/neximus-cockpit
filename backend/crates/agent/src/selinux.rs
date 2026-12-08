//! SELinux on the RHEL family (enforcing stays on; docs/SELINUX.md). The installer (scripts/lib/selinux.sh) stores
//! the file contexts, port labels and booleans and installs packaging/selinux/neximus.cil; the agent keeps files
//! where the policy expects them:
//! - `relabel(path)`: `restorecon -R -F` after files were moved or copied into a labeled tree (a rename keeps the
//!   label of where the file came from: a site unpacked in /var/lib/neximus would stay var_lib_t and nginx answers
//!   403). Called by files.rs, tenants.rs, transfer.rs; other modules: see docs/SELINUX.md "Call sites".
//! - `relabel_created(path)`: the same for a folder the agent itself just created (fsx::ensure_dir), synchronous.
//! - `copy_label(from, to)`: fsx::write_atomic keeps the label of the file it replaces.
//! - `ensure_http_port(port)`: a port nginx/Apache must listen on (semanage port).
//! - `status()`: mode, missing rules/booleans/module, mislabeled key folders (health check).
//!
//! Everything is a no-op unless the platform is the RHEL family (`Platform::selinux_applicable`) and SELinux is not
//! disabled: Debian/Ubuntu and Arch behave exactly as before.
// `status` and `ensure_http_port` are contracts for other work packages (health check, bootstrap): unused until wired.
#![allow(dead_code)]
use crate::cmd::cmd;
use cockpit_proto::platform::{HostFacts, SelinuxMode};
use serde_json::{json, Value};
use std::path::{Component, Path};
use std::sync::OnceLock;

/// File contexts (type, regex) stored by scripts/lib/selinux.sh (SELINUX_FCONTEXTS; a test keeps both equal). Rules
/// under /run are stored as /var/run/... where the policy says "/run = /var/run" (EL8/EL9; EL10 is the other way
/// round): `run_spelling`.
pub const FCONTEXTS: &[(&str, &str)] = &[
    ("httpd_sys_content_t", "/var/www/users(/.*)?"),
    ("httpd_sys_rw_content_t", "/var/www/users/[^/]+/sites(/.*)?"),
    ("httpd_sys_rw_content_t", "/var/www/users/[^/]+/tmp(/.*)?"),
    ("httpd_log_t", "/var/www/users/[^/]+/logs(/.*)?"),
    ("httpd_sys_content_t", "/var/lib/neximus/acme(/.*)?"),
    ("cert_t", "/etc/neximus/ssl(/.*)?"),
    ("httpd_var_run_t", "/run/php(/.*)?"),
    ("httpd_var_run_t", "/run/neximus-apps(/.*)?"),
    ("var_t", "/www"),
    ("mail_spool_t", "/www/vmail(/.*)?"),
    ("etc_t", "/www/vmail/postfixadmin\\.db"),
    ("var_t", "/www/server(/.*)?"),
    ("redis_var_run_t", "/run/neximus-rspamd-redis(/.*)?"),
    ("redis_var_lib_t", "/var/lib/neximus-rspamd-redis(/.*)?"),
];

/// Port labels (type, protocol, port; "PANEL" = the panel's HTTPS port), SELINUX_PORTS.
pub const PORTS: &[(&str, &str, &str)] = &[("http_port_t", "tcp", "PANEL"), ("http_port_t", "tcp", "8081")];

/// Booleans turned on, SELINUX_BOOLEANS. httpd_can_network_connect_db is not needed (network_connect covers every
/// port), ftpd_use_passive_mode neither (ftpd_t may bind the ephemeral ports of 39000-40000), httpd_execmem stays
/// off (PHP runs without JIT on SELinux hosts), httpd_unified stays off (write access only where labeled rw).
pub const BOOLEANS: &[&str] = &["httpd_can_network_connect", "httpd_can_sendmail", "httpd_setrlimit", "ftpd_full_access"];

/// Name of the policy module (packaging/selinux/neximus.cil).
pub const MODULE: &str = "neximus";

/// Folders checked by `status` (their own label only, not the trees below: cheap enough for every health check).
const KEY_DIRS: &[&str] = &[
    "/var/www/users",
    "/var/lib/neximus/acme",
    "/etc/neximus/ssl",
    "/run/php",
    "/run/neximus-apps",
    "/www",
    "/www/vmail",
    "/www/vmail/postfixadmin.db",
    "/www/server",
];

/// Paths restorecon must never walk (pseudo file systems).
const NEVER: &[&str] = &["/proc", "/sys", "/dev"];

fn read_mode() -> SelinuxMode {
    HostFacts::parse_selinux(std::fs::read_to_string("/sys/fs/selinux/enforce").ok().as_deref())
}

/// SELinux labels are the panel's business on this host right now: RHEL family and SELinux enforcing or permissive.
/// (Enabled/disabled only changes with a reboot: probed once; enforcing/permissive both need correct labels.)
pub fn active() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    crate::sys::platform().selinux_applicable() && *ENABLED.get_or_init(|| read_mode() != SelinuxMode::Disabled)
}

/// How deep a path must be before restorecon may walk it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Walk {
    /// a tree that may be large or that a tenant can influence: not "/" nor a top-level folder ("/var", "/www")
    Tree,
    /// a folder the agent has just created (nearly empty): a top-level one ("/www") is fine
    Created,
}

/// argv of restorecon for `path`, or None when nothing must run: SELinux not applicable or disabled, or a path
/// restorecon must not walk (relative, "..", "/", pseudo file systems, a top-level folder for `Walk::Tree`).
pub fn restorecon_args(applicable: bool, mode: SelinuxMode, path: &Path, walk: Walk) -> Option<Vec<String>> {
    if !applicable || mode == SelinuxMode::Disabled || !path.is_absolute() {
        return None;
    }
    let mut depth = 0;
    for c in path.components() {
        match c {
            Component::RootDir => {}
            Component::Normal(_) => depth += 1,
            _ => return None,
        }
    }
    let min = if walk == Walk::Tree { 2 } else { 1 };
    if depth < min || NEVER.iter().any(|n| path.starts_with(n)) {
        return None;
    }
    Some(vec!["-R".into(), "-F".into(), "--".into(), path.to_string_lossy().into_owned()])
}

/// The path restorecon would really walk: it resolves symlinks (realpath), so a path with a symlinked component (a
/// tenant can swap a folder for a link to /) is refused; a missing path needs nothing.
fn checked(path: &Path) -> Option<()> {
    std::fs::symlink_metadata(path).ok()?;
    match std::fs::canonicalize(path) {
        Ok(c) if c == path => Some(()),
        Ok(c) => {
            tracing::warn!("SELinux relabel skipped: {} resolves to {} (symbolic link)", path.display(), c.display());
            None
        }
        Err(_) => None,
    }
}

// ------------------------------------------------------------------ tenant trees: by descriptor (security review L3)
//
// restorecon resolves its argument with realpath() and walks it again by name, so a tenant could swap a folder of its
// home for a symlink between the agent's check and restorecon's walk and get / relabeled. Below the tenant base the
// agent therefore labels by itself: the tree is opened from the root-owned base with O_NOFOLLOW on every component
// (tsafe), walked by descriptor, and each entry gets the type the FCONTEXTS rules give its path (the rules under
// /var/www/users are the panel's own; a test checks this function against them).

/// The type FCONTEXTS gives a path below the tenant base (`rel` = the part after /var/www/users/).
pub fn tenant_type(rel: &Path) -> &'static str {
    let mut c = rel.components().filter_map(|c| match c {
        Component::Normal(n) => n.to_str(),
        _ => None,
    });
    let _user = c.next();
    match c.next() {
        Some("sites") | Some("tmp") => "httpd_sys_rw_content_t",
        Some("logs") => "httpd_log_t",
        _ => "httpd_sys_content_t",
    }
}

fn tenant_context(rel: &Path) -> String {
    format!("system_u:object_r:{}:s0", tenant_type(rel))
}

/// lsetxattr of `name` inside the open folder `dir` (through /proc/self/fd: the folder is the one opened, the last
/// component is never followed); only when the label differs.
fn label_at(dir: &std::os::fd::OwnedFd, name: &str, ctx: &str) {
    let p = format!("{}/{name}", crate::tsafe::proc_path(dir));
    let Ok(c) = std::ffi::CString::new(p) else { return };
    let mut buf = vec![0u8; 256];
    let n = unsafe { libc::lgetxattr(c.as_ptr(), XATTR.as_ptr().cast(), buf.as_mut_ptr().cast(), buf.len()) };
    if n > 0 && buf[..n as usize].strip_suffix(b"\0").unwrap_or(&buf[..n as usize]) == ctx.as_bytes() {
        return;
    }
    let v = format!("{ctx}\0");
    if unsafe { libc::lsetxattr(c.as_ptr(), XATTR.as_ptr().cast(), v.as_ptr().cast(), v.len(), 0) } != 0 {
        tracing::debug!("SELinux label of {name}: {}", std::io::Error::last_os_error());
    }
}

/// Visit `rel/name` (inside `dir`) and, for a folder, everything below it, by descriptor.
fn walk_tree_at(dir: &std::os::fd::OwnedFd, name: &str, rel: &Path, depth: usize, f: &mut dyn FnMut(&std::os::fd::OwnedFd, &str, &Path)) {
    let me = rel.join(name);
    f(dir, name, &me);
    if depth > 256 {
        return;
    }
    // a folder is opened without following (a symlink or file put there meanwhile is simply not entered)
    let Ok(sub) = crate::tsafe::openat_dir(dir, name) else { return };
    for n in crate::tsafe::list(&sub).unwrap_or_default() {
        walk_tree_at(&sub, &n, &me, depth + 1, f);
    }
}

/// Relabel `path` (strictly below the tenant base) by descriptor. Ok(false) when it does not exist.
pub fn relabel_tenant_tree(path: &Path) -> crate::sys::R<bool> {
    let base = Path::new(cockpit_proto::paths::TENANT_BASE);
    let rel = path.strip_prefix(base).map_err(|_| "not a tenant path".to_string())?.to_path_buf();
    let (parent, name) = crate::tsafe::open_parent(path)?;
    if crate::tsafe::stat_at(&parent, &name)?.is_none() {
        return Ok(false);
    }
    let parent_rel = rel.parent().map(Path::to_path_buf).unwrap_or_default();
    walk_tree_at(&parent, &name, &parent_rel, 0, &mut |d, n, rel| label_at(d, n, &tenant_context(rel)));
    Ok(true)
}

/// `restorecon -R -F <path>` after files were moved, copied or unpacked into a labeled tree (below the tenant base:
/// the same labels set by descriptor, see above). Never fails the caller: a problem is logged (the files keep working
/// where the old label is allowed, and `status` reports the rest). No-op off the RHEL family, with SELinux disabled,
/// for a missing path or one with a symlinked component.
pub async fn relabel(path: &Path) {
    if !active() {
        return;
    }
    let Some(args) = restorecon_args(true, read_mode(), path, Walk::Tree) else { return };
    if crate::tsafe::is_tenant_path(path) {
        let p = path.to_path_buf();
        match tokio::task::spawn_blocking(move || relabel_tenant_tree(&p)).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => tracing::warn!("SELinux relabel of {}: {e}", path.display()),
            Err(e) => tracing::warn!("SELinux relabel of {}: {e}", path.display()),
        }
        return;
    }
    if checked(path).is_none() {
        return;
    }
    match cmd("restorecon").args(&args).timeout(3600).output().await {
        Ok(o) if o.ok() => {}
        Ok(o) => tracing::warn!("restorecon {}: {}", path.display(), o.message()),
        Err(e) => tracing::warn!("restorecon {}: {e}", path.display()),
    }
}

/// Synchronous relabel of a folder the agent has just created (fsx::ensure_dir): a new folder takes its parent's
/// label, not the one the policy gives its path (/var/www/users/<u>/logs must be httpd_log_t, not the home's type).
pub fn relabel_created(path: &Path) {
    if !active() {
        return;
    }
    let Some(args) = restorecon_args(true, read_mode(), path, Walk::Created) else { return };
    if crate::tsafe::is_tenant_path(path) {
        if let Err(e) = relabel_tenant_tree(path) {
            tracing::warn!("SELinux relabel of {}: {e}", path.display());
        }
        return;
    }
    if checked(path).is_none() {
        return;
    }
    let out = std::process::Command::new("restorecon")
        .args(&args)
        .env_clear()
        .env("PATH", crate::cmd::PATH)
        .env("LC_ALL", "C.UTF-8")
        .stdin(std::process::Stdio::null())
        .output();
    match out {
        Ok(o) if o.status.success() => {}
        Ok(o) => tracing::warn!("restorecon {}: {}", path.display(), String::from_utf8_lossy(&o.stderr).trim()),
        Err(e) => tracing::warn!("restorecon {}: {e}", path.display()),
    }
}

const XATTR: &[u8] = b"security.selinux\0";

/// Give `to` (an open file) the SELinux label of `from` (the file it is about to replace by rename). Without this a
/// rewritten config would take its folder's default label and lose one set on purpose. No-op when not active or
/// when `from` does not exist.
pub fn copy_label(from: &Path, to: &std::fs::File) {
    use std::os::fd::AsRawFd;
    if !active() {
        return;
    }
    let Ok(c) = std::ffi::CString::new(from.as_os_str().as_encoded_bytes()) else { return };
    let mut buf = vec![0u8; 512];
    let n = unsafe { libc::lgetxattr(c.as_ptr(), XATTR.as_ptr().cast(), buf.as_mut_ptr().cast(), buf.len()) };
    if n <= 0 {
        return;
    }
    let r = unsafe { libc::fsetxattr(to.as_raw_fd(), XATTR.as_ptr().cast(), buf.as_ptr().cast(), n as usize, 0) };
    if r != 0 {
        tracing::debug!("keeping the SELinux label of {}: {}", from.display(), std::io::Error::last_os_error());
    }
}

// ------------------------------------------------------------------ policy store (semanage listings)

/// `regex` as this policy wants rules under /run written: /var/run/... when the listing has the distribution
/// equivalence "/run = /var/run" (EL8/EL9), /run/... otherwise (EL10: "/var/run = /run").
pub fn run_spelling(listing: &str, regex: &str) -> String {
    let var_run = listing.lines().any(|l| l.split_whitespace().collect::<Vec<_>>() == ["/run", "=", "/var/run"]);
    match regex.strip_prefix("/run/") {
        Some(rest) if var_run => format!("/var/run/{rest}"),
        _ => regex.to_string(),
    }
}

/// The type a `semanage fcontext -l` listing gives `regex` ("all files" rules; the last one wins), if any.
pub fn fcontext_type<'a>(listing: &'a str, regex: &str) -> Option<&'a str> {
    listing
        .lines()
        .filter(|l| l.split_whitespace().next() == Some(regex) && l.contains("all files"))
        .filter_map(|l| l.split_whitespace().last()?.split(':').nth(2))
        .last()
}

/// The types of an exact `port` (not a range) for `proto` in a `semanage port -l` listing.
pub fn port_types<'a>(listing: &'a str, proto: &str, port: &str) -> Vec<&'a str> {
    let mut v: Vec<&str> = listing
        .lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            let (t, p) = (w.next()?, w.next()?);
            (p == proto && w.any(|x| x.trim_end_matches(',') == port)).then_some(t)
        })
        .collect();
    v.sort();
    v.dedup();
    v
}

/// "on,on" / "off,on" ... of a boolean in a `semanage boolean -l` listing (state, persistent default).
pub fn boolean_state(listing: &str, name: &str) -> Option<(bool, bool)> {
    let l = listing.lines().find(|l| l.split_whitespace().next() == Some(name))?;
    let inner = l.split_once('(')?.1.split_once(')')?.0;
    let (a, b) = inner.split_once(',')?;
    Some((a.trim() == "on", b.trim() == "on"))
}

/// The semanage commands still needed (same rules and output as selinux.sh's plan, without Remi equivalences).
pub fn missing(fcontexts: &str, ports: &str, booleans: &str, panel_port: u16) -> Vec<String> {
    let mut out = Vec::new();
    for (t, re) in FCONTEXTS {
        let re = &run_spelling(fcontexts, re);
        match fcontext_type(fcontexts, re) {
            None => out.push(format!("fcontext -a -t {t} '{re}'")),
            Some(h) if h != *t => out.push(format!("fcontext -m -t {t} '{re}'")),
            _ => {}
        }
    }
    for (t, proto, port) in PORTS {
        let port = if *port == "PANEL" { panel_port.to_string() } else { port.to_string() };
        if let Some(cmd) = port_command(ports, t, proto, &port) {
            out.push(cmd);
        }
    }
    for b in BOOLEANS {
        if let Some(s) = boolean_state(booleans, b) {
            if s != (true, true) {
                out.push(format!("boolean -m -1 {b}"));
            }
        }
    }
    out
}

/// `port -a|-m -t TYPE -p PROTO PORT` when the port does not have `ty` yet.
pub fn port_command(listing: &str, ty: &str, proto: &str, port: &str) -> Option<String> {
    let types = port_types(listing, proto, port);
    if types.contains(&ty) {
        None
    } else if types.is_empty() {
        Some(format!("port -a -t {ty} -p {proto} {port}"))
    } else {
        Some(format!("port -m -t {ty} -p {proto} {port}"))
    }
}

/// Label a port nginx (or Apache) must listen on as http_port_t (`neximus-agent bootstrap --panel-port N` with a new
/// port). Stored even while SELinux is disabled (it applies once enabled). No-op off the RHEL family.
pub async fn ensure_http_port(port: u16) -> crate::sys::R<()> {
    if !crate::sys::platform().selinux_applicable() {
        return Ok(());
    }
    let listing = match cmd("semanage").args(["port", "-l"]).timeout(120).output().await {
        Ok(o) if o.ok() => o.stdout,
        // no policycoreutils-python-utils: the installer reports it; nothing to do here
        _ => return Ok(()),
    };
    let Some(c) = port_command(&listing, "http_port_t", "tcp", &port.to_string()) else { return Ok(()) };
    let argv: Vec<&str> = c.split_whitespace().collect();
    cmd("semanage").args(&argv).timeout(600).ok().await.map(|_| ()).map_err(|e| format!("semanage {c}: {e}"))
}

// ------------------------------------------------------------------ status (health check)

async fn stdout_of(prog: &str, args: &[&str]) -> Option<String> {
    match cmd(prog).args(args).timeout(120).output().await {
        Ok(o) if o.ok() => Some(o.stdout),
        _ => None,
    }
}

/// `restorecon -n -v` lines ("Would relabel X from A to B") → the paths.
pub fn would_relabel(out: &str) -> Vec<String> {
    out.lines()
        .filter_map(|l| l.trim().strip_prefix("Would relabel ").map(|r| r.split(" from ").next().unwrap_or(r).to_string()))
        .collect()
}

/// SELinux state for the health page. Problems are English sentences (Indonesian in i18n/id-platform-sel.ts); the
/// lists carry the details. `ok` = enforcing and nothing missing.
pub async fn status(panel_port: u16) -> Value {
    let p = crate::sys::platform();
    if !p.selinux_applicable() {
        return json!({ "applicable": false, "mode": "disabled", "ok": true, "problems": [] });
    }
    let mode = read_mode();
    let mut problems: Vec<&str> = Vec::new();
    match mode {
        SelinuxMode::Disabled => problems.push("SELinux is disabled on this server."),
        SelinuxMode::Permissive => problems.push("SELinux is permissive: denials are only logged."),
        SelinuxMode::Enforcing => {}
    }
    let (fc, ports, bools) =
        (stdout_of("semanage", &["fcontext", "-l"]).await, stdout_of("semanage", &["port", "-l"]).await, stdout_of("semanage", &["boolean", "-l"]).await);
    let missing = match (&fc, &ports, &bools) {
        (Some(f), Some(p), Some(b)) => missing(f, p, b, panel_port),
        _ => {
            problems.push("semanage is not installed (policycoreutils-python-utils).");
            vec![]
        }
    };
    if !missing.is_empty() {
        problems.push("SELinux rules of the panel are missing: run scripts/lib/selinux.sh setup.");
    }
    let module = stdout_of("semodule", &["-l"]).await.map(|o| o.lines().any(|l| l.split_whitespace().next() == Some(MODULE))).unwrap_or(false);
    if !module {
        problems.push("The SELinux module neximus is not installed.");
    }
    let mut mislabeled = Vec::new();
    if mode != SelinuxMode::Disabled {
        let mut dirs: Vec<String> = KEY_DIRS.iter().filter(|d| Path::new(d).exists()).map(|d| d.to_string()).collect();
        // each tenant's sites / logs / tmp
        if let Ok(rd) = std::fs::read_dir(cockpit_proto::paths::TENANT_BASE) {
            for e in rd.flatten().take(500) {
                for sub in ["sites", "logs", "tmp"] {
                    let d = e.path().join(sub);
                    if d.is_dir() {
                        dirs.push(d.to_string_lossy().into_owned());
                    }
                }
            }
        }
        if !dirs.is_empty() {
            let mut args = vec!["-n", "-v", "-F", "--"];
            args.extend(dirs.iter().map(String::as_str));
            if let Some(o) = stdout_of("restorecon", &args).await {
                mislabeled = would_relabel(&o);
            }
        }
        if !mislabeled.is_empty() {
            problems.push("Some folders have the wrong SELinux label: run restorecon -RF on them.");
        }
    }
    json!({
        "applicable": true,
        "mode": mode,
        "ok": problems.is_empty(),
        "problems": problems,
        "missing": missing,
        "module": module,
        "mislabeled": mislabeled,
        "booleans": BOOLEANS.iter().map(|b| json!({ "name": b, "on": bools.as_deref().and_then(|l| boolean_state(l, b)).map(|s| s.0) })).collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn restorecon_only_when_applicable_and_enabled() {
        let p = Path::new("/var/www/users/budi/sites/blog");
        assert_eq!(restorecon_args(false, SelinuxMode::Enforcing, p, Walk::Tree), None);
        assert_eq!(restorecon_args(true, SelinuxMode::Disabled, p, Walk::Tree), None);
        let want = Some(vec!["-R".to_string(), "-F".into(), "--".into(), "/var/www/users/budi/sites/blog".into()]);
        assert_eq!(restorecon_args(true, SelinuxMode::Enforcing, p, Walk::Tree), want);
        // permissive: labels must be right before someone switches to enforcing
        assert_eq!(restorecon_args(true, SelinuxMode::Permissive, p, Walk::Tree), want);
    }

    /// The labels the agent sets by itself below the tenant base are exactly what FCONTEXTS (the last matching rule,
    /// like restorecon with the panel's local rules) gives (security review L3).
    #[test]
    fn tenant_types_follow_fcontexts() {
        let rules: Vec<(regex::Regex, &str)> =
            FCONTEXTS.iter().filter(|(_, r)| r.starts_with("/var/www/users")).map(|(t, r)| (regex::Regex::new(&format!("^{r}$")).unwrap(), *t)).collect();
        for p in [
            "/var/www/users/budi",
            "/var/www/users/budi/sites",
            "/var/www/users/budi/sites/blog/wp-content/uploads/a.jpg",
            "/var/www/users/budi/tmp/x",
            "/var/www/users/budi/logs",
            "/var/www/users/budi/logs/a/b.log",
            "/var/www/users/budi/backups/x.tar",
            "/var/www/users/budi/.ssh/authorized_keys",
            "/var/www/users/budi/sitesx/y",
        ] {
            let want = rules.iter().filter(|(r, _)| r.is_match(p)).last().map(|(_, t)| *t).unwrap();
            let rel = Path::new(p).strip_prefix("/var/www/users").unwrap();
            assert_eq!(tenant_type(rel), want, "{p}");
        }
    }

    /// The tree is walked by descriptor: a symlink inside (or swapped in) is labeled itself, never followed.
    #[test]
    fn tenant_tree_walk_never_follows_links() {
        let t = std::env::temp_dir().join(format!("nx-l3-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&t);
        std::fs::create_dir_all(t.join("budi/sites/a")).unwrap();
        std::fs::write(t.join("budi/sites/a/f"), "x").unwrap();
        std::os::unix::fs::symlink("/etc", t.join("budi/sites/a/escape")).unwrap();
        let mut seen = Vec::new();
        let parent = crate::tsafe::open_dir_under(&t, &t.join("budi")).unwrap();
        walk_tree_at(&parent, "sites", Path::new("budi"), 0, &mut |_, _, rel| seen.push(rel.display().to_string()));
        seen.sort();
        assert_eq!(seen, vec!["budi/sites", "budi/sites/a", "budi/sites/a/escape", "budi/sites/a/f"]);
        std::fs::remove_dir_all(&t).unwrap();
    }

    #[test]
    fn restorecon_never_walks_dangerous_paths() {
        let e = SelinuxMode::Enforcing;
        for bad in ["/", "/var", "/www", "relative/path", "/var/www/../../etc", "/proc/1", "/sys/fs", "/dev/shm/x", "/var/./"] {
            assert_eq!(restorecon_args(true, e, Path::new(bad), Walk::Tree), None, "{bad}");
        }
        // a folder the agent just created may be top-level
        assert!(restorecon_args(true, e, Path::new("/www"), Walk::Created).is_some());
        assert_eq!(restorecon_args(true, e, Path::new("/"), Walk::Created), None);
        assert_eq!(restorecon_args(true, e, Path::new("/proc"), Walk::Created), None);
    }

    /// Unit tests run as the generic Debian family: every entry point is a no-op and touches nothing.
    #[tokio::test]
    async fn noop_off_rhel() {
        assert!(!crate::sys::platform().selinux_applicable());
        assert!(!active());
        let d = crate::testutil::tempdir("selinux");
        let f = d.join("a");
        std::fs::write(&f, "x").unwrap();
        relabel(&d).await;
        relabel_created(&d);
        copy_label(&f, &std::fs::File::open(&f).unwrap());
        ensure_http_port(7843).await.unwrap();
        let s = status(7843).await;
        assert_eq!(s["applicable"], false);
        assert_eq!(s["ok"], true);
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "x");
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn symlinked_paths_are_refused() {
        let d = crate::testutil::tempdir("selinux-link");
        let d = std::fs::canonicalize(&d).unwrap();
        std::fs::create_dir_all(d.join("real/sites")).unwrap();
        std::os::unix::fs::symlink(d.join("real"), d.join("link")).unwrap();
        assert!(checked(&d.join("real/sites")).is_some());
        assert!(checked(&d.join("link/sites")).is_none());
        assert!(checked(&d.join("link")).is_none());
        assert!(checked(&d.join("missing")).is_none());
        std::fs::remove_dir_all(d).unwrap();
    }

    const FC: &str = "SELinux fcontext                                   type               Context\n\n\
/var/www(/.*)?                                     all files          system_u:object_r:httpd_sys_content_t:s0 \n\
/var/www/users(/.*)?                               all files          system_u:object_r:httpd_sys_content_t:s0 \n\
/var/www/users/[^/]+/sites(/.*)?                   all files          system_u:object_r:httpd_sys_content_t:s0 \n\
/www/vmail/postfixadmin\\.db                        all files          system_u:object_r:etc_t:s0 \n\
/var/run/php(/.*)?                                 regular file       system_u:object_r:var_run_t:s0 \n\
\nSELinux Distribution fcontext Equivalence \n\n/run = /var/run\n";

    #[test]
    fn fcontext_listing() {
        assert_eq!(fcontext_type(FC, "/var/www/users(/.*)?"), Some("httpd_sys_content_t"));
        assert_eq!(fcontext_type(FC, "/www/vmail/postfixadmin\\.db"), Some("etc_t"));
        // a rule for one file type only is not ours
        assert_eq!(fcontext_type(FC, "/var/run/php(/.*)?"), None);
        assert_eq!(fcontext_type(FC, "/www"), None);
    }

    const PORTS_L: &str = "SELinux Port Type              Proto    Port Number\n\n\
http_port_t                    tcp      7843, 80, 81, 443, 488, 8008, 8009, 8443, 9000\n\
transproxy_port_t              tcp      8081\n\
unreserved_port_t              tcp      61000-65535, 1024-32767\n\
http_port_t                    udp      9443\n";

    #[test]
    fn port_listing() {
        assert_eq!(port_types(PORTS_L, "tcp", "8081"), vec!["transproxy_port_t"]);
        assert_eq!(port_types(PORTS_L, "tcp", "443"), vec!["http_port_t"]);
        // inside a range only: no exact entry
        assert!(port_types(PORTS_L, "tcp", "7844").is_empty());
        assert_eq!(port_command(PORTS_L, "http_port_t", "tcp", "7843"), None);
        assert_eq!(port_command(PORTS_L, "http_port_t", "tcp", "8081").as_deref(), Some("port -m -t http_port_t -p tcp 8081"));
        assert_eq!(port_command(PORTS_L, "http_port_t", "tcp", "9443").as_deref(), Some("port -a -t http_port_t -p tcp 9443"));
    }

    const BOOLS: &str = "SELinux boolean                State  Default Description\n\n\
ftpd_full_access               (on   ,   on)  Allow ftpd to full access\n\
httpd_can_network_connect      (off  ,  off)  Allow httpd to can network connect\n\
httpd_can_sendmail             (on   ,  off)  Allow httpd to can sendmail\n\
httpd_setrlimit                (on   ,   on)  Allow httpd to setrlimit\n";

    #[test]
    fn plan_from_listings() {
        assert_eq!(boolean_state(BOOLS, "ftpd_full_access"), Some((true, true)));
        assert_eq!(boolean_state(BOOLS, "httpd_can_sendmail"), Some((true, false)));
        assert_eq!(boolean_state(BOOLS, "httpd_unified"), None);
        let m = missing(FC, PORTS_L, BOOLS, 7843);
        assert!(m.contains(&"fcontext -m -t httpd_sys_rw_content_t '/var/www/users/[^/]+/sites(/.*)?'".to_string()), "{m:?}");
        assert!(m.contains(&"fcontext -a -t var_t '/www'".to_string()));
        // EL8/EL9 listing ("/run = /var/run"): written as /var/run
        assert!(m.contains(&"fcontext -a -t httpd_var_run_t '/var/run/php(/.*)?'".to_string()), "{m:?}");
        // EL10 ("/var/run = /run"): written as /run
        let el10 = FC.replace("/run = /var/run", "/var/run = /run");
        let m10 = missing(&el10, PORTS_L, BOOLS, 7843);
        assert!(m10.contains(&"fcontext -a -t httpd_var_run_t '/run/php(/.*)?'".to_string()), "{m10:?}");
        assert_eq!(run_spelling(&el10, "/var/lib/x"), "/var/lib/x");
        assert!(!m.iter().any(|c| c.contains("'/var/www/users(/.*)?'") || c.contains("postfixadmin")), "{m:?}");
        assert!(m.contains(&"port -m -t http_port_t -p tcp 8081".to_string()));
        assert!(!m.iter().any(|c| c.contains(" 7843")));
        assert!(m.contains(&"boolean -m -1 httpd_can_network_connect".to_string()));
        assert!(m.contains(&"boolean -m -1 httpd_can_sendmail".to_string()));
        assert!(!m.iter().any(|c| c.contains("ftpd_full_access") || c.contains("setrlimit")));
        // another panel port
        assert!(missing(FC, PORTS_L, BOOLS, 9443).contains(&"port -a -t http_port_t -p tcp 9443".to_string()));
    }

    /// Real listings of a configured host: NEXIMUS_SELINUX_LISTINGS=<dir with fcontext.txt port.txt boolean.txt>
    /// (`semanage fcontext|port|boolean -l` after scripts/lib/selinux.sh setup --panel-port 9443) → nothing missing.
    #[test]
    #[ignore]
    fn real_listings_after_setup() {
        let dir = PathBuf::from(std::env::var("NEXIMUS_SELINUX_LISTINGS").expect("NEXIMUS_SELINUX_LISTINGS"));
        let read = |f: &str| std::fs::read_to_string(dir.join(f)).unwrap();
        let (fc, ports, bools) = (read("fcontext.txt"), read("port.txt"), read("boolean.txt"));
        assert_eq!(missing(&fc, &ports, &bools, 9443), Vec::<String>::new());
        assert!(!missing(&fc, &ports, &bools, 9444).is_empty());
    }

    #[test]
    fn restorecon_dry_run_output() {
        let out = "Would relabel /var/www/users/budi/logs from unconfined_u:object_r:httpd_sys_content_t:s0 to system_u:object_r:httpd_log_t:s0\n";
        assert_eq!(would_relabel(out), vec!["/var/www/users/budi/logs"]);
        assert!(would_relabel("").is_empty());
    }

    fn repo_file(rel: &str) -> String {
        let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..").join(rel);
        std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
    }

    /// The block `NAME='...'` of selinux.sh as lines of words.
    fn sh_block(sh: &str, name: &str) -> Vec<Vec<String>> {
        let start = sh.find(&format!("\n{name}='")).unwrap_or_else(|| panic!("{name} not in selinux.sh")) + name.len() + 3;
        let body = &sh[start..];
        let body = &body[..body.find('\'').unwrap()];
        body.lines().map(|l| l.split_whitespace().map(String::from).collect::<Vec<_>>()).filter(|w| !w.is_empty()).collect()
    }

    #[test]
    fn same_rules_as_the_installer() {
        let sh = repo_file("scripts/lib/selinux.sh");
        let fc: Vec<Vec<String>> = FCONTEXTS.iter().map(|(t, r)| vec![t.to_string(), r.to_string()]).collect();
        assert_eq!(sh_block(&sh, "SELINUX_FCONTEXTS"), fc);
        let ports: Vec<Vec<String>> = PORTS.iter().map(|(a, b, c)| vec![a.to_string(), b.to_string(), c.to_string()]).collect();
        assert_eq!(sh_block(&sh, "SELINUX_PORTS"), ports);
        let bools: Vec<Vec<String>> = BOOLEANS.iter().map(|b| vec![b.to_string()]).collect();
        assert_eq!(sh_block(&sh, "SELINUX_BOOLEANS"), bools);
        assert!(sh.contains(&format!("SELINUX_MODULE={MODULE}\n")));
        // spelled /run in the table; /var/run only where the policy wants it (run_spelling)
        assert!(FCONTEXTS.iter().all(|(_, r)| !r.starts_with("/var/run/")));
    }

    #[test]
    fn cil_module_is_small_and_balanced() {
        let cil = repo_file("packaging/selinux/neximus.cil");
        let code: String = cil.lines().filter(|l| !l.trim_start().starts_with(';')).collect::<Vec<_>>().join("\n");
        let mut depth = 0i32;
        for ch in code.chars() {
            match ch {
                '(' => depth += 1,
                ')' => depth -= 1,
                _ => {}
            }
            assert!(depth >= 0);
        }
        assert_eq!(depth, 0);
        let rules: Vec<&str> = code.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
        assert_eq!(
            rules,
            vec![
                "(allow httpd_t unconfined_service_t (unix_stream_socket (connectto)))",
                "(allow dovecot_auth_t mail_spool_t (dir (getattr search)))",
            ]
        );
    }
}
