//! PHP settings per version: the panel's 99-cockpit.ini drop-ins (form), the raw php.ini editor, extensions.
//! Every change: backup → validate (php-fpm -t / php) → reload the FPM unit → restore on failure.
//! Paths, units and binaries come from the host's PHP layout (`platform::host_php()`): Debian sury
//! (/etc/php/<v>/{fpm,cli}, phpenmod), Remi SCL (/etc/opt/remi/php<XY>, one php.ini + php.d for FPM and CLI), Arch
//! (php / php-legacy slots, /etc/php(-legacy), modules switched in php.ini / conf.d).
use crate::cmd::{cmd, is_active};
use crate::fsx;
use crate::log::Log;
use crate::sys::R;
use cockpit_proto::php::{self, Flavor, Sapi};
use cockpit_proto::platform::{self, ExtSource, Family, PhpBuild, PhpKind};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use tokio::sync::Mutex;

static LOCK: Mutex<()> = Mutex::const_new(());

/// This host's build of a version (Debian/RHEL: any x.y; Arch: one of its slots, probed first).
fn build(v: &str) -> R<PhpBuild> {
    if platform::host_php().kind == PhpKind::Arch {
        crate::web::php_installed();
    }
    platform::host_php().resolve(v).ok_or_else(|| format!("PHP {v} is not installed."))
}

fn sury(b: &PhpBuild) -> bool {
    b.kind == PhpKind::Sury
}

/// FPM and CLI share php.ini and the scan dir (Remi, Arch).
fn shared_cli(b: &PhpBuild) -> bool {
    !sury(b)
}

fn require_installed(v: &str) -> R<PhpBuild> {
    let b = build(v)?;
    if !Path::new(&b.cli_bin()).exists() && !Path::new(&b.fpm_bin()).exists() {
        return Err(format!("PHP {v} is not installed."));
    }
    Ok(b)
}

/// The CLI binary with the FPM configuration: the values and extensions FPM workers get.
async fn effective(b: &PhpBuild) -> R<Value> {
    let keys: Vec<&str> = php::KEYS.iter().map(|k| k.key).collect();
    let code = r#"$k = json_decode($argv[1], true); $o = []; foreach ($k as $x) { $g = ini_get($x); $o[$x] = $g === false ? null : $g; } echo json_encode(["ini" => $o, "ext" => array_map("strtolower", get_loaded_extensions()), "version" => PHP_VERSION]);"#;
    let out = cmd(&b.cli_bin())
        .env("PHP_INI_SCAN_DIR", &b.scan_dir(Sapi::Fpm))
        .args(["-c", &b.ini(Sapi::Fpm), "-r", code, "--", &serde_json::to_string(&keys).unwrap_or_default()])
        .timeout(30)
        .output()
        .await?;
    let line = out.stdout.lines().rev().find(|l| l.trim_start().starts_with('{')).unwrap_or("");
    serde_json::from_str(line).map_err(|_| format!("PHP {} did not answer: {}", b.version, out.message()))
}

fn read_dropin(b: &PhpBuild, sapi: Sapi) -> BTreeMap<String, String> {
    std::fs::read_to_string(b.dropin(sapi)).map(|t| php::parse_ini(&t)).unwrap_or_default()
}

async fn fpm_ini(v: &str) -> R<Value> {
    let b = require_installed(v)?;
    let eff = effective(&b).await?;
    let fpm = read_dropin(&b, Sapi::Fpm);
    let cli = read_dropin(&b, Sapi::Cli);
    Ok(json!({
        "version": v,
        "php_version": eff["version"],
        "values": eff["ini"],
        "extensions": eff["ext"],
        "fpm_dropin": fpm,
        "cli_dropin": cli,
        "cli_follows": shared_cli(&b) || fpm == cli,
        // one php.ini and scan dir for FPM and CLI (Remi, Arch): the UI hides the "also CLI" switches
        "shared_cli": shared_cli(&b),
        "php_ini_path": b.ini(Sapi::Fpm),
        "fpm_running": is_active(&b.unit()).await,
    }))
}

/// Text PHP prints when a configuration is wrong (it still exits 0 for bad ini values).
fn php_complaint(text: &str) -> Option<String> {
    let bad: Vec<&str> = text
        .lines()
        .filter(|l| l.contains("PHP Warning") || l.contains("PHP Fatal") || l.contains("PHP Parse") || l.contains("syntax error") || l.contains("PHP Startup"))
        .collect();
    (!bad.is_empty()).then(|| bad.join("\n"))
}

/// "php-fpm8.3" (Debian, as before), else the binary's file name ("php-fpm", "php-fpm-legacy").
fn fpm_label(b: &PhpBuild) -> String {
    if sury(b) {
        return format!("php-fpm{}", b.version);
    }
    let f = b.fpm_bin();
    format!("{} ({})", f.rsplit('/').next().unwrap_or("php-fpm"), b.version)
}

fn cli_label(b: &PhpBuild) -> String {
    if sury(b) {
        return format!("php{}", b.version);
    }
    format!("PHP CLI {}", b.version)
}

async fn check_fpm(b: &PhpBuild) -> R<()> {
    let fpm = b.fpm_bin();
    if !Path::new(&fpm).exists() {
        return Ok(());
    }
    let o = cmd(&fpm).arg("-t").timeout(60).output().await?;
    let text = format!("{}\n{}", o.stdout, o.stderr);
    if !o.ok() || php_complaint(&text).is_some() {
        return Err(format!("{} refused the configuration: {}", fpm_label(b), php_complaint(&text).unwrap_or_else(|| o.message())));
    }
    Ok(())
}

async fn check_cli(b: &PhpBuild, ini_file: Option<&str>) -> R<()> {
    let bin = b.cli_bin();
    if !Path::new(&bin).exists() {
        return Ok(());
    }
    let mut c = cmd(&bin).env("PHP_INI_SCAN_DIR", &b.scan_dir(Sapi::Cli));
    if let Some(f) = ini_file {
        c = c.args(["-c", f]);
    }
    let o = c.args(["-r", "exit(0);"]).timeout(30).output().await?;
    let text = format!("{}\n{}", o.stdout, o.stderr);
    if !o.ok() || php_complaint(&text).is_some() {
        return Err(format!("{} refused the configuration: {}", cli_label(b), php_complaint(&text).unwrap_or_else(|| o.message())));
    }
    Ok(())
}

async fn reload_fpm(b: &PhpBuild) -> R<()> {
    let unit = b.unit();
    if is_active(&unit).await {
        cmd("systemctl").args(["reload", &unit]).timeout(120).ok().await?;
    }
    Ok(())
}

/// Write (or remove) files, run `check`, restore every file on failure.
async fn transaction<F, Fut>(changes: Vec<(PathBuf, Option<String>)>, check: F) -> R<()>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = R<()>>,
{
    let saved: Vec<(PathBuf, Option<Vec<u8>>)> = changes.iter().map(|(p, _)| (p.clone(), fsx::read_opt(p))).collect();
    let restore = |saved: &Vec<(PathBuf, Option<Vec<u8>>)>| {
        for (p, old) in saved {
            match old {
                Some(b) => {
                    let _ = fsx::write_atomic(p, b, 0o644, Some((0, 0)));
                }
                None => {
                    let _ = fsx::remove_if_exists(p);
                }
            }
        }
    };
    for (p, content) in &changes {
        let r = match content {
            Some(c) => fsx::write_atomic(p, c.as_bytes(), 0o644, Some((0, 0))).map(|_| ()),
            None => fsx::remove_if_exists(p).map(|_| ()),
        };
        if let Err(e) = r {
            restore(&saved);
            return Err(e.to_string());
        }
    }
    if let Err(e) = check().await {
        restore(&saved);
        return Err(e);
    }
    Ok(())
}

/// SELinux hosts (RHEL): PHP's JIT (PCRE, OPcache) needs executable memory, which `httpd_execmem` would have to allow
/// for every PHP worker. The panel keeps that boolean off and switches the JIT off instead, in its own drop-in.
pub const SELINUX_DROPIN: &str = "98-neximus-selinux.ini";

pub fn selinux_jit_off(b: &platform::PhpBuild) {
    if !crate::selinux::active() {
        return;
    }
    let dir = PathBuf::from(b.scan_dir(Sapi::Fpm));
    if !dir.is_dir() {
        return;
    }
    let p = dir.join(SELINUX_DROPIN);
    let want = "; Managed by Neximus Cockpit: SELinux denies executable memory to PHP (httpd_execmem stays off).\npcre.jit = 0\nopcache.jit = off\nopcache.jit_buffer_size = 0\n";
    if std::fs::read_to_string(&p).ok().as_deref() != Some(want) {
        let _ = fsx::write_atomic(&p, want.as_bytes(), 0o644, Some((0, 0)));
    }
}

async fn fpm_ini_set(v: &str, values: &BTreeMap<String, String>, cli_too: bool) -> R<Value> {
    let b = require_installed(v)?;
    php::check_values(values)?;
    let _g = LOCK.lock().await;
    let content = (!values.is_empty()).then(|| php::render_dropin(values));
    let mut changes = vec![(PathBuf::from(b.dropin(Sapi::Fpm)), content.clone())];
    // Remi / Arch: the FPM drop-in is the CLI's too
    if cli_too && sury(&b) && Path::new(&b.scan_dir(Sapi::Cli)).is_dir() {
        changes.push((PathBuf::from(b.dropin(Sapi::Cli)), content));
    }
    let bb = b.clone();
    transaction(changes, || async move {
        check_fpm(&bb).await?;
        if cli_too || shared_cli(&bb) {
            check_cli(&bb, None).await?;
        }
        Ok(())
    })
    .await?;
    reload_fpm(&b).await?;
    fpm_ini(v).await
}

fn fpm_ini_raw_read(v: &str, sapi: Sapi) -> R<Value> {
    let b = require_installed(v)?;
    let path = b.ini(sapi);
    let meta = std::fs::metadata(&path).map_err(|e| format!("{path}: {e}"))?;
    if meta.len() > 1024 * 1024 {
        return Err(format!("{path} is larger than 1 MB."));
    }
    let content = std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
    Ok(json!({ "path": path, "content": content }))
}

async fn fpm_ini_raw_write(v: &str, sapi: Sapi, content: &str) -> R<Value> {
    let b = require_installed(v)?;
    let _g = LOCK.lock().await;
    let path = b.ini(sapi);
    if !Path::new(&path).exists() {
        return Err(format!("{path} does not exist."));
    }
    let shared = shared_cli(&b);
    let bb = b.clone();
    let p2 = path.clone();
    transaction(vec![(PathBuf::from(&path), Some(content.to_string()))], || async move {
        if shared {
            // one php.ini for FPM and CLI
            check_fpm(&bb).await?;
            return check_cli(&bb, Some(&p2)).await;
        }
        match sapi {
            Sapi::Fpm => check_fpm(&bb).await,
            Sapi::Cli => check_cli(&bb, Some(&p2)).await,
        }
    })
    .await?;
    if sapi == Sapi::Fpm || shared {
        reload_fpm(&b).await?;
    }
    Ok(json!({ "ok": true, "path": path }))
}

/// Module names in mods-available; per SAPI, whether conf.d enables them (NN-<name>.ini). Debian.
fn mods(root: &Path, v: &str) -> (Vec<String>, HashSet<String>, HashSet<String>) {
    let list = |dir: PathBuf, strip_prio: bool| -> Vec<String> {
        std::fs::read_dir(dir)
            .map(|rd| {
                rd.flatten()
                    .filter_map(|e| {
                        let n = e.file_name().to_string_lossy().into_owned();
                        let n = n.strip_suffix(".ini")?.to_string();
                        if strip_prio {
                            // "20-redis" → "redis"; the panel's own drop-in is not a module
                            let (p, m) = n.split_once('-')?;
                            (p.chars().all(|c| c.is_ascii_digit()) && !m.is_empty()).then(|| m.to_string())
                        } else {
                            Some(n)
                        }
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    let base = root.join(format!("etc/php/{v}"));
    let mut available = list(base.join("mods-available"), false);
    available.sort();
    let fpm: HashSet<String> = list(base.join("fpm/conf.d"), true).into_iter().collect();
    let cli: HashSet<String> = list(base.join("cli/conf.d"), true).into_iter().collect();
    (available, fpm, cli)
}

/// The extension list from a file tree (`root` = "/" on a server, a fixture in tests). Debian.
pub fn list_extensions(root: &Path, v: &str, loaded: &[String], installed_pkgs: &HashSet<String>, available_pkgs: &HashSet<String>) -> Vec<Value> {
    let (available, fpm, cli) = mods(root, v);
    let mut out = Vec::new();
    let pkg_of = |name: &str| php::EXTENSIONS.iter().any(|e| e.0 == name).then(|| format!("php{v}-{name}"));
    for m in &available {
        out.push(json!({
            "name": m, "installed": true, "enabled_fpm": fpm.contains(m), "enabled_cli": cli.contains(m),
            "package": pkg_of(m), "bundled": false, "description": php::extension_description(m),
        }));
    }
    let have: HashSet<&str> = available.iter().map(String::as_str).collect();
    let mut bundled: Vec<&String> = loaded.iter().filter(|l| !have.contains(l.as_str()) && !l.contains(' ')).collect();
    bundled.sort();
    bundled.dedup();
    for b in bundled {
        out.push(json!({
            "name": b, "installed": true, "enabled_fpm": true, "enabled_cli": true,
            "package": Value::Null, "bundled": true, "description": php::extension_description(b),
        }));
    }
    for (name, desc) in php::EXTENSIONS {
        let pkg = format!("php{v}-{name}");
        if have.contains(name) || installed_pkgs.contains(&pkg) || loaded.iter().any(|l| l == name) {
            continue;
        }
        if available_pkgs.contains(&pkg) {
            out.push(json!({
                "name": name, "installed": false, "enabled_fpm": false, "enabled_cli": false,
                "package": pkg, "bundled": false, "description": desc,
            }));
        }
    }
    out
}

// ------------------------------------------------------------------------------------------ extension lines (Remi, Arch)

/// `root` + an absolute path (fixtures in tests, "/" on a server).
fn under(root: &Path, abs: &str) -> PathBuf {
    root.join(abs.trim_start_matches('/'))
}

/// The ini files that declare modules of a build and the modules on disk. Order matters: the scan dir's files
/// (sorted, like PHP loads them) come first, php.ini last; enabling prefers the first commented line.
pub struct IniState {
    /// absolute path (as on the server) → text
    pub files: Vec<(String, String)>,
    /// module → enabled (any active line)
    pub declared: BTreeMap<String, bool>,
    /// *.so in the modules directory
    pub shared: BTreeSet<String>,
    scan_dir: String,
}

impl IniState {
    pub fn read(root: &Path, b: &PhpBuild) -> IniState {
        let scan_dir = b.scan_dir(Sapi::Fpm);
        let mut names: Vec<String> = std::fs::read_dir(under(root, &scan_dir))
            .map(|rd| rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.ends_with(".ini") && n != php::DROPIN).collect())
            .unwrap_or_default();
        names.sort();
        let mut files: Vec<(String, String)> = Vec::new();
        for n in names {
            let abs = format!("{scan_dir}/{n}");
            if let Ok(t) = std::fs::read_to_string(under(root, &abs)) {
                files.push((abs, t));
            }
        }
        let ini = b.ini(Sapi::Fpm);
        if let Ok(t) = std::fs::read_to_string(under(root, &ini)) {
            files.push((ini, t));
        }
        let mut declared: BTreeMap<String, bool> = BTreeMap::new();
        for (_, t) in &files {
            for (_, d) in php::ext_decls(t) {
                let e = declared.entry(d.name).or_insert(false);
                *e |= d.enabled;
            }
        }
        let shared: BTreeSet<String> = b
            .modules_dir()
            .and_then(|d| std::fs::read_dir(under(root, &d)).ok())
            .map(|rd| rd.flatten().filter_map(|e| e.file_name().to_string_lossy().strip_suffix(".so").map(String::from)).collect())
            .unwrap_or_default();
        IniState { files, declared, shared, scan_dir }
    }

    /// Installed modules: present as a shared object, or switched on by an ini line. A commented line of a module
    /// that is not on disk (Arch php.ini's `;extension=sodium` without php-sodium) is not an installed module.
    pub fn modules(&self) -> BTreeSet<String> {
        if self.shared.is_empty() {
            return self.declared.keys().cloned().collect();
        }
        self.declared.iter().filter(|(_, on)| **on).map(|(k, _)| k.clone()).chain(self.shared.iter().cloned()).collect()
    }

    pub fn enabled(&self, m: &str) -> bool {
        self.declared.get(m).copied().unwrap_or(false)
    }

    fn panel_file(&self, m: &str) -> String {
        format!("{}/{}{m}.ini", self.scan_dir, php::EXT_FILE_PREFIX)
    }

    /// The file changes that switch `name` (enabling also switches on its installed dependencies). Pure: the caller
    /// writes them in a transaction.
    pub fn plan(&self, name: &str, enable: bool) -> R<Vec<(String, Option<String>)>> {
        if !self.modules().contains(name) {
            return Err(format!("{name} is not installed for this PHP version (or is built in and cannot be switched)."));
        }
        let mut texts: Vec<(String, String)> = self.files.clone();
        let mut changed: BTreeMap<String, Option<String>> = BTreeMap::new();
        if enable {
            let mut want: Vec<&str> = php::module_deps(name).iter().copied().filter(|d| self.modules().contains(*d)).collect();
            want.push(name);
            for m in want {
                if self.enabled(m) || changed.values().flatten().any(|t| php::ext_decls(t).iter().any(|(_, d)| d.name == m && d.enabled)) {
                    continue;
                }
                let mut done = false;
                for (path, text) in texts.iter_mut() {
                    if let Some(new) = php::set_ext_in_text(text, m, true) {
                        *text = new.clone();
                        changed.insert(path.clone(), Some(new));
                        done = true;
                        break;
                    }
                }
                if !done {
                    if !self.shared.contains(m) {
                        return Err(format!("{m} is not installed for this PHP version."));
                    }
                    changed.insert(self.panel_file(m), Some(php::render_ext_file(m)));
                }
            }
        } else {
            for (path, text) in texts.iter_mut() {
                if path == &self.panel_file(name) {
                    changed.insert(path.clone(), None);
                    continue;
                }
                if let Some(new) = php::set_ext_in_text(text, name, false) {
                    *text = new.clone();
                    changed.insert(path.clone(), Some(new));
                }
            }
        }
        Ok(changed.into_iter().collect())
    }
}

fn ext_package(b: &PhpBuild, name: &str) -> Option<String> {
    if !php::EXTENSIONS.iter().any(|e| e.0 == name) {
        return None;
    }
    match b.ext_source(name) {
        ExtSource::Package(p) => Some(p),
        _ => None,
    }
}

fn ext_row(b: &PhpBuild, name: &str, enabled: bool) -> Value {
    json!({
        "name": name, "installed": true, "enabled_fpm": enabled, "enabled_cli": enabled,
        "package": ext_package(b, name), "bundled": false, "description": php::extension_description(name),
    })
}

/// The extension list of a Remi / Arch build (same shape as Debian's; one configuration, so enabled_cli =
/// enabled_fpm). `root` = "/" on a server, a fixture in tests.
pub fn list_extensions_ini(root: &Path, b: &PhpBuild, loaded: &[String], installed_pkgs: &HashSet<String>, available_pkgs: &HashSet<String>) -> Vec<Value> {
    let st = IniState::read(root, b);
    let modules = st.modules();
    let mut out = Vec::new();
    for m in &modules {
        out.push(ext_row(b, m, st.enabled(m) || (loaded.iter().any(|l| l == m) && !st.declared.contains_key(m))));
    }
    let mut bundled: Vec<&String> = loaded.iter().filter(|l| !modules.contains(l.as_str()) && !l.contains(' ')).collect();
    bundled.sort();
    bundled.dedup();
    for x in bundled {
        out.push(json!({
            "name": x, "installed": true, "enabled_fpm": true, "enabled_cli": true,
            "package": Value::Null, "bundled": true, "description": php::extension_description(x),
        }));
    }
    for (name, desc) in php::EXTENSIONS {
        let mods = php::extension_modules(name);
        if mods.iter().any(|m| modules.contains(*m) || loaded.iter().any(|l| l == m)) || loaded.iter().any(|l| l == name) {
            continue;
        }
        if let ExtSource::Package(pkg) = b.ext_source(name) {
            if !installed_pkgs.contains(&pkg) && available_pkgs.contains(&pkg) {
                out.push(json!({
                    "name": name, "installed": false, "enabled_fpm": false, "enabled_cli": false,
                    "package": pkg, "bundled": false, "description": desc,
                }));
            }
        }
    }
    out
}

// ------------------------------------------------------------------------------------------ package manager

/// (installed, installable) among `pkgs` (WP3's pkg module; Debian: dpkg-query + apt-cache policy, as before).
async fn pkg_query(pkgs: &[String]) -> (HashSet<String>, HashSet<String>) {
    if pkgs.is_empty() {
        return Default::default();
    }
    let installed: HashSet<String> = crate::pkg::installed_versions(pkgs).await.into_keys().collect();
    let available: HashSet<String> = match crate::pkg::mgr() {
        platform::PkgMgr::Apt => crate::pkg::policy(pkgs).await.into_iter().filter(|(_, (_, cand))| cand.is_some()).map(|(k, _)| k).collect(),
        // what the repositories have (no upgrade check: that is the packages page's job)
        platform::PkgMgr::Dnf => {
            let c = platform::host().pkg_commands();
            cmd(c.query_candidate[0]).args(&c.query_candidate[1..]).args(pkgs).env("LANG", "C.UTF-8").timeout(180).output().await.map(|o| crate::pkg::dnf::parse_repoquery(&o.stdout).into_keys().collect()).unwrap_or_default()
        }
        platform::PkgMgr::Pacman => cmd("pacman").arg("-Si").args(pkgs).env("LANG", "C.UTF-8").timeout(60).output().await.map(|o| crate::pkg::pacman::parse_si(&o.stdout).into_keys().collect()).unwrap_or_default(),
    };
    (installed, available)
}

/// Installs packages (`pkg::install`: queued, the mail server / Redis / Docker keep running; pacman `-Syu --needed`).
async fn pkg_install(pkgs: &[String], log: &Log) -> R<()> {
    crate::pkg::install(pkgs, log).await
}

async fn fpm_extensions(v: &str) -> R<Value> {
    let b = require_installed(v)?;
    let eff = effective(&b).await.unwrap_or(Value::Null);
    let loaded: Vec<String> = eff["ext"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
    if sury(&b) {
        let pkgs: Vec<String> = php::EXTENSIONS.iter().map(|e| format!("php{v}-{}", e.0)).collect();
        let (installed, available) = pkg_query(&pkgs).await;
        return Ok(Value::Array(list_extensions(Path::new("/"), v, &loaded, &installed, &available)));
    }
    let mut pkgs: Vec<String> = php::EXTENSIONS.iter().filter_map(|e| ext_package(&b, e.0)).collect();
    pkgs.sort();
    pkgs.dedup();
    let (installed, available) = pkg_query(&pkgs).await;
    Ok(Value::Array(list_extensions_ini(Path::new("/"), &b, &loaded, &installed, &available)))
}

/// Writes a plan of IniState in a transaction (FPM and CLI must accept it), then reloads FPM.
async fn apply_ini_plan(b: &PhpBuild, plan: Vec<(String, Option<String>)>) -> R<()> {
    if plan.is_empty() {
        return Ok(());
    }
    let changes: Vec<(PathBuf, Option<String>)> = plan.into_iter().map(|(p, c)| (PathBuf::from(p), c)).collect();
    let bb = b.clone();
    transaction(changes, || async move {
        check_fpm(&bb).await?;
        check_cli(&bb, None).await
    })
    .await?;
    reload_fpm(b).await
}

async fn fpm_extension_toggle(v: &str, name: &str, enabled: bool, cli_too: bool) -> R<Value> {
    let b = require_installed(v)?;
    php::check_extension_name(name)?;
    if !sury(&b) {
        let _g = LOCK.lock().await;
        let plan = IniState::read(Path::new("/"), &b).plan(name, enabled)?;
        apply_ini_plan(&b, plan).await?;
        let st = IniState::read(Path::new("/"), &b);
        return Ok(ext_row(&b, name, st.enabled(name)));
    }
    if !Path::new(&format!("/etc/php/{v}/mods-available/{name}.ini")).exists() {
        return Err(format!("{name} is not installed for PHP {v} (or is built in and cannot be switched)."));
    }
    let _g = LOCK.lock().await;
    let tool = if enabled { "phpenmod" } else { "phpdismod" };
    let sapis: &[&str] = if cli_too { &["fpm", "cli"] } else { &["fpm"] };
    for s in sapis {
        cmd(tool).args(["-v", v, "-s", s, name]).timeout(60).ok().await?;
    }
    if let Err(e) = check_fpm(&b).await {
        // undo: the previous state of the same SAPIs
        let undo = if enabled { "phpdismod" } else { "phpenmod" };
        for s in sapis {
            let _ = cmd(undo).args(["-v", v, "-s", s, name]).timeout(60).ok().await;
        }
        return Err(e);
    }
    reload_fpm(&b).await?;
    let (_, fpm, cli) = mods(Path::new("/"), v);
    Ok(json!({
        "name": name, "installed": true, "enabled_fpm": fpm.contains(name), "enabled_cli": cli.contains(name),
        "package": php::EXTENSIONS.iter().any(|e| e.0 == name).then(|| format!("php{v}-{name}")), "bundled": false,
        "description": php::extension_description(name),
    }))
}

async fn fpm_extension_install(v: &str, name: &str, log: &Log) -> R<Value> {
    let b = require_installed(v)?;
    if !php::EXTENSIONS.iter().any(|e| e.0 == name) {
        return Err(format!("The extension \"{name}\" is not in the panel's list."));
    }
    if sury(&b) {
        let pkg = format!("php{v}-{name}");
        pkg_install(std::slice::from_ref(&pkg), log).await?;
        // packages enable their modules themselves; make sure (module names can differ: mysql → mysqli, pdo_mysql)
        if Path::new(&format!("/etc/php/{v}/mods-available/{name}.ini")).exists() {
            let _ = cmd("phpenmod").args(["-v", v, name]).timeout(60).ok().await;
        }
        check_fpm(&b).await?;
        reload_fpm(&b).await?;
        log.line(format!("{pkg} installed and enabled; PHP-FPM {v} reloaded."));
        return Ok(json!({ "installed": pkg }));
    }
    let what = match b.ext_source(name) {
        ExtSource::Package(pkg) => {
            pkg_install(std::slice::from_ref(&pkg), log).await?;
            pkg
        }
        ExtSource::Builtin => format!("{name} (part of PHP {v})"),
        ExtSource::Unavailable => return Err(format!("The extension \"{name}\" is not available for PHP {v} on this system.")),
    };
    // Remi packages enable their modules; Arch ships them switched off (php.ini / conf.d lines)
    let b = require_installed(v)?;
    let _g = LOCK.lock().await;
    for m in php::extension_modules(name) {
        let st = IniState::read(Path::new("/"), &b);
        if st.modules().contains(m) && !st.enabled(m) {
            apply_ini_plan(&b, st.plan(m, true)?).await?;
        }
    }
    check_fpm(&b).await?;
    reload_fpm(&b).await?;
    log.line(format!("{what} installed and enabled; PHP-FPM {v} reloaded."));
    Ok(json!({ "installed": what }))
}

// ------------------------------------------------------------------------------------------ default CLI and versions

/// The CLI binary of an installed version (Debian /usr/bin/php8.3, Remi /opt/remi/php83/root/usr/bin/php, Arch
/// /usr/bin/php or /usr/bin/php-legacy). None: not installed.
pub fn cli_of(v: &str) -> Option<String> {
    if cockpit_proto::validate::php_version(v).is_err() {
        return None;
    }
    if platform::host_php().kind == PhpKind::Arch {
        crate::web::php_installed();
    }
    let p = platform::host_php().resolve(v)?.cli_bin();
    Path::new(&p).exists().then_some(p)
}

/// The `php` command of the host (WP-CLI, composer, tenants' shells and crons).
pub fn default_cli() -> String {
    let layout = platform::host_php();
    if layout.kind == PhpKind::Sury {
        return "/usr/bin/php".into();
    }
    let p = layout.default_cli();
    if Path::new(p).exists() {
        return p.to_string();
    }
    // Arch with only php-legacy (the panel's /usr/local/bin/php), else the first installed CLI
    if Path::new(platform::MANAGED_PHP_CLI).exists() {
        return platform::MANAGED_PHP_CLI.to_string();
    }
    "/usr/bin/php".into()
}

/// Which installed version `php` runs. Debian: /etc/alternatives/php → /usr/bin/php8.3 (as the API read it before
/// the port). RHEL: the panel's /usr/local/bin/php symlink. Arch: /usr/bin/php = current slot, unless
/// /usr/local/bin/php points at php-legacy.
pub fn cli_default_version(installed: &[String]) -> Option<String> {
    let layout = platform::host_php();
    if layout.kind == PhpKind::Sury {
        return std::fs::read_link("/etc/alternatives/php").ok().and_then(|p| p.to_string_lossy().strip_prefix("/usr/bin/php").map(String::from));
    }
    let target = std::fs::read_link(platform::MANAGED_PHP_CLI).ok().map(|t| t.to_string_lossy().into_owned());
    let target = target.filter(|t| Path::new(t).exists());
    default_version_of(&layout, installed, target.as_deref(), Path::new("/usr/bin/php").exists())
}

/// `cli_default_version` without the file system (Remi, Arch): the link's existing target, else Arch's /usr/bin/php.
fn default_version_of(layout: &platform::PhpLayout, installed: &[String], link_target: Option<&str>, usr_bin_php: bool) -> Option<String> {
    let of = |path: &str| installed.iter().find(|v| layout.resolve(v).is_some_and(|b| b.cli_bin() == path || format!("/usr/bin/php{}", b.tag()) == path)).cloned();
    if let Some(v) = link_target.and_then(of) {
        return Some(v);
    }
    (layout.kind == PhpKind::Arch && usr_bin_php).then(|| of("/usr/bin/php")).flatten()
}

#[derive(Debug, PartialEq, Eq)]
enum LinkAction {
    Keep,
    Remove,
    Set(String),
}

/// What to do with /usr/local/bin/php. `link`: None = absent, Some(None) = a file that is not a symlink (never
/// touched), Some(Some(target)). `exists` tells whether a path exists.
fn plan_default_cli(layout: &platform::PhpLayout, installed: &[String], link: Option<Option<String>>, exists: &dyn Fn(&str) -> bool) -> LinkAction {
    if layout.kind == PhpKind::Sury || matches!(link, Some(None)) {
        return LinkAction::Keep;
    }
    let target = link.flatten();
    let valid = target.as_deref().filter(|t| exists(t)).is_some_and(|t| default_version_of(layout, installed, Some(t), false).is_some());
    if valid {
        return LinkAction::Keep;
    }
    // Arch: /usr/bin/php (the current slot) is the default; a link is only needed without it
    let want = if layout.kind == PhpKind::Arch && exists("/usr/bin/php") {
        None
    } else {
        let mut versions: Vec<&String> = installed.iter().collect();
        versions.sort_by_key(|v| v.split('.').map(|x| x.parse::<u32>().unwrap_or(0)).collect::<Vec<_>>());
        versions.iter().rev().filter_map(|v| layout.resolve(v)).map(|b| b.cli_bin()).find(|p| exists(p))
    };
    match (target, want) {
        (_, Some(w)) => LinkAction::Set(w),
        (Some(_), None) => LinkAction::Remove,
        (None, None) => LinkAction::Keep,
    }
}

/// RHEL (and Arch without the current slot): keeps /usr/local/bin/php pointing at an installed CLI — the newest one
/// when it is missing or dangling. A file the panel did not create (not a symlink) is left alone. Debian: nothing.
/// Contract for the package installs (WP3): call after a PHP version was installed or removed.
pub fn ensure_default_cli(installed: &[String]) {
    let layout = platform::host_php();
    if layout.kind == PhpKind::Sury {
        return;
    }
    let link = Path::new(platform::MANAGED_PHP_CLI);
    let current = std::fs::symlink_metadata(link).ok().map(|m| m.file_type().is_symlink().then(|| std::fs::read_link(link).map(|t| t.to_string_lossy().into_owned()).unwrap_or_default()));
    match plan_default_cli(&layout, installed, current, &|p| Path::new(p).exists()) {
        LinkAction::Keep => {}
        LinkAction::Remove => {
            let _ = std::fs::remove_file(link);
        }
        LinkAction::Set(t) => {
            let _ = std::fs::remove_file(link);
            if let Err(e) = std::os::unix::fs::symlink(&t, link) {
                tracing::warn!("{}: {e}", link.display());
            }
        }
    }
}

struct RepoCache {
    /// last successful probe
    at: Option<std::time::Instant>,
    /// last attempt (a failed probe is retried after 10 minutes)
    tried: Option<std::time::Instant>,
    slots: Vec<platform::PhpSlot>,
}

static REPO: std::sync::Mutex<RepoCache> = std::sync::Mutex::new(RepoCache { at: None, tried: None, slots: Vec::new() });
static REPO_BUSY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn repo_stale(g: &RepoCache) -> bool {
    let older = |t: Option<std::time::Instant>, secs: u64| t.is_none_or(|t| t.elapsed() > std::time::Duration::from_secs(secs));
    older(g.at, 6 * 3600) && older(g.tried, 600)
}

/// What the repositories offer (RHEL: Remi's phpXY-php-fpm builds; Arch: php / php-legacy with their x.y), cached
/// for 6 hours and published as `platform::set_host_php_repo` (packages page, version list). Debian: nothing (the
/// static list, as before the port).
pub async fn refresh_repo(force: bool) -> Vec<platform::PhpSlot> {
    let kind = platform::host_php().kind;
    if kind == PhpKind::Sury {
        return vec![];
    }
    if let Ok(mut g) = REPO.lock() {
        if !force && !repo_stale(&g) {
            return g.slots.clone();
        }
        g.tried = Some(std::time::Instant::now());
    }
    let slots: Vec<platform::PhpSlot> = match kind {
        PhpKind::RemiScl => match cmd("dnf").args(["-q", "repoquery", "--qf", "%{name}\n", "php*-php-fpm"]).env("LANG", "C.UTF-8").timeout(180).output().await {
            Ok(o) if o.ok() => php::parse_remi_fpm_names(&o.stdout).into_iter().map(|v| platform::PhpSlot { id: v.clone(), version: v }).collect(),
            _ => vec![],
        },
        _ => match cmd("pacman").args(["-Si", "php", "php-legacy"]).env("LANG", "C.UTF-8").timeout(60).output().await {
            Ok(o) => php::parse_pacman_slots(&o.stdout),
            Err(_) => vec![],
        },
    };
    if let Ok(mut g) = REPO.lock() {
        // a failed probe keeps the last good answer
        if !slots.is_empty() {
            g.slots = slots;
            g.at = Some(std::time::Instant::now());
        }
        platform::set_host_php_repo(g.slots.clone());
        return g.slots.clone();
    }
    slots
}

/// `refresh_repo` in the background when the cache is stale (callers that cannot wait: `Op::PhpVersions`).
pub fn spawn_repo_refresh() {
    let stale = REPO.lock().map(|g| repo_stale(&g)).unwrap_or(false);
    if !stale || REPO_BUSY.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    if let Ok(h) = tokio::runtime::Handle::try_current() {
        h.spawn(async {
            refresh_repo(false).await;
            REPO_BUSY.store(false, std::sync::atomic::Ordering::SeqCst);
        });
    } else {
        REPO_BUSY.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

// ------------------------------------------------------------------------------------------ flavors

pub async fn ini(v: &str, flavor: Flavor) -> R<Value> {
    match flavor {
        Flavor::Fpm => fpm_ini(v).await,
        Flavor::Lsphp => ls_ini(v).await,
    }
}

pub async fn ini_set(v: &str, values: &BTreeMap<String, String>, cli_too: bool, flavor: Flavor) -> R<Value> {
    match flavor {
        Flavor::Fpm => fpm_ini_set(v, values, cli_too).await,
        Flavor::Lsphp => ls_ini_set(v, values).await,
    }
}

pub fn ini_raw_read(v: &str, sapi: Sapi, flavor: Flavor) -> R<Value> {
    match flavor {
        Flavor::Fpm => fpm_ini_raw_read(v, sapi),
        Flavor::Lsphp => ls_ini_raw_read(v),
    }
}

pub async fn ini_raw_write(v: &str, sapi: Sapi, content: &str, flavor: Flavor) -> R<Value> {
    match flavor {
        Flavor::Fpm => fpm_ini_raw_write(v, sapi, content).await,
        Flavor::Lsphp => ls_ini_raw_write(v, content).await,
    }
}

pub async fn extensions(v: &str, flavor: Flavor) -> R<Value> {
    match flavor {
        Flavor::Fpm => fpm_extensions(v).await,
        Flavor::Lsphp => ls_extensions(v).await,
    }
}

pub async fn extension_toggle(v: &str, name: &str, enabled: bool, cli_too: bool, flavor: Flavor) -> R<Value> {
    match flavor {
        Flavor::Fpm => fpm_extension_toggle(v, name, enabled, cli_too).await,
        Flavor::Lsphp => ls_extension_toggle(v, name, enabled).await,
    }
}

pub async fn extension_install(v: &str, name: &str, flavor: Flavor, log: &Log) -> R<Value> {
    match flavor {
        Flavor::Fpm => fpm_extension_install(v, name, log).await,
        Flavor::Lsphp => ls_extension_install(v, name, log).await,
    }
}

// ------------------------------------------------------------------------------------------ LSPHP (OpenLiteSpeed)
// One configuration per version: litespeed/php.ini + every *.ini of mods-available (the build's scan dir, where the
// panel's 99-cockpit.ini also goes). No phpenmod: a module is switched off by renaming its ini. "Reload" = graceful
// restart of OpenLiteSpeed, which restarts LSPHP.

// Paths and packages of an LSPHP build come from the family's layout (Debian: LiteSpeed's deb layout
// /usr/local/lsws/lsphp83/etc/php/8.3/{litespeed/php.ini,mods-available}; RHEL RPMs: lsphp83/etc/{php.ini,php.d}).
fn ls_layout(v: &str) -> cockpit_proto::engines::LsphpLayout {
    cockpit_proto::engines::lsphp_layout(platform::host().family, v)
}

fn ls_ini_path(v: &str) -> String {
    ls_layout(v).ini
}

fn ls_mods_dir(v: &str) -> String {
    ls_layout(v).mods_dir
}

fn ls_dropin(v: &str) -> String {
    ls_layout(v).dropin
}

/// lsphp83-redis (Debian), lsphp83-pecl-redis (RHEL)
fn ls_package(family: Family, v: &str, ext: &str) -> String {
    cockpit_proto::engines::lsphp_ext_package(family, v, ext)
}

fn ls_require(v: &str) -> R<()> {
    php::check_lsphp_version(v)?;
    if !Path::new(&php::lsphp_bin(v)).exists() {
        return Err(format!("LSPHP {v} is not installed."));
    }
    Ok(())
}

/// The CLI of the build with its LiteSpeed configuration.
fn ls_php(v: &str, ini_file: &str) -> crate::cmd::Run {
    cmd(&php::lsphp_cli(v)).env("PHP_INI_SCAN_DIR", &ls_mods_dir(v)).args(["-c", ini_file])
}

async fn ls_effective(v: &str) -> R<Value> {
    if !Path::new(&php::lsphp_cli(v)).exists() {
        return Err(format!("LSPHP {v} has no CLI binary ({}).", php::lsphp_cli(v)));
    }
    let keys: Vec<&str> = php::KEYS.iter().map(|k| k.key).collect();
    let code = r#"$k = json_decode($argv[1], true); $o = []; foreach ($k as $x) { $g = ini_get($x); $o[$x] = $g === false ? null : $g; } echo json_encode(["ini" => $o, "ext" => array_map("strtolower", get_loaded_extensions()), "version" => PHP_VERSION]);"#;
    let out = ls_php(v, &ls_ini_path(v)).args(["-r", code, "--", &serde_json::to_string(&keys).unwrap_or_default()]).timeout(30).output().await?;
    let line = out.stdout.lines().rev().find(|l| l.trim_start().starts_with('{')).unwrap_or("");
    serde_json::from_str(line).map_err(|_| format!("LSPHP {v} did not answer: {}", out.message()))
}

async fn ls_check(v: &str, ini_file: &str) -> R<()> {
    if !Path::new(&php::lsphp_cli(v)).exists() {
        return Ok(());
    }
    let o = ls_php(v, ini_file).args(["-r", "exit(0);"]).timeout(30).output().await?;
    let text = format!("{}\n{}", o.stdout, o.stderr);
    if !o.ok() || php_complaint(&text).is_some() {
        return Err(format!("LSPHP {v} refused the configuration: {}", php_complaint(&text).unwrap_or_else(|| o.message())));
    }
    Ok(())
}

async fn ls_ini(v: &str) -> R<Value> {
    ls_require(v)?;
    let eff = ls_effective(v).await?;
    let dropin = std::fs::read_to_string(ls_dropin(v)).map(|t| php::parse_ini(&t)).unwrap_or_default();
    Ok(json!({
        "version": v,
        "flavor": "lsphp",
        "php_version": eff["version"],
        "values": eff["ini"],
        "extensions": eff["ext"],
        "fpm_dropin": dropin,
        "cli_dropin": dropin,
        "cli_follows": true,
        "php_ini_path": ls_ini_path(v),
        "fpm_running": crate::engines::ols_installed(),
    }))
}

async fn ls_ini_set(v: &str, values: &BTreeMap<String, String>) -> R<Value> {
    ls_require(v)?;
    php::check_values(values)?;
    let _g = LOCK.lock().await;
    let content = (!values.is_empty()).then(|| php::render_dropin(values));
    let vv = v.to_string();
    transaction(vec![(PathBuf::from(ls_dropin(v)), content)], || async move { ls_check(&vv, &ls_ini_path(&vv)).await }).await?;
    crate::engines::ols_graceful().await?;
    ls_ini(v).await
}

fn ls_ini_raw_read(v: &str) -> R<Value> {
    ls_require(v)?;
    let path = ls_ini_path(v);
    let meta = std::fs::metadata(&path).map_err(|e| format!("{path}: {e}"))?;
    if meta.len() > 1024 * 1024 {
        return Err(format!("{path} is larger than 1 MB."));
    }
    let content = std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
    Ok(json!({ "path": path, "content": content }))
}

async fn ls_ini_raw_write(v: &str, content: &str) -> R<Value> {
    ls_require(v)?;
    let _g = LOCK.lock().await;
    let path = ls_ini_path(v);
    if !Path::new(&path).exists() {
        return Err(format!("{path} does not exist."));
    }
    let vv = v.to_string();
    let p2 = path.clone();
    transaction(vec![(PathBuf::from(&path), Some(content.to_string()))], || async move { ls_check(&vv, &p2).await }).await?;
    crate::engines::ols_graceful().await?;
    Ok(json!({ "ok": true, "path": path }))
}

/// "20-redis.ini" / "redis.ini" → "redis"
fn ls_module_name(file: &str) -> Option<(String, bool)> {
    let (stem, enabled) = match file.strip_suffix(php::LSPHP_DISABLED_SUFFIX) {
        Some(s) => (s, false),
        None => (file.strip_suffix(".ini")?, true),
    };
    let name = match stem.split_once('-') {
        Some((p, m)) if p.chars().all(|c| c.is_ascii_digit()) && !m.is_empty() => m,
        _ => stem,
    };
    if name == "cockpit" || name.is_empty() {
        return None;
    }
    Some((name.to_string(), enabled))
}

/// module name → (file name, enabled) in a mods dir
fn ls_mods(dir: &Path) -> BTreeMap<String, (String, bool)> {
    let mut out = BTreeMap::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let f = e.file_name().to_string_lossy().into_owned();
            if let Some((name, enabled)) = ls_module_name(&f) {
                out.insert(name, (f, enabled));
            }
        }
    }
    out
}

/// The LSPHP extension list (same shape as PHP-FPM's; one configuration, so enabled_cli = enabled_fpm).
pub fn ls_list_extensions(family: Family, mods_dir: &Path, v: &str, loaded: &[String], installed_pkgs: &HashSet<String>, available_pkgs: &HashSet<String>) -> Vec<Value> {
    let mods = ls_mods(mods_dir);
    let mut out = Vec::new();
    let pkg_of = |name: &str| php::EXTENSIONS.iter().any(|e| e.0 == name).then(|| ls_package(family, v, name));
    for (m, (_, enabled)) in &mods {
        out.push(json!({
            "name": m, "installed": true, "enabled_fpm": enabled, "enabled_cli": enabled,
            "package": pkg_of(m), "bundled": false, "description": php::extension_description(m),
        }));
    }
    let mut bundled: Vec<&String> = loaded.iter().filter(|l| !mods.contains_key(l.as_str()) && !l.contains(' ')).collect();
    bundled.sort();
    bundled.dedup();
    for b in bundled {
        out.push(json!({
            "name": b, "installed": true, "enabled_fpm": true, "enabled_cli": true,
            "package": Value::Null, "bundled": true, "description": php::extension_description(b),
        }));
    }
    for (name, desc) in php::EXTENSIONS {
        let pkg = ls_package(family, v, name);
        if mods.contains_key(*name) || installed_pkgs.contains(&pkg) || loaded.iter().any(|l| l == name) {
            continue;
        }
        if available_pkgs.contains(&pkg) {
            out.push(json!({
                "name": name, "installed": false, "enabled_fpm": false, "enabled_cli": false,
                "package": pkg, "bundled": false, "description": desc,
            }));
        }
    }
    out
}

async fn ls_extensions(v: &str) -> R<Value> {
    ls_require(v)?;
    let eff = ls_effective(v).await.unwrap_or(Value::Null);
    let loaded: Vec<String> = eff["ext"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
    let pkgs: Vec<String> = php::EXTENSIONS.iter().map(|e| ls_package(platform::host().family, v, e.0)).collect();
    let (installed, available) = pkg_query(&pkgs).await;
    Ok(Value::Array(ls_list_extensions(platform::host().family, Path::new(&ls_mods_dir(v)), v, &loaded, &installed, &available)))
}

async fn ls_extension_toggle(v: &str, name: &str, enabled: bool) -> R<Value> {
    ls_require(v)?;
    php::check_extension_name(name)?;
    let dir = PathBuf::from(ls_mods_dir(v));
    let _g = LOCK.lock().await;
    let mods = ls_mods(&dir);
    let Some((file, now)) = mods.get(name).cloned() else {
        return Err(format!("{name} is not installed for LSPHP {v} (or is built in and cannot be switched)."));
    };
    if now != enabled {
        let from = dir.join(&file);
        let to_name = if enabled { file.trim_end_matches(php::LSPHP_DISABLED_SUFFIX).to_string() + ".ini" } else { file.trim_end_matches(".ini").to_string() + php::LSPHP_DISABLED_SUFFIX };
        let to = dir.join(&to_name);
        std::fs::rename(&from, &to).map_err(|e| format!("{name}: {e}"))?;
        if let Err(e) = ls_check(v, &ls_ini_path(v)).await {
            let _ = std::fs::rename(&to, &from);
            return Err(e);
        }
        crate::engines::ols_graceful().await?;
    }
    Ok(json!({
        "name": name, "installed": true, "enabled_fpm": enabled, "enabled_cli": enabled,
        "package": php::EXTENSIONS.iter().any(|e| e.0 == name).then(|| ls_package(platform::host().family, v, name)), "bundled": false,
        "description": php::extension_description(name),
    }))
}

async fn ls_extension_install(v: &str, name: &str, log: &Log) -> R<Value> {
    ls_require(v)?;
    if !php::EXTENSIONS.iter().any(|e| e.0 == name) {
        return Err(format!("The extension \"{name}\" is not in the panel's list."));
    }
    let pkg = ls_package(platform::host().family, v, name);
    pkg_install(std::slice::from_ref(&pkg), log).await?;
    ls_check(v, &ls_ini_path(v)).await?;
    crate::engines::ols_graceful().await?;
    log.line(format!("{pkg} installed; OpenLiteSpeed restarted gracefully."));
    Ok(json!({ "installed": pkg }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extension_list_from_tree() {
        let dir = std::env::temp_dir().join(format!("cockpit-php-test-{}", std::process::id()));
        let base = dir.join("etc/php/8.3");
        for d in ["mods-available", "fpm/conf.d", "cli/conf.d"] {
            std::fs::create_dir_all(base.join(d)).unwrap();
        }
        for m in ["redis", "mysqli", "opcache"] {
            std::fs::write(base.join(format!("mods-available/{m}.ini")), "extension=x.so\n").unwrap();
        }
        std::fs::write(base.join("fpm/conf.d/20-redis.ini"), "").unwrap();
        std::fs::write(base.join("fpm/conf.d/10-opcache.ini"), "").unwrap();
        std::fs::write(base.join("cli/conf.d/10-opcache.ini"), "").unwrap();
        std::fs::write(base.join("fpm/conf.d/99-cockpit.ini"), "memory_limit = 1G\n").unwrap();
        let loaded: Vec<String> = ["core", "date", "redis", "opcache", "pcre"].iter().map(|s| s.to_string()).collect();
        let installed: HashSet<String> = ["php8.3-redis".to_string()].into_iter().collect();
        let available: HashSet<String> = ["php8.3-imagick".to_string(), "php8.3-redis".to_string()].into_iter().collect();
        let l = list_extensions(&dir, "8.3", &loaded, &installed, &available);
        let get = |n: &str| l.iter().find(|e| e["name"] == n).cloned();
        let redis = get("redis").unwrap();
        assert_eq!(redis["enabled_fpm"], true);
        assert_eq!(redis["enabled_cli"], false);
        assert_eq!(redis["package"], "php8.3-redis");
        assert_eq!(get("mysqli").unwrap()["enabled_fpm"], false);
        assert_eq!(get("date").unwrap()["bundled"], true);
        assert_eq!(get("imagick").unwrap()["installed"], false);
        assert!(get("cockpit").is_none());
        assert!(get("mongodb").is_none(), "not available from apt → not offered");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn lsphp_extension_list() {
        let dir = crate::testutil::tempdir("lsphp");
        for f in ["20-redis.ini", "opcache.ini", "imagick.ini.cockpit-disabled", "99-cockpit.ini"] {
            std::fs::write(dir.join(f), "x\n").unwrap();
        }
        let loaded: Vec<String> = ["core", "redis", "opcache"].iter().map(|s| s.to_string()).collect();
        let installed: HashSet<String> = ["lsphp83-redis".to_string(), "lsphp83-imagick".to_string()].into_iter().collect();
        let available: HashSet<String> = ["lsphp83-memcached".to_string()].into_iter().collect();
        let l = ls_list_extensions(Family::Debian, &dir, "8.3", &loaded, &installed, &available);
        let get = |n: &str| l.iter().find(|e| e["name"] == n).cloned();
        assert_eq!(get("redis").unwrap()["enabled_fpm"], true);
        assert_eq!(get("redis").unwrap()["package"], "lsphp83-redis");
        assert_eq!(get("imagick").unwrap()["enabled_fpm"], false);
        assert_eq!(get("core").unwrap()["bundled"], true);
        assert_eq!(get("memcached").unwrap()["installed"], false);
        assert!(get("cockpit").is_none());
        assert_eq!(ls_module_name("10-pdo_mysql.ini"), Some(("pdo_mysql".into(), true)));
        assert_eq!(ls_module_name("x.txt"), None);
        // RHEL RPMs: PECL extensions are lsphp83-pecl-<ext>, modules live in php.d as 40-<ext>.ini
        let installed: HashSet<String> = ["lsphp83-pecl-redis".to_string()].into_iter().collect();
        let available: HashSet<String> = ["lsphp83-pecl-memcached".to_string(), "lsphp83-memcached".to_string()].into_iter().collect();
        let l = ls_list_extensions(Family::Rhel, &dir, "8.3", &loaded, &installed, &available);
        let get = |n: &str| l.iter().find(|e| e["name"] == n).cloned();
        assert_eq!(get("redis").unwrap()["package"], "lsphp83-pecl-redis");
        assert_eq!(get("memcached").unwrap()["package"], "lsphp83-pecl-memcached");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn lsphp_paths_follow_the_host_family() {
        // unit tests run as generic Debian: the paths of before the port
        assert_eq!(ls_ini_path("8.3"), php::lsphp_ini("8.3"));
        assert_eq!(ls_mods_dir("8.3"), php::lsphp_mods_dir("8.3"));
        assert_eq!(ls_dropin("8.3"), php::lsphp_dropin("8.3"));
        assert_eq!(ls_package(Family::Debian, "8.3", "redis"), php::lsphp_package("8.3", "redis"));
        assert_eq!(ls_package(Family::Rhel, "8.3", "redis"), "lsphp83-pecl-redis");
    }

    fn write(root: &Path, abs: &str, text: &str) {
        let p = under(root, abs);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }

    fn apply(root: &Path, plan: &[(String, Option<String>)]) {
        for (p, c) in plan {
            match c {
                Some(t) => write(root, p, t),
                None => {
                    let _ = std::fs::remove_file(under(root, p));
                }
            }
        }
    }

    /// Remi php83 on Rocky 9 (files as the packages install them): every module has its own php.d/NN-name.ini.
    #[test]
    fn remi_extensions() {
        use cockpit_proto::platform::{Family, Platform};
        let root = crate::testutil::tempdir("remi-ext");
        let b = Platform::generic(Family::Rhel).php_with(vec![]).resolve("8.3").unwrap();
        let d = "/etc/opt/remi/php83/php.d";
        write(&root, &format!("{d}/10-opcache.ini"), "; Enable Zend OPcache extension module\nzend_extension=opcache\n\n; Determines if Zend OPCache is enabled\nopcache.enable=1\n");
        write(&root, &format!("{d}/20-curl.ini"), "; Enable curl extension module\nextension=curl\n");
        write(&root, &format!("{d}/20-mysqlnd.ini"), "; Enable mysqlnd extension module\nextension=mysqlnd\n");
        write(&root, &format!("{d}/30-mysqli.ini"), "; Enable mysqli extension module\nextension=mysqli\n");
        write(&root, &format!("{d}/40-igbinary.ini"), "; Enable igbinary extension module\nextension=igbinary.so\n\n;igbinary.compact_strings=On\n");
        write(&root, &format!("{d}/50-redis.ini"), "; Enable redis extension module\nextension = redis.so\n\n;session.save_handler = redis\n");
        write(&root, &format!("{d}/99-cockpit.ini"), "; Managed by Neximus Cockpit\nmemory_limit = 1G\n");
        write(&root, "/etc/opt/remi/php83/php.ini", "[PHP]\n;   extension=mysqli\n;extension_dir = \"./\"\nmemory_limit = 128M\n");
        for m in ["opcache", "curl", "mysqlnd", "mysqli", "igbinary", "redis"] {
            write(&root, &format!("/opt/remi/php83/root/usr/lib64/php/modules/{m}.so"), "");
        }
        let st = IniState::read(&root, &b);
        assert_eq!(st.modules().into_iter().collect::<Vec<_>>(), ["curl", "igbinary", "mysqli", "mysqlnd", "opcache", "redis"]);
        assert!(st.enabled("redis") && st.enabled("opcache"));
        // switching redis off comments its line (rpm keeps the edited %config(noreplace) file)
        let off = st.plan("redis", false).unwrap();
        assert_eq!(off, [(format!("{d}/50-redis.ini"), Some("; Enable redis extension module\n;extension = redis.so\n\n;session.save_handler = redis\n".to_string()))]);
        apply(&root, &off);
        // igbinary off as well; enabling redis brings its dependency back
        apply(&root, &IniState::read(&root, &b).plan("igbinary", false).unwrap());
        let st = IniState::read(&root, &b);
        assert!(!st.enabled("redis") && !st.enabled("igbinary"));
        let on = st.plan("redis", true).unwrap();
        assert_eq!(on.iter().map(|(p, _)| p.rsplit('/').next().unwrap()).collect::<Vec<_>>(), ["40-igbinary.ini", "50-redis.ini"]);
        apply(&root, &on);
        let st = IniState::read(&root, &b);
        assert!(st.enabled("redis") && st.enabled("igbinary"));
        assert_eq!(st.plan("redis", true).unwrap(), [], "already on: nothing to write");
        assert!(st.plan("xdebug", true).is_err());
        // the list: modules, static ones from the CLI, installable packages (Remi names)
        let loaded: Vec<String> = ["core", "date", "curl", "redis", "pcre"].iter().map(|s| s.to_string()).collect();
        let installed: HashSet<String> = ["php83-php-pecl-redis6".to_string()].into_iter().collect();
        let available: HashSet<String> = ["php83-php-pecl-imagick-im7".to_string(), "php83-php-pecl-redis6".to_string(), "php83-php-gd".to_string()].into_iter().collect();
        let l = list_extensions_ini(&root, &b, &loaded, &installed, &available);
        let get = |n: &str| l.iter().find(|e| e["name"] == n).cloned();
        assert_eq!(get("redis").unwrap()["package"], "php83-php-pecl-redis6");
        assert_eq!(get("redis").unwrap()["enabled_cli"], true);
        assert_eq!(get("date").unwrap()["bundled"], true);
        assert_eq!(get("imagick").unwrap()["package"], "php83-php-pecl-imagick-im7");
        assert_eq!(get("imagick").unwrap()["installed"], false);
        assert_eq!(get("gd").unwrap()["installed"], false);
        assert!(get("mysql").is_none(), "mysqli / pdo_mysql cover the mysql entry");
        assert!(get("cockpit").is_none() && get("mongodb").is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// archlinux php 8.5.13 / php-legacy 8.3.37: modules shipped with php are switched by php.ini's `;extension=`
    /// lines, extension packages bring commented conf.d files, a module without any line gets the panel's file.
    #[test]
    fn arch_extensions() {
        use cockpit_proto::platform::{Family, PhpSlot, Platform};
        let root = crate::testutil::tempdir("arch-ext");
        let layout = Platform::generic(Family::Arch).php_with(vec![PhpSlot { id: "current".into(), version: "8.5".into() }, PhpSlot { id: "legacy".into(), version: "8.3".into() }]);
        let b = layout.resolve("8.5").unwrap();
        let ini = "; If you wish to have an extension loaded automatically, use the following\n;   extension=modulename\n;   extension=/path/to/extension/mysqli.so\nextension_dir = \"/usr/lib/php/modules/\"\n;extension=bcmath\nextension=curl\n;extension=gd\n;extension=intl\n;extension=mysqli\n;extension=pdo_mysql\n;extension=sodium\nextension=zip\n";
        write(&root, "/etc/php/php.ini", ini);
        write(&root, "/etc/php/conf.d/igbinary.ini", "[igbinary]\n;extension=igbinary.so\n\n; The default is On.\n;igbinary.compact_strings=On\n");
        write(&root, "/etc/php/conf.d/redis.ini", "; this extension requires igbinary to be activated as well\n;extension=redis\n");
        for m in ["bcmath", "curl", "gd", "intl", "mysqli", "pdo_mysql", "zip", "igbinary", "redis", "calendar"] {
            write(&root, &format!("/usr/lib/php/modules/{m}.so"), "");
        }
        let st = IniState::read(&root, &b);
        assert!(st.enabled("curl") && st.enabled("zip") && !st.enabled("intl") && !st.enabled("redis"));
        assert!(st.modules().contains("calendar") && !st.modules().contains("sodium"), "php-sodium is not installed");
        assert!(st.plan("sodium", true).is_err());
        // intl: php.ini's own line
        let p = st.plan("intl", true).unwrap();
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].0, "/etc/php/php.ini");
        assert!(p[0].1.as_ref().unwrap().contains("\nextension=intl\n"));
        // redis: conf.d/redis.ini and its dependency igbinary (loaded first: igbinary.ini sorts before redis.ini)
        let p = st.plan("redis", true).unwrap();
        assert_eq!(p.iter().map(|(f, _)| f.as_str()).collect::<Vec<_>>(), ["/etc/php/conf.d/igbinary.ini", "/etc/php/conf.d/redis.ini"]);
        apply(&root, &p);
        // calendar has no line anywhere: the panel's file, removed again when switched off
        let p = IniState::read(&root, &b).plan("calendar", true).unwrap();
        assert_eq!(p, [("/etc/php/conf.d/cockpit-ext-calendar.ini".to_string(), Some(php::render_ext_file("calendar")))]);
        apply(&root, &p);
        let st = IniState::read(&root, &b);
        assert!(st.enabled("calendar") && st.enabled("redis") && st.enabled("igbinary"));
        assert_eq!(st.plan("calendar", false).unwrap(), [("/etc/php/conf.d/cockpit-ext-calendar.ini".to_string(), None)]);
        // curl off comments php.ini's line; a module that does not exist is refused
        assert!(st.plan("curl", false).unwrap()[0].1.as_ref().unwrap().contains("\n;extension=curl\n"));
        assert!(st.plan("swoole", true).is_err());
        // the list: builtin whitelist entries are toggleable modules, packages use Arch names
        let loaded: Vec<String> = ["core", "curl", "zip", "zend opcache", "opcache", "redis", "igbinary", "calendar"].iter().map(|s| s.to_string()).collect();
        let installed: HashSet<String> = ["php-redis".to_string(), "php-igbinary".to_string()].into_iter().collect();
        let available: HashSet<String> = ["php-imagick".to_string(), "php-redis".to_string(), "xdebug".to_string(), "php-sqlite".to_string()].into_iter().collect();
        let l = list_extensions_ini(&root, &b, &loaded, &installed, &available);
        let get = |n: &str| l.iter().find(|e| e["name"] == n).cloned();
        assert_eq!(get("intl").unwrap()["enabled_fpm"], false);
        assert_eq!(get("intl").unwrap()["package"], Value::Null, "part of php");
        assert_eq!(get("redis").unwrap()["package"], "php-redis");
        assert_eq!(get("opcache").unwrap()["bundled"], true, "built into PHP 8.5");
        assert_eq!(get("imagick").unwrap()["package"], "php-imagick");
        assert_eq!(get("xdebug").unwrap()["package"], "xdebug");
        assert_eq!(get("sqlite3").unwrap()["package"], "php-sqlite");
        assert!(get("swoole").is_none() && get("cockpit-ext-calendar").is_none());
        // the legacy slot reads its own tree
        let leg = layout.resolve("8.3").unwrap();
        assert_eq!(IniState::read(&root, &leg).modules().len(), 0);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn default_cli_link() {
        use cockpit_proto::platform::{Family, PhpSlot, Platform};
        let v = |x: &[&str]| x.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // RHEL / Remi: missing → newest installed CLI; a valid link stays; dangling → replaced; a real file stays
        let remi = Platform::generic(Family::Rhel).php_with(vec![]);
        let inst = v(&["8.2", "8.3"]);
        let all = |_: &str| true;
        assert_eq!(plan_default_cli(&remi, &inst, None, &all), LinkAction::Set("/opt/remi/php83/root/usr/bin/php".into()));
        assert_eq!(plan_default_cli(&remi, &inst, Some(Some("/opt/remi/php82/root/usr/bin/php".into())), &all), LinkAction::Keep);
        assert_eq!(plan_default_cli(&remi, &inst, Some(Some("/usr/bin/php82".into())), &all), LinkAction::Keep, "Remi's wrapper link");
        let no81 = |p: &str| !p.contains("php81");
        assert_eq!(plan_default_cli(&remi, &inst, Some(Some("/opt/remi/php81/root/usr/bin/php".into())), &no81), LinkAction::Set("/opt/remi/php83/root/usr/bin/php".into()));
        assert_eq!(plan_default_cli(&remi, &[], Some(Some("/opt/remi/php81/root/usr/bin/php".into())), &no81), LinkAction::Remove);
        assert_eq!(plan_default_cli(&remi, &inst, Some(None), &all), LinkAction::Keep);
        assert_eq!(default_version_of(&remi, &inst, Some("/opt/remi/php82/root/usr/bin/php"), false).as_deref(), Some("8.2"));
        assert_eq!(default_version_of(&remi, &inst, None, true), None);
        // Arch: /usr/bin/php (current) needs no link; only php-legacy → link to it
        let arch = Platform::generic(Family::Arch).php_with(vec![PhpSlot { id: "current".into(), version: "8.5".into() }, PhpSlot { id: "legacy".into(), version: "8.3".into() }]);
        let both = v(&["8.3", "8.5"]);
        assert_eq!(plan_default_cli(&arch, &both, None, &all), LinkAction::Keep);
        assert_eq!(default_version_of(&arch, &both, None, true).as_deref(), Some("8.5"));
        assert_eq!(default_version_of(&arch, &both, Some("/usr/bin/php-legacy"), true).as_deref(), Some("8.3"), "admin's choice");
        let legacy_only = Platform::generic(Family::Arch).php_with(vec![PhpSlot { id: "legacy".into(), version: "8.3".into() }]);
        let no_cur = |p: &str| p != "/usr/bin/php";
        assert_eq!(plan_default_cli(&legacy_only, &v(&["8.3"]), None, &no_cur), LinkAction::Set("/usr/bin/php-legacy".into()));
        assert_eq!(plan_default_cli(&arch, &v(&["8.5"]), Some(Some("/usr/bin/php-legacy".into())), &|p: &str| p != "/usr/bin/php-legacy"), LinkAction::Remove);
        // Debian: never touched
        let deb = Platform::generic(Family::Debian).php_with(vec![]);
        assert_eq!(plan_default_cli(&deb, &v(&["8.3"]), None, &all), LinkAction::Keep);
    }

    #[test]
    fn complaints() {
        assert!(php_complaint("PHP Warning:  Invalid \"memory_limit\" setting in Unknown on line 0").is_some());
        assert!(php_complaint("[05-Dec-2026] NOTICE: configuration file /etc/php/8.3/fpm/php-fpm.conf test is successful").is_none());
    }
}
