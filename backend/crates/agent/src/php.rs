//! PHP settings per version: the panel's 99-cockpit.ini drop-ins (form), the raw php.ini editor, extensions.
//! Every change: backup → validate (php-fpm<v> -t / php<v>) → reload php<v>-fpm → restore on failure.
use crate::cmd::{cmd, is_active};
use crate::fsx;
use crate::log::Log;
use crate::sys::R;
use cockpit_proto::php::{self, Flavor, Sapi};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use tokio::sync::Mutex;

static LOCK: Mutex<()> = Mutex::const_new(());

fn php_bin(v: &str) -> String {
    format!("/usr/bin/php{v}")
}

fn fpm_bin(v: &str) -> String {
    format!("/usr/sbin/php-fpm{v}")
}

fn require_installed(v: &str) -> R<()> {
    if !Path::new(&php_bin(v)).exists() && !Path::new(&fpm_bin(v)).exists() {
        return Err(format!("PHP {v} is not installed."));
    }
    Ok(())
}

/// The CLI binary with the FPM configuration: the values and extensions FPM workers get.
async fn effective(v: &str) -> R<Value> {
    let keys: Vec<&str> = php::KEYS.iter().map(|k| k.key).collect();
    let code = r#"$k = json_decode($argv[1], true); $o = []; foreach ($k as $x) { $g = ini_get($x); $o[$x] = $g === false ? null : $g; } echo json_encode(["ini" => $o, "ext" => array_map("strtolower", get_loaded_extensions()), "version" => PHP_VERSION]);"#;
    let out = cmd(&php_bin(v))
        .env("PHP_INI_SCAN_DIR", &format!("/etc/php/{v}/fpm/conf.d"))
        .args(["-c", &php::ini_path(v, Sapi::Fpm), "-r", code, "--", &serde_json::to_string(&keys).unwrap_or_default()])
        .timeout(30)
        .output()
        .await?;
    let line = out.stdout.lines().rev().find(|l| l.trim_start().starts_with('{')).unwrap_or("");
    serde_json::from_str(line).map_err(|_| format!("PHP {v} did not answer: {}", out.message()))
}

fn read_dropin(v: &str, sapi: Sapi) -> BTreeMap<String, String> {
    std::fs::read_to_string(php::dropin_path(v, sapi)).map(|t| php::parse_ini(&t)).unwrap_or_default()
}

async fn fpm_ini(v: &str) -> R<Value> {
    require_installed(v)?;
    let eff = effective(v).await?;
    let fpm = read_dropin(v, Sapi::Fpm);
    let cli = read_dropin(v, Sapi::Cli);
    Ok(json!({
        "version": v,
        "php_version": eff["version"],
        "values": eff["ini"],
        "extensions": eff["ext"],
        "fpm_dropin": fpm,
        "cli_dropin": cli,
        "cli_follows": fpm == cli,
        "php_ini_path": php::ini_path(v, Sapi::Fpm),
        "fpm_running": is_active(&format!("php{v}-fpm")).await,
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

async fn check_fpm(v: &str) -> R<()> {
    if !Path::new(&fpm_bin(v)).exists() {
        return Ok(());
    }
    let o = cmd(&fpm_bin(v)).arg("-t").timeout(60).output().await?;
    let text = format!("{}\n{}", o.stdout, o.stderr);
    if !o.ok() || php_complaint(&text).is_some() {
        return Err(format!("php-fpm{v} refused the configuration: {}", php_complaint(&text).unwrap_or_else(|| o.message())));
    }
    Ok(())
}

async fn check_cli(v: &str, ini_file: Option<&str>) -> R<()> {
    if !Path::new(&php_bin(v)).exists() {
        return Ok(());
    }
    let mut c = cmd(&php_bin(v)).env("PHP_INI_SCAN_DIR", &format!("/etc/php/{v}/cli/conf.d"));
    if let Some(f) = ini_file {
        c = c.args(["-c", f]);
    }
    let o = c.args(["-r", "exit(0);"]).timeout(30).output().await?;
    let text = format!("{}\n{}", o.stdout, o.stderr);
    if !o.ok() || php_complaint(&text).is_some() {
        return Err(format!("php{v} refused the configuration: {}", php_complaint(&text).unwrap_or_else(|| o.message())));
    }
    Ok(())
}

async fn reload_fpm(v: &str) -> R<()> {
    let unit = format!("php{v}-fpm");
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

async fn fpm_ini_set(v: &str, values: &BTreeMap<String, String>, cli_too: bool) -> R<Value> {
    require_installed(v)?;
    php::check_values(values)?;
    let _g = LOCK.lock().await;
    let content = (!values.is_empty()).then(|| php::render_dropin(values));
    let mut changes = vec![(PathBuf::from(php::dropin_path(v, Sapi::Fpm)), content.clone())];
    if cli_too && Path::new(&format!("/etc/php/{v}/cli/conf.d")).is_dir() {
        changes.push((PathBuf::from(php::dropin_path(v, Sapi::Cli)), content));
    }
    let vv = v.to_string();
    transaction(changes, || async move {
        check_fpm(&vv).await?;
        if cli_too {
            check_cli(&vv, None).await?;
        }
        Ok(())
    })
    .await?;
    reload_fpm(v).await?;
    fpm_ini(v).await
}

fn fpm_ini_raw_read(v: &str, sapi: Sapi) -> R<Value> {
    require_installed(v)?;
    let path = php::ini_path(v, sapi);
    let meta = std::fs::metadata(&path).map_err(|e| format!("{path}: {e}"))?;
    if meta.len() > 1024 * 1024 {
        return Err(format!("{path} is larger than 1 MB."));
    }
    let content = std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
    Ok(json!({ "path": path, "content": content }))
}

async fn fpm_ini_raw_write(v: &str, sapi: Sapi, content: &str) -> R<Value> {
    require_installed(v)?;
    let _g = LOCK.lock().await;
    let path = php::ini_path(v, sapi);
    if !Path::new(&path).exists() {
        return Err(format!("{path} does not exist."));
    }
    let vv = v.to_string();
    let p2 = path.clone();
    transaction(vec![(PathBuf::from(&path), Some(content.to_string()))], || async move {
        match sapi {
            Sapi::Fpm => check_fpm(&vv).await,
            Sapi::Cli => check_cli(&vv, Some(&p2)).await,
        }
    })
    .await?;
    if sapi == Sapi::Fpm {
        reload_fpm(v).await?;
    }
    Ok(json!({ "ok": true, "path": path }))
}

/// Module names in mods-available; per SAPI, whether conf.d enables them (NN-<name>.ini).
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

/// The extension list from a file tree (`root` = "/" on a server, a fixture in tests).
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

async fn fpm_extensions(v: &str) -> R<Value> {
    require_installed(v)?;
    let eff = effective(v).await.unwrap_or(Value::Null);
    let loaded: Vec<String> = eff["ext"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
    let pkgs: Vec<String> = php::EXTENSIONS.iter().map(|e| format!("php{v}-{}", e.0)).collect();
    let mut q = cmd("dpkg-query").args(["-W", "-f", "${Package}\t${db:Status-Abbrev}\t${Version}\n"]);
    let mut p = cmd("apt-cache").arg("policy");
    for x in &pkgs {
        q = q.arg(x);
        p = p.arg(x);
    }
    let installed: HashSet<String> = q.timeout(60).output().await.map(|o| crate::services::parse_dpkg(&o.stdout).into_keys().collect()).unwrap_or_default();
    let available: HashSet<String> = p
        .timeout(120)
        .output()
        .await
        .map(|o| crate::services::parse_policy(&o.stdout).into_iter().filter(|(_, (_, cand))| cand.is_some()).map(|(k, _)| k).collect())
        .unwrap_or_default();
    Ok(Value::Array(list_extensions(Path::new("/"), v, &loaded, &installed, &available)))
}

async fn fpm_extension_toggle(v: &str, name: &str, enabled: bool, cli_too: bool) -> R<Value> {
    require_installed(v)?;
    php::check_extension_name(name)?;
    if !Path::new(&format!("/etc/php/{v}/mods-available/{name}.ini")).exists() {
        return Err(format!("{name} is not installed for PHP {v} (or is built in and cannot be switched)."));
    }
    let _g = LOCK.lock().await;
    let tool = if enabled { "phpenmod" } else { "phpdismod" };
    let sapis: &[&str] = if cli_too { &["fpm", "cli"] } else { &["fpm"] };
    for s in sapis {
        cmd(tool).args(["-v", v, "-s", s, name]).timeout(60).ok().await?;
    }
    if let Err(e) = check_fpm(v).await {
        // undo: the previous state of the same SAPIs
        let undo = if enabled { "phpdismod" } else { "phpenmod" };
        for s in sapis {
            let _ = cmd(undo).args(["-v", v, "-s", s, name]).timeout(60).ok().await;
        }
        return Err(e);
    }
    reload_fpm(v).await?;
    let (_, fpm, cli) = mods(Path::new("/"), v);
    Ok(json!({
        "name": name, "installed": true, "enabled_fpm": fpm.contains(name), "enabled_cli": cli.contains(name),
        "package": php::EXTENSIONS.iter().any(|e| e.0 == name).then(|| format!("php{v}-{name}")), "bundled": false,
        "description": php::extension_description(name),
    }))
}

async fn fpm_extension_install(v: &str, name: &str, log: &Log) -> R<Value> {
    require_installed(v)?;
    if !php::EXTENSIONS.iter().any(|e| e.0 == name) {
        return Err(format!("The extension \"{name}\" is not in the panel's list."));
    }
    let _apt = crate::services::APT.lock().await;
    let _guard = crate::services::HoldServices::on(true);
    let pkg = format!("php{v}-{name}");
    crate::services::apt_pub(&["install", &pkg]).stream_ok(log).await?;
    // packages enable their modules themselves; make sure (module names can differ: mysql → mysqli, pdo_mysql)
    if Path::new(&format!("/etc/php/{v}/mods-available/{name}.ini")).exists() {
        let _ = cmd("phpenmod").args(["-v", v, name]).timeout(60).ok().await;
    }
    check_fpm(v).await?;
    reload_fpm(v).await?;
    log.line(format!("{pkg} installed and enabled; PHP-FPM {v} reloaded."));
    Ok(json!({ "installed": pkg }))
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

fn ls_require(v: &str) -> R<()> {
    php::check_lsphp_version(v)?;
    if !Path::new(&php::lsphp_bin(v)).exists() {
        return Err(format!("LSPHP {v} is not installed."));
    }
    Ok(())
}

/// The CLI of the build with its LiteSpeed configuration.
fn ls_php(v: &str, ini_file: &str) -> crate::cmd::Run {
    cmd(&php::lsphp_cli(v)).env("PHP_INI_SCAN_DIR", &php::lsphp_mods_dir(v)).args(["-c", ini_file])
}

async fn ls_effective(v: &str) -> R<Value> {
    if !Path::new(&php::lsphp_cli(v)).exists() {
        return Err(format!("LSPHP {v} has no CLI binary ({}).", php::lsphp_cli(v)));
    }
    let keys: Vec<&str> = php::KEYS.iter().map(|k| k.key).collect();
    let code = r#"$k = json_decode($argv[1], true); $o = []; foreach ($k as $x) { $g = ini_get($x); $o[$x] = $g === false ? null : $g; } echo json_encode(["ini" => $o, "ext" => array_map("strtolower", get_loaded_extensions()), "version" => PHP_VERSION]);"#;
    let out = ls_php(v, &php::lsphp_ini(v)).args(["-r", code, "--", &serde_json::to_string(&keys).unwrap_or_default()]).timeout(30).output().await?;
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
    let dropin = std::fs::read_to_string(php::lsphp_dropin(v)).map(|t| php::parse_ini(&t)).unwrap_or_default();
    Ok(json!({
        "version": v,
        "flavor": "lsphp",
        "php_version": eff["version"],
        "values": eff["ini"],
        "extensions": eff["ext"],
        "fpm_dropin": dropin,
        "cli_dropin": dropin,
        "cli_follows": true,
        "php_ini_path": php::lsphp_ini(v),
        "fpm_running": crate::engines::ols_installed(),
    }))
}

async fn ls_ini_set(v: &str, values: &BTreeMap<String, String>) -> R<Value> {
    ls_require(v)?;
    php::check_values(values)?;
    let _g = LOCK.lock().await;
    let content = (!values.is_empty()).then(|| php::render_dropin(values));
    let vv = v.to_string();
    transaction(vec![(PathBuf::from(php::lsphp_dropin(v)), content)], || async move { ls_check(&vv, &php::lsphp_ini(&vv)).await }).await?;
    crate::engines::ols_graceful().await?;
    ls_ini(v).await
}

fn ls_ini_raw_read(v: &str) -> R<Value> {
    ls_require(v)?;
    let path = php::lsphp_ini(v);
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
    let path = php::lsphp_ini(v);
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
pub fn ls_list_extensions(mods_dir: &Path, v: &str, loaded: &[String], installed_pkgs: &HashSet<String>, available_pkgs: &HashSet<String>) -> Vec<Value> {
    let mods = ls_mods(mods_dir);
    let mut out = Vec::new();
    let pkg_of = |name: &str| php::EXTENSIONS.iter().any(|e| e.0 == name).then(|| php::lsphp_package(v, name));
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
        let pkg = php::lsphp_package(v, name);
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
    let pkgs: Vec<String> = php::EXTENSIONS.iter().map(|e| php::lsphp_package(v, e.0)).collect();
    let mut q = cmd("dpkg-query").args(["-W", "-f", "${Package}\t${db:Status-Abbrev}\t${Version}\n"]);
    let mut p = cmd("apt-cache").arg("policy");
    for x in &pkgs {
        q = q.arg(x);
        p = p.arg(x);
    }
    let installed: HashSet<String> = q.timeout(60).output().await.map(|o| crate::services::parse_dpkg(&o.stdout).into_keys().collect()).unwrap_or_default();
    let available: HashSet<String> = p
        .timeout(120)
        .output()
        .await
        .map(|o| crate::services::parse_policy(&o.stdout).into_iter().filter(|(_, (_, cand))| cand.is_some()).map(|(k, _)| k).collect())
        .unwrap_or_default();
    Ok(Value::Array(ls_list_extensions(Path::new(&php::lsphp_mods_dir(v)), v, &loaded, &installed, &available)))
}

async fn ls_extension_toggle(v: &str, name: &str, enabled: bool) -> R<Value> {
    ls_require(v)?;
    php::check_extension_name(name)?;
    let dir = PathBuf::from(php::lsphp_mods_dir(v));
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
        if let Err(e) = ls_check(v, &php::lsphp_ini(v)).await {
            let _ = std::fs::rename(&to, &from);
            return Err(e);
        }
        crate::engines::ols_graceful().await?;
    }
    Ok(json!({
        "name": name, "installed": true, "enabled_fpm": enabled, "enabled_cli": enabled,
        "package": php::EXTENSIONS.iter().any(|e| e.0 == name).then(|| php::lsphp_package(v, name)), "bundled": false,
        "description": php::extension_description(name),
    }))
}

async fn ls_extension_install(v: &str, name: &str, log: &Log) -> R<Value> {
    ls_require(v)?;
    if !php::EXTENSIONS.iter().any(|e| e.0 == name) {
        return Err(format!("The extension \"{name}\" is not in the panel's list."));
    }
    let _apt = crate::services::APT.lock().await;
    let _guard = crate::services::HoldServices::on(true);
    let pkg = php::lsphp_package(v, name);
    crate::services::apt_pub(&["install", &pkg]).stream_ok(log).await?;
    ls_check(v, &php::lsphp_ini(v)).await?;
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
        let l = ls_list_extensions(&dir, "8.3", &loaded, &installed, &available);
        let get = |n: &str| l.iter().find(|e| e["name"] == n).cloned();
        assert_eq!(get("redis").unwrap()["enabled_fpm"], true);
        assert_eq!(get("redis").unwrap()["package"], "lsphp83-redis");
        assert_eq!(get("imagick").unwrap()["enabled_fpm"], false);
        assert_eq!(get("core").unwrap()["bundled"], true);
        assert_eq!(get("memcached").unwrap()["installed"], false);
        assert!(get("cockpit").is_none());
        assert_eq!(ls_module_name("10-pdo_mysql.ini"), Some(("pdo_mysql".into(), true)));
        assert_eq!(ls_module_name("x.txt"), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn complaints() {
        assert!(php_complaint("PHP Warning:  Invalid \"memory_limit\" setting in Unknown on line 0").is_some());
        assert!(php_complaint("[05-Dec-2026] NOTICE: configuration file /etc/php/8.3/fpm/php-fpm.conf test is successful").is_none());
    }
}
