//! PHP settings shared by the API and the agent: the curated php.ini keys of the GUI form (type, group, help),
//! strict value validation, the `99-cockpit.ini` drop-in format, and the extension whitelist.
use crate::validate::{self, V};
use std::collections::BTreeMap;

/// PHP versions the panel offers (ondrej/sury packages; RHEL: narrowed to what Remi builds, Arch: the slots, see
/// `platform::PhpLayout::offered_versions`). Listed = installable; the default stays a setting.
pub const PHP_VERSIONS: &[&str] = &["7.4", "8.0", "8.1", "8.2", "8.3", "8.4", "8.5"];

/// LSPHP versions (LiteSpeed's PHP builds for OpenLiteSpeed sites, from the LiteSpeed repository).
pub const LSPHP_VERSIONS: &[&str] = &["8.1", "8.2", "8.3", "8.4", "8.5"];

/// Which PHP build the settings page works on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Flavor {
    /// /etc/php/<v> (PHP-FPM + CLI, ondrej/sury)
    #[default]
    Fpm,
    /// /usr/local/lsws/lsphp<XY> (OpenLiteSpeed)
    Lsphp,
}

impl Flavor {
    pub fn as_str(&self) -> &'static str {
        match self {
            Flavor::Fpm => "fpm",
            Flavor::Lsphp => "lsphp",
        }
    }
}

/// "8.3" → "83" (lsphp83)
pub fn lsphp_tag(version: &str) -> String {
    version.replace('.', "")
}

pub fn lsphp_dir(version: &str) -> String {
    format!("/usr/local/lsws/lsphp{}", lsphp_tag(version))
}

/// The LSAPI binary OpenLiteSpeed starts for a site.
pub fn lsphp_bin(version: &str) -> String {
    format!("{}/bin/lsphp", lsphp_dir(version))
}

/// The CLI binary of the same build (used to read effective values and to validate the configuration).
pub fn lsphp_cli(version: &str) -> String {
    format!("{}/bin/php", lsphp_dir(version))
}

pub fn lsphp_ini(version: &str) -> String {
    format!("{}/etc/php/{version}/litespeed/php.ini", lsphp_dir(version))
}

/// The scan dir of LiteSpeed's Debian builds: every *.ini here is loaded (modules and the panel's drop-in).
pub fn lsphp_mods_dir(version: &str) -> String {
    format!("{}/etc/php/{version}/mods-available", lsphp_dir(version))
}

pub fn lsphp_dropin(version: &str) -> String {
    format!("{}/{DROPIN}", lsphp_mods_dir(version))
}

/// Package of an extension: lsphp83-redis
pub fn lsphp_package(version: &str, ext: &str) -> String {
    format!("lsphp{}-{ext}", lsphp_tag(version))
}

/// Suffix of a module ini switched off by the panel (LSPHP has no phpenmod/phpdismod).
pub const LSPHP_DISABLED_SUFFIX: &str = ".ini.cockpit-disabled";

pub fn check_lsphp_version(v: &str) -> V {
    validate::php_version(v)?;
    if !LSPHP_VERSIONS.contains(&v) {
        return Err(format!("LSPHP {v} is not offered (versions: {}).", LSPHP_VERSIONS.join(", ")));
    }
    Ok(())
}

/// Version check for a flavor.
pub fn check_flavor_version(flavor: Flavor, v: &str) -> V {
    match flavor {
        Flavor::Fpm => check_version(v),
        Flavor::Lsphp => check_lsphp_version(v),
    }
}

/// Drop-in written by the panel next to the distro's php.ini (survives package upgrades).
pub const DROPIN: &str = "99-cockpit.ini";

/// Debian (sury) paths. Other layouts: `platform::host_php().resolve(v)` → `PhpBuild::{dropin, ini}`.
pub fn dropin_path(version: &str, sapi: Sapi) -> String {
    format!("/etc/php/{version}/{}/conf.d/{DROPIN}", sapi.as_str())
}

pub fn ini_path(version: &str, sapi: Sapi) -> String {
    format!("/etc/php/{version}/{}/php.ini", sapi.as_str())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Sapi {
    Fpm,
    Cli,
}

impl Sapi {
    pub fn as_str(&self) -> &'static str {
        match self {
            Sapi::Fpm => "fpm",
            Sapi::Cli => "cli",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// 256M, 1G, 512K, 1048576, -1
    Size,
    Int,
    /// On/Off
    Bool,
    Str,
    Select(&'static [&'static str]),
}

impl Kind {
    pub fn name(&self) -> &'static str {
        match self {
            Kind::Size => "size",
            Kind::Int => "int",
            Kind::Bool => "bool",
            Kind::Str => "string",
            Kind::Select(_) => "select",
        }
    }
}

pub struct Key {
    pub key: &'static str,
    pub kind: Kind,
    pub group: &'static str,
    pub description: &'static str,
    /// may also be set per site (php_admin_value in its pool); security keys and those the site form owns are excluded
    pub per_site: bool,
}

const ERROR_REPORTING: &[&str] = &[
    "E_ALL",
    "E_ALL & ~E_DEPRECATED & ~E_STRICT",
    "E_ALL & ~E_NOTICE & ~E_DEPRECATED & ~E_STRICT",
    "E_ALL & ~E_NOTICE",
    "E_ERROR | E_WARNING | E_PARSE",
    "0",
];
const SAMESITE: &[&str] = &["", "Lax", "Strict", "None"];
const JIT: &[&str] = &["off", "disable", "tracing", "function", "1255", "1205"];

pub const KEYS: &[Key] = &[
    Key { key: "memory_limit", kind: Kind::Size, group: "resources", description: "Maximum memory one script may use (-1 = unlimited).", per_site: false },
    Key { key: "max_execution_time", kind: Kind::Int, group: "resources", description: "Seconds a script may run (0 = unlimited).", per_site: false },
    Key { key: "max_input_time", kind: Kind::Int, group: "resources", description: "Seconds a script may spend reading request data (-1 = max_execution_time).", per_site: true },
    Key { key: "max_input_vars", kind: Kind::Int, group: "resources", description: "Maximum number of input variables per request (big forms, WooCommerce).", per_site: false },
    Key { key: "default_socket_timeout", kind: Kind::Int, group: "resources", description: "Seconds before socket streams time out.", per_site: true },
    Key { key: "realpath_cache_size", kind: Kind::Size, group: "resources", description: "Cache of resolved file paths (larger helps big frameworks).", per_site: true },
    Key { key: "upload_max_filesize", kind: Kind::Size, group: "uploads", description: "Largest single uploaded file.", per_site: false },
    Key { key: "post_max_size", kind: Kind::Size, group: "uploads", description: "Largest request body (must be ≥ upload_max_filesize).", per_site: false },
    Key { key: "max_file_uploads", kind: Kind::Int, group: "uploads", description: "Files per request.", per_site: true },
    Key { key: "display_errors", kind: Kind::Bool, group: "errors", description: "Show errors in pages (keep Off in production).", per_site: false },
    Key { key: "display_startup_errors", kind: Kind::Bool, group: "errors", description: "Show errors raised while PHP starts.", per_site: true },
    Key { key: "log_errors", kind: Kind::Bool, group: "errors", description: "Write errors to the error log.", per_site: false },
    Key { key: "error_reporting", kind: Kind::Select(ERROR_REPORTING), group: "errors", description: "Which errors are reported.", per_site: true },
    Key { key: "date.timezone", kind: Kind::Str, group: "misc", description: "Default time zone, e.g. Asia/Jakarta.", per_site: false },
    Key { key: "short_open_tag", kind: Kind::Bool, group: "misc", description: "Allow <? as an opening tag (old code).", per_site: true },
    Key { key: "allow_url_fopen", kind: Kind::Bool, group: "security", description: "Let file functions open URLs.", per_site: true },
    Key { key: "expose_php", kind: Kind::Bool, group: "security", description: "Send the X-Powered-By: PHP header.", per_site: true },
    Key { key: "disable_functions", kind: Kind::Str, group: "security", description: "Comma-separated functions scripts may not call.", per_site: false },
    Key { key: "session.gc_maxlifetime", kind: Kind::Int, group: "session", description: "Seconds before session data may be cleaned up.", per_site: true },
    Key { key: "session.cookie_secure", kind: Kind::Bool, group: "session", description: "Send the session cookie over HTTPS only.", per_site: true },
    Key { key: "session.cookie_httponly", kind: Kind::Bool, group: "session", description: "Hide the session cookie from JavaScript.", per_site: true },
    Key { key: "session.cookie_samesite", kind: Kind::Select(SAMESITE), group: "session", description: "SameSite attribute of the session cookie.", per_site: true },
    Key { key: "opcache.enable", kind: Kind::Bool, group: "opcache", description: "Compiled-code cache (faster PHP).", per_site: false },
    Key { key: "opcache.memory_consumption", kind: Kind::Int, group: "opcache", description: "OPcache memory in MB.", per_site: false },
    Key { key: "opcache.max_accelerated_files", kind: Kind::Int, group: "opcache", description: "How many scripts OPcache keeps.", per_site: false },
    Key { key: "opcache.validate_timestamps", kind: Kind::Bool, group: "opcache", description: "Check files for changes (Off = fastest, needs a reload after deploys).", per_site: true },
    Key { key: "opcache.revalidate_freq", kind: Kind::Int, group: "opcache", description: "Seconds between file change checks.", per_site: true },
    Key { key: "opcache.jit", kind: Kind::Select(JIT), group: "opcache", description: "JIT mode (PHP 8+).", per_site: false },
];

pub fn key(name: &str) -> Option<&'static Key> {
    KEYS.iter().find(|k| k.key == name)
}

fn is_size(v: &str) -> bool {
    if v == "-1" {
        return true;
    }
    let (num, unit) = match v.char_indices().last() {
        Some((i, c)) if c.is_ascii_alphabetic() => (&v[..i], Some(c.to_ascii_uppercase())),
        _ => (v, None),
    };
    !num.is_empty() && num.len() <= 12 && num.chars().all(|c| c.is_ascii_digit()) && unit.is_none_or(|u| matches!(u, 'K' | 'M' | 'G'))
}

/// IANA zone name: Area/Location (letters, digits, + - _ /), no "..".
fn is_timezone(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 64
        && !v.contains("..")
        && !v.starts_with('/')
        && v.chars().all(|c| c.is_ascii_alphanumeric() || "/_+-".contains(c))
        && (v == "UTC" || v.contains('/'))
}

/// Strict check of one curated key and value.
pub fn check_value(name: &str, value: &str) -> V {
    let Some(k) = key(name) else { return Err(format!("\"{name}\" is not an editable PHP setting.")) };
    let bad = |what: &str| Err(format!("{name}: {what}."));
    if value.len() > 1024 || value.chars().any(|c| c.is_control() || c == ';' || c == '"' || c == '\'' || c == '=' || c == '[' || c == ']') {
        return bad("no quotes, semicolons, = or brackets");
    }
    match k.kind {
        Kind::Size => {
            if !is_size(value) {
                return bad("a size like 256M, 1G, 512K or -1");
            }
        }
        Kind::Int => {
            if value.parse::<i64>().is_err() || value.len() > 12 {
                return bad("a whole number");
            }
        }
        Kind::Bool => {
            if !matches!(value, "On" | "Off") {
                return bad("On or Off");
            }
        }
        Kind::Select(opts) => {
            if !opts.contains(&value) {
                return bad(&format!("one of {}", opts.iter().map(|o| if o.is_empty() { "(empty)" } else { o }).collect::<Vec<_>>().join(", ")));
            }
        }
        Kind::Str => {
            if name == "date.timezone" {
                if !is_timezone(value) {
                    return bad("a time zone like Asia/Jakarta");
                }
            } else if name == "disable_functions" && !value.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ',' || c == ' ') {
                return bad("function names separated by commas");
            }
        }
    }
    Ok(())
}

pub fn check_values(values: &BTreeMap<String, String>) -> V {
    for (k, v) in values {
        check_value(k, v)?;
    }
    Ok(())
}

/// The drop-in text: one `key = value` line per setting, quoted where PHP needs it.
pub fn render_dropin(values: &BTreeMap<String, String>) -> String {
    let mut out = String::from("; Managed by Neximus Cockpit (PHP settings). Changes made here are overwritten.\n");
    for (k, v) in values {
        let needs_quotes = v.is_empty() || v.contains(' ') || v.contains('|') || v.contains('&') || v.contains('~') || v.contains(',');
        if needs_quotes {
            out.push_str(&format!("{k} = \"{v}\"\n"));
        } else {
            out.push_str(&format!("{k} = {v}\n"));
        }
    }
    out
}

/// key = value pairs of an ini file (comments, sections and quotes stripped). Used for the panel's drop-in.
pub fn parse_ini(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with(';') || l.starts_with('#') || l.starts_with('[') {
            continue;
        }
        if let Some((k, v)) = l.split_once('=') {
            let v = v.trim();
            let v = v.strip_prefix('"').and_then(|x| x.strip_suffix('"')).unwrap_or(v);
            out.insert(k.trim().to_string(), v.to_string());
        }
    }
    out
}

/// Per-site extra settings (`PhpSettings.custom`): curated keys marked per_site only.
pub fn check_site_custom(custom: &BTreeMap<String, String>) -> V {
    if custom.len() > 40 {
        return Err("Too many PHP settings for one site.".into());
    }
    for (k, v) in custom {
        match key(k) {
            Some(def) if def.per_site => check_value(k, v)?,
            Some(_) => return Err(format!("{k} is set by the site form or only globally (PHP settings page).")),
            None => return Err(format!("\"{k}\" is not an editable PHP setting.")),
        }
    }
    Ok(())
}

/// Extensions the panel offers to install: (name, description). Package = php<version>-<name>.
pub const EXTENSIONS: &[(&str, &str)] = &[
    ("redis", "Redis client (sessions, cache)"),
    ("imagick", "ImageMagick images"),
    ("mongodb", "MongoDB driver"),
    ("ldap", "LDAP directory access"),
    ("xdebug", "Debugger and profiler (development only)"),
    ("swoole", "Asynchronous server framework"),
    ("memcached", "Memcached client"),
    ("apcu", "In-memory user cache"),
    ("igbinary", "Compact serializer"),
    ("msgpack", "MessagePack serializer"),
    ("yaml", "YAML parser"),
    ("gmp", "Arbitrary precision math (GMP)"),
    ("imap", "IMAP mail"),
    ("soap", "SOAP web services"),
    ("intl", "Internationalization (ICU)"),
    ("bcmath", "Arbitrary precision math"),
    ("gd", "GD images"),
    ("zip", "ZIP archives"),
    ("mbstring", "Multibyte strings"),
    ("xml", "DOM, SimpleXML, XMLReader/Writer"),
    ("curl", "HTTP client"),
    ("mysql", "MySQL/MariaDB (mysqli, PDO)"),
    ("pgsql", "PostgreSQL (pgsql, PDO)"),
    ("sqlite3", "SQLite (sqlite3, PDO)"),
    ("opcache", "Compiled-code cache"),
    ("readline", "Interactive shell input"),
    ("tidy", "HTML Tidy"),
    ("xsl", "XSLT"),
    ("bz2", "bzip2 compression"),
    ("ssh2", "SSH2 client"),
    ("uuid", "UUID generation"),
    ("amqp", "RabbitMQ (AMQP)"),
    ("maxminddb", "MaxMind GeoIP2 databases"),
    ("mailparse", "Email parsing"),
    ("ds", "Data structures"),
    ("http", "pecl/http"),
    ("raphf", "Persistent handle API (needed by http)"),
    ("grpc", "gRPC client"),
    ("protobuf", "Protocol Buffers"),
];

pub fn extension_description(name: &str) -> &'static str {
    EXTENSIONS.iter().find(|e| e.0 == name).map(|e| e.1).unwrap_or("")
}

/// A module name as found in mods-available (toggle) or the whitelist (install).
pub fn check_extension_name(name: &str) -> V {
    if name.is_empty() || name.len() > 32 || !name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_') {
        return Err(format!("\"{name}\" is not an extension name."));
    }
    Ok(())
}

pub fn check_version(v: &str) -> V {
    validate::php_version(v)?;
    if PHP_VERSIONS.contains(&v) {
        return Ok(());
    }
    // RHEL / Arch: a build the host has installed or its repositories offer (Arch moves on: php 8.6, ...)
    let host = crate::platform::host_php();
    if host.kind != crate::platform::PhpKind::Sury && host.offered_versions().iter().any(|x| x == v) {
        return Ok(());
    }
    Err(format!("PHP {v} is not offered (versions: {}).", PHP_VERSIONS.join(", ")))
}

// ------------------------------------------------------------------ extension lines (Remi php.d, Arch php.ini / conf.d)

/// Prefix of the ini file the panel writes for an Arch module that no file declares (conf.d/cockpit-ext-<name>.ini).
pub const EXT_FILE_PREFIX: &str = "cockpit-ext-";

/// Modules loaded with `zend_extension=` instead of `extension=`.
pub fn is_zend_module(name: &str) -> bool {
    matches!(name, "opcache" | "xdebug")
}

/// The modules behind a whitelisted extension (the package name differs from the module name).
pub fn extension_modules(name: &str) -> Vec<&str> {
    match name {
        "mysql" => vec!["mysqli", "pdo_mysql"],
        "pgsql" => vec!["pgsql", "pdo_pgsql"],
        "sqlite3" => vec!["sqlite3", "pdo_sqlite"],
        "xml" => vec!["dom", "simplexml", "xml", "xmlreader", "xmlwriter"],
        other => vec![other],
    }
}

/// Modules that must be loaded before another one (Arch php-redis / php-memcached depend on php-igbinary and fail
/// with "undefined symbol: igbinary_serialize" without it; Remi's builds also load igbinary and msgpack first).
/// Only those that are installed get enabled.
pub fn module_deps(name: &str) -> &'static [&'static str] {
    match name {
        "redis" | "memcached" => &["igbinary", "msgpack"],
        "pdo_mysql" | "mysqli" => &["mysqlnd"],
        "pdo_sqlite" | "pdo_pgsql" => &["pdo"],
        _ => &[],
    }
}

/// One `extension=` / `zend_extension=` line of an ini file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtDecl {
    /// module name: "redis" for `extension = redis.so`, `extension=/opt/x/redis.so`, `extension="redis"`
    pub name: String,
    pub enabled: bool,
    pub zend: bool,
}

/// Parses one line. A commented line counts only when `;` is directly followed by the key (`;extension=intl` is a
/// switched-off module; `;   extension=modulename` is php.ini's documentation and is never touched).
pub fn parse_ext_decl(line: &str) -> Option<ExtDecl> {
    let l = line.trim();
    let (enabled, rest) = match l.strip_prefix(';') {
        Some(r) => (false, r),
        None => (true, l),
    };
    let (key, value) = rest.split_once('=')?;
    let zend = match key.trim_end() {
        "extension" => false,
        "zend_extension" => true,
        _ => return None,
    };
    if !enabled && key.starts_with(char::is_whitespace) {
        return None;
    }
    let value = value.split(';').next().unwrap_or("").trim().trim_matches('"').trim_matches('\'');
    let file = value.rsplit('/').next().unwrap_or(value);
    let name = file.strip_suffix(".so").unwrap_or(file).to_ascii_lowercase();
    if name.is_empty() || name.len() > 32 || !name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_') {
        return None;
    }
    Some(ExtDecl { name, enabled, zend })
}

/// Every declaration of an ini text: (line index, declaration).
pub fn ext_decls(text: &str) -> Vec<(usize, ExtDecl)> {
    text.lines().enumerate().filter_map(|(i, l)| parse_ext_decl(l).map(|d| (i, d))).collect()
}

/// Switches a module in one ini text: `enable` uncomments its first commented line (when none is active), `!enable`
/// comments every active line. None: nothing to change in this text.
pub fn set_ext_in_text(text: &str, name: &str, enable: bool) -> Option<String> {
    let decls: Vec<(usize, ExtDecl)> = ext_decls(text).into_iter().filter(|(_, d)| d.name == name).collect();
    let targets: Vec<usize> = if enable {
        if decls.iter().any(|(_, d)| d.enabled) {
            return None;
        }
        decls.iter().find(|(_, d)| !d.enabled).map(|(i, _)| *i).into_iter().collect()
    } else {
        decls.iter().filter(|(_, d)| d.enabled).map(|(i, _)| *i).collect()
    };
    if targets.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(text.len() + 4);
    for (i, line) in text.split_inclusive('\n').enumerate() {
        if targets.contains(&i) {
            let indent = &line[..line.len() - line.trim_start().len()];
            let body = line.trim_start();
            if enable {
                out.push_str(indent);
                out.push_str(body.strip_prefix(';').unwrap_or(body));
            } else {
                out.push_str(indent);
                out.push(';');
                out.push_str(body);
            }
        } else {
            out.push_str(line);
        }
    }
    Some(out)
}

/// The panel's file for a module no package declares (Arch).
pub fn render_ext_file(name: &str) -> String {
    let key = if is_zend_module(name) { "zend_extension" } else { "extension" };
    format!("; Managed by Neximus Cockpit (PHP extensions).\n{key}={name}\n")
}

// ------------------------------------------------------------------ versions from tools

/// "PHP 8.3.37 (cli) (built: ...)" (`php -v`) → "8.3"
pub fn parse_php_v(text: &str) -> Option<String> {
    text.lines().filter(|l| l.starts_with("PHP ")).find_map(|l| l.split_whitespace().nth(1).and_then(x_y))
}

/// "8.5.13-1" / "8.3.37" / "8.6.0~rc7" → "8.5"
pub fn x_y(version: &str) -> Option<String> {
    let mut it = version.split(['.', '-', '~']);
    let (a, b) = (it.next()?, it.next()?);
    let v = format!("{a}.{b}");
    validate::php_version(&v).ok().map(|_| v)
}

/// `dnf repoquery --qf '%{name}\n' 'php*-php-fpm'` → the x.y of every Remi build ("php83-php-fpm" → "8.3").
pub fn parse_remi_fpm_names(text: &str) -> Vec<String> {
    let mut v: Vec<String> = text
        .lines()
        .filter_map(|l| l.split_whitespace().next())
        .filter_map(|n| n.strip_prefix("php").and_then(|r| r.strip_suffix("-php-fpm")))
        .filter_map(crate::platform::php_version_of_tag)
        .collect();
    v.sort();
    v.dedup();
    v
}

/// `pacman -Si php php-legacy` → [("current", "8.5"), ("legacy", "8.3")] (packages the repositories offer).
pub fn parse_pacman_slots(text: &str) -> Vec<crate::platform::PhpSlot> {
    let mut out = Vec::new();
    let mut name = String::new();
    for l in text.lines() {
        let Some((k, v)) = l.split_once(':') else { continue };
        match k.trim() {
            "Name" => name = v.trim().to_string(),
            "Version" => {
                let id = match name.as_str() {
                    "php" => "current",
                    "php-legacy" => "legacy",
                    _ => continue,
                };
                // epoch "1:8.5.13-1"
                let ver = v.trim();
                let ver = ver.split_once(':').map(|(_, r)| r).unwrap_or(ver);
                if let Some(xy) = x_y(ver) {
                    out.push(crate::platform::PhpSlot { id: id.into(), version: xy });
                }
            }
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values() {
        assert!(check_value("memory_limit", "256M").is_ok());
        assert!(check_value("memory_limit", "-1").is_ok());
        assert!(check_value("memory_limit", "1g").is_ok());
        assert!(check_value("memory_limit", "256MB").is_err());
        assert!(check_value("memory_limit", "abc").is_err());
        assert!(check_value("max_execution_time", "300").is_ok());
        assert!(check_value("max_execution_time", "3e2").is_err());
        assert!(check_value("display_errors", "On").is_ok());
        assert!(check_value("display_errors", "yes").is_err());
        assert!(check_value("error_reporting", "E_ALL & ~E_DEPRECATED & ~E_STRICT").is_ok());
        assert!(check_value("error_reporting", "E_ALL; extension=evil.so").is_err());
        assert!(check_value("date.timezone", "Asia/Jakarta").is_ok());
        assert!(check_value("date.timezone", "../../etc/passwd").is_err());
        assert!(check_value("disable_functions", "exec,system, passthru").is_ok());
        assert!(check_value("disable_functions", "exec\nextension=x").is_err());
        assert!(check_value("auto_prepend_file", "/tmp/x.php").is_err());
        assert!(check_value("session.cookie_samesite", "Lax").is_ok());
    }

    #[test]
    fn dropin_roundtrip() {
        let mut m = BTreeMap::new();
        m.insert("memory_limit".to_string(), "512M".to_string());
        m.insert("error_reporting".to_string(), "E_ALL & ~E_NOTICE".to_string());
        m.insert("disable_functions".to_string(), "exec,system".to_string());
        let text = render_dropin(&m);
        assert!(text.contains("memory_limit = 512M\n"));
        assert!(text.contains("error_reporting = \"E_ALL & ~E_NOTICE\"\n"));
        assert_eq!(parse_ini(&text), m);
    }

    #[test]
    fn versions_and_lsphp_paths() {
        assert!(PHP_VERSIONS.contains(&"8.5"));
        assert!(check_version("8.5").is_ok());
        assert!(check_lsphp_version("8.5").is_ok());
        assert!(check_lsphp_version("7.4").is_err());
        assert!(check_flavor_version(Flavor::Fpm, "7.4").is_ok());
        assert!(check_flavor_version(Flavor::Lsphp, "8.0").is_err());
        assert_eq!(lsphp_bin("8.3"), "/usr/local/lsws/lsphp83/bin/lsphp");
        assert_eq!(lsphp_cli("8.5"), "/usr/local/lsws/lsphp85/bin/php");
        assert_eq!(lsphp_ini("8.3"), "/usr/local/lsws/lsphp83/etc/php/8.3/litespeed/php.ini");
        assert_eq!(lsphp_dropin("8.2"), "/usr/local/lsws/lsphp82/etc/php/8.2/mods-available/99-cockpit.ini");
        assert_eq!(lsphp_package("8.4", "redis"), "lsphp84-redis");
    }

    /// Excerpt of archlinux's /etc/php/php.ini (php 8.5.13-1, Dec 2026): documentation lines and the module block.
    const ARCH_PHP_INI: &str = "; If you wish to have an extension loaded automatically, use the following\n; syntax:\n;\n;   extension=modulename\n;\n;   extension=mysqli\n;\n;   extension=/path/to/extension/mysqli.so\n;\nextension_dir = \"/usr/lib/php/modules/\"\n;extension_dir = \"ext\"\n;extension=bcmath\n;extension=bz2\nextension=curl\n;extension=gd\n;extension=intl\n;extension=mysqli\n;extension=pdo_mysql\n;extension=sodium\nextension=zip\n;sqlite3.extension_dir =\n";
    /// archlinux php-redis 6.3.0-2 /etc/php/conf.d/redis.ini and php-igbinary's igbinary.ini
    const ARCH_REDIS_INI: &str = "; this extension requires igbinary to be activated as well\n;extension=redis\n";
    const ARCH_IGBINARY_INI: &str = "[igbinary]\n;extension=igbinary.so\n\n; Enable or disable compacting of duplicate strings\n; The default is On.\n;igbinary.compact_strings=On\n";
    /// Remi php83-php-pecl-redis6 50-redis.ini (head) and php83-php-opcache 10-opcache.ini (head), Rocky 9
    const REMI_REDIS_INI: &str = "; Enable redis extension module\nextension = redis.so\n\n; phpredis can be used to store PHP sessions. \n;session.save_handler = redis\n";
    const REMI_OPCACHE_INI: &str = "; Enable Zend OPcache extension module\nzend_extension=opcache\n\n; Determines if Zend OPCache is enabled\nopcache.enable=1\n";

    #[test]
    fn extension_lines() {
        let d = ext_decls(ARCH_PHP_INI);
        let names: Vec<(&str, bool)> = d.iter().map(|(_, x)| (x.name.as_str(), x.enabled)).collect();
        assert_eq!(names, [("bcmath", false), ("bz2", false), ("curl", true), ("gd", false), ("intl", false), ("mysqli", false), ("pdo_mysql", false), ("sodium", false), ("zip", true)]);
        // documentation lines and extension_dir are never declarations
        assert!(parse_ext_decl(";   extension=mysqli").is_none());
        assert!(parse_ext_decl("extension_dir = \"/usr/lib/php/modules/\"").is_none());
        assert_eq!(parse_ext_decl("extension = redis.so"), Some(ExtDecl { name: "redis".into(), enabled: true, zend: false }));
        assert_eq!(parse_ext_decl("zend_extension=/opt/remi/php83/root/usr/lib64/php/modules/opcache.so"), Some(ExtDecl { name: "opcache".into(), enabled: true, zend: true }));
        assert_eq!(parse_ext_decl(";extension=\"igbinary.so\" ; note").unwrap().name, "igbinary");

        // Arch: enabling intl uncomments php.ini's line, nothing else changes
        let on = set_ext_in_text(ARCH_PHP_INI, "intl", true).unwrap();
        assert!(on.contains("\nextension=intl\n") && on.contains("\n;extension=gd\n") && on.contains(";   extension=mysqli\n"));
        assert_eq!(on.len() + 1, ARCH_PHP_INI.len());
        assert_eq!(set_ext_in_text(&on, "intl", true), None, "already on");
        assert_eq!(set_ext_in_text(&on, "intl", false).unwrap(), ARCH_PHP_INI, "round trip");
        assert_eq!(set_ext_in_text(ARCH_PHP_INI, "curl", true), None);
        assert!(set_ext_in_text(ARCH_PHP_INI, "zip", false).unwrap().contains("\n;extension=zip\n"));
        assert_eq!(set_ext_in_text(ARCH_PHP_INI, "redis", true), None, "not declared here");
        assert_eq!(set_ext_in_text(ARCH_REDIS_INI, "redis", true).unwrap(), "; this extension requires igbinary to be activated as well\nextension=redis\n");
        assert!(set_ext_in_text(ARCH_IGBINARY_INI, "igbinary", true).unwrap().contains("\nextension=igbinary.so\n"));
        // Remi: packages enable their module; disabling comments the line (rpm keeps the edited %config file)
        let off = set_ext_in_text(REMI_REDIS_INI, "redis", false).unwrap();
        assert!(off.contains("\n;extension = redis.so\n"));
        assert_eq!(set_ext_in_text(&off, "redis", true).unwrap(), REMI_REDIS_INI);
        assert!(set_ext_in_text(REMI_OPCACHE_INI, "opcache", false).unwrap().contains("\n;zend_extension=opcache\n"));
        assert_eq!(render_ext_file("opcache"), "; Managed by Neximus Cockpit (PHP extensions).\nzend_extension=opcache\n");
        assert!(render_ext_file("apcu").ends_with("\nextension=apcu\n"));
        assert_eq!(extension_modules("mysql"), ["mysqli", "pdo_mysql"]);
        assert_eq!(extension_modules("redis"), ["redis"]);
        assert!(module_deps("redis").contains(&"igbinary"));
    }

    #[test]
    fn versions_from_tools() {
        // php -v of Remi php83 (Rocky 9) and Arch php / php-legacy
        assert_eq!(parse_php_v("PHP 8.3.37 (cli) (built: Nov 17 2026 15:30:14) (NTS gcc x86_64)\nCopyright (c) The PHP Group\n").as_deref(), Some("8.3"));
        assert_eq!(parse_php_v("PHP Warning:  PHP Startup: Unable to load dynamic library 'redis'\nPHP 8.5.13 (cli) (built: Nov 19 2026 14:21:43) (NTS)\n").as_deref(), Some("8.5"));
        assert_eq!(parse_php_v("bash: php: not found"), None);
        assert_eq!(x_y("8.6.0~rc7-1.el9.remi").as_deref(), Some("8.6"));
        assert_eq!(x_y("garbage"), None);
        // dnf -q repoquery --qf '%{name}\n' 'php*-php-fpm' on Rocky 8 (also lists 5.6-7.3, which the panel does not offer)
        // (dnf 4 prints a blank line after every name)
        let remi = "php56-php-fpm\n\nphp74-php-fpm\n\nphp74-php-fpm\n\nphp83-php-fpm\n\nphp86-php-fpm\n\nphp83-php-fpm-debuginfo\n\n";
        assert_eq!(parse_remi_fpm_names(remi), ["5.6", "7.4", "8.3", "8.6"]);
        // pacman -Si php php-legacy php-redis php-nope (archlinux, Dec 2026; error line on stderr in reality)
        let si = "error: package 'php-nope' was not found\nRepository      : extra\nName            : php\nVersion         : 8.5.13-1\nDescription     : A general-purpose scripting language\n\nRepository      : extra\nName            : php-legacy\nVersion         : 8.3.37-1\n\nName            : php-redis\nVersion         : 6.3.0-2\n";
        let s = parse_pacman_slots(si);
        assert_eq!(s, [crate::platform::PhpSlot { id: "current".into(), version: "8.5".into() }, crate::platform::PhpSlot { id: "legacy".into(), version: "8.3".into() }]);
        // Debian keeps the static list (the generic Debian host in tests)
        assert!(check_version("8.6").is_err());
        assert!(check_version("8.3").is_ok());
    }

    #[test]
    fn site_custom() {
        let mut m = BTreeMap::new();
        m.insert("max_input_time".to_string(), "120".to_string());
        assert!(check_site_custom(&m).is_ok());
        m.insert("disable_functions".to_string(), "".to_string());
        assert!(check_site_custom(&m).is_err());
    }
}
