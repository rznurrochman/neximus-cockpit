//! PHP settings shared by the API and the agent: the curated php.ini keys of the GUI form (type, group, help),
//! strict value validation, the `99-cockpit.ini` drop-in format, and the extension whitelist.
use crate::validate::{self, V};
use std::collections::BTreeMap;

/// PHP versions the panel offers (ondrej/sury packages). Listed = installable; the default stays a setting.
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
    if !PHP_VERSIONS.contains(&v) {
        return Err(format!("PHP {v} is not offered (versions: {}).", PHP_VERSIONS.join(", ")));
    }
    Ok(())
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

    #[test]
    fn site_custom() {
        let mut m = BTreeMap::new();
        m.insert("max_input_time".to_string(), "120".to_string());
        assert!(check_site_custom(&m).is_ok());
        m.insert("disable_functions".to_string(), "".to_string());
        assert!(check_site_custom(&m).is_err());
    }
}
