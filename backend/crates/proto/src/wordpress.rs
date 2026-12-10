//! Phase 12 F8/F10: staging clones and the WordPress toolkit — the parts the API and the agent share: extra nginx
//! rules of a site (`SiteHardening`), the fixed list of WP-CLI commands (`WpAction`, never free text), config file
//! rewriting for clones (wp-config.php, Laravel .env), push excludes, and the one-click login mu-plugin.
use crate::validate::V;
use serde::{Deserialize, Serialize};

/// Extra nginx rules of a website: `noindex` for staging copies, WordPress hardening.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SiteHardening {
    /// `X-Robots-Tag: noindex, nofollow` and a robots.txt that disallows everything
    pub noindex: bool,
    /// 403 for /xmlrpc.php (the WordPress preset always does it)
    pub block_xmlrpc: bool,
    /// no PHP under uploads/ or files/ (the WordPress preset always does it)
    pub deny_uploads_php: bool,
    /// 404 for wp-config.php, readme.html, license.txt, the installer, debug.log
    pub deny_sensitive: bool,
}

/// Files `deny_sensitive` hides.
pub const SENSITIVE_RE: &str =
    "^/(?:wp-config\\.php|wp-config-sample\\.php|readme\\.html|license\\.txt|wp-admin/install\\.php|wp-admin/setup-config\\.php|wp-content/debug\\.log)$";

impl SiteHardening {
    pub fn is_off(&self) -> bool {
        *self == SiteHardening::default()
    }

    /// Lines for the site's server block, before any PHP or proxy location (regex locations match in order).
    /// `wp_preset`: the WordPress preset already renders the xmlrpc and uploads rules.
    pub fn nginx_lines(&self, wp_preset: bool) -> Vec<String> {
        let mut out = Vec::new();
        if self.noindex {
            out.push("add_header X-Robots-Tag \"noindex, nofollow\" always;".into());
            out.push("location = /robots.txt { default_type text/plain; return 200 \"User-agent: *\\nDisallow: /\\n\"; }".into());
        }
        if self.deny_sensitive {
            out.push(format!("location ~* {SENSITIVE_RE} {{ return 404; }}"));
        }
        if !wp_preset {
            if self.deny_uploads_php {
                out.push("location ~* /(?:uploads|files)/.*\\.php$ { deny all; }".into());
            }
            if self.block_xmlrpc {
                out.push("location = /xmlrpc.php { deny all; }".into());
            }
        }
        out
    }
}

/// The site a WP-CLI command runs in: files under /var/www/users/<owner>/sites/<name>/<web_root>, PHP CLI of `php_version`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WpSite {
    pub owner: String,
    pub name: String,
    #[serde(default)]
    pub web_root: String,
    #[serde(default)]
    pub php_version: Option<String>,
}

impl WpSite {
    pub fn check(&self) -> V {
        crate::validate::owner(&self.owner)?;
        crate::validate::slug(&self.name)?;
        if !self.web_root.is_empty() {
            crate::validate::rel_path(&self.web_root)?;
        }
        if let Some(v) = &self.php_version {
            crate::validate::php_version(v)?;
        }
        Ok(())
    }
}

/// An absolute http(s) URL without spaces or quotes (APP_URL, search-replace targets built by the API).
pub fn site_url(s: &str) -> V {
    let rest = s.strip_prefix("https://").or_else(|| s.strip_prefix("http://")).ok_or_else(|| format!("\"{s}\" is not an http(s) URL."))?;
    let host = rest.split(['/', ':']).next().unwrap_or("");
    if s.len() > 300 || host.is_empty() || crate::validate::domain(host).is_err() || s.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '"' | '\'' | '\\' | '<' | '>' | '`')) {
        return Err(format!("\"{s}\" is not an http(s) URL."));
    }
    Ok(())
}

/// wp-config.php constants the panel may set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WpConstant {
    WpAutoUpdateCore,
    DisallowFileEdit,
    AutomaticUpdaterDisabled,
}

impl WpConstant {
    pub fn as_str(&self) -> &'static str {
        match self {
            WpConstant::WpAutoUpdateCore => "WP_AUTO_UPDATE_CORE",
            WpConstant::DisallowFileEdit => "DISALLOW_FILE_EDIT",
            WpConstant::AutomaticUpdaterDisabled => "AUTOMATIC_UPDATER_DISABLED",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WpOption {
    Home,
    Siteurl,
}

/// The WP-CLI commands the panel runs (as the tenant). Read commands (info, detection) are their own ops.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum WpAction {
    /// `minor`: only the latest minor/security release of the installed branch
    CoreUpdate { minor: bool },
    CoreUpdateDb,
    /// `["*"]` = all
    PluginUpdate { names: Vec<String> },
    ThemeUpdate { names: Vec<String> },
    /// `true`/`false` (raw) or, for WP_AUTO_UPDATE_CORE, also `minor`
    ConfigSet { name: WpConstant, value: String },
    ConfigDelete { name: WpConstant },
    Maintenance { enabled: bool },
    /// counts replacements (`dry_run` changes nothing); guid columns are never touched
    SearchReplace { from: String, to: String, dry_run: bool },
    /// new password generated by the agent, given to WP-CLI on stdin
    ResetPassword { user_id: u64 },
    OptionGet { name: WpOption },
}

/// Plugin/theme slug (WordPress.org style).
pub fn wp_slug(s: &str) -> V {
    let ok = !s.is_empty() && s.len() <= 100 && !s.starts_with('-') && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.');
    if !ok || s.contains("..") {
        return Err(format!("\"{s}\" is not a plugin or theme name."));
    }
    Ok(())
}

/// A search-replace operand: a URL or plain text, one line, never an option.
pub fn replace_text(s: &str) -> V {
    if s.is_empty() || s.len() > 300 {
        return Err("Search and replace texts: 1-300 characters.".into());
    }
    if s.starts_with('-') || s.chars().any(|c| c.is_control()) {
        return Err("Search and replace texts cannot start with '-' or contain control characters.".into());
    }
    Ok(())
}

fn names(list: &[String]) -> V {
    if list.is_empty() || list.len() > 200 {
        return Err("Choose 1-200 plugins or themes.".into());
    }
    if list.len() == 1 && list[0] == "*" {
        return Ok(());
    }
    list.iter().try_for_each(|n| wp_slug(n))
}

impl WpAction {
    pub fn check(&self) -> V {
        match self {
            WpAction::PluginUpdate { names: n } | WpAction::ThemeUpdate { names: n } => names(n),
            WpAction::ConfigSet { name, value } => {
                let ok = match name {
                    WpConstant::WpAutoUpdateCore => matches!(value.as_str(), "minor" | "true" | "false"),
                    _ => matches!(value.as_str(), "true" | "false"),
                };
                if !ok {
                    return Err(format!("Invalid value for {}.", name.as_str()));
                }
                Ok(())
            }
            WpAction::SearchReplace { from, to, .. } => {
                replace_text(from)?;
                replace_text(to)?;
                if from == to {
                    return Err("Search and replace texts are the same.".into());
                }
                Ok(())
            }
            WpAction::ResetPassword { user_id } => {
                if *user_id == 0 {
                    return Err("Choose a user.".into());
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// WP-CLI arguments (after `--path`); values are argv entries, never shell text.
    pub fn argv(&self) -> Vec<String> {
        let s = |x: &str| x.to_string();
        match self {
            WpAction::CoreUpdate { minor } => {
                let mut v = vec![s("core"), s("update")];
                if *minor {
                    v.push(s("--minor"));
                }
                v
            }
            WpAction::CoreUpdateDb => vec![s("core"), s("update-db")],
            WpAction::PluginUpdate { names } | WpAction::ThemeUpdate { names } => {
                let kind = if matches!(self, WpAction::PluginUpdate { .. }) { "plugin" } else { "theme" };
                let mut v = vec![s(kind), s("update")];
                if names.len() == 1 && names[0] == "*" {
                    v.push(s("--all"));
                } else {
                    v.extend(names.iter().cloned());
                }
                v.push(s("--format=json"));
                v
            }
            WpAction::ConfigSet { name, value } => {
                let mut v = vec![s("config"), s("set"), s(name.as_str()), value.clone(), s("--type=constant")];
                if value != "minor" {
                    v.push(s("--raw"));
                }
                v
            }
            WpAction::ConfigDelete { name } => vec![s("config"), s("delete"), s(name.as_str()), s("--type=constant")],
            WpAction::Maintenance { enabled } => vec![s("maintenance-mode"), s(if *enabled { "activate" } else { "deactivate" })],
            WpAction::SearchReplace { from, to, dry_run } => {
                let mut v = vec![s("search-replace"), from.clone(), to.clone(), s("--all-tables-with-prefix"), s("--skip-columns=guid"), s("--format=count")];
                if *dry_run {
                    v.push(s("--dry-run"));
                }
                v
            }
            WpAction::ResetPassword { user_id } => vec![s("user"), s("update"), user_id.to_string(), s("--prompt=user_pass"), s("--skip-email")],
            WpAction::OptionGet { name } => vec![s("option"), s("get"), s(match name {
                WpOption::Home => "home",
                WpOption::Siteurl => "siteurl",
            })],
        }
    }

    /// Commands that change the site (they load plugins and themes like WordPress itself would).
    pub fn writes(&self) -> bool {
        !matches!(self, WpAction::OptionGet { .. }) && !matches!(self, WpAction::SearchReplace { dry_run: true, .. })
    }
}

/// `$wp_version = '6.7.1';` from wp-includes/version.php.
pub fn wp_version(version_php: &str) -> Option<String> {
    let re = regex::Regex::new(r#"\$wp_version\s*=\s*['"]([0-9][0-9A-Za-z.\-]{0,30})['"]\s*;"#).ok()?;
    re.captures(version_php).map(|c| c[1].to_string())
}

/// Raw value of a `define('NAME', value)` in wp-config.php: `true`, `false`, `minor` (quotes removed), None when absent.
pub fn config_constant(text: &str, name: &str) -> Option<String> {
    let re = regex::Regex::new(&format!(r#"define\(\s*['"]{name}['"]\s*,\s*([^)]*?)\s*\)"#)).ok()?;
    let v = re.captures_iter(text).last()?[1].trim().to_string();
    Some(v.trim_matches(|c| c == '\'' || c == '"').to_ascii_lowercase())
}

/// The panel's view of the update policy from wp-config constants: `none` (updater disabled), `all`, `minor` (default).
pub fn auto_update_policy(text: &str) -> &'static str {
    if config_constant(text, "AUTOMATIC_UPDATER_DISABLED").as_deref() == Some("true") {
        return "none";
    }
    match config_constant(text, "WP_AUTO_UPDATE_CORE").as_deref() {
        Some("true") => "all",
        Some("false") => "none",
        _ => "minor",
    }
}

/// Database settings of a site's config file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SiteDbConfig {
    /// "wordpress" | "laravel"
    pub kind: String,
    pub db_name: String,
    pub db_user: String,
    pub db_host: String,
    /// WordPress table prefix / Laravel DB_CONNECTION
    #[serde(default)]
    pub extra: String,
    /// Laravel APP_URL
    #[serde(default)]
    pub url: String,
}

fn define_re(name: &str) -> regex::Regex {
    regex::Regex::new(&format!(r#"(define\(\s*['"]{name}['"]\s*,\s*)(['"])((?:\\.|[^\\])*?)(['"])(\s*\))"#)).expect("valid regex")
}

fn php_unquote(v: &str) -> String {
    v.replace("\\'", "'").replace("\\\"", "\"").replace("\\\\", "\\")
}

/// DB_NAME / DB_USER / DB_HOST / $table_prefix of a wp-config.php.
pub fn parse_wp_config(text: &str) -> Option<SiteDbConfig> {
    let get = |k: &str| define_re(k).captures(text).map(|c| php_unquote(&c[3]));
    let prefix = regex::Regex::new(r#"\$table_prefix\s*=\s*['"]([A-Za-z0-9_]{0,40})['"]"#).ok()?.captures(text).map(|c| c[1].to_string()).unwrap_or_default();
    Some(SiteDbConfig { kind: "wordpress".into(), db_name: get("DB_NAME")?, db_user: get("DB_USER").unwrap_or_default(), db_host: get("DB_HOST").unwrap_or_default(), extra: prefix, url: String::new() })
}

fn php_single_quoted(v: &str) -> String {
    format!("'{}'", v.replace('\\', "\\\\").replace('\'', "\\'"))
}

/// Point a wp-config.php at another database: DB_NAME, DB_USER and DB_PASSWORD each must be defined exactly once.
pub fn rewrite_wp_config(text: &str, db_name: &str, db_user: &str, db_password: &str) -> Result<String, String> {
    let mut out = text.to_string();
    for (k, v) in [("DB_NAME", db_name), ("DB_USER", db_user), ("DB_PASSWORD", db_password)] {
        let re = define_re(k);
        let n = re.find_iter(&out).count();
        if n != 1 {
            return Err(format!("wp-config.php defines {k} {n} times; it was not changed."));
        }
        let quoted = php_single_quoted(v);
        out = re.replace(&out, |c: &regex::Captures| format!("{}{}{}", &c[1], quoted, &c[5])).into_owned();
    }
    Ok(out)
}

/// KEY=value lines of a .env file (comments and blank lines skipped, surrounding quotes removed).
pub fn parse_env(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for l in text.lines() {
        let t = l.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let t = t.strip_prefix("export ").unwrap_or(t);
        if let Some((k, v)) = t.split_once('=') {
            let v = v.trim();
            let v = if v.len() >= 2 && ((v.starts_with('"') && v.ends_with('"')) || (v.starts_with('\'') && v.ends_with('\''))) { &v[1..v.len() - 1] } else { v };
            out.push((k.trim().to_string(), v.to_string()));
        }
    }
    out
}

/// Laravel's database settings from its .env.
pub fn parse_laravel_env(text: &str) -> Option<SiteDbConfig> {
    let env = parse_env(text);
    let get = |k: &str| env.iter().rev().find(|(a, _)| a == k).map(|(_, b)| b.clone());
    Some(SiteDbConfig {
        kind: "laravel".into(),
        db_name: get("DB_DATABASE")?,
        db_user: get("DB_USERNAME").unwrap_or_default(),
        db_host: get("DB_HOST").unwrap_or_default(),
        extra: get("DB_CONNECTION").unwrap_or_default(),
        url: get("APP_URL").unwrap_or_default(),
    })
}

fn env_value(v: &str) -> String {
    if v.is_empty() || v.chars().any(|c| c.is_whitespace() || matches!(c, '#' | '"' | '\'' | '$' | '\\' | '`')) {
        format!("\"{}\"", v.replace('\\', "\\\\").replace('"', "\\\"").replace('$', "\\$").replace('`', "\\`"))
    } else {
        v.to_string()
    }
}

/// Set keys in a .env text: existing `KEY=` lines are replaced in place, missing keys appended.
pub fn rewrite_env(text: &str, set: &[(&str, &str)]) -> Result<String, String> {
    for (k, v) in set {
        if k.is_empty() || !k.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_') {
            return Err(format!("Invalid key {k}."));
        }
        if v.contains('\n') || v.contains('\r') || v.contains('\0') {
            return Err(format!("Invalid value for {k}."));
        }
    }
    let mut done = vec![false; set.len()];
    let mut lines: Vec<String> = Vec::new();
    for l in text.lines() {
        let t = l.trim_start();
        let t2 = t.strip_prefix("export ").unwrap_or(t);
        let key = t2.split_once('=').map(|(k, _)| k.trim()).unwrap_or("");
        if !t.starts_with('#') {
            if let Some(i) = set.iter().position(|(k, _)| *k == key) {
                lines.push(format!("{}={}", set[i].0, env_value(set[i].1)));
                done[i] = true;
                continue;
            }
        }
        lines.push(l.to_string());
    }
    for (i, (k, v)) in set.iter().enumerate() {
        if !done[i] {
            lines.push(format!("{k}={}", env_value(v)));
        }
    }
    let mut out = lines.join("\n");
    if text.ends_with('\n') || text.is_empty() {
        out.push('\n');
    }
    Ok(out)
}

/// What a push always leaves out (login secrets of the panel).
pub const PUSH_ALWAYS_EXCLUDED: &[&str] = &[".cockpit"];
pub const PUSH_DEFAULT_EXCLUDES: &[&str] = &[".env", "wp-config.php", ".user.ini", "wp-content/cache"];

/// A push exclude: a relative path inside the site folder (a trailing `/*` or `*.ext` pattern allowed).
pub fn push_exclude(s: &str) -> V {
    let ok = !s.is_empty()
        && s.len() <= 200
        && !s.starts_with('/')
        && !s.starts_with('-')
        && !s.split('/').any(|c| c == ".." || c.is_empty())
        && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/' | '*' | '@' | '+'));
    if !ok {
        return Err(format!("\"{s}\" is not a relative path to leave out."));
    }
    Ok(())
}

pub fn push_excludes(list: &[String]) -> V {
    if list.len() > 50 {
        return Err("At most 50 paths to leave out.".into());
    }
    list.iter().try_for_each(|e| push_exclude(e))
}

/// rsync arguments of a push (anchored excludes, never following symlinks out of the folder).
pub fn rsync_args(src_dir: &str, dst_dir: &str, excludes: &[String], delete: bool) -> Vec<String> {
    let mut v = vec!["-a".to_string(), "--no-owner".into(), "--no-group".into(), "--safe-links".into()];
    if delete {
        v.push("--delete".into());
    }
    let mut all: Vec<String> = PUSH_ALWAYS_EXCLUDED.iter().map(|s| s.to_string()).collect();
    all.extend(excludes.iter().cloned());
    all.dedup();
    for e in all {
        v.push(format!("--exclude=/{e}"));
    }
    v.push("--".into());
    v.push(format!("{}/", src_dir.trim_end_matches('/')));
    v.push(format!("{}/", dst_dir.trim_end_matches('/')));
    v
}

/// The one-click login mu-plugin. `dir` = the site's `.cockpit` folder (absolute; the key and the nonces live there).
/// A token is `<user_id>.<expires>.<nonce>.<hmac>`; it works once (the nonce file is deleted) and for at most 120 s.
pub fn login_plugin(dir: &str) -> String {
    let dir = dir.replace(['\\', '\''], "");
    format!(
        r#"<?php
/*
 * Plugin Name: Neximus Cockpit login
 * Description: One-click administrator login from the Neximus Cockpit panel. Managed by the panel; every link works once, for 60 seconds.
 */
if (!defined('ABSPATH')) {{
    exit;
}}
function cockpit_login_refuse() {{
    wp_die('This login link is invalid or has expired. Open a new one from the panel.', 'Login link', array('response' => 403));
}}
add_action('init', function () {{
    if (!isset($_GET['cockpit_login']) || !is_string($_GET['cockpit_login'])) {{
        return;
    }}
    $dir = '{dir}';
    if (!preg_match('/^([0-9]{{1,20}})\.([0-9]{{10}})\.([a-f0-9]{{32}})\.([a-f0-9]{{64}})$/', $_GET['cockpit_login'], $m)) {{
        cockpit_login_refuse();
    }}
    $key = @file_get_contents($dir . '/wp-login.key');
    if (!is_string($key) || strlen(trim($key)) < 32) {{
        cockpit_login_refuse();
    }}
    $mac = hash_hmac('sha256', $m[1] . '.' . $m[2] . '.' . $m[3], trim($key));
    if (!hash_equals($mac, $m[4])) {{
        cockpit_login_refuse();
    }}
    $now = time();
    if ((int) $m[2] < $now || (int) $m[2] > $now + 120) {{
        cockpit_login_refuse();
    }}
    if (!@unlink($dir . '/' . $m[3] . '.nonce')) {{
        cockpit_login_refuse();
    }}
    $user = get_user_by('id', (int) $m[1]);
    if (!$user || !user_can($user, 'manage_options')) {{
        cockpit_login_refuse();
    }}
    wp_clear_auth_cookie();
    wp_set_current_user($user->ID);
    wp_set_auth_cookie($user->ID, false, is_ssl());
    do_action('wp_login', $user->user_login, $user);
    wp_safe_redirect(admin_url());
    exit;
}}, 1);
"#
    )
}

/// The message the token signs.
pub fn login_message(user_id: u64, expires: i64, nonce: &str) -> String {
    format!("{user_id}.{expires}.{nonce}")
}

#[cfg(test)]
mod tests {
    use super::*;

    const WP_CONFIG: &str = r#"<?php
// ** Database settings ** //
define( 'DB_NAME', 'andi_blog' );
define( 'DB_USER', "andi_blog" );
define( 'DB_PASSWORD', 'o\'ld\\pw' );
define( 'DB_HOST', 'localhost' );
define( 'DB_CHARSET', 'utf8mb4' );
$table_prefix = 'wp_x1_';
/* That's all, stop editing! */
"#;

    #[test]
    fn wp_config_parse_and_rewrite() {
        let c = parse_wp_config(WP_CONFIG).unwrap();
        assert_eq!(c.db_name, "andi_blog");
        assert_eq!(c.db_user, "andi_blog");
        assert_eq!(c.db_host, "localhost");
        assert_eq!(c.extra, "wp_x1_");
        let out = rewrite_wp_config(WP_CONFIG, "andi_staging", "andi_stg", "n3w'pass\\x").unwrap();
        assert!(out.contains("define( 'DB_NAME', 'andi_staging' );"));
        assert!(out.contains("define( 'DB_USER', 'andi_stg' );"));
        assert!(out.contains(r#"define( 'DB_PASSWORD', 'n3w\'pass\\x' );"#));
        // host, prefix and the rest untouched
        assert!(out.contains("define( 'DB_HOST', 'localhost' );"));
        assert!(out.contains("$table_prefix = 'wp_x1_';"));
        let c2 = parse_wp_config(&out).unwrap();
        assert_eq!(c2.db_name, "andi_staging");
        // a constant defined twice is refused
        let twice = format!("{WP_CONFIG}define('DB_NAME', 'other');\n");
        assert!(rewrite_wp_config(&twice, "a", "b", "c").is_err());
        assert!(rewrite_wp_config("<?php\n", "a", "b", "c").is_err());
    }

    #[test]
    fn constants() {
        let t = "<?php\ndefine( 'WP_DEBUG', false );\ndefine('WP_AUTO_UPDATE_CORE', 'minor');\ndefine( \"DISALLOW_FILE_EDIT\", TRUE );\n";
        assert_eq!(config_constant(t, "WP_DEBUG").as_deref(), Some("false"));
        assert_eq!(config_constant(t, "WP_AUTO_UPDATE_CORE").as_deref(), Some("minor"));
        assert_eq!(config_constant(t, "DISALLOW_FILE_EDIT").as_deref(), Some("true"));
        assert_eq!(config_constant(t, "AUTOMATIC_UPDATER_DISABLED"), None);
        assert_eq!(auto_update_policy(t), "minor");
        assert_eq!(auto_update_policy("define('AUTOMATIC_UPDATER_DISABLED', true);"), "none");
        assert_eq!(auto_update_policy("define('WP_AUTO_UPDATE_CORE', true);"), "all");
        assert_eq!(auto_update_policy(""), "minor");
    }

    #[test]
    fn env_parse_and_rewrite() {
        let env = "APP_NAME=Laravel\nAPP_URL=https://old.example.com\n\nDB_CONNECTION=mysql\n# DB_DATABASE=commented\nDB_DATABASE=\"andi_app\"\nDB_USERNAME=andi_app\nDB_PASSWORD='secret'\n";
        let c = parse_laravel_env(env).unwrap();
        assert_eq!((c.db_name.as_str(), c.db_user.as_str(), c.extra.as_str(), c.url.as_str()), ("andi_app", "andi_app", "mysql", "https://old.example.com"));
        let out = rewrite_env(env, &[("DB_DATABASE", "andi_stg"), ("DB_USERNAME", "andi_stg"), ("DB_PASSWORD", "p a$s"), ("APP_URL", "https://stg.example.com"), ("NEW_KEY", "x")]).unwrap();
        assert!(out.contains("DB_DATABASE=andi_stg\n"));
        assert!(out.contains("DB_PASSWORD=\"p a\\$s\"\n"));
        assert!(out.contains("APP_URL=https://stg.example.com\n"));
        assert!(out.contains("# DB_DATABASE=commented\n"));
        assert!(out.ends_with("NEW_KEY=x\n"));
        let back = parse_laravel_env(&out).unwrap();
        assert_eq!(back.db_name, "andi_stg");
        assert!(rewrite_env(env, &[("bad key", "x")]).is_err());
        assert!(rewrite_env(env, &[("DB_PASSWORD", "a\nb")]).is_err());
    }

    #[test]
    fn versions() {
        assert_eq!(wp_version("<?php\n$wp_version = '6.7.1';\n$wp_db_version = 58975;").as_deref(), Some("6.7.1"));
        assert_eq!(wp_version("$wp_version = \"6.8-beta2\";").as_deref(), Some("6.8-beta2"));
        assert_eq!(wp_version("nothing"), None);
    }

    #[test]
    fn actions() {
        assert_eq!(WpAction::CoreUpdate { minor: true }.argv(), ["core", "update", "--minor"]);
        assert_eq!(WpAction::PluginUpdate { names: vec!["*".into()] }.argv(), ["plugin", "update", "--all", "--format=json"]);
        assert_eq!(WpAction::ThemeUpdate { names: vec!["twentytwentyfour".into()] }.argv(), ["theme", "update", "twentytwentyfour", "--format=json"]);
        assert_eq!(
            WpAction::ConfigSet { name: WpConstant::WpAutoUpdateCore, value: "minor".into() }.argv(),
            ["config", "set", "WP_AUTO_UPDATE_CORE", "minor", "--type=constant"]
        );
        assert_eq!(
            WpAction::ConfigSet { name: WpConstant::DisallowFileEdit, value: "true".into() }.argv(),
            ["config", "set", "DISALLOW_FILE_EDIT", "true", "--type=constant", "--raw"]
        );
        let sr = WpAction::SearchReplace { from: "https://a.com".into(), to: "https://b.com".into(), dry_run: true };
        assert!(sr.check().is_ok());
        assert!(sr.argv().contains(&"--dry-run".to_string()));
        assert!(!sr.writes());
        // option injection and junk are refused
        assert!(WpAction::SearchReplace { from: "--require=x.php".into(), to: "b".into(), dry_run: false }.check().is_err());
        assert!(WpAction::SearchReplace { from: "a".into(), to: "a".into(), dry_run: false }.check().is_err());
        assert!(WpAction::PluginUpdate { names: vec!["--exec=1".into()] }.check().is_err());
        assert!(WpAction::PluginUpdate { names: vec!["../x".into()] }.check().is_err());
        assert!(WpAction::PluginUpdate { names: vec![] }.check().is_err());
        assert!(WpAction::ConfigSet { name: WpConstant::DisallowFileEdit, value: "minor".into() }.check().is_err());
        assert!(WpAction::ConfigSet { name: WpConstant::WpAutoUpdateCore, value: "1; system('x')".into() }.check().is_err());
        assert!(WpAction::ResetPassword { user_id: 0 }.check().is_err());
        assert_eq!(WpAction::ResetPassword { user_id: 3 }.argv(), ["user", "update", "3", "--prompt=user_pass", "--skip-email"]);
        // the wire format the API sends
        let v = serde_json::to_value(WpAction::ConfigDelete { name: WpConstant::AutomaticUpdaterDisabled }).unwrap();
        assert_eq!(v, serde_json::json!({"action": "config_delete", "name": "AUTOMATIC_UPDATER_DISABLED"}));
    }

    #[test]
    fn excludes_and_rsync() {
        assert!(push_excludes(&["wp-content/uploads".into(), "*.log".into(), ".env".into()]).is_ok());
        for bad in ["/etc", "../x", "a//b", "-rf", "a b", "x/../../y", ""] {
            assert!(push_exclude(bad).is_err(), "{bad}");
        }
        let a = rsync_args("/s/stg", "/s/prod/", &["wp-config.php".into()], true);
        assert_eq!(a.first().map(String::as_str), Some("-a"));
        assert!(a.contains(&"--delete".to_string()));
        assert!(a.contains(&"--exclude=/.cockpit".to_string()));
        assert!(a.contains(&"--exclude=/wp-config.php".to_string()));
        assert_eq!(&a[a.len() - 3..], ["--", "/s/stg/", "/s/prod/"]);
    }

    #[test]
    fn hardening_lines() {
        assert!(SiteHardening::default().nginx_lines(false).is_empty());
        let all = SiteHardening { noindex: true, block_xmlrpc: true, deny_uploads_php: true, deny_sensitive: true };
        let l = all.nginx_lines(false).join("\n");
        assert!(l.contains("X-Robots-Tag \"noindex, nofollow\" always"));
        assert!(l.contains("location = /robots.txt"));
        assert!(l.contains("wp-config\\.php"));
        assert!(l.contains("location = /xmlrpc.php { deny all; }"));
        // the WordPress preset already has the xmlrpc/uploads rules: no duplicate location
        let l = all.nginx_lines(true).join("\n");
        assert!(!l.contains("xmlrpc"));
        assert!(!l.contains("uploads"));
        let v: SiteHardening = serde_json::from_str("{}").unwrap();
        assert!(v.is_off());
    }

    fn spec(name: &str, preset: crate::spec::Preset, engine: crate::spec::Engine, h: SiteHardening) -> crate::spec::SiteSpec {
        use crate::spec::*;
        SiteSpec {
            id: 1,
            name: name.into(),
            owner: "budi".into(),
            kind: SiteKind::Php,
            domains: vec![format!("{name}.example.com")],
            web_root: "public_html".into(),
            php_version: Some("8.3".into()),
            preset,
            php: PhpSettings::default(),
            tls: Tls { cert: Some("demo".into()), letsencrypt: false, force_https: true, http2: true, hsts: true },
            rewrite: String::new(),
            enabled: true,
            client_max_body_mb: None,
            // F6 protection off: these samples test the hardening rules alone
            waf: crate::security::WafSite { protection: crate::protect::Protection::off(), ..Default::default() },
            engine,
            lscache: false,
            hardening: h,
            app: None,
        }
    }

    #[test]
    fn rendered_for_every_engine() {
        use crate::spec::{Engine, Preset};
        let all = SiteHardening { noindex: true, block_xmlrpc: true, deny_uploads_php: true, deny_sensitive: true };
        let ctx = crate::render::Ctx::default();
        for engine in [Engine::Nginx, Engine::Apache, Engine::Ols] {
            let s = spec("stg", Preset::None, engine, all);
            s.check().unwrap();
            let c = crate::render::site_config(&s, &ctx);
            assert!(c.contains("X-Robots-Tag"), "{engine:?}");
            assert!(c.contains("location = /robots.txt"));
            assert!(c.contains("wp-config\\.php"));
            assert!(c.split("server {").skip(1).all(|b| b.matches("location = /xmlrpc.php").count() == 1), "{engine:?}");
            // the sensitive-file rule comes before PHP / the proxy so it wins
            let deny = c.find("wp-config\\.php").unwrap();
            let after = if engine == Engine::Nginx { c.find("location ~ \\.php$").unwrap() } else { c.find("proxy_pass").unwrap() };
            assert!(deny < after);
        }
        // WordPress preset + hardening: still one xmlrpc rule
        let c = crate::render::site_config(&spec("wp", Preset::Wordpress, Engine::Nginx, all), &ctx);
        assert!(c.split("server {").skip(1).all(|b| b.matches("location = /xmlrpc.php").count() == 1));
        // off: nothing new
        let c = crate::render::site_config(&spec("plain", Preset::None, Engine::Nginx, SiteHardening::default()), &ctx);
        assert!(!c.contains("X-Robots-Tag") && !c.contains("robots.txt"));
    }

    /// Writes hardened site samples next to render::dump_samples' files (`nginx -t` in an nxtest container).
    #[test]
    #[ignore]
    fn dump_wp_samples() {
        use crate::spec::{Engine, Preset};
        let dir = std::env::var("COCKPIT_RENDER_DIR").expect("COCKPIT_RENDER_DIR");
        let ctx = crate::render::Ctx::default();
        let all = SiteHardening { noindex: true, block_xmlrpc: true, deny_uploads_php: true, deny_sensitive: true };
        for (i, (preset, engine)) in [(Preset::None, Engine::Nginx), (Preset::Wordpress, Engine::Nginx), (Preset::None, Engine::Apache), (Preset::Wordpress, Engine::Ols)].iter().enumerate() {
            let s = spec(&format!("hard{i}"), *preset, *engine, all);
            let p = std::path::Path::new(&dir).join(format!("etc/nginx/neximus/sites/{}.conf", s.name));
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, crate::render::site_config(&s, &ctx)).unwrap();
        }
    }

    #[test]
    fn plugin_text() {
        let p = login_plugin("/var/www/users/budi/sites/blog/.cockpit");
        assert!(p.starts_with("<?php"));
        assert!(p.contains("$dir = '/var/www/users/budi/sites/blog/.cockpit';"));
        assert!(p.contains("hash_equals"));
        assert!(p.contains("unlink($dir . '/' . $m[3] . '.nonce')"));
        // quotes cannot break out of the PHP string
        assert!(login_plugin("/x/'; system('id'); '").contains("$dir = '/x/; system(id); ';"));
        assert_eq!(login_message(3, 1_800_000_000, "ab"), "3.1800000000.ab");
    }
}
