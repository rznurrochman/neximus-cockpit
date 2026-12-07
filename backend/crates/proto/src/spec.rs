//! What the agent writes: a website (static or PHP) and a reverse proxy host. The API keeps these in its
//! database and sends the whole spec on every change; the agent renders the files from them.
use crate::security::WafSite;
use crate::validate::{self, V};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SiteKind {
    #[default]
    Static,
    Php,
    /// an application (Node.js, Python, Go, binary) run by systemd, nginx in front (phase 12 F9)
    App,
}

/// Rewrite presets: the `location /` fallback and a few safety rules per framework.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Preset {
    #[default]
    None,
    Spa,
    Laravel,
    Wordpress,
    Codeigniter,
    Drupal,
    Joomla,
}

impl Preset {
    pub fn all() -> &'static [Preset] {
        &[Preset::None, Preset::Spa, Preset::Laravel, Preset::Wordpress, Preset::Codeigniter, Preset::Drupal, Preset::Joomla]
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PhpSettings {
    pub upload_max_mb: u32,
    pub memory_limit_mb: u32,
    pub max_execution_time: u32,
    pub max_children: u32,
    pub display_errors: bool,
    /// limits PHP to the site folder (and /tmp); off for apps that need more
    pub open_basedir: bool,
    /// big forms (WooCommerce, page builders)
    pub max_input_vars: u32,
    /// date.timezone of the site (None = the PHP version's global value)
    pub timezone: Option<String>,
    /// more php.ini values for this site only: curated keys marked per_site (php::KEYS)
    pub custom: std::collections::BTreeMap<String, String>,
}

impl Default for PhpSettings {
    fn default() -> Self {
        PhpSettings {
            upload_max_mb: 64,
            memory_limit_mb: 256,
            max_execution_time: 60,
            max_children: 10,
            display_errors: false,
            open_basedir: true,
            max_input_vars: 1000,
            timezone: None,
            custom: Default::default(),
        }
    }
}

impl PhpSettings {
    pub fn check(&self) -> V {
        if !(1..=4096).contains(&self.upload_max_mb) || !(16..=8192).contains(&self.memory_limit_mb) {
            return Err("PHP: upload 1-4096 MB, memory 16-8192 MB.".into());
        }
        if !(1..=3600).contains(&self.max_execution_time) || !(1..=200).contains(&self.max_children) {
            return Err("PHP: execution time 1-3600 s, workers 1-200.".into());
        }
        if !(100..=100_000).contains(&self.max_input_vars) {
            return Err("PHP: max_input_vars 100-100000.".into());
        }
        if let Some(tz) = &self.timezone {
            crate::php::check_value("date.timezone", tz)?;
        }
        crate::php::check_site_custom(&self.custom)?;
        Ok(())
    }
}

/// Which server runs a website behind nginx (nginx keeps 80/443, TLS, the WAF and ACME in every case).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Engine {
    /// nginx serves the files and talks to PHP-FPM itself
    #[default]
    Nginx,
    /// Apache on 127.0.0.1:8081 (.htaccess), PHP through the site's PHP-FPM pool
    Apache,
    /// OpenLiteSpeed on 127.0.0.1:8088 (.htaccess, LSCache), PHP through LSPHP
    Ols,
}

impl Engine {
    pub fn as_str(&self) -> &'static str {
        match self {
            Engine::Nginx => "nginx",
            Engine::Apache => "apache",
            Engine::Ols => "ols",
        }
    }

    pub fn parse(s: &str) -> Option<Engine> {
        match s {
            "nginx" | "" => Some(Engine::Nginx),
            "apache" => Some(Engine::Apache),
            "ols" => Some(Engine::Ols),
            _ => None,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Engine::Nginx => "nginx",
            Engine::Apache => "Apache",
            Engine::Ols => "OpenLiteSpeed",
        }
    }

    /// Does the engine read .htaccess files?
    pub fn reads_htaccess(&self) -> bool {
        *self != Engine::Nginx
    }
}

/// TLS settings shared by sites and proxies.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Tls {
    /// certificate name (see `paths::cert_paths`); None = HTTP only
    pub cert: Option<String>,
    /// Let's Encrypt certificate (true) or imported (false)
    pub letsencrypt: bool,
    pub force_https: bool,
    pub http2: bool,
    pub hsts: bool,
}

impl Tls {
    pub fn check(&self) -> V {
        if let Some(c) = &self.cert {
            validate::slug(c)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SiteSpec {
    pub id: i64,
    /// unique slug: file names and the PHP pool
    pub name: String,
    /// tenant username (files in /var/www/users/<owner>/sites/<name>)
    pub owner: String,
    pub kind: SiteKind,
    pub domains: Vec<String>,
    /// web root relative to the site folder ("public_html", "public", "")
    #[serde(default)]
    pub web_root: String,
    #[serde(default)]
    pub php_version: Option<String>,
    #[serde(default)]
    pub preset: Preset,
    #[serde(default)]
    pub php: PhpSettings,
    #[serde(default)]
    pub tls: Tls,
    /// nginx rewrite rules (validated against `rewrite::check`)
    #[serde(default)]
    pub rewrite: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub client_max_body_mb: Option<u32>,
    #[serde(default)]
    pub waf: WafSite,
    /// nginx (default), or Apache / OpenLiteSpeed behind nginx
    #[serde(default)]
    pub engine: Engine,
    /// LSCache of an OpenLiteSpeed site
    #[serde(default)]
    pub lscache: bool,
    /// staging noindex + WordPress hardening rules (phase 12 F8/F10)
    #[serde(default)]
    pub hardening: crate::wordpress::SiteHardening,
    /// the application of a SiteKind::App site (phase 12 F9)
    #[serde(default)]
    pub app: Option<crate::apprun::AppSpec>,
}

fn yes() -> bool {
    true
}

impl SiteSpec {
    pub fn check(&self) -> V {
        validate::slug(&self.name)?;
        validate::owner(&self.owner)?;
        if self.owner == "root" {
            return Err("Sites belong to a tenant.".into());
        }
        validate::domains(&self.domains)?;
        validate::rel_path(&self.web_root)?;
        if self.kind == SiteKind::Php {
            let Some(v) = &self.php_version else { return Err("Choose a PHP version.".into()) };
            validate::php_version(v)?;
            self.php.check()?;
            if self.engine == Engine::Ols {
                crate::php::check_lsphp_version(v)?;
            }
        }
        if self.kind == SiteKind::App {
            let Some(app) = &self.app else { return Err("An app site needs its app settings.".into()) };
            app.check()?;
            if self.engine != Engine::Nginx {
                return Err("App sites run behind nginx only.".into());
            }
        } else if self.app.is_some() {
            return Err("Only app sites have app settings.".into());
        }
        if self.lscache && self.engine != Engine::Ols {
            return Err("LSCache needs the OpenLiteSpeed engine.".into());
        }
        self.tls.check()?;
        if self.domains.iter().any(|d| d.starts_with("*.")) && self.tls.cert.is_some() && self.tls.letsencrypt {
            // fine: wildcard certificates come from DNS-01
        }
        crate::rewrite::check(&self.rewrite)?;
        self.waf.check()?;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Scheme {
    #[default]
    Http,
    Https,
}

impl Scheme {
    pub fn as_str(&self) -> &'static str {
        match self {
            Scheme::Http => "http",
            Scheme::Https => "https",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProxySpec {
    pub id: i64,
    pub name: String,
    pub owner: String,
    pub domains: Vec<String>,
    #[serde(default)]
    pub scheme: Scheme,
    pub host: String,
    pub port: u32,
    #[serde(default = "yes")]
    pub websocket: bool,
    #[serde(default)]
    pub tls: Tls,
    #[serde(default)]
    pub client_max_body_mb: Option<u32>,
    /// adds the common exploit-blocking rules
    #[serde(default)]
    pub block_exploits: bool,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub waf: WafSite,
    /// no buffering either way (large uploads, server-sent events, streamed answers)
    #[serde(default)]
    pub streaming: bool,
    /// seconds nginx waits for the upstream between two reads (default 600, websocket 3600)
    #[serde(default)]
    pub read_timeout: Option<u32>,
}

impl ProxySpec {
    pub fn check(&self) -> V {
        validate::slug(&self.name)?;
        validate::owner(&self.owner)?;
        validate::domains(&self.domains)?;
        validate::upstream_host(&self.host)?;
        validate::port(self.port)?;
        self.tls.check()?;
        self.waf.check()?;
        if self.read_timeout.is_some_and(|t| !(1..=86_400).contains(&t)) {
            return Err("Read timeout: 1-86400 seconds.".into());
        }
        Ok(())
    }
}
