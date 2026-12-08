//! Apache and OpenLiteSpeed behind nginx (phase 8). nginx keeps 80/443 (TLS, WAF, ACME, rate limits) and proxies a
//! site to its engine on the loopback; the engines never listen on public addresses. Pure functions: file
//! templates, the OpenLiteSpeed main-config merge, status parsers, and the health decisions of an engine switch
//! and an .htaccess change.
//!
//! Safety rules baked in:
//! - Apache: `Options` overrides limited to SymLinksIfOwnerMatch (FollowSymLinks would let a tenant's symlink
//!   publish another tenant's files: every site is readable through the shared web group), CGI off;
//! - PHP keeps running as the tenant: Apache talks to the site's PHP-FPM pool, OpenLiteSpeed starts LSPHP with
//!   extUser/extGroup = the tenant's Linux user;
//! - the real client IP is taken from X-Forwarded-For only when the request comes from 127.0.0.1 (nginx).
use crate::paths;
use crate::render::{site_root, Ctx, MARK};
use crate::platform::Family;
use crate::spec::{Engine, SiteKind, SiteSpec};
use serde::{Deserialize, Serialize};

pub const APACHE_PORT: u16 = 8081;
pub const OLS_PORT: u16 = 8088;
pub const OLS_ADMIN_PORT: u16 = 7080;

/// Debian layout (`ApacheLayout` has every family).
pub const APACHE_PORTS_CONF: &str = "/etc/apache2/ports.conf";
pub const APACHE_COCKPIT_CONF: &str = "/etc/apache2/conf-available/cockpit.conf";
pub const APACHE_COCKPIT_CONF_ENABLED: &str = "/etc/apache2/conf-enabled/cockpit.conf";
pub const APACHE_LOG_DIR: &str = "/var/log/apache2";
/// Host name of Apache's first (default) virtual host: unknown hosts are refused there, /server-status is local.
pub const APACHE_DEFAULT_HOST: &str = "cockpit-default.invalid";
/// Apache modules the panel's sites need (Debian: a2enmod names).
pub const APACHE_MODULES: &[&str] = &["proxy", "proxy_fcgi", "rewrite", "headers", "remoteip", "expires", "deflate", "setenvif", "status", "mpm_event"];
/// The same modules on RHEL / Arch (module id, file under ServerRoot/modules): loaded by the panel's global file
/// when the distribution's configuration does not (Arch ships proxy, proxy_fcgi, rewrite, remoteip, expires and
/// deflate commented out; RHEL loads them all in conf.modules.d). Both run mpm_event by default.
pub const APACHE_LOAD_MODULES: &[(&str, &str)] = &[
    ("proxy_module", "mod_proxy.so"),
    ("proxy_fcgi_module", "mod_proxy_fcgi.so"),
    ("rewrite_module", "mod_rewrite.so"),
    ("headers_module", "mod_headers.so"),
    ("remoteip_module", "mod_remoteip.so"),
    ("expires_module", "mod_expires.so"),
    ("filter_module", "mod_filter.so"),
    ("deflate_module", "mod_deflate.so"),
    ("setenvif_module", "mod_setenvif.so"),
    ("status_module", "mod_status.so"),
];

pub const OLS_ROOT: &str = "/usr/local/lsws";
pub const OLS_MAIN_CONF: &str = "/usr/local/lsws/conf/httpd_config.conf";
pub const OLS_ADMIN_CONF: &str = "/usr/local/lsws/admin/conf/admin_config.conf";
pub const OLS_VHOSTS: &str = "/usr/local/lsws/conf/vhosts";
pub const OLS_LOG_DIR: &str = "/usr/local/lsws/logs";
pub const OLS_CACHE_DIR: &str = "/var/cache/lsws";
pub const OLS_RTREPORT_DIR: &str = "/tmp/lshttpd";
pub const OLS_BEGIN: &str = "# BEGIN cockpit";
pub const OLS_END: &str = "# END cockpit";

pub fn backend_port(engine: Engine) -> Option<u16> {
    match engine {
        Engine::Nginx => None,
        Engine::Apache => Some(APACHE_PORT),
        Engine::Ols => Some(OLS_PORT),
    }
}

// ---------------------------------------------------------------------------------------------- Apache

/// Where Apache keeps its files on a family (Debian `apache2`, RHEL `httpd`, Arch `apache`; the unit comes from
/// `Platform::unit("apache2")`).
///
/// - Debian: ports.conf replaced (loopback only), conf-available/cockpit.conf + conf-enabled link,
///   sites-available/cockpit-<site>.conf + sites-enabled link, 000-default disabled, modules via a2enmod.
/// - RHEL: `Listen 80` commented out in conf/httpd.conf (and `Listen 443` in conf.d/ssl.conf when mod_ssl is
///   installed), the panel's conf.d/neximus.conf (modules, Listen 127.0.0.1:8081, default vhost, then
///   `IncludeOptional /etc/httpd/neximus/sites/*.conf`).
/// - Arch: the same in /etc/httpd/conf/httpd.conf + conf/conf.d/neximus.conf (httpd.conf gets the conf.d include
///   when it has none).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApacheLayout {
    pub family: Family,
    /// the server binary (`-v`)
    pub bin: &'static str,
    /// configuration test (Debian: apache2ctl, which reads /etc/apache2/envvars)
    pub test: &'static [&'static str],
    /// Apache's own user (added to the web group to read the sites)
    pub user: &'static str,
    pub log_dir: &'static str,
    /// Debian ports.conf, replaced by the panel's
    pub ports_conf: Option<&'static str>,
    /// files whose `Listen` lines are commented out (RHEL/Arch: the distribution's main config, mod_ssl's)
    pub listen_files: &'static [&'static str],
    /// (file, line) that must include the conf.d folder (Arch's httpd.conf)
    pub conf_d_include: Option<(&'static str, &'static str)>,
    /// the panel's global file
    pub global_conf: &'static str,
    /// Debian: conf-enabled link → target
    pub global_link: Option<(&'static str, &'static str)>,
    /// folder of the site files (cockpit-<site>.conf)
    pub sites_dir: &'static str,
    /// Debian: sites-enabled (links)
    pub sites_enabled: Option<&'static str>,
    /// Debian's default site, disabled (it would answer every unknown host)
    pub default_site: Option<&'static str>,
    /// document root of the panel's default virtual host (must exist)
    pub default_docroot: &'static str,
}

pub fn apache_layout(family: Family) -> ApacheLayout {
    match family {
        Family::Debian => ApacheLayout {
            family,
            bin: "/usr/sbin/apache2",
            test: &["/usr/sbin/apache2ctl", "-t"],
            user: "www-data",
            log_dir: APACHE_LOG_DIR,
            ports_conf: Some(APACHE_PORTS_CONF),
            listen_files: &[],
            conf_d_include: None,
            global_conf: APACHE_COCKPIT_CONF,
            global_link: Some((APACHE_COCKPIT_CONF_ENABLED, "../conf-available/cockpit.conf")),
            sites_dir: "/etc/apache2/sites-available",
            sites_enabled: Some("/etc/apache2/sites-enabled"),
            default_site: Some("/etc/apache2/sites-enabled/000-default.conf"),
            default_docroot: "/var/www/html",
        },
        Family::Rhel => ApacheLayout {
            family,
            bin: "/usr/sbin/httpd",
            test: &["/usr/sbin/httpd", "-t"],
            user: "apache",
            log_dir: "/var/log/httpd",
            ports_conf: None,
            listen_files: &["/etc/httpd/conf/httpd.conf", "/etc/httpd/conf.d/ssl.conf"],
            conf_d_include: None,
            global_conf: "/etc/httpd/conf.d/neximus.conf",
            global_link: None,
            sites_dir: "/etc/httpd/neximus/sites",
            sites_enabled: None,
            default_site: None,
            default_docroot: "/var/www/html",
        },
        Family::Arch => ApacheLayout {
            family,
            bin: "/usr/bin/httpd",
            test: &["/usr/bin/httpd", "-t"],
            user: "http",
            log_dir: "/var/log/httpd",
            ports_conf: None,
            listen_files: &["/etc/httpd/conf/httpd.conf", "/etc/httpd/conf/extra/httpd-ssl.conf"],
            conf_d_include: Some(("/etc/httpd/conf/httpd.conf", "IncludeOptional conf/conf.d/*.conf")),
            global_conf: "/etc/httpd/conf/conf.d/neximus.conf",
            global_link: None,
            sites_dir: "/etc/httpd/neximus/sites",
            sites_enabled: None,
            default_site: None,
            default_docroot: "/srv/http",
        },
    }
}

impl ApacheLayout {
    /// This server's layout (generic Debian in unit tests).
    pub fn host() -> ApacheLayout {
        apache_layout(crate::platform::host().family)
    }

    pub fn vhost_path(&self, name: &str) -> String {
        format!("{}/cockpit-{name}.conf", self.sites_dir)
    }

    /// Debian: the sites-enabled link of a site (None elsewhere: every file of sites_dir is included).
    pub fn vhost_enabled(&self, name: &str) -> Option<String> {
        self.sites_enabled.map(|d| format!("{d}/cockpit-{name}.conf"))
    }

    pub fn log(&self, name: &str, kind: &str) -> String {
        format!("{}/cockpit-{name}.{kind}.log", self.log_dir)
    }

    /// The panel's global files. Debian: ports.conf (replaces Debian's: Apache must never take 80/443 from nginx)
    /// and conf-available/cockpit.conf. RHEL/Arch: one file with the modules, the loopback Listen, the same global
    /// settings and default virtual host, then the sites.
    pub fn base_files(&self) -> Vec<(String, String)> {
        let body = apache_global_body(self.default_docroot);
        if let Some(ports) = self.ports_conf {
            let p = format!("{MARK}\n# Apache only answers nginx, on the loopback.\nListen 127.0.0.1:{APACHE_PORT}\n");
            return vec![(ports.to_string(), p), (self.global_conf.to_string(), format!("{MARK}\n{body}"))];
        }
        let mut s = format!("{MARK}\n# Modules the panel's sites need, when the distribution's configuration does not load them.\n");
        for (id, file) in APACHE_LOAD_MODULES {
            s.push_str(&format!("<IfModule !{id}>\n    LoadModule {id} modules/{file}\n</IfModule>\n"));
        }
        s.push_str(&format!("\n# Apache only answers nginx, on the loopback (the distribution's Listen lines are commented out).\nListen 127.0.0.1:{APACHE_PORT}\n\n"));
        s.push_str(&body);
        s.push_str(&format!("\n# The sites (after the default virtual host)\nIncludeOptional {}/*.conf\n", self.sites_dir));
        vec![(self.global_conf.to_string(), s)]
    }

    /// cockpit-<name>.conf of a site.
    pub fn vhost(&self, site: &SiteSpec) -> String {
        let base = paths::site_dir(&site.owner, &site.name);
        let root = site_root(site);
        let plain: Vec<&String> = site.domains.iter().filter(|d| !d.starts_with("*.")).collect();
        let server_name = plain.first().map(|d| d.to_string()).unwrap_or_else(|| format!("cockpit-{}.invalid", site.name));
        let aliases: Vec<&String> = site.domains.iter().filter(|d| **d != server_name).collect();
        let php = site.kind == SiteKind::Php;
        let mut s = format!("{MARK}\n<VirtualHost 127.0.0.1:{APACHE_PORT}>\n");
        s.push_str(&format!("    ServerName {server_name}\n"));
        if !aliases.is_empty() {
            s.push_str(&format!("    ServerAlias {}\n", aliases.iter().map(|d| d.as_str()).collect::<Vec<_>>().join(" ")));
        }
        s.push_str(&format!("    DocumentRoot {root}\n"));
        s.push_str(&format!("    DirectoryIndex {}index.html index.htm\n", if php { "index.php " } else { "" }));
        s.push_str(&format!("    ErrorLog {}\n", self.log(&site.name, "error")));
        s.push_str(&format!("    CustomLog {} combined\n", self.log(&site.name, "access")));
        s.push_str(&format!(
            "    <Directory {base}>\n        Options -Indexes -ExecCGI +SymLinksIfOwnerMatch\n        AllowOverride AuthConfig FileInfo Indexes Limit Options=Indexes,SymLinksIfOwnerMatch,MultiViews\n        Require all granted\n    </Directory>\n"
        ));
        s.push_str("    <FilesMatch \"^\\.(ht|user\\.ini|env|git)\">\n        Require all denied\n    </FilesMatch>\n");
        if self.family != Family::Debian {
            // Remi / AppStream PHP-FPM packages drop conf.d/php*.conf, which hands every .php/.phar of every virtual
            // host to their shared www pool (running as the web user, able to read all tenants): never here.
            s.push_str("    <FilesMatch \"\\.(php[0-9]?|phtml|phar)$\">\n        SetHandler None\n    </FilesMatch>\n");
        }
        if php {
            let sock = paths::php_socket(&site.name);
            let timeout = site.php.max_execution_time.max(30) + 30;
            s.push_str(&format!(
                "    <FilesMatch \"\\.php$\">\n        <If \"-f %{{REQUEST_FILENAME}}\">\n            SetHandler \"proxy:unix:{sock}|fcgi://cockpit-{n}\"\n        </If>\n    </FilesMatch>\n    <Proxy \"fcgi://cockpit-{n}\">\n        ProxySet timeout={timeout}\n    </Proxy>\n",
                n = site.name
            ));
        }
        s.push_str("</VirtualHost>\n");
        s
    }
}

/// Global settings + the default virtual host (identical on every family but the document root).
fn apache_global_body(docroot: &str) -> String {
    format!(
        "ServerTokens Prod\n\
ServerSignature Off\n\
TraceEnable Off\n\
# real client IPs: nginx sends them; only trusted from the loopback\n\
RemoteIPHeader X-Forwarded-For\n\
RemoteIPInternalProxy 127.0.0.1 ::1\n\
# TLS ends at nginx\n\
SetEnvIf X-Forwarded-Proto \"^https$\" HTTPS=on\n\
\n\
# First virtual host = default: unknown host names are refused; server status for the panel (local only)\n\
<VirtualHost 127.0.0.1:{APACHE_PORT}>\n\
    ServerName {APACHE_DEFAULT_HOST}\n\
    DocumentRoot {docroot}\n\
    <Location />\n\
        Require all denied\n\
    </Location>\n\
    <Location /server-status>\n\
        SetHandler server-status\n\
        Require local\n\
    </Location>\n\
</VirtualHost>\n"
    )
}

/// Comment out every active `Listen` line (RHEL/Arch main config: `Listen 80` would take nginx's port). Idempotent.
pub fn apache_disable_listen(text: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        if is_listen(line) {
            out.push(format!("# {}    (off: Neximus Cockpit, Apache only answers nginx on 127.0.0.1:{APACHE_PORT})", line.trim()));
        } else {
            out.push(line.to_string());
        }
    }
    let mut s = out.join("\n");
    if text.ends_with('\n') {
        s.push('\n');
    }
    s
}

fn is_listen(line: &str) -> bool {
    let t = line.trim_start();
    t.len() > 6 && t[..6].eq_ignore_ascii_case("listen") && t[6..].starts_with(|c: char| c.is_whitespace())
}

/// Addresses of the active `Listen` lines of a config file.
pub fn apache_listens(text: &str) -> Vec<String> {
    text.lines().filter(|l| is_listen(l)).filter_map(|l| l.split_whitespace().nth(1).map(String::from)).collect()
}

/// `text` with `line` appended when no line is that line already (Arch: httpd.conf must include conf/conf.d).
pub fn apache_ensure_line(text: &str, line: &str) -> String {
    if text.lines().any(|l| l.trim() == line) {
        return text.to_string();
    }
    let mut s = text.to_string();
    if !s.is_empty() && !s.ends_with('\n') {
        s.push('\n');
    }
    s.push_str(&format!("\n# Neximus Cockpit (Apache behind nginx)\n{line}\n"));
    s
}

pub fn apache_vhost_path(name: &str) -> String {
    ApacheLayout::host().vhost_path(name)
}

pub fn apache_log(name: &str, kind: &str) -> String {
    ApacheLayout::host().log(name, kind)
}

/// This server's global Apache files (see `ApacheLayout::base_files`).
pub fn apache_base_files() -> Vec<(String, String)> {
    ApacheLayout::host().base_files()
}

/// A site's Apache virtual host on this server.
pub fn apache_vhost(site: &SiteSpec) -> String {
    ApacheLayout::host().vhost(site)
}

// ---------------------------------------------------------------------------------------------- OpenLiteSpeed

pub fn ols_vhost_dir(name: &str) -> String {
    format!("{OLS_VHOSTS}/cockpit-{name}")
}

pub fn ols_vhconf_path(name: &str) -> String {
    format!("{}/vhconf.conf", ols_vhost_dir(name))
}

/// Sidecar next to the vhconf: what the main config needs to map the site (rebuilt from all of them).
pub fn ols_meta_path(name: &str) -> String {
    format!("{}/cockpit.json", ols_vhost_dir(name))
}

pub fn ols_log(name: &str, kind: &str) -> String {
    format!("{OLS_LOG_DIR}/cockpit-{name}.{kind}.log")
}

pub fn ols_cache_dir(name: &str) -> String {
    format!("{OLS_CACHE_DIR}/cockpit-{name}")
}

/// An OpenLiteSpeed site as the main configuration lists it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OlsSite {
    pub name: String,
    pub owner: String,
    pub domains: Vec<String>,
}

impl OlsSite {
    pub fn of(site: &SiteSpec) -> OlsSite {
        OlsSite { name: site.name.clone(), owner: site.owner.clone(), domains: site.domains.clone() }
    }
}

fn ols_quote(v: &str) -> String {
    // values never contain newlines (validated); quote when spaces are inside
    if v.contains(' ') || v.contains(',') {
        format!("\"{v}\"")
    } else {
        v.to_string()
    }
}

/// /usr/local/lsws/conf/vhosts/cockpit-<name>/vhconf.conf on this server.
pub fn ols_vhconf(site: &SiteSpec) -> String {
    ols_vhconf_for(crate::platform::host().family, site)
}

/// The vhconf of a site on a family (only the LSPHP PEAR folder in open_basedir differs).
pub fn ols_vhconf_for(family: Family, site: &SiteSpec) -> String {
    let base = paths::site_dir(&site.owner, &site.name);
    let home = paths::tenant_home(&site.owner);
    let root = site_root(site);
    let php = site.kind == SiteKind::Php;
    let user = paths::linux_user(&site.owner);
    let mut s = format!("{MARK}\ndocRoot                   {root}/\nenableGzip                1\n\n");
    s.push_str(&format!(
        "errorlog {} {{\n  useServer               0\n  logLevel                WARN\n  rollingSize             10M\n  keepDays                7\n}}\n\n",
        ols_log(&site.name, "error")
    ));
    s.push_str(&format!(
        "accesslog {} {{\n  useServer               0\n  logFormat               \"%h %l %u %t \\\"%r\\\" %>s %b \\\"%{{Referer}}i\\\" \\\"%{{User-Agent}}i\\\"\"\n  rollingSize             10M\n  keepDays                7\n}}\n\n",
        ols_log(&site.name, "access")
    ));
    s.push_str(&format!(
        "index {{\n  useServer               0\n  indexFiles              {}index.html, index.htm\n  autoIndex               0\n}}\n\n",
        if php { "index.php, " } else { "" }
    ));
    if php {
        let v = site.php_version.as_deref().unwrap_or("8.3");
        let p = &site.php;
        let mem = (p.memory_limit_mb * 2).max(512);
        s.push_str(&format!(
            "extprocessor lsphp {{\n  type                    lsapi\n  address                 uds://tmp/lshttpd/cockpit-{name}.sock\n  maxConns                {mc}\n  env                     PHP_LSAPI_CHILDREN={mc}\n  env                     LSAPI_AVOID_FORK=200M\n  initTimeout             60\n  retryTimeout            0\n  persistConn             1\n  respBuffer              0\n  autoStart               1\n  path                    {bin}\n  backlog                 100\n  instances               1\n  extUser                 {user}\n  extGroup                {user}\n  runOnStartUp            0\n  memSoftLimit            {mem}M\n  memHardLimit            {mem}M\n  procSoftLimit           400\n  procHardLimit           500\n}}\n\nscripthandler {{\n  add                     lsapi:lsphp php\n}}\n\n",
            name = site.name,
            mc = p.max_children,
            bin = crate::php::lsphp_bin(v),
        ));
        let mut ini: Vec<String> = vec![
            format!("php_admin_value upload_max_filesize {}M", p.upload_max_mb),
            format!("php_admin_value post_max_size {}M", p.upload_max_mb + 1),
            format!("php_admin_value memory_limit {}M", p.memory_limit_mb),
            format!("php_admin_value max_execution_time {}", p.max_execution_time),
            format!("php_admin_flag display_errors {}", if p.display_errors { "on" } else { "off" }),
            "php_admin_flag log_errors on".into(),
            format!("php_admin_value error_log {home}/logs/{}.php-error.log", site.name),
            format!("php_admin_value session.save_path {home}/tmp"),
            format!("php_admin_value upload_tmp_dir {home}/tmp"),
            format!("php_admin_value sys_temp_dir {home}/tmp"),
            "php_admin_value disable_functions passthru,shell_exec,system,proc_open,popen,pcntl_exec".into(),
            format!("php_admin_value max_input_vars {}", p.max_input_vars),
        ];
        if p.open_basedir {
            let pear = lsphp_layout(family, v).pear;
            ini.push(format!("php_admin_value open_basedir {base}/:{home}/tmp/:/tmp/:{pear}/:/dev/urandom"));
        }
        if let Some(tz) = &p.timezone {
            ini.push(format!("php_admin_value date.timezone {tz}"));
        }
        for (k, v) in &p.custom {
            match crate::php::key(k).map(|d| d.kind) {
                Some(crate::php::Kind::Bool) => ini.push(format!("php_admin_flag {k} {}", if v == "On" { "on" } else { "off" })),
                Some(_) => ini.push(format!("php_admin_value {k} {}", ols_quote(v))),
                None => {}
            }
        }
        s.push_str("phpIniOverride  {\n");
        for l in ini {
            s.push_str(&format!("  {l}\n"));
        }
        s.push_str("}\n\n");
    }
    // TLS ends at nginx: tell the application it was HTTPS
    s.push_str("rewrite  {\n  enable                  1\n  autoLoadHtaccess        1\n  rules                   <<<END_rules\nRewriteCond %{HTTP:X-Forwarded-Proto} =https\nRewriteRule .* - [E=HTTPS:on]\n  END_rules\n}\n\n");
    s.push_str(&format!(
        "module cache {{\n  storagePath             {}\n  ls_enabled              {}\n  checkPrivateCache       1\n  checkPublicCache        1\n  enableCache             0\n  enablePrivateCache      0\n}}\n",
        ols_cache_dir(&site.name),
        if site.lscache { 1 } else { 0 }
    ));
    s
}

/// The panel's part of httpd_config.conf: its listener (loopback only), the virtual hosts and their domain map,
/// real-IP trust for nginx, and the group that can read the tenants' sites.
pub fn ols_main_block(sites: &[OlsSite], ctx: &Ctx) -> String {
    let mut sorted = sites.to_vec();
    sorted.sort_by(|a, b| a.name.cmp(&b.name));
    let mut s = format!("{OLS_BEGIN}\n{MARK}\n");
    s.push_str(&format!("group                     {}\n", ctx.web_user));
    s.push_str("useIpInProxyHeader        2\n");
    s.push_str("accessControl  {\n  allow                   ALL, 127.0.0.1T, ::1T\n}\n\n");
    s.push_str(&format!("listener cockpit {{\n  address                 127.0.0.1:{OLS_PORT}\n  secure                  0\n"));
    for site in &sorted {
        s.push_str(&format!("  map                     cockpit-{} {}\n", site.name, site.domains.join(", ")));
    }
    s.push_str("}\n\n");
    for site in &sorted {
        s.push_str(&format!(
            "virtualhost cockpit-{n} {{\n  vhRoot                  {root}/\n  configFile              $SERVER_ROOT/conf/vhosts/cockpit-{n}/vhconf.conf\n  allowSymbolLink         2\n  enableScript            1\n  restrained              1\n  setUIDMode              2\n}}\n\n",
            n = site.name,
            root = paths::site_dir(&site.owner, &site.name)
        ));
    }
    s.push_str(OLS_END);
    s.push('\n');
    s
}

/// Top-level blocks and keys of httpd_config.conf the panel owns: other listeners (the stock one binds *:8088),
/// the stock virtual hosts and templates bound to them, and the keys set in the cockpit block.
fn ols_foreign(line: &str) -> bool {
    let t = line.trim_start();
    // "accessControl{" and "listener Default{" both occur in the stock file
    let word = t.split(|c: char| c.is_whitespace() || c == '{').next().unwrap_or("");
    matches!(word, "listener" | "virtualhost" | "vhTemplate" | "accessControl" | "group" | "useIpInProxyHeader")
}

/// Merge the cockpit block into httpd_config.conf: everything outside the block is kept except other listeners,
/// virtual hosts, templates, and the keys the block sets.
pub fn ols_merge_main(existing: &str, block: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut depth: i32 = 0;
    let mut skipping = false;
    let mut in_ours = false;
    for line in existing.lines() {
        let t = line.trim();
        if in_ours {
            if t == OLS_END {
                in_ours = false;
            }
            continue;
        }
        if depth == 0 && t == OLS_BEGIN {
            in_ours = true;
            continue;
        }
        let opens = line.matches('{').count() as i32;
        let closes = line.matches('}').count() as i32;
        if depth == 0 && !skipping && ols_foreign(line) {
            if opens > closes {
                skipping = true;
                depth += opens - closes;
            }
            // a one-line key (group nobody) or a block that closes on the same line: dropped
            continue;
        }
        if skipping {
            depth += opens - closes;
            if depth <= 0 {
                depth = 0;
                skipping = false;
            }
            continue;
        }
        depth = (depth + opens - closes).max(0);
        out.push(line.to_string());
    }
    while out.last().is_some_and(|l| l.trim().is_empty()) {
        out.pop();
    }
    let mut text = out.join("\n");
    text.push_str("\n\n");
    text.push_str(block);
    text
}

/// admin_config.conf: the WebAdmin console listens on the loopback only.
pub fn ols_admin_localhost(text: &str) -> String {
    let mut out = Vec::new();
    for line in text.lines() {
        let t = line.trim_start();
        if t.starts_with("address") {
            let port = t.rsplit(':').next().map(|p| p.trim()).filter(|p| p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty()).unwrap_or("7080");
            let indent = &line[..line.len() - t.len()];
            out.push(format!("{indent}address                 127.0.0.1:{port}"));
        } else {
            out.push(line.to_string());
        }
    }
    let mut s = out.join("\n");
    s.push('\n');
    s
}

/// Addresses a listener of an OpenLiteSpeed config binds (to verify nothing public is left).
pub fn ols_listen_addresses(text: &str) -> Vec<String> {
    text.lines().filter_map(|l| l.trim_start().strip_prefix("address")).map(|a| a.trim().to_string()).collect()
}

pub fn is_loopback_address(addr: &str) -> bool {
    addr.starts_with("127.0.0.1:") || addr.starts_with("[::1]:") || addr.starts_with("uds://")
}

// ---------------------------------------------------------------------------------------------- LSPHP layout

/// Where an LSPHP build keeps its configuration. The binaries are /usr/local/lsws/lsphp<XY>/bin/{lsphp,php} on every
/// family (`php::lsphp_bin`/`lsphp_cli`); the configuration differs:
/// - Debian (LiteSpeed apt repo): etc/php/<v>/litespeed/php.ini, modules in etc/php/<v>/mods-available;
/// - RHEL (LiteSpeed RPM repo, verified on EL9 with lsphp83): etc/php.ini, modules in etc/php.d (NN-name.ini).
///
/// Arch has no LSPHP (`Feature::Lsphp`); it keeps the Debian paths so nothing panics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LsphpLayout {
    pub ini: String,
    pub mods_dir: String,
    /// the panel's drop-in (99-cockpit.ini, loaded last)
    pub dropin: String,
    /// PEAR folder allowed under open_basedir (no trailing slash)
    pub pear: String,
}

pub fn lsphp_layout(family: Family, version: &str) -> LsphpLayout {
    match family {
        Family::Rhel => {
            let dir = crate::php::lsphp_dir(version);
            let mods = format!("{dir}/etc/php.d");
            LsphpLayout { ini: format!("{dir}/etc/php.ini"), dropin: format!("{mods}/{}", crate::php::DROPIN), mods_dir: mods, pear: format!("{dir}/share/pear") }
        }
        // Debian: /usr/share/php as before the port (render::pear_dir)
        Family::Debian | Family::Arch => LsphpLayout {
            ini: crate::php::lsphp_ini(version),
            mods_dir: crate::php::lsphp_mods_dir(version),
            dropin: crate::php::lsphp_dropin(version),
            pear: crate::render::pear_dir(&crate::platform::host_php(), Some(version)),
        },
    }
}

/// PECL extensions: `lsphp<XY>-pecl-<ext>` in the RPM repository (Debian: `lsphp<XY>-<ext>`).
const LSPHP_RPM_PECL: &[&str] = &[
    "redis", "imagick", "memcached", "apcu", "igbinary", "msgpack", "mailparse", "mongodb", "yaml", "ssh2", "uuid", "amqp", "ds", "http", "raphf", "grpc", "protobuf", "xdebug", "swoole", "maxminddb",
];

/// Package of an LSPHP extension on a family (`php::lsphp_package` is the Debian name). RHEL: PECL ones are
/// `lsphp83-pecl-redis`, MySQL is `lsphp83-mysqlnd`; curl, sqlite3, xsl, bz2 are built into lsphp83/-common
/// (their names below are simply not in the repository, so they show as unavailable).
pub fn lsphp_ext_package(family: Family, version: &str, ext: &str) -> String {
    let t = crate::php::lsphp_tag(version);
    match family {
        Family::Rhel if LSPHP_RPM_PECL.contains(&ext) => format!("lsphp{t}-pecl-{ext}"),
        Family::Rhel if ext == "mysql" => format!("lsphp{t}-mysqlnd"),
        _ => format!("lsphp{t}-{ext}"),
    }
}

/// Packages tried when installing an LSPHP version (base set first; the agent keeps the ones the repository has).
/// Debian: exactly the list of agent/src/engines.rs before the port.
pub fn lsphp_install_candidates(family: Family, version: &str) -> Vec<String> {
    let t = crate::php::lsphp_tag(version);
    match family {
        Family::Rhel => {
            let mut v: Vec<String> = ["", "-common", "-mysqlnd", "-intl", "-opcache", "-mbstring", "-xml", "-gd", "-zip", "-pdo", "-bcmath", "-soap", "-process", "-sodium", "-imap", "-pgsql"].iter().map(|s| format!("lsphp{t}{s}")).collect();
            v.extend(["redis", "imagick", "memcached", "igbinary"].iter().map(|e| lsphp_ext_package(family, version, e)));
            v
        }
        Family::Debian | Family::Arch => {
            let mut v = ["", "-common", "-mysql", "-curl", "-intl", "-opcache"].iter().map(|s| format!("lsphp{t}{s}")).collect::<Vec<_>>();
            v.extend(["imap", "redis", "imagick", "memcached", "igbinary", "sqlite3", "pgsql"].iter().map(|e| format!("lsphp{t}-{e}")));
            v
        }
    }
}

// ---------------------------------------------------------------------------------------------- LiteSpeed RPM repo

/// /etc/yum.repos.d/litespeed.repo as LiteSpeed's own setup script (repo.litespeed.sh) writes it, over HTTPS: the
/// stable and update repositories of EL<major>, signed. EL10 has its own key (RPM-GPG-KEY-litespeed2025).
pub const LITESPEED_REPO_FILE: &str = "/etc/yum.repos.d/litespeed.repo";
pub const LITESPEED_GPG_FILE: &str = "/etc/pki/rpm-gpg/RPM-GPG-KEY-litespeed";

pub fn litespeed_gpg_url(major: u32) -> &'static str {
    if major > 9 {
        "https://rpms.litespeedtech.com/centos/RPM-GPG-KEY-litespeed2025"
    } else {
        "https://rpms.litespeedtech.com/centos/RPM-GPG-KEY-litespeed"
    }
}

pub fn litespeed_repo_file(major: u32) -> String {
    let key = format!("file://{LITESPEED_GPG_FILE}");
    format!(
        "{MARK}\n[litespeed]\nname=LiteSpeed Tech Repository for EL {major} - x86_64\nbaseurl=https://rpms.litespeedtech.com/centos/{major}/x86_64/\nenabled=1\ngpgcheck=1\ngpgkey={key}\n\n[litespeed-update]\nname=LiteSpeed Tech Update Repository for EL {major} - x86_64\nbaseurl=https://rpms.litespeedtech.com/centos/{major}/update/x86_64/\nenabled=1\ngpgcheck=1\ngpgkey={key}\n"
    )
}

// ---------------------------------------------------------------------------------------------- status

/// Live numbers of an engine (null fields when unknown).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct EngineStats {
    pub workers_busy: Option<u64>,
    pub workers_idle: Option<u64>,
    pub requests_per_sec: Option<f64>,
    pub connections: Option<u64>,
}

/// Apache `/server-status?auto`.
pub fn parse_apache_status(text: &str) -> EngineStats {
    let mut s = EngineStats::default();
    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else { continue };
        let v = v.trim();
        match k.trim() {
            "BusyWorkers" => s.workers_busy = v.parse().ok(),
            "IdleWorkers" => s.workers_idle = v.parse().ok(),
            "ReqPerSec" => s.requests_per_sec = v.parse().ok(),
            "ConnsTotal" => s.connections = v.parse().ok(),
            _ => {}
        }
    }
    s
}

/// "KEY: v, KEY2: v2" pairs of one .rtreport line.
fn pairs(line: &str) -> Vec<(String, String)> {
    line.split(',').filter_map(|p| p.split_once(':')).map(|(k, v)| (k.trim().to_string(), v.trim().to_string())).collect()
}

/// OpenLiteSpeed `/tmp/lshttpd/.rtreport` (one file per worker process: call once per file and `add`).
pub fn parse_rtreport(text: &str) -> EngineStats {
    let mut s = EngineStats::default();
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("MAXCONN") || t.starts_with("PLAINCONN") {
            let p = pairs(t);
            let get = |k: &str| p.iter().find(|x| x.0 == k).and_then(|x| x.1.parse::<u64>().ok());
            let plain = get("PLAINCONN").unwrap_or(0);
            let ssl = get("SSLCONN").unwrap_or(0);
            s.connections = Some(plain + ssl);
            s.workers_idle = get("IDLECONN");
        } else if let Some(rest) = t.strip_prefix("REQ_RATE []:") {
            let p = pairs(rest);
            let get = |k: &str| p.iter().find(|x| x.0 == k).map(|x| x.1.clone());
            s.workers_busy = get("REQ_PROCESSING").and_then(|v| v.parse().ok());
            s.requests_per_sec = get("REQ_PER_SEC").and_then(|v| v.parse().ok());
        }
    }
    s
}

impl EngineStats {
    pub fn add(&mut self, o: &EngineStats) {
        fn sum<T: std::ops::Add<Output = T> + Copy>(a: Option<T>, b: Option<T>) -> Option<T> {
            match (a, b) {
                (Some(x), Some(y)) => Some(x + y),
                (x, None) => x,
                (None, y) => y,
            }
        }
        self.workers_busy = sum(self.workers_busy, o.workers_busy);
        self.workers_idle = sum(self.workers_idle, o.workers_idle);
        self.requests_per_sec = sum(self.requests_per_sec, o.requests_per_sec);
        self.connections = sum(self.connections, o.connections);
    }
}

// ---------------------------------------------------------------------------------------------- health decisions

/// One HTTP probe of a domain through nginx (status 0 = no answer).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Probe {
    pub domain: String,
    pub status: u16,
    pub size: u64,
}

fn class(status: u16) -> u16 {
    status / 100
}

/// What got worse between two rounds of probes (empty = the switch is fine): a domain that answered before and now
/// gives 5xx or nothing, or a 2xx/3xx that became 4xx.
pub fn health_regressions(before: &[Probe], after: &[Probe]) -> Vec<String> {
    let mut out = Vec::new();
    for b in before {
        let Some(a) = after.iter().find(|a| a.domain == b.domain) else { continue };
        let was_ok = b.status != 0 && class(b.status) != 5;
        let broken = a.status == 0 || class(a.status) == 5;
        let lost = matches!(class(b.status), 2 | 3) && class(a.status) == 4;
        if (was_ok && broken) || lost {
            out.push(format!("{}: {} → {}", b.domain, show(b.status), show(a.status)));
        }
    }
    out
}

fn show(status: u16) -> String {
    if status == 0 {
        "no answer".into()
    } else {
        status.to_string()
    }
}

/// An .htaccess change broke the site when a domain that did not answer 500 before does now.
pub fn htaccess_broke(before: &[Probe], after: &[Probe]) -> Vec<String> {
    let mut out = Vec::new();
    for a in after {
        let prev = before.iter().find(|b| b.domain == a.domain).map(|b| b.status).unwrap_or(0);
        if a.status == 500 && prev != 500 {
            out.push(format!("{}: {} → 500", a.domain, show(prev)));
        }
    }
    out
}

/// Domains worth probing (wildcards cannot be requested), at most 10.
pub fn probe_domains(domains: &[String]) -> Vec<String> {
    domains.iter().filter(|d| !d.starts_with("*.")).take(10).cloned().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spec::*;

    fn site(engine: Engine) -> SiteSpec {
        SiteSpec {
            id: 1,
            name: "blog".into(),
            owner: "budi".into(),
            kind: SiteKind::Php,
            domains: vec!["blog.example.com".into(), "www.blog.example.com".into()],
            web_root: "public_html".into(),
            php_version: Some("8.3".into()),
            preset: Preset::Wordpress,
            php: PhpSettings::default(),
            tls: Tls { cert: Some("blog".into()), letsencrypt: true, force_https: true, http2: true, hsts: true },
            rewrite: String::new(),
            enabled: true,
            client_max_body_mb: None,
            waf: Default::default(),
            engine,
            lscache: engine == Engine::Ols,
            hardening: Default::default(),
            app: None,
        }
    }

    #[test]
    fn apache_renders() {
        let s = site(Engine::Apache);
        s.check().unwrap();
        let v = apache_vhost(&s);
        assert!(v.contains("<VirtualHost 127.0.0.1:8081>"));
        assert!(v.contains("ServerName blog.example.com"));
        assert!(v.contains("ServerAlias www.blog.example.com"));
        assert!(v.contains("DocumentRoot /var/www/users/budi/sites/blog/public_html"));
        assert!(v.contains("proxy:unix:/run/php/cockpit-blog.sock|fcgi://cockpit-blog"));
        assert!(v.contains("ProxySet timeout=90"));
        assert!(v.contains("+SymLinksIfOwnerMatch"));
        assert!(!v.contains("FollowSymLinks"));
        assert!(v.contains("/var/log/apache2/cockpit-blog.error.log"));
        let mut st = s.clone();
        st.kind = SiteKind::Static;
        assert!(!apache_vhost(&st).contains("proxy:unix"));
        let mut w = s.clone();
        w.domains = vec!["*.wild.example.com".into()];
        let wv = apache_vhost(&w);
        assert!(wv.contains("ServerName cockpit-blog.invalid"));
        assert!(wv.contains("ServerAlias *.wild.example.com"));
        let base = apache_base_files();
        assert!(base[0].1.contains("Listen 127.0.0.1:8081"));
        assert!(!base[0].1.contains("Listen 80"));
        assert!(base[1].1.contains("RemoteIPInternalProxy 127.0.0.1"));
        assert!(base[1].1.contains("Require local"));
    }

    #[test]
    fn ols_renders() {
        let s = site(Engine::Ols);
        s.check().unwrap();
        let v = ols_vhconf(&s);
        assert!(v.contains("docRoot                   /var/www/users/budi/sites/blog/public_html/"));
        assert!(v.contains("path                    /usr/local/lsws/lsphp83/bin/lsphp"));
        assert!(v.contains("extUser                 cp-budi"));
        assert!(v.contains("add                     lsapi:lsphp php"));
        assert!(v.contains("php_admin_value memory_limit 256M"));
        assert!(v.contains("autoLoadHtaccess        1"));
        assert!(v.contains("ls_enabled              1"));
        assert!(v.contains("storagePath             /var/cache/lsws/cockpit-blog"));
        assert!(v.contains("[E=HTTPS:on]"));
        // balanced braces
        assert_eq!(v.matches('{').count(), v.matches('}').count());
        let ctx = Ctx { web_user: "nginx".into(), ..Ctx::default() };
        let b = ols_main_block(&[OlsSite::of(&s)], &ctx);
        assert!(b.contains("address                 127.0.0.1:8088"));
        assert!(b.contains("map                     cockpit-blog blog.example.com, www.blog.example.com"));
        assert!(b.contains("virtualhost cockpit-blog {"));
        assert!(b.contains("group                     nginx"));
        assert!(b.contains("127.0.0.1T"));
        // a PHP version LSPHP does not have
        let mut old = s.clone();
        old.php_version = Some("7.4".into());
        assert!(old.check().is_err());
        // LSCache only on OpenLiteSpeed
        let mut a = site(Engine::Apache);
        a.lscache = true;
        assert!(a.check().is_err());
    }

    #[test]
    fn apache_layouts() {
        // Debian: the paths and files of before the port
        let d = apache_layout(Family::Debian);
        assert_eq!(d, ApacheLayout::host());
        assert_eq!(d.vhost_path("blog"), "/etc/apache2/sites-available/cockpit-blog.conf");
        assert_eq!(d.vhost_enabled("blog").as_deref(), Some("/etc/apache2/sites-enabled/cockpit-blog.conf"));
        assert_eq!(d.log("blog", "error"), "/var/log/apache2/cockpit-blog.error.log");
        assert_eq!(d.test, ["/usr/sbin/apache2ctl", "-t"]);
        assert_eq!(d.user, "www-data");
        let db = d.base_files();
        assert_eq!(db.iter().map(|x| x.0.as_str()).collect::<Vec<_>>(), [APACHE_PORTS_CONF, APACHE_COCKPIT_CONF]);
        assert!(!db[1].1.contains("LoadModule") && !db[1].1.contains("IncludeOptional"));
        assert!(db[1].1.contains("DocumentRoot /var/www/html"));
        let s = site(Engine::Apache);
        assert!(!d.vhost(&s).contains("SetHandler None"));

        // RHEL: httpd layout
        let r = apache_layout(Family::Rhel);
        assert_eq!(r.vhost_path("blog"), "/etc/httpd/neximus/sites/cockpit-blog.conf");
        assert_eq!(r.vhost_enabled("blog"), None);
        assert_eq!(r.log("blog", "access"), "/var/log/httpd/cockpit-blog.access.log");
        assert_eq!(r.test, ["/usr/sbin/httpd", "-t"]);
        assert_eq!(r.bin, "/usr/sbin/httpd");
        assert_eq!(r.user, "apache");
        assert!(r.listen_files.contains(&"/etc/httpd/conf/httpd.conf"));
        assert!(r.conf_d_include.is_none() && r.ports_conf.is_none() && r.global_link.is_none() && r.default_site.is_none());
        let rb = r.base_files();
        assert_eq!(rb.len(), 1);
        assert_eq!(rb[0].0, "/etc/httpd/conf.d/neximus.conf");
        let g = &rb[0].1;
        assert!(g.contains("<IfModule !proxy_fcgi_module>\n    LoadModule proxy_fcgi_module modules/mod_proxy_fcgi.so\n</IfModule>"));
        assert!(g.contains("LoadModule remoteip_module modules/mod_remoteip.so"));
        assert!(g.contains("Listen 127.0.0.1:8081"));
        assert_eq!(apache_listens(g), ["127.0.0.1:8081"]);
        assert!(g.contains("RemoteIPInternalProxy 127.0.0.1 ::1"));
        // the default virtual host comes before the sites
        let def = g.find("ServerName cockpit-default.invalid").unwrap();
        let inc = g.find("IncludeOptional /etc/httpd/neximus/sites/*.conf").unwrap();
        assert!(def < inc);
        // modules are loaded before RemoteIP directives use them
        assert!(g.find("remoteip_module").unwrap() < g.find("RemoteIPHeader").unwrap());
        let v = r.vhost(&s);
        assert!(v.contains("ErrorLog /var/log/httpd/cockpit-blog.error.log"));
        assert!(v.contains("proxy:unix:/run/php/cockpit-blog.sock|fcgi://cockpit-blog"));
        // the distribution's shared PHP handler is switched off before the site's own
        let none = v.find("SetHandler None").unwrap();
        assert!(none < v.find("proxy:unix:").unwrap());
        let mut st = s.clone();
        st.kind = SiteKind::Static;
        let sv = r.vhost(&st);
        assert!(sv.contains("SetHandler None") && !sv.contains("proxy:unix"));
        // same body as Debian apart from the RHEL additions
        assert_eq!(d.vhost(&s).replace("/var/log/apache2/", "/var/log/httpd/"), v.replace("    <FilesMatch \"\\.(php[0-9]?|phtml|phar)$\">\n        SetHandler None\n    </FilesMatch>\n", ""));

        // Arch: apache package, conf/conf.d, user http
        let a = apache_layout(Family::Arch);
        assert_eq!(a.bin, "/usr/bin/httpd");
        assert_eq!(a.test, ["/usr/bin/httpd", "-t"]);
        assert_eq!(a.user, "http");
        assert_eq!(a.vhost_path("blog"), "/etc/httpd/neximus/sites/cockpit-blog.conf");
        assert_eq!(a.conf_d_include, Some(("/etc/httpd/conf/httpd.conf", "IncludeOptional conf/conf.d/*.conf")));
        let ab = a.base_files();
        assert_eq!(ab[0].0, "/etc/httpd/conf/conf.d/neximus.conf");
        assert!(ab[0].1.contains("DocumentRoot /srv/http"));
        assert!(a.vhost(&s).contains("SetHandler None"));
    }

    #[test]
    fn apache_listen_edits() {
        let conf = "ServerRoot \"/etc/httpd\"\n#Listen 12.34.56.78:80\nListen 80\n  listen 443 https\nListenBacklog 511\nInclude conf.modules.d/*.conf\n";
        let off = apache_disable_listen(conf);
        assert!(apache_listens(&off).is_empty(), "{off}");
        assert!(off.contains("# Listen 80    (off: Neximus Cockpit"));
        assert!(off.contains("ListenBacklog 511"));
        assert!(off.contains("#Listen 12.34.56.78:80\n"));
        assert!(off.ends_with('\n'));
        assert_eq!(apache_disable_listen(&off), off);
        assert_eq!(apache_listens(conf), ["80", "443"]);
        let inc = "IncludeOptional conf/conf.d/*.conf";
        let with = apache_ensure_line("Listen 80\n", inc);
        assert!(with.ends_with(&format!("{inc}\n")));
        assert_eq!(apache_ensure_line(&with, inc), with);
        assert_eq!(apache_ensure_line("x\n    IncludeOptional conf/conf.d/*.conf\n", inc), "x\n    IncludeOptional conf/conf.d/*.conf\n");
    }

    #[test]
    fn lsphp_layouts() {
        let d = lsphp_layout(Family::Debian, "8.3");
        assert_eq!(d.ini, "/usr/local/lsws/lsphp83/etc/php/8.3/litespeed/php.ini");
        assert_eq!(d.mods_dir, "/usr/local/lsws/lsphp83/etc/php/8.3/mods-available");
        assert_eq!(d.dropin, "/usr/local/lsws/lsphp83/etc/php/8.3/mods-available/99-cockpit.ini");
        assert_eq!(d.pear, "/usr/share/php");
        let r = lsphp_layout(Family::Rhel, "8.3");
        assert_eq!(r.ini, "/usr/local/lsws/lsphp83/etc/php.ini");
        assert_eq!(r.mods_dir, "/usr/local/lsws/lsphp83/etc/php.d");
        assert_eq!(r.dropin, "/usr/local/lsws/lsphp83/etc/php.d/99-cockpit.ini");
        assert_eq!(r.pear, "/usr/local/lsws/lsphp83/share/pear");
        assert_eq!(lsphp_ext_package(Family::Debian, "8.3", "redis"), "lsphp83-redis");
        assert_eq!(lsphp_ext_package(Family::Rhel, "8.3", "redis"), "lsphp83-pecl-redis");
        assert_eq!(lsphp_ext_package(Family::Rhel, "8.4", "mysql"), "lsphp84-mysqlnd");
        assert_eq!(lsphp_ext_package(Family::Rhel, "8.3", "intl"), "lsphp83-intl");
        // Debian: the list of before the port
        assert_eq!(
            lsphp_install_candidates(Family::Debian, "8.3"),
            ["lsphp83", "lsphp83-common", "lsphp83-mysql", "lsphp83-curl", "lsphp83-intl", "lsphp83-opcache", "lsphp83-imap", "lsphp83-redis", "lsphp83-imagick", "lsphp83-memcached", "lsphp83-igbinary", "lsphp83-sqlite3", "lsphp83-pgsql"]
        );
        let rc = lsphp_install_candidates(Family::Rhel, "8.3");
        assert_eq!(rc[0], "lsphp83");
        assert!(rc.contains(&"lsphp83-mysqlnd".to_string()) && rc.contains(&"lsphp83-pecl-redis".to_string()));
        assert!(!rc.iter().any(|p| p == "lsphp83-curl" || p == "lsphp83-mysql"));
        // OLS vhconf: only the PEAR folder differs
        let s = site(Engine::Ols);
        assert!(ols_vhconf_for(Family::Debian, &s).contains(":/tmp/:/usr/share/php/:/dev/urandom"));
        assert_eq!(ols_vhconf(&s), ols_vhconf_for(Family::Debian, &s));
        assert!(ols_vhconf_for(Family::Rhel, &s).contains(":/tmp/:/usr/local/lsws/lsphp83/share/pear/:/dev/urandom"));
    }

    #[test]
    fn litespeed_repo() {
        let r = litespeed_repo_file(9);
        assert!(r.contains("baseurl=https://rpms.litespeedtech.com/centos/9/x86_64/"));
        assert!(r.contains("baseurl=https://rpms.litespeedtech.com/centos/9/update/x86_64/"));
        assert_eq!(r.matches("gpgcheck=1").count(), 2);
        assert!(r.contains("gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-litespeed\n"));
        assert!(litespeed_repo_file(8).contains("/centos/8/x86_64/"));
        assert!(litespeed_gpg_url(10).ends_with("RPM-GPG-KEY-litespeed2025"));
        assert!(litespeed_gpg_url(9).ends_with("RPM-GPG-KEY-litespeed"));
    }

    const STOCK: &str = "serverName\nuser                      nobody\ngroup                     nogroup\npriority                  0\n\naccessControl{\n  allow                   ALL\n}\n\nextprocessor lsphp {\n  type                    lsapi\n  address                 uds://tmp/lshttpd/lsphp.sock\n}\n\nmodule cache {\n  ls_enabled              1\n  checkPrivateCache       1\n}\n\nlistener Default{\n  address                 *:8088\n  secure                  0\n  map                     Example *\n}\n\nvhTemplate centralConfigLog {\n  templateFile            conf/templates/ccl.conf\n  listeners               Default\n}\n\nvirtualhost Example {\n  vhRoot                  Example/\n  configFile              conf/vhosts/Example/vhconf.conf\n}\n";

    #[test]
    fn ols_main_merge() {
        let ctx = Ctx { web_user: "nginx".into(), ..Ctx::default() };
        let block = ols_main_block(&[OlsSite { name: "blog".into(), owner: "budi".into(), domains: vec!["blog.example.com".into()] }], &ctx);
        let merged = ols_merge_main(STOCK, &block);
        // stock listener, vhost, template, group and accessControl gone; everything else kept
        assert!(!merged.contains("*:8088"));
        assert!(!merged.contains("virtualhost Example"));
        assert!(!merged.contains("vhTemplate"));
        assert!(!merged.contains("nogroup"));
        assert!(merged.contains("user                      nobody"));
        assert!(merged.contains("extprocessor lsphp {"));
        assert!(merged.contains("module cache {"));
        assert_eq!(merged.matches("accessControl").count(), 1);
        assert!(ols_listen_addresses(&merged).iter().all(|a| is_loopback_address(a)), "{:?}", ols_listen_addresses(&merged));
        assert_eq!(merged.matches('{').count(), merged.matches('}').count());
        // idempotent: merging again replaces the block, never duplicates it
        let again = ols_merge_main(&merged, &block);
        assert_eq!(again, merged);
        assert_eq!(again.matches(OLS_BEGIN).count(), 1);
        // an empty site list still listens (for the health check) and maps nothing
        let empty = ols_merge_main(STOCK, &ols_main_block(&[], &ctx));
        assert!(empty.contains("listener cockpit {"));
        assert!(!empty.contains("map "));
    }

    #[test]
    fn ols_admin() {
        let a = ols_admin_localhost("listener adminListener{\n  address                 *:7080\n  secure                  1\n}\n");
        assert!(a.contains("address                 127.0.0.1:7080"));
        assert!(!a.contains("*:7080"));
        assert!(ols_listen_addresses(&a).iter().all(|x| is_loopback_address(x)));
    }

    #[test]
    fn status_parsers() {
        let a = parse_apache_status("Total Accesses: 152\nTotal kBytes: 300\nReqPerSec: .123\nBusyWorkers: 2\nIdleWorkers: 48\nConnsTotal: 3\nScoreboard: __W_\n");
        assert_eq!(a.workers_busy, Some(2));
        assert_eq!(a.workers_idle, Some(48));
        assert_eq!(a.connections, Some(3));
        assert!((a.requests_per_sec.unwrap() - 0.123).abs() < 1e-9);
        let r = parse_rtreport("VERSION: LiteSpeed Web Server/Open/1.8.2\nUPTIME: 02:15:46\nBPS_IN: 0, BPS_OUT: 0, SSL_BPS_IN: 0, SSL_BPS_OUT: 0\nMAXCONN: 10000, MAXSSL_CONN: 10000, PLAINCONN: 4, AVAILCONN: 9996, IDLECONN: 1, SSLCONN: 0, AVAILSSL: 10000\nREQ_RATE []: REQ_PROCESSING: 3, REQ_PER_SEC: 1.5, TOT_REQS: 152, PUB_CACHE_HITS_PER_SEC: 0.0\nREQ_RATE [cockpit-blog]: REQ_PROCESSING: 1, REQ_PER_SEC: 0.5, TOT_REQS: 10\nEOF\n");
        assert_eq!(r.connections, Some(4));
        assert_eq!(r.workers_busy, Some(3));
        assert_eq!(r.workers_idle, Some(1));
        assert_eq!(r.requests_per_sec, Some(1.5));
        let mut t = r.clone();
        t.add(&r);
        assert_eq!(t.connections, Some(8));
    }

    fn p(d: &str, s: u16) -> Probe {
        Probe { domain: d.into(), status: s, size: 100 }
    }

    #[test]
    fn health() {
        assert!(health_regressions(&[p("a", 200), p("b", 301)], &[p("a", 200), p("b", 301)]).is_empty());
        assert_eq!(health_regressions(&[p("a", 200)], &[p("a", 502)]).len(), 1);
        assert_eq!(health_regressions(&[p("a", 200)], &[p("a", 0)]).len(), 1);
        assert_eq!(health_regressions(&[p("a", 302)], &[p("a", 404)]).len(), 1);
        // already broken before: not the switch's fault
        assert!(health_regressions(&[p("a", 502)], &[p("a", 502)]).is_empty());
        assert!(health_regressions(&[p("a", 404)], &[p("a", 404)]).is_empty());
        // 200 → 301 (an engine redirecting) is fine
        assert!(health_regressions(&[p("a", 200)], &[p("a", 301)]).is_empty());
        assert_eq!(htaccess_broke(&[p("a", 200)], &[p("a", 500)]).len(), 1);
        assert!(htaccess_broke(&[p("a", 500)], &[p("a", 500)]).is_empty());
        assert!(htaccess_broke(&[p("a", 200)], &[p("a", 404)]).is_empty());
        assert_eq!(probe_domains(&["*.x.com".into(), "a.com".into()]), vec!["a.com".to_string()]);
    }
}

/// Writes Apache and OpenLiteSpeed samples for config tests in containers
/// (`COCKPIT_RENDER_DIR=/tmp/x [COCKPIT_FAMILY=rhel|arch] cargo test -p cockpit-proto dump_engine_samples -- --ignored`).
#[cfg(test)]
mod dump {
    use super::*;
    use crate::spec::*;

    #[test]
    #[ignore]
    fn dump_engine_samples() {
        let dir = std::env::var("COCKPIT_RENDER_DIR").expect("COCKPIT_RENDER_DIR");
        let fam = match std::env::var("COCKPIT_FAMILY").as_deref() {
            Ok("rhel") => Family::Rhel,
            Ok("arch") => Family::Arch,
            _ => Family::Debian,
        };
        let l = apache_layout(fam);
        let w = |rel: &str, text: &str| {
            let p = std::path::Path::new(&dir).join(rel.trim_start_matches('/'));
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        };
        let mk = |name: &str, kind: SiteKind, engine: Engine, domains: Vec<&str>| SiteSpec {
            id: 1,
            name: name.into(),
            owner: "budi".into(),
            kind,
            domains: domains.into_iter().map(String::from).collect(),
            web_root: "public_html".into(),
            php_version: Some(std::env::var("COCKPIT_LSPHP").unwrap_or_else(|_| "8.3".into())),
            preset: Preset::Wordpress,
            php: PhpSettings { timezone: Some("Asia/Jakarta".into()), ..Default::default() },
            tls: Tls { cert: Some("demo".into()), letsencrypt: false, force_https: true, http2: true, hsts: true },
            rewrite: String::new(),
            enabled: true,
            client_max_body_mb: None,
            waf: Default::default(),
            engine,
            lscache: engine == Engine::Ols,
            hardening: Default::default(),
            app: None,
        };
        for (p, t) in l.base_files() {
            w(&p, &t);
        }
        let a1 = mk("blog", SiteKind::Php, Engine::Apache, vec!["blog.example.com", "www.blog.example.com"]);
        let a2 = mk("static1", SiteKind::Static, Engine::Apache, vec!["*.wild.example.com"]);
        for s in [&a1, &a2] {
            s.check().unwrap();
            w(&l.vhost_path(&s.name), &l.vhost(s));
        }
        let o1 = mk("shop", SiteKind::Php, Engine::Ols, vec!["shop.example.com"]);
        let o2 = mk("docs", SiteKind::Static, Engine::Ols, vec!["docs.example.com", "www.docs.example.com"]);
        let web_user = match fam {
            Family::Debian => "www-data",
            Family::Rhel => "nginx",
            Family::Arch => "http",
        };
        let ctx = Ctx { web_user: web_user.into(), ..Ctx::default() };
        for s in [&o1, &o2] {
            s.check().unwrap();
            w(&ols_vhconf_path(&s.name), &ols_vhconf_for(fam, s));
        }
        w("/ols/cockpit-block.conf", &ols_main_block(&[OlsSite::of(&o1), OlsSite::of(&o2)], &ctx));
        // with a real stock configuration (COCKPIT_OLS_STOCK = dir with httpd_config.conf and admin_config.conf)
        if let Ok(stock) = std::env::var("COCKPIT_OLS_STOCK") {
            let st = std::path::Path::new(&stock);
            let main = std::fs::read_to_string(st.join("httpd_config.conf")).unwrap();
            let merged = ols_merge_main(&main, &ols_main_block(&[OlsSite::of(&o1), OlsSite::of(&o2)], &ctx));
            assert!(ols_listen_addresses(&merged).iter().all(|a| is_loopback_address(a)), "{:?}", ols_listen_addresses(&merged));
            w(OLS_MAIN_CONF, &merged);
            let admin = std::fs::read_to_string(st.join("admin_config.conf")).unwrap();
            w(OLS_ADMIN_CONF, &ols_admin_localhost(&admin));
        }
        if fam == Family::Rhel {
            let major = std::env::var("COCKPIT_EL").ok().and_then(|v| v.parse().ok()).unwrap_or(9);
            w(LITESPEED_REPO_FILE, &litespeed_repo_file(major));
        }
        // nginx fronts of both engines
        for s in [&a1, &o1] {
            w(&format!("/etc/nginx/neximus/sites/{}.conf", s.name), &crate::render::site_config(s, &crate::render::Ctx::default()));
            for (p, t) in crate::protect::sample_files(&s.name, &s.waf.protection) {
                w(&p, &t);
            }
        }
        for (p, t) in crate::protect::sample_globals() {
            w(&p, &t);
        }
    }
}
