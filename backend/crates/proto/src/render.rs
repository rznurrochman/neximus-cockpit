//! nginx and PHP-FPM file templates (adapted from NeximusAgentCoder netops/nginx.rs and netops/sites.rs).
//! Pure functions: the agent writes their output, the API shows it as a preview.
//!
//! Safety rules baked in:
//! - logs go to /var/log/nginx/cockpit (root-owned), never into a tenant folder: nginx's master opens log files
//!   as root and would follow a tenant's symlink;
//! - `disable_symlinks if_not_owner`: a tenant cannot publish another tenant's file through a symlink;
//! - PHP runs in a pool per site as the tenant's Linux user, with open_basedir on the site folder.
use crate::paths::{self, NGINX_SNIPPETS};
use crate::security::{WafGlobal, WafMode, WafSite};
use crate::spec::{Preset, ProxySpec, SiteKind, SiteSpec, Tls};

pub const MARK: &str = "# Managed by Neximus Cockpit. Changes made here are overwritten.";
pub const LOG_DIR: &str = "/var/log/nginx/cockpit";

#[derive(Debug, Clone)]
pub struct Ctx {
    /// listen on [::] too
    pub ipv6: bool,
    /// nginx >= 1.25.1: `http2 on;` instead of `listen ... http2`
    pub http2_directive: bool,
    /// user nginx workers run as (www-data on Debian packages, nginx on nginx.org packages)
    pub web_user: String,
    /// X-Cockpit-Proxy secret for vhosts that proxy to the API (None until the agent published one)
    pub proxy_secret: Option<String>,
}

impl Default for Ctx {
    fn default() -> Self {
        Ctx { ipv6: true, http2_directive: true, web_user: "www-data".into(), proxy_secret: None }
    }
}

/// A proxy secret is exactly 64 lowercase hex characters (never quoted, never anything else in a config file).
pub fn valid_proxy_secret(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `proxy_set_header X-Cockpit-Proxy "<secret>";` for vhosts in front of the API: the client's own header of that
/// name is replaced by nginx, so only nginx can prove "this request came through me" (the API then trusts X-Real-IP).
pub fn proxy_secret_line(ctx: &Ctx, indent_by: usize) -> String {
    match ctx.proxy_secret.as_deref().filter(|s| valid_proxy_secret(s)) {
        Some(s) => format!("{}proxy_set_header X-Cockpit-Proxy \"{s}\";\n", " ".repeat(indent_by)),
        None => String::new(),
    }
}

/// Upgrade of an existing managed file: insert (or refresh) the X-Cockpit-Proxy header after every
/// `proxy_pass http://127.0.0.1:<api_port>` line. None when nothing changes.
pub fn patch_proxy_secret(conf: &str, api_port: u16, secret: &str) -> Option<String> {
    if !valid_proxy_secret(secret) || !conf.starts_with(MARK) {
        return None;
    }
    let target = format!("proxy_pass http://127.0.0.1:{api_port}");
    let mut out = String::with_capacity(conf.len() + 256);
    let mut lines = conf.split_inclusive('\n').peekable();
    while let Some(line) = lines.next() {
        let t = line.trim_start();
        if t.starts_with("proxy_set_header X-Cockpit-Proxy ") {
            continue; // re-added below its proxy_pass with the current secret
        }
        out.push_str(line);
        let rest = t.strip_prefix(&target).unwrap_or("x");
        if rest.starts_with(';') || rest.starts_with('/') {
            let pad = &line[..line.len() - t.len()];
            if !line.ends_with('\n') {
                out.push('\n');
            }
            out.push_str(&format!("{pad}proxy_set_header X-Cockpit-Proxy \"{secret}\";\n"));
        }
    }
    (out != conf).then_some(out)
}

fn indent(text: &str, n: usize) -> String {
    let pad = " ".repeat(n);
    text.lines().map(|l| if l.trim().is_empty() { String::new() } else { format!("{pad}{l}") }).collect::<Vec<_>>().join("\n")
}

fn server_block(lines: &[String]) -> String {
    format!("server {{\n{}\n}}\n", indent(&lines.join("\n"), 4))
}

fn listens(ctx: &Ctx, tls: &Tls, ssl: bool) -> Vec<String> {
    let port = if ssl { 443 } else { 80 };
    let extra = if !ssl {
        ""
    } else if ctx.http2_directive || !tls.http2 {
        " ssl"
    } else {
        " ssl http2"
    };
    let mut out = vec![format!("listen {port}{extra};")];
    if ctx.ipv6 {
        out.push(format!("listen [::]:{port}{extra};"));
    }
    if ssl && tls.http2 && ctx.http2_directive {
        out.push("http2 on;".into());
    }
    out
}

fn ssl_lines(tls: &Tls) -> Vec<String> {
    let Some(name) = &tls.cert else { return vec![] };
    let (cert, key) = paths::cert_paths(name, tls.letsencrypt);
    let mut out = vec![format!("ssl_certificate {cert};"), format!("ssl_certificate_key {key};"), format!("include {NGINX_SNIPPETS}/ssl.conf;")];
    if tls.hsts {
        out.push("add_header Strict-Transport-Security \"max-age=63072000\" always;".into());
    }
    out
}

/// Access log in the `cockpit_access` format (combined + response time, defined in http/07-protect.conf).
fn logs(name: &str) -> Vec<String> {
    vec![format!("access_log {LOG_DIR}/{name}.access.log {};", crate::protect::LOG_FORMAT), format!("error_log {LOG_DIR}/{name}.error.log warn;")]
}

/// The two server blocks (80, and 443 when there is a certificate) around a body, after `head` (http-level lines
/// of this site only: its protection maps and rate-limit zones, so the file needs nothing but the shared globals).
fn wrap(name: &str, domains: &[String], tls: &Tls, ctx: &Ctx, head: String, body: Vec<String>) -> String {
    let server_name = format!("server_name {};", domains.join(" "));
    let acme = format!("include {NGINX_SNIPPETS}/acme.conf;");
    let has_tls = tls.cert.is_some();
    let mut blocks = Vec::new();

    let mut plain = listens(ctx, tls, false);
    plain.push(server_name.clone());
    plain.extend(logs(name));
    plain.push(acme.clone());
    if has_tls && tls.force_https {
        // not when the visitor is already on https and only Cloudflare ("Flexible") talks plain http to us
        plain.extend(["if ($cockpit_https_redirect) {".to_string(), "    return 301 https://$host$request_uri;".into(), "}".into()]);
    }
    plain.extend(body.clone());
    blocks.push(server_block(&plain));

    if has_tls {
        let mut secure = listens(ctx, tls, true);
        secure.push(server_name);
        secure.extend(logs(name));
        secure.extend(ssl_lines(tls));
        secure.push(acme);
        secure.extend(body);
        blocks.push(server_block(&secure));
    }
    format!("{MARK}\n{head}{}", blocks.join("\n"))
}

fn php_location(site: &SiteSpec) -> Vec<String> {
    vec![
        "location ~ \\.php$ {".into(),
        "    try_files $uri =404;".into(),
        "    fastcgi_split_path_info ^(.+\\.php)(/.+)$;".into(),
        format!("    fastcgi_pass unix:{};", paths::php_socket(&site.name)),
        "    fastcgi_index index.php;".into(),
        "    include fastcgi_params;".into(),
        "    fastcgi_param SCRIPT_FILENAME $realpath_root$fastcgi_script_name;".into(),
        "    fastcgi_param DOCUMENT_ROOT $realpath_root;".into(),
        format!("    fastcgi_read_timeout {}s;", site.php.max_execution_time.max(30)),
        "}".into(),
    ]
}

pub fn site_root(site: &SiteSpec) -> String {
    let base = paths::site_dir(&site.owner, &site.name);
    let web = crate::validate::clean_rel(&site.web_root);
    if web.is_empty() {
        base
    } else {
        format!("{base}/{web}")
    }
}

fn site_body(site: &SiteSpec) -> Vec<String> {
    let php = site.kind == SiteKind::Php;
    let mut b = vec![
        format!("root {};", site_root(site)),
        format!("index {}index.html index.htm;", if php { "index.php " } else { "" }),
        "charset utf-8;".into(),
        "disable_symlinks if_not_owner from=$document_root;".into(),
    ];
    let body_mb = site.client_max_body_mb.unwrap_or(if php { site.php.upload_max_mb } else { 16 });
    b.push(format!("client_max_body_size {body_mb}m;"));
    b.push(format!("include {NGINX_SNIPPETS}/gzip.conf;"));
    b.push("location ~ /\\.(?!well-known/) { deny all; return 404; }".into());
    b.push("location ~ ^/(\\.user\\.ini|\\.htaccess|\\.git|\\.env|\\.svn|composer\\.(json|lock)|LICENSE|README\\.md)$ { return 404; }".into());
    if site.preset == Preset::Wordpress {
        b.push("location ~* /(?:uploads|files)/.*\\.php$ { deny all; }".into());
        b.push("location = /xmlrpc.php { deny all; }".into());
    }
    b.extend(site.hardening.nginx_lines(site.preset == Preset::Wordpress));
    b.push("location ~* \\.(?:css|js|mjs|map|woff2?|ttf|otf|eot|svg|png|jpe?g|gif|webp|avif|ico|mp4|webm|mp3|pdf)$ { expires 30d; access_log off; try_files $uri =404; }".into());

    let custom_root_location = site.rewrite.lines().any(|l| {
        let t = l.trim_start();
        t.starts_with("location / ") || t.starts_with("location /{") || t == "location /"
    });
    if !custom_root_location {
        let fallback = match site.preset {
            Preset::Laravel => "/index.php?$query_string",
            Preset::Wordpress | Preset::Joomla => "/index.php?$args",
            Preset::Drupal => "/index.php?$query_string",
            Preset::Codeigniter => "/index.php?/$request_uri",
            Preset::Spa => "/index.html",
            Preset::None => "=404",
        };
        b.push(format!("location / {{\n    try_files $uri $uri/ {fallback};\n}}"));
    }
    if php {
        b.extend(php_location(site));
    }
    if !site.rewrite.trim().is_empty() {
        b.push("# rewrite rules".into());
        b.push(site.rewrite.trim().to_string());
    }
    b
}

/// nginx in front of Apache / OpenLiteSpeed: same TLS, WAF, ACME and safety rules as an nginx site, everything else
/// proxied to the engine on the loopback (buffered; the read timeout follows PHP's max_execution_time). The site's
/// nginx rewrite rules are not used: .htaccess is the place for them with these engines.
fn backend_body(site: &SiteSpec, port: u16) -> Vec<String> {
    let php = site.kind == SiteKind::Php;
    let body_mb = site.client_max_body_mb.unwrap_or(if php { site.php.upload_max_mb } else { 16 });
    let mut b = vec![format!("client_max_body_size {body_mb}m;")];
    b.push("location ~ /\\.(?!well-known/) { deny all; return 404; }".into());
    b.push("location ~ ^/(\\.user\\.ini|\\.htaccess|\\.git|\\.env|\\.svn|composer\\.(json|lock)|LICENSE|README\\.md)$ { return 404; }".into());
    if site.preset == Preset::Wordpress {
        b.push("location ~* /(?:uploads|files)/.*\\.php$ { deny all; }".into());
        b.push("location = /xmlrpc.php { deny all; }".into());
    }
    b.extend(site.hardening.nginx_lines(site.preset == Preset::Wordpress));
    let timeout = if php { site.php.max_execution_time.max(30) + 30 } else { 60 };
    b.push(format!(
        "location / {{\n    proxy_pass http://127.0.0.1:{port};\n    include {NGINX_SNIPPETS}/proxy.conf;\n    proxy_read_timeout {timeout}s;\n}}"
    ));
    b
}

/// /etc/nginx/neximus/sites/<name>.conf of a website.
pub fn site_config(site: &SiteSpec, ctx: &Ctx) -> String {
    let mut body = waf_lines(&site.name, &site.waf);
    body.extend(crate::protect::server_lines(&site.name, &site.waf.protection, site.waf.rate_limit_rps > 0));
    match (&site.app, crate::engines::backend_port(site.engine)) {
        (Some(app), _) if site.kind == SiteKind::App => body.extend(app_body(site, app)),
        (_, None) => body.extend(site_body(site)),
        (_, Some(port)) => body.extend(backend_body(site, port)),
    }
    wrap(&site.name, &site.domains, &site.tls, ctx, crate::protect::site_maps(&site.name, &site.waf.protection), body)
}

/// An app site (phase 12 F9): everything goes to the app on its loopback port (WebSocket upgrades included).
fn app_body(site: &SiteSpec, app: &crate::apprun::AppSpec) -> Vec<String> {
    let body_mb = site.client_max_body_mb.unwrap_or(100);
    let mut b = vec![format!("client_max_body_size {body_mb}m;")];
    b.extend(site.hardening.nginx_lines(false));
    let upstream = match app.listen {
        crate::apprun::ListenMode::Port => format!("http://127.0.0.1:{}", app.port),
        // root's hard link of the app's socket (security review L5): reachable by the web group only, and the tenant
        // cannot point it anywhere else
        crate::apprun::ListenMode::Socket => format!("http://unix:{}:", crate::apprun::proxy_socket_path(&site.name)),
    };
    b.push(format!(
        "location / {{\n    proxy_pass {upstream};\n    include {NGINX_SNIPPETS}/proxy.conf;\n    include {NGINX_SNIPPETS}/websocket.conf;\n    proxy_read_timeout 3600s;\n}}"
    ));
    b
}

/// /etc/nginx/neximus/sites/<name>.conf of a reverse proxy.
pub fn proxy_config(p: &ProxySpec, ctx: &Ctx) -> String {
    let mut body = waf_lines(&p.name, &p.waf);
    body.extend(crate::protect::server_lines(&p.name, &p.waf.protection, p.waf.rate_limit_rps > 0));
    if let Some(mb) = p.client_max_body_mb {
        body.push(format!("client_max_body_size {mb}m;"));
    } else {
        body.push("client_max_body_size 100m;".into());
    }
    if p.block_exploits {
        body.push(format!("include {NGINX_SNIPPETS}/block-exploits.conf;"));
    }
    let mut loc = vec![
        "location / {".to_string(),
        format!("    proxy_pass {}://{}:{};", p.scheme.as_str(), host_for_url(&p.host), p.port),
        format!("    include {NGINX_SNIPPETS}/proxy.conf;"),
    ];
    if p.websocket {
        loc.push(format!("    include {NGINX_SNIPPETS}/websocket.conf;"));
    }
    // one read timeout per location (nginx refuses a duplicate): websockets idle longer
    let timeout = p.read_timeout.unwrap_or(if p.websocket { 3600 } else { 600 });
    loc.push(format!("    proxy_read_timeout {timeout}s;"));
    if p.streaming {
        loc.push("    proxy_buffering off;".into());
        loc.push("    proxy_request_buffering off;".into());
    }
    if p.scheme == crate::spec::Scheme::Https {
        loc.push("    proxy_ssl_server_name on;".into());
    }
    loc.push("}".into());
    body.push(loc.join("\n"));
    wrap(&p.name, &p.domains, &p.tls, ctx, crate::protect::site_maps(&p.name, &p.waf.protection), body)
}

fn host_for_url(h: &str) -> String {
    if h.contains(':') && !h.starts_with('[') {
        format!("[{h}]")
    } else {
        h.to_string()
    }
}

/// The PEAR directory a site's PHP build may read under open_basedir (Debian: /usr/share/php as before the port; Remi:
/// /opt/remi/php<XY>/root/usr/share/pear; Arch: /usr/share/pear). A version the layout does not know falls back to
/// the family's directory.
pub fn pear_dir(php: &crate::platform::PhpLayout, version: Option<&str>) -> String {
    version
        .and_then(|v| php.resolve(v))
        .or_else(|| php.resolve("current"))
        .or_else(|| php.resolve(crate::php::PHP_VERSIONS.last().copied().unwrap_or("8.3")))
        .map(|b| b.pear_dir())
        .unwrap_or_else(|| "/usr/share/php".into())
}

/// PHP-FPM pool of a site: /etc/php/<v>/fpm/pool.d/cockpit-<name>.conf
pub fn php_pool(site: &SiteSpec, ctx: &Ctx) -> String {
    let user = paths::linux_user(&site.owner);
    let base = paths::site_dir(&site.owner, &site.name);
    let home = paths::tenant_home(&site.owner);
    let p = &site.php;
    let mut lines = vec![
        "; Managed by Neximus Cockpit. Changes made here are overwritten.".to_string(),
        format!("[cockpit-{}]", site.name),
        format!("user = {user}"),
        format!("group = {user}"),
        format!("listen = {}", paths::php_socket(&site.name)),
        format!("listen.owner = {}", ctx.web_user),
        format!("listen.group = {}", ctx.web_user),
        "listen.mode = 0660".into(),
        "pm = ondemand".into(),
        format!("pm.max_children = {}", p.max_children),
        "pm.process_idle_timeout = 30s".into(),
        "pm.max_requests = 500".into(),
        "chdir = /".into(),
        "catch_workers_output = yes".into(),
        format!("php_admin_value[upload_max_filesize] = {}M", p.upload_max_mb),
        format!("php_admin_value[post_max_size] = {}M", p.upload_max_mb + 1),
        format!("php_admin_value[memory_limit] = {}M", p.memory_limit_mb),
        format!("php_admin_value[max_execution_time] = {}", p.max_execution_time),
        format!("php_admin_flag[display_errors] = {}", if p.display_errors { "on" } else { "off" }),
        "php_admin_flag[log_errors] = on".into(),
        format!("php_admin_value[error_log] = {home}/logs/{}.php-error.log", site.name),
        format!("php_admin_value[session.save_path] = {home}/tmp"),
        format!("php_admin_value[upload_tmp_dir] = {home}/tmp"),
        format!("php_admin_value[sys_temp_dir] = {home}/tmp"),
        "php_admin_value[disable_functions] = passthru,shell_exec,system,proc_open,popen,pcntl_exec".into(),
        "env[PATH] = /usr/local/bin:/usr/bin:/bin".into(),
        format!("env[TMPDIR] = {home}/tmp"),
    ];
    if p.open_basedir {
        let pear = pear_dir(&crate::platform::host_php(), site.php_version.as_deref());
        lines.push(format!("php_admin_value[open_basedir] = {base}/:{home}/tmp/:/tmp/:{pear}/:/dev/urandom"));
    }
    lines.push(format!("php_admin_value[max_input_vars] = {}", p.max_input_vars));
    if let Some(tz) = &p.timezone {
        lines.push(format!("php_admin_value[date.timezone] = {tz}"));
    }
    // per-site extras: validated curated keys only (php::check_site_custom); On/Off ones as flags
    for (k, v) in &p.custom {
        match crate::php::key(k).map(|d| d.kind) {
            Some(crate::php::Kind::Bool) => lines.push(format!("php_admin_flag[{k}] = {}", if v == "On" { "on" } else { "off" })),
            Some(_) => lines.push(format!("php_admin_value[{k}] = {v}")),
            None => {}
        }
    }
    lines.join("\n") + "\n"
}

/// Cloudflare with SSL mode "Flexible": the visitor is on https but Cloudflare reaches this server over plain http,
/// so "force HTTPS" would redirect forever. `$cockpit_visitor_https` is 1 when the request is https at the visitor's
/// end: Cloudflare says so in CF-Visitor, believed only from Cloudflare's own ranges ($realip_remote_addr is the
/// address that connected, before real_ip_header replaces $remote_addr). `$cockpit_forwarded_proto` is the scheme
/// the upstream app should see (X-Forwarded-Proto).
fn visitor_scheme_maps() -> String {
    let mut out = String::from("geo $realip_remote_addr $cockpit_via_cloudflare {\n    default 0;\n");
    for r in CLOUDFLARE_RANGES {
        out.push_str(&format!("    {r} 1;\n"));
    }
    out.push_str("}\n");
    out.push_str("map \"$cockpit_via_cloudflare:$http_cf_visitor\" $cockpit_visitor_https {\n    default 0;\n    \"~^1:.*https\" 1;\n}\n");
    // force HTTPS: everything but the ACME challenges (renewals keep answering on port 80) of visitors not on https
    out.push_str("map \"$cockpit_visitor_https:$uri\" $cockpit_https_redirect {\n    default 1;\n    \"~^1:\" 0;\n    \"~^0:/\\.well-known/acme-challenge/\" 0;\n}\n");
    out.push_str("map \"$scheme:$cockpit_visitor_https\" $cockpit_forwarded_proto {\n    default http;\n    \"~^https:\" https;\n    \"http:1\" https;\n}\n");
    out
}

/// Shared files written by `NginxBootstrap`: (path, content).
pub fn base_files(ctx: &Ctx) -> Vec<(String, String)> {
    let s = NGINX_SNIPPETS;
    let acme = paths::ACME_ROOT;
    let ipv6 = if ctx.ipv6 { "    listen [::]:80 default_server;\n" } else { "" };
    let ipv6s = if ctx.ipv6 { "    listen [::]:443 ssl default_server;\n" } else { "" };
    vec![
        (
            paths::NGINX_INCLUDE.to_string(),
            format!("{MARK}\ninclude {}/*.conf;\ninclude {}/*.conf;\n", paths::NGINX_HTTP, paths::NGINX_SITES),
        ),
        (
            format!("{}/00-cockpit.conf", paths::NGINX_HTTP),
            format!(
                "{MARK}\nmap $http_upgrade $cockpit_connection_upgrade {{\n    default upgrade;\n    '' close;\n}}\nserver_tokens off;\n{}",
                visitor_scheme_maps()
            ),
        ),
        (
            format!("{}/99-default.conf", paths::NGINX_HTTP),
            format!(
                "{MARK}\n# Unknown host names get no answer.\nserver {{\n    listen 80 default_server;\n{ipv6}    server_name _;\n    include {s}/acme.conf;\n    location / {{ return 444; }}\n}}\nserver {{\n    listen 443 ssl default_server;\n{ipv6s}    server_name _;\n    ssl_reject_handshake on;\n}}\n"
            ),
        ),
        (
            format!("{s}/acme.conf"),
            format!("location ^~ /.well-known/acme-challenge/ {{\n    root {acme};\n    default_type \"text/plain\";\n    auth_basic off;\n    allow all;\n}}\n"),
        ),
        (
            format!("{s}/proxy.conf"),
            "proxy_http_version 1.1;\nproxy_set_header Host $host;\nproxy_set_header X-Real-IP $remote_addr;\nproxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\nproxy_set_header X-Forwarded-Proto $cockpit_forwarded_proto;\nproxy_set_header X-Forwarded-Host $host;\nproxy_connect_timeout 60s;\nproxy_send_timeout 600s;\n".into(),
        ),
        (
            format!("{s}/websocket.conf"),
            "proxy_set_header Upgrade $http_upgrade;\nproxy_set_header Connection $cockpit_connection_upgrade;\n".into(),
        ),
        (
            format!("{s}/ssl.conf"),
            "ssl_protocols TLSv1.2 TLSv1.3;\nssl_prefer_server_ciphers off;\nssl_session_cache shared:cockpit_ssl:10m;\nssl_session_timeout 1d;\nssl_session_tickets off;\n".into(),
        ),
        (
            format!("{s}/gzip.conf"),
            "gzip on;\ngzip_vary on;\ngzip_proxied any;\ngzip_comp_level 5;\ngzip_min_length 256;\ngzip_types text/plain text/css text/xml application/json application/javascript application/xml application/rss+xml image/svg+xml font/ttf font/otf;\n".into(),
        ),
        (
            format!("{s}/block-exploits.conf"),
            "if ($query_string ~* \"(<|%3C).*script.*(>|%3E)|union.*select|concat.*\\(|\\.\\./\\.\\./\") { return 403; }\nif ($request_uri ~* \"/\\.(git|env|svn|hg)\") { return 403; }\nif ($http_user_agent ~* \"(sqlmap|nikto|masscan|nmap|zgrab)\") { return 403; }\n".into(),
        ),
    ]
}

pub const PANEL_DOMAIN_CONF: &str = "/etc/nginx/neximus/http/12-panel-domain.conf";
pub const PANEL_HTPASSWD: &str = "/etc/nginx/neximus/panel.htpasswd";

/// The panel on its own domain: port 80 (ACME + redirect once there is a certificate) and 443 with the light WAF
/// (block), an optional basic auth gate, and a login rate limit. The API token travels in X-Cockpit-Token, so
/// basic auth keeps the Authorization header. `cert` = (fullchain, key) paths.
pub fn panel_domain_config(domain: &str, cert: Option<(String, String)>, basic_auth: bool, waf: bool, api_port: u16, ctx: &Ctx) -> String {
    let s = NGINX_SNIPPETS;
    let v6 = |port: &str| if ctx.ipv6 { format!("    listen [::]:{port};\n") } else { String::new() };
    let proxy = format!(
        "        proxy_pass http://127.0.0.1:{api_port};\n{ps}        proxy_http_version 1.1;\n        proxy_set_header Host $http_host;\n        proxy_set_header X-Real-IP $remote_addr;\n        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n        proxy_set_header X-Forwarded-Proto $scheme;\n        include {s}/websocket.conf;\n        proxy_read_timeout 3600s;\n        proxy_request_buffering off;\n        proxy_buffering off;\n",
        ps = proxy_secret_line(ctx, 8)
    );
    let mut body = String::new();
    body.push_str("    client_max_body_size 2048m;\n");
    body.push_str(&format!("    access_log {LOG_DIR}/panel-domain.access.log;\n    error_log {LOG_DIR}/panel-domain.error.log warn;\n"));
    if waf {
        let w = WafSite { mode: WafMode::Block, ..WafSite::default() };
        for l in waf_lines("panel-domain", &w) {
            body.push_str(&format!("    {l}\n"));
        }
    }
    if basic_auth {
        body.push_str(&format!("    auth_basic \"Neximus Cockpit\";\n    auth_basic_user_file {PANEL_HTPASSWD};\n"));
    }
    body.push_str(&format!("    include {s}/acme.conf;\n"));
    body.push_str(&format!("    location = /api/auth/login {{\n        limit_req zone=cockpit_panel_login burst=5 nodelay;\n        limit_req_status 429;\n{proxy}    }}\n"));
    body.push_str(&format!("    location / {{\n{proxy}    }}\n"));

    let mut out = format!("{MARK}\n# 10 login attempts per minute and IP on the panel domain\nlimit_req_zone $binary_remote_addr zone=cockpit_panel_login:1m rate=10r/m;\n");
    match cert {
        None => {
            out.push_str(&format!("server {{\n    listen 80;\n{}    server_name {domain};\n{body}}}\n", v6("80")));
        }
        Some((c, k)) => {
            out.push_str(&format!(
                "server {{\n    listen 80;\n{}    server_name {domain};\n    include {s}/acme.conf;\n    location / {{ return 301 https://$host$request_uri; }}\n}}\n",
                v6("80")
            ));
            let h2 = if ctx.http2_directive { "    http2 on;\n" } else { "" };
            let listen = if ctx.http2_directive { "443 ssl" } else { "443 ssl http2" };
            out.push_str(&format!(
                "server {{\n    listen {listen};\n{}{h2}    server_name {domain};\n    ssl_certificate {c};\n    ssl_certificate_key {k};\n    include {s}/ssl.conf;\n    add_header Strict-Transport-Security \"max-age=63072000\" always;\n{body}}}\n",
                v6(listen)
            ));
        }
    }
    out
}

// ---- Webmail (phase 6): webmail.<mail domain> → neximus-webmail on 127.0.0.1:7810 (docs/WEBMAIL.md)

pub const WEBMAIL_PORT: u16 = 7810;
/// login rate-limit zone shared by every webmail vhost (one definition in the http context)
pub const WEBMAIL_ZONE_CONF: &str = "/etc/nginx/neximus/http/29-webmail-zone.conf";

pub fn webmail_zone_config() -> String {
    format!("{MARK}\n# 10 webmail login attempts per minute and IP\nlimit_req_zone $binary_remote_addr zone=cockpit_webmail_login:1m rate=10r/m;\n")
}

/// File of one webmail host ("webmail.example.com" → http/30-webmail-webmail-example-com.conf).
pub fn webmail_conf_path(domain: &str) -> String {
    format!("{}/30-webmail-{}.conf", paths::NGINX_HTTP, domain.replace('.', "-"))
}

/// nginx for one webmail host. `cert` None = HTTP only for the first ACME challenge (everything else answers
/// 503, so no password ever travels over plain HTTP). `upload_mb` = the webmail's max upload + room for the form.
pub fn webmail_config(domain: &str, cert: Option<(String, String)>, waf: bool, upload_mb: u32, ctx: &Ctx) -> String {
    let s = NGINX_SNIPPETS;
    let port = WEBMAIL_PORT;
    let name = format!("webmail-{}", domain.replace('.', "-"));
    let v6 = |p: &str| if ctx.ipv6 { format!("    listen [::]:{p};\n") } else { String::new() };
    let proxy = format!(
        "        proxy_pass http://127.0.0.1:{port};\n        proxy_http_version 1.1;\n        proxy_set_header Host $host;\n        proxy_set_header X-Real-IP $remote_addr;\n        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n        proxy_set_header X-Forwarded-Proto $scheme;\n        proxy_set_header Connection \"\";\n"
    );
    let mut out = format!("{MARK}\n");
    let Some((c, k)) = cert else {
        out.push_str(&format!(
            "server {{\n    listen 80;\n{}    server_name {domain};\n    access_log {LOG_DIR}/{name}.access.log;\n    include {s}/acme.conf;\n    location / {{ return 503; }}\n}}\n",
            v6("80")
        ));
        return out;
    };
    let mut body = String::new();
    body.push_str(&format!("    client_max_body_size {}m;\n", upload_mb.clamp(1, 1024)));
    body.push_str(&format!("    access_log {LOG_DIR}/{name}.access.log;\n    error_log {LOG_DIR}/{name}.error.log warn;\n"));
    body.push_str("    add_header Strict-Transport-Security \"max-age=63072000\" always;\n    add_header X-Content-Type-Options nosniff always;\n    add_header X-Frame-Options DENY always;\n    add_header Referrer-Policy no-referrer always;\n");
    if waf {
        let w = WafSite { mode: WafMode::Block, ..WafSite::default() };
        for l in waf_lines(&name, &w) {
            body.push_str(&format!("    {l}\n"));
        }
    }
    body.push_str(&format!("    include {s}/acme.conf;\n"));
    body.push_str(&format!("    location = /api/login {{\n        limit_req zone=cockpit_webmail_login burst=5 nodelay;\n        limit_req_status 429;\n{proxy}    }}\n"));
    // server-sent events: no buffering, long-lived
    body.push_str(&format!("    location = /api/events {{\n{proxy}        proxy_buffering off;\n        proxy_cache off;\n        proxy_read_timeout 3600s;\n    }}\n"));
    body.push_str(&format!("    location / {{\n{proxy}        proxy_read_timeout 300s;\n    }}\n"));
    out.push_str(&format!(
        "server {{\n    listen 80;\n{}    server_name {domain};\n    include {s}/acme.conf;\n    location / {{ return 301 https://$host$request_uri; }}\n}}\n",
        v6("80")
    ));
    let h2 = if ctx.http2_directive { "    http2 on;\n" } else { "" };
    let listen = if ctx.http2_directive { "443 ssl" } else { "443 ssl http2" };
    out.push_str(&format!(
        "server {{\n    listen {listen};\n{}{h2}    server_name {domain};\n    ssl_certificate {c};\n    ssl_certificate_key {k};\n    include {s}/ssl.conf;\n{body}}}\n",
        v6(listen)
    ));
    out
}

/// nginx server for the panel itself on its own port (self-signed until a domain is attached).
pub fn panel_config(port: u16, api_port: u16, ctx: &Ctx) -> String {
    let v6 = if ctx.ipv6 { format!("    listen [::]:{port} ssl;\n") } else { String::new() };
    let h2 = if ctx.http2_directive { "    http2 on;\n" } else { "" };
    format!(
        "{MARK}\nserver {{\n    listen {port} ssl;\n{v6}{h2}    server_name _;\n    ssl_certificate {d}/panel/fullchain.pem;\n    ssl_certificate_key {d}/panel/privkey.pem;\n    include {NGINX_SNIPPETS}/ssl.conf;\n    client_max_body_size 2048m;\n    access_log {LOG_DIR}/panel.access.log;\n    location / {{\n        proxy_pass http://127.0.0.1:{api_port};\n{ps}        # Host with its port: the API compares it with the browser Origin (https://IP:PORT)\n        proxy_http_version 1.1;\n        proxy_set_header Host $http_host;\n        proxy_set_header X-Real-IP $remote_addr;\n        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n        proxy_set_header X-Forwarded-Proto $scheme;\n        include {NGINX_SNIPPETS}/websocket.conf;\n        proxy_read_timeout 3600s;\n        proxy_request_buffering off;\n        proxy_buffering off;\n    }}\n}}\n",
        d = paths::CERT_DIR,
        ps = proxy_secret_line(ctx, 8)
    )
}

// ======================================================================================================
// WAF: the light layer (nginx-native rules) and ModSecurity + OWASP CRS (dynamic module, optional).
//
// Global files (http context, written by bootstrap and WafGlobalApply):
//   http/05-realip.conf   real client IPs behind Cloudflare (CF-Connecting-IP from Cloudflare's ranges only)
//   http/10-waf.conf      maps → $cockpit_waf_hit (reason or ""), geo lists, log format, rate-limit key
//   waf/blacklist.conf, waf/whitelist.conf   geo entries ("1.2.3.0/24 1;")
// Per site/proxy:
//   http/waf-<name>.conf  its limit_req_zone (when it has a rate limit)
//   modsec/<name>.conf    `modsecurity on; modsecurity_rules_file ...` (nginx side, emptied if the module breaks)
//   /etc/neximus/modsec/sites/<name>.conf   its ModSecurity rules (base + CRS + paranoia + exclusions)
//
// The light rules only look at the request line and the user agent (never cookies or bodies): cheap, and
// WordPress/Laravel admin forms (POST bodies) cannot trigger them.
// ======================================================================================================
pub const WAF_LOG: &str = "/var/log/nginx/cockpit/waf.log";
pub const WAF_DIR: &str = "/etc/nginx/neximus/waf";
pub const MODSEC_NGINX_DIR: &str = "/etc/nginx/neximus/modsec";
pub const MODSEC_DIR: &str = "/etc/neximus/modsec";
pub const MODSEC_AUDIT_LOG: &str = "/var/log/nginx/cockpit/modsec_audit.log";
/// OWASP CRS 3.3 from the distro package `modsecurity-crs` (Ubuntu 22.04/24.04, Debian 12)
pub const CRS_SETUP: &str = "/etc/modsecurity/crs/crs-setup.conf";
pub const CRS_RULES: &str = "/usr/share/modsecurity-crs/rules";
/// RHEL family and Arch have no CRS package for nginx (EPEL's mod_security_crs is Apache's, Arch has it in the AUR
/// only): the panel unpacks this release into `CrsLayout::Owned { dir }`/<version> and points `<dir>/current` at it.
/// Same 3.3 series as Debian/Ubuntu (the per-site settings use 3.3 variables: tx.crs_exclusions_*, paranoia).
pub const CRS_VERSION: &str = "3.3.10";
pub const CRS_URL: &str = "https://github.com/coreruleset/coreruleset/releases/download/v3.3.10/coreruleset-3.3.10-minimal.tar.gz";
/// sha256 of coreruleset-3.3.10-minimal.tar.gz (its .asc signature checked against the CRS key
/// 3600 6F0E 0BA1 6783 2158 8211 38EE ACA1 AB8A 6E72, 2026-12-07)
pub const CRS_SHA256: &str = "0c35a9e14f8af3cf02fc29eaae807312c6555d0f9bfa306274268ab5913c1110";

/// (crs-setup.conf, rules directory) of a CRS layout. Debian: the package's paths (the constants above).
pub fn crs_paths(layout: &crate::platform::CrsLayout) -> (String, String) {
    match layout {
        crate::platform::CrsLayout::Packaged { setup, rules } => (setup.clone(), rules.clone()),
        crate::platform::CrsLayout::Owned { dir } => (format!("{dir}/current/crs-setup.conf"), format!("{dir}/current/rules")),
    }
}

/// Cloudflare's published ranges (https://www.cloudflare.com/ips/): behind its proxy every request would come
/// from these, which would make rate limits and bans hit Cloudflare instead of the visitor.
pub const CLOUDFLARE_RANGES: &[&str] = &[
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
    "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22", "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32",
    "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
];

/// Which variable a rule reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WafSource {
    /// $request_uri: raw path + query, still percent-encoded (attacks hide behind encodings, so the
    /// patterns accept the encoded forms too)
    Request,
    /// $uri: decoded, normalised path without the query
    Path,
    /// $http_user_agent
    Agent,
}

// building blocks (placeholders in the patterns below); no `"` anywhere (the patterns sit in nginx quotes)
const BLOCKS: &[(&str, &str)] = &[
    // whitespace, + (form encoding), SQL comments
    ("<S>", r"(?:\s|\+|%20|%09|%0a|%0d|%a0|/\*|%2f\*|/%2a|%2f%2a|\*/|%2a/|\*%2f|%2a%2f)"),
    ("<Q>", r"(?:'|%27|%2527)"),
    ("<DQ>", r"(?:%22|\x22)"),
    ("<LP>", r"(?:\(|%28)"),
    ("<LT>", r"(?:<|%3c|%253c)"),
    ("<SL>", r"(?:/|%2f|%5c|\x5c|%252f)"),
    ("<EQ>", r"(?:=|%3d)"),
    ("<DOT>", r"(?:\.|%2e|%252e|%c0%ae)"),
];

/// (source, pattern, reason): the order is the order of evaluation (first match wins per source).
const RULES: &[(WafSource, &str, &str)] = &[
    // --- remote code execution
    (WafSource::Request, r"(?:\$|%24)(?:\{|%7b)(?:jndi|lower|upper|env|sys|::-)", "rce"),
    (WafSource::Request, r"(?:;|%3b|\||%7c|`|%60|\$\(|%24%28|%26%26)<S>*(?:cat|wget|curl|bash|sh|nc|ncat|python[23]?|perl|php|chmod|rm|whoami|uname|id)(?:<S>|$|;|%3b|\||%7c|&|%26)", "rce"),
    (WafSource::Request, r"(?:^|[^a-z0-9_])(?:eval|assert|system|passthru|shell_exec|proc_open|popen|base64_decode|phpinfo)<S>*<LP>", "rce"),
    (WafSource::Path, r"/(?:wp-content/)?uploads/.+\.(?:php[0-9]?|phtml|phar|pht)(?:$|/)", "rce"),
    // --- SQL injection
    (WafSource::Request, r"union<S>+(?:all<S>+|distinct<S>+)?select", "sqli"),
    (WafSource::Request, r"information_schema|pg_sleep|waitfor<S>+delay", "sqli"),
    (WafSource::Request, r"(?:^|[^a-z0-9_])(?:sleep|benchmark|extractvalue|updatexml|load_file)<S>*<LP><S>*[0-9'%]", "sqli"),
    (WafSource::Request, r"<Q><S>*(?:or|and|xor)<S>+<Q>?[0-9a-z_]+<Q>?<S>*(?:=|%3d|<|%3c|>|%3e|like)<S>*<Q>?[0-9a-z_]+", "sqli"),
    (WafSource::Request, r"<Q><S>*(?:--|%2d%2d|%23)(?:<S>|&|$)", "sqli"),
    (WafSource::Request, r"(?:;|%3b)<S>*(?:drop|truncate|delete|insert|update|alter)<S>+(?:table|from|into|database)", "sqli"),
    (WafSource::Request, r"(?:^|[^a-z0-9_])(?:concat|group_concat|char)<S>*<LP><S>*(?:0x|[0-9]+<S>*,)", "sqli"),
    (WafSource::Request, r"select<S>+(?:@@|user<S>*<LP>|version<S>*<LP>|database<S>*<LP>|concat<S>*<LP>|null<S>*,)", "sqli"),
    // --- cross-site scripting
    (WafSource::Request, r"<LT><S>*/?<S>*(?:script|iframe|frame|object|embed|svg|math|img|body|details|video|audio|marquee|base|meta|style)(?:[\s/>]|%20|%09|%0a|%0d|%2f|%3e|$)", "xss"),
    (WafSource::Request, r"(?:javascript|vbscript|livescript)(?::|%3a)", "xss"),
    (WafSource::Request, r"(?:\s|\+|%20|%09|%0a|%0d|%22|%27|\x22|'|%2f)on(?:error|load|mouseover|mouseenter|focus|blur|click|toggle|animationstart|pointerover)<S>*<EQ>", "xss"),
    (WafSource::Request, r"document(?:\.|%2e)(?:cookie|domain|location|write)", "xss"),
    (WafSource::Request, r"(?:alert|prompt|confirm)<S>*(?:<LP>|`|%60)<S>*(?:document|window|[0-9]|<Q>|<DQ>|\)|%29)", "xss"),
    // --- path traversal / local file inclusion
    (WafSource::Request, r"(?:^|/|%2f|=|%3d|%5c|\x5c)<DOT><DOT><SL>", "traversal"),
    (WafSource::Request, r"<SL>etc<SL>(?:passwd|shadow|group|hosts|issue)(?:$|[^a-z0-9_-])", "traversal"),
    (WafSource::Request, r"<SL>proc<SL>self<SL>", "traversal"),
    (WafSource::Request, r"%00", "traversal"),
    (WafSource::Request, r"(?:^|[^a-z0-9])(?:php|phar|expect|zip|glob|data|file)(?::|%3a)<SL><SL>", "traversal"),
    // --- sensitive files
    (WafSource::Path, r"/\.(?:env|git|svn|hg|bzr|aws|ssh|docker|htpasswd|htaccess|ds_store|idea|vscode|npmrc|bash_history)(?:$|/|\.)", "sensitive"),
    (WafSource::Path, r"\.(?:sql|bak|old|orig|save|swp|swo|backup)$", "sensitive"),
    (WafSource::Path, r"/(?:wp-config|configuration|config|settings|local|database|db)\.(?:php|inc|ini|ya?ml|json)(?:\.|~)", "sensitive"),
    (WafSource::Path, r"/(?:backup|backups|dump|db|database|site|www|htdocs|wwwroot|web)\.(?:zip|tar|tgz|gz|bz2|xz|7z|rar|sql)(?:$|\.)", "sensitive"),
    (WafSource::Path, r"/(?:id_rsa|id_dsa|id_ecdsa|id_ed25519)(?:\.pub)?$", "sensitive"),
    (WafSource::Path, r"/(?:composer\.(?:json|lock)|phpunit\.xml|web\.config|\.user\.ini)$", "sensitive"),
    // --- scanners and attack tools (user agent)
    (WafSource::Agent, r"sqlmap|nikto|nmap|masscan|zgrab|nuclei|dirbuster|gobuster|dirb/|wpscan|acunetix|netsparker|havij|w3af|openvas|nessus|jaeles|fuzz faster u fool|feroxbuster|whatweb|commix|arachni|skipfish|zmeu|morfeus", "scanner"),
];

fn expand(p: &str) -> String {
    let mut s = p.to_string();
    for (k, v) in BLOCKS {
        s = s.replace(k, v);
    }
    s
}

fn group_on(g: &WafGlobal, reason: &str) -> bool {
    match reason {
        "rce" => g.block_rce,
        "sqli" => g.block_sqli,
        "xss" => g.block_xss,
        "traversal" => g.block_traversal,
        "sensitive" => g.block_sensitive_files,
        "scanner" => g.block_scanners,
        _ => false,
    }
}

/// The active rules (expanded regexes, case-insensitive) for these settings.
pub fn waf_patterns(g: &WafGlobal) -> Vec<(WafSource, String, &'static str)> {
    RULES.iter().filter(|(_, _, r)| group_on(g, r)).map(|(s, p, r)| (*s, expand(p), *r)).collect()
}

/// What the nginx maps answer for a request (first matching rule of the request line, then the path, then the
/// user agent). Used by tests and to explain a block in the UI.
pub fn waf_classify(g: &WafGlobal, request_uri: &str, path: &str, user_agent: &str) -> Option<&'static str> {
    let pats = waf_patterns(g);
    for (src, input) in [(WafSource::Request, request_uri), (WafSource::Path, path), (WafSource::Agent, user_agent)] {
        for (_, p, r) in pats.iter().filter(|x| x.0 == src) {
            if regex::Regex::new(&format!("(?i){p}")).map(|re| re.is_match(input)).unwrap_or(false) {
                return Some(r);
            }
        }
    }
    None
}

fn map_block(var_in: &str, var_out: &str, rules: &[(String, &str)]) -> String {
    let mut out = format!("map {var_in} {var_out} {{\n    default \"\";\n");
    for (p, r) in rules {
        out.push_str(&format!("    \"~*{p}\" \"{r}\";\n"));
    }
    out.push_str("}\n");
    out
}

/// Global WAF files: (path, content).
pub fn waf_global_files(g: &WafGlobal) -> Vec<(String, String)> {
    let pats = waf_patterns(g);
    let of = |src: WafSource| pats.iter().filter(|x| x.0 == src).map(|(_, p, r)| (p.clone(), *r)).collect::<Vec<_>>();
    let mut waf = format!("{MARK}\n# Light WAF: request line, path and user agent rules; IP lists; rate-limit key; log format.\n\n");
    waf.push_str(&map_block("$request_uri", "$cockpit_waf_req", &of(WafSource::Request)));
    waf.push_str(&map_block("$uri", "$cockpit_waf_path", &of(WafSource::Path)));
    waf.push_str(&map_block("$http_user_agent", "$cockpit_waf_agent", &of(WafSource::Agent)));
    waf.push_str(&format!(
        "\ngeo $cockpit_waf_blacklisted {{\n    default 0;\n    include {WAF_DIR}/blacklist.conf;\n}}\n\
geo $cockpit_waf_whitelisted {{\n    default 0;\n    include {WAF_DIR}/whitelist.conf;\n}}\n\
\n# reason of a block (\"\" = none); the whitelist wins over everything\n\
map \"$cockpit_waf_whitelisted:$cockpit_waf_blacklisted:$cockpit_waf_req:$cockpit_waf_path:$cockpit_waf_agent\" $cockpit_waf_hit {{\n    default \"\";\n    \"~^1:\" \"\";\n    \"~^0:1:\" \"blacklist\";\n    \"~^0:0:([a-z]+):\" \"$1\";\n    \"~^0:0::([a-z]+):\" \"$1\";\n    \"~^0:0:::([a-z]+)$\" \"$1\";\n}}\n\
# blacklisted (and not whitelisted): refused on every site and proxy\n\
map \"$cockpit_waf_whitelisted$cockpit_waf_blacklisted\" $cockpit_waf_ipblock {{\n    default 0;\n    \"01\" 1;\n}}\n\
# whitelisted visitors are never rate limited (an empty key is not counted)\n\
map $cockpit_waf_whitelisted $cockpit_rl_key {{\n    default $binary_remote_addr;\n    1 \"\";\n}}\n\
# set per server by sites with the WAF on\n\
map $host $cockpit_site {{\n    default \"\";\n}}\n\
log_format cockpit_waf escape=json '{{\"time\":\"$time_iso8601\",\"ip\":\"$remote_addr\",\"site\":\"$cockpit_site\",\"host\":\"$host\",\"method\":\"$request_method\",\"uri\":\"$request_uri\",\"reason\":\"$cockpit_waf_hit\",\"status\":\"$status\",\"ua\":\"$http_user_agent\"}}';\n"
    ));
    let list = |v: &[String]| {
        let mut s = format!("{MARK}\n");
        for ip in v {
            s.push_str(&format!("{ip} 1;\n"));
        }
        s
    };
    let mut realip = format!("{MARK}\n# Visitors' real IPs behind Cloudflare's proxy (only trusted from Cloudflare's own ranges).\n");
    for r in CLOUDFLARE_RANGES {
        realip.push_str(&format!("set_real_ip_from {r};\n"));
    }
    realip.push_str("real_ip_header CF-Connecting-IP;\n");
    vec![
        (format!("{}/05-realip.conf", paths::NGINX_HTTP), realip),
        (format!("{}/10-waf.conf", paths::NGINX_HTTP), waf),
        (format!("{WAF_DIR}/blacklist.conf"), list(&g.blacklist)),
        (format!("{WAF_DIR}/whitelist.conf"), list(&g.whitelist)),
    ]
}

/// http/waf-<name>.conf: the rate-limit zone of a site or proxy (None: no rate limit → remove the file).
pub fn waf_zone_path(name: &str) -> String {
    format!("{}/waf-{name}.conf", paths::NGINX_HTTP)
}

pub fn waf_zone_file(name: &str, waf: &WafSite) -> Option<String> {
    if waf.rate_limit_rps == 0 {
        return None;
    }
    Some(format!("{MARK}\nlimit_req_zone $cockpit_rl_key zone=cockpit_rl_{name}:2m rate={}r/s;\n", waf.rate_limit_rps))
}

pub fn modsec_snippet_path(name: &str) -> String {
    format!("{MODSEC_NGINX_DIR}/{name}.conf")
}

pub fn modsec_rules_path(name: &str) -> String {
    format!("{MODSEC_DIR}/sites/{name}.conf")
}

/// nginx side of ModSecurity for a site (None: off → remove the file).
pub fn modsec_snippet(name: &str, waf: &WafSite) -> Option<String> {
    if waf.modsecurity == WafMode::Off {
        return None;
    }
    Some(format!("{MARK}\nmodsecurity on;\nmodsecurity_rules_file {};\n", modsec_rules_path(name)))
}

/// ModSecurity rules of a site: shared base, engine mode, CRS with its paranoia level and app exclusions.
pub fn modsec_rules(name: &str, waf: &WafSite) -> Option<String> {
    modsec_rules_with(name, waf, &crate::platform::host().crs())
}

/// `modsec_rules` for a given CRS layout (tests, other platforms).
pub fn modsec_rules_with(name: &str, waf: &WafSite, crs: &crate::platform::CrsLayout) -> Option<String> {
    let engine = match waf.modsecurity {
        WafMode::Off => return None,
        WafMode::Log => "DetectionOnly",
        WafMode::Block => "On",
    };
    let p = waf.paranoia.clamp(1, 4);
    let (crs_setup, crs_rules) = crs_paths(crs);
    let mut s = format!("# Managed by Neximus Cockpit: ModSecurity rules of {name}. Changes made here are overwritten.\nInclude {MODSEC_DIR}/base.conf\nSecRuleEngine {engine}\nInclude {crs_setup}\n");
    s.push_str(&format!("SecAction \"id:900000,phase:1,nolog,pass,t:none,setvar:tx.paranoia_level={p},setvar:tx.blocking_paranoia_level={p}\"\n"));
    if !waf.app_exclusions.is_empty() {
        let vars: Vec<String> = waf.app_exclusions.iter().map(|e| format!("setvar:tx.crs_exclusions_{e}=1")).collect();
        s.push_str(&format!("SecAction \"id:900130,phase:1,nolog,pass,t:none,{}\"\n", vars.join(",")));
    }
    s.push_str(&format!("Include {crs_rules}/*.conf\n"));
    if !waf.disabled_rules.is_empty() {
        let ids: Vec<String> = waf.disabled_rules.iter().map(|i| i.to_string()).collect();
        s.push_str(&format!("SecRuleRemoveById {}\n", ids.join(" ")));
    }
    Some(s)
}

/// /etc/neximus/modsec/base.conf: request body handling and the JSON audit log, shared by every site.
pub fn modsec_base() -> String {
    format!(
        "# Managed by Neximus Cockpit. Changes made here are overwritten.\n\
SecRequestBodyAccess On\n\
SecRequestBodyLimit 134217728\n\
SecRequestBodyNoFilesLimit 1048576\n\
SecRequestBodyLimitAction ProcessPartial\n\
SecResponseBodyAccess Off\n\
SecRule REQUEST_HEADERS:Content-Type \"(?:application(?:/soap\\+|/)|text/)xml\" \"id:200000,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML\"\n\
SecRule REQUEST_HEADERS:Content-Type \"application/json\" \"id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON\"\n\
SecTmpDir /tmp/\n\
SecDataDir /tmp/\n\
SecArgumentSeparator &\n\
SecCookieFormat 0\n\
SecStatusEngine Off\n\
SecAuditEngine RelevantOnly\n\
SecAuditLogRelevantStatus \"^(?:5|4(?!04))\"\n\
SecAuditLogParts ABHZ\n\
SecAuditLogType Serial\n\
SecAuditLogFormat JSON\n\
SecAuditLog {MODSEC_AUDIT_LOG}\n"
    )
}

/// WAF lines at the top of a site's or proxy's server body.
fn waf_lines(name: &str, waf: &WafSite) -> Vec<String> {
    // the global blacklist applies everywhere
    let mut out = vec!["if ($cockpit_waf_ipblock) { return 403; }".to_string()];
    for d in &waf.deny {
        out.push(format!("deny {d};"));
    }
    if !waf.allow.is_empty() {
        for a in &waf.allow {
            out.push(format!("allow {a};"));
        }
        out.push("deny all;".into());
    }
    if waf.mode != WafMode::Off {
        out.insert(0, format!("set $cockpit_site {name};"));
        out.push(format!("access_log {WAF_LOG} cockpit_waf if=$cockpit_waf_hit;"));
        if waf.mode == WafMode::Block {
            out.push("if ($cockpit_waf_hit) { return 403; }".into());
        }
    }
    if waf.rate_limit_rps > 0 {
        out.push(format!("limit_req zone=cockpit_rl_{name} burst={} nodelay;", waf.burst));
        out.push("limit_req_status 429;".into());
    }
    if waf.modsecurity != WafMode::Off {
        out.push(format!("include {};", modsec_snippet_path(name)));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spec::*;

    fn site() -> SiteSpec {
        SiteSpec {
            id: 1,
            name: "blog".into(),
            owner: "budi".into(),
            kind: SiteKind::Php,
            domains: vec!["blog.example.com".into()],
            web_root: "public_html".into(),
            php_version: Some("8.3".into()),
            preset: Preset::Wordpress,
            php: PhpSettings::default(),
            tls: Tls { cert: Some("blog".into()), letsencrypt: true, force_https: true, http2: true, hsts: false },
            rewrite: String::new(),
            enabled: true,
            client_max_body_mb: None,
            waf: Default::default(),
            engine: Default::default(),
            lscache: false,
            hardening: Default::default(),
            app: None,
        }
    }

    #[test]
    fn webmail_renders() {
        let ctx = Ctx::default();
        let http = webmail_config("webmail.example.com", None, true, 30, &ctx);
        assert!(http.contains("location / { return 503; }"));
        assert!(!http.contains("proxy_pass"));
        let c = webmail_config("webmail.example.com", Some(("/c/f.pem".into(), "/c/k.pem".into())), true, 30, &ctx);
        assert!(c.contains("proxy_pass http://127.0.0.1:7810;"));
        assert!(c.contains("location = /api/events {"));
        assert!(c.contains("proxy_buffering off;"));
        assert!(c.contains("client_max_body_size 30m;"));
        assert!(c.contains("zone=cockpit_webmail_login"));
        assert!(c.contains("Strict-Transport-Security"));
        assert!(c.contains("acme.conf"));
        assert!(c.contains("$cockpit_waf_ipblock"));
        assert_eq!(webmail_conf_path("webmail.example.com"), "/etc/nginx/neximus/http/30-webmail-webmail-example-com.conf");
        // one proxy_read_timeout per location
        for block in c.split("location ").skip(1) {
            let b = block.split('}').next().unwrap_or("");
            assert!(b.matches("proxy_read_timeout").count() <= 1, "{b}");
        }
        crate::nginxconf::parse(&c).expect("parses");
    }

    #[test]
    fn site_renders() {
        let s = site();
        assert!(s.check().is_ok());
        let c = site_config(&s, &Ctx::default());
        assert!(c.contains("root /var/www/users/budi/sites/blog/public_html;"));
        assert!(c.contains("fastcgi_pass unix:/run/php/cockpit-blog.sock;"));
        assert!(c.contains("return 301 https://$host$request_uri;"));
        assert!(c.contains("/etc/letsencrypt/live/cockpit-blog/fullchain.pem"));
        assert!(c.contains("try_files $uri $uri/ /index.php?$args;"));
        // the parser must accept what we write
        crate::nginxconf::parse(&c).unwrap();
        let pool = php_pool(&s, &Ctx::default());
        assert!(pool.contains("user = cp-budi"));
        assert!(pool.contains("php_admin_value[max_input_vars] = 1000"));
        let mut s2 = s.clone();
        s2.php.timezone = Some("Asia/Jakarta".into());
        s2.php.custom.insert("short_open_tag".into(), "On".into());
        s2.php.custom.insert("max_input_time".into(), "120".into());
        s2.check().unwrap();
        let pool2 = php_pool(&s2, &Ctx::default());
        assert!(pool2.contains("php_admin_value[date.timezone] = Asia/Jakarta"));
        assert!(pool2.contains("php_admin_flag[short_open_tag] = on"));
        assert!(pool2.contains("php_admin_value[max_input_time] = 120"));
        s2.php.custom.insert("disable_functions".into(), "".into());
        assert!(s2.check().is_err());
        assert!(pool.contains("open_basedir] = /var/www/users/budi/sites/blog/"));
    }

    #[test]
    fn engine_fronts() {
        let mut s = site();
        s.engine = Engine::Apache;
        let c = site_config(&s, &Ctx::default());
        assert!(c.contains("proxy_pass http://127.0.0.1:8081;"));
        assert!(c.contains("proxy_read_timeout 90s;"));
        assert!(!c.contains("fastcgi_pass"));
        assert!(c.contains("acme.conf"));
        assert!(c.contains("ssl_certificate /etc/letsencrypt/live/cockpit-blog/fullchain.pem;"));
        assert!(c.contains("location = /xmlrpc.php { deny all; }"));
        crate::nginxconf::parse(&c).unwrap();
        s.engine = Engine::Ols;
        let o = site_config(&s, &Ctx::default());
        assert!(o.contains("proxy_pass http://127.0.0.1:8088;"));
        // one proxy_read_timeout per location (in each server block: 80 serves Cloudflare "Flexible" too)
        assert!(o.split("server {").skip(1).all(|b| b.matches("proxy_read_timeout").count() == 1), "{o}");
    }

    #[test]
    fn force_https_behind_cloudflare_flexible() {
        let base = base_files(&Ctx::default()).into_iter().find(|(p, _)| p.ends_with("/00-cockpit.conf")).unwrap().1;
        // CF-Visitor believed only from Cloudflare's ranges, by the address that connected
        assert!(base.contains("geo $realip_remote_addr $cockpit_via_cloudflare {"));
        assert!(CLOUDFLARE_RANGES.iter().all(|r| base.contains(&format!("    {r} 1;"))));
        assert!(base.contains("\"~^0:/\\.well-known/acme-challenge/\" 0;"), "renewals are never redirected");
        crate::nginxconf::parse(&base).unwrap();
        let snippets = base_files(&Ctx::default()).into_iter().find(|(p, _)| p.ends_with("/proxy.conf")).unwrap().1;
        assert!(snippets.contains("X-Forwarded-Proto $cockpit_forwarded_proto;"));

        let tls = Tls { cert: Some("shop".into()), letsencrypt: true, force_https: true, http2: true, hsts: false };
        let c = wrap("shop", &["shop.example.com".into()], &tls, &Ctx::default(), String::new(), vec!["location / {".into(), "    proxy_pass http://127.0.0.1:5008;".into(), "}".into()]);
        let plain = c.split("server {").nth(1).unwrap();
        assert!(plain.contains("if ($cockpit_https_redirect) {\n        return 301 https://$host$request_uri;"), "{plain}");
        // port 80 still serves the site to Cloudflare "Flexible"
        assert!(plain.contains("proxy_pass http://127.0.0.1:5008;"));
        crate::nginxconf::parse(&c).unwrap();
        // without a certificate there is nothing to redirect to
        let c = wrap("shop", &["shop.example.com".into()], &Tls { cert: None, ..tls }, &Ctx::default(), String::new(), vec![]);
        assert!(!c.contains("return 301"));
    }

    #[test]
    fn proxy_renders() {
        let p = ProxySpec {
            id: 2,
            name: "app".into(),
            owner: "budi".into(),
            domains: vec!["app.example.com".into()],
            scheme: Scheme::Http,
            host: "127.0.0.1".into(),
            port: 5002,
            websocket: true,
            tls: Tls::default(),
            client_max_body_mb: None,
            block_exploits: true,
            enabled: true,
            waf: Default::default(),
            streaming: false,
            read_timeout: None,
        };
        let c = proxy_config(&p, &Ctx::default());
        assert!(c.contains("proxy_pass http://127.0.0.1:5002;"));
        crate::nginxconf::parse(&c).unwrap();
        for (_, f) in base_files(&Ctx::default()) {
            crate::nginxconf::parse(&f).unwrap();
        }
    }
}

#[cfg(test)]
mod waf_tests {
    use super::*;
    use crate::spec::*;

    fn g() -> WafGlobal {
        WafGlobal::default()
    }

    /// (request_uri, decoded path, user agent) → expected reason
    fn hit(req: &str) -> Option<&'static str> {
        let path = req.split('?').next().unwrap_or("");
        waf_classify(&g(), req, path, "Mozilla/5.0")
    }

    #[test]
    fn patterns_compile() {
        for (_, p, _) in waf_patterns(&g()) {
            regex::Regex::new(&format!("(?i){p}")).unwrap_or_else(|e| panic!("{p}: {e}"));
            assert!(!p.contains('"'), "a pattern sits inside nginx double quotes: {p}");
        }
    }

    #[test]
    fn attacks_are_caught() {
        let cases = [
            ("/item.php?id=1+UNION+ALL+SELECT+1,2,3", "sqli"),
            ("/item.php?id=1%20union/**/select%20password", "sqli"),
            ("/login?user=admin%27%20OR%20%271%27%3D%271", "sqli"),
            ("/p?id=1' or 1=1--", "sqli"),
            ("/p?id=1%27--", "sqli"),
            ("/p?id=1;DROP TABLE users", "sqli"),
            ("/p?id=1 AND SLEEP(5)", "sqli"),
            ("/p?q=x%27+and+extractvalue(1,concat(0x7e,version()))", "sqli"),
            ("/p?x=select+@@version", "sqli"),
            ("/p?id=-1+select+concat(user(),0x3a)", "sqli"),
            ("/search?q=%3Cscript%3Ealert(1)%3C/script%3E", "xss"),
            ("/search?q=<svg/onload=alert(1)>", "xss"),
            ("/r?next=javascript:alert(document.cookie)", "xss"),
            ("/p?x=%22%20onmouseover%3Dalert%281%29", "xss"),
            ("/p?x=document.cookie", "xss"),
            ("/download?file=../../../../etc/passwd", "traversal"),
            ("/download?file=..%2f..%2f..%2fetc%2fpasswd", "traversal"),
            ("/download?file=%2e%2e%2f%2e%2e%2fconfig", "traversal"),
            ("/index.php?page=php://filter/convert.base64-encode/resource=index", "traversal"),
            ("/p?f=/proc/self/environ", "traversal"),
            ("/p?f=image.png%00.php", "traversal"),
            ("/api?x=${jndi:ldap://evil/a}", "rce"),
            ("/api?x=%24%7Bjndi%3Aldap%3A%2F%2Fevil%2Fa%7D", "rce"),
            ("/ping?host=127.0.0.1;cat+/etc/passwd", "rce"),
            ("/ping?host=1.1.1.1%7Cwhoami", "rce"),
            ("/p?c=system(%27id%27)", "rce"),
            ("/wp-content/uploads/2024/01/shell.php", "rce"),
            ("/.env", "sensitive"),
            ("/.git/config", "sensitive"),
            ("/backup.sql", "sensitive"),
            ("/wp-config.php.bak", "sensitive"),
            ("/wp-config.php~", "sensitive"),
            ("/backup.zip", "sensitive"),
            ("/.ssh/id_rsa", "sensitive"),
            ("/composer.lock", "sensitive"),
        ];
        for (req, want) in cases {
            assert_eq!(hit(req), Some(want), "{req}");
        }
        assert_eq!(waf_classify(&g(), "/", "/", "sqlmap/1.7.2#stable (https://sqlmap.org)"), Some("scanner"));
        assert_eq!(waf_classify(&g(), "/", "/", "Mozilla/5.0 (compatible; Nmap Scripting Engine)"), Some("scanner"));
    }

    #[test]
    fn normal_traffic_passes() {
        let ok = [
            "/",
            "/wp-admin/post.php?post=1&action=edit",
            "/wp-admin/admin-ajax.php?action=heartbeat",
            "/wp-login.php?redirect_to=https%3A%2F%2Fexample.com%2Fwp-admin%2F&reauth=1",
            "/wp-json/wp/v2/posts?per_page=10&orderby=date&order=desc",
            "/wp-content/plugins/woocommerce/assets/js/frontend/cart.min.js?ver=8.1.0",
            "/wp-content/uploads/2024/01/photo.jpg",
            "/search?q=select a car",
            "/search?q=select+a+car+from+the+dealer",
            "/search?q=union+station+tickets",
            "/search?q=how+to+sleep+better",
            "/search?q=rock%27n%27roll",
            "/search?q=O%27Brien+and+sons",
            "/blog/the-system-is-down",
            "/products?sort=price&dir=asc&page=2",
            "/api/v1/users/42/orders?include=items,customer",
            "/laravel/public/index.php/users?filter[name]=budi&filter[status]=active",
            "/livewire/update",
            "/_next/static/chunks/main-abc123.js",
            "/docs/linux/etc-hosts-file",
            "/config.json",
            "/manifest.webmanifest",
            "/.well-known/acme-challenge/abc123",
            "/storage/app/public/avatar.png",
            "/p?redirect=https%3A%2F%2Fexample.com%2Fhome",
            "/p?email=a%40b.com&name=Budi+Santoso",
            "/p?q=alert+settings",
            "/p?onload_mode=1",
            "/release-notes/v1.2.3",
            "/files/report.v2.final.pdf",
        ];
        for req in ok {
            assert_eq!(hit(req), None, "{req}");
        }
        assert_eq!(waf_classify(&g(), "/", "/", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"), None);
        assert_eq!(waf_classify(&g(), "/", "/", "curl/8.5.0"), None);
    }

    #[test]
    fn toggles() {
        let off = WafGlobal { block_sqli: false, ..WafGlobal::default() };
        assert_eq!(waf_classify(&off, "/p?id=1+union+select+1", "/p", ""), None);
        let files = waf_global_files(&off);
        assert!(!files[1].1.contains("\"sqli\""));
        assert!(files[1].1.contains("\"xss\""));
    }

    fn site(waf: WafSite) -> SiteSpec {
        SiteSpec {
            id: 1,
            name: "shop".into(),
            owner: "budi".into(),
            kind: SiteKind::Static,
            domains: vec!["shop.example.com".into()],
            web_root: "public_html".into(),
            php_version: None,
            preset: Preset::None,
            php: PhpSettings::default(),
            tls: Tls::default(),
            rewrite: String::new(),
            enabled: true,
            client_max_body_mb: None,
            waf,
            engine: Default::default(),
            lscache: false,
            hardening: Default::default(),
            app: None,
        }
    }

    #[test]
    fn site_modes() {
        let ctx = Ctx::default();
        let off = site_config(&site(WafSite::default()), &ctx);
        assert!(off.contains("if ($cockpit_waf_ipblock) { return 403; }"));
        assert!(!off.contains("cockpit_waf_hit"));
        // no WAF rate limit (the protection preset's path limits are separate zones)
        assert!(!off.contains("zone=cockpit_rl_shop"));
        assert!(off.contains("limit_req zone=cockpit_pl_shop_0 burst=10 nodelay;"));
        assert!(off.contains("access_log /var/log/nginx/cockpit/shop.access.log cockpit_access;"));
        assert!(waf_zone_file("shop", &WafSite::default()).is_none());

        let log = site_config(&site(WafSite { mode: WafMode::Log, ..WafSite::default() }), &ctx);
        assert!(log.contains("set $cockpit_site shop;"));
        assert!(log.contains("access_log /var/log/nginx/cockpit/waf.log cockpit_waf if=$cockpit_waf_hit;"));
        assert!(!log.contains("if ($cockpit_waf_hit)"));

        let w = WafSite { mode: WafMode::Block, rate_limit_rps: 10, burst: 30, allow: vec!["10.0.0.0/8".into()], deny: vec!["1.2.3.4".into()], ..WafSite::default() };
        let block = site_config(&site(w.clone()), &ctx);
        assert!(block.contains("if ($cockpit_waf_hit) { return 403; }"));
        assert!(block.contains("limit_req zone=cockpit_rl_shop burst=30 nodelay;"));
        assert!(block.contains("deny 1.2.3.4;\n    allow 10.0.0.0/8;\n    deny all;"));
        assert!(waf_zone_file("shop", &w).unwrap().contains("zone=cockpit_rl_shop:2m rate=10r/s;"));
        crate::nginxconf::parse(&block).unwrap();
        for (_, f) in waf_global_files(&WafGlobal { blacklist: vec!["5.6.7.0/24".into()], ..WafGlobal::default() }) {
            crate::nginxconf::parse(&f).unwrap();
        }
    }

    #[test]
    fn modsecurity_files() {
        let w = WafSite { modsecurity: WafMode::Block, paranoia: 2, app_exclusions: vec!["wordpress".into()], disabled_rules: vec![942100, 920350], ..WafSite::default() };
        let conf = site_config(&site(w.clone()), &Ctx::default());
        assert!(conf.contains("include /etc/nginx/neximus/modsec/shop.conf;"));
        assert!(modsec_snippet("shop", &w).unwrap().contains("modsecurity_rules_file /etc/neximus/modsec/sites/shop.conf;"));
        let r = modsec_rules("shop", &w).unwrap();
        assert!(r.contains("SecRuleEngine On"));
        assert!(r.contains("tx.paranoia_level=2"));
        assert!(r.contains("setvar:tx.crs_exclusions_wordpress=1"));
        assert!(r.contains("SecRuleRemoveById 942100 920350"));
        assert!(r.find("Include /usr/share/modsecurity-crs/rules/*.conf").unwrap() < r.find("SecRuleRemoveById").unwrap());
        let detect = modsec_rules("shop", &WafSite { modsecurity: WafMode::Log, ..WafSite::default() }).unwrap();
        assert!(detect.contains("SecRuleEngine DetectionOnly"));
        assert!(modsec_rules("shop", &WafSite::default()).is_none());
        assert!(modsec_base().contains("SecAuditLogFormat JSON"));
    }

    #[test]
    fn crs_paths_per_family() {
        use crate::platform::{Family, Platform};
        // Debian: the modsecurity-crs package, byte for byte what release 0.2 wrote
        let (setup, rules) = crs_paths(&Platform::generic(Family::Debian).crs());
        assert_eq!((setup.as_str(), rules.as_str()), (CRS_SETUP, CRS_RULES));
        let r = modsec_rules("shop", &WafSite { modsecurity: WafMode::Block, ..WafSite::default() }).unwrap();
        assert_eq!(
            r,
            "# Managed by Neximus Cockpit: ModSecurity rules of shop. Changes made here are overwritten.\nInclude /etc/neximus/modsec/base.conf\nSecRuleEngine On\nInclude /etc/modsecurity/crs/crs-setup.conf\nSecAction \"id:900000,phase:1,nolog,pass,t:none,setvar:tx.paranoia_level=1,setvar:tx.blocking_paranoia_level=1\"\nInclude /usr/share/modsecurity-crs/rules/*.conf\n"
        );
        // RHEL and Arch: the panel's CRS copy, through the `current` link
        for f in [Family::Rhel, Family::Arch] {
            let (setup, rules) = crs_paths(&Platform::generic(f).crs());
            assert_eq!(setup, "/usr/local/share/neximus/crs/current/crs-setup.conf");
            assert_eq!(rules, "/usr/local/share/neximus/crs/current/rules");
            let r = modsec_rules_with("shop", &WafSite { modsecurity: WafMode::Log, ..WafSite::default() }, &Platform::generic(f).crs()).unwrap();
            assert!(r.contains("\nInclude /usr/local/share/neximus/crs/current/crs-setup.conf\n") && r.contains("\nInclude /usr/local/share/neximus/crs/current/rules/*.conf\n"));
        }
        assert!(CRS_URL.contains(&format!("v{CRS_VERSION}/coreruleset-{CRS_VERSION}-minimal.tar.gz")));
        assert_eq!(CRS_SHA256.len(), 64);
    }

    #[test]
    fn pear_dir_per_family() {
        use crate::platform::{Family, PhpSlot, Platform};
        let deb = Platform::generic(Family::Debian).php();
        assert_eq!(pear_dir(&deb, Some("8.3")), "/usr/share/php");
        assert_eq!(pear_dir(&deb, None), "/usr/share/php");
        let rhel = Platform::generic(Family::Rhel).php();
        assert_eq!(pear_dir(&rhel, Some("8.3")), "/opt/remi/php83/root/usr/share/pear");
        assert_eq!(pear_dir(&rhel, Some("7.4")), "/opt/remi/php74/root/usr/share/pear");
        let arch = Platform::generic(Family::Arch).php_with(vec![PhpSlot { id: "current".into(), version: "8.4".into() }, PhpSlot { id: "legacy".into(), version: "8.2".into() }]);
        assert_eq!(pear_dir(&arch, Some("8.2")), "/usr/share/pear");
        // a version that is not one of the slots: still the family's directory
        assert_eq!(pear_dir(&arch, Some("7.4")), "/usr/share/pear");
        // the pool on this (generic Debian) host is unchanged
        let pool = php_pool(&site(WafSite::default()), &Ctx::default());
        assert!(pool.contains(":/tmp/:/usr/share/php/:/dev/urandom\n"));
    }
}

/// Writes sample configs to $COCKPIT_RENDER_DIR for checking with a real `nginx -t`
/// (`COCKPIT_RENDER_DIR=/tmp/x cargo test -p cockpit-proto dump_samples -- --ignored`).
#[cfg(test)]
mod dump {
    use super::*;
    use crate::spec::*;

    #[test]
    #[ignore]
    fn dump_samples() {
        let dir = std::env::var("COCKPIT_RENDER_DIR").expect("COCKPIT_RENDER_DIR");
        let ctx = Ctx::default();
        let w = |rel: &str, text: &str| {
            let p = std::path::Path::new(&dir).join(rel.trim_start_matches('/'));
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        };
        for (p, t) in base_files(&ctx) {
            w(&p, &t);
        }
        // shared protection files (log format, bot/country maps) that every site config relies on
        for (p, t) in crate::protect::sample_globals() {
            w(&p, &t);
        }
        w("/etc/nginx/neximus/http/panel.conf", &panel_config(7843, 7800, &ctx));
        // the panel on its own domain: HTTP-only (first ACME) and HTTPS + WAF + basic auth + login rate limit
        w("/etc/nginx/neximus/http/12-panel-domain.conf", &panel_domain_config("panel.example.com", Some(("/etc/neximus/ssl/demo/fullchain.pem".into(), "/etc/neximus/ssl/demo/privkey.pem".into())), true, true, 7800, &ctx));
        w("/etc/nginx/neximus/http/13-panel-domain-http.conf", &panel_domain_config("panel2.example.com", None, false, false, 7800, &ctx).replace("limit_req_zone $binary_remote_addr zone=cockpit_panel_login:1m rate=10r/m;", ""));
        w("/etc/nginx/neximus/panel.htpasswd", "admin:$apr1$abcdefgh$0123456789abcdefghijk1\n");
        // webmail hosts: HTTP-only (first ACME) and HTTPS + WAF + login rate limit + SSE
        w(WEBMAIL_ZONE_CONF, &webmail_zone_config());
        w(&webmail_conf_path("webmail.example.com"), &webmail_config("webmail.example.com", Some(("/etc/neximus/ssl/demo/fullchain.pem".into(), "/etc/neximus/ssl/demo/privkey.pem".into())), true, 30, &ctx));
        w(&webmail_conf_path("webmail.example.org"), &webmail_config("webmail.example.org", None, false, 30, &ctx));
        let g = crate::security::WafGlobal { blacklist: vec!["5.6.7.0/24".into(), "2001:db8::/32".into()], whitelist: vec!["10.0.0.0/8".into()], ..Default::default() };
        for (p, t) in waf_global_files(&g) {
            w(&p, &t);
        }
        // WAF variants (no ModSecurity: the test image has no module)
        use crate::security::{WafMode, WafSite};
        for (i, mode) in [WafMode::Log, WafMode::Block].iter().enumerate() {
            let waf = WafSite { mode: *mode, rate_limit_rps: 5 + i as u32, burst: 10, allow: if i == 1 { vec!["192.0.2.0/24".into()] } else { vec![] }, deny: vec!["198.51.100.7".into()], ..Default::default() };
            let site = SiteSpec {
                id: 50 + i as i64,
                name: format!("waf{i}"),
                owner: "budi".into(),
                kind: SiteKind::Php,
                domains: vec![format!("waf{i}.example.com")],
                web_root: "public_html".into(),
                php_version: Some("8.3".into()),
                preset: Preset::Wordpress,
                php: PhpSettings::default(),
                tls: Tls { cert: Some("demo".into()), letsencrypt: false, force_https: true, http2: true, hsts: false },
                rewrite: String::new(),
                enabled: true,
                client_max_body_mb: None,
                waf: waf.clone(),
                engine: Default::default(),
                lscache: false,
                hardening: Default::default(),
                app: None,
            };
            site.check().unwrap();
            w(&format!("/etc/nginx/neximus/sites/{}.conf", site.name), &site_config(&site, &ctx));
            for (pp, tt) in crate::protect::sample_files(&site.name, &site.waf.protection) {
                w(&pp, &tt);
            }
            if let Some(z) = waf_zone_file(&site.name, &waf) {
                w(&waf_zone_path(&site.name), &z);
            }
            let px = ProxySpec {
                id: 150 + i as i64,
                name: format!("wafproxy{i}"),
                owner: "budi".into(),
                domains: vec![format!("wafp{i}.example.com")],
                scheme: Scheme::Http,
                host: "127.0.0.1".into(),
                port: 5002,
                websocket: i == 0,
                tls: Tls::default(),
                client_max_body_mb: None,
                block_exploits: true,
                enabled: true,
                waf: waf.clone(),
                streaming: false,
                read_timeout: None,
            };
            w(&format!("/etc/nginx/neximus/sites/{}.conf", px.name), &proxy_config(&px, &ctx));
            for (pp, tt) in crate::protect::sample_files(&px.name, &px.waf.protection) {
                w(&pp, &tt);
            }
            if let Some(z) = waf_zone_file(&px.name, &waf) {
                w(&waf_zone_path(&px.name), &z);
            }
        }
        let tls = Tls { cert: Some("demo".into()), letsencrypt: false, force_https: true, http2: true, hsts: true };
        for (i, preset) in Preset::all().iter().enumerate() {
            let site = SiteSpec {
                id: i as i64,
                name: format!("site{i}"),
                owner: "budi".into(),
                kind: if i % 2 == 0 { SiteKind::Php } else { SiteKind::Static },
                domains: vec![format!("s{i}.example.com"), format!("www.s{i}.example.com")],
                web_root: "public_html".into(),
                php_version: Some("8.3".into()),
                preset: *preset,
                php: PhpSettings::default(),
                tls: if i % 3 == 0 { Tls::default() } else { tls.clone() },
                rewrite: if i == 1 { crate::rewrite::template("thinkphp").unwrap().into() } else { String::new() },
                enabled: true,
                client_max_body_mb: None,
                waf: Default::default(),
                engine: Default::default(),
                lscache: false,
                hardening: Default::default(),
                app: None,
            };
            site.check().unwrap();
            w(&format!("/etc/nginx/neximus/sites/{}.conf", site.name), &site_config(&site, &ctx));
            for (pp, tt) in crate::protect::sample_files(&site.name, &site.waf.protection) {
                w(&pp, &tt);
            }
        }
        for (i, ws) in [true, false].iter().enumerate() {
            let p = ProxySpec {
                id: 100 + i as i64,
                name: format!("proxy{i}"),
                owner: "budi".into(),
                domains: vec![format!("p{i}.example.com"), "*.wild.example.com".into()].into_iter().take(if i == 0 { 2 } else { 1 }).collect(),
                scheme: if i == 0 { Scheme::Http } else { Scheme::Https },
                host: "127.0.0.1".into(),
                port: 5002,
                websocket: *ws,
                tls: tls.clone(),
                client_max_body_mb: Some(50),
                block_exploits: true,
                enabled: true,
                waf: Default::default(),
                streaming: i == 1,
                read_timeout: if i == 1 { Some(1800) } else { None },
            };
            w(&format!("/etc/nginx/neximus/sites/{}.conf", p.name), &proxy_config(&p, &ctx));
            for (pp, tt) in crate::protect::sample_files(&p.name, &p.waf.protection) {
                w(&pp, &tt);
            }
        }
    }
}

#[cfg(test)]
mod proxy_secret_tests {
    use super::*;

    const S: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn panel_vhosts_carry_the_secret() {
        let mut ctx = Ctx::default();
        assert!(!panel_config(7843, 7800, &ctx).contains("X-Cockpit-Proxy"), "no secret yet: unchanged output");
        ctx.proxy_secret = Some(S.into());
        let p = panel_config(7843, 7800, &ctx);
        assert!(p.contains(&format!("proxy_pass http://127.0.0.1:7800;\n        proxy_set_header X-Cockpit-Proxy \"{S}\";\n")));
        let d = panel_domain_config("panel.example.com", None, false, true, 7800, &ctx);
        assert_eq!(d.matches("X-Cockpit-Proxy").count(), d.matches("proxy_pass http://127.0.0.1:7800").count());
        // anything that is not 64 hex chars never reaches a config file
        ctx.proxy_secret = Some("x\"; evil".into());
        assert!(!panel_config(7843, 7800, &ctx).contains("X-Cockpit-Proxy"));
        assert!(!valid_proxy_secret(&S.to_uppercase()));
        ctx.proxy_secret = Some(S.into());
        let st = crate::uptime::status_page_config("status.example.com", None, "main", 7800, &ctx);
        assert_eq!(st.matches("X-Cockpit-Proxy").count(), 2, "both status locations");
    }

    #[test]
    fn patch_existing_files() {
        let old = panel_config(7843, 7800, &Ctx::default());
        let new = patch_proxy_secret(&old, 7800, S).unwrap();
        let mut ctx = Ctx::default();
        ctx.proxy_secret = Some(S.into());
        assert_eq!(new, panel_config(7843, 7800, &ctx), "patching gives exactly the fresh render");
        assert!(patch_proxy_secret(&new, 7800, S).is_none(), "idempotent");
        // a new secret replaces the old header instead of adding a second one
        let other = "f".repeat(64);
        let rotated = patch_proxy_secret(&new, 7800, &other).unwrap();
        assert_eq!(rotated.matches("X-Cockpit-Proxy").count(), 1);
        assert!(rotated.contains(&other));
        // other upstreams, other ports and files we did not write are left alone
        let webmail = format!("{MARK}\nserver {{\n    location / {{\n        proxy_pass http://127.0.0.1:7810;\n    }}\n}}\n");
        assert!(patch_proxy_secret(&webmail, 7800, S).is_none());
        let foreign = "server {\n    location / {\n        proxy_pass http://127.0.0.1:7800;\n    }\n}\n";
        assert!(patch_proxy_secret(foreign, 7800, S).is_none());
        assert!(patch_proxy_secret(&old, 7800, "short").is_none());
        // status pages proxy to a sub path
        let status = format!("{MARK}\n        proxy_pass http://127.0.0.1:7800/status/main;\n");
        assert!(patch_proxy_secret(&status, 7800, S).unwrap().contains("X-Cockpit-Proxy"));
    }
}
