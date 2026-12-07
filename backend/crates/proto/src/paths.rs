//! Where things live on the server. One place, so the API, the agent, the installer and the migration agree.

/// Unix socket of the root agent (only the `cockpit` system user may connect: SO_PEERCRED).
pub const AGENT_SOCKET: &str = "/run/cockpit/agent.sock";
/// System user the web API runs as.
pub const API_USER: &str = "cockpit";
/// Panel state: SQLite database, secret key, staged uploads, backups, stacks.
pub const STATE_DIR: &str = "/var/lib/cockpit";
pub const BACKUP_DIR: &str = "/var/lib/cockpit/backups";
pub const STACK_DIR: &str = "/var/lib/cockpit/stacks";
pub const CONFIG_DIR: &str = "/etc/cockpit";
/// Shared secret nginx sends to the API (X-Cockpit-Proxy) so the API can trust X-Real-IP (64 hex chars,
/// 0640 root:cockpit). Published by the agent only after every panel-facing vhost sends it.
pub const PROXY_SECRET: &str = "/etc/cockpit/proxy.secret";
/// The not-yet-published secret while the agent upgrades the vhosts (0600 root).
pub const PROXY_SECRET_PENDING: &str = "/etc/cockpit/proxy.secret.pending";
/// Tenants' homes: /var/www/users/<username>/{sites,logs,tmp,backups}
pub const TENANT_BASE: &str = "/var/www/users";
/// Prefix of the Linux user of a tenant ("cp-<username>"), so it never collides with system users.
pub const LINUX_USER_PREFIX: &str = "cp-";

/// nginx files written by the agent (included from /etc/nginx/conf.d/cockpit.conf).
pub const NGINX_ROOT: &str = "/etc/nginx/cockpit";
pub const NGINX_SITES: &str = "/etc/nginx/cockpit/sites";
pub const NGINX_HTTP: &str = "/etc/nginx/cockpit/http";
pub const NGINX_SNIPPETS: &str = "/etc/nginx/cockpit/snippets";
pub const NGINX_INCLUDE: &str = "/etc/nginx/conf.d/cockpit.conf";
/// HTTP-01 challenges for every host (location /.well-known/acme-challenge/).
pub const ACME_ROOT: &str = "/var/lib/cockpit/acme";
/// Certificates: Let's Encrypt ones stay in /etc/letsencrypt/live/cockpit-<name>/, imported ones go here.
pub const CERT_DIR: &str = "/etc/cockpit/ssl";
pub const CERTBOT_PREFIX: &str = "cockpit-";
pub const CERTBOT_DEPLOY_HOOK: &str = "/etc/letsencrypt/renewal-hooks/deploy/cockpit-nginx-reload";

/// Pure-FTPd virtual users (Debian layout).
pub const PUREFTPD_PASSWD: &str = "/etc/pure-ftpd/pureftpd.passwd";
pub const PUREFTPD_PDB: &str = "/etc/pure-ftpd/pureftpd.pdb";

/// Cron jobs of a user: /etc/cron.d/cockpit-<linux user>
pub const CRON_DIR: &str = "/etc/cron.d";

pub fn linux_user(username: &str) -> String {
    if username == "root" {
        return "root".into();
    }
    format!("{LINUX_USER_PREFIX}{username}")
}

pub fn tenant_home(username: &str) -> String {
    format!("{TENANT_BASE}/{username}")
}

pub fn site_dir(owner: &str, site: &str) -> String {
    format!("{TENANT_BASE}/{owner}/sites/{site}")
}

pub fn site_log(owner: &str, site: &str, kind: &str) -> String {
    format!("{TENANT_BASE}/{owner}/logs/{site}.{kind}.log")
}

pub fn php_socket(site: &str) -> String {
    format!("/run/php/cockpit-{site}.sock")
}

pub fn php_pool_file(version: &str, site: &str) -> String {
    format!("/etc/php/{version}/fpm/pool.d/cockpit-{site}.conf")
}

pub fn cert_paths(name: &str, letsencrypt: bool) -> (String, String) {
    if letsencrypt {
        (
            format!("/etc/letsencrypt/live/{CERTBOT_PREFIX}{name}/fullchain.pem"),
            format!("/etc/letsencrypt/live/{CERTBOT_PREFIX}{name}/privkey.pem"),
        )
    } else {
        (format!("{CERT_DIR}/{name}/fullchain.pem"), format!("{CERT_DIR}/{name}/privkey.pem"))
    }
}
