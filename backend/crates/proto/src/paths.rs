//! Where things live on the server. One place, so the API, the agent, the installer and the migration agree.

/// Prefix of every OS-level name the panel owns: systemd units, cron.d files, fail2ban jails, apt drop-ins.
/// (Until release 0.2 it was "cockpit", which clashes with the RHEL web console: see `legacy` below.)
pub const OS_PREFIX: &str = "neximus";
/// Unix socket of the root agent (only the `neximus` system user may connect: SO_PEERCRED).
pub const AGENT_SOCKET: &str = "/run/neximus/agent.sock";
/// System user the web API runs as.
pub const API_USER: &str = "neximus";
/// System user of the webmail service.
pub const WEBMAIL_USER: &str = "neximus-webmail";
/// systemd units of the panel itself.
pub const PANEL_UNIT: &str = "neximus-panel.service";
pub const AGENT_UNIT: &str = "neximus-agent.service";
pub const WEBMAIL_UNIT: &str = "neximus-webmail.service";
/// Panel state: SQLite database, secret key, staged uploads, backups, stacks.
pub const STATE_DIR: &str = "/var/lib/neximus";
pub const BACKUP_DIR: &str = "/var/lib/neximus/backups";
pub const STACK_DIR: &str = "/var/lib/neximus/stacks";
pub const CONFIG_DIR: &str = "/etc/neximus";
/// Shared secret nginx sends to the API (X-Cockpit-Proxy) so the API can trust X-Real-IP (64 hex chars,
/// 0640 root:neximus). Published by the agent only after every panel-facing vhost sends it.
pub const PROXY_SECRET: &str = "/etc/neximus/proxy.secret";
/// The not-yet-published secret while the agent upgrades the vhosts (0600 root).
pub const PROXY_SECRET_PENDING: &str = "/etc/neximus/proxy.secret.pending";
/// Tenants' homes: /var/www/users/<username>/{sites,logs,tmp,backups}
pub const TENANT_BASE: &str = "/var/www/users";
/// Prefix of the Linux user of a tenant ("cp-<username>"), so it never collides with system users.
pub const LINUX_USER_PREFIX: &str = "cp-";

/// nginx files written by the agent (included from /etc/nginx/conf.d/neximus.conf).
pub const NGINX_ROOT: &str = "/etc/nginx/neximus";
pub const NGINX_SITES: &str = "/etc/nginx/neximus/sites";
pub const NGINX_HTTP: &str = "/etc/nginx/neximus/http";
pub const NGINX_SNIPPETS: &str = "/etc/nginx/neximus/snippets";
pub const NGINX_INCLUDE: &str = "/etc/nginx/conf.d/neximus.conf";
/// HTTP-01 challenges for every host (location /.well-known/acme-challenge/).
pub const ACME_ROOT: &str = "/var/lib/neximus/acme";
/// Certificates: Let's Encrypt ones stay in /etc/letsencrypt/live/cockpit-<name>/, imported ones go here.
pub const CERT_DIR: &str = "/etc/neximus/ssl";
pub const CERTBOT_PREFIX: &str = "cockpit-";
pub const CERTBOT_DEPLOY_HOOK: &str = "/etc/letsencrypt/renewal-hooks/deploy/cockpit-nginx-reload";

/// Pure-FTPd virtual users (Debian layout).
pub const PUREFTPD_PASSWD: &str = "/etc/pure-ftpd/pureftpd.passwd";
pub const PUREFTPD_PDB: &str = "/etc/pure-ftpd/pureftpd.pdb";

/// Cron jobs of a user: /etc/cron.d/neximus-<linux user>
pub const CRON_DIR: &str = "/etc/cron.d";

/// Names used before the rename to `neximus` (release 0.1). Only read, never written: the installer's upgrade step
/// (scripts/lib/rename.sh) moves an old server to the new names; these let the code recognise what it left behind
/// (firewall rules tagged before the upgrade, settings saved with the old jail names, a transient timer still pending).
pub mod legacy {
    pub const OS_PREFIX: &str = "cockpit";
    pub const NGINX_ROOT: &str = "/etc/nginx/cockpit";
}

/// /etc/cron.d/neximus-<linux user>
pub fn cron_file(linux_user: &str) -> String {
    format!("{CRON_DIR}/{OS_PREFIX}-{linux_user}")
}

/// A panel-owned name for systemd units, firewall tags, fail2ban jails: "neximus-<what>".
pub fn os_name(what: &str) -> String {
    format!("{OS_PREFIX}-{what}")
}

/// The same name as release 0.1 wrote it ("cockpit-<what>"), to recognise leftovers.
pub fn legacy_os_name(what: &str) -> String {
    format!("{}-{what}", legacy::OS_PREFIX)
}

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

/// PHP-FPM pool of a site in this host's PHP layout (platform.rs): Debian /etc/php/<v>/fpm/pool.d, Remi
/// /etc/opt/remi/php<XY>/php-fpm.d, Arch /etc/php(-legacy)/php-fpm.d. A version the host cannot resolve (Arch: not one
/// of its slots) keeps the Debian path.
pub fn php_pool_file(version: &str, site: &str) -> String {
    match crate::platform::host_php().resolve(version) {
        Some(b) => b.pool_file(site),
        None => format!("/etc/php/{version}/fpm/pool.d/cockpit-{site}.conf"),
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_names() {
        assert_eq!(API_USER, "neximus");
        assert_eq!(cron_file("cp-budi"), "/etc/cron.d/neximus-cp-budi");
        assert_eq!(os_name("reboot"), "neximus-reboot");
        assert_eq!(legacy_os_name("db-mariadb"), "cockpit-db-mariadb");
        for p in [AGENT_SOCKET, STATE_DIR, BACKUP_DIR, STACK_DIR, CONFIG_DIR, PROXY_SECRET, NGINX_ROOT, NGINX_INCLUDE, ACME_ROOT, CERT_DIR] {
            assert!(p.contains("neximus") && !p.contains("cockpit"), "{p}");
        }
        assert!(PANEL_UNIT.starts_with(OS_PREFIX) && AGENT_UNIT.starts_with(OS_PREFIX) && WEBMAIL_UNIT.starts_with(OS_PREFIX));
        // kept on purpose: certbot lineages and PHP pools are data the upgrade does not move
        assert_eq!(cert_paths("blog", true).0, "/etc/letsencrypt/live/cockpit-blog/fullchain.pem");
        assert_eq!(cert_paths("blog", false).0, "/etc/neximus/ssl/blog/fullchain.pem");
        // the host is the generic Debian family in unit tests: the path of release 0.1
        assert_eq!(php_pool_file("8.3", "shop"), "/etc/php/8.3/fpm/pool.d/cockpit-shop.conf");
        assert_eq!(php_socket("shop"), "/run/php/cockpit-shop.sock");
    }
}
