//! Operations the root agent performs. Each is typed: no field is ever pasted into a shell. The API decides *who*
//! may ask for what (RBAC, quotas, ownership); the agent checks that every value is well-formed and stays inside
//! its owner's folder.
use crate::security::{AppDb, AppKind, F2bSettings, WafGlobal};
use crate::spec::{ProxySpec, SiteSpec};
use crate::validate::{self, V};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ServiceVerb {
    Start,
    Stop,
    Restart,
    Reload,
    Enable,
    Disable,
}

impl ServiceVerb {
    pub fn as_str(&self) -> &'static str {
        match self {
            ServiceVerb::Start => "start",
            ServiceVerb::Stop => "stop",
            ServiceVerb::Restart => "restart",
            ServiceVerb::Reload => "reload",
            ServiceVerb::Enable => "enable",
            ServiceVerb::Disable => "disable",
        }
    }
}

/// Services the panel may control. Anything else is refused by the agent. Logical names (`firewall`, `php8.3-fpm`,
/// `redis-server`; `ufw` = old name of `firewall`) are what the API and the UI use; the real unit of such a name on
/// this host (`firewalld`, `php83-php-fpm`, `valkey`, see platform.rs) is accepted too, because the agent maps the
/// logical name before it calls systemctl.
pub fn controllable_service(name: &str) -> bool {
    if controllable_logical(name) {
        return true;
    }
    let host = crate::platform::host();
    host.logical_of(name, &crate::platform::host_php()).is_some_and(|l| controllable_logical(&l))
}

fn controllable_logical(name: &str) -> bool {
    const FIXED: &[&str] = &[
        "nginx", "mariadb", "mysql", "postgresql", "pure-ftpd", "docker", "cron", "ufw", "firewall", "fail2ban", "postfix", "dovecot",
        "rspamd", "redis-server", "pdns", "certbot.timer", "apache2", "lshttpd", "lsws",
    ];
    if FIXED.contains(&name) {
        return true;
    }
    // php8.3-fpm
    if let Some(v) = name.strip_prefix("php").and_then(|r| r.strip_suffix("-fpm")) {
        return validate::php_version(v).is_ok();
    }
    false
}

/// Software the panel can install. Fixed list; the packages of each depend on the platform
/// (`platform::Platform::component_packages`). `Ufw` is "the firewall" (firewalld on RHEL); its wire name stays.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "name", rename_all = "snake_case")]
pub enum Component {
    Nginx,
    Php { version: String },
    Mariadb,
    Postgresql,
    PureFtpd,
    Certbot,
    Docker,
    Ufw,
    Fail2ban,
    Zstd,
    /// libmodsecurity3 + the nginx connector built as a dynamic module for the installed nginx + OWASP CRS
    Modsecurity,
    /// Apache behind nginx (127.0.0.1:8081)
    Apache,
    /// OpenLiteSpeed behind nginx (127.0.0.1:8088), from the LiteSpeed repository
    Openlitespeed,
    /// LiteSpeed's PHP build for OpenLiteSpeed sites (lsphp83, ...)
    Lsphp { version: String },
}

impl Component {
    /// Every component the packages page lists (one row per offered PHP version) on this host's platform
    /// (Debian: PHP_VERSIONS and the LiteSpeed rows, as before the port; Arch: the PHP slots, no LiteSpeed).
    pub fn all() -> Vec<Component> {
        let host = crate::platform::host();
        let mut v = vec![Component::Nginx];
        v.extend(crate::platform::host_php().offered_versions().into_iter().map(|version| Component::Php { version }));
        v.extend([
            Component::Mariadb,
            Component::Postgresql,
            Component::PureFtpd,
            Component::Certbot,
            Component::Docker,
            Component::Ufw,
            Component::Fail2ban,
            Component::Zstd,
            Component::Modsecurity,
            Component::Apache,
        ]);
        if host.supports(crate::platform::Feature::Openlitespeed) {
            v.push(Component::Openlitespeed);
        }
        if host.supports(crate::platform::Feature::Lsphp) {
            v.extend(crate::php::LSPHP_VERSIONS.iter().map(|x| Component::Lsphp { version: x.to_string() }));
        }
        v
    }

    pub fn label(&self) -> String {
        match self {
            Component::Nginx => "Nginx".into(),
            Component::Php { version } => format!("PHP {version}"),
            Component::Mariadb => "MariaDB".into(),
            Component::Postgresql => "PostgreSQL".into(),
            Component::PureFtpd => "Pure-FTPd".into(),
            Component::Certbot => "Certbot".into(),
            Component::Docker => "Docker".into(),
            Component::Ufw => match crate::platform::host().firewall() {
                crate::platform::FirewallKind::Ufw => "UFW firewall".into(),
                crate::platform::FirewallKind::Firewalld => "firewalld".into(),
            },
            Component::Fail2ban => "Fail2ban".into(),
            Component::Zstd => "zstd".into(),
            Component::Modsecurity => "ModSecurity".into(),
            Component::Apache => "Apache".into(),
            Component::Openlitespeed => "OpenLiteSpeed".into(),
            Component::Lsphp { version } => format!("LSPHP {version}"),
        }
    }

    /// Packages that make the component on this host (the first one decides "installed" and the version shown).
    /// Delegates to `platform::host().component_packages` (Debian: the list used before the port).
    pub fn packages(&self) -> Vec<String> {
        crate::platform::host().component_packages(self)
    }

    /// The same on a given platform.
    pub fn packages_on(&self, p: &crate::platform::Platform) -> Vec<String> {
        p.component_packages(self)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogKind {
    Access,
    Error,
    Php,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Challenge {
    Http01,
    Dns01Cloudflare { token: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OpenMode {
    Read,
    /// create or truncate
    Write,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ArchiveFormat {
    Zip,
    TarGz,
    TarZst,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CronEntry {
    pub id: i64,
    pub schedule: String,
    pub command: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FwAction {
    Allow,
    Deny,
    Limit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FwProto {
    Tcp,
    Udp,
    Any,
}

/// Every request the API can send. `#[serde(tag = "op")]`: `{"op":"site_apply","site":{...}}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Op {
    Ping,
    /// OS, kernel, installed versions (nginx, php, mariadb, postgres, pure-ftpd, docker, certbot)
    Inventory,
    /// the platform of this host + probed facts → platform::PlatformInfo (docs/PLATFORMS.md)
    Platform,

    // ---- services and packages
    ServiceStatus { services: Vec<String> },
    ServiceAction { service: String, verb: ServiceVerb },
    /// streams apt output
    PackageInstall { component: Component },
    /// apt update (+ upgrade); streams
    SystemUpdate { upgrade: bool },

    // ---- tenants (Linux users)
    TenantCreate { username: String },
    TenantDelete { username: String, remove_files: bool },
    TenantDiskUsage { username: String },
    /// lock / unlock a tenant's Linux account (suspend)
    TenantSetLocked { username: String, locked: bool },

    // ---- nginx sites and proxies
    /// base snippets, include file, ACME folder, default server; idempotent
    NginxBootstrap,
    SiteApply { site: SiteSpec },
    SiteRemove { name: String, owner: String, remove_files: bool },
    /// Ownership transfer (phase 9): move `sites/<name>` (and its logs) from `from`'s home to `to`'s, chown what the
    /// old tenant owned to the new tenant, then write the site's configs for the new owner (`site`, owner = `to`).
    /// Any failure moves everything back and re-applies `old`.
    SiteMove { name: String, from: String, to: String, site: SiteSpec, old: SiteSpec },
    ProxyApply { proxy: ProxySpec },
    ProxyRemove { name: String },
    /// raw config of a site/proxy as written (read-only view)
    ConfigRead { name: String },
    /// `source`: which server's log (Apache / OpenLiteSpeed keep their own per site); the PHP log is the same
    ReadLog {
        owner: String,
        site: String,
        kind: LogKind,
        lines: u32,
        #[serde(default)]
        source: crate::spec::Engine,
    },
    PhpVersions,

    // ---- certificates
    /// certbot certonly; streams its output
    /// `force`: issue a new certificate even when the current one is not due (recreate)
    CertIssue {
        name: String,
        domains: Vec<String>,
        email: String,
        challenge: Challenge,
        #[serde(default)]
        force: bool,
    },
    CertRenew { name: String },
    CertImport { name: String, cert_pem: String, key_pem: String },
    CertRemove { name: String },
    /// name, domains, expiry of every cockpit certificate (Let's Encrypt and imported)
    CertList,

    // ---- FTP (Pure-FTPd virtual users)
    /// password or an existing crypt hash (migration); dir is relative to the owner's home
    FtpUpsert { login: String, owner: String, dir: String, password: Option<String>, hash: Option<String> },
    FtpDelete { login: String },
    FtpSetEnabled { login: String, enabled: bool },

    // ---- files (done as the owner's Linux user; owner "root" = whole server, admin only)
    FsList { owner: String, path: String },
    FsStat { owner: String, path: String },
    FsMkdir { owner: String, path: String },
    FsDelete { owner: String, paths: Vec<String> },
    FsRename { owner: String, from: String, to: String },
    /// Container file manager, stopped container: delete / mkdir / rename inside one of its volume or bind mounts,
    /// on the host mountpoint (the agent inspects the container itself and refuses running containers and escapes).
    ContainerMountFs { container: String, path: String, action: crate::cfiles::MountFsAction },
    /// unpack a .zip / .7z / .tar* that is inside a container into a folder of it (copied out, checked, unpacked on
    /// the host as `nobody`, copied back owned by `uid:gid`); works running or stopped, needs nothing in the image
    ContainerExtract { container: String, archive: String, dest: String, uid: u32, gid: u32 },
    /// security review X1: right before the panel starts/recreates a container, re-check its bind sources: walked
    /// without following symlinks below the tenant base / stack folder, and for a tenant's container (`owner`)
    /// still inside that tenant's home or stack folder
    DockerBindsCheck { owner: Option<String>, sources: Vec<String> },
    /// security review X1: after a start (Docker `start` event) of a tenant's container: the bind mounts the
    /// kernel made must come from the tenant's folders, else the agent stops the container and answers an error
    DockerMountsVerify { owner: String, container: String },
    FsCopy { owner: String, from: String, to: String },
    FsChmod { owner: String, path: String, mode: String, recursive: bool },
    /// answers with an open file descriptor (SCM_RIGHTS) opened as the owner
    FsOpen { owner: String, path: String, mode: OpenMode },
    FsExtract { owner: String, archive: String, dest: String },
    FsCompress { owner: String, paths: Vec<String>, dest: String, format: ArchiveFormat },

    // ---- terminal: answers with the PTY master (SCM_RIGHTS) of a login shell as `user`; `cwd` (relative to the
    // user's home, to / for root) is where the shell starts: the shell changes into it as the user (the kernel
    // checks the access), its home when that fails
    TerminalOpen {
        user: String,
        cols: u16,
        rows: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<String>,
    },

    // ---- cron: /etc/cron.d/neximus-<linux user>, all the owner's jobs at once
    CronWrite { owner: String, jobs: Vec<CronEntry> },
    CronRun { owner: String, command: String },

    // ---- backups: archives in /var/lib/neximus/backups/<owner>/ (readable by the API)
    BackupPaths { owner: String, paths: Vec<String>, file: String },
    RestorePaths { owner: String, file: String, dest: String },
    /// Move per-item backup archives from one owner's backup folder to another's (ownership transfer).
    BackupMove { from: String, to: String, files: Vec<String> },

    // ---- databases: create the panel's admin logins (unix-socket root access), once
    DbBootstrap { engine: DbEngine, password: String },

    // ---- firewall (ufw; firewalld on RHEL)
    FirewallStatus,
    FirewallRule { action: FwAction, port: String, proto: FwProto, from: Option<String>, comment: Option<String> },
    /// `id`: the rule id the status listed for that number (firewalld has no rule numbers: the agent re-lists and
    /// refuses a stale number); None = by number only (ufw, older clients)
    FirewallDelete {
        number: u32,
        #[serde(default)]
        id: Option<String>,
    },
    FirewallEnable { enabled: bool },

    // ---- mail (postfix + dovecot on the aaPanel-style SQLite database)
    MailOverview,
    MailDomainUpsert { domain: String, active: bool, mailbox_quota_mb: u64, quota_mb: u64 },
    MailDomainDelete { domain: String },
    /// security review M2: (panel username, its mail domains) → the local-senders map for rspamd's DKIM signing of
    /// local (PHP) mail, rspamd's DKIM policy and postfix's sender login check (idempotent; no-op without mail)
    /// (`senders` absent: the map is kept as it is, e.g. from the installer)
    MailSenderPolicy {
        #[serde(default)]
        senders: Option<Vec<(String, Vec<String>)>>,
    },
    MailboxUpsert { address: String, password: Option<String>, full_name: String, quota_mb: u64, active: bool },
    MailboxDelete { address: String, remove_mail: bool },
    MailAliasUpsert { address: String, goto: Vec<String>, active: bool },
    MailAliasDelete { address: String },
    /// point postfix + dovecot at a certificate (SNI per domain where possible)
    MailSetCert { cert: String, letsencrypt: bool },
    /// mail TLS now in use: {hostname, cert_file, key_file, self_signed, expires_at, domains}
    MailTlsStatus,
    /// DKIM key of a mail domain (rspamd): {selector, public_record, exists}; `generate` makes one when missing
    /// (or replaces it with `force`) and wires it into rspamd's dkim_signing
    MailDkim { domain: String, generate: bool, force: bool },

    // ---- WAF and Fail2ban (see security.rs)
    /// writes the global light-WAF rules and IP lists, tests and reloads nginx
    WafGlobalApply { waf: WafGlobal },
    /// last blocked requests: [{time, ip, site, host, method, uri, reason, status, ua}] (site = None: all)
    WafLog { site: Option<String>, lines: u32 },
    /// {installed, module_loaded, crs_version, nginx_version}
    ModsecStatus,
    /// {installed, running, jails: [{name, enabled, currently_banned, total_banned, banned_ips}]}
    Fail2banStatus,
    /// writes /etc/fail2ban/jail.d/neximus.local (+ the panel's filters) and reloads
    Fail2banConfigure { settings: F2bSettings },
    Fail2banBan { jail: String, ip: String },
    /// jail None = every jail
    Fail2banUnban { jail: Option<String>, ip: String },

    // ---- traffic statistics: parses the access logs of every site/proxy since the last call (offsets kept by
    // the agent): {sites: {<name>: {minutes: [{t, requests, bytes, s2xx, s3xx, s4xx, s5xx}], paths: {..}, ips: {..},
    // statuses: {..}, user_agents: {..}}}}
    TrafficCollect,
    /// F6/F13: download DB-IP Lite country data + Google/Bing crawler ranges, regenerate the nginx geo files, reload
    /// nginx: {source_month, ranges_v4, ranges_v6, search_prefixes, countries_in_use}
    GeoUpdate,
    /// {available, updated_at, source_month, ranges_v4, ranges_v6, countries_in_use, search_ranges}
    GeoStatus,

    // ---- software packages (phase 5): versions, upgrade, remove (never purge, never autoremove)
    /// [{component, installed, version, candidate, upgradable, held, packages}] for every component + PHP version
    PackageStatus,
    /// apt-get install --only-upgrade; `force` lets nginx upgrade while held for ModSecurity (module rebuild needed)
    PackageUpgrade {
        component: Component,
        #[serde(default)]
        force: bool,
    },
    PackageRemove { component: Component },

    // ---- PHP settings (phase 5); see php.rs
    /// effective FPM values of the curated keys, loaded extensions, the 99-cockpit.ini drop-ins (fpm, cli)
    PhpIni {
        version: String,
        #[serde(default)]
        flavor: crate::php::Flavor,
    },
    /// replaces the 99-cockpit.ini drop-in (empty map = remove it); fpm (+ cli); php-fpm -t, reload, restore on failure
    PhpIniSet {
        version: String,
        values: std::collections::BTreeMap<String, String>,
        cli_too: bool,
        #[serde(default)]
        flavor: crate::php::Flavor,
    },
    PhpIniRawRead {
        version: String,
        sapi: crate::php::Sapi,
        #[serde(default)]
        flavor: crate::php::Flavor,
    },
    PhpIniRawWrite {
        version: String,
        sapi: crate::php::Sapi,
        content: String,
        #[serde(default)]
        flavor: crate::php::Flavor,
    },
    /// [{name, installed, enabled_fpm, enabled_cli, package, bundled, description}]
    PhpExtensions {
        version: String,
        #[serde(default)]
        flavor: crate::php::Flavor,
    },
    PhpExtensionToggle {
        version: String,
        name: String,
        enabled: bool,
        cli_too: bool,
        #[serde(default)]
        flavor: crate::php::Flavor,
    },
    /// whitelist only (php::EXTENSIONS); streams apt output
    PhpExtensionInstall {
        version: String,
        name: String,
        #[serde(default)]
        flavor: crate::php::Flavor,
    },

    // ---- web engines (phase 8): Apache / OpenLiteSpeed behind nginx; see engines.rs
    /// [{engine, installed, running, version, listen, status: EngineStats|null}] for nginx, apache, ols
    WebEngineStatus,
    /// apache: systemctl restart apache2; ols: graceful restart (lswsctrl)
    WebEngineRestart { engine: crate::spec::Engine },
    /// GET / of each domain through nginx on this server (HTTPS when `https`): [{domain, status, size}]
    SiteProbe { domains: Vec<String>, https: bool },
    /// the site's .htaccess (in its web root), read as the tenant: {path, content, exists}
    HtaccessRead { owner: String, site: String, web_root: String },
    /// write it as the tenant (previous copy kept in /var/lib/neximus/htaccess/<site>/), probe the domains, restore
    /// it when a domain turns into 500 (error: the engine's error log tail)
    HtaccessWrite { site: SiteSpec, content: String },
    /// empty the LSCache storage of an OpenLiteSpeed site
    LscachePurge { name: String },

    // ---- the panel on its own domain (http/12-panel-domain.conf). domain None = remove. cert: a Let's Encrypt
    // certificate name (None = HTTP only, for the first ACME challenge). basic_auth_user None = no basic auth;
    // password None = keep the current htpasswd. waf: the light WAF in block mode.
    PanelDomainApply {
        domain: Option<String>,
        cert: Option<String>,
        basic_auth_user: Option<String>,
        basic_auth_password: Option<String>,
        waf: bool,
    },

    // ---- one-click apps into an existing site (files written as the owner; streams progress)
    SiteInstallApp { name: String, owner: String, app: AppKind, db: Option<AppDb>, site_url: String },

    // ---- database servers (phase 6; see dbtune.rs). The API runs the SQL (SET GLOBAL, users, KILL); the agent owns
    // the drop-in file, restarts, logs, certificates, ufw and pg_hba.
    /// {engine, dropin_path, content, values, service, pg_version, running, scheduled_restart, ssl_files}
    DbTuneRead { engine: DbEngine },
    /// merges curated settings (None = remove) into the drop-in, validates the server configuration (restored when
    /// refused), then restarts now / schedules 01:00 Asia/Jakarta / leaves it
    DbTuneSet { engine: DbEngine, values: std::collections::BTreeMap<String, Option<String>>, restart: DbRestartWhen },
    /// the whole drop-in as text (same checks)
    DbTuneRaw { engine: DbEngine, content: String, restart: DbRestartWhen },
    /// now: restart, wait up to 60 s for the server, restore the last good drop-in if it does not come back;
    /// schedule: transient timer at the next 01:00 Asia/Jakarta; cancel: remove that timer
    DbRestart { engine: DbEngine, when: DbRestartWhen },
    /// slow query log entries, newest first. MariaDB: `path` = @@slow_query_log_file (inside /var/lib/mysql or
    /// /var/log/mysql); PostgreSQL: the cluster's server log
    DbSlowLog { engine: DbEngine, path: Option<String>, limit: u32 },
    /// remote access for `sources` (CIDR/addresses): listen on all addresses + TLS (CA and server certificate made
    /// once; `san` = names/IPs in the certificate) when not empty, firewall rules (ufw or firewalld) tagged neximus-db-<engine> on `port`
    /// reconciled, pg_hba block rewritten (PostgreSQL). Never restarts: the API tells the user when one is needed.
    DbRemoteApply { engine: DbEngine, sources: Vec<String>, port: u16, hba: Vec<crate::dbtune::HbaEntry>, san: Vec<String> },
    /// {listen_configured, tls: {enabled, ca_pem, fingerprint}, rules: [source]}
    DbRemoteStatus { engine: DbEngine, port: u16 },

    // ---- webmail (phase 6; docs/WEBMAIL.md)
    /// nginx for webmail.<domain> (cert None = HTTP only for the first challenge)
    WebmailVhostApply { domain: String, cert: Option<String>, waf: bool, upload_mb: u32 },
    WebmailVhostRemove { domain: String },
    // ---- uptime status pages (phase 12, F2)
    /// nginx for a status page on its own domain (cert None = HTTP only for the first challenge); proxies `/` and
    /// `/status.json` to the panel's public route /status/<slug>
    StatusPageVhostApply { domain: String, cert: Option<String>, slug: String },
    StatusPageVhostRemove { domain: String },
    /// dovecot-managesieved on 127.0.0.1:4190 (doveconf -n, dovecot reload, rollback); streams apt output.
    /// `restart`: restart dovecot instead of reloading it (needed when the running dovecot predates the package)
    WebmailManageSieve {
        #[serde(default)]
        restart: bool,
    },
    /// {installed, running, version, checks: {imap_ok, smtp_ok, sieve_ok}|null, managesieve}
    WebmailStatus,
    /// site folders → the Roundcube installations among them: [{dir, config, db_name, db_user}]
    WebmailRoundcubeFind { dirs: Vec<String> },
    /// `neximus-webmail import-roundcube --config <config>` → its JSON {users, identities, contacts}
    WebmailImportRoundcube { config: String },

    // ---- full server backup (phase 7; see fullbackup.rs and docs/API.md)
    /// one set: archives, manifest, uploads, GFS retention locally and on every destination; streams
    FullBackupRun { spec: crate::fullbackup::RunSpec },
    /// local sets: [{id, manifest|null, running, size}] + {free_bytes}
    FullBackupSets,
    /// remove a set locally and (when given) on these destinations
    FullBackupDelete { set: String, destinations: Vec<crate::fullbackup::Dest> },
    /// open an archive of a set (`set` None: a prepared download) and pass the file descriptor
    FullBackupOpen { set: Option<String>, file: String },
    /// children of `path` inside a .tar.zst item (listing cached next to the set)
    FullBackupTree { set: String, file: String, path: String },
    /// pull chosen paths out of an item; streams
    FullBackupExtract { set: String, file: String, paths: Vec<String>, to: crate::fullbackup::ExtractTo },
    /// restore one item (original place, or under a new name); streams
    FullBackupRestore { set: String, file: String, mode: crate::fullbackup::RestoreMode, new_name: Option<String>, mailbox: Option<String> },
    /// download a remote set into the local folder (decrypt + check hashes); streams
    FullBackupFetch { set: String, dest: crate::fullbackup::Dest, passphrase: Option<String> },
    /// sets present on a destination: [RemoteIndex]
    FullBackupRemoteSets { dest: crate::fullbackup::Dest },
    /// hashes + zstd -t of local sets (one or all); destination listings; `deep`: download+decrypt+hash the newest
    /// remote set; streams
    FullBackupVerify { set: Option<String>, destinations: Vec<crate::fullbackup::Dest>, deep: bool, passphrase: Option<String> },
    /// write, read back and delete a probe; SFTP pins the host key on first contact → {ok, latency_ms, host_key_fp}
    FullBackupDestTest { dest: crate::fullbackup::Dest },
    /// the SSH key used for SFTP destinations (made on first use) → {public_key}
    FullBackupSshKey,

    // ---- logs system (phase 11; see logs.rs and docs/API.md)
    /// availability of the whitelisted sources → {journal: {name: bool}, files: {id: size|null}}
    LogSources,
    /// entries of one source, newest first, filtered; `before` = continue below that entry's position →
    /// {entries: [LogEntry with pos], exhausted, scanned_bytes}
    LogQuery {
        src: crate::logs::LogSrc,
        #[serde(default)]
        filter: crate::logs::Filter,
        since: Option<i64>,
        until: Option<i64>,
        before: Option<String>,
        limit: u32,
        max_bytes: u64,
    },
    /// entries written after `after` (None = start at the current end), oldest first, unfiltered → {entries, position}
    LogTail { src: crate::logs::LogSrc, after: Option<String>, limit: u32 },

    // ---- phase 12 F1 health center / F14 cleanup + Redis migration (maintenance.rs, docs/API.md)
    /// reboot-required, upgradable packages, unattended-upgrades state, apt busy, admin password file, ufw/fail2ban
    HealthProbe { blacklist: Vec<String> },
    /// write /etc/apt/apt.conf.d/52neximus-unattended (validated with apt-config dump, restored on failure)
    UnattendedConfig { enabled: bool, blacklist: Vec<String> },
    /// unattended-upgrade -v now (honours the blacklist; mail/Redis/Docker not restarted); streams
    SecurityUpdatesRun,
    /// reboot after `delay_secs` through a transient timer (neximus-reboot)
    RebootSchedule { delay_secs: u32 },
    RebootCancel,
    /// sizes of what the cleanup can remove; `known_backups` = "<dir>/<file>" the panel knows, `owners` = the backup
    /// folders to look into (panel users + "root"); other files there are orphans
    CleanupScan { known_backups: Vec<String>, owners: Vec<String> },
    /// remove the chosen items (each re-validated); streams → {freed_bytes, done, failed}
    CleanupRun { items: Vec<crate::maintenance::CleanupItem> },
    /// old aaPanel Redis and the redis.io package: present, running, versions, migration state
    RedisStatus,
    /// move the aaPanel Redis to redis-server 7.4 from packages.redis.io (rollback on failure); streams
    RedisMigrate,
    /// back to the old aaPanel Redis (stop + disable redis-server, restore its init script, start it); streams
    RedisRollback,
    /// archive /www/server/redis to /var/backups and remove it (only after a successful migration)
    RedisRemoveOld,

    // ---- phase 12 F11: Docker image updates & Trivy
    /// install Trivy `version` from the official GitHub release (SHA-256 checked) to /usr/local/bin/trivy and create its
    /// cache dir for the panel user; streams → {version, path}
    TrivyInstall { version: String },
    /// archive Docker volumes before an image update into imgupd::VOLUME_BACKUP_DIR/<label>/<volume>.tar.zst (old
    /// folders pruned); streams → {dir, files: [{volume, file, size}]}
    DockerVolumeArchive { volumes: Vec<String>, label: String },

    // ---- phase 12 F3: Telegram bot actions (see bot.rs)
    /// `nginx -t` / `php-fpm<v> -t`, then `systemctl reload|restart` (nginx or php<v>-fpm only) → {service, verb, test}
    BotWebService { service: String, restart: bool },
    /// block: `ufw prepend deny from <target>` (or a fail2ban ban when ufw is not active); unblock: delete that ufw rule
    /// and unban from every fail2ban jail → {target, ufw, fail2ban}
    BotIpBlock { target: String, block: bool },

    // ---- phase 12 F8/F10: staging & WordPress (wordpress.rs)
    /// copy sites/<from> to sites/<to> as the tenant (`to` must not exist yet); the copy's .cockpit folder and the
    /// WordPress login mu-plugin under `web_root` are removed → {path, files, bytes}
    SiteClone { owner: String, from: String, to: String, web_root: String },
    /// rsync sites/<from>/ → sites/<to>/ as the tenant (anchored excludes, .cockpit always left out); streams → {ok}
    SiteSync { owner: String, from: String, to: String, exclude: Vec<String>, delete: bool },
    /// replace sites/<site> by a per-item site backup (`file` in the owner's backup folder): the current folder is moved
    /// aside first, put back when the extraction fails, removed after success; streams → {restored}
    SiteRestoreReplace { owner: String, site: String, file: String },
    /// database settings of the site's wp-config.php (web root) or Laravel .env (site folder or its parent) →
    /// SiteDbConfig | null
    SiteDbConfigRead { owner: String, site: String, web_root: String },
    /// point that config at another database (Laravel: also APP_URL), written as the tenant → {file}
    SiteDbConfigWrite { owner: String, site: String, web_root: String, db_name: String, db_user: String, db_password: String, url: Option<String> },
    /// download wp-cli.phar, check its published SHA-512, install /usr/local/bin/wp; streams → {version}
    WpCliInstall,
    /// → {installed, version}
    WpCliStatus,
    /// WordPress version of each site, null when it is not WordPress → [{name, version}]
    WpDetect { sites: Vec<crate::wordpress::WpSite> },
    /// read-only WP-CLI overview (versions, updates when `check_updates`, plugins, themes, admins, URLs, flags)
    WpInfo { site: crate::wordpress::WpSite, check_updates: bool },
    /// one fixed WP-CLI command as the tenant; streams → {output, json?, password? (ResetPassword only)}
    WpRun { site: crate::wordpress::WpSite, action: crate::wordpress::WpAction },
    /// (re)write the login mu-plugin and the site secret, create a single-use nonce → {token, expires}
    WpLogin { site: crate::wordpress::WpSite, user_id: u64 },
    /// as the tenant: folders u=rwx,g=rx,o= (setgid kept), files u=rw,g=r,o= → {dirs, files}
    SiteFixPermissions { owner: String, site: String },
    // ---- phase 12 F9: app sites (the unit itself is written by SiteApply for SiteKind::App)
    /// start / stop / restart an app's service → {active, ...status}
    /// `port` (port mode): before a start/restart a squatter on it is stopped (tenant/unprivileged) or the start is
    /// refused (root/system), and after it the listener must be the app's own unit
    AppControl {
        name: String,
        action: AppAction,
        #[serde(default)]
        port: Option<u16>,
    },
    /// state of an app's service + a probe of 127.0.0.1:<port>[health_path] → {active, sub, pid, memory, restarts, since, listening, health}
    AppStatus { name: String, port: u16, health_path: Option<String> },
    /// the app's build command in a transient sandboxed unit as the tenant; streams → {ok, seconds}
    AppBuild { site: SiteSpec },
    /// download + verify + unpack a runtime (node: official tarball, sha256 from SHASUMS256.txt; python: apt python3.X-venv); streams
    AppRuntimeInstall { runtime: crate::apprun::AppRuntime, version: String },
    /// installed runtimes → {node: ["20", ...], python: [{version, venv}], arch}
    AppRuntimes,
    /// who listens on each app's port → {apps: [{name, port, owner: PortOwner, pid}], actions: [...]} (SocketBind* is not
    /// enforced on systemd 249). With `enforce`, every listener of the whole app port range that is not the assigned
    /// app's unit is stopped when it belongs to a tenant/unprivileged user (SIGTERM, SIGKILL after 3 s), reported otherwise.
    AppPorts {
        apps: Vec<(String, u16)>,
        #[serde(default)]
        enforce: bool,
    },

    // ---- phase 12 F5: malware scanner (malware.rs; clamscan only, no clamd)
    /// ClamAV version, signature database, freshclam service → {installed, version, db_version, db_date, freshclam_active, db_present}
    MalwareStatus,
    /// apt clamav clamav-freshclam (mail and Docker held by policy-rc.d); streams
    MalwareInstall,
    /// one clamscan run over every target + the panel heuristics (sites only); streams progress →
    /// {findings: [RawFinding], summary: ClamSummary, truncated, clamav: bool}
    MalwareScan { sites: Vec<crate::malware::SiteTarget>, maildir: bool, heuristics: bool },
    /// move sites/<site>/<path> to the quarantine (no symlink followed) → QuarantineMeta
    MalwareQuarantine { owner: String, site: String, path: String, id: String },
    /// put a quarantined file back with its owner, mode and mtime → {path}
    MalwareRestore { owner: String, site: String, id: String },
    /// delete the file in place (`path`) or the quarantined copy (`id`) → {deleted}
    MalwareDelete { owner: String, site: String, path: Option<String>, id: Option<String> },

    // ---- phase 12 F12: mail operations (mailops.rs; never restarts or reconfigures postfix/dovecot/rspamd)
    /// `postqueue -j` → {entries: [QueueEntry]}
    MailQueueList,
    /// `postcat -hq <id>` headers only → {id, headers: [[name, value]]}
    MailQueueHeaders { id: String },
    /// `postqueue -f` → {flushed}
    MailQueueFlush,
    /// `postsuper -d -` for the selected entries (re-listed by the agent) → {deleted, ids}
    MailQueueDelete { select: crate::mailops::QueueSelect },
    /// rspamd controller GET /history → {rows: [SpamRow]}
    RspamdHistory { limit: u32 },
    /// rspamd controller GET /stat → its JSON
    RspamdStat,
    /// rspamd controller POST /learnspam | /learnham with one message (base64, ≤ 10 MB) → {learned, message}
    RspamdLearn { spam: bool, message: String },
    /// postconf myhostname + the STARTTLS certificate on 127.0.0.1:25 → {hostname, tls: {...}}
    MailHostInfo,
    /// copy a remote IMAP mailbox into a local one with `doveadm import` + imapc (temporary root-only config); streams
    /// → {before, after, imported}
    MailImport { mailbox: String, source: crate::mailops::ImportSource },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AppAction {
    Start,
    Stop,
    Restart,
}

impl AppAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            AppAction::Start => "start",
            AppAction::Stop => "stop",
            AppAction::Restart => "restart",
        }
    }
}

/// When a database server restart happens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DbRestartWhen {
    None,
    Now,
    Schedule,
    Cancel,
}

/// Site folders the webmail import may look into.
pub fn site_folder(v: &str) -> V {
    let ok = (v.starts_with("/var/www/users/") || v.starts_with("/www/wwwroot/"))
        && v.len() < 400
        && !v.split('/').any(|c| c == ".." || c == ".")
        && !v.chars().any(|c| c.is_control() || c == '\\');
    if !ok {
        return Err(format!("\"{v}\" is not a site folder."));
    }
    Ok(())
}

fn webmail_domain(d: &str) -> V {
    validate::domain(d)?;
    if d.starts_with("*.") {
        return Err("Webmail needs a plain host name.".into());
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DbEngine {
    Mariadb,
    Postgres,
}

impl Op {
    /// Name for logs and audit (no secrets).
    pub fn name(&self) -> String {
        let v = serde_json::to_value(self).unwrap_or_default();
        v["op"].as_str().unwrap_or("?").to_string()
    }

    /// Shape checks every op must pass before the agent acts (paths are checked again against the real file system).
    pub fn check(&self) -> V {
        use validate as v;
        match self {
            Op::Ping | Op::Inventory | Op::Platform | Op::NginxBootstrap | Op::PhpVersions | Op::CertList | Op::FirewallStatus | Op::MailOverview => Ok(()),
            Op::ServiceStatus { services } => services.iter().try_for_each(|s| v::service(s)),
            Op::ServiceAction { service, .. } => {
                v::service(service)?;
                if !controllable_service(service) {
                    return Err(format!("The panel does not control the service \"{service}\"."));
                }
                Ok(())
            }
            Op::PackageInstall { component } => match component {
                Component::Php { version } => crate::php::check_version(version),
                Component::Lsphp { version } => crate::php::check_lsphp_version(version),
                _ => Ok(()),
            },
            Op::SystemUpdate { .. } => Ok(()),
            Op::TenantCreate { username } | Op::TenantDiskUsage { username } | Op::TenantSetLocked { username, .. } => v::username(username),
            Op::TenantDelete { username, .. } => v::username(username),
            Op::SiteApply { site } => site.check(),
            Op::SiteRemove { name, owner, .. } => v::slug(name).and(v::owner(owner)),
            Op::SiteMove { name, from, to, site, old } => {
                v::slug(name)?;
                v::username(from)?;
                v::username(to)?;
                if from == to {
                    return Err("The site already belongs to that user.".into());
                }
                site.check()?;
                old.check()?;
                if site.name != *name || old.name != *name || site.owner != *to || old.owner != *from {
                    return Err("The site specs do not match the move.".into());
                }
                Ok(())
            }
            Op::ProxyApply { proxy } => proxy.check(),
            Op::ProxyRemove { name } | Op::ConfigRead { name } => v::slug(name),
            Op::WebEngineStatus | Op::WebEngineRestart { .. } => Ok(()),
            Op::SiteProbe { domains, .. } => {
                if domains.len() > 10 {
                    return Err("At most 10 domains.".into());
                }
                v::domains(domains)
            }
            Op::HtaccessRead { owner, site, web_root } => v::owner(owner).and(v::slug(site)).and(v::rel_path(web_root)),
            Op::HtaccessWrite { site, content } => {
                site.check()?;
                if content.len() > 256 * 1024 || content.contains('\0') {
                    return Err(".htaccess: at most 256 KB of text.".into());
                }
                Ok(())
            }
            Op::LscachePurge { name } => v::slug(name),
            Op::ReadLog { owner, site, lines, .. } => {
                v::owner(owner)?;
                v::slug(site)?;
                if *lines == 0 || *lines > 5000 {
                    return Err("1-5000 lines.".into());
                }
                Ok(())
            }
            Op::CertIssue { name, domains, email, challenge, .. } => {
                v::slug(name)?;
                v::domains(domains)?;
                v::email(email)?;
                if domains.iter().any(|d| d.starts_with("*.")) && matches!(challenge, Challenge::Http01) {
                    return Err("Wildcard certificates need the DNS challenge (Cloudflare).".into());
                }
                if let Challenge::Dns01Cloudflare { token } = challenge {
                    if token.is_empty() || token.len() > 200 || !token.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
                        return Err("Invalid Cloudflare token.".into());
                    }
                }
                Ok(())
            }
            Op::CertRenew { name } | Op::CertRemove { name } => v::slug(name),
            Op::CertImport { name, cert_pem, key_pem } => {
                v::slug(name)?;
                if !cert_pem.contains("BEGIN CERTIFICATE") || !key_pem.contains("PRIVATE KEY") {
                    return Err("Paste a PEM certificate and its private key.".into());
                }
                Ok(())
            }
            Op::FtpUpsert { login, owner, dir, password, hash } => {
                v::ftp_login(login)?;
                v::owner(owner)?;
                v::rel_path(dir)?;
                if let Some(p) = password {
                    v::password(p)?;
                }
                if let Some(h) = hash {
                    v::crypt_hash(h)?;
                }
                Ok(())
            }
            Op::FtpDelete { login } | Op::FtpSetEnabled { login, .. } => v::ftp_login(login),
            Op::FsList { owner, path } | Op::FsStat { owner, path } | Op::FsMkdir { owner, path } | Op::FsOpen { owner, path, .. } => {
                v::fs_owner(owner).and(v::rel_path(path))
            }
            Op::FsDelete { owner, paths } => {
                v::fs_owner(owner)?;
                paths.iter().try_for_each(|p| v::rel_path(p))
            }
            Op::FsRename { owner, from, to } | Op::FsCopy { owner, from, to } => v::fs_owner(owner).and(v::rel_path(from)).and(v::rel_path(to)),
            Op::ContainerExtract { container, archive, dest, .. } => {
                crate::cfiles::container_ref(container)?;
                let a = crate::cfiles::container_path(archive)?;
                let d = crate::cfiles::container_path(dest)?;
                if crate::cfiles::is_protected(&d) || crate::cfiles::is_protected(&a) {
                    return Err("That path cannot be used.".into());
                }
                crate::archive::kind(&a).map(|_| ()).ok_or_else(|| format!("Supported archives: {}", crate::archive::SUPPORTED))
            }
            Op::DockerBindsCheck { owner, sources } => {
                if let Some(o) = owner {
                    v::username(o)?;
                }
                if sources.len() > 256 {
                    return Err("Too many mounts.".into());
                }
                sources.iter().try_for_each(|s| {
                    if s.starts_with('/') && s.len() <= 4096 && !s.contains('\0') {
                        Ok(())
                    } else {
                        Err(format!("\"{s}\" is not an absolute path."))
                    }
                })
            }
            Op::DockerMountsVerify { owner, container } => v::username(owner).and(crate::cfiles::container_ref(container)),
            Op::ContainerMountFs { container, path, action } => {
                crate::cfiles::container_ref(container)?;
                let p = crate::cfiles::container_path(path)?;
                if crate::cfiles::is_protected(&p) {
                    return Err(format!("{p} cannot be changed."));
                }
                if let crate::cfiles::MountFsAction::Rename { to } = action {
                    let t = crate::cfiles::container_path(to)?;
                    if crate::cfiles::is_protected(&t) {
                        return Err(format!("{t} cannot be changed."));
                    }
                }
                Ok(())
            }
            Op::FsChmod { owner, path, mode, .. } => v::fs_owner(owner).and(v::rel_path(path)).and(v::file_mode(mode)),
            Op::FsExtract { owner, archive, dest } => v::fs_owner(owner).and(v::rel_path(archive)).and(v::rel_path(dest)),
            Op::FsCompress { owner, paths, dest, .. } => {
                v::fs_owner(owner)?;
                v::rel_path(dest)?;
                paths.iter().try_for_each(|p| v::rel_path(p))
            }
            Op::TerminalOpen { user, cols, rows, cwd } => {
                v::owner(user)?;
                if let Some(c) = cwd {
                    v::rel_path(c)?;
                }
                if !(10..=500).contains(cols) || !(4..=300).contains(rows) {
                    return Err("Bad terminal size.".into());
                }
                Ok(())
            }
            Op::CronWrite { owner, jobs } => {
                v::owner(owner)?;
                for j in jobs {
                    v::cron_schedule(&j.schedule)?;
                    v::cron_command(&j.command)?;
                }
                Ok(())
            }
            Op::CronRun { owner, command } => v::owner(owner).and(v::cron_command(command)),
            Op::BackupPaths { owner, paths, file } => {
                v::owner(owner)?;
                backup_file_name(file)?;
                paths.iter().try_for_each(|p| v::rel_path(p))
            }
            Op::RestorePaths { owner, file, dest } => v::owner(owner).and(backup_file_name(file)).and(v::rel_path(dest)),
            Op::BackupMove { from, to, files } => {
                v::username(from)?;
                v::username(to)?;
                files.iter().try_for_each(|f| backup_file_name(f))
            }
            Op::DbBootstrap { password, .. } => v::password(password),
            Op::FirewallRule { port, from, comment, .. } => {
                v::fw_port(port)?;
                if let Some(f) = from {
                    v::cidr(f)?;
                }
                if let Some(c) = comment {
                    if c.len() > 80 || !c.chars().all(|ch| ch.is_ascii_alphanumeric() || " -_.".contains(ch)) {
                        return Err("Comment: letters, digits, space - _ . (80 max).".into());
                    }
                }
                Ok(())
            }
            Op::FirewallDelete { id: Some(id), .. } => {
                if id.is_empty() || id.len() > 600 || id.chars().any(|c| c.is_control()) {
                    return Err("Firewall rule id: 1-600 characters, no control characters.".into());
                }
                Ok(())
            }
            Op::FirewallDelete { .. } | Op::FirewallEnable { .. } => Ok(()),
            Op::MailDomainUpsert { domain, .. } | Op::MailDomainDelete { domain } => v::domain(domain),
            Op::MailSenderPolicy { senders } => senders.iter().flatten().try_for_each(|(u, ds)| {
                v::username(u)?;
                ds.iter().try_for_each(|d| v::domain(d))
            }),
            Op::MailboxUpsert { address, password, full_name, .. } => {
                mail_address(address)?;
                if let Some(p) = password {
                    v::password(p)?;
                }
                if full_name.len() > 120 || full_name.chars().any(|c| c.is_control()) {
                    return Err("Name too long.".into());
                }
                Ok(())
            }
            Op::MailboxDelete { address, .. } | Op::MailAliasDelete { address } => mail_address(address),
            Op::MailAliasUpsert { address, goto, .. } => {
                mail_address(address)?;
                if goto.is_empty() {
                    return Err("An alias needs at least one destination.".into());
                }
                goto.iter().try_for_each(|g| mail_address(g))
            }
            Op::MailSetCert { cert, .. } => v::slug(cert),
            Op::PackageStatus => Ok(()),
            Op::PackageUpgrade { component, .. } | Op::PackageRemove { component } => match component {
                Component::Php { version } => crate::php::check_version(version),
                Component::Lsphp { version } => crate::php::check_lsphp_version(version),
                _ => Ok(()),
            },
            Op::PhpIni { version, flavor } | Op::PhpExtensions { version, flavor } | Op::PhpIniRawRead { version, flavor, .. } => crate::php::check_flavor_version(*flavor, version),
            Op::PhpIniSet { version, values, flavor, .. } => {
                crate::php::check_flavor_version(*flavor, version)?;
                crate::php::check_values(values)
            }
            Op::PhpIniRawWrite { version, content, flavor, .. } => {
                crate::php::check_flavor_version(*flavor, version)?;
                if content.len() > 512 * 1024 || content.contains('\0') {
                    return Err("php.ini: at most 512 KB of text.".into());
                }
                Ok(())
            }
            Op::PhpExtensionToggle { version, name, flavor, .. } => {
                crate::php::check_flavor_version(*flavor, version)?;
                crate::php::check_extension_name(name)
            }
            Op::PhpExtensionInstall { version, name, flavor } => {
                crate::php::check_flavor_version(*flavor, version)?;
                crate::php::check_extension_name(name)?;
                if !crate::php::EXTENSIONS.iter().any(|e| e.0 == name) {
                    return Err(format!("The extension \"{name}\" is not in the panel's list."));
                }
                Ok(())
            }
            Op::PanelDomainApply { domain, cert, basic_auth_user, basic_auth_password, .. } => {
                if let Some(d) = domain {
                    v::domain(d)?;
                    if d.starts_with("*.") {
                        return Err("The panel needs a plain host name, not a wildcard.".into());
                    }
                }
                if let Some(c) = cert {
                    v::slug(c)?;
                }
                if let Some(u) = basic_auth_user {
                    if u.is_empty() || u.len() > 32 || !u.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)) {
                        return Err("Basic auth user: 1-32 letters, digits, . _ -".into());
                    }
                }
                if let Some(p) = basic_auth_password {
                    v::password(p)?;
                }
                Ok(())
            }
            Op::MailTlsStatus | Op::ModsecStatus | Op::Fail2banStatus | Op::TrafficCollect | Op::GeoUpdate | Op::GeoStatus => Ok(()),
            Op::MailDkim { domain, .. } => v::domain(domain),
            Op::WafGlobalApply { waf } => waf.check(),
            Op::WafLog { site, lines } => {
                if let Some(s) = site {
                    v::slug(s)?;
                }
                if *lines == 0 || *lines > 5000 {
                    return Err("1-5000 lines.".into());
                }
                Ok(())
            }
            Op::Fail2banConfigure { settings } => settings.check(),
            Op::Fail2banBan { jail, ip } => {
                if !crate::security::F2B_JAILS.contains(&jail.as_str()) {
                    return Err(format!("Unknown jail \"{jail}\"."));
                }
                v::cidr(ip)
            }
            Op::Fail2banUnban { jail, ip } => {
                if let Some(j) = jail {
                    if !crate::security::F2B_JAILS.contains(&j.as_str()) {
                        return Err(format!("Unknown jail \"{j}\"."));
                    }
                }
                v::cidr(ip)
            }
            Op::DbTuneRead { .. } | Op::DbRestart { .. } | Op::DbRemoteStatus { .. } => Ok(()),
            Op::DbTuneSet { engine, values, restart } => {
                if *restart == DbRestartWhen::Cancel {
                    return Err("restart: none, now or schedule.".into());
                }
                if values.is_empty() || values.len() > 64 {
                    return Err("Nothing to change.".into());
                }
                for (k, v) in values {
                    match v {
                        Some(v) => crate::dbtune::check_value(*engine, k, v).map(|_| ())?,
                        None => crate::dbtune::setting(*engine, k).map(|_| ()).ok_or_else(|| format!("\"{k}\" is not a setting the panel manages."))?,
                    }
                }
                Ok(())
            }
            Op::DbTuneRaw { engine, content, restart } => {
                if *restart == DbRestartWhen::Cancel {
                    return Err("restart: none, now or schedule.".into());
                }
                crate::dbtune::check_raw(*engine, content)
            }
            Op::DbSlowLog { path, limit, .. } => {
                if *limit == 0 || *limit > 1000 {
                    return Err("1-1000 entries.".into());
                }
                if let Some(p) = path {
                    let ok = (p.starts_with("/var/lib/mysql/") || p.starts_with("/var/log/mysql/"))
                        && !p.split('/').any(|c| c == "..")
                        && p.len() < 300
                        && !p.chars().any(|c| c.is_control());
                    if !ok {
                        return Err("The slow log must be inside /var/lib/mysql or /var/log/mysql.".into());
                    }
                }
                Ok(())
            }
            Op::DbRemoteApply { sources, port, hba, san, .. } => {
                if sources.len() > 500 || hba.len() > 2000 || san.len() > 10 || *port == 0 {
                    return Err("Too many entries.".into());
                }
                for x in sources {
                    let s = crate::dbtune::parse_source(x, true)?;
                    if s.to_string() != *x {
                        return Err(format!("\"{x}\": write it as {s}."));
                    }
                }
                for h in hba {
                    v::db_name(&h.db)?;
                    v::db_name(&h.user)?;
                    let (ip, pfx) = h.source.split_once('/').ok_or("pg_hba sources need a prefix length.")?;
                    let s = crate::dbtune::parse_source(&h.source, true)?;
                    if s.ip.to_string() != ip || pfx.parse::<u8>().ok() != Some(s.prefix) {
                        return Err(format!("Bad pg_hba source {}.", h.source));
                    }
                }
                for n in san {
                    if n.parse::<std::net::IpAddr>().is_err() {
                        v::domain(n)?;
                    }
                }
                Ok(())
            }
            Op::WebmailVhostApply { domain, cert, upload_mb, .. } => {
                webmail_domain(domain)?;
                if let Some(c) = cert {
                    v::slug(c)?;
                }
                if *upload_mb == 0 || *upload_mb > 1024 {
                    return Err("Upload limit: 1-1024 MB.".into());
                }
                Ok(())
            }
            Op::WebmailVhostRemove { domain } => webmail_domain(domain),
            Op::StatusPageVhostApply { domain, cert, slug } => {
                webmail_domain(domain)?;
                v::slug(slug)?;
                if let Some(c) = cert {
                    v::slug(c)?;
                }
                Ok(())
            }
            Op::StatusPageVhostRemove { domain } => webmail_domain(domain),
            Op::WebmailManageSieve { .. } | Op::WebmailStatus => Ok(()),
            Op::LogSources => Ok(()),
            Op::LogQuery { src, filter, limit, max_bytes, before, since, until } => {
                crate::logs::check_query(src, filter, *limit, *max_bytes, before.as_deref())?;
                if let (Some(a), Some(b)) = (since, until) {
                    if a > b {
                        return Err("since is after until.".into());
                    }
                }
                Ok(())
            }
            Op::LogTail { src, after, limit } => crate::logs::check_query(src, &crate::logs::Filter::default(), *limit, 1, after.as_deref()),
            Op::HealthProbe { blacklist } | Op::UnattendedConfig { blacklist, .. } => crate::maintenance::blacklist(blacklist),
            Op::SecurityUpdatesRun | Op::RebootCancel | Op::RedisStatus | Op::RedisMigrate | Op::RedisRollback | Op::RedisRemoveOld => Ok(()),
            Op::TrivyInstall { version } => {
                if !crate::imgupd::valid_trivy_version(version) {
                    return Err(format!("\"{version}\" is not a Trivy version (x.y.z)."));
                }
                Ok(())
            }
            Op::DockerVolumeArchive { volumes, label } => {
                if volumes.is_empty() || volumes.len() > 50 {
                    return Err("Volumes: 1 to 50.".into());
                }
                for v in volumes {
                    crate::fullbackup::check_volume_name(v)?;
                }
                if !crate::imgupd::valid_label(label) {
                    return Err("Invalid backup label.".into());
                }
                Ok(())
            }
            Op::BotWebService { service, .. } => crate::bot::web_service(service),
            Op::BotIpBlock { target, .. } => crate::bot::block_target(target),
            Op::SiteClone { owner, from, to, web_root } => {
                v::owner(owner)?;
                v::slug(from)?;
                v::slug(to)?;
                if from == to {
                    return Err("Choose another name for the copy.".into());
                }
                if !web_root.is_empty() {
                    v::rel_path(web_root)?;
                }
                Ok(())
            }
            Op::SiteSync { owner, from, to, exclude, .. } => {
                v::owner(owner)?;
                v::slug(from)?;
                v::slug(to)?;
                if from == to {
                    return Err("A site cannot be pushed onto itself.".into());
                }
                crate::wordpress::push_excludes(exclude)
            }
            Op::SiteRestoreReplace { owner, site, file } => v::owner(owner).and(v::slug(site)).and(backup_file_name(file)),
            Op::SiteDbConfigRead { owner, site, web_root } => {
                v::owner(owner)?;
                v::slug(site)?;
                if !web_root.is_empty() {
                    v::rel_path(web_root)?;
                }
                Ok(())
            }
            Op::SiteDbConfigWrite { owner, site, web_root, db_name, db_user, db_password, url } => {
                v::owner(owner)?;
                v::slug(site)?;
                if !web_root.is_empty() {
                    v::rel_path(web_root)?;
                }
                v::db_name(db_name)?;
                v::db_name(db_user)?;
                if db_password.len() < 12 || db_password.len() > 128 || !db_password.chars().all(|c| c.is_ascii_graphic()) {
                    return Err("The database password must be 12-128 visible ASCII characters.".into());
                }
                if let Some(u) = url {
                    crate::wordpress::site_url(u)?;
                }
                Ok(())
            }
            Op::WpCliInstall | Op::WpCliStatus => Ok(()),
            Op::WpDetect { sites } => {
                if sites.len() > 2000 {
                    return Err("Too many sites.".into());
                }
                sites.iter().try_for_each(|s| s.check())
            }
            Op::WpInfo { site, .. } | Op::WpLogin { site, .. } => site.check(),
            Op::WpRun { site, action } => site.check().and(action.check()),
            Op::SiteFixPermissions { owner, site } => v::owner(owner).and(v::slug(site)),
            Op::MalwareStatus | Op::MalwareInstall | Op::MailQueueList | Op::MailQueueFlush | Op::RspamdStat | Op::MailHostInfo => Ok(()),
            Op::MalwareScan { sites, maildir, .. } => {
                if sites.is_empty() && !*maildir {
                    return Err("Nothing to scan.".into());
                }
                if sites.len() > 2000 {
                    return Err("Too many sites.".into());
                }
                sites.iter().try_for_each(|s| s.check())
            }
            Op::MalwareQuarantine { owner, site, path, id } => {
                v::owner(owner)?;
                v::slug(site)?;
                crate::malware::finding_path(path)?;
                crate::malware::quarantine_id(id)
            }
            Op::MalwareRestore { owner, site, id } => v::owner(owner).and(v::slug(site)).and(crate::malware::quarantine_id(id)),
            Op::MalwareDelete { owner, site, path, id } => {
                v::owner(owner)?;
                v::slug(site)?;
                match (path, id) {
                    (Some(p), None) => crate::malware::finding_path(p),
                    (None, Some(i)) => crate::malware::quarantine_id(i),
                    _ => Err("Give either a path or a quarantine id.".into()),
                }
            }
            Op::MailQueueHeaders { id } => crate::mailops::queue_id(id),
            Op::MailQueueDelete { select } => select.check(),
            Op::RspamdHistory { limit } => {
                if !(1..=1000).contains(limit) {
                    return Err("History: 1-1000 rows.".into());
                }
                Ok(())
            }
            Op::RspamdLearn { message, .. } => {
                if message.is_empty() || message.len() > 14 * 1024 * 1024 {
                    return Err("The message must be 1 byte to 10 MB.".into());
                }
                Ok(())
            }
            Op::MailImport { mailbox, source } => v::email(mailbox).and(source.check()),
            Op::AppControl { name, port, .. } => {
                v::slug(name)?;
                match port {
                    Some(p) if !(crate::apprun::PORT_MIN..=crate::apprun::PORT_MAX).contains(p) => Err("App port out of range.".into()),
                    _ => Ok(()),
                }
            }
            Op::AppStatus { name, port, health_path } => {
                v::slug(name)?;
                if !(crate::apprun::PORT_MIN..=crate::apprun::PORT_MAX).contains(port) {
                    return Err("App port out of range.".into());
                }
                if let Some(h) = health_path {
                    if !h.starts_with('/') || h.len() > 200 || h.chars().any(|c| c.is_whitespace() || c.is_control()) {
                        return Err("Invalid health check path.".into());
                    }
                }
                Ok(())
            }
            Op::AppBuild { site } => {
                site.check()?;
                if site.kind != crate::spec::SiteKind::App || site.app.as_ref().is_none_or(|a| a.build.is_none()) {
                    return Err("This site has no app build command.".into());
                }
                Ok(())
            }
            Op::AppRuntimeInstall { runtime, version } => match runtime {
                crate::apprun::AppRuntime::Node => {
                    if crate::apprun::NODE_VERSIONS.contains(&version.as_str()) {
                        Ok(())
                    } else {
                        Err("Unknown Node.js version.".into())
                    }
                }
                crate::apprun::AppRuntime::Python => crate::apprun::check_python_version(version),
                _ => Err("Go and binary apps need no runtime.".into()),
            },
            Op::AppRuntimes => Ok(()),
            Op::AppPorts { apps, .. } => {
                if apps.len() > 5000 {
                    return Err("Too many apps.".into());
                }
                apps.iter().try_for_each(|(n, p)| {
                    v::slug(n)?;
                    if (crate::apprun::PORT_MIN..=crate::apprun::PORT_MAX).contains(p) {
                        Ok(())
                    } else {
                        Err("App port out of range.".into())
                    }
                })
            }
            Op::RebootSchedule { delay_secs } => {
                if !(60..=86_400).contains(delay_secs) {
                    return Err("Reboot delay: 1 minute to 24 hours.".into());
                }
                Ok(())
            }
            Op::CleanupScan { known_backups, owners } => {
                if known_backups.len() > 100_000 || known_backups.iter().any(|k| k.len() > 300 || k.contains("..") || k.contains('\0')) {
                    return Err("Bad backup list.".into());
                }
                owners.iter().try_for_each(|o| v::username(o))
            }
            Op::CleanupRun { items } => {
                if items.is_empty() || items.len() > 500 {
                    return Err("Choose 1-500 items.".into());
                }
                items.iter().try_for_each(crate::maintenance::cleanup_item)
            }
            Op::WebmailRoundcubeFind { dirs } => {
                if dirs.len() > 200 {
                    return Err("Too many folders.".into());
                }
                dirs.iter().try_for_each(|d| site_folder(d))
            }
            Op::FullBackupRun { spec } => spec.check(),
            Op::FullBackupSets | Op::FullBackupSshKey => Ok(()),
            Op::FullBackupDelete { set, destinations } => {
                crate::fullbackup::check_set_id(set)?;
                destinations.iter().try_for_each(|d| d.check())
            }
            Op::FullBackupOpen { set, file } => match set {
                Some(s) => crate::fullbackup::check_set_id(s).and(crate::fullbackup::check_item_file(file)),
                None => crate::fullbackup::check_download_name(file),
            },
            Op::FullBackupTree { set, file, path } => {
                crate::fullbackup::check_set_id(set)?;
                crate::fullbackup::check_item_file(file)?;
                if path.is_empty() {
                    Ok(())
                } else {
                    crate::fullbackup::check_extract_path(path)
                }
            }
            Op::FullBackupExtract { set, file, paths, to } => {
                crate::fullbackup::check_set_id(set)?;
                crate::fullbackup::check_item_file(file)?;
                if paths.is_empty() || paths.len() > 1000 {
                    return Err("Pick 1-1000 paths.".into());
                }
                paths.iter().try_for_each(|p| crate::fullbackup::check_extract_path(p))?;
                if let crate::fullbackup::ExtractTo::Folder { owner, folder } = to {
                    v::owner(owner)?;
                    v::rel_path(folder)?;
                }
                Ok(())
            }
            Op::FullBackupRestore { set, file, mode, new_name, mailbox } => {
                crate::fullbackup::check_set_id(set)?;
                crate::fullbackup::check_item_file(file)?;
                if *mode == crate::fullbackup::RestoreMode::New {
                    let n = new_name.as_deref().ok_or("A new name is required.")?;
                    if n.is_empty() || n.len() > 64 || !n.chars().all(|c| c.is_ascii_alphanumeric() || "_-".contains(c)) || !n.chars().next().is_some_and(|c| c.is_ascii_alphanumeric()) {
                        return Err("New name: letters, digits, _ and -, starting with a letter or digit.".into());
                    }
                }
                if let Some(m) = mailbox {
                    crate::fullbackup::check_mailbox(m)?;
                }
                Ok(())
            }
            Op::FullBackupFetch { set, dest, passphrase } => {
                crate::fullbackup::check_set_id(set)?;
                dest.check()?;
                passphrase.as_deref().map(crate::fullbackup::check_passphrase).unwrap_or(Ok(()))
            }
            Op::FullBackupRemoteSets { dest } | Op::FullBackupDestTest { dest } => dest.check(),
            Op::FullBackupVerify { set, destinations, passphrase, .. } => {
                if let Some(s) = set {
                    crate::fullbackup::check_set_id(s)?;
                }
                destinations.iter().try_for_each(|d| d.check())?;
                passphrase.as_deref().map(crate::fullbackup::check_passphrase).unwrap_or(Ok(()))
            }
            Op::WebmailImportRoundcube { config } => {
                site_folder(config)?;
                if !config.ends_with("/config/config.inc.php") {
                    return Err("Point to Roundcube's config/config.inc.php.".into());
                }
                Ok(())
            }
            Op::SiteInstallApp { name, owner, db, site_url, .. } => {
                v::slug(name)?;
                v::username(owner)?;
                if let Some(d) = db {
                    v::db_name(&d.name)?;
                    v::db_name(&d.user)?;
                    v::password(&d.password)?;
                    if d.host != "localhost" && d.host != "127.0.0.1" {
                        return Err("The app database must be local.".into());
                    }
                }
                let host = site_url.strip_prefix("https://").or_else(|| site_url.strip_prefix("http://")).ok_or("site_url: http(s)://domain")?;
                v::domain(host.trim_end_matches('/'))
            }
        }
    }
}

/// Backup archive names: "<kind>-<name>-<YYYYmmdd-HHMMSS>.tar.zst" style, no slashes.
pub fn backup_file_name(v: &str) -> V {
    let ok = !v.is_empty()
        && v.len() <= 200
        && !v.starts_with('.')
        && v.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c));
    if !ok {
        return Err("Invalid backup file name.".into());
    }
    Ok(())
}

pub fn mail_address(v: &str) -> V {
    let Some((local, domain)) = v.split_once('@') else { return Err(format!("\"{v}\" is not an email address.")) };
    let local_ok = !local.is_empty() && local.len() <= 64 && local.chars().all(|c| c.is_ascii_alphanumeric() || "._+-".contains(c));
    if !local_ok {
        return Err(format!("\"{v}\" is not an email address."));
    }
    validate::domain(domain)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_cwd() {
        let op = |cwd: Option<&str>| Op::TerminalOpen { user: "andi".into(), cols: 80, rows: 24, cwd: cwd.map(String::from) };
        assert!(op(None).check().is_ok());
        assert!(op(Some("sites/shop/public_html")).check().is_ok());
        assert!(op(Some("sites/../../etc")).check().is_err());
        assert!(op(Some("a\nb")).check().is_err());
        // older panels send no cwd: still the same op
        let old: Op = serde_json::from_str(r#"{"op":"terminal_open","user":"andi","cols":80,"rows":24}"#).unwrap();
        assert!(matches!(old, Op::TerminalOpen { cwd: None, .. }));
        let json = serde_json::to_string(&op(None)).unwrap();
        assert!(!json.contains("cwd"));
    }

    #[test]
    fn container_extract_checks() {
        let op = |a: &str, d: &str| Op::ContainerExtract { container: "web-1".into(), archive: a.into(), dest: d.into(), uid: 33, gid: 33 }.check();
        assert!(op("/srv/app/site.7z", "/srv/app").is_ok());
        assert!(op("/srv/site.tar.gz", "/var/www/html").is_ok());
        assert!(op("/srv/site.rar", "/srv").is_err(), "unsupported format");
        assert!(op("/srv/a.zip", "/proc").is_err(), "protected destination");
        assert!(op("/srv/a.zip", "/").is_err(), "the root folder");
        assert!(op("/srv/../etc/a.zip", "/srv").is_err(), "dot-dot");
        assert!(op("srv/a.zip", "/srv").is_err(), "relative");
        assert!(Op::ContainerExtract { container: "-bad".into(), archive: "/a.zip".into(), dest: "/srv".into(), uid: 0, gid: 0 }.check().is_err());
        let j = serde_json::to_value(Op::ContainerExtract { container: "c".into(), archive: "/a.7z".into(), dest: "/d".into(), uid: 1, gid: 2 }).unwrap();
        assert_eq!(j["op"], "container_extract");
    }

    #[test]
    fn op_json_shape() {
        let op = Op::ServiceAction { service: "nginx".into(), verb: ServiceVerb::Reload };
        let s = serde_json::to_string(&op).unwrap();
        assert_eq!(s, r#"{"op":"service_action","service":"nginx","verb":"reload"}"#);
        assert!(op.check().is_ok());
        assert!(Op::ServiceAction { service: "sshd".into(), verb: ServiceVerb::Stop }.check().is_err());
        assert!(Op::ServiceAction { service: "php8.3-fpm".into(), verb: ServiceVerb::Stop }.check().is_ok());
        // platform port: logical `firewall` (ufw kept), the Debian host's units, the new op, firewall rule ids
        assert!(Op::ServiceAction { service: "firewall".into(), verb: ServiceVerb::Restart }.check().is_ok());
        assert!(Op::ServiceAction { service: "ufw".into(), verb: ServiceVerb::Restart }.check().is_ok());
        assert!(controllable_service("cron") && !controllable_service("crond") && !controllable_service("ssh"));
        assert_eq!(serde_json::to_string(&Op::Platform).unwrap(), r#"{"op":"platform"}"#);
        let old: Op = serde_json::from_str(r#"{"op":"firewall_delete","number":3}"#).unwrap();
        assert_eq!(old, Op::FirewallDelete { number: 3, id: None });
        assert!(Op::FirewallDelete { number: 3, id: Some("port:80/tcp".into()) }.check().is_ok());
        assert!(Op::FirewallDelete { number: 3, id: Some("x\ny".into()) }.check().is_err());
        assert!(Op::FirewallDelete { number: 3, id: Some(String::new()) }.check().is_err());
        // Debian host: the component rows and packages of release 0.1
        let all = Component::all();
        assert!(all.contains(&Component::Openlitespeed) && all.contains(&Component::Lsphp { version: "8.3".into() }));
        assert_eq!(all.iter().filter(|c| matches!(c, Component::Php { .. })).count(), crate::php::PHP_VERSIONS.len());
        assert_eq!(Component::Mariadb.packages(), ["mariadb-server", "mariadb-client"]);
        assert_eq!(Component::Ufw.label(), "UFW firewall");
        let rocky = crate::platform::detect("ID=rocky\nVERSION_ID=9.5\n").unwrap();
        assert_eq!(Component::Ufw.packages_on(&rocky), ["firewalld"]);
        assert!(Op::FsList { owner: "budi".into(), path: "../x".into() }.check().is_err());
        assert!(Op::FsList { owner: "budi:sites/shop".into(), path: "a".into() }.check().is_ok());
        for bad in ["budi:sites/../x", "budi:logs", "root:sites/x", "budi:sites/a/b", "budi:"] {
            assert!(Op::FsList { owner: bad.into(), path: "".into() }.check().is_err(), "{bad}");
        }
    }

    #[test]
    fn db_and_webmail_ops() {
        use std::collections::BTreeMap;
        let mut vals = BTreeMap::new();
        vals.insert("innodb_buffer_pool_size".to_string(), Some("1G".to_string()));
        let op = Op::DbTuneSet { engine: DbEngine::Mariadb, values: vals.clone(), restart: DbRestartWhen::Now };
        assert!(op.check().is_ok());
        assert_eq!(serde_json::to_value(&op).unwrap()["restart"], "now");
        vals.insert("datadir".to_string(), Some("/tmp".to_string()));
        assert!(Op::DbTuneSet { engine: DbEngine::Mariadb, values: vals, restart: DbRestartWhen::None }.check().is_err());
        assert!(Op::DbSlowLog { engine: DbEngine::Mariadb, path: Some("/etc/shadow".into()), limit: 10 }.check().is_err());
        assert!(Op::DbSlowLog { engine: DbEngine::Mariadb, path: Some("/var/lib/mysql/../../etc/shadow".into()), limit: 10 }.check().is_err());
        assert!(Op::DbSlowLog { engine: DbEngine::Mariadb, path: Some("/var/lib/mysql/host-slow.log".into()), limit: 10 }.check().is_ok());
        let remote = |s: &str| Op::DbRemoteApply { engine: DbEngine::Mariadb, sources: vec![s.into()], port: 3306, hba: vec![], san: vec!["203.0.113.10".into(), "db.example.com".into()] };
        assert!(remote("203.0.113.0/24").check().is_ok());
        assert!(remote("203.0.113.7/32").check().is_err()); // not canonical
        assert!(remote("1.2.3.4 -j ACCEPT").check().is_err());
        let hba = crate::dbtune::HbaEntry { db: "shop".into(), user: "shop".into(), source: "203.0.113.7/32".into() };
        assert!(Op::DbRemoteApply { engine: DbEngine::Postgres, sources: vec![], port: 5432, hba: vec![hba], san: vec![] }.check().is_ok());
        assert!(Op::WebmailVhostApply { domain: "webmail.example.com".into(), cert: None, waf: true, upload_mb: 30 }.check().is_ok());
        assert!(Op::WebmailVhostApply { domain: "*.example.com".into(), cert: None, waf: true, upload_mb: 30 }.check().is_err());
        assert!(Op::WebmailImportRoundcube { config: "/www/wwwroot/webmail.x.com/config/config.inc.php".into() }.check().is_ok());
        assert!(Op::WebmailImportRoundcube { config: "/etc/shadow".into() }.check().is_err());
        assert!(Op::WebmailRoundcubeFind { dirs: vec!["/var/www/users/andi/sites/../../../etc".into()] }.check().is_err());
    }
}
