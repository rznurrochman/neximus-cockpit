-- Neximus Cockpit panel database (SQLite). Times are unix seconds (UTC).
PRAGMA foreign_keys = ON;

CREATE TABLE users (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    username        TEXT NOT NULL UNIQUE,          -- also the tenant name: Linux user cp-<username>
    email           TEXT,
    password_hash   TEXT NOT NULL,                 -- argon2id PHC string
    role            TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('admin', 'user')),
    active          INTEGER NOT NULL DEFAULT 1,
    totp_secret     TEXT,                          -- encrypted (nx1:), NULL = 2FA off
    linux_ready     INTEGER NOT NULL DEFAULT 0,    -- the agent created the Linux user and home
    created_at      INTEGER NOT NULL,
    last_login_at   INTEGER
);

-- Feature flags and quotas per user (admins ignore them: full access).
CREATE TABLE user_permissions (
    user_id                 INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    can_manage_web_hosting  INTEGER NOT NULL DEFAULT 1,
    can_manage_ftp          INTEGER NOT NULL DEFAULT 1,
    can_manage_dbms         INTEGER NOT NULL DEFAULT 1,
    can_manage_docker       INTEGER NOT NULL DEFAULT 0,
    can_manage_proxy_ssl    INTEGER NOT NULL DEFAULT 1,
    can_manage_files        INTEGER NOT NULL DEFAULT 1,
    can_use_terminal        INTEGER NOT NULL DEFAULT 0,
    can_manage_cron         INTEGER NOT NULL DEFAULT 1,
    can_manage_backups      INTEGER NOT NULL DEFAULT 1,
    can_manage_mail         INTEGER NOT NULL DEFAULT 0,
    max_websites            INTEGER NOT NULL DEFAULT 5,     -- sites + proxy hosts
    max_databases           INTEGER NOT NULL DEFAULT 5,
    max_ftp_accounts        INTEGER NOT NULL DEFAULT 5,
    max_containers          INTEGER NOT NULL DEFAULT 5,
    max_mail_domains        INTEGER NOT NULL DEFAULT 0,
    docker_cpu_limit        REAL    NOT NULL DEFAULT 1.0,   -- CPUs per container
    docker_mem_limit_mb     INTEGER NOT NULL DEFAULT 1024,  -- per container
    disk_quota_mb           INTEGER NOT NULL DEFAULT 10240  -- 0 = unlimited
);

CREATE TABLE refresh_tokens (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash  TEXT NOT NULL UNIQUE,              -- sha256 hex of the cookie value
    expires_at  INTEGER NOT NULL,
    created_at  INTEGER NOT NULL,
    user_agent  TEXT,
    ip          TEXT,
    revoked     INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX refresh_tokens_user ON refresh_tokens(user_id);

CREATE TABLE cloudflare_configs (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id        INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    label           TEXT NOT NULL,
    api_token_enc   TEXT NOT NULL,                 -- AES-256-GCM (nx1:)
    account_id      TEXT,
    created_at      INTEGER NOT NULL
);

CREATE TABLE certificates (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id        INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name            TEXT NOT NULL UNIQUE,          -- slug: cockpit-<name> in certbot / /etc/cockpit/ssl/<name>
    domains         TEXT NOT NULL,                 -- JSON array
    kind            TEXT NOT NULL CHECK (kind IN ('letsencrypt', 'custom')),
    challenge       TEXT CHECK (challenge IN ('http01', 'dns01')),
    cf_config_id    INTEGER REFERENCES cloudflare_configs(id) ON DELETE SET NULL,
    expires_at      INTEGER,
    status          TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'valid', 'expired', 'error')),
    last_error      TEXT,
    auto_renew      INTEGER NOT NULL DEFAULT 1,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
);

CREATE TABLE websites (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id        INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name            TEXT NOT NULL UNIQUE,          -- slug, shared namespace with proxy_hosts
    kind            TEXT NOT NULL CHECK (kind IN ('static', 'php')),
    domains         TEXT NOT NULL,                 -- JSON array
    web_root        TEXT NOT NULL DEFAULT 'public_html',
    php_version     TEXT,
    preset          TEXT NOT NULL DEFAULT 'none',
    php_settings    TEXT NOT NULL DEFAULT '{}',    -- JSON PhpSettings
    cert_id         INTEGER REFERENCES certificates(id) ON DELETE SET NULL,
    force_https     INTEGER NOT NULL DEFAULT 1,
    http2           INTEGER NOT NULL DEFAULT 1,
    hsts            INTEGER NOT NULL DEFAULT 0,
    rewrite         TEXT NOT NULL DEFAULT '',
    client_max_body_mb INTEGER,
    enabled         INTEGER NOT NULL DEFAULT 1,
    source          TEXT NOT NULL DEFAULT 'panel', -- 'panel' | 'aapanel'
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
);

CREATE TABLE proxy_hosts (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id        INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name            TEXT NOT NULL UNIQUE,
    domains         TEXT NOT NULL,                 -- JSON array
    target_kind     TEXT NOT NULL DEFAULT 'port' CHECK (target_kind IN ('port', 'container')),
    scheme          TEXT NOT NULL DEFAULT 'http',
    upstream_host   TEXT NOT NULL DEFAULT '127.0.0.1',
    upstream_port   INTEGER NOT NULL,
    container_name  TEXT,                          -- target_kind = container: re-resolved on container start
    container_port  INTEGER,
    websocket       INTEGER NOT NULL DEFAULT 1,
    block_exploits  INTEGER NOT NULL DEFAULT 1,
    cert_id         INTEGER REFERENCES certificates(id) ON DELETE SET NULL,
    force_https     INTEGER NOT NULL DEFAULT 1,
    http2           INTEGER NOT NULL DEFAULT 1,
    hsts            INTEGER NOT NULL DEFAULT 0,
    client_max_body_mb INTEGER,
    cf_config_id    INTEGER REFERENCES cloudflare_configs(id) ON DELETE SET NULL,
    cf_proxied      INTEGER NOT NULL DEFAULT 0,    -- orange cloud on the DNS records Cockpit created
    enabled         INTEGER NOT NULL DEFAULT 1,
    source          TEXT NOT NULL DEFAULT 'panel',
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
);

CREATE TABLE databases (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    engine      TEXT NOT NULL CHECK (engine IN ('mariadb', 'postgres')),
    name        TEXT NOT NULL,
    note        TEXT,
    source      TEXT NOT NULL DEFAULT 'panel',
    created_at  INTEGER NOT NULL,
    UNIQUE (engine, name)
);

CREATE TABLE database_users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    engine        TEXT NOT NULL CHECK (engine IN ('mariadb', 'postgres')),
    username      TEXT NOT NULL,
    password_enc  TEXT,                            -- kept so the owner can see it again (nx1:)
    host          TEXT NOT NULL DEFAULT 'localhost',
    created_at    INTEGER NOT NULL,
    UNIQUE (engine, username, host)
);

CREATE TABLE database_grants (
    db_user_id   INTEGER NOT NULL REFERENCES database_users(id) ON DELETE CASCADE,
    database_id  INTEGER NOT NULL REFERENCES databases(id) ON DELETE CASCADE,
    privileges   TEXT NOT NULL DEFAULT 'all' CHECK (privileges IN ('all', 'readwrite', 'readonly')),
    PRIMARY KEY (db_user_id, database_id)
);

CREATE TABLE ftp_accounts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    login       TEXT NOT NULL UNIQUE,
    dir         TEXT NOT NULL DEFAULT '',          -- relative to the owner's home
    enabled     INTEGER NOT NULL DEFAULT 1,
    note        TEXT,
    created_at  INTEGER NOT NULL
);

CREATE TABLE docker_stacks (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name          TEXT NOT NULL UNIQUE,            -- compose project name
    dir           TEXT NOT NULL,                   -- folder of the compose file
    compose_file  TEXT NOT NULL DEFAULT 'compose.yaml',
    external      INTEGER NOT NULL DEFAULT 0,      -- adopted in place (e.g. /www/dk_master/...): Cockpit does not own the folder
    created_at    INTEGER NOT NULL,
    updated_at    INTEGER NOT NULL
);

-- Containers created outside a stack, by owner (labels carry the owner too: cockpit.owner).
CREATE TABLE docker_containers (
    container_name  TEXT PRIMARY KEY,
    owner_id        INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at      INTEGER NOT NULL
);

CREATE TABLE cron_jobs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    schedule    TEXT NOT NULL,
    command     TEXT NOT NULL,
    enabled     INTEGER NOT NULL DEFAULT 1,
    created_at  INTEGER NOT NULL
);

CREATE TABLE backups (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL CHECK (kind IN ('site', 'database', 'stack', 'files')),
    target_id   INTEGER,
    target_name TEXT NOT NULL,
    file_name   TEXT NOT NULL UNIQUE,              -- in /var/lib/cockpit/backups/<owner>/
    size        INTEGER NOT NULL DEFAULT 0,
    status      TEXT NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'done', 'error')),
    error       TEXT,
    schedule_id INTEGER,
    created_at  INTEGER NOT NULL
);

CREATE TABLE backup_schedules (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL CHECK (kind IN ('site', 'database', 'stack')),
    target_id   INTEGER NOT NULL,
    schedule    TEXT NOT NULL,                     -- cron syntax, run by the panel's scheduler
    keep        INTEGER NOT NULL DEFAULT 7,
    enabled     INTEGER NOT NULL DEFAULT 1,
    last_run_at INTEGER,
    created_at  INTEGER NOT NULL
);

CREATE TABLE mail_domains (
    domain      TEXT PRIMARY KEY,                  -- mirror of postfixadmin.db: ownership only
    owner_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at  INTEGER NOT NULL
);

CREATE TABLE audit_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER REFERENCES users(id) ON DELETE SET NULL,
    username    TEXT,
    action      TEXT NOT NULL,                     -- "website.create", "auth.login_failed", ...
    target      TEXT,
    detail      TEXT,
    ip          TEXT,
    created_at  INTEGER NOT NULL
);
CREATE INDEX audit_log_time ON audit_log(created_at);

CREATE TABLE settings (
    key    TEXT PRIMARY KEY,
    value  TEXT NOT NULL
);
