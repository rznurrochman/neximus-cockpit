-- Phase 2: WAF per site, API tokens, notifications, metrics history, traffic statistics.

ALTER TABLE websites ADD COLUMN waf TEXT NOT NULL DEFAULT '{}';      -- JSON WafSite
ALTER TABLE proxy_hosts ADD COLUMN waf TEXT NOT NULL DEFAULT '{}';   -- JSON WafSite

-- Personal API tokens for CI/automation: "Authorization: Bearer ck_<prefix>_<secret>"
CREATE TABLE api_tokens (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    prefix        TEXT NOT NULL UNIQUE,           -- shown in the UI to recognise a token
    token_hash    TEXT NOT NULL UNIQUE,           -- sha256 hex of the whole token
    expires_at    INTEGER,                        -- NULL = never
    last_used_at  INTEGER,
    last_used_ip  TEXT,
    created_at    INTEGER NOT NULL
);

-- What was sent to Telegram (and failures), newest first in the UI.
CREATE TABLE notification_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    event       TEXT NOT NULL,                    -- cert_expiry, service_down, disk_full, ...
    title       TEXT NOT NULL,
    body        TEXT NOT NULL,
    status      TEXT NOT NULL CHECK (status IN ('sent', 'error', 'muted')),
    error       TEXT,
    created_at  INTEGER NOT NULL
);
CREATE INDEX notification_log_time ON notification_log(created_at);

-- One row per minute (kept 30 days).
CREATE TABLE metrics_host (
    t           INTEGER PRIMARY KEY,              -- unix minute (seconds, multiple of 60)
    cpu         REAL NOT NULL,
    mem_pct     REAL NOT NULL,
    mem_used    INTEGER NOT NULL,
    load1       REAL NOT NULL,
    net_rx      REAL NOT NULL,                    -- bytes/s averaged over the minute
    net_tx      REAL NOT NULL,
    disk_read   REAL NOT NULL,
    disk_write  REAL NOT NULL,
    disk_pct    REAL NOT NULL                     -- fullest real file system
);

-- One row per running container per minute (kept 7 days), read from cgroup files.
CREATE TABLE metrics_container (
    name   TEXT NOT NULL,
    t      INTEGER NOT NULL,
    cpu    REAL NOT NULL,                         -- % of one CPU (100 = one full core)
    mem    INTEGER NOT NULL,                      -- bytes
    PRIMARY KEY (name, t)
);

-- Requests per site (website or proxy name) per minute (kept 30 days; older rolled into traffic_daily).
CREATE TABLE traffic_minute (
    site      TEXT NOT NULL,
    t         INTEGER NOT NULL,
    requests  INTEGER NOT NULL,
    bytes     INTEGER NOT NULL,
    s2xx      INTEGER NOT NULL,
    s3xx      INTEGER NOT NULL,
    s4xx      INTEGER NOT NULL,
    s5xx      INTEGER NOT NULL,
    PRIMARY KEY (site, t)
);

CREATE TABLE traffic_daily (
    site      TEXT NOT NULL,
    day       TEXT NOT NULL,                      -- YYYY-MM-DD (UTC)
    requests  INTEGER NOT NULL,
    bytes     INTEGER NOT NULL,
    s2xx      INTEGER NOT NULL,
    s3xx      INTEGER NOT NULL,
    s4xx      INTEGER NOT NULL,
    s5xx      INTEGER NOT NULL,
    PRIMARY KEY (site, day)
);

-- Top paths / IPs / statuses / user agents per site per day (top 50 kept per kind).
CREATE TABLE traffic_top (
    site   TEXT NOT NULL,
    day    TEXT NOT NULL,
    kind   TEXT NOT NULL CHECK (kind IN ('path', 'ip', 'status', 'ua')),
    key    TEXT NOT NULL,
    count  INTEGER NOT NULL,
    PRIMARY KEY (site, day, kind, key)
);

-- WAF blocks per site, day and reason (from the agent's WAF log) for dashboards and alerts.
CREATE TABLE waf_daily (
    site    TEXT NOT NULL,
    day     TEXT NOT NULL,
    reason  TEXT NOT NULL,
    count   INTEGER NOT NULL,
    PRIMARY KEY (site, day, reason)
);
