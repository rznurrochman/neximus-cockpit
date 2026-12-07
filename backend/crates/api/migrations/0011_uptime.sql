-- Phase 12, F2: uptime monitors, incidents and public status pages.

-- manual monitors a tenant may own (auto monitors of websites/proxies do not count; 0 = unlimited)
ALTER TABLE user_permissions ADD COLUMN max_monitors INTEGER NOT NULL DEFAULT 10;

CREATE TABLE monitors (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name             TEXT NOT NULL,
    kind             TEXT NOT NULL CHECK (kind IN ('http', 'tcp', 'cert')),
    target           TEXT NOT NULL,                 -- http: URL; tcp/cert: host
    port             INTEGER,
    expect_status    TEXT,                          -- http: "200-399", "2xx,301"
    keyword          TEXT,                          -- http: the body must contain it (case-insensitive)
    interval_s       INTEGER NOT NULL DEFAULT 60,
    timeout_s        INTEGER NOT NULL DEFAULT 10,
    warn_days        INTEGER NOT NULL DEFAULT 14,   -- cert: down below this many days left
    auto             INTEGER NOT NULL DEFAULT 0,    -- 1 = follows a website/proxy (reconciled every minute)
    resource_type    TEXT CHECK (resource_type IN ('website', 'proxy')),
    resource_id      INTEGER,
    enabled          INTEGER NOT NULL DEFAULT 1,    -- auto monitors: 0 = opted out (the row stays)
    notify           INTEGER NOT NULL DEFAULT 1,
    paused_until     INTEGER,                       -- unix; 0 = until resumed
    status           TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'up', 'down', 'paused', 'disabled')),
    fails            INTEGER NOT NULL DEFAULT 0,    -- consecutive failures
    oks              INTEGER NOT NULL DEFAULT 0,    -- consecutive successes
    last_check_at    INTEGER,
    last_latency_ms  INTEGER,
    last_status      INTEGER,                       -- http status; cert: days left
    last_error       TEXT,
    last_cause       TEXT,
    created_by_admin INTEGER NOT NULL DEFAULT 0,
    created_at       INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL
);
CREATE UNIQUE INDEX monitors_auto ON monitors(resource_type, resource_id) WHERE auto = 1;
CREATE INDEX monitors_owner ON monitors(owner_id);

-- raw results, kept 30 days
CREATE TABLE monitor_checks (
    monitor_id  INTEGER NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
    t           INTEGER NOT NULL,
    ok          INTEGER NOT NULL,
    latency_ms  INTEGER,
    status      INTEGER,
    error       TEXT,
    cause       TEXT
);
CREATE INDEX monitor_checks_mt ON monitor_checks(monitor_id, t);
CREATE INDEX monitor_checks_t ON monitor_checks(t);

-- per day (WIB), kept 400 days
CREATE TABLE monitor_daily (
    monitor_id   INTEGER NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
    day          TEXT NOT NULL,
    checks       INTEGER NOT NULL,
    ok           INTEGER NOT NULL,
    latency_sum  INTEGER NOT NULL,
    PRIMARY KEY (monitor_id, day)
);

CREATE TABLE monitor_incidents (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    monitor_id    INTEGER NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
    started_at    INTEGER NOT NULL,
    ended_at      INTEGER,
    cause         TEXT,
    error         TEXT,
    notified_down INTEGER NOT NULL DEFAULT 0,
    notified_up   INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX monitor_incidents_m ON monitor_incidents(monitor_id, started_at);

CREATE TABLE status_pages (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    slug         TEXT NOT NULL UNIQUE,
    title        TEXT NOT NULL,
    description  TEXT NOT NULL DEFAULT '',
    entries      TEXT NOT NULL DEFAULT '[]',        -- JSON [{monitor_id, label}]
    public       INTEGER NOT NULL DEFAULT 0,
    domain       TEXT UNIQUE,
    cert_name    TEXT,
    created_at   INTEGER NOT NULL,
    updated_at   INTEGER NOT NULL
);
