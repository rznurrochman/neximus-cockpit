-- Phase 12, F11: Docker image update checks, private registry credentials, Trivy scans, update/rollback history.

-- Last registry check per image reference (normalized: docker.io/library/postgres:17-alpine).
CREATE TABLE image_updates (
    image            TEXT PRIMARY KEY,
    display          TEXT NOT NULL,                  -- as written in the container (postgres:17-alpine)
    local_id         TEXT,
    local_digest     TEXT,
    remote_digest    TEXT,
    platform_digest  TEXT,
    status           TEXT NOT NULL DEFAULT 'unchecked'
                     CHECK (status IN ('up_to_date', 'update_available', 'local_build', 'pinned', 'error', 'rate_limited', 'unchecked')),
    error            TEXT,
    checked_at       INTEGER,
    notified_digest  TEXT                            -- remote digest already announced on Telegram
);

-- Registry logins per owner (password encrypted with the panel key, nx1:).
CREATE TABLE registry_credentials (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    registry    TEXT NOT NULL,
    username    TEXT NOT NULL,
    secret_enc  TEXT NOT NULL,
    created_at  INTEGER NOT NULL,
    UNIQUE (owner_id, registry)
);

-- Latest Trivy result per local image id.
CREATE TABLE image_scans (
    image_id           TEXT PRIMARY KEY,
    image              TEXT NOT NULL,
    scanned_at         INTEGER NOT NULL,
    critical           INTEGER NOT NULL DEFAULT 0,
    high               INTEGER NOT NULL DEFAULT 0,
    medium             INTEGER NOT NULL DEFAULT 0,
    low                INTEGER NOT NULL DEFAULT 0,
    unknown            INTEGER NOT NULL DEFAULT 0,
    vulns              TEXT NOT NULL DEFAULT '[]',
    error              TEXT,
    notified_critical  INTEGER NOT NULL DEFAULT 0
);

-- Updates and rollbacks (container or stack), for the history list.
CREATE TABLE image_update_runs (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    kind          TEXT NOT NULL CHECK (kind IN ('container', 'stack')),
    target        TEXT NOT NULL,
    action        TEXT NOT NULL CHECK (action IN ('update', 'rollback')),
    user_id       INTEGER,
    username      TEXT,
    job_id        TEXT,
    started_at    INTEGER NOT NULL,
    finished_at   INTEGER,
    status        TEXT NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'ok', 'rolled_back', 'failed')),
    old_image     TEXT,
    new_image     TEXT,
    rollback_tag  TEXT,
    error         TEXT
);
CREATE INDEX image_update_runs_target ON image_update_runs(target, started_at);

-- Owner decisions: manual updates, daily check 06:00 WIB, weekly Trivy scan (Sunday 05:00 WIB), Telegram on.
INSERT OR IGNORE INTO settings (key, value) VALUES
    ('docker_update_settings', '{"check_enabled":true,"check_time":"06:00","scan_enabled":true,"scan_weekday":0,"scan_time":"05:00","notify":true}');
