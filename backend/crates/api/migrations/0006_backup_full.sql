-- Full server backup (phase 7): configuration, off-site destinations, sets.

CREATE TABLE backup_full_config (
    id              INTEGER PRIMARY KEY CHECK (id = 1),
    config          TEXT NOT NULL,                 -- JSON (schedule, scope, exclude, retention, notify...)
    passphrase_enc  TEXT,                          -- age passphrase for uploads (nx1:)
    updated_at      INTEGER NOT NULL
);

CREATE TABLE backup_destinations (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    kind         TEXT NOT NULL CHECK (kind IN ('s3', 'sftp')),
    label        TEXT NOT NULL,
    enabled      INTEGER NOT NULL DEFAULT 1,
    config       TEXT NOT NULL,                    -- JSON without secrets
    secret_enc   TEXT,                             -- S3 secret key (nx1:)
    host_key_fp  TEXT,                             -- SFTP pinned host key
    last_ok_at   INTEGER,
    last_error   TEXT,
    created_at   INTEGER NOT NULL
);

CREATE TABLE backup_full_sets (
    id             TEXT PRIMARY KEY,               -- YYYYMMDD-HHMMSS (WIB)
    started_at     INTEGER NOT NULL,
    finished_at    INTEGER,
    status         TEXT NOT NULL,                  -- running | ok | partial | error
    total_size     INTEGER NOT NULL DEFAULT 0,
    items_ok       INTEGER NOT NULL DEFAULT 0,
    items_failed   INTEGER NOT NULL DEFAULT 0,
    manifest       TEXT,                           -- JSON
    uploaded       TEXT NOT NULL DEFAULT '[]',     -- JSON [{destination_id, ok, at, error, size}]
    local          INTEGER NOT NULL DEFAULT 1,     -- still on this server's disk
    verified_at    INTEGER,
    verify_ok      INTEGER,
    verify_detail  TEXT,
    trigger        TEXT NOT NULL DEFAULT 'manual'  -- manual | schedule
);
