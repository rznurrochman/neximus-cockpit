-- Phase 6: database remote access and user management, webmail hosts.

-- tenants: remote database access is off by default; at most 3 whitelisted sources (0 = unlimited)
ALTER TABLE user_permissions ADD COLUMN can_db_remote INTEGER NOT NULL DEFAULT 0;
ALTER TABLE user_permissions ADD COLUMN max_db_remote_hosts INTEGER NOT NULL DEFAULT 3;

ALTER TABLE database_users ADD COLUMN locked INTEGER NOT NULL DEFAULT 0;
ALTER TABLE database_users ADD COLUMN max_user_connections INTEGER NOT NULL DEFAULT 0;
ALTER TABLE database_users ADD COLUMN max_queries_per_hour INTEGER NOT NULL DEFAULT 0;
ALTER TABLE database_users ADD COLUMN max_updates_per_hour INTEGER NOT NULL DEFAULT 0;
ALTER TABLE database_users ADD COLUMN max_connections_per_hour INTEGER NOT NULL DEFAULT 0;

-- remote sources of a database user (canonical IP or CIDR); MariaDB: one extra account 'user'@'<host>' each
CREATE TABLE database_user_hosts (
    db_user_id  INTEGER NOT NULL REFERENCES database_users(id) ON DELETE CASCADE,
    host        TEXT NOT NULL,
    note        TEXT,
    created_at  INTEGER NOT NULL,
    PRIMARY KEY (db_user_id, host)
);

-- 'custom' privilege sets: SQLite cannot change a CHECK constraint, so the table is rebuilt
CREATE TABLE database_grants_new (
    db_user_id   INTEGER NOT NULL REFERENCES database_users(id) ON DELETE CASCADE,
    database_id  INTEGER NOT NULL REFERENCES databases(id) ON DELETE CASCADE,
    privileges   TEXT NOT NULL DEFAULT 'all' CHECK (privileges IN ('all', 'readwrite', 'readonly', 'custom')),
    custom       TEXT NOT NULL DEFAULT '[]',          -- JSON list when privileges = 'custom'
    PRIMARY KEY (db_user_id, database_id)
);
INSERT INTO database_grants_new (db_user_id, database_id, privileges) SELECT db_user_id, database_id, privileges FROM database_grants;
DROP TABLE database_grants;
ALTER TABLE database_grants_new RENAME TO database_grants;

-- webmail.<mail domain> → cockpit-webmail (docs/WEBMAIL.md)
CREATE TABLE webmail_domains (
    domain               TEXT PRIMARY KEY,            -- webmail.<mail_domain>
    mail_domain          TEXT NOT NULL UNIQUE,
    owner_id             INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    cert_name            TEXT,
    replaced_website_id  INTEGER,                     -- the website disabled for it (kept, never deleted)
    created_at           INTEGER NOT NULL
);
