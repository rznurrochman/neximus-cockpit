-- Cockpit Webmail state. `owner` is always the lower-case mailbox address.
CREATE TABLE sessions (
    id          TEXT PRIMARY KEY,          -- sha256(hex) of the wm_sid cookie
    email       TEXT NOT NULL,
    pw_nonce    BLOB NOT NULL,
    pw_ct       BLOB NOT NULL,             -- mailbox password, AES-256-GCM under the wm_k cookie (never stored)
    remember    INTEGER NOT NULL DEFAULT 0,
    ip          TEXT,
    user_agent  TEXT,
    created_at  INTEGER NOT NULL,
    last_seen   INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL
);
CREATE INDEX sessions_email ON sessions(email);

CREATE TABLE settings (
    owner  TEXT PRIMARY KEY,
    json   TEXT NOT NULL
);

CREATE TABLE identities (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    owner           TEXT NOT NULL,
    name            TEXT NOT NULL DEFAULT '',
    reply_to        TEXT,
    signature_html  TEXT NOT NULL DEFAULT '',
    is_default      INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX identities_owner ON identities(owner);

CREATE TABLE contacts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    owner       TEXT NOT NULL,
    name        TEXT NOT NULL DEFAULT '',
    emails      TEXT NOT NULL DEFAULT '[]',   -- JSON array
    phones      TEXT NOT NULL DEFAULT '[]',
    org         TEXT,
    note        TEXT,
    created_at  INTEGER NOT NULL
);
CREATE INDEX contacts_owner ON contacts(owner);

CREATE TABLE contact_groups (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    owner   TEXT NOT NULL,
    name    TEXT NOT NULL
);
CREATE TABLE contact_group_members (
    group_id    INTEGER NOT NULL REFERENCES contact_groups(id) ON DELETE CASCADE,
    contact_id  INTEGER NOT NULL REFERENCES contacts(id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, contact_id)
);

CREATE TABLE collected (
    owner       TEXT NOT NULL,
    address     TEXT NOT NULL,
    name        TEXT,
    uses        INTEGER NOT NULL DEFAULT 1,
    last_used   INTEGER NOT NULL,
    PRIMARY KEY (owner, address)
);

CREATE TABLE allowed_senders (
    owner   TEXT NOT NULL,
    sender  TEXT NOT NULL,
    PRIMARY KEY (owner, sender)
);

CREATE TABLE totp (
    owner       TEXT PRIMARY KEY,
    nonce       BLOB NOT NULL,
    secret_ct   BLOB NOT NULL,              -- base32 secret, AES-256-GCM under server.key
    enabled     INTEGER NOT NULL DEFAULT 0,
    last_step   INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE uploads (
    id          TEXT PRIMARY KEY,
    session_id  TEXT NOT NULL,
    filename    TEXT NOT NULL,
    mime        TEXT NOT NULL,
    size        INTEGER NOT NULL,
    created_at  INTEGER NOT NULL
);
