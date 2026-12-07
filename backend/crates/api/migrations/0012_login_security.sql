-- Phase 12 / F4: passkeys, WebAuthn challenges, known login devices, "log out everywhere".

CREATE TABLE passkeys (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    credential_id   TEXT NOT NULL UNIQUE,              -- base64url
    public_key      TEXT NOT NULL,                     -- JSON (kty + coordinates), see webauthn.rs
    alg             INTEGER NOT NULL,
    rp_id           TEXT NOT NULL,                     -- the panel host it was registered on
    sign_count      INTEGER NOT NULL DEFAULT 0,
    transports      TEXT NOT NULL DEFAULT '[]',
    aaguid          TEXT NOT NULL DEFAULT '',
    backup_eligible INTEGER NOT NULL DEFAULT 0,
    backed_up       INTEGER NOT NULL DEFAULT 0,
    created_at      INTEGER NOT NULL,
    last_used_at    INTEGER
);
CREATE INDEX passkeys_user ON passkeys(user_id);

-- Registration / login challenges and second-factor login tickets (5 minutes, single use).
CREATE TABLE webauthn_challenges (
    id          TEXT PRIMARY KEY,
    kind        TEXT NOT NULL CHECK (kind IN ('register', 'login', 'ticket')),
    user_id     INTEGER REFERENCES users(id) ON DELETE CASCADE,
    challenge   TEXT NOT NULL,
    rp_id       TEXT NOT NULL,
    origin      TEXT NOT NULL,
    data        TEXT NOT NULL DEFAULT '{}',
    expires_at  INTEGER NOT NULL
);

CREATE TABLE login_devices (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_hash TEXT NOT NULL,                         -- sha256 of the cockpit_dev cookie
    label       TEXT NOT NULL,
    first_ip    TEXT,
    last_ip     TEXT,
    first_seen  INTEGER NOT NULL,
    last_seen   INTEGER NOT NULL,
    UNIQUE (user_id, device_hash)
);

-- access tokens issued before this time are refused (log out on all devices)
ALTER TABLE users ADD COLUMN tokens_valid_after INTEGER NOT NULL DEFAULT 0;
