-- Phase 12, F3: interactive Telegram bot. A panel user links a private Telegram chat by scanning a QR code
-- (t.me/<bot>?start=<code>) or by sending /pair <code>; the bot then answers and acts as that user.

-- one row per linked private chat; a chat belongs to one panel user, a user may link several chats
CREATE TABLE telegram_links (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    chat_id       INTEGER NOT NULL UNIQUE,
    tg_user_id    INTEGER,
    tg_username   TEXT,
    first_name    TEXT,
    -- sha256 of the user's password hash when linked: a password change unlinks the chat
    pw_marker     TEXT NOT NULL,
    linked_at     INTEGER NOT NULL,
    last_used_at  INTEGER
);
CREATE INDEX telegram_links_user ON telegram_links(user_id);

-- one-time pairing codes (only the sha256 of the code is kept), 10 minutes
CREATE TABLE telegram_pairings (
    id          TEXT PRIMARY KEY,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash   TEXT NOT NULL UNIQUE,
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL,
    used_at     INTEGER,
    link_id     INTEGER
);

-- pending inline-keyboard confirmations of bot actions: single use, 60 seconds, bound to chat + user
CREATE TABLE telegram_confirms (
    id          TEXT PRIMARY KEY,
    chat_id     INTEGER NOT NULL,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    action      TEXT NOT NULL,                 -- JSON (bot::Action)
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL,
    used_at     INTEGER
);

-- wrong pairing codes per chat (5 per hour, then the chat is ignored for an hour)
CREATE TABLE telegram_pair_failures (
    chat_id  INTEGER NOT NULL,
    t        INTEGER NOT NULL
);
CREATE INDEX telegram_pair_failures_chat ON telegram_pair_failures(chat_id, t);
