-- Phase 12 F9: websites that run an application (Node.js, Python, Go, binary) behind nginx.
-- websites.kind stays 'static' for these rows (its CHECK predates apps); a row here makes the site an app.
CREATE TABLE app_sites (
    website_id  INTEGER PRIMARY KEY REFERENCES websites(id) ON DELETE CASCADE,
    port        INTEGER NOT NULL UNIQUE CHECK (port BETWEEN 20000 AND 29999),
    spec        TEXT NOT NULL DEFAULT '{}',      -- JSON AppSpec without env values (env lives in env_enc)
    env_enc     TEXT NOT NULL DEFAULT '',        -- vault-encrypted JSON [{key, value, secret}]
    last_build_at     INTEGER,
    last_build_ok     INTEGER,
    -- who else holds the app's port ("app:<site>" | "other:<unit>"), set by the 60 s check; NULL = fine
    port_conflict     TEXT,
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL
);

-- app sites per tenant (also counted as websites); 0 = unlimited
ALTER TABLE user_permissions ADD COLUMN max_apps INTEGER NOT NULL DEFAULT 3;
