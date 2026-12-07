-- Phase 11: log pattern alerts (Telegram event `log_alert`). Presets ship disabled.
CREATE TABLE log_alerts (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    name             TEXT NOT NULL,
    sources          TEXT NOT NULL,                  -- JSON array of log source ids ("journal:kernel", "file:auth", ...)
    pattern          TEXT NOT NULL,                  -- regex (regex crate syntax, linear time)
    level            TEXT CHECK (level IS NULL OR level IN ('error', 'warn', 'info', 'debug')),
    threshold_count  INTEGER NOT NULL DEFAULT 1 CHECK (threshold_count BETWEEN 1 AND 10000),
    window_s         INTEGER NOT NULL DEFAULT 300 CHECK (window_s BETWEEN 10 AND 86400),
    cooldown_s       INTEGER NOT NULL DEFAULT 1800 CHECK (cooldown_s BETWEEN 0 AND 604800),
    enabled          INTEGER NOT NULL DEFAULT 0,
    preset           TEXT UNIQUE,
    last_fired_at    INTEGER,
    created_at       INTEGER NOT NULL
);

INSERT INTO log_alerts (name, sources, pattern, level, threshold_count, window_s, cooldown_s, enabled, preset, created_at) VALUES
    ('OOM killer', '["journal:kernel"]', '(?i)out of memory|oom-kill|oom_reaper', NULL, 1, 300, 1800, 0, 'oom', strftime('%s', 'now')),
    ('Segfault', '["journal:kernel"]', 'segfault at', NULL, 1, 300, 1800, 0, 'segfault', strftime('%s', 'now')),
    ('SSH root login failures', '["file:auth"]', 'Failed password for (invalid user )?root ', NULL, 5, 300, 1800, 0, 'ssh_root', strftime('%s', 'now')),
    ('nginx upstream timeouts', '["file:nginx-error"]', 'upstream timed out', NULL, 20, 300, 1800, 0, 'nginx_upstream', strftime('%s', 'now')),
    ('MariaDB crash or restart', '["journal:mariadb"]', '(?i)got signal|crashed|InnoDB: Database was not shut down normally|Starting crash recovery', NULL, 1, 600, 1800, 0, 'mariadb_crash', strftime('%s', 'now')),
    ('Mail server fatal', '["journal:postfix", "journal:dovecot"]', '(?i)\b(fatal|panic)\b', NULL, 1, 600, 1800, 0, 'mail_fatal', strftime('%s', 'now')),
    ('Disk I/O errors', '["journal:kernel"]', '(?i)I/O error|EXT4-fs error|Buffer I/O error|blk_update_request', NULL, 1, 600, 3600, 0, 'disk_io', strftime('%s', 'now'));
