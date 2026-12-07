-- Phase 12 F1 health center / F14 cleanup + Redis migration.
-- History of maintenance actions (security updates, reboots, cleanups, Redis migration steps).
CREATE TABLE maintenance_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    kind        TEXT NOT NULL,                     -- security_updates | reboot | cleanup | redis_migration | redis_remove_old
    status      TEXT NOT NULL,                     -- ok | error | postponed | skipped | scheduled | rolled_back
    detail      TEXT,
    freed_bytes INTEGER,
    created_at  INTEGER NOT NULL
);
CREATE INDEX maintenance_log_kind ON maintenance_log(kind, created_at);

-- Owner decision (6 Dec 2026): automatic reboot at 03:00 WIB when the system asks for one.
INSERT OR IGNORE INTO settings (key, value) VALUES ('reboot_auto', '1');
INSERT OR IGNORE INTO settings (key, value) VALUES ('reboot_time', '03:00');
