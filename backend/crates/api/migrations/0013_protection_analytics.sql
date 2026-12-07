-- Phase 12 F6/F13: per-site protection lives in websites.waf / proxy_hosts.waf (JSON, no schema change);
-- traffic analytics get bots, response times, more top-list kinds and unique visitors.

ALTER TABLE traffic_minute ADD COLUMN bots INTEGER NOT NULL DEFAULT 0;
ALTER TABLE traffic_minute ADD COLUMN rt_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE traffic_minute ADD COLUMN rt_sum_ms INTEGER NOT NULL DEFAULT 0;
-- 95th percentile of the minute's response times (ms), NULL when no line carried $request_time
ALTER TABLE traffic_minute ADD COLUMN rt_p95_ms INTEGER;

ALTER TABLE traffic_daily ADD COLUMN bots INTEGER NOT NULL DEFAULT 0;
ALTER TABLE traffic_daily ADD COLUMN rt_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE traffic_daily ADD COLUMN rt_sum_ms INTEGER NOT NULL DEFAULT 0;
ALTER TABLE traffic_daily ADD COLUMN rt_p95_ms INTEGER;

-- traffic_top with the new kinds (SQLite cannot change a CHECK in place)
CREATE TABLE traffic_top_new (
    site   TEXT NOT NULL,
    day    TEXT NOT NULL,
    kind   TEXT NOT NULL CHECK (kind IN ('path', 'ip', 'status', 'ua', 'referrer', 'country', 'bot', 'method', 'ext')),
    key    TEXT NOT NULL,
    count  INTEGER NOT NULL,
    PRIMARY KEY (site, day, kind, key)
);
INSERT INTO traffic_top_new (site, day, kind, key, count) SELECT site, day, kind, key, count FROM traffic_top;
DROP TABLE traffic_top;
ALTER TABLE traffic_top_new RENAME TO traffic_top;

-- today's visitors: sha256(daily salt || ip), first 16 hex chars; deleted once the day is counted
CREATE TABLE traffic_uniques (
    site  TEXT NOT NULL,
    day   TEXT NOT NULL,
    h     TEXT NOT NULL,
    PRIMARY KEY (site, day, h)
) WITHOUT ROWID;

CREATE TABLE traffic_uniques_daily (
    site     TEXT NOT NULL,
    day      TEXT NOT NULL,
    uniques  INTEGER NOT NULL,
    PRIMARY KEY (site, day)
);
