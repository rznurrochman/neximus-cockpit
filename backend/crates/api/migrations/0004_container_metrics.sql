-- Phase 4: container resource monitor. Per-minute rows (kept 24 h) gain disk I/O, network, memory limit and the
-- compose stack at sample time; older data is rolled into 15-minute averages (kept 30 days).
ALTER TABLE metrics_container ADD COLUMN mem_limit INTEGER;     -- bytes, NULL = no limit
ALTER TABLE metrics_container ADD COLUMN disk_read REAL;        -- bytes/s
ALTER TABLE metrics_container ADD COLUMN disk_write REAL;
ALTER TABLE metrics_container ADD COLUMN net_rx REAL;           -- bytes/s, NULL for host-network containers
ALTER TABLE metrics_container ADD COLUMN net_tx REAL;
ALTER TABLE metrics_container ADD COLUMN stack TEXT;            -- com.docker.compose.project
CREATE INDEX metrics_container_t ON metrics_container(t);
CREATE INDEX metrics_container_stack ON metrics_container(stack, t);

CREATE TABLE metrics_container_15m (
    name        TEXT NOT NULL,
    t           INTEGER NOT NULL,     -- start of the 15-minute bucket
    cpu         REAL NOT NULL,
    mem         INTEGER NOT NULL,
    mem_limit   INTEGER,
    disk_read   REAL,
    disk_write  REAL,
    net_rx      REAL,
    net_tx      REAL,
    stack       TEXT,
    PRIMARY KEY (name, t)
);
CREATE INDEX metrics_container_15m_t ON metrics_container_15m(t);
CREATE INDEX metrics_container_15m_stack ON metrics_container_15m(stack, t);
