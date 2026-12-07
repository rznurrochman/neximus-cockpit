-- Reverse proxies: streaming (no buffering) and a custom upstream read timeout.
ALTER TABLE proxy_hosts ADD COLUMN streaming INTEGER NOT NULL DEFAULT 0;
ALTER TABLE proxy_hosts ADD COLUMN read_timeout INTEGER;
