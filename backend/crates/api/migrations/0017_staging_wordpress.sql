-- Phase 12 F8/F10: staging copies and per-site hardening (noindex, WordPress rules).
ALTER TABLE websites ADD COLUMN staging_of INTEGER REFERENCES websites(id) ON DELETE SET NULL;
ALTER TABLE websites ADD COLUMN hardening TEXT NOT NULL DEFAULT '{}';
CREATE INDEX websites_staging_of ON websites(staging_of);
