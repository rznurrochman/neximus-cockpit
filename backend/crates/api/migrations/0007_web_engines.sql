-- Phase 8: Apache / OpenLiteSpeed behind nginx. Existing sites stay on nginx.
ALTER TABLE websites ADD COLUMN engine TEXT NOT NULL DEFAULT 'nginx' CHECK (engine IN ('nginx', 'apache', 'ols'));
ALTER TABLE websites ADD COLUMN lscache INTEGER NOT NULL DEFAULT 0;
