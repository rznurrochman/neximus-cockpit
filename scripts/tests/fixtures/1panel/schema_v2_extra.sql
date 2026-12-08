-- columns 1Panel v2 adds to the v1 tables (agent.db)
ALTER TABLE websites ADD COLUMN parent_website_id integer;
ALTER TABLE websites ADD COLUMN db_type text;
ALTER TABLE websites ADD COLUMN db_id integer;
ALTER TABLE website_domains ADD COLUMN ssl numeric;
ALTER TABLE runtimes ADD COLUMN container_name text;
ALTER TABLE runtimes ADD COLUMN remark text;
ALTER TABLE cronjobs ADD COLUMN executor text;
ALTER TABLE cronjobs ADD COLUMN script_mode text;
ALTER TABLE cronjobs ADD COLUMN user text;
ALTER TABLE cronjobs ADD COLUMN spec_custom numeric;
ALTER TABLE ftps ADD COLUMN uid text;
ALTER TABLE ftps ADD COLUMN gid text;
ALTER TABLE database_mysqls ADD COLUMN collation text;
