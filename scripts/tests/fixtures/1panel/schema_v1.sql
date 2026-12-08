-- 1Panel v1.10 tables the inventory reads (column names from the GORM models; see docs/MIGRATE-1PANEL.md).
-- Only a subset of the real columns: the reader must cope with missing ones.
CREATE TABLE settings (id integer PRIMARY KEY, created_at datetime, updated_at datetime, "key" text, value text, about text);
CREATE TABLE apps (id integer PRIMARY KEY, created_at datetime, updated_at datetime, name text, "key" text, type text, resource text);
CREATE TABLE app_installs (id integer PRIMARY KEY, created_at datetime, updated_at datetime, name text, app_id integer,
  app_detail_id integer, version text, param text, env text, docker_compose text, status text, description text,
  message text, container_name text, service_name text, http_port integer, https_port integer);
CREATE TABLE app_install_resources (id integer PRIMARY KEY, created_at datetime, updated_at datetime, app_install_id integer,
  link_id integer, resource_id integer, "key" text, "from" text);
CREATE TABLE databases (id integer PRIMARY KEY, created_at datetime, updated_at datetime, app_install_id integer, name text,
  type text, version text, "from" text, address text, port integer, username text, password text, description text);
CREATE TABLE database_mysqls (id integer PRIMARY KEY, created_at datetime, updated_at datetime, name text, "from" text,
  mysql_name text, format text, username text, password text, permission text, is_delete numeric, description text);
CREATE TABLE database_postgresqls (id integer PRIMARY KEY, created_at datetime, updated_at datetime, name text, "from" text,
  postgresql_name text, format text, username text, password text, super_user numeric, is_delete numeric, description text);
CREATE TABLE websites (id integer PRIMARY KEY, created_at datetime, updated_at datetime, protocol text, primary_domain text,
  type text, alias text, remark text, status text, http_config text, expire_date datetime, proxy text, proxy_type text,
  site_dir text, error_log numeric, access_log numeric, default_server numeric, ip_v6 numeric, rewrite text,
  website_group_id integer, website_ssl_id integer, runtime_id integer, app_install_id integer, ftp_id integer,
  user text, "group" text);
CREATE TABLE website_domains (id integer PRIMARY KEY, created_at datetime, updated_at datetime, website_id integer, domain text, port integer);
CREATE TABLE website_ssls (id integer PRIMARY KEY, created_at datetime, updated_at datetime, primary_domain text, private_key text,
  pem text, domains text, cert_url text, type text, provider text, organization text, auto_renew numeric, expire_date datetime,
  start_date datetime, status text, message text, key_type text, dir text, description text);
CREATE TABLE runtimes (id integer PRIMARY KEY, created_at datetime, updated_at datetime, name text, app_detail_id integer,
  image text, work_dir text, docker_compose text, env text, params text, version text, type text, status text,
  resource text, port integer, message text, code_dir text);
CREATE TABLE cronjobs (id integer PRIMARY KEY, created_at datetime, updated_at datetime, name text, type text, spec text,
  command text, container_name text, script text, website text, app_id text, db_type text, db_name text, url text,
  source_dir text, exclusion_rules text, keep_local numeric, target_dir_id integer, retain_copies integer, status text);
CREATE TABLE ftps (id integer PRIMARY KEY, created_at datetime, updated_at datetime, user text, password text, status text,
  path text, description text);
