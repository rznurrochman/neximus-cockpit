-- Minimal fake of Plesk's psa database: only the tables and columns migrate-plesk.sh reads.
-- Column names from plesk/db-schemas psadb.xml (Plesk 18.0.76); ENUMs are VARCHAR so SQLite takes it too.
CREATE TABLE domains (id INT PRIMARY KEY, name VARCHAR(255), displayName VARCHAR(255), htype VARCHAR(16), status INT, webspace_id INT, parentDomainId INT, dns_zone_id INT);
CREATE TABLE hosting (dom_id INT PRIMARY KEY, sys_user_id INT, www_root TEXT, php VARCHAR(8), php_handler_id VARCHAR(255), `ssl` VARCHAR(8), certificate_id INT, sslRedirect VARCHAR(8), cgi VARCHAR(8), perl VARCHAR(8), python VARCHAR(8), ssi VARCHAR(8));
CREATE TABLE sys_users (id INT PRIMARY KEY, login VARCHAR(32), home VARCHAR(255), shell VARCHAR(255), account_id INT);
CREATE TABLE accounts (id INT PRIMARY KEY, type VARCHAR(32), password TEXT);
CREATE TABLE domain_aliases (id INT PRIMARY KEY, dom_id INT, name VARCHAR(255), status INT, web VARCHAR(8), mail VARCHAR(8), dns VARCHAR(8), dns_zone_id INT);
CREATE TABLE ftp_users (id INT PRIMARY KEY, dom_id INT, sys_user_id INT);
CREATE TABLE data_bases (id INT PRIMARY KEY, name VARCHAR(64), type VARCHAR(16), dom_id INT, db_server_id INT, default_user_id INT);
CREATE TABLE DatabaseServers (id INT PRIMARY KEY, host VARCHAR(255), port VARCHAR(63), type VARCHAR(16));
CREATE TABLE db_users (id INT PRIMARY KEY, login VARCHAR(128), db_id INT, dom_id INT, account_id INT, status VARCHAR(16));
CREATE TABLE certificates (id INT PRIMARY KEY, name VARCHAR(255), cert TEXT, pvt_key TEXT, ca_cert TEXT);
CREATE TABLE mail (id INT PRIMARY KEY, mail_name VARCHAR(245), dom_id INT, postbox VARCHAR(8), mail_group VARCHAR(8), autoresponder VARCHAR(8), mbox_quota BIGINT, description VARCHAR(255), account_id INT);
CREATE TABLE mail_redir (id INT PRIMARY KEY, mn_id INT, address VARCHAR(245));
CREATE TABLE mail_aliases (id INT PRIMARY KEY, mn_id INT, alias VARCHAR(245));
CREATE TABLE MailLists (id INT PRIMARY KEY, name VARCHAR(255), dom_id INT);
CREATE TABLE ScheduledTasks (id INT PRIMARY KEY, sysUserId INT, sysUserLogin VARCHAR(255), isActive INT, type VARCHAR(8), command TEXT, arguments TEXT, description TEXT, minute VARCHAR(255), hour VARCHAR(255), dayOfMonth VARCHAR(255), month VARCHAR(255), dayOfWeek VARCHAR(255));
CREATE TABLE dns_zone (id INT PRIMARY KEY, name VARCHAR(255), type VARCHAR(8), email VARCHAR(255), ttl INT, refresh INT, retry INT, expire INT, minimum INT, serial VARCHAR(12), status INT);
CREATE TABLE dns_recs (id INT PRIMARY KEY, dns_zone_id INT, type VARCHAR(16), host VARCHAR(255), val TEXT, opt VARCHAR(255), ttl INT);
CREATE TABLE forwarding (dom_id INT PRIMARY KEY, redirect VARCHAR(255));
CREATE TABLE protected_dirs (id INT PRIMARY KEY, dom_id INT, path VARCHAR(255));
CREATE TABLE IP_Addresses (id INT PRIMARY KEY, ip_address VARCHAR(255), public_ip_address VARCHAR(255));
