//! One `Op` → the module that performs it.
use crate::log::Log;
use crate::sys::R;
use crate::{backup, certs, cfiles, fullbackup, config, cron, dbadmin, dbtune, engines, extras, files, firewall, ftp, mail, php, security, services, tenants, terminal, transfer, web, webmail, logs};
use cockpit_proto::Op;
use serde_json::{json, Value};
use std::os::fd::OwnedFd;
use std::time::Duration;

pub enum Answer {
    Data(Value),
    Fd(Value, OwnedFd),
}

/// Long ops stream logs and may take an hour; everything else gets two minutes... five for nginx/php work.
pub fn timeout_of(op: &Op) -> Duration {
    match op {
        Op::PackageInstall { .. } | Op::SystemUpdate { .. } | Op::BackupPaths { .. } | Op::RestorePaths { .. } | Op::FsExtract { .. } | Op::FsCompress { .. } | Op::FsCopy { .. } => {
            Duration::from_secs(6 * 3600)
        }
        Op::SiteMove { .. } => Duration::from_secs(6 * 3600),
        Op::SiteClone { .. } | Op::SiteSync { .. } | Op::SiteRestoreReplace { .. } => Duration::from_secs(6 * 3600),
        Op::WpRun { .. } | Op::WpCliInstall | Op::WpInfo { .. } | Op::WpDetect { .. } | Op::SiteFixPermissions { .. } => Duration::from_secs(3600),
        // an app build has its own RuntimeMaxSec (≤ 1 h); a Node.js download + unpack, or apt python3.X-venv
        Op::AppBuild { .. } | Op::AppRuntimeInstall { .. } => Duration::from_secs(3900),
        Op::MalwareScan { .. } | Op::MailImport { .. } => Duration::from_secs(13 * 3600),
        Op::MalwareInstall => Duration::from_secs(3600),
        Op::RspamdLearn { .. } | Op::MailQueueDelete { .. } | Op::MailHostInfo => Duration::from_secs(600),
        Op::SiteInstallApp { .. } | Op::PackageUpgrade { .. } | Op::PackageRemove { .. } | Op::PhpExtensionInstall { .. } | Op::WebmailManageSieve { .. } => Duration::from_secs(3600),
        // a restart may take minutes (big buffer pool), then a rollback restart
        Op::DbTuneSet { .. } | Op::DbTuneRaw { .. } | Op::DbRestart { .. } | Op::WebmailImportRoundcube { .. } => Duration::from_secs(1200),
        Op::FullBackupRun { .. } | Op::FullBackupRestore { .. } | Op::FullBackupExtract { .. } | Op::FullBackupFetch { .. } | Op::FullBackupVerify { .. } => Duration::from_secs(24 * 3600),
        Op::FullBackupDelete { .. } | Op::FullBackupTree { .. } => Duration::from_secs(3600),
        Op::FullBackupRemoteSets { .. } | Op::FullBackupDestTest { .. } => Duration::from_secs(600),
        Op::PackageStatus | Op::PhpExtensions { .. } | Op::SiteProbe { .. } | Op::HtaccessWrite { .. } | Op::WebEngineRestart { .. } => Duration::from_secs(300),
        // phase 12: apt runs, the Redis move (download + switch + 20 s watch), a big cleanup
        Op::SecurityUpdatesRun | Op::RedisMigrate | Op::RedisRollback | Op::RedisRemoveOld | Op::CleanupRun { .. } => Duration::from_secs(3600),
        Op::CleanupScan { .. } | Op::HealthProbe { .. } | Op::UnattendedConfig { .. } => Duration::from_secs(600),
        Op::CertIssue { .. } | Op::CertRenew { .. } | Op::CronRun { .. } | Op::MailDkim { .. } | Op::TrafficCollect | Op::GeoUpdate | Op::TenantDiskUsage { .. } | Op::FsDelete { .. } => Duration::from_secs(1800),
        _ => Duration::from_secs(300),
    }
}

/// Ops that answer with a file descriptor never send log lines first.
pub fn passes_fd(op: &Op) -> bool {
    matches!(op, Op::FsOpen { .. } | Op::TerminalOpen { .. } | Op::FullBackupOpen { .. })
}

pub async fn handle(op: Op, log: Log) -> R<Answer> {
    use Answer::Data;
    let v = match op {
        Op::Ping => json!({ "pong": true, "version": env!("CARGO_PKG_VERSION") }),
        Op::Inventory => services::inventory().await?,
        Op::Platform => json!(crate::sys::platform_info().await),
        // logical service names (API/UI) are mapped to this host's units and answered under the logical name
        // (Debian: every name is its own unit, the answer is unchanged)
        Op::ServiceStatus { services: s } => {
            let units: Vec<String> = s.iter().map(|n| crate::sys::unit(n)).collect();
            let mut v = services::status(&units).await?;
            relabel_services(&mut v, &s);
            v
        }
        Op::ServiceAction { service, verb } => {
            let mut v = services::action(&crate::sys::unit(&service), verb).await?;
            v["service"] = json!(service);
            v
        }
        Op::PackageInstall { component } => services::install(&component, &log).await?,
        Op::SystemUpdate { upgrade } => services::update(upgrade, &log).await?,

        Op::TenantCreate { username } => tenants::create(&username).await?,
        Op::TenantDelete { username, remove_files } => tenants::delete(&username, remove_files).await?,
        Op::TenantDiskUsage { username } => tenants::disk_usage(&username).await?,
        Op::TenantSetLocked { username, locked } => tenants::set_locked(&username, locked).await?,

        Op::NginxBootstrap => web::bootstrap(None, config::load().api_port).await?,
        Op::SiteApply { site } => web::site_apply(&site).await?,
        Op::SiteRemove { name, owner, remove_files } => web::site_remove(&name, &owner, remove_files).await?,
        Op::SiteMove { name, from, to, site, old } => transfer::site_move(&name, &from, &to, &site, &old, &log).await?,
        Op::BackupMove { from, to, files } => transfer::backup_move(&from, &to, &files)?,
        Op::ProxyApply { proxy } => web::proxy_apply(&proxy).await?,
        Op::ProxyRemove { name } => web::proxy_remove(&name).await?,
        Op::ConfigRead { name } => web::config_read(&name)?,
        Op::ReadLog { owner, site, kind, lines, source } => web::read_log(&owner, &site, kind, lines, source).await?,
        Op::PhpVersions => web::php_versions(),

        Op::CertIssue { name, domains, email, challenge, force } => certs::issue(&name, &domains, &email, &challenge, force, &log).await?,
        Op::CertRenew { name } => certs::renew(&name, &log).await?,
        Op::CertImport { name, cert_pem, key_pem } => certs::import(&name, &cert_pem, &key_pem).await?,
        Op::CertRemove { name } => certs::remove(&name).await?,
        Op::CertList => certs::list().await?,

        Op::FtpUpsert { login, owner, dir, password, hash } => ftp::upsert(&login, &owner, &dir, password.as_deref(), hash.as_deref()).await?,
        Op::FtpDelete { login } => ftp::delete(&login).await?,
        Op::FtpSetEnabled { login, enabled } => ftp::set_enabled(&login, enabled).await?,

        Op::FsList { owner, path } => files::list(&owner, &path).await?,
        Op::FsStat { owner, path } => files::stat(&owner, &path).await?,
        Op::FsMkdir { owner, path } => files::mkdir(&owner, &path).await?,
        Op::FsDelete { owner, paths } => files::delete(&owner, paths).await?,
        Op::FsRename { owner, from, to } => files::rename(&owner, &from, &to).await?,
        Op::ContainerMountFs { container, path, action } => cfiles::mount_fs(&container, &path, action).await?,
        Op::DockerBindsCheck { owner, sources } => crate::dockerbinds::check(owner, sources).await?,
        Op::DockerMountsVerify { owner, container } => crate::dockerbinds::verify(&owner, &container).await?,
        Op::ContainerExtract { container, archive, dest, uid, gid } => cfiles::extract(&container, &archive, &dest, uid, gid, &log).await?,
        Op::FsCopy { owner, from, to } => files::copy(&owner, &from, &to).await?,
        Op::FsChmod { owner, path, mode, recursive } => files::chmod(&owner, &path, &mode, recursive).await?,
        Op::FsOpen { owner, path, mode } => {
            let (v, fd) = files::open(&owner, &path, mode).await?;
            return Ok(Answer::Fd(v, fd));
        }
        Op::FsExtract { owner, archive, dest } => files::extract(&owner, &archive, &dest, &log).await?,
        Op::FsCompress { owner, paths, dest, format } => files::compress(&owner, paths, &dest, format, &log).await?,

        Op::TerminalOpen { user, cols, rows, cwd } => {
            let allow = config::load().allow_root_terminal;
            let (v, fd) = tokio::task::spawn_blocking(move || terminal::open(&user, cols, rows, allow, cwd.as_deref())).await.map_err(|e| e.to_string())??;
            return Ok(Answer::Fd(v, fd));
        }

        Op::CronWrite { owner, jobs } => cron::write(&owner, &jobs).await?,
        Op::CronRun { owner, command } => cron::run(&owner, &command, &log).await?,

        Op::BackupPaths { owner, paths, file } => backup::backup(&owner, &paths, &file, &log).await?,
        Op::RestorePaths { owner, file, dest } => backup::restore(&owner, &file, &dest, &log).await?,

        Op::DbBootstrap { engine, password } => dbadmin::bootstrap(engine, &password).await?,

        Op::FirewallStatus => firewall::status().await?,
        Op::FirewallRule { action, port, proto, from, comment } => firewall::rule(action, &port, proto, from.as_deref(), comment.as_deref()).await?,
        // `id` is for the firewalld backend (WP5); ufw deletes by number as before
        Op::FirewallDelete { number, id } => firewall::delete_rule(number, id.as_deref()).await?,
        Op::FirewallEnable { enabled } => firewall::enable(enabled).await?,

        Op::MailOverview => mail::overview().await?,
        Op::MailDomainUpsert { domain, active, mailbox_quota_mb, quota_mb } => mail::domain_upsert(&domain, active, mailbox_quota_mb, quota_mb).await?,
        Op::MailDomainDelete { domain } => mail::domain_delete(&domain).await?,
        Op::MailboxUpsert { address, password, full_name, quota_mb, active } => mail::mailbox_upsert(&address, password.as_deref(), &full_name, quota_mb, active).await?,
        Op::MailboxDelete { address, remove_mail } => mail::mailbox_delete(&address, remove_mail).await?,
        Op::MailAliasUpsert { address, goto, active } => mail::alias_upsert(&address, &goto, active).await?,
        Op::MailAliasDelete { address } => mail::alias_delete(&address).await?,
        Op::MailSetCert { cert, letsencrypt } => mail::set_cert(&cert, letsencrypt).await?,
        Op::MailTlsStatus => extras::mail_tls_status().await?,
        Op::MailDkim { domain, generate, force } => extras::mail_dkim(&domain, generate, force).await?,
        Op::MailSenderPolicy { senders } => extras::mailx::sender_policy(senders).await?,

        Op::WafGlobalApply { waf } => security::waf_global_apply(&waf).await?,
        Op::WafLog { site, lines } => security::waf_log(site.as_deref(), lines).await?,
        Op::ModsecStatus => security::modsec_status().await?,
        Op::Fail2banStatus => security::f2b_status().await?,
        Op::Fail2banConfigure { settings } => security::f2b_configure(&settings).await?,
        Op::Fail2banBan { jail, ip } => security::f2b_ban(&jail, &ip).await?,
        Op::Fail2banUnban { jail, ip } => security::f2b_unban(jail.as_deref(), &ip).await?,

        Op::PanelDomainApply { domain, cert, basic_auth_user, basic_auth_password, waf } => {
            web::panel_domain_apply(domain.as_deref(), cert.as_deref(), basic_auth_user.as_deref(), basic_auth_password.as_deref(), waf).await?
        }
        Op::PackageStatus => services::package_status().await?,
        Op::PackageUpgrade { component, force } => services::package_upgrade(&component, force, &log).await?,
        Op::PackageRemove { component } => services::package_remove(&component, &log).await?,
        Op::PhpIni { version, flavor } => php::ini(&version, flavor).await?,
        Op::PhpIniSet { version, values, cli_too, flavor } => php::ini_set(&version, &values, cli_too, flavor).await?,
        Op::PhpIniRawRead { version, sapi, flavor } => php::ini_raw_read(&version, sapi, flavor)?,
        Op::PhpIniRawWrite { version, sapi, content, flavor } => php::ini_raw_write(&version, sapi, &content, flavor).await?,
        Op::PhpExtensions { version, flavor } => php::extensions(&version, flavor).await?,
        Op::PhpExtensionToggle { version, name, enabled, cli_too, flavor } => php::extension_toggle(&version, &name, enabled, cli_too, flavor).await?,
        Op::PhpExtensionInstall { version, name, flavor } => php::extension_install(&version, &name, flavor, &log).await?,
        Op::WebEngineStatus => engines::status().await?,
        Op::WebEngineRestart { engine } => engines::restart(engine).await?,
        Op::SiteProbe { domains, https } => engines::probe_op(&domains, https).await?,
        Op::HtaccessRead { owner, site, web_root } => engines::htaccess_read(&owner, &site, &web_root).await?,
        Op::HtaccessWrite { site, content } => engines::htaccess_write(&site, &content).await?,
        Op::LscachePurge { name } => engines::lscache_purge(&name).await?,
        Op::TrafficCollect => extras::traffic_collect().await?,
        Op::GeoUpdate => crate::protect::geo_update(&log).await?,
        Op::GeoStatus => crate::protect::geo_status(),
        Op::SiteInstallApp { name, owner, app, db, site_url } => extras::install_app(&name, &owner, app, db.as_ref(), &site_url, &log).await?,

        Op::DbTuneRead { engine } => dbtune::tune_read(engine).await?,
        Op::DbTuneSet { engine, values, restart } => dbtune::tune_set(engine, &values, restart, &log).await?,
        Op::DbTuneRaw { engine, content, restart } => dbtune::tune_raw(engine, &content, restart, &log).await?,
        Op::DbRestart { engine, when } => dbtune::restart(engine, when, &log).await?,
        Op::DbSlowLog { engine, path, limit } => dbtune::slow_log(engine, path.as_deref(), limit).await?,
        Op::DbRemoteApply { engine, sources, port, hba, san } => dbtune::remote_apply(engine, &sources, port, &hba, &san).await?,
        Op::DbRemoteStatus { engine, port } => dbtune::remote_status(engine, port).await?,

        Op::WebmailVhostApply { domain, cert, waf, upload_mb } => web::webmail_apply(&domain, cert.as_deref(), waf, upload_mb).await?,
        Op::WebmailVhostRemove { domain } => web::webmail_remove(&domain).await?,
        Op::StatusPageVhostApply { domain, cert, slug } => crate::uptime::status_vhost_apply(&domain, cert.as_deref(), &slug).await?,
        Op::StatusPageVhostRemove { domain } => crate::uptime::status_vhost_remove(&domain).await?,
        Op::WebmailManageSieve { restart } => webmail::managesieve(restart, &log).await?,
        Op::WebmailStatus => webmail::status().await?,
        Op::WebmailRoundcubeFind { dirs } => webmail::roundcube_find(&dirs).await?,
        Op::WebmailImportRoundcube { config } => webmail::import_roundcube(&config).await?,

        Op::FullBackupRun { spec } => fullbackup::run(&spec, &log).await?,
        Op::FullBackupSets => fullbackup::sets().await?,
        Op::FullBackupDelete { set, destinations } => fullbackup::delete(&set, &destinations, &log).await?,
        Op::FullBackupOpen { set, file } => {
            let (v, fd) = fullbackup::open(set.as_deref(), &file)?;
            return Ok(Answer::Fd(v, fd));
        }
        Op::FullBackupTree { set, file, path } => fullbackup::tree(&set, &file, &path).await?,
        Op::FullBackupExtract { set, file, paths, to } => fullbackup::extract(&set, &file, &paths, &to, &log).await?,
        Op::FullBackupRestore { set, file, mode, new_name, mailbox } => fullbackup::restore(&set, &file, mode, new_name.as_deref(), mailbox.as_deref(), &log).await?,
        Op::FullBackupFetch { set, dest, passphrase } => fullbackup::fetch(&set, &dest, passphrase.as_deref(), &log).await?,
        Op::FullBackupRemoteSets { dest } => fullbackup::remote_sets(&dest).await?,
        Op::FullBackupVerify { set, destinations, deep, passphrase } => fullbackup::verify(set.as_deref(), &destinations, deep, passphrase.as_deref(), &log).await?,
        Op::FullBackupDestTest { dest } => fullbackup::dest_test(&dest).await?,
        Op::FullBackupSshKey => fullbackup::ssh_key().await?,

        Op::LogSources => logs::sources().await?,
        Op::LogQuery { src, filter, since, until, before, limit, max_bytes } => logs::query(src, filter, since, until, before, limit, max_bytes).await?,
        Op::LogTail { src, after, limit } => logs::tail(src, after, limit).await?,

        Op::HealthProbe { blacklist } => crate::maintenance::health_probe(&blacklist).await?,
        Op::UnattendedConfig { enabled, blacklist } => crate::maintenance::unattended_config(enabled, &blacklist).await?,
        Op::SecurityUpdatesRun => crate::maintenance::security_updates(&log).await?,
        Op::RebootSchedule { delay_secs } => crate::maintenance::reboot_schedule(delay_secs).await?,
        Op::RebootCancel => crate::maintenance::reboot_cancel().await?,
        Op::CleanupScan { known_backups, owners } => crate::maintenance::cleanup_scan(&known_backups, &owners).await?,
        Op::CleanupRun { items } => crate::maintenance::cleanup_run(&items, &log).await?,
        Op::RedisStatus => crate::maintenance::redis_status().await?,
        Op::RedisMigrate => crate::maintenance::redis_migrate(&log).await?,
        Op::RedisRollback => crate::maintenance::redis_rollback(&log).await?,
        Op::RedisRemoveOld => crate::maintenance::redis_remove_old(&log).await?,
        Op::TrivyInstall { version } => crate::imgupd::trivy_install(&version, &log).await?,
        Op::DockerVolumeArchive { volumes, label } => crate::imgupd::volume_archive(&volumes, &label, &log).await?,

        Op::SiteClone { owner, from, to, web_root } => crate::wordpress::site_clone(&owner, &from, &to, &web_root).await?,
        Op::SiteSync { owner, from, to, exclude, delete } => crate::wordpress::site_sync(&owner, &from, &to, &exclude, delete, &log).await?,
        Op::SiteRestoreReplace { owner, site, file } => crate::wordpress::restore_replace(&owner, &site, &file, &log).await?,
        Op::SiteDbConfigRead { owner, site, web_root } => crate::wordpress::db_config_read(&owner, &site, &web_root).await?,
        Op::SiteDbConfigWrite { owner, site, web_root, db_name, db_user, db_password, url } => {
            crate::wordpress::db_config_write(&owner, &site, &web_root, &db_name, &db_user, &db_password, url.as_deref()).await?
        }
        Op::WpCliInstall => crate::wordpress::cli_install(&log).await?,
        Op::WpCliStatus => crate::wordpress::cli_status().await?,
        Op::WpDetect { sites } => crate::wordpress::detect(&sites).await?,
        Op::WpInfo { site, check_updates } => crate::wordpress::info(&site, check_updates).await?,
        Op::WpRun { site, action } => crate::wordpress::run(&site, &action, &log).await?,
        Op::WpLogin { site, user_id } => crate::wordpress::login(&site, user_id).await?,
        Op::SiteFixPermissions { owner, site } => crate::wordpress::fix_permissions(&owner, &site).await?,
        Op::AppControl { name, action, port } => crate::apprun::control(&name, action, port).await?,
        Op::AppStatus { name, port, health_path } => crate::apprun::status(&name, port, health_path.as_deref()).await?,
        Op::AppBuild { site } => crate::apprun::build(&site, &log).await?,
        Op::AppRuntimeInstall { runtime, version } => crate::apprun::runtime_install(runtime, &version, &log).await?,
        Op::AppRuntimes => crate::apprun::runtimes().await?,
        Op::AppPorts { apps, enforce } => crate::apprun::ports(&apps, enforce).await?,
        // phase 12 F5 malware scanner / F12 mail operations
        Op::MalwareStatus => crate::malware::status().await?,
        Op::MalwareInstall => crate::malware::install(&log).await?,
        Op::MalwareScan { sites, maildir, heuristics } => crate::malware::scan(&sites, maildir, heuristics, &log).await?,
        Op::MalwareQuarantine { owner, site, path, id } => crate::malware::quarantine(&owner, &site, &path, &id)?,
        Op::MalwareRestore { owner, site, id } => crate::malware::restore(&owner, &site, &id)?,
        Op::MalwareDelete { owner, site, path, id } => crate::malware::delete(&owner, &site, path.as_deref(), id.as_deref())?,
        Op::MailQueueList => crate::mailops::queue_list().await?,
        Op::MailQueueHeaders { id } => crate::mailops::queue_headers(&id).await?,
        Op::MailQueueFlush => crate::mailops::queue_flush().await?,
        Op::MailQueueDelete { select } => crate::mailops::queue_delete(&select).await?,
        Op::RspamdHistory { limit } => crate::mailops::spam_history(limit).await?,
        Op::RspamdStat => crate::mailops::spam_stat().await?,
        Op::RspamdLearn { spam, message } => crate::mailops::spam_learn(spam, &message).await?,
        Op::MailHostInfo => crate::mailops::host_info().await?,
        Op::MailImport { mailbox, source } => crate::mailops::import(&mailbox, &source, &log).await?,
        Op::BotWebService { service, restart } => crate::botops::web_service(&service, restart).await?,
        Op::BotIpBlock { target, block } => crate::botops::ip_block(&target, block).await?,
    };
    Ok(Data(v))
}

/// services::status answered for units: give each row its logical name back (the unit stays in `unit`).
fn relabel_services(v: &mut Value, logical: &[String]) {
    let Some(rows) = v.as_array_mut() else { return };
    for (row, name) in rows.iter_mut().zip(logical) {
        if row["name"].as_str() != Some(name.as_str()) {
            row["unit"] = row["name"].clone();
            row["name"] = json!(name);
            row["controllable"] = json!(cockpit_proto::controllable_service(name));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_rows_keep_logical_names() {
        // Debian: units are the logical names, nothing changes
        let mut v = json!([{ "name": "ufw", "active": "active", "enabled": true, "controllable": true }]);
        let before = v.clone();
        relabel_services(&mut v, &["ufw".to_string()]);
        assert_eq!(v, before);
        // RHEL-style answer for units
        let mut v = json!([{ "name": "firewalld", "active": "active", "enabled": true, "controllable": false }, { "name": "crond", "active": "inactive", "enabled": false, "controllable": false }]);
        relabel_services(&mut v, &["firewall".to_string(), "cron".to_string()]);
        assert_eq!(v[0]["name"], "firewall");
        assert_eq!(v[0]["unit"], "firewalld");
        assert_eq!(v[0]["controllable"], true);
        assert_eq!(v[1]["name"], "cron");
        assert_eq!(v[1]["unit"], "crond");
        // the generic Debian host of the tests maps the old name to itself
        assert_eq!(crate::sys::unit("ufw"), "ufw");
        assert_eq!(crate::sys::unit("firewall"), "ufw");
        assert_eq!(crate::sys::unit("php8.3-fpm"), "php8.3-fpm");
        assert_eq!(crate::sys::unit("something-else"), "something-else");
        assert_eq!(crate::sys::logical("ufw.service"), "firewall");
    }
}
