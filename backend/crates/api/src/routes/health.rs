//! Phase 12 F1: the health center (what is not right on this server, with a way to fix it), security updates
//! (unattended-upgrades with the critical packages held back), and reboots (automatic at the owner's hour).
use crate::auth::{self, CurrentUser};
use crate::error::{AppError, AppResult, Check};
use crate::state::AppState;
use axum::extract::State;
use axum::routing::{get, post};
use axum::{Json, Router};
use cockpit_proto::maintenance::{self as m, HealthCheck, Level};
use cockpit_proto::Op;
use serde::Deserialize;
use serde_json::{json, Value};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/health", get(health))
        .route("/api/health/updates", get(updates_get).put(updates_put))
        .route("/api/health/updates/run", post(updates_run))
        .route("/api/health/reboot", get(reboot_get).put(reboot_put).post(reboot_now).delete(reboot_cancel))
}

pub fn default_blacklist() -> Vec<String> {
    m::CRITICAL_BLACKLIST.iter().map(|s| s.to_string()).collect()
}

/// The blacklist the panel applies: the owner's saved list, else the default.
pub async fn blacklist(state: &AppState) -> Vec<String> {
    crate::db::setting(state, "unattended_blacklist")
        .await
        .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
        .filter(|v| m::blacklist(v).is_ok())
        .unwrap_or_else(default_blacklist)
}

pub async fn probe(state: &AppState) -> AppResult<Value> {
    state.agent.call("health", Op::HealthProbe { blacklist: blacklist(state).await }).await
}

/// Everything the checks look at, gathered first so `build_checks` stays a pure function.
#[derive(Debug, Default, Clone)]
pub struct Inputs {
    pub now: i64,
    pub telegram: bool,
    pub destinations: i64,
    pub last_upload_ok: Option<i64>,
    pub full_enabled: bool,
    pub last_full_ok: Option<i64>,
    pub le_email: bool,
    pub panel_domain: String,
    pub panel_basic_auth: bool,
    pub admins_without_2fa: Vec<String>,
    /// (name, expires_at, status)
    pub certs: Vec<(String, Option<i64>, String)>,
    pub services_down: Vec<String>,
    pub disk_pct: Option<f64>,
    pub fail2ban: bool,
    pub ufw: Option<bool>,
    pub security_pending: Vec<String>,
    pub held: Vec<String>,
    pub unattended_installed: bool,
    pub unattended_enabled: bool,
    pub reboot_required: bool,
    pub reboot_packages: Vec<String>,
    pub password_file: bool,
    pub disabled_sites: Vec<String>,
    /// (php version, number of sites)
    pub php_in_use: Vec<(String, i64)>,
    pub redis_old_running: bool,
}

fn chk(id: &str, group: &str, level: Level, title: &str, detail: impl Into<String>, fix: Option<Value>) -> HealthCheck {
    HealthCheck { id: id.into(), group: group.into(), level, title: title.into(), detail: detail.into(), fix }
}

fn href(h: &str) -> Option<Value> {
    Some(json!({ "href": h }))
}

fn action(a: &str) -> Option<Value> {
    Some(json!({ "action": a }))
}

fn ago(now: i64, t: i64) -> String {
    let h = (now - t).max(0) / 3600;
    if h < 48 {
        format!("{h} jam lalu")
    } else {
        format!("{} hari lalu", h / 24)
    }
}

fn list(v: &[String], max: usize) -> String {
    let mut s = v.iter().take(max).cloned().collect::<Vec<_>>().join(", ");
    if v.len() > max {
        s.push_str(&format!(" (+{})", v.len() - max));
    }
    s
}

pub fn build_checks(i: &Inputs) -> Vec<HealthCheck> {
    use Level::*;
    let mut c = Vec::new();
    // setup
    c.push(if i.telegram {
        chk("telegram", "setup", Ok, "Notifikasi Telegram aktif", "", None)
    } else {
        chk("telegram", "setup", Warn, "Telegram belum diatur", "Peringatan (layanan mati, backup gagal, reboot) tidak terkirim ke mana pun.", href("/admin/notifications"))
    });
    c.push(match (i.destinations, i.last_upload_ok) {
        (0, _) => chk("offsite_backup", "reliability", Warn, "Backup off-site belum ada", "Backup lengkap hanya tersimpan di disk server ini.", href("/backups/full")),
        (_, Some(t)) if i.now - t < 48 * 3600 => chk("offsite_backup", "reliability", Ok, "Backup off-site berjalan", format!("Upload terakhir {}", ago(i.now, t)), None),
        (_, Some(t)) => chk("offsite_backup", "reliability", Warn, "Upload off-site tertinggal", format!("Upload sukses terakhir {}.", ago(i.now, t)), href("/backups/full")),
        (_, None) => chk("offsite_backup", "reliability", Warn, "Belum ada upload off-site yang sukses", "Tujuan sudah diatur tetapi belum pernah berhasil.", href("/backups/full")),
    });
    c.push(match (i.full_enabled, i.last_full_ok) {
        (false, _) => chk("full_backup_recent", "reliability", Warn, "Backup lengkap nonaktif", "Jadwal backup lengkap dimatikan.", href("/backups/full")),
        (true, Some(t)) if i.now - t < 36 * 3600 => chk("full_backup_recent", "reliability", Ok, "Backup lengkap terbaru", format!("Selesai {}", ago(i.now, t)), None),
        (true, Some(t)) => chk("full_backup_recent", "reliability", Error, "Backup lengkap terlewat", format!("Set sukses terakhir {}.", ago(i.now, t)), href("/backups/full")),
        (true, None) => chk("full_backup_recent", "reliability", Error, "Belum ada backup lengkap yang sukses", "", href("/backups/full")),
    });
    c.push(if i.le_email {
        chk("le_email", "setup", Ok, "Email Let's Encrypt terisi", "", None)
    } else {
        chk("le_email", "setup", Warn, "Email Let's Encrypt kosong", "Let's Encrypt tidak bisa mengirim peringatan sertifikat ke Anda.", href("/admin/settings"))
    });
    c.push(match (i.panel_domain.is_empty(), i.panel_basic_auth) {
        (true, _) => chk("panel_domain", "security", Warn, "Panel hanya lewat IP", "Pasang domain panel dengan Let's Encrypt (dan basic auth) agar tidak memakai sertifikat self-signed.", href("/admin/settings")),
        (false, true) => chk("panel_domain", "security", Ok, "Domain panel aktif", i.panel_domain.clone(), None),
        (false, false) => chk("panel_domain", "security", Warn, "Domain panel tanpa basic auth", i.panel_domain.clone(), href("/admin/settings")),
    });
    c.push(if i.admins_without_2fa.is_empty() {
        chk("admin_2fa", "security", Ok, "Admin memakai 2FA", "", None)
    } else {
        chk("admin_2fa", "security", Warn, "Admin tanpa 2FA", format!("Disarankan (opsional): {}", list(&i.admins_without_2fa, 5)), href("/account"))
    });
    let expired: Vec<String> = i.certs.iter().filter(|(_, e, s)| s == "expired" || e.is_some_and(|e| e < i.now)).map(|(n, _, _)| n.clone()).collect();
    let soon: Vec<String> = i.certs.iter().filter(|(_, e, s)| s != "expired" && e.is_some_and(|e| e >= i.now && e - i.now < 14 * 86400)).map(|(n, _, _)| n.clone()).collect();
    c.push(if !expired.is_empty() {
        chk("cert_expiry", "reliability", Error, "Sertifikat kedaluwarsa", list(&expired, 5), href("/ssl"))
    } else if !soon.is_empty() {
        chk("cert_expiry", "reliability", Warn, "Sertifikat habis < 14 hari", list(&soon, 5), href("/ssl"))
    } else {
        chk("cert_expiry", "reliability", Ok, "Sertifikat aman", format!("{} sertifikat", i.certs.len()), None)
    });
    c.push(if i.services_down.is_empty() {
        chk("services", "reliability", Ok, "Semua layanan berjalan", "", None)
    } else {
        chk("services", "reliability", Error, "Layanan mati", list(&i.services_down, 8), href("/services"))
    });
    c.push(match i.disk_pct {
        Some(p) if p > 95.0 => chk("disk", "reliability", Error, "Disk hampir penuh", format!("{p:.0}% terpakai"), href("/maintenance/cleanup")),
        Some(p) if p > 85.0 => chk("disk", "reliability", Warn, "Disk mulai penuh", format!("{p:.0}% terpakai"), href("/maintenance/cleanup")),
        Some(p) => chk("disk", "reliability", Ok, "Ruang disk cukup", format!("{p:.0}% terpakai"), None),
        None => chk("disk", "reliability", Ok, "Ruang disk", "Belum ada data", None),
    });
    c.push(if i.fail2ban {
        chk("fail2ban", "security", Ok, "Fail2ban terpasang", "", None)
    } else {
        chk("fail2ban", "security", Warn, "Fail2ban belum terpasang", "Percobaan login berulang (SSH, mail, panel) tidak diblokir otomatis.", href("/security/fail2ban"))
    });
    c.push(match i.ufw {
        Some(true) => chk("ufw", "security", Ok, "Firewall aktif", "", None),
        Some(false) => chk("ufw", "security", Error, "Firewall (ufw) tidak aktif", "Semua port terbuka ke internet.", href("/firewall")),
        None => chk("ufw", "security", Warn, "Firewall (ufw) tidak terpasang", "", href("/firewall")),
    });
    c.push(if !i.security_pending.is_empty() {
        let mut d = format!("{} paket: {}", i.security_pending.len(), list(&i.security_pending, 6));
        if !i.held.is_empty() {
            d.push_str(&format!(". Ditahan (update manual): {}", list(&i.held, 6)));
        }
        chk("security_updates", "updates", Warn, "Update keamanan tertunda", d, action("updates_run"))
    } else if !i.held.is_empty() {
        chk("security_updates", "updates", Warn, "Paket kritis menunggu update manual", list(&i.held, 8), href("/services"))
    } else {
        chk("security_updates", "updates", Ok, "Tidak ada update keamanan tertunda", "", None)
    });
    c.push(match (i.unattended_installed, i.unattended_enabled) {
        (true, true) => chk("unattended", "updates", Ok, "Update keamanan otomatis aktif", "Paket kritis dikecualikan.", None),
        (true, false) => chk("unattended", "updates", Warn, "Update keamanan otomatis mati", "", href("/health#updates")),
        (false, _) => chk("unattended", "updates", Warn, "unattended-upgrades tidak terpasang", "", href("/health#updates")),
    });
    c.push(if i.reboot_required {
        chk("reboot_required", "updates", Warn, "Server perlu reboot", if i.reboot_packages.is_empty() { String::new() } else { format!("Karena: {}", list(&i.reboot_packages, 6)) }, action("reboot"))
    } else {
        chk("reboot_required", "updates", Ok, "Tidak perlu reboot", "", None)
    });
    if i.password_file {
        c.push(chk("password_file", "security", Warn, "File password admin lama masih ada", format!("Hapus {} (isinya tidak berlaku lagi).", m::ADMIN_PASSWORD_FILE), None));
    }
    if !i.disabled_sites.is_empty() {
        c.push(chk("disabled_sites", "setup", Warn, "Situs nonaktif masih menyimpan file", list(&i.disabled_sites, 5), href("/websites")));
    }
    let mut eol = Vec::new();
    let mut eol_soon = Vec::new();
    for (v, n) in &i.php_in_use {
        if let Some(end) = m::php_eol_unix(v) {
            if end < i.now {
                eol.push(format!("PHP {v} ({n} situs)"));
            } else if end - i.now < 60 * 86400 {
                eol_soon.push(format!("PHP {v} ({n} situs)"));
            }
        }
    }
    c.push(if !eol.is_empty() {
        chk("php_eol", "security", Error, "Versi PHP tanpa dukungan keamanan", list(&eol, 5), href("/websites"))
    } else if !eol_soon.is_empty() {
        chk("php_eol", "security", Warn, "Dukungan PHP segera berakhir", list(&eol_soon, 5), href("/websites"))
    } else {
        chk("php_eol", "security", Ok, "Versi PHP masih didukung", "", None)
    });
    if i.redis_old_running {
        c.push(chk("redis_legacy", "updates", Warn, "Redis masih biner sisa aaPanel", "Pindahkan ke redis-server 7.4 dari packages.redis.io (jendela 01:00–02:00 WIB).", action("redis_migrate")));
    }
    c
}

async fn gather(state: &AppState) -> AppResult<(Inputs, Value)> {
    let now = crate::util::now();
    let p = probe(state).await?;
    let db = &state.db;
    let destinations: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM backup_destinations WHERE enabled = 1").fetch_one(db).await.unwrap_or(0);
    let last_upload_ok: Option<i64> =
        sqlx::query_scalar("SELECT MAX(COALESCE(finished_at, started_at)) FROM backup_full_sets WHERE uploaded LIKE '%\"ok\":true%'").fetch_one(db).await.unwrap_or(None);
    let last_full_ok: Option<i64> = sqlx::query_scalar("SELECT MAX(finished_at) FROM backup_full_sets WHERE status IN ('ok', 'partial')").fetch_one(db).await.unwrap_or(None);
    let full_enabled = crate::routes::backup_full::load_config(state).await.0.enabled;
    let admins: Vec<(i64, String, Option<String>)> = sqlx::query_as("SELECT id, username, totp_secret FROM users WHERE role = 'admin' AND active = 1").fetch_all(db).await.unwrap_or_default();
    let mut admins_without_2fa = Vec::new();
    for (id, name, totp) in admins {
        let passkeys: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM passkeys WHERE user_id = ?").bind(id).fetch_one(db).await.unwrap_or(0);
        if totp.as_deref().unwrap_or("").is_empty() && passkeys == 0 {
            admins_without_2fa.push(name);
        }
    }
    let certs: Vec<(String, Option<i64>, String)> = sqlx::query_as("SELECT name, expires_at, status FROM certificates").fetch_all(db).await.unwrap_or_default();
    let disk_pct: Option<f64> = sqlx::query_scalar("SELECT disk_pct FROM metrics_host ORDER BY t DESC LIMIT 1").fetch_optional(db).await.unwrap_or(None);
    let disabled_sites: Vec<String> = sqlx::query_scalar("SELECT name FROM websites WHERE enabled = 0 ORDER BY name").fetch_all(db).await.unwrap_or_default();
    let php_in_use: Vec<(String, i64)> =
        sqlx::query_as("SELECT php_version, COUNT(*) FROM websites WHERE php_version IS NOT NULL AND php_version <> '' GROUP BY php_version").fetch_all(db).await.unwrap_or_default();
    // services: watched ones that exist on this server and are enabled but not running
    let mut names: Vec<String> = ["nginx", "mariadb", "docker", "postfix", "dovecot", "rspamd", "pure-ftpd", "redis-server", "cockpit-webmail", "fail2ban", "cron"].iter().map(|s| s.to_string()).collect();
    if let Ok(v) = state.agent.call("health", Op::PhpVersions).await {
        for ver in v["installed"].as_array().cloned().unwrap_or_default() {
            if let Some(ver) = ver.as_str() {
                names.push(format!("php{ver}-fpm"));
            }
        }
    }
    let mut services_down = Vec::new();
    if let Ok(v) = state.agent.call("health", Op::ServiceStatus { services: names }).await {
        for s in v.as_array().cloned().unwrap_or_default() {
            let active = s["active"].as_str().unwrap_or("");
            if active == "failed" || (active == "inactive" && s["enabled"].as_bool() == Some(true)) {
                services_down.push(s["name"].as_str().unwrap_or("?").to_string());
            }
        }
    }
    let pending: Vec<m::Upgradable> = serde_json::from_value(p["pending"].clone()).unwrap_or_default();
    let i = Inputs {
        now,
        telegram: crate::notify::configured(state).await,
        destinations,
        last_upload_ok,
        full_enabled,
        last_full_ok,
        le_email: !crate::routes::admin::get_setting(state, "letsencrypt_email").await.is_empty(),
        panel_domain: crate::db::setting(state, "panel_domain").await.unwrap_or_default(),
        panel_basic_auth: !crate::db::setting(state, "panel_domain_basic_user").await.unwrap_or_default().is_empty(),
        admins_without_2fa,
        certs,
        services_down,
        disk_pct,
        fail2ban: p["fail2ban_installed"].as_bool().unwrap_or(false),
        ufw: p["ufw_active"].as_bool(),
        security_pending: pending.iter().filter(|u| u.security && !u.held).map(|u| u.package.clone()).collect(),
        held: pending.iter().filter(|u| u.held).map(|u| u.package.clone()).collect(),
        unattended_installed: p["unattended"]["installed"].as_bool().unwrap_or(false),
        unattended_enabled: p["unattended"]["enabled"].as_bool().unwrap_or(false),
        reboot_required: p["reboot_required"].as_bool().unwrap_or(false),
        reboot_packages: serde_json::from_value(p["reboot_packages"].clone()).unwrap_or_default(),
        password_file: p["password_file"].as_bool().unwrap_or(false),
        disabled_sites,
        php_in_use,
        redis_old_running: p["redis_old_running"].as_bool().unwrap_or(false),
    };
    Ok((i, p))
}

/// The full report (also used by the health watch and, later, the Telegram bot).
pub async fn report(state: &AppState) -> AppResult<Value> {
    let (i, p) = gather(state).await?;
    let checks = build_checks(&i);
    Ok(json!({
        "score": m::score(&checks),
        "level": m::worst(&checks),
        "generated_at": i.now,
        "server": {
            "uptime_s": p["uptime_s"],
            "boot_id": p["boot_id"],
            "reboot_required": i.reboot_required,
            "reboot_packages": i.reboot_packages,
        },
        "checks": checks,
    }))
}

async fn health(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require_admin()?;
    Ok(Json(report(&state).await?))
}

// ------------------------------------------------------------------ updates

async fn reboot_info(state: &AppState, p: &Value) -> Value {
    let pending: Option<Value> = crate::db::setting(state, "reboot_pending").await.and_then(|s| serde_json::from_str(&s).ok());
    json!({
        "required": p["reboot_required"],
        "packages": p["reboot_packages"],
        "auto_enabled": crate::db::setting(state, "reboot_auto").await.as_deref() != Some("0"),
        "time": crate::db::setting(state, "reboot_time").await.filter(|t| m::hhmm(t).is_some()).unwrap_or_else(|| "03:00".into()),
        "scheduled_at": pending.as_ref().and_then(|v| v["at"].as_i64()),
        "last": crate::db::setting(state, "reboot_last").await.and_then(|s| serde_json::from_str::<Value>(&s).ok()),
    })
}

async fn updates_view(state: &AppState) -> AppResult<Value> {
    let p = probe(state).await?;
    let mut un = p["unattended"].clone();
    un["default_blacklist"] = json!(default_blacklist());
    Ok(json!({
        "unattended": un,
        "pending": p["pending"],
        "reboot": reboot_info(state, &p).await,
        "apt_busy": p["apt_busy"],
    }))
}

async fn updates_get(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require_admin()?;
    Ok(Json(updates_view(&state).await?))
}

#[derive(Deserialize)]
struct UpdatesBody {
    enabled: bool,
    blacklist: Vec<String>,
}

async fn updates_put(State(state): State<AppState>, user: CurrentUser, Json(b): Json<UpdatesBody>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let list: Vec<String> = b.blacklist.iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    m::blacklist(&list).bad()?;
    state.agent.call(&user.username, Op::UnattendedConfig { enabled: b.enabled, blacklist: list.clone() }).await?;
    crate::db::set_setting(&state, "unattended_blacklist", &serde_json::to_string(&list).unwrap_or_default()).await?;
    auth::audit(&state, Some(&user), "health.unattended", if b.enabled { "on" } else { "off" }, &list.join(" "), "").await;
    Ok(Json(updates_view(&state).await?))
}

pub async fn log_maintenance(state: &AppState, kind: &str, status: &str, detail: &str, freed: Option<i64>) {
    let _ = sqlx::query("INSERT INTO maintenance_log (kind, status, detail, freed_bytes, created_at) VALUES (?, ?, ?, ?, ?)")
        .bind(kind)
        .bind(status)
        .bind(detail)
        .bind(freed)
        .bind(crate::util::now())
        .execute(&state.db)
        .await;
}

async fn updates_run(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require_admin()?;
    user.refuse_token()?;
    let job = state.jobs.start("system.security_updates", user.id);
    let id = job.id.clone();
    let actor = user.username.clone();
    auth::audit(&state, Some(&user), "health.security_updates", "", "", "").await;
    tokio::spawn(async move {
        let r = state.agent.call_logged(&actor, Op::SecurityUpdatesRun, Some(job.sink())).await;
        log_maintenance(&state, "security_updates", if r.is_ok() { "ok" } else { "error" }, &r.as_ref().err().map(|e| e.to_string()).unwrap_or_default(), None).await;
        job.finish(r);
    });
    Ok(Json(json!({ "job_id": id })))
}

// ------------------------------------------------------------------ reboot

async fn reboot_get(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let p = probe(&state).await?;
    Ok(Json(reboot_info(&state, &p).await))
}

#[derive(Deserialize)]
struct RebootSettings {
    auto_enabled: bool,
    time: String,
}

async fn reboot_put(State(state): State<AppState>, user: CurrentUser, Json(b): Json<RebootSettings>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    if m::hhmm(&b.time).is_none() {
        return Err(AppError::bad("Time: HH:MM (WIB)."));
    }
    crate::db::set_setting(&state, "reboot_auto", if b.auto_enabled { "1" } else { "0" }).await?;
    crate::db::set_setting(&state, "reboot_time", b.time.trim()).await?;
    auth::audit(&state, Some(&user), "health.reboot_settings", if b.auto_enabled { "auto" } else { "manual" }, &b.time, "").await;
    let p = probe(&state).await?;
    Ok(Json(reboot_info(&state, &p).await))
}

#[derive(Deserialize)]
struct RebootNow {
    confirm: String,
    delay_minutes: Option<u32>,
}

/// Schedule a reboot through the agent and remember it so the next start reports how it went.
pub async fn schedule_reboot(state: &AppState, actor: &str, delay_secs: u32) -> AppResult<i64> {
    let p = probe(state).await?;
    state.agent.call(actor, Op::RebootSchedule { delay_secs }).await?;
    let at = crate::util::now() + delay_secs as i64;
    crate::db::set_setting(state, "reboot_pending", &json!({ "at": at, "boot_id": p["boot_id"], "by": actor }).to_string()).await?;
    Ok(at)
}

async fn reboot_now(State(state): State<AppState>, user: CurrentUser, Json(b): Json<RebootNow>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    user.refuse_token()?;
    if b.confirm != "reboot" {
        return Err(AppError::bad("Type \"reboot\" to confirm."));
    }
    let minutes = b.delay_minutes.unwrap_or(5);
    if !(1..=60).contains(&minutes) {
        return Err(AppError::bad("Delay: 1-60 minutes."));
    }
    let at = schedule_reboot(&state, &user.username, minutes * 60).await?;
    auth::audit(&state, Some(&user), "health.reboot", &format!("in {minutes} min"), "", "").await;
    crate::notify::send(&state, "reboot_scheduled", &format!("Server reboot dalam {minutes} menit"), &format!("Dijadwalkan oleh {}.", user.username)).await;
    Ok(Json(json!({ "scheduled_at": at })))
}

async fn reboot_cancel(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require_admin()?;
    user.refuse_token()?;
    let r = state.agent.call(&user.username, Op::RebootCancel).await?;
    sqlx::query("DELETE FROM settings WHERE key = 'reboot_pending'").execute(&state.db).await?;
    auth::audit(&state, Some(&user), "health.reboot_cancel", "", "", "").await;
    Ok(Json(r))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn healthy() -> Inputs {
        let now = 1_796_515_200;
        Inputs {
            now,
            telegram: true,
            destinations: 1,
            last_upload_ok: Some(now - 3600),
            full_enabled: true,
            last_full_ok: Some(now - 3600),
            le_email: true,
            panel_domain: "panel.example.com".into(),
            panel_basic_auth: true,
            certs: vec![("a".into(), Some(now + 60 * 86400), "valid".into())],
            disk_pct: Some(40.0),
            fail2ban: true,
            ufw: Some(true),
            unattended_installed: true,
            unattended_enabled: true,
            php_in_use: vec![("8.3".into(), 4)],
            ..Default::default()
        }
    }

    #[test]
    fn healthy_server_scores_100() {
        let c = build_checks(&healthy());
        assert!(c.iter().all(|x| x.level == Level::Ok), "{c:?}");
        assert_eq!(m::score(&c), 100);
    }

    #[test]
    fn production_like_server() {
        // the state the panel's server was in when the feature was written
        let mut i = healthy();
        i.telegram = false;
        i.destinations = 0;
        i.last_upload_ok = None;
        i.panel_domain.clear();
        i.panel_basic_auth = false;
        i.admins_without_2fa = vec!["andi".into()];
        i.reboot_required = true;
        i.reboot_packages = vec!["libc6".into(), "libssl3".into()];
        i.password_file = true;
        i.disabled_sites = vec!["webmail-example-com".into()];
        i.redis_old_running = true;
        i.held = vec!["nginx".into()];
        let c = build_checks(&i);
        let level = |id: &str| c.iter().find(|x| x.id == id).map(|x| x.level);
        assert_eq!(level("telegram"), Some(Level::Warn));
        assert_eq!(level("offsite_backup"), Some(Level::Warn));
        assert_eq!(level("admin_2fa"), Some(Level::Warn));
        assert_eq!(level("reboot_required"), Some(Level::Warn));
        assert_eq!(level("security_updates"), Some(Level::Warn));
        assert_eq!(level("redis_legacy"), Some(Level::Warn));
        assert_eq!(c.iter().find(|x| x.id == "reboot_required").unwrap().fix, Some(json!({"action": "reboot"})));
        assert!(c.iter().find(|x| x.id == "reboot_required").unwrap().detail.contains("libc6"));
        assert_eq!(m::worst(&c), Level::Warn);
        assert!(m::score(&c) >= 40 && m::score(&c) < 70);
    }

    #[test]
    fn errors() {
        let mut i = healthy();
        i.last_full_ok = Some(i.now - 40 * 3600);
        i.services_down = vec!["nginx".into()];
        i.disk_pct = Some(97.0);
        i.ufw = Some(false);
        i.certs = vec![("old".into(), Some(i.now - 10), "valid".into()), ("soon".into(), Some(i.now + 86400), "valid".into())];
        i.php_in_use = vec![("7.4".into(), 2)];
        let c = build_checks(&i);
        for id in ["full_backup_recent", "services", "disk", "ufw", "cert_expiry", "php_eol"] {
            assert_eq!(c.iter().find(|x| x.id == id).map(|x| x.level), Some(Level::Error), "{id}");
        }
        assert!(c.iter().find(|x| x.id == "cert_expiry").unwrap().detail.contains("old"));
        assert_eq!(m::score(&c), 100 - 6 * 15);
    }
}
