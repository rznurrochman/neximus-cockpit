//! Telegram notifications and the monitors that raise them.
//!
//! Settings: `telegram_bot_token` (encrypted, nx1:), `telegram_chat_id`, `notify_settings` (JSON: events,
//! thresholds, quiet hours in WIB). Every attempt is written to `notification_log`. The same event + title goes
//! out at most once an hour, and never more than 20 messages in 10 minutes. Messages are short and in Indonesian.
use crate::state::AppState;
use chrono::Timelike;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::OnceLock;
use std::time::Duration;

pub const EVENTS: &[&str] = &[
    "cert_expiry", "cert_failed", "service_down", "disk_full", "memory_high", "backup_failed", "login_failed_burst", "login_new_ip",
    "container_down", "waf_attack", "fail2ban_ban", "panel_update", "migration", "container_resource",
    "backup_full_ok", "backup_full_failed", "backup_full_partial", "backup_verify_failed", "backup_missed", "backup_disk_low",
    "resource_transfer", "log_alert", "monitor_down", "monitor_up",
    // phase 12 F1/F14
    "health_degraded", "reboot_scheduled", "reboot_done", "disk_cleanup", "redis_migration",
    // phase 12 F11
    "image_update_available", "image_vulnerable",
    // phase 12 F9: another process holds an app site's port
    "app_port_conflict",
    // phase 12 F4
    "login_new_device", "passkey_added",
    // phase 12 F5/F12
    "malware_found", "mail_blacklisted",
];

/// Events that still go out during quiet hours.
const URGENT: &[&str] = &["service_down", "disk_full", "migration", "monitor_down", "monitor_up", "reboot_scheduled", "reboot_done", "redis_migration"];

const DEDUPE_SECS: i64 = 3600;
const BURST_MAX: usize = 20;
const BURST_WINDOW: i64 = 600;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Thresholds {
    pub disk_pct: f64,
    pub cert_days: i64,
    pub login_failures: i64,
    pub waf_blocks_per_10min: i64,
    pub mem_pct: f64,
    pub load_per_core: f64,
}

impl Default for Thresholds {
    fn default() -> Self {
        Thresholds { disk_pct: 90.0, cert_days: 14, login_failures: 10, waf_blocks_per_10min: 200, mem_pct: 95.0, load_per_core: 4.0 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default)]
pub struct Quiet {
    /// "HH:MM" Asia/Jakarta (WIB); empty = no quiet hours
    pub from: String,
    pub to: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct NotifySettings {
    pub events: HashMap<String, bool>,
    pub thresholds: Thresholds,
    pub quiet: Quiet,
}

impl Default for NotifySettings {
    fn default() -> Self {
        NotifySettings { events: EVENTS.iter().map(|e| (e.to_string(), true)).collect(), thresholds: Thresholds::default(), quiet: Quiet::default() }
    }
}

impl NotifySettings {
    pub fn enabled(&self, event: &str) -> bool {
        self.events.get(event).copied().unwrap_or(true)
    }

    /// Every known event with its toggle (unknown keys dropped).
    pub fn events_json(&self) -> Value {
        let mut m = serde_json::Map::new();
        for e in EVENTS {
            m.insert(e.to_string(), Value::Bool(self.enabled(e)));
        }
        Value::Object(m)
    }
}

pub async fn load_settings(state: &AppState) -> NotifySettings {
    crate::db::setting(state, "notify_settings").await.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

/// Escape for Telegram's HTML parse mode.
pub fn html(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

fn minutes_of(hhmm: &str) -> Option<u32> {
    let (h, m) = hhmm.trim().split_once(':')?;
    let (h, m): (u32, u32) = (h.parse().ok()?, m.parse().ok()?);
    (h < 24 && m < 60).then_some(h * 60 + m)
}

/// Is `minute_of_day` (WIB) inside the quiet window? Windows may cross midnight.
pub fn in_quiet(q: &Quiet, minute_of_day: u32) -> bool {
    let (Some(a), Some(b)) = (minutes_of(&q.from), minutes_of(&q.to)) else { return false };
    if a == b {
        return false;
    }
    if a < b {
        (a..b).contains(&minute_of_day)
    } else {
        minute_of_day >= a || minute_of_day < b
    }
}

fn wib_minute_now() -> u32 {
    let t = chrono::Utc::now() + chrono::Duration::hours(7);
    t.hour() * 60 + t.minute()
}

/// Dedupe (same key once per window) and a global burst cap.
#[derive(Default)]
pub struct Gate {
    last: HashMap<String, i64>,
    recent: VecDeque<i64>,
}

impl Gate {
    pub fn allow(&mut self, key: &str, now: i64) -> bool {
        if self.last.get(key).is_some_and(|t| now - t < DEDUPE_SECS) {
            return false;
        }
        while self.recent.front().is_some_and(|t| now - t >= BURST_WINDOW) {
            self.recent.pop_front();
        }
        if self.recent.len() >= BURST_MAX {
            return false;
        }
        self.recent.push_back(now);
        self.last.insert(key.to_string(), now);
        if self.last.len() > 5000 {
            self.last.retain(|_, t| now - *t < DEDUPE_SECS);
        }
        true
    }
}

fn gate() -> &'static Mutex<Gate> {
    static G: OnceLock<Mutex<Gate>> = OnceLock::new();
    G.get_or_init(|| Mutex::new(Gate::default()))
}

fn short_host() -> String {
    let h = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    h.trim().split('.').next().unwrap_or("server").to_string()
}

fn emoji(event: &str) -> &'static str {
    match event {
        "service_down" | "disk_full" | "cert_failed" | "backup_failed" | "container_down" | "backup_full_failed" | "backup_verify_failed" | "backup_missed" => "🔴",
        "memory_high" | "cert_expiry" | "login_failed_burst" | "waf_attack" | "container_resource" | "backup_full_partial" | "backup_disk_low" | "log_alert" => "🟠",
        "login_new_ip" | "fail2ban_ban" | "login_new_device" | "passkey_added" => "🔐",
        "migration" | "panel_update" | "resource_transfer" => "🛠",
        "recovered" => "🟢",
        _ => "ℹ️",
    }
}

/// The text sent to Telegram (HTML).
pub fn format_message(event: &str, title: &str, body: &str) -> String {
    let icon = if title.contains("kembali") || title.contains("pulih") { emoji("recovered") } else { emoji(event) };
    let mut t = format!("{icon} <b>[{}] {}</b>", html(&short_host()), html(title));
    if !body.trim().is_empty() {
        t.push('\n');
        t.push_str(&html(body.trim()));
    }
    t.chars().take(4000).collect()
}

fn http() -> &'static reqwest::Client {
    static C: OnceLock<reqwest::Client> = OnceLock::new();
    C.get_or_init(|| reqwest::Client::builder().timeout(Duration::from_secs(15)).user_agent("neximus-cockpit").build().expect("http client"))
}

/// One sendMessage call.
pub async fn telegram_send(token: &str, chat: &str, text: &str) -> Result<(), String> {
    let url = format!("https://api.telegram.org/bot{token}/sendMessage");
    let body = serde_json::json!({"chat_id": chat, "text": text, "parse_mode": "HTML", "disable_web_page_preview": true});
    let res = http().post(url).json(&body).send().await.map_err(|e| format!("Telegram is not reachable: {}", e.without_url()))?;
    let status = res.status();
    let v: Value = res.json().await.unwrap_or(Value::Null);
    if !status.is_success() || v["ok"] != Value::Bool(true) {
        return Err(format!("Telegram: {}", v["description"].as_str().unwrap_or(status.as_str())));
    }
    Ok(())
}

async fn log_row(state: &AppState, event: &str, title: &str, body: &str, status: &str, error: Option<&str>) {
    let _ = sqlx::query("INSERT INTO notification_log (event, title, body, status, error, created_at) VALUES (?, ?, ?, ?, ?, ?)")
        .bind(event)
        .bind(title)
        .bind(body)
        .bind(status)
        .bind(error)
        .bind(crate::util::now())
        .execute(&state.db)
        .await;
}

/// The bot token, when one is saved.
pub async fn bot_token(state: &AppState) -> Option<String> {
    let enc = crate::db::setting(state, "telegram_bot_token").await.filter(|s| !s.is_empty())?;
    state.vault.decrypt(&enc).ok()
}

/// Chats linked to the bot (F3) by the given user, or by every active admin when `user_id` is None.
pub async fn linked_chats(state: &AppState, user_id: Option<i64>) -> Vec<String> {
    let rows: Vec<(i64,)> = match user_id {
        Some(id) => sqlx::query_as("SELECT l.chat_id FROM telegram_links l JOIN users u ON u.id = l.user_id WHERE l.user_id = ? AND u.active = 1").bind(id).fetch_all(&state.db).await,
        None => sqlx::query_as("SELECT l.chat_id FROM telegram_links l JOIN users u ON u.id = l.user_id WHERE u.role = 'admin' AND u.active = 1").fetch_all(&state.db).await,
    }
    .unwrap_or_default();
    rows.into_iter().map(|r| r.0.to_string()).collect()
}

/// Admin recipients: the legacy chat id (if set) and every admin's linked chat, without duplicates.
pub async fn admin_recipients(state: &AppState) -> Option<(String, Vec<String>)> {
    let token = bot_token(state).await?;
    let mut chats: Vec<String> = Vec::new();
    if let Some(c) = crate::db::setting(state, "telegram_chat_id").await.filter(|s| !s.is_empty()) {
        chats.push(c);
    }
    for c in linked_chats(state, None).await {
        if !chats.contains(&c) {
            chats.push(c);
        }
    }
    (!chats.is_empty()).then_some((token, chats))
}

/// Is there anyone to send admin notifications to?
pub async fn configured(state: &AppState) -> bool {
    admin_recipients(state).await.is_some()
}

async fn deliver(state: &AppState, event: &str, title: &str, body: &str, token: &str, chats: &[String], gate_key: &str) -> bool {
    let s = load_settings(state).await;
    if !s.enabled(event) {
        return false;
    }
    if !gate().lock().allow(gate_key, crate::util::now()) {
        return false;
    }
    if !URGENT.contains(&event) && in_quiet(&s.quiet, wib_minute_now()) {
        log_row(state, event, title, body, "muted", None).await;
        return false;
    }
    let text = format_message(event, title, body);
    let mut errors = Vec::new();
    for chat in chats {
        if let Err(e) = telegram_send(token, chat, &text).await {
            tracing::warn!("notification {event}: {e}");
            errors.push(e);
        }
    }
    if errors.len() == chats.len() {
        log_row(state, event, title, body, "error", errors.first().map(String::as_str)).await;
        false
    } else {
        log_row(state, event, title, body, "sent", errors.first().map(String::as_str)).await;
        true
    }
}

/// Report an event to the admins. Silent when Telegram is not configured or the event is switched off.
pub async fn send(state: &AppState, event: &str, title: &str, body: &str) {
    let Some((token, chats)) = admin_recipients(state).await else { return };
    deliver(state, event, title, body, &token, &chats, &format!("{event}|{title}")).await;
}

/// Report an event about a resource of `owner_id`: a tenant's own linked chats always (F3), the admins when `admins_too`.
/// Returns true when a message went out to someone.
pub async fn send_owner(state: &AppState, owner_id: i64, event: &str, title: &str, body: &str, admins_too: bool) -> bool {
    let role: Option<(String,)> = sqlx::query_as("SELECT role FROM users WHERE id = ?").bind(owner_id).fetch_optional(&state.db).await.unwrap_or(None);
    let mut sent = false;
    if role.is_some_and(|r| r.0 != "admin") {
        let chats = linked_chats(state, Some(owner_id)).await;
        if let (false, Some(token)) = (chats.is_empty(), bot_token(state).await) {
            sent |= deliver(state, event, title, body, &token, &chats, &format!("u{owner_id}|{event}|{title}")).await;
        }
    }
    if admins_too {
        if let Some((token, chats)) = admin_recipients(state).await {
            sent |= deliver(state, event, title, body, &token, &chats, &format!("{event}|{title}")).await;
        }
    }
    sent
}

/// Container resource alerts (docker monitor): CPU/RAM sustained, restart loops, OOM, and their recovery.
pub async fn container_resource(state: &AppState, title: &str, body: &str) {
    send(state, "container_resource", title, body).await;
}

// ---------------------------------------------------------------- monitors

pub fn spawn(state: AppState) {
    tokio::spawn(monitors(state.clone()));
    tokio::spawn(container_events(state));
}

#[derive(Default)]
struct Watch {
    services: HashMap<String, String>,
    mem_high_minutes: u32,
    load_high_minutes: u32,
    cert_day: String,
    last_cert_error_check: i64,
    last_backup_id: Option<i64>,
    reported_backups: HashSet<i64>,
    last_login_id: Option<i64>,
    waf_totals: VecDeque<(i64, i64)>,
    banned: Option<HashSet<String>>,
    tick: u64,
}

const WATCHED: &[&str] = &["nginx", "mariadb", "docker", "postfix", "dovecot", "rspamd", "pure-ftpd", "fail2ban"];

async fn monitors(state: AppState) {
    tokio::time::sleep(Duration::from_secs(45)).await;
    let mut w = Watch::default();
    let mut tick = tokio::time::interval(Duration::from_secs(60));
    loop {
        tick.tick().await;
        if !configured(&state).await {
            continue; // nothing to send to
        }
        let s = load_settings(&state).await;
        w.tick += 1;
        services(&state, &mut w).await;
        resources(&state, &s, &mut w).await;
        certificates(&state, &s, &mut w).await;
        backups(&state, &mut w).await;
        logins(&state, &s, &mut w).await;
        waf(&state, &s, &mut w).await;
        if w.tick % 5 == 1 {
            fail2ban(&state, &mut w).await;
        }
    }
}

async fn services(state: &AppState, w: &mut Watch) {
    let mut names: Vec<String> = WATCHED.iter().map(|s| s.to_string()).collect();
    if let Ok(v) = state.agent.call("monitor", cockpit_proto::Op::PhpVersions).await {
        for ver in v["installed"].as_array().cloned().unwrap_or_default() {
            if let Some(ver) = ver.as_str() {
                names.push(format!("php{ver}-fpm"));
            }
        }
    }
    let Ok(v) = state.agent.call("monitor", cockpit_proto::Op::ServiceStatus { services: names }).await else { return };
    for s in v.as_array().cloned().unwrap_or_default() {
        let (Some(name), Some(active)) = (s["name"].as_str(), s["active"].as_str()) else { continue };
        if active == "missing" {
            continue;
        }
        let prev = w.services.insert(name.to_string(), active.to_string());
        match (prev.as_deref(), active) {
            (Some("active"), "failed" | "inactive") => send(state, "service_down", &format!("{name} mati"), &format!("Status sekarang: {active}.")).await,
            (Some("failed" | "inactive"), "active") => send(state, "service_down", &format!("{name} kembali jalan"), "").await,
            _ => {}
        }
    }
}

async fn resources(state: &AppState, s: &NotifySettings, w: &mut Watch) {
    let st = state.stats.latest();
    if st.time == 0 {
        return;
    }
    for d in &st.disks {
        if d.pct >= s.thresholds.disk_pct {
            let free_gb = (d.total - d.used) / 1e9;
            send(state, "disk_full", &format!("Disk {} hampir penuh ({:.0}%)", d.mount, d.pct), &format!("Sisa {free_gb:.1} GB.")).await;
        }
    }
    if st.mem.pct >= s.thresholds.mem_pct {
        w.mem_high_minutes += 1;
        if w.mem_high_minutes == 5 {
            send(state, "memory_high", &format!("RAM tinggi ({:.0}%) selama 5 menit", st.mem.pct), &format!("Swap terpakai {:.0}%.", st.swap.pct)).await;
        }
    } else {
        w.mem_high_minutes = 0;
    }
    let cores = st.cpu.cores.len().max(1) as f64;
    if st.load[0] / cores >= s.thresholds.load_per_core {
        w.load_high_minutes += 1;
        if w.load_high_minutes == 5 {
            send(state, "memory_high", &format!("Beban CPU tinggi (load {:.1})", st.load[0]), &format!("{} core, selama 5 menit.", cores as u32)).await;
        }
    } else {
        w.load_high_minutes = 0;
    }
}

async fn certificates(state: &AppState, s: &NotifySettings, w: &mut Watch) {
    let now = crate::util::now();
    let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
    if w.cert_day != today && chrono::Utc::now().hour() >= 1 {
        w.cert_day = today;
        let rows: Vec<(String, String, i64)> = sqlx::query_as("SELECT name, domains, expires_at FROM certificates WHERE expires_at IS NOT NULL AND expires_at < ? ORDER BY expires_at")
            .bind(now + s.thresholds.cert_days * 86400)
            .fetch_all(&state.db)
            .await
            .unwrap_or_default();
        if !rows.is_empty() {
            let lines: Vec<String> = rows
                .iter()
                .map(|(n, d, e)| {
                    let days = (e - now) / 86400;
                    let when = if *e < now { "sudah kedaluwarsa".to_string() } else { format!("{days} hari lagi") };
                    format!("• {} ({}): {when}", crate::util::json_list(d).join(", "), n)
                })
                .collect();
            send(state, "cert_expiry", &format!("{} sertifikat SSL hampir/sudah habis", rows.len()), &lines.join("\n")).await;
        }
    }
    if w.last_cert_error_check == 0 {
        w.last_cert_error_check = now;
        return;
    }
    let failed: Vec<(String, Option<String>)> = sqlx::query_as("SELECT name, last_error FROM certificates WHERE status = 'error' AND updated_at > ?")
        .bind(w.last_cert_error_check)
        .fetch_all(&state.db)
        .await
        .unwrap_or_default();
    w.last_cert_error_check = now;
    for (name, err) in failed {
        let err: String = err.unwrap_or_default().chars().take(300).collect();
        send(state, "cert_failed", &format!("Sertifikat {name} gagal diterbitkan"), &err).await;
    }
}

async fn backups(state: &AppState, w: &mut Watch) {
    // a backup row turns into 'error' when its job fails (minutes after it was created): remember which errors
    // were already reported instead of tracking ids
    let rows: Vec<(i64, String, String, Option<String>)> =
        sqlx::query_as("SELECT id, kind, target_name, error FROM backups WHERE status = 'error' ORDER BY id DESC LIMIT 200").fetch_all(&state.db).await.unwrap_or_default();
    let first = w.last_backup_id.is_none();
    w.last_backup_id = Some(0);
    for (id, kind, target, err) in rows {
        if !w.reported_backups.insert(id) || first {
            continue;
        }
        let err: String = err.unwrap_or_default().chars().take(300).collect();
        send(state, "backup_failed", &format!("Backup {kind} {target} gagal (#{id})"), &err).await;
    }
}

async fn logins(state: &AppState, s: &NotifySettings, w: &mut Watch) {
    let now = crate::util::now();
    let failures: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_log WHERE action = 'auth.login_failed' AND created_at > ?").bind(now - 600).fetch_one(&state.db).await.unwrap_or(0);
    if failures >= s.thresholds.login_failures {
        let ips: Vec<(Option<String>, i64)> = sqlx::query_as(
            "SELECT ip, COUNT(*) c FROM audit_log WHERE action = 'auth.login_failed' AND created_at > ? GROUP BY ip ORDER BY c DESC LIMIT 5",
        )
        .bind(now - 600)
        .fetch_all(&state.db)
        .await
        .unwrap_or_default();
        let list: Vec<String> = ips.into_iter().map(|(ip, c)| format!("• {} ({c}×)", ip.unwrap_or_default())).collect();
        send(state, "login_failed_burst", &format!("{failures} login panel gagal dalam 10 menit"), &list.join("\n")).await;
    }
    let max: Option<i64> = sqlx::query_scalar("SELECT MAX(id) FROM audit_log").fetch_one(&state.db).await.unwrap_or(None);
    let Some(last) = w.last_login_id else {
        w.last_login_id = Some(max.unwrap_or(0));
        return;
    };
    let rows: Vec<(i64, Option<i64>, Option<String>, Option<String>)> =
        sqlx::query_as("SELECT id, user_id, username, ip FROM audit_log WHERE action = 'auth.login' AND id > ? ORDER BY id").bind(last).fetch_all(&state.db).await.unwrap_or_default();
    for (id, user_id, username, ip) in rows {
        let (Some(uid), Some(ip)) = (user_id, ip.filter(|i| !i.is_empty())) else { continue };
        let (before, same_ip): (i64, i64) = sqlx::query_as(
            "SELECT COUNT(*), COALESCE(SUM(CASE WHEN ip = ? THEN 1 ELSE 0 END), 0) FROM audit_log WHERE action = 'auth.login' AND user_id = ? AND id < ?",
        )
        .bind(&ip)
        .bind(uid)
        .bind(id)
        .fetch_one(&state.db)
        .await
        .unwrap_or((0, 1));
        if before > 0 && same_ip == 0 {
            send(state, "login_new_ip", &format!("Login {} dari IP baru", username.unwrap_or_default()), &format!("IP: {ip}")).await;
        }
    }
    w.last_login_id = Some(max.unwrap_or(last).max(last));
}

async fn waf(state: &AppState, s: &NotifySettings, w: &mut Watch) {
    let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
    let total: i64 = sqlx::query_scalar("SELECT COALESCE(SUM(count), 0) FROM waf_daily WHERE day = ?").bind(&today).fetch_one(&state.db).await.unwrap_or(0);
    let now = crate::util::now();
    w.waf_totals.push_back((now, total));
    while w.waf_totals.front().is_some_and(|(t, _)| now - t > 600) {
        w.waf_totals.pop_front();
    }
    let oldest = w.waf_totals.front().map(|x| x.1).unwrap_or(total);
    // a new day resets the counter: growth below zero means "since midnight"
    let growth = if total >= oldest { total - oldest } else { total };
    if growth >= s.thresholds.waf_blocks_per_10min {
        let top: Vec<(String, i64)> = sqlx::query_as("SELECT site, SUM(count) c FROM waf_daily WHERE day = ? GROUP BY site ORDER BY c DESC LIMIT 3").bind(&today).fetch_all(&state.db).await.unwrap_or_default();
        let lines: Vec<String> = top.into_iter().map(|(site, c)| format!("• {site}: {c} hari ini")).collect();
        send(state, "waf_attack", &format!("Serangan web: {growth} request diblokir WAF dalam 10 menit"), &lines.join("\n")).await;
    }
}

async fn fail2ban(state: &AppState, w: &mut Watch) {
    let Ok(v) = state.agent.call("monitor", cockpit_proto::Op::Fail2banStatus).await else { return };
    let mut now_banned: HashSet<String> = HashSet::new();
    let mut by_jail: HashMap<String, Vec<String>> = HashMap::new();
    for j in v["jails"].as_array().cloned().unwrap_or_default() {
        let jail = j["name"].as_str().unwrap_or("?").to_string();
        for ip in j["banned_ips"].as_array().cloned().unwrap_or_default() {
            if let Some(ip) = ip.as_str() {
                now_banned.insert(ip.to_string());
                by_jail.entry(jail.clone()).or_default().push(ip.to_string());
            }
        }
    }
    if let Some(prev) = &w.banned {
        let fresh: Vec<&String> = now_banned.iter().filter(|ip| !prev.contains(*ip)).collect();
        if !fresh.is_empty() {
            let mut lines = Vec::new();
            for (jail, ips) in &by_jail {
                let new: Vec<&String> = ips.iter().filter(|ip| !prev.contains(*ip)).collect();
                if !new.is_empty() {
                    let shown: Vec<String> = new.iter().take(10).map(|s| s.to_string()).collect();
                    let more = if new.len() > 10 { format!(" +{}", new.len() - 10) } else { String::new() };
                    lines.push(format!("• {jail}: {}{more}", shown.join(", ")));
                }
            }
            send(state, "fail2ban_ban", &format!("Fail2ban memblokir {} IP baru", fresh.len()), &lines.join("\n")).await;
        }
    }
    w.banned = Some(now_banned);
}

/// Containers that crash (exit code ≠ 0, not a stop signal) or are killed for memory.
async fn container_events(state: AppState) {
    use futures_util::StreamExt;
    let Some(docker) = state.docker.clone() else { return };
    loop {
        let mut filters = HashMap::new();
        filters.insert("type".to_string(), vec!["container".to_string()]);
        filters.insert("event".to_string(), vec!["die".to_string(), "oom".to_string()]);
        let opts = bollard::query_parameters::EventsOptions { filters: Some(filters), ..Default::default() };
        let mut events = docker.events(Some(opts));
        while let Some(ev) = events.next().await {
            let Ok(ev) = ev else { break };
            let action = ev.action.clone().unwrap_or_default();
            let attrs = ev.actor.and_then(|a| a.attributes).unwrap_or_default();
            let name = attrs.get("name").cloned().unwrap_or_default();
            if name.is_empty() {
                continue;
            }
            if action == "oom" {
                send(&state, "container_down", &format!("Container {name} kehabisan memori (OOM)"), "").await;
                continue;
            }
            let code: i64 = attrs.get("exitCode").and_then(|c| c.parse().ok()).unwrap_or(0);
            if crashed(code) {
                send(&state, "container_down", &format!("Container {name} berhenti (exit {code})"), "").await;
            }
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

/// Exit codes that mean a crash: not 0 (clean), 130/143 (SIGINT/SIGTERM from a stop), 137 (SIGKILL: a stop after
/// its timeout; real OOM kills arrive as their own `oom` event).
pub fn crashed(code: i64) -> bool {
    !matches!(code, 0 | 130 | 137 | 143)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escaping_and_format() {
        assert_eq!(html("<b>a & b</b>"), "&lt;b&gt;a &amp; b&lt;/b&gt;");
        let m = format_message("service_down", "nginx <mati>", "x & y");
        assert!(m.starts_with("🔴 <b>["));
        assert!(m.contains("nginx &lt;mati&gt;"));
        assert!(m.ends_with("x &amp; y"));
        assert!(format_message("service_down", "nginx kembali jalan", "").starts_with("🟢"));
    }

    #[test]
    fn gate_dedupes_and_caps() {
        let mut g = Gate::default();
        assert!(g.allow("a", 1000));
        assert!(!g.allow("a", 1000 + 3599));
        assert!(g.allow("a", 1000 + 3600));
        let mut g = Gate::default();
        for i in 0..20 {
            assert!(g.allow(&format!("k{i}"), 5000));
        }
        assert!(!g.allow("k20", 5001));
        assert!(g.allow("k21", 5000 + 600));
    }

    #[test]
    fn quiet_hours() {
        let q = Quiet { from: "23:00".into(), to: "06:00".into() };
        assert!(in_quiet(&q, 23 * 60 + 30));
        assert!(in_quiet(&q, 2 * 60));
        assert!(!in_quiet(&q, 12 * 60));
        let q = Quiet { from: "01:00".into(), to: "02:00".into() };
        assert!(in_quiet(&q, 90));
        assert!(!in_quiet(&q, 120));
        assert!(!in_quiet(&Quiet::default(), 90));
    }

    #[test]
    fn crash_codes() {
        assert!(!crashed(0));
        assert!(!crashed(143));
        assert!(crashed(1));
        assert!(crashed(139));
    }

    #[test]
    fn settings_defaults() {
        let s: NotifySettings = serde_json::from_str("{\"events\":{\"waf_attack\":false}}").unwrap();
        assert!(!s.enabled("waf_attack"));
        assert!(s.enabled("service_down"));
        assert_eq!(s.thresholds.disk_pct, 90.0);
    }
}
