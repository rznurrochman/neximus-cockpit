//! Phase 12 F3: the interactive Telegram bot (docs/API.md "Phase 12 — F3 Telegram bot").
//!
//! One long-polling loop per process reads `getUpdates` with the bot token saved in Notifications. A panel user links a
//! private chat with a one-time code (QR deep link `t.me/<bot>?start=<code>` or `/pair <code>`); from then on the bot
//! answers that chat **as that user**: read commands show only what the user can see, action commands go through the same
//! handlers and permission checks as the HTTP API, after an inline-keyboard confirmation (single use, 60 s, same chat and
//! Telegram user). Replies are Indonesian, HTML parse mode, escaped.
use crate::access::Level;
use crate::auth::{self, CurrentUser, Feature};
use crate::error::AppError;
use crate::notify::html;
use crate::state::AppState;
use crate::util::now;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::Json;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::Duration;

/// Action categories an admin can switch off (setting `telegram_bot.actions`).
pub const ALL_ACTIONS: &[&str] = &["container", "web_service", "backup", "ip_block", "monitor"];
const CODE_ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTUVWXYZ23456789";
const CODE_TTL: i64 = 600;
const CONFIRM_TTL: i64 = 60;
const MAX_OPEN_CODES: i64 = 5;
const PAIR_FAILS: i64 = 5;
const PAIR_WINDOW: i64 = 3600;
const CHAT_MSGS_PER_MIN: u32 = 20;
const WIB: i64 = 7 * 3600;

// ------------------------------------------------------------------------------------------- settings

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct BotSettings {
    pub enabled: bool,
    pub actions: Vec<String>,
    pub summary_enabled: bool,
    /// "HH:MM" WIB
    pub summary_time: String,
}

impl Default for BotSettings {
    fn default() -> Self {
        BotSettings { enabled: true, actions: ALL_ACTIONS.iter().map(|s| s.to_string()).collect(), summary_enabled: true, summary_time: "07:00".into() }
    }
}

impl BotSettings {
    pub fn allows(&self, category: &str) -> bool {
        self.actions.iter().any(|a| a == category)
    }
}

pub fn valid_hhmm(s: &str) -> bool {
    s.split_once(':').is_some_and(|(h, m)| h.len() == 2 && m.len() == 2 && h.parse::<u32>().is_ok_and(|h| h < 24) && m.parse::<u32>().is_ok_and(|m| m < 60))
}

pub async fn load_settings(state: &AppState) -> BotSettings {
    crate::db::setting(state, "telegram_bot").await.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

pub async fn save_settings(state: &AppState, s: &BotSettings) -> Result<(), AppError> {
    crate::db::set_setting(state, "telegram_bot", &serde_json::to_string(s).unwrap_or_default()).await?;
    Ok(())
}

// ------------------------------------------------------------------------------------------- poller status

#[derive(Debug, Clone, Default, Serialize)]
pub struct PollStatus {
    pub running: bool,
    pub last_ok_at: Option<i64>,
    pub last_error: Option<String>,
}

fn status_cell() -> &'static Mutex<PollStatus> {
    static S: OnceLock<Mutex<PollStatus>> = OnceLock::new();
    S.get_or_init(|| Mutex::new(PollStatus::default()))
}

pub fn poll_status() -> PollStatus {
    status_cell().lock().clone()
}

fn set_status(f: impl FnOnce(&mut PollStatus)) {
    f(&mut status_cell().lock());
}

// ------------------------------------------------------------------------------------------- Telegram client

/// `https://api.telegram.org`; tests point `COCKPIT_TELEGRAM_API` at a local mock server.
pub fn api_base() -> String {
    std::env::var("COCKPIT_TELEGRAM_API").ok().filter(|s| !s.is_empty()).unwrap_or_else(|| "https://api.telegram.org".into())
}

#[derive(Clone)]
pub struct Tg {
    base: String,
    token: String,
    http: reqwest::Client,
}

impl Tg {
    pub fn new(base: &str, token: &str) -> Tg {
        let http = reqwest::Client::builder().timeout(Duration::from_secs(45)).user_agent("neximus-cockpit").build().expect("http client");
        Tg { base: base.trim_end_matches('/').to_string(), token: token.to_string(), http }
    }

    /// The bot's numeric id (first part of the token): offsets are kept per bot.
    pub fn bot_id(&self) -> &str {
        self.token.split(':').next().unwrap_or("")
    }

    /// One Bot API call → its `result`. Errors never contain the token.
    pub async fn call(&self, method: &str, body: Value) -> Result<Value, String> {
        let url = format!("{}/bot{}/{method}", self.base, self.token);
        let res = self.http.post(url).json(&body).send().await.map_err(|e| format!("Telegram is not reachable: {}", e.without_url()))?;
        let status = res.status();
        let v: Value = res.json().await.unwrap_or(Value::Null);
        if !status.is_success() || v["ok"] != Value::Bool(true) {
            return Err(format!("Telegram {method}: {}", v["description"].as_str().unwrap_or(status.as_str())));
        }
        Ok(v["result"].clone())
    }

    pub async fn send(&self, chat: i64, text: &str, keyboard: Option<Value>) -> Result<Value, String> {
        let mut body = json!({"chat_id": chat, "text": text, "parse_mode": "HTML", "disable_web_page_preview": true});
        if let Some(k) = keyboard {
            body["reply_markup"] = json!({ "inline_keyboard": k });
        }
        self.call("sendMessage", body).await
    }

    async fn edit(&self, chat: i64, message_id: i64, text: &str) {
        let _ = self.call("editMessageText", json!({"chat_id": chat, "message_id": message_id, "text": text, "parse_mode": "HTML", "disable_web_page_preview": true})).await;
    }

    async fn answer(&self, callback_id: &str, text: &str) {
        let _ = self.call("answerCallbackQuery", json!({"callback_query_id": callback_id, "text": text})).await;
    }
}

/// The saved bot, if any.
pub async fn client(state: &AppState) -> Option<Tg> {
    crate::notify::bot_token(state).await.map(|t| Tg::new(&api_base(), &t))
}

/// `getMe` → the bot's @username (saved in `telegram_bot_username` with the bot id it belongs to).
pub async fn refresh_username(state: &AppState, tg: &Tg) -> Result<String, String> {
    let me = tg.call("getMe", json!({})).await?;
    let name = me["username"].as_str().filter(|s| !s.is_empty()).ok_or("getMe returned no username")?.to_string();
    let _ = crate::db::set_setting(state, "telegram_bot_username", &format!("{}:{name}", tg.bot_id())).await;
    Ok(name)
}

/// The cached username of the current bot (None when unknown or saved for another token).
pub async fn bot_username(state: &AppState) -> Option<String> {
    let tg = client(state).await?;
    let v = crate::db::setting(state, "telegram_bot_username").await?;
    let (id, name) = v.split_once(':')?;
    (id == tg.bot_id() && !name.is_empty()).then(|| name.to_string())
}

// ------------------------------------------------------------------------------------------- pairing codes

/// 8 characters without look-alikes (no I, L, O, 0, 1), rejection-sampled so every character is equally likely.
pub fn new_code() -> String {
    let n = CODE_ALPHABET.len() as u8;
    let limit = 256 - (256 % n as u16) as u16;
    let mut out = String::with_capacity(8);
    while out.len() < 8 {
        for b in crate::crypto::random_bytes(16) {
            if (b as u16) < limit && out.len() < 8 {
                out.push(CODE_ALPHABET[(b % n) as usize] as char);
            }
        }
    }
    out
}

/// "k7qx-m2pd", "K7QXM2PD" → "K7QXM2PD"; anything else → None.
pub fn normalize_code(s: &str) -> Option<String> {
    let c: String = s.chars().filter(|c| *c != '-' && !c.is_whitespace()).collect::<String>().to_ascii_uppercase();
    (c.len() == 8 && c.bytes().all(|b| CODE_ALPHABET.contains(&b))).then_some(c)
}

pub fn display_code(c: &str) -> String {
    if c.len() == 8 {
        format!("{}-{}", &c[..4], &c[4..])
    } else {
        c.to_string()
    }
}

fn code_hash(c: &str) -> String {
    crate::crypto::sha256_hex(&format!("cockpit-tg-pair:{c}"))
}

/// A password change invalidates links: the link keeps a hash of the password hash it was made with.
pub fn pw_marker(password_hash: &str) -> String {
    crate::crypto::sha256_hex(&format!("cockpit-tg-link:{password_hash}"))
}

/// Create a pairing code for `user_id` (the oldest open ones beyond the limit are dropped).
pub async fn create_pairing(state: &AppState, user_id: i64) -> Result<(String, String, i64), AppError> {
    let t = now();
    sqlx::query("DELETE FROM telegram_pairings WHERE expires_at < ? AND used_at IS NULL").bind(t - 86_400).execute(&state.db).await?;
    sqlx::query(
        "DELETE FROM telegram_pairings WHERE id IN (SELECT id FROM telegram_pairings WHERE user_id = ? AND used_at IS NULL AND expires_at >= ? ORDER BY created_at DESC LIMIT -1 OFFSET ?)",
    )
    .bind(user_id)
    .bind(t)
    .bind(MAX_OPEN_CODES - 1)
    .execute(&state.db)
    .await?;
    let id = crate::crypto::token(12);
    let code = new_code();
    sqlx::query("INSERT INTO telegram_pairings (id, user_id, code_hash, created_at, expires_at) VALUES (?, ?, ?, ?, ?)")
        .bind(&id)
        .bind(user_id)
        .bind(code_hash(&code))
        .bind(t)
        .bind(t + CODE_TTL)
        .execute(&state.db)
        .await?;
    Ok((id, code, t + CODE_TTL))
}

// ------------------------------------------------------------------------------------------- commands

#[derive(Debug, Clone, PartialEq)]
pub enum Cmd {
    Start(Option<String>),
    Pair(Option<String>),
    Help,
    Status,
    Sites,
    Containers,
    Certs,
    Uptime,
    Health,
    Backup,
    BackupNow,
    Container { verb: &'static str, name: Option<String> },
    WebService { service: Option<String>, restart: bool },
    Block { target: Option<String>, block: bool },
    Monitor { query: Option<String>, pause: bool, minutes: Option<String> },
    Unlink,
    Unknown(String),
    /// plain text, not a command
    Text,
}

/// Parse one message. Commands may carry the bot name (`/status@my_bot`); arguments are at most 200 characters.
pub fn parse(text: &str) -> Cmd {
    let t = text.trim();
    let Some(rest) = t.strip_prefix('/') else { return Cmd::Text };
    let mut parts = rest.split_whitespace();
    let head = parts.next().unwrap_or("");
    let name = head.split('@').next().unwrap_or("").to_ascii_lowercase();
    let args: Vec<String> = parts.map(|a| a.chars().take(200).collect()).collect();
    let a0 = args.first().cloned();
    match name.as_str() {
        "start" => Cmd::Start(a0),
        "pair" | "hubungkan" => Cmd::Pair(a0),
        "help" | "bantuan" => Cmd::Help,
        "status" => Cmd::Status,
        "situs" | "sites" => Cmd::Sites,
        "container" | "containers" => Cmd::Containers,
        "sertifikat" | "ssl" => Cmd::Certs,
        "uptime" => Cmd::Uptime,
        "kesehatan" | "health" => Cmd::Health,
        "backup" => Cmd::Backup,
        "backup_sekarang" => Cmd::BackupNow,
        "restart" => Cmd::Container { verb: "restart", name: a0 },
        "start_container" | "nyalakan" => Cmd::Container { verb: "start", name: a0 },
        "stop" | "matikan" => Cmd::Container { verb: "stop", name: a0 },
        "reload" => Cmd::WebService { service: a0, restart: false },
        "restart_layanan" => Cmd::WebService { service: a0, restart: true },
        "blokir" | "block" => Cmd::Block { target: a0, block: true },
        "buka_blokir" | "unblock" => Cmd::Block { target: a0, block: false },
        "jeda" | "pause" => Cmd::Monitor { query: a0, pause: true, minutes: args.get(1).cloned() },
        "lanjut" | "resume" => Cmd::Monitor { query: a0, pause: false, minutes: None },
        "putus" | "unlink" => Cmd::Unlink,
        "" => Cmd::Unknown(String::new()),
        other => Cmd::Unknown(other.chars().take(40).collect()),
    }
}

/// `/start <code>` from the deep link starts a container only when it is not a pairing code: Telegram's /start is
/// reserved for pairing; containers are started with /start_container (alias /nyalakan).
pub fn is_pair_code(arg: &Option<String>) -> bool {
    arg.as_deref().and_then(normalize_code).is_some()
}

// ------------------------------------------------------------------------------------------- actions

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Action {
    Container { name: String, verb: String },
    WebService { service: String, restart: bool },
    BackupNow,
    IpBlock { target: String, block: bool },
    Monitor { id: i64, name: String, pause: bool, minutes: Option<i64> },
}

impl Action {
    pub fn category(&self) -> &'static str {
        match self {
            Action::Container { .. } => "container",
            Action::WebService { .. } => "web_service",
            Action::BackupNow => "backup",
            Action::IpBlock { .. } => "ip_block",
            Action::Monitor { .. } => "monitor",
        }
    }

    /// The confirmation question.
    pub fn question(&self) -> String {
        match self {
            Action::Container { name, verb } => {
                let v = match verb.as_str() {
                    "restart" => "Restart",
                    "start" => "Nyalakan",
                    _ => "Matikan",
                };
                format!("{v} container <b>{}</b>?", html(name))
            }
            Action::WebService { service, restart } => {
                format!("{} <b>{}</b>? Konfigurasi dites dulu; bila gagal tidak ada yang diubah.", if *restart { "Restart" } else { "Reload" }, html(service))
            }
            Action::BackupNow => "Jalankan backup lengkap sekarang?".into(),
            Action::IpBlock { target, block: true } => format!("Blokir <b>{}</b> di firewall?", html(target)),
            Action::IpBlock { target, block: false } => format!("Buka blokir <b>{}</b>?", html(target)),
            Action::Monitor { name, pause: true, minutes, .. } => match minutes {
                Some(m) => format!("Jeda monitor <b>{}</b> selama {m} menit?", html(name)),
                None => format!("Jeda monitor <b>{}</b> sampai dilanjutkan?", html(name)),
            },
            Action::Monitor { name, pause: false, .. } => format!("Lanjutkan monitor <b>{}</b>?", html(name)),
        }
    }
}

fn admin_only(user: &CurrentUser) -> Result<(), String> {
    if user.is_admin() {
        Ok(())
    } else {
        Err("Perintah ini hanya untuk admin.".into())
    }
}

fn level_rank(s: &str) -> u8 {
    match s {
        "admin" => 5,
        "owner" => 4,
        "manager" => 3,
        "operator" => 2,
        "viewer" => 1,
        _ => 0,
    }
}

async fn visible_containers(state: &AppState, user: &CurrentUser) -> Result<Vec<Value>, String> {
    if user.require(Feature::Docker).is_err() {
        return Err("Akun Anda tidak punya izin Docker.".into());
    }
    let Json(list) = crate::routes::docker::list_containers(State(state.clone()), user.clone(), Query(Default::default())).await.map_err(|e| e.message)?;
    Ok(list)
}

async fn find_monitor(state: &AppState, user: &CurrentUser, q: &str) -> Result<(crate::routes::uptime::Row, Level), String> {
    let all = crate::routes::uptime::visible(state, user).await.map_err(|e| e.message)?;
    let id: Option<i64> = q.trim_start_matches('#').parse().ok();
    let found = all.into_iter().find(|(m, _)| Some(m.id) == id || m.name.eq_ignore_ascii_case(q));
    found.ok_or_else(|| format!("Monitor \"{}\" tidak ditemukan.", html(q)))
}

/// Check a requested action before asking for confirmation (the handlers check again when it runs).
pub async fn prepare(state: &AppState, user: &CurrentUser, settings: &BotSettings, cmd: &Cmd) -> Result<Action, String> {
    let action = match cmd {
        Cmd::Container { verb, name } => {
            let name = name.clone().ok_or("Tulis nama container, mis. /restart nama-container")?;
            let list = visible_containers(state, user).await?;
            let c = list.iter().find(|c| c["name"].as_str() == Some(name.as_str())).ok_or_else(|| format!("Container \"{}\" tidak ditemukan.", html(&name)))?;
            if level_rank(c["access"].as_str().unwrap_or("")) < level_rank("operator") {
                return Err("Peran Anda untuk container ini hanya melihat.".into());
            }
            Action::Container { name, verb: verb.to_string() }
        }
        Cmd::WebService { service, restart } => {
            admin_only(user)?;
            let s = service.clone().ok_or("Tulis layanannya: nginx atau php8.3-fpm")?;
            cockpit_proto::bot::web_service(&s).map_err(|_| "Hanya nginx atau phpX.Y-fpm (mis. php8.3-fpm).".to_string())?;
            Action::WebService { service: s, restart: *restart }
        }
        Cmd::BackupNow => {
            admin_only(user)?;
            Action::BackupNow
        }
        Cmd::Block { target, block } => {
            admin_only(user)?;
            let t = target.clone().ok_or("Tulis alamat IP, mis. /blokir 203.0.113.7")?;
            cockpit_proto::bot::block_target(&t).map_err(|e| html(&e))?;
            if *block {
                let own = crate::db::setting(state, "public_ipv4").await.unwrap_or_default();
                if !own.is_empty() && t.split('/').next() == Some(own.as_str()) {
                    return Err("Itu alamat server ini sendiri.".into());
                }
            }
            Action::IpBlock { target: t, block: *block }
        }
        Cmd::Monitor { query, pause, minutes } => {
            let q = query.clone().ok_or("Tulis nama atau nomor monitor, mis. /jeda 12 30")?;
            let (m, lvl) = find_monitor(state, user, &q).await?;
            let need = if m.auto { Level::Operator } else { Level::Owner };
            if lvl < need {
                return Err("Peran Anda untuk monitor ini tidak cukup.".into());
            }
            let minutes = match minutes {
                Some(s) => Some(s.parse::<i64>().ok().filter(|n| (1..=60 * 24 * 90).contains(n)).ok_or("Menit: 1 sampai 129600.")?),
                None => None,
            };
            Action::Monitor { id: m.id, name: m.name, pause: *pause, minutes: if *pause { minutes } else { None } }
        }
        _ => return Err("Bukan perintah aksi.".into()),
    };
    if !settings.allows(action.category()) {
        return Err("Aksi ini dimatikan admin di pengaturan bot.".into());
    }
    Ok(action)
}

/// Run a confirmed action as `user`. Ok = message for the chat.
pub async fn execute(state: &AppState, user: &CurrentUser, action: &Action) -> Result<String, String> {
    let settings = load_settings(state).await;
    if !settings.allows(action.category()) {
        return Err("Aksi ini dimatikan admin di pengaturan bot.".into());
    }
    let msg = match action {
        Action::Container { name, verb } => {
            crate::routes::docker::container_action(State(state.clone()), user.clone(), HeaderMap::new(), Path((name.clone(), verb.clone()))).await.map_err(|e| e.message)?;
            let done = match verb.as_str() {
                "restart" => "di-restart",
                "start" => "dinyalakan",
                _ => "dimatikan",
            };
            format!("✅ Container <b>{}</b> {done}.", html(name))
        }
        Action::WebService { service, restart } => {
            admin_only(user)?;
            state.agent.call(&user.username, cockpit_proto::Op::BotWebService { service: service.clone(), restart: *restart }).await.map_err(|e| e.message)?;
            format!("✅ {} {}: konfigurasi lolos tes.", html(service), if *restart { "di-restart" } else { "di-reload" })
        }
        Action::BackupNow => {
            admin_only(user)?;
            let job = crate::routes::backup_full::start_run(state, &user.username, user.id, "manual", None).await.map_err(|e| e.message)?;
            format!("✅ Backup lengkap dimulai (job {}). Hasilnya dikirim lewat notifikasi.", html(&job))
        }
        Action::IpBlock { target, block } => {
            admin_only(user)?;
            let v = state.agent.call(&user.username, cockpit_proto::Op::BotIpBlock { target: target.clone(), block: *block }).await.map_err(|e| e.message)?;
            if *block {
                let how = block_how(&v);
                format!("✅ {} diblokir lewat {how}.", html(target))
            } else {
                let found = v["ufw"] == json!("removed") || v["firewall"] == json!("removed") || v["fail2ban"] == json!("unbanned");
                if found {
                    format!("✅ Blokir {} dibuka.", html(target))
                } else {
                    format!("ℹ️ {} tidak sedang diblokir.", html(target))
                }
            }
        }
        Action::Monitor { id, name, pause, minutes } => {
            if *pause {
                let body = Some(Json(crate::routes::uptime::PauseBody { minutes: *minutes }));
                let _ = crate::routes::uptime::pause(State(state.clone()), user.clone(), HeaderMap::new(), Path(*id), body).await.map_err(|e| e.message)?;
                format!("⏸ Monitor <b>{}</b> dijeda.", html(name))
            } else {
                let _ = crate::routes::uptime::resume(State(state.clone()), user.clone(), HeaderMap::new(), Path(*id)).await.map_err(|e| e.message)?;
                format!("▶️ Monitor <b>{}</b> dilanjutkan.", html(name))
            }
        }
    };
    let detail = serde_json::to_string(action).unwrap_or_default();
    auth::audit(state, Some(user), "telegram.action", action.category(), &detail, "telegram").await;
    Ok(msg)
}

// ------------------------------------------------------------------------------------------- links

#[derive(Debug, Clone, sqlx::FromRow)]
#[allow(dead_code)] // the full row; tg_username/first_name/linked_at are shown by the HTTP routes
pub struct Link {
    pub id: i64,
    pub user_id: i64,
    pub chat_id: i64,
    pub tg_user_id: Option<i64>,
    pub tg_username: Option<String>,
    pub first_name: Option<String>,
    pub pw_marker: String,
    pub linked_at: i64,
    pub last_used_at: Option<i64>,
}

async fn link_for_chat(state: &AppState, chat: i64) -> Option<Link> {
    sqlx::query_as("SELECT * FROM telegram_links WHERE chat_id = ?").bind(chat).fetch_optional(&state.db).await.ok().flatten()
}

/// The panel user behind a link, or why the link is no longer valid (it is then removed).
pub async fn link_user(state: &AppState, link: &Link) -> Result<CurrentUser, &'static str> {
    let row: Option<(String, bool)> = sqlx::query_as("SELECT password_hash, active FROM users WHERE id = ?").bind(link.user_id).fetch_optional(&state.db).await.ok().flatten();
    let reason = match &row {
        None => Some("akun panelnya sudah dihapus"),
        Some((_, false)) => Some("akun panelnya dinonaktifkan"),
        Some((hash, true)) if pw_marker(hash) != link.pw_marker => Some("password akun panel berubah"),
        _ => None,
    };
    if let Some(r) = reason {
        let _ = sqlx::query("DELETE FROM telegram_links WHERE id = ?").bind(link.id).execute(&state.db).await;
        return Err(r);
    }
    auth::load_user(state, link.user_id).await.map_err(|_| "akun panelnya dinonaktifkan")
}

/// Remove links whose user changed the password or was disabled (every 10 minutes and before summaries).
pub async fn sweep_links(state: &AppState) -> usize {
    let links: Vec<Link> = sqlx::query_as("SELECT * FROM telegram_links").fetch_all(&state.db).await.unwrap_or_default();
    let mut removed = 0;
    for l in &links {
        if link_user(state, l).await.is_err() {
            removed += 1;
        }
    }
    removed
}

async fn pair_failures(state: &AppState, chat: i64) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM telegram_pair_failures WHERE chat_id = ? AND t >= ?").bind(chat).bind(now() - PAIR_WINDOW).fetch_one(&state.db).await.unwrap_or(0)
}

async fn pair_failed(state: &AppState, chat: i64) {
    let _ = sqlx::query("INSERT INTO telegram_pair_failures (chat_id, t) VALUES (?, ?)").bind(chat).bind(now()).execute(&state.db).await;
}

/// Telegram identity of a message sender.
#[derive(Debug, Clone, Default)]
pub struct From {
    pub id: i64,
    pub username: Option<String>,
    pub first_name: Option<String>,
}

const BAD_CODE: &str = "Kode tidak valid atau sudah kedaluwarsa. Buat kode baru di panel (Akun → Telegram).";

/// `/pair <code>` or `/start <code>` in a private chat.
pub async fn pair(state: &AppState, chat: i64, from: &From, raw: Option<&str>) -> String {
    let Some(code) = raw.and_then(normalize_code) else {
        pair_failed(state, chat).await;
        return BAD_CODE.into();
    };
    let t = now();
    let row: Option<(String, i64)> = sqlx::query_as("SELECT id, user_id FROM telegram_pairings WHERE code_hash = ? AND used_at IS NULL AND expires_at >= ?")
        .bind(code_hash(&code))
        .bind(t)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten();
    let Some((pid, user_id)) = row else {
        pair_failed(state, chat).await;
        return BAD_CODE.into();
    };
    // single use, also under a race
    let claimed = sqlx::query("UPDATE telegram_pairings SET used_at = ? WHERE id = ? AND used_at IS NULL").bind(t).bind(&pid).execute(&state.db).await.map(|r| r.rows_affected()).unwrap_or(0);
    if claimed != 1 {
        return BAD_CODE.into();
    }
    let user: Option<(String, String, bool)> = sqlx::query_as("SELECT username, password_hash, active FROM users WHERE id = ?").bind(user_id).fetch_optional(&state.db).await.ok().flatten();
    let Some((username, hash, true)) = user else { return "Akun panel ini tidak aktif.".into() };
    let _ = sqlx::query("DELETE FROM telegram_links WHERE chat_id = ?").bind(chat).execute(&state.db).await;
    let link_id = sqlx::query("INSERT INTO telegram_links (user_id, chat_id, tg_user_id, tg_username, first_name, pw_marker, linked_at, last_used_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(user_id)
        .bind(chat)
        .bind(from.id)
        .bind(&from.username)
        .bind(&from.first_name)
        .bind(pw_marker(&hash))
        .bind(t)
        .bind(t)
        .execute(&state.db)
        .await
        .map(|r| r.last_insert_rowid());
    let Ok(link_id) = link_id else { return "Gagal menyimpan tautan, coba lagi.".into() };
    let _ = sqlx::query("UPDATE telegram_pairings SET link_id = ? WHERE id = ?").bind(link_id).bind(&pid).execute(&state.db).await;
    let who = from.username.as_deref().map(|u| format!("@{u}")).or_else(|| from.first_name.clone()).unwrap_or_else(|| from.id.to_string());
    if let Ok(u) = auth::load_user(state, user_id).await {
        auth::audit(state, Some(&u), "telegram.link", &who, "", "telegram").await;
    }
    format!("✅ Terhubung sebagai <b>{}</b>. Ketik /help untuk daftar perintah.", html(&username))
}

// ------------------------------------------------------------------------------------------- read commands

pub fn help_text(user: &CurrentUser, s: &BotSettings) -> String {
    let mut t = String::from("<b>Perintah</b>\n/status · /situs · /container · /sertifikat · /uptime");
    if user.is_admin() {
        t.push_str("\n/kesehatan · /backup");
    }
    if s.allows("container") {
        t.push_str("\n/restart, /nyalakan, /matikan &lt;container&gt;");
    }
    if s.allows("monitor") {
        t.push_str("\n/jeda &lt;monitor&gt; [menit] · /lanjut &lt;monitor&gt;");
    }
    if user.is_admin() {
        if s.allows("web_service") {
            t.push_str("\n/reload, /restart_layanan &lt;nginx|php8.3-fpm&gt;");
        }
        if s.allows("backup") {
            t.push_str("\n/backup_sekarang");
        }
        if s.allows("ip_block") {
            t.push_str("\n/blokir, /buka_blokir &lt;ip&gt;");
        }
    }
    t.push_str("\n/putus — putuskan chat ini dari panel");
    t
}

fn pct(v: f64) -> String {
    format!("{v:.0}%")
}

fn days_left(expires: Option<i64>, t: i64) -> Option<i64> {
    expires.map(|e| (e - t).div_euclid(86_400))
}

async fn status_text(state: &AppState, user: &CurrentUser) -> String {
    let mut lines = vec!["<b>Status</b>".to_string()];
    if user.is_admin() {
        let st = state.stats.latest();
        if st.time > 0 {
            let disk = st.disks.iter().find(|d| d.mount == "/").or(st.disks.first()).map(|d| pct(d.pct)).unwrap_or_else(|| "-".into());
            lines.push(format!("CPU {} · RAM {} · Disk {} · Load {:.2}", pct(st.cpu.pct), pct(st.mem.pct), disk, st.load[0]));
        }
        let names: Vec<String> = ["nginx", "mariadb", "docker", "postfix", "dovecot", "rspamd", "pure-ftpd", "neximus-webmail"].iter().map(|s| s.to_string()).collect();
        if let Ok(v) = state.agent.call("telegram", cockpit_proto::Op::ServiceStatus { services: names }).await {
            let down: Vec<String> = v
                .as_array()
                .cloned()
                .unwrap_or_default()
                .iter()
                .filter(|s| !matches!(s["active"].as_str(), Some("active") | Some("missing")))
                .filter_map(|s| s["name"].as_str().map(String::from))
                .collect();
            lines.push(if down.is_empty() { "Layanan: semua jalan".into() } else { format!("Layanan mati: {}", html(&down.join(", "))) });
        }
    }
    if let Ok(s) = crate::routes::uptime::summary(state, Some(user)).await {
        lines.push(format!("Monitor: {} naik, {} turun, {} dijeda", s["up"], s["down"], s["paused"]));
    }
    if let Ok(list) = visible_containers(state, user).await {
        let running = list.iter().filter(|c| c["state"] == json!("running")).count();
        lines.push(format!("Container: {running}/{} jalan", list.len()));
    }
    lines.join("\n")
}

async fn sites_text(state: &AppState, user: &CurrentUser) -> String {
    let scope = user.list_scope(None);
    let shared_w = crate::access::shared_ids(&state.db, user, crate::access::Kind::Website).await.unwrap_or_default();
    let shared_p = crate::access::shared_ids(&state.db, user, crate::access::Kind::Proxy).await.unwrap_or_default();
    let sites: Vec<(i64, String, bool)> = sqlx::query_as("SELECT id, name, enabled FROM websites ORDER BY name").fetch_all(&state.db).await.unwrap_or_default();
    let owners_w: Vec<(i64, i64)> = sqlx::query_as("SELECT id, owner_id FROM websites").fetch_all(&state.db).await.unwrap_or_default();
    let proxies: Vec<(i64, String, bool, i64)> = sqlx::query_as("SELECT id, name, enabled, owner_id FROM proxy_hosts ORDER BY name").fetch_all(&state.db).await.unwrap_or_default();
    let mons: Vec<(String, i64, String)> =
        sqlx::query_as("SELECT resource_type, resource_id, status FROM monitors WHERE auto = 1 AND resource_type IS NOT NULL").fetch_all(&state.db).await.unwrap_or_default();
    let mon = |kind: &str, id: i64| mons.iter().find(|m| m.0 == kind && m.1 == id).map(|m| m.2.clone());
    let icon = |enabled: bool, st: Option<String>| -> &'static str {
        match (enabled, st.as_deref()) {
            (false, _) => "⚪",
            (_, Some("down")) => "🔴",
            (_, Some("up")) => "🟢",
            _ => "🟡",
        }
    };
    let mut out = Vec::new();
    for (id, name, en) in &sites {
        let owner = owners_w.iter().find(|o| o.0 == *id).map(|o| o.1);
        if scope.is_none() || owner == scope || shared_w.contains_key(id) {
            out.push(format!("{} {}", icon(*en, mon("website", *id)), html(name)));
        }
    }
    for (id, name, en, owner) in &proxies {
        if scope.is_none() || Some(*owner) == scope || shared_p.contains_key(id) {
            out.push(format!("{} {} (proxy)", icon(*en, mon("proxy", *id)), html(name)));
        }
    }
    if out.is_empty() {
        return "Tidak ada situs.".into();
    }
    let n = out.len();
    out.truncate(40);
    let mut t = format!("<b>Situs ({n})</b>\n{}", out.join("\n"));
    if n > 40 {
        t.push_str(&format!("\n… dan {} lagi", n - 40));
    }
    t
}

async fn containers_text(state: &AppState, user: &CurrentUser) -> String {
    let list = match visible_containers(state, user).await {
        Ok(l) => l,
        Err(e) => return e,
    };
    if list.is_empty() {
        return "Tidak ada container.".into();
    }
    let n = list.len();
    let lines: Vec<String> = list
        .iter()
        .take(40)
        .map(|c| {
            let icon = if c["state"] == json!("running") { "🟢" } else { "⚪" };
            format!("{icon} {} — {}", html(c["name"].as_str().unwrap_or("?")), html(c["status"].as_str().unwrap_or("")))
        })
        .collect();
    let mut t = format!("<b>Container ({n})</b>\n{}", lines.join("\n"));
    if n > 40 {
        t.push_str(&format!("\n… dan {} lagi", n - 40));
    }
    t
}

async fn certs_rows(state: &AppState, user: &CurrentUser) -> Vec<(String, Option<i64>, String)> {
    sqlx::query_as("SELECT name, expires_at, status FROM certificates WHERE (?1 IS NULL OR owner_id = ?1) ORDER BY expires_at")
        .bind(user.list_scope(None))
        .fetch_all(&state.db)
        .await
        .unwrap_or_default()
}

async fn certs_text(state: &AppState, user: &CurrentUser) -> String {
    let rows = certs_rows(state, user).await;
    if rows.is_empty() {
        return "Tidak ada sertifikat.".into();
    }
    let t = now();
    let lines: Vec<String> = rows
        .iter()
        .take(30)
        .map(|(name, exp, status)| {
            let d = days_left(*exp, t);
            let icon = match (status.as_str(), d) {
                ("error" | "expired", _) => "🔴",
                (_, Some(d)) if d < 14 => "🟠",
                _ => "🟢",
            };
            let left = d.map(|d| format!("{d} hari")).unwrap_or_else(|| status.clone());
            format!("{icon} {} — {left}", html(name))
        })
        .collect();
    format!("<b>Sertifikat ({})</b>\n{}", rows.len(), lines.join("\n"))
}

async fn uptime_text(state: &AppState, user: &CurrentUser) -> String {
    let Ok(s) = crate::routes::uptime::summary(state, Some(user)).await else { return "Data uptime tidak tersedia.".into() };
    let mut t = format!("<b>Uptime</b>\n{} monitor: {} naik, {} turun, {} dijeda", s["total"], s["up"], s["down"], s["paused"]);
    let open = s["open_incidents"].as_array().cloned().unwrap_or_default();
    if !open.is_empty() {
        t.push_str("\n<b>Insiden terbuka</b>");
        let n = now();
        for i in open.iter().take(15) {
            let since = i["started_at"].as_i64().map(|s| (n - s) / 60).unwrap_or(0);
            t.push_str(&format!("\n🔴 {} — {} menit", html(i["monitor_name"].as_str().unwrap_or("?")), since));
        }
    }
    t
}

async fn health_text(state: &AppState) -> String {
    let Ok(r) = crate::routes::health::report(state).await else { return "Pusat Kesehatan tidak bisa dibaca sekarang.".into() };
    let mut t = format!("<b>Kesehatan: {}/100</b>", r["score"]);
    if r["server"]["reboot_required"] == json!(true) {
        t.push_str("\n🔁 Server perlu reboot.");
    }
    let issues: Vec<String> = r["checks"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter(|c| c["level"] != json!("ok"))
        .take(12)
        .map(|c| format!("{} {}", if c["level"] == json!("error") { "🔴" } else { "🟠" }, html(c["title"].as_str().unwrap_or(""))))
        .collect();
    if issues.is_empty() {
        t.push_str("\nSemua pemeriksaan OK.");
    } else {
        t.push('\n');
        t.push_str(&issues.join("\n"));
    }
    t
}

fn wib_time(t: i64) -> String {
    chrono::DateTime::from_timestamp(t + WIB, 0).map(|d| d.format("%d-%m %H:%M").to_string()).unwrap_or_default()
}

fn human_size(b: i64) -> String {
    let b = b as f64;
    if b >= 1e9 {
        format!("{:.1} GB", b / 1e9)
    } else if b >= 1e6 {
        format!("{:.0} MB", b / 1e6)
    } else {
        format!("{:.0} KB", b / 1e3)
    }
}

async fn backup_text(state: &AppState) -> String {
    let last: Option<(String, i64, Option<i64>, String, i64, i64, i64)> =
        sqlx::query_as("SELECT id, started_at, finished_at, status, total_size, items_ok, items_failed FROM backup_full_sets ORDER BY started_at DESC LIMIT 1").fetch_optional(&state.db).await.ok().flatten();
    let mut t = String::from("<b>Backup lengkap</b>");
    match last {
        Some((id, started, finished, status, size, ok, failed)) => {
            let icon = match status.as_str() {
                "ok" => "🟢",
                "running" => "⏳",
                "partial" => "🟠",
                _ => "🔴",
            };
            t.push_str(&format!("\n{icon} {} — {} ({}), {ok} item, {failed} gagal, mulai {}", html(&id), html(&status), human_size(size), wib_time(started)));
            if let Some(f) = finished {
                t.push_str(&format!(", selesai {}", wib_time(f)));
            }
        }
        None => t.push_str("\nBelum ada backup lengkap."),
    }
    let (cfg, _) = crate::routes::backup_full::load_config(state).await;
    if cfg.enabled {
        if let Some(next) = crate::cronexpr::parse(&cfg.schedule).and_then(|s| s.next_runs(now() + WIB, 1).first().copied()) {
            t.push_str(&format!("\nBerikutnya: {} WIB", wib_time(next - WIB)));
        }
    } else {
        t.push_str("\nJadwal backup lengkap mati.");
    }
    t
}

// ------------------------------------------------------------------------------------------- daily summary

/// The 07:00 summary for one user (admins: the server; tenants: their own resources).
pub async fn summary_text(state: &AppState, user: &CurrentUser) -> String {
    let t = now();
    let mut s = format!("<b>Ringkasan harian</b> ({} WIB)", wib_time(t));
    if user.is_admin() {
        let sets: Vec<(String, String)> = sqlx::query_as("SELECT id, status FROM backup_full_sets WHERE started_at >= ? ORDER BY started_at").bind(t - 86_400).fetch_all(&state.db).await.unwrap_or_default();
        if sets.is_empty() {
            s.push_str("\n🔴 Tidak ada backup lengkap dalam 24 jam.");
        } else {
            for (id, status) in &sets {
                s.push_str(&format!("\n{} Backup {}: {}", if status == "ok" { "🟢" } else { "🟠" }, html(id), html(status)));
            }
        }
        let st = state.stats.latest();
        for d in st.disks.iter().filter(|d| !d.mount.is_empty()).take(4) {
            s.push_str(&format!("\n{} Disk {}: {}", if d.pct >= 85.0 { "🟠" } else { "💾" }, html(&d.mount), pct(d.pct)));
        }
        if let Ok(r) = crate::routes::health::report(state).await {
            if r["server"]["reboot_required"] == json!(true) {
                s.push_str("\n🔁 Server perlu reboot.");
            }
            for c in r["checks"].as_array().cloned().unwrap_or_default().iter().filter(|c| c["group"] == json!("updates") && c["level"] != json!("ok")) {
                s.push_str(&format!("\n🟠 {}", html(c["title"].as_str().unwrap_or(""))));
            }
        }
    }
    let soon: Vec<String> = certs_rows(state, user)
        .await
        .into_iter()
        .filter_map(|(name, exp, _)| days_left(exp, t).filter(|d| *d < 14).map(|d| format!("{} ({d} hari)", html(&name))))
        .collect();
    if !soon.is_empty() {
        s.push_str(&format!("\n🟠 Sertifikat segera habis: {}", soon.join(", ")));
    }
    if let Ok(u) = crate::routes::uptime::summary(state, Some(user)).await {
        let monitors = crate::routes::uptime::visible(state, user).await.unwrap_or_default();
        let ids: Vec<i64> = monitors.iter().map(|(m, _)| m.id).collect();
        let opened: Vec<(i64,)> = sqlx::query_as("SELECT monitor_id FROM monitor_incidents WHERE started_at >= ?").bind(t - 86_400).fetch_all(&state.db).await.unwrap_or_default();
        let n24 = opened.iter().filter(|o| ids.contains(&o.0)).count();
        let open = u["open_incidents"].as_array().map(|a| a.len()).unwrap_or(0);
        s.push_str(&format!("\n{} Uptime: {} turun sekarang, {n24} insiden dalam 24 jam", if open > 0 { "🔴" } else { "🟢" }, open));
    }
    if let Ok(list) = visible_containers(state, user).await {
        let stopped: Vec<String> = list.iter().filter(|c| c["state"] != json!("running")).filter_map(|c| c["name"].as_str().map(html)).collect();
        if !stopped.is_empty() {
            s.push_str(&format!("\n⚪ Container mati: {}", stopped.join(", ")));
        }
    }
    s
}

/// Send the summary to every linked chat once a day at the configured WIB time.
pub async fn summary_tick(state: &AppState, tg: &Tg, wib_now: i64) {
    let settings = load_settings(state).await;
    if !settings.enabled || !settings.summary_enabled {
        return;
    }
    let hhmm = chrono::DateTime::from_timestamp(wib_now, 0).map(|d| d.format("%H:%M").to_string()).unwrap_or_default();
    if hhmm != settings.summary_time {
        return;
    }
    let day = chrono::DateTime::from_timestamp(wib_now, 0).map(|d| d.format("%Y-%m-%d").to_string()).unwrap_or_default();
    if crate::db::setting(state, "telegram_summary_day").await.as_deref() == Some(day.as_str()) {
        return;
    }
    let _ = crate::db::set_setting(state, "telegram_summary_day", &day).await;
    sweep_links(state).await;
    let links: Vec<Link> = sqlx::query_as("SELECT * FROM telegram_links").fetch_all(&state.db).await.unwrap_or_default();
    for l in links {
        let Ok(user) = link_user(state, &l).await else { continue };
        let text = summary_text(state, &user).await;
        if let Err(e) = tg.send(l.chat_id, &text, None).await {
            tracing::warn!("telegram summary: {e}");
        }
    }
}

// ------------------------------------------------------------------------------------------- updates

/// What the poller does with one message; `None` = stay silent.
pub async fn on_message(state: &AppState, tg: &Tg, chat: i64, chat_type: &str, from: &From, text: &str) -> Option<String> {
    let cmd = parse(text);
    if chat_type != "private" {
        return match cmd {
            Cmd::Pair(_) | Cmd::Start(Some(_)) => Some("Hubungkan bot hanya lewat chat pribadi dengan bot ini.".into()),
            _ => None,
        };
    }
    if !state.limiter.hit(&format!("tg-chat:{chat}"), CHAT_MSGS_PER_MIN, Duration::from_secs(60)) {
        return None;
    }
    if pair_failures(state, chat).await >= PAIR_FAILS {
        return None; // too many wrong codes: ignored for an hour
    }
    match &cmd {
        Cmd::Pair(code) => return Some(pair(state, chat, from, code.as_deref()).await),
        Cmd::Start(code) if is_pair_code(code) => return Some(pair(state, chat, from, code.as_deref()).await),
        Cmd::Start(Some(_)) => return Some(pair(state, chat, from, None).await),
        _ => {}
    }
    let link = link_for_chat(state, chat).await;
    let Some(link) = link else {
        return match cmd {
            Cmd::Start(None) | Cmd::Help => Some(
                "Halo! Chat ini belum terhubung ke Neximus Cockpit.\nBuka panel → Akun → Telegram, lalu scan QR-nya atau kirim <code>/pair KODE</code> di sini.".into(),
            ),
            _ => {
                tracing::info!("telegram: message from an unlinked chat ignored");
                None
            }
        };
    };
    if link.tg_user_id.is_some_and(|id| id != from.id) {
        return None;
    }
    let user = match link_user(state, &link).await {
        Ok(u) => u,
        Err(reason) => return Some(format!("Tautan chat ini diputus karena {reason}. Hubungkan ulang dari panel.")),
    };
    let _ = sqlx::query("UPDATE telegram_links SET last_used_at = ? WHERE id = ?").bind(now()).bind(link.id).execute(&state.db).await;
    let settings = load_settings(state).await;
    let reply = match &cmd {
        Cmd::Start(None) | Cmd::Help => help_text(&user, &settings),
        Cmd::Status => status_text(state, &user).await,
        Cmd::Sites => sites_text(state, &user).await,
        Cmd::Containers => containers_text(state, &user).await,
        Cmd::Certs => certs_text(state, &user).await,
        Cmd::Uptime => uptime_text(state, &user).await,
        Cmd::Health => match admin_only(&user) {
            Ok(()) => health_text(state).await,
            Err(e) => e,
        },
        Cmd::Backup => match admin_only(&user) {
            Ok(()) => backup_text(state).await,
            Err(e) => e,
        },
        Cmd::Unlink => {
            let _ = sqlx::query("DELETE FROM telegram_links WHERE id = ?").bind(link.id).execute(&state.db).await;
            auth::audit(state, Some(&user), "telegram.unlink", &link.chat_id.to_string(), "", "telegram").await;
            "Chat ini sudah diputus dari panel.".into()
        }
        Cmd::Container { .. } | Cmd::WebService { .. } | Cmd::BackupNow | Cmd::Block { .. } | Cmd::Monitor { .. } => {
            match prepare(state, &user, &settings, &cmd).await {
                Ok(action) => {
                    let id = match new_confirm(state, chat, user.id, &action).await {
                        Ok(id) => id,
                        Err(_) => return Some("Gagal menyiapkan konfirmasi, coba lagi.".into()),
                    };
                    let kb = json!([[{"text": "✅ Ya, jalankan", "callback_data": format!("ok:{id}")}, {"text": "Batal", "callback_data": format!("no:{id}")}]]);
                    let q = format!("{}\n<i>Berlaku 60 detik.</i>", action.question());
                    if let Err(e) = tg.send(chat, &q, Some(kb)).await {
                        tracing::warn!("telegram: {e}");
                    }
                    return None;
                }
                Err(e) => e,
            }
        }
        Cmd::Unknown(_) => "Perintah tidak dikenal. Ketik /help.".into(),
        Cmd::Text => "Ketik /help untuk daftar perintah.".into(),
        Cmd::Pair(_) | Cmd::Start(Some(_)) => unreachable!(),
    };
    Some(reply)
}

async fn new_confirm(state: &AppState, chat: i64, user_id: i64, action: &Action) -> Result<String, AppError> {
    let id = crate::crypto::token(12);
    let t = now();
    sqlx::query("DELETE FROM telegram_confirms WHERE expires_at < ?").bind(t - 3600).execute(&state.db).await?;
    sqlx::query("INSERT INTO telegram_confirms (id, chat_id, user_id, action, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)")
        .bind(&id)
        .bind(chat)
        .bind(user_id)
        .bind(serde_json::to_string(action).unwrap_or_default())
        .bind(t)
        .bind(t + CONFIRM_TTL)
        .execute(&state.db)
        .await?;
    Ok(id)
}

/// A press on "Ya" / "Batal". Returns the text for the edited message (None = ignore silently).
pub async fn on_callback(state: &AppState, chat: i64, from: &From, data: &str) -> Option<String> {
    let (verb, id) = data.split_once(':')?;
    if verb != "ok" && verb != "no" {
        return None;
    }
    let link = link_for_chat(state, chat).await?;
    if link.tg_user_id.is_some_and(|i| i != from.id) {
        return None;
    }
    let row: Option<(i64, i64, String, i64, Option<i64>)> =
        sqlx::query_as("SELECT chat_id, user_id, action, expires_at, used_at FROM telegram_confirms WHERE id = ?").bind(id).fetch_optional(&state.db).await.ok().flatten();
    let (c_chat, c_user, action, expires, used) = row?;
    if c_chat != chat || c_user != link.user_id {
        return None;
    }
    if used.is_some() {
        return Some("Konfirmasi ini sudah dipakai.".into());
    }
    let t = now();
    let claimed = sqlx::query("UPDATE telegram_confirms SET used_at = ? WHERE id = ? AND used_at IS NULL AND expires_at >= ?")
        .bind(t)
        .bind(id)
        .bind(t)
        .execute(&state.db)
        .await
        .map(|r| r.rows_affected())
        .unwrap_or(0);
    if claimed != 1 {
        return Some(if expires < t { "Konfirmasi kedaluwarsa (60 detik). Kirim perintahnya lagi.".into() } else { "Konfirmasi ini sudah dipakai.".into() });
    }
    if verb == "no" {
        return Some("Dibatalkan.".into());
    }
    let user = match link_user(state, &link).await {
        Ok(u) => u,
        Err(reason) => return Some(format!("Tautan chat ini diputus karena {reason}.")),
    };
    let action: Action = serde_json::from_str(&action).ok()?;
    Some(match execute(state, &user, &action).await {
        Ok(m) => m,
        Err(e) => format!("❌ Gagal: {}", html(&e)),
    })
}

/// One update from getUpdates.
pub async fn handle_update(state: &AppState, tg: &Tg, u: &Value) {
    if let Some(m) = u.get("message") {
        let Some(chat) = m["chat"]["id"].as_i64() else { return };
        let chat_type = m["chat"]["type"].as_str().unwrap_or("");
        let from = From { id: m["from"]["id"].as_i64().unwrap_or(0), username: m["from"]["username"].as_str().map(String::from), first_name: m["from"]["first_name"].as_str().map(String::from) };
        let Some(text) = m["text"].as_str() else { return };
        if let Some(reply) = on_message(state, tg, chat, chat_type, &from, text).await {
            if let Err(e) = tg.send(chat, &reply, None).await {
                tracing::warn!("telegram: {e}");
            }
        }
    } else if let Some(cb) = u.get("callback_query") {
        let cb_id = cb["id"].as_str().unwrap_or("");
        let Some(chat) = cb["message"]["chat"]["id"].as_i64() else { return };
        let msg_id = cb["message"]["message_id"].as_i64().unwrap_or(0);
        let from = From { id: cb["from"]["id"].as_i64().unwrap_or(0), username: cb["from"]["username"].as_str().map(String::from), first_name: None };
        if cb["message"]["chat"]["type"].as_str().unwrap_or("private") != "private" {
            tg.answer(cb_id, "").await;
            return;
        }
        let data = cb["data"].as_str().unwrap_or("");
        let reply = on_callback(state, chat, &from, data).await;
        tg.answer(cb_id, "").await;
        if let Some(text) = reply {
            tg.edit(chat, msg_id, &text).await;
        }
    }
}

// ------------------------------------------------------------------------------------------- poller

fn offset_key() -> &'static str {
    "telegram_bot_offset"
}

async fn load_offset(state: &AppState, bot_id: &str) -> i64 {
    crate::db::setting(state, offset_key())
        .await
        .and_then(|v| v.split_once(':').filter(|(id, _)| *id == bot_id).and_then(|(_, o)| o.parse().ok()))
        .unwrap_or(0)
}

async fn save_offset(state: &AppState, bot_id: &str, offset: i64) {
    let _ = crate::db::set_setting(state, offset_key(), &format!("{bot_id}:{offset}")).await;
}

/// One getUpdates round (long poll `timeout_s`). Returns the number of updates handled.
pub async fn poll_once(state: &AppState, tg: &Tg, timeout_s: u64) -> Result<usize, String> {
    let offset = load_offset(state, tg.bot_id()).await;
    let res = tg.call("getUpdates", json!({"offset": offset, "timeout": timeout_s, "allowed_updates": ["message", "callback_query"]})).await?;
    let updates = res.as_array().cloned().unwrap_or_default();
    for u in &updates {
        let Some(id) = u["update_id"].as_i64() else { continue };
        // move the offset first: a crash on one update never replays it forever
        save_offset(state, tg.bot_id(), id + 1).await;
        handle_update(state, tg, u).await;
    }
    Ok(updates.len())
}

static STARTED: AtomicBool = AtomicBool::new(false);

/// The poller, the daily summary and the link sweep. One per process.
pub fn spawn(state: AppState) {
    if STARTED.swap(true, Ordering::SeqCst) {
        return;
    }
    tokio::spawn(poller(state.clone()));
    tokio::spawn(scheduler(state));
}

async fn poller(state: AppState) {
    tokio::time::sleep(Duration::from_secs(20)).await;
    let mut backoff = 0u64;
    let mut known_bot = String::new();
    loop {
        let settings = load_settings(&state).await;
        let Some(tg) = client(&state).await.filter(|_| settings.enabled) else {
            set_status(|s| s.running = false);
            tokio::time::sleep(Duration::from_secs(15)).await;
            continue;
        };
        if known_bot != tg.bot_id() {
            match refresh_username(&state, &tg).await {
                Ok(_) => known_bot = tg.bot_id().to_string(),
                Err(e) => {
                    set_status(|s| {
                        s.running = false;
                        s.last_error = Some(e);
                    });
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    continue;
                }
            }
        }
        set_status(|s| s.running = true);
        match poll_once(&state, &tg, 25).await {
            Ok(_) => {
                backoff = 0;
                set_status(|s| {
                    s.last_ok_at = Some(now());
                    s.last_error = None;
                });
            }
            Err(e) => {
                let hint = if e.contains("webhook") || e.contains("Conflict") { format!("{e} (another program reads this bot: remove its webhook or stop it)") } else { e };
                tracing::warn!("telegram poller: {hint}");
                set_status(|s| s.last_error = Some(hint));
                backoff = (backoff * 2).clamp(5, 60);
                tokio::time::sleep(Duration::from_secs(backoff)).await;
            }
        }
    }
}

async fn scheduler(state: AppState) {
    let mut tick = tokio::time::interval(Duration::from_secs(30));
    let mut n: u64 = 0;
    loop {
        tick.tick().await;
        n += 1;
        if n % 20 == 0 {
            sweep_links(&state).await;
            let _ = sqlx::query("DELETE FROM telegram_pair_failures WHERE t < ?").bind(now() - 2 * PAIR_WINDOW).execute(&state.db).await;
        }
        if let Some(tg) = client(&state).await {
            summary_tick(&state, &tg, now() + WIB).await;
        }
    }
}

/// How an IP block went in: "firewall (ufw)" (ufw answers `ufw`), "firewall (firewalld)" (RHEL answers `firewall` +
/// `backend`), else "fail2ban".
fn block_how(v: &Value) -> String {
    if v["ufw"].is_string() {
        "firewall (ufw)".into()
    } else if v["firewall"].is_string() {
        format!("firewall ({})", v["backend"].as_str().unwrap_or("firewalld"))
    } else {
        "fail2ban".into()
    }
}

#[cfg(test)]
#[path = "tgbot_tests.rs"]
mod tests;

#[cfg(test)]
mod block_text_tests {
    use super::*;

    #[test]
    fn block_backend_names() {
        assert_eq!(block_how(&json!({ "target": "203.0.113.7", "ufw": "blocked", "fail2ban": null })), "firewall (ufw)");
        assert_eq!(block_how(&json!({ "target": "203.0.113.7", "firewall": "blocked", "backend": "firewalld", "fail2ban": null })), "firewall (firewalld)");
        assert_eq!(block_how(&json!({ "target": "203.0.113.7", "ufw": null, "fail2ban": "banned" })), "fail2ban");
        assert_eq!(block_how(&json!({ "target": "203.0.113.7", "firewall": null, "backend": "firewalld", "fail2ban": "banned" })), "fail2ban");
    }
}
