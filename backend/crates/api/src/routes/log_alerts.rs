//! Live logs (phase 11): one follower per source fans out to every live-tail WebSocket and to the alert evaluator;
//! the follower stops when nobody listens. Agent sources are polled with `LogTail` (positions survive rotation),
//! containers follow Docker's stream, the audit log is polled by id. Alerts: sliding-window counts of a regex per
//! alert, a cooldown, Telegram event `log_alert`.
use crate::auth::{client_ip, CurrentUser};
use crate::error::{AppError, AppResult};
use crate::routes::logs::{self as lg, Resolved, Src};
use crate::state::AppState;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use bollard::query_parameters::LogsOptionsBuilder;
use cockpit_proto::logs::{self, Filter, Level, LogEntry, Matcher};
use cockpit_proto::Op;
use futures_util::StreamExt;
use parking_lot::Mutex;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::sync::{broadcast, mpsc};

/// Lines per second one WebSocket may receive; the rest are counted as dropped.
const RATE: u32 = 200;
/// Poll interval of agent/audit followers.
const POLL: Duration = Duration::from_secs(2);

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/logs/stream", get(stream))
        .route("/api/logs/alerts", get(list).post(create))
        .route("/api/logs/alerts/{id}", put(update).delete(remove))
        .route("/api/logs/alerts/{id}/test", post(test))
}

// ---------------------------------------------------------------- the hub

#[derive(Clone, Debug)]
pub enum Feed {
    Entry(Arc<LogEntry>),
    /// the follower lost entries (agent unreachable, too many lines): the client may show a gap marker
    Gap,
}

type Hub = Mutex<HashMap<String, broadcast::Sender<Feed>>>;

fn hub() -> &'static Hub {
    static H: OnceLock<Hub> = OnceLock::new();
    H.get_or_init(|| Mutex::new(HashMap::new()))
}

/// A receiver for a source's live entries; starts its follower when it is the first one.
pub fn subscribe(state: &AppState, r: &Resolved) -> broadcast::Receiver<Feed> {
    let key = r.feed_key();
    let mut h = hub().lock();
    if let Some(tx) = h.get(&key) {
        return tx.subscribe();
    }
    let (tx, rx) = broadcast::channel(1024);
    h.insert(key.clone(), tx.clone());
    tokio::spawn(follow(state.clone(), r.clone(), key, tx));
    rx
}

/// Stop when nobody listens (checked under the hub lock, so a new subscriber never lands on a dying follower).
fn should_stop(key: &str, tx: &broadcast::Sender<Feed>) -> bool {
    let mut h = hub().lock();
    if tx.receiver_count() == 0 {
        if h.get(key).is_some_and(|t| t.same_channel(tx)) {
            h.remove(key);
        }
        return true;
    }
    false
}

fn send(tx: &broadcast::Sender<Feed>, id: &str, mut e: LogEntry) {
    e.source = id.to_string();
    e.pos = None;
    let _ = tx.send(Feed::Entry(Arc::new(e)));
}

async fn follow(state: AppState, r: Resolved, key: String, tx: broadcast::Sender<Feed>) {
    match r.src.clone() {
        Src::Agent(src) => {
            let mut pos: Option<String> = None;
            let mut started = false;
            loop {
                if should_stop(&key, &tx) {
                    return;
                }
                match state.agent.call("logs", Op::LogTail { src: src.clone(), after: pos.clone(), limit: 2000 }).await {
                    Ok(v) => {
                        if started {
                            let entries: Vec<LogEntry> = serde_json::from_value(v["entries"].clone()).unwrap_or_default();
                            if entries.len() >= 2000 {
                                let _ = tx.send(Feed::Gap);
                            }
                            for e in entries {
                                send(&tx, &r.id, e);
                            }
                        }
                        started = true;
                        pos = v["position"].as_str().map(str::to_string);
                        tokio::time::sleep(POLL).await;
                    }
                    Err(e) => {
                        tracing::debug!("log follower {}: {e}", r.id);
                        let _ = tx.send(Feed::Gap);
                        tokio::time::sleep(Duration::from_secs(10)).await;
                    }
                }
            }
        }
        Src::Audit(scope) => {
            let mut last: i64 = sqlx::query_scalar("SELECT COALESCE(MAX(id), 0) FROM audit_log").fetch_one(&state.db).await.unwrap_or(0);
            loop {
                if should_stop(&key, &tx) {
                    return;
                }
                let page = lg::audit_page(&state.db, scope, &Matcher::all(), None, None, None, 1000).await;
                if let Ok(p) = page {
                    let mut fresh: Vec<LogEntry> = p.entries.into_iter().filter(|e| e.pos.as_deref().and_then(|x| x.parse::<i64>().ok()).is_some_and(|id| id > last)).collect();
                    fresh.reverse();
                    for e in fresh {
                        if let Some(id) = e.pos.as_deref().and_then(|x| x.parse::<i64>().ok()) {
                            last = last.max(id);
                        }
                        send(&tx, &r.id, e);
                    }
                }
                tokio::time::sleep(POLL).await;
            }
        }
        Src::Container(name) => {
            let mut since = chrono::Utc::now().timestamp();
            loop {
                if should_stop(&key, &tx) {
                    return;
                }
                let Some(d) = state.docker.clone() else { return };
                let opts = LogsOptionsBuilder::new().follow(true).stdout(true).stderr(true).timestamps(true).since(since.clamp(0, i32::MAX as i64) as i32).build();
                let mut stream = d.logs(&name, Some(opts));
                let mut buf: Vec<u8> = Vec::new();
                loop {
                    // wake up now and then to notice that nobody listens any more
                    let item = match tokio::time::timeout(Duration::from_secs(15), stream.next()).await {
                        Ok(i) => i,
                        Err(_) => {
                            if should_stop(&key, &tx) {
                                return;
                            }
                            continue;
                        }
                    };
                    let Some(Ok(chunk)) = item else { break };
                    if tx.receiver_count() == 0 && should_stop(&key, &tx) {
                        return;
                    }
                    buf.extend_from_slice(&chunk.into_bytes());
                    while let Some(i) = buf.iter().position(|b| *b == b'\n') {
                        let line: Vec<u8> = buf.drain(..=i).collect();
                        let text = String::from_utf8_lossy(&line[..line.len() - 1]).trim_end_matches('\r').to_string();
                        let Some((ts, msg)) = text.split_once(' ') else { continue };
                        let Some(t) = chrono::DateTime::parse_from_rfc3339(ts).ok() else { continue };
                        since = t.timestamp() + 1;
                        let e = LogEntry { ts: t.timestamp_millis(), source: String::new(), level: logs::level_of(msg, false), unit: Some(name.clone()), message: logs::clip(msg.to_string()), pos: None };
                        send(&tx, &r.id, e);
                    }
                }
                // the container stopped (or Docker restarted): try again a bit later
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        }
    }
}

// ---------------------------------------------------------------- live tail WebSocket

/// Token bucket of the WebSocket: `allow` per second, the rest counted.
#[derive(Debug, Default)]
pub struct Rate {
    second: i64,
    sent: u32,
    pub dropped: u64,
}

impl Rate {
    pub fn allow(&mut self, now_s: i64, max: u32) -> bool {
        if now_s != self.second {
            self.second = now_s;
            self.sent = 0;
        }
        if self.sent < max {
            self.sent += 1;
            true
        } else {
            self.dropped += 1;
            false
        }
    }
}

async fn stream(State(state): State<AppState>, user: CurrentUser, Query(q): Query<lg::LogQ>, ws: WebSocketUpgrade) -> AppResult<Response> {
    let (_, m) = lg::filter_of(&q)?;
    let sources = lg::resolve_all(&state, Some(&user), q.sources.as_deref().unwrap_or("")).await?;
    Ok(ws.on_upgrade(move |socket| live(state, sources, m, socket)))
}

async fn live(state: AppState, sources: Vec<Resolved>, m: Matcher, mut socket: WebSocket) {
    let (tx, mut rx) = mpsc::channel::<Feed>(4096);
    let mut tasks = Vec::new();
    for r in &sources {
        let mut sub = subscribe(&state, r);
        let tx = tx.clone();
        tasks.push(tokio::spawn(async move {
            loop {
                match sub.recv().await {
                    Ok(f) => {
                        if tx.send(f).await.is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        if tx.send(Feed::Gap).await.is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }));
    }
    drop(tx);
    let mut rate = Rate::default();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let mut beat = tokio::time::interval(Duration::from_secs(25));
    let mut reported = 0u64;
    loop {
        tokio::select! {
            f = rx.recv() => match f {
                Some(Feed::Entry(e)) => {
                    if !m.matches(&e) {
                        continue;
                    }
                    if !rate.allow(chrono::Utc::now().timestamp(), RATE) {
                        continue;
                    }
                    let msg = json!({"type": "entry", "entry": &*e}).to_string();
                    if socket.send(Message::Text(msg.into())).await.is_err() {
                        break;
                    }
                }
                Some(Feed::Gap) => {
                    if socket.send(Message::Text(json!({"type": "gap"}).to_string().into())).await.is_err() {
                        break;
                    }
                }
                None => break,
            },
            _ = tick.tick() => {
                if rate.dropped > reported {
                    let n = rate.dropped - reported;
                    reported = rate.dropped;
                    if socket.send(Message::Text(json!({"type": "dropped", "count": n}).to_string().into())).await.is_err() {
                        break;
                    }
                }
            }
            _ = beat.tick() => {
                if socket.send(Message::Text(json!({"type": "heartbeat"}).to_string().into())).await.is_err() {
                    break;
                }
            }
            msg = socket.recv() => match msg {
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                _ => {}
            },
        }
    }
    // dropping the receivers lets the followers stop
    for t in tasks {
        t.abort();
    }
}

// ---------------------------------------------------------------- alerts: storage + API

#[derive(Debug, Clone, PartialEq, sqlx::FromRow)]
pub struct AlertRow {
    pub id: i64,
    pub name: String,
    pub sources: String,
    pub pattern: String,
    pub level: Option<String>,
    pub threshold_count: i64,
    pub window_s: i64,
    pub cooldown_s: i64,
    pub enabled: bool,
    pub preset: Option<String>,
    pub last_fired_at: Option<i64>,
    pub created_at: i64,
}

impl AlertRow {
    fn json(&self) -> Value {
        json!({
            "id": self.id, "name": self.name, "sources": crate::util::json_list(&self.sources), "pattern": self.pattern,
            "level": self.level, "threshold": {"count": self.threshold_count, "window_s": self.window_s}, "cooldown_s": self.cooldown_s,
            "enabled": self.enabled, "preset": self.preset, "last_fired_at": self.last_fired_at, "created_at": self.created_at,
        })
    }

    pub fn matcher(&self) -> Result<Matcher, String> {
        alert_filter(&self.pattern, self.level.as_deref())?.compile()
    }
}

/// An alert's pattern is a regex as written (use `(?i)` for case-insensitive).
fn alert_filter(pattern: &str, level: Option<&str>) -> Result<Filter, String> {
    let levels = match level {
        Some(l) => vec![Level::parse(l).ok_or_else(|| format!("Unknown level \"{l}\"."))?],
        None => vec![],
    };
    Ok(Filter { q: Some(pattern.to_string()), regex: true, case: true, levels })
}

#[derive(Debug, Deserialize)]
struct Threshold {
    count: i64,
    window_s: i64,
}

#[derive(Debug, Deserialize)]
struct AlertBody {
    name: String,
    sources: Vec<String>,
    pattern: String,
    #[serde(default)]
    level: Option<String>,
    threshold: Threshold,
    #[serde(default = "default_cooldown")]
    cooldown_s: i64,
    #[serde(default)]
    enabled: bool,
}

fn default_cooldown() -> i64 {
    1800
}

async fn validate(state: &AppState, b: &AlertBody) -> AppResult<()> {
    let name = b.name.trim();
    if name.is_empty() || name.chars().count() > 80 || name.chars().any(char::is_control) {
        return Err(AppError::bad("Name: 1-80 characters."));
    }
    if b.pattern.trim().is_empty() {
        return Err(AppError::bad("A pattern is required."));
    }
    alert_filter(&b.pattern, b.level.as_deref()).and_then(|f| f.compile()).map_err(AppError::bad)?;
    if b.sources.is_empty() || b.sources.len() > lg::MAX_SOURCES {
        return Err(AppError::bad(format!("Choose 1-{} sources.", lg::MAX_SOURCES)));
    }
    for s in &b.sources {
        lg::resolve(state, None, s).await?;
    }
    if !(1..=10_000).contains(&b.threshold.count) || !(10..=86_400).contains(&b.threshold.window_s) || !(0..=604_800).contains(&b.cooldown_s) {
        return Err(AppError::bad("Threshold: 1-10000 matches in 10 s - 24 h; cooldown 0 s - 7 days."));
    }
    Ok(())
}

pub async fn rows(state: &AppState) -> AppResult<Vec<AlertRow>> {
    Ok(sqlx::query_as("SELECT * FROM log_alerts ORDER BY id").fetch_all(&state.db).await?)
}

async fn row(state: &AppState, id: i64) -> AppResult<AlertRow> {
    sqlx::query_as("SELECT * FROM log_alerts WHERE id = ?").bind(id).fetch_optional(&state.db).await?.ok_or_else(|| AppError::not_found("No such alert."))
}

async fn list(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require_admin()?;
    Ok(Json(Value::Array(rows(&state).await?.iter().map(AlertRow::json).collect())))
}

async fn create(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Json(b): Json<AlertBody>) -> AppResult<(StatusCode, Json<Value>)> {
    user.require_admin()?;
    validate(&state, &b).await?;
    let id = sqlx::query(
        "INSERT INTO log_alerts (name, sources, pattern, level, threshold_count, window_s, cooldown_s, enabled, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(b.name.trim())
    .bind(crate::util::to_json_list(&b.sources))
    .bind(&b.pattern)
    .bind(&b.level)
    .bind(b.threshold.count)
    .bind(b.threshold.window_s)
    .bind(b.cooldown_s)
    .bind(b.enabled)
    .bind(crate::util::now())
    .execute(&state.db)
    .await?
    .last_insert_rowid();
    crate::auth::audit(&state, Some(&user), "logs.alert_create", b.name.trim(), &b.pattern, &client_ip(&headers, None)).await;
    reload();
    Ok((StatusCode::CREATED, Json(row(&state, id).await?.json())))
}

async fn update(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path(id): Path<i64>, Json(b): Json<AlertBody>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    row(&state, id).await?;
    validate(&state, &b).await?;
    sqlx::query("UPDATE log_alerts SET name = ?, sources = ?, pattern = ?, level = ?, threshold_count = ?, window_s = ?, cooldown_s = ?, enabled = ? WHERE id = ?")
        .bind(b.name.trim())
        .bind(crate::util::to_json_list(&b.sources))
        .bind(&b.pattern)
        .bind(&b.level)
        .bind(b.threshold.count)
        .bind(b.threshold.window_s)
        .bind(b.cooldown_s)
        .bind(b.enabled)
        .bind(id)
        .execute(&state.db)
        .await?;
    crate::auth::audit(&state, Some(&user), "logs.alert_update", b.name.trim(), if b.enabled { "enabled" } else { "disabled" }, &client_ip(&headers, None)).await;
    reload();
    Ok(Json(row(&state, id).await?.json()))
}

async fn remove(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path(id): Path<i64>) -> AppResult<StatusCode> {
    user.require_admin()?;
    let r = row(&state, id).await?;
    sqlx::query("DELETE FROM log_alerts WHERE id = ?").bind(id).execute(&state.db).await?;
    crate::auth::audit(&state, Some(&user), "logs.alert_delete", &r.name, "", &client_ip(&headers, None)).await;
    reload();
    Ok(StatusCode::NO_CONTENT)
}

/// The pattern against the last 1000 lines of the alert's sources; nothing is sent.
async fn test(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let r = row(&state, id).await?;
    let m = r.matcher().map_err(AppError::bad)?;
    let mut sources = Vec::new();
    for s in crate::util::json_list(&r.sources) {
        sources.push(lg::resolve(&state, None, &s).await?);
    }
    let res = lg::run_query(&state, &user.username, &sources, &Filter::default(), &Matcher::all(), None, None, None, 1000).await?;
    let scanned = res.entries.len();
    let hits: Vec<&LogEntry> = res.entries.iter().filter(|e| m.matches(e)).collect();
    let would_fire = hits.len() as i64 >= r.threshold_count;
    Ok(Json(json!({ "scanned": scanned, "count": hits.len(), "would_fire_now": would_fire, "matches": hits.into_iter().take(50).collect::<Vec<_>>() })))
}

// ---------------------------------------------------------------- alerts: evaluation

/// Matches of one alert in its window, and when it last fired (unix ms).
#[derive(Debug, Default)]
pub struct Window {
    hits: VecDeque<i64>,
    pub last_fired: Option<i64>,
}

impl Window {
    /// Count a match at `now`; true when the alert fires (threshold reached and the cooldown is over).
    pub fn hit(&mut self, now: i64, count: i64, window_s: i64, cooldown_s: i64) -> bool {
        self.hits.push_back(now);
        while self.hits.front().is_some_and(|t| *t < now - window_s * 1000) {
            self.hits.pop_front();
        }
        if (self.hits.len() as i64) < count {
            return false;
        }
        if self.last_fired.is_some_and(|l| now - l < cooldown_s * 1000) {
            return false;
        }
        self.last_fired = Some(now);
        self.hits.clear();
        true
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.hits.len()
    }
}

fn reloads() -> &'static tokio::sync::Notify {
    static N: OnceLock<tokio::sync::Notify> = OnceLock::new();
    N.get_or_init(tokio::sync::Notify::new)
}

/// Alerts changed: the evaluator reloads them now.
fn reload() {
    reloads().notify_one();
}

pub fn spawn(state: AppState) {
    tokio::spawn(evaluator(state));
}

struct Running {
    row: AlertRow,
    matcher: Matcher,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    window: Window,
}

async fn evaluator(state: AppState) {
    tokio::time::sleep(Duration::from_secs(30)).await;
    let (tx, mut rx) = mpsc::channel::<(i64, Arc<LogEntry>)>(4096);
    let mut running: HashMap<i64, Running> = HashMap::new();
    let mut tick = tokio::time::interval(Duration::from_secs(60));
    loop {
        tokio::select! {
            _ = tick.tick() => sync_alerts(&state, &mut running, &tx).await,
            _ = reloads().notified() => sync_alerts(&state, &mut running, &tx).await,
            got = rx.recv() => {
                let Some((id, e)) = got else { continue };
                let Some(run) = running.get_mut(&id) else { continue };
                if !run.matcher.matches(&e) {
                    continue;
                }
                let now = chrono::Utc::now().timestamp_millis();
                let r = &run.row;
                if run.window.hit(now, r.threshold_count, r.window_s, r.cooldown_s) {
                    fire(&state, r, &e).await;
                }
            }
        }
    }
}

/// Start/stop the followers of enabled alerts; a changed alert starts over.
async fn sync_alerts(state: &AppState, running: &mut HashMap<i64, Running>, tx: &mpsc::Sender<(i64, Arc<LogEntry>)>) {
    let Ok(all) = rows(state).await else { return };
    let wanted: HashMap<i64, AlertRow> = all.into_iter().filter(|r| r.enabled).map(|r| (r.id, r)).collect();
    running.retain(|id, run| {
        let keep = wanted.get(id).is_some_and(|w| w.sources == run.row.sources && w.pattern == run.row.pattern && w.level == run.row.level);
        if !keep {
            for t in &run.tasks {
                t.abort();
            }
        }
        keep
    });
    for (id, r) in wanted {
        if let Some(run) = running.get_mut(&id) {
            run.row = r; // thresholds, cooldown and name apply at once
            continue;
        }
        let Ok(matcher) = r.matcher() else {
            tracing::warn!("log alert {}: invalid pattern", r.name);
            continue;
        };
        let mut tasks = Vec::new();
        for s in crate::util::json_list(&r.sources) {
            let Ok(res) = lg::resolve(state, None, &s).await else { continue };
            let mut sub = subscribe(state, &res);
            let tx = tx.clone();
            tasks.push(tokio::spawn(async move {
                loop {
                    match sub.recv().await {
                        Ok(Feed::Entry(e)) => {
                            if tx.send((id, e)).await.is_err() {
                                break;
                            }
                        }
                        Ok(Feed::Gap) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
            }));
        }
        let window = Window { last_fired: r.last_fired_at.map(|s| s * 1000), ..Default::default() };
        running.insert(id, Running { row: r, matcher, tasks, window });
    }
}

/// Where the panel is reached (for the link in the message).
async fn panel_url(state: &AppState) -> Option<String> {
    if let Some(d) = crate::db::setting(state, "panel_domain").await.filter(|d| !d.is_empty()) {
        return Some(format!("https://{d}"));
    }
    crate::db::setting(state, "public_ipv4").await.filter(|ip| !ip.is_empty()).map(|ip| format!("https://{ip}:7843"))
}

fn url_encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Body of the Telegram message.
pub fn alert_body(r: &AlertRow, last: &LogEntry, base: Option<&str>) -> String {
    let sources = crate::util::json_list(&r.sources);
    let line: String = last.message.lines().next().unwrap_or("").chars().take(300).collect();
    let mut body = format!(
        "{} kecocokan dalam {} detik · sumber: {}\nTerakhir ({}): {}",
        r.threshold_count,
        r.window_s,
        sources.join(", "),
        last.source,
        line
    );
    if let Some(b) = base {
        let since = last.ts - r.window_s * 1000 - 60_000;
        body.push_str(&format!("\n{b}/logs?sources={}&q={}&regex=1&since={since}", url_encode(&sources.join(",")), url_encode(&r.pattern)));
    }
    body
}

async fn fire(state: &AppState, r: &AlertRow, last: &LogEntry) {
    let base = panel_url(state).await;
    crate::notify::send(state, "log_alert", &r.name, &alert_body(r, last, base.as_deref())).await;
    let _ = sqlx::query("UPDATE log_alerts SET last_fired_at = ? WHERE id = ?").bind(crate::util::now()).bind(r.id).execute(&state.db).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_and_cooldown() {
        let mut w = Window::default();
        // 3 in 60 s, cooldown 300 s
        assert!(!w.hit(0, 3, 60, 300));
        assert!(!w.hit(10_000, 3, 60, 300));
        assert!(w.hit(20_000, 3, 60, 300), "third match within the window fires");
        assert_eq!(w.len(), 0, "the window starts over after firing");
        // within the cooldown nothing fires, even past the threshold
        for t in [30_000, 31_000, 32_000, 33_000] {
            assert!(!w.hit(t, 3, 60, 300));
        }
        // old matches slide out of the window
        let mut w = Window::default();
        assert!(!w.hit(0, 2, 10, 0));
        assert!(!w.hit(11_000, 2, 10, 0), "the first match left the window");
        assert!(w.hit(12_000, 2, 10, 0));
        // after the cooldown it fires again
        let mut w = Window { last_fired: Some(0), ..Default::default() };
        assert!(!w.hit(100_000, 1, 60, 300));
        assert!(w.hit(300_000, 1, 60, 300));
    }

    #[test]
    fn rate_limit_counts_drops() {
        let mut r = Rate::default();
        let sent = (0..250).filter(|_| r.allow(5, 200)).count();
        assert_eq!(sent, 200);
        assert_eq!(r.dropped, 50);
        assert!(r.allow(6, 200), "a new second starts over");
    }

    #[test]
    fn alert_patterns_and_body() {
        // the shipped presets compile
        for p in [
            "(?i)out of memory|oom-kill|oom_reaper",
            "segfault at",
            "Failed password for (invalid user )?root ",
            "upstream timed out",
            "(?i)got signal|crashed|InnoDB: Database was not shut down normally|Starting crash recovery",
            r"(?i)\b(fatal|panic)\b",
            "(?i)I/O error|EXT4-fs error|Buffer I/O error|blk_update_request",
        ] {
            assert!(alert_filter(p, None).unwrap().compile().is_ok(), "{p}");
        }
        let m = alert_filter("Failed password for (invalid user )?root ", None).unwrap().compile().unwrap();
        let e = |msg: &str| LogEntry { ts: 1_000_000, source: "file:auth".into(), level: Level::Info, unit: None, message: msg.into(), pos: None };
        assert!(m.matches(&e("Dec  5 sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2")));
        assert!(m.matches(&e("Dec  5 sshd[1]: Failed password for invalid user root from 1.2.3.4")));
        assert!(!m.matches(&e("Dec  5 sshd[1]: Failed password for rootkit from 1.2.3.4")));
        assert!(!m.matches(&e("Dec  5 sshd[1]: failed password for root from 1.2.3.4")), "alert patterns are case-sensitive unless (?i)");
        assert!(alert_filter("x", Some("loud")).is_err());
        let r = AlertRow {
            id: 1,
            name: "SSH root".into(),
            sources: r#"["file:auth"]"#.into(),
            pattern: "Failed password for root".into(),
            level: None,
            threshold_count: 5,
            window_s: 300,
            cooldown_s: 1800,
            enabled: true,
            preset: None,
            last_fired_at: None,
            created_at: 0,
        };
        let b = alert_body(&r, &e("Failed password for root from 1.2.3.4\nsecond line"), Some("https://panel.example.com"));
        assert!(b.starts_with("5 kecocokan dalam 300 detik · sumber: file:auth\nTerakhir (file:auth): Failed password for root from 1.2.3.4\n"), "{b}");
        assert!(b.contains("https://panel.example.com/logs?sources=file%3Aauth&q=Failed%20password%20for%20root&regex=1&since="), "{b}");
    }

    #[tokio::test]
    async fn presets_ship_disabled() {
        let dir = std::env::temp_dir().join(format!("cockpit-alerts-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let pool = crate::db::open(&dir.join("t.db")).await.unwrap();
        let rows: Vec<AlertRow> = sqlx::query_as("SELECT * FROM log_alerts ORDER BY id").fetch_all(&pool).await.unwrap();
        assert_eq!(rows.len(), 7);
        assert!(rows.iter().all(|r| !r.enabled && r.preset.is_some()));
        assert!(rows.iter().all(|r| r.matcher().is_ok()));
        assert!(rows.iter().all(|r| !crate::util::json_list(&r.sources).is_empty()));
        pool.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
