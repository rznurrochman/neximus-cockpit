//! Full server backup (docs/API.md "Full server backup (phase 7, admin)"). The agent does the work (archives,
//! uploads, retention, restore); this module keeps the configuration and destinations (secrets encrypted), the
//! history of sets, runs the daily schedule (Asia/Jakarta) and the weekly verification, and reports to Telegram.
use crate::auth::{audit, client_ip, CurrentUser};
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use crate::util::now;
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap};
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use cockpit_proto::fullbackup::{self as fb, Dest, DestSpec, Exclude, ExtractTo, Gfs, RestoreMode, RunSpec, Scope, StackSrc};
use cockpit_proto::{DbEngine, Op};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/backup-full/config", get(get_config).put(put_config))
        .route("/api/backup-full/destinations/{id}/test", post(test_destination))
        .route("/api/backup-full/passphrase/reveal", post(reveal_passphrase))
        .route("/api/backup-full/run", post(run_now))
        .route("/api/backup-full/sets", get(list_sets))
        .route("/api/backup-full/sets/{id}", get(get_set).delete(delete_set))
        .route("/api/backup-full/sets/{id}/fetch", post(fetch_set))
        .route("/api/backup-full/sets/{id}/items/{file}/download", get(download_item))
        .route("/api/backup-full/sets/{id}/items/{file}/tree", get(tree))
        .route("/api/backup-full/sets/{id}/items/{file}/extract", post(extract))
        .route("/api/backup-full/downloads/{name}/download", get(download_extract))
        .route("/api/backup-full/restore", post(restore))
        .route("/api/backup-full/verify", post(verify))
}

/// One run (or verification / restore of a remote set) at a time.
static BUSY: AtomicBool = AtomicBool::new(false);

fn current_job() -> &'static Mutex<Option<String>> {
    static J: OnceLock<Mutex<Option<String>>> = OnceLock::new();
    J.get_or_init(|| Mutex::new(None))
}

struct Busy;

impl Busy {
    fn take() -> AppResult<Busy> {
        if BUSY.swap(true, Ordering::SeqCst) {
            return Err(AppError::conflict("A full backup, verification or fetch is already running."));
        }
        Ok(Busy)
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        BUSY.store(false, Ordering::SeqCst);
        *current_job().lock() = None;
    }
}

// ------------------------------------------------------------------ configuration

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Notify {
    pub success: bool,
    pub failure: bool,
}

impl Default for Notify {
    fn default() -> Self {
        Notify { success: false, failure: true }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct FullConfig {
    pub enabled: bool,
    pub schedule: String,
    pub scope: Scope,
    pub exclude: Exclude,
    pub retention: Gfs,
    pub local_retention: Gfs,
    pub encryption: bool,
    pub notify: Notify,
    pub verify_schedule: String,
    /// zstd level / threads
    pub level: u32,
    pub threads: u32,
}

impl Default for FullConfig {
    fn default() -> Self {
        FullConfig {
            enabled: true,
            schedule: "0 2 * * *".into(),
            scope: Scope::default(),
            exclude: Exclude::default(),
            retention: Gfs::default(),
            local_retention: Gfs::default(),
            encryption: true,
            notify: Notify::default(),
            verify_schedule: "0 4 * * 0".into(),
            level: 6,
            threads: 2,
        }
    }
}

impl FullConfig {
    fn check(&self) -> AppResult<()> {
        for (what, s) in [("schedule", &self.schedule), ("verify_schedule", &self.verify_schedule)] {
            cockpit_proto::validate::cron_schedule(s).map_err(AppError::bad)?;
            if crate::cronexpr::parse(s).is_none() {
                return Err(AppError::bad(format!("{what}: not a valid cron expression.")));
            }
        }
        self.retention.check().map_err(AppError::bad)?;
        self.local_retention.check().map_err(AppError::bad)?;
        if !(1..=19).contains(&self.level) || !(1..=16).contains(&self.threads) {
            return Err(AppError::bad("Compression: level 1-19, threads 1-16."));
        }
        for v in &self.exclude.volumes {
            fb::check_volume_name(v).map_err(AppError::bad)?;
        }
        if self.exclude.sites.len() + self.exclude.stacks.len() + self.exclude.volumes.len() > 5000 {
            return Err(AppError::bad("Too many exclusions."));
        }
        Ok(())
    }
}

pub async fn load_config(state: &AppState) -> (FullConfig, Vec<String>) {
    let row: Option<(String, Option<String>)> = sqlx::query_as("SELECT config, passphrase_enc FROM backup_full_config WHERE id = 1").fetch_optional(&state.db).await.ok().flatten();
    match row {
        Some((c, p)) => {
            let cfg = serde_json::from_str(&c).unwrap_or_default();
            let phrases = p.and_then(|p| state.vault.decrypt(&p).ok()).and_then(|j| serde_json::from_str::<Vec<String>>(&j).ok()).unwrap_or_default();
            (cfg, phrases)
        }
        None => (FullConfig::default(), vec![]),
    }
}

async fn save_config(state: &AppState, cfg: &FullConfig, phrases: &[String]) -> AppResult<()> {
    let enc = if phrases.is_empty() { None } else { Some(state.vault.encrypt(&serde_json::to_string(phrases).unwrap_or_default())) };
    sqlx::query("INSERT INTO backup_full_config (id, config, passphrase_enc, updated_at) VALUES (1, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET config = excluded.config, passphrase_enc = excluded.passphrase_enc, updated_at = excluded.updated_at")
        .bind(serde_json::to_string(cfg).unwrap_or_default())
        .bind(enc)
        .bind(now())
        .execute(&state.db)
        .await?;
    Ok(())
}

#[derive(Debug, Clone, sqlx::FromRow)]
struct DestRow {
    id: i64,
    kind: String,
    label: String,
    enabled: i64,
    config: String,
    secret_enc: Option<String>,
    host_key_fp: Option<String>,
    last_ok_at: Option<i64>,
    last_error: Option<String>,
}

async fn dest_rows(state: &AppState) -> AppResult<Vec<DestRow>> {
    Ok(sqlx::query_as("SELECT id, kind, label, enabled, config, secret_enc, host_key_fp, last_ok_at, last_error FROM backup_destinations ORDER BY id").fetch_all(&state.db).await?)
}

fn dest_spec(state: &AppState, r: &DestRow) -> AppResult<Dest> {
    let c: Value = serde_json::from_str(&r.config).unwrap_or_default();
    let s = |k: &str| c[k].as_str().unwrap_or("").to_string();
    let spec = match r.kind.as_str() {
        "s3" => {
            let secret = r.secret_enc.as_deref().and_then(|e| state.vault.decrypt(e).ok()).unwrap_or_default();
            DestSpec::S3 {
                endpoint: s("endpoint"),
                region: s("region"),
                bucket: s("bucket"),
                prefix: s("prefix"),
                access_key: s("access_key"),
                secret_key: secret,
                path_style: c["path_style"].as_bool().unwrap_or(false),
            }
        }
        _ => DestSpec::Sftp { host: s("host"), port: c["port"].as_u64().unwrap_or(22) as u16, user: s("user"), path: s("path") },
    };
    Ok(Dest { id: r.id, spec, host_key_fp: r.host_key_fp.clone() })
}

fn hint(secret: &str) -> String {
    let n = secret.chars().count();
    if n <= 4 {
        "…".into()
    } else {
        format!("…{}", secret.chars().skip(n - 4).collect::<String>())
    }
}

fn dest_json(state: &AppState, r: &DestRow, public_key: &str) -> Value {
    let c: Value = serde_json::from_str(&r.config).unwrap_or_default();
    let mut v = json!({
        "id": r.id, "kind": r.kind, "label": r.label, "enabled": r.enabled != 0,
        "last_ok_at": r.last_ok_at, "last_error": r.last_error,
    });
    if r.kind == "s3" {
        let secret = r.secret_enc.as_deref().and_then(|e| state.vault.decrypt(e).ok()).unwrap_or_default();
        v["s3"] = json!({
            "endpoint": c["endpoint"], "region": c["region"], "bucket": c["bucket"], "prefix": c["prefix"],
            "access_key": c["access_key"], "path_style": c["path_style"].as_bool().unwrap_or(false), "secret_hint": hint(&secret),
        });
    } else {
        v["sftp"] = json!({"host": c["host"], "port": c["port"], "user": c["user"], "path": c["path"], "public_key": public_key, "host_key_fp": r.host_key_fp});
    }
    v
}

async fn enabled_dests(state: &AppState) -> AppResult<Vec<Dest>> {
    let mut out = Vec::new();
    for r in dest_rows(state).await?.iter().filter(|r| r.enabled != 0) {
        out.push(dest_spec(state, r)?);
    }
    Ok(out)
}

async fn last_ok_set(state: &AppState) -> Option<(String, i64, i64)> {
    sqlx::query_as("SELECT id, COALESCE(finished_at, started_at), total_size FROM backup_full_sets WHERE status IN ('ok', 'partial') ORDER BY id DESC LIMIT 1").fetch_optional(&state.db).await.ok().flatten()
}

/// Next run times in WIB of a cron expression (unix seconds).
fn next_wib(expr: &str, n: usize) -> Vec<i64> {
    crate::cronexpr::parse(expr).map(|s| s.next_runs(now() + fb::WIB_OFFSET, n).into_iter().map(|t| t - fb::WIB_OFFSET).collect()).unwrap_or_default()
}

async fn get_config(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let (cfg, phrases) = load_config(&state).await;
    let pubkey = state.agent.call(&user.username, Op::FullBackupSshKey).await.ok().and_then(|v| v["public_key"].as_str().map(str::to_string)).unwrap_or_default();
    let dests: Vec<Value> = dest_rows(&state).await?.iter().map(|r| dest_json(&state, r, &pubkey)).collect();
    let free = state.agent.call(&user.username, Op::FullBackupSets).await.ok().and_then(|v| v["free_bytes"].as_u64());
    let last = last_ok_set(&state).await;
    let mut v = serde_json::to_value(&cfg).unwrap_or_default();
    v["timezone"] = json!("Asia/Jakarta");
    v["destinations"] = json!(dests);
    v["passphrase_set"] = json!(!phrases.is_empty());
    v["ssh_public_key"] = json!(pubkey);
    v["estimate"] = json!({"bytes_last": last.as_ref().map(|l| l.2), "free_bytes": free});
    v["next_runs"] = json!(if cfg.enabled { next_wib(&cfg.schedule, 3) } else { vec![] });
    v["next_verify"] = json!(next_wib(&cfg.verify_schedule, 1).first());
    v["running"] = json!(BUSY.load(Ordering::SeqCst));
    v["job_id"] = json!(current_job().lock().clone());
    v["last_success_at"] = json!(last.map(|l| l.1));
    Ok(Json(v))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct S3Body {
    endpoint: String,
    region: String,
    bucket: String,
    prefix: String,
    access_key: String,
    secret_key: Option<String>,
    path_style: bool,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct SftpBody {
    host: String,
    port: Option<u16>,
    user: String,
    path: String,
}

#[derive(Deserialize)]
struct DestBody {
    id: Option<i64>,
    kind: String,
    #[serde(default)]
    label: String,
    #[serde(default = "yes")]
    enabled: bool,
    s3: Option<S3Body>,
    sftp: Option<SftpBody>,
}

fn yes() -> bool {
    true
}

#[derive(Deserialize)]
struct ConfigBody {
    #[serde(flatten)]
    config: FullConfig,
    destinations: Option<Vec<DestBody>>,
    /// set a passphrase of your own (write-only)
    passphrase: Option<String>,
    #[serde(default)]
    regenerate_passphrase: bool,
}

async fn put_config(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Json(b): Json<ConfigBody>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    b.config.check()?;
    let (_, mut phrases) = load_config(&state).await;
    let mut generated = None;
    if let Some(p) = &b.passphrase {
        fb::check_passphrase(p).map_err(AppError::bad)?;
        if phrases.last() != Some(p) {
            phrases.retain(|x| x != p);
            phrases.push(p.clone());
        }
    } else if b.regenerate_passphrase || (b.config.encryption && phrases.is_empty()) {
        let p = crate::crypto::password(32);
        phrases.push(p.clone());
        generated = Some(p);
    }
    // destinations: listed ones are kept/updated/added, missing ones removed
    if let Some(list) = b.destinations {
        if list.len() > 10 {
            return Err(AppError::bad("At most 10 destinations."));
        }
        let existing = dest_rows(&state).await?;
        let mut keep = Vec::new();
        for d in list {
            let label = d.label.trim().chars().take(80).collect::<String>();
            let old = d.id.and_then(|id| existing.iter().find(|r| r.id == id));
            if d.id.is_some() && old.is_none() {
                return Err(AppError::not_found("No such destination."));
            }
            let (config, secret_enc, kind) = match d.kind.as_str() {
                "s3" => {
                    let s = d.s3.ok_or_else(|| AppError::bad("S3 settings are missing."))?;
                    let secret = match s.secret_key.filter(|x| !x.is_empty()) {
                        Some(x) => x,
                        None => old.and_then(|o| o.secret_enc.as_deref()).and_then(|e| state.vault.decrypt(e).ok()).ok_or_else(|| AppError::bad("The S3 secret key is required."))?,
                    };
                    let spec = DestSpec::S3 {
                        endpoint: s.endpoint.trim().trim_end_matches('/').to_string(),
                        region: s.region.trim().to_string(),
                        bucket: s.bucket.trim().to_string(),
                        prefix: s.prefix.trim().trim_matches('/').to_string(),
                        access_key: s.access_key.trim().to_string(),
                        secret_key: secret.trim().to_string(),
                        path_style: s.path_style,
                    };
                    spec.check().map_err(AppError::bad)?;
                    let DestSpec::S3 { endpoint, region, bucket, prefix, access_key, secret_key, path_style } = spec else { unreachable!() };
                    (
                        json!({"endpoint": endpoint, "region": region, "bucket": bucket, "prefix": prefix, "access_key": access_key, "path_style": path_style}),
                        Some(state.vault.encrypt(&secret_key)),
                        "s3",
                    )
                }
                "sftp" => {
                    let s = d.sftp.ok_or_else(|| AppError::bad("SFTP settings are missing."))?;
                    let spec = DestSpec::Sftp { host: s.host.trim().to_string(), port: s.port.unwrap_or(22), user: s.user.trim().to_string(), path: s.path.trim().trim_end_matches('/').to_string() };
                    spec.check().map_err(AppError::bad)?;
                    let DestSpec::Sftp { host, port, user, path } = spec else { unreachable!() };
                    (json!({"host": host, "port": port, "user": user, "path": path}), None, "sftp")
                }
                _ => return Err(AppError::bad("Destination kind: s3 or sftp.")),
            };
            let label = if label.is_empty() { kind.to_uppercase() } else { label };
            match old {
                Some(o) => {
                    // a different SFTP host forgets the pinned key
                    let reset_fp = o.kind != kind || serde_json::from_str::<Value>(&o.config).ok().map(|c| c["host"] != config["host"] || c["port"] != config["port"]).unwrap_or(true);
                    sqlx::query("UPDATE backup_destinations SET kind = ?, label = ?, enabled = ?, config = ?, secret_enc = ?, host_key_fp = CASE WHEN ? THEN NULL ELSE host_key_fp END WHERE id = ?")
                        .bind(kind)
                        .bind(&label)
                        .bind(d.enabled)
                        .bind(config.to_string())
                        .bind(secret_enc)
                        .bind(reset_fp)
                        .bind(o.id)
                        .execute(&state.db)
                        .await?;
                    keep.push(o.id);
                }
                None => {
                    let id = sqlx::query("INSERT INTO backup_destinations (kind, label, enabled, config, secret_enc, created_at) VALUES (?, ?, ?, ?, ?, ?)")
                        .bind(kind)
                        .bind(&label)
                        .bind(d.enabled)
                        .bind(config.to_string())
                        .bind(secret_enc)
                        .bind(now())
                        .execute(&state.db)
                        .await?
                        .last_insert_rowid();
                    keep.push(id);
                }
            }
        }
        for r in existing.iter().filter(|r| !keep.contains(&r.id)) {
            sqlx::query("DELETE FROM backup_destinations WHERE id = ?").bind(r.id).execute(&state.db).await?;
        }
    }
    save_config(&state, &b.config, &phrases).await?;
    audit(&state, Some(&user), "backup_full.config", "", &format!("enabled={} schedule={} encryption={}", b.config.enabled, b.config.schedule, b.config.encryption), &client_ip(&headers, None)).await;
    let Json(mut v) = get_config(State(state), user).await?;
    if let Some(p) = generated {
        // shown once: the user must keep it to restore encrypted copies on another server
        v["passphrase_generated"] = json!(p);
    }
    Ok(Json(v))
}

async fn test_destination(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let r = dest_rows(&state).await?.into_iter().find(|r| r.id == id).ok_or_else(|| AppError::not_found("No such destination."))?;
    let d = dest_spec(&state, &r)?;
    match state.agent.call(&user.username, Op::FullBackupDestTest { dest: d }).await {
        Ok(v) => {
            sqlx::query("UPDATE backup_destinations SET last_ok_at = ?, last_error = NULL, host_key_fp = COALESCE(host_key_fp, ?) WHERE id = ?").bind(now()).bind(v["host_key_fp"].as_str()).bind(id).execute(&state.db).await?;
            Ok(Json(json!({"ok": true, "error": null, "latency_ms": v["latency_ms"], "host_key_fp": v["host_key_fp"].as_str().or(r.host_key_fp.as_deref()), "where": v["where"]})))
        }
        Err(e) => {
            sqlx::query("UPDATE backup_destinations SET last_error = ? WHERE id = ?").bind(&e.message).bind(id).execute(&state.db).await?;
            Ok(Json(json!({"ok": false, "error": e.message, "latency_ms": null})))
        }
    }
}

#[derive(Deserialize)]
struct RevealBody {
    password: String,
}

async fn reveal_passphrase(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Json(b): Json<RevealBody>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    user.refuse_token()?;
    let ip = client_ip(&headers, None);
    if !state.limiter.hit(&format!("reveal:{}", user.id), 5, std::time::Duration::from_secs(900)) {
        return Err(AppError::too_many("Too many attempts. Try again later."));
    }
    let hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = ?").bind(user.id).fetch_one(&state.db).await?;
    if !crate::crypto::verify_password(&b.password, &hash) {
        audit(&state, Some(&user), "backup_full.passphrase_reveal_failed", "", "", &ip).await;
        return Err(AppError::forbidden("Wrong password."));
    }
    let (_, phrases) = load_config(&state).await;
    let p = phrases.last().cloned().ok_or_else(|| AppError::not_found("No passphrase is set."))?;
    audit(&state, Some(&user), "backup_full.passphrase_reveal", "", "", &ip).await;
    Ok(Json(json!({"passphrase": p, "previous": phrases.len().saturating_sub(1)})))
}

// ------------------------------------------------------------------ runs

async fn admin_id(state: &AppState) -> i64 {
    sqlx::query_scalar("SELECT id FROM users WHERE role = 'admin' ORDER BY id LIMIT 1").fetch_optional(&state.db).await.ok().flatten().unwrap_or(1)
}

async fn build_spec(state: &AppState, cfg: &FullConfig, phrases: &[String], scope: Option<Scope>) -> AppResult<RunSpec> {
    let sites: Vec<(String, String)> = sqlx::query_as("SELECT w.name, u.username FROM websites w JOIN users u ON u.id = w.owner_id ORDER BY w.name").fetch_all(&state.db).await?;
    let dbs: Vec<(String, String)> = sqlx::query_as("SELECT engine, name FROM databases ORDER BY name").fetch_all(&state.db).await?;
    let stacks: Vec<(String, String)> = sqlx::query_as("SELECT name, dir FROM docker_stacks ORDER BY name").fetch_all(&state.db).await?;
    let mut id = fb::set_id(now());
    // two runs in one second: the second waits for the next id
    while sqlx::query_scalar::<_, String>("SELECT id FROM backup_full_sets WHERE id = ?").bind(&id).fetch_optional(&state.db).await?.is_some() {
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        id = fb::set_id(now());
    }
    Ok(RunSpec {
        id,
        scope: scope.unwrap_or_else(|| cfg.scope.clone()),
        exclude: cfg.exclude.clone(),
        sites: sites.into_iter().filter(|(n, o)| cockpit_proto::validate::slug(n).is_ok() && cockpit_proto::validate::owner(o).is_ok()).map(|(name, owner)| fb::SiteSrc { name, owner }).collect(),
        databases: dbs
            .into_iter()
            .filter(|(_, n)| fb::check_found_db_name(n).is_ok())
            .map(|(e, name)| fb::DbSrc { engine: if e == "postgres" { DbEngine::Postgres } else { DbEngine::Mariadb }, name })
            .collect(),
        stacks: stacks
            .into_iter()
            .map(|(name, dir)| StackSrc { name, dir: if dir.starts_with('/') { dir } else { format!("{}/{dir}", cockpit_proto::paths::STACK_DIR) } })
            .filter(|s| fb::check_abs_dir(&s.dir).is_ok())
            .collect(),
        passphrase: if cfg.encryption { phrases.last().cloned() } else { None },
        destinations: enabled_dests(state).await?,
        retention: cfg.retention,
        local_retention: cfg.local_retention,
        public_ipv4: crate::routes::admin::get_setting(state, "public_ipv4").await,
        cockpit_version: env!("CARGO_PKG_VERSION").to_string(),
        level: cfg.level,
        threads: cfg.threads,
    })
}

/// Start a run; returns the job id.
pub async fn start_run(state: &AppState, actor: &str, owner_id: i64, trigger: &str, scope: Option<Scope>) -> AppResult<String> {
    let busy = Busy::take()?;
    let (cfg, phrases) = load_config(state).await;
    if cfg.encryption && phrases.is_empty() && !enabled_dests(state).await?.is_empty() {
        return Err(AppError::bad("Encryption is on but no passphrase is set: save the backup settings first."));
    }
    let spec = build_spec(state, &cfg, &phrases, scope).await?;
    sqlx::query("INSERT INTO backup_full_sets (id, started_at, status, trigger) VALUES (?, ?, 'running', ?)").bind(&spec.id).bind(now()).bind(trigger).execute(&state.db).await?;
    let job = state.jobs.start("backup_full", owner_id);
    let job_id = job.id.clone();
    *current_job().lock() = Some(job_id.clone());
    let st = state.clone();
    let actor = actor.to_string();
    tokio::spawn(async move {
        let _busy = busy;
        let id = spec.id.clone();
        let t0 = now();
        let res = st.agent.call_logged(&actor, Op::FullBackupRun { spec }, Some(job.sink())).await;
        match res {
            Ok(v) => {
                apply_run(&st, &id, &v).await;
                report_run(&st, &cfg, &id, &v, now() - t0).await;
                job.done(json!({"set_id": id, "status": v["manifest"]["status"], "total_size": v["manifest"]["total_size"], "uploads": v["uploads"]}));
            }
            Err(e) => {
                let _ = sqlx::query("UPDATE backup_full_sets SET status = 'error', finished_at = ?, manifest = NULL WHERE id = ?").bind(now()).bind(&id).execute(&st.db).await;
                if cfg.notify.failure {
                    crate::notify::send(&st, "backup_full_failed", "Backup lengkap gagal", &format!("Set {id}: {}", e.message)).await;
                }
                job.fail(e.message);
            }
        }
    });
    Ok(job_id)
}

/// Store a run's outcome: set row, destinations, retention on both sides.
async fn apply_run(state: &AppState, id: &str, v: &Value) {
    let m = &v["manifest"];
    let items = m["items"].as_array().cloned().unwrap_or_default();
    let ok = items.iter().filter(|i| i["ok"] == true).count() as i64;
    let uploads: Vec<Value> = v["uploads"].as_array().cloned().unwrap_or_default().into_iter().map(|u| json!({"destination_id": u["destination_id"], "ok": u["ok"], "at": u["at"], "error": u["error"], "size": u["size"]})).collect();
    let _ = sqlx::query("UPDATE backup_full_sets SET status = ?, finished_at = ?, total_size = ?, items_ok = ?, items_failed = ?, manifest = ?, uploaded = ?, local = 1 WHERE id = ?")
        .bind(m["status"].as_str().unwrap_or("error"))
        .bind(m["finished_at"].as_i64().unwrap_or_else(now))
        .bind(m["total_size"].as_i64().unwrap_or(0))
        .bind(ok)
        .bind(items.len() as i64 - ok)
        .bind(m.to_string())
        .bind(Value::Array(uploads).to_string())
        .bind(id)
        .execute(&state.db)
        .await;
    for u in v["uploads"].as_array().cloned().unwrap_or_default() {
        let Some(did) = u["destination_id"].as_i64() else { continue };
        if u["ok"] == true {
            let _ = sqlx::query("UPDATE backup_destinations SET last_ok_at = ?, last_error = NULL, host_key_fp = COALESCE(host_key_fp, ?) WHERE id = ?").bind(now()).bind(u["host_key_fp"].as_str()).bind(did).execute(&state.db).await;
        } else {
            let _ = sqlx::query("UPDATE backup_destinations SET last_error = ? WHERE id = ?").bind(u["error"].as_str()).bind(did).execute(&state.db).await;
        }
    }
    for gone in v["local_deleted"].as_array().cloned().unwrap_or_default() {
        if let Some(g) = gone.as_str() {
            let _ = sqlx::query("UPDATE backup_full_sets SET local = 0 WHERE id = ?").bind(g).execute(&state.db).await;
        }
    }
    if let Some(map) = v["remote_deleted"].as_object() {
        for (did, ids) in map {
            let did: i64 = did.parse().unwrap_or(0);
            for g in ids.as_array().cloned().unwrap_or_default() {
                if let Some(g) = g.as_str() {
                    drop_upload(state, g, did).await;
                }
            }
        }
    }
    let _ = sqlx::query("DELETE FROM backup_full_sets WHERE local = 0 AND uploaded NOT LIKE '%\"ok\":true%' AND status <> 'running'").execute(&state.db).await;
}

async fn drop_upload(state: &AppState, set: &str, did: i64) {
    let cur: Option<String> = sqlx::query_scalar("SELECT uploaded FROM backup_full_sets WHERE id = ?").bind(set).fetch_optional(&state.db).await.ok().flatten();
    let Some(cur) = cur else { return };
    let list: Vec<Value> = serde_json::from_str::<Vec<Value>>(&cur).unwrap_or_default().into_iter().filter(|u| u["destination_id"].as_i64() != Some(did)).collect();
    let _ = sqlx::query("UPDATE backup_full_sets SET uploaded = ? WHERE id = ?").bind(Value::Array(list).to_string()).bind(set).execute(&state.db).await;
}

fn human(n: u64) -> String {
    let units = ["B", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < units.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", units[u])
    }
}

async fn report_run(state: &AppState, cfg: &FullConfig, id: &str, v: &Value, secs: i64) {
    let m = &v["manifest"];
    let status = m["status"].as_str().unwrap_or("error");
    let size = m["total_size"].as_u64().unwrap_or(0);
    let items = m["items"].as_array().cloned().unwrap_or_default();
    let failed: Vec<String> = items.iter().filter(|i| i["ok"] != true).map(|i| format!("{} {}: {}", i["kind"].as_str().unwrap_or(""), i["name"].as_str().unwrap_or(""), i["error"].as_str().unwrap_or(""))).collect();
    let up_failed: Vec<String> = v["uploads"].as_array().cloned().unwrap_or_default().iter().filter(|u| u["ok"] != true).map(|u| format!("tujuan #{}: {}", u["destination_id"], u["error"].as_str().unwrap_or(""))).collect();
    let summary = format!("Set {id}: {} item, {}, {} menit.", items.len(), human(size), (secs + 59) / 60);
    match status {
        "ok" if up_failed.is_empty() => {
            if cfg.notify.success {
                crate::notify::send(state, "backup_full_ok", "Backup lengkap berhasil", &summary).await;
            }
        }
        "error" => {
            if cfg.notify.failure {
                crate::notify::send(state, "backup_full_failed", "Backup lengkap gagal", &format!("{summary}\n{}", failed.join("\n"))).await;
            }
        }
        _ => {
            if cfg.notify.failure {
                let mut lines = failed;
                lines.extend(up_failed);
                crate::notify::send(state, "backup_full_partial", "Backup lengkap sebagian gagal", &format!("{summary}\n{}", lines.into_iter().take(10).collect::<Vec<_>>().join("\n"))).await;
            }
        }
    }
    // disk check: room for two more sets of this size
    if let Some(free) = v["free_bytes"].as_u64() {
        if size > 0 && free < 2 * size {
            crate::notify::send(state, "backup_disk_low", "Disk backup hampir penuh", &format!("Sisa {} di disk, set terakhir {}. Kurangi retensi lokal atau tambah disk.", human(free), human(size))).await;
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RunBody {
    scope: Option<Scope>,
}

async fn run_now(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, body: Option<Json<RunBody>>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let scope = body.and_then(|b| b.0.scope);
    let job = start_run(&state, &user.username, user.id, "manual", scope).await?;
    audit(&state, Some(&user), "backup_full.run", "", "", &client_ip(&headers, None)).await;
    Ok(Json(json!({"job_id": job})))
}

// ------------------------------------------------------------------ sets

#[derive(Debug, sqlx::FromRow)]
struct SetRow {
    id: String,
    started_at: i64,
    finished_at: Option<i64>,
    status: String,
    total_size: i64,
    items_ok: i64,
    items_failed: i64,
    manifest: Option<String>,
    uploaded: String,
    local: i64,
    verified_at: Option<i64>,
    verify_ok: Option<i64>,
    verify_detail: Option<String>,
    trigger: String,
}

const SET_COLS: &str = "id, started_at, finished_at, status, total_size, items_ok, items_failed, manifest, uploaded, local, verified_at, verify_ok, verify_detail, trigger";

fn set_json(r: &SetRow, with_manifest: bool) -> Value {
    let mut v = json!({
        "id": r.id, "started_at": r.started_at, "finished_at": r.finished_at, "status": r.status, "total_size": r.total_size,
        "items_ok": r.items_ok, "items_failed": r.items_failed, "uploaded": serde_json::from_str::<Value>(&r.uploaded).unwrap_or(json!([])),
        "local": r.local != 0, "verified_at": r.verified_at, "verify_ok": r.verify_ok.map(|x| x != 0), "trigger": r.trigger,
        "remote_only": r.local == 0,
    });
    if with_manifest {
        v["manifest"] = r.manifest.as_deref().and_then(|m| serde_json::from_str(m).ok()).unwrap_or(Value::Null);
        v["verify_detail"] = r.verify_detail.as_deref().and_then(|m| serde_json::from_str(m).ok()).unwrap_or(Value::Null);
    }
    v
}

async fn set_row(state: &AppState, id: &str) -> AppResult<SetRow> {
    fb::check_set_id(id).map_err(AppError::bad)?;
    sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {SET_COLS} FROM backup_full_sets WHERE id = ?"))).bind(id).fetch_optional(&state.db).await?.ok_or_else(|| AppError::not_found("No such backup set."))
}

/// Make the table agree with the disk: sets made or fetched outside the panel appear, removed ones lose `local`.
async fn reconcile_local(state: &AppState, actor: &str) -> AppResult<()> {
    let v = state.agent.call(actor, Op::FullBackupSets).await?;
    let disk: Vec<Value> = v["sets"].as_array().cloned().unwrap_or_default();
    let ids: Vec<String> = disk.iter().filter_map(|s| s["id"].as_str().map(str::to_string)).collect();
    let rows: Vec<(String, i64, String)> = sqlx::query_as("SELECT id, local, status FROM backup_full_sets").fetch_all(&state.db).await?;
    for (id, local, status) in &rows {
        if *local != 0 && !ids.contains(id) && status != "running" {
            sqlx::query("UPDATE backup_full_sets SET local = 0 WHERE id = ?").bind(id).execute(&state.db).await?;
        }
    }
    for s in &disk {
        let Some(id) = s["id"].as_str() else { continue };
        let m = &s["manifest"];
        let known = rows.iter().find(|r| r.0 == id);
        if m.is_null() {
            continue;
        }
        let items = m["items"].as_array().cloned().unwrap_or_default();
        let ok = items.iter().filter(|i| i["ok"] == true).count() as i64;
        match known {
            None => {
                sqlx::query("INSERT INTO backup_full_sets (id, started_at, finished_at, status, total_size, items_ok, items_failed, manifest, local, trigger) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, 'disk')")
                    .bind(id)
                    .bind(m["started_at"].as_i64().unwrap_or(0))
                    .bind(m["finished_at"].as_i64())
                    .bind(m["status"].as_str().unwrap_or("error"))
                    .bind(m["total_size"].as_i64().unwrap_or(0))
                    .bind(ok)
                    .bind(items.len() as i64 - ok)
                    .bind(m.to_string())
                    .execute(&state.db)
                    .await?;
            }
            Some((_, local, _)) if *local == 0 => {
                sqlx::query("UPDATE backup_full_sets SET local = 1, manifest = COALESCE(manifest, ?) WHERE id = ?").bind(m.to_string()).bind(id).execute(&state.db).await?;
            }
            _ => {}
        }
    }
    Ok(())
}

/// Sets on the destinations that the table does not know (e.g. after a disaster recovery).
async fn reconcile_remote(state: &AppState, actor: &str) -> AppResult<()> {
    for d in enabled_dests(state).await? {
        let did = d.id;
        let Ok(v) = state.agent.call(actor, Op::FullBackupRemoteSets { dest: d }).await else { continue };
        for s in v["sets"].as_array().cloned().unwrap_or_default() {
            let Some(id) = s["id"].as_str() else { continue };
            if s["complete"] != true {
                continue;
            }
            let idx = &s["index"];
            let cur: Option<String> = sqlx::query_scalar("SELECT uploaded FROM backup_full_sets WHERE id = ?").bind(id).fetch_optional(&state.db).await?;
            let entry = json!({"destination_id": did, "ok": true, "at": idx["finished_at"], "error": null, "size": s["size"]});
            match cur {
                None => {
                    sqlx::query("INSERT INTO backup_full_sets (id, started_at, finished_at, status, total_size, uploaded, local, trigger) VALUES (?, ?, ?, ?, ?, ?, 0, 'remote')")
                        .bind(id)
                        .bind(fb::parse_set_id(id).unwrap_or(0))
                        .bind(idx["finished_at"].as_i64())
                        .bind(serde_json::to_value(&idx["status"]).ok().and_then(|x| x.as_str().map(str::to_string)).unwrap_or_else(|| "ok".into()))
                        .bind(s["size"].as_i64().unwrap_or(0))
                        .bind(json!([entry]).to_string())
                        .execute(&state.db)
                        .await?;
                }
                Some(u) => {
                    let mut list: Vec<Value> = serde_json::from_str(&u).unwrap_or_default();
                    if !list.iter().any(|x| x["destination_id"].as_i64() == Some(did) && x["ok"] == true) {
                        list.retain(|x| x["destination_id"].as_i64() != Some(did));
                        list.push(entry);
                        sqlx::query("UPDATE backup_full_sets SET uploaded = ? WHERE id = ?").bind(Value::Array(list).to_string()).bind(id).execute(&state.db).await?;
                    }
                }
            }
        }
    }
    Ok(())
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ListQuery {
    remote: Option<u8>,
}

async fn list_sets(State(state): State<AppState>, user: CurrentUser, Query(q): Query<ListQuery>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    if !BUSY.load(Ordering::SeqCst) {
        let _ = reconcile_local(&state, &user.username).await;
    }
    if q.remote == Some(1) {
        reconcile_remote(&state, &user.username).await?;
    }
    let rows: Vec<SetRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {SET_COLS} FROM backup_full_sets ORDER BY id DESC LIMIT 500"))).fetch_all(&state.db).await?;
    Ok(Json(Value::Array(rows.iter().map(|r| set_json(r, false)).collect())))
}

async fn get_set(State(state): State<AppState>, user: CurrentUser, Path(id): Path<String>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let r = set_row(&state, &id).await?;
    Ok(Json(set_json(&r, true)))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct DeleteQuery {
    remote: Option<u8>,
}

async fn delete_set(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path(id): Path<String>, Query(q): Query<DeleteQuery>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let r = set_row(&state, &id).await?;
    if r.status == "running" {
        return Err(AppError::conflict("This set is still being written."));
    }
    let dests = if q.remote == Some(1) {
        let up: Vec<Value> = serde_json::from_str(&r.uploaded).unwrap_or_default();
        enabled_dests(&state).await?.into_iter().filter(|d| up.iter().any(|u| u["destination_id"].as_i64() == Some(d.id) && u["ok"] == true)).collect()
    } else {
        vec![]
    };
    let v = state.agent.call(&user.username, Op::FullBackupDelete { set: id.clone(), destinations: dests }).await?;
    if q.remote == Some(1) {
        for x in v["remote"].as_array().cloned().unwrap_or_default() {
            if x["ok"] == true {
                if let Some(did) = x["destination_id"].as_i64() {
                    drop_upload(&state, &id, did).await;
                }
            }
        }
    }
    sqlx::query("UPDATE backup_full_sets SET local = 0 WHERE id = ?").bind(&id).execute(&state.db).await?;
    sqlx::query("DELETE FROM backup_full_sets WHERE id = ? AND uploaded NOT LIKE '%\"ok\":true%'").bind(&id).execute(&state.db).await?;
    audit(&state, Some(&user), "backup_full.delete", &id, if q.remote == Some(1) { "local+remote" } else { "local" }, &client_ip(&headers, None)).await;
    Ok(Json(v))
}

/// Destinations holding a set (enabled ones, with a successful upload), newest first.
async fn holders(state: &AppState, r: &SetRow) -> AppResult<Vec<Dest>> {
    let up: Vec<Value> = serde_json::from_str(&r.uploaded).unwrap_or_default();
    Ok(enabled_dests(state).await?.into_iter().filter(|d| up.iter().any(|u| u["destination_id"].as_i64() == Some(d.id) && u["ok"] == true)).collect())
}

/// Bring a remote-only set to the local disk (tries every stored passphrase, newest first).
async fn fetch_local(state: &AppState, actor: &str, r: &SetRow, job: &crate::jobs::JobHandle) -> AppResult<()> {
    if r.local != 0 {
        return Ok(());
    }
    let dests = holders(state, r).await?;
    if dests.is_empty() {
        return Err(AppError::not_found("This set is neither on this server nor on an enabled destination."));
    }
    let (_, phrases) = load_config(state).await;
    let mut tries: Vec<Option<String>> = phrases.iter().rev().cloned().map(Some).collect();
    tries.push(None);
    let mut last = AppError::bad("Could not fetch the set.");
    for d in dests {
        for p in &tries {
            job.log(format!("Fetching set {} from destination #{}…", r.id, d.id));
            match state.agent.call_logged(actor, Op::FullBackupFetch { set: r.id.clone(), dest: d.clone(), passphrase: p.clone() }, Some(job.sink())).await {
                Ok(v) => {
                    sqlx::query("UPDATE backup_full_sets SET local = 1, manifest = ? WHERE id = ?").bind(v["manifest"].to_string()).bind(&r.id).execute(&state.db).await?;
                    return Ok(());
                }
                Err(e) => {
                    let wrong = e.message.contains("passphrase");
                    last = e;
                    if !wrong {
                        break;
                    }
                }
            }
        }
    }
    Err(last)
}

async fn fetch_set(State(state): State<AppState>, user: CurrentUser, Path(id): Path<String>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let r = set_row(&state, &id).await?;
    if r.local != 0 {
        return Err(AppError::conflict("This set is already on this server."));
    }
    let busy = Busy::take()?;
    let job = state.jobs.start("backup_full.fetch", user.id);
    let job_id = job.id.clone();
    let st = state.clone();
    let actor = user.username.clone();
    tokio::spawn(async move {
        let _busy = busy;
        let res = fetch_local(&st, &actor, &r, &job).await.map(|_| json!({"set_id": r.id}));
        job.finish(res);
    });
    Ok(Json(json!({"job_id": job_id})))
}

fn manifest_item(r: &SetRow, file: &str) -> AppResult<Value> {
    fb::check_item_file(file).map_err(AppError::bad)?;
    let m: Value = r.manifest.as_deref().and_then(|m| serde_json::from_str(m).ok()).ok_or_else(|| AppError::conflict("This set is only on a destination: fetch it first."))?;
    m["items"].as_array().and_then(|a| a.iter().find(|i| i["file"] == file).cloned()).ok_or_else(|| AppError::not_found("No such item in this set."))
}

async fn stream_fd(state: &AppState, actor: &str, set: Option<String>, file: &str, download_name: &str) -> AppResult<Response> {
    let (meta, fd) = state.agent.call_fd(actor, Op::FullBackupOpen { set, file: file.to_string() }).await?;
    let f = tokio::fs::File::from_std(std::fs::File::from(fd));
    let size = meta["size"].as_u64().unwrap_or(0);
    Response::builder()
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONTENT_LENGTH, size)
        .header(header::CONTENT_DISPOSITION, format!("attachment; filename=\"{download_name}\""))
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from_stream(tokio_util::io::ReaderStream::new(f)))
        .map_err(|e| AppError::internal(e.to_string()))
}

async fn download_item(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path((id, file)): Path<(String, String)>) -> AppResult<Response> {
    user.require_admin()?;
    let r = set_row(&state, &id).await?;
    if r.local == 0 {
        return Err(AppError::conflict("This set is only on a destination: fetch it first."));
    }
    if file != "manifest.json" {
        manifest_item(&r, &file)?;
    }
    audit(&state, Some(&user), "backup_full.download", &id, &file, &client_ip(&headers, None)).await;
    stream_fd(&state, &user.username, Some(id.clone()), &file, &format!("{id}-{file}")).await
}

async fn download_extract(State(state): State<AppState>, user: CurrentUser, Path(name): Path<String>) -> AppResult<Response> {
    user.require_admin()?;
    fb::check_download_name(&name).map_err(AppError::bad)?;
    stream_fd(&state, &user.username, None, &name, &name).await
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct TreeQuery {
    path: String,
}

async fn tree(State(state): State<AppState>, user: CurrentUser, Path((id, file)): Path<(String, String)>, Query(q): Query<TreeQuery>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let r = set_row(&state, &id).await?;
    if r.local == 0 {
        return Err(AppError::conflict("This set is only on a destination: fetch it first."));
    }
    manifest_item(&r, &file)?;
    let path = q.path.trim().trim_start_matches('/').to_string();
    let v = state.agent.call(&user.username, Op::FullBackupTree { set: id, file, path }).await?;
    Ok(Json(v["entries"].clone()))
}

#[derive(Deserialize)]
struct ExtractBody {
    paths: Vec<String>,
    to: String,
    folder: Option<String>,
    owner: Option<String>,
}

async fn extract(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path((id, file)): Path<(String, String)>, Json(b): Json<ExtractBody>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let r = set_row(&state, &id).await?;
    let to = match b.to.as_str() {
        "download" => ExtractTo::Download,
        "original" => ExtractTo::Original,
        "folder" => ExtractTo::Folder { owner: b.owner.clone().unwrap_or_else(|| "root".into()), folder: b.folder.clone().unwrap_or_default() },
        _ => return Err(AppError::bad("to: download, original or folder.")),
    };
    if r.local != 0 {
        manifest_item(&r, &file)?;
    }
    let op_check = Op::FullBackupExtract { set: id.clone(), file: file.clone(), paths: b.paths.clone(), to: to.clone() };
    op_check.check().map_err(AppError::bad)?;
    let job = state.jobs.start("backup_full.extract", user.id);
    let job_id = job.id.clone();
    let st = state.clone();
    let actor = user.username.clone();
    audit(&state, Some(&user), "backup_full.extract", &id, &format!("{file} → {} ({} path(s))", b.to, b.paths.len()), &client_ip(&headers, None)).await;
    tokio::spawn(async move {
        let res: AppResult<Value> = async {
            if r.local == 0 {
                let _busy = Busy::take()?;
                fetch_local(&st, &actor, &r, &job).await?;
            }
            let v = st.agent.call_logged(&actor, op_check, Some(job.sink())).await?;
            Ok(match v["download"].as_str() {
                Some(n) => json!({"download_url": format!("/api/backup-full/downloads/{n}/download"), "size": v["size"], "name": n}),
                None => v,
            })
        }
        .await;
        job.finish(res);
    });
    Ok(Json(json!({"job_id": job_id})))
}

#[derive(Deserialize)]
struct RestoreBody {
    set_id: String,
    file: String,
    mode: RestoreMode,
    new_name: Option<String>,
    confirm: String,
    mailbox: Option<String>,
}

async fn restore(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Json(b): Json<RestoreBody>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    user.refuse_token()?;
    let r = set_row(&state, &b.set_id).await?;
    let op = Op::FullBackupRestore { set: b.set_id.clone(), file: b.file.clone(), mode: b.mode, new_name: b.new_name.clone(), mailbox: b.mailbox.clone() };
    op.check().map_err(AppError::bad)?;
    let item = if r.local != 0 || r.manifest.is_some() { Some(manifest_item(&r, &b.file)?) } else { None };
    if let Some(it) = &item {
        let kind = it["kind"].as_str().unwrap_or("");
        if kind == "config" || kind == "mail-config" {
            return Err(AppError::bad("The configuration is not restored in place from the panel: download it, or use scripts/restore-server.sh on a new server."));
        }
        let name = it["name"].as_str().unwrap_or("");
        if b.confirm.trim() != name {
            return Err(AppError::bad(format!("Type \"{name}\" to confirm.")));
        }
        if b.mode == RestoreMode::New && kind == "database" {
            let n = b.new_name.as_deref().unwrap_or("");
            let taken: Option<i64> = sqlx::query_scalar("SELECT id FROM databases WHERE name = ?").bind(n).fetch_optional(&state.db).await?;
            if taken.is_some() {
                return Err(AppError::conflict(format!("A database named {n} already exists.")));
            }
        }
    }
    let job = state.jobs.start("backup_full.restore", user.id);
    let job_id = job.id.clone();
    let st = state.clone();
    let actor = user.username.clone();
    let confirm = b.confirm.clone();
    audit(&state, Some(&user), "backup_full.restore", &b.set_id, &format!("{} {:?} {}", b.file, b.mode, b.new_name.clone().unwrap_or_default()), &client_ip(&headers, None)).await;
    tokio::spawn(async move {
        let res: AppResult<Value> = async {
            if r.local == 0 {
                let _busy = Busy::take()?;
                fetch_local(&st, &actor, &r, &job).await?;
            }
            let r2 = set_row(&st, &b.set_id).await?;
            let it = manifest_item(&r2, &b.file)?;
            let name = it["name"].as_str().unwrap_or("").to_string();
            if confirm.trim() != name {
                return Err(AppError::bad(format!("Type \"{name}\" to confirm.")));
            }
            let kind = it["kind"].as_str().unwrap_or("").to_string();
            if kind == "config" || kind == "mail-config" {
                return Err(AppError::bad("The configuration is not restored in place from the panel."));
            }
            let v = st.agent.call_logged(&actor, op, Some(job.sink())).await?;
            // a database restored under a new name joins the panel with the original's owner
            if kind == "database" && b.mode == RestoreMode::New {
                let engine = it["meta"]["engine"].as_str().unwrap_or("mariadb").to_string();
                let owner: Option<i64> = sqlx::query_scalar("SELECT owner_id FROM databases WHERE engine = ? AND name = ?").bind(&engine).bind(&name).fetch_optional(&st.db).await?;
                let owner = match owner {
                    Some(o) => o,
                    None => admin_id(&st).await,
                };
                sqlx::query("INSERT INTO databases (owner_id, engine, name, note, source, created_at) VALUES (?, ?, ?, ?, 'panel', ?)")
                    .bind(owner)
                    .bind(&engine)
                    .bind(b.new_name.as_deref().unwrap_or(""))
                    .bind(format!("Restored from backup {} ({name})", b.set_id))
                    .bind(now())
                    .execute(&st.db)
                    .await?;
            }
            Ok(v)
        }
        .await;
        job.finish(res);
    });
    Ok(Json(json!({"job_id": job_id})))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct VerifyBody {
    set_id: Option<String>,
    deep: bool,
}

pub async fn start_verify(state: &AppState, actor: &str, owner_id: i64, set: Option<String>, deep: bool) -> AppResult<String> {
    if let Some(s) = &set {
        fb::check_set_id(s).map_err(AppError::bad)?;
    }
    let busy = Busy::take()?;
    let (cfg, phrases) = load_config(state).await;
    let dests = enabled_dests(state).await?;
    let job = state.jobs.start("backup_full.verify", owner_id);
    let job_id = job.id.clone();
    *current_job().lock() = Some(job_id.clone());
    let st = state.clone();
    let actor = actor.to_string();
    tokio::spawn(async move {
        let _busy = busy;
        let res = st.agent.call_logged(&actor, Op::FullBackupVerify { set, destinations: dests, deep, passphrase: phrases.last().cloned() }, Some(job.sink())).await;
        match res {
            Ok(v) => {
                let at = now();
                for l in v["local"].as_array().cloned().unwrap_or_default() {
                    if let Some(id) = l["id"].as_str() {
                        let _ = sqlx::query("UPDATE backup_full_sets SET verified_at = ?, verify_ok = ?, verify_detail = ? WHERE id = ?").bind(at).bind(l["ok"] == true).bind(l.to_string()).bind(id).execute(&st.db).await;
                    }
                }
                if deep {
                    let _ = crate::db::set_setting(&st, "backup_full_last_deep_verify", &at.to_string()).await;
                }
                if v["ok"] != true && cfg.notify.failure {
                    let mut lines: Vec<String> = Vec::new();
                    for l in v["local"].as_array().cloned().unwrap_or_default().iter().filter(|l| l["ok"] != true) {
                        lines.push(format!("lokal {}: {}", l["id"].as_str().unwrap_or(""), l["errors"].as_array().map(|e| e.iter().filter_map(|x| x.as_str()).take(3).collect::<Vec<_>>().join("; ")).unwrap_or_default()));
                    }
                    for r in v["remote"].as_array().cloned().unwrap_or_default().iter().filter(|l| l["ok"] != true) {
                        lines.push(format!("tujuan #{}: {}", r["destination_id"], r["errors"].as_array().map(|e| e.iter().filter_map(|x| x.as_str()).take(3).collect::<Vec<_>>().join("; ")).unwrap_or_default()));
                    }
                    crate::notify::send(&st, "backup_verify_failed", "Verifikasi backup menemukan masalah", &lines.into_iter().take(10).collect::<Vec<_>>().join("\n")).await;
                }
                job.done(v);
            }
            Err(e) => {
                if cfg.notify.failure {
                    crate::notify::send(&st, "backup_verify_failed", "Verifikasi backup gagal", &e.message).await;
                }
                job.fail(e.message);
            }
        }
    });
    Ok(job_id)
}

async fn verify(State(state): State<AppState>, user: CurrentUser, body: Option<Json<VerifyBody>>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let b = body.map(|b| b.0).unwrap_or_default();
    let job = start_verify(&state, &user.username, user.id, b.set_id, b.deep).await?;
    Ok(Json(json!({"job_id": job})))
}

// ------------------------------------------------------------------ scheduler

/// A full backup, verification or fetch is running (the automatic reboot and the Redis migration wait for it).
pub fn busy() -> bool {
    BUSY.load(Ordering::SeqCst)
}

/// Daily run, weekly verification (a download test of the newest remote set every 4 weeks), missed-backup alert.
pub fn spawn(state: AppState) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
        let mut last_missed_check = 0i64;
        loop {
            tick.tick().await;
            let t = now();
            let minute = t - t % 60;
            let (cfg, _) = load_config(&state).await;
            let Some(wib) = chrono::DateTime::from_timestamp(minute + fb::WIB_OFFSET, 0) else { continue };
            let last: i64 = crate::db::setting(&state, "backup_full_last_minute").await.and_then(|v| v.parse().ok()).unwrap_or(0);
            if cfg.enabled && last < minute && crate::cronexpr::parse(&cfg.schedule).is_some_and(|s| s.matches(wib)) {
                let _ = crate::db::set_setting(&state, "backup_full_last_minute", &minute.to_string()).await;
                let admin = admin_id(&state).await;
                if let Err(e) = start_run(&state, "scheduler", admin, "schedule", None).await {
                    tracing::warn!("scheduled full backup: {}", e.message);
                    if cfg.notify.failure {
                        crate::notify::send(&state, "backup_full_failed", "Backup lengkap tidak berjalan", &e.message).await;
                    }
                }
            }
            let lastv: i64 = crate::db::setting(&state, "backup_full_last_verify_minute").await.and_then(|v| v.parse().ok()).unwrap_or(0);
            if cfg.enabled && lastv < minute && crate::cronexpr::parse(&cfg.verify_schedule).is_some_and(|s| s.matches(wib)) {
                let _ = crate::db::set_setting(&state, "backup_full_last_verify_minute", &minute.to_string()).await;
                let deep_last: i64 = crate::db::setting(&state, "backup_full_last_deep_verify").await.and_then(|v| v.parse().ok()).unwrap_or(0);
                let deep = t - deep_last > 27 * 86400 && !enabled_dests(&state).await.unwrap_or_default().is_empty();
                let admin = admin_id(&state).await;
                if let Err(e) = start_verify(&state, "scheduler", admin, None, deep).await {
                    tracing::warn!("scheduled backup verification: {}", e.message);
                }
            }
            if cfg.enabled && t - last_missed_check >= 3600 {
                last_missed_check = t;
                check_missed(&state).await;
            }
        }
    });
}

async fn check_missed(state: &AppState) {
    let since: i64 = sqlx::query_scalar("SELECT updated_at FROM backup_full_config WHERE id = 1").fetch_optional(&state.db).await.ok().flatten().unwrap_or(0);
    let last = last_ok_set(state).await.map(|l| l.1);
    let reference = last.unwrap_or(since);
    if reference == 0 || now() - reference < 36 * 3600 {
        return;
    }
    let alerted: i64 = crate::db::setting(state, "backup_full_missed_alert").await.and_then(|v| v.parse().ok()).unwrap_or(0);
    if now() - alerted < 24 * 3600 {
        return;
    }
    let _ = crate::db::set_setting(state, "backup_full_missed_alert", &now().to_string()).await;
    let hours = (now() - reference) / 3600;
    let body = match last {
        Some(_) => format!("Backup lengkap terakhir yang berhasil {hours} jam lalu."),
        None => "Belum ada backup lengkap yang berhasil.".to_string(),
    };
    crate::notify::send(state, "backup_missed", "Backup terlewat", &body).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_defaults_and_checks() {
        let c = FullConfig::default();
        assert!(c.check().is_ok());
        assert_eq!(c.schedule, "0 2 * * *");
        assert_eq!(c.retention, Gfs { daily: 7, weekly: 4, monthly: 6 });
        let mut bad = c.clone();
        bad.schedule = "61 * * * *".into();
        assert!(bad.check().is_err());
        let mut bad = c.clone();
        bad.level = 30;
        assert!(bad.check().is_err());
        // partial JSON keeps the other defaults
        let p: FullConfig = serde_json::from_str(r#"{"enabled": false, "scope": {"mail": false}}"#).unwrap();
        assert!(!p.enabled && !p.scope.mail && p.scope.sites && p.encryption);
    }

    #[test]
    fn schedule_in_wib() {
        // 02:00 WIB = 19:00 UTC the day before
        let s = crate::cronexpr::parse("0 2 * * *").unwrap();
        let utc = fb::days_from_civil(2026, 12, 4) * 86400 + 19 * 3600;
        let wib = chrono::DateTime::from_timestamp(utc + fb::WIB_OFFSET, 0).unwrap();
        assert!(s.matches(wib));
        let runs = crate::cronexpr::parse("0 2 * * *").unwrap().next_runs(utc - 60 + fb::WIB_OFFSET, 1);
        assert_eq!(runs[0] - fb::WIB_OFFSET, utc);
    }

    #[test]
    fn secret_hint() {
        assert_eq!(hint("abcdefgh"), "…efgh");
        assert_eq!(hint("ab"), "…");
    }
}
