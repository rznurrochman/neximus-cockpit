//! Phase 12 F14: disk cleanup (agent for files, the Docker API for images/volumes/build cache) and the move of the
//! aaPanel Redis to redis-server 7.4 (scheduled in the 01:00–02:00 WIB window). Also the background work of F1:
//! the automatic reboot, the "server is back" report, the daily health watch.
use crate::auth::{self, CurrentUser};
use crate::error::{AppError, AppResult};
use crate::routes::health::{log_maintenance, schedule_reboot};
use crate::state::AppState;
use axum::extract::State;
use axum::routing::{get, post};
use axum::{Json, Router};
use cockpit_proto::maintenance::{self as m, CleanupItem};
use cockpit_proto::platform::{self, AutoUpdates, Feature, PkgMgr};
use cockpit_proto::Op;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::time::Duration;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/maintenance/cleanup", get(cleanup_get).post(cleanup_post))
        .route("/api/maintenance/cleanup/schedule", get(schedule_get).put(schedule_put))
        .route("/api/maintenance/redis", get(redis_get))
        .route("/api/maintenance/redis/schedule", post(redis_schedule).delete(redis_unschedule))
        .route("/api/maintenance/redis/run", post(redis_run))
        .route("/api/maintenance/redis/rollback", post(redis_rollback))
}

fn now() -> i64 {
    crate::util::now()
}

/// Label and description of the package cache category per package manager.
pub fn pkg_cache_texts(p: PkgMgr) -> (&'static str, &'static str) {
    match p {
        PkgMgr::Apt => ("Cache paket apt", "Paket .deb yang sudah terpasang."),
        PkgMgr::Dnf => ("Cache paket dnf", "Paket .rpm yang sudah terpasang."),
        PkgMgr::Pacman => ("Cache paket pacman", "Versi paket lama di cache pacman (versi terbaru tetap disimpan)."),
    }
}

/// The aaPanel Redis move (packages.redis.io, apt): Debian/Ubuntu only.
fn redis_supported() -> AppResult<()> {
    if platform::host().supports(Feature::RedisMigration) {
        Ok(())
    } else {
        Err(AppError::bad("The Redis migration is for Debian/Ubuntu servers migrated from aaPanel only."))
    }
}

fn gb(b: u64) -> String {
    if b >= 1 << 30 {
        format!("{:.1} GB", b as f64 / (1u64 << 30) as f64)
    } else {
        format!("{:.0} MB", b as f64 / (1u64 << 20) as f64)
    }
}

// ------------------------------------------------------------------ cleanup scan

#[derive(Debug, Clone, Serialize)]
struct Item {
    id: String,
    label: String,
    bytes: u64,
    path: Option<String>,
    command: String,
}

#[derive(Debug, Clone, Serialize)]
struct Category {
    id: &'static str,
    label: &'static str,
    description: &'static str,
    bytes: u64,
    safe: bool,
    default_selected: bool,
    refuse_token: bool,
    items: Vec<Item>,
}

fn category(id: &'static str, label: &'static str, description: &'static str, safe: bool, default_selected: bool, refuse_token: bool, items: Vec<Item>) -> Category {
    Category { id, label, description, bytes: items.iter().map(|i| i.bytes).sum(), safe, default_selected, refuse_token, items }
}

/// What the job does for one item id.
#[derive(Debug, Clone)]
enum Action {
    Agent(CleanupItem),
    /// a per-item backup older than 90 days: its file, then its row
    OldBackup { id: i64, path: String },
    DockerDangling,
    DockerBuildCache,
    DockerImage(String),
    DockerVolume(String),
}

fn needs_login(id: &str) -> bool {
    id.starts_with("docker_volume:") || id.starts_with("old_backup:") || id.starts_with("path:/var/lib/neximus/backups/")
}

fn str_of(v: &Value, k: &str) -> String {
    v[k].as_str().unwrap_or("").to_string()
}

struct Scan {
    view: Value,
    actions: HashMap<String, Action>,
}

async fn docker_usage(state: &AppState) -> Option<Value> {
    let d = state.docker.as_ref()?;
    let df = d.df(None).await.ok()?;
    serde_json::to_value(df).ok()
}

/// Volumes referenced by any container (running or stopped): never offered, never removed.
async fn referenced_volumes(state: &AppState) -> AppResult<HashSet<String>> {
    let Some(d) = state.docker.as_ref() else { return Ok(HashSet::new()) };
    let list = d.list_containers(Some(bollard::query_parameters::ListContainersOptions { all: true, ..Default::default() })).await?;
    let mut out = HashSet::new();
    for c in list {
        let v = serde_json::to_value(c).unwrap_or_default();
        for mnt in v["Mounts"].as_array().cloned().unwrap_or_default() {
            if let Some(n) = mnt["Name"].as_str() {
                out.insert(n.to_string());
            }
        }
    }
    Ok(out)
}

async fn images_in_use(state: &AppState) -> AppResult<HashSet<String>> {
    let Some(d) = state.docker.as_ref() else { return Ok(HashSet::new()) };
    let list = d.list_containers(Some(bollard::query_parameters::ListContainersOptions { all: true, ..Default::default() })).await?;
    Ok(list.into_iter().filter_map(|c| c.image_id).collect())
}

/// (id, kind, file_name, owner username, schedule_id, size, created_at)
type BackupRow = (i64, String, String, String, Option<i64>, i64, i64);

async fn scan(state: &AppState) -> AppResult<Scan> {
    let rows: Vec<BackupRow> = sqlx::query_as(
        "SELECT b.id, b.kind, b.file_name, u.username, b.schedule_id, b.size, b.created_at FROM backups b JOIN users u ON u.id = b.owner_id",
    )
    .fetch_all(&state.db)
    .await?;
    let dir_of = |kind: &str, user: &str| if kind == "stack" { "root".to_string() } else { user.to_string() };
    let known: Vec<String> = rows.iter().map(|r| format!("{}/{}", dir_of(&r.1, &r.3), r.2)).collect();
    let mut owners: Vec<String> = sqlx::query_scalar("SELECT username FROM users").fetch_all(&state.db).await?;
    owners.push("root".into());
    let a = state.agent.call("maintenance", Op::CleanupScan { known_backups: known, owners }).await?;
    let mut actions: HashMap<String, Action> = HashMap::new();
    let mut cats: Vec<Category> = Vec::new();

    // Docker
    let df = docker_usage(state).await;
    let mut docker_images_bytes = 0u64;
    let mut build_bytes = 0u64;
    let mut volumes_bytes = 0u64;
    if let Some(df) = &df {
        let images = df["Images"].as_array().cloned().unwrap_or_default();
        let dangling: Vec<&Value> = images.iter().filter(|i| i["RepoTags"].as_array().map(|t| t.is_empty() || t.iter().all(|x| x == "<none>:<none>")).unwrap_or(true)).collect();
        let dangling_bytes: u64 = dangling.iter().filter(|i| i["Containers"].as_i64().unwrap_or(0) == 0).map(|i| i["Size"].as_u64().unwrap_or(0)).sum();
        if dangling_bytes > 0 {
            actions.insert("docker_dangling".into(), Action::DockerDangling);
            cats.push(category(
                "docker_dangling",
                "Image Docker menggantung",
                "Lapisan image tanpa nama yang tidak dipakai container mana pun.",
                true,
                true,
                false,
                vec![Item { id: "docker_dangling".into(), label: format!("{} image", dangling.len()), bytes: dangling_bytes, path: None, command: "docker image prune".into() }],
            ));
        }
        let mut unused = Vec::new();
        for i in &images {
            let tags: Vec<String> = i["RepoTags"].as_array().map(|t| t.iter().filter_map(|x| x.as_str()).filter(|x| *x != "<none>:<none>").map(str::to_string).collect()).unwrap_or_default();
            if tags.is_empty() || i["Containers"].as_i64().unwrap_or(1) != 0 {
                continue;
            }
            let id = str_of(i, "Id");
            let bytes = i["Size"].as_u64().unwrap_or(0);
            docker_images_bytes += bytes;
            let item_id = format!("docker_image:{id}");
            actions.insert(item_id.clone(), Action::DockerImage(id.clone()));
            unused.push(Item { id: item_id, label: tags.join(", "), bytes, path: None, command: format!("docker image rm {}", tags[0]) });
        }
        if !unused.is_empty() {
            cats.push(category("docker_unused_images", "Image Docker tidak terpakai", "Image bernama yang tidak dipakai container mana pun (termasuk yang berhenti). Bisa diunduh ulang.", false, false, false, unused));
        }
        build_bytes = df["BuildCache"].as_array().map(|b| b.iter().filter(|c| c["InUse"] != Value::Bool(true)).map(|c| c["Size"].as_u64().unwrap_or(0)).sum()).unwrap_or(0);
        if build_bytes > 0 {
            actions.insert("docker_build_cache".into(), Action::DockerBuildCache);
            cats.push(category(
                "docker_build_cache",
                "Cache build Docker",
                "Sisa proses docker build; dibuat ulang saat build berikutnya.",
                true,
                true,
                false,
                vec![Item { id: "docker_build_cache".into(), label: "Build cache".into(), bytes: build_bytes, path: None, command: "docker builder prune".into() }],
            ));
        }
        let referenced = referenced_volumes(state).await.unwrap_or_default();
        let mut vols = Vec::new();
        for v in df["Volumes"].as_array().cloned().unwrap_or_default() {
            let name = str_of(&v, "Name");
            if name.is_empty() || referenced.contains(&name) || v["UsageData"]["RefCount"].as_i64().unwrap_or(1) != 0 {
                continue;
            }
            let bytes = v["UsageData"]["Size"].as_u64().unwrap_or(0);
            volumes_bytes += bytes;
            let item_id = format!("docker_volume:{name}");
            actions.insert(item_id.clone(), Action::DockerVolume(name.clone()));
            vols.push(Item { id: item_id, label: name.clone(), bytes, path: None, command: format!("docker volume rm {name}") });
        }
        if !vols.is_empty() {
            cats.push(category(
                "docker_unused_volumes",
                "Volume Docker tidak terpakai",
                "Volume yang tidak dirujuk container mana pun. Isinya data: periksa dulu, tidak bisa dikembalikan kecuali ada di backup.",
                false,
                false,
                true,
                vols,
            ));
        }
    }

    // system
    let journal = a["journal_bytes"].as_u64().unwrap_or(0);
    if journal > 200 << 20 {
        actions.insert("journal".into(), Action::Agent(CleanupItem::Journal { keep_mb: 200 }));
        cats.push(category(
            "journal",
            "Journal systemd",
            "Log sistem lama; 200 MB terbaru disimpan.",
            true,
            true,
            false,
            vec![Item { id: "journal".into(), label: format!("{} terpakai", gb(journal)), bytes: journal - (200 << 20), path: None, command: "journalctl --vacuum-size=200M".into() }],
        ));
    }
    let rotated = a["rotated"]["bytes"].as_u64().unwrap_or(0);
    if rotated > 0 {
        actions.insert("rotated_logs".into(), Action::Agent(CleanupItem::RotatedLogs { days: 7 }));
        cats.push(category(
            "rotated_logs",
            "Log terotasi lama",
            "Arsip log di /var/log yang lebih tua dari 7 hari.",
            true,
            true,
            false,
            vec![Item {
                id: "rotated_logs".into(),
                label: format!("{} file", a["rotated"]["count"].as_u64().unwrap_or(0)),
                bytes: rotated,
                path: Some("/var/log".into()),
                command: "find /var/log -type f -name '*.gz' -o -name '*.[0-9]' -mtime +7 -delete".into(),
            }],
        ));
    }
    let apt = a["apt_bytes"].as_u64().unwrap_or(0);
    if apt > 0 {
        // the platform's package cache (id and wire name kept: "apt_cache")
        let (label, desc) = pkg_cache_texts(platform::host().pkg());
        let dir = a["pkg_cache"]["path"].as_str().unwrap_or("/var/cache/apt/archives").to_string();
        let command = a["pkg_cache"]["command"].as_str().unwrap_or("apt-get clean").to_string();
        actions.insert("apt_cache".into(), Action::Agent(CleanupItem::AptCache));
        cats.push(category("apt_cache", label, desc, true, true, false, vec![Item { id: "apt_cache".into(), label: dir.clone(), bytes: apt, path: Some(dir), command }]));
    }
    let mut by_cat: HashMap<String, Vec<Item>> = HashMap::new();
    for p in a["paths"].as_array().cloned().unwrap_or_default() {
        let path = str_of(&p, "path");
        if m::cleanup_path(&path).is_err() {
            continue;
        }
        let id = format!("path:{path}");
        actions.insert(id.clone(), Action::Agent(CleanupItem::Path { path: path.clone() }));
        let cat = str_of(&p, "category");
        let verb = if cat == "caches" { "kosongkan" } else { "rm -rf" };
        by_cat.entry(cat).or_default().push(Item { id, label: path.clone(), bytes: p["bytes"].as_u64().unwrap_or(0), path: Some(path.clone()), command: format!("{verb} {path}") });
    }
    for (cat, label, desc, safe, sel, refuse) in [
        ("leftovers", "Sisa restore & deploy", "Folder *.before-restore-*, binary *.prev, folder deploy dan salinan database panel yang lebih tua dari 14 hari.", false, false, false),
        ("caches", "Cache web", "Cache nginx/LSCache; diisi ulang otomatis saat situs dibuka.", true, false, false),
        ("orphan_backups", "Backup tanpa catatan", "File di folder backup yang tidak tercatat di panel.", false, false, true),
    ] {
        if let Some(items) = by_cat.remove(cat) {
            cats.push(category(cat, label, desc, safe, sel, refuse, items));
        }
    }
    // per-item backups older than 90 days that no schedule keeps
    let cutoff = now() - 90 * 86400;
    let mut old = Vec::new();
    for (id, kind, file, user, schedule, size, created) in &rows {
        if schedule.is_some() || *created >= cutoff {
            continue;
        }
        let path = format!("{}/{}/{}", cockpit_proto::paths::BACKUP_DIR, dir_of(kind, user), file);
        if m::cleanup_path(&path).is_err() {
            continue;
        }
        let item_id = format!("old_backup:{id}");
        actions.insert(item_id.clone(), Action::OldBackup { id: *id, path: path.clone() });
        old.push(Item { id: item_id, label: format!("{file} ({user})"), bytes: (*size).max(0) as u64, path: Some(path.clone()), command: format!("rm {path}") });
    }
    if !old.is_empty() {
        cats.push(category("old_item_backups", "Backup per-item > 90 hari", "Backup manual lama yang tidak dijaga jadwal mana pun.", false, false, true, old));
    }
    let total: u64 = cats.iter().map(|c| c.bytes).sum();
    let view = json!({
        "generated_at": now(),
        "total_bytes": total,
        "categories": cats,
        "largest_files": a["largest"],
        "tenants": a["tenants"],
        "docker": { "images_bytes": docker_images_bytes, "build_cache_bytes": build_bytes, "volumes_bytes": volumes_bytes, "available": df.is_some() },
    });
    Ok(Scan { view, actions })
}

async fn cleanup_get(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require_admin()?;
    Ok(Json(scan(&state).await?.view))
}

#[derive(Deserialize)]
struct RunBody {
    items: Vec<String>,
}

/// Run the chosen items; the answer is {freed_bytes, done, failed}.
async fn run_cleanup(state: &AppState, actor: &str, chosen: Vec<(String, Action)>, job: Option<&crate::jobs::JobHandle>) -> Value {
    let log = |l: String| {
        if let Some(j) = job {
            j.log(l);
        }
    };
    let mut freed = 0u64;
    let mut done = Vec::new();
    let mut failed = Vec::new();
    let mut agent_items: Vec<(String, CleanupItem)> = Vec::new();
    let mut old_rows: Vec<(String, i64, String)> = Vec::new();
    for (id, a) in chosen {
        match a {
            Action::Agent(i) => agent_items.push((id, i)),
            Action::OldBackup { id: row, path } => old_rows.push((id, row, path)),
            Action::DockerDangling | Action::DockerBuildCache | Action::DockerImage(_) | Action::DockerVolume(_) => {
                let Some(d) = state.docker.as_ref() else {
                    failed.push(json!({ "id": id, "error": "Docker is not reachable." }));
                    continue;
                };
                let r: Result<u64, String> = match &a {
                    Action::DockerDangling => {
                        log("docker image prune (dangling)".into());
                        let mut f: HashMap<&str, Vec<&str>> = HashMap::new();
                        f.insert("dangling", vec!["true"]);
                        d.prune_images(Some(bollard::query_parameters::PruneImagesOptionsBuilder::new().filters(&f).build()))
                            .await
                            .map(|r| r.space_reclaimed.unwrap_or(0).max(0) as u64)
                            .map_err(|e| e.to_string())
                    }
                    Action::DockerBuildCache => {
                        log("docker builder prune".into());
                        d.prune_build(None::<bollard::query_parameters::PruneBuildOptions>).await.map(|r| r.space_reclaimed.unwrap_or(0).max(0) as u64).map_err(|e| e.to_string())
                    }
                    Action::DockerImage(img) => {
                        let used = images_in_use(state).await.unwrap_or_default();
                        if used.contains(img) {
                            Err("A container uses this image now.".into())
                        } else {
                            log(format!("docker image rm {img}"));
                            let size = d.inspect_image(img, None::<bollard::query_parameters::InspectImageOptions>).await.ok().and_then(|i| i.size).unwrap_or(0).max(0) as u64;
                            d.remove_image(img, None::<bollard::query_parameters::RemoveImageOptions>, None).await.map(|_| size).map_err(|e| e.to_string())
                        }
                    }
                    Action::DockerVolume(name) => {
                        let refs = referenced_volumes(state).await.unwrap_or_default();
                        if refs.contains(name) {
                            Err("A container refers to this volume now: kept.".into())
                        } else {
                            log(format!("docker volume rm {name}"));
                            d.remove_volume(name, None::<bollard::query_parameters::RemoveVolumeOptions>).await.map(|_| 0).map_err(|e| e.to_string())
                        }
                    }
                    Action::Agent(_) | Action::OldBackup { .. } => unreachable!(),
                };
                match r {
                    Ok(b) => {
                        freed += b;
                        done.push(json!({ "id": id, "freed_bytes": b }));
                    }
                    Err(e) => failed.push(json!({ "id": id, "error": e })),
                }
            }
        }
    }
    let mut items: Vec<CleanupItem> = agent_items.iter().map(|(_, i)| i.clone()).collect();
    items.extend(old_rows.iter().map(|(_, _, p)| CleanupItem::Path { path: p.clone() }));
    if !items.is_empty() {
        let sink = job.map(|j| j.sink());
        match state.agent.call_logged(actor, Op::CleanupRun { items }, sink).await {
            Ok(r) => {
                freed += r["freed_bytes"].as_u64().unwrap_or(0);
                let ok: Vec<Value> = r["done"].as_array().cloned().unwrap_or_default();
                let done_paths: HashSet<String> = ok.iter().filter_map(|d| d["item"]["path"].as_str().map(str::to_string)).collect();
                for (id, i) in &agent_items {
                    let matched = match i {
                        CleanupItem::Path { path } => done_paths.contains(path),
                        other => ok.iter().any(|d| serde_json::from_value::<CleanupItem>(d["item"].clone()).ok().as_ref() == Some(other)),
                    };
                    if matched {
                        done.push(json!({ "id": id }));
                    } else {
                        failed.push(json!({ "id": id, "error": "not removed" }));
                    }
                }
                for (id, row, path) in &old_rows {
                    if done_paths.contains(path) {
                        let _ = sqlx::query("DELETE FROM backups WHERE id = ?").bind(row).execute(&state.db).await;
                        done.push(json!({ "id": id }));
                    } else {
                        failed.push(json!({ "id": id, "error": "not removed" }));
                    }
                }
            }
            Err(e) => {
                for (id, _) in &agent_items {
                    failed.push(json!({ "id": id, "error": e.to_string() }));
                }
                for (id, _, _) in &old_rows {
                    failed.push(json!({ "id": id, "error": e.to_string() }));
                }
            }
        }
    }
    json!({ "freed_bytes": freed, "done": done, "failed": failed })
}

async fn cleanup_post(State(state): State<AppState>, user: CurrentUser, Json(b): Json<RunBody>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    if b.items.is_empty() || b.items.len() > 500 {
        return Err(AppError::bad("Choose 1-500 items."));
    }
    if b.items.iter().any(|i| needs_login(i)) {
        user.refuse_token()?;
    }
    let s = scan(&state).await?;
    let mut chosen = Vec::new();
    for id in &b.items {
        match s.actions.get(id) {
            Some(a) => chosen.push((id.clone(), a.clone())),
            None => return Err(AppError::bad(format!("\"{id}\" is no longer offered: scan again."))),
        }
    }
    let job = state.jobs.start("maintenance.cleanup", user.id);
    let id = job.id.clone();
    auth::audit(&state, Some(&user), "maintenance.cleanup", &format!("{} item(s)", chosen.len()), &b.items.join(" ").chars().take(1000).collect::<String>(), "").await;
    let actor = user.username.clone();
    tokio::spawn(async move {
        let r = run_cleanup(&state, &actor, chosen, Some(&job)).await;
        let freed = r["freed_bytes"].as_u64().unwrap_or(0);
        job.log(format!("Freed {}", gb(freed)));
        log_maintenance(&state, "cleanup", "ok", &format!("manual by {actor}"), Some(freed as i64)).await;
        job.done(r);
    });
    Ok(Json(json!({ "job_id": id })))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct CleanupSchedule {
    pub enabled: bool,
    pub time: String,
    pub items: Vec<String>,
}

impl Default for CleanupSchedule {
    fn default() -> Self {
        CleanupSchedule { enabled: false, time: "04:30".into(), items: vec!["journal".into(), "apt_cache".into(), "docker_dangling".into()] }
    }
}

const SAFE_SCHEDULED: &[&str] = &["journal", "apt_cache", "docker_dangling", "rotated_logs"];

async fn load_schedule(state: &AppState) -> CleanupSchedule {
    crate::db::setting(state, "cleanup_schedule").await.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

async fn schedule_get(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require_admin()?;
    Ok(Json(json!(load_schedule(&state).await)))
}

async fn schedule_put(State(state): State<AppState>, user: CurrentUser, Json(b): Json<CleanupSchedule>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    if m::hhmm(&b.time).is_none() {
        return Err(AppError::bad("Time: HH:MM (WIB)."));
    }
    if b.items.iter().any(|i| !SAFE_SCHEDULED.contains(&i.as_str())) {
        return Err(AppError::bad(format!("Only these can run on a schedule: {}.", SAFE_SCHEDULED.join(", "))));
    }
    crate::db::set_setting(&state, "cleanup_schedule", &serde_json::to_string(&b).unwrap_or_default()).await?;
    auth::audit(&state, Some(&user), "maintenance.cleanup_schedule", if b.enabled { "on" } else { "off" }, &format!("{} {}", b.time, b.items.join(",")), "").await;
    Ok(Json(json!(b)))
}

// ------------------------------------------------------------------ Redis migration

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Migration {
    /// idle | scheduled | running | done | failed | rolled_back
    pub state: String,
    pub scheduled_at: Option<i64>,
    pub started_at: Option<i64>,
    pub finished_at: Option<i64>,
    pub error: Option<String>,
    pub job_id: Option<String>,
    pub keys_before: Option<u64>,
    pub keys_after: Option<u64>,
    pub version: Option<String>,
    pub old_removed_at: Option<i64>,
    pub old_backup: Option<String>,
}

pub async fn load_migration(state: &AppState) -> Migration {
    let mut m: Migration = crate::db::setting(state, "redis_migration").await.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
    if m.state.is_empty() {
        m.state = "idle".into();
    }
    m
}

async fn save_migration(state: &AppState, m: &Migration) -> AppResult<()> {
    crate::db::set_setting(state, "redis_migration", &serde_json::to_string(m).unwrap_or_default()).await?;
    Ok(())
}

/// The 01:00–02:00 WIB window: a start must fall in 01:00–01:50.
pub fn in_window(t: i64) -> bool {
    (60..110).contains(&m::wib_minute(t))
}

/// Default start: the next 01:00 WIB.
pub fn next_window(now: i64) -> i64 {
    m::next_wib(now, 60)
}

pub async fn schedule_migration(state: &AppState, at: Option<i64>) -> AppResult<Migration> {
    redis_supported()?;
    let mut mig = load_migration(state).await;
    if mig.state == "running" {
        return Err(AppError::conflict("The migration is running."));
    }
    if mig.state == "done" {
        return Err(AppError::conflict("Redis was already migrated."));
    }
    let at = at.unwrap_or_else(|| next_window(now()));
    if at <= now() || !in_window(at) {
        return Err(AppError::bad("The migration runs between 01:00 and 01:50 WIB, in the future."));
    }
    mig.state = "scheduled".into();
    mig.scheduled_at = Some(at);
    mig.error = None;
    save_migration(state, &mig).await?;
    Ok(mig)
}

pub async fn unschedule_migration(state: &AppState) -> AppResult<Migration> {
    let mut mig = load_migration(state).await;
    if mig.state != "scheduled" {
        return Err(AppError::conflict("No migration is scheduled."));
    }
    mig.state = "idle".into();
    mig.scheduled_at = None;
    save_migration(state, &mig).await?;
    Ok(mig)
}

async fn redis_view(state: &AppState) -> AppResult<Value> {
    if redis_supported().is_err() {
        return Ok(json!({ "supported": false }));
    }
    let a = state.agent.call("maintenance", Op::RedisStatus).await?;
    let mig = load_migration(state).await;
    Ok(json!({ "old": a["old"], "new": a["new"], "agent_state": a["state"], "migration": mig, "window": { "from": "01:00", "to": "02:00" } }))
}

async fn redis_get(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require_admin()?;
    Ok(Json(redis_view(&state).await?))
}

#[derive(Deserialize, Default)]
struct ScheduleBody {
    at: Option<i64>,
}

async fn redis_schedule(State(state): State<AppState>, user: CurrentUser, body: Option<Json<ScheduleBody>>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    user.refuse_token()?;
    let at = body.and_then(|b| b.0.at);
    let mig = schedule_migration(&state, at).await?;
    auth::audit(&state, Some(&user), "maintenance.redis_schedule", &mig.scheduled_at.unwrap_or(0).to_string(), "", "").await;
    Ok(Json(redis_view(&state).await?))
}

async fn redis_unschedule(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require_admin()?;
    user.refuse_token()?;
    unschedule_migration(&state).await?;
    auth::audit(&state, Some(&user), "maintenance.redis_unschedule", "", "", "").await;
    Ok(Json(redis_view(&state).await?))
}

#[derive(Deserialize)]
struct Confirm {
    confirm: String,
}

static REDIS_RUNNING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn redis_busy() -> bool {
    REDIS_RUNNING.load(std::sync::atomic::Ordering::SeqCst)
}

/// Start the migration as a job (from the endpoint or the scheduler).
pub async fn start_migration(state: &AppState, actor: &str, owner_id: i64) -> AppResult<String> {
    redis_supported()?;
    if REDIS_RUNNING.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return Err(AppError::conflict("The Redis migration is already running."));
    }
    let mut mig = load_migration(state).await;
    if mig.state == "done" {
        REDIS_RUNNING.store(false, std::sync::atomic::Ordering::SeqCst);
        return Err(AppError::conflict("Redis was already migrated."));
    }
    let job = state.jobs.start("maintenance.redis", owner_id);
    let id = job.id.clone();
    mig.state = "running".into();
    mig.started_at = Some(now());
    mig.finished_at = None;
    mig.error = None;
    mig.job_id = Some(id.clone());
    save_migration(state, &mig).await?;
    crate::notify::send(state, "redis_migration", "Migrasi Redis dimulai", "Redis aaPanel dipindah ke redis-server 7.4 (jeda beberapa detik untuk rspamd).").await;
    let (st, actor) = (state.clone(), actor.to_string());
    tokio::spawn(async move {
        let r = st.agent.call_logged(&actor, Op::RedisMigrate, Some(job.sink())).await;
        let mut mig = load_migration(&st).await;
        mig.finished_at = Some(now());
        match &r {
            Ok(v) => {
                mig.state = "done".into();
                mig.keys_before = v["state"]["keys_before"].as_u64();
                mig.keys_after = v["state"]["keys_after"].as_u64();
                mig.version = v["state"]["version"].as_str().map(str::to_string);
                let body = format!("redis-server {} aktif, {} dari {} key dipindah, jeda ±{} detik. Folder lama dihapus otomatis setelah 7 hari.",
                    mig.version.clone().unwrap_or_default(), mig.keys_after.unwrap_or(0), mig.keys_before.unwrap_or(0), v["downtime_s"].as_i64().unwrap_or(0));
                crate::notify::send(&st, "redis_migration", "Migrasi Redis selesai", &body).await;
                log_maintenance(&st, "redis_migration", "ok", &body, None).await;
            }
            Err(e) => {
                let msg = e.to_string();
                mig.state = if msg.contains("Rolled back") { "rolled_back".into() } else { "failed".into() };
                mig.error = Some(msg.clone());
                crate::notify::send(&st, "redis_migration", "Migrasi Redis gagal", &msg).await;
                log_maintenance(&st, "redis_migration", &mig.state, &msg, None).await;
            }
        }
        let _ = save_migration(&st, &mig).await;
        REDIS_RUNNING.store(false, std::sync::atomic::Ordering::SeqCst);
        job.finish(r);
    });
    Ok(id)
}

async fn redis_run(State(state): State<AppState>, user: CurrentUser, Json(b): Json<Confirm>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    user.refuse_token()?;
    if b.confirm != "redis" {
        return Err(AppError::bad("Type \"redis\" to confirm."));
    }
    let id = start_migration(&state, &user.username, user.id).await?;
    auth::audit(&state, Some(&user), "maintenance.redis_run", "", "", "").await;
    Ok(Json(json!({ "job_id": id })))
}

async fn redis_rollback(State(state): State<AppState>, user: CurrentUser, Json(b): Json<Confirm>) -> AppResult<Json<Value>> {
    redis_supported()?;
    user.require_admin()?;
    user.refuse_token()?;
    if b.confirm != "redis" {
        return Err(AppError::bad("Type \"redis\" to confirm."));
    }
    if REDIS_RUNNING.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return Err(AppError::conflict("The Redis migration is running."));
    }
    let job = state.jobs.start("maintenance.redis", user.id);
    let id = job.id.clone();
    auth::audit(&state, Some(&user), "maintenance.redis_rollback", "", "", "").await;
    let (st, actor) = (state.clone(), user.username.clone());
    tokio::spawn(async move {
        let r = st.agent.call_logged(&actor, Op::RedisRollback, Some(job.sink())).await;
        if r.is_ok() {
            let mut mig = load_migration(&st).await;
            mig.state = "rolled_back".into();
            mig.finished_at = Some(now());
            mig.error = Some("Rolled back by an administrator.".into());
            let _ = save_migration(&st, &mig).await;
            crate::notify::send(&st, "redis_migration", "Redis dikembalikan ke aaPanel", &format!("Rollback oleh {actor}.")).await;
        }
        log_maintenance(&st, "redis_migration", if r.is_ok() { "rolled_back" } else { "error" }, "rollback", None).await;
        REDIS_RUNNING.store(false, std::sync::atomic::Ordering::SeqCst);
        job.finish(r);
    });
    Ok(Json(json!({ "job_id": id })))
}

// ------------------------------------------------------------------ CLI (root on the server: `neximus redis-migration ...`)

async fn cli_audit(state: &AppState, action: &str, detail: &str) {
    let _ = sqlx::query("INSERT INTO audit_log (user_id, username, action, target, detail, ip, created_at) VALUES (NULL, 'root', ?, 'redis', ?, 'cli', ?)")
        .bind(action)
        .bind(detail)
        .bind(now())
        .execute(&state.db)
        .await;
}

pub async fn cli_status(state: &AppState) -> anyhow::Result<Value> {
    let mut v = json!({ "migration": load_migration(state).await });
    if let Ok(a) = state.agent.call("cli", Op::RedisStatus).await {
        v["old"] = a["old"].clone();
        v["new"] = a["new"].clone();
    }
    Ok(v)
}

pub async fn cli_schedule(state: &AppState, at: Option<i64>) -> anyhow::Result<Value> {
    let mig = schedule_migration(state, at).await.map_err(|e| anyhow::anyhow!(e.to_string()))?;
    cli_audit(state, "maintenance.redis_schedule", &mig.scheduled_at.unwrap_or(0).to_string()).await;
    Ok(json!(mig))
}

pub async fn cli_cancel(state: &AppState) -> anyhow::Result<Value> {
    let mig = unschedule_migration(state).await.map_err(|e| anyhow::anyhow!(e.to_string()))?;
    cli_audit(state, "maintenance.redis_unschedule", "").await;
    Ok(json!(mig))
}

// ------------------------------------------------------------------ background work

/// Owner decision (6 Dec 2026): security updates stay automatic but the critical packages are held back. Applied
/// once (the first start after the upgrade); later changes come from the health center.
async fn apply_default_unattended(state: &AppState) {
    // CentOS Stream / Arch: check + notify only, nothing to switch on
    if crate::db::setting(state, "unattended_blacklist").await.is_some() || platform::host().auto_updates() == AutoUpdates::NotifyOnly {
        return;
    }
    let list = crate::routes::health::default_blacklist();
    match state.agent.call("maintenance", Op::UnattendedConfig { enabled: true, blacklist: list.clone() }).await {
        Ok(_) => {
            let _ = crate::db::set_setting(state, "unattended_blacklist", &serde_json::to_string(&list).unwrap_or_default()).await;
            let what = if platform::host().auto_updates() == AutoUpdates::DnfAutomatic { "dnf-automatic" } else { "unattended-upgrades" };
            log_maintenance(state, "security_updates", "ok", &format!("default {what} policy applied (critical packages held)"), None).await;
        }
        Err(e) => tracing::warn!("unattended-upgrades policy: {e}"),
    }
}

pub fn spawn(state: AppState) {
    tokio::spawn(async move {
        // as soon as the agent answers (an installer restarting the panel within 30 s used to leave the default
        // unapplied until the next quiet start)
        tokio::time::sleep(Duration::from_secs(3)).await;
        for _ in 0..30 {
            if state.agent.call("maintenance", Op::Ping).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        apply_default_unattended(&state).await;
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        let mut last_health = 0i64;
        loop {
            tick.tick().await;
            if let Err(e) = reboot_report(&state).await {
                tracing::warn!("reboot report: {e}");
            }
            if let Err(e) = auto_reboot(&state).await {
                tracing::warn!("automatic reboot: {e}");
            }
            if let Err(e) = scheduled_migration(&state).await {
                tracing::warn!("redis migration schedule: {e}");
            }
            if let Err(e) = remove_old_redis(&state).await {
                tracing::warn!("old redis cleanup: {e}");
            }
            if let Err(e) = scheduled_cleanup(&state).await {
                tracing::warn!("scheduled cleanup: {e}");
            }
            if let Err(e) = notify_updates(&state).await {
                tracing::warn!("update notification: {e}");
            }
            if now() - last_health >= 1800 {
                last_health = now();
                if let Err(e) = health_watch(&state).await {
                    tracing::warn!("health watch: {e}");
                }
            }
        }
    });
}

async fn set_json(state: &AppState, key: &str, v: Value) {
    let _ = crate::db::set_setting(state, key, &v.to_string()).await;
}

/// After the reboot: "server is back" with uptime, failed services and the score. No reboot 30 min after the
/// planned time: report that too.
async fn reboot_report(state: &AppState) -> AppResult<()> {
    let Some(pending) = crate::db::setting(state, "reboot_pending").await.and_then(|s| serde_json::from_str::<Value>(&s).ok()) else { return Ok(()) };
    let at = pending["at"].as_i64().unwrap_or(0);
    let before = pending["boot_id"].as_str().unwrap_or("").to_string();
    let p = crate::routes::health::probe(state).await?;
    let boot = p["boot_id"].as_str().unwrap_or("").to_string();
    if !boot.is_empty() && boot != before {
        // give services a minute to come up before judging them
        if p["uptime_s"].as_i64().unwrap_or(0) < 90 {
            return Ok(());
        }
        let report = crate::routes::health::report(state).await.ok();
        let down = report
            .as_ref()
            .and_then(|r| r["checks"].as_array().cloned())
            .unwrap_or_default()
            .into_iter()
            .find(|c| c["id"] == "services" && c["level"] != "ok")
            .map(|c| c["detail"].as_str().unwrap_or("").to_string());
        let score = report.as_ref().and_then(|r| r["score"].as_u64()).unwrap_or(0);
        let still = p["reboot_required"].as_bool().unwrap_or(false);
        let body = format!(
            "Uptime {} menit. {}Skor kesehatan {score}.{}",
            p["uptime_s"].as_i64().unwrap_or(0) / 60,
            match &down {
                Some(d) => format!("Layanan mati: {d}. "),
                None => "Semua layanan berjalan. ".into(),
            },
            if still { " Masih ada paket yang meminta reboot." } else { "" }
        );
        crate::notify::send(state, "reboot_done", "Server kembali online setelah reboot", &body).await;
        set_json(state, "reboot_last", json!({ "at": now(), "status": "done", "detail": body })).await;
        log_maintenance(state, "reboot", "ok", &body, None).await;
        sqlx::query("DELETE FROM settings WHERE key = 'reboot_pending'").execute(&state.db).await?;
    } else if now() > at + 1800 {
        let body = "Reboot dijadwalkan tetapi server tidak reboot dalam 30 menit.".to_string();
        crate::notify::send(state, "reboot_done", "Reboot tidak terjadi", &body).await;
        set_json(state, "reboot_last", json!({ "at": now(), "status": "failed", "detail": body })).await;
        log_maintenance(state, "reboot", "error", &body, None).await;
        sqlx::query("DELETE FROM settings WHERE key = 'reboot_pending'").execute(&state.db).await?;
    }
    Ok(())
}

/// Something that must not be cut by a reboot.
fn busy_reason(state: &AppState, apt_busy: bool) -> Option<String> {
    if crate::routes::backup_full::busy() {
        return Some("backup lengkap / verifikasi berjalan".into());
    }
    if redis_busy() {
        return Some("migrasi Redis berjalan".into());
    }
    if apt_busy {
        return Some(match platform::host().pkg() {
            PkgMgr::Apt => "apt/dpkg berjalan",
            PkgMgr::Dnf => "dnf/rpm berjalan",
            PkgMgr::Pacman => "pacman berjalan",
        }
        .into());
    }
    let kinds = state.jobs.running_kinds();
    kinds
        .iter()
        .find(|k| k.contains("restore") || k.starts_with("backup") || k.starts_with("database.") || k.starts_with("package.") || k.starts_with("system.") || k == &"maintenance.redis" || k.starts_with("resource.transfer"))
        .map(|k| format!("job {k} berjalan"))
}

/// Decision of the automatic reboot for this minute (pure, tested).
#[derive(Debug, PartialEq)]
pub enum RebootStep {
    Nothing,
    /// the day is done (no reboot needed, or it happened)
    MarkDay,
    Postpone(String),
    GiveUp(String),
    Reboot,
}

pub fn reboot_step(now: i64, target_min: u32, checked_day: Option<i64>, required: bool, busy: Option<String>) -> RebootStep {
    let minute = m::wib_minute(now);
    let day = m::wib_day(now);
    if checked_day == Some(day) {
        return RebootStep::Nothing;
    }
    // window: from the chosen time for two hours (no wrap past midnight handled: the window ends at 23:59)
    let end = (target_min + 120).min(24 * 60);
    if minute < target_min || minute >= end {
        return RebootStep::Nothing;
    }
    if !required {
        return RebootStep::MarkDay;
    }
    match busy {
        Some(b) if minute + 15 >= end => RebootStep::GiveUp(b),
        Some(b) => RebootStep::Postpone(b),
        None => RebootStep::Reboot,
    }
}

async fn auto_reboot(state: &AppState) -> AppResult<()> {
    if crate::db::setting(state, "reboot_auto").await.as_deref() == Some("0") {
        return Ok(());
    }
    if crate::db::setting(state, "reboot_pending").await.is_some() {
        return Ok(());
    }
    let target = crate::db::setting(state, "reboot_time").await.and_then(|t| m::hhmm(&t)).unwrap_or(180);
    let checked: Option<i64> = crate::db::setting(state, "reboot_checked_day").await.and_then(|s| s.parse().ok());
    let t = now();
    // only ask the agent inside the window
    let minute = m::wib_minute(t);
    if checked == Some(m::wib_day(t)) || minute < target || minute >= (target + 120).min(1440) {
        return Ok(());
    }
    if let Some(next) = crate::db::setting(state, "reboot_next_try").await.and_then(|s| s.parse::<i64>().ok()) {
        if t < next {
            return Ok(());
        }
    }
    let p = crate::routes::health::probe(state).await?;
    let required = p["reboot_required"].as_bool().unwrap_or(false);
    let busy = busy_reason(state, p["apt_busy"].as_bool().unwrap_or(false));
    let day = m::wib_day(t).to_string();
    match reboot_step(t, target, checked, required, busy) {
        RebootStep::Nothing => {}
        RebootStep::MarkDay => {
            crate::db::set_setting(state, "reboot_checked_day", &day).await?;
        }
        RebootStep::Postpone(why) => {
            crate::db::set_setting(state, "reboot_next_try", &(t + 15 * 60).to_string()).await?;
            log_maintenance(state, "reboot", "postponed", &why, None).await;
        }
        RebootStep::GiveUp(why) => {
            crate::db::set_setting(state, "reboot_checked_day", &day).await?;
            let body = format!("Ditunda ke besok: {why}.");
            crate::notify::send(state, "reboot_scheduled", "Reboot otomatis ditunda", &body).await;
            set_json(state, "reboot_last", json!({ "at": t, "status": "postponed", "detail": body })).await;
            log_maintenance(state, "reboot", "skipped", &body, None).await;
        }
        RebootStep::Reboot => {
            crate::db::set_setting(state, "reboot_checked_day", &day).await?;
            let pkgs: Vec<String> = serde_json::from_value(p["reboot_packages"].clone()).unwrap_or_default();
            let body = format!("Reboot otomatis untuk menyelesaikan update{}. Situs, mail, dan container mati ±1–2 menit.", if pkgs.is_empty() { String::new() } else { format!(" ({})", pkgs.join(", ")) });
            crate::notify::send(state, "reboot_scheduled", "Server reboot dalam 5 menit", &body).await;
            schedule_reboot(state, "auto-reboot", 300).await?;
            set_json(state, "reboot_last", json!({ "at": t, "status": "scheduled", "detail": body })).await;
            log_maintenance(state, "reboot", "scheduled", &body, None).await;
        }
    }
    Ok(())
}

/// Start a scheduled migration inside its window; outside the window it moves to the next night.
async fn scheduled_migration(state: &AppState) -> AppResult<()> {
    if redis_supported().is_err() {
        return Ok(());
    }
    let mut mig = load_migration(state).await;
    if mig.state != "scheduled" {
        return Ok(());
    }
    let Some(at) = mig.scheduled_at else { return Ok(()) };
    let t = now();
    if t < at {
        return Ok(());
    }
    if !in_window(t) {
        let next = next_window(t);
        mig.scheduled_at = Some(next);
        save_migration(state, &mig).await?;
        crate::notify::send(state, "redis_migration", "Migrasi Redis dipindah ke malam berikutnya", "Tidak sempat dimulai sebelum 01:50 WIB.").await;
        log_maintenance(state, "redis_migration", "postponed", "window missed", None).await;
        return Ok(());
    }
    let p = crate::routes::health::probe(state).await?;
    if busy_reason(state, p["apt_busy"].as_bool().unwrap_or(false)).is_some() {
        return Ok(()); // try again next minute
    }
    start_migration(state, "scheduler", 0).await?;
    Ok(())
}

/// Seven days after a good migration: archive and remove /www/server/redis.
async fn remove_old_redis(state: &AppState) -> AppResult<()> {
    if redis_supported().is_err() {
        return Ok(());
    }
    let mut mig = load_migration(state).await;
    if mig.state != "done" || mig.old_removed_at.is_some() {
        return Ok(());
    }
    let Some(done) = mig.finished_at else { return Ok(()) };
    if now() < done + 7 * 86400 {
        return Ok(());
    }
    // once an hour at most
    let last: i64 = crate::db::setting(state, "redis_remove_try").await.and_then(|s| s.parse().ok()).unwrap_or(0);
    if now() - last < 3600 {
        return Ok(());
    }
    crate::db::set_setting(state, "redis_remove_try", &now().to_string()).await?;
    let st = state.agent.call("maintenance", Op::ServiceStatus { services: vec!["redis-server".into(), "rspamd".into()] }).await?;
    let all_active = st.as_array().map(|a| a.iter().all(|s| s["active"] == "active")).unwrap_or(false);
    if !all_active {
        return Ok(());
    }
    match state.agent.call("maintenance", Op::RedisRemoveOld).await {
        Ok(v) => {
            mig.old_removed_at = Some(now());
            mig.old_backup = v["archive"].as_str().map(str::to_string);
            save_migration(state, &mig).await?;
            let body = format!("/www/server/redis dihapus; arsip disimpan di {}.", mig.old_backup.clone().unwrap_or_default());
            crate::notify::send(state, "redis_migration", "Folder Redis aaPanel dihapus", &body).await;
            log_maintenance(state, "redis_remove_old", "ok", &body, None).await;
        }
        Err(e) => log_maintenance(state, "redis_remove_old", "error", &e.to_string(), None).await,
    }
    Ok(())
}

async fn scheduled_cleanup(state: &AppState) -> AppResult<()> {
    let s = load_schedule(state).await;
    if !s.enabled {
        return Ok(());
    }
    let Some(target) = m::hhmm(&s.time) else { return Ok(()) };
    let t = now();
    let day = m::wib_day(t).to_string();
    if m::wib_minute(t) != target || crate::db::setting(state, "cleanup_last_day").await.as_deref() == Some(day.as_str()) {
        return Ok(());
    }
    crate::db::set_setting(state, "cleanup_last_day", &day).await?;
    let scan = scan(state).await?;
    let chosen: Vec<(String, Action)> = s.items.iter().filter(|i| SAFE_SCHEDULED.contains(&i.as_str())).filter_map(|i| scan.actions.get(i).map(|a| (i.clone(), a.clone()))).collect();
    if chosen.is_empty() {
        return Ok(());
    }
    let r = run_cleanup(state, "cleanup-schedule", chosen, None).await;
    let freed = r["freed_bytes"].as_u64().unwrap_or(0);
    log_maintenance(state, "cleanup", "ok", "schedule", Some(freed as i64)).await;
    if freed > 0 {
        crate::notify::send(state, "disk_cleanup", "Pembersihan disk terjadwal", &format!("{} dibebaskan.", gb(freed))).await;
    }
    Ok(())
}

/// CentOS Stream / Arch (check + notify only): once a day from 09:00 WIB, a Telegram message when the pending
/// updates changed since the last message (Arch: security fixes first).
async fn notify_updates(state: &AppState) -> AppResult<()> {
    if platform::host().auto_updates() != AutoUpdates::NotifyOnly {
        return Ok(());
    }
    let t = now();
    let day = m::wib_day(t).to_string();
    if m::wib_minute(t) < 9 * 60 || crate::db::setting(state, "updates_notified_day").await.as_deref() == Some(day.as_str()) {
        return Ok(());
    }
    crate::db::set_setting(state, "updates_notified_day", &day).await?;
    let p = crate::routes::health::probe(state).await?;
    let pending: Vec<m::Upgradable> = serde_json::from_value(p["pending"].clone()).unwrap_or_default();
    let Some((title, body, key)) = update_message(&pending) else { return Ok(()) };
    if crate::db::setting(state, "updates_notified_set").await.as_deref() == Some(key.as_str()) {
        return Ok(());
    }
    crate::db::set_setting(state, "updates_notified_set", &key).await?;
    crate::notify::send(state, "health_degraded", &title, &body).await;
    log_maintenance(state, "updates_check", "ok", &body, None).await;
    Ok(())
}

/// The daily message about pending updates (pure, tested): (title, body, a key of the set).
pub fn update_message(pending: &[m::Upgradable]) -> Option<(String, String, String)> {
    if pending.is_empty() {
        return None;
    }
    let mut names: Vec<&str> = pending.iter().map(|u| u.package.as_str()).collect();
    names.sort();
    let key = names.join(" ");
    let sec: Vec<&str> = pending.iter().filter(|u| u.security).map(|u| u.package.as_str()).collect();
    let show = |v: &[&str]| {
        let mut s = v.iter().take(10).copied().collect::<Vec<_>>().join(", ");
        if v.len() > 10 {
            s.push_str(&format!(" (+{})", v.len() - 10));
        }
        s
    };
    let title = if sec.is_empty() { format!("{} update paket tersedia", pending.len()) } else { format!("{} paket rentan menunggu update", sec.len()) };
    let mut body = String::new();
    if !sec.is_empty() {
        body.push_str(&format!("Perbaikan keamanan: {}.\n", show(&sec)));
    }
    body.push_str(&format!("Semua update ({}): {}.\nPlatform ini hanya mengecek dan memberi tahu; update dari panel: Layanan → Paket.", pending.len(), show(&names)));
    Some((title, body, key))
}

/// Once a day when the score is below 70.
async fn health_watch(state: &AppState) -> AppResult<()> {
    let r = crate::routes::health::report(state).await?;
    let score = r["score"].as_u64().unwrap_or(100);
    let day = m::wib_day(now()).to_string();
    if score >= 70 || crate::db::setting(state, "health_notified_day").await.as_deref() == Some(day.as_str()) {
        return Ok(());
    }
    let bad: Vec<String> = r["checks"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter(|c| c["level"] != "ok")
        .map(|c| format!("• {}", c["title"].as_str().unwrap_or("")))
        .collect();
    crate::notify::send(state, "health_degraded", &format!("Skor kesehatan server {score}"), &bad.join("\n")).await;
    crate::db::set_setting(state, "health_notified_day", &day).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // 2026-12-06 00:00 UTC = 07:00 WIB
    const T0: i64 = 1_796_515_200;

    fn at_wib(h: i64, mi: i64) -> i64 {
        // same WIB day as T0 (06 Dec), hh:mm WIB
        T0 - 7 * 3600 + h * 3600 + mi * 60
    }

    #[test]
    fn reboot_window_logic() {
        let day = m::wib_day(at_wib(3, 0));
        assert_eq!(reboot_step(at_wib(2, 59), 180, None, true, None), RebootStep::Nothing);
        assert_eq!(reboot_step(at_wib(3, 0), 180, None, true, None), RebootStep::Reboot);
        assert_eq!(reboot_step(at_wib(3, 0), 180, None, false, None), RebootStep::MarkDay);
        assert_eq!(reboot_step(at_wib(3, 0), 180, Some(day), true, None), RebootStep::Nothing);
        assert_eq!(reboot_step(at_wib(3, 10), 180, None, true, Some("backup".into())), RebootStep::Postpone("backup".into()));
        assert_eq!(reboot_step(at_wib(4, 50), 180, None, true, Some("apt".into())), RebootStep::GiveUp("apt".into()));
        assert_eq!(reboot_step(at_wib(5, 0), 180, None, true, None), RebootStep::Nothing);
        // the day before is not today
        assert_eq!(reboot_step(at_wib(3, 0), 180, Some(day - 1), true, None), RebootStep::Reboot);
    }

    #[test]
    fn migration_window() {
        assert!(in_window(at_wib(1, 0)));
        assert!(in_window(at_wib(1, 49)));
        assert!(!in_window(at_wib(1, 50)));
        assert!(!in_window(at_wib(0, 59)));
        let next = next_window(at_wib(7, 0));
        assert_eq!(m::wib_minute(next), 60);
        assert!(next > at_wib(7, 0) && next - at_wib(7, 0) < 86400);
        assert!(in_window(next));
    }

    #[test]
    fn token_rules() {
        assert!(needs_login("docker_volume:x"));
        assert!(needs_login("old_backup:3"));
        assert!(needs_login("path:/var/lib/neximus/backups/andi/a.tar.zst"));
        assert!(!needs_login("journal"));
        assert!(!needs_login("path:/var/cache/nginx/fastcgi"));
    }

    #[test]
    fn update_messages() {
        let u = |p: &str, sec: bool| m::Upgradable { package: p.into(), version: "1".into(), suites: vec![], security: sec, held: false };
        assert_eq!(update_message(&[]), None);
        let (t, b, k) = update_message(&[u("openssl", true), u("bash", false)]).unwrap();
        assert_eq!(t, "1 paket rentan menunggu update");
        assert!(b.starts_with("Perbaikan keamanan: openssl."));
        assert_eq!(k, "bash openssl");
        let (t, _, _) = update_message(&[u("bash", false)]).unwrap();
        assert_eq!(t, "1 update paket tersedia");
        assert_eq!(pkg_cache_texts(PkgMgr::Apt), ("Cache paket apt", "Paket .deb yang sudah terpasang."));
    }
}
