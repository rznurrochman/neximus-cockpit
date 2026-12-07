//! Cloudflare DNS: saved API tokens (encrypted), zones, records, and pointing a site's domains at this server.
//! Endpoints as in NeximusAgentCoder src/access/cf.rs (Bearer token, v4 API, {success, errors, result}).
//! Phase 12 / F7: validated records of every common type, conflict warnings, bulk changes, BIND export/import with a
//! preview, the zone's change history, and finding the account/zone that holds a domain.
use crate::auth::{self, CurrentUser, Feature};
use crate::dnsx::records::{self, Rec, RecordInput};
use crate::dnsx::zonefile;
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use axum::extract::{Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::OnceLock;

const API: &str = "https://api.cloudflare.com/client/v4";

/// The API base; tests point it at a local mock.
fn api_base() -> String {
    #[cfg(test)]
    if let Some(u) = test_support::BASE.get() {
        return u.clone();
    }
    API.to_string()
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/cloudflare", get(list).post(create))
        .route("/api/cloudflare/match", get(match_domain))
        .route("/api/cloudflare/point", post(point))
        .route("/api/cloudflare/{id}", axum::routing::delete(remove))
        .route("/api/cloudflare/{id}/zones", get(zones).post(add_zone))
        .route("/api/cloudflare/{id}/zones/{zone}/records", get(records).post(add_record))
        .route("/api/cloudflare/{id}/zones/{zone}/records/conflicts", get(conflicts))
        .route("/api/cloudflare/{id}/zones/{zone}/records/bulk", post(bulk))
        .route("/api/cloudflare/{id}/zones/{zone}/records/{rid}", put(update_record).delete(delete_record))
        .route("/api/cloudflare/{id}/zones/{zone}/export", get(export))
        .route("/api/cloudflare/{id}/zones/{zone}/import", post(import))
        .route("/api/cloudflare/{id}/zones/{zone}/history", get(history))
}

fn build_client() -> reqwest::Client {
    reqwest::Client::builder().timeout(std::time::Duration::from_secs(25)).user_agent("neximus-cockpit").build().expect("http client")
}

fn http() -> reqwest::Client {
    // tests run one tokio runtime per test: a pooled connection from a finished runtime would fail
    if cfg!(test) {
        return build_client();
    }
    static C: OnceLock<reqwest::Client> = OnceLock::new();
    C.get_or_init(build_client).clone()
}

fn envelope_error(v: &Value, status: u16) -> String {
    let errs: Vec<String> = v["errors"]
        .as_array()
        .map(|a| a.iter().map(|e| format!("{} ({})", e["message"].as_str().unwrap_or("?"), e["code"].as_i64().unwrap_or(0))).collect())
        .unwrap_or_default();
    if errs.is_empty() {
        format!("Cloudflare answered HTTP {status}.")
    } else {
        format!("Cloudflare: {}", errs.join("; "))
    }
}

/// One API call; the `result` of the envelope.
pub async fn call(token: &str, method: reqwest::Method, path: &str, body: Option<Value>) -> AppResult<Value> {
    let mut req = http().request(method, format!("{}{path}", api_base())).bearer_auth(token);
    if let Some(b) = body {
        req = req.json(&b);
    }
    let res = req.send().await.map_err(|e| AppError::new(StatusCode::BAD_GATEWAY, format!("Cloudflare is not reachable: {e}")))?;
    let status = res.status().as_u16();
    let v: Value = res.json().await.unwrap_or(Value::Null);
    if status >= 400 || v["success"] == json!(false) {
        return Err(AppError::new(StatusCode::BAD_GATEWAY, envelope_error(&v, status)));
    }
    Ok(v["result"].clone())
}

/// The decrypted token of a saved config the caller may use.
pub async fn token(state: &AppState, user: &CurrentUser, id: i64) -> AppResult<String> {
    let row: (i64, String) = sqlx::query_as("SELECT owner_id, api_token_enc FROM cloudflare_configs WHERE id = ?").bind(id).fetch_one(&state.db).await?;
    user.check_owner(row.0)?;
    Ok(state.vault.decrypt(&row.1)?)
}

async fn list(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require(Feature::ProxySsl)?;
    let rows: Vec<(i64, i64, String, String, Option<String>, i64)> =
        sqlx::query_as("SELECT id, owner_id, label, api_token_enc, account_id, created_at FROM cloudflare_configs WHERE (?1 IS NULL OR owner_id = ?1) ORDER BY label")
            .bind(user.list_scope(None))
            .fetch_all(&state.db)
            .await?;
    let mut out = Vec::new();
    for r in rows {
        let hint = state.vault.decrypt(&r.3).map(|t| format!("…{}", &t[t.len().saturating_sub(4)..])).unwrap_or_else(|_| "?".into());
        out.push(json!({"id": r.0, "owner_id": r.1, "owner": crate::usage::username(&state, r.1).await?, "label": r.2, "account_id": r.4, "created_at": r.5, "token_hint": hint}));
    }
    Ok(Json(Value::Array(out)))
}

#[derive(Deserialize)]
struct CreateBody {
    label: String,
    api_token: String,
    owner_id: Option<i64>,
}

async fn create(State(state): State<AppState>, user: CurrentUser, Json(b): Json<CreateBody>) -> AppResult<Json<Value>> {
    user.require(Feature::ProxySsl)?;
    let token = b.api_token.trim().to_string();
    if token.is_empty() || token.len() > 200 || !token.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
        return Err(AppError::bad("That does not look like a Cloudflare API token."));
    }
    let label = b.label.trim();
    if label.is_empty() || label.len() > 60 {
        return Err(AppError::bad("Label: 1-60 characters."));
    }
    let verify = call(&token, reqwest::Method::GET, "/user/tokens/verify", None).await?;
    if verify["status"].as_str() != Some("active") {
        return Err(AppError::bad("This token is not active."));
    }
    let accounts = call(&token, reqwest::Method::GET, "/accounts?per_page=50", None).await.unwrap_or(Value::Null);
    let account_id = accounts.as_array().and_then(|a| a.first()).and_then(|a| a["id"].as_str()).map(String::from);
    let owner_id = user.owner_for_create(b.owner_id);
    let id = sqlx::query("INSERT INTO cloudflare_configs (owner_id, label, api_token_enc, account_id, created_at) VALUES (?, ?, ?, ?, ?)")
        .bind(owner_id)
        .bind(label)
        .bind(state.vault.encrypt(&token))
        .bind(&account_id)
        .bind(crate::util::now())
        .execute(&state.db)
        .await?
        .last_insert_rowid();
    auth::audit(&state, Some(&user), "cloudflare.add", label, "", "").await;
    Ok(Json(json!({"id": id, "owner_id": owner_id, "label": label, "account_id": account_id, "token_hint": format!("…{}", &token[token.len().saturating_sub(4)..])})))
}

async fn remove(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<StatusCode> {
    user.require(Feature::ProxySsl)?;
    let owner: i64 = sqlx::query_scalar("SELECT owner_id FROM cloudflare_configs WHERE id = ?").bind(id).fetch_one(&state.db).await?;
    user.check_owner(owner)?;
    sqlx::query("DELETE FROM cloudflare_configs WHERE id = ?").bind(id).execute(&state.db).await?;
    auth::audit(&state, Some(&user), "cloudflare.delete", &id.to_string(), "", "").await;
    Ok(StatusCode::NO_CONTENT)
}

async fn all_zones(token: &str) -> AppResult<Vec<Value>> {
    let mut out = Vec::new();
    for page in 1..=20 {
        let v = call(token, reqwest::Method::GET, &format!("/zones?per_page=50&page={page}"), None).await?;
        let a = v.as_array().cloned().unwrap_or_default();
        let n = a.len();
        out.extend(a);
        if n < 50 {
            break;
        }
    }
    Ok(out)
}

async fn zones(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<Json<Value>> {
    user.require(Feature::ProxySsl)?;
    let t = token(&state, &user, id).await?;
    let z = all_zones(&t).await?;
    Ok(Json(json!(z.iter().map(|z| json!({"id": z["id"], "name": z["name"], "status": z["status"], "name_servers": z["name_servers"]})).collect::<Vec<_>>())))
}

#[derive(Deserialize)]
struct ZoneBody {
    name: String,
}

async fn add_zone(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>, Json(b): Json<ZoneBody>) -> AppResult<Json<Value>> {
    user.require(Feature::ProxySsl)?;
    cockpit_proto::validate::domain(&b.name).map_err(AppError::bad)?;
    let t = token(&state, &user, id).await?;
    let account: Option<String> = sqlx::query_scalar("SELECT account_id FROM cloudflare_configs WHERE id = ?").bind(id).fetch_one(&state.db).await?;
    let account = account.ok_or_else(|| AppError::bad("This token cannot see an account (it needs Zone:Edit on the account)."))?;
    let z = call(&t, reqwest::Method::POST, "/zones", Some(json!({"name": b.name, "account": {"id": account}, "type": "full"}))).await?;
    auth::audit(&state, Some(&user), "cloudflare.zone_add", &b.name, "", "").await;
    Ok(Json(json!({"id": z["id"], "name": z["name"], "status": z["status"], "name_servers": z["name_servers"]})))
}

fn zone_id_ok(z: &str) -> AppResult<()> {
    if z.is_empty() || z.len() > 64 || !z.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(AppError::bad("Bad zone id."));
    }
    Ok(())
}

/// The zone's name (one API call).
async fn zone_name(t: &str, zone: &str) -> AppResult<String> {
    let z = call(t, reqwest::Method::GET, &format!("/zones/{zone}"), None).await?;
    z["name"].as_str().map(records::norm_name).ok_or_else(|| AppError::new(StatusCode::BAD_GATEWAY, "Cloudflare did not return the zone's name."))
}

/// Every record of a zone (raw Cloudflare objects).
pub async fn list_raw(t: &str, zone: &str) -> AppResult<Vec<Value>> {
    let mut out = Vec::new();
    for page in 1..=50 {
        let v = call(t, reqwest::Method::GET, &format!("/zones/{zone}/dns_records?per_page=100&page={page}"), None).await?;
        let a = v.as_array().cloned().unwrap_or_default();
        let n = a.len();
        out.extend(a);
        if n < 100 {
            break;
        }
    }
    Ok(out)
}

pub async fn list_recs(t: &str, zone: &str) -> AppResult<Vec<Rec>> {
    Ok(list_raw(t, zone).await?.iter().map(Rec::from_cf).collect())
}

/// Token + zone name after the usual checks.
async fn open_zone(state: &AppState, user: &CurrentUser, id: i64, zone: &str) -> AppResult<(String, String)> {
    user.require(Feature::ProxySsl)?;
    zone_id_ok(zone)?;
    let t = token(state, user, id).await?;
    let name = zone_name(&t, zone).await?;
    Ok((t, name))
}

#[derive(Deserialize, Default)]
struct ListQ {
    q: Option<String>,
    #[serde(rename = "type")]
    typ: Option<String>,
}

async fn records(State(state): State<AppState>, user: CurrentUser, Path((id, zone)): Path<(i64, String)>, Query(f): Query<ListQ>) -> AppResult<Json<Value>> {
    user.require(Feature::ProxySsl)?;
    zone_id_ok(&zone)?;
    let t = token(&state, &user, id).await?;
    let recs = list_recs(&t, &zone).await?;
    let warn = records::warnings_by_id(&records::conflicts(&recs));
    let q = f.q.as_deref().map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());
    let typ = f.typ.as_deref().map(|s| s.trim().to_ascii_uppercase()).filter(|s| !s.is_empty());
    let out: Vec<Value> = recs
        .iter()
        .filter(|r| typ.as_deref().is_none_or(|t| r.typ == t))
        .filter(|r| q.as_deref().is_none_or(|q| r.name.contains(q) || r.content.to_ascii_lowercase().contains(q)))
        .map(|r| {
            let mut v = r.to_json();
            v["warnings"] = json!(warn.get(&r.id).cloned().unwrap_or_default());
            v
        })
        .collect();
    Ok(Json(Value::Array(out)))
}

async fn conflicts(State(state): State<AppState>, user: CurrentUser, Path((id, zone)): Path<(i64, String)>) -> AppResult<Json<Value>> {
    user.require(Feature::ProxySsl)?;
    zone_id_ok(&zone)?;
    let t = token(&state, &user, id).await?;
    Ok(Json(json!(records::conflicts(&list_recs(&t, &zone).await?))))
}

fn detail(zone: &str, v: &Value) -> String {
    format!("zone={zone} {} {}", v["type"].as_str().unwrap_or(""), v["content"].as_str().unwrap_or(""))
}

/// Records with the same name (for the CNAME rule).
async fn same_name(t: &str, zone: &str, name: &str) -> AppResult<Vec<Rec>> {
    let v = call(t, reqwest::Method::GET, &format!("/zones/{zone}/dns_records?per_page=100&name={name}"), None).await?;
    Ok(v.as_array().map(|a| a.iter().map(Rec::from_cf).collect()).unwrap_or_default())
}

async fn add_record(State(state): State<AppState>, user: CurrentUser, Path((id, zone)): Path<(i64, String)>, Json(b): Json<RecordInput>) -> AppResult<Json<Value>> {
    let (t, zname) = open_zone(&state, &user, id, &zone).await?;
    let body = records::to_cf(&b, Some(&zname)).map_err(AppError::bad)?;
    if let Some(m) = records::blocks(&body, &same_name(&t, &zone, body["name"].as_str().unwrap_or("")).await?, None) {
        return Err(AppError::conflict(m));
    }
    let r = call(&t, reqwest::Method::POST, &format!("/zones/{zone}/dns_records"), Some(body.clone())).await?;
    auth::audit(&state, Some(&user), "dns.record_add", body["name"].as_str().unwrap_or(""), &detail(&zone, &body), "").await;
    Ok(Json(Rec::from_cf(&r).to_json()))
}

async fn update_record(State(state): State<AppState>, user: CurrentUser, Path((id, zone, rid)): Path<(i64, String, String)>, Json(b): Json<RecordInput>) -> AppResult<Json<Value>> {
    zone_id_ok(&rid)?;
    let (t, zname) = open_zone(&state, &user, id, &zone).await?;
    let body = records::to_cf(&b, Some(&zname)).map_err(AppError::bad)?;
    if let Some(m) = records::blocks(&body, &same_name(&t, &zone, body["name"].as_str().unwrap_or("")).await?, Some(&rid)) {
        return Err(AppError::conflict(m));
    }
    let r = call(&t, reqwest::Method::PUT, &format!("/zones/{zone}/dns_records/{rid}"), Some(body.clone())).await?;
    auth::audit(&state, Some(&user), "dns.record_update", body["name"].as_str().unwrap_or(""), &detail(&zone, &body), "").await;
    Ok(Json(Rec::from_cf(&r).to_json()))
}

async fn delete_record(State(state): State<AppState>, user: CurrentUser, Path((id, zone, rid)): Path<(i64, String, String)>) -> AppResult<StatusCode> {
    user.require(Feature::ProxySsl)?;
    zone_id_ok(&zone)?;
    zone_id_ok(&rid)?;
    let t = token(&state, &user, id).await?;
    // what is being deleted, for the history
    let old = call(&t, reqwest::Method::GET, &format!("/zones/{zone}/dns_records/{rid}"), None).await.ok().map(|v| Rec::from_cf(&v));
    call(&t, reqwest::Method::DELETE, &format!("/zones/{zone}/dns_records/{rid}"), None).await?;
    let (target, det) = match &old {
        Some(r) => (r.name.clone(), format!("zone={zone} {} {}", r.typ, r.content)),
        None => (rid.clone(), format!("zone={zone}")),
    };
    auth::audit(&state, Some(&user), "dns.record_delete", &target, &det, "").await;
    Ok(StatusCode::NO_CONTENT)
}

// ---- bulk

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "lowercase")]
enum BulkOp {
    Create { record: RecordInput },
    Update { id: String, record: RecordInput },
    Patch { id: String, proxied: Option<bool>, ttl: Option<u32> },
    Delete { id: String },
}

#[derive(Deserialize)]
struct BulkBody {
    ops: Vec<BulkOp>,
}

/// A validated change, ready to send.
enum Planned {
    Create(Value),
    Update(String, Value),
    Patch(String, Value, Rec),
    Delete(Rec),
}

async fn bulk(State(state): State<AppState>, user: CurrentUser, Path((id, zone)): Path<(i64, String)>, Json(b): Json<BulkBody>) -> AppResult<Response> {
    if b.ops.is_empty() || b.ops.len() > 200 {
        return Err(AppError::bad("Send 1–200 changes at a time."));
    }
    let (t, zname) = open_zone(&state, &user, id, &zone).await?;
    let current = list_recs(&t, &zone).await?;
    let by_id = |rid: &str| current.iter().find(|r| r.id == rid).cloned();
    let mut planned = Vec::new();
    let mut errors = Vec::new();
    for (i, op) in b.ops.iter().enumerate() {
        let p: Result<Planned, String> = match op {
            BulkOp::Create { record } => records::to_cf(record, Some(&zname)).map(Planned::Create),
            BulkOp::Update { id: rid, record } => match by_id(rid) {
                None => Err("No such record in this zone.".into()),
                Some(_) => records::to_cf(record, Some(&zname)).map(|v| Planned::Update(rid.clone(), v)),
            },
            BulkOp::Patch { id: rid, proxied, ttl } => match by_id(rid) {
                None => Err("No such record in this zone.".into()),
                Some(r) => {
                    let mut input = r.input();
                    if let Some(p) = proxied {
                        input.proxied = *p;
                    }
                    if let Some(tt) = ttl {
                        input.ttl = *tt;
                    }
                    records::to_cf(&input, Some(&zname)).map(|full| {
                        let mut patch = json!({});
                        if proxied.is_some() {
                            patch["proxied"] = full["proxied"].clone();
                        }
                        patch["ttl"] = full["ttl"].clone();
                        Planned::Patch(rid.clone(), patch, r)
                    })
                }
            },
            BulkOp::Delete { id: rid } => by_id(rid).map(Planned::Delete).ok_or_else(|| "No such record in this zone.".into()),
        };
        match p {
            Ok(p) => planned.push(p),
            Err(m) => errors.push(json!({"index": i, "message": m})),
        }
    }
    // the CNAME rule against the zone after the whole batch
    if errors.is_empty() {
        let mut after: Vec<Rec> = current.clone();
        for p in &planned {
            match p {
                Planned::Delete(r) => after.retain(|x| x.id != r.id),
                Planned::Update(rid, v) => {
                    after.retain(|x| &x.id != rid);
                    after.push(Rec::from_cf(&json!({"id": rid, "type": v["type"], "name": v["name"], "content": v["content"]})));
                }
                Planned::Create(v) => after.push(Rec::from_cf(&json!({"id": "", "type": v["type"], "name": v["name"], "content": v["content"]}))),
                Planned::Patch(..) => {}
            }
        }
        for (i, p) in planned.iter().enumerate() {
            let (v, rid) = match p {
                Planned::Create(v) => (v, None),
                Planned::Update(rid, v) => (v, Some(rid.as_str())),
                _ => continue,
            };
            let others: Vec<Rec> = after.iter().filter(|r| r.name == records::norm_name(v["name"].as_str().unwrap_or("")) && !(r.id.is_empty() && r.typ == v["type"].as_str().unwrap_or("") && r.content == v["content"].as_str().unwrap_or(""))).cloned().collect();
            if let Some(m) = records::blocks(v, &others, rid) {
                errors.push(json!({"index": i, "message": m}));
            }
        }
    }
    if !errors.is_empty() {
        return Ok((StatusCode::UNPROCESSABLE_ENTITY, Json(json!({"error": "Some changes are invalid; nothing was applied.", "errors": errors}))).into_response());
    }
    let mut results = Vec::new();
    let (mut applied, mut failed) = (0, 0);
    for (i, p) in planned.into_iter().enumerate() {
        let (res, action, target, det) = match &p {
            Planned::Create(v) => (call(&t, reqwest::Method::POST, &format!("/zones/{zone}/dns_records"), Some(v.clone())).await, "dns.record_add", v["name"].as_str().unwrap_or("").to_string(), detail(&zone, v)),
            Planned::Update(rid, v) => (call(&t, reqwest::Method::PUT, &format!("/zones/{zone}/dns_records/{rid}"), Some(v.clone())).await, "dns.record_update", v["name"].as_str().unwrap_or("").to_string(), detail(&zone, v)),
            Planned::Patch(rid, v, r) => (call(&t, reqwest::Method::PATCH, &format!("/zones/{zone}/dns_records/{rid}"), Some(v.clone())).await, "dns.record_update", r.name.clone(), format!("zone={zone} {} {} {v}", r.typ, r.content)),
            Planned::Delete(r) => (call(&t, reqwest::Method::DELETE, &format!("/zones/{zone}/dns_records/{}", r.id), None).await, "dns.record_delete", r.name.clone(), format!("zone={zone} {} {}", r.typ, r.content)),
        };
        match res {
            Ok(v) => {
                applied += 1;
                auth::audit(&state, Some(&user), action, &target, &det, "").await;
                let record = if matches!(p, Planned::Delete(_)) { Value::Null } else { Rec::from_cf(&v).to_json() };
                results.push(json!({"index": i, "ok": true, "error": null, "record": record}));
            }
            Err(e) => {
                failed += 1;
                results.push(json!({"index": i, "ok": false, "error": e.message}));
            }
        }
    }
    Ok(Json(json!({"results": results, "applied": applied, "failed": failed})).into_response())
}

// ---- zone files

async fn export(State(state): State<AppState>, user: CurrentUser, Path((id, zone)): Path<(i64, String)>) -> AppResult<Response> {
    let (t, zname) = open_zone(&state, &user, id, &zone).await?;
    let recs = list_recs(&t, &zone).await?;
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let text = zonefile::export(&zname, &recs, &now);
    auth::audit(&state, Some(&user), "dns.zone_export", &zname, &format!("zone={zone} {} records", recs.len()), "").await;
    Ok((
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8".to_string()), (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{zname}.zone\""))],
        text,
    )
        .into_response())
}

#[derive(Deserialize)]
struct ImportBody {
    content: String,
    #[serde(default)]
    delete_missing: bool,
    #[serde(default)]
    apply: bool,
}

async fn import(State(state): State<AppState>, user: CurrentUser, Path((id, zone)): Path<(i64, String)>, Json(b): Json<ImportBody>) -> AppResult<Json<Value>> {
    if b.apply && b.delete_missing {
        user.refuse_token()?;
    }
    let (t, zname) = open_zone(&state, &user, id, &zone).await?;
    let parsed = zonefile::parse(&zname, &b.content);
    let current = list_recs(&t, &zone).await?;
    let wanted: Vec<RecordInput> = parsed.records.iter().map(|(_, r)| r.clone()).collect();
    let plan = zonefile::plan(&zname, &current, &wanted, b.delete_missing);
    let mut out = json!({"zone": zname, "parsed": parsed.records.len(), "ignored": parsed.ignored, "errors": parsed.errors, "plan": plan.to_json()});
    if !b.apply {
        return Ok(Json(out));
    }
    if !parsed.errors.is_empty() {
        return Err(AppError::bad(format!("The file has {} error(s); fix them before applying.", parsed.errors.len())));
    }
    if plan.create.len() + plan.update.len() + plan.delete.len() > 1000 {
        return Err(AppError::bad("More than 1000 changes; split the file."));
    }
    let mut results = Vec::new();
    let (mut applied, mut failed) = (0, 0);
    // deletes first (frees names for CNAMEs), then updates, then creates
    // (action, method, path, body, record name, type)
    type Step = (&'static str, reqwest::Method, String, Option<Value>, String, String);
    let mut steps: Vec<Step> = Vec::new();
    for r in &plan.delete {
        steps.push(("delete", reqwest::Method::DELETE, format!("/zones/{zone}/dns_records/{}", r.id), None, r.name.clone(), r.typ.clone()));
    }
    for (r, n) in &plan.update {
        let body = records::to_cf(n, Some(&zname)).map_err(AppError::bad)?;
        steps.push(("update", reqwest::Method::PUT, format!("/zones/{zone}/dns_records/{}", r.id), Some(body), r.name.clone(), r.typ.clone()));
    }
    for n in &plan.create {
        let body = records::to_cf(n, Some(&zname)).map_err(AppError::bad)?;
        let name = body["name"].as_str().unwrap_or("").to_string();
        steps.push(("create", reqwest::Method::POST, format!("/zones/{zone}/dns_records"), Some(body), name, n.typ.to_ascii_uppercase()));
    }
    for (action, method, path, body, name, typ) in steps {
        match call(&t, method, &path, body).await {
            Ok(_) => {
                applied += 1;
                results.push(json!({"action": action, "name": name, "type": typ, "ok": true, "error": null}));
            }
            Err(e) => {
                failed += 1;
                results.push(json!({"action": action, "name": name, "type": typ, "ok": false, "error": e.message}));
            }
        }
    }
    auth::audit(&state, Some(&user), "dns.zone_import", &zname, &format!("zone={zone} applied {applied}, failed {failed}{}", if b.delete_missing { ", delete missing" } else { "" }), "").await;
    out["results"] = json!(results);
    out["applied"] = json!(applied);
    out["failed"] = json!(failed);
    Ok(Json(out))
}

#[derive(Deserialize, Default)]
struct HistoryQ {
    limit: Option<i64>,
}

fn like_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_")
}

async fn history(State(state): State<AppState>, user: CurrentUser, Path((id, zone)): Path<(i64, String)>, Query(q): Query<HistoryQ>) -> AppResult<Json<Value>> {
    let (_, zname) = open_zone(&state, &user, id, &zone).await?;
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    type Row = (i64, Option<String>, String, Option<String>, Option<String>, Option<String>);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT created_at, username, action, target, detail, ip FROM audit_log
         WHERE (action LIKE 'dns.%' OR action LIKE 'mail.dns%')
           AND (detail LIKE ?1 ESCAPE '\\' OR target = ?2 OR target LIKE ?3 ESCAPE '\\')
         ORDER BY id DESC LIMIT ?4",
    )
    .bind(format!("%zone={}%", like_escape(&zone)))
    .bind(&zname)
    .bind(format!("%.{}", like_escape(&zname)))
    .bind(limit)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(json!(rows.into_iter().map(|r| json!({"created_at": r.0, "username": r.1, "action": r.2, "target": r.3, "detail": r.4, "ip": r.5})).collect::<Vec<_>>())))
}

// ---- finding the zone of a domain, pointing domains at this server

/// The Cloudflare zone that holds `name` (longest suffix match).
pub fn zone_for<'a>(name: &str, zones: &'a [Value]) -> Option<&'a Value> {
    zones
        .iter()
        .filter(|z| z["name"].as_str().is_some_and(|n| name == n || name.ends_with(&format!(".{n}"))))
        .max_by_key(|z| z["name"].as_str().map(str::len).unwrap_or(0))
}

/// A Cloudflare account of the caller and its zone holding `domain`.
#[derive(Debug, Clone)]
pub struct ZoneMatch {
    pub cf_config_id: i64,
    pub label: String,
    pub zone_id: String,
    pub zone_name: String,
}

impl ZoneMatch {
    pub fn to_json(&self) -> Value {
        json!({"cf_config_id": self.cf_config_id, "label": self.label, "zone_id": self.zone_id, "zone_name": self.zone_name})
    }
}

/// Search the caller's Cloudflare accounts (all accounts for admins, their own first) for the zone holding each
/// domain. Accounts whose token fails are skipped.
pub async fn find_zones(state: &AppState, user: &CurrentUser, domains: &[String]) -> AppResult<Vec<Option<ZoneMatch>>> {
    let rows: Vec<(i64, i64, String, String)> = sqlx::query_as("SELECT id, owner_id, label, api_token_enc FROM cloudflare_configs WHERE (?1 IS NULL OR owner_id = ?1) ORDER BY (owner_id = ?2) DESC, id")
        .bind(user.list_scope(None))
        .bind(user.id)
        .fetch_all(&state.db)
        .await?;
    let mut out: Vec<Option<ZoneMatch>> = vec![None; domains.len()];
    for (cid, _, label, enc) in rows {
        if out.iter().all(Option::is_some) {
            break;
        }
        let Ok(t) = state.vault.decrypt(&enc) else { continue };
        let Ok(zones) = all_zones(&t).await else { continue };
        for (i, d) in domains.iter().enumerate() {
            let d = records::norm_name(d);
            if let Some(z) = zone_for(&d, &zones) {
                let zn = z["name"].as_str().unwrap_or("").to_string();
                let better = out[i].as_ref().is_none_or(|m| zn.len() > m.zone_name.len());
                if better {
                    out[i] = Some(ZoneMatch { cf_config_id: cid, label: label.clone(), zone_id: z["id"].as_str().unwrap_or("").to_string(), zone_name: zn });
                }
            }
        }
    }
    Ok(out)
}

#[derive(Deserialize)]
struct MatchQ {
    domain: String,
}

async fn match_domain(State(state): State<AppState>, user: CurrentUser, Query(q): Query<MatchQ>) -> AppResult<Json<Value>> {
    user.require(Feature::ProxySsl)?;
    let d = records::norm_name(&q.domain);
    records::valid_name(&d).map_err(AppError::bad)?;
    let m = find_zones(&state, &user, &[d]).await?;
    Ok(Json(m.into_iter().next().flatten().map(|m| m.to_json()).unwrap_or(Value::Null)))
}

#[derive(Deserialize)]
struct PointBody {
    domains: Vec<String>,
    #[serde(default)]
    proxied: bool,
    #[serde(default)]
    cf_config_id: Option<i64>,
}

async fn point(State(state): State<AppState>, user: CurrentUser, Json(b): Json<PointBody>) -> AppResult<Json<Value>> {
    user.require(Feature::ProxySsl)?;
    if b.domains.is_empty() || b.domains.len() > 50 {
        return Err(AppError::bad("1–50 domains."));
    }
    let domains: Vec<String> = b.domains.iter().map(|d| records::norm_name(d)).collect();
    for d in &domains {
        cockpit_proto::validate::domain(d.trim_start_matches("*.")).map_err(AppError::bad)?;
    }
    let pointed = point_domains_report(&state, &user, b.cf_config_id.unwrap_or(0), &domains, b.proxied).await?;
    Ok(Json(json!({"pointed": pointed})))
}

/// Point domains at this server: A (and AAAA when an IPv6 is set) records in the zone that holds each domain,
/// created or updated. `cf_id ≤ 0`: each domain's account is found among the caller's Cloudflare accounts.
/// Errors name the domain.
pub async fn point_domains(state: &AppState, user: &CurrentUser, cf_id: i64, domains: &[String], proxied: bool) -> AppResult<()> {
    point_domains_report(state, user, cf_id, domains, proxied).await.map(|_| ())
}

async fn point_domains_report(state: &AppState, user: &CurrentUser, cf_id: i64, domains: &[String], proxied: bool) -> AppResult<Vec<Value>> {
    let v4 = crate::routes::admin::get_setting(state, "public_ipv4").await;
    let v6 = crate::routes::admin::get_setting(state, "public_ipv6").await;
    if v4.is_empty() && v6.is_empty() {
        return Err(AppError::bad("Set the server's public IP in Settings to create DNS records."));
    }
    // (domain, config, zone id, zone name)
    let mut targets: Vec<(String, i64, String, String)> = Vec::new();
    if cf_id > 0 {
        let t = token(state, user, cf_id).await?;
        let zones = all_zones(&t).await?;
        for d in domains {
            let zone = zone_for(d, &zones).ok_or_else(|| AppError::bad(format!("No Cloudflare zone holds {d}.")))?;
            targets.push((d.clone(), cf_id, zone["id"].as_str().unwrap_or("").to_string(), zone["name"].as_str().unwrap_or("").to_string()));
        }
    } else {
        for (d, m) in domains.iter().zip(find_zones(state, user, domains).await?) {
            let m = m.ok_or_else(|| AppError::bad(format!("None of your Cloudflare accounts holds a zone for {d}.")))?;
            targets.push((d.clone(), m.cf_config_id, m.zone_id, m.zone_name));
        }
    }
    let mut out = Vec::new();
    for (d, cid, zid, zname) in &targets {
        let t = token(state, user, *cid).await?;
        for (typ, ip) in [("A", &v4), ("AAAA", &v6)] {
            if ip.is_empty() {
                continue;
            }
            let existing = call(&t, reqwest::Method::GET, &format!("/zones/{zid}/dns_records?type={typ}&name={d}"), None).await?;
            let body = json!({"type": typ, "name": d, "content": ip, "ttl": 1, "proxied": proxied && !d.starts_with("*."), "comment": "Neximus Cockpit"});
            match existing.as_array().and_then(|a| a.first()).and_then(|r| r["id"].as_str()) {
                Some(rid) => call(&t, reqwest::Method::PUT, &format!("/zones/{zid}/dns_records/{rid}"), Some(body)).await?,
                None => call(&t, reqwest::Method::POST, &format!("/zones/{zid}/dns_records"), Some(body)).await?,
            };
        }
        auth::audit(state, Some(user), "dns.point", d, &format!("zone={zid} {}", if proxied { "proxied" } else { "dns only" }), "").await;
        out.push(json!({"domain": d, "cf_config_id": cid, "zone_name": zname}));
    }
    Ok(out)
}

/// Create or update one record through a saved config (used by the mail DNS wizard). `replaces`: the content of an
/// existing record of the same type and name to update instead of adding a new one; for A/AAAA the existing record
/// of that name is updated. Returns "created" / "updated".
pub async fn upsert(state: &AppState, user: &CurrentUser, cf_id: i64, zone_id: &str, input: &RecordInput, replaces: Option<&str>) -> AppResult<(&'static str, Value)> {
    zone_id_ok(zone_id)?;
    let t = token(state, user, cf_id).await?;
    let zname = zone_name(&t, zone_id).await?;
    let body = records::to_cf(input, Some(&zname)).map_err(AppError::bad)?;
    let name = body["name"].as_str().unwrap_or("").to_string();
    let typ = body["type"].as_str().unwrap_or("").to_string();
    let same = same_name(&t, zone_id, &name).await?;
    if let Some(m) = records::blocks(&body, &same, None) {
        return Err(AppError::conflict(m));
    }
    let target = match typ.as_str() {
        "A" | "AAAA" => same.iter().find(|r| r.typ == typ),
        _ => replaces.and_then(|old| same.iter().find(|r| r.typ == typ && records::norm_content(&typ, &r.content) == records::norm_content(&typ, old))),
    };
    let (action, v) = match target {
        Some(r) => ("updated", call(&t, reqwest::Method::PUT, &format!("/zones/{zone_id}/dns_records/{}", r.id), Some(body.clone())).await?),
        None => ("created", call(&t, reqwest::Method::POST, &format!("/zones/{zone_id}/dns_records"), Some(body.clone())).await?),
    };
    Ok((action, Rec::from_cf(&v).to_json()))
}

#[cfg(test)]
pub mod test_support {
    //! A small in-memory imitation of Cloudflare's v4 API (zones + dns_records), shared by every test in the
    //! process: it runs on its own thread and runtime. Tests use distinct zone ids/names.
    use axum::extract::{Path, Query, State};
    use axum::routing::get;
    use axum::{Json, Router};
    use parking_lot::Mutex;
    use serde_json::{json, Value};
    use std::collections::HashMap;
    use std::sync::{Arc, OnceLock};

    pub static BASE: OnceLock<String> = OnceLock::new();

    #[derive(Default)]
    pub struct Store {
        /// zone id → (name, records)
        pub zones: HashMap<String, (String, Vec<Value>)>,
        pub seq: u64,
    }

    pub type Shared = Arc<Mutex<Store>>;

    static STORE: OnceLock<Shared> = OnceLock::new();

    fn ok(v: Value) -> Json<Value> {
        Json(json!({"success": true, "errors": [], "result": v}))
    }

    fn fail(m: &str) -> (axum::http::StatusCode, Json<Value>) {
        (axum::http::StatusCode::BAD_REQUEST, Json(json!({"success": false, "errors": [{"code": 81057, "message": m}], "result": null})))
    }

    fn page(q: &HashMap<String, String>, items: Vec<Value>) -> Vec<Value> {
        let per: usize = q.get("per_page").and_then(|v| v.parse().ok()).unwrap_or(100);
        let p: usize = q.get("page").and_then(|v| v.parse().ok()).unwrap_or(1);
        items.into_iter().skip((p - 1) * per).take(per).collect()
    }

    fn normalise(mut body: Value, id: String) -> Value {
        body["id"] = json!(id);
        if body["type"] == "SRV" {
            let d = body["data"].clone();
            body["content"] = json!(format!("{} {} {}", d["weight"], d["port"], d["target"].as_str().unwrap_or("")));
        }
        if body["type"] == "CAA" {
            let d = body["data"].clone();
            body["content"] = json!(format!("{} {} {}", d["flags"], d["tag"].as_str().unwrap_or(""), d["value"].as_str().unwrap_or("")));
        }
        body
    }

    fn app(s: Shared) -> Router {
        Router::new()
            .route("/user/tokens/verify", get(|| async { ok(json!({"status": "active"})) }))
            .route("/accounts", get(|| async { ok(json!([{"id": "acc1"}])) }))
            .route(
                "/zones",
                get(|State(s): State<Shared>, Query(q): Query<HashMap<String, String>>| async move {
                    let st = s.lock();
                    let mut z: Vec<Value> = st.zones.iter().map(|(id, (n, _))| json!({"id": id, "name": n, "status": "active", "name_servers": ["a.ns.cloudflare.com"]})).collect();
                    z.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
                    ok(json!(page(&q, z)))
                }),
            )
            .route(
                "/zones/{zone}",
                get(|State(s): State<Shared>, Path(zone): Path<String>| async move {
                    match s.lock().zones.get(&zone) {
                        Some((n, _)) => Ok(ok(json!({"id": zone, "name": n}))),
                        None => Err(fail("zone not found")),
                    }
                }),
            )
            .route(
                "/zones/{zone}/dns_records",
                get(|State(s): State<Shared>, Path(zone): Path<String>, Query(q): Query<HashMap<String, String>>| async move {
                    let st = s.lock();
                    let Some((_, recs)) = st.zones.get(&zone) else { return Err(fail("zone not found")) };
                    let items: Vec<Value> = recs
                        .iter()
                        .filter(|r| q.get("type").is_none_or(|t| r["type"].as_str() == Some(t.as_str())))
                        .filter(|r| q.get("name").is_none_or(|n| r["name"].as_str() == Some(n.as_str())))
                        .cloned()
                        .collect();
                    Ok(ok(json!(page(&q, items))))
                })
                .post(|State(s): State<Shared>, Path(zone): Path<String>, Json(body): Json<Value>| async move {
                    let mut st = s.lock();
                    st.seq += 1;
                    let id = format!("{:032x}", st.seq);
                    let Some((_, recs)) = st.zones.get_mut(&zone) else { return Err(fail("zone not found")) };
                    let rec = normalise(body, id);
                    if recs.iter().any(|r| r["type"] == rec["type"] && r["name"] == rec["name"] && r["content"] == rec["content"]) {
                        return Err(fail("An identical record already exists."));
                    }
                    recs.push(rec.clone());
                    Ok(ok(rec))
                }),
            )
            .route(
                "/zones/{zone}/dns_records/{rid}",
                get(|State(s): State<Shared>, Path((zone, rid)): Path<(String, String)>| async move {
                    let st = s.lock();
                    st.zones.get(&zone).and_then(|(_, r)| r.iter().find(|x| x["id"] == json!(rid)).cloned()).map(ok).ok_or_else(|| fail("record not found"))
                })
                .put(|State(s): State<Shared>, Path((zone, rid)): Path<(String, String)>, Json(body): Json<Value>| async move {
                    let mut st = s.lock();
                    let Some((_, recs)) = st.zones.get_mut(&zone) else { return Err(fail("zone not found")) };
                    let Some(r) = recs.iter_mut().find(|x| x["id"] == json!(rid)) else { return Err(fail("record not found")) };
                    *r = normalise(body, rid);
                    Ok(ok(r.clone()))
                })
                .patch(|State(s): State<Shared>, Path((zone, rid)): Path<(String, String)>, Json(body): Json<Value>| async move {
                    let mut st = s.lock();
                    let Some((_, recs)) = st.zones.get_mut(&zone) else { return Err(fail("zone not found")) };
                    let Some(r) = recs.iter_mut().find(|x| x["id"] == json!(rid)) else { return Err(fail("record not found")) };
                    for (k, v) in body.as_object().cloned().unwrap_or_default() {
                        r[k] = v;
                    }
                    Ok(ok(r.clone()))
                })
                .delete(|State(s): State<Shared>, Path((zone, rid)): Path<(String, String)>| async move {
                    let mut st = s.lock();
                    let Some((_, recs)) = st.zones.get_mut(&zone) else { return Err(fail("zone not found")) };
                    let before = recs.len();
                    recs.retain(|x| x["id"] != json!(rid));
                    if recs.len() == before {
                        return Err(fail("record not found"));
                    }
                    Ok(ok(json!({"id": rid})))
                }),
            )
            .with_state(s)
    }

    /// Start the shared mock (once) and return its store.
    pub fn mock() -> Shared {
        STORE
            .get_or_init(|| {
                let store: Shared = Arc::default();
                let s2 = store.clone();
                let (tx, rx) = std::sync::mpsc::channel();
                std::thread::spawn(move || {
                    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
                    rt.block_on(async move {
                        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
                        tx.send(l.local_addr().expect("addr")).expect("send");
                        axum::serve(l, app(s2)).await.expect("serve");
                    });
                });
                let addr = rx.recv().expect("mock address");
                let _ = BASE.set(format!("http://{addr}"));
                store
            })
            .clone()
    }

    /// A fresh zone with these records (each needs type/name/content).
    pub fn zone(id: &str, name: &str, recs: Vec<Value>) {
        let s = mock();
        let mut st = s.lock();
        let mut out = Vec::new();
        for r in recs {
            st.seq += 1;
            let rid = format!("{:032x}", st.seq);
            let mut r = r;
            r["id"] = json!(rid);
            if r.get("ttl").is_none() {
                r["ttl"] = json!(1);
            }
            if r.get("proxied").is_none() {
                r["proxied"] = json!(false);
            }
            out.push(r);
        }
        st.zones.insert(id.to_string(), (name.to_string(), out));
    }

    pub fn records(id: &str) -> Vec<Value> {
        mock().lock().zones.get(id).map(|z| z.1.clone()).unwrap_or_default()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::test_support as cf;
    use super::*;
    use crate::state::{AppState, Config};
    use axum::body::Body;
    use axum::extract::ConnectInfo;
    use axum::http::{Method, Request};
    use std::net::SocketAddr;
    use std::sync::Arc;
    use tower::ServiceExt;

    pub async fn setup(name: &str) -> (AppState, Router, String, i64) {
        cf::mock();
        let dir = std::env::temp_dir().join(format!("cockpit-f7-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = crate::db::open(&dir.join("t.db")).await.unwrap();
        let cfg = Config {
            listen: "127.0.0.1:0".into(),
            db_path: dir.join("t.db"),
            key_file: dir.join("secret.key"),
            agent_socket: dir.join("agent.sock"),
            secure_cookies: false,
            dev_origin: None,
        };
        let state = AppState {
            cfg: Arc::new(cfg.clone()),
            db,
            agent: crate::agent::AgentClient::new(cfg.agent_socket.clone()),
            vault: crate::crypto::Vault::from_key([9u8; 32]),
            jwt_key: Arc::new(vec![4u8; 32]),
            jobs: Default::default(),
            docker: None,
            limiter: Default::default(),
            stats: Default::default(),
        };
        crate::db::upsert_admin(&state, "andi", "pw-for-tests-123", None).await.unwrap();
        crate::db::set_setting(&state, "public_ipv4", "203.0.113.7").await.unwrap();
        let uid: i64 = sqlx::query_scalar("SELECT id FROM users WHERE username = 'andi'").fetch_one(&state.db).await.unwrap();
        let cid = sqlx::query("INSERT INTO cloudflare_configs (owner_id, label, api_token_enc, account_id, created_at) VALUES (?, 'main', ?, 'acc1', 0)")
            .bind(uid)
            .bind(state.vault.encrypt("test-token"))
            .execute(&state.db)
            .await
            .unwrap()
            .last_insert_rowid();
        let app = crate::routes::api().with_state(state.clone());
        let r = req(&app, Method::POST, "/api/auth/login", None, Some(json!({"username": "andi", "password": "pw-for-tests-123"}))).await;
        let tok = r.1["access_token"].as_str().unwrap_or_else(|| panic!("login: {:?}", r)).to_string();
        (state, app, tok, cid)
    }

    pub async fn req(app: &Router, m: Method, path: &str, token: Option<&str>, body: Option<Value>) -> (StatusCode, Value, String) {
        let mut b = Request::builder().method(m).uri(path).header(header::HOST, "127.0.0.1:7800");
        if let Some(t) = token {
            b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
        }
        let mut rq = match body {
            Some(v) => b.header(header::CONTENT_TYPE, "application/json").body(Body::from(v.to_string())).unwrap(),
            None => b.body(Body::empty()).unwrap(),
        };
        rq.extensions_mut().insert(ConnectInfo::<SocketAddr>("127.0.0.1:40001".parse().unwrap()));
        let res = app.clone().oneshot(rq).await.unwrap();
        let st = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX).await.unwrap();
        let text = String::from_utf8_lossy(&bytes).to_string();
        (st, serde_json::from_slice(&bytes).unwrap_or(Value::Null), text)
    }

    #[tokio::test]
    async fn records_crud_validation_and_conflicts() {
        let (_s, app, tok, cid) = setup("crud").await;
        let z = "a1000000000000000000000000000001";
        cf::zone(z, "crud.example", vec![json!({"type": "A", "name": "www.crud.example", "content": "192.0.2.1"})]);
        let base = format!("/api/cloudflare/{cid}/zones/{z}/records");
        let (st, v, _) = req(&app, Method::POST, &base, Some(&tok), Some(json!({"type": "CNAME", "name": "www", "content": "crud.example"}))).await;
        assert_eq!(st, StatusCode::CONFLICT, "{v}");
        let (st, v, _) = req(&app, Method::POST, &base, Some(&tok), Some(json!({"type": "MX", "name": "@", "content": "mail.crud.example", "priority": 5}))).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["priority"], 5);
        let (st, _, _) = req(&app, Method::POST, &base, Some(&tok), Some(json!({"type": "TXT", "name": "@", "content": "x", "proxied": true}))).await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
        let (st, _, _) = req(&app, Method::POST, &base, Some(&tok), Some(json!({"type": "SRV", "name": "_sip._tcp", "content": "5 5060 sip.crud.example", "priority": 10}))).await;
        assert_eq!(st, StatusCode::OK);
        let (st, _, _) = req(&app, Method::POST, &base, Some(&tok), Some(json!({"type": "A", "name": "www", "content": "192.0.2.2"}))).await;
        assert_eq!(st, StatusCode::OK);
        let (_, v, _) = req(&app, Method::GET, &format!("{base}?type=A"), Some(&tok), None).await;
        assert_eq!(v.as_array().unwrap().len(), 2);
        assert!(!v[0]["warnings"].as_array().unwrap().is_empty(), "round-robin warning attached");
        let (_, v, _) = req(&app, Method::GET, &format!("{base}?q=sip"), Some(&tok), None).await;
        assert_eq!(v.as_array().unwrap().len(), 1);
        assert_eq!(v[0]["content"], "5 5060 sip.crud.example");
        let (_, c, _) = req(&app, Method::GET, &format!("{base}/conflicts"), Some(&tok), None).await;
        assert!(c.as_array().unwrap().iter().any(|x| x["code"] == "multiple_addresses"));
        // delete keeps a readable history
        let rid = cf::records(z).iter().find(|r| r["type"] == "MX").unwrap()["id"].as_str().unwrap().to_string();
        let (st, _, _) = req(&app, Method::DELETE, &format!("{base}/{rid}"), Some(&tok), None).await;
        assert_eq!(st, StatusCode::NO_CONTENT);
        let (_, h, _) = req(&app, Method::GET, &format!("/api/cloudflare/{cid}/zones/{z}/history"), Some(&tok), None).await;
        let actions: Vec<&str> = h.as_array().unwrap().iter().map(|x| x["action"].as_str().unwrap()).collect();
        assert!(actions.contains(&"dns.record_delete") && actions.contains(&"dns.record_add"), "{actions:?}");
        let del = h.as_array().unwrap().iter().find(|x| x["action"] == "dns.record_delete").unwrap();
        assert_eq!(del["target"], "crud.example");
        assert!(del["detail"].as_str().unwrap().contains("MX mail.crud.example"));
    }

    #[tokio::test]
    async fn bulk_is_all_or_nothing_on_validation() {
        let (_s, app, tok, cid) = setup("bulk").await;
        let z = "b1000000000000000000000000000001";
        cf::zone(z, "bulk.example", vec![json!({"type": "A", "name": "a.bulk.example", "content": "192.0.2.1"}), json!({"type": "A", "name": "b.bulk.example", "content": "192.0.2.2"})]);
        let ids: Vec<String> = cf::records(z).iter().map(|r| r["id"].as_str().unwrap().to_string()).collect();
        let url = format!("/api/cloudflare/{cid}/zones/{z}/records/bulk");
        let bad = json!({"ops": [{"op": "delete", "id": ids[0]}, {"op": "create", "record": {"type": "A", "name": "c", "content": "nope"}}]});
        let (st, v, _) = req(&app, Method::POST, &url, Some(&tok), Some(bad)).await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(v["errors"][0]["index"], 1);
        assert_eq!(cf::records(z).len(), 2, "nothing applied");
        // a CNAME is fine once the batch deletes the record that blocked it
        let ok = json!({"ops": [
            {"op": "delete", "id": ids[0]},
            {"op": "create", "record": {"type": "CNAME", "name": "a", "content": "b.bulk.example"}},
            {"op": "patch", "id": ids[1], "proxied": true},
        ]});
        let (st, v, _) = req(&app, Method::POST, &url, Some(&tok), Some(ok)).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!((v["applied"].as_i64(), v["failed"].as_i64()), (Some(3), Some(0)));
        let recs = cf::records(z);
        assert!(recs.iter().any(|r| r["type"] == "CNAME" && r["name"] == "a.bulk.example"));
        assert!(recs.iter().any(|r| r["id"] == json!(ids[1]) && r["proxied"] == true && r["ttl"] == 1));
        // patching a TXT to proxied is refused
        let z2 = "b1000000000000000000000000000002";
        cf::zone(z2, "bulk2.example", vec![json!({"type": "TXT", "name": "bulk2.example", "content": "hello"})]);
        let tid = cf::records(z2)[0]["id"].as_str().unwrap().to_string();
        let (st, _, _) = req(&app, Method::POST, &format!("/api/cloudflare/{cid}/zones/{z2}/records/bulk"), Some(&tok), Some(json!({"ops": [{"op": "patch", "id": tid, "proxied": true}]}))).await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[tokio::test]
    async fn export_import_preview_and_apply() {
        let (_s, app, tok, cid) = setup("zonefile").await;
        let z = "c1000000000000000000000000000001";
        cf::zone(
            z,
            "zf.example",
            vec![
                json!({"type": "A", "name": "zf.example", "content": "192.0.2.1", "proxied": true}),
                json!({"type": "A", "name": "old.zf.example", "content": "192.0.2.3"}),
                json!({"type": "MX", "name": "zf.example", "content": "mail.zf.example", "priority": 10}),
            ],
        );
        let (st, _, text) = req(&app, Method::GET, &format!("/api/cloudflare/{cid}/zones/{z}/export"), Some(&tok), None).await;
        assert_eq!(st, StatusCode::OK);
        assert!(text.contains("$ORIGIN zf.example.") && text.contains("cf-proxied:true"), "{text}");
        let file = "$ORIGIN zf.example.\n@ 1 IN A 192.0.2.1 ; cf-proxied:true\n@ IN MX 10 mail\nwww IN CNAME @\n@ IN TXT \"v=spf1 mx -all\"\nbad IN A 1.2.3\n";
        let url = format!("/api/cloudflare/{cid}/zones/{z}/import");
        let (st, v, _) = req(&app, Method::POST, &url, Some(&tok), Some(json!({"content": file, "delete_missing": true}))).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["errors"].as_array().unwrap().len(), 1);
        assert_eq!(v["plan"]["create"].as_array().unwrap().len(), 2);
        assert_eq!(v["plan"]["delete"].as_array().unwrap().len(), 1);
        assert_eq!(v["plan"]["unchanged"], 2);
        let (st, v2, _) = req(&app, Method::POST, &url, Some(&tok), Some(json!({"content": file, "delete_missing": true, "apply": true}))).await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "errors block apply: {v2}");
        let good = file.replace("bad IN A 1.2.3\n", "");
        let (st, v, _) = req(&app, Method::POST, &url, Some(&tok), Some(json!({"content": good, "delete_missing": true, "apply": true}))).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!((v["applied"].as_i64(), v["failed"].as_i64()), (Some(3), Some(0)), "{v}");
        let recs = cf::records(z);
        assert!(!recs.iter().any(|r| r["name"] == "old.zf.example"));
        assert!(recs.iter().any(|r| r["type"] == "CNAME" && r["name"] == "www.zf.example"));
        assert_eq!(recs.len(), 4);
    }

    #[tokio::test]
    async fn match_and_point() {
        let (_s, app, tok, _cid) = setup("point").await;
        let z = "d1000000000000000000000000000001";
        cf::zone(z, "point.example", vec![json!({"type": "A", "name": "www.point.example", "content": "198.51.100.1"})]);
        let (_, v, _) = req(&app, Method::GET, "/api/cloudflare/match?domain=shop.www.point.example", Some(&tok), None).await;
        assert_eq!(v["zone_name"], "point.example");
        let (_, v, _) = req(&app, Method::GET, "/api/cloudflare/match?domain=nowhere.invalid", Some(&tok), None).await;
        assert!(v.is_null());
        let (st, v, _) = req(&app, Method::POST, "/api/cloudflare/point", Some(&tok), Some(json!({"domains": ["www.point.example", "new.point.example"]}))).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let recs = cf::records(z);
        assert!(recs.iter().any(|r| r["name"] == "www.point.example" && r["content"] == "203.0.113.7"), "existing A updated");
        assert!(recs.iter().any(|r| r["name"] == "new.point.example" && r["content"] == "203.0.113.7"));
        assert_eq!(recs.iter().filter(|r| r["name"] == "www.point.example").count(), 1);
        let (st, _, _) = req(&app, Method::POST, "/api/cloudflare/point", Some(&tok), Some(json!({"domains": ["x.nowhere.invalid"]}))).await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    }
}
