//! Collaborators on a resource (phase 9, docs/API.md "Sharing & ownership transfer"): admins — and owners when the
//! setting `owners_can_share` is on — give another user viewer / operator / manager on one website, proxy, stack,
//! container, database or mail domain. The resource keeps its owner.
use crate::access::{self, Kind, Level};
use crate::auth::{self, CurrentUser};
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/shares", get(list).post(create))
        .route("/api/shares/mine", get(mine))
        .route("/api/shares/{id}", put(update).delete(remove))
        .route("/api/admin/users/{id}/shares", get(of_user))
}

/// A shareable resource, resolved.
#[derive(Debug, Clone)]
pub struct Resource {
    pub kind: Kind,
    pub key: String,
    /// None: not owned by a panel user (containers created outside the panel)
    pub owner_id: Option<i64>,
    pub name: String,
}

impl Resource {
    pub fn href(&self) -> String {
        match self.kind {
            Kind::Website => format!("/websites/{}", self.key),
            Kind::Proxy => format!("/proxies?q={}", self.name),
            Kind::Stack => format!("/docker/stacks/{}", self.key),
            Kind::Container => format!("/docker/containers/{}", self.key),
            Kind::Database => format!("/databases/{}", self.key),
            Kind::MailDomain => format!("/mail/{}", self.key),
        }
    }
}

/// `resource_id` of a body/query: a number (websites, proxies, stacks, databases) or a name (container, domain).
pub fn key_of(kind: Kind, v: &Value) -> AppResult<String> {
    let k = match v {
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.trim().to_string(),
        _ => return Err(AppError::bad("resource_id is missing.")),
    };
    if kind.numeric() {
        k.parse::<i64>().ok().filter(|i| *i > 0).ok_or_else(|| AppError::bad("resource_id: a number."))?;
    } else {
        let ok = match kind {
            Kind::MailDomain => cockpit_proto::validate::domain(&k).is_ok(),
            _ => crate::routes::docker::valid_container_name(&k).is_ok(),
        };
        if !ok {
            return Err(AppError::bad("resource_id: invalid name."));
        }
    }
    Ok(k)
}

pub async fn resolve(state: &AppState, kind: Kind, key: &str) -> AppResult<Resource> {
    let gone = || AppError::not_found("Not found.");
    let (owner_id, name): (Option<i64>, String) = match kind {
        Kind::Website | Kind::Proxy | Kind::Stack | Kind::Database => {
            let table = match kind {
                Kind::Website => "websites",
                Kind::Proxy => "proxy_hosts",
                Kind::Stack => "docker_stacks",
                _ => "databases",
            };
            let id: i64 = key.parse().map_err(|_| gone())?;
            // the SQL text is built from constants only
            let r: Option<(i64, String)> = sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT owner_id, name FROM {table} WHERE id = ?"))).bind(id).fetch_optional(&state.db).await?;
            let (o, n) = r.ok_or_else(gone)?;
            (Some(o), n)
        }
        Kind::MailDomain => {
            let o: Option<i64> = sqlx::query_scalar("SELECT owner_id FROM mail_domains WHERE domain = ?").bind(key).fetch_optional(&state.db).await?;
            (Some(o.ok_or_else(gone)?), key.to_string())
        }
        Kind::Container => {
            let row: Option<i64> = sqlx::query_scalar("SELECT owner_id FROM docker_containers WHERE container_name = ?").bind(key).fetch_optional(&state.db).await?;
            match row {
                Some(o) => (Some(o), key.to_string()),
                None => {
                    // a container of a stack or one created outside the panel: the owner Docker labels tell
                    let d = crate::routes::docker::docker(state)?;
                    let v = serde_json::to_value(d.inspect_container(key, None).await.map_err(|_| gone())?).unwrap_or(Value::Null);
                    let name = v["Name"].as_str().unwrap_or(key).trim_start_matches('/').to_string();
                    let owner = crate::routes::docker::load_owners(state).await?.owner_of(&v["Config"]["Labels"], &name);
                    let oid = match owner {
                        Some(u) => sqlx::query_scalar("SELECT id FROM users WHERE username = ?").bind(u).fetch_optional(&state.db).await?,
                        None => None,
                    };
                    (oid, name)
                }
            }
        }
    };
    Ok(Resource { kind, key: key.to_string(), owner_id, name })
}

/// May the caller manage the collaborators of this resource?
async fn can_share(state: &AppState, user: &CurrentUser, r: &Resource) -> AppResult<()> {
    if user.is_admin() {
        return Ok(());
    }
    let lvl = access::level(&state.db, user, r.kind, &r.key, r.owner_id).await?;
    access::check(lvl, access::act::SHARE, r.kind)?;
    user.require(r.kind.feature())?;
    if crate::routes::admin::get_setting(state, "owners_can_share").await != "1" {
        return Err(AppError::forbidden("Only administrators can share resources on this server."));
    }
    Ok(())
}

#[derive(Deserialize)]
struct ListQ {
    resource_type: String,
    resource_id: String,
}

fn kind(s: &str) -> AppResult<Kind> {
    Kind::parse(s).ok_or_else(|| AppError::bad("resource_type: website, proxy, stack, container, database or mail_domain."))
}

/// GET /api/shares?resource_type=&resource_id= (owner/admin).
async fn list(State(state): State<AppState>, user: CurrentUser, Query(q): Query<ListQ>) -> AppResult<Json<Value>> {
    let k = kind(&q.resource_type)?;
    let key = key_of(k, &json!(q.resource_id))?;
    let r = resolve(&state, k, &key).await?;
    let lvl = access::level(&state.db, &user, k, &key, r.owner_id).await?;
    access::check(lvl, Level::Owner, k)?;
    let mut list = access::shared_with(&state.db, k, &key).await?;
    for v in list.iter_mut() {
        v["id"] = v["share_id"].clone();
    }
    Ok(Json(json!(list)))
}

#[derive(Deserialize)]
struct CreateBody {
    resource_type: String,
    resource_id: Value,
    /// 0 / absent when `username` is given (owners cannot list users)
    #[serde(default)]
    user_id: i64,
    #[serde(default)]
    username: Option<String>,
    role: String,
}

async fn create(State(state): State<AppState>, user: CurrentUser, Json(b): Json<CreateBody>) -> AppResult<(StatusCode, Json<Value>)> {
    let k = kind(&b.resource_type)?;
    let key = key_of(k, &b.resource_id)?;
    let role = Level::role(&b.role).ok_or_else(|| AppError::bad("role: viewer, operator or manager."))?;
    let r = resolve(&state, k, &key).await?;
    can_share(&state, &user, &r).await?;
    let owner_id = r.owner_id.ok_or_else(|| AppError::bad("This container has no owner in the panel: give it an owner first."))?;
    let target: Option<(i64, String, String, bool)> = match b.username.as_deref().map(str::trim).filter(|u| !u.is_empty()) {
        Some(u) if b.user_id <= 0 => sqlx::query_as("SELECT id, username, role, active FROM users WHERE username = ?").bind(u).fetch_optional(&state.db).await?,
        _ => sqlx::query_as("SELECT id, username, role, active FROM users WHERE id = ?").bind(b.user_id).fetch_optional(&state.db).await?,
    };
    let (uid, uname, urole, active) = target.ok_or_else(|| AppError::bad("No such user."))?;
    if uid == owner_id {
        return Err(AppError::bad(format!("{uname} owns this {} already.", k.label())));
    }
    if urole == "admin" {
        return Err(AppError::bad("Administrators have access to everything already."));
    }
    if !active {
        return Err(AppError::bad(format!("The account {uname} is disabled.")));
    }
    let res = sqlx::query("INSERT INTO resource_shares (resource_type, resource_key, user_id, role, granted_by, created_at) VALUES (?, ?, ?, ?, ?, ?)")
        .bind(k.as_str())
        .bind(&key)
        .bind(uid)
        .bind(role.as_str())
        .bind(user.id)
        .bind(crate::util::now())
        .execute(&state.db)
        .await;
    let id = match res {
        Ok(x) => x.last_insert_rowid(),
        Err(sqlx::Error::Database(d)) if d.message().contains("UNIQUE") => return Err(AppError::conflict(format!("{uname} already has access: change the role instead."))),
        Err(e) => return Err(e.into()),
    };
    auth::audit(&state, Some(&user), "share.add", &format!("{}:{}", k.as_str(), r.name), &format!("{uname} {}", role.as_str()), "").await;
    let reason = access::inactive_reason(&state.db, uid, active, &urole, k).await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"share_id": id, "id": id, "user_id": uid, "username": uname, "role": role.as_str(), "active": reason.is_none(), "inactive_reason": reason})),
    ))
}

async fn share_row(state: &AppState, id: i64) -> AppResult<(Kind, String, i64, String)> {
    let r: Option<(String, String, i64, String)> = sqlx::query_as("SELECT resource_type, resource_key, user_id, role FROM resource_shares WHERE id = ?").bind(id).fetch_optional(&state.db).await?;
    let (t, k, u, role) = r.ok_or_else(|| AppError::not_found("Not found."))?;
    Ok((kind(&t)?, k, u, role))
}

#[derive(Deserialize)]
struct RoleBody {
    role: String,
}

async fn update(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>, Json(b): Json<RoleBody>) -> AppResult<Json<Value>> {
    let role = Level::role(&b.role).ok_or_else(|| AppError::bad("role: viewer, operator or manager."))?;
    let (k, key, uid, _) = share_row(&state, id).await?;
    let r = resolve(&state, k, &key).await?;
    can_share(&state, &user, &r).await?;
    sqlx::query("UPDATE resource_shares SET role = ? WHERE id = ?").bind(role.as_str()).bind(id).execute(&state.db).await?;
    let uname = crate::usage::username(&state, uid).await?;
    auth::audit(&state, Some(&user), "share.update", &format!("{}:{}", k.as_str(), r.name), &format!("{uname} {}", role.as_str()), "").await;
    Ok(Json(json!({"share_id": id, "id": id, "user_id": uid, "username": uname, "role": role.as_str()})))
}

async fn remove(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<StatusCode> {
    let (k, key, uid, _) = share_row(&state, id).await?;
    // a collaborator may leave a resource themselves
    if uid != user.id {
        let r = resolve(&state, k, &key).await?;
        can_share(&state, &user, &r).await?;
    }
    sqlx::query("DELETE FROM resource_shares WHERE id = ?").bind(id).execute(&state.db).await?;
    let uname = crate::usage::username(&state, uid).await.unwrap_or_default();
    auth::audit(&state, Some(&user), "share.remove", &format!("{}:{key}", k.as_str()), &uname, "").await;
    Ok(StatusCode::NO_CONTENT)
}

/// Shares of one user, resolved: `[{share_id, resource_type, resource_id, name, owner, role, href, active, inactive_reason}]`.
async fn shares_of(state: &AppState, uid: i64) -> AppResult<Vec<Value>> {
    let rows: Vec<(i64, String, String, String)> =
        sqlx::query_as("SELECT id, resource_type, resource_key, role FROM resource_shares WHERE user_id = ? ORDER BY resource_type, resource_key").bind(uid).fetch_all(&state.db).await?;
    let u: Option<(bool, String)> = sqlx::query_as("SELECT active, role FROM users WHERE id = ?").bind(uid).fetch_optional(&state.db).await?;
    let (active, urole) = u.unwrap_or((false, "user".into()));
    let mut out = Vec::new();
    for (sid, t, key, role) in rows {
        let Some(k) = Kind::parse(&t) else { continue };
        let Ok(r) = resolve(state, k, &key).await else { continue };
        let owner = match r.owner_id {
            Some(o) => crate::usage::username(state, o).await.ok(),
            None => None,
        };
        let reason = access::inactive_reason(&state.db, uid, active, &urole, k).await?;
        let rid = if k.numeric() { json!(key.parse::<i64>().unwrap_or(0)) } else { json!(key) };
        out.push(json!({
            "share_id": sid, "id": sid, "resource_type": t, "resource_id": rid, "name": r.name, "owner": owner,
            "role": role, "href": r.href(), "active": reason.is_none(), "inactive_reason": reason,
        }));
    }
    Ok(out)
}

/// GET /api/shares/mine: what was shared with me.
async fn mine(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    Ok(Json(json!(shares_of(&state, user.id).await?)))
}

/// GET /api/admin/users/{id}/shares (admin).
async fn of_user(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    Ok(Json(json!(shares_of(&state, id).await?)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys() {
        assert_eq!(key_of(Kind::Website, &json!(12)).unwrap(), "12");
        assert_eq!(key_of(Kind::Website, &json!("12")).unwrap(), "12");
        assert!(key_of(Kind::Website, &json!("shop")).is_err());
        assert!(key_of(Kind::Website, &json!(0)).is_err());
        assert_eq!(key_of(Kind::MailDomain, &json!("shop.example.com")).unwrap(), "shop.example.com");
        assert!(key_of(Kind::MailDomain, &json!("bad domain")).is_err());
        assert_eq!(key_of(Kind::Container, &json!("budi-web-1")).unwrap(), "budi-web-1");
        assert!(key_of(Kind::Container, &json!("../x")).is_err());
        assert!(key_of(Kind::Database, &Value::Null).is_err());
    }

    #[test]
    fn hrefs() {
        let r = |k, key: &str, n: &str| Resource { kind: k, key: key.into(), owner_id: Some(1), name: n.into() };
        assert_eq!(r(Kind::Website, "3", "shop").href(), "/websites/3");
        assert_eq!(r(Kind::MailDomain, "shop.test", "shop.test").href(), "/mail/shop.test");
        assert_eq!(r(Kind::Container, "web", "web").href(), "/docker/containers/web");
    }
}
