//! Reverse proxy hosts: a domain → a local port or a Docker container's port.
use crate::access::{self, act, Kind, ListCtx};
use crate::auth::{self, CurrentUser, Feature};
use crate::error::{AppError, AppResult, Check};
use crate::routes::websites::{domains_free, name_free, tls_of, DnsRequest, SslRequest};
use crate::state::AppState;
use crate::util::{clean_domains, json_list, now, to_json_list};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use cockpit_proto::spec::{ProxySpec, Scheme};
use cockpit_proto::{validate, Op};
use serde::Deserialize;
use serde_json::{json, Value};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/proxies", get(list).post(create))
        .route("/api/proxies/targets", get(targets))
        .route("/api/proxies/{id}", get(one).put(update).delete(remove))
        .route("/api/proxies/{id}/enable", post(enable))
        .route("/api/proxies/{id}/disable", post(disable))
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Row {
    pub id: i64,
    pub owner_id: i64,
    pub name: String,
    pub domains: String,
    pub target_kind: String,
    pub scheme: String,
    pub upstream_host: String,
    pub upstream_port: i64,
    pub container_name: Option<String>,
    pub container_port: Option<i64>,
    pub websocket: bool,
    pub block_exploits: bool,
    pub cert_id: Option<i64>,
    pub force_https: bool,
    pub http2: bool,
    pub hsts: bool,
    pub client_max_body_mb: Option<i64>,
    pub cf_config_id: Option<i64>,
    pub cf_proxied: bool,
    pub enabled: bool,
    pub source: String,
    pub created_at: i64,
    #[sqlx(default)]
    pub waf: String,
    #[sqlx(default)]
    pub streaming: bool,
    #[sqlx(default)]
    pub read_timeout: Option<i64>,
    pub updated_at: i64,
}

pub async fn row(state: &AppState, id: i64) -> AppResult<Row> {
    Ok(sqlx::query_as("SELECT * FROM proxy_hosts WHERE id = ?").bind(id).fetch_one(&state.db).await?)
}

pub async fn spec(state: &AppState, r: &Row) -> AppResult<ProxySpec> {
    Ok(ProxySpec {
        id: r.id,
        name: r.name.clone(),
        owner: crate::usage::username(state, r.owner_id).await?,
        domains: json_list(&r.domains),
        scheme: if r.scheme == "https" { Scheme::Https } else { Scheme::Http },
        host: r.upstream_host.clone(),
        port: r.upstream_port as u32,
        websocket: r.websocket,
        tls: tls_of(state, r.cert_id, r.force_https, r.http2, r.hsts).await?,
        client_max_body_mb: r.client_max_body_mb.map(|v| v as u32),
        block_exploits: r.block_exploits,
        enabled: r.enabled,
        waf: serde_json::from_str(&r.waf).unwrap_or_default(),
        streaming: r.streaming,
        read_timeout: r.read_timeout.map(|t| t as u32),
    })
}

pub async fn apply(state: &AppState, actor: &str, id: i64) -> AppResult<()> {
    let r = row(state, id).await?;
    let proxy = spec(state, &r).await?;
    state.agent.call(actor, Op::ProxyApply { proxy }).await?;
    Ok(())
}

/// A container target moved (restart → new IP): resolve again and write the file when it changed.
pub async fn reapply(state: &AppState, id: i64) -> AppResult<()> {
    let r = row(state, id).await?;
    let (Some(name), Some(port)) = (r.container_name.clone(), r.container_port) else { return Ok(()) };
    let owner = crate::auth::load_user(state, r.owner_id).await?;
    let (host, up) = crate::routes::docker::container_target(state, &owner, &name, port as u16).await?;
    if host != r.upstream_host || up as i64 != r.upstream_port {
        sqlx::query("UPDATE proxy_hosts SET upstream_host = ?, upstream_port = ?, updated_at = ? WHERE id = ?").bind(&host).bind(up as i64).bind(now()).bind(id).execute(&state.db).await?;
        apply(state, "system", id).await?;
    }
    Ok(())
}

async fn to_json(state: &AppState, r: &Row) -> AppResult<Value> {
    let owner = crate::usage::username(state, r.owner_id).await?;
    let cert_name: Option<String> = match r.cert_id {
        Some(c) => sqlx::query_scalar("SELECT name FROM certificates WHERE id = ?").bind(c).fetch_optional(&state.db).await?,
        None => None,
    };
    Ok(json!({
        "id": r.id, "owner_id": r.owner_id, "owner": owner, "name": r.name, "domains": json_list(&r.domains),
        "target_kind": r.target_kind, "scheme": r.scheme, "upstream_host": r.upstream_host, "upstream_port": r.upstream_port,
        "container_name": r.container_name, "container_port": r.container_port, "websocket": r.websocket,
        "block_exploits": r.block_exploits, "cert_id": r.cert_id, "cert_name": cert_name, "force_https": r.force_https,
        "http2": r.http2, "hsts": r.hsts, "client_max_body_mb": r.client_max_body_mb, "cf_config_id": r.cf_config_id,
        "cf_proxied": r.cf_proxied, "enabled": r.enabled, "source": r.source, "waf": crate::routes::security::waf_of(&r.waf), "streaming": r.streaming, "read_timeout": r.read_timeout, "created_at": r.created_at, "updated_at": r.updated_at,
    }))
}

#[derive(Deserialize)]
struct ListQuery {
    owner_id: Option<i64>,
    shared: Option<String>,
}

async fn list(State(state): State<AppState>, user: CurrentUser, Query(q): Query<ListQuery>) -> AppResult<Json<Value>> {
    user.require(Feature::ProxySsl)?;
    let ctx = ListCtx::new(&state.db, &user, Kind::Proxy, q.shared.as_deref()).await?;
    let mut rows: Vec<Row> = sqlx::query_as("SELECT * FROM proxy_hosts WHERE (?1 IS NULL OR owner_id = ?1) ORDER BY name").bind(user.list_scope(q.owner_id)).fetch_all(&state.db).await?;
    if !user.is_admin() {
        for id in ctx.shared_ids() {
            if let Some(r) = sqlx::query_as::<_, Row>("SELECT * FROM proxy_hosts WHERE id = ?").bind(id).fetch_optional(&state.db).await? {
                if !rows.iter().any(|x| x.id == r.id) {
                    rows.push(r);
                }
            }
        }
        rows.sort_by(|a, b| a.name.cmp(&b.name));
    }
    let mut out = Vec::new();
    for r in &rows {
        if let Some(lvl) = ctx.level(&r.id.to_string(), Some(r.owner_id)) {
            let mut v = to_json(&state, r).await?;
            v["access"] = json!(lvl.as_str());
            out.push(v);
        }
    }
    Ok(Json(Value::Array(out)))
}

/// The proxy, if the caller has at least `lvl` on it.
pub async fn row_for(state: &AppState, user: &CurrentUser, id: i64, lvl: access::Level) -> AppResult<(Row, access::Level)> {
    let r = row(state, id).await?;
    let have = access::need_id(&state.db, user, Kind::Proxy, id, r.owner_id, lvl).await?;
    Ok((r, have))
}

async fn one(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<Json<Value>> {
    user.require(Feature::ProxySsl)?;
    let (r, lvl) = row_for(&state, &user, id, act::PROXY_VIEW).await?;
    let mut v = to_json(&state, &r).await?;
    access::decorate(&state.db, &mut v, Kind::Proxy, &id.to_string(), lvl).await?;
    Ok(Json(v))
}

/// Create/update body (also built by one-click apps).
#[derive(Deserialize, Default)]
pub(crate) struct Body {
    pub(crate) name: Option<String>,
    pub(crate) domains: Option<Vec<String>>,
    pub(crate) target_kind: Option<String>,
    pub(crate) scheme: Option<String>,
    pub(crate) upstream_host: Option<String>,
    pub(crate) upstream_port: Option<u32>,
    pub(crate) container_name: Option<String>,
    pub(crate) container_port: Option<u32>,
    pub(crate) websocket: Option<bool>,
    pub(crate) block_exploits: Option<bool>,
    pub(crate) cert_id: Option<Option<i64>>,
    pub(crate) force_https: Option<bool>,
    pub(crate) http2: Option<bool>,
    pub(crate) hsts: Option<bool>,
    pub(crate) client_max_body_mb: Option<Option<u32>>,
    pub(crate) owner_id: Option<i64>,
    #[serde(default)]
    pub(crate) waf: Option<cockpit_proto::security::WafSite>,
    #[serde(default)]
    pub(crate) streaming: Option<bool>,
    /// Some(None) clears it
    #[serde(default)]
    pub(crate) read_timeout: Option<Option<u32>>,
    #[serde(default)]
    pub(crate) ssl: Option<SslRequest>,
    #[serde(default)]
    pub(crate) dns: Option<DnsRequest>,
}

/// Resolve the target of a body into (kind, host, port, container, container_port).
async fn target(state: &AppState, owner: &CurrentUser, b: &Body, r: &mut Row) -> AppResult<()> {
    if let Some(k) = &b.target_kind {
        if k != "port" && k != "container" {
            return Err(AppError::bad("Target: port or container."));
        }
        r.target_kind = k.clone();
    }
    if let Some(s) = &b.scheme {
        if s != "http" && s != "https" {
            return Err(AppError::bad("Scheme: http or https."));
        }
        r.scheme = s.clone();
    }
    if r.target_kind == "container" {
        if let Some(c) = &b.container_name {
            r.container_name = Some(c.clone());
        }
        if let Some(p) = b.container_port {
            r.container_port = Some(p as i64);
        }
        let (Some(c), Some(p)) = (r.container_name.clone(), r.container_port) else { return Err(AppError::bad("Choose a container and its port.")) };
        validate::port(p as u32).bad()?;
        let (host, port) = crate::routes::docker::container_target(state, owner, &c, p as u16).await?;
        r.upstream_host = host;
        r.upstream_port = port as i64;
    } else {
        r.container_name = None;
        r.container_port = None;
        if let Some(h) = &b.upstream_host {
            r.upstream_host = h.trim().to_string();
        }
        if let Some(p) = b.upstream_port {
            r.upstream_port = p as i64;
        }
        validate::upstream_host(&r.upstream_host).bad()?;
        validate::port(r.upstream_port as u32).bad()?;
        // tenants reach only local services
        if !owner.is_admin() && !matches!(r.upstream_host.as_str(), "127.0.0.1" | "localhost" | "::1") {
            return Err(AppError::forbidden("Proxies can only point to 127.0.0.1 or one of your containers."));
        }
    }
    Ok(())
}

pub(crate) async fn create(State(state): State<AppState>, user: CurrentUser, Json(b): Json<Body>) -> AppResult<Json<Value>> {
    user.require(Feature::ProxySsl)?;
    let owner_id = user.owner_for_create(b.owner_id);
    let owner = crate::auth::load_user(&state, owner_id).await?;
    let used = crate::usage::usage(&state, owner_id).await?.websites;
    user.quota("websites and proxies", used, owner.perms.max_websites)?;
    let domains = clean_domains(&b.domains.clone().unwrap_or_default());
    validate::domains(&domains).bad()?;
    let name = b.name.clone().filter(|n| !n.is_empty()).unwrap_or_else(|| crate::util::slugify(&domains[0]));
    validate::slug(&name).bad()?;
    name_free(&state, &name).await?;
    domains_free(&state, &domains, None, None).await?;
    let mut waf = b.waf.clone().unwrap_or_default();
    // new sites start with the safe protection preset; it is edited through /protection afterwards
    waf.protection = Default::default();
    crate::routes::security::check_waf(&state, None, &waf).await?;
    let t = now();
    let mut r = Row {
        id: 0,
        owner_id,
        name: name.clone(),
        domains: to_json_list(&domains),
        target_kind: "port".into(),
        scheme: "http".into(),
        upstream_host: "127.0.0.1".into(),
        upstream_port: 0,
        container_name: None,
        container_port: None,
        websocket: b.websocket.unwrap_or(true),
        block_exploits: b.block_exploits.unwrap_or(true),
        cert_id: None,
        force_https: b.force_https.unwrap_or(true),
        http2: b.http2.unwrap_or(true),
        hsts: b.hsts.unwrap_or(false),
        client_max_body_mb: b.client_max_body_mb.flatten().map(|v| v as i64),
        cf_config_id: b.dns.as_ref().map(|d| d.cf_config_id),
        cf_proxied: b.dns.as_ref().is_some_and(|d| d.proxied),
        enabled: true,
        source: "panel".into(),
        created_at: t,
        updated_at: t,
        waf: serde_json::to_string(&waf).unwrap_or_else(|_| "{}".into()),
        streaming: b.streaming.unwrap_or(false),
        read_timeout: b.read_timeout.flatten().map(|t| t as i64),
    };
    target(&state, &owner, &b, &mut r).await?;
    spec(&state, &r).await?.check().bad()?;
    let id = sqlx::query(
        "INSERT INTO proxy_hosts (owner_id, name, domains, target_kind, scheme, upstream_host, upstream_port, container_name, container_port, websocket, block_exploits, force_https, http2, hsts, client_max_body_mb, cf_config_id, cf_proxied, waf, streaming, read_timeout, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(r.owner_id)
    .bind(&r.name)
    .bind(&r.domains)
    .bind(&r.target_kind)
    .bind(&r.scheme)
    .bind(&r.upstream_host)
    .bind(r.upstream_port)
    .bind(&r.container_name)
    .bind(r.container_port)
    .bind(r.websocket)
    .bind(r.block_exploits)
    .bind(r.force_https)
    .bind(r.http2)
    .bind(r.hsts)
    .bind(r.client_max_body_mb)
    .bind(r.cf_config_id)
    .bind(r.cf_proxied)
    .bind(&r.waf)
    .bind(r.streaming)
    .bind(r.read_timeout)
    .bind(t)
    .bind(t)
    .execute(&state.db)
    .await?
    .last_insert_rowid();
    if let Err(e) = apply(&state, &user.username, id).await {
        sqlx::query("DELETE FROM proxy_hosts WHERE id = ?").bind(id).execute(&state.db).await?;
        return Err(e);
    }
    auth::audit(&state, Some(&user), "proxy.create", &name, &format!("{} → {}:{}", domains.join(" "), r.upstream_host, r.upstream_port), "").await;
    let mut out = to_json(&state, &row(&state, id).await?).await?;
    if let Some(dns) = &b.dns {
        if let Err(e) = crate::routes::cloudflare::point_domains(&state, &user, dns.cf_config_id, &domains, dns.proxied).await {
            out["dns_error"] = json!(e.message);
        }
    }
    if let Some(ssl) = b.ssl.clone().filter(|s| s.issue) {
        let (cert_id, job_id) = crate::routes::certificates::issue_for(&state, &user, owner_id, &name, &domains, &ssl, crate::routes::certificates::Attach::Proxy(id)).await?;
        out["cert_id"] = json!(cert_id);
        out["job_id"] = json!(job_id);
    }
    Ok(Json(out))
}

async fn update(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>, Json(b): Json<Body>) -> AppResult<Json<Value>> {
    user.require(Feature::ProxySsl)?;
    let (old, _) = row_for(&state, &user, id, act::PROXY_EDIT).await?;
    let owner = crate::auth::load_user(&state, old.owner_id).await?;
    let mut r = old.clone();
    if let Some(d) = &b.domains {
        let d = clean_domains(d);
        validate::domains(&d).bad()?;
        domains_free(&state, &d, None, Some(id)).await?;
        r.domains = to_json_list(&d);
    }
    target(&state, &owner, &b, &mut r).await?;
    if let Some(v) = b.websocket {
        r.websocket = v;
    }
    if let Some(v) = b.block_exploits {
        r.block_exploits = v;
    }
    if let Some(c) = b.cert_id {
        if let Some(cid) = c {
            // a certificate of the proxy's owner
            let o: i64 = sqlx::query_scalar("SELECT owner_id FROM certificates WHERE id = ?").bind(cid).fetch_one(&state.db).await?;
            if !user.is_admin() && o != old.owner_id {
                return Err(AppError::not_found("Not found."));
            }
        }
        r.cert_id = c;
    }
    if let Some(v) = b.force_https {
        r.force_https = v;
    }
    if let Some(v) = b.http2 {
        r.http2 = v;
    }
    if let Some(v) = b.hsts {
        r.hsts = v;
    }
    if let Some(v) = b.client_max_body_mb {
        r.client_max_body_mb = v.map(|x| x as i64);
    }
    if let Some(v) = b.streaming {
        r.streaming = v;
    }
    if let Some(v) = b.read_timeout {
        r.read_timeout = v.map(|t| t as i64);
    }
    if let Some(w) = &b.waf {
        // protection is changed only through /protection
        let w = &crate::routes::protection::keep_protection(&old.waf, w.clone());
        crate::routes::security::check_waf(&state, Some(&old.waf), w).await?;
        r.waf = serde_json::to_string(w).unwrap_or_else(|_| "{}".into());
    }
    spec(&state, &r).await?.check().bad()?;
    save(&state, &r).await?;
    if let Err(e) = apply(&state, &user.username, id).await {
        save(&state, &old).await?;
        return Err(e);
    }
    auth::audit(&state, Some(&user), "proxy.update", &r.name, "", "").await;
    Ok(Json(to_json(&state, &row(&state, id).await?).await?))
}

async fn save(state: &AppState, r: &Row) -> AppResult<()> {
    sqlx::query(
        "UPDATE proxy_hosts SET domains = ?, target_kind = ?, scheme = ?, upstream_host = ?, upstream_port = ?, container_name = ?, container_port = ?, websocket = ?, block_exploits = ?, cert_id = ?, force_https = ?, http2 = ?, hsts = ?, client_max_body_mb = ?, enabled = ?, waf = ?, streaming = ?, read_timeout = ?, updated_at = ? WHERE id = ?",
    )
    .bind(&r.domains)
    .bind(&r.target_kind)
    .bind(&r.scheme)
    .bind(&r.upstream_host)
    .bind(r.upstream_port)
    .bind(&r.container_name)
    .bind(r.container_port)
    .bind(r.websocket)
    .bind(r.block_exploits)
    .bind(r.cert_id)
    .bind(r.force_https)
    .bind(r.http2)
    .bind(r.hsts)
    .bind(r.client_max_body_mb)
    .bind(r.enabled)
    .bind(&r.waf)
    .bind(r.streaming)
    .bind(r.read_timeout)
    .bind(now())
    .bind(r.id)
    .execute(&state.db)
    .await?;
    Ok(())
}

async fn remove(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<StatusCode> {
    user.require(Feature::ProxySsl)?;
    let (r, _) = row_for(&state, &user, id, act::DELETE).await?;
    state.agent.call(&user.username, Op::ProxyRemove { name: r.name.clone() }).await?;
    sqlx::query("DELETE FROM proxy_hosts WHERE id = ?").bind(id).execute(&state.db).await?;
    auth::audit(&state, Some(&user), "proxy.delete", &r.name, "", "").await;
    Ok(StatusCode::NO_CONTENT)
}

async fn set_enabled(state: AppState, user: CurrentUser, id: i64, enabled: bool) -> AppResult<Json<Value>> {
    user.require(Feature::ProxySsl)?;
    let (mut r, _) = row_for(&state, &user, id, act::PROXY_TOGGLE).await?;
    let old = r.clone();
    r.enabled = enabled;
    save(&state, &r).await?;
    if let Err(e) = apply(&state, &user.username, id).await {
        save(&state, &old).await?;
        return Err(e);
    }
    auth::audit(&state, Some(&user), if enabled { "proxy.enable" } else { "proxy.disable" }, &r.name, "", "").await;
    Ok(Json(to_json(&state, &row(&state, id).await?).await?))
}

async fn enable(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<Json<Value>> {
    set_enabled(state, user, id, true).await
}

async fn disable(State(state): State<AppState>, user: CurrentUser, Path(id): Path<i64>) -> AppResult<Json<Value>> {
    set_enabled(state, user, id, false).await
}

/// Containers the caller may aim a proxy at, with their ports.
/// One entry per container port, sorted. Docker lists a port published as `-p 8080:80` twice (0.0.0.0 and [::]):
/// the IPv4 binding is kept (the form keys its port list on the container port).
fn target_ports(ports: impl Iterator<Item = (u16, Option<u16>, Option<String>)>) -> Vec<Value> {
    let mut by_port: std::collections::BTreeMap<u16, (Option<u16>, Option<String>)> = Default::default();
    for (private, public, ip) in ports {
        let v4 = |ip: &Option<String>| ip.as_deref().is_some_and(|i| !i.contains(':'));
        match by_port.get(&private) {
            Some((had_pub, had_ip)) if had_pub.is_some() && (v4(had_ip) || public.is_none() || !v4(&ip)) => {}
            _ => {
                by_port.insert(private, (public, ip));
            }
        }
    }
    by_port.into_iter().map(|(private, (public, ip))| json!({"private": private, "public": public, "ip": ip})).collect()
}

async fn targets(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require(Feature::ProxySsl)?;
    let Some(docker) = &state.docker else { return Ok(Json(json!([]))) };
    let list = docker.list_containers(Some(bollard::query_parameters::ListContainersOptions { all: false, ..Default::default() })).await?;
    let mine = if user.is_admin() { Default::default() } else { crate::routes::docker::visible_names(&state, &user).await };
    let mut out = Vec::new();
    for c in list {
        let name = c.names.as_ref().and_then(|n| n.first()).map(|n| n.trim_start_matches('/').to_string()).unwrap_or_default();
        if !user.is_admin() && !mine.contains(&name) {
            continue;
        }
        let ports = target_ports(c.ports.unwrap_or_default().into_iter().filter(|p| p.typ.as_ref().map(|t| t.to_string()) != Some("udp".into())).map(|p| (p.private_port, p.public_port, p.ip)));
        let ip = c.network_settings.and_then(|n| n.networks).and_then(|n| n.into_values().find_map(|e| e.ip_address.filter(|i| !i.is_empty())));
        let owner = c.labels.and_then(|l| l.get("cockpit.owner").cloned());
        out.push(json!({"container": name, "owner": owner, "ports": ports, "ip": ip, "image": c.image}));
    }
    Ok(Json(Value::Array(out)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dual_stack_ports_listed_once() {
        let p = |private: u16, public: Option<u16>, ip: Option<&str>| (private, public, ip.map(String::from));
        // docker ps: 0.0.0.0:5008->3000/tcp, [::]:5008->3000/tcp, plus an unpublished 9000 and a [::]-first order
        let out = target_ports(
            [p(3000, Some(5008), Some("::")), p(3000, Some(5008), Some("0.0.0.0")), p(9000, None, None), p(80, None, None), p(80, Some(8080), Some("127.0.0.1"))]
                .into_iter(),
        );
        assert_eq!(
            out,
            vec![
                json!({"private": 80, "public": 8080, "ip": "127.0.0.1"}),
                json!({"private": 3000, "public": 5008, "ip": "0.0.0.0"}),
                json!({"private": 9000, "public": null, "ip": null}),
            ]
        );
    }
}
