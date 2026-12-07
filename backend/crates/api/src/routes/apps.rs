//! One-click applications.
//!
//! Site apps (WordPress, Laravel): a database + user, a PHP website, then the agent downloads and configures the
//! app in the web root (as the owner). Stack apps: a compose template (pinned images, named volumes, the app port
//! published on 127.0.0.1) and a reverse proxy for the domain. Everything goes through the normal create logic,
//! so permissions, quotas and the tenant compose policy apply as usual.
use crate::auth::{self, CurrentUser};
use crate::error::{AppError, AppResult, Check};
use crate::routes::websites::{DnsRequest, SslRequest};
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::routing::{get, post};
use axum::{Json, Router};
use cockpit_proto::security::{AppDb, AppKind};
use cockpit_proto::{validate, Op};
use parking_lot::Mutex;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

pub fn router() -> Router<AppState> {
    Router::new().route("/api/apps", get(catalog)).route("/api/apps/{id}/install", post(install))
}

struct SiteApp {
    id: &'static str,
    name: &'static str,
    kind: AppKind,
    preset: &'static str,
    web_root: &'static str,
    /// database name prefix
    db: &'static str,
    description: &'static str,
    icon: &'static str,
}

const SITE_APPS: &[SiteApp] = &[
    SiteApp {
        id: "wordpress",
        name: "WordPress",
        kind: AppKind::Wordpress,
        preset: "wordpress",
        web_root: "public_html",
        db: "wp",
        description: "Blog and website CMS (latest WordPress, MariaDB database).",
        icon: "newspaper",
    },
    SiteApp {
        id: "laravel",
        name: "Laravel",
        kind: AppKind::Laravel,
        preset: "laravel",
        web_root: "app/public",
        db: "lv",
        description: "New Laravel project (composer create-project) with its database and .env.",
        icon: "code",
    },
];

/// A compose template. `${PORT}` is the free loopback port of the web UI, `${DOMAIN}` the domain; `secrets` are
/// generated; `ports` are extra free ports.
pub struct StackApp {
    pub id: &'static str,
    name: &'static str,
    category: &'static str,
    description: &'static str,
    icon: &'static str,
    /// has a web UI behind the reverse proxy (needs a domain)
    web: bool,
    pub compose: &'static str,
    secrets: &'static [&'static str],
    ports: &'static [&'static str],
    /// (label, env key or literal "=value") shown once after install
    credentials: &'static [(&'static str, &'static str)],
}

pub const STACK_APPS: &[StackApp] = &[
    StackApp {
        id: "uptime-kuma",
        name: "Uptime Kuma",
        category: "Monitoring",
        description: "Uptime monitoring and status pages.",
        icon: "activity",
        web: true,
        compose: "services:\n  app:\n    image: louislam/uptime-kuma:1\n    restart: unless-stopped\n    ports:\n      - \"127.0.0.1:${PORT}:3001\"\n    volumes:\n      - data:/app/data\nvolumes:\n  data: {}\n",
        secrets: &[],
        ports: &[],
        credentials: &[("Account", "=created on first visit")],
    },
    StackApp {
        id: "n8n",
        name: "n8n",
        category: "Automation",
        description: "Workflow automation (webhooks, integrations).",
        icon: "workflow",
        web: true,
        compose: "services:\n  app:\n    image: n8nio/n8n:1.68.0\n    restart: unless-stopped\n    ports:\n      - \"127.0.0.1:${PORT}:5678\"\n    environment:\n      N8N_HOST: \"${DOMAIN}\"\n      N8N_PROTOCOL: https\n      WEBHOOK_URL: \"https://${DOMAIN}/\"\n      GENERIC_TIMEZONE: Asia/Jakarta\n      N8N_ENCRYPTION_KEY: \"${ENCRYPTION_KEY}\"\n    volumes:\n      - data:/home/node/.n8n\nvolumes:\n  data: {}\n",
        secrets: &["ENCRYPTION_KEY"],
        ports: &[],
        credentials: &[("Account", "=created on first visit")],
    },
    StackApp {
        id: "gitea",
        name: "Gitea",
        category: "Development",
        description: "Self-hosted Git service.",
        icon: "git-branch",
        web: true,
        compose: "services:\n  app:\n    image: gitea/gitea:1.22\n    restart: unless-stopped\n    ports:\n      - \"127.0.0.1:${PORT}:3000\"\n    environment:\n      GITEA__server__ROOT_URL: \"https://${DOMAIN}/\"\n      GITEA__server__DOMAIN: \"${DOMAIN}\"\n      GITEA__server__DISABLE_SSH: \"true\"\n    volumes:\n      - data:/data\nvolumes:\n  data: {}\n",
        secrets: &[],
        ports: &[],
        credentials: &[("Account", "=created in the setup page")],
    },
    StackApp {
        id: "vaultwarden",
        name: "Vaultwarden",
        category: "Security",
        description: "Password manager compatible with Bitwarden apps.",
        icon: "key-round",
        web: true,
        compose: "services:\n  app:\n    image: vaultwarden/server:1.32.5\n    restart: unless-stopped\n    ports:\n      - \"127.0.0.1:${PORT}:80\"\n    environment:\n      DOMAIN: \"https://${DOMAIN}\"\n      ADMIN_TOKEN: \"${ADMIN_TOKEN}\"\n      SIGNUPS_ALLOWED: \"true\"\n    volumes:\n      - data:/data\nvolumes:\n  data: {}\n",
        secrets: &["ADMIN_TOKEN"],
        ports: &[],
        credentials: &[("Admin token (/admin)", "ADMIN_TOKEN")],
    },
    StackApp {
        id: "nextcloud",
        name: "Nextcloud",
        category: "Files",
        description: "File sync and sharing, with its own MariaDB.",
        icon: "cloud",
        web: true,
        compose: "services:\n  app:\n    image: nextcloud:29-apache\n    restart: unless-stopped\n    ports:\n      - \"127.0.0.1:${PORT}:80\"\n    environment:\n      MYSQL_HOST: db\n      MYSQL_DATABASE: nextcloud\n      MYSQL_USER: nextcloud\n      MYSQL_PASSWORD: \"${DB_PASSWORD}\"\n      NEXTCLOUD_ADMIN_USER: admin\n      NEXTCLOUD_ADMIN_PASSWORD: \"${ADMIN_PASSWORD}\"\n      NEXTCLOUD_TRUSTED_DOMAINS: \"${DOMAIN}\"\n      OVERWRITEPROTOCOL: https\n    volumes:\n      - html:/var/www/html\n    depends_on:\n      - db\n  db:\n    image: mariadb:11.4\n    restart: unless-stopped\n    environment:\n      MARIADB_DATABASE: nextcloud\n      MARIADB_USER: nextcloud\n      MARIADB_PASSWORD: \"${DB_PASSWORD}\"\n      MARIADB_RANDOM_ROOT_PASSWORD: \"yes\"\n    volumes:\n      - db:/var/lib/mysql\nvolumes:\n  html: {}\n  db: {}\n",
        secrets: &["DB_PASSWORD", "ADMIN_PASSWORD"],
        ports: &[],
        credentials: &[("User", "=admin"), ("Password", "ADMIN_PASSWORD")],
    },
    StackApp {
        id: "minio",
        name: "MinIO",
        category: "Storage",
        description: "S3-compatible object storage (console behind the domain, S3 API on a local port).",
        icon: "database",
        web: true,
        compose: "services:\n  app:\n    image: minio/minio:RELEASE.2024-11-07T00-52-20Z\n    restart: unless-stopped\n    command: server /data --console-address \":9001\"\n    ports:\n      - \"127.0.0.1:${PORT}:9001\"\n      - \"127.0.0.1:${API_PORT}:9000\"\n    environment:\n      MINIO_ROOT_USER: admin\n      MINIO_ROOT_PASSWORD: \"${ROOT_PASSWORD}\"\n    volumes:\n      - data:/data\nvolumes:\n  data: {}\n",
        secrets: &["ROOT_PASSWORD"],
        ports: &["API_PORT"],
        credentials: &[("User", "=admin"), ("Password", "ROOT_PASSWORD"), ("S3 API (local)", "API_PORT")],
    },
    StackApp {
        id: "redis",
        name: "Redis",
        category: "Database",
        description: "In-memory cache, on a local port with a password.",
        icon: "zap",
        web: false,
        compose: "services:\n  redis:\n    image: redis:7-alpine\n    restart: unless-stopped\n    command: redis-server --requirepass \"${REDIS_PASSWORD}\" --appendonly yes\n    ports:\n      - \"127.0.0.1:${PORT}:6379\"\n    volumes:\n      - data:/data\nvolumes:\n  data: {}\n",
        secrets: &["REDIS_PASSWORD"],
        ports: &[],
        credentials: &[("Port (127.0.0.1)", "PORT"), ("Password", "REDIS_PASSWORD")],
    },
    StackApp {
        id: "postgres",
        name: "PostgreSQL",
        category: "Database",
        description: "A separate PostgreSQL 16 server in a container, on a local port.",
        icon: "database",
        web: false,
        compose: "services:\n  db:\n    image: postgres:16-alpine\n    restart: unless-stopped\n    ports:\n      - \"127.0.0.1:${PORT}:5432\"\n    environment:\n      POSTGRES_USER: app\n      POSTGRES_PASSWORD: \"${DB_PASSWORD}\"\n      POSTGRES_DB: app\n    volumes:\n      - data:/var/lib/postgresql/data\nvolumes:\n  data: {}\n",
        secrets: &["DB_PASSWORD"],
        ports: &[],
        credentials: &[("Port (127.0.0.1)", "PORT"), ("User / database", "=app"), ("Password", "DB_PASSWORD")],
    },
    StackApp {
        id: "mariadb",
        name: "MariaDB",
        category: "Database",
        description: "A separate MariaDB 11.4 server in a container, on a local port.",
        icon: "database",
        web: false,
        compose: "services:\n  db:\n    image: mariadb:11.4\n    restart: unless-stopped\n    ports:\n      - \"127.0.0.1:${PORT}:3306\"\n    environment:\n      MARIADB_USER: app\n      MARIADB_PASSWORD: \"${DB_PASSWORD}\"\n      MARIADB_DATABASE: app\n      MARIADB_ROOT_PASSWORD: \"${ROOT_PASSWORD}\"\n    volumes:\n      - data:/var/lib/mysql\nvolumes:\n  data: {}\n",
        secrets: &["DB_PASSWORD", "ROOT_PASSWORD"],
        ports: &[],
        credentials: &[("Port (127.0.0.1)", "PORT"), ("User / database", "=app"), ("Password", "DB_PASSWORD"), ("Root password", "ROOT_PASSWORD")],
    },
    StackApp {
        id: "adminer",
        name: "Adminer",
        category: "Database",
        description: "Lightweight database web client.",
        icon: "table",
        web: true,
        compose: "services:\n  app:\n    image: adminer:4\n    restart: unless-stopped\n    ports:\n      - \"127.0.0.1:${PORT}:8080\"\n",
        secrets: &[],
        ports: &[],
        credentials: &[],
    },
    StackApp {
        id: "filebrowser",
        name: "File Browser",
        category: "Files",
        description: "Web file manager for a data volume.",
        icon: "folder-open",
        web: true,
        compose: "services:\n  app:\n    image: filebrowser/filebrowser:v2\n    restart: unless-stopped\n    ports:\n      - \"127.0.0.1:${PORT}:80\"\n    volumes:\n      - files:/srv\nvolumes:\n  files: {}\n",
        secrets: &[],
        ports: &[],
        credentials: &[("User", "=admin"), ("Password", "=admin (change it at first login)")],
    },
    StackApp {
        id: "code-server",
        name: "code-server",
        category: "Development",
        description: "VS Code in the browser.",
        icon: "square-terminal",
        web: true,
        compose: "services:\n  app:\n    image: codercom/code-server:4.95.3\n    restart: unless-stopped\n    ports:\n      - \"127.0.0.1:${PORT}:8080\"\n    environment:\n      PASSWORD: \"${PASSWORD}\"\n    volumes:\n      - home:/home/coder\nvolumes:\n  home: {}\n",
        secrets: &["PASSWORD"],
        ports: &[],
        credentials: &[("Password", "PASSWORD")],
    },
];

fn domain_field(required: bool) -> Value {
    json!({"key": "domain", "label": "Domain", "type": "domain", "required": required})
}

async fn catalog(_user: CurrentUser) -> Json<Value> {
    let mut out: Vec<Value> = SITE_APPS
        .iter()
        .map(|a| json!({"id": a.id, "name": a.name, "kind": "site", "category": "Website", "description": a.description, "icon": a.icon, "fields": [domain_field(true)]}))
        .collect();
    out.extend(STACK_APPS.iter().map(|a| {
        let fields = if a.web { vec![domain_field(true)] } else { vec![] };
        json!({"id": a.id, "name": a.name, "kind": "stack", "category": a.category, "description": a.description, "icon": a.icon, "fields": fields})
    }));
    Json(Value::Array(out))
}

#[derive(Deserialize)]
struct InstallBody {
    #[serde(default)]
    domain: Option<String>,
    #[serde(default)]
    owner_id: Option<i64>,
    #[serde(default)]
    ssl: Option<SslRequest>,
    #[serde(default)]
    dns: Option<DnsRequest>,
}

async fn install(State(state): State<AppState>, user: CurrentUser, Path(id): Path<String>, Json(b): Json<InstallBody>) -> AppResult<Json<Value>> {
    if let Some(app) = SITE_APPS.iter().find(|a| a.id == id) {
        return install_site(state, user, app, b).await;
    }
    if let Some(app) = STACK_APPS.iter().find(|a| a.id == id) {
        return install_stack(state, user, app, b).await;
    }
    Err(AppError::not_found("Unknown application."))
}

fn domain_of(b: &InstallBody, required: bool) -> AppResult<Option<String>> {
    match b.domain.as_deref().map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase()).filter(|d| !d.is_empty()) {
        Some(d) => {
            validate::domain(&d).bad()?;
            if d.starts_with("*.") {
                return Err(AppError::bad("Use a normal domain (not a wildcard) for an application."));
            }
            Ok(Some(d))
        }
        None if required => Err(AppError::bad("Enter the domain for this application.")),
        None => Ok(None),
    }
}

/// Database (and user) name for a site app: "<prefix>_<domain letters>", short enough for the tenant prefix.
pub fn db_base(prefix: &str, domain: &str) -> String {
    let compact: String = domain.split('.').next().unwrap_or(domain).chars().filter(|c| c.is_ascii_alphanumeric()).take(12).collect::<String>().to_ascii_lowercase();
    let suffix = crate::crypto::password(4).to_ascii_lowercase();
    let suffix: String = suffix.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    format!("{prefix}_{compact}_{suffix}")
}

async fn install_site(state: AppState, user: CurrentUser, app: &SiteApp, b: InstallBody) -> AppResult<Json<Value>> {
    let domain = domain_of(&b, true)?.unwrap_or_default();
    let owner_id = user.owner_for_create(b.owner_id);
    // 1. database + its user (generated password)
    let base = db_base(app.db, &domain);
    let Json(dbv) = crate::routes::databases::create(
        State(state.clone()),
        user.clone(),
        HeaderMap::new(),
        Json(crate::routes::databases::CreateReq {
            engine: "mariadb".into(),
            name: base.clone(),
            user: Some(crate::routes::databases::NewUser { username: base.clone(), password: None }),
            note: Some(format!("{} {domain}", app.name)),
            owner_id: Some(owner_id),
        }),
    )
    .await?;
    let db_id = dbv["database"]["id"].as_i64().unwrap_or(0);
    let db_name = dbv["database"]["name"].as_str().unwrap_or(&base).to_string();
    let db_user = dbv["user"]["username"].as_str().unwrap_or(&base).to_string();
    let db_password = dbv["password"].as_str().unwrap_or("").to_string();
    // 2. the website
    let ssl = b.ssl.clone().filter(|s| s.issue);
    let body = crate::routes::websites::Body {
        kind: Some("php".into()),
        domains: Some(vec![domain.clone()]),
        web_root: Some(app.web_root.into()),
        preset: Some(app.preset.into()),
        owner_id: Some(owner_id),
        ssl: ssl.clone(),
        dns: b.dns.clone(),
        ..Default::default()
    };
    let site = match crate::routes::websites::create(State(state.clone()), user.clone(), Json(body)).await {
        Ok(Json(v)) => v,
        Err(e) => {
            let _ = crate::routes::databases::remove(State(state.clone()), user.clone(), HeaderMap::new(), Path(db_id)).await;
            return Err(e);
        }
    };
    let site_id = site["id"].as_i64().unwrap_or(0);
    let site_name = site["name"].as_str().unwrap_or("").to_string();
    let owner = site["owner"].as_str().unwrap_or("").to_string();
    let site_url = format!("{}://{domain}", if ssl.is_some() { "https" } else { "http" });
    // 3. the app files (a job: downloads take a while)
    let job = state.jobs.start("app.install", user.id);
    let job_id = job.id.clone();
    let actor = user.username.clone();
    let kind = app.kind;
    let db = AppDb { name: db_name.clone(), user: db_user.clone(), password: db_password.clone(), host: "localhost".into() };
    let st = state.clone();
    let app_name = app.name;
    tokio::spawn(async move {
        job.log(format!("Installing {app_name} into {site_name} ({site_url})"));
        let r = st.agent.call_logged(&actor, Op::SiteInstallApp { name: site_name, owner, app: kind, db: Some(db), site_url: site_url.clone() }, Some(job.sink())).await;
        if r.is_ok() {
            job.log(format!("Done. Open {site_url} to finish the setup."));
        }
        job.finish(r);
    });
    auth::audit(&state, Some(&user), "app.install", app.id, &domain, "").await;
    Ok(Json(json!({
        "job_id": job_id,
        "website_id": site_id,
        "database_id": db_id,
        "cert_job_id": site.get("job_id").cloned().unwrap_or(Value::Null),
        "dns_error": site.get("dns_error").cloned().unwrap_or(Value::Null),
        "credentials": {"Database": db_name, "Database user": db_user, "Database password": db_password},
    })))
}

fn reserved() -> &'static Mutex<HashSet<u16>> {
    static R: OnceLock<Mutex<HashSet<u16>>> = OnceLock::new();
    R.get_or_init(|| Mutex::new(HashSet::new()))
}

/// A free loopback port ≥ 20000: not published by a container, not a proxy target, not listening now.
async fn free_port(state: &AppState) -> AppResult<u16> {
    let mut used: HashSet<u16> = HashSet::new();
    for c in crate::routes::docker::all_containers(state).await.unwrap_or_default() {
        for p in c["Ports"].as_array().cloned().unwrap_or_default() {
            if let Some(n) = p["PublicPort"].as_u64() {
                used.insert(n as u16);
            }
        }
    }
    let targets: Vec<i64> = sqlx::query_scalar("SELECT upstream_port FROM proxy_hosts").fetch_all(&state.db).await?;
    used.extend(targets.into_iter().filter_map(|p| u16::try_from(p).ok()));
    let mut r = reserved().lock();
    for p in 20000u16..30000 {
        if used.contains(&p) || r.contains(&p) {
            continue;
        }
        if std::net::TcpListener::bind(("127.0.0.1", p)).is_ok() {
            r.insert(p);
            return Ok(p);
        }
    }
    Err(AppError::conflict("No free port between 20000 and 30000."))
}

/// The .env of a stack app: PORT, DOMAIN, extra ports, generated secrets.
pub fn stack_env(app: &StackApp, port: u16, extra_ports: &[u16], domain: &str, secret: impl Fn() -> String) -> (String, HashMap<String, String>) {
    let mut vars: Vec<(String, String)> = vec![("PORT".into(), port.to_string()), ("DOMAIN".into(), domain.to_string())];
    for (k, p) in app.ports.iter().zip(extra_ports) {
        vars.push((k.to_string(), p.to_string()));
    }
    for k in app.secrets {
        vars.push((k.to_string(), secret()));
    }
    let text = vars.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("\n") + "\n";
    (text, vars.into_iter().collect())
}

fn unique_suffix(base: &str, taken: &[String]) -> String {
    let base: String = base.chars().take(44).collect::<String>().trim_matches('-').to_string();
    if !taken.contains(&base) {
        return base;
    }
    (2..1000).map(|i| format!("{base}-{i}")).find(|n| !taken.contains(n)).unwrap_or(base)
}

async fn install_stack(state: AppState, user: CurrentUser, app: &StackApp, b: InstallBody) -> AppResult<Json<Value>> {
    let domain = domain_of(&b, app.web)?;
    let owner_id = user.owner_for_create(b.owner_id);
    if app.web {
        user.require(crate::auth::Feature::ProxySsl)?;
    }
    let base = match &domain {
        Some(d) => format!("{}-{}", app.id, crate::util::slugify(d.split('.').next().unwrap_or(d))),
        None => app.id.to_string(),
    };
    let taken: Vec<String> = sqlx::query_scalar("SELECT name FROM docker_stacks").fetch_all(&state.db).await?;
    let name = unique_suffix(&base, &taken);
    let port = free_port(&state).await?;
    let mut extra = Vec::new();
    for _ in app.ports {
        extra.push(free_port(&state).await?);
    }
    let (env_text, vars) = stack_env(app, port, &extra, domain.as_deref().unwrap_or(""), || crate::crypto::password(24));
    let release = |ports: Vec<u16>| {
        let mut r = reserved().lock();
        for p in ports {
            r.remove(&p);
        }
    };
    let mut all_ports = vec![port];
    all_ports.extend(extra.iter().copied());
    let created = crate::routes::stacks::create(
        State(state.clone()),
        user.clone(),
        HeaderMap::new(),
        Json(crate::routes::stacks::CreateReq { name: name.clone(), compose: app.compose.to_string(), env: env_text, owner_id: Some(owner_id) }),
    )
    .await;
    let Json(stack) = match created {
        Ok(s) => s,
        Err(e) => {
            release(all_ports);
            return Err(e);
        }
    };
    let stack_id = stack["id"].as_i64().unwrap_or(0);
    let (_, Json(up)) = crate::routes::stacks::action(State(state.clone()), user.clone(), HeaderMap::new(), Path((stack_id, "up".to_string()))).await?;
    release(all_ports);
    let mut out = json!({"job_id": up["job_id"], "stack_id": stack_id, "port": port});
    if let Some(d) = &domain {
        let body = crate::routes::proxies::Body {
            domains: Some(vec![d.clone()]),
            target_kind: Some("port".into()),
            upstream_host: Some("127.0.0.1".into()),
            upstream_port: Some(port as u32),
            websocket: Some(true),
            owner_id: Some(owner_id),
            ssl: b.ssl.clone().filter(|s| s.issue),
            dns: b.dns.clone(),
            ..Default::default()
        };
        match crate::routes::proxies::create(State(state.clone()), user.clone(), Json(body)).await {
            Ok(Json(p)) => {
                out["proxy_id"] = p["id"].clone();
                out["cert_job_id"] = p.get("job_id").cloned().unwrap_or(Value::Null);
                out["dns_error"] = p.get("dns_error").cloned().unwrap_or(Value::Null);
            }
            Err(e) => out["proxy_error"] = json!(e.message),
        }
    }
    let mut creds = serde_json::Map::new();
    for (label, key) in app.credentials {
        let v = match key.strip_prefix('=') {
            Some(lit) => lit.to_string(),
            None => vars.get(*key).cloned().unwrap_or_default(),
        };
        creds.insert(label.to_string(), json!(v));
    }
    if let Some(d) = &domain {
        creds.insert("URL".into(), json!(format!("https://{d}")));
    }
    out["credentials"] = Value::Object(creds);
    auth::audit(&state, Some(&user), "app.install", app.id, domain.as_deref().unwrap_or(&name), "").await;
    Ok(Json(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::routes::docker::policy;
    use std::path::PathBuf;

    #[test]
    fn templates_pass_the_tenant_policy() {
        let dir = PathBuf::from("/var/lib/cockpit/stacks/budi/x");
        for app in STACK_APPS {
            let extra: Vec<u16> = app.ports.iter().enumerate().map(|(i, _)| 21000 + i as u16).collect();
            let (env, vars) = stack_env(app, 20001, &extra, "app.example.com", || "s3cretS3cretS3cret".into());
            assert!(vars.contains_key("PORT"));
            let ctx = policy::ComposeCtx {
                username: "budi",
                stack_dir: &dir,
                bind_roots: vec![PathBuf::from("/var/www/users/budi"), dir.clone()],
                limits: policy::Limits { cpus: 1.0, mem_mb: 1024 },
                check_fs: false,
            };
            let out = crate::routes::stacks::prepare_for_tenant(app.compose, &env, &ctx).unwrap_or_else(|e| panic!("{}: {e}", app.id));
            assert!(out.contains("127.0.0.1"), "{}: {out}", app.id);
            assert!(!out.contains("${"), "{}: unresolved variable", app.id);
            for (_, key) in app.credentials {
                assert!(key.starts_with('=') || vars.contains_key(*key), "{}: credential {key}", app.id);
            }
        }
    }

    #[test]
    fn names() {
        let n = db_base("wp", "blog-saya.example.com");
        assert!(validate::db_name(&n).is_ok(), "{n}");
        assert!(n.starts_with("wp_blogsaya_"));
        assert!(n.len() <= 24);
        assert_eq!(unique_suffix("n8n-app", &["n8n-app".into(), "n8n-app-2".into()]), "n8n-app-3");
        assert_eq!(unique_suffix("gitea-x", &[]), "gitea-x");
    }
}
