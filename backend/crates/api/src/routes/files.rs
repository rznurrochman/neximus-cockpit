//! File manager. Every operation runs in the agent as the owner's Linux user, inside the owner's home
//! (admins may pass scope=server for the whole file system). Contents travel through file descriptors the
//! agent opens, so large uploads/downloads never go through JSON.
use crate::auth::{self, CurrentUser, Feature};
use crate::error::{AppError, AppResult, Check};
use crate::state::AppState;
use axum::body::Body;
use axum::extract::{Multipart, Query, State};
use axum::http::{header, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use cockpit_proto::{validate, ArchiveFormat, OpenMode, Op};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const EDIT_LIMIT: u64 = 5 * 1024 * 1024;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/files", get(list))
        .route("/api/files/content", get(read).put(write))
        .route("/api/files/mkdir", post(mkdir))
        .route("/api/files/delete", post(delete))
        .route("/api/files/rename", post(rename))
        .route("/api/files/copy", post(copy))
        .route("/api/files/chmod", post(chmod))
        .route("/api/files/extract", post(extract))
        .route("/api/files/compress", post(compress))
        .route("/api/files/upload", post(upload))
        .route("/api/files/download", get(download))
}

/// `?scope=server` on mutations (the SPA sends it in the query; a body field works too).
#[derive(Deserialize, Default)]
pub struct ScopeQ {
    #[serde(default)]
    scope: Option<String>,
}

#[derive(Deserialize, Default)]
pub struct Scope {
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    path: String,
}

/// The agent owner for the caller: their username, "root" for an admin's server scope, or — `scope=site:<id>` —
/// "<site owner>:sites/<site>" (`scope=website:<id>`) for a website's folder (collaborators with operator access; the agent then confines
/// every path to that folder and works as the site owner's Linux user, so files stay the owner's).
async fn owner(state: &AppState, user: &CurrentUser, scope: Option<&str>) -> AppResult<String> {
    if let Some(id) = scope.and_then(|s| s.strip_prefix("website:").or_else(|| s.strip_prefix("site:"))) {
        user.require(Feature::WebHosting)?;
        let id: i64 = id.parse().map_err(|_| AppError::bad("scope: website:<id>."))?;
        let (r, _) = crate::routes::websites::row_for(state, user, id, crate::access::act::SITE_FILES).await?;
        let owner = crate::usage::username(state, r.owner_id).await?;
        return Ok(format!("{owner}:sites/{}", r.name));
    }
    user.require(Feature::Files)?;
    if scope == Some("server") {
        user.require_admin()?;
        return Ok("root".into());
    }
    Ok(user.username.clone())
}

fn path(p: &str) -> AppResult<String> {
    validate::rel_path(p).bad()?;
    Ok(validate::clean_rel(p))
}

async fn list(State(state): State<AppState>, user: CurrentUser, Query(q): Query<Scope>) -> AppResult<Json<Value>> {
    let owner = owner(&state, &user, q.scope.as_deref()).await?;
    let p = path(&q.path)?;
    let v = state.agent.call(&user.username, Op::FsList { owner, path: p.clone() }).await?;
    Ok(Json(json!({"path": p, "entries": v.get("entries").cloned().unwrap_or(v)})))
}

async fn open(state: &AppState, user: &CurrentUser, owner: String, p: String, mode: OpenMode) -> AppResult<(Value, tokio::fs::File)> {
    let (meta, fd) = state.agent.call_fd(&user.username, Op::FsOpen { owner, path: p, mode }).await?;
    Ok((meta, tokio::fs::File::from_std(std::fs::File::from(fd))))
}

async fn read(State(state): State<AppState>, user: CurrentUser, Query(q): Query<Scope>) -> AppResult<Json<Value>> {
    let owner = owner(&state, &user, q.scope.as_deref()).await?;
    let p = path(&q.path)?;
    let (_, f) = open(&state, &user, owner, p.clone(), OpenMode::Read).await?;
    let size = f.metadata().await?.len();
    if size > EDIT_LIMIT {
        return Err(AppError::bad("This file is larger than 5 MB: download it instead."));
    }
    let mut buf = Vec::with_capacity(size as usize);
    f.take(EDIT_LIMIT + 1).read_to_end(&mut buf).await?;
    let binary = buf.iter().take(8192).any(|b| *b == 0) || std::str::from_utf8(&buf).is_err();
    let content = if binary { String::new() } else { String::from_utf8(buf).unwrap_or_default() };
    Ok(Json(json!({"path": p, "content": content, "size": size, "binary": binary})))
}

#[derive(Deserialize)]
struct WriteBody {
    path: String,
    content: String,
    scope: Option<String>,
}

async fn write(State(state): State<AppState>, user: CurrentUser, Query(sq): Query<ScopeQ>, Json(b): Json<WriteBody>) -> AppResult<StatusCode> {
    let owner = owner(&state, &user, b.scope.as_deref().or(sq.scope.as_deref())).await?;
    let p = path(&b.path)?;
    if p.is_empty() {
        return Err(AppError::bad("Choose a file."));
    }
    let (_, mut f) = open(&state, &user, owner, p.clone(), OpenMode::Write).await?;
    f.write_all(b.content.as_bytes()).await?;
    f.flush().await?;
    auth::audit(&state, Some(&user), "files.write", &p, "", "").await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct PathBody {
    path: String,
    scope: Option<String>,
}

async fn mkdir(State(state): State<AppState>, user: CurrentUser, Query(sq): Query<ScopeQ>, Json(b): Json<PathBody>) -> AppResult<StatusCode> {
    let owner = owner(&state, &user, b.scope.as_deref().or(sq.scope.as_deref())).await?;
    state.agent.call(&user.username, Op::FsMkdir { owner, path: path(&b.path)? }).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct PathsBody {
    paths: Vec<String>,
    scope: Option<String>,
}

async fn delete(State(state): State<AppState>, user: CurrentUser, Query(sq): Query<ScopeQ>, Json(b): Json<PathsBody>) -> AppResult<StatusCode> {
    let owner = owner(&state, &user, b.scope.as_deref().or(sq.scope.as_deref())).await?;
    let paths = b.paths.iter().map(|p| path(p)).collect::<AppResult<Vec<_>>>()?;
    if paths.iter().any(|p| p.is_empty()) {
        return Err(AppError::bad("The home folder itself cannot be deleted."));
    }
    state.agent.call(&user.username, Op::FsDelete { owner, paths: paths.clone() }).await?;
    auth::audit(&state, Some(&user), "files.delete", &paths.join(", "), "", "").await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct MoveBody {
    from: String,
    to: String,
    scope: Option<String>,
}

async fn rename(State(state): State<AppState>, user: CurrentUser, Query(sq): Query<ScopeQ>, Json(b): Json<MoveBody>) -> AppResult<StatusCode> {
    let owner = owner(&state, &user, b.scope.as_deref().or(sq.scope.as_deref())).await?;
    state.agent.call(&user.username, Op::FsRename { owner, from: path(&b.from)?, to: path(&b.to)? }).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn copy(State(state): State<AppState>, user: CurrentUser, Query(sq): Query<ScopeQ>, Json(b): Json<MoveBody>) -> AppResult<StatusCode> {
    let owner = owner(&state, &user, b.scope.as_deref().or(sq.scope.as_deref())).await?;
    state.agent.call(&user.username, Op::FsCopy { owner, from: path(&b.from)?, to: path(&b.to)? }).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct ChmodBody {
    path: String,
    mode: String,
    #[serde(default)]
    recursive: bool,
    scope: Option<String>,
}

async fn chmod(State(state): State<AppState>, user: CurrentUser, Query(sq): Query<ScopeQ>, Json(b): Json<ChmodBody>) -> AppResult<StatusCode> {
    let owner = owner(&state, &user, b.scope.as_deref().or(sq.scope.as_deref())).await?;
    state.agent.call(&user.username, Op::FsChmod { owner, path: path(&b.path)?, mode: b.mode, recursive: b.recursive }).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct ExtractBody {
    path: String,
    dest: String,
    scope: Option<String>,
}

async fn extract(State(state): State<AppState>, user: CurrentUser, Query(sq): Query<ScopeQ>, Json(b): Json<ExtractBody>) -> AppResult<StatusCode> {
    let owner = owner(&state, &user, b.scope.as_deref().or(sq.scope.as_deref())).await?;
    state.agent.call(&user.username, Op::FsExtract { owner, archive: path(&b.path)?, dest: path(&b.dest)? }).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct CompressBody {
    paths: Vec<String>,
    dest: String,
    format: ArchiveFormat,
    scope: Option<String>,
}

async fn compress(State(state): State<AppState>, user: CurrentUser, Query(sq): Query<ScopeQ>, Json(b): Json<CompressBody>) -> AppResult<StatusCode> {
    let owner = owner(&state, &user, b.scope.as_deref().or(sq.scope.as_deref())).await?;
    let paths = b.paths.iter().map(|p| path(p)).collect::<AppResult<Vec<_>>>()?;
    state.agent.call(&user.username, Op::FsCompress { owner, paths, dest: path(&b.dest)?, format: b.format }).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Multipart upload into folder `path`: each `file` part is streamed into a file the agent opened.
async fn upload(State(state): State<AppState>, user: CurrentUser, Query(q): Query<Scope>, mut mp: Multipart) -> AppResult<Json<Value>> {
    let owner = owner(&state, &user, q.scope.as_deref()).await?;
    let dir = path(&q.path)?;
    let mut saved = Vec::new();
    while let Some(mut field) = mp.next_field().await.map_err(|e| AppError::bad(format!("Upload: {e}")))? {
        let Some(name) = field.file_name().map(|n| n.rsplit(['/', '\\']).next().unwrap_or("").to_string()) else { continue };
        if name.is_empty() || name == "." || name == ".." || name.len() > 255 {
            return Err(AppError::bad("Bad file name."));
        }
        let target = if dir.is_empty() { name.clone() } else { format!("{dir}/{name}") };
        validate::rel_path(&target).bad()?;
        let (_, mut f) = open(&state, &user, owner.clone(), target.clone(), OpenMode::Write).await?;
        let mut size = 0u64;
        while let Some(chunk) = field.chunk().await.map_err(|e| AppError::bad(format!("Upload: {e}")))? {
            size += chunk.len() as u64;
            f.write_all(&chunk).await?;
        }
        f.flush().await?;
        saved.push(json!({"path": target, "size": size}));
    }
    auth::audit(&state, Some(&user), "files.upload", &dir, &format!("{} file(s)", saved.len()), "").await;
    Ok(Json(json!({"saved": saved})))
}

async fn download(State(state): State<AppState>, user: CurrentUser, Query(q): Query<Scope>) -> AppResult<Response> {
    let owner = owner(&state, &user, q.scope.as_deref()).await?;
    let p = path(&q.path)?;
    let (_, f) = open(&state, &user, owner, p.clone(), OpenMode::Read).await?;
    let size = f.metadata().await?.len();
    let name = p.rsplit('/').next().unwrap_or("download").replace(['"', '\\'], "_");
    let stream = tokio_util::io::ReaderStream::new(f);
    Response::builder()
        .header(header::CONTENT_TYPE, mime_guess::from_path(&name).first_or_octet_stream().as_ref())
        .header(header::CONTENT_LENGTH, size)
        .header(header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\""))
        .body(Body::from_stream(stream))
        .map_err(|e| AppError::internal(e.to_string()))
}
