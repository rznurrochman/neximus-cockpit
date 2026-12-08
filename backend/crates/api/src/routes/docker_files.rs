//! Container file manager (docs/API.md "Container file manager (phase 11)").
//!
//! Reading and writing go through Docker's archive API, which works for running and stopped containers alike:
//! GET archive streams a tar (we read the headers / the data we need and drop the rest), PUT archive extracts a tar we
//! build. Listing a running container uses `docker exec` (`find -printf`, then a `stat -c` loop) because it is far
//! cheaper than archiving a whole directory tree; the archive is the fallback (minimal images without a shell).
//! Delete / rename use `docker exec` (rm / mv) on a running container; on a stopped one they are done by the agent on
//! the host mountpoint, and only inside volumes / bind mounts.
//! Access: operator = list / read / download, manager (and owner/admin) = every write. Every write is audited.

use super::{docker, guard, ip};
use crate::access::act;
use crate::auth::{audit, CurrentUser, Feature};
use crate::ctar::{self, Entry, EntryType, TarReader};
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, Multipart, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use bollard::query_parameters::{ContainerArchiveInfoOptions, DownloadFromContainerOptions, UploadToContainerOptions};
use bollard::Docker;
use cockpit_proto::cfiles::{self, Mount, MountFsAction};
use cockpit_proto::Op;
use futures_util::{stream, StreamExt, TryStreamExt};
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::time::Duration;

/// Text editor limits.
const MAX_READ: u64 = 2 * 1024 * 1024;
const MAX_WRITE: usize = 5 * 1024 * 1024;
/// Upload limit (all files of one request).
const MAX_UPLOAD: u64 = 200 * 1024 * 1024;
/// Archive-listing fallback caps.
const LIST_MAX_ENTRIES: usize = 20_000;
const LIST_MAX_BYTES: u64 = 64 * 1024 * 1024;
/// exec output cap
const EXEC_MAX_OUT: usize = 16 * 1024 * 1024;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/docker/containers/{id}/files", get(list).delete(remove))
        .route("/api/docker/containers/{id}/files/content", get(read_content).put(write_content))
        .route("/api/docker/containers/{id}/files/upload", post(upload).layer(DefaultBodyLimit::max((MAX_UPLOAD + 16 * 1024 * 1024) as usize)))
        .route("/api/docker/containers/{id}/files/mkdir", post(mkdir))
        .route("/api/docker/containers/{id}/files/rename", post(rename))
        .route("/api/docker/containers/{id}/files/extract", post(extract))
        .route("/api/docker/containers/{id}/files/download", get(download))
}

// ---------------------------------------------------------------- context & helpers

struct Ctx {
    d: Docker,
    cid: String,
    name: String,
    running: bool,
    mounts: Vec<Mount>,
}

async fn ctx(state: &AppState, user: &CurrentUser, id: &str, need: crate::access::Level) -> AppResult<Ctx> {
    user.require(Feature::Docker)?;
    let (v, name, _, _) = guard(state, user, id, need).await?;
    Ok(Ctx {
        d: docker(state)?.clone(),
        cid: v["Id"].as_str().unwrap_or(id).to_string(),
        name,
        running: v["State"]["Running"].as_bool() == Some(true) && v["State"]["Paused"].as_bool() != Some(true),
        mounts: cfiles::mounts_from_inspect(&v),
    })
}

fn cpath(p: &str) -> AppResult<String> {
    cfiles::container_path(p).map_err(AppError::bad)
}

fn mount_info(c: &Ctx, p: &str) -> Value {
    cfiles::mount_info(&c.mounts, p)
}

fn ensure_writable(c: &Ctx, p: &str) -> AppResult<()> {
    if let Some(m) = cfiles::mount_for(&c.mounts, p) {
        if !m.rw {
            return Err(AppError::conflict(format!("{} is mounted read-only in this container.", m.destination)));
        }
    }
    Ok(())
}

fn refuse_protected(p: &str) -> AppResult<()> {
    if cfiles::is_protected(p) {
        return Err(AppError::bad(format!("{p} cannot be changed from the file manager.")));
    }
    Ok(())
}

#[derive(Debug, Clone)]
struct PathStat {
    kind: EntryType,
    size: u64,
    link_target: String,
}

/// Docker's path stat (lstat semantics: a symlink is reported as a link). None = does not exist.
async fn stat(c: &Ctx, p: &str) -> AppResult<Option<PathStat>> {
    match c.d.get_container_archive_info(&c.cid, Some(ContainerArchiveInfoOptions { path: p.to_string() })).await {
        Ok(s) => {
            let (kind, _) = ctar::from_go_mode(s.file_mode);
            Ok(Some(PathStat { kind, size: s.size.max(0) as u64, link_target: s.link_target }))
        }
        Err(bollard::errors::Error::DockerResponseServerError { status_code: 404, .. }) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Follow symlinks (≤ 8 hops) to the final path and its stat.
async fn resolve(c: &Ctx, p: &str) -> AppResult<(String, Option<PathStat>)> {
    let mut cur = p.to_string();
    for _ in 0..8 {
        match stat(c, &cur).await? {
            Some(s) if s.kind == EntryType::Link && !s.link_target.is_empty() => cur = ctar::resolve_link(&cur, &s.link_target),
            other => return Ok((cur, other)),
        }
    }
    Err(AppError::bad(format!("{p}: too many levels of symbolic links.")))
}

fn archive(c: &Ctx, p: &str) -> TarReader {
    TarReader::new(c.d.download_from_container(&c.cid, Some(DownloadFromContainerOptions { path: p.to_string() })))
}

/// The tar header Docker produces for `p` itself (uid/gid/mode); the rest of the stream is dropped.
async fn first_header(c: &Ctx, p: &str) -> AppResult<Option<ctar::TarHeader>> {
    let mut r = archive(c, p);
    r.next().await.map_err(|e| AppError::new(StatusCode::BAD_GATEWAY, e))
}

struct ExecOut {
    code: i64,
    stdout: Vec<u8>,
    stderr: String,
    truncated: bool,
}

/// Run `argv` (no shell interpolation) as root inside the running container.
async fn exec(c: &Ctx, argv: Vec<String>) -> AppResult<ExecOut> {
    use bollard::container::LogOutput;
    use bollard::exec::{CreateExecOptions, StartExecOptions, StartExecResults};
    let created = c
        .d
        .create_exec(
            &c.cid,
            CreateExecOptions::<String> { attach_stdout: Some(true), attach_stderr: Some(true), tty: Some(false), cmd: Some(argv), user: Some("0".into()), ..Default::default() },
        )
        .await?;
    let mut out = ExecOut { code: -1, stdout: Vec::new(), stderr: String::new(), truncated: false };
    let run = async {
        if let StartExecResults::Attached { mut output, .. } = c.d.start_exec(&created.id, Some(StartExecOptions { detach: false, tty: false, output_capacity: None })).await? {
            while let Some(item) = output.next().await {
                match item? {
                    LogOutput::StdOut { message } => {
                        if out.stdout.len() + message.len() > EXEC_MAX_OUT {
                            out.truncated = true;
                            break;
                        }
                        out.stdout.extend_from_slice(&message);
                    }
                    LogOutput::StdErr { message } if out.stderr.len() < 8192 => out.stderr.push_str(&String::from_utf8_lossy(&message)),
                    _ => {}
                }
            }
        }
        Ok::<(), bollard::errors::Error>(())
    };
    match tokio::time::timeout(Duration::from_secs(60), run).await {
        Ok(r) => r?,
        Err(_) => return Err(AppError::new(StatusCode::GATEWAY_TIMEOUT, "The command inside the container took too long.")),
    }
    if !out.truncated {
        if let Ok(i) = c.d.inspect_exec(&created.id).await {
            out.code = i.exit_code.unwrap_or(-1);
        }
    } else {
        out.code = 0;
    }
    Ok(out)
}

fn missing_program(o: &ExecOut) -> bool {
    o.code == 126 || o.code == 127 || o.stderr.contains("executable file not found") || o.stderr.contains("no such file or directory") && o.stdout.is_empty() && o.code != 0 && o.stderr.contains("exec")
}

fn exec_error(what: &str, prog: &str, o: &ExecOut) -> AppError {
    if missing_program(o) {
        return AppError::bad(format!(
            "This container has no `{prog}` program (a minimal image). Change the files inside a volume while the container is stopped instead."
        ));
    }
    let msg = o.stderr.trim().lines().last().unwrap_or("").trim().to_string();
    AppError::bad(if msg.is_empty() { format!("{what} failed (exit {}).", o.code) } else { format!("{what} failed: {msg}") })
}

/// One file name from an upload / a request, joined to `dir`.
fn child(dir: &str, name: &str) -> AppResult<String> {
    cfiles::join_name(dir, name).map_err(AppError::bad)
}

fn download_name(p: &str, dir: bool) -> String {
    let base = cfiles::base_name(p);
    let base = if base.is_empty() { "root" } else { base };
    let clean: String = base.chars().map(|c| if c.is_ascii_graphic() && c != '"' && c != '\\' || c == ' ' { c } else { '_' }).collect();
    if dir {
        format!("{clean}.tar.gz")
    } else {
        clean
    }
}

// ---------------------------------------------------------------- listing

#[derive(Deserialize)]
struct PathQ {
    #[serde(default = "root")]
    path: String,
}

fn root() -> String {
    "/".into()
}

const FIND_FMT: &str = "%y\t%s\t%T@\t%m\t%U\t%G\t%l\t%f\\0";
const STAT_SCRIPT: &str = "cd -- \"$1\" || exit 2\nfor f in .* *; do\n  case \"$f\" in .|..) continue;; esac\n  [ -e \"$f\" ] || [ -L \"$f\" ] || continue\n  m=$(stat -c '%f\t%s\t%Y\t%a\t%u\t%g' -- \"$f\" 2>/dev/null) || continue\n  l=''\n  [ -L \"$f\" ] && l=$(readlink -- \"$f\" 2>/dev/null)\n  printf '%s\\t%s\\t%s\\0' \"$m\" \"$l\" \"$f\"\ndone\n";

async fn list_entries(c: &Ctx, dir: &str) -> AppResult<(Vec<Entry>, bool, &'static str)> {
    if c.running {
        let find = vec!["find".into(), "-H".into(), dir.to_string(), "-mindepth".into(), "1".into(), "-maxdepth".into(), "1".into(), "-printf".into(), FIND_FMT.into()];
        if let Ok(o) = exec(c, find).await {
            if o.code == 0 {
                return Ok((ctar::parse_find(&o.stdout), o.truncated, "find"));
            }
        }
        let st = vec!["sh".into(), "-c".into(), STAT_SCRIPT.into(), "sh".into(), dir.to_string()];
        if let Ok(o) = exec(c, st).await {
            if o.code == 0 {
                return Ok((ctar::parse_stat(&o.stdout), o.truncated, "stat"));
            }
        }
    }
    // archive fallback: first-level headers of the directory's tar
    let mut r = archive(c, dir);
    let root_name = cfiles::base_name(dir).to_string();
    let root_name = if root_name.is_empty() { ".".to_string() } else { root_name };
    let mut out = Vec::new();
    let mut truncated = false;
    while let Some(h) = r.next().await.map_err(|e| AppError::new(StatusCode::BAD_GATEWAY, e))? {
        let name = if root_name == "." {
            let p = h.path.trim_start_matches("./").trim_end_matches('/');
            (!p.is_empty() && !p.contains('/')).then(|| p.to_string())
        } else {
            ctar::first_level(&root_name, &h)
        };
        if let Some(name) = name {
            out.push(Entry {
                name,
                kind: h.kind,
                size: h.size,
                mtime: h.mtime,
                mode: h.mode,
                uid: h.uid,
                gid: h.gid,
                link_target: (h.kind == EntryType::Link && !h.link.is_empty()).then(|| h.link.clone()),
            });
        }
        if out.len() >= LIST_MAX_ENTRIES || r.consumed > LIST_MAX_BYTES {
            truncated = true;
            break;
        }
    }
    Ok((out, truncated, "archive"))
}

async fn list(State(state): State<AppState>, user: CurrentUser, Path(id): Path<String>, Query(q): Query<PathQ>) -> AppResult<Json<Value>> {
    let c = ctx(&state, &user, &id, act::DOCKER_FILES_READ).await?;
    let p = cpath(&q.path)?;
    let (real, st) = resolve(&c, &p).await?;
    let st = st.ok_or_else(|| AppError::not_found(format!("{p}: not found.")))?;
    if st.kind != EntryType::Dir {
        return Err(AppError::bad(format!("{p} is not a folder.")));
    }
    let (mut entries, truncated, via) = list_entries(&c, &real).await?;
    ctar::sort_entries(&mut entries);
    Ok(Json(json!({
        "path": p,
        "resolved": (real != p).then_some(real.clone()),
        "running": c.running,
        "mount": mount_info(&c, &real),
        "entries": entries,
        "truncated": truncated,
        "via": via,
    })))
}

// ---------------------------------------------------------------- read / write content

async fn read_content(State(state): State<AppState>, user: CurrentUser, Path(id): Path<String>, Query(q): Query<PathQ>) -> AppResult<Json<Value>> {
    use base64::Engine;
    let c = ctx(&state, &user, &id, act::DOCKER_FILES_READ).await?;
    let p = cpath(&q.path)?;
    let (real, st) = resolve(&c, &p).await?;
    let st = st.ok_or_else(|| AppError::not_found(format!("{p}: not found.")))?;
    match st.kind {
        EntryType::File => {}
        EntryType::Dir => return Err(AppError::bad(format!("{p} is a folder."))),
        _ => return Err(AppError::bad(format!("{p} is not a regular file."))),
    }
    if st.size > MAX_READ {
        return Err(AppError::new(StatusCode::PAYLOAD_TOO_LARGE, format!("{p} is larger than 2 MB: download it instead.")));
    }
    let mut r = archive(&c, &real);
    let h = r.next().await.map_err(|e| AppError::new(StatusCode::BAD_GATEWAY, e))?.ok_or_else(|| AppError::not_found(format!("{p}: not found.")))?;
    let data = r.data_all(MAX_READ).await.map_err(|e| AppError::new(StatusCode::PAYLOAD_TOO_LARGE, e))?;
    let (content, encoding) = match String::from_utf8(data) {
        Ok(s) if !s.contains('\0') => (s, "utf8"),
        Ok(s) => (base64::engine::general_purpose::STANDARD.encode(s.as_bytes()), "base64"),
        Err(e) => (base64::engine::general_purpose::STANDARD.encode(e.as_bytes()), "base64"),
    };
    Ok(Json(json!({
        "path": p,
        "resolved": (real != p).then_some(real.clone()),
        "content": content,
        "encoding": encoding,
        "size": h.size,
        "mode": h.mode,
        "uid": h.uid,
        "gid": h.gid,
        "mtime": h.mtime,
        "mount": mount_info(&c, &real),
    })))
}

#[derive(Deserialize)]
struct WriteBody {
    path: String,
    content: String,
    #[serde(default = "utf8")]
    encoding: String,
    #[serde(default)]
    create: bool,
}

fn utf8() -> String {
    "utf8".into()
}

/// Metadata for a file about to be written: the existing file's, else mode 0644 with the parent folder's owner.
async fn write_meta(c: &Ctx, target: &str, existing: Option<&PathStat>) -> AppResult<(u32, u32, u32)> {
    if existing.is_some() {
        if let Some(h) = first_header(c, target).await? {
            return Ok((h.mode, h.uid, h.gid));
        }
    }
    let parent = cfiles::parent(target);
    match first_header(c, parent).await? {
        Some(h) => Ok((0o644, h.uid, h.gid)),
        None => Ok((0o644, 0, 0)),
    }
}

async fn put_tar(c: &Ctx, dir: &str, tar: Vec<u8>) -> AppResult<()> {
    let opts = UploadToContainerOptions { path: dir.to_string(), no_overwrite_dir_non_dir: Some("true".into()), ..Default::default() };
    c.d.upload_to_container(&c.cid, Some(opts), bollard::body_full(Bytes::from(tar))).await?;
    Ok(())
}

async fn write_content(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path(id): Path<String>, Json(b): Json<WriteBody>) -> AppResult<Json<Value>> {
    use base64::Engine;
    let c = ctx(&state, &user, &id, act::DOCKER_FILES_WRITE).await?;
    let p = cpath(&b.path)?;
    refuse_protected(&p)?;
    let bytes = match b.encoding.as_str() {
        "utf8" => b.content.into_bytes(),
        "base64" => base64::engine::general_purpose::STANDARD.decode(b.content.trim()).map_err(|e| AppError::bad(format!("base64: {e}")))?,
        _ => return Err(AppError::bad("encoding: utf8 or base64.")),
    };
    if bytes.len() > MAX_WRITE {
        return Err(AppError::new(StatusCode::PAYLOAD_TOO_LARGE, "Files written from the editor are limited to 5 MB: upload larger files."));
    }
    let (real, st) = resolve(&c, &p).await?;
    match &st {
        Some(s) if s.kind == EntryType::Dir => return Err(AppError::bad(format!("{p} is a folder."))),
        Some(s) if s.kind != EntryType::File => return Err(AppError::bad(format!("{p} is not a regular file."))),
        None if !b.create => return Err(AppError::not_found(format!("{p}: not found."))),
        _ => {}
    }
    refuse_protected(&real)?;
    ensure_writable(&c, &real)?;
    let parent = cfiles::parent(&real).to_string();
    match stat(&c, &parent).await? {
        Some(s) if s.kind == EntryType::Dir || s.kind == EntryType::Link => {}
        _ => return Err(AppError::not_found(format!("{parent}: folder not found."))),
    }
    let (mode, uid, gid) = write_meta(&c, &real, st.as_ref()).await?;
    let tar = ctar::single_file(cfiles::base_name(&real), &bytes, mode, uid, gid, crate::util::now());
    put_tar(&c, &parent, tar).await?;
    audit(&state, Some(&user), "container.file_write", &c.name, &real, &ip(&headers)).await;
    Ok(Json(json!({"path": p, "size": bytes.len(), "mount": mount_info(&c, &real)})))
}

// ---------------------------------------------------------------- upload

#[derive(Deserialize)]
struct UploadQ {
    path: String,
    #[serde(default)]
    overwrite: Option<String>,
}

/// Temporary files of one upload, removed when the request ends.
struct Spool(Vec<PathBuf>);

impl Drop for Spool {
    fn drop(&mut self) {
        for p in &self.0 {
            let _ = std::fs::remove_file(p);
        }
    }
}

struct Upfile {
    target: String,
    size: u64,
    tmp: PathBuf,
}

/// One tar stream from (header, spooled file, size) items: header, file data streamed from disk, padding … end blocks.
fn tar_body(items: Vec<(Vec<u8>, PathBuf, u64)>) -> impl futures_util::Stream<Item = std::io::Result<Bytes>> + Send + 'static {
    let mut parts: Vec<stream::BoxStream<'static, std::io::Result<Bytes>>> = Vec::new();
    for (hdr, tmp, size) in items {
        parts.push(stream::once(async move { Ok(Bytes::from(hdr)) }).boxed());
        parts.push(stream::once(async move { tokio::fs::File::open(tmp).await }).map_ok(tokio_util::io::ReaderStream::new).try_flatten().boxed());
        let pad = ctar::padding(size);
        if pad > 0 {
            parts.push(stream::once(async move { Ok(Bytes::from(vec![0u8; pad])) }).boxed());
        }
    }
    parts.push(stream::once(async { Ok(Bytes::from_static(&ctar::END)) }).boxed());
    stream::iter(parts).flatten()
}

async fn upload(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path(id): Path<String>, Query(q): Query<UploadQ>, mut mp: Multipart) -> AppResult<Json<Value>> {
    use tokio::io::AsyncWriteExt;
    let c = ctx(&state, &user, &id, act::DOCKER_FILES_WRITE).await?;
    let dir = cpath(&q.path)?;
    let overwrite = matches!(q.overwrite.as_deref(), Some("1") | Some("true"));
    let (dir, st) = resolve(&c, &dir).await?;
    if st.map(|s| s.kind) != Some(EntryType::Dir) {
        return Err(AppError::not_found(format!("{dir}: folder not found.")));
    }
    refuse_protected(&dir)?;
    ensure_writable(&c, &dir)?;
    let mut spool = Spool(Vec::new());
    let mut files: Vec<Upfile> = Vec::new();
    let mut total = 0u64;
    let base = std::env::temp_dir();
    while let Some(mut field) = mp.next_field().await.map_err(|e| AppError::bad(format!("Upload: {e}")))? {
        let Some(name) = field.file_name().map(|n| n.rsplit(['/', '\\']).next().unwrap_or("").to_string()) else { continue };
        let target = child(&dir, &name)?;
        if files.iter().any(|f| f.target == target) {
            return Err(AppError::bad(format!("{name} is in the upload twice.")));
        }
        let tmp = base.join(format!("cockpit-cup-{}-{}-{}", std::process::id(), crate::util::now(), spool.0.len()));
        spool.0.push(tmp.clone());
        let mut f = tokio::fs::OpenOptions::new().write(true).create_new(true).open(&tmp).await?;
        let mut size = 0u64;
        while let Some(chunk) = field.chunk().await.map_err(|e| AppError::bad(format!("Upload: {e}")))? {
            size += chunk.len() as u64;
            total += chunk.len() as u64;
            if total > MAX_UPLOAD {
                return Err(AppError::new(StatusCode::PAYLOAD_TOO_LARGE, "Uploads are limited to 200 MB per request."));
            }
            f.write_all(&chunk).await?;
        }
        f.flush().await?;
        files.push(Upfile { target, size, tmp });
    }
    if files.is_empty() {
        return Err(AppError::bad("No file in the upload."));
    }
    // existing names: refused unless overwrite; an existing folder is never replaced by a file
    let mut existing = Vec::new();
    let mut metas = Vec::new();
    for f in &files {
        let st = stat(&c, &f.target).await?;
        if let Some(s) = &st {
            if s.kind == EntryType::Dir {
                return Err(AppError::conflict(format!("{} is a folder.", f.target)));
            }
            existing.push(f.target.clone());
        }
        metas.push(st);
    }
    if !existing.is_empty() && !overwrite {
        return Err(AppError::new(StatusCode::CONFLICT, format!("Already exists: {}. Send overwrite=1 to replace.", existing.join(", "))));
    }
    let dir_meta = first_header(&c, &dir).await?;
    let (duid, dgid) = dir_meta.map(|h| (h.uid, h.gid)).unwrap_or((0, 0));
    let now = crate::util::now();
    let mut items = Vec::new();
    for (f, st) in files.iter().zip(metas.iter()) {
        let (mode, uid, gid) = match st {
            Some(_) => match first_header(&c, &f.target).await? {
                Some(h) => (h.mode, h.uid, h.gid),
                None => (0o644, duid, dgid),
            },
            None => (0o644, duid, dgid),
        };
        let hdr = ctar::entry_header(&ctar::NewEntry { name: cfiles::base_name(&f.target), kind: EntryType::File, size: f.size, mode, uid, gid, mtime: now });
        items.push((hdr, f.tmp.clone(), f.size));
    }
    let body = tar_body(items);
    let opts = UploadToContainerOptions { path: dir.clone(), no_overwrite_dir_non_dir: Some("true".into()), ..Default::default() };
    c.d.upload_to_container(&c.cid, Some(opts), bollard::body_try_stream(body)).await?;
    drop(spool);
    let saved: Vec<Value> = files.iter().map(|f| json!({"path": f.target, "size": f.size})).collect();
    audit(&state, Some(&user), "container.file_upload", &c.name, &format!("{dir}: {} file(s), {} bytes", files.len(), total), &ip(&headers)).await;
    Ok(Json(json!({"saved": saved, "mount": mount_info(&c, &dir)})))
}

// ---------------------------------------------------------------- mkdir / rename / delete

#[derive(Deserialize)]
struct MkdirBody {
    path: String,
}

async fn mkdir(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path(id): Path<String>, Json(b): Json<MkdirBody>) -> AppResult<Json<Value>> {
    let c = ctx(&state, &user, &id, act::DOCKER_FILES_WRITE).await?;
    let p = cpath(&b.path)?;
    refuse_protected(&p)?;
    ensure_writable(&c, &p)?;
    if stat(&c, &p).await?.is_some() {
        return Err(AppError::conflict(format!("{p}: already exists.")));
    }
    let parent = cfiles::parent(&p).to_string();
    let (parent_real, pst) = resolve(&c, &parent).await?;
    if pst.map(|s| s.kind) != Some(EntryType::Dir) {
        return Err(AppError::not_found(format!("{parent}: folder not found.")));
    }
    // a directory entry through PUT archive: works running or stopped, needs no program in the image
    let (uid, gid) = first_header(&c, &parent_real).await?.map(|h| (h.uid, h.gid)).unwrap_or((0, 0));
    put_tar(&c, &parent_real, ctar::single_dir(cfiles::base_name(&p), 0o755, uid, gid, crate::util::now())).await?;
    audit(&state, Some(&user), "container.file_mkdir", &c.name, &p, &ip(&headers)).await;
    Ok(Json(json!({"path": p, "mount": mount_info(&c, &p)})))
}

#[derive(Deserialize)]
struct RenameBody {
    from: String,
    to: String,
}

async fn rename(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path(id): Path<String>, Json(b): Json<RenameBody>) -> AppResult<Json<Value>> {
    let c = ctx(&state, &user, &id, act::DOCKER_FILES_WRITE).await?;
    let from = cpath(&b.from)?;
    let to = cpath(&b.to)?;
    refuse_protected(&from)?;
    refuse_protected(&to)?;
    if from == to {
        return Err(AppError::bad("The new name is the same."));
    }
    if to.starts_with(&format!("{from}/")) {
        return Err(AppError::bad("A folder cannot be moved into itself."));
    }
    ensure_writable(&c, &from)?;
    ensure_writable(&c, &to)?;
    if stat(&c, &from).await?.is_none() {
        return Err(AppError::not_found(format!("{from}: not found.")));
    }
    if stat(&c, &to).await?.is_some() {
        return Err(AppError::conflict(format!("{to}: already exists.")));
    }
    if c.running {
        let o = exec(&c, vec!["mv".into(), "--".into(), from.clone(), to.clone()]).await?;
        if o.code != 0 {
            return Err(exec_error("Rename", "mv", &o));
        }
    } else {
        state.agent.call(&user.username, Op::ContainerMountFs { container: c.cid.clone(), path: from.clone(), action: MountFsAction::Rename { to: to.clone() } }).await?;
    }
    audit(&state, Some(&user), "container.file_rename", &c.name, &format!("{from} → {to}"), &ip(&headers)).await;
    Ok(Json(json!({"path": to, "mount": mount_info(&c, &to)})))
}

#[derive(Deserialize)]
struct ExtractBody {
    path: String,
    dest: String,
}

/// Unpack a .zip / .7z / .tar* of the container into one of its folders. The agent copies the archive out, checks it,
/// unpacks it on the host and copies the files back (owned like the destination folder): works running or stopped and
/// needs no unzip/7z in the image.
async fn extract(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path(id): Path<String>, Json(b): Json<ExtractBody>) -> AppResult<Json<Value>> {
    let c = ctx(&state, &user, &id, act::DOCKER_FILES_WRITE).await?;
    let archive = cpath(&b.path)?;
    let dest = cpath(&b.dest)?;
    refuse_protected(&dest)?;
    ensure_writable(&c, &dest)?;
    if cockpit_proto::archive::kind(&archive).is_none() {
        return Err(AppError::bad(format!("Supported archives: {}", cockpit_proto::archive::SUPPORTED)));
    }
    let (archive_real, ast) = resolve(&c, &archive).await?;
    let Some(ast) = ast.filter(|s| s.kind == EntryType::File) else {
        return Err(AppError::not_found(format!("{archive}: file not found.")));
    };
    // security review M1: the size Docker reports, before anything is copied to the host (a sparse file can be huge)
    let max = cockpit_proto::archive::CONTAINER_EXTRACT_MAX_ARCHIVE;
    if ast.size > max {
        return Err(AppError::bad(format!("{archive} is larger than {} GB: not extracted.", max >> 30)));
    }
    let (dest_real, dst) = resolve(&c, &dest).await?;
    if dst.map(|s| s.kind) != Some(EntryType::Dir) {
        return Err(AppError::not_found(format!("{dest}: folder not found.")));
    }
    let (uid, gid) = first_header(&c, &dest_real).await?.map(|h| (h.uid, h.gid)).unwrap_or((0, 0));
    let v = state.agent.call(&user.username, Op::ContainerExtract { container: c.cid.clone(), archive: archive_real, dest: dest_real, uid, gid }).await?;
    audit(&state, Some(&user), "container.file_extract", &c.name, &format!("{archive} → {dest}"), &ip(&headers)).await;
    Ok(Json(json!({"dest": dest, "files": v["files"], "bytes": v["bytes"], "mount": mount_info(&c, &dest)})))
}

#[derive(Deserialize)]
struct DeleteQ {
    path: String,
    #[serde(default)]
    recursive: Option<String>,
}

async fn remove(State(state): State<AppState>, user: CurrentUser, headers: HeaderMap, Path(id): Path<String>, Query(q): Query<DeleteQ>) -> AppResult<StatusCode> {
    let c = ctx(&state, &user, &id, act::DOCKER_FILES_WRITE).await?;
    let p = cpath(&q.path)?;
    refuse_protected(&p)?;
    ensure_writable(&c, &p)?;
    let recursive = matches!(q.recursive.as_deref(), Some("1") | Some("true"));
    let st = stat(&c, &p).await?.ok_or_else(|| AppError::not_found(format!("{p}: not found.")))?;
    if let Some(m) = cfiles::mount_for(&c.mounts, &p) {
        if m.destination == p {
            return Err(AppError::bad(format!("{p} is the root of a mount: it cannot be deleted.")));
        }
    }
    if c.running {
        let (prog, argv): (&str, Vec<String>) = match (st.kind, recursive) {
            (EntryType::Dir, false) => ("rmdir", vec!["rmdir".into(), "--".into(), p.clone()]),
            (EntryType::Dir, true) => ("rm", vec!["rm".into(), "-rf".into(), "--".into(), p.clone()]),
            _ => ("rm", vec!["rm".into(), "-f".into(), "--".into(), p.clone()]),
        };
        let o = exec(&c, argv).await?;
        if o.code != 0 {
            return Err(exec_error("Delete", prog, &o));
        }
    } else {
        state.agent.call(&user.username, Op::ContainerMountFs { container: c.cid.clone(), path: p.clone(), action: MountFsAction::Delete { recursive } }).await?;
    }
    audit(&state, Some(&user), "container.file_delete", &c.name, &format!("{p}{}", if recursive { " (recursive)" } else { "" }), &ip(&headers)).await;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------- download

async fn download(State(state): State<AppState>, user: CurrentUser, Path(id): Path<String>, Query(q): Query<PathQ>) -> AppResult<Response> {
    use async_compression::tokio::bufread::GzipEncoder;
    let c = ctx(&state, &user, &id, act::DOCKER_FILES_READ).await?;
    let p = cpath(&q.path)?;
    let (real, st) = resolve(&c, &p).await?;
    let st = st.ok_or_else(|| AppError::not_found(format!("{p}: not found.")))?;
    match st.kind {
        EntryType::File => {
            let mut r = archive(&c, &real);
            let h = r.next().await.map_err(|e| AppError::new(StatusCode::BAD_GATEWAY, e))?.ok_or_else(|| AppError::not_found(format!("{p}: not found.")))?;
            let name = download_name(&p, false);
            // the entry's data, chunk by chunk; an error ends the body (the client sees a short download)
            let body = stream::unfold(Some(r), |state| async move {
                let mut r = state?;
                match r.data_chunk().await {
                    Ok(Some(b)) => Some((Ok::<Bytes, std::io::Error>(b), Some(r))),
                    Ok(None) => None,
                    Err(e) => Some((Err(std::io::Error::other(e)), None)),
                }
            });
            Response::builder()
                .header(header::CONTENT_TYPE, mime_guess::from_path(&name).first_or_octet_stream().as_ref())
                .header(header::CONTENT_LENGTH, h.size)
                .header(header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\""))
                .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
                .body(Body::from_stream(body))
                .map_err(|e| AppError::internal(e.to_string()))
        }
        EntryType::Dir => {
            let name = download_name(&p, true);
            let tar = c.d.download_from_container(&c.cid, Some(DownloadFromContainerOptions { path: real.clone() })).map_err(std::io::Error::other);
            let gz = GzipEncoder::new(tokio_util::io::StreamReader::new(tar));
            Response::builder()
                .header(header::CONTENT_TYPE, "application/gzip")
                .header(header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\""))
                .body(Body::from_stream(tokio_util::io::ReaderStream::new(gz)))
                .map_err(|e| AppError::internal(e.to_string()))
        }
        _ => Err(AppError::bad(format!("{p} is not a regular file or folder."))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn download_names_are_safe() {
        assert_eq!(download_name("/etc/nginx/nginx.conf", false), "nginx.conf");
        assert_eq!(download_name("/var/www", true), "www.tar.gz");
        assert_eq!(download_name("/", true), "root.tar.gz");
        assert_eq!(download_name("/a/we\"ird\\näme", false), "we_ird_n_me");
    }

    #[test]
    fn missing_programs_are_recognised() {
        let o = |code, err: &str| ExecOut { code, stdout: Vec::new(), stderr: err.into(), truncated: false };
        assert!(missing_program(&o(127, "")));
        assert!(missing_program(&o(126, "")));
        assert!(missing_program(&o(-1, "OCI runtime exec failed: exec failed: unable to start container process: exec: \"rm\": executable file not found in $PATH")));
        assert!(!missing_program(&o(1, "rm: can't remove '/x': Permission denied")));
        let e = exec_error("Delete", "rm", &o(1, "rm: can't remove '/x': Permission denied\n"));
        assert!(e.message.contains("Permission denied"), "{}", e.message);
    }

    #[tokio::test]
    async fn upload_stream_is_a_valid_tar() {
        let dir = std::env::temp_dir().join(format!("cockpit-tarbody-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let a = dir.join("a");
        let b = dir.join("b");
        std::fs::write(&a, vec![1u8; 700]).unwrap();
        std::fs::write(&b, b"bee").unwrap();
        let h = |n: &str, size| ctar::entry_header(&ctar::NewEntry { name: n, kind: EntryType::File, size, mode: 0o640, uid: 7, gid: 8, mtime: 9 });
        let body = tar_body(vec![(h("a.bin", 700), a, 700), (h("b b.txt", 3), b, 3)]);
        let mut r = TarReader::new(body);
        let h1 = r.next().await.unwrap().unwrap();
        assert_eq!((h1.path.as_str(), h1.size, h1.uid, h1.mode), ("a.bin", 700, 7, 0o640));
        assert_eq!(r.data_all(1 << 20).await.unwrap(), vec![1u8; 700]);
        let h2 = r.next().await.unwrap().unwrap();
        assert_eq!(h2.path, "b b.txt");
        assert_eq!(r.data_all(10).await.unwrap(), b"bee");
        assert!(r.next().await.unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Live Docker test (needs the docker socket and the local alpine:3.22 image):
    /// `cargo test -p cockpit-api docker_files::tests::live -- --ignored`. Uses only `nxtest-fm*` names.
    #[tokio::test]
    #[ignore]
    async fn live() {
        use bollard::models::{ContainerCreateBody, HostConfig};
        use bollard::query_parameters::{CreateContainerOptionsBuilder, RemoveContainerOptionsBuilder, RemoveVolumeOptionsBuilder};
        let d = Docker::connect_with_local_defaults().unwrap();
        let name = "nxtest-fm";
        let _ = d.remove_container(name, Some(RemoveContainerOptionsBuilder::new().force(true).build())).await;
        d.create_container(
            Some(CreateContainerOptionsBuilder::new().name(name).build()),
            ContainerCreateBody {
                image: Some("alpine:3.22".into()),
                cmd: Some(vec!["sleep".into(), "600".into()]),
                host_config: Some(HostConfig { binds: Some(vec!["nxtest-fm-vol:/data".into()]), ..Default::default() }),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        d.start_container(name, None).await.unwrap();
        let inspect = serde_json::to_value(d.inspect_container(name, None).await.unwrap()).unwrap();
        let mut c = Ctx { d: d.clone(), cid: inspect["Id"].as_str().unwrap().to_string(), name: name.into(), running: true, mounts: cfiles::mounts_from_inspect(&inspect) };
        let result = async {
            assert_eq!(cfiles::mount_info(&c.mounts, "/data/x")["kind"], "volume");
            // busybox find has no -printf: the stat fallback answers
            let (root, _, via) = list_entries(&c, "/").await.unwrap();
            assert!(root.iter().any(|e| e.name == "etc" && e.kind == EntryType::Dir), "{via}: {root:?}");
            let (etc, _, _) = list_entries(&c, "/etc").await.unwrap();
            assert!(etc.iter().any(|e| e.name == "passwd" && e.kind == EntryType::File));
            // write with metadata, read back through the archive
            put_tar(&c, "/data", ctar::single_file("hello world.txt", b"hi\n", 0o640, 1000, 1000, 1_700_000_000)).await.unwrap();
            let h = first_header(&c, "/data/hello world.txt").await.unwrap().unwrap();
            assert_eq!((h.uid, h.gid, h.mode, h.size), (1000, 1000, 0o640, 3));
            let mut r = archive(&c, "/data/hello world.txt");
            r.next().await.unwrap();
            assert_eq!(r.data_all(10).await.unwrap(), b"hi\n");
            put_tar(&c, "/data", ctar::single_dir("sub", 0o755, 0, 0, 1)).await.unwrap();
            assert_eq!(stat(&c, "/data/sub").await.unwrap().unwrap().kind, EntryType::Dir);
            let o = exec(&c, vec!["mv".into(), "--".into(), "/data/hello world.txt".into(), "/data/sub/moved.txt".into()]).await.unwrap();
            assert_eq!(o.code, 0, "{}", o.stderr);
            assert!(stat(&c, "/data/sub/moved.txt").await.unwrap().is_some());
            // upload stream with two files
            let dir = std::env::temp_dir().join(format!("cockpit-live-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("u1"), vec![b'x'; 5000]).unwrap();
            let hdr = ctar::entry_header(&ctar::NewEntry { name: "up.bin", kind: EntryType::File, size: 5000, mode: 0o600, uid: 0, gid: 0, mtime: 1 });
            let opts = UploadToContainerOptions { path: "/data".into(), no_overwrite_dir_non_dir: Some("true".into()), ..Default::default() };
            d.upload_to_container(&c.cid, Some(opts), bollard::body_try_stream(tar_body(vec![(hdr, dir.join("u1"), 5000)]))).await.unwrap();
            assert_eq!(stat(&c, "/data/up.bin").await.unwrap().unwrap().size, 5000);
            let _ = std::fs::remove_dir_all(&dir);
            // a symlink to a folder lists the target
            exec(&c, vec!["ln".into(), "-s".into(), "/data/sub".into(), "/data/link".into()]).await.unwrap();
            assert_eq!(resolve(&c, "/data/link").await.unwrap().0, "/data/sub");
            // delete; a missing program is reported clearly
            let o = exec(&c, vec!["rm".into(), "-rf".into(), "--".into(), "/data/sub".into()]).await.unwrap();
            assert_eq!(o.code, 0);
            assert!(stat(&c, "/data/sub").await.unwrap().is_none());
            let o = exec(&c, vec!["no-such-program".into()]).await.unwrap();
            assert!(missing_program(&o), "{} {}", o.code, o.stderr);
            // stopped: listing and reading through the archive still work
            d.stop_container(name, None).await.unwrap();
            c.running = false;
            let (etc, _, via) = list_entries(&c, "/etc").await.unwrap();
            assert_eq!(via, "archive");
            assert!(etc.iter().any(|e| e.name == "passwd"));
            let (data, _, _) = list_entries(&c, "/data").await.unwrap();
            assert!(data.iter().any(|e| e.name == "up.bin" && e.size == 5000), "{data:?}");
            put_tar(&c, "/data", ctar::single_file("while-stopped.txt", b"ok", 0o644, 0, 0, 1)).await.unwrap();
            assert!(stat(&c, "/data/while-stopped.txt").await.unwrap().is_some());
        }
        .await;
        let _ = d.remove_container(name, Some(RemoveContainerOptionsBuilder::new().force(true).build())).await;
        let _ = d.remove_volume("nxtest-fm-vol", Some(RemoveVolumeOptionsBuilder::new().force(true).build())).await;
        result
    }

    #[test]
    fn the_stat_script_uses_real_tabs_and_positional_args() {
        assert!(STAT_SCRIPT.contains("stat -c '%f\t%s\t%Y\t%a\t%u\t%g'"));
        assert!(STAT_SCRIPT.contains("cd -- \"$1\""));
        assert!(FIND_FMT.ends_with("%f\\0"));
    }
}
