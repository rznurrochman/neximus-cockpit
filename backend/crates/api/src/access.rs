//! Who may do what on a resource (phase 9): the admin, the owner, or a collaborator with a role.
//!
//! Every resource keeps one owner. A share (`resource_shares`) gives another user `viewer`, `operator` or `manager`
//! on one resource. Routes ask for the minimum level an action needs (`need`), which answers 404 when the caller has
//! no access at all (exactly like before sharing existed) and 403 when the level is too low. Deleting, transferring and
//! sharing stay owner/admin actions (`Level::Owner`). The module's feature permission (e.g. `can_manage_docker`) is
//! still checked by each route with `user.require(...)`, so a share to a user without that permission is inactive.
use crate::auth::{CurrentUser, Feature};
use crate::error::{AppError, AppResult};
use serde_json::{json, Value};
use sqlx::SqlitePool;
use std::collections::HashMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    None,
    Viewer,
    Operator,
    Manager,
    Owner,
    Admin,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Level::None => "none",
            Level::Viewer => "viewer",
            Level::Operator => "operator",
            Level::Manager => "manager",
            Level::Owner => "owner",
            Level::Admin => "admin",
        }
    }

    /// A role that can be granted with a share.
    pub fn role(s: &str) -> Option<Level> {
        match s {
            "viewer" => Some(Level::Viewer),
            "operator" => Some(Level::Operator),
            "manager" => Some(Level::Manager),
            _ => None,
        }
    }

    /// Owner or admin (full control, may delete/transfer/share).
    pub fn full(self) -> bool {
        self >= Level::Owner
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Website,
    Proxy,
    Stack,
    Container,
    Database,
    MailDomain,
}

impl Kind {
    pub const ALL: [Kind; 6] = [Kind::Website, Kind::Proxy, Kind::Stack, Kind::Container, Kind::Database, Kind::MailDomain];

    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Website => "website",
            Kind::Proxy => "proxy",
            Kind::Stack => "stack",
            Kind::Container => "container",
            Kind::Database => "database",
            Kind::MailDomain => "mail_domain",
        }
    }

    pub fn parse(s: &str) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| k.as_str() == s)
    }

    pub fn label(self) -> &'static str {
        match self {
            Kind::Website => "website",
            Kind::Proxy => "proxy host",
            Kind::Stack => "stack",
            Kind::Container => "container",
            Kind::Database => "database",
            Kind::MailDomain => "mail domain",
        }
    }

    /// The module permission a collaborator also needs.
    pub fn feature(self) -> Feature {
        match self {
            Kind::Website => Feature::WebHosting,
            Kind::Proxy => Feature::ProxySsl,
            Kind::Stack | Kind::Container => Feature::Docker,
            Kind::Database => Feature::Dbms,
            Kind::MailDomain => Feature::Mail,
        }
    }

    /// Resources keyed by an integer id (the others by name: container name, mail domain).
    pub fn numeric(self) -> bool {
        !matches!(self, Kind::Container | Kind::MailDomain)
    }
}

/// The caller's level from the owner and an optional share role (pure).
pub fn level_of(user_id: i64, is_admin: bool, owner_id: Option<i64>, share: Option<Level>) -> Level {
    if is_admin {
        Level::Admin
    } else if owner_id == Some(user_id) {
        Level::Owner
    } else {
        share.unwrap_or(Level::None)
    }
}

/// 404 without access (nothing changes for outsiders), 403 when the level is too low.
pub fn check(have: Level, need: Level, kind: Kind) -> AppResult<()> {
    if have == Level::None {
        return Err(AppError::not_found("Not found."));
    }
    if have < need {
        let what = match need {
            Level::Owner | Level::Admin => "Only the owner or an administrator can do this.".to_string(),
            n => format!("Your access to this {} ({}) does not allow this: it needs {}.", kind.label(), have.as_str(), n.as_str()),
        };
        return Err(AppError::forbidden(what));
    }
    Ok(())
}

/// The role a user was given on a resource.
pub async fn share_role(db: &SqlitePool, kind: Kind, key: &str, user_id: i64) -> AppResult<Option<Level>> {
    let r: Option<String> = sqlx::query_scalar("SELECT role FROM resource_shares WHERE resource_type = ? AND resource_key = ? AND user_id = ?")
        .bind(kind.as_str())
        .bind(key)
        .bind(user_id)
        .fetch_optional(db)
        .await?;
    Ok(r.as_deref().and_then(Level::role))
}

/// The caller's level on a resource owned by `owner_id`.
pub async fn level(db: &SqlitePool, user: &CurrentUser, kind: Kind, key: &str, owner_id: Option<i64>) -> AppResult<Level> {
    if user.is_admin() || owner_id == Some(user.id) {
        return Ok(level_of(user.id, user.is_admin(), owner_id, None));
    }
    let role = share_role(db, kind, key, user.id).await?;
    Ok(level_of(user.id, false, owner_id, role))
}

/// Require at least `need` on a resource; returns the caller's level.
pub async fn need(db: &SqlitePool, user: &CurrentUser, kind: Kind, key: &str, owner_id: i64, need: Level) -> AppResult<Level> {
    let have = level(db, user, kind, key, Some(owner_id)).await?;
    check(have, need, kind)?;
    Ok(have)
}

/// `need` for resources keyed by an integer id.
pub async fn need_id(db: &SqlitePool, user: &CurrentUser, kind: Kind, id: i64, owner_id: i64, lvl: Level) -> AppResult<Level> {
    need(db, user, kind, &id.to_string(), owner_id, lvl).await
}

/// A container: owned by `owner` (username), maybe part of the stack `project`. The container's own share and the
/// share of its stack both count (the higher one wins).
pub async fn container_level(db: &SqlitePool, user: &CurrentUser, name: &str, owner: Option<&str>, project: Option<&str>) -> AppResult<Level> {
    if user.is_admin() {
        return Ok(Level::Admin);
    }
    if owner == Some(user.username.as_str()) {
        return Ok(Level::Owner);
    }
    let mut best = share_role(db, Kind::Container, name, user.id).await?.unwrap_or(Level::None);
    if let Some(p) = project {
        let sid: Option<i64> = sqlx::query_scalar("SELECT id FROM docker_stacks WHERE name = ?").bind(p).fetch_optional(db).await?;
        if let Some(sid) = sid {
            if let Some(r) = share_role(db, Kind::Stack, &sid.to_string(), user.id).await? {
                best = best.max(r);
            }
        }
    }
    Ok(best)
}

/// Resources of a kind shared with a user: key → role.
pub async fn shared_with_me(db: &SqlitePool, user_id: i64, kind: Kind) -> AppResult<HashMap<String, Level>> {
    let rows: Vec<(String, String)> = sqlx::query_as("SELECT resource_key, role FROM resource_shares WHERE resource_type = ? AND user_id = ?")
        .bind(kind.as_str())
        .bind(user_id)
        .fetch_all(db)
        .await?;
    Ok(rows.into_iter().filter_map(|(k, r)| Level::role(&r).map(|l| (k, l))).collect())
}

/// Integer ids shared with a user (for SQL lists).
pub async fn shared_ids(db: &SqlitePool, user: &CurrentUser, kind: Kind) -> AppResult<HashMap<i64, Level>> {
    if user.is_admin() {
        return Ok(HashMap::new());
    }
    Ok(shared_with_me(db, user.id, kind).await?.into_iter().filter_map(|(k, l)| k.parse::<i64>().ok().map(|id| (id, l))).collect())
}

/// Keys of a kind that have at least one share (admin `?shared=only|exclude`).
pub async fn keys_with_shares(db: &SqlitePool, kind: Kind) -> AppResult<std::collections::HashSet<String>> {
    let v: Vec<String> = sqlx::query_scalar("SELECT DISTINCT resource_key FROM resource_shares WHERE resource_type = ?").bind(kind.as_str()).fetch_all(db).await?;
    Ok(v.into_iter().collect())
}

/// `?shared=` on lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SharedFilter {
    All,
    /// only resources shared with me (admins: resources that have shares)
    Only,
    /// only my own (admins: resources without shares)
    Exclude,
}

impl SharedFilter {
    pub fn parse(s: Option<&str>) -> AppResult<SharedFilter> {
        match s {
            None | Some("") | Some("all") => Ok(SharedFilter::All),
            Some("only") => Ok(SharedFilter::Only),
            Some("exclude") => Ok(SharedFilter::Exclude),
            Some(_) => Err(AppError::bad("shared: only, exclude or all.")),
        }
    }

    /// Keep an item of a list? `shared_level` = the caller's share role (None when it is theirs / admin),
    /// `has_shares` = the item has any share (admins).
    pub fn keep(self, is_admin: bool, shared_level: Option<Level>, has_shares: bool) -> bool {
        match (self, is_admin) {
            (SharedFilter::All, _) => true,
            (SharedFilter::Only, true) => has_shares,
            (SharedFilter::Exclude, true) => !has_shares,
            (SharedFilter::Only, false) => shared_level.is_some(),
            (SharedFilter::Exclude, false) => shared_level.is_none(),
        }
    }
}

/// Everything a list needs to decorate and filter its rows.
pub struct ListCtx {
    pub filter: SharedFilter,
    pub is_admin: bool,
    pub user_id: i64,
    /// shared with the caller
    pub mine: HashMap<String, Level>,
    /// admin: keys with shares
    pub with_shares: std::collections::HashSet<String>,
}

impl ListCtx {
    pub async fn new(db: &SqlitePool, user: &CurrentUser, kind: Kind, shared: Option<&str>) -> AppResult<ListCtx> {
        let filter = SharedFilter::parse(shared)?;
        let mine = if user.is_admin() { HashMap::new() } else { shared_with_me(db, user.id, kind).await? };
        let with_shares = if user.is_admin() && filter != SharedFilter::All { keys_with_shares(db, kind).await? } else { Default::default() };
        Ok(ListCtx { filter, is_admin: user.is_admin(), user_id: user.id, mine, with_shares })
    }

    /// Integer keys shared with the caller (to fetch them besides the caller's own rows).
    pub fn shared_ids(&self) -> Vec<i64> {
        let mut v: Vec<i64> = self.mine.keys().filter_map(|k| k.parse().ok()).collect();
        v.sort_unstable();
        v
    }

    /// The caller's level on a row, or None when the row must not appear.
    pub fn level(&self, key: &str, owner_id: Option<i64>) -> Option<Level> {
        let share = self.mine.get(key).copied();
        let lvl = level_of(self.user_id, self.is_admin, owner_id, share);
        if lvl == Level::None {
            return None;
        }
        let shared_level = if lvl < Level::Owner { share } else { None };
        self.filter.keep(self.is_admin, shared_level, self.with_shares.contains(key)).then_some(lvl)
    }
}

/// Collaborators of a resource (owner/admin views): `{share_id, user_id, username, role, active, inactive_reason}`.
pub async fn shared_with(db: &SqlitePool, kind: Kind, key: &str) -> AppResult<Vec<Value>> {
    let rows: Vec<(i64, i64, String, String, bool, String)> = sqlx::query_as(
        "SELECT s.id, s.user_id, u.username, s.role, u.active, u.role FROM resource_shares s JOIN users u ON u.id = s.user_id
         WHERE s.resource_type = ? AND s.resource_key = ? ORDER BY u.username",
    )
    .bind(kind.as_str())
    .bind(key)
    .fetch_all(db)
    .await?;
    let mut out = Vec::new();
    for (sid, uid, username, role, active, urole) in rows {
        let reason = inactive_reason(db, uid, active, &urole, kind).await?;
        out.push(json!({"share_id": sid, "id": sid, "user_id": uid, "username": username, "role": role, "active": reason.is_none(), "inactive_reason": reason}));
    }
    Ok(out)
}

/// Why a share does nothing for its user right now.
pub async fn inactive_reason(db: &SqlitePool, user_id: i64, active: bool, role: &str, kind: Kind) -> AppResult<Option<String>> {
    if !active {
        return Ok(Some("The account is disabled.".into()));
    }
    if role == "admin" {
        return Ok(None);
    }
    let p: Option<crate::auth::Permissions> = sqlx::query_as("SELECT * FROM user_permissions WHERE user_id = ?").bind(user_id).fetch_optional(db).await?;
    let f = kind.feature();
    if p.unwrap_or_default().allows(f) {
        Ok(None)
    } else {
        Ok(Some(format!("The account has no access to {}.", f.label())))
    }
}

/// Decorate a detail answer: `access`, and `shared_with` for the owner/admin.
pub async fn decorate(db: &SqlitePool, v: &mut Value, kind: Kind, key: &str, lvl: Level) -> AppResult<()> {
    v["access"] = json!(lvl.as_str());
    if lvl.full() {
        v["shared_with"] = json!(shared_with(db, kind, key).await?);
    }
    Ok(())
}

/// Read-only SQL for operators of a database: one statement, SELECT / SHOW / EXPLAIN / DESCRIBE / WITH … SELECT.
pub fn read_only_sql(sql: &str) -> Result<(), String> {
    let stripped = strip_sql_comments(sql);
    let s = stripped.trim().trim_end_matches(';').trim();
    if s.is_empty() {
        return Err("Write a query.".into());
    }
    if has_statement_separator(s) {
        return Err("Read-only access: run one statement at a time.".into());
    }
    let first = s.split(|c: char| c.is_whitespace() || c == '(').find(|w| !w.is_empty()).unwrap_or("").to_ascii_uppercase();
    let ok = matches!(first.as_str(), "SELECT" | "SHOW" | "EXPLAIN" | "DESCRIBE" | "DESC" | "WITH" | "VALUES" | "TABLE");
    if !ok {
        return Err("Read-only access: only SELECT, SHOW, EXPLAIN and DESCRIBE.".into());
    }
    // writes in disguise: writing CTEs, SELECT … INTO, locking reads, slow/file functions (words outside quotes)
    const BAD: &[&str] = &["INSERT", "UPDATE", "DELETE", "INTO", "DROP", "ALTER", "CREATE", "TRUNCATE", "GRANT", "REVOKE", "CALL", "LOCK", "SLEEP", "BENCHMARK", "LOAD_FILE", "MERGE", "PG_SLEEP", "COPY"];
    let bare = strip_quoted(s).to_ascii_uppercase();
    if bare.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).any(|w| BAD.contains(&w)) {
        return Err("Read-only access: this query is not allowed.".into());
    }
    Ok(())
}

fn strip_sql_comments(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len());
    let b = sql.as_bytes();
    let mut i = 0;
    let mut quote: Option<u8> = None;
    while i < b.len() {
        let c = b[i];
        if let Some(q) = quote {
            out.push(c as char);
            if c == b'\\' && i + 1 < b.len() {
                out.push(b[i + 1] as char);
                i += 2;
                continue;
            }
            if c == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match c {
            b'\'' | b'"' | b'`' => {
                quote = Some(c);
                out.push(c as char);
                i += 1;
            }
            b'-' if b.get(i + 1) == Some(&b'-') => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'#' => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                i += 2;
                while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                    i += 1;
                }
                i += 2;
                out.push(' ');
            }
            _ => {
                out.push(c as char);
                i += 1;
            }
        }
    }
    out
}

/// The text with quoted strings and identifiers blanked out.
fn strip_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut quote: Option<char> = None;
    let mut esc = false;
    for c in s.chars() {
        if let Some(q) = quote {
            if esc {
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == q {
                quote = None;
                out.push(' ');
            }
            continue;
        }
        if matches!(c, '\'' | '"' | '`') {
            quote = Some(c);
            out.push(' ');
        } else {
            out.push(c);
        }
    }
    out
}

/// A `;` outside quotes.
fn has_statement_separator(s: &str) -> bool {
    let mut quote: Option<char> = None;
    let mut esc = false;
    for c in s.chars() {
        if let Some(q) = quote {
            if esc {
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '\'' | '"' | '`' => quote = Some(c),
            ';' => return true,
            _ => {}
        }
    }
    false
}

/// The minimum level of each action, per resource type (docs/API.md phase 9). Routes use these constants so the
/// table is in one place and tested.
pub mod act {
    use super::Level;
    // websites
    pub const SITE_VIEW: Level = Level::Viewer;
    pub const SITE_FILES: Level = Level::Operator;
    pub const SITE_HTACCESS: Level = Level::Operator;
    pub const SITE_CACHE_PURGE: Level = Level::Operator;
    pub const SITE_SETTINGS: Level = Level::Manager;
    pub const SITE_BACKUP: Level = Level::Manager;
    pub const SITE_FTP: Level = Level::Manager;
    /// WordPress toolkit (phase 12 F10): updates, hardening, maintenance, one-click login, search-replace
    pub const SITE_WP_MANAGE: Level = Level::Manager;
    /// WordPress administrator password reset
    pub const SITE_WP_PASSWORD: Level = Level::Owner;
    /// clone a site / push a staging copy onto production (phase 12 F8)
    pub const SITE_CLONE: Level = Level::Owner;
    pub const SITE_PUSH: Level = Level::Owner;
    /// app sites (phase 12 F9): start/stop/restart and logs; env, commands, build, runtime version
    pub const SITE_APP_CONTROL: Level = Level::Operator;
    pub const SITE_APP_CONFIG: Level = Level::Manager;
    // stacks / containers
    pub const DOCKER_VIEW: Level = Level::Viewer;
    pub const DOCKER_CONTROL: Level = Level::Operator;
    pub const DOCKER_EXEC: Level = Level::Operator;
    pub const DOCKER_CONFIG: Level = Level::Manager;
    pub const DOCKER_BACKUP: Level = Level::Manager;
    /// container file manager: list/read/download
    pub const DOCKER_FILES_READ: Level = Level::Operator;
    /// container file manager: edit/upload/delete/rename/mkdir
    pub const DOCKER_FILES_WRITE: Level = Level::Manager;
    /// image updates and rollbacks (phase 12, F11)
    pub const DOCKER_UPDATE: Level = Level::Manager;
    /// Trivy scan of an image a container uses
    pub const DOCKER_SCAN: Level = Level::Operator;
    // databases
    pub const DB_VIEW: Level = Level::Viewer;
    pub const DB_QUERY_READ: Level = Level::Operator;
    pub const DB_QUERY_WRITE: Level = Level::Manager;
    pub const DB_IMPORT: Level = Level::Manager;
    pub const DB_BACKUP: Level = Level::Manager;
    pub const DB_GRANTS: Level = Level::Manager;
    // proxies
    pub const PROXY_VIEW: Level = Level::Viewer;
    pub const PROXY_TOGGLE: Level = Level::Operator;
    pub const PROXY_EDIT: Level = Level::Manager;
    // mail domains
    pub const MAIL_VIEW: Level = Level::Viewer;
    pub const MAIL_MAILBOX_OPS: Level = Level::Operator;
    pub const MAIL_MANAGE: Level = Level::Manager;
    // always owner/admin
    pub const DELETE: Level = Level::Owner;
    pub const SHARE: Level = Level::Owner;
    pub const TRANSFER: Level = Level::Admin;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allowed(have: Level, need: Level) -> Result<(), u16> {
        check(have, need, Kind::Website).map_err(|e| e.status.as_u16())
    }

    #[test]
    fn outsiders_get_404_like_before() {
        for need in [Level::Viewer, Level::Operator, Level::Manager, Level::Owner] {
            assert_eq!(allowed(Level::None, need), Err(404));
        }
        assert_eq!(level_of(5, false, Some(7), None), Level::None);
        assert_eq!(level_of(7, false, Some(7), None), Level::Owner);
        assert_eq!(level_of(5, true, Some(7), None), Level::Admin);
        assert_eq!(level_of(5, false, Some(7), Some(Level::Operator)), Level::Operator);
    }

    /// The doc's role table: (action level, [viewer, operator, manager] allowed?).
    #[test]
    fn role_matrix() {
        use act::*;
        let table: &[(&str, Level, [bool; 3])] = &[
            ("website detail/logs", SITE_VIEW, [true, true, true]),
            ("website files", SITE_FILES, [false, true, true]),
            ("website .htaccess", SITE_HTACCESS, [false, true, true]),
            ("website cache purge", SITE_CACHE_PURGE, [false, true, true]),
            ("website settings/SSL", SITE_SETTINGS, [false, false, true]),
            ("website backups", SITE_BACKUP, [false, false, true]),
            ("website FTP", SITE_FTP, [false, false, true]),
            ("website WordPress toolkit", SITE_WP_MANAGE, [false, false, true]),
            ("website WordPress password", SITE_WP_PASSWORD, [false, false, false]),
            ("website clone", SITE_CLONE, [false, false, false]),
            ("website push", SITE_PUSH, [false, false, false]),
            ("docker view/logs/stats", DOCKER_VIEW, [true, true, true]),
            ("docker start/stop", DOCKER_CONTROL, [false, true, true]),
            ("docker exec", DOCKER_EXEC, [false, true, true]),
            ("docker compose/env/limits", DOCKER_CONFIG, [false, false, true]),
            ("docker backups", DOCKER_BACKUP, [false, false, true]),
            ("container files read", DOCKER_FILES_READ, [false, true, true]),
            ("container files write", DOCKER_FILES_WRITE, [false, false, true]),
            ("database view", DB_VIEW, [true, true, true]),
            ("database read query", DB_QUERY_READ, [false, true, true]),
            ("database write query", DB_QUERY_WRITE, [false, false, true]),
            ("database import", DB_IMPORT, [false, false, true]),
            ("database backup", DB_BACKUP, [false, false, true]),
            ("database grants", DB_GRANTS, [false, false, true]),
            ("proxy view", PROXY_VIEW, [true, true, true]),
            ("proxy toggle", PROXY_TOGGLE, [false, true, true]),
            ("proxy edit", PROXY_EDIT, [false, false, true]),
            ("mail view", MAIL_VIEW, [true, true, true]),
            ("mail mailbox ops", MAIL_MAILBOX_OPS, [false, true, true]),
            ("mail manage", MAIL_MANAGE, [false, false, true]),
            ("delete", DELETE, [false, false, false]),
            ("share", SHARE, [false, false, false]),
            ("transfer", TRANSFER, [false, false, false]),
        ];
        for (name, need, expect) in table {
            for (i, role) in [Level::Viewer, Level::Operator, Level::Manager].into_iter().enumerate() {
                let ok = allowed(role, *need).is_ok();
                assert_eq!(ok, expect[i], "{name}: {role:?}");
                if !ok {
                    assert_eq!(allowed(role, *need), Err(403), "{name}: a collaborator gets 403, not 404");
                }
            }
            assert!(allowed(Level::Admin, *need).is_ok(), "{name}: admin");
            if *need != Level::Admin {
                assert!(allowed(Level::Owner, *need).is_ok(), "{name}: owner");
            }
        }
    }

    #[test]
    fn shared_filter() {
        let all = SharedFilter::All;
        assert!(all.keep(false, None, false));
        assert!(SharedFilter::Only.keep(false, Some(Level::Viewer), false));
        assert!(!SharedFilter::Only.keep(false, None, true));
        assert!(SharedFilter::Exclude.keep(false, None, false));
        assert!(!SharedFilter::Exclude.keep(false, Some(Level::Manager), false));
        assert!(SharedFilter::Only.keep(true, None, true));
        assert!(!SharedFilter::Only.keep(true, None, false));
        assert!(SharedFilter::parse(Some("x")).is_err());
    }

    #[test]
    fn list_ctx_levels() {
        let ctx = ListCtx {
            filter: SharedFilter::All,
            is_admin: false,
            user_id: 5,
            mine: HashMap::from([("12".to_string(), Level::Operator)]),
            with_shares: Default::default(),
        };
        assert_eq!(ctx.level("12", Some(9)), Some(Level::Operator));
        assert_eq!(ctx.level("13", Some(9)), None, "someone else's, not shared");
        assert_eq!(ctx.level("14", Some(5)), Some(Level::Owner));
        assert_eq!(ctx.shared_ids(), vec![12]);
        let only = ListCtx { filter: SharedFilter::Only, ..ctx };
        assert_eq!(only.level("14", Some(5)), None);
        assert_eq!(only.level("12", Some(9)), Some(Level::Operator));
    }

    #[test]
    fn read_only_sql_guard() {
        for ok in ["SELECT * FROM t", "  select 1;", "SHOW TABLES", "EXPLAIN SELECT 1", "DESCRIBE t", "with x as (select 1) select * from x", "SELECT ';' AS a", "-- hi\nSELECT 1", "SELECT updated_at, `update` FROM t WHERE note = 'delete me'", "SHOW CHARACTER SET"] {
            assert!(read_only_sql(ok).is_ok(), "{ok}");
        }
        for bad in [
            "DELETE FROM t",
            "UPDATE t SET a=1",
            "SELECT 1; DROP TABLE t",
            "DROP TABLE t",
            "SELECT * FROM t FOR UPDATE",
            "SELECT * INTO OUTFILE '/tmp/x' FROM t",
            "/* x */ INSERT INTO t VALUES (1)",
            "WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d",
            "SET GLOBAL x=1",
            "CALL p()",
            "",
            "SELECT SLEEP(100)",
        ] {
            assert!(read_only_sql(bad).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn shares_table_and_cascades() {
        let dir = std::env::temp_dir().join(format!("cockpit-share-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let pool = crate::db::open(&dir.join("t.db")).await.unwrap();
        for (i, u) in ["owner", "budi", "sari"].iter().enumerate() {
            sqlx::query("INSERT INTO users (id, username, password_hash, role, created_at) VALUES (?, ?, 'x', 'user', 0)").bind(i as i64 + 1).bind(u).execute(&pool).await.unwrap();
            sqlx::query("INSERT INTO user_permissions (user_id) VALUES (?)").bind(i as i64 + 1).execute(&pool).await.unwrap();
        }
        sqlx::query("INSERT INTO websites (id, owner_id, name, kind, domains, created_at, updated_at) VALUES (10, 1, 'shop', 'static', '[]', 0, 0)").execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO mail_domains (domain, owner_id, created_at) VALUES ('shop.test', 1, 0)").execute(&pool).await.unwrap();
        let add = |t: &'static str, k: &'static str, u: i64, r: &'static str| {
            let pool = pool.clone();
            async move {
                sqlx::query("INSERT INTO resource_shares (resource_type, resource_key, user_id, role, created_at) VALUES (?, ?, ?, ?, 0)").bind(t).bind(k).bind(u).bind(r).execute(&pool).await
            }
        };
        add("website", "10", 2, "operator").await.unwrap();
        add("mail_domain", "shop.test", 2, "viewer").await.unwrap();
        add("website", "10", 3, "viewer").await.unwrap();
        assert!(add("website", "10", 2, "manager").await.is_err(), "one share per user and resource");
        assert!(add("website", "10", 3, "root").await.is_err(), "unknown role refused");
        assert!(add("printer", "1", 3, "viewer").await.is_err(), "unknown type refused");

        assert_eq!(share_role(&pool, Kind::Website, "10", 2).await.unwrap(), Some(Level::Operator));
        assert_eq!(share_role(&pool, Kind::Website, "10", 1).await.unwrap(), None);
        let budi = CurrentUser { id: 2, username: "budi".into(), role: "user".into(), perms: Default::default(), via_token: false, viewed_by: None };
        assert_eq!(level(&pool, &budi, Kind::Website, "10", Some(1)).await.unwrap(), Level::Operator);
        assert_eq!(level(&pool, &budi, Kind::Website, "11", Some(1)).await.unwrap(), Level::None);
        let sw = shared_with(&pool, Kind::Website, "10").await.unwrap();
        assert_eq!(sw.len(), 2);
        assert_eq!(sw[0]["username"], "budi");
        // can_manage_web_hosting defaults on: active
        assert_eq!(sw[0]["active"], true);
        sqlx::query("UPDATE user_permissions SET can_manage_web_hosting = 0 WHERE user_id = 3").execute(&pool).await.unwrap();
        let sw = shared_with(&pool, Kind::Website, "10").await.unwrap();
        assert_eq!(sw[1]["active"], false);

        // deleting the resource drops its shares; deleting a user drops theirs
        sqlx::query("DELETE FROM users WHERE id = 3").execute(&pool).await.unwrap();
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM resource_shares WHERE user_id = 3").fetch_one(&pool).await.unwrap();
        assert_eq!(n, 0);
        sqlx::query("DELETE FROM websites WHERE id = 10").execute(&pool).await.unwrap();
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM resource_shares WHERE resource_type = 'website'").fetch_one(&pool).await.unwrap();
        assert_eq!(n, 0);
        // the owner's account goes: resources cascade, and so do their shares
        sqlx::query("DELETE FROM users WHERE id = 1").execute(&pool).await.unwrap();
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM resource_shares").fetch_one(&pool).await.unwrap();
        assert_eq!(n, 0, "mail domain share follows the cascaded domain");
        let v: String = sqlx::query_scalar("SELECT value FROM settings WHERE key = 'owners_can_share'").fetch_one(&pool).await.unwrap();
        assert_eq!(v, "0");
        pool.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
