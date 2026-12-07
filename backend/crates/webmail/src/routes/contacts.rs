//! Address book, contact groups, autocomplete and collected addresses.
use crate::compose::valid_email;
use crate::error::{ApiError, ApiResult};
use crate::mailview::Addr;
use crate::session::Auth;
use crate::state::{now, AppState};
use crate::vcard;
use axum::extract::{Multipart, Path, Query, State};
use axum::response::Response;
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::SqlitePool;
use std::collections::HashSet;
use std::sync::Arc;

#[derive(Debug, Serialize)]
pub struct Contact {
    id: i64,
    name: String,
    emails: Vec<String>,
    phones: Vec<String>,
    org: Option<String>,
    note: Option<String>,
    groups: Vec<i64>,
    created_at: i64,
}

type Row = (i64, String, String, String, Option<String>, Option<String>, i64);

async fn hydrate(db: &SqlitePool, owner: &str, rows: Vec<Row>) -> anyhow::Result<Vec<Contact>> {
    let members: Vec<(i64, i64)> = sqlx::query_as(
        "SELECT m.contact_id, m.group_id FROM contact_group_members m JOIN contact_groups g ON g.id = m.group_id WHERE g.owner = ?",
    )
    .bind(owner)
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, name, emails, phones, org, note, created_at)| Contact {
            id,
            name,
            emails: serde_json::from_str(&emails).unwrap_or_default(),
            phones: serde_json::from_str(&phones).unwrap_or_default(),
            org,
            note,
            groups: members.iter().filter(|(c, _)| *c == id).map(|(_, g)| *g).collect(),
            created_at,
        })
        .collect())
}

/// Remembers addresses the user wrote to or read from (autocomplete).
pub async fn collect(db: &SqlitePool, owner: &str, addrs: &[Addr]) -> anyhow::Result<()> {
    let n = now();
    for a in addrs {
        let email = a.email.trim().to_lowercase();
        if email == owner || !valid_email(&email) {
            continue;
        }
        sqlx::query(
            "INSERT INTO collected (owner, address, name, uses, last_used) VALUES (?, ?, ?, 1, ?)
             ON CONFLICT(owner, address) DO UPDATE SET uses = uses + 1, last_used = excluded.last_used, name = COALESCE(excluded.name, name)",
        )
        .bind(owner)
        .bind(email)
        .bind(a.name.as_deref().filter(|n| !n.trim().is_empty()))
        .bind(n)
        .execute(db)
        .await?;
    }
    Ok(())
}

#[derive(Deserialize)]
pub struct ListQ {
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    group: Option<i64>,
}

const SELECT: &str = "SELECT c.id, c.name, c.emails, c.phones, c.org, c.note, c.created_at FROM contacts c";

pub async fn list(State(st): State<Arc<AppState>>, auth: Auth, Query(q): Query<ListQ>) -> ApiResult<Json<Vec<Contact>>> {
    let needle = q.q.as_deref().map(|s| s.trim().to_lowercase()).unwrap_or_default();
    let rows: Vec<Row> = match q.group {
        Some(g) => sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "{SELECT} JOIN contact_group_members m ON m.contact_id = c.id JOIN contact_groups g ON g.id = m.group_id
             WHERE c.owner = ? AND g.owner = ? AND g.id = ? AND (instr(lower(c.name), ?) > 0 OR instr(lower(c.emails), ?) > 0 OR instr(lower(coalesce(c.org, '')), ?) > 0)
             ORDER BY lower(c.name)"
        )))
        .bind(&auth.email)
        .bind(&auth.email)
        .bind(g)
        .bind(&needle)
        .bind(&needle)
        .bind(&needle)
        .fetch_all(&st.db)
        .await?,
        None => sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "{SELECT} WHERE c.owner = ? AND (instr(lower(c.name), ?) > 0 OR instr(lower(c.emails), ?) > 0 OR instr(lower(coalesce(c.org, '')), ?) > 0) ORDER BY lower(c.name)"
        )))
        .bind(&auth.email)
        .bind(&needle)
        .bind(&needle)
        .bind(&needle)
        .fetch_all(&st.db)
        .await?,
    };
    Ok(Json(hydrate(&st.db, &auth.email, rows).await?))
}

async fn one(db: &SqlitePool, owner: &str, id: i64) -> ApiResult<Contact> {
    let rows: Vec<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!("{SELECT} WHERE c.owner = ? AND c.id = ?"))).bind(owner).bind(id).fetch_all(db).await?;
    hydrate(db, owner, rows).await?.into_iter().next().ok_or_else(|| ApiError::not_found("Contact not found."))
}

pub async fn get_one(State(st): State<Arc<AppState>>, auth: Auth, Path(id): Path<i64>) -> ApiResult<Json<Contact>> {
    Ok(Json(one(&st.db, &auth.email, id).await?))
}

#[derive(Deserialize)]
pub struct ContactReq {
    #[serde(default)]
    name: String,
    #[serde(default)]
    emails: Vec<String>,
    #[serde(default)]
    phones: Vec<String>,
    #[serde(default)]
    org: Option<String>,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    groups: Vec<i64>,
}

struct Clean {
    name: String,
    emails: String,
    phones: String,
    org: Option<String>,
    note: Option<String>,
}

fn clean(r: &ContactReq) -> ApiResult<Clean> {
    let name = r.name.replace(['\r', '\n'], " ").trim().to_string();
    let emails: Vec<String> = r.emails.iter().map(|e| e.trim().to_string()).filter(|e| !e.is_empty()).collect();
    if name.is_empty() && emails.is_empty() {
        return Err(ApiError::bad("Enter a name or an email address."));
    }
    if name.chars().count() > 200 || emails.len() > 20 || r.phones.len() > 20 {
        return Err(ApiError::bad("Too long."));
    }
    for e in &emails {
        if !valid_email(e) {
            return Err(ApiError::bad(format!("Invalid address: {e}")));
        }
    }
    let phones: Vec<String> = r.phones.iter().map(|p| p.trim().chars().take(50).collect::<String>()).filter(|p| !p.is_empty()).collect();
    let opt = |v: &Option<String>, max: usize| v.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(|s| s.chars().take(max).collect::<String>());
    Ok(Clean {
        name: if name.is_empty() { emails[0].clone() } else { name },
        emails: serde_json::to_string(&emails).unwrap_or_else(|_| "[]".into()),
        phones: serde_json::to_string(&phones).unwrap_or_else(|_| "[]".into()),
        org: opt(&r.org, 200),
        note: opt(&r.note, 5000),
    })
}

async fn set_groups(db: &SqlitePool, owner: &str, contact: i64, groups: &[i64]) -> anyhow::Result<()> {
    sqlx::query("DELETE FROM contact_group_members WHERE contact_id = ?").bind(contact).execute(db).await?;
    for g in groups {
        sqlx::query("INSERT OR IGNORE INTO contact_group_members (group_id, contact_id) SELECT id, ? FROM contact_groups WHERE id = ? AND owner = ?")
            .bind(contact)
            .bind(g)
            .bind(owner)
            .execute(db)
            .await?;
    }
    Ok(())
}

pub async fn create(State(st): State<Arc<AppState>>, auth: Auth, Json(r): Json<ContactReq>) -> ApiResult<Json<Contact>> {
    let c = clean(&r)?;
    let count: (i64,) = sqlx::query_as("SELECT count(*) FROM contacts WHERE owner = ?").bind(&auth.email).fetch_one(&st.db).await?;
    if count.0 >= 10_000 {
        return Err(ApiError::bad("Address book is full (10 000 contacts)."));
    }
    let id = sqlx::query("INSERT INTO contacts (owner, name, emails, phones, org, note, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
        .bind(&auth.email)
        .bind(c.name)
        .bind(c.emails)
        .bind(c.phones)
        .bind(c.org)
        .bind(c.note)
        .bind(now())
        .execute(&st.db)
        .await?
        .last_insert_rowid();
    set_groups(&st.db, &auth.email, id, &r.groups).await?;
    Ok(Json(one(&st.db, &auth.email, id).await?))
}

pub async fn update(State(st): State<Arc<AppState>>, auth: Auth, Path(id): Path<i64>, Json(r): Json<ContactReq>) -> ApiResult<Json<Contact>> {
    let c = clean(&r)?;
    let n = sqlx::query("UPDATE contacts SET name = ?, emails = ?, phones = ?, org = ?, note = ? WHERE id = ? AND owner = ?")
        .bind(c.name)
        .bind(c.emails)
        .bind(c.phones)
        .bind(c.org)
        .bind(c.note)
        .bind(id)
        .bind(&auth.email)
        .execute(&st.db)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(ApiError::not_found("Contact not found."));
    }
    set_groups(&st.db, &auth.email, id, &r.groups).await?;
    Ok(Json(one(&st.db, &auth.email, id).await?))
}

pub async fn remove(State(st): State<Arc<AppState>>, auth: Auth, Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    let n = sqlx::query("DELETE FROM contacts WHERE id = ? AND owner = ?").bind(id).bind(&auth.email).execute(&st.db).await?.rows_affected();
    if n == 0 {
        return Err(ApiError::not_found("Contact not found."));
    }
    Ok(Json(json!({"ok": true})))
}

#[derive(Deserialize)]
pub struct SuggestQ {
    q: String,
}

pub async fn suggest(State(st): State<Arc<AppState>>, auth: Auth, Query(q): Query<SuggestQ>) -> ApiResult<Json<Value>> {
    let needle = q.q.trim().to_lowercase();
    if needle.is_empty() || needle.len() > 100 {
        return Ok(Json(json!([])));
    }
    let mut out: Vec<Value> = Vec::new();
    let mut seen = HashSet::new();
    let contacts: Vec<(String, String)> = sqlx::query_as(
        "SELECT name, emails FROM contacts WHERE owner = ? AND (instr(lower(name), ?) > 0 OR instr(lower(emails), ?) > 0) ORDER BY lower(name) LIMIT 30",
    )
    .bind(&auth.email)
    .bind(&needle)
    .bind(&needle)
    .fetch_all(&st.db)
    .await?;
    for (name, emails) in contacts {
        let emails: Vec<String> = serde_json::from_str(&emails).unwrap_or_default();
        let name_hit = name.to_lowercase().contains(&needle);
        for e in emails {
            if (name_hit || e.to_lowercase().contains(&needle)) && seen.insert(e.to_lowercase()) {
                out.push(json!({"name": name, "email": e, "source": "contact"}));
            }
        }
    }
    let collected: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT address, name FROM collected WHERE owner = ? AND (instr(address, ?) > 0 OR instr(lower(coalesce(name, '')), ?) > 0) ORDER BY uses DESC, last_used DESC LIMIT 20",
    )
    .bind(&auth.email)
    .bind(&needle)
    .bind(&needle)
    .fetch_all(&st.db)
    .await?;
    for (address, name) in collected {
        if seen.insert(address.clone()) {
            out.push(json!({"name": name, "email": address, "source": "collected"}));
        }
    }
    out.truncate(10);
    Ok(Json(Value::Array(out)))
}

pub async fn import(State(st): State<Arc<AppState>>, auth: Auth, mut mp: Multipart) -> ApiResult<Json<Value>> {
    let mut text = String::new();
    while let Some(field) = mp.next_field().await.map_err(|e| ApiError::bad(e.to_string()))? {
        if field.name() == Some("file") {
            let bytes = field.bytes().await.map_err(|e| ApiError::bad(e.to_string()))?;
            text = String::from_utf8_lossy(&bytes).into_owned();
        }
    }
    let cards = vcard::parse(&text);
    if cards.is_empty() {
        return Err(ApiError::bad("No contacts found in the file (vCard .vcf expected)."));
    }
    let (imported, skipped) = import_cards(&st.db, &auth.email, &cards).await?;
    Ok(Json(json!({"imported": imported, "skipped": skipped})))
}

/// Inserts cards, skipping ones already present (same name and addresses). Returns (imported, skipped).
pub async fn import_cards(db: &SqlitePool, owner: &str, cards: &[vcard::Card]) -> anyhow::Result<(usize, usize)> {
    let (mut imported, mut skipped) = (0, 0);
    for c in cards.iter().take(10_000) {
        let emails: Vec<String> = c.emails.iter().filter(|e| valid_email(e)).cloned().collect();
        let name = c.name.chars().take(200).collect::<String>();
        if name.trim().is_empty() && emails.is_empty() {
            skipped += 1;
            continue;
        }
        let emails_json = serde_json::to_string(&emails)?;
        let dup: Option<(i64,)> = sqlx::query_as("SELECT id FROM contacts WHERE owner = ? AND name = ? AND emails = ?")
            .bind(owner)
            .bind(&name)
            .bind(&emails_json)
            .fetch_optional(db)
            .await?;
        if dup.is_some() {
            skipped += 1;
            continue;
        }
        sqlx::query("INSERT INTO contacts (owner, name, emails, phones, org, note, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
            .bind(owner)
            .bind(if name.trim().is_empty() { emails[0].clone() } else { name })
            .bind(emails_json)
            .bind(serde_json::to_string(&c.phones)?)
            .bind(&c.org)
            .bind(&c.note)
            .bind(now())
            .execute(db)
            .await?;
        imported += 1;
    }
    Ok((imported, skipped))
}

pub async fn export(State(st): State<Arc<AppState>>, auth: Auth) -> ApiResult<Response> {
    let rows: Vec<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!("{SELECT} WHERE c.owner = ? ORDER BY lower(c.name)"))).bind(&auth.email).fetch_all(&st.db).await?;
    let cards: Vec<vcard::Card> = hydrate(&st.db, &auth.email, rows)
        .await?
        .into_iter()
        .map(|c| vcard::Card { name: c.name, emails: c.emails, phones: c.phones, org: c.org, note: c.note })
        .collect();
    Ok(super::messages::file_response(vcard::write(&cards).into_bytes(), "text/vcard; charset=utf-8", "contacts.vcf", false, true))
}

// ---- groups ----

#[derive(Deserialize)]
pub struct GroupReq {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    members: Option<Vec<i64>>,
}

pub async fn groups(State(st): State<Arc<AppState>>, auth: Auth) -> ApiResult<Json<Value>> {
    let groups: Vec<(i64, String)> = sqlx::query_as("SELECT id, name FROM contact_groups WHERE owner = ? ORDER BY lower(name)").bind(&auth.email).fetch_all(&st.db).await?;
    let members: Vec<(i64, i64)> = sqlx::query_as(
        "SELECT m.group_id, m.contact_id FROM contact_group_members m JOIN contact_groups g ON g.id = m.group_id WHERE g.owner = ?",
    )
    .bind(&auth.email)
    .fetch_all(&st.db)
    .await?;
    Ok(Json(Value::Array(
        groups
            .into_iter()
            .map(|(id, name)| json!({"id": id, "name": name, "members": members.iter().filter(|(g, _)| *g == id).map(|(_, c)| *c).collect::<Vec<_>>()}))
            .collect(),
    )))
}

async fn set_members(db: &SqlitePool, owner: &str, group: i64, members: &[i64]) -> anyhow::Result<()> {
    sqlx::query("DELETE FROM contact_group_members WHERE group_id = ?").bind(group).execute(db).await?;
    for c in members {
        sqlx::query("INSERT OR IGNORE INTO contact_group_members (group_id, contact_id) SELECT ?, id FROM contacts WHERE id = ? AND owner = ?")
            .bind(group)
            .bind(c)
            .bind(owner)
            .execute(db)
            .await?;
    }
    Ok(())
}

fn group_name(n: Option<&str>) -> ApiResult<String> {
    let n = n.unwrap_or_default().replace(['\r', '\n'], " ").trim().to_string();
    if n.is_empty() || n.chars().count() > 100 {
        return Err(ApiError::bad("Enter a group name (max 100 characters)."));
    }
    Ok(n)
}

pub async fn create_group(State(st): State<Arc<AppState>>, auth: Auth, Json(r): Json<GroupReq>) -> ApiResult<Json<Value>> {
    let name = group_name(r.name.as_deref())?;
    let id = sqlx::query("INSERT INTO contact_groups (owner, name) VALUES (?, ?)").bind(&auth.email).bind(&name).execute(&st.db).await?.last_insert_rowid();
    set_members(&st.db, &auth.email, id, r.members.as_deref().unwrap_or_default()).await?;
    Ok(Json(json!({"id": id, "name": name})))
}

pub async fn update_group(State(st): State<Arc<AppState>>, auth: Auth, Path(id): Path<i64>, Json(r): Json<GroupReq>) -> ApiResult<Json<Value>> {
    let exists: Option<(String,)> = sqlx::query_as("SELECT name FROM contact_groups WHERE id = ? AND owner = ?").bind(id).bind(&auth.email).fetch_optional(&st.db).await?;
    let Some((mut name,)) = exists else { return Err(ApiError::not_found("Group not found.")) };
    if r.name.is_some() {
        name = group_name(r.name.as_deref())?;
        sqlx::query("UPDATE contact_groups SET name = ? WHERE id = ?").bind(&name).bind(id).execute(&st.db).await?;
    }
    if let Some(m) = &r.members {
        set_members(&st.db, &auth.email, id, m).await?;
    }
    Ok(Json(json!({"id": id, "name": name})))
}

pub async fn remove_group(State(st): State<Arc<AppState>>, auth: Auth, Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    let n = sqlx::query("DELETE FROM contact_groups WHERE id = ? AND owner = ?").bind(id).bind(&auth.email).execute(&st.db).await?.rows_affected();
    if n == 0 {
        return Err(ApiError::not_found("Group not found."));
    }
    Ok(Json(json!({"ok": true})))
}
