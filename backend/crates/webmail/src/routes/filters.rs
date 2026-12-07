//! Filters and vacation via ManageSieve (one script, see `sieve.rs`).
use crate::error::{ApiError, ApiResult, MailError};
use crate::managesieve::Sieve;
use crate::session::Auth;
use crate::sieve::{self, FilterRule, ScriptData, Vacation, SCRIPT_NAME};
use crate::state::AppState;
use axum::extract::State;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

struct Current {
    data: ScriptData,
    /// Content of an active script not written by webmail.
    foreign: Option<String>,
}

async fn connect(st: &AppState, auth: &Auth) -> ApiResult<Option<Sieve>> {
    if !st.sieve_available().await {
        return Ok(None);
    }
    match Sieve::connect(&st.sieve_ep, &auth.email, &auth.password).await {
        Ok(s) => Ok(Some(s)),
        Err(e) if matches!(e.downcast_ref::<MailError>(), Some(MailError::Auth)) => Err(ApiError::bad("The filter service did not accept your login.")),
        Err(e) => Err(e.into()),
    }
}

async fn current(s: &mut Sieve) -> ApiResult<Current> {
    let scripts = s.list().await?;
    let ours = if scripts.iter().any(|(n, _)| n == SCRIPT_NAME) { sieve::extract(&s.get(SCRIPT_NAME).await?).unwrap_or_default() } else { ScriptData::default() };
    let foreign = match scripts.iter().find(|(_, active)| *active) {
        Some((name, _)) if name != SCRIPT_NAME => Some(s.get(name).await?),
        _ => None,
    };
    Ok(Current { data: ours, foreign })
}

async fn save(s: &mut Sieve, data: &ScriptData, cur: &Current, replace_foreign: bool) -> ApiResult<()> {
    if cur.foreign.is_some() && !replace_foreign {
        return Err(ApiError::conflict("Another filter script is active. Replacing it turns it off (it is kept, not deleted).")
            .with("foreign", json!(true))
            .with("foreign_script", json!(cur.foreign)));
    }
    let script = sieve::render(data).map_err(ApiError::bad)?;
    s.check(&script).await?;
    s.put(SCRIPT_NAME, &script).await?;
    s.set_active(SCRIPT_NAME).await?;
    Ok(())
}

pub async fn get_filters(State(st): State<Arc<AppState>>, auth: Auth) -> ApiResult<Json<Value>> {
    let Some(mut s) = connect(&st, &auth).await? else {
        return Ok(Json(json!({"supported": false, "rules": [], "foreign_script": null})));
    };
    let cur = current(&mut s).await?;
    s.logout().await;
    Ok(Json(json!({"supported": true, "rules": cur.data.rules, "foreign_script": cur.foreign})))
}

#[derive(Deserialize)]
pub struct FiltersReq {
    rules: Vec<FilterRule>,
    #[serde(default)]
    replace_foreign: bool,
}

pub async fn put_filters(State(st): State<Arc<AppState>>, auth: Auth, Json(r): Json<FiltersReq>) -> ApiResult<Json<Value>> {
    let Some(mut s) = connect(&st, &auth).await? else { return Err(ApiError::bad("Filters are not available on this server.")) };
    let cur = current(&mut s).await?;
    let mut data = cur.data.clone();
    data.rules = r.rules;
    sieve::validate(&mut data).map_err(ApiError::bad)?;
    save(&mut s, &data, &cur, r.replace_foreign).await?;
    s.logout().await;
    Ok(Json(json!({"supported": true, "rules": data.rules, "foreign_script": null})))
}

pub async fn get_vacation(State(st): State<Arc<AppState>>, auth: Auth) -> ApiResult<Json<Value>> {
    let Some(mut s) = connect(&st, &auth).await? else {
        return Ok(Json(json!({"supported": false, "vacation": Vacation::default()})));
    };
    let cur = current(&mut s).await?;
    s.logout().await;
    let mut v = serde_json::to_value(&cur.data.vacation)?;
    v["supported"] = json!(true);
    v["foreign_script"] = json!(cur.foreign);
    Ok(Json(v))
}

#[derive(Deserialize)]
pub struct VacationReq {
    #[serde(flatten)]
    vacation: Vacation,
    #[serde(default)]
    replace_foreign: bool,
}

pub async fn put_vacation(State(st): State<Arc<AppState>>, auth: Auth, Json(r): Json<VacationReq>) -> ApiResult<Json<Value>> {
    let Some(mut s) = connect(&st, &auth).await? else { return Err(ApiError::bad("Auto-reply is not available on this server.")) };
    let cur = current(&mut s).await?;
    let mut data = cur.data.clone();
    data.vacation = r.vacation;
    if data.vacation.addresses.is_empty() {
        data.vacation.addresses = vec![auth.email.clone()];
    }
    sieve::validate(&mut data).map_err(ApiError::bad)?;
    save(&mut s, &data, &cur, r.replace_foreign).await?;
    s.logout().await;
    let mut v = serde_json::to_value(&data.vacation)?;
    v["supported"] = json!(true);
    v["foreign_script"] = Value::Null;
    Ok(Json(v))
}
