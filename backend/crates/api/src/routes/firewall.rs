//! Firewall (ufw; firewalld on RHEL), admins only.
use crate::auth::{self, CurrentUser};
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use cockpit_proto::{FwAction, FwProto, Op};
use serde::Deserialize;
use serde_json::Value;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/firewall", get(status))
        .route("/api/firewall/rules", post(add))
        .route("/api/firewall/rules/{number}", axum::routing::delete(remove))
        .route("/api/firewall/enable", post(enable))
}

async fn status(State(state): State<AppState>, user: CurrentUser) -> AppResult<Json<Value>> {
    user.require_admin()?;
    Ok(Json(state.agent.call(&user.username, Op::FirewallStatus).await?))
}

#[derive(Deserialize)]
struct RuleBody {
    action: FwAction,
    port: String,
    proto: FwProto,
    from: Option<String>,
    comment: Option<String>,
}

async fn add(State(state): State<AppState>, user: CurrentUser, Json(b): Json<RuleBody>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let from = b.from.filter(|f| !f.trim().is_empty() && f != "any");
    let detail = format!("{:?} {} {:?} from {}", b.action, b.port, b.proto, from.as_deref().unwrap_or("any"));
    state.agent.call(&user.username, Op::FirewallRule { action: b.action, port: b.port, proto: b.proto, from, comment: b.comment.filter(|c| !c.is_empty()) }).await?;
    auth::audit(&state, Some(&user), "firewall.rule_add", "", &detail, "").await;
    status(State(state), user).await
}

#[derive(Deserialize)]
struct RemoveQuery {
    /// the rule id the listing showed for this number (firewalld): a stale number is refused with 409
    id: Option<String>,
}

async fn remove(State(state): State<AppState>, user: CurrentUser, Path(number): Path<u32>, Query(q): Query<RemoveQuery>) -> AppResult<StatusCode> {
    user.require_admin()?;
    if number == 0 {
        return Err(AppError::bad("Rule numbers start at 1."));
    }
    let id = q.id.filter(|i| !i.is_empty());
    let detail = id.clone().unwrap_or_default();
    state.agent.call(&user.username, Op::FirewallDelete { number, id }).await.map_err(stale_conflict)?;
    auth::audit(&state, Some(&user), "firewall.rule_delete", &number.to_string(), &detail, "").await;
    Ok(StatusCode::NO_CONTENT)
}

/// The agent refuses a delete whose rule number no longer shows the listed rule (firewalld): 409, reload and retry.
fn stale_conflict(e: AppError) -> AppError {
    if e.message.starts_with(STALE) {
        AppError::conflict(e.message)
    } else {
        e
    }
}

/// Same text as the agent's `firewall::STALE`.
const STALE: &str = "The firewall rules changed since the list was loaded";

#[derive(Deserialize)]
struct EnableBody {
    enabled: bool,
}

async fn enable(State(state): State<AppState>, user: CurrentUser, Json(b): Json<EnableBody>) -> AppResult<Json<Value>> {
    user.require_admin()?;
    state.agent.call(&user.username, Op::FirewallEnable { enabled: b.enabled }).await?;
    auth::audit(&state, Some(&user), "firewall.enable", if b.enabled { "on" } else { "off" }, "", "").await;
    status(State(state), user).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_delete_is_a_conflict() {
        let e = stale_conflict(AppError::bad("The firewall rules changed since the list was loaded: reload the page and try again."));
        assert_eq!(e.status, StatusCode::CONFLICT);
        assert_eq!(stale_conflict(AppError::bad("firewalld: INVALID_PORT")).status, StatusCode::UNPROCESSABLE_ENTITY);
    }
}
