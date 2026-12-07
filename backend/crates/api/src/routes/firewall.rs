//! Firewall (ufw), admins only.
use crate::auth::{self, CurrentUser};
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use axum::extract::{Path, State};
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

async fn remove(State(state): State<AppState>, user: CurrentUser, Path(number): Path<u32>) -> AppResult<StatusCode> {
    user.require_admin()?;
    if number == 0 {
        return Err(AppError::bad("Rule numbers start at 1."));
    }
    state.agent.call(&user.username, Op::FirewallDelete { number }).await?;
    auth::audit(&state, Some(&user), "firewall.rule_delete", &number.to_string(), "", "").await;
    Ok(StatusCode::NO_CONTENT)
}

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
