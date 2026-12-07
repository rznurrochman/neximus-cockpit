//! API errors: `{"error": "..."}` with a status code, like the panel.
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub message: String,
    pub extra: Option<serde_json::Map<String, serde_json::Value>>,
}

pub type ApiResult<T> = Result<T, ApiError>;

impl ApiError {
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self { status, message: message.into(), extra: None }
    }
    pub fn bad(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNPROCESSABLE_ENTITY, message)
    }
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, message)
    }
    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, message)
    }
    pub fn unauthorized() -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "Not logged in.")
    }
    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, message)
    }
    pub fn with(mut self, key: &str, value: serde_json::Value) -> Self {
        self.extra.get_or_insert_with(Default::default).insert(key.to_string(), value);
        self
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut body = self.extra.unwrap_or_default();
        body.insert("error".into(), serde_json::Value::String(self.message));
        (self.status, Json(serde_json::Value::Object(body))).into_response()
    }
}

/// Mail server problems that reach the API.
#[derive(Debug, thiserror::Error)]
pub enum MailError {
    /// The server answered NO / BAD (shown to the user).
    #[error("{0}")]
    Refused(String),
    /// Connection problems, timeouts, protocol errors.
    #[error("{0}")]
    Unavailable(String),
    /// Wrong mailbox password.
    #[error("authentication failed")]
    Auth,
}

impl<E: Into<anyhow::Error>> From<E> for ApiError {
    fn from(e: E) -> Self {
        let e: anyhow::Error = e.into();
        if let Some(m) = e.downcast_ref::<MailError>() {
            return match m {
                MailError::Refused(t) => ApiError::bad(clean_server_text(t)),
                MailError::Unavailable(t) => {
                    tracing::warn!("mail server unavailable: {t}");
                    ApiError::new(StatusCode::BAD_GATEWAY, "The mail server is not reachable. Try again in a moment.")
                }
                MailError::Auth => ApiError::unauthorized(),
            };
        }
        tracing::error!("internal error: {e:#}");
        ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.")
    }
}

/// "[ALREADYEXISTS] Mailbox already exists" → "Mailbox already exists".
pub fn clean_server_text(t: &str) -> String {
    let t = t.trim();
    let t = if t.starts_with('[') { t.split_once(']').map(|(_, r)| r.trim()).unwrap_or(t) } else { t };
    let t = t.trim_matches('"');
    if t.is_empty() { "The mail server refused the request.".into() } else { t.chars().take(300).collect() }
}
