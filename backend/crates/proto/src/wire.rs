//! Framing on the agent socket. One request per connection:
//!
//!   API → agent: one JSON line, `Request`.
//!   agent → API: any number of `Frame::Log` lines (long jobs: apt, certbot), then one `Frame::Done`.
//!
//! When `Done.fd` is true, the agent sent one file descriptor (SCM_RIGHTS) together with the bytes of that
//! line: an opened file (`FsOpen`) or a PTY master (`TerminalOpen`).
use crate::ops::Op;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Longest request line the agent reads (uploads go through `FsOpen`, never through JSON).
pub const MAX_REQUEST: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Request {
    /// who asked (panel username), for the agent's log only
    #[serde(default)]
    pub actor: String,
    #[serde(flatten)]
    pub op: Op,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum Frame {
    Log { line: String },
    Done {
        ok: bool,
        #[serde(default, skip_serializing_if = "Value::is_null")]
        data: Value,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        fd: bool,
    },
}

impl Frame {
    pub fn ok(data: Value) -> Frame {
        Frame::Done { ok: true, data, error: None, fd: false }
    }
    pub fn err(e: impl Into<String>) -> Frame {
        Frame::Done { ok: false, data: Value::Null, error: Some(e.into()), fd: false }
    }
    pub fn line(&self) -> String {
        let mut s = serde_json::to_string(self).unwrap_or_else(|_| r#"{"t":"done","ok":false,"error":"encode"}"#.into());
        s.push('\n');
        s
    }
}
