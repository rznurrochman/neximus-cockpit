//! Long tasks (certbot, apt, image pulls, compose, backups): an id, a log, a status. Kept in memory (the last
//! 200); the SPA polls `GET /api/jobs/{id}?since=N`.
use parking_lot::Mutex;
use serde::Serialize;
use serde_json::Value;
use std::collections::VecDeque;
use std::sync::Arc;

const KEEP: usize = 200;
const MAX_LINES: usize = 20_000;

#[derive(Debug, Clone, Serialize)]
pub struct Job {
    pub id: String,
    pub kind: String,
    /// user id that started it (only they and admins may read it)
    #[serde(skip)]
    pub owner_id: i64,
    pub status: &'static str,
    pub lines: Vec<String>,
    pub error: Option<String>,
    pub result: Value,
    pub started_at: i64,
    pub finished_at: Option<i64>,
}

#[derive(Clone, Default)]
pub struct Jobs {
    inner: Arc<Mutex<VecDeque<Job>>>,
}

/// Handle given to the task that runs a job.
#[derive(Clone)]
pub struct JobHandle {
    pub id: String,
    jobs: Jobs,
}

impl Jobs {
    pub fn start(&self, kind: &str, owner_id: i64) -> JobHandle {
        let id = crate::crypto::token(9);
        let job = Job {
            id: id.clone(),
            kind: kind.to_string(),
            owner_id,
            status: "running",
            lines: vec![],
            error: None,
            result: Value::Null,
            started_at: crate::util::now(),
            finished_at: None,
        };
        let mut q = self.inner.lock();
        q.push_back(job);
        while q.len() > KEEP {
            q.pop_front();
        }
        JobHandle { id, jobs: self.clone() }
    }

    pub fn get(&self, id: &str) -> Option<Job> {
        self.inner.lock().iter().find(|j| j.id == id).cloned()
    }

    /// Kinds of the jobs still running (the automatic reboot waits for restores, apt...).
    pub fn running_kinds(&self) -> Vec<String> {
        self.inner.lock().iter().filter(|j| j.status == "running").map(|j| j.kind.clone()).collect()
    }

    fn with(&self, id: &str, f: impl FnOnce(&mut Job)) {
        if let Some(j) = self.inner.lock().iter_mut().find(|j| j.id == id) {
            f(j);
        }
    }
}

impl JobHandle {
    pub fn log(&self, line: impl Into<String>) {
        let line = line.into();
        self.jobs.with(&self.id, |j| {
            if j.lines.len() < MAX_LINES {
                j.lines.push(line);
            }
        });
    }

    /// A sink for `AgentClient::call_logged`.
    pub fn sink(&self) -> crate::agent::LogSink {
        let h = self.clone();
        Box::new(move |l| h.log(l))
    }

    pub fn done(&self, result: Value) {
        self.jobs.with(&self.id, |j| {
            j.status = "done";
            j.result = result;
            j.finished_at = Some(crate::util::now());
        });
    }

    pub fn fail(&self, error: impl Into<String>) {
        let e = error.into();
        self.jobs.with(&self.id, |j| {
            j.lines.push(format!("ERROR: {e}"));
            j.status = "error";
            j.error = Some(e);
            j.finished_at = Some(crate::util::now());
        });
    }

    /// Fail, keeping a result for the UI (e.g. `needs_restart`).
    pub fn fail_with(&self, error: impl Into<String>, result: Value) {
        let e = error.into();
        self.jobs.with(&self.id, |j| {
            j.lines.push(format!("ERROR: {e}"));
            j.status = "error";
            j.error = Some(e);
            j.result = result;
            j.finished_at = Some(crate::util::now());
        });
    }

    /// Finish from a result.
    pub fn finish<T: Serialize>(&self, r: Result<T, crate::error::AppError>) {
        match r {
            Ok(v) => self.done(serde_json::to_value(v).unwrap_or(Value::Null)),
            Err(e) => self.fail(e.message),
        }
    }
}
