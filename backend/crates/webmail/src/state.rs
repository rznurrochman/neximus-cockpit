//! Shared state: config, database, per-session IMAP connections, login throttle.
use crate::config::Config;
use crate::error::{ApiError, ApiResult, MailError};
use crate::imap::Imap;
use crate::net::Endpoint;
use parking_lot::Mutex;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use sqlx::SqlitePool;
use std::collections::HashMap;
use std::ops::{Deref, DerefMut};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::OwnedMutexGuard;

pub const THROTTLE_MAX: u32 = 5;
pub const THROTTLE_WINDOW: i64 = 15 * 60;
const IMAP_IDLE_CLOSE: Duration = Duration::from_secs(5 * 60);

pub fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

pub type Slot = Arc<tokio::sync::Mutex<Option<Imap>>>;

pub struct AppState {
    pub cfg: Config,
    pub imap_ep: Endpoint,
    pub smtp_ep: Endpoint,
    pub sieve_ep: Endpoint,
    pub db: SqlitePool,
    pub server_key: [u8; 32],
    pools: Mutex<HashMap<String, Slot>>,
    throttle: Mutex<HashMap<String, (u32, i64)>>,
    sieve_ok: AtomicBool,
    sieve_checked: AtomicI64,
}

pub async fn open_db(dir: &Path) -> anyhow::Result<SqlitePool> {
    std::fs::create_dir_all(dir)?;
    let opts = SqliteConnectOptions::new()
        .filename(dir.join("webmail.db"))
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(10));
    let pool = SqlitePoolOptions::new().max_connections(8).connect_with(opts).await?;
    sqlx::migrate!("./migrations").run(&pool).await?;
    Ok(pool)
}

pub fn load_server_key(dir: &Path) -> anyhow::Result<[u8; 32]> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let path = dir.join("server.key");
    match std::fs::read(&path) {
        Ok(b) if b.len() == 32 => {
            let mut k = [0u8; 32];
            k.copy_from_slice(&b);
            Ok(k)
        }
        Ok(_) => anyhow::bail!("{} is not 32 bytes", path.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let k = crate::crypto::random_key();
            let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path)?;
            f.write_all(&k)?;
            Ok(k)
        }
        Err(e) => Err(e.into()),
    }
}

/// Exclusive use of a session's IMAP connection.
pub struct ImapGuard(OwnedMutexGuard<Option<Imap>>);

impl Deref for ImapGuard {
    type Target = Imap;
    fn deref(&self) -> &Imap {
        self.0.as_ref().expect("connected")
    }
}

impl DerefMut for ImapGuard {
    fn deref_mut(&mut self) -> &mut Imap {
        self.0.as_mut().expect("connected")
    }
}

impl AppState {
    pub async fn new(cfg: Config) -> anyhow::Result<Self> {
        let db = open_db(&cfg.state_dir).await?;
        let server_key = load_server_key(&cfg.state_dir)?;
        std::fs::create_dir_all(cfg.state_dir.join("uploads"))?;
        Ok(Self {
            imap_ep: Endpoint::parse(&cfg.imap)?,
            smtp_ep: Endpoint::parse(&cfg.smtp)?,
            sieve_ep: Endpoint::parse(&cfg.sieve)?,
            cfg,
            db,
            server_key,
            pools: Mutex::new(HashMap::new()),
            throttle: Mutex::new(HashMap::new()),
            sieve_ok: AtomicBool::new(false),
            sieve_checked: AtomicI64::new(0),
        })
    }

    pub async fn connect_login(&self, email: &str, password: &str) -> anyhow::Result<Imap> {
        let mut imap = Imap::connect(&self.imap_ep, self.cfg.imap_tls).await?;
        imap.login(email, password).await?;
        Ok(imap)
    }

    pub fn imap_slot(&self, sid: &str) -> Slot {
        self.pools.lock().entry(sid.to_string()).or_default().clone()
    }

    /// The session's IMAP connection, (re)connecting when needed.
    pub async fn imap(&self, sid: &str, email: &str, password: &str) -> ApiResult<ImapGuard> {
        let slot = self.pools.lock().entry(sid.to_string()).or_default().clone();
        let mut guard = slot.lock_owned().await;
        let usable = guard.as_ref().map(|i| !i.broken).unwrap_or(false);
        if !usable {
            if let Some(old) = guard.take() {
                drop(old);
            }
            match self.connect_login(email, password).await {
                Ok(i) => *guard = Some(i),
                Err(e) => {
                    if matches!(e.downcast_ref::<MailError>(), Some(MailError::Auth)) {
                        // The mailbox password changed since login.
                        let _ = sqlx::query("DELETE FROM sessions WHERE id = ?").bind(sid).execute(&self.db).await;
                        return Err(ApiError::unauthorized());
                    }
                    return Err(e.into());
                }
            }
        }
        Ok(ImapGuard(guard))
    }

    pub fn drop_pool(&self, sid: &str) {
        if let Some(slot) = self.pools.lock().remove(sid) {
            tokio::spawn(async move {
                if let Some(i) = slot.lock().await.take() {
                    i.logout().await;
                }
            });
        }
    }

    // ---- throttle ----

    pub fn throttled(&self, keys: &[String]) -> bool {
        let now = now();
        let t = self.throttle.lock();
        keys.iter().any(|k| t.get(k).map(|(n, first)| *n >= THROTTLE_MAX && now - first < THROTTLE_WINDOW).unwrap_or(false))
    }

    pub fn record_failure(&self, keys: &[String]) {
        let now = now();
        let mut t = self.throttle.lock();
        for k in keys {
            let e = t.entry(k.clone()).or_insert((0, now));
            if now - e.1 >= THROTTLE_WINDOW {
                *e = (0, now);
            }
            e.0 += 1;
        }
    }

    pub fn clear_failures(&self, keys: &[String]) {
        let mut t = self.throttle.lock();
        for k in keys {
            t.remove(k);
        }
    }

    // ---- sieve availability (cached 5 minutes) ----

    pub async fn sieve_available(&self) -> bool {
        let n = now();
        if n - self.sieve_checked.load(Ordering::Relaxed) > 300 {
            let ok = crate::managesieve::probe(&self.sieve_ep).await;
            self.sieve_ok.store(ok, Ordering::Relaxed);
            self.sieve_checked.store(n, Ordering::Relaxed);
        }
        self.sieve_ok.load(Ordering::Relaxed)
    }

    /// Closes idle IMAP connections, expired sessions and old uploads.
    pub fn spawn_housekeeping(self: Arc<Self>) {
        tokio::spawn(async move {
            let mut tick = 0u64;
            loop {
                tokio::time::sleep(Duration::from_secs(60)).await;
                tick += 1;
                let slots: Vec<(String, Slot)> = self.pools.lock().iter().map(|(k, v)| (k.clone(), v.clone())).collect();
                for (sid, slot) in slots {
                    if let Ok(mut g) = slot.try_lock() {
                        let idle = g.as_ref().map(|i| i.last_used.elapsed() > IMAP_IDLE_CLOSE || i.broken).unwrap_or(true);
                        if idle {
                            if let Some(i) = g.take() {
                                i.logout().await;
                            }
                            self.pools.lock().remove(&sid);
                        }
                    }
                }
                {
                    let n = now();
                    self.throttle.lock().retain(|_, (_, first)| n - *first < THROTTLE_WINDOW);
                }
                if tick % 10 == 1 {
                    if let Err(e) = self.cleanup().await {
                        tracing::warn!("cleanup failed: {e:#}");
                    }
                }
            }
        });
    }

    async fn cleanup(&self) -> anyhow::Result<()> {
        let n = now();
        let idle = self.cfg.session_idle_minutes * 60;
        sqlx::query("DELETE FROM sessions WHERE expires_at < ? OR (remember = 0 AND last_seen < ?)")
            .bind(n)
            .bind(n - idle)
            .execute(&self.db)
            .await?;
        let old: Vec<(String,)> = sqlx::query_as("SELECT id FROM uploads WHERE created_at < ? OR session_id NOT IN (SELECT id FROM sessions)")
            .bind(n - 24 * 3600)
            .fetch_all(&self.db)
            .await?;
        for (id,) in old {
            let _ = std::fs::remove_file(self.upload_path(&id));
            sqlx::query("DELETE FROM uploads WHERE id = ?").bind(&id).execute(&self.db).await?;
        }
        Ok(())
    }

    pub fn upload_path(&self, id: &str) -> std::path::PathBuf {
        self.cfg.state_dir.join("uploads").join(id)
    }
}
