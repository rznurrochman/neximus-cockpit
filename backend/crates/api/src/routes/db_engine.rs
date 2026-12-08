//! Connections to the hosted database servers and the provisioning statements.
//!
//! The panel connects as `cockpit_admin` (created by the agent's `DbBootstrap`), its passwords in the API's
//! environment (COCKPIT_MARIADB_PASSWORD / COCKPIT_POSTGRES_PASSWORD, from /etc/neximus/cockpit.env):
//! - MariaDB through its Unix socket (COCKPIT_MARIADB_SOCKET, default `Platform::mariadb_socket`), so accounts
//!   `'user'@'localhost'` match;
//! - PostgreSQL over TCP 127.0.0.1:5432 (COCKPIT_POSTGRES_HOST / _PORT) with password authentication.
//!
//! DDL cannot take bind parameters: every name is validated (`validate::db_name`) and quoted, every password is
//! validated and escaped as a literal.
use crate::error::{AppError, AppResult};
use sqlx::mysql::{MySqlConnectOptions, MySqlPool, MySqlPoolOptions};
use sqlx::postgres::{PgConnectOptions, PgPool, PgPoolOptions};
use sqlx::{AssertSqlSafe, Connection};
use std::time::Duration;
use tokio::sync::OnceCell;

pub const ADMIN_USER: &str = "cockpit_admin";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    Mariadb,
    Postgres,
}

impl Engine {
    pub fn parse(s: &str) -> AppResult<Engine> {
        match s {
            "mariadb" | "mysql" => Ok(Engine::Mariadb),
            "postgres" | "postgresql" => Ok(Engine::Postgres),
            _ => Err(AppError::bad("Engine: mariadb or postgres.")),
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Engine::Mariadb => "mariadb",
            Engine::Postgres => "postgres",
        }
    }
    pub fn label(&self) -> &'static str {
        match self {
            Engine::Mariadb => "MariaDB",
            Engine::Postgres => "PostgreSQL",
        }
    }
}

fn env(k: &str, d: &str) -> String {
    std::env::var(k).unwrap_or_else(|_| d.to_string())
}

/// COCKPIT_MARIADB_SOCKET, else this platform's socket (/run/mysqld/mysqld.sock on Debian and Arch,
/// /var/lib/mysql/mysql.sock on the RHEL family).
pub fn mariadb_socket() -> String {
    env("COCKPIT_MARIADB_SOCKET", cockpit_proto::platform::host().mariadb_socket())
}

pub fn pg_host() -> String {
    env("COCKPIT_POSTGRES_HOST", "127.0.0.1")
}

pub fn pg_port() -> u16 {
    env("COCKPIT_POSTGRES_PORT", "5432").parse().unwrap_or(5432)
}

pub fn admin_password(engine: Engine) -> AppResult<String> {
    let key = match engine {
        Engine::Mariadb => "COCKPIT_MARIADB_PASSWORD",
        Engine::Postgres => "COCKPIT_POSTGRES_PASSWORD",
    };
    std::env::var(key).ok().filter(|v| !v.is_empty()).ok_or_else(|| {
        AppError::new(
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            format!("{} is not set up for the panel yet ({key} is missing). Install it from Services, or run the installer's database step.", engine.label()),
        )
    })
}

pub fn mysql_opts(user: &str, password: &str, db: Option<&str>) -> MySqlConnectOptions {
    let mut o = MySqlConnectOptions::new().socket(mariadb_socket()).username(user).password(password).charset("utf8mb4");
    if let Some(d) = db {
        o = o.database(d);
    }
    o
}

pub fn pg_opts(user: &str, password: &str, db: &str) -> PgConnectOptions {
    PgConnectOptions::new().host(&pg_host()).port(pg_port()).username(user).password(password).database(db).application_name("cockpit")
}

static MYSQL: OnceCell<MySqlPool> = OnceCell::const_new();
static PG: OnceCell<PgPool> = OnceCell::const_new();

fn unreachable(engine: Engine, e: impl std::fmt::Display) -> AppError {
    AppError::new(axum::http::StatusCode::SERVICE_UNAVAILABLE, format!("Cannot connect to {}: {e}", engine.label()))
}

pub async fn mysql_admin() -> AppResult<&'static MySqlPool> {
    MYSQL
        .get_or_try_init(|| async {
            let pw = admin_password(Engine::Mariadb)?;
            MySqlPoolOptions::new()
                .max_connections(4)
                .acquire_timeout(Duration::from_secs(5))
                .connect_with(mysql_opts(ADMIN_USER, &pw, None))
                .await
                .map_err(|e| unreachable(Engine::Mariadb, e))
        })
        .await
}

pub async fn pg_admin() -> AppResult<&'static PgPool> {
    PG.get_or_try_init(|| async {
        let pw = admin_password(Engine::Postgres)?;
        PgPoolOptions::new()
            .max_connections(4)
            .acquire_timeout(Duration::from_secs(5))
            .connect_with(pg_opts(ADMIN_USER, &pw, "postgres"))
            .await
            .map_err(|e| unreachable(Engine::Postgres, e))
    })
    .await
}

/// One admin connection inside a given PostgreSQL database (schema-level grants, table lists).
pub async fn pg_admin_in(db: &str) -> AppResult<sqlx::PgConnection> {
    let pw = admin_password(Engine::Postgres)?;
    sqlx::PgConnection::connect_with(&pg_opts(ADMIN_USER, &pw, db)).await.map_err(|e| unreachable(Engine::Postgres, e))
}

fn db_err(e: sqlx::Error) -> AppError {
    match e {
        sqlx::Error::Database(d) => AppError::bad(d.message().to_string()),
        other => AppError::internal(format!("Database: {other}")),
    }
}

/// Run DDL on the admin connection of an engine.
pub async fn admin_exec(engine: Engine, sql: &str) -> AppResult<()> {
    match engine {
        Engine::Mariadb => {
            sqlx::raw_sql(AssertSqlSafe(sql.to_string())).execute(mysql_admin().await?).await.map_err(db_err)?;
        }
        Engine::Postgres => {
            sqlx::raw_sql(AssertSqlSafe(sql.to_string())).execute(pg_admin().await?).await.map_err(db_err)?;
        }
    }
    Ok(())
}

/// Same, ignoring errors (revokes of grants that do not exist, ...).
pub async fn admin_exec_quiet(engine: Engine, sql: &str) {
    if let Err(e) = admin_exec(engine, sql).await {
        tracing::debug!("ignored: {sql}: {e}");
    }
}

pub async fn pg_exec_in(conn: &mut sqlx::PgConnection, sql: &str) -> AppResult<()> {
    sqlx::raw_sql(AssertSqlSafe(sql.to_string())).execute(&mut *conn).await.map_err(db_err)?;
    Ok(())
}

// ---------------------------------------------------------------- quoting

pub fn q_my(ident: &str) -> String {
    format!("`{}`", ident.replace('`', "``"))
}

pub fn q_pg(ident: &str) -> String {
    format!("\"{}\"", ident.replace('"', "\"\""))
}

/// MySQL string literal (backslash escapes on by default).
pub fn lit_my(s: &str) -> String {
    format!("'{}'", s.replace('\\', "\\\\").replace('\'', "\\'"))
}

/// PostgreSQL string literal (standard_conforming_strings).
pub fn lit_pg(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

fn my_account(user: &str, host: &str) -> String {
    format!("{}@{}", lit_my(user), lit_my(host))
}

// ---------------------------------------------------------------- statements (pure)

pub fn my_privileges(level: &str) -> AppResult<&'static str> {
    Ok(match level {
        "all" => "ALL PRIVILEGES",
        "readwrite" => "SELECT, INSERT, UPDATE, DELETE, CREATE TEMPORARY TABLES, LOCK TABLES, EXECUTE, SHOW VIEW",
        "readonly" => "SELECT, SHOW VIEW",
        _ => return Err(AppError::bad("Privileges: all, readwrite or readonly.")),
    })
}

pub fn my_create_db(db: &str) -> String {
    format!("CREATE DATABASE {} CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci", q_my(db))
}
pub fn my_drop_db(db: &str) -> String {
    format!("DROP DATABASE IF EXISTS {}", q_my(db))
}
pub fn my_create_user(user: &str, host: &str, pw: &str) -> String {
    format!("CREATE USER {} IDENTIFIED BY {}", my_account(user, host), lit_my(pw))
}
pub fn my_set_password(user: &str, host: &str, pw: &str) -> String {
    format!("ALTER USER {} IDENTIFIED BY {}", my_account(user, host), lit_my(pw))
}
pub fn my_drop_user(user: &str, host: &str) -> String {
    format!("DROP USER IF EXISTS {}", my_account(user, host))
}
pub fn my_grant(level: &str, db: &str, user: &str, host: &str) -> AppResult<String> {
    Ok(format!("GRANT {} ON {}.* TO {}", my_privileges(level)?, q_my(db), my_account(user, host)))
}
pub fn my_revoke(db: &str, user: &str, host: &str) -> String {
    format!("REVOKE ALL PRIVILEGES ON {}.* FROM {}", q_my(db), my_account(user, host))
}

pub fn pg_create_role(user: &str, pw: &str) -> String {
    format!("CREATE ROLE {} LOGIN PASSWORD {}", q_pg(user), lit_pg(pw))
}
pub fn pg_set_password(user: &str, pw: &str) -> String {
    format!("ALTER ROLE {} PASSWORD {}", q_pg(user), lit_pg(pw))
}
pub fn pg_create_db(db: &str, owner: Option<&str>) -> String {
    match owner {
        Some(o) => format!("CREATE DATABASE {} OWNER {} ENCODING 'UTF8'", q_pg(db), q_pg(o)),
        None => format!("CREATE DATABASE {} ENCODING 'UTF8'", q_pg(db)),
    }
}
pub fn pg_drop_db(db: &str) -> String {
    format!("DROP DATABASE IF EXISTS {} WITH (FORCE)", q_pg(db))
}

/// Grants of `level` inside database `db` (run while connected to it); `owner` = the database owner role, for
/// default privileges of tables created later.
pub fn pg_grant_stmts(level: &str, db: &str, user: &str, owner: &str) -> AppResult<Vec<String>> {
    let (u, d, o) = (q_pg(user), q_pg(db), q_pg(owner));
    let (dbp, tables, seqs) = match level {
        "all" => ("ALL PRIVILEGES", "ALL PRIVILEGES", "ALL PRIVILEGES"),
        "readwrite" => ("CONNECT, TEMPORARY", "SELECT, INSERT, UPDATE, DELETE", "USAGE, SELECT, UPDATE"),
        "readonly" => ("CONNECT", "SELECT", "SELECT"),
        _ => return Err(AppError::bad("Privileges: all, readwrite or readonly.")),
    };
    let schema = if level == "all" { "ALL PRIVILEGES" } else { "USAGE" };
    Ok(vec![
        format!("GRANT {dbp} ON DATABASE {d} TO {u}"),
        format!("GRANT {schema} ON SCHEMA public TO {u}"),
        format!("GRANT {tables} ON ALL TABLES IN SCHEMA public TO {u}"),
        format!("GRANT {seqs} ON ALL SEQUENCES IN SCHEMA public TO {u}"),
        format!("ALTER DEFAULT PRIVILEGES FOR ROLE {o} IN SCHEMA public GRANT {tables} ON TABLES TO {u}"),
        format!("ALTER DEFAULT PRIVILEGES FOR ROLE {o} IN SCHEMA public GRANT {seqs} ON SEQUENCES TO {u}"),
    ])
}

pub fn pg_revoke_stmts(db: &str, user: &str, owner: &str) -> Vec<String> {
    let (u, d, o) = (q_pg(user), q_pg(db), q_pg(owner));
    vec![
        format!("REVOKE ALL PRIVILEGES ON DATABASE {d} FROM {u}"),
        format!("REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM {u}"),
        format!("REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM {u}"),
        format!("REVOKE ALL PRIVILEGES ON SCHEMA public FROM {u}"),
        format!("ALTER DEFAULT PRIVILEGES FOR ROLE {o} IN SCHEMA public REVOKE ALL ON TABLES FROM {u}"),
        format!("ALTER DEFAULT PRIVILEGES FOR ROLE {o} IN SCHEMA public REVOKE ALL ON SEQUENCES FROM {u}"),
    ]
}

/// Owner role of a PostgreSQL database.
pub async fn pg_db_owner(db: &str) -> AppResult<String> {
    sqlx::query_scalar::<_, String>("SELECT pg_get_userbyid(datdba)::text FROM pg_database WHERE datname = $1")
        .bind(db)
        .fetch_optional(pg_admin().await?)
        .await
        .map_err(db_err)?
        .ok_or_else(|| AppError::not_found(format!("The database {db} does not exist on PostgreSQL.")))
}

/// Server version, None when it cannot be reached.
pub async fn version(engine: Engine) -> Option<String> {
    match engine {
        Engine::Mariadb => sqlx::query_scalar::<_, String>("SELECT VERSION()").fetch_one(mysql_admin().await.ok()?).await.ok(),
        Engine::Postgres => sqlx::query_scalar::<_, String>("SHOW server_version").fetch_one(pg_admin().await.ok()?).await.ok(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statements() {
        assert_eq!(my_create_db("shop"), "CREATE DATABASE `shop` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci");
        assert_eq!(my_create_user("u", "localhost", "p'x\\"), "CREATE USER 'u'@'localhost' IDENTIFIED BY 'p\\'x\\\\'");
        assert_eq!(my_grant("readonly", "d", "u", "localhost").unwrap(), "GRANT SELECT, SHOW VIEW ON `d`.* TO 'u'@'localhost'");
        assert!(my_grant("root", "d", "u", "localhost").is_err());
        assert_eq!(pg_create_role("u", "a'b"), "CREATE ROLE \"u\" LOGIN PASSWORD 'a''b'");
        assert_eq!(q_pg("x\"y"), "\"x\"\"y\"");
        assert_eq!(q_my("x`y"), "`x``y`");
        let g = pg_grant_stmts("readwrite", "d", "u", "o").unwrap();
        assert!(g[0].contains("CONNECT, TEMPORARY ON DATABASE \"d\" TO \"u\""));
        assert!(g[4].contains("FOR ROLE \"o\""));
    }
}
