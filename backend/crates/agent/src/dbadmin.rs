//! The panel's own database logins (cockpit_admin), created with root's unix-socket access. SQL goes over stdin.
use crate::cmd::cmd;
use crate::sys::{self, R};
use cockpit_proto::DbEngine;
use serde_json::{json, Value};

pub fn mysql_str(s: &str) -> String {
    format!("'{}'", s.replace('\\', "\\\\").replace('\'', "\\'"))
}

pub fn pg_str(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

pub fn mariadb_sql(password: &str) -> String {
    let pw = mysql_str(password);
    let mut s = String::new();
    for host in ["localhost", "127.0.0.1"] {
        s.push_str(&format!(
            "CREATE USER IF NOT EXISTS 'cockpit_admin'@'{host}' IDENTIFIED BY {pw};\nALTER USER 'cockpit_admin'@'{host}' IDENTIFIED BY {pw};\nGRANT ALL PRIVILEGES ON *.* TO 'cockpit_admin'@'{host}' WITH GRANT OPTION;\n"
        ));
    }
    s.push_str("FLUSH PRIVILEGES;\n");
    s
}

pub fn postgres_sql(password: &str) -> String {
    format!(
        "DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'cockpit_admin') THEN CREATE ROLE cockpit_admin LOGIN CREATEDB CREATEROLE; END IF; END $$;\nALTER ROLE cockpit_admin WITH LOGIN CREATEDB CREATEROLE PASSWORD {};\n",
        pg_str(password)
    )
}

pub async fn bootstrap(engine: DbEngine, password: &str) -> R<Value> {
    match engine {
        DbEngine::Mariadb => {
            let client = sys::which("mariadb").or_else(|| sys::which("mysql")).ok_or("MariaDB is not installed.")?;
            cmd(&client.to_string_lossy()).args(["--protocol=socket", "-u", "root"]).stdin(mariadb_sql(password)).ok().await?;
        }
        DbEngine::Postgres => {
            sys::which("psql").ok_or("PostgreSQL is not installed.")?;
            cmd("runuser").args(["-u", "postgres", "--", "psql", "-v", "ON_ERROR_STOP=1", "-q", "-d", "postgres", "-f", "-"]).cwd("/").stdin(postgres_sql(password)).ok().await?;
        }
    }
    Ok(json!({ "user": "cockpit_admin" }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoting() {
        assert_eq!(mysql_str("a'b\\c"), "'a\\'b\\\\c'");
        assert_eq!(pg_str("a'b"), "'a''b'");
        assert!(mariadb_sql("x'y").contains("IDENTIFIED BY 'x\\'y'"));
        assert!(postgres_sql("p").contains("PASSWORD 'p'"));
    }
}
