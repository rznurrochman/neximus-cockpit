//! Cron jobs of an owner: /etc/cron.d/neximus-<linux user>, rewritten whole from the panel's list.
use crate::cmd::cmd;
use crate::fsx;
use crate::log::Log;
use crate::sys::{self, R};
use cockpit_proto::{paths, CronEntry};
use serde_json::{json, Value};
use std::path::PathBuf;

pub fn file_of(linux_user: &str) -> PathBuf {
    PathBuf::from(paths::cron_file(linux_user))
}

/// cron treats an unescaped % as a newline: escape the ones not escaped yet.
pub fn escape_percent(cmd: &str) -> String {
    let mut out = String::with_capacity(cmd.len());
    let mut prev = '\0';
    for c in cmd.chars() {
        if c == '%' && prev != '\\' {
            out.push('\\');
        }
        out.push(c);
        prev = c;
    }
    out
}

/// A tenant's command as cron runs it (security review X2): under `setpriv --no-new-privs`, so a setuid binary
/// (e.g. one a container wrote into the tenant's home) grants nothing. Root's jobs run as written.
pub fn job_command(linux_user: &str, command: &str) -> String {
    let c = command.trim();
    if linux_user == "root" {
        return escape_percent(c);
    }
    escape_percent(&format!("setpriv --no-new-privs /bin/bash -c '{}'", c.replace('\'', r"'\''")))
}

pub fn render(owner: &str, linux_user: &str, jobs: &[CronEntry]) -> String {
    let mut s = format!(
        "# Managed by Neximus Cockpit (owner: {owner}). Changes made here are overwritten.\nSHELL=/bin/bash\nPATH={}\n",
        crate::cmd::PATH
    );
    for j in jobs.iter().filter(|j| j.enabled) {
        s.push_str(&format!("# id:{}\n{} {linux_user} {}\n", j.id, j.schedule.trim(), job_command(linux_user, &j.command)));
    }
    s
}

pub async fn write(owner: &str, jobs: &[CronEntry]) -> R<Value> {
    let u = if owner == "root" { sys::user("root").ok_or("no root user")? } else { sys::tenant(owner)? };
    let f = file_of(&u.name);
    if jobs.iter().all(|j| !j.enabled) {
        fsx::remove_if_exists(&f).map_err(|e| e.to_string())?;
        return Ok(json!({ "file": null, "jobs": 0 }));
    }
    fsx::write_atomic(&f, render(owner, &u.name, jobs).as_bytes(), 0o644, Some((0, 0))).map_err(|e| e.to_string())?;
    Ok(json!({ "file": f, "jobs": jobs.iter().filter(|j| j.enabled).count() }))
}

/// Run a job's command once, now, as its user (10 minutes at most).
pub async fn run(owner: &str, command: &str, log: &Log) -> R<Value> {
    let u = if owner == "root" { sys::user("root").ok_or("no root user")? } else { sys::tenant(owner)? };
    let mut run = cmd("/bin/bash").arg("-c").arg(command).run_as(&u).timeout(600);
    if u.uid != 0 {
        run = run.no_new_privs();
    }
    let code = run.stream(log).await?;
    log.line(format!("exit code {code}"));
    Ok(json!({ "exit_code": code }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders() {
        let jobs = vec![
            CronEntry { id: 1, schedule: "*/5 * * * *".into(), command: "php artisan schedule:run".into(), enabled: true },
            CronEntry { id: 2, schedule: "@daily".into(), command: "date +%F > /tmp/x; echo 50\\%".into(), enabled: true },
            CronEntry { id: 3, schedule: "0 0 * * *".into(), command: "off".into(), enabled: false },
        ];
        let t = render("root", "root", &jobs);
        assert!(t.contains("# id:1\n*/5 * * * * root php artisan schedule:run\n"));
        assert!(t.contains("@daily root date +\\%F > /tmp/x; echo 50\\%\n"));
        assert!(!t.contains("off"));
        // tenants' jobs: no new privileges (security review X2)
        let t = render("budi", "cp-budi", &jobs);
        assert!(t.contains("# id:1\n*/5 * * * * cp-budi setpriv --no-new-privs /bin/bash -c 'php artisan schedule:run'\n"), "{t}");
        assert!(t.contains("@daily cp-budi setpriv --no-new-privs /bin/bash -c 'date +\\%F > /tmp/x; echo 50\\%'\n"), "{t}");
        assert_eq!(job_command("cp-budi", "echo 'a b'"), r"setpriv --no-new-privs /bin/bash -c 'echo '\''a b'\'''");
        assert_eq!(file_of("cp-budi"), PathBuf::from("/etc/cron.d/neximus-cp-budi"));
    }
}
