//! ufw backend (Debian/Ubuntu, Arch): status, rules, enable (never without a rule that keeps SSH open). Unchanged
//! behaviour of release 0.1; the panel-owned tagged rules (remote DB access) live here too.
use crate::cmd::cmd;
use crate::sys::{self, R};
use cockpit_proto::dbtune::{self as dt, UfwRule};
use cockpit_proto::{FwAction, FwProto};
use serde::Serialize;
use serde_json::{json, Value};

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Rule {
    pub number: u32,
    pub to: String,
    pub action: String,
    pub from: String,
    pub comment: Option<String>,
}

fn split_columns(s: &str) -> Vec<String> {
    // ufw pads columns with 2+ spaces; single spaces live inside a column ("ALLOW IN")
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut spaces = 0;
    for c in s.chars() {
        if c == ' ' {
            spaces += 1;
            continue;
        }
        if spaces >= 2 && !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        } else if spaces == 1 && !cur.is_empty() {
            cur.push(' ');
        }
        spaces = 0;
        cur.push(c);
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// `ufw status numbered`
pub fn parse_numbered(text: &str) -> (bool, Vec<Rule>) {
    let active = text.lines().any(|l| l.trim() == "Status: active");
    let mut rules = Vec::new();
    for l in text.lines() {
        let t = l.trim_start();
        let Some(rest) = t.strip_prefix('[') else { continue };
        let Some((num, body)) = rest.split_once(']') else { continue };
        let Ok(number) = num.trim().parse::<u32>() else { continue };
        let (body, comment) = match body.split_once(" # ") {
            Some((b, c)) => (b, Some(c.trim().to_string())),
            None => (body, None),
        };
        let cols = split_columns(body.trim());
        if cols.len() < 3 {
            continue;
        }
        rules.push(Rule { number, to: cols[0].clone(), action: cols[1].clone(), from: cols[2..].join(" "), comment });
    }
    (active, rules)
}

/// SSH ports from sshd_config (22 when none set).
pub fn ssh_ports(conf: &str) -> Vec<String> {
    let mut v: Vec<String> = conf
        .lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            match (f.next(), f.next()) {
                (Some(k), Some(p)) if k.eq_ignore_ascii_case("port") => Some(p.to_string()),
                _ => None,
            }
        })
        .collect();
    if v.is_empty() {
        v.push("22".into());
    }
    v
}

/// Does one of these `ufw show added` lines let `port` in?
pub fn allows_port(added: &str, port: &str) -> bool {
    added.lines().any(|l| {
        let toks: Vec<&str> = l.split_whitespace().collect();
        if !toks.iter().any(|t| *t == "allow" || *t == "limit") || toks.iter().any(|t| *t == "deny" || *t == "reject" || *t == "out") {
            return false;
        }
        toks.iter().any(|t| {
            let t = t.trim_matches('\'');
            if (t.eq_ignore_ascii_case("openssh") || t.eq_ignore_ascii_case("ssh")) && port == "22" {
                return true;
            }
            let ports = t.split('/').next().unwrap_or("");
            ports.split(',').any(|p| {
                if let Some((a, b)) = p.split_once(':') {
                    let (a, b, x) = (a.parse::<u32>(), b.parse::<u32>(), port.parse::<u32>());
                    matches!((a, b, x), (Ok(a), Ok(b), Ok(x)) if a <= x && x <= b)
                } else {
                    p == port
                }
            })
        })
    })
}

fn need_ufw() -> R<()> {
    sys::which("ufw").map(|_| ()).ok_or_else(|| "ufw is not installed (System → Packages → Ufw).".into())
}

pub async fn status() -> R<Value> {
    if sys::which("ufw").is_none() {
        return Ok(json!({ "installed": false, "active": false, "rules": [], "added": [] }));
    }
    let o = cmd("ufw").args(["status", "numbered"]).output().await?;
    let (active, rules) = parse_numbered(&o.stdout);
    let added = cmd("ufw").args(["show", "added"]).output().await.map(|o| o.stdout).unwrap_or_default();
    let added: Vec<&str> = added.lines().filter(|l| l.starts_with("ufw ")).collect();
    Ok(json!({ "installed": true, "active": active, "rules": rules, "added": added }))
}

pub async fn rule(action: FwAction, port: &str, proto: FwProto, from: Option<&str>, comment: Option<&str>) -> R<Value> {
    need_ufw()?;
    if proto == FwProto::Any && (port.contains(':') || port.contains(',')) {
        return Err("Port ranges and lists need TCP or UDP.".into());
    }
    let mut args: Vec<String> = vec![
        match action {
            FwAction::Allow => "allow",
            FwAction::Deny => "deny",
            FwAction::Limit => "limit",
        }
        .into(),
    ];
    match proto {
        FwProto::Tcp => args.extend(["proto".into(), "tcp".into()]),
        FwProto::Udp => args.extend(["proto".into(), "udp".into()]),
        FwProto::Any => {}
    }
    args.extend(["from".into(), from.unwrap_or("any").to_string(), "to".into(), "any".into(), "port".into(), port.to_string()]);
    if let Some(c) = comment.filter(|c| !c.is_empty()) {
        args.extend(["comment".into(), c.to_string()]);
    }
    let out = cmd("ufw").args(&args).ok().await?;
    Ok(json!({ "output": out.trim() }))
}

pub async fn delete(number: u32) -> R<Value> {
    need_ufw()?;
    let out = cmd("ufw").args(["--force", "delete", &number.to_string()]).ok().await?;
    Ok(json!({ "output": out.trim() }))
}

pub async fn enable(enabled: bool) -> R<Value> {
    need_ufw()?;
    if enabled {
        let conf = std::fs::read_to_string("/etc/ssh/sshd_config").unwrap_or_default();
        let added = cmd("ufw").args(["show", "added"]).output().await.map(|o| o.stdout).unwrap_or_default();
        let missing: Vec<String> = ssh_ports(&conf).into_iter().filter(|p| !allows_port(&added, p)).collect();
        if !missing.is_empty() {
            return Err(format!("Add a rule allowing SSH (port {}) first, or you would lock yourself out.", missing.join(", ")));
        }
    }
    let out = cmd("ufw").args(["--force", if enabled { "enable" } else { "disable" }]).ok().await?;
    Ok(json!({ "output": out.trim(), "active": enabled }))
}

/// `ufw status` → Some(active); None when ufw is not installed (the health probe of release 0.1).
pub async fn active() -> Option<bool> {
    sys::which("ufw")?;
    let o = cmd("ufw").arg("status").output().await.ok()?;
    Some(o.stdout.lines().next().unwrap_or("").contains("Status: active"))
}

async fn numbered() -> R<(bool, Vec<Rule>)> {
    let o = cmd("ufw").args(["status", "numbered"]).output().await?;
    Ok(parse_numbered(&o.stdout))
}

fn as_dt(rules: &[Rule]) -> Vec<UfwRule> {
    rules.iter().map(|r| UfwRule { number: r.number, to: r.to.clone(), from: r.from.clone(), comment: r.comment.clone() }).collect()
}

/// Rules tagged `tag` (or its release-0.1 spelling): (port "3306/tcp", source) without the " (v6)" marks.
pub fn tagged_of(rules: &[Rule], tag: &str) -> Vec<super::Tagged> {
    rules
        .iter()
        .filter(|r| dt::is_tagged(r.comment.as_deref(), tag))
        .map(|r| super::Tagged { id: r.number.to_string(), port: r.to.trim_end_matches(" (v6)").trim().to_string(), source: r.from.trim_end_matches(" (v6)").trim().to_string() })
        .collect()
}

pub async fn tagged_list(tag: &str) -> R<Vec<super::Tagged>> {
    let (_, rules) = numbered().await?;
    Ok(tagged_of(&rules, tag))
}

/// The remote-database reconcile of release 0.1 (dbtune), same commands in the same order: delete the stale tagged
/// rules (highest number first), then `ufw allow proto tcp from SRC to any port P comment TAG`.
pub async fn tagged_sync(tag: &str, sources: &[String], port: u16) -> R<super::TagSync> {
    let (_, rules) = numbered().await?;
    let (add, del) = dt::ufw_diff(&as_dt(&rules), sources, port, tag);
    let mut out = super::TagSync::default();
    for n in del {
        cmd("ufw").args(["--force", "delete", &n.to_string()]).ok().await?;
        if let Some(r) = rules.iter().find(|r| r.number == n) {
            out.removed.push(r.from.trim_end_matches(" (v6)").trim().to_string());
        }
    }
    for src in add {
        cmd("ufw").args(["allow", "proto", "tcp", "from", &src, "to", "any", "port", &port.to_string(), "comment", tag]).ok().await?;
        out.added.push(src);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tagged() {
        let t = "Status: active\n\n     To                         Action      From\n     --                         ------      ----\n[ 1] 22/tcp                     ALLOW IN    Anywhere\n[ 2] 3306/tcp                   ALLOW IN    203.0.113.7                # neximus-db-mariadb\n[ 3] 3306/tcp                   ALLOW IN    198.51.100.0/24            # cockpit-db-mariadb\n[ 4] 3306/tcp (v6)              ALLOW IN    2001:db8::1                # neximus-db-mariadb\n[ 5] 5432/tcp                   ALLOW IN    203.0.113.9                # neximus-db-postgres\n";
        let (_, rules) = parse_numbered(t);
        let v = tagged_of(&rules, "neximus-db-mariadb");
        assert_eq!(v.iter().map(|t| (t.port.as_str(), t.source.as_str())).collect::<Vec<_>>(), [("3306/tcp", "203.0.113.7"), ("3306/tcp", "198.51.100.0/24"), ("3306/tcp", "2001:db8::1")]);
        assert_eq!(v[0].id, "2");
    }

    #[test]
    fn numbered() {
        let t = "Status: active\n\n     To                         Action      From\n     --                         ------      ----\n[ 1] 22/tcp                     ALLOW IN    Anywhere                   # ssh\n[ 2] 80,443/tcp                 ALLOW IN    Anywhere\n[ 3] 3306                       DENY IN     10.0.0.0/8\n[ 4] 22/tcp (v6)                ALLOW IN    Anywhere (v6)\n";
        let (active, r) = parse_numbered(t);
        assert!(active);
        assert_eq!(r.len(), 4);
        assert_eq!(r[0], Rule { number: 1, to: "22/tcp".into(), action: "ALLOW IN".into(), from: "Anywhere".into(), comment: Some("ssh".into()) });
        assert_eq!(r[2].from, "10.0.0.0/8");
        assert_eq!(r[3].to, "22/tcp (v6)");
        assert_eq!(r[3].from, "Anywhere (v6)");
        assert!(!parse_numbered("Status: inactive\n").0);
    }

    #[test]
    fn ssh_guard() {
        assert_eq!(ssh_ports("#Port 22\nPort 2222\n"), vec!["2222"]);
        assert_eq!(ssh_ports(""), vec!["22"]);
        let added = "Added user rules (see 'ufw status' for running firewall):\nufw allow 22/tcp\nufw limit proto tcp from any to any port 2200:2300\nufw allow OpenSSH\n";
        assert!(allows_port(added, "22"));
        assert!(allows_port(added, "2250"));
        assert!(!allows_port(added, "2222x"));
        assert!(!allows_port("ufw deny 22/tcp\n", "22"));
        assert!(allows_port("ufw allow 80,22/tcp\n", "22"));
    }
}
