//! ufw: status, rules, enable (never without a rule that keeps SSH open).
use crate::cmd::cmd;
use crate::sys::{self, R};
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

#[cfg(test)]
mod tests {
    use super::*;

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
