//! Phase 12 F3: the root actions of the Telegram bot (validated again here: `Op::check` ran before dispatch).
use crate::cmd::cmd;
use crate::sys::{self, R};
use cockpit_proto::bot;
use serde_json::{json, Value};

/// Config test, then reload or restart. A failing test changes nothing.
pub async fn web_service(service: &str, restart: bool) -> R<Value> {
    bot::web_service(service)?;
    let test = match bot::php_of(service) {
        Some(v) => {
            let bin = format!("php-fpm{v}");
            if sys::which(&bin).is_none() {
                return Err(format!("PHP-FPM {v} is not installed."));
            }
            cmd(&bin).arg("-t").timeout(60).output().await?
        }
        None => cmd("nginx").arg("-t").timeout(60).output().await?,
    };
    if !test.ok() {
        return Err(format!("Configuration test failed, nothing was reloaded: {}", test.message()));
    }
    let verb = if restart { "restart" } else { "reload" };
    cmd("systemctl").args([verb, "--", service]).timeout(180).ok().await?;
    Ok(json!({ "service": service, "verb": verb, "test": "ok" }))
}

fn ufw_active(status: &str) -> bool {
    status.lines().any(|l| l.trim() == "Status: active")
}

/// "Could not delete non-existent rule" is not an error for an unblock.
fn missing_rule(text: &str) -> bool {
    let t = text.to_ascii_lowercase();
    t.contains("non-existent rule") || t.contains("could not delete")
}

pub async fn ip_block(target: &str, block: bool) -> R<Value> {
    bot::block_target(target)?;
    let has_ufw = sys::which("ufw").is_some();
    let active = if has_ufw { ufw_active(&cmd("ufw").arg("status").output().await?.stdout) } else { false };
    let has_f2b = sys::which("fail2ban-client").is_some();
    if block {
        if active {
            // prepend: ahead of the allow rules for 80/443/22, otherwise the deny would never match
            let out = cmd("ufw").args(["prepend", "deny", "from", target, "comment", "cockpit-bot"]).output().await?;
            if !out.ok() {
                return Err(format!("ufw: {}", out.message()));
            }
            return Ok(json!({ "target": target, "ufw": "blocked", "fail2ban": Value::Null }));
        }
        if has_f2b {
            let out = cmd("fail2ban-client").args(["set", "sshd", "banip", target]).output().await?;
            if !out.ok() {
                return Err(format!("fail2ban: {}", out.message()));
            }
            return Ok(json!({ "target": target, "ufw": Value::Null, "fail2ban": "banned" }));
        }
        return Err("The firewall (ufw) is not active and fail2ban is not installed: nothing can block the address.".into());
    }
    let mut ufw = Value::Null;
    if has_ufw {
        let out = cmd("ufw").args(["delete", "deny", "from", target]).output().await?;
        ufw = if out.ok() {
            json!("removed")
        } else if missing_rule(&out.message()) {
            json!("not_found")
        } else {
            return Err(format!("ufw: {}", out.message()));
        };
    }
    let mut f2b = Value::Null;
    if has_f2b {
        let out = cmd("fail2ban-client").args(["unban", target]).output().await?;
        f2b = json!(if out.ok() { "unbanned" } else { "not_banned" });
    }
    Ok(json!({ "target": target, "ufw": ufw, "fail2ban": f2b }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ufw_text() {
        assert!(ufw_active("Status: active\n\nTo Action From\n"));
        assert!(!ufw_active("Status: inactive\n"));
        assert!(missing_rule("Could not delete non-existent rule"));
        assert!(!missing_rule("ERROR: Invalid syntax"));
    }
}
