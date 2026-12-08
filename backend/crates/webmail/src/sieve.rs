//! Filters + vacation compiled into one Sieve script. The rules travel inside the script as a base64 JSON comment
//! so they round-trip without parsing Sieve.
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Stored in every mailbox's Sieve storage: data, so it keeps the name it had before the OS-level rename to neximus.
pub const SCRIPT_NAME: &str = "cockpit-webmail";
const DATA_PREFIX: &str = "# cockpit-webmail-data: ";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Condition {
    pub field: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
    pub op: String,
    #[serde(default)]
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Action {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FilterRule {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(rename = "match", default = "all")]
    pub match_: String,
    #[serde(default)]
    pub conditions: Vec<Condition>,
    #[serde(default)]
    pub actions: Vec<Action>,
}

fn yes() -> bool {
    true
}
fn all() -> String {
    "all".into()
}
fn one() -> u32 {
    1
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Vacation {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub subject: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub start: Option<String>,
    #[serde(default)]
    pub end: Option<String>,
    #[serde(default = "one")]
    pub days: u32,
    #[serde(default)]
    pub addresses: Vec<String>,
}

impl Default for Vacation {
    fn default() -> Self {
        Self { enabled: false, subject: String::new(), body: String::new(), start: None, end: None, days: 1, addresses: Vec::new() }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ScriptData {
    #[serde(default)]
    pub rules: Vec<FilterRule>,
    #[serde(default)]
    pub vacation: Vacation,
}

fn q(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        if c != '\r' {
            out.push(c);
        }
    }
    out.push('"');
    out
}

fn valid_date(s: &str) -> bool {
    chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d").is_ok()
}

fn valid_size(s: &str) -> bool {
    let s = s.trim();
    let digits = s.trim_end_matches(['K', 'M', 'G', 'k', 'm', 'g']);
    !digits.is_empty() && digits.len() <= 9 && digits.chars().all(|c| c.is_ascii_digit()) && s.len() - digits.len() <= 1
}

fn valid_header(s: &str) -> bool {
    !s.is_empty() && s.len() <= 76 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Validates and normalizes (ids, trimmed values).
pub fn validate(data: &mut ScriptData) -> Result<(), String> {
    if data.rules.len() > 200 {
        return Err("Too many filters (max 200).".into());
    }
    for (i, r) in data.rules.iter_mut().enumerate() {
        if r.id.trim().is_empty() {
            r.id = format!("r{}", i + 1);
        }
        r.name = r.name.replace(['\r', '\n'], " ").chars().take(100).collect();
        if r.match_ != "all" && r.match_ != "any" {
            return Err(format!("Filter \"{}\": match must be all or any.", r.name));
        }
        if r.conditions.len() > 20 || r.actions.len() > 10 {
            return Err(format!("Filter \"{}\": too many conditions or actions.", r.name));
        }
        if r.actions.is_empty() {
            return Err(format!("Filter \"{}\": add at least one action.", r.name));
        }
        for c in &mut r.conditions {
            c.value = c.value.replace(['\r', '\n'], " ");
            if c.value.len() > 1000 {
                return Err(format!("Filter \"{}\": value too long.", r.name));
            }
            match c.field.as_str() {
                "from" | "to" | "cc" | "subject" | "body" => {
                    if !matches!(c.op.as_str(), "contains" | "not_contains" | "is" | "matches") {
                        return Err(format!("Filter \"{}\": unsupported comparison {}.", r.name, c.op));
                    }
                }
                "header" => {
                    if !c.header.as_deref().map(valid_header).unwrap_or(false) {
                        return Err(format!("Filter \"{}\": invalid header name.", r.name));
                    }
                    if !matches!(c.op.as_str(), "contains" | "not_contains" | "is" | "matches") {
                        return Err(format!("Filter \"{}\": unsupported comparison {}.", r.name, c.op));
                    }
                }
                "size" => {
                    if !matches!(c.op.as_str(), "over" | "under") || !valid_size(&c.value) {
                        return Err(format!("Filter \"{}\": size needs over/under and a value like 500K or 2M.", r.name));
                    }
                }
                other => return Err(format!("Filter \"{}\": unknown field {other}.", r.name)),
            }
        }
        for a in &mut r.actions {
            let v = a.value.as_deref().map(str::trim).unwrap_or_default().to_string();
            match a.kind.as_str() {
                "move" | "copy" => {
                    if v.is_empty() || v.len() > 500 || v.contains(['\r', '\n']) {
                        return Err(format!("Filter \"{}\": choose a folder.", r.name));
                    }
                }
                "forward" | "redirect_copy" => {
                    if !crate::compose::valid_email(&v) {
                        return Err(format!("Filter \"{}\": invalid forwarding address.", r.name));
                    }
                }
                "reject" => {
                    if v.len() > 2000 {
                        return Err(format!("Filter \"{}\": reject text too long.", r.name));
                    }
                }
                "mark_read" | "flag" | "discard" | "stop" => {}
                other => return Err(format!("Filter \"{}\": unknown action {other}.", r.name)),
            }
            a.value = if v.is_empty() { None } else { Some(v) };
        }
    }
    let v = &mut data.vacation;
    v.subject = v.subject.replace(['\r', '\n'], " ").chars().take(200).collect();
    if v.body.len() > 10_000 {
        return Err("Auto-reply text too long.".into());
    }
    if !(1..=30).contains(&v.days) {
        return Err("Auto-reply interval must be 1–30 days.".into());
    }
    for d in [&v.start, &v.end].into_iter().flatten() {
        if !valid_date(d) {
            return Err("Dates must look like 2026-12-31.".into());
        }
    }
    if let (Some(s), Some(e)) = (&v.start, &v.end) {
        if s > e {
            return Err("The auto-reply end date is before the start date.".into());
        }
    }
    v.addresses.retain(|a| !a.trim().is_empty());
    for a in &v.addresses {
        if !crate::compose::valid_email(a) {
            return Err(format!("Invalid address: {a}"));
        }
    }
    if v.enabled && v.body.trim().is_empty() {
        return Err("Write the auto-reply text.".into());
    }
    Ok(())
}

pub fn render(data: &ScriptData) -> Result<String, String> {
    let mut data = data.clone();
    validate(&mut data)?;
    let mut req: BTreeSet<&str> = BTreeSet::new();
    let mut body = String::new();
    let v = &data.vacation;
    if v.enabled {
        req.insert("vacation");
        let mut cmd = format!("vacation :days {}", v.days);
        if !v.subject.trim().is_empty() {
            cmd.push_str(&format!(" :subject {}", q(v.subject.trim())));
        }
        if !v.addresses.is_empty() {
            cmd.push_str(&format!(" :addresses [{}]", v.addresses.iter().map(|a| q(a)).collect::<Vec<_>>().join(", ")));
        }
        cmd.push_str(&format!(" {};", q(&v.body)));
        let mut tests = Vec::new();
        if let Some(s) = &v.start {
            tests.push(format!("currentdate :value \"ge\" \"date\" {}", q(s)));
        }
        if let Some(e) = &v.end {
            tests.push(format!("currentdate :value \"le\" \"date\" {}", q(e)));
        }
        body.push_str("# vacation\n");
        if tests.is_empty() {
            body.push_str(&cmd);
            body.push('\n');
        } else {
            req.insert("date");
            req.insert("relational");
            body.push_str(&format!("if allof ({}) {{\n    {cmd}\n}}\n", tests.join(", ")));
        }
        body.push('\n');
    }
    for r in data.rules.iter().filter(|r| r.enabled) {
        let tests: Vec<String> = r
            .conditions
            .iter()
            .map(|c| {
                let (neg, op) = match c.op.as_str() {
                    "not_contains" => (true, ":contains"),
                    "is" => (false, ":is"),
                    "matches" => (false, ":matches"),
                    "over" => (false, ":over"),
                    "under" => (false, ":under"),
                    _ => (false, ":contains"),
                };
                let t = match c.field.as_str() {
                    "size" => format!("size {op} {}", c.value.trim().to_ascii_uppercase()),
                    "body" => {
                        req.insert("body");
                        format!("body :text {op} {}", q(&c.value))
                    }
                    "header" => format!("header {op} {} {}", q(c.header.as_deref().unwrap_or_default()), q(&c.value)),
                    field => format!("header {op} {} {}", q(field), q(&c.value)),
                };
                if neg { format!("not {t}") } else { t }
            })
            .collect();
        let test = match tests.len() {
            0 => "true".to_string(),
            1 => tests[0].clone(),
            _ => format!("{} ({})", if r.match_ == "any" { "anyof" } else { "allof" }, tests.join(", ")),
        };
        let mut lines = Vec::new();
        // Flags first so they apply to the following fileinto / implicit keep.
        for a in &r.actions {
            match a.kind.as_str() {
                "mark_read" => {
                    req.insert("imap4flags");
                    lines.push("addflag \"\\\\Seen\";".to_string());
                }
                "flag" => {
                    req.insert("imap4flags");
                    lines.push("addflag \"\\\\Flagged\";".to_string());
                }
                _ => {}
            }
        }
        let mut stop = false;
        for a in &r.actions {
            let v = a.value.clone().unwrap_or_default();
            match a.kind.as_str() {
                "move" => {
                    req.insert("fileinto");
                    lines.push(format!("fileinto {};", q(&v)));
                }
                "copy" => {
                    req.insert("fileinto");
                    req.insert("copy");
                    lines.push(format!("fileinto :copy {};", q(&v)));
                }
                "forward" => lines.push(format!("redirect {};", q(&v))),
                "redirect_copy" => {
                    req.insert("copy");
                    lines.push(format!("redirect :copy {};", q(&v)));
                }
                "discard" => lines.push("discard;".into()),
                "reject" => {
                    req.insert("reject");
                    let text = if v.is_empty() { "Message rejected." } else { v.as_str() };
                    lines.push(format!("reject {};", q(text)));
                }
                "stop" => stop = true,
                _ => {}
            }
        }
        if stop {
            lines.push("stop;".into());
        }
        body.push_str(&format!("# rule: {}\nif {test} {{\n", r.name.replace('\n', " ")));
        for l in lines {
            body.push_str("    ");
            body.push_str(&l);
            body.push('\n');
        }
        body.push_str("}\n\n");
    }
    let json = serde_json::to_vec(&data).map_err(|e| e.to_string())?;
    let mut out = String::new();
    out.push_str("# Generated by Cockpit Webmail. Change filters in webmail: manual edits here are overwritten.\n");
    out.push_str(DATA_PREFIX);
    out.push_str(&crate::crypto::b64(&json));
    out.push('\n');
    if !req.is_empty() {
        out.push_str(&format!("require [{}];\n", req.iter().map(|r| q(r)).collect::<Vec<_>>().join(", ")));
    }
    out.push('\n');
    out.push_str(&body);
    Ok(out)
}

/// Rules + vacation of a script written by `render`; `None` for scripts made elsewhere.
pub fn extract(script: &str) -> Option<ScriptData> {
    let line = script.lines().find_map(|l| l.strip_prefix(DATA_PREFIX))?;
    let json = crate::crypto::b64_decode(line.trim())?;
    serde_json::from_slice(&json).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> ScriptData {
        serde_json::from_value(serde_json::json!({
            "rules": [
                {"id": "a", "name": "Invoices", "enabled": true, "match": "any",
                 "conditions": [{"field": "subject", "op": "contains", "value": "Invoice \"2026\""},
                                {"field": "from", "op": "not_contains", "value": "noreply@"}],
                 "actions": [{"type": "move", "value": "Keuangan.Tagihan"}, {"type": "mark_read"}, {"type": "stop"}]},
                {"id": "b", "name": "Big", "enabled": true, "match": "all",
                 "conditions": [{"field": "size", "op": "over", "value": "5M"}, {"field": "header", "header": "X-Mailer", "op": "matches", "value": "*Bulk*"}],
                 "actions": [{"type": "redirect_copy", "value": "archive@example.com"}, {"type": "flag"}]},
                {"id": "c", "name": "Off", "enabled": false, "match": "all", "conditions": [], "actions": [{"type": "discard"}]}
            ],
            "vacation": {"enabled": true, "subject": "Cuti", "body": "Saya sedang cuti.\nTerima kasih", "start": "2026-12-20", "end": "2026-12-31", "days": 3, "addresses": ["halo@example.com"]}
        }))
        .unwrap()
    }

    #[test]
    fn renders_and_round_trips() {
        let s = render(&sample()).unwrap();
        assert!(s.contains("require [\"copy\", \"date\", \"fileinto\", \"imap4flags\", \"relational\", \"vacation\"];"), "{s}");
        assert!(s.contains("if anyof (header :contains \"subject\" \"Invoice \\\"2026\\\"\", not header :contains \"from\" \"noreply@\") {"), "{s}");
        let i_flag = s.find("addflag \"\\\\Seen\";").unwrap();
        let i_move = s.find("fileinto \"Keuangan.Tagihan\";").unwrap();
        assert!(i_flag < i_move, "flags before fileinto");
        assert!(s.contains("stop;"));
        assert!(s.contains("if allof (size :over 5M, header :matches \"X-Mailer\" \"*Bulk*\") {"), "{s}");
        assert!(s.contains("redirect :copy \"archive@example.com\";"));
        assert!(!s.contains("discard;"), "disabled rule skipped");
        assert!(s.contains("currentdate :value \"ge\" \"date\" \"2026-12-20\""), "{s}");
        assert!(s.contains("vacation :days 3 :subject \"Cuti\" :addresses [\"halo@example.com\"] \"Saya sedang cuti.\nTerima kasih\";"), "{s}");
        assert_eq!(extract(&s).unwrap(), sample());
        assert!(extract("require \"fileinto\";\nkeep;").is_none());
    }

    #[test]
    fn rejects_bad_input() {
        let mut d = sample();
        d.rules[0].conditions[0].field = "x-evil".into();
        assert!(render(&d).is_err());
        let mut d = sample();
        d.rules[1].conditions[0].value = "5M; discard".into();
        assert!(render(&d).is_err());
        let mut d = sample();
        d.rules[1].actions[0].value = Some("not-an-email".into());
        assert!(render(&d).is_err());
        let mut d = sample();
        d.vacation.end = Some("2026-01-01".into());
        assert!(render(&d).is_err());
        let mut d = sample();
        d.rules[0].actions[0].value = Some("Folder\";\ndiscard;\"".into());
        assert!(render(&d).is_err(), "newline in folder refused");
        let mut d = sample();
        d.rules[0].actions[0].value = Some("We\"ird".into());
        let s = render(&d).unwrap();
        assert!(s.contains("fileinto \"We\\\"ird\";"), "quotes escaped");
        let empty = render(&ScriptData::default()).unwrap();
        assert!(!empty.contains("require"));
    }
}
