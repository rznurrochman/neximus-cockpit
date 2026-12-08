//! Mail TLS status (which certificate postfix and dovecot serve) and DKIM keys for rspamd, in aaPanel's
//! mail_sys layout: keys in /www/server/dkim/<domain>/default.{private,pub}, one `domain { <d> { selectors [...] } }`
//! entry per domain in /etc/rspamd/local.d/dkim_signing.conf.
use crate::cmd::cmd;
use crate::fsx;
use crate::sys::{self, R};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

pub const DKIM_CONF: &str = "/etc/rspamd/local.d/dkim_signing.conf";
pub const DEFAULT_DKIM_DIR: &str = "/www/server/dkim";
pub const SELECTOR: &str = "default";

/// `dkim_dir = ...` in /etc/neximus/agent.toml, else aaPanel's folder.
pub fn dkim_dir() -> PathBuf {
    let text = std::fs::read_to_string(crate::config::FILE).unwrap_or_default();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if let Some((k, v)) = line.split_once('=') {
            if k.trim() == "dkim_dir" {
                let v = v.trim().trim_matches('"');
                if v.starts_with('/') {
                    return PathBuf::from(v);
                }
            }
        }
    }
    PathBuf::from(DEFAULT_DKIM_DIR)
}

// ---------------------------------------------------------------- TLS status

/// Parse `openssl x509 -noout -subject -issuer -enddate -ext subjectAltName` output:
/// (subject, issuer, expires_at, SAN DNS names).
pub fn parse_cert_text(text: &str) -> (String, String, Option<i64>, Vec<String>) {
    let mut subject = String::new();
    let mut issuer = String::new();
    let (exp, mut names) = crate::certs::parse_x509_text(text);
    for l in text.lines() {
        let t = l.trim();
        if let Some(v) = t.strip_prefix("subject=") {
            subject = v.trim().to_string();
        } else if let Some(v) = t.strip_prefix("issuer=") {
            issuer = v.trim().to_string();
        }
    }
    if names.is_empty() {
        // no SAN: the CN
        if let Some(cn) = subject.split(',').find_map(|p| p.trim().strip_prefix("CN").map(|r| r.trim_start_matches([' ', '=']).trim().to_string())) {
            if !cn.is_empty() {
                names.push(cn);
            }
        }
    }
    (subject, issuer, exp, names)
}

pub async fn tls_status() -> R<Value> {
    let pc = cmd("postconf").args(["-h", "myhostname", "smtpd_tls_cert_file", "smtpd_tls_key_file"]).output().await?;
    if !pc.ok() {
        return Err(format!("postfix is not installed or not configured: {}", pc.message()));
    }
    let mut lines = pc.stdout.lines().map(|l| l.trim().to_string());
    let hostname = lines.next().unwrap_or_default();
    let cert_file = lines.next().unwrap_or_default();
    let key_file = lines.next().unwrap_or_default();
    // Dovecot 2.3: ssl_cert = <file; 2.4 (Arch): ssl_server_cert_file = file
    let mut dovecot_cert = String::new();
    for key in ["ssl_cert", "ssl_server_cert_file"] {
        if let Ok(o) = cmd("doveconf").args(["-h", key]).output().await {
            let v = o.stdout.trim().trim_start_matches('<').trim();
            if o.ok() && !v.is_empty() {
                dovecot_cert = v.to_string();
                break;
            }
        }
    }
    let mut out = json!({
        "hostname": hostname,
        "cert_file": cert_file,
        "key_file": key_file,
        "dovecot_cert_file": dovecot_cert,
        "self_signed": null,
        "expires_at": null,
        "domains": [],
        "subject": null,
        "issuer": null,
    });
    if !cert_file.is_empty() && Path::new(&cert_file).is_file() {
        let o = cmd("openssl").args(["x509", "-noout", "-subject", "-issuer", "-enddate", "-ext", "subjectAltName", "-in"]).arg(&cert_file).output().await?;
        if o.ok() {
            let (subject, issuer, exp, names) = parse_cert_text(&o.stdout);
            out["self_signed"] = json!(!subject.is_empty() && subject == issuer);
            out["expires_at"] = json!(exp);
            out["domains"] = json!(names);
            out["subject"] = json!(subject);
            out["issuer"] = json!(issuer);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------- DKIM

/// The base64 key body of a PEM block.
fn pem_body(pem: &str) -> String {
    pem.lines().filter(|l| !l.starts_with("-----")).map(str::trim).collect()
}

/// TXT value from what is in default.pub: a PEM public key, or rspamadm's record text
/// (`default._domainkey IN TXT ( "v=DKIM1; k=rsa; " "p=MII..." ) ;`).
pub fn record_from_pub(text: &str) -> Option<String> {
    if text.contains("BEGIN PUBLIC KEY") {
        let b = pem_body(text);
        return (!b.is_empty()).then(|| format!("v=DKIM1; k=rsa; p={b}"));
    }
    // concatenate every quoted piece
    let mut joined = String::new();
    let mut rest = text;
    while let Some(start) = rest.find('"') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('"') else { break };
        joined.push_str(&after[..end]);
        rest = &after[end + 1..];
    }
    if joined.is_empty() {
        joined = text.trim().to_string();
    }
    let joined: String = joined.split_whitespace().collect::<Vec<_>>().join(" ");
    let p = joined.split(';').map(str::trim).find_map(|kv| kv.strip_prefix("p=").map(|v| v.replace(' ', "")))?;
    if p.is_empty() {
        return None;
    }
    let k = joined.split(';').map(str::trim).find_map(|kv| kv.strip_prefix("k=").map(str::to_string)).unwrap_or_else(|| "rsa".into());
    Some(format!("v=DKIM1; k={k}; p={p}"))
}

/// A simple lexer over rspamd UCL: positions of `{`/`}` outside strings and comments.
fn braces(text: &str) -> Vec<(usize, char)> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    let mut in_str: Option<u8> = None;
    while i < b.len() {
        let c = b[i];
        if let Some(q) = in_str {
            if c == b'\\' {
                i += 2;
                continue;
            }
            if c == q {
                in_str = None;
            }
        } else if c == b'"' || c == b'\'' {
            in_str = Some(c);
        } else if c == b'#' {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        } else if c == b'{' || c == b'}' {
            out.push((i, c as char));
        }
        i += 1;
    }
    out
}

/// Top-level (depth `depth` inside `[from, to)`) blocks: (name, open brace pos, close brace pos).
fn blocks_in(text: &str, from: usize, to: usize) -> Vec<(String, usize, usize)> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut open_at = 0usize;
    for (pos, c) in braces(text).into_iter().filter(|(p, _)| *p >= from && *p < to) {
        if c == '{' {
            if depth == 0 {
                open_at = pos;
            }
            depth += 1;
        } else {
            depth -= 1;
            if depth == 0 {
                // the name is the last word before the brace (optional quotes and '=')
                let head = text[from..open_at].trim_end().trim_end_matches('=').trim_end();
                let start = head.rfind(|c: char| c.is_whitespace() || c == ';' || c == '{' || c == '}').map(|i| i + 1).unwrap_or(0);
                let name = head[start..].trim_matches(['"', '\'']).to_string();
                out.push((name, open_at, pos));
            }
            if depth < 0 {
                depth = 0;
            }
        }
    }
    out
}

fn domain_entry(domain: &str, key_path: &str, selector: &str) -> String {
    format!("    {domain} {{\n        selectors [\n            {{\n                path: \"{key_path}\";\n                selector: \"{selector}\";\n            }}\n        ]\n    }}\n")
}

/// Add or replace the entry of `domain` in a dkim_signing.conf text.
pub fn upsert_domain(conf: &str, domain: &str, key_path: &str, selector: &str) -> String {
    let entry = domain_entry(domain, key_path, selector);
    let top = blocks_in(conf, 0, conf.len());
    let Some((_, d_open, d_close)) = top.into_iter().find(|(n, _, _)| n == "domain") else {
        let mut out = conf.to_string();
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&format!("domain {{\n{entry}}}\n"));
        return out;
    };
    let inner = blocks_in(conf, d_open + 1, d_close);
    if let Some((_, o, c)) = inner.into_iter().find(|(n, _, _)| n == domain) {
        // replace from the start of the line holding the name to the end of the line of the closing brace
        let line_start = conf[..o].rfind('\n').map(|i| i + 1).unwrap_or(0);
        let line_end = conf[c..].find('\n').map(|i| c + i + 1).unwrap_or(conf.len());
        return format!("{}{}{}", &conf[..line_start], entry, &conf[line_end..]);
    }
    // insert before the closing brace of `domain { }`
    let line_start = conf[..d_close].rfind('\n').map(|i| i + 1).unwrap_or(d_close);
    let before = &conf[..line_start];
    let sep = if before.ends_with('\n') || before.is_empty() { "" } else { "\n" };
    format!("{before}{sep}{entry}{}", &conf[line_start..])
}

const NEW_CONF: &str = "# Managed in part by Neximus Cockpit (domain entries).\nenabled = true;\nallow_username_mismatch = false;\n";

// ------------------------------------------------------------------ who may sign / send as what (security review M2)

/// Postfix's per-login envelope senders for local submissions (sendmail / postdrop, i.e. PHP mail()): a tenant's
/// Linux user may use its own login and addresses in its own mail domains only (`local_login_sender_maps`, Postfix
/// ≥ 3.6). texthash: read by sendmail/postdrop as the submitting user, no postmap.
pub const LOGIN_SENDERS: &str = "/etc/postfix/neximus_login_senders";
/// Every other tenant login (cp-*): its own login only.
pub const LOGIN_SENDERS_RE: &str = "/etc/postfix/neximus_login_senders.regexp";
/// `{daemon_name}` postfix gives the milter for mail that did not come in over SMTP (pickup: sendmail, PHP mail());
/// rspamd's milter passes it on as the request header MTA-Name (rspamd 2.7; MTA-Tag is checked too). Mail over SMTP
/// (127.0.0.1 too) carries smtpd's daemon name instead, which a client cannot choose.
pub const LOCAL_TAG: &str = "neximus-local";
/// Present when postfix enforces the envelope per login (the flag the rspamd function reads; absent on Postfix 3.5,
/// RHEL 8/9: local mail is then never signed).
pub const LOCAL_SENDERS_MAP: &str = "/etc/rspamd/local.d/neximus_local_senders.map";

/// Marker of the panel's block in dkim_signing.conf.
const POLICY_MARK: &str = "# neximus: dkim policy (security review M2)";

/// rspamd's `use_domain_custom` (rspamd 2.7 … 3.x): the domain to sign with, or nil = unsigned.
/// - authenticated (submission): the From domain; postfix (smtpd_sender_login_maps) only lets a mailbox send as
///   itself and the aliases pointing to it, and allow_username_mismatch = false keeps the key to the login's domain;
/// - local (postfix's {daemon_name} = neximus-local, i.e. sendmail/PHP mail()): the From domain only when it is the
///   envelope domain, which postfix allows a tenant's login only for that tenant's own domains (local_login_sender_maps,
///   flag file present);
/// - anything else (unauthenticated SMTP, also from 127.0.0.1): unsigned.
pub fn dkim_custom_block() -> String {
    format!(
        r#"{POLICY_MARK}
allow_username_mismatch = false;
use_domain_custom = <<EOD
return function(task)
  local from = task:get_from('mime')
  local hdom = from and from[1] and from[1].domain
  if not hdom or hdom == '' then return nil end
  hdom = string.lower(hdom)
  if task:get_user() then return hdom end
  local function tagged(h)
    local v = task:get_request_header(h)
    return v and string.lower(tostring(v)) == '{LOCAL_TAG}'
  end
  if not (tagged('MTA-Name') or tagged('MTA-Tag')) then return nil end
  local env = task:get_from('smtp')
  local edom = env and env[1] and env[1].domain
  if not edom or string.lower(edom) ~= hdom then return nil end
  local f = io.open('{LOCAL_SENDERS_MAP}', 'r')
  if not f then return nil end
  f:close()
  return hdom
end
EOD
# end neximus: dkim policy
"#
    )
}

/// dkim_signing.conf with the panel's policy: any `allow_username_mismatch` line and an older policy block replaced
/// by the current block (kept at the top level, before the `domain {}` entries the panel adds).
pub fn dkim_policy(conf: &str) -> String {
    let mut out = String::new();
    let mut skip = false;
    for line in conf.lines() {
        if line.trim() == POLICY_MARK {
            skip = true;
            continue;
        }
        if skip {
            if line.trim() == "# end neximus: dkim policy" {
                skip = false;
            }
            continue;
        }
        if line.trim_start().starts_with("allow_username_mismatch") {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    let block = dkim_custom_block();
    // after the header comment / "enabled" lines: before the first line that opens a block
    let at = out.lines().take_while(|l| !l.contains('{')).map(|l| l.len() + 1).sum::<usize>().min(out.len());
    format!("{}{}{}", &out[..at], block, &out[at..])
}

/// texthash text: "<login> <login>, <login>@<myorigin>, @<domain>, ..." for every tenant login with mail domains
/// (domains validated, lowercased, sorted).
pub fn render_login_senders(rows: &[(String, Vec<String>)], myorigin: &str) -> String {
    let mut rows: Vec<(String, Vec<String>)> = rows
        .iter()
        .filter(|(l, _)| l.starts_with(cockpit_proto::paths::LINUX_USER_PREFIX) && l.chars().all(|c| c.is_ascii_alphanumeric() || "_-".contains(c)))
        .map(|(l, ds)| {
            let mut d: Vec<String> = ds.iter().map(|d| d.to_ascii_lowercase()).filter(|d| cockpit_proto::validate::domain(d).is_ok()).collect();
            d.sort();
            d.dedup();
            (l.clone(), d)
        })
        .filter(|(_, d)| !d.is_empty())
        .collect();
    rows.sort();
    let mut s = String::from("# Managed by Neximus Cockpit: envelope senders a tenant's login may use for local mail (sendmail, PHP mail())\n");
    for (l, d) in rows {
        let mut pats = vec![l.clone()];
        if !myorigin.is_empty() {
            pats.push(format!("{l}@{myorigin}"));
        }
        pats.extend(d.iter().map(|d| format!("@{d}")));
        s.push_str(&format!("{l} {}\n", pats.join(", ")));
    }
    s
}

/// Every other tenant login: its own login only (regexp table, built into postfix).
pub fn render_login_senders_re(myorigin: &str) -> String {
    let p = regex_escape(cockpit_proto::paths::LINUX_USER_PREFIX);
    if myorigin.is_empty() {
        format!("# Managed by Neximus Cockpit\n/^({p}[a-z0-9_-]+)$/ $1\n")
    } else {
        format!("# Managed by Neximus Cockpit\n/^({p}[a-z0-9_-]+)$/ $1, $1@{myorigin}\n")
    }
}

fn regex_escape(s: &str) -> String {
    s.chars().map(|c| if ".[]()*+?{}|^$\\".contains(c) { format!("\\{c}") } else { c.to_string() }).collect()
}

/// local_login_sender_maps value: root/postfix are exempt anyway, tenants from the tables, everyone else unchanged.
pub fn login_sender_maps_value() -> String {
    format!("inline:{{ {{ root = * }}, {{ postfix = * }} }}, texthash:{LOGIN_SENDERS}, regexp:{LOGIN_SENDERS_RE}, static:*")
}

/// Postfix: a mailbox may only use its own address and the aliases pointing to it as the sender
/// (smtpd_sender_login_maps + reject_sender_login_mismatch on submission/smtps; on port 25 only authenticated
/// clients are held to it). The same SQLite database as the other maps.
pub const SENDER_LOGIN_MAP: &str = "/etc/postfix/sqlite_sender_login_maps.cf";

pub fn sender_login_map(dbpath: &str) -> String {
    format!(
        "# Managed by Neximus Cockpit: who may send as an address (a mailbox: itself and the aliases pointing to it)\ndbpath = {dbpath}\nquery = SELECT username FROM mailbox WHERE username='%s' AND active = 1 UNION SELECT goto FROM alias WHERE address='%s' AND active = 1 UNION SELECT mailbox.username FROM mailbox,alias_domain WHERE alias_domain.alias_domain = '%d' AND mailbox.username = '%u' || '@' || alias_domain.target_domain AND mailbox.active = 1 AND alias_domain.active = 1\n"
    )
}

/// smtpd_sender_restrictions of main.cf with the check for authenticated clients first (kept when present).
pub fn main_sender_restrictions(cur: &str) -> Option<String> {
    let c = cur.trim();
    if c.contains("reject_authenticated_sender_login_mismatch") || c.contains("reject_sender_login_mismatch") {
        return None;
    }
    Some(if c.is_empty() { "reject_authenticated_sender_login_mismatch".to_string() } else { format!("reject_authenticated_sender_login_mismatch, {c}") })
}

/// Postfix 3.6 brought local_login_sender_maps.
pub fn has_login_sender_maps(mail_version: &str) -> bool {
    let n: Vec<u32> = mail_version.trim().split('.').take(2).map(|x| x.parse().unwrap_or(0)).collect();
    (n.first().copied().unwrap_or(0), n.get(1).copied().unwrap_or(0)) >= (3, 6)
}

fn dbpath_of(map_text: &str) -> Option<String> {
    map_text.lines().find_map(|l| l.trim().strip_prefix("dbpath").map(|r| r.trim_start_matches([' ', '=']).trim().to_string())).filter(|p| p.starts_with('/'))
}

async fn postconf_get(args: &[&str]) -> String {
    cmd("postconf").args(args).output().await.map(|o| o.stdout.trim().to_string()).unwrap_or_default()
}

fn put_if_changed(path: &str, text: &str, mode: u32, gid: u32, changed: &mut Vec<String>) -> R<()> {
    if fsx::read_opt(Path::new(path)).as_deref() != Some(text.as_bytes()) {
        fsx::write_atomic(Path::new(path), text.as_bytes(), mode, Some((0, gid))).map_err(|e| format!("{path}: {e}"))?;
        changed.push(path.to_string());
    }
    Ok(())
}

/// The table type follows the server's own mailbox maps. A proxymap opens its tables after dropping privileges, so
/// `proxy:` only works when the database is readable by postfix (our installer: root:mail 0640). The aaPanel layout
/// (vmail:www 0660) uses plain `sqlite:`, which smtpd opens as root before it drops privileges; `proxy:` there made
/// every smtpd lookup fail and stalled SMTP.
fn sender_login_maps_value(mailbox_maps: &str) -> String {
    if mailbox_maps.contains("proxy:sqlite:") {
        format!("proxy:sqlite:{SENDER_LOGIN_MAP}")
    } else {
        format!("sqlite:{SENDER_LOGIN_MAP}")
    }
}

/// Postfix part of M2 on a panel-style mail server (the SQLite maps exist). Returns what changed and whether the
/// envelope of local mail is enforced per login.
async fn ensure_postfix(logins: Option<&[(String, Vec<String>)]>) -> R<(Vec<String>, bool)> {
    let mailbox_map = Path::new("/etc/postfix/sqlite_virtual_mailbox_maps.cf");
    if sys::which("postconf").is_none() || !mailbox_map.is_file() {
        return Ok((Vec::new(), false));
    }
    let Some(db) = dbpath_of(&std::fs::read_to_string(mailbox_map).unwrap_or_default()) else { return Ok((Vec::new(), false)) };
    let mut changed = Vec::new();
    let mut restart = false;
    put_if_changed(SENDER_LOGIN_MAP, &sender_login_map(&db), 0o640, sys::group_gid("postfix").unwrap_or(0), &mut changed)?;
    let want = sender_login_maps_value(&postconf_get(&["-h", "virtual_mailbox_maps"]).await);
    let mut sets = Vec::new();
    if postconf_get(&["-h", "smtpd_sender_login_maps"]).await != want {
        sets.push(format!("smtpd_sender_login_maps={want}"));
    }
    if let Some(r) = main_sender_restrictions(&postconf_get(&["-h", "smtpd_sender_restrictions"]).await) {
        sets.push(format!("smtpd_sender_restrictions={r}"));
    }
    // local mail: envelope per login (Postfix >= 3.6)
    let enforced = has_login_sender_maps(&postconf_get(&["-h", "mail_version"]).await);
    if enforced {
        let origin = postconf_get(&["-xh", "myorigin"]).await;
        let origin = if cockpit_proto::validate::domain(&origin).is_ok() { origin } else { String::new() };
        if let Some(rows) = logins {
            put_if_changed(LOGIN_SENDERS, &render_login_senders(rows, &origin), 0o644, 0, &mut changed)?;
        } else if !Path::new(LOGIN_SENDERS).exists() {
            put_if_changed(LOGIN_SENDERS, &render_login_senders(&[], &origin), 0o644, 0, &mut changed)?;
        }
        put_if_changed(LOGIN_SENDERS_RE, &render_login_senders_re(&origin), 0o644, 0, &mut changed)?;
        if postconf_get(&["-h", "local_login_sender_maps"]).await != login_sender_maps_value() {
            sets.push(format!("local_login_sender_maps={}", login_sender_maps_value()));
        }
    }
    if !sets.is_empty() {
        cmd("postconf").arg("-e").args(&sets).ok().await?;
        changed.extend(sets);
    }
    for svc in ["submission", "smtps"] {
        if postconf_get(&["-M", &format!("{svc}/inet")]).await.is_empty() {
            continue;
        }
        let key = format!("{svc}/inet/smtpd_sender_restrictions");
        if !postconf_get(&["-Ph", &key]).await.contains("reject_sender_login_mismatch") {
            let v = format!("{key}=reject_sender_login_mismatch");
            cmd("postconf").arg("-P").arg(&v).ok().await?;
            changed.push(v);
        }
        // port 465 is implicit TLS (RFC 8314); aaPanel's master.cf leaves smtpd_tls_wrappermode commented out, so
        // clients set to "SSL/465" could not connect at all. Only with a certificate to offer.
        if svc == "smtps"
            && postconf_get(&["-Ph", "smtps/inet/smtpd_tls_wrappermode"]).await != "yes"
            && !postconf_get(&["-h", "smtpd_tls_cert_file"]).await.is_empty()
        {
            let v = "smtps/inet/smtpd_tls_wrappermode=yes".to_string();
            cmd("postconf").arg("-P").arg(&v).ok().await?;
            changed.push(v);
        }
    }
    // the milter tag of mail that did not come in over SMTP (cleanup runs the non_smtpd_milters)
    if !postconf_get(&["-M", "cleanup/unix"]).await.is_empty() && postconf_get(&["-Ph", "cleanup/unix/milter_macro_daemon_name"]).await != LOCAL_TAG {
        let v = format!("cleanup/unix/milter_macro_daemon_name={LOCAL_TAG}");
        cmd("postconf").arg("-P").arg(&v).ok().await?;
        changed.push(v);
        restart = true;
    }
    if !changed.is_empty() {
        let check = cmd("postfix").arg("check").output().await?;
        if !check.ok() {
            return Err(format!("postfix check failed after the sender settings: {}", check.message()));
        }
        if crate::cmd::is_active("postfix").await {
            // master.cf changes need a reload (running cleanup processes end after their max_idle)
            let _ = cmd("postfix").arg("reload").output().await;
            let _ = restart;
        }
    }
    Ok((changed, enforced))
}

// ------------------------------------------------------------------ rspamd's workers off TCP (security review N1)
//
// On 127.0.0.1:11332 (milter proxy) and 11333 (normal worker) any local process could ask rspamd to scan a message
// "from" an authenticated user and get a DKIM signature back for any domain. The milter therefore listens on a
// Unix socket in a folder below postfix's queue directory that only rspamd and postfix's group can enter (postfix
// reaches it as `unix:neximus-rspamd/milter.sock`, relative to the queue directory: the same path chrooted or
// not), the normal worker on a socket only rspamd can use (the proxy scans itself, self_scan). The controller stays
// on 127.0.0.1:11334, always with the password (agent stats/history/learning, the sieve learn scripts).

/// Folder below postfix's queue_directory (2750, rspamd's user : postfix's group).
pub const MILTER_DIR: &str = "neximus-rspamd";
/// What postfix's smtpd_milters / non_smtpd_milters name.
pub const MILTER_SPEC: &str = "unix:neximus-rspamd/milter.sock";
pub const PROXY_OVERRIDE: &str = "/etc/rspamd/override.d/worker-proxy.inc";
pub const NORMAL_OVERRIDE: &str = "/etc/rspamd/override.d/worker-normal.inc";

pub fn proxy_override(queue_dir: &str) -> String {
    format!(
        "# Managed by Neximus Cockpit (security review N1): the milter only on a socket postfix's group can reach\nbind_socket = \"{queue_dir}/{MILTER_DIR}/milter.sock mode=0660\";\n"
    )
}

pub fn normal_override() -> String {
    "# Managed by Neximus Cockpit (security review N1): the normal worker only for rspamd itself (the proxy scans itself)\nbind_socket = \"${DBDIR}/neximus-normal.sock mode=0600\";\n".to_string()
}

/// A milters value with rspamd's TCP milter (11332 on the loopback) replaced by the socket. None: nothing to change
/// (already the socket, or no rspamd milter in it: someone else's configuration is left alone).
pub fn milters_value(cur: &str) -> Option<String> {
    let tokens: Vec<&str> = cur.split([',', ' ', '\t']).map(str::trim).filter(|t| !t.is_empty()).collect();
    let is_tcp = |t: &str| matches!(t, "inet:127.0.0.1:11332" | "inet:localhost:11332" | "inet:[::1]:11332" | "inet:[127.0.0.1]:11332");
    if !tokens.iter().any(|t| is_tcp(t)) {
        return None;
    }
    let mut out: Vec<String> = Vec::new();
    for t in tokens {
        let t = if is_tcp(t) { MILTER_SPEC } else { t };
        if !out.iter().any(|o| o == t) {
            out.push(t.to_string());
        }
    }
    Some(out.join(", "))
}

fn rspamd_user() -> Option<sys::UserInfo> {
    sys::user("_rspamd").or_else(|| sys::user("rspamd"))
}

/// The socket folder: a real directory, rspamd's user, postfix's group, 2750 (setgid: the socket gets group postfix).
fn ensure_milter_dir(dir: &Path, uid: u32, gid: u32) -> R<bool> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    let mut changed = false;
    match std::fs::symlink_metadata(dir) {
        Ok(m) if m.file_type().is_dir() => {}
        Ok(_) => return Err(format!("{} exists and is not a folder.", dir.display())),
        Err(_) => {
            std::fs::DirBuilder::new().mode(0o750).create(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            changed = true;
        }
    }
    let m = std::fs::symlink_metadata(dir).map_err(|e| e.to_string())?;
    if m.uid() != uid || m.gid() != gid {
        std::os::unix::fs::lchown(dir, Some(uid), Some(gid)).map_err(|e| format!("{}: {e}", dir.display()))?;
        changed = true;
    }
    if m.mode() & 0o7777 != 0o2750 {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o2750)).map_err(|e| e.to_string())?;
        changed = true;
    }
    Ok(changed)
}

fn restore(path: &str, old: Option<&[u8]>) {
    match old {
        Some(b) => {
            let _ = fsx::write_atomic(Path::new(path), b, 0o644, Some((0, 0)));
        }
        None => {
            let _ = fsx::remove_if_exists(Path::new(path));
        }
    }
}

/// N1 on a server whose postfix uses rspamd's milter (the panel's or an aaPanel-style one). Idempotent; on any
/// failure the previous files and settings come back and the error is returned.
async fn ensure_rspamd_sockets() -> R<Vec<String>> {
    if sys::which("postconf").is_none() || !Path::new("/etc/rspamd").is_dir() {
        return Ok(Vec::new());
    }
    let smtpd = postconf_get(&["-h", "smtpd_milters"]).await;
    let non = postconf_get(&["-h", "non_smtpd_milters"]).await;
    let (new_smtpd, new_non) = (milters_value(&smtpd), milters_value(&non));
    let uses_ours = smtpd.contains(MILTER_SPEC) || non.contains(MILTER_SPEC);
    if new_smtpd.is_none() && new_non.is_none() && !uses_ours {
        return Ok(Vec::new());
    }
    let qdir = postconf_get(&["-h", "queue_directory"]).await;
    if !qdir.starts_with('/') || qdir.contains("..") || !Path::new(&qdir).is_dir() {
        return Err(format!("postfix's queue_directory \"{qdir}\" is not usable."));
    }
    let ru = rspamd_user().ok_or("rspamd's user (_rspamd / rspamd) does not exist.")?;
    let pgid = sys::group_gid("postfix").ok_or("postfix's group does not exist.")?;
    let mut changed = Vec::new();
    let dir = Path::new(&qdir).join(MILTER_DIR);
    if ensure_milter_dir(&dir, ru.uid, pgid)? {
        changed.push(dir.display().to_string());
    }
    // rspamd: the two listeners
    let (old_p, old_n) = (fsx::read_opt(Path::new(PROXY_OVERRIDE)), fsx::read_opt(Path::new(NORMAL_OVERRIDE)));
    let mut rs_changed = Vec::new();
    std::fs::create_dir_all("/etc/rspamd/override.d").map_err(|e| e.to_string())?;
    put_if_changed(PROXY_OVERRIDE, &proxy_override(&qdir), 0o644, 0, &mut rs_changed)?;
    put_if_changed(NORMAL_OVERRIDE, &normal_override(), 0o644, 0, &mut rs_changed)?;
    let sock = dir.join("milter.sock");
    let rspamd_up = crate::cmd::is_active("rspamd").await;
    if !rs_changed.is_empty() {
        let undo = || {
            restore(PROXY_OVERRIDE, old_p.as_deref());
            restore(NORMAL_OVERRIDE, old_n.as_deref());
        };
        if sys::which("rspamadm").is_some() {
            let t = cmd("rspamadm").arg("configtest").output().await?;
            if !t.ok() {
                undo();
                return Err(format!("rspamd rejected the socket settings: {}", t.message()));
            }
        }
        if rspamd_up {
            // new listeners need a restart (a reload keeps the old sockets)
            cmd("systemctl").args(["restart", "rspamd"]).output().await?;
            let mut ok = false;
            for _ in 0..60 {
                if std::fs::symlink_metadata(&sock).is_ok_and(|m| std::os::unix::fs::FileTypeExt::is_socket(&m.file_type())) {
                    ok = true;
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            }
            if !ok {
                undo();
                let _ = cmd("systemctl").args(["restart", "rspamd"]).output().await;
                return Err(format!("rspamd did not create {} (journalctl -u rspamd); the previous settings are back.", sock.display()));
            }
        }
        changed.extend(rs_changed);
    }
    // postfix: main.cf and master.cf overrides naming the TCP milter
    let mut sets = Vec::new();
    let mut undo_sets = Vec::new();
    if let Some(v) = new_smtpd {
        sets.push(format!("smtpd_milters={v}"));
        undo_sets.push(format!("smtpd_milters={smtpd}"));
    }
    if let Some(v) = new_non {
        sets.push(format!("non_smtpd_milters={v}"));
        undo_sets.push(format!("non_smtpd_milters={non}"));
    }
    let mut psets = Vec::new();
    let mut undo_psets = Vec::new();
    for line in postconf_get(&["-P"]).await.lines() {
        let Some((k, v)) = line.split_once(" = ") else { continue };
        let k = k.trim();
        if k.ends_with("/smtpd_milters") || k.ends_with("/non_smtpd_milters") {
            if let Some(nv) = milters_value(v) {
                psets.push(format!("{k}={nv}"));
                undo_psets.push(format!("{k}={v}"));
            }
        }
    }
    if !sets.is_empty() || !psets.is_empty() {
        if !sets.is_empty() {
            cmd("postconf").arg("-e").args(&sets).ok().await?;
        }
        if !psets.is_empty() {
            cmd("postconf").arg("-P").args(&psets).ok().await?;
        }
        let check = cmd("postfix").arg("check").output().await?;
        if !check.ok() {
            if !undo_sets.is_empty() {
                let _ = cmd("postconf").arg("-e").args(&undo_sets).output().await;
            }
            if !undo_psets.is_empty() {
                let _ = cmd("postconf").arg("-P").args(&undo_psets).output().await;
            }
            return Err(format!("postfix check failed after the milter socket change (undone): {}", check.message()));
        }
        if crate::cmd::is_active("postfix").await {
            let _ = cmd("postfix").arg("reload").output().await;
        }
        changed.extend(sets);
        changed.extend(psets);
    }
    Ok(changed)
}

/// `Op::MailSenderPolicy`: postfix's sender checks (per mailbox, per local login), rspamd's DKIM policy, all
/// idempotent. `senders` = (panel username, its mail domains); None keeps the login table. No-op without mail.
pub async fn sender_policy(senders: Option<Vec<(String, Vec<String>)>>) -> R<Value> {
    if !Path::new("/etc/rspamd").is_dir() {
        return Ok(json!({ "mail": false }));
    }
    // N1 first: the milter on its socket (aborts the whole policy when rspamd or postfix refuse it)
    let sock_changed = ensure_rspamd_sockets().await?;
    let logins: Option<Vec<(String, Vec<String>)>> = senders.map(|s| s.into_iter().filter_map(|(user, ds)| sys::tenant(&user).ok().map(|u| (u.name, ds))).collect());
    let (mut changed, enforced) = ensure_postfix(logins.as_deref()).await?;
    changed.extend(sock_changed);
    // the flag the rspamd function reads: present only where postfix holds local senders to their own domains
    let flag = Path::new(LOCAL_SENDERS_MAP);
    if enforced && flag.parent().is_some_and(|d| d.is_dir()) {
        put_if_changed(LOCAL_SENDERS_MAP, &format!("# Managed by Neximus Cockpit: postfix enforces local envelope senders per login ({LOGIN_SENDERS})\n"), 0o644, 0, &mut changed)?;
    } else if !enforced && flag.exists() {
        let _ = fsx::remove_if_exists(flag);
        changed.push(format!("removed {LOCAL_SENDERS_MAP}"));
    }
    let conf = Path::new(DKIM_CONF);
    if let Some(old) = fsx::read_opt(conf) {
        let text = String::from_utf8_lossy(&old).into_owned();
        let new = dkim_policy(&text);
        if new != text {
            fsx::write_atomic(conf, new.as_bytes(), 0o644, Some((0, 0))).map_err(|e| e.to_string())?;
            if sys::which("rspamadm").is_some() {
                let t = cmd("rspamadm").arg("configtest").output().await?;
                if !t.ok() {
                    let _ = fsx::write_atomic(conf, &old, 0o644, Some((0, 0)));
                    return Err(format!("rspamd rejected the DKIM policy: {}", t.message()));
                }
            }
            reload_rspamd().await?;
            changed.push(DKIM_CONF.to_string());
        }
    }
    Ok(json!({ "mail": true, "local_envelope_enforced": enforced, "changed": changed }))
}

/// rspamd's group: `_rspamd` (Debian, rspamd.com RPMs), `rspamd` (Arch); the platform's name first.
fn rspamd_gid() -> u32 {
    sys::group_gid(sys::platform().rspamd_group()).or_else(|| sys::group_gid("_rspamd")).or_else(|| sys::group_gid("rspamd")).unwrap_or(0)
}

pub async fn dkim(domain: &str, generate: bool, force: bool) -> R<Value> {
    cockpit_proto::validate::domain(domain)?;
    let dir = dkim_dir().join(domain);
    let private = dir.join(format!("{SELECTOR}.private"));
    let public = dir.join(format!("{SELECTOR}.pub"));
    let exists = private.is_file();
    if generate {
        if exists && !force {
            return Err(format!("{domain} already has a DKIM key. Replace it only if the DNS record will be updated too."));
        }
        make_key(domain, &dir, &private, &public).await?;
        wire_rspamd(domain, &private).await?;
    }
    let exists = private.is_file();
    let mut record = std::fs::read_to_string(&public).ok().and_then(|t| record_from_pub(&t));
    if record.is_none() && exists {
        // derive from the private key
        if let Ok(o) = cmd("openssl").args(["pkey", "-pubout", "-in"]).arg(&private).output().await {
            if o.ok() {
                record = record_from_pub(&o.stdout);
            }
        }
    }
    Ok(json!({
        "domain": domain,
        "selector": SELECTOR,
        "exists": exists,
        "public_record": record,
        "record_name": format!("{SELECTOR}._domainkey.{domain}"),
        "key_path": private.to_string_lossy(),
    }))
}

async fn make_key(domain: &str, dir: &Path, private: &Path, public: &Path) -> R<()> {
    let gid = rspamd_gid();
    fsx::ensure_dir(dir, 0o750, Some((0, gid))).map_err(|e| format!("{}: {e}", dir.display()))?;
    // keep the previous key next to it
    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    for p in [private, public] {
        if p.exists() {
            let _ = std::fs::rename(p, p.with_extension(format!("{}.bak-{stamp}", p.extension().and_then(|e| e.to_str()).unwrap_or(""))));
        }
    }
    let tmp_priv = dir.join(".cockpit-new.private");
    let _ = std::fs::remove_file(&tmp_priv);
    let pub_text = if sys::which("rspamadm").is_some() {
        cmd("rspamadm").args(["dkim_keygen", "-s", SELECTOR, "-d", domain, "-b", "2048", "-k"]).arg(&tmp_priv).ok().await?
    } else {
        cmd("openssl").args(["genrsa", "-out"]).arg(&tmp_priv).arg("2048").ok().await?;
        cmd("openssl").args(["pkey", "-pubout", "-in"]).arg(&tmp_priv).ok().await?
    };
    let key = std::fs::read(&tmp_priv).map_err(|e| format!("the new key: {e}"))?;
    let _ = std::fs::remove_file(&tmp_priv);
    fsx::write_atomic(private, &key, 0o640, Some((0, gid))).map_err(|e| e.to_string())?;
    fsx::write_atomic(public, pub_text.as_bytes(), 0o644, Some((0, gid))).map_err(|e| e.to_string())?;
    Ok(())
}

/// Make rspamd sign `domain` with the key: edit dkim_signing.conf, configtest, reload; restore on failure.
async fn wire_rspamd(domain: &str, private: &Path) -> R<()> {
    let conf = Path::new(DKIM_CONF);
    let old = fsx::read_opt(conf);
    let text = old.as_ref().map(|b| String::from_utf8_lossy(b).into_owned()).unwrap_or_else(|| NEW_CONF.to_string());
    let new = upsert_domain(&text, domain, &private.to_string_lossy(), SELECTOR);
    if old.as_deref() == Some(new.as_bytes()) {
        return reload_rspamd().await;
    }
    fsx::write_atomic(conf, new.as_bytes(), 0o644, Some((0, 0))).map_err(|e| e.to_string())?;
    if sys::which("rspamadm").is_some() {
        let t = cmd("rspamadm").arg("configtest").output().await?;
        if !t.ok() {
            match &old {
                Some(b) => {
                    let _ = fsx::write_atomic(conf, b, 0o644, Some((0, 0)));
                }
                None => {
                    let _ = fsx::remove_if_exists(conf);
                }
            }
            return Err(format!("rspamd rejected the DKIM settings: {}", t.message()));
        }
    }
    reload_rspamd().await
}

async fn reload_rspamd() -> R<()> {
    if !crate::cmd::is_active("rspamd").await {
        return Ok(());
    }
    if cmd("systemctl").args(["reload", "rspamd"]).output().await.map(|o| o.ok()).unwrap_or(false) {
        return Ok(());
    }
    cmd("systemctl").args(["restart", "rspamd"]).ok().await.map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PUB_PEM: &str = "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkq\nhkiG9w0BAQEF\n-----END PUBLIC KEY-----\n";
    const RSPAMADM: &str = "default._domainkey IN TXT ( \"v=DKIM1; k=rsa; \"\n\t\"p=MIIBIjANBgkq\"\n\t\"hkiG9w0BAQEF\" ) ;\n";

    #[test]
    fn sender_map_follows_mailbox_maps() {
        // our installer
        assert_eq!(
            sender_login_maps_value("proxy:sqlite:/etc/postfix/sqlite_virtual_mailbox_maps.cf, proxy:sqlite:/etc/postfix/x.cf"),
            format!("proxy:sqlite:{SENDER_LOGIN_MAP}")
        );
        // aaPanel layout: the database is vmail:www 0660, proxymap could not open it
        assert_eq!(
            sender_login_maps_value("sqlite:/etc/postfix/sqlite_virtual_mailbox_maps.cf, sqlite:/etc/postfix/x.cf"),
            format!("sqlite:{SENDER_LOGIN_MAP}")
        );
        assert_eq!(sender_login_maps_value(""), format!("sqlite:{SENDER_LOGIN_MAP}"));
    }

    #[test]
    fn records() {
        assert_eq!(record_from_pub(PUB_PEM).unwrap(), "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEF");
        assert_eq!(record_from_pub(RSPAMADM).unwrap(), "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEF");
        assert!(record_from_pub("nothing").is_none());
    }

    #[test]
    fn dkim_policy_strict_and_idempotent() {
        let old = "# Managed in part by Neximus Cockpit (domain entries).\nenabled = true;\nallow_username_mismatch = true;\npath = \"/www/server/dkim/$domain/default.private\";\nselector = \"default\";\ndomain {\n    example.com {\n        selectors [ { path: \"/x\"; selector: \"default\"; } ]\n    }\n}\n";
        let new = dkim_policy(old);
        assert!(!new.contains("allow_username_mismatch = true"), "{new}");
        assert_eq!(new.matches("allow_username_mismatch = false;").count(), 1);
        assert!(new.contains("use_domain_custom = <<EOD\nreturn function(task)"));
        assert!(new.contains(LOCAL_SENDERS_MAP));
        // the block stays at the top level, before domain { }
        assert!(new.find("use_domain_custom").unwrap() < new.find("domain {").unwrap());
        assert!(new.contains("example.com {") && new.contains("selector = \"default\";"));
        assert_eq!(dkim_policy(&new), new, "idempotent");
        // the agent's own new file + a domain entry
        let fresh = upsert_domain(NEW_CONF, "a.example", "/k", "default");
        let p = dkim_policy(&fresh);
        assert!(p.contains("allow_username_mismatch = false;") && p.contains("a.example {"));
        assert_eq!(dkim_policy(&p), p);
    }

    #[test]
    fn local_login_senders() {
        let rows = vec![
            ("cp-shop".to_string(), vec!["Shop.example".into(), "bad domain".into()]),
            ("cp-ali".to_string(), vec!["b.example".into(), "a.example".into(), "a.example".into()]),
            ("root".to_string(), vec!["root.example".into()]),
            ("cp-none".to_string(), vec![]),
        ];
        let m = render_login_senders(&rows, "mail.example.com");
        assert_eq!(
            m.lines().skip(1).collect::<Vec<_>>(),
            vec!["cp-ali cp-ali, cp-ali@mail.example.com, @a.example, @b.example", "cp-shop cp-shop, cp-shop@mail.example.com, @shop.example"]
        );
        assert_eq!(render_login_senders_re("mail.example.com").lines().nth(1), Some("/^(cp-[a-z0-9_-]+)$/ $1, $1@mail.example.com"));
        assert!(login_sender_maps_value().starts_with("inline:{ { root = * }, { postfix = * } }, texthash:/etc/postfix/neximus_login_senders, regexp:"));
        assert!(login_sender_maps_value().ends_with(", static:*"));
        assert!(has_login_sender_maps("3.6.4") && has_login_sender_maps("3.11.8") && has_login_sender_maps("4.0"));
        assert!(!has_login_sender_maps("3.5.25") && !has_login_sender_maps("2.11.0"));
        // the rspamd function: only authenticated, or postfix's local tag with envelope = header domain
        let b = dkim_custom_block();
        assert!(b.contains("tagged('MTA-Name')") && b.contains("'neximus-local'") && b.contains("edom) ~= hdom"));
    }

    /// security review N1: rspamd's milter/normal workers leave TCP; postfix's milter lists follow.
    #[test]
    fn rspamd_workers_on_sockets() {
        assert_eq!(milters_value("inet:127.0.0.1:11332").as_deref(), Some("unix:neximus-rspamd/milter.sock"));
        assert_eq!(milters_value("inet:localhost:11332, unix:opendkim/opendkim.sock").as_deref(), Some("unix:neximus-rspamd/milter.sock, unix:opendkim/opendkim.sock"));
        assert_eq!(milters_value("unix:neximus-rspamd/milter.sock"), None);
        assert_eq!(milters_value(""), None);
        assert_eq!(milters_value("inet:127.0.0.1:8891"), None, "someone else's milter is left alone");
        let p = proxy_override("/var/spool/postfix");
        assert!(p.contains("bind_socket = \"/var/spool/postfix/neximus-rspamd/milter.sock mode=0660\";") && !p.contains("11332"));
        assert!(normal_override().contains("${DBDIR}/neximus-normal.sock mode=0600") && !normal_override().contains("11333"));
        // the installer writes the same files and settings
        let sh = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../../scripts/lib/mail-install.sh")).unwrap();
        assert!(sh.contains(MILTER_SPEC) && sh.contains("neximus-rspamd/milter.sock mode=0660") && sh.contains("neximus-normal.sock mode=0600"));
        assert!(!sh.contains("inet:127.0.0.1:11332"));
    }

    #[test]
    fn postfix_sender_settings() {
        assert_eq!(main_sender_restrictions("").as_deref(), Some("reject_authenticated_sender_login_mismatch"));
        assert_eq!(main_sender_restrictions("check_sender_access hash:/x").as_deref(), Some("reject_authenticated_sender_login_mismatch, check_sender_access hash:/x"));
        assert_eq!(main_sender_restrictions("reject_authenticated_sender_login_mismatch"), None);
        let m = sender_login_map("/www/vmail/postfixadmin.db");
        assert!(m.contains("dbpath = /www/vmail/postfixadmin.db\n"));
        assert!(m.contains("SELECT username FROM mailbox WHERE username='%s'") && m.contains("SELECT goto FROM alias WHERE address='%s'"));
        assert_eq!(dbpath_of("# x\ndbpath = /www/vmail/postfixadmin.db\nquery = x").as_deref(), Some("/www/vmail/postfixadmin.db"));
    }

    #[test]
    fn conf_editing() {
        // aaPanel-like file with two domains and other settings
        let conf = "allow_username_mismatch = true;\n# a { comment\ndomain {\n    example.org {\n        selectors [\n            {\n                path: \"/www/server/dkim/example.org/default.private\";\n                selector: \"default\"\n            }\n        ]\n    }\n    example.net {\n        selectors [ { path: \"/x\"; selector: \"default\" } ]\n    }\n}\nuse_esld = false;\n";
        // replace an existing entry
        let out = upsert_domain(conf, "example.net", "/www/server/dkim/example.net/default.private", "default");
        assert!(out.contains("path: \"/www/server/dkim/example.net/default.private\";"));
        assert!(!out.contains("\"/x\""));
        assert!(out.contains("example.org {"));
        assert!(out.contains("use_esld = false;"));
        assert_eq!(braces(&out).iter().filter(|b| b.1 == '{').count(), braces(&out).iter().filter(|b| b.1 == '}').count());
        // add a new one inside the domain block
        let out2 = upsert_domain(&out, "example.com", "/k/example.com/default.private", "default");
        let dblock = blocks_in(&out2, 0, out2.len()).into_iter().find(|b| b.0 == "domain").unwrap();
        let inner: Vec<String> = blocks_in(&out2, dblock.1 + 1, dblock.2).into_iter().map(|b| b.0).collect();
        assert_eq!(inner, vec!["example.org", "example.net", "example.com"]);
        // idempotent
        assert_eq!(upsert_domain(&out2, "example.com", "/k/example.com/default.private", "default"), out2);
        // no domain block at all
        let fresh = upsert_domain(NEW_CONF, "a.example.org", "/k", "default");
        assert!(fresh.starts_with(NEW_CONF));
        assert!(fresh.contains("domain {\n    a.example.org {"));
    }

    #[test]
    fn cert_text() {
        let t = "subject=CN = example.net\nissuer=CN = example.net\nnotAfter=Jan 30 14:49:34 2027 GMT\n";
        let (s, i, exp, names) = parse_cert_text(t);
        assert_eq!(s, i);
        assert!(exp.is_some());
        assert_eq!(names, vec!["example.net"]);
        let t2 = "subject=CN = mail.example.com\nissuer=C = US, O = Let's Encrypt, CN = R11\nnotAfter=Jan 30 14:49:34 2027 GMT\nX509v3 Subject Alternative Name: \n    DNS:mail.example.com, DNS:example.net\n";
        let (s, i, _, names) = parse_cert_text(t2);
        assert_ne!(s, i);
        assert_eq!(names, vec!["mail.example.com", "example.net"]);
    }
}
