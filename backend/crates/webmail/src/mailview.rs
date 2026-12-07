//! Turning IMAP data into the API's message shapes.
use crate::imap::ops::FetchRow;
use crate::imap::parse::V;
use crate::sanitize;
use mail_parser::{AddressList, MessageParser};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub const SUMMARY_ITEMS: &str = "(UID FLAGS RFC822.SIZE INTERNALDATE BODYSTRUCTURE BODY.PEEK[HEADER.FIELDS (FROM TO CC SUBJECT DATE MESSAGE-ID IN-REPLY-TO REFERENCES CONTENT-TYPE)] BODY.PEEK[TEXT]<0.4096>)";
pub const FULL_ITEMS: &str = "(UID FLAGS RFC822.SIZE INTERNALDATE BODY.PEEK[])";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Addr {
    #[serde(default)]
    pub name: Option<String>,
    pub email: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct MessageSummary {
    pub uid: u32,
    pub folder: String,
    pub from: Option<Addr>,
    pub to: Vec<Addr>,
    pub subject: String,
    pub preview: String,
    pub date: i64,
    pub size: u64,
    pub seen: bool,
    pub flagged: bool,
    pub answered: bool,
    pub forwarded: bool,
    pub has_attachments: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thread_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thread_uids: Option<Vec<u32>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Attachment {
    pub part: String,
    pub filename: String,
    pub mime: String,
    pub size: usize,
    pub inline: bool,
    pub cid: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct AuthResults {
    pub spf: Option<String>,
    pub dkim: Option<String>,
    pub dmarc: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MessageView {
    #[serde(flatten)]
    pub summary: MessageSummary,
    pub message_id: Option<String>,
    pub in_reply_to: Option<String>,
    pub references: Vec<String>,
    pub cc: Vec<Addr>,
    pub bcc: Vec<Addr>,
    pub reply_to: Vec<Addr>,
    pub html: Option<String>,
    pub text: Option<String>,
    pub attachments: Vec<Attachment>,
    pub remote_images: usize,
    pub images_allowed: bool,
    pub list_unsubscribe: Option<String>,
    pub auth: AuthResults,
    pub spam_score: Option<f64>,
    pub read_receipt_to: Option<String>,
    pub thread: Vec<MessageSummary>,
}

pub struct Flags {
    pub seen: bool,
    pub flagged: bool,
    pub answered: bool,
    pub forwarded: bool,
}

pub fn flags_of(list: &[String]) -> Flags {
    let has = |f: &str| list.iter().any(|x| x.eq_ignore_ascii_case(f));
    Flags { seen: has("\\Seen"), flagged: has("\\Flagged"), answered: has("\\Answered"), forwarded: has("$Forwarded") }
}

pub fn addrs(list: Option<AddressList<'_>>) -> Vec<Addr> {
    let Some(list) = list else { return Vec::new() };
    list.mailboxes()
        .filter_map(|m| {
            let email = m.address()?.trim().to_string();
            if email.is_empty() {
                return None;
            }
            Some(Addr { name: m.name().map(|n| n.trim().to_string()).filter(|n| !n.is_empty()), email })
        })
        .collect()
}

/// `"17-Jul-1996 02:44:25 -0700"` → unix time.
pub fn internaldate(v: Option<&V>) -> i64 {
    v.and_then(|v| v.text())
        .and_then(|t| chrono::DateTime::parse_from_str(t.trim(), "%d-%b-%Y %H:%M:%S %z").ok())
        .map(|d| d.timestamp())
        .unwrap_or(0)
}

/// Whether a BODYSTRUCTURE shows real attachments.
pub fn bodystructure_has_attachments(v: &V) -> bool {
    fn walk(v: &V, named: &mut bool) -> bool {
        match v {
            V::List(l) => {
                // ("attachment" (...)) disposition, or a parameter list containing name/filename
                let mut it = l.iter().peekable();
                while let Some(x) = it.next() {
                    if let Some(t) = x.text() {
                        let t = t.to_ascii_lowercase();
                        if t == "attachment" && matches!(it.peek(), Some(V::List(_)) | Some(V::Nil)) {
                            return true;
                        }
                        if t == "name" || t == "filename" {
                            *named = true;
                        }
                    }
                    if walk(x, named) {
                        return true;
                    }
                }
                false
            }
            _ => false,
        }
    }
    let mut named = false;
    if walk(v, &mut named) {
        return true;
    }
    named && is_mixed(v)
}

fn is_mixed(v: &V) -> bool {
    // multipart: (part)(part) "mixed" ...
    v.list().map(|l| l.iter().any(|x| x.text().map(|t| t.eq_ignore_ascii_case("mixed")).unwrap_or(false))).unwrap_or(false)
}

fn collapse(s: &str, max: usize) -> String {
    let mut out = String::new();
    let mut space = false;
    for c in s.chars() {
        if c.is_whitespace() {
            space = !out.is_empty();
            continue;
        }
        if space {
            out.push(' ');
            space = false;
        }
        out.push(c);
        if out.chars().count() >= max {
            out.push('…');
            break;
        }
    }
    out
}

pub fn summary(row: &FetchRow, folder: &str) -> Option<MessageSummary> {
    let uid = row.uid()?;
    let mut raw = row.starting("BODY[HEADER").and_then(|v| v.bytes()).map(|b| b.to_vec()).unwrap_or_default();
    if let Some(text) = row.starting("BODY[TEXT]").and_then(|v| v.bytes()) {
        if !raw.ends_with(b"\r\n\r\n") && !raw.ends_with(b"\n\n") {
            raw.extend_from_slice(b"\r\n");
        }
        raw.extend_from_slice(text);
    }
    let flags = flags_of(&row.flags());
    let parsed = MessageParser::new().parse(&raw);
    let (from, to, subject, date, preview) = match &parsed {
        Some(m) => (
            addrs(m.from()).into_iter().next(),
            addrs(m.to()),
            m.subject().unwrap_or_default().trim().to_string(),
            m.date().map(|d| d.to_timestamp()),
            m.body_preview(400).map(|p| collapse(&p, 160)).unwrap_or_default(),
        ),
        None => (None, Vec::new(), String::new(), None, String::new()),
    };
    Some(MessageSummary {
        uid,
        folder: folder.to_string(),
        from,
        to,
        subject,
        preview,
        date: date.unwrap_or_else(|| internaldate(row.get("INTERNALDATE"))),
        size: row.get("RFC822.SIZE").and_then(|v| v.num()).unwrap_or(0),
        seen: flags.seen,
        flagged: flags.flagged,
        answered: flags.answered,
        forwarded: flags.forwarded,
        has_attachments: row.get("BODYSTRUCTURE").map(bodystructure_has_attachments).unwrap_or(false),
        thread_count: None,
        thread_uids: None,
    })
}

/// Percent-encoding for query values.
pub fn urlenc(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn header_text(m: &mail_parser::Message<'_>, name: &str) -> Option<String> {
    let h = m.headers().get(name)?;
    let raw = String::from_utf8_lossy(h.raw_value()).replace(['\r', '\n'], " ");
    let t = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    (!t.is_empty()).then_some(t)
}

pub fn parse_auth_results(value: &str) -> AuthResults {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| regex::Regex::new(r"(?i)\b(spf|dkim|dmarc)=([a-z]+)").unwrap());
    let mut out = AuthResults::default();
    for c in re.captures_iter(value) {
        let v = Some(c[2].to_ascii_lowercase());
        match c[1].to_ascii_lowercase().as_str() {
            "spf" if out.spf.is_none() => out.spf = v,
            "dkim" if out.dkim.is_none() => out.dkim = v,
            "dmarc" if out.dmarc.is_none() => out.dmarc = v,
            _ => {}
        }
    }
    out
}

/// rspamd `X-Spamd-Result: default: False [3.40 / 15.00]; …`, `X-Rspamd-Score: 3.4` or `X-Spam-Score: 3.4`.
pub fn parse_spam_score(spamd: Option<&str>, score: Option<&str>) -> Option<f64> {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| regex::Regex::new(r"\[\s*(-?\d+(?:\.\d+)?)\s*/").unwrap());
    if let Some(v) = spamd.and_then(|s| re.captures(s)).and_then(|c| c[1].parse().ok()) {
        return Some(v);
    }
    score.and_then(|s| s.split_whitespace().next()?.parse().ok())
}

/// Sender address of a raw message (for the remote image decision).
pub fn sender_of(raw: &[u8]) -> Option<String> {
    let m = MessageParser::new().parse_headers(raw)?;
    addrs(m.from()).into_iter().next().map(|a| a.email.to_lowercase())
}

pub struct FullMeta<'a> {
    pub uid: u32,
    pub folder: &'a str,
    pub flags: Vec<String>,
    pub size: u64,
    pub internaldate: i64,
}

pub fn full(raw: &[u8], meta: FullMeta<'_>, allow_images: bool) -> Option<MessageView> {
    let m = MessageParser::new().parse(raw)?;
    let flags = flags_of(&meta.flags);
    let attach_url = |part: u32| format!("/api/messages/{}/attachments/{}?folder={}&inline=1", meta.uid, part, urlenc(meta.folder));
    let mut attachments = Vec::new();
    let mut cid_map = HashMap::new();
    for p in m.attachments() {
        if p.is_multipart() {
            continue;
        }
        let id = p.id();
        let mime = p
            .content_type()
            .map(|c| format!("{}/{}", c.ctype(), c.subtype().unwrap_or("octet-stream")).to_ascii_lowercase())
            .unwrap_or_else(|| "application/octet-stream".into());
        let cid = p.content_id().map(|c| c.trim_matches(|x| x == '<' || x == '>').to_string()).filter(|c| !c.is_empty());
        if let Some(c) = &cid {
            cid_map.insert(c.clone(), attach_url(id));
        }
        let filename = p
            .attachment_name()
            .map(|n| n.to_string())
            .or_else(|| p.nested().and_then(|n| n.subject().map(|s| format!("{s}.eml"))))
            .unwrap_or_else(|| format!("attachment-{id}{}", ext_for(&mime)));
        attachments.push(Attachment { part: id.to_string(), filename, mime, size: p.decoded_len(), inline: p.is_inline() && cid.is_some(), cid });
    }
    let html_part = m.html_body().find(|p| p.is_content_type("text", "html"));
    let text_part = m.text_body().find(|p| p.is_content_type("text", "plain"));
    let text = text_part.and_then(|p| p.text()).map(|t| t.into_owned()).or_else(|| if html_part.is_none() { m.body_text(0).map(|t| t.into_owned()) } else { None });
    let (html, remote) = match html_part.and_then(|p| p.html_utf8()) {
        Some(h) => {
            let s = sanitize::sanitize_html(&h, &cid_map, allow_images);
            (Some(s.html), s.remote_images)
        }
        None => (None, 0),
    };
    let summary = MessageSummary {
        uid: meta.uid,
        folder: meta.folder.to_string(),
        from: addrs(m.from()).into_iter().next(),
        to: addrs(m.to()),
        subject: m.subject().unwrap_or_default().trim().to_string(),
        preview: m.body_preview(400).map(|p| collapse(&p, 160)).unwrap_or_default(),
        date: m.date().map(|d| d.to_timestamp()).unwrap_or(meta.internaldate),
        size: meta.size,
        seen: flags.seen,
        flagged: flags.flagged,
        answered: flags.answered,
        forwarded: flags.forwarded,
        has_attachments: attachments.iter().any(|a| !a.inline),
        thread_count: None,
        thread_uids: None,
    };
    Some(MessageView {
        summary,
        message_id: m.message_id().map(|s| s.to_string()),
        in_reply_to: m.in_reply_to().and_then(|l| l.first().map(|s| s.to_string())),
        references: m.references().map(|l| l.iter().map(|s| s.to_string()).collect()).unwrap_or_default(),
        cc: addrs(m.cc()),
        bcc: addrs(m.bcc()),
        reply_to: addrs(m.reply_to()),
        html,
        text,
        attachments,
        remote_images: remote,
        images_allowed: allow_images,
        list_unsubscribe: header_text(&m, "List-Unsubscribe"),
        auth: header_text(&m, "Authentication-Results").map(|v| parse_auth_results(&v)).unwrap_or_default(),
        spam_score: parse_spam_score(header_text(&m, "X-Spamd-Result").as_deref(), header_text(&m, "X-Rspamd-Score").or_else(|| header_text(&m, "X-Spam-Score")).as_deref()),
        read_receipt_to: header_text(&m, "Disposition-Notification-To"),
        thread: Vec::new(),
    })
}

fn ext_for(mime: &str) -> &'static str {
    match mime {
        "image/png" => ".png",
        "image/jpeg" => ".jpg",
        "image/gif" => ".gif",
        "application/pdf" => ".pdf",
        "message/rfc822" => ".eml",
        "text/calendar" => ".ics",
        _ => "",
    }
}

/// One attachment's bytes: (filename, mime, data).
pub fn attachment(raw: &[u8], part: u32) -> Option<(String, String, Vec<u8>)> {
    let m = MessageParser::new().parse(raw)?;
    let p = m.part(part)?;
    if p.is_multipart() {
        return None;
    }
    let mime = p
        .content_type()
        .map(|c| format!("{}/{}", c.ctype(), c.subtype().unwrap_or("octet-stream")).to_ascii_lowercase())
        .unwrap_or_else(|| "application/octet-stream".into());
    let name = p.attachment_name().map(|n| n.to_string()).unwrap_or_else(|| format!("attachment-{part}{}", ext_for(&mime)));
    let data = if p.is_message() { p.raw_body().to_vec() } else { p.decoded().into_owned() };
    Some((name, mime, data))
}

/// Message-ID and References of a message (for replies).
pub fn reply_ids(raw: &[u8]) -> Option<(String, Vec<String>)> {
    let m = MessageParser::new().parse_headers(raw)?;
    let id = m.message_id()?.to_string();
    let mut refs: Vec<String> = m.references().map(|l| l.iter().map(|s| s.to_string()).collect()).unwrap_or_default();
    if refs.is_empty() {
        if let Some(irt) = m.in_reply_to().and_then(|l| l.first().map(|s| s.to_string())) {
            refs.push(irt);
        }
    }
    Some((id, refs))
}

/// Safe filename for Content-Disposition.
pub fn safe_filename(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| if c.is_control() || matches!(c, '/' | '\\' | '"' | ':' | '*' | '?' | '<' | '>' | '|') { '_' } else { c })
        .collect();
    let cleaned = cleaned.trim().trim_start_matches('.').to_string();
    if cleaned.is_empty() { "attachment".into() } else { cleaned.chars().take(180).collect() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::imap::parse::tokenize;

    const SAMPLE: &[u8] = b"From: \"Ann Example\" <ann@example.com>\r\nTo: bob@example.org, Carol <carol@example.org>\r\nSubject: =?UTF-8?B?SGFsbyDwn5iA?=\r\nDate: Tue, 1 Dec 2026 10:00:00 +0700\r\nMessage-ID: <m1@example.com>\r\nAuthentication-Results: mx; spf=pass smtp.mailfrom=example.com; dkim=fail; dmarc=pass\r\nX-Spamd-Result: default: False [3.40 / 15.00];\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b1\r\n\r\n--b1\r\nContent-Type: multipart/related; boundary=b2\r\n\r\n--b2\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>Hi <img src=\"cid:logo@x\"><img src=\"https://t.example/p.gif\"></p><script>x()</script>\r\n--b2\r\nContent-Type: image/png\r\nContent-ID: <logo@x>\r\nContent-Disposition: inline\r\nContent-Transfer-Encoding: base64\r\n\r\niVBORw0KGgo=\r\n--b2--\r\n--b1\r\nContent-Type: application/pdf; name=\"report.pdf\"\r\nContent-Disposition: attachment; filename=\"report.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERi0xLjQK\r\n--b1--\r\n";

    #[test]
    fn full_message() {
        let v = full(SAMPLE, FullMeta { uid: 7, folder: "INBOX", flags: vec!["\\Seen".into()], size: 900, internaldate: 0 }, false).unwrap();
        assert_eq!(v.summary.subject, "Halo 😀");
        assert_eq!(v.summary.from.as_ref().unwrap().email, "ann@example.com");
        assert_eq!(v.summary.from.as_ref().unwrap().name.as_deref(), Some("Ann Example"));
        assert_eq!(v.summary.to.len(), 2);
        assert!(v.summary.seen && !v.summary.flagged);
        assert!(v.summary.has_attachments);
        assert_eq!(v.message_id.as_deref(), Some("m1@example.com"));
        let html = v.html.unwrap();
        assert!(!html.contains("script"));
        assert!(html.contains("/api/messages/7/attachments/"), "{html}");
        assert!(html.contains("data-src=\"https://t.example/p.gif\""), "{html}");
        assert_eq!(v.remote_images, 1);
        assert_eq!(v.auth.spf.as_deref(), Some("pass"));
        assert_eq!(v.auth.dkim.as_deref(), Some("fail"));
        assert_eq!(v.spam_score, Some(3.4));
        let pdf = v.attachments.iter().find(|a| a.filename == "report.pdf").unwrap();
        assert_eq!(pdf.mime, "application/pdf");
        assert!(!pdf.inline);
        let (name, mime, data) = attachment(SAMPLE, pdf.part.parse().unwrap()).unwrap();
        assert_eq!((name.as_str(), mime.as_str(), &data[..4]), ("report.pdf", "application/pdf", &b"%PDF"[..]));
        assert_eq!(sender_of(SAMPLE).as_deref(), Some("ann@example.com"));
        assert_eq!(reply_ids(SAMPLE).unwrap().0, "m1@example.com");
    }

    #[test]
    fn summary_from_fetch() {
        let raw = b"* 3 FETCH (UID 42 FLAGS (\\Flagged) RFC822.SIZE 1234 INTERNALDATE \"01-Dec-2026 10:00:00 +0700\" BODYSTRUCTURE ((\"text\" \"plain\" (\"charset\" \"utf-8\") NIL NIL \"7bit\" 10 1 NIL NIL NIL NIL)(\"application\" \"pdf\" (\"name\" \"a.pdf\") NIL NIL \"base64\" 100 NIL (\"attachment\" (\"filename\" \"a.pdf\")) NIL NIL) \"mixed\" (\"boundary\" \"x\") NIL NIL NIL) BODY[HEADER.FIELDS (FROM SUBJECT)] {44}\r\nFrom: Ann <ann@x.org>\r\nSubject: Laporan\r\n\r\n BODY[TEXT]<0> {12}\r\nIsi   pesan\n)\r\n";
        let t = tokenize(raw).unwrap();
        let l = t[3].list().unwrap();
        let mut items = HashMap::new();
        let mut it = l.iter();
        while let (Some(k), Some(v)) = (it.next(), it.next()) {
            items.insert(k.text().unwrap().to_ascii_uppercase(), v.clone());
        }
        let s = summary(&FetchRow { items }, "INBOX").unwrap();
        assert_eq!(s.uid, 42);
        assert_eq!(s.subject, "Laporan");
        assert!(s.flagged && !s.seen);
        assert!(s.has_attachments);
        assert_eq!(s.size, 1234);
        assert!(s.date > 0);
        assert_eq!(s.preview, "Isi pesan");
    }

    #[test]
    fn misc() {
        assert_eq!(safe_filename("../a\"b.pdf"), "_a_b.pdf");
        assert_eq!(urlenc("Sent Items/é"), "Sent%20Items%2F%C3%A9");
        assert_eq!(parse_spam_score(None, Some("-1.5")), Some(-1.5));
    }
}
