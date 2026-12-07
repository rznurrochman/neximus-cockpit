//! Building outgoing messages (mail-builder).
use crate::mailview::Addr;
use crate::sanitize;
use mail_builder::headers::address::Address;
use mail_builder::headers::content_type::ContentType;
use mail_builder::headers::message_id::MessageId;
use mail_builder::headers::raw::Raw;
use mail_builder::MessageBuilder;
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
pub struct MsgRef {
    pub folder: String,
    pub uid: u32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PartRef {
    pub folder: String,
    pub uid: u32,
    pub part: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Compose {
    #[serde(default)]
    pub identity_id: Option<i64>,
    #[serde(default)]
    pub to: Vec<Addr>,
    #[serde(default)]
    pub cc: Vec<Addr>,
    #[serde(default)]
    pub bcc: Vec<Addr>,
    #[serde(default)]
    pub subject: String,
    #[serde(default)]
    pub html: String,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub attachments: Vec<String>,
    #[serde(default)]
    pub forward_attachments: Vec<PartRef>,
    #[serde(default)]
    pub in_reply_to: Option<MsgRef>,
    #[serde(default)]
    pub forward_of: Option<MsgRef>,
    #[serde(default)]
    pub draft_uid: Option<u32>,
    #[serde(default)]
    pub priority: Option<String>,
    #[serde(default)]
    pub read_receipt: Option<bool>,
}

pub struct Part {
    pub mime: String,
    pub filename: String,
    pub data: Vec<u8>,
}

pub struct Built {
    /// Without Bcc (transmitted).
    pub send: Vec<u8>,
    /// With Bcc (Sent / Drafts copy).
    pub copy: Vec<u8>,
    pub recipients: Vec<String>,
}

pub fn valid_email(s: &str) -> bool {
    let s = s.trim();
    let Some((local, domain)) = s.rsplit_once('@') else { return false };
    !local.is_empty()
        && local.len() <= 64
        && domain.len() <= 253
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && s.chars().all(|c| !c.is_control() && !c.is_whitespace() && !matches!(c, '<' | '>' | '(' | ')' | ',' | ';' | '"' | '\\'))
        && domain.chars().all(|c| c.is_alphanumeric() || c == '-' || c == '.')
}

fn clean_name(n: &Option<String>) -> Option<String> {
    n.as_ref().map(|n| n.replace(['\r', '\n'], " ").trim().to_string()).filter(|n| !n.is_empty())
}

fn addr_list(list: &[Addr]) -> Address<'static> {
    Address::new_list(list.iter().map(|a| Address::new_address(clean_name(&a.name), a.email.trim().to_string())).collect())
}

pub fn domain_of(email: &str) -> &str {
    email.rsplit_once('@').map(|(_, d)| d).unwrap_or("localhost")
}

/// `draft` relaxes the recipient requirement.
pub fn build(
    from: &Addr,
    reply_to: Option<&str>,
    c: &Compose,
    parent: Option<&(String, Vec<String>)>,
    parts: &[Part],
    draft: bool,
) -> Result<Built, String> {
    for a in c.to.iter().chain(&c.cc).chain(&c.bcc) {
        if !valid_email(&a.email) {
            return Err(format!("Invalid address: {}", a.email));
        }
    }
    let recipients: Vec<String> = c.to.iter().chain(&c.cc).chain(&c.bcc).map(|a| a.email.trim().to_string()).collect();
    if !draft && recipients.is_empty() {
        return Err("Add at least one recipient.".into());
    }
    if recipients.len() > 500 {
        return Err("Too many recipients (max 500).".into());
    }
    let subject = c.subject.replace(['\r', '\n'], " ");
    let html = if c.html.trim().is_empty() { None } else { Some(sanitize::sanitize_user_html(&c.html)) };
    let text = match (&c.text, &html) {
        (Some(t), _) if !t.trim().is_empty() => t.clone(),
        (_, Some(h)) => sanitize::html_to_text(h),
        _ => String::new(),
    };
    let message_id = format!("{}@{}", crate::crypto::token(18).replace(['-', '_'], "x"), domain_of(&from.email));
    let make = |with_bcc: bool| -> Vec<u8> {
        let mut b = MessageBuilder::new()
            .from(Address::new_address(clean_name(&from.name), from.email.clone()))
            .subject(subject.clone())
            .message_id(message_id.clone())
            .header("User-Agent", Raw::new("Cockpit Webmail"));
        if !c.to.is_empty() {
            b = b.to(addr_list(&c.to));
        }
        if !c.cc.is_empty() {
            b = b.cc(addr_list(&c.cc));
        }
        if with_bcc && !c.bcc.is_empty() {
            b = b.bcc(addr_list(&c.bcc));
        }
        if let Some(r) = reply_to.filter(|r| valid_email(r)) {
            b = b.reply_to(Address::new_address(None::<String>, r.to_string()));
        }
        if let Some((id, refs)) = parent {
            b = b.in_reply_to(MessageId::new(id.clone()));
            let mut all: Vec<String> = refs.clone();
            all.push(id.clone());
            b = b.references(MessageId::new_list(all.into_iter()));
        }
        match c.priority.as_deref() {
            Some("high") => b = b.header("X-Priority", Raw::new("1 (Highest)")).header("Importance", Raw::new("high")),
            Some("low") => b = b.header("X-Priority", Raw::new("5 (Lowest)")).header("Importance", Raw::new("low")),
            _ => {}
        }
        if c.read_receipt == Some(true) {
            b = b.header("Disposition-Notification-To", Address::new_address(clean_name(&from.name), from.email.clone()));
        }
        b = b.text_body(text.clone());
        if let Some(h) = &html {
            b = b.html_body(h.clone());
        }
        for p in parts {
            b = b.attachment(ContentType::new(p.mime.clone()), p.filename.clone(), p.data.as_slice());
        }
        let mut out = Vec::new();
        b.serialize(&mut out);
        out
    };
    Ok(Built { send: make(false), copy: make(true), recipients })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compose() -> Compose {
        serde_json::from_value(serde_json::json!({
            "to": [{"name": "Bob", "email": "bob@example.org"}],
            "bcc": [{"email": "hidden@example.org"}],
            "subject": "Halo\r\nBcc: injected@evil.test",
            "html": "<p>Hi <script>x()</script><b>there</b></p>",
            "priority": "high"
        }))
        .unwrap()
    }

    #[test]
    fn builds_send_and_copy() {
        let from = Addr { name: Some("Halo Team".into()), email: "halo@example.com".into() };
        let parent = ("orig@example.org".to_string(), vec!["root@example.org".to_string()]);
        let parts = vec![Part { mime: "application/pdf".into(), filename: "a.pdf".into(), data: b"%PDF-1.4".to_vec() }];
        let b = build(&from, Some("reply@example.com"), &compose(), Some(&parent), &parts, false).unwrap();
        let send = String::from_utf8_lossy(&b.send);
        let copy = String::from_utf8_lossy(&b.copy);
        assert!(!send.contains("hidden@example.org"), "{send}");
        assert!(copy.contains("hidden@example.org"));
        assert!(!send.to_lowercase().contains("\r\nbcc: injected"), "{send}");
        assert!(!send.contains("<script"), "{send}");
        assert!(send.contains("In-Reply-To: <orig@example.org>"), "{send}");
        assert!(send.contains("<root@example.org>") && send.contains("References:"), "{send}");
        assert!(send.contains("X-Priority: 1"), "{send}");
        assert!(send.contains("a.pdf"));
        assert!(send.contains("@example.com>"), "message-id domain: {send}");
        assert_eq!(b.recipients, vec!["bob@example.org", "hidden@example.org"]);
    }

    #[test]
    fn recipients_validated() {
        let from = Addr { name: None, email: "halo@example.com".into() };
        let mut c = compose();
        c.to = vec![Addr { name: None, email: "bad address".into() }];
        assert!(build(&from, None, &c, None, &[], false).is_err());
        c.to.clear();
        c.bcc.clear();
        assert!(build(&from, None, &c, None, &[], false).is_err());
        assert!(build(&from, None, &c, None, &[], true).is_ok(), "drafts may have no recipients");
        assert!(valid_email("a.b+c@sub.example.co.id"));
        assert!(!valid_email("a@b"));
        assert!(!valid_email("a@b.c\r\nX: y"));
    }
}
