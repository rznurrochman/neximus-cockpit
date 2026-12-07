//! Message HTML sanitizing. The SPA additionally renders the result in a sandboxed iframe with its own CSP.
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::Arc;

pub struct Sanitized {
    pub html: String,
    /// Number of remote images (`<img src="http…">`) found.
    pub remote_images: usize,
}

/// `cid` maps Content-ID (without <>) → URL of the inline attachment. When `allow_remote` is false remote image
/// sources are moved to `data-src` so nothing loads until the user allows it.
pub fn sanitize_html(input: &str, cid: &HashMap<String, String>, allow_remote: bool) -> Sanitized {
    let cid = Arc::new(cid.clone());
    let mut b = ammonia::Builder::default();
    b.add_tags(["center", "font", "style", "big", "small", "u", "s", "strike", "tt", "section", "article", "header", "footer", "main", "nav"]);
    b.rm_clean_content_tags(["style"]);
    b.add_generic_attributes([
        "style", "class", "id", "align", "valign", "width", "height", "bgcolor", "color", "border", "cellpadding", "cellspacing",
        "face", "size", "dir", "lang", "title", "role", "colspan", "rowspan", "nowrap",
    ]);
    b.add_tag_attributes("img", ["data-src"]);
    b.add_url_schemes(["cid"]);
    b.link_rel(Some("noopener noreferrer"));
    b.set_tag_attribute_value("a", "target", "_blank");
    b.strip_comments(true);
    let cid_map = cid.clone();
    b.attribute_filter(move |element, attribute, value| {
        if element == "img" && attribute == "src" {
            if let Some(id) = value.strip_prefix("cid:") {
                let id = id.trim_matches(|c| c == '<' || c == '>');
                return cid_map.get(id).map(|u| Cow::Owned(u.clone()));
            }
            let lower = value.trim_start().to_ascii_lowercase();
            if !(lower.starts_with("http://") || lower.starts_with("https://") || lower.starts_with("data:image/")) {
                return None;
            }
        }
        if attribute == "style" && value.to_ascii_lowercase().contains("expression(") {
            return None;
        }
        if element == "a" && attribute == "href" && value.starts_with("cid:") {
            return None;
        }
        Some(value.into())
    });
    let mut html = b.clean(input).to_string();
    let (rewritten, count) = rewrite_remote_images(&html, allow_remote);
    html = rewritten;
    Sanitized { html, remote_images: count }
}

/// Moves `src="http…"` of every `<img>` to `data-src` (when not allowed) and counts them.
fn rewrite_remote_images(html: &str, allow: bool) -> (String, usize) {
    let mut out = String::with_capacity(html.len());
    let mut count = 0;
    let mut rest = html;
    while let Some(i) = find_ci(rest, "<img") {
        out.push_str(&rest[..i]);
        let tag_end = tag_end(&rest[i..]).map(|e| i + e).unwrap_or(rest.len());
        let tag = &rest[i..tag_end];
        let (new_tag, remote) = rewrite_img_tag(tag, allow);
        if remote {
            count += 1;
        }
        out.push_str(&new_tag);
        rest = &rest[tag_end..];
    }
    out.push_str(rest);
    (out, count)
}

fn find_ci(hay: &str, needle: &str) -> Option<usize> {
    hay.to_ascii_lowercase().find(needle)
}

/// Index just past the closing `>` of the tag starting at 0, respecting quoted attribute values.
fn tag_end(s: &str) -> Option<usize> {
    let mut quote: Option<u8> = None;
    for (i, c) in s.bytes().enumerate() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), _) => {}
            (None, b'"') | (None, b'\'') => quote = Some(c),
            (None, b'>') => return Some(i + 1),
            _ => {}
        }
    }
    None
}

fn rewrite_img_tag(tag: &str, allow: bool) -> (String, bool) {
    // ammonia serializes attributes as name="value" with escaped quotes.
    let lower = tag.to_ascii_lowercase();
    let Some(pos) = lower.find(" src=\"") else { return (tag.to_string(), false) };
    let vstart = pos + 6;
    let Some(vlen) = tag[vstart..].find('"') else { return (tag.to_string(), false) };
    let value = &tag[vstart..vstart + vlen];
    let v = value.to_ascii_lowercase();
    let remote = v.starts_with("http://") || v.starts_with("https://");
    if !remote || allow {
        return (tag.to_string(), remote);
    }
    let mut out = String::with_capacity(tag.len() + 5);
    out.push_str(&tag[..pos]);
    out.push_str(" data-src=\"");
    out.push_str(value);
    out.push('"');
    out.push_str(&tag[vstart + vlen + 1..]);
    (out, true)
}

pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// HTML → plain text for the text/plain alternative of sent mail.
pub fn html_to_text(html: &str) -> String {
    mail_parser::html_to_text(html)
}

/// Sanitizing for HTML the user writes (signatures, compose): same rules, remote images allowed.
pub fn sanitize_user_html(input: &str) -> String {
    sanitize_html(input, &HashMap::new(), true).html
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_active_content() {
        let dirty = r#"<html><head><script>alert(1)</script><style>p{color:red}</style></head>
            <body onload="x()"><p onclick="steal()" style="color:blue">Hi <a href="javascript:alert(1)">x</a>
            <a href="https://example.com">ok</a><form action="https://evil"><input name=p></form>
            <iframe src="https://evil"></iframe><meta http-equiv="refresh" content="0;url=https://evil"></p></body></html>"#;
        let s = sanitize_html(dirty, &HashMap::new(), false);
        let h = s.html.to_lowercase();
        assert!(!h.contains("<script"), "{h}");
        assert!(!h.contains("onclick") && !h.contains("onload"), "{h}");
        assert!(!h.contains("javascript:"), "{h}");
        assert!(!h.contains("<form") && !h.contains("<input") && !h.contains("<iframe") && !h.contains("<meta"), "{h}");
        assert!(h.contains("<style>p{color:red}</style>"), "style blocks kept: {h}");
        assert!(h.contains("target=\"_blank\"") && h.contains("noopener"), "{h}");
        assert!(h.contains("style=\"color:blue\""), "{h}");
    }

    #[test]
    fn remote_images_blocked_and_cid_mapped() {
        let mut cid = HashMap::new();
        cid.insert("logo@x".to_string(), "/api/messages/5/attachments/3?folder=INBOX&inline=1".to_string());
        let html = r#"<img alt="a>b" src="https://tracker.example/p.gif"><img src="cid:logo@x"><img src='http://x/y.png' width=1><img src="javascript:alert(1)">"#;
        let s = sanitize_html(html, &cid, false);
        assert_eq!(s.remote_images, 2, "{}", s.html);
        assert!(!s.html.contains(" src=\"https://tracker"), "{}", s.html);
        assert!(s.html.contains("data-src=\"https://tracker.example/p.gif\""), "{}", s.html);
        assert!(s.html.contains("src=\"/api/messages/5/attachments/3?folder=INBOX&amp;inline=1\""), "{}", s.html);
        assert!(!s.html.contains("javascript"), "{}", s.html);
        let allowed = sanitize_html(html, &cid, true);
        assert_eq!(allowed.remote_images, 2);
        assert!(allowed.html.contains(" src=\"https://tracker.example/p.gif\""), "{}", allowed.html);
    }
}
