//! Small vCard (3.0/4.0) reader and writer for contact import/export.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Card {
    pub name: String,
    pub emails: Vec<String>,
    pub phones: Vec<String>,
    pub org: Option<String>,
    pub note: Option<String>,
}

fn unescape(v: &str) -> String {
    let mut out = String::new();
    let mut it = v.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.next() {
                Some('n') | Some('N') => out.push('\n'),
                Some(x) => out.push(x),
                None => {}
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn escape(v: &str) -> String {
    v.replace('\\', "\\\\").replace(',', "\\,").replace(';', "\\;").replace('\r', "").replace('\n', "\\n")
}

pub fn parse(text: &str) -> Vec<Card> {
    // Unfold continuation lines.
    let mut lines: Vec<String> = Vec::new();
    for raw in text.split('\n') {
        let raw = raw.trim_end_matches('\r');
        if (raw.starts_with(' ') || raw.starts_with('\t')) && !lines.is_empty() {
            lines.last_mut().unwrap().push_str(&raw[1..]);
        } else {
            lines.push(raw.to_string());
        }
    }
    let mut cards = Vec::new();
    let mut cur: Option<(Card, Option<String>)> = None;
    for line in lines {
        let Some((head, value)) = line.split_once(':') else { continue };
        let prop = head.split(';').next().unwrap_or_default();
        let prop = prop.rsplit('.').next().unwrap_or(prop).to_ascii_uppercase();
        match prop.as_str() {
            "BEGIN" if value.trim().eq_ignore_ascii_case("VCARD") => cur = Some((Card::default(), None)),
            "END" if value.trim().eq_ignore_ascii_case("VCARD") => {
                if let Some((mut c, n)) = cur.take() {
                    if c.name.trim().is_empty() {
                        c.name = n.or_else(|| c.emails.first().cloned()).unwrap_or_default();
                    }
                    if !c.name.is_empty() || !c.emails.is_empty() {
                        cards.push(c);
                    }
                }
            }
            _ => {
                let Some((c, n)) = cur.as_mut() else { continue };
                let v = unescape(value.trim());
                match prop.as_str() {
                    "FN" => c.name = v,
                    "N" => {
                        let parts: Vec<&str> = value.split(';').collect();
                        let given = parts.get(1).map(|s| unescape(s)).unwrap_or_default();
                        let family = parts.first().map(|s| unescape(s)).unwrap_or_default();
                        let full = format!("{given} {family}").trim().to_string();
                        if !full.is_empty() {
                            *n = Some(full);
                        }
                    }
                    "EMAIL" => {
                        let e = v.trim_start_matches("mailto:").trim().to_string();
                        if !e.is_empty() && !c.emails.contains(&e) {
                            c.emails.push(e);
                        }
                    }
                    "TEL" => {
                        let t = v.trim_start_matches("tel:").trim().to_string();
                        if !t.is_empty() {
                            c.phones.push(t);
                        }
                    }
                    "ORG" => c.org = Some(v.split(';').next().unwrap_or_default().trim().to_string()).filter(|s| !s.is_empty()),
                    "NOTE" => c.note = Some(v).filter(|s| !s.is_empty()),
                    _ => {}
                }
            }
        }
    }
    cards
}

pub fn write(cards: &[Card]) -> String {
    let mut out = String::new();
    for c in cards {
        out.push_str("BEGIN:VCARD\r\nVERSION:3.0\r\n");
        out.push_str(&format!("FN:{}\r\n", escape(&c.name)));
        out.push_str(&format!("N:;{};;;\r\n", escape(&c.name)));
        for e in &c.emails {
            out.push_str(&format!("EMAIL;TYPE=INTERNET:{}\r\n", escape(e)));
        }
        for p in &c.phones {
            out.push_str(&format!("TEL:{}\r\n", escape(p)));
        }
        if let Some(o) = &c.org {
            out.push_str(&format!("ORG:{}\r\n", escape(o)));
        }
        if let Some(n) = &c.note {
            out.push_str(&format!("NOTE:{}\r\n", escape(n)));
        }
        out.push_str("END:VCARD\r\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let text = "BEGIN:VCARD\r\nVERSION:3.0\r\nN:Example;Ann;;;\r\nitem1.EMAIL;type=INTERNET:ann@example.com\r\nEMAIL:ann2@example.com\r\nTEL;TYPE=CELL:+62 812\r\nORG:PT Contoh;IT\r\nNOTE:line1\\nline2\\, ok\r\n very long\r\nEND:VCARD\r\nBEGIN:VCARD\r\nFN:Bob\r\nEND:VCARD\r\n";
        let cards = parse(text);
        assert_eq!(cards.len(), 2);
        assert_eq!(cards[0].name, "Ann Example");
        assert_eq!(cards[0].emails, vec!["ann@example.com", "ann2@example.com"]);
        assert_eq!(cards[0].phones, vec!["+62 812"]);
        assert_eq!(cards[0].org.as_deref(), Some("PT Contoh"));
        assert_eq!(cards[0].note.as_deref(), Some("line1\nline2, okvery long"));
        let again = parse(&write(&cards));
        assert_eq!(again, cards);
    }
}
