//! Higher level IMAP operations used by the API.
use super::parse::V;
use super::{a, s, Arg, Imap};
use crate::utf7;
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Special {
    Inbox,
    Sent,
    Drafts,
    Junk,
    Trash,
    Archive,
}

#[derive(Debug, Clone)]
pub struct FolderInfo {
    /// Decoded (UTF-8) full path.
    pub path: String,
    /// Encoded name as sent to the server.
    pub raw: String,
    pub delimiter: Option<char>,
    pub special: Option<Special>,
    pub subscribed: bool,
    pub noselect: bool,
    pub total: u32,
    pub unread: u32,
}

impl FolderInfo {
    pub fn name(&self) -> String {
        match self.delimiter {
            Some(d) => self.path.rsplit(d).next().unwrap_or(&self.path).to_string(),
            None => self.path.clone(),
        }
    }
    pub fn parent(&self) -> Option<String> {
        let d = self.delimiter?;
        self.path.rsplit_once(d).map(|(p, _)| p.to_string())
    }
}

#[derive(Debug, Default, Clone)]
pub struct SelectInfo {
    pub exists: u32,
    pub uidnext: u32,
    pub uidvalidity: u32,
}

#[derive(Debug, Clone)]
pub struct FetchRow {
    pub items: HashMap<String, V>,
}

impl FetchRow {
    pub fn uid(&self) -> Option<u32> {
        self.items.get("UID").and_then(|v| v.num()).map(|n| n as u32)
    }
    pub fn get(&self, key: &str) -> Option<&V> {
        self.items.get(key)
    }
    /// First item whose key starts with `prefix` (e.g. `BODY[HEADER` matches `BODY[HEADER.FIELDS (...)]`).
    pub fn starting(&self, prefix: &str) -> Option<&V> {
        self.items.iter().find(|(k, _)| k.starts_with(prefix)).map(|(_, v)| v)
    }
    pub fn flags(&self) -> Vec<String> {
        self.items
            .get("FLAGS")
            .and_then(|v| v.list())
            .map(|l| l.iter().filter_map(|f| f.text()).collect())
            .unwrap_or_default()
    }
}

/// "1:3,7,9:10" from UIDs.
pub fn uid_set(uids: &[u32]) -> String {
    let mut v: Vec<u32> = uids.to_vec();
    v.sort_unstable();
    v.dedup();
    let mut out = Vec::new();
    let mut i = 0;
    while i < v.len() {
        let start = v[i];
        let mut end = start;
        while i + 1 < v.len() && v[i + 1] == end + 1 {
            i += 1;
            end = v[i];
        }
        out.push(if start == end { start.to_string() } else { format!("{start}:{end}") });
        i += 1;
    }
    out.join(",")
}

/// `* THREAD (2)(3 6 (4 23)(44 7 96))` → [[2], [3, 6, 4, 23, 44, 7, 96]].
pub fn parse_threads(tokens: &[V]) -> Vec<Vec<u32>> {
    fn collect(v: &V, out: &mut Vec<u32>) {
        match v {
            V::List(l) => l.iter().for_each(|x| collect(x, out)),
            other => {
                if let Some(n) = other.num() {
                    out.push(n as u32);
                }
            }
        }
    }
    tokens
        .iter()
        .filter_map(|t| match t {
            V::List(_) => {
                let mut uids = Vec::new();
                collect(t, &mut uids);
                (!uids.is_empty()).then_some(uids)
            }
            _ => None,
        })
        .collect()
}

fn special_from_attrs(attrs: &[String]) -> Option<Special> {
    for at in attrs {
        match at.to_ascii_lowercase().as_str() {
            "\\sent" => return Some(Special::Sent),
            "\\drafts" => return Some(Special::Drafts),
            "\\junk" => return Some(Special::Junk),
            "\\trash" => return Some(Special::Trash),
            "\\archive" => return Some(Special::Archive),
            _ => {}
        }
    }
    None
}

/// Fills in special folders by common names when the server has no SPECIAL-USE attribute for them.
pub fn assign_specials(folders: &mut [FolderInfo]) {
    for f in folders.iter_mut() {
        if f.raw.eq_ignore_ascii_case("INBOX") {
            f.special = Some(Special::Inbox);
        }
    }
    let names: [(Special, &[&str]); 5] = [
        (Special::Sent, &["sent", "sent items", "sent messages", "terkirim"]),
        (Special::Drafts, &["drafts", "draft", "draf"]),
        (Special::Junk, &["junk", "spam", "junk e-mail", "bulk mail"]),
        (Special::Trash, &["trash", "deleted items", "deleted messages", "sampah"]),
        (Special::Archive, &["archive", "archives", "arsip"]),
    ];
    for (kind, candidates) in names {
        if folders.iter().any(|f| f.special.as_ref() == Some(&kind)) {
            continue;
        }
        if let Some(f) = folders.iter_mut().find(|f| f.special.is_none() && candidates.contains(&f.name().to_lowercase().as_str())) {
            f.special = Some(kind);
        }
    }
}

fn mailbox_name(v: &V) -> Option<String> {
    v.text()
}

impl Imap {
    pub async fn folders(&mut self, with_status: bool) -> anyhow::Result<Vec<FolderInfo>> {
        let extended = self.has("LIST-EXTENDED");
        let list_status = extended && self.has("LIST-STATUS") && with_status;
        let mut args = vec![a("LIST"), s(""), s("*")];
        let mut ret = Vec::new();
        if extended {
            ret.push("SUBSCRIBED".to_string());
            if self.has("SPECIAL-USE") {
                ret.push("SPECIAL-USE".into());
            }
            if list_status {
                ret.push("STATUS (MESSAGES UNSEEN)".into());
            }
            args.push(a(format!("RETURN ({})", ret.join(" "))));
        }
        let done = self.run(&args).await?;
        let mut folders: Vec<FolderInfo> = Vec::new();
        let mut status: HashMap<String, (u32, u32)> = HashMap::new();
        for u in &done.untagged {
            if u.first().map(|t| t.is("LIST")).unwrap_or(false) && u.len() >= 4 {
                let attrs: Vec<String> = u[1].list().map(|l| l.iter().filter_map(|x| x.text()).collect()).unwrap_or_default();
                let delimiter = u[2].text().and_then(|d| d.chars().next());
                let Some(raw) = mailbox_name(&u[3]) else { continue };
                let lower: Vec<String> = attrs.iter().map(|x| x.to_ascii_lowercase()).collect();
                folders.push(FolderInfo {
                    path: utf7::decode(&raw),
                    raw,
                    delimiter,
                    special: special_from_attrs(&attrs),
                    subscribed: lower.iter().any(|x| x == "\\subscribed"),
                    noselect: lower.iter().any(|x| x == "\\noselect" || x == "\\nonexistent"),
                    total: 0,
                    unread: 0,
                });
            } else if u.first().map(|t| t.is("STATUS")).unwrap_or(false) && u.len() >= 3 {
                if let (Some(name), Some(items)) = (mailbox_name(&u[1]), u[2].list()) {
                    status.insert(name, parse_status(items));
                }
            }
        }
        if !extended {
            let subs = self.run(&[a("LSUB"), s(""), s("*")]).await?;
            let names: Vec<String> = subs.untagged.iter().filter(|u| u.len() >= 4).filter_map(|u| mailbox_name(&u[3])).collect();
            for f in folders.iter_mut() {
                f.subscribed = names.contains(&f.raw) || f.raw.eq_ignore_ascii_case("INBOX");
            }
        }
        if with_status && !list_status {
            for f in folders.iter().filter(|f| !f.noselect).map(|f| f.raw.clone()).collect::<Vec<_>>() {
                if let Ok((total, unread, _)) = self.status(&f).await {
                    status.insert(f, (total, unread));
                }
            }
        }
        for f in folders.iter_mut() {
            if let Some((t, u)) = status.get(&f.raw) {
                f.total = *t;
                f.unread = *u;
            }
        }
        assign_specials(&mut folders);
        folders.sort_by_key(sort_key);
        Ok(folders)
    }

    pub async fn status(&mut self, raw: &str) -> anyhow::Result<(u32, u32, u32)> {
        let done = self.run(&[a("STATUS"), s(raw), a("(MESSAGES UNSEEN UIDNEXT)")]).await?;
        for u in &done.untagged {
            if u.first().map(|t| t.is("STATUS")).unwrap_or(false) && u.len() >= 3 {
                if let Some(items) = u[2].list() {
                    let (t, un) = parse_status(items);
                    let next = status_value(items, "UIDNEXT");
                    return Ok((t, un, next));
                }
            }
        }
        Ok((0, 0, 0))
    }

    pub async fn select(&mut self, raw: &str) -> anyhow::Result<SelectInfo> {
        self.open_mailbox(raw, "SELECT").await
    }

    pub async fn examine(&mut self, raw: &str) -> anyhow::Result<SelectInfo> {
        self.open_mailbox(raw, "EXAMINE").await
    }

    async fn open_mailbox(&mut self, raw: &str, cmd: &str) -> anyhow::Result<SelectInfo> {
        self.selected = None;
        let done = self.run(&[a(cmd), s(raw)]).await?;
        let mut info = SelectInfo::default();
        for u in &done.untagged {
            if u.len() >= 2 && u[1].is("EXISTS") {
                info.exists = u[0].num().unwrap_or(0) as u32;
            }
            if u.first().map(|t| t.is("OK")).unwrap_or(false) {
                let text: Vec<String> = u.iter().filter_map(|t| t.text()).collect();
                let joined = text.join(" ");
                if let Some(v) = response_code_num(&joined, "UIDNEXT") {
                    info.uidnext = v;
                }
                if let Some(v) = response_code_num(&joined, "UIDVALIDITY") {
                    info.uidvalidity = v;
                }
            }
        }
        if cmd == "SELECT" {
            self.selected = Some(raw.to_string());
        }
        Ok(info)
    }

    /// SELECT unless that mailbox is already selected.
    pub async fn ensure_selected(&mut self, raw: &str) -> anyhow::Result<()> {
        if self.selected.as_deref() != Some(raw) {
            self.select(raw).await?;
        }
        Ok(())
    }

    pub async fn uid_search(&mut self, criteria: Vec<Arg>) -> anyhow::Result<Vec<u32>> {
        let utf8 = criteria.iter().any(|c| matches!(c, Arg::Str(v) | Arg::Lit(v) if v.iter().any(|b| *b >= 0x80)));
        let mut args = vec![a("UID"), a("SEARCH")];
        if utf8 {
            args.push(a("CHARSET UTF-8"));
        }
        args.extend(criteria);
        let done = self.run(&args).await?;
        Ok(numbers_after(&done, "SEARCH"))
    }

    /// `None` when the server has no SORT extension.
    pub async fn uid_sort(&mut self, key: &str, reverse: bool, criteria: Vec<Arg>) -> anyhow::Result<Option<Vec<u32>>> {
        if !self.has("SORT") {
            return Ok(None);
        }
        let program = if reverse { format!("(REVERSE {key})") } else { format!("({key})") };
        let mut args = vec![a("UID"), a("SORT"), a(program), a("UTF-8")];
        args.extend(criteria);
        let done = self.run(&args).await?;
        Ok(Some(numbers_after(&done, "SORT")))
    }

    /// `None` when the server cannot thread by references.
    pub async fn uid_thread(&mut self, criteria: Vec<Arg>) -> anyhow::Result<Option<Vec<Vec<u32>>>> {
        if !self.has("THREAD=REFERENCES") {
            return Ok(None);
        }
        let mut args = vec![a("UID"), a("THREAD"), a("REFERENCES"), a("UTF-8")];
        args.extend(criteria);
        let done = self.run(&args).await?;
        let mut threads = Vec::new();
        for u in &done.untagged {
            if u.first().map(|t| t.is("THREAD")).unwrap_or(false) {
                threads.extend(parse_threads(&u[1..]));
            }
        }
        Ok(Some(threads))
    }

    pub async fn uid_fetch(&mut self, uids: &[u32], items: &str) -> anyhow::Result<Vec<FetchRow>> {
        if uids.is_empty() {
            return Ok(Vec::new());
        }
        let done = self.run(&[a("UID"), a("FETCH"), a(uid_set(uids)), a(items)]).await?;
        let mut rows = Vec::new();
        for u in done.untagged {
            if u.len() >= 3 && u[1].is("FETCH") {
                if let V::List(l) = &u[2] {
                    let mut map = HashMap::new();
                    let mut it = l.iter();
                    while let (Some(k), Some(v)) = (it.next(), it.next()) {
                        if let Some(k) = k.text() {
                            map.insert(k.to_ascii_uppercase(), v.clone());
                        }
                    }
                    if map.contains_key("UID") {
                        rows.push(FetchRow { items: map });
                    }
                }
            }
        }
        Ok(rows)
    }

    pub async fn uid_store(&mut self, uids: &[u32], op: &str, flags: &[&str]) -> anyhow::Result<()> {
        if uids.is_empty() || flags.is_empty() {
            return Ok(());
        }
        self.run(&[a("UID"), a("STORE"), a(uid_set(uids)), a(op), a(format!("({})", flags.join(" ")))]).await?;
        Ok(())
    }

    pub async fn uid_copy(&mut self, uids: &[u32], dest_raw: &str) -> anyhow::Result<()> {
        if uids.is_empty() {
            return Ok(());
        }
        self.run(&[a("UID"), a("COPY"), a(uid_set(uids)), s(dest_raw)]).await?;
        Ok(())
    }

    pub async fn uid_move(&mut self, uids: &[u32], dest_raw: &str) -> anyhow::Result<()> {
        if uids.is_empty() {
            return Ok(());
        }
        if self.has("MOVE") {
            self.run(&[a("UID"), a("MOVE"), a(uid_set(uids)), s(dest_raw)]).await?;
            return Ok(());
        }
        self.uid_copy(uids, dest_raw).await?;
        self.uid_store(uids, "+FLAGS.SILENT", &["\\Deleted"]).await?;
        self.uid_expunge(uids).await
    }

    /// Expunges only these UIDs (UIDPLUS); without UIDPLUS a plain EXPUNGE.
    pub async fn uid_expunge(&mut self, uids: &[u32]) -> anyhow::Result<()> {
        if uids.is_empty() {
            return Ok(());
        }
        if self.has("UIDPLUS") {
            self.run(&[a("UID"), a("EXPUNGE"), a(uid_set(uids))]).await?;
        } else {
            self.run(&[a("EXPUNGE")]).await?;
        }
        Ok(())
    }

    pub async fn delete_uids(&mut self, uids: &[u32]) -> anyhow::Result<()> {
        self.uid_store(uids, "+FLAGS.SILENT", &["\\Deleted"]).await?;
        self.uid_expunge(uids).await
    }

    /// Appends a message; returns its UID when the server reports APPENDUID.
    pub async fn append(&mut self, raw: &str, flags: &[&str], data: &[u8]) -> anyhow::Result<Option<u32>> {
        let done = self.run(&[a("APPEND"), s(raw), a(format!("({})", flags.join(" "))), Arg::Lit(data.to_vec())]).await?;
        Ok(appenduid(&done.text))
    }

    pub async fn create(&mut self, raw: &str) -> anyhow::Result<()> {
        self.run(&[a("CREATE"), s(raw)]).await?;
        let _ = self.run(&[a("SUBSCRIBE"), s(raw)]).await;
        Ok(())
    }

    pub async fn rename(&mut self, from: &str, to: &str) -> anyhow::Result<()> {
        if self.selected.as_deref() == Some(from) {
            self.selected = None;
        }
        self.run(&[a("RENAME"), s(from), s(to)]).await?;
        let _ = self.run(&[a("UNSUBSCRIBE"), s(from)]).await;
        let _ = self.run(&[a("SUBSCRIBE"), s(to)]).await;
        Ok(())
    }

    pub async fn delete_mailbox(&mut self, raw: &str) -> anyhow::Result<()> {
        if self.selected.as_deref() == Some(raw) {
            let _ = self.run(&[a("UNSELECT")]).await;
            self.selected = None;
        }
        self.run(&[a("DELETE"), s(raw)]).await?;
        let _ = self.run(&[a("UNSUBSCRIBE"), s(raw)]).await;
        Ok(())
    }

    /// (used KiB, limit KiB) of the INBOX quota root.
    pub async fn quota(&mut self) -> Option<(u64, u64)> {
        if !self.has("QUOTA") {
            return None;
        }
        let done = self.run(&[a("GETQUOTAROOT"), s("INBOX")]).await.ok()?;
        for u in &done.untagged {
            if u.first().map(|t| t.is("QUOTA")).unwrap_or(false) {
                if let Some(l) = u.get(2).and_then(|x| x.list()) {
                    let mut it = l.iter();
                    while let (Some(k), Some(used), Some(limit)) = (it.next(), it.next(), it.next()) {
                        if k.is("STORAGE") {
                            return Some((used.num()?, limit.num()?));
                        }
                    }
                }
            }
        }
        None
    }
}

fn sort_key(f: &FolderInfo) -> (u8, String) {
    let rank = match f.special {
        Some(Special::Inbox) => 0,
        Some(Special::Drafts) => 1,
        Some(Special::Sent) => 2,
        Some(Special::Archive) => 3,
        Some(Special::Junk) => 4,
        Some(Special::Trash) => 5,
        None => 6,
    };
    // Children follow their special parent; plain folders sort by path.
    (if f.parent().is_some() && rank < 6 { 6 } else { rank }, f.path.to_lowercase())
}

fn status_value(items: &[V], key: &str) -> u32 {
    let mut it = items.iter();
    while let (Some(k), Some(v)) = (it.next(), it.next()) {
        if k.is(key) {
            return v.num().unwrap_or(0) as u32;
        }
    }
    0
}

fn parse_status(items: &[V]) -> (u32, u32) {
    (status_value(items, "MESSAGES"), status_value(items, "UNSEEN"))
}

fn numbers_after(done: &super::Done, word: &str) -> Vec<u32> {
    let mut out = Vec::new();
    for u in &done.untagged {
        if u.first().map(|t| t.is(word)).unwrap_or(false) {
            out.extend(u[1..].iter().filter_map(|t| t.num()).map(|n| n as u32));
        }
    }
    out
}

fn response_code_num(text: &str, code: &str) -> Option<u32> {
    let up = text.to_ascii_uppercase();
    let i = up.find(&format!("[{code} "))?;
    up[i + code.len() + 2..].split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()
}

/// `[APPENDUID 1691 52] Append completed.` → 52.
pub fn appenduid(text: &str) -> Option<u32> {
    let up = text.to_ascii_uppercase();
    let i = up.find("[APPENDUID ")?;
    let rest = &up[i + 11..];
    let end = rest.find(']')?;
    rest[..end].split_whitespace().nth(1)?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::imap::parse::tokenize;

    #[test]
    fn uid_sets() {
        assert_eq!(uid_set(&[5, 1, 2, 3, 9, 10, 2]), "1:3,5,9:10");
        assert_eq!(uid_set(&[7]), "7");
    }

    #[test]
    fn threads() {
        let t = tokenize(b"* THREAD (2)(3 6 (4 23)(44 7 96))\r\n").unwrap();
        assert_eq!(parse_threads(&t[2..]), vec![vec![2], vec![3, 6, 4, 23, 44, 7, 96]]);
    }

    #[test]
    fn codes() {
        assert_eq!(appenduid("[APPENDUID 1691 52] Append completed."), Some(52));
        assert_eq!(appenduid("Append completed."), None);
        assert_eq!(response_code_num("OK [UIDNEXT 4392] Predicted next UID", "UIDNEXT"), Some(4392));
    }

    #[test]
    fn specials_by_name() {
        let mk = |p: &str, sp: Option<Special>| FolderInfo {
            path: p.into(),
            raw: p.into(),
            delimiter: Some('.'),
            special: sp,
            subscribed: true,
            noselect: false,
            total: 0,
            unread: 0,
        };
        let mut f = vec![mk("INBOX", None), mk("Sent Items", None), mk("Spam", None), mk("Junk", Some(Special::Junk)), mk("Archive", None)];
        assign_specials(&mut f);
        assert_eq!(f[0].special, Some(Special::Inbox));
        assert_eq!(f[1].special, Some(Special::Sent));
        assert_eq!(f[2].special, None, "Junk already has the attribute");
        assert_eq!(f[4].special, Some(Special::Archive));
        let child = mk("Projects.2026", None);
        assert_eq!(child.name(), "2026");
        assert_eq!(child.parent().as_deref(), Some("Projects"));
    }
}
