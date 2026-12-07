//! Pure helpers for the container file manager: a streaming tar reader (what Docker's GET archive returns), a small
//! tar writer (what PUT archive takes), and parsers for the directory listings produced inside a container by
//! `find -printf` (GNU) or the `stat -c` fallback (busybox and friends).

use axum::body::Bytes;
use futures_util::{Stream, StreamExt};
use serde::Serialize;
use std::pin::Pin;

// ---------------------------------------------------------------- entries

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum EntryType {
    File,
    Dir,
    Link,
    Other,
}

/// One row of a listing (API shape).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Entry {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: EntryType,
    pub size: u64,
    /// unix seconds
    pub mtime: i64,
    /// permission bits (e.g. 0o644), without the file type
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub link_target: Option<String>,
}

fn type_from_unix_mode(raw: u32) -> EntryType {
    match raw & 0o170000 {
        0o100000 => EntryType::File,
        0o040000 => EntryType::Dir,
        0o120000 => EntryType::Link,
        _ => EntryType::Other,
    }
}

/// Go's `os.FileMode` (Docker's path stat) → type + permission bits.
pub fn from_go_mode(m: u32) -> (EntryType, u32) {
    const DIR: u32 = 1 << 31;
    const SYMLINK: u32 = 1 << 27;
    const DEVICE: u32 = 1 << 26;
    const PIPE: u32 = 1 << 25;
    const SOCKET: u32 = 1 << 24;
    const CHARDEV: u32 = 1 << 21;
    const IRREGULAR: u32 = 1 << 19;
    let kind = if m & DIR != 0 {
        EntryType::Dir
    } else if m & SYMLINK != 0 {
        EntryType::Link
    } else if m & (DEVICE | PIPE | SOCKET | CHARDEV | IRREGULAR) != 0 {
        EntryType::Other
    } else {
        EntryType::File
    };
    let mut perm = m & 0o777;
    if m & (1 << 23) != 0 {
        perm |= 0o4000; // setuid
    }
    if m & (1 << 22) != 0 {
        perm |= 0o2000; // setgid
    }
    if m & (1 << 20) != 0 {
        perm |= 0o1000; // sticky
    }
    (kind, perm)
}

/// GNU find: `-printf '%y\t%s\t%T@\t%m\t%U\t%G\t%l\t%f\0'` (NUL-terminated records, the name is the last field so
/// it may contain tabs).
pub fn parse_find(out: &[u8]) -> Vec<Entry> {
    out.split(|b| *b == 0)
        .filter(|r| !r.is_empty())
        .filter_map(|rec| {
            let s = String::from_utf8_lossy(rec);
            let s = s.trim_start_matches('\n');
            let f: Vec<&str> = s.splitn(8, '\t').collect();
            if f.len() != 8 || f[7].is_empty() {
                return None;
            }
            let kind = match f[0] {
                "f" => EntryType::File,
                "d" => EntryType::Dir,
                "l" => EntryType::Link,
                _ => EntryType::Other,
            };
            Some(Entry {
                name: f[7].to_string(),
                kind,
                size: f[1].parse().unwrap_or(0),
                mtime: f[2].split('.').next().and_then(|x| x.parse().ok()).unwrap_or(0),
                mode: u32::from_str_radix(f[3], 8).unwrap_or(0) & 0o7777,
                uid: f[4].parse().unwrap_or(0),
                gid: f[5].parse().unwrap_or(0),
                link_target: (kind == EntryType::Link && !f[6].is_empty()).then(|| f[6].to_string()),
            })
        })
        .collect()
}

/// Fallback: per entry `stat -c '%f\t%s\t%Y\t%a\t%u\t%g'`, a tab, `readlink` (empty for non-links), a tab, the name,
/// a NUL. `%f` is the raw mode in hex (type bits included), `%a` the permissions in octal.
pub fn parse_stat(out: &[u8]) -> Vec<Entry> {
    out.split(|b| *b == 0)
        .filter(|r| !r.is_empty())
        .filter_map(|rec| {
            let s = String::from_utf8_lossy(rec);
            let s = s.trim_start_matches('\n');
            let f: Vec<&str> = s.splitn(8, '\t').collect();
            if f.len() != 8 || f[7].is_empty() {
                return None;
            }
            let raw = u32::from_str_radix(f[0].trim(), 16).ok()?;
            let kind = type_from_unix_mode(raw);
            Some(Entry {
                name: f[7].to_string(),
                kind,
                size: f[1].parse().unwrap_or(0),
                mtime: f[2].parse().unwrap_or(0),
                mode: u32::from_str_radix(f[3], 8).unwrap_or(raw & 0o7777) & 0o7777,
                uid: f[4].parse().unwrap_or(0),
                gid: f[5].parse().unwrap_or(0),
                link_target: (kind == EntryType::Link && !f[6].is_empty()).then(|| f[6].to_string()),
            })
        })
        .collect()
}

/// Sorted for display: folders first, then by name (case-insensitive).
pub fn sort_entries(v: &mut [Entry]) {
    v.sort_by(|a, b| {
        let ad = a.kind == EntryType::Dir;
        let bd = b.kind == EntryType::Dir;
        bd.cmp(&ad).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())).then_with(|| a.name.cmp(&b.name))
    });
}

/// Where a symlink at `path` (absolute, normalised) with `target` points, normalised (`..` resolved, never above `/`).
pub fn resolve_link(path: &str, target: &str) -> String {
    let base = if target.starts_with('/') { String::new() } else { cockpit_proto::cfiles::parent(path).to_string() };
    let mut parts: Vec<&str> = Vec::new();
    for c in base.split('/').chain(target.split('/')) {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    format!("/{}", parts.join("/"))
}

// ---------------------------------------------------------------- tar reading

#[derive(Debug, Clone, PartialEq)]
pub struct TarHeader {
    /// path as stored (Docker: `<basename of the requested path>[/...]`)
    pub path: String,
    pub kind: EntryType,
    pub size: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub mtime: i64,
    pub link: String,
}

fn octal(field: &[u8]) -> Option<u64> {
    // GNU base-256 for large values
    if let Some(&first) = field.first() {
        if first & 0x80 != 0 {
            let mut v: u64 = (first & 0x7f) as u64;
            for b in &field[1..] {
                v = v.checked_mul(256)?.checked_add(*b as u64)?;
            }
            return Some(v);
        }
    }
    let s: String = field.iter().take_while(|b| **b != 0).map(|b| *b as char).collect();
    let s = s.trim();
    if s.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(s, 8).ok()
}

fn cstr(field: &[u8]) -> String {
    let end = field.iter().position(|b| *b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end]).into_owned()
}

fn checksum_ok(block: &[u8]) -> bool {
    let stored = match octal(&block[148..156]) {
        Some(v) => v,
        None => return false,
    };
    let sum: u64 = block.iter().enumerate().map(|(i, b)| if (148..156).contains(&i) { b' ' as u64 } else { *b as u64 }).sum();
    sum == stored
}

/// pax extended header records: `"<len> key=value\n"`.
pub fn parse_pax(data: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = data;
    while !rest.is_empty() {
        let Some(sp) = rest.iter().position(|b| *b == b' ') else { break };
        let Some(len) = std::str::from_utf8(&rest[..sp]).ok().and_then(|s| s.parse::<usize>().ok()) else { break };
        if len == 0 || len > rest.len() || len <= sp + 1 {
            break;
        }
        let rec = &rest[sp + 1..len];
        let rec = rec.strip_suffix(b"\n").unwrap_or(rec);
        if let Some(eq) = rec.iter().position(|b| *b == b'=') {
            out.push((String::from_utf8_lossy(&rec[..eq]).into_owned(), String::from_utf8_lossy(&rec[eq + 1..]).into_owned()));
        }
        rest = &rest[len..];
    }
    out
}

type ByteStream = Pin<Box<dyn Stream<Item = Result<Bytes, String>> + Send>>;

/// Streaming tar reader over Docker's archive body. `next()` skips whatever is left of the current entry's data.
pub struct TarReader {
    src: ByteStream,
    buf: Vec<u8>,
    pos: usize,
    eof: bool,
    /// data bytes of the current entry still unread, and its padding
    left: u64,
    pad: u64,
    /// bytes read from the source so far (callers cap work with it)
    pub consumed: u64,
}

impl TarReader {
    pub fn new<S, E>(s: S) -> TarReader
    where
        S: Stream<Item = Result<Bytes, E>> + Send + 'static,
        E: std::fmt::Display,
    {
        TarReader { src: Box::pin(s.map(|r| r.map_err(|e| e.to_string()))), buf: Vec::new(), pos: 0, eof: false, left: 0, pad: 0, consumed: 0 }
    }

    fn avail(&self) -> usize {
        self.buf.len() - self.pos
    }

    async fn fill(&mut self) -> Result<bool, String> {
        if self.eof {
            return Ok(false);
        }
        match self.src.next().await {
            Some(Ok(b)) => {
                if self.pos > 0 && self.pos == self.buf.len() {
                    self.buf.clear();
                    self.pos = 0;
                } else if self.pos > 1 << 20 {
                    self.buf.drain(..self.pos);
                    self.pos = 0;
                }
                self.consumed += b.len() as u64;
                self.buf.extend_from_slice(&b);
                Ok(true)
            }
            Some(Err(e)) => Err(e),
            None => {
                self.eof = true;
                Ok(false)
            }
        }
    }

    /// Exactly `n` bytes (n ≤ a few blocks), or None at a clean end of stream.
    async fn take(&mut self, n: usize) -> Result<Option<Vec<u8>>, String> {
        while self.avail() < n {
            if !self.fill().await? {
                return if self.avail() == 0 { Ok(None) } else { Err("The archive ended in the middle of an entry.".into()) };
            }
        }
        let v = self.buf[self.pos..self.pos + n].to_vec();
        self.pos += n;
        Ok(Some(v))
    }

    async fn skip(&mut self, mut n: u64) -> Result<(), String> {
        while n > 0 {
            if self.avail() == 0 && !self.fill().await? {
                return Err("The archive ended in the middle of an entry.".into());
            }
            let k = (self.avail() as u64).min(n) as usize;
            self.pos += k;
            n -= k as u64;
        }
        Ok(())
    }

    /// Next chunk of the current entry's data (None when it is fully read).
    pub async fn data_chunk(&mut self) -> Result<Option<Bytes>, String> {
        if self.left == 0 {
            if self.pad > 0 {
                let p = self.pad;
                self.pad = 0;
                self.skip(p).await?;
            }
            return Ok(None);
        }
        if self.avail() == 0 && !self.fill().await? {
            return Err("The archive ended in the middle of a file.".into());
        }
        let k = (self.avail() as u64).min(self.left) as usize;
        let out = Bytes::copy_from_slice(&self.buf[self.pos..self.pos + k]);
        self.pos += k;
        self.left -= k as u64;
        Ok(Some(out))
    }

    /// The whole data of the current entry, refusing more than `max` bytes.
    pub async fn data_all(&mut self, max: u64) -> Result<Vec<u8>, String> {
        if self.left > max {
            return Err(format!("The file is larger than {} MB.", max / (1024 * 1024)));
        }
        let mut v = Vec::with_capacity(self.left as usize);
        while let Some(c) = self.data_chunk().await? {
            v.extend_from_slice(&c);
        }
        Ok(v)
    }

    /// Next entry header (pax / GNU long names applied), None at the end of the archive.
    pub async fn next(&mut self) -> Result<Option<TarHeader>, String> {
        let (l, p) = (self.left, self.pad);
        self.left = 0;
        self.pad = 0;
        self.skip(l + p).await?;
        let mut long_name: Option<String> = None;
        let mut long_link: Option<String> = None;
        let mut pax: Vec<(String, String)> = Vec::new();
        loop {
            let Some(block) = self.take(512).await? else { return Ok(None) };
            if block.iter().all(|b| *b == 0) {
                return Ok(None);
            }
            if !checksum_ok(&block) {
                return Err("The archive from Docker is not a valid tar stream.".into());
            }
            let size = octal(&block[124..136]).ok_or("Bad size in tar header.")?;
            let padding = (512 - size % 512) % 512;
            let typeflag = block[156];
            match typeflag {
                b'x' | b'g' | b'L' | b'K' => {
                    if size > 1 << 20 {
                        return Err("Oversized tar extension header.".into());
                    }
                    let data = self.take(size as usize).await?.ok_or("Truncated tar extension header.")?;
                    self.skip(padding).await?;
                    match typeflag {
                        b'x' => pax = parse_pax(&data),
                        b'L' => long_name = Some(cstr(&data)),
                        b'K' => long_link = Some(cstr(&data)),
                        _ => {} // global pax header: nothing we need
                    }
                    continue;
                }
                _ => {}
            }
            let prefix = if &block[257..262] == b"ustar" { cstr(&block[345..500]) } else { String::new() };
            let name = cstr(&block[0..100]);
            let mut h = TarHeader {
                path: if prefix.is_empty() { name } else { format!("{prefix}/{name}") },
                kind: match typeflag {
                    b'0' | 0 | b'7' => EntryType::File,
                    b'5' => EntryType::Dir,
                    b'2' => EntryType::Link,
                    _ => EntryType::Other,
                },
                size,
                mode: octal(&block[100..108]).unwrap_or(0) as u32 & 0o7777,
                uid: octal(&block[108..116]).unwrap_or(0) as u32,
                gid: octal(&block[116..124]).unwrap_or(0) as u32,
                mtime: octal(&block[136..148]).unwrap_or(0) as i64,
                link: cstr(&block[157..257]),
            };
            if let Some(n) = long_name.take() {
                h.path = n;
            }
            if let Some(l) = long_link.take() {
                h.link = l;
            }
            for (k, v) in pax.drain(..) {
                match k.as_str() {
                    "path" => h.path = v,
                    "linkpath" => h.link = v,
                    "size" => h.size = v.parse().unwrap_or(h.size),
                    "uid" => h.uid = v.parse().unwrap_or(h.uid),
                    "gid" => h.gid = v.parse().unwrap_or(h.gid),
                    "mtime" => h.mtime = v.split('.').next().and_then(|x| x.parse().ok()).unwrap_or(h.mtime),
                    _ => {}
                }
            }
            // only regular files carry data we expose; anything else declaring a size is skipped whole
            if matches!(typeflag, b'0' | 0 | b'7') {
                self.left = h.size;
                self.pad = (512 - h.size % 512) % 512;
            } else {
                self.left = 0;
                self.pad = if size > 0 { size + padding } else { 0 };
                h.size = 0;
            }
            return Ok(Some(h));
        }
    }
}

/// First-level children of the directory Docker archived as `root_name/` (the requested path's basename).
pub fn first_level(root_name: &str, h: &TarHeader) -> Option<String> {
    let p = h.path.trim_start_matches("./").trim_end_matches('/');
    let rest = p.strip_prefix(root_name)?.strip_prefix('/')?;
    (!rest.is_empty() && !rest.contains('/')).then(|| rest.to_string())
}

// ---------------------------------------------------------------- tar writing

pub struct NewEntry<'a> {
    pub name: &'a str,
    pub kind: EntryType,
    pub size: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub mtime: i64,
}

fn put_octal(dst: &mut [u8], v: u64) {
    let width = dst.len() - 1;
    let s = format!("{v:0width$o}");
    if s.len() > width {
        // base-256 for values that do not fit (sizes ≥ 8 GiB)
        dst.fill(0);
        let mut x = v;
        for b in dst.iter_mut().rev() {
            *b = (x & 0xff) as u8;
            x >>= 8;
        }
        dst[0] |= 0x80;
        return;
    }
    dst[..width].copy_from_slice(s.as_bytes());
    dst[width] = 0;
}

#[allow(clippy::too_many_arguments)] // one tar header field each
fn ustar_block(name: &str, kind: EntryType, size: u64, mode: u32, uid: u32, gid: u32, mtime: i64, typeflag: Option<u8>) -> [u8; 512] {
    let mut b = [0u8; 512];
    let n = name.as_bytes();
    let n = &n[..n.len().min(100)];
    b[..n.len()].copy_from_slice(n);
    put_octal(&mut b[100..108], (mode & 0o7777) as u64);
    put_octal(&mut b[108..116], uid as u64);
    put_octal(&mut b[116..124], gid as u64);
    put_octal(&mut b[124..136], size);
    put_octal(&mut b[136..148], mtime.max(0) as u64);
    b[156] = typeflag.unwrap_or(match kind {
        EntryType::Dir => b'5',
        _ => b'0',
    });
    b[257..263].copy_from_slice(b"ustar\0");
    b[263..265].copy_from_slice(b"00");
    b[148..156].fill(b' ');
    let sum: u64 = b.iter().map(|x| *x as u64).sum();
    let s = format!("{sum:06o}\0 ");
    b[148..156].copy_from_slice(s.as_bytes());
    b
}

fn pax_record(key: &str, value: &str) -> Vec<u8> {
    // the length counts itself: find the fixed point
    let body = format!(" {key}={value}\n");
    let mut len = body.len() + 1;
    loop {
        let candidate = len.to_string().len() + body.len();
        if candidate == len {
            break;
        }
        len = candidate;
    }
    format!("{len}{body}").into_bytes()
}

/// Header block(s) for one entry: a pax header first when the name does not fit ustar's 100 ASCII bytes.
pub fn entry_header(e: &NewEntry) -> Vec<u8> {
    let name = if e.kind == EntryType::Dir && !e.name.ends_with('/') { format!("{}/", e.name) } else { e.name.to_string() };
    let size = if e.kind == EntryType::Dir { 0 } else { e.size };
    let mut out = Vec::with_capacity(1024);
    if name.len() > 100 || !name.is_ascii() {
        let rec = pax_record("path", &name);
        out.extend_from_slice(&ustar_block("././@PaxHeader", EntryType::File, rec.len() as u64, 0o644, 0, 0, e.mtime, Some(b'x')));
        out.extend_from_slice(&rec);
        out.extend(std::iter::repeat_n(0u8, padding(rec.len() as u64)));
        let short: String = name.chars().filter(|c| c.is_ascii()).collect::<String>().chars().rev().take(99).collect::<String>().chars().rev().collect();
        out.extend_from_slice(&ustar_block(&short, e.kind, size, e.mode, e.uid, e.gid, e.mtime, None));
    } else {
        out.extend_from_slice(&ustar_block(&name, e.kind, size, e.mode, e.uid, e.gid, e.mtime, None));
    }
    out
}

pub fn padding(size: u64) -> usize {
    ((512 - size % 512) % 512) as usize
}

/// Two zero blocks: end of archive.
pub const END: [u8; 1024] = [0u8; 1024];

/// A whole in-memory archive with one regular file (edits ≤ 2 MB).
pub fn single_file(name: &str, content: &[u8], mode: u32, uid: u32, gid: u32, mtime: i64) -> Vec<u8> {
    let mut v = entry_header(&NewEntry { name, kind: EntryType::File, size: content.len() as u64, mode, uid, gid, mtime });
    v.extend_from_slice(content);
    v.extend(std::iter::repeat_n(0u8, padding(content.len() as u64)));
    v.extend_from_slice(&END);
    v
}

/// A whole archive with one directory entry.
pub fn single_dir(name: &str, mode: u32, uid: u32, gid: u32, mtime: i64) -> Vec<u8> {
    let mut v = entry_header(&NewEntry { name, kind: EntryType::Dir, size: 0, mode, uid, gid, mtime });
    v.extend_from_slice(&END);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reader(bytes: Vec<u8>, chunk: usize) -> TarReader {
        let chunks: Vec<Result<Bytes, String>> = bytes.chunks(chunk).map(|c| Ok(Bytes::copy_from_slice(c))).collect();
        TarReader::new(futures_util::stream::iter(chunks))
    }

    #[tokio::test]
    async fn single_file_round_trip_keeps_metadata() {
        let tar = single_file("hello.txt", b"hi there\n", 0o640, 1000, 33, 1_700_000_000);
        for chunk in [1, 7, 512, 4096] {
            let mut r = reader(tar.clone(), chunk);
            let h = r.next().await.unwrap().unwrap();
            assert_eq!((h.path.as_str(), h.kind, h.size, h.mode, h.uid, h.gid, h.mtime), ("hello.txt", EntryType::File, 9, 0o640, 1000, 33, 1_700_000_000));
            assert_eq!(r.data_all(1 << 20).await.unwrap(), b"hi there\n");
            assert!(r.next().await.unwrap().is_none());
        }
    }

    #[tokio::test]
    async fn long_and_unicode_names_use_pax() {
        let long = format!("{}/ünïcode name with spaces.txt", "d".repeat(120));
        let tar = single_file(&long, b"x", 0o600, 0, 0, 1);
        let mut r = reader(tar, 100);
        let h = r.next().await.unwrap().unwrap();
        assert_eq!(h.path, long);
        assert_eq!(r.data_all(10).await.unwrap(), b"x");
    }

    #[tokio::test]
    async fn skips_unread_data_and_lists_first_level() {
        let mut tar = Vec::new();
        tar.extend(entry_header(&NewEntry { name: "app", kind: EntryType::Dir, size: 0, mode: 0o755, uid: 0, gid: 0, mtime: 5 }));
        for (n, body) in [("app/a.txt", &b"aaaa"[..]), ("app/sub/deep.txt", &b"deep"[..]), ("app/b b.txt", &[7u8; 1500][..])] {
            tar.extend(entry_header(&NewEntry { name: n, kind: EntryType::File, size: body.len() as u64, mode: 0o644, uid: 1, gid: 2, mtime: 6 }));
            tar.extend_from_slice(body);
            tar.extend(std::iter::repeat_n(0u8, padding(body.len() as u64)));
        }
        tar.extend(entry_header(&NewEntry { name: "app/sub", kind: EntryType::Dir, size: 0, mode: 0o700, uid: 0, gid: 0, mtime: 5 }));
        tar.extend_from_slice(&END);
        let mut r = reader(tar, 333);
        let mut names = Vec::new();
        while let Some(h) = r.next().await.unwrap() {
            if let Some(n) = first_level("app", &h) {
                names.push((n, h.kind));
            }
        }
        assert_eq!(names, vec![("a.txt".into(), EntryType::File), ("b b.txt".into(), EntryType::File), ("sub".into(), EntryType::Dir)]);
    }

    #[tokio::test]
    async fn rejects_garbage() {
        let mut r = reader(vec![1u8; 1024], 512);
        assert!(r.next().await.is_err());
        let mut r = reader(Vec::new(), 512);
        assert!(r.next().await.unwrap().is_none());
    }

    #[test]
    fn pax_records_are_self_describing() {
        for v in ["x", &"y".repeat(95), &"z".repeat(1000)] {
            let rec = pax_record("path", v);
            let parsed = parse_pax(&rec);
            assert_eq!(parsed, vec![("path".to_string(), v.to_string())]);
        }
    }

    #[test]
    fn find_output_with_spaces_tabs_and_links() {
        let out = b"f\t12\t1700000000.5\t644\t0\t0\t\tnormal.txt\0d\t4096\t1700000001.0\t755\t33\t33\t\tmy dir\0l\t11\t1700000002.0\t777\t0\t0\t/etc/passwd\tlink name\0f\t1\t1.0\t600\t0\t0\t\ttab\there\0";
        let v = parse_find(out);
        assert_eq!(v.len(), 4);
        assert_eq!((v[0].name.as_str(), v[0].kind, v[0].size, v[0].mtime, v[0].mode), ("normal.txt", EntryType::File, 12, 1_700_000_000, 0o644));
        assert_eq!((v[1].name.as_str(), v[1].kind, v[1].uid), ("my dir", EntryType::Dir, 33));
        assert_eq!((v[2].kind, v[2].link_target.as_deref()), (EntryType::Link, Some("/etc/passwd")));
        assert_eq!(v[3].name, "tab\there");
    }

    #[test]
    fn stat_fallback_output() {
        // regular file 0100644 = 0x81a4, dir 040755 = 0x41ed, link 0120777 = 0xa1ff
        let out = b"81a4\t5\t1700000000\t644\t1000\t1000\t\tfile one\0\n41ed\t4096\t1700000000\t755\t0\t0\t\t.hidden\0a1ff\t3\t1700000000\t777\t0\t0\t../x\tl\0";
        let v = parse_stat(out);
        assert_eq!(v.len(), 3);
        assert_eq!((v[0].name.as_str(), v[0].kind, v[0].uid), ("file one", EntryType::File, 1000));
        assert_eq!((v[1].name.as_str(), v[1].kind), (".hidden", EntryType::Dir));
        assert_eq!((v[2].kind, v[2].link_target.as_deref()), (EntryType::Link, Some("../x")));
    }

    #[test]
    fn go_modes_and_links() {
        assert_eq!(from_go_mode((1 << 31) | 0o755), (EntryType::Dir, 0o755));
        assert_eq!(from_go_mode((1 << 27) | 0o777), (EntryType::Link, 0o777));
        assert_eq!(from_go_mode(0o644), (EntryType::File, 0o644));
        assert_eq!(from_go_mode((1 << 23) | 0o755), (EntryType::File, 0o4755));
        assert_eq!(resolve_link("/etc/alt/x", "../real/y"), "/etc/real/y");
        assert_eq!(resolve_link("/a/b", "/abs/c"), "/abs/c");
        assert_eq!(resolve_link("/a", "../../.."), "/");
    }

    #[test]
    fn sorting_dirs_first() {
        let mk = |n: &str, k| Entry { name: n.into(), kind: k, size: 0, mtime: 0, mode: 0, uid: 0, gid: 0, link_target: None };
        let mut v = vec![mk("b", EntryType::File), mk("Z", EntryType::Dir), mk("a", EntryType::Dir), mk("A", EntryType::File)];
        sort_entries(&mut v);
        let names: Vec<_> = v.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["a", "Z", "A", "b"]);
    }
}
