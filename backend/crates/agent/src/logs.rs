//! Logs system (phase 11): the journal and the whitelisted files under /var/log (plus website logs), read as root
//! and filtered here. Positions are opaque strings: `c:<journal cursor>` / `t:<unix seconds>` for the journal,
//! `f:<file index>:<inode>:<offset>` for files (index 0 = the live file, 1 = `.1`, 2.. = `.N.gz`).
use crate::cmd::cmd;
use crate::sys::R;
use cockpit_proto::logs::{self, Filter, JournalSel, LogEntry, LogSrc, Matcher, SiteLog};
use cockpit_proto::spec::Engine;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Rotated gzip files are decompressed in memory: their newest part only.
const GZ_KEEP: usize = 64 * 1024 * 1024;
/// Lines without a time of their own glued to the record above them, at most.
const MAX_CONTINUATION: usize = 200;
/// Bytes one tail call reads per file.
const TAIL_BYTES: u64 = 4 * 1024 * 1024;

fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

/// Seconds east of UTC of the server's local time (log files without a zone are written in it).
pub fn local_offset() -> i64 {
    let t = (now_ms() / 1000) as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let r = unsafe { libc::localtime_r(&t, &mut tm) };
    if r.is_null() {
        0
    } else {
        tm.tm_gmtoff
    }
}

// ---------------------------------------------------------------- sources

/// `systemctl list-unit-files` names (templates as "x@.service").
fn unit_matches(pattern: &str, units: &[String]) -> bool {
    match pattern.split_once('*') {
        Some((pre, post)) => units.iter().any(|u| u.starts_with(pre) && u.ends_with(post)),
        None => units.iter().any(|u| u == pattern),
    }
}

pub async fn sources() -> R<Value> {
    let out = cmd("systemctl").args(["list-unit-files", "--type=service", "--no-legend", "--no-pager"]).output().await.map(|o| o.stdout).unwrap_or_default();
    let mut units: Vec<String> = out.lines().filter_map(|l| l.split_whitespace().next()).map(str::to_string).collect();
    // generated units of SysV scripts are listed by list-units only
    let out = cmd("systemctl").args(["list-units", "--all", "--type=service", "--no-legend", "--no-pager", "--plain"]).output().await.map(|o| o.stdout).unwrap_or_default();
    units.extend(out.lines().filter_map(|l| l.split_whitespace().next()).map(str::to_string));
    let mut journal = BTreeMap::new();
    for name in logs::journal_names() {
        let u = logs::journal_sel(&name).map(|s| s.units()).unwrap_or_default();
        let ok = u.is_empty() || u.iter().any(|p| unit_matches(p, &units));
        journal.insert(name, ok);
    }
    let mut files = BTreeMap::new();
    for (id, _, _) in logs::files() {
        files.insert(id.to_string(), logs::file_source(id).and_then(|s| file_size(&s)));
    }
    Ok(json!({ "journal": journal, "files": files }))
}

/// Size of a file source (None: not readable here). One read from the journal (no file on this family, or rsyslog
/// not installed) counts as available with size 0.
fn file_size(s: &logs::FileSource) -> Option<u64> {
    match s.path.and_then(|p| std::fs::metadata(p).ok()) {
        Some(m) => Some(m.len()),
        None => s.journal.as_ref().map(|_| 0),
    }
}

/// Where a file source is read from: its file, or the journal when the file is missing and the family has a journal
/// twin for it. A position keeps the backend it was made by (`c:`/`t:` = journal, `f:` = file).
fn file_backend(id: &str, pos: Option<&str>) -> Option<JournalSel> {
    let s = logs::file_source(id)?;
    let j = s.journal?;
    let by_pos = pos.map(|p| p.starts_with("c:") || p.starts_with("t:"));
    match by_pos {
        Some(true) => Some(j),
        Some(false) => None,
        None => (!s.path.is_some_and(|p| Path::new(p).is_file())).then_some(j),
    }
}

// ---------------------------------------------------------------- journal

fn journal_of(name: &str) -> R<JournalSel> {
    logs::journal_sel(name).ok_or_else(|| format!("Unknown journal source \"{name}\"."))
}

/// journalctl arguments of a selection: (options, match terms). Match terms go last on the command line.
fn sel_args(sel: &JournalSel) -> (Vec<String>, Vec<String>) {
    match sel {
        JournalSel::Kernel => (vec!["-k".into()], vec![]),
        JournalSel::All => (vec![], vec![]),
        JournalSel::Units(u) => (u.iter().flat_map(|u| ["-u".to_string(), u.clone()]).collect(), vec![]),
        JournalSel::Any(m) => {
            let mut t = Vec::new();
            for (i, x) in m.iter().enumerate() {
                if i > 0 {
                    t.push("+".to_string());
                }
                t.push(x.clone());
            }
            (vec![], t)
        }
    }
}

fn parse_journal(stdout: &str) -> (Vec<LogEntry>, u64) {
    let mut out = Vec::new();
    let mut bytes = 0u64;
    for l in stdout.lines() {
        bytes += l.len() as u64 + 1;
        if let Ok(v) = serde_json::from_str::<Value>(l) {
            if let Some(e) = logs::journal_entry(&v) {
                out.push(e);
            }
        }
    }
    (out, bytes)
}

/// journalctl's "nothing found": exit 1, nothing on stdout, stderr empty or "-- No entries --".
fn no_matches(code: i32, stdout: &str, stderr: &str) -> bool {
    code == 1 && stdout.trim().is_empty() && (stderr.trim().is_empty() || stderr.contains("No entries"))
}

/// journalctl without pattern support (or a pattern it rejects): filter in Rust instead.
fn grep_unsupported(stderr: &str) -> bool {
    let s = stderr.to_ascii_lowercase();
    s.contains("pattern") || s.contains("grep") || s.contains("pcre")
}

#[allow(clippy::too_many_arguments)]
async fn journal_query(sel: &JournalSel, filter: &Filter, m: &Matcher, since: Option<i64>, until: Option<i64>, before: Option<&str>, limit: usize, max_bytes: u64) -> R<Value> {
    let (base, terms) = sel_args(sel);
    let mut cursor = match before {
        Some(p) => Some(p.strip_prefix("c:").ok_or("Invalid journal position.")?.to_string()),
        None => None,
    };
    let mut use_grep = filter.plain().is_some();
    let batch = (limit * 2).clamp(500, 5000);
    let (mut entries, mut scanned, mut exhausted) = (Vec::new(), 0u64, false);
    loop {
        let mut args: Vec<String> = vec!["-o".into(), "json".into(), "--no-pager".into(), "-r".into(), "-n".into(), batch.to_string()];
        args.extend(base.iter().cloned());
        if let Some(s) = since {
            args.push(format!("--since=@{}", s.div_euclid(1000)));
        }
        if let Some(u) = until {
            args.push(format!("--until=@{}", u.div_euclid(1000) + 1));
        }
        if let Some(c) = &cursor {
            args.push(format!("--after-cursor={c}"));
        }
        if use_grep {
            if let Some(q) = filter.plain() {
                args.push(format!("--grep={}", regex_escape(q)));
                args.push(format!("--case-sensitive={}", filter.case));
            }
        }
        args.extend(terms.iter().cloned());
        let out = cmd("journalctl").args(&args).timeout(120).output().await?;
        if !out.ok() {
            if use_grep && grep_unsupported(&out.stderr) {
                use_grep = false;
                continue;
            }
            // journalctl --grep exits 1 with no output when nothing matches
            if !no_matches(out.code, &out.stdout, &out.stderr) {
                return Err(format!("journalctl: {}", out.message()));
            }
        }
        let (batch_entries, bytes) = parse_journal(&out.stdout);
        scanned += bytes;
        let n = batch_entries.len();
        for e in batch_entries {
            cursor = e.pos.clone();
            if until.is_some_and(|u| e.ts > u) || since.is_some_and(|s| e.ts < s) || !m.matches(&e) {
                continue;
            }
            let mut e = e;
            e.pos = e.pos.map(|c| format!("c:{c}"));
            entries.push(e);
            if entries.len() >= limit {
                break;
            }
        }
        if entries.len() >= limit {
            break;
        }
        if n < batch || cursor.is_none() {
            exhausted = true;
            break;
        }
        if scanned >= max_bytes {
            break;
        }
    }
    Ok(json!({ "entries": entries, "exhausted": exhausted, "scanned_bytes": scanned }))
}

/// PCRE-safe literal (journalctl --grep is PCRE2).
fn regex_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        if "\\.+*?()|[]{}^$#&-~/".contains(c) {
            o.push('\\');
        }
        o.push(c);
    }
    o
}

async fn journal_tail(sel: &JournalSel, after: Option<&str>, limit: usize) -> R<Value> {
    let (base, terms) = sel_args(sel);
    let mut args: Vec<String> = vec!["-o".into(), "json".into(), "--no-pager".into()];
    args.extend(base);
    match after {
        None => {
            // start at the current end: the cursor of the newest entry (or "now" when there is none)
            args.extend(["-n".into(), "1".into()]);
            args.extend(terms);
            let out = cmd("journalctl").args(&args).timeout(60).output().await?;
            let (e, _) = parse_journal(&out.stdout);
            let pos = e.last().and_then(|x| x.pos.clone()).map(|c| format!("c:{c}")).unwrap_or_else(|| format!("t:{}", now_ms() / 1000));
            return Ok(json!({ "entries": [], "position": pos }));
        }
        Some(p) => {
            if let Some(c) = p.strip_prefix("c:") {
                args.push(format!("--after-cursor={c}"));
            } else if let Some(t) = p.strip_prefix("t:") {
                let t: i64 = t.parse().map_err(|_| "Invalid journal position.")?;
                args.push(format!("--since=@{t}"));
            } else {
                return Err("Invalid journal position.".into());
            }
            args.extend(["-n".into(), limit.to_string()]);
            args.extend(terms);
        }
    }
    let out = cmd("journalctl").args(&args).timeout(60).output().await?;
    if !out.ok() {
        return Err(format!("journalctl: {}", out.message()));
    }
    let (mut entries, _) = parse_journal(&out.stdout);
    let pos = entries.last().and_then(|x| x.pos.clone()).map(|c| format!("c:{c}")).unwrap_or_else(|| after.unwrap_or_default().to_string());
    for e in entries.iter_mut() {
        e.pos = None;
    }
    Ok(json!({ "entries": entries, "position": pos }))
}

// ---------------------------------------------------------------- files

/// The live file, then `.1` (`.1.gz` without delaycompress, Arch's nginx), then `.2.gz`... (those that exist).
/// Without those, logrotate's `dateext` names (the RHEL default): `<file>-YYYYMMDD`, `<file>-YYYYMMDD.gz`, newest
/// first.
pub fn chain(path: &Path) -> Vec<PathBuf> {
    let mut v = vec![path.to_path_buf()];
    let s = path.to_string_lossy();
    let one = PathBuf::from(format!("{s}.1"));
    let one_gz = PathBuf::from(format!("{s}.1.gz"));
    if one.exists() {
        v.push(one);
    } else if one_gz.exists() {
        v.push(one_gz);
    }
    for n in 2..=6 {
        let gz = PathBuf::from(format!("{s}.{n}.gz"));
        if gz.exists() {
            v.push(gz);
        } else {
            break;
        }
    }
    if v.len() == 1 {
        v.extend(dated(path).into_iter().take(6));
    }
    v
}

/// `<file>-<date>[.gz]` siblings (logrotate dateext: 8-10 digits), newest first.
fn dated(path: &Path) -> Vec<PathBuf> {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name().map(|n| n.to_string_lossy().into_owned())) else { return vec![] };
    let Ok(rd) = std::fs::read_dir(dir) else { return vec![] };
    let mut found: Vec<(String, PathBuf)> = rd
        .flatten()
        .filter_map(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            let rest = n.strip_prefix(&name)?.strip_prefix('-')?;
            let date = rest.strip_suffix(".gz").unwrap_or(rest);
            ((8..=10).contains(&date.len()) && date.bytes().all(|b| b.is_ascii_digit())).then(|| (date.to_string(), e.path()))
        })
        .collect();
    found.sort_by(|a, b| b.0.cmp(&a.0));
    found.into_iter().map(|(_, p)| p).collect()
}

fn src_path(src: &LogSrc) -> R<PathBuf> {
    match src {
        LogSrc::File { id } => logs::file_source(id).and_then(|s| s.path).map(PathBuf::from).ok_or_else(|| format!("Unknown log file \"{id}\".")),
        LogSrc::Site { site, log, engine, .. } => {
            cockpit_proto::validate::slug(site)?;
            Ok(match log {
                SiteLog::Error => crate::engines::log_path(*engine, site, "error"),
                // nginx is always in front: it writes every site's access log
                SiteLog::Access => crate::engines::log_path(Engine::Nginx, site, "access"),
            })
        }
        LogSrc::Journal { .. } => Err("Not a file source.".into()),
    }
}

/// Lines of a file read backwards from `end`: (start offset, bytes), newest first. Empty lines are skipped.
pub struct BackLines<F: Read + Seek> {
    f: F,
    /// bytes [0, pos) not read yet
    pos: u64,
    chunk: usize,
    /// the start of the oldest line read so far (incomplete until a newline before it is found)
    carry: Vec<u8>,
    ready: Vec<(u64, Vec<u8>)>,
    pub read_bytes: u64,
}

impl<F: Read + Seek> BackLines<F> {
    pub fn new(f: F, end: u64, chunk: usize) -> Self {
        BackLines { f, pos: end, chunk: chunk.max(16), carry: Vec::new(), ready: Vec::new(), read_bytes: 0 }
    }

    pub fn next_line(&mut self) -> std::io::Result<Option<(u64, Vec<u8>)>> {
        loop {
            if let Some(l) = self.ready.pop() {
                return Ok(Some(l));
            }
            if self.pos == 0 {
                if self.carry.is_empty() {
                    return Ok(None);
                }
                let l = std::mem::take(&mut self.carry);
                if l.iter().all(|b| *b == b'\r') {
                    return Ok(None);
                }
                return Ok(Some((0, l)));
            }
            let n = (self.chunk as u64).min(self.pos);
            let start = self.pos - n;
            self.f.seek(SeekFrom::Start(start))?;
            let mut buf = vec![0u8; n as usize];
            self.f.read_exact(&mut buf)?;
            self.read_bytes += n;
            self.pos = start;
            buf.extend_from_slice(&self.carry);
            // complete lines: every segment that follows a newline; `ready` is a stack (oldest pushed last)
            let mut end = buf.len();
            let mut found = Vec::new();
            while let Some(i) = buf[..end].iter().rposition(|b| *b == b'\n') {
                let line = &buf[i + 1..end];
                let line = line.strip_suffix(b"\r").unwrap_or(line);
                if !line.is_empty() {
                    found.push((start + i as u64 + 1, line.to_vec()));
                }
                end = i;
            }
            self.carry = buf[..end].to_vec();
            // found is newest first; the stack pops from the end
            found.reverse();
            self.ready = found;
        }
    }
}

/// A file of the chain, opened for backward reading: plain files as is, gzip ones decompressed (newest part).
enum Opened {
    Plain(std::fs::File),
    Mem(std::io::Cursor<Vec<u8>>),
}

fn open_chain_file(p: &Path) -> std::io::Result<(Opened, u64, u64)> {
    let meta = std::fs::metadata(p)?;
    if p.extension().is_some_and(|e| e == "gz") {
        let f = std::fs::File::open(p)?;
        let mut d = flate2::read::MultiGzDecoder::new(f);
        let mut keep: Vec<u8> = Vec::new();
        let mut buf = vec![0u8; 1 << 16];
        loop {
            let n = d.read(&mut buf)?;
            if n == 0 {
                break;
            }
            keep.extend_from_slice(&buf[..n]);
            if keep.len() > GZ_KEEP * 2 {
                let cut = keep.len() - GZ_KEEP;
                keep.drain(..cut);
            }
        }
        if keep.len() > GZ_KEEP {
            let cut = keep.len() - GZ_KEEP;
            keep.drain(..cut);
        }
        let len = keep.len() as u64;
        Ok((Opened::Mem(std::io::Cursor::new(keep)), len, meta.ino()))
    } else {
        let len = meta.len();
        Ok((Opened::Plain(std::fs::File::open(p)?), len, meta.ino()))
    }
}

/// Where a file position points: (chain index, offset). The inode follows the file through a rotation.
fn resolve_pos(chain: &[PathBuf], pos: &str) -> R<Option<(usize, u64)>> {
    let mut it = pos.strip_prefix("f:").ok_or("Invalid file position.")?.split(':');
    let idx: usize = it.next().and_then(|x| x.parse().ok()).ok_or("Invalid file position.")?;
    let ino: u64 = it.next().and_then(|x| x.parse().ok()).ok_or("Invalid file position.")?;
    let off: u64 = it.next().and_then(|x| x.parse().ok()).ok_or("Invalid file position.")?;
    let ino_of = |p: &PathBuf| std::fs::metadata(p).ok().map(|m| m.ino());
    if chain.get(idx).and_then(ino_of) == Some(ino) {
        return Ok(Some((idx, off)));
    }
    Ok(chain.iter().position(|p| ino_of(p) == Some(ino)).map(|i| (i, off)))
}

/// Turns backward lines into entries: a line with its own time starts a record; lines without one (stack traces,
/// apt output) are glued under the record they follow.
pub struct Assembler {
    pub now: i64,
    pub offset: i64,
    pub access: bool,
    /// newer lines without a time, newest first
    pending: Vec<(u64, String)>,
    /// time of the newest record already emitted (for lines that never get one)
    last_ts: Option<i64>,
    pub fallback_ts: i64,
}

impl Assembler {
    pub fn new(now: i64, offset: i64, access: bool, fallback_ts: i64) -> Self {
        Assembler { now, offset, access, pending: Vec::new(), last_ts: None, fallback_ts }
    }

    fn entry(&mut self, ts: i64, pos: u64, head: String) -> LogEntry {
        let mut msg = head;
        for (_, l) in self.pending.drain(..).rev() {
            msg.push('\n');
            msg.push_str(&l);
        }
        let msg = logs::clip(msg);
        let level = logs::level_of(&msg, self.access);
        self.last_ts = Some(ts);
        LogEntry { ts, source: String::new(), level, unit: None, message: msg, pos: Some(pos.to_string()) }
    }

    /// Feed one line (newest first); returns a finished entry when the line has a time (or too many lines piled up).
    pub fn push(&mut self, off: u64, line: &[u8]) -> Option<LogEntry> {
        let text = String::from_utf8_lossy(line).into_owned();
        match logs::parse_ts(&text, self.now, self.offset) {
            Some(ts) => Some(self.entry(ts, off, text)),
            None => {
                self.pending.push((off, text));
                if self.pending.len() >= MAX_CONTINUATION {
                    return self.flush();
                }
                None
            }
        }
    }

    /// Lines left without a record (start of the file): one entry at the oldest of them.
    pub fn flush(&mut self) -> Option<LogEntry> {
        let (off, head) = self.pending.pop()?;
        let ts = self.last_ts.unwrap_or(self.fallback_ts);
        Some(self.entry(ts, off, head))
    }
}

#[allow(clippy::too_many_arguments)]
fn file_query_sync(src: &LogSrc, m: &Matcher, since: Option<i64>, until: Option<i64>, before: Option<&str>, limit: usize, max_bytes: u64, offset: i64, now: i64) -> R<Value> {
    let path = src_path(src)?;
    file_query_at(&chain(&path), m, since, until, before, limit, max_bytes, offset, now, src.is_access())
}

#[allow(clippy::too_many_arguments)]
fn file_query_at(chain: &[PathBuf], m: &Matcher, since: Option<i64>, until: Option<i64>, before: Option<&str>, limit: usize, max_bytes: u64, offset: i64, now: i64, access: bool) -> R<Value> {
    let (mut idx, mut start) = match before {
        Some(p) => match resolve_pos(chain, p)? {
            Some(x) => (x.0, Some(x.1)),
            // the file of that position is gone (rotated away): nothing older to show
            None => return Ok(json!({ "entries": [], "exhausted": true, "scanned_bytes": 0 })),
        },
        None => (0, None),
    };
    let (mut entries, mut scanned, mut exhausted) = (Vec::new(), 0u64, false);
    'files: loop {
        let Some(p) = chain.get(idx) else {
            exhausted = true;
            break;
        };
        let (opened, len, ino) = match open_chain_file(p) {
            Ok(x) => x,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                idx += 1;
                start = None;
                continue;
            }
            Err(e) => return Err(format!("{}: {e}", p.display())),
        };
        let mtime = std::fs::metadata(p).map(|m| m.mtime() * 1000).unwrap_or(now);
        let end = start.take().unwrap_or(len).min(len);
        let mut asm = Assembler::new(now, offset, access, mtime);
        let emit = |e: LogEntry, entries: &mut Vec<LogEntry>| -> bool {
            // false = stop (older than `since`)
            if since.is_some_and(|s| e.ts < s) {
                return false;
            }
            if until.is_some_and(|u| e.ts > u) || !m.matches(&e) {
                return true;
            }
            let mut e = e;
            e.pos = e.pos.map(|o| format!("f:{idx}:{ino}:{o}"));
            entries.push(e);
            true
        };
        macro_rules! run {
            ($r:expr) => {{
                let mut lines = BackLines::new($r, end, 64 * 1024);
                loop {
                    let next = lines.next_line().map_err(|e| e.to_string())?;
                    let Some((off, line)) = next else { break };
                    if let Some(e) = asm.push(off, &line) {
                        if !emit(e, &mut entries) {
                            exhausted = true;
                            scanned += lines.read_bytes;
                            break 'files;
                        }
                        if entries.len() >= limit {
                            scanned += lines.read_bytes;
                            break 'files;
                        }
                    }
                    if scanned + lines.read_bytes >= max_bytes {
                        scanned += lines.read_bytes;
                        break 'files;
                    }
                }
                scanned += lines.read_bytes;
            }};
        }
        match opened {
            Opened::Plain(f) => run!(f),
            Opened::Mem(c) => run!(c),
        }
        if let Some(e) = asm.flush() {
            if !emit(e, &mut entries) {
                exhausted = true;
                break;
            }
            if entries.len() >= limit {
                break;
            }
        }
        idx += 1;
    }
    Ok(json!({ "entries": entries, "exhausted": exhausted, "scanned_bytes": scanned }))
}

/// New lines of the live file after `after` (`f:0:<inode>:<offset>`); follows a rotation into `.1`.
fn file_tail_sync(src: &LogSrc, after: Option<&str>, limit: usize, offset: i64, now: i64) -> R<Value> {
    let path = src_path(src)?;
    file_tail_at(&path, after, limit, offset, now, src.is_access())
}

fn file_tail_at(path: &Path, after: Option<&str>, limit: usize, offset: i64, now: i64, access: bool) -> R<Value> {
    let path = path.to_path_buf();
    let meta = match std::fs::metadata(&path) {
        Ok(m) => m,
        Err(_) => return Ok(json!({ "entries": [], "position": after.unwrap_or("f:0:0:0") })),
    };
    let Some(after) = after else {
        return Ok(json!({ "entries": [], "position": format!("f:0:{}:{}", meta.ino(), meta.len()) }));
    };
    let mut it = after.strip_prefix("f:").ok_or("Invalid file position.")?.split(':').skip(1);
    let ino: u64 = it.next().and_then(|x| x.parse().ok()).ok_or("Invalid file position.")?;
    let off: u64 = it.next().and_then(|x| x.parse().ok()).ok_or("Invalid file position.")?;
    let mut parts: Vec<(PathBuf, u64)> = Vec::new();
    if meta.ino() == ino {
        if meta.len() < off {
            parts.push((path.clone(), 0)); // truncated (copytruncate): from the start
        } else {
            parts.push((path.clone(), off));
        }
    } else {
        // rotated: the rest of the old file (now .1, or <file>-<date> with dateext), then the new one from its start
        let old = chain(&path).into_iter().skip(1).find(|p| p.extension().is_none_or(|e| e != "gz") && std::fs::metadata(p).is_ok_and(|m| m.ino() == ino));
        if let Some(old) = old {
            parts.push((old, off));
        }
        parts.push((path.clone(), 0));
    }
    let mut entries: Vec<LogEntry> = Vec::new();
    let (mut pos_ino, mut pos_off) = (meta.ino(), meta.len());
    for (p, from) in parts {
        let mut f = std::fs::File::open(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        let m = f.metadata().map_err(|e| e.to_string())?;
        let to = m.len().min(from + TAIL_BYTES);
        if to <= from {
            pos_ino = m.ino();
            pos_off = from.min(m.len());
            continue;
        }
        f.seek(SeekFrom::Start(from)).map_err(|e| e.to_string())?;
        let mut buf = vec![0u8; (to - from) as usize];
        f.read_exact(&mut buf).map_err(|e| e.to_string())?;
        // only complete lines; a partial last line waits for the next call
        let complete = buf.iter().rposition(|b| *b == b'\n').map(|i| i + 1).unwrap_or(0);
        let mut cur: Option<LogEntry> = None;
        for line in buf[..complete].split(|b| *b == b'\n') {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.is_empty() {
                continue;
            }
            let text = String::from_utf8_lossy(line).into_owned();
            match logs::parse_ts(&text, now, offset) {
                Some(ts) => {
                    if let Some(e) = cur.take() {
                        entries.push(e);
                    }
                    cur = Some(LogEntry { ts, source: String::new(), level: logs::Level::Info, unit: None, message: text, pos: None });
                }
                None => match cur.as_mut() {
                    Some(e) if e.message.len() < logs::MAX_MESSAGE => {
                        e.message.push('\n');
                        e.message.push_str(&text);
                    }
                    Some(_) => {}
                    None => cur = Some(LogEntry { ts: now, source: String::new(), level: logs::Level::Info, unit: None, message: text, pos: None }),
                },
            }
        }
        if let Some(e) = cur.take() {
            entries.push(e);
        }
        pos_ino = m.ino();
        pos_off = from + complete as u64;
    }
    for e in entries.iter_mut() {
        e.message = logs::clip(std::mem::take(&mut e.message));
        e.level = logs::level_of(&e.message, access);
    }
    if entries.len() > limit {
        let cut = entries.len() - limit;
        entries.drain(..cut);
    }
    Ok(json!({ "entries": entries, "position": format!("f:0:{pos_ino}:{pos_off}") }))
}

// ---------------------------------------------------------------- ops

#[allow(clippy::too_many_arguments)]
pub async fn query(src: LogSrc, filter: Filter, since: Option<i64>, until: Option<i64>, before: Option<String>, limit: u32, max_bytes: u64) -> R<Value> {
    let m = filter.compile()?;
    let limit = limit.clamp(1, logs::MAX_LIMIT) as usize;
    if let LogSrc::File { id } = &src {
        if let Some(sel) = file_backend(id, before.as_deref()) {
            return journal_query(&sel, &filter, &m, since, until, before.as_deref(), limit, max_bytes).await;
        }
    }
    match &src {
        LogSrc::Journal { name } => journal_query(&journal_of(name)?, &filter, &m, since, until, before.as_deref(), limit, max_bytes).await,
        _ => {
            let (offset, now) = (local_offset(), now_ms());
            tokio::task::spawn_blocking(move || file_query_sync(&src, &m, since, until, before.as_deref(), limit, max_bytes, offset, now)).await.map_err(|e| e.to_string())?
        }
    }
}

pub async fn tail(src: LogSrc, after: Option<String>, limit: u32) -> R<Value> {
    let limit = limit.clamp(1, 5000) as usize;
    if let LogSrc::File { id } = &src {
        if let Some(sel) = file_backend(id, after.as_deref()) {
            return journal_tail(&sel, after.as_deref(), limit).await;
        }
    }
    match &src {
        LogSrc::Journal { name } => journal_tail(&journal_of(name)?, after.as_deref(), limit).await,
        _ => {
            let (offset, now) = (local_offset(), now_ms());
            tokio::task::spawn_blocking(move || file_tail_sync(&src, after.as_deref(), limit, offset, now)).await.map_err(|e| e.to_string())?
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn grep_without_matches_is_not_an_error() {
        assert!(no_matches(1, "", ""));
        assert!(no_matches(1, "\n", "-- No entries --\n"));
        assert!(!no_matches(1, "", "Failed to add match 'x': Invalid argument"));
        assert!(!no_matches(2, "", ""));
        assert!(!no_matches(1, "{\"MESSAGE\":\"x\"}", ""));
    }

    fn all_lines(data: &[u8], chunk: usize) -> Vec<(u64, String)> {
        let mut b = BackLines::new(Cursor::new(data.to_vec()), data.len() as u64, chunk);
        let mut v = Vec::new();
        while let Some((o, l)) = b.next_line().unwrap() {
            v.push((o, String::from_utf8(l).unwrap()));
        }
        v
    }

    #[test]
    fn backward_lines_across_chunks() {
        let data = b"first line\nsecond\n\nthird line is longer than a chunk\r\nlast";
        let want = vec![(54u64, "last".to_string()), (19, "third line is longer than a chunk".into()), (11, "second".into()), (0, "first line".into())];
        for chunk in [16, 17, 20, 64, 4096] {
            assert_eq!(all_lines(data, chunk), want, "chunk {chunk}");
        }
        // trailing newline, offsets point at line starts
        let data = b"a\nbb\nccc\n";
        assert_eq!(all_lines(data, 16), vec![(5, "ccc".into()), (2, "bb".into()), (0, "a".into())]);
        // starting in the middle (a page boundary): only what is before
        let mut b = BackLines::new(Cursor::new(data.to_vec()), 5, 16);
        assert_eq!(b.next_line().unwrap().unwrap(), (2, b"bb".to_vec()));
        assert_eq!(b.next_line().unwrap().unwrap(), (0, b"a".to_vec()));
        assert!(b.next_line().unwrap().is_none());
        assert!(all_lines(b"", 16).is_empty());
    }

    const NOW: i64 = 1_796_450_000_000;

    #[test]
    fn continuation_lines_join_their_record() {
        let mut a = Assembler::new(NOW, 7 * 3600, false, 0);
        // read backwards: the stack trace comes before its header
        assert!(a.push(30, b"  at b()").is_none());
        assert!(a.push(20, b"  at a()").is_none());
        let e = a.push(0, b"2026/12/05 07:59:58 [error] 1#1: boom").unwrap();
        assert_eq!(e.message, "2026/12/05 07:59:58 [error] 1#1: boom\n  at a()\n  at b()");
        assert_eq!(e.level, logs::Level::Error);
        assert_eq!(e.pos.as_deref(), Some("0"));
        assert!(a.flush().is_none());
        // lines that never get a header: one entry at the newest known time
        let mut a = Assembler::new(NOW, 0, false, 42);
        a.push(10, b"orphan 2");
        a.push(0, b"orphan 1");
        let e = a.flush().unwrap();
        assert_eq!((e.ts, e.message.as_str()), (42, "orphan 1\norphan 2"));
    }

    fn write(p: &Path, s: &str) {
        std::fs::write(p, s).unwrap();
    }

    #[test]
    fn file_query_pages_and_rotation() {
        let d = crate::testutil::tempdir("logs");
        let site = d.join("shop.error.log");
        write(&PathBuf::from(format!("{}.1", site.display())), "2026/12/05 01:00:00 [error] 1#1: old one\n2026/12/05 02:00:00 [warn] 1#1: old two\n");
        write(&site, "2026/12/05 03:00:00 [error] 1#1: three\n  detail of three\n2026/12/05 04:00:00 [notice] 1#1: four\n2026/12/05 05:00:00 [error] 1#1: five\n");
        // a File source cannot point at a temp file: test the core through a fake Site path
        let query = |m: &Matcher, before: Option<&str>, limit: usize| -> Value {
            let path = site.clone();
            let chain = chain(&path);
            assert_eq!(chain.len(), 2);
            file_query_at(&chain, m, None, None, before, limit, 1 << 20, 7 * 3600, NOW, false).unwrap()
        };
        let all = Matcher::all();
        let r = query(&all, None, 2);
        let e: Vec<String> = r["entries"].as_array().unwrap().iter().map(|e| e["message"].as_str().unwrap().to_string()).collect();
        assert_eq!(e, vec!["2026/12/05 05:00:00 [error] 1#1: five", "2026/12/05 04:00:00 [notice] 1#1: four"]);
        assert_eq!(r["exhausted"], false);
        let last = r["entries"][1]["pos"].as_str().unwrap().to_string();
        let r = query(&all, Some(&last), 2);
        let e: Vec<String> = r["entries"].as_array().unwrap().iter().map(|e| e["message"].as_str().unwrap().to_string()).collect();
        assert_eq!(e, vec!["2026/12/05 03:00:00 [error] 1#1: three\n  detail of three", "2026/12/05 02:00:00 [warn] 1#1: old two"]);
        let last = r["entries"][1]["pos"].as_str().unwrap().to_string();
        assert!(last.starts_with("f:1:"), "{last}");
        let r = query(&all, Some(&last), 5);
        assert_eq!(r["entries"].as_array().unwrap().len(), 1);
        assert_eq!(r["exhausted"], true);
        // filtered: only errors
        let m = Filter { levels: vec![logs::Level::Error], ..Default::default() }.compile().unwrap();
        let r = query(&m, None, 10);
        assert_eq!(r["entries"].as_array().unwrap().len(), 3);
        // a rotation between two pages: the position follows the inode into .1
        let r = query(&all, None, 1);
        let pos = r["entries"][0]["pos"].as_str().unwrap().to_string();
        let one = PathBuf::from(format!("{}.1", site.display()));
        let two = PathBuf::from(format!("{}.2", site.display()));
        std::fs::rename(&one, &two).unwrap();
        std::fs::rename(&site, &one).unwrap();
        write(&site, "2026/12/05 06:00:00 [error] 1#1: six\n");
        let r = query(&all, Some(&pos), 1);
        assert_eq!(r["entries"][0]["message"], "2026/12/05 04:00:00 [notice] 1#1: four");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn tail_follows_appends_and_rotation() {
        let d = crate::testutil::tempdir("logtail");
        let p = d.join("x.log");
        write(&p, "2026/12/05 01:00:00 [error] 1#1: before\n");
        let src_tail = |after: Option<&str>| file_tail_at(&p, after, 100, 0, NOW, false).unwrap();
        let r = src_tail(None);
        assert!(r["entries"].as_array().unwrap().is_empty());
        let pos = r["position"].as_str().unwrap().to_string();
        let mut f = std::fs::OpenOptions::new().append(true).open(&p).unwrap();
        use std::io::Write;
        f.write_all(b"2026/12/05 02:00:00 [error] 1#1: new\n  more\n2026/12/05 03:00:00 [notice] 1#1: partial").unwrap();
        drop(f);
        let r = src_tail(Some(&pos));
        let e = r["entries"].as_array().unwrap();
        assert_eq!(e.len(), 1);
        assert_eq!(e[0]["message"], "2026/12/05 02:00:00 [error] 1#1: new\n  more");
        assert_eq!(e[0]["level"], "error");
        let pos = r["position"].as_str().unwrap().to_string();
        // rotate: the rest of the old file (.1), then the new file
        let mut f = std::fs::OpenOptions::new().append(true).open(&p).unwrap();
        f.write_all(b" done\n").unwrap();
        drop(f);
        std::fs::rename(&p, d.join("x.log.1")).unwrap();
        write(&p, "2026/12/05 04:00:00 [warn] 1#1: fresh\n");
        let r = src_tail(Some(&pos));
        let msgs: Vec<&str> = r["entries"].as_array().unwrap().iter().map(|e| e["message"].as_str().unwrap()).collect();
        assert_eq!(msgs, vec!["2026/12/05 03:00:00 [notice] 1#1: partial done", "2026/12/05 04:00:00 [warn] 1#1: fresh"]);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn rotation_names_per_family() {
        let d = crate::testutil::tempdir("logchain");
        // RHEL: logrotate dateext (plain newest, gzip older ones), newest first
        let m = d.join("messages");
        for (n, body) in [("messages", "x"), ("messages-20261123", "a"), ("messages-20261130.gz", "b"), ("messages-20261116.gz", "c"), ("messages-old", "z"), ("messages-2026113", "z")] {
            write(&d.join(n), body);
        }
        let names: Vec<String> = chain(&m).iter().map(|p| p.file_name().unwrap().to_string_lossy().into_owned()).collect();
        assert_eq!(names, ["messages", "messages-20261130.gz", "messages-20261123", "messages-20261116.gz"]);
        // Arch's nginx: compress without delaycompress → .1.gz
        let a = d.join("access.log");
        write(&a, "x");
        write(&d.join("access.log.1.gz"), "y");
        write(&d.join("access.log.2.gz"), "y");
        let names: Vec<String> = chain(&a).iter().map(|p| p.file_name().unwrap().to_string_lossy().into_owned()).collect();
        assert_eq!(names, ["access.log", "access.log.1.gz", "access.log.2.gz"]);
        // Debian: .1 wins, dated names are ignored when numbered ones exist
        let s = d.join("syslog");
        write(&s, "x");
        write(&d.join("syslog.1"), "y");
        write(&d.join("syslog-20261201"), "z");
        let names: Vec<String> = chain(&s).iter().map(|p| p.file_name().unwrap().to_string_lossy().into_owned()).collect();
        assert_eq!(names, ["syslog", "syslog.1"]);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn tail_follows_a_dateext_rotation() {
        let d = crate::testutil::tempdir("logtaildate");
        let p = d.join("secure");
        write(&p, "Dec  5 01:00:00 h sshd[1]: one\n");
        let r = file_tail_at(&p, None, 100, 0, NOW, false).unwrap();
        let pos = r["position"].as_str().unwrap().to_string();
        let mut f = std::fs::OpenOptions::new().append(true).open(&p).unwrap();
        use std::io::Write;
        f.write_all(b"Dec  5 02:00:00 h sshd[1]: two\n").unwrap();
        drop(f);
        std::fs::rename(&p, d.join("secure-20261205")).unwrap();
        write(&p, "Dec  5 03:00:00 h sshd[1]: three\n");
        let r = file_tail_at(&p, Some(&pos), 100, 0, NOW, false).unwrap();
        let msgs: Vec<&str> = r["entries"].as_array().unwrap().iter().map(|e| e["message"].as_str().unwrap()).collect();
        assert_eq!(msgs, ["Dec  5 02:00:00 h sshd[1]: two", "Dec  5 03:00:00 h sshd[1]: three"]);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn debian_file_sources_read_files() {
        // the generic Debian host of the tests: no journal twin, files as before the port
        assert_eq!(file_backend("syslog", None), None);
        assert_eq!(file_backend("auth", Some("c:x")), None);
        assert_eq!(src_path(&LogSrc::File { id: "auth".into() }).unwrap(), PathBuf::from("/var/log/auth.log"));
        assert!(src_path(&LogSrc::File { id: "pacman".into() }).is_err());
        let s = logs::FileSource { path: None, journal: Some(JournalSel::All) };
        assert_eq!(file_size(&s), Some(0));
        assert_eq!(file_size(&logs::FileSource { path: Some("/nonexistent/x.log"), journal: None }), None);
    }

    /// Needs a readable journal (run by hand: cargo test -p cockpit-agent journal_live -- --ignored).
    #[tokio::test]
    #[ignore]
    async fn journal_live() {
        let src = LogSrc::Journal { name: "kernel".into() };
        let r = query(src.clone(), Filter::default(), None, None, None, 3, 50 << 20).await.unwrap();
        let e = r["entries"].as_array().unwrap();
        assert_eq!(e.len(), 3, "{r}");
        assert!(e[0]["ts"].as_i64().unwrap() >= e[2]["ts"].as_i64().unwrap());
        let last = e[2]["pos"].as_str().unwrap().to_string();
        assert!(last.starts_with("c:"));
        let r2 = query(src.clone(), Filter::default(), None, None, Some(last.clone()), 2, 50 << 20).await.unwrap();
        let e2 = r2["entries"].as_array().unwrap();
        assert!(e2[0]["ts"].as_i64().unwrap() <= e[2]["ts"].as_i64().unwrap());
        assert_ne!(e2[0]["pos"], e[2]["pos"]);
        // plain text goes to journalctl --grep
        let r3 = query(src.clone(), Filter { q: Some("e".into()), ..Default::default() }, None, None, None, 2, 50 << 20).await.unwrap();
        assert!(r3["entries"].as_array().unwrap().iter().all(|x| x["message"].as_str().unwrap().to_lowercase().contains('e')));
        let t = tail(src, None, 10).await.unwrap();
        assert!(t["position"].as_str().unwrap().starts_with("c:") || t["position"].as_str().unwrap().starts_with("t:"));
        let s = sources().await.unwrap();
        assert_eq!(s["journal"]["kernel"], true);
    }

    #[test]
    fn units_and_escaping() {
        let units = vec!["nginx.service".to_string(), "postgresql@.service".to_string()];
        assert!(unit_matches("nginx.service", &units));
        assert!(unit_matches("postgresql@*.service", &units));
        assert!(!unit_matches("dovecot.service", &units));
        assert_eq!(regex_escape("a.b(c)-d"), r"a\.b\(c\)\-d");
        assert!(grep_unsupported("Compiled without pattern matching support"));
        assert!(sel_args(&journal_of("nginx").unwrap()).0.contains(&"nginx.service".to_string()));
        assert_eq!(sel_args(&journal_of("kernel").unwrap()), (vec!["-k".to_string()], vec![]));
        assert!(journal_of("sshd;id").is_err());
        assert_eq!(sel_args(&JournalSel::All), (vec![], vec![]));
        let any = JournalSel::Any(vec!["SYSLOG_FACILITY=4".into(), "SYSLOG_FACILITY=10".into()]);
        assert_eq!(sel_args(&any), (vec![], vec!["SYSLOG_FACILITY=4".to_string(), "+".into(), "SYSLOG_FACILITY=10".into()]));
    }
}
