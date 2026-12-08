//! Archives the file managers unpack (website files and container files): which formats, and the checks on an
//! archive's listing before anything is extracted. Archives come from users (uploads, containers): an entry that
//! points outside the target folder (absolute path, `..`), a link (a later entry could be written through it) or a
//! device/fifo/socket is refused, and so is an archive whose content is bigger than the limit (zip bombs).

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Zip,
    SevenZ,
    Tar,
}

/// Container file manager: archives above this are not extracted (checked by the API from Docker's stat, and the
/// agent stops copying past it).
pub const CONTAINER_EXTRACT_MAX_ARCHIVE: u64 = 4 << 30;

pub const SUPPORTED: &str = ".zip, .7z, .tar, .tar.gz, .tgz, .tar.bz2, .tar.xz, .tar.zst";

pub fn kind(name: &str) -> Option<Kind> {
    let n = name.to_ascii_lowercase();
    if n.ends_with(".zip") {
        Some(Kind::Zip)
    } else if n.ends_with(".7z") {
        Some(Kind::SevenZ)
    } else if [".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar.zst"].iter().any(|e| n.ends_with(e)) {
        Some(Kind::Tar)
    } else {
        None
    }
}

/// What a checked listing contains.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Summary {
    pub entries: u64,
    /// uncompressed bytes (0 when the listing does not tell)
    pub bytes: u64,
}

/// An entry name that would land outside the target folder.
pub fn unsafe_path(p: &str) -> bool {
    p.is_empty() || p.starts_with('/') || p.starts_with('\\') || p.contains('\0') || p.split(['/', '\\']).any(|c| c == "..")
}

fn refuse_type(first: u8, path: &str) -> Result<(), String> {
    match first {
        b'l' | b'h' => Err(format!("The archive contains a link ({path}): not extracted.")),
        b'c' | b'b' | b'p' | b's' => Err(format!("The archive contains a special file ({path}): not extracted.")),
        _ => Ok(()),
    }
}

fn limit(s: &Summary, max_bytes: u64) -> Result<(), String> {
    if s.entries == 0 {
        return Err("The archive is empty or could not be read.".into());
    }
    if max_bytes > 0 && s.bytes > max_bytes {
        return Err(format!("The archive unpacks to {} MB, more than the {} MB allowed here.", s.bytes / 1_048_576, max_bytes / 1_048_576));
    }
    Ok(())
}

/// 7-Zip options that make it read a `.7z` as 7z only (listing and extraction alike): without them 7-Zip guesses
/// the format from the content, and a tar or WIM named .7z could bring links the 7z listing check does not see
/// (security review L1).
pub const SEVENZIP_TYPE: &str = "-t7z";

/// `7z l -slt -ba -t7z` (7-Zip 16.02 … 26.x): blocks of `Key = value` lines. Every entry must carry its
/// `Attributes` (the unix mode is checked there); a `Symbolic Link` / `Hard Link` field refuses the archive.
pub fn check_7z(text: &str, max_bytes: u64) -> Result<Summary, String> {
    let mut s = Summary::default();
    for block in text.split("\n\n") {
        let (mut path, mut attr, mut size) = (None, None, 0u64);
        let mut link = false;
        for l in block.lines() {
            if let Some(v) = l.strip_prefix("Path = ") {
                path = Some(v);
            } else if let Some(v) = l.strip_prefix("Attributes =") {
                attr = Some(v.trim());
            } else if let Some(v) = l.strip_prefix("Size = ") {
                size = v.trim().parse().unwrap_or(0);
            } else if let Some((k, v)) = l.split_once(" = ").or_else(|| l.strip_suffix(" =").map(|k| (k, ""))) {
                if (k == "Symbolic Link" || k == "Hard Link" || k == "Link") && !v.trim().is_empty() {
                    link = true;
                }
            }
        }
        let Some(path) = path else { continue };
        s.entries += 1;
        s.bytes = s.bytes.saturating_add(size);
        if unsafe_path(path) {
            return Err(format!("The archive contains an unsafe path ({path}): not extracted."));
        }
        if link {
            return Err(format!("The archive contains a link ({path}): not extracted."));
        }
        let Some(attr) = attr else {
            return Err(format!("The archive does not say what {path} is (no attributes): not extracted."));
        };
        // "A lrwxrwxrwx" / "A_ lrwxrwxrwx" (p7zip): the unix mode follows the Windows attributes
        if let Some(m) = attr.split_whitespace().find(|w| w.len() == 10 && w.chars().skip(1).all(|c| "rwxsStT-".contains(c))) {
            refuse_type(m.as_bytes()[0], path)?;
        }
    }
    limit(&s, max_bytes)?;
    Ok(s)
}

/// `unzip -Z1` (names, one per line) and `unzip -Zl` (the long listing: mode first, size 4th, summary last).
pub fn check_zip(names: &str, long: &str, max_bytes: u64) -> Result<Summary, String> {
    let mut s = Summary::default();
    for n in names.lines().filter(|l| !l.is_empty()) {
        s.entries += 1;
        if unsafe_path(n) {
            return Err(format!("The archive contains an unsafe path ({n}): not extracted."));
        }
    }
    for l in long.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        // "-rw-r--r--  3.0 unx  12 tx  8 defN 26-Dec-08 10:00 name" (zip from unix); others start with the kind too
        if f.len() >= 4 && f[0].len() == 10 && f[0].chars().skip(1).all(|c| "rwxsStT-".contains(c)) {
            refuse_type(f[0].as_bytes()[0], f.get(f.len().saturating_sub(1)).copied().unwrap_or(""))?;
            s.bytes = s.bytes.saturating_add(f[3].parse().unwrap_or(0));
        }
    }
    limit(&s, max_bytes)?;
    Ok(s)
}

/// `tar -tvf --numeric-owner` (GNU tar): "drwxr-xr-x 0/0 0 2026-12-08 10:00 name" (links "name -> target").
pub fn check_tar(verbose: &str, max_bytes: u64) -> Result<Summary, String> {
    let mut s = Summary::default();
    for l in verbose.lines().filter(|l| !l.is_empty()) {
        // the first columns are padded with runs of spaces: split on whitespace, the name is taken apart below
        let mut it = l.split_whitespace();
        let mode = it.next().unwrap_or("");
        let _owner = it.next();
        let size: u64 = it.next().and_then(|x| x.parse().ok()).unwrap_or(0);
        // the name is what follows the date and time
        let name = tar_name(l);
        s.entries += 1;
        s.bytes = s.bytes.saturating_add(size);
        refuse_type(mode.as_bytes().first().copied().unwrap_or(b'-'), name)?;
        if unsafe_path(name.trim_start_matches("./")) && name != "./" {
            return Err(format!("The archive contains an unsafe path ({name}): not extracted."));
        }
    }
    limit(&s, max_bytes)?;
    Ok(s)
}

/// The name column of a GNU tar verbose line (after "mode owner size date time").
fn tar_name(l: &str) -> &str {
    let mut rest = l;
    for _ in 0..5 {
        rest = rest.trim_start();
        rest = rest.find(char::is_whitespace).map(|i| &rest[i..]).unwrap_or("");
    }
    rest.trim_start()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds() {
        assert_eq!(kind("a.ZIP"), Some(Kind::Zip));
        assert_eq!(kind("backup.7Z"), Some(Kind::SevenZ));
        assert_eq!(kind("x.tar.zst"), Some(Kind::Tar));
        assert_eq!(kind("x.tgz"), Some(Kind::Tar));
        assert_eq!(kind("x.gz"), None);
        assert_eq!(kind("x.rar"), None);
    }

    #[test]
    fn sevenzip() {
        // real `7z l -slt -ba` output (7-Zip 21.07 … 26.06 print the same fields)
        let ok = "Path = d\nFolder = +\nSize = 0\nAttributes = D drwxr-xr-x\n\nPath = d/a.txt\nSize = 3\nAttributes = A -rw-r--r--\n";
        assert_eq!(check_7z(ok, 0), Ok(Summary { entries: 2, bytes: 3 }));
        let link = format!("{ok}\nPath = lnk\nAttributes = A lrwxrwxrwx\n");
        assert!(check_7z(&link, 0).unwrap_err().contains("link"));
        // p7zip 16.02 (EPEL 8) prints the Windows part as "A_" / "D_"
        assert!(check_7z("Path = d\nAttributes = D_ drwxr-xr-x\n\nPath = lnk\nAttributes = A_ lrwxrwxrwx\n", 0).unwrap_err().contains("link"));
        assert!(check_7z("Path = d/a.txt\nAttributes = A_ -rw-r--r--\n", 0).is_ok());
        for bad in ["../x", "a/../../etc/passwd", "/etc/cron.d/x", "a\\..\\b"] {
            assert!(check_7z(&format!("Path = {bad}\nAttributes = A -rw-r--r--\n"), 0).unwrap_err().contains("unsafe path"), "{bad}");
        }
        assert!(check_7z("Path = dev\nAttributes = A crw-rw-rw-\n", 0).unwrap_err().contains("special"));
        assert!(check_7z("Path = docs\\readme.txt\nAttributes = A\n", 0).is_ok());
        assert!(check_7z("Path = ..hidden/x\nAttributes = A -rw-r--r--\n", 0).is_ok());
        assert!(check_7z("", 0).is_err());
        assert!(check_7z("Path = big\nSize = 5000000000\nAttributes = A -rw-r--r--\n", 1 << 30).unwrap_err().contains("more than"));
        // security review L1: link fields, and entries that hide their type
        assert!(check_7z("Path = a\nAttributes = A\nSymbolic Link = /etc/shadow\n", 0).unwrap_err().contains("link"));
        assert!(check_7z("Path = a\nAttributes = A\nHard Link = b\n", 0).unwrap_err().contains("link"));
        assert!(check_7z("Path = a\nSize = 3\n", 0).unwrap_err().contains("no attributes"));
        assert!(check_7z("Path = a\nAttributes = A\nSymbolic Link = \n", 0).is_ok());
    }

    #[test]
    fn zip() {
        // real `unzip -Z1` / `unzip -Zl` output (UnZip 6.00)
        let names = "d/\nd/a.txt\n";
        let long = "Archive:  t.zip\nZip file size: 300 bytes, number of entries: 2\ndrwxr-xr-x  3.0 unx        0 bx        0 stor 26-Dec-08 10:00 d/\n-rw-r--r--  3.0 unx        3 tx        5 defN 26-Dec-08 10:00 d/a.txt\n2 files, 3 bytes uncompressed, 5 bytes compressed:  -66.7%\n";
        assert_eq!(check_zip(names, long, 0), Ok(Summary { entries: 2, bytes: 3 }));
        let ln = "lrwxrwxrwx  3.0 unx       11 bx       11 stor 26-Dec-08 10:00 lnk\n";
        assert!(check_zip("lnk\n", ln, 0).unwrap_err().contains("link"));
        assert!(check_zip("../evil.php\n", "", 0).unwrap_err().contains("unsafe path"));
        // a zip made on Windows has no unix mode: names still checked
        assert!(check_zip("a.txt\n", "-rw-a--     2.0 fat        3 tx        5 defN 26-Dec-08 10:00 a.txt\n", 0).is_ok());
        assert!(check_zip("a\n", "-rw-r--r--  3.0 unx 900000000 tx 5 defN 26-Dec-08 10:00 a\n", 1 << 20).unwrap_err().contains("more than"));
    }

    #[test]
    fn tar() {
        // real `tar -tvf --numeric-owner` output (GNU tar 1.34)
        let ok = "drwxr-xr-x 1000/1000 0 2026-12-08 10:00 d/\n-rw-r--r-- 1000/1000 3 2026-12-08 10:00 d/a b.txt\n";
        assert_eq!(check_tar(ok, 0), Ok(Summary { entries: 2, bytes: 3 }));
        assert!(check_tar("lrwxrwxrwx 0/0 0 2026-12-08 10:00 lnk -> /etc/passwd\n", 0).unwrap_err().contains("link"));
        assert!(check_tar("hrw-r--r-- 0/0 0 2026-12-08 10:00 b link to a\n", 0).unwrap_err().contains("link"));
        assert!(check_tar("-rw-r--r-- 0/0 3 2026-12-08 10:00 ../../x\n", 0).unwrap_err().contains("unsafe path"));
        assert!(check_tar("-rw-r--r-- 0/0 3 2026-12-08 10:00 /etc/x\n", 0).unwrap_err().contains("unsafe path"));
        assert!(check_tar("crw-r--r-- 0/0 0 2026-12-08 10:00 null\n", 0).unwrap_err().contains("special"));
        assert!(check_tar("drwxr-xr-x 0/0 0 2026-12-08 10:00 ./\n-rw-r--r-- 0/0 3 2026-12-08 10:00 ./a\n", 0).is_ok());
        assert_eq!(tar_name("-rw-r--r-- 0/0 3 2026-12-08 10:00 my file.txt"), "my file.txt");
        // real GNU tar 1.34 lines: columns padded with many spaces
        let real = "drwxr-xr-x 0/0               0 2026-12-08 04:58 d/\n-rw-r--r-- 0/0         7000000 2026-12-08 04:58 d/a b.txt\n";
        assert_eq!(check_tar(real, 0), Ok(Summary { entries: 2, bytes: 7_000_000 }));
        assert!(check_tar(real, 1_000_000).unwrap_err().contains("more than"));
        assert!(check_tar("lrwxrwxrwx 0/0               0 2026-12-08 04:58 lnk -> /etc/passwd\n", 0).unwrap_err().contains("link"));
        assert!(check_tar("hrw-r--r-- 0/0               0 2026-12-08 04:58 hard link to d/a b.txt\n", 0).unwrap_err().contains("link"));
    }
}
