//! SQL console helpers: statement splitting (quotes, comments, PostgreSQL dollar quoting, MySQL DELIMITER) and
//! the mapping of result cells to JSON (after NeximusAgentCoder src/sql: ints and floats as numbers, decimals and
//! dates as text, binary as 0x hex, long text cut).
use serde_json::Value;

pub const MAX_TEXT: usize = 200_000;
pub const MAX_BIN: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialect {
    MySql,
    Postgres,
}

/// Split a script into statements (without the delimiters). Empty statements and comment-only pieces are dropped.
pub fn split(sql: &str, dialect: Dialect) -> Vec<String> {
    let mut out = Vec::new();
    let mut delim = ";".to_string();
    let chars: Vec<char> = sql.chars().collect();
    let mut cur = String::new();
    let mut i = 0;
    let n = chars.len();
    let at_line_start = |cur: &str| cur.trim().is_empty();

    while i < n {
        let c = chars[i];
        // MySQL client command: DELIMITER xx (only at the start of a statement)
        if dialect == Dialect::MySql && at_line_start(&cur) && (c == 'D' || c == 'd') {
            let rest: String = chars[i..].iter().take(10).collect();
            if rest.to_ascii_uppercase().starts_with("DELIMITER ") {
                let mut j = i + 10;
                let mut word = String::new();
                while j < n && chars[j] != '\n' {
                    word.push(chars[j]);
                    j += 1;
                }
                let w = word.trim();
                if !w.is_empty() {
                    delim = w.to_string();
                }
                cur.clear();
                i = j;
                continue;
            }
        }
        // comments
        if c == '-' && i + 1 < n && chars[i + 1] == '-' || (dialect == Dialect::MySql && c == '#') {
            while i < n && chars[i] != '\n' {
                cur.push(chars[i]);
                i += 1;
            }
            continue;
        }
        if c == '/' && i + 1 < n && chars[i + 1] == '*' {
            cur.push_str("/*");
            i += 2;
            while i < n && !(chars[i] == '*' && i + 1 < n && chars[i + 1] == '/') {
                cur.push(chars[i]);
                i += 1;
            }
            if i < n {
                cur.push_str("*/");
                i += 2;
            }
            continue;
        }
        // quoted strings and identifiers
        if c == '\'' || c == '"' || (c == '`' && dialect == Dialect::MySql) {
            cur.push(c);
            i += 1;
            while i < n {
                let d = chars[i];
                cur.push(d);
                i += 1;
                if d == '\\' && dialect == Dialect::MySql && c != '`' && i < n {
                    cur.push(chars[i]);
                    i += 1;
                    continue;
                }
                if d == c {
                    // doubled quote = escaped
                    if i < n && chars[i] == c {
                        cur.push(c);
                        i += 1;
                        continue;
                    }
                    break;
                }
            }
            continue;
        }
        // PostgreSQL dollar quoting: $$...$$ or $tag$...$tag$
        if c == '$' && dialect == Dialect::Postgres {
            let mut j = i + 1;
            while j < n && (chars[j].is_ascii_alphanumeric() || chars[j] == '_') {
                j += 1;
            }
            let tag_ok = j < n && chars[j] == '$' && !(i + 1 < j && chars[i + 1].is_ascii_digit());
            if tag_ok {
                let tag: String = chars[i..=j].iter().collect();
                cur.push_str(&tag);
                i = j + 1;
                let tag_chars: Vec<char> = tag.chars().collect();
                loop {
                    if i >= n {
                        break;
                    }
                    if chars[i] == '$' && chars[i..].starts_with(&tag_chars) {
                        cur.push_str(&tag);
                        i += tag_chars.len();
                        break;
                    }
                    cur.push(chars[i]);
                    i += 1;
                }
                continue;
            }
        }
        // delimiter
        let dchars: Vec<char> = delim.chars().collect();
        if chars[i..].starts_with(&dchars) {
            push_stmt(&mut out, &cur);
            cur.clear();
            i += dchars.len();
            continue;
        }
        cur.push(c);
        i += 1;
    }
    push_stmt(&mut out, &cur);
    out
}

fn push_stmt(out: &mut Vec<String>, s: &str) {
    let t = s.trim();
    if t.is_empty() || only_comments(t) {
        return;
    }
    out.push(t.to_string());
}

fn only_comments(s: &str) -> bool {
    let mut rest = s.trim();
    loop {
        if rest.is_empty() {
            return true;
        }
        if rest.starts_with("--") || rest.starts_with('#') {
            match rest.find('\n') {
                Some(p) => rest = rest[p + 1..].trim_start(),
                None => return true,
            }
        } else if rest.starts_with("/*") {
            // MySQL executable comments /*! ... */ are statements
            if rest.starts_with("/*!") {
                return false;
            }
            match rest.find("*/") {
                Some(p) => rest = rest[p + 2..].trim_start(),
                None => return true,
            }
        } else {
            return false;
        }
    }
}

fn is_int(ty: &str) -> bool {
    let base = ty.split_whitespace().next().unwrap_or("");
    matches!(base, "TINYINT" | "SMALLINT" | "MEDIUMINT" | "INT" | "INTEGER" | "BIGINT" | "YEAR" | "INT2" | "INT4" | "INT8" | "OID")
}

fn is_float(ty: &str) -> bool {
    let base = ty.split_whitespace().next().unwrap_or("");
    matches!(base, "FLOAT" | "DOUBLE" | "REAL" | "FLOAT4" | "FLOAT8")
}

/// MySQL types whose values are bytes, shown as hex.
pub fn is_binary(ty: &str) -> bool {
    matches!(ty, "BLOB" | "TINYBLOB" | "MEDIUMBLOB" | "LONGBLOB" | "BINARY" | "VARBINARY" | "GEOMETRY" | "BIT")
}

/// A text cell (text protocol) of SQL type `ty` as JSON.
pub fn text_cell(ty: &str, text: String) -> Value {
    let ty = ty.to_ascii_uppercase();
    if is_int(&ty) {
        if let Ok(i) = text.trim().parse::<i64>() {
            return Value::from(i);
        }
    } else if is_float(&ty) {
        if let Ok(f) = text.trim().parse::<f64>() {
            if let Some(n) = serde_json::Number::from_f64(f) {
                return Value::Number(n);
            }
        }
    } else if ty == "BOOL" || ty == "BOOLEAN" {
        match text.as_str() {
            "t" | "true" => return Value::Bool(true),
            "f" | "false" => return Value::Bool(false),
            _ => {}
        }
    }
    if text.chars().count() > MAX_TEXT {
        let cut: String = text.chars().take(MAX_TEXT).collect();
        return Value::String(format!("{cut}…"));
    }
    Value::String(text)
}

/// A binary cell as "0x…" (the first MAX_BIN bytes).
pub fn bin_cell(bytes: &[u8]) -> Value {
    let shown = &bytes[..bytes.len().min(MAX_BIN)];
    let mut s = format!("0x{}", hex::encode_upper(shown));
    if bytes.len() > MAX_BIN {
        s.push_str(&format!("… ({} bytes)", bytes.len()));
    }
    Value::String(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits() {
        let s = split("select 1; select ';' ; -- c;\nselect \"a;b\"; /* x; */ select 2;", Dialect::MySql);
        assert_eq!(s.len(), 4, "{s:?}");
        assert_eq!(s[1], "select ';'");
        let s = split("create function f() returns int as $$ begin return 1; end; $$ language plpgsql; select 1", Dialect::Postgres);
        assert_eq!(s.len(), 2, "{s:?}");
        let s = split("DELIMITER //\nCREATE PROCEDURE p() BEGIN SELECT 1; END//\nDELIMITER ;\nSELECT 2;", Dialect::MySql);
        assert_eq!(s.len(), 2, "{s:?}");
        assert!(s[0].contains("SELECT 1;"));
        let s = split("select 'it''s; fine'; select 'a\\';b'", Dialect::MySql);
        assert_eq!(s.len(), 2, "{s:?}");
        assert!(split("-- only a comment\n/* and this */", Dialect::Postgres).is_empty());
        assert_eq!(split("/*!40101 SET NAMES utf8 */;", Dialect::MySql).len(), 1);
        assert_eq!(split("select $1::int; select 2", Dialect::Postgres).len(), 2);
    }

    #[test]
    fn cells() {
        assert_eq!(text_cell("INT", "42".into()), Value::from(42));
        assert_eq!(text_cell("BIGINT UNSIGNED", "7".into()), Value::from(7));
        assert_eq!(text_cell("DOUBLE", "1.5".into()), serde_json::json!(1.5));
        assert_eq!(text_cell("DECIMAL", "1.50".into()), Value::from("1.50"));
        assert_eq!(text_cell("BOOL", "t".into()), Value::Bool(true));
        assert_eq!(text_cell("TIMESTAMPTZ", "2026-01-01 00:00:00+00".into()), Value::from("2026-01-01 00:00:00+00"));
        assert_eq!(bin_cell(&[0xde, 0xad]), Value::from("0xDEAD"));
    }
}
