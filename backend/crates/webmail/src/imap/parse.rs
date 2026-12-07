//! Generic IMAP / ManageSieve response tokenizer: atoms, quoted strings, literals, parenthesized lists, NIL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum V {
    Nil,
    Atom(String),
    Str(Vec<u8>),
    List(Vec<V>),
}

impl V {
    /// Atom or string as text (lossy UTF-8).
    pub fn text(&self) -> Option<String> {
        match self {
            V::Atom(a) => Some(a.clone()),
            V::Str(s) => Some(String::from_utf8_lossy(s).into_owned()),
            _ => None,
        }
    }
    pub fn bytes(&self) -> Option<&[u8]> {
        match self {
            V::Str(s) => Some(s),
            V::Atom(a) => Some(a.as_bytes()),
            _ => None,
        }
    }
    pub fn list(&self) -> Option<&[V]> {
        match self {
            V::List(l) => Some(l),
            _ => None,
        }
    }
    pub fn num(&self) -> Option<u64> {
        match self {
            V::Atom(a) => a.parse().ok(),
            V::Str(s) => std::str::from_utf8(s).ok()?.parse().ok(),
            _ => None,
        }
    }
    pub fn is(&self, word: &str) -> bool {
        matches!(self, V::Atom(a) if a.eq_ignore_ascii_case(word))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct ParseError(pub String);

/// Tokenizes one complete response (literals are inline: `{n}\r\n` followed by n bytes).
pub fn tokenize(input: &[u8]) -> Result<Vec<V>, ParseError> {
    let mut p = Parser { b: input, i: 0 };
    let mut out = Vec::new();
    loop {
        p.skip_ws();
        if p.i >= p.b.len() || p.b[p.i] == b'\r' || p.b[p.i] == b'\n' {
            return Ok(out);
        }
        if p.b[p.i] == b')' {
            return Err(ParseError("unbalanced )".into()));
        }
        out.push(p.value(0)?);
    }
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn skip_ws(&mut self) {
        while self.i < self.b.len() && self.b[self.i] == b' ' {
            self.i += 1;
        }
    }

    fn value(&mut self, depth: usize) -> Result<V, ParseError> {
        if depth > 64 {
            return Err(ParseError("nesting too deep".into()));
        }
        match self.b.get(self.i) {
            None => Err(ParseError("unexpected end".into())),
            Some(b'(') => {
                self.i += 1;
                let mut items = Vec::new();
                loop {
                    self.skip_ws();
                    match self.b.get(self.i) {
                        None => return Err(ParseError("unterminated list".into())),
                        Some(b')') => {
                            self.i += 1;
                            return Ok(V::List(items));
                        }
                        Some(b'\r') | Some(b'\n') => return Err(ParseError("unterminated list".into())),
                        _ => items.push(self.value(depth + 1)?),
                    }
                }
            }
            Some(b'"') => {
                self.i += 1;
                let mut s = Vec::new();
                loop {
                    match self.b.get(self.i) {
                        None | Some(b'\r') | Some(b'\n') => return Err(ParseError("unterminated string".into())),
                        Some(b'\\') => {
                            if let Some(c) = self.b.get(self.i + 1) {
                                s.push(*c);
                            }
                            self.i += 2;
                        }
                        Some(b'"') => {
                            self.i += 1;
                            return Ok(V::Str(s));
                        }
                        Some(c) => {
                            s.push(*c);
                            self.i += 1;
                        }
                    }
                }
            }
            Some(b'{') => {
                let close = self.b[self.i..].iter().position(|c| *c == b'}').ok_or_else(|| ParseError("bad literal".into()))?;
                let spec = std::str::from_utf8(&self.b[self.i + 1..self.i + close]).map_err(|_| ParseError("bad literal".into()))?;
                let n: usize = spec.trim_end_matches('+').parse().map_err(|_| ParseError("bad literal length".into()))?;
                self.i += close + 1;
                if self.b.get(self.i) == Some(&b'\r') {
                    self.i += 1;
                }
                if self.b.get(self.i) != Some(&b'\n') {
                    return Err(ParseError("literal without CRLF".into()));
                }
                self.i += 1;
                if self.i + n > self.b.len() {
                    return Err(ParseError("short literal".into()));
                }
                let s = self.b[self.i..self.i + n].to_vec();
                self.i += n;
                Ok(V::Str(s))
            }
            Some(_) => {
                let start = self.i;
                let mut bracket = 0usize;
                while let Some(&c) = self.b.get(self.i) {
                    match c {
                        b'[' => bracket += 1,
                        b']' => bracket = bracket.saturating_sub(1),
                        b' ' | b'(' | b')' if bracket == 0 => break,
                        b'\r' | b'\n' => break,
                        _ => {}
                    }
                    self.i += 1;
                }
                let atom = String::from_utf8_lossy(&self.b[start..self.i]).into_owned();
                if atom.eq_ignore_ascii_case("NIL") {
                    Ok(V::Nil)
                } else {
                    Ok(V::Atom(atom))
                }
            }
        }
    }
}

/// If the line ends with a literal announcement `{n}\r\n`, returns n.
pub fn trailing_literal(line: &[u8]) -> Option<usize> {
    let l = line.strip_suffix(b"\r\n").or_else(|| line.strip_suffix(b"\n"))?;
    let l = l.strip_suffix(b"}")?;
    let open = l.iter().rposition(|c| *c == b'{')?;
    let spec = std::str::from_utf8(&l[open + 1..]).ok()?;
    spec.trim_end_matches('+').parse().ok()
}

/// Encodes a string argument: atom-safe quoted string, or a literal when it has 8-bit, CR/LF or is long.
/// Returns (text, Some(literal bytes)) for literals.
pub fn needs_literal(s: &[u8]) -> bool {
    s.len() > 1000 || s.iter().any(|c| *c >= 0x80 || *c == b'\r' || *c == b'\n' || *c == 0)
}

pub fn quote(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() + 2);
    out.push(b'"');
    for c in s {
        if *c == b'"' || *c == b'\\' {
            out.push(b'\\');
        }
        out.push(*c);
    }
    out.push(b'"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fetch_response() {
        let raw = b"* 12 FETCH (UID 5 FLAGS (\\Seen $Forwarded) BODY[HEADER.FIELDS (FROM SUBJECT)] {13}\r\nFrom: a@b.c\r\n BODY[TEXT]<0> \"hi \\\"x\\\"\" INTERNALDATE \"17-Jul-1996 02:44:25 -0700\" X NIL)\r\n";
        let t = tokenize(raw).unwrap();
        assert_eq!(t[0], V::Atom("*".into()));
        assert_eq!(t[1].num(), Some(12));
        assert!(t[2].is("FETCH"));
        let l = t[3].list().unwrap();
        assert!(l[0].is("UID"));
        assert_eq!(l[1].num(), Some(5));
        assert_eq!(l[3], V::List(vec![V::Atom("\\Seen".into()), V::Atom("$Forwarded".into())]));
        assert_eq!(l[4], V::Atom("BODY[HEADER.FIELDS (FROM SUBJECT)]".into()));
        assert_eq!(l[5].bytes().unwrap(), b"From: a@b.c\r\n");
        assert_eq!(l[6], V::Atom("BODY[TEXT]<0>".into()));
        assert_eq!(l[7].text().unwrap(), "hi \"x\"");
        assert_eq!(l[11], V::Nil);
    }

    #[test]
    fn threads_and_literals() {
        let t = tokenize(b"* THREAD (2)(3 6 (4 23)(44 7 96))\r\n").unwrap();
        assert_eq!(t.len(), 4);
        assert_eq!(trailing_literal(b"* 1 FETCH (BODY[] {42}\r\n"), Some(42));
        assert_eq!(trailing_literal(b"* OK done\r\n"), None);
        assert!(tokenize(b"* (unterminated\r\n").is_err());
        assert!(needs_literal("é".as_bytes()));
        assert_eq!(quote(b"a\"b"), b"\"a\\\"b\"");
    }
}
