//! nginx config tokenizer and parser (ported from NeximusAgentCoder src/netops/nginxconf.rs, std only): keeps byte
//! offsets and lines. Used to validate tenant rewrite snippets and to read aaPanel vhost files during migration.

/// One directive: `name args;` or `name args { children }`. Offsets are byte positions in the parsed text.
#[derive(Debug, Clone, PartialEq)]
pub struct Node {
    pub name: String,
    /// the arguments without their quotes
    pub args: Vec<String>,
    /// where the name starts
    pub start: usize,
    /// just after the closing `;` or `}`
    pub end: usize,
    /// 1-based line of the name
    pub line: usize,
    pub children: Option<Vec<Node>>,
}

impl Node {
    pub fn block(&self) -> &[Node] {
        self.children.as_deref().unwrap_or(&[])
    }

    pub fn find<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Node> + 'a {
        self.block().iter().filter(move |n| n.name == name)
    }

    pub fn arg(&self, i: usize) -> &str {
        self.args.get(i).map(String::as_str).unwrap_or("")
    }
}

struct Lexer<'a> {
    b: &'a [u8],
    i: usize,
    line: usize,
}

#[derive(Debug, PartialEq)]
enum Tok {
    Word(String, usize, usize),
    Semi(usize),
    Open(usize),
    Close(usize),
    End,
}

impl<'a> Lexer<'a> {
    fn new(text: &'a str) -> Lexer<'a> {
        Lexer { b: text.as_bytes(), i: 0, line: 1 }
    }

    fn bump(&mut self) -> u8 {
        let c = self.b[self.i];
        if c == b'\n' {
            self.line += 1;
        }
        self.i += 1;
        c
    }

    fn skip_space(&mut self) {
        while self.i < self.b.len() {
            let c = self.b[self.i];
            if c == b'#' {
                while self.i < self.b.len() && self.b[self.i] != b'\n' {
                    self.i += 1;
                }
            } else if c.is_ascii_whitespace() {
                self.bump();
            } else {
                break;
            }
        }
    }

    fn next(&mut self) -> Result<(Tok, usize), String> {
        self.skip_space();
        let line = self.line;
        if self.i >= self.b.len() {
            return Ok((Tok::End, line));
        }
        let start = self.i;
        match self.b[self.i] {
            b';' => {
                self.i += 1;
                return Ok((Tok::Semi(start), line));
            }
            b'{' => {
                self.i += 1;
                return Ok((Tok::Open(start), line));
            }
            b'}' => {
                self.i += 1;
                return Ok((Tok::Close(start), line));
            }
            q @ (b'"' | b'\'') => {
                self.i += 1;
                let mut v = Vec::new();
                loop {
                    if self.i >= self.b.len() {
                        return Err(format!("a quote opened on line {line} is not closed"));
                    }
                    let c = self.bump();
                    if c == b'\\' && self.i < self.b.len() {
                        let n = self.bump();
                        if n != q && n != b'\\' {
                            v.push(b'\\');
                        }
                        v.push(n);
                    } else if c == q {
                        break;
                    } else {
                        v.push(c);
                    }
                }
                return Ok((Tok::Word(String::from_utf8_lossy(&v).into_owned(), start, self.i), line));
            }
            _ => {}
        }
        let mut v = Vec::new();
        while self.i < self.b.len() {
            let c = self.b[self.i];
            if c.is_ascii_whitespace() || c == b';' || c == b'}' {
                break;
            }
            if c == b'{' {
                // "${name}" is a variable inside a word, not a block
                if v.last() == Some(&b'$') {
                    while self.i < self.b.len() && self.b[self.i] != b'}' {
                        v.push(self.bump());
                    }
                    if self.i < self.b.len() {
                        v.push(self.bump());
                    }
                    continue;
                }
                break;
            }
            if c == b'\\' && self.i + 1 < self.b.len() {
                v.push(self.bump());
            }
            v.push(self.bump());
        }
        Ok((Tok::Word(String::from_utf8_lossy(&v).into_owned(), start, self.i), line))
    }

    /// The body of a `*_by_lua_block { ... }` (already past its `{`): Lua, whose strings, long brackets and
    /// comments may hold braces. Returns the offset of the closing `}`.
    fn lua_body(&mut self) -> Result<usize, String> {
        let open_line = self.line;
        let mut depth = 0usize;
        while self.i < self.b.len() {
            let c = self.b[self.i];
            match c {
                b'-' if self.b.get(self.i + 1) == Some(&b'-') => {
                    self.i += 2;
                    if let Some(level) = self.long_open() {
                        self.long_close(level)?;
                    } else {
                        while self.i < self.b.len() && self.b[self.i] != b'\n' {
                            self.i += 1;
                        }
                    }
                }
                b'[' => {
                    if let Some(level) = self.long_open() {
                        self.long_close(level)?;
                    } else {
                        self.i += 1;
                    }
                }
                b'"' | b'\'' => {
                    self.i += 1;
                    loop {
                        if self.i >= self.b.len() {
                            return Err(format!("a Lua string in the block of line {open_line} is not closed"));
                        }
                        let d = self.bump();
                        if d == b'\\' && self.i < self.b.len() {
                            self.bump();
                        } else if d == c || d == b'\n' {
                            break;
                        }
                    }
                }
                b'{' => {
                    depth += 1;
                    self.i += 1;
                }
                b'}' => {
                    if depth == 0 {
                        let at = self.i;
                        self.i += 1;
                        return Ok(at);
                    }
                    depth -= 1;
                    self.i += 1;
                }
                _ => {
                    self.bump();
                }
            }
        }
        Err(format!("the Lua block of line {open_line} is not closed"))
    }

    /// At `[`, `[[` or `[==[`: the level of a long bracket (and moves past it), else None (stays).
    fn long_open(&mut self) -> Option<usize> {
        if self.b.get(self.i) != Some(&b'[') {
            return None;
        }
        let mut j = self.i + 1;
        while self.b.get(j) == Some(&b'=') {
            j += 1;
        }
        if self.b.get(j) == Some(&b'[') {
            let level = j - self.i - 1;
            self.i = j + 1;
            return Some(level);
        }
        None
    }

    fn long_close(&mut self, level: usize) -> Result<(), String> {
        let close: Vec<u8> = std::iter::once(b']').chain(std::iter::repeat_n(b'=', level)).chain(std::iter::once(b']')).collect();
        while self.i < self.b.len() {
            if self.b[self.i..].starts_with(&close) {
                for _ in 0..close.len() {
                    self.bump();
                }
                return Ok(());
            }
            self.bump();
        }
        Err("a Lua long string or comment is not closed".into())
    }
}

/// Parses config text into directives (comments are skipped; the offsets keep them in the text).
pub fn parse(text: &str) -> Result<Vec<Node>, String> {
    let mut lx = Lexer::new(text);
    let (nodes, closed) = parse_block(&mut lx, 0)?;
    if closed.is_some() {
        return Err(format!("unexpected \"}}\" on line {}", lx.line));
    }
    Ok(nodes)
}

fn parse_block(lx: &mut Lexer, depth: usize) -> Result<(Vec<Node>, Option<usize>), String> {
    if depth > 50 {
        return Err("blocks are nested too deep".into());
    }
    let mut out = Vec::new();
    loop {
        let (tok, line) = lx.next()?;
        let (name, start) = match tok {
            Tok::End => {
                if depth > 0 {
                    return Err("a block is not closed (\"}\" missing at the end)".into());
                }
                return Ok((out, None));
            }
            Tok::Close(at) => return Ok((out, Some(at))),
            Tok::Semi(_) => return Err(format!("unexpected \";\" on line {line}")),
            Tok::Open(_) => return Err(format!("unexpected \"{{\" on line {line}")),
            Tok::Word(w, s, _) => (w, s),
        };
        let mut args = Vec::new();
        loop {
            let (t, l) = lx.next()?;
            match t {
                Tok::Word(w, _, _) => args.push(w),
                Tok::Semi(at) => {
                    out.push(Node { name, args, start, end: at + 1, line, children: None });
                    break;
                }
                Tok::Open(_) => {
                    if name.ends_with("_by_lua_block") {
                        let close = lx.lua_body()?;
                        out.push(Node { name, args, start, end: close + 1, line, children: Some(vec![]) });
                    } else {
                        let (children, closed) = parse_block(lx, depth + 1)?;
                        let Some(close) = closed else { return Err(format!("the block \"{name}\" of line {line} is not closed")) };
                        out.push(Node { name, args, start, end: close + 1, line, children: Some(children) });
                    }
                    break;
                }
                Tok::Close(_) => return Err(format!("\"{name}\" on line {line} ends without \";\" (line {l})")),
                Tok::End => return Err(format!("\"{name}\" on line {line} ends without \";\"")),
            }
        }
    }
}

// ---------- nginx -T ----------

