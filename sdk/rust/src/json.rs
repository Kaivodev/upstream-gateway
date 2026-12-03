//! Strict integer-only JSON objects, retaining each signed value's original bytes.
use std::{collections::BTreeMap, fmt::Write};

pub struct Value<'a> {
    raw: &'a [u8],
    kind: Kind<'a>,
}
enum Kind<'a> {
    Literal,
    String(String),
    Object(BTreeMap<String, Value<'a>>),
    Array(Vec<Value<'a>>),
}

impl<'a> Value<'a> {
    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }
    pub fn string(&self) -> Option<&str> {
        if let Kind::String(s) = &self.kind {
            Some(s)
        } else {
            None
        }
    }
    pub fn array(&self) -> Option<&[Self]> {
        if let Kind::Array(a) = &self.kind {
            Some(a)
        } else {
            None
        }
    }
    pub fn pointer(&self, pointer: &str) -> Option<&Self> {
        if pointer.is_empty() {
            return Some(self);
        }
        let mut node = self;
        for token in pointer.strip_prefix('/')?.split('/') {
            let mut name = String::new();
            let mut chars = token.chars();
            while let Some(c) = chars.next() {
                name.push(if c == '~' {
                    match chars.next()? {
                        '0' => '~',
                        '1' => '/',
                        _ => return None,
                    }
                } else {
                    c
                });
            }
            node = match &node.kind {
                Kind::Object(map) => map.get(&name)?,
                Kind::Array(a)
                    if name == "0"
                        || !name.starts_with('0') && name.bytes().all(|b| b.is_ascii_digit()) =>
                {
                    a.get(name.parse::<usize>().ok()?)?
                }
                _ => return None,
            };
        }
        Some(node)
    }
    pub fn canonical(&self) -> String {
        let mut out = String::new();
        self.write(&mut out);
        out
    }
    fn write(&self, out: &mut String) {
        match &self.kind {
            Kind::Literal => out.push_str(std::str::from_utf8(self.raw).unwrap()),
            Kind::String(s) => quote(s, out),
            Kind::Array(a) => {
                out.push('[');
                for (i, v) in a.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    v.write(out);
                }
                out.push(']');
            }
            Kind::Object(o) => {
                out.push('{');
                for (i, (k, v)) in o.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    quote(k, out);
                    out.push(':');
                    v.write(out);
                }
                out.push('}');
            }
        }
    }
}
fn quote(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            '\0'..='\u{1f}' => write!(out, "\\u{:04x}", c as u32).unwrap(),
            _ => out.push(c),
        }
    }
    out.push('"');
}
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}
impl Reader<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }
    fn take(&mut self, b: u8) -> bool {
        if self.peek() == Some(b) {
            self.at += 1;
            true
        } else {
            false
        }
    }
    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }
    fn hex4(&mut self) -> Option<u32> {
        let s = self.bytes.get(self.at..self.at + 4)?;
        if !s.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        self.at += 4;
        u32::from_str_radix(std::str::from_utf8(s).ok()?, 16).ok()
    }
    fn string(&mut self) -> Option<String> {
        if !self.take(b'"') {
            return None;
        }
        let mut text = String::new();
        loop {
            let start = self.at;
            while matches!(self.peek(),Some(b) if b>=32 && b!=b'"' && b!=b'\\') {
                self.at += 1;
            }
            text.push_str(std::str::from_utf8(&self.bytes[start..self.at]).ok()?);
            if self.take(b'"') {
                return Some(text);
            }
            if !self.take(b'\\') {
                return None;
            }
            let escape = self.peek()?;
            self.at += 1;
            text.push(match escape {
                b'"' | b'/' | b'\\' => char::from(escape),
                b'b' => '\x08',
                b'f' => '\x0c',
                b'n' => '\n',
                b'r' => '\r',
                b't' => '\t',
                b'u' => {
                    let mut cp = self.hex4()?;
                    if (0xd800..=0xdbff).contains(&cp) {
                        if !self.take(b'\\') || !self.take(b'u') {
                            return None;
                        }
                        let low = self.hex4()?;
                        if !(0xdc00..=0xdfff).contains(&low) {
                            return None;
                        }
                        cp = 0x10000 + ((cp - 0xd800) << 10) + (low - 0xdc00);
                    }
                    char::from_u32(cp)?
                }
                _ => return None,
            });
        }
    }
}
impl<'a> Reader<'a> {
    fn value(&mut self, depth: usize) -> Option<Value<'a>> {
        self.ws();
        let start = self.at;
        let kind = match self.peek()? {
            b'{' if depth < 64 => {
                self.at += 1;
                self.ws();
                let mut map = BTreeMap::new();
                if !self.take(b'}') {
                    loop {
                        self.ws();
                        let name = self.string()?;
                        self.ws();
                        if !self.take(b':') || map.insert(name, self.value(depth + 1)?).is_some() {
                            return None;
                        }
                        self.ws();
                        if self.take(b'}') {
                            break;
                        }
                        if !self.take(b',') {
                            return None;
                        }
                    }
                }
                Kind::Object(map)
            }
            b'[' if depth < 64 => {
                self.at += 1;
                self.ws();
                let mut array = vec![];
                if !self.take(b']') {
                    loop {
                        array.push(self.value(depth + 1)?);
                        self.ws();
                        if self.take(b']') {
                            break;
                        }
                        if !self.take(b',') {
                            return None;
                        }
                    }
                }
                Kind::Array(array)
            }
            b'"' => Kind::String(self.string()?),
            first @ (b't' | b'f' | b'n') => {
                let word: &[u8] = match first {
                    b't' => b"true",
                    b'f' => b"false",
                    _ => b"null",
                };
                if !self.bytes[self.at..].starts_with(word) {
                    return None;
                }
                self.at += word.len();
                Kind::Literal
            }
            b'-' | b'0'..=b'9' => {
                let negative = self.take(b'-');
                let digits = self.at;
                while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                    self.at += 1;
                }
                let s = std::str::from_utf8(&self.bytes[digits..self.at]).ok()?;
                if s.starts_with('0') && (s.len() != 1 || negative) {
                    return None;
                }
                if negative {
                    std::str::from_utf8(&self.bytes[start..self.at])
                        .ok()?
                        .parse::<i64>()
                        .ok()?;
                } else {
                    s.parse::<u64>().ok()?;
                }
                Kind::Literal
            }
            _ => return None,
        };
        Some(Value {
            raw: &self.bytes[start..self.at],
            kind,
        })
    }
}
pub fn object(bytes: &[u8]) -> Option<Value<'_>> {
    if bytes.len() > 1 << 20 {
        return None;
    }
    let mut reader = Reader { bytes, at: 0 };
    let value = reader.value(0)?;
    reader.ws();
    (reader.at == bytes.len() && matches!(value.kind, Kind::Object(_))).then_some(value)
}
