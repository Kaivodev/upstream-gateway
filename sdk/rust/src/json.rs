//! Strict integer-only JSON objects, retaining each signed value's original bytes.
use std::fmt::Write;

pub struct Value<'a> {
    raw: &'a [u8],
    data: Data<'a>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Null,
    Bool,
    Number,
    String,
    Array,
    Object,
}

enum Data<'a> {
    Null,
    Bool(bool),
    Number,
    String(String),
    Object(Object<'a>),
    Array(Vec<Value<'a>>),
}

struct Object<'a> {
    members: Vec<(String, Value<'a>)>,
    sorted: Vec<usize>,
}

impl<'a> Object<'a> {
    fn new(members: Vec<(String, Value<'a>)>) -> Option<Self> {
        let mut sorted: Vec<_> = (0..members.len()).collect();
        sorted.sort_unstable_by(|&a, &b| members[a].0.cmp(&members[b].0));
        if sorted
            .windows(2)
            .any(|pair| members[pair[0]].0 == members[pair[1]].0)
        {
            return None;
        }
        Some(Self { members, sorted })
    }

    fn get(&self, name: &str) -> Option<&Value<'a>> {
        let i = self
            .sorted
            .binary_search_by(|&i| self.members[i].0.as_str().cmp(name))
            .ok()?;
        Some(&self.members[self.sorted[i]].1)
    }
}

impl<'a> Value<'a> {
    pub fn kind(&self) -> Kind {
        match self.data {
            Data::Null => Kind::Null,
            Data::Bool(_) => Kind::Bool,
            Data::Number => Kind::Number,
            Data::String(_) => Kind::String,
            Data::Array(_) => Kind::Array,
            Data::Object(_) => Kind::Object,
        }
    }

    /// Object members in document order, with unescaped names.
    pub fn members(&self) -> Option<impl Iterator<Item = (&str, &Self)>> {
        let Data::Object(object) = &self.data else {
            return None;
        };
        Some(
            object
                .members
                .iter()
                .map(|(name, value)| (name.as_str(), value)),
        )
    }

    pub fn as_bool(&self) -> Option<bool> {
        if let Data::Bool(value) = self.data {
            Some(value)
        } else {
            None
        }
    }

    pub fn is_null(&self) -> bool {
        matches!(self.data, Data::Null)
    }

    pub fn as_i64(&self) -> Option<i64> {
        self.number()?.parse().ok()
    }

    pub fn as_u64(&self) -> Option<u64> {
        self.number()?.parse().ok()
    }

    fn number(&self) -> Option<&str> {
        if matches!(self.data, Data::Number) {
            std::str::from_utf8(self.raw).ok()
        } else {
            None
        }
    }

    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }
    pub fn string(&self) -> Option<&str> {
        if let Data::String(s) = &self.data {
            Some(s)
        } else {
            None
        }
    }
    pub fn array(&self) -> Option<&[Self]> {
        if let Data::Array(a) = &self.data {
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
            node = match &node.data {
                Data::Object(map) => map.get(&name)?,
                Data::Array(a)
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
        match &self.data {
            Data::Null | Data::Bool(_) | Data::Number => {
                out.push_str(std::str::from_utf8(self.raw).unwrap())
            }
            Data::String(s) => quote_into(s, out),
            Data::Array(a) => {
                out.push('[');
                for (i, v) in a.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    v.write(out);
                }
                out.push(']');
            }
            Data::Object(o) => {
                out.push('{');
                for (i, &index) in o.sorted.iter().enumerate() {
                    let (k, v) = &o.members[index];
                    if i > 0 {
                        out.push(',');
                    }
                    quote_into(k, out);
                    out.push(':');
                    v.write(out);
                }
                out.push('}');
            }
        }
    }
}
/// Returns `s` as a JSON string literal, including the surrounding quotes, spelled
/// exactly as canonical serialization spells string values and member names.
pub fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    quote_into(s, &mut out);
    out
}
fn quote_into(s: &str, out: &mut String) {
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
        let data = match self.peek()? {
            b'{' if depth < 64 => {
                self.at += 1;
                self.ws();
                let mut members = Vec::new();
                if !self.take(b'}') {
                    loop {
                        self.ws();
                        let name = self.string()?;
                        self.ws();
                        if !self.take(b':') {
                            return None;
                        }
                        members.push((name, self.value(depth + 1)?));
                        self.ws();
                        if self.take(b'}') {
                            break;
                        }
                        if !self.take(b',') {
                            return None;
                        }
                    }
                }
                Data::Object(Object::new(members)?)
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
                Data::Array(array)
            }
            b'"' => Data::String(self.string()?),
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
                match first {
                    b'n' => Data::Null,
                    _ => Data::Bool(first == b't'),
                }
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
                Data::Number
            }
            _ => return None,
        };
        Some(Value {
            raw: &self.bytes[start..self.at],
            data,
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
    (reader.at == bytes.len() && matches!(value.data, Data::Object(_))).then_some(value)
}
