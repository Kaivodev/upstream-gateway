//! Read the EPay envelope pair by pair and retain selected values as wire tokens.
use std::collections::BTreeMap;

use super::{Step, rejected, unknown};

pub(crate) type Fields<'a> = BTreeMap<String, &'a [u8]>;

struct Reader<'a> {
    rest: &'a [u8],
}

impl Reader<'_> {
    fn take(&mut self, byte: u8) -> bool {
        if let Some(rest) = self.rest.strip_prefix(&[byte]) {
            self.rest = rest;
            true
        } else {
            false
        }
    }

    fn ws(&mut self) {
        while matches!(self.rest.first(), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.rest = &self.rest[1..];
        }
    }

    fn hex4(&mut self) -> Option<u32> {
        let (digits, rest) = self.rest.split_at_checked(4)?;
        if !digits.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        self.rest = rest;
        u32::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok()
    }

    // Skipped strings validate escape syntax. Decoded strings also require Unicode scalars.
    fn string(&mut self, mut decoded: Option<&mut String>) -> Option<()> {
        self.take(b'"').then_some(())?;
        loop {
            let end = self
                .rest
                .iter()
                .position(|&b| b < 32 || matches!(b, b'"' | b'\\'))?;
            let (chunk, rest) = self.rest.split_at(end);
            if let Some(s) = decoded.as_mut() {
                s.push_str(std::str::from_utf8(chunk).ok()?);
            }
            self.rest = &rest[1..];
            match rest[0] {
                b'"' => return Some(()),
                b'\\' => (),
                _ => return None,
            }
            let (&escape, tail) = self.rest.split_first()?;
            self.rest = tail;
            let ch = match escape {
                b'"' | b'\\' | b'/' => char::from(escape),
                b'b' => '\x08',
                b'f' => '\x0c',
                b'n' => '\n',
                b'r' => '\r',
                b't' => '\t',
                b'u' => {
                    let mut cp = self.hex4()?;
                    if decoded.is_none() {
                        continue;
                    }
                    if (0xd800..=0xdbff).contains(&cp) {
                        self.rest = self.rest.strip_prefix(br"\u")?;
                        let low = self.hex4()?;
                        if !(0xdc00..=0xdfff).contains(&low) {
                            return None;
                        }
                        cp = 0x10000 + ((cp - 0xd800) << 10) + (low - 0xdc00);
                    }
                    char::from_u32(cp)?
                }
                _ => return None,
            };
            if let Some(s) = decoded.as_mut() {
                s.push(ch);
            }
        }
    }

    fn digits(&mut self) -> Option<()> {
        let n = self.rest.iter().take_while(|b| b.is_ascii_digit()).count();
        self.rest = &self.rest[n..];
        (n > 0).then_some(())
    }

    fn number(&mut self) -> Option<()> {
        self.take(b'-');
        if !self.take(b'0') {
            self.digits()?;
        }
        if self.take(b'.') {
            self.digits()?;
        }
        if self.take(b'e') || self.take(b'E') {
            if !self.take(b'-') {
                self.take(b'+');
            }
            self.digits()?;
        }
        Some(())
    }

    fn member_value(&mut self, close: u8) -> Option<()> {
        if close == b'}' {
            self.ws();
            self.string(None)?;
            self.ws();
            self.take(b':').then_some(())?;
        }
        Some(())
    }

    // Like serde_json's ignored values, skipped containers have no depth limit. The
    // explicit stack is bounded by the response size.
    fn skip_value(&mut self) -> Option<()> {
        let mut stack = Vec::new();
        loop {
            self.ws();
            match *self.rest.first()? {
                open @ (b'{' | b'[') => {
                    let close = if open == b'{' { b'}' } else { b']' };
                    self.rest = &self.rest[1..];
                    self.ws();
                    if !self.take(close) {
                        stack.push(close);
                        self.member_value(close)?;
                        continue;
                    }
                }
                b'"' => self.string(None)?,
                b'-' | b'0'..=b'9' => self.number()?,
                b't' => self.rest = self.rest.strip_prefix(b"true")?,
                b'f' => self.rest = self.rest.strip_prefix(b"false")?,
                b'n' => self.rest = self.rest.strip_prefix(b"null")?,
                _ => return None,
            }
            while let Some(&close) = stack.last() {
                self.ws();
                if !self.take(close) {
                    self.take(b',').then_some(())?;
                    self.member_value(close)?;
                    break;
                }
                stack.pop();
            }
            if stack.is_empty() {
                return Some(());
            }
        }
    }
}

fn response_fields<'a>(body: &'a [u8], names: &[&str]) -> Option<Fields<'a>> {
    let mut r = Reader {
        rest: body.strip_prefix(b"{")?,
    };
    let mut fields = Fields::new();
    loop {
        r.ws();
        let mut key = String::new();
        r.string(Some(&mut key))?;
        r.ws();
        r.take(b':').then_some(())?;
        r.ws();
        let start = r.rest;
        r.skip_value()?;
        if key == "code" || names.contains(&key.as_str()) {
            let token = if key == "msg" && fields.contains_key(&key) {
                b"null"
            } else if fields.contains_key(&key) {
                // A repeated recognized member is ambiguous; only msg is informational.
                return None;
            } else {
                &start[..start.len() - r.rest.len()]
            };
            fields.insert(key, token);
        }
        r.ws();
        if r.rest == b"}" {
            return Some(fields);
        }
        r.take(b',').then_some(())?;
    }
}

fn decoded(raw: &[u8]) -> Option<String> {
    let mut r = Reader { rest: raw };
    let mut s = String::new();
    r.string(Some(&mut s))?;
    r.rest.is_empty().then_some(s)
}

fn response_code(raw: &[u8]) -> Option<i64> {
    let text;
    let code = if raw.starts_with(b"\"") {
        text = decoded(raw)?;
        text.as_str()
    } else {
        std::str::from_utf8(raw).ok()?
    };
    super::digits(code.strip_prefix('-').unwrap_or(code)).then(|| code.parse().ok())?
}

pub(crate) fn string_field(fields: &Fields<'_>, name: &str) -> Option<String> {
    match fields.get(name).copied() {
        None | Some(b"null") => Some(String::new()),
        Some(raw) => decoded(raw),
    }
}

pub(crate) fn matches_pid(raw: &[u8], pid: &str) -> bool {
    if raw.starts_with(b"\"") {
        decoded(raw).is_some_and(|s| s.trim_start_matches('0') == pid)
    } else {
        raw == pid.as_bytes()
    }
}

pub(crate) fn api_response(
    status: u16,
    body: &[u8],
    names: &[&str],
    classify: impl FnOnce(i64, &Fields<'_>) -> Step,
) -> Step {
    if status != 200 {
        return unknown("http_status");
    }
    let body = body
        .strip_prefix(b"\xEF\xBB\xBF")
        .unwrap_or(body)
        .trim_ascii();
    let Some(fields) = response_fields(body, names) else {
        return unknown("response_json");
    };
    match fields.get("code").and_then(|raw| response_code(raw)) {
        Some(code) => classify(code, &fields),
        None => unknown("response_json"),
    }
}

pub(crate) fn provider_rejection(code: i64) -> Step {
    rejected(&format!("epay_code_{code}"))
}
