//! Byte-oriented application/x-www-form-urlencoded encoding, including repeated values.
use std::collections::BTreeMap;
pub type Values = BTreeMap<Vec<u8>, Vec<Vec<u8>>>;
/// Borrow the only value for this name.
pub fn single<'a>(values: &'a Values, name: &[u8]) -> Option<&'a [u8]> {
    match all(values, name) {
        [value] => Some(value),
        _ => None,
    }
}

/// Borrow all values for this name in field order.
pub fn all<'a>(values: &'a Values, name: &[u8]) -> &'a [Vec<u8>] {
    values.get(name).map(Vec::as_slice).unwrap_or_default()
}

/// Insert one value, replacing all previous values for this name.
pub fn set(values: &mut Values, name: &[u8], value: &[u8]) {
    values.insert(name.to_vec(), vec![value.to_vec()]);
}

const HEX: &[u8; 16] = b"0123456789ABCDEF";
const fn literals(path: bool) -> [bool; 256] {
    let mut table = [false; 256];
    let mut i = 0;
    while i < 256 {
        let b = i as u8;
        table[i] = b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'~')
            || path && matches!(b, b'$' | b'&' | b'+' | b':' | b'=' | b'@');
        i += 1;
    }
    table
}
const QUERY_LITERAL: [bool; 256] = literals(false);
const PATH_LITERAL: [bool; 256] = literals(true);

fn escape_into(mut input: &[u8], path: bool, out: &mut Vec<u8>) {
    let table = if path { &PATH_LITERAL } else { &QUERY_LITERAL };
    while let Some(i) = input.iter().position(|&b| !table[b as usize]) {
        out.extend_from_slice(&input[..i]);
        let b = input[i];
        if b == b' ' && !path {
            out.push(b'+')
        } else {
            out.extend_from_slice(&[b'%', HEX[(b >> 4) as usize], HEX[(b & 15) as usize]]);
        }
        input = &input[i + 1..];
    }
    out.extend_from_slice(input);
}
fn escaped(input: &[u8], path: bool) -> String {
    let mut out = Vec::with_capacity(input.len());
    escape_into(input, path, &mut out);
    String::from_utf8(out).expect("escaping emits ASCII")
}
pub fn path_escape(s: &str) -> String {
    escaped(s.as_bytes(), true)
}
pub fn query_escape(s: &[u8]) -> String {
    escaped(s, false)
}
pub fn unescape(mut s: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len());
    while let Some(i) = s.iter().position(|b| matches!(b, b'+' | b'%')) {
        out.extend_from_slice(&s[..i]);
        s = &s[i..];
        if s[0] == b'+' {
            out.push(b' ');
            s = &s[1..]
        } else {
            let hi = (*s.get(1)? as char).to_digit(16)?;
            let lo = (*s.get(2)? as char).to_digit(16)?;
            out.push((hi * 16 + lo) as u8);
            s = &s[3..];
        }
    }
    out.extend_from_slice(s);
    Some(out)
}
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum QueryError {
    InvalidSemicolon,
    InvalidEscape,
}

fn pairs(raw: &[u8]) -> impl Iterator<Item = Result<(Vec<u8>, Vec<u8>), QueryError>> {
    raw.split(|b| *b == b'&')
        .filter(|part| !part.is_empty())
        .map(|part| {
            if part.contains(&b';') {
                return Err(QueryError::InvalidSemicolon);
            }
            let eq = part.iter().position(|b| *b == b'=').unwrap_or(part.len());
            let key = unescape(&part[..eq]).ok_or(QueryError::InvalidEscape)?;
            let value = unescape(part.get(eq + 1..).unwrap_or_default())
                .ok_or(QueryError::InvalidEscape)?;
            Ok((key, value))
        })
}
/// Return valid pairs even when another pair is malformed. A semicolon error has precedence.
pub fn parse_query(raw: &[u8]) -> (Values, Option<QueryError>) {
    let mut values = Values::new();
    let mut error = None;
    for pair in pairs(raw) {
        match pair {
            Ok((k, v)) => values.entry(k).or_default().push(v),
            Err(e) if error.is_none() || e == QueryError::InvalidSemicolon => error = Some(e),
            Err(_) => (),
        }
    }
    (values, error)
}
/// Strict form parsing for signing and replay.
pub fn parse(raw: &[u8]) -> Option<Values> {
    let (values, error) = parse_query(raw);
    error.is_none().then_some(values)
}
/// Decode in wire order for protocols that sign interleaved repeated fields.
pub fn ordered(raw: &[u8]) -> Option<Vec<(Vec<u8>, Vec<u8>)>> {
    pairs(raw).collect::<Result<_, _>>().ok()
}
pub fn encode(v: &Values) -> String {
    let mut out = Vec::new();
    for (key, values) in v {
        for value in values {
            if !out.is_empty() {
                out.push(b'&');
            }
            escape_into(key, false, &mut out);
            out.push(b'=');
            escape_into(value, false, &mut out);
        }
    }
    String::from_utf8(out).expect("ASCII form encoding")
}
