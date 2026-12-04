//! Byte-level views of recorded upstream messages. Edits keep every untouched byte, so
//! signatures over the original bytes stay attached to the original bytes.
use std::ops::Range;

/// Spans of replay slot placeholders. An edit that overlaps one is never generated,
/// since the fixture would stop being admissible rather than exercising the plugin.
pub fn slot_markers(bytes: &[u8]) -> Vec<Range<usize>> {
    let mut out = vec![];
    let mut at = 0;
    while let Some(i) = find(&bytes[at..], b"{{slot:") {
        let start = at + i;
        match find(&bytes[start..], b"}}") {
            Some(j) => {
                out.push(start..start + j + 2);
                at = start + j + 2;
            }
            None => break,
        }
    }
    out
}
pub fn slot_indices(bytes: &[u8]) -> Vec<usize> {
    slot_markers(bytes)
        .into_iter()
        .filter_map(|r| {
            let inner = std::str::from_utf8(&bytes[r.start + 7..r.end - 2]).ok()?;
            inner.split(':').next()?.parse().ok()
        })
        .collect()
}
pub fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > hay.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}
pub fn overlaps(span: &Range<usize>, markers: &[Range<usize>]) -> bool {
    markers
        .iter()
        .any(|m| span.start < m.end && m.start < span.end)
}
pub fn splice(bytes: &[u8], span: &Range<usize>, with: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() + with.len());
    out.extend_from_slice(&bytes[..span.start]);
    out.extend_from_slice(with);
    out.extend_from_slice(&bytes[span.end..]);
    out
}

fn id_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')
}
fn number_char(b: u8) -> bool {
    b.is_ascii_digit() || b == b'.'
}
/// Whole-token occurrences, so `A1` is never found inside `A10` and `30` never inside `300`.
pub fn tokens(bytes: &[u8], token: &[u8], numeric: bool) -> Vec<Range<usize>> {
    let inside = if numeric { number_char } else { id_char };
    let mut out = vec![];
    let mut at = 0;
    while let Some(i) = find(&bytes[at..], token) {
        let start = at + i;
        let end = start + token.len();
        let before = start.checked_sub(1).map(|j| bytes[j]);
        let after = bytes.get(end).copied();
        if !before.is_some_and(inside) && !after.is_some_and(inside) {
            out.push(start..end);
        }
        at = start + 1;
    }
    out
}

/// A distinct value of the same length and character classes: the last alphanumeric
/// character steps to its class neighbour.
pub fn substitute(value: &str) -> Option<String> {
    let mut bytes = value.as_bytes().to_vec();
    let i = bytes.iter().rposition(|b| b.is_ascii_alphanumeric())?;
    bytes[i] = match bytes[i] {
        b'9' => b'0',
        b'z' => b'a',
        b'Z' => b'A',
        b => b + 1,
    };
    String::from_utf8(bytes).ok()
}

/// Spellings of an amount: minor units, and major units at the currency scale, with
/// trailing fractional zeros trimmed when a fraction remains.
pub fn amount_spellings(minor: &str, scale: u8) -> Vec<String> {
    let mut out = vec![minor.to_owned()];
    if scale == 0 {
        return out;
    }
    let s = scale as usize;
    let padded = format!("{minor:0>width$}", width = s + 1);
    let (int, frac) = padded.split_at(padded.len() - s);
    out.push(format!("{int}.{frac}"));
    let trimmed = frac.trim_end_matches('0');
    if !trimmed.is_empty() && trimmed.len() < frac.len() {
        out.push(format!("{int}.{trimmed}"));
    }
    out.dedup();
    out
}
/// The same spelling style, one minor unit larger.
pub fn amount_plus_one(spelling: &str, minor: &str, scale: u8) -> Option<String> {
    let next = add_one(minor)?;
    let styles = amount_spellings(minor, scale);
    let index = styles.iter().position(|s| s == spelling)?;
    amount_spellings(&next, scale)
        .get(index)
        .cloned()
        .or_else(|| amount_spellings(&next, scale).get(1).cloned())
}
fn add_one(minor: &str) -> Option<String> {
    if minor.is_empty() || !minor.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut digits = minor.as_bytes().to_vec();
    for d in digits.iter_mut().rev() {
        if *d == b'9' {
            *d = b'0';
        } else {
            *d += 1;
            return String::from_utf8(digits).ok();
        }
    }
    digits.insert(0, b'1');
    String::from_utf8(digits).ok()
}

/// One member of a JSON object found by a strict byte scan: its path, the span of the
/// whole member including one adjacent comma, and the span of its value.
#[derive(Debug, Clone)]
pub struct Member {
    pub path: String,
    pub member: Range<usize>,
    pub value: Range<usize>,
}
pub fn json_members(bytes: &[u8]) -> Option<Vec<Member>> {
    let mut s = Scan { b: bytes, i: 0 };
    s.ws();
    let mut out = vec![];
    s.value("", &mut out)?;
    s.ws();
    (s.i == bytes.len()).then_some(out)
}
struct Scan<'a> {
    b: &'a [u8],
    i: usize,
}
impl Scan<'_> {
    fn ws(&mut self) {
        while self.b.get(self.i).is_some_and(|c| c.is_ascii_whitespace()) {
            self.i += 1;
        }
    }
    fn string(&mut self) -> Option<String> {
        let start = self.i;
        (self.b.get(self.i) == Some(&b'"')).then_some(())?;
        self.i += 1;
        loop {
            match self.b.get(self.i)? {
                b'"' => {
                    self.i += 1;
                    return serde_json::from_slice(&self.b[start..self.i]).ok();
                }
                b'\\' => self.i += 2,
                _ => self.i += 1,
            }
        }
    }
    fn value(&mut self, path: &str, out: &mut Vec<Member>) -> Option<()> {
        match self.b.get(self.i)? {
            b'{' => {
                self.i += 1;
                self.ws();
                if self.b.get(self.i) == Some(&b'}') {
                    self.i += 1;
                    return Some(());
                }
                loop {
                    self.ws();
                    let key_start = self.i;
                    let key = self.string()?;
                    self.ws();
                    (self.b.get(self.i) == Some(&b':')).then_some(())?;
                    self.i += 1;
                    self.ws();
                    let value_start = self.i;
                    let child = format!("{path}/{}", key.replace('~', "~0").replace('/', "~1"));
                    let index = out.len();
                    out.push(Member {
                        path: child.clone(),
                        member: key_start..0,
                        value: value_start..0,
                    });
                    self.value(&child, out)?;
                    let value_end = self.i;
                    self.ws();
                    let more = self.b.get(self.i) == Some(&b',');
                    let member_end = if more { self.i + 1 } else { value_end };
                    out[index].member = key_start..member_end;
                    out[index].value = value_start..value_end;
                    match self.b.get(self.i)? {
                        b',' => self.i += 1,
                        b'}' => {
                            self.i += 1;
                            return Some(());
                        }
                        _ => return None,
                    }
                }
            }
            b'[' => {
                self.i += 1;
                self.ws();
                if self.b.get(self.i) == Some(&b']') {
                    self.i += 1;
                    return Some(());
                }
                let mut n = 0;
                loop {
                    self.ws();
                    self.value(&format!("{path}/{n}"), out)?;
                    n += 1;
                    self.ws();
                    match self.b.get(self.i)? {
                        b',' => self.i += 1,
                        b']' => {
                            self.i += 1;
                            return Some(());
                        }
                        _ => return None,
                    }
                }
            }
            b'"' => self.string().map(|_| ()),
            _ => {
                let start = self.i;
                while self
                    .b
                    .get(self.i)
                    .is_some_and(|c| c.is_ascii_alphanumeric() || b"+-.".contains(c))
                {
                    self.i += 1;
                }
                (self.i > start).then_some(())
            }
        }
    }
}

/// `name=value` pairs of a query string or form body, in order, with raw byte spans.
#[derive(Debug, Clone)]
pub struct Pair {
    pub name: String,
    pub pair: Range<usize>,
    pub value: Range<usize>,
}
pub fn form_pairs(bytes: &[u8]) -> Option<Vec<Pair>> {
    if bytes.is_empty() || !bytes.contains(&b'=') || bytes.iter().any(|b| b.is_ascii_whitespace()) {
        return None;
    }
    let mut out = vec![];
    let mut start = 0;
    for piece in bytes.split(|b| *b == b'&') {
        let end = start + piece.len();
        let eq = piece.iter().position(|b| *b == b'=')?;
        let raw_name = &piece[..eq];
        let name = percent_encoding::percent_decode(raw_name)
            .decode_utf8()
            .ok()?
            .replace('+', " ");
        let pair_end = if end < bytes.len() { end + 1 } else { end };
        out.push(Pair {
            name,
            pair: start..pair_end,
            value: start + eq + 1..end,
        });
        start = end + 1;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_respect_identifier_and_number_boundaries() {
        assert_eq!(tokens(b"A1 A10 xA1 A1", b"A1", false), vec![0..2, 11..13]);
        assert_eq!(tokens(b"30 300 3.00 30", b"30", true), vec![0..2, 12..14]);
        assert_eq!(tokens(b"\"3.00\",3.00x", b"3.00", true), vec![1..5, 7..11]);
    }
    #[test]
    fn substitutes_keep_length_and_class() {
        assert_eq!(substitute("order-9").as_deref(), Some("order-0"));
        assert_eq!(substitute("ABz_").as_deref(), Some("ABa_"));
        assert_eq!(substitute("--"), None);
    }
    #[test]
    fn amount_spellings_at_each_scale() {
        assert_eq!(amount_spellings("300", 2), ["300", "3.00"]);
        assert_eq!(amount_spellings("350", 2), ["350", "3.50", "3.5"]);
        assert_eq!(amount_spellings("7", 2), ["7", "0.07"]);
        assert_eq!(amount_spellings("7", 0), ["7"]);
        let thirty_six = amount_spellings("1", 36);
        assert_eq!(thirty_six[1], format!("0.{}1", "0".repeat(35)));
        assert_eq!(amount_plus_one("3.00", "300", 2).as_deref(), Some("3.01"));
        assert_eq!(amount_plus_one("399", "399", 2).as_deref(), Some("400"));
        assert_eq!(amount_plus_one("3.5", "350", 2).as_deref(), Some("3.51"));
    }
    #[test]
    fn json_members_have_exact_spans_with_slot_markers_inside_strings() {
        let body = br#"{"a":1, "b":{"c":"x\"y"},"sign":"{{slot:0:json}}","d":[1,{"e":null}]}"#;
        let m = json_members(body).unwrap();
        let paths: Vec<_> = m.iter().map(|m| m.path.as_str()).collect();
        assert_eq!(paths, ["/a", "/b", "/b/c", "/sign", "/d", "/d/1/e"]);
        assert_eq!(&body[m[0].member.clone()], b"\"a\":1,");
        assert_eq!(&body[m[2].value.clone()], br#""x\"y""#);
        assert_eq!(&body[m[5].member.clone()], br#""e":null"#);
        assert_eq!(slot_markers(body).len(), 1);
        assert_eq!(slot_indices(body), [0]);
        assert!(json_members(br#"{"a":1"#).is_none());
    }
    #[test]
    fn form_pairs_keep_raw_spans() {
        let body = b"a=1&paid_at=12%3A00&sign={{slot:0:query}}";
        let p = form_pairs(body).unwrap();
        assert_eq!(p[1].name, "paid_at");
        assert_eq!(&body[p[1].value.clone()], b"12%3A00");
        assert_eq!(&body[p[0].pair.clone()], b"a=1&");
        assert_eq!(&body[p[2].pair.clone()], b"sign={{slot:0:query}}");
        assert!(form_pairs(b"order-id|73|USD|tx").is_none());
    }
}
