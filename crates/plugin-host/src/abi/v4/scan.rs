use base64::prelude::*;
use memchr::memmem;
use serde_json::Value;
use std::borrow::Cow;
use zeroize::Zeroizing;

// Decode valid escapes even beside malformed ones. Queries otherwise remain opaque.
pub(super) fn decoded(bytes: &[u8]) -> Cow<'_, [u8]> {
    percent_decoded(bytes, true)
}

pub(super) fn percent_decoded(bytes: &[u8], form: bool) -> Cow<'_, [u8]> {
    if !bytes.contains(&b'%') && !(form && bytes.contains(&b'+')) {
        return Cow::Borrowed(bytes);
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut rest = bytes;
    while let [b, tail @ ..] = rest {
        if *b == b'%'
            && let [h, l, more @ ..] = tail
            && let (Some(hi), Some(lo)) = ((*h as char).to_digit(16), (*l as char).to_digit(16))
        {
            out.push((16 * hi + lo) as u8);
            rest = more;
        } else {
            out.push(if form && *b == b'+' { b' ' } else { *b });
            rest = tail;
        }
    }
    Cow::Owned(out)
}

fn character_reference(name: &[u8]) -> Option<char> {
    match name {
        b"amp" => Some('&'),
        b"lt" => Some('<'),
        b"gt" => Some('>'),
        b"quot" => Some('"'),
        b"apos" => Some('\''),
        [b'#', number @ ..] => {
            let (radix, digits) = match number {
                [b'x' | b'X', digits @ ..] => (16, digits),
                digits => (10, digits),
            };
            let value = digits.iter().try_fold(0u32, |n, &b| {
                n.checked_mul(radix)?
                    .checked_add(char::from(b).to_digit(radix)?)
            })?;
            char::from_u32(value).filter(|&c| c != '\0')
        }
        _ => None,
    }
}

fn markup_decoded(bytes: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let mut out = None;
    let mut copied = 0;
    for start in memchr::memchr_iter(b'&', bytes) {
        let tail = &bytes[start + 1..];
        let Some(end) = memchr::memchr2(b'&', b';', tail) else {
            break;
        };
        if tail[end] == b';'
            && let Some(c) = character_reference(&tail[..end])
        {
            let buf = out.get_or_insert_with(|| Zeroizing::new(Vec::with_capacity(bytes.len())));
            buf.extend_from_slice(&bytes[copied..start]);
            buf.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
            copied = start + end + 2;
        }
    }
    let mut out = out?;
    out.extend_from_slice(&bytes[copied..]);
    Some(out)
}

fn zero_stripped(bytes: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    bytes.contains(&0).then(|| {
        let mut stripped = Zeroizing::new(Vec::with_capacity(bytes.len()));
        stripped.extend(bytes.iter().copied().filter(|&b| b != 0));
        stripped
    })
}

/// Match a callback field in its original bytes and each independently decoded view.
pub fn screen_views_match(bytes: &[u8], mut matches: impl FnMut(&[u8]) -> bool) -> bool {
    if matches(bytes) {
        return true;
    }
    let mut percent_matches = |form| match percent_decoded(bytes, form) {
        Cow::Borrowed(_) => false,
        Cow::Owned(view) => {
            let view = Zeroizing::new(view);
            view.as_slice() != bytes && matches(&view)
        }
    };
    percent_matches(false)
        || (bytes.contains(&b'+') && percent_matches(true))
        || markup_decoded(bytes).is_some_and(|view| matches(&view))
        || zero_stripped(bytes).is_some_and(|view| matches(&view))
}

pub(super) fn encoded(bytes: &[u8], form: bool, lower: bool) -> Vec<u8> {
    let digits = if lower {
        b"0123456789abcdef"
    } else {
        b"0123456789ABCDEF"
    };
    let mut out = Vec::with_capacity(bytes.len() * 3);
    for &b in bytes {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b);
        } else if form && b == b' ' {
            out.push(b'+');
        } else {
            out.extend([b'%', digits[(b >> 4) as usize], digits[(b & 15) as usize]]);
        }
    }
    out
}

// Walk string tokens without collapsing duplicate object members.
pub(super) fn escaped_match(bytes: &[u8], mut hit: impl FnMut(&[u8]) -> bool) -> bool {
    escaped_strings(bytes, |_, text| hit(text))
}

pub(super) fn escaped_strings(
    bytes: &[u8],
    mut hit: impl FnMut(std::ops::Range<usize>, &[u8]) -> bool,
) -> bool {
    if !bytes.contains(&b'\\') {
        return false;
    }
    let mut pos = 0;
    while let Some(i) = memchr::memchr(b'"', &bytes[pos..]) {
        let start = pos + i;
        pos = start + 1;
        let mut escaped = false;
        while let Some(i) = memchr::memchr2(b'"', b'\\', &bytes[pos..]) {
            pos += i + 1;
            if bytes[pos - 1] == b'"' {
                if escaped
                    && serde_json::from_slice::<String>(&bytes[start..pos])
                        .is_ok_and(|s| hit(start..pos, Zeroizing::new(s).as_bytes()))
                {
                    return true;
                }
                break;
            }
            escaped = true;
            pos = (pos + 1).min(bytes.len());
        }
        if pos <= start + 1 {
            break;
        }
    }
    false
}

#[derive(Default)]
pub(super) struct Scanner(Vec<Zeroizing<Vec<u8>>>);
impl Scanner {
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub(super) fn add(&mut self, bytes: &[u8]) {
        self.add_with_window_min(bytes, 16);
    }
    fn add_with_window_min(&mut self, bytes: &[u8], min_bytes: usize) {
        let mut add = |v| {
            let v = Zeroizing::new(v);
            if !self.0.contains(&v) {
                self.0.push(v);
            }
        };
        add(bytes.to_vec());
        for lower in [false, true] {
            for form in [false, true] {
                add(encoded(bytes, form, lower));
            }
            let hex = if lower {
                b"0123456789abcdef"
            } else {
                b"0123456789ABCDEF"
            };
            add(bytes
                .iter()
                .flat_map(|&b| [hex[(b >> 4) as usize], hex[(b & 15) as usize]])
                .collect());
        }
        for engine in [
            BASE64_STANDARD,
            BASE64_STANDARD_NO_PAD,
            BASE64_URL_SAFE,
            BASE64_URL_SAFE_NO_PAD,
        ] {
            add(engine.encode(bytes).into_bytes());
        }
        // Adjacent bytes shift base64 and change only the characters they share.
        if bytes.len() >= min_bytes {
            for (shift, first) in [(0, 0), (1, 2), (2, 3)] {
                let end = (shift + bytes.len()) * 4 / 3;
                // One byte at offset 1 mod 3 determines no complete base64 character.
                // An empty pattern would match every fragment.
                if first >= end {
                    continue;
                }
                let shifted = Zeroizing::new([&[0; 2][..shift], bytes].concat());
                for engine in [BASE64_STANDARD_NO_PAD, BASE64_URL_SAFE_NO_PAD] {
                    let text = Zeroizing::new(engine.encode(&shifted));
                    add(text.as_bytes()[first..end].to_vec());
                }
            }
        }
        if let Ok(s) = std::str::from_utf8(bytes) {
            let quoted = Zeroizing::new(serde_json::to_vec(s).unwrap());
            add(quoted[1..quoted.len() - 1].to_vec());
        }
    }
    pub(super) fn bytes(&self, bytes: &[u8]) -> bool {
        if self.0.is_empty() {
            return false;
        }
        let raw = |b: &[u8]| self.0.iter().any(|p| memmem::find(b, p).is_some());
        let decoded_owned = |b: &[u8]| match decoded(b) {
            Cow::Owned(d) => Some(Zeroizing::new(d)),
            Cow::Borrowed(_) => None,
        };
        let matches = |b: &[u8]| raw(b) || decoded_owned(b).is_some_and(|d| raw(&d));
        raw(bytes)
            || escaped_match(bytes, matches)
            || decoded_owned(bytes).is_some_and(|d| raw(&d) || escaped_match(&d, raw))
            || markup_decoded(bytes).is_some_and(|d| raw(&d))
            || zero_stripped(bytes).is_some_and(|d| raw(&d))
    }
    pub(super) fn value(&self, v: &Value) -> bool {
        match v {
            Value::String(s) => self.bytes(s.as_bytes()),
            Value::Array(a) => a.iter().any(|x| self.value(x)),
            Value::Object(o) => o
                .iter()
                .any(|(k, v)| self.bytes(k.as_bytes()) || self.value(v)),
            _ => false,
        }
    }
}

const ORDER_STATE_ECHO_MIN_BYTES: usize = 16;

/// Evidence and buffered logs screen every non-empty state. Public guest output
/// permits echoes of state shorter than the echo threshold.
#[derive(Default)]
pub struct OrderStateScan {
    any_length: Scanner,
    echo: Scanner,
}
impl OrderStateScan {
    pub fn new(state: Option<&[u8]>) -> Self {
        let mut scan = Self::default();
        scan.include(state);
        scan
    }
    pub(super) fn include(&mut self, state: Option<&[u8]>) {
        if let Some(bytes) = state.filter(|v| !v.is_empty()) {
            self.any_length.add_with_window_min(bytes, 1);
            if bytes.len() >= ORDER_STATE_ECHO_MIN_BYTES {
                self.echo.add_with_window_min(bytes, 1);
            }
        }
    }
    pub fn matches(&self, bytes: &[u8]) -> bool {
        self.any_length.bytes(bytes)
    }
    pub(super) fn any_length_scanner(&self) -> &Scanner {
        &self.any_length
    }
    pub(super) fn echo_scanner(&self) -> &Scanner {
        &self.echo
    }
}

#[test]
fn screen_views_match_url_and_f1_vectors() {
    let vectors: &[(&[u8], &[u8])] = &[
        (b"%4a+%2B", b"%4a+%2B"),
        (b"%4a+%2B", b"J++"),
        (b"%4a+%2B", b"J +"),
        (b"&amp;&lt;&gt;&quot;&apos;", b"&<>\"'"),
        (b"&#X41;&#0065;&#x0041;&#x4a;&#x4A;", b"AAAJJ"),
        (b"&#65;&#X41", b"A&#X41"),
        (
            b"&unknown;&#;&#x;&#-1;&#xD800;&#1114112;&amp&#x96ea;",
            "&unknown;&#;&#x;&#-1;&#xD800;&#1114112;&amp雪".as_bytes(),
        ),
        (b"A\0B\0", b"AB"),
        (b"\0\0\0A\0\0\0B", b"AB"),
    ];
    for &(field, expected) in vectors {
        assert!(
            crate::screen_views_match(field, |view| view == expected),
            "{field:?}"
        );
    }
}
