use super::*;

pub(super) const MARK: &[u8] = b"TEST_SIGNATURE_REGENERATED_AT_REPLAY";

// Consume one spelling of each byte. Keep offsets in the original bytes so escaping
// and punctuation outside a signature are compared exactly.
pub(super) fn spelling(mut haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let raw = haystack.starts_with(needle).then_some(needle.len());
    let start = haystack.len();
    for &b in needle {
        if let [b'%', h, l, rest @ ..] = haystack
            && (char::from(*h).to_digit(16).zip(char::from(*l).to_digit(16)))
                .is_some_and(|(h, l)| h * 16 + l == u32::from(b))
        {
            haystack = rest;
        } else if haystack
            .first()
            .is_some_and(|n| *n == b || *n == b'+' && b == b' ')
        {
            haystack = &haystack[1..];
        } else {
            return raw;
        }
    }
    Some(start - haystack.len())
}

pub(super) fn contains_signature_marker(s: &[u8]) -> bool {
    (0..s.len()).any(|i| spelling(&s[i..], MARK).is_some())
}

pub(super) fn form(r: &crate::types::HttpRequest) -> bool {
    r.headers.iter().any(|(name, vs)| name.eq_ignore_ascii_case("content-type")
        && matches!(vs.as_slice(), [v] if plugin_package::media(v).as_deref() == Some("application/x-www-form-urlencoded")))
}

const STYLES: &[&[u8]] = &[
    b"_PCT_ALL_LOWER",
    b"_PCT_ALL",
    b"_PCT_LOWER",
    b"_PCT",
    b"_FORM_LOWER",
    b"_FORM",
];
pub(super) fn suffix(wire: &[u8], value: &[u8]) -> Vec<u8> {
    if wire == value {
        return vec![];
    }
    for (form, lower, name) in [
        (false, false, "_PCT"),
        (false, true, "_PCT_LOWER"),
        (true, false, "_FORM"),
        (true, true, "_FORM_LOWER"),
    ] {
        if super::super::scan::encoded(value, form, lower) == wire {
            return name.as_bytes().into();
        }
    }
    // Keep only the escape decisions. The spelling must survive regeneration with a fresh key.
    let mut pattern = Vec::with_capacity(value.len());
    let mut tail = wire;
    for &b in value {
        if let [b'%', h, l, rest @ ..] = tail
            && char::from(*h)
                .to_digit(16)
                .zip(char::from(*l).to_digit(16))
                .is_some_and(|(h, l)| h * 16 + l == u32::from(b))
        {
            pattern.push(
                b'2' + 2 * u8::from(h.is_ascii_lowercase()) + u8::from(l.is_ascii_lowercase()),
            );
            tail = rest;
        } else {
            pattern.push(if tail[0] == b'+' && b == b' ' {
                b'1'
            } else {
                b'0'
            });
            tail = &tail[1..];
        }
    }
    if wire.len() == 3 * value.len() {
        if !wire.iter().any(u8::is_ascii_lowercase) {
            return b"_PCT_ALL".into();
        }
        if !wire.iter().any(u8::is_ascii_uppercase) {
            return b"_PCT_ALL_LOWER".into();
        }
    }
    [b"_MIX_".as_slice(), &pattern, b"_"].concat()
}

pub(super) fn marker(bytes: &[u8]) -> Option<(usize, &[u8], &[u8])> {
    let tail = bytes.strip_prefix(MARK)?.strip_prefix(b"_")?;
    let n = tail.iter().take_while(|b| b.is_ascii_digit()).count();
    if tail.first() == Some(&b'0') {
        return None;
    }
    let id = std::str::from_utf8(&tail[..n]).ok()?.parse().ok()?;
    let tail = &tail[n..];
    let len = if let Some(pattern) = tail.strip_prefix(b"_MIX_") {
        let end = pattern.iter().position(|&b| b == b'_')?;
        if end == 0 || !pattern[..end].iter().all(|b| (b'0'..=b'5').contains(b)) {
            return None;
        }
        6 + end
    } else {
        STYLES
            .iter()
            .find(|s| tail.starts_with(s))
            .map_or(0, |s| s.len())
    };
    Some((id, &tail[..len], &tail[len..]))
}

pub(super) fn validate_recording(
    exchanges: &[sample::Exchange],
    count: usize,
    unplaced: &[usize],
    instruction: Option<types::Instruction>,
) -> Result<()> {
    let mut placed = vec![false; count];
    let mut field = |mut bytes: &[u8], allow_style: bool| -> Result<()> {
        while let Some(i) = memchr::memmem::find(bytes, MARK) {
            let (id, style, tail) = marker(&bytes[i..]).context("invalid signature marker")?;
            ensure!(
                allow_style || style.is_empty(),
                "encoded marker in form instruction"
            );
            *placed
                .get_mut(id - 1)
                .context("missing signature descriptor")? = true;
            bytes = tail;
        }
        Ok(())
    };
    for x in exchanges {
        let r = &x.request;
        field(r.method.as_bytes(), true)?;
        field(r.url.as_bytes(), true)?;
        field(&r.body, true)?;
        for (k, vs) in &r.headers {
            field(k.as_bytes(), true)?;
            for v in vs {
                field(v.as_bytes(), true)?;
            }
        }
    }
    if let Some(mut i) = instruction {
        instruction_fields(&mut i, |text, query| {
            field(text.as_bytes(), query)?;
            Ok(None)
        })?;
    }
    let absent = placed
        .iter()
        .enumerate()
        .filter_map(|(i, seen)| (!seen).then_some(i + 1));
    ensure!(
        absent.eq(unplaced.iter().copied()),
        "signature placement disagrees with descriptors"
    );
    Ok(())
}
