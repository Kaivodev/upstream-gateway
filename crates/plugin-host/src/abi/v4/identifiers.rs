use super::{Check, Config};
use plugin_package::Identifier;
const ERROR: &str = "identifier_unmappable";

pub(super) fn identity() -> Identifier {
    Identifier {
        mapping: "identity".into(),
        charset: "token".into(),
        max_length: 100,
        prefix: None,
    }
}

pub(super) fn rules<'a>(
    manifest: &'a plugin_package::Manifest,
    default: &'a Identifier,
) -> (&'a Identifier, &'a Identifier) {
    let ids = manifest.identifiers.as_ref();
    (
        ids.and_then(|i| i.order.as_ref()).unwrap_or(default),
        ids.and_then(|i| i.refund.as_ref()).unwrap_or(default),
    )
}

fn prefix<'a>(rule: &Identifier, config: &'a Config) -> Option<&'a str> {
    match &rule.prefix {
        None => Some(""),
        Some(key) => config.get(key).map(String::as_str),
    }
}

fn uuid(n: u128) -> String {
    let h = format!("{n:032x}");
    format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    )
}

fn base36(mut n: u128) -> String {
    let mut digits = [b'0'; 25];
    for digit in digits.iter_mut().rev() {
        *digit = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"[(n % 36) as usize];
        n /= 36;
    }
    String::from_utf8(digits.to_vec()).unwrap()
}

pub(super) fn wire(id: &str, rule: &Identifier, config: &Config) -> Check<String> {
    let token = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_');
    let mapped = if rule.mapping == "identity" {
        if !(1..=100).contains(&id.len()) || !id.bytes().all(token) {
            return Err(ERROR);
        }
        id.to_owned()
    } else {
        if id.len() != 36 {
            return Err(ERROR);
        }
        let n = u128::from_str_radix(&id.replace('-', ""), 16).map_err(|_| ERROR)?;
        if uuid(n) != id {
            return Err(ERROR);
        }
        match rule.mapping.as_str() {
            "strip_hyphens" => format!("{n:032x}"),
            "hex_upper" => format!("{n:032X}"),
            "base36" => base36(n),
            "decimal" => format!("{n:039}"),
            _ => return Err(ERROR),
        }
    };
    let wire = format!("{}{mapped}", prefix(rule, config).ok_or(ERROR)?);
    if wire.len() > usize::from(rule.max_length)
        || !wire.bytes().all(|b| match rule.charset.as_str() {
            "digits" => b.is_ascii_digit(),
            "alnum" => b.is_ascii_alphanumeric(),
            "alnum_upper" => b.is_ascii_digit() || b.is_ascii_uppercase(),
            "token" => token(b),
            "visible" => b.is_ascii_graphic(),
            _ => false,
        })
    {
        return Err(ERROR);
    }
    Ok(wire)
}

pub(super) fn platform(value: &str, rule: &Identifier, config: &Config) -> Option<String> {
    if value.len() > usize::from(rule.max_length) {
        return None;
    }
    let digits = value.strip_prefix(prefix(rule, config)?)?;
    let id = match rule.mapping.as_str() {
        "identity" => digits.to_string(),
        "strip_hyphens" | "hex_upper" => uuid(u128::from_str_radix(digits, 16).ok()?),
        "base36" => uuid(u128::from_str_radix(digits, 36).ok()?),
        "decimal" => uuid(digits.parse().ok()?),
        _ => return None,
    };
    (wire(&id, rule, config).ok()?.as_str() == value).then_some(id)
}

/// Require a complete wire token in each representation, including the decoded boundaries.
fn token(b: &u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')
}

/// Return whether text that names `a` can show a delimited `b` that may be part of `a`:
/// the two overlap where they agree, and every delimiter either needs falls on a non-token byte.
/// Text is searched raw and percent-decoded, so each id is compared in both forms.
pub(super) fn confusable(a: &[u8], b: &[u8]) -> bool {
    if a.is_empty() || b.is_empty() {
        return false;
    }
    let (da, db) = (
        super::scan::percent_decoded(a, false),
        super::scan::percent_decoded(b, false),
    );
    let pairs = [(a, b), (&da[..], b), (a, &db[..]), (&da[..], &db[..])];
    pairs.into_iter().any(|(a, b)| {
        let (la, lb) = (a.len() as isize, b.len() as isize);
        // `b` starts at offset `k` of `a`.
        (1 - lb..la).any(|k| {
            let at = |s: &[u8], i: isize| s[i as usize];
            let overlap = (k.max(0)..la.min(k + lb)).all(|i| at(a, i) == at(b, i - k));
            let start = if k > 0 {
                !token(&a[k as usize - 1])
            } else {
                k == 0 || !token(&b[(-k - 1) as usize])
            };
            let end = if k + lb < la {
                !token(&a[(k + lb) as usize])
            } else {
                k + lb == la || !token(&b[(la - k) as usize])
            };
            overlap && start && end
        })
    })
}

pub(super) fn sighted(bytes: &[u8], id: &[u8]) -> bool {
    // The byte a percent escape at `i` decodes to.
    let escape = |s: &[u8], i: usize| {
        let &[b'%', h, l] = s.get(i..i + 3)? else {
            return None;
        };
        Some((16 * (h as char).to_digit(16)? + (l as char).to_digit(16)?) as u8)
    };
    // In raw text an escape is a delimiter only where it decodes to one: an escape just
    // before the id takes the id's first bytes, and one after it stands for its byte.
    let contains = |s: &[u8], raw: bool| {
        memchr::memmem::find_iter(s, id).any(|i| {
            let j = i + id.len();
            let before = i == 0 || (!token(&s[i - 1]) && !(raw && escape(s, i - 1).is_some()));
            let after = s
                .get(j)
                .is_none_or(|b| !token(b) && !(raw && escape(s, j).is_some_and(|d| token(&d))));
            before && after
        })
    };
    let segment = |raw: &[u8]| {
        // A configured visible prefix can itself contain literal URL punctuation.
        if id.contains(&b'%') && contains(raw, true) {
            return true;
        }
        contains(&super::scan::percent_decoded(raw, false), false)
    };
    // Escape syntax inside a string is not an identifier delimiter.
    let mut end = 0;
    super::scan::escaped_strings(bytes, |range, plain| {
        let before = &bytes[end..range.start];
        end = range.end;
        segment(before) || segment(plain)
    }) || segment(&bytes[end..])
}
