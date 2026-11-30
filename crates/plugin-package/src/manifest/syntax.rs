use std::{collections::BTreeSet, net::Ipv4Addr};
// SemVer places no fixed-width integer limit on numeric components.
pub(super) fn valid_version(s: &str) -> bool {
    let numeric = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
    let canonical_number = |p: &str| numeric(p) && (p == "0" || !p.starts_with('0'));
    let identifiers = |s: &str, pre: bool| {
        s.split('.').all(|p| {
            !p.is_empty()
                && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && (!pre || !numeric(p) || canonical_number(p))
        })
    };
    let (version, build) = s.split_once('+').map_or((s, None), |(v, b)| (v, Some(b)));
    let (core, pre) = version
        .split_once('-')
        .map_or((version, None), |(v, p)| (v, Some(p)));
    core.split('.').count() == 3
        && core.split('.').all(canonical_number)
        && pre.is_none_or(|p| identifiers(p, true))
        && build.is_none_or(|p| identifiers(p, false))
}
fn domain(s: &str) -> bool {
    s.len() <= 253
        && s.split('.').all(|l| {
            (1..=63).contains(&l.len())
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}
pub(super) fn token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_\x60|~".contains(&b))
}
pub(super) fn media(raw: &str) -> Option<String> {
    if raw.bytes().any(|b| b != 9 && (b < 32 || b == 127)) {
        return None;
    }
    let (base, mut rest) = raw.split_once(';').unwrap_or((raw, ""));
    let base = base.trim();
    let (a, b) = base.split_once('/')?;
    if !token(a) || !token(b) {
        return None;
    }
    let mut seen = BTreeSet::new();
    while !rest.trim().is_empty() {
        let (k, v) = rest.trim().split_once('=')?;
        if !token(k.trim()) || !seen.insert(k.trim().to_ascii_lowercase()) {
            return None;
        }
        let v = v.trim_start();
        if let Some(q) = v.strip_prefix('"') {
            let mut escaped = false;
            let end = q
                .char_indices()
                .find(|(_, c)| {
                    if escaped {
                        escaped = false;
                        false
                    } else if *c == '\\' {
                        escaped = true;
                        false
                    } else {
                        *c == '"'
                    }
                })?
                .0;
            let tail = q[end + 1..].trim_start();
            rest = if tail.is_empty() {
                ""
            } else {
                tail.strip_prefix(';')?
            };
        } else {
            let (value, tail) = v.split_once(';').unwrap_or((v, ""));
            if !token(value.trim()) {
                return None;
            }
            rest = tail
        }
    }
    Some(base.to_ascii_lowercase())
}

pub(super) fn name(s: &str) -> bool {
    s.len() <= 64 && segment(s)
}

fn segment(s: &str) -> bool {
    s.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

pub(super) fn attribute(s: &str) -> bool {
    s.len() <= 64 && s.contains('.') && s.split('.').all(segment)
}

pub(super) fn pointer(s: &str) -> bool {
    let mut bytes = s.bytes();
    if s.len() > 1024 || bytes.next() != Some(b'/') {
        return false;
    }
    while let Some(b) = bytes.next() {
        if b == b'~' && !matches!(bytes.next(), Some(b'0' | b'1')) {
            return false;
        }
    }
    true
}

/// The IPv4 ranges that the gateway's direct connections refuse (`egress.rs`).
fn public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !matches!(a, 0 | 10 | 127 | 224..=255)
        && !(a == 100 && (64..128).contains(&b))
        && !(a == 169 && b == 254)
        && !(a == 172 && (16..32).contains(&b))
        && !(a == 192 && (b == 168 || b == 0 && matches!(c, 0 | 2) || b == 88 && c == 99))
        && !(a == 198 && (matches!(b, 18 | 19) || b == 51 && c == 100))
        && !(a == 203 && b == 0 && c == 113)
}

/// A public IPv4 address or a DNS name outside the special-use zones. This looks at the text
/// only. The gateway checks the resolved addresses when it connects directly; behind an egress
/// proxy the proxy resolves the name and decides.
pub(super) fn public_host(host: &str) -> bool {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return public_ipv4(ip);
    }
    let Some((_, last)) = host.rsplit_once('.') else {
        return false;
    };
    // URL parsers read a name that ends in a number as an IPv4 address.
    let number = last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .is_some_and(|s| s.bytes().all(|b| b.is_ascii_hexdigit()));
    domain(host)
        && !number
        && !matches!(
            last,
            "localhost"
                | "local"
                | "internal"
                | "svc"
                | "arpa"
                | "test"
                | "invalid"
                | "onion"
                | "alt"
        )
}

pub(crate) fn base_url_host(url: &str, allow_http: bool) -> Option<&str> {
    if url.len() > 2048 {
        return None;
    }
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://").filter(|_| allow_http))?;
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let host = if let Some((host, port)) = authority.split_once(':') {
        if !port.bytes().all(|b| b.is_ascii_digit()) || port.parse::<u16>().ok()? == 0 {
            return None;
        }
        host
    } else {
        authority
    };
    (domain(host) && path.split('/').all(path_segment)).then_some(host)
}

fn path_segment(segment: &str) -> bool {
    let mut bytes = segment.bytes();
    while let Some(b) = bytes.next() {
        let valid = if b == b'%' {
            let mut hex = || bytes.next().is_some_and(|c| c.is_ascii_hexdigit());
            hex() && hex()
        } else {
            b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@".contains(&b)
        };
        if !valid {
            return false;
        }
    }
    !matches!(segment, "." | "..")
}

pub(super) fn lower_hex(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}
