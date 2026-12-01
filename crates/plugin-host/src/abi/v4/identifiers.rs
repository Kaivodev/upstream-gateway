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

#[allow(dead_code)] // Callback and result validation consume the reverse mapping in S3e.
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
