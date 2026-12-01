use super::{Check, types::Attribute};
use plugin_package::Attribute as Rule;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

/// Return the host of a payment instruction URL. IP literals are allowed.
pub(super) fn instruction_host(s: &str, development: impl FnOnce(&str) -> bool) -> Option<&str> {
    let (scheme, rest) = s.split_once("://")?;
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    if !(scheme == "https" || scheme == "http" && development(authority))
        || authority.is_empty()
        || s.bytes()
            .any(|b| b <= 32 || matches!(b, 127 | b'\\' | b'#'))
        || s.match_indices('%').any(|(i, _)| {
            !s.as_bytes()
                .get(i + 1..i + 3)
                .is_some_and(|p| p.iter().all(u8::is_ascii_hexdigit))
        })
    {
        return None;
    }
    let port_ok = |port: &str| {
        port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok_and(|p| p != 0)
    };
    if let Some(addr) = authority.strip_prefix('[') {
        let (ip, tail) = addr.split_once(']')?;
        return (ip.parse::<std::net::Ipv6Addr>().is_ok()
            && (tail.is_empty() || tail.strip_prefix(':').is_some_and(port_ok)))
        .then_some(ip);
    }
    let (host, port) = authority
        .split_once(':')
        .map_or((authority, None), |(h, p)| (h, Some(p)));
    let numeric = host.split('.').all(|s| {
        s.bytes().all(|b| b.is_ascii_digit())
            || s.strip_prefix("0x")
                .is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
    });
    (port.is_none_or(port_ok)
        && plugin_package::dns_name(&host.trim_end_matches('.').to_ascii_lowercase())
        && (!numeric || host.parse::<std::net::Ipv4Addr>().is_ok()))
    .then_some(host.trim_end_matches('.'))
}

fn valid(rule: &Rule, s: &str) -> bool {
    let limit = usize::from(rule.max.unwrap_or_default());
    match rule.r#type.as_str() {
        "ip" => s.parse::<IpAddr>().is_ok_and(|ip| {
            ip.to_string() == s && !matches!(ip, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some())
        }),
        "enum" => rule
            .values
            .as_ref()
            .is_some_and(|v| v.iter().any(|x| x == s)),
        "token" => (1..=limit).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic()),
        "digits" => (1..=limit).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit()),
        "https_url" => s.len() <= limit && instruction_host(s, |_| false).is_some(),
        "text" => {
            (1..=limit).contains(&s.chars().count())
                && !s.chars().any(|c| {
                    c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
                })
        }
        _ => false,
    }
}

pub(super) fn filter(attributes: &mut Vec<Attribute>, rules: &BTreeMap<String, Rule>) -> Check<()> {
    let mut seen = BTreeSet::new();
    for a in attributes.iter() {
        if !seen.insert(&a.name)
            || rules
                .get(&a.name)
                .is_some_and(|rule| !valid(rule, &a.value))
        {
            return Err("attribute_invalid");
        }
    }
    if rules
        .iter()
        .any(|(name, rule)| rule.required && !seen.contains(name))
    {
        return Err("attribute_unavailable");
    }
    attributes.retain(|a| rules.contains_key(&a.name));
    Ok(())
}
