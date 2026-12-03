//! A declaration exempts one selected-account field. Other occurrences in the
//! credential reply retain their protection, even if their bytes coincide.
use super::*;
use plugin_package::Manifest;

fn public_name(field: &str) -> bool {
    // These exact merchant identifiers and certificate selectors are public in
    // simulator protocols. They grant no exemption to prefixes or related keys.
    const IDENTITIES: &[&str] = &[
        "pid",
        "merchant_account",
        "app_id",
        "query_app_id",
        "seller_id",
        "mchid",
        "appid",
        "app_cert_sn",
        "alipay_cert_sn",
        "alipay_root_cert_sn",
        "upstream_cert_sn",
        "upstream_secondary_cert_sn",
        "serial_no",
        "merchant_serial_no",
        "query_serial_no",
        "upstream_serial_no",
        "upstream_secondary_serial_no",
    ];
    const SENSITIVE: &[&str] = &[
        "key",
        "token",
        "secret",
        "private",
        "password",
        "passwd",
        "mac",
        "pem",
        "signature",
    ];
    let lower = field.to_ascii_lowercase();
    recipe::identifier(field)
        && (IDENTITIES.contains(&field) || !SENSITIVE.iter().any(|word| lower.contains(word)))
}

fn public_value(value: &str) -> bool {
    value.len() <= 64
        && recipe::identifier(value)
        && !value.contains("-----BEGIN")
        && !value.contains("-----END")
}

pub fn validate(r: &recipe::Recipe, m: &Manifest) -> Result<()> {
    let mut config = r.config.clone();
    ensure!(r.public_identities.len() <= 64);
    for (field, id) in &r.public_identities {
        ensure!(
            public_name(field)
                && !m.credentials.contains_key(field)
                && !r
                    .credentials
                    .values()
                    .any(|s| matches!(s,Source::Sim{sim} if sim==field))
                && public_value(&id.expected)
        );
        if let Some(name) = &id.config {
            ensure!(!m.credentials.contains_key(name));
            let rule = m.config.get(name).context("identity config")?;
            ensure!(matches!(
                rule.r#type.as_str(),
                "string" | "digits" | "integer" | "enum"
            ));
            ensure!(config.insert(name.clone(), id.expected.clone()).is_none());
        }
    }
    m.check_config(&config, true)
}

fn expand(bytes: &[u8], ids: &BTreeMap<String, String>) -> Result<Vec<u8>> {
    const PREFIX: &[u8] = b"{{identity:";
    let mut rest = bytes;
    let mut out = Vec::new();
    while let Some(start) = rest.windows(PREFIX.len()).position(|w| w == PREFIX) {
        out.extend_from_slice(&rest[..start]);
        rest = &rest[start + PREFIX.len()..];
        let end = rest
            .windows(2)
            .position(|w| w == b"}}")
            .context("identity placeholder")?;
        out.extend_from_slice(
            ids.get(std::str::from_utf8(&rest[..end])?)
                .context("undeclared identity")?
                .as_bytes(),
        );
        ensure!(out.len() <= 1 << 20);
        rest = &rest[end + 2..];
    }
    out.extend_from_slice(rest);
    ensure!(out.len() <= 1 << 20);
    Ok(out)
}
fn strings(v: &mut Value, ids: &BTreeMap<String, String>) -> Result<()> {
    match v {
        Value::String(s) if s.contains("{{identity:") => {
            *s = String::from_utf8(expand(s.as_bytes(), ids)?)?
        }
        Value::Array(a) => {
            for v in a {
                strings(v, ids)?;
            }
        }
        Value::Object(o) => {
            for v in o.values_mut() {
                strings(v, ids)?;
            }
        }
        _ => (),
    }
    Ok(())
}
fn shape(v: &mut Value, ids: &BTreeMap<String, String>) -> Result<()> {
    if let Some(a) = v.as_array_mut() {
        for v in a {
            shape(v, ids)?;
        }
        return Ok(());
    }
    if v.is_string() {
        return Ok(());
    }
    let wire = if v.get("wire").is_some() {
        &mut v["wire"]
    } else {
        v
    };
    for k in ["body", "raw_query"] {
        if let Some(s) = wire.get(k).and_then(Value::as_str) {
            wire[k] = BASE64_STANDARD
                .encode(expand(&BASE64_STANDARD.decode(s)?, ids)?)
                .into();
        }
    }
    strings(&mut wire["headers"], ids)
}
pub fn bind(
    r: &mut recipe::Recipe,
    shapes: &mut BTreeMap<String, Value>,
    m: &Manifest,
    disjoint: &dyn Fn(&[u8]) -> bool,
) -> Result<()> {
    let mut ids = BTreeMap::new();
    for (field, id) in &r.public_identities {
        ensure!(disjoint(id.expected.as_bytes()));
        if let Some(config) = &id.config {
            r.config.insert(config.clone(), id.expected.clone());
        }
        ids.insert(field.clone(), id.expected.clone());
    }
    m.check_config(&r.config, true)?;
    for v in shapes.values_mut() {
        shape(v, &ids)?;
    }
    for a in r.scenarios.iter_mut().flat_map(|s| &mut s.actions) {
        let expect = match a {
            Action::Wait { wait_callback: w } => {
                shape(&mut w.shape, &ids)?;
                continue;
            }
            Action::Run {
                response_shape,
                expect,
                ..
            } => {
                if let Some(v) = response_shape {
                    shape(v, &ids)?;
                }
                expect
            }
            Action::Verify { expect, .. } | Action::Route { expect, .. } => expect,
            _ => continue,
        };
        if let Some(result) = &mut expect.result {
            strings(result, &ids)?;
        }
    }
    Ok(())
}
