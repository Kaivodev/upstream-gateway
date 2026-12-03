use super::*;
use zeroize::Zeroize;

// Minimum byte length for registering a sibling value without a PEM header or DER key.
const SIBLING_REGISTRATION_MIN_BYTES: usize = 16;

fn should_protect_sibling_value(value: &str) -> bool {
    use rsa::{
        pkcs1::{RsaPrivateKeyRef, RsaPublicKeyRef},
        pkcs8::{PrivateKeyInfoRef, SubjectPublicKeyInfoRef, der::Decode},
    };
    let bytes = value.as_bytes();
    value.len() >= SIBLING_REGISTRATION_MIN_BYTES
        || value
            .trim_ascii_start()
            .lines()
            .next()
            .is_some_and(|line| line.starts_with("-----BEGIN ") && line.ends_with("-----"))
        || SubjectPublicKeyInfoRef::from_der(bytes).is_ok()
        || PrivateKeyInfoRef::from_der(bytes).is_ok()
        || RsaPublicKeyRef::from_der(bytes).is_ok()
        || RsaPrivateKeyRef::from_der(bytes).is_ok()
}

struct CredentialReply(Value);
impl Drop for CredentialReply {
    fn drop(&mut self) {
        fn wipe(v: &mut Value) {
            match v {
                Value::String(s) => s.zeroize(),
                Value::Object(m) => {
                    for (mut k, mut v) in std::mem::take(m) {
                        k.zeroize();
                        wipe(&mut v);
                    }
                }
                Value::Array(a) => a.iter_mut().for_each(wipe),
                _ => (),
            }
        }
        wipe(&mut self.0);
    }
}
pub(super) fn protect_public_key(pem: &str, protect: &dyn Fn(&[u8]) -> Result<()>) -> Result<()> {
    protect(pem.as_bytes())?;
    let base64 = Zeroizing::new(
        pem.trim_ascii()
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect::<String>(),
    );
    protect(&Zeroizing::new(BASE64_STANDARD.decode(base64.as_bytes())?))?;
    protect(base64.as_bytes())?;
    // Every 40-character reflection contains at least one aligned 20-character block.
    let (blocks, _) = base64.as_bytes().as_chunks::<20>();
    for block in blocks {
        protect(block)?;
    }
    Ok(())
}

pub(super) fn check_set_ids<'a>(
    spec: &Value,
    keys: impl Iterator<Item = &'a String>,
) -> Result<()> {
    let ids = spec["ids"].as_array().context("key ids")?;
    let keys: std::collections::BTreeSet<_> = keys.map(String::as_str).collect();
    ensure!(
        ids.len() == keys.len()
            && ids
                .iter()
                .all(|id| id.as_str().is_some_and(|s| keys.contains(s)))
    );
    Ok(())
}

type Protect<'a> = &'a dyn Fn(&str) -> Result<()>;
pub(super) fn acquire(
    r: &mut recipe::Recipe,
    shapes: &mut BTreeMap<String, Value>,
    m: &plugin_package::Manifest,
    peer: SocketAddr,
    token: Option<&str>,
    protect: Protect,
    disjoint: &dyn Fn(&[u8]) -> bool,
) -> Result<(transport::Credentials, Value)> {
    let reply = if r.needs_credential_reply() {
        let msg = http::driver(peer, "GET", "/__test/credentials", token, &[])?;
        let v = CredentialReply(object(&Zeroizing::new(msg.body))?);
        for (field, id) in &r.public_identities {
            ensure!(
                v.0[&r.account][field].as_str() == Some(id.expected.as_str()),
                Diagnosis::global("identity")
            );
        }
        // Unselected accounts, including independent read credentials, share the inventory.
        fn visit(v: &Value, protect: Protect) -> Result<()> {
            match v {
                Value::String(s) => protect(s)?,
                Value::Object(o) => {
                    for x in o.values() {
                        visit(x, protect)?;
                    }
                }
                _ => bail!("credential reply"),
            }
            Ok(())
        }
        for (account, fields) in v.0.as_object().context("accounts")? {
            if account != &r.account {
                visit(fields, &|value| {
                    if should_protect_sibling_value(value) {
                        protect(value)?;
                    }
                    Ok(())
                })?;
                continue;
            }
            for (field, value) in fields.as_object().context("fields")? {
                // A selected stored set can arrive as either an object or a JSON string.
                // Its validated PEMs enter the inventory below in both cases.
                let stored_set = r.credentials.iter().any(|(name, source)| {
                    m.credentials[name] == "rsa-public-set"
                        && matches!(source, Source::Sim { sim } if sim == field)
                });
                if !stored_set && !r.public_identities.contains_key(field) {
                    visit(value, protect)?;
                }
            }
        }
        Some(v)
    } else {
        None
    };
    let mut specs = json!(r.credential_specs);
    let mut keys = BTreeMap::new();
    for (name, source) in &r.credentials {
        let value = Zeroizing::new(match source {
            Source::Sim { sim } => {
                let v = &reply.as_ref().context("credentials")?.0[&r.account][sim];
                if v.is_object() {
                    String::from_utf8(canonical(v))?
                } else {
                    v.as_str().context("field")?.to_owned()
                }
            }
            Source::SimSet { sim_set } => {
                let account = &reply.as_ref().context("credentials")?.0[&r.account];
                let mut set = CredentialReply(json!({}));
                for (id, field) in sim_set {
                    let pem = account[field].as_str().context("public key field")?;
                    set.0[id] = Value::String(pem.to_owned());
                }
                String::from_utf8(canonical(&set.0))?
            }
            Source::Env { env } => std::env::var(env)?,
        });
        ensure!(
            token.is_none_or(|t| !value.contains(t))
                && plugin_host::abi::v4::valid_credential(&m.credentials[name], &value)
        );
        if m.credentials[name] != "rsa-public-set" {
            protect(&value)?;
        }
        let spec = &specs[name];
        if m.credentials[name] == "shared" {
            if spec.is_null() {
                let (format, bytes) = if value.len().is_multiple_of(2)
                    && value.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    ("hex", value.len() / 2)
                } else if value.bytes().all(|b| b.is_ascii_alphanumeric()) {
                    ("alnum", value.len())
                } else if let Ok(raw) = BASE64_STANDARD.decode(value.as_bytes()) {
                    ("base64", raw.len())
                } else {
                    // Opaque bearer tokens may use punctuation. Replay generates a
                    // fresh token of the same length and verifies its use end to end.
                    ("alnum", value.len())
                };
                specs[name] = json!({"format":format,"bytes":bytes});
            } else {
                let bytes = spec["bytes"].as_u64().context("credential spec")? as usize;
                ensure!(match spec["format"].as_str() {
                    Some("hex") =>
                        value.len() == bytes * 2 && value.bytes().all(|b| b.is_ascii_hexdigit()),
                    Some("base64") => BASE64_STANDARD
                        .decode(value.as_bytes())
                        .is_ok_and(|v| v.len() == bytes),
                    Some("alnum") =>
                        value.len() == bytes && value.bytes().all(|b| b.is_ascii_alphanumeric()),
                    _ => false,
                });
            }
        } else if m.credentials[name] == "rsa-public-set" {
            let set = CredentialReply(object(value.as_bytes())?);
            let pairs = set.0.as_object().context("key set")?;
            for pem in pairs.values() {
                protect(pem.as_str().context("public key")?)?;
            }
            if spec.is_null() {
                specs[name] = json!({"ids":pairs.keys().collect::<Vec<_>>()});
            } else {
                check_set_ids(spec, pairs.keys())?;
            }
        }
        keys.insert(name.clone(), Zeroizing::new(value.as_bytes().to_vec()));
    }
    // Only now does the inventory also contain every environment credential
    // and decoded key, including sources unrelated to the selected account.
    for (name, kind) in &m.credentials {
        if kind == "rsa-public-set" {
            let ids = specs[name]["ids"].as_array().context("key ids")?;
            for id in ids {
                ensure!(
                    disjoint(id.as_str().context("key id")?.as_bytes()),
                    Diagnosis::global("identity")
                );
            }
        }
    }
    if reply.is_some() {
        identity::bind(r, shapes, disjoint).context(Diagnosis::global("identity"))?;
    }
    Replay::check_recording_specs(m, &specs)?;
    Ok((keys, specs))
}
