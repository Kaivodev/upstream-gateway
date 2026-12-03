use super::*;
use zeroize::Zeroize;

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
    let reply = if !r.public_identities.is_empty()
        || r.credentials
            .values()
            .any(|s| matches!(s, Source::Sim { .. }))
    {
        let msg = http::driver(peer, "GET", "/__test/credentials", token, &[])?;
        let v = CredentialReply(object(&Zeroizing::new(msg.body))?);
        for (field, id) in &r.public_identities {
            ensure!(
                v.0[&r.account][field].as_str() == Some(id.expected.as_str()),
                "public identity mismatch"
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
                visit(fields, protect)?;
                continue;
            }
            for (field, value) in fields.as_object().context("fields")? {
                if !r.public_identities.contains_key(field) {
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
            Source::Env { env } => std::env::var(env)?,
        });
        ensure!(
            token.is_none_or(|t| !value.contains(t))
                && plugin_host::abi::v4::valid_credential(&m.credentials[name], &value)
        );
        protect(&value)?;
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
            let set = object(value.as_bytes())?;
            for pem in set.as_object().unwrap().values() {
                protect(pem.as_str().context("public key")?)?;
            }
            let pairs = set.as_object().context("key set")?;
            if spec.is_null() {
                specs[name] = json!({"ids":pairs.keys().collect::<Vec<_>>()});
            } else {
                let ids = spec["ids"].as_array().context("key ids")?;
                ensure!(
                    ids.len() == pairs.len()
                        && ids
                            .iter()
                            .all(|id| id.as_str().is_some_and(|id| pairs.contains_key(id)))
                );
            }
        }
        keys.insert(name.clone(), Zeroizing::new(value.as_bytes().to_vec()));
    }
    // Only now does the inventory also contain every environment credential
    // and decoded key, including sources unrelated to the selected account.
    if reply.is_some() {
        identity::bind(r, shapes, m, disjoint)?;
    }
    Replay::check_recording_specs(m, &specs)?;
    Ok((keys, specs))
}
