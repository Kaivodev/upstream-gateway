//! Independent inbound extraction. Only verified, shape-checked templates reach replay.
use super::{transport::Credentials, wire::Location, *};
use serde::Deserialize;
use subtle::ConstantTimeEq;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    wire: Value,
    #[serde(default)]
    slots: Vec<Slot>,
    #[serde(default)]
    buyer_fields: Vec<Buyer>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Buyer {
    at: Location,
    generator: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Slot {
    at: Location,
    op: String,
    algorithm: String,
    encoding: String,
    parts_from: Vec<Selector>,
    key: Option<Key>,
    credential: Option<String>,
    key_id: Option<String>,
    defect: Option<String>,
    nonce_from: Option<Selector>,
    aad_from: Option<Selector>,
    #[serde(default)]
    plaintext_buyer_fields: Vec<Buyer>,
}
#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Key {
    secret: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    decode: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum Selector {
    Literal { literal: String },
    JsonString { json_string: String },
    Slot { slot: usize },
    Fields { fields: Fields },
    Secret(Key),
    Wire(Location),
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fields {
    source: String,
    exclude: Vec<String>,
    separator: String,
    #[serde(default)]
    sort: bool,
    #[serde(default)]
    omit_empty: bool,
    #[serde(default)]
    encoded: bool,
}
type Protect<'a> = &'a dyn Fn(&[u8]) -> Result<()>;
#[derive(Clone)]
pub struct Witness {
    pub op: String,
    pub decoded: Zeroizing<Vec<u8>>,
    pub encoded: Zeroizing<Vec<u8>>,
}
pub struct Projection {
    pub wire: Value,
    pub slots: Vec<Value>,
    // Only equality witnesses for the guest's crypto sightings. Never signing inputs.
    pub witnesses: Vec<Witness>,
    pub sanitized_hashes: BTreeMap<String, String>,
}
impl Projection {
    pub fn literal(wire: Value) -> Self {
        Self {
            wire,
            slots: vec![],
            witnesses: vec![],
            sanitized_hashes: BTreeMap::new(),
        }
    }
}
pub fn template(plan: &Value) -> &Value {
    plan.get("wire").unwrap_or(plan)
}

impl Plan {
    fn read(v: &Value) -> Result<Self> {
        fn buyer_fields(v: Option<&Value>) -> bool {
            v.is_none_or(|v| {
                v.as_array()
                    .is_some_and(|a| a.iter().all(|b| b.is_object() && b["at"].is_object()))
            })
        }
        ensure!(v.is_object() && v["wire"].is_object() && buyer_fields(v.get("buyer_fields")));
        if let Some(slots) = v.get("slots") {
            for (i, s) in slots.as_array().context("slots")?.iter().enumerate() {
                ensure!(
                    s.is_object()
                        && s["at"].is_object()
                        && ["key", "nonce_from", "aad_from"]
                            .iter()
                            .all(|k| s.get(k).is_none_or(Value::is_object))
                        && buyer_fields(s.get("plaintext_buyer_fields"))
                        && s["parts_from"].as_array().is_some_and(|p| {
                            p.iter().all(|v| {
                                v.is_object() && v.get("fields").is_none_or(Value::is_object)
                            })
                        })
                        && serde_json::from_value::<Slot>(s.clone()).is_ok(),
                    SlotError(i)
                );
            }
        }
        Ok(serde_json::from_value(v.clone())?)
    }
}

fn scalar(v: &Value) -> Result<Vec<u8>> {
    Ok(match v {
        Value::String(s) => s.as_bytes().to_vec(),
        Value::Number(_) | Value::Bool(_) => canonical(v),
        _ => bail!("buyer type"),
    })
}
fn sanitize(
    buyers: &[Buyer],
    msg: &mut Value,
    protect: Protect,
    field_at: fn(usize) -> SelectorField,
) -> Result<()> {
    for (i, b) in buyers.iter().enumerate() {
        let field = b.at.read(msg).context(field_at(i))?;
        let old = field.value()?;
        let new = buyer::generate(&b.generator)?;
        ensure!(
            std::mem::discriminant(&old) == std::mem::discriminant(&new)
                && (b.generator != "integer" || old.is_i64() || old.is_u64())
        );
        if old != new {
            protect(&scalar(&old)?)?;
        }
        let bytes = field.replacement(&new)?;
        b.at.replace(msg, field, &bytes, false)?;
    }
    Ok(())
}

fn decode(bytes: &[u8], encoding: &str) -> Result<Vec<u8>> {
    Ok(match encoding {
        "raw" => bytes.to_vec(),
        "base64" => BASE64_STANDARD.decode(bytes)?,
        "base64url" => BASE64_URL_SAFE_NO_PAD.decode(bytes)?,
        "hex" | "hex-upper" => {
            ensure!(bytes.len().is_multiple_of(2) && bytes.iter().all(u8::is_ascii_hexdigit));
            bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|p| Ok(u8::from_str_radix(std::str::from_utf8(p)?, 16)?))
                .collect::<Result<_>>()?
        }
        _ => bail!("encoding"),
    })
}
impl Key {
    fn bytes(&self, keys: &Credentials) -> Result<Zeroizing<Vec<u8>>> {
        let key = keys.get(&self.secret).context("credential")?;
        match self.decode.as_deref() {
            None => Ok(key.clone()),
            Some(fmt @ ("hex" | "base64")) => Ok(Zeroizing::new(decode(key, fmt)?)),
            _ => bail!("key decode"),
        }
    }
}

impl Selector {
    fn bytes(&self, msg: &mut Value, earlier: &[Vec<u8>]) -> Result<Vec<u8>> {
        match self {
            Self::Secret(_) => bail!("secret selector"),
            Self::Literal { literal } => Ok(BASE64_STANDARD.decode(literal)?),
            Self::JsonString { json_string } => Location::Json {
                json: json_string.clone(),
            }
            .read(msg)?
            .material(),
            Self::Slot { slot } => Ok(earlier.get(*slot).context("slot order")?.clone()),
            Self::Wire(loc) => Ok(loc.read(msg)?.selected),
            Self::Fields { fields: f } => {
                let location = match f.source.as_str() {
                    "query" => Location::Query { query: true },
                    "body" => Location::Body { body: true },
                    _ => bail!("field source"),
                };
                let source = location.read(msg)?;
                let mut fields = wire::fields(&source.selected)?;
                fields.retain(|p| {
                    !f.exclude.iter().any(|k| k.as_bytes() == p.name)
                        && !(f.omit_empty && p.value.is_empty())
                });
                if f.sort {
                    fields.sort_by(|a, b| a.name.cmp(&b.name));
                }
                let mut bytes = Vec::new();
                for (i, p) in fields.into_iter().enumerate() {
                    if i > 0 {
                        ensure!(bytes.len() + f.separator.len() <= 1 << 20);
                        bytes.extend_from_slice(f.separator.as_bytes());
                    }
                    if f.encoded {
                        bytes.extend_from_slice(p.wire_pair);
                    } else {
                        bytes.extend(p.name);
                        bytes.push(b'=');
                        bytes.extend(p.value);
                    }
                }
                Ok(bytes)
            }
        }
    }
}

fn verify_hash(algorithm: &str, key: Option<&[u8]>, msg: &[u8], observed: &[u8]) -> Result<bool> {
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Digest;
    macro_rules! verify {
        ($d:ty) => {{
            ensure!(
                observed.len() == <$d as Digest>::output_size(),
                "digest size"
            );
            if let Some(key) = key {
                let mut h = Hmac::<$d>::new_from_slice(key)?;
                h.update(msg);
                h.verify_slice(observed).is_ok()
            } else {
                bool::from(<$d>::digest(msg).as_slice().ct_eq(observed))
            }
        }};
    }
    Ok(match algorithm {
        "md5" => verify!(md5::Md5),
        "sha1" => verify!(sha1::Sha1),
        "sha256" => verify!(sha2::Sha256),
        "sha384" => verify!(sha2::Sha384),
        "sha512" => verify!(sha2::Sha512),
        _ => bail!("hash"),
    })
}
fn verify_rsa(pem: &[u8], id: Option<&str>, alg: &str, msg: &[u8], sig: &[u8]) -> Result<bool> {
    use rsa::{pkcs8::DecodePublicKey, traits::PublicKeyParts};
    let set;
    let pem = if let Some(id) = id {
        set = object(pem)?;
        set[id].as_str().context("key id")?
    } else {
        std::str::from_utf8(pem)?
    };
    let key = rsa::PublicKey::from_public_key_pem(pem)?;
    ensure!(sig.len() == key.size());
    Ok(match alg {
        "rsa-pkcs1-sha1" => key.pkcs1v15_verify::<sha1::Sha1>(msg, sig),
        "rsa-pkcs1-sha256" => key.pkcs1v15_verify::<sha2::Sha256>(msg, sig),
        "rsa-pkcs1-sha512" => key.pkcs1v15_verify::<sha2::Sha512>(msg, sig),
        _ => bail!("rsa algorithm"),
    }
    .is_ok())
}

#[derive(Debug)]
pub struct SlotError(pub usize);
impl std::fmt::Display for SlotError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "slot {}", self.0)
    }
}
impl std::error::Error for SlotError {}
impl Slot {
    fn check(
        &self,
        m: &plugin_package::Manifest,
        specs: &BTreeMap<String, Value>,
        negative: bool,
    ) -> Result<()> {
        let kind = match self.op.as_str() {
            "digest" => "digest",
            "hmac" => "hmac",
            "rsa-sign" => "rsa_sign",
            "aead-seal" => "aead",
            _ => bail!("operation"),
        };
        ensure!(
            Registry::values(kind).contains(&self.algorithm)
                && matches!(
                    self.encoding.as_str(),
                    "raw" | "hex" | "hex-upper" | "base64" | "base64url"
                )
        );
        ensure!(self.parts_from.len() <= 64 && self.plaintext_buyer_fields.len() <= 64);
        let seal = self.op == "aead-seal";
        ensure!(
            self.key.is_some() == (self.op == "hmac" || seal)
                && self.credential.is_some() == (self.op == "rsa-sign")
                && self.nonce_from.is_some() == seal
                && self.aad_from.is_some() == seal
                && (seal || self.plaintext_buyer_fields.is_empty())
        );
        for key in self
            .key
            .iter()
            .chain(self.parts_from.iter().filter_map(|p| {
                if let Selector::Secret(k) = p {
                    Some(k)
                } else {
                    None
                }
            }))
        {
            ensure!(
                m.credentials
                    .get(&key.secret)
                    .is_some_and(|t| t == "shared")
            );
            if let Some(fmt) = &key.decode {
                ensure!(
                    matches!(fmt.as_str(), "hex" | "base64")
                        && specs.get(&key.secret).is_none_or(|v| v["format"] == *fmt)
                );
            }
        }
        ensure!(
            self.nonce_from
                .iter()
                .chain(&self.aad_from)
                .all(|p| !matches!(p, Selector::Secret(_) | Selector::Slot { .. }))
        );
        if let Some(c) = &self.credential {
            ensure!(
                match (m.credentials.get(c).map(String::as_str), &self.key_id) {
                    (Some("rsa-public"), None) => true,
                    (Some("rsa-public-set"), Some(id)) => specs.get(c).is_none_or(|v| v["ids"]
                        .as_array()
                        .is_some_and(|ids| ids.contains(&json!(id)))),
                    _ => false,
                }
            );
        } else {
            ensure!(self.key_id.is_none());
        }
        ensure!(
            self.defect
                .as_deref()
                .is_none_or(|s| s == "wrong-message" && !seal && negative)
        );
        Ok(())
    }
}
pub fn validate(
    plan: &Value,
    m: &plugin_package::Manifest,
    specs: &BTreeMap<String, Value>,
    base: usize,
    negative: bool,
) -> Result<usize> {
    if plan.get("wire").is_none() {
        return Ok(0);
    }
    let plan = Plan::read(plan)?;
    ensure!(plan.buyer_fields.len() <= 64 && base + plan.slots.len() <= 64);
    let mut wire = plan.wire;
    let mut cleared = wire.clone();
    for (i, s) in plan.slots.iter().enumerate() {
        (|| -> Result<()> {
            s.check(m, specs, negative)?;
            if s.encoding == "raw" {
                ensure!(
                    matches!(
                        &s.at,
                        Location::Body { .. }
                            | Location::Query { .. }
                            | Location::Form { json: None, .. }
                    ),
                    "binary placement"
                );
            }
            let f = s.at.read(&mut wire).context(SelectorField::At)?;
            ensure!(f.material()? == s.at.marker(base + i)?.as_bytes());
            let f = s.at.read(&mut cleared).context(SelectorField::At)?;
            ensure!(f.material()? == s.at.marker(base + i)?.as_bytes());
            let clean = f.replacement(&json!("public"))?;
            s.at.replace(&mut cleared, f, &clean, false)?;
            for (field, selector) in s
                .parts_from
                .iter()
                .enumerate()
                .map(|(i, s)| (SelectorField::Part(i), s))
                .chain(s.nonce_from.iter().map(|s| (SelectorField::Nonce, s)))
                .chain(s.aad_from.iter().map(|s| (SelectorField::Aad, s)))
            {
                match selector {
                    Selector::Slot { slot } if *slot >= base + i => {
                        return Err(anyhow!("slot order").context(field));
                    }
                    Selector::Slot { .. } => (),
                    Selector::Secret(_) => (),
                    _ => {
                        selector.bytes(&mut wire, &[]).context(field)?;
                    }
                }
            }
            Ok(())
        })()
        .context(SlotError(i))?;
    }
    for (i, b) in plan.buyer_fields.iter().enumerate() {
        // A buyer substitution would let a different wire value match a fixed label.
        let label = match &b.at {
            Location::Header { header, .. } => recipe::algorithm_label(header),
            Location::Form { form, .. } if recipe::algorithm_label(form) => true,
            Location::Form {
                json: Some(json), ..
            }
            | Location::Json { json } => json.rsplit_once('/').is_some_and(|(_, key)| {
                recipe::algorithm_label(&key.replace("~1", "/").replace("~0", "~"))
            }),
            _ => false,
        };
        ensure!(!label, UnresolvedSlot);
        ensure!(
            b.at.read(&mut wire)
                .context(SelectorField::Buyer(i))?
                .value()?
                == buyer::generate(&b.generator)?
        );
    }
    no_markers(&cleared)?;
    Ok(plan.slots.len())
}

fn no_markers(wire: &Value) -> Result<()> {
    let mut fields = vec![canonical(&wire["headers"])];
    for name in ["raw_query", "body"] {
        if let Some(s) = wire[name].as_str() {
            fields.push(BASE64_STANDARD.decode(s)?);
        }
    }
    ensure!(
        fields
            .iter()
            .all(|b| !b.windows(7).any(|w| w == b"{{slot:"))
    );
    Ok(())
}

// Extract a signed range from the projected wire. Preserve every literal byte between
// earlier generated values, including JSON quotes, whitespace and trailing newlines.
fn public_parts(bytes: &[u8], slots: &[Slot], base: usize, count: usize) -> Result<Vec<Value>> {
    let mut rest = bytes;
    let mut out = Vec::new();
    while let Some(i) = rest.windows(7).position(|s| s == b"{{slot:") {
        if i != 0 {
            out.push(json!({"data":BASE64_STANDARD.encode(&rest[..i])}));
        }
        rest = &rest[i..];
        let mut found = None;
        for (j, s) in slots.iter().take(count).enumerate() {
            let mark = s.at.marker(base + j)?;
            if rest.starts_with(mark.as_bytes()) {
                // JSON escaping is the identity for these alphabets. A query transformation
                // with a variable escaped length cannot be represented as a slot operand.
                ensure!(
                    matches!(s.encoding.as_str(), "hex" | "hex-upper" | "base64url")
                        || s.encoding == "base64" && !mark.ends_with(":query}}")
                        || !mark.contains(":json") && !mark.contains(":query")
                );
                found = Some((base + j, mark.len()));
                break;
            }
        }
        let (j, n) = found.context("unsupported slot spelling")?;
        out.push(json!({"slot":j}));
        rest = &rest[n..];
    }
    if !rest.is_empty() || out.is_empty() {
        out.push(json!({"data":BASE64_STANDARD.encode(rest)}));
    }
    Ok(out)
}
struct Verified {
    encoded: Vec<u8>,
    decoded: Zeroizing<Vec<u8>>,
    nonce: Vec<u8>,
    aad: Vec<u8>,
}

pub fn project(
    raw: &Value,
    declaration: &Value,
    keys: &Credentials,
    protect: Protect,
    prior: &[Vec<u8>],
    negative: bool,
) -> Result<(bool, Projection)> {
    let plan = Plan::read(declaration)?;
    let mut original = raw.clone();
    no_markers(raw)?;
    let base = prior.len();
    let mut earlier = prior.to_vec();
    let mut verified = Vec::new();
    let mut input_bytes = 0usize;
    let mut output_bytes = 0usize;
    for (i, s) in plan.slots.iter().enumerate() {
        let v = (|| -> Result<Verified> {
            let encoded =
                s.at.read(&mut original)
                    .context(SelectorField::At)?
                    .material()?;
            let decoded = Zeroizing::new(decode(&encoded, &s.encoding)?);
            ensure!(!decoded.is_empty());
            // Replay emits one canonical spelling per encoding.
            if matches!(s.encoding.as_str(), "hex" | "hex-upper") {
                ensure!(encoded.iter().all(|c| if s.encoding == "hex" {
                    !c.is_ascii_uppercase()
                } else {
                    !c.is_ascii_lowercase()
                }));
            }
            protect(&encoded)?;
            protect(&decoded)?;
            output_bytes += encoded.len();
            ensure!(output_bytes <= 1 << 20);
            let key = s.key.as_ref().map(|k| k.bytes(keys)).transpose()?;
            let mut msg = Zeroizing::new(Vec::new());
            for (j, p) in s.parts_from.iter().enumerate() {
                let part = match p {
                    Selector::Secret(k) => k.bytes(keys)?,
                    _ => Zeroizing::new(
                        p.bytes(&mut original, &earlier)
                            .context(SelectorField::Part(j))?,
                    ),
                };
                ensure!(!part.windows(7).any(|w| w == b"{{slot:"));
                input_bytes += part.len();
                ensure!(input_bytes <= 1 << 20);
                msg.extend_from_slice(&part);
            }
            let param = |s: &Option<Selector>, m: &mut Value| {
                s.as_ref()
                    .map(|s| s.bytes(m, &earlier))
                    .transpose()
                    .map(Option::unwrap_or_default)
            };
            let nonce = param(&s.nonce_from, &mut original).context(SelectorField::Nonce)?;
            let aad = param(&s.aad_from, &mut original).context(SelectorField::Aad)?;
            input_bytes += nonce.len() + aad.len() + key.as_ref().map_or(0, |k| k.len());
            ensure!(input_bytes <= 1 << 20);
            let valid = match s.op.as_str() {
                "rsa-sign" => verify_rsa(
                    keys.get(s.credential.as_ref().context("credential")?)
                        .context("key")?,
                    s.key_id.as_deref(),
                    &s.algorithm,
                    &msg,
                    &decoded,
                )?,
                "hmac" | "digest" => verify_hash(
                    &s.algorithm,
                    key.as_ref().map(|k| k.as_slice()),
                    &msg,
                    &decoded,
                )?,
                "aead-seal" => {
                    use ring::aead::*;
                    ensure!(s.algorithm == "aes-256-gcm" && s.defect.is_none());
                    let aes = LessSafeKey::new(
                        UnboundKey::new(&AES_256_GCM, key.as_ref().context("key")?)
                            .map_err(|_| anyhow!("key"))?,
                    );
                    let mut cipher = decoded.clone();
                    let plain = aes
                        .open_in_place(
                            Nonce::try_assume_unique_for_key(&nonce)
                                .map_err(|_| anyhow!("nonce"))?,
                            Aad::from(&aad),
                            &mut cipher,
                        )
                        .map_err(|_| anyhow!("authentication"))?;
                    let mut resource = json!({"body":BASE64_STANDARD.encode(&*plain)});
                    sanitize(
                        &s.plaintext_buyer_fields,
                        &mut resource,
                        protect,
                        SelectorField::PlaintextBuyer,
                    )?;
                    ensure!(resource["body"] == BASE64_STANDARD.encode(&*msg));
                    true
                }
                _ => bail!("slot op"),
            };
            ensure!(if s.defect.is_some() {
                negative && s.defect.as_deref() == Some("wrong-message") && !valid
            } else {
                valid
            });
            Ok(Verified {
                encoded,
                decoded,
                nonce,
                aad,
            })
        })()
        .context(SlotError(i))?;
        earlier.push(v.encoded.clone());
        verified.push(v);
    }
    let mut projection = Projection::literal(raw.clone());
    sanitize(
        &plan.buyer_fields,
        &mut projection.wire,
        protect,
        SelectorField::Buyer,
    )?;
    for (i, (s, v)) in plan.slots.iter().zip(verified).enumerate() {
        (|| -> Result<()> {
            let mut parts = Vec::new();
            if s.defect.is_some() {
                // Conformance recognises a recorded bad-signature case by this part.
                parts.push(json!({"data":BASE64_STANDARD.encode(plugin_conformance::DEFECT_PART)}));
            }
            for (j, sel) in s.parts_from.iter().enumerate() {
                match sel {
                    Selector::Slot { slot } => {
                        ensure!(*slot < base + i);
                        parts.push(json!({"slot":slot}));
                    }
                    Selector::Secret(k) => parts.push(json!(k)),
                    _ => {
                        let safe = sel
                            .bytes(&mut projection.wire, &[])
                            .context(SelectorField::Part(j))?;
                        let fields = public_parts(&safe, &plan.slots, base, i)?;
                        if fields.iter().all(|p| p.get("data").is_some()) {
                            let before = sel
                                .bytes(&mut original, &[])
                                .context(SelectorField::Part(j))?;
                            if before != safe {
                                let old = plugin_host::package::digest(&before);
                                let new = plugin_host::package::digest(&safe);
                                protect(old.as_bytes())?;
                                ensure!(
                                    projection
                                        .sanitized_hashes
                                        .insert(old, new.clone())
                                        .is_none_or(|other| other == new)
                                );
                            }
                        }
                        parts.extend(fields);
                    }
                }
            }
            let mut slot =
                json!({"op":s.op,"algorithm":s.algorithm,"encoding":s.encoding,"parts":parts});
            if let Some(k) = &s.key {
                slot["key"] = json!(k);
            }
            if let Some(c) = &s.credential {
                slot["credential"] = json!(c);
            }
            if let Some(id) = &s.key_id {
                slot["key_id"] = json!(id);
            }
            if s.op == "aead-seal" {
                slot["nonce"] = BASE64_STANDARD.encode(&v.nonce).into();
                slot["aad"] = BASE64_STANDARD.encode(&v.aad).into();
            }
            let field = s.at.read(&mut projection.wire).context(SelectorField::At)?;
            ensure!(field.material()? == v.encoded);
            s.at.replace(
                &mut projection.wire,
                field,
                s.at.marker(base + i)?.as_bytes(),
                true,
            )?;
            projection.slots.push(slot);
            projection.witnesses.push(Witness {
                op: s.op.clone(),
                decoded: v.decoded,
                encoded: Zeroizing::new(v.encoded),
            });
            Ok(())
        })()
        .context(SlotError(i))?;
    }
    let matches = projection.wire == plan.wire;
    Ok((matches, projection))
}

// Descriptor fragments are hashes of observed public bytes. Rebind only an
// independently selected fragment whose entire byte range was sanitized.
pub fn sanitize_descriptors(v: &mut Value, hashes: &BTreeMap<String, String>) {
    if hashes.is_empty() {
        return;
    }
    match v {
        Value::Object(o) if o.len() == 1 && o.contains_key("sha256") => {
            if let Some(s) = o["sha256"].as_str().and_then(|s| hashes.get(s)) {
                o.insert("sha256".into(), json!(s));
            }
        }
        Value::Object(o) => o.values_mut().for_each(|v| sanitize_descriptors(v, hashes)),
        Value::Array(a) => a.iter_mut().for_each(|v| sanitize_descriptors(v, hashes)),
        _ => (),
    }
}

#[cfg(test)]
#[test]
fn encoded_query_pairs_preserve_escape_spelling_and_stable_decoded_order() -> Result<()> {
    let query = b"%7a=%3a&%73ign=x&a=one+two&empty=&z=%20";
    let mut wire = json!({"raw_query":BASE64_STANDARD.encode(query)});
    let mut spec = json!({"fields":{"source":"query","exclude":["sign"],"separator":"&","sort":true,"omit_empty":true}});
    let decoded: Selector = serde_json::from_value(spec.clone())?;
    assert_eq!(decoded.bytes(&mut wire, &[])?, b"a=one two&z=:&z= ");
    spec["fields"]["encoded"] = true.into();
    let encoded: Selector = serde_json::from_value(spec)?;
    assert_eq!(encoded.bytes(&mut wire, &[])?, b"a=one+two&%7a=%3a&z=%20");
    Ok(())
}
