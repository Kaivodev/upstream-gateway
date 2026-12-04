//! Trusted recording façade. Raw observations stay inside the host.
use super::*;
use crate::abi::v4::{Check, OrderStateScan, scan::percent_decoded};

// Minimum protected length for containment checks on identities, config, labels and set IDs.
const DISJOINT_CONTAINMENT_MIN_BYTES: usize = 8;

#[derive(Default)]
struct Protected {
    raw: Vec<Zeroizing<Vec<u8>>>,
    size: usize,
    scanner: OrderStateScan,
}
#[derive(Default)]
pub struct Inventory(Mutex<Protected>);
impl Replay {
    pub fn recording_inventory() -> Arc<Inventory> {
        Arc::default()
    }
    pub fn check_recording_document(scan: &OrderStateScan, path: &str, bytes: &[u8]) -> Result<()> {
        let scanner = scan.any_length_scanner();
        ensure!(!scanner.bytes(bytes), "protected value");
        // Both callers supply canonical serializer output (fixture or complete report).
        // A report containing many cases can exceed the single-fixture JSON read limit.
        let doc: Value = serde_json::from_slice(bytes)?;
        ensure!(doc.is_object(), "recording document");
        let mut budget = 16usize << 20;
        inspect(scanner, path.as_bytes(), &mut budget, 0)?;
        walk(scanner, &doc, &mut budget, 0)
    }
    pub fn recording_cases(m: &Manifest) -> BTreeMap<&str, &'static [&'static str]> {
        sample::operations(m)
    }
    pub fn check_recording_specs(m: &Manifest, v: &Value) -> Result<()> {
        keys::validate(m, &serde_json::from_value(v.clone())?)
    }
    /// Apply the same cumulative input, output and expansion budgets before staging.
    pub fn check_recorded_fixture(m: &Manifest, bytes: &[u8]) -> Result<()> {
        sample::Sample::parse(bytes, m).map(drop)
    }
    pub fn check_recording_result(op: &str, result: &Value) -> Result<()> {
        codec::result(op, result).map(drop)
    }
    pub fn check_recording_input(op: &str, input: &Value) -> Result<()> {
        codec::input(op, input).map(drop)
    }
}
impl Inventory {
    pub fn credential(&self, text: &str) -> Result<()> {
        self.protect(text.as_bytes())?;
        if text.len().is_multiple_of(2) && text.bytes().all(|b| b.is_ascii_hexdigit()) {
            let b = Zeroizing::new(
                (0..text.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&text[i..i + 2], 16))
                    .collect::<Result<Vec<_>, _>>()?,
            );
            self.protect(&b)?;
        }
        for engine in [
            BASE64_STANDARD,
            BASE64_STANDARD_NO_PAD,
            BASE64_URL_SAFE,
            BASE64_URL_SAFE_NO_PAD,
        ] {
            if let Ok(bytes) = engine.decode(text) {
                self.protect(&Zeroizing::new(bytes))?;
                break;
            }
        }
        let pem = text.trim_ascii();
        if pem.starts_with("-----BEGIN PRIVATE KEY-----") {
            use rsa::pkcs8::{DecodePrivateKey, EncodePublicKey, LineEnding};
            let public = rsa::PrivateKey::from_pkcs8_pem(pem)?.to_public_key();
            self.protect(public.to_public_key_der()?.as_bytes())?;
            self.protect(public.to_public_key_pem(LineEnding::LF)?.as_bytes())?;
        }
        if pem.starts_with("-----BEGIN ") {
            // Also register the PEM as it would be supplied without the leading whitespace.
            self.protect(text.trim_ascii_start().as_bytes())?;
            let der = Zeroizing::new(
                pem.lines()
                    .filter(|l| !l.starts_with("-----"))
                    .collect::<String>(),
            );
            self.protect(&Zeroizing::new(BASE64_STANDARD.decode(der.as_bytes())?))?;
        }
        Ok(())
    }

    /// A short public identifier must neither reveal a fragment of protected
    /// material nor contain it. Even shorter protected values forbid exact aliases.
    pub fn disjoint_identity(&self, id: &[u8]) -> bool {
        use memchr::memmem::find;
        self.0.lock().unwrap().raw.iter().all(|value| {
            id != value.as_slice()
                && (value.len() < DISJOINT_CONTAINMENT_MIN_BYTES
                    || (find(value, id).is_none() && find(id, value).is_none()))
        })
    }

    pub fn protect(&self, bytes: &[u8]) -> Result<()> {
        let mut p = self.0.lock().unwrap();
        if bytes.is_empty() || p.raw.iter().any(|v| v.as_slice() == bytes) {
            return Ok(());
        }
        p.size += bytes.len();
        ensure!(p.size <= 1 << 20 && p.raw.len() < 1024, "inventory limit");
        p.raw.push(Zeroizing::new(bytes.to_vec()));
        p.scanner.include(Some(bytes));
        Ok(())
    }
    pub fn check(&self, path: &str, bytes: &[u8]) -> Result<()> {
        let p = self.0.lock().unwrap();
        ensure!(p.size <= 1 << 20, "inventory limit");
        Replay::check_recording_document(&p.scanner, path, bytes)
    }

    /// Move the completed scanner into the publication gate. An outstanding
    /// observer would still be able to discover protected bytes.
    pub fn finish(self: Arc<Self>) -> Result<OrderStateScan> {
        let inventory = Arc::into_inner(self).context("recording observer still active")?;
        let p = inventory.0.into_inner().unwrap();
        ensure!(p.size <= 1 << 20, "inventory limit");
        Ok(p.scanner)
    }
    pub fn operation(self: &Arc<Self>) -> Observation {
        Observation {
            inner: Arc::new(Recorder {
                signatures: Mutex::default(),
                inventory: Some(self.clone()),
                inbound: Default::default(),
                expected: vec![],
                pos: Mutex::default(),
                exchanges: vec![],
                services: None,
            }),
        }
    }
}
// Check decoded byte fields and containers without interpreting a path or following a reference.
fn inspect(s: &Scanner, b: &[u8], budget: &mut usize, depth: usize) -> Result<()> {
    *budget = budget.checked_sub(b.len()).context("scan budget")?;
    ensure!(
        depth <= 8 && !s.bytes(b),
        "protected value or encoding depth"
    );
    if b.is_empty() {
        return Ok(());
    }
    if b.contains(&b'&') && b.contains(&b'=') {
        let (fields, _) = crate::form::parse_query(b);
        for values in fields.values().filter(|vs| vs.len() > 1) {
            inspect(s, &Zeroizing::new(values.concat()), budget, depth + 1)?;
        }
    }
    let percent = percent_decoded(b, false);
    if percent.as_ref() != b {
        inspect(s, &percent, budget, depth + 1)?;
    }
    if b.contains(&b'+') {
        let form = percent_decoded(b, true);
        if form != percent {
            inspect(s, &form, budget, depth + 1)?;
        }
    }
    for engine in [
        BASE64_STANDARD,
        BASE64_STANDARD_NO_PAD,
        BASE64_URL_SAFE,
        BASE64_URL_SAFE_NO_PAD,
    ] {
        if let Ok(decoded) = engine.decode(b) {
            ensure!(depth < 8, "encoding depth");
            inspect(s, &Zeroizing::new(decoded), budget, depth + 1)?;
            break;
        }
    }
    // Visit every quoted token, including duplicate or escaped member names in
    // an ignored body. Deserializing into an object here would discard earlier values.
    let mut rest = b;
    while let Some(start) = memchr::memchr(b'"', rest) {
        rest = &rest[start..];
        let mut end = 1;
        while end < rest.len() {
            match rest[end] {
                b'\\' => end += 2,
                b'"' => break,
                _ => end += 1,
            }
        }
        if end >= rest.len() {
            break;
        }
        let token = &rest[..=end];
        if let Ok(text) = serde_json::from_slice::<String>(token) {
            inspect(s, Zeroizing::new(text).as_bytes(), budget, depth + 1)?;
        }
        rest = &rest[end + 1..];
    }
    Ok(())
}
fn walk(s: &Scanner, v: &Value, budget: &mut usize, depth: usize) -> Result<()> {
    match v {
        Value::String(text) => inspect(s, text.as_bytes(), budget, depth)?,
        Value::Object(o) => {
            if let Some(headers) = o.get("headers").and_then(Value::as_object) {
                for vs in headers
                    .values()
                    .filter_map(Value::as_array)
                    .filter(|vs| vs.len() > 1)
                {
                    let joined =
                        Zeroizing::new(vs.iter().filter_map(Value::as_str).collect::<String>());
                    inspect(s, joined.as_bytes(), budget, depth + 1)?;
                }
            }
            if let Some(parts) = o.get("parts").and_then(Value::as_array) {
                let data = |v: &Value| v.get("data").is_some_and(Value::is_string);
                for run in parts
                    .chunk_by(|a, b| data(a) == data(b))
                    .filter(|v| v.len() > 1 && data(&v[0]))
                {
                    let mut bytes = Zeroizing::new(Vec::new());
                    for part in run {
                        BASE64_STANDARD
                            .decode_vec(part["data"].as_str().context("slot data")?, &mut bytes)?;
                    }
                    inspect(s, &bytes, budget, depth + 1)?;
                }
            }
            for (k, v) in o {
                inspect(s, k.as_bytes(), budget, depth)?;
                walk(s, v, budget, depth)?;
            }
        }
        Value::Array(a) => {
            for v in a {
                walk(s, v, budget, depth)?;
            }
        }
        _ => ensure!(!s.bytes(&canonical(v)), "protected value"),
    }
    Ok(())
}
#[derive(Clone)]
pub struct Observation {
    pub(super) inner: Arc<Recorder>,
}
impl Recorder {
    pub(in crate::abi::v4) fn protect(&self, b: &[u8]) -> Check<()> {
        if let Some(i) = &self.inventory {
            i.protect(b).map_err(|_| "host_service")?;
        }
        Ok(())
    }
    pub(in crate::abi::v4) fn recording(&self) -> bool {
        self.inventory.is_some()
    }
    pub(in crate::abi::v4) fn derived(&self, b: &[u8]) -> bool {
        self.signatures.lock().unwrap().contains(b)
    }
    pub(in crate::abi::v4) fn inbound(&self, kind: &'static str, bytes: &[u8]) -> Check<()> {
        if self.recording() {
            let mut sightings = self.inbound.lock().unwrap();
            if sightings.len() >= 64 {
                return Err("host_service");
            }
            self.protect(bytes)?;
            sightings.push((kind, Zeroizing::new(bytes.to_vec())));
        }
        Ok(())
    }
}
impl Observation {
    /// The recorder supplies independently verified material. Observations are equality
    /// witnesses only and cannot contribute a signing operand or a fixture byte.
    pub fn inbound_covered<'a>(
        &self,
        verified: impl Iterator<Item = (&'a str, &'a [u8], &'a [u8])>,
    ) -> bool {
        let mut sightings = self.inner.inbound.lock().unwrap();
        for (kind, decoded, encoded) in verified {
            sightings.retain(|(op, bytes)| {
                let corresponding =
                    *op == kind || *op == "equal" && matches!(kind, "digest" | "hmac");
                !(corresponding && (bytes.as_slice() == decoded || bytes.as_slice() == encoded))
            });
        }
        sightings.is_empty()
    }
    pub fn template(&self, r: &HttpRequest) -> Result<Value> {
        let mut sig = self.inner.signatures.lock().unwrap();
        let mut out = r.clone();
        let (path, q) = r
            .url
            .split_once('?')
            .map_or((r.url.as_str(), None), |(p, q)| (p, Some(q)));
        let text = |sig: &mut Signatures, s: &str, p: bool| -> Result<String> {
            Ok(sig.project_field(s, p)?.unwrap_or_else(|| s.into()))
        };
        out.url = text(&mut sig, path, false)?;
        if let Some(q) = q {
            out.url.push('?');
            out.url.push_str(&text(&mut sig, q, true)?);
        }
        out.method = text(&mut sig, &r.method, false)?;
        for (name, vs) in &mut out.headers {
            *name = text(&mut sig, name, false)?;
            for v in vs {
                *v = text(&mut sig, v, false)?;
            }
        }
        if let Some(b) = sig.render(&r.body, spelling::form(r))? {
            out.body = b;
        }
        ensure!(
            sig.matches_request(r, &out) && !sig.mismatch,
            "ambiguous template"
        );
        Ok(out.write())
    }
    pub fn run(
        &self,
        host: &Host,
        loaded: &Loaded,
        op: &str,
        input: &Value,
        env: Arc<dyn Environment>,
    ) -> Result<Value> {
        let input = codec::input(op, input)?;
        let mut state = State::new(loaded, env, Default::default(), &[]);
        state.replay = Some(self.inner.clone());
        let mut exec = host.run_operation(loaded, input, state, loaded.class());
        self.inner
            .project_instruction(loaded.manifest(), op, &mut exec)?;
        let actual = project(exec)?;
        let sig = self.inner.signatures.lock().unwrap();
        ensure!(
            !sig.mismatch && actual["code"] != "secret_leak",
            "unsafe observation"
        );
        for b in sig.values.iter().map(|(_, v)| v).chain(&sig.raw) {
            self.inner.inventory.as_ref().unwrap().protect(b)?;
        }
        let unplaced = (1..=sig.values.len())
            .filter(|id| !sig.placed.contains(id))
            .collect::<Vec<_>>();
        Ok(
            json!({"expected":actual,"signatures":sig.descriptors.iter().map(Descriptor::write).collect::<Vec<_>>(),"unplaced_signatures":unplaced}),
        )
    }
}

#[cfg(test)]
#[test]
fn whole_run_inventory_retains_placement_intermediates_after_state_drop() -> Result<()> {
    use crate::abi::v4::tests::{admitted, manifest, sdk::example};
    use sha2::{Digest, Sha256};
    struct Provider(Zeroizing<Vec<u8>>);
    impl Environment for Provider {
        fn secret(&self, _: &str, _: &Cancellation) -> Result<Zeroizing<Vec<u8>>> {
            Ok(self.0.clone())
        }
    }
    let mut m = json!(manifest("payment", &["query_payment"], "standard"));
    m["credentials"] = json!({"shared":"shared"});
    m["requires"] = json!(["crypto.digest@1", "http.secret-header@1"]);
    m["secret_placements"] = json!([{"in":"header","name":"x-proof","credential":"shared",
        "transform":[{"digest":"sha256","encoding":"hex"},{"digest":"sha256","encoding":"hex"}]}]);
    let host = Host::new(Options::replay("payment"))?;
    let loaded = host.load_v4(
        &admitted(Manifest::parse(&canonical(&m))?)?,
        &example("query-payment"),
    )?;
    let inv = Replay::recording_inventory();
    let mut key = [0; 32];
    getrandom::fill(&mut key).unwrap();
    let raw = Sha256::digest(key);
    let encoded = hex(&raw);
    let mut state = State::new(
        &loaded,
        Arc::new(Provider(Zeroizing::new(key.to_vec()))),
        Cancellation::default(),
        &[],
    );
    state.replay = Some(inv.operation().inner);
    state.prepare(false).map_err(anyhow::Error::msg)?;
    drop(state);
    for value in [raw.as_slice(), encoded.as_bytes()] {
        let sample = canonical(&json!({"body":BASE64_STANDARD.encode(value)}));
        ensure!(
            inv.check("earlier.json", &sample).is_err(),
            "missing transform"
        );
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn independent_witnesses_must_cover_every_guest_crypto_sighting() -> Result<()> {
    let op = Replay::recording_inventory().operation();
    op.inner
        .inbound("equal", b"observed-a")
        .map_err(anyhow::Error::msg)?;
    op.inner
        .inbound("rsa-sign", b"observed-b")
        .map_err(anyhow::Error::msg)?;
    assert!(!op.inbound_covered([("digest", &b"observed-a"[..], &b""[..])].into_iter()));
    assert!(!op.inbound_covered([("hmac", &b"observed-b"[..], &b""[..])].into_iter()));
    assert!(op.inbound_covered([("rsa-sign", &b"observed-b"[..], &b""[..])].into_iter()));
    Ok(())
}

#[cfg(test)]
#[test]
fn numeric_members_are_scanned_in_their_parsed_spelling() -> Result<()> {
    let inv = Replay::recording_inventory();
    inv.protect(b"123456789")?;
    assert!(inv.check("early", br#"{"n":1.23456789e8}"#).is_err());
    inv.check("early", br#"{"n":1.23456788e8}"#)
}

#[cfg(test)]
#[test]
fn intermediate_graph_digest_protects_its_pre_encoding_bytes() -> Result<()> {
    use crate::abi::v4::{
        common::kaivo::crypto::crypto::Host as Crypto,
        tests::{admitted, manifest, sdk::example},
    };
    use sha2::{Digest, Sha256};
    struct Provider(Zeroizing<Vec<u8>>);
    impl Environment for Provider {
        fn secret(&self, _: &str, _: &Cancellation) -> Result<Zeroizing<Vec<u8>>> {
            Ok(self.0.clone())
        }
    }
    let mut m = json!(manifest("payment", &["query_payment"], "standard"));
    m["credentials"] = json!({"shared":"shared"});
    m["requires"] = json!(["crypto.digest@1"]);
    let host = Host::new(Options::replay("payment"))?;
    let loaded = host.load_v4(
        &admitted(Manifest::parse(&canonical(&m))?)?,
        &example("query-payment"),
    )?;
    let inv = Replay::recording_inventory();
    let mut key = [0; 32];
    getrandom::fill(&mut key).unwrap();
    let intermediate = Sha256::digest([key.as_slice(), b"context"].concat());
    let sample = canonical(&json!({"body":BASE64_STANDARD.encode(intermediate)}));
    inv.check("early.json", &sample)?;
    let mut state = State::new(
        &loaded,
        Arc::new(Provider(Zeroizing::new(key.to_vec()))),
        Cancellation::default(),
        &[],
    );
    state.replay = Some(inv.operation().inner);
    state.prepare(false).map_err(anyhow::Error::msg)?;
    state.deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let digest = |operands| Node {
        op: "digest".into(),
        algorithm: "sha256".into(),
        encoding: "hex".into(),
        operands,
        key: None,
    };
    let result = state.compute(vec![
        digest(vec![
            Operand::Secret("shared".into()),
            Operand::Data(b"context".to_vec()),
        ]),
        digest(vec![Operand::Node(0)]),
    ])?;
    ensure!(result == hex(&Sha256::digest(hex(&intermediate))).as_bytes());
    drop(state);
    ensure!(
        inv.check("early.json", &sample).is_err(),
        "intermediate digest missed"
    );
    Ok(())
}

#[cfg(test)]
#[test]
fn private_pem_whitespace_variants_protect_the_same_spellings() -> Result<()> {
    use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};

    let private = rsa::PrivateKey::new(&mut getrandom::SysRng, 2048)?;
    let pem = private.to_pkcs8_pem(LineEnding::LF)?;
    let der = private.to_pkcs8_der()?;
    let public = private.to_public_key();
    let public_der = public.to_public_key_der()?;
    let public_pem = public.to_public_key_pem(LineEnding::LF)?;
    for prefix in ["", "\n", "   "] {
        let inventory = Replay::recording_inventory();
        inventory.credential(&format!("{prefix}{}", pem.as_str()))?;
        let scanner = inventory.finish()?;
        for (form, bytes) in [
            ("private DER", der.as_bytes()),
            (
                "base64 private DER",
                BASE64_STANDARD.encode(der.as_bytes()).as_bytes(),
            ),
            ("private PEM", pem.as_bytes()),
            ("public DER", public_der.as_bytes()),
            (
                "base64 public DER",
                BASE64_STANDARD.encode(public_der.as_bytes()).as_bytes(),
            ),
            ("public PEM", public_pem.as_bytes()),
        ] {
            assert!(scanner.matches(bytes), "prefix {prefix:?}, {form}");
        }
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn credential_acquisition_covers_every_guest_secret_decode_format() -> Result<()> {
    let mut raw = [0; 32];
    getrandom::fill(&mut raw).unwrap();
    // Exercise distinct alphabets and both padding choices on the same bytes.
    raw[..3].copy_from_slice(&[0xfb, 0xff, 0xff]);
    let sample = canonical(&json!({"body":BASE64_URL_SAFE_NO_PAD.encode(raw)}));
    for text in [
        hex(&raw),
        BASE64_STANDARD.encode(raw),
        BASE64_STANDARD_NO_PAD.encode(raw),
        BASE64_URL_SAFE.encode(raw),
        BASE64_URL_SAFE_NO_PAD.encode(raw),
    ] {
        let inventory = Replay::recording_inventory();
        inventory.credential(&text)?;
        // Check the underlying bytes directly so matching the original text
        // in a serialized fixture cannot conceal a missing decode.
        assert!(inventory.0.lock().unwrap().scanner.matches(&raw));
        assert!(inventory.check("early", &sample).is_err());
    }
    Ok(())
}
