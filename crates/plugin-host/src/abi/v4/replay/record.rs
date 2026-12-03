use super::super::common::kaivo::crypto::crypto::{Node, Operand};
use super::{
    codec::Codec,
    keys::Keys,
    sample::Exchange,
    signature::{Atom, Descriptor, Part},
    spelling::{contains_signature_marker, marker, spelling, suffix},
    *,
};
use crate::{
    environment::{Cancellation, Connection, Environment, Incoming, MissingResponse, Transport},
    types::HttpRequest,
};
use std::{io::Cursor, sync::Mutex, time::Instant};
use zeroize::Zeroizing;

#[path = "observation.rs"]
mod observation;
use observation::Signatures;
#[path = "metrics.rs"]
mod metrics;
#[derive(Default)]
struct Position {
    next: usize,
    mismatch: bool,
    returned_transport_error: bool,
}
type Sighting = (&'static str, Zeroizing<Vec<u8>>);
pub(in crate::abi::v4) struct Recorder {
    signatures: Mutex<Signatures>,
    inventory: Option<Arc<capture::Inventory>>,
    inbound: Mutex<Vec<Sighting>>,
    expected: Vec<Descriptor>,
    pos: Mutex<Position>,
    exchanges: Vec<Exchange>,
    services: Option<ReplayServices>,
}
struct ReplayServices {
    keys: Keys,
    config: Config,
    time: crate::time::Timestamp,
    random: Mutex<crate::replay::SeedStream>,
}
impl Recorder {
    pub(super) fn new(f: &sample::Sample, exchanges: Vec<Exchange>, keys: Keys) -> Self {
        Self {
            signatures: Mutex::default(),
            inventory: None,
            inbound: Default::default(),
            expected: f.signatures.clone(),
            pos: Mutex::default(),
            exchanges,
            services: Some(ReplayServices {
                keys,
                config: f.config.clone(),
                time: crate::time::parse(&f.time).unwrap(),
                random: Mutex::new(crate::replay::SeedStream::new(
                    BASE64_STANDARD
                        .decode(&f.random_seed)
                        .unwrap()
                        .try_into()
                        .unwrap(),
                )),
            }),
        }
    }
    pub(super) fn scan(&self, scanner: &mut Scanner) -> Result<()> {
        let keys = &self.services.as_ref().context("missing replay keys")?.keys;
        use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
        for value in keys.secrets.values().chain(keys.decoded.values()) {
            scanner.add(value);
        }
        for pem in keys.public.values() {
            scanner.add(pem.as_bytes());
        }
        for key in keys.private.values().chain(keys.signers.values()) {
            scanner.add(key.to_pkcs8_pem(LineEnding::LF)?.as_bytes());
            scanner.add(key.to_pkcs8_der()?.as_bytes());
            scanner.add(
                key.to_public_key()
                    .to_public_key_pem(LineEnding::LF)?
                    .as_bytes(),
            );
            scanner.add(key.to_public_key().to_public_key_der()?.as_bytes());
        }
        // Protect the returned and pre-encoding bytes in all Scanner spellings. Arbitrary
        // guest transformations (such as decimal digits) are outside that finite set.
        let signatures = self.signatures.lock().unwrap();
        for value in signatures
            .values
            .iter()
            .map(|(_, v)| v)
            .chain(&signatures.raw)
        {
            scanner.add(value);
        }
        Ok(())
    }
    // Remember a signed terminal create even if the host drops its invalid result.
    // Only a validated, completed offline instruction may carry a signature.
    pub(in crate::abi::v4) fn observe_create_result(&self, step: &super::super::step::Step) {
        use super::super::{measure::Measure, ops::create_payment, step::Step};
        if !matches!(
            step,
            Step::CreatePayment(create_payment::Step::Done(_) | create_payment::Step::Fail(_))
        ) {
            return;
        }
        let mut sig = self.signatures.lock().unwrap();
        let mut scan = Scanner::default();
        for s in sig.values.iter().map(|(_, v)| v).chain(&sig.raw) {
            scan.add(s);
        }
        sig.signed_create_result = step.leaks(&scan);
    }
    pub(super) fn project_instruction(
        &self,
        m: &Manifest,
        op: &str,
        exec: &mut Execution,
    ) -> Result<()> {
        let mut sig = self.signatures.lock().unwrap();
        if let Outcome::Completed(Completed::Payment(p)) = &mut exec.result {
            if offline_create(m, op, exec.requests)
                && let Some(i) = &mut p.payment.instruction
            {
                instruction_fields(i, |s, q| sig.project_field(s, q))?;
            }
        } else if sig.signed_create_result {
            bail!("secret_leak: regenerated value in rejected create result");
        }
        Ok(())
    }
    pub(super) fn matched(&self) -> bool {
        let pos = self.pos.lock().unwrap();
        let sig = self.signatures.lock().unwrap();
        !pos.mismatch
            && pos.next == self.exchanges.len()
            && !sig.mismatch
            && sig.values.len() == self.expected.len()
    }
    // The driver also uses transport_error for a real request deadline. Only
    // the recorder can attest that its own send returned a transport error.
    pub(super) fn check_transport(&self, outcome: &Outcome) -> Result<()> {
        if matches!(
            outcome,
            Outcome::NotSent {
                code: "transport_error",
                ..
            } | Outcome::Unknown {
                code: "transport_error",
                ..
            }
        ) {
            ensure!(
                self.pos.lock().unwrap().returned_transport_error,
                "replay transport deadline"
            );
        }
        Ok(())
    }
    pub(in crate::abi::v4) fn observe_compute(&self, nodes: &[Node], secret: bool, value: &[u8]) {
        let mut signatures = self.signatures.lock().unwrap();
        let expected = self.inventory.is_none().then_some(self.expected.as_slice());
        signatures.compute(expected, nodes, secret, value);
    }
}
impl Environment for Recorder {
    fn config(&self, _: &Cancellation) -> Config {
        self.services
            .as_ref()
            .map(|s| s.config.clone())
            .unwrap_or_default()
    }
    fn secret(&self, n: &str, _: &Cancellation) -> Result<Zeroizing<Vec<u8>>> {
        self.services
            .as_ref()
            .context("missing replay service")?
            .keys
            .secrets
            .get(n)
            .cloned()
            .context("missing shared credential")
    }
    fn private_key(&self, n: &str, _: &Cancellation) -> Option<Arc<rsa::PrivateKey>> {
        self.services.as_ref()?.keys.private.get(n).cloned()
    }
    fn public_key_pem(&self, n: &str, _: Instant, _: &Cancellation) -> Result<String> {
        self.services
            .as_ref()
            .context("missing replay service")?
            .keys
            .public
            .get(n)
            .cloned()
            .context("missing public credential")
    }
    fn now(&self, _: Instant, _: &Cancellation) -> Result<crate::time::Timestamp> {
        Ok(self
            .services
            .as_ref()
            .context("missing replay service")?
            .time)
    }
    fn random(&self, b: &mut [u8], _: Instant, _: &Cancellation) -> Result<()> {
        self.services
            .as_ref()
            .context("missing replay service")?
            .random
            .lock()
            .unwrap()
            .fill(b);
        Ok(())
    }
    fn transport(&self) -> Option<&dyn Transport> {
        Some(self)
    }
}
impl Transport for Recorder {
    fn open(
        &self,
        template: &HttpRequest,
        _: Instant,
        _: &Cancellation,
    ) -> Result<Box<dyn Connection + '_>> {
        let mut pos = self.pos.lock().unwrap();
        let Some(x) = self.exchanges.get(pos.next) else {
            pos.mismatch = true;
            bail!("unexpected request");
        };
        if !self
            .signatures
            .lock()
            .unwrap()
            .matches_request(template, &x.request)
        {
            pos.mismatch = true;
            bail!("recorded template mismatch");
        }
        if x.error.as_deref() == Some("connect") {
            pos.next += 1;
            bail!("recorded connect failure");
        }
        Ok(Box::new(self))
    }
    fn send(
        &self,
        template: &HttpRequest,
        wire: &HttpRequest,
        _: Instant,
        _: &Cancellation,
    ) -> Result<Incoming> {
        let mut pos = self.pos.lock().unwrap();
        if wire.method != template.method || has_placeholder(wire) {
            pos.mismatch = true;
            pos.returned_transport_error = true;
            bail!("invalid expanded wire request");
        }
        let x = self.exchanges.get(pos.next).context("unexpected send")?;
        pos.next += 1;
        let Some(response) = &x.response else {
            if x.error.as_deref() == Some("no_response") {
                return Err(MissingResponse.into());
            }
            pos.returned_transport_error = true;
            bail!("recorded transport error");
        };
        let r = types::Response::read(response)?;
        Ok(Incoming {
            status: r.status,
            headers: r.headers,
            body: Box::new(Cursor::new(r.body)),
        })
    }
}

fn has_placeholder(request: &HttpRequest) -> bool {
    let contains = |b: &[u8]| memchr::memmem::find(b, b"{{secret:").is_some();
    let field = |b: &[u8]| {
        let decoded = super::super::scan::decoded(b);
        contains(&decoded) || super::super::scan::escaped_match(&decoded, contains)
    };
    field(request.method.as_bytes())
        || field(request.url.as_bytes())
        || field(&request.body)
        || request.headers.iter().any(|(name, values)| {
            field(name.as_bytes()) || values.iter().any(|s| field(s.as_bytes()))
        })
}

#[path = "capture.rs"]
mod capture;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::v4::replay::spelling::MARK;
    #[test]
    fn graph_edges_and_operand_boundaries_are_recorded() {
        use crate::abi::v4::replay::tests::config_manifest;
        let m = config_manifest();
        let mut sig = Signatures::default();
        sig.observe(b"first-result");
        let recording = json!({
            "prefix":[{"op":"digest","algorithm":"sha256","encoding":"raw","parts":[{"sha256":digest(b"public")}]}],
            "op":"hmac","algorithm":"sha256","encoding":"hex","key":{"value":1},
            "parts":[{"node":0},[{"sha256":digest(b"id=")},{"value":1}]]
        });
        let d = Descriptor::read(&recording, &m, 1).unwrap();
        let mut nodes = [
            Node {
                op: "digest".into(),
                algorithm: "sha256".into(),
                encoding: "raw".into(),
                key: None,
                operands: vec![Operand::Data(b"public".to_vec())],
            },
            Node {
                op: "hmac".into(),
                algorithm: "sha256".into(),
                encoding: "hex".into(),
                key: Some(Operand::Data(b"first-result".to_vec())),
                operands: vec![Operand::Node(0), Operand::Data(b"id=first-result".to_vec())],
            },
        ];
        assert!(d.matches(&nodes, |data| sig.data_part(data)));
        nodes[0].algorithm = "sha512".into();
        assert!(!d.matches(&nodes, |data| sig.data_part(data)));
        nodes[0].algorithm = "sha256".into();
        nodes[1].operands = vec![
            Operand::Node(0),
            Operand::Data(b"id=".to_vec()),
            Operand::Data(b"first-result".to_vec()),
        ];
        assert!(!d.matches(&nodes, |data| sig.data_part(data)));
    }
    #[test]
    fn repeated_headers_require_the_same_number_of_values() {
        let sig = Signatures::default();
        let expected = vec![("X-Test".into(), vec!["first".into(), "again".into()])];
        let mut actual = expected.clone();
        actual[0].1.push("extra".into());
        assert!(!sig.headers(&actual, &expected));
    }
    #[test]
    fn query_signature_spelling_is_part_of_the_recording() {
        let mut sig = Signatures::default();
        sig.observe(b"a/b");
        let request = |query: &str| HttpRequest {
            method: "GET".into(),
            url: format!("https://api.example.com/path?q={query}"),
            body: vec![],
            headers: vec![],
        };
        let raw = request("TEST_SIGNATURE_REGENERATED_AT_REPLAY_1");
        let upper = request("TEST_SIGNATURE_REGENERATED_AT_REPLAY_1_PCT");
        assert!(!sig.matches_request(&request("a%2Fb"), &raw));
        assert!(sig.matches_request(&request("a%2Fb"), &upper));
        assert!(!sig.matches_request(&request("a%2fb"), &upper));
        sig.observe(b"a /b");
        for (wire, style) in [
            ("a /b", ""),
            ("a%20%2Fb", "_PCT"),
            ("a%20%2fb", "_PCT_LOWER"),
            ("a+%2Fb", "_FORM"),
            ("a+%2fb", "_FORM_LOWER"),
            ("%61%20%2F%62", "_PCT_ALL"),
            ("%61%20%2f%62", "_PCT_ALL_LOWER"),
            ("%61+%2fb", "_MIX_2130_"),
        ] {
            assert!(
                sig.matches_request(
                    &request(wire),
                    &request(&format!("TEST_SIGNATURE_REGENERATED_AT_REPLAY_2{style}"))
                ),
                "{style}"
            );
        }
        // Literal suffix text beside a raw value cannot impersonate a spelling.
        assert!(!sig.matches_request(&request("a/b_PCT"), &upper));
        let body = |media: &str, data: &str| HttpRequest {
            method: "POST".into(),
            url: "https://api.example.com/path".into(),
            headers: vec![("Content-Type".into(), vec![media.into()])],
            body: data.as_bytes().into(),
        };
        for (media, permitted) in [
            ("application/x-www-form-urlencoded; charset=UTF-8", true),
            ("application/json", false),
            ("application/octet-stream", false),
        ] {
            assert_eq!(
                sig.matches_request(
                    &body(media, "a%2Fb"),
                    &body(media, "TEST_SIGNATURE_REGENERATED_AT_REPLAY_1_PCT")
                ),
                permitted
            );
        }
    }
    #[test]
    fn longest_raw_and_encoded_signatures_preserve_every_other_byte() {
        let mut sig = Signatures::default();
        sig.observe(b"abc");
        sig.observe(b"bcdef");
        sig.observe(b"A+ /%");
        sig.observe(b"%25");
        sig.observe(b"abc");
        let marker = |n| format!("TEST_SIGNATURE_REGENERATED_AT_REPLAY_{n}");
        assert!(sig.matches(b"abcdef", format!("a{}", marker(2)).as_bytes(), false));
        for (actual, style) in [
            (b"A+ /%".as_slice(), ""),
            (b"A%2b+%2F%25", "_MIX_03122_"),
            (b"%41%2B%20%2f%25", "_MIX_22232_"),
        ] {
            assert!(sig.matches(actual, format!("{}{style}", marker(3)).as_bytes(), true));
        }
        assert!(sig.matches(b"%25", marker(4).as_bytes(), true));
        assert!(sig.matches(b"%2525", format!("{}_PCT", marker(4)).as_bytes(), true));
        sig.observe(b"last");
        assert!(sig.matches(b"last", marker(5).as_bytes(), false));
        for literal in [MARK, marker(1).as_bytes(), marker(19).as_bytes()] {
            let percent = literal
                .iter()
                .map(|b| format!("%{b:02x}"))
                .collect::<String>();
            for s in [literal, percent.as_bytes()] {
                assert!(!sig.matches(s, s, true));
            }
        }
        let forged = vec![(
            "X-Test_signature_regenerated_at_replay_2".to_owned(),
            vec!["value".to_owned()],
        )];
        assert!(!sig.headers(&forged, &forged));
        let correct = format!("{}&x=%2f", marker(1));
        assert!(sig.matches(b"abc&x=%2f", correct.as_bytes(), true));
        assert!(!sig.matches(b"abc&x=%2F", correct.as_bytes(), true));
        assert!(!sig.matches(b"abcabc", marker(1).as_bytes(), false));
        assert!(!sig.matches(b"", marker(1).as_bytes(), false));
        assert!(sig.contains(b"prefixabc"));
        assert!(!sig.contains(b"prefix"));
    }
    #[test]
    fn open_matches_the_template_and_send_checks_only_the_wire_invariants() {
        let m = super::super::tests::config_manifest();
        let mut f = super::super::tests::fixture("query_payment", "success");
        f["exchanges"].as_array_mut().unwrap().truncate(1);
        f["signatures"] = json!([]);
        f["exchanges"][0]["request"] = json!({"method":"POST","url":"https://api.example.com/pay","headers":{"Authorization":["Bearer {{secret:shared}}"]},"body":""});
        let f = sample::Sample::parse(&canonical(&f), &m).unwrap();
        let keys = keys::RunKeys::default().case(&m, &f.credentials).unwrap();
        let (_, xs) = f.materialize(&[]).unwrap();
        let base = xs[0].request.clone();
        let rec = Recorder::new(&f, xs, keys);
        let cancel = Cancellation::default();
        let now = Instant::now();
        for field in [
            "method", "url", "header", "value", "body", "encoded", "escaped", "ok",
        ] {
            *rec.pos.lock().unwrap() = Position::default();
            let mut wire = base.clone();
            wire.headers = vec![("X-Wire".into(), vec!["expanded".into()])];
            wire.url.push_str("?key=expanded");
            wire.body = b"expanded".to_vec();
            match field {
                "method" => wire.method = "PUT".into(),
                "url" => wire.url.push_str("{{secret:x}}"),
                "header" => wire.headers[0].0 = "{{secret:x}}".into(),
                "value" => wire.headers[0].1.push("{{secret:x}}".into()),
                "body" => wire.body = b"binary\0{{secret:x}}".to_vec(),
                "encoded" => wire.url.push_str("%7b%7Bsecret%3Ax%7D%7D"),
                "escaped" => wire.body = br#"{"key":"\u007b{secret:x}}"}"#.to_vec(),
                _ => (),
            }
            let conn = rec.open(&base, now, &cancel).unwrap();
            assert!(!rec.matched());
            assert_eq!(
                conn.send_wire(&base, &wire, now, &cancel).is_ok(),
                field == "ok"
            );
            assert_eq!(rec.matched(), field == "ok");
            let error = Outcome::Unknown {
                code: "transport_error",
                diagnostic: None,
            };
            assert_eq!(rec.check_transport(&error).is_ok(), field != "ok");
        }
        for (field, value) in [
            ("url", "https://other.example.com/pay"),
            ("method", "GET"),
            ("headers", "{}"),
            ("body", "AA=="),
        ] {
            *rec.pos.lock().unwrap() = Position::default();
            let mut v = base.write();
            v[field] = if field == "headers" {
                json!({})
            } else {
                json!(value)
            };
            let wrong = HttpRequest::read(&v).unwrap();
            assert!(rec.open(&wrong, now, &cancel).is_err(), "{field}");
            assert!(!rec.matched());
        }
        let mut unnormalized = base.clone();
        unnormalized.headers[0].0.make_ascii_lowercase();
        assert!(rec.open(&unnormalized, now, &cancel).is_err());
        let mut placeholder_method = base.clone();
        placeholder_method.headers.clear();
        placeholder_method.method = "{{secret:method}}".into();
        assert!(has_placeholder(&placeholder_method));
        let mut bytes = [0; 63];
        rec.random(&mut bytes[..11], now, &cancel).unwrap();
        rec.random(&mut bytes[11..], now, &cancel).unwrap();
        let mut stream = crate::replay::SeedStream::new([1; 32]);
        let mut want = [0; 63];
        stream.fill(&mut want);
        assert_eq!(bytes, want);
        assert_eq!(
            rec.now(now, &cancel).unwrap(),
            crate::time::parse(super::super::tests::TIME).unwrap()
        );
    }
}

#[cfg(test)]
#[test]
fn capture_emits_the_descriptor_and_spelling_that_replay_checks() {
    let inventory = Replay::recording_inventory();
    let op = inventory.operation();
    let nodes = [
        Node {
            op: "digest".into(),
            algorithm: "sha256".into(),
            encoding: "raw".into(),
            key: None,
            operands: vec![Operand::Data(b"public".to_vec())],
        },
        Node {
            op: "hmac".into(),
            algorithm: "sha256".into(),
            encoding: "base64".into(),
            key: Some(Operand::Secret("shared".into())),
            operands: vec![Operand::Node(0)],
        },
    ];
    op.inner.observe_compute(&nodes, true, b"a/b+");
    let request = HttpRequest {
        method: "POST".into(),
        url: "https://api.example.com/x?q=a%2Fb%2B".into(),
        headers: vec![],
        body: vec![],
    };
    let projected = op.template(&request).unwrap();
    assert_eq!(
        projected["url"],
        "https://api.example.com/x?q=TEST_SIGNATURE_REGENERATED_AT_REPLAY_1_PCT"
    );
    let sig = op.inner.signatures.lock().unwrap();
    assert_eq!(
        sig.descriptors[0].write()["prefix"][0]["parts"],
        json!([{"sha256":digest(b"public")}])
    );
    assert_eq!(
        sig.descriptors[0].write()["key"],
        json!({"secret":"shared"})
    );
    assert_eq!(sig.descriptors[0].write()["parts"], json!([{"node":0}]));
}
