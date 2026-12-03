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

#[derive(Default)]
struct Signatures {
    // Longest first, with the number assigned at its first observation.
    values: Vec<(usize, Zeroizing<Vec<u8>>)>,
    raw: Vec<Zeroizing<Vec<u8>>>,
    mismatch: bool,
    signed_create_result: bool,
}
impl Signatures {
    fn observe(&mut self, value: &[u8]) {
        if value.is_empty() || self.values.iter().any(|(_, s)| **s == value) {
            return;
        }
        let id = self.values.len() + 1;
        let i = self.values.partition_point(|(_, s)| s.len() >= value.len());
        self.values.insert(i, (id, Zeroizing::new(value.to_vec())));
    }
    fn contains(&self, data: &[u8]) -> bool {
        self.values
            .iter()
            .any(|(_, s)| memchr::memmem::find(data, s).is_some())
    }
    // Reserve longer values first, even if a shorter one starts at an earlier offset.
    fn spans(&self, bytes: &[u8], percent: bool) -> BTreeMap<usize, (usize, usize)> {
        let mut spans: BTreeMap<usize, (usize, usize)> = BTreeMap::new();
        for (index, (_, value)) in self.values.iter().enumerate() {
            let mut offset = 0;
            while offset < bytes.len() {
                if !percent {
                    let Some(skip) = memchr::memmem::find(&bytes[offset..], value) else {
                        break;
                    };
                    offset += skip;
                }
                if let Some((_, &(end, _))) = spans.range(..=offset).next_back()
                    && offset < end
                {
                    offset = end;
                    continue;
                }
                let tail = &bytes[offset..];
                let len = if percent {
                    spelling(tail, value)
                } else {
                    Some(value.len())
                };
                if let Some(n) = len
                    && spans.range(offset..offset + n).next().is_none()
                {
                    spans.insert(offset, (offset + n, index));
                    offset += n;
                } else {
                    offset += 1;
                }
            }
        }
        spans
    }
    fn data_part(&self, bytes: &[u8]) -> Part {
        let mut chunks = Vec::new();
        let mut offset = 0;
        for (start, (end, index)) in self.spans(bytes, false) {
            if offset < start {
                chunks.push(Atom::Sha256(digest(&bytes[offset..start])));
            }
            chunks.push(Atom::Value(self.values[index].0));
            offset = end;
        }
        if offset < bytes.len() || chunks.is_empty() {
            chunks.push(Atom::Sha256(digest(&bytes[offset..])));
        }
        if chunks.len() == 1 {
            Part::Atom(chunks.pop().unwrap())
        } else {
            Part::Fragments(chunks)
        }
    }
    fn matches(&self, actual: &[u8], mut expected: &[u8], percent: bool) -> bool {
        if contains_signature_marker(actual) {
            return false;
        }
        let mut offset = 0;
        for (start, (end, index)) in self.spans(actual, percent) {
            let Some((number, style, tail)) = expected
                .strip_prefix(&actual[offset..start])
                .and_then(marker)
            else {
                return false;
            };
            let (id, value) = &self.values[index];
            if number != *id || style != suffix(&actual[start..end], value).as_slice() {
                return false;
            }
            expected = tail;
            offset = end;
        }
        &actual[offset..] == expected
    }
    fn project_field(&mut self, text: &str, query: bool) -> Result<Option<String>> {
        let bytes = text.as_bytes();
        ensure!(
            !contains_signature_marker(bytes),
            "literal signature marker in instruction"
        );
        let spans = self.spans(bytes, query);
        if spans.is_empty() {
            return Ok(None);
        }
        ensure!(
            !self.mismatch,
            "secret_leak: unmatched signature descriptor"
        );
        let mut out = Vec::new();
        let mut pos = 0;
        for (start, (end, index)) in spans {
            let (id, value) = &self.values[index];
            out.extend_from_slice(&bytes[pos..start]);
            out.extend_from_slice(spelling::MARK);
            out.push(b'_');
            out.extend_from_slice(id.to_string().as_bytes());
            out.extend(suffix(&bytes[start..end], value));
            pos = end;
        }
        out.extend_from_slice(&bytes[pos..]);
        // A literal suffix immediately following a signature must not masquerade as its spelling.
        self.mismatch |= !self.matches(bytes, &out, query);
        Ok(Some(String::from_utf8(out).map_err(|_| {
            anyhow::anyhow!("invalid instruction projection")
        })?))
    }
    fn headers(&self, a: &types::Headers, b: &types::Headers) -> bool {
        if a.len() != b.len() {
            return false;
        }
        let mut seen = BTreeSet::new();
        a.iter().all(|(k, vs)| {
            let Some((name, want)) = b
                .iter()
                .find(|(n, _)| self.matches(k.as_bytes(), n.as_bytes(), false))
            else {
                return false;
            };
            !contains_signature_marker(
                &super::super::scan::decoded(k.as_bytes()).to_ascii_uppercase(),
            ) && seen.insert(name)
                && vs.len() == want.len()
                && vs
                    .iter()
                    .zip(want)
                    .all(|(x, y)| self.matches(x.as_bytes(), y.as_bytes(), false))
        })
    }
    fn matches_request(&self, a: &HttpRequest, b: &HttpRequest) -> bool {
        let (path, query) = a
            .url
            .split_once('?')
            .map_or((a.url.as_str(), None), |(p, q)| (p, Some(q)));
        let (want_path, want_query) = b
            .url
            .split_once('?')
            .map_or((b.url.as_str(), None), |(p, q)| (p, Some(q)));
        self.matches(a.method.as_bytes(), b.method.as_bytes(), false)
            && self.matches(path.as_bytes(), want_path.as_bytes(), false)
            && match (query, want_query) {
                (Some(q), Some(w)) => self.matches(q.as_bytes(), w.as_bytes(), true),
                (None, None) => true,
                _ => false,
            }
            && self.headers(&a.headers, &b.headers)
            && self.matches(&a.body, &b.body, spelling::form(a))
    }
}
#[derive(Default)]
struct Position {
    next: usize,
    mismatch: bool,
    returned_transport_error: bool,
}
pub(in crate::abi::v4) struct Recorder {
    signatures: Mutex<Signatures>,
    expected: Vec<Descriptor>,
    pos: Mutex<Position>,
    exchanges: Vec<Exchange>,
    keys: Keys,
    config: Config,
    time: crate::time::Timestamp,
    random: Mutex<crate::replay::SeedStream>,
}
impl Recorder {
    pub(super) fn new(f: &sample::Sample, exchanges: Vec<Exchange>, keys: Keys) -> Self {
        Self {
            signatures: Mutex::default(),
            expected: f.signatures.clone(),
            pos: Mutex::default(),
            exchanges,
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
        }
    }
    pub(super) fn scan(&self, scanner: &mut Scanner) -> Result<()> {
        use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
        for value in self.keys.secrets.values().chain(self.keys.decoded.values()) {
            scanner.add(value);
        }
        for pem in self.keys.public.values() {
            scanner.add(pem.as_bytes());
        }
        for key in self.keys.private.values().chain(self.keys.signers.values()) {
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
        if secret
            || nodes
                .iter()
                .flat_map(|n| n.operands.iter().chain(&n.key))
                .any(|op| matches!(op, Operand::Data(data) if signatures.contains(data)))
        {
            if value.is_empty() {
                return;
            }
            let index = signatures
                .values
                .iter()
                .find(|(_, v)| **v == value)
                .map_or(signatures.values.len(), |(id, _)| id - 1);
            if !self
                .expected
                .get(index)
                .is_some_and(|d| d.matches(nodes, |data| signatures.data_part(data)))
            {
                signatures.mismatch = true;
            }
            signatures.observe(value);
            if let Some(raw) =
                super::super::crypto::unencoded_result(value, &nodes.last().unwrap().encoding)
                && !signatures.raw.contains(&raw)
            {
                signatures.raw.push(raw);
            }
        }
    }
}
impl Environment for Recorder {
    fn config(&self, _: &Cancellation) -> Config {
        self.config.clone()
    }
    fn secret(&self, n: &str, _: &Cancellation) -> Result<Zeroizing<Vec<u8>>> {
        self.keys
            .secrets
            .get(n)
            .cloned()
            .context("missing shared credential")
    }
    fn private_key(&self, n: &str, _: &Cancellation) -> Option<Arc<rsa::PrivateKey>> {
        self.keys.private.get(n).cloned()
    }
    fn public_key_pem(&self, n: &str, _: Instant, _: &Cancellation) -> Result<String> {
        self.keys
            .public
            .get(n)
            .cloned()
            .context("missing public credential")
    }
    fn now(&self, _: Instant, _: &Cancellation) -> Result<crate::time::Timestamp> {
        Ok(self.time)
    }
    fn random(&self, b: &mut [u8], _: Instant, _: &Cancellation) -> Result<()> {
        self.random.lock().unwrap().fill(b);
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
