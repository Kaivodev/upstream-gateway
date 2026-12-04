use super::super::{
    execute::{Completed, Execution, Outcome, time_left},
    scan::encoded,
};
use super::*;
use crate::{
    environment::{
        AddressForbidden, CapturedResponse, Connection, Dispatch, Incoming, MissingResponse,
        Transport, WireIncoming,
    },
    types::HttpRequest,
};
use base64::prelude::*;
use plugin_package::Placement;
use std::{
    cell::Cell,
    io::{self, Cursor, Read},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

thread_local! { static ADVANCE: Cell<u64> = const { Cell::new(0) }; }
fn clock() -> Instant {
    Instant::now() + Duration::from_secs(ADVANCE.get())
}

struct Receipt {
    status: u16,
    empty: bool,
    complete: bool,
}
struct Fixture {
    config: BTreeMap<String, String>,
    key: Vec<u8>,
    cancel: Cancellation,
    at: &'static str,
    interrupt: &'static str,
    failure: &'static str,
    status: u16,
    first: Vec<u16>,
    headers: crate::environment::WireHeaders,
    body: Vec<u8>,
    parked: Option<(
        std::sync::mpsc::Sender<()>,
        Mutex<std::sync::mpsc::Receiver<()>>,
    )>,
    expected_deadline: Option<Instant>,
    logs: Mutex<Vec<Value>>,
    calls: Mutex<Vec<&'static str>>,
    wire: Mutex<Vec<HttpRequest>>,
    templates: Mutex<Vec<HttpRequest>>,
    receipts: Mutex<Vec<(String, Option<Receipt>)>>,
}
impl Default for Fixture {
    fn default() -> Self {
        let key = format!("K{:016x} +/%é\\\"", getrandom::u64().unwrap()).into_bytes();
        Self {
            config: BTreeMap::from([("mode".into(), "transport".into())]),
            key,
            cancel: Cancellation::default(),
            at: "",
            interrupt: "",
            failure: "",
            status: 200,
            first: vec![],
            headers: vec![],
            body: b"ok".into(),
            parked: None,
            expected_deadline: None,
            logs: Mutex::default(),
            calls: Mutex::default(),
            wire: Mutex::default(),
            templates: Mutex::default(),
            receipts: Mutex::default(),
        }
    }
}
impl Fixture {
    fn event(&self, name: &'static str) {
        self.calls.lock().unwrap().push(name);
        if name == "send"
            && let Some((entered, release)) = &self.parked
        {
            entered.send(()).unwrap();
            release
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(30))
                .unwrap();
        }
        if self.at == name {
            match self.interrupt {
                "cancel" => self.cancel.cancel(),
                "deadline" => ADVANCE.set(31),
                "request timeout" => ADVANCE.set(11),
                "class timeout" => ADVANCE.set(21),
                _ => (),
            }
        }
    }
    fn set(&mut self, key: &str, value: &str) {
        self.config.insert(key.into(), value.into());
    }
}
impl Environment for Fixture {
    fn now(&self, _: Instant, _: &Cancellation) -> anyhow::Result<(i64, u32)> {
        self.event("clock");
        Ok((0, 0))
    }
    fn config(&self, _: &Cancellation) -> BTreeMap<String, String> {
        self.event("config");
        self.config.clone()
    }
    fn secret(&self, _: &str, _: &Cancellation) -> anyhow::Result<Zeroizing<Vec<u8>>> {
        self.event("secret");
        Ok(Zeroizing::new(self.key.clone()))
    }
    fn transport(&self) -> Option<&dyn Transport> {
        (self.failure != "no transport").then_some(self)
    }
    fn authorize_dispatch(&self, _: usize, t: &HttpRequest) -> Dispatch {
        self.event("authorize");
        self.templates.lock().unwrap().push(t.clone());
        match self.failure {
            "denied" => Dispatch::Denied("dispatch_denied"),
            "unconfirmed" => Dispatch::Unconfirmed,
            _ => Dispatch::Granted,
        }
    }
    fn record_attempt(
        &self,
        _: usize,
        t: &HttpRequest,
        c: Option<&CapturedResponse>,
        code: &str,
    ) -> anyhow::Result<()> {
        self.event("record");
        self.templates.lock().unwrap().push(t.clone());
        self.receipts.lock().unwrap().push((
            code.into(),
            c.map(|c| Receipt {
                status: c.status,
                empty: c.body.is_empty() && c.headers.is_empty(),
                complete: c.complete,
            }),
        ));
        if self.failure == "record" {
            anyhow::bail!("journal unavailable");
        }
        Ok(())
    }
    fn log(&self, event: &Value) {
        self.logs.lock().unwrap().push(event.clone());
        self.event("log")
    }
    fn alert(&self, code: &str) {
        assert_eq!(code, "secret_leak");
        self.event("alert")
    }
}

struct Body {
    inner: Cursor<Vec<u8>>,
    error: bool,
    at: &'static str,
    interrupt: &'static str,
    cancel: Cancellation,
}
impl Read for Body {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        if self.at == "read" {
            match self.interrupt {
                "cancel" => self.cancel.cancel(),
                "deadline" => ADVANCE.set(31),
                "request timeout" => ADVANCE.set(11),
                _ => (),
            }
        }
        if self.error {
            return Err(io::Error::other("read failed"));
        }
        self.inner.read(b)
    }
}
impl Transport for Fixture {
    fn open(
        &self,
        t: &HttpRequest,
        deadline: Instant,
        _: &Cancellation,
    ) -> anyhow::Result<Box<dyn Connection + '_>> {
        if let Some(expected) = self.expected_deadline {
            assert_eq!(deadline, expected, "open");
        }
        self.event("open");
        self.templates.lock().unwrap().push(t.clone());
        match self.failure {
            "connect" => anyhow::bail!("connect failed"),
            "address" => Err(AddressForbidden.into()),
            _ => Ok(Box::new(self)),
        }
    }
    fn send(
        &self,
        _: &HttpRequest,
        _: &HttpRequest,
        _: Instant,
        _: &Cancellation,
    ) -> anyhow::Result<Incoming> {
        unreachable!()
    }
    fn send_wire(
        &self,
        t: &HttpRequest,
        r: &HttpRequest,
        deadline: Instant,
        _: &Cancellation,
    ) -> anyhow::Result<WireIncoming> {
        if let Some(expected) = self.expected_deadline {
            assert_eq!(deadline, expected, "send_wire");
        }
        let mut calls = self.calls.lock().unwrap();
        assert_eq!(calls.last(), Some(&"authorize"));
        calls.push("first byte");
        drop(calls);
        self.event("send");
        self.templates.lock().unwrap().push(t.clone());
        self.wire.lock().unwrap().push(r.clone());
        let n = self.wire.lock().unwrap().len() - 1;
        match self.failure {
            "missing" => return Err(MissingResponse.into()),
            "send" => anyhow::bail!("send failed"),
            _ => (),
        }
        Ok(WireIncoming {
            status: *self.first.get(n).unwrap_or(&self.status),
            headers: self.headers.clone(),
            body: Box::new(Body {
                inner: Cursor::new(self.body.clone()),
                error: self.failure == "read",
                at: self.at,
                interrupt: self.interrupt,
                cancel: self.cancel.clone(),
            }),
        })
    }
}
fn loaded() -> (&'static Host, &'static Arc<Loaded>) {
    static COMPONENT: OnceLock<Arc<Loaded>> = OnceLock::new();
    let (h, _) = shared("payment");
    let l = COMPONENT.get_or_init(|| {
        let mut m = transport_manifest();
        m.max_response_bytes = Some(64 << 10);
        load(h, m, probe()).unwrap()
    });
    (h, l)
}
fn run(f: Fixture, i: Input) -> (Arc<Fixture>, Execution) {
    let (h, l) = loaded();
    let f = Arc::new(f);
    ADVANCE.set(0);
    let mut s = State::new(l, f.clone(), f.cancel.clone(), &[]);
    s.clock = clock;
    let out = h.run_operation(
        l,
        i,
        s,
        Class {
            wall_clock: Duration::from_secs(20),
            ..STANDARD
        },
    );
    ADVANCE.set(0);
    (f, out)
}
#[derive(Debug, PartialEq, Eq)]
enum Error {
    Unknown(&'static str),
    NotSent(&'static str),
}
fn error(out: &Execution) -> Option<Error> {
    match &out.result {
        Outcome::Unknown { code, .. } => Some(Error::Unknown(code)),
        Outcome::NotSent { code, .. } => Some(Error::NotSent(code)),
        _ => None,
    }
}
fn err(out: Execution, want: Error) {
    assert_eq!(error(&out), Some(want));
}

#[test]
fn wire_bytes_and_journal_templates() {
    for json_body in [false, true] {
        let mut f = Fixture::default();
        f.set("mode", "transport-2");
        f.set("method", "PROPFIND");
        f.headers = vec![("x-reply".into(), vec![b"a\tb".to_vec()])];
        f.set(
            "target",
            "//other.example/%2e/%2E%2e//:@?x=%zz&&q=%7B%7Bsecret%3akey%7D%7D&tail=?",
        );
        f.set("header", "Authorization");
        f.set("value", "Bearer\t{{secret:key}} suffix");
        let body = if json_body {
            f.set("content_type", "application/problem+json");
            r#"{ "v":1.25, "esc":"\u0041", "data":[{"a/b":"{{secret:key}}"}] }"#
        } else {
            f.set(
                "content_type",
                "application/x-www-form-urlencoded; charset=UTF-8",
            );
            "a=%2f&&%E5%95%86+%2b%26%3d=%7b%7bsecret:key}}&a=two+words"
        };
        f.set("body", body);
        let (f, out) = run(f, query());
        assert!(error(&out).is_none());
        assert_eq!((out.steps, out.requests, out.responses), (3, 2, 2));
        let templates = f.templates.lock().unwrap();
        let val = std::str::from_utf8(&f.key).unwrap();
        for t in templates.iter() {
            assert!(
                t.url.ends_with(f.config["target"].as_str())
                    && t.body == body.as_bytes()
                    && t.headers[0].1 == ["Bearer\t{{secret:key}} suffix"]
            );
            assert!(!t.url.contains(val) && memchr::memmem::find(&t.body, &f.key).is_none());
        }
        let query = String::from_utf8(encoded(&f.key, false, false)).unwrap();
        let path = format!("/base//other.example/%2e/%2E%2e//:@?x=%zz&&q={query}&tail=?");
        for r in f.wire.lock().unwrap().iter() {
            let uri: http::Uri = r.url.parse().unwrap();
            let line = format!(
                "{} {} HTTP/1.1\r\n",
                r.method,
                uri.path_and_query().unwrap().as_str()
            );
            assert!(line.as_bytes() == format!("PROPFIND {path} HTTP/1.1\r\n").as_bytes());
            assert!(r.headers[0].1 == [format!("Bearer\t{val} suffix")]);
            let expected = if json_body {
                body.replace("\"{{secret:key}}\"", &serde_json::to_string(val).unwrap())
            } else {
                body.replace(
                    "%7b%7bsecret:key}}",
                    &String::from_utf8(encoded(&f.key, true, false)).unwrap(),
                )
            };
            assert!(r.body == expected.as_bytes());
        }
        assert_eq!(
            *f.calls.lock().unwrap(),
            [
                "secret",
                "config",
                "open",
                "authorize",
                "first byte",
                "send",
                "record",
                "open",
                "authorize",
                "first byte",
                "send",
                "record"
            ]
        );
    }
}

#[test]
fn key_material_is_refused_before_shared_query_dispatch() {
    use crate::abi::v4::valid_credential;
    use rsa::{
        pkcs1::{EncodeRsaPrivateKey, EncodeRsaPublicKey},
        pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding},
    };

    let private = rsa::PrivateKey::new(&mut getrandom::SysRng, 2048).unwrap();
    let public = private.to_public_key();
    let private_pem = private.to_pkcs8_pem(LineEnding::LF).unwrap();
    let public_pem = public.to_public_key_pem(LineEnding::LF).unwrap();
    for (name, key) in [
        ("private PEM", private_pem.as_bytes()),
        ("public PEM", public_pem.as_bytes()),
        ("embedded armour", b"prefix\n-----BEGIN TEST-----"),
        ("PKCS#8", private.to_pkcs8_der().unwrap().as_bytes()),
        ("SPKI", public.to_public_key_der().unwrap().as_bytes()),
        ("PKCS#1 private", private.to_pkcs1_der().unwrap().as_bytes()),
        ("PKCS#1 public", public.to_pkcs1_der().unwrap().as_bytes()),
    ] {
        let mut f = Fixture {
            key: key.to_vec(),
            ..Default::default()
        };
        f.set("target", "/?q={{secret:key}}");
        let (f, out) = run(f, query());
        assert_eq!(
            error(&out),
            Some(Error::NotSent("credential_unavailable")),
            "{name}"
        );
        assert_eq!(out.requests, 0, "{name}");
        assert!(f.wire.lock().unwrap().is_empty(), "{name}");
        if let Ok(text) = std::str::from_utf8(key) {
            assert!(!valid_credential("shared", text), "{name}");
        }
    }
}

#[test]
fn ordinary_shared_values_can_still_be_dispatched() {
    let mut random = [0; 32];
    getrandom::fill(&mut random).unwrap();
    let mut sequence_prefix = random;
    sequence_prefix[..2].copy_from_slice(&[0x30, 0xff]);
    for key in [
        random.as_slice(),
        sequence_prefix.as_slice(),
        crate::package::hex(&random).as_bytes(),
        BASE64_STANDARD.encode(random).as_bytes(),
    ] {
        if let Ok(text) = std::str::from_utf8(key) {
            assert!(crate::abi::v4::valid_credential("shared", text));
        }
        let mut f = Fixture {
            key: key.to_vec(),
            ..Default::default()
        };
        f.set("target", "/?q={{secret:key}}");
        let (f, out) = run(f, query());
        assert_eq!(out.requests, 1);
        assert_eq!(f.wire.lock().unwrap().len(), 1);
    }
}

#[test]
fn dispatch_outcomes() {
    for (stage, code, sent, receipt) in [
        ("no transport", "transport_unavailable", false, false),
        ("connect", "transport_connect", false, false),
        ("address", "address_forbidden", false, false),
        ("denied", "dispatch_denied", false, false),
        ("unconfirmed", "dispatch_unconfirmed", true, true),
        ("missing", "transport_response", true, true),
        ("send", "transport_error", true, true),
        ("read", "transport_error", true, true),
        ("record", "host_service", true, true),
    ] {
        let (f, out) = run(
            Fixture {
                failure: stage,
                ..Default::default()
            },
            query(),
        );
        assert_eq!(out.requests, usize::from(sent));
        err(
            out,
            if sent {
                Error::Unknown(code)
            } else {
                Error::NotSent(code)
            },
        );
        assert_eq!(
            f.wire.lock().unwrap().len(),
            usize::from(sent && stage != "unconfirmed")
        );
        assert_eq!(f.receipts.lock().unwrap().len(), usize::from(receipt));
    }
    for (status, code) in [
        (199, Some("response_status")),
        (200, None),
        (299, None),
        (300, Some("redirect_forbidden")),
        (399, Some("redirect_forbidden")),
        (400, None),
        (407, None),
        (408, Some("unsubstantiated_result")),
        (409, None),
        (500, None),
        (501, Some("unsubstantiated_result")),
        (599, Some("unsubstantiated_result")),
        (600, Some("response_status")),
    ] {
        let (_, out) = run(
            Fixture {
                status,
                ..Default::default()
            },
            query(),
        );
        assert_eq!(error(&out), code.map(Error::Unknown));
    }
    for (body, headers, code) in [
        (vec![0; 64 << 10], vec![], None),
        (vec![0; (64 << 10) + 1], vec![], Some("response_limit")),
        (
            vec![],
            vec![("x".into(), vec![vec![0xff]])],
            Some("response_headers"),
        ),
        (
            vec![],
            vec![("x".into(), vec![vec![b'a'; 16384]])],
            Some("response_headers"),
        ),
    ] {
        let (_, out) = run(
            Fixture {
                body,
                headers,
                ..Default::default()
            },
            query(),
        );
        assert_eq!(error(&out), code.map(Error::Unknown));
    }
}

#[test]
fn cancel_and_deadline_at_each_boundary() {
    for interrupt in ["cancel", "deadline", "request timeout"] {
        for at in [
            "secret",
            "config",
            "open",
            "authorize",
            "send",
            "read",
            "record",
        ] {
            if interrupt == "request timeout" && matches!(at, "secret" | "config" | "record") {
                continue;
            }
            let (f, out) = run(
                Fixture {
                    at,
                    interrupt,
                    ..Default::default()
                },
                query(),
            );
            let code = if interrupt == "request timeout" {
                "transport_error"
            } else {
                "cancelled"
            };
            let before = matches!(at, "secret" | "config" | "open");
            assert_eq!(out.requests, usize::from(!before));
            err(
                out,
                if before {
                    Error::NotSent(code)
                } else {
                    Error::Unknown(code)
                },
            );
            assert_eq!(f.receipts.lock().unwrap().len(), usize::from(!before));
            assert_eq!(
                f.wire.lock().unwrap().len(),
                usize::from(!before && at != "authorize")
            );
        }
    }
}

#[test]
fn log_flush_preserves_the_operation_result() {
    for interrupt in ["cancel", "deadline"] {
        let mut f = Fixture {
            at: "log",
            interrupt,
            ..Default::default()
        };
        f.set("mode", "transport-public-log");
        let (f, out) = run(f, query());
        assert!(error(&out).is_none());
        assert_eq!((out.requests, out.responses), (1, 1));
        assert_eq!(
            f.calls
                .lock()
                .unwrap()
                .iter()
                .filter(|c| **c == "log")
                .count(),
            2
        );
    }
}

#[test]
fn every_response_encoding_is_quarantined_in_each_location() {
    let mut key = format!("\u{ffff} \u{00ff}\\\"+{}~", getrandom::u64().unwrap()).into_bytes();
    key.push(b'/');
    let mut samples = vec![key.clone()];
    for engine in [
        BASE64_STANDARD,
        BASE64_STANDARD_NO_PAD,
        BASE64_URL_SAFE,
        BASE64_URL_SAFE_NO_PAD,
    ] {
        samples.push(engine.encode(&key).into_bytes());
    }
    for lower in [true, false] {
        let hex: String = key
            .iter()
            .map(|b| {
                if lower {
                    format!("{b:02x}")
                } else {
                    format!("{b:02X}")
                }
            })
            .collect();
        samples.push(hex.into_bytes());
        for form in [true, false] {
            samples.push(encoded(&key, form, lower));
        }
    }
    let s = std::str::from_utf8(&key).unwrap();
    let json = serde_json::to_vec(s).unwrap();
    samples.push(json[1..json.len() - 1].to_vec());
    samples.push(
        format!(
            r#"{{"field":"{}"}}"#,
            s.encode_utf16()
                .map(|u| format!("\\u{u:04x}"))
                .collect::<String>()
        )
        .into_bytes(),
    );
    for sample in samples {
        for header in [true, false] {
            let mut f = Fixture {
                key: key.clone(),
                status: 202,
                ..Default::default()
            };
            if header {
                f.headers = vec![("x".into(), vec![sample.clone()])];
            } else {
                f.body = sample.clone();
            }
            assert_withheld(f, "secret_leak");
        }
    }
}

fn assert_withheld(f: Fixture, code: &'static str) {
    let status = f.status;
    let (f, out) = run(f, query());
    assert_eq!(error(&out), Some(Error::Unknown(code)));
    assert_eq!((out.requests, out.responses), (1, 0));
    let receipts = f.receipts.lock().unwrap();
    let [(recorded, Some(receipt))] = receipts.as_slice() else {
        panic!("expected one response receipt");
    };
    assert_eq!(recorded, code);
    assert_eq!(receipt.status, status);
    assert!(receipt.empty && !receipt.complete);
    if code == "secret_leak" {
        assert_eq!(f.calls.lock().unwrap().last(), Some(&"alert"));
    }
}

#[test]
fn transformed_response_gzip_is_withheld() {
    // A synthetic upstream error page compressed with gzip.
    let gzip = concat!(
        "H4sIAAAAAAAC/7PJKMnNsbNJyk+ptMvMK0vMyUxRKEgsSsxNLUktUshOrbT1Tswsy9cN",
        "NjTUzU0tSs5IzCvRBQrrGhgaGZuYmplbWNrog3Xb6IONAgB933GYUQAAAA=="
    );
    assert_withheld(
        Fixture {
            key: b"Kaivo-S11-merchant-key-0123456789".to_vec(),
            status: 202,
            headers: vec![("content-encoding".into(), vec![b"gzip".to_vec()])],
            body: BASE64_STANDARD.decode(gzip).unwrap(),
            ..Default::default()
        },
        "response_encoding",
    );
}

#[test]
fn transformed_response_checks_each_content_encoding() {
    let header =
        |name: &str, values: &[&[u8]]| (name.into(), values.iter().map(|v| v.to_vec()).collect());
    for headers in [
        vec![header("Content-Encoding", &[b"identity", b"br"])],
        vec![
            header("CONTENT-ENCODING", &[b"identity"]),
            header("content-encoding", &[b"deflate"]),
        ],
        vec![header("Content-Encoding", &[b"identity, gzip"])],
        vec![header("Content-Encoding", &[b""])],
    ] {
        assert_withheld(
            Fixture {
                headers,
                ..Default::default()
            },
            "response_encoding",
        );
    }
}

#[test]
fn transformed_response_content_encoding_requires_a_single_identity_value() {
    let identity = b"identity".to_vec();
    for values in [
        vec![],
        vec![b" \t".to_vec()],
        vec![b"identity, identity".to_vec()],
        vec![identity.clone(), identity],
    ] {
        assert_withheld(
            Fixture {
                headers: vec![("Content-Encoding".into(), values)],
                ..Default::default()
            },
            "response_encoding",
        );
    }
}

#[test]
fn transformed_response_refuses_repeated_content_encoding_fields() {
    assert_withheld(
        Fixture {
            headers: vec![
                ("CONTENT-ENCODING".into(), vec![b"identity".to_vec()]),
                ("content-encoding".into(), vec![b"identity".to_vec()]),
            ],
            ..Default::default()
        },
        "response_encoding",
    );
}

#[test]
fn transformed_response_refuses_unsupported_transfer_codings() {
    for values in [
        vec![b"gzip, chunked".to_vec()],
        vec![b"gzip".to_vec(), b"chunked".to_vec()],
        vec![b"gzip".to_vec()],
        vec![b"".to_vec()],
        vec![b"chunked, chunked".to_vec()],
    ] {
        assert_withheld(
            Fixture {
                headers: vec![("tRaNsFeR-EnCoDiNg".into(), values)],
                ..Default::default()
            },
            "response_encoding",
        );
    }
}

#[test]
fn transformed_response_accepts_chunked_or_absent_coding() {
    for headers in [
        vec![],
        vec![("Transfer-Encoding".into(), vec![b" ChUnKeD\t".to_vec()])],
    ] {
        let (f, out) = run(
            Fixture {
                headers,
                ..Default::default()
            },
            query(),
        );
        assert!(error(&out).is_none());
        assert_eq!((out.requests, out.responses), (1, 1));
        assert!(f.receipts.lock().unwrap()[0].1.as_ref().unwrap().complete);
    }
}

#[test]
fn transformed_response_markup_is_quarantined() {
    let key = b"Kaivo&S11<merchant>\"key\"'0123456789";
    for sample in [
        b"<p>invalid key=Kaivo&amp;S11&lt;merchant&gt;&quot;key&quot;&#39;0123456789</p>"
            .as_slice(),
        b"Kaivo&#38;S11&#x3c;merchant&#X3E;&#34;key&#x22;&apos;0123456789",
    ] {
        for header in [false, true] {
            let mut f = Fixture {
                key: key.to_vec(),
                status: 202,
                ..Default::default()
            };
            if header {
                f.headers.push(("x-message".into(), vec![sample.to_vec()]));
            } else {
                f.body = sample.to_vec();
            }
            assert_withheld(f, "secret_leak");
        }
    }
}

#[test]
fn transformed_response_numeric_reference_uppercase_x() {
    assert_reference_matches(b"&#X41;", b"A");
}

#[test]
fn transformed_response_numeric_reference_leading_decimal_zeros() {
    assert_reference_matches(b"&#0065;", b"A");
}

#[test]
fn transformed_response_numeric_reference_leading_hex_zeros() {
    assert_reference_matches(b"&#x0041;", b"A");
}

#[test]
fn transformed_response_numeric_reference_hex_digit_case() {
    assert_reference_matches(b"&#x4a;", b"J");
    assert_reference_matches(b"&#x4A;", b"J");
}

fn assert_reference_matches(reference: &[u8], decoded: &[u8]) {
    let mut scanner = super::super::scan::Scanner::default();
    scanner.add(&[b"sample-", decoded].concat());
    assert!(scanner.bytes(&[b"sample-", reference].concat()));
}

#[test]
fn transformed_response_missing_reference_terminator_is_literal() {
    assert_reference_matches(b"&#65;&#X41", b"A&#X41");
}

#[test]
fn transformed_response_preserves_malformed_references_beside_valid_ones() {
    let mut scanner = super::super::scan::Scanner::default();
    scanner.add("&unknown;&#;&#x;&#-1;&#xD800;&#1114112;&amp雪".as_bytes());
    assert!(scanner.bytes(b"&unknown;&#;&#x;&#-1;&#xD800;&#1114112;&amp&#x96ea;"));
}

#[test]
fn transformed_response_wide_ascii_is_quarantined() {
    let key = "Kaivo-S11-merchant-key-0123456789";
    let utf16le: Vec<_> = key.encode_utf16().flat_map(u16::to_le_bytes).collect();
    assert_withheld(
        Fixture {
            key: key.into(),
            status: 202,
            headers: vec![(
                "content-type".into(),
                vec![b"text/plain; charset=utf-16le".to_vec()],
            )],
            body: utf16le,
            ..Default::default()
        },
        "secret_leak",
    );
    let utf32be = key
        .chars()
        .flat_map(|c| u32::from(c).to_be_bytes())
        .collect();
    assert_withheld(
        Fixture {
            key: key.into(),
            headers: vec![("x-message".into(), vec![utf32be])],
            ..Default::default()
        },
        "secret_leak",
    );
}

#[test]
fn transformed_response_scans_wide_ascii_in_both_byte_orders() {
    let label = format!("sample-{:016x}", getrandom::u64().unwrap());
    let mut scanner = super::super::scan::Scanner::default();
    scanner.add(label.as_bytes());
    for bytes in [
        label
            .encode_utf16()
            .flat_map(u16::to_be_bytes)
            .collect::<Vec<_>>(),
        label
            .chars()
            .map(u32::from)
            .flat_map(u32::to_le_bytes)
            .collect(),
    ] {
        assert!(scanner.bytes(&bytes));
    }
}

#[test]
fn transformed_response_request_refuses_gzip() {
    let mut f = Fixture::default();
    f.set("header", "aCcEpT-eNcOdInG");
    f.set("value", "gzip");
    let (f, out) = run(f, query());
    err(out, Error::NotSent("request_headers"));
    assert!(f.templates.lock().unwrap().is_empty());
    assert!(f.wire.lock().unwrap().is_empty());
}

#[test]
fn transformed_response_identity_preserves_wire_bytes() {
    for requested in [None, Some("identity"), Some(" IdEnTiTy\t")] {
        let mut f = Fixture {
            headers: vec![("cOnTeNt-EnCoDiNg".into(), vec![b" IdEnTiTy\t".to_vec()])],
            body: b"public &amp; unchanged".to_vec(),
            ..Default::default()
        };
        f.set("mode", "transport-state-read");
        if let Some(v) = requested {
            f.set("header", "accept-encoding");
            f.set("value", v);
        }
        let (f, out) = run(f, query());
        assert!(error(&out).is_none());
        assert_eq!((out.requests, out.responses), (1, 1));
        let wire = f.wire.lock().unwrap();
        assert_eq!(
            wire[0].headers,
            requested
                .into_iter()
                .map(|v| ("Accept-Encoding".into(), vec![v.to_owned()]))
                .collect::<Vec<_>>()
        );
        assert!(
            f.logs
                .lock()
                .unwrap()
                .iter()
                .any(|v| v["message"] == "public &amp; unchanged")
        );
    }
}

#[test]
fn placement_free_request_body_limit() {
    for len in [256 * 1024, 256 * 1024 + 1] {
        let mut f = Fixture::default();
        f.set("mode", "transport-sized-body");
        f.set("body", &len.to_string());
        let (f, out) = run(f, query());
        let wire = f.wire.lock().unwrap();
        if len == 256 * 1024 {
            assert_eq!(error(&out), None);
            assert_eq!((out.requests, wire.len()), (1, 1));
            assert_eq!(wire[0].body.len(), len);
        } else {
            assert_eq!(error(&out), Some(Error::NotSent("request_limit")));
            assert_eq!((out.requests, wire.len()), (0, 0));
        }
    }
}

#[test]
fn rejected_requests_never_write_and_operation_wide_limits_hold() {
    for (key, value, expected) in [
        ("endpoint", "bad", "endpoint_unknown"),
        ("transport", "ws", "output_structure"),
        ("method", "TRACE", "request_method"),
        ("target", "/..", "request_url"),
        ("header", "Host", "request_headers"),
        ("target", "/?x={{secret:key}}", "secret_placeholder"),
    ] {
        let mut f = Fixture::default();
        f.set(key, value);
        let (f, out) = run(f, query());
        err(out, Error::NotSent(expected));
        assert!(f.wire.lock().unwrap().is_empty());
        assert!(f.templates.lock().unwrap().is_empty());
    }
    let mut f = Fixture::default();
    f.set("mode", "transport-repeat");
    let (f, out) = run(f, query());
    assert_eq!((out.steps, out.requests, out.responses), (5, 4, 4));
    err(out, Error::Unknown("step_limit"));
    assert_eq!(f.wire.lock().unwrap().len(), 4);
}

#[test]
fn secrets_in_inputs_imports_and_guest_values() {
    for where_ in [
        "config",
        "config name",
        "order",
        "attribute",
        "request",
        "log",
        "result",
    ] {
        let mut f = Fixture::default();
        let s = String::from_utf8(f.key.clone()).unwrap();
        let mut o = order();
        let mut attrs = vec![];
        match where_ {
            "config" => f.set("left", &s),
            "config name" => f.set(&s, "x"),
            "order" => o.state = Some(f.key.clone()),
            "attribute" => attrs.push(Attribute {
                name: "undeclared".into(),
                value: s.clone(),
            }),
            _ => {
                let (a, b) = s.split_at(6);
                f.set("left", a);
                f.set("right", b);
                f.set(
                    "mode",
                    if where_ == "request" {
                        "transport-request-leak"
                    } else if where_ == "log" {
                        "transport-log"
                    } else {
                        "transport-leak"
                    },
                );
            }
        }
        let input = Input::CreatePayment(create_payment::Input {
            order: o,
            method: "card".into(),
            intent: "sale".into(),
            callback_url: None,
            attributes: attrs,
        });
        let (f, out) = run(f, input);
        err(out, Error::NotSent("secret_leak"));
        assert!(!f.calls.lock().unwrap().contains(&"log"));
        assert!(f.wire.lock().unwrap().is_empty());
        assert_eq!(f.calls.lock().unwrap().last(), Some(&"alert"));
    }
    for len in [0, 15, 16, 16384, 16385] {
        let (_, out) = run(
            Fixture {
                key: vec![b'z'; len],
                ..Default::default()
            },
            query(),
        );
        assert_eq!(
            error(&out),
            (!(16..=16384).contains(&len)).then_some(Error::NotSent("credential_unavailable"))
        );
    }
}

#[test]
fn identifiers_and_attributes_are_prepared_before_any_guest_call() {
    let (h, _) = loaded();
    let mut m = transport_manifest();
    m.identifiers = Some(
        serde_json::from_value(
            json!({"order":{"mapping":"decimal","max_length":39,"charset":"digits"},
        "refund":{"mapping":"hex_upper","max_length":32,"charset":"alnum_upper"}}),
        )
        .unwrap(),
    );
    m.attributes =
        serde_json::from_value(json!({"buyer.ip":{"type":"ip","required":true,"privacy":"buyer"}}))
            .unwrap();
    let l = load(h, m, probe()).unwrap();
    let id = "ffffffff-ffff-ffff-ffff-ffffffffffff";
    let mut order = order();
    order.order_id = id.into();
    let input = create_refund::Input {
        order,
        refund_id: id.into(),
        wire_refund_id: "ignored".into(),
        total: super::order().money,
        money: super::order().money,
        reason: None,
        callback_url: None,
        attributes: vec![
            Attribute {
                name: "buyer.ip".into(),
                value: "1.2.3.4".into(),
            },
            Attribute {
                name: "extra".into(),
                value: "ignored".into(),
            },
        ],
    };
    let f = Arc::new(Fixture {
        body: u128::MAX.to_string().into_bytes(),
        ..Default::default()
    });
    for (which, expected) in [
        ("order", "identifier_unmappable"),
        ("refund", "identifier_unmappable"),
        ("missing", "attribute_unavailable"),
        ("malformed", "attribute_invalid"),
        ("duplicate", "attribute_invalid"),
    ] {
        let mut i = input.clone();
        match which {
            "order" => i.order.order_id = "bad".into(),
            "refund" => i.refund_id = "bad".into(),
            "missing" => i.attributes.clear(),
            "duplicate" => i.attributes.push(Attribute {
                name: "buyer.ip".into(),
                value: "1.2.3.5".into(),
            }),
            _ => i.attributes[0].value = "bad".into(),
        }
        let out = h.execute_v4(&l, Input::CreateRefund(i), f.clone(), f.cancel.clone());
        assert_eq!((out.steps, out.requests), (0, 0));
        err(out, Error::NotSent(expected));
    }
    let out = h.execute_v4(&l, Input::CreateRefund(input), f.clone(), f.cancel.clone());
    assert!(matches!(
        out.result,
        Outcome::Completed(Completed::Refund { .. })
    ));
    assert!(
        f.wire.lock().unwrap()[0]
            .url
            .ends_with(&format!("/{}", "F".repeat(32)))
    );
    let mut o = super::order();
    o.order_id = id.into();
    let out = h.execute_v4(&l, Input::QueryPayment(o), f.clone(), f.cancel.clone());
    let Outcome::Completed(Completed::Payment(c)) = out.result else {
        panic!("expected completed")
    };
    assert_eq!(c.payment.binding, "order-id");
    assert!(
        f.wire.lock().unwrap()[1]
            .url
            .ends_with(&u128::MAX.to_string())
    );
}

#[test]
fn credential_kinds_and_route() {
    struct Keys {
        key: Option<Arc<rsa::PrivateKey>>,
        reads: Mutex<Vec<&'static str>>,
    }
    impl Environment for Keys {
        fn private_key(&self, _: &str, _: &Cancellation) -> Option<Arc<rsa::PrivateKey>> {
            self.reads.lock().unwrap().push("private");
            self.key.clone()
        }
        fn secret(&self, _: &str, _: &Cancellation) -> anyhow::Result<Zeroizing<Vec<u8>>> {
            self.reads.lock().unwrap().push("secret");
            anyhow::bail!("unavailable")
        }
        fn public_key(
            &self,
            _: &str,
            _: Instant,
            _: &Cancellation,
        ) -> anyhow::Result<rsa::PublicKey> {
            panic!("public key loaded eagerly")
        }
    }
    let (_, l) = loaded();
    let mut m = transport_manifest();
    m.secret_placements.clear();
    m.credentials = BTreeMap::from([
        ("sign".into(), "rsa-private".into()),
        ("verify".into(), "rsa-public".into()),
        ("set".into(), "rsa-public-set".into()),
    ]);
    let m = Arc::new(m);
    for bits in [None, Some(1024), Some(2048)] {
        let keys = Arc::new(Keys {
            key: bits.map(|n| Arc::new(rsa::PrivateKey::new(&mut getrandom::SysRng, n).unwrap())),
            reads: Mutex::default(),
        });
        let mut s = State::new(l, keys.clone(), Default::default(), &[]);
        s.manifest = m.clone();
        assert!(s.prepare(true).is_ok());
        assert!(keys.reads.lock().unwrap().is_empty());
        assert_eq!(
            s.prepare(false).err(),
            (bits != Some(2048)).then_some("credential_unavailable")
        );
    }
}

#[test]
fn second_step_errors_stay_unknown() {
    let mut f = Fixture::default();
    f.set("mode", "transport-next-bad");
    let (f, out) = run(f, query());
    assert_eq!(out.requests, 1);
    err(out, Error::Unknown("request_url"));
    assert_eq!(f.wire.lock().unwrap().len(), 1);
}

#[test]
fn queued_steps_classify_against_durable_dispatch_and_http_owns_no_permit() {
    use std::{sync::mpsc, thread};
    let mut options = Options::production("payment");
    options.max_concurrent_steps = 1;
    let h = Host::new(options).unwrap();
    let l = load(&h, transport_manifest(), probe()).unwrap();
    for after in [false, true] {
        let (entered, rx) = mpsc::channel();
        let (release, wait) = mpsc::channel();
        let f = Arc::new(Fixture {
            parked: after.then_some((entered, Mutex::new(wait))),
            ..Default::default()
        });
        let queued = h.admission.notify_on_wait();
        let guard = Cancellation {
            deadline: Some(Instant::now() + Duration::from_secs(30)),
            ..Default::default()
        };
        thread::scope(|scope| {
            let mut held = (!after).then(|| h.admission.acquire(&guard).unwrap());
            let worker = scope.spawn(|| {
                h.execute_v4(
                    &l,
                    query(),
                    f.clone(),
                    Cancellation {
                        deadline: Some(Instant::now() + Duration::from_secs(5)),
                        ..Default::default()
                    },
                )
            });
            if after {
                rx.recv_timeout(Duration::from_secs(30)).unwrap();
                held = Some(h.admission.acquire(&guard).unwrap());
                release.send(()).unwrap();
            }
            queued.recv_timeout(Duration::from_secs(30)).unwrap();
            let out = worker.join().unwrap();
            drop(held);
            assert_eq!(
                (out.steps, out.requests),
                (usize::from(after), usize::from(after))
            );
            err(
                out,
                if after {
                    Error::Unknown("host_busy")
                } else {
                    Error::NotSent("host_busy")
                },
            );
        });
    }
}

#[test]
fn sandbox_failures_on_either_side_of_dispatch() {
    let (h, l) = loaded();
    for (at, interrupt, mode, wall, code, after) in [
        ("clock", "cancel", "transport-clock", 20, "cancelled", false),
        (
            "clock",
            "cancel",
            "transport-clock-after",
            20,
            "cancelled",
            true,
        ),
        (
            "clock",
            "deadline",
            "transport-clock",
            60,
            "cancelled",
            false,
        ),
        (
            "clock",
            "deadline",
            "transport-clock-after",
            60,
            "cancelled",
            true,
        ),
        (
            "clock",
            "class timeout",
            "transport-clock",
            20,
            "sandbox_timeout",
            false,
        ),
        (
            "clock",
            "class timeout",
            "transport-clock-after",
            20,
            "sandbox_timeout",
            true,
        ),
        ("", "", "loop", 20, "fuel_exhausted", false),
        ("", "", "transport-burn-after", 20, "fuel_exhausted", true),
    ] {
        let mut f = Fixture {
            at,
            interrupt,
            ..Default::default()
        };
        f.set("mode", mode);
        let f = Arc::new(f);
        let mut s = State::new(l, f.clone(), f.cancel.clone(), &[]);
        s.clock = clock;
        ADVANCE.set(0);
        let out = h.run_operation(
            l,
            query(),
            s,
            Class {
                fuel: 5_000_000,
                wall_clock: Duration::from_secs(wall),
                ..STANDARD
            },
        );
        ADVANCE.set(0);
        err(
            out,
            if after {
                Error::Unknown(code)
            } else {
                Error::NotSent(code)
            },
        );
    }
}

#[test]
fn response_history_counts_toward_next_step_input() {
    let (h, _) = loaded();
    let l = load(h, transport_manifest(), probe()).unwrap();
    let mut f = Fixture {
        body: vec![0; 256 << 10],
        ..Default::default()
    };
    f.set("mode", "transport-repeat");
    let f = Arc::new(f);
    let out = h.execute_v4(&l, query(), f.clone(), f.cancel.clone());
    assert_eq!((out.requests, out.responses), (4, 4));
    err(out, Error::Unknown("input_limit"));
}

#[test]
fn invalid_header_secret_prevents_dispatch() {
    for byte in [0xff, b'\r'] {
        let mut f = Fixture::default();
        f.key.push(byte);
        f.set("header", "Authorization");
        f.set("value", "Bearer {{secret:key}}!");
        let (f, out) = run(f, query());
        assert_eq!(out.requests, 0);
        err(out, Error::NotSent("secret_placeholder"));
        assert!(f.wire.lock().unwrap().is_empty());
        assert!(!f.calls.lock().unwrap().contains(&"authorize"));
    }
}

#[test]
fn config_errors_precede_the_first_step_and_http_policy_stays_with_the_endpoint() {
    let (h, _) = loaded();
    let mut m = transport_manifest();
    m.config.insert(
        "gateway".into(),
        serde_json::from_value(json!({"type":"base_url","required":true})).unwrap(),
    );
    m.endpoints.insert(
        "api".into(),
        plugin_package::Endpoint::Config {
            config: "gateway".into(),
            hosts: vec!["api.example.com".into()],
        },
    );
    let l = load(h, m, probe()).unwrap();
    for (url, mode, code, steps) in [
        (None, "", "config_unavailable", 0),
        (Some("broken"), "transport", "config_invalid", 0),
        (Some("https://api.example.com"), "", "config_invalid", 0),
        (
            Some("http://api.example.com"),
            "transport",
            "https_required",
            1,
        ),
    ] {
        let mut f = Fixture::default();
        f.set("mode", mode);
        if let Some(url) = url {
            f.set("gateway", url);
        }
        let f = Arc::new(f);
        let out = h.execute_v4(&l, query(), f.clone(), f.cancel.clone());
        assert_eq!((out.steps, out.requests), (steps, 0));
        err(out, Error::NotSent(code));
        assert!(f.wire.lock().unwrap().is_empty());
    }
    let mut f = Fixture::default();
    f.set("mode", "transport");
    f.set("gateway", "https://api.example.com");
    f.set("undeclared", "x");
    let f = Arc::new(f);
    let out = h.execute_v4(&l, query(), f.clone(), f.cancel.clone());
    assert_eq!((out.steps, out.requests), (0, 0));
    err(out, Error::NotSent("config_invalid"));
}

#[test]
fn receipts_say_whether_the_body_is_whole() {
    for (failure, len, complete) in [
        ("", 64 << 10, true),
        ("", (64 << 10) + 1, false),
        ("read", 8, false),
    ] {
        let f = Fixture {
            failure,
            body: vec![0; len],
            ..Default::default()
        };
        let (f, _) = run(f, query());
        let receipts = f.receipts.lock().unwrap();
        let [(_, Some(receipt))] = receipts.as_slice() else {
            panic!("expected a single response receipt")
        };
        assert_eq!(receipt.complete, complete, "{failure} {len}");
    }
}

#[test]
fn a_deadline_is_over_at_its_own_instant() {
    fn now() -> Instant {
        static NOW: OnceLock<Instant> = OnceLock::new();
        *NOW.get_or_init(Instant::now)
    }
    let mut s = State::new(
        loaded().1,
        Arc::new(Fixture::default()),
        Default::default(),
        &[],
    );
    s.clock = now;
    for (left, want) in [(0, Err("transport_error")), (1, Ok(()))] {
        let deadline = now() + Duration::from_millis(left);
        assert_eq!(time_left(&s, deadline), want);
    }
}

#[test]
fn reflected_secrets_quarantine_otherwise_invalid_responses() {
    for (status, oversized, bad_header, other_code) in [
        (302, false, false, "redirect_forbidden"),
        (200, true, false, "response_limit"),
        (999, false, false, "response_status"),
        (200, false, true, "response_headers"),
    ] {
        for location in ["neither", "header name", "header value", "body"] {
            let mut f = Fixture {
                status,
                ..Default::default()
            };
            let name = if location == "header name" {
                let name = format!("x-reflection-{:016x}", getrandom::u64().unwrap());
                f.key = name.as_bytes().to_vec();
                name
            } else {
                "x-response".into()
            };
            let value = if location == "header value" {
                f.key.clone()
            } else {
                b"public".to_vec()
            };
            f.headers.push((name, vec![b"public".to_vec(), value]));
            if bad_header {
                f.headers.push(("x-invalid".into(), vec![vec![0xff]]));
            }
            if location == "body" {
                f.body.extend_from_slice(&f.key);
            }
            if oversized {
                f.body.resize((64 << 10) + 1, b'x');
            }
            let (f, out) = run(f, query());
            let leaked = location != "neither";
            let expected = if leaked { "secret_leak" } else { other_code };
            assert_eq!(
                error(&out),
                Some(Error::Unknown(expected)),
                "{location}, {other_code}"
            );
            let receipts = f.receipts.lock().unwrap();
            let [(code, Some(receipt))] = receipts.as_slice() else {
                panic!("expected a single response receipt")
            };
            assert_eq!(code, expected);
            assert_eq!(receipt.status, status);
            assert_eq!(receipt.empty, leaked);
            if leaked {
                assert!(!receipt.complete);
            }
            assert_eq!(f.calls.lock().unwrap().contains(&"alert"), leaked);
        }
    }
}

#[test]
fn normalized_response_header_is_also_quarantined() {
    let name = format!("X-Reflection-{}", getrandom::u64().unwrap());
    let f = Fixture {
        key: name.as_bytes().to_vec(),
        headers: vec![(name.to_ascii_lowercase(), vec![b"public".to_vec()])],
        ..Default::default()
    };
    let (f, out) = run(f, query());
    err(out, Error::Unknown("secret_leak"));
    let receipts = f.receipts.lock().unwrap();
    let [(code, Some(receipt))] = receipts.as_slice() else {
        panic!("expected a single response receipt")
    };
    assert_eq!(code, "secret_leak");
    assert_eq!(receipt.status, 200);
    assert!(receipt.empty && !receipt.complete);
}

#[test]
fn recording_failure_preserves_only_secret_leak() {
    for (leaked, attempt, outcome) in [
        (true, "secret_leak", "secret_leak"),
        (false, "redirect_forbidden", "host_service"),
    ] {
        let mut f = Fixture {
            status: 302,
            failure: "record",
            ..Default::default()
        };
        if leaked {
            f.body.extend_from_slice(&f.key);
        }
        let (f, out) = run(f, query());
        err(out, Error::Unknown(outcome));
        let receipts = f.receipts.lock().unwrap();
        let [(code, Some(receipt))] = receipts.as_slice() else {
            panic!("expected a single response receipt")
        };
        assert_eq!(code, attempt);
        assert_eq!(receipt.empty, leaked);
        assert_eq!(f.calls.lock().unwrap().contains(&"alert"), leaked);
    }
}

#[test]
fn buyer_attribute_suppresses_operation_logs() {
    let (host, _) = shared("payment");
    let mut m = transport_manifest();
    m.attributes = serde_json::from_value(json!({
        "buyer.tag":{"type":"token","required":false,"max":32,"privacy":"buyer"},
        "public.tag":{"type":"token","required":false,"max":32}
    }))
    .unwrap();
    let loaded = load(host, m, probe()).unwrap();
    // The probe writes "ready" on each of the two steps.
    for (name, expected) in [("buyer.tag", 0), ("public.tag", 2)] {
        let mut f = Fixture::default();
        f.set("mode", "transport-public-log");
        let f = Arc::new(f);
        let input = Input::CreatePayment(create_payment::Input {
            order: order(),
            method: "card".into(),
            intent: "sale".into(),
            callback_url: None,
            attributes: vec![Attribute {
                name: name.into(),
                value: "ready".into(),
            }],
        });
        let out = host.execute_v4(&loaded, input, f.clone(), f.cancel.clone());
        assert!(error(&out).is_none());
        assert_eq!(out.steps, 2);
        let logs = f.logs.lock().unwrap();
        assert_eq!(logs.len(), expected, "{name}");
        assert!(logs.iter().all(|event| event["message"] == "ready"));
    }
}

#[test]
fn transport_deadline_is_capped_by_request_and_operation() {
    fn now() -> Instant {
        static FIXED: OnceLock<Instant> = OnceLock::new();
        *FIXED.get_or_init(|| Instant::now() + Duration::from_secs(120))
    }
    let mut options = Options::production("payment");
    options.request_timeout = Duration::from_secs(30);
    let host = Host::new(options).unwrap();
    let loaded = load(&host, transport_manifest(), probe()).unwrap();
    for (operation, expected) in [(25, 10), (4, 4)] {
        let f = Arc::new(Fixture {
            expected_deadline: Some(now() + Duration::from_secs(expected)),
            ..Default::default()
        });
        let cancel = Cancellation {
            deadline: Some(now() + Duration::from_secs(operation)),
            ..Default::default()
        };
        let mut state = State::new(&loaded, f, cancel, &[]);
        state.clock = now;
        let out = host.run_operation(
            &loaded,
            query(),
            state,
            Class {
                wall_clock: Duration::from_secs(300),
                ..STANDARD
            },
        );
        assert!(error(&out).is_none());
        assert_eq!((out.requests, out.responses), (1, 1));
    }
}

fn digest_manifest(steps: &[(&str, &str)]) -> Manifest {
    let mut m = serde_json::to_value(transport_manifest()).unwrap();
    m["credentials"] = json!({"password":"shared"});
    m["requires"]
        .as_array_mut()
        .unwrap()
        .push(json!("crypto.digest@1"));
    let placements = m["secret_placements"].as_array_mut().unwrap();
    for p in placements.iter_mut() {
        p["credential"] = json!("password");
        p["transform"] = steps
            .iter()
            .map(|(alg, enc)| json!({"digest":alg,"encoding":enc}))
            .collect();
        if p["in"] == "json" {
            p["pointer"] = json!("/password");
        } else if p["in"] != "header" {
            p["name"] = json!("password");
        }
    }
    Manifest::parse(&canonical(&m)).unwrap()
}

fn reference_steps(credential: &[u8], steps: &[(&str, &str)]) -> Vec<(Vec<u8>, Vec<u8>)> {
    use sha2::Digest;
    let mut result = Vec::new();
    let mut input = credential.to_vec();
    for &(alg, enc) in steps {
        let raw = match alg {
            "md5" => md5::Md5::digest(&input).to_vec(),
            "sha1" => sha1::Sha1::digest(&input).to_vec(),
            "sha256" => sha2::Sha256::digest(&input).to_vec(),
            "sha384" => sha2::Sha384::digest(&input).to_vec(),
            _ => unreachable!(),
        };
        input = match enc {
            "raw" => raw.clone(),
            "hex" => crate::package::hex(&raw).into_bytes(),
            "hex-upper" => crate::package::hex(&raw).to_ascii_uppercase().into_bytes(),
            "base64" => BASE64_STANDARD.encode(&raw).into_bytes(),
            "base64url" => BASE64_URL_SAFE_NO_PAD.encode(&raw).into_bytes(),
            _ => unreachable!(),
        };
        result.push((raw, input.clone()));
    }
    result
}

#[test]
fn transformed_placements_require_both_capabilities_at_component_load() {
    let (h, _) = shared("payment");
    for cap in [
        "crypto.digest@1",
        "http.secret-header@1",
        "http.secret-query@1",
        "http.secret-form@1",
        "http.secret-json@1",
    ] {
        let mut m = digest_manifest(&[("md5", "hex")]);
        m.requires.retain(|s| s != cap);
        let e = load(h, m, probe()).err().unwrap();
        assert_eq!(e.code, "capability_undeclared");
        assert_eq!(e.names, [cap]);
    }
}

#[test]
fn typed_component_admission_rejects_ambiguous_or_invalid_placement_chains() {
    let (h, _) = shared("payment");
    let mut duplicate = digest_manifest(&[("md5", "hex")]);
    duplicate
        .secret_placements
        .extend(digest_manifest(&[("sha1", "hex")]).secret_placements);
    assert_eq!(
        load(h, duplicate, probe()).err().unwrap().code,
        "manifest_invalid"
    );
    for transform in [json!([]), json!([{"digest":"sha1","encoding":"raw"}])] {
        let mut m = digest_manifest(&[("sha1", "hex")]);
        m.secret_placements = serde_json::from_value(
            json!([{"in":"query","name":"pass","credential":"password","transform": transform}]),
        )
        .unwrap();
        assert_eq!(load(h, m, probe()).err().unwrap().code, "manifest_invalid");
    }
}

#[test]
fn password_digest_placements_expand_only_on_the_wire() {
    let (h, _) = shared("payment");
    for steps in [
        &[("md5", "hex")][..],
        &[("md5", "hex-upper")],
        &[("md5", "base64")],
        &[("md5", "hex"), ("md5", "hex")],
        &[("sha1", "raw"), ("sha1", "hex")],
        &[
            ("sha256", "base64"),
            ("md5", "hex-upper"),
            ("sha384", "raw"),
            ("sha1", "base64url"),
        ],
    ] {
        let l = load(h, digest_manifest(steps), probe()).unwrap();
        for is_json in [true, false] {
            let mut f = Fixture::default();
            let (_, last) = reference_steps(&f.key, steps).pop().unwrap();
            let value = String::from_utf8(last).unwrap();
            let escape = value
                .replace('+', "%2B")
                .replace('/', "%2F")
                .replace('=', "%3D");
            let token = "{{secret:password}}";
            let quoted = "%7b%7bsecret%3apassword%7d%7d";
            let path = format!("/login?a=%2f&password={quoted}&v=1");
            let (media, body) = if is_json {
                (
                    "application/json",
                    format!("{{ \"password\" : \"{token}\", \"v\":1 }}"),
                )
            } else {
                (
                    "application/x-www-form-urlencoded",
                    format!("v=1&&password={quoted}&a=%2f"),
                )
            };
            f.set("target", &path);
            f.set("header", "authorization");
            f.set("value", &format!("Bearer {token}!"));
            f.set("content_type", media);
            f.set("body", &body);
            let f = Arc::new(f);
            let out = h.execute_v4(&l, query(), f.clone(), f.cancel.clone());
            assert!(error(&out).is_none());
            assert_eq!((out.steps, out.requests, out.responses), (2, 1, 1));
            let url = format!("https://api.example.com:8443/base{path}");
            let headers = |value: &str| {
                vec![
                    ("Authorization".to_owned(), vec![format!("Bearer {value}!")]),
                    ("Content-Type".to_owned(), vec![media.to_owned()]),
                ]
            };
            let templates = f.templates.lock().unwrap();
            assert_eq!(templates.len(), 4); // connect, authorize, send and journal
            for t in &*templates {
                assert!(
                    t.method == "POST"
                        && t.url == url
                        && t.headers == headers(token)
                        && t.body == body.as_bytes()
                );
            }
            let requests = f.wire.lock().unwrap();
            assert_eq!(requests.len(), 1);
            let wire = &requests[0];
            let wire_body = if is_json {
                body.replace(token, &value)
            } else {
                body.replace(quoted, &escape)
            };
            assert!(
                wire.method == "POST"
                    && wire.url == url.replace(quoted, &escape)
                    && wire.headers == headers(&value)
                    && wire.body == wire_body.as_bytes()
            );
        }
    }
}

#[test]
fn reflected_placement_digests_quarantine_responses_outputs_and_logs() {
    let (h, _) = shared("payment");
    let steps = [
        ("md5", "hex"),
        ("sha1", "raw"),
        ("sha384", "base64url"),
        ("sha256", "hex-upper"),
    ];
    let l = load(h, digest_manifest(&steps), probe()).unwrap();
    // The first raw digest is also printable UTF-8, allowing a raw value in string-only fields.
    let password = 40_235u64.to_le_bytes().repeat(4);
    for (raw, wire) in reference_steps(&password, &steps) {
        for bytes in [raw, wire.clone(), BASE64_STANDARD.encode(wire).into_bytes()] {
            for location in ["body", "header", "output", "log", "config"] {
                let mut f = Fixture {
                    key: password.clone(),
                    ..Fixture::default()
                };
                let sent = matches!(location, "body" | "header");
                f.set("target", "/login?password={{secret:password}}");
                match location {
                    "body" => f.body = bytes.clone(),
                    "header" => f.headers = vec![("x-reply".into(), vec![bytes.clone()])],
                    _ => {
                        let Ok(text) = std::str::from_utf8(&bytes) else {
                            continue;
                        };
                        if text.chars().any(char::is_control) {
                            continue;
                        }

                        if location == "config" {
                            f.set("left", text);
                        } else {
                            let (left, right) =
                                text.split_at(text.floor_char_boundary(text.len() / 2));
                            f.set("left", left);
                            f.set("right", right);
                            f.set(
                                "mode",
                                if location == "log" {
                                    "transport-log"
                                } else {
                                    "transport-leak"
                                },
                            );
                        }
                    }
                }
                let f = Arc::new(f);
                let out = h.execute_v4(&l, query(), f.clone(), f.cancel.clone());
                err(
                    out,
                    if sent {
                        Error::Unknown("secret_leak")
                    } else {
                        Error::NotSent("secret_leak")
                    },
                );
                assert!(f.logs.lock().unwrap().is_empty());
                assert_eq!(f.calls.lock().unwrap().last(), Some(&"alert"));
                if sent {
                    let receipts = f.receipts.lock().unwrap();
                    assert_eq!(receipts.len(), 1);
                    let (code, response) = &receipts[0];
                    assert_eq!(code, "secret_leak");
                    assert!(response.as_ref().is_some_and(|r| r.empty && !r.complete));
                    assert!(
                        f.templates
                            .lock()
                            .unwrap()
                            .iter()
                            .all(|r| r.url.ends_with("/login?password={{secret:password}}"))
                    );
                } else {
                    assert!(
                        f.wire.lock().unwrap().is_empty() && f.receipts.lock().unwrap().is_empty()
                    );
                }
            }
        }
    }
}

#[test]
fn each_position_selects_its_own_transform_of_the_same_credential() {
    use sha2::{Digest, Sha256, Sha384, Sha512};
    let (h, _) = shared("payment");
    let mut m = digest_manifest(&[("md5", "hex")]);
    for p in &mut m.secret_placements {
        let (c, alg, enc) = match p {
            Placement::Header { credential, .. } => (credential, "sha1", "hex"),
            Placement::Query { credential, .. } => (credential, "sha256", "hex-upper"),
            Placement::Form { credential, .. } => (credential, "sha384", "base64"),
            Placement::Json { credential, .. } => (credential, "sha512", "base64"),
        };
        c.transform = Some(vec![plugin_package::TransformStep {
            digest: alg.into(),
            encoding: enc.into(),
        }]);
    }
    m.secret_placements.extend(serde_json::from_value::<Vec<Placement>>(json!([
        {"in":"query","name":"lower","credential":"password","transform":[{"digest":"sha256","encoding":"hex"}]},
        {"in":"query","name":"raw","credential":"password"}
    ])).unwrap());
    let l = load(h, m, probe()).unwrap();
    for json_body in [true, false] {
        let mut f = Fixture::default();
        let token = "{{secret:password}}";
        f.set(
            "target",
            &format!("/login?password={token}&lower={token}&raw={token}"),
        );
        f.set("header", "authorization");
        f.set("value", token);
        let (media, body) = if json_body {
            ("application/json", format!(r#"{{"password":"{token}"}}"#))
        } else {
            (
                "application/x-www-form-urlencoded",
                format!("password={token}"),
            )
        };
        f.set("content_type", media);
        f.set("body", &body);
        let f = Arc::new(f);
        let out = h.execute_v4(&l, query(), f.clone(), f.cancel.clone());
        assert!(error(&out).is_none());
        let wire = f.wire.lock().unwrap();
        let t = &wire[0];
        assert!(t.headers[0].1 == [crate::package::hex(&sha1::Sha1::digest(&f.key))]);
        let lower = crate::package::hex(&Sha256::digest(&f.key));
        let upper = lower.to_ascii_uppercase();
        let raw = crate::form::query_escape(&f.key).replace('+', "%20");
        assert!(
            t.url
                .ends_with(&format!("/login?password={upper}&lower={lower}&raw={raw}"))
        );
        let value = if json_body {
            BASE64_STANDARD.encode(Sha512::digest(&f.key))
        } else {
            crate::form::query_escape(BASE64_STANDARD.encode(Sha384::digest(&f.key)).as_bytes())
        };
        assert!(t.body == body.replace(token, &value).as_bytes());
    }
}

mod payment_results;
mod refunds_callbacks;

#[test]
fn cancellation_after_a_valid_receipt_preserves_the_journal_response_count() {
    for interrupt in ["cancel", "deadline"] {
        let (f, out) = run(
            Fixture {
                at: "record",
                interrupt,
                ..Default::default()
            },
            query(),
        );
        assert_eq!(error(&out), Some(Error::Unknown("cancelled")));
        assert_eq!(f.receipts.lock().unwrap()[0].0, "");
        assert_eq!((out.requests, out.responses, out.steps), (1, 1, 1));
    }
}

#[test]
fn cancellation_takes_precedence_over_a_failed_receive() {
    for (at, interrupt, failure, recorded) in [
        // The host clock expires before the connection reports missing response headers.
        ("send", "deadline", "missing", "transport_response"),
        // The body read fails and the cancellation flag is set while recording it.
        ("record", "cancel", "read", "transport_error"),
    ] {
        let (f, out) = run(
            Fixture {
                at,
                interrupt,
                failure,
                ..Default::default()
            },
            query(),
        );
        let receipts = f.receipts.lock().unwrap();
        assert_eq!(receipts.len(), 1);
        assert_eq!(receipts[0].0, recorded);
        assert_eq!((out.requests, out.responses, out.steps), (1, 0, 1));
        assert_eq!(
            error(&out),
            Some(Error::Unknown("cancelled")),
            "{interrupt}"
        );
    }
}
