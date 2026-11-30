//! Admission at the public boundary, including the journal seen by the caller.
use super::{build, copy_probe_checkout, root};
use anyhow::{Result, bail};
use base64::prelude::*;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Cursor, Read},
    sync::{
        Arc, LazyLock, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use upstream_host::{
    engine::{Host, Loaded, Options},
    environment::{Cancellation, CapturedResponse, Environment, Incoming, Transport, WireIncoming},
    execute::Execution,
    package::{Package, hex},
    types::HttpRequest,
};
use zeroize::Zeroizing;

static PACKAGE: LazyLock<Package> = LazyLock::new(|| {
    let dir = tempfile::tempdir().unwrap();
    let checkout = dir.path().join("source");
    copy_probe_checkout(&root(), &checkout).unwrap();
    let probe = checkout.join("guest/testdata/abi_probe");
    fs::write(probe.join("src/lib.rs"), include_bytes!("probe.rs")).unwrap();
    let mut p = build(&probe, &dir.path().join("built")).unwrap();
    p.manifest
        .capabilities
        .extend(["create_payment".into(), "refund".into()]);
    // A declared loopback domain still needs the development HTTP switch.
    p.manifest.domains.push("127.0.0.1".into());
    p.manifest.public_keys.push("public".into());
    p.manifest
        .secrets
        .insert("private".into(), "rsa-private".into());
    p
});

fn host(timeout: Duration) -> (Host, Arc<Loaded>) {
    let mut options = Options::replay("payment");
    options.test_only_allow_http = false;
    options.request_timeout = timeout;
    let h = Host::new(options).unwrap();
    let l = h.load(&PACKAGE).unwrap();
    (h, l)
}

struct Services {
    mode: &'static str,
    key: Zeroizing<Vec<u8>>,
    reads: AtomicUsize,
    receipts: Mutex<Vec<Receipt>>,
}

#[derive(Debug, PartialEq)]
struct Receipt {
    number: usize,
    template: (String, String),
    capture: Option<(u16, bool, usize)>,
    code: String,
}

impl Services {
    fn new(mode: &'static str) -> Arc<Self> {
        let mut bytes = Zeroizing::new([0; 16]);
        getrandom::fill(&mut *bytes).unwrap();
        Arc::new(Self {
            mode,
            key: Zeroizing::new(hex(bytes.as_slice()).into_bytes()),
            reads: 0.into(),
            receipts: Mutex::default(),
        })
    }
}

impl Environment for Services {
    fn secret(&self, name: &str, _: &Cancellation) -> Result<Zeroizing<Vec<u8>>> {
        Ok(match self.mode {
            "unavailable" => bail!("offline fixture has no credential"),
            "short" => Zeroizing::new(self.key[..15].to_vec()),
            "long" => Zeroizing::new(self.key.repeat(513)),
            "parts size" if name == "shared" => Zeroizing::new(self.key.repeat(512)),
            "header bytes" | "header encoding" if name == "shared" => {
                let mut key = self.key.clone();
                key.push(if self.mode == "header bytes" {
                    b'\n'
                } else {
                    0xff
                });
                key
            }
            _ => self.key.clone(),
        })
    }
    fn config(&self, _: &Cancellation) -> BTreeMap<String, String> {
        match self.mode {
            "missing config" => BTreeMap::new(),
            "foreign config" => BTreeMap::from([("foreign".into(), "x".into())]),
            "config limit" => BTreeMap::from([("mode".into(), "x".repeat(8193))]),
            "leaking config" => {
                BTreeMap::from([("mode".into(), String::from_utf8(self.key.to_vec()).unwrap())])
            }
            _ => BTreeMap::from([("mode".into(), self.mode.into())]),
        }
    }
    fn now(&self, _: Instant, _: &Cancellation) -> Result<(i64, u32)> {
        bail!("offline clock unavailable")
    }
    fn random(&self, buf: &mut [u8], _: Instant, cancel: &Cancellation) -> Result<()> {
        match buf.len() {
            16 => {
                let start = self.reads.fetch_add(1, Ordering::Relaxed) * 16;
                buf.copy_from_slice(&self.key[start..start + 16]);
            }
            24 => buf.copy_from_slice(&BASE64_STANDARD.decode(&*self.key)?),
            32 if self.mode == "cancel import" => cancel.cancel(),
            32 if self.mode == "random leak" => buf.copy_from_slice(&self.key),
            _ => bail!("offline entropy unavailable"),
        }
        Ok(())
    }
    fn transport(&self) -> Option<&dyn Transport> {
        (self.mode != "no transport").then_some(self)
    }
    fn record_attempt(
        &self,
        number: usize,
        t: &HttpRequest,
        r: Option<&CapturedResponse>,
        code: &str,
    ) -> Result<()> {
        assert!(t.headers.is_empty() && t.body.is_empty());
        if let Some(r) = r {
            match self.mode {
                "read" | "deadline" | "cancel captured" => assert_eq!(r.body, b"abc"),
                "wire header" => assert_eq!(r.headers, [("X".into(), vec![vec![255]])]),
                "response projection" => assert_eq!(r.body, BASE64_STANDARD.decode(&*self.key)?),
                _ => {}
            }
        }
        self.receipts.lock().unwrap().push(Receipt {
            number,
            template: (t.method.clone(), t.url.clone()),
            capture: r.map(|r| (r.status, r.complete, r.body.len())),
            code: code.into(),
        });
        if self.mode == "journal" {
            bail!("offline journal unavailable")
        }
        Ok(())
    }
}

struct ReadError;
impl Read for ReadError {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("incomplete response"))
    }
}
impl Transport for Services {
    fn send(
        &self,
        _: &HttpRequest,
        _: &HttpRequest,
        _: Instant,
        _: &Cancellation,
    ) -> Result<Incoming> {
        unreachable!("exchange uses the wire adapter")
    }
    fn send_wire(
        &self,
        _: &HttpRequest,
        _: &HttpRequest,
        deadline: Instant,
        cancel: &Cancellation,
    ) -> Result<WireIncoming> {
        let mut response = WireIncoming {
            status: 200,
            headers: vec![],
            body: Box::new(io::empty()),
        };
        match self.mode {
            "cancel send" => {
                cancel.cancel();
                bail!("cancelled send")
            }
            "cancel captured" => {
                cancel.cancel();
                response.body = Box::new(Cursor::new(b"abc"));
            }
            "read" => response.body = Box::new(Cursor::new(b"abc").chain(ReadError)),
            "deadline" => {
                // The transport returns a fully readable body after its supplied deadline.
                std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
                response.body = Box::new(Cursor::new(b"abc"));
            }
            "oversized" => response.body = Box::new(io::repeat(0).take(262_145)),
            "status" => response.status = 600,
            "redirect" => response.status = 304,
            "wire header" => response.headers.push(("X".into(), vec![vec![255]])),
            "response headers" => response.headers.push(("bad name".into(), vec![vec![b'x']])),
            "response projection" => {
                response.body = Box::new(Cursor::new(BASE64_STANDARD.decode(&*self.key)?))
            }
            _ => {}
        }
        Ok(response)
    }
}

fn input(op: &str) -> Value {
    let mut v = json!({"order_id":"probe","money":{"amount":"1","currency":"CNY"}});
    match op {
        "create_payment" => {
            v["method"] = json!("pay");
            v["callback_url"] = json!("https://example.test/notify");
        }
        "refund" => v["refund_id"] = json!("refund"),
        "route_callback" | "verify_callback" => {
            if op == "route_callback" {
                v = json!({})
            }
            v["method"] = json!("POST");
            v["headers"] = json!({"Content-Type":["application/x-www-form-urlencoded"]});
            v["body"] = json!("");
        }
        _ => {}
    }
    v
}

fn failure(x: Execution, code: &str, counts: (usize, usize, usize), case: &str) {
    assert_eq!(x.error_code.as_deref(), Some(code), "{case}");
    assert_eq!(
        x.category,
        if counts.0 == 0 { "not_sent" } else { "unknown" },
        "{case}"
    );
    assert_eq!((x.requests, x.responses, x.steps), counts, "{case}");
    assert!(x.result.is_none(), "{case}");
}

fn pre_dispatch(
    h: &Host,
    l: &Loaded,
    env: Arc<Services>,
    op: &str,
    raw: &[u8],
    code: &str,
    steps: usize,
) {
    let x = h.execute(l, op, raw, env.clone(), Default::default());
    failure(x, code, (0, 0, steps), env.mode);
    assert!(env.receipts.lock().unwrap().is_empty(), "{}", env.mode);
}

#[test]
fn response_admission_and_receipts() {
    let normal = host(Duration::from_secs(5));
    let short = host(Duration::from_millis(10));
    for (mode, code, capture) in [
        ("cancel send", "cancelled", None),
        ("read", "transport_error", Some((200, false, 3))),
        ("deadline", "transport_error", Some((200, true, 3))),
        ("cancel captured", "cancelled", Some((200, true, 3))),
        ("oversized", "response_limit", Some((200, false, 262_144))),
        ("status", "response_status", Some((600, true, 0))),
        ("redirect", "redirect_forbidden", Some((304, true, 0))),
        ("wire header", "response_headers", Some((200, true, 0))),
        ("response headers", "response_headers", Some((200, true, 0))),
        ("response projection", "secret_leak", Some((200, true, 24))),
        ("journal", "host_service", Some((200, true, 0))),
        ("empty rejection", "output_structure", Some((200, true, 0))),
    ] {
        let env = Services::new(mode);
        let (h, l) = if mode == "deadline" { &short } else { &normal };
        let x = h.execute(
            l,
            "query_payment",
            &serde_json::to_vec(&input("query_payment")).unwrap(),
            env.clone(),
            Default::default(),
        );
        let responses = usize::from(mode == "empty rejection");
        failure(x, code, (1, responses, 1 + responses), mode);
        let recorded = if matches!(mode, "journal" | "empty rejection") {
            ""
        } else {
            code
        };
        assert_eq!(
            *env.receipts.lock().unwrap(),
            [Receipt {
                number: 1,
                template: ("POST".into(), "https://example.test/query".into()),
                capture,
                code: recorded.into()
            }],
            "{mode}"
        );
    }
}

#[test]
fn input_and_configuration_admission() {
    let (h, l) = host(Duration::from_secs(5));
    for (mode, code) in [
        ("unavailable", "credential_unavailable"),
        ("short", "credential_unavailable"),
        ("long", "credential_unavailable"),
        ("leaking config", "secret_leak"),
        ("foreign config", "undeclared_config"),
        ("missing config", "config_unavailable"),
        ("config limit", "config_limit"),
    ] {
        pre_dispatch(
            &h,
            &l,
            Services::new(mode),
            "query_payment",
            &serde_json::to_vec(&input("query_payment")).unwrap(),
            code,
            0,
        )
    }
    for (op, field, value, code) in [
        ("query_payment", "order_id", json!("bad id"), "input_json"),
        (
            "query_payment",
            "money",
            json!({"amount":1,"currency":"CNY"}),
            "input_json",
        ),
        (
            "query_payment",
            "money",
            json!({"amount":"0","currency":"CNY"}),
            "input_json",
        ),
        ("refund", "refund_id", json!(""), "input_json"),
        ("create_payment", "extra", json!(1), "input_json"),
        ("create_payment", "bank_mode", json!(true), "input_json"),
        ("route_callback", "raw_query", json!(2), "input_json"),
        ("route_callback", "raw_query", json!("%"), "input_json"),
        ("route_callback", "source_ip", json!(3), "input_json"),
        ("route_callback", "method", json!(""), "input_json"),
        ("route_callback", "method", json!(1), "input_json"),
        ("route_callback", "headers", json!(1), "input_json"),
        (
            "route_callback",
            "body",
            json!(BASE64_STANDARD.encode(vec![0; 65537])),
            "input_json",
        ),
        (
            "route_callback",
            "raw_query",
            json!(BASE64_STANDARD.encode(vec![0; 16385])),
            "input_json",
        ),
        (
            "route_callback",
            "headers",
            json!({"bad name":["v"]}),
            "callback_headers",
        ),
    ] {
        let mut v = input(op);
        v[field] = value;
        pre_dispatch(
            &h,
            &l,
            Services::new("input"),
            op,
            &serde_json::to_vec(&v).unwrap(),
            code,
            0,
        );
    }
    for (raw, code) in [
        (vec![b' '; (1 << 20) + 1], "input_limit"),
        (b"{}".into(), "input_json"),
        (b"[]".into(), "input_json"),
    ] {
        pre_dispatch(
            &h,
            &l,
            Services::new("input"),
            "query_payment",
            &raw,
            code,
            0,
        );
    }
    let env = Services::new("raw");
    pre_dispatch(
        &h,
        &l,
        env.clone(),
        "query_payment",
        &env.key,
        "secret_leak",
        0,
    );
    let env = Services::new("decoded");
    let mut v = input("verify_callback");
    let mut bytes = vec![0];
    bytes.extend_from_slice(&env.key);
    v["body"] = json!(BASE64_STANDARD.encode(bytes));
    pre_dispatch(
        &h,
        &l,
        env,
        "verify_callback",
        &serde_json::to_vec(&v).unwrap(),
        "secret_leak",
        0,
    );
    let mut v = input("create_payment");
    v["instruction"] = json!("<".repeat(180_000));
    pre_dispatch(
        &h,
        &l,
        Services::new("projection"),
        "create_payment",
        &serde_json::to_vec(&v).unwrap(),
        "input_limit",
        1,
    );
}

#[test]
fn guest_request_and_output_admission() {
    let (h, l) = host(Duration::from_secs(5));
    for (op, mode, code) in [
        ("query_payment", "unknown", "upstream_unknown"),
        ("query_payment", "bad code", "output_structure"),
        ("query_payment", "result limit", "output_limit"),
        ("query_payment", "output limit", "output_limit"),
        ("query_payment", "request limit", "request_limit"),
        ("query_payment", "request projection", "secret_leak"),
        ("query_payment", "method", "request_method"),
        ("query_payment", "domain", "domain_forbidden"),
        ("query_payment", "header syntax", "request_headers"),
        ("query_payment", "forbidden header", "request_headers"),
        ("query_payment", "header limit", "request_headers"),
        ("query_payment", "malformed header", "secret_placeholder"),
        ("query_payment", "open header", "secret_placeholder"),
        ("query_payment", "unknown header", "secret_placeholder"),
        ("query_payment", "header bytes", "secret_placeholder"),
        ("query_payment", "header encoding", "secret_placeholder"),
        ("query_payment", "url", "request_url"),
        ("query_payment", "path", "request_url"),
        ("query_payment", "authority", "request_url"),
        ("query_payment", "port", "request_url"),
        ("query_payment", "numeric", "request_url"),
        ("query_payment", "scheme", "https_required"),
        ("query_payment", "url space", "request_url"),
        ("query_payment", "host syntax", "domain_forbidden"),
        ("query_payment", "loopback", "domain_forbidden"),
        ("query_payment", "no transport", "transport_unavailable"),
        ("query_payment", "wrong variant", "output_structure"),
        ("query_payment", "wrong payment", "output_identity"),
        ("query_payment", "invalid time", "output_time"),
        ("create_payment", "clock", "host_service"),
        ("refund", "wrong refund", "output_identity"),
        ("refund", "refund amount", "amount_mismatch"),
        ("route_callback", "route id", "output_identity"),
        ("verify_callback", "wrong callback", "output_identity"),
        ("verify_callback", "callback amount", "amount_mismatch"),
        ("verify_callback", "ack headers", "callback_ack"),
        ("verify_callback", "ack body", "callback_ack"),
        ("verify_callback", "ack leak", "secret_leak"),
        ("verify_callback", "result projection", "secret_leak"),
    ] {
        pre_dispatch(
            &h,
            &l,
            Services::new(mode),
            op,
            &serde_json::to_vec(&input(op)).unwrap(),
            code,
            1,
        );
    }
}

#[test]
fn component_import_failures() {
    let (h, l) = host(Duration::from_secs(5));
    for (mode, code) in [
        ("clock", "host_service"),
        ("random service", "host_service"),
        ("cancel import", "cancelled"),
        ("random leak", "secret_leak"),
        ("large import", "host_io_limit"),
        ("many parts", "host_service"),
        ("secret part", "host_service"),
        ("parts size", "host_service"),
        ("leaking part", "secret_leak"),
        ("bad private key", "host_service"),
        ("algorithm", "host_service"),
        ("verify key", "undeclared_public_key"),
        ("verify service", "host_service"),
        ("duplicate fields", "host_service"),
        ("field stream", "secret_leak"),
    ] {
        pre_dispatch(
            &h,
            &l,
            Services::new(mode),
            "query_payment",
            &serde_json::to_vec(&input("query_payment")).unwrap(),
            code,
            1,
        );
    }
}
