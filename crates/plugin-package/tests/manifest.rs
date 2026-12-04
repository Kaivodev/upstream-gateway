mod common;
use common::{payment, verification};
use plugin_package::{
    ABI, ABI_RC, Enabled, Manifest, Mode, Registry, admit, generation, json::canonical,
};
use serde_json::{Value, json};
use std::sync::LazyLock;

/// Every registered capability implemented and enabled, so only the manifest can be at fault.
static PERMISSIVE: LazyLock<(Registry, Enabled)> = LazyLock::new(|| {
    let mut source: Value =
        serde_json::from_str(include_str!("../registry/capabilities.json")).unwrap();
    for row in source["capabilities"].as_array_mut().unwrap() {
        row["tier"] = json!("implemented");
        row.as_object_mut().unwrap().remove("promotion");
    }
    let r = Registry::parse(&source.to_string()).unwrap();
    let names: Vec<_> = r.capabilities().keys().cloned().collect();
    let e = Enabled::explicit(&r, &names, Mode::Development).unwrap();
    (r, e)
});

/// Admission reads a few members before the full parse. It must never admit what the parse rejects.
fn never_admitted(bytes: &[u8]) {
    let (r, e) = &*PERMISSIVE;
    assert!(admit(bytes, r, e, Mode::Development).is_err());
    assert!(admit(bytes, r, e, Mode::Production).is_err());
}

fn check(m: &Value, path: &str, value: Value, valid: bool) {
    let mut changed = m.clone();
    let (parent, key) = path.rsplit_once('/').unwrap();
    changed.pointer_mut(parent).unwrap()[key] = value;
    let bytes = canonical(&changed);
    let result = Manifest::parse(&bytes);
    assert_eq!(result.is_ok(), valid, "{path}: {:?}", result.err());
    if !valid {
        never_admitted(&bytes);
    }
}

fn rejects(m: &Value, rows: &[(&str, Value)]) {
    for (path, value) in rows {
        check(m, path, value.clone(), false);
    }
}

fn numbers(m: &Value, path: &str, low: i64, high: i64) {
    for (n, valid) in [
        (low - 1, false),
        (low, true),
        (high, true),
        (high + 1, false),
    ] {
        check(m, path, json!(n), valid);
    }
}

fn map(n: usize, key: impl Fn(usize) -> String, value: Value) -> Value {
    Value::Object((0..n).map(|i| (key(i), value.clone())).collect())
}

#[test]
fn canonical_wire_format_and_generation() {
    assert_eq!((ABI, ABI_RC), (4, 1));
    for m in [payment(), verification()] {
        let raw = canonical(&m);
        let parsed = Manifest::parse(&raw).unwrap();
        let (r, e) = &*PERMISSIVE;
        admit(&raw, r, e, Mode::Development).unwrap();
        assert!(admit(&raw, r, e, Mode::Production).is_err());
        assert_eq!(canonical(&serde_json::to_value(parsed).unwrap()), raw);
        let s = String::from_utf8(raw).unwrap();
        for changed in [
            format!(" {s}"),
            s.replace(r#""sample""#, r#""\u0073ample""#),
            s.replace(
                r#""abi_rc":1,"abi_version":4"#,
                r#""abi_version":4,"abi_rc":1"#,
            ),
        ] {
            assert_ne!(changed, s);
            assert!(Manifest::parse(changed.as_bytes()).is_err());
            never_admitted(changed.as_bytes());
        }
    }
    assert_eq!(
        generation(br#"{ "extra" : null, "abi_version" : 9 }"#).unwrap(),
        9
    );
    for raw in [
        r#"{"abi_version":3,"x":{"a":1,"a":1}}"#,
        r#"{"abi_version":-1}"#,
        r#"{"abi_version":4.0}"#,
        r#"{"abi_version":"4"}"#,
        "{}",
        "[]",
    ] {
        assert!(generation(raw.as_bytes()).is_err());
    }
    let mut m = verification();
    let n = canonical(&m).len();
    for size in [65535, 65536, 65537] {
        m["version"] = json!(format!("1.0.0+{}", "a".repeat(size - n - 1)));
        assert_eq!(canonical(&m).len(), size);
        assert_eq!(Manifest::parse(&canonical(&m)).is_ok(), size <= 65536);
    }
}

#[test]
fn required_members_and_strict_shapes() {
    let m = payment();
    for key in m.as_object().unwrap().keys() {
        let mut v = m.clone();
        v.as_object_mut().unwrap().remove(key);
        assert!(Manifest::parse(&canonical(&v)).is_err(), "missing {key}");
        check(&m, &format!("/{key}"), Value::Null, false);
    }
    for path in [
        "/extra",
        "/build/extra",
        "/endpoints/api/extra",
        "/callback/extra",
        "/callback/body/extra",
        "/callback/acks/ok/extra",
    ] {
        check(&m, path, json!(true), false);
    }
    for key in [
        "identifiers",
        "state",
        "lazy_create",
        "settle_delay_seconds",
        "offline_operations",
        "min_query_interval_seconds",
        "max_response_bytes",
    ] {
        check(&m, &format!("/{key}"), Value::Null, false);
    }
    rejects(
        &m,
        &[
            ("/endpoints/api", json!(["https://api.example.com"])),
            (
                "/build",
                json!([
                    "sample/1",
                    "1.0.0",
                    "1.0.0",
                    "1.0.0",
                    "wasm32-unknown-unknown",
                    "uncommitted",
                    "a".repeat(64)
                ]),
            ),
            (
                "/config",
                json!({"x":{"type":"string","required":true,"max":4,"extra":1}}),
            ),
            (
                "/attributes",
                json!({"buyer.x":{"type":"ip","required":false,"privacy":null}}),
            ),
            (
                "/identifiers",
                json!({"order":{"mapping":"identity","max_length":1,"charset":"alnum","prefix":null}}),
            ),
            (
                "/state",
                json!({"schema":1,"write":["close_payment"],"extra":0}),
            ),
        ],
    );
    let untrusted = "UNTRUSTED".repeat(1024);
    let mut v = m;
    v["build"][&untrusted] = json!(true);
    let err = Manifest::parse(&canonical(&v)).unwrap_err();
    assert!(!format!("{err:#}").contains("UNTRUSTED"));
}

#[test]
fn identity_operations_and_provenance() {
    let m = payment();
    rejects(
        &m,
        &[
            ("/type", json!("other")),
            ("/type", json!("statement")),
            ("/type", json!("signer")),
            ("/abi_version", json!(3)),
            ("/abi_version", json!(5)),
            ("/abi_rc", json!(0)),
            ("/abi_rc", json!(2)),
            ("/code", json!("a")),
            ("/code", json!("a".repeat(33))),
            ("/code", json!("AB")),
            ("/code", json!("a-b")),
            ("/version", json!("1.00.0")),
            ("/version", json!("1.0")),
            ("/version", json!("1.0.0-01")),
            ("/build/builder", json!("Builder/1")),
            ("/build/builder", json!("builder/")),
            ("/build/builder", json!("builder")),
            ("/build/builder", json!("/1")),
            ("/build/builder", json!("build/1/2")),
            ("/build/builder", json!("build/+1")),
            ("/build/sdk", json!("1.0")),
            ("/build/rust", json!("01.0.0")),
            ("/build/wasm_tools", json!("1.0.0+")),
            ("/build/target", json!("wasm32-wasip1")),
            ("/build/source_commit", json!("A".repeat(40))),
            ("/build/source_tree_sha256", json!("F".repeat(64))),
            ("/resource_class", json!("small")),
            ("/critical", json!(["future"])),
            ("/critical", json!(["operations", "operations"])),
            ("/critical", json!(["state"])),
        ],
    );
    let v = verification();
    check(&v, "/operations", json!(["query_refund"]), false);
    check(
        &v,
        "/operations",
        json!(["query_payment", "close_payment"]),
        false,
    );
    check(
        &v,
        "/operations",
        json!(["query_payment", "query_refund"]),
        true,
    );
    let mut p = v.clone();
    p["type"] = json!("payment");
    for ops in [
        json!([]),
        json!(["query_payment", "query_payment"]),
        json!(["query_payment", "bad"]),
    ] {
        check(&p, "/operations", ops, false);
    }
    check(&p, "/operations", json!(["create_refund"]), false);
    check(
        &p,
        "/operations",
        json!(["create_refund", "query_refund"]),
        true,
    );
    check(&m, "/code", json!("_9"), true);
    check(&m, "/code", json!("a".repeat(32)), true);
    check(
        &m,
        "/version",
        json!("100000000000000000000.0.0-alpha.0+01"),
        true,
    );
    check(
        &m,
        "/critical",
        json!(["build", "critical", "callback"]),
        true,
    );
    for n in [39, 40, 41, 63, 64, 65] {
        check(
            &m,
            "/build/source_commit",
            json!("0".repeat(n)),
            matches!(n, 40 | 64),
        );
    }
    for n in [63, 64, 65] {
        check(
            &m,
            "/build/source_tree_sha256",
            json!("a".repeat(n)),
            n == 64,
        );
    }
}

#[test]
fn requires_and_payments() {
    let m = payment();
    for bad in [
        "a@1",
        "1a.op@1",
        "a-.op@1",
        "A.op@1",
        "a.1x@1",
        "a..x@1",
        "a.x@0",
        "a.x@01",
        "a.x@10000",
        "a.x@1@2",
        "a.x",
        "a.x!@1",
        "op.create_payment@1",
        "op.other@2",
        "type.payment@1",
        "abi.v3@1",
    ] {
        check(&m, "/requires", json!([bad]), false);
    }
    check(&m, "/requires", json!(["x.y@1", "x.y@1"]), false);
    check(&m, "/requires", json!(["a1_b.c-d.e_2@9999"]), true);
    for len in [64, 65] {
        check(
            &m,
            "/requires",
            json!([format!("x.{}@1", "a".repeat(len - 4))]),
            len == 64,
        );
    }
    for n in [0, 300] {
        check(
            &m,
            "/requires",
            json!((0..n).map(|i| format!("a.c{i}@1")).collect::<Vec<_>>()),
            true,
        );
    }
    rejects(
        &m,
        &[
            ("/payment_methods", json!([])),
            ("/payment_methods", json!(["a", "a"])),
            ("/payment_methods", json!(["2c"])),
            ("/payment_methods", json!(["a".repeat(65)])),
            ("/currencies", json!({"usd":2})),
            ("/currencies", json!({"US":2})),
            ("/currencies", json!({"1INCH":18})),
            ("/currencies", json!({"USD-T":6})),
            ("/currencies", json!({("A".repeat(13)):2})),
            ("/instructions", json!(["qr", "qr"])),
            ("/instructions", json!(["form-post"])),
        ],
    );
    check(&m, "/payment_methods", json!(["a", "b".repeat(64)]), true);
    check(
        &m,
        "/instructions",
        json!(["qr", "form_post", "redirect"]),
        true,
    );
    check(
        &m,
        "/payment_methods",
        json!((0..300).map(|i| format!("a{i}")).collect::<Vec<_>>()),
        true,
    );
    for n in [0, 1, 300] {
        check(
            &m,
            "/currencies",
            map(n, |i| format!("A{i:02}"), json!(2)),
            n > 0,
        );
    }
    check(
        &m,
        "/currencies",
        json!({"USDT":6,"ETH":18,"T1234567890X":36}),
        true,
    );
    numbers(&m, "/currencies/USD", 0, 36);
    // A payment pushed to the payer shows nothing.
    check(&m, "/instructions", json!([]), true);
    let v = verification();
    rejects(
        &v,
        &[
            ("/payment_methods", json!(["card"])),
            ("/instructions", json!(["qr"])),
            ("/callback", m["callback"].clone()),
            ("/state", json!({"schema":1,"write":["query_payment"]})),
            ("/offline_operations", json!(["create_payment"])),
        ],
    );
}

#[test]
fn endpoints_hosts_and_urls() {
    let mut m = verification();
    m["config"] = json!({"base":{"type":"base_url","required":true},"flag":{"type":"boolean","required":false}});
    m["endpoints"]["api"] = json!({"config":"base","hosts":["api.example.com"]});
    Manifest::parse(&canonical(&m)).unwrap();
    let fixed = json!({"fixed":"https://api.example.com"});
    for n in [0, 1, 300] {
        check(
            &m,
            "/endpoints",
            map(n, |i| format!("api{i}"), fixed.clone()),
            true,
        );
    }
    for n in [0, 1, 64, 65] {
        check(
            &m,
            "/endpoints",
            json!({("a".repeat(n)):fixed}),
            (1..=64).contains(&n),
        );
    }
    for n in [0, 1, 300] {
        check(
            &m,
            "/endpoints/api/hosts",
            json!(
                (0..n)
                    .map(|i| format!("api{i}.example.com"))
                    .collect::<Vec<_>>()
            ),
            n > 0,
        );
    }
    for host in ["8.8.8.8", "203.1.113.255", "1x.2y.example", "a.b0x1"] {
        check(&m, "/endpoints/api/hosts", json!([host]), true);
        check(
            &m,
            "/endpoints/api",
            json!({"fixed":format!("https://{host}:8443/x")}),
            true,
        );
    }
    for host in [
        "127.1",
        "1.2.3",
        "01.2.3.4",
        "256.1.1.1",
        "8.8.8.8.",
        "a.0x",
        "a.0xg",
    ] {
        check(&m, "/endpoints/api/hosts", json!([host]), host == "a.0xg");
    }
    // Both edges of every refused IPv4 range, inside and outside.
    for (inside, outside) in [
        (["0.0.0.0", "0.255.255.255"], ["1.0.0.0", "1.0.0.1"]),
        (
            ["10.0.0.0", "10.255.255.255"],
            ["9.255.255.255", "11.0.0.0"],
        ),
        (
            ["100.64.0.0", "100.127.255.255"],
            ["100.63.255.255", "100.128.0.0"],
        ),
        (
            ["127.0.0.0", "127.255.255.255"],
            ["126.255.255.255", "128.0.0.0"],
        ),
        (
            ["169.254.0.0", "169.254.255.255"],
            ["169.253.255.255", "169.255.0.0"],
        ),
        (
            ["172.16.0.0", "172.31.255.255"],
            ["172.15.255.255", "172.32.0.0"],
        ),
        (
            ["192.0.0.0", "192.0.0.255"],
            ["191.255.255.255", "192.0.1.0"],
        ),
        (["192.0.2.0", "192.0.2.255"], ["192.0.1.255", "192.0.3.0"]),
        (
            ["192.88.99.0", "192.88.99.255"],
            ["192.88.98.255", "192.88.100.0"],
        ),
        (
            ["192.168.0.0", "192.168.255.255"],
            ["192.167.255.255", "192.169.0.0"],
        ),
        (
            ["198.18.0.0", "198.19.255.255"],
            ["198.17.255.255", "198.20.0.0"],
        ),
        (
            ["198.51.100.0", "198.51.100.255"],
            ["198.51.99.255", "198.51.101.0"],
        ),
        (
            ["203.0.113.0", "203.0.113.255"],
            ["203.0.112.255", "203.0.114.0"],
        ),
        (
            ["224.0.0.0", "255.255.255.255"],
            ["223.255.255.255", "223.0.0.0"],
        ),
        (
            ["240.0.0.0", "239.255.255.255"],
            ["8.8.8.8", "203.1.113.255"],
        ),
    ] {
        for (hosts, valid) in [(inside, false), (outside, true)] {
            for host in hosts {
                check(&m, "/endpoints/api/hosts", json!([host]), valid);
            }
        }
    }
    rejects(
        &m,
        &[
            ("/endpoints/api", json!({})),
            (
                "/endpoints/api",
                json!({"fixed":"https://api.example.com","hosts":["api.example.com"]}),
            ),
            ("/endpoints/api", json!({"config":"base"})),
            ("/endpoints/api/config", json!("absent")),
            ("/endpoints/api/config", json!("flag")),
            ("/endpoints/api/hosts", json!(["a.b", "a.b"])),
            ("/endpoints", json!({"_api":fixed})),
        ],
    );
    for host in [
        "host",
        "localhost",
        "foo.localhost",
        "foo.local",
        "foo.internal",
        "foo.svc",
        "foo.arpa",
        "foo.test",
        "foo.invalid",
        "foo.onion",
        "foo.alt",
        "127.0.0.1",
        "0x7f.0x1",
        "1.2.3.0x4",
        "api.0x4",
        "api.0x",
        "foo.01",
        "[::1]",
        "api.Example",
        "é.example",
        "foo..org",
        "a.-bad",
        "a.bad-",
        "foo.example.",
    ] {
        check(&m, "/endpoints/api/hosts", json!([host]), false);
        check(
            &m,
            "/endpoints/api",
            json!({"fixed":format!("https://{host}")}),
            false,
        );
    }
    for (length, valid) in [(63, true), (64, false)] {
        check(
            &m,
            "/endpoints/api/hosts",
            json!([format!("{}.net", "a".repeat(length))]),
            valid,
        );
    }
    for n in [253, 254] {
        let host = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(n - 192)
        );
        assert_eq!(host.len(), n);
        check(&m, "/endpoints/api/hosts", json!([host]), n == 253);
    }
    for url in [
        "http://a.b",
        "https://",
        "https://@a.b",
        "https://usr:pw@a.b",
        "https://a.b?q",
        "https://a.b/#f",
        "https://a.b\\path",
        "https://a.b/./c",
        "https://a.b/..",
        "https://a.b/%",
        "https://a.b/%2",
        "https://a.b/%g0",
        "https://a.b/%0g",
        "https://a.b:",
        "https://a.b:0",
        "https://a.b:65536",
        "https://a.b:+1",
        "https://a.b:1:2",
        "https://a.b/a b",
        "https://a.b/é",
        "https://a.b/%XX",
        "https://a.b/{{secret:x}}",
        "https://a.b/%20{",
        "https://a.b/[x]",
    ] {
        check(&m, "/endpoints/api", json!({"fixed":url}), false);
    }
    for url in [
        "https://a.b:1",
        "https://a.b:65535/a%20b",
        "https://a.b/",
        "https://a.b/a..b/%2Ename",
        "https://a.b/@ok",
        "https://a.b/c/",
        "https://a.b//c//",
        "https://a.b/a%2fb/%5C/%2E%2E/%2e",
        "https://a.b/azAZ09-._~!$&'()*+,;=:@/%7B",
        "https://api.0xg",
    ] {
        check(&m, "/endpoints/api", json!({"fixed":url}), true);
    }
    for n in [2048, 2049] {
        let prefix = "https://a.b/";
        check(
            &m,
            "/endpoints/api",
            json!({"fixed":format!("{prefix}{}","a".repeat(n-prefix.len()))}),
            n == 2048,
        );
    }
}

#[test]
fn credentials_and_secret_placements() {
    let mut m = verification();
    m["credentials"] = json!({"key":"shared","rsa":"rsa-public-set"});
    for n in [0, 1, 32, 33] {
        check(
            &m,
            "/credentials",
            map(n, |i| format!("c{i}"), json!("shared")),
            n <= 32,
        );
    }
    for n in [0, 1, 64, 65] {
        check(
            &m,
            "/credentials",
            json!({("a".repeat(n)):"rsa-private"}),
            (1..=64).contains(&n),
        );
    }
    check(&m, "/credentials", json!({"A":"shared"}), false);
    check(&m, "/credentials", json!({"cert":"tls"}), false);
    check(
        &m,
        "/config",
        json!({"key":{"type":"boolean","required":false}}),
        false,
    );
    let placement =
        |kind: &str, field: &str, value: &str| json!({"in":kind,(field):value,"credential":"key"});
    let header = placement("header", "name", "x-key");
    check(
        &m,
        "/secret_placements",
        json!([header.clone(), header]),
        false,
    );
    for kind in ["query", "form"] {
        for (s, valid) in [
            ("A9_.-".into(), true),
            ("auth[key]".into(), true),
            ("密钥".into(), true),
            ("".into(), false),
            ("a".repeat(128), true),
            ("a".repeat(129), false),
            ("a\nb".into(), false),
        ] {
            check(
                &m,
                "/secret_placements",
                json!([placement(kind, "name", &s)]),
                valid,
            );
        }
    }
    for name in [
        "host",
        "content-length",
        "content-type",
        "transfer-encoding",
        "connection",
        "te",
        "trailer",
        "upgrade",
        "proxy-authorization",
        "proxy-connection",
        "X-Key",
        "bad header",
        "",
    ] {
        check(
            &m,
            "/secret_placements",
            json!([placement("header", "name", name)]),
            false,
        );
    }
    for name in ["authorization", "cookie", "x-api-key"] {
        check(
            &m,
            "/secret_placements",
            json!([placement("header", "name", name)]),
            true,
        );
    }
    for (s, valid) in [
        ("/~0/a~1b", true),
        ("/", true),
        ("/雪", true),
        ("", false),
        ("a", false),
        ("/~", false),
        ("/~2", false),
    ] {
        check(
            &m,
            "/secret_placements",
            json!([placement("json", "pointer", s)]),
            valid,
        );
    }
    for n in [1024, 1025] {
        check(
            &m,
            "/secret_placements",
            json!([placement(
                "json",
                "pointer",
                &format!("/{}", "x".repeat(n - 1))
            )]),
            n == 1024,
        );
    }
    for n in [0, 64, 65] {
        check(
            &m,
            "/secret_placements",
            json!(
                (0..n)
                    .map(|i| placement("header", "name", &format!("x-{i}")))
                    .collect::<Vec<_>>()
            ),
            n <= 64,
        );
    }
    for p in [
        json!({"in":"header","name":"x","credential":"absent"}),
        json!({"in":"header","name":"x","credential":"rsa"}),
        placement("path", "name", "key"),
        placement("json", "name", "x"),
        placement("header", "pointer", "/x"),
        json!({"in":"json","pointer":"/a","name":"a","credential":"key"}),
    ] {
        check(&m, "/secret_placements", json!([p]), false);
    }
}

#[test]
fn placement_transform_chains_and_position_uniqueness() {
    let mut m = verification();
    m["credentials"] = json!({"key":"shared","other":"shared"});
    for (kind, field) in [
        ("header", "name"),
        ("query", "name"),
        ("form", "name"),
        ("json", "pointer"),
    ] {
        let pos = if kind == "json" { "/pass" } else { "pass" };
        let plain = json!({"in":kind,(field):pos,"credential":"key"});
        let placement = |steps: Value| {
            let mut p = plain.clone();
            p["transform"] = steps;
            p
        };
        for alg in plugin_package::Registry::values("digest") {
            for enc in ["hex", "hex-upper", "base64", "base64url"] {
                let step = json!({"digest":alg,"encoding":enc});
                check(
                    &m,
                    "/secret_placements",
                    json!([placement(json!([step]))]),
                    true,
                );
                check(
                    &m,
                    "/secret_placements",
                    json!([placement(json!([
                        {"digest":alg,"encoding":"raw"},step,step,step
                    ]))]),
                    true,
                );
            }
        }
        let step = json!({"digest":"md5","encoding":"hex"});
        for bad in [
            Value::Null,
            json!([]),
            json!([step, step, step, step, step]),
            json!([{"digest":"md5","encoding":"raw"}]),
            json!([step,{"digest":"sha1","encoding":"raw"}]),
            json!([{"digest":"ext:md5","encoding":"hex"},step]),
            json!([{"encoding":"hex"}]),
            json!([{"digest":"md5"}]),
            json!([{"digest":"sha1","encoding":"HEX"}]),
            json!([step,{"digest":"md5","encoding":"hex","extra":1}]),
            json!(step),
        ] {
            check(&m, "/secret_placements", json!([placement(bad)]), false);
        }
        let mut legacy = plain.clone();
        legacy["digest"] = json!("md5");
        legacy["encoding"] = json!("hex");
        check(&m, "/secret_placements", json!([legacy]), false);
        let first = placement(json!([step]));
        let second = placement(json!([step, step]));
        for pair in [
            json!([plain, first]),
            json!([first, second]),
            json!([first, first]),
        ] {
            check(&m, "/secret_placements", pair, false);
        }
        let mut other = second;
        other["credential"] = json!("other");
        check(&m, "/secret_placements", json!([first, other]), true);
    }
}

#[test]
fn attributes_and_constraints() {
    let m = verification();
    let ip = json!({"type":"ip","required":true});
    check(
        &m,
        "/attributes",
        map(300, |i| format!("buyer.a{i}"), ip.clone()),
        true,
    );
    for n in [64, 65] {
        check(
            &m,
            "/attributes",
            json!({(format!("a.{}","b".repeat(n-2))):ip}),
            n == 64,
        );
    }
    for s in ["a", "a.", "a..b", "a.1", "-a.b", "a.b-c", "A.b"] {
        check(&m, "/attributes", json!({(s):ip}), false);
    }
    for (kind, limit) in [
        ("token", 4096),
        ("digits", 4096),
        ("https_url", 4096),
        ("text", 4096),
    ] {
        let mut v = m.clone();
        v["attributes"] =
            json!({"buyer.value":{"type":kind,"required":false,"privacy":"buyer","max":1}});
        numbers(&v, "/attributes/buyer.value/max", 1, limit);
        check(
            &v,
            "/attributes/buyer.value/privacy",
            json!("merchant"),
            false,
        );
        check(&v, "/attributes/buyer.value/values", json!(["x"]), false);
        check(
            &v,
            "/attributes/buyer.value",
            json!({"type":kind,"required":true}),
            false,
        );
    }
    for field in [
        json!({"type":"ip","max":1,"required":true}),
        json!({"type":"ip","values":[],"required":true}),
        json!({"type":"enum","required":true}),
        json!({"type":"enum","values":["a"],"max":1,"required":true}),
        json!({"type":"ip"}),
        json!({"type":"unknown","required":false}),
    ] {
        check(&m, "/attributes", json!({"a.b":field}), false);
    }
    let mut v = m;
    v["attributes"] = json!({"a.b":{"type":"enum","required":true,"values":["x"]}});
    for n in [0, 1, 300] {
        check(
            &v,
            "/attributes/a.b/values",
            json!((0..n).map(|i| i.to_string()).collect::<Vec<_>>()),
            n > 0,
        );
    }
    for n in [0, 1, 256, 257] {
        check(
            &v,
            "/attributes/a.b/values",
            json!(["x".repeat(n)]),
            (1..=256).contains(&n),
        );
    }
    check(&v, "/attributes/a.b/values", json!(["a", "a"]), false);
}

#[test]
fn identifiers_state_and_timing() {
    let mut m = payment();
    m["config"] = json!({"prefix":{"type":"digits","max":8,"required":false},"unpaid_timeout_seconds":{"type":"integer","min":1,"max":120,"required":true}});
    let id = json!({"mapping":"identity","charset":"digits","max_length":1,"prefix":"prefix"});
    m["identifiers"] = json!({"order":id,"refund":id});
    m["state"] = json!({"schema":1,"write":["close_payment"]});
    m["lazy_create"] = json!(true);
    m["offline_operations"] = json!(["create_payment"]);
    Manifest::parse(&canonical(&m)).unwrap();
    numbers(&m, "/identifiers/order/max_length", 1, 255);
    numbers(&m, "/state/schema", 1, 65535);
    numbers(&m, "/settle_delay_seconds", 1, 31_622_400);
    numbers(&m, "/min_query_interval_seconds", 1, 31_622_400);
    numbers(&m, "/max_response_bytes", 1, 262144);
    for mapping in [
        "identity",
        "strip_hyphens",
        "hex_upper",
        "base36",
        "decimal",
    ] {
        check(&m, "/identifiers/refund/mapping", json!(mapping), true);
    }
    for charset in ["digits", "alnum", "alnum_upper", "token", "visible"] {
        check(&m, "/identifiers/order/charset", json!(charset), true);
    }
    rejects(
        &m,
        &[
            ("/identifiers", json!({})),
            ("/identifiers/order/mapping", json!("strip")),
            ("/identifiers/order/charset", json!("hex")),
            ("/identifiers/order/prefix", json!("absent")),
            ("/identifiers/order/prefix", json!("unpaid_timeout_seconds")),
            ("/identifiers/order/extra", json!(0)),
            ("/state/write", json!([])),
            ("/state/write", json!(["close_payment", "close_payment"])),
            ("/state/write", json!(["query_payment"])),
            ("/lazy_create", json!(false)),
            ("/config/unpaid_timeout_seconds/required", json!(false)),
            ("/offline_operations", json!([])),
            (
                "/offline_operations",
                json!(["create_payment", "close_payment"]),
            ),
        ],
    );
    let mut v = verification();
    check(
        &v,
        "/identifiers",
        json!({"refund":{"mapping":"identity","charset":"token","max_length":1}}),
        false,
    );
    check(
        &v,
        "/state",
        json!({"schema":1,"write":["close_payment"]}),
        false,
    );
    check(&v, "/lazy_create", json!(true), false);
    check(
        &v,
        "/config",
        json!({"unpaid_timeout_seconds":{"type":"boolean","required":true}}),
        false,
    );
    v["type"] = json!("payment");
    v["operations"] = json!(["close_payment"]);
    v["config"]["unpaid_timeout_seconds"] = m["config"]["unpaid_timeout_seconds"].clone();
    check(&v, "/lazy_create", json!(true), false);
}

#[test]
fn callback_contract() {
    let m = payment();
    rejects(
        &m,
        &[
            ("/callback/methods", json!([])),
            ("/callback/methods", json!(["GET", "GET"])),
            ("/callback/methods", json!(["CONNECT"])),
            ("/callback/methods", json!(["post"])),
            ("/callback/body", json!("empty")),
            ("/callback/body/content_types", json!(["Text/Plain"])),
            (
                "/callback/body/content_types",
                json!(["text/plain;charset=utf-8"]),
            ),
            ("/callback/allow_query", json!("true")),
            ("/callback/routing", json!("query")),
            ("/callback/events", json!([])),
            ("/callback/events", json!(["payment", "payment"])),
            ("/callback/events", json!(["dispute"])),
            ("/callback/headers", json!(["a", "a"])),
            ("/callback/acks/ok/content_type", json!("bad")),
            (
                "/callback/acks/ok/content_type",
                json!("text/plain;x=\"é\""),
            ),
            ("/callback/acks/ok", json!({"status":204,"body":"ok"})),
            ("/callback/acks/ok", json!({"status":205,"body":"ok"})),
            ("/callback/acks/ok", json!({"status":304,"body":"ok"})),
            (
                "/callback/acks/ok",
                json!({"status":204,"body":"","content_type":"text/plain"}),
            ),
        ],
    );
    for name in [
        "cookie",
        "authorization",
        "forwarded",
        "x-real-ip",
        "x-forwarded-for",
        "x-kaivo-foo",
        "x-aipay-foo",
        "",
        "Bad",
        "bad/name",
    ] {
        check(&m, "/callback/headers", json!([name]), false);
    }
    for body in ["none", "any"] {
        check(&m, "/callback/body", json!(body), true);
    }
    for status in [204, 205, 304] {
        check(
            &m,
            "/callback/acks/ok",
            json!({"status":status,"body":""}),
            true,
        );
    }
    check(
        &m,
        "/callback/acks/ok",
        json!({"status":200,"body":"ok"}),
        true,
    );
    check(
        &m,
        "/callback/methods",
        json!(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]),
        true,
    );
    check(&m, "/callback/events", json!(["refund", "payment"]), true);
    check(&m, "/callback/routing", json!("url"), true);
    for len in [256, 257] {
        check(
            &m,
            "/callback/acks/ok/content_type",
            json!(format!("text/{}", "a".repeat(len - 5))),
            len == 256,
        );
    }
    numbers(&m, "/callback/acks/ok/status", 200, 599);
    for n in [0, 1, 300] {
        check(
            &m,
            "/callback/body/content_types",
            json!((0..n).map(|i| format!("text/x-{i}")).collect::<Vec<_>>()),
            n > 0,
        );
        check(
            &m,
            "/callback/acks",
            map(n, |i| format!("ack{i}"), json!({"status":200,"body":""})),
            n > 0,
        );
    }
    for n in [0, 1, 64, 65] {
        check(
            &m,
            "/callback/acks",
            json!({("a".repeat(n)):{"status":204,"body":""}}),
            (1..=64).contains(&n),
        );
    }
    for n in [0, 1024, 1025] {
        check(
            &m,
            "/callback/acks/ok/body",
            json!("a".repeat(n)),
            n <= 1024,
        );
    }
    for n in [0, 16, 17] {
        check(
            &m,
            "/callback/headers",
            json!((0..n).map(|i| format!("x-{i}")).collect::<Vec<_>>()),
            n <= 16,
        );
    }
    let mut v = verification();
    v["type"] = json!("payment");
    v["operations"] = json!(["callback", "query_payment"]);
    v["callback"] = m["callback"].clone();
    Manifest::parse(&canonical(&v)).unwrap();
    // An upstream that only pushes. The owner decides what a push alone is worth.
    v["operations"] = json!(["callback"]);
    v["endpoints"] = json!({});
    check(&v, "/callback/events", json!(["refund", "payment"]), true);
}

// One valid element must not hide an invalid one.
#[test]
fn every_list_element_is_checked() {
    let m = payment();
    let ack = json!({"status":200,"body":""});
    rejects(
        &m,
        &[
            ("/critical", json!(["build", "future"])),
            ("/currencies", json!({"USD":2,"usd":2})),
            ("/currencies", json!({"UsD":2})),
            (
                "/state",
                json!({"schema":1,"write":["close_payment","query_payment"]}),
            ),
            ("/callback/methods", json!(["GET", "CONNECT"])),
            ("/callback/body/content_types", json!(["text/plain", "bad"])),
            ("/callback/events", json!(["payment", "dispute"])),
            ("/callback/acks", json!({"ok":ack,"Bad":ack})),
            (
                "/attributes",
                json!({"a.b":{"type":"enum","required":true,"values":["x",""]}}),
            ),
            (
                "/build/source_commit",
                json!(format!("{}A", "0".repeat(39))),
            ),
            (
                "/build/source_tree_sha256",
                json!(format!("{}g", "0".repeat(63))),
            ),
        ],
    );
    let mut v = verification();
    v["config"] = json!({"base":{"type":"base_url","required":true}});
    v["endpoints"]["api"] = json!({"config":"base","hosts":["api.example.com","localhost"]});
    assert!(Manifest::parse(&canonical(&v)).is_err());
}

#[test]
fn versions_and_media_types() {
    let m = payment();
    for (version, valid) in [
        ("1.0.0-a-b.1+x-y", true),
        ("1.0.0-0a", true),
        ("1.0.0-0", true),
        ("1..0", false),
        ("1.0.0-", false),
        ("1.0.0-a.", false),
        ("1.0.0-a_b", false),
        ("1.0.0+a!", false),
        ("1.a.0", false),
        ("1.1a.0", false),
        ("1.0.0+a+b", false),
    ] {
        check(&m, "/version", json!(version), valid);
    }
    let path = "/callback/acks/ok/content_type";
    for (media, valid) in [
        ("text/plain; charset=utf-8", true),
        ("text/plain;a=1;b=\"x\\\"y\"; c=2", true),
        ("text/plain;a=\"x;y\"", true),
        ("text/plain;\ta=1", true),
        ("text/plain; a=1\n", false),
        ("text/plain; a=\u{7f}", false),
        ("te xt/plain", false),
        ("text/pl ain", false),
        ("text/plain; a=1; A=2", false),
        ("text/plain; a b=1", false),
        ("text/plain; a=b c", false),
        ("text/plain; a=\"open", false),
        ("text/plain; a=\"x\"y", false),
        ("text/plain; a", false),
    ] {
        check(&m, path, json!(media), valid);
    }
}

#[test]
fn identifier_members_are_independent() {
    let m = payment();
    let id = json!({"mapping":"identity","charset":"token","max_length":1});
    for ids in [
        json!({"order":id}),
        json!({"refund":id}),
        json!({"order":id,"refund":id}),
    ] {
        check(&m, "/identifiers", ids, true);
    }
}
