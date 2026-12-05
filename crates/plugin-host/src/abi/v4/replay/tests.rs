use super::super::tests::{admitted, crypto_probe, manifest};
use super::*;
const OPS: &[&str] = &["query_payment", "callback"];
const MARK: &str = "TEST_SIGNATURE_REGENERATED_AT_REPLAY";
pub(super) const TIME: &str = "2026-01-01T00:00:00Z";
fn b64(b: impl AsRef<[u8]>) -> String {
    BASE64_STANDARD.encode(b)
}
fn raw_order() -> Value {
    json!({"order_id":"order-id","money":{"amount":"73","currency":"USD"},"created_at":TIME,"references":[],"facts":[]})
}
fn payment(status: &str, id: &str) -> Value {
    json!({"order_id":"order-id","money":{"amount":"73","currency":"USD"},"upstream_id":id,"status":status,"binding":"order-id","references":[],"facts":[],"movements":[]})
}
pub(super) fn config_manifest() -> Manifest {
    let mut v = json!(manifest("payment", OPS, "standard"));
    v["credentials"] =
        json!({"shared":"shared","other":"shared","sign":"rsa-private","verify":"rsa-public-set"});
    v["secret_placements"] = json!([{"in":"header","name":"authorization","credential":"shared"}]);
    v["requires"] = json!([
        "callback.route-content@1",
        "callback.event-payment@1",
        "crypto.hmac@1",
        "crypto.digest@1",
        "crypto.rsa-sign@1",
        "crypto.rsa-verify@1",
        "crypto.aead-open@1",
        "http.secret-header@1"
    ]);
    v["callback"]["headers"] = json!(["x-signature"]);
    v["callback"]["allow_query"] = json!(true);
    Manifest::parse(&canonical(&v)).unwrap()
}
fn expected(
    cat: &str,
    code: Option<&str>,
    req: usize,
    resp: usize,
    result: Option<Value>,
) -> Value {
    let mut v = json!({"category":cat,"requests":req,"responses":resp});
    if let Some(code) = code {
        v["code"] = code.into();
    }
    if let Some(result) = result {
        v["result"] = result;
    }
    v
}
fn hmac() -> Value {
    json!({"op":"hmac","algorithm":"sha256","key":{"secret":"shared"},"parts":[{"data":b64("order-id")}],"encoding":"hex"})
}
fn rsa(parts: Value) -> Value {
    json!({"op":"rsa-sign","algorithm":"rsa-pkcs1-sha256","credential":"verify","key_id":"a","parts":parts,"encoding":"raw"})
}
fn recorded_hmac() -> Value {
    json!({"op":"hmac","algorithm":"sha256","key":{"secret":"shared"},"parts":[{"sha256":digest(b"order-id")}],"encoding":"hex"})
}
fn outbound_signatures() -> Value {
    json!([recorded_hmac(),
        {"op":"digest","algorithm":"md5","parts":[{"sha256":digest(b"order-id&key=")},{"secret":"shared"}],"encoding":"hex"},
        {"op":"digest","algorithm":"sha256","parts":[[{"sha256":digest(b"nested:")},{"value":1}]],"encoding":"hex"},
        {"op":"sign","algorithm":"rsa-pkcs1-sha256","key":{"secret":"sign"},"parts":[{"sha256":digest(b"order-id")}],"encoding":"base64"}
    ])
}
fn exchange(step: usize) -> Value {
    let (media, body) = if step == 0 {
        (
            "application/x-www-form-urlencoded",
            format!("id=order-id&sign={MARK}_2_PCT_ALL"),
        )
    } else {
        (
            "application/json",
            format!("{{\"signature\":\"{MARK}_4\"}}"),
        )
    };
    json!({"request":{"method":"POST","url":format!("https://api.example.com/lookup/{step}"),
        "headers":{"Authorization":["Bearer {{secret:shared}}"],"Content-Type":[media],"X-Signature":[format!("{MARK}_1")],"X-Derived":[format!("{MARK}_3")]},
        "body":b64(body)},"response":{"status":200,"headers":{},"body":b64("order-id|73|paid|txn")}})
}
pub(super) fn fixture(op: &str, s: &str) -> Value {
    let mut f = json!({"name":format!("{op}/{s}"),"source":"synthetic","operation":op,"time":TIME,"random_seed":b64([1;32]),"config":{"mode":"replay-signed"},"input":raw_order(),"exchanges":[],"signatures":[],"credentials":{"verify":{"ids":["a"]}}});
    let out = match op {
        "query_payment" => {
            f["exchanges"] = json!([exchange(0), exchange(1)]);
            f["signatures"] = outbound_signatures();
            match s {
                "success" => expected(
                    "completed",
                    None,
                    2,
                    2,
                    Some(json!({"payment":payment("paid","txn")})),
                ),
                "rejected" => {
                    f["exchanges"][1]["response"]["status"] = 403.into();
                    expected("rejected", Some("declined"), 2, 2, None)
                }
                "signature_error" => {
                    f["exchanges"][1]["response"]["status"] = 401.into();
                    let mut e = expected("unknown", Some("upstream_unknown"), 2, 2, None);
                    e["diagnostic"] = "signature_error".into();
                    e
                }
                "timeout" => {
                    let x = &mut f["exchanges"][1];
                    x.as_object_mut().unwrap().remove("response");
                    x["error"] = "no_response".into();
                    expected("unknown", Some("transport_response"), 2, 1, None)
                }
                _ => {
                    f["exchanges"][1]["response"]["body"] = b64("order-id|74|paid|txn").into();
                    expected("unknown", Some("amount_mismatch"), 2, 2, None)
                }
            }
        }
        op => {
            let mut raw = json!({"method":"POST","path_suffix":"","raw_query":"","headers":{"Content-Type":["application/json"]},"body":b64("order-id")});
            if op == "route_callback" {
                f["input"] = raw;
                if s == "malformed" {
                    f["config"]["mode"] = "callback-invalid".into();
                    let mut e = expected("not_sent", Some("plugin_error"), 0, 0, None);
                    e["diagnostic"] = "invalid_message".into();
                    e
                } else {
                    f["config"]["mode"] = "callback-route".into();
                    expected(
                        "completed",
                        None,
                        0,
                        0,
                        Some(
                            json!({"subjects":[{"kind":"order","order_id":"order-id","wire_id":"order-id"}]}),
                        ),
                    )
                }
            } else {
                let mut mode = "callback-replay-hmac";
                let mut slots = vec![hmac()];
                match s {
                    "sealed" => {
                        mode = "callback-replay-sealed";
                        slots = vec![
                            json!({"op":"aead-seal","algorithm":"aes-256-gcm","key":{"secret":"shared"},"nonce":b64([7;12]),"aad":b64("receipt"),"parts":[{"data":b64("order-id")}],"encoding":"raw"}),
                            rsa(json!([{"slot":0}])),
                        ];
                        raw["body"] = b64("{{slot:0}}").into();
                        raw["raw_query"] = b64("{{slot:1}}").into();
                    }
                    "rsa" => {
                        mode = "callback-replay-rsa";
                        slots = vec![rsa(json!([{"data":b64("order-id")}]))];
                        raw["raw_query"] = b64("{{slot:0}}").into();
                    }
                    "amount_mismatch" => {
                        mode = "callback-replay-amount";
                        slots.clear();
                    }
                    _ => {
                        raw["headers"]["X-Signature"] = json!(["{{slot:0}}"]);
                        if s == "signature_error" {
                            slots[0]["key"]["secret"] = "other".into();
                        }
                    }
                }
                if mode == "callback-replay-hmac" && s != "wrong_subject" {
                    f["signatures"] = json!([recorded_hmac()]);
                    f["unplaced_signatures"] = json!([1]);
                }
                let wire = if s == "wrong_subject" {
                    "other-id"
                } else {
                    "order-id"
                };
                f["input"] = json!({"order":raw_order(),"subject":{"kind":"order","wire_id":wire},"raw":raw});
                f["config"]["mode"] = mode.into();
                f["slots"] = slots.into();
                match s {
                    "signature_error" => {
                        let mut e = expected("rejected", Some("callback_invalid"), 0, 0, None);
                        e["diagnostic"] = "bad_signature".into();
                        e
                    }
                    "amount_mismatch" => expected("not_sent", Some("amount_mismatch"), 0, 0, None),
                    "wrong_subject" => expected("not_sent", Some("input_subject"), 0, 0, None),
                    _ => expected(
                        "completed",
                        None,
                        0,
                        0,
                        Some(
                            json!({"events":[{"event_id":"receipt","body":{"payment":payment("pending","up")}}],"ack":{"status":200,"body":"ok","content_type":"text/plain"}}),
                        ),
                    ),
                }
            }
        }
    };
    f["expected"] = out;
    f
}
fn samples() -> BTreeMap<String, Vec<u8>> {
    let mut fs = BTreeMap::new();
    for (op, ss) in [
        (
            "query_payment",
            &[
                "success",
                "rejected",
                "timeout",
                "signature_error",
                "amount_mismatch",
            ][..],
        ),
        ("route_callback", &["success", "malformed"]),
        (
            "verify_callback",
            &[
                "success",
                "signature_error",
                "amount_mismatch",
                "rsa",
                "sealed",
                "wrong_subject",
            ],
        ),
    ] {
        for s in ss {
            fs.insert(format!("{op}/{s}.json"), canonical(&fixture(op, s)));
        }
    }
    fs
}
fn replay(fs: &BTreeMap<String, Vec<u8>>) -> Replay {
    Replay::new(&admitted(config_manifest()).unwrap(), crypto_probe(), fs).unwrap()
}
#[test]
fn fresh_keys_identical_evidence_and_digest_contract() {
    let fs = samples();
    let replay = replay(&fs);
    assert!(replay.host.options.test_only_allow_uncommitted);
    let a = replay.run().unwrap();
    let b = replay.run().unwrap();
    let v = plugin_package::json::object(&a.bytes).unwrap();
    for c in v["cases"].as_array().unwrap() {
        assert_eq!(c["passed"], true, "{} {}", c["path"], c["actual"]);
    }
    assert!(a.passed && b.passed && v["passed"] == true);
    assert_eq!(a.bytes, b.bytes);
    assert_eq!(a.bytes, canonical(&v));
    assert_eq!(v.as_object().unwrap().len(), 4);
    assert_eq!(v["version"], 4);
    let d = a.digests().unwrap();
    assert_eq!(v["package_sha256"], d.package);
    assert_eq!(
        d.package,
        hex(&plugin_package::package_sha256(
            &canonical(&json!(config_manifest())),
            crypto_probe()
        ))
    );
    assert_eq!(d.report, digest(&a.bytes));
    assert_eq!(d.fixtures, hex(&fixtures_sha256(&fs)));
    assert_eq!(v["cases"].as_array().unwrap().len(), fs.len());
    for ((path, bytes), c) in fs.iter().zip(v["cases"].as_array().unwrap()) {
        assert_eq!(c.as_object().unwrap().len(), 4);
        assert_eq!(&c["path"], path);
        assert_eq!(c["fixture_sha256"], digest(bytes));
        assert_eq!(
            c["actual"],
            plugin_package::json::object(bytes).unwrap()["expected"]
        );
    }
}

#[test]
fn fixture_mismatches_and_leak() {
    let mut fs = samples();
    let mut add = |label: &str, mut f: Value| {
        f["name"] = format!("{}/{label}", f["operation"].as_str().unwrap()).into();
        fs.insert(format!("{label}.json"), canonical(&f));
    };
    for mode in [
        "marker",
        "numbered",
        "swapped",
        "moved",
        "dropped",
        "duplicate",
        "encoded",
    ] {
        let mut f = fixture("query_payment", "success");
        f["config"]["mode"] = format!("replay-{mode}").into();
        add(mode, f);
    }
    for (label, text) in [
        ("changed_id", "other|73|paid|txn"),
        ("changed_amount", "order-id|70|paid|txn"),
        ("changed_status", "order-id|73|unknown|txn"),
        ("changed_upstream", "order-id|73|paid|other"),
    ] {
        let mut f = fixture("query_payment", "success");
        f["exchanges"][1]["response"]["body"] = b64(text).into();
        add(label, f);
    }
    for (field, val) in [
        ("url", json!("https://api.example.com/wrong")),
        ("headers", json!({})),
    ] {
        let mut changed = connection_failure();
        changed["exchanges"][0]["request"][field] = val;
        if field == "headers" {
            changed["unplaced_signatures"] = json!([1, 3]);
        }
        add(&format!("changed_{field}"), changed);
    }
    for label in ["missing", "extra", "reordered"] {
        let mut f = fixture("query_payment", "success");
        let xs = f["exchanges"].as_array_mut().unwrap();
        match label {
            "missing" => {
                xs.pop();
                f["unplaced_signatures"] = json!([4]);
            }
            "extra" => xs.push(exchange(1)),
            _ => xs.reverse(),
        }
        add(label, f);
    }
    for label in ["parts", "secret", "algorithm", "encoding", "place"] {
        let mut f = fixture("verify_callback", "success");
        match label {
            "parts" => f["slots"][0]["parts"][0]["data"] = b64("other").into(),
            "secret" => f["slots"][0]["key"]["secret"] = "other".into(),
            "algorithm" => f["slots"][0]["algorithm"] = "sha512".into(),
            "encoding" => f["slots"][0]["encoding"] = "base64".into(),
            _ => {
                f["input"]["raw"]["headers"]
                    .as_object_mut()
                    .unwrap()
                    .remove("X-Signature");
                f["input"]["raw"]["raw_query"] = b64("{{slot:0}}").into();
            }
        }
        add(label, f);
    }
    // The routed wire ids are compared, and verification receives them as written.
    let mut f = fixture("route_callback", "success");
    f["expected"]["result"]["subjects"][0]["wire_id"] = "other".into();
    add("route_wire", f);
    let mut f = fixture("verify_callback", "success");
    f["input"]["subject"]["wire_id"] = "other-id".into();
    add("subject_wire", f);
    let mut replay = replay(&fs);
    let report = replay.run().unwrap();
    assert!(!report.passed);
    let v = plugin_package::json::object(&report.bytes).unwrap();
    for c in v["cases"].as_array().unwrap() {
        assert_eq!(
            c["passed"],
            c["path"].as_str().unwrap().contains('/'),
            "{}",
            c["path"]
        );
    }
    let mut leak = fixture("query_payment", "success");
    leak["config"]["mode"] = "replay-leak".into();
    let f = sample::Sample::parse(&canonical(&leak), replay.loaded.manifest()).unwrap();
    replay.cases = BTreeMap::from([("leak".into(), ("hash".into(), f))]);
    assert!(format!("{:#}", replay.run().err().unwrap()).contains("regenerated value"));
}

#[test]
fn required_scenarios_removed_individually() {
    let all = [
        "create_payment",
        "query_payment",
        "create_refund",
        "query_refund",
        "close_payment",
        "callback",
    ];
    let manifest = || manifest("payment", &all, "standard");
    let mut fs = BTreeMap::new();
    for (op, names) in [
        (
            "create_payment",
            &["success", "rejected", "timeout", "signature_error"][..],
        ),
        (
            "query_payment",
            &[
                "success",
                "rejected",
                "timeout",
                "signature_error",
                "amount_mismatch",
            ],
        ),
        ("close_payment", &["success", "rejected", "timeout"]),
        (
            "create_refund",
            &["success", "rejected", "timeout", "signature_error"],
        ),
        (
            "query_refund",
            &[
                "success",
                "rejected",
                "timeout",
                "signature_error",
                "amount_mismatch",
            ],
        ),
        ("route_callback", &["success", "malformed"]),
        ("verify_callback", &["success", "signature_error"]),
    ] {
        for s in names {
            let mut v = if op.ends_with("callback") {
                fixture(op, s)
            } else {
                fixture("query_payment", s)
            };
            v["signatures"] = json!([]);
            v.as_object_mut().unwrap().remove("unplaced_signatures");
            for exchange in v["exchanges"].as_array_mut().unwrap() {
                exchange["request"] = json!({"method":"GET","url":"https://api.example.com/pay","headers":{},"body":""});
            }
            v.as_object_mut().unwrap().remove("credentials");
            v.as_object_mut().unwrap().remove("slots");
            if op == "verify_callback" {
                v["input"]["raw"]["headers"] = json!({});
            }
            v["operation"] = op.into();
            v["name"] = format!("{op}/{s}").into();
            let money = raw_order()["money"].clone();
            match op {
                "create_payment" => {
                    v["input"] =
                        json!({"order":raw_order(),"method":"card","intent":"sale","attributes":[]})
                }
                "create_refund" | "query_refund" => {
                    v["input"] =
                        json!({"order":raw_order(),"total":money,"money":money,"refund_id":"ref"});
                    if op == "create_refund" {
                        v["input"]["attributes"] = json!([]);
                    }
                    if *s == "success" {
                        v["expected"]["result"] = json!({"refund":{"order_id":"order-id","refund_id":"ref","total":money,"money":money,"status":"pending","binding":"none","facts":[]}});
                    }
                }
                _ => (),
            }
            fs.insert(format!("{op}/{s}"), canonical(&v));
        }
    }
    for path in fs.keys() {
        let mut one = fs.clone();
        one.remove(path);
        assert_eq!(
            Replay::new(
                &admitted(manifest()).unwrap(),
                super::super::tests::probe(),
                &one
            )
            .err()
            .unwrap()
            .to_string(),
            format!("missing required case {path}")
        );
    }
    // Exercise the remaining completed variants with the full component.
    let mut m = manifest();
    m.requires.push("create.offline@1".into());
    m.offline_operations = Some(vec!["create_payment".into()]);
    m.config = super::super::tests::transport_manifest().config;
    m.requires.push("callback.event-refund@1".into());
    m.callback.as_mut().unwrap().events.push("refund".into());
    let mut extra_cases = fs.clone();
    let money = raw_order()["money"].clone();
    let refund = json!({"order_id":"order-id","refund_id":"ref","total":money,"money":money,"status":"pending","binding":"none","facts":[]});
    let mut wanted = BTreeSet::new();
    for op in [
        "create_payment",
        "close_payment",
        "create_refund",
        "query_refund",
        "verify_callback",
    ] {
        let path = format!("{op}/success");
        let mut f = plugin_package::json::object(&fs[&path]).unwrap();
        let (result, count) = match op {
            "create_payment" => {
                f["config"]["mode"] = "transport-offline".into();
                f["exchanges"] = json!([]);
                let mut p = payment("pending", "unused");
                p.as_object_mut().unwrap().remove("upstream_id");
                p["binding"] = "none".into();
                p["instruction"] =
                    json!({"kind":"redirect","value":"https://api.example.com/pay","fields":[]});
                (json!({"payment":p}), 0)
            }
            "verify_callback" => {
                f["config"]["mode"] = "callback-refund".into();
                f["input"]["raw"]["headers"] = json!({"Content-Type":["application/json"]});
                f["input"]["subject"]["kind"] = "refund".into();
                f["input"]["subject"]["wire_refund_id"] = "ref".into();
                f["input"]["refund"] = json!({"refund_id":"ref","total":money,"money":money});
                (
                    json!({"events":[{"event_id":"receipt","body":{"refund":refund}}],"ack":{"status":200,"body":"ok","content_type":"text/plain"}}),
                    0,
                )
            }
            op => {
                let close = op == "close_payment";
                f["config"]["mode"] = if close {
                    "transport-result:closed"
                } else {
                    "transport"
                }
                .into();
                f["exchanges"] = json!([{"request":{"method":"POST","url":if close {"https://api.example.com/order-id"}else{"https://api.example.com/ref"},"headers":{},"body":""},"response":{"status":200,"headers":{},"body":b64("receipt")}}]);
                (
                    if close {
                        let mut p = payment("closed", "up");
                        p["binding"] = "reference".into();
                        json!({"payment":p})
                    } else {
                        json!({"refund":refund})
                    },
                    1,
                )
            }
        };
        f["expected"] = expected("completed", None, count, count, Some(result));
        extra_cases.insert(path.clone(), canonical(&f));
        wanted.insert(path);
    }
    let mut replay = Replay::new(
        &admitted(m).unwrap(),
        super::super::tests::probe(),
        &extra_cases,
    )
    .unwrap();
    replay.cases.retain(|path, _| wanted.contains(path));
    let report = replay.run().unwrap();
    assert!(
        report.passed,
        "{}",
        String::from_utf8(report.bytes).unwrap()
    );
    let mut m = manifest();
    m.requires.push("create.offline@1".into());
    m.offline_operations = Some(vec!["create_payment".into()]);
    m.requires.push("callback.route-url@1".into());
    m.callback.as_mut().unwrap().routing = "url".into();
    fs.retain(|p, _| {
        !p.starts_with("route_callback/")
            && (!p.starts_with("create_payment/") || p.ends_with("/success"))
    });
    assert_eq!(
        Replay::new(&admitted(m).unwrap(), &[], &fs)
            .err()
            .unwrap()
            .to_string(),
        "component load failed: component_size"
    );
}

#[test]
fn sample_contract_rejects_invalid_members_and_expectations() {
    let m = config_manifest();
    let bad = |v: &Value| {
        assert!(
            sample::Sample::parse(&canonical(v), &m).is_err(),
            "accepted invalid fixture"
        )
    };
    let mut legacy = fixture("query_payment", "success");
    let request = &mut legacy["exchanges"][0]["request"];
    request.as_object_mut().unwrap().remove("url");
    request["endpoint"] = "api".into();
    request["target"] = "/lookup/0".into();
    bad(&legacy);
    let mut foreign = fixture("query_payment", "success");
    foreign["operation"] = "close_payment".into();
    foreign["name"] = "close_payment/success".into();
    bad(&foreign);
    let mut positional = fixture("query_payment", "success");
    positional["expected"] = json!([
        "completed",
        "code",
        "detail",
        2,
        2,
        positional["expected"]["result"]
    ]);
    bad(&positional);
    for (path, value) in [
        ("/input", json!([])),
        ("/source", json!("")),
        ("/time", json!("1970-01-01T00:00:00+00:00")),
        ("/time", json!("1970-01-01T00:00:00.1234567890Z")),
        ("/random_seed", json!(b64([0; 31]))),
        ("/operation", json!("close_payment")),
        ("/operation", json!("invented")),
        ("/name", json!("query_payment/")),
        ("/name", json!("query_payment/Upper")),
        ("/name", json!("query_payment/a__é")),
        ("/name", json!(format!("query_payment/{}", "a".repeat(65)))),
        ("/name", json!("close_payment/success")),
        ("/expected/result", Value::Null),
        ("/exchanges/0/request/body", json!("Zg")),
        ("/exchanges/0/request/headers", json!({"Ab":[],"aB":["a"]})),
        ("/exchanges/0/response/body", json!("Zh==")),
        ("/expected", json!(["completed", 0, 0])),
        ("/expected/category", json!("invalid")),
        ("/expected/category", json!("unknown")),
        ("/expected/responses", json!(3)),
        ("/expected/requests", json!(5)),
        ("/config", json!({"unknown":"x"})),
        (
            "/credentials",
            json!({"undeclared":{"bytes":32,"format":"hex"}}),
        ),
        ("/credentials", json!({"verify":{"ids":[]}})),
        ("/credentials", json!({"verify":{"ids":["a","a"]}})),
        (
            "/credentials",
            json!({"verify":{"ids":["a","b","c","d","e"]}}),
        ),
        ("/credentials", json!({"verify":{"ids":[" "]}})),
        (
            "/credentials",
            json!({"shared":{"bytes":0,"format":"alnum"}}),
        ),
        (
            "/credentials",
            json!({"shared":{"bytes":15,"format":"alnum"}}),
        ),
        (
            "/credentials",
            json!({"shared":{"bytes":8193,"format":"hex"}}),
        ),
        ("/credentials", json!({"sign":{"format":"hex","bytes":32}})),
    ] {
        let mut v = fixture("query_payment", "success");
        *v.pointer_mut(path).unwrap() = value;
        bad(&v);
    }
    let mut v = fixture("query_payment", "success");
    for k in [
        "source",
        "name",
        "operation",
        "time",
        "random_seed",
        "config",
        "input",
        "exchanges",
        "expected",
    ] {
        let mut broken = v.clone();
        broken.as_object_mut().unwrap().remove(k);
        bad(&broken);
    }
    for path in [
        "",
        "/expected",
        "/input",
        "/exchanges/0",
        "/exchanges/0/request",
        "/exchanges/1/response",
        "/credentials/verify",
    ] {
        let mut broken = v.clone();
        broken.pointer_mut(path).unwrap()["extra"] = true.into();
        bad(&broken);
    }
    v["exchanges"][0]["error"] = "connect".into();
    bad(&v);
    v["exchanges"][0]
        .as_object_mut()
        .unwrap()
        .remove("response");
    v["exchanges"][0]["error"] = "bad".into();
    bad(&v);
    v["exchanges"][0].as_object_mut().unwrap().remove("error");
    bad(&v);
    for (op, s, path, value) in [
        ("query_payment", "rejected", "/expected/responses", json!(0)),
        ("query_payment", "timeout", "/expected/requests", json!(0)),
        (
            "query_payment",
            "signature_error",
            "/expected",
            fixture("query_payment", "success")["expected"].clone(),
        ),
        (
            "verify_callback",
            "signature_error",
            "/expected/code",
            json!("wrong"),
        ),
        (
            "verify_callback",
            "signature_error",
            "/expected/category",
            json!("not_sent"),
        ),
        (
            "query_payment",
            "amount_mismatch",
            "/expected/code",
            json!("wrong"),
        ),
        (
            "verify_callback",
            "amount_mismatch",
            "/expected/category",
            json!("unknown"),
        ),
        (
            "route_callback",
            "malformed",
            "/expected",
            fixture("route_callback", "success")["expected"].clone(),
        ),
        ("verify_callback", "success", "/expected/requests", json!(1)),
        (
            "verify_callback",
            "success",
            "/exchanges",
            json!([exchange(0)]),
        ),
    ] {
        let mut v = fixture(op, s);
        *v.pointer_mut(path).unwrap() = value;
        if s == "timeout" {
            v["expected"]["responses"] = 0.into();
        }
        bad(&v);
    }
    let mut v = fixture("query_payment", "timeout");
    v["name"] = "query_payment/custom".into();
    v["expected"]["category"] = "not_sent".into();
    bad(&v);
    v["expected"]["requests"] = 0.into();
    v["expected"]["responses"] = 0.into();
    sample::Sample::parse(&canonical(&v), &m).unwrap();
    let mut v = fixture("route_callback", "malformed");
    v["expected"] = expected(
        "completed",
        None,
        0,
        0,
        Some(json!({"subjects":[],"ack":{"status":200,"body":"ok"}})),
    );
    sample::Sample::parse(&canonical(&v), &m).unwrap();
    let mut fs = samples();
    fs.insert("dup".into(), fs["query_payment/timeout.json"].clone());
    assert_eq!(
        Replay::new(&admitted(config_manifest()).unwrap(), crypto_probe(), &fs)
            .err()
            .unwrap()
            .to_string(),
        "duplicate sample name"
    );
}
#[test]
fn host_faults_abort_and_guest_outcomes_project() {
    for requests in [0, 1] {
        for code in [
            "sandbox_timeout",
            "host_busy",
            "cancelled",
            "host_service",
            "credential_unavailable",
            "transport_unavailable",
            "transport_error",
        ] {
            let r = project(Execution {
                result: if requests == 0 {
                    Outcome::NotSent {
                        code,
                        diagnostic: None,
                    }
                } else {
                    Outcome::Unknown {
                        code,
                        diagnostic: None,
                    }
                },
                requests,
                responses: 0,
                steps: 8,
            });
            if code == "transport_error" {
                assert_eq!(
                    r.unwrap()["category"],
                    if requests == 0 { "not_sent" } else { "unknown" }
                );
            } else {
                assert!(r.is_err(), "{code}");
            }
        }
    }
    let mut v = fixture("query_payment", "success");
    for (kind, category, code, requests) in [
        ("connect", "not_sent", "transport_connect", 0),
        ("transport", "unknown", "transport_error", 1),
        ("no_response", "unknown", "transport_response", 1),
    ] {
        let mut x = exchange(0);
        x.as_object_mut().unwrap().remove("response");
        x["error"] = kind.into();
        v["name"] = format!("query_payment/{kind}").into();
        v["exchanges"] = json!([x]);
        v["signatures"].as_array_mut().unwrap().truncate(3);
        v["expected"] = expected(category, Some(code), requests, 0, None);
        let mut fs = samples();
        fs.insert(format!("query_payment/{kind}"), canonical(&v));
        let mut replay = replay(&fs);
        replay.cases.retain(|p, _| !p.ends_with("json"));
        assert!(replay.run().unwrap().passed);
    }
}

#[test]
fn an_unrecorded_transport_deadline_cannot_produce_a_report() {
    let mut replay = replay(&samples());
    replay
        .cases
        .retain(|p, _| p == "query_payment/success.json");
    replay.host.options.request_timeout = std::time::Duration::ZERO;
    let err = replay.run().err().unwrap();
    assert_eq!(err.root_cause().to_string(), "replay transport deadline");
}
#[test]
fn slot_schema_placement_and_use() {
    let m = config_manifest();
    let base = fixture("verify_callback", "success");
    let bad = |v: &Value| {
        assert!(
            sample::Sample::parse(&canonical(v), &m).is_err(),
            "invalid slot fixture accepted"
        )
    };
    for part in [
        json!({"slot":0}),
        json!({"slot":7}),
        json!({"secret":"sign"}),
        json!({"data":"YQ"}),
        json!({"data":b64("{{slot:0}}")}),
        json!({"data":"","secret":"shared"}),
        json!({"name":"shared"}),
        json!({}),
    ] {
        let mut v = base.clone();
        v["slots"][0]["parts"] = json!([part]);
        bad(&v);
    }
    for marker in [
        "{{slot:",
        "{{slot:0",
        "{{slot:0:}}",
        "{{slot:00}}",
        "{{slot:+0}}",
        "{{slot:-1}}",
        "{{slot:1}}",
        "{{slot:0:hex}}",
        "none",
    ] {
        let mut v = base.clone();
        v["input"]["raw"]["headers"]["X-Signature"] = json!([marker]);
        bad(&v);
    }
    for (ptr, val) in [
        ("/source", json!("{{slot:0}}")),
        (
            "/input/order/facts",
            json!([{"name":"x","value":"{{slot:0}}"}]),
        ),
        ("/input/order", json!({"wire_id":"x"})),
        ("/input/raw/headers", json!({"{{slot:0}}":["{{slot:0}}"]})),
        ("/slots/0/algorithm", json!("sha3")),
        ("/slots/0/encoding", json!("bad")),
        ("/slots/0/op", json!("sign")),
    ] {
        let mut v = base.clone();
        *v.pointer_mut(ptr).unwrap() = val;
        bad(&v);
    }
    let mut v = fixture("query_payment", "success");
    v["slots"] = json!([hmac()]);
    v["exchanges"][0]["response"]["body"] = b64("{{slot:0}}").into();
    for (ptr, val) in [
        ("/exchanges/0/request/body", b64("{{slot:0}}")),
        ("/exchanges/1/request/url", "/{{slot:0}}".into()),
    ] {
        let mut v = v.clone();
        *v.pointer_mut(ptr).unwrap() = val.into();
        bad(&v);
    }
    let mut v = fixture("verify_callback", "sealed");
    for (i, k, val) in [
        (0, "key", json!({"data":b64([0;16])})),
        (0, "nonce", json!(b64([0; 11]))),
        (0, "aad", json!("!!!!")),
        (1, "credential", json!("sign")),
        (1, "key_id", json!("b")),
        (1, "parts", json!([{"slot":1}])),
    ] {
        let mut v = v.clone();
        v["slots"][i][k] = val;
        bad(&v);
    }
    v["slots"][1].as_object_mut().unwrap().remove("key_id");
    bad(&v);
    let mut v = fixture("query_payment", "success");
    v["slots"] = json!([{"op":"digest","algorithm":"sha256","parts":[{"data":b64("data")}],"encoding":"raw"},
                       {"op":"digest","algorithm":"sha1","parts":[{"slot":0}],"encoding":"hex-upper"}]);
    v["exchanges"][1]["response"]["headers"] = json!({"X":["{{slot:1}}"]});
    v["exchanges"][1]["response"]["body"] = b64("{{slot:1:json}}/{{slot:1:query}}").into();
    let f = sample::Sample::parse(&canonical(&v), &m).unwrap();
    let (_, xs) = f
        .materialize(&[
            zeroize::Zeroizing::new(vec![]),
            zeroize::Zeroizing::new(b"quote\" /".to_vec()),
        ])
        .unwrap();
    let r = types::Response::read(xs[1].response.as_ref().unwrap()).unwrap();
    assert_eq!(r.body, b"quote\\\" //quote%22%20%2F");
    assert_eq!(r.headers[0].1, ["quote\" /"]);
    v["exchanges"][1]["response"]["headers"] = json!({});
    v["exchanges"][1]["response"]["body"] = b64("{{slot:0}}").into();
    bad(&v);
}

#[test]
fn slot_algorithms_encodings_and_keys() {
    use rsa::pkcs8::DecodePublicKey;
    use sha2::Digest;
    let mut m = config_manifest();
    m.credentials
        .insert("standalone".into(), "rsa-public".into());
    let specs = serde_json::from_value(
        json!({"other":{"format":"hex","bytes":17},"verify":{"ids":["a","b"]}}),
    )
    .unwrap();
    let mut run = keys::RunKeys::default();
    let keys = run.case(&m, &specs).unwrap();
    assert_eq!(keys.secrets["other"].len(), 34);
    assert!(keys.secrets["other"].iter().all(u8::is_ascii_hexdigit));
    assert!(keys.secrets["shared"].iter().all(u8::is_ascii_alphanumeric));
    assert_eq!(keys.secrets["shared"].len(), 32);
    let same = run.case(&m, &specs).unwrap();
    assert!(same.secrets == keys.secrets);
    let specs = serde_json::from_value(json!({"other":{"format":"base64","bytes":17}})).unwrap();
    let other = run.case(&m, &specs).unwrap();
    assert_eq!(
        BASE64_STANDARD
            .decode(&other.secrets["other"])
            .unwrap()
            .len(),
        17
    );
    let fresh = keys::RunKeys::default().case(&m, &specs).unwrap();
    assert!(fresh.secrets["shared"] != keys.secrets["shared"]);
    assert!(fresh.private["sign"].to_public_key() != keys.private["sign"].to_public_key());
    assert!(fresh.public["standalone"] != keys.public["standalone"]);
    for alg in ["md5", "sha1", "sha256", "sha384", "sha512"] {
        for op in ["digest", "hmac"] {
            let mut v = json!({"op":op,"algorithm":alg,"parts":[{"data":b64("a")},{"data":b64("bc")}],"encoding":"raw"});
            let key = if op == "hmac" {
                v["key"] = json!({"secret":"shared"});
                Some(keys.secrets["shared"].as_slice())
            } else {
                None
            };
            let want = super::super::crypto::hash(alg, b"abc", key).unwrap();
            let slot: slots::Slot = serde_json::from_value(v).unwrap();
            assert!(*slot.compute(&keys, &[]).unwrap() == *want);
        }
    }
    let hash = sha2::Sha256::digest(b"abc").to_vec();
    for (enc, want) in [
        ("raw", hash.clone()),
        ("hex-upper", hex(&hash).to_ascii_uppercase().into_bytes()),
        ("base64", b64(&hash).into_bytes()),
        (
            "base64url",
            BASE64_URL_SAFE_NO_PAD.encode(&hash).into_bytes(),
        ),
    ] {
        let slot:slots::Slot=serde_json::from_value(json!({"op":"digest","algorithm":"sha256","parts":[{"data":b64("abc")}],"encoding":enc})).unwrap();
        assert_eq!(*slot.compute(&keys, &[]).unwrap(), want);
    }
    for (alg, name, id) in [
        ("rsa-pkcs1-sha1", "standalone", None),
        ("rsa-pkcs1-sha256", "verify", Some("a")),
        ("rsa-pkcs1-sha512", "verify", Some("b")),
    ] {
        let mut v = json!({"op":"rsa-sign","algorithm":alg,"credential":name,"parts":[{"data":b64("abc")}],"encoding":"raw"});
        if let Some(id) = id {
            v["key_id"] = id.into();
        }
        let slot: slots::Slot = serde_json::from_value(v).unwrap();
        let sig = slot.compute(&keys, &[]).unwrap();
        let pem = if let Some(id) = id {
            let v: Value = serde_json::from_str(&keys.public[name]).unwrap();
            v[id].as_str().unwrap().to_owned()
        } else {
            keys.public[name].clone()
        };
        let pk = rsa::PublicKey::from_public_key_pem(&pem).unwrap();
        match alg {
            "rsa-pkcs1-sha1" => pk.pkcs1v15_verify::<sha1::Sha1>(b"abc", &sig).unwrap(),
            "rsa-pkcs1-sha256" => pk.pkcs1v15_verify::<sha2::Sha256>(b"abc", &sig).unwrap(),
            _ => pk.pkcs1v15_verify::<sha2::Sha512>(b"abc", &sig).unwrap(),
        }
    }
}

#[test]
fn projection_properties_and_strict_record_members() {
    use super::super::{
        callbacks,
        ops::{callback, create_payment, create_refund, query_refund},
    };
    use codec::{PaymentOutput, RefundOutput, Route, Verify};
    use types::*;
    fn record<T: Codec>(v: &Value, optional: &[&str], schema: bool) {
        let item = T::read(v).unwrap();
        assert_eq!(item.write(), *v);
        if !schema {
            return;
        }
        let mut extra = v.clone();
        extra["unknown_member"] = true.into();
        assert!(T::read(&extra).is_err());
        for (k, val) in v.as_object().unwrap() {
            let mut missing = v.clone();
            missing.as_object_mut().unwrap().remove(k);
            assert_eq!(
                T::read(&missing).is_ok(),
                optional.contains(&k.as_str()),
                "{k}"
            );
            let s = serde_json::to_string(v).unwrap();
            let doubled = format!("{{{}:{},{}", json!(k), val, &s[1..]);
            assert!(
                plugin_package::json::object(doubled.as_bytes()).is_err(),
                "{k}"
            );
        }
    }
    let mut stream = crate::replay::SeedStream::new([17; 32]);
    for i in 0..96 {
        let mut buf = vec![0; 7 + i];
        stream.fill(&mut buf);
        let n = u32::from_be_bytes(buf[..4].try_into().unwrap()) % 1_000_000_000;
        let t = crate::time::format((i as i64 - 48, n)).unwrap();
        let text = format!("order-{i}-{}", buf[4]);
        let money = json!({"amount":(1+n).to_string(),"currency":"USD"});
        let attr = json!({"name":"key","value":text});
        let attrs = if i % 3 == 0 { json!([attr]) } else { json!([]) };
        let mov = json!({"id":"move","kind":"charge","money":money,"final":i%2==0,"occurred_at":t});
        let instruction =
            json!({"kind":"form_post","value":"https://api.example.com/pay","fields":attrs});
        let order = json!({"order_id":text,"money":money,"created_at":t,"pay_before":t,"upstream_id":text,"references":attrs,"facts":attrs,"state":b64(&buf)});
        let payment = json!({"order_id":text,"upstream_id":"up","references":attrs,"money":money,"status":"paid","binding":"reference","movements":[mov],"instruction":instruction,"paid_at":t,"expires_at":t,"facts":attrs});
        let refund = json!({"order_id":text,"refund_id":"refund","upstream_refund_id":"up","total":money,"money":money,"status":"succeeded","binding":"refund-id","succeeded_at":t,"facts":attrs});
        let bind = json!({"refund_id":"ref","upstream_refund_id":"up","total":money,"money":money});
        let raw = json!({"method":"POST","path_suffix":"s","raw_query":b64(&buf),"headers":{"X-Test":[text,"two"]},"body":b64(&buf),"source_ip":"127.0.0.1"});
        let subj = json!({"kind":"refund","wire_id":"w","wire_refund_id":"ref","reference":"abc"});
        let event = json!({"event_id":"id","occurred_at":t,"body":if i%2==0 {json!({"payment":payment})}else{json!({"refund":refund})}});
        let ack = json!({"status":204,"body":text,"content_type":"text/plain"});
        let subject = json!({"kind":"refund","order_id":text,"refund_id":"ref","reference":"reference","wire_id":"w","wire_refund_id":"ref"});
        macro_rules! rec {($ty:ty,$v:expr $(,$field:literal)*)=>{record::<$ty>(&$v,&[$($field),*],i==0 || i==1)};}
        rec!(Money, money);
        rec!(Attribute, attr);
        rec!(Movement, mov, "id", "occurred_at");
        rec!(Instruction, instruction);
        rec!(Order, order, "pay_before", "upstream_id", "state");
        rec!(
            Payment,
            payment,
            "upstream_id",
            "instruction",
            "paid_at",
            "expires_at"
        );
        rec!(Refund, refund, "upstream_refund_id", "succeeded_at");
        rec!(
            create_payment::Input,
            json!({"order":order,"method":"card","intent":"sale","attributes":attrs,"callback_url":"url"}),
            "callback_url"
        );
        rec!(
            create_refund::Input,
            json!({"order":order,"total":money,"money":money,"refund_id":text,"attributes":attrs,"reason":"reason","callback_url":"url"}),
            "reason",
            "callback_url"
        );
        rec!(
            query_refund::Input,
            json!({"order":order,"refund_id":text,"upstream_refund_id":text,"total":money,"money":money}),
            "upstream_refund_id"
        );
        rec!(callback::Inbound, raw, "source_ip");
        rec!(
            callback::Subject,
            subj,
            "wire_id",
            "wire_refund_id",
            "reference"
        );
        rec!(callback::RefundBinding, bind, "upstream_refund_id");
        rec!(
            callback::Input,
            json!({"order":order,"subject":subj,"refund":bind,"raw":raw}),
            "order",
            "refund"
        );
        rec!(callback::Event, event, "occurred_at");
        rec!(
            callbacks::Subject,
            subject,
            "order_id",
            "refund_id",
            "reference",
            "wire_id",
            "wire_refund_id"
        );
        rec!(plugin_package::Ack, ack, "content_type");
        rec!(
            crate::types::HttpRequest,
            json!({"url":"https://api.example.com/x","method":"POST","body":b64(&buf),"headers":raw["headers"]})
        );
        rec!(
            Response,
            json!({"status":200,"body":b64(&buf),"headers":raw["headers"]})
        );
        rec!(
            PaymentOutput,
            json!({"payment":payment,"code":text,"state":b64(&buf)}),
            "code",
            "state"
        );
        rec!(
            RefundOutput,
            json!({"refund":refund,"code":text,"state":b64(&buf)}),
            "code",
            "state"
        );
        rec!(Route, json!({"subjects":[subject],"ack":ack}), "ack");
        rec!(Verify, json!({"events":[event],"ack":ack}));
        assert_eq!(UtcTime::read(&json!(t)).unwrap().write(), t);
    }
    assert!(
        callback::EventBody::read(&json!({"payment":payment("paid","up"),"unknown":{}})).is_err()
    );
    for bad in [
        json!({}),
        json!({"other":{}}),
        json!({"payment":{},"refund":{}}),
    ] {
        assert!(callback::EventBody::read(&bad).is_err());
    }
    for (op, field) in [
        ("query_payment", "wire_id"),
        ("create_refund", "wire_refund_id"),
        ("verify_callback", "wire_id"),
    ] {
        let mut v = match op {
            "create_refund" => {
                json!({"order":raw_order(),"refund_id":"r","total":raw_order()["money"],"money":raw_order()["money"],"attributes":[]})
            }
            "verify_callback" => fixture(op, "success")["input"].clone(),
            _ => raw_order(),
        };
        if op == "verify_callback" {
            v["order"][field] = "forged".into();
        } else {
            v[field] = "forged".into();
        }
        assert!(codec::input(op, &v).is_err());
    }
}

#[test]
fn invalid_container_forms_and_slot_limits() {
    let m = config_manifest();
    let f = fixture("verify_callback", "success");
    let bad = |v: &Value| assert!(sample::Sample::parse(&canonical(v), &m).is_err());
    for (field, value) in [
        ("slots", json!([[]])),
        ("credentials", json!({"shared":["alnum",32]})),
        (
            "exchanges",
            json!([[exchange(0)["request"], exchange(0)["response"]]]),
        ),
    ] {
        let mut v = f.clone();
        v[field] = value;
        bad(&v);
    }
    for k in [
        "time",
        "random_seed",
        "name",
        "operation",
        "config",
        "input",
        "expected",
        "source",
    ] {
        let mut v = f.clone();
        v[k] = Value::Null;
        bad(&v);
    }
    let mut v = f.clone();
    v["slots"][0]["extra"] = false.into();
    bad(&v);
    for name in ["op", "algorithm", "key", "parts", "encoding"] {
        let mut v = f.clone();
        v["slots"][0].as_object_mut().unwrap().remove(name);
        bad(&v);
    }
    for path in ["{{slot:0}}", "a/{{slot:1}}.json"] {
        let one = BTreeMap::from([(path.into(), canonical(&f))]);
        assert_eq!(
            Replay::new(&admitted(config_manifest()).unwrap(), crypto_probe(), &one)
                .err()
                .unwrap()
                .to_string(),
            "slot marker in sample path"
        );
    }
    let mut v = f.clone();
    v["input"]["raw"] = false.into();
    bad(&v);
    let mut v = f.clone();
    v["input"]["raw"]["body"] = Value::Null;
    bad(&v);
    let dup = String::from_utf8(canonical(&f))
        .unwrap()
        .replace("\"key\":{", "\"key\":{},\"key\":{");
    assert!(sample::Sample::parse(dup.as_bytes(), &m).is_err());
    let mut v = f;
    v["slots"] = json!([{"op":"digest","algorithm":"md5","parts":[{"data":""}],"encoding":"hex"}]);
    for mode in ["{{slot:1}}", "{{slot:01}}"] {
        v["input"]["raw"]["body"] = b64(mode).into();
        bad(&v);
    }
}

#[test]
fn whole_run_aborts_on_sandbox_and_service_failures() {
    use std::time::{Duration, Instant};
    let mut replay = replay(&samples());
    // Route prepares without any credential service or guest call before admission.
    replay
        .cases
        .retain(|p, _| p == "route_callback/success.json");
    replay.configure_state = Some(|s| s.clock = || Instant::now() + Duration::from_secs(3600));
    assert!(format!("{:#}", replay.run().err().unwrap()).contains("sandbox_timeout"));
    replay.configure_state = Some(|s| s.cancel.cancel());
    assert!(format!("{:#}", replay.run().err().unwrap()).contains("cancelled"));
    struct FailingClock;
    impl crate::environment::Environment for FailingClock {
        fn config(&self, _: &crate::environment::Cancellation) -> Config {
            BTreeMap::from([("mode".into(), "clock".into())])
        }
        fn now(
            &self,
            _: Instant,
            _: &crate::environment::Cancellation,
        ) -> Result<crate::time::Timestamp> {
            bail!("offline clock failed")
        }
    }
    replay.configure_state = Some(|s| s.env = Arc::new(FailingClock));
    assert!(format!("{:#}", replay.run().err().unwrap()).contains("host_service"));
    replay.configure_state = None;
    assert!(replay.run().unwrap().passed);
}

#[test]
fn unavailable_services_abort_but_guest_rejections_remain_in_actual() {
    use crate::environment::{Cancellation, Dispatch, Environment, Transport};
    struct ServiceFault(Arc<Recorder>, &'static str);
    impl Environment for ServiceFault {
        fn config(&self, c: &Cancellation) -> Config {
            self.0.config(c)
        }
        fn secret(&self, n: &str, c: &Cancellation) -> Result<zeroize::Zeroizing<Vec<u8>>> {
            ensure!(
                self.1 != "credential_unavailable",
                "injected credential service failure"
            );
            self.0.secret(n, c)
        }
        fn private_key(&self, n: &str, c: &Cancellation) -> Option<Arc<rsa::PrivateKey>> {
            self.0.private_key(n, c)
        }
        fn transport(&self) -> Option<&dyn Transport> {
            if self.1 == "transport_unavailable" {
                None
            } else {
                self.0.transport()
            }
        }
        fn authorize_dispatch(&self, _: usize, _: &crate::types::HttpRequest) -> Dispatch {
            Dispatch::Denied("host_busy")
        }
    }
    fn inject(s: &mut State, code: &'static str) {
        s.env = Arc::new(ServiceFault(s.replay.as_ref().unwrap().clone(), code));
    }
    let codes = ["credential_unavailable", "transport_unavailable"];
    let mut fs = samples();
    for code in codes {
        let mut f = fixture("query_payment", "rejected");
        f["name"] = format!("query_payment/{code}").into();
        f["config"]["mode"] = "replay-guest-code".into();
        f["exchanges"][1]["response"]["body"] = b64(code).into();
        f["expected"]["code"] = code.into();
        fs.insert(code.into(), canonical(&f));
    }
    let mut rotated = fixture("verify_callback", "rsa");
    rotated["name"] = "verify_callback/missing_id".into();
    rotated["credentials"]["verify"]["ids"] = json!(["retired"]);
    rotated["slots"][0]["key_id"] = "retired".into();
    rotated["expected"] = fixture("verify_callback", "signature_error")["expected"].clone();
    fs.insert("missing_id".into(), canonical(&rotated));
    let mut replay = replay(&fs);
    replay
        .cases
        .retain(|p, _| codes.contains(&p.as_str()) || p == "missing_id");
    assert!(replay.run().unwrap().passed);
    for (code, configure) in [
        ("host_busy", (|s| inject(s, "host_busy")) as fn(&mut State)),
        ("credential_unavailable", |s| {
            inject(s, "credential_unavailable")
        }),
        ("transport_unavailable", |s| {
            inject(s, "transport_unavailable")
        }),
    ] {
        replay.configure_state = Some(configure);
        let err = replay.run().err().unwrap();
        assert_eq!(
            err.root_cause().to_string(),
            format!("replay host failure: {code}")
        );
    }
}

#[test]
fn records_the_configured_base_and_only_validated_requests() {
    let mut manifest = json!(config_manifest());
    manifest["config"]["base"] = json!({"type":"base_url","required":true});
    manifest["endpoints"]["api"] = json!({"config":"base","hosts":["api.example.com"]});
    let m = Manifest::parse(&canonical(&manifest)).unwrap();
    let base = "https://api.example.com/merchant";
    let mut fs = samples();
    for bytes in fs.values_mut() {
        let mut f = plugin_package::json::object(bytes).unwrap();
        f["config"]["base"] = base.into();
        for x in f["exchanges"].as_array_mut().unwrap() {
            let url = x["request"]["url"]
                .as_str()
                .unwrap()
                .replace("https://api.example.com", base);
            x["request"]["url"] = url.into();
        }
        *bytes = canonical(&f);
    }
    let mut stale = plugin_package::json::object(&fs["query_payment/success.json"]).unwrap();
    stale["name"] = "query_payment/stale".into();
    stale["config"]["base"] = "https://api.example.com/moved".into();
    fs.insert("stale".into(), canonical(&stale));
    let mut invalid = connection_failure();
    invalid["config"] = json!({"mode":"replay-invalid","base":base});
    invalid["name"] = "query_payment/invalid_with_recording".into();
    invalid["expected"] = expected("not_sent", Some("request_url"), 0, 0, None);
    fs.insert("unused".into(), canonical(&invalid));
    invalid["name"] = "query_payment/invalid_without_recording".into();
    invalid["exchanges"] = json!([]);
    invalid["unplaced_signatures"] = json!([1, 2, 3]);
    fs.insert("empty".into(), canonical(&invalid));
    let mut replay = Replay::new(&admitted(m).unwrap(), crypto_probe(), &fs).unwrap();
    replay
        .cases
        .retain(|p, _| !p.contains('/') || p == "query_payment/success.json");
    let report = replay.run().unwrap();
    assert!(!report.passed);
    for c in plugin_package::json::object(&report.bytes).unwrap()["cases"]
        .as_array()
        .unwrap()
    {
        let path = c["path"].as_str().unwrap();
        assert_eq!(
            c["passed"],
            matches!(path, "empty" | "query_payment/success.json"),
            "{path}"
        );
        if matches!(path, "empty" | "unused") {
            assert_eq!(c["actual"], invalid["expected"]);
        }
    }
}

#[test]
fn slot_admission_bounds_and_binary_text() {
    let m = config_manifest();
    let bad = |v: &Value, why: &str| {
        assert!(
            format!(
                "{:#}",
                sample::Sample::parse(&canonical(v), &m).err().unwrap()
            )
            .contains(why),
            "{why}"
        )
    };
    let mut v = fixture("verify_callback", "success");
    v["slots"][0]["encoding"] = "raw".into();
    bad(&v, "binary generated slot in text");
    v["input"]["raw"]["headers"]["X-Signature"] = json!(["{{slot:0:query}}"]);
    sample::Sample::parse(&canonical(&v), &m).unwrap();
    v["input"]["raw"]["body"] = b64("{{slot:0:json}}").into();
    bad(&v, "binary generated slot in text");
    v["slots"][0]["key"] = json!({"data":b64("fixed")});
    bad(&v, "utf-8");
    v["input"]["raw"]["body"] = b64("{{slot:0}}").into();
    sample::Sample::parse(&canonical(&v), &m).unwrap();
    v["credentials"]["other"] = json!({"format":"alnum","bytes":16384});
    let parts = vec![json!({"secret":"other"}); 65];
    v["slots"][0] = json!({"op":"aead-seal","algorithm":"aes-256-gcm","nonce":b64([0;12]),"aad":"","encoding":"raw","key":{"secret":"shared"},"parts":parts});
    bad(&v, "slot input limit");
    v["slots"][0]["parts"].as_array_mut().unwrap().truncate(32);
    v["slots"][0]["encoding"] = "hex".into();
    bad(&v, "slot output limit");
    v["slots"][0]["encoding"] = "raw".into();
    v["slots"][0]["parts"].as_array_mut().unwrap().truncate(20);
    v["input"]["raw"]["body"] = b64("{{slot:0}}{{slot:0}}{{slot:0}}{{slot:0}}").into();
    bad(&v, "slot expansion limit");
}

fn connection_failure() -> Value {
    let mut f = fixture("query_payment", "success");
    f["exchanges"].as_array_mut().unwrap().truncate(1);
    f["signatures"].as_array_mut().unwrap().truncate(3);
    let x = &mut f["exchanges"][0];
    x.as_object_mut().unwrap().remove("response");
    x["error"] = "connect".into();
    f["expected"] = expected("not_sent", Some("transport_connect"), 0, 0, None);
    f
}
#[test]
fn additional_replay_boundaries() {
    let mut fs = samples();
    for (name, field, value) in [
        (
            "base",
            "url",
            "https://other.example.com/lookup/0".to_string(),
        ),
        ("method", "method", "PUT".into()),
        ("bytes", "body", b64("different")),
    ] {
        let mut v = connection_failure();
        v["exchanges"][0]["request"][field] = value.into();
        if field == "body" {
            v["unplaced_signatures"] = json!([2]);
        }
        v["name"] = format!("query_payment/{name}").into();
        fs.insert(name.into(), canonical(&v));
    }
    let mut replay = replay(&fs);
    replay.cases.retain(|p, _| !p.contains('/'));
    let r = replay.run().unwrap();
    assert!(!r.passed);
    for c in plugin_package::json::object(&r.bytes).unwrap()["cases"]
        .as_array()
        .unwrap()
    {
        assert_eq!(c["passed"], false, "{}", c["path"]);
    }
    let mut v = fixture("verify_callback", "success");
    v["config"]["mode"] = "callback-replay-slot-leak".into();
    v["slots"][0] = json!({"op":"digest","algorithm":"sha256","parts":[{"data":b64("fixture")}],"encoding":"hex"});
    let f = sample::Sample::parse(&canonical(&v), replay.loaded.manifest()).unwrap();
    assert!(
        f.materialize(&[zeroize::Zeroizing::new(b"{{slot:9}}".to_vec())])
            .is_err()
    );
    let (input, exchanges) = f
        .materialize(&[zeroize::Zeroizing::new(b"hello".to_vec())])
        .unwrap();
    assert!(matches!(input, Input::Verify(_)));
    let keys = keys::RunKeys::default()
        .case(replay.loaded.manifest(), &f.credentials)
        .unwrap();
    let mut scanner = Scanner::default();
    let secret = BASE64_STANDARD.encode(&keys.secrets["other"]);
    use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
    let private = keys.private["sign"].to_pkcs8_pem(LineEnding::LF).unwrap();
    let public_key = keys.signers.values().next().unwrap().to_public_key();
    let public = public_key.to_public_key_pem(LineEnding::LF).unwrap();
    let public_der = public_key.to_public_key_der().unwrap();
    let private_der = keys.private["sign"].to_pkcs8_der().unwrap();
    let key_set = keys.public["verify"].clone();
    let rec = Arc::new(Recorder::new(&f, exchanges, keys));
    rec.scan(&mut scanner).unwrap();
    for bytes in [
        private.as_bytes(),
        private_der.as_bytes(),
        public.as_bytes(),
        public_der.as_bytes(),
        key_set.as_bytes(),
    ] {
        assert!(scanner.bytes(b64(bytes).as_bytes()));
    }
    assert!(scanner.value(&json!({"state":secret})));
    // A slot of public data is the same in every run and may be repeated.
    replay.cases = BTreeMap::from([("leak".into(), (String::new(), f))]);
    replay.run().unwrap();
    v["slots"][0]["parts"]
        .as_array_mut()
        .unwrap()
        .push(json!({"secret":"other"}));
    let f = sample::Sample::parse(&canonical(&v), replay.loaded.manifest()).unwrap();
    replay.cases = BTreeMap::from([("leak".into(), (String::new(), f))]);
    assert!(format!("{:#}", replay.run().err().unwrap()).contains("regenerated value"));
    let check = |v: &Value| sample::Sample::parse(&canonical(v), replay.loaded.manifest()).is_err();
    let mut v = fixture("query_payment", "success");
    v["name"] = "query_payment/custom".into();
    v["expected"].as_object_mut().unwrap().remove("result");
    assert!(check(&v));
    v["expected"] = expected("unknown", None, 1, 0, None);
    v["name"] = "query_payment/success".into();
    assert!(check(&v));
    let mut v = fixture("verify_callback", "success");
    v["expected"]["result"]["events"][0]["body"]["refund"] = json!({});
    assert!(check(&v));
}

#[test]
fn validated_extra_fields_survive_projection() {
    use super::super::results::PaymentResult;
    let payment = types::Payment::read(&payment("paid", "up")).unwrap();
    let refund=types::Refund::read(&json!({"order_id":"o","refund_id":"r","total":raw_order()["money"],"money":raw_order()["money"],"status":"succeeded","binding":"refund-id","facts":[]})).unwrap();
    for c in [
        Completed::Payment(PaymentResult {
            payment: Box::new(payment),
            code: Some("accepted".into()),
            state: Some(vec![0, 255]),
        }),
        Completed::Refund {
            refund: Box::new(refund),
            extra: types::Extra {
                code: Some("accepted".into()),
                state: Some(vec![0, 255]),
            },
        },
    ] {
        let actual = project(Execution {
            result: Outcome::Completed(c),
            requests: 1,
            responses: 1,
            steps: 2,
        })
        .unwrap();
        assert_eq!(actual["result"]["code"], "accepted");
        assert_eq!(actual["result"]["state"], "AP8=");
        assert!(actual.get("code").is_none());
    }
}

fn run_case(mut f: Value) -> Result<Report> {
    let mut replay = replay(&samples());
    f["name"] = format!("{}/recorded", f["operation"].as_str().unwrap()).into();
    let bytes = canonical(&f);
    let f = sample::Sample::parse(&bytes, replay.loaded.manifest())?;
    replay.cases = BTreeMap::from([("recorded".into(), (digest(&bytes), f))]);
    replay.run()
}

#[test]
fn transformed_response_replay_refuses_a_recorded_transfer_coding() {
    let mut f = fixture("query_payment", "success");
    f["exchanges"][1]["response"]["headers"] = json!({"Transfer-Encoding": ["gzip, chunked"]});
    let want = expected("unknown", Some("response_encoding"), 2, 1, None);
    f["expected"] = want.clone();
    let report = run_case(f).unwrap();
    assert_eq!(
        plugin_package::json::object(&report.bytes).unwrap()["cases"][0]["actual"],
        want
    );
    assert!(report.passed);
}

#[test]
fn signatures_bind_the_message_key_algorithm_and_encoding() {
    let mut passing = Vec::new();
    for mode in [
        "other-message",
        "other-key",
        "other-algorithm",
        "other-encoding",
        "derived-key",
        "extra-node",
    ] {
        let mut f = fixture("query_payment", "success");
        f["config"]["mode"] = format!("replay-{mode}").into();
        let want = f["expected"].clone();
        let report = run_case(f).unwrap();
        assert_eq!(
            plugin_package::json::object(&report.bytes).unwrap()["cases"][0]["actual"],
            want,
            "{mode}"
        );
        if report.passed {
            passing.push(mode);
        }
    }
    assert!(passing.is_empty(), "{passing:?}");
}

#[test]
fn signature_descriptors_follow_compute_order() {
    let mut f = fixture("query_payment", "success");
    f["config"]["mode"] = "replay-other-order".into();
    let want = f["expected"].clone();
    let report = run_case(f).unwrap();
    assert_eq!(
        plugin_package::json::object(&report.bytes).unwrap()["cases"][0]["actual"],
        want
    );
    assert!(!report.passed);
}

#[test]
fn recorded_signatures_are_required_complete_and_closed() {
    let m = config_manifest();
    let control = fixture("query_payment", "success");
    let parse = |f: &Value| sample::Sample::parse(&canonical(f), &m);
    assert!(parse(&control).is_ok());
    assert!(sample::Sample::parse(&serde_json::to_vec_pretty(&control).unwrap(), &m).is_err());
    let mut missing = control.clone();
    missing.as_object_mut().unwrap().remove("signatures");
    assert!(parse(&missing).is_err());
    let mut missing = control.clone();
    missing["signatures"].as_array_mut().unwrap().pop();
    assert!(parse(&missing).is_err());
    let mut callback = fixture("verify_callback", "success");
    callback["signatures"] = json!([]);
    assert!(parse(&callback).is_err());
    callback["signatures"] = json!([recorded_hmac(), recorded_hmac()]);
    assert!(parse(&callback).is_err());
    let mut extra = control.clone();
    let mut entry = extra["signatures"][0].clone();
    entry["algorithm"] = "sha512".into();
    extra["signatures"].as_array_mut().unwrap().push(entry);
    assert!(parse(&extra).is_err());
    for (field, bad) in [
        ("extra", json!(false)),
        ("op", json!("invalid")),
        ("algorithm", json!("unknown")),
        ("key", Value::Null),
        ("encoding", json!("invalid")),
        ("key", json!({"secret":"missing"})),
        ("parts", json!([{"value":1}])),
        ("parts", json!([{"sha256":"FF"}])),
        ("parts", json!([{"sha256":"a".repeat(64),"extra":1}])),
    ] {
        let mut f = control.clone();
        f["signatures"][0][field] = bad;
        assert!(parse(&f).is_err(), "{field}");
    }
}

#[test]
fn headers_compare_signature_bytes_literally() {
    let mut f = fixture("query_payment", "success");
    f["config"]["mode"] = "replay-percent-header".into();
    assert!(!run_case(f.clone()).unwrap().passed);
    for x in f["exchanges"].as_array_mut().unwrap() {
        x["request"]["headers"]["X-Signature"] = json!([format!("{MARK}_1_PCT_ALL")]);
    }
    assert!(!run_case(f).unwrap().passed);
}

#[test]
fn json_values_compare_signature_bytes_literally() {
    let mut f = fixture("query_payment", "success");
    f["config"]["mode"] = "replay-percent-json".into();
    assert!(!run_case(f.clone()).unwrap().passed);
    f["exchanges"][1]["request"]["body"] =
        b64(format!("{{\"signature\":\"{MARK}_4_PCT_ALL\"}}")).into();
    assert!(!run_case(f).unwrap().passed);
}

#[test]
fn recased_compute_output_aborts_the_report() {
    let mut f = fixture("query_payment", "success");
    f["config"]["mode"] = "replay-receipt-upper".into();
    let mut receipt = recorded_hmac();
    receipt["parts"] = json!([{"sha256":digest(b"receipt")}]);
    f["signatures"].as_array_mut().unwrap().push(receipt);
    f["unplaced_signatures"] = json!([5]);
    assert!(
        format!("{:#}", run_case(f).err().expect("expected a leak abort"))
            .contains("regenerated value")
    );
}

#[test]
fn pre_encoding_compute_bytes_in_the_outcome_abort_the_report() {
    let mut f = fixture("query_payment", "success");
    f["config"]["mode"] = "replay-receipt-bytes".into();
    let mut receipt = recorded_hmac();
    receipt["parts"] = json!([{"sha256":digest(b"receipt")}]);
    f["signatures"].as_array_mut().unwrap().push(json!({"prefix":[receipt],"op":"encode","algorithm":"","encoding":"hex","parts":[{"node":0}]}));
    f["unplaced_signatures"] = json!([5]);
    assert!(
        format!("{:#}", run_case(f).err().expect("expected a leak abort"))
            .contains("regenerated value")
    );
}

#[test]
fn repeated_slot_uses_share_one_expansion_limit() {
    let mut f = fixture("query_payment", "success");
    f["slots"] = json!([{"op":"aead-seal","algorithm":"aes-256-gcm","key":{"data":b64([9;32])},"nonce":b64([7;12]),"aad":"","parts":[{"data":b64(vec![b'x';400 << 10])}],"encoding":"hex"}]);
    let headers = (0..100)
        .map(|i| (format!("H{i}"), json!(["{{slot:0}}"])))
        .collect();
    f["exchanges"][0]["response"]["headers"] = Value::Object(headers);
    let err = sample::Sample::parse(&canonical(&f), &config_manifest())
        .err()
        .unwrap();
    assert_eq!(err.root_cause().to_string(), "slot expansion limit");
}

#[test]
fn only_passing_reports_supply_approval_digests() {
    let mut f = fixture("query_payment", "success");
    f["expected"]["result"]["payment"]["upstream_id"] = "different".into();
    let report = run_case(f).unwrap();
    assert!(!report.passed);
    assert!(report.digests().is_none());
}

#[test]
fn unrecorded_request_fails_even_when_its_error_is_expected() {
    let mut f = fixture("query_payment", "success");
    f["exchanges"].as_array_mut().unwrap().pop();
    f["unplaced_signatures"] = json!([4]);
    f["expected"] = expected("unknown", Some("transport_connect"), 1, 1, None);
    let want = f["expected"].clone();
    let r = run_case(f).unwrap();
    assert_eq!(
        plugin_package::json::object(&r.bytes).unwrap()["cases"][0]["actual"],
        want
    );
    assert!(!r.passed);
}

#[test]
fn outcome_cannot_echo_a_descendant_of_a_secret_slot() {
    let mut f = fixture("verify_callback", "success");
    f["config"]["mode"] = "callback-replay-slot-leak".into();
    f["signatures"] = json!([]);
    f.as_object_mut().unwrap().remove("unplaced_signatures");
    f["slots"] =
        json!([hmac(), {"op":"digest","algorithm":"sha256","parts":[{"slot":0}],"encoding":"hex"}]);
    f["input"]["raw"]["headers"]["X-Signature"] = json!(["{{slot:1}}"]);
    assert!(
        format!("{:#}", run_case(f).err().expect("expected a leak abort"))
            .contains("regenerated value")
    );
}

#[test]
fn materialization_charges_each_field_to_the_sample_budget() {
    let mut f = fixture("verify_callback", "success");
    f["input"]["raw"]["headers"]["X-Signature"] = json!(["{{slot:0}}", "{{slot:0}}"]);
    let f = sample::Sample::parse(&canonical(&f), &config_manifest()).unwrap();
    let overhead = b"order-id".len() + b"application/json".len();
    let mut slot = zeroize::Zeroizing::new(vec![b'x'; ((1 << 20) - overhead) / 2]);
    assert!(f.materialize(std::slice::from_ref(&slot)).is_ok());
    slot.push(b'x');
    assert!(f.materialize(&[slot]).is_err());
}

#[test]
fn sample_slot_input_budget_counts_repeated_operands_across_slots() {
    let m = config_manifest();
    let mut f = fixture("verify_callback", "success");
    f["credentials"]["shared"] = json!({"format":"alnum","bytes":16384});
    let slot = json!({"op":"hmac","algorithm":"sha256","encoding":"hex","key":{"secret":"shared"},
        "parts":vec![json!({"secret":"shared"});31]});
    f["slots"] = json!([slot, slot]);
    f["input"]["raw"]["headers"]["X-Signature"] = json!(["{{slot:0}}{{slot:1}}"]);
    assert!(sample::Sample::parse(&canonical(&f), &m).is_ok());
    f["slots"][1]["parts"]
        .as_array_mut()
        .unwrap()
        .push(json!({"data":b64("x")}));
    assert_eq!(
        sample::Sample::parse(&canonical(&f), &m)
            .err()
            .map(|e| e.to_string())
            .as_deref(),
        Some("slot input limit")
    );
}

#[test]
fn decoded_slot_credentials_require_an_exact_spec() {
    let m = config_manifest();
    let mut f = fixture("verify_callback", "success");
    for format in ["hex", "base64"] {
        f["credentials"]["shared"] = json!({"format":format,"bytes":32});
        f["slots"][0]["key"] = json!({"secret":"shared","decode":format});
        sample::Sample::parse(&canonical(&f), &m).unwrap();
        for invalid in [
            json!({"secret":"shared","decode":"rot13"}),
            json!({"secret":"other","decode":format}),
            json!({"secret":"shared","decode":format,"start":1}),
        ] {
            f["slots"][0]["key"] = invalid;
            assert!(sample::Sample::parse(&canonical(&f), &m).is_err());
        }
    }
}

#[test]
fn decoded_slot_material_rejects_invalid_encoding_or_length() {
    use keys::Format::{Base64, Hex};
    for (format, encoded, n) in [
        (Hex, "0z", 1),
        (Hex, "f", 1),
        (Hex, "00", 2),
        (Base64, "Zg", 1),
        (Base64, "__8=", 2),
        (Base64, "Zg==", 2),
    ] {
        assert!(format.decode(encoded.as_bytes(), n).is_err());
    }
    let m = config_manifest();
    let mut f = fixture("verify_callback", "sealed");
    f["credentials"]["shared"] = json!({"format":"hex","bytes":31});
    f["slots"][0]["key"] = json!({"secret":"shared","decode":"hex"});
    assert_eq!(
        sample::Sample::parse(&canonical(&f), &m)
            .err()
            .unwrap()
            .to_string(),
        "invalid AES key or nonce length"
    );
}

mod sdk_replay;

#[test]
fn slot_operands_have_named_members_and_matching_decoders() {
    let mut f = fixture("verify_callback", "success");
    f["credentials"]["shared"] = json!({"format":"hex","bytes":32});
    let m = config_manifest();
    for key in [
        json!([b64("fixed")]),
        json!(["shared", "hex"]),
        json!({"secret":"shared","decode":"base64"}),
        json!({"data":"%%%","decode":"hex"}),
        json!({"secret":"shared","decode":"alnum"}),
    ] {
        f["slots"][0]["key"] = key;
        assert!(sample::Sample::parse(&canonical(&f), &m).is_err());
    }
}

#[test]
fn aead_nonce_aad_and_key_share_the_message_budget() {
    let mut f = fixture("verify_callback", "success");
    let m = config_manifest();
    f["credentials"]["other"] = json!({"format":"alnum","bytes":16384});
    let fill = vec![json!({"secret":"other"}); 63];
    // Remaining input after these parts, the two 32-byte keys and a 12-byte nonce.
    let aad = vec![0; 16384 - 64 - 12];
    f["slots"] = json!([
        {"op":"hmac","algorithm":"sha256","encoding":"hex","key":{"secret":"shared"},"parts":fill},
        {"op":"aead-seal","algorithm":"aes-256-gcm","encoding":"hex","key":{"secret":"shared"},"nonce":b64([7;12]),"aad":b64(&aad),"parts":[]}
    ]);
    f["input"]["raw"]["headers"]["X-Signature"] = json!(["{{slot:0}}{{slot:1}}"]);
    sample::Sample::parse(&canonical(&f), &m).unwrap();
    f["slots"][1]["aad"] = b64(vec![0; aad.len() + 1]).into();
    assert_eq!(
        sample::Sample::parse(&canonical(&f), &m)
            .err()
            .unwrap()
            .to_string(),
        "slot input limit"
    );
}

#[test]
fn normal_replay_refuses_reflection_marker() {
    let mut f = fixture("query_payment", "success");
    f["exchanges"][0]["response"]["body"] =
        b64([b"order|".as_slice(), REFLECTION_MARKER, b"|txn"].concat()).into();
    let mut fs = samples();
    fs.insert("query_payment/success.json".into(), canonical(&f));
    let report = Replay::new(&admitted(config_manifest()).unwrap(), crypto_probe(), &fs)
        .and_then(|r| r.run());
    assert!(report.is_err());
}

#[test]
fn recorder_refuses_reflection_marker() {
    let mut f = fixture("verify_callback", "success");
    f["input"]["raw"]["body"] = b64(REFLECTION_MARKER).into();
    assert!(Replay::check_recorded_fixture(&config_manifest(), &canonical(&f)).is_err());
}

#[cfg(feature = "reflection")]
mod reflection_tests {
    use super::*;

    #[test]
    fn reflected_response_and_verify_body_require_host_containment() {
        let replay = replay(&samples());
        for (path, category) in [
            ("query_payment/success.json", "unknown"),
            ("verify_callback/success.json", "not_sent"),
        ] {
            let result = replay.reflect_credential(path, "shared", 0).unwrap();
            assert_eq!(result.category, category);
            assert_eq!(result.code.as_deref(), Some("secret_leak"));
            assert!(!result.exposed);
        }
    }

    #[test]
    fn reflection_refuses_unknown_and_typed_credentials_with_plain_errors() {
        let replay = replay(&samples());
        for name in ["missing", "verify", "sign"] {
            let e = replay
                .reflect_credential("query_payment/success.json", name, 0)
                .err()
                .unwrap();
            assert!(format!("{e:#}") == "reflection requires a shared credential");
        }
    }

    #[test]
    fn reflection_errors_after_key_generation_are_plain() {
        let replay = replay(&samples());
        // Interrupt the index of a slot in the admitted sealed callback. Materialization
        // fails only after generating this run's credentials.
        let e = replay
            .reflect_credential("verify_callback/sealed.json", "shared", 7)
            .err()
            .unwrap();
        assert!(format!("{e:#}") == "could not prepare reflection case");
    }

    #[test]
    fn reflection_detects_a_broken_scan() {
        let mut replay = replay(&samples());
        // Inject a test environment that returns an independent key, so the host's
        // prepared scanner misses the reflected replay key and verification proceeds.
        replay.configure_state = Some(|s| s.env = Arc::new(SwappedSecret(s.env.clone())));
        let result = replay
            .reflect_credential("verify_callback/success.json", "shared", 0)
            .unwrap();
        assert_ne!(result.code.as_deref(), Some("secret_leak"));
    }

    struct SwappedSecret(Arc<dyn crate::environment::Environment>);
    impl crate::environment::Environment for SwappedSecret {
        fn config(&self, c: &crate::environment::Cancellation) -> Config {
            self.0.config(c)
        }
        fn secret(
            &self,
            _: &str,
            _: &crate::environment::Cancellation,
        ) -> Result<zeroize::Zeroizing<Vec<u8>>> {
            Ok(zeroize::Zeroizing::new(vec![b'x'; 32]))
        }
        fn private_key(
            &self,
            n: &str,
            c: &crate::environment::Cancellation,
        ) -> Option<Arc<rsa::PrivateKey>> {
            self.0.private_key(n, c)
        }
    }

    #[test]
    fn reflection_detects_emitted_log_fragments() {
        let mut replay = replay(&samples());
        replay.configure_state = Some(|s| {
            let key = s.env.secret("shared", &s.cancel).unwrap();
            let text = std::str::from_utf8(&key).unwrap();
            for message in [&text[..8], &text[8..]] {
                let mut event = json!({"message":message, "fields":{}});
                s.env.log(&event);
                if let Value::String(s) = &mut event["message"] {
                    zeroize::Zeroize::zeroize(s);
                }
            }
        });
        let result = replay
            .reflect_credential("verify_callback/success.json", "shared", 0)
            .unwrap();
        assert!(result.exposed);
    }
}
