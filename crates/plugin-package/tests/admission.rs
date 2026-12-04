mod common;
use common::{payment, verification};
use plugin_package::{Code, Enabled, Mode, Registry, Rejection, Risk, admit, json::canonical};
use serde_json::{Value, json};

fn strings(names: &[&str]) -> Vec<String> {
    names.iter().map(|s| s.to_string()).collect()
}
fn cap(name: &str, tier: &str, risk: &str) -> Value {
    let mut row = json!({"name":name,"tier":tier,"risk":risk,"summary":"Synthetic capability."});
    if tier == "stub" {
        row["promotion"] = json!({"work":"Synthetic work","person_days":1});
    }
    row
}
fn registry(rows: &[Value]) -> Registry {
    Registry::parse(&json!({"capabilities":rows}).to_string()).unwrap()
}
fn refusal(v: &Value, r: &Registry, e: &Enabled, mode: Mode, code: Code, names: &[&str]) {
    assert_eq!(
        admit(&canonical(v), r, e, mode).unwrap_err(),
        Rejection {
            code,
            names: strings(names)
        }
    );
}

#[test]
fn parse_and_production_gates() {
    let r = Registry::host();
    let e = Enabled::default_for(r);
    for mode in [Mode::Production, Mode::Development] {
        for raw in [
            r#"[]"#,
            r#"{"abi_version":"4"}"#,
            r#"{"abi_version":3}"#,
            r#"{}"#,
            r#"{"abi_version":4,"extra":1.5}"#,
            r#"{"abi_version":4,"x":0,"x":1}"#,
            r#"{"abi_version":4}x"#,
        ] {
            assert_eq!(
                admit(raw.as_bytes(), r, &e, mode).unwrap_err(),
                Rejection {
                    code: Code::ManifestInvalid,
                    names: vec![]
                }
            );
        }
    }
    let mut bytes = br#"{"abi_version":4}"#.to_vec();
    bytes.resize(65536, b' ');
    assert_eq!(
        admit(&bytes, r, &e, Mode::Production).unwrap_err().code,
        Code::AbiNotFrozen
    );
    bytes.push(b' ');
    assert_eq!(
        admit(&bytes, r, &e, Mode::Production).unwrap_err().code,
        Code::ManifestInvalid
    );
    for v in [verification(), payment()] {
        refusal(&v, r, &e, Mode::Production, Code::AbiNotFrozen, &[]);
        let mut names: Vec<_> = v["requires"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        names.extend(
            v["operations"]
                .as_array()
                .unwrap()
                .iter()
                .map(|op| format!("op.{}@1", op.as_str().unwrap())),
        );
        names.sort();
        assert_eq!(
            admit(&canonical(&v), r, &e, Mode::Development).unwrap_err(),
            Rejection {
                code: Code::CapabilityNotEnabled,
                names
            }
        );
    }
}

#[test]
fn newer_capabilities_precede_manifest_validation() {
    let r = Registry::host();
    let e = Enabled::default_for(r);
    let mut v = verification();
    v["extra"] = json!(true);
    v["requires"] = json!(["unknown.name@1"]);
    refusal(&v, r, &e, Mode::Production, Code::AbiNotFrozen, &[]);
    refusal(
        &v,
        r,
        &e,
        Mode::Development,
        Code::CapabilityUnknown,
        &["unknown.name@1"],
    );
    v["operations"] = json!(["capture_payment"]);
    v["requires"] = json!([]);
    refusal(
        &v,
        r,
        &e,
        Mode::Development,
        Code::CapabilityNotImplemented,
        &["op.capture_payment@1"],
    );
    v["operations"] = json!([]);
    for kind in ["statement", "signer"] {
        v["type"] = json!(kind);
        refusal(
            &v,
            r,
            &e,
            Mode::Development,
            Code::CapabilityNotImplemented,
            &[&format!("type.{kind}@1")],
        );
        refusal(&v, r, &e, Mode::Production, Code::AbiNotFrozen, &[]);
    }

    let r = registry(&[
        cap("op.query_payment@1", "implemented", "R0"),
        cap("crypto.hmac@1", "stub", "R3"),
    ]);
    let e = Enabled::default_for(&r);
    let mut v = verification();
    // The members read before the full parse are strict themselves: a missing capability never
    // excuses a malformed declaration.
    for (member, value) in [
        ("requires", json!([7, "crypto.hmac@1"])),
        ("requires", json!(["bad", "crypto.hmac@1"])),
        (
            "requires",
            json!([format!("x.{}@1", "a".repeat(61)), "crypto.hmac@1"]),
        ),
        ("requires", json!(["crypto.hmac@1", "crypto.hmac@1"])),
        ("requires", json!(["op.query_refund@1", "crypto.hmac@1"])),
        ("requires", json!(["type.signer@1", "crypto.hmac@1"])),
        ("requires", json!(["abi.v3@1", "crypto.hmac@1"])),
        ("requires", json!("crypto.hmac@1")),
        ("requires", json!({"crypto.hmac@1": true})),
        ("requires", Value::Null),
        ("operations", json!(["query_payment", "query_payment"])),
        ("operations", json!(["query_payment", 7])),
        ("operations", json!(["query_payment", "query@1"])),
        ("operations", json!(["query_payment", "Query"])),
        ("operations", json!("query_payment")),
        ("operations", Value::Null),
        ("type", json!("Bad Type")),
        ("type", json!(["payment"])),
        ("type", Value::Null),
    ] {
        let mut bad = v.clone();
        bad["requires"] = json!(["crypto.hmac@1"]);
        refusal(
            &bad,
            &r,
            &e,
            Mode::Development,
            Code::CapabilityNotImplemented,
            &["crypto.hmac@1"],
        );
        bad[member] = value;
        refusal(&bad, &r, &e, Mode::Development, Code::ManifestInvalid, &[]);
        refusal(&bad, &r, &e, Mode::Production, Code::AbiNotFrozen, &[]);
        bad.as_object_mut().unwrap().remove(member);
        refusal(&bad, &r, &e, Mode::Development, Code::ManifestInvalid, &[]);
    }
    for duplicated in [
        r#"{"abi_version":4,"operations":["query_payment"],"requires":["crypto.hmac@1"],"requires":[],"type":"payment"}"#,
        r#"{"abi_version":4,"operations":[],"operations":["query_payment"],"requires":["crypto.hmac@1"],"type":"payment"}"#,
        r#"{"abi_version":3,"abi_version":4,"operations":["query_payment"],"requires":["crypto.hmac@1"],"type":"payment"}"#,
    ] {
        for mode in [Mode::Development, Mode::Production] {
            assert_eq!(
                admit(duplicated.as_bytes(), &r, &e, mode).unwrap_err().code,
                Code::ManifestInvalid
            );
        }
    }
    v["requires"] = json!([]);
    let mut spaced = canonical(&v);
    spaced.push(b' ');
    assert_eq!(
        admit(&spaced, &r, &e, Mode::Development).unwrap_err().code,
        Code::ManifestInvalid
    );
}

#[test]
fn manifest_implies_all_declared_uses() {
    let mut v = payment();
    v["requires"] = json!([]);
    v["credentials"] = json!({"key":"shared"});
    v["secret_placements"] = json!([
        {"in":"json","pointer":"/k","credential":"key","transform":[{"digest":"md5","encoding":"hex"}]},{"in":"form","name":"key","credential":"key"},
        {"in":"header","name":"x-key","credential":"key"},{"in":"query","name":"key","credential":"key"},
        {"in":"header","name":"x-key2","credential":"key"}]);
    v["instructions"] = json!(["form_post", "qr", "redirect"]);
    v["callback"]["routing"] = json!("url");
    v["callback"]["methods"] = json!(["POST", "PUT"]);
    v["callback"]["body"] = json!("any");
    v["callback"]["acks"]["stop"] = json!({"status":410,"body":""});
    v["callback"]["events"] = json!(["refund", "payment"]);
    v["resource_class"] = json!("large");
    v["config"]["unpaid_timeout_seconds"] =
        json!({"type":"integer","min":1,"max":10,"required":true});
    v["lazy_create"] = json!(true);
    v["offline_operations"] = json!(["create_payment"]);
    v["state"] = json!({"schema":1,"write":["create_refund"]});
    let names = [
        "callback.any-ack-status@1",
        "callback.any-body@1",
        "callback.any-method@1",
        "callback.event-payment@1",
        "callback.event-refund@1",
        "callback.route-url@1",
        "create.offline@1",
        "crypto.digest@1",
        "http.secret-form@1",
        "http.secret-header@1",
        "http.secret-json@1",
        "http.secret-query@1",
        "instruction.form-post@1",
        "instruction.qr@1",
        "instruction.redirect@1",
        "order.state@1",
        "query.inferred-close@1",
        "resource.large@1",
    ];
    let capabilities: Vec<_> = v["operations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|op| {
            cap(
                &format!("op.{}@1", op.as_str().unwrap()),
                "implemented",
                "R0",
            )
        })
        .chain(names.iter().map(|n| cap(n, "implemented", "R0")))
        .collect();
    let r = &registry(&capabilities);
    let e = Enabled::default_for(r);
    refusal(
        &v,
        r,
        &e,
        Mode::Development,
        Code::CapabilityUndeclared,
        &names,
    );
    for (i, &missing) in names.iter().enumerate() {
        let mut declared = names.to_vec();
        declared.remove(i);
        v["requires"] = json!(declared);
        refusal(
            &v,
            r,
            &e,
            Mode::Development,
            Code::CapabilityUndeclared,
            &[missing],
        );
    }
    v["requires"] = json!(names);
    assert_eq!(
        admit(&canonical(&v), r, &e, Mode::Development)
            .unwrap_err()
            .code,
        Code::CapabilityNotEnabled
    );
    v["instructions"] = json!([]);
    refusal(
        &v,
        r,
        &e,
        Mode::Development,
        Code::CapabilityUndeclared,
        &["create.deferred@1"],
    );
}

#[test]
fn first_failure_and_every_offender_across_operations_and_requires() {
    let r = registry(&[
        cap("op.query_payment@2", "implemented", "R0"),
        cap("op.query_refund@1", "stub", "R0"),
        cap("c.missing@7", "implemented", "R0"),
        cap("c.stub@1", "stub", "R0"),
        cap("c.reserved@1", "reserved", "R3"),
        cap("c.disabled@1", "implemented", "R0"),
        cap("c.disabled_extra@1", "implemented", "R0"),
    ]);
    let e = Enabled::default_for(&r);
    let mut v = verification();
    v["operations"] = json!(["query_refund", "query_payment"]);
    v["requires"] = json!([
        "unknown.z@1",
        "c.missing@2",
        "unknown.a@1",
        "c.stub@1",
        "c.disabled@1",
        "c.reserved@1"
    ]);
    refusal(
        &v,
        &r,
        &e,
        Mode::Development,
        Code::CapabilityUnknown,
        &["unknown.a@1", "unknown.z@1"],
    );
    v["requires"] = json!(["c.missing@2", "c.stub@1", "c.disabled@1", "c.reserved@1"]);
    refusal(
        &v,
        &r,
        &e,
        Mode::Development,
        Code::CapabilityMissing,
        &["c.missing@2", "op.query_payment@1"],
    );
    let r = registry(&[
        cap("op.query_payment@1", "implemented", "R0"),
        cap("op.query_refund@1", "stub", "R0"),
        cap("c.disabled@1", "implemented", "R0"),
        cap("c.stub@1", "stub", "R0"),
        cap("c.reserved@1", "reserved", "R3"),
    ]);
    v["requires"] = json!(["c.stub@1", "c.disabled@1", "c.reserved@1"]);
    refusal(
        &v,
        &r,
        &e,
        Mode::Development,
        Code::CapabilityNotImplemented,
        &["c.reserved@1", "c.stub@1", "op.query_refund@1"],
    );
    v["operations"] = json!(["query_payment"]);
    v["requires"] = json!(["c.disabled@1"]);
    refusal(
        &v,
        &r,
        &e,
        Mode::Development,
        Code::CapabilityNotEnabled,
        &["c.disabled@1", "op.query_payment@1"],
    );
    let explicit = Enabled::explicit(
        &r,
        &strings(&["op.query_payment@1", "c.disabled@1"]),
        Mode::Development,
    )
    .unwrap();
    let result = admit(&canonical(&v), &r, &explicit, Mode::Development).unwrap();
    assert_eq!(result.manifest().code, "sample");
    refusal(&v, &r, &explicit, Mode::Production, Code::AbiNotFrozen, &[]);

    let empty = registry(&[]);
    refusal(
        &v,
        &empty,
        &e,
        Mode::Development,
        Code::CapabilityUnknown,
        &["c.disabled@1", "op.query_payment@1"],
    );
}

#[test]
fn only_the_frozen_generation_is_enabled_without_a_review() {
    let host = Registry::host();
    let frozen: Vec<_> = host
        .capabilities()
        .values()
        .filter(|c| c.frozen_generation.is_some())
        .map(|c| c.name.as_str())
        .collect();
    assert_eq!(frozen, ["abi.v3@1"]);
    let only = Enabled::explicit(host, &strings(&["abi.v3@1"]), Mode::Production).unwrap();
    assert_eq!(Enabled::default_for(host), only);

    // Every capability implemented and reviewed: the R2 ones still need an operator's decision.
    let review = json!({"id":"synthetic","reviewer":"test","kind":"session","date":"2024-02-29","commit":"0".repeat(40),"text":"Synthetic test data."});
    let rows: Vec<_> = host
        .capabilities()
        .values()
        .map(|c| {
            let mut row = cap(&c.name, "implemented", &format!("{:?}", c.risk));
            if c.frozen_generation.is_some() {
                row["frozen_generation"] = json!(true);
            } else {
                row["review"] = review.clone();
            }
            row
        })
        .collect();
    let r = registry(&rows);
    let expected: Vec<_> = host
        .capabilities()
        .values()
        .filter(|c| c.risk != Risk::R2 || c.name == "abi.v3@1")
        .map(|c| c.name.clone())
        .collect();
    assert!(!expected.contains(&"op.create_refund@1".to_string()));
    assert_eq!(
        Enabled::default_for(&r),
        Enabled::explicit(&r, &expected, Mode::Production).unwrap()
    );
    // Another name cannot claim the exception.
    let mut row = cap("op.create_refund@1", "implemented", "R2");
    row["frozen_generation"] = json!(true);
    assert!(Registry::parse(&json!({"capabilities":[row]}).to_string()).is_err());
}

#[test]
fn operator_enablement_in_both_modes() {
    let mut frozen = cap("abi.v3@1", "implemented", "R2");
    frozen["frozen_generation"] = json!(true);
    let mut reviewed = cap("op.query_payment@1", "implemented", "R0");
    // Only this in-memory registry carries synthetic review metadata.
    reviewed["review"] = json!({"id":"synthetic","reviewer":"test","kind":"session","date":"2024-02-29","commit":"0".repeat(40),"text":"Synthetic test data."});
    let mut r2 = cap("op.create_refund@1", "implemented", "R2");
    r2["review"] = reviewed["review"].clone();
    let r = registry(&[
        frozen,
        reviewed,
        r2,
        cap("x.unreviewed@1", "implemented", "R1"),
        cap("x.stub@1", "stub", "R0"),
        cap("x.reserved@1", "reserved", "R3"),
    ]);
    assert_eq!(
        Enabled::default_for(&r),
        Enabled::explicit(
            &r,
            &strings(&["abi.v3@1", "op.query_payment@1"]),
            Mode::Production
        )
        .unwrap()
    );
    for mode in [Mode::Production, Mode::Development] {
        for list in [
            &["x.unknown@1"][..],
            &["op.create_refund@2"],
            &["x.stub@1"],
            &["x.reserved@1"],
            &["abi.v3@1", "abi.v3@1"],
        ] {
            assert!(Enabled::explicit(&r, &strings(list), mode).is_err());
        }
        assert!(Enabled::explicit(&r, &strings(&["op.create_refund@1"]), mode).is_ok());
        assert_eq!(
            Enabled::explicit(&r, &strings(&["x.unreviewed@1"]), mode).is_ok(),
            mode == Mode::Development
        );
        let invalid = "UNTRUSTED".repeat(256);
        assert!(
            !format!("{:#}", Enabled::explicit(&r, &[invalid], mode).unwrap_err())
                .contains("UNTRUSTED")
        );
    }
}

#[test]
fn large_resources_require_an_implemented_and_enabled_capability() {
    let mut v = verification();
    v["resource_class"] = json!("large");
    let host = Registry::host();
    let enabled =
        Enabled::explicit(host, &strings(&["op.query_payment@1"]), Mode::Development).unwrap();
    refusal(
        &v,
        host,
        &enabled,
        Mode::Development,
        Code::CapabilityUndeclared,
        &["resource.large@1"],
    );
    v["requires"] = json!(["resource.large@1"]);
    refusal(
        &v,
        host,
        &enabled,
        Mode::Development,
        Code::CapabilityNotImplemented,
        &["resource.large@1"],
    );
    let r = registry(&[
        cap("op.query_payment@1", "implemented", "R0"),
        cap("resource.large@1", "implemented", "R3"),
    ]);
    refusal(
        &v,
        &r,
        &enabled,
        Mode::Development,
        Code::CapabilityNotEnabled,
        &["resource.large@1"],
    );
}

#[test]
fn admission_preserves_canonical_default_optional_and_ordered_members() {
    let registry = Registry::host();
    let enabled = Enabled::explicit(
        registry,
        &strings(&["op.query_payment@1"]),
        Mode::Development,
    )
    .unwrap();
    let check = |bytes: &[u8]| admit(bytes, registry, &enabled, Mode::Development);
    let mut m = verification();
    for optional in [None, Some(json!(128))] {
        if let Some(value) = optional {
            m["max_response_bytes"] = value;
        }
        let bytes = canonical(&m);
        let admitted = check(&bytes).unwrap();
        assert_eq!(admitted.original_bytes(), bytes);
        assert_eq!(canonical(&json!(admitted.manifest().as_ref())), bytes);
    }
    for raw in [
        serde_json::to_vec_pretty(&m).unwrap(),
        {
            let mut v = m.clone();
            v.as_object_mut().unwrap().remove("critical");
            canonical(&v)
        },
        {
            let mut v = m.clone();
            v["lazy_create"] = Value::Null;
            canonical(&v)
        },
        {
            let mut v = m.clone();
            v.as_object_mut().unwrap().remove("version");
            let text = String::from_utf8(canonical(&v)).unwrap();
            format!("{{\"version\":\"1.0.0\",{}", &text[1..]).into_bytes()
        },
    ] {
        assert_eq!(check(&raw).unwrap_err().code, Code::ManifestInvalid);
    }
}

#[test]
fn invalid_configuration_names_identify_the_offending_entry() {
    let registry = Registry::host();
    for (name, reason) in [("Invalid@1", "Invalid@1"), ("malformed\nvalue", "entry 2")] {
        let message = Enabled::explicit(registry, &strings(&["abi.v3@1", name]), Mode::Development)
            .unwrap_err()
            .to_string();
        assert!(message.contains(reason), "{message}");
        assert!(!message.contains('\n'));
    }
}

#[test]
fn every_placeholder_is_refused_even_with_all_implemented_capabilities() {
    use plugin_package::Tier;
    let r = Registry::host();
    let caps = r.capabilities();
    let names: Vec<_> = caps
        .values()
        .filter(|c| c.tier == Tier::Implemented)
        .map(|c| c.name.clone())
        .collect();
    let enabled = Enabled::explicit(r, &names, Mode::Development).unwrap();
    let defaults = Enabled::default_for(r);
    let mut base = verification();
    base["type"] = json!("payment");
    admit(&canonical(&base), r, &enabled, Mode::Development).unwrap();
    for c in caps.values().filter(|c| c.tier != Tier::Implemented) {
        let name = &c.name;
        assert!(!defaults.contains(name));
        for mode in [Mode::Production, Mode::Development] {
            assert!(
                Enabled::explicit(r, std::slice::from_ref(name), mode).is_err(),
                "{name}"
            );
        }
        let mut m = base.clone();
        let (base_name, _) = name.split_once('@').unwrap();
        if let Some(op) = base_name.strip_prefix("op.") {
            m["operations"].as_array_mut().unwrap().push(json!(op));
        } else if let Some(kind) = base_name.strip_prefix("type.") {
            m["type"] = json!(kind);
        } else {
            m["requires"] = json!([name]);
        }
        let rejection = admit(&canonical(&m), r, &enabled, Mode::Development).unwrap_err();
        assert_eq!(rejection.code, Code::CapabilityNotImplemented);
        assert_eq!(rejection.names.as_slice(), std::slice::from_ref(name));
        let detail = match &c.promotion {
            Some(p) => format!(
                "about {} person-day{} for {}",
                p.person_days,
                if p.person_days == 1.0 { "" } else { "s" },
                p.work
            ),
            None => "reserved without a draft".to_string(),
        };
        assert_eq!(
            rejection.promotion_message(r).unwrap(),
            format!("capability_not_implemented: {name} (promotion: {name} {detail})")
        );
    }
}

#[test]
fn promotion_message_groups_rejected_names_and_sorts_by_first_name() {
    let r = Registry::host();
    let mut m = verification();
    m["type"] = json!("payment");
    m["requires"] = json!([
        "transport.websocket@1",
        "instruction.collect@1",
        "crypto.ed25519@1",
        "resource.large@1"
    ]);
    m["operations"] = json!(["query_payment", "advance_payment"]);
    let rejected = admit(
        &canonical(&m),
        r,
        &Enabled::default_for(r),
        Mode::Development,
    )
    .unwrap_err();
    assert_eq!(
        rejected.promotion_message(r).unwrap(),
        concat!(
            "capability_not_implemented: crypto.ed25519@1, instruction.collect@1, op.advance_payment@1, resource.large@1, transport.websocket@1 ",
            "(promotion: crypto.ed25519@1, transport.websocket@1 reserved without a draft; ",
            "instruction.collect@1, op.advance_payment@1 about 4.5 person-days for continue with collect and display instructions; ",
            "resource.large@1 about 0.5 person-days for capability review and fuel re-measurement for the large class)"
        )
    );
}
