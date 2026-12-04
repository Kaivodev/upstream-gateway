use plugin_package::{Code, Registry, Risk, Tier};
use serde_json::{Value, json};
use std::collections::BTreeSet;

#[test]
fn embedded_capabilities_match_the_release_candidate() {
    let raw: Value = serde_json::from_str(include_str!("../registry/capabilities.json")).unwrap();
    let rows = raw["capabilities"].as_array().unwrap();
    assert!(
        rows.windows(2)
            .all(|w| w[0]["name"].as_str().unwrap() < w[1]["name"].as_str().unwrap())
    );
    let r = Registry::host().capabilities();
    let mut expected = BTreeSet::new();
    for (tier, risk, names) in [
        (Tier::Implemented, Risk::R2, "abi.v3"),
        (
            Tier::Implemented,
            Risk::R0,
            "op.query_payment op.query_refund op.callback callback.route-content callback.route-url callback.event-payment callback.event-refund query.inferred-close callback.any-method callback.any-body callback.any-ack-status",
        ),
        (
            Tier::Stub,
            Risk::R0,
            "op.list_payments op.query_dispute op.list_disputes op.query_balance op.fetch_statement callback.event-dispute type.statement",
        ),
        (
            Tier::Implemented,
            Risk::R1,
            "op.create_payment op.close_payment instruction.redirect instruction.qr instruction.form-post create.offline create.deferred create.late-upstream-id",
        ),
        (
            Tier::Stub,
            Risk::R1,
            "op.advance_payment instruction.deep-link instruction.app-params instruction.bank-transfer instruction.crypto-address instruction.display instruction.collect",
        ),
        (
            Tier::Implemented,
            Risk::R2,
            "http.conflict-refusal http.fault-500 op.create_refund",
        ),
        (
            Tier::Stub,
            Risk::R2,
            "op.capture_payment op.void_payment op.reauthorize_payment op.reverse_payment",
        ),
        (
            Tier::Implemented,
            Risk::R3,
            "order.state http.secret-header http.secret-query http.secret-form http.secret-json crypto.digest crypto.hmac crypto.rsa-sign crypto.rsa-verify crypto.aead-open",
        ),
        (
            Tier::Stub,
            Risk::R3,
            "resource.large op.open_session session.token transport.client-cert transport.private-ca crypto.sm crypto.seal crypto.signer callback.dynamic-ack callback.route-sealed runtime.sequence query.replay http.redirect-response http.secret-basic callback.header-authorization identifier.allocated type.signer",
        ),
        (
            Tier::Reserved,
            Risk::R3,
            "transport.websocket transport.stream transport.file transport.tlcp crypto.rsa-pss crypto.ed25519 crypto.ecdsa-p256 crypto.aes-cbc crypto.sm4",
        ),
    ] {
        for name in names.split_whitespace() {
            let name = format!("{name}@1");
            let c = &r[&name];
            assert_eq!((c.tier, c.risk), (tier, risk), "{name}");
            assert_eq!(c.frozen_generation, (name == "abi.v3@1").then_some(true));
            assert_eq!(
                c.review.is_some(),
                tier == Tier::Implemented && name != "abi.v3@1",
                "{name}"
            );
            assert!(!c.summary.is_empty());
            assert!(expected.insert(name));
        }
    }
    assert!(expected.iter().eq(r.keys()));
    assert_eq!(rows.len(), expected.len());
}

#[test]
fn reviewed_implementation_files_exist_in_the_checkout() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for capability in Registry::host().capabilities().values() {
        if let Some(review) = &capability.review {
            for path in &review.files {
                assert!(
                    root.join(path).is_file(),
                    "{} lists {path}",
                    capability.name
                );
            }
        }
    }
}

#[test]
fn registered_values_and_codes() {
    for (kind, expected) in [
        ("status", "pending paid closed reversed failed unknown"),
        ("refund_status", "pending succeeded failed unknown"),
        ("binding", "order-id reference none"),
        ("refund_binding", "refund-id reference none"),
        ("movement", "charge refund reversal fee"),
        ("instruction", "redirect qr form_post"),
        ("event", "payment refund"),
        ("transport", "http"),
        ("resource_class", "standard large"),
        ("credential", "shared rsa-private rsa-public rsa-public-set"),
        ("digest", "md5 sha1 sha256 sha384 sha512"),
        ("hmac", "md5 sha1 sha256 sha384 sha512"),
        (
            "rsa_sign",
            "rsa-pkcs1-sha1 rsa-pkcs1-sha256 rsa-pkcs1-sha512",
        ),
        (
            "rsa_verify",
            "rsa-pkcs1-sha1 rsa-pkcs1-sha256 rsa-pkcs1-sha512",
        ),
        ("aead", "aes-256-gcm"),
        (
            "identifier_mapping",
            "identity strip_hyphens hex_upper base36 decimal",
        ),
        (
            "identifier_charset",
            "digits alnum alnum_upper token visible",
        ),
        ("callback_method", "GET POST PUT PATCH DELETE HEAD OPTIONS"),
        ("callback_routing", "content url"),
    ] {
        assert_eq!(
            Registry::values(kind),
            expected.split_whitespace().collect::<Vec<_>>()
        );
    }
    assert_eq!(
        Registry::codes("standard"),
        ["not_found", "timeout_inferred_close"]
    );
    assert_eq!(json!(Registry::codes("admission")), json!(Code::ALL));
}

#[test]
fn bad_registry_entries_are_rejected() {
    let c = json!({"name":"x.ok@1","tier":"implemented","risk":"R0","summary":"Synthetic."});
    for (key, value) in [
        ("name", json!("bad")),
        ("name", json!("x.n@01")),
        ("frozen_generation", json!(true)),
        ("frozen_generation", json!(false)),
        ("review", json!({})),
        ("risk", json!("R4")),
        ("tier", json!("ready")),
        ("summary", json!("")),
        ("extra", json!(1)),
    ] {
        let mut v = c.clone();
        v[key] = value;
        assert!(
            Registry::parse(&json!({"capabilities":[v]}).to_string()).is_err(),
            "{key}"
        );
    }
    assert!(Registry::parse(&json!({"capabilities":[c,c]}).to_string()).is_err());
    assert!(Registry::parse(r#"{"capabilities":[],"capabilities":[]}"#).is_err());
}

#[test]
fn malformed_review_metadata_cannot_enable_a_capability() {
    let row = json!({"name":"sample.op@1","tier":"implemented","risk":"R0","summary":"Synthetic.",
        "review":{"id":"test","reviewer":"test","kind":"human","date":"2024-02-29","commit":"0".repeat(40),"text":"Synthetic.","files":["src/one.rs"]}});
    let parse = |c: Value| Registry::parse(&json!({"capabilities":[c]}).to_string());
    assert!(parse(row.clone()).is_ok());
    let mut missing = row.clone();
    missing["review"].as_object_mut().unwrap().remove("files");
    assert!(parse(missing).is_err());
    let paths = |n| (0..n).map(|i| format!("src/{i:02}.rs")).collect::<Vec<_>>();
    let mut maximum = row.clone();
    maximum["review"]["files"] = json!(paths(64));
    assert!(parse(maximum).is_ok());
    let mut shaped = row.clone();
    shaped["review"]["date"] = json!("2023-02-29");
    assert!(parse(shaped).is_ok());
    for (member, value) in [
        ("files", json!([])),
        ("files", json!(paths(65))),
        ("files", json!(["a", "a"])),
        ("files", json!(["b", "a"])),
        ("files", json!([""])),
        ("files", json!(["."])),
        ("files", json!(["src//file"])),
        ("files", json!(["src/../file"])),
        ("files", json!(["/src/file"])),
        ("files", json!(["C:/src/file"])),
        ("files", json!([r"..\src\file"])),
        ("files", json!(["src/é"])),
        ("kind", json!("automatic")),
        ("date", json!("202a-02-29")),
        ("date", json!("2024/11/31")),
        ("date", json!("2024-3-01")),
        ("commit", json!("x".repeat(40))),
        ("commit", json!(format!("{}A", "0".repeat(39)))),
        ("commit", json!("A".repeat(40))),
        ("reviewer", json!("")),
        ("id", json!("")),
        ("text", json!("")),
        ("commit", json!("0".repeat(39))),
        ("commit", json!("0".repeat(41))),
        ("text", Value::Null),
        ("extra", json!(true)),
    ] {
        let mut copy = row.clone();
        copy["review"][member] = value;
        assert!(parse(copy).is_err(), "{member}");
    }
}

#[test]
fn each_implemented_v4_capability_has_a_host_test() {
    let root =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../plugin-host/src/abi/v4/tests");
    let mut exercised = BTreeSet::new();
    for (names, file, test) in [
        (
            "op.create_payment op.query_payment op.close_payment op.callback op.create_refund op.query_refund",
            "execution",
            "all_calls_decode",
        ),
        (
            "order.state",
            "results",
            "state_writes_deliver_exact_bytes_only_to_declared_operations",
        ),
        (
            "create.offline",
            "transport/payment_results",
            "offline_create_and_instruction_secret_scan_through_component",
        ),
        (
            "instruction.redirect instruction.qr instruction.form-post create.deferred",
            "results",
            "instructions_expiry_and_deferred_create",
        ),
        (
            "create.late-upstream-id",
            "results",
            "references_upstream_identity_and_binding",
        ),
        (
            "query.inferred-close",
            "results",
            "inferred_close_requires_query_capability_deadline_and_no_payment_evidence",
        ),
        (
            "http.conflict-refusal http.fault-500",
            "transport/payment_results",
            "refusals_need_the_application_to_have_refused",
        ),
        (
            "http.secret-form http.secret-query http.secret-header http.secret-json crypto.digest",
            "transport",
            "password_digest_placements_expand_only_on_the_wire",
        ),
        (
            "crypto.hmac",
            "crypto/graphs",
            "hmac_key_normalization_preserves_message_policy",
        ),
        (
            "crypto.rsa-sign crypto.rsa-verify",
            "crypto/keys",
            "rsa_sign_and_verify_use_standard_pkcs1v15",
        ),
        (
            "crypto.aead-open",
            "crypto/keys",
            "nist_aes256_gcm_examples",
        ),
        (
            "callback.route-content",
            "transport/refunds_callbacks",
            "routing_structure_reverse_mapping_and_ack",
        ),
        (
            "callback.route-url",
            "transport/refunds_callbacks",
            "verify_subject_binding_before_step",
        ),
        (
            "callback.event-payment callback.event-refund",
            "transport/refunds_callbacks",
            "verify_events_ack_and_payment_rules",
        ),
        (
            "callback.any-body callback.any-method",
            "transport/refunds_callbacks",
            "inbound_methods_body_limits_and_path",
        ),
        (
            "callback.any-ack-status",
            "transport/refunds_callbacks",
            "nonstandard_callback_method_and_ack_reach_the_host",
        ),
    ] {
        let source = std::fs::read_to_string(root.join(format!("{file}.rs"))).unwrap();
        assert!(
            source.contains(&format!("#[test]\nfn {test}(")),
            "{file}: {test}"
        );
        for name in names.split_whitespace() {
            assert!(exercised.insert(format!("{name}@1")));
        }
    }
    let implemented = Registry::host()
        .capabilities()
        .values()
        .filter(|c| c.tier == Tier::Implemented && c.name != "abi.v3@1")
        .map(|c| c.name.clone())
        .collect();
    assert_eq!(exercised, implemented);
}

#[test]
fn package_replay_and_component_rejections_have_registered_codes() {
    assert_eq!(
        Registry::codes("package"),
        [
            "component_export",
            "component_import",
            "component_invalid",
            "component_size",
            "component_type",
            "host_service",
            "package_digest_mismatch",
            "plugin_role",
            "replay_failed",
            "toolchain_not_allowed"
        ]
    );
    assert_eq!(
        Code::ALL.map(Code::as_str).as_slice(),
        Registry::codes("admission")
    );
}

#[test]
fn promotion_estimates_match_the_appendix() {
    let raw: Value = serde_json::from_str(include_str!("../registry/capabilities.json")).unwrap();
    let mut expected = std::collections::BTreeMap::new();
    for (work, days, names) in [
        (
            "continue with collect and display instructions",
            4.5,
            "op.advance_payment instruction.collect instruction.display",
        ),
        (
            "authorization, capture, void and reauthorization",
            5.0,
            "op.capture_payment op.void_payment op.reauthorize_payment",
        ),
        ("reversal", 1.5, "op.reverse_payment"),
        ("payment listing", 1.5, "op.list_payments"),
        (
            "dispute queries and events",
            2.5,
            "op.query_dispute op.list_disputes callback.event-dispute",
        ),
        ("balance query", 1.0, "op.query_balance"),
        (
            "paged statements (statement package)",
            3.0,
            "op.fetch_statement type.statement",
        ),
        ("session tokens", 3.5, "session.token op.open_session"),
        (
            "client certificates and private CA",
            2.0,
            "transport.client-cert transport.private-ca",
        ),
        ("SM2 and SM3", 2.5, "crypto.sm"),
        ("RSA-OAEP field encryption (seal)", 1.0, "crypto.seal"),
        ("signing components", 6.0, "crypto.signer type.signer"),
        (
            "dynamic acknowledgement and handshake",
            1.0,
            "callback.dynamic-ack",
        ),
        ("sealed callback routing", 1.0, "callback.route-sealed"),
        ("strictly increasing sequence", 1.0, "runtime.sequence"),
        (
            "callback Authorization header",
            1.0,
            "callback.header-authorization",
        ),
        (
            "host-allocated short order numbers",
            2.0,
            "identifier.allocated",
        ),
        ("same-key query replay", 1.0, "query.replay"),
        (
            "redirect as response and Basic authentication",
            1.0,
            "http.redirect-response http.secret-basic",
        ),
        (
            "deep link, app parameter, bank transfer and crypto address instructions",
            1.5,
            "instruction.deep-link instruction.app-params instruction.bank-transfer instruction.crypto-address",
        ),
        (
            "capability review and fuel re-measurement for the large class",
            0.5,
            "resource.large",
        ),
    ] {
        for name in names.split_whitespace() {
            assert!(expected.insert(format!("{name}@1"), (work, days)).is_none());
        }
    }
    for row in raw["capabilities"].as_array().unwrap() {
        let name = row["name"].as_str().unwrap();
        if row["tier"] == "stub" {
            let (work, days) = expected.remove(name).unwrap();
            assert_eq!(row["promotion"]["work"], work, "{name}");
            assert_eq!(
                row["promotion"]["person_days"].as_f64(),
                Some(days),
                "{name}"
            );
        } else {
            assert!(row.get("promotion").is_none(), "{name}");
        }
    }
    assert!(expected.is_empty());
}

#[test]
fn registry_validates_promotion_by_tier_and_work() {
    let stub = json!({"name":"x.first@1","tier":"stub","risk":"R0","summary":"Synthetic."});
    let parse = |rows: &[Value]| Registry::parse(&json!({"capabilities":rows}).to_string());
    assert!(parse(std::slice::from_ref(&stub)).is_err());
    let mut valid = stub.clone();
    valid["promotion"] = json!({"work":"w".repeat(120),"person_days":0.5});
    assert!(parse(std::slice::from_ref(&valid)).is_ok());
    for tier in ["implemented", "reserved"] {
        let mut row = valid.clone();
        row["tier"] = json!(tier);
        assert!(parse(std::slice::from_ref(&row)).is_err());
        row["promotion"] = Value::Null;
        assert!(parse(&[row]).is_err());
    }
    for (key, value) in [
        ("work", json!("")),
        ("work", json!("w".repeat(121))),
        ("work", json!("w\n")),
        ("work", json!("w\u{7f}")),
        ("work", json!("é")),
        ("extra", json!(true)),
        ("person_days", json!(0)),
        ("person_days", json!(-1)),
        ("person_days", json!(20.5)),
        ("person_days", json!(1.25)),
        ("person_days", json!("1")),
    ] {
        let mut row = valid.clone();
        row["promotion"][key] = value;
        assert!(parse(&[row]).is_err(), "{key}");
    }
    let mut other = valid.clone();
    other["name"] = json!("x.second@1");
    assert!(parse(&[valid.clone(), other.clone()]).is_ok());
    other["promotion"]["person_days"] = json!(20);
    assert!(parse(std::slice::from_ref(&other)).is_ok());
    assert!(parse(&[valid, other]).is_err());
}
