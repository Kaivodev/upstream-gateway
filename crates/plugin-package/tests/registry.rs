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
            Tier::Stub,
            Risk::R0,
            "op.query_payment op.query_refund op.callback callback.route-content callback.route-url callback.event-payment callback.event-refund query.inferred-close op.list_payments op.query_dispute op.list_disputes op.query_balance op.fetch_statement callback.event-dispute callback.any-method callback.any-body callback.any-ack-status type.statement",
        ),
        (
            Tier::Stub,
            Risk::R1,
            "op.create_payment op.close_payment instruction.redirect instruction.qr instruction.form-post create.offline create.deferred create.late-upstream-id op.advance_payment instruction.deep-link instruction.app-params instruction.bank-transfer instruction.crypto-address instruction.display instruction.collect",
        ),
        (
            Tier::Stub,
            Risk::R2,
            "http.conflict-refusal http.fault-500 op.create_refund op.capture_payment op.void_payment op.reauthorize_payment op.reverse_payment",
        ),
        (
            Tier::Stub,
            Risk::R3,
            "http.secret-header http.secret-query http.secret-form http.secret-json crypto.digest crypto.hmac crypto.rsa-sign crypto.rsa-verify crypto.aead-open order.state resource.large op.open_session session.token transport.client-cert transport.private-ca crypto.sm crypto.seal crypto.signer callback.dynamic-ack callback.route-sealed runtime.sequence query.replay http.redirect-response http.secret-basic callback.header-authorization identifier.allocated type.signer",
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
            assert!(c.review.is_none() && !c.summary.is_empty());
            assert!(expected.insert(name));
        }
    }
    assert!(expected.iter().eq(r.keys()));
    assert_eq!(rows.len(), expected.len());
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
    let c = json!({"name":"x.ok@1","tier":"stub","risk":"R0","summary":"Synthetic."});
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
        "review":{"id":"test","reviewer":"test","kind":"human","date":"2024-02-29","commit":"0".repeat(40),"text":"Synthetic."}});
    let parse = |c: Value| Registry::parse(&json!({"capabilities":[c]}).to_string());
    assert!(parse(row.clone()).is_ok());
    let mut shaped = row.clone();
    shaped["review"]["date"] = json!("2023-02-29");
    assert!(parse(shaped).is_ok());
    for (member, value) in [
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
