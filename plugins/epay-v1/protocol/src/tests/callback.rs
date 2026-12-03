use super::*;
use std::hash::{DefaultHasher, Hash, Hasher};

fn raw(query: &[u8]) -> Inbound<'_> {
    Inbound {
        method: "GET",
        raw_query: query,
        body: &[],
    }
}

fn callback_order() -> Order {
    let mut order = order("Order-7_a");
    order.money = cny(1);
    order
}

#[test]
fn callback_query_rejects_invalid_envelopes_and_repeated_fields() {
    for input in [
        Inbound {
            method: "POST",
            ..raw(b"out_trade_no=A")
        },
        Inbound {
            body: b"a",
            ..raw(b"out_trade_no=A")
        },
        raw(b""),
        raw(b"out_trade_no=A&%6Fut_trade_no=B"),
        raw(b"out_trade_no=A&x=&x="),
        raw(b"out_trade_no=A&extra=%GG"),
        raw(b"out_trade_no=A&bad;x"),
        raw(b"out_trade_no=A&=x"),
    ] {
        assert_eq!(route_callback(input).unwrap_err(), "route_query");
        assert_eq!(
            verify_callback(
                input,
                Some(&callback_order()),
                None,
                &config(),
                |_| panic!(),
                |_, _| panic!()
            )
            .unwrap_err(),
            "callback_query"
        );
    }
}

#[test]
fn route_returns_only_a_valid_candidate_order_id() {
    for id in ["A", "0-a_B9", &"z".repeat(100)] {
        let query = format!("out_trade_no={id}&sign=ignored");
        assert_eq!(route_callback(raw(query.as_bytes())).unwrap(), id);
    }
    for query in [
        "sign=x",
        "out_trade_no=",
        "out_trade_no=a%2Fb",
        "out_trade_no=a+b",
        "out_trade_no=%FF",
        "out_trade_no=茶",
        &format!("out_trade_no={}", "z".repeat(101)),
    ] {
        assert_eq!(
            route_callback(raw(query.as_bytes())).unwrap_err(),
            "route_query"
        );
    }
}

fn verify(fields: &form::Values) -> Result<(String, Payment), &'static str> {
    verify_callback(
        raw(form::encode(fields).as_bytes()),
        Some(&callback_order()),
        Some("Order-7_a"),
        &config(),
        fake_sign,
        <[u8]>::eq,
    )
}

#[test]
fn verified_event_requires_the_routed_order_and_known_transaction() {
    let mut fields = callback_fields();
    resign(&mut fields);
    let query = form::encode(&fields);
    let check = |order: Option<&Order>, subject| {
        verify_callback(
            raw(query.as_bytes()),
            order,
            subject,
            &config(),
            fake_sign,
            <[u8]>::eq,
        )
    };
    let mut order = callback_order();
    assert_eq!(check(None, None).unwrap_err(), "callback_order");
    assert_eq!(
        check(Some(&order), Some("wrong-subject")).unwrap_err(),
        "callback_identity"
    );
    order.wire_id = "wrong-wire".into();
    assert_eq!(check(Some(&order), None).unwrap_err(), "callback_identity");
    order.wire_id = "Order-7_a".into();
    order.upstream_id = Some("wrong-transaction".into());
    assert_eq!(check(Some(&order), None).unwrap_err(), "callback_identity");
    order.upstream_id = Some("T7".into());
    assert!(check(Some(&order), None).is_ok());
}

#[test]
fn verified_ack_uses_the_manifest_success_response() {
    let manifest =
        kaivo_upstream_sdk::json::object(include_bytes!("../../../trade/manifest.json")).unwrap();
    let ack = manifest
        .pointer(&format!("/callback/acks/{}", crate::CALLBACK_ACK))
        .unwrap();
    assert_eq!(ack.pointer("/status").unwrap().raw(), b"200");
    assert_eq!(
        ack.pointer("/content_type").unwrap().string(),
        Some("text/plain")
    );
    assert_eq!(ack.pointer("/body").unwrap().string(), Some("success"));
}

// An in-memory stand-in binds each test signature to the exact supplied bytes.
fn fake_sign(bytes: Vec<u8>) -> String {
    let mut hasher = DefaultHasher::new();
    bytes.hash(&mut hasher);
    format!("{:032x}", hasher.finish())
}

fn callback_fields() -> form::Values {
    form::parse(b"type=wxpay&pid=42&trade_no=T7&out_trade_no=Order-7_a&name=Tea+%E8%8C%B6&money=1.50&trade_status=TRADE_SUCCESS&sign_type=MD5").unwrap()
}

fn resign(fields: &mut form::Values) {
    let signature = fake_sign(canonical(fields));
    set(fields, b"sign", signature.as_bytes());
}

#[test]
fn verified_callback_uses_signed_identity_and_money() {
    for (method, param) in [
        ("wxpay", None),
        ("alipay", Some("")),
        ("wxpay", Some("context")),
    ] {
        let mut fields = callback_fields();
        set(&mut fields, b"type", method.as_bytes());
        if let Some(p) = param {
            set(&mut fields, b"param", p.as_bytes());
        }
        set(&mut fields, b"extra", b"covered");
        let param_field = if param == Some("context") {
            "param=context&"
        } else {
            ""
        };
        let expected = format!(
            "extra=covered&money=1.50&name=Tea 茶&out_trade_no=Order-7_a&{param_field}pid=42&trade_no=T7&trade_status=TRADE_SUCCESS&type={method}"
        );
        set(
            &mut fields,
            b"sign",
            fake_sign(expected.into_bytes()).as_bytes(),
        );
        let (event_id, c) = verify(&fields).unwrap();
        assert_eq!(event_id, "T7");
        assert_eq!(c.upstream_id.as_deref(), Some("T7"));
        assert_eq!(c.order_id, "host-order");
        assert_eq!(c.money.amount, "150");
        assert_eq!(c.money.currency, "CNY");
        assert_eq!(c.status, "paid");
        assert_eq!(c.binding, "order-id");
        assert!(
            c.paid_at.is_none()
                && c.expires_at.is_none()
                && c.instruction.is_none()
                && c.movements.is_empty()
        );
        set(&mut fields, b"extra", b"changed");
        assert_eq!(verify(&fields).unwrap_err(), "callback_signature");
    }
}

#[test]
fn verify_requires_every_mandatory_field_and_a_valid_order_id() {
    let mut all = callback_fields();
    resign(&mut all);
    for key in all.keys() {
        let mut fields = all.clone();
        fields.remove(key);
        assert_eq!(verify(&fields).unwrap_err(), "callback_field");
        set(&mut fields, key, b"");
        assert_eq!(verify(&fields).unwrap_err(), "callback_field");
    }
    set(&mut all, b"out_trade_no", b"bad id");
    assert_eq!(verify(&all).unwrap_err(), "callback_query");
}

#[test]
fn verify_checks_signature_syntax_and_value_before_business_fields() {
    let mut fields = callback_fields();
    resign(&mut fields);
    set(&mut fields, b"pid", b"other");
    assert_eq!(verify(&fields).unwrap_err(), "callback_signature");
    for (key, bad) in [
        ("sign", "a".repeat(31)),
        ("sign", "a".repeat(33)),
        ("sign", "A".repeat(32)),
        ("sign", "g".repeat(32)),
        ("sign_type", "md5".into()),
    ] {
        let mut invalid = fields.clone();
        set(&mut invalid, key.as_bytes(), bad.as_bytes());
        assert_eq!(
            verify_callback(
                raw(form::encode(&invalid).as_bytes()),
                Some(&callback_order()),
                None,
                &config(),
                |_| panic!("signed malformed input"),
                |_, _| panic!(),
            )
            .unwrap_err(),
            "callback_signature",
        );
    }
}

#[test]
fn verify_classifies_signed_business_errors() {
    for (key, bad, code) in [
        ("pid", "43", "callback_identity"),
        ("trade_status", "PENDING", "callback_status"),
        ("type", "card", "callback_type"),
        ("money", "0", "callback_amount"),
        ("money", "92233720368547758.08", "callback_amount"),
    ] {
        let mut fields = callback_fields();
        set(&mut fields, key.as_bytes(), bad.as_bytes());
        resign(&mut fields);
        assert_eq!(verify(&fields).unwrap_err(), code);
    }
}
