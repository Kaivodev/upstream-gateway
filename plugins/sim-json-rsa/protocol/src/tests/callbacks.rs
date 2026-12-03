use super::*;
use kaivo_upstream_sdk::encoding::base64_decode;

const EVENT: &str = r#"{"status":"paid","order_id":"fake-wire/order","upstream_id":"fake-upstream","amount":25,"sequence":1,"currency":"CNY","event_id":"fake-event","account_id":"fake/acct +","paid_at":"ignored"}"#;

fn raw<'a>(body: &'a [u8], headers: &'a [(String, Vec<String>)]) -> Inbound<'a> {
    Inbound {
        body,
        headers,
        method: "POST",
        raw_query: b"",
    }
}
fn header() -> [(String, Vec<String>); 1] {
    [("x-SiGnAtUrE".into(), vec!["ZmFrZQ==".into()])]
}

fn verify(
    raw: Inbound<'_>,
    order: Option<&Order>,
    subject: Option<&str>,
) -> Result<(String, Payment), &'static str> {
    verify_callback(
        raw,
        order,
        subject,
        Some(ACCOUNT),
        "upstream_public",
        |key, body, sig| {
            assert_eq!(key, "upstream_public");
            assert_eq!(body, raw.body);
            sig == b"fake"
        },
    )
}

#[test]
fn route_requires_post_empty_query_and_a_nonempty_order() {
    let headers = header();
    let inbound = |body| raw(body, &headers);
    let event = inbound(EVENT.as_bytes());
    assert_eq!(route_callback(event), Ok("fake-wire/order".into()));
    for bad in [
        Inbound {
            method: "GET",
            ..event
        },
        Inbound {
            raw_query: b"x",
            ..event
        },
    ] {
        assert_eq!(route_callback(bad), Err("route_input"));
        assert_eq!(verify(bad, None, None).unwrap_err(), "callback_input");
    }
    for body in [
        b"{}".as_slice(),
        br#"{"order_id":""}"#,
        br#"{"order_id":null}"#,
        br#"{"order_id":5}"#,
        br#"{"order_id":"ok","sequence":"1"}"#,
        br#"{"sequence":0,"sequence":1}"#,
        br#"{"Order_id":"no"}"#,
    ] {
        assert_eq!(route_callback(inbound(body)), Err("route_json"));
    }
}

#[test]
fn verification_binds_the_subject_order_and_observed_upstream_id() {
    let mut order = order();
    let headers = header();
    let raw = |body| raw(body, &headers);
    let inbound = raw(EVENT.as_bytes());
    for subject in [Some(order.wire_id.as_str()), None] {
        let (id, p) = verify(inbound, Some(&order), subject).unwrap();
        assert_eq!(id, "fake-event");
        assert_eq!(p.order_id, order.order_id);
        assert_eq!(p.binding, "order-id");
        assert_eq!(p.status, "paid");
        assert_eq!(p.upstream_id.as_deref(), Some("fake-upstream"));
        assert_eq!(
            (p.money.amount.as_str(), p.money.currency.as_str()),
            ("25", "CNY")
        );
        assert!(p.paid_at.is_none() && p.instruction.is_none() && p.expires_at.is_none());
    }
    assert_eq!(verify(inbound, None, None).unwrap_err(), "callback_order");
    assert_eq!(
        verify(inbound, Some(&order), Some("fake-other")).unwrap_err(),
        "callback_identity"
    );
    order.wire_id = "fake-other".into();
    assert_eq!(
        verify(inbound, Some(&order), None).unwrap_err(),
        "callback_identity"
    );
    order.wire_id = "fake-wire/order".into();
    order.upstream_id = Some("fake-other".into());
    assert_eq!(
        verify(inbound, Some(&order), None).unwrap_err(),
        "callback_identity"
    );
    order.upstream_id = Some("fake-upstream".into());
    assert!(verify(inbound, Some(&order), None).is_ok());
}

#[test]
fn only_a_paid_or_unknown_event_may_carry_a_payment_time() {
    let order = order();
    let headers = header();
    for status in ["pending", "closed", "failed", "unknown"] {
        let body = EVENT.replace(r#""status":"paid""#, &format!(r#""status":"{status}""#));
        let timed = verify(raw(body.as_bytes(), &headers), Some(&order), None);
        if status == "unknown" {
            assert_eq!(timed.unwrap().1.status, "unknown");
        } else {
            assert_eq!(timed.unwrap_err(), "callback_status");
        }
        let body = body.replace(r#","paid_at":"ignored""#, "");
        assert!(verify(raw(body.as_bytes(), &headers), Some(&order), None).is_ok());
    }
}

#[test]
fn callback_requires_a_nonempty_upstream_id() {
    let mut order = order();
    let headers = header();
    for known in [None, Some("fake-upstream".into())] {
        order.upstream_id = known;
        for body in [
            EVENT.replace(r#""upstream_id":"fake-upstream","#, ""),
            EVENT.replace("fake-upstream", ""),
        ] {
            assert_eq!(
                verify(raw(body.as_bytes(), &headers), Some(&order), None).unwrap_err(),
                "callback_identity"
            );
        }
    }
}

#[test]
fn verifies_fields_and_amounts_in_protocol_order() {
    let headers = header();
    let order = order();
    for (old, new, code) in [
        (r#""sequence":1"#, r#""sequence":null"#, "callback_identity"),
        (r#""amount":25"#, r#""amount":0"#, "callback_identity"),
        (r#""amount":25"#, r#""amount":1.5"#, "callback_json"),
        ("CNY", "USD", "callback_identity"),
        ("fake-event", "", "callback_identity"),
        ("fake/acct", "wrong", "callback_identity"),
        ("paid\"", "bogus\"", "callback_status"),
        ("paid_at", "unexpected", "callback_json"),
    ] {
        let body = EVENT.replace(old, new);
        assert_eq!(
            verify(raw(body.as_bytes(), &headers), Some(&order), None).unwrap_err(),
            code
        );
    }
    let inbound = raw(EVENT.as_bytes(), &headers);
    assert_eq!(
        verify_callback(
            inbound,
            Some(&order),
            None,
            None,
            "upstream_public",
            |_, _, _| panic!("verified without config")
        )
        .unwrap_err(),
        "config"
    );
}

#[test]
fn callback_header_multiplicity_and_event_schema() {
    let order = order();
    for headers in [
        vec![],
        vec![("X-Signature".into(), vec![])],
        vec![(
            "X-Signature".into(),
            vec!["ZmFrZQ==".into(), "ZmFrZQ==".into()],
        )],
        vec![
            header()[0].clone(),
            ("X-Signature".into(), vec!["ZmFrZQ==".into()]),
        ],
        vec![("other".into(), vec!["ZmFrZQ==".into()])],
    ] {
        let r = raw(b"invalid JSON", &headers);
        assert_eq!(
            verify_callback(
                r,
                None,
                None,
                Some(ACCOUNT),
                "upstream_public",
                |_, _, _| panic!("invalid header reached RSA")
            )
            .unwrap_err(),
            "callback_signature"
        );
    }
    let headers = vec![
        ("unrelated".into(), vec!["ignored".into()]),
        header()[0].clone(),
        ("X-Signature".into(), vec![]),
    ];
    assert!(verify(raw(EVENT.as_bytes(), &headers), Some(&order), None).is_ok());
    for body in [
        br#"{"order_id":"ok","sequence":"1"}"#.as_slice(),
        br#"{"sequence":0,"sequence":1}"#,
        br#"{"Order_id":"no"}"#,
    ] {
        assert_eq!(
            verify(raw(body, &headers), None, None).unwrap_err(),
            "callback_json"
        );
    }
    assert_eq!(
        verify_callback(
            raw(b"invalid JSON", &headers),
            None,
            None,
            Some(ACCOUNT),
            "upstream_public",
            |_, _, _| false
        )
        .unwrap_err(),
        "callback_signature"
    );
}

#[test]
fn standard_padded_base64_is_decoded_before_rsa() {
    for (encoded, bytes) in [
        (b"".as_slice(), b"".as_slice()),
        (b"Zg==", b"f"),
        (b"Zm8=", b"fo"),
        (b"Zm9v", b"foo"),
        (b"+/8=", b"\xfb\xff"),
    ] {
        assert_eq!(base64_decode(encoded).as_deref(), Some(bytes));
    }
    for bad in [
        "Z", "Zg", "Zg=", "Zg===", "Zg==Zg==", "Zh==", "Zm9=", "-w==", "_w==", "=g==", "Z===",
        "Zg=A", "Zm 8", "Zm8=\n", "é==",
    ] {
        assert!(base64_decode(bad.as_bytes()).is_none(), "{bad:?}");
        let headers = vec![("X-Signature".into(), vec![bad.into()])];
        assert_eq!(
            verify_callback(
                raw(EVENT.as_bytes(), &headers),
                None,
                None,
                Some(ACCOUNT),
                "upstream_public",
                |_, _, _| panic!("invalid Base64 reached RSA")
            )
            .unwrap_err(),
            "callback_signature"
        );
    }
}

#[test]
fn normalizes_go_strings_only_after_verifying_the_original_bytes() {
    let body = EVENT.replace("fake-event", r"fake-\ud800");
    let headers = header();
    let (id, _) = verify(raw(body.as_bytes(), &headers), Some(&order()), None).unwrap();
    assert_eq!(id, "fake-�");
}
