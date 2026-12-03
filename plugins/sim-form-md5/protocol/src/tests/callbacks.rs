use super::*;

const EVENT: &str = r#"status=paid&order_id=fake-wire%2forder&upstream_id=fake-upstream&sign=fake-digest&amount=25&sequence=1&currency=CNY&event_id=fake+event&account_id=fake%2Facct%20%2B&paid_at=ignored"#;
fn raw(body: &[u8]) -> Inbound<'_> {
    Inbound {
        body,
        method: "POST",
        raw_query: b"",
    }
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
        TRADE_KEY,
        |key, _| {
            assert_eq!(key, "shared");
            "fake-digest".into()
        },
        |a, b| a == b,
    )
}

#[test]
fn route_requires_post_empty_query_and_a_nonempty_order() {
    let inbound = |body| raw(body);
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
        assert_eq!(route_callback(bad), Err("route_form"));
        assert_eq!(verify(bad, None, None).unwrap_err(), "callback_form");
    }
    for body in [
        b"".as_slice(),
        b"order_id=",
        b"order_id=%FF",
        b"=x&order_id=fake",
        b"order_id=a&order_id=b",
        b"order_id=a&x=1&x=2",
        b"order_id=a;b",
        b"order_id=x&bad=%GG",
    ] {
        assert_eq!(route_callback(inbound(body)), Err("route_form"));
    }
}

#[test]
fn verification_binds_the_subject_order_and_observed_upstream_id() {
    let mut order = order();

    let raw = |body| raw(body);
    let inbound = raw(EVENT.as_bytes());
    for subject in [Some(order.wire_id.as_str()), None] {
        let (id, p) = verify(inbound, Some(&order), subject).unwrap();
        assert_eq!(id, "fake event");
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
fn callback_requires_a_nonempty_upstream_id() {
    let mut order = order();
    for known in [None, Some("fake-upstream".into())] {
        order.upstream_id = known;
        for body in [
            EVENT.replace("upstream_id=fake-upstream&", ""),
            EVENT.replace("fake-upstream", ""),
        ] {
            assert_eq!(
                verify(raw(body.as_bytes()), Some(&order), None).unwrap_err(),
                "callback_identity"
            );
        }
    }
}

#[test]
fn only_a_paid_or_unknown_event_may_carry_a_payment_time() {
    let order = order();
    for status in ["pending", "closed", "failed", "unknown"] {
        let body = EVENT.replace("status=paid", &format!("status={status}"));
        let timed = verify(raw(body.as_bytes()), Some(&order), None);
        if status == "unknown" {
            assert_eq!(timed.unwrap().1.status, "unknown");
        } else {
            assert_eq!(timed.unwrap_err(), "callback_status");
        }
        let body = body.replace("&paid_at=ignored", "");
        assert!(verify(raw(body.as_bytes()), Some(&order), None).is_ok());
    }
}

#[test]
fn verifies_fields_and_amounts_in_protocol_order() {
    let order = order();
    for (old, new, code) in [
        ("sequence=1", "sequence=01", "callback_amount"),
        ("amount=25", "amount=%2B25", "callback_amount"),
        ("amount=25", "amount=9223372036854775808", "callback_amount"),
        ("currency=CNY", "currency=USD", "callback_identity"),
        ("fake+event", "", "callback_identity"),
        ("fake%2Facct", "wrong", "callback_identity"),
        ("status=paid", "status=bogus", "callback_status"),
        ("paid_at=ignored", "unexpected=x", "callback_field"),
        ("sign=fake-digest", "sign=wrong", "callback_signature"),
        ("sign=fake-digest", "sign=x&sign=y", "callback_form"),
        ("sign=fake-digest", "sig=%ZZ", "callback_form"),
    ] {
        let body = EVENT.replace(old, new);
        assert_eq!(
            verify(raw(body.as_bytes()), Some(&order), None).unwrap_err(),
            code
        );
    }
    let inbound = raw(EVENT.as_bytes());
    assert_eq!(
        verify_callback(
            inbound,
            Some(&order),
            None,
            None,
            TRADE_KEY,
            |_, _| panic!("signed without config"),
            |_, _| false
        )
        .unwrap_err(),
        "config"
    );
}

#[test]
fn canonical_signature_covers_all_single_values_except_sign() {
    let order = order();
    let check = |body: &[u8], expected: &[u8], valid: bool| {
        verify_callback(
            raw(body),
            Some(&order),
            None,
            Some(ACCOUNT),
            TRADE_KEY,
            |key, bytes| {
                assert_eq!(key, "shared");
                assert_eq!(bytes, expected);
                "fake-digest".into()
            },
            |a, b| {
                assert_eq!(a, b"fake-digest");
                assert_eq!(b, b"fake-digest");
                valid
            },
        )
    };
    let canonical = b"account_id=fake%2Facct+%2B&amount=25&currency=CNY&event_id=fake+event&order_id=fake-wire%2Forder&paid_at=ignored&sequence=1&status=paid&upstream_id=fake-upstream";
    check(EVENT.as_bytes(), canonical, true).unwrap();
    let body = format!("{EVENT}&z=%ff");
    let expected = [canonical.as_slice(), b"&z=%FF"].concat();
    assert_eq!(
        check(body.as_bytes(), &expected, false).unwrap_err(),
        "callback_signature"
    );
    assert_eq!(
        check(body.as_bytes(), &expected, true).unwrap_err(),
        "callback_field"
    );
    assert!(route_callback(raw(body.as_bytes())).is_ok());
}
