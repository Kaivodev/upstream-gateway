use super::*;
use crate::callback::{self, Event, Inbound, Input};

const EVENT: &str = "fake-event";
fn raw<'a>(body: &'a str, headers: &'a Headers) -> Inbound<'a> {
    Inbound {
        method: "POST",
        raw_query: b"out_trade_no=ignored&sign=ignored",
        headers,
        body: body.as_bytes(),
    }
}
fn input<'a>(body: &'a str, headers: &'a Headers, order: &'a Order) -> Input<'a> {
    Input {
        raw: raw(body, headers),
        kind: "order",
        wire_id: Some(&order.wire_id),
        order: Some(order),
    }
}
fn event_fields(status: &str, extras: &[(&str, &str)]) -> BTreeMap<String, String> {
    let mut params: BTreeMap<_, _> = [
        ("notify_id", EVENT),
        ("app_id", APP),
        ("seller_id", SELLER),
        ("out_trade_no", WIRE),
        ("trade_status", status),
        ("trade_no", TX),
        ("total_amount", "1.50"),
    ]
    .into_iter()
    .map(|(k, v)| (k.into(), v.into()))
    .collect();
    params.extend(extras.iter().map(|(k, v)| (k.to_string(), v.to_string())));
    params
}
// Simple ASCII field values here. The independent byte vector below also covers escaping.
fn sample(fields: BTreeMap<String, String>) -> (String, String) {
    let message = fields
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    let body = format!(
        "sign_type=RSA2&sign=ZmFrZS1zaWduYXR1cmU%3D&{}",
        message.replace(' ', "+")
    );
    (message, body)
}

#[test]
fn route_uses_only_post_body_and_rejects_duplicate_or_invalid_fields() {
    let h = vec![];
    for (body, reference) in [
        (
            "trade_no=fake-ref&out_trade_no=fake-order",
            Some("fake-ref"),
        ),
        ("out_trade_no=fake-order", None),
    ] {
        let subject = callback::route(&raw(body, &h)).unwrap();
        assert_eq!(subject.wire_id, "fake-order");
        assert_eq!(subject.reference.as_deref(), reference);
    }
    for body in [
        "",
        "out_trade_no=",
        "trade_no=other",
        "out_trade_no=a&out_trade_no=a",
        "out_trade_no=a&x=1&%78=2",
        "out_trade_no=a%XX",
        "out_trade_no=a&x=;",
        "out_trade_no=%ff",
        "out_trade_no=a&=x",
    ] {
        assert_eq!(callback::route(&raw(body, &h)).err(), Some("malformed"));
    }
    assert_eq!(
        callback::route(&Inbound {
            method: "GET",
            ..raw("out_trade_no=fake", &h)
        })
        .err(),
        Some("malformed")
    );
}

#[test]
fn certificate_mode_notification_verifies_exact_decoded_bytes_without_a_key_id() {
    let body = format!(
        "trade_status=TRADE_SUCCESS&trade_no=fake-trade&total_amount=1.51&subject=Fake+%2B+%E9%9B%AA%26x&empty=&sign_type=RSA2&sign=ZmFrZS1zaWduYXR1cmU%3D&seller_id={SELLER}&out_trade_no={WIRE}&notify_time=1970-01-01+08%3A00%3A03&notify_id=fake-event&gmt_payment=1970-01-01+08%3A00%3A01&app_id={APP}"
    );
    let expected = format!(
        "app_id={APP}&gmt_payment=1970-01-01 08:00:01&notify_id=fake-event&notify_time=1970-01-01 08:00:03&out_trade_no={WIRE}&seller_id={SELLER}&subject=Fake + 雪&x&total_amount=1.51&trade_no=fake-trade&trade_status=TRADE_SUCCESS"
    );
    let cfg = config(
        Role::Trade,
        &[
            ("cert_mode", "true"),
            ("app_cert_sn", "fake-app"),
            ("alipay_root_cert_sn", "fake-root"),
        ],
    );
    let fake = Fake::verifying(&expected, "secondary");
    let order = order();
    let api = Gateway {
        now: (2_000_000_000, 0),
        ..api(&cfg, &fake)
    };
    let Event::Payment {
        event_id,
        occurred_at,
        payment,
    } = callback::verify(&api, &input(&body, &vec![], &order)).unwrap();
    assert_eq!(event_id, EVENT);
    assert_eq!(occurred_at.map(timestamp), Some((3, 0)));
    assert_eq!(payment.paid_at.map(timestamp), Some((1, 0)));
    assert_eq!(
        (
            payment.status.as_str(),
            payment.binding.as_str(),
            payment.money.amount.as_str(),
            payment.upstream_id.as_deref()
        ),
        ("paid", "order-id", "151", Some(TX))
    );
    assert!(payment.instruction.is_none());
    assert_eq!(callback::ACK, "success");
    assert_eq!(fake.verify_calls.take(), [None]);
    assert_eq!(
        callback::verify(&api, &input(&body.replace("%2B", "%2D"), &vec![], &order)).unwrap_err(),
        "signature_error"
    );
}

#[test]
fn verification_reparses_and_authenticates_before_using_identity() {
    let (msg, body) = sample(event_fields("TRADE_SUCCESS", &[]));
    let cfg = config(Role::Trade, &[]);
    let order = order();
    let h = vec![];
    let fake = Fake::verifying(&msg, "primary");
    let api = api(&cfg, &fake);
    for (bad, code) in [
        (format!("{body}&%61pp_id=bad"), "malformed"),
        (format!("{body}&sign=fake"), "malformed"),
        (format!("{body}&x=%z"), "malformed"),
        (
            body.replace("sign=ZmFrZS1zaWduYXR1cmU%3D&", ""),
            "signature_error",
        ),
        (
            body.replace("ZmFrZS1zaWduYXR1cmU%3D", ""),
            "signature_error",
        ),
        (
            body.replace("ZmFrZS1zaWduYXR1cmU%3D", "Zh%3D%3D"),
            "signature_error",
        ),
    ] {
        assert_eq!(
            callback::verify(&api, &input(&bad, &h, &order)).unwrap_err(),
            code
        );
    }
    assert!(fake.verify_calls.take().is_empty());
    for bad in [
        body.replace("ZmFrZS1zaWduYXR1cmU%3D", "Zm8%3D"),
        body.replace(APP, READ_APP),
    ] {
        assert_eq!(
            callback::verify(&api, &input(&bad, &h, &order)).unwrap_err(),
            "signature_error"
        );
        assert_eq!(fake.verify_calls.take(), [None]);
    }
    for (key, value) in [
        ("app_id", Some(READ_APP)),
        ("app_id", None),
        ("seller_id", Some(APP)),
        ("out_trade_no", Some(REFUND_WIRE)),
        ("notify_id", None),
        ("notify_time", Some("invalid")),
        ("total_amount", Some("1.005")),
        ("trade_no", None),
    ] {
        let mut fields = event_fields("TRADE_SUCCESS", &[]);
        fields.remove(key);
        if let Some(v) = value {
            fields.insert(key.into(), v.into());
        }
        let (msg, body) = sample(fields);
        let fake = Fake::verifying(&msg, "primary");
        let err =
            callback::verify(&super::api(&cfg, &fake), &input(&body, &h, &order)).unwrap_err();
        assert_eq!(
            err,
            if matches!(key, "app_id" | "seller_id" | "out_trade_no") {
                "identity_mismatch"
            } else {
                "malformed"
            }
        );
    }
    for (kind, id, matched) in [
        ("refund", Some(WIRE), Some(&order)),
        ("order", None, Some(&order)),
        ("order", Some(REFUND_WIRE), Some(&order)),
        ("order", Some(WIRE), None),
    ] {
        assert_eq!(
            callback::verify(
                &api,
                &Input {
                    kind,
                    wire_id: id,
                    order: matched,
                    raw: raw(&body, &h)
                }
            )
            .unwrap_err(),
            "identity_mismatch"
        );
    }
    let mut other = order.clone();
    other.wire_id = REFUND_WIRE.into();
    assert_eq!(
        callback::verify(
            &api,
            &Input {
                order: Some(&other),
                ..input(&body, &h, &order)
            }
        )
        .unwrap_err(),
        "identity_mismatch"
    );
}

#[test]
fn callbacks_report_partial_and_full_refunds_and_unpaid_close() {
    let cfg = config(Role::Trade, &[]);
    let order = order();
    let h = vec![];
    for (state, extra, now, status, returned) in [
        (
            "TRADE_SUCCESS",
            vec![
                ("refund_fee", "0.25"),
                ("gmt_payment", "1970-01-01 08:00:05"),
            ],
            NOW,
            "unknown",
            Some("25"),
        ),
        (
            "TRADE_SUCCESS",
            vec![("refund_fee", "0.00")],
            NOW,
            "paid",
            None,
        ),
        (
            "TRADE_CLOSED",
            vec![
                ("gmt_payment", "1970-01-01 08:00:05"),
                ("refund_fee", "1.50"),
            ],
            NOW,
            "reversed",
            Some("150"),
        ),
        ("TRADE_CLOSED", vec![], (10800, 122), "pending", None),
        ("TRADE_CLOSED", vec![], (10800, 123), "closed", None),
        ("TRADE_FINISHED", vec![], NOW, "paid", None),
        ("WAIT_BUYER_PAY", vec![], NOW, "pending", None),
        ("OTHER", vec![], NOW, "unknown", None),
    ] {
        let (msg, body) = sample(event_fields(state, &extra));
        let fake = Fake::verifying(&msg, "primary");
        let api = Gateway {
            now,
            ..api(&cfg, &fake)
        };
        let Event::Payment {
            payment,
            event_id,
            occurred_at,
        } = callback::verify(&api, &input(&body, &h, &order)).unwrap();
        assert_eq!(payment.status, status);
        assert_eq!(event_id, EVENT);
        assert!(occurred_at.is_none());
        assert_eq!(payment.paid_at.map(timestamp), returned.map(|_| (5, 0)));
        if let Some(amount) = returned {
            check_movements(&payment, "150", amount);
        } else {
            assert!(payment.movements.is_empty());
        }
        assert!(payment.instruction.is_none());
    }
}

#[test]
fn positive_receipt_without_notification_payment_time_cannot_establish_unpaid_closure() {
    let cfg = config(Role::Trade, &[]);
    let (msg, body) = sample(event_fields("TRADE_CLOSED", &[("receipt_amount", "1.50")]));
    let fake = Fake::verifying(&msg, "primary");
    for now in [(10800, 122), (10800, 123)] {
        let api = Gateway {
            now,
            ..api(&cfg, &fake)
        };
        let Event::Payment { payment, .. } =
            callback::verify(&api, &input(&body, &vec![], &order())).unwrap();
        assert_eq!(payment.status, "unknown");
        assert!(payment.paid_at.is_none() && payment.movements.is_empty());
    }
}

#[test]
fn signed_notifications_require_all_identities_and_the_total_even_when_pending() {
    let cfg = config(Role::Trade, &[]);
    let order = Order {
        upstream_id: Some(TX.into()),
        ..order()
    };
    for (key, diagnostic) in [
        ("total_amount", "malformed"),
        ("seller_id", "identity_mismatch"),
        ("trade_no", "malformed"),
        ("out_trade_no", "malformed"),
        ("app_id", "identity_mismatch"),
    ] {
        let mut fields = event_fields("WAIT_BUYER_PAY", &[]);
        fields.remove(key);
        let (msg, body) = sample(fields);
        let fake = Fake::verifying(&msg, "primary");
        assert_eq!(
            callback::verify(&api(&cfg, &fake), &input(&body, &vec![], &order)).unwrap_err(),
            diagnostic,
            "{key}"
        );
    }
}

#[test]
fn notification_trade_number_must_match_the_known_trade() {
    let cfg = config(Role::Trade, &[]);
    let order = Order {
        upstream_id: Some("other-trade".into()),
        ..order()
    };
    let (msg, body) = sample(event_fields("WAIT_BUYER_PAY", &[]));
    let fake = Fake::verifying(&msg, "primary");
    assert_eq!(
        callback::verify(&api(&cfg, &fake), &input(&body, &vec![], &order)).unwrap_err(),
        "identity_mismatch"
    );
}

#[test]
fn closed_notification_needs_a_bounded_refund_fee_for_movements() {
    let cfg = config(Role::Trade, &[]);
    for (fee, status, movement) in [
        (None, "unknown", None),
        (Some("0.00"), "unknown", None),
        (Some("0.25"), "unknown", Some("25")),
        (Some("1.50"), "reversed", Some("150")),
        (Some("1.51"), "unknown", None),
    ] {
        let mut fields = event_fields("TRADE_CLOSED", &[("gmt_payment", "1970-01-01 08:00:01")]);
        if let Some(fee) = fee {
            fields.insert("refund_fee".into(), fee.into());
        }
        let (msg, body) = sample(fields);
        let fake = Fake::verifying(&msg, "primary");
        let Event::Payment { payment, .. } =
            callback::verify(&api(&cfg, &fake), &input(&body, &vec![], &order())).unwrap();
        assert_eq!(payment.status, status);
        assert_eq!(payment.paid_at.map(timestamp), Some((1, 0)));
        if let Some(refund) = movement {
            check_movements(&payment, "150", refund);
        } else {
            assert!(payment.movements.is_empty());
        }
    }
}

#[test]
fn trade_manifest_disallows_unsigned_callback_queries() {
    let manifest =
        kaivo_upstream_sdk::json::object(include_bytes!("../../../trade/manifest.json")).unwrap();
    assert_eq!(
        manifest
            .pointer("/callback/allow_query")
            .and_then(|v| v.as_bool()),
        Some(false)
    );
}
