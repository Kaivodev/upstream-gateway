use super::*;
use kaivo_upstream_sdk::json::object;

const SIGNATURE: &str = "ZmFrZQ==";

fn signer<'a>(expected_key: &'a str, bytes: &'a [u8]) -> impl FnOnce(&str, &[u8]) -> String + 'a {
    move |key, body| {
        assert_eq!(key, expected_key);
        assert_eq!(body, bytes);
        SIGNATURE.into()
    }
}
fn check<T>(step: Step<T>, target: &str, bytes: &[u8]) {
    let Step::Request(r) = step else {
        panic!("expected request");
    };
    assert_eq!(r.transport, "http");
    assert_eq!(r.endpoint, "api");
    assert_eq!(r.method, "POST");
    assert_eq!(r.target, target);
    assert_eq!(
        r.headers,
        vec![
            ("Content-Type".into(), vec!["application/json".into()]),
            ("X-Signature".into(), vec![SIGNATURE.into()])
        ]
    );
    assert_eq!(r.body, bytes);
    assert!(object(&r.body).is_some());
}

#[test]
fn payment_request_bytes_and_role_keys() {
    let order = order();
    const QUERY: &[u8] =
        br#"{"account_id":"fake/acct +","operation":"query","order_id":"fake-wire/order"}"#;
    for (op, key, target, bytes) in [
        (CREATE, TRADE_KEY, "/api/fake%2Facct%20+/create", br#"{"account_id":"fake/acct +","operation":"create","order_id":"fake-wire/order","amount":375,"currency":"CNY","method":"fake pay","callback_url":"https://fake.invalid/cb?a=1\u0026b=2"}"#.as_slice()),
        (PaymentOp::Query, TRADE_KEY, "/api/fake%2Facct%20+/query", QUERY),
        (PaymentOp::VerifyQuery, VERIFY_KEY, "/api/fake%2Facct%20+/query", QUERY),
        (PaymentOp::Close, TRADE_KEY, "/api/fake%2Facct%20+/close", br#"{"account_id":"fake/acct +","operation":"close","order_id":"fake-wire/order"}"#),
    ] {
        check(payment(op, &order, &[], Some(ACCOUNT), key, signer(key, bytes)).unwrap(), target, bytes);
    }
}

#[test]
fn refund_request_bytes_and_role_keys() {
    let order = order();
    const QUERY: &[u8] = br#"{"account_id":"fake/acct +","operation":"refund-query","order_id":"fake-wire/order","refund_id":"fake-wire+refund"}"#;
    for (op, key, target, bytes) in [
        (RefundOp::Create, TRADE_KEY, "/api/fake%2Facct%20+/refund", br#"{"account_id":"fake/acct +","operation":"refund","order_id":"fake-wire/order","amount":25,"currency":"CNY","refund_id":"fake-wire+refund"}"#.as_slice()),
        (RefundOp::Query, TRADE_KEY, "/api/fake%2Facct%20+/refund-query", QUERY),
        (RefundOp::Query, VERIFY_KEY, "/api/fake%2Facct%20+/refund-query", QUERY),
    ] {
        check(refund(op, refund_input(&order, &money("25")), &[], Some(ACCOUNT), key, signer(key, bytes)).unwrap(), target, bytes);
    }
}

#[test]
fn refuses_missing_config_callback_url_and_extra_responses() {
    let order = order();
    let sign = |_: &str, _: &[u8]| panic!("unexpected signing");
    let input = || refund_input(&order, &order.money);
    failed(
        payment(CREATE, &order, &[], None, TRADE_KEY, sign).unwrap_err(),
        "config",
    );
    failed(
        refund(RefundOp::Query, input(), &[], None, VERIFY_KEY, sign).unwrap_err(),
        "config",
    );
    failed(
        payment(
            PaymentOp::Create {
                method: "alipay",
                callback_url: None,
            },
            &order,
            &[],
            Some(ACCOUNT),
            TRADE_KEY,
            sign,
        )
        .unwrap_err(),
        "callback_url",
    );
    let responses = [reply(200, b""), reply(200, b"")];
    failed(
        payment(
            PaymentOp::Query,
            &order,
            &responses,
            Some(ACCOUNT),
            TRADE_KEY,
            sign,
        )
        .unwrap_err(),
        "response_count",
    );
    failed(
        refund(
            RefundOp::Create,
            input(),
            &responses,
            Some(ACCOUNT),
            TRADE_KEY,
            sign,
        )
        .unwrap_err(),
        "response_count",
    );
}

#[test]
fn only_positive_canonical_cny_minor_units_fit_on_the_wire() {
    let mut order = order();
    for (amount, currency) in [
        ("0", "CNY"),
        ("1", "USD"),
        ("01", "CNY"),
        ("-1", "CNY"),
        ("+1", "CNY"),
        ("", "CNY"),
        ("1.0", "CNY"),
        ("9223372036854775808", "CNY"),
        (" 1", "CNY"),
    ] {
        order.money = Money {
            amount: amount.into(),
            currency: currency.into(),
        };
        let sign = |_: &str, _: &[u8]| panic!("unexpected signing");
        failed(
            payment(CREATE, &order, &[], Some(ACCOUNT), TRADE_KEY, sign).unwrap_err(),
            "amount",
        );
        failed(
            refund(
                RefundOp::Create,
                refund_input(&order, &order.money),
                &[],
                Some(ACCOUNT),
                TRADE_KEY,
                sign,
            )
            .unwrap_err(),
            "amount",
        );
    }
    order.money = money("9223372036854775807");
    assert!(
        payment(CREATE, &order, &[], Some(ACCOUNT), TRADE_KEY, |_, _| {
            SIGNATURE.into()
        })
        .is_ok()
    );
}
