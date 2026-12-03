use super::*;

fn assert_wire<T>(
    c: &Call<Fake>,
    out: Outcome<T>,
    method: &str,
    target: &str,
    body: &str,
    role: Role,
) {
    let Step::Request(req) = out.unwrap() else {
        panic!("expected request");
    };
    assert_eq!(
        (req.transport.as_str(), req.endpoint.as_str()),
        ("http", "api")
    );
    assert_eq!(
        (
            req.method.as_str(),
            req.target.as_str(),
            req.body.as_slice()
        ),
        (method, target, body.as_bytes())
    );
    let (key, serial) = match role {
        Role::Trade => ("merchant_private_key", "FA0001"),
        Role::Verify => ("query_private_key", "FA0002"),
    };
    let expected =
        format!("{method}\n{target}\n1704067200\n000102030405060708090A0B0C0D0E0F\n{body}\n");
    assert_eq!(
        c.crypto.signed.take(),
        [(key.to_owned(), expected.into_bytes())]
    );
    let mut headers = vec![
        header(
            "Authorization",
            &format!(
                "WECHATPAY2-SHA256-RSA2048 mchid=\"00000001\",nonce_str=\"000102030405060708090A0B0C0D0E0F\",signature=\"ZmFrZS1zaWduYXR1cmU=\",timestamp=\"1704067200\",serial_no=\"{serial}\""
            ),
        ),
        header("Accept", "application/json"),
        header("User-Agent", "kaivo-upstream-gateway"),
    ];
    if !body.is_empty() {
        headers.push(header("Content-Type", "application/json"));
    }
    assert_eq!(req.headers, headers);
}

#[test]
fn signs_exact_native_create_with_optional_deadline_and_escaped_description() {
    let c = call(Role::Trade);
    let mut o = order();
    let body = r#"{"appid":"wx0000000000000000","mchid":"00000001","description":"Fake \"item\"\u000a","out_trade_no":"00000000000000000000000000000001","notify_url":"https://merchant.invalid/callback/fake","amount":{"total":150,"currency":"CNY"}}"#;
    assert_wire(
        &c,
        c.create_payment(sale(&o), &[]),
        "POST",
        "/v3/pay/transactions/native",
        body,
        Role::Trade,
    );
    o.pay_before = Some(utc((TS + 20 * 3600, 987_654_321)));
    assert_wire(
        &c,
        c.create_payment(sale(&o), &[]),
        "POST",
        "/v3/pay/transactions/native",
        &body.replace(
            r#","notify_url""#,
            r#","time_expire":"2024-01-02T04:00:00+08:00","notify_url""#,
        ),
        Role::Trade,
    );
}

#[test]
fn signs_exact_queries_with_role_specific_keys_and_empty_get_bodies() {
    let o = order();
    for role in [Role::Trade, Role::Verify] {
        let c = call(role);
        assert_wire(
            &c,
            c.query_payment(&o, &[]),
            "GET",
            "/v3/pay/transactions/out-trade-no/00000000000000000000000000000001?mchid=00000001",
            "",
            role,
        );
        let money = fen("50");
        let mut input = refund_input(&o, &money);
        input.wire_refund_id = "00000001|*";
        assert_wire(
            &c,
            c.query_refund(input, &[]),
            "GET",
            "/v3/refund/domestic/refunds/00000001%7C%2A",
            "",
            role,
        );
    }
}

#[test]
fn signs_exact_close_and_refund_with_optional_reason() {
    let c = call(Role::Trade);
    let o = order();
    assert_wire(
        &c,
        c.close_payment(&o, &[]),
        "POST",
        "/v3/pay/transactions/out-trade-no/00000000000000000000000000000001/close",
        r#"{"mchid":"00000001"}"#,
        Role::Trade,
    );
    let money = fen("50");
    let body = r#"{"out_trade_no":"00000000000000000000000000000001","out_refund_no":"00000000-0000-0000-0000-000000000002","amount":{"refund":50,"total":150,"currency":"CNY"}}"#;
    for reason in [None, Some("Fake \"reason\"")] {
        let expected = if reason.is_some() {
            body.replace(r#","amount""#, r#","reason":"Fake \"reason\"","amount""#)
        } else {
            body.into()
        };
        assert_wire(
            &c,
            c.create_refund(refund_input(&o, &money), reason, &[]),
            "POST",
            "/v3/refund/domestic/refunds",
            &expected,
            Role::Trade,
        );
    }
}

#[test]
fn notify_url_rejects_only_query_or_fragment_before_signing() {
    // The host or owner configuration owns the callback scheme, whatever the gateway scheme.
    let o = order();
    for gateway in ["hTtPs://merchant.invalid", "HtTp://localhost:9080"] {
        let mut c = call(Role::Trade);
        c.config = Config::from_lookup(Role::Trade, |k| match k {
            "gateway" => Some(gateway.into()),
            _ => setting(k),
        })
        .unwrap();
        for (url, allowed) in [
            (CALLBACK, true),
            ("HtTpS://merchant.invalid/Notify", true),
            ("hTtP://localhost/Notify", true),
            ("http://merchant.invalid/notify", true),
            ("https://merchant.invalid/notify?", false),
            ("https://merchant.invalid/notify?a=b", false),
            ("http://merchant.invalid/notify?a=b", false),
            ("https://merchant.invalid/notify#", false),
            ("https://merchant.invalid/notify#id", false),
        ] {
            let out = c.create_payment(
                Sale {
                    callback_url: Some(url),
                    ..sale(&o)
                },
                &[],
            );
            if allowed {
                let Ok(Step::Request(req)) = out else {
                    panic!("expected request for {url}")
                };
                assert_eq!(
                    json::object(&req.body)
                        .unwrap()
                        .pointer("/notify_url")
                        .unwrap()
                        .string(),
                    Some(url)
                );
                assert_eq!(c.crypto.signed.take().len(), 1);
            } else {
                assert_failure(out, "failed", "callback_url_invalid");
                assert!(c.crypto.signed.borrow().is_empty());
            }
        }
    }
}

#[test]
fn rejects_invalid_create_inputs_before_signing() {
    let c = call(Role::Trade);
    let mut o = order();
    for url in [None, Some("")] {
        assert_failure(
            c.create_payment(
                Sale {
                    callback_url: url,
                    ..sale(&o)
                },
                &[],
            ),
            "failed",
            "callback_url_required",
        );
    }
    assert_failure(
        c.create_payment(
            Sale {
                method: "other",
                ..sale(&o)
            },
            &[],
        ),
        "failed",
        "method_unsupported",
    );
    assert_failure(
        c.create_payment(
            Sale {
                intent: "hold",
                ..sale(&o)
            },
            &[],
        ),
        "failed",
        "intent_unsupported",
    );
    for bad in ["", "01", "-1", "+1", "1.0", "1e2", "9223372036854775808"] {
        o.money.amount = bad.into();
        assert_failure(c.create_payment(sale(&o), &[]), "failed", "input_amount");
    }
    assert!(c.crypto.signed.borrow().is_empty());
    for good in ["0", "9223372036854775807"] {
        o.money.amount = good.into();
        assert!(matches!(
            c.create_payment(sale(&o), &[]),
            Ok(Step::Request(_))
        ));
    }
}

#[test]
fn rejects_unsupported_currency_for_all_requests_and_both_refund_amounts() {
    let c = call(Role::Trade);
    let mut o = order();
    o.money.currency = "USD".into();
    assert_failure(c.query_payment(&o, &[]), "failed", "currency_unsupported");
    assert_failure(
        c.create_payment(sale(&o), &[]),
        "failed",
        "currency_unsupported",
    );
    assert_failure(c.close_payment(&o, &[]), "failed", "currency_unsupported");
    let o = order();
    let foreign = Money {
        amount: "50".into(),
        currency: "USD".into(),
    };
    for foreign_total in [false, true] {
        let input = || {
            if foreign_total {
                RefundInput {
                    total: &foreign,
                    ..refund_input(&o, &o.money)
                }
            } else {
                refund_input(&o, &foreign)
            }
        };
        assert_failure(
            c.create_refund(input(), None, &[]),
            "failed",
            "currency_unsupported",
        );
        assert_failure(
            c.query_refund(input(), &[]),
            "failed",
            "currency_unsupported",
        );
    }
    assert!(c.crypto.signed.borrow().is_empty());
}

#[test]
fn consumes_exactly_sixteen_bytes_for_uppercase_nonce() {
    assert_eq!(request_nonce(&(0..16).collect::<Vec<_>>()).unwrap(), NONCE);
    for len in [0, 15, 17] {
        assert!(request_nonce(&vec![0; len]).is_err());
    }
    let mut c = call(Role::Trade);
    for invalid in ["short".into(), NONCE.to_lowercase(), "G".repeat(32)] {
        c.nonce = invalid;
        assert_failure(c.close_payment(&order(), &[]), "failed", "nonce_invalid");
    }
}
