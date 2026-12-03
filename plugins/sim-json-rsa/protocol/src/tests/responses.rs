use super::*;

const PAYMENT: &str = r#"{"result":"accepted","order":{"account_id":"fake/acct +","order_id":"fake-wire/order","upstream_id":"fake-upstream","amount":123,"currency":"CNY","status":"pending"},"refund":null}"#;
const REFUND: &str = r#"{"result":"accepted","refund":{"account_id":"fake/acct +","order_id":"fake-wire/order","refund_id":"fake-wire+refund","amount":25,"currency":"CNY","status":"success"},"order":null}"#;
const FAILED_REFUND: &str = r#"{"result":"rejected","code":"refund_failed","refund":{"account_id":"fake/acct +","order_id":"fake-wire/order","refund_id":"fake-wire+refund","amount":25,"currency":"CNY","status":"failed"}}"#;

fn pay(op: PaymentOp<'_>, order: &Order, http: u16, body: &[u8]) -> Result<Payment, Failure> {
    match payment(
        op,
        order,
        &[reply(http, body)],
        Some(ACCOUNT),
        TRADE_KEY,
        |_, _| panic!("signed a response"),
    )? {
        Step::Done(p) => Ok(p),
        _ => panic!("expected completion"),
    }
}
fn observe(op: RefundOp, http: u16, body: &[u8]) -> Result<Refund, Failure> {
    let order = order();
    match refund(
        op,
        refund_input(&order, &money("25")),
        &[reply(http, body)],
        Some(ACCOUNT),
        TRADE_KEY,
        |_, _| panic!("signed a response"),
    )? {
        Step::Done(r) => Ok(r),
        _ => panic!("expected completion"),
    }
}
fn with_fields(fields: &str) -> String {
    PAYMENT.replace(
        r#""status":"pending""#,
        &format!(r#""status":"pending",{fields}"#),
    )
}

#[test]
fn strict_response_checks_every_branch_before_reading_result() {
    for body in [
        br#"{"result":"rejected","order":{"account_id":7}}"#.as_slice(),
        br#"{"result":"unknown","refund":{"Order_id":"x"}}"#,
        br#"{"result":"accepted","order":{"amount":1,"amount":1}}"#,
        br#"{"result":"accepted","refund":{"amount":9223372036854775808}}"#,
        br#"{"result":"accepted","refund":{"amount":1.0}}"#,
        br#"{"result":"accepted"} {}"#,
        br#"{"result":"accepted","x":false}"#,
        br#"{"result":"unknown","code":false}"#,
        br#"{"result":0}"#,
        br#"{"order":[]}"#,
        b"null",
        b"{\"code\":\"\xff\"}",
    ] {
        failed(
            pay(PaymentOp::Query, &order(), 200, body).unwrap_err(),
            "response_json",
        );
    }
    let err = |body: &[u8]| pay(PaymentOp::Query, &order(), 503, body).unwrap_err();
    unknown(
        err(br#"{"result":"rejected","code":"no","order":null}"#),
        "no",
    );
    unknown(
        err(br#"{"result":"unknown","code":null}"#),
        "upstream_unknown",
    );
    for body in [
        br#"{"result":"unknown"}"#.as_slice(),
        br#"{"result":"unknown","code":""}"#,
    ] {
        unknown(err(body), "upstream_unknown");
    }
    unknown(
        err(br#"{"result":"unknown","code":"fake_busy"}"#),
        "fake_busy",
    );
    failed(err(br#"{"result":"accepted"}"#), "response_status");
    failed(err(br#"{"result":"bogus"}"#), "response_status");
    failed(err(br#"{}"#), "response_status");
    failed(err(br#"{"result":null}"#), "response_status");
}

#[test]
fn rejection_requires_a_definitive_http_status_and_a_visible_code() {
    let value = |status, code: &str| {
        let body = format!(r#"{{"result":"rejected","code":"{code}"}}"#);
        pay(PaymentOp::Query, &order(), status, body.as_bytes()).unwrap_err()
    };
    for status in [200, 201, 203, 299, 400, 404, 407, 410, 499] {
        rejected(value(status, "fake_decline"), "fake_decline");
    }
    for status in [100, 199, 202, 300, 399, 408, 409, 500, 503, 599] {
        unknown(value(status, "fake_decline"), "fake_decline");
    }
    for code in [
        "",
        "has space",
        "é",
        r"line\nbreak",
        r"\u007f",
        &"x".repeat(129),
    ] {
        for status in [200, 503] {
            unknown(value(status, code), "rejected_without_code");
        }
    }
    let max = "x".repeat(64);
    rejected(value(400, &max), &max);
    for long in ["x".repeat(65), "x".repeat(128)] {
        unknown(value(400, &long), "upstream_rejection_uncertain");
    }
    unknown(
        pay(PaymentOp::Query, &order(), 200, br#"{"result":"rejected"}"#).unwrap_err(),
        "rejected_without_code",
    );
}

#[test]
fn standard_rejection_codes_are_scoped_to_the_operation() {
    for status in [200, 503] {
        for code in ["not_found", "timeout_inferred_close"] {
            let body = format!(r#"{{"result":"rejected","code":"{code}"}}"#);
            let prefixed = format!("upstream_{code}");
            for op in [CREATE, PaymentOp::Query, PaymentOp::VerifyQuery] {
                // Neither code is a certain refusal for create.
                let check = if status == 200 && !matches!(op, PaymentOp::Create { .. }) {
                    rejected
                } else {
                    unknown
                };
                let expected = if matches!(op, PaymentOp::Query | PaymentOp::VerifyQuery)
                    && code == "not_found"
                {
                    code
                } else {
                    &prefixed
                };
                check(
                    pay(op, &order(), status, body.as_bytes()).unwrap_err(),
                    expected,
                );
            }
            let check = if status == 200 { rejected } else { unknown };
            check(
                observe(RefundOp::Query, status, body.as_bytes()).unwrap_err(),
                &prefixed,
            );
        }
    }
}

#[test]
fn create_close_and_refund_reject_only_certain_refusals() {
    for (code, create_refused, close_refused, refund_refused) in [
        ("query_parameters_not_allowed", true, true, true),
        ("invalid_or_oversized_body", true, true, true),
        ("invalid_content_type", true, true, true),
        ("expected_json", true, true, true),
        ("invalid_json", true, true, true),
        ("duplicate_or_invalid_json_field", true, true, true),
        ("invalid_json_fields", true, true, true),
        ("invalid_signature", true, true, true),
        ("invalid_identity_or_operation", true, true, true),
        ("channel_rejected", true, false, false),
        ("unsupported_method", true, false, false),
        ("bank_mode_required", true, false, false),
        ("unsupported_bank_mode", true, false, false),
        ("bank_mode_only_for_bank", true, false, false),
        ("invalid_instruction", true, false, false),
        ("absolute_http_callback_url_required", true, false, false),
        ("unexpected_refund_id", true, false, false),
        (
            "positive_integer_amount_and_CNY_required",
            true,
            false,
            true,
        ),
        ("unexpected_field", false, true, true),
        ("not_found", false, true, true),
        ("close_unsupported", false, true, false),
        ("already_paid", false, true, false),
        ("not_paid", false, false, true),
        ("full_refund_required", false, false, true),
        ("refund_already_exists", false, false, true),
        ("refund_id_required", false, false, true),
        ("idempotency_conflict", false, false, false),
        ("fake-decline", false, false, false),
        ("system_busy", false, false, false),
        ("timeout_inferred_close", false, false, false),
    ] {
        let body = format!(r#"{{"result":"rejected","code":"{code}"}}"#);
        let prefixed = match code {
            "not_found" => "upstream_not_found",
            "timeout_inferred_close" => "upstream_timeout_inferred_close",
            _ => code,
        };
        // Unknown keeps the upstream code only when it is a valid diagnostic.
        let check = |refused: bool, failure: Failure| {
            if refused {
                rejected(failure, prefixed);
            } else if prefixed
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            {
                unknown(failure, prefixed);
            } else {
                unknown(failure, "upstream_rejection_uncertain");
            }
        };
        for status in [200, 400] {
            check(
                create_refused,
                pay(CREATE, &order(), status, body.as_bytes()).unwrap_err(),
            );
            check(
                close_refused,
                pay(PaymentOp::Close, &order(), status, body.as_bytes()).unwrap_err(),
            );
            check(
                refund_refused,
                observe(RefundOp::Create, status, body.as_bytes()).unwrap_err(),
            );
        }
    }
    let body = br#"{"result":"rejected","code":"invalid_signature"}"#;
    for status in [202, 408, 409, 500] {
        for op in [CREATE, PaymentOp::Close] {
            unknown(
                pay(op, &order(), status, body).unwrap_err(),
                "invalid_signature",
            );
        }
        unknown(
            observe(RefundOp::Create, status, body).unwrap_err(),
            "invalid_signature",
        );
    }
    // A refused query moves no money, but only a short code counts as a refusal.
    for (code, refused) in [
        ("fake_decline", true),
        ("fake-decline", false),
        ("Fake_Decline", false),
        ("positive_integer_amount_and_CNY_required", false),
    ] {
        let body = format!(r#"{{"result":"rejected","code":"{code}"}}"#);
        let check = |failure: Failure| {
            if refused {
                rejected(failure, code);
            } else {
                unknown(failure, "upstream_rejection_uncertain");
            }
        };
        for op in [PaymentOp::Query, PaymentOp::VerifyQuery] {
            check(pay(op, &order(), 200, body.as_bytes()).unwrap_err());
        }
        check(observe(RefundOp::Query, 200, body.as_bytes()).unwrap_err());
    }
}

#[test]
fn unknown_carries_only_valid_diagnostic_codes() {
    let max = "a".repeat(64);
    let long = "a".repeat(65);
    for (code, expected) in [
        ("fake_busy", "fake_busy"),
        (max.as_str(), max.as_str()),
        (long.as_str(), "upstream_unknown"),
        ("Fake_Busy", "upstream_unknown"),
        ("fake-busy", "upstream_unknown"),
        ("fake busy", "upstream_unknown"),
    ] {
        let body = format!(r#"{{"result":"unknown","code":"{code}"}}"#);
        unknown(
            pay(PaymentOp::Query, &order(), 200, body.as_bytes()).unwrap_err(),
            expected,
        );
        unknown(
            observe(RefundOp::Create, 200, body.as_bytes()).unwrap_err(),
            expected,
        );
    }
    for (code, expected) in [
        ("fake_decline", "fake_decline"),
        ("Fake_Decline", "upstream_rejection_uncertain"),
        (long.as_str(), "upstream_rejection_uncertain"),
    ] {
        let body = format!(r#"{{"result":"rejected","code":"{code}"}}"#);
        unknown(
            pay(PaymentOp::Query, &order(), 503, body.as_bytes()).unwrap_err(),
            expected,
        );
    }
}

#[test]
fn checks_the_accepted_payload_for_the_requested_operation() {
    for (raw, other, branch) in [
        (PAYMENT, r#""refund":null"#, "payment"),
        (REFUND, r#""order":null"#, "refund"),
    ] {
        for body in [
            raw.replace("fake/acct +", "fake-other"),
            raw.replace(other, &other.replace("null", "{}")),
            raw.replace(r#""currency":"CNY","#, ""),
            raw.replace("CNY", "USD"),
            raw.replace("123", "0").replace("25", "0"),
            raw.replace(r#""amount":123,"#, "")
                .replace(r#""amount":25,"#, ""),
            String::from(r#"{"result":"accepted","refund":null,"order":null}"#),
        ] {
            if branch == "payment" {
                failed(
                    pay(PaymentOp::Query, &order(), 200, body.as_bytes()).unwrap_err(),
                    "payment_response",
                );
            } else {
                failed(
                    observe(RefundOp::Query, 200, body.as_bytes()).unwrap_err(),
                    "refund_response",
                );
            }
        }
    }
    let body = PAYMENT.replace("pending", "bogus");
    failed(
        pay(PaymentOp::Query, &order(), 200, body.as_bytes()).unwrap_err(),
        "response_json",
    );
}

#[test]
fn binds_payment_to_platform_order_and_preserves_observed_facts() {
    let mut order = order();
    for status in ["pending", "paid", "closed", "failed", "unknown"] {
        let body = PAYMENT.replace("pending", status);
        let p = pay(PaymentOp::Query, &order, 200, body.as_bytes()).unwrap();
        assert_eq!(p.order_id, order.order_id);
        assert_eq!(p.binding, "order-id");
        assert_eq!(p.status, status);
        assert_eq!(
            (p.money.amount.as_str(), p.money.currency.as_str()),
            ("123", "CNY")
        );
        assert_eq!(p.upstream_id.as_deref(), Some("fake-upstream"));
        assert!(p.instruction.is_none() && p.expires_at.is_none() && p.paid_at.is_none());
    }
    let body = PAYMENT.replace("fake-wire/order", &order.order_id);
    unknown(
        pay(PaymentOp::Query, &order, 200, body.as_bytes()).unwrap_err(),
        "response_identity",
    );
    order.upstream_id = Some("fake-other".into());
    unknown(
        pay(PaymentOp::Query, &order, 200, PAYMENT.as_bytes()).unwrap_err(),
        "response_identity",
    );
    order.upstream_id = Some("fake-upstream".into());
    assert!(pay(PaymentOp::Query, &order, 200, PAYMENT.as_bytes()).is_ok());
}

#[test]
fn payment_responses_require_a_nonempty_upstream_id() {
    let mut order = order();
    for known in [None, Some("fake-upstream".into())] {
        order.upstream_id = known;
        for op in [
            CREATE,
            PaymentOp::Query,
            PaymentOp::VerifyQuery,
            PaymentOp::Close,
        ] {
            for body in [
                PAYMENT.replace(r#""upstream_id":"fake-upstream","#, ""),
                PAYMENT.replace("fake-upstream", ""),
            ] {
                unknown(
                    pay(op, &order, 200, body.as_bytes()).unwrap_err(),
                    "response_identity",
                );
            }
        }
    }
}

#[test]
fn pending_instructions_and_create_expiry_follow_the_manifest() {
    let order = order();
    let timestamp = "1970-01-01T01:00:01.123+01:00";
    for (field, kind, expected) in [
        ("url", "redirect", "https://fake.invalid/pay"),
        ("qrcode", "qr", "fake-qr"),
    ] {
        let body = with_fields(&format!(
            r#""{field}":"{expected}","expires_at":"{timestamp}","expire_time":"ignored""#
        ));
        for op in [
            CREATE,
            PaymentOp::Query,
            PaymentOp::Close,
            PaymentOp::VerifyQuery,
        ] {
            let p = pay(op, &order, 200, body.as_bytes()).unwrap();
            if matches!(op, PaymentOp::VerifyQuery) {
                assert!(p.instruction.is_none());
            } else {
                let i = p.instruction.unwrap();
                assert_eq!((i.kind.as_str(), i.value.as_str()), (kind, expected));
            }
            assert_eq!(
                p.expires_at.map(|t| (t.seconds, t.nanos)),
                matches!(op, PaymentOp::Create { .. }).then_some((1, 123_000_000))
            );
        }
    }
    unknown(
        pay(CREATE, &order, 200, PAYMENT.as_bytes()).unwrap_err(),
        "response_instruction",
    );
    let both = with_fields(r#""url":"https://fake.invalid/pay","qrcode":"fake-qr""#);
    for op in [
        CREATE,
        PaymentOp::Query,
        PaymentOp::VerifyQuery,
        PaymentOp::Close,
    ] {
        unknown(
            pay(op, &order, 200, both.as_bytes()).unwrap_err(),
            "response_instruction",
        );
    }
    let malformed = with_fields(r#""url":"https://fake.invalid/pay","expires_at":"bad""#);
    failed(
        pay(CREATE, &order, 200, malformed.as_bytes()).unwrap_err(),
        "response_json",
    );
    assert!(
        pay(PaymentOp::Query, &order, 200, malformed.as_bytes())
            .unwrap()
            .expires_at
            .is_none()
    );
    let without_expiry = with_fields(r#""qrcode":"fake-qr""#);
    assert!(
        pay(CREATE, &order, 200, without_expiry.as_bytes())
            .unwrap()
            .expires_at
            .is_none()
    );
    let paid = both.replace("pending", "paid");
    let p = pay(CREATE, &order, 200, paid.as_bytes()).unwrap();
    assert!(p.instruction.is_none() && p.expires_at.is_none());
}

#[test]
fn only_a_paid_or_unknown_order_may_carry_a_payment_time() {
    let paid_at = r#""paid_at":"2026-01-01T00:00:00Z""#;
    let unknown_paid =
        with_fields(paid_at).replace(r#""status":"pending""#, r#""status":"unknown""#);
    for op in [PaymentOp::Query, PaymentOp::VerifyQuery, PaymentOp::Close] {
        let p = pay(op, &order(), 200, unknown_paid.as_bytes()).unwrap();
        assert_eq!(p.status, "unknown");
        assert!(p.paid_at.is_some());
    }
    for status in ["pending", "closed", "failed"] {
        let body = with_fields(paid_at)
            .replace(r#""status":"pending""#, &format!(r#""status":"{status}""#));
        for op in [PaymentOp::Query, PaymentOp::VerifyQuery, PaymentOp::Close] {
            unknown(
                pay(op, &order(), 200, body.as_bytes()).unwrap_err(),
                "response_paid_at",
            );
        }
    }
    let create = with_fields(&format!(r#""url":"https://fake.invalid/pay",{paid_at}"#));
    unknown(
        pay(CREATE, &order(), 200, create.as_bytes()).unwrap_err(),
        "response_paid_at",
    );
    let paid = with_fields(paid_at).replace("pending", "paid");
    assert!(
        pay(PaymentOp::Query, &order(), 200, paid.as_bytes())
            .unwrap()
            .paid_at
            .is_some()
    );
}

#[test]
fn parses_payment_time_and_reports_bad_time_as_in_v3() {
    let body =
        with_fields(r#""paid_at":"1969-12-31T23:59:59.000000001Z""#).replace("pending", "paid");
    let paid = pay(PaymentOp::Query, &order(), 200, body.as_bytes())
        .unwrap()
        .paid_at
        .unwrap();
    assert_eq!((paid.seconds, paid.nanos), (-1, 1));
    failed(
        pay(
            PaymentOp::Query,
            &order(),
            200,
            with_fields(r#""paid_at":"bad""#).as_bytes(),
        )
        .unwrap_err(),
        "response_json",
    );
}

#[test]
fn refund_checks_both_wire_ids_and_reports_platform_ids_and_observed_money() {
    for op in [RefundOp::Create, RefundOp::Query] {
        for (wire, status) in [
            ("success", "succeeded"),
            ("succeeded", "succeeded"),
            ("pending", "pending"),
        ] {
            let r = observe(op, 200, REFUND.replace("success", wire).as_bytes()).unwrap();
            assert_eq!(r.order_id, "fake-platform-order");
            assert_eq!(r.refund_id, "fake-platform-refund");
            assert_eq!(r.binding, "refund-id");
            assert_eq!(r.status, status);
            assert_eq!(
                (r.total.amount.as_str(), r.total.currency.as_str()),
                ("375", "CNY")
            );
            assert_eq!(
                (r.money.amount.as_str(), r.money.currency.as_str()),
                ("25", "CNY")
            );
            assert!(r.upstream_refund_id.is_none() && r.succeeded_at.is_none());
        }
        for id in ["fake-wire/order", "fake-wire+refund"] {
            unknown(
                observe(op, 200, REFUND.replace(id, "fake-other").as_bytes()).unwrap_err(),
                "response_identity",
            );
        }
    }
}

#[test]
fn accepted_refund_requires_a_matching_status_and_reports_observed_money() {
    for op in [RefundOp::Create, RefundOp::Query] {
        for status in ["failed", "unknown", "fake-status", ""] {
            unknown(
                observe(op, 200, REFUND.replace("success", status).as_bytes()).unwrap_err(),
                "response_status",
            );
        }
        // The host, not the plugin, compares refund money with the request.
        let r = observe(op, 200, REFUND.replace("25", "26").as_bytes()).unwrap();
        assert_eq!(
            (
                r.money.amount.as_str(),
                r.money.currency.as_str(),
                r.total.amount.as_str()
            ),
            ("26", "CNY", "375")
        );
        let other_currency = Money {
            amount: "25".into(),
            currency: "USD".into(),
        };
        let Step::Done(r) = refund(
            op,
            refund_input(&order(), &other_currency),
            &[reply(200, REFUND.as_bytes())],
            Some(ACCOUNT),
            TRADE_KEY,
            |_, _| panic!("signed a response"),
        )
        .unwrap() else {
            panic!("expected completion")
        };
        assert_eq!(
            (r.money.amount.as_str(), r.money.currency.as_str()),
            ("25", "CNY")
        );
    }
}

#[test]
fn failed_refund_requires_a_matching_record_over_http_200() {
    for op in [RefundOp::Create, RefundOp::Query] {
        let r = observe(op, 200, FAILED_REFUND.as_bytes()).unwrap();
        assert_eq!(r.status, "failed");
        assert_eq!(r.order_id, "fake-platform-order");
        assert_eq!(r.refund_id, "fake-platform-refund");
        assert_eq!(
            (r.money.amount.as_str(), r.money.currency.as_str()),
            ("25", "CNY")
        );
        for status in [201, 202, 400, 408, 409, 500] {
            unknown(
                observe(op, status, FAILED_REFUND.as_bytes()).unwrap_err(),
                "refund_failed",
            );
        }
        let r = observe(op, 200, FAILED_REFUND.replace("25", "26").as_bytes()).unwrap();
        assert_eq!(
            (r.status.as_str(), r.money.amount.as_str()),
            ("failed", "26")
        );
        for (body, code) in [
            (
                r#"{"result":"rejected","code":"refund_failed"}"#.into(),
                "refund_response",
            ),
            (
                r#"{"result":"rejected","code":"refund_failed","refund":null}"#.into(),
                "refund_response",
            ),
            (
                FAILED_REFUND.replace("fake/acct +", "fake-other"),
                "refund_response",
            ),
            (
                FAILED_REFUND.replace(r#""amount":25,"#, ""),
                "refund_response",
            ),
            (FAILED_REFUND.replace("CNY", "USD"), "refund_response"),
            (
                FAILED_REFUND.replace(r#""refund":{"#, r#""order":{},"refund":{"#),
                "refund_response",
            ),
            (
                FAILED_REFUND.replace(r#""amount":25"#, r#""amount":"25""#),
                "response_json",
            ),
            (
                FAILED_REFUND.replace("fake-wire/order", "fake-other"),
                "response_identity",
            ),
            (
                FAILED_REFUND.replace("fake-wire+refund", "fake-other"),
                "response_identity",
            ),
            (
                FAILED_REFUND.replace(r#","status":"failed""#, ""),
                "response_status",
            ),
        ] {
            unknown(observe(op, 200, body.as_bytes()).unwrap_err(), code);
        }
        for status in ["success", "succeeded", "pending", "unknown", "fake-status"] {
            let body = FAILED_REFUND.replace(r#""failed""#, &format!(r#""{status}""#));
            unknown(
                observe(op, 200, body.as_bytes()).unwrap_err(),
                "response_status",
            );
        }
    }
}

#[test]
fn go_response_decoding_precedes_semantic_validation() {
    let body = with_fields(r#""method":null"#).replace("fake-upstream", r"fake-\udc01");
    let p = pay(PaymentOp::Query, &order(), 200, body.as_bytes()).unwrap();
    assert_eq!(p.upstream_id.as_deref(), Some("fake-�"));
    for amount in ["-0", "null"] {
        let body = PAYMENT.replace("123", amount);
        failed(
            pay(PaymentOp::Query, &order(), 200, body.as_bytes()).unwrap_err(),
            "payment_response",
        );
    }
    let null = PAYMENT.replace(r#""upstream_id":"fake-upstream""#, r#""upstream_id":null"#);
    unknown(
        pay(PaymentOp::Query, &order(), 200, null.as_bytes()).unwrap_err(),
        "response_identity",
    );
}
