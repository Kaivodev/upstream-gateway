use super::*;

fn dispatch(
    method: &str,
    api: &Gateway,
    order: &Order,
    responses: &[Response],
) -> Result<(), Failure> {
    let refund = cash("25");
    match method {
        PRECREATE => api.create_payment(create(order), responses).map(drop),
        QUERY => api.query_payment(order, responses).map(drop),
        CLOSE => api.close_payment(order, responses).map(drop),
        REFUND => api
            .create_refund(refund_input(order, &refund), None, responses)
            .map(drop),
        QUERY_REFUND => api
            .query_refund(refund_input(order, &refund), responses)
            .map(drop),
        _ => unreachable!(),
    }
}
fn all_fail(result: Result<(), Failure>, kind: &str, code: &str) {
    assert_failure::<()>(result.map(|()| done(())), kind, code);
}

#[test]
fn all_online_operations_classify_only_authenticated_http_200() {
    let cfg = config(Role::Trade, &[]);
    let order = order();
    let refusal = r#"{ "code":"40004","sub_code":"ACQ.ACCESS_FORBIDDEN","msg":"ignored" }"#;
    let fake = Fake::verifying(refusal, "primary");
    let api = api(&cfg, &fake);
    for method in [PRECREATE, QUERY, CLOSE, REFUND, QUERY_REFUND] {
        let perform = |r: &[Response]| dispatch(method, &api, &order, r);
        let mut response = wrap(method, refusal);
        for status in [0, 201, 202, 302, 400, 403, 408, 409, 500, 502, 503] {
            response.status = status;
            all_fail(
                perform(std::slice::from_ref(&response)),
                "unknown",
                "unexpected_response",
            );
        }
        response.status = 200;
        response.transport = "garbage".into();
        all_fail(perform(&[response]), "unknown", "unexpected_response");
        all_fail(
            perform(&[wrap(method, refusal), wrap(method, refusal)]),
            "unknown",
            "unexpected_response",
        );
        for bytes in [
            b"".as_slice(),
            b"not-json",
            b"{\"error_response\":{",
            b"[]",
            b"code=40004",
            b"\xff",
            br#"{"error_response":{"code":"40004","code":"10000"}}"#,
        ] {
            let r = Response {
                body: bytes.to_vec(),
                ..wrap(method, refusal)
            };
            all_fail(perform(&[r]), "unknown", "malformed");
        }
        let r = |metadata: &str| http_response(envelope("error_response", refusal, metadata));
        for metadata in [
            "",
            r#","sign":"" "#,
            r#","sign":42"#,
            r#","sign":"Zm8=""#,
            r#","sign":"Zh==""#,
        ] {
            all_fail(perform(&[r(metadata)]), "unknown", "signature_error");
        }
        all_fail(
            perform(&[r(&format!(r#","sign":"{SIG}""#))]),
            if method == PRECREATE {
                "rejected"
            } else {
                "unknown"
            },
            "acq_access_forbidden",
        );
    }
}

#[test]
fn only_method_specific_authenticated_refusals_are_rejected() {
    let cfg = config(Role::Trade, &[]);
    let order = order();
    let methods = [PRECREATE, QUERY, CLOSE, REFUND, QUERY_REFUND];
    for (code, sub, allowed) in [
        ("40001", "isv.missing-app_id", methods.as_slice()),
        ("40001", "isv.invalid-parameter", &[]),
        ("40002", "isv.invalid-signature", &methods),
        ("40002", "isv.invalid-app-id", &methods),
        ("40002", "isv.invalid-timestamp", &methods),
        ("40002", "isv.invalid-parameter", &methods),
        ("40002", "isv.missing-app_id", &[]),
        ("40002", "isv.invalid-other", &[]),
        ("40004", "ACQ.ACCESS_FORBIDDEN", &[PRECREATE]),
        (
            "40004",
            "ACQ.INVALID_PARAMETER",
            &[PRECREATE, QUERY, REFUND],
        ),
        ("40004", "ACQ.TRADE_STATUS_ERROR", &[CLOSE, REFUND]),
        ("40004", "ACQ.REFUND_AMT_NOT_EQUAL_TOTAL", &[REFUND]),
        ("40004", "ACQ.SELLER_BALANCE_NOT_ENOUGH", &[REFUND]),
        (
            "40004",
            "ACQ.TRADE_NOT_EXIST",
            &[CLOSE, REFUND, QUERY_REFUND],
        ),
        ("40004", "ACQ.CONTEXT_INCONSISTENT", &[]),
        ("40004", "ACQ.TRADE_HAS_SUCCESS", &[]),
        ("40004", "ACQ.TRADE_HAS_CLOSE", &[]),
        ("40004", "ACQ.SYSTEM_ERROR", &[]),
        ("40004", "ACQ.RETRY", &[]),
        ("40004", "ACQ.OTHER", &[]),
        ("20000", "ACQ.INVALID_PARAMETER", &[]),
        ("99999", "ACQ.ACCESS_FORBIDDEN", &[]),
    ] {
        let n = format!(r#"{{"code":"{code}","sub_code":"{sub}"}}"#);
        let fake = Fake::verifying(&n, "primary");
        for method in methods {
            if (method, code, sub) == (QUERY, "40004", "ACQ.TRADE_NOT_EXIST") {
                continue; // Covered at both lazy expiry boundaries.
            }
            let kind = if allowed.contains(&method) {
                "rejected"
            } else {
                "unknown"
            };
            let diagnostic = sub.to_ascii_lowercase().replace(['.', '-'], "_");
            all_fail(
                dispatch(method, &api(&cfg, &fake), &order, &[wrap(method, &n)]),
                kind,
                &diagnostic,
            );
        }
    }
}

#[test]
fn malformed_subcodes_have_a_stable_unknown_diagnostic() {
    let cfg = config(Role::Trade, &[]);
    for method in [PRECREATE, QUERY, CLOSE, REFUND, QUERY_REFUND] {
        for code in ["40001", "40002", "40004", "20000"] {
            for raw in [
                "",
                r#","sub_code":null"#,
                r#","sub_code":42"#,
                r#","sub_code":"invalid free text""#,
                r#","sub_code":"isv.missing-""#,
                r#","sub_code":"isv.missing--app""#,
            ] {
                let n = format!(r#"{{"code":"{code}"{raw}}}"#);
                let fake = Fake::verifying(&n, "primary");
                all_fail(
                    dispatch(method, &api(&cfg, &fake), &order(), &[wrap(method, &n)]),
                    "unknown",
                    "upstream_unknown",
                );
            }
        }
    }
}

#[test]
fn signed_node_is_the_original_object_bytes_and_unambiguous() {
    let n = format!(
        r#"{{  "code":"10000", "out_trade_no":"{WIRE}", "trade_no":"fake\u002dtrade","trade_status":"TRADE_SUCCESS","total_amount":"1.50","ignored":"}} {{ \"" }}"#
    );
    let cfg = config(Role::Trade, &[]);
    let fake = Fake::verifying(&n, "secondary");
    let api = api(&cfg, &fake);
    let r = http_response(format!(
        r#"{{"sign":"{SIG}","alipay_trade_query_response": {n}  }}"#
    ));
    let (p, _) = completed(api.query_payment(&order(), &[r]));
    assert_eq!(p.upstream_id.as_deref(), Some(TX));
    assert_eq!(fake.verify_calls.take(), [None]);
    assert_failure(
        api.query_payment(&order(), &[wrap(QUERY, &n.replace("  ", " "))]),
        "unknown",
        "signature_error",
    );
    for body in [
        format!(r#"{{"error_response":{n},"alipay_trade_query_response":{n},"sign":"{SIG}"}}"#),
        envelope("error_response", &n, &format!(r#","sign":"{SIG}""#)),
        envelope(
            "alipay_trade_close_response",
            &n,
            &format!(r#","sign":"{SIG}""#),
        ),
        format!(r#"{{"alipay_trade_query_response":42,"sign":"{SIG}"}}"#),
    ] {
        assert_failure(
            api.query_payment(&order(), &[http_response(body)]),
            "unknown",
            "malformed",
        );
    }
}

#[test]
fn public_key_mode_passes_no_key_id_even_if_a_response_contains_a_serial() {
    let node = query_node("TRADE_FINISHED", r#","total_amount":"1.50""#);
    for role in [Role::Trade, Role::Verify] {
        let cfg = config(role, &[]);
        let fake = Fake::verifying(&node, "secondary");
        let response = http_response(envelope(
            "alipay_trade_query_response",
            &node,
            &format!(r#","alipay_cert_sn":"primary","sign":"{SIG}""#),
        ));
        let (payment, _) = completed(api(&cfg, &fake).query_payment(&order(), &[response]));
        assert_eq!(payment.status, "paid");
        assert_eq!(fake.verify_calls.take(), [None]);
    }
}

#[test]
fn certificates_pin_exactly_one_registered_key_and_never_fall_back() {
    let n = query_node("TRADE_FINISHED", r#","total_amount":"1.50""#);
    for role in [Role::Trade, Role::Verify] {
        let cfg = config(
            role,
            &[
                ("cert_mode", "true"),
                ("app_cert_sn", "fake-app"),
                ("alipay_root_cert_sn", "fake-root"),
            ],
        );
        for (serial, expected_id, pass) in [
            ("", None, false),
            (r#","alipay_cert_sn":"""#, None, false),
            (r#","alipay_cert_sn":2"#, None, false),
            (r#","alipay_cert_sn":"other""#, Some("other"), false),
            (r#","alipay_cert_sn":"primary""#, Some("primary"), false),
            (r#","alipay_cert_sn":"secondary""#, Some("secondary"), true),
        ] {
            let fake = Fake::verifying(&n, "secondary");
            let r = http_response(envelope(
                "alipay_trade_query_response",
                &n,
                &format!(r#","sign":"{SIG}"{serial}"#),
            ));
            let step = api(&cfg, &fake).query_payment(&order(), &[r]);
            if pass {
                assert_eq!(completed(step).0.status, "paid");
            } else {
                assert_failure(step, "unknown", "signature_error");
            }
            let calls = fake.verify_calls.take();
            if let Some(id) = expected_id {
                assert_eq!(calls, [Some(id.to_owned())]);
            } else {
                assert!(calls.is_empty());
            }
        }
    }
}

#[test]
fn identity_checks_precede_success_or_refusal_for_every_method() {
    let mut order = order();
    order.upstream_id = Some(TX.into());
    for method in [PRECREATE, QUERY, CLOSE, REFUND, QUERY_REFUND] {
        for (name, value) in [
            ("app_id", READ_APP),
            ("seller_id", APP),
            ("out_trade_no", REFUND_WIRE),
            ("trade_no", "other-trade"),
            ("out_request_no", WIRE),
        ] {
            if name == "out_request_no" && !matches!(method, REFUND | QUERY_REFUND) {
                continue;
            }
            for code in ["10000", "40004"] {
                let n = format!(
                    r#"{{"code":"{code}","sub_code":"ACQ.ACCESS_FORBIDDEN","{name}":"{value}"}}"#
                );
                let cfg = config(Role::Trade, &[]);
                let fake = Fake::verifying(&n, "primary");
                all_fail(
                    dispatch(method, &api(&cfg, &fake), &order, &[wrap(method, &n)]),
                    "unknown",
                    "identity_mismatch",
                );
            }
        }
    }
    let cfg = config(Role::Verify, &[]);
    for (app, ok) in [(APP, true), (READ_APP, false)] {
        let n = query_node(
            "WAIT_BUYER_PAY",
            &format!(r#","total_amount":"1.50","app_id":"{app}","seller_id":"{SELLER}""#),
        );
        let fake = Fake::verifying(&n, "primary");
        let step = api(&cfg, &fake).query_payment(&order, &[wrap(QUERY, &n)]);
        if ok {
            assert_eq!(completed(step).0.status, "pending");
        } else {
            assert_failure(step, "unknown", "identity_mismatch");
        }
    }
}

#[test]
fn precreate_requires_order_and_qr_and_bounds_its_expiry() {
    let cfg = config(Role::Trade, &[]);
    let mut order = order();
    let n = node(&format!(
        r#","out_trade_no":"{WIRE}","qr_code":"fake-qr","total_amount":"1.51""#
    ));
    let fake = Fake::verifying(&n, "primary");
    let mut api = api(&cfg, &fake);
    for (deadline, now, expected) in [
        (None, (0, 0), Some((7200, 0))),
        (Some((600, 8)), (600, 7), Some((600, 8))),
        (Some((600, 8)), (600, 8), None),
        (None, (7201, 0), None),
    ] {
        order.pay_before = deadline.map(utc);
        api.now = now;
        let (p, e) = completed(api.create_payment(create(&order), &[wrap(PRECREATE, &n)]));
        assert_eq!(p.expires_at.map(timestamp), expected);
        assert_eq!(
            (
                p.status.as_str(),
                p.binding.as_str(),
                p.money.amount.as_str()
            ),
            ("pending", "order-id", "151")
        );
        assert!(p.upstream_id.is_none() && p.movements.is_empty() && e.code.is_none());
        let i = p.instruction.unwrap();
        assert_eq!((i.kind.as_str(), i.value.as_str()), ("qr", "fake-qr"));
    }
    for fields in [
        r#","qr_code":"fake-qr""#.to_owned(),
        format!(r#","out_trade_no":"{WIRE}""#),
        format!(r#","out_trade_no":"{WIRE}","qr_code":"""#),
    ] {
        let n = node(&fields);
        let fake = Fake::verifying(&n, "primary");
        assert_failure(
            super::api(&cfg, &fake).create_payment(create(&order), &[wrap(PRECREATE, &n)]),
            "unknown",
            "malformed",
        );
    }
    let cfg = config(Role::Trade, &[("create_mode", "page_pay")]);
    assert_failure(
        super::api(&cfg, &fake).create_payment(create(&order), &[wrap(PRECREATE, &n)]),
        "unknown",
        "unexpected_response",
    );
}

fn query_result(n: &str, order: &Order, now: time::Timestamp) -> Step<Payment> {
    let cfg = config(Role::Trade, &[]);
    let fake = Fake::verifying(n, "primary");
    Gateway {
        now,
        ..api(&cfg, &fake)
    }
    .query_payment(order, &[wrap(QUERY, n)])
}

#[test]
fn query_reports_observed_money_and_only_observed_payment_times() {
    for (upstream, status) in [
        ("WAIT_BUYER_PAY", "pending"),
        ("TRADE_SUCCESS", "paid"),
        ("TRADE_FINISHED", "paid"),
        ("OTHER", "unknown"),
    ] {
        let n = query_node(upstream, r#","total_amount":"1.51""#);
        let (p, e) = completed(query_result(&n, &order(), NOW));
        assert_eq!(
            (
                p.status.as_str(),
                p.binding.as_str(),
                p.upstream_id.as_deref(),
                p.money.amount.as_str()
            ),
            (status, "order-id", Some(TX), "151")
        );
        assert!(
            p.paid_at.is_none()
                && p.instruction.is_none()
                && p.movements.is_empty()
                && e.code.is_none()
        );
    }
    let n = query_node(
        "TRADE_SUCCESS",
        r#","total_amount":"1.50","send_pay_date":"1970-01-01 07:59:59""#,
    );
    let (p, _) = completed(query_result(&n, &order(), NOW));
    assert_eq!(p.paid_at.map(timestamp), Some((-1, 0)));
    assert_eq!(p.money.amount, "150");
    for fields in [
        r#","total_amount":"1.50","send_pay_date":"2025-02-29 08:00:00""#,
        r#","total_amount":1"#,
        r#","total_amount":"1.001""#,
    ] {
        assert_failure(
            query_result(&query_node("TRADE_SUCCESS", fields), &order(), NOW),
            "unknown",
            "malformed",
        );
    }
    for n in [
        node(&format!(
            r#","trade_no":"{TX}","trade_status":"TRADE_SUCCESS""#
        )),
        node(&format!(
            r#","out_trade_no":"{WIRE}","trade_status":"TRADE_SUCCESS""#
        )),
        node(&format!(r#","out_trade_no":"{WIRE}","trade_no":"{TX}""#)),
    ] {
        assert_failure(query_result(&n, &order(), NOW), "unknown", "malformed");
    }
}

#[test]
fn lazy_create_remains_payable_until_the_exact_deadline_plus_margin() {
    let mut order = order();
    let missing = r#"{"code":"40004","sub_code":"ACQ.TRADE_NOT_EXIST"}"#;
    let closed = query_node(
        "TRADE_CLOSED",
        r#","total_amount":"1.50","buyer_pay_amount":"0","receipt_amount":"0.00""#,
    );
    for (deadline, now, expected) in [
        (None, (20000, 0), "pending"),
        (Some((7200, 123)), (10800, 122), "pending"),
        (Some((7200, 123)), (10800, 123), "closed"),
        (Some((7200, 123)), (10801, 0), "closed"),
    ] {
        order.pay_before = deadline.map(utc);
        for (n, absent) in [(missing, true), (closed.as_str(), false)] {
            let (p, e) = completed(query_result(n, &order, now));
            assert_eq!(p.status, expected);
            assert_eq!(
                p.upstream_id.as_deref(),
                if absent { None } else { Some(TX) }
            );
            assert_eq!(p.binding, if absent { "none" } else { "order-id" });
            assert_eq!(
                e.code.as_deref(),
                (absent && expected == "closed").then_some("timeout_inferred_close")
            );
            assert!(p.paid_at.is_none() && p.movements.is_empty() && p.instruction.is_none());
        }
    }
}

#[test]
fn closed_query_without_payment_evidence_stays_unknown_across_expiry() {
    let n = query_node("TRADE_CLOSED", r#","total_amount":"1.50""#);
    for now in [NOW, (10800, 123), (20000, 0)] {
        let (payment, extra) = completed(query_result(&n, &order(), now));
        assert_eq!(payment.status, "unknown");
        assert_eq!(payment.upstream_id.as_deref(), Some(TX));
        assert!(payment.paid_at.is_none() && payment.movements.is_empty() && extra.code.is_none());
    }
}

#[test]
fn closed_query_requires_refund_evidence_and_never_reports_movements() {
    for (field, paid_at) in [
        (r#","send_pay_date":"1970-01-01 08:00:01""#, Some((1, 0))),
        (r#","buyer_pay_amount":"1.50""#, None),
        (r#","receipt_amount":"0.01""#, None),
        (r#","refund_fee":"1.50""#, None),
        (r#","refund_fee":"0.25""#, None),
    ] {
        let n = query_node("TRADE_CLOSED", &format!(r#","total_amount":"1.50"{field}"#));
        for now in [NOW, (10800, 123)] {
            let (p, _) = completed(query_result(&n, &order(), now));
            assert_eq!(p.status, "unknown");
            assert_eq!(p.paid_at.map(timestamp), paid_at);
            assert!(p.movements.is_empty());
        }
    }
}

#[test]
fn close_needs_both_an_observed_trade_number_and_expiry() {
    let cfg = config(Role::Trade, &[]);
    let n = node(&format!(r#","out_trade_no":"{WIRE}","trade_no":"{TX}""#));
    let fake = Fake::verifying(&n, "primary");
    for (now, expected) in [((10800, 122), "pending"), ((10800, 123), "closed")] {
        let (p, e) = completed(
            Gateway {
                now,
                ..api(&cfg, &fake)
            }
            .close_payment(&order(), &[wrap(CLOSE, &n)]),
        );
        assert_eq!(p.status, expected);
        assert_eq!(p.binding, "order-id");
        assert_eq!(p.upstream_id.as_deref(), Some(TX));
        assert!(p.paid_at.is_none() && p.movements.is_empty() && e.code.is_none());
    }
}

#[test]
fn create_refund_reports_the_requested_amount_and_observed_fund_change() {
    let cfg = config(Role::Trade, &[]);
    let order = order();
    let amount = cash("25");
    for (change, date, status, when) in [
        (
            r#","fund_change":"Y""#,
            r#","gmt_refund_pay":"1970-01-01 08:00:01""#,
            "succeeded",
            Some((1, 0)),
        ),
        (r#","fund_change":"Y""#, "", "succeeded", None),
        (
            r#","fund_change":"N""#,
            r#","gmt_refund_pay":"1970-01-01 08:00:01""#,
            "pending",
            None,
        ),
        ("", "", "unknown", None),
        (r#","fund_change":"OTHER""#, "", "unknown", None),
    ] {
        let n = node(&format!(
            r#","out_trade_no":"{WIRE}","trade_no":"{TX}","refund_fee":"0.75"{change}{date}"#
        ));
        let fake = Fake::verifying(&n, "primary");
        let (r, e) = completed(api(&cfg, &fake).create_refund(
            refund_input(&order, &amount),
            None,
            &[wrap(REFUND, &n)],
        ));
        assert_eq!(
            (
                r.status.as_str(),
                r.total.amount.as_str(),
                r.money.amount.as_str(),
                r.binding.as_str()
            ),
            (status, "150", "25", "refund-id")
        );
        assert_eq!(r.succeeded_at.map(timestamp), when);
        assert!(r.upstream_refund_id.is_none() && e.code.is_none());
    }
}

#[test]
fn refund_query_distinguishes_success_from_absent_or_unrecognized_status() {
    let order = order();
    let amount = cash("25");
    for role in [Role::Trade, Role::Verify] {
        let cfg = config(role, &[]);
        let fields = format!(
            r#","out_trade_no":"{WIRE}","trade_no":"{TX}","out_request_no":"{REFUND_WIRE}","refund_amount":"0.26","total_amount":"1.51""#
        );
        for (detail, status, refund, total, when) in [
            (
                format!(
                    r#"{fields},"refund_status":"REFUND_SUCCESS","gmt_refund_pay":"1970-01-01 08:00:01""#
                ),
                "succeeded",
                "26",
                "151",
                Some((1, 0)),
            ),
            (fields.clone(), "succeeded", "26", "151", None),
            (
                format!(r#"{fields},"refund_status":"OTHER""#),
                "unknown",
                "26",
                "151",
                None,
            ),
        ] {
            let n = node(&detail);
            let fake = Fake::verifying(&n, "primary");
            let (r, e) = completed(
                api(&cfg, &fake)
                    .query_refund(refund_input(&order, &amount), &[wrap(QUERY_REFUND, &n)]),
            );
            assert_eq!(
                (
                    r.status.as_str(),
                    r.money.amount.as_str(),
                    r.total.amount.as_str(),
                    r.binding.as_str()
                ),
                (status, refund, total, "refund-id")
            );
            assert_eq!(r.succeeded_at.map(timestamp), when);
            assert!(r.upstream_refund_id.is_none() && e.code.is_none());
        }
        let n = node(&format!(r#","out_request_no":"{REFUND_WIRE}""#));
        let fake = Fake::verifying(&n, "primary");
        assert_failure(
            api(&cfg, &fake).query_refund(refund_input(&order, &amount), &[wrap(QUERY_REFUND, &n)]),
            "unknown",
            "malformed",
        );
    }
}

#[test]
fn missing_trade_cannot_erase_a_previously_observed_trade_number() {
    let mut order = order();
    order.upstream_id = Some(TX.into());
    let missing = r#"{"code":"40004","sub_code":"ACQ.TRADE_NOT_EXIST"}"#;
    for now in [(10800, 122), (10800, 123)] {
        assert_failure(
            query_result(missing, &order, now),
            "unknown",
            "inconsistent_trade",
        );
    }
}

#[test]
fn observed_payment_requires_signed_total_even_when_pending() {
    for status in ["WAIT_BUYER_PAY", "TRADE_SUCCESS", "TRADE_CLOSED", "OTHER"] {
        assert_failure(
            query_result(&query_node(status, ""), &order(), NOW),
            "unknown",
            "malformed",
        );
    }
}

const ORDER_KEY: &str = r#","out_trade_no":"00000000000000000000000000000001""#;
const TRADE_KEY: &str = r#","trade_no":"fake-trade""#;
const REFUND_KEY: &str = r#","out_request_no":"00000000000000000000000000000002""#;
const REFUND_AMOUNT: &str = r#","refund_amount":"0.25""#;
const TOTAL_AMOUNT: &str = r#","total_amount":"1.50""#;

#[test]
fn successful_close_and_refund_methods_require_each_returned_identifier() {
    let cfg = config(Role::Trade, &[]);
    for known_id in [None, Some(TX.to_owned())] {
        let order = Order {
            upstream_id: known_id,
            ..order()
        };
        for (method, detail, ids) in [
            (CLOSE, String::new(), &[ORDER_KEY, TRADE_KEY][..]),
            (
                REFUND,
                r#","fund_change":"Y","refund_fee":"0.25""#.into(),
                &[ORDER_KEY, TRADE_KEY][..],
            ),
            (
                QUERY_REFUND,
                format!("{REFUND_AMOUNT}{TOTAL_AMOUNT}"),
                &[ORDER_KEY, TRADE_KEY, REFUND_KEY][..],
            ),
            (
                QUERY,
                format!(r#"{TOTAL_AMOUNT},"trade_status":"WAIT_BUYER_PAY""#),
                &[ORDER_KEY, TRADE_KEY][..],
            ),
        ] {
            let complete = node(&format!("{}{detail}", ids.concat()));
            for id in ids {
                let n = complete.replace(id, "");
                let fake = Fake::verifying(&n, "primary");
                all_fail(
                    dispatch(method, &api(&cfg, &fake), &order, &[wrap(method, &n)]),
                    "unknown",
                    "malformed",
                );
            }
        }
    }
}

#[test]
fn refund_lookup_requires_both_signed_amounts_including_for_an_empty_record() {
    let cfg = config(Role::Verify, &[]);
    let order = order();
    let amount = cash("25");
    for detail in [
        format!("{ORDER_KEY}{TRADE_KEY}{REFUND_KEY}{REFUND_AMOUNT}"),
        format!("{ORDER_KEY}{TRADE_KEY}{REFUND_KEY}{TOTAL_AMOUNT}"),
        String::new(),
    ] {
        let n = node(&detail);
        let fake = Fake::verifying(&n, "primary");
        assert_failure(
            api(&cfg, &fake).query_refund(refund_input(&order, &amount), &[wrap(QUERY_REFUND, &n)]),
            "unknown",
            "malformed",
        );
    }
}

#[test]
fn cumulative_refund_fee_is_required_and_bounded_for_both_fund_changes() {
    let cfg = config(Role::Trade, &[]);
    for (requested, order_total, fee, valid) in [
        ("99", "1001", "", false),
        ("99", "1001", r#","refund_fee":null"#, false),
        ("99", "1001", r#","refund_fee":"0.990""#, false),
        ("99", "1001", r#","refund_fee":"0.98""#, false),
        ("99", "1001", r#","refund_fee":"0.99""#, true),
        ("99", "1001", r#","refund_fee":"01.0""#, true),
        ("99", "1001", r#","refund_fee":"10.01""#, true),
        ("99", "1001", r#","refund_fee":"10.02""#, false),
        (
            "10000000000000000000000000000000000000000",
            "10000000000000000000000000000000000000001",
            r#","refund_fee":"100000000000000000000000000000000000000.01""#,
            true,
        ),
    ] {
        let order = Order {
            money: cash(order_total),
            ..order()
        };
        let amount = cash(requested);
        for change in ["Y", "N"] {
            let n = node(&format!(
                r#"{ORDER_KEY}{TRADE_KEY},"fund_change":"{change}"{fee}"#
            ));
            let fake = Fake::verifying(&n, "primary");
            let input = RefundInput {
                total: &amount,
                ..refund_input(&order, &amount)
            };
            let step = api(&cfg, &fake).create_refund(input, None, &[wrap(REFUND, &n)]);
            if valid {
                let (refund, _) = completed(step);
                assert_eq!(refund.money.amount, requested);
                assert_eq!(refund.total.amount, requested);
                assert_eq!(
                    refund.status,
                    if change == "Y" {
                        "succeeded"
                    } else {
                        "pending"
                    }
                );
            } else {
                assert_failure(step, "unknown", "refund_amount_mismatch");
            }
        }
    }
}

#[test]
fn zero_or_excess_refund_lookup_amounts_cannot_prove_success() {
    let cfg = config(Role::Trade, &[]);
    let order = order();
    let amount = cash("25");
    for refund in ["0", "1.51"] {
        let n = node(&format!(
            r#"{ORDER_KEY}{TRADE_KEY}{REFUND_KEY}{TOTAL_AMOUNT},"refund_amount":"{refund}","refund_status":"REFUND_SUCCESS""#
        ));
        let fake = Fake::verifying(&n, "primary");
        let (r, _) = completed(
            api(&cfg, &fake).query_refund(refund_input(&order, &amount), &[wrap(QUERY_REFUND, &n)]),
        );
        assert_eq!(r.status, "unknown");
        assert!(r.succeeded_at.is_none());
    }
}

#[test]
fn invalid_payment_evidence_cannot_confirm_a_waiting_or_zero_value_sale() {
    for (state, detail) in [
        ("TRADE_SUCCESS", r#","total_amount":"0.00""#),
        (
            "WAIT_BUYER_PAY",
            r#","total_amount":"1.50","buyer_pay_amount":"0.01""#,
        ),
        (
            "WAIT_BUYER_PAY",
            r#","total_amount":"1.50","send_pay_date":"1970-01-01 08:00:00""#,
        ),
    ] {
        let (p, _) = completed(query_result(&query_node(state, detail), &order(), NOW));
        assert_eq!(p.status, "unknown");
        assert!(p.movements.is_empty());
    }
}

#[test]
fn missing_trade_with_a_signed_trade_number_cannot_establish_closure() {
    let n = format!(r#"{{"code":"40004","sub_code":"ACQ.TRADE_NOT_EXIST","trade_no":"{TX}"}}"#);
    assert_failure(
        query_result(&n, &order(), (10800, 123)),
        "unknown",
        "inconsistent_trade",
    );
}

#[test]
fn lazy_query_preserves_any_signed_total() {
    let n = r#"{"code":"40004","sub_code":"ACQ.TRADE_NOT_EXIST","total_amount":"1.51"}"#;
    for now in [NOW, (10800, 123)] {
        let (payment, _) = completed(query_result(n, &order(), now));
        assert_eq!(payment.money.amount, "151");
    }
}
