use super::*;

const OPS: [Operation; 5] = [
    Operation::CreatePayment,
    Operation::QueryPayment,
    Operation::ClosePayment,
    Operation::CreateRefund,
    Operation::QueryRefund,
];

fn run(c: &Call<Fake>, op: Operation, r: &[Response]) -> Outcome<()> {
    let o = order();
    let amount = fen("50");
    let unexpected = |_| Step::Done(());
    match op {
        Operation::CreatePayment => c.create_payment(sale(&o), r).map(unexpected),
        Operation::QueryPayment => c.query_payment(&o, r).map(unexpected),
        Operation::ClosePayment => c.close_payment(&o, r).map(unexpected),
        Operation::CreateRefund => c
            .create_refund(refund_input(&o, &amount), None, r)
            .map(|_| Step::Done(())),
        Operation::QueryRefund => c
            .query_refund(refund_input(&o, &amount), r)
            .map(|_| Step::Done(())),
    }
}

#[test]
fn all_operations_authenticate_before_status_and_consume_exactly_one_response() {
    for op in OPS {
        let mut c = call(Role::Trade);
        let r = signed_response(&mut c, 502, "bad gateway");
        assert_failure(
            run(&c, op, &[r.clone(), r.clone()]),
            "unknown",
            "unexpected_response",
        );
        let mut unsigned = r.clone();
        unsigned.headers.clear();
        assert_failure(run(&c, op, &[unsigned]), "unknown", "signature_error");
        let mut invalid = r.clone();
        invalid.headers[3] = header("Wechatpay-Signature", "YmFk");
        assert_failure(run(&c, op, &[invalid]), "unknown", "signature_error");
        let mut wrong_key = r;
        wrong_key.headers[2] = header("Wechatpay-Serial", "FA0011");
        assert_failure(run(&c, op, &[wrong_key]), "unknown", "signature_error");
    }
}

fn check_signed_refusals(op: Operation) {
    use Operation::*;
    let both_refunds = &[CreateRefund, QueryRefund];
    let mut c = call(Role::Trade);
    for (status, code, diagnostic, rejecting) in [
        (400, "INVALID_REQUEST", "invalid_request", &[][..]),
        (400, "PARAM_ERROR", "param_error", &OPS),
        (401, "SIGN_ERROR", "sign_error", &OPS),
        (403, "NO_AUTH", "no_auth", &OPS),
        (429, "FREQUENCY_LIMITED", "frequency_limited", &OPS),
        (
            400,
            "APPID_MCHID_NOT_MATCH",
            "appid_mchid_not_match",
            &[CreatePayment],
        ),
        (400, "ORDERPAID", "orderpaid", &[ClosePayment]),
        (
            404,
            "ORDER_NOT_EXIST",
            "order_not_exist",
            &[ClosePayment, QueryPayment],
        ),
        (
            404,
            "RESOURCE_NOT_EXISTS",
            "resource_not_exists",
            both_refunds,
        ),
        (403, "NOT_ENOUGH", "not_enough", &[CreateRefund]),
        (403, "OUT_TRADE_NO_USED", "out_trade_no_used", &[]),
        (400, "ORDER_CLOSED", "order_closed", &[]),
        (404, "NOT_FOUND", "route_not_found", &[]),
        (400, "SYSTEM_ERROR", "system_error", &[]),
        (400, "RETRY_LATER", "retry_later", &[]),
        (400, "FUTURE.CODE-NAME", "future_code_name", &[]),
        (400, "TIMEOUT_INFERRED_CLOSE", "unknown_error", &[]),
        (400, "00000001", "unknown_error", &[]),
        (400, "private response text", "unknown_error", &[]),
    ] {
        let body = format!(r#"{{"code":"{code}","message":"discard"}}"#);
        for http in [200, 202, 302, 400, 401, 403, 404, 408, 409, 429, 500, 503] {
            let r = signed_response(&mut c, http, &body);
            let rejected = http == status && rejecting.contains(&op);
            let expected = if rejected && op == QueryPayment && code == "ORDER_NOT_EXIST" {
                "not_found"
            } else {
                diagnostic
            };
            assert_failure(
                run(&c, op, std::slice::from_ref(&r)),
                if rejected { "rejected" } else { "unknown" },
                expected,
            );
            if rejected {
                let mut unsigned = r.clone();
                unsigned.headers.clear();
                assert_failure(run(&c, op, &[unsigned]), "unknown", "signature_error");
            }
        }
    }
}

#[test]
fn create_refund_rejects_only_its_signed_refusals() {
    check_signed_refusals(Operation::CreateRefund);
}

#[test]
fn close_rejects_only_its_signed_refusals() {
    check_signed_refusals(Operation::ClosePayment);
}

#[test]
fn create_payment_rejects_only_its_signed_refusals() {
    check_signed_refusals(Operation::CreatePayment);
}

#[test]
fn payment_query_rejects_only_its_signed_lookup_errors() {
    check_signed_refusals(Operation::QueryPayment);
}

#[test]
fn refund_query_rejects_only_its_signed_lookup_errors() {
    check_signed_refusals(Operation::QueryRefund);
}

#[test]
fn rejects_signed_garbage_truncation_duplicates_empty_and_unexpected_success_statuses() {
    for op in OPS {
        let mut c = call(Role::Trade);
        for body in [
            "",
            "{",
            "code=SUCCESS",
            r#"{"x":0,"x":1}"#,
            "[]",
            r#"{"amount":1.0}"#,
        ] {
            let r = signed_response(&mut c, 200, body);
            assert_failure(run(&c, op, &[r]), "unknown", "malformed");
        }
        for status in [201, 202, 408, 409] {
            let r = signed_response(&mut c, status, r#"{"code_url":"fake"}"#);
            assert_failure(run(&c, op, &[r]), "unknown", "malformed");
        }
        let r = signed_response(&mut c, 502, "bad gateway");
        assert_failure(run(&c, op, &[r]), "unknown", "server_error");
    }
}

#[test]
fn verification_uses_exact_raw_bytes_single_case_insensitive_headers_and_serial() {
    let mut c = call(Role::Verify);
    let body = format!(" \n{}\t", transaction("SUCCESS"));
    let r = signed_response(&mut c, 200, &body);
    c.crypto.verify_serial = "FA0011";
    let mut rotated = r.clone();
    rotated.headers[2] = header("wEcHaTpAy-sErIaL", "FA0011");
    rotated.headers.push(header(
        "Wechatpay-Signature-Type",
        "WECHATPAY2-SHA256-RSA2048",
    ));
    assert_eq!(
        done(c.query_payment(&order(), &[rotated.clone()])).status,
        "paid"
    );
    assert_failure(
        c.query_payment(&order(), &[r]),
        "unknown",
        "signature_error",
    );
    let mut changed = rotated.clone();
    changed.body.pop();
    assert_failure(
        c.query_payment(&order(), &[changed]),
        "unknown",
        "signature_error",
    );
    for idx in 0..5 {
        for mutator in 0..4 {
            let mut bad = rotated.clone();
            match mutator {
                0 if idx == 4 => continue, // Signature-Type is optional.
                0 => {
                    bad.headers.remove(idx);
                }
                1 => {
                    let mut dup = bad.headers[idx].clone();
                    dup.0 = dup.0.to_lowercase();
                    bad.headers.push(dup);
                }
                2 => bad.headers[idx].1.push("duplicate".into()),
                _ => bad.headers[idx].1 = vec!["".into()],
            }
            assert_failure(
                c.query_payment(&order(), &[bad]),
                "unknown",
                "signature_error",
            );
        }
    }
    for (idx, value) in [
        (0, "-1"),
        (0, "+1704067200"),
        (0, "1e5"),
        (0, "9223372036854775808"),
        (1, "fake\nnonce"),
        (2, "not a serial"),
        (3, "Zh=="),
        (3, "AA"),
        (4, "unknown"),
    ] {
        let mut bad = rotated.clone();
        bad.headers[idx].1 = vec![value.into()];
        assert_failure(
            c.query_payment(&order(), &[bad]),
            "unknown",
            "signature_error",
        );
    }
}

#[test]
fn response_clock_window_accepts_both_endpoints() {
    let mut c = call(Role::Trade);
    let r = signed_response(&mut c, 204, "");
    for (offset, ns, accepted) in [
        (-301, 999_999_999, false),
        (-300, 0, true),
        (0, 0, true),
        (300, 0, true),
        (300, 1, false),
        (301, 0, false),
    ] {
        c.now = (TS + offset, ns);
        let out = c.close_payment(&order(), std::slice::from_ref(&r));
        if accepted {
            assert_eq!(done(out).status, "closed");
        } else {
            assert_failure(out, "unknown", "stale_response");
        }
    }
}

#[test]
fn native_create_limits_qr_lifetime_and_preserves_unexpected_returned_amount() {
    let mut c = call(Role::Trade);
    let mut o = order();
    let body = r#"{"code_url":"weixin://wxpay/bizpayurl?pr=fake","amount":{"total":151,"currency":"CNY"}}"#;
    let r = signed_response(&mut c, 200, body);
    for (deadline, expected) in [
        (None, Some(7200)),
        (Some(7201), Some(7200)),
        (Some(100), Some(100)),
        (Some(0), None),
        (Some(-1), None),
    ] {
        o.pay_before = deadline.map(|delta| utc((TS + delta, 0)));
        let p = done(c.create_payment(sale(&o), std::slice::from_ref(&r)));
        assert_eq!(
            (
                p.status.as_str(),
                p.binding.as_str(),
                p.money.amount.as_str()
            ),
            ("pending", "order-id", "151")
        );
        let i = p.instruction.unwrap();
        assert_eq!(
            (i.kind.as_str(), i.value.as_str()),
            ("qr", "weixin://wxpay/bizpayurl?pr=fake")
        );
        assert!(i.fields.is_empty() && p.upstream_id.is_none() && p.paid_at.is_none());
        assert_eq!(
            p.expires_at.map(|t| timestamp(&t)),
            expected.map(|delta| (TS + delta, 0))
        );
    }
    let r = signed_response(&mut c, 200, r#"{"code_url":"fake"}"#);
    assert_eq!(done(c.create_payment(sale(&o), &[r])).money.amount, "150");
    for bad in [r#"{"code_url":""}"#, "{}", r#"{"code_url":"a\nb"}"#] {
        let r = signed_response(&mut c, 200, bad);
        assert_failure(c.create_payment(sale(&o), &[r]), "unknown", "malformed");
    }
}

#[test]
fn close_requires_signed_empty_204_and_retains_known_transaction_id() {
    let mut c = call(Role::Trade);
    let mut o = order();
    o.upstream_id = Some(TX.into());
    let r = signed_response(&mut c, 204, "");
    let p = done(c.close_payment(&o, &[r]));
    assert_eq!(
        (
            p.status.as_str(),
            p.binding.as_str(),
            p.upstream_id.as_deref()
        ),
        ("closed", "order-id", Some(TX))
    );
    assert!(p.movements.is_empty() && p.instruction.is_none() && p.paid_at.is_none());
    for (status, body) in [
        (200, "{}"),
        (204, " "),
        (204, "{}"),
        (204, r#"{"code":"NO_AUTH"}"#),
    ] {
        let r = signed_response(&mut c, status, body);
        assert_failure(c.close_payment(&o, &[r]), "unknown", "malformed");
    }
}

#[test]
fn maps_all_payment_states_without_inventing_movements_or_times() {
    for role in [Role::Trade, Role::Verify] {
        let mut c = call(role);
        for (state, status) in [
            ("SUCCESS", "paid"),
            ("NOTPAY", "unknown"),
            ("USERPAYING", "unknown"),
            ("CLOSED", "unknown"),
            ("REFUND", "unknown"),
            ("PAYERROR", "unknown"),
            ("REVOKED", "unknown"),
            ("FUTURE", "unknown"),
        ] {
            let doc = transaction(state);
            let r = signed_response(&mut c, 200, &doc);
            let p = done(c.query_payment(&order(), &[r]));
            assert_eq!(
                (
                    p.status.as_str(),
                    p.binding.as_str(),
                    p.upstream_id.as_deref()
                ),
                (status, "order-id", Some(TX))
            );
            assert!(p.instruction.is_none() && p.movements.is_empty() && p.paid_at.is_none());
        }
        for state in ["SUCCESS", "REFUND"] {
            let doc = append_field(
                &transaction(state),
                r#""success_time":"2024-01-01T08:00:00.123+08:00""#,
            );
            let r = signed_response(&mut c, 200, &doc);
            let p = done(c.query_payment(&order(), &[r]));
            assert_eq!(p.paid_at.map(|t| timestamp(&t)), Some((TS, 123_000_000)));
            assert!(p.movements.is_empty());
        }
        for state in ["NOTPAY", "USERPAYING", "SUCCESS"] {
            let doc = transaction(state).replace(&format!(r#","transaction_id":"{TX}""#), "");
            let r = signed_response(&mut c, 200, &doc);
            let out = c.query_payment(&order(), &[r]);
            if state == "SUCCESS" {
                assert_failure(out, "unknown", "malformed");
            } else {
                assert!(done(out).upstream_id.is_none());
            }
        }
    }
}

#[test]
fn signed_payment_and_refund_identity_fields_checked_even_on_errors() {
    for op in OPS {
        let mut c = call(Role::Trade);
        for field in ["mchid", "appid", "out_trade_no", "out_refund_no"] {
            let doc = append_field(r#"{"code":"NO_AUTH"}"#, &format!(r#""{field}":"wrong""#));
            let r = signed_response(&mut c, 403, &doc);
            assert_failure(run(&c, op, &[r]), "unknown", "identity_mismatch");
        }
    }
    let mut c = call(Role::Verify);
    for (from, to) in [
        (MCH, "wrong-merchant"),
        (APP, "wrong-app"),
        (WIRE, "wrong-order"),
    ] {
        let doc = transaction("SUCCESS").replace(&format!("\"{from}\""), &format!("\"{to}\""));
        let r = signed_response(&mut c, 200, &doc);
        assert_failure(
            c.query_payment(&order(), &[r]),
            "unknown",
            "identity_mismatch",
        );
    }
    let mut o = order();
    o.upstream_id = Some("0000000000000005".into());
    let r = signed_response(&mut c, 200, &transaction("SUCCESS"));
    assert_failure(c.query_payment(&o, &[r]), "unknown", "identity_mismatch");
}

#[test]
fn payment_amount_distinguishes_zero_from_negative_zero() {
    let mut c = call(Role::Verify);
    let body = transaction("SUCCESS");
    let positive = signed_response(&mut c, 200, &body.replace(":150", ":0"));
    assert_eq!(
        done(c.query_payment(&order(), &[positive])).money.amount,
        "0"
    );
    let negative = signed_response(&mut c, 200, &body.replace(":150", ":-0"));
    assert_failure(
        c.query_payment(&order(), &[negative]),
        "unknown",
        "malformed",
    );
}

#[test]
fn payment_query_requires_observed_total_and_currency() {
    let mut c = call(Role::Verify);
    let body = transaction("SUCCESS");
    for field in ["amount", "total", "currency"] {
        let r = signed_response(&mut c, 200, &body.replace(field, "omitted"));
        assert_failure(c.query_payment(&order(), &[r]), "unknown", "malformed");
    }
    for bad in [
        "null",
        "[]",
        "{}",
        r#"{"total":-1,"currency":"CNY"}"#,
        r#"{"total":"150","currency":"CNY"}"#,
        r#"{"total":9223372036854775808,"currency":"CNY"}"#,
        r#"{"total":150,"currency":null}"#,
        r#"{"total":150,"currency":"invalid"}"#,
    ] {
        let r = signed_response(
            &mut c,
            200,
            &body.replace(r#"{"total":150,"currency":"CNY"}"#, bad),
        );
        assert_failure(c.query_payment(&order(), &[r]), "unknown", "malformed");
    }
    let r = signed_response(
        &mut c,
        200,
        &body.replace(":150", ":151").replace("CNY", "USD"),
    );
    let m = done(c.query_payment(&order(), &[r])).money;
    assert_eq!((m.amount.as_str(), m.currency.as_str()), ("151", "USD"));
}

#[test]
fn native_create_can_echo_only_when_the_entire_amount_is_absent() {
    let mut c = call(Role::Trade);
    for amount in ["null", "{}", r#"{"total":150}"#, r#"{"currency":"CNY"}"#] {
        let r = signed_response(
            &mut c,
            200,
            &format!(r#"{{"code_url":"fake","amount":{amount}}}"#),
        );
        assert_failure(
            c.create_payment(sale(&order()), &[r]),
            "unknown",
            "malformed",
        );
    }
}

#[test]
fn payment_success_time_conflicting_with_unpaid_states_yields_unknown() {
    let mut c = call(Role::Verify);
    for state in ["NOTPAY", "USERPAYING", "CLOSED"] {
        let doc = append_field(
            &transaction(state),
            r#""success_time":"2024-01-01T00:00:00Z""#,
        );
        let r = signed_response(&mut c, 200, &doc);
        let p = done(c.query_payment(&order(), &[r]));
        assert_eq!(p.status, "unknown");
        assert_eq!(p.paid_at.map(|t| timestamp(&t)), Some((TS, 0)));
        assert!(p.movements.is_empty());
    }
    let doc = append_field(
        &transaction("SUCCESS"),
        r#""success_time":"2024-02-30T00:00:00Z""#,
    );
    let r = signed_response(&mut c, 200, &doc);
    assert_failure(c.query_payment(&order(), &[r]), "unknown", "malformed");
}

#[test]
fn maps_both_refund_operations_partial_and_full_with_observed_total_currency_and_amount() {
    let mut c = call(Role::Trade);
    let o = order();
    for (state, status) in [
        ("SUCCESS", "succeeded"),
        ("PROCESSING", "pending"),
        ("CLOSED", "failed"),
        ("FUTURE", "unknown"),
    ] {
        for amount in ["50", "150"] {
            let requested = fen(amount);
            let doc = refund_doc(state).replace(r#""refund":50"#, &format!(r#""refund":{amount}"#));
            let r = signed_response(&mut c, 200, &doc);
            for create in [false, true] {
                let input = refund_input(&o, &requested);
                let rs = std::slice::from_ref(&r);
                let result = done(if create {
                    c.create_refund(input, None, rs)
                } else {
                    c.query_refund(input, rs)
                });
                assert_eq!(
                    (
                        result.status.as_str(),
                        result.binding.as_str(),
                        result.upstream_refund_id.as_deref()
                    ),
                    (status, "refund-id", Some(REFUND_TX))
                );
                assert_eq!(
                    (result.total.amount.as_str(), result.money.amount.as_str()),
                    ("150", amount)
                );
                assert!(result.succeeded_at.is_none());
            }
        }
    }
    let requested = fen("50");
    let doc = append_field(
        &refund_doc("SUCCESS")
            .replace("150", "160")
            .replace(":50", ":55")
            .replace("CNY", "USD"),
        r#""success_time":"2023-12-31T19:00:00-05:00""#,
    );
    let r = signed_response(&mut c, 200, &doc);
    let refund = done(c.query_refund(refund_input(&o, &requested), &[r]));
    assert_eq!(
        (
            refund.total.amount.as_str(),
            refund.money.amount.as_str(),
            refund.money.currency.as_str(),
            refund.total.currency.as_str()
        ),
        ("160", "55", "USD", "USD")
    );
    assert_eq!(refund.succeeded_at.map(|t| timestamp(&t)), Some((TS, 0)));
}

#[test]
fn abnormal_refund_remains_unknown_and_can_later_succeed() {
    let mut c = call(Role::Trade);
    let o = order();
    let m = fen("50");
    let r = signed_response(&mut c, 200, &refund_doc("ABNORMAL"));
    for refund in [
        c.create_refund(refund_input(&o, &m), None, std::slice::from_ref(&r)),
        c.query_refund(refund_input(&o, &m), &[r]),
    ] {
        let refund = done(refund);
        assert_eq!(refund.status, "unknown");
        assert_eq!(refund.upstream_refund_id.as_deref(), Some(REFUND_TX));
        assert!(refund.succeeded_at.is_none());
    }
    let r = signed_response(&mut c, 200, &refund_doc("SUCCESS"));
    let refund = done(c.query_refund(
        RefundInput {
            upstream_refund_id: Some(REFUND_TX),
            ..refund_input(&o, &m)
        },
        &[r],
    ));
    assert_eq!(refund.status, "succeeded");
}

#[test]
fn refund_above_observed_order_total_has_unknown_status() {
    let mut c = call(Role::Trade);
    let o = order();
    let m = fen("50");
    for amount in ["151", "1000"] {
        for state in ["SUCCESS", "CLOSED"] {
            let doc = refund_doc(state).replace(r#""refund":50"#, &format!(r#""refund":{amount}"#));
            let r = signed_response(&mut c, 200, &doc);
            for out in [
                c.create_refund(refund_input(&o, &m), None, std::slice::from_ref(&r)),
                c.query_refund(refund_input(&o, &m), &[r]),
            ] {
                let refund = done(out);
                assert_eq!(
                    (
                        refund.status.as_str(),
                        refund.money.amount.as_str(),
                        refund.total.amount.as_str()
                    ),
                    ("unknown", amount, "150")
                );
                assert!(refund.succeeded_at.is_none());
            }
        }
    }
}

#[test]
fn refunds_require_observed_refund_total_and_currency() {
    let mut c = call(Role::Trade);
    for field in ["amount", "refund", "total", "currency"] {
        let doc = refund_doc("PROCESSING").replace(&format!(r#""{field}":"#), r#""omitted":"#);
        let r = signed_response(&mut c, 200, &doc);
        for op in [Operation::CreateRefund, Operation::QueryRefund] {
            assert_failure(
                run(&c, op, std::slice::from_ref(&r)),
                "unknown",
                "malformed",
            );
        }
    }
}

#[test]
fn refund_success_time_conflicting_with_status_yields_unknown() {
    let mut c = call(Role::Trade);
    let o = order();
    let m = fen("50");
    for state in ["PROCESSING", "CLOSED", "ABNORMAL"] {
        let doc = append_field(
            &refund_doc(state),
            r#""success_time":"2024-01-01T00:00:00Z""#,
        );
        let r = signed_response(&mut c, 200, &doc);
        for result in [
            c.create_refund(refund_input(&o, &m), None, std::slice::from_ref(&r)),
            c.query_refund(refund_input(&o, &m), std::slice::from_ref(&r)),
        ] {
            let refund = done(result);
            assert_eq!(refund.status, "unknown");
            assert!(refund.succeeded_at.is_none());
        }
    }
}

#[test]
fn missing_transaction_id_distinguishes_unpaid_conflicts_from_malformed_paid_reports() {
    let mut c = call(Role::Verify);
    let mut o = order();
    for known in [None, Some(TX)] {
        o.upstream_id = known.map(String::from);
        for state in ["NOTPAY", "USERPAYING", "CLOSED", "REFUND", "SUCCESS"] {
            let doc = transaction(state).replace("transaction_id", "omitted");
            let r = signed_response(&mut c, 200, &doc);
            let p = c.query_payment(&o, &[r]);
            if matches!(state, "SUCCESS" | "REFUND") {
                assert_failure(p, "unknown", "malformed");
                continue;
            }
            let p = done(p);
            let expected = match (known, state) {
                (Some(_), _) => "unknown",
                (None, "CLOSED") => "closed",
                _ => "pending",
            };
            assert_eq!(
                (p.status.as_str(), p.upstream_id.as_deref()),
                (expected, None)
            );
            assert!(p.movements.is_empty() && p.paid_at.is_none());
        }
    }
}

#[test]
fn refund_reports_require_the_original_transaction_id() {
    let mut c = call(Role::Trade);
    let mut o = order();
    let m = fen("50");
    for known in [None, Some(TX)] {
        o.upstream_id = known.map(String::from);
        for (doc, error) in [
            (
                refund_doc("PROCESSING").replace("transaction_id", "omitted"),
                "malformed",
            ),
            (
                refund_doc("PROCESSING").replace(TX, "bad id"),
                if known.is_some() {
                    "identity_mismatch"
                } else {
                    "malformed"
                },
            ),
        ] {
            let r = signed_response(&mut c, 200, &doc);
            assert_failure(
                c.create_refund(refund_input(&o, &m), None, std::slice::from_ref(&r)),
                "unknown",
                error,
            );
            assert_failure(c.query_refund(refund_input(&o, &m), &[r]), "unknown", error);
        }
    }
}

#[test]
fn signed_refund_lookup_errors_must_match_any_returned_refund_id() {
    let mut c = call(Role::Verify);
    let o = order();
    let m = fen("50");
    let input = RefundInput {
        upstream_refund_id: Some(REFUND_TX),
        ..refund_input(&o, &m)
    };
    let r = signed_response(
        &mut c,
        404,
        r#"{"code":"RESOURCE_NOT_EXISTS","refund_id":"wrong"}"#,
    );
    assert_failure(c.query_refund(input, &[r]), "unknown", "identity_mismatch");
}

#[test]
fn refund_binds_both_wire_ids_and_any_known_upstream_refund_id() {
    let mut c = call(Role::Verify);
    let o = order();
    let m = fen("50");
    for bad in [WIRE, REFUND_WIRE] {
        for op in [Operation::CreateRefund, Operation::QueryRefund] {
            let r = signed_response(&mut c, 200, &refund_doc("SUCCESS").replace(bad, "wrong"));
            assert_failure(run(&c, op, &[r]), "unknown", "identity_mismatch");
        }
    }
    let r = signed_response(&mut c, 200, &refund_doc("SUCCESS"));
    let input = RefundInput {
        upstream_refund_id: Some("wrong"),
        ..refund_input(&o, &m)
    };
    assert_failure(c.query_refund(input, &[r]), "unknown", "identity_mismatch");
    for field in ["out_trade_no", "out_refund_no", "refund_id", "status"] {
        let r = signed_response(
            &mut c,
            200,
            &refund_doc("SUCCESS").replace(field, "ignored"),
        );
        assert_failure(
            c.query_refund(refund_input(&o, &m), &[r]),
            "unknown",
            "malformed",
        );
    }
}

#[test]
fn payment_query_cannot_distinguish_a_partial_return_from_a_full_return() {
    let mut c = call(Role::Verify);
    let o = order();
    for amount in ["50", "150"] {
        let m = fen(amount);
        let body =
            refund_doc("SUCCESS").replace(r#""refund":50"#, &format!(r#""refund":{amount}"#));
        let r = signed_response(&mut c, 200, &body);
        let refund = done(c.query_refund(refund_input(&o, &m), &[r]));
        assert_eq!(
            (refund.status.as_str(), refund.money.amount.as_str()),
            ("succeeded", amount)
        );
        let r = signed_response(&mut c, 200, &transaction("REFUND"));
        let payment = done(c.query_payment(&o, &[r]));
        assert_eq!(payment.status, "unknown");
        assert_eq!(payment.upstream_id.as_deref(), Some(TX));
        assert!(payment.movements.is_empty());
    }
}

#[test]
fn authenticated_non_http_response_cannot_complete_an_operation() {
    let mut c = call(Role::Trade);
    let mut r = signed_response(&mut c, 204, "");
    r.transport = "other".into();
    assert_failure(
        c.close_payment(&order(), &[r]),
        "unknown",
        "unexpected_response",
    );
}

#[test]
fn verify_manifest_admits_unpaid_queries_without_a_transaction_id() {
    let manifest = json::object(include_bytes!("../../../verify/manifest.json")).unwrap();
    assert!(
        manifest
            .pointer("/requires")
            .unwrap()
            .array()
            .unwrap()
            .iter()
            .any(|cap| cap.string() == Some("create.late-upstream-id@1"))
    );
    let mut c = call(Role::Verify);
    let r = signed_response(
        &mut c,
        200,
        &transaction("NOTPAY").replace("transaction_id", "omitted"),
    );
    let p = done(c.query_payment(&order(), &[r]));
    assert_eq!(p.status, "pending");
    assert!(p.upstream_id.is_none());
}
