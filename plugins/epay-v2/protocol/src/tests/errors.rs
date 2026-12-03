use super::*;

fn operation_error(op: Operation, responses: &[Response]) -> Failure {
    let a = api("", false);
    let o = order();
    let m = money("125");
    match op {
        Operation::Create => failure(a.create_payment(create(&o, &[]), responses)),
        Operation::Query => failure(a.query_payment(&o, responses)),
        Operation::Close => failure(a.close_payment(&o, responses)),
        Operation::Refund => failure(a.create_refund(refund(&o, &m), responses)),
        Operation::RefundQuery => failure(a.query_refund(refund(&o, &m), responses)),
    }
}

#[test]
fn unsigned_create_and_query_refusals_ignore_message_text() {
    for op in [Operation::Create, Operation::Query, Operation::RefundQuery] {
        for msg in [
            "通道拒绝下单",
            "订单已支付",
            "订单不存在",
            "退款失败",
            "订单未支付",
            "退款金额超过可退金额",
            "退款单号已存在",
            "退款单不存在",
            "retry",
            "",
            "unknown",
        ] {
            let err = unsigned_refusal(op, msg);
            assert!(
                matches!(&err, Failure::Rejected(s) if s == "upstream_refused"),
                "{msg:?} gave {err:?}"
            );
        }
    }
}

fn unsigned_refusal(op: Operation, msg: &str) -> Failure {
    let msg = kaivo_upstream_sdk::json::quote(msg);
    let body = format!(r#"{{"msg":{msg},"code":-1}}"#);
    operation_error(op, &[http(200, body.as_bytes())])
}

#[test]
fn unsigned_refusals_use_the_operation_specific_code() {
    for (msg, close, refund) in [
        ("订单已支付", Some("order_paid"), None),
        ("退款失败", None, Some("refund_failed")),
        ("订单未支付", None, Some("order_unpaid")),
        (
            "退款金额超过可退金额",
            None,
            Some("refund_exceeds_refundable"),
        ),
        (
            "订单不存在",
            Some("order_not_found"),
            Some("order_not_found"),
        ),
    ] {
        for (op, expected) in [(Operation::Close, close), (Operation::Refund, refund)] {
            let err = unsigned_refusal(op, msg);
            let correct = match expected {
                Some(code) => matches!(&err, Failure::Rejected(s) if s == code),
                None => matches!(&err, Failure::Unknown(s) if s == "unsigned_refusal"),
            };
            assert!(correct, "{msg:?} expected {expected:?}, got {err:?}");
        }
    }
}

#[test]
fn unsigned_close_and_refund_require_an_exact_refusal_message() {
    for op in [Operation::Close, Operation::Refund] {
        for msg in [
            " 订单不存在",
            "订单不存在 ",
            "错误：订单不存在",
            "订单不存在，请重试",
            "退款单号已存在",
            "系统错误",
            "retry",
            "",
        ] {
            let err = unsigned_refusal(op, msg);
            assert!(
                matches!(&err, Failure::Unknown(s) if s == "unsigned_refusal"),
                "{msg:?} gave {err:?}"
            );
        }
    }
}

#[test]
fn no_endpoint_completes_an_ambiguous_exchange() {
    for op in [
        Operation::Create,
        Operation::Query,
        Operation::Close,
        Operation::Refund,
        Operation::RefundQuery,
    ] {
        for status in [201, 202, 204, 302, 400, 403, 408, 409, 500, 502, 503] {
            let resp = http(status, r#"{"code":-1,"msg":"订单不存在"}"#.as_bytes());
            assert!(
                matches!(operation_error(op,&[resp]),Failure::Unknown(s) if s == "unexpected_response")
            );
        }
        for body in [
            b"".as_slice(),
            b"bad gateway",
            b"[]",
            br#"{"code":0"#,
            br#"{"code":52,"msg":"system"}"#,
            br#"{"msg":"error"}"#,
            br#"{"code":-1}"#,
            br#"{"code":"-1","msg":"error"}"#,
            r#"{"code":-1.0,"msg":"订单不存在"}"#.as_bytes(),
            br#"{"code":-1,"msg":{}}"#,
            r#"{"code":-1,"msg":"订单不存在","extra":null}"#.as_bytes(),
            r#"{"code":-1,"msg":"订单不存在","sign":"bad"}"#.as_bytes(),
            br#"{"code":-1,"code":0,"msg":"error"}"#,
            br#"{"code":0.0}"#,
        ] {
            assert!(
                matches!(operation_error(op,&[http(200,body)]),Failure::Unknown(s) if s == "invalid_response"),
                "{body:?}"
            );
        }
        let mut garbage = http(200, br#"{"code":-1,"msg":"error"}"#);
        garbage.transport = "unknown".into();
        assert!(
            matches!(operation_error(op,&[garbage]),Failure::Unknown(s) if s=="unexpected_response")
        );
        let resp = http(200, b"{}");
        assert!(
            matches!(operation_error(op,&[resp.clone(),resp]),Failure::Unknown(s) if s == "unexpected_response")
        );
        for body in [
            br#"{"code":0,"msg":"success"}"#.as_slice(),
            br#"{"code":0,"msg":"success","sign":"ZmFrZS11bmFwcHJvdmVk","sign_type":"RSA"}"#,
        ] {
            assert!(
                matches!(operation_error(op,&[http(200,body)]),Failure::Unknown(s) if s=="signature_error")
            );
        }
    }
}

#[test]
fn query_malformed_fields_cannot_manufacture_payment_or_refund_facts() {
    let o = order();
    let m = money("125");
    for key in ["trade_no", "out_trade_no", "status"] {
        let mut f = query_fields();
        f.remove(key);
        is_unknown(query(&f, &o), "invalid_response");
    }
    for key in [
        "refund_no",
        "out_refund_no",
        "out_trade_no",
        "trade_no",
        "status",
    ] {
        let mut f = refund_fields();
        f.remove(key);
        let (a, r) = sample(&f);
        is_unknown(a.query_refund(refund(&o, &m), &[r]), "invalid_response");
    }
    let mut f = refund_fields();
    f.insert("money", r#""1.251""#);
    let (a, r) = sample(&f);
    is_unknown(a.query_refund(refund(&o, &m), &[r]), "invalid_response");
}

#[test]
fn full_refund_needs_no_synthetic_time_and_amount_mismatch_stays_observable() {
    let mut f = query_fields();
    f.remove("endtime");
    f.insert("status", "2");
    f.insert("refundmoney", r#""2.50""#);
    let p = done(query(&f, &order()));
    assert_eq!(p.status, "reversed");
    assert!(p.paid_at.is_none());
    assert_eq!(p.movements.len(), 2);
    f.insert("money", r#""0.00""#);
    let p = done(query(&f, &order()));
    assert_eq!(p.money.amount, "0");
    assert_eq!(p.status, "unknown");
    assert!(p.movements.is_empty());
}
