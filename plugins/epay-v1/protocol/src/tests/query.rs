use super::*;
use std::collections::BTreeMap;

fn run(order: &Order, responses: &[Response], timeout: &str) -> Step {
    query_payment(
        order,
        responses,
        Endpoint::new("42".into(), timeout).as_ref(),
        || timestamp("2024-02-28T16:40:00Z"),
    )
}

fn response(status: u16, body: &[u8]) -> Step {
    run(&order("A"), &[http(status, body)], "2400")
}

// Values are JSON tokens. Each test can replace or omit a member of the paid response.
fn order_body(changes: &[(&str, Option<&str>)]) -> Vec<u8> {
    let mut fields = BTreeMap::from([
        ("code", "1"),
        ("trade_no", r#""T7""#),
        ("out_trade_no", r#""A""#),
        ("pid", "42"),
        ("money", r#""1.50""#),
        ("status", "1"),
        ("endtime", r#""2024-02-29 00:00:01""#),
    ]);
    for &(key, value) in changes {
        if let Some(value) = value {
            fields.insert(key, value);
        } else {
            fields.remove(key);
        }
    }
    let members: Vec<_> = fields
        .iter()
        .map(|(key, value)| format!(r#""{key}":{value}"#))
        .collect();
    format!("{{{}}}", members.join(",")).into_bytes()
}

#[test]
fn get_encodes_the_entire_placeholder_in_the_key_value() {
    let Step::Request(r) = run(&order("A &+/"), &[], "2400") else {
        panic!("expected request")
    };
    assert_eq!(r.method, "GET");
    assert_eq!(r.endpoint, "api");
    assert_eq!(
        r.target,
        "/api.php?act=order&key=%7B%7Bsecret%3Amerchant_key%7D%7D&out_trade_no=A+%26%2B%2F&pid=42"
    );
    assert!(r.headers.is_empty() && r.body.is_empty());
}

#[test]
fn paid_uses_response_money_and_converts_shanghai_midnight_to_utc() {
    let p = payment(response(
        200,
        &order_body(&[("addtime", Some(r#""2024-02-28 23:59:59""#))]),
    ));
    assert_eq!(p.order_id, "host-order");
    assert_eq!(p.upstream_id.as_deref(), Some("T7"));
    assert_eq!(
        (p.money.amount.as_str(), p.money.currency.as_str()),
        ("150", "CNY")
    );
    assert_eq!(p.status, "paid");
    assert_eq!(p.binding, "order-id");
    let t = p.paid_at.unwrap();
    assert_eq!(
        time::format((t.seconds, t.nanos)).as_deref(),
        Some("2024-02-28T16:00:01Z")
    );
    assert!(p.instruction.is_none() && p.expires_at.is_none() && p.movements.is_empty());
}

fn unpaid(addtime: Option<&str>) -> Step {
    response(
        200,
        &order_body(&[("status", Some("0")), ("addtime", addtime)]),
    )
}

fn assert_closed(step: Step) {
    let Step::Done(result) = step else {
        panic!("expected payment: {step:?}")
    };
    let (p, extra) = *result;
    assert_eq!(extra.code.as_deref(), Some("timeout_inferred_close"));
    assert!(extra.state.is_none());
    assert_eq!(p.status, "closed");
    assert_eq!(p.binding, "order-id");
    assert_eq!(p.upstream_id.as_deref(), Some("T7"));
    assert!(p.paid_at.is_none());
}

#[test]
fn unpaid_closes_at_the_threshold_inclusively_with_an_inference_code() {
    let pending = payment(unpaid(Some(r#""2024-02-29 00:00:01""#)));
    assert_eq!(pending.status, "pending");
    assert!(pending.paid_at.is_none());
    for addtime in [r#""2024-02-29 00:00:00""#, r#""2024-02-28 23:59:59""#] {
        assert_closed(unpaid(Some(addtime)));
    }
}

#[test]
fn inferred_close_also_requires_the_host_deadline_to_the_nanosecond() {
    let mut order = order("A");
    order.pay_before = Some(timestamp("2024-02-28T16:01:00.3Z"));
    let body = order_body(&[
        ("status", Some("0")),
        ("addtime", Some(r#""2024-02-29 00:00:00""#)),
    ]);
    let check = |order: &Order, now| {
        query_payment(order, &[http(200, &body)], Some(&config().endpoint), || {
            timestamp(now)
        })
    };
    let p = payment(check(&order, "2024-02-28T16:41:00.299999999Z"));
    assert_eq!(
        (p.status.as_str(), p.binding.as_str()),
        ("pending", "order-id")
    );
    assert_closed(check(&order, "2024-02-28T16:41:00.3Z"));
    order.pay_before = None;
    assert_eq!(
        payment(check(&order, "2024-03-01T00:00:00Z")).status,
        "pending"
    );
}

#[test]
fn unpaid_without_a_valid_addtime_is_unknown() {
    // The inferred close counts from addtime, so an unpaid order needs it.
    for addtime in [
        None,
        Some("null"),
        Some(r#""""#),
        Some("0"),
        Some(r#""2024-02-30 00:00:00""#),
        Some(r#""2024-02-29T00:00:00Z""#),
    ] {
        assert_unknown(unpaid(addtime), "response_time");
    }
}

#[test]
fn future_addtime_keeps_unpaid_pending_without_a_code() {
    for addtime in [r#""2024-02-29 00:45:01""#, r#""2024-02-29 00:44:59""#] {
        let p = payment(unpaid(Some(addtime)));
        assert_eq!(p.status, "pending");
        assert!(p.paid_at.is_none());
    }
}

#[test]
fn repeated_status_or_addtime_is_unknown() {
    for body in [
        br#"{"code":1,"trade_no":"T7","out_trade_no":"A","pid":42,"money":"1.50","status":0,"status":1,"addtime":"2024-02-29 00:00:00"}"#.as_slice(),
        br#"{"code":1,"trade_no":"T7","out_trade_no":"A","pid":42,"money":"1.50","status":0,"addtime":"2024-02-29 00:00:00","addtime":"2024-02-29 00:00:01"}"#,
    ] {
        assert_unknown(response(200, body), "response_json");
    }
}

#[test]
fn only_canonical_timeouts_in_range_allow_a_request() {
    for timeout in [
        "",
        "0",
        "-1",
        "01",
        "+1",
        "2592001",
        "abc",
        "1.0",
        " 1",
        "１",
        "99999999999999999999999",
    ] {
        assert_failed(run(&order("A"), &[], timeout), "config");
    }
    for timeout in ["1", "2592000"] {
        assert!(matches!(run(&order("A"), &[], timeout), Step::Request(_)));
    }
}

#[test]
fn missing_null_and_empty_paid_times_are_absent() {
    for endtime in [Some("null"), Some(r#""""#), None] {
        assert!(
            payment(response(200, &order_body(&[("endtime", endtime)])))
                .paid_at
                .is_none()
        );
    }
}

#[test]
fn matches_the_wire_order_and_the_known_transaction() {
    let mut order = order("A");
    let body = order_body(&[]);
    order.upstream_id = Some("other".into());
    assert_unknown(
        run(&order, &[http(200, &body)], "2400"),
        "response_identity",
    );
    order.upstream_id = Some("T7".into());
    assert_eq!(
        payment(run(&order, &[http(200, &body)], "2400")).order_id,
        "host-order"
    );
    let wrong = order_body(&[("out_trade_no", Some(r#""host-order""#))]);
    assert_unknown(
        run(&order, &[http(200, &wrong)], "2400"),
        "response_identity",
    );
    assert_failed(
        run(&order, &[http(200, &body), http(200, &body)], "2400"),
        "response_count",
    );
}

#[test]
fn accepts_bom_php_escapes_string_code_and_pid_and_ignores_pending_endtime() {
    let mut body = b"\xEF\xBB\xBF \n".to_vec();
    body.extend_from_slice(br#"{"code":"01","trade_no":"T\/\u8336","out_trade_no":"A","pid":"042","status":0,"money":"1","addtime":"2024-02-29 00:00:01","endtime":"unused","type":"","param":null,"extra":1e999} "#);
    let p = payment(response(200, &body));
    assert_eq!(p.upstream_id.as_deref(), Some("T/茶"));
    assert_eq!(p.status, "pending");
    assert!(p.paid_at.is_none());
}

#[test]
fn provider_rejection_precedes_order_fields() {
    for code in [r#""-001""#, "-1"] {
        let s = response(
            200,
            format!(r#"{{"code":{code},"money":false}}"#).as_bytes(),
        );
        assert!(matches!(s,Step::Fail(Failure::Rejected(code)) if code=="epay_code_-1"));
    }
    assert_unknown(response(502, b"bad"), "http_status");
    for body in [
        b"[".as_slice(),
        b"[]",
        b"{}{}",
        b"{}",
        br#"{"code":1.0}"#,
        b"{\"code\":1,\"ignored\":\"\xff\"}",
    ] {
        assert_unknown(response(200, body), "response_json");
    }
}

#[test]
fn query_recognizes_the_exact_decoded_order_not_found_message() {
    for body in [
        r#"{"code":-1,"msg":"\u8ba2\u5355\u53f7\u4e0d\u5b58\u5728"}"#,
        r#"{"code":-1,"msg":"订单号不存在"}"#,
        r#"{"msg":"订单号不存在","code":"-1"}"#,
        "\u{feff} \n{\"code\":-1,\"msg\":\"订单号不存在\"}\r\n",
    ] {
        let step = response(200, body.as_bytes());
        assert!(
            matches!(&step, Step::Fail(Failure::Rejected(code)) if code == "not_found"),
            "{body}: {step:?}"
        );
    }
}

#[test]
fn query_keeps_the_provider_code_for_other_or_ambiguous_messages() {
    for (body, expected) in [
        (r#"{"code":-1,"msg":"订单号不能为空"}"#, "epay_code_-1"),
        (r#"{"code":-1,"msg":"商户密钥错误"}"#, "epay_code_-1"),
        (r#"{"code":-1,"msg":""}"#, "epay_code_-1"),
        (r#"{"code":-1,"msg":" 订单号不存在"}"#, "epay_code_-1"),
        (r#"{"code":-1,"msg":"订单号不存在 "}"#, "epay_code_-1"),
        (r#"{"code":-1,"msg":"订单号不存在!"}"#, "epay_code_-1"),
        (r#"{"code":-1}"#, "epay_code_-1"),
        (r#"{"code":-1,"msg":null}"#, "epay_code_-1"),
        (r#"{"code":-1,"msg":7}"#, "epay_code_-1"),
        (r#"{"code":-1,"msg":{}}"#, "epay_code_-1"),
        (
            r#"{"code":-1,"msg":null,"msg":"订单号不存在"}"#,
            "epay_code_-1",
        ),
        (
            r#"{"code":-1,"msg":"订单号不存在","msg":null}"#,
            "epay_code_-1",
        ),
        (
            r#"{"code":-1,"msg":"订单号不存在","m\u0073g":"订单号不存在"}"#,
            "epay_code_-1",
        ),
        (
            r#"{"code":-1,"msg":7,"msg":null,"msg":"订单号不存在"}"#,
            "epay_code_-1",
        ),
        (r#"{"code":-2,"msg":"订单号不存在"}"#, "epay_code_-2"),
    ] {
        let step = response(200, body.as_bytes());
        assert!(
            matches!(&step, Step::Fail(Failure::Rejected(code)) if code == expected),
            "{body}: {step:?}"
        );
    }
}

#[test]
fn query_requires_http_200_and_valid_json_for_not_found() {
    let body = r#"{"code":-1,"msg":"订单号不存在"}"#.as_bytes();
    assert_unknown(response(500, body), "http_status");
    assert_unknown(response(200, &body[..body.len() - 1]), "response_json");
}

#[test]
fn successful_envelope_requires_matching_identity_valid_money_status_and_time() {
    for (k, bad, code) in [
        ("trade_no", r#""""#, "response_identity"),
        ("trade_no", "7", "response_identity"),
        ("out_trade_no", r#""B""#, "response_identity"),
        ("pid", r#""43""#, "response_identity"),
        ("pid", "42.0", "response_identity"),
        ("pid", r#""+42""#, "response_identity"),
        ("money", r#""1.234""#, "response_amount"),
        ("money", "1", "response_amount"),
        ("status", "2", "response_status"),
        ("status", "null", "response_status"),
        ("endtime", "0", "response_time"),
        ("endtime", r#""2023-02-29 00:00:00""#, "response_time"),
        ("endtime", r#""2024-01-01T00:00:00""#, "response_time"),
        ("endtime", r#""2024-01-01 00:00:00Z""#, "response_time"),
    ] {
        assert_unknown(response(200, &order_body(&[(k, Some(bad))])), code);
    }
}
