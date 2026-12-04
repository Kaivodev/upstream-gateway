mod documentation;
mod errors;
mod notifications;
use super::*;
use kaivo_upstream_sdk::types::UtcTime;
use std::collections::BTreeMap;

const NOW: Timestamp = (1_700_000_000, 0);
const ORDER: &str = "0000000000000001";
const REFUND: &str = "0000000000000002";
const TXN: &str = "T0000000000000001";
const PID: &str = "2088000000000001";
const SIG: &str = "ZmFrZS1zaWduYXR1cmU=";
const URL: &str = "https://merchant.example/cb?tag=a=b";

struct Fake {
    key: &'static str,
    expected: String,
}

impl Crypto for Fake {
    fn sign_base64(&self, key: &str, message: &[u8]) -> Result<String, Failure> {
        assert_eq!(key, self.key);
        assert_eq!(message, self.expected.as_bytes());
        Ok(SIG.into())
    }
    fn verify(&self, key: &str, id: Option<&str>, message: &[u8], signature: &[u8]) -> bool {
        assert_eq!(key, "epay_public_keys");
        assert_eq!(id, None);
        message == self.expected.as_bytes()
            && matches!(signature, b"fake-signature" | b"fake-secondary")
    }
}

fn settings(key: &str) -> Option<String> {
    Some(
        match key {
            "gateway" => "https://epay.example.com",
            "pid" => PID,
            "api_method" => "web",
            "product_name" => "Demo tea",
            _ => return None,
        }
        .into(),
    )
}

fn api(expected: &str, verify: bool) -> Api<Fake> {
    let (config, key) = if verify {
        (
            Config::query_from_lookup(settings).unwrap(),
            "query_private_key",
        )
    } else {
        (
            Config::from_lookup(settings).unwrap(),
            "merchant_private_key",
        )
    };
    Api {
        config,
        now: NOW,
        crypto: Fake {
            key,
            expected: expected.to_owned(),
        },
    }
}

fn money(amount: &str) -> Money {
    Money {
        amount: amount.into(),
        currency: "CNY".into(),
    }
}

fn order() -> Order {
    Order {
        order_id: ORDER.into(),
        wire_id: ORDER.into(),
        money: money("250"),
        created_at: UtcTime {
            seconds: NOW.0,
            nanos: 0,
        },
        pay_before: None,
        upstream_id: None,
        references: vec![],
        facts: vec![],
        state: None,
    }
}

fn create<'a>(o: &'a Order, attrs: &'a [Attribute]) -> Create<'a> {
    Create {
        order: o,
        method: "alipay",
        callback_url: Some(URL),
        attributes: attrs,
    }
}

fn refund<'a>(o: &'a Order, money: &'a Money) -> RefundInput<'a> {
    RefundInput {
        order: o,
        refund_id: REFUND,
        wire_refund_id: REFUND,
        upstream_refund_id: None,
        total: &o.money,
        money,
    }
}

fn failure<T>(step: Step<T>) -> Failure {
    step.err().expect("expected failure")
}
fn is_unknown<T>(step: Step<T>, code: &str) {
    assert!(
        matches!(failure(step),Failure::Unknown(s) if s == code),
        "{code}"
    );
}
fn is_failed<T>(step: Step<T>, code: &str) {
    assert!(
        matches!(failure(step),Failure::Failed(s) if s == code),
        "{code}"
    );
}
fn done<T>(step: Step<T>) -> T {
    match step.unwrap() {
        Next::Done(t, extra) => {
            assert!(extra.code.is_none() && extra.state.is_none());
            t
        }
        Next::Request(_) => panic!("expected result"),
    }
}

fn assert_request<T>(step: Step<T>, path: &str, body: &str) {
    let Next::Request(req) = step.unwrap() else {
        panic!("expected request");
    };
    assert_eq!(req.transport, "http");
    assert_eq!(req.endpoint, "api");
    assert_eq!(req.method, "POST");
    assert_eq!(req.target, path);
    assert_eq!(
        req.headers,
        [(
            "Content-Type".into(),
            vec!["application/x-www-form-urlencoded".into()]
        )]
    );
    assert_eq!(req.body, body.as_bytes());
}

#[test]
fn signs_and_sends_exact_form_for_each_operation_and_role() {
    let o = order();
    let m = money("125");
    let mut attrs = vec![
        result::attribute("buyer.ip", "::1"),
        result::attribute("buyer.device", "mobile"),
    ];
    let unsigned = "clientip=::1&device=mobile&method=web&money=2.50&name=Demo tea&notify_url=https://merchant.example/cb?tag=a=b&out_trade_no=0000000000000001&pid=2088000000000001&timestamp=1700000000&type=alipay";
    let body = "clientip=%3A%3A1&device=mobile&method=web&money=2.50&name=Demo+tea&notify_url=https%3A%2F%2Fmerchant.example%2Fcb%3Ftag%3Da%3Db&out_trade_no=0000000000000001&pid=2088000000000001&sign=ZmFrZS1zaWduYXR1cmU%3D&sign_type=RSA&timestamp=1700000000&type=alipay";
    assert_request(
        api(unsigned, false).create_payment(create(&o, &attrs), &[]),
        "/api/pay/create",
        body,
    );
    attrs.pop();
    assert_request(
        api(&unsigned.replace("&device=mobile", ""), false).create_payment(create(&o, &attrs), &[]),
        "/api/pay/create",
        &body.replace("&device=mobile", ""),
    );
    let unsigned = "out_trade_no=0000000000000001&pid=2088000000000001&timestamp=1700000000";
    let body = "out_trade_no=0000000000000001&pid=2088000000000001&sign=ZmFrZS1zaWduYXR1cmU%3D&sign_type=RSA&timestamp=1700000000";
    assert_request(
        api(unsigned, false).close_payment(&o, &[]),
        "/api/pay/close",
        body,
    );
    for verify in [true, false] {
        assert_request(
            api(unsigned, verify).query_payment(&o, &[]),
            "/api/pay/query",
            body,
        );
        assert_request(
            api(
                "out_refund_no=0000000000000002&pid=2088000000000001&timestamp=1700000000",
                verify,
            )
            .query_refund(refund(&o, &m), &[]),
            "/api/pay/refundquery",
            "out_refund_no=0000000000000002&pid=2088000000000001&sign=ZmFrZS1zaWduYXR1cmU%3D&sign_type=RSA&timestamp=1700000000",
        );
    }
    assert_request(api("money=1.25&out_refund_no=0000000000000002&out_trade_no=0000000000000001&pid=2088000000000001&timestamp=1700000000",false)
        .create_refund(refund(&o,&m),&[]),"/api/pay/refund",
        "money=1.25&out_refund_no=0000000000000002&out_trade_no=0000000000000001&pid=2088000000000001&sign=ZmFrZS1zaWduYXR1cmU%3D&sign_type=RSA&timestamp=1700000000");
}

#[test]
fn rejects_ambiguous_callback_url_before_signing() {
    let o = order();
    let attrs = [result::attribute("buyer.ip", "127.0.0.1")];
    let mut c = create(&o, &attrs);
    c.callback_url = Some("https://merchant.example/cb?first=1&second=2");
    is_failed(
        api("", false).create_payment(c, &[]),
        "callback_url_invalid",
    );
}

#[test]
fn request_preconditions_fail_before_signing() {
    let o = order();
    let a = api("", false);
    let attrs = [result::attribute("buyer.ip", "127.0.0.1")];
    let mut c = create(&o, &attrs);
    c.callback_url = None;
    is_failed(a.create_payment(c, &[]), "callback_url_required");
    is_failed(
        a.create_payment(create(&o, &[]), &[]),
        "attribute_unavailable",
    );
    for attrs in [
        vec![result::attribute("buyer.ip", "invalid")],
        vec![
            attrs[0].clone(),
            result::attribute("buyer.device", "invalid"),
        ],
    ] {
        is_failed(
            a.create_payment(create(&o, &attrs), &[]),
            "attribute_invalid",
        );
    }
    let mut c = create(&o, &attrs);
    c.method = "invalid";
    is_failed(a.create_payment(c, &[]), "method_unsupported");
    let mut other = order();
    other.money.currency = "USD".into();
    is_failed(
        a.create_payment(create(&other, &attrs), &[]),
        "currency_unsupported",
    );
    is_failed(a.query_payment(&other, &[]), "currency_unsupported");
    is_failed(a.close_payment(&other, &[]), "currency_unsupported");
    let m = money("125");
    let mut r = refund(&o, &m);
    r.total = &other.money;
    is_failed(a.create_refund(r, &[]), "currency_unsupported");
    is_failed(
        a.query_refund(refund(&o, &other.money), &[]),
        "currency_unsupported",
    );
    let mut a = api("", true);
    is_failed(a.close_payment(&o, &[]), "unsupported_operation");
    is_failed(
        a.create_refund(refund(&o, &m), &[]),
        "unsupported_operation",
    );
    a.now = (999_999_999, 0);
    is_failed(a.query_payment(&o, &[]), "invalid_time");
}

#[test]
fn config_checks_required_fields_pid_range_name_bytes_and_method() {
    for missing in ["pid", "gateway", "product_name", "api_method"] {
        assert!(
            Config::from_lookup(|k| if k == missing { None } else { settings(k) }).is_err(),
            "{missing}"
        );
    }
    let parse = |key: &str, v: &str| {
        Config::from_lookup(|k| {
            if key == k {
                Some(v.into())
            } else {
                settings(k)
            }
        })
    };
    for v in ["", "0", "01", "9223372036854775808", "-1", "+1", "１"] {
        assert!(parse("pid", v).is_err());
    }
    for v in ["1", "9223372036854775807"] {
        assert!(parse("pid", v).is_ok());
    }
    for v in [
        "",
        "ftp://example.com",
        "https://",
        "https://a?x",
        "https://u@a",
        "https://a:0",
        "https://a:65536",
        "https://a/a/..",
        "https://a/%Q1",
        "https://a-/",
    ] {
        assert!(parse("gateway", v).is_err(), "{v}");
    }
    assert!(parse("gateway", "http://127.0.0.1:9080/base/%61/").is_ok());
    assert!(parse("product_name", &"x".repeat(127)).is_ok());
    for v in [
        "".into(),
        "a&b".into(),
        "x=y".into(),
        "a\0b".into(),
        "é".repeat(64),
    ] {
        assert!(parse("product_name", &v).is_err());
    }
    for v in ["jump", "web"] {
        assert!(parse("api_method", v).is_ok());
    }
    assert!(parse("api_method", "submit").is_err());
    assert!(
        Config::query_from_lookup(|k| {
            assert!(matches!(k, "gateway" | "pid"));
            settings(k)
        })
        .is_ok()
    );
}

fn http(status: u16, body: &[u8]) -> Response {
    Response {
        transport: "http".into(),
        status,
        headers: vec![],
        body: body.to_vec(),
    }
}

// Each entry is an independently supplied JSON token. The expected verification message
// is constructed from the test data before the response goes to the protocol parser.
type Fields = BTreeMap<&'static str, &'static str>;
fn envelope() -> Fields {
    Fields::from([
        ("code", "0"),
        ("msg", r#""success""#),
        ("sign_type", r#""RSA""#),
        ("sign", r#""ZmFrZS1zaWduYXR1cmU=""#),
        ("timestamp", r#""1700000000""#),
        ("trade_no", r#""T0000000000000001""#),
    ])
}

fn query_fields() -> Fields {
    let mut f = envelope();
    f.extend([
        ("out_trade_no", r#""0000000000000001""#),
        ("pid", "2088000000000001"),
        ("money", r#""2.50""#),
        ("status", "1"),
        ("endtime", r#""2023-11-15 06:13:20""#),
    ]);
    f
}

fn refund_fields() -> Fields {
    let mut f = envelope();
    f.extend([
        ("out_trade_no", r#""0000000000000001""#),
        ("out_refund_no", r#""0000000000000002""#),
        ("refund_no", r#""R0000000000000001""#),
        ("money", r#""1.25""#),
        ("reducemoney", r#""1.25""#),
        ("status", "1"),
        ("addtime", r#""2023-11-15 06:13:20""#),
    ]);
    f
}

fn sample(f: &Fields) -> (Api<Fake>, Response) {
    let expected = f
        .iter()
        .filter(|(k, v)| !matches!(**k, "sign" | "sign_type") && !matches!(**v, "null" | "\"\""))
        .map(|(k, v)| format!("{k}={}", v.trim_matches('"')))
        .collect::<Vec<_>>()
        .join("&");
    let pairs = f
        .iter()
        .rev()
        .map(|(k, v)| format!("{}:{v}", kaivo_upstream_sdk::json::quote(k)))
        .collect::<Vec<_>>()
        .join(",");
    (
        api(&expected, false),
        http(200, format!("{{{pairs}}}").as_bytes()),
    )
}

fn query(f: &Fields, o: &Order) -> Step<Payment> {
    let (a, r) = sample(f);
    a.query_payment(o, &[r])
}

#[test]
fn response_signature_covers_unknown_members_integers_and_decoded_strings() {
    let raw=br#"{"msg":"s\u0075ccess","timestamp":"1700000000","out_trade_no":"0000000000000001","trade_no":"T0000000000000001","code":0,"money":"2.50","refundmoney":"0","pid":"2088000000000001","status":"1","sign_type":"RSA","sign":"ZmFrZS1zaWduYXR1cmU=","x\/~":"a\u0026b","empty":"","nil":null,"large":18446744073709551615,"neg":-7,"zero":0}"#;
    let message = "code=0&large=18446744073709551615&money=2.50&msg=success&neg=-7&out_trade_no=0000000000000001&pid=2088000000000001&refundmoney=0&status=1&timestamp=1700000000&trade_no=T0000000000000001&x/~=a&b&zero=0";
    let r = http(200, raw);
    assert_eq!(
        done(api(message, true).query_payment(&order(), std::slice::from_ref(&r))).status,
        "paid"
    );
    is_unknown(
        api(&message.replace("x/~=a&b", "x/~=a"), true).query_payment(&order(), &[r]),
        "signature_error",
    );
}

#[test]
fn envelope_requires_valid_signature_algorithm_and_integer_scalars() {
    for v in ["true", "false", "{}", "[]"] {
        let mut f = query_fields();
        f.insert("new", v);
        is_unknown(query(&f, &order()), "signature_error");
    }
    for (k, v) in [
        ("sign", "null"),
        ("sign", r#""""#),
        ("sign", r#""invalid""#),
        ("sign", r#""Zh==""#),
        ("sign", r#""ZmFrZS11bmFwcHJvdmVk""#),
        ("sign_type", r#""MD5""#),
        ("sign_type", "null"),
    ] {
        let mut f = query_fields();
        f.insert(k, v);
        is_unknown(query(&f, &order()), "signature_error");
    }
    for k in ["sign", "sign_type"] {
        let mut f = query_fields();
        f.remove(k);
        is_unknown(query(&f, &order()), "signature_error");
    }
    let mut f = query_fields();
    f.insert("sign", r#""ZmFrZS1zZWNvbmRhcnk=""#);
    assert_eq!(done(query(&f, &order())).status, "paid");
}

#[test]
fn signed_response_timestamp_checks_both_edges() {
    for (stamp, ok) in [
        (r#""1699999700""#, true),
        (r#""1700000300""#, true),
        (r#""1699999699""#, false),
        (r#""1700000301""#, false),
        ("1700000000", false),
        (r#""+700000000""#, false),
        (r#""700000000""#, false),
        (r#""17000000000""#, false),
        ("null", false),
    ] {
        let mut f = query_fields();
        f.insert("timestamp", stamp);
        if ok {
            done(query(&f, &order()));
        } else {
            is_unknown(query(&f, &order()), "stale_response");
        }
    }
    let mut f = query_fields();
    f.remove("timestamp");
    is_unknown(query(&f, &order()), "stale_response");
}

#[test]
fn maps_create_instructions_uses_returned_money_and_checks_optional_ids() {
    let mut f = envelope();
    f.extend([
        ("pay_type", r#""jump""#),
        ("pay_info", r#""https://epay.example.com/demo""#),
    ]);
    let o = order();
    let run = |f: &Fields| {
        let (a, r) = sample(f);
        a.create_payment(create(&o, &[]), &[r])
    };
    for (ty, kind) in [(r#""jump""#, "redirect"), (r#""qrcode""#, "qr")] {
        f.insert("pay_type", ty);
        let p = done(run(&f));
        assert_eq!(p.status, "pending");
        assert_eq!(p.binding, "order-id");
        assert_eq!(p.upstream_id.as_deref(), Some(TXN));
        assert_eq!(p.money.amount, "250");
        assert!(p.paid_at.is_none() && p.expires_at.is_none());
        let i = p.instruction.unwrap();
        assert_eq!(i.kind, kind);
        assert_eq!(i.value, "https://epay.example.com/demo");
        assert!(i.fields.is_empty());
    }
    for ty in [r#""urlscheme""#, r#""other""#] {
        f.insert("pay_type", ty);
        is_unknown(run(&f), "pay_type_unsupported");
    }
    f.insert("pay_type", r#""jump""#);
    f.insert("money", "null");
    is_unknown(run(&f), "invalid_response");
    f.insert("money", r#""2.51""#);
    assert_eq!(done(run(&f)).money.amount, "251");
    f.insert("out_trade_no", r#""0000000000000001""#);
    done(run(&f));
    f.insert("pid", "2");
    is_unknown(run(&f), "identity_mismatch");
    f.remove("pid");
    f.insert("out_trade_no", r#""other""#);
    is_unknown(run(&f), "identity_mismatch");
    f.remove("out_trade_no");
    for k in ["trade_no", "pay_type", "pay_info", "msg"] {
        let mut bad = f.clone();
        bad.remove(k);
        is_unknown(run(&bad), "invalid_response");
    }
}

#[test]
fn payment_query_status_time_and_movements_require_consistent_evidence() {
    let o = order();
    let partial = vec![("charge", "250"), ("refund", "125")];
    let full = vec![("charge", "250"), ("refund", "250")];
    for (status, returned, want, amounts, paid_at) in [
        // `query_fields` carries `endtime`, which contradicts unpaid status 0.
        ("0", None, "unknown", vec![], true),
        ("0", Some(r#""1""#), "unknown", vec![], true),
        (r#""1""#, None, "paid", vec![], true),
        ("1", Some(r#""0.00""#), "paid", vec![], true),
        // Standard 4.8 uses unknown here. A paid result's final movements must net
        // to the order amount, which a partial refund no longer does.
        ("1", Some(r#""1.25""#), "unknown", partial, true),
        ("1", Some(r#""2.50""#), "unknown", vec![], true),
        ("1", Some(r#""2.51""#), "unknown", vec![], false),
        ("1", Some(r#""10.00""#), "unknown", vec![], false),
        ("2", Some(r#""2.50""#), "reversed", full, true),
        (r#""2""#, Some(r#""1.00""#), "unknown", vec![], true),
        ("2", None, "unknown", vec![], true),
        ("2", Some(r#""0""#), "unknown", vec![], true),
        ("2", Some(r#""2.51""#), "unknown", vec![], false),
        ("9", None, "unknown", vec![], false),
        ("9", Some(r#""1.00""#), "unknown", vec![], false),
        ("9", Some(r#""2.50""#), "unknown", vec![], false),
    ] {
        let mut f = query_fields();
        f.insert("status", status);
        if let Some(r) = returned {
            f.insert("refundmoney", r);
        }
        let p = done(query(&f, &o));
        assert_eq!(p.status, want, "status={status} refundmoney={returned:?}");
        assert_eq!(p.binding, "order-id");
        assert_eq!(p.upstream_id.as_deref(), Some(TXN));
        assert_eq!(
            p.paid_at.map(|t| (t.seconds, t.nanos)),
            paid_at.then_some(NOW),
            "status={status} refundmoney={returned:?}"
        );
        assert!(p.instruction.is_none() && p.references.is_empty() && p.facts.is_empty());
        let seen = p
            .movements
            .iter()
            .map(|m| {
                assert!(m.final_);
                assert_eq!(m.money.currency, "CNY");
                (m.kind.as_str(), m.money.amount.as_str())
            })
            .collect::<Vec<_>>();
        assert_eq!(seen, amounts, "status={status} refundmoney={returned:?}");
    }
}

#[test]
fn unpaid_query_with_a_payment_time_is_unknown_and_keeps_the_time() {
    let o = order();
    let mut f = query_fields();
    f.insert("status", "0");
    let p = done(query(&f, &o));
    assert_eq!(p.status, "unknown");
    assert_eq!(p.paid_at.map(|t| (t.seconds, t.nanos)), Some(NOW));
    assert!(p.movements.is_empty());
    for stamp in [Some(r#""""#), Some("null"), None] {
        match stamp {
            Some(s) => f.insert("endtime", s),
            None => f.remove("endtime"),
        };
        let p = done(query(&f, &o));
        assert_eq!(p.status, "pending", "{stamp:?}");
        assert!(p.paid_at.is_none(), "{stamp:?}");
    }
    f.insert("endtime", r#""2023-12-01T00:00:00""#);
    is_unknown(query(&f, &o), "invalid_response");
}

#[test]
fn query_amount_identity_and_historical_time() {
    let mut o = order();
    let mut f = query_fields();
    f.insert("pid", r#""2088000000000001""#);
    f.insert("money", r#""40.1""#);
    assert_eq!(done(query(&f, &o)).money.amount, "4010");
    for stamp in [Some(r#""""#), Some("null"), None] {
        if let Some(s) = stamp {
            f.insert("endtime", s);
        } else {
            f.remove("endtime");
        }
        assert!(done(query(&f, &o)).paid_at.is_none());
    }
    for bad in [
        r#""2023-02-29 00:00:00""#,
        r#""2023-12-01T00:00:00""#,
        r#""2023-12-01 23:59:60""#,
        "123",
    ] {
        f.insert("endtime", bad);
        is_unknown(query(&f, &o), "invalid_response");
    }
    f.insert("endtime", r#""1970-01-01 00:00:00""#);
    assert_eq!(done(query(&f, &o)).paid_at.unwrap().seconds, -28800);
    for (key, bad) in [("money", r#""2.501""#), ("refundmoney", r#""-0.01""#)] {
        let mut bad_fields = f.clone();
        bad_fields.insert(key, bad);
        is_unknown(query(&bad_fields, &o), "invalid_response");
    }
    for (key, bad) in [
        ("pid", "2"),
        ("pid", r#""02088000000000001""#),
        ("out_trade_no", r#""other""#),
    ] {
        let mut bad_fields = f.clone();
        bad_fields.insert(key, bad);
        is_unknown(query(&bad_fields, &o), "identity_mismatch");
    }
    f.remove("pid");
    is_unknown(query(&f, &o), "identity_mismatch");
    f.insert("pid", "2088000000000001");
    o.upstream_id = Some("other".into());
    is_unknown(query(&f, &o), "identity_mismatch");
}

#[test]
fn close_requires_matching_ids_and_never_reports_a_charge() {
    let mut o = order();
    o.upstream_id = Some(TXN.into());
    let mut fields = envelope();
    fields.insert("out_trade_no", r#""0000000000000001""#);
    let run = |f: &Fields| {
        let (a, r) = sample(f);
        a.close_payment(&o, &[r])
    };
    let p = done(run(&fields));
    assert_eq!(
        (
            p.status.as_str(),
            p.binding.as_str(),
            p.upstream_id.as_deref()
        ),
        ("closed", "order-id", Some(TXN))
    );
    assert!(p.movements.is_empty() && p.paid_at.is_none() && p.instruction.is_none());
    assert_eq!(p.money.amount, o.money.amount);
    let mut with_money = fields.clone();
    with_money.insert("money", r#""4.00""#);
    assert_eq!(done(run(&with_money)).money.amount, "400");
    with_money.insert("money", "null");
    is_unknown(run(&with_money), "invalid_response");
    for key in ["out_trade_no", "trade_no"] {
        let mut f = fields.clone();
        f.remove(key);
        is_unknown(run(&f), "invalid_response");
    }
    for key in ["out_trade_no", "trade_no", "pid"] {
        let mut f = fields.clone();
        f.insert(key, r#""other""#);
        is_unknown(run(&f), "identity_mismatch");
    }
}

#[test]
fn refund_create_and_query_preserve_amounts_and_confirm_only_query_state() {
    let mut o = order();
    o.upstream_id = Some(TXN.into());
    let m = money("125");
    let mut f = refund_fields();
    let run = |f: &Fields, is_create| {
        let (a, r) = sample(f);
        if is_create {
            a.create_refund(refund(&o, &m), &[r])
        } else {
            a.query_refund(refund(&o, &m), &[r])
        }
    };
    for is_create in [true, false] {
        for (status, want) in [
            ("0", "pending"),
            (r#""1""#, "succeeded"),
            ("2", "failed"),
            ("3", "unknown"),
        ] {
            f.insert("status", status);
            let r = done(run(&f, is_create));
            assert_eq!(r.status, if is_create { "pending" } else { want });
            assert_eq!(r.total.amount, "250");
            assert_eq!(r.money.amount, "125");
            assert!(r.succeeded_at.is_none());
            assert_eq!(r.upstream_refund_id.as_deref(), Some("R0000000000000001"));
            assert_eq!(r.binding, "refund-id");
            assert_eq!((r.order_id.as_str(), r.refund_id.as_str()), (ORDER, REFUND));
        }
        for key in ["out_trade_no", "trade_no", "out_refund_no", "pid"] {
            let mut bad = f.clone();
            bad.insert(key, r#""other""#);
            is_unknown(run(&bad, is_create), "identity_mismatch");
        }
        for key in ["out_trade_no", "trade_no", "out_refund_no", "refund_no"] {
            let mut incomplete = f.clone();
            incomplete.remove(key);
            is_unknown(run(&incomplete, is_create), "invalid_response");
        }
        let mut other = f.clone();
        other.insert("money", r#""1.26""#);
        assert_eq!(done(run(&other, is_create)).money.amount, "126");
        if is_create {
            other.remove("money");
            assert_eq!(done(run(&other, true)).money.amount, "125");
            other.insert("money", "null");
            is_unknown(run(&other, true), "invalid_response");
        }
    }
    f.remove("status");
    assert_eq!(done(run(&f, true)).status, "pending");
    is_unknown(run(&f, false), "invalid_response");
    f.insert("status", "1");
    let (a, r) = sample(&f);
    let mut i = refund(&o, &m);
    i.upstream_refund_id = Some("other");
    is_unknown(a.query_refund(i, &[r]), "identity_mismatch");
}

#[test]
fn null_refundmoney_means_no_observed_refund() {
    for (status, expected, paid_at) in [
        ("0", "pending", false),
        ("1", "paid", true),
        ("2", "unknown", true),
    ] {
        let mut fields = query_fields();
        fields.insert("refundmoney", "null");
        fields.insert("status", status);
        if status == "0" {
            // An unpaid status with a payment time is a separate, contradictory case.
            fields.remove("endtime");
        }
        let p = done(query(&fields, &order()));
        assert_eq!(p.status, expected);
        assert_eq!(p.paid_at.is_some(), paid_at);
        assert!(p.movements.is_empty());
    }
}

#[test]
fn partial_refund_uses_the_signed_charge_at_full_decimal_precision() {
    let mut fields = query_fields();
    fields.insert(
        "money",
        r#""100000000000000000000000000000000000000000.00""#,
    );
    fields.insert(
        "refundmoney",
        r#""99999999999999999999999999999999999999999.99""#,
    );
    let p = done(query(&fields, &order()));
    assert_eq!(p.status, "unknown");
    assert_eq!(p.paid_at.unwrap().seconds, NOW.0);
    let [charge, refund] = p.movements.as_slice() else {
        panic!("expected a charge and partial refund");
    };
    assert!(charge.final_ && refund.final_);
    assert_eq!(charge.kind, "charge");
    assert_eq!(
        charge.money.amount,
        "10000000000000000000000000000000000000000000"
    );
    assert_eq!(refund.kind, "refund");
    assert_eq!(
        refund.money.amount,
        "9999999999999999999999999999999999999999999"
    );
}

#[test]
fn payment_query_requires_signed_money() {
    let mut fields = query_fields();
    fields.remove("money");
    is_unknown(query(&fields, &order()), "malformed");
    fields.insert("money", "null");
    is_unknown(query(&fields, &order()), "malformed");
}

#[test]
fn refund_query_requires_signed_money_even_with_reducemoney() {
    let o = order();
    let m = money("125");
    let mut fields = refund_fields();
    for amount in [None, Some("null")] {
        fields.remove("money");
        if let Some(value) = amount {
            fields.insert("money", value);
        }
        let (a, r) = sample(&fields);
        is_unknown(a.query_refund(refund(&o, &m), &[r]), "malformed");
    }
}
