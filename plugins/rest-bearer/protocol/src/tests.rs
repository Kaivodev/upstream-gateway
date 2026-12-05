use super::*;
use callback::{Inbound, Subject};
use kaivo_upstream_sdk::{
    json,
    types::{Attribute, Failure},
};
const ACCOUNT: &str = "acct_0123456789abcdef";
const ID: &str = "pm_aaaaaaaaaaaaaaaaaaaaaaaaaa";
const NEXT: &str = "pm_bbbbbbbbbbbbbbbbbbbbbbbbbb";
const AT: &str = "2026-12-02T08:00:00.000Z";
fn api(role: Role) -> Call {
    Call::new(role, Some(ACCOUNT.into()), date(AT).unwrap()).unwrap()
}
fn order() -> Order {
    Order {
        order_id: "sale-1".into(),
        wire_id: "sale-1".into(),
        money: cny("150".into()),
        created_at: date(AT).unwrap(),
        pay_before: None,
        upstream_id: None,
        references: vec![],
        facts: vec![],
        state: None,
    }
}
fn response(status: u16, body: &str) -> Response {
    Response {
        transport: "http".into(),
        status,
        headers: vec![("Content-Type".into(), vec!["application/json".into()])],
        body: body.as_bytes().into(),
    }
}
fn charge() -> String {
    format!(
        r#"{{"id":"{ID}","type":"charge","account":"{ACCOUNT}","merchant_reference":"sale-1","status":"open","confirmed":false,"amount":"1.50","currency":"CNY","received":"0.00","fee":"0.00","net":"0.00","refunded":"0.00","method":"bank","description":"Tea","checkout":{{"kind":"redirect","url":"https://pay.example/test"}},"parts":[],"created_at":"{AT}","expires_at":"2026-12-02T08:15:00.000Z","paid_at":null,"sequence":1}}"#
    )
}
fn terminal(state: &str) -> String {
    charge()
        .replace(
            r#","checkout":{"kind":"redirect","url":"https://pay.example/test"}"#,
            "",
        )
        .replace(r#""open""#, &json::quote(state))
}
fn paid(confirmed: bool) -> String {
    terminal("paid")
        .replace(r#""received":"0.00""#, r#""received":"1.50""#)
        .replace(r#""net":"0.00""#, r#""net":"1.47""#)
        .replace(r#""fee":"0.00""#, r#""fee":"0.03""#)
        .replace(
            "[]",
            &format!(r#"[{{"amount":"0.75","at":"{AT}"}},{{"amount":"0.75","at":"{AT}"}}]"#),
        )
        .replace("null", &json::quote(AT))
        .replace("false", &confirmed.to_string())
}
fn refund_obj(state: &str) -> String {
    format!(
        r#"{{"id":"{NEXT}","type":"refund","account":"{ACCOUNT}","merchant_reference":"refund-1","parent_id":"{ID}","status":"{state}","amount":"-0.25","currency":"CNY","created_at":"{AT}","completed_at":{},"failure_reason":{},"sequence":2}}"#,
        if state == "pending" {
            "null".into()
        } else {
            json::quote(AT)
        },
        if state == "failed" {
            r#""bank_declined""#
        } else {
            "null"
        }
    )
}
fn observed(s: &str) -> Result<Payment> {
    api(Role::Trade).payment(&order(), &json::object(s.as_bytes()).unwrap(), true)
}
fn request<T>(s: Step<T>) -> Request {
    match s {
        Step::Request(r) => r,
        _ => panic!("expected request"),
    }
}
fn done<T>(s: Step<T>) -> T {
    match s {
        Step::Done(v) => v,
        _ => panic!("expected result"),
    }
}
fn sale<'a>(o: &'a Order, attrs: &'a [Attribute]) -> Sale<'a> {
    Sale {
        order: o,
        method: "bank",
        intent: "sale",
        callback_url: Some("https://merchant.example/cb?q=a"),
        attributes: attrs,
    }
}
fn list(v: &str) -> Response {
    response(200, &format!(r#"{{"data":[{v}]}}"#))
}
#[test]
fn wire_amount_time_identifiers() {
    for (s, negative, expected) in [
        ("1.50", false, Some("150")),
        ("-0.25", true, Some("25")),
        ("1", false, None),
        ("1.5", false, None),
        ("1.500", false, None),
        ("-0.00", true, None),
        ("-1.00", false, None),
        ("+1.00", false, None),
    ] {
        assert_eq!(minor(s, negative).ok().as_deref(), expected)
    }
    assert!(date(AT).is_ok());
    for s in [
        "2026-12-02T08:00:00Z",
        "2026-12-02T08:00:00.000+00:00",
        "2026-02-30T08:00:00.000Z",
    ] {
        assert!(date(s).is_err())
    }
    assert!(json::object(charge().replace(r#""1.50""#, "1.50").as_bytes()).is_none());
    assert!(observed(&charge().replace(r#""1.50""#, "150")).is_err());
    assert_eq!(
        add(&"9".repeat(77), "1").unwrap(),
        format!("1{}", "0".repeat(77))
    );
    assert!(add(&"9".repeat(78), "1").is_err());
    assert!(valid_id(ID));
    assert!(!valid_id(&ID.to_uppercase()));
    assert!(reference("a.b_-9"));
    assert!(Call::new(Role::Trade, Some(ACCOUNT.to_uppercase()), date(AT).unwrap()).is_err());
}
#[test]
fn sale_requests_and_idempotent_return() {
    let mut o = order();
    let mut t = o.created_at;
    t.seconds += 61;
    o.pay_before = Some(t);
    let attrs = [Attribute {
        name: "order.subject".into(),
        value: "Tea \"茶\"".into(),
    }];
    let api = api(Role::Trade);
    let r = request(api.create_payment(sale(&o, &attrs), &[]).unwrap());
    assert_eq!(
        (r.method.as_str(), r.target.as_str()),
        ("POST", "/v1/payments")
    );
    let v = json::object(&r.body).unwrap();
    assert_eq!(text(&v, "/description").unwrap(), "Tea \"茶\"");
    assert_eq!(text(&v, "/amount").unwrap(), "1.50");
    assert_eq!(field(&v, "/expires_in").unwrap().as_u64(), Some(61));
    assert!(v.pointer("/account").is_none());
    assert_eq!(r.headers[0].1, ["Bearer {{secret:trade_token}}"]);
    assert_eq!(
        done(
            api.create_payment(sale(&o, &attrs), &[response(200, &paid(true))])
                .unwrap()
        )
        .status,
        "paid"
    );
    for u in [
        "https://a@b.example/cb",
        "http://test.example/#fragment",
        "/relative",
        "ftp://test.example",
        "https://test.example/invalid%2",
    ] {
        let mut i = sale(&o, &attrs);
        i.callback_url = Some(u);
        assert!(api.create_payment(i, &[]).is_err())
    }
    o.pay_before.as_mut().unwrap().seconds -= 2;
    assert!(api.create_payment(sale(&o, &attrs), &[]).is_err());
}
#[test]
fn read_only_queries_and_empty_results() {
    let api = api(Role::Verify);
    let o = order();
    let r = request(api.query_payment(&o, &[]).unwrap());
    assert_eq!(r.headers[0].1, ["Bearer {{secret:read_token}}"]);
    assert_eq!(r.target, "/v1/payments?merchant_reference=sale-1");
    assert_eq!(r.method, "GET");
    assert!(r.body.is_empty());
    assert!(api.create_payment(sale(&o, &[]), &[]).is_err());
    let p = done(api.query_payment(&o, &[list(&charge())]).unwrap());
    assert!(p.instruction.is_none() && p.upstream_id.is_none());
    assert!(
        matches!(api.query_payment(&o,&[list("")]),Err(Failure::Rejected(s)) if s=="not_found")
    );
    assert!(
        api.query_payment(&o, &[list(&format!("{},{}", charge(), charge()))])
            .is_err()
    );
}
#[test]
fn provisional_parts_fees_rollback_and_late_payment() {
    let p = observed(&charge()).unwrap();
    assert_eq!(p.instruction.unwrap().kind, "redirect");
    assert!(p.expires_at.is_some());
    let qr = charge().replace(r#""redirect","url""#, r#""qr","content""#);
    assert_eq!(observed(&qr).unwrap().instruction.unwrap().kind, "qr");
    let part = charge()
        .replace(r#""received":"0.00""#, r#""received":"0.75""#)
        .replace(r#""net":"0.00""#, r#""net":"0.75""#)
        .replace("[]", &format!(r#"[{{"at":"{AT}","amount":"0.75"}}]"#));
    let old_expiry = "2026-12-02T07:59:59.000Z";
    let stale = observed(&charge().replace("2026-12-02T08:15:00.000Z", old_expiry)).unwrap();
    assert_eq!(stale.status, "pending");
    assert!(stale.instruction.is_none());
    let late_part = observed(&part.replace("2026-12-02T08:15:00.000Z", old_expiry)).unwrap();
    assert!(late_part.instruction.is_some() && late_part.expires_at.is_none());
    let p = observed(&part).unwrap();
    assert_eq!(p.status, "pending");
    assert_eq!(p.movements[0].money.amount, "75");
    assert!(p.expires_at.is_none());
    let p = observed(&paid(false)).unwrap();
    assert_eq!(p.status, "pending");
    assert!(p.upstream_id.is_none() && p.paid_at.is_none());
    assert!(p.movements.iter().all(|m| !m.final_));
    let p = observed(&charge().replace(ID, NEXT)).unwrap();
    assert!(p.movements.is_empty() && p.upstream_id.is_none());
    let p = observed(&paid(true).replace(ID, NEXT)).unwrap();
    assert_eq!(p.upstream_id.as_deref(), Some(NEXT));
    assert_eq!(p.status, "paid");
    assert_eq!(p.movements[2].kind, "fee");
    assert_eq!(p.movements[2].money.amount, "3");
    assert!(p.movements.iter().all(|m| m.final_));
    for state in ["expired", "cancelled"] {
        assert_eq!(observed(&terminal(state)).unwrap().status, "closed")
    }
    let p = observed(&terminal("expired").replace("null", &json::quote(AT))).unwrap();
    assert_eq!(p.status, "unknown");
    assert!(p.paid_at.is_some());
    let mut o = order();
    o.created_at.seconds -= 120;
    let mut deadline = o.created_at;
    deadline.seconds += 60;
    o.pay_before = Some(deadline);
    o.upstream_id = Some(ID.into());
    let p = done(
        api(Role::Trade)
            .query_payment(&o, &[list(&paid(true))])
            .unwrap(),
    );
    assert_eq!(p.status, "paid");
    let p = observed(&paid(true).replace(r#""refunded":"0.00""#, r#""refunded":"0.25""#)).unwrap();
    assert_eq!(p.status, "unknown");
    assert_eq!(p.movements.last().unwrap().kind, "refund");
}
#[test]
fn response_identity_structure_and_gross_amount() {
    for (from, to) in [
        (ACCOUNT, "acct_ffffffffffffffff"),
        ("sale-1", "sale-2"),
        ("merchant_reference", "other"),
        ("CNY", "USD"),
        (ID, "wrong"),
        ("1.50", "1.5"),
        (r#""sequence":1"#, r#""sequence":0"#),
    ] {
        assert!(observed(&charge().replace(from, to)).is_err(), "{from}")
    }
    assert!(json::object(br#"{"data":[],"data":[]}"#).is_none());
    assert_eq!(
        observed(&charge().replace("1.50", "1.60"))
            .unwrap()
            .money
            .amount,
        "160"
    );
    assert!(observed(&paid(true).replace("1.47", "1.46")).is_err());
}
#[test]
fn bounded_cancel_refreshes_only_explicitly_stale_ids() {
    let o = order();
    let api = api(Role::Trade);
    let mut rs = vec![list(&charge())];
    assert_eq!(
        request(api.close_payment(&o, &rs).unwrap()).target,
        format!("/v1/payments/{ID}/cancel")
    );
    rs.push(response(
        404,
        r#"{"error":{"code":"not_found","message":"gone"}}"#,
    ));
    assert_eq!(request(api.close_payment(&o, &rs).unwrap()).method, "GET");
    rs.push(list(&charge().replace(ID, NEXT)));
    assert_eq!(
        request(api.close_payment(&o, &rs).unwrap()).target,
        format!("/v1/payments/{NEXT}/cancel")
    );
    rs.push(response(200, &terminal("cancelled").replace(ID, NEXT)));
    assert_eq!(done(api.close_payment(&o, &rs).unwrap()).status, "closed");
    rs[3] = response(502, "");
    assert!(matches!(
        api.close_payment(&o, &rs),
        Err(Failure::Unknown(_))
    ));
}
#[test]
fn status_and_code_pairs_never_use_human_messages() {
    for (status, code, rejection) in [
        (400, "malformed", true),
        (401, "unauthenticated", true),
        (404, "not_found", true),
        (409, "reference_conflict", false),
        (422, "invalid_state", true),
        (422, "amount_exceeded", true),
        (422, "rejected", true),
        (422, "reference_conflict", false),
        (503, "temporarily_unavailable", false),
    ] {
        let r = response(
            status,
            &format!(r#"{{"error":{{"code":"{code}","message":"private prose"}}}}"#),
        );
        let e = doc(&r, &[200], false).err().unwrap();
        assert_eq!(matches!(e, Failure::Rejected(_)), rejection);
        assert!(!format!("{e:?}").contains("private prose"));
    }
    for s in [500, 502, 503] {
        assert!(matches!(
            doc(&response(s, "not json"), &[200], false),
            Err(Failure::Unknown(_))
        ))
    }
}
#[test]
fn refunds_bind_parent_reference_amount_and_current_state() {
    let api = api(Role::Trade);
    let o = order();
    let n = cny("25".into());
    let input = |order| RefundInput {
        order,
        refund_id: "refund-1",
        wire_refund_id: "refund-1",
        upstream_refund_id: None,
        total: &n,
        money: &n,
    };
    let r = request(
        api.create_refund(input(&o), None, &[list(&paid(true))])
            .unwrap(),
    );
    assert_eq!(r.method, "POST");
    let v = json::object(&r.body).unwrap();
    assert_eq!(text(&v, "/parent_id").unwrap(), ID);
    assert_eq!(text(&v, "/amount").unwrap(), "-0.25");
    assert!(v.pointer("/reason").is_none());
    assert!(
        matches!(api.create_refund(input(&o), Some(""), &[]), Err(Failure::Failed(s)) if s == "invalid_reason")
    );
    let mut stable = o.clone();
    stable.upstream_id = Some(ID.into());
    for state in ["pending", "succeeded", "failed"] {
        let r = done(
            api.query_refund(input(&stable), &[list(&refund_obj(state))])
                .unwrap(),
        );
        assert_eq!(r.status, state);
        assert_eq!(r.succeeded_at.is_some(), state == "succeeded");
        assert_eq!(r.upstream_refund_id.as_deref(), Some(NEXT))
    }
    for (from, to) in [
        (ACCOUNT, "bad"),
        ("refund-1", "refund-2"),
        (ID, NEXT),
        ("-0.25", "0.25"),
    ] {
        assert!(
            api.query_refund(
                input(&stable),
                &[list(&refund_obj("succeeded").replace(from, to))]
            )
            .is_err()
        )
    }
    assert!(
        api.create_refund(input(&o), None, &[list(&paid(false))])
            .is_err()
    );
    let r = request(
        api.create_refund(input(&stable), Some("returned"), &[])
            .unwrap(),
    );
    assert!(std::str::from_utf8(&r.body).unwrap().contains("returned"));
}

#[test]
fn callback_binds_exact_delivery_body_time_and_parent() {
    let mut o = order();
    o.upstream_id = Some(ID.into());
    let api = api(Role::Trade);
    let signed = |kind: &str, object: String, offset: i64, allow: bool| {
        let id = "ev_synthetic";
        let ts = (api.now.0 * 1000 + offset).to_string();
        let sig = vec![7u8; 32];
        let body = format!(
            r#"{{ "event_id":"{id}","created_at":"{AT}","type":"{kind}","object":{object} }}"#
        );
        let headers = vec![
            ("Rb-Delivery".into(), vec![id.into()]),
            ("rb-Timestamp".into(), vec![ts.clone()]),
            (
                "rb-signature".into(),
                vec![format!(
                    "hmac-sha256={}",
                    kaivo_upstream_sdk::encoding::hex_encode(&sig, false)
                )],
            ),
        ];
        callback::verify(
            &api,
            Subject {
                kind: "order",
                wire_id: None,
                order: Some(&o),
            },
            Inbound {
                method: "POST",
                headers: &headers,
                body: body.as_bytes(),
            },
            |msg, s| {
                assert_eq!(msg, format!("{ts}:{id}:{body}").as_bytes());
                assert_eq!(s, sig);
                allow
            },
        )
    };
    for delta in [-300000, 0, 300000] {
        let event = signed("payment.updated", paid(true), delta, true).unwrap();
        assert_eq!(event.payment.status, "paid");
        assert!(event.payment.instruction.is_none());
        assert_eq!(event.id, "ev_synthetic")
    }
    for delta in [-300001, 300001] {
        assert!(signed("payment.updated", paid(true), delta, true).is_err())
    }
    assert!(signed("payment.updated", paid(true), 0, false).is_err());
    assert!(
        signed(
            "payment.updated",
            paid(true).replace("merchant_reference", "missing"),
            0,
            true
        )
        .is_err()
    );
    assert!(
        signed(
            "payment.updated",
            paid(true).replace(ACCOUNT, "acct_ffffffffffffffff"),
            0,
            true
        )
        .is_err()
    );
    let refund = signed("refund.updated", refund_obj("succeeded"), 0, true).unwrap();
    assert_eq!(refund.payment.binding, "reference");
    assert_eq!(refund.payment.status, "unknown");
    assert!(refund.payment.movements.is_empty());
    assert!(
        signed(
            "refund.updated",
            refund_obj("failed").replace(ID, NEXT),
            0,
            true
        )
        .is_err()
    );
    assert_eq!(
        signed(
            "payment.updated",
            terminal("cancelled").replace("null", &json::quote(AT)),
            0,
            true
        )
        .unwrap()
        .payment
        .status,
        "unknown"
    );
    let old = signed("payment.updated", charge(), 0, true).unwrap();
    assert_eq!(old.payment.status, "pending");
    assert_eq!(
        signed("payment.updated", charge(), 1, true).unwrap().id,
        old.id
    );
}

#[test]
fn closes_never_repeat_an_ambiguous_dispatch() {
    let api = api(Role::Trade);
    let o = order();
    let stale = || response(404, r#"{"error":{"code":"not_found","message":"gone"}}"#);
    let first = list(&charge());
    let fresh = list(&charge().replace(ID, NEXT));
    assert!(
        matches!(api.close_payment(&o,&[first,stale(),fresh,stale()]),Err(Failure::Unknown(s)) if s=="stale_id")
    );
    let mut wrong = response(200, &terminal("cancelled"));
    wrong.headers[0].1 = vec!["text/html".into()];
    assert!(
        matches!(api.close_payment(&o,&[list(&charge()),wrong]),Err(Failure::Unknown(s)) if s=="invalid_content_type")
    );
    let wrong_parent = charge().replace("sale-1", "other-order");
    assert!(
        matches!(api.close_payment(&o,&[list(&wrong_parent)]),Err(Failure::Unknown(s)) if s=="identity_mismatch")
    );
}
#[test]
fn signed_delivery_requires_single_headers_and_matching_event_id() {
    let api = api(Role::Trade);
    let o = order();
    let body = format!(
        r#"{{"type":"payment.updated","event_id":"ev_a","created_at":"{AT}","object":{}}}"#,
        paid(true)
    );
    let mut headers = vec![
        ("rb-timestamp".into(), vec![(api.now.0 * 1000).to_string()]),
        ("rb-delivery".into(), vec!["ev_b".into()]),
        (
            "rb-signature".into(),
            vec![format!("hmac-sha256={}", "0".repeat(64))],
        ),
    ];
    let attempt = |headers: &Headers| {
        callback::verify(
            &api,
            Subject {
                order: Some(&o),
                wire_id: Some(&o.wire_id),
                kind: "order",
            },
            Inbound {
                headers,
                body: body.as_bytes(),
                method: "POST",
            },
            |_, _| true,
        )
        .err()
    };
    assert_eq!(attempt(&headers).as_deref(), Some("identity_mismatch"));
    headers[1].1 = vec!["ev_a".into()];
    assert!(attempt(&headers).is_none());
    headers.push(headers[1].clone());
    assert_eq!(attempt(&headers).as_deref(), Some("signature_error"));
}
