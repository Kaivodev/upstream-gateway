use super::*;
use callback::{Inbound, Notification};
use kaivo_upstream_sdk::types::{Headers, Money, UtcTime};

const ACCOUNT: &str = "m_0000000000000159";
const BASE: &str = "https://sim.beta.kaivoo.ai";
const TIME: &str = "2031-04-05T12:30:00.123Z";
const FORM: &str = "application/x-www-form-urlencoded";
const TEXT: &str = "text/plain; charset=utf-8";
fn id(prefix: &str, c: char) -> String {
    format!("{prefix}_{}", c.to_string().repeat(26))
}
fn account() -> Account {
    Account::new(Some(ACCOUNT.into()), Some(BASE.into())).unwrap()
}
fn order() -> Order {
    Order {
        order_id: "sale-1".into(),
        wire_id: "sale-1".into(),
        money: Money {
            amount: "150".into(),
            currency: "CNY".into(),
        },
        created_at: UtcTime {
            seconds: 0,
            nanos: 0,
        },
        pay_before: None,
        upstream_id: None,
        references: vec![],
        facts: vec![],
        state: None,
    }
}
fn headers(mime: &str) -> Headers {
    vec![("content-type".into(), vec![mime.into()])]
}
fn reply(status: u16, mime: &str, body: &[u8]) -> Response {
    Response {
        transport: "http".into(),
        status,
        headers: headers(mime),
        body: body.into(),
    }
}
fn fields(status: &str) -> Fields {
    let mut f: Fields = [
        ("merchant_no", ACCOUNT),
        ("out_order_no", "sale-1"),
        ("amount", "1.50"),
        ("currency", "CNY"),
        ("status", status),
    ]
    .into_iter()
    .map(|(k, v)| (k.into(), v.into()))
    .collect();
    f.insert("order_no".into(), id("ord", 'a'));
    if status == "paid" {
        f.insert("paid_time".into(), TIME.into());
    }
    f
}
fn encode(f: &Fields) -> String {
    let mut v = form::Values::new();
    for (k, s) in f {
        form::set(&mut v, k.as_bytes(), s.as_bytes())
    }
    form::encode(&v)
}
fn created(status: &str) -> Fields {
    let mut f = fields(status);
    f.insert("session_token".into(), id("ses", 'b'));
    if status == "waiting" {
        f.insert("form_action".into(), format!("{BASE}/gateway/cashier"));
        f.insert("form_order_no".into(), id("ord", 'a'));
        f.insert("form_ticket".into(), id("tkt", 'c'));
    }
    f
}
fn form_reply(f: &Fields) -> Response {
    reply(200, FORM, encode(f).as_bytes())
}
fn create(o: &Order, rs: &[Response]) -> Result<Step> {
    account().create(
        o,
        "bank",
        "sale",
        Some("https://shop.example/callback?route=a%2Bb"),
        &[],
        rs,
    )
}
fn req(s: Step) -> Request {
    let Step::Request(r) = s else {
        panic!("expected request")
    };
    r
}
fn done(s: Step) -> (Box<Payment>, Extra) {
    let Step::Done(p, e) = s else {
        panic!("expected result")
    };
    (p, e)
}

#[test]
fn create_validates_the_cashier_and_writes_bound_state() {
    let o = order();
    let r = req(create(&o, &[]).unwrap());
    assert_eq!(r.target, "/gateway/create");
    let f = form_fields(&r.body).unwrap();
    assert_eq!(f["amount"], "1.50");
    assert_eq!(f["api_key"], "{{secret:api_key}}");
    assert!(!f.contains_key("session_token"));
    let (p, e) = done(create(&o, &[form_reply(&created("waiting"))]).unwrap());
    let i = p.instruction.unwrap();
    assert_eq!(
        (i.kind.as_str(), i.value.as_str()),
        ("form_post", "https://sim.beta.kaivoo.ai/gateway/cashier")
    );
    assert_eq!(
        i.fields
            .iter()
            .map(|a| (a.name.as_str(), a.value.as_str()))
            .collect::<Vec<_>>(),
        [
            ("order_no", id("ord", 'a').as_str()),
            ("ticket", id("tkt", 'c').as_str())
        ]
    );
    let mut o = o;
    o.state = e.state;
    let state = o.state.as_ref().unwrap();
    assert!(
        form_reply(&created("waiting"))
            .body
            .windows(state.len())
            .any(|bytes| bytes == state)
    );
    for close in [true, false] {
        let request = req(account().trade_order(&o, close, &[]).unwrap());
        assert!(
            request
                .body
                .windows(state.len())
                .any(|bytes| bytes == state)
        );
    }
    assert_eq!(Account::cached(&o).unwrap(), id("ses", 'b'));
    for (key, value) in [
        (
            "form_action",
            "https://other.example/gateway/cashier".into(),
        ),
        ("form_order_no", id("ord", 'd')),
        ("form_ticket", id("ses", 'b')),
        ("session_token", "broken".into()),
    ] {
        let mut f = created("waiting");
        f.insert(key.into(), value);
        assert!(matches!(
            create(&o, &[form_reply(&f)]),
            Err(Failure::Unknown(_))
        ));
    }
    for status in ["paid", "closed"] {
        let (p, e) = done(create(&o, &[form_reply(&created(status))]).unwrap());
        assert_eq!(p.status, "unknown");
        assert!(p.instruction.is_none() && p.movements.is_empty() && e.state == o.state);
    }
}
#[test]
fn only_three_byte_exact_faults_refuse_a_create() {
    for (code, msg, reason) in [
        ("AmountInvalid", "Invalid amount", "amount_invalid"),
        ("MerchantDisabled", "Merchant disabled", "merchant_disabled"),
        ("RiskRejected", "Risk rejected", "risk_rejected"),
        ("ProcessingError", "Processing error", ""),
    ] {
        let xml = format!(
            "<soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\" xmlns:lf=\"urn:sim-legacy-form:v1\"><soap:Body><soap:Fault><faultcode>lf:{code}</faultcode><faultstring>{msg}</faultstring></soap:Fault></soap:Body></soap:Envelope>"
        );
        let fault = |mime, body: &str, api| check_status(&reply(500, mime, body.as_bytes()), api);
        let mime = "text/xml; charset=utf-8";
        if reason.is_empty() {
            assert!(matches!(
                fault(mime, &xml, Api::Create),
                Err(Failure::Unknown(_))
            ))
        } else {
            assert!(matches!(fault(mime,&xml,Api::Create),Err(Failure::Rejected(r)) if r==reason))
        }
        for s in [
            format!("{xml}\n"),
            xml.replace(msg, "refused"),
            String::new(),
            "RiskRejected".into(),
        ] {
            assert!(matches!(
                fault(mime, &s, Api::Create),
                Err(Failure::Unknown(_))
            ));
        }
        assert!(matches!(
            fault(TEXT, &xml, Api::Create),
            Err(Failure::Unknown(_))
        ));
        assert!(matches!(
            fault(mime, &xml, Api::Query),
            Err(Failure::Unknown(_))
        ));
    }
}
#[test]
fn exact_status_body_and_operation_determine_refusal() {
    for (api, status, body, reason) in [
        (Api::Create, 409, "ORDER_CONFLICT", "order_conflict"),
        (Api::Read, 401, "BAD_KEY", "bad_key"),
        (Api::Create, 400, "MALFORMED", "malformed"),
        (Api::Close, 422, "ALREADY_PAID", "already_paid"),
        (Api::Read, 404, "NOT_FOUND", "not_found"),
        (Api::RecoverClose, 404, "NOT_FOUND", "order_absent"),
    ] {
        assert!(
            matches!(check_status(&reply(status,TEXT,body.as_bytes()),api),Err(Failure::Rejected(r)) if r==reason)
        );
        assert!(matches!(
            check_status(&reply(status, TEXT, format!("{body}\n").as_bytes()), api),
            Err(Failure::Unknown(_))
        ));
    }
    for (api, status, body) in [
        (Api::Query, 403, "BAD_SESSION"),
        (Api::Read, 503, "UNKNOWN"),
        (Api::Close, 501, "CLOSE_UNSUPPORTED"),
        (Api::Create, 502, "bad gateway"),
        (Api::Create, 500, "INTERNAL_ERROR"),
        (Api::Query, 409, "ORDER_CONFLICT"),
        (Api::Close, 422, "ORDER_CLOSED"),
        (Api::Create, 408, ""),
    ] {
        assert!(matches!(
            check_status(&reply(status, TEXT, body.as_bytes()), api),
            Err(Failure::Unknown(_))
        ));
    }
}
#[test]
fn recovery_checks_identity_before_using_a_session_and_never_writes() {
    let a = account();
    let mut o = order();
    let (_p, e) = done(create(&o, &[form_reply(&created("waiting"))]).unwrap());
    o.state = e.state;
    let saved = o.state.clone();
    for close in [false, true] {
        let path = if close {
            "/gateway/close"
        } else {
            "/gateway/query"
        };
        let snapshot = fields(if close { "closed" } else { "waiting" });
        let recovered: Fields = created("waiting")
            .into_iter()
            .filter(|(k, _)| {
                ["merchant_no", "out_order_no", "order_no", "session_token"].contains(&k.as_str())
            })
            .collect();
        for state in [
            None,
            Some(vec![]),
            Some(vec![0xff]),
            Some(format!("out_order_no=other&session_token={}", id("ses", 'f')).into_bytes()),
        ] {
            o.state = state;
            let r = req(a.trade_order(&o, close, &[]).unwrap());
            assert_eq!(r.target, "/gateway/recover");
            assert!(!form_fields(&r.body).unwrap().contains_key("session_token"));
            let next = req(a.trade_order(&o, close, &[form_reply(&recovered)]).unwrap());
            assert_eq!(next.target, path);
            assert_eq!(
                form_fields(&next.body).unwrap()["session_token"],
                id("ses", 'b')
            );
            let (_, e) = done(
                a.trade_order(&o, close, &[form_reply(&recovered), form_reply(&snapshot)])
                    .unwrap(),
            );
            assert!(e.state.is_none());
        }
        let mut wrong = recovered.clone();
        wrong.insert("out_order_no".into(), "other".into());
        assert!(a.trade_order(&o, close, &[form_reply(&wrong)]).is_err());
        let mut wrong = snapshot.clone();
        wrong.insert("order_no".into(), id("ord", 'e'));
        assert!(
            a.trade_order(&o, close, &[form_reply(&recovered), form_reply(&wrong)])
                .is_err()
        );
        o.state = saved.clone();
        assert_eq!(req(a.trade_order(&o, close, &[]).unwrap()).target, path);
        assert!(
            done(a.trade_order(&o, close, &[form_reply(&snapshot)]).unwrap())
                .1
                .state
                .is_none()
        );
        assert!(
            matches!(a.trade_order(&o,close,&[reply(403,TEXT,b"BAD_SESSION")]),Err(Failure::Unknown(r)) if r=="bad_session")
        );
    }
}
#[test]
fn read_key_is_confined_to_json_and_does_not_consume_trade_state() {
    let a = account();
    let mut o = order();
    o.state = Some(id("ses", 'b').into_bytes());
    let req = req(a.read(&o, &[]).unwrap());
    assert_eq!(req.target, "/api/v1/orders/query");
    let doc = json::object(&req.body).unwrap();
    assert_eq!(
        doc.pointer("/auth/key").unwrap().string(),
        Some("{{secret:read_key}}")
    );
    assert_eq!(doc.members().unwrap().count(), 3);
    assert!(doc.pointer("/session_token").is_none());
    for (wire, expected) in [
        ("waiting", "pending"),
        ("paid", "paid"),
        ("closed", "closed"),
    ] {
        let p = snapshot(&fields(wire), ACCOUNT, &o).unwrap();
        assert_eq!(p.status, expected);
        assert_eq!(p.paid_at.is_some(), wire == "paid");
        assert_eq!(p.movements.len(), usize::from(wire == "paid"));
    }
}
#[test]
fn malformed_snapshots_do_not_establish_payment() {
    let o = order();
    for (k, v) in [
        ("merchant_no", "other"),
        ("out_order_no", "other"),
        ("order_no", "bad"),
        ("status", "unrecognized"),
        ("currency", "USD"),
        ("paid_time", "2031-04-05T12:30:00Z"),
        ("amount", "01.50"),
        ("amount", "1.5"),
        ("amount", "92233720368547758.08"),
    ] {
        let mut f = fields("paid");
        f.insert(k.into(), v.into());
        assert!(snapshot(&f, ACCOUNT, &o).is_err());
    }
    for state in ["waiting", "closed"] {
        let mut f = fields(state);
        f.insert("paid_time".into(), TIME.into());
        assert!(snapshot(&f, ACCOUNT, &o).is_err());
    }
    let mut f = fields("paid");
    f.remove("paid_time");
    assert!(snapshot(&f, ACCOUNT, &o).is_err());
    f = fields("paid");
    f.insert("amount".into(), "1.51".into());
    assert_eq!(snapshot(&f, ACCOUNT, &o).unwrap().money.amount, "151");
    for bad in [
        b"amount=%".as_slice(),
        b"status=paid&amount=1.50",
        b"status=a&status=b",
        b"amount=1.50&",
    ] {
        assert!(response(&reply(200, FORM, bad), Api::Query).is_err());
    }
    for bad in [
        br#"{"amount":"1","amount":"2"}"#.as_slice(),
        br#"{"amount":1}"#,
        br#"[]"#,
    ] {
        assert!(response(&reply(200, "application/json", bad), Api::Read).is_err());
    }
}
#[test]
fn create_inputs_obey_amount_description_and_callback_bounds() {
    let mut o = order();
    for a in ["0", "001", "-1", "9223372036854775808"] {
        o.money.amount = a.into();
        assert!(create(&o, &[]).is_err());
    }
    o.money.amount = i64::MAX.to_string();
    assert_eq!(decimal(&o).unwrap(), "92233720368547758.07");
    let a = account();
    for url in [
        "",
        "/relative",
        "ftp://host/",
        "https://:443/",
        "https://host:bad/",
        "https://host/%xx",
        "https://[::1/",
        "https://user@host/",
        "https://host/#fragment",
        "https://host/?%73ign=x",
        "https://host/?notify_type=x",
    ] {
        assert!(a.create(&o, "bank", "sale", Some(url), &[], &[]).is_err());
    }
    let url = Some("https://shop.example/hook?route=a%2Bb");
    assert!(
        a.create(
            &o,
            "bank",
            "sale",
            url,
            &[result::attribute("order.subject", &"a".repeat(129))],
            &[]
        )
        .is_err()
    );
    assert!(
        a.create(
            &o,
            "bank",
            "sale",
            url,
            &[result::attribute("order.subject", &"茶".repeat(128))],
            &[]
        )
        .is_ok()
    );
}
fn event(kind: &str) -> Fields {
    let mut f = if kind == "order.paid" {
        fields("paid")
    } else if kind == "order.closed" {
        fields("closed")
    } else {
        Fields::new()
    };
    for (k, v) in [
        ("merchant_no", ACCOUNT.into()),
        ("notify_type", kind.into()),
        ("notify_time", TIME.into()),
        ("notify_id", id("ntf", 'd')),
    ] {
        f.insert(k.into(), v);
    }
    f
}
fn lines(f: &Fields) -> String {
    f.iter().map(|(k, v)| format!("{k}={v}\n")).collect()
}
fn signed_headers(text: bool) -> Headers {
    let mut h = if text { headers(TEXT) } else { vec![] };
    h.push(("X-Legacy-Sign".into(), vec!["ab".repeat(32)]));
    h
}
fn parse_event(f: &Fields, text: bool) -> std::result::Result<Notification, String> {
    let query = if text {
        "route=a&route=b".into()
    } else {
        format!("route=a&route=b&{}", encode(f))
    };
    Notification::parse(Inbound {
        method: "PUT",
        headers: &signed_headers(text),
        query: query.as_bytes(),
        body: if text { lines(f).into_bytes() } else { vec![] }.as_slice(),
    })
}
#[test]
fn both_delivery_modes_authenticate_the_same_sorted_message_and_exact_event() {
    for kind in ["order.paid", "order.closed"] {
        let f = event(kind);
        for text in [true, false] {
            let notice = parse_event(&f, text).unwrap();
            let auth = notice
                .authenticate(&account(), Some(&order()), |bytes, sig| {
                    bytes == lines(&f).as_bytes() && sig == [0xab; 32]
                })
                .unwrap();
            assert_eq!("sale-1", notice.order_id());
            assert_eq!(auth.id, id("ntf", 'd'));
            assert_eq!(auth.payment.status, kind.strip_prefix("order.").unwrap());
            assert_eq!(auth.ack, if kind == "order.paid" { "ok" } else { "gone" });
            assert!(
                notice
                    .authenticate(&account(), Some(&order()), |_, _| false)
                    .is_err()
            );
            let other = Account::new(Some("m_0000000000000001".into()), Some(BASE.into())).unwrap();
            assert!(
                notice
                    .authenticate(&other, Some(&order()), |_, _| true)
                    .is_err()
            );
        }
    }
}
#[test]
fn malformed_delivery_cannot_route_or_authenticate() {
    let orig = event("order.paid");
    for name in orig.keys() {
        let mut f = orig.clone();
        f.remove(name);
        assert!(parse_event(&f, true).is_err());
        assert!(parse_event(&f, false).is_err());
    }
    for (k, value) in [
        ("sign", "AB".repeat(32)),
        ("notify_id", "bad".into()),
        ("notify_time", "yesterday".into()),
        ("notify_type", "notice".into()),
        ("out_order_no", "bad!".into()),
        ("order_no", "bad".into()),
        ("status", "closed".into()),
    ] {
        let mut f = orig.clone();
        f.insert(k.into(), value);
        assert!(parse_event(&f, true).is_err());
    }
    let mut ping = event("ping");
    ping.insert("order_no".into(), id("ord", 'a'));
    assert!(parse_event(&ping, false).is_err());
    let mut extra = orig.clone();
    extra.insert("unexpected".into(), "field".into());
    assert!(parse_event(&extra, true).is_err());
    let text = lines(&orig);
    let hdr = signed_headers(true);
    let parse = |method, h, q: &[u8], body: &[u8]| {
        Notification::parse(Inbound {
            method,
            headers: h,
            query: q,
            body,
        })
    };
    for bad in [
        text.trim_end().into(),
        text.replace('\n', "\r\n"),
        format!("{text}status=paid\n"),
        text.lines().rev().map(|l| format!("{l}\n")).collect(),
    ] {
        assert!(parse("PUT", &hdr, b"", bad.as_bytes()).is_err());
    }
    assert!(parse("POST", &hdr, b"", text.as_bytes()).is_err());
    assert!(parse("PUT", &hdr, b"sign=x", text.as_bytes()).is_err());
    let json_headers = headers("application/json");
    assert!(parse("PUT", &json_headers, b"", text.as_bytes()).is_err());
    assert!(parse("PUT", &hdr, encode(&orig).as_bytes(), b"").is_err());
    assert!(
        parse(
            "PUT",
            &vec![],
            format!("{}&status=paid", encode(&orig)).as_bytes(),
            b""
        )
        .is_err()
    );
}

#[test]
fn the_signature_header_is_unique_and_contradictions_are_authenticated() {
    let mut f = event("order.closed");
    f.insert("paid_time".into(), TIME.into());
    for text in [true, false] {
        let notice = parse_event(&f, text).unwrap();
        assert_eq!(notice.order_id(), "sale-1");
        assert!(
            matches!(notice.authenticate(&account(),Some(&order()),|_,_|false),Err(e) if e=="signature_error")
        );
        assert!(
            matches!(notice.authenticate(&account(),Some(&order()),|m,_|m==lines(&f).as_bytes()),Err(e) if e=="closed_with_paid_time")
        );
    }
    let mut h = signed_headers(true);
    assert!(accepts_headers(&h));
    h.push(("x-legacy-sign".into(), vec!["ab".repeat(32)]));
    assert!(!accepts_headers(&h));
    for values in [
        vec![],
        vec!["ab".repeat(32); 2],
        vec!["AB".repeat(32)],
        vec!["ab".repeat(31)],
    ] {
        let mut h = headers(TEXT);
        h.push(("x-legacy-sign".into(), values));
        assert!(!accepts_headers(&h));
    }
    assert!(!accepts_headers(&headers(TEXT)));
}
fn accepts_headers(h: &Headers) -> bool {
    Notification::parse(Inbound {
        method: "PUT",
        headers: h,
        query: b"",
        body: lines(&event("order.paid")).as_bytes(),
    })
    .is_ok()
}

#[test]
fn recorded_create_error_shapes_have_the_declared_dispatch_classification() {
    // Use the same public byte declarations that the loopback wire check compares.
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../record/trade.json");
    let raw = std::fs::read(path).unwrap();
    let recipe = json::object(&raw).unwrap();
    for case in recipe.pointer("/scenarios").unwrap().array().unwrap() {
        let actions = case.pointer("/actions").unwrap().array().unwrap();
        let call = actions.last().unwrap();
        let Some(shape) = call.pointer("/response_shape") else {
            continue;
        };
        // Here a single response must determine the create error. The live
        // recipe check also covers chained recovery and stateful operations.
        if call.pointer("/run").and_then(|v| v.string()) != Some("create_payment")
            || call.pointer("/expect/result").is_some()
        {
            continue;
        }
        let mime = shape
            .pointer("/headers/content-type/0")
            .unwrap()
            .string()
            .unwrap();
        let bytes = kaivo_upstream_sdk::encoding::base64_decode(
            shape.pointer("/body").unwrap().string().unwrap().as_bytes(),
        )
        .unwrap();
        let response = reply(
            shape.pointer("/status").unwrap().as_u64().unwrap() as u16,
            mime,
            &bytes,
        );
        let o = order();
        let run = create(&o, &[response]);
        let (category, code, diagnostic) = match run {
            Err(Failure::Rejected(s)) => ("rejected", s, None),
            Err(Failure::Unknown(s)) => ("unknown", "upstream_unknown".to_string(), Some(s)),
            _ => panic!("expected classified upstream error"),
        };
        let expected = |key| call.pointer(key).and_then(|v| v.string());
        assert_eq!(Some(category), expected("/expect/category"));
        assert_eq!(Some(code.as_str()), expected("/expect/code"));
        assert_eq!(diagnostic.as_deref(), expected("/expect/diagnostic"));
    }
}
