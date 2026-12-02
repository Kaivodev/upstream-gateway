use super::*;
use crate::abi::v4::{callbacks, results};
use callback::{Ack, Event, EventBody, Inbound, RefundBinding, Routing, Subject, Verified};
use plugin_package::{CallbackBody, Registry};

mod bindings;

fn raw() -> Inbound {
    Inbound {
        method: "POST".into(),
        path_suffix: String::new(),
        raw_query: vec![],
        body: vec![],
        headers: vec![(
            "cOnTeNt-TyPe".into(),
            vec!["Application/Json; charset=utf-8".into()],
        )],
        source_ip: None,
    }
}
fn subject(kind: &str, order: Option<&str>, refund: Option<&str>) -> Subject {
    Subject {
        kind: kind.into(),
        wire_id: order.map(String::from),
        wire_refund_id: refund.map(String::from),
        reference: None,
    }
}
fn verify_input(refund: bool) -> callback::Input {
    callback::Input {
        subject: if refund {
            subject("refund", Some("order-id"), Some("ref-id"))
        } else {
            subject("order", Some("order-id"), None)
        },
        raw: raw(),
        order: Some(order()),
        refund: refund.then(|| RefundBinding {
            refund_id: "ref-id".into(),
            wire_refund_id: "ignored".into(),
            upstream_refund_id: None,
            total: order().money,
            money: money("24"),
        }),
    }
}
fn money(amount: &str) -> Money {
    Money {
        amount: amount.into(),
        currency: "USD".into(),
    }
}
fn refund_query() -> query_refund::Input {
    query_refund::Input {
        order: order(),
        refund_id: "ref-id".into(),
        wire_refund_id: "ignored".into(),
        upstream_refund_id: None,
        total: money("73"),
        money: money("24"),
    }
}
fn refund_input(i: query_refund::Input, create: bool) -> Input {
    if create {
        Input::CreateRefund(create_refund::Input {
            order: i.order,
            refund_id: i.refund_id,
            wire_refund_id: i.wire_refund_id,
            total: i.total,
            money: i.money,
            attributes: vec![],
            callback_url: None,
            reason: None,
        })
    } else {
        Input::QueryRefund(i)
    }
}
pub(super) fn plain_refund(create: bool) -> Input {
    refund_input(refund_query(), create)
}
fn refund() -> Refund {
    Refund {
        order_id: "order-id".into(),
        refund_id: "ref-id".into(),
        upstream_refund_id: None,
        total: money("73"),
        money: money("24"),
        status: "succeeded".into(),
        binding: "refund-id".into(),
        facts: vec![],
        succeeded_at: None,
    }
}
fn ack() -> Ack {
    Ack {
        name: "ok".into(),
        fields: vec![],
    }
}
fn extra() -> Extra {
    Extra {
        code: None,
        state: None,
    }
}
fn attr() -> Attribute {
    Attribute {
        name: "x".into(),
        value: "y".into(),
    }
}
fn event() -> Event {
    Event {
        event_id: "first".into(),
        occurred_at: None,
        body: EventBody::Payment(Payment {
            order_id: "order-id".into(),
            money: order().money,
            status: "paid".into(),
            upstream_id: Some("up".into()),
            references: vec![],
            movements: vec![],
            instruction: None,
            expires_at: None,
            paid_at: None,
            facts: vec![],
            binding: "order-id".into(),
        }),
    }
}
fn other_id(mut e: Event) -> Event {
    e.event_id = "other".into();
    e
}
fn state_rules() -> State {
    let (_, l) = shared("verification");
    let mut s = state(l, "probe");
    let mut m = manifest("payment", ALL, "standard");
    m.callback.as_mut().unwrap().events.push("refund".into());
    s.manifest = Arc::new(m);
    s.prepare(false).unwrap();
    s
}
fn rules(s: &mut State) -> &mut plugin_package::Callback {
    Arc::get_mut(&mut s.manifest)
        .unwrap()
        .callback
        .as_mut()
        .unwrap()
}
fn execute(l: &Loaded, input: Input, f: Arc<Fixture>) -> Execution {
    let mut s = State::new(l, f.clone(), f.cancel.clone(), &[]);
    s.clock = callback_clock;
    let out = loaded().0.run_operation(
        l,
        input,
        s,
        Class {
            wall_clock: Duration::from_secs(3600),
            ..STANDARD
        },
    );
    if !matches!(out.result, Outcome::Completed(_)) {
        let f = fixture("transport");
        let mut s = State::new(l, f, Default::default(), &[]);
        s.clock = callback_clock;
        let health = loaded().0.run_operation(
            l,
            query(),
            s,
            Class {
                wall_clock: Duration::from_secs(3600),
                ..STANDARD
            },
        );
        assert!(matches!(
            health.result,
            Outcome::Completed(Completed::Payment(_))
        ));
    }
    out
}
fn fixture(mode: &str) -> Arc<Fixture> {
    let mut f = Fixture::default();
    f.set("mode", mode);
    Arc::new(f)
}
fn policy(url: bool) -> &'static Arc<Loaded> {
    static CONTENT: OnceLock<Arc<Loaded>> = OnceLock::new();
    static URL: OnceLock<Arc<Loaded>> = OnceLock::new();
    let slot = if url { &URL } else { &CONTENT };
    slot.get_or_init(|| load(loaded().0, policy_manifest(url), probe()).unwrap())
}
fn policy_manifest(url: bool) -> Manifest {
    let mut m = transport_manifest();
    m.attributes = serde_json::from_value(
        json!({"buyer.tag":{"type":"token","required":false,"max":32,"privacy":"buyer"}}),
    )
    .unwrap();
    let cb = m.callback.as_mut().unwrap();
    if url {
        cb.routing = "url".into();
        m.requires.push("callback.route-url@1".into());
    }
    cb.events.push("refund".into());
    m.requires.push("callback.event-refund@1".into());
    cb.allow_query = true;
    cb.headers = vec!["x-receipt".into()];
    let a = cb.acks.get_mut("ok").unwrap();
    let token = || crate::package::hex(&getrandom::u64().unwrap().to_ne_bytes());
    a.body = token();
    a.content_type = Some(format!("text/{}", token()));
    m
}

#[test]
fn refund_input_decimals_and_order_precedence() {
    let (_, l) = loaded();
    let f = fixture("transport");
    let max = "9".repeat(78);
    let less = format!("{}8", "9".repeat(77));
    for create in [true, false] {
        for (order, total, amount, expected) in [
            ("10", "10", "9", None),
            ("73", "73", "73", None),
            (&max, &max, &less, None),
            (&less, &max, "1", Some("input_refund")),
            (&max, &less, &max, Some("input_refund")),
            ("73", "74", "1", Some("input_refund")),
            ("73", "9", "10", Some("input_refund")),
            ("73", "0", "1", Some("input_refund")),
            ("73", "1", "0", Some("input_refund")),
            ("73", "01", "1", Some("input_refund")),
            ("73", "1", "01", Some("input_refund")),
            ("73", "1", "x", Some("input_refund")),
            ("73", "x", "1", Some("input_refund")),
            ("0", "00", "0", Some("input_amount")),
        ] {
            let mut i = refund_query();
            i.order.money = money(order);
            i.total = money(total);
            i.money = money(amount);
            let out = execute(l, refund_input(i, create), f.clone());
            if let Some(code) = expected {
                assert_eq!((out.requests, out.steps), (0, 0));
                err(out, Error::NotSent(code));
            } else {
                let Outcome::Completed(Completed::Refund { refund, .. }) = out.result else {
                    panic!("expected refund for {order}/{total}/{amount}")
                };
                assert_eq!(refund.money.amount, amount);
            }
        }
        for (order, total, amount, want) in [
            ("USD", "EUR", "USD", "input_refund"),
            ("USD", "USD", "EUR", "input_refund"),
            ("USD", "EUR", "EUR", "input_refund"),
            ("EUR", "EUR", "EUR", "currency_unsupported"),
        ] {
            let mut i = refund_query();
            i.order.money.currency = order.into();
            i.total.currency = total.into();
            i.money.currency = amount.into();
            let out = execute(l, refund_input(i, create), f.clone());
            assert_eq!(out.steps, 0);
            err(out, Error::NotSent(want));
        }
        let mut i = refund_query();
        i.refund_id = "bad id".into();
        let out = execute(l, refund_input(i, create), f.clone());
        assert_eq!(out.steps, 0);
        err(out, Error::NotSent("identifier_unmappable"));
        let mut i = refund_query();
        i.order.order_id = "bad id".into();
        i.money.amount = "0".into();
        err(
            execute(l, refund_input(i, create), f.clone()),
            Error::NotSent("input_refund"),
        );
        assert!(matches!(
            execute(l, refund_input(refund_query(), create), f.clone()).result,
            Outcome::Completed(Completed::Refund { .. })
        ));
    }
}

#[test]
fn refund_result_rules_and_precedence() {
    let mut s = state_rules();
    Arc::get_mut(&mut s.manifest).unwrap().state = Some(plugin_package::State {
        schema: 1,
        write: vec!["create_refund".into()],
    });
    for create in [true, false] {
        let input = refund_input(refund_query(), create);
        for status in Registry::values("refund_status") {
            let mut r = refund();
            r.status = status.clone();
            assert!(results::refund(&input, &s, r, extra()).is_ok());
        }
        for (field, expected) in [
            ("order", "output_identity"),
            ("refund", "output_identity"),
            ("total", "amount_mismatch"),
            ("money", "amount_mismatch"),
            ("total currency", "amount_mismatch"),
            ("money currency", "amount_mismatch"),
            ("status", "output_structure"),
            ("facts", "output_structure"),
            ("upstream", "output_identity"),
            ("time", "output_time"),
            ("code", "output_code"),
        ] {
            let mut r = refund();
            let mut e = extra();
            e.code = Some("not_found".into());
            match field {
                "order" => {
                    r.order_id.push('x');
                    r.money.amount.clear();
                }
                "refund" => {
                    r.refund_id.push('x');
                    r.money.amount.clear();
                }
                "total" => {
                    r.total.amount = "073".into();
                    r.status.clear();
                }
                "money" => {
                    r.money.amount = "024".into();
                    r.status.clear();
                }
                "total currency" => r.total.currency = "usd".into(),
                "money currency" => r.money.currency = "usd".into(),
                "status" => {
                    r.status = "paid".into();
                    r.upstream_refund_id = Some("".into());
                }
                "facts" => {
                    r.facts.push(attr());
                    r.upstream_refund_id = Some("".into());
                }
                "upstream" => {
                    r.upstream_refund_id = Some("bad id".into());
                    r.succeeded_at = Some(UtcTime {
                        seconds: 0,
                        nanos: 1_000_000_000,
                    });
                }
                "time" => {
                    r.status = "failed".into();
                    r.succeeded_at = Some(UtcTime {
                        seconds: 0,
                        nanos: 1_000_000_000,
                    });
                }
                _ => (),
            }
            assert_eq!(
                results::refund(&input, &s, r, e).unwrap_err(),
                expected,
                "{field}"
            );
        }
        for status in Registry::values("refund_status") {
            let mut r = refund();
            r.status = status.clone();
            r.succeeded_at = Some(order().created_at);
            assert_eq!(
                results::refund(&input, &s, r, extra()).err(),
                (status != "succeeded").then_some("output_status"),
                "{status}"
            );
        }
        for id in ["", "a", &"x".repeat(128), &"x".repeat(129), "a b", "é"] {
            let mut r = refund();
            r.upstream_refund_id = Some(id.into());
            r.succeeded_at = Some(order().created_at);
            assert_eq!(
                results::refund(&input, &s, r, extra()).err(),
                (!matches!(id.len(), 1 | 128)).then_some("output_identity")
            );
        }
        for len in [0, 4096, 4097] {
            let e = Extra {
                code: Some("provider.ok".into()),
                state: Some(vec![8; len]),
            };
            let out = results::refund(&input, &s, refund(), e);
            if create && len <= 4096 {
                let Completed::Refund { extra, .. } = out.unwrap() else {
                    panic!()
                };
                assert_eq!(extra.state.unwrap(), vec![8; len]);
                assert_eq!(extra.code.as_deref(), Some("provider.ok"));
            } else {
                assert_eq!(out.unwrap_err(), "output_structure");
            }
        }
    }
    let mut i = refund_query();
    i.upstream_refund_id = Some("known".into());
    let input = Input::QueryRefund(i);
    for id in [None, Some("other"), Some("known")] {
        let mut r = refund();
        r.upstream_refund_id = id.map(String::from);
        assert_eq!(
            results::refund(&input, &s, r, extra()).err(),
            (id != Some("known")).then_some("output_identity")
        );
    }
}

#[test]
fn refund_answers_rejections_and_buyer_diagnostics() {
    let l = policy(false);
    for create in [true, false] {
        for (kind, when, first, last, expected) in [
            ("done", "early", 200, 200, Some("unsubstantiated_result")),
            ("done", "late", 408, 200, Some("unsubstantiated_result")),
            ("done", "late", 501, 200, Some("unsubstantiated_result")),
            ("done", "2", 503, 500, None),
            (
                "rejected",
                "early",
                200,
                200,
                Some("unsubstantiated_rejection"),
            ),
            ("rejected", "late", 499, 200, None),
            ("rejected", "2", 200, 503, Some("unsubstantiated_rejection")),
            ("rejected", "2", 408, 200, Some("unsubstantiated_rejection")),
        ] {
            let mut f = Fixture {
                first: vec![first],
                status: last,
                ..Default::default()
            };
            f.set("mode", &format!("transport-refund:{kind}:{when}"));
            f.set("left", "declined");
            let out = execute(l, refund_input(refund_query(), create), Arc::new(f));
            if let Some(code) = expected {
                err(
                    out,
                    if when == "early" {
                        Error::NotSent(code)
                    } else {
                        Error::Unknown(code)
                    },
                );
            } else if kind == "done" {
                assert!(matches!(
                    out.result,
                    Outcome::Completed(Completed::Refund { .. })
                ));
            } else {
                assert!(
                    matches!(out.result,Outcome::Rejected{code,diagnostic:None} if code=="declined")
                );
            }
        }
    }
    for (kind, value, expected) in [
        ("done", "private", "output_code"),
        ("rejected", "private", "output_code"),
        ("failed", "private", "plugin_error"),
        ("failed", "public", "plugin_error"),
    ] {
        let mut f = Fixture::default();
        f.set("mode", &format!("transport-refund:{kind}:late"));
        f.set("left", value);
        let Input::CreateRefund(mut i) = refund_input(refund_query(), true) else {
            unreachable!()
        };
        i.attributes.push(Attribute {
            name: "buyer.tag".into(),
            value: "private".into(),
        });
        let out = execute(l, Input::CreateRefund(i), Arc::new(f));
        let Outcome::Unknown { code, diagnostic } = out.result else {
            panic!()
        };
        assert_eq!(code, expected);
        assert_eq!(
            diagnostic.as_deref(),
            (value == "public").then_some("public")
        );
    }
}

// Only a payment query has a standard code for "no such order".
#[test]
fn refunds_cannot_be_rejected_as_not_found() {
    for create in [true, false] {
        for kind in ["rejected", "done"] {
            let mut f = Fixture {
                status: 404,
                ..Default::default()
            };
            f.set("mode", &format!("transport-refund:{kind}:late"));
            f.set("left", "not_found");
            let out = execute(
                policy(false),
                refund_input(refund_query(), create),
                Arc::new(f),
            );
            err(out, Error::Unknown("output_code"));
        }
    }
}

#[test]
fn inbound_methods_body_limits_and_path() {
    let mut s = state_rules();
    for method in Registry::values("callback_method") {
        rules(&mut s).methods = vec![method.clone()];
        for (rule, body, content, want) in [
            ("none", "", None, None),
            ("none", "x", Some("text/plain"), Some("callback_request")),
            ("any", "", None, None),
            ("any", "x", Some("invalid"), None),
            ("content", "", None, None),
            (
                "content",
                "",
                Some("text/plain"),
                Some("callback_content_type"),
            ),
            ("content", "x", None, Some("callback_content_type")),
            (
                "content",
                "x",
                Some("text/plain"),
                Some("callback_content_type"),
            ),
            ("content", "", Some("Application/Json; CHARSET=utf-8"), None),
            ("content", "x", Some("application/json"), None),
            ("content", "", Some(""), Some("callback_content_type")),
            (
                "content",
                "",
                Some("application/json; bad"),
                Some("callback_content_type"),
            ),
            (
                "content",
                "x",
                Some("application/json; bad"),
                Some("callback_content_type"),
            ),
        ] {
            rules(&mut s).body = if rule == "content" {
                CallbackBody::Content {
                    content_types: vec!["application/json".into()],
                }
            } else {
                CallbackBody::Mode(rule.into())
            };
            let mut r = raw();
            r.method = method.clone();
            r.body = body.as_bytes().into();
            r.headers = content
                .map(|v| vec![("Content-Type".into(), vec![v.into()])])
                .unwrap_or_default();
            assert_eq!(
                callbacks::inbound(&mut r, &s).err(),
                want,
                "{method} {rule} {body} {content:?}"
            );
        }
    }
    let cb = rules(&mut s);
    cb.methods = vec!["POST".into()];
    cb.body = CallbackBody::Mode("any".into());
    cb.allow_query = true;
    cb.routing = "url".into();
    for (field, value, ok) in [
        ("method", "GET", false),
        ("method", "post", false),
        ("path", "", true),
        ("path", "one/../two", false),
        ("path", "./x", false),
        ("path", "a?b", false),
        ("path", "%zz", false),
        ("path", "//a-._~!$&'()*+,;=:@/%2F", true),
        ("path", &"x".repeat(200), true),
        ("path", &"x".repeat(201), false),
        ("ip", "1.2.3.4", true),
        ("ip", "::1", true),
        ("ip", "0:0:0:0:0:0:0:1", false),
        ("ip", "::ffff:1.2.3.4", false),
        ("ip", "host", false),
    ] {
        let mut r = raw();
        match field {
            "method" => r.method = value.into(),
            "ip" => r.source_ip = Some(value.into()),
            _ => r.path_suffix = value.into(),
        };
        assert_eq!(
            callbacks::inbound(&mut r, &s).err(),
            (!ok).then_some("callback_request"),
            "{field} {value}"
        );
    }
    for (q, b, ok) in [(16384, 65536, true), (16385, 0, false), (0, 65537, false)] {
        let mut r = raw();
        r.raw_query = vec![1; q];
        r.body = vec![2; b];
        assert_eq!(
            callbacks::inbound(&mut r, &s).err(),
            (!ok).then_some("callback_request")
        );
    }
    rules(&mut s).routing = "content".into();
    rules(&mut s).allow_query = false;
    for field in [
        "query",
        "suffix",
        "header name",
        "header value",
        "header duplicate",
        "header empty",
        "header bytes",
        "multiple content types",
    ] {
        let mut r = raw();
        let mut want = "callback_request";
        match field {
            "query" => r.raw_query.push(0),
            "suffix" => r.path_suffix.push('a'),
            "header name" => r.headers[0].0.push(' '),
            "header value" => r.headers[0].1[0].push('\r'),
            "header duplicate" => r
                .headers
                .push(("content-type".into(), vec!["text/plain".into()])),
            "header empty" => r.headers[0].1.clear(),
            "header bytes" => r.headers[0].1[0] = "x".repeat(16384),
            _ => {
                rules(&mut s).body = CallbackBody::Content {
                    content_types: vec!["application/json".into()],
                };
                r.headers[0].1.push("application/json".into());
                want = "callback_content_type";
            }
        }
        assert_eq!(callbacks::inbound(&mut r, &s).err(), Some(want), "{field}");
    }
}

#[test]
fn routing_structure_reverse_mapping_and_ack() {
    let mut s = state_rules();
    let run =
        |s: &State, subjects: Vec<Subject>, ack| callbacks::route(s, Routing { subjects, ack });
    let o = subject("order", Some("A"), None);
    let r = subject("refund", None, Some("R"));
    for (kind, order, refund_id) in [
        ("unknown", Some("A"), None),
        ("order", None, None),
        ("order", Some("A"), Some("R")),
        ("refund", Some("A"), None),
    ] {
        assert_eq!(
            run(&s, vec![subject(kind, order, refund_id)], None).err(),
            Some("output_structure")
        );
    }
    // Each of the two ids of a refund subject is checked.
    for (order, refund_id) in [("a b", "R"), ("A", "a b")] {
        assert_eq!(
            run(
                &s,
                vec![subject("refund", Some(order), Some(refund_id))],
                None
            )
            .err(),
            Some("output_structure")
        );
    }
    for kind in ["order", "refund"] {
        for id in ["", "!", "a b", "é", &"x".repeat(255), &"x".repeat(256)] {
            let sub = if kind == "order" {
                subject(kind, Some(id), None)
            } else {
                subject(kind, None, Some(id))
            };
            let invalid =
                id.is_empty() || id.len() > 255 || !id.bytes().all(|b| b.is_ascii_graphic());
            let result = run(&s, vec![sub], None);
            if invalid {
                assert_eq!(result.err(), Some("output_structure"));
            } else {
                assert!(matches!(result,Ok(Outcome::Rejected{code,..}) if code=="no_subject"));
            }
        }
    }
    for value in ["", "!", "a b", "é", &"x".repeat(128), &"x".repeat(129)] {
        let mut sub = o.clone();
        sub.reference = Some(value.into());
        let valid = value == "!" || value.len() == 128;
        assert_eq!(
            run(&s, vec![sub], None).err(),
            (!valid).then_some("output_structure")
        );
    }
    assert_eq!(
        run(&s, vec![r.clone(), r.clone()], None).err(),
        Some("output_structure")
    );
    assert_eq!(
        run(&s, vec![subject("order", Some("!"), None); 2], None).err(),
        Some("output_structure")
    );
    for n in [1, 16, 17] {
        let subjects = (0..n)
            .map(|j| {
                let mut sub = o.clone();
                sub.reference = Some(j.to_string());
                sub
            })
            .collect();
        assert_eq!(
            run(&s, subjects, None).err(),
            (n > 16).then_some("output_structure")
        );
    }
    for (events, sub) in [("refund", o.clone()), ("payment", r.clone())] {
        rules(&mut s).events = vec![events.into()];
        assert_eq!(run(&s, vec![sub], None).err(), Some("output_structure"));
    }
    rules(&mut s).events = vec!["payment".into(), "refund".into()];
    for (subs, a) in [
        (vec![], None),
        (vec![o.clone()], Some(ack())),
        (vec![subject("order", Some("!"), None)], Some(ack())),
        (
            vec![],
            Some(Ack {
                name: "other".into(),
                fields: vec![],
            }),
        ),
        (
            vec![],
            Some(Ack {
                name: "ok".into(),
                fields: vec![attr()],
            }),
        ),
    ] {
        assert_eq!(run(&s, subs, a).err(), Some("callback_ack"));
    }
    let Ok(Outcome::Completed(Completed::Route {
        subjects,
        ack: Some(a),
    })) = run(&s, vec![], Some(ack()))
    else {
        panic!()
    };
    assert!(subjects.is_empty());
    assert_eq!(
        (a.status, a.content_type.as_deref(), a.body.as_str()),
        (200, Some("text/plain"), "ok")
    );
    Arc::get_mut(&mut s.manifest).unwrap().identifiers=Some(serde_json::from_value(json!({"order":{"mapping":"decimal","max_length":39,"charset":"digits"},"refund":{"mapping":"hex_upper","max_length":32,"charset":"alnum_upper"}})).unwrap());
    let ow = format!("{:039}", 29);
    let rw = format!("{:032X}", 31);
    let mut both = subject("refund", Some(&ow), Some(&rw));
    both.reference = Some("receipt".into());
    let subs = vec![
        subject("order", Some(&ow), None),
        subject("refund", None, Some(&rw)),
        both,
        subject("order", Some("unmapped"), None),
        subject("refund", Some(&ow), Some("missing")),
        subject("refund", Some("missing"), Some(&rw)),
    ];
    let Ok(Outcome::Completed(Completed::Route {
        subjects,
        ack: None,
    })) = run(&s, subs, None)
    else {
        panic!()
    };
    assert_eq!(subjects.len(), 3);
    let order_id = "00000000-0000-0000-0000-00000000001d";
    let refund_id = "00000000-0000-0000-0000-00000000001f";
    // The owner verifies with the ids as routed, so that the subject check compares two things.
    for (s, (kind, o, r, reference)) in subjects.iter().zip([
        ("order", Some(order_id), None, None),
        ("refund", None, Some(refund_id), None),
        ("refund", Some(order_id), Some(refund_id), Some("receipt")),
    ]) {
        let wire = |id: Option<&str>, w: &str| id.map(|_| w.to_string());
        assert_eq!(
            (&s.wire_id, &s.wire_refund_id),
            (&wire(o, &ow), &wire(r, &rw))
        );
        assert_eq!(
            (
                s.kind.as_str(),
                s.order_id.as_deref(),
                s.refund_id.as_deref(),
                s.reference.as_deref()
            ),
            (kind, o, r, reference)
        );
    }
}

#[test]
fn undeclared_headers_are_dropped_whatever_is_declared() {
    let mut s = state_rules();
    for (declared, kept) in [
        (vec![], vec![]),
        (vec!["x-a"], vec!["X-A"]),
        (vec!["x-a", "x-c"], vec!["X-A", "X-C"]),
        (vec!["content-type"], vec!["Content-Type"]),
        (vec!["x-missing"], vec![]),
    ] {
        rules(&mut s).headers = declared.iter().map(|h| h.to_string()).collect();
        let mut r = raw();
        for name in ["X-A", "x-B", "X-c"] {
            r.headers.push((name.into(), vec!["v".into()]));
        }
        callbacks::inbound(&mut r, &s).unwrap();
        let names = r.headers.iter().map(|(k, _)| k.as_str());
        assert!(names.eq(kept.iter().copied()), "{declared:?}");
    }
}

#[test]
fn a_callback_that_carries_a_credential_does_not_run() {
    let token = crate::package::hex(&getrandom::u64().unwrap().to_ne_bytes());
    for (field, carried) in [
        ("query", true),
        ("body", true),
        ("declared header", true),
        ("undeclared header", false),
        ("path", true),
        ("reference", true),
    ] {
        let mut f = Fixture {
            key: token.as_bytes().into(),
            ..Default::default()
        };
        f.set("mode", "callback-ok");
        let f = Arc::new(f);
        let mut i = verify_input(false);
        let header = |name: &str| (name.to_string(), vec![token.clone()]);
        match field {
            "query" => i.raw.raw_query = format!("token={token}").into(),
            "body" => i.raw.body = format!("{:60000}{token}", "").into(),
            "declared header" => i.raw.headers.push(header("x-receipt")),
            "undeclared header" => i.raw.headers.push(header("x-other")),
            "path" => i.raw.path_suffix = token.clone(),
            _ => i.subject.reference = Some(token.clone()),
        }
        let out = execute(policy(field == "path"), Input::Verify(i), f.clone());
        assert_eq!(out.steps, usize::from(!carried), "{field}");
        if carried {
            err(out, Error::NotSent("secret_leak"));
            assert_eq!(f.calls.lock().unwrap().last(), Some(&"alert"));
        } else {
            assert!(matches!(
                out.result,
                Outcome::Completed(Completed::Verify { .. })
            ));
        }
    }
}

#[test]
fn a_refused_request_loads_no_credential() {
    let l = policy(false);
    for (method, loads) in [("POST", true), ("GET", false)] {
        let f = fixture("callback-ok");
        let mut i = verify_input(false);
        i.raw.method = method.into();
        let mut s = State::new(l, f.clone(), f.cancel.clone(), &[]);
        s.clock = callback_clock;
        let want = (!loads).then_some("callback_request");
        assert_eq!(Input::Verify(i).prepare(&mut s).err(), want);
        assert_eq!(f.calls.lock().unwrap().contains(&"secret"), loads);
    }
}

#[test]
fn verify_subject_binding_before_step() {
    for url in [false, true] {
        let l = policy(url);
        let f = fixture("callback-ok");
        for (refund, field, want) in [
            (false, "valid", None),
            (true, "valid", None),
            (true, "refund only", None),
            (false, "absent wire", (!url).then_some("input_subject")),
            (false, "other order", Some("input_subject")),
            (true, "other order", Some("input_subject")),
            (true, "other refund", Some("input_subject")),
            (false, "missing order", Some("input_subject")),
            (true, "missing order", Some("input_subject")),
            (true, "missing refund", Some("input_subject")),
            (true, "no refund id", Some("input_subject")),
            (false, "wrong kind", Some("input_subject")),
            (false, "refund id", Some("input_subject")),
            (false, "extra refund", Some("input_subject")),
            (false, "reference", Some("input_subject")),
            (true, "bad money", Some("input_refund")),
        ] {
            let mut i = verify_input(refund);
            match field {
                "refund only" | "absent wire" => i.subject.wire_id = None,
                "other order" => i.subject.wire_id = Some("order-ie".into()),
                "other refund" => i.subject.wire_refund_id = Some("ref-ie".into()),
                "missing order" => i.order = None,
                "missing refund" => i.refund = None,
                "no refund id" => i.subject.wire_refund_id = None,
                "wrong kind" => i.subject.kind = "other".into(),
                "refund id" => i.subject.wire_refund_id = Some("ref-id".into()),
                "extra refund" => i.refund = verify_input(true).refund,
                "reference" => i.subject.reference = Some("bad ref".into()),
                "bad money" => i.refund.as_mut().unwrap().money.amount = "0".into(),
                _ => (),
            }
            let out = execute(l, Input::Verify(i), f.clone());
            assert_eq!(
                (out.steps, out.requests, out.responses),
                (usize::from(want.is_none()), 0, 0),
                "{field}"
            );
            if let Some(code) = want {
                err(out, Error::NotSent(code));
            } else {
                assert!(matches!(
                    out.result,
                    Outcome::Completed(Completed::Verify { .. })
                ));
            }
        }
        if url {
            let out = execute(l, Input::Route(raw()), f.clone());
            assert_eq!(out.steps, 0);
            err(out, Error::NotSent("unsupported_operation"));
        }
        assert!(matches!(
            execute(l, Input::Verify(verify_input(false)), f.clone()).result,
            Outcome::Completed(Completed::Verify { .. })
        ));
    }
    // Both platform IDs differ from their mapped wire representation.
    let mut s = state_rules();
    Arc::get_mut(&mut s.manifest).unwrap().identifiers = Some(
        serde_json::from_value(json!({
            "order":{"mapping":"decimal","charset":"digits","max_length":39},
            "refund":{"mapping":"hex_upper","charset":"alnum_upper","max_length":32}
        }))
        .unwrap(),
    );
    let mut resolved = verify_input(true);
    let oid = "00000000-0000-0000-0000-00000000001d";
    let rid = "00000000-0000-0000-0000-00000000001f";
    let wire = format!("{:039}", 29);
    resolved.order.as_mut().unwrap().order_id = oid.into();
    resolved.refund.as_mut().unwrap().refund_id = rid.into();
    resolved.subject.wire_id = Some(wire.clone());
    resolved.subject.wire_refund_id = Some(format!("{:032X}", 31));
    for field in ["order", "refund", "valid"] {
        let mut i = resolved.clone();
        match field {
            "order" => i.subject.wire_id = Some(oid.into()),
            "refund" => i.subject.wire_refund_id = Some(rid.into()),
            _ => i.raw.body = wire.as_bytes().into(),
        }
        assert_eq!(
            Input::Verify(i).prepare(&mut s).err(),
            (field != "valid").then_some("input_subject")
        );
    }
    assert_eq!(s.wire_id, wire);
    assert!(s.saw_wire_id);
    let mut s = state_rules();
    let mut i = verify_input(false);
    i.order.as_mut().unwrap().wire_id = "order-id".into();
    rules(&mut s).events = vec!["refund".into()];
    assert_eq!(callbacks::check_subject(&i, &s), Err("input_subject"));
    let mut i = verify_input(true);
    i.order.as_mut().unwrap().wire_id = "order-id".into();
    i.refund.as_mut().unwrap().wire_refund_id = "ref-id".into();
    rules(&mut s).events = vec!["payment".into()];
    assert_eq!(callbacks::check_subject(&i, &s), Err("input_subject"));
    let mut missing = verify_input(false);
    missing.order = None;
    missing.raw.body = b"order-id".to_vec();
    assert_eq!(Input::Verify(missing).prepare(&mut s), Err("input_subject"));
    s.observe(b"order-id");
    assert!(s.wire_id.is_empty() && !s.saw_wire_id);
}

#[test]
fn verify_events_ack_and_payment_rules() {
    let mut s = state_rules();
    let input = Input::Verify(verify_input(false));
    let refunds = Input::Verify(verify_input(true));
    let opts = Options::production("payment");
    let run = |s: &State, i: &Input, events, ack| {
        callbacks::verify(i, s, &opts, Verified { events, ack })
    };
    let mut re = event();
    re.event_id = "second".into();
    re.body = EventBody::Refund(refund());
    for (input, first, second) in [
        (&input, event(), other_id(event())),
        (&refunds, re.clone(), other_id(re.clone())),
    ] {
        let ids = [first.event_id.clone(), second.event_id.clone()];
        let out = run(&s, input, vec![first, second], ack()).unwrap();
        let Completed::Verify { events, ack: a } = out else {
            panic!()
        };
        assert!(events.iter().map(|e| &e.event_id).eq(&ids));
        assert_eq!(
            (a.status, a.content_type.as_deref(), a.body.as_str()),
            (200, Some("text/plain"), "ok")
        );
    }
    // An event of the other kind is about something this subject did not resolve.
    for (input, own, wrong) in [
        (&input, event(), re.clone()),
        (&refunds, re.clone(), event()),
    ] {
        for events in [vec![wrong.clone()], vec![own, other_id(wrong)]] {
            assert_eq!(run(&s, input, events, ack()).err(), Some("output_identity"));
        }
    }
    for (status, media, body) in [(202, Some("application/json"), "{}"), (204, None, "")] {
        let rule = rules(&mut s).acks.get_mut("ok").unwrap();
        rule.status = status;
        rule.content_type = media.map(String::from);
        rule.body = body.into();
        let Completed::Verify { ack: a, .. } = run(&s, &input, vec![event()], ack()).unwrap()
        else {
            panic!()
        };
        let Ok(Outcome::Completed(Completed::Route { ack: Some(b), .. })) = callbacks::route(
            &s,
            Routing {
                subjects: vec![],
                ack: Some(ack()),
            },
        ) else {
            panic!()
        };
        for result in [a, b] {
            assert_eq!(
                (
                    result.status,
                    result.content_type.as_deref(),
                    result.body.as_str()
                ),
                (status, media, body)
            );
        }
    }
    for n in [0, 1, 16, 17] {
        let events = (0..n)
            .map(|j| Event {
                event_id: j.to_string(),
                ..event()
            })
            .collect();
        assert_eq!(
            run(&s, &input, events, ack()).err(),
            (!(1..=16).contains(&n)).then_some("output_structure")
        );
    }
    for id in ["", "!", "a b", "é", &"x".repeat(128), &"x".repeat(129)] {
        let e = Event {
            event_id: id.into(),
            occurred_at: Some(order().created_at),
            ..event()
        };
        assert_eq!(
            run(&s, &input, vec![e], ack()).err(),
            (!(id == "!" || id.len() == 128)).then_some("output_structure")
        );
    }
    let mut invalid = event();
    invalid.occurred_at = Some(UtcTime {
        seconds: 0,
        nanos: 1_000_000_000,
    });
    let mut other = event();
    other.body = EventBody::Other(callback::OtherEvent {
        kind: "payment".into(),
        order_id: None,
        fields: vec![],
    });
    for events in [vec![invalid], vec![other], vec![re.clone(), re.clone()]] {
        assert_eq!(
            run(&s, &input, events, ack()).err(),
            Some("output_structure")
        );
    }
    for a in [
        Ack {
            name: "unknown".into(),
            fields: vec![],
        },
        Ack {
            name: "ok".into(),
            fields: vec![attr()],
        },
    ] {
        assert_eq!(
            run(&s, &input, vec![event()], a).err(),
            Some("callback_ack")
        );
    }
    for (field, want) in [
        ("order", "output_identity"),
        ("upstream", "output_identity"),
        ("paid at", "output_time"),
        ("status", "output_status"),
        ("movement", "amount_mismatch"),
        ("instruction", "output_instruction"),
        ("expires", "output_time"),
    ] {
        let mut e = event();
        let EventBody::Payment(p) = &mut e.body else {
            unreachable!()
        };
        match field {
            "order" => p.order_id.push('x'),
            "upstream" => {
                p.status = "pending".into();
                p.upstream_id = None;
            }
            "paid at" => {
                p.paid_at = Some(UtcTime {
                    seconds: 0,
                    nanos: 1_000_000_000,
                })
            }
            "status" => {
                p.status = "pending".into();
                p.paid_at = Some(order().created_at);
            }
            "movement" => p.movements.push(Movement {
                id: None,
                kind: "charge".into(),
                money: money("72"),
                final_: true,
                occurred_at: None,
            }),
            "instruction" => {
                p.status = "pending".into();
                p.instruction = Some(Instruction {
                    kind: "redirect".into(),
                    value: "https://api.example.com/pay".into(),
                    fields: vec![],
                });
            }
            _ => {
                p.status = "pending".into();
                p.expires_at = Some(order().created_at);
            }
        }
        assert_eq!(
            run(&s, &input, vec![event(), other_id(e)], ack()).err(),
            Some(want),
            "{field}"
        );
    }
    for field in ["order", "refund", "amount"] {
        let mut e = re.clone();
        let EventBody::Refund(r) = &mut e.body else {
            unreachable!()
        };
        match field {
            "order" => r.order_id.push('x'),
            "refund" => r.refund_id.push('x'),
            _ => r.money = money("25"),
        };
        assert_eq!(
            run(&s, &refunds, vec![re.clone(), other_id(e)], ack()).err(),
            Some(if field == "amount" {
                "amount_mismatch"
            } else {
                "output_identity"
            })
        );
    }
    Arc::get_mut(&mut s.manifest).unwrap().settle_delay_seconds = Some(30);
    let mut e = event();
    let EventBody::Payment(p) = &mut e.body else {
        unreachable!()
    };
    p.paid_at = Some(order().created_at);
    p.movements.push(Movement {
        kind: "charge".into(),
        id: None,
        money: order().money,
        final_: true,
        occurred_at: Some(order().created_at),
    });
    let Completed::Verify { events, .. } = run(&s, &input, vec![e], ack()).unwrap() else {
        panic!()
    };
    assert!(
        matches!(&events[0].body,EventBody::Payment(p) if p.status=="pending" && p.paid_at.is_none())
    );
    let m = Arc::get_mut(&mut s.manifest).unwrap();
    m.lazy_create = Some(true);
    m.requires.push("create.late-upstream-id@1".into());
    // A refund needs no payment deadline.
    assert_eq!(Input::Verify(verify_input(true)).check_payment(&s), Ok(()));
    let mut i = verify_input(false);
    assert_eq!(
        Input::Verify(i.clone()).check_payment(&s),
        Err("order_facts_unavailable")
    );
    i.order.as_mut().unwrap().pay_before = Some(order().created_at);
    let mut e = event();
    let EventBody::Payment(p) = &mut e.body else {
        unreachable!()
    };
    p.status = "closed".into();
    assert_eq!(
        run(&s, &Input::Verify(i), vec![e], ack()).err(),
        Some("output_status")
    );
}

#[test]
fn callback_probe_reduction_sightings_privacy_and_diagnostics() {
    let l = policy(false);
    let mut raw = raw();
    raw.headers
        .push(("x-RECEIPT".into(), vec!["first".into(), "second".into()]));
    raw.headers
        .push(("Authorization".into(), vec!["drop".into()]));
    for route in [true, false] {
        for mode in ["callback-invalid", "callback-headers", "callback-ok"] {
            let f = fixture(mode);
            let mut i = verify_input(false);
            i.raw = raw.clone();
            let out = execute(
                l,
                if route {
                    Input::Route(raw.clone())
                } else {
                    Input::Verify(i)
                },
                f.clone(),
            );
            assert_eq!((out.steps, out.responses, out.requests), (1, 0, 0));
            assert_eq!(f.calls.lock().unwrap().contains(&"secret"), !route);
            assert!(f.templates.lock().unwrap().is_empty());
            match (mode, route, out.result) {
                (
                    "callback-invalid",
                    true,
                    Outcome::NotSent {
                        code: "plugin_error",
                        diagnostic,
                    },
                )
                | (
                    "callback-invalid",
                    false,
                    Outcome::Rejected {
                        diagnostic,
                        code: _,
                    },
                ) => assert_eq!(diagnostic.as_deref(), Some("invalid_message")),
                (
                    _,
                    true,
                    Outcome::Completed(Completed::Route {
                        subjects,
                        ack: None,
                    }),
                ) => assert_eq!(subjects[0].order_id.as_deref(), Some("order-id")),
                (_, false, Outcome::Completed(Completed::Verify { .. })) => (),
                _ => panic!("unexpected {mode} route={route}"),
            }
        }
        let f = fixture("callback-ok");
        let mut i = verify_input(false);
        i.raw.method = "GET".into();
        let out = execute(
            l,
            if route {
                Input::Route(i.raw)
            } else {
                Input::Verify(i)
            },
            f.clone(),
        );
        assert_eq!(out.steps, 0);
        err(out, Error::NotSent("callback_request"));
    }
    for (field, expected) in [
        ("query", "order-id"),
        ("body", "order-id"),
        ("header", "reference"),
        ("partial", "reference"),
    ] {
        let mut i = verify_input(false);
        match field {
            "query" => i.raw.raw_query = b"o=order%2Did".into(),
            "body" => i.raw.body = b"{\"id\":\"order-id\"}".into(),
            "header" => i
                .raw
                .headers
                .push(("x-receipt".into(), vec!["order-id".into()])),
            _ => i.raw.body = b"order-id-x".into(),
        };
        let Outcome::Completed(Completed::Verify { events, .. }) =
            execute(l, Input::Verify(i), fixture("callback-ok")).result
        else {
            panic!()
        };
        assert!(
            matches!(&events[0].body,EventBody::Payment(p) if p.binding==expected),
            "{field}"
        );
    }
    // The guest answers with the method here, which is no diagnostic.
    for route in [true, false] {
        let mut i = verify_input(false);
        i.raw = raw.clone();
        let input = if route {
            Input::Route(raw.clone())
        } else {
            Input::Verify(i)
        };
        match (route, execute(l, input, fixture("fail")).result) {
            (
                true,
                Outcome::NotSent {
                    code: "plugin_error",
                    diagnostic: None,
                },
            )
            | (
                false,
                Outcome::Rejected {
                    diagnostic: None, ..
                },
            ) => (),
            _ => panic!("route={route}"),
        }
    }
    let f = fixture("callback-batch");
    let route = execute(l, Input::Route(raw.clone()), f.clone());
    let Outcome::Completed(Completed::Route {
        subjects,
        ack: None,
    }) = route.result
    else {
        panic!()
    };
    assert_eq!(subjects.len(), 2);
    assert_eq!(subjects[1].refund_id.as_deref(), Some("ref-id"));
    // Both subjects are verified on their own, and each gives its own kind of event.
    for refund in [false, true] {
        let input = Input::Verify(verify_input(refund));
        let Outcome::Completed(Completed::Verify { events, .. }) =
            execute(l, input, f.clone()).result
        else {
            panic!()
        };
        let [first, second] = &events[..] else {
            panic!()
        };
        for e in [first, second] {
            assert_eq!(matches!(&e.body, EventBody::Refund(_)), refund);
        }
    }
    let f = fixture("callback-invalid");
    let out = execute(l, Input::Verify(verify_input(false)), f);
    assert!(matches!(out.result,Outcome::Rejected{code,..} if code=="callback_invalid"));
}

#[test]
fn verify_ack_body_and_content_type_screen_state_echoes_from_sixteen_bytes() {
    let mut m = policy_manifest(false);
    m.requires.push("order.state@1".into());
    m.state = Some(plugin_package::State {
        schema: 1,
        write: vec!["close_payment".into()],
    });
    let l = load(loaded().0, m, probe()).unwrap();
    let ack = &l.manifest().callback.as_ref().unwrap().acks["ok"];
    for token in [&ack.body, ack.content_type.as_ref().unwrap()] {
        for len in [16, 15] {
            let mut input = verify_input(false);
            input.order.as_mut().unwrap().state =
                Some(token.as_bytes()[token.len() - len..].to_vec());
            let out = execute(&l, Input::Verify(input), fixture("callback-ok"));
            assert_eq!(
                error(&out),
                (len == 16).then_some(Error::NotSent("secret_leak"))
            );
            if len == 15 {
                assert!(matches!(
                    out.result,
                    Outcome::Completed(Completed::Verify { .. })
                ));
            }
        }
    }
}

#[test]
fn callback_ack_event_and_subject_secret_scanning() {
    let l = policy(false);
    let token = crate::package::hex(&getrandom::u64().unwrap().to_ne_bytes());
    let a = &l.manifest().callback.as_ref().unwrap().acks["ok"];
    for field in ["ack body", "ack content type", "event", "subject"] {
        let secret = match field {
            "ack body" => a.body.as_str(),
            "ack content type" => a
                .content_type
                .as_ref()
                .unwrap()
                .strip_prefix("text/")
                .unwrap(),
            _ => &token,
        };
        let mut f = Fixture {
            key: secret.as_bytes().into(),
            ..Default::default()
        };
        f.set("left", &secret[..8]);
        f.set("right", &secret[8..]);
        f.set(
            "mode",
            if matches!(field, "event" | "subject") {
                "callback-leak"
            } else {
                "callback-ok"
            },
        );
        let f = Arc::new(f);
        let out = if field == "subject" {
            // Route cannot fetch credentials. Exercise its outward scan with an already known value.
            let mut s = State::new(l, f.clone(), Default::default(), &[]);
            s.clock = callback_clock;
            s.scan.add(secret.as_bytes());
            loaded().0.run_operation(
                l,
                Input::Route(raw()),
                s,
                Class {
                    wall_clock: Duration::from_secs(3600),
                    ..STANDARD
                },
            )
        } else {
            execute(l, Input::Verify(verify_input(false)), f.clone())
        };
        assert_eq!((out.steps, out.requests), (1, 0));
        err(out, Error::NotSent("secret_leak"));
        assert_eq!(f.calls.lock().unwrap().last(), Some(&"alert"));
        assert!(f.logs.lock().unwrap().is_empty());
        assert!(matches!(
            execute(
                l,
                Input::Verify(verify_input(false)),
                fixture("callback-ok")
            )
            .result,
            Outcome::Completed(Completed::Verify { .. })
        ));
    }
}

#[test]
fn callback_input_limits_and_original_secret_scan() {
    let mut s = state_rules();
    Arc::get_mut(&mut s.manifest).unwrap().callback = None;
    assert_eq!(
        Input::Route(raw()).prepare(&mut s),
        Err("unsupported_operation")
    );
    assert_eq!(
        Input::Verify(verify_input(false)).prepare(&mut s),
        Err("unsupported_operation")
    );
    let l = policy(false);
    let f = fixture("callback-ok");
    for (field, want) in [
        ("body", "callback_request"),
        ("order", "input_limit"),
        ("cancel", "cancelled"),
    ] {
        let mut i = verify_input(false);
        match field {
            "body" => i.raw.body = vec![0; 1 << 20],
            "order" => i.order.as_mut().unwrap().state = Some(vec![0; 1 << 20]),
            _ => f.cancel.cancel(),
        }
        let out = execute(l, Input::Verify(i), f.clone());
        assert_eq!((out.steps, out.requests), (0, 0));
        err(out, Error::NotSent(want));
    }
}

#[test]
fn nonstandard_callback_method_and_ack_reach_the_host() {
    let mut state = state_rules();
    let cb = rules(&mut state);
    cb.methods = vec!["PATCH".into()];
    cb.acks.get_mut("ok").unwrap().status = 409;
    let mut request = raw();
    request.method = "PATCH".into();
    callbacks::inbound(&mut request, &state).unwrap();
    let response = callbacks::route(
        &state,
        callback::Routing {
            subjects: vec![],
            ack: Some(ack()),
        },
    )
    .unwrap();
    assert!(
        matches!(response, Outcome::Completed(Completed::Route { ack: Some(a), .. }) if a.status == 409)
    );
}

#[test]
fn preflight_checks_routed_refund_ids_against_the_platform_binding() {
    let loaded = policy(false);
    let mut i = verify_input(true);
    let config = fixture("callback-ok").config.clone();
    assert_eq!(
        Input::Verify(i.clone()).check_input(loaded, &config),
        Ok(())
    );
    i.subject.wire_refund_id = Some("other".into());
    assert_eq!(
        Input::Verify(i).check_input(loaded, &config),
        Err("input_subject")
    );
}

#[test]
fn refund_subject_requires_both_the_wire_refund_id_and_the_binding() {
    let loaded = policy(false);
    let config = &fixture("callback-ok").config;
    for (wire_id, binding) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut input = verify_input(true);
        if !wire_id {
            input.subject.wire_refund_id = None;
        }
        if !binding {
            input.refund = None;
        }
        let expected = if wire_id && binding {
            Ok(())
        } else {
            Err("input_subject")
        };
        assert_eq!(
            Input::Verify(input).check_input(loaded, config),
            expected,
            "wire_refund_id present: {wire_id}, refund binding present: {binding}"
        );
    }
}
