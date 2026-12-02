use super::*;

fn create(o: Order) -> create_payment::Input {
    create_payment::Input {
        order: o,
        method: "card".into(),
        intent: "sale".into(),
        callback_url: None,
        attributes: vec![],
    }
}

fn policy_probe() -> &'static Arc<Loaded> {
    static POLICY: OnceLock<Arc<Loaded>> = OnceLock::new();
    POLICY.get_or_init(|| {
        let mut m = transport_manifest();
        m.config.insert(
            "unpaid_timeout_seconds".into(),
            serde_json::from_value(json!({"type":"integer","required":true,"min":0,"max":60}))
                .unwrap(),
        );
        m.attributes = serde_json::from_value(json!({
            "buyer.tag":{"type":"token","required":false,"max":32,"privacy":"buyer"},
            "order.tag":{"type":"token","required":false,"max":32}
        }))
        .unwrap();
        m.requires
            .extend(["create.offline@1", "query.inferred-close@1"].map(str::to_owned));
        m.offline_operations = Some(vec!["create_payment".into()]);
        m.lazy_create = Some(true);
        let manifest = Manifest::parse(&canonical(&serde_json::to_value(m).unwrap())).unwrap();
        load(loaded().0, manifest, probe()).unwrap()
    })
}

fn policy_fixture() -> Fixture {
    let mut f = Fixture::default();
    f.set("unpaid_timeout_seconds", "10");
    f
}

#[test]
fn preflight_failures_never_enter_a_step_or_dispatch() {
    let (host, _) = loaded();
    let l = policy_probe();
    let f = Arc::new(policy_fixture());
    let check = |input, want| {
        let out = host.execute_v4(l, input, f.clone(), f.cancel.clone());
        if let Some(code) = want {
            assert_eq!((out.steps, out.requests, out.responses), (0, 0, 0));
            err(out, Error::NotSent(code));
        } else {
            assert!(matches!(out.result, Outcome::Completed(_)));
        }
    };
    for (field, want) in [
        ("currency", "currency_unsupported"),
        ("zero", "input_amount"),
        ("noncanonical", "input_amount"),
        ("oversized", "input_amount"),
        ("method", "method_unsupported"),
        ("intent", "intent_unsupported"),
        ("state", "input_state"),
    ] {
        let mut i = create(order());
        match field {
            "currency" => i.order.money.currency = "EUR".into(),
            "zero" => i.order.money.amount = "0".into(),
            "noncanonical" => i.order.money.amount = "01".into(),
            "oversized" => i.order.money.amount = "1".repeat(79),
            "method" => i.method = "other".into(),
            "intent" => i.intent = "authorize".into(),
            _ => i.order.state = Some(vec![]),
        }
        check(Input::CreatePayment(i), Some(want));
    }
    for wrap in [Input::QueryPayment, Input::ClosePayment] {
        check(wrap(order()), Some("order_facts_unavailable"));
    }
    assert!(f.wire.lock().unwrap().is_empty());
    check(Input::CreatePayment(create(order())), None);
    let mut o = order();
    o.pay_before = Some(at(10));
    for wrap in [Input::QueryPayment, Input::ClosePayment] {
        check(wrap(o.clone()), None);
    }
}
fn at(seconds: i64) -> UtcTime {
    UtcTime { seconds, nanos: 0 }
}

#[test]
fn failures_and_codes_on_either_side_of_dispatch() {
    for after in [false, true] {
        for (kind, expected) in [("unknown", "upstream_unknown"), ("failed", "plugin_error")] {
            for s in [
                "x",
                "a_09",
                &"x".repeat(64),
                "",
                &"x".repeat(65),
                "Bad",
                "á",
                "a b",
                "x-y",
            ] {
                let mut f = Fixture::default();
                f.set(
                    "mode",
                    &format!(
                        "transport-result:{kind}:{}",
                        if after { "late" } else { "early" }
                    ),
                );
                if !s.is_empty() {
                    f.set("left", s);
                }
                let (_, out) = run(f, query());
                let (code, diagnostic) = match out.result {
                    Outcome::Unknown { code, diagnostic } if after => (code, diagnostic),
                    Outcome::NotSent { code, diagnostic } if !after => (code, diagnostic),
                    _ => panic!("unexpected outcome for {kind}, after dispatch = {after}"),
                };
                assert_eq!(code, expected);
                let valid = matches!(s, "x" | "a_09") || s.len() == 64;
                assert_eq!(diagnostic.as_deref(), valid.then_some(s));
            }
        }
    }
    for (kind, code, query_only, expected) in [
        ("rejected", "not_found", true, None),
        (
            "rejected",
            "timeout_inferred_close",
            false,
            Some("output_code"),
        ),
        ("code", "not_found", false, Some("output_code")),
        ("code", "timeout_inferred_close", false, Some("output_code")),
        ("rejected", "merchant.CODE!", false, None),
        ("code", "merchant.CODE!", false, None),
    ] {
        for op in 0..3 {
            let mut f = Fixture::default();
            f.set("mode", &format!("transport-result:{kind}:late"));
            f.set("left", code);
            let input = match op {
                0 => Input::CreatePayment(create(order())),
                1 => query(),
                _ => Input::ClosePayment(order()),
            };
            let (_, out) = run(f, input);
            let error = if query_only && op != 1 {
                Some("output_code")
            } else {
                expected
            };
            match (error, out.result) {
                (
                    Some(want),
                    Outcome::Unknown {
                        code,
                        diagnostic: None,
                    },
                ) => assert_eq!(code, want),
                (None, Outcome::Rejected { code: actual, .. }) if kind == "rejected" => {
                    assert_eq!(actual, code)
                }
                (None, Outcome::Completed(Completed::Payment(c))) if kind == "code" => {
                    assert_eq!(c.code.as_deref(), Some(code))
                }
                _ => panic!("unexpected {kind} result for {code} on operation {op}"),
            }
        }
    }
    let mut f = Fixture::default();
    f.set("mode", "transport-result:rejected:early");
    f.set("left", "bad code");
    err(
        run(f, query()).1,
        Error::NotSent("unsubstantiated_rejection"),
    );
}

#[test]
fn code_grammar_and_buyer_privacy_apply_to_rejection_and_completion() {
    let (host, _) = loaded();
    let l = policy_probe();
    for kind in ["code", "rejected"] {
        for (s, buyer, valid) in [
            ("!", "", true),
            (&"x".repeat(128), "", true),
            (&"x".repeat(129), "", false),
            ("", "", false),
            ("x y", "", false),
            ("é", "", false),
            ("bad\tcode", "", false),
            ("ref_abcd", "abcd", false),
            ("ref_abc", "abc", true),
            ("id.6f70656e", "open", false),
            ("id.6F70656E", "open", false),
            ("id.b3Blbg==", "open", false),
            ("id.%6f%70en", "open", false),
            ("a%2Bb%3Dc", "a+b=c", false),
            ("id.6f7065", "ope", true),
        ] {
            let mut f = policy_fixture();
            f.set("mode", &format!("transport-result:{kind}:late"));
            if !s.is_empty() {
                f.set("left", s);
            }
            let mut i = create(order());
            if !buyer.is_empty() {
                i.attributes.push(Attribute {
                    name: "buyer.tag".into(),
                    value: buyer.into(),
                });
            }
            let f = Arc::new(f);
            let out = host.execute_v4(l, Input::CreatePayment(i), f.clone(), f.cancel.clone());
            assert_eq!(
                error(&out),
                (!valid).then_some(Error::Unknown("output_code"))
            );
        }
    }
}

#[test]
fn codes_may_repeat_attributes_that_are_not_private() {
    let (host, _) = loaded();
    for (name, want) in [
        ("order.tag", None),
        ("buyer.tag", Some(Error::Unknown("output_code"))),
    ] {
        let mut f = policy_fixture();
        f.set("mode", "transport-result:code:late");
        f.set("left", "ref_abcd");
        let mut i = create(order());
        i.attributes.push(Attribute {
            name: name.into(),
            value: "abcd".into(),
        });
        let f = Arc::new(f);
        let input = Input::CreatePayment(i);
        let out = host.execute_v4(policy_probe(), input, f.clone(), f.cancel.clone());
        assert_eq!(error(&out), want);
    }
}

#[test]
fn oversized_input_fails_before_any_other_input_check() {
    let mut o = order();
    // The manifest declares no state, so a smaller one would be `input_state`.
    o.state = Some(vec![0; 2 << 20]);
    let (_, out) = run(Fixture::default(), Input::QueryPayment(o));
    assert_eq!((out.steps, out.requests), (0, 0));
    err(out, Error::NotSent("input_limit"));
}

#[test]
fn a_secret_assembled_into_the_wire_id_never_reaches_the_guest() {
    let mut m = transport_manifest();
    m.identifiers = Some(
        serde_json::from_value(json!({"order":{
            "mapping":"identity","max_length":100,"charset":"token","prefix":"pfx"
        }}))
        .unwrap(),
    );
    m.config.insert(
        "pfx".into(),
        serde_json::from_value(json!({"type":"string","required":false,"max":64})).unwrap(),
    );
    let (h, _) = loaded();
    let l = load(h, m, probe()).unwrap();
    for (id, want) in [("other", None), ("rest", Some("secret_leak"))] {
        let mut f = Fixture::default();
        let half = format!("{:016x}", getrandom::u64().unwrap());
        f.key = format!("{half}-rest").into_bytes();
        f.set("pfx", &format!("{half}-"));
        let mut o = order();
        o.order_id = id.into();
        let f = Arc::new(f);
        let out = h.execute_v4(&l, Input::QueryPayment(o), f.clone(), f.cancel.clone());
        assert_eq!(out.steps > 0, want.is_none());
        assert_eq!(error(&out), want.map(Error::NotSent));
    }
}

#[test]
fn order_times_are_checked_before_any_guest_call() {
    let ok = at(253402300799);
    let late = at(253402300800);
    let nanos = UtcTime {
        seconds: 1,
        nanos: 1_000_000_000,
    };
    for (created, before, want) in [
        (ok, Some(ok), None),
        (ok, None, None),
        (late, None, Some("input_time")),
        (nanos, None, Some("input_time")),
        (at(i64::MAX), None, Some("input_time")),
        (ok, Some(late), Some("input_time")),
        (ok, Some(nanos), Some("input_time")),
    ] {
        let mut o = order();
        o.created_at = created;
        o.pay_before = before;
        for input in [
            Input::CreatePayment(create(o.clone())),
            Input::QueryPayment(o.clone()),
            Input::ClosePayment(o.clone()),
        ] {
            let (_, out) = run(Fixture::default(), input);
            assert_eq!(error(&out), want.map(Error::NotSent));
            assert_eq!(out.steps > 0, want.is_none());
        }
    }
}

#[test]
fn lazily_created_orders_are_never_reported_missing() {
    let (host, _) = loaded();
    for code in ["not_found", "gone"] {
        let mut f = policy_fixture();
        f.set("mode", "transport-result:rejected:late");
        f.set("left", code);
        let mut o = order();
        o.pay_before = Some(at(10));
        let f = Arc::new(f);
        let input = Input::QueryPayment(o);
        let out = host.execute_v4(policy_probe(), input, f.clone(), f.cancel.clone());
        match out.result {
            Outcome::Rejected { code: c, .. } => {
                assert_eq!((c.as_str(), code), ("gone", "gone"));
            }
            _ => {
                assert_eq!(code, "not_found");
                err(out, Error::Unknown("output_code"));
            }
        }
    }
}

#[test]
fn diagnostics_that_name_the_buyer_are_dropped() {
    let (host, _) = loaded();
    let l = policy_probe();
    for kind in ["unknown", "failed"] {
        for (s, buyer, kept) in [
            ("phone_13800138000", "13800138000", false),
            ("13800138000", "13800138000", false),
            ("x3133383030313338303030", "13800138000", false),
            ("a_123", "123", true),
            ("other", "13800138000", true),
        ] {
            let mut f = policy_fixture();
            f.set("mode", &format!("transport-result:{kind}:late"));
            f.set("left", s);
            let mut i = create(order());
            i.attributes.push(Attribute {
                name: "buyer.tag".into(),
                value: buyer.into(),
            });
            let f = Arc::new(f);
            let out = host.execute_v4(l, Input::CreatePayment(i), f.clone(), f.cancel.clone());
            let Outcome::Unknown { diagnostic, .. } = out.result else {
                panic!("expected unknown")
            };
            assert_eq!(diagnostic.as_deref(), kept.then_some(s));
        }
    }
}

#[test]
fn only_successful_response_bodies_are_evidence() {
    let sight = |f: Fixture| {
        let mut o = order();
        o.order_id = "A1".into();
        let (f, out) = run(f, Input::QueryPayment(o));
        assert!(
            f.wire
                .lock()
                .unwrap()
                .iter()
                .all(|r| r.url.ends_with("/A1"))
        );
        let Outcome::Completed(Completed::Payment(c)) = out.result else {
            panic!("expected completed")
        };
        c.payment.binding
    };
    for (body, expected) in [
        ("ok", "reference"),
        ("prefixA1 A10 _A1 A1- A1_ -A1", "reference"),
        ("see[A1]", "order-id"),
        ("the %41%31!", "order-id"),
        ("A1%30", "reference"),
        (r#"{"wire":"\u0041\u0031"}"#, "order-id"),
        (r#"{"wire":"A1\u005f"}"#, "reference"),
        (r#"{"wire":"\u0041\u0031x"}"#, "reference"),
    ] {
        let f = Fixture {
            body: body.into(),
            headers: vec![
                ("content-location".into(), vec![b"/A1".into()]),
                ("A1".into(), vec![b"ok".into()]),
            ],
            ..Default::default()
        };
        assert_eq!(sight(f), expected, "{body}");
    }
    for (statuses, expected) in [
        (vec![200], "order-id"),
        (vec![299], "order-id"),
        (vec![400], "reference"),
        (vec![404], "reference"),
        (vec![500], "reference"),
        (vec![404, 404], "reference"),
        (vec![404, 200], "order-id"),
        (vec![200, 404], "order-id"),
        (vec![404, 404, 404, 404], "reference"),
        (vec![404, 404, 404, 200], "order-id"),
    ] {
        let mut f = Fixture {
            body: b"Cannot POST /A1".into(),
            ..Default::default()
        };
        f.set("mode", &format!("transport-{}", statuses.len()));
        f.first = statuses.clone();
        assert_eq!(sight(f), expected, "{statuses:?}");
    }
}

#[test]
fn one_answer_from_the_application_supports_a_result() {
    for (statuses, valid) in [
        (vec![503, 503], false),
        (vec![408, 504], false),
        (vec![503, 200], true),
        (vec![200, 503], true),
        (vec![503, 408, 504, 599], false),
        (vec![503, 408, 504, 500], true),
        (vec![503, 408, 200, 599], true),
    ] {
        for input in [query(), Input::ClosePayment(order())] {
            let mut f = Fixture::default();
            f.set("mode", &format!("transport-{}", statuses.len()));
            f.first = statuses.clone();
            let (_, out) = run(f, input);
            let want = (!valid).then_some(Error::Unknown("unsubstantiated_result"));
            assert_eq!(error(&out), want, "{statuses:?}");
        }
    }
}

// The upstream may still act on what it accepted, or behind a timeout or a gateway error. It may
// have acted before a conflict or a server error: only a package that declares those as refusals
// may read one out of them. All of them can support what is no refusal, except where the
// application said nothing.
#[test]
fn refusals_need_the_application_to_have_refused() {
    let (host, _) = loaded();
    let packages = [
        "",
        "fault-500",
        "conflict-refusal",
        "fault-500 conflict-refusal",
    ]
    .map(|names| {
        let mut m = transport_manifest();
        let names: Vec<_> = names.split_whitespace().collect();
        m.requires
            .extend(names.iter().map(|n| format!("http.{n}@1")));
        (names, load(host, m, probe()).unwrap())
    });
    // What a package must declare to read a refusal, and whether anything else has support.
    for (statuses, refusal, answered) in [
        (vec![200], "", true),
        (vec![201], "", true),
        (vec![202], "never", true),
        (vec![203], "", true),
        (vec![299], "", true),
        (vec![400], "", true),
        (vec![407], "", true),
        (vec![408], "never", false),
        (vec![409], "conflict-refusal", true),
        (vec![410], "", true),
        (vec![425], "", true),
        (vec![429], "", true),
        (vec![499], "", true),
        (vec![500], "fault-500", true),
        (vec![501], "never", false),
        (vec![503], "never", false),
        (vec![599], "never", false),
        (vec![503, 400], "never", true),
        (vec![400, 503], "never", true),
        (vec![500, 400], "fault-500", true),
        (vec![400, 500], "fault-500", true),
        (vec![202, 400], "never", true),
        (vec![400, 202], "never", true),
        (vec![409, 400], "conflict-refusal", true),
        (vec![400, 409], "conflict-refusal", true),
        (vec![409, 500], "fault-500 conflict-refusal", true),
        (vec![503, 202], "never", true),
        (vec![503, 409], "never", true),
        (vec![400, 400, 503], "never", true),
        (vec![400, 400, 500], "fault-500", true),
        (vec![503, 408, 504, 599], "never", false),
        (vec![200, 404, 400, 408], "never", true),
        (vec![200, 404, 400, 202], "never", true),
        (vec![200, 404, 400, 409], "conflict-refusal", true),
        (vec![200, 404, 400, 500], "fault-500", true),
        (vec![200, 404, 400, 499], "", true),
    ] {
        for (declared, l) in &packages {
            let refused = refusal.split_whitespace().all(|n| declared.contains(&n));
            for (kind, ops, valid) in [
                ("rejected", 0..5, refused),
                ("closed", 0..3, refused),
                ("denied", 0..5, refused),
                ("code", 0..3, answered),
                ("done", 3..5, answered),
                ("upstream", 3..5, answered),
            ] {
                for op in ops {
                    let mut f = Fixture {
                        first: statuses.clone(),
                        ..Default::default()
                    };
                    let requests = statuses.len();
                    let family = if op < 3 { "result" } else { "refund" };
                    f.set("mode", &format!("transport-{family}:{kind}:{requests}"));
                    if matches!(kind, "rejected" | "code") {
                        f.set("left", "merchant.code");
                    }
                    let input = match op {
                        0 => Input::CreatePayment(create(order())),
                        1 => query(),
                        2 => Input::ClosePayment(order()),
                        _ => super::refunds_callbacks::plain_refund(op == 3),
                    };
                    let f = Arc::new(f);
                    let out = host.execute_v4(l, input, f.clone(), f.cancel.clone());
                    assert_eq!(f.wire.lock().unwrap().len(), requests);
                    let name = format!("{statuses:?} {declared:?} {kind} {op}");
                    match (valid, kind) {
                        (true, "rejected") => {
                            assert!(matches!(out.result, Outcome::Rejected { .. }), "{name}")
                        }
                        (true, _) => {
                            assert!(matches!(out.result, Outcome::Completed(_)), "{name}")
                        }
                        (false, "rejected") => {
                            let want = Error::Unknown("unsubstantiated_rejection");
                            assert_eq!(error(&out), Some(want), "{name}")
                        }
                        _ => {
                            let want = Error::Unknown("unsubstantiated_result");
                            assert_eq!(error(&out), Some(want), "{name}")
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn offline_create_and_instruction_secret_scan_through_component() {
    let (host, _) = loaded();
    for allowed in [false, true] {
        let (l, mut f) = if allowed {
            (policy_probe(), policy_fixture())
        } else {
            (loaded().1, Fixture::default())
        };
        f.set("mode", "transport-offline");
        let f = Arc::new(f);
        let out = host.execute_v4(
            l,
            Input::CreatePayment(create(order())),
            f.clone(),
            f.cancel.clone(),
        );
        assert_eq!((out.steps, out.requests, out.responses), (1, 0, 0));
        assert_eq!(
            error(&out),
            (!allowed).then_some(Error::NotSent("unsubstantiated_result"))
        );
    }
    for field in ["url", "name", "value", "rejected"] {
        let mut f = Fixture::default();
        let value = String::from_utf8(f.key.clone()).unwrap();
        let (a, b) = value.split_at(8);
        f.set("left", a);
        f.set("right", b);
        f.set("mode", &format!("transport-result:{field}:late"));
        let (f, out) = run(f, query());
        err(out, Error::Unknown("secret_leak"));
        assert!(f.calls.lock().unwrap().contains(&"alert"));
    }
}

fn state_operation(mode: &str, input: Input, body: &[u8]) -> (Arc<Fixture>, Execution) {
    static COMPONENT: OnceLock<Arc<Loaded>> = OnceLock::new();
    let (host, _) = loaded();
    let component = COMPONENT.get_or_init(|| {
        let mut m = transport_manifest();
        m.requires.push("order.state@1".into());
        m.state = Some(plugin_package::State {
            schema: 1,
            write: vec!["close_payment".into()],
        });
        load(host, m, probe()).unwrap()
    });
    let mut f = Fixture {
        body: body.to_vec(),
        ..Default::default()
    };
    f.set("mode", mode);
    let f = Arc::new(f);
    let out = host.execute_v4(component, input, f.clone(), f.cancel.clone());
    (f, out)
}

#[test]
fn one_byte_state_is_delivered_by_a_writer() {
    for &byte in b"1e0a" {
        let (f, out) = state_operation(
            "transport-state-write",
            Input::ClosePayment(order()),
            &[byte],
        );
        assert_eq!(error(&out), None, "one-byte state {byte}");
        assert!(f.logs.lock().unwrap().is_empty());
        assert!(
            matches!(out.result, Outcome::Completed(Completed::Payment(p))
            if p.state.as_deref() == Some([byte].as_slice()))
        );
    }
}

#[test]
fn one_byte_prior_state_preserves_a_dispatched_refund_result() {
    let mut input = super::refunds_callbacks::plain_refund(true);
    // The public refund ID "ref-id" contains the prior state.
    input.order_mut().unwrap().state = Some(b"e".to_vec());
    let (_, out) = state_operation("transport", input, b"ok");
    assert_eq!((out.requests, out.responses), (1, 1));
    assert_eq!(error(&out), None);
    assert!(
        matches!(out.result, Outcome::Completed(Completed::Refund { refund, .. })
        if refund.refund_id == "ref-id" && refund.status == "pending")
    );
}

#[test]
fn public_codes_screen_state_echoes_from_sixteen_bytes() {
    for len in [16, 15] {
        let bytes = &b"0123456789abcdef"[..len];
        for mode in ["transport-state-echo", "transport-state-read-echo"] {
            let input = if mode == "transport-state-echo" {
                Input::ClosePayment(order())
            } else {
                let mut o = order();
                o.state = Some(bytes.to_vec());
                Input::QueryPayment(o)
            };
            let (_, out) = state_operation(mode, input, bytes);
            assert_eq!(
                error(&out),
                (len == 16).then_some(Error::Unknown("secret_leak")),
                "{mode} {len}"
            );
            if len == 15 {
                assert!(
                    matches!(out.result, Outcome::Completed(Completed::Payment(p))
                    if p.code.as_deref().map(str::as_bytes) == Some(bytes))
                );
            }
        }
    }
}

#[test]
fn failure_diagnostics_screen_state_echoes_from_sixteen_bytes() {
    for len in [16, 15] {
        let id = &"synthetic_orderx"[..len];
        let mut o = order();
        o.order_id = id.into();
        o.state = Some(id.as_bytes().to_vec());
        let (_, out) = state_operation("fail", Input::QueryPayment(o), b"");
        if len == 16 {
            err(out, Error::NotSent("secret_leak"));
        } else {
            assert_eq!(error(&out), Some(Error::NotSent("upstream_unknown")));
            assert!(matches!(out.result, Outcome::NotSent { diagnostic: Some(s), .. } if s == id));
        }
    }
}

#[test]
fn short_state_withholds_matching_buffered_logs_on_success() {
    let state = b"tok12345";
    let shifted = BASE64_STANDARD.encode([b":".as_slice(), state, b"!"].concat());
    for (prior, body) in [
        (state.as_slice(), shifted.as_bytes()),
        (b"x", b"x".as_slice()),
        (b"xyz", b"xyz".as_slice()),
    ] {
        // The probe logs the same response body with and without prior state.
        for value in [None, Some(prior)] {
            let mut o = order();
            o.state = value.map(<[u8]>::to_vec);
            let (f, out) = state_operation("transport-state-read", Input::QueryPayment(o), body);
            assert!(matches!(
                out.result,
                Outcome::Completed(Completed::Payment(_))
            ));
            let logs = f.logs.lock().unwrap();
            if value.is_some() {
                assert!(logs.is_empty(), "matching state of length {}", prior.len());
            } else {
                assert!(
                    logs.iter()
                        .any(|log| log["message"].as_str().map(str::as_bytes) == Some(body))
                );
            }
        }
    }
}

#[test]
fn credential_scan_checks_order_state_in_both_directions() {
    let (host, _) = loaded();
    let mut m = transport_manifest();
    m.requires.push("order.state@1".into());
    m.state = Some(plugin_package::State {
        schema: 1,
        write: vec!["close_payment".into()],
    });
    let l = load(host, m, probe()).unwrap();
    for outbound in [false, true] {
        let mut f = Fixture::default();
        let mut o = order();
        if outbound {
            let key = String::from_utf8(f.key.clone()).unwrap();
            let (a, b) = key.split_at(7);
            f.set("left", a);
            f.set("right", b);
            f.set("mode", "transport-result:state:late");
        } else {
            o.state = Some(f.key.clone());
        }
        let f = Arc::new(f);
        let out = host.execute_v4(&l, Input::ClosePayment(o), f.clone(), f.cancel.clone());
        assert_eq!(out.requests, usize::from(outbound));
        err(
            out,
            if outbound {
                Error::Unknown("secret_leak")
            } else {
                Error::NotSent("secret_leak")
            },
        );
        assert!(f.logs.lock().unwrap().is_empty());
    }
}

#[test]
fn state_echoes_in_public_results_and_buffered_logs_are_private() {
    let (host, _) = loaded();
    let mut m = transport_manifest();
    m.requires.push("order.state@1".into());
    m.state = Some(plugin_package::State {
        schema: 1,
        write: vec!["close_payment".into()],
    });
    let l = load(host, m, probe()).unwrap();
    let mut oversized = Fixture {
        body: vec![b'z'; 4097],
        ..Default::default()
    };
    oversized.set("mode", "transport-state-write");
    let oversized = Arc::new(oversized);
    err(
        host.execute_v4(
            &l,
            Input::ClosePayment(order()),
            oversized.clone(),
            oversized.cancel.clone(),
        ),
        Error::Unknown("output_structure"),
    );
    assert!(oversized.logs.lock().unwrap().is_empty());
    // Emitting state on a query is an output-structure failure even when another
    // returned field repeats the rejected value. Its buffered log is still private.
    let mut bad = Fixture {
        body: b"opaque_synthetic_session".to_vec(),
        ..Default::default()
    };
    bad.set("mode", "transport-state-echo");
    let bad = Arc::new(bad);
    err(
        host.execute_v4(&l, query(), bad.clone(), bad.cancel.clone()),
        Error::Unknown("output_structure"),
    );
    assert!(bad.logs.lock().unwrap().is_empty());
    for mode in [
        "transport-state-write",
        "transport-state-echo",
        "transport-state-read-echo",
    ] {
        let bytes = b"opaque_synthetic_session".to_vec();
        let mut o = order();
        if mode == "transport-state-read-echo" {
            o.state = Some(bytes.clone());
        }
        let mut f = Fixture {
            body: bytes,
            ..Default::default()
        };
        f.set("mode", mode);
        let f = Arc::new(f);
        let x = host.execute_v4(&l, Input::ClosePayment(o), f.clone(), f.cancel.clone());
        if mode == "transport-state-write" {
            assert!(
                matches!(x.result, Outcome::Completed(Completed::Payment(ref p)) if p.state.as_ref()==Some(&f.body))
            );
        } else {
            err(x, Error::Unknown("secret_leak"));
        }
        assert!(f.logs.lock().unwrap().is_empty());
    }
}

#[test]
fn empty_state_is_delivered_without_a_leak() {
    let (host, _) = loaded();
    let mut m = transport_manifest();
    m.requires.push("order.state@1".into());
    m.state = Some(plugin_package::State {
        schema: 1,
        write: vec!["close_payment".into()],
    });
    let l = load(host, m, probe()).unwrap();
    let mut f = Fixture {
        body: vec![],
        ..Default::default()
    };
    f.set("mode", "transport-state-write");
    let f = Arc::new(f);
    let x = host.execute_v4(
        &l,
        Input::ClosePayment(order()),
        f.clone(),
        f.cancel.clone(),
    );
    assert_eq!(error(&x), None);
    assert!(
        matches!(x.result, Outcome::Completed(Completed::Payment(ref p)) if p.state.as_deref()==Some(&[][..])),
        "empty state was not delivered"
    );
}

#[test]
fn result_fields_screen_state_echoes_from_sixteen_bytes() {
    for (len, leak) in [(15usize, false), (16, true)] {
        let text = "k".repeat(len);
        let mut o = order();
        o.upstream_id = Some(text.clone());
        o.state = Some(text.into_bytes());
        let (_, out) = state_operation("transport-state-read", Input::ClosePayment(o), b"ok");
        assert_eq!(
            error(&out),
            leak.then_some(Error::Unknown("secret_leak")),
            "{len}"
        );
    }
}
