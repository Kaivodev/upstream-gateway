use super::*;
use crate::business::{Input, Outcome};
use plugin_host::abi::v4 as host;

fn money(amount: &str) -> Money {
    Money {
        amount: amount.into(),
        currency: "USD".into(),
    }
}
fn facts() -> OrderFacts {
    OrderFacts {
        created_at: Some(prost_types::Timestamp {
            seconds: 42,
            nanos: 123,
        }),
        ..Default::default()
    }
}
fn attr(name: &str, value: &str) -> Attribute {
    Attribute {
        name: name.into(),
        value: value.into(),
    }
}
fn create() -> CreatePaymentInput {
    CreatePaymentInput {
        order_id: "order-id".into(),
        money: Some(money("73")),
        method: "card".into(),
        order_facts: Some(facts()),
        ..Default::default()
    }
}
#[test]
fn create_merges_identical_buyer_fields_and_binds_both_sources() {
    let mut v = create();
    v.client_ip = Some("::1".into());
    v.device = Some("pc".into());
    v.attributes = vec![attr("buyer.ip", "::1")];
    let m = Input::Create(v.clone())
        .material_v4(Role::Trade, "payment", vector_context())
        .unwrap();
    assert_eq!(
        hex(&m.digest),
        "35decda9ea008801572630e0b4343bb6820e301b0678b3ff7b873e1a239e12d8"
    );
    let host::Input::CreatePayment(i) = m.input.to_v4().unwrap() else {
        panic!()
    };
    assert!(i.callback_url.is_none());
    assert_eq!(i.intent, "sale");
    assert_eq!(
        i.attributes
            .iter()
            .map(|a| (a.name.as_str(), a.value.as_str()))
            .collect::<Vec<_>>(),
        [("buyer.ip", "::1"), ("buyer.device", "pc")]
    );
    v.attributes[0].value = "::2".into();
    let conflict = Input::Create(v.clone())
        .material_v4(Role::Trade, "payment", vector_context())
        .unwrap();
    assert_eq!(
        hex(&conflict.digest),
        "ad4e2716e54930347aef9cc40c64b20b4ed79f3c69bedea022169575203c617b"
    );
    assert_eq!(Input::Create(v).to_v4().unwrap_err(), "attribute_invalid");
}
#[test]
fn create_rejects_preexisting_identity_and_deprecated_fields() {
    for v in [
        CreatePaymentInput {
            bank_mode: Some("web".into()),
            ..create()
        },
        CreatePaymentInput {
            instruction: Some("url".into()),
            ..create()
        },
        CreatePaymentInput {
            order_facts: Some(OrderFacts {
                upstream_id: Some("up".into()),
                ..facts()
            }),
            ..create()
        },
        CreatePaymentInput {
            order_facts: Some(OrderFacts {
                references: vec![attr("ref", "up")],
                ..facts()
            }),
            ..create()
        },
    ] {
        assert_eq!(Input::Create(v).to_v4().unwrap_err(), "input_unsupported");
    }
}
#[test]
fn orders_require_created_at_and_refunds_carry_the_original_total() {
    for facts in [None, Some(OrderFacts::default())] {
        let v = PaymentInput {
            order_id: "id".into(),
            money: Some(money("10")),
            order_facts: facts,
        };
        assert_eq!(
            Input::Query(v).to_v4().unwrap_err(),
            "order_facts_unavailable"
        );
    }
    let f = OrderFacts {
        pay_before: Some(prost_types::Timestamp {
            seconds: 100,
            nanos: 7,
        }),
        upstream_id: Some("up".into()),
        references: vec![attr("ref", "r")],
        facts: vec![attr("fact", "f")],
        ..facts()
    };
    let mut r = RefundInput {
        order_id: "id".into(),
        refund_id: "rid".into(),
        money: Some(money("24")),
        order_facts: Some(f),
        reason: Some("why".into()),
        callback_url: Some("https://example.test/r".into()),
        attributes: vec![attr("ref", "a")],
        ..Default::default()
    };
    for total in [None, Some(money("73"))] {
        r.total = total.clone();
        let host::Input::CreateRefund(i) = Input::Refund(r.clone()).to_v4().unwrap() else {
            panic!()
        };
        assert_eq!(i.order.money.amount, total.unwrap_or(money("24")).amount);
        assert_eq!(i.order.money.amount, i.total.amount);
        assert_eq!(i.money.amount, "24");
        assert!(
            i.order.wire_id.is_empty() && i.wire_refund_id.is_empty() && i.order.state.is_none()
        );
        assert_eq!(i.order.created_at.nanos, 123);
        assert_eq!(i.order.pay_before.unwrap().nanos, 7);
        assert_eq!(i.order.upstream_id.as_deref(), Some("up"));
        assert_eq!(i.order.references[0].value, "r");
        assert_eq!(i.order.facts[0].value, "f");
        assert_eq!(i.reason, r.reason);
        assert_eq!(i.callback_url, r.callback_url);
        assert_eq!(i.attributes[0].value, "a");
    }
    r.upstream_refund_id = Some("known".into());
    let host::Input::QueryRefund(i) = Input::QueryRefund(r).to_v4().unwrap() else {
        panic!()
    };
    assert_eq!(i.upstream_refund_id.as_deref(), Some("known"));
}
fn execution(result: host::Outcome) -> host::Execution {
    host::Execution {
        result,
        requests: 0,
        responses: 0,
        steps: 1,
    }
}
fn subject(kind: &str) -> host::RoutedSubject {
    host::RoutedSubject {
        kind: kind.into(),
        order_id: Some("id".into()),
        wire_id: Some("prefix-id".into()),
        refund_id: (kind == "refund").then(|| "rid".into()),
        wire_refund_id: (kind == "refund").then(|| "prefix-rid".into()),
        reference: None,
    }
}
#[test]
fn route_maps_only_a_single_order_subject() {
    let route = |subjects, ack| {
        Outcome::from_v4(execution(host::Outcome::Completed(
            host::Completed::Route { subjects, ack },
        )))
        .unwrap()
    };
    for subjects in [
        vec![subject("refund")],
        vec![
            subject("order"),
            host::RoutedSubject {
                order_id: Some("other".into()),
                wire_id: Some("prefix-other".into()),
                ..subject("order")
            },
        ],
    ] {
        let out = route(subjects, None);
        assert_eq!(out.result.category(), ExecutionCategory::NotSent);
        assert_eq!(out.result.error_code, "route_unsupported");
        assert!(out.output.is_none());
        assert_eq!(out.result.steps, 1);
    }
    let out = route(vec![subject("order")], None);
    let p = RouteCallbackOutput::decode(out.output.unwrap().as_slice()).unwrap();
    assert_eq!(
        (p.order_id.as_str(), p.wire_id.as_deref()),
        ("id", Some("prefix-id"))
    );
    let out = route(
        vec![],
        Some(plugin_package::Ack {
            status: 204,
            body: String::new(),
            content_type: None,
        }),
    );
    assert_eq!(out.result.category(), ExecutionCategory::NotSent);
    assert_eq!(out.result.error_code, "route_unsupported");
    assert!(out.output.is_none() && out.canonical.is_none());
    for code in [
        "input_unsupported",
        "route_unsupported",
        "state_unavailable",
    ] {
        assert!(
            plugin_package::Registry::codes("execution")
                .iter()
                .any(|c| c == code),
            "{code}"
        );
    }
}
#[test]
fn rejection_and_failure_keep_codes_counters_and_no_output() {
    for (r, c, err, up, diag) in [
        (
            host::Outcome::Rejected {
                code: "no_subject".into(),
                diagnostic: None,
            },
            ExecutionCategory::Rejected,
            "",
            Some("no_subject"),
            None,
        ),
        (
            host::Outcome::Rejected {
                code: "callback_invalid".into(),
                diagnostic: Some("bad".into()),
            },
            ExecutionCategory::Rejected,
            "",
            Some("callback_invalid"),
            Some("bad"),
        ),
        (
            host::Outcome::Unknown {
                code: "upstream_unknown",
                diagnostic: Some("later".into()),
            },
            ExecutionCategory::Unknown,
            "upstream_unknown",
            None,
            Some("later"),
        ),
        (
            host::Outcome::NotSent {
                code: "plugin_error",
                diagnostic: Some("bad".into()),
            },
            ExecutionCategory::NotSent,
            "plugin_error",
            None,
            Some("bad"),
        ),
    ] {
        let out = Outcome::from_v4(host::Execution {
            result: r,
            requests: 2,
            responses: 1,
            steps: 3,
        })
        .unwrap();
        let mut x = out.result;
        assert_eq!(
            (
                x.category(),
                x.error_code.as_str(),
                x.upstream_code.as_deref(),
                x.diagnostic_code.as_deref()
            ),
            (c, err, up, diag)
        );
        assert_eq!((x.requests, x.responses, x.steps), (2, 1, 3));
        assert!(out.output.is_none() && out.canonical.is_none());
        let mut a = Encoder::default();
        a.finish(&x, None);
        x.diagnostic_code = Some("different".into());
        let mut b = Encoder::default();
        b.finish(&x, None);
        assert_eq!(a.0, b.0);
    }
}

fn payment(kind: &str) -> host::Payment {
    host::Payment {
        order_id: "id".into(),
        upstream_id: None,
        money: host::Money {
            amount: "7".into(),
            currency: "USD".into(),
        },
        status: "pending".into(),
        binding: "reference".into(),
        references: vec![host::Attribute {
            name: "ref".into(),
            value: "r".into(),
        }],
        movements: vec![host::Movement {
            id: Some("m".into()),
            kind: "charge".into(),
            money: host::Money {
                amount: "3".into(),
                currency: "USD".into(),
            },
            final_: true,
            occurred_at: Some(host::UtcTime {
                seconds: 5,
                nanos: 6,
            }),
        }],
        instruction: Some(host::Instruction {
            kind: kind.into(),
            value: if kind == "redirect" {
                "https://api.example.com/pay"
            } else {
                "target"
            }
            .into(),
            fields: vec![],
        }),
        paid_at: None,
        expires_at: None,
        facts: vec![],
    }
}
#[test]
fn seven_operations_pin_reviewed_output_evidence_and_legacy_instruction_aliases() {
    let payment_result = |kind: &str| {
        host::Completed::Payment(host::PaymentResult {
            payment: Box::new(payment(kind)),
            code: None,
            state: None,
        })
    };
    let refund = || host::Completed::Refund {
        refund: Box::new(host::Refund {
            order_id: "id".into(),
            refund_id: "rid".into(),
            upstream_refund_id: None,
            total: host::Money {
                amount: "7".into(),
                currency: "USD".into(),
            },
            money: host::Money {
                amount: "3".into(),
                currency: "USD".into(),
            },
            status: "succeeded".into(),
            binding: "refund-id".into(),
            succeeded_at: Some(host::UtcTime {
                seconds: 5,
                nanos: 6,
            }),
            facts: vec![],
        }),
        extra: host::Extra {
            state: None,
            code: None,
        },
    };
    let reversed = || {
        let mut p = payment("qr");
        p.upstream_id = Some("up".into());
        p.status = "reversed".into();
        p.paid_at = Some(host::UtcTime {
            seconds: 5,
            nanos: 6,
        });
        p.movements.clear();
        p.instruction = None;
        p
    };
    let event = || host::Event {
        event_id: "ev".into(),
        occurred_at: None,
        body: host::EventBody::Payment(reversed()),
    };
    let ack = || plugin_package::Ack {
        status: 200,
        content_type: Some("text/plain".into()),
        body: "ok".into(),
    };
    for (rpc, result, digest) in [
        (
            "CreatePayment",
            payment_result("redirect"),
            "7f725fc3c608bf0f0881fb909fe0d1f03ec7908b9f1176b8857c71fc51e17737",
        ),
        (
            "QueryPayment",
            payment_result("qr"),
            "4b37f49a68a438a1a3934582a92e9c417694242be6bd6728d37a42eb52c2ae0a",
        ),
        (
            "ClosePayment",
            {
                host::Completed::Payment(host::PaymentResult {
                    payment: Box::new(reversed()),
                    code: None,
                    state: None,
                })
            },
            "2a89f8a941a697dc7be4046380ac713ef2e38da6f0506fd5424968fe83383028",
        ),
        (
            "Refund",
            refund(),
            "0e90f3803944e2d9196e41ad934fb0a88d2991d534e4fbe60159b219d7195a2c",
        ),
        (
            "QueryRefund",
            refund(),
            "7c878a8effd1480987bac3a7647686b32fb653137e941fe6f35e0dbd174b6e9e",
        ),
        (
            "RouteCallback",
            host::Completed::Route {
                subjects: vec![subject("order")],
                ack: None,
            },
            "c41615096af88d4be4e86235544c6dc00a6c5e6f2b0f7be85e5ec6f2d5bd34dd",
        ),
        (
            "VerifyCallback",
            host::Completed::Verify {
                events: vec![event()],
                ack: ack(),
            },
            "de273f93f9fad43ca5b466d5d33c0037675a5e66bcfd8838fa1765a17571056e",
        ),
    ] {
        let callback = rpc.ends_with("Callback");
        let attempts = usize::from(!callback);
        let out = Outcome::from_v4(host::Execution {
            result: host::Outcome::Completed(result),
            requests: attempts,
            responses: attempts,
            steps: attempts + 1,
        })
        .unwrap();
        let bytes = out.output.as_deref().unwrap();
        match rpc {
            "CreatePayment" | "QueryPayment" | "ClosePayment" => {
                let p = PaymentOutput::decode(bytes).unwrap();
                assert_eq!(
                    p.url.as_deref(),
                    (rpc == "CreatePayment").then_some("https://api.example.com/pay")
                );
                assert_eq!(
                    p.qrcode.as_deref(),
                    (rpc == "QueryPayment").then_some("target")
                );
                if rpc == "ClosePayment" {
                    assert_eq!(p.status(), PaymentStatus::Reversed);
                }
            }
            "VerifyCallback" => {
                let cb = CallbackOutput::decode(bytes).unwrap();
                assert_eq!(cb.status(), PaymentStatus::Reversed);
                assert_eq!(cb.ack.unwrap().body, b"ok");
            }
            _ => (),
        }
        let method = format!("/aipay.upstream.v1.UpstreamService/{rpc}");
        let mut e = Encoder::domain("aipay.upstream.exchange.v1", "payment", &method);
        e.string("018f0000-0000-7000-8000-000000000001");
        e.bytes(&[1; 32]);
        e.bytes(&[2; 32]);
        e.optional(callback.then_some(()), |e, ()| {
            e.callback(&CallbackPayload {
                method: "POST".into(),
                ..Default::default()
            })
        });
        e.u32(attempts as u32);
        if !callback {
            e.0.extend(
                Encoder::attempt(
                    1,
                    &HttpRequest {
                        method: "POST".into(),
                        url: "https://api.example.com/pay".into(),
                        headers: vec![],
                        body: vec![],
                    },
                )
                .0,
            );
            e.0.extend(Encoder::reception(
                Some(&CapturedResponse {
                    status: 200,
                    headers: vec![],
                    body: if rpc.ends_with("Refund") {
                        b"rid".to_vec()
                    } else {
                        b"id".to_vec()
                    },
                    complete: true,
                }),
                "",
            ));
        }
        e.finish(&out.result, out.canonical.as_deref());
        assert_eq!(hex(&hash(&e.0)), digest, "{rpc}");
    }
    let host::Completed::Refund { refund, .. } = refund() else {
        panic!()
    };
    let refund_event = host::Event {
        body: host::EventBody::Refund(*refund),
        ..event()
    };
    for events in [
        vec![],
        vec![
            event(),
            host::Event {
                event_id: "another".into(),
                ..event()
            },
        ],
        vec![refund_event],
    ] {
        let out = Outcome::from_v4(execution(host::Outcome::Completed(
            host::Completed::Verify { events, ack: ack() },
        )))
        .unwrap();
        assert_eq!(out.result.category(), ExecutionCategory::NotSent);
        assert_eq!(out.result.error_code, "route_unsupported");
        assert!(out.output.is_none());
    }
}

#[test]
fn typed_credential_references_bind_names_and_kinds_without_opening_the_envelope() {
    use crate::admin::package::{credential_kind_digest, v4_credentials_match};
    let declared = std::collections::BTreeMap::from([
        ("a".into(), "shared".into()),
        ("b".into(), "rsa-private".into()),
    ]);
    let reference = |pairs: &[(&str, &str)]| {
        format!(
            "payment:trade:version:kinds:{}",
            credential_kind_digest(pairs.iter().copied())
        )
    };
    let names = ["a".into(), "b".into()];
    let typed = reference(&[("a", "shared"), ("b", "rsa-private")]);
    assert!(v4_credentials_match(&declared, &names, &typed));
    assert!(v4_credentials_match(
        &declared,
        &names,
        "payment:trade:version"
    ));
    for bad in [
        vec!["a".into()],
        vec!["a".into(), "b".into(), "c".into()],
        vec!["a".into(), "a".into()],
    ] {
        assert!(!v4_credentials_match(&declared, &bad, &typed));
    }
    let swapped = reference(&[("a", "rsa-private"), ("b", "shared")]);
    assert!(!v4_credentials_match(&declared, &names, &swapped));
}

#[test]
fn real_component_checks_refund_totals_and_the_routed_wire_id() {
    use crate::tests::v4::{EXEC_CAPS, execution_package};
    use plugin_host::{
        engine::Host,
        environment::{Cancellation, Environment},
    };
    use std::{collections::BTreeMap, sync::Arc};
    use zeroize::Zeroizing;
    struct Env;
    impl Environment for Env {
        fn config(&self, _: &Cancellation) -> BTreeMap<String, String> {
            BTreeMap::from([
                ("base".into(), "https://api.example.com".into()),
                ("mode".into(), "callback-route".into()),
                ("prefix".into(), "order-".into()),
            ])
        }
        fn secret(&self, _: &str, _: &Cancellation) -> anyhow::Result<Zeroizing<Vec<u8>>> {
            let mut key = Zeroizing::new(vec![0; 32]);
            getrandom::fill(&mut key).unwrap();
            Ok(key)
        }
    }
    let h = Host::new(
        Mode::Development {
            allow_loopback_http: true,
            allow_private_http: false,
            allow_uncommitted: true,
        }
        .host_options(Role::Trade),
    )
    .unwrap();
    let registry = plugin_package::Registry::host();
    let mode = plugin_package::Mode::Development;
    let caps = plugin_package::Enabled::explicit(
        registry,
        &EXEC_CAPS.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        mode,
    )
    .unwrap();
    for url in [false, true] {
        let p = execution_package(url);
        let a = plugin_package::admit(&p.manifest_json, registry, &caps, mode).unwrap();
        let loaded = h.load_v4(&a, &p.plugin_wasm).unwrap();
        let run = |input: Input| {
            let input = input.to_v4().unwrap();
            if let Err(code) = input.check_input(&loaded, &Env.config(&Default::default())) {
                return Outcome::failure(code);
            }
            Outcome::from_v4(h.execute_v4(&loaded, input, Arc::new(Env), Default::default()))
                .unwrap()
        };
        let raw = CallbackPayload {
            method: "POST".into(),
            path_suffix: url.then(|| "address/id".into()),
            ..Default::default()
        };
        let host::Input::Route(inbound) = Input::Route(raw.clone()).to_v4().unwrap() else {
            panic!()
        };
        assert_eq!(inbound.path_suffix, if url { "address/id" } else { "" });
        let routed = run(Input::Route(raw.clone()));
        let wire = if url {
            assert_eq!(routed.result.error_code, "unsupported_operation");
            let disallowed = run(Input::Route(CallbackPayload {
                method: "GET".into(),
                ..raw.clone()
            }));
            assert_eq!(disallowed.result.category(), ExecutionCategory::NotSent);
            assert_eq!(disallowed.result.error_code, "unsupported_operation");
            None
        } else {
            let route = RouteCallbackOutput::decode(routed.output.unwrap().as_slice()).unwrap();
            assert_eq!(route.order_id, "id");
            assert_eq!(route.wire_id.as_deref(), Some("order-id"));
            route.wire_id
        };
        let verify = |wire_id| {
            Input::Verify(VerifyCallbackInput {
                order_id: "id".into(),
                money: Some(money("73")),
                order_facts: Some(facts()),
                wire_id,
                raw: Some(raw.clone()),
            })
        };
        assert_eq!(
            run(verify(wire)).result.category(),
            ExecutionCategory::Succeeded
        );
        assert_eq!(
            run(verify(Some("id".into()))).result.error_code,
            "input_subject"
        );
        if !url {
            assert_eq!(run(verify(None)).result.error_code, "input_subject");
        }
        let bad = RefundInput {
            order_id: "id".into(),
            money: Some(money("74")),
            total: Some(money("73")),
            refund_id: "refund".into(),
            order_facts: Some(facts()),
            ..Default::default()
        };
        for (amount, total) in [
            (money("74"), money("73")),
            (money("0"), money("73")),
            (money("24"), money("0")),
            (
                Money {
                    currency: "EUR".into(),
                    ..money("24")
                },
                money("73"),
            ),
        ] {
            let input = Input::Refund(RefundInput {
                money: Some(amount),
                total: Some(total),
                ..bad.clone()
            });
            assert_eq!(run(input).result.error_code, "input_refund");
        }
        let mut c = create();
        c.attributes = vec![attr("buyer.ip", "::1"), attr("buyer.ip", "::1")];
        assert_eq!(
            run(Input::Create(c.clone())).result.error_code,
            "attribute_invalid"
        );
        // Check the same boundary the gateway calls before binding credentials.
        // Execution would repeat the attribute check during prepare.
        c.attributes = vec![attr("buyer.ip", "invalid-ip")];
        let refund = RefundInput {
            money: Some(money("24")),
            attributes: c.attributes.clone(),
            ..bad
        };
        for (operation, input) in [
            ("CreatePayment", Input::Create(c)),
            ("Refund", Input::Refund(refund)),
        ] {
            assert_eq!(
                input
                    .to_v4()
                    .unwrap()
                    .check_input(&loaded, &Env.config(&Default::default())),
                Err("attribute_invalid"),
                "{operation}",
            );
        }
    }
}

#[test]
fn callback_screening_includes_the_address_suffix_only_for_v4() {
    let mut key = [0; 32];
    getrandom::fill(&mut key).unwrap();
    let scanner = callback::Fingerprints::new(&key);
    let secret = uuid::Uuid::now_v7().to_string();
    let markers = scanner.describe(&std::collections::BTreeMap::from([(
        "key".into(),
        zeroize::Zeroizing::new(secret.clone()),
    )]));
    let raw = CallbackPayload {
        method: "POST".into(),
        path_suffix: Some(format!("events/{secret}")),
        ..Default::default()
    };
    assert!(
        !scanner
            .contains(&markers, &raw, &Default::default(), false)
            .unwrap()
    );
    assert!(
        scanner
            .contains(&markers, &raw, &Default::default(), true)
            .unwrap()
    );
}

fn route_screen(secret: &str) -> impl Fn(&CallbackPayload) -> bool {
    let mut key = [0; 32];
    getrandom::fill(&mut key).unwrap();
    let scanner = callback::Fingerprints::new(&key);
    let markers = scanner.describe(&std::collections::BTreeMap::from([(
        "key".into(),
        zeroize::Zeroizing::new(secret.to_owned()),
    )]));
    move |raw| {
        scanner
            .contains(&markers, raw, &Default::default(), false)
            .unwrap()
    }
}

#[test]
#[ignore = "release timing for the complete callback fingerprint screen"]
fn callback_screen_in_limit_timing() {
    let mut credential = [0; 24];
    getrandom::fill(&mut credential).unwrap();
    let secret = hex(&credential);
    let mut key = [0; 32];
    getrandom::fill(&mut key).unwrap();
    let scanner = callback::Fingerprints::new(&key);
    let markers = scanner.describe(&std::collections::BTreeMap::from([(
        "key".into(),
        zeroize::Zeroizing::new(secret),
    )]));
    let measure = |label: &str, raw: &CallbackPayload, config_json: Vec<u8>| {
        let m = Input::Route(raw.clone())
            .material_v4(
                Role::Trade,
                "payment",
                OperationContext {
                    config_json,
                    ..vector_context()
                },
            )
            .unwrap();
        let scan = || {
            scanner
                .contains(&markers, std::hint::black_box(raw), &m.config, true)
                .unwrap()
        };
        assert!(!scan());
        let mut times = [std::time::Duration::ZERO; 11];
        for elapsed in &mut times {
            let start = std::time::Instant::now();
            assert!(!scan());
            *elapsed = start.elapsed();
        }
        times.sort_unstable();
        println!("{label}, median of 11: {:?}", times[5]);
    };
    for kib in [1, 8, 64] {
        let raw = CallbackPayload {
            method: "POST".into(),
            body: vec![b'b'; kib * 1024],
            raw_query: vec![b'q'; 1024],
            ..Default::default()
        };
        measure(
            &format!("{kib} KiB body + 1 KiB query"),
            &raw,
            b"{}".to_vec(),
        );
    }

    // Percent, form and markup decoding each leave a full escaped JSON string to scan.
    let json_field = |size: usize| {
        let prefix = r#""%41+&amp;\u0041"#;
        format!("{prefix}{}\"", "x".repeat(size - prefix.len() - 1))
    };
    let mut raw = CallbackPayload {
        method: format!("%41+{}", "M".repeat(252)),
        body: json_field(64 << 10).into_bytes(),
        raw_query: json_field(16 << 10).into_bytes(),
        headers: vec![HttpHeader {
            name: "X".into(),
            values: vec![json_field((16 << 10) - 1)],
        }],
        path_suffix: Some(format!("%41+&amp;{}", "p".repeat(191))),
        source_ip: Some("ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255".into()),
    };
    // The query must exercise all five byte views, including NUL stripping.
    raw.raw_query[32] = 0;
    let mut views = 0;
    plugin_host::screen_views_match(&raw.raw_query, |_| {
        views += 1;
        false
    });
    assert_eq!(views, 5);
    measure("maximum callback fields", &raw, b"{}".to_vec());

    // Config values are also screened. Fill the separate 64 KiB canonical context budget.
    let mut value = json_field(32);
    let config = |value: &str| plugin_host::json::canonical(&serde_json::json!({"k": value}));
    value.insert_str(
        value.len() - 1,
        &"x".repeat((64 << 10) - config(&value).len()),
    );
    let config_json = config(&value);
    assert_eq!(config_json.len(), 64 << 10);
    measure("maximum callback fields + 64 KiB config", &raw, config_json);
}

#[test]
fn route_screen_catches_encoded_credential_echoes() {
    let secret = "Kaivo+S11/merchant=key&0123456789";
    let screened = route_screen(secret);
    let query = |value: &str| CallbackPayload {
        method: "GET".into(),
        raw_query: format!("trade_no=1&param={value}").into_bytes(),
        ..Default::default()
    };
    let body = |body| CallbackPayload {
        method: "POST".into(),
        body,
        ..Default::default()
    };
    let pct: String = secret
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();
    assert!(screened(&query(secret)));
    let mut missed = Vec::new();
    for (name, raw) in [
        ("percent", query(&pct)),
        ("literal plus", query(&pct.replace("%2B", "+"))),
        ("named reference", query(&secret.replace('&', "&amp;"))),
        ("uppercase X", query(&secret.replace('&', "&#X0026;"))),
        (
            "UTF-16",
            body(secret.encode_utf16().flat_map(u16::to_le_bytes).collect()),
        ),
        (
            "percent then JSON",
            body(format!("%22{}%22", pct.replace("%2F", r"\u002f")).into_bytes()),
        ),
    ] {
        if !screened(&raw) {
            missed.push(name);
        }
    }
    let with_space = secret.replace('/', " ");
    if !route_screen(&with_space)(&body(
        format!("param={}", pct.replace("%2F", "+")).into_bytes(),
    )) {
        missed.push("form");
    }
    assert!(missed.is_empty(), "missed views: {missed:?}");
}

#[test]
fn route_screen_known_residual_md5hex_placement_transform_pending_part_b() {
    use md5::Digest;
    let secret = "Kaivo+S11/merchant=key&0123456789";
    let md5hex = hex(&md5::Md5::digest(secret.as_bytes()));
    assert!(!route_screen(secret)(&CallbackPayload {
        method: "GET".into(),
        raw_query: format!("trade_no=1&param={md5hex}").into_bytes(),
        ..Default::default()
    }));
}

#[test]
fn malformed_refund_amounts_keep_v3_wire_errors_and_reach_the_v4_host_check() {
    for (amount, total) in [
        (money("0"), money("73")),
        (money("24"), money("0")),
        (
            Money {
                currency: "EUR".into(),
                ..money("24")
            },
            money("73"),
        ),
    ] {
        let r = RefundInput {
            order_id: "id".into(),
            refund_id: "rid".into(),
            money: Some(amount),
            total: Some(total),
            order_facts: Some(facts()),
            ..Default::default()
        };
        assert!(
            Input::Refund(r.clone())
                .material(Role::Trade, "payment", vector_context())
                .is_err()
        );
        let m = Input::Refund(r)
            .material_v4(Role::Trade, "payment", vector_context())
            .unwrap();
        assert!(matches!(m.input.to_v4(), Ok(host::Input::CreateRefund(_))));
    }
}

#[test]
fn successful_v3_outputs_keep_their_untagged_evidence_bytes() {
    use serde_json::json;
    let money = json!({"amount":"7","currency":"USD"});
    for (result, digest) in [
        (
            json!({"payment":{"order_id":"id","upstream_id":"up","money":money,"status":"pending","url":"pay"}}),
            "835de68abb195a6e1b28d46163c3364a21303ede121351643a13bb5d34a687f6",
        ),
        (
            json!({"refund":{"order_id":"id","refund_id":"rid","upstream_refund_id":"up","money":money,"status":"succeeded"}}),
            "ad6a37eae8579b3c85b6a232c44b07a5249410a1a406d5bc6fd85f94ca18b90d",
        ),
        (
            json!({"route":{"order_id":"id"}}),
            "7cce59655fdedc30655110e277fcbff527851a4aabec9f1bef7a06bcd3e0cd8d",
        ),
        (
            json!({"callback":{"event_id":"ev","order_id":"id","upstream_id":"up","money":money,"status":"paid","ack":{"status":200,"headers":{},"body":"b2s="}}}),
            "767aa9cb3d67872967094c39f91bf95530392a4da3df5d90f68cb45356a5659c",
        ),
    ] {
        let x = serde_json::from_value(
            json!({"category":"completed","requests":0,"responses":0,"steps":1,"result":result}),
        )
        .unwrap();
        let out = Outcome::from_host(x).unwrap();
        assert_eq!(hex(&hash(&out.canonical.unwrap())), digest);
    }
}

#[test]
fn form_fields_and_output_facts_keep_their_values_and_order() {
    let attrs = || {
        vec![
            host::Attribute {
                name: "z".into(),
                value: "first".into(),
            },
            host::Attribute {
                name: "a".into(),
                value: "last".into(),
            },
        ]
    };
    let expected = vec![attr("z", "first"), attr("a", "last")];
    let mut p = payment("form_post");
    p.facts = attrs();
    p.instruction.as_mut().unwrap().fields = attrs();
    let out = Outcome::from_v4(execution(host::Outcome::Completed(
        host::Completed::Payment(host::PaymentResult {
            payment: Box::new(p),
            code: Some("ready".into()),
            state: None,
        }),
    )))
    .unwrap();
    assert_eq!(out.result.upstream_code.as_deref(), Some("ready"));
    let p = PaymentOutput::decode(out.output.unwrap().as_slice()).unwrap();
    assert!(p.url.is_none() && p.qrcode.is_none());
    assert_eq!(p.instruction.unwrap().fields, expected);
    assert_eq!(p.facts, expected);
    let mut tag = Encoder::default();
    tag.u32(13);
    tag.attributes(&expected);
    assert!(out.canonical.unwrap().ends_with(&tag.0));
    let amount = || host::Money {
        amount: "7".into(),
        currency: "USD".into(),
    };
    let out = Outcome::from_v4(execution(host::Outcome::Completed(
        host::Completed::Refund {
            refund: Box::new(host::Refund {
                order_id: "id".into(),
                refund_id: "rid".into(),
                upstream_refund_id: None,
                money: amount(),
                total: amount(),
                status: "pending".into(),
                binding: "none".into(),
                succeeded_at: None,
                facts: attrs(),
            }),
            extra: host::Extra {
                code: Some("submitted".into()),
                state: None,
            },
        },
    )))
    .unwrap();
    assert_eq!(out.result.upstream_code.as_deref(), Some("submitted"));
    assert_eq!(
        RefundOutput::decode(out.output.unwrap().as_slice())
            .unwrap()
            .facts,
        expected
    );
    let mut tag = Encoder::default();
    tag.u32(9);
    tag.attributes(&expected);
    assert!(out.canonical.unwrap().ends_with(&tag.0));
}

#[test]
fn v4_packages_of_the_other_role_are_rejected_at_admission() {
    use crate::{
        Mode, Role,
        admin::package::Packages,
        tests::v4::{CAPS, package},
    };
    let manifest = package().manifest_json;
    let mode = Mode::Development {
        allow_loopback_http: false,
        allow_private_http: false,
        allow_uncommitted: false,
    };
    let enabled = plugin_package::Enabled::explicit(
        plugin_package::Registry::host(),
        &CAPS.iter().map(|c| c.to_string()).collect::<Vec<_>>(),
        mode.into(),
    )
    .unwrap();
    assert!(Packages::admit(4, &manifest, Role::Trade, mode, &enabled).is_ok());
    // A payment package never reaches the loader of a verification instance.
    let e = Packages::admit(4, &manifest, Role::Verification, mode, &enabled)
        .err()
        .unwrap();
    assert_eq!(
        (e.code(), e.message()),
        (tonic::Code::FailedPrecondition, "plugin_role")
    );
}

#[test]
fn production_packages_refuse_development_hosts() {
    use crate::{Mode, Role, admin::package::Packages, config::RuntimeSettings};
    let settings = || RuntimeSettings {
        development_hosts: ["localhost:9876".to_string()].into(),
        ..Default::default()
    };
    let e = Packages::new(Role::Trade, Mode::Production, settings())
        .err()
        .unwrap();
    assert_eq!(e.to_string(), "development_hosts requires development mode");
    let development = Mode::Development {
        allow_loopback_http: true,
        allow_private_http: false,
        allow_uncommitted: false,
    };
    assert!(Packages::new(Role::Trade, development, settings()).is_ok());
}

#[test]
fn reviewed_state_adds_only_its_digest_to_payment_and_refund_evidence() {
    let plain = b"opaque synthetic session";
    let project = |is_refund, state: Option<Vec<u8>>| {
        let done = if is_refund {
            host::Completed::Refund {
                refund: Box::new(host::Refund {
                    order_id: "id".into(),
                    refund_id: "rid".into(),
                    upstream_refund_id: None,
                    total: payment("qr").money,
                    money: payment("qr").money,
                    status: "pending".into(),
                    binding: "none".into(),
                    succeeded_at: None,
                    facts: vec![],
                }),
                extra: host::Extra { code: None, state },
            }
        } else {
            host::Completed::Payment(host::PaymentResult {
                payment: Box::new(payment("qr")),
                code: None,
                state,
            })
        };
        Outcome::from_v4(execution(host::Outcome::Completed(done))).unwrap()
    };
    for (refund, tag) in [(false, 14), (true, 10)] {
        let bare = project(refund, None);
        for bytes in [plain.as_slice(), &[]] {
            let with = project(refund, Some(bytes.to_vec()));
            let mut expected = Encoder(bare.canonical.clone().unwrap());
            expected.u32(tag);
            expected.bytes(&hash(bytes));
            assert_eq!(with.canonical.unwrap(), expected.0);
            assert_eq!(with.output, bare.output);
            assert_eq!(with.result, bare.result);
        }
    }
}

#[test]
fn state_aad_authenticates_every_key_field_and_version() {
    use crate::order_state::Key;
    let key = Key {
        role: Role::Trade,
        channel: "ch".into(),
        order: "ord".into(),
        code: "plug".into(),
        schema: 2,
    };
    let aad = key.aad(19);
    let mut expected = Encoder::default();
    for field in [
        "aipay.upstream.order-state.v1",
        "trade",
        "ch",
        "ord",
        "plug",
        "2",
        "19",
    ] {
        expected.string(field);
    }
    assert_eq!(aad, expected.0);
    let vault = crypto::Vault(std::sync::Arc::new(crypto::LocalKms::ephemeral()));
    let sealed = vault.seal(b"opaque", &aad).unwrap();
    for (other, version) in [
        (
            Key {
                role: Role::Verification,
                ..key.clone()
            },
            19,
        ),
        (
            Key {
                channel: "c".into(),
                order: "hord".into(),
                ..key.clone()
            },
            19,
        ),
        (
            Key {
                order: "ord2".into(),
                ..key.clone()
            },
            19,
        ),
        (
            Key {
                code: "plug2".into(),
                ..key.clone()
            },
            19,
        ),
        (
            Key {
                schema: 1,
                ..key.clone()
            },
            19,
        ),
        (key, 20),
    ] {
        assert!(vault.open(&sealed, &other.aad(version)).is_err());
    }
}

#[test]
fn verification_and_unbound_routes_have_no_order_state_access() {
    use crate::order_state::Access;
    let decl = plugin_package::State {
        schema: 2,
        write: vec!["close_payment".into(), "create_refund".into()],
    };
    let order = Input::Query(PaymentInput {
        order_id: "id".into(),
        money: Some(money("7")),
        order_facts: Some(facts()),
    })
    .to_v4()
    .unwrap();
    assert!(Access::for_input(Role::Verification, "ch", "code", Some(&decl), &order).is_none());
    assert!(Access::for_input(Role::Trade, "ch", "code", None, &order).is_none());
    let route = Input::Route(CallbackPayload::default()).to_v4().unwrap();
    assert!(Access::for_input(Role::Trade, "ch", "code", Some(&decl), &route).is_none());
    let query = Access::for_input(Role::Trade, "ch", "code", Some(&decl), &order).unwrap();
    assert!(!query.write);
}

#[test]
fn draft_migration_requires_both_development_and_opt_in() {
    let dev = Mode::Development {
        allow_loopback_http: false,
        allow_private_http: false,
        allow_uncommitted: false,
    };
    for mode in [dev, Mode::Production] {
        assert!(!schema::draft_enabled(mode, false).unwrap());
    }
    assert!(schema::draft_enabled(dev, true).unwrap());
    assert!(
        schema::draft_enabled(Mode::Production, true)
            .unwrap_err()
            .message()
            .contains("development")
    );
}

#[test]
fn a_later_create_on_the_same_order_can_read_its_committed_state() {
    use crate::order_state::Access;
    let decl = plugin_package::State {
        schema: 1,
        write: vec!["create_payment".into()],
    };
    let input = Input::Create(CreatePaymentInput {
        order_id: "existing".into(),
        money: Some(money("7")),
        method: "card".into(),
        order_facts: Some(facts()),
        ..Default::default()
    })
    .to_v4()
    .unwrap();
    let access = Access::for_input(Role::Trade, "account", "probe", Some(&decl), &input).unwrap();
    let query = Input::Query(PaymentInput {
        order_id: "existing".into(),
        money: Some(money("7")),
        order_facts: Some(facts()),
    })
    .to_v4()
    .unwrap();
    let reader = Access::for_input(Role::Trade, "account", "probe", Some(&decl), &query).unwrap();
    assert!(access.write && !reader.write);
    assert_eq!(access.key.order, "existing");
    assert_eq!(access.key.aad(1), reader.key.aad(1));
}

#[test]
fn wire_evidence_keeps_clean_parts_and_hashes_parts_containing_order_state() {
    use crate::order_state::EvidencePart;
    let bytes = b"opaque_session_12345";
    let screen = host::OrderStateScan::new(Some(bytes));
    let clear = host::OrderStateScan::new(None);
    let mut req = HttpRequest {
        method: "POST".into(),
        url: "https://api.example.com/pay".into(),
        headers: vec![],
        body: bytes.to_vec(),
    };
    let captured = CapturedResponse {
        status: 200,
        body: bytes.to_vec(),
        headers: vec![],
        complete: true,
    };
    let mut cb = Encoder::default();
    cb.callback(&CallbackPayload {
        method: "POST".into(),
        body: bytes.to_vec(),
        ..Default::default()
    });
    for (part, raw) in [
        (EvidencePart::Attempt(1), Encoder::attempt(1, &req).0),
        (
            EvidencePart::Reception(""),
            Encoder::reception(Some(&captured), ""),
        ),
        (EvidencePart::Callback, cb.0),
    ] {
        assert_eq!(part.screen(&raw, &clear).unwrap().as_ref(), raw);
        let protected = part.screen(&raw, &screen).unwrap();
        assert!(!protected.windows(bytes.len()).any(|w| w == bytes));
        assert!(protected.windows(32).any(|w| w == hash(&raw)));
    }
    req.body.clear();
    let raw = Encoder::attempt(1, &req).0;
    assert_eq!(
        EvidencePart::Attempt(1)
            .screen(&raw, &screen)
            .unwrap()
            .as_ref(),
        raw
    );
}

#[test]
fn shifted_short_state_commits_reader_and_writer_wire_evidence() {
    use crate::order_state::{EvidencePart, WireEvidence};
    use base64::prelude::*;
    let state = b"tok12345";
    let part = EvidencePart::Attempt(1);
    let raw = Encoder::attempt(
        1,
        &HttpRequest {
            method: "POST".into(),
            url: "https://u.example/x".into(),
            headers: vec![],
            body: BASE64_STANDARD
                .encode([b":".as_slice(), state, b"!"].concat())
                .into_bytes(),
        },
    )
    .0;
    let mut expected = Encoder::default();
    expected.u32(1);
    expected.string("");
    expected.string("");
    expected.u32(0);
    expected.bytes(&hash(&raw));

    let reader = WireEvidence::new(Some(state), false);
    let captured = reader.capture(1, &part, raw.clone()).unwrap();
    let writer = WireEvidence::new(None, true);
    let stored = writer.capture(1, &part, raw).unwrap();
    let mut published = Encoder::default();
    writer
        .publish(
            &mut published,
            1,
            &part,
            &stored,
            &host::OrderStateScan::new(Some(state)),
            true,
        )
        .unwrap();
    assert_eq!(
        (captured == expected.0, published.0 == expected.0),
        (true, true),
        "reader capture and writer publication"
    );
}

#[test]
fn interrupted_writers_persist_only_wire_commitments_until_terminal_review() {
    use crate::order_state::{EvidencePart, WireEvidence};
    let bytes = b"candidate upstream session";
    let part = EvidencePart::Reception("");
    let receipt = Encoder::reception(
        Some(&CapturedResponse {
            status: 200,
            headers: vec![],
            body: bytes.to_vec(),
            complete: true,
        }),
        "",
    );
    let writer = WireEvidence::new(None, true);
    let durable = writer.capture(1, &part, receipt.clone()).unwrap();
    assert!(!durable.windows(bytes.len()).any(|w| w == bytes));
    let recover = WireEvidence::default();
    for (wire, successful, state, expected) in [
        (&recover, false, None, &durable),
        (&writer, false, None, &durable),
        (&writer, true, Some(bytes.as_slice()), &durable),
        (&writer, true, None, &receipt),
    ] {
        let mut e = Encoder::default();
        wire.publish(
            &mut e,
            1,
            &part,
            &durable,
            &host::OrderStateScan::new(state),
            successful,
        )
        .unwrap();
        assert_eq!(e.0, *expected);
    }
    assert!(
        writer
            .publish(
                &mut Encoder::default(),
                1,
                &part,
                b"wrong commitment",
                &Default::default(),
                true
            )
            .is_err()
    );
}

#[test]
fn wire_commitments_preserve_attempt_number_and_receipt_metadata() {
    use crate::order_state::EvidencePart;
    let bytes = b"opaque_session_12345";
    let screen = host::OrderStateScan::new(Some(bytes));
    for (complete, code) in [(true, ""), (false, "transport_error")] {
        let captured = CapturedResponse {
            status: 200,
            body: bytes.to_vec(),
            headers: vec![("X-Id".into(), vec![b"v".to_vec()])],
            complete,
        };
        let raw = Encoder::reception(Some(&captured), code);
        let got = EvidencePart::Reception(code).screen(&raw, &screen).unwrap();
        let mut want = Encoder::default();
        want.0.push(1);
        want.u32(200);
        want.u32(0);
        want.bytes(&hash(&raw));
        want.u32(if complete { 1 } else { 2 });
        want.string(code);
        assert_eq!(got.as_ref(), want.0.as_slice(), "{code}");
    }
    let raw = Encoder::attempt(
        3,
        &HttpRequest {
            method: "POST".into(),
            url: "https://u.example/x".into(),
            headers: vec![],
            body: bytes.to_vec(),
        },
    )
    .0;
    let got = EvidencePart::Attempt(3).screen(&raw, &screen).unwrap();
    let mut want = Encoder::default();
    want.u32(3);
    want.string("");
    want.string("");
    want.u32(0);
    want.bytes(&hash(&raw));
    assert_eq!(got.as_ref(), want.0.as_slice());
}

#[test]
fn verify_commits_only_matching_callback_fragments_before_execution() {
    let raw = CallbackPayload {
        method: "POST".into(),
        body: b"synthetic_callback_token".to_vec(),
        ..Default::default()
    };
    let mut fragment = Encoder::default();
    fragment.callback(&raw);
    let scan = host::OrderStateScan::new(Some(&raw.body));
    let mut expected = Encoder::default();
    expected.string("");
    expected.bytes(&[]);
    expected.u32(0);
    expected.bytes(&hash(&fragment.0));
    expected.0.push(0);
    assert_eq!(
        crate::journal::callback_commitment(&raw, Some(&scan)).unwrap(),
        Some(expected.0.clone())
    );
    assert_eq!(
        crate::journal::callback_commitment(&raw, None).unwrap(),
        Some(expected.0)
    );
    assert!(
        crate::journal::callback_commitment(&raw, Some(&Default::default()))
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn unreadable_state_is_a_not_sent_outcome_before_guest_execution() {
    use crate::order_state::Key;
    let key = Key {
        role: Role::Trade,
        channel: "channel".into(),
        order: "id".into(),
        code: "p".into(),
        schema: 1,
    };
    let vault = crate::crypto::Vault(std::sync::Arc::new(crate::crypto::LocalKms::ephemeral()));
    let expected = b"opaque";
    for (sealed, digest) in [
        (vault.seal(expected, &key.aad(2)).unwrap(), hash(expected)),
        (vault.seal(expected, &key.aad(1)).unwrap(), hash(b"other")),
        {
            let bytes = vec![0u8; 4097];
            (vault.seal(&bytes, &key.aad(1)).unwrap(), hash(&bytes))
        },
    ] {
        let result = key.open(&vault, 1, &sealed, &digest);
        let code = crate::order_state::state_read(result).unwrap_err();
        let out = Outcome::failure(code);
        assert_eq!(out.result.category(), ExecutionCategory::NotSent);
        assert_eq!(out.result.error_code, "state_unavailable");
    }
    let pool = crate::pool(tokio_postgres::Config::new()).unwrap();
    pool.close();
    use crate::db::Db;
    let result = crate::service::retry_storage(|| async { pool.get().await.db() }).await;
    assert_eq!(
        crate::order_state::state_read(result).err(),
        Some("state_unavailable")
    );
}

#[test]
fn host_emitted_execution_codes_are_registered() {
    for code in [
        "state_unavailable",
        "route_unsupported",
        "input_unsupported",
    ] {
        assert!(
            plugin_package::Registry::codes("execution")
                .iter()
                .any(|c| c == code),
            "{code}"
        );
    }
}
