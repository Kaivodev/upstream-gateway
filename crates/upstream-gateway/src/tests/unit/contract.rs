use super::vector_context;
use crate::{
    Role,
    api::*,
    business::{Input, Material},
};
use plugin_host::package::hex;
use tonic::Status;

fn money() -> Money {
    Money {
        amount: "25".into(),
        currency: "CNY".into(),
    }
}

fn create() -> CreatePaymentInput {
    CreatePaymentInput {
        order_id: "order_1".into(),
        money: Some(money()),
        method: "card".into(),
        callback_url: "https://example.test/cb".into(),
        ..Default::default()
    }
}

fn payment() -> PaymentInput {
    PaymentInput {
        order_id: "order_1".into(),
        money: Some(money()),
        ..Default::default()
    }
}

fn refund() -> RefundInput {
    RefundInput {
        order_id: "order_1".into(),
        refund_id: "refund_1".into(),
        money: Some(money()),
        ..Default::default()
    }
}

fn callback() -> CallbackPayload {
    CallbackPayload {
        method: "POST".into(),
        raw_query: b"id=1".into(),
        headers: vec![HttpHeader {
            name: "X-Callback".into(),
            values: vec!["a".into(), "b".into()],
        }],
        body: vec![0, 255],
        ..Default::default()
    }
}

fn verify() -> VerifyCallbackInput {
    VerifyCallbackInput {
        order_id: "order_1".into(),
        money: Some(money()),
        raw: Some(callback()),
        ..Default::default()
    }
}

fn material(input: Input) -> Result<Material, Status> {
    input.material(Role::Trade, "payment", vector_context())
}

#[test]
fn legacy_digests_and_host_json() {
    let inputs = [
        Input::Create(create()),
        Input::Create(CreatePaymentInput {
            client_ip: Some("::1".into()),
            device: Some("pc".into()),
            bank_mode: Some("web".into()),
            instruction: Some("url".into()),
            ..create()
        }),
        Input::Query(payment()),
        Input::Close(payment()),
        Input::Refund(refund()),
        Input::QueryRefund(refund()),
        Input::Route(callback()),
        Input::Verify(verify()),
    ];
    let expected = [
        (
            "0b61e3a7db4f09d53bff1edbccece115c38fddd7846e07e60dab7b1e01751367",
            r#"{"callback_url":"https://example.test/cb","method":"card","money":{"amount":"25","currency":"CNY"},"order_id":"order_1"}"#,
        ),
        (
            "207dcc6c38f642d701a860dd205223387b69366914cd08d716f8301f1b30bd46",
            r#"{"bank_mode":"web","callback_url":"https://example.test/cb","client_ip":"::1","device":"pc","instruction":"url","method":"card","money":{"amount":"25","currency":"CNY"},"order_id":"order_1"}"#,
        ),
        (
            "5f032534d7dfebe7776a3b6b7611316072cd3c2485a984858724d0735dd8bb30",
            r#"{"money":{"amount":"25","currency":"CNY"},"order_id":"order_1"}"#,
        ),
        (
            "5028518627dc6bef2bb6cb186a8a72b0a3bdd5095e35e19d02f19cdb6f9a5eaf",
            r#"{"money":{"amount":"25","currency":"CNY"},"order_id":"order_1"}"#,
        ),
        (
            "04689be215485098b1756da0a20667fd179bd98dacd691af8f07922cba048ffc",
            r#"{"money":{"amount":"25","currency":"CNY"},"order_id":"order_1","refund_id":"refund_1"}"#,
        ),
        (
            "899e18c22bfb41445a65ec424cb3be6c608143dee217ad5fbd58a8763ce51ea0",
            r#"{"money":{"amount":"25","currency":"CNY"},"order_id":"order_1","refund_id":"refund_1"}"#,
        ),
        (
            "1840e688c39ad063bb53c40a4a30390e9dc43bf1b00cc5d5dcddbe2eddf58c4f",
            r#"{"body":"AP8=","headers":{"X-Callback":["a","b"]},"method":"POST","raw_query":"aWQ9MQ=="}"#,
        ),
        (
            "592d5304bc439a5d3648f397b2cdc76573430d24db6d4bde3009a522060b87c9",
            r#"{"body":"AP8=","headers":{"X-Callback":["a","b"]},"method":"POST","money":{"amount":"25","currency":"CNY"},"order_id":"order_1","raw_query":"aWQ9MQ=="}"#,
        ),
    ];
    for (input, (digest, raw)) in inputs.into_iter().zip(expected) {
        let m = material(input).unwrap();
        assert_eq!(hex(&m.digest), digest, "{}", m.method);
        assert_eq!(m.raw, raw.as_bytes(), "{}", m.method);
    }
}

fn facts() -> OrderFacts {
    OrderFacts {
        created_at: Some(prost_types::Timestamp {
            seconds: 17,
            nanos: 3,
        }),
        ..Default::default()
    }
}

fn attr(name: &str, value: &str) -> Vec<Attribute> {
    vec![Attribute {
        name: name.into(),
        value: value.into(),
    }]
}

#[test]
fn rc_fields_bind_the_digest_and_only_supported_inputs_pass_on_v3() {
    use Expect::*;
    enum Expect {
        Pass,
        Unsupported,
        Invalid,
    }

    macro_rules! cases {
        ($variant:path, $base:expr; $($field:ident = $value:expr => $expect:ident),+ $(,)?) => {{
            let base = $base;
            let old = material($variant(base.clone())).unwrap();
            $({
                let mut v = base.clone();
                v.$field = $value;
                let case = concat!(stringify!($variant), ".", stringify!($field), " = ", stringify!($value));
                let result = material($variant(v));
                match $expect {
                    Invalid => assert_eq!(result.err().expect(case).code(), tonic::Code::InvalidArgument, "{case}"),
                    Pass | Unsupported => {
                        let m = result.expect(case);
                        assert_ne!(m.digest, old.digest, "{case}");
                        assert_eq!(m.raw, old.raw, "{case}");
                        let failure = m.unsupported_for(3);
                        if matches!($expect, Unsupported) {
                            let result = failure.expect(case).result;
                            assert_eq!(result.category(), ExecutionCategory::NotSent, "{case}");
                            assert_eq!(result.error_code, "input_unsupported", "{case}");
                            assert_eq!((result.requests, result.responses, result.steps), (0, 0, 0), "{case}");
                        } else {
                            assert!(failure.is_none(), "{case}");
                        }
                        assert!(m.unsupported_for(4).is_none(), "{case}");
                    }
                }
            })+
        }};
    }

    let text = || Some("value".to_owned());
    let empty = || Some(String::new());
    let attributes = || attr("order.subject", "value");
    let total = || {
        Some(Money {
            amount: "50".into(),
            ..money()
        })
    };
    let path = || CallbackPayload {
        path_suffix: Some("/cb".into()),
        ..callback()
    };

    cases!(Input::Create, create();
        order_facts = Some(OrderFacts::default()) => Invalid,
        intent = Some("sale".into()) => Pass,
        intent = text() => Unsupported,
        attributes = attributes() => Unsupported,
        order_facts = Some(facts()) => Pass,
        intent = empty() => Invalid,
        attributes = attr("", "value") => Invalid,
        attributes = attr("name", "") => Invalid,
        order_facts = Some(OrderFacts { upstream_id: text(), ..facts() }) => Invalid,
        order_facts = Some(OrderFacts { references: attributes(), ..facts() }) => Invalid,
    );
    cases!(Input::Query, payment();
        order_facts = Some(facts()) => Pass,
        order_facts = Some(OrderFacts { upstream_id: text(), references: attributes(), facts: attributes(), ..facts() }) => Pass,
        order_facts = Some(OrderFacts { references: attr("", "v"), ..facts() }) => Invalid,
        order_facts = Some(OrderFacts { facts: attr("n", ""), ..facts() }) => Invalid,
    );
    cases!(Input::Close, payment(); order_facts = Some(facts()) => Pass);
    cases!(Input::Refund, refund();
        order_facts = Some(facts()) => Pass,
        total = Some(money()) => Pass,
        total = total() => Unsupported,
        reason = text() => Unsupported,
        callback_url = text() => Unsupported,
        attributes = attributes() => Unsupported,
        upstream_refund_id = text() => Invalid,
        total = Some(Money { currency: "USD".into(), ..money() }) => Invalid,
        total = Some(Money { amount: "0".into(), ..money() }) => Invalid,
        total = Some(Money { amount: "-1".into(), ..money() }) => Invalid,
        reason = empty() => Invalid,
        callback_url = empty() => Invalid,
        attributes = attr("n", "") => Invalid,
    );
    cases!(Input::QueryRefund, refund();
        order_facts = Some(facts()) => Pass,
        total = Some(money()) => Pass,
        total = total() => Unsupported,
        upstream_refund_id = text() => Unsupported,
        upstream_refund_id = empty() => Invalid,
        reason = text() => Invalid,
        callback_url = text() => Invalid,
        attributes = attributes() => Invalid,
    );
    cases!(Input::Route, callback();
        path_suffix = path().path_suffix => Pass,
        path_suffix = Some(String::new()) => Pass,
    );
    cases!(Input::Verify, verify();
        order_facts = Some(facts()) => Pass,
        wire_id = text() => Unsupported,
        wire_id = empty() => Invalid,
        raw = Some(path()) => Pass,
    );
}

#[test]
fn refund_fields_with_identical_contents_have_distinct_digests() {
    let digest = |input| material(Input::Refund(input)).unwrap().digest;
    let value = Some("same".to_owned());
    assert_ne!(
        digest(RefundInput {
            reason: value.clone(),
            ..refund()
        }),
        digest(RefundInput {
            callback_url: value,
            ..refund()
        }),
    );
}

#[test]
fn tagged_fields_follow_proto_order_after_the_legacy_bytes() {
    let mut list = attr("b", "2");
    list.extend(attr("a", "1"));
    let create_facts = OrderFacts {
        pay_before: Some(prost_types::Timestamp {
            seconds: 24,
            nanos: 5,
        }),
        facts: list.clone(),
        ..facts()
    };
    let full = Some(OrderFacts {
        upstream_id: Some("up".into()),
        references: attr("ref", "R"),
        ..create_facts.clone()
    });
    let pay = PaymentInput {
        order_facts: full.clone(),
        ..payment()
    };
    let rf = RefundInput {
        total: Some(Money {
            amount: "50".into(),
            ..money()
        }),
        order_facts: full.clone(),
        ..refund()
    };
    let cb = CallbackPayload {
        path_suffix: Some("/cb".into()),
        ..callback()
    };
    for (input, expected) in [
        (
            Input::Create(CreatePaymentInput {
                intent: Some("sale".into()),
                attributes: list.clone(),
                order_facts: Some(create_facts),
                ..create()
            }),
            "65db90f041cace9b5e40a4fa071811287c9d86409857db00c3e485a7fdced270",
        ),
        (
            Input::Query(pay.clone()),
            "32f5ca948a09f21bc498d00219d04a47c761648e3d36e895faa7d6878faa622a",
        ),
        (
            Input::Close(pay),
            "ce48c39ec411a0e0acacc8d1d214385e6548267ebcbe62cf62f718187baeb8ee",
        ),
        (
            Input::Refund(RefundInput {
                reason: Some("why".into()),
                callback_url: Some("url".into()),
                attributes: list,
                ..rf.clone()
            }),
            "3a5079c24c63ac689f66102ceb4c63a33f887d02954520aaa610c38c3f08983e",
        ),
        (
            Input::QueryRefund(RefundInput {
                upstream_refund_id: Some("refnum".into()),
                ..rf
            }),
            "4f4eeee23df7b1762de6db50efa3c4b5becb887fcad82d1bda9c17f343e67beb",
        ),
        (
            Input::Route(cb.clone()),
            "422960e6788484e9286033daa09d440876b71355ac9e0b26c884b5943d9002a2",
        ),
        (
            Input::Verify(VerifyCallbackInput {
                order_facts: full,
                wire_id: Some("wire".into()),
                raw: Some(cb),
                ..verify()
            }),
            "99b05f9dbe5d86700244b85d0ff4a78b0be69037596c52630ed9e4835f55f1b3",
        ),
    ] {
        let m = material(input).unwrap();
        assert_eq!(hex(&m.digest), expected, "{}", m.method);
    }
}
