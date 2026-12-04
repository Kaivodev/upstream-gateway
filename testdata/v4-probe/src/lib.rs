//! Synthetic component for the host's ABI v4 step tests.
#[path = "bindings/imports.rs"]
mod imports;
pub use imports::kaivo::{
    crypto::crypto,
    upstream::{runtime, types},
};
use types::*;

#[cfg(all(
    feature = "crypto-probe",
    feature = "callback",
    feature = "query-payment"
))]
mod replay;

struct Probe;

macro_rules! operation {
    ($feature:literal, $file:literal, $module:ident, $interface:ident) => {
        #[cfg(feature = $feature)]
        #[path = $file]
        mod $module;
        #[cfg(feature = $feature)]
        use $module::exports::kaivo::upstream::$interface;
        #[cfg(feature = $feature)]
        $module::export!(Probe with_types_in $module);
    };
}
operation!(
    "create-payment",
    "bindings/op_create_payment.rs",
    create,
    create_payment
);
operation!(
    "query-payment",
    "bindings/op_query_payment.rs",
    query,
    query_payment
);
operation!(
    "close-payment",
    "bindings/op_close_payment.rs",
    close,
    close_payment
);
operation!(
    "create-refund",
    "bindings/op_create_refund.rs",
    refund_create,
    create_refund
);
operation!(
    "query-refund",
    "bindings/op_query_refund.rs",
    refund_query,
    query_refund
);
operation!("callback", "bindings/op_callback.rs", cb, callback);

#[inline(never)]
fn recurse(depth: u32) -> u32 {
    if depth == 0 {
        0
    } else {
        std::hint::black_box(recurse(depth - 1)) + 1
    }
}

// The number of requests before the result.
fn rounds(mode: &str) -> usize {
    match mode.rsplit([':', '-']).next().unwrap() {
        "early" => 0,
        n => n.parse().unwrap_or(1),
    }
}

fn mode() -> String {
    let mode = runtime::config("mode").unwrap_or_default();
    let (name, arg) = mode.split_once(':').unwrap_or((&mode, ""));
    let n: u32 = arg.parse().unwrap_or_default();
    match name {
        #[cfg(feature = "crypto-probe")]
        "crypto-max" => {
            use crypto::{Node, Operand};
            let graph = (0..16)
                .map(|i| {
                    let mut operands = vec![Operand::Data(vec![]); 2];
                    operands.push(if i == 0 {
                        Operand::Data(vec![0; n as usize])
                    } else {
                        Operand::Node(i - 1)
                    });
                    Node {
                        op: "sign".into(),
                        algorithm: "rsa-pkcs1-sha512".into(),
                        key: Some(Operand::Secret("sign".into())),
                        operands,
                        encoding: "raw".into(),
                    }
                })
                .collect::<Vec<_>>();
            let signature = crypto::compute(&graph);
            assert!(!signature.is_empty());
        }
        #[cfg(feature = "crypto-probe")]
        "crypto-fault" => {
            use crypto::{Node, Operand};
            let mut n = Node {
                op: "digest".into(),
                algorithm: "sha256".into(),
                key: None,
                operands: vec![],
                encoding: "raw".into(),
            };
            match arg {
                "algorithm" => n.algorithm = "ext:unavailable".into(),
                "graph" => n.operands.push(Operand::Node(1)),
                "key" => n.operands.push(Operand::Secret("unknown".into())),
                "secret" => {
                    n.op = "concat".into();
                    n.algorithm.clear();
                    n.operands.push(Operand::Secret("shared".into()));
                }
                _ => {
                    let (left, right) = arg.split_once(':').unwrap();
                    n.operands
                        .push(Operand::Data([left.as_bytes(), right.as_bytes()].concat()));
                }
            }
            crypto::compute(&[n]);
        }
        #[cfg(feature = "crypto-probe")]
        "crypto-equal" => {
            assert!(crypto::equal(&[], &[]));
        }
        #[cfg(feature = "crypto-probe")]
        "crypto-open" => {
            assert!(
                crypto::open(
                    "aes-256-gcm",
                    &[],
                    &crypto::Operand::Data(vec![0; 32]),
                    &[],
                    &[],
                    &[]
                )
                .is_err()
            );
        }
        #[cfg(feature = "crypto-probe")]
        "crypto-verify" => {
            assert!(!crypto::verify(
                "rsa-pkcs1-sha256",
                "verify",
                None,
                &[],
                &[]
            ));
        }
        "fresh" => {
            use std::sync::atomic::{AtomicBool, Ordering};
            static VISITED: AtomicBool = AtomicBool::new(false);
            assert!(!VISITED.swap(true, Ordering::Relaxed));
        }
        "burn" => {
            for i in 0..n {
                std::hint::black_box(i);
            }
        }
        "loop" => loop {
            std::hint::spin_loop()
        },
        "unreachable" => core::arch::wasm32::unreachable(),
        "recurse" => {
            std::hint::black_box(recurse(n));
        }
        "grow" => {
            let used = core::arch::wasm32::memory_size::<0>();
            std::hint::black_box(core::arch::wasm32::memory_grow::<0>(n as usize - used));
        }
        "calls" => {
            for _ in 0..n {
                runtime::now();
            }
        }
        "clock" => {
            let t = runtime::now();
            return format!("{}.{}", t.seconds, t.nanos);
        }
        "random" => {
            return format!("{:?}", runtime::random(n).first());
        }
        "undeclared" => {
            runtime::config("undeclared");
        }
        "logs" => {
            for _ in 0..n {
                runtime::log("debug", "event", &[])
            }
        }
        "log-bytes" => runtime::log("info", &"x".repeat(n as usize), &[]),
        "log-value" => runtime::log("info", "record", &[("attribute".into(), arg.into())]),
        "warn" | "error" | "bad-level" => runtime::log(name, "event", &[]),
        _ => (),
    }
    mode
}

fn request(target: String, mode: &str) -> Request {
    if mode.starts_with("transport") {
        let mut headers = Vec::new();
        if let Some(value) = runtime::config("content_type") {
            headers.push(("Content-Type".into(), vec![value]));
        }
        if let Some(name) = runtime::config("header") {
            headers.push((name, vec![runtime::config("value").unwrap_or_default()]));
        }
        return Request {
            transport: runtime::config("transport").unwrap_or_else(|| "http".into()),
            endpoint: runtime::config("endpoint").unwrap_or_else(|| "api".into()),
            method: runtime::config("method").unwrap_or_else(|| "POST".into()),
            target: if mode == "transport-request-leak" {
                format!(
                    "/{}{}",
                    runtime::config("left").unwrap(),
                    runtime::config("right").unwrap()
                )
            } else {
                runtime::config("target").unwrap_or_else(|| format!("/{target}"))
            },
            headers,
            body: if mode == "transport-sized-body" {
                vec![b'x'; runtime::config("body").unwrap().parse().unwrap()]
            } else {
                runtime::config("body").unwrap_or_default().into_bytes()
            },
        };
    }
    let body = match mode {
        "huge" => vec![0; 1 << 20],
        "host-io" => vec![0; (4 << 20) + 1],
        m if m.starts_with("body:") => vec![0; m[5..].parse().unwrap()],
        _ => vec![1, 2, 3],
    };
    Request {
        transport: "http".into(),
        endpoint: "api".into(),
        method: "POST".into(),
        target,
        headers: vec![],
        body,
    }
}
fn payment(order: Order, status: String) -> Payment {
    Payment {
        order_id: order.order_id,
        upstream_id: order.upstream_id,
        references: order.references,
        money: order.money,
        status,
        binding: "order-id".into(),
        movements: vec![],
        instruction: None,
        paid_at: None,
        expires_at: order.pay_before,
        facts: order.facts,
    }
}
fn extra(response: Response) -> Extra {
    Extra {
        code: Some(response.status.to_string()),
        state: Some(response.body),
    }
}

fn terminal_result(mode: &str, order: Order) -> Result<(Payment, Extra), Failure> {
    let mut p = payment(order, "pending".into());
    let mut e = Extra {
        code: None,
        state: None,
    };
    let mut i = Instruction {
        kind: "redirect".into(),
        value: "https://api.example.com/pay".into(),
        fields: vec![],
    };
    if mode == "transport-offline" {
        p.binding = "none".into();
    } else {
        let value = runtime::config("left").unwrap_or_default()
            + &runtime::config("right").unwrap_or_default();
        p.upstream_id = Some("up".into());
        p.expires_at = None;
        i.kind = "form_post".into();
        i.fields.push(Attribute {
            name: "key".into(),
            value: "value".into(),
        });
        match mode.split(':').nth(1).unwrap() {
            "unknown" => return Err(Failure::Unknown(value)),
            "failed" => return Err(Failure::Failed(value)),
            "rejected" => return Err(Failure::Rejected(value)),
            "state" => {
                p.status = "unknown".into();
                e.state = Some(value.into_bytes());
                return Ok((p, e));
            }
            "code" => {
                p.status = "unknown".into();
                e.code = Some(value);
                return Ok((p, e));
            }
            "closed" | "denied" => {
                p.status = mode.split(':').nth(1).unwrap().replace("denied", "failed");
                return Ok((p, e));
            }
            "url" => i.value.push_str(&value),
            "name" => i.fields[0].name = value,
            "value" => i.fields[0].value = value,
            _ => unreachable!(),
        }
    }
    p.instruction = Some(i);
    Ok((p, e))
}

macro_rules! payment_op {
    ($op:ident,$input:ty,$arg:ident,$order:expr) => {
        impl $op::Guest for Probe {
            fn run($arg: $input, mut responses: Vec<Response>) -> $op::Step {
                let mode = mode();
                let order = $order;
                #[cfg(all(
                    feature = "crypto-probe",
                    feature = "callback",
                    feature = "query-payment"
                ))]
                if mode.starts_with("replay-") {
                    if responses.len() < 2 {
                        return $op::Step::Request(replay::signed(
                            &order.wire_id,
                            &mode,
                            responses.len(),
                        ));
                    }
                    return match replay::payment_result(order, responses.pop().unwrap(), &mode) {
                        Ok(done) => $op::Step::Done(done),
                        Err(f) => $op::Step::Fail(f),
                    };
                }
                #[cfg(feature = "crypto-probe")]
                if mode == "crypto-open-graph" || mode == "crypto-open-decoded" {
                    use crypto::{Node, Operand};
                    let (op, algorithm, encoding) = if mode == "crypto-open-decoded" {
                        ("decode", "", "base64url")
                    } else {
                        ("digest", "md5", "hex")
                    };
                    let nodes = [Node {
                        op: op.into(),
                        algorithm: algorithm.into(),
                        key: None,
                        operands: vec![Operand::Secret("shared".into())],
                        encoding: encoding.into(),
                    }];
                    let plaintext = crypto::open(
                        "aes-256-gcm",
                        &nodes,
                        &Operand::Node(0),
                        &[7; 12],
                        b"bound request",
                        &responses[0].body,
                    )
                    .unwrap();
                    assert!(plaintext == b"verified plaintext");
                }
                if mode == "transport-offline"
                    || mode.starts_with("transport-result:") && responses.len() >= rounds(&mode)
                {
                    return match terminal_result(&mode, order) {
                        Ok(done) => $op::Step::Done(done),
                        Err(failure) => $op::Step::Fail(failure),
                    };
                }
                if mode == "fail" {
                    return $op::Step::Fail(Failure::Unknown(order.wire_id));
                }
                if mode == "transport-repeat"
                    || mode.starts_with("transport")
                        && rounds(&mode) > 1
                        && responses.len() < rounds(&mode)
                {
                    return $op::Step::Request(request(order.wire_id, &mode));
                }
                if mode == "transport-clock"
                    || mode == "transport-clock-after" && !responses.is_empty()
                {
                    runtime::now();
                }
                if mode == "transport-burn-after" && !responses.is_empty() {
                    loop {
                        std::hint::spin_loop();
                    }
                }
                if mode == "transport-next-bad" && !responses.is_empty() {
                    let mut r = request(order.wire_id, &mode);
                    r.target = "/..".into();
                    return $op::Step::Request(r);
                }
                if mode == "transport-public-log" {
                    runtime::log("info", "ready", &[]);
                }
                if mode == "transport-log" {
                    for key in ["left", "right"] {
                        runtime::log("info", &runtime::config(key).unwrap(), &[]);
                    }
                }
                if mode == "transport-leak" {
                    let value =
                        runtime::config("left").unwrap() + &runtime::config("right").unwrap();
                    return $op::Step::Fail(Failure::Unknown(value));
                }
                match responses.pop() {
                    None => $op::Step::Request(request(order.wire_id, &mode)),
                    Some(r) if mode.starts_with("transport") => {
                        let mut extra = Extra {
                            code: Some(r.status.to_string()),
                            state: None,
                        };
                        if mode.starts_with("transport-state-") {
                            let value = String::from_utf8(r.body.clone()).unwrap();
                            runtime::log("info", &value, &[]);
                            match mode.as_str() {
                                "transport-state-read" if order.state.as_ref() == Some(&r.body) => {
                                    extra.code = Some("state_matches".into())
                                }
                                "transport-state-write" => extra.state = Some(r.body),
                                "transport-state-echo" => {
                                    extra.state = Some(r.body);
                                    extra.code = Some(value);
                                }
                                "transport-state-read-echo" => {
                                    extra.code = Some(
                                        String::from_utf8(order.state.clone().unwrap()).unwrap(),
                                    )
                                }
                                _ => (),
                            }
                        }
                        let mut p = payment(order, "unknown".into());
                        p.upstream_id.get_or_insert_with(|| "upstream".into());
                        p.expires_at = None;
                        $op::Step::Done((p, extra))
                    }
                    Some(r) => $op::Step::Done((payment(order, mode), extra(r))),
                }
            }
        }
    };
}
#[cfg(feature = "create-payment")]
payment_op!(create_payment, create_payment::Input, i, i.order);
#[cfg(feature = "query-payment")]
payment_op!(query_payment, Order, i, i);
#[cfg(feature = "close-payment")]
payment_op!(close_payment, Order, i, i);

macro_rules! refund_op {
    ($op:ident) => {
        impl $op::Guest for Probe {
            fn run(i: $op::Input, mut responses: Vec<Response>) -> $op::Step {
                let mode = mode();
                if mode == "fail" {
                    return $op::Step::Fail(Failure::Rejected(i.refund_id));
                }
                let claim = mode.split(':').nth(1).unwrap_or_default().to_string();
                let extra = if let Some(spec) = mode.strip_prefix("transport-refund:") {
                    let (kind, _) = spec.split_once(':').unwrap();
                    if responses.len() < rounds(&mode) {
                        return $op::Step::Request(request(i.wire_refund_id, &mode));
                    }
                    let value = runtime::config("left").unwrap_or_default()
                        + &runtime::config("right").unwrap_or_default();
                    match kind {
                        "rejected" => return $op::Step::Fail(Failure::Rejected(value)),
                        "failed" => return $op::Step::Fail(Failure::Failed(value)),
                        _ => (),
                    }
                    Extra {
                        code: (!value.is_empty()).then_some(value),
                        state: None,
                    }
                } else {
                    let Some(r) = responses.pop() else {
                        return $op::Step::Request(request(i.wire_refund_id, &mode));
                    };
                    if mode == "transport" {
                        Extra {
                            code: None,
                            state: None,
                        }
                    } else {
                        extra(r)
                    }
                };
                $op::Step::Done((
                    Refund {
                        order_id: i.order.order_id,
                        refund_id: i.refund_id,
                        upstream_refund_id: (claim == "upstream").then(|| "up".into()),
                        total: i.total,
                        money: i.money,
                        status: match claim.as_str() {
                            "denied" => "failed".into(),
                            "upstream" => "succeeded".into(),
                            _ if mode.starts_with("transport") => "pending".into(),
                            _ => mode,
                        },
                        binding: match claim.as_str() {
                            "reference" | "none" => claim,
                            _ => "refund-id".into(),
                        },
                        succeeded_at: None,
                        facts: vec![],
                    },
                    extra,
                ))
            }
        }
    };
}
#[cfg(feature = "create-refund")]
refund_op!(create_refund);
#[cfg(feature = "query-refund")]
refund_op!(query_refund);

#[cfg(feature = "callback")]
impl callback::Guest for Probe {
    fn route(raw: callback::Inbound) -> Result<callback::Routing, String> {
        let mode = mode();
        if mode == "fail" {
            return Err(raw.method);
        }
        if mode == "callback-invalid" {
            return Err("invalid_message".into());
        }
        if mode == "callback-headers" {
            assert_eq!(
                raw.headers,
                [("X-Receipt".into(), vec!["first".into(), "second".into()])]
            );
        }
        if mode == "callback-batch" {
            return Ok(callback::Routing {
                subjects: vec![
                    callback::Subject {
                        kind: "order".into(),
                        wire_id: Some("order-id".into()),
                        wire_refund_id: None,
                        reference: None,
                    },
                    callback::Subject {
                        kind: "refund".into(),
                        wire_id: Some("order-id".into()),
                        wire_refund_id: Some("ref-id".into()),
                        reference: None,
                    },
                ],
                ack: None,
            });
        }
        if mode.starts_with("callback-") {
            return Ok(callback::Routing {
                subjects: vec![callback::Subject {
                    kind: "order".into(),
                    wire_id: Some("order-id".into()),
                    wire_refund_id: None,
                    reference: if mode == "callback-leak" {
                        Some(runtime::config("left").unwrap() + &runtime::config("right").unwrap())
                    } else {
                        None
                    },
                }],
                ack: None,
            });
        }
        Ok(callback::Routing {
            subjects: vec![callback::Subject {
                kind: "order".into(),
                wire_id: Some(raw.path_suffix),
                wire_refund_id: None,
                reference: None,
            }],
            ack: None,
        })
    }
    fn verify(input: callback::Input) -> Result<callback::Verified, String> {
        let mode = mode();
        if mode == "fail" {
            return Err(input.raw.method);
        }
        if mode == "callback-invalid" {
            return Err("invalid_message".into());
        }
        if mode.starts_with("callback-") {
            if mode == "callback-headers" {
                assert_eq!(
                    input.raw.headers,
                    [("X-Receipt".into(), vec!["first".into(), "second".into()])]
                );
            }
            #[cfg(feature = "crypto-probe")]
            if mode == "callback-open" {
                crypto::open(
                    "aes-256-gcm",
                    &[],
                    &crypto::Operand::Secret("shared".into()),
                    &input.raw.body[..12],
                    &[],
                    &input.raw.body[12..],
                )
                .unwrap();
            }
            #[cfg(all(
                feature = "crypto-probe",
                feature = "callback",
                feature = "query-payment"
            ))]
            if mode.starts_with("callback-replay-") {
                replay::verify(&input.raw, &mode)?;
            }
            let body = |order: Order| match &input.refund {
                Some(r) => callback::EventBody::Refund(Refund {
                    order_id: order.order_id,
                    refund_id: r.refund_id.clone(),
                    upstream_refund_id: r.upstream_refund_id.clone(),
                    total: r.total.clone(),
                    money: r.money.clone(),
                    status: "pending".into(),
                    binding: "refund-id".into(),
                    succeeded_at: None,
                    facts: vec![],
                }),
                None => {
                    let mut p = payment(order, "pending".into());
                    if mode == "callback-replay-amount" {
                        p.money.amount = "1".into();
                    }
                    p.expires_at = None;
                    p.upstream_id = Some("up".into());
                    callback::EventBody::Payment(p)
                }
            };
            let order = input.order.unwrap();
            let id = if mode == "callback-replay-slot-leak" {
                input
                    .raw
                    .headers
                    .iter()
                    .find(|(n, _)| n == "X-Signature")
                    .unwrap()
                    .1[0]
                    .clone()
            } else if mode == "callback-leak" {
                runtime::config("left").unwrap() + &runtime::config("right").unwrap()
            } else {
                "receipt".into()
            };
            let mut ids = vec![id];
            if mode == "callback-batch" {
                ids.push("second".into());
            }
            let events = ids
                .into_iter()
                .map(|event_id| callback::Event {
                    event_id,
                    occurred_at: None,
                    body: body(order.clone()),
                })
                .collect();
            return Ok(callback::Verified {
                events,
                ack: callback::Ack {
                    name: "ok".into(),
                    fields: vec![],
                },
            });
        }
        Ok(callback::Verified {
            events: vec![callback::Event {
                event_id: input.raw.path_suffix,
                occurred_at: None,
                body: callback::EventBody::Other(callback::OtherEvent {
                    kind: input.subject.kind,
                    order_id: input.subject.wire_id,
                    fields: vec![],
                }),
            }],
            ack: callback::Ack {
                name: "ok".into(),
                fields: vec![],
            },
        })
    }
}
