//! Translate the protobuf business contract to v4 operation inputs and reviewed outputs.
use super::*;
use plugin_host::abi::v4 as host;
use prost_types::Timestamp;

fn money(v: &Money) -> host::Money {
    host::Money {
        amount: v.amount.clone(),
        currency: v.currency.clone(),
    }
}
fn time(v: &Timestamp) -> host::UtcTime {
    host::UtcTime {
        seconds: v.seconds,
        nanos: v.nanos as u32,
    }
}
fn attributes(values: &[Attribute]) -> Vec<host::Attribute> {
    values
        .iter()
        .map(|a| host::Attribute {
            name: a.name.clone(),
            value: a.value.clone(),
        })
        .collect()
}
fn order(
    id: &str,
    amount: Option<&Money>,
    facts: Option<&OrderFacts>,
) -> Result<host::Order, &'static str> {
    let facts = facts.ok_or("order_facts_unavailable")?;
    Ok(host::Order {
        order_id: id.to_owned(),
        wire_id: String::new(),
        money: money(amount.ok_or("input_amount")?),
        created_at: time(facts.created_at.as_ref().ok_or("order_facts_unavailable")?),
        pay_before: facts.pay_before.as_ref().map(time),
        upstream_id: facts.upstream_id.clone(),
        references: attributes(&facts.references),
        facts: attributes(&facts.facts),
        state: None,
    })
}
fn inbound(v: &CallbackPayload) -> host::Inbound {
    host::Inbound {
        method: v.method.clone(),
        path_suffix: v.path_suffix.clone().unwrap_or_default(),
        raw_query: v.raw_query.clone(),
        headers: merged_headers(v),
        body: v.body.clone(),
        source_ip: v.source_ip.clone(),
    }
}
impl Input {
    pub(crate) fn to_v4(&self) -> Result<host::Input, &'static str> {
        Ok(match self {
            Self::Create(v) => {
                let order = order(&v.order_id, v.money.as_ref(), v.order_facts.as_ref())?;
                if order.upstream_id.is_some()
                    || !order.references.is_empty()
                    || v.bank_mode.is_some()
                    || v.instruction.is_some()
                {
                    return Err("input_unsupported");
                }
                let mut attrs = attributes(&v.attributes);
                for (name, value) in [("buyer.ip", &v.client_ip), ("buyer.device", &v.device)] {
                    if let Some(value) = value {
                        match attrs.iter().find(|a| a.name == name) {
                            Some(a) if &a.value != value => return Err("attribute_invalid"),
                            Some(_) => (),
                            None => attrs.push(host::Attribute {
                                name: name.into(),
                                value: value.clone(),
                            }),
                        }
                    }
                }
                host::Input::CreatePayment(host::CreatePaymentInput {
                    order,
                    method: v.method.clone(),
                    intent: v.intent.clone().unwrap_or_else(|| "sale".into()),
                    callback_url: (!v.callback_url.is_empty()).then(|| v.callback_url.clone()),
                    attributes: attrs,
                })
            }
            Self::Query(v) => host::Input::QueryPayment(order(
                &v.order_id,
                v.money.as_ref(),
                v.order_facts.as_ref(),
            )?),
            Self::Close(v) => host::Input::ClosePayment(order(
                &v.order_id,
                v.money.as_ref(),
                v.order_facts.as_ref(),
            )?),
            Self::Refund(v) | Self::QueryRefund(v) => {
                let order = order(
                    &v.order_id,
                    v.total.as_ref().or(v.money.as_ref()),
                    v.order_facts.as_ref(),
                )?;
                let total = order.money.clone();
                let money = money(v.money.as_ref().ok_or("input_refund")?);
                if matches!(self, Self::Refund(_)) {
                    host::Input::CreateRefund(host::CreateRefundInput {
                        order,
                        refund_id: v.refund_id.clone(),
                        wire_refund_id: String::new(),
                        total,
                        money,
                        reason: v.reason.clone(),
                        callback_url: v.callback_url.clone(),
                        attributes: attributes(&v.attributes),
                    })
                } else {
                    host::Input::QueryRefund(host::QueryRefundInput {
                        order,
                        refund_id: v.refund_id.clone(),
                        wire_refund_id: String::new(),
                        total,
                        money,
                        upstream_refund_id: v.upstream_refund_id.clone(),
                    })
                }
            }
            Self::Route(v) => host::Input::Route(inbound(v)),
            Self::Verify(v) => host::Input::Verify(host::VerifyInput {
                subject: host::Subject {
                    kind: "order".into(),
                    wire_id: v.wire_id.clone(),
                    wire_refund_id: None,
                    reference: None,
                },
                order: Some(order(
                    &v.order_id,
                    v.money.as_ref(),
                    v.order_facts.as_ref(),
                )?),
                refund: None,
                raw: inbound(v.raw.as_ref().ok_or("callback_request")?),
            }),
        })
    }
}

fn output_money(v: host::Money) -> Money {
    Money {
        amount: v.amount,
        currency: v.currency,
    }
}
fn timestamp(v: host::UtcTime) -> Timestamp {
    Timestamp {
        seconds: v.seconds,
        nanos: v.nanos as i32,
    }
}
fn output_attributes(values: Vec<host::Attribute>) -> Vec<Attribute> {
    values
        .into_iter()
        .map(|a| Attribute {
            name: a.name,
            value: a.value,
        })
        .collect()
}
fn payment_status(status: &str) -> Result<i32, Status> {
    Ok(match status {
        "pending" => PaymentStatus::Pending,
        "paid" => PaymentStatus::Paid,
        "closed" => PaymentStatus::Closed,
        "reversed" => PaymentStatus::Reversed,
        "failed" => PaymentStatus::Failed,
        "unknown" => PaymentStatus::Unknown,
        _ => return Err(Status::internal("invalid payment status")),
    } as i32)
}
fn payment(p: host::Payment) -> Result<PaymentOutput, Status> {
    let instruction = p.instruction.map(|i| Instruction {
        kind: i.kind,
        value: i.value,
        fields: output_attributes(i.fields),
    });
    let legacy = |kind| {
        instruction
            .as_ref()
            .filter(|i| i.kind == kind)
            .map(|i| i.value.clone())
    };
    Ok(PaymentOutput {
        order_id: p.order_id,
        upstream_id: p.upstream_id.unwrap_or_default(),
        money: Some(output_money(p.money)),
        status: payment_status(&p.status)?,
        url: legacy("redirect"),
        qrcode: legacy("qr"),
        paid_at: p.paid_at.map(timestamp),
        expires_at: p.expires_at.map(timestamp),
        references: output_attributes(p.references),
        movements: p
            .movements
            .into_iter()
            .map(|m| Movement {
                id: m.id,
                kind: m.kind,
                money: Some(output_money(m.money)),
                r#final: m.final_,
                occurred_at: m.occurred_at.map(timestamp),
            })
            .collect(),
        binding: p.binding,
        instruction,
        facts: output_attributes(p.facts),
    })
}
fn refund(v: host::Refund) -> Result<RefundOutput, Status> {
    let status = match v.status.as_str() {
        "pending" => RefundStatus::Pending,
        "succeeded" => RefundStatus::Succeeded,
        "failed" => RefundStatus::Failed,
        "unknown" => RefundStatus::Unknown,
        _ => return Err(Status::internal("invalid refund status")),
    };
    Ok(RefundOutput {
        order_id: v.order_id,
        refund_id: v.refund_id,
        upstream_refund_id: v.upstream_refund_id.unwrap_or_default(),
        money: Some(output_money(v.money)),
        status: status.into(),
        total: Some(output_money(v.total)),
        succeeded_at: v.succeeded_at.map(timestamp),
        binding: v.binding,
        facts: output_attributes(v.facts),
    })
}

impl Outcome {
    pub(crate) fn from_v4(x: host::Execution) -> Result<Self, Status> {
        let mut out = Self::failure("");
        out.result.requests = x.requests as u32;
        out.result.responses = x.responses as u32;
        out.result.steps = x.steps as u32;
        match x.result {
            host::Outcome::Rejected { code, diagnostic } => {
                out.result.category = ExecutionCategory::Rejected.into();
                out.result.upstream_code = Some(code);
                out.result.diagnostic_code = diagnostic;
            }
            host::Outcome::Unknown { code, diagnostic } => {
                out.result.category = ExecutionCategory::Unknown.into();
                out.result.error_code = code.into();
                out.result.diagnostic_code = diagnostic;
            }
            host::Outcome::NotSent { code, diagnostic } => {
                out.result.error_code = code.into();
                out.result.diagnostic_code = diagnostic;
            }
            host::Outcome::Completed(done) => {
                let mut e = Encoder::default();
                let bytes = match done {
                    host::Completed::Payment(r) => {
                        out.result.upstream_code = r.code;
                        let p = payment(*r.payment)?;
                        e.payment(&p);
                        out.state = r.state.map(zeroize::Zeroizing::new);
                        e.tagged(14, out.state.as_ref(), |e, bytes| {
                            e.bytes(&crate::encoding::hash(bytes))
                        });
                        Some(p.encode_to_vec())
                    }
                    host::Completed::Refund { refund: r, extra } => {
                        out.result.upstream_code = extra.code;
                        let p = refund(*r)?;
                        e.refund(&p);
                        out.state = extra.state.map(zeroize::Zeroizing::new);
                        e.tagged(10, out.state.as_ref(), |e, bytes| {
                            e.bytes(&crate::encoding::hash(bytes))
                        });
                        Some(p.encode_to_vec())
                    }
                    // RouteCallbackOutput has no ack, so an ack-only result is unsupported
                    // like several subjects: an owner treats NOT_SENT as "try the next binding".
                    host::Completed::Route { subjects, .. } => {
                        let Ok([s]) = <[_; 1]>::try_from(subjects) else {
                            out.result.error_code = "route_unsupported".into();
                            return Ok(out);
                        };
                        if s.kind != "order" {
                            out.result.error_code = "route_unsupported".into();
                            return Ok(out);
                        }
                        let p = RouteCallbackOutput {
                            order_id: s
                                .order_id
                                .ok_or_else(|| Status::internal("missing routed order"))?,
                            wire_id: s.wire_id,
                        };
                        e.routed(&p);
                        Some(p.encode_to_vec())
                    }
                    host::Completed::Verify { events, ack } => {
                        let Ok(
                            [
                                host::Event {
                                    event_id,
                                    body: host::EventBody::Payment(p),
                                    ..
                                },
                            ],
                        ) = <[_; 1]>::try_from(events)
                        else {
                            out.result.error_code = "route_unsupported".into();
                            return Ok(out);
                        };
                        let cb = CallbackOutput {
                            event_id,
                            order_id: p.order_id,
                            upstream_id: p.upstream_id.unwrap_or_default(),
                            money: Some(output_money(p.money)),
                            status: payment_status(&p.status)?,
                            ack: Some(HttpResponse {
                                status: ack.status.into(),
                                headers: ack
                                    .content_type
                                    .into_iter()
                                    .map(|t| HttpHeader {
                                        name: "Content-Type".into(),
                                        values: vec![t],
                                    })
                                    .collect(),
                                body: ack.body.into_bytes(),
                            }),
                        };
                        e.verified(&cb);
                        Some(cb.encode_to_vec())
                    }
                };
                out.result.category = ExecutionCategory::Succeeded.into();
                out.canonical = bytes.as_ref().map(|_| e.0);
                out.output = bytes;
            }
        }
        Ok(out)
    }
}
