use kaivo_upstream_sdk::{
    callback, close_payment, create_payment, create_refund, query_payment, query_refund, result,
    services, types,
};
use protocol::{PaymentOp, RefundInput, RefundOp, Step};

const KEY: &str = "platform_private";
struct Plugin;
kaivo_upstream_sdk::export_create_payment!(Plugin);
kaivo_upstream_sdk::export_query_payment!(Plugin);
kaivo_upstream_sdk::export_close_payment!(Plugin);
kaivo_upstream_sdk::export_create_refund!(Plugin);
kaivo_upstream_sdk::export_query_refund!(Plugin);
kaivo_upstream_sdk::export_callback!(Plugin);

impl create_payment::Guest for Plugin {
    fn run(input: create_payment::Input, responses: Vec<types::Response>) -> create_payment::Step {
        match protocol::payment(
            PaymentOp::Create {
                method: &input.method,
                callback_url: input.callback_url.as_deref(),
            },
            &input.order,
            &responses,
            services::config("account_id").as_deref(),
            KEY,
            protocol::sign,
        ) {
            Ok(Step::Request(r)) => create_payment::Step::Request(r),
            Ok(Step::Done(value)) => {
                create_payment::Step::Done((value, result::extra(None, None).unwrap()))
            }
            Err(failure) => create_payment::Step::Fail(failure),
        }
    }
}

impl query_payment::Guest for Plugin {
    fn run(order: types::Order, responses: Vec<types::Response>) -> query_payment::Step {
        match protocol::payment(
            PaymentOp::Query,
            &order,
            &responses,
            services::config("account_id").as_deref(),
            KEY,
            protocol::sign,
        ) {
            Ok(Step::Request(r)) => query_payment::Step::Request(r),
            Ok(Step::Done(value)) => {
                query_payment::Step::Done((value, result::extra(None, None).unwrap()))
            }
            Err(failure) => query_payment::Step::Fail(failure),
        }
    }
}

impl close_payment::Guest for Plugin {
    fn run(order: types::Order, responses: Vec<types::Response>) -> close_payment::Step {
        match protocol::payment(
            PaymentOp::Close,
            &order,
            &responses,
            services::config("account_id").as_deref(),
            KEY,
            protocol::sign,
        ) {
            Ok(Step::Request(r)) => close_payment::Step::Request(r),
            Ok(Step::Done(value)) => {
                close_payment::Step::Done((value, result::extra(None, None).unwrap()))
            }
            Err(failure) => close_payment::Step::Fail(failure),
        }
    }
}

impl create_refund::Guest for Plugin {
    fn run(input: create_refund::Input, responses: Vec<types::Response>) -> create_refund::Step {
        let facts = RefundInput {
            order: &input.order,
            refund_id: &input.refund_id,
            wire_refund_id: &input.wire_refund_id,
            total: &input.total,
            money: &input.money,
        };
        match protocol::refund(
            RefundOp::Create,
            facts,
            &responses,
            services::config("account_id").as_deref(),
            KEY,
            protocol::sign,
        ) {
            Ok(Step::Request(r)) => create_refund::Step::Request(r),
            Ok(Step::Done(value)) => {
                create_refund::Step::Done((value, result::extra(None, None).unwrap()))
            }
            Err(failure) => create_refund::Step::Fail(failure),
        }
    }
}

impl query_refund::Guest for Plugin {
    fn run(input: query_refund::Input, responses: Vec<types::Response>) -> query_refund::Step {
        let facts = RefundInput {
            order: &input.order,
            refund_id: &input.refund_id,
            wire_refund_id: &input.wire_refund_id,
            total: &input.total,
            money: &input.money,
        };
        match protocol::refund(
            RefundOp::Query,
            facts,
            &responses,
            services::config("account_id").as_deref(),
            KEY,
            protocol::sign,
        ) {
            Ok(Step::Request(r)) => query_refund::Step::Request(r),
            Ok(Step::Done(value)) => {
                query_refund::Step::Done((value, result::extra(None, None).unwrap()))
            }
            Err(failure) => query_refund::Step::Fail(failure),
        }
    }
}

fn inbound(raw: &callback::Inbound) -> protocol::Inbound<'_> {
    protocol::Inbound {
        method: &raw.method,
        raw_query: &raw.raw_query,
        body: &raw.body,
        headers: &raw.headers,
    }
}

impl callback::Guest for Plugin {
    fn route(raw: callback::Inbound) -> Result<callback::Routing, String> {
        let wire_id = protocol::route_callback(inbound(&raw))?;
        let subject = callback::Subject {
            kind: "order".into(),
            wire_id: Some(wire_id),
            wire_refund_id: None,
            reference: None,
        };
        Ok(result::callback::route(vec![subject], None))
    }
    fn verify(input: callback::Input) -> Result<callback::Verified, String> {
        let (event_id, payment) = protocol::verify_callback(
            inbound(&input.raw),
            input.order.as_ref(),
            input.subject.wire_id.as_deref(),
            services::config("account_id").as_deref(),
            "upstream_public",
            protocol::verify_signature,
        )?;
        let event = callback::Event {
            event_id,
            occurred_at: None,
            body: callback::EventBody::Payment(payment),
        };
        Ok(result::callback::verified(
            vec![event],
            result::callback::ack("ok"),
        ))
    }
}
