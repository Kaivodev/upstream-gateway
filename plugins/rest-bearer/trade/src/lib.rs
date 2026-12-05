use kaivo_upstream_sdk::{
    callback, close_payment, create_payment, create_refund, query_payment, query_refund, services,
    types,
};
use protocol::{Call, RefundInput, Role};

struct Plugin;
kaivo_upstream_sdk::export_create_payment!(Plugin);
kaivo_upstream_sdk::export_query_payment!(Plugin);
kaivo_upstream_sdk::export_close_payment!(Plugin);
kaivo_upstream_sdk::export_create_refund!(Plugin);
kaivo_upstream_sdk::export_query_refund!(Plugin);
kaivo_upstream_sdk::export_callback!(Plugin);

fn call() -> Result<Call, types::Failure> {
    Call::new(Role::Trade, services::config("account"), services::now())
}

macro_rules! step {
    ($operation:ident, $result:expr) => {
        match $result {
            Ok(protocol::Step::Request(r)) => $operation::Step::Request(r),
            Ok(protocol::Step::Done(r)) => $operation::Step::Done((
                r,
                types::Extra {
                    code: None,
                    state: None,
                },
            )),
            Err(f) => $operation::Step::Fail(f),
        }
    };
}

impl create_payment::Guest for Plugin {
    fn run(input: create_payment::Input, responses: Vec<types::Response>) -> create_payment::Step {
        let sale = protocol::Sale {
            order: &input.order,
            method: &input.method,
            intent: &input.intent,
            callback_url: input.callback_url.as_deref(),
            attributes: &input.attributes,
        };
        step!(
            create_payment,
            call().and_then(|c| c.create_payment(sale, &responses))
        )
    }
}

impl query_payment::Guest for Plugin {
    fn run(order: types::Order, responses: Vec<types::Response>) -> query_payment::Step {
        step!(
            query_payment,
            call().and_then(|c| c.query_payment(&order, &responses))
        )
    }
}

impl close_payment::Guest for Plugin {
    fn run(order: types::Order, responses: Vec<types::Response>) -> close_payment::Step {
        step!(
            close_payment,
            call().and_then(|c| c.close_payment(&order, &responses))
        )
    }
}

impl create_refund::Guest for Plugin {
    fn run(input: create_refund::Input, responses: Vec<types::Response>) -> create_refund::Step {
        let refund = RefundInput {
            order: &input.order,
            refund_id: &input.refund_id,
            wire_refund_id: &input.wire_refund_id,
            upstream_refund_id: None,
            total: &input.total,
            money: &input.money,
        };
        step!(
            create_refund,
            call().and_then(|c| c.create_refund(refund, input.reason.as_deref(), &responses))
        )
    }
}

impl query_refund::Guest for Plugin {
    fn run(input: query_refund::Input, responses: Vec<types::Response>) -> query_refund::Step {
        let refund = RefundInput {
            order: &input.order,
            refund_id: &input.refund_id,
            wire_refund_id: &input.wire_refund_id,
            upstream_refund_id: input.upstream_refund_id.as_deref(),
            total: &input.total,
            money: &input.money,
        };
        step!(
            query_refund,
            call().and_then(|c| c.query_refund(refund, &responses))
        )
    }
}

impl callback::Guest for Plugin {
    fn route(_: callback::Inbound) -> Result<callback::Routing, String> {
        Err("url_routing_required".into())
    }
    fn verify(input: callback::Input) -> Result<callback::Verified, String> {
        let api = call().map_err(|_| "invalid_account")?;
        let subject = protocol::callback::Subject {
            kind: &input.subject.kind,
            wire_id: input.subject.wire_id.as_deref(),
            order: input.order.as_ref(),
        };
        let raw = protocol::callback::Inbound {
            method: &input.raw.method,
            headers: &input.raw.headers,
            body: &input.raw.body,
        };
        let event = protocol::callback::verify(&api, subject, raw, protocol::callback::host_hmac)?;
        use kaivo_upstream_sdk::result::callback::{ack, verified};
        Ok(verified(
            vec![callback::Event {
                event_id: event.id,
                occurred_at: Some(event.occurred_at),
                body: callback::EventBody::Payment(event.payment),
            }],
            ack("ok"),
        ))
    }
}
