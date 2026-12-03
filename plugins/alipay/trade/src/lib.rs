use kaivo_upstream_sdk::{
    callback, close_payment, create_payment, create_refund, query_payment, query_refund, services,
    types::*,
};
use protocol::{Config, Gateway, HostCrypto, Next, RefundInput, Role};

struct Plugin;
kaivo_upstream_sdk::export_create_payment!(Plugin);
kaivo_upstream_sdk::export_query_payment!(Plugin);
kaivo_upstream_sdk::export_close_payment!(Plugin);
kaivo_upstream_sdk::export_create_refund!(Plugin);
kaivo_upstream_sdk::export_query_refund!(Plugin);
kaivo_upstream_sdk::export_callback!(Plugin);

fn config() -> Result<Config, Failure> {
    Config::from_lookup(Role::Trade, services::config)
}
fn gateway(config: &Config) -> Gateway<'_> {
    let now = services::now();
    Gateway {
        config,
        crypto: &HostCrypto,
        now: (now.seconds, now.nanos),
    }
}

macro_rules! run {
    ($op:ident, |$api:ident| $call:expr) => {{
        use $op::Step;
        match config().and_then(|config| {
            let $api = gateway(&config);
            $call
        }) {
            Ok(Next::Request(request)) => Step::Request(request),
            Ok(Next::Done(value, extra)) => Step::Done((value, extra)),
            Err(failure) => Step::Fail(failure),
        }
    }};
}

impl create_payment::Guest for Plugin {
    fn run(input: create_payment::Input, responses: Vec<Response>) -> create_payment::Step {
        run!(create_payment, |api| api.create_payment(
            protocol::CreatePayment {
                order: &input.order,
                method: &input.method,
                intent: &input.intent,
                callback_url: input.callback_url.as_deref(),
                attributes: &input.attributes
            },
            &responses
        ))
    }
}

impl query_payment::Guest for Plugin {
    fn run(order: Order, responses: Vec<Response>) -> query_payment::Step {
        run!(query_payment, |api| api.query_payment(&order, &responses))
    }
}

impl close_payment::Guest for Plugin {
    fn run(order: Order, responses: Vec<Response>) -> close_payment::Step {
        run!(close_payment, |api| api.close_payment(&order, &responses))
    }
}

impl create_refund::Guest for Plugin {
    fn run(input: create_refund::Input, responses: Vec<Response>) -> create_refund::Step {
        run!(create_refund, |api| api.create_refund(
            RefundInput {
                order: &input.order,
                refund_id: &input.refund_id,
                wire_refund_id: &input.wire_refund_id,
                money: &input.money,
                total: &input.total
            },
            input.reason.as_deref(),
            &responses
        ))
    }
}

impl query_refund::Guest for Plugin {
    fn run(input: query_refund::Input, responses: Vec<Response>) -> query_refund::Step {
        run!(query_refund, |api| api.query_refund(
            RefundInput {
                order: &input.order,
                refund_id: &input.refund_id,
                wire_refund_id: &input.wire_refund_id,
                money: &input.money,
                total: &input.total
            },
            &responses
        ))
    }
}

fn inbound(raw: &callback::Inbound) -> protocol::callback::Inbound<'_> {
    protocol::callback::Inbound {
        method: &raw.method,
        raw_query: &raw.raw_query,
        headers: &raw.headers,
        body: &raw.body,
    }
}
impl callback::Guest for Plugin {
    fn route(raw: callback::Inbound) -> Result<callback::Routing, String> {
        let subject = protocol::callback::route(&inbound(&raw))?;
        Ok(kaivo_upstream_sdk::result::callback::route(
            vec![callback::Subject {
                kind: "order".into(),
                wire_id: Some(subject.wire_id),
                wire_refund_id: None,
                reference: subject.reference,
            }],
            None,
        ))
    }
    fn verify(input: callback::Input) -> Result<callback::Verified, String> {
        let config = config().map_err(|_| "config_invalid")?;
        let subject = protocol::callback::Input {
            raw: inbound(&input.raw),
            kind: &input.subject.kind,
            wire_id: input.subject.wire_id.as_deref(),
            order: input.order.as_ref(),
        };
        let protocol::callback::Event::Payment {
            event_id,
            occurred_at,
            payment,
        } = protocol::callback::verify(&gateway(&config), &subject)?;
        let event = callback::Event {
            event_id,
            occurred_at,
            body: callback::EventBody::Payment(payment),
        };
        use kaivo_upstream_sdk::result::callback::{ack, verified};
        Ok(verified(vec![event], ack(protocol::callback::ACK)))
    }
}
