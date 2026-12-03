use kaivo_upstream_sdk::{
    callback, close_payment, create_payment, create_refund, query_payment, query_refund, services,
    types,
};
use protocol::{Api, Config, HostCrypto, RefundInput, sdk_step};

struct Plugin;
kaivo_upstream_sdk::export_create_payment!(Plugin);
kaivo_upstream_sdk::export_query_payment!(Plugin);
kaivo_upstream_sdk::export_close_payment!(Plugin);
kaivo_upstream_sdk::export_create_refund!(Plugin);
kaivo_upstream_sdk::export_query_refund!(Plugin);
kaivo_upstream_sdk::export_callback!(Plugin);

fn api() -> Result<Api<HostCrypto>, types::Failure> {
    let config = Config::from_lookup(services::config)?;
    let now = services::now();
    Ok(Api {
        config,
        now: (now.seconds, now.nanos),
        crypto: HostCrypto,
    })
}

impl query_payment::Guest for Plugin {
    fn run(order: types::Order, responses: Vec<types::Response>) -> query_payment::Step {
        sdk_step!(
            query_payment,
            api().and_then(|api| api.query_payment(&order, &responses))
        )
    }
}

impl query_refund::Guest for Plugin {
    fn run(i: query_refund::Input, responses: Vec<types::Response>) -> query_refund::Step {
        let input = RefundInput {
            order: &i.order,
            refund_id: &i.refund_id,
            wire_refund_id: &i.wire_refund_id,
            upstream_refund_id: i.upstream_refund_id.as_deref(),
            total: &i.total,
            money: &i.money,
        };
        sdk_step!(
            query_refund,
            api().and_then(|api| api.query_refund(input, &responses))
        )
    }
}

impl create_payment::Guest for Plugin {
    fn run(i: create_payment::Input, responses: Vec<types::Response>) -> create_payment::Step {
        let input = protocol::Create {
            order: &i.order,
            method: &i.method,
            callback_url: i.callback_url.as_deref(),
            attributes: &i.attributes,
        };
        sdk_step!(
            create_payment,
            api().and_then(|api| api.create_payment(input, &responses))
        )
    }
}

impl close_payment::Guest for Plugin {
    fn run(order: types::Order, responses: Vec<types::Response>) -> close_payment::Step {
        sdk_step!(
            close_payment,
            api().and_then(|api| api.close_payment(&order, &responses))
        )
    }
}

impl create_refund::Guest for Plugin {
    fn run(i: create_refund::Input, responses: Vec<types::Response>) -> create_refund::Step {
        let input = RefundInput {
            order: &i.order,
            refund_id: &i.refund_id,
            wire_refund_id: &i.wire_refund_id,
            upstream_refund_id: None,
            total: &i.total,
            money: &i.money,
        };
        sdk_step!(
            create_refund,
            api().and_then(|api| api.create_refund(input, &responses))
        )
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
        let subject = protocol::callback::route(inbound(&raw))?;
        Ok(callback::Routing {
            subjects: vec![callback::Subject {
                kind: "order".into(),
                wire_id: Some(subject.wire_id),
                wire_refund_id: None,
                reference: Some(subject.reference),
            }],
            ack: None,
        })
    }

    fn verify(i: callback::Input) -> Result<callback::Verified, String> {
        let config = Config::from_lookup(services::config).map_err(|_| "config_invalid")?;
        let subject = protocol::callback::Subject {
            kind: &i.subject.kind,
            wire_id: i.subject.wire_id.as_deref(),
            reference: i.subject.reference.as_deref(),
            order: i.order.as_ref(),
        };
        let verified = protocol::callback::verify(&config, &HostCrypto, subject, inbound(&i.raw))?;
        let protocol::callback::Event::Payment { event_id, payment } = verified.event;
        Ok(callback::Verified {
            events: vec![callback::Event {
                event_id,
                occurred_at: None,
                body: callback::EventBody::Payment(payment),
            }],
            ack: kaivo_upstream_sdk::result::callback::ack(verified.ack),
        })
    }
}
