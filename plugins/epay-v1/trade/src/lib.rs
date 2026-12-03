use kaivo_upstream_sdk::{
    callback, create_payment, export_callback, export_create_payment, export_query_payment,
    graph::{self, Encoding, Graph, Hash},
    query_payment, result, services, types,
};
use protocol::{Config, Create, Endpoint, Inbound, Step};

struct Plugin;
export_create_payment!(Plugin);
export_query_payment!(Plugin);
export_callback!(Plugin);

fn config() -> Option<Config> {
    Config::read(services::config)
}

fn sign(canonical: Vec<u8>) -> String {
    let mut graph = Graph::default();
    graph
        .digest(
            Hash::Md5,
            vec![
                graph::data(&canonical),
                graph::secret(protocol::merchant_key()),
            ],
            Encoding::Hex,
        )
        .expect("one digest node");
    String::from_utf8(graph.compute().expect("connected digest graph")).expect("hex digest")
}

impl create_payment::Guest for Plugin {
    fn run(input: create_payment::Input, responses: Vec<types::Response>) -> create_payment::Step {
        let call = Create {
            order: &input.order,
            method: &input.method,
            callback_url: input.callback_url.as_deref(),
            attributes: &input.attributes,
        };
        match protocol::create_payment(call, &responses, config().as_ref(), sign) {
            Step::Request(request) => create_payment::Step::Request(request),
            Step::Done(result) => create_payment::Step::Done(*result),
            Step::Fail(failure) => create_payment::Step::Fail(failure),
        }
    }
}

impl query_payment::Guest for Plugin {
    fn run(order: types::Order, responses: Vec<types::Response>) -> query_payment::Step {
        // A query reads only the endpoint settings, so an invalid product name
        // cannot block checking an existing order.
        let endpoint = Endpoint::read(services::config);
        match protocol::query_payment(&order, &responses, endpoint.as_ref(), services::now) {
            Step::Request(request) => query_payment::Step::Request(request),
            Step::Done(result) => query_payment::Step::Done(*result),
            Step::Fail(failure) => query_payment::Step::Fail(failure),
        }
    }
}

fn inbound(raw: &callback::Inbound) -> Inbound<'_> {
    Inbound {
        method: &raw.method,
        raw_query: &raw.raw_query,
        body: &raw.body,
    }
}

impl callback::Guest for Plugin {
    fn route(raw: callback::Inbound) -> Result<callback::Routing, String> {
        config().ok_or("config")?;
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
        let config = config().ok_or("config")?;
        let (event_id, payment) = protocol::verify_callback(
            inbound(&input.raw),
            input.order.as_ref(),
            input.subject.wire_id.as_deref(),
            &config,
            sign,
            graph::equal,
        )?;
        let event = callback::Event {
            event_id,
            occurred_at: None,
            body: callback::EventBody::Payment(payment),
        };
        Ok(result::callback::verified(
            vec![event],
            result::callback::ack(protocol::CALLBACK_ACK),
        ))
    }
}
