//! Test-only v4 component, compiled in the integration test's temporary family.
use kaivo_upstream_sdk as sdk;
use sdk::{callback as cb, graph::*, request::SecretName, result::*};
struct Plugin;
sdk::export_create_payment!(Plugin);
sdk::export_callback!(Plugin);

impl sdk::create_payment::Guest for Plugin {
    fn run(
        i: sdk::create_payment::Input,
        responses: Vec<sdk::types::Response>,
    ) -> sdk::create_payment::Step {
        if i.attributes.len() != 1
            || i.attributes[0].name != "buyer.tag"
            || i.attributes[0].value != "test-buyer"
        {
            return sdk::create_payment::Step::Fail(Failed("buyer_input".into()));
        }
        if i.order.order_id == "wire-buyer" {
            if responses.is_empty() {
                let mut request = sdk::request::http("api", "POST", "/buyer");
                request.body = i.attributes[0].value.as_bytes().to_vec();
                return sdk::create_payment::Step::Request(request);
            }
            return sdk::create_payment::Step::Fail(Rejected("declined".into()));
        }
        let mut p = payment(&i.order, PaymentStatus::Pending, PaymentBinding::None);
        p.instruction = Some(redirect("https://api.example.com/pay"));
        let state = (i.order.order_id == "state-only").then(|| b"~Q!".to_vec());
        sdk::create_payment::Step::Done((p, extra(None, state).unwrap()))
    }
}

impl cb::Guest for Plugin {
    fn route(_: cb::Inbound) -> Result<cb::Routing, String> {
        Err("unused".into())
    }
    fn verify(input: cb::Input) -> Result<cb::Verified, String> {
        let raw = input.raw;
        let header = |name: &str| {
            raw.headers
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(name))
                .and_then(|(_, v)| v.first())
                .unwrap()
        };
        if raw.raw_query.is_empty() {
            let mut fields = sdk::form::parse(&raw.body).unwrap();
            let sign = fields.remove(b"sign".as_slice()).unwrap();
            let canonical = sdk::form::encode(&fields);
            let mut graph = Graph::default();
            graph
                .digest(
                    Hash::Md5,
                    vec![
                        data(canonical.as_bytes()),
                        data(b"&key="),
                        secret(SecretName::new("resource").unwrap()),
                    ],
                    Encoding::Hex,
                )
                .unwrap();
            if !equal(&graph.compute().unwrap(), &sign[0]) {
                return Err("bad_signature".into());
            }
        } else {
            let fields = sdk::form::parse(&raw.raw_query).unwrap();
            for id in [Some(header("x-key-id").as_str()), None] {
                if !verify(
                    Rsa::Sha256,
                    SecretName::new("platform").unwrap(),
                    id,
                    &[data(&raw.body)],
                    &fields[b"sign".as_slice()][0],
                ) {
                    return Err("bad_signature".into());
                }
            }
            // The recorder authenticates the encrypted resource even when an SDK consumer
            // only checks the signed envelope. Query parsing supplies raw signature bytes.
            let doc = sdk::json::object(&raw.body).unwrap();
            if let Some((_, values)) = raw
                .headers
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case("rb-signature"))
            {
                let signature = values[0]
                    .strip_prefix("hmac-sha256=")
                    .ok_or("bad_signature")?;
                let nonce = doc.pointer("/resource/nonce").unwrap().string().unwrap();
                let mut graph = Graph::default();
                let key = graph
                    .decode(SecretName::new("resource").unwrap(), Decode::Hex)
                    .unwrap();
                graph
                    .hmac(
                        Hash::Sha256,
                        key,
                        vec![data(nonce.as_bytes())],
                        Encoding::Hex,
                    )
                    .unwrap();
                if !equal(&graph.compute().unwrap(), signature.as_bytes()) {
                    return Err("bad_signature".into());
                }
            }
            doc.pointer("/resource/ciphertext")
                .unwrap()
                .string()
                .unwrap();
        }
        if header("x-buyer") == "test-buyer" && header("x-condition") == "reject-substitute" {
            return Err("buyer_outcome".into());
        }
        let order = input.order.unwrap();
        let mut p = payment(&order, PaymentStatus::Pending, PaymentBinding::OrderId);
        p.upstream_id = Some("up".into());
        if sdk::services::config("test_reference").is_some() {
            p.references
                .push(reference("receipt", "public-receipt-729"));
        }
        let event = cb::Event {
            event_id: "receipt".into(),
            occurred_at: None,
            body: cb::EventBody::Payment(p),
        };
        Ok(callback::verified(vec![event], callback::ack("ok")))
    }
}
