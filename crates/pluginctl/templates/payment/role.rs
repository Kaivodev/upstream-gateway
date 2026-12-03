use kaivo_upstream_sdk::{export_query_payment, query_payment, types};

struct Plugin;
export_query_payment!(Plugin);

impl query_payment::Guest for Plugin {
    fn run(order: types::Order, responses: Vec<types::Response>) -> query_payment::Step {
        if let Some(response) = responses.first() {
            return match protocol::classify(&order, response) {
                Ok(result) => query_payment::Step::Done(result),
                Err(failure) => query_payment::Step::Fail(failure),
            };
        }
        use kaivo_upstream_sdk::request::{SecretName, header_secret, http};
        let mut request = http("api", "POST", "/lookup");
        header_secret(
            &mut request,
            "Authorization",
            "Bearer ",
            SecretName::new("@token@").unwrap(),
            "",
        );
        request.body = order.wire_id.into_bytes();
        query_payment::Step::Request(request)
    }
}
