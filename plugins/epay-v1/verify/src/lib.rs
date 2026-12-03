use kaivo_upstream_sdk::{export_query_payment, query_payment, services, types};
use protocol::{Endpoint, Step};

struct Plugin;
export_query_payment!(Plugin);

impl query_payment::Guest for Plugin {
    fn run(order: types::Order, responses: Vec<types::Response>) -> query_payment::Step {
        let endpoint = Endpoint::read(services::config);
        match protocol::query_payment(&order, &responses, endpoint.as_ref(), services::now) {
            Step::Request(request) => query_payment::Step::Request(request),
            Step::Done(result) => query_payment::Step::Done(*result),
            Step::Fail(failure) => query_payment::Step::Fail(failure),
        }
    }
}
