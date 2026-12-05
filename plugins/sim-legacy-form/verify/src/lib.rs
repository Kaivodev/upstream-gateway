//! The independent read API validates closed snapshots through the shared protocol.
use kaivo_upstream_sdk::{query_payment, services, types};
use protocol::{Account, Step};

struct Plugin;
kaivo_upstream_sdk::export_query_payment!(Plugin);

impl query_payment::Guest for Plugin {
    fn run(order: types::Order, responses: Vec<types::Response>) -> query_payment::Step {
        let a = Account::new(
            services::config("merchant_no"),
            services::config("base_url"),
        );
        match a.and_then(|a| a.read(&order, &responses)) {
            Ok(Step::Request(r)) => query_payment::Step::Request(r),
            Ok(Step::Done(p, e)) => query_payment::Step::Done((*p, e)),
            Err(f) => query_payment::Step::Fail(f),
        }
    }
}
