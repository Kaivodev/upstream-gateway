use kaivo_upstream_sdk::{query_payment, query_refund, services, types};
use protocol::{Call, RefundInput, Role};

struct Plugin;
kaivo_upstream_sdk::export_query_payment!(Plugin);
kaivo_upstream_sdk::export_query_refund!(Plugin);

fn call() -> Result<Call, types::Failure> {
    Call::new(Role::Verify, services::config("account"), services::now())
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

impl query_payment::Guest for Plugin {
    fn run(order: types::Order, responses: Vec<types::Response>) -> query_payment::Step {
        step!(
            query_payment,
            call().and_then(|c| c.query_payment(&order, &responses))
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
