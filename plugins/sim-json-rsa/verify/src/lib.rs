use kaivo_upstream_sdk::{query_payment, query_refund, result, services, types};
use protocol::{PaymentOp, RefundInput, RefundOp, Step};

const KEY: &str = "query_private_key";
struct Plugin;
kaivo_upstream_sdk::export_query_payment!(Plugin);
kaivo_upstream_sdk::export_query_refund!(Plugin);

impl query_payment::Guest for Plugin {
    fn run(order: types::Order, responses: Vec<types::Response>) -> query_payment::Step {
        match protocol::payment(
            PaymentOp::VerifyQuery,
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
