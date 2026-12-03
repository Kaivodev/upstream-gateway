use kaivo_upstream_sdk::{query_payment, query_refund, services, types};
use protocol::{Call, Config, HostCrypto, RefundInput, Role};

struct Plugin;
kaivo_upstream_sdk::export_query_payment!(Plugin);
kaivo_upstream_sdk::export_query_refund!(Plugin);

fn call(responses: &[types::Response]) -> Result<Call<HostCrypto>, types::Failure> {
    let config = Config::from_lookup(Role::Verify, services::config)?;
    let now = services::now();
    let nonce = if responses.is_empty() {
        protocol::request_nonce(&services::random(16).unwrap_or_default())?
    } else {
        String::new()
    };
    Ok(Call {
        config,
        now: (now.seconds, now.nanos),
        nonce,
        crypto: HostCrypto,
    })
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
            call(&responses).and_then(|c| c.query_payment(&order, &responses))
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
            call(&responses).and_then(|c| c.query_refund(refund, &responses))
        )
    }
}
