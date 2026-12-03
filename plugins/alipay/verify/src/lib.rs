use kaivo_upstream_sdk::{query_payment, query_refund, services, types::*};
use protocol::{Config, Gateway, HostCrypto, Next, RefundInput, Role};

struct Plugin;
kaivo_upstream_sdk::export_query_payment!(Plugin);
kaivo_upstream_sdk::export_query_refund!(Plugin);

fn config() -> Result<Config, Failure> {
    Config::from_lookup(Role::Verify, services::config)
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

impl query_payment::Guest for Plugin {
    fn run(order: Order, responses: Vec<Response>) -> query_payment::Step {
        run!(query_payment, |api| api.query_payment(&order, &responses))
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
