use kaivo_upstream_sdk::{query_payment, query_refund, services, types};
use protocol::{Api, Config, HostCrypto, RefundInput, sdk_step};

struct Plugin;
kaivo_upstream_sdk::export_query_payment!(Plugin);
kaivo_upstream_sdk::export_query_refund!(Plugin);

fn api() -> Result<Api<HostCrypto>, types::Failure> {
    let config = Config::query_from_lookup(services::config)?;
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
