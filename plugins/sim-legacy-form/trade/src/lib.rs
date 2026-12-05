use kaivo_upstream_sdk::{
    callback, close_payment, create_payment, query_payment, result, services, types,
};
use protocol::{
    Account, Step,
    callback::{Inbound, Notification, host_hmac},
};

struct Plugin;
kaivo_upstream_sdk::export_create_payment!(Plugin);
kaivo_upstream_sdk::export_query_payment!(Plugin);
kaivo_upstream_sdk::export_close_payment!(Plugin);
kaivo_upstream_sdk::export_callback!(Plugin);

fn account() -> Result<Account, types::Failure> {
    Account::new(
        services::config("merchant_no"),
        services::config("base_url"),
    )
}
macro_rules! step {
    ($op:ident,$call:expr) => {
        match $call {
            Ok(Step::Request(r)) => $op::Step::Request(r),
            Ok(Step::Done(p, e)) => $op::Step::Done((*p, e)),
            Err(f) => $op::Step::Fail(f),
        }
    };
}
impl create_payment::Guest for Plugin {
    fn run(i: create_payment::Input, r: Vec<types::Response>) -> create_payment::Step {
        step!(
            create_payment,
            account().and_then(|a| a.create(
                &i.order,
                &i.method,
                &i.intent,
                i.callback_url.as_deref(),
                &i.attributes,
                &r
            ))
        )
    }
}
impl query_payment::Guest for Plugin {
    fn run(i: types::Order, r: Vec<types::Response>) -> query_payment::Step {
        step!(
            query_payment,
            account().and_then(|a| a.trade_order(&i, false, &r))
        )
    }
}
impl close_payment::Guest for Plugin {
    fn run(i: types::Order, r: Vec<types::Response>) -> close_payment::Step {
        step!(
            close_payment,
            account().and_then(|a| a.trade_order(&i, true, &r))
        )
    }
}
fn parse(raw: &callback::Inbound) -> Result<Notification, String> {
    Notification::parse(Inbound {
        method: &raw.method,
        headers: &raw.headers,
        query: &raw.raw_query,
        body: &raw.body,
    })
}
impl callback::Guest for Plugin {
    fn route(raw: callback::Inbound) -> Result<callback::Routing, String> {
        let notice = parse(&raw)?;
        Ok(result::callback::route(
            vec![callback::Subject {
                kind: "order".into(),
                wire_id: Some(notice.order_id().into()),
                wire_refund_id: None,
                reference: None,
            }],
            None,
        ))
    }
    fn verify(i: callback::Input) -> Result<callback::Verified, String> {
        let notice = parse(&i.raw)?;
        if i.subject.kind != "order" || i.subject.wire_id.as_deref() != Some(notice.order_id()) {
            return Err("identity_mismatch".into());
        }
        let event = notice.authenticate(
            &account().map_err(|_| "invalid_account")?,
            i.order.as_ref(),
            host_hmac,
        )?;
        Ok(result::callback::verified(
            vec![callback::Event {
                event_id: event.id,
                occurred_at: Some(event.at),
                body: callback::EventBody::Payment(event.payment),
            }],
            result::callback::ack(event.ack),
        ))
    }
}
