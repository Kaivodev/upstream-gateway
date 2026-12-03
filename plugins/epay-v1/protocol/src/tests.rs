use super::*;
use kaivo_upstream_sdk::{
    time,
    types::{Order, Response, UtcTime},
};

mod callback;
mod create;
mod query;
mod reader;

fn timestamp(raw: &str) -> UtcTime {
    let (seconds, nanos) = time::parse(raw).unwrap();
    UtcTime { seconds, nanos }
}

fn order(wire_id: &str) -> Order {
    let created_at = timestamp("2024-02-28T16:00:00Z");
    Order {
        order_id: "host-order".into(),
        wire_id: wire_id.into(),
        money: cny(100),
        created_at,
        pay_before: Some(created_at),
        upstream_id: None,
        references: vec![],
        facts: vec![],
        state: None,
    }
}

fn config() -> Config {
    Config::new(Endpoint::new("42".into(), "2400").unwrap(), "Tea 茶".into()).unwrap()
}

fn http(status: u16, body: &[u8]) -> Response {
    Response {
        transport: "http".into(),
        status,
        headers: vec![],
        body: body.into(),
    }
}

fn payment(step: Step) -> Payment {
    let Step::Done(result) = step else {
        panic!("expected payment: {step:?}")
    };
    let (p, extra) = *result;
    assert!(extra.code.is_none() && extra.state.is_none());
    p
}

fn assert_unknown(step: Step, expected: &str) {
    assert!(
        matches!(&step, Step::Fail(Failure::Unknown(code)) if code == expected),
        "{step:?}"
    );
}

fn assert_failed(step: Step, expected: &str) {
    assert!(
        matches!(&step, Step::Fail(Failure::Failed(code)) if code == expected),
        "{step:?}"
    );
}
