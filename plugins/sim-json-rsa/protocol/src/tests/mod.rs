use super::*;
use kaivo_upstream_sdk::types::UtcTime;

mod callbacks;
mod requests;
mod responses;

const ACCOUNT: &str = "fake/acct +";
const TRADE_KEY: &str = "platform_private";
const VERIFY_KEY: &str = "query_private_key";
const CREATE: PaymentOp<'static> = PaymentOp::Create {
    method: "fake pay",
    callback_url: Some("https://fake.invalid/cb?a=1&b=2"),
};

fn money(amount: &str) -> Money {
    Money {
        amount: amount.into(),
        currency: "CNY".into(),
    }
}
fn order() -> Order {
    Order {
        order_id: "fake-platform-order".into(),
        wire_id: "fake-wire/order".into(),
        money: money("375"),
        created_at: UtcTime {
            seconds: 0,
            nanos: 0,
        },
        pay_before: None,
        upstream_id: None,
        references: vec![],
        facts: vec![],
        state: None,
    }
}
fn refund_input<'a>(order: &'a Order, amount: &'a Money) -> RefundInput<'a> {
    RefundInput {
        order,
        refund_id: "fake-platform-refund",
        wire_refund_id: "fake-wire+refund",
        total: &order.money,
        money: amount,
    }
}
fn failed(failure: Failure, expected: &str) {
    assert!(
        matches!(&failure, Failure::Failed(code) if code == expected),
        "{failure:?} (expected Failed({expected}))"
    );
}
fn unknown(failure: Failure, expected: &str) {
    assert!(
        matches!(&failure, Failure::Unknown(code) if code == expected),
        "{failure:?} (expected Unknown({expected}))"
    );
}
fn rejected(failure: Failure, expected: &str) {
    assert!(
        matches!(&failure, Failure::Rejected(code) if code == expected),
        "{failure:?} (expected Rejected({expected}))"
    );
}
fn reply(status: u16, body: &[u8]) -> Response {
    Response {
        transport: "http".into(),
        status,
        body: body.to_vec(),
        headers: vec![],
    }
}
