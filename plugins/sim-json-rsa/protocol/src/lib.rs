//! JSON/RSA simulator operations for the trade and independent verification roles.
use kaivo_upstream_sdk::{
    result::{self, PaymentBinding, PaymentStatus},
    types::{Failure, Money, Order, Payment, Refund, Request, Response},
};
mod callback;
mod decode;
mod request;
mod response;
pub use callback::verify_signature;
pub use callback::{Inbound, route_callback, verify_callback};
use request::RequestFields;
pub use request::sign;

#[derive(Debug)]
pub enum Step<T> {
    Request(Request),
    Done(T),
}

#[derive(Clone, Copy)]
pub enum PaymentOp<'a> {
    Create {
        method: &'a str,
        callback_url: Option<&'a str>,
    },
    Query,
    VerifyQuery,
    Close,
}
impl PaymentOp<'_> {
    fn name(&self) -> &'static str {
        match self {
            Self::Create { .. } => "create",
            Self::Query | Self::VerifyQuery => "query",
            Self::Close => "close",
        }
    }
}
#[derive(Clone, Copy)]
pub enum RefundOp {
    Create,
    Query,
}
impl RefundOp {
    fn name(self) -> &'static str {
        match self {
            Self::Create => "refund",
            Self::Query => "refund-query",
        }
    }
}
pub struct RefundInput<'a> {
    pub order: &'a Order,
    pub refund_id: &'a str,
    pub wire_refund_id: &'a str,
    pub total: &'a Money,
    pub money: &'a Money,
}

pub fn payment(
    op: PaymentOp<'_>,
    order: &Order,
    responses: &[Response],
    account: Option<&str>,
    key: &str,
    sign: impl FnOnce(&str, &[u8]) -> String,
) -> Result<Step<Payment>, Failure> {
    let account = account.ok_or_else(|| Failure::Failed("config".into()))?;
    match responses {
        [] => {
            let mut fields = RequestFields {
                operation: op.name(),
                order_id: &order.wire_id,
                ..Default::default()
            };
            if let PaymentOp::Create {
                method,
                callback_url,
            } = op
            {
                fields.method = method;
                fields.callback_url =
                    callback_url.ok_or_else(|| Failure::Failed("callback_url".into()))?;
                fields.money = Some(&order.money);
            }
            fields.signed(account, key, sign).map(Step::Request)
        }
        [res] => response::payment(op, order, account, res).map(Step::Done),
        _ => Err(Failure::Failed("response_count".into())),
    }
}

pub fn refund(
    op: RefundOp,
    input: RefundInput<'_>,
    responses: &[Response],
    account: Option<&str>,
    key: &str,
    sign: impl FnOnce(&str, &[u8]) -> String,
) -> Result<Step<Refund>, Failure> {
    let account = account.ok_or_else(|| Failure::Failed("config".into()))?;
    match responses {
        [] => RequestFields {
            operation: op.name(),
            order_id: &input.order.wire_id,
            refund_id: input.wire_refund_id,
            money: matches!(op, RefundOp::Create).then_some(input.money),
            ..Default::default()
        }
        .signed(account, key, sign)
        .map(Step::Request),
        [res] => response::refund(op, &input, account, res).map(Step::Done),
        _ => Err(Failure::Failed("response_count".into())),
    }
}

fn positive_minor(amount: &str) -> bool {
    !amount.starts_with('0')
        && amount.bytes().all(|b| b.is_ascii_digit())
        && amount.parse::<i64>().is_ok_and(|n| n > 0)
}

fn pay_status(s: &str) -> Option<PaymentStatus> {
    Some(match s {
        "pending" => PaymentStatus::Pending,
        "paid" => PaymentStatus::Paid,
        "closed" => PaymentStatus::Closed,
        "failed" => PaymentStatus::Failed,
        "unknown" => PaymentStatus::Unknown,
        _ => return None,
    })
}

fn observed_payment(
    order: &Order,
    wire_id: &str,
    upstream_id: &str,
    money: Money,
    status: PaymentStatus,
) -> Option<Payment> {
    if wire_id != order.wire_id
        || upstream_id.is_empty()
        || order
            .upstream_id
            .as_deref()
            .is_some_and(|id| id != upstream_id)
    {
        return None;
    }
    let mut payment = result::payment(order, status, PaymentBinding::OrderId);
    payment.upstream_id = Some(upstream_id.to_owned());
    payment.money = money;
    Some(payment)
}

#[cfg(test)]
mod tests;
