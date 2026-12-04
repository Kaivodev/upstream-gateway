//! EPay V2 merchant protocol for the trade and verification roles.
pub mod callback;
mod config;
mod wire;

pub use config::Config;
use config::Role;
use kaivo_upstream_sdk::{
    form::Values,
    json::Value,
    money::format_decimal,
    result::{
        self, AttributeDeclaration, AttributeType, MovementKind, PaymentBinding, PaymentStatus,
        Privacy, RefundBinding, RefundStatus,
    },
    time::Timestamp,
    types::{Attribute, Extra, Failure, Money, Order, Payment, Refund, Request, Response},
};
use std::cmp::Ordering;
pub use wire::{Crypto, HostCrypto};
use wire::{Operation, put};

pub struct Create<'a> {
    pub order: &'a Order,
    pub method: &'a str,
    pub callback_url: Option<&'a str>,
    pub attributes: &'a [Attribute],
}

pub struct RefundInput<'a> {
    pub order: &'a Order,
    pub refund_id: &'a str,
    pub wire_refund_id: &'a str,
    pub upstream_refund_id: Option<&'a str>,
    pub total: &'a Money,
    pub money: &'a Money,
}

pub enum Next<T> {
    Request(Request),
    Done(T, Extra),
}
pub type Step<T> = Result<Next<T>, Failure>;

/// Each SDK world has a distinct step type with the same three variants.
#[macro_export]
macro_rules! sdk_step {
    ($world:ident, $result:expr) => {
        match $result {
            Ok($crate::Next::Request(req)) => $world::Step::Request(req),
            Ok($crate::Next::Done(value, extra)) => $world::Step::Done((value, extra)),
            Err(err) => $world::Step::Fail(err),
        }
    };
}

pub struct Api<C> {
    pub config: Config,
    pub now: Timestamp,
    pub crypto: C,
}

fn order_fields(order: &Order) -> Values {
    let mut fields = Values::new();
    put(&mut fields, "out_trade_no", &order.wire_id);
    fields
}

fn yuan(money: &Money) -> Result<String, Failure> {
    format_decimal(&money.amount, 2).ok_or_else(|| Failure::Failed("invalid_amount".into()))
}

fn check_currency(money: &Money) -> Result<(), Failure> {
    if money.currency != "CNY" {
        Err(Failure::Failed("currency_unsupported".into()))
    } else {
        Ok(())
    }
}

fn create_fields(config: &Config, input: &Create<'_>) -> Result<Values, Failure> {
    let Role::Trade {
        product_name,
        api_method,
    } = &config.role
    else {
        return Err(Failure::Failed("unsupported_operation".into()));
    };
    if !matches!(input.method, "wxpay" | "alipay") {
        return Err(Failure::Failed("method_unsupported".into()));
    }
    let url = input
        .callback_url
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Failure::Failed("callback_url_required".into()))?;
    if url.contains('&') {
        return Err(Failure::Failed("callback_url_invalid".into()));
    }
    let mut fields = order_fields(input.order);
    put(&mut fields, "type", input.method);
    put(&mut fields, "method", api_method);
    put(&mut fields, "notify_url", url);
    put(&mut fields, "name", product_name);
    put(&mut fields, "money", &yuan(&input.order.money)?);
    let ip = AttributeDeclaration {
        name: "buyer.ip",
        kind: AttributeType::Ip,
        required: true,
        privacy: Privacy::Buyer,
    };
    let device = AttributeDeclaration {
        name: "buyer.device",
        kind: AttributeType::Enum,
        required: false,
        privacy: Privacy::Buyer,
    };
    let client_ip = ip
        .get(input.attributes)
        .ok_or_else(|| Failure::Failed("attribute_unavailable".into()))?;
    if client_ip.parse::<std::net::IpAddr>().is_err() {
        return Err(Failure::Failed("attribute_invalid".into()));
    }
    put(&mut fields, "clientip", client_ip);
    if let Some(value) = device.get(input.attributes) {
        if !matches!(value, "alipay" | "mobile" | "pc" | "qq" | "wechat") {
            return Err(Failure::Failed("attribute_invalid".into()));
        }
        put(&mut fields, "device", value);
    }
    Ok(fields)
}

fn payment(
    doc: &Value<'_>,
    order: &Order,
    status: PaymentStatus,
    money: Money,
) -> Result<Payment, Failure> {
    let mut payment = result::payment(order, status, PaymentBinding::OrderId);
    payment.upstream_id = Some(wire::text(doc, "/trade_no")?.into());
    payment.money = money;
    Ok(payment)
}

fn queried_payment(doc: &Value<'_>, order: &Order) -> Result<Payment, Failure> {
    let status = wire::status(doc)?;
    let mut p = payment(doc, order, PaymentStatus::Unknown, wire::money(doc, None)?)?;
    let refunded = doc
        .pointer("/refundmoney")
        .filter(|value| !value.is_null())
        .map(wire::amount)
        .transpose()?
        .filter(|money| money.amount != "0");
    if let Some(refund) = refunded {
        // Canonical minor units can have up to 78 digits. Compare length, then digits.
        let charge = &p.money.amount;
        let comparison = (refund.amount.len(), &refund.amount).cmp(&(charge.len(), charge));
        match (status, comparison) {
            (_, Ordering::Greater) => return Ok(p),
            ("1", Ordering::Less) | ("2", Ordering::Equal) => {
                p.movements.push(result::movement(
                    MovementKind::Charge,
                    p.money.clone(),
                    true,
                ));
                p.movements
                    .push(result::movement(MovementKind::Refund, refund, true));
                if status == "2" {
                    p.status = PaymentStatus::Reversed.as_str().into();
                }
            }
            _ => (),
        }
    } else {
        p.status = match status {
            // An unpaid status cannot carry a payment time. Report the contradiction
            // as unknown with the observed time instead of pending.
            "0" if wire::paid_at(doc)?.is_some() => PaymentStatus::Unknown,
            "0" => PaymentStatus::Pending,
            "1" => PaymentStatus::Paid,
            _ => PaymentStatus::Unknown,
        }
        .as_str()
        .into();
    }
    if matches!(status, "0" | "1" | "2") {
        p.paid_at = wire::paid_at(doc)?;
    }
    Ok(p)
}

impl<C: Crypto> Api<C> {
    fn exchange<T>(
        &self,
        op: Operation,
        order: &Order,
        responses: &[Response],
        fields: impl FnOnce() -> Result<Values, Failure>,
        read: impl FnOnce(&Value<'_>) -> Result<T, Failure>,
    ) -> Step<T> {
        match responses {
            [] => {
                check_currency(&order.money)?;
                Ok(Next::Request(wire::build(
                    &self.config,
                    &self.crypto,
                    self.now,
                    op,
                    fields()?,
                )?))
            }
            [response] => {
                let doc = wire::response(op, response, self.now, &self.crypto)?;
                wire::check_identity(&doc, op, &self.config, order)?;
                Ok(Next::Done(
                    read(&doc)?,
                    Extra {
                        code: None,
                        state: None,
                    },
                ))
            }
            _ => Err(Failure::Unknown("unexpected_response".into())),
        }
    }

    pub fn create_payment(&self, input: Create<'_>, responses: &[Response]) -> Step<Payment> {
        self.exchange(
            Operation::Create,
            input.order,
            responses,
            || create_fields(&self.config, &input),
            |doc| {
                let money = wire::money(doc, Some(&input.order.money))?;
                let mut p = payment(doc, input.order, PaymentStatus::Pending, money)?;
                let value = wire::text(doc, "/pay_info")?;
                p.instruction = Some(match wire::text(doc, "/pay_type")? {
                    "jump" => result::redirect(value),
                    "qrcode" => result::qr(value),
                    _ => return Err(Failure::Unknown("pay_type_unsupported".into())),
                });
                Ok(p)
            },
        )
    }

    pub fn query_payment(&self, order: &Order, responses: &[Response]) -> Step<Payment> {
        self.exchange(
            Operation::Query,
            order,
            responses,
            || Ok(order_fields(order)),
            |doc| queried_payment(doc, order),
        )
    }

    pub fn close_payment(&self, order: &Order, responses: &[Response]) -> Step<Payment> {
        self.exchange(
            Operation::Close,
            order,
            responses,
            || Ok(order_fields(order)),
            |doc| {
                payment(
                    doc,
                    order,
                    PaymentStatus::Closed,
                    wire::money(doc, Some(&order.money))?,
                )
            },
        )
    }

    pub fn create_refund(&self, input: RefundInput<'_>, responses: &[Response]) -> Step<Refund> {
        self.refund(Operation::Refund, input, responses)
    }

    pub fn query_refund(&self, input: RefundInput<'_>, responses: &[Response]) -> Step<Refund> {
        self.refund(Operation::RefundQuery, input, responses)
    }

    fn refund(
        &self,
        op: Operation,
        input: RefundInput<'_>,
        responses: &[Response],
    ) -> Step<Refund> {
        self.exchange(
            op,
            input.order,
            responses,
            || {
                check_currency(input.total)?;
                check_currency(input.money)?;
                let mut fields = Values::new();
                put(&mut fields, "out_refund_no", input.wire_refund_id);
                if op == Operation::Refund {
                    put(&mut fields, "out_trade_no", &input.order.wire_id);
                    put(&mut fields, "money", &yuan(input.money)?);
                }
                Ok(fields)
            },
            |doc| {
                wire::id(doc, "/out_refund_no", Some(input.wire_refund_id))?;
                let upstream = wire::id(doc, "/refund_no", input.upstream_refund_id)?;
                let status = if op == Operation::Refund {
                    RefundStatus::Pending
                } else {
                    match wire::status(doc)? {
                        "0" => RefundStatus::Pending,
                        "1" => RefundStatus::Succeeded,
                        "2" => RefundStatus::Failed,
                        _ => RefundStatus::Unknown,
                    }
                };
                let money = wire::money(doc, (op == Operation::Refund).then_some(input.money))?;
                let mut refund = result::refund(
                    &input.order.order_id,
                    input.refund_id,
                    input.total.clone(),
                    money,
                    status,
                    RefundBinding::RefundId,
                );
                refund.upstream_refund_id = Some(upstream.into());
                Ok(refund)
            },
        )
    }
}

#[cfg(test)]
mod tests;
