use crate::{
    Gateway, Next, Step,
    config::{App, CreateMode},
    currency, done, failed, malformed, single, timestamp, utc,
    wire::{self, CLOSE, Fields, PAGE, PRECREATE, QUERY, TARGET, biz, post, success},
};
use kaivo_upstream_sdk::{
    money,
    result::{self, MovementKind, PaymentBinding, PaymentStatus},
    time,
    types::*,
};

pub struct CreatePayment<'a> {
    pub order: &'a Order,
    pub method: &'a str,
    pub intent: &'a str,
    pub callback_url: Option<&'a str>,
    pub attributes: &'a [Attribute],
}

pub(crate) enum Observation {
    Query,
    Notification,
}

fn new_payment(
    order: &Order,
    status: PaymentStatus,
    binding: PaymentBinding,
    id: Option<&str>,
) -> Payment {
    let mut p = result::payment(order, status, binding);
    p.upstream_id = id.map(String::from);
    p
}

fn qr_expiry(order: &Order, now: time::Timestamp) -> Option<UtcTime> {
    let limit = (
        order.created_at.seconds.checked_add(7200)?,
        order.created_at.nanos,
    );
    let end = order
        .pay_before
        .map(timestamp)
        .map_or(limit, |t| t.min(limit));
    (time::valid(end) && end > now && end <= (now.0.checked_add(7 * 86400)?, now.1))
        .then(|| utc(end))
}

impl Gateway<'_> {
    pub fn create_payment(&self, input: CreatePayment, responses: &[Response]) -> Step<Payment> {
        let response = single(responses)?;
        let order = input.order;
        currency(&order.money)?;
        if input.method != "alipay" {
            return Err(failed("method_unsupported"));
        }
        if input.intent != "sale" {
            return Err(failed("intent_unsupported"));
        }
        let App::Trade { mode, subject } = &self.config.app else {
            return Err(failed("operation_unsupported"));
        };
        let page = *mode == CreateMode::Page;
        let notify = input.callback_url.filter(|s| !s.is_empty());
        if !page && notify.is_none() {
            return Err(failed("callback_url_required"));
        }
        if let Some(response) = response {
            if page {
                return Err(crate::unknown("unexpected_response"));
            }
            return self.response(PRECREATE, response, order, None, |node| {
                success(node, PRECREATE)?;
                node.required("out_trade_no")?;
                let qr = node.required("qr_code")?;
                if qr.len() > 8192 || qr.chars().any(char::is_control) {
                    return Err(malformed());
                }
                let mut p =
                    new_payment(order, PaymentStatus::Pending, PaymentBinding::OrderId, None);
                if let Some(amount) = node.amount("total_amount")? {
                    p.money.amount = amount;
                }
                p.instruction = Some(result::qr(qr));
                p.expires_at = qr_expiry(order, self.now);
                Ok(done(p))
            });
        }
        let amount =
            money::format_decimal(&order.money.amount, 2).ok_or_else(|| failed("input_amount"))?;
        let mut fields = vec![
            ("out_trade_no", order.wire_id.as_str()),
            ("total_amount", &amount),
            ("subject", subject),
        ];
        let deadline;
        if let Some(end) = order.pay_before {
            let end = timestamp(end);
            if end.0 <= self.now.0 {
                return Err(failed("input_time"));
            }
            deadline = wire::local_timestamp(end).ok_or_else(|| failed("input_time"))?;
            fields.push(("time_expire", &deadline));
        }
        if page {
            fields.push(("product_code", "FAST_INSTANT_TRADE_PAY"));
            let return_url = input
                .attributes
                .iter()
                .find(|a| a.name == "order.return_url")
                .map(|a| a.value.as_str());
            let params = self.signed_form(PAGE, biz(&fields), notify, return_url)?;
            let base = self
                .config
                .gateway
                .strip_suffix('/')
                .unwrap_or(&self.config.gateway);
            let url = format!("{base}{TARGET}?{params}");
            if url.len() > 8192 {
                return Err(failed("instruction_too_long"));
            }
            let mut p = new_payment(order, PaymentStatus::Pending, PaymentBinding::None, None);
            p.instruction = Some(result::redirect(&url));
            Ok(done(p))
        } else {
            Ok(Next::Request(post(self.signed_form(
                PRECREATE,
                biz(&fields),
                notify,
                None,
            )?)))
        }
    }

    pub fn query_payment(&self, order: &Order, responses: &[Response]) -> Step<Payment> {
        self.order_operation(QUERY, order, responses, |node| {
            if node.required("code")? == "40004"
                && node.pointer("/sub_code").and_then(|v| v.string()) == Some("ACQ.TRADE_NOT_EXIST")
            {
                // A previous trade number is immutable. Absence cannot establish expiry of that trade.
                if order.upstream_id.is_some() || node.field("trade_no")?.is_some() {
                    return Err(crate::unknown("inconsistent_trade"));
                }
                let expired = self.expired(order);
                let status = if expired {
                    PaymentStatus::Closed
                } else {
                    PaymentStatus::Pending
                };
                let mut p = new_payment(order, status, PaymentBinding::None, None);
                if let Some(amount) = node.amount("total_amount")? {
                    p.money.amount = amount;
                }
                return Ok(Next::Done(
                    p,
                    Extra {
                        code: expired.then(|| result::TIMEOUT_INFERRED_CLOSE.into()),
                        state: None,
                    },
                ));
            }
            success(node, QUERY)?;
            node.required("out_trade_no")?;
            Ok(done(self.observation(order, node, Observation::Query)?))
        })
    }

    pub fn close_payment(&self, order: &Order, responses: &[Response]) -> Step<Payment> {
        self.order_operation(CLOSE, order, responses, |node| {
            success(node, CLOSE)?;
            node.required("out_trade_no")?;
            let id = node.trade_no(order)?;
            let status = if self.expired(order) {
                PaymentStatus::Closed
            } else {
                PaymentStatus::Pending
            };
            let mut p = new_payment(order, status, PaymentBinding::OrderId, Some(id));
            if let Some(amount) = node.amount("total_amount")? {
                p.money.amount = amount;
            }
            Ok(done(p))
        })
    }

    fn order_operation(
        &self,
        method: &str,
        order: &Order,
        responses: &[Response],
        handle: impl FnOnce(&kaivo_upstream_sdk::json::Value) -> Step<Payment>,
    ) -> Step<Payment> {
        let response = single(responses)?;
        currency(&order.money)?;
        if let Some(r) = response {
            return self.response(method, r, order, None, handle);
        }
        let content = biz(&[("out_trade_no", &order.wire_id)]);
        Ok(Next::Request(post(
            self.signed_form(method, content, None, None)?,
        )))
    }

    pub(crate) fn observation(
        &self,
        order: &Order,
        fields: &impl Fields,
        source: Observation,
    ) -> Result<Payment, Failure> {
        let id = fields.trade_no(order)?;
        let mut p = new_payment(
            order,
            PaymentStatus::Unknown,
            PaymentBinding::OrderId,
            Some(id),
        );
        p.money.amount = fields.required_amount("total_amount")?;
        let status = fields.required("trade_status")?;
        let paid_at = fields.date(match source {
            Observation::Query => "send_pay_date",
            Observation::Notification => "gmt_payment",
        })?;
        let refunded = fields.amount("refund_fee")?.filter(|s| s != "0");
        p.paid_at = paid_at;
        if let Some(amount) = refunded {
            // Only notifications define refund_fee, and a cumulative refund cannot exceed the sale.
            if matches!(source, Observation::Query)
                || wire::amount_exceeds(&amount, &p.money.amount)
            {
                return Ok(p);
            }
            if status == "TRADE_CLOSED" && amount == p.money.amount {
                p.status = PaymentStatus::Reversed.as_str().into();
            }
            let refund = Money {
                amount,
                currency: p.money.currency.clone(),
            };
            p.movements = vec![
                result::movement(MovementKind::Charge, p.money.clone(), true),
                result::movement(MovementKind::Refund, refund, true),
            ];
            return Ok(p);
        }
        let status = match status {
            _ if p.money.amount == "0" => PaymentStatus::Unknown,
            "TRADE_SUCCESS" | "TRADE_FINISHED" => PaymentStatus::Paid,
            "WAIT_BUYER_PAY" | "TRADE_CLOSED" => {
                let buyer = fields.amount("buyer_pay_amount")?;
                let receipt = fields.amount("receipt_amount")?;
                let missing_paid_amounts = buyer.is_none() && receipt.is_none();
                if paid_at.is_some()
                    || [buyer, receipt].iter().flatten().any(|s| s != "0")
                    || (matches!(source, Observation::Query)
                        && status == "TRADE_CLOSED"
                        && missing_paid_amounts)
                {
                    PaymentStatus::Unknown
                } else if status == "TRADE_CLOSED" && self.expired(order) {
                    PaymentStatus::Closed
                } else {
                    PaymentStatus::Pending
                }
            }
            _ => PaymentStatus::Unknown,
        };
        p.status = status.as_str().into();
        Ok(p)
    }
}
