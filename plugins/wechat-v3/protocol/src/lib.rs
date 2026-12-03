//! WeChat Pay v3 Native operations. The host supplies the clock, entropy and all key operations.
mod auth;
pub mod callback;
mod config;
mod response;

pub use auth::{Crypto, HostCrypto, request_nonce};
pub use config::{Config, Role};

use kaivo_upstream_sdk::{
    form::path_escape,
    json::{self, quote},
    money,
    request::http,
    result::{self, PaymentBinding, PaymentStatus},
    time::{self, Timestamp},
    types::{Failure, Money, Order, Payment, Refund, Request, Response, UtcTime},
};
use std::fmt::Write;

pub struct Call<C> {
    pub config: Config,
    pub crypto: C,
    pub now: Timestamp,
    pub nonce: String,
}

#[derive(Debug)]
pub enum Step<T> {
    Request(Request),
    Done(T),
}

pub type Outcome<T> = Result<Step<T>, Failure>;

pub struct Sale<'a> {
    pub order: &'a Order,
    pub method: &'a str,
    pub intent: &'a str,
    pub callback_url: Option<&'a str>,
}

pub struct RefundInput<'a> {
    pub order: &'a Order,
    pub refund_id: &'a str,
    pub wire_refund_id: &'a str,
    pub upstream_refund_id: Option<&'a str>,
    pub total: &'a Money,
    pub money: &'a Money,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Operation {
    CreatePayment,
    QueryPayment,
    ClosePayment,
    CreateRefund,
    QueryRefund,
}

fn failed(code: &str) -> Failure {
    Failure::Failed(code.into())
}
fn unknown(code: &str) -> Failure {
    Failure::Unknown(code.into())
}
fn timestamp(t: &UtcTime) -> Timestamp {
    (t.seconds, t.nanos)
}
fn utc((seconds, nanos): Timestamp) -> UtcTime {
    UtcTime { seconds, nanos }
}

fn check_money(m: &Money) -> Result<(), Failure> {
    if m.currency != "CNY" {
        return Err(failed("currency_unsupported"));
    }
    if !money::valid_money(&m.amount, &m.currency) || m.amount.parse::<i64>().is_err() {
        return Err(failed("input_amount"));
    }
    Ok(())
}

fn post(target: &str, body: String) -> Request {
    let mut req = http("api", "POST", target);
    req.body = body.into_bytes();
    req
}

fn payment_target(order: &Order) -> String {
    format!(
        "/v3/pay/transactions/out-trade-no/{}",
        path_escape(&order.wire_id)
    )
}

fn local_expiry(time: &UtcTime) -> Result<String, Failure> {
    let local = time
        .seconds
        .checked_add(8 * 3600)
        .and_then(|s| time::format((s, 0)))
        .ok_or_else(|| failed("input_time"))?;
    Ok(format!("{}+08:00", local.trim_end_matches('Z')))
}

impl<C: Crypto> Call<C> {
    // Authenticate the exact body before inspecting even the HTTP error code.
    fn exchange<T>(
        &self,
        op: Operation,
        order: &Order,
        refund: Option<&RefundInput<'_>>,
        responses: &[Response],
        request: impl FnOnce() -> Result<Request, Failure>,
        complete: impl FnOnce(Option<&json::Value<'_>>) -> Result<T, &'static str>,
    ) -> Outcome<T> {
        let r = match responses {
            [] => {
                check_money(&order.money)?;
                return auth::authorize(
                    &self.crypto,
                    &self.config,
                    self.now.0,
                    &self.nonce,
                    request()?,
                )
                .map(Step::Request);
            }
            [r] => r,
            _ => return Err(unknown("unexpected_response")),
        };
        auth::authenticate(&self.crypto, &r.headers, &r.body, Some(self.now)).map_err(unknown)?;
        if r.transport != "http" {
            return Err(unknown("unexpected_response"));
        }
        if r.status == 204 && !r.body.is_empty() {
            return Err(unknown("malformed"));
        }
        let doc = json::object(&r.body);
        if let Some(doc) = &doc {
            response::identities(doc, &self.config, order, refund).map_err(unknown)?;
        }
        let expected = if op == Operation::ClosePayment {
            204
        } else {
            200
        };
        if r.status != expected || doc.as_ref().is_some_and(|d| d.pointer("/code").is_some()) {
            return Err(response::error(op, r.status, doc.as_ref()));
        }
        if expected == 200 && doc.is_none() {
            return Err(unknown("malformed"));
        }
        complete(doc.as_ref()).map(Step::Done).map_err(unknown)
    }

    pub fn create_payment(&self, sale: Sale<'_>, responses: &[Response]) -> Outcome<Payment> {
        let order = sale.order;
        self.exchange(
            Operation::CreatePayment,
            order,
            None,
            responses,
            || {
                if sale.method != "wxpay" {
                    return Err(failed("method_unsupported"));
                }
                if sale.intent != "sale" {
                    return Err(failed("intent_unsupported"));
                }
                let url = sale
                    .callback_url
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| failed("callback_url_required"))?;
                // WeChat Pay forbids a query or fragment in notify_url. The host or owner
                // configuration owns the scheme; an http URL is refused upstream with
                // PARAM_ERROR, which the allow-list rejects.
                if url.contains(['?', '#']) {
                    return Err(failed("callback_url_invalid"));
                }
                let product = self
                    .config
                    .product_name
                    .as_deref()
                    .ok_or_else(|| failed("config_invalid"))?;
                let mut body = format!(
                    r#"{{"appid":{},"mchid":{},"description":{},"out_trade_no":{}"#,
                    quote(&self.config.appid),
                    quote(&self.config.mchid),
                    quote(product),
                    quote(&order.wire_id)
                );
                if let Some(end) = &order.pay_before {
                    write!(body, r#","time_expire":{}"#, quote(&local_expiry(end)?)).unwrap();
                }
                write!(
                    body,
                    r#","notify_url":{},"amount":{{"total":{},"currency":"CNY"}}}}"#,
                    quote(url),
                    order.money.amount
                )
                .unwrap();
                Ok(post("/v3/pay/transactions/native", body))
            },
            |doc| {
                let doc = doc.ok_or("malformed")?;
                let url = response::required(doc, "/code_url")?;
                if url.len() > 8192 || url.chars().any(char::is_control) {
                    return Err("malformed");
                }
                let mut p = result::payment(order, PaymentStatus::Pending, PaymentBinding::OrderId);
                if doc.pointer("/amount").is_some() {
                    p.money = response::amount(doc, "/amount/total")?;
                }
                p.upstream_id = None;
                p.instruction = Some(result::qr(url));
                let qr_end = (
                    order
                        .created_at
                        .seconds
                        .checked_add(7200)
                        .ok_or("malformed")?,
                    order.created_at.nanos,
                );
                let end = order
                    .pay_before
                    .as_ref()
                    .map_or(qr_end, |t| qr_end.min(timestamp(t)));
                if time::valid(end)
                    && self.now < end
                    && end <= (self.now.0.saturating_add(7 * 86400), self.now.1)
                {
                    p.expires_at = Some(utc(end));
                }
                Ok(p)
            },
        )
    }

    pub fn query_payment(&self, order: &Order, responses: &[Response]) -> Outcome<Payment> {
        self.exchange(
            Operation::QueryPayment,
            order,
            None,
            responses,
            || {
                Ok(http(
                    "api",
                    "GET",
                    &format!("{}?mchid={}", payment_target(order), self.config.mchid),
                ))
            },
            |doc| response::transaction(doc.ok_or("malformed")?, order),
        )
    }

    pub fn close_payment(&self, order: &Order, responses: &[Response]) -> Outcome<Payment> {
        self.exchange(
            Operation::ClosePayment,
            order,
            None,
            responses,
            || {
                Ok(post(
                    &format!("{}/close", payment_target(order)),
                    format!(r#"{{"mchid":{}}}"#, quote(&self.config.mchid)),
                ))
            },
            |_| {
                Ok(result::payment(
                    order,
                    PaymentStatus::Closed,
                    PaymentBinding::OrderId,
                ))
            },
        )
    }

    pub fn create_refund(
        &self,
        input: RefundInput<'_>,
        reason: Option<&str>,
        responses: &[Response],
    ) -> Outcome<Refund> {
        self.exchange(
            Operation::CreateRefund,
            input.order,
            Some(&input),
            responses,
            || {
                check_money(input.total)?;
                check_money(input.money)?;
                let mut body = format!(
                    r#"{{"out_trade_no":{},"out_refund_no":{}"#,
                    quote(&input.order.wire_id),
                    quote(input.wire_refund_id)
                );
                if let Some(reason) = reason {
                    write!(body, r#","reason":{}"#, quote(reason)).unwrap();
                }
                write!(
                    body,
                    r#","amount":{{"refund":{},"total":{},"currency":"CNY"}}}}"#,
                    input.money.amount, input.total.amount
                )
                .unwrap();
                Ok(post("/v3/refund/domestic/refunds", body))
            },
            |doc| response::refund(doc.ok_or("malformed")?, &input),
        )
    }

    pub fn query_refund(&self, input: RefundInput<'_>, responses: &[Response]) -> Outcome<Refund> {
        self.exchange(
            Operation::QueryRefund,
            input.order,
            Some(&input),
            responses,
            || {
                check_money(input.total)?;
                check_money(input.money)?;
                Ok(http(
                    "api",
                    "GET",
                    &format!(
                        "/v3/refund/domestic/refunds/{}",
                        path_escape(input.wire_refund_id)
                    ),
                ))
            },
            |doc| response::refund(doc.ok_or("malformed")?, &input),
        )
    }
}

#[cfg(test)]
mod tests;
