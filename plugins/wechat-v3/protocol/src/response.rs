use kaivo_upstream_sdk::{
    json::Value,
    money,
    result::{self, PaymentBinding, PaymentStatus, RefundBinding, RefundStatus},
    time,
    types::{Failure, Money, Order, Payment, Refund, UtcTime},
};

use crate::{Config, Operation, RefundInput, unknown, utc};

type Parsed<T> = Result<T, &'static str>;

fn optional<'a>(doc: &'a Value<'_>, path: &str) -> Parsed<Option<&'a str>> {
    doc.pointer(path)
        .map(|v| v.string().filter(|s| !s.is_empty()).ok_or("malformed"))
        .transpose()
}

pub(crate) fn required<'a>(doc: &'a Value<'_>, path: &str) -> Parsed<&'a str> {
    optional(doc, path)?.ok_or("malformed")
}

fn time_field(doc: &Value<'_>, path: &str) -> Parsed<Option<UtcTime>> {
    optional(doc, path)?
        .map(|s| time::parse(s).map(utc).ok_or("malformed"))
        .transpose()
}

pub(crate) fn visible(s: &str) -> bool {
    (1..=128).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic())
}

pub(crate) fn identities(
    doc: &Value<'_>,
    cfg: &Config,
    order: &Order,
    refund: Option<&RefundInput<'_>>,
) -> Parsed<()> {
    for (path, expected) in [
        ("/mchid", Some(cfg.mchid.as_str())),
        ("/appid", Some(cfg.appid.as_str())),
        ("/out_trade_no", Some(order.wire_id.as_str())),
        ("/out_refund_no", refund.map(|r| r.wire_refund_id)),
    ] {
        if let Some(v) = doc.pointer(path)
            && (expected.is_none() || v.string() != expected)
        {
            return Err("identity_mismatch");
        }
    }
    if let (Some(id), Some(v)) = (&order.upstream_id, doc.pointer("/transaction_id"))
        && v.string() != Some(id)
    {
        return Err("identity_mismatch");
    }
    if let (Some(id), Some(v)) = (
        refund.and_then(|r| r.upstream_refund_id),
        doc.pointer("/refund_id"),
    ) && v.string() != Some(id)
    {
        return Err("identity_mismatch");
    }
    Ok(())
}

pub(crate) fn amount(doc: &Value<'_>, path: &str) -> Parsed<Money> {
    let currency = required(doc, "/amount/currency")?;
    let amount = doc
        .pointer(path)
        .and_then(Value::as_i64)
        .ok_or("malformed")?
        .to_string();
    if !money::valid_money(&amount, currency) {
        return Err("malformed");
    }
    Ok(Money {
        amount,
        currency: currency.into(),
    })
}

pub(crate) fn transaction(doc: &Value<'_>, order: &Order) -> Parsed<Payment> {
    // Native transaction reports always name both identities and the merchant order.
    for path in ["/mchid", "/appid", "/out_trade_no"] {
        required(doc, path)?;
    }
    let state = required(doc, "/trade_state")?;
    let paid_at = time_field(doc, "/success_time")?;
    let id = optional(doc, "/transaction_id")?;
    let unpaid = matches!(state, "NOTPAY" | "USERPAYING" | "CLOSED");
    if id.is_some_and(|s| !visible(s))
        || id.is_none()
            && (matches!(state, "SUCCESS" | "REFUND") || !unpaid && order.upstream_id.is_some())
    {
        return Err("malformed");
    }
    let transaction_id = id.or(order.upstream_id.as_deref());
    let status = match state {
        "SUCCESS" => PaymentStatus::Paid,
        _ if unpaid && (paid_at.is_some() || transaction_id.is_some()) => PaymentStatus::Unknown,
        "NOTPAY" | "USERPAYING" => PaymentStatus::Pending,
        "CLOSED" => PaymentStatus::Closed,
        // REFUND covers both partial and full refunds without their amounts or finality.
        "REFUND" | "PAYERROR" | "REVOKED" => PaymentStatus::Unknown,
        _ => PaymentStatus::Unknown,
    };
    let mut p = result::payment(order, status, PaymentBinding::OrderId);
    p.money = amount(doc, "/amount/total")?;
    // Report only an observed transaction ID; a known one is context, not evidence.
    p.upstream_id = id.map(String::from);
    p.paid_at = paid_at;
    Ok(p)
}

pub(crate) fn refund(doc: &Value<'_>, input: &RefundInput<'_>) -> Parsed<Refund> {
    required(doc, "/out_trade_no")?;
    required(doc, "/out_refund_no")?;
    let id = required(doc, "/refund_id")?;
    if !visible(id) || !visible(required(doc, "/transaction_id")?) {
        return Err("malformed");
    }
    let total = amount(doc, "/amount/total")?;
    let refund = amount(doc, "/amount/refund")?;
    // Canonical nonnegative integers sort by digit count, then lexically.
    let exceeds_total = (refund.amount.len(), &refund.amount) > (total.amount.len(), &total.amount);
    let succeeded_at = time_field(doc, "/success_time")?;
    let status = match required(doc, "/status")? {
        _ if exceeds_total => RefundStatus::Unknown,
        "SUCCESS" => RefundStatus::Succeeded,
        _ if succeeded_at.is_some() => RefundStatus::Unknown,
        "PROCESSING" => RefundStatus::Pending,
        "CLOSED" => RefundStatus::Failed,
        _ => RefundStatus::Unknown,
    };
    let mut r = result::refund(
        &input.order.order_id,
        input.refund_id,
        total,
        refund,
        status,
        RefundBinding::RefundId,
    );
    r.upstream_refund_id = Some(id.into());
    if matches!(status, RefundStatus::Succeeded) {
        r.succeeded_at = succeeded_at;
    }
    Ok(r)
}

pub(crate) fn error(op: Operation, status: u16, doc: Option<&Value<'_>>) -> Failure {
    let Some(code) = doc.and_then(|d| d.pointer("/code")).and_then(Value::string) else {
        return unknown(if (500..600).contains(&status) {
            "server_error"
        } else {
            "malformed"
        });
    };
    // Preserve public code names while keeping upstream text and reserved host codes out.
    let mapped = if code == "NOT_FOUND" {
        "route_not_found".into()
    } else {
        if code.len() > 64
            || !code
                .split(['.', '-', '_'])
                .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_uppercase()))
        {
            return unknown("unknown_error");
        }
        let name = code.to_ascii_lowercase().replace(['.', '-'], "_");
        if result::STANDARD_CODES.contains(&name.as_str()) {
            return unknown("unknown_error");
        }
        name
    };
    if !matches!(status, 200..=299 | 400..=499) || matches!(status, 202 | 408 | 409) {
        return unknown(&mapped);
    }
    match (op, status, code) {
        (Operation::QueryPayment, 404, "ORDER_NOT_EXIST") => {
            Failure::Rejected(result::NOT_FOUND.into())
        }
        (_, 400, "PARAM_ERROR")
        | (_, 401, "SIGN_ERROR")
        | (_, 403, "NO_AUTH")
        | (_, 429, "FREQUENCY_LIMITED")
        | (Operation::CreatePayment, 400, "APPID_MCHID_NOT_MATCH")
        | (Operation::ClosePayment, 400, "ORDERPAID")
        | (Operation::ClosePayment, 404, "ORDER_NOT_EXIST")
        | (Operation::CreateRefund, 403, "NOT_ENOUGH")
        | (Operation::CreateRefund | Operation::QueryRefund, 404, "RESOURCE_NOT_EXISTS") => {
            Failure::Rejected(mapped)
        }
        _ => unknown(&mapped),
    }
}
