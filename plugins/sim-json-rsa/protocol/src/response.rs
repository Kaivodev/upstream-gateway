use crate::{PaymentOp, RefundInput, RefundOp, observed_payment, pay_status};
use kaivo_upstream_sdk::{
    json::Value,
    result::{self, PaymentStatus, RefundBinding, RefundStatus},
    time,
    types::{Failure, Money, Order, Payment, Refund, Response, UtcTime},
};
fn invalid() -> Failure {
    Failure::Failed("response_json".into())
}

pub(super) fn text<'a>(value: &'a Value<'_>, path: &str) -> &'a str {
    value
        .pointer(path)
        .and_then(Value::string)
        .unwrap_or_default()
}

pub(super) fn fields(value: &Value<'_>, strings: &[&str], integers: &[&str]) -> bool {
    value.members().is_some_and(|mut members| {
        members.all(|(name, v)| {
            strings.contains(&name) && (v.is_null() || v.string().is_some())
                || integers.contains(&name) && (v.is_null() || v.as_i64().is_some())
        })
    })
}

fn envelope(value: &Value<'_>) -> bool {
    value.members().is_some_and(|mut members| {
        members.all(|(name, v)| match name {
            "result" | "code" => v.is_null() || v.string().is_some(),
            "order" => {
                v.is_null()
                    || fields(
                        v,
                        &[
                            "account_id",
                            "order_id",
                            "upstream_id",
                            "currency",
                            "method",
                            "bank_mode",
                            "status",
                            "url",
                            "qrcode",
                            "paid_at",
                            "expires_at",
                            "expire_time",
                        ],
                        &["amount"],
                    )
            }
            "refund" => {
                v.is_null()
                    || fields(
                        v,
                        &["account_id", "order_id", "refund_id", "currency", "status"],
                        &["amount"],
                    )
            }
            _ => false,
        })
    })
}

// Other codes, such as idempotency_conflict, leave it uncertain whether an order
// with this wire ID exists and may still be paid.
const CREATE_REFUSALS: &[&str] = &[
    "channel_rejected",
    "invalid_signature",
    "invalid_identity_or_operation",
    "unexpected_field",
    "unsupported_method",
    "positive_integer_amount_and_CNY_required",
    "absolute_http_callback_url_required",
];

// Other codes leave it uncertain whether the order was closed.
const CLOSE_REFUSALS: &[&str] = &[
    "not_found",
    "close_unsupported",
    "already_paid",
    "invalid_signature",
    "invalid_identity_or_operation",
    "unexpected_field",
];

// Other codes can refer to a refund that was already processed.
const REFUND_REFUSALS: &[&str] = &[
    "not_found",
    "not_paid",
    "full_refund_required",
    "refund_already_exists",
    "invalid_signature",
    "invalid_identity_or_operation",
    "unexpected_field",
    "refund_id_required",
    "positive_integer_amount_and_CNY_required",
];

// Unknown carries an upstream code only as a diagnostic, which must match
// ^[a-z0-9_]{1,64}$ (standard 4.8). Anything else is replaced by a fixed code.
fn diagnostic(code: &str, fallback: &str) -> Failure {
    let valid = (1..=64).contains(&code.len())
        && code
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    Failure::Unknown(if valid { code } else { fallback }.into())
}

fn rejection(op: &str, status: u16, code: &str) -> Failure {
    if !(1..=128).contains(&code.len()) || !code.bytes().all(|b| b.is_ascii_graphic()) {
        return Failure::Unknown("rejected_without_code".into());
    }
    let certain_refusal = match op {
        "create" => CREATE_REFUSALS.contains(&code),
        "close" => CLOSE_REFUSALS.contains(&code),
        "refund" => REFUND_REFUSALS.contains(&code),
        // A refused query moves no money.
        _ => true,
    };
    let code = if result::STANDARD_CODES.contains(&code)
        && !(code == result::NOT_FOUND && op == "query")
    {
        format!("upstream_{code}")
    } else {
        code.into()
    };
    if certain_refusal
        && matches!(status, 200..=299 | 400..=499)
        && !matches!(status, 202 | 408 | 409)
    {
        Failure::Rejected(code)
    } else {
        diagnostic(&code, "upstream_rejection_uncertain")
    }
}

fn response<T>(
    op: &str,
    account: &str,
    res: &Response,
    read: impl FnOnce(&Value<'_>, Money, bool) -> Result<T, Failure>,
) -> Result<T, Failure> {
    let classify = |value: &Value<'_>| {
        let result = text(value, "/result");
        let code = text(value, "/code");
        let is_refund = matches!(op, "refund" | "refund-query");
        let failed_refund = is_refund && result == "rejected" && code == "refund_failed";
        let malformed = |reason: &str| {
            if failed_refund {
                Failure::Unknown(reason.into())
            } else {
                Failure::Failed(reason.into())
            }
        };
        if !envelope(value) {
            return Err(malformed("response_json"));
        }
        match result {
            "accepted" if res.status == 200 => (),
            "rejected" if failed_refund => {
                if res.status != 200 {
                    return Err(Failure::Unknown("refund_failed".into()));
                }
            }
            "rejected" => return Err(rejection(op, res.status, code)),
            "unknown" => return Err(diagnostic(code, "upstream_unknown")),
            _ => return Err(Failure::Failed("response_status".into())),
        }
        let (path, other, error) = if is_refund {
            ("/refund", "/order", "refund_response")
        } else {
            ("/order", "/refund", "payment_response")
        };
        let invalid_data = || malformed(error);
        let data = value.pointer(path).ok_or_else(invalid_data)?;
        let amount = data
            .pointer("/amount")
            .and_then(Value::as_i64)
            .filter(|n| *n > 0)
            .ok_or_else(invalid_data)?;
        let currency = text(data, "/currency");
        if currency != "CNY"
            || value.pointer(other).is_some_and(|v| !v.is_null())
            || data.pointer("/account_id").and_then(Value::string) != Some(account)
        {
            return Err(invalid_data());
        }
        let money = Money {
            amount: amount.to_string(),
            currency: currency.into(),
        };
        read(data, money, failed_refund)
    };
    crate::decode::with_object(&res.body, classify).ok_or_else(invalid)?
}

fn timestamp(s: &str) -> Result<Option<UtcTime>, Failure> {
    if s.is_empty() {
        return Ok(None);
    }
    let (seconds, nanos) = time::parse(s).ok_or_else(invalid)?;
    Ok(Some(UtcTime { seconds, nanos }))
}

pub(super) fn payment(
    op: PaymentOp<'_>,
    order: &Order,
    account: &str,
    res: &Response,
) -> Result<Payment, Failure> {
    response(op.name(), account, res, |data, money, _| {
        let status = pay_status(text(data, "/status")).ok_or_else(invalid)?;
        let mut payment = observed_payment(
            order,
            text(data, "/order_id"),
            text(data, "/upstream_id"),
            money,
            status,
        )
        .ok_or_else(|| Failure::Unknown("response_identity".into()))?;
        if matches!(status, PaymentStatus::Pending) {
            let instruction = match (text(data, "/url"), text(data, "/qrcode")) {
                ("", "") if !matches!(op, PaymentOp::Create { .. }) => None,
                ("", qr) if !qr.is_empty() => Some(result::qr(qr)),
                (url, "") if !url.is_empty() => Some(result::redirect(url)),
                _ => return Err(Failure::Unknown("response_instruction".into())),
            };
            if matches!(op, PaymentOp::Create { .. }) {
                payment.expires_at = timestamp(text(data, "/expires_at"))?;
            }
            // The verification manifest declares no payment instructions.
            if !matches!(op, PaymentOp::VerifyQuery) {
                payment.instruction = instruction;
            }
        }
        payment.paid_at = timestamp(text(data, "/paid_at"))?;
        // Only a paid order has a payment time; anything else contradicts itself.
        if payment.paid_at.is_some() && !matches!(status, PaymentStatus::Paid) {
            return Err(Failure::Unknown("response_paid_at".into()));
        }
        Ok(payment)
    })
}

pub(super) fn refund(
    op: RefundOp,
    input: &RefundInput<'_>,
    account: &str,
    res: &Response,
) -> Result<Refund, Failure> {
    response(op.name(), account, res, |data, money, failed_refund| {
        if text(data, "/order_id") != input.order.wire_id
            || text(data, "/refund_id") != input.wire_refund_id
        {
            return Err(Failure::Unknown("response_identity".into()));
        }
        if money.amount != input.money.amount || money.currency != input.money.currency {
            return Err(Failure::Unknown("response_amount".into()));
        }
        let status = match (failed_refund, text(data, "/status")) {
            (false, "success" | "succeeded") => RefundStatus::Succeeded,
            (false, "pending") => RefundStatus::Pending,
            (true, "failed") => RefundStatus::Failed,
            _ => return Err(Failure::Unknown("response_status".into())),
        };
        Ok(result::refund(
            &input.order.order_id,
            input.refund_id,
            input.total.clone(),
            money,
            status,
            RefundBinding::RefundId,
        ))
    })
}
