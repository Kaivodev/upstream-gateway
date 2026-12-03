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

// The simulator refuses these while reading the request, before it looks up
// or changes any order or refund.
const REQUEST_REFUSALS: &[&str] = &[
    "query_parameters_not_allowed",
    "invalid_or_oversized_body",
    "invalid_content_type",
    "expected_json",
    "invalid_json",
    "duplicate_or_invalid_json_field",
    "invalid_json_fields",
    "invalid_signature",
    "invalid_identity_or_operation",
];

// Validation and channel refusals of a new order. Other codes, such as
// idempotency_conflict, leave it uncertain whether an order with this wire ID
// exists and may still be paid.
const CREATE_REFUSALS: &[&str] = &[
    "channel_rejected",
    "positive_integer_amount_and_CNY_required",
    "unsupported_method",
    "bank_mode_required",
    "unsupported_bank_mode",
    "bank_mode_only_for_bank",
    "invalid_instruction",
    "absolute_http_callback_url_required",
    "unexpected_refund_id",
];

// Other codes leave it uncertain whether the order was closed.
const CLOSE_REFUSALS: &[&str] = &[
    "not_found",
    "close_unsupported",
    "already_paid",
    "unexpected_field",
];

// Other codes can refer to a refund that was already processed.
const REFUND_REFUSALS: &[&str] = &[
    "not_found",
    "not_paid",
    "full_refund_required",
    "refund_already_exists",
    "unexpected_field",
    "refund_id_required",
    "positive_integer_amount_and_CNY_required",
];

// Standard 4.8 shape for unknown and failed codes: ^[a-z0-9_]{1,64}$.
fn short_code(code: &str) -> bool {
    (1..=64).contains(&code.len())
        && code
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

// Unknown carries an upstream code only as a diagnostic. Anything that is not
// a short code is replaced by a fixed one.
fn diagnostic(code: &str, fallback: &str) -> Failure {
    Failure::Unknown(if short_code(code) { code } else { fallback }.into())
}

fn rejection(op: &str, status: u16, code: &str) -> Failure {
    if !(1..=128).contains(&code.len()) || !code.bytes().all(|b| b.is_ascii_graphic()) {
        return Failure::Unknown("rejected_without_code".into());
    }
    let certain_refusal = REQUEST_REFUSALS.contains(&code)
        || match op {
            "create" => CREATE_REFUSALS.contains(&code),
            "close" => CLOSE_REFUSALS.contains(&code),
            "refund" => REFUND_REFUSALS.contains(&code),
            // A refused query moves no money. Only a short code is taken as the
            // upstream's refusal; free text may be an error page or a message.
            _ => short_code(code),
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
        // A payment time belongs to a paid order. With an unknown status it is kept
        // as evidence (standard 4.8). Any other status contradicts it.
        if payment.paid_at.is_some()
            && !matches!(status, PaymentStatus::Paid | PaymentStatus::Unknown)
        {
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
        // The observed money goes to the host, which compares it with the request
        // and reports amount_mismatch (standard 4.8).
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
